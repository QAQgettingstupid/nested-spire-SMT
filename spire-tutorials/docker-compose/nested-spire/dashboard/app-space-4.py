#!/usr/bin/env python3
"""
LEO Nested SPIRE 星地模擬介面（3D 地球版）

後端程式。和網頁檔 index.html 一起放在 nested-spire/dashboard/ 資料夾，執行：
    python3 dashboard/app-space-2.py
再用瀏覽器打開 http://127.0.0.1:8080

網頁的外觀與互動都寫在 index.html，修改後只要重新整理瀏覽器，不必重新啟動這支程式。

只用 Python 標準函式庫，不需要 pip 安裝任何套件。
每隔幾秒向 nestedA-server 查詢註冊項目與 agent，並到每顆衛星以 workload 的 uid
取得 X.509-SVID，整理出每個 workload 的憑證與撤銷狀態。

leader衛星的軌道使用 dashboard/fs8a.tle（FORMOSAT-8A 的 TLE）。要更新軌道時，
到 CelesTrak 或 SATCAT 複製最新的三行 TLE 貼進這個檔案即可；檔案不存在時使用程式內建的預設值。
"""
import base64
import glob
import hashlib
import json
import os
import re
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# ===== 設定 =====
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)  # nested-spire 資料夾
COMPOSE = [
    "docker", "compose",
    "-f", os.path.join(ROOT, "docker-compose.yaml"),
    "-f", os.path.join(ROOT, "docker-compose.leo.yaml"),
]
NESTED_SERVER = "nestedA-server"
TRUST_DOMAIN = "example.org"
SOCKET = "/opt/spire/sockets/workload_api.sock"  # agent.conf 裡的 socket_path
POLL_SECONDS = 5
HOST, PORT = "127.0.0.1", 8080  # 只在本機開放，因為可以執行撤銷指令
TLE_FILE = os.path.join(HERE, "fs8a.tle")
INDEX_FILE = os.path.join(HERE, "index.html")  # 網頁前端，每次重新整理都會重新讀取
DEFAULT_TLE = (
    "FORMOSAT-8A",
    "1 66666U 25276A   26314.21177990  .00001987  00000-0  16076-3 0  9992",
    "2 66666  97.6527  26.2510 0007883 106.2638 253.9454 15.00872167 51966",
)


def load_tle():
    """讀取 fs8a.tle：可放三行（名稱 + 兩行）或只放兩行。"""
    try:
        with open(TLE_FILE, encoding="utf-8") as f:
            lines = [l.rstrip() for l in f if l.strip()]
        l1 = next(l for l in lines if l.startswith("1 "))
        l2 = next(l for l in lines if l.startswith("2 "))
        name = next((l for l in lines if not l.startswith(("1 ", "2 "))), "FORMOSAT-8A")
        return name.lstrip("0 ").strip() or "FORMOSAT-8A", l1, l2
    except (OSError, StopIteration):
        return DEFAULT_TLE

# ===== 共用狀態 =====
STATE_LOCK = threading.Lock()
EV_LOCK = threading.Lock()
WAKE = threading.Event()
STATE = {"now": time.time(), "nodes": [], "events": [], "error": "啟動中，第一次更新需要幾秒……"}
KNOWN = {}   # entry_id -> 這個 workload 的紀錄（包含已撤銷的）
NODES = {}   # agent 的 SPIFFE ID 路徑 -> 容器服務名稱
EVENTS = []


def event(msg, level="info"):
    with EV_LOCK:
        EVENTS.insert(0, {"t": time.time(), "msg": msg, "level": level})
        del EVENTS[100:]


def run(args, timeout=15):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return -1, "", "timeout"
    except FileNotFoundError as ex:
        return -1, "", str(ex)


def compose(*args, timeout=15):
    return run(COMPOSE + list(args), timeout)


def server_cli(*args):
    return compose("exec", "-T", NESTED_SERVER, "/opt/spire/bin/spire-server", *args)


def root_cli(*args):
    return compose("exec", "-T", "root-server", "/opt/spire/bin/spire-server", *args)


def natural_key(name):
    m = re.search(r"(\d+)$", name)
    return (0, int(m.group(1))) if m else (1, name)


def fingerprint(pem_path):
    """跟 set-env.sh 的 fingerprint() 相同：憑證 DER 的 SHA1。"""
    with open(pem_path) as f:
        text = f.read()
    m = re.search(r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", text, re.S)
    der = base64.b64decode("".join(m.group(1).split()))
    return hashlib.sha1(der).hexdigest()


def discover_nodes():
    """用每顆衛星的 agent 憑證算出它的 SPIFFE ID，對應回容器名稱。"""
    cands = []
    for d in sorted(glob.glob(os.path.join(ROOT, "leo", "sat-*")), key=lambda p: natural_key(os.path.basename(p))):
        cands.append((os.path.basename(d), os.path.join(d, "agent.crt.pem")))
    cands.append(("nestedA-agent", os.path.join(ROOT, "nestedA", "agent", "agent.crt.pem")))
    nodes = {}
    for svc, pem in cands:
        if os.path.exists(pem):
            try:
                nodes[f"/spire/agent/x509pop/{fingerprint(pem)}"] = svc
            except Exception:
                pass
    return nodes


def sid(obj):
    if not obj:
        return ""
    if isinstance(obj, str):
        return obj
    return f"spiffe://{obj.get('trust_domain', '')}{obj.get('path', '')}"


def get_entries():
    rc, out, err = server_cli("entry", "show", "-output", "json")
    if rc != 0:
        return None, (err or out).strip() or "無法查詢註冊項目"
    try:
        data = json.loads(out or "{}")
    except json.JSONDecodeError:
        return None, "註冊項目的 JSON 格式無法解析"
    res = []
    for e in data.get("entries") or []:
        sels = e.get("selectors") or []
        uid = None
        for s in sels:
            if s.get("type") == "unix" and str(s.get("value", "")).startswith("uid:"):
                uid = s["value"].split(":", 1)[1]
        res.append({
            "id": e.get("id"),
            "spiffe_id": sid(e.get("spiffe_id")),
            "parent_path": (e.get("parent_id") or {}).get("path", ""),
            "uid": uid,
            "downstream": bool(e.get("downstream")),
        })
    return res, None


def get_agents(cli=server_cli):
    rc, out, _ = cli("agent", "list", "-output", "json")
    if rc != 0:
        return {}
    try:
        data = json.loads(out or "{}")
    except json.JSONDecodeError:
        return {}
    res = {}
    for a in data.get("agents") or []:
        path = (a.get("id") or {}).get("path", "")
        res[path] = {"banned": bool(a.get("banned"))}
    return res


def get_container_states():
    rc, out, _ = compose("ps", "-a", "--format", "json")
    states = {}
    if rc != 0:
        return states
    out = out.strip()
    items = []
    try:
        if out.startswith("["):
            items = json.loads(out)
        else:
            items = [json.loads(line) for line in out.splitlines() if line.strip()]
    except json.JSONDecodeError:
        return states
    for it in items:
        states[it.get("Service")] = it.get("State", "")
    return states


SPIFFE_LINE = re.compile(r"SPIFFE ID:\s*(\S+)")
VALID_UNTIL = re.compile(r"SVID Valid Until:\s*(.+)")


TIME_RE = re.compile(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?:\.\d+)?\s+([+-]\d{4})")


def parse_time(s):
    """解析 spire-agent 印出的時間，例如 2026-11-11 09:47:55 +0000 UTC。"""
    m = TIME_RE.search(s)
    if not m:
        return None
    try:
        return datetime.strptime(f"{m.group(1)} {m.group(2)}", "%Y-%m-%d %H:%M:%S %z").timestamp()
    except ValueError:
        return None


def socket_for(service):
    """從該衛星的 agent.conf 讀 socket_path，讀不到就用預設值。"""
    if service == "nestedA-agent":
        conf = os.path.join(ROOT, "nestedA", "agent", "agent.conf")
    else:
        conf = os.path.join(ROOT, "leo", service, "agent.conf")
    try:
        with open(conf, encoding="utf-8") as f:
            m = re.search(r'socket_path\s*=\s*"([^"]+)"', f.read())
        return m.group(1) if m else SOCKET
    except OSError:
        return SOCKET


INTER_UNTIL = re.compile(r"Intermediate #1 Valid Until:\s*(.+)")


def fetch_svid(service, uid, spiffe_id):
    """以 workload 的 uid 在衛星容器裡向 agent 要 X.509-SVID。
    回傳 (SVID 到期時間, 錯誤訊息, 中介 CA 到期時間)。"""
    rc, out, err = compose(
        "exec", "-T", "-u", uid, service,
        "/opt/spire/bin/spire-agent", "api", "fetch", "x509", "-socketPath", socket_for(service),
        timeout=20,
    )
    if rc != 0:
        lines = (err or out).strip().splitlines()
        return None, lines[-1] if lines else "取得失敗", None
    for block in re.split(r"(?=SPIFFE ID:)", out):
        m = SPIFFE_LINE.search(block)
        if m and m.group(1) == spiffe_id:
            u = VALID_UNTIL.search(block)
            i = INTER_UNTIL.search(block)
            if u:
                return parse_time(u.group(1)), None, parse_time(i.group(1)) if i else None
            return None, "讀不到憑證到期時間：" + block.strip().splitlines()[0], None
    return None, "回應中沒有這個 SPIFFE ID", None


# ===== 星地鏈路：把 root-server 從 ground-link 網路拔掉／接回，真的切斷地面與太空的連線 =====
def ground_net():
    rc, out, _ = run(["docker", "network", "ls", "--filter", "name=ground-link", "--format", "{{.Name}}"])
    names = [n for n in out.split() if n.endswith("ground-link")]
    return names[0] if names else None


def container_id(service):
    rc, out, _ = compose("ps", "-q", service)
    ids = out.strip().splitlines()
    return ids[0] if rc == 0 and ids else None


def ground_link_state():
    """True＝連線中，False＝已切斷，None＝無法判斷。"""
    cid, net = container_id("root-server"), ground_net()
    if not cid or not net:
        return None
    rc, out, _ = run(["docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", cid])
    try:
        return net in json.loads(out or "{}")
    except json.JSONDecodeError:
        return None


def set_ground_link(up):
    cid, net = container_id("root-server"), ground_net()
    if not cid or not net:
        return False, "找不到 root-server 容器或 ground-link 網路"
    if up:
        rc, out, err = run(["docker", "network", "connect", "--alias", "root-server", net, cid])
    else:
        rc, out, err = run(["docker", "network", "disconnect", net, cid])
    msg = (out or err).strip()
    if rc != 0 and ("already exists" in msg or "is not connected" in msg):
        return True, msg
    return rc == 0, msg


# ===== 服務之間的身分驗證（JWT-SVID）=====
# 來源 workload 向自己衛星上的 agent 取得 JWT-SVID（audience＝目標的 SPIFFE ID），
# 目標 workload 再請自己衛星上的 agent 驗證這張 token。整個過程只用到衛星上的 agent
# 和太空中的 nestedA-server 發下來的信任根，不需要連到地面。
TOKEN_RE = re.compile(r"token\((\S+)\):\s*\n\s*(\S+)")
SEEN_RE = re.compile(r"SPIFFE ID\s*:\s*(\S+)")
VERIFY_LOG = []                     # 單次驗證的紀錄，最新在前
AUTHMATRIX = {"t": None}            # 全部互相驗證的結果
MATRIX_MAX = 12                     # 最多幾個 workload 一起做矩陣，避免太久


def rec_info(rec):
    return {"id": rec["id"], "service": rec["service"], "path": rec["path"],
            "spiffe_id": rec["spiffe_id"], "uid": rec["uid"], "revoked": bool(rec["revoked_at"])}


def last_line(*texts):
    lines = "\n".join(t for t in texts if t).strip().splitlines()
    return lines[-1] if lines else "沒有輸出"


def jwt_verify(src, dst):
    """src 出示 JWT-SVID，dst 驗證。回傳結果 dict。"""
    aud = dst["spiffe_id"]
    res = {"src": src["id"], "dst": dst["id"], "ok": False, "seen": None}
    if not src["uid"] or not dst["uid"]:
        res["msg"] = "selector 不是 unix:uid，無法測試"
        return res
    rc, out, err = compose(
        "exec", "-T", "-u", src["uid"], src["service"],
        "/opt/spire/bin/spire-agent", "api", "fetch", "jwt", "-audience", aud,
        "-socketPath", socket_for(src["service"]), timeout=20)
    token = None
    for m in TOKEN_RE.finditer(out):
        if m.group(1) == src["spiffe_id"]:
            token = m.group(2)
    if rc != 0 or not token:
        res["msg"] = "來源取不到 JWT-SVID：" + last_line(err, out)
        return res
    rc, out, err = compose(
        "exec", "-T", "-u", dst["uid"], dst["service"],
        "/opt/spire/bin/spire-agent", "api", "validate", "jwt", "-audience", aud,
        "-svid", token, "-socketPath", socket_for(dst["service"]), timeout=20)
    text = f"{out}\n{err}"
    m = SEEN_RE.search(text)
    res["seen"] = m.group(1) if m else None
    res["ok"] = rc == 0 and "is valid" in text.lower() and "invalid" not in text.lower()
    res["msg"] = (text.strip().splitlines() or ["沒有輸出"])[0]
    if res["ok"] and res["seen"] != src["spiffe_id"]:
        res["ok"] = False
        res["msg"] = f"驗證通過但身分不符：{res['seen']}"
    return res


def candidates():
    recs = [r for r in KNOWN.values() if r["uid"]]
    recs.sort(key=lambda r: (natural_key(r["service"]), r["path"]))
    return recs


def short(spiffe_id):
    return spiffe_id.replace(f"spiffe://{TRUST_DOMAIN}", "") or spiffe_id


LAST_LINK = {"up": None}


def poll():
    global NODES
    now = time.time()
    states = get_container_states()
    nodes = discover_nodes()
    NODES = nodes
    agents = get_agents()
    # leader衛星：nestedA-server 透過 root-agent 向地面 root-server 取得身分，所以看 root-agent 在 root-server 上的認證狀態
    root_agents = get_agents(root_cli)
    root_agent_path = None
    rpem = os.path.join(ROOT, "root", "agent", "agent.crt.pem")
    if os.path.exists(rpem):
        try:
            root_agent_path = f"/spire/agent/x509pop/{fingerprint(rpem)}"
        except Exception:
            pass
    hc_rc, _, _ = server_cli("healthcheck")
    entries, err = get_entries()
    ca_exps = []
    link_up = ground_link_state()
    if LAST_LINK["up"] is not None and link_up is not None and link_up != LAST_LINK["up"]:
        event("星地鏈路已恢復連線" if link_up else "星地鏈路已切斷（root-server 與太空斷線）", "info" if link_up else "warn")
    LAST_LINK["up"] = link_up

    if entries is not None:
        targets = [e for e in entries if not e["downstream"] and e["parent_path"] in nodes]
        with ThreadPoolExecutor(max_workers=8) as ex:
            futs = {
                e["id"]: ex.submit(fetch_svid, nodes[e["parent_path"]], e["uid"], e["spiffe_id"])
                for e in targets if e["uid"]
            }
        current_ids = set()
        ca_exps = []
        for e in targets:
            current_ids.add(e["id"])
            rec = KNOWN.get(e["id"])
            if rec is None:
                rec = {
                    "id": e["id"], "spiffe_id": e["spiffe_id"], "path": short(e["spiffe_id"]),
                    "service": nodes[e["parent_path"]], "parent_path": e["parent_path"],
                    "uid": e["uid"], "last_expiry": None, "revoked_at": None, "status": None,
                }
                KNOWN[e["id"]] = rec
                event(f"{rec['service']}：發現 workload {rec['path']}")
            expiry, ferr, ca_exp = futs[e["id"]].result() if e["id"] in futs else (None, "selector 不是 unix:uid，無法測試", None)
            if ca_exp:
                ca_exps.append(ca_exp)
            if expiry and rec["last_expiry"] and expiry > rec["last_expiry"] + 1:
                event(f"{rec['service']}：{rec['path']} 憑證已自動輪替")
            if expiry:
                rec["last_expiry"] = expiry
            rec["fetch_error"] = ferr
            banned = agents.get(e["parent_path"], {}).get("banned")
            if banned:
                status = "banned"
            elif expiry and expiry > now:
                status = "valid"
            elif rec["last_expiry"] and rec["last_expiry"] > now:
                status = "stale"
            else:
                status = "unavailable"
            if rec["status"] and rec["status"] != status:
                event(f"{rec['service']}：{rec['path']} 狀態變為 {status}", "warn" if status != "valid" else "info")
            rec["status"] = status

        # 之前看過、現在不在註冊項目裡 -> 視為已撤銷
        for rid, rec in KNOWN.items():
            if rid in current_ids:
                continue
            if not rec["revoked_at"]:
                rec["revoked_at"] = now
                event(f"{rec['service']}：{rec['path']} 的註冊項目已被刪除（撤銷）", "error")
            status = "revoked_window" if rec["last_expiry"] and rec["last_expiry"] > now else "revoked_expired"
            if rec["status"] == "revoked_window" and status == "revoked_expired":
                event(f"{rec['service']}：{rec['path']} 撤銷空窗期結束，憑證已失效", "warn")
            rec["status"] = status

    # 組合每顆衛星的資料
    node_list = []
    for path, svc in sorted(nodes.items(), key=lambda kv: natural_key(kv[1])):
        node_list.append({
            "service": svc,
            "label": "leader衛星" if svc == "nestedA-agent" else svc,
            "container": states.get(svc, "未建立"),
            "attested": path in agents,
            "banned": agents.get(path, {}).get("banned", False),
            "workloads": sorted(
                [r for r in KNOWN.values() if r["service"] == svc],
                key=lambda r: (r["revoked_at"] is not None, r["path"]),
            ),
        })

    with EV_LOCK:
        events = list(EVENTS[:60])
    return {
        "now": now,
        "error": err,
        "ground": {"root-server": states.get("root-server", "未建立")},
        "head": {
            "root-agent": states.get("root-agent", "未建立"),
            "nestedA-server": states.get(NESTED_SERVER, "未建立"),
            "root_agent_attested": bool(root_agent_path and root_agent_path in root_agents),
            "nested_healthy": hc_rc == 0,
            "intermediate_expiry": max(ca_exps) if ca_exps else None,
        },
        "ground_link_up": link_up,
        "workloads": [rec_info(r) for r in candidates()],
        "verify_log": VERIFY_LOG[:8],
        "authmatrix": AUTHMATRIX,
        "nodes": node_list,
        "events": events,
    }


def loop():
    while True:
        try:
            s = poll()
            with STATE_LOCK:
                STATE.clear()
                STATE.update(s)
        except Exception as ex:
            event(f"更新失敗：{ex}", "error")
        WAKE.wait(POLL_SECONDS)
        WAKE.clear()


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype):
        b = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, ensure_ascii=False), "application/json; charset=utf-8")

    def do_GET(self):
        if self.path == "/":
            try:
                with open(INDEX_FILE, encoding="utf-8") as f:
                    page = f.read()
                self._send(200, page, "text/html; charset=utf-8")
            except OSError:
                self._send(500, f"找不到網頁檔：{INDEX_FILE}", "text/plain; charset=utf-8")
        elif self.path == "/api/tle":
            name, l1, l2 = load_tle()
            self._json(200, {"name": name, "line1": l1, "line2": l2})
        elif self.path == "/api/state":
            with STATE_LOCK:
                body = json.dumps(STATE, ensure_ascii=False)
            self._send(200, body, "application/json; charset=utf-8")
        else:
            self._send(404, "not found", "text/plain")

    def do_POST(self):
        try:
            n = int(self.headers.get("Content-Length", 0))
            data = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return self._json(400, {"ok": False, "message": "格式錯誤"})

        if self.path == "/api/revoke":
            eid = str(data.get("entry_id", ""))
            if not re.fullmatch(r"[A-Za-z0-9-]+", eid):
                return self._json(400, {"ok": False, "message": "entry ID 不正確"})
            rc, out, err = server_cli("entry", "delete", "-entryID", eid)
            rec = KNOWN.get(eid)
            name = f"{rec['service']}：{rec['path']}" if rec else eid
            if rc == 0:
                event(f"手動撤銷 {name}", "error")
            WAKE.set()
            return self._json(200, {"ok": rc == 0, "message": (out or err).strip()})

        if self.path == "/api/ban":
            svc = str(data.get("service", ""))
            path = next((p for p, s in NODES.items() if s == svc), None)
            if not path:
                return self._json(400, {"ok": False, "message": "找不到這顆衛星的 agent"})
            rc, out, err = server_cli("agent", "ban", "-spiffeID", f"spiffe://{TRUST_DOMAIN}{path}")
            if rc == 0:
                event(f"封鎖衛星 {svc} 的 agent", "error")
            WAKE.set()
            return self._json(200, {"ok": rc == 0, "message": (out or err).strip()})

        if self.path == "/api/groundlink":
            up = bool(data.get("up"))
            ok, msg = set_ground_link(up)
            if ok:
                src = "（依軌道自動）" if data.get("auto") else "（手動）"
                event(("恢復星地鏈路" if up else "切斷星地鏈路") + src, "info" if up else "warn")
            WAKE.set()
            return self._json(200, {"ok": ok, "message": msg})

        if self.path == "/api/verify":
            src, dst = KNOWN.get(str(data.get("src", ""))), KNOWN.get(str(data.get("dst", "")))
            if not src or not dst or src is dst:
                return self._json(400, {"ok": False, "message": "請選擇兩個不同的服務"})
            r = jwt_verify(src, dst)
            r.update({"t": time.time(), "ground_up": ground_link_state(),
                      "src_info": rec_info(src), "dst_info": rec_info(dst)})
            VERIFY_LOG.insert(0, r)
            del VERIFY_LOG[20:]
            event(f"身分驗證 {src['service']}{src['path'][src['path'].rfind('/'):]} → "
                  f"{dst['service']}{dst['path'][dst['path'].rfind('/'):]}："
                  + ("成功" if r["ok"] else "失敗"), "info" if r["ok"] else "error")
            WAKE.set()
            return self._json(200, {"ok": True, "result": r})

        if self.path == "/api/authmatrix":
            global AUTHMATRIX
            recs = candidates()[:MATRIX_MAX]
            if len(recs) < 2:
                return self._json(200, {"ok": False, "message": "至少需要兩個有 workload 的服務"})
            pairs = [(a, b) for a in recs for b in recs if a is not b]
            with ThreadPoolExecutor(max_workers=8) as ex:
                results = list(ex.map(lambda pr: jwt_verify(*pr), pairs))
            cells = {}
            for r in results:
                cells.setdefault(r["src"], {})[r["dst"]] = {"ok": r["ok"], "msg": r["msg"]}
            AUTHMATRIX = {"t": time.time(), "ground_up": ground_link_state(),
                          "ids": [r["id"] for r in recs], "cells": cells}
            n_ok = sum(1 for r in results if r["ok"])
            link = {True: "連線中", False: "已切斷", None: "未知"}[AUTHMATRIX["ground_up"]]
            event(f"全部互相驗證：{n_ok}/{len(results)} 組成功（星地鏈路{link}）",
                  "info" if n_ok == len(results) else "error")
            WAKE.set()
            return self._json(200, {"ok": True, "message": f"{n_ok}/{len(results)} 組成功"})

        self._json(404, {"ok": False, "message": "not found"})

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    threading.Thread(target=loop, daemon=True).start()
    print(f"儀表板已啟動：http://{HOST}:{PORT}  （Ctrl+C 結束）")
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
