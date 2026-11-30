#!/usr/bin/env python3
"""
LEO Nested SPIRE 星地模擬介面（3D 地球版）

放在 nested-spire/dashboard/app-space-1.py，執行：
    python3 dashboard/app-space-1.py
再用瀏覽器打開 http://127.0.0.1:8080

只用 Python 標準函式庫，不需要 pip 安裝任何套件。
每隔幾秒向 nestedA-server 查詢註冊項目與 agent，並到每顆衛星以 workload 的 uid
取得 X.509-SVID，整理出每個 workload 的憑證與撤銷狀態。

頭節點的軌道使用 dashboard/fs8a.tle（FORMOSAT-8A 的 TLE）。要更新軌道時，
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


def get_agents():
    rc, out, _ = server_cli("agent", "list", "-output", "json")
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


def parse_time(s):
    s = s.strip()
    for fmt in ("%Y-%m-%d %H:%M:%S %z UTC", "%Y-%m-%d %H:%M:%S %z %Z"):
        try:
            return datetime.strptime(s, fmt).timestamp()
        except ValueError:
            pass
    return None


def fetch_svid(service, uid, spiffe_id):
    """以 workload 的 uid 在衛星容器裡向 agent 要 X.509-SVID，回傳到期時間。"""
    rc, out, err = compose(
        "exec", "-T", "-u", uid, service,
        "/opt/spire/bin/spire-agent", "api", "fetch", "x509", "-socketPath", SOCKET,
        timeout=20,
    )
    if rc != 0:
        lines = (err or out).strip().splitlines()
        return None, lines[-1] if lines else "取得失敗"
    for block in re.split(r"(?=SPIFFE ID:)", out):
        m = SPIFFE_LINE.search(block)
        if m and m.group(1) == spiffe_id:
            u = VALID_UNTIL.search(block)
            if u:
                return parse_time(u.group(1)), None
    return None, "回應中沒有這個 SPIFFE ID"


def short(spiffe_id):
    return spiffe_id.replace(f"spiffe://{TRUST_DOMAIN}", "") or spiffe_id


def poll():
    global NODES
    now = time.time()
    states = get_container_states()
    nodes = discover_nodes()
    NODES = nodes
    agents = get_agents()
    entries, err = get_entries()

    if entries is not None:
        targets = [e for e in entries if not e["downstream"] and e["parent_path"] in nodes]
        with ThreadPoolExecutor(max_workers=8) as ex:
            futs = {
                e["id"]: ex.submit(fetch_svid, nodes[e["parent_path"]], e["uid"], e["spiffe_id"])
                for e in targets if e["uid"]
            }
        current_ids = set()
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
            expiry, ferr = futs[e["id"]].result() if e["id"] in futs else (None, "selector 不是 unix:uid，無法測試")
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
            "label": "頭節點" if svc == "nestedA-agent" else svc,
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
        },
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
            self._send(200, INDEX_HTML, "text/html; charset=utf-8")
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

        self._json(404, {"ok": False, "message": "not found"})

    def log_message(self, *args):
        pass


INDEX_HTML = r"""<!doctype html>
<html lang="zh-Hant">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>LEO 星地模擬</title>
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/cesium@1.123.0/Build/Cesium/Widgets/widgets.css">
<script src="https://cdn.jsdelivr.net/npm/cesium@1.123.0/Build/Cesium/Cesium.js"></script>
<script src="https://cdn.jsdelivr.net/npm/satellite.js@5.0.0/dist/satellite.min.js"></script>
<style>
:root{--bg:#f6f5f1;--card:#fff;--line:#dedcd4;--text:#24231f;--muted:#6f6d66;
--ok:#3b6d11;--ok-bg:#eaf3de;--warn:#854f0b;--warn-bg:#faeeda;--bad:#a32d2d;--bad-bg:#fcebeb;
--off:#5f5e5a;--off-bg:#efeee9}
@media (prefers-color-scheme:dark){:root{--bg:#1b1b19;--card:#262624;--line:#3a3a37;--text:#ecebe6;--muted:#a5a39b;
--ok:#c0dd97;--ok-bg:#27500a;--warn:#fac775;--warn-bg:#633806;--bad:#f7c1c1;--bad-bg:#791f1f;
--off:#d3d1c7;--off-bg:#444441}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,"Noto Sans TC","Microsoft JhengHei",sans-serif;font-size:14px;line-height:1.5}
main{max-width:1400px;margin:0 auto;padding:16px 16px 40px}
h1{font-size:20px;font-weight:600;margin:0}
.top{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:12px}
.muted{color:var(--muted)}
.banner{background:var(--bad-bg);color:var(--bad);padding:10px 14px;border-radius:8px;margin-bottom:12px;white-space:pre-wrap}
.layout{display:grid;grid-template-columns:minmax(0,1fr) 340px;gap:14px;align-items:start}
@media (max-width:900px){.layout{grid-template-columns:1fr}}
.scene{border-radius:12px;overflow:hidden;border:1px solid var(--line);background:#000}
#globe{width:100%;height:620px}
.bar{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px 14px;padding:9px 12px;background:#101c31;color:#c9d4e6;font-size:13px}
.bar b{color:#fff;font-weight:600}
.legend{display:flex;gap:12px;flex-wrap:wrap;align-items:center}
.dot{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:5px;vertical-align:-1px}
.ctrl{display:flex;gap:6px;flex-wrap:wrap}
.ctrl button{color:#c9d4e6;border-color:#33456a}
.ctrl button:hover,.ctrl button.on{color:#fff;border-color:#8fa6cc;background:#1c2d4d}
.panel{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px;min-height:200px}
.panel h2{font-size:17px;margin:0;font-weight:600}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.pill{display:inline-block;padding:1px 9px;border-radius:999px;font-size:12px;white-space:nowrap}
.p-ok{background:var(--ok-bg);color:var(--ok)}.p-warn{background:var(--warn-bg);color:var(--warn)}
.p-bad{background:var(--bad-bg);color:var(--bad)}.p-off{background:var(--off-bg);color:var(--off)}
.wl{border-top:1px solid var(--line);padding:9px 0 4px}
.wl .path{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:13px;word-break:break-all}
.wl .meta{font-size:12px;color:var(--muted);margin-top:2px}
.wl.rev .path{text-decoration:line-through;color:var(--muted)}
.cd{font-variant-numeric:tabular-nums}
button{font:inherit;font-size:12px;padding:3px 10px;border-radius:6px;border:1px solid var(--line);background:transparent;color:var(--text);cursor:pointer}
.panel button:hover{border-color:var(--bad);color:var(--bad)}
.empty{color:var(--muted);font-size:13px;padding:6px 0}
.orbit{font-size:12px;color:var(--muted);margin-top:10px;border-top:1px solid var(--line);padding-top:8px}
.events{margin-top:18px}
.events h2{font-size:15px;margin:0 0 8px;font-weight:600}
.ev{display:flex;gap:10px;padding:5px 0;border-bottom:1px solid var(--line);font-size:13px}
.ev time{color:var(--muted);font-variant-numeric:tabular-nums;white-space:nowrap}
.ev.error{color:var(--bad)}.ev.warn{color:var(--warn)}
.evbtn{font-size:13px;padding:4px 12px}
.evbtn.on{border-color:var(--text)}
.badge{display:none;margin-left:6px;background:#e24b4a;color:#fff;border-radius:999px;padding:0 7px;font-size:11px}
.drawer{position:fixed;top:0;right:0;height:100vh;width:380px;max-width:92vw;background:var(--card);border-left:1px solid var(--line);
transform:translateX(100%);visibility:hidden;transition:transform .25s ease,visibility 0s linear .25s;z-index:20;display:flex;flex-direction:column}
.drawer.open{transform:translateX(0);visibility:visible;box-shadow:-8px 0 24px rgba(0,0,0,.18);transition:transform .25s ease}
@media (prefers-reduced-motion:reduce){.drawer,.drawer.open{transition:none}}
.dhead{display:flex;justify-content:space-between;align-items:center;padding:14px 16px;border-bottom:1px solid var(--line)}
.dhead h2{font-size:16px;margin:0;font-weight:600}
.dbody{overflow-y:auto;padding:4px 16px 16px;flex:1}
#toast{position:fixed;bottom:16px;right:16px;background:var(--text);color:var(--bg);padding:8px 14px;border-radius:8px;display:none;max-width:360px;z-index:10}
</style>
</head>
<body>
<main>
  <div class="top"><h1>LEO Nested SPIRE 星地模擬</h1>
    <div class="row"><span class="muted" id="updated">載入中……</span>
      <button id="evbtn" class="evbtn">事件紀錄<span id="evbadge" class="badge"></span></button></div>
  </div>
  <div id="banner"></div>
  <div class="layout">
    <div class="scene">
      <div id="globe"></div>
      <div class="bar">
        <span id="pass">計算過境時間中……</span>
        <span class="ctrl">
          <button data-speed="1">1x</button>
          <button data-speed="60" class="on">60x</button>
          <button data-speed="300">300x</button>
          <button id="now">回到現在</button>
          <button id="follow">跟隨頭節點</button>
        </span>
      </div>
      <div class="bar" style="border-top:1px solid #1c2d4d">
        <span class="legend">
          <span><span class="dot" style="background:#97c459"></span>憑證有效</span>
          <span><span class="dot" style="background:#ef9f27"></span>連線中斷・仍有效</span>
          <span><span class="dot" style="background:#e24b4a"></span>撤銷空窗期／封鎖</span>
          <span><span class="dot" style="background:#888780"></span>離線／已失效</span>
        </span>
        <span>軌道依 TLE 計算；星地連線為依軌道判斷的可見性，尚未連動實際網路</span>
      </div>
    </div>
    <aside class="panel">
      <div id="panel"><div class="empty">點選地球上的衛星，查看它的 workload 與憑證狀態</div></div>
      <div class="orbit" id="orbitinfo"></div>
    </aside>
  </div>
</main>
<aside id="drawer" class="drawer" aria-hidden="true">
  <div class="dhead"><h2>事件紀錄</h2><button id="evclose" aria-label="關閉">✕</button></div>
  <div id="events" class="dbody"></div>
</aside>
<div id="toast"></div>
<script>
const GS = {name: '地面站', lon: 121.0, lat: 24.78};
const MIN_EL = 10;
const SPACING_MIN = 2;
const SAT_OFFSETS = [-4, -3, -2, -1, 1, 2, 3];
const COLOR = {ok: '#97c459', warn: '#ef9f27', bad: '#e24b4a', off: '#888780', none: '#85b7eb'};
const STATUS = {
  valid: ['有效', 'p-ok', '到期還有 '],
  stale: ['連線中斷・憑證仍有效', 'p-warn', '使用中的憑證還有 '],
  revoked_window: ['已撤銷・空窗期', 'p-bad', '撤銷後仍可使用 '],
  revoked_expired: ['已撤銷・已失效', 'p-off', ''],
  banned: ['agent 已封鎖', 'p-bad', ''],
  unavailable: ['無法取得', 'p-off', '']
};
let S = null, offset = 0, selected = null, satrec = null, tle = null;
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const nowS = () => Date.now() / 1000 + offset;
const deg = Math.PI / 180;
const observer = {longitude: GS.lon * deg, latitude: GS.lat * deg, height: 0.05};

function fmt(sec) {
  if (sec <= 0) return '0 秒';
  sec = Math.floor(sec);
  const h = Math.floor(sec / 3600), m = Math.floor(sec % 3600 / 60), s = sec % 60;
  return (h ? h + ' 時 ' : '') + (h || m ? m + ' 分 ' : '') + s + ' 秒';
}
const hhmm = d => d.toLocaleTimeString([], {hour: '2-digit', minute: '2-digit'});

function ecfAt(date, lagMin) {
  const t = new Date(date.getTime() - lagMin * 60000);
  const pv = satellite.propagate(satrec, t);
  if (!pv || !pv.position) return null;
  return satellite.eciToEcf(pv.position, satellite.gstime(date));
}
function cart(date, lagMin) {
  const e = ecfAt(date, lagMin);
  return e ? new Cesium.Cartesian3(e.x * 1000, e.y * 1000, e.z * 1000) : undefined;
}
function elevation(date) {
  const e = ecfAt(date, 0);
  return e ? satellite.ecfToLookAngles(observer, e).elevation / deg : -90;
}
const visibleAt = date => elevation(date) >= MIN_EL;

function nodeBy(svc) { return (S && S.nodes || []).find(n => n.service === svc); }
function severity(node) {
  if (!node) return 'none';
  if (node.container !== 'running') return 'off';
  if (node.banned) return 'bad';
  const st = node.workloads.map(w => w.status);
  if (st.some(s => s === 'banned' || s === 'revoked_window')) return 'bad';
  if (st.some(s => s === 'stale')) return 'warn';
  if (st.some(s => s === 'valid')) return 'ok';
  if (st.length) return 'off';
  return 'none';
}
function headColor() {
  const up = S && (S.head || {})['nestedA-server'] === 'running';
  if (!up) return COLOR.off;
  const n = nodeBy('nestedA-agent');
  return n ? COLOR[severity(n)] : '#9d93f0';
}
const cc = css => Cesium.Color.fromCssColorString(css);

Cesium.Ion.defaultAccessToken = '';
const viewer = new Cesium.Viewer('globe', {
  baseLayer: Cesium.ImageryLayer.fromProviderAsync(
    Cesium.TileMapServiceImageryProvider.fromUrl(Cesium.buildModuleUrl('Assets/Textures/NaturalEarthII'))),
  baseLayerPicker: false, geocoder: false, homeButton: false, sceneModePicker: false,
  navigationHelpButton: false, infoBox: false, fullscreenButton: false,
  animation: true, timeline: true
});
viewer.scene.globe.enableLighting = true;
viewer.camera.setView({destination: Cesium.Cartesian3.fromDegrees(121, 18, 9000000)});

function setupClock() {
  const now = Cesium.JulianDate.now();
  const clock = viewer.clock;
  clock.startTime = Cesium.JulianDate.addHours(now, -12, new Cesium.JulianDate());
  clock.stopTime = Cesium.JulianDate.addHours(now, 24, new Cesium.JulianDate());
  clock.currentTime = now.clone();
  clock.clockRange = Cesium.ClockRange.UNBOUNDED;
  clock.multiplier = 60;
  clock.shouldAnimate = true;
  viewer.timeline.zoomTo(clock.startTime, clock.stopTime);
}
const simDate = t => Cesium.JulianDate.toDate(t || viewer.clock.currentTime);

function buildScene() {
  const gsPos = Cesium.Cartesian3.fromDegrees(GS.lon, GS.lat, 0);
  const ER = 6371, H = 560;
  const lam = Math.acos(ER * Math.cos(MIN_EL * deg) / (ER + H)) - MIN_EL * deg;
  const footprint = lam * ER * 1000;

  viewer.entities.add({
    id: 'gs', position: gsPos,
    point: {pixelSize: 11, color: cc('#5dcaa5'), outlineColor: Cesium.Color.WHITE, outlineWidth: 2, disableDepthTestDistance: Number.POSITIVE_INFINITY},
    label: {text: '地面站 root-server', font: '14px sans-serif', pixelOffset: new Cesium.Cartesian2(0, 22),
      fillColor: Cesium.Color.WHITE, disableDepthTestDistance: Number.POSITIVE_INFINITY, showBackground: true, backgroundColor: cc('rgba(16,28,49,0.75)')}
  });
  viewer.entities.add({
    id: 'gs-area', position: gsPos,
    ellipse: {semiMajorAxis: footprint, semiMinorAxis: footprint, height: 0,
      material: cc('rgba(93,202,165,0.16)'), outline: true, outlineColor: cc('rgba(93,202,165,0.7)')}
  });

  viewer.entities.add({
    id: 'orbit',
    polyline: {
      width: 1.2, material: cc('rgba(255,255,255,0.45)'),
      positions: new Cesium.CallbackProperty(t => {
        const d = simDate(t), pts = [];
        for (let m = -50; m <= 50; m += 1) {
          const p = cart(d, -m);
          if (p) pts.push(p);
        }
        return pts;
      }, false)
    }
  });

  viewer.entities.add({
    id: 'nestedA-agent',
    position: new Cesium.CallbackProperty(t => cart(simDate(t), 0), false),
    point: {pixelSize: 17, color: new Cesium.CallbackProperty(() => cc(headColor()), false),
      outlineColor: cc('#cecbf6'), outlineWidth: 3, disableDepthTestDistance: Number.POSITIVE_INFINITY},
    label: {text: '頭節點 nestedA-server', font: '14px sans-serif', pixelOffset: new Cesium.Cartesian2(0, -24),
      fillColor: Cesium.Color.WHITE, disableDepthTestDistance: Number.POSITIVE_INFINITY, showBackground: true, backgroundColor: cc('rgba(60,52,137,0.8)')}
  });

  viewer.entities.add({
    id: 'gs-link',
    polyline: {
      width: 2.5,
      show: new Cesium.CallbackProperty(t => visibleAt(simDate(t)), false),
      positions: new Cesium.CallbackProperty(t => {
        const p = cart(simDate(t), 0);
        return p ? [gsPos, p] : [];
      }, false),
      material: new Cesium.PolylineDashMaterialProperty({
        color: new Cesium.CallbackProperty(() => {
          const up = S && (S.ground || {})['root-server'] === 'running' && (S.head || {})['nestedA-server'] === 'running';
          return cc(up ? '#5dcaa5' : '#888780');
        }, false),
        dashLength: 14
      })
    }
  });
}

let satsBuilt = '';
function buildSats() {
  const sats = (S.nodes || []).filter(n => n.service !== 'nestedA-agent').map(n => n.service);
  const key = sats.join(',');
  if (key === satsBuilt || !satrec) return;
  for (const id of satsBuilt.split(',').filter(Boolean)) {
    viewer.entities.removeById(id);
    viewer.entities.removeById('lk-' + id);
  }
  satsBuilt = key;
  sats.forEach((svc, i) => {
    const lag = (SAT_OFFSETS[i] ?? (i + 1)) * SPACING_MIN;
    const pos = t => cart(simDate(t), lag);
    viewer.entities.add({
      id: 'lk-' + svc,
      polyline: {
        width: 1.5,
        positions: new Cesium.CallbackProperty(t => {
          const a = cart(simDate(t), 0), b = pos(t);
          return a && b ? [a, b] : [];
        }, false),
        material: new Cesium.ColorMaterialProperty(new Cesium.CallbackProperty(() => {
          const n = nodeBy(svc);
          if (!n || n.container !== 'running' || n.banned) return cc('rgba(136,135,128,0.5)');
          return severity(n) === 'bad' ? cc('#e24b4a') : cc('rgba(127,168,216,0.85)');
        }, false))
      }
    });
    viewer.entities.add({
      id: svc,
      position: new Cesium.CallbackProperty(pos, false),
      point: {pixelSize: 12, color: new Cesium.CallbackProperty(() => cc(COLOR[severity(nodeBy(svc))]), false),
        outlineColor: cc('#0b1424'), outlineWidth: 2, disableDepthTestDistance: Number.POSITIVE_INFINITY},
      label: {text: svc, font: '13px sans-serif', pixelOffset: new Cesium.Cartesian2(0, -18),
        fillColor: Cesium.Color.WHITE, disableDepthTestDistance: Number.POSITIVE_INFINITY, showBackground: true, backgroundColor: cc('rgba(16,28,49,0.7)')}
    });
  });
}

viewer.selectedEntityChanged.addEventListener(e => {
  if (!e) return;
  const id = e.id;
  if (id === 'nestedA-agent' || (S && nodeBy(id))) { selected = id; renderPanel(); }
});

function findEdge(from, wantVisible, maxMin) {
  let t = from.getTime();
  const end = t + maxMin * 60000;
  while (t < end) {
    t += 30000;
    if (visibleAt(new Date(t)) === wantVisible) {
      let lo = t - 30000, hi = t;
      while (hi - lo > 1000) {
        const mid = (lo + hi) / 2;
        if (visibleAt(new Date(mid)) === wantVisible) hi = mid; else lo = mid;
      }
      return new Date(hi);
    }
  }
  return null;
}
let passCache = {key: 0};
function updatePass() {
  if (!satrec) return;
  const d = simDate();
  const el = elevation(d);
  const el_ = document.getElementById('pass');
  if (el >= MIN_EL) {
    const los = findEdge(d, false, 30);
    el_.innerHTML = `<b>頭節點在地面站上空</b>　仰角 ${el.toFixed(0)}°，約 ${los ? fmt((los - d) / 1000) : '—'} 後離開（模擬時間 ${hhmm(d)}）`;
    return;
  }
  if (!passCache.aos || d >= passCache.aos || d.getTime() < passCache.key) {
    const aos = findEdge(d, true, 24 * 60);
    const los = aos ? findEdge(aos, false, 30) : null;
    passCache = {key: d.getTime(), aos, los};
  }
  const {aos, los} = passCache;
  el_.innerHTML = aos
    ? `<b>星地斷線中</b>　下次過境 ${hhmm(aos)}（${fmt((aos - d) / 1000)} 後），持續約 ${los ? Math.round((los - aos) / 60000) : '—'} 分鐘（模擬時間 ${hhmm(d)}）`
    : '<b>星地斷線中</b>　24 小時內沒有過境';
}

function containerPill(st) {
  const cls = st === 'running' ? 'p-ok' : (st === '未建立' ? 'p-off' : 'p-bad');
  return `<span class="pill ${cls}">${esc(st || '未知')}</span>`;
}
function renderPanel() {
  const p = document.getElementById('panel');
  if (!selected || !S) { return; }
  const head = S.head || {};
  const n = nodeBy(selected);
  if (!n) {
    p.innerHTML = `<h2>頭節點衛星</h2>
      <div class="row" style="margin:8px 0">nestedA-server ${containerPill(head['nestedA-server'])}</div>
      <div class="row">root-agent ${containerPill(head['root-agent'])}</div>
      <div class="empty" style="margin-top:8px">頭節點沒有啟動自己的 agent（nestedA-agent），所以沒有 workload。</div>`;
    return;
  }
  const agent = n.banned ? '<span class="pill p-bad">agent 已封鎖</span>'
    : n.attested ? '<span class="pill p-ok">agent 已認證</span>' : '<span class="pill p-off">agent 未認證</span>';
  const extra = n.service === 'nestedA-agent'
    ? `<div class="row" style="margin-bottom:4px">nestedA-server ${containerPill(head['nestedA-server'])} root-agent ${containerPill(head['root-agent'])}</div>` : '';
  const wls = n.workloads.length ? n.workloads.map(w => {
    const [label, cls, prefix] = STATUS[w.status] || ['未知', 'p-off', ''];
    const revoked = w.status && w.status.startsWith('revoked');
    return `<div class="wl ${revoked ? 'rev' : ''}">
      <div class="row" style="justify-content:space-between">
        <span class="path">${esc(w.path)}</span>
        ${revoked ? '' : `<button onclick="revoke('${esc(w.id)}','${esc(w.path)}')">撤銷</button>`}
      </div>
      <div class="row" style="margin-top:4px"><span class="pill ${cls}">${label}</span>
        ${prefix && w.last_expiry ? `<span class="cd meta" data-exp="${w.last_expiry}" data-prefix="${prefix}"></span>` : ''}</div>
      <div class="meta">uid ${esc(w.uid ?? '-')} · entry ${esc(w.id)}${w.fetch_error && w.status !== 'valid' && !revoked ? ' · ' + esc(w.fetch_error) : ''}</div>
    </div>`;
  }).join('') : '<div class="empty">這顆衛星尚未有 workload 註冊項目</div>';
  p.innerHTML = `
    <div class="row" style="justify-content:space-between;margin-bottom:8px">
      <h2>${esc(n.service === 'nestedA-agent' ? '頭節點（nestedA-agent）' : n.service)}</h2>
      ${n.banned ? '' : `<button onclick="ban('${esc(n.service)}')">封鎖衛星</button>`}
    </div>
    ${extra}
    <div class="row" style="margin-bottom:6px">容器 ${containerPill(n.container)} ${agent}</div>
    ${wls}`;
  tick();
}
function tick() {
  document.querySelectorAll('[data-exp]').forEach(el => {
    el.textContent = el.dataset.prefix + fmt(+el.dataset.exp - nowS());
  });
}

function render() {
  document.getElementById('updated').textContent = '最後更新 ' + new Date(S.now * 1000).toLocaleTimeString();
  document.getElementById('banner').innerHTML = S.error ? `<div class="banner">${esc(S.error)}</div>` : '';
  buildSats();
  renderPanel();
  document.getElementById('events').innerHTML = (S.events || []).map(e =>
    `<div class="ev ${e.level}"><time>${new Date(e.t * 1000).toLocaleTimeString()}</time><span>${esc(e.msg)}</span></div>`
  ).join('') || '<div class="empty">目前沒有事件</div>';
  updateBadge();
}
let evSeen = 0;
const drawer = () => document.getElementById('drawer');
function latestEv() { return Math.max(0, ...(S && S.events || []).map(e => e.t)); }
function updateBadge() {
  const b = document.getElementById('evbadge');
  if (drawer().classList.contains('open')) evSeen = latestEv();
  const n = (S && S.events || []).filter(e => e.t > evSeen).length;
  b.textContent = n > 99 ? '99+' : n;
  b.style.display = n ? 'inline-block' : 'none';
}
function toggleDrawer(open) {
  const d = drawer();
  open = open ?? !d.classList.contains('open');
  d.classList.toggle('open', open);
  d.setAttribute('aria-hidden', !open);
  document.getElementById('evbtn').classList.toggle('on', open);
  updateBadge();
}
document.getElementById('evbtn').onclick = () => toggleDrawer();
document.getElementById('evclose').onclick = () => toggleDrawer(false);
document.addEventListener('keydown', e => { if (e.key === 'Escape') toggleDrawer(false); });
async function load() {
  try {
    const r = await fetch('/api/state');
    S = await r.json();
    offset = S.now - Date.now() / 1000;
    render();
  } catch (e) {
    document.getElementById('updated').textContent = '無法連線到儀表板後端';
  }
}
async function loadTle() {
  const r = await fetch('/api/tle');
  tle = await r.json();
  satrec = satellite.twoline2satrec(tle.line1, tle.line2);
  const yy = +tle.line1.slice(18, 20);
  const epoch = new Date(Date.UTC(yy < 57 ? 2000 + yy : 1900 + yy, 0, 1) + (parseFloat(tle.line1.slice(20, 32)) - 1) * 86400000);
  const ageDays = (Date.now() - epoch) / 86400000;
  document.getElementById('orbitinfo').innerHTML =
    `頭節點軌道：${esc(tle.name)} 的 TLE（epoch ${epoch.toLocaleDateString()}${ageDays > 7 ? '，<b style="color:var(--warn)">已超過 7 天，建議更新</b>' : ''}）<br>` +
    `sat-1～7：同一軌道，前後間隔 ${SPACING_MIN} 分鐘（依星系規劃推估）<br>` +
    `可見條件：地面站仰角 ≥ ${MIN_EL}°`;
}

function toast(msg) {
  const t = document.getElementById('toast');
  t.textContent = msg; t.style.display = 'block';
  clearTimeout(t._h); t._h = setTimeout(() => t.style.display = 'none', 3500);
}
async function post(url, body) {
  const r = await fetch(url, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
  const d = await r.json();
  toast(d.ok ? '已執行' : '失敗：' + (d.message || ''));
  setTimeout(load, 1500);
}
function revoke(id, path) {
  if (confirm(`確定要撤銷 ${path}？\n會刪除它在 nestedA-server 上的註冊項目。`)) post('/api/revoke', {entry_id: id});
}
function ban(svc) {
  if (confirm(`確定要封鎖 ${svc} 的 agent？\n這顆衛星將無法再取得任何憑證。`)) post('/api/ban', {service: svc});
}

document.querySelectorAll('[data-speed]').forEach(b => b.onclick = () => {
  viewer.clock.multiplier = +b.dataset.speed;
  viewer.clock.shouldAnimate = true;
  document.querySelectorAll('[data-speed]').forEach(x => x.classList.toggle('on', x === b));
});
document.getElementById('now').onclick = () => {
  viewer.clock.currentTime = Cesium.JulianDate.now();
  passCache = {key: 0};
};
const HOME_VIEW = Cesium.Cartesian3.fromDegrees(121, 18, 9000000);
const followBtn = document.getElementById('follow');
function goHome() {
  viewer.trackedEntity = undefined;
  viewer.camera.flyTo({destination: HOME_VIEW, duration: 1.5});
}
viewer.trackedEntityChanged.addEventListener(ent => {
  followBtn.classList.toggle('on', !!ent);
  followBtn.textContent = ent ? '回到原視角' : '跟隨頭節點';
});
followBtn.onclick = () => {
  if (viewer.trackedEntity) goHome();
  else viewer.trackedEntity = viewer.entities.getById('nestedA-agent');
};
viewer.screenSpaceEventHandler.removeInputAction(Cesium.ScreenSpaceEventType.LEFT_DOUBLE_CLICK);
viewer.screenSpaceEventHandler.setInputAction(click => {
  const picked = viewer.scene.pick(click.position);
  const ent = Cesium.defined(picked) && picked.id instanceof Cesium.Entity ? picked.id : null;
  const isSat = ent && (ent.id === 'nestedA-agent' || !!nodeBy(ent.id));
  if (isSat && ent !== viewer.trackedEntity) viewer.trackedEntity = ent;
  else if (viewer.trackedEntity) goHome();
}, Cesium.ScreenSpaceEventType.LEFT_DOUBLE_CLICK);
document.addEventListener('keydown', e => {
  if (e.key === 'Escape' && viewer.trackedEntity) goHome();
});

(async () => {
  setupClock();
  try { await loadTle(); } catch (e) {
    document.getElementById('banner').innerHTML = '<div class="banner">讀取 TLE 失敗，請檢查 dashboard/fs8a.tle</div>';
    return;
  }
  buildScene();
  await load();
  updatePass();
  setInterval(load, 3000);
  setInterval(tick, 1000);
  setInterval(updatePass, 1000);
})();
</script>
</body>
</html>
"""


if __name__ == "__main__":
    threading.Thread(target=loop, daemon=True).start()
    print(f"儀表板已啟動：http://{HOST}:{PORT}  （Ctrl+C 結束）")
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
