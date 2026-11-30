#!/usr/bin/env python3
"""
LEO Nested SPIRE 星地模擬介面

放在 nested-spire/dashboard/app.py，執行：
    python3 dashboard/app.py
再用瀏覽器打開 http://127.0.0.1:8080

只用 Python 標準函式庫，不需要 pip 安裝任何套件。
每隔幾秒向 nestedA-server 查詢註冊項目與 agent，並到每顆衛星以 workload 的 uid
取得 X.509-SVID，整理出每個 workload 的憑證與撤銷狀態。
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
<style>
:root{--bg:#f6f5f1;--card:#fff;--line:#dedcd4;--text:#24231f;--muted:#6f6d66;
--ok:#3b6d11;--ok-bg:#eaf3de;--warn:#854f0b;--warn-bg:#faeeda;--bad:#a32d2d;--bad-bg:#fcebeb;
--off:#5f5e5a;--off-bg:#efeee9}
@media (prefers-color-scheme:dark){:root{--bg:#1b1b19;--card:#262624;--line:#3a3a37;--text:#ecebe6;--muted:#a5a39b;
--ok:#c0dd97;--ok-bg:#27500a;--warn:#fac775;--warn-bg:#633806;--bad:#f7c1c1;--bad-bg:#791f1f;
--off:#d3d1c7;--off-bg:#444441}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,"Noto Sans TC","Microsoft JhengHei",sans-serif;font-size:14px;line-height:1.5}
main{max-width:1320px;margin:0 auto;padding:18px 16px 40px}
h1{font-size:20px;font-weight:600;margin:0}
.top{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:12px}
.muted{color:var(--muted)}
.banner{background:var(--bad-bg);color:var(--bad);padding:10px 14px;border-radius:8px;margin-bottom:12px;white-space:pre-wrap}
.layout{display:grid;grid-template-columns:minmax(0,1fr) 340px;gap:14px;align-items:start}
@media (max-width:900px){.layout{grid-template-columns:1fr}}
.scene{border-radius:12px;overflow:hidden;background:#0b1424;border:1px solid var(--line)}
.scene svg{display:block;width:100%;height:auto}
.scene svg .sat{cursor:pointer}
.bar{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;padding:8px 12px;background:#101c31;color:#c9d4e6;font-size:13px}
.legend{display:flex;gap:12px;flex-wrap:wrap;align-items:center}
.dot{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:5px;vertical-align:-1px}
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
button:hover{border-color:var(--bad);color:var(--bad)}
.bar button{color:#c9d4e6;border-color:#33456a}
.bar button:hover{color:#fff;border-color:#8fa6cc}
.empty{color:var(--muted);font-size:13px;padding:6px 0}
.events{margin-top:18px}
.events h2{font-size:15px;margin:0 0 8px;font-weight:600}
.ev{display:flex;gap:10px;padding:5px 0;border-bottom:1px solid var(--line);font-size:13px}
.ev time{color:var(--muted);font-variant-numeric:tabular-nums;white-space:nowrap}
.ev.error{color:var(--bad)}.ev.warn{color:var(--warn)}
#toast{position:fixed;bottom:16px;right:16px;background:var(--text);color:var(--bg);padding:8px 14px;border-radius:8px;display:none;max-width:360px}
</style>
</head>
<body>
<main>
  <div class="top"><h1>LEO Nested SPIRE 星地模擬</h1><span class="muted" id="updated">載入中……</span></div>
  <div id="banner"></div>
  <div class="layout">
    <div class="scene">
      <svg id="svg" viewBox="0 0 1000 560" role="img" aria-label="地球、地面站與軌道上的衛星">
        <g id="static"></g>
        <line id="gl" stroke-width="2.5" stroke-dasharray="8 8" stroke-linecap="round"/>
        <g id="links"></g>
        <g id="sats"></g>
      </svg>
      <div class="bar">
        <span id="gl-status">星地鏈路：—</span>
        <span class="legend">
          <span><span class="dot" style="background:#97c459"></span>憑證有效</span>
          <span><span class="dot" style="background:#ef9f27"></span>連線中斷・仍有效</span>
          <span><span class="dot" style="background:#e24b4a"></span>撤銷空窗期／封鎖</span>
          <span><span class="dot" style="background:#888780"></span>離線／已失效</span>
        </span>
        <button id="pause">暫停軌道</button>
      </div>
    </div>
    <aside class="panel" id="panel"><div class="empty">點選一顆衛星查看它的 workload 與憑證狀態</div></aside>
  </div>
  <section class="events"><h2>事件紀錄</h2><div id="events"></div></section>
</main>
<div id="toast"></div>
<script>
const CX = 500, CY = 1150, R = 1000, RE = 700;
const GS = {x: 500, y: CY - RE};
const SPACING = 6, DEG_PER_SEC = 2.4, VIS = 18, EDGE = 32;
const COLOR = {ok: '#97c459', warn: '#ef9f27', bad: '#e24b4a', off: '#888780', none: '#85b7eb'};
const STATUS = {
  valid: ['有效', 'p-ok', '到期還有 '],
  stale: ['連線中斷・憑證仍有效', 'p-warn', '使用中的憑證還有 '],
  revoked_window: ['已撤銷・空窗期', 'p-bad', '撤銷後仍可使用 '],
  revoked_expired: ['已撤銷・已失效', 'p-off', ''],
  banned: ['agent 已封鎖', 'p-bad', ''],
  unavailable: ['無法取得', 'p-off', '']
};
let S = null, offset = 0, selected = 'nestedA-agent';
let simT = 0, lastTs = null, paused = false, layoutKey = '';
let satList = [];

const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const nowS = () => Date.now() / 1000 + offset;
const rad = d => d * Math.PI / 180;
const at = (deg, r = R) => ({x: CX + r * Math.sin(rad(deg)), y: CY - r * Math.cos(rad(deg))});

function fmt(sec) {
  if (sec <= 0) return '0 秒';
  sec = Math.floor(sec);
  const h = Math.floor(sec / 3600), m = Math.floor(sec % 3600 / 60), s = sec % 60;
  return (h ? h + ' 時 ' : '') + (h || m ? m + ' 分 ' : '') + s + ' 秒';
}

function buildStatic() {
  let stars = '';
  let seed = 7;
  const rnd = () => (seed = (seed * 9301 + 49297) % 233280) / 233280;
  for (let i = 0; i < 90; i++) {
    const x = rnd() * 1000, y = rnd() * 420, r = rnd() * 1.2 + 0.3;
    stars += `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="${r.toFixed(2)}" fill="#ffffff" opacity="${(0.25 + rnd() * 0.5).toFixed(2)}"/>`;
  }
  const L = at(-VIS), Rr = at(VIS);
  document.getElementById('static').innerHTML = `
    ${stars}
    <polygon points="${GS.x},${GS.y} ${L.x.toFixed(1)},${L.y.toFixed(1)} ${Rr.x.toFixed(1)},${Rr.y.toFixed(1)}" fill="#5dcaa5" opacity="0.05"/>
    <circle cx="${CX}" cy="${CY}" r="${R}" fill="none" stroke="#ffffff" stroke-opacity="0.14" stroke-dasharray="3 7"/>
    <circle cx="${CX}" cy="${CY}" r="${RE + 8}" fill="none" stroke="#4a90c8" stroke-opacity="0.35" stroke-width="10"/>
    <circle cx="${CX}" cy="${CY}" r="${RE}" fill="#17406a"/>
    <path d="M300 520 Q360 480 430 500 T560 492 Q620 470 700 510 L700 560 L300 560 Z" fill="#2a6b4f" opacity="0.55"/>
    <g id="gs">
      <rect x="${GS.x - 3}" y="${GS.y - 18}" width="6" height="18" fill="#c9d4e6"/>
      <path d="M${GS.x - 16} ${GS.y - 30} Q${GS.x} ${GS.y - 8} ${GS.x + 16} ${GS.y - 30}" fill="none" stroke="#c9d4e6" stroke-width="3"/>
      <circle id="gs-dot" cx="${GS.x}" cy="${GS.y + 2}" r="5"/>
    </g>
    <text x="${GS.x}" y="${GS.y + 30}" fill="#e6edf7" font-size="15" text-anchor="middle" font-weight="600">地面站</text>
    <text x="${GS.x}" y="${GS.y + 50}" fill="#9fb3d1" font-size="13" text-anchor="middle">root-server</text>
    <text x="22" y="30" fill="#9fb3d1" font-size="13">綠色扇形＝地面站可見範圍（示意）</text>`;
}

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

function nodeBy(svc) { return (S && S.nodes || []).find(n => n.service === svc); }

function buildSats() {
  const sats = (S.nodes || []).filter(n => n.service !== 'nestedA-agent').map(n => n.service);
  const half = Math.floor(sats.length / 2);
  satList = sats.map((svc, i) => {
    let k = i - half;
    if (k >= 0) k += 1;
    return {svc, off: k * SPACING};
  });
  const key = sats.join(',');
  if (key === layoutKey) return;
  layoutKey = key;
  const linkHtml = satList.map(s => `<path id="lk-${s.svc}" fill="none" stroke-width="1.6"/>`).join('');
  document.getElementById('links').innerHTML = linkHtml;
  const satHtml = satList.map(s => `
    <g class="sat" id="sg-${s.svc}" onclick="select('${s.svc}')">
      <circle id="ring-${s.svc}" r="19" fill="none" stroke="#ffffff" stroke-width="2" opacity="0"/>
      <rect x="-27" y="-4" width="12" height="8" fill="#6c86b3"/>
      <rect x="15" y="-4" width="12" height="8" fill="#6c86b3"/>
      <circle id="body-${s.svc}" r="12" stroke="#0b1424" stroke-width="2"/>
      <text y="-24" fill="#e6edf7" font-size="13" text-anchor="middle">${esc(s.svc)}</text>
    </g>`).join('') + `
    <g class="sat" id="sg-head" onclick="select('nestedA-agent')">
      <circle id="ring-head" r="27" fill="none" stroke="#ffffff" stroke-width="2" opacity="0"/>
      <rect x="-42" y="-6" width="18" height="12" fill="#8b7fe0"/>
      <rect x="24" y="-6" width="18" height="12" fill="#8b7fe0"/>
      <rect x="-18" y="-18" width="36" height="36" rx="6" id="body-head" stroke="#cecbf6" stroke-width="2.5"/>
      <text y="-30" fill="#e6edf7" font-size="14" text-anchor="middle" font-weight="600">頭節點</text>
      <text y="-46" fill="#b9b3f0" font-size="12" text-anchor="middle">nestedA-server</text>
    </g>`;
  document.getElementById('sats').innerHTML = satHtml;
}

function paintStatus() {
  if (!S) return;
  for (const s of satList) {
    const n = nodeBy(s.svc), sev = severity(n);
    const body = document.getElementById('body-' + s.svc);
    const link = document.getElementById('lk-' + s.svc);
    if (body) body.setAttribute('fill', COLOR[sev]);
    if (link) {
      const linkColor = n && n.container === 'running' && !n.banned ? (sev === 'bad' ? COLOR.bad : '#7fa8d8') : '#55606f';
      link.setAttribute('stroke', linkColor);
      link.setAttribute('stroke-opacity', n && n.container === 'running' ? '0.8' : '0.35');
      link.setAttribute('stroke-dasharray', n && n.container === 'running' && !n.banned ? '' : '4 6');
    }
    const ring = document.getElementById('ring-' + s.svc);
    if (ring) ring.setAttribute('opacity', selected === s.svc ? '1' : '0');
  }
  const head = S.head || {};
  const hb = document.getElementById('body-head');
  const headNode = nodeBy('nestedA-agent');
  if (hb) hb.setAttribute('fill', head['nestedA-server'] === 'running' ? (headNode ? COLOR[severity(headNode)] : '#534ab7') : COLOR.off);
  const hr = document.getElementById('ring-head');
  if (hr) hr.setAttribute('opacity', selected === 'nestedA-agent' ? '1' : '0');
  const gsUp = (S.ground || {})['root-server'] === 'running';
  document.getElementById('gs-dot').setAttribute('fill', gsUp ? COLOR.ok : COLOR.off);
}

function frame(ts) {
  if (lastTs !== null && !paused) simT += (ts - lastTs) / 1000;
  lastTs = ts;
  const offs = satList.map(s => s.off).concat([0]);
  const lo = -(EDGE + Math.max(...offs)), hi = EDGE - Math.min(...offs);
  const range = hi - lo;
  const g = lo + ((((simT * DEG_PER_SEC) - lo) % range) + range) % range;
  const hp = at(g);
  const hg = document.getElementById('sg-head');
  if (hg) hg.setAttribute('transform', `translate(${hp.x.toFixed(1)},${hp.y.toFixed(1)})`);
  for (const s of satList) {
    const p = at(g + s.off);
    const el = document.getElementById('sg-' + s.svc);
    if (el) el.setAttribute('transform', `translate(${p.x.toFixed(1)},${p.y.toFixed(1)})`);
    const lk = document.getElementById('lk-' + s.svc);
    if (lk) {
      const c = at(g + s.off / 2, R - 34 - Math.abs(s.off) * 2.2);
      lk.setAttribute('d', `M${hp.x.toFixed(1)} ${hp.y.toFixed(1)} Q${c.x.toFixed(1)} ${c.y.toFixed(1)} ${p.x.toFixed(1)} ${p.y.toFixed(1)}`);
    }
  }
  const visible = Math.abs(g) < VIS;
  const gl = document.getElementById('gl');
  const up = S && (S.ground || {})['root-server'] === 'running' && (S.head || {})['nestedA-server'] === 'running';
  if (visible) {
    gl.setAttribute('x1', GS.x); gl.setAttribute('y1', GS.y - 30);
    gl.setAttribute('x2', hp.x.toFixed(1)); gl.setAttribute('y2', (hp.y + 20).toFixed(1));
    gl.setAttribute('stroke', up ? '#5dcaa5' : '#888780');
    gl.setAttribute('stroke-dashoffset', (-simT * 40).toFixed(1));
    gl.setAttribute('opacity', '1');
  } else {
    gl.setAttribute('opacity', '0');
  }
  document.getElementById('gl-status').textContent =
    '星地鏈路（示意）：' + (visible ? (up ? '頭節點在可見範圍，連線中' : '在可見範圍，但元件未運作') : '頭節點不在可見範圍');
  requestAnimationFrame(frame);
}

function containerPill(st) {
  const cls = st === 'running' ? 'p-ok' : (st === '未建立' ? 'p-off' : 'p-bad');
  return `<span class="pill ${cls}">${esc(st || '未知')}</span>`;
}

function renderPanel() {
  const p = document.getElementById('panel');
  const n = nodeBy(selected);
  if (!n) {
    const head = (S && S.head) || {};
    p.innerHTML = selected === 'nestedA-agent'
      ? `<h2>頭節點衛星</h2><div class="row" style="margin:8px 0">nestedA-server ${containerPill(head['nestedA-server'])}</div>
         <div class="row">root-agent ${containerPill(head['root-agent'])}</div>
         <div class="empty" style="margin-top:8px">頭節點沒有自己的 agent（nestedA-agent），所以沒有 workload。</div>`
      : '<div class="empty">點選一顆衛星查看它的 workload 與憑證狀態</div>';
    return;
  }
  const head = S.head || {};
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

function select(svc) { selected = svc; paintStatus(); renderPanel(); }

function tick() {
  document.querySelectorAll('[data-exp]').forEach(el => {
    el.textContent = el.dataset.prefix + fmt(+el.dataset.exp - nowS());
  });
}

function render() {
  document.getElementById('updated').textContent = '最後更新 ' + new Date(S.now * 1000).toLocaleTimeString();
  document.getElementById('banner').innerHTML = S.error ? `<div class="banner">${esc(S.error)}</div>` : '';
  buildSats();
  paintStatus();
  renderPanel();
  document.getElementById('events').innerHTML = (S.events || []).map(e =>
    `<div class="ev ${e.level}"><time>${new Date(e.t * 1000).toLocaleTimeString()}</time><span>${esc(e.msg)}</span></div>`
  ).join('') || '<div class="empty">目前沒有事件</div>';
}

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
document.getElementById('pause').onclick = e => {
  paused = !paused;
  e.target.textContent = paused ? '繼續軌道' : '暫停軌道';
};
buildStatic();
requestAnimationFrame(frame);
load();
setInterval(load, 3000);
setInterval(tick, 1000);
</script>
</body>
</html>
"""


if __name__ == "__main__":
    threading.Thread(target=loop, daemon=True).start()
    print(f"儀表板已啟動：http://{HOST}:{PORT}  （Ctrl+C 結束）")
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
