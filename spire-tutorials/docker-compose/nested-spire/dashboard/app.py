#!/usr/bin/env python3
"""
LEO Nested SPIRE 憑證監控儀表板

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
<title>LEO 憑證監控</title>
<style>
:root{--bg:#f6f5f1;--card:#fff;--line:#dedcd4;--text:#24231f;--muted:#6f6d66;
--ok:#3b6d11;--ok-bg:#eaf3de;--warn:#854f0b;--warn-bg:#faeeda;--bad:#a32d2d;--bad-bg:#fcebeb;
--off:#5f5e5a;--off-bg:#efeee9;--accent:#534ab7;--accent-bg:#eeedfe;--ground:#0f6e56;--ground-bg:#e1f5ee}
@media (prefers-color-scheme:dark){:root{--bg:#1b1b19;--card:#262624;--line:#3a3a37;--text:#ecebe6;--muted:#a5a39b;
--ok:#c0dd97;--ok-bg:#27500a;--warn:#fac775;--warn-bg:#633806;--bad:#f7c1c1;--bad-bg:#791f1f;
--off:#d3d1c7;--off-bg:#444441;--accent:#cecbf6;--accent-bg:#3c3489;--ground:#9fe1cb;--ground-bg:#085041}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,"Noto Sans TC","Microsoft JhengHei",sans-serif;font-size:14px;line-height:1.5}
main{max-width:1200px;margin:0 auto;padding:20px 16px 40px}
h1{font-size:20px;font-weight:600;margin:0}
.top{display:flex;justify-content:space-between;align-items:baseline;flex-wrap:wrap;gap:8px;margin-bottom:16px}
.muted{color:var(--muted)}
.banner{background:var(--bad-bg);color:var(--bad);padding:10px 14px;border-radius:8px;margin-bottom:16px;white-space:pre-wrap}
.topo{display:flex;align-items:stretch;gap:0;flex-wrap:wrap;margin-bottom:20px}
.tnode{flex:1;min-width:240px;border-radius:12px;padding:12px 16px;border:1px solid var(--line)}
.tnode.ground{background:var(--ground-bg);color:var(--ground)}
.tnode.head{background:var(--accent-bg);color:var(--accent)}
.tnode h2{font-size:15px;margin:0 0 6px;font-weight:600}
.link{display:flex;align-items:center;justify-content:center;padding:0 14px;color:var(--muted);font-size:12px;min-width:120px}
.link span{border-top:2px dashed var(--line);padding-top:4px}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.pill{display:inline-block;padding:1px 9px;border-radius:999px;font-size:12px;white-space:nowrap}
.p-ok{background:var(--ok-bg);color:var(--ok)}.p-warn{background:var(--warn-bg);color:var(--warn)}
.p-bad{background:var(--bad-bg);color:var(--bad)}.p-off{background:var(--off-bg);color:var(--off)}
.legend{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:12px;font-size:12px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(320px,1fr));gap:14px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px}
.card.dead{opacity:.6}
.card h3{font-size:16px;margin:0;font-weight:600}
.chead{display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:10px}
.wl{border-top:1px solid var(--line);padding:9px 0 3px}
.wl .path{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:13px;word-break:break-all}
.wl .meta{font-size:12px;color:var(--muted);margin-top:2px}
.cd{font-variant-numeric:tabular-nums}
.wl.rev .path{text-decoration:line-through;color:var(--muted)}
button{font:inherit;font-size:12px;padding:3px 10px;border-radius:6px;border:1px solid var(--line);background:transparent;color:var(--text);cursor:pointer}
button:hover{border-color:var(--bad);color:var(--bad)}
.empty{color:var(--muted);font-size:13px;padding:6px 0}
.events{margin-top:24px}
.events h2{font-size:15px;margin:0 0 8px;font-weight:600}
.ev{display:flex;gap:10px;padding:5px 0;border-bottom:1px solid var(--line);font-size:13px}
.ev time{color:var(--muted);font-variant-numeric:tabular-nums;white-space:nowrap}
.ev.error{color:var(--bad)}.ev.warn{color:var(--warn)}
#toast{position:fixed;bottom:16px;right:16px;background:var(--text);color:var(--bg);padding:8px 14px;border-radius:8px;display:none;max-width:360px}
</style>
</head>
<body>
<main>
  <div class="top"><h1>LEO Nested SPIRE 憑證監控</h1><span class="muted" id="updated">載入中……</span></div>
  <div id="banner"></div>
  <div class="topo" id="topo"></div>
  <div class="legend">
    <span class="pill p-ok">有效</span>
    <span class="pill p-warn">連線中斷・憑證仍有效</span>
    <span class="pill p-bad">已撤銷・空窗期</span>
    <span class="pill p-off">已撤銷・已失效</span>
    <span class="pill p-bad">agent 已封鎖</span>
    <span class="pill p-off">無法取得</span>
  </div>
  <div class="grid" id="grid"></div>
  <section class="events"><h2>事件紀錄</h2><div id="events"></div></section>
</main>
<div id="toast"></div>
<script>
let S = null, offset = 0;
const STATUS = {
  valid: ['有效', 'p-ok', '到期還有 '],
  stale: ['連線中斷・憑證仍有效', 'p-warn', '使用中的憑證還有 '],
  revoked_window: ['已撤銷・空窗期', 'p-bad', '撤銷後仍可使用 '],
  revoked_expired: ['已撤銷・已失效', 'p-off', ''],
  banned: ['agent 已封鎖', 'p-bad', ''],
  unavailable: ['無法取得', 'p-off', '']
};
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const nowS = () => Date.now() / 1000 + offset;
function fmt(sec) {
  if (sec <= 0) return '0 秒';
  sec = Math.floor(sec);
  const h = Math.floor(sec / 3600), m = Math.floor(sec % 3600 / 60), s = sec % 60;
  return (h ? h + ' 時 ' : '') + (h || m ? m + ' 分 ' : '') + s + ' 秒';
}
function containerPill(st) {
  const cls = st === 'running' ? 'p-ok' : (st === '未建立' ? 'p-off' : 'p-bad');
  return `<span class="pill ${cls}">${esc(st || '未知')}</span>`;
}
function render() {
  document.getElementById('updated').textContent = '最後更新 ' + new Date(S.now * 1000).toLocaleTimeString();
  document.getElementById('banner').innerHTML = S.error ? `<div class="banner">${esc(S.error)}</div>` : '';
  const g = S.ground || {}, h = S.head || {};
  document.getElementById('topo').innerHTML = `
    <div class="tnode ground"><h2>地面控制中心</h2><div class="row">root-server ${containerPill(g['root-server'])}</div></div>
    <div class="link"><span>星地鏈路</span></div>
    <div class="tnode head"><h2>頭節點衛星</h2>
      <div class="row">nestedA-server ${containerPill(h['nestedA-server'])}</div>
      <div class="row" style="margin-top:4px">root-agent ${containerPill(h['root-agent'])}</div></div>
    <div class="link"><span>星間鏈路</span></div>`;
  document.getElementById('grid').innerHTML = (S.nodes || []).map(n => {
    const agent = n.banned ? '<span class="pill p-bad">已封鎖</span>'
      : n.attested ? '<span class="pill p-ok">agent 已認證</span>' : '<span class="pill p-off">agent 未認證</span>';
    const wls = n.workloads.length ? n.workloads.map(w => {
      const [label, cls, prefix] = STATUS[w.status] || ['未知', 'p-off', ''];
      const showCd = prefix && w.last_expiry;
      const revoked = w.status && w.status.startsWith('revoked');
      return `<div class="wl ${revoked ? 'rev' : ''}">
        <div class="row" style="justify-content:space-between">
          <span class="path">${esc(w.path)}</span>
          ${revoked ? '' : `<button onclick="revoke('${esc(w.id)}','${esc(w.path)}')">撤銷</button>`}
        </div>
        <div class="row" style="margin-top:4px"><span class="pill ${cls}">${label}</span>
          ${showCd ? `<span class="cd meta" data-exp="${w.last_expiry}" data-prefix="${prefix}"></span>` : ''}</div>
        <div class="meta">uid ${esc(w.uid ?? '-')} · entry ${esc(w.id)}${w.fetch_error && w.status !== 'valid' && !revoked ? ' · ' + esc(w.fetch_error) : ''}</div>
      </div>`;
    }).join('') : '<div class="empty">尚未有 workload 註冊項目</div>';
    return `<div class="card ${n.container !== 'running' ? 'dead' : ''}">
      <div class="chead"><h3>${esc(n.label)}</h3>
        ${n.banned ? '' : `<button onclick="ban('${esc(n.service)}')">封鎖衛星</button>`}</div>
      <div class="row" style="margin-bottom:6px">${containerPill(n.container)} ${agent}</div>
      ${wls}</div>`;
  }).join('');
  document.getElementById('events').innerHTML = (S.events || []).map(e =>
    `<div class="ev ${e.level}"><time>${new Date(e.t * 1000).toLocaleTimeString()}</time><span>${esc(e.msg)}</span></div>`
  ).join('') || '<div class="empty">目前沒有事件</div>';
  tick();
}
function tick() {
  document.querySelectorAll('[data-exp]').forEach(el => {
    el.textContent = el.dataset.prefix + fmt(+el.dataset.exp - nowS());
  });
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
