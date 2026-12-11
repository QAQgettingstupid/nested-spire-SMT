#!/usr/bin/env python3
"""
LEO Nested SPIRE 星地模擬介面：SMT 撤銷樹版

後端程式，和網頁 index-smt.html 放在 nested-spire/dashboard/。nested-spire_30x/dashboard/ 是逐位元組相同的
複本：兩份部署的差異只來自執行環境（資料夾名稱＝compose 專案名稱、.env、compose 網路的 bridge 名稱）。執行：
    python3 dashboard/app-smt.py
埠號跟著執行中部署的 profile（.env 的 TIME_SCALE）走，和資料夾無關（對照表 PROFILE_PORTS）：
    real（原速）    http://127.0.0.1:8080
    x30（30 倍速）  http://127.0.0.1:8081
讀不到 .env 或倍率不在表裡時用 8080。兩個資料夾部署了同一個 profile 時，其中一份要用 DASH_PORT 指定別的埠。
不要在 VM 裡的瀏覽器開（VM 沒有 3D 加速），從 Windows 用 SSH 轉發開啟（見 SPIFFE 開機手冊.md）。
這個介面可以執行撤銷，只在 127.0.0.1 開放（DASH_HOST 可改，但請勿對外開放）。

環境變數：
  DASH_PORT   埠號；設定時優先於 profile 的預設埠
  LINK_SIM    off＝啟動後不模擬星地鏈路（跑 test-revocation.py 等測試時用）；預設依軌道模擬
  SIM_EPOCH   模擬時間的起點（epoch 秒）；預設用 .env 的 DEPLOYED_AT，沒有時用儀表板啟動時間

資料來源（每 2 秒更新一次）：
  - 部署版本：set-env.sh <profile> 寫的 .env（PROFILE、TIME_SCALE、DEPLOYED_AT、GIT_COMMIT），
    放在 /api/state 的 profile；網頁的預設倍速＝TIME_SCALE
  - 撤銷樹：Leader 上 smt-manager 的管理介面（docker exec smt-manager admin state）
  - 每顆衛星的狀態：satnode 寫的 telemetry/agentN/agentN.json、agentN-agent.json
    （憑證序號、效期、套用到第幾版 root、撤銷門檻、PoI 是否有效）。每顆衛星只掛載自己的子目錄；
    資料夾以執行中 smt-manager 容器的 /telemetry 掛載來源為準（和儀表板所在資料夾不同時頁面會提示）。
    成員回報的 PoI 會和 Leader 計算的 PoI 比對（smt-manager admin poi），不直接採信
  - SPIRE：nestedA-server 的 agent list（是否認證、是否被封鎖）
  - 容器狀態：docker compose ps；Leader 是否停擺：Leader 的網路空間由 root-agent 容器擁有，
    看 root-agent 容器是否運行、nestedA-server／smt-manager 是否比它早啟動（留在舊網路空間）、
    容器裡的 spire-agent 程式是否在跑（docker top；停擺時頁面提示恢復方法）

過境開始時重啟 root-agent 的 spire-agent（kick）：
  x30 的過境只有 8–16 秒，SPIRE agent 失敗後的重試間隔（最長約 4 分鐘）沒有縮放，會一直錯過過境、
  憑證到期。所以鏈路模擬依軌道、沒有手動切斷時，在進入可見範圍的那一刻（以及按恢復、開啟模擬、
  儀表板啟動時已在過境中）執行 docker kill -s USR1 root-agent：容器的入口程式 agent-supervisor
  只重新啟動容器裡的 spire-agent，讓它立刻同步；容器和網路空間不動，nestedA-server、smt-manager
  不受影響。未同步時同一次過境再試一次。結果在 /api/state 的 linksim.kick 與事件紀錄。
  test-revocation.py 執行中、自動恢復執行中、距上次不到 30 秒、root-agent 沒有 agent-supervisor
  （舊的部署）時不觸發。

畫面上的操作全部交給撤銷程式執行：
  移除身分／撤銷此憑證／重新註冊身分／封鎖衛星／解除封鎖
    -> smt-manager admin（只存在 Leader 容器內的管理介面，和 satctl 相同）
  身分驗證（mTLS + PoI）
    -> satnode -role check（讓衛星立刻用自己的憑證、PoI 連同伴一次）
  星地鏈路模擬（預設開啟：依軌道、照模擬時間）
    -> 依 leader 衛星對地面站的仰角與斜距，用 tc netem 調整 ground_link bridge（br-ground／br-ground30，
       從 compose 網路設定讀出）的延遲、抖動、遺失率；仰角 < 10° 時遺失 LOSS_NOT_VISIBLE（100%）。
       不用 docker 拔線：root-server 一直留在 ground_link 網路上，過境時封包才通得過。
       衛星位置照「模擬時間」＝ sim_epoch + (現在 − sim_epoch) × TIME_SCALE，和憑證效期用同一個倍率，
       所以 x30 下兩次過境之間最長約 21 分鐘（真實時間），遠短於 Leader 憑證效期 96 分鐘。
       軌道用 TLE 的兩體 + J2 傳播（與網頁的 SGP4 相差約 5 秒內）；網頁的時鐘跟著後端的模擬時間走。
       需要 VM 上 /etc/sudoers.d/90-tc-netem：vboxuser ALL=(root) NOPASSWD: /usr/sbin/tc；
       沒有時模擬不會生效（星地鏈路一直是通的），頁面會明確顯示。
       程式結束（Ctrl+C、kill）時會自動清除 netem；鏈路模型的數字在下方 LINK_* 常數。
  星地鏈路切斷／恢復（手動）
    -> 切斷＝netem 遺失 100%（不拔網路）；恢復＝回到依軌道模擬。root-server 不在 ground_link 上時
       （舊版儀表板或測試腳本拔掉後留下的狀態），按恢復會重新接上，這是唯一的 docker network 操作。

只用 Python 標準函式庫。網頁 index-smt.html 每次重新整理都會重新讀取。
leader 衛星的軌道使用 dashboard/fs8a.tle（三行 TLE），不存在時用內建預設值。
"""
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
ROOT = os.path.dirname(HERE)                       # nested-spire 資料夾
PROJECT = os.environ.get("COMPOSE_PROJECT_NAME", os.path.basename(ROOT))
COMPOSE = ["docker", "compose", "-f", os.path.join(ROOT, "docker-compose.yaml")]
TELE = os.path.join(ROOT, "telemetry")
SATS = [f"agent{i}" for i in range(1, 8)]
TRUST_DOMAIN = "example.org"
POLL_SECONDS = 2
STALE_STATUS = 15        # satnode 每 5 秒寫一次狀態，超過這麼久沒寫就視為沒在運行
LEADER_SILENCE = 30      # satnode 超過這麼久沒收到 Leader 的訊息就拒絕所有同伴（fail-closed）
HOST = os.environ.get("DASH_HOST", "127.0.0.1")   # 預設只在本機開放，因為可以執行撤銷
# 預設埠號依部署的 TIME_SCALE（新增 profile 時只改這裡）；DASH_PORT 優先。實際的埠在啟動時由 choose_port() 決定
PROFILE_PORTS = {1: 8080, 30: 8081}
DEFAULT_PORT = 8080
PORT = DEFAULT_PORT
PORT_SOURCE = ""
TLE_FILE = os.path.join(HERE, "fs8a.tle")
INDEX_FILE = os.path.join(HERE, "index-smt.html")
DEFAULT_TLE = (
    "FORMOSAT-8A",
    "1 66666U 25276A   26314.21177990  .00001987  00000-0  16076-3 0  9992",
    "2 66666  97.6527  26.2510 0007883 106.2638 253.9454 15.00872167 51966",
)


def ctr(service):
    """compose 服務名稱 -> 容器名稱（nested-spire-smt-manager-1）。"""
    return f"{PROJECT}-{service}-1"


def wid(sat):
    return f"spiffe://{TRUST_DOMAIN}/nestedA/{sat}/workload"


def load_tle():
    try:
        with open(TLE_FILE, encoding="utf-8") as f:
            lines = [l.rstrip() for l in f if l.strip()]
        l1 = next(l for l in lines if l.startswith("1 "))
        l2 = next(l for l in lines if l.startswith("2 "))
        name = next((l for l in lines if not l.startswith(("1 ", "2 "))), "FORMOSAT-8A")
        return name.lstrip("0 ").strip() or "FORMOSAT-8A", l1, l2
    except (OSError, StopIteration):
        return DEFAULT_TLE


# ===== 小工具 =====
def compose_env():
    """docker-compose.yaml 需要 KEEPER_PROTECT（set-env.sh 寫的 .env 裡有）；沒有 .env 時所有
    docker compose 指令都會失敗，比照 clean-env.sh 給一個暫時值，讓 ps 照樣能用
    （頁面另外會顯示「找不到 .env」）。"""
    env = dict(os.environ)
    if "KEEPER_PROTECT" not in env and not os.path.exists(os.path.join(ROOT, ".env")):
        env["KEEPER_PROTECT"] = "0s"
    return env


def run(args, timeout=20):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout,
                           env=compose_env() if args[:2] == ["docker", "compose"] else None)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return -1, "", "timeout"
    except FileNotFoundError as ex:
        return -1, "", str(ex)


def oneline(*texts):
    return " ".join(" ".join(t.split()) for t in texts if t and t.strip()) or "沒有輸出"


def admin(*args, timeout=60):
    """撤銷程式的管理介面：只存在 Leader 的 smt-manager 容器內。"""
    rc, out, err = run(["docker", "exec", ctr("smt-manager"), "/opt/sat/bin/smt-manager", "admin", *args], timeout)
    data = None
    if out.strip():
        try:
            data = json.loads(out)
        except json.JSONDecodeError:
            pass
    return rc, data, oneline(out if data is None else "", err)


def spire(*args):
    return run(["docker", "exec", ctr("nestedA-server"), "/opt/spire/bin/spire-server", *args])


def ts(s):
    """Go 的 RFC3339 時間（奈秒）-> epoch 秒。"""
    if not s or s.startswith("0001-"):
        return None
    try:
        # Go 會去掉小數秒結尾的 0（1–9 位），Python 3.10 只接受 3 或 6 位：補足或截成剛好 6 位
        s = re.sub(r"\.(\d+)", lambda m: "." + (m.group(1) + "000000")[:6], s.replace("Z", "+00:00"))
        return datetime.fromisoformat(s).timestamp()
    except ValueError:
        return None


def tele_path(name):
    """telemetry/<衛星>/<name>.json（每顆衛星只掛載自己的子目錄）；舊版共用目錄 telemetry/<name>.json 也接受。"""
    new = os.path.join(TELE, "leader" if name == "leader" else name.split("-")[0], name + ".json")
    old = os.path.join(TELE, name + ".json")
    return new if os.path.exists(new) or not os.path.exists(old) else old


def tele(name):
    """satnode 的狀態檔；回傳 (內容, 距今幾秒)。"""
    path = tele_path(name)
    try:
        with open(path) as f:
            t = json.load(f)
    except (OSError, json.JSONDecodeError):
        return None, None
    w = ts(t.get("written"))
    if w is None:
        try:
            w = os.path.getmtime(path)
        except OSError:
            w = None
    return t, (time.time() - w if w else None)


def container_states():
    rc, out, _ = run(COMPOSE + ["ps", "-a", "--format", "json"])
    states = {}
    if rc != 0:
        return states
    out = out.strip()
    try:
        items = json.loads(out) if out.startswith("[") else [json.loads(l) for l in out.splitlines() if l.strip()]
    except json.JSONDecodeError:
        return states
    for it in items:
        states[it.get("Service")] = it.get("State", "")
    return states


def running_system():
    """實際在跑的系統：smt-manager 容器 /telemetry 掛載的來源資料夾，與 compose 的工作目錄。
    兩份 nested-spire（例如 ~/spire 與 ~/work/spire）共用同一個 compose 專案名稱時，
    容器名稱相同，但狀態檔在執行中那一份的資料夾裡。"""
    rc, out, _ = run(["docker", "inspect", "-f",
                      '{{json .Mounts}}|{{index .Config.Labels "com.docker.compose.project.working_dir"}}',
                      ctr("smt-manager")])
    if rc != 0 or "|" not in out:
        return None, None
    mounts, wd = out.strip().split("|", 1)
    try:
        src = next((m.get("Source") for m in json.loads(mounts) if m.get("Destination") == "/telemetry"), None)
    except json.JSONDecodeError:
        src = None
    if src and os.path.basename(src.rstrip("/")) == "leader":
        src = os.path.dirname(src.rstrip("/"))       # telemetry/leader -> telemetry
    return src, (wd or None)


def same_path(a, b):
    return os.path.realpath(a).rstrip("/") == os.path.realpath(b).rstrip("/")


RUN_WD = None   # 執行中系統的 compose 工作目錄（讀它的 .env）


def read_profile():
    """執行中部署的 profile：set-env.sh <profile> 寫的 .env（PROFILE、TIME_SCALE、DEPLOYED_AT、GIT_COMMIT）。
    以執行中系統的資料夾為準，找不到時用儀表板所在的資料夾；都讀不到回傳 None。"""
    for d in [RUN_WD, ROOT]:
        if not d:
            continue
        try:
            with open(os.path.join(d, ".env")) as f:
                kv = dict(l.strip().split("=", 1) for l in f if "=" in l and not l.lstrip().startswith("#"))
        except OSError:
            continue
        if not kv.get("PROFILE"):
            continue
        try:
            scale = float(kv.get("TIME_SCALE", ""))
            scale = int(scale) if scale.is_integer() else scale
        except ValueError:
            scale = None
        try:
            wttl = int(kv.get("WORKLOAD_SVID_TTL", ""))
        except ValueError:
            wttl = None
        return {"name": kv["PROFILE"], "time_scale": scale, "deployed_at": kv.get("DEPLOYED_AT"),
                "git_commit": kv.get("GIT_COMMIT"), "workload_svid_ttl": wttl, "env_file": os.path.join(d, ".env")}
    return None


def use_running_telemetry():
    """把 TELE 指向執行中系統的狀態檔資料夾；和儀表板所在的資料夾不同時回傳說明文字。"""
    global TELE, RUN_WD
    src, wd = running_system()
    if not src:
        return None
    TELE, RUN_WD = src, wd
    mine = os.path.join(ROOT, "telemetry")
    if same_path(src, mine) and (not wd or same_path(wd, ROOT)):
        return None
    return (f"儀表板資料夾與執行中的系統不同：執行中的系統在 {wd or os.path.dirname(src)}，"
            f"儀表板在 {ROOT}。成員狀態改讀 {src}；網頁、鏈路設定仍是儀表板這一份的。")


def profile_port(profile):
    """部署 profile 的預設埠：(埠號, 說明)。"""
    if profile is None:
        return DEFAULT_PORT, "找不到 .env，用預設埠"
    scale = profile.get("time_scale")
    if scale in PROFILE_PORTS:
        name = profile["name"] if profile["name"] == f"x{scale}" else f"{profile['name']}（x{scale}）"
        return PROFILE_PORTS[scale], f"{name} 部署的預設埠"
    return DEFAULT_PORT, f"倍率 x{scale} 沒有對應的埠（PROFILE_PORTS），用預設埠"


def choose_port():
    """啟動時的埠號與來源：DASH_PORT 優先，否則依執行中部署的 .env（先讀執行中系統的資料夾）。"""
    env = os.environ.get("DASH_PORT", "").strip()
    if env:
        return int(env), "DASH_PORT"
    use_running_telemetry()
    return profile_port(read_profile())


def port_hint(profile):
    """儀表板啟動後部署換成另一個 profile 時的提示（埠號不會自己改變）；不需要提示時回傳 None。"""
    if os.environ.get("DASH_PORT", "").strip() or profile is None:
        return None
    want, _ = profile_port(profile)
    if want == PORT:
        return None
    return (f"目前部署是 {profile['name']}，預設埠是 {want}，儀表板仍在 {PORT}，"
            f"重新啟動儀表板後會改用 {want}")


LEADER_SVCS = ("root-agent", "nestedA-server", "smt-manager")
STALE_NETNS = "舊的網路空間"   # leader_problem() 裡「留在舊的網路空間」的固定字串（recover-leader 才能修）
ROOT_AGENT_DOWN = "spire-agent 未運行"   # leader_problem() 裡容器在、spire-agent 沒在跑的固定字串（kick 處理）
SUPERVISOR = "/opt/sat/bin/agent-supervisor"   # root-agent 容器的入口程式（compose 的 entrypoint）


def satctl_cmd(sub):
    """這份部署的 satctl 指令寫法：nested-spire → satctl、nested-spire_30x → satctl_30，其他用 satctl.py＋NESTED_DIR。"""
    name = {"nested-spire": "satctl", "nested-spire_30x": "satctl_30"}.get(PROJECT)
    return f"{name} {sub}" if name else f"NESTED_DIR={RUN_WD or ROOT} python3 {SATCTL} {sub}"


def spire_agent_running():
    """root-agent 容器裡是否有 spire-agent 程式在跑（docker top）；查不到時回傳 None。
    agent-supervisor 自己的命令列也含 spire-agent 路徑，所以只看「以 spire-agent 開頭」的程式。"""
    rc, out, _ = run(["docker", "top", ctr("root-agent"), "-o", "args"])
    if rc != 0:
        return None
    return any(l.strip().startswith("/opt/spire/bin/spire-agent") for l in out.splitlines()[1:])


def has_supervisor():
    """root-agent 容器的入口程式是不是 agent-supervisor（舊的部署直接跑 spire-agent）。"""
    rc, out, _ = run(["docker", "inspect", "-f", "{{json .Config.Entrypoint}}", ctr("root-agent")])
    return rc == 0 and SUPERVISOR in out


def leader_problem():
    """Leader 衛星停擺的原因（正常時回傳 None）。nestedA-server、smt-manager 共用 root-agent 容器的
    網路空間：
    - root-agent 容器結束：它們仍顯示 running 但已經沒有網路
    - root-agent 容器比它們晚啟動（容器重啟過）：它們還留在已經不存在的舊網路空間
    - 容器在、但裡面的 spire-agent 沒在跑（憑證過期或認證失敗後結束）：網路正常，但 nestedA-server
      拿不到地面的中介 CA，仍算停擺；agent-supervisor 每 30 秒、儀表板每次過境開始時會再啟動它"""
    info = {}
    for svc in LEADER_SVCS:
        rc, out, _ = run(["docker", "inspect", "-f", "{{.State.Status}}|{{.State.StartedAt}}", ctr(svc)])
        info[svc] = out.strip().split("|", 1) if rc == 0 and "|" in out else None
    ra = info["root-agent"]
    if ra is None:
        return "Leader 的 root-agent 容器不存在"
    if ra[0] != "running":
        return (f"Leader 的 root-agent 容器已結束（{ra[0]}；共用網路的 nestedA-server、smt-manager 也已斷網），"
                f"所有成員會 fail-closed。星地鏈路通的時候執行 {satctl_cmd('recover-leader')} 恢復")
    for svc in ("nestedA-server", "smt-manager"):
        x = info[svc]
        if x is None or x[0] != "running":
            return f"Leader 的 {svc} 不在運行（{x[0] if x else '不存在'}）。執行 {satctl_cmd('recover-leader')} 恢復"
        if (ts(x[1]) or 0) < (ts(ra[1]) or 0):
            return (f"Leader 的 root-agent 容器重新啟動過，{svc} 還留在{STALE_NETNS}（沒有網路），"
                    f"所有成員會 fail-closed。執行 {satctl_cmd('recover-leader')} 恢復")
    if spire_agent_running() is False:
        return (f"Leader 的 root-agent 容器裡 {ROOT_AGENT_DOWN}（憑證過期或認證失敗），"
                "每 30 秒與每次過境開始時會自動再啟動")
    return None


# ===== Leader 停擺時自動恢復（satctl recover-leader） =====
# 星地鏈路模擬開著（orbit）、沒有手動切斷、鏈路目前可通，而且 leader_problem() 回報停擺時，在背景執行
# satctl recover-leader：root-agent 容器不在運行就重啟它，nestedA-server、smt-manager 只有留在
# 舊網路空間時才重啟，再處理停掉的成員。失敗後至少隔 RECOVER_RETRY 秒才再試（通常就是下一次過境）。
# 只有容器裡的 spire-agent 沒在跑時，交給 agent-supervisor 與過境開始時的 kick，不走這裡。
# LINK_SIM=off（跑測試腳本時）不自動執行，避免和 test-revocation.py T11 自己的 recover-leader 衝突；
# 這時按「恢復星地鏈路」才執行。
SATCTL = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(ROOT))), "sat-revocation", "scripts", "satctl.py")
RECOVER_RETRY = 60
RECOVER_TIMEOUT = 420
RECOVER_LOCK = threading.Lock()
RECOVER = {"running": False, "started": None, "finished": None, "ok": None, "message": None, "tries": 0,
           "waiting": None}   # waiting：條件不符、暫不執行的原因（不算一次失敗）


def recover_state():
    with RECOVER_LOCK:
        return dict(RECOVER)


def recover_leader(reason, force=False):
    """背景執行一次 satctl recover-leader；已在執行、或距上次不到 RECOVER_RETRY 秒（force 除外）時不執行。
    回傳是否有開始執行。"""
    with RECOVER_LOCK:
        if RECOVER["running"]:
            return False
        if not force and RECOVER["finished"] and time.time() - RECOVER["finished"] < RECOVER_RETRY:
            return False
        if not os.path.exists(SATCTL):
            RECOVER.update(ok=False, message=f"找不到 {SATCTL}", finished=time.time())
            return False
        RECOVER.update(running=True, started=time.time(), ok=None, message=None, tries=RECOVER["tries"] + 1)

    def work():
        event(f"自動恢復 Leader（{reason}）：執行 satctl recover-leader", "warn")
        # NESTED_DIR＝執行中系統的資料夾：satctl 依它的資料夾名稱決定容器名稱
        env = dict(compose_env(), NESTED_DIR=RUN_WD or ROOT)
        try:
            p = subprocess.run(["python3", SATCTL, "recover-leader"], capture_output=True, text=True,
                               timeout=RECOVER_TIMEOUT, env=env)
            ok = p.returncode == 0
            lines = [l for l in (p.stdout + "\n" + p.stderr).splitlines() if l.strip()]
            msg = lines[-1].strip() if lines else f"結束碼 {p.returncode}"
        except subprocess.TimeoutExpired:
            ok, msg = False, f"超過 {RECOVER_TIMEOUT} 秒沒有完成"
        except OSError as ex:
            ok, msg = False, str(ex)
        with RECOVER_LOCK:
            RECOVER.update(running=False, finished=time.time(), ok=ok, message=msg)
        if ok:
            event(f"自動恢復 Leader 完成：{msg}")
        else:
            event(f"自動恢復 Leader 失敗（{RECOVER_RETRY} 秒後、鏈路可通時再試）：{msg}", "error")
        WAKE.set()

    threading.Thread(target=work, daemon=True).start()
    return True


def recoverable(problem):
    """leader_problem() 的結果是否能用 recover-leader 處理（沒有部署時不能）。"""
    return bool(problem) and "不存在" not in problem


def root_agent_wait(check_network=True):
    """recover-leader 現在一定會失敗時回傳原因（等待中），否則回傳 None：
    - root-agent 正在 restarting：Docker 不能重啟共用它網路空間的 nestedA-server、smt-manager
    - root-agent 不在 <PROJECT>_ground_link 網路上（例如 test-revocation.py T10／T11 把它拔掉）：
      它連不到 root-server，重新認證會失敗。ground_link_state() 只看 root-server，看不出這種情況"""
    rc, out, _ = run(["docker", "inspect", "-f", "{{.State.Status}}|{{json .NetworkSettings.Networks}}",
                      ctr("root-agent")])
    if rc != 0 or "|" not in out:
        return "等待 root-agent 啟動"
    status, nets = out.strip().split("|", 1)
    if status == "restarting":
        return "等待 root-agent 啟動（目前 restarting）"
    if check_network:
        net = ground_net()
        try:
            attached = net in json.loads(nets or "{}") if net else True
        except json.JSONDecodeError:
            attached = True
        if not attached:
            return "等待 root-agent 接上星地網路（不在 ground_link 上）"
    return None


def test_running():
    """test-revocation.py 執行中時回傳說明（它在部署的 telemetry/ 寫 test-revocation.running，內容是 pid）；
    pid 已經不存在的標記檔視為殘留，忽略。"""
    path = os.path.join(TELE, "test-revocation.running")
    try:
        with open(path) as f:
            pid = int(json.load(f).get("pid"))
    except (OSError, ValueError, TypeError, AttributeError):
        return None
    return "test-revocation.py 執行中，不自動恢復" if os.path.exists(f"/proc/{pid}") else None


# ===== 過境開始時重啟 root-agent 的 spire-agent（kick） =====
# x30 把過境壓縮成 8–16 秒，但 SPIRE agent 失敗後的退避（最長約 4 分鐘）、換發期的 reattest
# （約 2 分鐘）、結束後的重新啟動都沒有縮放，每次嘗試只有約 3 秒，幾乎每次都和過境錯開。重新啟動
# spire-agent 會讓退避歸零、啟動後立刻同步（過期時立刻重新認證），所以在進入可見範圍的那一刻
# 對 root-agent 容器送 SIGUSR1：入口程式 agent-supervisor 只重新啟動容器裡的 spire-agent。
# 容器（Leader 的網路空間）不重啟，nestedA-server、smt-manager 不受影響。
KICK_MIN_GAP = 30        # 秒：兩次觸發至少間隔（真實時間）
KICK_RETRY_AFTER = 6     # 秒：第一次重啟後這麼久仍未同步、而且過境還剩這麼久，就再重啟一次
KICK_MAX_TRIES = 2       # 每次過境最多重啟幾次
KICK_GRACE = 5           # 秒：過境結束後再多觀察這麼久
KICK_LOCK = threading.Lock()
KICK = {"running": False, "at": None, "reason": None, "tries": 0, "synced": None, "renewed": None,
        "expires_at": None, "message": None, "ok": None, "last_trigger": 0}


def kick_state():
    with KICK_LOCK:
        return {k: v for k, v in KICK.items() if k != "last_trigger"}


def root_agent_svid():
    """root-server 上 root-agent 的 Agent-SVID：(到期 epoch 秒, 序號)；讀不到回傳 (None, None)。
    root-server 只有 root-agent 一個 agent；重新認證過時取到期最晚的那一筆。"""
    rc, out, _ = run(["docker", "exec", ctr("root-server"), "/opt/spire/bin/spire-server", "agent", "list",
                      "-output", "json"], timeout=15)
    if rc != 0:
        return None, None
    try:
        agents = json.loads(out or "{}").get("agents") or []
    except json.JSONDecodeError:
        return None, None
    best = max(agents, key=lambda a: int(a.get("x509svid_expires_at") or 0), default=None)
    if not best:
        return None, None
    return int(best.get("x509svid_expires_at") or 0) or None, best.get("x509svid_serial_number")


def root_agent_healthy():
    rc, out, _ = run(["docker", "inspect", "-f", "{{.State.Status}}", ctr("root-agent")])
    if rc != 0 or out.strip() != "running":
        return False
    rc, _, _ = run(["docker", "exec", ctr("root-agent"), "/opt/spire/bin/spire-agent", "healthcheck",
                    "-socketPath", "/opt/spire/sockets/workload_api.sock"], timeout=10)
    return rc == 0


def sim_to_real(t_sim):
    """模擬時間 -> 真實時間（epoch 秒），用目前的倍率與起點。"""
    with LINKSIM_LOCK:
        scale, epoch = LINKSIM["time_scale"] or 1, LINKSIM["sim_epoch"]
    if epoch is None:
        return t_sim
    return epoch + (t_sim - epoch) / scale


def real_to_sim(t_real):
    with LINKSIM_LOCK:
        scale, epoch = LINKSIM["time_scale"] or 1, LINKSIM["sim_epoch"]
    if epoch is None:
        return t_real
    return epoch + (t_real - epoch) * scale


def pass_end_real():
    """這次過境結束（離開可見範圍）的真實時間；目前不可見或算不出來時回傳 None。"""
    with LINKSIM_LOCK:
        nx, visible = LINKSIM["next"], LINKSIM["visible"]
    if not visible or not nx or nx.get("time") is None or not nx.get("visible_now"):
        return None
    return sim_to_real(nx["time"])


def kick_blocked():
    """不觸發 kick 的原因（可以觸發時回傳 None）。"""
    with LINKSIM_LOCK:
        mode, forced = LINKSIM["mode"], LINKSIM["forced_cut"]
    if mode != "orbit":
        return "鏈路模擬關閉"
    if forced:
        return "手動切斷中"
    if test_running():
        return "test-revocation.py 執行中"
    with RECOVER_LOCK:
        if RECOVER["running"]:
            return "自動恢復 Leader 執行中"
    with KICK_LOCK:
        if KICK["running"]:
            return "上一次重啟還在進行"
        if time.time() - KICK["last_trigger"] < KICK_MIN_GAP:
            return f"距上一次觸發不到 {KICK_MIN_GAP} 秒"
    # 舊的部署（root-agent 直接跑 spire-agent、沒有 agent-supervisor）：SIGUSR1 會讓 spire-agent
    # 直接結束、Docker 重啟整個容器，nestedA-server、smt-manager 會留在舊網路空間，所以不觸發
    # （要先 clean-env.sh + set-env.sh 重新部署）
    if not has_supervisor():
        return "root-agent 沒有 agent-supervisor（舊的部署），不重啟；請重新部署"
    # 容器本身不在運行：交給 recover-leader
    rc, out, _ = run(["docker", "inspect", "-f", "{{.State.Status}}", ctr("root-agent")])
    if rc != 0 or out.strip() != "running":
        return "root-agent 容器不在運行"
    return None


def maybe_kick(reason):
    """符合條件時，在背景執行 kick_root_agent(reason)；回傳是否有開始。"""
    if kick_blocked():
        return False
    with KICK_LOCK:
        if KICK["running"]:
            return False
        KICK.update(running=True, last_trigger=time.time())
    threading.Thread(target=kick_root_agent, args=(reason,), daemon=True).start()
    return True


def kick_root_agent(reason):
    """過境開始時重新啟動 root-agent 容器裡的 spire-agent（docker kill -s USR1，由 agent-supervisor
    執行），讓它立刻和 root-server 同步（同一時間只有一個，由 maybe_kick 啟動）。
    重啟後每秒檢查，直到這次過境結束再多等 KICK_GRACE 秒：
      已同步＝root-agent 在運行而且 healthcheck 成功；已換發＝root-server 上的到期時間變晚或序號改變。
    第一次重啟 KICK_RETRY_AFTER 秒後仍未同步、而且過境還剩這麼久，再重啟一次（最多 KICK_MAX_TRIES 次）。"""
    started = time.time()
    exp0, serial0 = root_agent_svid()
    end = pass_end_real()
    deadline = (end if end and end > started else started + 20) + KICK_GRACE
    tries, synced, renewed, exp = 0, False, False, exp0
    last_try = 0.0
    try:
        while True:
            now = time.time()
            if tries == 0 or (not synced and tries < KICK_MAX_TRIES and now - last_try >= KICK_RETRY_AFTER
                              and (end or 0) - now >= KICK_RETRY_AFTER):
                rc, _, err = run(["docker", "kill", "-s", "USR1", ctr("root-agent")], timeout=30)
                if rc != 0:
                    raise RuntimeError(err.strip() or f"docker kill 結束碼 {rc}")
                time.sleep(1)   # agent-supervisor 停掉舊的 spire-agent（最多 2 秒），避免還沒停就判成已同步
                tries += 1
                last_try = time.time()
                with KICK_LOCK:
                    KICK.update(at=started, reason=reason, tries=tries, synced=None, renewed=None,
                                expires_at=exp0, message="重啟中", ok=None)
                continue
            if not synced and root_agent_healthy():
                synced = True
            if not renewed:
                e, s = root_agent_svid()
                if e and (exp0 is None or e > exp0 or (s and serial0 and s != serial0)):
                    renewed, exp = True, e
            if (synced and renewed) or now >= deadline:
                break
            time.sleep(1)
    except Exception as ex:   # docker 呼叫失敗等：記下來，不讓執行緒默默結束
        with KICK_LOCK:
            KICK.update(running=False, at=started, reason=reason, tries=tries, synced=synced, renewed=renewed,
                        expires_at=exp, message=f"重啟 root-agent 失敗：{ex}", ok=False)
        event(f"本次過境 root-agent 未完成同步（嘗試 {tries} 次）：{ex}", "error")
        return
    if synced:
        when = (f"，憑證到期 {hhmm(exp)}（模擬 {hhmm(real_to_sim(exp))}）" if exp else "")
        msg = f"過境開始：重啟 root-agent 立即同步 → {'已換發' if renewed else '已同步'}{when}"
        level = "info"
    else:
        msg = f"本次過境 root-agent 未完成同步（嘗試 {tries} 次）"
        level = "error"
    with KICK_LOCK:
        KICK.update(running=False, at=started, reason=reason, tries=tries, synced=synced, renewed=renewed,
                    expires_at=exp, message=msg, ok=synced)
    event(msg + f"（{reason}）", level)
    WAKE.set()


POI_CACHE = {}   # (leaf, Leader 回應裡的 root 序號) -> Leader 計算的 PoI


def leader_poi(leaf, seq):
    """Leader 對這個葉節點計算的 PoI。快取以回應裡的 root 序號為鍵（admin poi 回答的是 Leader
    當下的 root，可能比 admin state 讀到的新）；快取沒有第 seq 版時重新查，回傳的可能是別版。"""
    k = (leaf, seq)
    if k in POI_CACHE:
        return POI_CACHE[k]
    rc, data, _ = admin("poi", "-leaf", leaf, timeout=15)
    if rc != 0 or not data:
        return None
    if len(POI_CACHE) > 300:
        POI_CACHE.clear()
    got = (data.get("root") or {}).get("seq")
    if got is not None:
        POI_CACHE[(leaf, got)] = data
    return data


def poi_check(t, live, revoked):
    """成員回報的 PoI 和 Leader 比對：same／diff／absent；無法比對時回傳 None。
    - 葉節點用 Leader 樹上「成員回報的序號」那張憑證的葉節點，不用成員自己填的 leaf：
      兩者不同就是 diff（成員填了別張憑證的葉節點與 PoI）
    - 只和 Leader 對「成員手上那一版 root」算出的 PoI 比對；Leader 已經換到別版時無法比對
    - 序號在 Leader 樹上已撤銷：absent；樹上查不到（可能比 Leader 狀態還新）：無法比對"""
    root = t.get("root") or {}
    serial, reported = t.get("serial"), t.get("leaf")
    if not serial or not reported or root.get("seq") is None:
        return None
    if serial in revoked:
        return "absent"
    if serial not in live:
        return None
    tree_leaf = live[serial].get("leaf")
    if reported != tree_leaf:
        return "diff"
    p = leader_poi(tree_leaf, root["seq"])
    if not p:
        return None
    pr = p.get("root") or {}
    if pr.get("seq") != root["seq"] or pr.get("root") != root.get("root"):
        return None
    if not p.get("live"):
        return "absent"
    return "same" if p.get("proof") == t.get("proof") else "diff"


def spire_agents():
    """nestedA-server 上的 agent：衛星名稱 -> {id, banned, serial}。"""
    rc, out, _ = spire("agent", "list", "-output", "json")
    res = {}
    if rc != 0:
        return res, False
    try:
        agents = json.loads(out or "{}").get("agents") or []
    except json.JSONDecodeError:
        return res, False
    for a in agents:
        sat = next((s["value"].split(":")[-1] for s in a.get("selectors") or []
                    if s.get("value", "").startswith("subject:cn:")), None)
        if sat:
            res[sat] = {"id": f"spiffe://{a['id']['trust_domain']}{a['id']['path']}", "banned": bool(a.get("banned")),
                        "serial": "%032X" % int(a.get("x509svid_serial_number") or 0)}
    return res, True


# ===== 星地鏈路：ground_link 網路與它的 bridge（從部署讀出來，不寫死） =====
def ground_net():
    """這個部署的 ground_link 網路：<PROJECT>_ground_link。不存在時才搜尋名稱結尾是 ground_link 的
    網路，而且只接受這個 PROJECT 的（VM 上同時有 nested-spire 與 nested-spire_30x 時不會拿錯）。"""
    name = f"{PROJECT}_ground_link"
    rc, _, _ = run(["docker", "network", "inspect", "-f", "{{.Name}}", name])
    if rc == 0:
        return name
    rc, out, _ = run(["docker", "network", "ls", "--format", "{{.Name}}"])
    for n in out.split():
        rest = n[len(PROJECT):].lstrip("_-") if n.startswith(PROJECT) else None
        if rest in ("ground_link", "ground-link"):
            return n
    return None


DEFAULT_BRIDGE = "br-ground"
BRIDGE_CACHE = {}   # "name" -> bridge 名稱；netem_reset() 時清除


def ground_bridge():
    """ground_link 網路的 Linux bridge 名稱（compose 的 com.docker.network.bridge.name：
    nested-spire 是 br-ground、nested-spire_30x 是 br-ground30）。讀不到時用 br-ground（不快取）。"""
    if BRIDGE_CACHE.get("name"):
        return BRIDGE_CACHE["name"]
    net = ground_net()
    if net:
        rc, out, _ = run(["docker", "network", "inspect", "-f",
                          '{{index .Options "com.docker.network.bridge.name"}}', net])
        name = out.strip()
        if rc == 0 and name and name != "<no value>":
            BRIDGE_CACHE["name"] = name
            return name
    return DEFAULT_BRIDGE


def root_server_attached():
    """root-server 是否在 ground_link 網路上：True／False；找不到網路或容器時 None。"""
    net = ground_net()
    if not net:
        return None
    rc, out, _ = run(["docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", ctr("root-server")])
    if rc != 0:
        return None
    try:
        return net in json.loads(out or "{}")
    except json.JSONDecodeError:
        return None


def ground_link_state():
    """星地鏈路的實際狀態：
    "up"＝沒有 netem 或遺失率 < 100%；"cut"＝netem 遺失 100%（不可見或手動切斷）；
    "detached"＝root-server 不在 ground_link 網路上（被 docker 拔掉的舊狀態）；無法判斷時 None。"""
    attached = root_server_attached()
    if attached is None:
        return None
    if not attached:
        return "detached"
    with LINKSIM_LOCK:
        applied = [v for v in LINKSIM["applied"].values() if v is not None]
    return "cut" if any(v[2] >= 100 for v in applied) else "up"


def reconnect_root_server():
    """把 root-server 接回 ground_link 網路（只接上，不拔掉）。回傳 (是否成功, 訊息)。"""
    net = ground_net()
    if not net:
        return False, "找不到 ground_link 網路"
    rc, out, err = run(["docker", "network", "connect", "--alias", "root-server", net, ctr("root-server")])
    msg = (out or err).strip()
    if rc != 0 and "already exists" in msg:
        return True, msg
    return rc == 0, msg


# ===== 星地鏈路模擬：依 leader 衛星仰角／距離（模擬時間），用 tc netem 調整 ground_link 的 bridge =====
# 需要 VM 上 `vboxuser ALL=(root) NOPASSWD: /usr/sbin/tc`（/etc/sudoers.d/90-tc-netem）。
# 只改星地鏈路（root-server <-> leader 衛星），衛星間鏈路 br-space 不動。
# 以下是假設的鏈路模型（不是量測值），可以直接改數字：
GS_LAT, GS_LON, GS_H = 24.78, 121.0, 0.05   # 地面站（與網頁相同），度、度、km
LINK_MIN_EL = 10.0        # 低於這個仰角視為不可見：遺失 LOSS_NOT_VISIBLE
LINK_GOOD_EL = 60.0       # 仰角高於這裡遺失率最低
LOSS_AT_MIN_EL = 15.0     # 仰角 10° 時的遺失率（%），往高仰角線性降到 LOSS_AT_GOOD_EL
LOSS_AT_GOOD_EL = 0.5
BASE_DELAY_MS = 5.0       # 處理／排隊延遲（單向），再加上斜距 ÷ 光速
JITTER_RATIO = 0.10       # 抖動＝延遲的 10%
# 不可見時的遺失率（%）。小於 100（例如 99）時偶爾會有封包通過，SPIRE 可能在可見範圍外換發成功；
# 目前用 100，比較符合「不可見就不通」的假設。要改成「接近 100%」只需要改這個常數。
LOSS_NOT_VISIBLE = 100.0
TC = ["sudo", "-n", "/usr/sbin/tc"]
SUDO_TC_ERROR = ("鏈路模擬沒有生效：sudo -n tc 需要密碼，請設定 /etc/sudoers.d/90-tc-netem"
                 "（見 SPIFFE 開機手冊.md）。目前星地鏈路一直是通的。")
NEXT_SCAN_STEP = 30.0            # next_change：往後掃描的步長（模擬秒）
NEXT_SCAN_SPAN = 24 * 3600.0     # 最多掃 24 小時（模擬時間）
STARTED_AT = time.time()         # 沒有 SIM_EPOCH、DEPLOYED_AT 時的模擬時間起點

import calendar  # noqa: E402
import math  # noqa: E402

MU, RE_KM, J2 = 398600.4418, 6378.137, 1.08262668e-3
WGS84_F = 1 / 298.257223563


def parse_tle(l1, l2):
    """TLE 的平均根數（SGP4 的 Brouwer 平均運動還原），回傳傳播需要的參數。"""
    yy = int(l1[18:20])
    year = 2000 + yy if yy < 57 else 1900 + yy
    day = float(l1[20:32])
    epoch = calendar.timegm((year, 1, 1, 0, 0, 0)) + (day - 1) * 86400.0   # UTC unix 秒
    ndot2 = float(l1[33:43])                      # n'/2 (rev/day^2)
    inc = math.radians(float(l2[8:16]))
    raan = math.radians(float(l2[17:25]))
    ecc = float("0." + l2[26:33].strip())
    argp = math.radians(float(l2[34:42]))
    m0 = math.radians(float(l2[43:51]))
    n_rev = float(l2[52:63])
    # SGP4 的平均運動還原（un-Kozai），讓半長軸和 satellite.js 一致
    xke = 60.0 / math.sqrt(RE_KM ** 3 / MU)       # 1/min, 地球半徑為單位
    n0 = n_rev * 2 * math.pi / 1440.0             # rad/min
    cosi = math.cos(inc)
    a1 = (xke / n0) ** (2 / 3)
    d1 = 0.75 * J2 * (3 * cosi * cosi - 1) / (1 - ecc * ecc) ** 1.5
    del1 = d1 / (a1 * a1)
    a0 = a1 * (1 - del1 / 3 - del1 ** 2 - 134 / 81 * del1 ** 3)
    del0 = d1 / (a0 * a0)
    n0dd = n0 / (1 + del0)                        # rad/min
    a = (xke / n0dd) ** (2 / 3) * RE_KM           # km
    n = n0dd / 60.0                               # rad/s
    p = a * (1 - ecc * ecc)
    k = J2 * (RE_KM / p) ** 2
    return {"epoch": epoch, "a": a, "e": ecc, "i": inc, "raan": raan, "argp": argp, "m0": m0, "n": n,
            "draan": -1.5 * n * k * cosi, "dargp": 0.75 * n * k * (5 * cosi * cosi - 1),
            "dm": n * (1 + 0.75 * k * math.sqrt(1 - ecc * ecc) * (3 * cosi * cosi - 1)),
            "ndot": ndot2 * 2 * 2 * math.pi / 86400.0 ** 2}   # rad/s^2


def gmst(t):
    """格林威治平恆星時（與 satellite.js 的 gstime 相同公式）。t = unix 秒。"""
    jd = t / 86400.0 + 2440587.5
    tut1 = (jd - 2451545.0) / 36525.0
    s = (-6.2e-6 * tut1 ** 3 + 0.093104 * tut1 ** 2 + (876600.0 * 3600 + 8640184.812866) * tut1 + 67310.54841)
    return math.radians(s / 240.0) % (2 * math.pi)


def sat_ecef(el, t):
    """兩體 + J2 長期攝動傳播，回傳 ECEF 位置（km）。"""
    dt = t - el["epoch"]
    m = el["m0"] + el["dm"] * dt + 0.5 * el["ndot"] * dt * dt
    raan = el["raan"] + el["draan"] * dt
    argp = el["argp"] + el["dargp"] * dt
    e = el["e"]
    E = m
    for _ in range(10):
        E -= (E - e * math.sin(E) - m) / (1 - e * math.cos(E))
    nu = 2 * math.atan2(math.sqrt(1 + e) * math.sin(E / 2), math.sqrt(1 - e) * math.cos(E / 2))
    r = el["a"] * (1 - e * math.cos(E))
    u = argp + nu
    cr, sr, ci, si, cu, su = math.cos(raan), math.sin(raan), math.cos(el["i"]), math.sin(el["i"]), math.cos(u), math.sin(u)
    x = r * (cr * cu - sr * su * ci)
    y = r * (sr * cu + cr * su * ci)
    z = r * (su * si)
    g = gmst(t)
    cg, sg = math.cos(g), math.sin(g)
    return (cg * x + sg * y, -sg * x + cg * y, z)


def look(t, el):
    """地面站看 leader 衛星的仰角（度）與斜距（km）。"""
    lat, lon = math.radians(GS_LAT), math.radians(GS_LON)
    e2 = WGS84_F * (2 - WGS84_F)
    nrad = RE_KM / math.sqrt(1 - e2 * math.sin(lat) ** 2)
    ox = (nrad + GS_H) * math.cos(lat) * math.cos(lon)
    oy = (nrad + GS_H) * math.cos(lat) * math.sin(lon)
    oz = (nrad * (1 - e2) + GS_H) * math.sin(lat)
    sx, sy, sz = sat_ecef(el, t)
    rx, ry, rz = sx - ox, sy - oy, sz - oz
    rng = math.sqrt(rx * rx + ry * ry + rz * rz)
    up = (math.cos(lat) * math.cos(lon) * rx + math.cos(lat) * math.sin(lon) * ry + math.sin(lat) * rz)
    return math.degrees(math.asin(up / rng)), rng


def link_quality(elev, rng):
    """依仰角／斜距算出 (單向延遲 ms, 抖動 ms, 遺失 %)；不可見時遺失 LOSS_NOT_VISIBLE。"""
    if elev < LINK_MIN_EL:
        return None, None, LOSS_NOT_VISIBLE
    x = min(1.0, max(0.0, (elev - LINK_MIN_EL) / (LINK_GOOD_EL - LINK_MIN_EL)))
    loss = LOSS_AT_MIN_EL + (LOSS_AT_GOOD_EL - LOSS_AT_MIN_EL) * x
    delay = BASE_DELAY_MS + rng / 299792.458 * 1000.0
    return round(delay), round(delay * JITTER_RATIO, 1), round(loss, 1)


def ground_devs():
    try:
        return sorted(os.listdir(f"/sys/class/net/{ground_bridge()}/brif"))
    except OSError:
        return []


def env_linksim_mode():
    """啟動時的模式：預設 orbit（依軌道）；LINK_SIM=off 時保持關閉（跑測試腳本時用）。"""
    return "off" if os.environ.get("LINK_SIM", "").strip().lower() == "off" else "orbit"


LINKSIM_LOCK = threading.Lock()
LINKSIM = {"mode": env_linksim_mode(), "forced_cut": False, "applied": {}, "params": None,
           "elevation": None, "range_km": None, "visible": None, "time": None, "real_time": None,
           "time_scale": None, "sim_epoch": None, "epoch_source": None, "next": None,
           "error": None, "netem_ok": None, "logged_error": None, "csv_at": 0, "reapply_at": 0}


def sim_clock():
    """模擬時間的 (倍率, 起點 epoch 秒, 起點來源, 說明)。每次呼叫都重新讀 .env（read_profile 會以
    執行中系統的資料夾為準），重新部署後不用重開儀表板。
      倍率：.env 的 TIME_SCALE，讀不到時用 1（真實時間）
      起點：環境變數 SIM_EPOCH > .env 的 DEPLOYED_AT（和憑證開始計時的時間一致）> 儀表板啟動時間"""
    p = read_profile()
    note = None
    scale = p.get("time_scale") if p else None
    if not scale or scale <= 0:
        scale = 1
        note = "找不到 .env，鏈路模擬改用真實時間" if p is None else ".env 沒有 TIME_SCALE，鏈路模擬改用真實時間"
    epoch, src = None, None
    env = os.environ.get("SIM_EPOCH", "").strip()
    if env:
        try:
            epoch, src = float(env), "SIM_EPOCH"
        except ValueError:
            note = "；".join(x for x in (note, f"SIM_EPOCH={env} 不是 epoch 秒，已忽略") if x)
    if epoch is None and p and p.get("deployed_at"):
        epoch = ts(p["deployed_at"])
        src = "DEPLOYED_AT" if epoch is not None else None
    if epoch is None:
        epoch, src = STARTED_AT, "儀表板啟動時間"
    return scale, epoch, src, note


def sim_now():
    """目前的模擬時間：sim_epoch + (現在 − sim_epoch) × time_scale。"""
    scale, epoch, _, _ = sim_clock()
    return epoch + (time.time() - epoch) * scale


def visible_at(el, t):
    return look(t, el)[0] >= LINK_MIN_EL


def find_change(el, t0, vis0, span=NEXT_SCAN_SPAN):
    """從模擬時間 t0（當時的可見狀態 vis0）往後，每 NEXT_SCAN_STEP 秒掃一次，找第一次可見狀態改變的
    時間（再二分到 1 秒內）；span 內沒有改變時回傳 None。"""
    t, end = t0, t0 + span
    while t < end:
        t2 = t + NEXT_SCAN_STEP
        if visible_at(el, t2) != vis0:
            lo, hi = t, t2
            while hi - lo > 1:
                mid = (lo + hi) / 2
                if visible_at(el, mid) != vis0:
                    hi = mid
                else:
                    lo = mid
            return hi
        t = t2
    return None


def next_change(el, t, visible, key):
    """下一次進入／離開可見範圍的模擬時間（快取到那個時間之前都不重算）。
    不可見時另外算出那次過境的結束時間 pass_end。"""
    c = LINKSIM["next"]
    if (c and c["key"] == key and c["visible_now"] == visible and c["from"] <= t
            and (t < c["time"] if c["time"] is not None else t < c["from"] + 3600)):
        return c
    nc = find_change(el, t, visible)
    end = find_change(el, nc, True, 3600) if nc is not None and not visible else None
    c = {"key": key, "from": t, "time": nc, "visible_now": visible, "pass_end": end}
    LINKSIM["next"] = c
    return c


def hhmm(t, sec=False):
    return time.strftime("%H:%M:%S" if sec else "%H:%M", time.localtime(t))


LINKSIM_CSV_HEADER = ("real_time,sim_time,time_scale,mode,elevation_deg,range_km,"
                      "delay_ms,jitter_ms,loss_pct,forced_cut,netem_applied")


def linksim_csv(now, t, scale, mode, elev, rng, params, forced, applied, changed):
    """telemetry/linksim.csv：每次進入或離開可見範圍時、以及每 60 秒記一列（給報告用）。
    netem_applied＝這一次 tick 的 netem 是否真的套用（0 時遺失率只是計算值，網路其實沒受影響）。
    超過 5 MB，或既有檔案的欄位和現在不同（舊格式）時，把舊檔改名成 linksim.csv.1 再開新檔。"""
    if not changed and now - LINKSIM["csv_at"] < 60:
        return
    LINKSIM["csv_at"] = now
    path = os.path.join(TELE, "linksim.csv")
    try:
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                header = f.readline().strip()
            if header != LINKSIM_CSV_HEADER or os.path.getsize(path) > 5 * 1024 * 1024:
                os.replace(path, path + ".1")
        new = not os.path.exists(path)
        d, j, loss = params if params else (None, None, None)
        with open(path, "a", encoding="utf-8") as f:
            if new:
                f.write(LINKSIM_CSV_HEADER + "\n")
            f.write(",".join("" if v is None else str(v) for v in (
                datetime.fromtimestamp(now).isoformat(timespec="seconds"),
                datetime.fromtimestamp(t).isoformat(timespec="seconds"),
                scale, mode, round(elev, 2), round(rng), d, j, loss, int(forced), int(bool(applied)))) + "\n")
    except OSError:
        pass   # 只是方便報告取得數據，寫不進去不影響模擬


def netem_apply(params):
    """把 (delay, jitter, loss) 套到 ground_link bridge 的每個 veth；params=None 代表清除。"""
    devs = ground_devs()
    if not devs:
        return f"找不到 {ground_bridge()} 上的網路介面（系統沒有在運行？）"
    errs = []
    for d in devs:
        if params is None:
            if LINKSIM["applied"].get(d) is None:
                continue
            rc, out, err = run(TC + ["qdisc", "del", "dev", d, "root"])
            if rc != 0 and "No such file" not in err and "Cannot delete" not in err:
                errs.append(oneline(err))
            LINKSIM["applied"][d] = None
            continue
        if LINKSIM["applied"].get(d) == params:
            continue
        delay, jitter, loss = params
        args = TC + ["qdisc", "replace", "dev", d, "root", "netem"]
        if delay is not None:
            args += ["delay", f"{delay}ms", f"{jitter}ms"]
        args += ["loss", f"{loss}%"]
        rc, out, err = run(args)
        if rc != 0:
            errs.append(oneline(err))
        else:
            LINKSIM["applied"][d] = params
    for d in list(LINKSIM["applied"]):
        if d not in devs:
            LINKSIM["applied"].pop(d)   # 容器重建後舊的 veth 已不存在
    if errs:
        msg = errs[0]
        if "password" in msg or "sudo" in msg or "not allowed" in msg:
            msg = SUDO_TC_ERROR
        return msg
    return None


def linksim_tick():
    """每秒一次：用模擬時間算 leader 衛星的仰角／斜距，套用對應的 netem。
    手動切斷（forced_cut）時不依軌道，一直維持遺失 100%；模式 off 時清除 netem。"""
    evs = []
    with LINKSIM_LOCK:
        now = time.time()
        scale, epoch, src, note = sim_clock()
        t = epoch + (now - epoch) * scale
        LINKSIM.update(time=t, real_time=now, time_scale=scale, sim_epoch=epoch, epoch_source=src)
        errs = [note] if note else []
        try:
            _, l1, l2 = load_tle()
            el = parse_tle(l1, l2)
            elev, rng = look(t, el)
        except Exception as ex:
            LINKSIM["error"] = "；".join(errs + [f"軌道計算失敗：{ex}"])
            return
        visible = elev >= LINK_MIN_EL
        was = LINKSIM["visible"]
        next_change(el, t, visible, (l1, l2))
        mode, forced = LINKSIM["mode"], LINKSIM["forced_cut"]
        if forced:
            params = (None, None, 100.0)
        elif mode == "off":
            params = None
        else:
            params = link_quality(elev, rng)
        LINKSIM.update(elevation=round(elev, 1), range_km=round(rng), visible=visible, params=params)
        # 每 30 秒重新套用一次（tc replace 不會改變結果）：netem 被別的程式清掉時（例如手動 tc、
        # 另一份儀表板結束時的清除）也能恢復，不會一直以為已經套用
        if params is not None and now - LINKSIM["reapply_at"] >= 30:
            LINKSIM["applied"] = {}
            LINKSIM["reapply_at"] = now
        if params is None and not any(v is not None for v in LINKSIM["applied"].values()):
            nerr = None
        else:
            nerr = netem_apply(params)
        LINKSIM["netem_ok"] = nerr is None
        if nerr:
            errs.append(nerr)
        LINKSIM["error"] = "；".join(errs) or None
        # 同樣的錯誤只記一次事件（tc 失敗時每秒都會重試）
        if nerr and nerr != LINKSIM["logged_error"]:
            evs.append((nerr, "error"))
        LINKSIM["logged_error"] = nerr
        changed = was is not None and was != visible
        if changed and mode != "off" and not forced:
            evs.append((f"鏈路模擬：leader 衛星{'進入' if visible else '離開'}地面站可見範圍"
                        f"（仰角 {elev:.1f}°，模擬時間 {hhmm(t)}，x{scale}）"
                        + ("" if visible else f"，星地封包遺失 {LOSS_NOT_VISIBLE:g}%"),
                        "info" if visible else "warn"))
        if mode != "off" or forced:
            linksim_csv(now, t, scale, mode, elev, rng, params, forced,
                        nerr is None and params is not None, changed)
        # 進入可見範圍的那一刻（netem 已經換成可通）：重啟 root-agent 讓它立刻同步
        kick = changed and visible and mode == "orbit" and not forced
    for msg, level in evs:
        event(msg, level)
    if kick:
        maybe_kick("進入可見範圍")


def linksim_loop():
    while True:
        try:
            linksim_tick()
        except Exception as ex:
            LINKSIM["error"] = f"鏈路模擬失敗：{ex}"
        time.sleep(1)


def linksim_state():
    with LINKSIM_LOCK:
        p = LINKSIM["params"]
        nx = LINKSIM["next"] or {}
        return {"mode": LINKSIM["mode"], "forced_cut": LINKSIM["forced_cut"],
                "elevation": LINKSIM["elevation"],
                "range_km": LINKSIM["range_km"], "visible": LINKSIM["visible"],
                # time／sim_time：上一次 tick 的模擬時間；real_time：那次 tick 的真實時間
                "time": LINKSIM["time"], "sim_time": LINKSIM["time"], "real_time": LINKSIM["real_time"],
                "time_scale": LINKSIM["time_scale"], "sim_epoch": LINKSIM["sim_epoch"],
                "epoch_source": LINKSIM["epoch_source"],
                # next_change：下一次進入（next_visible=True）或離開可見範圍的模擬時間；
                # 不可見時 pass_end 是那次過境結束的模擬時間
                "next_change": nx.get("time"), "next_visible": (not nx["visible_now"]) if nx else None,
                "pass_end": nx.get("pass_end"),
                "delay_ms": p[0] if p else None, "jitter_ms": p[1] if p else None, "loss_pct": p[2] if p else None,
                "devices": sorted(d for d, v in LINKSIM["applied"].items() if v is not None),
                "bridge": BRIDGE_CACHE.get("name") or DEFAULT_BRIDGE,
                "netem_ok": LINKSIM["netem_ok"], "error": LINKSIM["error"],
                # 最近一次過境開始時重啟 root-agent 的結果（at、reason、tries、synced、renewed、expires_at、message）
                "kick": kick_state(),
                "model": {"min_el": LINK_MIN_EL, "good_el": LINK_GOOD_EL, "loss_min_el": LOSS_AT_MIN_EL,
                          "loss_good_el": LOSS_AT_GOOD_EL, "base_delay_ms": BASE_DELAY_MS,
                          "loss_not_visible": LOSS_NOT_VISIBLE}}


def netem_reset():
    """拿掉 ground_link bridge 上所有 netem（包括上次程式異常結束時留下的）；bridge 名稱重新讀取。"""
    BRIDGE_CACHE.clear()
    for d in ground_devs():
        run(TC + ["qdisc", "del", "dev", d, "root"])
    LINKSIM["applied"] = {}


def linksim_clear_on_exit(*_):
    """程式結束時拿掉 netem，避免星地鏈路一直維持在劣化狀態。"""
    with LINKSIM_LOCK:
        LINKSIM["mode"] = "off"
        LINKSIM["forced_cut"] = False
        netem_reset()


# ===== 共用狀態 =====
STATE_LOCK = threading.Lock()
EV_LOCK = threading.Lock()
WAKE = threading.Event()
STATE = {"now": time.time(), "nodes": [], "events": [], "error": "啟動中，第一次更新需要幾秒……"}
EVENTS = []
VERIFY_LOG = []
AUTHMATRIX = {"t": None}
PREV = {}            # 上一次的撤銷樹摘要，用來產生事件
BUSY = {}            # 衛星 -> 正在進行的操作（解除封鎖會重啟容器，需要一些時間）


def event(msg, level="info"):
    with EV_LOCK:
        EVENTS.insert(0, {"t": time.time(), "msg": msg, "level": level})
        del EVENTS[150:]


def who(spiffe_id, agent_names):
    m = re.search(r"/nestedA/(agent\d+)/workload$", spiffe_id or "")
    if m:
        return f"{m.group(1)} workload"
    if spiffe_id in agent_names:
        return f"{agent_names[spiffe_id]} 的 agent"
    return spiffe_id or "?"


def workload_status(container_ok, banned, identity_revoked, tree, stale, silent):
    # 撤銷／封鎖優先：被封鎖的衛星容器會停止，但畫面要顯示「已封鎖」而不是「離線」
    if banned:
        return "banned"
    if identity_revoked:
        return "revoked_id"
    if tree == "revoked":
        return "revoked_cert"
    if not container_ok:
        return "offline"
    if stale:
        return "stale"
    if tree == "live":
        return "isolated" if silent is not None and silent > LEADER_SILENCE else "valid"
    if tree == "unregistered":
        return "unregistered"
    return "pending"


REVOKED_HOLD = 8   # 秒：剛撤銷的憑證至少顯示紅色這麼久（見 poll）
REVOKE_SEEN = {}   # 已撤銷憑證的序號 -> 儀表板第一次看到它被撤銷的時間
# 撤銷單張憑證後，被撤銷那張憑證剩餘效期 > RENEW_BEFORE_EXPIRY 秒時，頁面倒數
# 「剩餘效期 − RENEW_BEFORE_EXPIRY」；之後只顯示「即將取得新憑證」，新憑證進樹後回到「有效」。
# 20 秒＝x30 憑證（效期 40 秒：30 秒＋NotBefore 往前推的 10 秒）效期過半的時間點，
# SPIRE agent 要過了這一刻才會換發，所以倒數一定先歸零
RENEW_BEFORE_EXPIRY = 20   # 秒
RENEW_GOT = {}     # 已撤銷憑證的序號 -> (新憑證登記進樹的時間, 新憑證序號)


def poll():
    now = time.time()
    tele_mismatch = use_running_telemetry()
    states = container_states()
    agents, spire_ok = spire_agents()
    rc, st, err = admin("state", timeout=15)
    link_up = ground_link_state()
    leader_down = leader_problem()
    errors = []
    if leader_down:
        errors.append(leader_down)
        with LINKSIM_LOCK:
            auto = LINKSIM["mode"] == "orbit" and not LINKSIM["forced_cut"]
        waiting = None
        if auto and recoverable(leader_down) and link_up == "up":
            with KICK_LOCK:
                kicking = KICK["running"]
            if ROOT_AGENT_DOWN in leader_down:
                # 只有容器裡的 spire-agent 沒在跑：交給 agent-supervisor 與過境開始時的重啟（kick），
                # 不用 recover-leader
                waiting = "spire-agent 由過境開始時的重啟處理" if not kicking else "過境開始時正在重啟 root-agent"
            elif kicking:
                waiting = "過境開始時正在重啟 root-agent"
            else:
                waiting = test_running() or root_agent_wait()
            if not waiting:
                recover_leader("星地鏈路可通")
        with RECOVER_LOCK:
            RECOVER["waiting"] = waiting
    else:
        with RECOVER_LOCK:
            RECOVER["waiting"] = None
    if rc != 0 or not st:
        errors.append("讀不到撤銷樹（smt-manager）：" + err)
        st = {"root": {}, "leaves": [], "revoked_leaves": [], "revoked_ids": []}
    if not spire_ok:
        errors.append("讀不到 nestedA-server 的 agent 清單")
    if tele_mismatch:
        errors.append(tele_mismatch)
    profile = read_profile()
    if profile is None:
        errors.append("找不到 .env，未知的部署版本（用 scripts/set-env.sh <profile> 部署後會產生）")
    linksim = linksim_state()
    if SUDO_TC_ERROR in (linksim["error"] or ""):
        errors.append(SUDO_TC_ERROR)
    error = "\n".join(errors) or None

    live = {l["serial"]: l for l in st.get("leaves") or []}
    revoked = {l["serial"]: l for l in st.get("revoked_leaves") or []}
    revoked_ids = set(st.get("revoked_ids") or [])
    # 每張已撤銷憑證第一次被看到的時間（儀表板啟動前就撤銷的記成 0，不會在啟動時閃紅）
    first = not REVOKE_SEEN.get("_started")
    REVOKE_SEEN["_started"] = 1
    for x in revoked:
        REVOKE_SEEN.setdefault(x, 0 if first else now)
    for x in [x for x in REVOKE_SEEN if x != "_started" and x not in revoked]:
        del REVOKE_SEEN[x]
    sp = st.get("spire") or {}
    unreg = {u["serial"]: u for u in sp.get("unregistered") or []}
    live_by_id = {}
    for l in live.values():
        live_by_id.setdefault(l["spiffe_id"], []).append(l)
    agent_names = {a["id"]: s for s, a in agents.items()}
    # 撤銷單張憑證後，同一個身分的新憑證第一次出現在樹上的時間（實際花了幾秒）
    for x in [x for x in RENEW_GOT if x not in revoked]:
        del RENEW_GOT[x]
    for x, l in revoked.items():
        seen = REVOKE_SEEN.get(x)
        if not seen or x in RENEW_GOT or l.get("spiffe_id") in revoked_ids:
            continue
        newer = [(ts(n.get("registered")), n["serial"]) for n in live_by_id.get(l["spiffe_id"], [])
                 if n["serial"] != x]
        newer = [(t, sn) for t, sn in newer if t and t >= seen - 1]
        if newer:
            got, ns = min(newer)
            RENEW_GOT[x] = (got, ns)
            event(f"{who(l['spiffe_id'], agent_names)} 撤銷的憑證 {x[:8]}.. → {max(0, round(got - seen))} 秒後"
                  f"取得新憑證 {ns[:8]}..")

    def tree_of(serial):
        if serial in live:
            return "live", None
        if serial in revoked:
            return "revoked", revoked[serial].get("revoked_why") or "已撤銷"
        if serial in unreg:
            return "unregistered", None
        return "missing", None

    nodes, workloads = [], []
    for s in SATS:
        num = s[5:]
        agent_c = states.get(f"nestedA-{s}", "未建立")
        node_c = states.get(f"satnode{num}", "未建立")
        a = agents.get(s, {})
        tw, age_w = tele(s)
        ta, age_a = tele(s + "-agent")
        tw, ta = tw or {}, ta or {}
        container_ok = agent_c == "running" and node_c == "running"

        # workload SVID
        serial = tw.get("serial") or ""
        tree, why = tree_of(serial) if serial else ("missing", None)
        if tree != "live" and wid(s) in live_by_id:  # satnode 還沒回報新憑證，但樹上已經有
            cur = max(live_by_id[wid(s)], key=lambda l: l.get("registered", ""))
            serial, tree, why = cur["serial"], "live", None
        # 剛被撤銷的憑證至少顯示 REVOKED_HOLD 秒：x30 下撤銷後 0–15 秒就會換發新憑證，
        # 新憑證一進樹，上面就會改顯示它，紅色常常還沒畫出來（頁面每 2 秒更新）就消失。
        # 但同一個身分的新憑證已經進樹（RENEW_GOT）時不再保留：撤銷單張憑證後頁面只會看到
        # 「已撤銷（xx 秒後取得新憑證）」的倒數，新憑證一到就回到「有效」
        recent = [(REVOKE_SEEN[x], x) for x, l in revoked.items()
                  if l.get("spiffe_id") == wid(s) and x not in RENEW_GOT
                  and now - REVOKE_SEEN.get(x, 0) < REVOKED_HOLD]
        if recent:
            serial = max(recent)[1]
            tree, why = "revoked", revoked[serial].get("revoked_why") or "已撤銷"
        # 已撤銷的憑證：倒數到幾時（eta＝到期時間 − RENEW_BEFORE_EXPIRY）
        renew = None
        if tree == "revoked" and wid(s) not in revoked_ids:
            na = ts((revoked.get(serial) or {}).get("not_after"))
            renew = {"eta": na - RENEW_BEFORE_EXPIRY if na else None}
        ll = ts(tw.get("last_leader"))
        silent = now - ll if ll else None
        stale = age_w is None or age_w > STALE_STATUS
        status = workload_status(container_ok, a.get("banned"), wid(s) in revoked_ids, tree, stale, silent)
        note = tw.get("note") or tw.get("last_error") or ""
        if status == "isolated":
            note = ("原因：Leader 停擺（" + leader_down + "）" if leader_down
                    else "原因：收不到 Leader 的訊息（衛星間鏈路或 Leader 的 smt-manager）") + ("。" + note if note else "")
        w = {
            "id": s, "service": s, "path": f"/nestedA/{s}/workload", "spiffe_id": wid(s),
            "serial": serial, "leaf": (live.get(serial) or revoked.get(serial) or {}).get("leaf") or tw.get("leaf"),
            "expiry": ts(tw.get("not_after")), "tree": tree, "why": why, "renew": renew,
            "identity_revoked": wid(s) in revoked_ids,
            "root_seq": (tw.get("root") or {}).get("seq"), "floor": tw.get("revoke_floor"),
            # poi_valid 是成員自己的回報；poi_check 是和 Leader 計算的 PoI 比對的結果
            "poi_valid": tw.get("poi_valid"), "poi_check": poi_check(tw, live, revoked) if not stale else None,
            "data_age": age_w, "leader_silence": silent,
            "note": note, "status": status,
        }
        workloads.append({"id": s, "service": s, "path": w["path"], "revoked": w["status"] in ("revoked_id", "revoked_cert", "banned")})

        # Agent-SVID
        # 先用 satnode 實際登記的序號；SPIRE 記錄的可能是更新的（agent 重新認證後）
        aserial = ta.get("serial") or a.get("serial") or ""
        atree, awhy = tree_of(aserial) if aserial else ("missing", None)
        if atree == "missing" and a.get("serial") and a["serial"] != aserial:
            aserial = a["serial"]
            atree, awhy = tree_of(aserial)
        agent_svid = {"spiffe_id": a.get("id") or ta.get("spiffe_id"), "serial": aserial,
                      "expiry": ts(ta.get("not_after")), "tree": atree, "why": awhy,
                      "identity_revoked": (a.get("id") or ta.get("spiffe_id")) in revoked_ids}

        nodes.append({
            "service": s, "label": s, "container": agent_c, "satnode": node_c,
            "attested": bool(a), "banned": bool(a.get("banned")), "agent_id": a.get("id") or ta.get("spiffe_id"),
            "busy": BUSY.get(s), "agent_svid": agent_svid, "workloads": [w],
            "mtls": {p: {"ok": r.get("ok"), "reason": r.get("reason"), "at": ts(r.get("at"))}
                     for p, r in (tw.get("mtls_outbound") or {}).items()},
        })

    root = st.get("root") or {}
    tree_info = {
        "epoch": root.get("epoch"), "seq": root.get("seq"), "root": root.get("root"),
        "last_revoke": root.get("last_revoke", 0),
        "leaves": len(live), "agent_leaves": sum(1 for l in live.values() if l.get("kind") == "agent"),
        "revoked_ids": sorted(revoked_ids),
        "revoked_leaves": sorted(({"who": who(l["spiffe_id"], agent_names), "serial": l["serial"],
                                   "why": l.get("revoked_why") or "已撤銷", "expiry": ts(l.get("not_after"))}
                                  for l in revoked.values()), key=lambda x: -(x["expiry"] or 0)),
        "spire": {"last_sync": ts(sp.get("last_sync")), "agents": sp.get("agents"), "entries": sp.get("entries"),
                  "banned": [who(b, agent_names) for b in sp.get("banned") or []],
                  "suspended": [who(x, agent_names) for x in sp.get("suspended") or []],
                  "unregistered": [f"{who(u['spiffe_id'], agent_names)} {u['serial'][:8]}.." for u in unreg.values()],
                  "last_event": sp.get("last_event"), "last_error": sp.get("last_error")},
        "state_file": st.get("state_file"), "state_error": st.get("state_error"),
    }
    make_events(tree_info, live, revoked, revoked_ids, unreg, agents, agent_names, states, link_up, leader_down)

    with EV_LOCK:
        events = list(EVENTS[:80])
    return {
        "now": now, "error": error, "telemetry_dir": TELE, "profile": profile,
        "dashboard": {"port": PORT, "port_source": PORT_SOURCE, "port_hint": port_hint(profile)},
        "ground": {"root-server": states.get("root-server", "未建立")},
        "head": {"root-agent": states.get("root-agent", "未建立"), "nestedA-server": states.get("nestedA-server", "未建立"),
                 "smt-manager": states.get("smt-manager", "未建立"), "nested_healthy": spire_ok,
                 "leader_down": leader_down, "recovery": recover_state()},
        "ground_link_up": link_up, "tree": tree_info, "linksim": linksim,
        "workloads": workloads, "verify_log": VERIFY_LOG[:8], "authmatrix": AUTHMATRIX,
        "nodes": nodes, "events": events,
    }


def make_events(tree, live, revoked, revoked_ids, unreg, agents, agent_names, states, link_up, leader_down=None):
    """和上一次比較，把撤銷樹與系統的變化寫進事件紀錄。"""
    cur = {"epoch": tree["epoch"], "live": set(live), "revoked": set(revoked), "ids": set(revoked_ids),
           "unreg": set(unreg), "banned": {s for s, a in agents.items() if a["banned"]},
           "states": dict(states), "link": link_up, "spire_event": tree["spire"]["last_event"],
           "leader_down": leader_down}
    if not PREV:
        PREV.update(cur)
        if tree["seq"] is not None:
            event(f"已連上撤銷樹：第 #{tree['seq']} 版 root，{tree['leaves']} 個葉節點")
        if leader_down:
            event(leader_down, "error")
        return
    if leader_down and leader_down != PREV.get("leader_down"):
        event(leader_down, "error")
    elif PREV.get("leader_down") and not leader_down:
        event("Leader 已恢復運作（root-agent、nestedA-server、smt-manager 都在同一個網路空間運行）")
    if cur["epoch"] and PREV["epoch"] and cur["epoch"] != PREV["epoch"]:
        event("smt-manager 已重新啟動（新的 epoch），衛星會重新登記", "warn")
    for s in sorted(cur["revoked"] - PREV["revoked"]):
        l = revoked[s]
        event(f"撤銷樹：{who(l['spiffe_id'], agent_names)} 的憑證 {s[:8]}.. 已撤銷（{l.get('revoked_why') or '已撤銷'}）",
              "error")
    for i in sorted(cur["ids"] - PREV["ids"]):
        event(f"Leader 移除身分：{who(i, agent_names)}", "error")
    for i in sorted(PREV["ids"] - cur["ids"]):
        event(f"Leader 重新註冊身分：{who(i, agent_names)}")
    new_live = cur["live"] - PREV["live"]
    for s in sorted(new_live):
        event(f"撤銷樹：{who(live[s]['spiffe_id'], agent_names)} 登記新憑證 {s[:8]}..（第 #{tree['seq']} 版附近）")
    for s in sorted(cur["unreg"] - PREV["unreg"]):
        event(f"SPIRE 已簽發但未進入撤銷樹：{who(unreg[s]['spiffe_id'], agent_names)} {s[:8]}..（satnode 沒在運行？）", "warn")
    for s in sorted(cur["banned"] - PREV["banned"]):
        event(f"SPIRE：{s} 的 agent 已被封鎖", "error")
    for s in sorted(PREV["banned"] - cur["banned"]):
        event(f"SPIRE：{s} 的 agent 已解除封鎖")
    for svc, stt in cur["states"].items():
        old = PREV["states"].get(svc)
        if old and old != stt:
            event(f"容器 {svc}：{old} → {stt}", "warn" if stt != "running" else "info")
    # up／cut 之間的變化已經由鏈路模擬的事件（進入／離開可見範圍、手動切斷／恢復）記錄，這裡只記 detached
    if PREV["link"] is not None and link_up is not None and link_up != PREV["link"]:
        if link_up == "detached":
            event("root-server 已不在 ground_link 網路上（被 docker 拔掉，可能是舊版儀表板或測試腳本），"
                  "星地鏈路不通；按「恢復星地鏈路」重新接上", "warn")
        elif PREV["link"] == "detached":
            event("root-server 已接回 ground_link 網路"
                  + ("（目前 netem 遺失 100%）" if link_up == "cut" else ""))
    if cur["spire_event"] and cur["spire_event"] != PREV["spire_event"] and "AttestAgent" not in cur["spire_event"]:
        event(f"SPIRE 端變動：{cur['spire_event']}")
    PREV.update(cur)


def refresh():
    """立刻更新一次狀態（操作完成後呼叫，讓回應帶著最新狀態）。"""
    try:
        s = poll()
        with STATE_LOCK:
            STATE.clear()
            STATE.update(s)
    except Exception as ex:
        event(f"更新失敗：{ex}", "error")
    with STATE_LOCK:
        return dict(STATE)


POLL_LOCK = threading.Lock()


def loop():
    while True:
        with POLL_LOCK:
            refresh()
        WAKE.wait(POLL_SECONDS)
        WAKE.clear()


# ===== 操作：全部交給撤銷程式 =====
def node_state(sat):
    with STATE_LOCK:
        return next((n for n in STATE.get("nodes", []) if n["service"] == sat), None)


def act_revoke(sat):
    rc, data, msg = admin("revoke", "-spiffe-id", wid(sat))
    if rc != 0:
        return False, msg
    event(f"操作：撤銷 {sat} 的 workload 身分（Leader 更新 #{data['seq']}，SPIRE 停止簽發）", "error")
    return True, f"已撤銷 {sat} 的身分，撤銷樹第 #{data['seq']} 版"


def current_leaf(sat):
    """按下按鈕的當下，Leader 樹上 sat 最新的 workload 憑證（leaf, serial）；沒有回傳 (None, None)。
    不用頁面上的資料：x30 下憑證約每 10 秒換一張，頁面（每 2 秒更新、satnode 每 5 秒回報）上的那張
    到按下時常常已被新憑證取代（rotated out），用它撤銷會得到 HTTP 404。"""
    rc, st, _ = admin("state", timeout=15)
    if rc != 0 or not st:
        return None, None
    mine = [l for l in st.get("leaves") or [] if l.get("spiffe_id") == wid(sat) and l.get("kind", "workload") == "workload"]
    if not mine:
        return None, None
    cur = max(mine, key=lambda l: l.get("registered", ""))
    return cur["leaf"], cur["serial"]


def act_revoke_cert(sat):
    # 讀樹到撤銷之間剛好又換發時（HTTP 404）重新讀一次再試，最多 3 次
    msg = ""
    for _ in range(3):
        leaf, serial = current_leaf(sat)
        if not leaf:
            return False, f"{sat} 目前沒有在撤銷樹上的憑證"
        rc, data, msg = admin("revoke", "-leaf", leaf)
        if rc == 0:
            REVOKE_SEEN[serial] = time.time()   # 從按下的這一刻起算顯示紅色的時間
            event(f"操作：撤銷 {sat} 目前的憑證 {serial[:8]}..（Leader 更新 #{data['seq']}；身分仍有效）", "error")
            return True, f"已撤銷 {sat} 的憑證 {serial[:8]}..，下次換發的新憑證會被接受"
        if "404" not in msg and "not in the tree" not in msg:
            break
    return False, msg


def act_unrevoke(sat):
    rc, _, msg = admin("unrevoke", "-spiffe-id", wid(sat))
    if rc != 0:
        return False, msg
    event(f"操作：重新註冊 {sat} 的身分（SPIRE 重建註冊項目，幾秒內換發新憑證）")
    return True, f"已重新註冊 {sat} 的身分"


def act_ban(sat):
    n = node_state(sat)
    if not n or not n.get("agent_id"):
        return False, f"找不到 {sat} 的 agent 身分"
    rc, data, msg = admin("revoke", "-spiffe-id", n["agent_id"])
    if rc != 0:
        return False, msg
    event(f"操作：封鎖衛星 {sat}（Leader 撤銷 agent 身分並在 SPIRE 封鎖，更新 #{data['seq']}）", "error")
    return True, f"已封鎖 {sat}：agent 與它的 workload 憑證都已從撤銷樹撤銷"


def act_unban(sat):
    n = node_state(sat)
    if not n or not n.get("agent_id"):
        return False, f"找不到 {sat} 的 agent 身分"
    if BUSY.get(sat):
        return False, f"{sat} 正在{BUSY[sat]}"
    rc, _, msg = admin("unrevoke", "-spiffe-id", n["agent_id"])
    if rc != 0:
        return False, msg

    def restart():
        # 被封鎖的 agent 程序已結束；解除後重啟 agent，再重啟同一顆衛星的 satnode。
        # 還沒結束就解除的 agent 第一次重啟會被拒絕，所以重試到它穩定運行。
        BUSY[sat] = "重新啟動"
        try:
            agent = ctr(f"nestedA-{sat}")
            for _ in range(4):
                run(["docker", "restart", agent], 60)
                time.sleep(8)
                rc, out, _ = run(["docker", "inspect", "-f", "{{.State.Running}}", agent])
                if out.strip() == "true":
                    break
            run(["docker", "restart", ctr(f"satnode{sat[5:]}")], 60)
            event(f"{sat} 已重新啟動，agent 重新認證後會再次登記")
        finally:
            BUSY.pop(sat, None)
            WAKE.set()

    threading.Thread(target=restart, daemon=True).start()
    event(f"操作：解除封鎖 {sat}（SPIRE 解除封鎖，正在重啟衛星容器）")
    return True, f"已解除封鎖 {sat}，正在重啟衛星（約 10–20 秒）"


ACTIONS = {"revoke": act_revoke, "revoke-cert": act_revoke_cert, "unrevoke": act_unrevoke,
           "ban": act_ban, "unban": act_unban}


def check(src, dst):
    """讓 src 衛星立刻用自己的憑證和 PoI 連 dst 一次（真正的 mTLS + PoI 交換）。"""
    res = {"src": src, "dst": dst, "ok": False, "seen": None}
    rc, out, err = run(["docker", "exec", "-u", "1001", ctr(f"satnode{src[5:]}"), "/opt/sat/bin/satnode",
                        "-role", "check", "-name", src, "-peer", dst], 40)
    try:
        r = json.loads(out)
    except json.JSONDecodeError:
        res["msg"] = oneline(err, out)
        return res
    if r.get("error"):
        res["msg"] = r["error"]
        return res
    mine, theirs = r.get("mine") or {}, r.get("theirs") or {}
    res.update({"ok": bool(r.get("ok")), "seen": r.get("peer_id"), "ms": r.get("ms"),
                "mine": mine, "theirs": theirs, "my_seq": r.get("my_root_seq"), "floor": r.get("my_revoke_floor"),
                "peer_serial": r.get("peer_serial"), "my_serial": r.get("my_serial")})
    if res["ok"]:
        res["msg"] = f"雙方都接受：{mine.get('reason', '')}"
    elif not mine.get("accept"):
        res["msg"] = f"{src} 拒絕 {dst}：{mine.get('reason', '')}"
    else:
        res["msg"] = f"{dst} 拒絕 {src}：{theirs.get('reason', '')}"
    return res


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype):
        b = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(b)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, ensure_ascii=False), "application/json; charset=utf-8")

    def do_GET(self):
        if self.path == "/":
            try:
                with open(INDEX_FILE, encoding="utf-8") as f:
                    self._send(200, f.read(), "text/html; charset=utf-8")
            except OSError:
                self._send(500, f"找不到網頁檔：{INDEX_FILE}", "text/plain; charset=utf-8")
        elif self.path == "/api/tle":
            name, l1, l2 = load_tle()
            self._json(200, {"name": name, "line1": l1, "line2": l2})
        elif self.path == "/api/state":
            # STATE 每 2 秒才更新一次：鏈路模擬的部分換成當下的（每秒 tick 一次），讓網頁的過境時間更準。
            # served_at：送出的時間，網頁用它把畫面時鐘對齊後端的模擬時間
            ls = linksim_state()
            with STATE_LOCK:
                s = {**STATE, "linksim": ls, "served_at": time.time()}
                if s.get("ground_link_up") in ("up", "cut"):     # detached 要 docker inspect，維持 poll 的結果
                    s["ground_link_up"] = "cut" if (ls["netem_ok"] and ls["loss_pct"] is not None
                                                    and ls["loss_pct"] >= 100 and ls["devices"]) else "up"
                body = json.dumps(s, ensure_ascii=False)
            self._send(200, body, "application/json; charset=utf-8")
        else:
            self._send(404, "not found", "text/plain")

    def do_POST(self):
        global AUTHMATRIX
        try:
            n = int(self.headers.get("Content-Length", 0))
            data = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return self._json(400, {"ok": False, "message": "格式錯誤"})

        if self.path == "/api/action":
            act, sat = str(data.get("action", "")), str(data.get("sat", ""))
            if act not in ACTIONS or sat not in SATS:
                return self._json(400, {"ok": False, "message": "不支援的操作或衛星名稱"})
            ok, msg = ACTIONS[act](sat)
            if not ok:
                event(f"操作失敗（{act} {sat}）：{msg}", "error")
            time.sleep(0.3)  # 讓撤銷更新送到各衛星、satnode 寫下新狀態
            with POLL_LOCK:
                state = refresh()
            return self._json(200, {"ok": ok, "message": msg, "state": state})

        if self.path == "/api/linksim":
            # 切換星地鏈路模擬：off＝關閉（清除 netem）、orbit＝依軌道（模擬時間）；舊頁面送的 real 當成 orbit
            mode = str(data.get("mode", ""))
            mode = "orbit" if mode == "real" else mode
            if mode not in ("off", "orbit"):
                return self._json(400, {"ok": False, "message": "mode 只能是 off／orbit"})
            with LINKSIM_LOCK:
                old = LINKSIM["mode"]
                LINKSIM["mode"] = mode
                scale = LINKSIM["time_scale"] or 1
            if mode != old:
                event("鏈路模擬：關閉，星地鏈路一直保持暢通（清除 netem）" if mode == "off"
                      else f"鏈路模擬：開始，依模擬時間（x{scale}）的衛星位置調整星地延遲與遺失率",
                      "warn" if mode == "off" else "info")
            linksim_tick()
            with LINKSIM_LOCK:
                visible = LINKSIM["visible"]
            if mode == "orbit" and old == "off" and visible:
                maybe_kick("開啟鏈路模擬時在過境中")
            WAKE.set()
            return self._json(200, {"ok": True, "linksim": linksim_state()})

        if self.path == "/api/groundlink":
            # 手動切斷＝netem 遺失 100%（root-server 留在網路上）；恢復＝回到依軌道模擬。
            # root-server 不在 ground_link 上（舊狀態）時，恢復會把它接回去：唯一的 docker network 操作，只接不拔
            up = bool(data.get("up"))
            msgs = []
            # 手動切斷只在 1 倍速（real）部署提供（頁面也只在 1 倍速顯示按鈕）；恢復不限，
            # 讓之前切斷的鏈路一定接得回來
            if not up and sim_clock()[0] != 1:
                return self._json(200, {"ok": False, "message": "手動切斷星地鏈路只在 1 倍速（real）部署提供"})
            if up and root_server_attached() is False:
                ok, msg = reconnect_root_server()
                if not ok:
                    event(f"重新接上 root-server 失敗：{msg}", "error")
                    return self._json(200, {"ok": False, "message": msg})
                msgs.append("已把 root-server 接回 ground_link 網路")
            with LINKSIM_LOCK:
                was = LINKSIM["forced_cut"]
                LINKSIM["forced_cut"] = not up
                mode = LINKSIM["mode"]
            linksim_tick()
            with LINKSIM_LOCK:
                err = LINKSIM["error"] if not LINKSIM["netem_ok"] else None
            if not up:
                if err:
                    with LINKSIM_LOCK:
                        LINKSIM["forced_cut"] = was
                    WAKE.set()
                    return self._json(200, {"ok": False, "message": err})
                if not was:
                    event("手動切斷星地鏈路（netem 遺失 100%）", "warn")
                msgs.append("已切斷星地鏈路（netem 遺失 100%，root-server 仍在網路上）")
            else:
                if was:
                    event("恢復星地鏈路：" + ("回到依軌道模擬" if mode != "off" else "鏈路模擬關閉中，清除 netem"))
                msgs.append("已恢復星地鏈路，" + ("回到依軌道模擬" if mode != "off" else "鏈路模擬關閉中，鏈路保持暢通"))
                if err:
                    msgs.append(err)
                # 手動切斷期間進入可見範圍不會 kick；按恢復時若正在過境，現在重啟 root-agent
                with LINKSIM_LOCK:
                    visible = LINKSIM["visible"]
                kicked = bool(was and visible and maybe_kick("按下恢復星地鏈路"))
                if kicked:
                    msgs.append("過境中：重啟 root-agent 讓它立即與地面同步")
                # 使用者明確按了恢復：鏈路現在可通而 Leader 停擺時，不論模式立刻恢復一次
                # （已經 kick 時交給它：root-agent 健康後仍留在舊網路空間才會 recover-leader）
                problem = None if kicked else leader_problem()
                wait = root_agent_wait(check_network=False) if recoverable(problem) else None
                if recoverable(problem) and ground_link_state() == "up" and wait:
                    msgs.append(f"Leader 停擺，{wait}，之後再按一次恢復或執行 {satctl_cmd('recover-leader')}")
                elif recoverable(problem) and ground_link_state() == "up":
                    if recover_leader("按下恢復星地鏈路", force=True):
                        msgs.append("Leader 停擺，正在背景執行 satctl recover-leader（約 1–2 分鐘）")
                    else:
                        msgs.append("Leader 停擺，satctl recover-leader 已在執行中")
            WAKE.set()
            return self._json(200, {"ok": True, "message": "；".join(msgs)})

        if self.path == "/api/verify":
            src, dst = str(data.get("src", "")), str(data.get("dst", ""))
            if src not in SATS or dst not in SATS or src == dst:
                return self._json(400, {"ok": False, "message": "請選擇兩顆不同的衛星"})
            r = check(src, dst)
            r.update({"t": time.time(), "ground_up": ground_link_state(),
                      "src_info": {"id": src, "service": src, "path": f"/nestedA/{src}/workload"},
                      "dst_info": {"id": dst, "service": dst, "path": f"/nestedA/{dst}/workload"}})
            VERIFY_LOG.insert(0, r)
            del VERIFY_LOG[20:]
            event(f"身分驗證 {src} → {dst}：" + ("成功" if r["ok"] else "失敗：" + r["msg"]), "info" if r["ok"] else "error")
            WAKE.set()
            return self._json(200, {"ok": True, "result": r})

        if self.path == "/api/authmatrix":
            pairs = [(a, b) for a in SATS for b in SATS if a != b]
            with ThreadPoolExecutor(max_workers=7) as ex:
                results = list(ex.map(lambda pr: check(*pr), pairs))
            cells = {}
            for r in results:
                cells.setdefault(r["src"], {})[r["dst"]] = {"ok": r["ok"], "msg": r["msg"]}
            AUTHMATRIX = {"t": time.time(), "ground_up": ground_link_state(), "ids": list(SATS), "cells": cells}
            n_ok = sum(1 for r in results if r["ok"])
            event(f"全部互相驗證（mTLS + PoI）：{n_ok}/{len(results)} 組成功", "info" if n_ok == len(results) else "error")
            with POLL_LOCK:
                state = refresh()
            return self._json(200, {"ok": True, "message": f"{n_ok}/{len(results)} 組成功", "state": state})

        self._json(404, {"ok": False, "message": "not found"})

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    import atexit
    import signal
    import sys
    # 先佔用連接埠：同一個埠已經有儀表板在跑時，在碰 netem 之前就結束
    # （不然這一份結束時的清除會拿掉另一份正在套用的 netem）
    try:
        PORT, PORT_SOURCE = choose_port()
    except ValueError:
        sys.exit(f"DASH_PORT={os.environ.get('DASH_PORT')} 不是埠號")
    try:
        server = ThreadingHTTPServer((HOST, PORT), Handler)
    except OSError as ex:
        sys.exit(f"無法使用 {HOST}:{PORT}（{ex.strerror}，{PORT_SOURCE}）：可能已經有一份儀表板在跑，"
                 f"或改用 DASH_PORT=<其他埠>。兩個資料夾部署了同一個 profile 時，兩份儀表板會搶同一個埠，"
                 f"其中一份要用 DASH_PORT 指定別的埠。netem 沒有變動。")
    netem_reset()                       # 清掉上次留下的 netem，從正常鏈路開始
    atexit.register(linksim_clear_on_exit)
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, lambda *_: sys.exit(0))   # 讓 kill 也會走 atexit 清除 netem
    # 從背景（nohup … &）啟動時 SIGINT 會被設成忽略：明確裝回，kill -INT 也和 Ctrl+C 一樣清除 netem
    signal.signal(signal.SIGINT, signal.default_int_handler)
    try:
        linksim_tick()                  # 立刻套用一次，不等第一個輪詢週期
    except Exception as ex:
        LINKSIM["error"] = f"鏈路模擬失敗：{ex}"
    ls = linksim_state()
    if ls["mode"] == "off":
        applied = "未套用（LINK_SIM=off）"
    elif ls["netem_ok"]:
        applied = f"已套用到 {len(ls['devices'])} 個介面（遺失 {ls['loss_pct']}%）"
    else:
        applied = ls["error"] if "沒有生效" in (ls["error"] or "") else f"沒有生效：{ls['error']}"
    print(f"星地鏈路模擬：{'依軌道（模擬時間）' if ls['mode'] == 'orbit' else '關閉'}・倍率 x{ls['time_scale']}"
          f"・sim_epoch {datetime.fromtimestamp(ls['sim_epoch']).isoformat(timespec='seconds')}（{ls['epoch_source']}）"
          f"・bridge {ground_bridge()}・netem {applied}", flush=True)
    if ls["mode"] == "orbit" and ls["visible"] and maybe_kick("儀表板啟動時已在過境中"):
        print("已在過境中：重啟 root-agent 讓它立即與地面同步", flush=True)
    threading.Thread(target=linksim_loop, daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    print(f"儀表板（SMT 撤銷樹版，專案 {PROJECT}）已啟動：http://{HOST}:{PORT}"
          f"（{PORT_SOURCE}{'' if PORT_SOURCE == 'DASH_PORT' else '；DASH_PORT 可覆寫'}）  （Ctrl+C 結束）", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n儀表板結束，清除星地鏈路的 netem")
