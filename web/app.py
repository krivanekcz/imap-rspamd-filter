import http.client
import json
import logging
import os
import re
import secrets
import socket
import sqlite3
import struct
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo
import ipaddress
from email.utils import parseaddr
from html import escape

from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from fastapi.security import HTTPBasic, HTTPBasicCredentials

# Set at build time by ./deploy.sh from GitVersion (see GitVersion.yml).
__version__ = os.getenv("APP_VERSION", "").strip() or "dev"

DB_PATH = os.getenv("DB_PATH", "/data/mail_filter.db")
RSPAMD_STAT_URL = os.getenv("RSPAMD_STAT_URL", "http://rspamd:11334/stat")
RSPAMD_PASSWORD = os.getenv("RSPAMD_PASSWORD", "")
DASHBOARD_USER = os.getenv("DASHBOARD_USER", "admin")
DASHBOARD_PASSWORD = os.getenv("DASHBOARD_PASSWORD", "")
LISTS_DIR = os.getenv("LISTS_DIR", "/lists")
DOCKER_API_URL = os.getenv("DOCKER_API_URL", "")
GEOIP_DB = os.getenv("GEOIP_DB", "/app/geoip/dbip-country-lite.mmdb")

app = FastAPI(title="Mail Filter Dashboard", version=__version__, docs_url=None, redoc_url=None, openapi_url=None)


class _QuietPolling(logging.Filter):
    """Keep the Logs/Admin tabs' polling out of the access log; it would
    otherwise flood the very log those tabs display."""
    def filter(self, record: logging.LogRecord) -> bool:
        return not any(p in record.getMessage() for p in ('"GET /api/logs', '"GET /api/containers', '"GET /api/learn'))


logging.getLogger("uvicorn.access").addFilter(_QuietPolling())
security = HTTPBasic()


def require_auth(creds: HTTPBasicCredentials = Depends(security)) -> None:
    if not DASHBOARD_PASSWORD:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "DASHBOARD_PASSWORD is not set")
    user_ok = secrets.compare_digest(creds.username.encode(), DASHBOARD_USER.encode())
    pass_ok = secrets.compare_digest(creds.password.encode(), DASHBOARD_PASSWORD.encode())
    if not (user_ok and pass_ok):
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED, "Invalid credentials", headers={"WWW-Authenticate": "Basic"}
        )


def get_conn():
    conn = sqlite3.connect(DB_PATH, timeout=5)
    conn.row_factory = sqlite3.Row
    return conn


def query(sql: str) -> list:
    try:
        conn = get_conn()
        try:
            return conn.execute(sql).fetchall()
        finally:
            conn.close()
    except sqlite3.OperationalError:
        return []


def query_args(sql: str, args: tuple) -> list:
    try:
        conn = get_conn()
        try:
            return conn.execute(sql, args).fetchall()
        finally:
            conn.close()
    except sqlite3.OperationalError:
        return []


# --------------------------------------------------------------------------- periods

PERIODS = {
    "today": "Today",
    "yesterday": "Y'day",
    "week": "This week",
    "lastweek": "Last week",
    "month": "This month",
    "lastmonth": "Last month",
    "total": "Total",
}


def local_zone(name: str | None) -> ZoneInfo | timezone:
    """The browser's time zone (sent as a cookie), else TZ, else UTC."""
    for candidate in (name, os.getenv("TZ")):
        if candidate:
            try:
                return ZoneInfo(candidate)
            except (ValueError, KeyError, OSError):
                pass
    return timezone.utc


def period_bounds(period: str, now: datetime) -> tuple[str | None, str | None]:
    """[start, end) of a period in now's time zone, as stored UTC timestamps.

    Weeks start on Monday. 'total' is unbounded: (None, None).
    """
    day = now.replace(hour=0, minute=0, second=0, microsecond=0)
    month = day.replace(day=1)
    prev_month = (month - timedelta(days=1)).replace(day=1)
    week = day - timedelta(days=day.weekday())
    start, end = {
        "today": (day, None),
        "yesterday": (day - timedelta(days=1), day),
        "week": (week, None),
        "lastweek": (week - timedelta(days=7), week),
        "month": (month, None),
        "lastmonth": (prev_month, month),
    }.get(period, (None, None))

    def utc(d: datetime | None) -> str | None:
        # Local midnight -> UTC; fold/DST gaps are resolved by zoneinfo.
        return d.replace(tzinfo=now.tzinfo).astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S") if d else None
    return utc(start), utc(end)


def period_where(bounds: tuple[str | None, str | None], account: str = "") -> tuple[str, tuple]:
    start, end = bounds
    conds, args = [], []
    if account:
        conds.append("account = ?")
        args.append(account)
    if start:
        conds.append("ts >= ?")
        args.append(start)
    if end:
        conds.append("ts < ?")
        args.append(end)
    return ("WHERE " + " AND ".join(conds)) if conds else "", tuple(args)


def overview_url(period: str, account: str) -> str:
    query = urllib.parse.urlencode({"period": period, **({"account": account} if account else {})})
    return f"?{query}#overview"


def _chip(label: str, href: str, on: bool) -> str:
    current = " aria-current='page'" if on else ""
    return f"<a class='fchip{' on' if on else ''}' href='{e(href)}'{current}>{e(label)}</a>"


def periods_html(current: str, account: str = "") -> str:
    links = "".join(_chip(label, overview_url(key, account), key == current) for key, label in PERIODS.items())
    return f"<nav class='periods' aria-label='Time period'>{links}</nav>"


def accounts_nav_html(accounts: list[str], current: str, period: str) -> str:
    """One chip per mailbox; nothing to choose from with a single one."""
    if len(accounts) < 2 and not current:
        return ""
    links = _chip("All accounts", overview_url(period, ""), not current) + "".join(
        _chip(a, overview_url(period, a), a == current) for a in accounts)
    return f"<nav class='periods accounts-nav' aria-label='Account'>{links}</nav>"


def get_rspamd_stat():
    req = urllib.request.Request(RSPAMD_STAT_URL)
    if RSPAMD_PASSWORD:
        req.add_header("Password", RSPAMD_PASSWORD)
    try:
        with urllib.request.urlopen(req, timeout=3) as resp:
            return json.loads(resp.read().decode())
    except Exception as e:
        return {"error": str(e)}


# --------------------------------------------------------------------------- sender lists
# Plain rspamd map files (one entry per line), read by the multimap rules in
# rspamd/local.d/multimap.conf. rspamd reloads a file when its mtime changes.

LISTS = ("blacklist", "whitelist")
KINDS = {"address": "from", "domain": "domain"}
_ADDR_RE = re.compile(r"^[a-z0-9!#$%&'*+/=?^_`{|}~.-]+@([a-z0-9-]+\.)+[a-z0-9-]{2,63}$")
_DOMAIN_RE = re.compile(r"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")
_lists_lock = threading.Lock()


def _map_path(lst: str, kind: str) -> str:
    return os.path.join(LISTS_DIR, f"{lst}_{KINDS[kind]}.map")


def _read_map(path: str) -> list[str]:
    try:
        with open(path, encoding="utf-8") as f:
            return [ln.strip() for ln in f if ln.strip() and not ln.lstrip().startswith("#")]
    except FileNotFoundError:
        return []


def _write_map(path: str, entries: list[str]) -> None:
    # Write-then-rename, so rspamd never reads a half-written file.
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".tmp-")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write("# Managed by the mail filter dashboard\n")
        f.writelines(f"{x}\n" for x in sorted(set(entries)))
    os.chmod(tmp, 0o644)  # rspamd runs as another user
    os.replace(tmp, path)


def init_lists() -> None:
    try:
        os.makedirs(LISTS_DIR, exist_ok=True)
        for lst in LISTS:
            for kind in KINDS:
                if not os.path.exists(_map_path(lst, kind)):
                    _write_map(_map_path(lst, kind), [])
    except OSError:
        pass  # dashboard still works read-only; list edits will report the error


def all_lists() -> dict:
    return {lst: {kind: _read_map(_map_path(lst, kind)) for kind in KINDS} for lst in LISTS}


def sender_parts(sender: str | None) -> tuple[str, str]:
    addr = parseaddr(sender or "")[1].strip().lower()
    if not _ADDR_RE.match(addr):
        return "", ""
    return addr, addr.rsplit("@", 1)[1]


class ListEntry(BaseModel):
    list: str
    kind: str
    value: str
    log_id: int | None = None   # message the entry was added from, to move it too


class MoveRequest(BaseModel):
    log_id: int
    target: str


class MarkRequest(BaseModel):
    log_id: int
    kind: str   # 'spam' or 'ham'


def request_move(log_id: int, target: str, learn: str | None = None) -> dict | None:
    """Queue a move of the message to target ('inbox' or 'spam').

    With learn ('spam'/'ham') the agent also teaches rspamd Bayes the message
    as that, even when it is already in the target folder.
    The account's agent does the work (only it has the mailbox password).
    Returns the request, or None when there is nothing to do.
    """
    if target not in ("inbox", "spam"):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Unknown folder")
    conn = get_conn()
    try:
        row = conn.execute(
            "SELECT account, COALESCE(folder, CASE WHEN moved = 1 THEN 'spam' ELSE 'inbox' END) AS folder "
            "FROM logs WHERE id = ?", (log_id,)
        ).fetchone()
        if row is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "No such message")
        if row["folder"] == target and not learn:
            return None
        pending = conn.execute(
            "SELECT id FROM move_requests WHERE log_id = ? AND status = 'pending' AND target = ? "
            "AND learn IS ?", (log_id, target, learn),
        ).fetchone()
        if pending:
            return {"id": pending["id"], "target": target, "learn": learn}
        with conn:
            cur = conn.execute(
                "INSERT INTO move_requests (ts, account, log_id, target, learn) "
                "VALUES (strftime('%Y-%m-%d %H:%M:%S', 'now'), ?, ?, ?, ?)",
                (row["account"], log_id, target, learn),
            )
        return {"id": cur.lastrowid, "target": target, "learn": learn}
    except sqlite3.OperationalError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, f"Can't queue the move: {exc}") from exc
    finally:
        conn.close()


def _check_entry(entry: ListEntry) -> str:
    value = entry.value.strip().lower()
    if entry.list not in LISTS or entry.kind not in KINDS:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Unknown list")
    pattern = _ADDR_RE if entry.kind == "address" else _DOMAIN_RE
    if len(value) > 254 or not pattern.match(value):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, f"Not a valid {entry.kind}")
    return value


def require_same_origin(request: Request) -> None:
    """Browsers resend basic-auth credentials on cross-site requests, so refuse
    anything a foreign page could forge: it can't set custom headers without a
    CORS preflight, which this app never approves."""
    if request.headers.get("x-dashboard") != "1":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Missing dashboard header")
    origin = request.headers.get("origin")
    if origin and origin.split("://", 1)[-1] != request.headers.get("host"):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Cross-origin request refused")


init_lists()


@app.get("/api/lists", dependencies=[Depends(require_auth)])
def get_lists():
    return all_lists()


@app.post("/api/lists", dependencies=[Depends(require_auth), Depends(require_same_origin)])
def add_to_list(entry: ListEntry):
    value = _check_entry(entry)
    other = "whitelist" if entry.list == "blacklist" else "blacklist"
    try:
        with _lists_lock:
            # An entry lives on one list only: listing it here takes it off the other.
            other_path = _map_path(other, entry.kind)
            others = _read_map(other_path)
            if value in others:
                _write_map(other_path, [x for x in others if x != value])
            path = _map_path(entry.list, entry.kind)
            _write_map(path, _read_map(path) + [value])
    except OSError as exc:
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, f"Can't write list: {exc}") from exc
    # Blacklisting moves the message to spam, whitelisting back to the inbox.
    target = "spam" if entry.list == "blacklist" else "inbox"
    move = request_move(entry.log_id, target) if entry.log_id else None
    return {**all_lists(), "move": move}


@app.post("/api/moves", dependencies=[Depends(require_auth), Depends(require_same_origin)])
def move_message(req: MoveRequest):
    """Move one message without listing its sender (e.g. a false positive)."""
    return {"move": request_move(req.log_id, req.target)}


@app.post("/api/mark", dependencies=[Depends(require_auth), Depends(require_same_origin)])
def mark_message(req: MarkRequest):
    """Mark one message as spam (learn it as spam, move it to Spam) or as ham
    (learn it as ham, move it back to INBOX). The sender's lists are untouched."""
    if req.kind not in ("spam", "ham"):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Mark as spam or ham")
    return {"move": request_move(req.log_id, "spam" if req.kind == "spam" else "inbox", learn=req.kind)}


@app.get("/api/moves/{move_id}", dependencies=[Depends(require_auth)])
def move_status(move_id: int):
    rows = query_args(
        "SELECT m.status, m.result, m.target, m.learn, m.log_id, "
        "COALESCE(l.folder, CASE WHEN l.moved = 1 THEN 'spam' ELSE 'inbox' END) AS folder "
        "FROM move_requests m JOIN logs l ON l.id = m.log_id WHERE m.id = ?", (move_id,))
    if not rows:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such move")
    return dict(rows[0])


@app.post("/api/lists/remove", dependencies=[Depends(require_auth), Depends(require_same_origin)])
def remove_from_list(entry: ListEntry):
    value = _check_entry(entry)
    try:
        with _lists_lock:
            path = _map_path(entry.list, entry.kind)
            _write_map(path, [x for x in _read_map(path) if x != value])
    except OSError as exc:
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, f"Can't write list: {exc}") from exc
    return all_lists()


# --------------------------------------------------------------------------- filter settings, bulk learning
# Both go through the shared DB: the agents read the threshold before each
# inbox check and carry out learn requests for their own account.

THRESHOLD_MAX = 30.0
THRESHOLD_STEP = 0.5


def _settings() -> dict:
    return {r["key"]: r["value"] for r in query("SELECT key, value FROM settings")}


def _float(value, default: float) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def threshold_info() -> dict:
    s = _settings()
    ham = _float(s.get("ham_threshold"), 2.0)
    return {
        "spam": _float(s.get("spam_threshold"), 8.0),
        "ham": ham,
        "min": ham + THRESHOLD_STEP,
        "max": THRESHOLD_MAX,
        "step": THRESHOLD_STEP,
        # For the "how many would be spam" preview.
        "scores": [r["score"] for r in query(
            "SELECT score FROM logs WHERE score IS NOT NULL ORDER BY id DESC LIMIT 200")],
        "ready": bool(s),   # False until an agent with settings support has started
    }


class Threshold(BaseModel):
    value: float


@app.get("/api/settings/threshold", dependencies=[Depends(require_auth)])
def get_threshold():
    return threshold_info()


@app.post("/api/settings/threshold", dependencies=[Depends(require_auth), Depends(require_same_origin)])
def set_threshold(body: Threshold):
    info = threshold_info()
    if not info["ready"]:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "The agents haven't created the settings yet")
    value = round(body.value / THRESHOLD_STEP) * THRESHOLD_STEP
    if not info["min"] <= value <= THRESHOLD_MAX:
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            f"Threshold must be between {info['min']:g} and {THRESHOLD_MAX:g}")
    conn = get_conn()
    try:
        with conn:
            conn.execute("INSERT OR REPLACE INTO settings VALUES ('spam_threshold', ?, "
                         "strftime('%Y-%m-%d %H:%M:%S', 'now'))", (str(value),))
    except sqlite3.OperationalError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, f"Can't save: {exc}") from exc
    finally:
        conn.close()
    return threshold_info()


def _accounts() -> list[str]:
    return [r["account"] for r in query(
        "SELECT account FROM folder_state UNION SELECT account FROM logs ORDER BY account")]


def learn_info() -> dict:
    latest = query("""
        SELECT r.* FROM learn_requests r
        JOIN (SELECT account, MAX(id) AS id FROM learn_requests GROUP BY account) m ON m.id = r.id
        ORDER BY r.account""")
    by_account = {r["account"]: dict(r) for r in latest}
    stat = get_rspamd_stat()
    bayes = {f.get("class") or f.get("symbol"): {"learns": f.get("revision", 0),
                                                  "min": (f.get("classifier") or {}).get("min_learns", 200)}
             for f in stat.get("statfiles", [])} if "error" not in stat else {}
    return {
        "accounts": [by_account.get(a, {"account": a}) for a in _accounts()],
        "bayes": bayes,
        "busy": any(r.get("status") in ("pending", "running") for r in by_account.values()),
    }


@app.get("/api/learn", dependencies=[Depends(require_auth)])
def get_learn():
    return learn_info()


class LearnRequest(BaseModel):
    kind: str = "spam"   # 'spam': learn the Spam folders; 'ham': learn INBOX


@app.post("/api/learn", dependencies=[Depends(require_auth), Depends(require_same_origin)], status_code=202)
def start_learn(req: LearnRequest | None = None):
    kind = req.kind if req else "spam"
    if kind not in ("spam", "ham"):
        raise HTTPException(422, "kind must be 'spam' or 'ham'")
    accounts = _accounts()
    if not accounts:
        raise HTTPException(status.HTTP_409_CONFLICT, "No accounts have been checked yet")
    conn = get_conn()
    try:
        with conn:
            for account in accounts:
                busy = conn.execute(
                    "SELECT 1 FROM learn_requests WHERE account = ? AND status IN ('pending', 'running')",
                    (account,)).fetchone()
                if not busy:
                    conn.execute("INSERT INTO learn_requests (ts, account, kind) "
                                 "VALUES (strftime('%Y-%m-%d %H:%M:%S', 'now'), ?, ?)", (account, kind))
    except sqlite3.OperationalError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, f"Can't queue learning: {exc}") from exc
    finally:
        conn.close()
    return learn_info()


# --------------------------------------------------------------------------- docker (logs, restarts)
# Talks to docker-proxy, which only lets list/inspect/logs/restart through.
# Only containers of this compose project are ever shown or touched.

# Restart-all order: dependencies first, the proxy and the dashboard itself last.
RESTART_ORDER = ["unbound", "redis", "rspamd"]
SELF_SERVICE = "web-ui"
PROXY_SERVICE = "docker-proxy"
_restarting: dict[str, float] = {}   # service -> started (epoch); shown in the Admin tab
_restart_lock = threading.Lock()


class DockerError(Exception):
    pass


def _docker(method: str, path: str, timeout: float = 10) -> tuple[int, bytes]:
    if not DOCKER_API_URL:
        raise DockerError("DOCKER_API_URL is not set")
    u = urllib.parse.urlsplit(DOCKER_API_URL)
    conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=timeout)
    try:
        conn.request(method, path)
        resp = conn.getresponse()
        return resp.status, resp.read()
    except (OSError, http.client.HTTPException) as exc:
        raise DockerError(f"Docker API unreachable: {exc}") from exc
    finally:
        conn.close()


def _docker_json(path: str):
    code, body = _docker("GET", path)
    if code != 200:
        raise DockerError(f"Docker API {path.split('?')[0]}: HTTP {code}")
    return json.loads(body)


_project: str | None = None


def compose_project() -> str:
    """The project this dashboard belongs to, read from its own container labels."""
    global _project
    if _project is None:
        me = _docker_json(f"/containers/{urllib.parse.quote(socket.gethostname())}/json")
        _project = me["Config"]["Labels"].get("com.docker.compose.project", "")
        if not _project:
            raise DockerError("dashboard is not running under docker compose")
    return _project


def project_containers() -> list[dict]:
    flt = json.dumps({"label": [f"com.docker.compose.project={compose_project()}"]})
    out = []
    for c in _docker_json("/containers/json?all=1&filters=" + urllib.parse.quote(flt)):
        labels = c.get("Labels", {})
        status = c.get("Status", "")
        health = "healthy" if "(healthy)" in status else "unhealthy" if "(unhealthy)" in status else \
            "starting" if "health: starting" in status else ""
        out.append({
            "service": labels.get("com.docker.compose.service", c["Names"][0].lstrip("/")),
            "id": c["Id"],
            "state": c.get("State", ""),
            "status": status,
            "health": health,
            "image": c.get("Image", ""),
            "restarting": c.get("State") == "restarting" or
                          labels.get("com.docker.compose.service") in _restarting,
        })
    return sorted(out, key=lambda c: c["service"])


def _parse_ts(ts: str) -> int:
    """'2026-12-18T17:24:01.066123456Z' -> ns since epoch (Docker trims trailing zeros)."""
    main, _, frac = ts.rstrip("Z").partition(".")
    sec = datetime.strptime(main, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
    return int(sec) * 1_000_000_000 + int((frac + "000000000")[:9])


def _demux(raw: bytes) -> list[tuple[str, str]]:
    """Split Docker's multiplexed log stream into (stream, line)."""
    lines, i = [], 0
    while i + 8 <= len(raw) and raw[i] in (0, 1, 2) and raw[i + 1:i + 4] == b"\0\0\0":
        stream, size = raw[i], struct.unpack(">I", raw[i + 4:i + 8])[0]
        chunk = raw[i + 8:i + 8 + size]
        i += 8 + size
        name = "stderr" if stream == 2 else "stdout"
        lines += [(name, ln) for ln in chunk.decode("utf-8", "replace").splitlines()]
    if i == 0 and raw:  # TTY container: plain text
        lines = [("stdout", ln) for ln in raw.decode("utf-8", "replace").splitlines()]
    return lines


def container_logs(cid: str, since_ns: int, tail: int) -> list[dict]:
    q = {"stdout": 1, "stderr": 1, "timestamps": 1, "tail": tail}
    if since_ns:
        q["since"] = f"{since_ns // 1_000_000_000}.{since_ns % 1_000_000_000:09d}"
    code, body = _docker("GET", f"/containers/{cid}/logs?{urllib.parse.urlencode(q)}")
    if code != 200:
        raise DockerError(f"logs: HTTP {code}")
    out = []
    for stream, line in _demux(body):
        ts, _, text = line.partition(" ")
        try:
            ns = _parse_ts(ts)
        except ValueError:
            continue
        if ns > since_ns:
            out.append({"ns": ns, "s": stream, "t": text})
    return out


def _wait_for_proxy(seconds: float) -> None:
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            _docker("GET", "/containers/json?limit=1", timeout=2)
            return
        except DockerError:
            time.sleep(1)


def _restart_services(services: list[str]) -> None:
    by_service = {c["service"]: c["id"] for c in project_containers()}
    for svc in services:
        cid = by_service.get(svc)
        if not cid:
            _restarting.pop(svc, None)
            continue
        if svc == SELF_SERVICE:
            time.sleep(1)  # let the HTTP response reach the browser first
        try:
            _docker("POST", f"/containers/{cid}/restart?t=10", timeout=40)
        except DockerError:
            pass  # restarting the proxy (or ourselves) cuts the connection
        finally:
            _restarting.pop(svc, None)
        if svc == PROXY_SERVICE:
            _wait_for_proxy(30)


def start_restart(services: list[str]) -> None:
    with _restart_lock:
        busy = [s for s in services if s in _restarting]
        if busy:
            raise HTTPException(status.HTTP_409_CONFLICT, f"Already restarting: {', '.join(busy)}")
        now = time.time()
        for svc in services:
            _restarting[svc] = now
    threading.Thread(target=_restart_services, args=(services,), daemon=True).start()


def _docker_call(fn):
    try:
        return fn()
    except DockerError as exc:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(exc)) from exc


@app.get("/api/containers", dependencies=[Depends(require_auth)])
def api_containers():
    return _docker_call(project_containers)


@app.get("/api/logs", dependencies=[Depends(require_auth)])
def api_logs(since: int = 0, tail: int = 200):
    """New log lines of all project containers since a ns cursor, oldest first."""
    tail = max(1, min(tail, 1000))

    def collect():
        lines, errors = [], []
        for c in project_containers():
            if c["state"] not in ("running", "restarting", "exited"):
                continue
            try:
                lines += [{**ln, "c": c["service"]} for ln in container_logs(c["id"], since, tail)]
            except DockerError as exc:
                errors.append(f"{c['service']}: {exc}")
        lines.sort(key=lambda ln: ln["ns"])
        cursor = max([since] + [ln["ns"] for ln in lines])
        return {"lines": lines[-2000:], "cursor": cursor, "errors": errors}

    return _docker_call(collect)


@app.post("/api/containers/{service}/restart",
          dependencies=[Depends(require_auth), Depends(require_same_origin)], status_code=202)
def api_restart(service: str):
    services = {c["service"] for c in _docker_call(project_containers)}
    if service not in services:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such service in this stack")
    start_restart([service])
    return {"restarting": [service]}


@app.post("/api/restart-all", dependencies=[Depends(require_auth), Depends(require_same_origin)], status_code=202)
def api_restart_all():
    services = [c["service"] for c in _docker_call(project_containers)]
    tail = [s for s in (PROXY_SERVICE, SELF_SERVICE) if s in services]
    first = [s for s in RESTART_ORDER if s in services]
    middle = sorted(s for s in services if s not in first and s not in tail)
    order = first + middle + tail
    start_restart(order)
    return {"restarting": order}


# --------------------------------------------------------------------------- GeoIP
# Local DB-IP country database baked into the image: no IP leaves the server.

_geo_reader = None
_geo_loaded = False


def _geo():
    global _geo_reader, _geo_loaded
    if not _geo_loaded:
        _geo_loaded = True
        try:
            import maxminddb
            _geo_reader = maxminddb.open_database(GEOIP_DB)
        except Exception:  # noqa: BLE001 - missing/broken DB just means no flags
            _geo_reader = None
    return _geo_reader


def country_of(ip: str | None) -> tuple[str, str] | None:
    """(ISO code, English name) for a public IP, or None."""
    if not ip:
        return None
    try:
        if not ipaddress.ip_address(ip).is_global:
            return None
        rec = _geo().get(ip) if _geo() else None
    except (ValueError, TypeError):
        return None
    country = (rec or {}).get("country") or {}
    code = country.get("iso_code")
    if not code or len(code) != 2:
        return None
    return code.upper(), (country.get("names") or {}).get("en", code)


def flag(code: str) -> str:
    return "".join(chr(0x1F1E6 + ord(ch) - ord("A")) for ch in code)


# --------------------------------------------------------------------------- rendering

VERDICT_CLASS = {"SPAM": "spam", "HAM": "ham", "GRAYZONE": "gray"}


def e(value) -> str:
    return escape("" if value is None else str(value))


def parse_symbols(text: str | None) -> list[tuple[str, float | None]]:
    """'SYM:1.5, OTHER:-0.1' -> [('SYM', 1.5), ('OTHER', -0.1)]"""
    out = []
    for part in (text or "").split(","):
        name, _, score = part.strip().rpartition(":")
        if not name:
            name, score = part.strip(), ""
        try:
            out.append((name, float(score)))
        except ValueError:
            if name:
                out.append((name, None))
    return out


def symbol_chips(text: str | None) -> str:
    chips = []
    for name, score in parse_symbols(text):
        cls = "pos" if score and score > 0 else "neg" if score and score < 0 else ""
        val = f"<b>{score:+g}</b>" if score is not None else ""
        chips.append(f"<span class='chip {cls}'>{e(name)}{val}</span>")
    return "".join(chips)


def when(ts: str | None) -> str:
    """Stored timestamps are UTC; the browser rewrites them to local time."""
    return f"<time datetime='{e(ts)}Z'>{e(ts)} UTC</time>"


def fmt_uptime(seconds) -> str:
    try:
        s = int(seconds)
    except (TypeError, ValueError):
        return "?"
    d, s = divmod(s, 86400)
    h, s = divmod(s, 3600)
    m = s // 60
    return f"{d}d {h}h" if d else f"{h}h {m}m" if h else f"{m}m"


def tile(label: str, value, cls: str = "", sub: str = "") -> str:
    sub_html = f"<div class='sub'>{sub}</div>" if sub else ""
    return f"<div class='tile {cls}'><div class='label'>{label}</div><div class='value'>{value}</div>{sub_html}</div>"


def summary_html(stats: list, likely_ham: int = 0, rescued: int = 0) -> str:
    totals: dict[str, int] = {}
    for r in stats:
        totals[r["decision"]] = totals.get(r["decision"], 0) + r["cnt"]
    moved = sum(r["moved"] or 0 for r in stats)
    checked = sum(totals.values())
    spam = totals.get("SPAM", 0)
    return "<section class='tiles'>" + "".join([
        tile("Checked", checked),
        tile("Spam", spam, "spam", f"{moved} moved"),
        tile("Grayzone", totals.get("GRAYZONE", 0), "gray"),
        tile("Ham", totals.get("HAM", 0), "ham", " · ".join(
            ([f"<span class='warn'>{likely_ham} in Spam folder</span>"] if likely_ham else [])
            + ([f"{rescued} rescued"] if rescued else []))),
    ]) + "</section>"


def accounts_html(stats: list, period: str = "today", current: str = "") -> str:
    accounts: dict[str, dict] = {}
    for r in stats:
        a = accounts.setdefault(r["account"], {"live": 0, "dry": 0, "moved": 0})
        a[r["decision"]] = r["cnt"]
        a["live"] += r["live"] or 0
        a["dry"] += r["dry"] or 0
        a["moved"] += r["moved"] or 0
    if not accounts:
        return "<p class='empty'>No data yet</p>"
    cards = []
    for name, a in accounts.items():
        total = sum(a.get(k, 0) for k in VERDICT_CLASS)
        bar = "".join(
            f"<span class='{cls}' style='flex:{a.get(k, 0)}'></span>"
            for k, cls in VERDICT_CLASS.items() if a.get(k)
        )
        cards.append(f"""
        <div class='account'>
          <div class='row'><a class='name' href='{e(overview_url(period, "" if name == current else name))}'
            title='{"Show all accounts" if name == current else "Show only this account"}'>{e(name)}</a>
            <span class='muted'>{total} checked</span></div>
          <div class='bar'>{bar}</div>
          <div class='legend'>
            <span><i class='dot spam'></i>Spam {a.get('SPAM', 0)}</span>
            <span><i class='dot gray'></i>Grayzone {a.get('GRAYZONE', 0)}</span>
            <span><i class='dot ham'></i>Ham {a.get('HAM', 0)}</span>
          </div>
          <div class='muted small'>{a['live']} live · {a['dry']} dry run · {a['moved']} moved</div>
        </div>""")
    return "".join(cards)


def rspamd_html(rspamd: dict) -> tuple[str, str]:
    """Returns (status dot class, card body)."""
    if "error" in rspamd:
        return "down", f"<p class='error'>Can't reach rspamd: {e(rspamd['error'])}</p>"
    bayes = "".join(
        f"<span class='chip'>{e(s.get('symbol', '?'))}<b>{e(s.get('revision', 0))}</b></span>"
        for s in rspamd.get("statfiles", [])
    ) or "<span class='muted'>no statfiles</span>"
    actions = "".join(
        f"<span class='chip'>{e(k)}<b>{e(v)}</b></span>"
        for k, v in sorted(rspamd.get("actions", {}).items(), key=lambda kv: -kv[1])
    ) or "<span class='muted'>-</span>"
    body = f"""
      <div class='kv'>
        <div><span class='muted'>Scanned</span><b>{e(rspamd.get('scanned', '?'))}</b></div>
        <div><span class='muted'>Learned</span><b>{e(rspamd.get('learned', 0))}</b></div>
        <div><span class='muted'>Uptime</span><b>{fmt_uptime(rspamd.get('uptime'))}</b></div>
        <div><span class='muted'>Version</span><b>{e(rspamd.get('version', '?'))}</b></div>
      </div>
      <h3>Bayes</h3><div class='chips'>{bayes}</div>
      <h3>rspamd actions</h3>
      <p class='muted small'>rspamd's own score levels, not the agent's verdicts. &ldquo;greylist&rdquo; is only a level
      here: greylisting itself is off.</p>
      <div class='chips'>{actions}</div>"""
    return "up", body


# value -> (state, word, explanation) for the Details section.
SPF_TEXT = {
    "pass": ("ok", "pass", "the sending server is allowed to send for this domain"),
    "fail": ("bad", "fail", "the sending server is NOT allowed to send for this domain"),
    "softfail": ("warn", "softfail", "the domain says this server probably shouldn't send its mail"),
    "neutral": ("", "neutral", "the domain makes no statement about this server"),
    "error": ("warn", "error", "could not be checked (DNS or record error)"),
    "none": ("", "none", "the domain publishes no SPF record"),
    "unchecked": ("", "not checked", "the sender's IP or envelope sender is unknown "
                                     "(some providers, e.g. seznam.cz, strip it)"),
}
DKIM_TEXT = {
    "valid": ("ok", "pass", "valid signature"),
    "invalid": ("bad", "fail", "signature present but invalid"),
    "error": ("warn", "error", "signature could not be checked"),
    "none": ("", "none", "the message is not signed"),
}
DMARC_TEXT = {
    "pass": ("ok", "pass", "the From domain is genuine"),
    "fail": ("bad", "fail", "the From domain is not proven: possibly spoofed"),
    "error": ("warn", "error", "could not be checked"),
    "none": ("", "none", "the From domain publishes no DMARC policy"),
}


def _col(r, key: str):
    """A column's value, or None for rows from before the column existed."""
    return r[key] if key in r.keys() else None


def auth_checks(r) -> list[tuple[str, str, str, str]]:
    """(name, state, word, explanation) of each recorded check, for the pills and Details."""
    out = []
    for name, key, texts in (("DKIM", "dkim", DKIM_TEXT), ("SPF", "spf", SPF_TEXT), ("DMARC", "dmarc", DMARC_TEXT)):
        value = _col(r, key)
        if value not in texts:
            continue
        state, word, why = texts[value]
        if key == "dkim":
            sig = _col(r, "dkim_detail") or ""
            domains = ", ".join(sorted({d.rsplit(":", 1)[0] for d in sig.split(", ") if ":" in d}))
            if value == "valid" and not _col(r, "dkim_aligned"):
                state, why = "warn", "valid signature, but from a different domain than the sender"
            why += f" ({domains})" if domains else ""
        out.append((name, state, word, why))
    return out


def pills_html(r, decision: str, cls: str) -> str:
    """The card's one row of pills: verdict and score, DKIM, SPF, DMARC."""
    pills = [f"<span class='pill verdict {cls}'>{e(decision)}<span class='score'>{r['score']:.1f}</span></span>"]
    for name, state, word, why in auth_checks(r):
        warn = "<span aria-hidden='true'>⚠</span> " if state == "bad" else ""
        pills.append(f"<span class='pill {state}' title='{name} {word}: {e(why)}'>{warn}{name}</span>")
    return f"<div class='pills'>{''.join(pills)}</div>"


def details_html(r, addr: str) -> str:
    """Everything technical about a message, as labelled rows. Rows without a
    value (or logged before it was recorded) are left out."""
    rows = []

    def row(label: str, value: str) -> None:
        rows.append(f"<dt>{label}</dt><dd>{value}</dd>")

    if addr:
        row("Address", e(addr))
    reply_to = _col(r, "reply_to")
    if reply_to and reply_to != addr:
        row("Reply-To", e(reply_to))
    ip = _col(r, "ip")
    if ip:
        c = country_of(ip)
        row("Server", f"<span class='ip'>{e(ip)}</span>" + (f" · {e(c[1])}" if c else ""))
        rdns, helo = _col(r, "rdns"), _col(r, "helo")
        if rdns:
            row("Hostname", e(rdns))
        if helo and helo != rdns:
            row("HELO", e(helo))
        if _col(r, "asn"):
            row("Network", f"AS{e(_col(r, 'asn'))}")
    if _col(r, "mailer"):
        row("Sent with", e(_col(r, "mailer")))
    for name, state, word, why in auth_checks(r):
        row(name, f"<b class='{state}'>{word}</b> · {e(why)}")
    score = f"{r['score']:.2f}"
    if _col(r, "marked"):
        score += f" · rspamd said {e(r['decision'])}, you marked it"
    if r["dry_run"]:
        score += " · dry run, never moved"
    row("Score", score)
    symbols = symbol_chips(r["symbols"])
    if symbols:
        row("Symbols", f"<div class='chips'>{symbols}</div>")
    return f"<details><summary>Details</summary><dl>{''.join(rows)}</dl></details>"


def folder_fact(folder: str, pending: str | None = None) -> str:
    """Where the message is now, or where it is being moved."""
    if pending:
        return f"<span class='fold moving'>→ {'Spam' if pending == 'spam' else 'Inbox'}…</span>"
    return f"<span class='fold'>{'Spam' if folder == 'spam' else 'Inbox'}</span>"


def card_head(subject: str | None, ts: str | None) -> str:
    return f"""<div class='mhead'>
        <div class='subject'>{e(subject) or "<span class='muted'>(no subject)</span>"}</div>
        <span class='when'>{when(ts)}</span>
      </div>"""


def card_from(sender: str | None, ip: str | None = None) -> str:
    """The sender, after the flag of the country the message was sent from."""
    addr = sender_parts(sender)[0]
    name = parseaddr(sender or "")[0].strip()
    c = country_of(ip) if ip else None
    country = (f"<span class='flag' role='img' title='Sent from {e(c[1])}' aria-label='Sent from {e(c[1])}'>"
               f"{flag(c[0])}</span>") if c else ""
    return (f"<div class='from' title='{e(sender)}'>{country}<span class='who'>{e(name or addr or sender or '')}</span>"
            + (f"<span class='addr'>{e(addr)}</span>" if name and addr else "") + "</div>")


def card_place(folder: str, account: str | None) -> str:
    """'account › folder', or just the folder when the page shows one account."""
    acct = f"<span class='acct'>{e(account)}</span> › " if account else ""
    return f"<span class='fact'>{acct}{folder}</span>"


def list_facts(symbols: str | None) -> list[str]:
    """Whether the user's own sender lists weighed in when this was scored."""
    names = [name for name, _ in parse_symbols(symbols)]
    return [f"<span class='fact'>{word} by you</span>"
            for prefix, word in (("USER_BLACKLIST_", "blacklisted"), ("USER_WHITELIST_", "whitelisted"))
            if any(n.startswith(prefix) for n in names)]


def by_day(rows, render, zone, headings: bool = True) -> str:
    """Cards, newest first, under a heading per day in the viewer's time zone."""
    out, last, today = [], None, datetime.now(zone).date()
    for r in rows:
        if headings:
            try:
                d = datetime.strptime(r["ts"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).astimezone(zone).date()
            except (TypeError, ValueError):
                d = last
            if d and d != last:
                last, ago = d, (today - d).days
                name = {0: "Today", 1: "Yesterday"}.get(
                    ago, f"{d:%A} {d.day} {d:%B}" + (f" {d.year}" if d.year != today.year else ""))
                out.append(f"<h3 class='day'>{name}</h3>")
        out.append(render(r))
    return "".join(out)


def message_html(r, show_account: bool = True) -> str:
    """A card: subject and time, sender, a row of pills, a line of plain facts
    (account, folder, how it got there, category) and any problem with where the
    message is. All else is under Details."""
    marked = _col(r, "marked")
    decision = marked.upper() if marked else r["decision"]
    cls = VERDICT_CLASS.get(decision, "gray")
    found_in = None if marked else _col(r, "found_in")   # the user's verdict settles it
    facts = [card_place(folder_fact(r["folder"], r["pending_move"]), r["account"] if show_account else None)]
    alerts = []
    if marked:
        facts.append("<span class='fact mark'>marked by you</span>")
    elif found_in == "spam":
        if _col(r, "rescued"):
            facts.append("<span class='fact found'>rescued</span>")
        elif decision == "HAM" and r["folder"] == "spam":
            alerts.append("<div class='alert place'>Probably not spam: your provider put it in Spam</div>")
        else:
            facts.append("<span class='fact found'>caught by provider</span>")
    elif decision == "SPAM" and not r["dry_run"] and r["folder"] == "inbox" and not r["moved"]:
        alerts.append("<div class='alert place'>Scored as spam but not moved</div>")
    facts += list_facts(r["symbols"])
    if _col(r, "newsletter"):
        facts.append("<span class='fact'>newsletter</span>")

    addr, domain = sender_parts(r["sender"])
    reply_to = _col(r, "reply_to")
    menu = (
        f" data-addr='{e(addr)}' data-domain='{e(domain)}' data-log-id='{r['id']}' data-folder='{e(r['folder'])}'"
        + (f" data-reply-to='{e(reply_to)}'" if reply_to and reply_to != addr else "")
        + (" data-dmarc-fail='1'" if _col(r, "dmarc") == "fail" else "") +
        f" tabindex='0' role='button'"
        f" aria-haspopup='dialog' aria-label='Sender actions for {e(addr)}'"
        if addr else ""
    )
    return f"""
    <article class='msg {cls}{" menu" if addr else ""}'{menu}>
      {card_head(r['subject'], r['ts'])}
      {card_from(r['sender'], _col(r, 'ip'))}
      {pills_html(r, decision, cls)}
      <div class='foot'>
        <div class='facts'>{''.join(facts)}</div>
        {''.join(alerts)}
        {details_html(r, addr)}
      </div>
    </article>"""


def learned_html(r) -> str:
    """A Bayes training, laid out like a message card."""
    cls = "spam" if r["kind"] == "spam" else "ham"
    return f"""
    <article class='msg {cls}'>
      {card_head(r['subject'], r['ts'])}
      {card_from(r['sender'])}
      <div class='pills'><span class='pill verdict {cls}'>{e(cls)}</span></div>
      <div class='facts'>{card_place(e(r['folder']), r['account'])}<span class='fact'>{e(r['result'])}</span></div>
    </article>"""


LIST_LABEL = {"blacklist": "Blacklist", "whitelist": "Whitelist"}


def lists_html(lists: dict) -> str:
    groups = []
    for lst in LISTS:
        chips = "".join(
            f"<span class='chip entry {('pos' if lst == 'blacklist' else 'neg')}'>{e(v)}"
            f"<button class='x' data-list='{lst}' data-kind='{kind}' data-value='{e(v)}'"
            f" aria-label='Remove {e(v)} from {lst}'>×</button></span>"
            for kind in KINDS for v in lists[lst][kind]
        ) or "<span class='muted small'>empty</span>"
        groups.append(f"<h3>{LIST_LABEL[lst]}</h3><div class='chips'>{chips}</div>")
    return "".join(groups)


CSS = """
:root {
  color-scheme: dark;
  --bg: #000; --card: #0d0d0f; --card2: #16161a; --line: #24242a;
  --text: #ececf1; --muted: #8b8b96;
  --r: 3px;
  --spam: #ff5a5f; --ham: #34d399; --gray: #fbbf24; --accent: #7c9cff;
}
* { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; }
body {
  margin: 0; background: var(--bg); color: var(--text);
  font: 15px/1.45 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  padding: max(16px, env(safe-area-inset-top)) max(14px, env(safe-area-inset-right))
           max(24px, env(safe-area-inset-bottom)) max(14px, env(safe-area-inset-left));
}
main { max-width: 1200px; margin: 0 auto; display: grid; gap: 14px; }
header { display: flex; align-items: center; gap: 10px; padding: 4px 2px 6px; }
header h1 { font-size: 1.3rem; margin: 0; font-weight: 650; letter-spacing: -0.01em; }
header .grow { flex: 1; }
header .title { display: flex; flex-direction: column; min-width: 0; }
header .ver { font-size: 0.72rem; color: var(--muted); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
h2 { font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted);
     margin: 0 0 10px; font-weight: 600; }
h3 { font-size: 0.85rem; margin: 14px 0 8px; font-weight: 600; }
.card { background: var(--card); border: 1px solid var(--line); border-radius: var(--r); padding: 16px; min-width: 0; }
.muted { color: var(--muted); }
.small { font-size: 0.8rem; }
.grow { flex: 1; }
.empty { color: var(--muted); margin: 4px 0; }
.error { color: var(--spam); margin: 0; }
.row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.ellipsis { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }

.status { flex: none; white-space: nowrap; display: inline-flex; align-items: center; gap: 6px; font-size: 0.8rem; color: var(--muted);
          background: var(--card); border: 1px solid var(--line); padding: 5px 10px; border-radius: var(--r); }
.status i { width: 8px; height: 8px; border-radius: 1px; background: var(--ham); box-shadow: 0 0 8px var(--ham); }
.status.down i { background: var(--spam); box-shadow: 0 0 8px var(--spam); }

.tiles { display: grid; grid-template-columns: repeat(2, 1fr); gap: 10px; }
.tile { background: var(--card); border: 1px solid var(--line); border-radius: var(--r); padding: 14px 16px; }
.tile .label { font-size: 0.78rem; color: var(--muted); }
.tile .value { font-size: 1.9rem; font-weight: 700; letter-spacing: -0.02em; font-variant-numeric: tabular-nums; }
.tile .sub { font-size: 0.78rem; color: var(--muted); }
.tile.spam .value { color: var(--spam); } .tile.ham .value { color: var(--ham); } .tile.gray .value { color: var(--gray); }

.account + .account { margin-top: 16px; padding-top: 16px; border-top: 1px solid var(--line); }
.account .name { font-weight: 600; flex: 1; min-width: 0; overflow-wrap: anywhere; }
.bar { display: flex; height: 8px; border-radius: var(--r); overflow: hidden; background: var(--card2); margin: 10px 0 8px; gap: 2px; }
.bar span { min-width: 4px; }
.bar .spam, .dot.spam { background: var(--spam); } .bar .ham, .dot.ham { background: var(--ham); }
.bar .gray, .dot.gray { background: var(--gray); }
.legend { display: flex; flex-wrap: wrap; gap: 4px 14px; font-size: 0.82rem; margin-bottom: 4px; }
.dot { display: inline-block; width: 8px; height: 8px; border-radius: 1px; margin-right: 6px; }

.kv { display: grid; grid-template-columns: repeat(2, 1fr); gap: 8px; }
.kv div { background: var(--card2); border-radius: var(--r); padding: 8px 12px; display: flex; flex-direction: column; }
.kv span { font-size: 0.75rem; } .kv b { font-variant-numeric: tabular-nums; }

.chips { display: flex; flex-wrap: wrap; gap: 6px; }
.chip { display: inline-flex; gap: 6px; align-items: center; font-size: 0.75rem; padding: 3px 9px;
        border-radius: var(--r); background: var(--card2); border: 1px solid var(--line); color: var(--text);
        font-family: ui-monospace, "SF Mono", "Roboto Mono", monospace; overflow-wrap: anywhere; }
.chip b { font-weight: 600; color: var(--muted); }
.chip.pos b { color: var(--spam); } .chip.neg b { color: var(--ham); }

.list { display: grid; gap: 10px; }
.day { grid-column: 1 / -1; margin: 8px 0 0; font-size: 0.8rem; color: var(--muted); }
.day:first-child { margin-top: 0; }
.msg { background: var(--card2); border-radius: var(--r); padding: 11px 14px 10px; border-left: 3px solid var(--line);
       min-width: 0; display: grid; gap: 3px; align-content: start; }
.msg.spam { border-left-color: var(--spam); } .msg.ham { border-left-color: var(--ham); } .msg.gray { border-left-color: var(--gray); }
.mhead { display: flex; align-items: baseline; gap: 10px; min-width: 0; }
.msg .subject { flex: 1; min-width: 0; font-weight: 600; overflow-wrap: anywhere;
                display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical; overflow: hidden; }
.mhead .when { flex: none; font-size: 0.75rem; color: var(--muted); font-variant-numeric: tabular-nums; }
.from { display: flex; gap: 6px; font-size: 0.8rem; color: var(--muted); min-width: 0; white-space: nowrap; }
.from .flag { flex: none; }
.from .who { color: #c4c4cc; overflow: hidden; text-overflow: ellipsis; flex: 0 1 auto; min-width: 0; }
.from .addr { overflow: hidden; text-overflow: ellipsis; flex: 0 100 auto; min-width: 0; }
.facts { display: flex; flex-wrap: wrap; align-items: center; gap: 3px 4px;
         font-size: 0.8rem; color: var(--muted); }
.fact { overflow-wrap: anywhere; }
.fact:not(:last-child)::after { content: " ·"; }
.fold { color: #c4c4cc; }
.fold.moving { animation: pulse 1.2s ease-in-out infinite; }
.alert { font-size: 0.8rem; color: var(--gray); }
.alert::before { content: "⚠ "; }
.pills { display: flex; flex-wrap: wrap; gap: 3px; margin: 5px 0 2px; }
.pill { display: inline-flex; align-items: center; gap: 4px; font-size: 0.68rem; font-weight: 600; line-height: 1.5;
        padding: 2px 5px; border-radius: var(--r); white-space: nowrap; background: rgba(139,139,150,.14); color: var(--muted); }
.pill.verdict { font-weight: 700; text-transform: uppercase; letter-spacing: 0.03em; }
.pill .score { font-weight: 600; letter-spacing: 0; opacity: .8; font-variant-numeric: tabular-nums; }
.pill.spam, .pill.bad { background: rgba(255,90,95,.14); color: var(--spam); }
.pill.ham, .pill.ok { background: rgba(52,211,153,.14); color: var(--ham); }
.pill.gray, .pill.warn { background: rgba(251,191,36,.14); color: var(--gray); }
/* "Details" sits at the right end of the facts line; what it opens goes below. */
.foot { position: relative; min-width: 0; }
.foot .facts { padding-right: 68px; }
.foot summary { position: absolute; top: -8px; right: -14px; padding: 9px 14px 10px; }
summary { cursor: pointer; font-size: 0.72rem; color: var(--muted); list-style: none; padding: 2px 0; width: max-content; }
summary::-webkit-details-marker { display: none; }
summary::before { content: "▸ "; } details[open] summary::before { content: "▾ "; }
dl { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 5px 12px; margin: 6px 0 2px; font-size: 0.8rem; }
dt { color: var(--muted); }
dd { margin: 0; color: #c4c4cc; overflow-wrap: anywhere; }
dd b { font-weight: 600; } dd b.ok { color: var(--ham); } dd b.bad { color: var(--spam); } dd b.warn { color: var(--gray); }
dd .ip { font-family: ui-monospace, "SF Mono", "Roboto Mono", monospace; }

@keyframes pulse { 50% { opacity: .45; } }
.sheet .hint { margin: 14px 0 0; }
.attrib { text-align: center; font-size: 0.72rem; color: #55555f; margin: 4px 0 0; }
.attrib a { color: inherit; }
.msg.menu { cursor: pointer; transition: background .15s; -webkit-tap-highlight-color: transparent; }
.msg.menu:hover, .msg.menu:focus-visible { background: #1c1c22; outline: none; }
.chip.entry { padding-right: 4px; }
.x { background: none; border: 0; color: var(--muted); font-size: 1rem; line-height: 1; padding: 2px 6px;
     cursor: pointer; border-radius: var(--r); }
.x:hover { color: var(--text); background: var(--line); }

dialog.sheet { border: 1px solid var(--line); background: var(--card); color: var(--text); padding: 0;
  width: 100%; max-width: 100%; margin: auto 0 0; border-radius: var(--r);
  padding-bottom: env(safe-area-inset-bottom); }
dialog.sheet[open] { animation: up .18s ease-out; }
dialog.sheet::backdrop { background: rgba(0,0,0,.7); }
@keyframes up { from { transform: translateY(30px); opacity: 0; } }
.sheet .grab { width: 40px; height: 4px; border-radius: var(--r); background: var(--line); margin: 10px auto 4px; }
.sheet .body { padding: 8px 18px 18px; }
.sheet .who { font-weight: 600; overflow-wrap: anywhere; margin: 4px 0 2px; }
.sheet .reply { font-size: 0.8rem; color: var(--muted); overflow-wrap: anywhere; }
.sheet .reply b { color: var(--text); font-weight: 600; }
.sheet .reply.warn, .sheet .reply.warn b { color: var(--gray); }
.sheet .group { margin-top: 14px; }
.sheet .group .label { font-size: 0.75rem; color: var(--muted); margin-bottom: 6px; overflow-wrap: anywhere; }
.sheet .group .label b { color: var(--text); font-weight: 600; }
.sheet .btns { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; }
.sheet .group[data-kind="message"] .btns { margin-bottom: 8px; }
.sheet button.act { font: inherit; font-size: 0.9rem; font-weight: 600; padding: 12px; border-radius: var(--r);
  border: 1px solid var(--line); background: var(--card2); color: var(--text); cursor: pointer; }
.sheet button.act.white { color: var(--ham); } .sheet button.act.black { color: var(--spam); }
.sheet button.act.on.white { background: rgba(52,211,153,.14); border-color: rgba(52,211,153,.4); }
.sheet button.act.on.black { background: rgba(255,90,95,.14); border-color: rgba(255,90,95,.4); }
.sheet button.act:disabled, .sheet button.move:disabled { opacity: .5; }
.sheet button.move { display: block; width: 100%; font: inherit; font-size: 0.9rem; font-weight: 600; padding: 12px;
  border-radius: var(--r); border: 1px solid var(--line); background: var(--card2); color: var(--text); cursor: pointer; }
.tile .sub .warn { color: var(--gray); }
.sheet .cancel { display: block; width: 100%; margin-top: 16px; font: inherit; padding: 12px; border-radius: var(--r);
  border: 0; background: var(--line); color: var(--text); cursor: pointer; }
.toast { position: fixed; left: 50%; bottom: calc(20px + env(safe-area-inset-bottom)); transform: translateX(-50%);
  background: #1c1c22; border: 1px solid var(--line); color: var(--text); padding: 10px 16px; border-radius: var(--r);
  font-size: 0.85rem; opacity: 0; transition: opacity .2s; pointer-events: none; z-index: 10; max-width: 90vw; }
.toast.show { opacity: 1; } .toast.err { color: var(--spam); }

.tabs { display: flex; gap: 4px; background: var(--card); border: 1px solid var(--line); border-radius: var(--r);
        padding: 4px; position: sticky; top: max(8px, env(safe-area-inset-top)); z-index: 5; }
.tabs a { flex: 1; text-align: center; padding: 9px 10px; border-radius: var(--r); color: var(--muted);
          text-decoration: none; font-weight: 600; font-size: 0.9rem; -webkit-tap-highlight-color: transparent; }
.tabs a.on { background: var(--card2); color: var(--text); box-shadow: inset 0 0 0 1px var(--line); }
.tab { display: grid; gap: 14px; min-width: 0; }
.tab[hidden] { display: none; }
code { font-family: ui-monospace, "SF Mono", "Roboto Mono", monospace; font-size: 0.85em;
       background: var(--card2); padding: 1px 5px; border-radius: var(--r); }

.btn { font: inherit; font-weight: 600; font-size: 0.9rem; padding: 10px 16px; border-radius: var(--r);
       border: 1px solid var(--line); background: var(--card2); color: var(--text); cursor: pointer; }
.btn.small { font-size: 0.8rem; padding: 6px 12px; border-radius: var(--r); }
.btn.danger { color: var(--spam); border-color: rgba(255,90,95,.35); }
.btn:disabled { opacity: .5; cursor: default; }

.logs-card { position: relative; padding: 12px; }
.logbar { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 10px; }
.fchip { font: inherit; font-size: 0.75rem; padding: 4px 10px; border-radius: var(--r); cursor: pointer;
         border: 1px solid var(--line); background: var(--card2); color: var(--muted); }
.fchip.on { color: var(--text); border-color: var(--accent); }
.periods { display: flex; gap: 6px; overflow-x: auto; scrollbar-width: none; padding: 1px; }
.periods::-webkit-scrollbar { display: none; }
.periods .fchip { flex: none; text-decoration: none; font-size: 0.8rem; padding: 6px 12px; }
.accounts-nav { margin-top: 8px; }
.account a.name { color: inherit; text-decoration: none; }
h2 .count { text-transform: none; letter-spacing: 0; font-weight: 500; margin-left: 4px; }
.toggle { font-size: 0.8rem; color: var(--muted); display: inline-flex; gap: 6px; align-items: center; }
.logview { background: #050506; border: 1px solid var(--line); border-radius: var(--r); padding: 8px 10px;
  height: calc(100dvh - 230px); min-height: 300px; overflow: auto; overscroll-behavior: contain;
  font: 11.5px/1.5 ui-monospace, "SF Mono", "Roboto Mono", monospace; }
.logview .ln { white-space: pre-wrap; overflow-wrap: anywhere; padding: 1px 0; }
.logview .ln .c { font-weight: 700; margin-right: 6px; }
.logview .ln .ts { color: #5b5b66; margin-right: 6px; }
.logview .ln.err { color: var(--spam); } .logview .ln.warn { color: var(--gray); }
.jump { position: absolute; right: 24px; bottom: 24px; box-shadow: 0 4px 20px rgba(0,0,0,.6); }

.containers { display: grid; gap: 8px; }
.thr-head { display: flex; align-items: baseline; gap: 10px; flex-wrap: wrap; }
.thr-val { font-size: 2rem; font-weight: 700; color: var(--spam); font-variant-numeric: tabular-nums; }
.slider { -webkit-appearance: none; appearance: none; width: 100%; height: 28px; background: transparent; margin: 8px 0 2px; touch-action: pan-y; }
.slider::-webkit-slider-runnable-track { height: 6px; border-radius: var(--r); background: linear-gradient(90deg, var(--ham), var(--gray) 35%, var(--spam)); }
.slider::-moz-range-track { height: 6px; border-radius: var(--r); background: linear-gradient(90deg, var(--ham), var(--gray) 35%, var(--spam)); }
.slider::-webkit-slider-thumb { -webkit-appearance: none; width: 26px; height: 26px; margin-top: -10px; border-radius: var(--r); background: var(--text); border: 3px solid var(--bg); box-shadow: 0 0 0 1px var(--line); }
.slider::-moz-range-thumb { width: 22px; height: 22px; border-radius: var(--r); background: var(--text); border: 3px solid var(--bg); }
.scale { display: flex; justify-content: space-between; font-size: 0.72rem; color: var(--muted); }
.row-btns { display: flex; gap: 8px; margin-top: 12px; flex-wrap: wrap; }
.bayes { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin: 10px 0; }
.bayes > div { background: var(--card2); border-radius: var(--r); padding: 10px 14px; }
.bayes b { font-size: 1.3rem; font-variant-numeric: tabular-nums; }
.meter { height: 5px; border-radius: var(--r); background: var(--line); margin-top: 6px; overflow: hidden; }
.meter > i { display: block; height: 100%; background: var(--accent); }
.meter.full > i { background: var(--ham); }
.learn-acc { background: var(--card2); border-radius: var(--r); padding: 10px 14px; margin-top: 8px; }
.learn-acc .name { font-weight: 600; }
.ctr { display: flex; align-items: center; gap: 12px; background: var(--card2); border-radius: var(--r); padding: 12px 14px; }
.ctr .info { flex: 1; min-width: 0; }
.ctr .name { font-weight: 600; }
.ctr .st { font-size: 0.78rem; color: var(--muted); overflow-wrap: anywhere; }
.ctr .led { width: 10px; height: 10px; border-radius: 1px; background: var(--muted); flex: none; }
.ctr .led.ok { background: var(--ham); box-shadow: 0 0 8px var(--ham); }
.ctr .led.warn { background: var(--gray); box-shadow: 0 0 8px var(--gray); }
.ctr .led.bad { background: var(--spam); box-shadow: 0 0 8px var(--spam); }

@media (min-width: 700px) {
  .tabs { max-width: 420px; }
  dialog.sheet { max-width: 440px; margin: auto; border-radius: var(--r); }
  .sheet .grab { display: none; }
  body { padding: 28px; }
  .tiles { grid-template-columns: repeat(4, 1fr); }
  .kv { grid-template-columns: repeat(4, 1fr); }
}
@media (min-width: 1000px) {
  .list.wide { grid-template-columns: 1fr 1fr; }
}
"""

JS = r"""
const fmt = new Intl.DateTimeFormat(undefined, {hour: '2-digit', minute: '2-digit'});
document.querySelectorAll('time[datetime]').forEach(t => {
  const d = new Date(t.getAttribute('datetime').replace(' ', 'T'));
  if (isNaN(d)) return;
  t.textContent = fmt.format(d);   // the day is in the heading above
  t.title = d.toLocaleString();
});
document.getElementById('updated').textContent = fmt.format(new Date());

// Refresh every 30 s, but not while the user is in the middle of something.
setInterval(() => {
  if (activeTab() === 'overview' && !document.querySelector('dialog[open], details[open]') && !busy) location.reload();
}, 30000);

let lists = JSON.parse(document.getElementById('lists-data').textContent);
let busy = false, current = null;
const sheet = document.getElementById('sheet');
const toastEl = document.getElementById('toast');
const has = (lst, kind, v) => lists[lst][kind].includes(v);

function toast(msg, err) {
  toastEl.textContent = msg; toastEl.className = 'toast show' + (err ? ' err' : '');
  clearTimeout(toast.t); toast.t = setTimeout(() => toastEl.className = 'toast', 2600);
}

async function api(path, body) {
  busy = true;
  try {
    const r = await fetch(path, {method: 'POST', credentials: 'same-origin',
      headers: {'Content-Type': 'application/json', 'X-Dashboard': '1'}, body: JSON.stringify(body)});
    const data = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(data.detail || ('HTTP ' + r.status));
    const {move, ...rest} = data;
    if (rest.blacklist) { lists = rest; renderLists(); }
    return {move};
  } catch (e) { toast('Failed: ' + e.message, true); return false; }
  finally { busy = false; }
}

function renderSheet() {
  const {addr, domain} = current;
  sheet.querySelector('.who').textContent = addr;
  // Replies going elsewhere is normal for newsletters, a phishing sign when DMARC fails too.
  const rt = current.card.dataset.replyTo || '', rdom = rt.split('@')[1] || '';
  const reply = sheet.querySelector('.reply');
  reply.hidden = !rt;
  if (rt) {
    const other = rdom !== domain && !rdom.endsWith('.' + domain) && !domain.endsWith('.' + rdom);
    const warn = other && current.card.dataset.dmarcFail === '1';
    reply.className = 'reply' + (warn ? ' warn' : '');
    reply.textContent = '';
    reply.append(warn ? '⚠ Replies go to ' : 'Replies go to ');
    const b = document.createElement('b'); b.textContent = rt; reply.append(b);
    if (warn) reply.append(': a different domain, and DMARC failed');
    else if (other) reply.append(' (a different domain)');
  }
  const f = current.card.dataset.folder;
  document.getElementById('sheet-hint').textContent = (f === 'spam'
    ? 'This message is in Spam: whitelisting moves it back to INBOX.'
    : 'This message is in INBOX: blacklisting moves it to Spam.')
    + ' Spam / Not spam teaches rspamd (Bayes) this message and moves it to Spam / INBOX.';
  const mv = sheet.querySelector('button.move');
  mv.textContent = f === 'spam' ? 'Move to INBOX' : 'Move to Spam';
  mv.dataset.target = f === 'spam' ? 'inbox' : 'spam';
  for (const [kind, v] of [['address', addr], ['domain', domain]]) {
    const g = sheet.querySelector(`.group[data-kind="${kind}"]`);
    g.querySelector('.label b').textContent = v;
    g.querySelectorAll('button.act').forEach(b => {
      const on = has(b.dataset.list, kind, v);
      b.classList.toggle('on', on);
      b.textContent = (on ? '✓ ' : '') + (b.dataset.list === 'whitelist' ? 'Whitelist' : 'Blacklist');
      b.setAttribute('aria-pressed', on);
    });
  }
}

function openSheet(card) {
  current = {addr: card.dataset.addr, domain: card.dataset.domain, card, logId: +card.dataset.logId};
  renderSheet(); sheet.showModal();
}

function setFolderBadge(card, folder, moving) {
  const b = card.querySelector('.fold'); if (!b) return;
  const label = folder === 'spam' ? 'Spam' : 'Inbox';
  b.className = moving ? 'fold moving' : 'fold';
  b.textContent = moving ? `→ ${label}…` : label;
  if (moving) return;
  // Once it has moved, a warning about where it was no longer applies.
  if (folder !== card.dataset.folder) card.querySelectorAll('.alert.place').forEach(t => t.remove());
  card.dataset.folder = folder;
}

function setMarked(card, kind) {
  // Show the user's verdict in place of rspamd's, as the page does after a reload.
  const verdict = kind === 'spam' ? 'spam' : 'ham';
  const pill = card.querySelector('.pill.verdict');
  pill.className = 'pill verdict ' + verdict; pill.firstChild.textContent = verdict.toUpperCase();
  card.classList.remove('spam', 'ham', 'gray'); card.classList.add(verdict);
  card.querySelectorAll('.fact.found, .fact.mark, .alert.place').forEach(t => t.remove());
  const mark = document.createElement('span'); mark.className = 'fact mark'; mark.textContent = 'marked by you';
  card.querySelector('.fold').closest('.fact').after(mark);
}

async function followMove(move, card) {
  const where = move.target === 'spam' ? 'Spam' : 'INBOX';
  const what = move.learn ? `Marked as ${move.learn === 'spam' ? 'spam' : 'not spam'}` : null;
  const before = card.dataset.folder;
  setFolderBadge(card, move.target, true);
  busy = true;
  try {
    for (let i = 0; i < 60; i++) {
      await new Promise(r => setTimeout(r, 1500));
      let m;
      try { m = await getJSON(`/api/moves/${move.id}`); } catch (e) { continue; }
      if (m.status === 'pending') continue;
      setFolderBadge(card, m.folder, false);
      if (what && m.status === 'done') setMarked(card, move.learn);
      if (what) toast(m.status === 'done' ? `${what}: ${m.result}` : `Not marked: ${m.result}`, m.status !== 'done');
      else if (m.status === 'done') toast(`Message moved to ${where}`);
      else toast(`Not moved: ${m.result}`, m.status === 'failed');
      return;
    }
    setFolderBadge(card, before, false);
    toast((what ? 'Mark' : 'Move') + ' still pending; is the agent running?', true);
  } finally { busy = false; }
}

document.querySelectorAll('.msg.menu').forEach(card => {
  card.addEventListener('click', ev => {
    if (ev.target.closest('details')) return;   // expanding symbols, not the menu
    openSheet(card);
  });
  card.addEventListener('keydown', ev => {
    if ((ev.key === 'Enter' || ev.key === ' ') && ev.target === card) { ev.preventDefault(); openSheet(card); }
  });
});

sheet.addEventListener('click', async ev => {
  if (ev.target === sheet || ev.target.closest('.cancel')) { sheet.close(); return; }  // backdrop / cancel
  const mv = ev.target.closest('button.move');
  if (mv) {
    mv.disabled = true;
    const res = await api('/api/moves', {log_id: current.logId, target: mv.dataset.target});
    mv.disabled = false;
    if (res && res.move) { sheet.close(); followMove(res.move, current.card); }
    else if (res) toast('Already there');
    return;
  }
  const mk = ev.target.closest('button.mark');
  if (mk) {
    mk.disabled = true;
    const res = await api('/api/mark', {log_id: current.logId, kind: mk.dataset.mark});
    mk.disabled = false;
    if (res && res.move) { sheet.close(); followMove(res.move, current.card); }
    return;
  }
  const b = ev.target.closest('button.act'); if (!b) return;
  const kind = b.closest('.group').dataset.kind;
  const value = kind === 'address' ? current.addr : current.domain;
  const lst = b.dataset.list, removing = has(lst, kind, value);
  b.disabled = true;
  const body = {list: lst, kind, value};
  if (!removing) body.log_id = current.logId;
  const res = await api(removing ? '/api/lists/remove' : '/api/lists', body);
  b.disabled = false;
  if (res) {
    renderSheet();
    toast(removing ? `Removed ${value} from ${lst}` : `Added ${value} to ${lst}`);
    if (res.move) { sheet.close(); followMove(res.move, current.card); }
  }
});

function renderLists() {
  const box = document.getElementById('lists');
  box.innerHTML = '';
  for (const lst of ['blacklist', 'whitelist']) {
    const h = document.createElement('h3'); h.textContent = lst === 'blacklist' ? 'Blacklist' : 'Whitelist';
    const chips = document.createElement('div'); chips.className = 'chips';
    let n = 0;
    for (const kind of ['address', 'domain']) for (const v of lists[lst][kind]) {
      n++;
      const c = document.createElement('span'); c.className = 'chip entry ' + (lst === 'blacklist' ? 'pos' : 'neg');
      c.textContent = v;
      const x = document.createElement('button'); x.className = 'x'; x.textContent = '×';
      Object.assign(x.dataset, {list: lst, kind, value: v}); x.setAttribute('aria-label', `Remove ${v} from ${lst}`);
      c.appendChild(x); chips.appendChild(c);
    }
    if (!n) { const m = document.createElement('span'); m.className = 'muted small'; m.textContent = 'empty'; chips.appendChild(m); }
    box.append(h, chips);
  }
}

document.getElementById('lists').addEventListener('click', async ev => {
  const x = ev.target.closest('button.x'); if (!x) return;
  const {list, kind, value} = x.dataset;
  if (!confirm(`Remove ${value} from the ${list}?`)) return;
  if (await api('/api/lists/remove', {list, kind, value})) toast(`Removed ${value} from ${list}`);
});

// ------------------------------------------------------------------ time zone
// "Today" means the browser's day: tell the server our time zone, and reload
// once if the page was computed for another one.
(() => {
  const tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
  if (!tz) return;
  document.cookie = `tz=${encodeURIComponent(tz)}; path=/; max-age=31536000; SameSite=Lax`;
  if (document.body.dataset.tz !== tz && !sessionStorage.getItem('tz-reloaded')) {
    sessionStorage.setItem('tz-reloaded', '1');
    location.reload();
  }
})();

// ------------------------------------------------------------------ tabs
const TABS = ['overview', 'logs', 'admin'];
function activeTab() { const t = location.hash.slice(1); return TABS.includes(t) ? t : 'overview'; }
function showTab() {
  const t = activeTab();
  for (const name of TABS) {
    document.getElementById('tab-' + name).hidden = name !== t;
    const a = document.querySelector(`.tabs a[data-tab="${name}"]`);
    a.classList.toggle('on', name === t); a.setAttribute('aria-selected', name === t);
  }
  if (t === 'logs') startLogs(); else stopLogs();
  if (t === 'admin') startAdmin(); else stopAdmin();
}
window.addEventListener('hashchange', showTab);

async function getJSON(url) {
  const r = await fetch(url, {credentials: 'same-origin'});
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.detail || ('HTTP ' + r.status));
  return data;
}
async function postJSON(url, body) {
  const headers = {'X-Dashboard': '1'};
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const r = await fetch(url, {method: 'POST', credentials: 'same-origin', headers,
                              body: body === undefined ? undefined : JSON.stringify(body)});
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.detail || ('HTTP ' + r.status));
  return data;
}

// ------------------------------------------------------------------ logs
const COLORS = ['#7c9cff', '#34d399', '#fbbf24', '#f472b6', '#38bdf8', '#a78bfa', '#fb923c', '#4ade80'];
const colorOf = {}; let colorN = 0;
const logView = document.getElementById('log-view'), jumpBtn = document.getElementById('log-jump');
const logErr = document.getElementById('log-error'), filterBox = document.getElementById('log-filter');
let logCursor = 0, logTimer = null, logPaused = false, logFilter = '', logBusy = false;
const MAX_LINES = 3000;
const ERR_RE = /\b(error|err|crit|critical|fatal|traceback|exception)\b/i, WARN_RE = /\b(warn|warning)\b/i;
const tsFmt = new Intl.DateTimeFormat(undefined, {hour: '2-digit', minute: '2-digit', second: '2-digit'});

function atBottom() { return logView.scrollHeight - logView.scrollTop - logView.clientHeight < 40; }
function applyFilter(el) {
  const errorsOnly = document.getElementById('log-errors').checked;
  el.hidden = (logFilter && el.dataset.c !== logFilter) || (errorsOnly && !el.classList.contains('err') && !el.classList.contains('warn'));
}
function addFilterChip(c) {
  if (filterBox.querySelector(`[data-c="${CSS.escape(c)}"]`)) return;
  const b = document.createElement('button'); b.className = 'fchip'; b.dataset.c = c; b.textContent = c;
  b.style.borderLeft = `3px solid ${colorOf[c]}`;
  const chips = [...filterBox.querySelectorAll('.fchip')].slice(1);
  const after = chips.find(x => x.dataset.c > c);
  after ? filterBox.insertBefore(b, after) : filterBox.appendChild(b);
}
filterBox.addEventListener('click', ev => {
  const b = ev.target.closest('.fchip'); if (!b) return;
  logFilter = b.dataset.c;
  filterBox.querySelectorAll('.fchip').forEach(x => x.classList.toggle('on', x === b));
  logView.querySelectorAll('.ln').forEach(applyFilter); logView.scrollTop = logView.scrollHeight;
});
document.getElementById('log-errors').addEventListener('change', () => {
  logView.querySelectorAll('.ln').forEach(applyFilter); logView.scrollTop = logView.scrollHeight;
});
document.getElementById('log-pause').addEventListener('click', ev => {
  logPaused = !logPaused; ev.target.textContent = logPaused ? 'Resume' : 'Pause';
  if (!logPaused) pollLogs();
});
logView.addEventListener('scroll', () => { jumpBtn.hidden = atBottom(); });
jumpBtn.addEventListener('click', () => { logView.scrollTop = logView.scrollHeight; });

async function pollLogs() {
  if (logPaused || logBusy) return;
  logBusy = true;
  try {
    const data = await getJSON(`/api/logs?since=${logCursor}&tail=${logCursor ? 1000 : 300}`);
    logErr.hidden = !data.errors.length; logErr.textContent = data.errors.join(' · ');
    const stick = atBottom(), frag = document.createDocumentFragment();
    for (const ln of data.lines) {
      if (!(ln.c in colorOf)) { colorOf[ln.c] = COLORS[colorN++ % COLORS.length]; addFilterChip(ln.c); }
      const el = document.createElement('div'); el.className = 'ln'; el.dataset.c = ln.c;
      if (ERR_RE.test(ln.t)) el.classList.add('err'); else if (WARN_RE.test(ln.t)) el.classList.add('warn');
      const c = document.createElement('span'); c.className = 'c'; c.style.color = colorOf[ln.c]; c.textContent = ln.c;
      const ts = document.createElement('span'); ts.className = 'ts'; ts.textContent = tsFmt.format(new Date(ln.ns / 1e6));
      el.append(c, ts, document.createTextNode(ln.t)); applyFilter(el); frag.appendChild(el);
    }
    logView.appendChild(frag);
    while (logView.childElementCount > MAX_LINES) logView.firstElementChild.remove();
    if (stick) logView.scrollTop = logView.scrollHeight;
    jumpBtn.hidden = atBottom();
    logCursor = data.cursor;
  } catch (e) {
    logErr.hidden = false; logErr.textContent = 'Can\'t load logs: ' + e.message;
  } finally { logBusy = false; }
}
function startLogs() { if (!logTimer) { pollLogs(); logTimer = setInterval(pollLogs, 2000); } }
function stopLogs() { clearInterval(logTimer); logTimer = null; }

// ------------------------------------------------------------------ admin
const ctrBox = document.getElementById('containers'), adminErr = document.getElementById('admin-error');
let adminTimer = null;

function led(c) {
  if (c.restarting || c.health === 'starting') return 'warn';
  if (c.state !== 'running' || c.health === 'unhealthy') return 'bad';
  return 'ok';
}
async function loadContainers() {
  try {
    const list = await getJSON('/api/containers');
    adminErr.hidden = true;
    ctrBox.innerHTML = '';
    for (const c of list) {
      const row = document.createElement('div'); row.className = 'ctr';
      const l = document.createElement('i'); l.className = 'led ' + led(c);
      const info = document.createElement('div'); info.className = 'info';
      const n = document.createElement('div'); n.className = 'name'; n.textContent = c.service;
      const st = document.createElement('div'); st.className = 'st';
      st.textContent = c.restarting ? 'restarting…' : c.status;
      info.append(n, st);
      const b = document.createElement('button'); b.className = 'btn small'; b.textContent = 'Restart';
      b.disabled = c.restarting; b.dataset.service = c.service;
      row.append(l, info, b); ctrBox.appendChild(row);
    }
  } catch (e) { adminErr.hidden = false; adminErr.textContent = 'Can\'t load containers: ' + e.message; }
}
function startAdmin() {
  if (adminTimer) return;
  loadContainers(); loadThreshold(); loadLearn();
  adminTimer = setInterval(() => { loadContainers(); loadLearn(); }, 3000);
}

// threshold slider
const thr = {el: document.getElementById('thr'), val: document.getElementById('thr-val'),
             prev: document.getElementById('thr-preview'), save: document.getElementById('thr-save'),
             reset: document.getElementById('thr-reset'), info: null};
const f1 = x => Number(x).toFixed(1);
function thrPreview() {
  const i = thr.info; if (!i) return;
  const v = Number(thr.el.value);
  thr.val.textContent = f1(v);
  const n = i.scores.filter(s => s >= v).length, now = i.scores.filter(s => s >= i.spam).length;
  thr.prev.textContent = i.scores.length
    ? `Of the last ${i.scores.length} checked messages, ${n} would be spam` + (v !== i.spam ? ` (${now} now).` : '.')
    : 'No checked messages yet to preview against.';
  const changed = v !== i.spam;
  thr.save.disabled = !changed; thr.reset.hidden = !changed;
}
async function loadThreshold() {
  try {
    const i = await getJSON('/api/settings/threshold');
    if (thr.info && Number(thr.el.value) !== thr.info.spam) { thr.info = i; return thrPreview(); } // keep an unsaved edit
    thr.info = i;
    Object.assign(thr.el, {min: i.min, max: i.max, step: i.step}); thr.el.value = i.spam;
    document.getElementById('thr-min').textContent = f1(i.min);
    document.getElementById('thr-max').textContent = f1(i.max);
    document.getElementById('thr-ham').textContent = f1(i.ham);
    thr.el.disabled = !i.ready;
    thrPreview();
  } catch (e) { thr.prev.textContent = 'Can\'t load the threshold: ' + e.message; }
}
thr.el.addEventListener('input', thrPreview);
thr.reset.addEventListener('click', () => { thr.el.value = thr.info.spam; thrPreview(); });
thr.save.addEventListener('click', async () => {
  thr.save.disabled = true;
  try {
    thr.info = await postJSON('/api/settings/threshold', {value: Number(thr.el.value)});
    thr.el.value = thr.info.spam; thrPreview();
    toast(`Spam threshold set to ${f1(thr.info.spam)}`);
  } catch (e) { toast('Failed: ' + e.message, true); thrPreview(); }
});

// bulk learning
const learnBtns = [...document.querySelectorAll('.learn-btn')], learnBox = document.getElementById('learn-status'),
      bayesBox = document.getElementById('bayes');
function learnLine(a) {
  if (!a.status) return 'Not run yet';
  if (a.status === 'pending') return 'Waiting for the agent…';
  const where = a.kind === 'ham' ? 'INBOX' : 'Spam folder';
  if (a.status === 'running') return a.total == null ? `Opening ${where}…` : `${where}: learning… ${a.done} of ${a.total}`;
  const when = (a.done_ts || '').slice(0, 16).replace('T', ' ');
  return `${where}: ` + (a.status === 'failed' ? 'failed: ' : 'done: ') + (a.result || '') + (when ? ` · ${when} UTC` : '');
}
function renderLearn(d) {
  bayesBox.innerHTML = '';
  for (const [cls, label] of [['spam', 'Spam learned'], ['ham', 'Ham learned']]) {
    const b = d.bayes[cls]; if (!b) continue;
    const box = document.createElement('div');
    const pct = Math.min(100, Math.round(100 * b.learns / b.min));
    box.innerHTML = `<div class="muted small"></div><b></b> <span class="muted small"></span>` +
                    `<div class="meter${pct >= 100 ? ' full' : ''}"><i style="width:${pct}%"></i></div>`;
    box.querySelector('div').textContent = label;
    box.querySelector('b').textContent = b.learns;
    box.querySelector('span').textContent = `/ ${b.min} needed`;
    bayesBox.appendChild(box);
  }
  learnBox.innerHTML = '';
  for (const a of d.accounts) {
    const row = document.createElement('div'); row.className = 'learn-acc';
    const n = document.createElement('div'); n.className = 'name'; n.textContent = a.account;
    const st = document.createElement('div');
    st.className = 'small ' + (a.status === 'failed' ? 'error' : 'muted'); st.textContent = learnLine(a);
    row.append(n, st);
    if (a.status === 'running' && a.total) {
      const m = document.createElement('div'); m.className = 'meter';
      m.innerHTML = `<i style="width:${Math.round(100 * a.done / a.total)}%"></i>`; row.appendChild(m);
    }
    learnBox.appendChild(row);
  }
  for (const b of learnBtns) {
    b.disabled = d.busy;
    b.textContent = d.busy ? 'Learning…' : b.dataset.label;
  }
}
async function loadLearn() {
  try { renderLearn(await getJSON('/api/learn')); }
  catch (e) { learnBox.textContent = 'Can\'t load learning status: ' + e.message; }
}
const learnAsk = {
  spam: 'Teach rspamd that every message in the Spam folders is spam?',
  ham: 'Teach rspamd that the messages in INBOX are not spam? Only the newest ones are read, ' +
       'and messages the filter scored as spam or grayzone are skipped. Clean INBOX of spam first.',
};
for (const btn of learnBtns) btn.addEventListener('click', async () => {
  if (!confirm(learnAsk[btn.dataset.kind])) return;
  learnBtns.forEach(b => { b.disabled = true; });
  try { renderLearn(await postJSON('/api/learn', {kind: btn.dataset.kind})); toast('Learning started'); }
  catch (e) { toast('Failed: ' + e.message, true); learnBtns.forEach(b => { b.disabled = false; }); }
});
function stopAdmin() { clearInterval(adminTimer); adminTimer = null; }

async function waitForDashboard() {
  toast('Dashboard restarting, reconnecting…');
  await new Promise(r => setTimeout(r, 4000));
  for (let i = 0; i < 60; i++) {
    try { const r = await fetch('/api/containers', {credentials: 'same-origin'}); if (r.ok) { location.reload(); return; } } catch (e) {}
    await new Promise(r => setTimeout(r, 2000));
  }
  toast('Dashboard did not come back', true);
}

ctrBox.addEventListener('click', async ev => {
  const b = ev.target.closest('button[data-service]'); if (!b) return;
  const svc = b.dataset.service;
  if (!confirm(`Restart ${svc}?`)) return;
  b.disabled = true;
  try {
    await postJSON(`/api/containers/${encodeURIComponent(svc)}/restart`);
    if (svc === 'web-ui') return waitForDashboard();
    toast(`Restarting ${svc}`); loadContainers();
  } catch (e) { toast('Failed: ' + e.message, true); b.disabled = false; }
});
document.getElementById('restart-all').addEventListener('click', async ev => {
  if (!confirm('Restart every container in the stack?')) return;
  ev.target.disabled = true;
  try { await postJSON('/api/restart-all'); waitForDashboard(); }
  catch (e) { toast('Failed: ' + e.message, true); ev.target.disabled = false; }
});

showTab();
"""


@app.get("/", response_class=HTMLResponse, dependencies=[Depends(require_auth)])
def dashboard(request: Request, period: str = "today", account: str = ""):
    if period not in PERIODS:
        period = "today"
    accounts = _accounts()
    if account not in accounts:
        account = ""
    zone = local_zone(request.cookies.get("tz"))
    where, args = period_where(period_bounds(period, datetime.now(zone)), account)
    have = {c["name"] for c in query("PRAGMA table_info(logs)")}
    # The user's mark overrides rspamd's verdict in every count.
    verdict = "COALESCE(UPPER(marked), decision)" if "marked" in have else "decision"
    stats = query_args(f"""
        SELECT account, {verdict} AS decision, SUM(dry_run = 0) AS live, SUM(dry_run = 1) AS dry,
               SUM(moved) AS moved, COUNT(*) AS cnt
        FROM logs
        {where}
        GROUP BY account, {verdict}
        ORDER BY account, {verdict}
    """, args)
    extra = "".join(
        f", {col}" if col in have else f", NULL AS {col}"
        for col in ("ip", "asn", "dkim", "dkim_detail", "dkim_aligned", "found_in", "rescued", "marked", "helo", "rdns",
                    "spf", "dmarc", "mailer", "newsletter", "reply_to")
    )
    folder = "COALESCE(folder, CASE WHEN moved = 1 THEN 'spam' ELSE 'inbox' END)" if "folder" in have \
        else "CASE WHEN moved = 1 THEN 'spam' ELSE 'inbox' END"
    tables = {t["name"] for t in query("SELECT name FROM sqlite_master WHERE type = 'table'")}
    pending = ("(SELECT target FROM move_requests m WHERE m.log_id = logs.id AND m.status = 'pending' "
               "ORDER BY m.id DESC LIMIT 1)") if "move_requests" in tables else "NULL"
    rows = query_args(f"""
        SELECT id, ts, account, subject, sender, score, decision, symbols, dry_run, moved{extra},
               {folder} AS folder, {pending} AS pending_move
        FROM logs
        {where}
        ORDER BY id DESC
        LIMIT 50
    """, args)
    and_ = f"{where} AND" if where else "WHERE"
    likely_ham = query_args(f"""
        SELECT COUNT(*) AS n FROM logs
        {and_} found_in = 'spam' AND decision = 'HAM' AND folder = 'spam'{" AND marked IS NULL" if "marked" in have else ""}
    """, args)[0]["n"] if "found_in" in have else 0
    rescued = query_args(f"SELECT COUNT(*) AS n FROM logs {and_} rescued = 1",
                         args)[0]["n"] if "rescued" in have else 0
    lists = all_lists()
    learned = query_args(f"""
        SELECT ts, account, folder, kind, sender, subject, result
        FROM learned
        {where}
        ORDER BY id DESC
        LIMIT 20
    """, args)
    status_cls, rspamd_body = rspamd_html(get_rspamd_stat())
    label = PERIODS[period].replace("Y'day", "Yesterday")
    span = (" yet" if period == "total" else " " + label.lower()) + (f" for {account}" if account else "")
    if account:
        label += f" · {account}"
    many_days = period not in ("today", "yesterday")
    messages = by_day(rows, lambda r: message_html(r, show_account=not account), zone, many_days) or f"<p class='empty'>No messages{span}</p>"
    trainings = by_day(learned, learned_html, zone, many_days) or f"<p class='empty'>Nothing learned{span}</p>"
    checked = sum(r["cnt"] for r in stats)
    shown = f"Latest {len(rows)} of {checked}" if checked > len(rows) else f"{checked}"
    tz_name = getattr(zone, "key", "UTC")

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
  <meta name="theme-color" content="#000000">
  <meta name="color-scheme" content="dark">
  <title>Mail Filter</title>
  <style>{CSS}</style>
</head>
<body data-tz="{e(tz_name)}">
<main>
  <header>
    <div class="title"><h1>Mail Filter</h1><span class="ver">v{__version__}</span></div>
    <span class="grow"></span>
    <span class="status {status_cls}"><i></i>rspamd · <span id="updated">now</span></span>
  </header>
  <nav class="tabs" role="tablist">
    <a href="#overview" role="tab" data-tab="overview">Overview</a>
    <a href="#logs" role="tab" data-tab="logs">Logs</a>
    <a href="#admin" role="tab" data-tab="admin">Admin</a>
  </nav>
  <div class="tab" id="tab-overview" role="tabpanel">
  {periods_html(period, account)}
  {accounts_nav_html(accounts, account, period)}
  {summary_html(stats, likely_ham, rescued)}
  <section class="card"><h2>Messages · {e(label)} <span class="count">{shown}</span></h2>
    <p class="muted small">Tap a message to mark it, move it, or whitelist or blacklist its sender.</p>
    <div class="list wide">{messages}</div></section>
  <section class="card"><h2>Accounts</h2>{accounts_html(stats, period, account)}</section>
  <section class="card"><h2>Sender lists</h2>
    <p class="muted small">Applied by rspamd to new mail within about a minute: blacklist adds +20 (spam),
    whitelist −20 (ham). Whitelisting needs the sender's domain to pass DMARC or aligned DKIM, so forged
    senders don't get through. Exact address or exact domain; subdomains are not included.</p>
    <div id="lists">{lists_html(lists)}</div></section>
  <section class="card"><h2>Bayes trainings · {e(label)}</h2><div class="list wide">{trainings}</div></section>
  <p class="attrib"><a href="https://db-ip.com" rel="noopener">IP Geolocation by DB-IP</a></p>
  </div>

  <div class="tab" id="tab-logs" role="tabpanel" hidden>
    <section class="card logs-card">
      <div class="logbar">
        <div class="chips" id="log-filter"><button class="fchip on" data-c="">All</button></div>
        <span class="grow"></span>
        <label class="toggle"><input type="checkbox" id="log-errors"> Errors only</label>
        <button class="btn small" id="log-pause">Pause</button>
      </div>
      <div id="log-error" class="error small" hidden></div>
      <div id="log-view" class="logview" aria-live="off"></div>
      <button class="btn small jump" id="log-jump" hidden>↓ Latest</button>
    </section>
  </div>

  <div class="tab" id="tab-admin" role="tabpanel" hidden>
    <section class="card">
      <h2>Spam threshold</h2>
      <div class="thr-head"><span class="muted">Move to Spam at score ≥</span><span class="thr-val" id="thr-val">–</span></div>
      <input type="range" class="slider" id="thr" min="2.5" max="30" step="0.5" aria-label="Spam threshold">
      <div class="scale"><span id="thr-min"></span><span id="thr-max"></span></div>
      <p class="small" id="thr-preview"></p>
      <p class="muted small">Lower catches more spam but risks false positives. Applies to new mail from the
      next check on; messages already checked stay where they are. Scores at or below
      <span id="thr-ham"></span> count as ham, between the two as grayzone.</p>
      <div class="row-btns">
        <button class="btn" id="thr-save" disabled>Save</button>
        <button class="btn" id="thr-reset" hidden>Undo</button>
      </div>
    </section>
    <section class="card">
      <h2>Bayes learning</h2>
      <p class="muted small">Teaches rspamd's Bayes filter from each account's folders. <b>Spam folder</b>:
      every message there is spam, except the ones this filter moved there itself. <b>INBOX</b>: the newest
      messages there are ham, except the ones the filter scored as spam or grayzone (unless you marked them
      as not spam). Folders are only read, nothing is moved, and messages learned before are skipped.
      Bayes starts scoring once it has learned enough spam <em>and</em> ham.</p>
      <div class="bayes" id="bayes"></div>
      <div class="row-btns">
        <button class="btn learn-btn" data-kind="spam" data-label="Learn from Spam folder">Learn from Spam folder</button>
        <button class="btn learn-btn" data-kind="ham" data-label="Learn from INBOX">Learn from INBOX</button>
      </div>
      <div id="learn-status"></div>
    </section>
    <section class="card"><h2>rspamd</h2>{rspamd_body}</section>
    <section class="card">
      <h2>Containers</h2>
      <p class="muted small">Restart stops and starts a container with its current config and image.
      After changing docker-compose.yml or code, rebuild on the server instead (<code>docker compose up -d --build</code>).</p>
      <div id="admin-error" class="error small" hidden></div>
      <div id="containers" class="containers"><p class="empty">Loading…</p></div>
    </section>
    <section class="card">
      <h2>Whole stack</h2>
      <p class="muted small">Restarts every container: unbound, redis and rspamd first, then the agents,
      the dashboard last. The page reconnects on its own.</p>
      <button class="btn danger" id="restart-all">Restart all</button>
    </section>
  </div>
</main>
<dialog id="sheet" class="sheet" aria-label="Sender actions">
  <div class="grab"></div>
  <div class="body">
    <div class="muted small">Sender</div>
    <div class="who"></div>
    <div class="reply" hidden></div>
    <div class="group" data-kind="address">
      <div class="label">This address · <b></b></div>
      <div class="btns">
        <button class="act white" data-list="whitelist"></button>
        <button class="act black" data-list="blacklist"></button>
      </div>
    </div>
    <div class="group" data-kind="domain">
      <div class="label">Whole domain · <b></b></div>
      <div class="btns">
        <button class="act white" data-list="whitelist"></button>
        <button class="act black" data-list="blacklist"></button>
      </div>
    </div>
    <div class="group" data-kind="message">
      <div class="label">This message only</div>
      <div class="btns">
        <button class="act white mark" data-mark="ham">Not spam</button>
        <button class="act black mark" data-mark="spam">Spam</button>
      </div>
      <button class="move"></button>
    </div>
    <p class="hint muted small" id="sheet-hint"></p>
    <button class="cancel">Close</button>
  </div>
</dialog>
<div id="toast" class="toast" role="status" aria-live="polite"></div>
<script id="lists-data" type="application/json">{json.dumps(lists).replace("<", "\\u003c")}</script>
<script>{JS}</script>
</body>
</html>"""
