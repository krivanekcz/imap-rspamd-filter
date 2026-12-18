import json
import os
import re
import secrets
import sqlite3
import tempfile
import threading
import urllib.request
from email.utils import parseaddr
from html import escape

from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from fastapi.security import HTTPBasic, HTTPBasicCredentials

DB_PATH = os.getenv("DB_PATH", "/data/mail_filter.db")
RSPAMD_STAT_URL = os.getenv("RSPAMD_STAT_URL", "http://rspamd:11334/stat")
RSPAMD_PASSWORD = os.getenv("RSPAMD_PASSWORD", "")
DASHBOARD_USER = os.getenv("DASHBOARD_USER", "admin")
DASHBOARD_PASSWORD = os.getenv("DASHBOARD_PASSWORD", "")
LISTS_DIR = os.getenv("LISTS_DIR", "/lists")

app = FastAPI(title="Mail Filter Dashboard", docs_url=None, redoc_url=None, openapi_url=None)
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
    return all_lists()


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


def summary_html(stats: list) -> str:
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
        tile("Ham", totals.get("HAM", 0), "ham"),
    ]) + "</section>"


def accounts_html(stats: list) -> str:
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
          <div class='row'><span class='name'>{e(name)}</span><span class='muted'>{total} checked</span></div>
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
      <p class='muted small'>rspamd's own thresholds, not the agent's verdicts.</p>
      <div class='chips'>{actions}</div>"""
    return "up", body


def message_html(r) -> str:
    decision = r["decision"]
    cls = VERDICT_CLASS.get(decision, "gray")
    tags = []
    if r["dry_run"]:
        tags.append("<span class='tag'>dry run</span>")
    if decision == "SPAM" and not r["dry_run"]:
        tags.append("<span class='tag'>moved</span>" if r["moved"] else "<span class='tag warn'>not moved</span>")
    addr, domain = sender_parts(r["sender"])
    menu = (
        f" data-addr='{e(addr)}' data-domain='{e(domain)}' tabindex='0' role='button'"
        f" aria-haspopup='dialog' aria-label='Sender actions for {e(addr)}'"
        if addr else ""
    )
    more = "<span class='more' aria-hidden='true'>⋯</span>" if addr else ""
    return f"""
    <article class='msg {cls}{" menu" if addr else ""}'{menu}>
      <div class='row'>
        <span class='pill {cls}'>{e(decision)}</span>
        <span class='score'>{r['score']:.2f}</span>
        {''.join(tags)}
        <span class='grow'></span>
        <span class='muted small'>{when(r['ts'])}</span>
        {more}
      </div>
      <div class='subject'>{e(r['subject']) or "<span class='muted'>(no subject)</span>"}</div>
      <div class='muted small ellipsis'>{e(r['sender'])} → {e(r['account'])}</div>
      <details><summary>Symbols</summary><div class='chips'>{symbol_chips(r['symbols'])}</div></details>
    </article>"""


def learned_html(r) -> str:
    cls = "spam" if r["kind"] == "spam" else "ham"
    return f"""
    <article class='msg {cls}'>
      <div class='row'>
        <span class='pill {cls}'>learn {e(r['kind'])}</span>
        <span class='grow'></span>
        <span class='muted small'>{when(r['ts'])}</span>
      </div>
      <div class='subject'>{e(r['subject']) or "<span class='muted'>(no subject)</span>"}</div>
      <div class='muted small ellipsis'>{e(r['sender'])} · {e(r['account'])} / {e(r['folder'])}</div>
      <div class='muted small'>{e(r['result'])}</div>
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
h2 { font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted);
     margin: 0 0 10px; font-weight: 600; }
h3 { font-size: 0.85rem; margin: 14px 0 8px; font-weight: 600; }
.card { background: var(--card); border: 1px solid var(--line); border-radius: 18px; padding: 16px; min-width: 0; }
.muted { color: var(--muted); }
.small { font-size: 0.8rem; }
.grow { flex: 1; }
.empty { color: var(--muted); margin: 4px 0; }
.error { color: var(--spam); margin: 0; }
.row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.ellipsis { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }

.status { display: inline-flex; align-items: center; gap: 6px; font-size: 0.8rem; color: var(--muted);
          background: var(--card); border: 1px solid var(--line); padding: 5px 10px; border-radius: 999px; }
.status i { width: 8px; height: 8px; border-radius: 50%; background: var(--ham); box-shadow: 0 0 8px var(--ham); }
.status.down i { background: var(--spam); box-shadow: 0 0 8px var(--spam); }

.tiles { display: grid; grid-template-columns: repeat(2, 1fr); gap: 10px; }
.tile { background: var(--card); border: 1px solid var(--line); border-radius: 18px; padding: 14px 16px; }
.tile .label { font-size: 0.78rem; color: var(--muted); }
.tile .value { font-size: 1.9rem; font-weight: 700; letter-spacing: -0.02em; font-variant-numeric: tabular-nums; }
.tile .sub { font-size: 0.78rem; color: var(--muted); }
.tile.spam .value { color: var(--spam); } .tile.ham .value { color: var(--ham); } .tile.gray .value { color: var(--gray); }

.account + .account { margin-top: 16px; padding-top: 16px; border-top: 1px solid var(--line); }
.account .name { font-weight: 600; flex: 1; min-width: 0; overflow-wrap: anywhere; }
.bar { display: flex; height: 8px; border-radius: 999px; overflow: hidden; background: var(--card2); margin: 10px 0 8px; gap: 2px; }
.bar span { min-width: 4px; }
.bar .spam, .dot.spam { background: var(--spam); } .bar .ham, .dot.ham { background: var(--ham); }
.bar .gray, .dot.gray { background: var(--gray); }
.legend { display: flex; flex-wrap: wrap; gap: 4px 14px; font-size: 0.82rem; margin-bottom: 4px; }
.dot { display: inline-block; width: 8px; height: 8px; border-radius: 50%; margin-right: 6px; }

.kv { display: grid; grid-template-columns: repeat(2, 1fr); gap: 8px; }
.kv div { background: var(--card2); border-radius: 12px; padding: 8px 12px; display: flex; flex-direction: column; }
.kv span { font-size: 0.75rem; } .kv b { font-variant-numeric: tabular-nums; }

.chips { display: flex; flex-wrap: wrap; gap: 6px; }
.chip { display: inline-flex; gap: 6px; align-items: center; font-size: 0.75rem; padding: 3px 9px;
        border-radius: 999px; background: var(--card2); border: 1px solid var(--line); color: var(--text);
        font-family: ui-monospace, "SF Mono", "Roboto Mono", monospace; overflow-wrap: anywhere; }
.chip b { font-weight: 600; color: var(--muted); }
.chip.pos b { color: var(--spam); } .chip.neg b { color: var(--ham); }

.list { display: grid; gap: 10px; }
.msg { background: var(--card2); border-radius: 14px; padding: 12px 14px; border-left: 3px solid var(--line); min-width: 0; }
.msg.spam { border-left-color: var(--spam); } .msg.ham { border-left-color: var(--ham); } .msg.gray { border-left-color: var(--gray); }
.msg .subject { font-weight: 600; margin: 6px 0 2px; overflow-wrap: anywhere; }
.pill { font-size: 0.7rem; font-weight: 700; letter-spacing: 0.05em; padding: 2px 9px; border-radius: 999px; text-transform: uppercase; }
.pill.spam { background: rgba(255,90,95,.14); color: var(--spam); }
.pill.ham { background: rgba(52,211,153,.14); color: var(--ham); }
.pill.gray { background: rgba(251,191,36,.14); color: var(--gray); }
.score { font-weight: 700; font-variant-numeric: tabular-nums; }
.tag { font-size: 0.7rem; color: var(--muted); border: 1px solid var(--line); padding: 1px 7px; border-radius: 999px; }
.tag.warn { color: var(--gray); border-color: rgba(251,191,36,.4); }
details { margin-top: 6px; }
summary { cursor: pointer; font-size: 0.78rem; color: var(--accent); list-style: none; padding: 2px 0; }
summary::-webkit-details-marker { display: none; }
summary::before { content: "▸ "; } details[open] summary::before { content: "▾ "; }
details .chips { margin-top: 6px; }

.msg.menu { cursor: pointer; transition: background .15s; -webkit-tap-highlight-color: transparent; }
.msg.menu:hover, .msg.menu:focus-visible { background: #1c1c22; outline: none; }
.more { color: var(--muted); font-size: 1.1rem; line-height: 1; padding: 0 2px 0 4px; }
.chip.entry { padding-right: 4px; }
.x { background: none; border: 0; color: var(--muted); font-size: 1rem; line-height: 1; padding: 2px 6px;
     cursor: pointer; border-radius: 999px; }
.x:hover { color: var(--text); background: var(--line); }

dialog.sheet { border: 1px solid var(--line); background: var(--card); color: var(--text); padding: 0;
  width: 100%; max-width: 100%; margin: auto 0 0; border-radius: 22px 22px 0 0;
  padding-bottom: env(safe-area-inset-bottom); }
dialog.sheet[open] { animation: up .18s ease-out; }
dialog.sheet::backdrop { background: rgba(0,0,0,.7); }
@keyframes up { from { transform: translateY(30px); opacity: 0; } }
.sheet .grab { width: 40px; height: 4px; border-radius: 4px; background: var(--line); margin: 10px auto 4px; }
.sheet .body { padding: 8px 18px 18px; }
.sheet .who { font-weight: 600; overflow-wrap: anywhere; margin: 4px 0 2px; }
.sheet .group { margin-top: 14px; }
.sheet .group .label { font-size: 0.75rem; color: var(--muted); margin-bottom: 6px; overflow-wrap: anywhere; }
.sheet .group .label b { color: var(--text); font-weight: 600; }
.sheet .btns { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; }
.sheet button.act { font: inherit; font-size: 0.9rem; font-weight: 600; padding: 12px; border-radius: 14px;
  border: 1px solid var(--line); background: var(--card2); color: var(--text); cursor: pointer; }
.sheet button.act.white { color: var(--ham); } .sheet button.act.black { color: var(--spam); }
.sheet button.act.on.white { background: rgba(52,211,153,.14); border-color: rgba(52,211,153,.4); }
.sheet button.act.on.black { background: rgba(255,90,95,.14); border-color: rgba(255,90,95,.4); }
.sheet button.act:disabled { opacity: .5; }
.sheet .cancel { display: block; width: 100%; margin-top: 16px; font: inherit; padding: 12px; border-radius: 14px;
  border: 0; background: var(--line); color: var(--text); cursor: pointer; }
.toast { position: fixed; left: 50%; bottom: calc(20px + env(safe-area-inset-bottom)); transform: translateX(-50%);
  background: #1c1c22; border: 1px solid var(--line); color: var(--text); padding: 10px 16px; border-radius: 999px;
  font-size: 0.85rem; opacity: 0; transition: opacity .2s; pointer-events: none; z-index: 10; max-width: 90vw; }
.toast.show { opacity: 1; } .toast.err { color: var(--spam); }

@media (min-width: 700px) {
  dialog.sheet { max-width: 440px; margin: auto; border-radius: 22px; }
  .sheet .grab { display: none; }
  body { padding: 28px; }
  .tiles { grid-template-columns: repeat(4, 1fr); }
  .kv { grid-template-columns: repeat(4, 1fr); }
  .top { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
}
@media (min-width: 1000px) {
  .list.wide { grid-template-columns: 1fr 1fr; }
}
"""

JS = """
const fmt = new Intl.DateTimeFormat(undefined, {hour: '2-digit', minute: '2-digit'});
const day = new Intl.DateTimeFormat(undefined, {day: 'numeric', month: 'short'});
const startOfDay = d => new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
const today = startOfDay(new Date());
document.querySelectorAll('time[datetime]').forEach(t => {
  const d = new Date(t.getAttribute('datetime').replace(' ', 'T'));
  if (isNaN(d)) return;
  const diff = (today - startOfDay(d)) / 86400000;
  const label = diff === 0 ? 'Today' : diff === 1 ? 'Yesterday' : day.format(d);
  t.textContent = label + ' ' + fmt.format(d);
  t.title = d.toLocaleString();
});
document.getElementById('updated').textContent = fmt.format(new Date());

// Refresh every 30 s, but not while the user is in the middle of something.
setInterval(() => {
  if (!document.querySelector('dialog[open], details[open]') && !busy) location.reload();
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
    lists = data; renderLists(); return true;
  } catch (e) { toast('Failed: ' + e.message, true); return false; }
  finally { busy = false; }
}

function renderSheet() {
  const {addr, domain} = current;
  sheet.querySelector('.who').textContent = addr;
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
  current = {addr: card.dataset.addr, domain: card.dataset.domain};
  renderSheet(); sheet.showModal();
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
  const b = ev.target.closest('button.act'); if (!b) return;
  const kind = b.closest('.group').dataset.kind;
  const value = kind === 'address' ? current.addr : current.domain;
  const lst = b.dataset.list, removing = has(lst, kind, value);
  b.disabled = true;
  const ok = await api(removing ? '/api/lists/remove' : '/api/lists', {list: lst, kind, value});
  b.disabled = false;
  if (ok) {
    renderSheet();
    toast(removing ? `Removed ${value} from ${lst}` : `Added ${value} to ${lst}`);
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
"""


@app.get("/", response_class=HTMLResponse, dependencies=[Depends(require_auth)])
def dashboard():
    stats = query("""
        SELECT account, decision, SUM(dry_run = 0) AS live, SUM(dry_run = 1) AS dry,
               SUM(moved) AS moved, COUNT(*) AS cnt
        FROM logs
        GROUP BY account, decision
        ORDER BY account, decision
    """)
    rows = query("""
        SELECT ts, account, subject, sender, score, decision, symbols, dry_run, moved
        FROM logs
        ORDER BY id DESC
        LIMIT 50
    """)
    lists = all_lists()
    learned = query("""
        SELECT ts, account, folder, kind, sender, subject, result
        FROM learned
        ORDER BY id DESC
        LIMIT 20
    """)
    status_cls, rspamd_body = rspamd_html(get_rspamd_stat())
    messages = "".join(message_html(r) for r in rows) or "<p class='empty'>No messages yet</p>"
    trainings = "".join(learned_html(r) for r in learned) or "<p class='empty'>Nothing learned yet</p>"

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
<body>
<main>
  <header>
    <h1>Mail Filter</h1>
    <span class="grow"></span>
    <span class="status {status_cls}"><i></i>rspamd · <span id="updated">now</span></span>
  </header>
  {summary_html(stats)}
  <div class="top">
    <section class="card"><h2>Accounts</h2>{accounts_html(stats)}</section>
    <section class="card"><h2>rspamd</h2>{rspamd_body}</section>
  </div>
  <section class="card"><h2>Last 50 messages</h2>
    <p class="muted small">Tap a message to whitelist or blacklist its sender.</p>
    <div class="list wide">{messages}</div></section>
  <section class="card"><h2>Sender lists</h2>
    <p class="muted small">Applied by rspamd to new mail within about a minute: blacklist adds +20 (spam),
    whitelist −20 (ham). Whitelisting needs the sender's domain to pass DMARC or aligned DKIM, so forged
    senders don't get through. Exact address or exact domain; subdomains are not included.</p>
    <div id="lists">{lists_html(lists)}</div></section>
  <section class="card"><h2>Last 20 Bayes trainings</h2><div class="list wide">{trainings}</div></section>
</main>
<dialog id="sheet" class="sheet" aria-label="Sender actions">
  <div class="grab"></div>
  <div class="body">
    <div class="muted small">Sender</div>
    <div class="who"></div>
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
    <button class="cancel">Close</button>
  </div>
</dialog>
<div id="toast" class="toast" role="status" aria-live="polite"></div>
<script id="lists-data" type="application/json">{json.dumps(lists).replace("<", "\\u003c")}</script>
<script>{JS}</script>
</body>
</html>"""
