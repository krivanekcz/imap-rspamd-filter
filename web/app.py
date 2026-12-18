import json
import os
import secrets
import sqlite3
import urllib.request
from html import escape

from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.responses import HTMLResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials

DB_PATH = os.getenv("DB_PATH", "/data/mail_filter.db")
RSPAMD_STAT_URL = os.getenv("RSPAMD_STAT_URL", "http://rspamd:11334/stat")
RSPAMD_PASSWORD = os.getenv("RSPAMD_PASSWORD", "")
DASHBOARD_USER = os.getenv("DASHBOARD_USER", "admin")
DASHBOARD_PASSWORD = os.getenv("DASHBOARD_PASSWORD", "")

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
    return f"""
    <article class='msg {cls}'>
      <div class='row'>
        <span class='pill {cls}'>{e(decision)}</span>
        <span class='score'>{r['score']:.2f}</span>
        {''.join(tags)}
        <span class='grow'></span>
        <span class='muted small'>{when(r['ts'])}</span>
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

@media (min-width: 700px) {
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
  <meta http-equiv="refresh" content="30">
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
  <section class="card"><h2>Last 50 messages</h2><div class="list wide">{messages}</div></section>
  <section class="card"><h2>Last 20 Bayes trainings</h2><div class="list wide">{trainings}</div></section>
</main>
<script>{JS}</script>
</body>
</html>"""
