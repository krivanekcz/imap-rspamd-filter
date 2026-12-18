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


def rspamd_summary_html(rspamd: dict) -> str:
    if "error" in rspamd:
        return f"<b>Rspamd error:</b> {escape(rspamd['error'])}"
    bayes = " | ".join(
        f"{escape(str(s.get('symbol', '?')))}: {s.get('revision', 0)} learned"
        for s in rspamd.get("statfiles", [])
    ) or "no statfiles"
    actions = ", ".join(
        f"{escape(str(k))}: {v}" for k, v in sorted(rspamd.get("actions", {}).items())
    )
    return (
        f"<b>Rspamd</b> scanned: {rspamd.get('scanned', '?')} | learned: {rspamd.get('learned', 0)} | "
        f"Bayes: {bayes}"
        f"<div class='note'>rspamd's own actions (its built-in thresholds, not the agent's "
        f"SPAM/HAM decision): {actions or '-'}</div>"
    )


BADGE = {"SPAM": "#dc2626", "HAM": "#16a34a"}


@app.get("/", response_class=HTMLResponse, dependencies=[Depends(require_auth)])
def dashboard():
    stats = query("""
        SELECT account, decision, SUM(dry_run = 0) AS live, SUM(dry_run = 1) AS dry, COUNT(*) AS cnt
        FROM logs
        GROUP BY account, decision
        ORDER BY account, decision
    """)
    rows = query("""
        SELECT ts, account, subject, sender, score, decision, symbols, dry_run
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

    stats_html = "".join(
        f"<tr><td>{escape(r['account'])}</td><td>{escape(r['decision'])}</td>"
        f"<td><b>{r['cnt']}</b></td><td>{r['live']}</td><td>{r['dry']}</td></tr>"
        for r in stats
    ) or "<tr><td colspan='5'>No data yet</td></tr>"

    rows_html = ""
    for r in rows:
        color = BADGE.get(r["decision"], "#d97706")
        dry = " (DRY)" if r["dry_run"] else ""
        rows_html += f"""
        <tr>
            <td>{escape(r['ts'])}</td>
            <td>{escape(r['account'])}</td>
            <td>{escape(r['sender'] or '')}</td>
            <td>{escape(r['subject'] or '')}</td>
            <td>{r['score']:.2f}</td>
            <td><span style="color:{color};font-weight:bold">{escape(r['decision'])}{dry}</span></td>
            <td class="sym">{escape(r['symbols'] or '')}</td>
        </tr>"""

    learned_html = "".join(
        f"<tr><td>{escape(r['ts'])}</td><td>{escape(r['account'])}</td><td>{escape(r['folder'])}</td>"
        f"<td>{escape(r['kind'])}</td><td>{escape(r['sender'] or '')}</td>"
        f"<td>{escape(r['subject'] or '')}</td><td>{escape(r['result'])}</td></tr>"
        for r in learned
    ) or "<tr><td colspan='7'>Nothing learned yet</td></tr>"

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Mail Filter Dashboard</title>
  <meta http-equiv="refresh" content="30">
  <style>
    body {{ font-family: system-ui, sans-serif; margin: 20px; background: #f8fafc; color: #0f172a; }}
    .card {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 16px; margin-bottom: 16px; }}
    .note {{ font-size: 0.85em; color: #64748b; margin-top: 6px; }}
    .sym {{ font-size: 0.85em; color: #555; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.9em; }}
    th, td {{ text-align: left; padding: 8px; border-bottom: 1px solid #e2e8f0; }}
    th {{ background: #f1f5f9; }}
  </style>
</head>
<body>
  <h2>Mail Filter Dashboard</h2>
  <div class="card">{rspamd_summary_html(get_rspamd_stat())}</div>
  <div class="card">
    <h3>Agent decisions by account</h3>
    <table>
      <tr><th>Account</th><th>Decision</th><th>Total</th><th>Live</th><th>Dry run</th></tr>
      {stats_html}
    </table>
  </div>
  <div class="card">
    <h3>Last 50 messages</h3>
    <table>
      <tr><th>Time (UTC)</th><th>Account</th><th>Sender</th><th>Subject</th><th>Score</th><th>Verdict</th><th>Top symbols</th></tr>
      {rows_html}
    </table>
  </div>
  <div class="card">
    <h3>Last 20 Bayes trainings</h3>
    <table>
      <tr><th>Time (UTC)</th><th>Account</th><th>Folder</th><th>As</th><th>Sender</th><th>Subject</th><th>Result</th></tr>
      {learned_html}
    </table>
  </div>
</body>
</html>"""
