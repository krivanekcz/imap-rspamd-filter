import json
import os
import sqlite3
import urllib.request
from html import escape

from fastapi import FastAPI
from fastapi.responses import HTMLResponse

DB_PATH = os.getenv("DB_PATH", "/data/mail_filter.db")
RSPAMD_STAT_URL = os.getenv("RSPAMD_STAT_URL", "http://rspamd:11334/stat")

app = FastAPI(title="Mail Filter Dashboard")


def get_conn():
    conn = sqlite3.connect(DB_PATH, timeout=5)
    conn.row_factory = sqlite3.Row
    return conn


def get_rspamd_stat():
    try:
        with urllib.request.urlopen(RSPAMD_STAT_URL, timeout=3) as resp:
            return json.loads(resp.read().decode())
    except Exception as e:
        return {"error": str(e)}


@app.get("/", response_class=HTMLResponse)
def dashboard():
    try:
        conn = get_conn()
        cur = conn.cursor()
        cur.execute("""
            SELECT account, decision, COUNT(*) as cnt
            FROM logs
            GROUP BY account, decision
            ORDER BY account, decision
        """)
        stats = cur.fetchall()

        cur.execute("""
            SELECT ts, account, uid, subject, sender, score, decision, symbols, dry_run
            FROM logs
            ORDER BY id DESC
            LIMIT 50
        """)
        rows = cur.fetchall()
        conn.close()
    except sqlite3.OperationalError:
        stats, rows = [], []

    rspamd = get_rspamd_stat()
    rspamd_summary = (
        f"Scanned: {rspamd.get('scanned', '?')} | "
        f"Spam: {rspamd.get('actions', {}).get('reject', 0)} | "
        f"Ham: {rspamd.get('actions', {}).get('no action', 0)} | "
        f"Learned: {rspamd.get('learned', 0)}"
        if "error" not in rspamd
        else f"Rspamd error: {escape(rspamd['error'])}"
    )

    stats_html = "".join(
        f"<tr><td>{escape(r['account'])}</td><td>{escape(r['decision'])}</td><td><b>{r['cnt']}</b></td></tr>"
        for r in stats
    ) or "<tr><td colspan='3'>No data yet</td></tr>"

    rows_html = ""
    for r in rows:
        badge_color = "#dc2626" if r["decision"] == "SPAM" else "#16a34a" if r["decision"] == "HAM" else "#d97706"
        dry = " (DRY)" if r["dry_run"] else ""
        rows_html += f"""
        <tr>
            <td>{escape(r['ts'])}</td>
            <td>{escape(r['account'])}</td>
            <td>{escape(r['sender'] or '')}</td>
            <td>{escape(r['subject'] or '')}</td>
            <td>{r['score']:.2f}</td>
            <td><span style="color:{badge_color};font-weight:bold">{escape(r['decision'])}{dry}</span></td>
            <td style="font-size:0.85em;color:#555">{escape(r['symbols'] or '')}</td>
        </tr>"""

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Mail Filter Dashboard</title>
  <meta http-equiv="refresh" content="30">
  <style>
    body {{ font-family: system-ui, sans-serif; margin: 20px; background: #f8fafc; color: #0f172a; }}
    .card {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 16px; margin-bottom: 16px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.9em; }}
    th, td {{ text-align: left; padding: 8px; border-bottom: 1px solid #e2e8f0; }}
    th {{ background: #f1f5f9; }}
  </style>
</head>
<body>
  <h2>Mail Filter Dashboard</h2>
  <div class="card">
    <b>Rspamd /stat:</b> {rspamd_summary}
  </div>
  <div class="card">
    <h3>Summary by Account</h3>
    <table>
      <tr><th>Account</th><th>Decision</th><th>Count</th></tr>
      {stats_html}
    </table>
  </div>
  <div class="card">
    <h3>Last 50 Messages</h3>
    <table>
      <tr><th>Time (UTC)</th><th>Account</th><th>Sender</th><th>Subject</th><th>Score</th><th>Verdict</th><th>Top Symbols</th></tr>
      {rows_html}
    </table>
  </div>
</body>
</html>"""
