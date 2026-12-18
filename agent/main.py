import imaplib
import logging
import os
import sqlite3
import time
from datetime import datetime, timezone
from email import message_from_bytes
from email.header import decode_header
from typing import Set

import requests

IMAP_HOST = os.environ["IMAP_HOST"]
IMAP_PORT = int(os.getenv("IMAP_PORT", "993"))
IMAP_USER = os.environ["IMAP_USER"]
IMAP_PASSWORD = os.environ["IMAP_PASSWORD"]
IMAP_INBOX = os.getenv("IMAP_INBOX_FOLDER", "INBOX")
IMAP_SPAM = os.getenv("IMAP_SPAM_FOLDER", "Spam")
ACCOUNT_NAME = os.getenv("ACCOUNT_NAME", IMAP_USER)

POLL_INTERVAL = int(os.getenv("POLL_INTERVAL", "60"))
SPAM_THRESHOLD = float(os.getenv("SPAM_THRESHOLD", "8.0"))
HAM_THRESHOLD = float(os.getenv("HAM_THRESHOLD", "2.0"))
DRY_RUN = os.getenv("DRY_RUN", "true").lower() == "true"

DB_PATH = os.getenv("DB_PATH", "/data/mail_filter.db")
RSPAMD_CHECK_URL = os.getenv("RSPAMD_CHECK_URL", "http://rspamd:11333/checkv2")
RSPAMD_CONTROLLER_URL = os.getenv("RSPAMD_CONTROLLER_URL", "http://rspamd:11334")

logging.basicConfig(
    level=logging.INFO,
    format=f"%(asctime)s [{ACCOUNT_NAME}] [%(levelname)s] %(message)s",
)
log = logging.getLogger("imap-agent")


def init_db() -> None:
    with sqlite3.connect(DB_PATH, timeout=10) as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                account TEXT NOT NULL,
                uid TEXT NOT NULL,
                sender TEXT,
                subject TEXT,
                score REAL NOT NULL,
                decision TEXT NOT NULL,
                symbols TEXT,
                dry_run INTEGER NOT NULL
            )
        """)


def load_seen_uids() -> Set[bytes]:
    with sqlite3.connect(DB_PATH, timeout=10) as conn:
        rows = conn.execute(
            "SELECT uid FROM logs WHERE account = ?",
            (ACCOUNT_NAME,),
        ).fetchall()
    return {r[0].encode() for r in rows}


def _decode_hdr(val: str | None) -> str:
    if not val:
        return ""
    parts = decode_header(val)
    out = []
    for text, enc in parts:
        if isinstance(text, bytes):
            out.append(text.decode(enc or "utf-8", errors="replace"))
        else:
            out.append(text)
    return "".join(out)


def log_to_db(uid: bytes, raw_eml: bytes, score: float, decision: str, top_symbols: list) -> None:
    msg = message_from_bytes(raw_eml)
    sender = _decode_hdr(msg.get("From"))
    subject = _decode_hdr(msg.get("Subject"))
    sym_str = ", ".join(f"{k}:{v:.1f}" for k, v in top_symbols)
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

    with sqlite3.connect(DB_PATH, timeout=10) as conn:
        conn.execute(
            """INSERT INTO logs (ts, account, uid, sender, subject, score, decision, symbols, dry_run)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (ts, ACCOUNT_NAME, uid.decode(), sender, subject, score, decision, sym_str, int(DRY_RUN)),
        )


def check_rspamd(raw_eml: bytes) -> dict:
    resp = requests.post(RSPAMD_CHECK_URL, data=raw_eml, timeout=15)
    resp.raise_for_status()
    data = resp.json()
    symbols = {k: v.get("score", 0.0) for k, v in data.get("symbols", {}).items()}
    return {
        "score": float(data.get("score", 0.0)),
        "action": data.get("action", "no action"),
        "symbols": symbols,
    }


def move_to_spam(conn: imaplib.IMAP4_SSL, uid: bytes) -> None:
    if DRY_RUN:
        log.info("DRY_RUN: would move UID %s to %s", uid.decode(), IMAP_SPAM)
        return

    res, _ = conn.uid("COPY", uid, IMAP_SPAM)
    if res == "OK":
        conn.uid("STORE", uid, "+FLAGS", "(\\Deleted)")
        conn.expunge()
        log.info("Moved UID %s to %s", uid.decode(), IMAP_SPAM)
    else:
        log.error("Failed to copy UID %s to %s", uid.decode(), IMAP_SPAM)


def process_inbox(seen_uids: Set[bytes]) -> None:
    with imaplib.IMAP4_SSL(IMAP_HOST, IMAP_PORT) as conn:
        conn.login(IMAP_USER, IMAP_PASSWORD)
        conn.select(IMAP_INBOX)

        status, data = conn.uid("SEARCH", None, "UNSEEN")
        if status != "OK" or not data or not data[0]:
            return

        uids = data[0].split()
        for uid in uids:
            if uid in seen_uids:
                continue

            res, msg_data = conn.uid("FETCH", uid, "(BODY.PEEK[])")
            if res != "OK" or not msg_data or not isinstance(msg_data[0], tuple):
                continue

            raw_eml = msg_data[0][1]
            result = check_rspamd(raw_eml)
            score = result["score"]
            top_symbols = sorted(
                result["symbols"].items(),
                key=lambda x: abs(x[1]),
                reverse=True,
            )[:5]

            if score >= SPAM_THRESHOLD:
                decision = "SPAM"
                log.info("UID %s -> SPAM (score=%.2f, symbols=%s)", uid.decode(), score, top_symbols)
                move_to_spam(conn, uid)
            elif score <= HAM_THRESHOLD:
                decision = "HAM"
                log.info("UID %s -> HAM (score=%.2f, symbols=%s)", uid.decode(), score, top_symbols)
            else:
                decision = "GRAYZONE"
                log.info("UID %s -> GRAYZONE (score=%.2f, symbols=%s)", uid.decode(), score, top_symbols)

            log_to_db(uid, raw_eml, score, decision, top_symbols)
            seen_uids.add(uid)


def main() -> None:
    init_db()
    seen_uids = load_seen_uids()
    log.info(
        "Started imap-agent (host=%s, inbox=%s, spam=%s, dry_run=%s, seen=%d)",
        IMAP_HOST,
        IMAP_INBOX,
        IMAP_SPAM,
        DRY_RUN,
        len(seen_uids),
    )

    while True:
        try:
            process_inbox(seen_uids)
        except Exception as exc:
            log.exception("Error processing INBOX: %s", exc)
        time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    main()
