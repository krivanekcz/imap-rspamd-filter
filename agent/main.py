from __future__ import annotations

import hashlib
import imaplib
import ipaddress
import logging
import os
import random
import re
import sys
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from email import message_from_bytes
from email.header import decode_header
from email.message import Message
from email.utils import parseaddr

import requests
import ssl

# Set at build time by ./deploy.sh from GitVersion (see GitVersion.yml).
__version__ = os.getenv("APP_VERSION", "").strip() or "dev"


def _env_bool(name: str, default: str) -> bool:
    return os.getenv(name, default).strip().lower() in ("1", "true", "yes", "on")


# Known providers. Every value can still be overridden by its IMAP_* variable.
# spam "" = find it: the folder the server flags \Junk, else a usual name.
PROVIDERS = {
    # Gmail's top Received header is an internal "by 2002:..." hop naming no
    # host, which rspamd scores HFILTER_HOSTNAME_UNKNOWN (+2.5) unless it is
    # given the sender's IP; mx.google.com's hop below it gives that reliably.
    "gmail": {"host": "imap.gmail.com", "port": 993, "security": "ssl", "spam": "",       # [Gmail]/Spam, localised
              "pass_ip": True},
    "seznam": {"host": "imap.seznam.cz", "port": 993, "security": "ssl", "spam": "spam"},
    "yahoo": {"host": "imap.mail.yahoo.com", "port": 993, "security": "ssl", "spam": ""},  # "Bulk"
    "icloud": {"host": "imap.mail.me.com", "port": 993, "security": "ssl", "spam": ""},    # "Junk"
    "fastmail": {"host": "imap.fastmail.com", "port": 993, "security": "ssl", "spam": ""},
    "custom": {"host": "", "port": None, "security": "", "spam": ""},
}
# Need OAuth2, which the agent doesn't do: say so instead of failing to log in.
OAUTH_ONLY = {"outlook", "hotmail", "office365", "microsoft"}
SECURITIES = ("ssl", "starttls", "plain")

IMAP_PROVIDER = os.getenv("IMAP_PROVIDER", "custom").strip().lower() or "custom"
_preset = PROVIDERS.get(IMAP_PROVIDER, PROVIDERS["custom"])
IMAP_HOST = os.getenv("IMAP_HOST", "").strip() or _preset["host"]
# ssl (implicit TLS, port 993) / starttls (port 143) / plain (no encryption).
IMAP_SECURITY = (os.getenv("IMAP_SECURITY", "").strip().lower() or _preset["security"]
                 or ("starttls" if os.getenv("IMAP_PORT", "").strip() == "143" else "ssl"))
IMAP_PORT = int(os.getenv("IMAP_PORT", "").strip() or _preset["port"] or (993 if IMAP_SECURITY == "ssl" else 143))
IMAP_USER = os.getenv("IMAP_USER", "").strip()
IMAP_PASSWORD = os.getenv("IMAP_PASSWORD", "")
IMAP_INBOX = os.getenv("IMAP_INBOX_FOLDER", "").strip() or "INBOX"
IMAP_SPAM = os.getenv("IMAP_SPAM_FOLDER", _preset["spam"]).strip()
# Certificates are checked against the system CAs; for a server with its own
# CA give IMAP_CA_FILE, for a self-signed one pin its SHA-256 fingerprint.
IMAP_TLS_VERIFY = os.getenv("IMAP_TLS_VERIFY", "true").strip().lower() in ("1", "true", "yes", "on")
IMAP_CA_FILE = os.getenv("IMAP_CA_FILE", "").strip()
IMAP_TLS_FINGERPRINT = re.sub(r"[^0-9a-f]", "", os.getenv("IMAP_TLS_FINGERPRINT", "").lower())
ACCOUNT_NAME = os.getenv("ACCOUNT_NAME", "").strip() or IMAP_USER or "unconfigured"

MOVE_CHECK_INTERVAL = 3  # seconds between checks for dashboard move requests
POLL_INTERVAL = int(os.getenv("POLL_INTERVAL", "60"))
SPAM_THRESHOLD = float(os.getenv("SPAM_THRESHOLD", "8.0"))
HAM_THRESHOLD = float(os.getenv("HAM_THRESHOLD", "2.0"))
DRY_RUN = _env_bool("DRY_RUN", "true")
# On first start (or after a UIDVALIDITY change) also check messages this many
# days old; older mail is left alone. Read/unread state does not matter.
INITIAL_SCAN_DAYS = int(os.getenv("INITIAL_SCAN_DAYS", "1"))

# Envelope data handed to rspamd. The connecting IP/HELO are taken from the
# first Received header (top-down) whose sending IP is public and not listed
# in TRUSTED_RELAYS. Only enable this once TRUSTED_RELAYS covers every public
# hop inside your mail provider, otherwise SPF/RBL checks hit the wrong IP.
RSPAMD_PASS_IP = _env_bool("RSPAMD_PASS_IP", "true" if _preset.get("pass_ip") else "false")
TRUSTED_RELAYS = [
    ipaddress.ip_network(n.strip(), strict=False)
    for n in os.getenv("TRUSTED_RELAYS", "").split(",")
    if n.strip()
]

DB_PATH = os.getenv("DB_PATH", "/data/mail_filter.db")
RSPAMD_CHECK_URL = os.getenv("RSPAMD_CHECK_URL", "http://rspamd:11333/checkv2")
RSPAMD_CONTROLLER_URL = os.getenv("RSPAMD_CONTROLLER_URL", "http://rspamd:11334")
RSPAMD_ENABLE_PASSWORD = os.getenv("RSPAMD_ENABLE_PASSWORD", "")

# Also check what the mail provider put in the spam folder, read-only, to
# flag messages rspamd scores as ham (likely false positives). Nothing moves.
SPAM_CHECK_ENABLED = _env_bool("SPAM_CHECK_ENABLED", "true")
# Move a message back to INBOX when its sender is on the dashboard whitelist.
# rspamd only matches the whitelist for authenticated senders (DMARC or aligned
# DKIM), so a forged From doesn't qualify; a score still at or above the spam
# threshold keeps it in spam anyway.
RESCUE_WHITELISTED = _env_bool("RESCUE_WHITELISTED", "true")
WHITELIST_SYMBOLS = ("USER_WHITELIST_FROM", "USER_WHITELIST_DOMAIN")

# Bayes training from folders the user curates by hand.
LEARN_ENABLED = _env_bool("LEARN_ENABLED", "false")
LEARN_SPAM_FOLDER = os.getenv("LEARN_SPAM_FOLDER", IMAP_SPAM)
LEARN_HAM_FOLDER = os.getenv("LEARN_HAM_FOLDER", "")
# "Learn from INBOX" takes only the newest this many messages (0 = all).
LEARN_INBOX_MAX = int(os.getenv("LEARN_INBOX_MAX", "500"))

logging.basicConfig(
    level=logging.INFO,
    format=f"%(asctime)s [{ACCOUNT_NAME}] [%(levelname)s] %(message)s",
)
log = logging.getLogger("imap-agent")

_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


class TransientError(Exception):
    """Failure that should stop the current batch and be retried next cycle."""


class LoginRefused(Exception):
    """The server rejected the user/password; logged once, then retried with back-off."""


# --------------------------------------------------------------------------- DB


def db() -> sqlite3.Connection:
    return sqlite3.connect(DB_PATH, timeout=10)


def _enable_wal(conn: sqlite3.Connection, wait: float = 10.0) -> None:
    """Switch the DB to WAL mode, waiting while another agent holds the write lock.

    The switch needs an exclusive lock, and SQLite does not wait for it (no busy
    timeout) when another connection holds the write lock, e.g. the other agent
    migrating the schema at startup: it fails at once with "database is locked".
    """
    deadline = time.monotonic() + wait
    while True:
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            return
        except sqlite3.OperationalError as exc:
            if "locked" not in str(exc) or time.monotonic() >= deadline:
                raise
            time.sleep(0.05 + random.random() * 0.1)


def init_db() -> None:
    with db() as conn:
        _enable_wal(conn)
        # Agents share this DB and start together: take the write lock before
        # inspecting the schema, so two of them can't both run the same ALTER.
        conn.execute("BEGIN IMMEDIATE")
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
        cols = {r[1] for r in conn.execute("PRAGMA table_info(logs)")}
        if "uidvalidity" not in cols:
            conn.execute("ALTER TABLE logs ADD COLUMN uidvalidity INTEGER")
        if "msg_hash" not in cols:
            conn.execute("ALTER TABLE logs ADD COLUMN msg_hash TEXT")
        if "moved" not in cols:
            conn.execute("ALTER TABLE logs ADD COLUMN moved INTEGER NOT NULL DEFAULT 0")
        # Message origin and authentication, shown in the dashboard.
        for col in ("ip TEXT", "asn TEXT", "dkim TEXT", "dkim_detail TEXT", "dkim_aligned INTEGER",
                    "helo TEXT", "rdns TEXT", "spf TEXT", "dmarc TEXT", "mailer TEXT",
                    "newsletter INTEGER", "list_unsub TEXT", "reply_to TEXT"):
            if col.split()[0] not in cols:
                conn.execute(f"ALTER TABLE logs ADD COLUMN {col}")
        # Where the message is now ('inbox' / 'spam') and its Message-ID, to find it again.
        if "folder" not in cols:
            conn.execute("ALTER TABLE logs ADD COLUMN folder TEXT")
            conn.execute("UPDATE logs SET folder = CASE WHEN moved = 1 THEN 'spam' ELSE 'inbox' END")
        if "message_id" not in cols:
            conn.execute("ALTER TABLE logs ADD COLUMN message_id TEXT")
        # Folder the message was checked in: 'inbox', or 'spam' when the mail
        # provider had already put it there. uid/uidvalidity belong to it.
        if "found_in" not in cols:
            conn.execute("ALTER TABLE logs ADD COLUMN found_in TEXT NOT NULL DEFAULT 'inbox'")
        # Moved from spam back to INBOX by the filter (whitelisted sender).
        if "rescued" not in cols:
            conn.execute("ALTER TABLE logs ADD COLUMN rescued INTEGER NOT NULL DEFAULT 0")
        # The user's own verdict from the dashboard ('spam'/'ham'), over rspamd's.
        # Moves the dashboard asks for; the agent of that account carries them out.
        conn.execute("""
            CREATE TABLE IF NOT EXISTS move_requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                account TEXT NOT NULL,
                log_id INTEGER NOT NULL,
                target TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                result TEXT,
                done_ts TEXT
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS move_requests_pending ON move_requests (account, status)")
        # Marked as spam/ham in the dashboard: learn it as that before moving.
        if "learn" not in {r[1] for r in conn.execute("PRAGMA table_info(move_requests)")}:
            conn.execute("ALTER TABLE move_requests ADD COLUMN learn TEXT")
        if "marked" not in cols:
            conn.execute("ALTER TABLE logs ADD COLUMN marked TEXT")
            # Marks made before the column existed: the last one that went through.
            conn.execute("""
                UPDATE logs SET marked = (
                    SELECT r.learn FROM move_requests r
                    WHERE r.log_id = logs.id AND r.learn IS NOT NULL AND r.status = 'done'
                    ORDER BY r.id DESC LIMIT 1)
                WHERE id IN (SELECT log_id FROM move_requests WHERE learn IS NOT NULL AND status = 'done')
            """)
        # Bulk Bayes learning the dashboard asks for, one request per account.
        conn.execute("""
            CREATE TABLE IF NOT EXISTS learn_requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                account TEXT NOT NULL,
                kind TEXT NOT NULL DEFAULT 'spam',
                status TEXT NOT NULL DEFAULT 'pending',
                total INTEGER,
                done INTEGER NOT NULL DEFAULT 0,
                learned INTEGER NOT NULL DEFAULT 0,
                already INTEGER NOT NULL DEFAULT 0,
                skipped INTEGER NOT NULL DEFAULT 0,
                result TEXT,
                done_ts TEXT
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS learn_requests_pending ON learn_requests (account, status)")
        # A learn cut short by a restart starts over; learned messages are skipped then.
        conn.execute("UPDATE learn_requests SET status = 'pending' WHERE account = ? AND status = 'running'",
                     (ACCOUNT_NAME,))
        # Settings changed from the dashboard. The env value is only the first default.
        conn.execute("""
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_ts TEXT NOT NULL
            )
        """)
        conn.execute("INSERT OR IGNORE INTO settings VALUES ('spam_threshold', ?, ?)", (str(SPAM_THRESHOLD), _now()))
        # Informational, so the dashboard keeps the spam threshold above it.
        conn.execute("INSERT OR REPLACE INTO settings VALUES ('ham_threshold', ?, ?)", (str(HAM_THRESHOLD), _now()))
        conn.execute("CREATE INDEX IF NOT EXISTS logs_account_uid ON logs (account, uidvalidity, uid)")
        conn.execute("CREATE INDEX IF NOT EXISTS logs_msg_hash ON logs (msg_hash)")

        conn.execute("""
            CREATE TABLE IF NOT EXISTS folder_state (
                account TEXT NOT NULL,
                folder TEXT NOT NULL,
                uidvalidity INTEGER NOT NULL,
                last_uid INTEGER NOT NULL,
                PRIMARY KEY (account, folder)
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS learned (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                account TEXT NOT NULL,
                folder TEXT NOT NULL,
                uidvalidity INTEGER NOT NULL,
                uid INTEGER NOT NULL,
                kind TEXT NOT NULL,
                sender TEXT,
                subject TEXT,
                result TEXT NOT NULL
            )
        """)
        conn.execute(
            "CREATE INDEX IF NOT EXISTS learned_account_uid ON learned (account, folder, uidvalidity, uid)"
        )


def get_state(folder: str) -> tuple[int, int] | None:
    with db() as conn:
        row = conn.execute(
            "SELECT uidvalidity, last_uid FROM folder_state WHERE account = ? AND folder = ?",
            (ACCOUNT_NAME, folder),
        ).fetchone()
    return (row[0], row[1]) if row else None


def _upsert_state(conn: sqlite3.Connection, folder: str, uidvalidity: int, last_uid: int) -> None:
    conn.execute(
        """INSERT INTO folder_state (account, folder, uidvalidity, last_uid) VALUES (?, ?, ?, ?)
           ON CONFLICT (account, folder) DO UPDATE
           SET uidvalidity = excluded.uidvalidity, last_uid = excluded.last_uid""",
        (ACCOUNT_NAME, folder, uidvalidity, last_uid),
    )


def save_state(folder: str, uidvalidity: int, last_uid: int) -> None:
    with db() as conn:
        _upsert_state(conn, folder, uidvalidity, last_uid)


def migrate_legacy_inbox_state(uidvalidity: int) -> None:
    """Adopt rows written before UIDVALIDITY was tracked.

    Older versions logged bare UIDs. Assume they belong to the current
    UIDVALIDITY and continue after the highest one instead of rescanning.
    """
    if get_state(IMAP_INBOX) is not None:
        return
    with db() as conn:
        cur = conn.execute(
            "UPDATE logs SET uidvalidity = ? WHERE account = ? AND uidvalidity IS NULL",
            (uidvalidity, ACCOUNT_NAME),
        )
        if cur.rowcount:
            (max_uid,) = conn.execute(
                "SELECT MAX(CAST(uid AS INTEGER)) FROM logs WHERE account = ? AND uidvalidity = ?",
                (ACCOUNT_NAME, uidvalidity),
            ).fetchone()
            # Same connection: a second one would wait on this transaction's lock.
            _upsert_state(conn, IMAP_INBOX, uidvalidity, int(max_uid or 0))
            log.info("Migrated %d legacy log rows; continuing after UID %s", cur.rowcount, max_uid)


def is_logged(uidvalidity: int, uid: int, found_in: str = "inbox") -> bool:
    with db() as conn:
        return conn.execute(
            "SELECT 1 FROM logs WHERE account = ? AND found_in = ? AND uidvalidity = ? AND uid = ? LIMIT 1",
            (ACCOUNT_NAME, found_in, uidvalidity, str(uid)),
        ).fetchone() is not None


def is_learned(folder: str, uidvalidity: int, uid: int) -> bool:
    with db() as conn:
        return conn.execute(
            "SELECT 1 FROM learned WHERE account = ? AND folder = ? AND uidvalidity = ? AND uid = ? LIMIT 1",
            (ACCOUNT_NAME, folder, uidvalidity, uid),
        ).fetchone() is not None


def seen_before(msg_hash: str) -> bool:
    with db() as conn:
        return conn.execute(
            "SELECT 1 FROM logs WHERE account = ? AND msg_hash = ? LIMIT 1",
            (ACCOUNT_NAME, msg_hash),
        ).fetchone() is not None


def likely_ham_in_spam(msg_hash: str) -> bool:
    """Found in the spam folder but scored as ham: not to be learned as spam."""
    with db() as conn:
        return conn.execute(
            "SELECT 1 FROM logs WHERE account = ? AND msg_hash = ? AND found_in = 'spam' AND decision = 'HAM' LIMIT 1",
            (ACCOUNT_NAME, msg_hash),
        ).fetchone() is not None


def moved_by_us(msg_hash: str) -> bool:
    with db() as conn:
        return conn.execute(
            "SELECT 1 FROM logs WHERE account = ? AND msg_hash = ? AND moved = 1 LIMIT 1",
            (ACCOUNT_NAME, msg_hash),
        ).fetchone() is not None


def spam_threshold() -> float:
    """The spam threshold set in the dashboard (falls back to SPAM_THRESHOLD)."""
    global _threshold_seen
    try:
        with db() as conn:
            row = conn.execute("SELECT value FROM settings WHERE key = 'spam_threshold'").fetchone()
        value = float(row[0]) if row else SPAM_THRESHOLD
    except (sqlite3.Error, ValueError) as exc:
        log.warning("Can't read the spam threshold (%s), using %.1f", exc, SPAM_THRESHOLD)
        value = SPAM_THRESHOLD
    if value != _threshold_seen:
        log.info("Spam threshold: %.1f (ham at or below %.1f)", value, HAM_THRESHOLD)
        _threshold_seen = value
    return value


_threshold_seen: float | None = None


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def log_to_db(
    uidvalidity: int, uid: int, msg: Message, msg_hash: str,
    score: float, decision: str, top_symbols: list, moved: bool, origin: dict,
    found_in: str = "inbox", rescued: bool = False,
) -> None:
    sym_str = ", ".join(f"{k}:{v:.1f}" for k, v in top_symbols)
    with db() as conn:
        conn.execute(
            """INSERT INTO logs (ts, account, uid, sender, subject, score, decision, symbols,
                                 dry_run, uidvalidity, msg_hash, moved,
                                 ip, asn, dkim, dkim_detail, dkim_aligned, folder, message_id, found_in,
                                 rescued, helo, rdns, spf, dmarc, mailer, newsletter, list_unsub, reply_to)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (_now(), ACCOUNT_NAME, str(uid), _decode_hdr(msg.get("From")), _decode_hdr(msg.get("Subject")),
             score, decision, sym_str, int(DRY_RUN), uidvalidity, msg_hash, int(moved),
             origin["ip"], origin["asn"], origin["dkim"], origin["dkim_detail"], origin["dkim_aligned"],
             "inbox" if rescued else "spam" if moved or found_in == "spam" else "inbox",
             (msg.get("Message-ID") or "").strip() or None, found_in, int(rescued),
             origin.get("helo"), origin.get("rdns"), origin.get("spf"), origin.get("dmarc"),
             origin.get("mailer"), origin.get("newsletter"), origin.get("list_unsub"), origin.get("reply_to")),
        )


def log_learned(folder: str, uidvalidity: int, uid: int, kind: str, msg: Message, result: str) -> None:
    with db() as conn:
        conn.execute(
            """INSERT INTO learned (ts, account, folder, uidvalidity, uid, kind, sender, subject, result)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (_now(), ACCOUNT_NAME, folder, uidvalidity, uid, kind,
             _decode_hdr(msg.get("From")), _decode_hdr(msg.get("Subject")), result),
        )


# ------------------------------------------------------------------- messages


def _decode_hdr(val: str | None) -> str:
    if not val:
        return ""
    out = []
    for text, enc in decode_header(val):
        if isinstance(text, bytes):
            try:
                out.append(text.decode(enc or "utf-8", errors="replace"))
            except LookupError:
                out.append(text.decode("utf-8", errors="replace"))
        else:
            out.append(text)
    return "".join(out)


_IP_RE = re.compile(r"\[(?:IPv6:)?([0-9A-Fa-f:.]+)\]")
_HELO_RE = re.compile(r"\bhelo[= ]([^\s()\[\]]+)", re.I)
_FROM_RE = re.compile(r"^from\s+([^\s()\[\]]+)", re.I)


def _is_trusted(ip: ipaddress._BaseAddress) -> bool:
    return not ip.is_global or any(ip in net for net in TRUSTED_RELAYS)


def external_hop(msg: Message) -> tuple[str, str | None] | None:
    """(IP, HELO) of the first untrusted hop, reading Received headers top-down."""
    hop = sending_server(msg)
    return (hop["ip"], hop["helo"] or hop["rdns"]) if hop else None


def _host(name: str | None) -> str | None:
    name = (name or "").strip().rstrip(".").lower()
    return name if name and name != "unknown" and not name.startswith("[") else None


def sending_server(msg: Message) -> dict | None:
    """IP, HELO and reverse-DNS name of the server that handed the message to
    the provider: the first untrusted hop, reading Received headers top-down.

    Handles both common layouts of the "from" part:
      Postfix, Gmail: from HELO (RDNS [IP])
      Exim:           from RDNS ([IP] helo=HELO)
    rdns is the receiving server's lookup ('unknown' when there was none),
    helo is what the sender called itself.
    """
    for hdr in msg.get_all("Received", []):
        hdr = " ".join(str(hdr).split())
        from_part = re.split(r"\s+by\s+", hdr, maxsplit=1, flags=re.I)[0]
        if not from_part.lower().startswith("from "):
            continue
        ip = None
        for m in _IP_RE.finditer(from_part):
            try:
                ip = ipaddress.ip_address(m.group(1))
                break
            except ValueError:
                continue
        if ip is None or _is_trusted(ip):
            continue
        first = _FROM_RE.search(from_part)
        first = first.group(1) if first else None
        named = _HELO_RE.search(from_part)
        paren = re.search(r"\(\s*([^\s()\[\]]+)\s*\[", from_part)
        if named:   # Exim: the name after "from" is the looked-up one
            helo, rdns = named.group(1), first
        else:       # Postfix/Gmail: from HELO (RDNS [IP])
            helo, rdns = first, paren.group(1) if paren else None
        return {"ip": str(ip), "helo": _host(helo), "rdns": _host(rdns)}
    return None


# rspamd symbol -> verdict shown in the dashboard; the first one present wins.
SPF_SYMBOLS = (("R_SPF_ALLOW", "pass"), ("R_SPF_FAIL", "fail"), ("R_SPF_SOFTFAIL", "softfail"),
               ("R_SPF_NEUTRAL", "neutral"), ("R_SPF_DNSFAIL", "error"), ("R_SPF_PERMFAIL", "error"),
               ("R_SPF_NA", "none"))
DMARC_SYMBOLS = (("DMARC_POLICY_REJECT", "fail"), ("DMARC_POLICY_QUARANTINE", "fail"),
                 ("DMARC_POLICY_SOFTFAIL", "fail"), ("DMARC_POLICY_ALLOW", "pass"),
                 ("DMARC_POLICY_ALLOW_WITH_FAILURES", "pass"), ("DMARC_DNSFAIL", "error"),
                 ("DMARC_BAD_POLICY", "error"), ("DMARC_NA", "none"))


def _auth(options: dict, table) -> str | None:
    return next((verdict for sym, verdict in table if sym in options), None)


def message_traits(msg: Message, options: dict) -> dict:
    """SPF/DMARC verdicts and a few telling headers, for the dashboard.

    SPF needs the sender's IP and the envelope sender (Return-Path). Without
    either, rspamd can only test the HELO name and reports "no SPF record";
    that is stored as 'unchecked' rather than a misleading 'none'. seznam.cz,
    for one, strips Return-Path.
    """
    spf = _auth(options, SPF_SYMBOLS)
    no_ip = not RSPAMD_PASS_IP or sending_server(msg) is None
    no_envelope = not parseaddr(msg.get("Return-Path", ""))[1]
    if spf in (None, "none") and (no_ip or no_envelope):
        spf = "unchecked"
    mailer = _decode_hdr(msg.get("X-Mailer") or msg.get("User-Agent")).strip()
    unsub = " ".join(_decode_hdr(msg.get("List-Unsubscribe")).split())
    reply_to = parseaddr(_decode_hdr(msg.get("Reply-To")))[1].strip().lower()
    return {
        "spf": spf,
        "dmarc": _auth(options, DMARC_SYMBOLS),
        "mailer": mailer[:120] or None,
        "newsletter": int(bool(unsub or msg.get("List-Id"))),
        "list_unsub": unsub[:500] or None,
        "reply_to": reply_to[:200] or None,
    }


def message_origin(msg: Message, options: dict) -> dict:
    """Sender IP, ASN and DKIM verdict for the dashboard.

    DKIM_TRACE lists each signature as 'domain:R', R being + (valid),
    - (invalid), ? (temporary error) or ~ (permanent error).
    """
    hop = sending_server(msg)
    asn = next((o[4:] for o in options.get("ASN", []) if o.startswith("asn:")), None)
    trace = [t for t in options.get("DKIM_TRACE", []) if ":" in t]
    results = {t.rsplit(":", 1)[1] for t in trace}
    if "+" in results:
        dkim = "valid"
    elif "-" in results:
        dkim = "invalid"
    elif results:
        dkim = "error"
    else:
        dkim = "none"
    return {
        "ip": hop["ip"] if hop else None,
        "helo": hop["helo"] if hop else None,
        "rdns": hop["rdns"] if hop else None,
        "asn": asn,
        "dkim": dkim,
        "dkim_detail": ", ".join(trace) or None,
        "dkim_aligned": int("R_DKIM_ALIGNED" in options),
        **message_traits(msg, options),
    }


def rspamd_headers(msg: Message) -> dict:
    headers = {}
    mail_from = parseaddr(msg.get("Return-Path", ""))[1]
    if mail_from:
        headers["From"] = mail_from
    rcpt = parseaddr(msg.get("Delivered-To") or msg.get("X-Original-To") or "")[1]
    if not rcpt and "@" in IMAP_USER:
        rcpt = IMAP_USER
    if rcpt:
        headers["Rcpt"] = rcpt
    if RSPAMD_PASS_IP:
        hop = external_hop(msg)
        if hop:
            headers["IP"] = hop[0]
            if hop[1]:
                headers["Helo"] = hop[1]
    return headers


def check_rspamd(raw_eml: bytes, msg: Message) -> dict:
    try:
        resp = requests.post(RSPAMD_CHECK_URL, data=raw_eml, headers=rspamd_headers(msg), timeout=15)
        resp.raise_for_status()
    except requests.RequestException as exc:
        raise TransientError(f"rspamd check failed: {exc}") from exc
    data = resp.json()
    if data.get("action") == "soft reject":
        # A pre-filter (greylisting, rate limiting) deferred the check without
        # scoring: score 0 here is not a verdict. Try again next cycle.
        why = (data.get("messages") or {}).get("smtp_message") or "no reason given"
        raise TransientError(f"rspamd deferred the check ({why}), no verdict")
    symbols = {k: v.get("score", 0.0) for k, v in data.get("symbols", {}).items()}
    options = {k: v.get("options") or [] for k, v in data.get("symbols", {}).items()}
    return {
        "score": float(data.get("score", 0.0)),
        "action": data.get("action", "no action"),
        "symbols": symbols,
        "options": options,
    }


def learn_rspamd(raw_eml: bytes, kind: str) -> str:
    """Train Bayes. Returns a result string; raises TransientError to retry later."""
    headers = {"Password": RSPAMD_ENABLE_PASSWORD} if RSPAMD_ENABLE_PASSWORD else {}
    try:
        resp = requests.post(f"{RSPAMD_CONTROLLER_URL}/learn{kind}", data=raw_eml, headers=headers, timeout=30)
    except requests.RequestException as exc:
        raise TransientError(f"rspamd learn failed: {exc}") from exc
    if resp.status_code == 200:
        return "learned"
    try:
        err = resp.json().get("error", resp.text)
    except ValueError:
        err = resp.text
    if resp.status_code == 208 or "already learned" in err.lower():
        return "already learned"
    if resp.status_code in (401, 403) or resp.status_code >= 500:
        raise TransientError(f"rspamd learn returned {resp.status_code}: {err}")
    # Other 4xx (e.g. message too short for Bayes): permanent, don't retry.
    return f"skipped ({resp.status_code}: {err.strip()[:200]})"


# ----------------------------------------------------------------------- IMAP


def _q(folder: str) -> str:
    """Quote a mailbox name for imaplib, which sends arguments verbatim."""
    if folder.startswith('"'):
        return folder
    return '"' + folder.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _resp_int(conn: imaplib.IMAP4, code: str) -> int | None:
    _, data = conn.response(code)
    if data and data[0]:
        try:
            return int(data[-1])
        except (TypeError, ValueError):
            return None
    return None


def select(conn: imaplib.IMAP4, folder: str, readonly: bool = False) -> tuple[int, int]:
    """Select (or, read-only, EXAMINE) a folder; return (UIDVALIDITY, UIDNEXT)."""
    typ, data = conn.select(_q(folder), readonly=readonly)
    if typ != "OK":
        raise TransientError(f"cannot select {folder}: {data}")
    uidvalidity = _resp_int(conn, "UIDVALIDITY")
    uidnext = _resp_int(conn, "UIDNEXT")
    if uidvalidity is None or uidnext is None:
        typ, data = conn.status(_q(folder), "(UIDVALIDITY UIDNEXT)")
        if typ != "OK" or not data or not data[0]:
            raise TransientError(f"cannot read UIDVALIDITY/UIDNEXT of {folder}")
        text = data[0].decode() if isinstance(data[0], bytes) else str(data[0])
        uidvalidity = int(re.search(r"UIDVALIDITY (\d+)", text).group(1))
        uidnext = int(re.search(r"UIDNEXT (\d+)", text).group(1))
    return uidvalidity, uidnext


def _search(conn: imaplib.IMAP4, *criteria: str) -> list[int]:
    typ, data = conn.uid("SEARCH", None, *criteria)
    if typ != "OK":
        raise TransientError(f"SEARCH {criteria} failed: {data}")
    return sorted(int(x) for x in (data[0] or b"").split())


def pending_uids(conn: imaplib.IMAP4, folder: str, already_done, state_key: str | None = None,
                 readonly: bool = False) -> tuple[int, list[int], int | None]:
    """Messages in `folder` not processed yet, oldest first.

    Tracks the last processed UID per folder and UIDVALIDITY, so it does not
    depend on the \\Seen flag. Returns (uidvalidity, uids, baseline): when
    baseline is not None, the caller saves it as last_uid once every uid has
    been handled (first scan of the folder). state_key names the saved state
    when one folder is read by more than one task (default: the folder).
    """
    uidvalidity, uidnext = select(conn, folder, readonly)
    state = get_state(state_key or folder)

    if state is not None and state[0] == uidvalidity:
        last_uid = state[1]
        uids = [u for u in _search(conn, "UID", f"{last_uid + 1}:*") if u > last_uid]
        return uidvalidity, uids, None

    if state is not None:
        log.warning("%s: UIDVALIDITY changed (%s -> %s), rescanning", folder, state[0], uidvalidity)
    since = datetime.now(timezone.utc) - timedelta(days=INITIAL_SCAN_DAYS)
    since_str = f"{since.day:02d}-{_MONTHS[since.month - 1]}-{since.year}"
    uids = [
        u for u in _search(conn, "SINCE", since_str)
        if u < uidnext and not already_done(uidvalidity, u)
    ]
    log.info("%s: initial scan of %d message(s) since %s", folder, len(uids), since_str)
    return uidvalidity, uids, uidnext - 1


def fetch(conn: imaplib.IMAP4, uid: int) -> bytes | None:
    typ, data = conn.uid("FETCH", str(uid), "(BODY.PEEK[])")
    if typ != "OK":
        raise TransientError(f"FETCH {uid} failed: {data}")
    for part in data or []:
        if isinstance(part, tuple) and len(part) > 1:
            return part[1]
    return None  # expunged meanwhile


def move_to_spam(conn: imaplib.IMAP4, uid: int) -> bool:
    """Move one message to the spam folder. Never expunges other messages."""
    if DRY_RUN:
        log.info("DRY_RUN: would move UID %d to %s", uid, IMAP_SPAM)
        return False
    move_message(conn, uid, IMAP_SPAM)
    return True


def move_message(conn: imaplib.IMAP4, uid: int, dest: str) -> None:
    """Move one message of the selected folder to dest. Never expunges others."""
    caps = {c.upper() for c in conn.capabilities}
    if "MOVE" in caps:
        typ, data = conn.uid("MOVE", str(uid), _q(dest))
        if typ != "OK":
            raise TransientError(f"MOVE {uid} to {dest} failed: {data}")
    else:
        typ, data = conn.uid("COPY", str(uid), _q(dest))
        if typ != "OK":
            raise TransientError(f"COPY {uid} to {dest} failed: {data}")
        conn.uid("STORE", str(uid), "+FLAGS.SILENT", "(\\Deleted)")
        if "UIDPLUS" in caps:
            conn.uid("EXPUNGE", str(uid))
        else:
            # Plain EXPUNGE would also purge anything else the user flagged
            # \Deleted, so leave the copy flagged for the mail client to purge.
            log.warning("Server lacks MOVE and UIDPLUS: UID %d copied and flagged \\Deleted, not expunged", uid)
    log.info("Moved UID %d to %s", uid, dest)


# -------------------------------------------------------------------- folders

_LIST_RE = re.compile(r'^\((?P<flags>[^)]*)\) (?P<delim>"(?:[^"\\]|\\.)*"|NIL) (?P<name>.+)$')
_spam_resolved = False
_SPAM_NAMES = ("spam", "junk", "junk e-mail", "junk email", "bulk", "bulk mail")


def _unquote(name: str) -> str:
    if len(name) >= 2 and name[0] == name[-1] == '"':
        return re.sub(r'\\(.)', r'\1', name[1:-1])
    return name


def resolve_spam_folder(conn: imaplib.IMAP4) -> None:
    """Make IMAP_SPAM name a folder that exists.

    IMAP names are case-sensitive, so 'Spam' fails where the server has 'spam'.
    Fall back to a case-insensitive match, then to the folder the server marks
    as \\Junk, and say so in the log. With no name configured (Gmail's is
    '[Gmail]/Spam', translated with the account language) \\Junk comes first,
    then the usual names.
    """
    global IMAP_SPAM, LEARN_SPAM_FOLDER, _spam_resolved
    if _spam_resolved:
        return
    typ, data = conn.list()
    if typ != "OK":
        return
    folders = {}
    for item in data or []:
        m = _LIST_RE.match(item.decode("utf-8", "replace") if isinstance(item, bytes) else str(item))
        if m:
            folders[_unquote(m.group("name"))] = m.group("flags").lower()
    selectable = {n: f for n, f in folders.items() if "\\noselect" not in f}
    junk = next((n for n, f in selectable.items() if "\\junk" in f), None)
    if not IMAP_SPAM:
        match = junk or next((n for want in _SPAM_NAMES for n in selectable if n.lower() == want), None)
        if match is None:
            raise TransientError("no spam folder found (none is flagged \\Junk): set IMAP_SPAM_FOLDER")
        log.info("Spam folder: %r", match)
    elif IMAP_SPAM in folders:
        _spam_resolved = True
        return
    else:
        match = next((n for n in selectable if n.lower() == IMAP_SPAM.lower()), None) or junk
        if match:
            log.warning("Spam folder %r does not exist; using %r (set IMAP_SPAM_FOLDER=%s)", IMAP_SPAM, match, match)
        else:
            log.error("Spam folder %r does not exist and the server marks no folder as Junk", IMAP_SPAM)
            _spam_resolved = True
            return
    _spam_resolved = True
    if LEARN_SPAM_FOLDER == IMAP_SPAM:
        LEARN_SPAM_FOLDER = match
    IMAP_SPAM = match


def config_errors() -> list[str]:
    """What keeps this account from running; the agent waits instead of crash-looping."""
    errors = []
    if IMAP_PROVIDER in OAUTH_ONLY:
        errors.append(f"IMAP_PROVIDER={IMAP_PROVIDER}: Microsoft mailboxes only accept OAuth2 sign-in, "
                      "which this agent doesn't support")
    elif IMAP_PROVIDER not in PROVIDERS:
        errors.append(f"IMAP_PROVIDER={IMAP_PROVIDER} is unknown (known: {', '.join(PROVIDERS)})")
    if not IMAP_HOST:
        errors.append("IMAP_HOST is not set (needed with IMAP_PROVIDER=custom)")
    if IMAP_SECURITY not in SECURITIES:
        errors.append(f"IMAP_SECURITY={IMAP_SECURITY} is unknown (use {', '.join(SECURITIES)})")
    if not IMAP_USER or not IMAP_PASSWORD:
        errors.append("IMAP_USER and IMAP_PASSWORD must be set")
    if IMAP_TLS_FINGERPRINT and len(IMAP_TLS_FINGERPRINT) != 64:
        errors.append("IMAP_TLS_FINGERPRINT must be a SHA-256 fingerprint (64 hex digits)")
    return errors


def tls_context() -> ssl.SSLContext:
    if IMAP_TLS_FINGERPRINT or not IMAP_TLS_VERIFY:
        # Pinned (checked after the handshake) or checking explicitly turned off.
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    return ssl.create_default_context(cafile=IMAP_CA_FILE or None)


def _check_pin(conn: imaplib.IMAP4) -> None:
    if not IMAP_TLS_FINGERPRINT:
        return
    cert = conn.sock.getpeercert(binary_form=True)
    got = hashlib.sha256(cert or b"").hexdigest()
    if got != IMAP_TLS_FINGERPRINT:
        conn.shutdown()
        raise ssl.SSLError(f"{IMAP_HOST} certificate fingerprint {got} does not match IMAP_TLS_FINGERPRINT")


def imap_connect() -> imaplib.IMAP4:
    """Connected and, unless plain, encrypted; nothing is sent before the certificate is checked."""
    if IMAP_SECURITY == "ssl":
        conn = imaplib.IMAP4_SSL(IMAP_HOST, IMAP_PORT, ssl_context=tls_context())
    else:
        conn = imaplib.IMAP4(IMAP_HOST, IMAP_PORT)
        if IMAP_SECURITY == "starttls":
            conn.starttls(ssl_context=tls_context())
    if IMAP_SECURITY != "plain":
        _check_pin(conn)
    return conn


# Failed logins back off (5 min doubling to an hour): providers lock accounts
# that keep failing, and a wrong password won't fix itself within a minute.
LOGIN_BACKOFF_MIN, LOGIN_BACKOFF_MAX = 300, 3600
_login_retry_at = 0.0
_login_backoff = 0


def _login_hint(reason: str) -> str:
    if "application-specific password" in reason.lower():
        return " (Gmail wants an app password, not the account password: Google account > Security > App passwords)"
    return ""


def imap_login() -> imaplib.IMAP4:
    global _login_retry_at, _login_backoff
    if time.time() < _login_retry_at:
        raise LoginRefused("waiting after a refused login")
    conn = imap_connect()
    try:
        conn.login(IMAP_USER, IMAP_PASSWORD)
    except imaplib.IMAP4.error as exc:
        conn.shutdown()
        reason = exc.args[0].decode("utf-8", "replace") if exc.args and isinstance(exc.args[0], bytes) else str(exc)
        _login_backoff = min(max(_login_backoff * 2, LOGIN_BACKOFF_MIN), LOGIN_BACKOFF_MAX)
        _login_retry_at = time.time() + _login_backoff
        log.error("Login as %s refused: %s%s. Next try in %d min.",
                  IMAP_USER, reason, _login_hint(reason), _login_backoff // 60)
        raise LoginRefused(reason) from None
    _login_backoff, _login_retry_at = 0, 0.0
    # Servers often advertise MOVE/UIDPLUS only after authentication.
    typ, data = conn.capability()
    if typ == "OK" and data and data[-1]:
        conn.capabilities = tuple(data[-1].decode().upper().split())
    try:
        resolve_spam_folder(conn)
    except Exception:
        conn.logout()
        raise
    return conn


# -------------------------------------------------------------------- dashboard moves


def _folder_name(logical: str) -> str:
    return IMAP_SPAM if logical == "spam" else IMAP_INBOX


def _locate(conn: imaplib.IMAP4, uidvalidity: int, row: sqlite3.Row, folder: str) -> tuple[int, bytes] | None:
    """UID and content of the logged message in the selected folder ('inbox'/'spam'), verified by hash."""
    candidates = []
    if folder == (row["found_in"] or "inbox") and row["uidvalidity"] == uidvalidity and row["uid"]:
        candidates.append(int(row["uid"]))
    if row["message_id"]:
        mid = row["message_id"].replace("\\", "\\\\").replace('"', '\\"')
        typ, data = conn.uid("SEARCH", "HEADER", "Message-ID", f'"{mid}"')
        if typ == "OK" and data and data[0]:
            candidates += [int(u) for u in data[0].split()]
    for uid in dict.fromkeys(candidates):
        raw = fetch(conn, uid)
        if raw is not None and (not row["msg_hash"] or hashlib.sha256(raw).hexdigest() == row["msg_hash"]):
            return uid, raw
    return None


def _learn_marked(row: sqlite3.Row, folder: str, uidvalidity: int, uid: int, raw: bytes) -> str:
    """Learn a message the user marked as spam/ham; returns rspamd's answer."""
    kind = row["learn"]
    result = learn_rspamd(raw, kind)
    log_learned(_folder_name(folder), uidvalidity, uid, kind, message_from_bytes(raw), f"marked: {result}")
    if result.startswith("skipped"):
        raise ValueError(f"rspamd didn't learn it: {result}")
    with db() as dbc:
        dbc.execute("UPDATE logs SET marked = ? WHERE id = ?", (kind, row["log_id"]))
    return f"learned as {kind}" if result == "learned" else f"{result} as {kind}"


def _do_move(conn: imaplib.IMAP4, row: sqlite3.Row) -> tuple[str, str]:
    target, source = row["target"], row["folder"] or "inbox"
    learn = row["learn"]
    if source == target and not learn:
        return "done", f"already in {_folder_name(target)}"
    if DRY_RUN and not learn:
        return "skipped", "DRY_RUN is on: not moved"
    src, dst = _folder_name(source), _folder_name(target)
    uidvalidity, _ = select(conn, src)
    found = _locate(conn, uidvalidity, row, source)
    if found is None and source != target:
        # Maybe it was already moved (by hand, or before a restart cut us off).
        uidvalidity, _ = select(conn, dst)
        found = _locate(conn, uidvalidity, row, target)
        if found is not None:
            _set_folder(row["log_id"], target)
            if not learn:
                return "done", f"already in {dst}"
            return "done", f"{_learn_marked(row, target, uidvalidity, *found)}, already in {dst}"
    if found is None:
        return "failed", f"message not found in {src}"
    uid, raw = found
    learned = _learn_marked(row, source, uidvalidity, uid, raw) if learn else ""
    if source == target:
        return "done", f"{learned}, already in {dst}"
    if DRY_RUN:
        return "done", f"{learned}; DRY_RUN is on: not moved"
    move_message(conn, uid, dst)
    _set_folder(row["log_id"], target)
    return "done", f"{learned}, moved to {dst}" if learned else f"moved to {dst}"


def _set_folder(log_id: int, folder: str) -> None:
    with db() as dbc:
        dbc.execute("UPDATE logs SET folder = ? WHERE id = ?", (folder, log_id))


def process_move_requests() -> None:
    with db() as dbc:
        dbc.row_factory = sqlite3.Row
        rows = dbc.execute(
            """SELECT r.id, r.log_id, r.target, l.uid, l.uidvalidity, l.msg_hash, l.message_id, l.folder,
                      l.found_in, r.learn
               FROM move_requests r JOIN logs l ON l.id = r.log_id
               WHERE r.account = ? AND r.status = 'pending' ORDER BY r.id""",
            (ACCOUNT_NAME,),
        ).fetchall()
    if not rows:
        return
    with imap_login() as conn:
        for row in rows:
            try:
                status, result = _do_move(conn, row)
            except (imaplib.IMAP4.abort, OSError):
                raise  # connection trouble: leave it pending, retry shortly
            except Exception as exc:  # noqa: BLE001 - report it to the dashboard
                status, result = "failed", str(exc)
            log.info("Dashboard move #%d (log %d -> %s): %s, %s", row["id"], row["log_id"], row["target"], status, result)
            with db() as dbc:
                dbc.execute(
                    "UPDATE move_requests SET status = ?, result = ?, done_ts = ? WHERE id = ?",
                    (status, result, _now(), row["id"]),
                )


def _learn_update(req_id: int, **fields) -> None:
    cols = ", ".join(f"{k} = ?" for k in fields)
    with db() as dbc:
        dbc.execute(f"UPDATE learn_requests SET {cols} WHERE id = ?", (*fields.values(), req_id))


def filter_verdict(msg_hash: str) -> str | None:
    """This message's latest verdict: the user's mark if any, else rspamd's ('SPAM', 'HAM', ...)."""
    with db() as conn:
        row = conn.execute(
            "SELECT COALESCE(UPPER(marked), decision) FROM logs WHERE account = ? AND msg_hash = ? "
            "ORDER BY id DESC LIMIT 1",
            (ACCOUNT_NAME, msg_hash),
        ).fetchone()
    return row[0] if row else None


def _bulk_skip(kind: str, msg_hash: str) -> str | None:
    """Why this message must not be learned as `kind`, or None to learn it."""
    if kind == "spam":
        if moved_by_us(msg_hash):
            return "skipped (moved by filter)"   # our own verdict would only reinforce itself
        if likely_ham_in_spam(msg_hash):
            return "skipped (likely not spam)"
        return None
    # ham from INBOX: only what the filter let through as ham, or the user marked as ham.
    # Never checked (older than the filter) counts as the user's own: it is learned.
    verdict = filter_verdict(msg_hash)
    if verdict is None or verdict == "HAM":
        return None
    return f"skipped (scored {verdict.lower()})"


def bulk_learn(req_id: int, kind: str = "spam") -> tuple[str, str]:
    """Learn a whole folder: the spam folder as spam, or INBOX as ham.

    The folder is opened read-only (EXAMINE, BODY.PEEK): nothing in the
    mailbox changes. Messages learned before are skipped. As spam it also
    skips the ones this filter moved itself (learning those would only
    reinforce its own verdicts); as ham it skips what the filter scored as
    spam or grayzone (unless the user marked it as ham) and takes only the
    newest LEARN_INBOX_MAX messages, so ham doesn't swamp spam in Bayes.
    """
    if kind not in ("spam", "ham"):
        return "failed", f"unknown kind {kind!r}"
    counts = {"done": 0, "learned": 0, "already": 0, "skipped": 0}
    with imap_login() as conn:
        folder = (LEARN_SPAM_FOLDER or IMAP_SPAM) if kind == "spam" else IMAP_INBOX
        typ, data = conn.select(_q(folder), readonly=True)
        if typ != "OK":
            return "failed", f"cannot open {folder}: {data}"
        uidvalidity = _resp_int(conn, "UIDVALIDITY")
        uids = _search(conn, "ALL")
        if kind == "ham" and LEARN_INBOX_MAX > 0:
            uids = uids[-LEARN_INBOX_MAX:]
        _learn_update(req_id, total=len(uids))
        log.info("Bulk learn #%d: %d message(s) in %s as %s", req_id, len(uids), folder, kind)
        for n, uid in enumerate(uids, 1):
            if is_learned(folder, uidvalidity, uid):
                counts["already"] += 1
            else:
                raw_eml = fetch(conn, uid)
                if raw_eml is None:
                    counts["skipped"] += 1
                else:
                    msg = message_from_bytes(raw_eml)
                    result = _bulk_skip(kind, hashlib.sha256(raw_eml).hexdigest())
                    if result is None:
                        try:
                            result = learn_rspamd(raw_eml, kind)
                        except TransientError as exc:
                            _learn_update(req_id, **counts)
                            return "failed", str(exc)
                    log_learned(folder, uidvalidity, uid, kind, msg, result)
                    key = "learned" if result == "learned" else "already" if result == "already learned" else "skipped"
                    counts[key] += 1
            counts["done"] = n
            if n % 10 == 0 or n == len(uids):
                _learn_update(req_id, **counts)
    summary = f"{counts['learned']} learned, {counts['already']} already learned, {counts['skipped']} skipped"
    log.info("Bulk learn #%d done: %s", req_id, summary)
    return "done", summary


def process_learn_requests() -> None:
    with db() as dbc:
        ids = [(r[0], r[1]) for r in dbc.execute(
            "SELECT id, kind FROM learn_requests WHERE account = ? AND status = 'pending' ORDER BY id",
            (ACCOUNT_NAME,),
        )]
    for req_id, kind in ids:
        _learn_update(req_id, status="running")
        try:
            status, result = bulk_learn(req_id, kind)
        except LoginRefused:
            _learn_update(req_id, status="pending")  # retried once a login works
            raise
        except (imaplib.IMAP4.abort, OSError) as exc:
            _learn_update(req_id, status="pending")  # connection trouble: retry shortly
            raise TransientError(f"bulk learn #{req_id} interrupted: {exc}") from exc
        except Exception as exc:  # noqa: BLE001 - report it to the dashboard
            log.exception("Bulk learn #%d failed", req_id)
            status, result = "failed", str(exc)
        _learn_update(req_id, status=status, result=result, done_ts=_now())


# -------------------------------------------------------------------- cycles


def verdict(score: float, threshold: float) -> str:
    if score >= threshold:
        return "SPAM"
    if score <= HAM_THRESHOLD:
        return "HAM"
    return "GRAYZONE"


def process_inbox(conn: imaplib.IMAP4) -> None:
    uidvalidity, _ = select(conn, IMAP_INBOX)
    migrate_legacy_inbox_state(uidvalidity)
    uidvalidity, uids, baseline = pending_uids(conn, IMAP_INBOX, is_logged)
    threshold = spam_threshold()

    for uid in uids:
        raw_eml = fetch(conn, uid)
        if raw_eml is not None and seen_before(hashlib.sha256(raw_eml).hexdigest()):
            # Back in the inbox after being checked once (restored from spam
            # via the dashboard or by hand): don't judge it, or move it, again.
            log.info("UID %d: already checked before, leaving it in %s", uid, IMAP_INBOX)
            with db() as dbc:
                dbc.execute("UPDATE logs SET folder = 'inbox' WHERE account = ? AND msg_hash = ?",
                            (ACCOUNT_NAME, hashlib.sha256(raw_eml).hexdigest()))
        elif raw_eml is not None:
            msg = message_from_bytes(raw_eml)
            result = check_rspamd(raw_eml, msg)
            score = result["score"]
            top_symbols = sorted(result["symbols"].items(), key=lambda x: abs(x[1]), reverse=True)[:5]

            moved = False
            decision = verdict(score, threshold)
            log.info("UID %d -> %s (score=%.2f, symbols=%s)", uid, decision, score, top_symbols)
            if decision == "SPAM":
                moved = move_to_spam(conn, uid)

            log_to_db(uidvalidity, uid, msg, hashlib.sha256(raw_eml).hexdigest(),
                      score, decision, top_symbols, moved, message_origin(msg, result["options"]))
        if baseline is None:
            save_state(IMAP_INBOX, uidvalidity, uid)

    if baseline is not None:
        save_state(IMAP_INBOX, uidvalidity, baseline)


def process_spam_folder(conn: imaplib.IMAP4) -> None:
    """Score what the mail provider put in the spam folder; flag likely ham.

    Read-only (EXAMINE, BODY.PEEK) unless a whitelisted sender's message is
    moved back to INBOX: only then is the folder opened for writing. Messages
    checked before (moved here by this filter, from the dashboard or by hand)
    are not judged again. Its state is kept apart from Bayes learning, which
    may read the same folder.
    """
    def done(uidvalidity: int, uid: int) -> bool:
        return is_logged(uidvalidity, uid, "spam")

    state_key = f"check:{IMAP_SPAM}"
    uidvalidity, uids, baseline = pending_uids(conn, IMAP_SPAM, done, state_key=state_key, readonly=True)
    threshold = spam_threshold()
    writable = False
    for uid in uids:
        raw_eml = fetch(conn, uid)
        if raw_eml is not None:
            msg_hash = hashlib.sha256(raw_eml).hexdigest()
            if seen_before(msg_hash):
                with db() as dbc:
                    dbc.execute("UPDATE logs SET folder = 'spam' WHERE account = ? AND msg_hash = ?",
                                (ACCOUNT_NAME, msg_hash))
            else:
                msg = message_from_bytes(raw_eml)
                result = check_rspamd(raw_eml, msg)
                score = result["score"]
                top_symbols = sorted(result["symbols"].items(), key=lambda x: abs(x[1]), reverse=True)[:5]
                decision = verdict(score, threshold)
                whitelisted = [s for s in WHITELIST_SYMBOLS if s in result["symbols"]]
                rescued = False
                if RESCUE_WHITELISTED and whitelisted and decision != "SPAM":
                    if DRY_RUN:
                        log.info("DRY_RUN: would move %s UID %d back to %s (%s)",
                                 IMAP_SPAM, uid, IMAP_INBOX, whitelisted[0])
                    else:
                        if not writable:
                            select(conn, IMAP_SPAM)    # read-write, just for moving
                            writable = True
                        move_message(conn, uid, IMAP_INBOX)
                        rescued = True
                        log.info("%s UID %d: whitelisted sender (%s, score=%.2f), moved back to %s",
                                 IMAP_SPAM, uid, whitelisted[0], score, IMAP_INBOX)
                if not rescued and decision == "HAM":
                    log.warning("%s UID %d: likely not spam (score=%.2f, symbols=%s)",
                                IMAP_SPAM, uid, score, top_symbols)
                elif not rescued:
                    log.info("%s UID %d -> %s (score=%.2f)", IMAP_SPAM, uid, decision, score)
                log_to_db(uidvalidity, uid, msg, msg_hash, score, decision, top_symbols, False,
                          message_origin(msg, result["options"]), found_in="spam", rescued=rescued)
        if baseline is None:
            save_state(state_key, uidvalidity, uid)

    if baseline is not None:
        save_state(state_key, uidvalidity, baseline)


def process_learn_folder(conn: imaplib.IMAP4, folder: str, kind: str) -> None:
    def done(uidvalidity: int, uid: int) -> bool:
        return is_learned(folder, uidvalidity, uid)

    uidvalidity, uids, baseline = pending_uids(conn, folder, done)
    for uid in uids:
        raw_eml = fetch(conn, uid)
        if raw_eml is not None:
            msg = message_from_bytes(raw_eml)
            msg_hash = hashlib.sha256(raw_eml).hexdigest()
            if kind == "spam" and moved_by_us(msg_hash):
                # Our own verdict: learning from it would only reinforce itself.
                result = "skipped (moved by filter)"
            elif kind == "spam" and likely_ham_in_spam(msg_hash):
                result = "skipped (likely not spam)"
            else:
                result = learn_rspamd(raw_eml, kind)
                log.info("%s UID %d: learn %s -> %s", folder, uid, kind, result)
            log_learned(folder, uidvalidity, uid, kind, msg, result)
        if baseline is None:
            save_state(folder, uidvalidity, uid)

    if baseline is not None:
        save_state(folder, uidvalidity, baseline)


def run_cycle() -> None:
    with imap_login() as conn:
        tasks = [("inbox", lambda: process_inbox(conn))]
        if SPAM_CHECK_ENABLED:
            tasks.append((f"check {IMAP_SPAM}", lambda: process_spam_folder(conn)))
        if LEARN_ENABLED:
            if LEARN_SPAM_FOLDER:
                tasks.append((f"learn spam from {LEARN_SPAM_FOLDER}",
                              lambda: process_learn_folder(conn, LEARN_SPAM_FOLDER, "spam")))
            if LEARN_HAM_FOLDER:
                tasks.append((f"learn ham from {LEARN_HAM_FOLDER}",
                              lambda: process_learn_folder(conn, LEARN_HAM_FOLDER, "ham")))
        for name, task in tasks:
            try:
                task()
            except TransientError as exc:
                log.error("%s: %s (will retry)", name, exc)
            except (imaplib.IMAP4.abort, OSError):
                raise
            except Exception:
                log.exception("%s failed", name)


ORIGIN_COLUMNS = ("ip", "asn", "dkim", "dkim_detail", "dkim_aligned", "helo", "rdns", "spf", "dmarc",
                  "mailer", "newsletter", "list_unsub", "reply_to")


def backfill_origin() -> None:
    """Fill origin details for logged inbox messages that predate them.

    The inbox is opened read-only (EXAMINE) and messages are fetched with
    BODY.PEEK, so nothing in the mailbox changes. Only the origin columns are
    written; verdicts and scores stay as they were. rspamd is asked again only
    for rows without ASN/DKIM; the sending server's names come from headers.
    """
    with imap_login() as conn:
        typ, data = conn.select(_q(IMAP_INBOX), readonly=True)
        if typ != "OK":
            raise RuntimeError(f"cannot open {IMAP_INBOX}: {data}")
        uidvalidity = _resp_int(conn, "UIDVALIDITY")
        with db() as dbc:
            rows = dbc.execute(
                """SELECT id, uid, dkim IS NULL OR (spf IS NULL AND dmarc IS NULL) FROM logs
                   WHERE account = ? AND uidvalidity = ?
                   AND ((ip IS NULL AND dkim IS NULL) OR (helo IS NULL AND rdns IS NULL)
                        OR (spf IS NULL AND dmarc IS NULL) OR newsletter IS NULL) ORDER BY id""",
                (ACCOUNT_NAME, uidvalidity),
            ).fetchall()
        done = missing = 0
        for row_id, uid, need_rspamd in rows:
            raw_eml = fetch(conn, int(uid))
            if raw_eml is None:
                missing += 1  # moved to spam or deleted since
                continue
            msg = message_from_bytes(raw_eml)
            with db() as dbc:
                if need_rspamd:
                    origin = message_origin(msg, check_rspamd(raw_eml, msg)["options"])
                else:
                    hop = sending_server(msg) or {"ip": None, "helo": None, "rdns": None}
                    # Only the header-based fields; the stored rspamd ones stay.
                    origin = {**hop, **message_traits(msg, {})}
                    origin.pop("spf"), origin.pop("dmarc")
                cols = [c for c in ORIGIN_COLUMNS if c in origin]
                dbc.execute(f"UPDATE logs SET {', '.join(c + ' = ?' for c in cols)} WHERE id = ?",
                            (*(origin[c] for c in cols), row_id))
            done += 1
            log.info("Backfilled UID %s: ip=%s host=%s", uid, origin.get("ip"), origin.get("rdns") or origin.get("helo"))
    log.info("Backfill done: %d updated, %d no longer in %s", done, missing, IMAP_INBOX)


def main() -> None:
    errors = config_errors()
    if errors:
        # Waiting (rather than exiting) keeps "restart: unless-stopped" from
        # looping; fix the env file and recreate the container.
        while True:
            for err in errors:
                log.error("Not configured: %s", err)
            log.error("Waiting; fix the account's env file, then: docker compose up -d <service>")
            time.sleep(3600)
    init_db()
    tls = ("no TLS" if IMAP_SECURITY == "plain" else
           IMAP_SECURITY + (", pinned cert" if IMAP_TLS_FINGERPRINT else
                            "" if IMAP_TLS_VERIFY else ", cert NOT verified"))
    log.info(
        "Started imap-agent v%s (provider=%s, host=%s:%d %s, inbox=%s, spam=%s, spam_check=%s, rescue=%s, "
        "dry_run=%s, pass_ip=%s, learn=%s)",
        __version__, IMAP_PROVIDER, IMAP_HOST, IMAP_PORT, tls, IMAP_INBOX, IMAP_SPAM or "(auto)",
        SPAM_CHECK_ENABLED, RESCUE_WHITELISTED, DRY_RUN,
        RSPAMD_PASS_IP,
        f"spam:{LEARN_SPAM_FOLDER or '-'} ham:{LEARN_HAM_FOLDER or '-'}" if LEARN_ENABLED else "off",
    )
    if IMAP_SECURITY == "plain":
        log.warning("IMAP_SECURITY=plain: the password and mail cross the network unencrypted")
    elif not IMAP_TLS_VERIFY and not IMAP_TLS_FINGERPRINT:
        log.warning("IMAP_TLS_VERIFY=false: anyone on the network path could pose as %s; "
                    "prefer IMAP_TLS_FINGERPRINT", IMAP_HOST)
    if LEARN_ENABLED and not RSPAMD_ENABLE_PASSWORD:
        log.warning("LEARN_ENABLED but RSPAMD_ENABLE_PASSWORD is empty: rspamd will refuse to learn")

    while True:
        try:
            run_cycle()
        except LoginRefused:
            pass   # logged where it happened
        except Exception as exc:
            log.exception("Error in poll cycle: %s", exc)
        # Between cycles, pick up moves requested from the dashboard quickly.
        deadline = time.time() + POLL_INTERVAL
        while time.time() < deadline:
            try:
                process_move_requests()
            except LoginRefused:
                pass
            except Exception as exc:
                log.error("Dashboard moves: %s (will retry)", exc)
            try:
                process_learn_requests()
            except LoginRefused:
                pass
            except Exception as exc:
                log.error("Dashboard learning: %s (will retry)", exc)
            time.sleep(MOVE_CHECK_INTERVAL)


if __name__ == "__main__":
    if sys.argv[1:] == ["--backfill-origin"]:
        init_db()
        backfill_origin()
    else:
        main()
