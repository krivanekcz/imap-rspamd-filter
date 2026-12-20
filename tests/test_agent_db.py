"""Schema creation and migration, legacy state, the dashboard-set threshold."""
import os
import sqlite3
import subprocess
import sys
import textwrap
import threading

from conftest import ROOT

LEGACY_LOGS = """
    CREATE TABLE logs (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, account TEXT NOT NULL,
                       uid TEXT NOT NULL, sender TEXT, subject TEXT, score REAL NOT NULL,
                       decision TEXT NOT NULL, symbols TEXT, dry_run INTEGER NOT NULL)"""


def columns(db_path, table):
    with sqlite3.connect(db_path) as c:
        return {r[1] for r in c.execute(f"PRAGMA table_info({table})")}


def tables(db_path):
    with sqlite3.connect(db_path) as c:
        return {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}


def test_init_db_creates_schema_and_is_idempotent(agent, db_path):
    agent.init_db()   # second run must not fail
    assert {"logs", "folder_state", "learned", "move_requests", "learn_requests", "settings"} <= tables(db_path)
    assert {"uidvalidity", "msg_hash", "moved", "ip", "asn", "dkim", "dkim_detail", "dkim_aligned",
            "folder", "message_id"} <= columns(db_path, "logs")


def test_legacy_rows_get_columns_and_folder(load_agent, db_path):
    with sqlite3.connect(db_path) as c:
        c.execute(LEGACY_LOGS)
        c.execute("INSERT INTO logs (ts, account, uid, score, decision, dry_run) VALUES ('t', 'test', '7', 1, 'HAM', 0)")
    load_agent()
    with sqlite3.connect(db_path) as c:
        assert c.execute("SELECT folder, moved, uidvalidity FROM logs").fetchone() == ("inbox", 0, None)


def test_folder_backfill_follows_moved(load_agent, db_path):
    with sqlite3.connect(db_path) as c:
        c.execute(LEGACY_LOGS)
        c.execute("ALTER TABLE logs ADD COLUMN moved INTEGER NOT NULL DEFAULT 0")
        c.execute("INSERT INTO logs (ts, account, uid, score, decision, dry_run, moved) VALUES ('t', 'test', '1', 9, 'SPAM', 0, 1)")
    load_agent()
    with sqlite3.connect(db_path) as c:
        assert c.execute("SELECT folder FROM logs").fetchone() == ("spam",)


def test_concurrent_init_on_legacy_db(db_path):
    """Both agents start together and migrate the same DB: no 'duplicate column'."""
    with sqlite3.connect(db_path) as c:
        c.execute(LEGACY_LOGS)
    code = textwrap.dedent(f"""
        import importlib.util
        spec = importlib.util.spec_from_file_location("m", {str(ROOT / "agent" / "main.py")!r})
        m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); m.init_db()
    """)
    env = {**os.environ, "IMAP_HOST": "x", "IMAP_USER": "x", "IMAP_PASSWORD": "x", "DB_PATH": db_path}
    procs = [subprocess.Popen([sys.executable, "-c", code], env=env, stderr=subprocess.PIPE) for _ in range(4)]
    errors = [p.communicate()[1].decode() for p in procs if p.wait() != 0]
    assert not errors, errors[0]
    assert "folder" in columns(db_path, "logs")


def test_init_waits_for_other_agents_write_lock(load_agent, db_path):
    """Switching to WAL fails at once (no busy timeout) while another agent holds
    the write lock mid-migration; init_db must wait for it instead of crashing."""
    with sqlite3.connect(db_path) as c:
        c.execute(LEGACY_LOGS)
    other = sqlite3.connect(db_path, isolation_level=None, check_same_thread=False)
    other.execute("BEGIN IMMEDIATE")
    release = threading.Timer(0.5, other.rollback)
    release.start()
    try:
        load_agent()
    finally:
        release.join()
        other.close()
    with sqlite3.connect(db_path) as c:
        assert c.execute("PRAGMA journal_mode").fetchone() == ("wal",)
    assert "folder" in columns(db_path, "logs")


def test_migrate_legacy_inbox_state(agent, db_path):
    with sqlite3.connect(db_path) as c:
        for uid in ("5", "12", "9"):
            c.execute("INSERT INTO logs (ts, account, uid, score, decision, dry_run) VALUES ('t', 'test', ?, 0, 'HAM', 0)", (uid,))
        c.execute("INSERT INTO logs (ts, account, uid, score, decision, dry_run) VALUES ('t', 'other', '99', 0, 'HAM', 0)")
    agent.migrate_legacy_inbox_state(777)
    assert agent.get_state("INBOX") == (777, 12)
    assert agent.is_logged(777, 9)
    # Another account's rows are not touched, and a second call changes nothing.
    with sqlite3.connect(db_path) as c:
        assert c.execute("SELECT uidvalidity FROM logs WHERE account = 'other'").fetchone() == (None,)
    agent.save_state("INBOX", 777, 20)
    agent.migrate_legacy_inbox_state(888)
    assert agent.get_state("INBOX") == (777, 20)


def test_threshold_defaults_from_env(load_agent):
    agent = load_agent(SPAM_THRESHOLD="6.5", HAM_THRESHOLD="1.5")
    assert agent.spam_threshold() == 6.5
    with sqlite3.connect(agent.DB_PATH) as c:
        assert dict(c.execute("SELECT key, value FROM settings")) == {"spam_threshold": "6.5", "ham_threshold": "1.5"}


def test_dashboard_threshold_wins_over_env(load_agent, db_path):
    load_agent(SPAM_THRESHOLD="8")
    with sqlite3.connect(db_path) as c:
        c.execute("UPDATE settings SET value = '5.5' WHERE key = 'spam_threshold'")
    agent = load_agent(SPAM_THRESHOLD="9", HAM_THRESHOLD="3")   # restart with a new env
    assert agent.spam_threshold() == 5.5
    with sqlite3.connect(db_path) as c:   # the ham threshold is informational: always the env value
        assert c.execute("SELECT value FROM settings WHERE key = 'ham_threshold'").fetchone() == ("3.0",)


def test_threshold_falls_back_on_bad_value(agent, db_path):
    with sqlite3.connect(db_path) as c:
        c.execute("UPDATE settings SET value = 'lots' WHERE key = 'spam_threshold'")
    assert agent.spam_threshold() == 8.0


def test_restart_requeues_running_learn(load_agent, db_path):
    load_agent()
    with sqlite3.connect(db_path) as c:
        c.execute("INSERT INTO learn_requests (ts, account, status) VALUES ('t', 'test', 'running')")
        c.execute("INSERT INTO learn_requests (ts, account, status) VALUES ('t', 'other', 'running')")
    load_agent()
    with sqlite3.connect(db_path) as c:
        assert dict(c.execute("SELECT account, status FROM learn_requests")) == {"test": "pending", "other": "running"}


def test_marked_backfilled_from_done_mark_requests(load_agent, db_path):
    load_agent()
    with sqlite3.connect(db_path) as c:
        c.execute("ALTER TABLE logs DROP COLUMN marked")
        for i in (1, 2, 3):
            c.execute("INSERT INTO logs (id, ts, account, uid, score, decision, dry_run) "
                      "VALUES (?, 't', 'test', ?, 1.0, 'HAM', 0)", (i, str(i)))
        c.executemany("INSERT INTO move_requests (ts, account, log_id, target, learn, status) "
                      "VALUES ('t', 'test', ?, ?, ?, ?)",
                      [(1, "inbox", "ham", "done"), (1, "spam", "spam", "done"),   # last one wins
                       (2, "spam", "spam", "failed"), (3, "spam", None, "done")])
    load_agent()
    with sqlite3.connect(db_path) as c:
        assert c.execute("SELECT id, marked FROM logs ORDER BY id").fetchall() == [(1, "spam"), (2, None), (3, None)]
