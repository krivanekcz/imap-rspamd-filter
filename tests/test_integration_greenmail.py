"""The agent against a real IMAP server (GreenMail), rspamd replaced.

Run with tests/run.sh --integration, or set GREENMAIL_HOST (and optionally
GREENMAIL_PORT, default 3993) to a GreenMail with user "user" / "pass".
"""
import hashlib
import imaplib
import os
import sqlite3
import ssl
import time

import pytest

from fake_imap import make_msg

HOST = os.getenv("GREENMAIL_HOST")
PORT = int(os.getenv("GREENMAIL_PORT", "3993"))
PLAIN_PORT = int(os.getenv("GREENMAIL_PLAIN_PORT", "3143"))

pytestmark = [pytest.mark.integration,
              pytest.mark.skipif(not HOST, reason="GREENMAIL_HOST not set")]


def connect():
    conn = imaplib.IMAP4_SSL(HOST, PORT)
    conn.login("user", "pass")
    return conn


@pytest.fixture
def mailbox():
    """An empty INBOX and an empty lowercase 'spam' folder, like seznam.cz."""
    conn = connect()
    names = [item.decode().rsplit(' "', 1)[-1].rstrip('"') for item in conn.list()[1] if item]
    if "spam" not in names:
        conn.create("spam")
    for folder in ("INBOX", "spam"):
        conn.select(folder)
        if conn.search(None, "ALL")[1][0]:
            conn.store("1:*", "+FLAGS.SILENT", "(\\Deleted)")
            conn.expunge()

    class Box:
        def add(self, folder, raw):
            conn.append(folder, None, imaplib.Time2Internaldate(time.time()), raw)

        def subjects(self, folder):
            conn.select(folder, readonly=True)
            uids = conn.uid("SEARCH", None, "ALL")[1][0].split()
            return sorted(conn.uid("FETCH", u, "(BODY.PEEK[HEADER.FIELDS (SUBJECT)])")[1][0][1]
                          .decode().strip()[len("Subject: "):] for u in uids)

        def unseen(self, folder):
            conn.select(folder, readonly=True)
            return len(conn.uid("SEARCH", None, "UNSEEN")[1][0].split())

    yield Box()
    conn.logout()


def fingerprint():
    """SHA-256 of GreenMail's self-signed certificate, as IMAP_TLS_FINGERPRINT wants it."""
    der = ssl.PEM_cert_to_DER_cert(ssl.get_server_certificate((HOST, PORT)))
    return hashlib.sha256(der).hexdigest()


@pytest.fixture
def live_agent(load_agent, scorer):
    # "Spam" on purpose: the agent has to find the lowercase folder itself.
    # GreenMail's certificate is self-signed, so it is pinned, as for a home server.
    agent = load_agent(IMAP_HOST=HOST, IMAP_PORT=PORT, IMAP_USER="user", IMAP_PASSWORD="pass",
                       IMAP_SPAM_FOLDER="Spam", IMAP_TLS_FINGERPRINT=fingerprint())
    return agent, scorer(agent)


def test_filter_moves_spam(mailbox, live_agent, db_path):
    agent, scores = live_agent
    scores.update({"Win a prize": 15.0, "Lunch?": 0.0})
    mailbox.add("INBOX", make_msg("Win a prize"))
    mailbox.add("INBOX", make_msg("Lunch?"))
    agent.run_cycle()
    assert agent.IMAP_SPAM == "spam"
    assert mailbox.subjects("spam") == ["Win a prize"]
    assert mailbox.subjects("INBOX") == ["Lunch?"]
    assert mailbox.unseen("INBOX") == 1           # checking doesn't mark mail as read


def test_dashboard_move_round_trip(mailbox, live_agent, db_path):
    agent, _ = live_agent
    mailbox.add("INBOX", make_msg("Promo"))
    agent.run_cycle()

    def move(target):
        with sqlite3.connect(db_path) as c:
            c.execute("INSERT INTO move_requests (ts, account, log_id, target) "
                      "SELECT 't', account, id, ? FROM logs WHERE subject = 'Promo'", (target,))
        agent.process_move_requests()
        with sqlite3.connect(db_path) as c:
            return c.execute("SELECT status FROM move_requests ORDER BY id DESC").fetchone()[0]

    assert move("spam") == "done" and mailbox.subjects("spam") == ["Promo"]
    assert move("inbox") == "done" and mailbox.subjects("INBOX") == ["Promo"]


def test_bulk_learn_is_read_only(mailbox, live_agent, monkeypatch, db_path):
    agent, _ = live_agent
    learned = []
    monkeypatch.setattr(agent, "learn_rspamd", lambda raw, kind: learned.append(kind) or "learned")
    for i in range(3):
        mailbox.add("spam", make_msg(f"Junk {i}"))
    with sqlite3.connect(db_path) as c:
        c.execute("INSERT INTO learn_requests (ts, account) VALUES ('t', 'test')")
    agent.process_learn_requests()
    with sqlite3.connect(db_path) as c:
        assert c.execute("SELECT status, learned FROM learn_requests").fetchone() == ("done", 3)
    assert learned == ["spam"] * 3
    assert mailbox.unseen("spam") == 3


def test_learn_inbox_is_read_only(mailbox, live_agent, monkeypatch, db_path):
    agent, _ = live_agent
    learned = []
    monkeypatch.setattr(agent, "learn_rspamd", lambda raw, kind: learned.append(kind) or "learned")
    for i in range(3):
        mailbox.add("INBOX", make_msg(f"Letter {i}"))
    with sqlite3.connect(db_path) as c:
        c.execute("INSERT INTO learn_requests (ts, account, kind) VALUES ('t', 'test', 'ham')")
    agent.process_learn_requests()
    with sqlite3.connect(db_path) as c:
        assert c.execute("SELECT status, learned FROM learn_requests").fetchone() == ("done", 3)
    assert learned == ["ham"] * 3
    assert mailbox.unseen("INBOX") == 3 and len(mailbox.subjects("INBOX")) == 3


def test_provider_spam_check_and_rescue(mailbox, live_agent, db_path):
    agent, scores = live_agent
    scores.update({"Order shipped": 0.5, "Cheap pills": 15.0})
    mailbox.add("spam", make_msg("Order shipped"))
    mailbox.add("spam", make_msg("Cheap pills"))
    agent.run_cycle()
    with sqlite3.connect(db_path) as c:
        assert dict(c.execute("SELECT subject, decision FROM logs WHERE found_in = 'spam'").fetchall()) == {
            "Order shipped": "HAM", "Cheap pills": "SPAM"}
        c.execute("INSERT INTO move_requests (ts, account, log_id, target) "
                  "SELECT 't', account, id, 'inbox' FROM logs WHERE subject = 'Order shipped'")
    assert mailbox.unseen("spam") == 2                # checked read-only
    agent.process_move_requests()
    assert mailbox.subjects("INBOX") == ["Order shipped"]
    assert mailbox.subjects("spam") == ["Cheap pills"]
    agent.run_cycle()
    assert sorted(scores.calls) == ["Cheap pills", "Order shipped"]   # nothing judged twice


# ------------------------------------------------------------------ connection security

def test_self_signed_certificate_is_refused(load_agent):
    agent = load_agent(IMAP_HOST=HOST, IMAP_PORT=PORT, IMAP_USER="user", IMAP_PASSWORD="pass")
    with pytest.raises(ssl.SSLCertVerificationError):
        agent.imap_login()


def test_wrong_pin_is_refused_before_login(load_agent):
    agent = load_agent(IMAP_HOST=HOST, IMAP_PORT=PORT, IMAP_USER="user", IMAP_PASSWORD="pass",
                       IMAP_TLS_FINGERPRINT="0" * 64)
    with pytest.raises(ssl.SSLError, match="does not match"):
        agent.imap_login()


def test_plain_imap_and_spam_folder_auto(mailbox, load_agent, scorer, db_path):
    """A home server without TLS, no spam folder configured: found by name."""
    agent = load_agent(IMAP_HOST=HOST, IMAP_PORT=PLAIN_PORT, IMAP_SECURITY="plain", IMAP_USER="user",
                       IMAP_PASSWORD="pass", IMAP_SPAM_FOLDER="")
    scores = scorer(agent)
    scores["Pills"] = 20.0
    mailbox.add("INBOX", make_msg("Pills"))
    agent.run_cycle()
    assert agent.IMAP_SPAM == "spam" and mailbox.subjects("spam") == ["Pills"]
