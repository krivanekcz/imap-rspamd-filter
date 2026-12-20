"""The agent against the in-memory IMAP server: filtering, dashboard moves, bulk learning."""
import sqlite3

import pytest

from fake_imap import FakeServer, days_ago, make_msg


def rows(db_path, sql, args=()):
    with sqlite3.connect(db_path) as c:
        c.row_factory = sqlite3.Row
        return [dict(r) for r in c.execute(sql, args)]


def logs(db_path):
    return {r["subject"]: r for r in rows(db_path, "SELECT * FROM logs")}


# ------------------------------------------------------------------ spam folder name

@pytest.mark.parametrize("configured,server_folders,expected", [
    ("spam", [("spam", "\\Junk")], "spam"),            # exact match: unchanged
    ("Spam", [("spam", "")], "spam"),                  # seznam.cz: lowercase
    ("Junk", [("Nevyžádaná pošta", "\\Junk")], "Nevyžádaná pošta"),   # special-use flag
])
def test_resolve_spam_folder(load_agent, monkeypatch, configured, server_folders, expected):
    agent = load_agent(IMAP_SPAM_FOLDER=configured)
    server = FakeServer()
    del server.folders["spam"]
    for name, flags in server_folders:
        server.create(name, flags)
    monkeypatch.setattr(agent.imaplib, "IMAP4_SSL", server.connect)
    agent.imap_login()
    assert agent.IMAP_SPAM == expected
    assert agent.LEARN_SPAM_FOLDER == expected


def test_resolve_spam_folder_missing_keeps_name(load_agent, monkeypatch):
    agent = load_agent(IMAP_SPAM_FOLDER="Spam")
    server = FakeServer()
    del server.folders["spam"]
    monkeypatch.setattr(agent.imaplib, "IMAP4_SSL", server.connect)
    agent.imap_login()
    assert agent.IMAP_SPAM == "Spam"


def test_login_reads_capabilities(agent, imap):
    conn = agent.imap_login()
    assert "MOVE" in conn.capabilities and "UIDPLUS" in conn.capabilities


# ------------------------------------------------------------------ moving

@pytest.mark.parametrize("caps", [("MOVE",), ("UIDPLUS",), ()])
def test_move_message_never_plain_expunges(agent, monkeypatch, caps):
    server = FakeServer(caps=("IMAP4REV1",) + caps)
    keep = server.add("INBOX", make_msg("Deleted by the user, not purged yet"), flags={"\\Deleted"})
    uid = server.add("INBOX", make_msg("Spammy"))
    monkeypatch.setattr(agent.imaplib, "IMAP4_SSL", server.connect)
    conn = agent.imap_login()
    agent.select(conn, "INBOX")
    agent.move_message(conn, uid, "spam")
    assert server.subjects("spam") == ["Spammy"]
    assert server.plain_expunges == 0
    assert keep in server.folders["INBOX"].msgs     # the user's own \Deleted message survives
    if caps:   # with MOVE or UID EXPUNGE the original is gone
        assert server.subjects("INBOX") == ["Deleted by the user, not purged yet"]
    else:      # otherwise it stays flagged for the mail client to purge
        assert "\\Deleted" in server.folders["INBOX"].msgs[uid]["flags"]


def test_move_to_missing_folder_is_transient(agent, imap):
    uid = imap.add("INBOX", make_msg("x"))
    conn = agent.imap_login()
    agent.select(conn, "INBOX")
    with pytest.raises(agent.TransientError):
        agent.move_message(conn, uid, "NoSuchFolder")


# ------------------------------------------------------------------ filtering

def test_cycle_sorts_by_score(agent, imap, scorer, db_path):
    scores = scorer(agent)
    scores.update({"Win a prize": 12.0, "Newsletter": 5.0, "Lunch?": 0.5})
    for s in scores:
        imap.add("INBOX", make_msg(s))
    agent.run_cycle()

    assert imap.subjects("spam") == ["Win a prize"]
    assert sorted(imap.subjects("INBOX")) == ["Lunch?", "Newsletter"]
    log = logs(db_path)
    assert {s: (r["decision"], r["moved"], r["folder"]) for s, r in log.items()} == {
        "Win a prize": ("SPAM", 1, "spam"), "Newsletter": ("GRAYZONE", 0, "inbox"), "Lunch?": ("HAM", 0, "inbox")}
    assert log["Win a prize"]["message_id"].startswith("<")
    assert all(f == set() for f in imap.flags("INBOX"))   # read with BODY.PEEK: still unread
    assert imap.plain_expunges == 0


def test_each_message_checked_once(agent, imap, scorer):
    scores = scorer(agent)
    imap.add("INBOX", make_msg("First"))
    agent.run_cycle()
    agent.run_cycle()          # nothing new: "UID n:*" still returns the last UID
    imap.add("INBOX", make_msg("Second"))
    agent.run_cycle()
    assert scores.calls == ["First", "Second"]


def test_initial_scan_skips_old_mail(agent, imap, scorer):
    scores = scorer(agent)
    imap.add("INBOX", make_msg("Ancient"), date=days_ago(10))
    imap.add("INBOX", make_msg("Fresh"))
    agent.run_cycle()
    assert scores.calls == ["Fresh"]


def test_uidvalidity_change_rescans(agent, imap, scorer):
    scores = scorer(agent)
    imap.add("INBOX", make_msg("Before"))
    agent.run_cycle()
    imap.folders["INBOX"].uidvalidity += 1      # server renumbered the mailbox
    imap.add("INBOX", make_msg("After"))
    agent.run_cycle()
    # Rescanned, but the message checked before is recognised by its content.
    assert scores.calls == ["Before", "After"]


def test_dashboard_threshold_applies(agent, imap, scorer, db_path):
    scores = scorer(agent)
    scores["Newsletter"] = 5.0
    with sqlite3.connect(db_path) as c:
        c.execute("UPDATE settings SET value = '4.5' WHERE key = 'spam_threshold'")
    imap.add("INBOX", make_msg("Newsletter"))
    agent.run_cycle()
    assert imap.subjects("spam") == ["Newsletter"]


def test_dry_run_moves_nothing(load_agent, imap, scorer, db_path):
    agent = load_agent(DRY_RUN="true")
    scorer(agent)["Win a prize"] = 15.0
    imap.add("INBOX", make_msg("Win a prize"))
    agent.run_cycle()
    assert imap.subjects("spam") == [] and imap.writes == []
    r = logs(db_path)["Win a prize"]
    assert (r["decision"], r["dry_run"], r["moved"], r["folder"]) == ("SPAM", 1, 0, "inbox")


def test_rescued_message_is_not_filtered_again(agent, imap, scorer, db_path):
    scores = scorer(agent)
    scores["Actually fine"] = 10.0
    imap.add("INBOX", make_msg("Actually fine"))
    agent.run_cycle()
    assert imap.subjects("spam") == ["Actually fine"]
    imap.move("spam", 1, "INBOX")             # the user drags it back
    agent.run_cycle()
    assert imap.subjects("INBOX") == ["Actually fine"]
    assert scores.calls == ["Actually fine"]   # not scored again
    assert logs(db_path)["Actually fine"]["folder"] == "inbox"


def test_rspamd_down_retries_next_cycle(agent, imap, monkeypatch, scorer):
    scores = scorer(agent)
    good_check = agent.check_rspamd

    def down(raw, msg):
        raise agent.TransientError("rspamd check failed: connection refused")
    monkeypatch.setattr(agent, "check_rspamd", down)
    imap.add("INBOX", make_msg("Waiting"))
    agent.run_cycle()                     # logged as an error, not raised
    monkeypatch.setattr(agent, "check_rspamd", good_check)
    agent.run_cycle()
    assert scores.calls == ["Waiting"]


# ------------------------------------------------------------------ dashboard moves

def request_move(db_path, subject, target, account="test", learn=None):
    with sqlite3.connect(db_path) as c:
        (log_id,) = c.execute("SELECT id FROM logs WHERE subject = ?", (subject,)).fetchone()
        return c.execute("INSERT INTO move_requests (ts, account, log_id, target, learn) VALUES ('t', ?, ?, ?, ?)",
                         (account, log_id, target, learn)).lastrowid


def move_result(db_path, req_id):
    (r,) = rows(db_path, "SELECT status, result FROM move_requests WHERE id = ?", (req_id,))
    return r["status"], r["result"]


def test_dashboard_move_round_trip(agent, imap, scorer, db_path):
    scorer(agent)
    imap.add("INBOX", make_msg("Promo"))
    agent.run_cycle()

    req = request_move(db_path, "Promo", "spam")
    agent.process_move_requests()
    assert move_result(db_path, req) == ("done", "moved to spam")
    assert imap.subjects("spam") == ["Promo"] and logs(db_path)["Promo"]["folder"] == "spam"

    req = request_move(db_path, "Promo", "inbox")   # found in spam by Message-ID
    agent.process_move_requests()
    assert move_result(db_path, req) == ("done", "moved to INBOX")
    assert imap.subjects("INBOX") == ["Promo"] and logs(db_path)["Promo"]["folder"] == "inbox"


def test_dashboard_move_already_moved_by_hand(agent, imap, scorer, db_path):
    scorer(agent)
    uid = imap.add("INBOX", make_msg("Promo"))
    agent.run_cycle()
    imap.move("INBOX", uid, "spam")
    req = request_move(db_path, "Promo", "spam")
    agent.process_move_requests()
    assert move_result(db_path, req) == ("done", "already in spam")
    assert logs(db_path)["Promo"]["folder"] == "spam"


def test_dashboard_move_gone(agent, imap, scorer, db_path):
    scorer(agent)
    uid = imap.add("INBOX", make_msg("Promo"))
    agent.run_cycle()
    del imap.folders["INBOX"].msgs[uid]
    req = request_move(db_path, "Promo", "spam")
    agent.process_move_requests()
    assert move_result(db_path, req) == ("failed", "message not found in INBOX")


def test_dashboard_move_checks_content(agent, imap, scorer, db_path):
    """Same Message-ID, different message: never move the wrong one."""
    scorer(agent)
    uid = imap.add("INBOX", make_msg("Promo", message_id="<same@test>"))
    agent.run_cycle()
    del imap.folders["INBOX"].msgs[uid]
    imap.add("INBOX", make_msg("Someone else", message_id="<same@test>"))
    req = request_move(db_path, "Promo", "spam")
    agent.process_move_requests()
    assert move_result(db_path, req)[0] == "failed"
    assert imap.subjects("spam") == []


def test_dashboard_move_in_dry_run(load_agent, imap, scorer, db_path):
    agent = load_agent(DRY_RUN="true")
    scorer(agent)
    imap.add("INBOX", make_msg("Promo"))
    agent.run_cycle()
    req = request_move(db_path, "Promo", "spam")
    agent.process_move_requests()
    assert move_result(db_path, req) == ("skipped", "DRY_RUN is on: not moved")
    assert imap.subjects("spam") == []


def test_dashboard_move_only_own_account(agent, imap, scorer, db_path):
    scorer(agent)
    imap.add("INBOX", make_msg("Promo"))
    agent.run_cycle()
    req = request_move(db_path, "Promo", "spam", account="someone-else")
    logins = imap.logins
    agent.process_move_requests()
    assert move_result(db_path, req) == ("pending", None)
    assert imap.logins == logins      # no pending work: doesn't even log in


def test_backfill_origin_adds_server_names(agent, imap, scorer, monkeypatch, db_path):
    scorer(agent)
    imap.add("INBOX", make_msg("Old row", received=[
        "from bulk.example (mta7.esp.example [185.181.177.65]) by mx1.seznam.cz; Fri"]))
    agent.run_cycle()
    with sqlite3.connect(db_path) as c:      # as logged before helo/rdns were recorded
        c.execute("UPDATE logs SET helo = NULL, rdns = NULL")
    monkeypatch.setattr(agent, "check_rspamd", lambda *a: pytest.fail("rspamd not needed for names"))
    writes = len(imap.writes)
    agent.backfill_origin()
    (row,) = rows(db_path, "SELECT ip, helo, rdns FROM logs")
    assert row == {"ip": "185.181.177.65", "helo": "bulk.example", "rdns": "mta7.esp.example"}
    assert imap.writes[writes:] == []          # read-only


# ------------------------------------------------------------------ bulk learning

@pytest.fixture
def learner(agent, monkeypatch):
    learned = []

    def learn(raw, kind):
        learned.append((kind, raw))
        return "learned"
    monkeypatch.setattr(agent, "learn_rspamd", learn)
    return learned


def request_learn(db_path, account="test", kind="spam"):
    with sqlite3.connect(db_path) as c:
        return c.execute("INSERT INTO learn_requests (ts, account, kind) VALUES ('t', ?, ?)",
                         (account, kind)).lastrowid


def learn_row(db_path, req_id):
    return rows(db_path, "SELECT * FROM learn_requests WHERE id = ?", (req_id,))[0]


def test_bulk_learn(agent, imap, scorer, learner, db_path):
    scorer(agent)["Filtered"] = 20.0
    imap.add("INBOX", make_msg("Filtered"))
    agent.run_cycle()                                  # the filter moves this one itself
    imap.add("spam", make_msg("Seznam spam 1"))
    imap.add("spam", make_msg("Seznam spam 2"))

    req = request_learn(db_path)
    agent.process_learn_requests()
    r = learn_row(db_path, req)
    assert (r["status"], r["total"], r["done"], r["learned"], r["already"], r["skipped"]) == ("done", 3, 3, 2, 0, 1)
    assert r["result"] == "2 learned, 0 already learned, 1 skipped" and r["done_ts"]
    assert [k for k, _ in learner] == ["spam", "spam"]
    assert b"Filtered" not in b"".join(raw for _, raw in learner)   # own verdicts aren't learned

    # Read-only: opened with EXAMINE, nothing written, still unread.
    assert ("spam", True) in imap.selects
    assert [w for w in imap.writes if w[0] == "spam"] == []
    assert all("\\Seen" not in f for f in imap.flags("spam"))

    req = request_learn(db_path)                       # again: everything already handled
    agent.process_learn_requests()
    r = learn_row(db_path, req)
    assert (r["learned"], r["already"], r["skipped"]) == (0, 3, 0)
    assert len(learner) == 2


def test_bulk_learn_inbox_as_ham(load_agent, imap, scorer, monkeypatch, db_path):
    agent = load_agent(DRY_RUN="true")          # spam stays in INBOX, as on a dry-run account
    learned = []
    monkeypatch.setattr(agent, "learn_rspamd", lambda raw, kind: learned.append((kind, raw)) or "learned")
    scores = scorer(agent)
    scores.update({"Spammy": 20.0, "Unsure": 5.0, "Unsure but mine": 5.0})
    imap.add("INBOX", make_msg("Ancient letter"), date=days_ago(30))     # older than the filter: never checked
    for subject in ("Friend", "Spammy", "Unsure", "Unsure but mine"):
        imap.add("INBOX", make_msg(subject))
    imap.add("spam", make_msg("Seznam spam"))
    agent.run_cycle()
    with sqlite3.connect(db_path) as c:
        c.execute("UPDATE logs SET marked = 'ham' WHERE subject = 'Unsure but mine'")

    writes = len(imap.writes)
    req = request_learn(db_path, kind="ham")
    agent.process_learn_requests()
    r = learn_row(db_path, req)
    assert (r["status"], r["total"], r["learned"], r["already"], r["skipped"]) == ("done", 5, 3, 0, 2)
    assert [k for k, _ in learned] == ["ham"] * 3
    assert {x["subject"]: x["result"] for x in rows(db_path, "SELECT subject, result FROM learned")} == {
        "Ancient letter": "learned", "Friend": "learned", "Unsure but mine": "learned",
        "Spammy": "skipped (scored spam)", "Unsure": "skipped (scored grayzone)"}   # only INBOX, not spam

    # Read-only: INBOX opened with EXAMINE, nothing written.
    assert ("INBOX", True) in imap.selects
    assert imap.writes[writes:] == []


def test_bulk_learn_inbox_takes_newest(load_agent, imap, monkeypatch, db_path):
    agent = load_agent(LEARN_INBOX_MAX="2")
    learned = []
    monkeypatch.setattr(agent, "learn_rspamd", lambda raw, kind: learned.append(raw) or "learned")
    for subject in ("Oldest", "Middle", "Newest"):
        imap.add("INBOX", make_msg(subject), date=days_ago(30))
    req = request_learn(db_path, kind="ham")
    agent.process_learn_requests()
    assert learn_row(db_path, req)["total"] == 2
    assert b"Oldest" not in b"".join(learned) and len(learned) == 2


def test_bulk_learn_stops_when_rspamd_refuses(agent, imap, monkeypatch, db_path):
    def refuse(raw, kind):
        raise agent.TransientError("rspamd learn returned 401: Unauthorized")
    monkeypatch.setattr(agent, "learn_rspamd", refuse)
    imap.add("spam", make_msg("One"))
    req = request_learn(db_path)
    agent.process_learn_requests()
    r = learn_row(db_path, req)
    assert (r["status"], r["result"]) == ("failed", "rspamd learn returned 401: Unauthorized")
    assert rows(db_path, "SELECT * FROM learned") == []     # will be retried next time


def test_bulk_learn_only_own_account(agent, imap, learner, db_path):
    imap.add("spam", make_msg("One"))
    req = request_learn(db_path, account="someone-else")
    agent.process_learn_requests()
    assert learn_row(db_path, req)["status"] == "pending" and learner == []


def test_incremental_learning_from_folders(load_agent, imap, monkeypatch, db_path):
    agent = load_agent(LEARN_ENABLED="true", LEARN_HAM_FOLDER="NotSpam")
    imap.create("NotSpam")
    learned = []
    monkeypatch.setattr(agent, "learn_rspamd", lambda raw, kind: learned.append(kind) or "learned")
    imap.add("spam", make_msg("Dragged to spam"))
    imap.add("NotSpam", make_msg("Rescued"))
    agent.run_cycle()
    agent.run_cycle()
    assert sorted(learned) == ["ham", "spam"]


# ------------------------------------------------------------------ marked as spam / ham in the dashboard

@pytest.fixture
def marker(monkeypatch):
    def install(agent, result="learned"):
        calls = []
        monkeypatch.setattr(agent, "learn_rspamd",
                            lambda raw, kind: calls.append((kind, b"Subject:" in raw)) or result)
        return calls
    return install


def test_mark_spam_learns_and_moves(agent, imap, scorer, marker, db_path):
    scorer(agent)
    calls = marker(agent)
    imap.add("INBOX", make_msg("Promo"))
    agent.run_cycle()
    req = request_move(db_path, "Promo", "spam", learn="spam")
    agent.process_move_requests()
    assert move_result(db_path, req) == ("done", "learned as spam, moved to spam")
    assert calls == [("spam", True)]
    assert imap.subjects("spam") == ["Promo"] and logs(db_path)["Promo"]["folder"] == "spam"
    (row,) = rows(db_path, "SELECT kind, folder, subject, result FROM learned")
    assert dict(row) == {"kind": "spam", "folder": "INBOX", "subject": "Promo", "result": "marked: learned"}
    assert logs(db_path)["Promo"]["marked"] == "spam"


def test_mark_ham_already_in_inbox_only_learns(agent, imap, scorer, marker, db_path):
    scorer(agent)
    calls = marker(agent, "already learned")
    imap.add("INBOX", make_msg("Newsletter"))
    agent.run_cycle()
    req = request_move(db_path, "Newsletter", "inbox", learn="ham")
    agent.process_move_requests()
    assert move_result(db_path, req) == ("done", "already learned as ham, already in INBOX")
    assert calls == [("ham", True)] and imap.subjects("INBOX") == ["Newsletter"]


def test_mark_ham_moved_by_hand_meanwhile(agent, imap, scorer, marker, db_path):
    scorer(agent)
    calls = marker(agent)
    uid = imap.add("INBOX", make_msg("Promo"))
    agent.run_cycle()
    req = request_move(db_path, "Promo", "spam", learn="spam")
    imap.move("INBOX", uid, "spam")
    agent.process_move_requests()
    assert move_result(db_path, req) == ("done", "learned as spam, already in spam")
    assert calls == [("spam", True)] and logs(db_path)["Promo"]["folder"] == "spam"


def test_mark_refused_by_rspamd_does_not_move(agent, imap, scorer, marker, db_path):
    scorer(agent)
    marker(agent, "skipped (400: message too short)")
    imap.add("INBOX", make_msg("Promo"))
    agent.run_cycle()
    req = request_move(db_path, "Promo", "spam", learn="spam")
    agent.process_move_requests()
    status, result = move_result(db_path, req)
    assert status == "failed" and "message too short" in result
    assert imap.subjects("spam") == [] and logs(db_path)["Promo"]["folder"] == "inbox"
    assert logs(db_path)["Promo"]["marked"] is None


def test_mark_in_dry_run_learns_without_moving(load_agent, imap, scorer, marker, db_path):
    agent = load_agent(DRY_RUN="true")
    scorer(agent)
    calls = marker(agent)
    imap.add("INBOX", make_msg("Promo"))
    agent.run_cycle()
    req = request_move(db_path, "Promo", "spam", learn="spam")
    agent.process_move_requests()
    assert move_result(db_path, req) == ("done", "learned as spam; DRY_RUN is on: not moved")
    assert calls == [("spam", True)] and imap.subjects("spam") == []
