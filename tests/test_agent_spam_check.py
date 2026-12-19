"""Checking what the mail provider put in the spam folder: read-only, flags likely ham."""
import sqlite3

from fake_imap import make_msg


def rows(db_path, sql, args=()):
    with sqlite3.connect(db_path) as c:
        c.row_factory = sqlite3.Row
        return [dict(r) for r in c.execute(sql, args)]


def logs(db_path):
    return {r["subject"]: r for r in rows(db_path, "SELECT * FROM logs")}


def request_move(db_path, subject, target):
    with sqlite3.connect(db_path) as c:
        (log_id,) = c.execute("SELECT id FROM logs WHERE subject = ?", (subject,)).fetchone()
        return c.execute("INSERT INTO move_requests (ts, account, log_id, target) VALUES ('t', 'test', ?, ?)",
                         (log_id, target)).lastrowid


def test_provider_spam_is_scored_read_only(agent, imap, scorer, db_path):
    scores = scorer(agent)
    scores.update({"Your order shipped": 0.5, "Cheap pills": 15.0, "Maybe": 4.0})
    for s in scores:
        imap.add("spam", make_msg(s))
    agent.run_cycle()

    log = logs(db_path)
    assert {s: (r["decision"], r["found_in"], r["folder"], r["moved"]) for s, r in log.items()} == {
        "Your order shipped": ("HAM", "spam", "spam", 0),
        "Cheap pills": ("SPAM", "spam", "spam", 0),
        "Maybe": ("GRAYZONE", "spam", "spam", 0),
    }
    # Nothing in the mailbox changed: EXAMINE, no writes, still unread, still in spam.
    assert ("spam", True) in imap.selects
    assert [w for w in imap.writes if w[0] == "spam"] == []
    assert all("\\Seen" not in f for f in imap.flags("spam"))
    assert sorted(imap.subjects("spam")) == sorted(scores)


def test_provider_spam_checked_once(agent, imap, scorer):
    scores = scorer(agent)
    imap.add("spam", make_msg("First"))
    agent.run_cycle()
    agent.run_cycle()
    imap.add("spam", make_msg("Second"))
    agent.run_cycle()
    assert scores.calls == ["First", "Second"]


def test_same_uid_in_inbox_and_spam_both_checked(agent, imap, scorer, db_path):
    """The fake server gives both folders the same UIDVALIDITY and UID 1."""
    scores = scorer(agent)
    imap.add("INBOX", make_msg("In inbox"))
    imap.add("spam", make_msg("In spam"))
    agent.run_cycle()
    assert sorted(scores.calls) == ["In inbox", "In spam"]
    log = logs(db_path)
    assert (log["In inbox"]["uid"], log["In spam"]["uid"]) == ("1", "1")


def test_own_moves_are_not_checked_again(agent, imap, scorer, db_path):
    scores = scorer(agent)
    scores["Win a prize"] = 12.0
    imap.add("INBOX", make_msg("Win a prize"))
    agent.run_cycle()
    agent.run_cycle()
    assert imap.subjects("spam") == ["Win a prize"]
    assert scores.calls == ["Win a prize"]
    assert len(rows(db_path, "SELECT * FROM logs")) == 1


def test_moved_to_spam_by_hand_updates_folder(agent, imap, scorer, db_path):
    scores = scorer(agent)
    uid = imap.add("INBOX", make_msg("Annoying"))
    agent.run_cycle()
    imap.move("INBOX", uid, "spam")               # the user drags it to spam
    agent.run_cycle()
    assert scores.calls == ["Annoying"]
    assert logs(db_path)["Annoying"]["folder"] == "spam"


def test_rescue_from_dashboard(agent, imap, scorer, db_path):
    scores = scorer(agent)
    scores["Invoice"] = -1.0
    imap.add("spam", make_msg("Invoice"))
    agent.run_cycle()

    req = request_move(db_path, "Invoice", "inbox")
    agent.process_move_requests()
    assert rows(db_path, "SELECT status, result FROM move_requests WHERE id = ?", (req,)) == [
        {"status": "done", "result": "moved to INBOX"}]
    assert imap.subjects("INBOX") == ["Invoice"] and imap.subjects("spam") == []
    agent.run_cycle()                              # back in the inbox: not judged again
    assert scores.calls == ["Invoice"]
    assert logs(db_path)["Invoice"]["folder"] == "inbox"


def test_likely_ham_is_not_learned_as_spam(agent, imap, scorer, monkeypatch, db_path):
    scores = scorer(agent)
    scores.update({"Looks fine": 0.0, "Junk": 14.0})
    imap.add("spam", make_msg("Looks fine"))
    imap.add("spam", make_msg("Junk"))
    agent.run_cycle()
    learned = []
    monkeypatch.setattr(agent, "learn_rspamd", lambda raw, kind: learned.append(raw) or "learned")
    with sqlite3.connect(db_path) as c:
        c.execute("INSERT INTO learn_requests (ts, account) VALUES ('t', 'test')")
    agent.process_learn_requests()
    assert len(learned) == 1 and b"Junk" in learned[0]
    results = {r["subject"]: r["result"] for r in rows(db_path, "SELECT subject, result FROM learned")}
    assert results == {"Looks fine": "skipped (likely not spam)", "Junk": "learned"}


def test_check_and_learning_keep_separate_state(load_agent, imap, scorer, monkeypatch, db_path):
    agent = load_agent(LEARN_ENABLED="true")       # learns from the same spam folder
    scores = scorer(agent)
    scores.update({"Spam 1": 10.0, "Spam 2": 10.0})
    learned = []
    monkeypatch.setattr(agent, "learn_rspamd", lambda raw, kind: learned.append(kind) or "learned")
    imap.add("spam", make_msg("Spam 1"))
    agent.run_cycle()
    imap.add("spam", make_msg("Spam 2"))
    agent.run_cycle()
    assert scores.calls == ["Spam 1", "Spam 2"]
    assert learned == ["spam", "spam"]


def test_spam_check_can_be_disabled(load_agent, imap, scorer, db_path):
    agent = load_agent(SPAM_CHECK_ENABLED="false")
    scores = scorer(agent)
    imap.add("spam", make_msg("Ignored"))
    agent.run_cycle()
    assert scores.calls == [] and ("spam", True) not in imap.selects


# ------------------------------------------------------------------ whitelisted senders

def rspamd_by_subject(agent, monkeypatch, verdicts):
    """verdicts: {subject: (score, [extra symbols])}; records checked subjects."""
    calls = []

    def check(raw_eml, msg):
        subject = agent._decode_hdr(msg.get("Subject"))
        calls.append(subject)
        score, syms = verdicts.get(subject, (0.0, []))
        return {"score": score, "action": "no action",
                "symbols": {"TEST_SCORE": score, **{s: -20.0 for s in syms}}, "options": {}}
    monkeypatch.setattr(agent, "check_rspamd", check)
    return calls


def test_whitelisted_sender_is_rescued(agent, imap, monkeypatch, db_path):
    calls = rspamd_by_subject(agent, monkeypatch, {
        "From a friend": (-18.0, ["USER_WHITELIST_FROM"]),
        "From their company": (-15.0, ["USER_WHITELIST_DOMAIN"]),
        "Unknown but clean": (0.5, []),
    })
    for s in ("From a friend", "From their company", "Unknown but clean"):
        imap.add("spam", make_msg(s))
    agent.run_cycle()

    assert sorted(imap.subjects("INBOX")) == ["From a friend", "From their company"]
    assert imap.subjects("spam") == ["Unknown but clean"]      # only flagged, not moved
    log = logs(db_path)
    assert {s: (r["folder"], r["rescued"], r["moved"]) for s, r in log.items()} == {
        "From a friend": ("inbox", 1, 0), "From their company": ("inbox", 1, 0),
        "Unknown but clean": ("spam", 0, 0)}
    assert imap.plain_expunges == 0
    agent.run_cycle()                                           # in INBOX now: not judged again
    assert len(calls) == 3


def test_whitelisted_but_spammy_stays(agent, imap, monkeypatch, db_path):
    rspamd_by_subject(agent, monkeypatch, {"Hijacked account": (9.0, ["USER_WHITELIST_FROM"])})
    imap.add("spam", make_msg("Hijacked account"))
    agent.run_cycle()
    assert imap.subjects("spam") == ["Hijacked account"]
    assert logs(db_path)["Hijacked account"]["rescued"] == 0
    assert [w for w in imap.writes if w[0] == "spam"] == []    # never opened for writing


def test_no_rescue_in_dry_run_or_when_disabled(load_agent, imap, monkeypatch, db_path):
    for i, env in enumerate(({"DRY_RUN": "true"}, {"RESCUE_WHITELISTED": "false"})):
        agent = load_agent(**env)
        calls = rspamd_by_subject(agent, monkeypatch, {f"Friend {i}": (-18.0, ["USER_WHITELIST_FROM"])})
        imap.add("spam", make_msg(f"Friend {i}"))
        agent.run_cycle()
        assert calls == [f"Friend {i}"], env                    # really checked
        assert f"Friend {i}" in imap.subjects("spam"), env
        assert [w for w in imap.writes if w[0] == "spam"] == [], env
