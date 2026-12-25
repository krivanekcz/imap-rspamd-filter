"""Dashboard: auth, CSRF protection, sender lists, moves, threshold, learning, page."""
import os
import sqlite3
import stat
from datetime import datetime, timezone

import pytest

from conftest import DASH


def add_log(db_path, subject="Hello", sender="Shop <News@Shop.Example>", account="test", folder="inbox",
            decision="HAM", score=1.0, moved=0, **extra):
    cols = {"ts": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"), "account": account, "uid": "1", "uidvalidity": 1, "sender": sender,
            "subject": subject, "score": score, "decision": decision, "symbols": "TEST:1.0", "dry_run": 0,
            "moved": moved, "folder": folder, **extra}
    with sqlite3.connect(db_path) as c:
        return c.execute(f"INSERT INTO logs ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})",
                         tuple(cols.values())).lastrowid


def db_rows(db_path, sql):
    with sqlite3.connect(db_path) as c:
        return c.execute(sql).fetchall()


# ------------------------------------------------------------------ auth and CSRF

@pytest.mark.parametrize("path", ["/", "/api/lists", "/api/settings/threshold", "/api/learn", "/api/containers"])
def test_everything_needs_login(web, path):
    _, client = web
    assert client.get(path, auth=None).status_code == 401
    assert client.get(path, auth=("admin", "wrong")).status_code == 401
    assert client.get(path, auth=("root", "secret")).status_code == 401


def test_no_password_configured_refuses_everyone(agent, load_web):
    _, client = load_web(DASHBOARD_PASSWORD="")
    assert client.get("/", auth=("admin", "")).status_code == 503


@pytest.mark.parametrize("method,path,body", [
    ("post", "/api/lists", {"list": "blacklist", "kind": "domain", "value": "spam.example"}),
    ("post", "/api/lists/remove", {"list": "blacklist", "kind": "domain", "value": "spam.example"}),
    ("post", "/api/settings/threshold", {"value": 5}),
    ("post", "/api/learn", None),
    ("post", "/api/restart-all", None),
    ("post", "/api/containers/rspamd/restart", None),
])
def test_changes_refuse_forged_requests(web, method, path, body):
    _, client = web
    # A plain form post from another site can't add the custom header...
    assert client.request(method, path, json=body).status_code == 403
    # ...and a cross-origin script that does is caught by the Origin check.
    r = client.request(method, path, json=body, headers={**DASH, "Origin": "http://evil.example"})
    assert r.status_code == 403


def test_same_origin_request_passes(web):
    _, client = web
    r = client.post("/api/lists", json={"list": "blacklist", "kind": "domain", "value": "spam.example"},
                    headers={**DASH, "Origin": "http://dash.test"})
    assert r.status_code == 200


# ------------------------------------------------------------------ sender lists

def test_add_and_remove_list_entries(web, tmp_path):
    mod, client = web
    r = client.post("/api/lists", json={"list": "blacklist", "kind": "address", "value": " Bad@Spam.Example "}, headers=DASH)
    assert r.json()["blacklist"]["address"] == ["bad@spam.example"]
    assert r.json()["move"] is None

    path = tmp_path / "lists" / "blacklist_from.map"
    assert path.read_text() == "# Managed by the mail filter dashboard\nbad@spam.example\n"
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o644      # rspamd runs as another user
    assert sorted(p.name for p in (tmp_path / "lists").iterdir()) == [
        "blacklist_domain.map", "blacklist_from.map", "whitelist_domain.map", "whitelist_from.map"]

    # An entry lives on one list only.
    r = client.post("/api/lists", json={"list": "whitelist", "kind": "address", "value": "bad@spam.example"}, headers=DASH)
    assert r.json()["blacklist"]["address"] == [] and r.json()["whitelist"]["address"] == ["bad@spam.example"]

    r = client.post("/api/lists/remove", json={"list": "whitelist", "kind": "address", "value": "bad@spam.example"}, headers=DASH)
    assert r.json()["whitelist"]["address"] == []
    assert client.get("/api/lists").json() == {"blacklist": {"address": [], "domain": []},
                                               "whitelist": {"address": [], "domain": []}}


@pytest.mark.parametrize("entry", [
    {"list": "blacklist", "kind": "domain", "value": "spam.example\nshop.example"},   # map injection
    {"list": "blacklist", "kind": "address", "value": "not-an-address"},
    {"list": "blacklist", "kind": "domain", "value": "-bad-.example"},
    {"list": "blacklist", "kind": "domain", "value": "a" * 260 + ".example"},
    {"list": "greylist", "kind": "domain", "value": "spam.example"},
    {"list": "blacklist", "kind": "ip", "value": "1.2.3.4"},
])
def test_invalid_list_entries(web, entry):
    _, client = web
    assert client.post("/api/lists", json=entry, headers=DASH).status_code == 400


def test_blacklisting_from_a_message_queues_a_move(web, db_path):
    _, client = web
    log_id = add_log(db_path)
    body = {"list": "blacklist", "kind": "domain", "value": "shop.example", "log_id": log_id}
    move = client.post("/api/lists", json=body, headers=DASH).json()["move"]
    assert move["target"] == "spam"
    assert db_rows(db_path, "SELECT account, log_id, target, status FROM move_requests") == [("test", log_id, "spam", "pending")]
    # Asking again doesn't queue a second move.
    assert client.post("/api/lists", json=body, headers=DASH).json()["move"]["id"] == move["id"]

    status = client.get(f"/api/moves/{move['id']}").json()
    assert status == {"status": "pending", "result": None, "target": "spam", "learn": None, "log_id": log_id,
                      "folder": "inbox"}
    assert client.get("/api/moves/9999").status_code == 404


def test_whitelisting_moves_only_from_spam(web, db_path):
    _, client = web
    in_inbox = add_log(db_path, subject="Fine")
    in_spam = add_log(db_path, subject="Rescue me", folder="spam", decision="SPAM", score=12, moved=1)
    body = {"list": "whitelist", "kind": "address", "value": "news@shop.example"}
    assert client.post("/api/lists", json={**body, "log_id": in_inbox}, headers=DASH).json()["move"] is None
    assert client.post("/api/lists", json={**body, "log_id": in_spam}, headers=DASH).json()["move"]["target"] == "inbox"


def test_move_for_unknown_message(web):
    _, client = web
    body = {"list": "blacklist", "kind": "domain", "value": "shop.example", "log_id": 12345}
    assert client.post("/api/lists", json=body, headers=DASH).status_code == 404


# ------------------------------------------------------------------ threshold

def test_threshold_get_and_set(web, agent, db_path):
    _, client = web
    for score in (1.0, 6.0, 9.0):
        add_log(db_path, score=score)
    t = client.get("/api/settings/threshold").json()
    assert {k: t[k] for k in ("spam", "ham", "min", "max", "step", "ready")} == \
        {"spam": 8.0, "ham": 2.0, "min": 2.5, "max": 30.0, "step": 0.5, "ready": True}
    assert sorted(t["scores"]) == [1.0, 6.0, 9.0]

    r = client.post("/api/settings/threshold", json={"value": 6.3}, headers=DASH)   # snaps to the 0.5 grid
    assert r.status_code == 200 and r.json()["spam"] == 6.5
    assert agent.spam_threshold() == 6.5        # what the agent will use


@pytest.mark.parametrize("value", [2.0, 1, 30.5, -5, 1e9])
def test_threshold_out_of_range(web, value):
    _, client = web
    assert client.post("/api/settings/threshold", json={"value": value}, headers=DASH).status_code == 400


def test_threshold_not_a_number(web):
    _, client = web
    assert client.post("/api/settings/threshold", json={"value": "lots"}, headers=DASH).status_code == 422


def test_threshold_before_agents_ran(load_web):
    _, client = load_web()          # no agent has created the schema yet
    assert client.get("/api/settings/threshold").json()["ready"] is False
    assert client.post("/api/settings/threshold", json={"value": 5}, headers=DASH).status_code == 503


# ------------------------------------------------------------------ bulk learning

def test_learn_queues_one_request_per_account(web, db_path):
    _, client = web
    add_log(db_path, account="drsnejsever.org")
    add_log(db_path, account="seznam.cz")
    r = client.post("/api/learn", headers=DASH)
    assert r.status_code == 202 and r.json()["busy"] is True
    client.post("/api/learn", headers=DASH)      # already queued: no duplicates
    assert sorted(db_rows(db_path, "SELECT account, status FROM learn_requests")) == [
        ("drsnejsever.org", "pending"), ("seznam.cz", "pending")]

    with sqlite3.connect(db_path) as c:
        c.execute("UPDATE learn_requests SET status = 'done', result = '5 learned', total = 5, done = 5, learned = 5")
    info = client.get("/api/learn").json()
    assert info["busy"] is False
    assert [(a["account"], a["status"], a["learned"]) for a in info["accounts"]] == [
        ("drsnejsever.org", "done", 5), ("seznam.cz", "done", 5)]
    assert info["bayes"] == {"spam": {"learns": 3, "min": 200}, "ham": {"learns": 0, "min": 200}}


def test_learn_inbox_queues_ham(web, db_path):
    _, client = web
    add_log(db_path, account="seznam.cz")
    assert client.post("/api/learn", json={"kind": "ham"}, headers=DASH).status_code == 202
    assert db_rows(db_path, "SELECT account, kind FROM learn_requests") == [("seznam.cz", "ham")]
    info = client.get("/api/learn").json()
    assert info["accounts"][0]["kind"] == "ham" and info["busy"] is True
    client.post("/api/learn", json={"kind": "spam"}, headers=DASH)   # one learn per account at a time
    assert len(db_rows(db_path, "SELECT 1 FROM learn_requests")) == 1


def test_learn_rejects_unknown_kind(web, db_path):
    _, client = web
    add_log(db_path, account="seznam.cz")
    assert client.post("/api/learn", json={"kind": "eggs"}, headers=DASH).status_code == 422


def test_learn_without_accounts(web):
    _, client = web
    assert client.post("/api/learn", headers=DASH).status_code == 409


# ------------------------------------------------------------------ page

def test_dashboard_empty(web):
    _, client = web
    r = client.get("/")
    assert r.status_code == 200 and "No messages today" in r.text
    assert 'id="tab-admin"' in r.text and 'id="thr"' in r.text and 'data-kind="ham"' in r.text


def test_dashboard_without_schema(load_web):
    _, client = load_web()
    assert client.get("/").status_code == 200


def test_dashboard_messages(web, db_path):
    _, client = web
    add_log(db_path, subject="<script>alert(1)</script>", sender='"Evil" <x@evil.example>')
    add_log(db_path, subject="Caught", folder="spam", decision="SPAM", score=14.5, moved=1,
            ip="185.181.177.65", dkim="valid", dkim_detail="evil.example:+")
    moving = add_log(db_path, subject="On its way")
    with sqlite3.connect(db_path) as c:
        c.execute("INSERT INTO move_requests (ts, account, log_id, target) VALUES ('t', 'test', ?, 'spam')", (moving,))

    page = client.get("/").text
    assert "<script>alert(1)</script>" not in page and "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert "<span class='fold'>Spam</span>" in page and "<span class='fold'>Inbox</span>" in page
    assert "<span class='fold moving'>→ Spam…</span>" in page
    assert "<span class='ip'>185.181.177.65</span>" in page and "<dt>DKIM</dt>" in page
    assert "<span class='who'>Evil</span><span class='addr'>x@evil.example</span>" in page
    assert "data-addr='x@evil.example'" in page and "data-domain='evil.example'" in page


def card_of(page, subject):
    at = page.index(subject)
    return page[page.rindex("<article", 0, at):page.index("</article>", at)]


def test_card_details_server(web, db_path):
    _, client = web
    add_log(db_path, subject="Named", ip="185.181.177.65", asn="15169", rdns="mta7.esp.example", helo="bulk.example")
    add_log(db_path, subject="Helo only", ip="185.181.177.66", helo="laptop.local")
    add_log(db_path, subject="Bare")
    page = client.get("/").text
    named = card_of(page, "Named")
    assert "<dt>Hostname</dt><dd>mta7.esp.example</dd><dt>HELO</dt><dd>bulk.example</dd>" in named
    assert "<dt>Network</dt><dd>AS15169</dd>" in named
    helo = card_of(page, "Helo only")
    assert "<dt>HELO</dt><dd>laptop.local</dd>" in helo and "<dt>Hostname</dt>" not in helo
    assert "<dt>Server</dt>" not in card_of(page, "Bare")


def test_card_auth_newsletter_mailer_and_reply_to(web, db_path):
    _, client = web
    add_log(db_path, subject="Bulk", ip="185.181.177.65", spf="pass", dkim="valid", dkim_aligned=1, dmarc="pass",
            newsletter=1, mailer="Inxmail EE 4.8", reply_to="help@shop.example")
    add_log(db_path, subject="Phish", sender="Bank <alerts@bank.example>", spf="fail", dmarc="fail",
            reply_to="payme@evil.example")
    page = client.get("/").text
    bulk = card_of(page, "Bulk")
    assert "<span class='fact'>newsletter</span>" in bulk and "⚠" not in bulk
    assert bulk.index("class='pill verdict") < bulk.index(">DKIM</span>") < bulk.index(">SPF</span>") \
        < bulk.index(">DMARC</span>") < bulk.index("class='facts'")
    assert bulk.index("<dt>DKIM</dt>") < bulk.index("<dt>SPF</dt>") < bulk.index("<dt>DMARC</dt>")
    assert bulk.count("<b class='ok'>pass</b>") == 3
    assert "<dd>Inxmail EE 4.8</dd>" in bulk and "data-reply-to='help@shop.example'" in bulk
    phish = card_of(page, "Phish")
    assert "<span aria-hidden='true'>⚠</span> SPF</span>" in phish and "<span aria-hidden='true'>⚠</span> DMARC</span>" in phish
    assert "<b class='bad'>fail</b> · the sending server is NOT allowed" in phish
    assert "data-reply-to='payme@evil.example'" in phish and "data-dmarc-fail='1'" in phish
    assert "newsletter</span>" not in phish


def test_card_flag_before_the_sender(web, db_path, monkeypatch):
    mod, client = web
    monkeypatch.setattr(mod, "country_of", lambda ip: ("CZ", "Czechia"))
    add_log(db_path, subject="Local", ip="185.181.177.65", dkim="valid", dkim_aligned=1)
    card = card_of(client.get("/").text, "Local")
    assert "aria-label='Sent from Czechia'>🇨🇿</span><span class='who'>Shop</span>" in card
    assert card.count("🇨🇿") == 1


def test_card_triangle_only_on_failed_checks(web, db_path):
    _, client = web
    add_log(db_path, subject="Mixed", spf="softfail", dkim="invalid", dmarc="none")
    add_log(db_path, subject="Old row")
    page = client.get("/").text
    mixed = card_of(page, "Mixed")
    assert mixed.count("⚠") == 1 and "<span aria-hidden='true'>⚠</span> DKIM</span>" in mixed
    assert "class='pill warn' title='SPF softfail" in mixed and "class='pill ' title='DMARC none" in mixed
    assert card_of(page, "Old row").count("<span class='pill") == 1     # nothing recorded: just the verdict


def test_card_says_when_the_users_lists_decided(web, db_path):
    _, client = web
    add_log(db_path, subject="Blocked", symbols="USER_BLACKLIST_DOMAIN:20.0, DMARC_POLICY_ALLOW:-0.5")
    add_log(db_path, subject="Trusted", symbols="USER_WHITELIST_FROM:-20.0")
    add_log(db_path, subject="Neither", symbols="WHITELIST_DMARC:-7.0")
    page = client.get("/").text
    assert "blacklisted by you" in card_of(page, "Blocked") and "whitelisted by you" not in card_of(page, "Blocked")
    assert "whitelisted by you" in card_of(page, "Trusted")
    assert "listed by you" not in card_of(page, "Neither")


def test_messages_grouped_by_local_day(web, db_path):
    _, client = web
    client.cookies.set("tz", PRAGUE)
    add_log(db_path, subject="Older", ts="2020-01-01 12:00:00")
    add_log(db_path, subject="Late", ts="2020-01-01 23:30:00")      # already 2 January in Prague
    add_log(db_path, subject="Later", ts="2020-01-02 10:00:00")
    add_log(db_path, subject="Fresh")
    page = client.get("/?period=total").text
    days = ["<h3 class='day'>Today</h3>", "Fresh", "<h3 class='day'>Thursday 2 January 2020</h3>", "Later", "Late<",
            "<h3 class='day'>Wednesday 1 January 2020</h3>", "Older"]
    assert [page.index(d) for d in days] == sorted(page.index(d) for d in days)
    assert page.count("class='day'") == 3
    assert "class='day'" not in client.get("/").text      # a single day needs no heading


def test_overview_order_and_rspamd_on_admin(web, db_path):
    _, client = web
    page = client.get("/").text
    order = ["<h2>Messages", "<h2>Accounts", "<h2>Sender lists", 'id="tab-admin"', "<h2>rspamd", "<h2>Containers"]
    assert [page.index(x) for x in order] == sorted(page.index(x) for x in order)


def test_reply_to_same_as_sender_is_left_out(web, db_path):
    _, client = web
    add_log(db_path, subject="Plain", reply_to="news@shop.example")    # the default sender's address
    assert "data-reply-to" not in client.get("/").text


def test_dashboard_flags_spam_left_in_inbox(web, db_path):
    _, client = web
    add_log(db_path, subject="Stuck", decision="SPAM", score=9, moved=0, folder="inbox")
    assert "but not moved" in client.get("/").text


# ------------------------------------------------------------------ provider spam check

def test_dashboard_flags_likely_ham_in_spam(web, db_path):
    _, client = web
    add_log(db_path, subject="Order shipped", decision="HAM", score=0.5, folder="spam", found_in="spam")
    add_log(db_path, subject="Pills", decision="SPAM", score=15, folder="spam", found_in="spam")
    add_log(db_path, subject="Rescued", decision="HAM", score=0.5, folder="inbox", found_in="spam")
    page = client.get("/").text
    assert page.count("Probably not spam") == 1     # only the one still in spam
    assert page.count("caught by provider</span>") == 2
    assert "1 in Spam folder" in page
    assert "but not moved" not in page                 # provider spam is not ours to move


def test_dashboard_no_likely_ham_count_when_none(web, db_path):
    _, client = web
    add_log(db_path, subject="Normal")
    assert "in Spam folder" not in client.get("/").text


def test_move_without_listing(web, db_path):
    _, client = web
    log_id = add_log(db_path, subject="Invoice", decision="HAM", folder="spam", found_in="spam")
    r = client.post("/api/moves", json={"log_id": log_id, "target": "inbox"}, headers=DASH)
    assert r.status_code == 200
    move = r.json()["move"]
    assert move["target"] == "inbox"
    assert db_rows(db_path, "SELECT log_id, target, status FROM move_requests") == [(log_id, "inbox", "pending")]
    # Asking again reuses the pending request; a message already there needs none.
    assert client.post("/api/moves", json={"log_id": log_id, "target": "inbox"}, headers=DASH).json()["move"]["id"] == move["id"]
    assert client.post("/api/moves", json={"log_id": log_id, "target": "spam"}, headers=DASH).json() == {"move": None}
    assert db_rows(db_path, "SELECT * FROM move_requests WHERE target = 'spam'") == []
    # The sender lists are untouched.
    assert all(not v for lst in client.get("/api/lists").json().values() for v in lst.values())


@pytest.mark.parametrize("body,code", [
    ({"log_id": 999, "target": "inbox"}, 404),
    ({"log_id": 1, "target": "trash"}, 400),
])
def test_move_without_listing_rejects(web, db_path, body, code):
    _, client = web
    add_log(db_path)
    assert client.post("/api/moves", json=body, headers=DASH).status_code == code


def test_mark_as_spam_learns_and_moves(web, db_path):
    _, client = web
    log_id = add_log(db_path, subject="Promo")
    move = client.post("/api/mark", json={"log_id": log_id, "kind": "spam"}, headers=DASH).json()["move"]
    assert move["target"] == "spam" and move["learn"] == "spam"
    assert db_rows(db_path, "SELECT log_id, target, learn, status FROM move_requests") == [
        (log_id, "spam", "spam", "pending")]
    # Asking again reuses the pending request.
    assert client.post("/api/mark", json={"log_id": log_id, "kind": "spam"}, headers=DASH).json()["move"]["id"] == move["id"]
    # A plain move to the same folder is a separate request (it doesn't learn).
    plain = client.post("/api/moves", json={"log_id": log_id, "target": "spam"}, headers=DASH).json()["move"]
    assert plain["id"] != move["id"] and plain["learn"] is None
    assert client.get(f"/api/moves/{move['id']}").json()["learn"] == "spam"
    # The sender lists are untouched.
    assert all(not v for lst in client.get("/api/lists").json().values() for v in lst.values())


def test_mark_as_ham_already_in_inbox_still_learns(web, db_path):
    _, client = web
    log_id = add_log(db_path, subject="Fine", folder="inbox")
    move = client.post("/api/mark", json={"log_id": log_id, "kind": "ham"}, headers=DASH).json()["move"]
    assert move["target"] == "inbox" and move["learn"] == "ham"


@pytest.mark.parametrize("body,code", [
    ({"log_id": 999, "kind": "spam"}, 404),
    ({"log_id": 1, "kind": "eggs"}, 400),
])
def test_mark_rejects(web, db_path, body, code):
    _, client = web
    add_log(db_path)
    assert client.post("/api/mark", json=body, headers=DASH).status_code == code


def test_mark_needs_dashboard_header(web, db_path):
    _, client = web
    log_id = add_log(db_path)
    assert client.post("/api/mark", json={"log_id": log_id, "kind": "spam"}).status_code == 403


def test_move_without_listing_needs_dashboard_header(web, db_path):
    _, client = web
    log_id = add_log(db_path, folder="spam")
    assert client.post("/api/moves", json={"log_id": log_id, "target": "inbox"}).status_code == 403


def test_dashboard_shows_rescued(web, db_path):
    _, client = web
    add_log(db_path, subject="Friend", decision="HAM", score=-18, folder="inbox", found_in="spam", rescued=1)
    page = client.get("/").text
    assert "rescued</span>" in page and "1 rescued" in page
    assert "Probably not spam" not in page and "caught by provider</span>" not in page


# ------------------------------------------------------------------ time periods

PRAGUE = "Europe/Prague"


def bounds(mod, period, now):
    return mod.period_bounds(period, datetime.fromisoformat(now).replace(tzinfo=mod.ZoneInfo(PRAGUE)))


def test_period_bounds(load_web):
    mod, _ = load_web()
    now = "2026-12-19 23:30:00"          # Saturday, CET (UTC+1)
    assert bounds(mod, "today", now) == ("2026-12-18 23:00:00", None)
    assert bounds(mod, "yesterday", now) == ("2026-12-17 23:00:00", "2026-12-18 23:00:00")
    assert bounds(mod, "week", now) == ("2026-12-13 23:00:00", None)               # from Monday 14th
    assert bounds(mod, "lastweek", now) == ("2026-12-06 23:00:00", "2026-12-13 23:00:00")
    assert bounds(mod, "month", now) == ("2026-11-30 23:00:00", None)
    assert bounds(mod, "lastmonth", now) == ("2026-10-31 23:00:00", "2026-11-30 23:00:00")
    assert bounds(mod, "total", now) == (None, None)


def test_period_bounds_edges(load_web):
    mod, _ = load_web()
    # January: last month is December of the year before.
    assert bounds(mod, "lastmonth", "2027-01-05 12:00:00") == ("2026-11-30 23:00:00", "2026-12-31 23:00:00")
    # Monday counts as this week; summer time (UTC+2) shifts midnight.
    assert bounds(mod, "week", "2026-07-06 08:00:00") == ("2026-07-05 22:00:00", None)
    # Across the switch to summer time: last month starts in CET, ends in CEST.
    assert bounds(mod, "lastmonth", "2026-04-10 12:00:00") == ("2026-02-28 23:00:00", "2026-03-31 22:00:00")


def test_local_zone(load_web):
    mod, _ = load_web()
    assert mod.local_zone(PRAGUE).key == PRAGUE
    assert mod.local_zone("../../etc/passwd") == mod.timezone.utc     # rejected, falls back
    assert mod.local_zone(None) == mod.timezone.utc


def test_dashboard_period_filter(web, db_path):
    _, client = web
    add_log(db_path, subject="Fresh", ts=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"))
    add_log(db_path, subject="Ancient", ts="2020-01-01 10:00:00", decision="SPAM", score=12)

    page = client.get("/").text                               # default: today
    assert "Fresh" in page and "Ancient" not in page
    assert "<a class='fchip on' href='?period=today#overview' aria-current='page'>Today</a>" in page
    assert "Messages · Today" in page

    page = client.get("/?period=total").text
    assert "Fresh" in page and "Ancient" in page and "Messages · Total" in page

    page = client.get("/?period=lastmonth").text
    assert "Fresh" not in page and "Ancient" not in page and "No messages last month" in page

    page = client.get("/?period=bogus").text                  # unknown: today
    assert "Messages · Today" in page


def test_dashboard_period_counts_tiles(web, db_path):
    _, client = web
    add_log(db_path, subject="Now spam", decision="SPAM", score=12, moved=1, folder="spam")
    add_log(db_path, subject="Old spam", decision="SPAM", score=12, moved=1, folder="spam", ts="2020-01-01 10:00:00")
    today = client.get("/").text
    total = client.get("/?period=total").text
    assert "<div class='label'>Spam</div><div class='value'>1</div>" in today
    assert "<div class='label'>Spam</div><div class='value'>2</div>" in total


def test_dashboard_account_filter(web, db_path):
    _, client = web
    add_log(db_path, subject="Seznam mail", account="seznam.cz", decision="SPAM", score=12, moved=1, folder="spam")
    add_log(db_path, subject="Gmail mail", account="gmail.com")
    add_log(db_path, subject="Old gmail", account="gmail.com", ts="2020-01-01 10:00:00")
    with sqlite3.connect(db_path) as c:
        c.execute("INSERT INTO learned (ts, account, folder, uidvalidity, uid, kind, subject, result) VALUES "
                  "(strftime('%Y-%m-%d %H:%M:%S', 'now'), 'seznam.cz', 'spam', 1, 1, 'spam', 'Learned seznam', 'learned')")

    page = client.get("/").text                     # all accounts
    assert "Seznam mail" in page and "Gmail mail" in page and "Learned seznam" in page
    assert "<a class='fchip on' href='?period=today#overview' aria-current='page'>All accounts</a>" in page
    assert "href='?period=today&amp;account=gmail.com#overview'>gmail.com</a>" in page

    page = client.get("/?account=gmail.com").text
    assert "Gmail mail" in page and "Seznam mail" not in page and "Learned seznam" not in page
    assert "Messages · Today · gmail.com" in page
    assert "<div class='label'>Checked</div><div class='value'>1</div>" in page
    assert "<div class='label'>Spam</div><div class='value'>0</div>" in page
    # The account stays selected when the period changes, and vice versa.
    assert "href='?period=total&amp;account=gmail.com#overview'>Total</a>" in page
    assert "aria-current='page'>gmail.com</a>" in page
    # Its name in the Accounts card goes back to all accounts.
    assert "href='?period=today#overview'\n            title='Show all accounts'>gmail.com</a>" in page

    page = client.get("/?period=total&account=gmail.com").text
    assert "Old gmail" in page and "Seznam mail" not in page

    page = client.get("/?account=seznam.cz&period=yesterday").text
    assert "No messages yesterday for seznam.cz" in page

    page = client.get("/?account=nobody.example").text   # unknown: all accounts
    assert "Seznam mail" in page and "Gmail mail" in page


def test_cards_name_the_account_only_when_not_filtered(web, db_path):
    _, client = web
    add_log(db_path, account="gmail.com")
    add_log(db_path, account="seznam.cz")
    assert "<span class='acct'>gmail.com</span>" in client.get("/").text
    assert "<span class='acct'>" not in client.get("/?account=gmail.com").text


def test_no_account_chips_with_one_account(web, db_path):
    _, client = web
    add_log(db_path, account="only.example")
    assert "All accounts" not in client.get("/").text


def test_dashboard_uses_browser_time_zone(web, db_path):
    _, client = web
    client.cookies.set("tz", PRAGUE)
    assert f'data-tz="{PRAGUE}"' in client.get("/").text
    client.cookies.set("tz", "Not/AZone")
    assert 'data-tz="UTC"' in client.get("/").text


def test_marked_message_shows_the_users_verdict(web, db_path):
    _, client = web
    add_log(db_path, subject="Sneaky", decision="HAM", score=1.0, folder="spam", found_in="spam", marked="spam")
    add_log(db_path, subject="Unsure", decision="HAM", score=1.0, folder="spam", found_in="spam")
    page = client.get("/").text
    at = page.index("Sneaky")
    card = page[page.rindex("<article", 0, at):page.index("</article>", at)]
    assert "class='pill verdict spam'" in card and ">SPAM<span class='score'>1.0<" in card and "marked by you</span>" in card
    assert "Probably not spam" not in card and "caught by provider" not in card
    assert "rspamd said HAM, you marked it" in card
    assert "Probably not spam" in card_of(page, "Unsure")
    # Counted as spam, and no longer as ham in the Spam folder (only the unmarked one is).
    assert "1 in Spam folder" in page


def test_marked_not_spam_counts_as_ham(web, db_path):
    _, client = web
    add_log(db_path, subject="Friend", decision="SPAM", score=12, moved=1, folder="inbox", marked="ham")
    page = client.get("/").text
    assert "marked by you</span>" in page and "class='pill verdict ham'" in page and ">HAM<span class='score'>" in page
    assert "but not moved" not in page
