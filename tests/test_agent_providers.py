"""Provider presets, connection security and spam folder discovery."""
import hashlib
import ssl

import pytest

from fake_imap import FakeServer, make_msg


@pytest.mark.parametrize("env,host,port,security,spam", [
    ({"IMAP_PROVIDER": "gmail", "IMAP_HOST": None, "IMAP_PORT": None, "IMAP_SPAM_FOLDER": None},
     "imap.gmail.com", 993, "ssl", ""),
    ({"IMAP_PROVIDER": "Seznam", "IMAP_HOST": None, "IMAP_PORT": None, "IMAP_SPAM_FOLDER": None},
     "imap.seznam.cz", 993, "ssl", "spam"),
    ({"IMAP_PROVIDER": "seznam", "IMAP_HOST": "", "IMAP_PORT": "", "IMAP_SPAM_FOLDER": ""},  # empty: auto
     "imap.seznam.cz", 993, "ssl", ""),
    ({"IMAP_PROVIDER": "gmail", "IMAP_HOST": "imap.other.example", "IMAP_PORT": "1993"},  # overrides win
     "imap.other.example", 1993, "ssl", "spam"),
    ({"IMAP_PROVIDER": None, "IMAP_HOST": "mail.home.lan", "IMAP_PORT": "143"},
     "mail.home.lan", 143, "starttls", "spam"),
    ({"IMAP_PROVIDER": "custom", "IMAP_HOST": "mail.home.lan", "IMAP_PORT": None, "IMAP_SECURITY": "plain"},
     "mail.home.lan", 143, "plain", "spam"),
])
def test_provider_presets(load_agent, env, host, port, security, spam):
    agent = load_agent(init=False, **env)
    assert (agent.IMAP_HOST, agent.IMAP_PORT, agent.IMAP_SECURITY, agent.IMAP_SPAM) == (host, port, security, spam)
    assert agent.config_errors() == []


@pytest.mark.parametrize("env,needle", [
    ({"IMAP_PROVIDER": "outlook", "IMAP_HOST": ""}, "OAuth2"),
    ({"IMAP_PROVIDER": "aol"}, "unknown"),
    ({"IMAP_PROVIDER": "custom", "IMAP_HOST": ""}, "IMAP_HOST is not set"),
    ({"IMAP_PASSWORD": ""}, "IMAP_PASSWORD must be set"),
    ({"IMAP_SECURITY": "tls13"}, "IMAP_SECURITY=tls13"),
    ({"IMAP_TLS_FINGERPRINT": "ab:cd"}, "64 hex digits"),
])
def test_config_errors(load_agent, env, needle):
    agent = load_agent(init=False, **env)
    assert any(needle in e for e in agent.config_errors())


def test_unconfigured_agent_waits_instead_of_crashing(load_agent, monkeypatch):
    agent = load_agent(init=False, IMAP_PASSWORD="")

    class Stop(Exception):
        pass

    def sleep(seconds):
        raise Stop
    monkeypatch.setattr(agent.time, "sleep", sleep)
    with pytest.raises(Stop):
        agent.main()


# ------------------------------------------------------------------ TLS

def test_certificates_are_verified_by_default(load_agent):
    ctx = load_agent(init=False).tls_context()
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname


def test_ca_file_is_used(load_agent, monkeypatch):
    seen = {}
    real = ssl.create_default_context
    monkeypatch.setattr(ssl, "create_default_context", lambda **kw: seen.update(kw) or real())
    load_agent(init=False, IMAP_CA_FILE="/certs/home-ca.pem").tls_context()
    assert seen == {"cafile": "/certs/home-ca.pem"}


@pytest.mark.parametrize("env", [{"IMAP_TLS_VERIFY": "false"}, {"IMAP_TLS_FINGERPRINT": "a" * 64}])
def test_unverified_context_only_when_asked(load_agent, env):
    ctx = load_agent(init=False, **env).tls_context()
    assert ctx.verify_mode == ssl.CERT_NONE


class StubSock:
    def __init__(self, der):
        self.der = der

    def getpeercert(self, binary_form=False):
        return self.der


class StubConn:
    """imaplib.IMAP4 stand-in recording the connection steps."""
    calls = []

    def __init__(self, host, port, ssl_context=None):
        StubConn.calls = [("connect", host, port, ssl_context is not None)]
        self.sock = StubSock(b"cert-der")

    def starttls(self, ssl_context=None):
        StubConn.calls.append(("starttls", ssl_context is not None))

    def shutdown(self):
        StubConn.calls.append(("shutdown",))


@pytest.mark.parametrize("security,expected", [
    ("ssl", [("connect", "mail.home.lan", 993, True)]),
    ("starttls", [("connect", "mail.home.lan", 143, False), ("starttls", True)]),
    ("plain", [("connect", "mail.home.lan", 143, False)]),
])
def test_connect_by_security(load_agent, monkeypatch, security, expected):
    agent = load_agent(init=False, IMAP_HOST="mail.home.lan", IMAP_SECURITY=security, IMAP_PORT="")
    monkeypatch.setattr(agent.imaplib, "IMAP4_SSL", StubConn)
    monkeypatch.setattr(agent.imaplib, "IMAP4", StubConn)
    agent.imap_connect()
    assert StubConn.calls == expected


def test_pinned_fingerprint(load_agent, monkeypatch):
    good = hashlib.sha256(b"cert-der").hexdigest()
    pretty = ":".join(good[i:i + 2] for i in range(0, 64, 2)).upper()   # as openssl prints it
    agent = load_agent(init=False, IMAP_TLS_FINGERPRINT=pretty)
    monkeypatch.setattr(agent.imaplib, "IMAP4_SSL", StubConn)
    agent.imap_connect()
    assert ("shutdown",) not in StubConn.calls

    agent = load_agent(init=False, IMAP_TLS_FINGERPRINT="0" * 64)
    monkeypatch.setattr(agent.imaplib, "IMAP4_SSL", StubConn)
    with pytest.raises(ssl.SSLError, match="does not match"):
        agent.imap_connect()
    assert StubConn.calls[-1] == ("shutdown",)


# ------------------------------------------------------------------ spam folder discovery

def gmail_like(monkeypatch, spam_name="[Gmail]/Spam"):
    server = FakeServer()
    del server.folders["spam"]
    server.create("[Gmail]", "\\Noselect \\HasChildren")
    server.create("[Gmail]/All Mail", "\\All \\HasNoChildren")
    server.create(spam_name, "\\HasNoChildren \\Junk")
    import imaplib
    monkeypatch.setattr(imaplib, "IMAP4_SSL", server.connect)
    return server


@pytest.mark.parametrize("name", ["[Gmail]/Spam", "[Gmail]/Nevy&AXk-<dan&AOE- po&AWE-ta"])  # localised
def test_gmail_spam_folder_found_by_junk_flag(load_agent, monkeypatch, scorer, name):
    server = gmail_like(monkeypatch, name)
    agent = load_agent(IMAP_PROVIDER="gmail", IMAP_HOST="", IMAP_SPAM_FOLDER="")
    scores = scorer(agent)
    server.add("INBOX", make_msg("Buy pills"))
    scores["Buy pills"] = 15.0
    agent.run_cycle()
    assert agent.IMAP_SPAM == name and agent.LEARN_SPAM_FOLDER == name
    assert server.subjects(name) == ["Buy pills"] and server.subjects("INBOX") == []


def test_spam_folder_found_by_usual_name(load_agent, monkeypatch):
    server = FakeServer()
    del server.folders["spam"]
    server.create("Junk")      # no \Junk flag, as on many home servers
    import imaplib
    monkeypatch.setattr(imaplib, "IMAP4_SSL", server.connect)
    agent = load_agent(IMAP_SPAM_FOLDER="")
    agent.imap_login()
    assert agent.IMAP_SPAM == "Junk"


def test_no_spam_folder_is_reported(load_agent, monkeypatch):
    server = FakeServer()
    del server.folders["spam"]
    import imaplib
    monkeypatch.setattr(imaplib, "IMAP4_SSL", server.connect)
    agent = load_agent(IMAP_SPAM_FOLDER="")
    with pytest.raises(agent.TransientError, match="IMAP_SPAM_FOLDER"):
        agent.imap_login()
    server.create("Spam")       # found once it exists: the failure isn't remembered
    agent.imap_login()
    assert agent.IMAP_SPAM == "Spam"


# ------------------------------------------------------------------ Gmail's Received headers

def test_gmail_received_headers(agent):
    from email import message_from_bytes
    raw = make_msg("Hi", received=[
        "by 2002:a05:6a10:a10e:b0:5c1:1b4c:2b1 with SMTP id lp14csp2114pxb; Sun, 20 Dec 2026 02:03:04 -0800 (PST)",
        "from mail.shop.example (mail.shop.example. [185.181.177.65]) by mx.google.com with ESMTPS id "
        "a1si123.2026.12.20.02.03.04 for <user@gmail.com> (version=TLS1_3 cipher=TLS_AES_256_GCM_SHA384 bits=256/256);"
        " Sun, 20 Dec 2026 02:03:04 -0800 (PST)",
    ])
    assert agent.external_hop(message_from_bytes(raw)) == ("185.181.177.65", "mail.shop.example")


# ------------------------------------------------------------------ refused login

GMAIL_REFUSAL = (b"[ALERT] Application-specific password required: "
                 b"https://support.google.com/accounts/answer/185833 (Failure)")


def test_refused_login_backs_off(agent, imap, monkeypatch, caplog):
    imap.refuse_login = GMAIL_REFUSAL
    now = [1000.0]
    monkeypatch.setattr(agent.time, "time", lambda: now[0])
    with pytest.raises(agent.LoginRefused):
        agent.run_cycle()
    assert imap.logins == 1
    assert "app password" in caplog.text and "Next try in 5 min" in caplog.text
    # Nothing tries again during the back-off, the dashboard loop included.
    now[0] += 299
    for call in (agent.run_cycle, agent.imap_login):
        with pytest.raises(agent.LoginRefused):
            call()
    assert imap.logins == 1
    # Then it doubles, up to an hour.
    for minutes in (10, 20, 40, 60, 60):
        now[0] += 3600
        with pytest.raises(agent.LoginRefused):
            agent.imap_login()
        assert f"Next try in {minutes} min" in caplog.records[-1].getMessage()
    # A good login resets it.
    imap.refuse_login = None
    now[0] += 3600
    agent.imap_login()
    imap.refuse_login = b"nope"
    now[0] += 1
    with pytest.raises(agent.LoginRefused):
        agent.imap_login()
    assert "Next try in 5 min" in caplog.records[-1].getMessage()


def test_refused_login_keeps_bulk_learn_pending(agent, imap, db_path):
    import sqlite3
    with sqlite3.connect(db_path) as c:
        req = c.execute("INSERT INTO learn_requests (ts, account) VALUES ('t', 'test')").lastrowid
    imap.refuse_login = b"bad password"
    with pytest.raises(agent.LoginRefused):
        agent.process_learn_requests()
    with sqlite3.connect(db_path) as c:
        assert c.execute("SELECT status FROM learn_requests WHERE id = ?", (req,)).fetchone() == ("pending",)


def test_main_loop_logs_a_refused_login_once(agent, imap, monkeypatch, caplog):
    imap.refuse_login = b"bad password"

    class Stop(Exception):
        pass
    sleeps = []

    def sleep(seconds):
        sleeps.append(seconds)
        if len(sleeps) > 5:
            raise Stop
    monkeypatch.setattr(agent.time, "sleep", sleep)
    monkeypatch.setattr(agent, "POLL_INTERVAL", 3600)
    with pytest.raises(Stop):
        agent.main()
    assert imap.logins == 1
    assert "Traceback" not in caplog.text and caplog.text.count("refused") == 1


@pytest.mark.parametrize("env,expected", [
    ({"IMAP_PROVIDER": "gmail", "RSPAMD_PASS_IP": None}, True),
    ({"IMAP_PROVIDER": "gmail", "RSPAMD_PASS_IP": "false"}, False),
    ({"IMAP_PROVIDER": "seznam", "RSPAMD_PASS_IP": None}, False),
    ({"IMAP_PROVIDER": None, "RSPAMD_PASS_IP": None}, False),
])
def test_pass_ip_preset(load_agent, env, expected):
    assert load_agent(init=False, **env).RSPAMD_PASS_IP is expected
