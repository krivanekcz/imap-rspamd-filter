"""rspamd check and learn calls, with the HTTP layer replaced."""
from email import message_from_bytes

import pytest
import requests

from fake_imap import make_msg


class Resp:
    def __init__(self, status=200, data=None, text=""):
        self.status_code, self._data, self.text = status, data, text or str(data)

    def json(self):
        if self._data is None:
            raise ValueError("no json")
        return self._data

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(str(self.status_code))


@pytest.fixture
def post(agent, monkeypatch):
    calls = []

    def install(response):
        def fake(url, data=None, headers=None, timeout=None):
            calls.append({"url": url, "headers": headers or {}, "data": data})
            if isinstance(response, Exception):
                raise response
            return response
        monkeypatch.setattr(agent.requests, "post", fake)
        return calls
    return install


def test_check_rspamd_parses_reply(agent, post):
    calls = post(Resp(data={"score": 7.25, "action": "add header", "symbols": {
        "BAYES_SPAM": {"score": 3.0, "options": ["99%"]}, "DKIM_TRACE": {"score": 0, "options": ["a.example:+"]},
        "NO_OPTIONS": {"score": -1}}}))
    raw = make_msg("Hi", headers={"Return-Path": "<b@a.example>"})
    r = agent.check_rspamd(raw, message_from_bytes(raw))
    assert r["score"] == 7.25 and r["action"] == "add header"
    assert r["symbols"] == {"BAYES_SPAM": 3.0, "DKIM_TRACE": 0, "NO_OPTIONS": -1}
    assert r["options"] == {"BAYES_SPAM": ["99%"], "DKIM_TRACE": ["a.example:+"], "NO_OPTIONS": []}
    assert calls[0]["url"] == agent.RSPAMD_CHECK_URL and calls[0]["headers"]["From"] == "b@a.example"


@pytest.mark.parametrize("failure", [requests.ConnectionError("down"), Resp(status=500, data={})])
def test_check_rspamd_failure_is_transient(agent, post, failure):
    post(failure)
    raw = make_msg("Hi")
    with pytest.raises(agent.TransientError):
        agent.check_rspamd(raw, message_from_bytes(raw))


def test_check_rspamd_soft_reject_is_not_a_verdict(agent, post):
    """A greylist pre-result says 'soft reject' with score 0: that must not pass as ham."""
    post(Resp(data={"score": 0.0, "action": "soft reject", "symbols": {"GREYLIST": {"score": 0}},
                    "messages": {"smtp_message": "Try again later"}}))
    raw = make_msg("Hi")
    with pytest.raises(agent.TransientError, match="Try again later"):
        agent.check_rspamd(raw, message_from_bytes(raw))


def test_rspamd_config_disables_greylisting():
    from conftest import ROOT
    conf = (ROOT / "rspamd" / "local.d" / "greylist.conf").read_text()
    assert "enabled = false;" in conf


@pytest.mark.parametrize("response,expected", [
    (Resp(200, {"success": True}), "learned"),
    (Resp(208, {"error": "<x> has been already learned as spam, ignore it"}), "already learned"),
    (Resp(404, {"error": "<x> has been already learned as spam"}), "already learned"),
    (Resp(400, {"error": "Message is too short"}), "skipped (400: Message is too short)"),
    (Resp(400, None, text="plain error"), "skipped (400: plain error)"),
])
def test_learn_results(agent, post, response, expected):
    post(response)
    assert agent.learn_rspamd(b"raw", "spam") == expected


@pytest.mark.parametrize("failure", [Resp(401, {"error": "Unauthorized"}), Resp(403, {"error": "no"}),
                                     Resp(503, {"error": "busy"}), requests.Timeout("slow")])
def test_learn_failures_are_transient(agent, post, failure):
    post(failure)
    with pytest.raises(agent.TransientError):
        agent.learn_rspamd(b"raw", "spam")


def test_learn_sends_enable_password(load_agent, monkeypatch):
    agent = load_agent(RSPAMD_ENABLE_PASSWORD="s3cret", RSPAMD_CONTROLLER_URL="http://rspamd.test:11334")
    seen = {}
    monkeypatch.setattr(agent.requests, "post",
                        lambda url, **kw: seen.update(url=url, **kw) or Resp(200, {"success": True}))
    agent.learn_rspamd(b"raw", "ham")
    assert seen["url"] == "http://rspamd.test:11334/learnham"
    assert seen["headers"] == {"Password": "s3cret"}
