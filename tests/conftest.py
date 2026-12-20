"""Shared fixtures.

agent/main.py and web/app.py read their configuration from the environment
at import time, so every test loads a fresh copy of the module with its own
environment and its own SQLite file.
"""
from __future__ import annotations

import importlib.util
import itertools
import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from fake_imap import FakeServer  # noqa: E402

_counter = itertools.count()

AGENT_ENV = {
    "IMAP_HOST": "imap.test",
    "IMAP_PORT": "993",
    "IMAP_USER": "user@test.local",
    "IMAP_PASSWORD": "pass",
    "IMAP_INBOX_FOLDER": "INBOX",
    "IMAP_SPAM_FOLDER": "spam",
    "ACCOUNT_NAME": "test",
    "DRY_RUN": "false",
    "SPAM_THRESHOLD": "8.0",
    "HAM_THRESHOLD": "2.0",
    "INITIAL_SCAN_DAYS": "1",
    "RSPAMD_PASS_IP": "false",
    "TRUSTED_RELAYS": "",
    "LEARN_ENABLED": "false",
    "RSPAMD_ENABLE_PASSWORD": "",
}
# Anything else the modules read that might leak in from the caller's shell.
_CLEAR = ("LEARN_SPAM_FOLDER", "LEARN_HAM_FOLDER", "POLL_INTERVAL", "DOCKER_API_URL", "GEOIP_DB", "APP_VERSION")


def load_module(path: pathlib.Path, name: str):
    spec = importlib.util.spec_from_file_location(f"{name}_{next(_counter)}", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def db_path(tmp_path):
    return str(tmp_path / "mail_filter.db")


@pytest.fixture
def load_agent(monkeypatch, db_path):
    """load_agent(**env) -> a freshly imported agent module with its DB initialised.

    A value of None unsets that variable."""
    def load(init: bool = True, **env):
        for key in _CLEAR:
            monkeypatch.delenv(key, raising=False)
        for key, value in {**AGENT_ENV, "DB_PATH": db_path, **env}.items():
            if value is None:       # None: the variable is not set at all
                monkeypatch.delenv(key, raising=False)
            else:
                monkeypatch.setenv(key, str(value))
        mod = load_module(ROOT / "agent" / "main.py", "agent_main")
        if init:
            mod.init_db()
        return mod
    return load


@pytest.fixture
def agent(load_agent):
    return load_agent()


@pytest.fixture
def imap(monkeypatch):
    """An in-memory IMAP server; imaplib.IMAP4_SSL connects to it."""
    server = FakeServer()
    import imaplib
    monkeypatch.setattr(imaplib, "IMAP4_SSL", server.connect)
    return server


class Scores(dict):
    """{subject: score} for the fake rspamd check; .calls lists checked subjects."""
    def __init__(self):
        super().__init__()
        self.calls: list[str] = []


@pytest.fixture
def scorer(monkeypatch):
    """scorer(agent) replaces that agent's rspamd check and returns its Scores:
    each message scores what Scores maps its Subject to (unknown: 0)."""
    def install(mod) -> Scores:
        scores = Scores()

        def check(raw_eml, msg):
            subject = mod._decode_hdr(msg.get("Subject"))
            scores.calls.append(subject)
            score = scores.get(subject, 0.0)
            return {"score": score, "action": "no action",
                    "symbols": {"TEST_SCORE": score}, "options": {}}

        monkeypatch.setattr(mod, "check_rspamd", check)
        return scores
    return install


RSPAMD_STAT = {
    "scanned": 42, "learned": 3, "uptime": 3700, "version": "3.10.0",
    "actions": {"reject": 15, "add header": 6},
    "statfiles": [
        {"symbol": "BAYES_SPAM", "class": "spam", "revision": 3, "classifier": {"min_learns": 200}},
        {"symbol": "BAYES_HAM", "class": "ham", "revision": 0, "classifier": {"min_learns": 200}},
    ],
}


@pytest.fixture
def load_web(monkeypatch, db_path, tmp_path):
    """load_web(**env) -> (module, TestClient) of a fresh dashboard on the test DB."""
    from fastapi.testclient import TestClient

    def load(**env):
        values = {"DB_PATH": db_path, "LISTS_DIR": str(tmp_path / "lists"), "DASHBOARD_USER": "admin",
                  "DASHBOARD_PASSWORD": "secret", "DOCKER_API_URL": "", "RSPAMD_PASSWORD": "",
                  "GEOIP_DB": str(tmp_path / "missing.mmdb"), **env}
        for key, value in values.items():
            monkeypatch.setenv(key, str(value))
        mod = load_module(ROOT / "web" / "app.py", "web_app")
        monkeypatch.setattr(mod, "get_rspamd_stat", lambda: RSPAMD_STAT)
        client = TestClient(mod.app, base_url="http://dash.test")
        client.auth = ("admin", "secret")
        return mod, client
    return load


@pytest.fixture
def web(agent, load_web):
    """Dashboard on a DB whose schema the agent created."""
    return load_web()


# Header the dashboard's own JavaScript sends with every change.
DASH = {"X-Dashboard": "1"}
