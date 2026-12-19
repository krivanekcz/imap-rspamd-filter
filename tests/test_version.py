"""Version string: the same in both apps, shown in the dashboard header and the agent startup log."""
import logging
import re

import pytest


def test_versions_match(agent, load_web):
    web_mod, _ = load_web()
    assert re.fullmatch(r"\d+\.\d+\.\d+", agent.__version__)
    assert web_mod.__version__ == agent.__version__


def test_dashboard_header_shows_version(web):
    mod, client = web
    page = client.get("/").text
    assert f'<span class="ver">v{mod.__version__}</span>' in page.split("</header>")[0]


class _Stop(Exception):
    pass


def test_agent_startup_log_shows_version(agent, monkeypatch, caplog):
    # One pass through the loop: the first sleep between cycles ends main().
    monkeypatch.setattr(agent, "run_cycle", lambda: None)
    monkeypatch.setattr(agent, "process_move_requests", lambda: None)
    monkeypatch.setattr(agent, "process_learn_requests", lambda: None)
    monkeypatch.setattr(agent.time, "sleep", lambda _s: (_ for _ in ()).throw(_Stop()))
    monkeypatch.setattr(agent, "POLL_INTERVAL", 1)
    caplog.set_level(logging.INFO, logger="imap-agent")
    with pytest.raises(_Stop):
        agent.main()
    started = [r.getMessage() for r in caplog.records if r.getMessage().startswith("Started imap-agent")]
    assert started and started[0].startswith(f"Started imap-agent v{agent.__version__} (")
