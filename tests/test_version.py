"""Version string: set at build time (APP_VERSION from GitVersion), shown in the
dashboard header and the agent startup log."""
import logging
import os
import pathlib
import re

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent


def test_version_defaults_to_dev(agent, load_web):
    web_mod, _ = load_web()
    assert agent.__version__ == web_mod.__version__ == "dev"


def test_version_from_build(load_agent, load_web):
    agent = load_agent(APP_VERSION="1.1.0-alpha.8")
    web_mod, client = load_web()
    assert agent.__version__ == web_mod.__version__ == "1.1.0-alpha.8"
    assert '<span class="ver">v1.1.0-alpha.8</span>' in client.get("/").text


@pytest.mark.parametrize("dockerfile", ["agent/Dockerfile", "web/Dockerfile"])
def test_images_take_version_build_arg(dockerfile):
    text = (ROOT / dockerfile).read_text()
    assert "ARG APP_VERSION=dev" in text and "ENV APP_VERSION=$APP_VERSION" in text
    compose = (ROOT / "docker-compose.yml").read_text()
    assert compose.count("APP_VERSION: ${APP_VERSION:-dev}") == 2


def test_gitversion_labels():
    cfg = (ROOT / "GitVersion.yml").read_text()
    labels = dict(re.findall(r"^  (\w+):\n    label: (\S+)", cfg, re.M))
    assert labels == {"develop": "alpha", "feature": "alpha.{BranchName}", "release": "beta", "hotfix": "beta"}
    assert os.access(ROOT / "version.sh", os.X_OK) and os.access(ROOT / "deploy.sh", os.X_OK)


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
