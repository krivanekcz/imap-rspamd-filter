"""Logs and Admin tabs, with the Docker API (docker-proxy) replaced by a fake."""
import json
import struct
import threading
import time
import urllib.parse

import pytest

from conftest import DASH

SERVICES = ["agent-seznam", "docker-proxy", "redis", "rspamd", "unbound", "web-ui"]


def frame(stream: int, text: str) -> bytes:
    data = text.encode()
    return bytes([stream, 0, 0, 0]) + struct.pack(">I", len(data)) + data


class FakeDocker:
    def __init__(self):
        self.restarts: list[str] = []
        self.done = threading.Event()
        self.logs = {
            "id-rspamd": frame(1, "2026-12-18T10:00:02.5Z rspamd ready\n")
                         + frame(2, "2026-12-18T10:00:04.000000001Z rspamd warning\n"),
            "id-agent-seznam": frame(1, "2026-12-18T10:00:03Z agent started\n"),
        }

    def __call__(self, method, path, timeout=10):
        url = urllib.parse.urlsplit(path)
        if method == "GET" and url.path == "/containers/json":
            query = urllib.parse.parse_qs(url.query)
            if "filters" in query:   # without: the dashboard checking the proxy is back
                assert json.loads(query["filters"][0]) == {"label": ["com.docker.compose.project=mailfilter"]}
            return 200, json.dumps([{
                "Id": f"id-{s}", "Names": [f"/mailfilter-{s}-1"], "State": "running", "Image": s,
                "Status": "Up 5 minutes (healthy)" if s == "rspamd" else "Up 5 minutes",
                "Labels": {"com.docker.compose.service": s, "com.docker.compose.project": "mailfilter"},
            } for s in SERVICES]).encode()
        if method == "GET" and url.path.endswith("/json"):          # the dashboard inspecting itself
            return 200, json.dumps({"Config": {"Labels": {"com.docker.compose.project": "mailfilter"}}}).encode()
        if method == "GET" and url.path.endswith("/logs"):
            return 200, self.logs.get(url.path.split("/")[2], b"")
        if method == "POST" and url.path.endswith("/restart"):
            self.restarts.append(url.path.split("/")[2].removeprefix("id-"))
            if self.restarts[-1] == "web-ui":
                self.done.set()
            return 204, b""
        raise AssertionError(f"unexpected Docker call {method} {path}")


@pytest.fixture
def docker(web, monkeypatch):
    mod, client = web
    fake = FakeDocker()
    monkeypatch.setattr(mod, "_docker", fake)
    monkeypatch.setattr(mod.time, "sleep", lambda s: None)
    return mod, client, fake


def test_containers(docker):
    _, client, _ = docker
    by_name = {c["service"]: c for c in client.get("/api/containers").json()}
    assert sorted(by_name) == SERVICES
    assert by_name["rspamd"]["health"] == "healthy" and by_name["redis"]["health"] == ""


def test_logs_merged_in_time_order(docker):
    _, client, _ = docker
    r = client.get("/api/logs").json()
    assert [(ln["c"], ln["s"], ln["t"]) for ln in r["lines"]] == [
        ("rspamd", "stdout", "rspamd ready"), ("agent-seznam", "stdout", "agent started"),
        ("rspamd", "stderr", "rspamd warning")]
    assert r["cursor"] == r["lines"][-1]["ns"] and r["errors"] == []
    # Polling with the cursor returns only newer lines.
    assert client.get(f"/api/logs?since={r['cursor']}").json()["lines"] == []


def test_restart_one(docker):
    _, client, fake = docker
    r = client.post("/api/containers/rspamd/restart", headers=DASH)
    assert r.status_code == 202 and r.json() == {"restarting": ["rspamd"]}
    for _ in range(100):
        if fake.restarts:
            break
        time.sleep(0.01)
    assert fake.restarts == ["rspamd"]


def test_restart_unknown_service(docker):
    _, client, fake = docker
    assert client.post("/api/containers/postgres/restart", headers=DASH).status_code == 404
    assert client.post("/api/containers/..%2F..%2Fimages/restart", headers=DASH).status_code == 404
    assert fake.restarts == []


def test_restart_all_order(docker):
    _, client, fake = docker
    r = client.post("/api/restart-all", headers=DASH)
    order = ["unbound", "redis", "rspamd", "agent-seznam", "docker-proxy", "web-ui"]
    assert r.json() == {"restarting": order}
    assert fake.done.wait(5)
    assert fake.restarts == order


def test_docker_not_configured(web):
    _, client = web
    r = client.get("/api/containers")
    assert r.status_code == 502 and "DOCKER_API_URL" in r.json()["detail"]
