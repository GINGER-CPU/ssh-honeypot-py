"""End-to-end tests against a real listening honeypot, using a real SSH client."""

import asyncio
import io
import json

import asyncssh
import pytest

from sshhoneypot.events import EventLogger
from sshhoneypot.server import ServerConfig, start_server


@pytest.fixture
async def honeypot(tmp_path):
    """Start a honeypot on a free port; yields (port, list_of_events, cfg_factory)."""
    started = []

    async def start(**overrides):
        buf = io.StringIO()
        cfg = ServerConfig(host="127.0.0.1", port=0, host_key=tmp_path / "host_key", **overrides)
        server = await start_server(cfg, EventLogger(stream=buf))
        started.append(server)

        def events():
            return [json.loads(line) for line in buf.getvalue().splitlines()]

        return server.get_port(), events

    yield start
    for server in started:
        server.close()
        await server.wait_closed()


async def settle():
    await asyncio.sleep(0.2)


async def test_password_login_is_rejected_and_credentials_are_captured(honeypot):
    port, events = await honeypot()
    with pytest.raises(asyncssh.PermissionDenied):
        await asyncssh.connect("127.0.0.1", port, username="root", password="hunter2", known_hosts=None)
    await settle()

    by_type = {e["event"]: e for e in events()}
    assert by_type["auth_attempt"]["username"] == "root"
    assert by_type["auth_attempt"]["password"] == "hunter2"
    assert by_type["auth_attempt"]["method"] == "password"
    assert by_type["client_info"]["client_version"].startswith("SSH-2.0-AsyncSSH")
    assert len(by_type["client_info"]["hassh"]) == 32
    assert by_type["connection_close"]["auth_attempts"] == 1


async def test_server_advertises_the_configured_banner(honeypot):
    port, _ = await honeypot(server_version="OpenSSH_9.6")
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    banner = await asyncio.wait_for(reader.readline(), 5)
    writer.close()
    assert banner.strip() == b"SSH-2.0-OpenSSH_9.6"


async def test_public_keys_are_logged_with_fingerprint(honeypot):
    port, events = await honeypot()
    key = asyncssh.generate_private_key("ssh-ed25519")
    with pytest.raises(asyncssh.PermissionDenied):
        await asyncssh.connect("127.0.0.1", port, username="git", client_keys=[key],
                               password=None, known_hosts=None)
    await settle()
    attempt = next(e for e in events() if e["event"] == "auth_attempt")
    assert attempt["method"] == "publickey"
    assert attempt["key_fingerprint"] == key.get_fingerprint()


async def test_disconnects_after_max_auth_attempts(honeypot):
    port, events = await honeypot(max_auth_attempts=2)
    keys = [asyncssh.generate_private_key("ssh-ed25519") for _ in range(6)]
    with pytest.raises(asyncssh.PermissionDenied):
        await asyncssh.connect("127.0.0.1", port, username="root", client_keys=keys,
                               password=None, known_hosts=None)
    await settle()
    attempts = [e for e in events() if e["event"] == "auth_attempt"]
    assert len(attempts) == 2


async def test_per_ip_limit_rejects_extra_connections(honeypot):
    port, events = await honeypot(max_per_ip=1)
    # Hold one connection open (a raw socket that just sits there).
    _, writer1 = await asyncio.open_connection("127.0.0.1", port)
    await settle()
    reader2, writer2 = await asyncio.open_connection("127.0.0.1", port)
    # The rejected connection is closed by the server without a banner.
    data = await asyncio.wait_for(reader2.read(100), 5)
    assert data == b""
    await settle()
    writer1.close()
    writer2.close()

    rejected = [e for e in events() if e["event"] == "connection_rejected"]
    assert len(rejected) == 1
    assert rejected[0]["reason"] == "max_connections_per_ip"


async def test_slot_is_freed_when_a_connection_closes(honeypot):
    port, events = await honeypot(max_per_ip=1)
    for _ in range(3):
        _, writer = await asyncio.open_connection("127.0.0.1", port)
        await settle()
        writer.close()
        await writer.wait_closed()
        await settle()
    assert not [e for e in events() if e["event"] == "connection_rejected"]


async def test_connection_is_cut_at_max_lifetime(honeypot):
    port, events = await honeypot(max_lifetime=0.3)
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    await asyncio.wait_for(reader.read(), 5)  # server aborts, read hits EOF
    writer.close()
    await settle()
    assert any(e["event"] == "connection_timeout" for e in events())


async def test_host_key_is_stable_across_restarts(tmp_path):
    fingerprints = []
    for _ in range(2):
        buf = io.StringIO()
        cfg = ServerConfig(host="127.0.0.1", port=0, host_key=tmp_path / "hk")
        server = await start_server(cfg, EventLogger(stream=buf))
        fingerprints.append(json.loads(buf.getvalue().splitlines()[0])["host_key_fingerprint"])
        server.close()
        await server.wait_closed()
    assert fingerprints[0] == fingerprints[1]
    assert oct((tmp_path / "hk").stat().st_mode & 0o777) == "0o600"
