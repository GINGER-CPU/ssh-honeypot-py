"""The honeypot server itself, built on asyncssh.

It speaks real SSH (key exchange, host key, authentication) but *never* grants
access: every password and public key is rejected. What it captures is who
connected, what client software they run, and which credentials they tried.
"""

from __future__ import annotations

import asyncio
import os
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import asyncssh

from .events import EventLogger
from .hassh import hassh_from_kexinit
from .limits import ConnectionLimiter


@dataclass(frozen=True)
class ServerConfig:
    host: str = "0.0.0.0"
    port: int = 2222
    host_key: Path = Path("host_key")
    max_connections: int = 200
    max_per_ip: int = 5
    login_timeout: float = 20.0
    max_lifetime: float = 60.0
    max_auth_attempts: int = 6
    server_version: str = "OpenSSH_8.9p1 Ubuntu-3ubuntu0.13"


def load_or_create_host_key(path: Path) -> asyncssh.SSHKey:
    """Load the ED25519 host key, creating it (mode 0600) on first run.

    The key is persisted so the fingerprint stays stable across restarts. A
    changing fingerprint is a tell-tale sign of a honeypot to attackers that
    remember hosts.
    """
    path = Path(path)
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        key = asyncssh.generate_private_key("ssh-ed25519")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(key.export_private_key())
    return asyncssh.read_private_key(path)


class HoneypotServer(asyncssh.SSHServer):
    """One instance per TCP connection."""

    def __init__(self, cfg: ServerConfig, limiter: ConnectionLimiter, events: EventLogger):
        self._cfg = cfg
        self._limiter = limiter
        self._events = events
        self._conn: Optional[asyncssh.SSHServerConnection] = None
        self._admitted = False
        self._timer: Optional[asyncio.TimerHandle] = None
        self._attempts = 0
        self._client_info_logged = False
        self._started = time.monotonic()
        self._session_id = uuid.uuid4().hex[:12]
        self._src_ip = "?"
        self._src_port = -1
        self._dst_port = -1

    # -- helpers ---------------------------------------------------------

    def _emit(self, event: str, **fields) -> None:
        self._events.emit(
            event,
            session=self._session_id,
            src_ip=self._src_ip,
            src_port=self._src_port,
            dst_port=self._dst_port,
            **fields,
        )

    def _client_version(self) -> str:
        return str(self._conn.get_extra_info("client_version", "")) if self._conn else ""

    def _log_client_info(self) -> None:
        """Log the client's software and HASSH fingerprint (once per connection)."""
        if self._client_info_logged:
            return
        self._client_info_logged = True
        fields = {"client_version": self._client_version()}
        # asyncssh keeps the raw client KEXINIT in a private attribute. If a
        # future asyncssh drops it, we lose the fingerprint but keep working.
        raw = getattr(self._conn, "_client_kexinit", b"")
        result = hassh_from_kexinit(raw) if raw else None
        if result:
            # Only the hash is logged: the full algorithm string is ~1 KB per
            # connection and the hash is what threat-intel feeds index on.
            fields["hassh"] = result[0]
        self._emit("client_info", **fields)

    def _record_attempt(self, method: str, username: str, **details) -> None:
        self._attempts += 1
        self._emit(
            "auth_attempt",
            method=method,
            username=username,
            attempt=self._attempts,
            **details,
        )
        if self._attempts >= self._cfg.max_auth_attempts and self._conn is not None:
            asyncio.get_running_loop().call_soon(self._disconnect_too_many)

    def _disconnect_too_many(self) -> None:
        if self._conn is not None:
            self._conn.disconnect(
                asyncssh.DISC_NO_MORE_AUTH_METHODS_AVAILABLE,
                "Too many authentication failures",
            )

    def _on_lifetime_exceeded(self) -> None:
        self._emit("connection_timeout", reason="max_lifetime")
        if self._conn is not None:
            self._conn.abort()

    # -- asyncssh.SSHServer callbacks ------------------------------------

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        self._conn = conn
        peer = conn.get_extra_info("peername") or ("?", -1)
        sock = conn.get_extra_info("sockname") or ("?", -1)
        self._src_ip, self._src_port = str(peer[0]), int(peer[1])
        self._dst_port = int(sock[1])

        reason = self._limiter.try_acquire(self._src_ip)
        if reason:
            self._emit("connection_rejected", reason=reason)
            conn.abort()
            return

        self._admitted = True
        self._emit("connection_open")
        self._timer = asyncio.get_running_loop().call_later(
            self._cfg.max_lifetime, self._on_lifetime_exceeded
        )

    def connection_lost(self, exc: Optional[Exception]) -> None:
        if self._timer is not None:
            self._timer.cancel()
        if not self._admitted:
            return
        self._limiter.release(self._src_ip)
        fields = {
            "duration_s": round(time.monotonic() - self._started, 3),
            "auth_attempts": self._attempts,
            "client_version": self._client_version(),
        }
        if exc is not None:
            fields["error"] = str(exc)
        self._emit("connection_close", **fields)

    def begin_auth(self, username: str) -> bool:
        self._log_client_info()
        return True  # authentication is required (and will always fail)

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        self._record_attempt("password", username, password=password)
        return False

    def public_key_auth_supported(self) -> bool:
        return True

    def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
        self._record_attempt(
            "publickey",
            username,
            key_type=key.algorithm.decode("ascii", errors="replace"),
            key_fingerprint=key.get_fingerprint(),
        )
        return False


async def start_server(cfg: ServerConfig, events: EventLogger) -> asyncssh.SSHAcceptor:
    """Start listening and return the asyncssh server object."""
    host_key = load_or_create_host_key(cfg.host_key)
    limiter = ConnectionLimiter(cfg.max_connections, cfg.max_per_ip)
    server = await asyncssh.create_server(
        lambda: HoneypotServer(cfg, limiter, events),
        cfg.host,
        cfg.port,
        server_host_keys=[host_key],
        server_version=cfg.server_version,
        login_timeout=cfg.login_timeout,
    )
    events.emit(
        "server_start",
        listen=f"{cfg.host}:{server.get_port()}",
        banner=f"SSH-2.0-{cfg.server_version}",
        host_key_fingerprint=host_key.get_fingerprint(),
        max_connections=cfg.max_connections,
        max_per_ip=cfg.max_per_ip,
    )
    return server
