"""Command-line entry point: ``python -m sshhoneypot`` or ``ssh-honeypot``."""

from __future__ import annotations

import argparse
import asyncio
import signal
import sys
from pathlib import Path
from typing import Optional, Sequence

from . import __version__
from .events import EventLogger
from .server import ServerConfig, start_server


def build_parser() -> argparse.ArgumentParser:
    defaults = ServerConfig()
    parser = argparse.ArgumentParser(
        prog="ssh-honeypot",
        description="Low-interaction SSH honeypot: logs connection attempts, never grants access.",
    )
    parser.add_argument("--host", default=defaults.host, help="address to bind (default: %(default)s)")
    parser.add_argument("--port", type=int, default=defaults.port, help="port to listen on (default: %(default)s)")
    parser.add_argument("--host-key", type=Path, default=defaults.host_key,
                        help="ED25519 host key file, created if missing (default: %(default)s)")
    parser.add_argument("--log-file", type=Path, default=None,
                        help="also append JSON events to this file (mode 0600)")
    parser.add_argument("--max-connections", type=int, default=defaults.max_connections,
                        help="max concurrent connections in total (default: %(default)s)")
    parser.add_argument("--max-per-ip", type=int, default=defaults.max_per_ip,
                        help="max concurrent connections per source IP (default: %(default)s)")
    parser.add_argument("--login-timeout", type=float, default=defaults.login_timeout,
                        help="seconds allowed to finish authentication (default: %(default)s)")
    parser.add_argument("--max-lifetime", type=float, default=defaults.max_lifetime,
                        help="hard cap on connection length in seconds (default: %(default)s)")
    parser.add_argument("--max-auth-attempts", type=int, default=defaults.max_auth_attempts,
                        help="disconnect after this many failed attempts (default: %(default)s)")
    parser.add_argument("--banner", default=defaults.server_version,
                        help="SSH server version string, appended to 'SSH-2.0-' (default: %(default)s)")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


async def _run(cfg: ServerConfig, log_file: Optional[Path]) -> None:
    events = EventLogger.to_stdout(path=log_file)
    server = await start_server(cfg, events)

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop.set)

    try:
        await stop.wait()
    finally:
        events.emit("server_stop")
        server.close()
        await server.wait_closed()
        events.close()


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    cfg = ServerConfig(
        host=args.host,
        port=args.port,
        host_key=args.host_key,
        max_connections=args.max_connections,
        max_per_ip=args.max_per_ip,
        login_timeout=args.login_timeout,
        max_lifetime=args.max_lifetime,
        max_auth_attempts=args.max_auth_attempts,
        server_version=args.banner,
    )
    try:
        asyncio.run(_run(cfg, args.log_file))
    except PermissionError as exc:
        print(f"error: {exc} (ports below 1024 need extra privileges; try the default 2222)", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
