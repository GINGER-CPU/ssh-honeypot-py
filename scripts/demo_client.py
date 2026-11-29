"""Generate a few failed logins against a LOCAL honeypot, to try the tooling.

Run the honeypot first (``ssh-honeypot --host 127.0.0.1 --log-file events.jsonl``)
then::

    python scripts/demo_client.py            # talks to 127.0.0.1:2222
    ssh-honeypot-report events.jsonl

Only point this at a machine you own.
"""

import asyncio
import sys

import asyncssh

CREDENTIALS = [
    ("root", "123456"),
    ("root", "password"),
    ("admin", "admin"),
    ("ubuntu", "ubuntu"),
    ("root", "123456"),
]


async def main(host: str, port: int) -> None:
    for username, password in CREDENTIALS:
        try:
            await asyncssh.connect(host, port, username=username, password=password, known_hosts=None)
        except asyncssh.PermissionDenied:
            print(f"rejected as expected: {username}:{password}")


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    asyncio.run(main(target, int(sys.argv[2]) if len(sys.argv) > 2 else 2222))
