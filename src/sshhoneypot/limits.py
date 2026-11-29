"""Connection limits.

A honeypot is deliberately reachable by anyone, so it must not be possible to
exhaust its memory or file descriptors by opening many connections.
"""

from __future__ import annotations

from collections import Counter
from typing import Optional


class ConnectionLimiter:
    """Cap concurrent connections in total and per source IP."""

    def __init__(self, max_total: int, max_per_ip: int):
        self.max_total = max_total
        self.max_per_ip = max_per_ip
        self._total = 0
        self._per_ip: Counter = Counter()

    @property
    def total(self) -> int:
        return self._total

    def try_acquire(self, ip: str) -> Optional[str]:
        """Admit a connection (returns None) or return the rejection reason."""
        if self._total >= self.max_total:
            return "max_connections"
        if self._per_ip[ip] >= self.max_per_ip:
            return "max_connections_per_ip"
        self._total += 1
        self._per_ip[ip] += 1
        return None

    def release(self, ip: str) -> None:
        if self._per_ip[ip] > 0:
            self._per_ip[ip] -= 1
            if self._per_ip[ip] == 0:
                del self._per_ip[ip]
            self._total -= 1
