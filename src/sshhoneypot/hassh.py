"""HASSH client fingerprinting.

HASSH (created by Salesforce) is an MD5 over the algorithms an SSH client
offers in its ``SSH_MSG_KEXINIT`` packet. The same tool or library tends to
offer the same lists, so the hash identifies the attacker's software even when
the version string is spoofed.

    hassh = md5("kex_algs;encryption_c2s;mac_c2s;compression_c2s")

See https://github.com/salesforce/hassh
"""

from __future__ import annotations

import hashlib
import struct
from typing import Optional, Tuple

MSG_KEXINIT = 20
_COOKIE_LEN = 16
_NAME_LISTS = 10  # kex, host key, enc c2s/s2c, mac c2s/s2c, comp c2s/s2c, lang c2s/s2c


def parse_kexinit(payload: bytes) -> Optional[list]:
    """Return the ten name-lists of a KEXINIT payload, or None if malformed."""
    if len(payload) < 1 + _COOKIE_LEN or payload[0] != MSG_KEXINIT:
        return None
    pos = 1 + _COOKIE_LEN
    lists = []
    for _ in range(_NAME_LISTS):
        if pos + 4 > len(payload):
            return None
        (length,) = struct.unpack_from(">I", payload, pos)
        pos += 4
        if pos + length > len(payload):
            return None
        lists.append(payload[pos : pos + length].decode("ascii", errors="replace"))
        pos += length
    return lists


def hassh_from_kexinit(payload: bytes) -> Optional[Tuple[str, str]]:
    """Return ``(hassh, hassh_string)`` for a client KEXINIT payload."""
    lists = parse_kexinit(payload)
    if lists is None:
        return None
    kex, enc_c2s, mac_c2s, comp_c2s = lists[0], lists[2], lists[4], lists[6]
    hassh_string = ";".join((kex, enc_c2s, mac_c2s, comp_c2s))
    return hashlib.md5(hassh_string.encode("ascii")).hexdigest(), hassh_string
