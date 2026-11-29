"""Summarise honeypot logs: who attacked, with what, and which credentials.

Usage::

    ssh-honeypot-report events.jsonl [more.jsonl ...] [--top 10] [--format markdown|json]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple


def load_events(paths: Iterable[str]) -> Tuple[List[dict], int]:
    """Read JSON-lines files. Returns ``(events, skipped_line_count)``.

    Malformed lines are skipped, not fatal: a log can end mid-write when the
    process is killed, and one bad line should not hide the rest.
    """
    events: List[dict] = []
    skipped = 0
    for path in paths:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    skipped += 1
                    continue
                if isinstance(record, dict) and "event" in record:
                    events.append(record)
                else:
                    skipped += 1
    return events, skipped


def _top(counter: Counter, n: int) -> List[List[Any]]:
    return [[key, count] for key, count in counter.most_common(n)]


def summarize(events: Sequence[dict], top: int = 10, min_attempts: int = 10) -> Dict[str, Any]:
    """Aggregate events into a plain-dict summary (JSON-serialisable)."""
    opened = Counter()  # src_ip -> connections
    attempts_by_ip = Counter()
    methods = Counter()
    usernames = Counter()
    passwords = Counter()
    credentials = Counter()
    key_fingerprints = Counter()
    client_versions = Counter()
    hassh_counts = Counter()
    hassh_versions: Dict[str, Counter] = defaultdict(Counter)
    rejected = Counter()
    hourly = Counter()
    silent_connections = 0  # closed without a single login attempt
    timestamps: List[str] = []

    for ev in events:
        kind = ev.get("event")
        ts = ev.get("ts")
        if isinstance(ts, str):
            timestamps.append(ts)
        ip = ev.get("src_ip", "?")

        if kind == "connection_open":
            opened[ip] += 1
        elif kind == "connection_rejected":
            rejected[ev.get("reason", "unknown")] += 1
        elif kind == "connection_close":
            if ev.get("auth_attempts", 0) == 0:
                silent_connections += 1
        elif kind == "client_info":
            version = ev.get("client_version", "")
            client_versions[version] += 1
            if ev.get("hassh"):
                hassh_counts[ev["hassh"]] += 1
                hassh_versions[ev["hassh"]][version] += 1
        elif kind == "auth_attempt":
            attempts_by_ip[ip] += 1
            method = ev.get("method", "unknown")
            methods[method] += 1
            username = ev.get("username", "")
            usernames[username] += 1
            if isinstance(ts, str):
                hourly[ts[:13]] += 1  # "YYYY-MM-DDTHH"
            if method == "password":
                password = ev.get("password", "")
                passwords[password] += 1
                credentials[(username, password)] += 1
            elif method == "publickey":
                key_fingerprints[ev.get("key_fingerprint", "")] += 1

    timestamps.sort()
    return {
        "period": {
            "first": timestamps[0] if timestamps else None,
            "last": timestamps[-1] if timestamps else None,
        },
        "connections": sum(opened.values()),
        "unique_ips": len(opened),
        "rejected": {"total": sum(rejected.values()), "by_reason": dict(rejected)},
        "silent_connections": silent_connections,
        "auth_attempts": {"total": sum(methods.values()), "by_method": dict(methods)},
        "top_ips": [
            {"ip": ip, "connections": opened[ip], "auth_attempts": attempts_by_ip[ip]}
            for ip, _ in opened.most_common(top)
        ],
        "brute_force_ips": [
            {"ip": ip, "auth_attempts": count}
            for ip, count in attempts_by_ip.most_common()
            if count >= min_attempts
        ],
        "top_usernames": _top(usernames, top),
        "top_passwords": _top(passwords, top),
        "top_credentials": [
            {"username": u, "password": p, "count": c}
            for (u, p), c in credentials.most_common(top)
        ],
        "top_key_fingerprints": _top(key_fingerprints, top),
        "top_client_versions": _top(client_versions, top),
        "top_hassh": [
            {
                "hassh": h,
                "count": c,
                "client_versions": [v for v, _ in hassh_versions[h].most_common(3)],
            }
            for h, c in hassh_counts.most_common(top)
        ],
        "attempts_per_hour": dict(sorted(hourly.items())),
    }


# -- rendering ---------------------------------------------------------------

_BACKTICK_RUN = re.compile(r"`+")


def md_cell(value: Any) -> str:
    """Make attacker-controlled text safe inside a Markdown table cell.

    The value goes in an inline code span, which Markdown renders literally:
    a password like ``<script>`` or ``[x](http://evil)`` cannot become HTML or a
    link. Non-printable characters are shown as visible ``\\xNN`` escapes, ``|``
    is escaped so it cannot split the table, and the code fence is made longer
    than any run of backticks in the text so it cannot be closed early.
    """
    text = str(value)
    if text == "":
        return "*(empty)*"
    text = "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in text)
    text = text.replace("|", "\\|")
    longest = max((len(run) for run in _BACKTICK_RUN.findall(text)), default=0)
    fence = "`" * (longest + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{fence}{pad}{text}{pad}{fence}"


def _table(headers: Sequence[str], rows: Sequence[Sequence[Any]]) -> str:
    if not rows:
        return "_No data._\n"
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    for row in rows:
        out.append("| " + " | ".join(md_cell(c) for c in row) + " |")
    return "\n".join(out) + "\n"


def render_markdown(summary: Dict[str, Any]) -> str:
    s = summary
    parts = ["# SSH honeypot report\n"]
    period = s["period"]
    parts.append(f"**Period:** {period['first']} → {period['last']}  ")
    parts.append(f"**Connections:** {s['connections']} from {s['unique_ips']} unique IPs  ")
    parts.append(f"**Login attempts:** {s['auth_attempts']['total']} "
                 f"({', '.join(f'{k}: {v}' for k, v in s['auth_attempts']['by_method'].items()) or 'none'})  ")
    parts.append(f"**Closed without any login attempt (likely scanners):** {s['silent_connections']}  ")
    if s["rejected"]["total"]:
        reasons = ", ".join(f"{k}: {v}" for k, v in s["rejected"]["by_reason"].items())
        parts.append(f"**Rejected by limits:** {s['rejected']['total']} ({reasons})  ")
    parts.append("")

    parts.append("## Top source IPs\n")
    parts.append(_table(["IP", "Connections", "Login attempts"],
                        [[r["ip"], r["connections"], r["auth_attempts"]] for r in s["top_ips"]]))
    if s["brute_force_ips"]:
        parts.append("## Likely brute-forcers\n")
        parts.append(_table(["IP", "Login attempts"],
                            [[r["ip"], r["auth_attempts"]] for r in s["brute_force_ips"]]))
    parts.append("## Top usernames\n")
    parts.append(_table(["Username", "Attempts"], s["top_usernames"]))
    parts.append("## Top passwords\n")
    parts.append(_table(["Password", "Attempts"], s["top_passwords"]))
    parts.append("## Top credential pairs\n")
    parts.append(_table(["Username", "Password", "Attempts"],
                        [[r["username"], r["password"], r["count"]] for r in s["top_credentials"]]))
    parts.append("## Client software\n")
    parts.append(_table(["SSH version string", "Connections"], s["top_client_versions"]))
    parts.append("## Client fingerprints (HASSH)\n")
    parts.append(_table(["HASSH", "Connections", "Seen as"],
                        [[r["hassh"], r["count"], "; ".join(r["client_versions"])] for r in s["top_hassh"]]))
    if s["top_key_fingerprints"]:
        parts.append("## Public keys offered\n")
        parts.append(_table(["Key fingerprint", "Times offered"], s["top_key_fingerprints"]))
    parts.append("## Login attempts per hour (UTC)\n")
    parts.append(_table(["Hour", "Attempts"], list(s["attempts_per_hour"].items())))
    return "\n".join(parts)


# -- CLI ---------------------------------------------------------------------

def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="ssh-honeypot-report", description=__doc__.split("\n\n")[0])
    parser.add_argument("logs", nargs="+", help="JSON-lines log file(s) written by ssh-honeypot")
    parser.add_argument("--top", type=int, default=10, help="rows per ranking (default: %(default)s)")
    parser.add_argument("--min-attempts", type=int, default=10,
                        help="attempts from one IP to flag it as a brute-forcer (default: %(default)s)")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    args = parser.parse_args(argv)

    try:
        events, skipped = load_events(args.logs)
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    summary = summarize(events, top=args.top, min_attempts=args.min_attempts)
    summary["skipped_lines"] = skipped
    if args.format == "json":
        print(json.dumps(summary, indent=2))
    else:
        print(render_markdown(summary))
        if skipped:
            print(f"\n_Skipped {skipped} malformed line(s)._", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
