import json

from sshhoneypot.report import load_events, md_cell, render_markdown, summarize


def attempt(ip, user, password, ts="2026-01-01T10:00:00.000+00:00"):
    return {"event": "auth_attempt", "ts": ts, "src_ip": ip, "method": "password",
            "username": user, "password": password}


EVENTS = [
    {"event": "connection_open", "ts": "2026-01-01T10:00:00.000+00:00", "src_ip": "1.1.1.1"},
    {"event": "client_info", "src_ip": "1.1.1.1", "client_version": "SSH-2.0-libssh2_1.9", "hassh": "a" * 32},
    attempt("1.1.1.1", "root", "123456"),
    attempt("1.1.1.1", "root", "123456"),
    attempt("1.1.1.1", "admin", "admin", ts="2026-01-01T11:00:00.000+00:00"),
    {"event": "connection_close", "src_ip": "1.1.1.1", "auth_attempts": 3},
    {"event": "connection_open", "ts": "2026-01-01T12:00:00.000+00:00", "src_ip": "2.2.2.2"},
    {"event": "connection_close", "src_ip": "2.2.2.2", "auth_attempts": 0},
    {"event": "connection_rejected", "src_ip": "3.3.3.3", "reason": "max_connections_per_ip"},
    {"event": "auth_attempt", "src_ip": "2.2.2.2", "method": "publickey", "username": "git",
     "key_fingerprint": "SHA256:abc", "ts": "2026-01-01T12:00:01.000+00:00"},
]


def test_summary_counts():
    s = summarize(EVENTS, min_attempts=3)
    assert s["connections"] == 2
    assert s["unique_ips"] == 2
    assert s["auth_attempts"] == {"total": 4, "by_method": {"password": 3, "publickey": 1}}
    assert s["silent_connections"] == 1
    assert s["rejected"] == {"total": 1, "by_reason": {"max_connections_per_ip": 1}}


def test_rankings():
    s = summarize(EVENTS)
    assert s["top_usernames"][0] == ["root", 2]
    assert s["top_passwords"][0] == ["123456", 2]
    assert s["top_credentials"][0] == {"username": "root", "password": "123456", "count": 2}
    assert s["top_hassh"][0]["client_versions"] == ["SSH-2.0-libssh2_1.9"]
    assert s["top_key_fingerprints"] == [["SHA256:abc", 1]]


def test_brute_force_threshold():
    assert [r["ip"] for r in summarize(EVENTS, min_attempts=3)["brute_force_ips"]] == ["1.1.1.1"]
    assert summarize(EVENTS, min_attempts=4)["brute_force_ips"] == []


def test_hourly_buckets_and_period():
    s = summarize(EVENTS)
    assert s["attempts_per_hour"]["2026-01-01T10"] == 2
    assert s["attempts_per_hour"]["2026-01-01T11"] == 1
    assert s["period"]["first"].startswith("2026-01-01T10:00:00")


def test_empty_input_does_not_crash():
    s = summarize([])
    assert s["connections"] == 0
    assert "No data" in render_markdown(s)


def test_load_events_skips_malformed_lines(tmp_path):
    path = tmp_path / "e.jsonl"
    path.write_text(json.dumps({"event": "x"}) + "\nnot json\n\n[1,2]\n" + '{"event": "y"')
    events, skipped = load_events([str(path)])
    assert [e["event"] for e in events] == ["x"]
    assert skipped == 3  # garbage line, non-object, truncated last line


def test_markdown_cells_are_literal_code_spans():
    assert md_cell("<script>") == "`<script>`"  # code span: rendered literally, not as HTML
    assert md_cell("[x](http://evil)") == "`[x](http://evil)`"


def test_markdown_cells_cannot_break_tables():
    assert md_cell("a|b") == "`a\\|b`"
    assert "\n" not in md_cell("line1\nline2")
    assert md_cell("line1\nline2") == "`line1\\x0aline2`"
    assert md_cell("") == "*(empty)*"


def test_markdown_cells_survive_backticks_in_the_value():
    cell = md_cell("a`b``c")
    assert cell == "```a`b``c```"  # fence longer than the longest backtick run
    assert md_cell("`x`") == "`` `x` ``"
    report = render_markdown(summarize([attempt("1.1.1.1", "root", "pa|ss<b>")]))
    assert "`pa\\|ss<b>`" in report
