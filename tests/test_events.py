import io
import json
import stat

from sshhoneypot.events import MAX_FIELD_LEN, EventLogger, sanitize


def test_sanitize_truncates_and_marks_dropped_chars():
    result = sanitize("A" * (MAX_FIELD_LEN + 10))
    assert result.startswith("A" * MAX_FIELD_LEN)
    assert result.endswith("...[+10 chars]")


def test_sanitize_decodes_bytes_with_replacement():
    assert sanitize(b"ok\xff") == "ok�"


def test_sanitize_leaves_non_strings_alone():
    assert sanitize(42) == 42
    assert sanitize(None) is None


def test_log_injection_cannot_forge_a_second_event():
    buf = io.StringIO()
    logger = EventLogger(stream=buf)
    logger.emit(
        "auth_attempt",
        username="root\n" + json.dumps({"event": "server_stop"}),
        password="x\r\ny",
    )
    lines = buf.getvalue().splitlines()
    assert len(lines) == 1
    record = json.loads(lines[0])
    assert record["event"] == "auth_attempt"
    assert "\n" in record["username"]  # preserved as data, not as a line break


def test_every_line_is_valid_json_with_timestamp_and_event():
    buf = io.StringIO()
    logger = EventLogger(stream=buf)
    logger.emit("a", n=1)
    logger.emit("b", text="ünïcode ✓")
    for line in buf.getvalue().splitlines():
        record = json.loads(line)
        assert {"ts", "event"} <= record.keys()


def test_log_file_is_owner_only(tmp_path):
    path = tmp_path / "logs" / "events.jsonl"
    logger = EventLogger(path=path)
    logger.emit("x")
    logger.close()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert json.loads(path.read_text())["event"] == "x"
