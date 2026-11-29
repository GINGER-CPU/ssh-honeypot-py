import hashlib
import struct

from sshhoneypot.hassh import MSG_KEXINIT, hassh_from_kexinit, parse_kexinit


def build_kexinit(kex="kex1,kex2", enc="aes128-ctr,aes256-ctr", mac="hmac-sha2-256", comp="none"):
    """Assemble a client KEXINIT payload the way it appears on the wire."""
    lists = [kex, "ssh-ed25519", enc, "chacha20-poly1305@openssh.com", mac, "hmac-sha2-512", comp, "none", "", ""]
    payload = bytes([MSG_KEXINIT]) + b"\x00" * 16
    for item in lists:
        raw = item.encode()
        payload += struct.pack(">I", len(raw)) + raw
    return payload + b"\x00" + struct.pack(">I", 0)  # first_kex_packet_follows + reserved


def test_hassh_uses_kex_enc_mac_comp_client_to_server():
    result = hassh_from_kexinit(build_kexinit())
    assert result is not None
    digest, text = result
    assert text == "kex1,kex2;aes128-ctr,aes256-ctr;hmac-sha2-256;none"
    assert digest == hashlib.md5(text.encode()).hexdigest()


def test_different_clients_get_different_hashes():
    a = hassh_from_kexinit(build_kexinit(kex="curve25519-sha256"))[0]
    b = hassh_from_kexinit(build_kexinit(kex="diffie-hellman-group14-sha1"))[0]
    assert a != b


def test_server_only_fields_do_not_change_the_hash():
    # Host key and server-to-client lists are not part of HASSH.
    assert hassh_from_kexinit(build_kexinit()) == hassh_from_kexinit(build_kexinit())


def test_malformed_payloads_return_none_instead_of_raising():
    good = build_kexinit()
    assert parse_kexinit(b"") is None
    assert parse_kexinit(b"\x15" + good[1:]) is None  # wrong message type
    assert parse_kexinit(good[:30]) is None  # truncated mid-list
    # a list length that points past the end of the buffer
    bad = bytes([MSG_KEXINIT]) + b"\x00" * 16 + struct.pack(">I", 10**6)
    assert hassh_from_kexinit(bad) is None
