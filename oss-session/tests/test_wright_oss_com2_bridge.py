"""Unit and live tests for the WOSB v1 COM2 bridge (wright_oss_com2_bridge.py).

Covers official BLAKE3 vector parity on every backend, the WOSB1 request and
response codecs, MAC tamper rejection, replay protection, the strict air-gap
default, the sovereignty payload screen (NIM :8030, decoy honeypots,
konektika.db writes, rm -rf) and a real bidirectional exchange over
socket.socketpair().
"""

from __future__ import annotations

import json
import socket
import sqlite3
import threading
from pathlib import Path

import pytest

import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import wright_oss_com2_bridge as bridge  # noqa: E402

BLAKE3_EMPTY = "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
BLAKE3_ABC = "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
BLAKE3_PATTERN_1024 = (
    "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"
)


def pattern(n: int) -> bytes:
    return bytes(i % 251 for i in range(n))


def make_config(tmp_path: Path, **overrides) -> bridge.BridgeConfig:
    defaults = dict(
        tensa_status_path=tmp_path / "tensa-status.json",
        countersign_db_path=tmp_path / "countersign.db",
        konektika_db_path=tmp_path / "konektika.db",
    )
    defaults.update(overrides)
    return bridge.BridgeConfig(**defaults)


def write_countersign_db(path: Path) -> None:
    connection = sqlite3.connect(path)
    connection.execute(
        "CREATE TABLE entries (id INTEGER PRIMARY KEY, kind TEXT, claimant TEXT,"
        " verdict TEXT, ts REAL)"
    )
    connection.execute(
        "INSERT INTO entries (kind, claimant, verdict, ts)"
        " VALUES ('verdict', 'konektika', 'countersign', 1.5)"
    )
    connection.commit()
    connection.close()


def write_konektika_db(path: Path) -> None:
    connection = sqlite3.connect(path)
    connection.execute(
        "CREATE TABLE developmental_stage (id INTEGER PRIMARY KEY, current_stage INTEGER,"
        " stage_name TEXT, operations INTEGER, metadata TEXT)"
    )
    connection.execute(
        "INSERT INTO developmental_stage (current_stage, stage_name, operations, metadata)"
        ' VALUES (12, \'Late Young Adult\', 127974, \'{"memories": 53280}\')'
    )
    connection.commit()
    connection.close()


def exchange(host: bridge.WosbHost, seq: int, op: str, payload: bytes = b"",
             flags: int = 0) -> bridge.Response:
    reply = host.handle_line(bridge.encode_request(seq, op, payload, flags))
    assert reply is not None
    return bridge.decode_response(reply)


# ---------------------------------------------------------------------------
# BLAKE3 official vector parity
# ---------------------------------------------------------------------------


def test_blake3_official_vector_empty() -> None:
    assert bridge.blake3_bytes(b"").hex() == BLAKE3_EMPTY
    assert bridge.pure_blake3(b"").hex() == BLAKE3_EMPTY


def test_blake3_official_vector_abc() -> None:
    assert bridge.blake3_bytes(b"abc").hex() == BLAKE3_ABC
    assert bridge.pure_blake3(b"abc").hex() == BLAKE3_ABC


def test_blake3_official_vector_pattern_1024() -> None:
    data = pattern(1024)
    assert bridge.blake3_bytes(data).hex() == BLAKE3_PATTERN_1024
    assert bridge.pure_blake3(data).hex() == BLAKE3_PATTERN_1024


@pytest.mark.parametrize("length", [0, 1, 63, 64, 65, 1023, 1024, 1025, 2048, 2049])
def test_blake3_pure_matches_selected_backend(length: int) -> None:
    data = pattern(length)
    assert bridge.pure_blake3(data) == bridge.blake3_bytes(data)


def test_blake3_backend_selftest_clean() -> None:
    assert bridge.selftest_backend() == []


# ---------------------------------------------------------------------------
# WOSB1 codec
# ---------------------------------------------------------------------------


def test_request_roundtrip_with_binary_payload() -> None:
    payload = b"hello world\x00\xff-with spaces%and%percent"
    frame = bridge.encode_request(7, "PING", payload, flags=bridge.FLAG_DRYRUN)
    assert frame.endswith(b"\n")
    request = bridge.decode_request(frame)
    assert request.seq == 7
    assert request.op == "PING"
    assert request.flags == bridge.FLAG_DRYRUN
    assert request.payload == payload


def test_response_roundtrip() -> None:
    frame = bridge.encode_response(9, bridge.STATUS_OK, bridge.ENGINE_HOST, b'{"a":1}')
    response = bridge.decode_response(frame)
    assert response.seq == 9
    assert response.status == bridge.STATUS_OK
    assert response.engine == bridge.ENGINE_HOST
    assert response.payload == b'{"a":1}'


def test_empty_payload_uses_dash_sentinel() -> None:
    frame = bridge.encode_request(1, "PING")
    assert b" - " in frame
    assert bridge.decode_request(frame).payload == b""


def test_percent_escaping_is_canonical_and_reversible() -> None:
    escaped = bridge.escape_payload(b"a b%c-d")
    assert escaped == "a%20b%25c%2Dd"
    assert bridge.unescape_payload(escaped) == b"a b%c-d"
    with pytest.raises(bridge.WosbError) as info:
        bridge.unescape_payload("bad%zz")
    assert info.value.status == bridge.STATUS_BADFRAME


def test_tampered_mac_is_rejected() -> None:
    frame = bytearray(bridge.encode_request(3, "PING", b"x"))
    mac_start = frame.rfind(b" ") + 1
    frame[mac_start] = ord("0") if frame[mac_start] != ord("0") else ord("1")
    with pytest.raises(bridge.WosbError) as info:
        bridge.decode_request(bytes(frame))
    assert info.value.status == bridge.STATUS_BADMAC


def test_tampered_payload_is_rejected() -> None:
    frame = bridge.encode_request(4, "PING", b"original")
    tampered = frame.replace(b"original", b"modified")
    with pytest.raises(bridge.WosbError) as info:
        bridge.decode_request(tampered)
    assert info.value.status == bridge.STATUS_BADMAC


def test_noncanonical_seq_is_rejected() -> None:
    prefix = "WOSB1 REQ 01 PING 00000000 -"
    frame = (prefix + " " + bridge.frame_mac(prefix) + "\n").encode("ascii")
    with pytest.raises(bridge.WosbError) as info:
        bridge.decode_request(frame)
    assert info.value.status == bridge.STATUS_BADFRAME


def test_reserved_flag_bits_are_rejected(tmp_path: Path) -> None:
    host = bridge.WosbHost(make_config(tmp_path))
    response = exchange(host, 1, "PING", b"x", flags=0x80000000)
    assert response.status == bridge.STATUS_BADFRAME


# ---------------------------------------------------------------------------
# Replay protection
# ---------------------------------------------------------------------------


def test_replay_guard_rejects_stale_and_equal_seq() -> None:
    guard = bridge.ReplayGuard()
    guard.check_and_consume(5)
    guard.check_and_consume(6)
    for stale in (6, 3, 1):
        with pytest.raises(bridge.WosbError) as info:
            guard.check_and_consume(stale)
        assert info.value.status == bridge.STATUS_REPLAY


def test_replay_rejected_end_to_end(tmp_path: Path) -> None:
    host = bridge.WosbHost(make_config(tmp_path))
    frame = bridge.encode_request(42, "PING", b"replay")
    first = bridge.decode_response(host.handle_line(frame))
    second = bridge.decode_response(host.handle_line(frame))
    assert first.status == bridge.STATUS_OK
    assert second.status == bridge.STATUS_REPLAY


# ---------------------------------------------------------------------------
# Air-gap default
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("op", ["ASK_KONEKTIKA", "BOUND_FIND"])
def test_airgap_denies_loopback_ops(tmp_path: Path, op: str) -> None:
    host = bridge.WosbHost(make_config(tmp_path))
    response = exchange(host, 1, op, b"anything")
    assert response.status == bridge.STATUS_DENIED
    assert b"airgap" in response.payload


def test_airgap_allows_local_ops(tmp_path: Path) -> None:
    (tmp_path / "tensa-status.json").write_text(
        json.dumps({"seq_no": 3, "monitors": {"guard": {"status": "Ok"}}})
    )
    write_countersign_db(tmp_path / "countersign.db")
    write_konektika_db(tmp_path / "konektika.db")
    host = bridge.WosbHost(make_config(tmp_path))

    ping = exchange(host, 1, "PING", b"local")
    assert ping.status == bridge.STATUS_OK
    assert ping.payload == b"local"

    immune = exchange(host, 2, "IMMUNE_STATUS")
    assert immune.status == bridge.STATUS_OK
    immune_doc = json.loads(immune.payload)
    assert immune_doc["tensa"]["present"] is True
    assert immune_doc["countersign"]["entries"] == 1

    telemetry = exchange(host, 3, "SEI_TELEMETRY")
    assert telemetry.status == bridge.STATUS_OK
    telemetry_doc = json.loads(telemetry.payload)
    assert telemetry_doc["developmental_stage_last"]["current_stage"] == 12

    mesh = exchange(host, 4, "MESH_STATUS")
    assert mesh.status == bridge.STATUS_OK
    assert json.loads(mesh.payload)["mode"] == "airgap"


# ---------------------------------------------------------------------------
# Sovereignty screen
# ---------------------------------------------------------------------------


def test_sovereignty_rejects_nim_proxy(tmp_path: Path) -> None:
    host = bridge.WosbHost(make_config(tmp_path))
    response = exchange(host, 1, "PING", b"forward to 127.0.0.1:8030")
    assert response.status == bridge.STATUS_DENIED
    assert b"8030" in response.payload


@pytest.mark.parametrize("port", [2222, 3307, 5433, 6380])
def test_sovereignty_rejects_honeypots(tmp_path: Path, port: int) -> None:
    assert bridge.sovereignty_violations(f"connect to :{port}".encode())
    host = bridge.WosbHost(make_config(tmp_path))
    response = exchange(host, 1, "PING", f"ssh 127.0.0.1:{port}".encode())
    assert response.status == bridge.STATUS_DENIED


def test_sovereignty_rejects_konektika_db_write(tmp_path: Path) -> None:
    assert bridge.sovereignty_violations(
        b"sqlite3 /home/x/.qwen/konektika.db 'DELETE FROM memories'"
    )
    assert bridge.sovereignty_violations(b"open konektika.db?mode=rw")
    assert not bridge.sovereignty_violations(b"open konektika.db?mode=ro")
    host = bridge.WosbHost(make_config(tmp_path))
    response = exchange(host, 1, "PING", b"UPDATE konektika.db SET x=1")
    assert response.status == bridge.STATUS_DENIED


@pytest.mark.parametrize(
    "payload",
    [b"rm -rf /", b"rm -fr /tmp/x", b"rm -r -f build", b"rm --recursive --force build"],
)
def test_sovereignty_rejects_rm_rf(tmp_path: Path, payload: bytes) -> None:
    assert "rm-rf" in bridge.sovereignty_violations(payload)
    host = bridge.WosbHost(make_config(tmp_path))
    response = exchange(host, 1, "PING", payload)
    assert response.status == bridge.STATUS_DENIED


def test_sovereignty_allows_benign_payload() -> None:
    assert bridge.sovereignty_violations(b"please summarize the telemetry counters") == []


# ---------------------------------------------------------------------------
# Live bidirectional exchange over socketpair
# ---------------------------------------------------------------------------


def test_socketpair_bidirectional_exchange(tmp_path: Path) -> None:
    host = bridge.WosbHost(make_config(tmp_path))
    host_sock, guest_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    thread = threading.Thread(target=host.serve, args=(host_sock,), daemon=True)
    thread.start()
    guest = bridge.GuestLink(guest_sock, timeout=5.0)
    try:
        for expected_seq, (op, payload) in enumerate(
            [("PING", b"hello"), ("FEED_DRYRUN", b'{"x":1}'), ("WORKFLOW_PLAN", b"goal")],
            start=1,
        ):
            response = guest.request(op, payload)
            assert response.status == bridge.STATUS_OK
            assert response.seq == expected_seq

        unknown = guest.request("NOPE", b"")
        assert unknown.status == bridge.STATUS_UNKNOWN_OP

        frame = bridge.encode_request(500, "PING", b"raw")
        guest.send_raw(frame)
        assert guest.read_response().status == bridge.STATUS_OK
        guest.send_raw(frame)
        assert guest.read_response().status == bridge.STATUS_REPLAY
    finally:
        guest_sock.close()
        thread.join(timeout=5)
        host_sock.close()
    assert not thread.is_alive()


def test_self_test_runs_clean(tmp_path: Path) -> None:
    summary = bridge.run_self_test(make_config(tmp_path))
    assert summary["ok"] is True, summary["required_failures"]
    assert summary["mode"] == "airgap"


def test_cli_self_test_json(capsys: pytest.CaptureFixture[str]) -> None:
    rc = bridge.main(["--self-test", "--json", "--airgap"])
    captured = capsys.readouterr()
    document = json.loads(captured.out)
    assert rc == 0
    assert document["ok"] is True
    assert document["schema"] == "wosb-v1"
