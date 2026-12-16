#!/usr/bin/env python3
"""Tests for the Wright OSS v5.0 UDS/IPC latency benchmark harness."""

import json
import socket
import struct
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import wright_oss_bench as wob  # noqa: E402

TOKEN_SENTINEL = "wright-session-token-7f3c9e-DO-NOT-LEAK"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _write_token(sock_path: Path, token: str, mode: int = 0o600) -> Path:
    token_path = Path(str(sock_path) + ".token")
    token_path.write_text(token + "\n", encoding="utf-8")
    token_path.chmod(mode)
    return token_path


class _MockKerneld:
    """Local Unix domain socket server speaking the exact 4-byte BE frame protocol."""

    def __init__(self, sock_path: Path, token: str) -> None:
        self.sock_path = sock_path
        self.token = token
        self.methods = []
        self.frame_headers_ok = True
        self.errors = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def __enter__(self):
        self._thread.start()
        deadline = time.monotonic() + 5.0
        while not self.sock_path.exists():
            if time.monotonic() > deadline:
                raise RuntimeError("mock server socket did not appear")
            time.sleep(0.005)
        return self

    def __exit__(self, *exc_info):
        self._stop.set()
        self._thread.join(timeout=5.0)

    def _serve(self) -> None:
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            server.bind(str(self.sock_path))
            server.listen(16)
            server.settimeout(0.1)
            while not self._stop.is_set():
                try:
                    conn, _ = server.accept()
                except socket.timeout:
                    continue
                with conn:
                    try:
                        self._handle(conn)
                    except Exception as exc:  # noqa: BLE001 - recorded for the test
                        self.errors.append(repr(exc))
        finally:
            server.close()

    def _handle(self, conn: socket.socket) -> None:
        header = self._read_exact(conn, 4)
        (length,) = struct.unpack(">I", header)
        payload = self._read_exact(conn, length) if length else b""
        if length != len(payload):
            self.frame_headers_ok = False
        request = wob.decode_raw(payload)
        method = request.get("method")
        if request.get("session_token") != self.token:
            self.errors.append("session token mismatch")
        self.methods.append(method)
        response = wob.MsgMap([
            ("ok", True),
            ("status", "ok"),
            ("version", "4.0.0"),
            ("echo_method", method),
        ])
        conn.sendall(wob.encode_frame(response))

    @staticmethod
    def _read_exact(conn: socket.socket, count: int) -> bytes:
        chunks = []
        remaining = count
        while remaining:
            chunk = conn.recv(remaining)
            if not chunk:
                raise ConnectionError("client closed early")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)


# ---------------------------------------------------------------------------
# MessagePack wire subset
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("value", [None, True, False])
def test_wire_roundtrip_nil_and_bools(value):
    assert wob.decode_raw(wob.encode_raw(value)) == value


@pytest.mark.parametrize(
    "value",
    [
        0,
        1,
        127,
        128,
        255,
        256,
        65535,
        65536,
        2**32 - 1,
        2**32,
        2**63,
        2**64 - 1,
        -1,
        -32,
        -33,
        -128,
        -129,
        -32768,
        -32769,
        -(2**31),
        -(2**31) - 1,
        -(2**63),
    ],
)
def test_wire_roundtrip_integers(value):
    assert wob.decode_raw(wob.encode_raw(value)) == value


@pytest.mark.parametrize("length", [0, 1, 31, 32, 255, 256, 65535, 65536])
def test_wire_roundtrip_str_boundaries(length):
    value = "w" * length
    assert wob.decode_raw(wob.encode_raw(value)) == value


@pytest.mark.parametrize("length", [0, 1, 255, 256, 65535, 65536])
def test_wire_roundtrip_bin_boundaries(length):
    value = bytes(index % 251 for index in range(length))
    assert wob.decode_raw(wob.encode_raw(value)) == value


def test_wire_roundtrip_containers_preserve_order_and_duplicates():
    value = wob.MsgMap([
        ("b", [1, "2", None, False, wob.MsgMap([("nested", True)])]),
        ("a", bytes([0, 1, 2])),
        ("b", -7),
    ])
    decoded = wob.decode_raw(wob.encode_raw(value))
    assert decoded == value
    assert decoded.keys() == ["b", "a", "b"]
    assert decoded.get("b") == [1, "2", None, False, wob.MsgMap([("nested", True)])]


def test_frame_header_is_4byte_big_endian():
    payload = wob.encode_raw({"hello": "world"})
    framed = wob.encode_frame({"hello": "world"})
    assert framed[:4] == struct.pack(">I", len(payload))
    assert framed[4:] == payload
    assert wob.decode_frame(framed) == {"hello": "world"}


@pytest.mark.parametrize(
    "payload",
    [
        b"\xc1",
        b"\xca\x00\x00\x00\x00",
        b"\xcb" + b"\x00" * 8,
        b"\xd4\x01\x00",
        b"\xc7\x01\x00\x00",
    ],
)
def test_decode_raw_rejects_unsupported_tags(payload):
    with pytest.raises(wob.WireError) as info:
        wob.decode_raw(payload)
    assert info.value.kind == "unsupported_tag"


def test_decode_raw_rejects_invalid_utf8():
    with pytest.raises(wob.WireError) as info:
        wob.decode_raw(b"\xa1\xff")
    assert info.value.kind == "invalid_utf8"


def test_decode_raw_rejects_truncated_payload():
    with pytest.raises(wob.WireError) as info:
        wob.decode_raw(b"\xc4\x05ab")
    assert info.value.kind == "truncated"


def test_decode_raw_rejects_trailing_bytes():
    with pytest.raises(wob.WireError) as info:
        wob.decode_raw(b"\xc0\xc0")
    assert info.value.kind == "trailing_bytes"


def test_decode_raw_rejects_excessive_nesting():
    nested = b"\x91" * (wob.MAX_MSGPACK_DEPTH + 2) + b"\xc0"
    with pytest.raises(wob.WireError) as info:
        wob.decode_raw(nested)
    assert info.value.kind == "max_depth_exceeded"
    shallow = b"\x91" * (wob.MAX_MSGPACK_DEPTH - 1) + b"\xc0"
    assert isinstance(wob.decode_raw(shallow), list)


def test_decode_frame_rejects_truncated_stream():
    with pytest.raises(wob.WireError) as info:
        wob.decode_frame(b"\x00\x00")
    assert info.value.kind == "truncated"
    framed = wob.encode_frame("abc")
    with pytest.raises(wob.WireError) as info:
        wob.decode_frame(framed[:-1])
    assert info.value.kind == "truncated"


def test_decode_frame_rejects_oversized_declared_length():
    header = struct.pack(">I", wob.MAX_FRAME_BYTES + 1)
    with pytest.raises(wob.WireError) as info:
        wob.decode_frame(header + b"\xc0")
    assert info.value.kind == "frame_too_large"


def test_encode_rejects_unsupported_python_type():
    with pytest.raises(wob.WireError) as info:
        wob.encode_raw(object())
    assert info.value.kind == "unsupported_type"


def test_recv_frame_fails_closed_on_bad_tag():
    left, right = socket.socketpair()
    try:
        right.sendall(struct.pack(">I", 1) + b"\xc1")
        with pytest.raises(wob.WireError) as info:
            wob.recv_frame(left)
        assert info.value.kind == "unsupported_tag"
    finally:
        left.close()
        right.close()


def test_recv_frame_rejects_oversized_declared_length():
    left, right = socket.socketpair()
    try:
        right.sendall(struct.pack(">I", wob.MAX_FRAME_BYTES + 1))
        with pytest.raises(wob.WireError) as info:
            wob.recv_frame(left)
        assert info.value.kind == "frame_too_large"
    finally:
        left.close()
        right.close()


# ---------------------------------------------------------------------------
# Kahan statistics and exact percentiles
# ---------------------------------------------------------------------------


def test_kahan_sum_beats_naive_on_cancellation():
    values = [1e16] + [1.0] * 10000 + [-1e16] + [1.0] * 10000
    assert wob.kahan_sum(values) == 20000.0
    assert wob.naive_sum(values) == 10000.0
    assert wob.kahan_mean([0.1, 0.2, 0.3]) == pytest.approx(0.2)


def test_kahan_mean_rejects_empty_sequence():
    with pytest.raises(ValueError):
        wob.kahan_mean([])


def test_exact_percentile_known_values():
    values = [40.0, 10.0, 30.0, 20.0]
    assert wob.exact_percentile(values, 0) == 10.0
    assert wob.exact_percentile(values, 50) == 25.0
    assert wob.exact_percentile(values, 100) == 40.0
    assert wob.exact_percentile(values, 95) == pytest.approx(38.5)
    assert wob.exact_percentile([7.5], 99) == 7.5


def test_exact_percentile_rejects_out_of_range():
    with pytest.raises(ValueError):
        wob.exact_percentile([1.0], 101)


def test_latency_summary_orders_percentiles():
    summary = wob.summarize_ns([3_000, 1_000, 2_000, 4_000, 5_000])
    assert summary.samples == 5
    assert summary.min_us == 1.0
    assert summary.max_us == 5.0
    assert summary.mean_us == 3.0
    assert summary.p50_us == 3.0
    assert summary.p50_us <= summary.p95_us <= summary.p99_us <= summary.max_us
    assert summary.to_dict()["samples"] == 5


def test_summarize_ns_rejects_empty():
    with pytest.raises(ValueError):
        wob.summarize_ns([])


# ---------------------------------------------------------------------------
# Session token handling (never leaks the token value)
# ---------------------------------------------------------------------------


def test_token_file_requires_private_permissions(tmp_path):
    sock_path = tmp_path / "s.sock"
    token_path = _write_token(sock_path, "secret-token", mode=0o644)
    with pytest.raises(wob.TokenError):
        wob.read_session_token(sock_path)
    token_path.chmod(0o600)
    assert wob.read_session_token(sock_path) == "secret-token"


def test_token_file_rejects_symlink(tmp_path):
    real = tmp_path / "real.token"
    real.write_text("secret-token", encoding="utf-8")
    real.chmod(0o600)
    sock_path = tmp_path / "s.sock"
    Path(str(sock_path) + ".token").symlink_to(real)
    with pytest.raises(wob.TokenError):
        wob.read_session_token(sock_path)


def test_token_file_missing(tmp_path):
    with pytest.raises(wob.TokenError):
        wob.read_session_token(tmp_path / "absent.sock")


# ---------------------------------------------------------------------------
# Live UDS mode against a mock wright-kerneld
# ---------------------------------------------------------------------------


def test_mock_uds_framing_latency_and_token_never_leaks(tmp_path, capsys):
    sock_path = tmp_path / "s.sock"
    _write_token(sock_path, TOKEN_SENTINEL)
    with _MockKerneld(sock_path, TOKEN_SENTINEL) as server:
        report = wob.run_uds_bench(sock_path, iterations=3)
        text = wob.format_report_text(report)
        repeated = wob.run_uds_bench(sock_path, iterations=3)
        rc = wob.main(["--uds-socket", str(sock_path), "--iterations", "2", "--json"])
        json_out = capsys.readouterr().out

    assert rc == 0
    assert server.errors == []
    assert server.frame_headers_ok
    assert server.methods.count("ping") == 8
    assert set(server.methods) == set(wob.UDS_METHODS)

    blob = json.dumps(report) + text + json_out + json.dumps(repeated)
    assert TOKEN_SENTINEL not in blob

    parsed = json.loads(json_out)
    assert parsed["mode"] == "uds"
    assert parsed["responses_ok"] == 2 * len(wob.UDS_METHODS)
    assert parsed["responses_failed"] == 0
    assert len(parsed["bench_sha256"]) == 64
    for method in wob.UDS_METHODS:
        summary = parsed["per_method_us"][method]
        assert summary["samples"] == 2
        assert summary["p50_us"] > 0
        assert summary["min_us"] <= summary["p50_us"] <= summary["max_us"]
    assert report["bench_sha256"] == repeated["bench_sha256"]


def test_uds_bench_reports_missing_socket(tmp_path):
    with pytest.raises(wob.TransportError):
        wob.run_uds_bench(tmp_path / "absent.sock", iterations=1)


def test_uds_bench_rejects_non_socket(tmp_path):
    regular = tmp_path / "not-a.sock"
    regular.write_text("x", encoding="utf-8")
    with pytest.raises(wob.TransportError):
        wob.run_uds_bench(regular, iterations=1)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def test_self_bench_json_smoke(capsys):
    rc = wob.main(["--self-bench", "--json", "--iterations", "3"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["mode"] == "self-bench"
    assert payload["wire_roundtrip_ok"] is True
    assert payload["kahan_precision"]["ok"] is True
    assert payload["wire_roundtrip_us"]["samples"] == 3
    assert len(payload["bench_sha256"]) == 64


def test_self_bench_receipt_is_deterministic():
    first = wob.run_self_bench(iterations=3)
    second = wob.run_self_bench(iterations=3)
    assert first["bench_sha256"] == second["bench_sha256"]


def test_cli_requires_a_mode():
    with pytest.raises(SystemExit) as info:
        wob.main([])
    assert info.value.code == 2


def test_cli_rejects_both_modes():
    with pytest.raises(SystemExit) as info:
        wob.main(["--self-bench", "--uds-socket"])
    assert info.value.code == 2


def test_cli_rejects_out_of_range_iterations():
    with pytest.raises(SystemExit) as info:
        wob.main(["--self-bench", "--iterations", "0"])
    assert info.value.code == 2
