#!/usr/bin/env python3
"""Wright OSS v5.0 UDS/IPC and ecosystem latency benchmark harness.

Stdlib-only (no third-party packages). Two clean benchmark modes:

* ``--self-bench`` -- offline/deterministic. Benchmarks the local MessagePack
  encode/decode round-trip, BLAKE2b/SHA-256 framing throughput and a Kahan
  compensated-summation precision check. Needs zero sockets and zero token
  files.
* ``--uds-socket [PATH]`` -- optional live mode against ``wright-kerneld``
  (default ``/run/user/<uid>/wright-oss-v5.sock``). Sends bounded read-only
  Tier-0 RPCs (``ping``, ``probe_airgap``, ``oss_sys_telemetry_snapshot``) and
  summarizes p50/p95/p99 microseconds over ``--iterations`` (default 20).

The wire codec mirrors ``wright_kerneld::wire`` exactly: a MessagePack subset
(Nil, Bool, Int, Uint, Str, Bin, Array, Map) framed with a 4-byte big-endian
payload length, a 16 MiB frame cap and a 64-level nesting cap.

Session token handling: the token is read in memory only from
``<socket>.token`` (regular file, owned by the caller, mode 0600), is never
logged, never printed and never written into the JSON report. The report only
contains the socket path, method names, outcome counters and latency
statistics.

``bench_sha256`` is a deterministic receipt over the benchmark configuration
and deterministic observations (fixture hash, iteration count, outcome
counters). Wall-clock latency samples are deliberately excluded from the
receipt because they are inherently non-deterministic; the raw sample
multiset is attested separately by ``samples_sha256`` in live mode.

Exit codes: 0 success, 2 usage, 3 session token error, 4 transport error,
5 wire protocol error.
"""

import argparse
import hashlib
import json
import os
import socket
import struct
import time
from dataclasses import dataclass
from pathlib import Path

MAX_FRAME_BYTES = 16 * 1024 * 1024
MAX_MSGPACK_DEPTH = 64

TOOL_NAME = "wright_oss_bench"
TOOL_VERSION = "5.0.0"

DEFAULT_SOCKET = f"/run/user/{os.getuid()}/wright-oss-v5.sock"

UDS_METHODS = ("ping", "probe_airgap", "oss_sys_telemetry_snapshot")

_S_IFMT = 0o170000
_S_IFREG = 0o100000
_S_IFSOCK = 0o140000

_KAHAN_HALF = 10000


# ---------------------------------------------------------------------------
# MessagePack wire subset (mirror of wright_kerneld::wire)
# ---------------------------------------------------------------------------


class WireError(Exception):
    """Fail-closed wire framing error mirroring wright_kerneld::wire."""

    def __init__(self, kind: str, detail: str = "") -> None:
        self.kind = kind
        self.detail = detail
        super().__init__(f"{kind}: {detail}" if detail else kind)


class MsgMap:
    """Ordered MessagePack map preserving duplicate keys.

    Mirrors the Rust ``MsgValue::Map(Vec<(MsgValue, MsgValue)>)`` shape: entry
    order and duplicate keys survive a round-trip (a plain ``dict`` would
    collapse them).
    """

    __slots__ = ("entries",)

    def __init__(self, entries=()) -> None:
        self.entries = [(key, value) for key, value in entries]

    def get(self, key, default=None):
        for entry_key, value in self.entries:
            if entry_key == key:
                return value
        return default

    def keys(self) -> list:
        return [key for key, _ in self.entries]

    def __len__(self) -> int:
        return len(self.entries)

    def __iter__(self):
        return iter(self.entries)

    def __eq__(self, other):
        if isinstance(other, MsgMap):
            return self.entries == other.entries
        if isinstance(other, dict):
            return dict(self.entries) == other
        return NotImplemented

    __hash__ = None

    def __repr__(self) -> str:
        inner = ", ".join(f"{key!r}: {value!r}" for key, value in self.entries)
        return f"MsgMap({{{inner}}})"


def _encode_uint(value: int, out: bytearray) -> None:
    if value <= 0x7F:
        out.append(value)
    elif value <= 0xFF:
        out.append(0xCC)
        out.append(value)
    elif value <= 0xFFFF:
        out.append(0xCD)
        out += value.to_bytes(2, "big")
    elif value <= 0xFFFFFFFF:
        out.append(0xCE)
        out += value.to_bytes(4, "big")
    else:
        out.append(0xCF)
        out += value.to_bytes(8, "big")


def _encode_neg_int(value: int, out: bytearray) -> None:
    if value >= -32:
        out.append(value & 0xFF)
    elif value >= -0x80:
        out.append(0xD0)
        out += value.to_bytes(1, "big", signed=True)
    elif value >= -0x8000:
        out.append(0xD1)
        out += value.to_bytes(2, "big", signed=True)
    elif value >= -0x80000000:
        out.append(0xD2)
        out += value.to_bytes(4, "big", signed=True)
    else:
        out.append(0xD3)
        out += value.to_bytes(8, "big", signed=True)


def _encode_value(value, out: bytearray, depth: int) -> None:
    if depth > MAX_MSGPACK_DEPTH:
        raise WireError(
            "max_depth_exceeded", f"nesting depth exceeds {MAX_MSGPACK_DEPTH}"
        )
    if value is None:
        out.append(0xC0)
    elif value is True:
        out.append(0xC3)
    elif value is False:
        out.append(0xC2)
    elif isinstance(value, int):
        if value >= 0:
            _encode_uint(value, out)
        else:
            _encode_neg_int(value, out)
    elif isinstance(value, str):
        raw = value.encode("utf-8")
        length = len(raw)
        if length <= 31:
            out.append(0xA0 | length)
        elif length <= 0xFF:
            out.append(0xD9)
            out.append(length)
        elif length <= 0xFFFF:
            out.append(0xDA)
            out += length.to_bytes(2, "big")
        else:
            out.append(0xDB)
            out += length.to_bytes(4, "big")
        out += raw
    elif isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        length = len(raw)
        if length <= 0xFF:
            out.append(0xC4)
            out.append(length)
        elif length <= 0xFFFF:
            out.append(0xC5)
            out += length.to_bytes(2, "big")
        else:
            out.append(0xC6)
            out += length.to_bytes(4, "big")
        out += raw
    elif isinstance(value, (list, tuple)):
        length = len(value)
        if length <= 15:
            out.append(0x90 | length)
        elif length <= 0xFFFF:
            out.append(0xDC)
            out += length.to_bytes(2, "big")
        else:
            out.append(0xDD)
            out += length.to_bytes(4, "big")
        for item in value:
            _encode_value(item, out, depth + 1)
    elif isinstance(value, (MsgMap, dict)):
        entries = (
            value.entries if isinstance(value, MsgMap) else list(value.items())
        )
        length = len(entries)
        if length <= 15:
            out.append(0x80 | length)
        elif length <= 0xFFFF:
            out.append(0xDE)
            out += length.to_bytes(2, "big")
        else:
            out.append(0xDF)
            out += length.to_bytes(4, "big")
        for key, item in entries:
            _encode_value(key, out, depth + 1)
            _encode_value(item, out, depth + 1)
    else:
        raise WireError(
            "unsupported_type", f"cannot encode {type(value).__name__}"
        )


def encode_raw(value) -> bytes:
    out = bytearray()
    _encode_value(value, out, 0)
    if len(out) > MAX_FRAME_BYTES:
        raise WireError(
            "frame_too_large", f"payload exceeds {MAX_FRAME_BYTES} bytes"
        )
    return bytes(out)


def encode_frame(value) -> bytes:
    """4-byte big-endian length prefix followed by the MessagePack payload."""
    payload = encode_raw(value)
    return struct.pack(">I", len(payload)) + payload


class _Reader:
    __slots__ = ("buf", "pos")

    def __init__(self, buf: bytes) -> None:
        self.buf = buf
        self.pos = 0

    def take(self, count: int) -> bytes:
        end = self.pos + count
        if end > len(self.buf):
            raise WireError(
                "truncated", f"need {count} bytes at offset {self.pos}"
            )
        chunk = self.buf[self.pos:end]
        self.pos = end
        return chunk


def _decode_str(reader: _Reader, length: int) -> str:
    raw = reader.take(length)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise WireError(
            "invalid_utf8", "invalid UTF-8 string in messagepack"
        ) from None


def _decode_array(reader: _Reader, count: int, depth: int) -> list:
    if depth > MAX_MSGPACK_DEPTH:
        raise WireError(
            "max_depth_exceeded",
            f"messagepack nesting depth exceeds {MAX_MSGPACK_DEPTH}",
        )
    return [_decode_value(reader, depth) for _ in range(count)]


def _decode_map(reader: _Reader, count: int, depth: int) -> MsgMap:
    if depth > MAX_MSGPACK_DEPTH:
        raise WireError(
            "max_depth_exceeded",
            f"messagepack nesting depth exceeds {MAX_MSGPACK_DEPTH}",
        )
    entries = []
    for _ in range(count):
        key = _decode_value(reader, depth)
        entries.append((key, _decode_value(reader, depth)))
    return MsgMap(entries)


def _decode_value(reader: _Reader, depth: int):
    if depth > MAX_MSGPACK_DEPTH:
        raise WireError(
            "max_depth_exceeded",
            f"messagepack nesting depth exceeds {MAX_MSGPACK_DEPTH}",
        )
    tag = reader.take(1)[0]
    if tag <= 0x7F:
        return tag
    if tag >= 0xE0:
        return tag - 0x100
    if tag <= 0x8F:
        return _decode_map(reader, tag & 0x0F, depth + 1)
    if tag <= 0x9F:
        return _decode_array(reader, tag & 0x0F, depth + 1)
    if tag <= 0xBF:
        return _decode_str(reader, tag & 0x1F)
    if tag == 0xC0:
        return None
    if tag == 0xC2:
        return False
    if tag == 0xC3:
        return True
    if tag == 0xC4:
        return bytes(reader.take(reader.take(1)[0]))
    if tag == 0xC5:
        return bytes(reader.take(int.from_bytes(reader.take(2), "big")))
    if tag == 0xC6:
        return bytes(reader.take(int.from_bytes(reader.take(4), "big")))
    if tag == 0xCC:
        return reader.take(1)[0]
    if tag == 0xCD:
        return int.from_bytes(reader.take(2), "big")
    if tag == 0xCE:
        return int.from_bytes(reader.take(4), "big")
    if tag == 0xCF:
        return int.from_bytes(reader.take(8), "big")
    if tag == 0xD0:
        return int.from_bytes(reader.take(1), "big", signed=True)
    if tag == 0xD1:
        return int.from_bytes(reader.take(2), "big", signed=True)
    if tag == 0xD2:
        return int.from_bytes(reader.take(4), "big", signed=True)
    if tag == 0xD3:
        return int.from_bytes(reader.take(8), "big", signed=True)
    if tag == 0xD9:
        return _decode_str(reader, reader.take(1)[0])
    if tag == 0xDA:
        return _decode_str(reader, int.from_bytes(reader.take(2), "big"))
    if tag == 0xDB:
        return _decode_str(reader, int.from_bytes(reader.take(4), "big"))
    if tag == 0xDC:
        return _decode_array(
            reader, int.from_bytes(reader.take(2), "big"), depth + 1
        )
    if tag == 0xDD:
        return _decode_array(
            reader, int.from_bytes(reader.take(4), "big"), depth + 1
        )
    if tag == 0xDE:
        return _decode_map(
            reader, int.from_bytes(reader.take(2), "big"), depth + 1
        )
    if tag == 0xDF:
        return _decode_map(
            reader, int.from_bytes(reader.take(4), "big"), depth + 1
        )
    raise WireError(
        "unsupported_tag", f"unsupported messagepack tag: 0x{tag:02x}"
    )


def decode_raw(payload: bytes):
    if len(payload) > MAX_FRAME_BYTES:
        raise WireError(
            "frame_too_large", f"payload exceeds {MAX_FRAME_BYTES} bytes"
        )
    reader = _Reader(payload)
    value = _decode_value(reader, 0)
    if reader.pos != len(payload):
        raise WireError(
            "trailing_bytes",
            f"{len(payload) - reader.pos} trailing bytes after root value",
        )
    return value


def decode_frame(framed: bytes):
    """Decode one length-prefixed frame (stream semantics: later bytes are ignored)."""
    if len(framed) < 4:
        raise WireError("truncated", "frame shorter than 4-byte length prefix")
    (length,) = struct.unpack(">I", framed[:4])
    if length > MAX_FRAME_BYTES:
        raise WireError(
            "frame_too_large",
            f"declared payload exceeds {MAX_FRAME_BYTES} bytes",
        )
    if len(framed) < 4 + length:
        raise WireError(
            "truncated",
            f"frame declares {length} bytes, only {len(framed) - 4} available",
        )
    return decode_raw(framed[4:4 + length])


def recv_exact(sock: socket.socket, count: int) -> bytes:
    chunks = []
    remaining = count
    while remaining:
        chunk = sock.recv(remaining)
        if not chunk:
            raise WireError(
                "truncated",
                f"connection closed with {remaining} of {count} bytes pending",
            )
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def recv_frame(sock: socket.socket):
    header = recv_exact(sock, 4)
    (length,) = struct.unpack(">I", header)
    if length > MAX_FRAME_BYTES:
        raise WireError(
            "frame_too_large",
            f"declared payload exceeds {MAX_FRAME_BYTES} bytes",
        )
    return decode_raw(recv_exact(sock, length))


def send_frame(sock: socket.socket, value) -> None:
    sock.sendall(encode_frame(value))


# ---------------------------------------------------------------------------
# Kahan compensated statistics and exact percentiles
# ---------------------------------------------------------------------------


def kahan_sum(values) -> float:
    """Compensated (Kahan) summation on f64."""
    total = 0.0
    compensation = 0.0
    for value in values:
        y = float(value) - compensation
        t = total + y
        compensation = (t - total) - y
        total = t
    return total


def naive_sum(values) -> float:
    """Plain left-to-right f64 summation used only as a precision reference."""
    total = 0.0
    for value in values:
        total += value
    return total


def kahan_mean(values) -> float:
    materialized = [float(value) for value in values]
    if not materialized:
        raise ValueError("mean of empty sequence")
    return kahan_sum(materialized) / len(materialized)


def exact_percentile(values, percentile: float) -> float:
    """Exact percentile with linear interpolation (no histogram approximation)."""
    if not 0.0 <= percentile <= 100.0:
        raise ValueError(f"percentile must be within [0, 100], got {percentile}")
    ordered = sorted(float(value) for value in values)
    if not ordered:
        raise ValueError("percentile of empty sequence")
    if len(ordered) == 1:
        return ordered[0]
    rank = (len(ordered) - 1) * (percentile / 100.0)
    lower = int(rank)
    upper = min(lower + 1, len(ordered) - 1)
    fraction = rank - lower
    return ordered[lower] + (ordered[upper] - ordered[lower]) * fraction


@dataclass(frozen=True)
class LatencySummary:
    samples: int
    min_us: float
    max_us: float
    mean_us: float
    p50_us: float
    p95_us: float
    p99_us: float

    def to_dict(self) -> dict:
        return {
            "samples": self.samples,
            "min_us": round(self.min_us, 3),
            "max_us": round(self.max_us, 3),
            "mean_us": round(self.mean_us, 3),
            "p50_us": round(self.p50_us, 3),
            "p95_us": round(self.p95_us, 3),
            "p99_us": round(self.p99_us, 3),
        }


def summarize_ns(samples_ns) -> LatencySummary:
    values = [int(sample) for sample in samples_ns]
    if not values:
        raise ValueError("cannot summarize zero samples")
    micros = [value / 1000.0 for value in values]
    return LatencySummary(
        samples=len(values),
        min_us=min(values) / 1000.0,
        max_us=max(values) / 1000.0,
        mean_us=kahan_mean(micros),
        p50_us=exact_percentile(micros, 50.0),
        p95_us=exact_percentile(micros, 95.0),
        p99_us=exact_percentile(micros, 99.0),
    )


# ---------------------------------------------------------------------------
# Deterministic receipt
# ---------------------------------------------------------------------------


def _canonical_json(payload) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def _deterministic_receipt(report: dict) -> dict:
    if report.get("mode") == "self-bench":
        return {
            "tool": report["tool"],
            "version": report["version"],
            "mode": "self-bench",
            "iterations": report["iterations"],
            "fixture_bytes": report["fixture_bytes"],
            "fixture_sha256": report["fixture_sha256"],
            "roundtrip_ok": report["wire_roundtrip_ok"],
            "kahan_ok": report["kahan_precision"]["ok"],
        }
    return {
        "tool": report["tool"],
        "version": report["version"],
        "mode": "uds",
        "iterations": report["iterations"],
        "methods": list(report["methods"]),
        "responses_ok": report["responses_ok"],
        "responses_failed": report["responses_failed"],
    }


def compute_bench_sha256(report: dict) -> str:
    return hashlib.sha256(_canonical_json(_deterministic_receipt(report))).hexdigest()


def _samples_sha256(samples_ns) -> str:
    payload = ",".join(str(int(sample)) for sample in sorted(samples_ns))
    return hashlib.sha256(payload.encode("ascii")).hexdigest()


# ---------------------------------------------------------------------------
# Self-bench (offline, deterministic)
# ---------------------------------------------------------------------------


def build_self_bench_fixture() -> MsgMap:
    """Representative value covering every wire type and integer width."""
    return MsgMap([
        ("nil", None),
        ("true", True),
        ("false", False),
        ("uint_fix", 42),
        ("uint_u8", 200),
        ("uint_u16", 60000),
        ("uint_u32", 4_000_000_000),
        ("uint_u64", 2**63 + 5),
        ("int_fixneg", -17),
        ("int_i8", -120),
        ("int_i16", -30000),
        ("int_i32", -2_000_000_000),
        ("int_i64", -(2**62)),
        ("str_short", "wright-oss"),
        ("str_medium", "w" * 200),
        ("bin", bytes(range(64))),
        ("array", [1, "two", None, True, [3, 4]]),
        ("nested", MsgMap([
            ("ok", True),
            ("version", "4.0.0"),
            ("indexed_tools", 239),
        ])),
    ])


def _mib_per_s(total_bytes: int, elapsed_ns: int) -> float:
    if elapsed_ns <= 0:
        return 0.0
    return total_bytes / (elapsed_ns / 1e9) / (1024 * 1024)


def run_self_bench(iterations: int = 20) -> dict:
    if iterations < 1:
        raise ValueError("iterations must be >= 1")
    fixture = build_self_bench_fixture()
    framed = encode_frame(fixture)
    fixture_sha = hashlib.sha256(framed).hexdigest()

    roundtrip_ns = []
    roundtrip_ok = True
    for _ in range(iterations):
        start = time.perf_counter_ns()
        decoded = decode_frame(encode_frame(fixture))
        roundtrip_ns.append(time.perf_counter_ns() - start)
        roundtrip_ok = roundtrip_ok and decoded == fixture

    bytes_hashed = len(framed) * iterations
    start = time.perf_counter_ns()
    for _ in range(iterations):
        hashlib.blake2b(framed).digest()
    blake_ns = time.perf_counter_ns() - start
    start = time.perf_counter_ns()
    for _ in range(iterations):
        hashlib.sha256(framed).digest()
    sha_ns = time.perf_counter_ns() - start

    precision_values = (
        [1e16] + [1.0] * _KAHAN_HALF + [-1e16] + [1.0] * _KAHAN_HALF
    )
    exact = float(2 * _KAHAN_HALF)
    kahan = kahan_sum(precision_values)
    naive = naive_sum(precision_values)

    report = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "mode": "self-bench",
        "iterations": iterations,
        "fixture_bytes": len(framed),
        "fixture_sha256": fixture_sha,
        "wire_roundtrip_ok": roundtrip_ok,
        "wire_roundtrip_us": summarize_ns(roundtrip_ns).to_dict(),
        "hash_throughput": {
            "bytes_hashed": bytes_hashed,
            "blake2b_mib_s": round(_mib_per_s(bytes_hashed, blake_ns), 3),
            "sha256_mib_s": round(_mib_per_s(bytes_hashed, sha_ns), 3),
        },
        "kahan_precision": {
            "exact": exact,
            "kahan_sum": kahan,
            "naive_sum": naive,
            "ok": kahan == exact,
        },
    }
    report["bench_sha256"] = compute_bench_sha256(report)
    return report


# ---------------------------------------------------------------------------
# Live UDS mode (bounded read-only Tier-0 RPCs)
# ---------------------------------------------------------------------------


class TokenError(Exception):
    """Session token unavailable or insecure; the token value is never included."""


class TransportError(Exception):
    """Unix domain socket transport failure."""


def read_session_token(sock_path) -> str:
    """Read ``<socket>.token`` in memory only (regular file, own uid, mode 0600)."""
    token_path = Path(str(Path(sock_path)) + ".token")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        fd = os.open(token_path, flags)
    except OSError as exc:
        raise TokenError(
            f"cannot open session token file {token_path}: {exc.strerror or exc}"
        ) from None
    try:
        info = os.fstat(fd)
        if (info.st_mode & _S_IFMT) != _S_IFREG:
            raise TokenError(
                f"session token path is not a regular file: {token_path}"
            )
        if info.st_uid != os.geteuid():
            raise TokenError(f"session token file owner mismatch: {token_path}")
        if info.st_mode & 0o077:
            raise TokenError(
                f"session token permissions too open (expected 0600): {token_path}"
            )
        raw = os.read(fd, 256)
    finally:
        os.close(fd)
    try:
        token = raw.decode("utf-8").strip()
    except UnicodeDecodeError:
        raise TokenError(
            f"session token file is not valid UTF-8: {token_path}"
        ) from None
    if not token:
        raise TokenError(f"session token file is empty: {token_path}")
    return token


def build_rpc_request(method: str, session_token: str) -> MsgMap:
    """Bounded read-only Tier-0 request envelope (mirrors wright-kerneld's CLI)."""
    if method == "ping":
        entries = [("method", "ping")]
    elif method == "probe_airgap":
        entries = [
            ("method", "probe_airgap"),
            ("params", MsgMap([
                ("name_or_path", "true"),
                ("args", []),
                ("timeout_ms", 1500),
            ])),
        ]
    elif method == "oss_sys_telemetry_snapshot":
        entries = [
            ("method", "oss_sys_telemetry_snapshot"),
            ("params", MsgMap([("top_n", 8)])),
        ]
    else:
        raise ValueError(f"unsupported RPC method: {method}")
    entries.append(("session_token", session_token))
    return MsgMap(entries)


def call_uds_method(
    sock_path, method: str, session_token: str, timeout_s: float = 5.0
) -> tuple:
    """One RPC round-trip; returns (latency_ns, ok). Opens one connection per call."""
    framed = encode_frame(build_rpc_request(method, session_token))
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    start = time.perf_counter_ns()
    try:
        client.settimeout(timeout_s)
        client.connect(str(sock_path))
        client.sendall(framed)
        response = recv_frame(client)
    finally:
        client.close()
    elapsed_ns = time.perf_counter_ns() - start
    ok = isinstance(response, MsgMap) and response.get("ok") is True
    return elapsed_ns, ok


def _require_socket(sock_path: Path) -> None:
    try:
        info = os.stat(sock_path)
    except OSError as exc:
        raise TransportError(
            f"wright-kerneld socket unavailable at {sock_path}: "
            f"{exc.strerror or exc}"
        ) from None
    if (info.st_mode & _S_IFMT) != _S_IFSOCK:
        raise TransportError(f"path is not a unix domain socket: {sock_path}")


def run_uds_bench(
    sock_path=None, iterations: int = 20, session_token=None
) -> dict:
    if iterations < 1:
        raise ValueError("iterations must be >= 1")
    resolved = Path(sock_path) if sock_path else Path(DEFAULT_SOCKET)
    _require_socket(resolved)
    token = (
        session_token
        if session_token is not None
        else read_session_token(resolved)
    )

    per_method = {method: [] for method in UDS_METHODS}
    responses_ok = 0
    responses_failed = 0
    for _ in range(iterations):
        for method in UDS_METHODS:
            try:
                latency_ns, ok = call_uds_method(resolved, method, token)
            except WireError:
                raise
            except OSError as exc:
                raise TransportError(
                    f"UDS round-trip failed for method {method}: {exc}"
                ) from None
            per_method[method].append(latency_ns)
            if ok:
                responses_ok += 1
            else:
                responses_failed += 1

    all_samples = [
        sample for samples in per_method.values() for sample in samples
    ]
    report = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "mode": "uds",
        "socket": str(resolved),
        "iterations": iterations,
        "methods": list(UDS_METHODS),
        "responses_ok": responses_ok,
        "responses_failed": responses_failed,
        "overall_us": summarize_ns(all_samples).to_dict(),
        "per_method_us": {
            method: summarize_ns(samples).to_dict()
            for method, samples in per_method.items()
        },
        "samples_sha256": _samples_sha256(all_samples),
    }
    report["bench_sha256"] = compute_bench_sha256(report)
    return report


# ---------------------------------------------------------------------------
# Reporting and CLI
# ---------------------------------------------------------------------------


def format_summary_line(label: str, summary: dict) -> str:
    return (
        f"{label:<26} n={summary['samples']:<4} "
        f"p50={summary['p50_us']:>10.3f}us p95={summary['p95_us']:>10.3f}us "
        f"p99={summary['p99_us']:>10.3f}us min={summary['min_us']:>10.3f}us "
        f"max={summary['max_us']:>10.3f}us mean={summary['mean_us']:>10.3f}us"
    )


def format_report_text(report: dict) -> str:
    lines = [f"{report['tool']} {report['version']} - {report['mode']}"]
    if report["mode"] == "self-bench":
        lines.append(
            f"iterations: {report['iterations']}  "
            f"fixture: {report['fixture_bytes']} bytes  "
            f"sha256: {report['fixture_sha256']}"
        )
        lines.append(
            format_summary_line("wire round-trip", report["wire_roundtrip_us"])
        )
        throughput = report["hash_throughput"]
        lines.append(
            f"hash throughput: blake2b={throughput['blake2b_mib_s']:.2f} MiB/s "
            f"sha256={throughput['sha256_mib_s']:.2f} MiB/s "
            f"over {throughput['bytes_hashed']} bytes"
        )
        precision = report["kahan_precision"]
        lines.append(
            f"kahan precision: ok={precision['ok']} "
            f"kahan={precision['kahan_sum']!r} "
            f"naive={precision['naive_sum']!r} "
            f"exact={precision['exact']!r}"
        )
    else:
        lines.append(f"socket: {report['socket']}")
        calls = report["iterations"] * len(report["methods"])
        lines.append(
            f"iterations: {report['iterations']} ({calls} calls)  "
            f"ok={report['responses_ok']} failed={report['responses_failed']}"
        )
        for method in report["methods"]:
            lines.append(
                format_summary_line(method, report["per_method_us"][method])
            )
        lines.append(format_summary_line("overall", report["overall_us"]))
    lines.append(f"bench_sha256: {report['bench_sha256']}")
    return "\n".join(lines)


def _eprint(message: str) -> None:
    os.write(2, (message + "\n").encode("utf-8", "replace"))


def _bounded_iterations(raw: str) -> int:
    try:
        value = int(raw)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid integer: {raw!r}") from None
    if not 1 <= value <= 10000:
        raise argparse.ArgumentTypeError("iterations must be within 1..10000")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wright_oss_bench",
        description=(
            "Wright OSS v5.0 UDS/IPC and ecosystem latency benchmark harness."
        ),
        epilog=(
            "exit codes: 0 success, 2 usage, 3 session token error, "
            "4 transport error, 5 wire protocol error"
        ),
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--self-bench",
        action="store_true",
        help=(
            "offline deterministic codec/hash/Kahan benchmark "
            "(no socket, no token)"
        ),
    )
    mode.add_argument(
        "--uds-socket",
        nargs="?",
        const=DEFAULT_SOCKET,
        default=None,
        metavar="PATH",
        help=f"live wright-kerneld UDS benchmark (default: {DEFAULT_SOCKET})",
    )
    parser.add_argument(
        "--iterations",
        type=_bounded_iterations,
        default=20,
        help="iterations per benchmark target (default: 20)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit the machine-readable JSON report",
    )
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.self_bench:
            report = run_self_bench(args.iterations)
        else:
            report = run_uds_bench(args.uds_socket, args.iterations)
    except TokenError as exc:
        _eprint(f"wright_oss_bench: token error: {exc}")
        return 3
    except TransportError as exc:
        _eprint(f"wright_oss_bench: transport error: {exc}")
        return 4
    except WireError as exc:
        _eprint(f"wright_oss_bench: wire protocol error: {exc}")
        return 5
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(format_report_text(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
