#!/usr/bin/env python3
"""WOSB v1 COM2 sovereign bridge: host-side reference implementation.

The Wright OSS Sovereignty Bridge (WOSB) carries short, framed ASCII
exchanges between the Wright OSS guest (COM2, I/O port ``0x2F8``,
115200 8N1) and the PolyARCH host over a QEMU chardev Unix domain socket.
This module is the reference host implementation and the executable
contract for the guest C driver.

Wire grammar (canonical ASCII, LF-terminated)::

    WOSB1 REQ <seq> <op> <flags_hex> <payload_escaped> <blake3_16hex>
    WOSB1 RSP <seq> <status> <engine> <payload_escaped> <blake3_16hex>

* ``seq``: decimal uint32, 1..4294967295, strictly increasing per
  connection (replay protection).
* ``op``: uppercase operation token (see ``OPS``).
* ``flags_hex``: exactly 8 lowercase hex digits.
* ``payload_escaped``: percent-encoded ASCII; ``-`` means empty payload.
* ``blake3_16hex``: the first 16 lowercase hex characters (8 bytes) of
  BLAKE3 over the frame prefix, i.e. every byte before the final space
  and the MAC field.

Sovereignty model
-----------------
* The default mode is a strict air gap: zero TCP sockets are created.
* ``--allow-loopback`` enables only the Konektika SEI gateway
  (``127.0.0.1:8767``) and BOUND (``127.0.0.1:8792`` with
  ``approve_cloud=false``); every other endpoint stays unreachable.
* NIM ``:8030``, the decoy honeypots (``:2222``, ``:3307``, ``:5433``,
  ``:6380``), writes to ``konektika.db`` and ``rm -rf`` payloads are
  rejected by the sovereignty screen before dispatch.

BLAKE3 backends, in preference order: the ``blake3`` Python module,
``libblake3`` through ctypes, and a pure Python reference implementation.
Every backend is validated against official BLAKE3 vectors.

Operator: M. Host: PolyARCH.
"""

from __future__ import annotations

import argparse
import ctypes
import ctypes.util
import hmac
import json
import os
import re
import socket
import sqlite3
import struct
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

# ---------------------------------------------------------------------------
# Frozen WOSB v1 constants
# ---------------------------------------------------------------------------

WOSB_VERSION = "WOSB1"

COM2_IO_PORT = 0x2F8
COM2_BAUD = 115200

MAC_HEX_CHARS = 16
MAX_FRAME_BYTES = 8192
MAX_PAYLOAD_BYTES = 2048
MAX_BACKEND_BYTES = 65536
DEFAULT_HTTP_TIMEOUT = 5.0

LOOPBACK_HOST = "127.0.0.1"
LOOPBACK_PORTS = frozenset({8767, 8792})
KONEKTIKA_PORT = 8767
BOUND_PORT = 8792

DEFAULT_WOSB_SOCKET = f"/run/user/{os.getuid()}/wright-wosb.sock"

DEFAULT_TENSA_STATUS = Path("/dev/shm/tensa-status.json")
DEFAULT_COUNTERSIGN_DB = Path.home() / ".qwen" / "countersign.db"
DEFAULT_KONEKTIKA_DB = Path.home() / ".qwen" / "konektika.db"

FLAG_LOOPBACK_REQUESTED = 0x00000001
FLAG_DRYRUN = 0x00000002
KNOWN_FLAGS_MASK = FLAG_LOOPBACK_REQUESTED | FLAG_DRYRUN

# Request status tokens. The guest treats any unknown token as a failure.
STATUS_OK = "OK"
STATUS_BADFRAME = "E_BADFRAME"
STATUS_BADMAC = "E_BADMAC"
STATUS_REPLAY = "E_REPLAY"
STATUS_UNKNOWN_OP = "E_UNKNOWN_OP"
STATUS_DENIED = "E_DENIED"
STATUS_UNAVAILABLE = "E_UNAVAILABLE"
STATUS_TIMEOUT = "E_TIMEOUT"
STATUS_PAYLOAD = "E_PAYLOAD"
STATUS_INTERNAL = "E_INTERNAL"

STATUS_CODES: dict[str, int] = {
    STATUS_OK: 0,
    STATUS_BADFRAME: 1,
    STATUS_BADMAC: 2,
    STATUS_REPLAY: 3,
    STATUS_UNKNOWN_OP: 4,
    STATUS_DENIED: 5,
    STATUS_UNAVAILABLE: 6,
    STATUS_TIMEOUT: 7,
    STATUS_PAYLOAD: 8,
    STATUS_INTERNAL: 9,
}

ENGINE_HOST = "HOST"
ENGINE_KONEKTIKA = "KONEKTIKA"
ENGINE_BOUND = "BOUND"
ENGINE_TENSA = "TENSA"

_TOKEN_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,15}$")
_SEQ_RE = re.compile(r"^[1-9][0-9]{0,9}$")
_FLAGS_RE = re.compile(r"^[0-9a-f]{8}$")
_MAC_RE = re.compile(r"^[0-9a-f]{16}$")


class WosbError(Exception):
    """A structured WOSB failure carrying a wire status token."""

    def __init__(self, status: str, detail: str = "") -> None:
        super().__init__(f"{status}: {detail}" if detail else status)
        self.status = status
        self.detail = detail


# ---------------------------------------------------------------------------
# BLAKE3 - pure Python reference implementation
# ---------------------------------------------------------------------------

_B3_IV = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)
_B3_MSG_PERMUTATION = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)

_B3_CHUNK_START = 1 << 0
_B3_CHUNK_END = 1 << 1
_B3_PARENT = 1 << 2
_B3_ROOT = 1 << 3

_B3_BLOCK_LEN = 64
_B3_CHUNK_LEN = 1024
_M32 = 0xFFFFFFFF


def _b3_rotr(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & _M32


def _b3_g(v: list[int], a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    v[a] = (v[a] + v[b] + mx) & _M32
    v[d] = _b3_rotr(v[d] ^ v[a], 16)
    v[c] = (v[c] + v[d]) & _M32
    v[b] = _b3_rotr(v[b] ^ v[c], 12)
    v[a] = (v[a] + v[b] + my) & _M32
    v[d] = _b3_rotr(v[d] ^ v[a], 8)
    v[c] = (v[c] + v[d]) & _M32
    v[b] = _b3_rotr(v[b] ^ v[c], 7)


def _b3_round(v: list[int], m: tuple[int, ...]) -> None:
    _b3_g(v, 0, 4, 8, 12, m[0], m[1])
    _b3_g(v, 1, 5, 9, 13, m[2], m[3])
    _b3_g(v, 2, 6, 10, 14, m[4], m[5])
    _b3_g(v, 3, 7, 11, 15, m[6], m[7])
    _b3_g(v, 0, 5, 10, 15, m[8], m[9])
    _b3_g(v, 1, 6, 11, 12, m[10], m[11])
    _b3_g(v, 2, 7, 8, 13, m[12], m[13])
    _b3_g(v, 3, 4, 9, 14, m[14], m[15])


def _b3_compress(
    cv: tuple[int, ...] | list[int],
    block_words: tuple[int, ...],
    counter: int,
    block_len: int,
    flags: int,
) -> list[int]:
    state = list(cv[:8]) + list(_B3_IV[:4]) + [
        counter & _M32,
        (counter >> 32) & _M32,
        block_len,
        flags,
    ]
    m = block_words
    for r in range(7):
        _b3_round(state, m)
        if r < 6:
            m = tuple(m[p] for p in _B3_MSG_PERMUTATION)
    for i in range(8):
        state[i] ^= state[i + 8]
        state[i + 8] ^= cv[i]
    return state


def _b3_words_from_block(block: bytes) -> tuple[int, ...]:
    return struct.unpack("<16I", block.ljust(_B3_BLOCK_LEN, b"\x00"))


class _B3Output:
    __slots__ = ("input_cv", "block_words", "counter", "block_len", "flags")

    def __init__(
        self,
        input_cv: tuple[int, ...] | list[int],
        block_words: tuple[int, ...],
        counter: int,
        block_len: int,
        flags: int,
    ) -> None:
        self.input_cv = tuple(input_cv)
        self.block_words = block_words
        self.counter = counter
        self.block_len = block_len
        self.flags = flags

    def chaining_value(self) -> tuple[int, ...]:
        return tuple(
            _b3_compress(
                self.input_cv, self.block_words, self.counter, self.block_len, self.flags
            )[:8]
        )

    def root_bytes(self, length: int) -> bytes:
        out = bytearray()
        output_block_counter = 0
        while len(out) < length:
            words = _b3_compress(
                self.input_cv,
                self.block_words,
                output_block_counter,
                self.block_len,
                self.flags | _B3_ROOT,
            )
            out += struct.pack("<16I", *words)
            output_block_counter += 1
        return bytes(out[:length])


class _B3ChunkState:
    __slots__ = ("cv", "chunk_counter", "block", "block_len", "blocks_compressed", "key", "flags")

    def __init__(self, key: tuple[int, ...], chunk_counter: int, flags: int) -> None:
        self.cv: tuple[int, ...] = key
        self.chunk_counter = chunk_counter
        self.block = bytearray(_B3_BLOCK_LEN)
        self.block_len = 0
        self.blocks_compressed = 0
        self.key = key
        self.flags = flags

    def length(self) -> int:
        return _B3_BLOCK_LEN * self.blocks_compressed + self.block_len

    def _start_flag(self) -> int:
        return _B3_CHUNK_START if self.blocks_compressed == 0 else 0

    def update(self, data: bytes) -> None:
        while data:
            if self.block_len == _B3_BLOCK_LEN:
                words = _b3_words_from_block(bytes(self.block))
                self.cv = tuple(
                    _b3_compress(
                        self.cv,
                        words,
                        self.chunk_counter,
                        _B3_BLOCK_LEN,
                        self.flags | self._start_flag(),
                    )[:8]
                )
                self.blocks_compressed += 1
                self.block = bytearray(_B3_BLOCK_LEN)
                self.block_len = 0
            want = _B3_BLOCK_LEN - self.block_len
            take = min(want, len(data))
            self.block[self.block_len:self.block_len + take] = data[:take]
            self.block_len += take
            data = data[take:]

    def output(self) -> _B3Output:
        return _B3Output(
            self.cv,
            _b3_words_from_block(bytes(self.block)),
            self.chunk_counter,
            self.block_len,
            self.flags | self._start_flag() | _B3_CHUNK_END,
        )


class _B3Hasher:
    """Pure Python BLAKE3 hasher (unkeyed hash mode)."""

    __slots__ = ("key", "chunk_state", "cv_stack", "flags")

    def __init__(self) -> None:
        self.key: tuple[int, ...] = _B3_IV
        self.flags = 0
        self.chunk_state = _B3ChunkState(self.key, 0, 0)
        self.cv_stack: list[tuple[int, ...]] = []

    def update(self, data: bytes) -> None:
        while data:
            if self.chunk_state.length() == _B3_CHUNK_LEN:
                chunk_cv = self.chunk_state.output().chaining_value()
                total_chunks = self.chunk_state.chunk_counter + 1
                while total_chunks & 1 == 0:
                    left = self.cv_stack.pop()
                    chunk_cv = _b3_parent_output(
                        left, chunk_cv, self.key, self.flags
                    ).chaining_value()
                    total_chunks >>= 1
                self.cv_stack.append(chunk_cv)
                self.chunk_state = _B3ChunkState(
                    self.key, self.chunk_state.chunk_counter + 1, self.flags
                )
            want = _B3_CHUNK_LEN - self.chunk_state.length()
            take = min(want, len(data))
            self.chunk_state.update(data[:take])
            data = data[take:]

    def finalize(self) -> bytes:
        output = self.chunk_state.output()
        while self.cv_stack:
            output = _b3_parent_output(
                self.cv_stack.pop(), output.chaining_value(), self.key, self.flags
            )
        return output.root_bytes(32)


def _b3_parent_output(
    left_cv: tuple[int, ...] | list[int],
    right_cv: tuple[int, ...] | list[int],
    key: tuple[int, ...],
    flags: int,
) -> _B3Output:
    block_words = tuple(left_cv) + tuple(right_cv)
    return _B3Output(key, block_words, 0, _B3_BLOCK_LEN, flags | _B3_PARENT)


def pure_blake3(data: bytes) -> bytes:
    """Hash ``data`` with the pure Python BLAKE3 reference implementation."""
    hasher = _B3Hasher()
    hasher.update(data)
    return hasher.finalize()


# Official BLAKE3 test vector input: byte i == i % 251.
OFFICIAL_VECTORS: dict[int, str] = {
    0: "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
    1: "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213",
    64: "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98",
    1023: "10108970eeda3eb932baac1428c7a2163b0e924c9a9e25b35bba72b28f70bd11",
    1024: "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
    1025: "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
    2048: "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a",
    2049: "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030",
}

# Well known example digests (BLAKE3 paper / reference README).
KNOWN_EXAMPLES: dict[bytes, str] = {
    b"": "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
    b"abc": "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85",
}


def _official_vector_input(n: int) -> bytes:
    return bytes(i % 251 for i in range(n))


def _libblake3_hasher() -> Callable[[bytes], bytes] | None:
    """Return a hasher backed by libblake3 through ctypes, or None."""
    try:
        name = ctypes.util.find_library("blake3") or "libblake3.so"
        lib = ctypes.CDLL(name)
        init = lib.blake3_hasher_init
        update = lib.blake3_hasher_update
        finalize = lib.blake3_hasher_finalize
        # Oversized opaque buffer: the library only touches its own fields.
        hasher_t = ctypes.c_byte * 4096
        init.argtypes = [ctypes.POINTER(hasher_t)]
        update.argtypes = [ctypes.POINTER(hasher_t), ctypes.c_char_p, ctypes.c_size_t]
        finalize.argtypes = [
            ctypes.POINTER(hasher_t), ctypes.POINTER(ctypes.c_ubyte), ctypes.c_size_t
        ]

        def hash_fn(data: bytes) -> bytes:
            state = hasher_t()
            init(ctypes.byref(state))
            update(ctypes.byref(state), data, ctypes.c_size_t(len(data)))
            out = (ctypes.c_ubyte * 32)()
            finalize(ctypes.byref(state), out, ctypes.c_size_t(32))
            return bytes(out)

        return hash_fn
    except (OSError, AttributeError):
        return None


_BACKEND_NAME: str = "pure-python"
_BACKEND_FN: Callable[[bytes], bytes] = pure_blake3
_BACKEND_SELECTED = False


def _select_backend() -> None:
    global _BACKEND_NAME, _BACKEND_FN, _BACKEND_SELECTED
    if _BACKEND_SELECTED:
        return
    try:
        import blake3 as _mod  # type: ignore[import-not-found]

        _BACKEND_NAME = "python-blake3"
        _BACKEND_FN = lambda data: _mod.blake3(data).digest()  # noqa: E731
        _BACKEND_SELECTED = True
        return
    except ImportError:
        pass  # Optional blake3 module absent; fall through to fallbacks.
    lib_fn = _libblake3_hasher()
    if lib_fn is not None:
        _BACKEND_NAME, _BACKEND_FN = "libblake3-ctypes", lib_fn
    else:
        _BACKEND_NAME, _BACKEND_FN = "pure-python", pure_blake3
    _BACKEND_SELECTED = True


def blake3_bytes(data: bytes) -> bytes:
    if not _BACKEND_SELECTED:
        _select_backend()
    return _BACKEND_FN(data)


def blake3_hex(data: bytes) -> str:
    return blake3_bytes(data).hex()


def blake3_backend_name() -> str:
    if not _BACKEND_SELECTED:
        _select_backend()
    return _BACKEND_NAME


def selftest_backend() -> list[str]:
    """Return vector mismatches for every BLAKE3 implementation (empty is clean)."""
    failures: list[str] = []
    for n, expected in OFFICIAL_VECTORS.items():
        data = _official_vector_input(n)
        got = pure_blake3(data).hex()
        if got != expected:
            failures.append(f"pure-python len={n}: expected {expected}, got {got}")
        got = blake3_bytes(data).hex()
        if got != expected:
            failures.append(f"{blake3_backend_name()} len={n}: expected {expected}, got {got}")
    for data, expected in KNOWN_EXAMPLES.items():
        got = pure_blake3(data).hex()
        if got != expected:
            failures.append(f"pure-python {data!r}: expected {expected}, got {got}")
        got = blake3_bytes(data).hex()
        if got != expected:
            failures.append(f"{blake3_backend_name()} {data!r}: expected {expected}, got {got}")
    return failures


# ---------------------------------------------------------------------------
# Payload escaping: percent-encoded ASCII with a '-' empty sentinel
# ---------------------------------------------------------------------------

_EMPTY_PAYLOAD = "-"
_LITERAL_SAFE = frozenset(chr(c) for c in range(0x21, 0x7F)) - {"%", "-"}
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def escape_payload(data: bytes) -> str:
    """Encode bytes as a single space-free ASCII token."""
    if not data:
        return _EMPTY_PAYLOAD
    out: list[str] = []
    for byte in data:
        char = chr(byte)
        if char in _LITERAL_SAFE:
            out.append(char)
        else:
            out.append(f"%{byte:02X}")
    return "".join(out)


def unescape_payload(text: str) -> bytes:
    """Decode a payload token (``-`` or empty means zero bytes)."""
    if text in ("", _EMPTY_PAYLOAD):
        return b""
    out = bytearray()
    i = 0
    while i < len(text):
        char = text[i]
        if char == "%":
            pair = text[i + 1:i + 3]
            if len(pair) != 2 or any(c not in _HEX_DIGITS for c in pair):
                raise WosbError(STATUS_BADFRAME, "invalid percent escape in payload")
            out.append(int(pair, 16))
            i += 3
        else:
            code = ord(char)
            if not 0x21 <= code <= 0x7E:
                raise WosbError(STATUS_BADFRAME, "non-printable payload byte")
            out.append(code)
            i += 1
    return bytes(out)


# ---------------------------------------------------------------------------
# Frame codec
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Request:
    seq: int
    op: str
    flags: int
    payload: bytes
    payload_escaped: str
    prefix: str


@dataclass(frozen=True)
class Response:
    seq: int
    status: str
    engine: str
    payload: bytes
    payload_escaped: str
    prefix: str


def frame_mac(prefix: str) -> str:
    """First 16 lowercase hex characters of BLAKE3 over the frame prefix."""
    return blake3_hex(prefix.encode("ascii"))[:MAC_HEX_CHARS]


def _split_mac(text: str) -> tuple[str, str]:
    index = text.rfind(" ")
    if index <= 0:
        raise WosbError(STATUS_BADFRAME, "missing MAC field")
    prefix, mac = text[:index], text[index + 1:]
    if not _MAC_RE.match(mac):
        raise WosbError(STATUS_BADMAC, "malformed MAC field")
    return prefix, mac


def verify_frame_mac(text: str) -> str:
    """Verify the trailing MAC and return the authenticated prefix."""
    prefix, mac = _split_mac(text)
    expected = frame_mac(prefix)
    if not hmac.compare_digest(expected, mac):
        raise WosbError(STATUS_BADMAC, "BLAKE3 MAC mismatch")
    return prefix


def _parse_seq(token: str, *, allow_zero: bool) -> int:
    if allow_zero and token == "0":
        return 0
    if not _SEQ_RE.match(token):
        raise WosbError(STATUS_BADFRAME, f"non-canonical seq {token!r}")
    value = int(token)
    if value > 0xFFFFFFFF:
        raise WosbError(STATUS_BADFRAME, "seq exceeds uint32")
    return value


def _parse_flags(token: str) -> int:
    if not _FLAGS_RE.match(token):
        raise WosbError(STATUS_BADFRAME, "flags must be 8 lowercase hex digits")
    return int(token, 16)


def _parse_op(token: str) -> str:
    if not _TOKEN_RE.match(token):
        raise WosbError(STATUS_BADFRAME, f"malformed op token {token!r}")
    return token


def _strip_lf(text: str) -> str:
    return text[:-1] if text.endswith("\n") else text


def encode_request(seq: int, op: str, payload: bytes = b"", flags: int = 0) -> bytes:
    """Build a canonical WOSB1 request frame including the MAC and LF."""
    if not 1 <= seq <= 0xFFFFFFFF:
        raise ValueError("seq must be in 1..4294967295")
    if not 0 <= flags <= 0xFFFFFFFF:
        raise ValueError("flags must fit in uint32")
    _parse_op(op)
    prefix = f"{WOSB_VERSION} REQ {seq} {op} {flags:08x} {escape_payload(payload)}"
    return (prefix + " " + frame_mac(prefix) + "\n").encode("ascii")


def encode_response(seq: int, status: str, engine: str, payload: bytes = b"") -> bytes:
    """Build a canonical WOSB1 response frame including the MAC and LF."""
    if not 0 <= seq <= 0xFFFFFFFF:
        raise ValueError("seq must fit in uint32")
    if status not in STATUS_CODES:
        raise ValueError(f"unknown status token {status!r}")
    _parse_op(engine)
    prefix = f"{WOSB_VERSION} RSP {seq} {status} {engine} {escape_payload(payload)}"
    return (prefix + " " + frame_mac(prefix) + "\n").encode("ascii")


def _frame_text(line: bytes | str) -> str:
    if isinstance(line, bytes):
        try:
            text = line.decode("ascii")
        except UnicodeDecodeError as exc:
            raise WosbError(STATUS_BADFRAME, "frame is not ASCII") from exc
    else:
        text = line
    return _strip_lf(text)


def decode_request(line: bytes | str) -> Request:
    """Authenticate and parse a WOSB1 request frame."""
    text = _frame_text(line)
    if len(text) > MAX_FRAME_BYTES:
        raise WosbError(STATUS_BADFRAME, "frame exceeds the WOSB v1 bound")
    prefix = verify_frame_mac(text)
    tokens = prefix.split(" ")
    if len(tokens) != 6 or tokens[0] != WOSB_VERSION or tokens[1] != "REQ":
        raise WosbError(STATUS_BADFRAME, "not a WOSB1 request frame")
    seq = _parse_seq(tokens[2], allow_zero=False)
    op = _parse_op(tokens[3])
    flags = _parse_flags(tokens[4])
    payload = unescape_payload(tokens[5])
    if len(payload) > MAX_PAYLOAD_BYTES:
        raise WosbError(STATUS_PAYLOAD, f"payload exceeds {MAX_PAYLOAD_BYTES} bytes")
    return Request(seq, op, flags, payload, tokens[5], prefix)


def decode_response(line: bytes | str) -> Response:
    """Authenticate and parse a WOSB1 response frame."""
    text = _frame_text(line)
    prefix = verify_frame_mac(text)
    tokens = prefix.split(" ")
    if len(tokens) != 6 or tokens[0] != WOSB_VERSION or tokens[1] != "RSP":
        raise WosbError(STATUS_BADFRAME, "not a WOSB1 response frame")
    seq = _parse_seq(tokens[2], allow_zero=True)
    status = tokens[3]
    if not _TOKEN_RE.match(status):
        raise WosbError(STATUS_BADFRAME, "malformed status token")
    engine = _parse_op(tokens[4])
    payload = unescape_payload(tokens[5])
    return Response(seq, status, engine, payload, tokens[5], prefix)


class ReplayGuard:
    """Strictly monotonic per-connection sequence gate."""

    def __init__(self) -> None:
        self.last_seq = 0

    def check_and_consume(self, seq: int) -> None:
        if seq <= self.last_seq:
            raise WosbError(
                STATUS_REPLAY, f"seq {seq} was already consumed (last {self.last_seq})"
            )
        self.last_seq = seq


# ---------------------------------------------------------------------------
# Sovereignty screen
# ---------------------------------------------------------------------------

FORBIDDEN_PORT_TOKENS: tuple[str, ...] = (":8030", ":2222", ":3307", ":5433", ":6380")

_KONEKTIKA_DB_WRITE_RE = re.compile(
    r"\b(insert|update|delete|drop|alter|create|attach|detach|truncate|vacuum"
    r"|reindex|pragma|replace)\b|mode=rw",
    re.IGNORECASE,
)
_RM_COMMAND_RE = re.compile(r"\brm\b([^\n;&|]*)")
_RM_RECURSIVE_RE = re.compile(r"(?:^|\s)(?:-[a-zA-Z]*[rR][a-zA-Z]*|--recursive)(?=\s|$)")
_RM_FORCE_RE = re.compile(r"(?:^|\s)(?:-[a-zA-Z]*f[a-zA-Z]*|--force)(?=\s|$)")


def sovereignty_violations(payload: bytes) -> list[str]:
    """Return every sovereignty rule the payload violates (fail-closed)."""
    text = payload.decode("utf-8", "replace")
    lowered = text.lower()
    violations: list[str] = []
    for token in FORBIDDEN_PORT_TOKENS:
        if token in lowered:
            violations.append(f"forbidden-endpoint {token}")
    if "konektika.db" in lowered and _KONEKTIKA_DB_WRITE_RE.search(lowered):
        violations.append("konektika-db-write")
    for match in _RM_COMMAND_RE.finditer(lowered):
        args = match.group(1)
        if _RM_RECURSIVE_RE.search(args) and _RM_FORCE_RE.search(args):
            violations.append("rm-rf")
            break
    return violations


def screen_payload(payload: bytes) -> None:
    violations = sovereignty_violations(payload)
    if violations:
        raise WosbError(STATUS_DENIED, "sovereignty violation: " + ", ".join(violations))


# ---------------------------------------------------------------------------
# Operation table and dispatch
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class OpSpec:
    name: str
    engine: str
    loopback: bool
    description: str


OPS: dict[str, OpSpec] = {
    "PING": OpSpec("PING", ENGINE_HOST, False, "echo the payload back (liveness)"),
    "ASK_KONEKTIKA": OpSpec(
        "ASK_KONEKTIKA", ENGINE_KONEKTIKA, True,
        "bounded prompt to the Konektika SEI gateway on 127.0.0.1:8767",
    ),
    "IMMUNE_STATUS": OpSpec(
        "IMMUNE_STATUS", ENGINE_TENSA, False,
        "read-only TENSA shared-memory status plus Countersign chain summary",
    ),
    "MESH_STATUS": OpSpec(
        "MESH_STATUS", ENGINE_HOST, False,
        "sovereign mesh mode, local surfaces and optional BOUND health",
    ),
    "SEI_TELEMETRY": OpSpec(
        "SEI_TELEMETRY", ENGINE_KONEKTIKA, False,
        "read-only Konektika SEI database metadata (never a write)",
    ),
    "FEED_DRYRUN": OpSpec(
        "FEED_DRYRUN", ENGINE_HOST, False,
        "validate a feed payload without ingesting or persisting it",
    ),
    "BOUND_FIND": OpSpec(
        "BOUND_FIND", ENGINE_BOUND, True,
        "bounded BOUND capability lookup on 127.0.0.1:8792 with approve_cloud=false",
    ),
    "WORKFLOW_PLAN": OpSpec(
        "WORKFLOW_PLAN", ENGINE_HOST, False,
        "build a deterministic plan only - nothing is executed",
    ),
}


@dataclass
class BridgeConfig:
    allow_loopback: bool = False
    tensa_status_path: Path = field(default_factory=lambda: DEFAULT_TENSA_STATUS)
    countersign_db_path: Path = field(default_factory=lambda: DEFAULT_COUNTERSIGN_DB)
    konektika_db_path: Path = field(default_factory=lambda: DEFAULT_KONEKTIKA_DB)
    http_timeout: float = DEFAULT_HTTP_TIMEOUT
    max_backend_bytes: int = MAX_BACKEND_BYTES

    @property
    def mode(self) -> str:
        return "loopback" if self.allow_loopback else "airgap"


def _truncate(text: str, limit: int) -> str:
    if limit <= 0:
        return ""
    if len(text) <= limit:
        return text
    suffix = "...[truncated]"
    if limit <= len(suffix):
        return text[:limit]
    return text[: limit - len(suffix)] + suffix


def _json_bytes(document: object) -> bytes:
    return json.dumps(document, sort_keys=True, separators=(",", ":")).encode("ascii")


def _error_payload(exc: WosbError) -> bytes:
    return _json_bytes({"error": exc.status, "detail": _truncate(exc.detail, 300)})


def _jsonable(value: object) -> object:
    if isinstance(value, bytes):
        return _truncate(value.hex(), 128)
    if isinstance(value, str):
        return _truncate(value, 200)
    if isinstance(value, (int, float)) or value is None:
        return value
    return _truncate(repr(value), 200)


def _decode_text(raw: bytes) -> str:
    return raw.decode("utf-8", "replace")


def _read_json(path: Path, cap: int = 1_048_576) -> object:
    with open(path, "rb") as handle:
        return json.loads(handle.read(cap))


def _tensa_status_summary(path: Path) -> dict:
    summary: dict = {"path": str(path), "present": path.is_file()}
    if not summary["present"]:
        return summary
    try:
        document = _read_json(path)
    except (OSError, json.JSONDecodeError) as exc:
        summary["error"] = _truncate(f"{type(exc).__name__}: {exc}", 200)
        return summary
    if not isinstance(document, dict):
        summary["error"] = "status document is not a JSON object"
        return summary
    summary["seq_no"] = document.get("seq_no")
    summary["daemon_uptime_secs"] = document.get("daemon_uptime_secs")
    monitors = document.get("monitors")
    if isinstance(monitors, dict):
        rendered = {}
        for name in sorted(monitors)[:24]:
            entry = monitors[name]
            if not isinstance(entry, dict):
                continue
            rendered[_truncate(str(name), 64)] = {
                "status": _truncate(str(entry.get("status")), 32),
                "error_count": entry.get("error_count"),
                "latency_us": entry.get("latency_us"),
                "last_observation": _truncate(str(entry.get("last_observation", "")), 160),
            }
        summary["monitors"] = rendered
    return summary


def _countersign_summary(path: Path) -> dict:
    summary: dict = {"path": str(path), "present": path.is_file(), "read_only": True}
    if not summary["present"]:
        return summary
    try:
        connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=2)
    except sqlite3.Error as exc:
        summary["error"] = _truncate(f"{type(exc).__name__}: {exc}", 200)
        return summary
    try:
        connection.execute("PRAGMA query_only = ON")
        tables = [
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name LIMIT 16"
            )
        ]
        counts: dict[str, int] = {}
        for table in tables:
            ident = table.replace('"', '""')
            counts[table] = connection.execute(
                f'SELECT COUNT(*) FROM "{ident}"'
            ).fetchone()[0]
        summary["tables"] = counts
        summary["entries"] = counts.get("entries")
        try:
            row = connection.execute(
                "SELECT id, kind, claimant, verdict, ts FROM entries"
                " ORDER BY id DESC LIMIT 1"
            ).fetchone()
            if row is not None:
                summary["last_entry"] = {
                    "id": row[0],
                    "kind": _jsonable(row[1]),
                    "claimant": _jsonable(row[2]),
                    "verdict": _jsonable(row[3]),
                    "ts": row[4],
                }
        except sqlite3.Error as exc:
            summary["last_entry_error"] = _truncate(str(exc), 160)
    except sqlite3.Error as exc:
        summary["error"] = _truncate(f"{type(exc).__name__}: {exc}", 200)
    finally:
        connection.close()
    return summary


def _sei_telemetry_summary(path: Path) -> dict:
    out: dict = {"db": str(path), "present": path.is_file(), "read_only": True}
    if not out["present"]:
        return out
    try:
        out["size_bytes"] = path.stat().st_size
    except OSError:
        pass  # Stat race or vanished file; size omitted, summary continues.
    try:
        connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=5)
    except sqlite3.Error as exc:
        out["error"] = _truncate(f"{type(exc).__name__}: {exc}", 200)
        return out
    try:
        connection.execute("PRAGMA query_only = ON")
        out["schema_version"] = connection.execute("PRAGMA schema_version").fetchone()[0]
        page_count = connection.execute("PRAGMA page_count").fetchone()[0]
        page_size = connection.execute("PRAGMA page_size").fetchone()[0]
        out["page_count"] = page_count
        out["page_size"] = page_size
        out["logical_bytes"] = page_count * page_size
        out["table_count"] = connection.execute(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table'"
        ).fetchone()[0]
        columns = [
            row[1] for row in connection.execute("PRAGMA table_info(developmental_stage)")
        ]
        if columns:
            out["developmental_stage_columns"] = columns[:32]
            out["developmental_stage_rows"] = connection.execute(
                "SELECT COUNT(*) FROM developmental_stage"
            ).fetchone()[0]
            row = connection.execute(
                "SELECT * FROM developmental_stage ORDER BY id DESC LIMIT 1"
            ).fetchone()
            if row is not None:
                record = {column: _jsonable(value) for column, value in zip(columns, row)}
                metadata = record.get("metadata")
                if isinstance(metadata, str):
                    try:
                        record["metadata"] = json.loads(metadata)
                    except json.JSONDecodeError:
                        record["metadata"] = _truncate(metadata, 200)
                out["developmental_stage_last"] = record
    except sqlite3.Error as exc:
        out["error"] = _truncate(f"{type(exc).__name__}: {exc}", 200)
    finally:
        connection.close()
    return out


_LOOPBACK_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _loopback_http(
    config: BridgeConfig,
    port: int,
    path: str,
    *,
    method: str = "GET",
    body: bytes | None = None,
    timeout: float | None = None,
) -> tuple[int, bytes]:
    """Bounded HTTP to the loopback allowlist, never through a proxy."""
    if port not in LOOPBACK_PORTS:
        raise WosbError(STATUS_DENIED, f"port {port} is not on the loopback allowlist")
    if not config.allow_loopback:
        raise WosbError(STATUS_DENIED, "airgap: loopback routing is disabled")
    url = f"http://{LOOPBACK_HOST}:{port}{path}"
    headers = {
        "User-Agent": "wright-oss-com2-bridge/1.0",
        "Accept": "application/json",
    }
    if body is not None:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=body, headers=headers, method=method)
    effective_timeout = config.http_timeout if timeout is None else timeout
    try:
        with _LOOPBACK_OPENER.open(request, timeout=effective_timeout) as response:
            return response.status, response.read(config.max_backend_bytes)
    except urllib.error.HTTPError as exc:
        detail = exc.read(4096) if exc.fp is not None else b""
        raise WosbError(
            STATUS_UNAVAILABLE,
            _truncate(f"HTTP {exc.code} from {url}: {_decode_text(detail)}", 300),
        ) from exc
    except TimeoutError as exc:
        raise WosbError(STATUS_TIMEOUT, f"loopback timeout after {effective_timeout}s") from exc
    except urllib.error.URLError as exc:
        reason = exc.reason
        if isinstance(reason, TimeoutError):
            raise WosbError(STATUS_TIMEOUT, f"loopback timeout: {reason}") from exc
        raise WosbError(STATUS_UNAVAILABLE, _truncate(f"loopback unreachable: {reason}", 300)) from exc
    except OSError as exc:
        raise WosbError(STATUS_UNAVAILABLE, _truncate(str(exc), 300)) from exc


def _op_ping(config: BridgeConfig, request: Request) -> tuple[str, str, bytes]:
    return STATUS_OK, ENGINE_HOST, request.payload


def _op_immune_status(config: BridgeConfig, request: Request) -> tuple[str, str, bytes]:
    document = {
        "op": "IMMUNE_STATUS",
        "tensa": _tensa_status_summary(config.tensa_status_path),
        "countersign": _countersign_summary(config.countersign_db_path),
    }
    return STATUS_OK, ENGINE_TENSA, _json_bytes(document)


def _op_sei_telemetry(config: BridgeConfig, request: Request) -> tuple[str, str, bytes]:
    document = {"op": "SEI_TELEMETRY", **_sei_telemetry_summary(config.konektika_db_path)}
    return STATUS_OK, ENGINE_KONEKTIKA, _json_bytes(document)


def _op_mesh_status(config: BridgeConfig, request: Request) -> tuple[str, str, bytes]:
    document: dict = {
        "op": "MESH_STATUS",
        "mode": config.mode,
        "loopback_ports_allowed": sorted(LOOPBACK_PORTS) if config.allow_loopback else [],
        "local_surfaces": {
            "tensa_status": config.tensa_status_path.is_file(),
            "countersign_db": config.countersign_db_path.is_file(),
            "konektika_db": config.konektika_db_path.is_file(),
        },
    }
    if config.allow_loopback:
        try:
            status, raw = _loopback_http(
                config,
                BOUND_PORT,
                "/api/bound/health",
                timeout=min(config.http_timeout, 2.0),
            )
            document["bound_health"] = {
                "http_status": status,
                "body": _truncate(_decode_text(raw), 400),
            }
        except WosbError as exc:
            document["bound_health"] = {"error": exc.status, "detail": exc.detail}
    return STATUS_OK, ENGINE_HOST, _json_bytes(document)


def _op_ask_konektika(config: BridgeConfig, request: Request) -> tuple[str, str, bytes]:
    prompt = request.payload.decode("utf-8", "replace").strip()
    if not prompt:
        raise WosbError(STATUS_PAYLOAD, "ASK_KONEKTIKA requires a non-empty prompt")
    body = json.dumps(
        {
            "model": "konektika",
            "messages": [{"role": "user", "content": prompt}],
            "stream": False,
        }
    ).encode("utf-8")
    status, raw = _loopback_http(
        config, KONEKTIKA_PORT, "/api/chat/completions", method="POST", body=body
    )
    text = _decode_text(raw)
    reply = text
    try:
        document = json.loads(text)
    except json.JSONDecodeError:
        document = None
    if isinstance(document, dict):
        choices = document.get("choices")
        if isinstance(choices, list) and choices and isinstance(choices[0], dict):
            message = choices[0].get("message")
            if isinstance(message, dict) and isinstance(message.get("content"), str):
                reply = message["content"]
        if reply is text:
            for key in ("response", "content", "answer", "text"):
                if isinstance(document.get(key), str):
                    reply = document[key]
                    break
    out = {
        "op": "ASK_KONEKTIKA",
        "http_status": status,
        "reply": _truncate(reply, 1500),
    }
    return STATUS_OK, ENGINE_KONEKTIKA, _json_bytes(out)


def _op_bound_find(config: BridgeConfig, request: Request) -> tuple[str, str, bytes]:
    capability = request.payload.decode("utf-8", "replace").strip()
    if capability.startswith("{"):
        try:
            document = json.loads(capability)
        except json.JSONDecodeError:
            document = None
        if isinstance(document, dict) and isinstance(document.get("capability"), str):
            capability = document["capability"].strip()
    if not capability:
        raise WosbError(STATUS_PAYLOAD, "BOUND_FIND requires a capability")
    query = urllib.parse.urlencode({"capability": capability, "approve_cloud": "false"})
    status, raw = _loopback_http(config, BOUND_PORT, "/api/bound/find?" + query)
    text = _decode_text(raw)
    try:
        json.loads(text)
        json_valid = True
    except json.JSONDecodeError:
        json_valid = False
    out = {
        "op": "BOUND_FIND",
        "capability": _truncate(capability, 200),
        "approve_cloud": False,
        "http_status": status,
        "json_valid": json_valid,
        "body": _truncate(text, 1500),
    }
    return STATUS_OK, ENGINE_BOUND, _json_bytes(out)


def _op_feed_dryrun(config: BridgeConfig, request: Request) -> tuple[str, str, bytes]:
    out: dict = {
        "op": "FEED_DRYRUN",
        "dryrun": True,
        "persisted": False,
        "bytes": len(request.payload),
        "blake3": blake3_hex(request.payload),
    }
    if not request.payload:
        out["json_valid"] = False
        out["accepted"] = False
        out["note"] = "empty feed"
    else:
        try:
            document = json.loads(request.payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            out["json_valid"] = False
            out["accepted"] = False
            out["note"] = _truncate(f"invalid JSON: {exc}", 160)
        else:
            out["json_valid"] = True
            out["json_type"] = type(document).__name__
            out["accepted"] = True
    return STATUS_OK, ENGINE_HOST, _json_bytes(out)


def _op_workflow_plan(config: BridgeConfig, request: Request) -> tuple[str, str, bytes]:
    goal = _truncate(request.payload.decode("utf-8", "replace").strip(), 200)
    available = [
        name
        for name, spec in OPS.items()
        if config.allow_loopback or not spec.loopback
    ]
    out = {
        "op": "WORKFLOW_PLAN",
        "plan_only": True,
        "executed": False,
        "mode": config.mode,
        "goal": goal,
        "available_ops": sorted(available),
        "steps": [
            {"step": 1, "action": "decode request frame", "performed_by": "host"},
            {"step": 2, "action": "verify BLAKE3 MAC", "performed_by": "host"},
            {"step": 3, "action": "enforce monotonic seq replay guard", "performed_by": "host"},
            {"step": 4, "action": "apply sovereignty payload screen", "performed_by": "host"},
            {"step": 5, "action": "dispatch or deny per mode", "performed_by": "host"},
            {"step": 6, "action": "return MACed bounded response", "performed_by": "host"},
        ],
    }
    return STATUS_OK, ENGINE_HOST, _json_bytes(out)


_HANDLERS: dict[str, Callable[[BridgeConfig, Request], tuple[str, str, bytes]]] = {
    "PING": _op_ping,
    "ASK_KONEKTIKA": _op_ask_konektika,
    "IMMUNE_STATUS": _op_immune_status,
    "MESH_STATUS": _op_mesh_status,
    "SEI_TELEMETRY": _op_sei_telemetry,
    "FEED_DRYRUN": _op_feed_dryrun,
    "BOUND_FIND": _op_bound_find,
    "WORKFLOW_PLAN": _op_workflow_plan,
}


def dispatch(config: BridgeConfig, request: Request, guard: ReplayGuard) -> Response:
    """Run the sovereign pipeline for an authenticated request."""
    guard.check_and_consume(request.seq)
    if request.flags & ~KNOWN_FLAGS_MASK:
        raise WosbError(STATUS_BADFRAME, "reserved flag bits are set")
    spec = OPS.get(request.op)
    if spec is None:
        raise WosbError(STATUS_UNKNOWN_OP, f"unknown op {request.op!r}")
    screen_payload(request.payload)
    if spec.loopback and not config.allow_loopback:
        raise WosbError(
            STATUS_DENIED, f"airgap: {request.op} requires --allow-loopback"
        )
    status, engine, payload = _HANDLERS[request.op](config, request)
    if len(payload) > MAX_PAYLOAD_BYTES:
        payload = _json_bytes(
            {
                "op": request.op,
                "truncated": True,
                "payload_blake3": blake3_hex(payload),
            }
        )
    return Response(request.seq, status, engine, payload, escape_payload(payload), "")


# ---------------------------------------------------------------------------
# Host session and guest link
# ---------------------------------------------------------------------------


class WosbHost:
    """Single-connection WOSB host: authenticate, screen, dispatch, respond."""

    def __init__(self, config: BridgeConfig | None = None) -> None:
        self.config = config or BridgeConfig()
        self.guard = ReplayGuard()

    def handle_line(self, raw: bytes) -> bytes | None:
        """Handle one frame (with or without its trailing LF)."""
        line = raw[:-1] if raw.endswith(b"\n") else raw
        if len(line) > MAX_FRAME_BYTES:
            exc = WosbError(STATUS_BADFRAME, "frame exceeds the WOSB v1 bound")
            return encode_response(0, exc.status, ENGINE_HOST, _error_payload(exc))
        try:
            text = line.decode("ascii")
        except UnicodeDecodeError:
            exc = WosbError(STATUS_BADFRAME, "frame is not ASCII")
            return encode_response(0, exc.status, ENGINE_HOST, _error_payload(exc))
        if not text.strip():
            return None
        try:
            request = decode_request(text)
        except WosbError as exc:
            return encode_response(
                _seq_hint(text), exc.status, ENGINE_HOST, _error_payload(exc)
            )
        try:
            response = dispatch(self.config, request, self.guard)
        except WosbError as exc:
            return encode_response(
                request.seq, exc.status, ENGINE_HOST, _error_payload(exc)
            )
        except Exception as exc:  # never leak a traceback onto the wire
            failure = WosbError(STATUS_INTERNAL, type(exc).__name__)
            return encode_response(
                request.seq, failure.status, ENGINE_HOST, _error_payload(failure)
            )
        return encode_response(
            response.seq, response.status, response.engine, response.payload
        )

    def serve(self, sock: socket.socket, max_frames: int | None = None) -> int:
        """Serve frames until EOF (or ``max_frames``) and return the count."""
        buffer = bytearray()
        frames = 0
        discarding = False
        while max_frames is None or frames < max_frames:
            try:
                chunk = sock.recv(4096)
            except ConnectionResetError:
                break
            if not chunk:
                break
            buffer += chunk
            while b"\n" in buffer:
                line, _, rest = buffer.partition(b"\n")
                buffer = bytearray(rest)
                if discarding:
                    discarding = False
                    continue
                reply = self.handle_line(line)
                if reply:
                    sock.sendall(reply)
                frames += 1
            if len(buffer) > MAX_FRAME_BYTES:
                if not discarding:
                    exc = WosbError(STATUS_BADFRAME, "unterminated frame too large")
                    sock.sendall(
                        encode_response(0, exc.status, ENGINE_HOST, _error_payload(exc))
                    )
                    discarding = True
                index = buffer.find(b"\n")
                if index >= 0:
                    buffer = bytearray(buffer[index + 1:])
                    discarding = False
                else:
                    buffer.clear()
        return frames


def _seq_hint(text: str) -> int:
    tokens = text.split(" ")
    if len(tokens) >= 3 and tokens[0] == WOSB_VERSION and tokens[1] == "REQ":
        token = tokens[2]
        if _SEQ_RE.match(token) and int(token) <= 0xFFFFFFFF:
            return int(token)
    return 0


class GuestLink:
    """Guest-side helper: send MACed requests and read MACed responses."""

    def __init__(self, sock: socket.socket, timeout: float = 5.0) -> None:
        self.sock = sock
        self.sock.settimeout(timeout)
        self.next_seq = 1
        self._buffer = bytearray()

    def send_raw(self, frame: bytes) -> None:
        self.sock.sendall(frame)

    def read_line(self) -> bytes:
        while b"\n" not in self._buffer:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("host closed the connection")
            self._buffer += chunk
        line, _, rest = self._buffer.partition(b"\n")
        self._buffer = bytearray(rest)
        return bytes(line)

    def read_response(self) -> Response:
        return decode_response(self.read_line())

    def request(self, op: str, payload: bytes = b"", flags: int = 0) -> Response:
        seq = self.next_seq
        self.next_seq += 1
        self.send_raw(encode_request(seq, op, payload, flags))
        return self.read_response()


# ---------------------------------------------------------------------------
# Self test
# ---------------------------------------------------------------------------


def run_self_test(config: BridgeConfig | None = None) -> dict:
    """Exercise the full protocol over a real socketpair and return a receipt."""
    config = config or BridgeConfig()
    checks: list[dict] = []

    def record(name: str, ok: bool, detail: str = "", required: bool = True) -> None:
        checks.append(
            {
                "name": name,
                "ok": bool(ok),
                "required": required,
                "detail": _truncate(str(detail), 200),
            }
        )

    failures = selftest_backend()
    record(
        "blake3-vectors",
        not failures,
        "; ".join(failures) if failures else f"backend {blake3_backend_name()} matched official vectors",
    )

    host_sock, guest_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    host = WosbHost(config)
    thread_errors: list[str] = []

    def _worker() -> None:
        try:
            host.serve(host_sock)
        except Exception as exc:  # recorded, never silently swallowed
            thread_errors.append(f"{type(exc).__name__}: {exc}")

    thread = threading.Thread(target=_worker, daemon=True, name="wosb-self-test-host")
    thread.start()
    guest = GuestLink(guest_sock, timeout=5.0)
    try:
        response = guest.request("PING", b"hello wosb")
        record(
            "ping",
            response.status == STATUS_OK and response.payload == b"hello wosb",
            f"{response.status} payload={response.payload!r}",
        )

        immune_paths = config.tensa_status_path, config.countersign_db_path
        if any(path.is_file() for path in immune_paths):
            response = guest.request("IMMUNE_STATUS")
            valid = False
            if response.status == STATUS_OK:
                try:
                    json.loads(response.payload)
                    valid = True
                except json.JSONDecodeError:
                    valid = False
            record(
                "immune-status",
                response.status == STATUS_OK and valid,
                f"{response.status} bytes={len(response.payload)}",
                required=True,
            )
        else:
            record("immune-status", True, "skipped: local surfaces absent", required=False)

        if config.konektika_db_path.is_file():
            response = guest.request("SEI_TELEMETRY")
            valid = False
            if response.status == STATUS_OK:
                try:
                    json.loads(response.payload)
                    valid = True
                except json.JSONDecodeError:
                    valid = False
            record(
                "sei-telemetry",
                response.status == STATUS_OK and valid,
                f"{response.status} bytes={len(response.payload)}",
                required=True,
            )
        else:
            record("sei-telemetry", True, "skipped: database absent", required=False)

        response = guest.request("MESH_STATUS")
        record("mesh-status", response.status == STATUS_OK, response.status)

        response = guest.request("FEED_DRYRUN", b'{"feed":"dryrun-demo","items":[1,2,3]}')
        record(
            "feed-dryrun",
            response.status == STATUS_OK and b'"accepted":true' in response.payload,
            f"{response.status} payload={_truncate(_decode_text(response.payload), 80)}",
        )

        response = guest.request("WORKFLOW_PLAN", b"goal: verify the WOSB bridge")
        record(
            "workflow-plan",
            response.status == STATUS_OK and b'"executed":false' in response.payload,
            response.status,
        )

        frame = bytearray(encode_request(900, "PING", b"tamper-me"))
        mac_start = frame.rfind(b" ") + 1
        original = frame[mac_start]
        frame[mac_start] = ord("0") if original != ord("0") else ord("1")
        guest.send_raw(bytes(frame))
        response = guest.read_response()
        record("tampered-mac", response.status == STATUS_BADMAC, response.status)

        response = guest.request("PING", b"route to 127.0.0.1:8030 now")
        record("sovereignty-nim", response.status == STATUS_DENIED, response.status)

        response = guest.request("PING", b"redis at 127.0.0.1:6380")
        record("sovereignty-honeypot", response.status == STATUS_DENIED, response.status)

        if not config.allow_loopback:
            response = guest.request("ASK_KONEKTIKA", b"hello")
            record("airgap-ask", response.status == STATUS_DENIED, response.status)
            response = guest.request("BOUND_FIND", b"telemetry")
            record("airgap-bound", response.status == STATUS_DENIED, response.status)
        else:
            record("airgap-ask", True, "skipped: loopback mode", required=False)
            record("airgap-bound", True, "skipped: loopback mode", required=False)

        frame = encode_request(1000, "PING", b"replay-me")
        guest.send_raw(frame)
        first = guest.read_response()
        guest.send_raw(frame)
        second = guest.read_response()
        guest.next_seq = 1001
        record(
            "replay-protection",
            first.status == STATUS_OK and second.status == STATUS_REPLAY,
            f"first={first.status} second={second.status}",
        )
    except Exception as exc:
        record("transport", False, f"{type(exc).__name__}: {exc}")
    finally:
        try:
            guest_sock.close()
        except OSError:
            pass  # Teardown close of a broken socket; must not mask results.
        thread.join(timeout=10)
        host_sock.close()

    record("host-thread-exit", not thread.is_alive(), "host serve loop stopped", required=True)
    for error in thread_errors:
        record("host-thread-error", False, error, required=True)

    required_failures = [c["name"] for c in checks if c["required"] and not c["ok"]]
    return {
        "generator": "wright_oss_com2_bridge.py self-test",
        "schema": "wosb-v1",
        "ok": not required_failures,
        "mode": config.mode,
        "blake3_backend": blake3_backend_name(),
        "checks": checks,
        "required_failures": required_failures,
    }


def _print_self_test_human(summary: dict) -> None:
    print(f"WOSB v1 self-test mode={summary['mode']} blake3={summary['blake3_backend']}")
    for check in summary["checks"]:
        marker = "PASS" if check["ok"] else "FAIL"
        if not check["required"]:
            marker += " (optional)"
        print(f"  {marker} {check['name']}: {check['detail']}")
    print("result:", "OK" if summary["ok"] else "FAILED")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wright_oss_com2_bridge.py",
        description=(
            "WOSB v1 COM2 bridge between the Wright OSS guest (0x2F8, 115200 8N1) "
            "and the PolyARCH host. Strict air gap by default."
        ),
    )
    parser.add_argument(
        "--socket",
        default=None,
        metavar="PATH",
        help=f"QEMU COM2 chardev Unix socket (default: {DEFAULT_WOSB_SOCKET})",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="run the self-contained protocol test over socket.socketpair()",
    )
    network = parser.add_mutually_exclusive_group()
    network.add_argument(
        "--airgap",
        action="store_true",
        help="strict air gap (default): zero TCP sockets",
    )
    network.add_argument(
        "--allow-loopback",
        action="store_true",
        help="allow bounded loopback routing to Konektika :8767 and BOUND :8792",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_HTTP_TIMEOUT,
        metavar="SECONDS",
        help="loopback HTTP timeout (default: 5.0)",
    )
    parser.add_argument("--max-frames", type=int, default=None, help="stop after N frames")
    parser.add_argument("--json", action="store_true", help="machine readable output")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    config = BridgeConfig(
        allow_loopback=bool(args.allow_loopback) and not args.airgap,
        http_timeout=args.timeout,
    )
    if args.self_test:
        summary = run_self_test(config)
        if args.json:
            print(json.dumps(summary, indent=2, sort_keys=True))
        else:
            _print_self_test_human(summary)
        return 0 if summary["ok"] else 1
    socket_path = args.socket or DEFAULT_WOSB_SOCKET
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.connect(socket_path)
    except OSError as exc:
        print(f"error: cannot connect to {socket_path}: {exc}", file=sys.stderr)
        sock.close()
        return 1
    host = WosbHost(config)
    try:
        frames = host.serve(sock, max_frames=args.max_frames)
    finally:
        sock.close()
    if args.json:
        print(json.dumps({"frames": frames, "mode": config.mode, "socket": socket_path}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
