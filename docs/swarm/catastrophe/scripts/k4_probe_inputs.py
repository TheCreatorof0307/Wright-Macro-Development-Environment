#!/usr/bin/env python3
"""K4 Probe 5: oversized/malformed/deeply-nested RPC frames against temp kerneld."""
import os
import socket
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))
from k4_common import *  # noqa: F401,F403

MAX_FRAME = 16 * 1024 * 1024


def case(paths, token, name, fn):
    s = None
    t0 = time.time()
    try:
        s = connect(paths["sock"], timeout=5.0)
        out = fn(s, token)
    except Exception as e:  # noqa: BLE001
        out = f"EXC {type(e).__name__}: {e}"
    dt = time.time() - t0
    if s is not None:
        try:
            s.close()
        except OSError:
            pass
    st = proc_stats(paths["proc"])
    print(f"[{name}] dt={dt:.3f}s resp={short(out, 400)} alive={st['alive']} rc={st['rc']} RSS={st.get('VmRSS')} VmSize={st.get('VmSize')}", flush=True)
    return out


def main():
    paths = make_sandbox("inputs")
    proc, token = start_kerneld(paths)
    print(f"ready={bool(token)} stats={proc_stats(proc)}", flush=True)
    if not token:
        print(tail_file(paths["stderr"], 2000))
        return 1

    # 1. Header declares > MAX_FRAME_BYTES; server should drop connection without crash.
    def oversized_header(s, tok):
        s.sendall(struct.pack(">I", MAX_FRAME + 1))
        try:
            b = s.recv(16)
            return f"recv={b!r}"
        except socket.timeout:
            return "TIMEOUT waiting response"
        except Exception as e:  # noqa: BLE001
            return f"recv_exc={type(e).__name__}:{e}"

    case(paths, token, "header-16MiB+1", oversized_header)

    # 2. Stream 17 MiB raw garbage with valid header; kernel read loop drops at cap.
    def oversized_stream(s, tok):
        payload = b"\x81\xa6method\xa4ping" + b"A" * (MAX_FRAME + 1024)
        framed = struct.pack(">I", len(payload)) + payload
        sent = 0
        s.settimeout(2.0)
        try:
            while sent < len(framed):
                n = s.send(framed[sent : sent + 65536])
                if n <= 0:
                    break
                sent += n
        except (BrokenPipeError, ConnectionResetError, socket.timeout) as e:
            return f"send_stopped_at={sent} exc={type(e).__name__}"
        try:
            b = s.recv(64)
            return f"sent={sent} recv={b!r}"
        except socket.timeout:
            return f"sent={sent} TIMEOUT"
        except Exception as e:  # noqa: BLE001
            return f"sent={sent} recv_exc={type(e).__name__}:{e}"

    case(paths, token, "stream-17MiB", oversized_stream)

    # 3. Valid frame at exactly 16 MiB cap with a ~15.8 MiB string field.
    def exact_cap_ping(s, tok):
        base = {"method": "ping", "session_token": tok, "request_id": 3}
        # Huge string uses str32 header (5 bytes) instead of str8/fixstr (1-2 bytes):
        # solve padding so the total framed bytes == MAX_FRAME exactly.
        probe_pad = "A" * 200000  # str32 header same as final huge string
        pad_len = 200000 + (MAX_FRAME - len(pack_frame({**base, "pad": probe_pad})))
        req = {**base, "pad": "A" * pad_len}
        framed = pack_frame(req)
        assert len(framed) == MAX_FRAME, (len(framed), MAX_FRAME)
        s.sendall(framed)
        r = recv_frame(s)
        return {"sent_bytes": len(framed), "resp_keys": sorted(r.keys()) if isinstance(r, dict) else r, "ok": r.get("ok") if isinstance(r, dict) else None}

    case(paths, token, "exact-16MiB-valid-ping", exact_cap_ping)

    # 4. Huge string payload for a real heavy RPC (artifact title/content via oversized title).
    def huge_title_artifact(s, tok):
        req = {
            "method": "artifact_upsert",
            "session_token": tok,
            "request_id": 4,
            "params": {
                "workspace_root": paths["ws"],
                "artifact_id": "art-big",
                "kind": "PLAN",
                "title": "T" * (15 * 1024 * 1024),
                "content_md": "x",
            },
        }
        framed = pack_frame(req)
        s.sendall(framed)
        r = recv_frame(s)
        return {"sent_bytes": len(framed), "resp": r}

    case(paths, token, "15MiB-title-artifact", huge_title_artifact)

    # 5. Huge array of ints within frame, method=ping (ignored params).
    def huge_array_ping(s, tok):
        n = 2_000_000  # 2M small msgpack ints (0x01) = 2 MB
        payload = msgpack.packb({"method": "ping", "session_token": tok, "pad": [1] * n}, use_bin_type=True)
        framed = struct.pack(">I", len(payload)) + payload
        s.sendall(framed)
        r = recv_frame(s)
        return {"frame_bytes": len(framed), "ok": r.get("ok"), "status": r.get("status")}

    case(paths, token, "2M-element-array-ping", huge_array_ping)

    # 6. Deep nesting: 64 vs 65 vs 4096 levels inside map field.
    def nested(depth):
        payload = b"\x81\xa1x" + (b"\x91" * depth) + b"\x01"
        return struct.pack(">I", len(payload)) + payload

    for depth in (64, 65, 4096):
        def deep(s, tok, d=depth):
            s.sendall(nested(d))
            try:
                return recv_frame(s)
            except EOFError:
                return "EOF (no decode error response; connection closed)"
        case(paths, token, f"nested-array-depth-{depth}", deep)

    # 7. Huge declared array count with truncated body (no preallocation blowup).
    def huge_declared_count(s, tok):
        payload = b"\x81\xa1x\xdd\xff\xff\xff\xff\x01"
        s.sendall(struct.pack(">I", len(payload)) + payload)
        return recv_frame(s)

    case(paths, token, "declared-4B-array-count", huge_declared_count)

    # 8. Huge declared string length with tiny body.
    def huge_declared_str(s, tok):
        payload = b"\x81\xa1x\xdb\xff\xff\xff\xf0"
        s.sendall(struct.pack(">I", len(payload)) + payload)
        return recv_frame(s)

    case(paths, token, "declared-4GB-string", huge_declared_str)

    # 9. Trailing bytes after valid root map.
    def trailing(s, tok):
        body = msgpack.packb({"method": "ping", "session_token": tok}, use_bin_type=True)
        payload = body + b"\x01"
        s.sendall(struct.pack(">I", len(payload)) + payload)
        return recv_frame(s)

    case(paths, token, "trailing-bytes", trailing)

    # 10. Confirm daemon still healthy after all cases.
    def post_ping(s, tok):
        return rpc(s, tok, "ping", request_id=99)

    case(paths, token, "post-ping", post_ping)

    print("stderr_tail=" + tail_file(paths["stderr"], 1500).replace("\n", "\\n"), flush=True)
    rc = stop_proc(proc)
    print(f"kerneld_exit={rc} sandbox={paths['base']}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
