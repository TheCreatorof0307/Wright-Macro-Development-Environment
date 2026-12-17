#!/usr/bin/env python3
"""K10 fake UDS server for stale-wire / malformed-frame launch probes.

Usage: k10_fake_uds.py <mode> <socket_path> [ready_file]
Modes: close | hang | garbage | badframe | okshm | oldwire
Sandbox-only; never touches the operator's real runtime socket.
"""
import os
import socket
import struct
import sys
import time

import msgpack


def frame(obj):
    body = msgpack.packb(obj, use_bin_type=True)
    return struct.pack(">I", len(body)) + body


def read_frame(conn):
    hdr = b""
    while len(hdr) < 4:
        chunk = conn.recv(4 - len(hdr))
        if not chunk:
            return None
        hdr += chunk
    (length,) = struct.unpack(">I", hdr)
    if length > 16 * 1024 * 1024:
        return None
    body = b""
    while len(body) < length:
        chunk = conn.recv(length - len(body))
        if not chunk:
            return None
        body += chunk
    try:
        return msgpack.unpackb(body, raw=False)
    except Exception:
        return None


def main():
    mode = sys.argv[1]
    path = sys.argv[2]
    ready_file = sys.argv[3] if len(sys.argv) > 3 else None
    if os.path.exists(path):
        os.unlink(path)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    os.chmod(path, 0o600)
    srv.listen(8)
    if ready_file:
        with open(ready_file, "w") as fh:
            fh.write(f"ready mode={mode} pid={os.getpid()}\n")
    while True:
        conn, _ = srv.accept()
        try:
            if mode == "close":
                conn.close()
                continue
            if mode == "hang":
                # Consume the first request then never reply; keep the peer open.
                try:
                    conn.settimeout(1.0)
                    conn.recv(65536)
                except Exception:
                    pass
                time.sleep(30)
                conn.close()
                continue
            if mode == "garbage":
                try:
                    conn.recv(65536)
                except Exception:
                    pass
                conn.sendall(struct.pack(">I", 0x7FFFFFFF) + b"\x00" * 16)
                time.sleep(5)
                conn.close()
                continue
            if mode == "badframe":
                try:
                    conn.recv(65536)
                except Exception:
                    pass
                # 4-byte length=1 followed by reserved/invalid MessagePack 0xc1.
                conn.sendall(struct.pack(">I", 1) + b"\xc1")
                time.sleep(5)
                conn.close()
                continue
            if mode == "okshm":
                # Claims an attached sealed-memfd arena but sends no SCM_RIGHTS fd.
                try:
                    conn.recv(65536)
                except Exception:
                    pass
                conn.sendall(
                    frame(
                        {
                            "ok": True,
                            "attached": True,
                            "shm_bytes": 1024,
                            "req_offset": 0,
                            "resp_offset": 512,
                            "slot_payload_cap": 400,
                            "next_seq": 1,
                            "shm_mac_key": "00" * 32,
                        }
                    )
                )
                time.sleep(5)
                conn.close()
                continue
            if mode == "oldwire":
                # Answer every frame with a syntactically valid but legacy-shaped
                # error map (no version on ping, unknown negotiate_shm).
                conn.settimeout(5.0)
                while True:
                    req = read_frame(conn)
                    if req is None:
                        break
                    method = ""
                    if isinstance(req, dict):
                        method = str(req.get("method", ""))
                    if method == "negotiate_shm":
                        conn.sendall(
                            frame({"ok": False, "error": "legacy_wire: unknown method negotiate_shm"})
                        )
                    else:
                        conn.sendall(
                            frame(
                                {
                                    "ok": False,
                                    "status": "legacy",
                                    "error": "legacy_wire: unsupported ping schema",
                                }
                            )
                        )
                conn.close()
                continue
        except Exception:
            try:
                conn.close()
            except Exception:
                pass


if __name__ == "__main__":
    main()
