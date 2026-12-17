#!/usr/bin/env python3
"""Minimal temporary-daemon RPC probe for Pod K1 catastrophe sweep.

Never prints the bootstrap token. Reads it only from <socket>.token so the
temp kerneld accepts requests. Usage:
  k1_rpc.py --socket /tmp/.../wright-sde.sock --method ping
  k1_rpc.py --socket ... --method shell_spawn --params '{"cols":80,"rows":24,"cwd":"/tmp"}'
"""
import argparse
import json
import os
import socket
import struct
import sys
import time

import msgpack


def recv_exact(sock, n):
    chunks = []
    got = 0
    while got < n:
        b = sock.recv(n - got)
        if not b:
            raise EOFError(f"EOF after {got}/{n} bytes")
        chunks.append(b)
        got += len(b)
    return b"".join(chunks)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--socket", required=True)
    ap.add_argument("--method", default="ping")
    ap.add_argument("--params", default="{}")
    ap.add_argument("--timeout", type=float, default=5.0)
    ap.add_argument("--no-token", action="store_true")
    ap.add_argument("--repeat", type=int, default=1)
    args = ap.parse_args()

    token = ""
    if not args.no_token:
        try:
            with open(args.socket + ".token", "r", encoding="utf-8") as f:
                token = f.read().strip()
        except OSError as e:
            print(json.dumps({"local_error": f"token read failed: {e}"}))
            return 2
    params = json.loads(args.params)

    for i in range(args.repeat):
        req = {"method": args.method, "params": params, "request_id": i + 1}
        if token:
            req["session_token"] = token
        payload = msgpack.packb(req, use_bin_type=True)
        frame = struct.pack(">I", len(payload)) + payload
        t0 = time.monotonic()
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(args.timeout)
            s.connect(args.socket)
            s.sendall(frame)
            hdr = recv_exact(s, 4)
            (n,) = struct.unpack(">I", hdr)
            body = recv_exact(s, n)
            resp = msgpack.unpackb(body, raw=False, strict_map_key=False)
            s.close()
            print(json.dumps({"elapsed_ms": round((time.monotonic() - t0) * 1000, 2), "response": resp}, default=str, sort_keys=True))
        except Exception as e:
            print(json.dumps({"elapsed_ms": round((time.monotonic() - t0) * 1000, 2), "local_error": f"{type(e).__name__}: {e}"}, sort_keys=True))
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
