#!/usr/bin/env python3
"""Pod K7: bounded UDS/MessagePack/SHM protocol abuse probes for wright-kerneld.

Safety: never prints session tokens or mac keys; bounded payload sizes; concurrency <= 4.
"""
import json
import os
import socket
import struct
import sys
import time
import msgpack

MAX_FRAME = 16 * 1024 * 1024
SOCK = sys.argv[1]
TOKEN_PATH = SOCK + ".token"
DAEMON_PID = int(sys.argv[2])
WS = sys.argv[3]
SANDBOX = os.path.dirname(SOCK)

with open(TOKEN_PATH, "r", encoding="utf-8") as f:
    BOOT = f.read().strip()

SENSITIVE_KEYS = {"session_token", "principal_secret", "shm_mac_key", "key_fingerprint",
                  "signing_key", "secret", "state_mac", "checkpoint_mac", "entry_mac",
                  "anchor_mac"}

def sanitize(v):
    if isinstance(v, dict):
        out = {}
        for k, val in v.items():
            if isinstance(k, str) and k in SENSITIVE_KEYS:
                out[k] = "<redacted>"
            elif isinstance(val, (bytes, bytearray)):
                out[k] = f"<bin:{len(val)} bytes>"
            else:
                out[k] = sanitize(val)
        return out
    if isinstance(v, list):
        return [sanitize(x) for x in v]
    if isinstance(v, (bytes, bytearray)):
        return f"<bin:{len(v)} bytes>"
    if isinstance(v, str) and len(v) > 300:
        return v[:120] + f"...<len={len(v)}>"
    return v

def log(probe, **kw):
    rec = {"probe": probe}
    rec.update(kw)
    print(json.dumps(rec, ensure_ascii=True, sort_keys=True), flush=True)

def proc_stats():
    stats = {}
    try:
        with open(f"/proc/{DAEMON_PID}/status", "r") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    stats["rss_kb"] = int(line.split()[1])
                elif line.startswith("Threads:"):
                    stats["threads"] = int(line.split()[1])
        stats["fds"] = len(os.listdir(f"/proc/{DAEMON_PID}/fd"))
        with open(f"/proc/{DAEMON_PID}/stat", "r") as f:
            parts = f.read().split()
        stats["ticks"] = int(parts[13]) + int(parts[14])
        stats["alive"] = True
    except Exception as e:
        stats["alive"] = False
        stats["error"] = repr(e)
    return stats

def fd_list():
    try:
        return sorted(os.listdir(f"/proc/{DAEMON_PID}/fd"), key=lambda x: int(x) if x.isdigit() else 0)
    except Exception:
        return []

class Conn:
    def __init__(self, timeout=4.0):
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.s.settimeout(timeout)
        self.s.connect(SOCK)
        self.buf = b""
        self.pending_fds = []

    def close(self):
        while self.pending_fds:
            try:
                os.close(self.pending_fds.pop())
            except OSError:
                pass
        try:
            self.s.close()
        except OSError:
            pass

    def send_raw(self, data):
        self.s.sendall(data)

    def send_frame_raw(self, payload, declared=None):
        n = len(payload) if declared is None else declared
        self.s.sendall(struct.pack(">I", n) + payload)

    def send_obj(self, obj):
        payload = msgpack.packb(obj, use_bin_type=True)
        self.send_frame_raw(payload)

    def send_obj_seq(self, objs):
        out = b""
        for obj in objs:
            p = msgpack.packb(obj, use_bin_type=True)
            out += struct.pack(">I", len(p)) + p
        self.s.sendall(out)

    def _recv_more(self, timeout):
        self.s.settimeout(timeout)
        data, anc, flags, _addr = self.s.recvmsg(65536, socket.CMSG_SPACE(4 * 8))
        for level, typ, cdata in anc:
            if level == socket.SOL_SOCKET and typ == socket.SCM_RIGHTS:
                arr = array('i')
                arr.frombytes(cdata[: len(cdata) - (len(cdata) % arr.itemsize)])
                self.pending_fds.extend(arr.tolist())
        self.buf += data
        return len(data)

    def recv_frame(self, timeout=4.0):
        deadline = time.monotonic() + timeout
        while True:
            if len(self.buf) >= 4:
                n = struct.unpack(">I", self.buf[:4])[0]
                if len(self.buf) >= 4 + n:
                    payload = self.buf[4:4 + n]
                    self.buf = self.buf[4 + n:]
                    obj = msgpack.unpackb(payload, raw=False)
                    fds = list(self.pending_fds)
                    self.pending_fds.clear()
                    return obj, fds
            remain = deadline - time.monotonic()
            if remain <= 0:
                raise socket.timeout("recv_frame timeout")
            self._recv_more(remain)

    def recv_obj(self, timeout=4.0):
        obj, _fds = self.recv_frame(timeout)
        return obj

    def call(self, obj, timeout=4.0):
        self.send_obj(obj)
        return self.recv_frame(timeout)

    def expect_eof(self, timeout=2.0):
        deadline = time.monotonic() + timeout
        total = 0
        while True:
            remain = deadline - time.monotonic()
            if remain <= 0:
                raise socket.timeout("expected EOF")
            self.s.settimeout(remain)
            try:
                data = self.s.recv(65536)
            except ConnectionResetError:
                return ("reset", total)
            if not data:
                return ("eof", total)
            total += len(data)

from array import array

def req(method, token=None, params=None, **extra):
    d = {"method": method}
    if token is not None:
        d["session_token"] = token
    if params is not None:
        d["params"] = params
    d.update(extra)
    return d

def ping(token=None, rid=None, timeout=4.0):
    c = Conn(timeout)
    try:
        r = req("ping", token=token)
        if rid is not None:
            r["request_id"] = rid
        t0 = time.monotonic()
        resp, _ = c.call(r, timeout)
        dt_ms = (time.monotonic() - t0) * 1000.0
        return resp, dt_ms
    finally:
        c.close()

def frame_of(obj):
    p = msgpack.packb(obj, use_bin_type=True)
    return struct.pack(">I", len(p)) + p

def short_resp(resp):
    if isinstance(resp, dict):
        keys = ["ok", "status", "code", "error", "attached", "reason", "session_id", "role", "tier",
                "revoked", "closed", "slot_id", "shm_attached", "shm_transport", "shm_bytes",
                "req_offset", "resp_offset", "slot_payload_cap", "next_seq", "lease_generation",
                "total_executions", "records", "anchor_mac", "run_id", "bytecode_hex", "chain_valid",
                "policy_blocked_total", "sessions", "principals"]
        out = {}
        for k in keys:
            if k in resp:
                v = resp[k]
                if k in ("sessions", "principals", "records"):
                    out[k] = f"<len={len(v)}>" if isinstance(v, list) else v
                elif k == "bytecode_hex" and isinstance(v, str):
                    out[k] = f"<hex len={len(v)}>"
                else:
                    out[k] = sanitize(v)
        if "error" in out and isinstance(out["error"], str) and len(out["error"]) > 160:
            out["error"] = out["error"][:160] + f"...<len={len(out['error'])}>"
        return out
    return sanitize(resp)

print("=== START ===", flush=True)
log("baseline", proc=proc_stats(), ping1=short_resp(ping(BOOT)[0]))

# ================= Group A: framing =================
# A1 zero-length frame then valid ping on same conn
c = Conn()
try:
    c.send_raw(struct.pack(">I", 0))
    r0 = c.recv_obj(3.0)
    c.send_obj(req("ping", token=BOOT, request_id=7))
    r1 = c.recv_obj(3.0)
    log("A1_zero_length", resp0=short_resp(r0), followed_ping_ok=r1.get("ok"), rid=r1.get("request_id"))
finally:
    c.close()

# A2 truncated header (2 bytes then close)
c = Conn()
c.send_raw(b"\x00\x01")
c.s.shutdown(socket.SHUT_WR)
try:
    res = c.expect_eof(2.0)
except socket.timeout:
    res = ("timeout", 0)
log("A2_trunc_header", result=res, proc=proc_stats())
c.close()

# A3 truncated payload (declared 100, sent 10 valid prefix, half-close)
c = Conn()
c.send_raw(struct.pack(">I", 100) + msgpack.packb({"method": "ping"})[:10])
c.s.shutdown(socket.SHUT_WR)
try:
    res = c.expect_eof(2.0)
except socket.timeout:
    res = ("timeout", 0)
log("A3_trunc_payload", result=res)
c.close()

# A4a length declared > actual payload then close
c = Conn()
payload = msgpack.packb(req("ping", token=BOOT), use_bin_type=True)
c.send_raw(struct.pack(">I", len(payload) + 50) + payload)
c.s.shutdown(socket.SHUT_WR)
try:
    res = c.expect_eof(2.0)
except socket.timeout:
    res = ("timeout", 0)
log("A4a_declared_longer_close", sent=len(payload), declared=len(payload) + 50, result=res)
c.close()

# A4b length declared > actual, no close: daemon waits; separate ping must still work
c = Conn()
c.send_raw(struct.pack(">I", len(payload) + 50) + payload)
time.sleep(0.1)
try:
    got = c.recv_obj(0.3)
    got_s = short_resp(got)
except socket.timeout:
    got_s = "<timeout expected: waiting for remaining bytes>"
p_resp, p_ms = ping(BOOT)
log("A4b_declared_longer_open", pending_recv=got_s, other_ping_ok=p_resp.get("ok"), ping_ms=round(p_ms, 2))
c.close()

# A4c length declared shorter than valid msgpack payload (frame cuts msgpack + leftover bytes parsed as next header)
c = Conn()
c.send_frame_raw(payload, declared=10)
time.sleep(0.1)
try:
    resp = c.recv_obj(1.0)
    resp_s = short_resp(resp)
except socket.timeout:
    resp_s = "<timeout>"
# try expect close or further response
try:
    c.s.settimeout(0.5)
    extra = c.s.recv(4096)
except Exception as e:
    extra = repr(e)
log("A4c_declared_shorter", declared=10, actual=len(payload), resp=resp_s, next_read=extra if isinstance(extra, str) else f"<{len(extra)} bytes>")
c.close()

# A5 huge declared length > max
for label, declared in [("u32max", 0xFFFFFFFF), ("max_plus_1", MAX_FRAME + 1)]:
    c = Conn()
    c.send_raw(struct.pack(">I", declared))
    try:
        res = c.expect_eof(1.5)
    except socket.timeout:
        res = ("timeout", 0)
    except ConnectionResetError:
        res = ("reset", 0)
    log(f"A5_{label}", declared=declared, result=res, proc=proc_stats())
    c.close()

# A6 slow drip 1 byte / 20ms for a valid ping frame; concurrent second connection ping latency
p = msgpack.packb(req("ping", token=BOOT, request_id=99), use_bin_type=True)
framed = struct.pack(">I", len(p)) + p
c = Conn()
import threading
max_ping = 0.0
ping_ok_all = True
def pinger():
    global max_ping, ping_ok_all
    for _ in range(5):
        try:
            r, ms = ping(BOOT)
            max_ping = max(max_ping, ms)
            if not r.get("ok"):
                ping_ok_all = False
        except Exception:
            ping_ok_all = False
        time.sleep(0.03)
t = threading.Thread(target=pinger)
t.start()
t0 = time.monotonic()
for b in framed:
    c.send_raw(bytes([b]))
    time.sleep(0.01)
drip_ms = (time.monotonic() - t0) * 1000
r = c.recv_obj(2.0)
t.join()
log("A6_slow_drip", frame_bytes=len(framed), drip_ms=round(drip_ms, 1), final_resp_ok=r.get("ok"),
    rid=r.get("request_id"), concurrent_ping_ok=ping_ok_all, max_concurrent_ping_ms=round(max_ping, 2))
c.close()

# A6b slow-drip connection held partial (3 concurrent max), daemon still handles ping; then cleanup
slow_conns = []
for i in range(3):
    sc = Conn()
    sc.send_raw(struct.pack(">I", 64) + b"\x80\xa1m")  # partial frame
    slow_conns.append(sc)
time.sleep(0.1)
st_before = proc_stats()
r, ms = ping(BOOT)
st_after = proc_stats()
log("A6b_slowloris_hold", held_conns=3, ping_ok=r.get("ok"), ping_ms=round(ms, 2),
    fds_before=st_before["fds"], fds_after=st_after["fds"], rss_kb=st_after["rss_kb"])
for sc in slow_conns:
    sc.close()
time.sleep(0.3)
log("A6b_after_close", proc=proc_stats())

# A7 multiple frames in one write: two pings; then heavy+ping order
c = Conn()
two = frame_of(req("ping", token=BOOT, request_id=11)) + frame_of(req("ping", token=BOOT, request_id=12))
c.send_raw(two)
r1 = c.recv_obj(3.0)
r2 = c.recv_obj(3.0)
log("A7_two_pings_one_write", rids=[r1.get("request_id"), r2.get("request_id")], oks=[r1.get("ok"), r2.get("ok")])
c.close()

# A7b ordering between heavy worker RPC and inline ping in same write
c = Conn()
heavy = req("oss_kinematic_ledger_list", token=BOOT, params={"workspace_root": WS, "limit": 5})
heavy["request_id"] = 101
ping_req = req("ping", token=BOOT, request_id=102)
c.send_raw(frame_of(heavy) + frame_of(ping_req))
o1 = c.recv_obj(4.0)
o2 = c.recv_obj(4.0)
log("A7b_heavy_then_ping_one_write", first_rid=o1.get("request_id"), first_ok=o1.get("ok"),
    first_keys=[k for k in o1.keys() if k in ("records", "version", "status")],
    second_rid=o2.get("request_id"), second_ok=o2.get("ok"),
    second_keys=[k for k in o2.keys() if k in ("records", "version", "status")])
c.close()

# A8 half-close after valid frame
c = Conn()
c.send_obj(req("ping", token=BOOT, request_id=13))
c.s.shutdown(socket.SHUT_WR)
try:
    resp = c.recv_obj(3.0)
    res = short_resp(resp)
except socket.timeout:
    res = "<timeout>"
log("A8_half_close", resp=res, rid=res.get("request_id") if isinstance(res, dict) else None)
c.close()

# A9 immediate close after connect (20 sequential), fd stability
fd0 = len(fd_list())
for _ in range(20):
    c = Conn()
    c.close()
time.sleep(0.3)
fd1 = len(fd_list())
log("A9_immediate_close", count=20, fds_before=fd0, fds_after=fd1, alive=proc_stats()["alive"])

# A10 malformed 4-byte zero frames burst: amplification / write_queue / quadratic drain
def zero_frame_burst(n):
    st0 = proc_stats()
    c = Conn(timeout=10.0)
    raw = struct.pack(">I", 0) * n
    t0 = time.monotonic()
    c.send_raw(raw)
    # do not read immediately: let daemon enqueue responses and hit socket backpressure
    time.sleep(0.15)
    st1 = proc_stats()
    total_bytes = 0
    count = 0
    last_exc = None
    try:
        while count < n:
            obj, _ = c.recv_frame(3.0)
            total_bytes += len(msgpack.packb(obj, use_bin_type=True)) + 4
            count += 1
    except Exception as e:
        last_exc = repr(e)
    dt = (time.monotonic() - t0) * 1000
    st2 = proc_stats()
    c.close()
    time.sleep(0.1)
    st3 = proc_stats()
    log(f"A10_zero_burst_{n}", input_bytes=len(raw), frames_sent=n, frames_recv=count,
        resp_bytes=total_bytes, elapsed_ms=round(dt, 1), err=last_exc,
        rss_before=st0["rss_kb"], rss_queued=st1["rss_kb"], rss_after=st2["rss_kb"], rss_settled=st3["rss_kb"],
        alive=st3["alive"])

zero_frame_burst(1000)
zero_frame_burst(5000)

# A11 valid pipelined large frames total > MAX_FRAME+4 in one write (aggregate read_buf guard)
def big_ping_frame(junk_len):
    obj = req("ping", token=BOOT, junk="A" * junk_len)
    p = msgpack.packb(obj, use_bin_type=True)
    return struct.pack(">I", len(p)) + p
f1 = big_ping_frame(8 * 1024 * 1024)
f2 = big_ping_frame(8 * 1024 * 1024)
# keep total under 16MiB+4 per frame; aggregate ~16.4MiB
log("A11_setup", frame1_bytes=len(f1), frame2_bytes=len(f2), aggregate=len(f1) + len(f2))
st0 = proc_stats()
c = Conn(timeout=15.0)
try:
    c.send_raw(f1 + f2)
    got = []
    last = None
    try:
        for _ in range(2):
            obj, _ = c.recv_frame(4.0)
            got.append(short_resp(obj))
    except Exception as e:
        last = repr(e)
    log("A11_pipelined_large", aggregate=len(f1) + len(f2), responses=len(got), last_err=last,
        rss_before=st0["rss_kb"], rss_after=proc_stats()["rss_kb"], alive=proc_stats()["alive"])
except Exception as e:
    log("A11_pipelined_large", send_err=repr(e), alive=proc_stats()["alive"])
finally:
    c.close()

# A12 malformed frame flood 50 mixed on one connection, then ping
c = Conn()
bad = b""
for i in range(50):
    bad += struct.pack(">I", 3) + b"\xc1\x00\x00"
c.send_raw(bad)
got = 0
try:
    while got < 50:
        c.recv_frame(2.0)
        got += 1
except Exception as e:
    log("A12_bad_flood_err", got=got, err=repr(e))
c.close()
r, ms = ping(BOOT)
log("A12_bad_flood", sent=50, responses=got, ping_ok=r.get("ok"), ping_ms=round(ms, 2), proc=proc_stats())

print("=== GROUP A DONE ===", flush=True)
