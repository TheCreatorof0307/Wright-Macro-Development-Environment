#!/usr/bin/env python3
"""Pod K7 extra probes: missing params fallback, open_session offset params, invalid-ping burst event-loop stall."""
import fcntl, json, os, socket, struct, sys, threading, time
from array import array
import msgpack

MAX_FRAME = 16 * 1024 * 1024
SOCK = sys.argv[1]; DAEMON_PID = int(sys.argv[2]); WS = sys.argv[3]
SANDBOX = os.path.dirname(SOCK); AUDIT_PATH = SOCK + ".audit.jsonl"
with open(SOCK + ".token", "r", encoding="utf-8") as f:
    BOOT = f.read().strip()
SENSITIVE = {"session_token", "principal_secret", "shm_mac_key", "key_fingerprint", "secret"}

def sanitize(v):
    if isinstance(v, dict):
        return {k: ("<redacted>" if k in SENSITIVE else sanitize(x)) for k, x in v.items()}
    if isinstance(v, list):
        return [sanitize(x) for x in v]
    if isinstance(v, (bytes, bytearray)):
        return f"<bin:{len(v)}>"
    return v

def log(p, **kw):
    r = {"probe": p}; r.update(kw)
    print(json.dumps(r, ensure_ascii=True, sort_keys=True), flush=True)

def stats():
    s = {}
    try:
        for line in open(f"/proc/{DAEMON_PID}/status"):
            if line.startswith("VmRSS:"): s["rss_kb"] = int(line.split()[1])
            elif line.startswith("Threads:"): s["threads"] = int(line.split()[1])
        s["fds"] = len(os.listdir(f"/proc/{DAEMON_PID}/fd"))
        parts = open(f"/proc/{DAEMON_PID}/stat").read().split()
        s["ticks"] = int(parts[13]) + int(parts[14]); s["alive"] = True
    except Exception as e:
        s["alive"] = False; s["error"] = repr(e)
    return s

class Conn:
    def __init__(self, timeout=5.0):
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); self.s.settimeout(timeout)
        self.s.connect(SOCK); self.buf = b""; self.pf = []
    def close(self):
        for fd in self.pf:
            try: os.close(fd)
            except OSError: pass
        try: self.s.close()
        except OSError: pass
    def send_obj(self, o):
        p = msgpack.packb(o, use_bin_type=True)
        self.s.sendall(struct.pack(">I", len(p)) + p)
    def recv_frame(self, timeout=5.0):
        dl = time.monotonic() + timeout
        while True:
            if len(self.buf) >= 4:
                n = struct.unpack(">I", self.buf[:4])[0]
                if len(self.buf) >= 4 + n:
                    payload = self.buf[4:4+n]; self.buf = self.buf[4+n:]
                    obj = msgpack.unpackb(payload, raw=False)
                    fds = list(self.pf); self.pf.clear()
                    return obj, fds
            rem = dl - time.monotonic()
            if rem <= 0: raise socket.timeout("timeout")
            self.s.settimeout(rem)
            data, anc, _fl, _a = self.s.recvmsg(65536, socket.CMSG_SPACE(32))
            for lvl, typ, cdata in anc:
                if lvl == socket.SOL_SOCKET and typ == socket.SCM_RIGHTS:
                    a = array('i'); a.frombytes(cdata[:len(cdata) - len(cdata) % 4]); self.pf.extend(a.tolist())
            self.buf += data
    def call(self, o, timeout=5.0):
        self.send_obj(o); return self.recv_frame(timeout)

def fresh_call(o, timeout=6.0):
    c = Conn(timeout)
    try:
        r, fds = c.call(o, timeout)
        info = [os.fstat(fd).st_size for fd in fds]
        for fd in fds: os.close(fd)
        return r, info
    finally:
        c.close()

def short(r):
    if not isinstance(r, dict): return sanitize(r)
    keys = ["ok", "status", "code", "error", "session_id", "role", "tier", "slot_id", "shm_attached",
            "shm_transport", "lease_generation", "next_seq", "req_offset", "resp_offset", "shm_bytes",
            "slot_payload_cap", "records", "total_executions"]
    out = {}
    for k in keys:
        if k in r:
            v = r[k]
            if k == "error" and isinstance(v, str) and len(v) > 140:
                v = v[:140] + f"...<len={len(r[k])}>"
            if k == "records" and isinstance(v, list): v = f"<len={len(v)}>"
            out[k] = sanitize(v)
    return out

def req(method, token=None, params=None, **extra):
    d = {"method": method}
    if token is not None: d["session_token"] = token
    if params is not None: d["params"] = params
    d.update(extra); return d

print("=== EXTRA START ===", flush=True)
log("X0_baseline", proc=stats(), audit_bytes=os.path.getsize(AUDIT_PATH) if os.path.exists(AUDIT_PATH) else -1)

# open fresh T0 session
r_open, _ = fresh_call(req("rde_session_open", token=BOOT,
    params={"actor_id": "k7-extra", "role": "ReadOnlyObserver", "requested_tier": 0}))
T0 = r_open["session_token"]; SID = r_open["session_id"]

# X1 missing params key behavior
x1 = {}
r, _ = fresh_call(req("oss_kinematic_ledger_list", token=T0))
x1["ledger_no_params"] = short(r)
r, _ = fresh_call({"method": "oss_kinematic_ledger_list", "session_token": T0,
                   "workspace_root": WS, "limit": 1})
x1["ledger_root_fields_no_params"] = short(r)
r, _ = fresh_call({"method": "negotiate_shm", "session_token": T0})
x1["negotiate_no_params"] = short(r)
r_ps, fd_ps = fresh_call({"method": "rde_session_open", "session_token": BOOT,
                          "actor_id": "k7-extra-noparams", "role": "ReadOnlyObserver", "requested_tier": 0})
x1["open_session_root_fields_no_params"] = short(r_ps)
if r_ps.get("ok"):
    fresh_call(req("rde_session_close", token=BOOT, params={"session_id": r_ps.get("session_id")}))
log("X1_missing_params", results=x1)

# X2 rde_session_open extra offset/cap params + request_shm true
st0 = stats()
r_s, sizes = fresh_call(req("rde_session_open", token=BOOT,
    params={"actor_id": "k7-extra-shm", "role": "ReadOnlyObserver", "requested_tier": 0,
            "label": "extra", "request_shm": True, "req_offset": -1, "resp_offset": 0,
            "cap": (1 << 64) - 1, "slot_payload_cap": 1}))
x2 = {"open": short(r_s), "fd_sizes": sizes}
if r_s.get("ok"):
    # negotiate with returned slot_id and check fixed offsets
    r_n, sizes_n = fresh_call(req("negotiate_shm", token=r_s.get("session_token"),
        params={"slot_id": r_s.get("slot_id"), "req_offset": -1, "cap": (1 << 64) - 1}))
    x2["negotiate"] = short(r_n); x2["negotiate_fd_sizes"] = sizes_n
    fresh_call(req("rde_session_close", token=BOOT, params={"session_id": r_s.get("session_id")}))
time.sleep(0.3)
x2["proc_after"] = stats()
log("X2_open_session_offset_params", results=x2)

# X3 invalid-token ping burst on single connection: event loop stall + audit amplification
before = stats()
audit0 = os.path.getsize(AUDIT_PATH) if os.path.exists(AUDIT_PATH) else -1
N = 1000
frames = b"".join(__import__("struct").pack(">I", len(p)) + p
                  for p in [msgpack.packb({"method": "ping", "session_token": "invalid-token"}, use_bin_type=True)
                            for _ in range(N)])
lat = {"ms": None, "ok": None}
def ping_probe():
    time.sleep(0.005)
    c = Conn(5.0)
    t0 = time.monotonic()
    try:
        r, _ = c.call({"method": "ping", "session_token": BOOT}, 5.0)
        lat["ms"] = round((time.monotonic() - t0) * 1000, 2); lat["ok"] = r.get("ok")
    except Exception as e:
        lat["exc"] = repr(e)
    finally:
        c.close()
th = threading.Thread(target=ping_probe)
c = Conn(20.0)
t0 = time.monotonic()
c.s.sendall(frames)
th.start()
count = 0; resp_bytes = 0; first_ms = None
try:
    while count < N:
        rr, _ = c.recv_frame(8.0)
        if first_ms is None: first_ms = round((time.monotonic() - t0) * 1000, 2)
        resp_bytes += len(msgpack.packb(rr, use_bin_type=True)) + 4
        count += 1
except Exception as e:
    lat["burst_err"] = repr(e)
total_ms = round((time.monotonic() - t0) * 1000, 2)
th.join(5.0)
c.close()
time.sleep(0.3)
after = stats()
audit1 = os.path.getsize(AUDIT_PATH) if os.path.exists(AUDIT_PATH) else -1
log("X3_invalid_ping_burst", sent=N, input_bytes=len(frames), responses=count,
    first_response_ms=first_ms, total_elapsed_ms=total_ms, resp_bytes=resp_bytes,
    concurrent_valid_ping=lat, audit_delta_bytes=audit1 - audit0,
    rss_before_kb=before["rss_kb"], rss_after_kb=after["rss_kb"],
    ticks_delta=after["ticks"] - before["ticks"], alive=after["alive"])

# X4 audit JSONL validity after burst (small lines only)
try:
    nlines = 0
    for line in open(AUDIT_PATH, "r", encoding="utf-8"):
        if line.strip():
            o = json.loads(line); assert "seq" in o and "entry_hash" in o; nlines += 1
    log("X4_audit_jsonl_check", ok=True, lines=nlines, bytes=os.path.getsize(AUDIT_PATH))
except Exception as e:
    log("X4_audit_jsonl_check", ok=False, error=repr(e))

fresh_call(req("rde_session_close", token=BOOT, params={"session_id": SID}))
log("X5_final", proc=stats())
print("=== EXTRA DONE ===", flush=True)
