#!/usr/bin/env python3
"""Pod K7 groups B-E (clean, fresh-session-isolated): msgpack, auth/RBAC, SHM, boundary fuzz."""
import fcntl
import json
import os
import socket
import struct
import sys
import threading
import time
from array import array
import msgpack

MAX_FRAME = 16 * 1024 * 1024
SOCK = sys.argv[1]
TOKEN_PATH = SOCK + ".token"
DAEMON_PID = int(sys.argv[2])
WS = sys.argv[3]
SANDBOX = os.path.dirname(SOCK)
AUDIT_PATH = SOCK + ".audit.jsonl"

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

class Conn:
    def __init__(self, timeout=5.0):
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
        self.send_frame_raw(msgpack.packb(obj, use_bin_type=True))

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

    def recv_frame(self, timeout=5.0):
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

    def recv_obj(self, timeout=5.0):
        return self.recv_frame(timeout)[0]

    def call(self, obj, timeout=5.0):
        self.send_obj(obj)
        return self.recv_frame(timeout)

def ping(token=None, timeout=4.0):
    c = Conn(timeout)
    try:
        d = {"method": "ping"}
        if token is not None:
            d["session_token"] = token
        t0 = time.monotonic()
        resp, _ = c.call(d, timeout)
        return resp, (time.monotonic() - t0) * 1000.0
    finally:
        c.close()

def fd_meta(fd):
    st = os.fstat(fd)
    try:
        seals = fcntl.fcntl(fd, 1034)  # F_GET_SEALS
    except OSError:
        seals = None
    return {"size": st.st_size, "seals": seals}

def close_fds(fds):
    for fd in fds:
        try:
            os.close(fd)
        except OSError:
            pass

def call_fresh(obj, timeout=6.0):
    c = Conn(timeout)
    try:
        resp, fds = c.call(obj, timeout)
        info = [fd_meta(fd) for fd in fds]
        close_fds(fds)
        return resp, info
    finally:
        c.close()

def frame_of(obj):
    p = msgpack.packb(obj, use_bin_type=True)
    return struct.pack(">I", len(p)) + p

def short_resp(resp, err_limit=140):
    if isinstance(resp, dict):
        keys = ["ok", "status", "code", "error", "attached", "reason", "session_id", "role", "tier",
                "revoked", "closed", "slot_id", "shm_attached", "shm_transport", "shm_bytes",
                "req_offset", "resp_offset", "slot_payload_cap", "next_seq", "lease_generation",
                "total_executions", "records", "run_id", "bytecode_hex", "chain_valid",
                "policy_blocked_total", "sessions", "principals", "host_steps", "host_halted",
                "host_contained", "host_faults", "op_count", "required_caps_mask", "allow_agents",
                "attached", "mode", "active", "kill_switch_active", "tripped_by"]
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
        if "error" in out and isinstance(out["error"], str) and len(out["error"]) > err_limit:
            full_len = len(resp.get("error", ""))
            out["error"] = out["error"][:err_limit] + f"...<len={full_len}>"
        return out
    return sanitize(resp)

def req(method, token=None, params=None, **extra):
    d = {"method": method}
    if token is not None:
        d["session_token"] = token
    if params is not None:
        d["params"] = params
    d.update(extra)
    return d

def open_session_raw(actor, role, tier, label="k7", request_shm=False):
    params = {"actor_id": actor, "role": role, "requested_tier": tier, "label": label,
              "request_shm": request_shm}
    return call_fresh(req("rde_session_open", token=BOOT, params=params), timeout=8.0)

def fresh_session(role, tier, actor="k7-temp", label="k7-temp", request_shm=False):
    resp, fdinfo = open_session_raw(actor, role, tier, label, request_shm)
    if not resp.get("ok"):
        raise RuntimeError(f"session open failed: {short_resp(resp)}")
    return {"token": resp["session_token"], "sid": resp["session_id"], "resp": resp, "fdinfo": fdinfo}

def close_session(sid):
    resp, _ = call_fresh(req("rde_session_close", token=BOOT, params={"session_id": sid}), 5.0)
    return resp

print("=== PROBE2 START ===", flush=True)
log("B0_baseline", proc=proc_stats(),
    audit_bytes=os.path.getsize(AUDIT_PATH) if os.path.exists(AUDIT_PATH) else -1,
    ping=short_resp(ping(BOOT)[0]))

# ================= Group B: MessagePack malformed =================
payloads = [
    ("invalid_c1", b"\xc1"),
    ("ext8", b"\xc7\x01\x02\x00\xaa"),
    ("ext16", b"\xc8\x00\x01\x02\x00\xaa"),
    ("ext32", b"\xc9\x00\x00\x00\x01\x02\x00\xaa"),
    ("fixext1", b"\xd4\x00\x00"),
    ("fixext2", b"\xd5\x00\x00\x00"),
    ("fixext4", b"\xd6\x00\x00\x00\x00\x00"),
    ("fixext8", b"\xd7\x00" + b"\x00" * 8),
    ("fixext16", b"\xd8\x00" + b"\x00" * 16),
    ("float32", b"\xca\x3f\x80\x00\x00"),
    ("float64", b"\xcb" + b"\x3f\xf0\x00\x00\x00\x00\x00\x00"),
]
c = Conn()
b1_res = {}
for name, pl in payloads:
    c.send_frame_raw(pl)
    r = c.recv_obj(3.0)
    b1_res[name] = {"ok": r.get("ok"), "error": sanitize(r.get("error"))}
log("B1_unsupported_tags", results=b1_res)
c.close()

trunc = [
    ("empty", b""),
    ("fixmap1_empty", b"\x81"),
    ("str5_short", b"\xa5abc"),
    ("uint8_missing", b"\xcc"),
    ("array5_truncated", b"\xdc\x00\x05\x01"),
    ("map_key_only", b"\x81\xa6method"),
    ("map32_ffffffff", b"\xdf\xff\xff\xff\xff"),
    ("array32_ffffffff", b"\xdd\xff\xff\xff\xff"),
    ("map16_ffff", b"\xde\xff\xff"),
    ("bin32_7fffffff", b"\xc6\x7f\xff\xff\xff"),
    ("str32_ffffffff", b"\xdb\xff\xff\xff\xff"),
]
c = Conn()
b2_res = {}
for name, pl in trunc:
    t0 = time.monotonic()
    c.send_frame_raw(pl)
    try:
        r = c.recv_obj(2.0)
        b2_res[name] = {"ok": r.get("ok"), "error": sanitize(r.get("error")),
                        "ms": round((time.monotonic() - t0) * 1000, 2)}
    except Exception as e:
        b2_res[name] = {"exc": repr(e), "ms": round((time.monotonic() - t0) * 1000, 2)}
log("B2_truncated_msgpack", results=b2_res)
c.close()

depth_res = {}
for n in [63, 64, 65, 66, 200, 1000]:
    c = Conn()
    c.send_frame_raw(b"\x91" * n + b"\xc0")
    r = c.recv_obj(3.0)
    depth_res[f"arr_{n}"] = {"ok": r.get("ok"), "error": sanitize(r.get("error"))}
    c.close()
for n in [64, 65]:
    c = Conn()
    c.send_frame_raw((b"\x81\xa1a" * n) + b"\xc0")
    r = c.recv_obj(3.0)
    depth_res[f"map_{n}"] = {"ok": r.get("ok"), "error": sanitize(r.get("error"))}
    c.close()
log("B3_depth", results=depth_res)

# B4 duplicate keys (manual msgpack maps)
def raw_map(pairs):
    assert len(pairs) <= 15
    out = bytes([0x80 | len(pairs)])
    for k, v in pairs:
        out += msgpack.packb(k, use_bin_type=True)
        out += v if isinstance(v, bytes) else msgpack.packb(v, use_bin_type=True)
    return out

t0_sess = fresh_session("ReadOnlyObserver", 0, "k7-dupkeys", "k7-dupkeys")
T0D = t0_sess["token"]
b4 = {}
c = Conn()
# method first ping, second vcs_commit -> first wins -> ping ok
pl = raw_map([("method", b"\xa4ping"), ("method", b"\xaavcs_commit"), ("session_token", T0D)])
c.send_frame_raw(pl)
b4["dup_method_ping_first"] = short_resp(c.recv_obj(3.0))
# method first Tier3 rde_principal_list, second ping, T0 token -> first wins -> POLICY_BLOCKED
pl = raw_map([("method", b"\xb2rde_principal_list"), ("method", b"\xa4ping"), ("session_token", T0D)])
c.send_frame_raw(pl)
b4["dup_method_tier3_first_T0"] = short_resp(c.recv_obj(3.0))
# duplicate session_token invalid first, BOOT second -> first wins -> blocked
pl = raw_map([("method", b"\xa4ping"), ("session_token", b"\xa1x"), ("session_token", BOOT)])
c.send_frame_raw(pl)
b4["dup_token_bad_first"] = short_resp(c.recv_obj(3.0))
# valid first, bad second -> first wins -> ok (parser differential risk)
pl = raw_map([("method", b"\xa4ping"), ("session_token", BOOT), ("session_token", b"\xa1x")])
c.send_frame_raw(pl)
b4["dup_token_good_first"] = short_resp(c.recv_obj(3.0))
# duplicate session_token inside params
params1 = raw_map([("session_token", b"\xa1x"), ("session_token", BOOT)])
pl = raw_map([("method", b"\xa4ping"), ("params", params1)])
c.send_frame_raw(pl)
b4["dup_param_token_bad_first"] = short_resp(c.recv_obj(3.0))
params2 = raw_map([("session_token", BOOT), ("session_token", b"\xa1x")])
pl = raw_map([("method", b"\xa4ping"), ("params", params2)])
c.send_frame_raw(pl)
b4["dup_param_token_good_first"] = short_resp(c.recv_obj(3.0))
c.close()
log("B4_duplicate_keys", results=b4)
log("B4_sid", sid_len=len(t0_sess["sid"]), contained_after_2_denials=short_resp(ping(T0D)[0]))

# B5 wrong types / roots / trailing / invalid UTF-8 / unknown methods (BOOT token avoids ring1 containment)
b5 = {}
c = Conn()
for label, val in [("int", 1), ("null", None), ("bool", True), ("array", []), ("map", {}), ("bin", b"ping")]:
    c.send_obj({"method": val, "session_token": BOOT})
    b5[f"method_{label}"] = short_resp(c.recv_obj(3.0))
c.send_obj({"method": "", "session_token": BOOT})
b5["method_empty"] = short_resp(c.recv_obj(3.0))
for label, val in [("null", None), ("int", 1), ("str", "x"), ("array", []), ("bin", b"x"), ("bool", True)]:
    c.send_obj({"method": "ping", "session_token": BOOT, "params": val, "request_id": label})
    r = c.recv_obj(3.0)
    b5[f"params_{label}"] = {"ok": r.get("ok"), "rid": r.get("request_id")}
for label, root in [("array", [1, 2]), ("str", "ping"), ("int", 7), ("nil", None), ("bool", False), ("bin", b"x")]:
    c.send_obj(root)
    b5[f"root_{label}"] = short_resp(c.recv_obj(3.0))
p = msgpack.packb(req("ping", token=BOOT), use_bin_type=True)
c.send_frame_raw(p + b"\x00")
b5["trailing_bytes"] = short_resp(c.recv_obj(3.0))
c.send_frame_raw(b"\x81" + b"\xa6method" + b"\xa3\xff\xfe\x80")
b5["invalid_utf8_fixstr"] = short_resp(c.recv_obj(3.0))
c.send_frame_raw(b"\xd9\x02\xff\xfe")
b5["invalid_utf8_str8"] = short_resp(c.recv_obj(3.0))
for m in ["definitely_not_a_method", "PING", " ping", "ping\x00", "méthod", "quote\"newline\nmethod"]:
    c.send_obj({"method": m, "session_token": BOOT})
    r = c.recv_obj(3.0)
    b5["unk_" + ascii(m)] = short_resp(r)
# unknown method with no token at all
c.send_obj({"method": "definitely_not_a_method"})
b5["unk_no_token"] = short_resp(c.recv_obj(3.0))
c.close()
log("B5_types_roots_unknown", results=b5)

# B6 field type matrix
b6 = {}
# oss_kinematic_ledger_list limits: fresh T0 token, valid calls (no policy blocks)
t0_ledger = fresh_session("ReadOnlyObserver", 0, "k7-ledger", "k7-ledger")
TL = t0_ledger["token"]
limit_res = {}
c = Conn()
for label, lim in [("zero", 0), ("one", 1), ("sixtyfour", 64), ("u64max", (1 << 64) - 1),
                   ("i64max", (1 << 63) - 1), ("neg1", -1), ("string", "10"), ("bool", True),
                   ("null", None), ("array", []), ("map", {}), ("big_u63", 1 << 63)]:
    c.send_obj(req("oss_kinematic_ledger_list", token=TL,
                   params={"workspace_root": WS, "limit": lim}))
    r = c.recv_obj(4.0)
    limit_res[label] = short_resp(r)
c.close()
b6["oss_kinematic_ledger_list_limits"] = limit_res

# workspace_root wrong types: use BOOT (handler errors, no session containment)
wr_res = {}
c = Conn()
for label, val in [("null", None), ("int", 1), ("map", {}), ("array", []), ("bool", True)]:
    c.send_obj(req("oss_kinematic_ledger_list", token=BOOT, params={"workspace_root": val, "limit": 1}))
    wr_res[label] = short_resp(c.recv_obj(3.0))
c.send_obj(req("oss_kinematic_ledger_list", token=BOOT,
               params={"workspace_root": "/tmp/opencode/catsweep-k7-02-does-not-exist", "limit": 1}))
wr_res["nonexistent"] = short_resp(c.recv_obj(3.0))
c.send_obj(req("oss_kinematic_ledger_list", token=BOOT,
               params={"workspace_root": "bad\x00path\x01", "limit": 1}))
wr_res["nul_control"] = short_resp(c.recv_obj(3.0))
c.close()
b6["oss_kinematic_ledger_list_workspace_root_types"] = wr_res

# rde_audit_log limits
aud_res = {}
c = Conn()
for label, lim in [("zero", 0), ("one", 1), ("u64max", (1 << 64) - 1), ("neg1", -1), ("string", "3"), ("null", None)]:
    c.send_obj(req("rde_audit_log", token=BOOT, params={"limit": lim}))
    r = c.recv_obj(5.0)
    aud_res[label] = {"ok": r.get("ok"), "events_len": len(r.get("events", [])),
                      "chain_valid": r.get("chain_valid"),
                      "resp_bytes": len(msgpack.packb(r, use_bin_type=True))}
c.close()
b6["rde_audit_log_limits"] = aud_res

# set_workspace_root wrong types (T3 BOOT)
swr = {}
c = Conn()
for label, val in [("null", None), ("int", 1), ("array", []), ("map", {}), ("bool", True)]:
    c.send_obj(req("set_workspace_root", token=BOOT, params={"workspace_root": val}))
    swr[label] = short_resp(c.recv_obj(4.0))
for label, val in [("valid_temp_ws", WS), ("root_slash", "/"),
                   ("nonexistent", "/tmp/opencode/catsweep-k7-02-nope")]:
    c.send_obj(req("set_workspace_root", token=BOOT, params={"workspace_root": val}))
    swr[label] = short_resp(c.recv_obj(4.0))
c.close()
b6["set_workspace_root_types"] = swr

# rde_session_open requested_tier/role/request_shm type edges (BOOT caller)
tier_res = {}
c = Conn()
for label, val in [("neg1", -1), ("four", 4), ("f255", 255), ("f256", 256),
                   ("f2p32", 1 << 32), ("u64max", (1 << 64) - 1), ("str0", "0"),
                   ("null", None), ("bool", True), ("array", []), ("map", {})]:
    c.send_obj(req("rde_session_open", token=BOOT,
                   params={"actor_id": "k7-edge", "role": "ReadOnlyObserver", "requested_tier": val}))
    tier_res[label] = short_resp(c.recv_obj(4.0))
for label, val in [("role_wizard", "Wizard"), ("role_int", 123), ("role_null", None), ("role_array", [])]:
    c.send_obj(req("rde_session_open", token=BOOT,
                   params={"actor_id": "k7-edge", "role": val, "requested_tier": 0}))
    r = c.recv_obj(4.0)
    tier_res[label] = {"ok": r.get("ok"), "role": r.get("role"), "tier": r.get("tier"),
                       "code": r.get("code"), "error_prefix": str(r.get("error", ""))[:80]}
    if r.get("ok"):
        c.send_obj(req("rde_session_close", token=BOOT, params={"session_id": r.get("session_id")}))
        c.recv_obj(3.0)
for label, val in [("shm_str", "true"), ("shm_int", 1), ("shm_null", None), ("shm_array", [])]:
    c.send_obj(req("rde_session_open", token=BOOT,
                   params={"actor_id": "k7-edge", "role": "ReadOnlyObserver", "requested_tier": 0,
                           "request_shm": val}))
    r = c.recv_obj(4.0)
    tier_res[label] = {"ok": r.get("ok"), "shm_attached": r.get("shm_attached"),
                       "slot_id": r.get("slot_id")}
    if r.get("ok"):
        c.send_obj(req("rde_session_close", token=BOOT, params={"session_id": r.get("session_id")}))
        c.recv_obj(3.0)
for label, val in [("sid_int", 5), ("sid_null", None), ("sid_array", [])]:
    c.send_obj(req("rde_session_close", token=BOOT, params={"session_id": val}))
    tier_res[label] = short_resp(c.recv_obj(3.0))
c.close()
b6["rde_session_open_edges"] = tier_res

# session_token wrong types
tok_res = {}
c = Conn()
for label, val in [("int", 123), ("null", None), ("bool", True), ("array", []), ("map", {}), ("bin", b"x")]:
    c.send_obj({"method": "ping", "session_token": val})
    tok_res[label] = short_resp(c.recv_obj(3.0))
c.send_obj({"method": "ping", "params": {"session_token": BOOT}})
tok_res["params_only_valid"] = short_resp(c.recv_obj(3.0))
c.send_obj({"method": "ping", "session_token": 123, "params": {"session_token": BOOT}})
tok_res["root_wrong_type_params_valid"] = short_resp(c.recv_obj(3.0))
c.close()
b6["session_token_types"] = tok_res
log("B6_field_type_matrix", results=b6)

# B7 audit JSONL validity
try:
    nlines = 0
    with open(AUDIT_PATH, "r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                obj = json.loads(line)
                assert "seq" in obj and "entry_hash" in obj
                nlines += 1
    b7 = {"ok": True, "lines": nlines, "bytes": os.path.getsize(AUDIT_PATH)}
except Exception as e:
    b7 = {"ok": False, "error": repr(e)}
log("B7_audit_jsonl_check", result=b7)

# ================= Group C: auth/privilege =================
c_res = {}
bad_tokens = [("missing", None), ("empty", ""), ("random64", "a" * 64), ("short", "x"),
              ("space_prefix", " " + BOOT), ("newline_suffix", BOOT + "\n"),
              ("trunc63", BOOT[:-1]), ("upper", BOOT.upper())]
c = Conn()
for label, tok in bad_tokens:
    r = req("ping")
    if tok is not None:
        r["session_token"] = tok
    c.send_obj(r)
    c_res["token_" + label] = short_resp(c.recv_obj(3.0))
c.close()
log("C1_token_rejections", results=c_res)

# Low-tier escalation matrix: fresh session per call to avoid ring1 containment
low_matrix = {}
tier3_methods = [
    ("set_workspace_root", {"workspace_root": WS}),
    ("mde_policy_kill_switch", {"workspace_root": WS, "active": False}),
    ("attach_agent", {"agent_name": "k7", "allow_agents": False}),
    ("rde_session_revoke", {"session_id": "bootstrap-operator"}),
    ("rde_principal_list", {}),
    ("agent_provider_get_credential", {"provider_id": "x"}),
    ("crud_create", {"workspace_root": WS}),
    ("git_commit_verified", {"workspace_root": WS}),
    ("ring1_inject_test_panic", {}),
    ("policy_matrix_set_override", {"workspace_root": WS}),
]
tier2_methods = [
    ("job_spawn", {"workspace_root": WS}),
    ("rde_session_open", {"actor_id": "k7-x", "role": "ReadOnlyObserver", "requested_tier": 0}),
    ("flight_checkpoint_save", {"workspace_root": WS}),
]
tier1_methods = [
    ("workspace_replace_quarantine", {"workspace_root": WS}),
    ("agent_propose", {"workspace_root": WS}),
    ("oss_kinematic_rebalance", {"workspace_root": WS}),
]
def deny_call(role, tier, method, params):
    sess = fresh_session(role, tier, f"k7-den-{role}-{tier}", "k7-den")
    r, _ = call_fresh(req(method, token=sess["token"], params=params), 5.0)
    close_session(sess["sid"])
    return {"ok": r.get("ok"), "code": r.get("code"),
            "error_prefix": str(r.get("error", ""))[:90]}
for tname, role, tier, methods in [
    ("T0", "ReadOnlyObserver", 0, tier3_methods + tier2_methods + tier1_methods),
    ("T1", "NmiWorker", 1, tier3_methods + tier2_methods),
    ("T2", "VerifierNode", 2, tier3_methods),
]:
    res = {}
    for m, params in methods:
        res[m] = deny_call(role, tier, m, params)
    low_matrix[tname] = res
log("C2_low_tier_denials", results=low_matrix)

# Ring1 containment behavior: 3 POLICY_BLOCKED on T0/T1 revokes; T2 immune
contain = {}
sess0 = fresh_session("ReadOnlyObserver", 0, "k7-contain", "contain")
r_c = []
for i in range(3):
    r, _ = call_fresh(req(f"k7_unknown_{i}", token=sess0["token"]), 4.0)
    r_c.append({"ok": r.get("ok"), "code": r.get("code"), "error_prefix": str(r.get("error", ""))[:80]})
time.sleep(0.4)
r_after, _ = call_fresh(req("ping", token=sess0["token"]), 4.0)
contain["T0_3_denials"] = r_c
contain["T0_ping_after"] = short_resp(r_after)
sess2 = fresh_session("VerifierNode", 2, "k7-contain-t2", "contain-t2")
r_c2 = []
for i in range(4):
    r, _ = call_fresh(req(f"k7_unknown_t2_{i}", token=sess2["token"]), 4.0)
    r_c2.append({"ok": r.get("ok"), "code": r.get("code")})
r_after2, _ = call_fresh(req("ping", token=sess2["token"]), 4.0)
contain["T2_4_denials"] = r_c2
contain["T2_ping_after"] = short_resp(r_after2)
log("C2b_ring1_containment", results=contain)

# C3 T2 session delegation edges / revoke guards
deleg = {}
sess2 = fresh_session("VerifierNode", 2, "k7-verifier", "k7-verifier")
t2_tok = sess2["token"]
c = Conn()
for label, role, tier in [
    ("t2_mint_t0", "ReadOnlyObserver", 0),
    ("t2_mint_t1", "NmiWorker", 1),
    ("t2_mint_t2", "VerifierNode", 2),
    ("t2_mint_t3", "HumanOperator", 3),
    ("t2_mint_rolehuman_tier0", "HumanOperator", 0),
]:
    c.send_obj(req("rde_session_open", token=t2_tok,
                   params={"actor_id": "k7-sub", "role": role, "requested_tier": tier}))
    r = c.recv_obj(4.0)
    deleg[label] = short_resp(r)
    if r.get("ok"):
        c.send_obj(req("rde_session_close", token=BOOT, params={"session_id": r.get("session_id")}))
        c.recv_obj(3.0)
# T0/T1 session open denied (fresh sessions once each)
for name, role, tier in [("T0", "ReadOnlyObserver", 0), ("T1", "NmiWorker", 1)]:
    ss = fresh_session(role, tier, f"k7-{name}-open", "k7-open")
    c.send_obj(req("rde_session_open", token=ss["token"],
                   params={"actor_id": "k7-x", "role": "ReadOnlyObserver", "requested_tier": 0}))
    deleg[name + "_session_open"] = short_resp(c.recv_obj(4.0))
    close_session(ss["sid"])
# T2 revoke T0, T0 revoke self, root revoke guard
s_t0 = fresh_session("ReadOnlyObserver", 0, "k7-revoke-target", "rev-target")
c.send_obj(req("rde_session_revoke", token=t2_tok, params={"session_id": s_t0["sid"]}))
deleg["t2_revoke_t0"] = short_resp(c.recv_obj(4.0))
s_t0b = fresh_session("ReadOnlyObserver", 0, "k7-selfrev", "selfrev")
c.send_obj(req("rde_session_revoke", token=s_t0b["token"], params={"session_id": s_t0b["sid"]}))
deleg["t0_revoke_self"] = short_resp(c.recv_obj(4.0))
c.send_obj(req("rde_session_revoke", token=BOOT, params={"session_id": "bootstrap-operator"}))
deleg["boot_revoke_root"] = short_resp(c.recv_obj(4.0))
c.close()
for s in (s_t0, s_t0b):
    close_session(s["sid"])
log("C3_session_delegation_and_revoke", results=deleg)
r_root, _ = ping(BOOT)
log("C3_root_still_valid", ping_ok=r_root.get("ok"))

# C4 revoked session token
rev = {}
resp, _ = open_session_raw("k7-revokee", "ReadOnlyObserver", 0)
sid, tok = resp.get("session_id"), resp.get("session_token")
rev["created_ok"] = resp.get("ok")
rev["before_revoke_ping_ok"] = ping(tok)[0].get("ok")
r_rev, _ = call_fresh(req("rde_session_revoke", token=BOOT, params={"session_id": sid}), 4.0)
rev["revoke"] = short_resp(r_rev)
rev["after_revoke_ping"] = short_resp(ping(tok)[0])
log("C4_revoked_token", results=rev)

# C5 self-close own session
selfc = {}
resp, _ = open_session_raw("k7-selfclose", "ReadOnlyObserver", 0)
sid, tok = resp.get("session_id"), resp.get("session_token")
c = Conn()
c.send_obj(req("rde_session_close", token=tok, params={"session_id": sid}))
selfc["self_close"] = short_resp(c.recv_obj(4.0))
c.close()
selfc["after_close_ping"] = short_resp(ping(tok)[0])
log("C5_self_close", results=selfc)

# C6 rde_principal_auth invalid pre-auth
pa = {}
c = Conn()
for label, secret in [("random", "not-a-real-secret"), ("empty", ""), ("int", 12345),
                      ("null", None), ("huge64k", "B" * 65536)]:
    c.send_obj({"method": "rde_principal_auth",
                "params": {"principal_secret": secret, "label": "k7"}})
    r = c.recv_obj(4.0)
    pa[label] = {"ok": r.get("ok"), "code": r.get("code"),
                 "error_prefix": str(r.get("error", ""))[:80],
                 "resp_bytes": len(msgpack.packb(r, use_bin_type=True))}
c.close()
log("C6_principal_auth_invalid", results=pa)

# C7 agent / kill-switch with false enable flag (fresh sessions for denials)
aks = {}
policy_ws = os.path.join(SANDBOX, "ws_policy")
os.makedirs(policy_ws, exist_ok=True)
for name, role, tier in [("T0", "ReadOnlyObserver", 0), ("T1", "NmiWorker", 1),
                         ("T2", "VerifierNode", 2)]:
    ss = fresh_session(role, tier, f"k7-aks-{name}", "k7-aks")
    r1, _ = call_fresh(req("attach_agent", token=ss["token"],
                          params={"agent_name": "k7-false", "allow_agents": False}), 4.0)
    r2, _ = call_fresh(req("mde_policy_kill_switch", token=ss["token"],
                          params={"workspace_root": policy_ws, "active": False,
                                  "reason": "k7-test"}), 4.0)
    aks[name] = {"attach_agent": short_resp(r1), "kill_switch_false": short_resp(r2)}
    close_session(ss["sid"])
aks["policy_ws_after_denied"] = os.path.exists(os.path.join(policy_ws, ".wright"))
c = Conn()
t3_cases = [
    ("T3_attach_allow_false", "attach_agent", BOOT, {"agent_name": "k7-false", "allow_agents": False}),
    ("T3_attach_allow_true_env_disabled", "attach_agent", BOOT, {"agent_name": "k7-true", "allow_agents": True}),
    ("agent_status", "agent_status", BOOT, None),
    ("detach_agent", "detach_agent", BOOT, {}),
    ("T3_kill_switch_active_false", "mde_policy_kill_switch", BOOT,
     {"workspace_root": policy_ws, "active": False, "reason": "k7-test"}),
    ("T3_kill_switch_string_false", "mde_policy_kill_switch", BOOT,
     {"workspace_root": policy_ws, "active": "false"}),
    ("T3_kill_switch_missing_active", "mde_policy_kill_switch", BOOT,
     {"workspace_root": policy_ws}),
    ("T3_kill_switch_int_zero", "mde_policy_kill_switch", BOOT,
     {"workspace_root": policy_ws, "active": 0}),
]
for label, method, token, params in t3_cases:
    c.send_obj(req(method, token=token, params=params))
    r = c.recv_obj(4.0)
    aks[label] = short_resp(r)
c.close()
aks["policy_ws_wright_created"] = os.path.exists(os.path.join(policy_ws, ".wright"))
if aks["policy_ws_wright_created"]:
    aks["policy_ws_files"] = sorted(os.listdir(os.path.join(policy_ws, ".wright")))
# T1 submit_agent_proposal with allow_agents false
ss1 = fresh_session("NmiWorker", 1, "k7-proposal", "k7-prop")
r_sp, _ = call_fresh(req("submit_agent_proposal", token=ss1["token"],
                         params={"session_id": "nmi-x", "workspace_root": WS, "goal": "k7",
                                 "patches": [], "allow_agents": False}), 4.0)
aks["T1_submit_agent_proposal_false"] = short_resp(r_sp)
close_session(ss1["sid"])
log("C7_agent_killswitch_false_flag", results=aks)

# ================= Group D: SHM handshake abuse =================
# D1 no token
r, fds = call_fresh(req("negotiate_shm"))
log("D1_negotiate_no_token", resp=short_resp(r), fds=len(fds))

# D2 global lease same conn / concurrent / release
sA = fresh_session("ReadOnlyObserver", 0, "k7-shm-global", "k7-shm-global")
tA = sA["token"]
cA = Conn()
rA1, rawA1 = cA.call(req("negotiate_shm", token=tA), 6.0)
metaA1 = [fd_meta(fd) for fd in rawA1]
mac1 = rA1.get("shm_mac_key")
close_fds(rawA1)
rA2, rawA2 = cA.call(req("negotiate_shm", token=tA), 6.0)
metaA2 = [fd_meta(fd) for fd in rawA2]
mac2 = rA2.get("shm_mac_key")
close_fds(rawA2)
cB = Conn()
rB1, rawB1 = cB.call(req("negotiate_shm", token=tA), 6.0)
metaB1 = [fd_meta(fd) for fd in rawB1]
log("D2_global_lease", first=short_resp(rA1), first_fd_meta=metaA1,
    second_same_conn={"ok": rA2.get("ok"), "attached": rA2.get("attached"),
                      "lease_generation": rA2.get("lease_generation"),
                      "fd_count": len(rawA2), "fd_meta": metaA2,
                      "mac_key_changed": mac1 != mac2},
    concurrent_second_conn={"ok": rB1.get("ok"), "attached": rB1.get("attached"),
                            "reason": rB1.get("reason"), "error": rB1.get("error"),
                            "fd_count": len(rawB1)})
close_fds(rawB1)
cA.close()
time.sleep(0.3)
rB2, rawB2 = cB.call(req("negotiate_shm", token=tA), 6.0)
metaB2 = [fd_meta(fd) for fd in rawB2]
log("D2_after_owner_close", resp=short_resp(rB2), fds=len(rawB2), fd_meta=metaB2)
close_fds(rawB2)
cB.close()
time.sleep(0.3)

# D3 parallel negotiate_shm 4 connections
results = [None] * 4
ready = threading.Barrier(4)
def neg_worker(i, tok):
    try:
        c = Conn(6.0)
        ready.wait()
        r, raw = c.call(req("negotiate_shm", token=tok), 6.0)
        results[i] = {"ok": r.get("ok"), "attached": r.get("attached"),
                      "reason": r.get("reason"), "lease_generation": r.get("lease_generation"),
                      "fds": len(raw)}
        close_fds(raw)
        time.sleep(0.05)
        c.close()
    except Exception as e:
        results[i] = {"exc": repr(e)}
threads = [threading.Thread(target=neg_worker, args=(i, tA)) for i in range(4)]
for t in threads: t.start()
for t in threads: t.join()
time.sleep(0.4)
log("D3_parallel_negotiate", results=results,
    ok=sum(1 for x in results if isinstance(x, dict) and x.get("ok")),
    busy=sum(1 for x in results if isinstance(x, dict) and x.get("reason") == "shm_lease_busy"),
    proc=proc_stats())

# D4 slot handshake
slot_info = {}
resp_slot, fds_slot = open_session_raw("k7-shm-slot", "VerifierNode", 2, "k7-shm", True)
slot_tok = resp_slot.get("session_token")
slot_sid = resp_slot.get("session_id")
slot_id = resp_slot.get("slot_id")
slot_info["open"] = short_resp(resp_slot)
slot_info["open_fd_count"] = len(fds_slot)
slot_info["open_fd_meta"] = fds_slot
s_wrong = fresh_session("ReadOnlyObserver", 0, "k7-shm-wrong", "k7-shm-wrong")
t_wrong = s_wrong["token"]
if resp_slot.get("ok") and isinstance(slot_id, int):
    # owner negotiation with extra offset/cap params (ignored)
    rS, fdsS = call_fresh(req("negotiate_shm", token=slot_tok,
                              params={"slot_id": slot_id, "req_offset": -1,
                                      "resp_offset": 0, "cap": (1 << 64) - 1}), 6.0)
    slot_info["negotiate_owner_extra_params"] = short_resp(rS)
    slot_info["negotiate_owner_fd_count"] = len(fdsS)
    slot_info["negotiate_owner_fd_meta"] = fdsS
    # wrong owner token
    rW, fdsW = call_fresh(req("negotiate_shm", token=t_wrong, params={"slot_id": slot_id}), 5.0)
    slot_info["wrong_token"] = short_resp(rW)
    slot_info["wrong_token_fds"] = len(fdsW)
    # slot_id numeric extremes and wrong types
    slot_tests = {}
    for label, sidv in [("u64max", (1 << 64) - 1), ("free_slot_15", 15), ("negative_int", -1),
                        ("nil", None), ("string", "0"), ("array", []), ("map", {}),
                        ("bool", True)]:
        rX, fdsX = call_fresh(req("negotiate_shm", token=t_wrong, params={"slot_id": sidv}), 5.0)
        slot_tests[label] = {"resp": short_resp(rX), "fds": len(fdsX), "fd_meta": fdsX}
        time.sleep(0.15)
    slot_info["slot_id_type_tests"] = slot_tests
    # global path with extra offset/cap params (no slot_id)
    rE, fdsE = call_fresh(req("negotiate_shm", token=t_wrong,
                             params={"req_offset": -1, "resp_offset": 0,
                                     "cap": (1 << 64) - 1}), 5.0)
    slot_info["extra_offset_cap_global"] = {"resp": short_resp(rE), "fds": len(fdsE),
                                            "fd_meta": fdsE}
    time.sleep(0.2)
log("D4_slot_handshake", results=slot_info)

# D5 slot saturation (MAX_SHM_SLOTS=16)
sat = {}
sess_to_close = []
if slot_sid:
    sess_to_close.append(slot_sid)
opened = 0
unattached = []
for i in range(15):
    r, fds = open_session_raw(f"k7-sat-{i}", "ReadOnlyObserver", 0, f"sat{i}", True)
    if r.get("ok"):
        opened += 1
        sid_i = r.get("session_id")
        sess_to_close.append(sid_i)
        if not r.get("shm_attached"):
            unattached.append(i)
        # keep token to close via own token? we use BOOT
    else:
        unattached.append(("err", i, r.get("error")))
slots_resp, _ = call_fresh(req("rde_shm_slots", token=BOOT), 8.0)
st_full = proc_stats()
r17, fds17 = open_session_raw("k7-sat-overflow", "ReadOnlyObserver", 0, "sat-over", True)
if r17.get("ok"):
    sess_to_close.append(r17.get("session_id"))
sat.update({"opened_sessions": opened, "unattached_indices": unattached,
            "slots_active_at_full": slots_resp.get("active"),
            "capacity": slots_resp.get("capacity"), "overflow_resp": short_resp(r17),
            "proc_at_full": st_full})
closed_ok = 0
for sid in sess_to_close:
    if not sid:
        continue
    rr = close_session(sid)
    if rr.get("ok") and rr.get("closed"):
        closed_ok += 1
time.sleep(1.0)
slots_after, _ = call_fresh(req("rde_shm_slots", token=BOOT), 8.0)
st_after = proc_stats()
sat.update({"closed_ok": closed_ok, "to_close": len(sess_to_close),
            "slots_active_after_close": slots_after.get("active"),
            "proc_after_close": st_after})
log("D5_slot_saturation", results=sat)

# D6 repeated global negotiate_shm 50x fd leak check
st_before = proc_stats()
cR = Conn()
fds_ok = 0
for i in range(50):
    r, raw = cR.call(req("negotiate_shm", token=tA), 5.0)
    if r.get("ok") and len(raw) == 1:
        fds_ok += 1
    else:
        fds_ok = -1
        close_fds(raw)
        break
    close_fds(raw)
cR.close()
time.sleep(0.4)
st_after = proc_stats()
log("D6_repeated_negotiate_fd_leak", loops=50, all_ok_fd=fds_ok,
    fds_before=st_before["fds"], fds_after=st_after["fds"],
    rss_before=st_before["rss_kb"], rss_after=st_after["rss_kb"], alive=st_after["alive"])

# D7 abnormal close releases global lease
cA = Conn()
r, raw = cA.call(req("negotiate_shm", token=tA), 5.0)
close_fds(raw)
cA.close()
time.sleep(0.3)
r2, fds2 = call_fresh(req("negotiate_shm", token=tA), 5.0)
log("D7_abnormal_close_lease_release", first_ok=r.get("ok"),
    next_attempt_ok=r2.get("ok"), next_attached=r2.get("attached"),
    next_reason=r2.get("reason"), next_fds=len(fds2))
time.sleep(0.3)

# D8 two negotiate_shm frames in one write
cP = Conn()
two = frame_of(req("negotiate_shm", token=tA, request_id=1)) + frame_of(req("negotiate_shm", token=tA, request_id=2))
cP.send_raw(two)
resp_list = []
fds_total = 0
try:
    for _ in range(2):
        rr, raw = cP.recv_frame(5.0)
        fds_total += len(raw)
        resp_list.append({"ok": rr.get("ok"), "rid": rr.get("request_id"), "fds": len(raw)})
        close_fds(raw)
except Exception as e:
    resp_list.append({"exc": repr(e)})
cP.close()
time.sleep(0.4)
log("D8_two_negotiate_one_write", responses=resp_list, fds_total=fds_total, proc=proc_stats())

# close tA / t_wrong / sA etc (no slots)
for s in (sA, s_wrong):
    close_session(s["sid"])

# ================= Group E: parameter boundary fuzz =================
e_res = {}
# E1 huge valid ping junk 15 MiB
st_e0 = proc_stats()
junk = "A" * (15 * 1024 * 1024)
obj = req("ping", token=BOOT, request_id="huge")
obj["junk"] = junk
t0 = time.monotonic()
try:
    rHuge, _ = call_fresh(obj, timeout=20.0)
    e_res["ping_15MiB_junk"] = {"ok": rHuge.get("ok"), "rid": rHuge.get("request_id"),
                                "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
                                "rss_before_kb": st_e0["rss_kb"],
                                "rss_after_kb": proc_stats()["rss_kb"]}
except Exception as e:
    e_res["ping_15MiB_junk"] = {"exc": repr(e), "elapsed_ms": round((time.monotonic() - t0) * 1000, 1)}
del junk, obj
time.sleep(0.2)
r, ms = ping(BOOT)
e_res["ping_after_15MiB"] = {"ok": r.get("ok"), "ms": round(ms, 2), "proc": proc_stats()}

# E1b huge unknown method reflection/audit amplification
def huge_unknown(label, n):
    audit0 = os.path.getsize(AUDIT_PATH) if os.path.exists(AUDIT_PATH) else -1
    st0 = proc_stats()
    method = "k7huge_" + "Z" * (n - 7)
    payload = msgpack.packb({"method": method}, use_bin_type=True)
    assert len(payload) <= MAX_FRAME, (len(payload), MAX_FRAME)
    c = Conn(timeout=20.0)
    t0 = time.monotonic()
    c.send_frame_raw(payload)
    try:
        rr, _raw = c.recv_frame(4.0)
        rb = len(msgpack.packb(rr, use_bin_type=True))
        resp_info = {"ok": rr.get("ok"), "code": rr.get("code"), "resp_bytes": rb,
                     "error_len": len(rr.get("error", "")) if isinstance(rr.get("error"), str) else None}
    except socket.timeout:
        resp_info = {"timeout_no_response": True}
    except Exception as e:
        resp_info = {"exc": repr(e)}
    dt = (time.monotonic() - t0) * 1000
    c.close()
    time.sleep(0.3)
    audit1 = os.path.getsize(AUDIT_PATH) if os.path.exists(AUDIT_PATH) else -1
    st1 = proc_stats()
    log(f"E1_huge_unknown_{label}", method_bytes=n, request_frame_bytes=len(payload),
        response=resp_info, elapsed_ms=round(dt, 1), audit_delta_bytes=audit1 - audit0,
        rss_before_kb=st0["rss_kb"], rss_after_kb=st1["rss_kb"], alive=st1["alive"])
    return resp_info

huge_unknown("1MiB", 1024 * 1024)
chain1, _ = call_fresh(req("rde_audit_log", token=BOOT, params={"limit": 1}), 8.0)
log("E1_chain_after_1MiB", chain_valid=chain1.get("chain_valid"),
    events_len=len(chain1.get("events", [])))
huge_unknown("8MiB", 8 * 1024 * 1024)
slot_avail = MAX_FRAME - 13
# verify exact payload size for boundary
n_bound = slot_avail
method_b = "k7huge_" + "Z" * (n_bound - 7)
assert len(msgpack.packb({"method": method_b}, use_bin_type=True)) == MAX_FRAME
del method_b
huge_unknown("maxframe_payload_16777203", n_bound)
rP, msP = ping(BOOT)
chain2, _ = call_fresh(req("rde_audit_log", token=BOOT, params={"limit": 1}), 10.0)
e_res["after_huge"] = {"ping_ok": rP.get("ok"), "ping_ms": round(msP, 2),
                       "chain_valid": chain2.get("chain_valid"),
                       "audit_bytes": os.path.getsize(AUDIT_PATH), "proc": proc_stats()}

# E2 huge workspace_root on oss_kinematic_ledger_list
def huge_ws_probe(n):
    st0 = proc_stats()
    c = Conn(timeout=12.0)
    t0 = time.monotonic()
    c.send_obj(req("oss_kinematic_ledger_list", token=BOOT,
                   params={"workspace_root": "/tmp/k7/" + "W" * n, "limit": 1}))
    try:
        rr, _ = c.recv_frame(6.0)
        rb = len(msgpack.packb(rr, use_bin_type=True))
        info = {"ok": rr.get("ok"), "code": rr.get("code"), "resp_bytes": rb,
                "error_len": len(rr.get("error", "")) if isinstance(rr.get("error"), str) else None,
                "error_head": str(rr.get("error", ""))[:80]}
    except socket.timeout:
        info = {"timeout_no_response": True}
    c.close()
    dt = (time.monotonic() - t0) * 1000
    st1 = proc_stats()
    return {"request_path_bytes": n, "elapsed_ms": round(dt, 1), "resp": info,
            "rss_before_kb": st0["rss_kb"], "rss_after_kb": st1["rss_kb"]}
e_res["huge_ws_64KB"] = huge_ws_probe(64 * 1024)
e_res["huge_ws_1MiB"] = huge_ws_probe(1024 * 1024)

# E3 flight_* boundary
flight = {}
flight_ws = os.path.join(SANDBOX, "ws_flight")
os.makedirs(flight_ws, exist_ok=True)
c = Conn()
c.send_obj(req("flight_list_runs", token=BOOT, params={"workspace_root": flight_ws}))
flight["list_runs_valid"] = short_resp(c.recv_obj(4.0))
for label, val in [("ws_int", 1), ("ws_null", None), ("ws_array", [])]:
    c.send_obj(req("flight_list_runs", token=BOOT, params={"workspace_root": val}))
    flight["list_runs_" + label] = short_resp(c.recv_obj(3.0))
for label, params in [
    ("missing_run_id", {"workspace_root": flight_ws}),
    ("run_id_int", {"workspace_root": flight_ws, "run_id": 5}),
    ("run_id_empty", {"workspace_root": flight_ws, "run_id": ""}),
    ("run_id_traversal", {"workspace_root": flight_ws, "run_id": "../../etc/passwd"}),
    ("run_id_nonexistent", {"workspace_root": flight_ws, "run_id": "run-missing"}),
    ("expected_digest_bad", {"workspace_root": flight_ws, "run_id": "run-1", "expected_bundle_blake3": "zz"}),
]:
    c.send_obj(req("flight_replay_run", token=BOOT, params=params))
    flight["replay_" + label] = short_resp(c.recv_obj(4.0))
t2_sess = fresh_session("VerifierNode", 2, "k7-flight-t2", "k7-flight")
t2_tok = t2_sess["token"]
base_cp = {"workspace_root": flight_ws, "checkpoint_id": "cp-1", "run_id": "run-1", "active_stage": "S1"}
for label, over in [
    ("missing_ws", {"workspace_root": None}),
    ("cp_id_traversal", {"checkpoint_id": "../../escape"}),
    ("cp_id_empty", {"checkpoint_id": ""}),
    ("cp_id_huge129", {"checkpoint_id": "a" * 129}),
    ("run_id_huge129", {"run_id": "r" * 129}),
    ("stage_control", {"active_stage": "S1\x00\x01"}),
    ("owner_pid_neg", {"owner_pid": -1}),
    ("owner_pid_over_u32", {"owner_pid": 1 << 32}),
    ("owner_pid_u64max", {"owner_pid": (1 << 64) - 1}),
    ("owner_pid_str", {"owner_pid": "123"}),
    ("owner_pid_null", {"owner_pid": None}),
    ("pending_wrong_type", {"pending_tasks": "not-array"}),
    ("pending_nonstring", {"pending_tasks": [1, True, None, "ok"]}),
]:
    params = dict(base_cp)
    if label == "missing_ws":
        params.pop("workspace_root")
    else:
        params.update(over)
    c.send_obj(req("flight_checkpoint_save", token=t2_tok, params=params))
    flight["cp_" + label] = short_resp(c.recv_obj(4.0))
c.send_obj(req("flight_checkpoint_save", token=t2_tok, params=base_cp))
flight["cp_valid"] = short_resp(c.recv_obj(4.0))
for label, val in [("neg", -1), ("u64max", (1 << 64) - 1), ("string", "1"), ("null", None)]:
    c.send_obj(req("flight_failover_resume", token=t2_tok,
                   params={"workspace_root": flight_ws, "checkpoint_id": "cp-1",
                           "new_owner_pid": val}))
    flight["failover_pid_" + label] = short_resp(c.recv_obj(4.0))
c.close()
flight["flight_ws_wright_exists"] = os.path.exists(os.path.join(flight_ws, ".wright"))
if flight["flight_ws_wright_exists"]:
    import pathlib
    flight["flight_ws_files"] = sorted(str(p.relative_to(flight_ws))
                                       for p in pathlib.Path(flight_ws).rglob("*"))[:12]
close_session(t2_sess["sid"])
e_res["flight_boundary"] = flight

# E4 maia_compile_verify boundary
maia = {}
c = Conn()
for label, params in [
    ("missing_source", {}),
    ("source_int", {"source": 5}),
    ("source_null", {"source": None}),
    ("source_empty", {"source": ""}),
    ("source_valid", {"source": "push 7\npush 5\nadd\nemit\nhalt"}),
    ("source_nul_control", {"source": "push 7\x00\nhalt\x01"}),
    ("source_unicode", {"source": "push 7 # \u00e9\nhalt"}),
    ("source_too_large_5k", {"source": "A" * 5000}),
    ("source_1MiB", {"source": " " * (1024 * 1024)}),
    ("max_steps_zero", {"source": "push 7\nhalt", "max_steps": 0}),
    ("max_steps_u64max", {"source": "push 7\nhalt", "max_steps": (1 << 64) - 1}),
    ("max_steps_neg", {"source": "push 7\nhalt", "max_steps": -1}),
    ("max_steps_str", {"source": "push 7\nhalt", "max_steps": "10"}),
    ("caps_u64max", {"source": "push 7\nhalt", "granted_caps": (1 << 64) - 1}),
    ("caps_neg", {"source": "push 7\nhalt", "granted_caps": -1}),
    ("caps_str", {"source": "push 7\nhalt", "granted_caps": "0"}),
]:
    st0 = proc_stats()
    t0 = time.monotonic()
    c.send_obj(req("maia_compile_verify", token=BOOT, params=params))
    r = c.recv_obj(6.0)
    dt = (time.monotonic() - t0) * 1000
    maia[label] = {"resp": short_resp(r), "ms": round(dt, 1),
                   "resp_bytes": len(msgpack.packb(r, use_bin_type=True)),
                   "rss_delta_kb": proc_stats()["rss_kb"] - st0["rss_kb"]}
c.close()
e_res["maia_boundary"] = maia

# E5 huge label on rde_session_open (256 KB, BOOT only)
st0 = proc_stats()
r_lbl, _fds = open_session_raw("k7-hugelabel", "ReadOnlyObserver", 0, "L" * (256 * 1024), False)
lbl_resp_bytes = len(msgpack.packb(r_lbl, use_bin_type=True))
if r_lbl.get("ok"):
    close_session(r_lbl.get("session_id"))
e_res["huge_label_256KB"] = {"ok": r_lbl.get("ok"), "tier": r_lbl.get("tier"),
                             "resp_bytes": lbl_resp_bytes,
                             "rss_before_kb": st0["rss_kb"],
                             "rss_after_kb": proc_stats()["rss_kb"]}
log("E_summary", results=e_res)

# ================= Stability =================
st1 = proc_stats()
time.sleep(0.6)
st2 = proc_stats()
rP, msP = ping(BOOT)
log("F_stability", proc_before_idle=st1, proc_after_idle=st2,
    idle_ticks_delta=st2.get("ticks", 0) - st1.get("ticks", 0),
    ping_ok=rP.get("ok"), ping_ms=round(msP, 2))
print("=== PROBE2 DONE ===", flush=True)
