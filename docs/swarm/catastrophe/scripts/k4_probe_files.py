#!/usr/bin/env python3
"""K4 Probe 3d: over-4 MiB open/read-only/update paths (open_buffer, crud_read, crud_update, crud_create)."""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))
from k4_common import *  # noqa: F401,F403


def short_resp(r, maxlen=350):
    if not isinstance(r, dict):
        return repr(r)
    out = {}
    for k, v in r.items():
        if k in ("content",) and isinstance(v, str):
            out[k] = f"<str len={len(v)} prefix={v[:8]!r}>"
        else:
            out[k] = v
    return short(out, maxlen)


def main():
    paths = make_sandbox("files4m")
    sizes = {
        "exact4m.txt": 4 * 1024 * 1024,
        "over4m.txt": 4 * 1024 * 1024 + 1,
        "big5m.txt": 5 * 1024 * 1024,
        "big20m.txt": 20 * 1024 * 1024,
    }
    for name, sz in sizes.items():
        with open(os.path.join(paths["ws"], name), "wb") as f:
            chunk = (b"0123456789abcdef" * 4096)  # 64 KiB line-ish
            left = sz
            while left > 0:
                n = min(left, len(chunk))
                f.write(chunk[:n])
                left -= n
    import hashlib

    def sha(name):
        h = hashlib.sha256()
        with open(os.path.join(paths["ws"], name), "rb") as f:
            while True:
                b = f.read(1 << 20)
                if not b:
                    break
                h.update(b)
        return h.hexdigest()

    orig5 = sha("big5m.txt")

    proc, token = start_kerneld(paths)
    print(f"ready={bool(token)} stats={proc_stats(proc)}", flush=True)
    ctl = connect(paths["sock"], timeout=30.0)
    print("rss_baseline=" + str(proc_stats(proc).get("VmRSS")), flush=True)

    # open_buffer for each size
    for name in sizes:
        t0 = time.time()
        r = rpc(ctl, token, "open_buffer", {"path": name, "workspace_root": paths["ws"]}, timeout=60.0)
        dt = time.time() - t0
        spans = r.get("spans") if isinstance(r, dict) else None
        print(
            f"open_buffer {name}: dt={dt:.3f}s ok={r.get('ok')} byte_len={r.get('byte_len')} full_byte_len={r.get('full_byte_len')} "
            f"truncated_read_only={r.get('truncated_read_only')} line_count={r.get('line_count')} spans={len(spans) if isinstance(spans, list) else spans} "
            f"lang={r.get('lang')} kind={r.get('file_kind')} RSS={proc_stats(proc).get('VmRSS')}",
            flush=True,
        )

    # Repeat 20MiB open_buffer 5 times and check RSS retention.
    before = proc_stats(proc).get("VmRSS")
    for i in range(5):
        r = rpc(ctl, token, "open_buffer", {"path": "big20m.txt", "workspace_root": paths["ws"]}, timeout=60.0)
    after = proc_stats(proc).get("VmRSS")
    print(f"repeat_open20m_x5 ok={r.get('ok')} byte_len={r.get('byte_len')} full={r.get('full_byte_len')} RSS_before={before} RSS_after={after}", flush=True)

    # crud_read on 5 MiB and 20 MiB (default cap 4 MiB)
    for name in ("big5m.txt", "big20m.txt"):
        t0 = time.time()
        r = rpc(ctl, token, "crud_read", {"workspace_root": paths["ws"], "rel_path": name}, timeout=60.0)
        dt = time.time() - t0
        print(
            f"crud_read {name}: dt={dt:.3f}s ok={r.get('ok')} content_len={len(r.get('content','')) if isinstance(r.get('content'),str) else None} "
            f"byte_len={r.get('byte_len')} full_byte_len={r.get('full_byte_len')} truncated_read_only={r.get('truncated_read_only')} err={r.get('error')!r}",
            flush=True,
        )

    # crud_update on >4MiB file must fail closed with 0 bytes written.
    r = rpc(ctl, token, "crud_update", {"workspace_root": paths["ws"], "rel_path": "big5m.txt", "content": "small replacement\n", "run_premise": False}, timeout=30.0)
    print(f"crud_update big5m: {short_resp(r, 400)}", flush=True)
    print(f"big5m_unchanged={sha('big5m.txt') == orig5} size={os.path.getsize(os.path.join(paths['ws'],'big5m.txt'))}", flush=True)

    # crud_create with 5 MiB content (RPC frame < 16 MiB) - check whether write path enforces the 4 MiB editor cap.
    big_content = "X" * (5 * 1024 * 1024)
    t0 = time.time()
    r = rpc(ctl, token, "crud_create", {"workspace_root": paths["ws"], "rel_path": "created5m.txt", "kind": "file", "content": big_content, "overwrite": False}, timeout=60.0)
    print(f"crud_create 5MiB: dt={time.time()-t0:.3f}s {short_resp(r, 400)} size_on_disk={os.path.getsize(os.path.join(paths['ws'],'created5m.txt')) if os.path.exists(os.path.join(paths['ws'],'created5m.txt')) else None}", flush=True)
    r = rpc(ctl, token, "crud_update", {"workspace_root": paths["ws"], "rel_path": "created5m.txt", "content": "edit after create\n", "run_premise": False}, timeout=30.0)
    print(f"crud_update created5m: {short_resp(r, 400)}", flush=True)

    # open_buffer outside workspace confinement? (workspace selected -> external should be blocked)
    r = rpc(ctl, token, "open_buffer", {"path": "/etc/hostname", "workspace_root": paths["ws"]}, timeout=10.0)
    print(f"open_buffer external /etc/hostname: {short_resp(r, 300)}", flush=True)

    ctl.close()
    print(f"final_stats={proc_stats(proc)}", flush=True)
    print(f"kerneld_exit={stop_proc(proc)} sandbox={paths['base']}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
