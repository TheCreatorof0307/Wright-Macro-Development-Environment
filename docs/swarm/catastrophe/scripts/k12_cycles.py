#!/usr/bin/env python3
"""K12 repeated start/stop cycle stability quantification (>=10 cycles)."""

from __future__ import annotations

import json
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import k12_chaos_harness as H  # noqa: E402

OUT = Path("/tmp/opencode/catsweep-k12-results/cycles.json")


def resp_ok(r: H.RpcResult) -> bool:
    return bool(r.ok and isinstance(r.resp, dict) and r.resp.get("ok"))


def main() -> int:
    sb = H.new_sandbox("cycles")
    raw = []
    cycles = []
    try:
        d = H.Daemon(sb, "cycle")
        for i in range(12):
            sr = d.start(timeout=8.0)
            rec = {"cycle": i, "start_ok": sr.ok, "boot_ms": sr.boot_ms,
                   "start_exit": sr.exit_code, "log_tail": sr.stderr_tail[-160:]}
            if sr.ok:
                ping = sb.rpc("ping")
                ks = sb.rpc("mde_policy_kill_switch", {
                    "workspace_root": str(sb.ws), "active": (i % 2 == 0),
                    "reason": f"cycle-{i}",
                })
                cp = sb.rpc("flight_checkpoint_save", {
                    "workspace_root": str(sb.ws), "checkpoint_id": f"cp-cycle-{i}",
                    "run_id": f"run-cycle-{i}", "active_stage": "cycle",
                    "pending_tasks": [f"task-{i}"], "owner_pid": 4000000,
                })
                # capture children before stopping
                import psutil
                try:
                    kids = [c.pid for c in psutil.Process(d.proc.pid).children(recursive=True)]
                except Exception:
                    kids = []
                signal_kind = "SIGTERM" if i % 2 == 0 else "SIGKILL"
                if signal_kind == "SIGTERM":
                    stop = d.stop_sigterm(timeout=5.0)
                else:
                    stop = d.stop_sigkill()
                time.sleep(0.25)
                orphans = []
                for pid in kids:
                    try:
                        if psutil.pid_exists(pid):
                            orphans.append(pid)
                    except Exception:
                        pass
                stale_sock = sb.sock.exists() or sb.sock.is_symlink()
                stale_tok = sb.token_path.exists()
                rec.update({"ping_ok": resp_ok(ping), "kill_switch_ok": resp_ok(ks),
                            "checkpoint_ok": resp_ok(cp), "signal": signal_kind,
                            "stop": stop, "orphans": orphans,
                            "stale_socket": stale_sock, "stale_token": stale_tok})
                raw.append(f"cycle {i:02d}: {signal_kind} start_ok=True boot_ms={round(sr.boot_ms or 0,1)} ping={resp_ok(ping)} ks={resp_ok(ks)} cp={resp_ok(cp)} stop_rc={stop['exit_code']} stop_ms={stop['elapsed_ms']} orphans={len(orphans)} stale_sock={stale_sock} stale_tok={stale_tok}")
            else:
                raw.append(f"cycle {i:02d}: start_ok=False exit={sr.exit_code} stderr={sr.stderr_tail[-160:]!r}")
                d = H.Daemon(sb, f"cycle-retry-{i}")
            cycles.append(rec)
        # After final cycle, start once and verify latest persisted state reads OK.
        d_final = H.Daemon(sb, "final")
        sr_f = d_final.start(timeout=8.0)
        st = sb.rpc("mde_policy_status", {"workspace_root": str(sb.ws)})
        runs = sb.rpc("flight_list_runs", {"workspace_root": str(sb.ws)})
        final_state = {"start_ok": sr_f.ok, "boot_ms": sr_f.boot_ms,
                       "policy_status_ok": resp_ok(st), "kill_switch": st.resp.get("kill_switch_active") if isinstance(st.resp, dict) else None,
                       "runs_ok": resp_ok(runs),
                       "run_count": len(runs.resp.get("runs", [])) if isinstance(runs.resp, dict) else None}
        raw.append(f"final verify: start_ok={sr_f.ok} boot_ms={round(sr_f.boot_ms or 0,1)} policy_ok={resp_ok(st)} ks={final_state['kill_switch']} runs_ok={resp_ok(runs)} runs={final_state['run_count']}")
        if d_final.alive():
            d_final.stop_sigterm()
    finally:
        cleanup = sb.cleanup()

    starts = [c for c in cycles if c.get("start_ok")]
    boots = [c["boot_ms"] for c in starts if c.get("boot_ms")]
    summary = {
        "total_cycles": len(cycles),
        "start_successes": len(starts),
        "start_failures": len(cycles) - len(starts),
        "intentional_exits": {"SIGTERM": sum(1 for c in cycles if c.get("signal") == "SIGTERM"),
                              "SIGKILL": sum(1 for c in cycles if c.get("signal") == "SIGKILL")},
        "hangs_or_timeouts": sum(1 for c in cycles if c.get("start_ok") and c.get("stop", {}).get("needed_sigkill")),
        "orphan_workers_total": sum(len(c.get("orphans", [])) for c in cycles),
        "recovery_failures": sum(1 for c in cycles if not c.get("start_ok") or not c.get("ping_ok", False)),
        "stale_socket_after_stop": sum(1 for c in cycles if c.get("stale_socket")),
        "stale_token_after_stop": sum(1 for c in cycles if c.get("stale_token")),
        "boot_ms_min": min(boots) if boots else None,
        "boot_ms_median": statistics.median(boots) if boots else None,
        "boot_ms_max": max(boots) if boots else None,
        "final_state": final_state if 'final_state' in dir() else None,
        "cleanup_leftovers": cleanup.get("leftovers"),
        "cleanup_killed_extra": cleanup.get("killed_extra"),
    }
    raw.append("SUMMARY " + json.dumps(summary, sort_keys=True))
    res = H.Results(OUT)
    res.add("K12-24", "Repeated start/stop cycles (12x alternating SIGTERM/SIGKILL) quantification", "cycle_stability",
            "INFO", "VERIFIED", "k12_cycles.py", {"cycles": cycles, "summary": summary}, raw,
            ["crates/wright-kerneld/src/main.rs:15967", "crates/wright-kerneld/src/main.rs:16305"])
    res.flush()
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
