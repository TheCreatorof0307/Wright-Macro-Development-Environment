#!/usr/bin/env python3
"""Pod K3 probe: recovery after integrity error, restart token replay, anchor determinism."""
import os, sys, json
sys.path.insert(0, os.path.dirname(__file__))
from k3_rpc import Kernel

def line(tag, resp):
    # no tokens/secrets are printed; only ok/status/error/anchor/bit fields
    keep = {k: v for k, v in resp.items() if k in
            ("ok", "code", "error", "status", "chain_valid", "bit_exact_match",
             "reproduced_bundle_blake3", "anchor_mac", "events_replayed")}
    print(f"[{tag}] {json.dumps(keep, sort_keys=True)}")

def main():
    k = Kernel("recover").start()
    try:
        ws = k.root / "ws"
        ws.mkdir(mode=0o700, exist_ok=True)
        H = "a" * 64
        for st in ["compile", "test"]:
            k.call("flight_record_event", {"workspace_root": str(ws), "run_id": "r",
                "stage": st, "input_blake3": H, "output_blake3": H, "exit_code": 0})
        a1 = k.call("flight_list_runs", {"workspace_root": str(ws)})
        a2 = k.call("flight_list_runs", {"workspace_root": str(ws)})
        print(f"[recover.anchor_deterministic] same={a1.get('anchor_mac') == a2.get('anchor_mac')} len={len(a1.get('anchor_mac',''))}")
        # break anchor, verify error, restore anchor, verify recovery without daemon wedge
        ap = ws / ".wright/flight_recorder.anchor"
        orig = ap.read_bytes()
        bad = ("0" if orig[:1] != b"0" else "1").encode() + orig[1:]
        ap.write_bytes(bad)
        line("recover.tampered_anchor", k.call("flight_list_runs", {"workspace_root": str(ws)}))
        line("recover.ping_during_error", {"ok": k.call("ping").get("ok")})
        ap.write_bytes(orig)
        os.chmod(ap, 0o600)
        line("recover.after_anchor_restore", k.call("flight_list_runs", {"workspace_root": str(ws)}))

        # session token across daemon restart must be rejected
        s = k.call("rde_session_open", {"actor_id": "persist-test", "role": "NmiWorker", "requested_tier": 1, "label": "p"})
        old_tok = s.get("session_token")
        old_sid = s.get("session_id")
        print(f"[recover.session_open] ok={s.get('ok')} sid_len={len(old_sid or '')} token_len={len(old_tok or '')}")
        line("recover.old_token_before_restart", {"ok": k.call("ping", token=old_tok).get("ok")})
        k.restart()
        line("recover.old_token_after_restart", k.call("ping", token=old_tok))
        line("recover.new_bootstrap_ping", {"ok": k.call("ping").get("ok")})
        line("recover.old_sid_after_restart", k.call("rde_audit_log", {"limit": 1}, token=old_tok))
    finally:
        k.stop()
        print(f"[k3-recover] sandbox={k.root}")

if __name__ == "__main__":
    main()
