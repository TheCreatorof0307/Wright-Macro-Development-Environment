#!/usr/bin/env python3
"""Pod K2 probe: RDE principals.db persistence corruption (tokens/secrets never printed)."""
from __future__ import annotations

import json
import os
import stat
from pathlib import Path

from k2_rpc import TempKernel

TIMING = {"kernel_us", "kernel_ns", "queue_wait_ns", "exec_ns"}


def compact(resp):
    return {k: v for k, v in resp.items() if k not in TIMING} if isinstance(resp, dict) else resp


def safe_principal_list(r):
    r = compact(r)
    return {"ok": r.get("ok"), "count": len(r.get("principals", [])),
            "actors": [p.get("actor_id") for p in r.get("principals", [])]}


def safe_enroll(r):
    secret = r.get("principal_secret")
    out = {k: v for k, v in compact(r).items() if k != "principal_secret"}
    out["has_secret"] = isinstance(secret, str) and len(secret) == 64
    return out


def pstate(p: Path):
    try:
        st = p.stat()
        return {"exists": True, "size": st.st_size, "mode": oct(stat.S_IMODE(st.st_mode))}
    except FileNotFoundError:
        return {"exists": False}


def main():
    k = TempKernel("rde")
    print(f"META root={k.root} principals_db={k.root / 'principals.db'}")
    pdb = k.root / "principals.db"
    trash = k.root / "trash"
    trash.mkdir(mode=0o700)
    try:
        k.start()
        r = compact(k.call("rde_principal_enroll", actor_id="auditor1", role="ReadOnlyObserver", tier=0))
        secret1 = r.get("principal_secret")
        print("RDE_ENROLL_VALID:", json.dumps(safe_enroll(r), sort_keys=True))
        print("RDE_LIST_VALID:", json.dumps(safe_principal_list(k.call("rde_principal_list")), sort_keys=True))
        print("RDE_PDB_AFTER_ENROLL:", json.dumps(pstate(pdb)))
        k.stop()

        # Restart with valid principals.db: hydration works.
        k.start()
        print("RDE_RESTART_LIST:", json.dumps(safe_principal_list(k.call("rde_principal_list")), sort_keys=True))
        if secret1:
            auth = compact(k.call("rde_principal_auth", principal_secret=secret1, label="probe-auth"))
            print("RDE_RESTART_AUTH_OK:", json.dumps({"ok": auth.get("ok"), "code": auth.get("code")}, sort_keys=True))
        k.stop()

        # Corrupt principals.db while stopped.
        os.rename(pdb, trash / "principals-valid.db")
        pdb.write_bytes(b"not a sqlite principals database\x00" * 50)
        os.chmod(pdb, 0o600)
        k.start()
        print("RDE_CORRUPT_PING:", json.dumps({"ok": compact(k.call("ping")).get("ok"), "alive": k.alive()}, sort_keys=True))
        print("RDE_CORRUPT_LIST_BEFORE:", json.dumps(safe_principal_list(k.call("rde_principal_list")), sort_keys=True))
        r2 = compact(k.call("rde_principal_enroll", actor_id="auditor2", role="ReadOnlyObserver", tier=0))
        secret2 = r2.get("principal_secret")
        print("RDE_CORRUPT_ENROLL:", json.dumps(safe_enroll(r2), sort_keys=True))
        print("RDE_CORRUPT_PDB_AFTER_ENROLL:", json.dumps(pstate(pdb)))
        print("RDE_CORRUPT_LIST_AFTER_ENROLL:", json.dumps(safe_principal_list(k.call("rde_principal_list")), sort_keys=True))
        k.stop()

        # Restart again: did auditor2 persist? (Expect empty list, secret invalid.)
        k.start()
        print("RDE_CORRUPT_RESTART_LIST:", json.dumps(safe_principal_list(k.call("rde_principal_list")), sort_keys=True))
        if secret2:
            auth2 = compact(k.call("rde_principal_auth", principal_secret=secret2, label="probe-auth2"))
            print("RDE_CORRUPT_RESTART_AUTH:", json.dumps({"ok": auth2.get("ok"), "code": auth2.get("code")}, sort_keys=True))
        k.stop()

        # Restore valid principals.db: old principal returns.
        os.rename(pdb, trash / "principals-corrupt.db")
        os.rename(trash / "principals-valid.db", pdb)
        k.start()
        print("RDE_RESTORED_LIST:", json.dumps(safe_principal_list(k.call("rde_principal_list")), sort_keys=True))
        if secret1:
            auth3 = compact(k.call("rde_principal_auth", principal_secret=secret1, label="probe-auth3"))
            print("RDE_RESTORED_AUTH_OK:", json.dumps({"ok": auth3.get("ok"), "code": auth3.get("code")}, sort_keys=True))
        k.stop()
    finally:
        if k.alive():
            k.stop()


if __name__ == "__main__":
    main()
