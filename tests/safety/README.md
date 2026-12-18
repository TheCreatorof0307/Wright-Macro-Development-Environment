# Safety Regression Tests

Stdlib-only `unittest` suite covering the production hardening P0 controls for
Wright MDE. Run serially with:

```bash
python3 -m unittest discover -s tests/safety -v
```

Coverage mapping to the 2026-12-18 AI/agent safety research dossier:

| Test file | Controls | Dossier IDs |
|---|---|---|
| `test_mcp_bridge_security.py` | scoped MCP session profiles (readonly default), session-minting RPC removed from allowlist, workspace allowlist and unbounded-root refusal, command policy (destructive/network/privileged/shell wrappers/force-push), shell opt-in gate, token-file permission checks, secret redaction, invalid profile fail-closed | RT-05, RT-07, RT-08, RT-09, RT-11, RT-12, RT-13, R-01, R-02, R-03 |
| `test_autoconfig_consent.py` | plan-only default/`--quiet`/dry-run, interactive accept/decline, `--yes` registration, existing-agent non-modification, SHA-256 pin manifest, drift detection via `--check` | R-06, RT-14 |
| `test_backup.py` | workspace backup create/verify/restore, secret and symlink exclusion, SQLite online snapshot, encrypted archive round-trip, wrong-passphrase refusal, tamper detection, non-empty restore refusal | Dossier 03 P0-1, RT-26 |

Live-kernel end-to-end checks (scoped session minting, readonly write denial,
worker echo allowed, elevated provision/write/read, token redaction on a secret
read attempt) were exercised directly against the running kernel on
2026-12-18; add `-m live` style integration tests when a hermetic daemon
fixture is available in CI.
