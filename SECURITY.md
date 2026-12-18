# Security Policy — Wright MDE

## Supported versions

Security fixes land on `main` and in the latest tagged release. Older tags
receive fixes only when a maintainer explicitly announces an LTS line.

| Version | Supported |
|---|---|
| latest release (see `VERSION`) | yes |
| `main` (development) | yes |
| older tags | best effort |

## Reporting a vulnerability

Please **do not** open a public issue for security vulnerabilities.

Use GitHub Private Vulnerability Reporting for this repository
(Repository → Security → Advisories → Report a vulnerability), or contact a
maintainer privately through GitHub. Include:

- component and version/commit affected,
- reproduction steps and impact (what boundary breaks, what data/action),
- logs or a minimal proof of concept — with secrets redacted.

**Coordinated disclosure:** We aim to acknowledge reports within 3 business
days, confirm or request details within 10 business days, and ship a fix or
documented mitigation before public disclosure. We coordinate disclosure
timelines with reporters (target: 90 days for confirmed high-severity issues,
shorter if a fix is ready sooner).

**Safe harbor:** Good-faith security research conducted against your own
installations, test workspaces, or local mirrors that follows this policy is
authorized. Do not access other users' data, degrade service for others, or
publish exploit details before a fix is available. Reporters who follow
responsible disclosure will be credited in the fix announcement unless they
prefer anonymity.

## Hardened local posture

- **Local-only control plane:** the daemon listens on a Unix-domain socket in
  the operator's runtime directory and uses peer-credential checks. Loopback
  ports owned by decoy/honeypot services must not be treated as real services.
- **Deny-by-default RBAC:** mutating RPCs are tier-gated; unknown methods are
  denied; every allow/deny decision is appended to the keyed audit chain.
- **Scoped agent MCP bridge:** `scripts/wright_mcp_server.py` defaults to the
  `readonly` profile (`ReadOnlyObserver`, Tier 0), mints a revocable session via
  `rde_session_open` instead of replaying the bootstrap token, gates 121
  read-only RPCs under the readonly profile, restricts workspace roots to an
  allowlist (rejecting `/`, system directories, `$HOME` and sensitive
  dot-directories), blocks destructive/privileged/network/shell-wrapper
  commands, marks workspace output as untrusted data, redacts tokens, and logs
  policy denials to `~/.local/state/wright-sde/mcp-policy-denials.jsonl`.
- **Consent-gated autoconfig:** `scripts/wright_mcp_autoconfig.py` performs no
  agent configuration changes without interactive `y` or `--yes`; the UI runs
  it plan-only. Registration pins the server script SHA-256 in
  `~/.local/share/wright-sde/mcp-autoconfig.json` (`0600`); `--check` detects
  drift.
- **Rich-content sanitization:** HTML previews strip active tags, event
  handlers, dangerous URI schemes and remote/CSS loads before rendering in an
  air-gapped `QTextBrowser`.
- **Backup and restore:** `scripts/wright_backup.py` creates integrity-hashed
  whole-workspace archives with SQLite online snapshots, secret denylist
  exclusions, optional passphrase-based encryption, tamper-evident verify and
  refusal to restore into a non-empty directory.
- **Zero default telemetry:** no telemetry, analytics, update checks or crash
  reporting; outbound paths are inventoried in `docs/EGRESS.md`.

## Scope notes for reporters

- The daemon’s control plane is a local Unix-domain socket gated by RBAC
  tiers and peer credentials; the credential vault, sealed SHM arena, and
  mesh transport are the highest-assurance surfaces — reports there are
  prioritised.
- Operator-configured agent providers are outbound by design; a provider
  endpoint being reachable is not a vulnerability. Credential *leakage*
  (logs, audit chain, plaintext storage) is.
- Loopback-only listeners are intentional. A service binding beyond
  loopback without an explicit reviewed purpose is a reportable defect.
- The MCP bridge's command policy is defense in depth, not an OS sandbox;
  bypasses that achieve unauthorized writes, secret disclosure, or unintended
  network egress are in scope.

## Response targets

Maintainers aim to acknowledge reports within 3 business days and to ship a
fix or a documented mitigation for confirmed high-severity issues in the
next tagged release. These are targets run by a small volunteer team, not a
commercial SLA.
