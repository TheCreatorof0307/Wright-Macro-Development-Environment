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

Reporters who follow responsible disclosure will be credited in the fix
announcement unless they prefer anonymity.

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

## Response targets

Maintainers aim to acknowledge reports within 3 business days and to ship a
fix or a documented mitigation for confirmed high-severity issues in the
next tagged release. These are targets run by a small volunteer team, not a
commercial SLA.
