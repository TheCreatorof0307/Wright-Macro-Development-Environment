# Signed Extensions

Wright MDE extensions are signed, permission-declared workloads stored under
`<workspace>/.wright/extensions/<extension-id>/`. They are discovered and
verified by `crates/wright-kerneld/src/extensions.rs` and exposed through
`extension_list` (Tier 0) and `extension_run` (Tier 2). No extension code runs
during discovery, listing, or daemon startup.

## Package layout

```
<workspace>/.wright/extensions/
  trusted_publishers                 # optional workspace trust pins (one BLAKE3 fingerprint per line)
  <extension-id>/
    manifest.json                    # schema wright-extension-manifest-v1
    manifest.pem                     # ML-DSA-65 publisher public key (PEM)
    manifest.sig                     # ML-DSA-65 signature hex over canonical manifest digest
    <entry_exec>                     # executable relative to the extension directory
```

`<extension-id>` must match the manifest `id` (characters `A-Za-z0-9._-`,
1–128 bytes). Directory, manifest, entry, PEM and signature files are checked
with symlink-rejecting metadata checks; the entry must be a regular
executable file inside the extension directory, 1 byte–4 MiB.

## Manifest

```json
{
  "schema": "wright-extension-manifest-v1",
  "id": "com.mallard.hello-viewer",
  "name": "Hello Viewer",
  "version": "1.0.0",
  "api_version": 1,
  "description": "Sample signed extension adding a viewer and command",
  "publisher": "Mallard Company",
  "permissions": ["command", "viewer"],
  "entry_kind": "command",
  "entry_exec": "run.sh",
  "entry_hash": "<BLAKE3 hex of the entry file>"
}
```

- Supported permissions / entry kinds: `command`, `viewer`, `importer`,
  `exporter`. `entry_kind` must be declared in `permissions`.
- `entry_hash` must equal the actual BLAKE3 hash of the entry file; mismatch
  reports `invalid` and refuses execution.
- `api_version` must be `1`.

## Canonical form and signature

The signed bytes are the UTF-8 canonical text (LF lines, trailing newline):

```
schema
id
name
version
api_version
description
publisher
permissions (comma-separated, in manifest order)
entry_kind
entry_exec
entry_hash
```

`root_hex = BLAKE3(canonical_bytes)` and `manifest.sig` is the ML-DSA-65
signature over `root_hex` under domain `wright-extension-manifest-v1`. This is
the same envelope produced by:

```bash
wright-kerneld pq-sign --input canonical.txt --domain wright-extension-manifest-v1 \
  --key-dir <publisher-key-dir> --json
```

Put the envelope's `signature_hex` in `manifest.sig` and its `public_pem` in
`manifest.pem`. The publisher fingerprint is `BLAKE3(public_pem)` (the
envelope's `public_fingerprint`).

## Publisher trust

A valid signature proves integrity, not who signed it. Execution requires the
publisher fingerprint in one of:

- `$WRIGHT_EXTENSION_TRUSTED_PUBLISHERS` (colon-separated fingerprints),
- `<workspace>/.wright/extensions/trusted_publishers` (one 64-hex fingerprint
  per line; `#` comments allowed),
- `$XDG_DATA_HOME/wright-sde/extension-publishers.txt` or
  `~/.local/share/wright-sde/extension-publishers.txt`.

Status values reported by `extension_list`:

| Status | Meaning |
|---|---|
| `verified` | Signature, entry hash and permissions valid, publisher trusted, not disabled |
| `untrusted_publisher` | Valid signature but fingerprint not in the trust store (execution refused) |
| `unsigned` | Missing/unreadable `manifest.pem` or `manifest.sig` (refused) |
| `invalid_signature` | Signature/verification failed (refused) |
| `disabled` | `.disabled` marker present in the extension directory (refused) |
| `invalid` | Parse/shape/hash/entry error (refused) |

## Running

```
extension_list {"workspace_root": "<workspace>"}
extension_run  {"workspace_root": "<workspace>", "extension_id": "com.mallard.hello-viewer", "args": ["world"], "timeout_ms": 5000}
```

CLI:

```bash
wright-kerneld extension list --workspace <workspace> --socket <path> --json
wright-kerneld extension run com.mallard.hello-viewer --workspace <workspace> --arg world --socket <path> --json
```

`extension_run` is Tier 2 (`RdeTier::Tier2Execute`), an audited mutation and
blocked by the sovereignty kill switch when armed. The entry executes in its
own process group with a cleared environment (only `PATH=/usr/bin:/bin`,
locale, `HOME`, `WRIGHT_WORKSPACE_ROOT`, `WRIGHT_EXTENSION_ID`,
`WRIGHT_EXTENSION_DIR`), bounded output (64 KiB each stream) and a timeout
(default 5 s, max 30 s) that kills the whole process group. It is not a
network namespace isolation boundary; run only explicitly trusted extensions.

Removing an extension directory or adding `.disabled` never modifies
workspace files. The sample extension lives at
`integrations/extensions/com.mallard.hello-viewer/` and verifies in the
`extensions::tests::repo_sample_extension_manifest_and_signature_verify` unit
test.
