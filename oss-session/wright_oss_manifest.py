#!/usr/bin/env python3
"""Sovereign Ecosystem Artifact Attestation Manifest for Wright OSS v5.0.

Attests the PolyARCH Wright OSS ecosystem artifacts (Wright SDE binaries and
session launcher, Wright OSS sources, Konektika SEI runtime artifacts, TENSA
immune-system sources, and the SaaS.Dex MCP server) into one deterministic
manifest, then verifies a saved manifest against the live filesystem.

Security invariants
-------------------
- Read-only: artifacts are never modified.
- No network: no socket is ever created or opened.
- Secret-safe: names matching the credential denylist are never opened. Their
  entry records ``sha256 = None`` and ``secret_denied = True``.
- Symlinks are attested with ``lstat`` metadata only and are never followed
  while hashing (``O_NOFOLLOW``).

Determinism
-----------
``manifest_sha256`` is the SHA-256 of the canonical (sorted-key, compact) JSON
array of artifact entries. ``timestamp_utc`` is deliberately excluded, so an
identical filesystem state always yields an identical ``manifest_sha256``.

Operator: M. Host: PolyARCH.
"""

import argparse
import hashlib
import json
import os
import sys
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

SCHEMA_VERSION = "wright-oss-manifest-v1"
GENERATOR = "wright_oss_manifest.py"
TIMESTAMP_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
HASH_CHUNK_SIZE = 1024 * 1024

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_DRIFT = 2

STATUS_VERIFIED = "VERIFIED"
STATUS_MODIFIED = "MODIFIED"
STATUS_MISSING = "MISSING"
STATUS_ADDED = "ADDED"
STATUS_ORDER = (STATUS_VERIFIED, STATUS_MODIFIED, STATUS_MISSING, STATUS_ADDED)

STATE_FIELDS = (
    "exists",
    "entry_type",
    "is_symlink",
    "size_bytes",
    "mode_octal",
    "sha256",
)


class ManifestError(ValueError):
    """A saved manifest is unreadable, malformed, or unsupported."""


class SecretPathError(ValueError):
    """A credential-like path was about to be opened."""


@dataclass(frozen=True, slots=True)
class ArtifactSpec:
    """A named ecosystem artifact to attest."""

    component: str
    name: str
    path: str

    def __post_init__(self) -> None:
        if not self.component or not self.name:
            raise ValueError("artifact component and name must be non-empty")
        if not Path(self.path).is_absolute():
            raise ValueError(f"artifact path must be absolute: {self.path!r}")


@dataclass(frozen=True, slots=True)
class ArtifactEntry:
    """The attested state of one artifact path at generation time."""

    component: str
    name: str
    path: str
    exists: bool
    entry_type: str
    size_bytes: int | None
    mode_octal: str | None
    sha256: str | None
    is_symlink: bool
    secret_denied: bool = False
    error: str | None = None

    @property
    def sort_key(self) -> tuple[str, str, str]:
        return (self.component, self.name, self.path)

    def to_dict(self) -> dict[str, object]:
        return {
            "component": self.component,
            "name": self.name,
            "path": self.path,
            "exists": self.exists,
            "entry_type": self.entry_type,
            "size_bytes": self.size_bytes,
            "mode_octal": self.mode_octal,
            "sha256": self.sha256,
            "is_symlink": self.is_symlink,
            "secret_denied": self.secret_denied,
            "error": self.error,
        }


@dataclass(frozen=True, slots=True)
class Manifest:
    """A complete generated attestation manifest."""

    timestamp_utc: str
    artifacts: tuple[ArtifactEntry, ...]

    @property
    def manifest_sha256(self) -> str:
        return manifest_digest(self.artifacts)

    @property
    def present_count(self) -> int:
        return sum(1 for entry in self.artifacts if entry.exists)

    @property
    def absent_count(self) -> int:
        return len(self.artifacts) - self.present_count

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": SCHEMA_VERSION,
            "generator": GENERATOR,
            "timestamp_utc": self.timestamp_utc,
            "artifact_count": len(self.artifacts),
            "present_count": self.present_count,
            "absent_count": self.absent_count,
            "manifest_sha256": self.manifest_sha256,
            "artifacts": [entry.to_dict() for entry in self.artifacts],
        }


@dataclass(frozen=True, slots=True)
class LoadedManifest:
    """A validated manifest read back from disk."""

    path: str
    timestamp_utc: str | None
    manifest_sha256: str | None
    artifacts: tuple[dict[str, object], ...]


@dataclass(frozen=True, slots=True)
class VerifyEntry:
    """Per-artifact verification outcome."""

    component: str
    name: str
    path: str
    status: str
    reasons: tuple[str, ...] = ()
    expected: dict[str, object] | None = None
    actual: dict[str, object] | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "component": self.component,
            "name": self.name,
            "path": self.path,
            "status": self.status,
            "reasons": list(self.reasons),
            "expected": self.expected,
            "actual": self.actual,
        }


@dataclass(frozen=True, slots=True)
class VerifyResult:
    """The full verification report for one saved manifest."""

    manifest_path: str
    manifest_timestamp_utc: str | None
    integrity_expected: str | None
    integrity_actual: str
    integrity_valid: bool
    entries: tuple[VerifyEntry, ...]
    summary: dict[str, int]

    @property
    def drift(self) -> bool:
        if not self.integrity_valid:
            return True
        return any(
            self.summary[status]
            for status in (STATUS_MODIFIED, STATUS_MISSING, STATUS_ADDED)
        )

    @property
    def status(self) -> str:
        return "DRIFT" if self.drift else "MATCH"

    @property
    def exit_code(self) -> int:
        return EXIT_DRIFT if self.drift else EXIT_OK

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": SCHEMA_VERSION,
            "manifest_path": self.manifest_path,
            "manifest_timestamp_utc": self.manifest_timestamp_utc,
            "manifest_integrity": {
                "expected_sha256": self.integrity_expected,
                "actual_sha256": self.integrity_actual,
                "valid": self.integrity_valid,
            },
            "status": self.status,
            "summary": {status: self.summary[status] for status in STATUS_ORDER},
            "entries": [entry.to_dict() for entry in self.entries],
        }


DEFAULT_ARTIFACT_GROUPS: tuple[tuple[str, tuple[tuple[str, str], ...]], ...] = (
    (
        "wright-sde",
        (
            ("wright-kerneld", "/mnt/kira1/build/cargo/release/wright-kerneld"),
            ("wright-ui", "/mnt/kira1/build/wright-sde/cmake/wright-ui"),
            (
                "launch_nested_oss_session.sh",
                "/home/kira0/wright-sde/oss-session/launch_nested_oss_session.sh",
            ),
        ),
    ),
    (
        "wright-oss",
        (
            ("wright_oss.bin", "/home/kira0/wright-oss/build/wright_oss.bin"),
            ("maia_runtime.c", "/home/kira0/wright-oss/kernel/maia_runtime.c"),
        ),
    ),
    (
        "konektika-sei",
        (
            ("bound", "/home/kira0/konektika-unified/bound/bin/bound"),
            ("manta_ctl_mcp.py", "/home/kira0/konektika-unified/manta/manta_ctl_mcp.py"),
            ("manta-gateway", "/home/kira0/konektika-unified/manta/go/manta-gateway"),
            ("wheat-python", "/home/kira0/konektika-unified/wheatml/bin/wheat-python"),
        ),
    ),
    (
        "tensa-immune",
        (
            ("blockchain.py", "/home/kira0/tensa/python/blockchain.py"),
            (
                "apply_hardened_deploy.sh",
                "/home/kira0/tensa/scripts/apply_hardened_deploy.sh",
            ),
            ("tensa-decoy.service", "/home/kira0/decoy_layer/tensa-decoy.service"),
        ),
    ),
    (
        "saas-dex",
        (
            (
                "saas_dex_mcp.py",
                "/home/kira0/Downloads/Account- SaaS Dex/enterprise/saas_dex_mcp.py",
            ),
        ),
    ),
)

DEFAULT_ARTIFACTS: tuple[ArtifactSpec, ...] = tuple(
    ArtifactSpec(component=component, name=name, path=path)
    for component, entries in DEFAULT_ARTIFACT_GROUPS
    for name, path in entries
)

SECRET_EXACT_NAMES = frozenset(
    {
        ".env",
        ".secrets.env",
        ".redis_password",
        ".konektika_db_env",
        ".tensa_env",
        ".npmrc",
        ".autonomous_secret.key",
        "usb_passwords.txt",
        "tensa_config.json.gpg",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
    }
)

SECRET_SUFFIXES = (
    ".env",
    ".key",
    ".gpg",
    ".pem",
    ".p12",
    ".pfx",
    ".jks",
    ".keystore",
    ".secret",
    ".secrets",
)


def is_secret_path(path: str | os.PathLike[str]) -> bool:
    """Return True when a path looks like a credential store.

    Matching is by basename only and is deliberately conservative: it is far
    safer to skip hashing a harmless file than to read a secret.
    """

    name = Path(os.fspath(path)).name.lower()
    if not name:
        return False
    if name in SECRET_EXACT_NAMES:
        return True
    if name.startswith(".env."):
        return True
    return name.endswith(SECRET_SUFFIXES)


def utc_timestamp(moment: datetime | None = None) -> str:
    """Format a UTC timestamp; naive datetimes are treated as UTC."""

    value = moment or datetime.now(timezone.utc)
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).strftime(TIMESTAMP_FORMAT)


def stream_sha256(
    path: str | os.PathLike[str], chunk_size: int = HASH_CHUNK_SIZE
) -> str:
    """Stream a file through SHA-256 without ever following a symlink.

    Raises :class:`SecretPathError` before opening a credential-like path and
    ``OSError`` for unreadable or non-regular targets.
    """

    target = Path(path)
    if is_secret_path(target):
        raise SecretPathError(f"refusing to hash secret-pattern path: {target}")
    if chunk_size <= 0:
        raise ValueError(f"chunk_size must be positive, got {chunk_size}")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(target, flags)
    try:
        digest = hashlib.sha256()
        with os.fdopen(descriptor, "rb") as handle:
            descriptor = -1
            while chunk := handle.read(chunk_size):
                digest.update(chunk)
        return digest.hexdigest()
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def collect_artifact(spec: ArtifactSpec) -> ArtifactEntry:
    """Attest one artifact path with lstat metadata and a content hash.

    ``exists`` is False when the path is absent or cannot be attested at all;
    ``entry_type`` then reads ``missing`` or ``inaccessible``. Only regular,
    non-symlink files are hashed, and only when their name is not denied.
    """

    target = Path(spec.path)
    denied = is_secret_path(target)

    try:
        info = target.lstat()
    except (FileNotFoundError, NotADirectoryError):
        return ArtifactEntry(
            component=spec.component,
            name=spec.name,
            path=spec.path,
            exists=False,
            entry_type="missing",
            size_bytes=None,
            mode_octal=None,
            sha256=None,
            is_symlink=False,
            secret_denied=denied,
        )
    except OSError as exc:
        return ArtifactEntry(
            component=spec.component,
            name=spec.name,
            path=spec.path,
            exists=False,
            entry_type="inaccessible",
            size_bytes=None,
            mode_octal=None,
            sha256=None,
            is_symlink=False,
            secret_denied=denied,
            error=f"{type(exc).__name__}: {exc.strerror or exc}",
        )

    is_symlink = target.is_symlink()
    if is_symlink:
        entry_type = "symlink"
    elif target.is_dir():
        entry_type = "dir"
    elif target.is_file():
        entry_type = "file"
    else:
        entry_type = "other"

    sha256: str | None = None
    error: str | None = None
    if entry_type == "file" and not denied:
        try:
            sha256 = stream_sha256(target)
        except OSError as exc:
            error = f"{type(exc).__name__}: {exc.strerror or exc}"

    return ArtifactEntry(
        component=spec.component,
        name=spec.name,
        path=spec.path,
        exists=True,
        entry_type=entry_type,
        size_bytes=info.st_size,
        mode_octal=format(info.st_mode & 0o7777, "04o"),
        sha256=sha256,
        is_symlink=is_symlink,
        secret_denied=denied,
        error=error,
    )


def canonical_json(value: object) -> str:
    """Serialize deterministically: sorted keys, compact separators, ASCII."""

    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def entry_sort_key(entry: dict[str, object]) -> tuple[str, str, str]:
    return (
        str(entry.get("component", "")),
        str(entry.get("name", "")),
        str(entry.get("path", "")),
    )


def manifest_digest(entries: Iterable[ArtifactEntry | dict[str, object]]) -> str:
    """SHA-256 over the canonical sorted JSON array of artifact entries."""

    payload = [
        entry.to_dict() if isinstance(entry, ArtifactEntry) else dict(entry)
        for entry in entries
    ]
    payload.sort(key=entry_sort_key)
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def build_manifest(
    artifacts: Iterable[ArtifactSpec] = DEFAULT_ARTIFACTS,
    *,
    timestamp: datetime | None = None,
) -> Manifest:
    """Attest every artifact and assemble a canonically ordered manifest."""

    entries = tuple(
        sorted(
            (collect_artifact(spec) for spec in artifacts),
            key=lambda entry: entry.sort_key,
        )
    )
    return Manifest(timestamp_utc=utc_timestamp(timestamp), artifacts=entries)


def write_manifest(manifest: Manifest, output: str | os.PathLike[str]) -> Path:
    """Write a manifest as pretty JSON and return the written path."""

    target = Path(output)
    if is_secret_path(target):
        raise SecretPathError(f"refusing to write manifest to secret-pattern path: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(manifest.to_dict(), indent=2) + "\n", encoding="utf-8"
    )
    return target


def load_manifest(path: str | os.PathLike[str]) -> LoadedManifest:
    """Read and structurally validate a saved manifest."""

    target = Path(path)
    if is_secret_path(target):
        raise SecretPathError(f"refusing to read secret-pattern manifest path: {target}")
    try:
        raw = target.read_text(encoding="utf-8")
    except OSError as exc:
        raise ManifestError(f"cannot read manifest {target}: {exc}") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ManifestError(f"manifest is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ManifestError("manifest root must be a JSON object")

    schema = data.get("schema_version")
    if schema != SCHEMA_VERSION:
        raise ManifestError(
            f"unsupported schema_version: {schema!r} (expected {SCHEMA_VERSION!r})"
        )

    raw_artifacts = data.get("artifacts")
    if not isinstance(raw_artifacts, list) or not raw_artifacts:
        raise ManifestError("manifest 'artifacts' must be a non-empty JSON array")

    artifacts: list[dict[str, object]] = []
    seen: set[str] = set()
    for index, entry in enumerate(raw_artifacts):
        if not isinstance(entry, dict):
            raise ManifestError(f"artifact[{index}] must be a JSON object")
        for key in ("component", "name", "path", "exists"):
            if key not in entry:
                raise ManifestError(f"artifact[{index}] missing required field {key!r}")
        entry_path = entry["path"]
        if not isinstance(entry_path, str) or not Path(entry_path).is_absolute():
            raise ManifestError(f"artifact[{index}].path must be an absolute string")
        if entry_path in seen:
            raise ManifestError(f"artifact[{index}] duplicates path {entry_path!r}")
        seen.add(entry_path)
        artifacts.append(dict(entry))

    digest = data.get("manifest_sha256")
    timestamp = data.get("timestamp_utc")
    return LoadedManifest(
        path=str(target),
        timestamp_utc=timestamp if isinstance(timestamp, str) else None,
        manifest_sha256=digest if isinstance(digest, str) else None,
        artifacts=tuple(artifacts),
    )


def state_snapshot(entry: dict[str, object]) -> dict[str, object]:
    """Project an entry onto the fields that verification compares."""

    return {field: entry.get(field) for field in STATE_FIELDS}


def classify_entry(
    path: str, expected: dict[str, object] | None, actual: ArtifactEntry
) -> VerifyEntry:
    """Classify one path as VERIFIED, MODIFIED, MISSING or ADDED."""

    component = actual.component
    name = actual.name
    if expected is not None:
        component = str(expected.get("component") or component)
        name = str(expected.get("name") or name)
    actual_state = state_snapshot(actual.to_dict())

    if expected is None:
        return VerifyEntry(
            component=component,
            name=name,
            path=path,
            status=STATUS_ADDED,
            reasons=("not present in manifest",),
            expected=None,
            actual=actual_state,
        )

    expected_state = state_snapshot(expected)
    expected_exists = bool(expected.get("exists"))

    if expected_exists and not actual.exists:
        return VerifyEntry(
            component=component,
            name=name,
            path=path,
            status=STATUS_MISSING,
            reasons=("path no longer exists",),
            expected=expected_state,
            actual=actual_state,
        )
    if not expected_exists and actual.exists:
        return VerifyEntry(
            component=component,
            name=name,
            path=path,
            status=STATUS_ADDED,
            reasons=("path now exists",),
            expected=expected_state,
            actual=actual_state,
        )
    if not expected_exists and not actual.exists:
        return VerifyEntry(
            component=component,
            name=name,
            path=path,
            status=STATUS_VERIFIED,
            expected=expected_state,
            actual=actual_state,
        )

    reasons = tuple(
        field
        for field in STATE_FIELDS
        if expected_state.get(field) != actual_state.get(field)
    )
    return VerifyEntry(
        component=component,
        name=name,
        path=path,
        status=STATUS_MODIFIED if reasons else STATUS_VERIFIED,
        reasons=reasons,
        expected=expected_state,
        actual=actual_state,
    )


def verify_manifest(
    manifest_path: str | os.PathLike[str],
    artifacts: Iterable[ArtifactSpec] = DEFAULT_ARTIFACTS,
) -> VerifyResult:
    """Verify a saved manifest against the live filesystem.

    Every saved path is re-attested even if it is no longer configured. Extra
    configured artifacts that now exist are reported as ADDED.
    """

    loaded = load_manifest(manifest_path)
    saved_by_path = {str(entry["path"]): entry for entry in loaded.artifacts}

    specs_by_path: dict[str, ArtifactSpec] = {}
    for entry in loaded.artifacts:
        entry_path = str(entry["path"])
        specs_by_path[entry_path] = ArtifactSpec(
            component=str(entry.get("component") or "unknown"),
            name=str(entry.get("name") or Path(entry_path).name),
            path=entry_path,
        )
    for spec in artifacts:
        specs_by_path.setdefault(spec.path, spec)

    current_by_path = {
        path: collect_artifact(spec) for path, spec in specs_by_path.items()
    }
    interesting_paths = set(saved_by_path) | {
        path for path, entry in current_by_path.items() if entry.exists
    }
    report_entries = tuple(
        classify_entry(path, saved_by_path.get(path), current_by_path[path])
        for path in sorted(interesting_paths)
    )

    summary = {status: 0 for status in STATUS_ORDER}
    for entry in report_entries:
        summary[entry.status] += 1

    actual_digest = manifest_digest(loaded.artifacts)
    integrity_valid = (
        loaded.manifest_sha256 is not None
        and loaded.manifest_sha256 == actual_digest
    )
    return VerifyResult(
        manifest_path=loaded.path,
        manifest_timestamp_utc=loaded.timestamp_utc,
        integrity_expected=loaded.manifest_sha256,
        integrity_actual=actual_digest,
        integrity_valid=integrity_valid,
        entries=report_entries,
        summary=summary,
    )


def format_generate_human(manifest: Manifest) -> str:
    lines = [
        "Wright OSS Sovereign Ecosystem Artifact Attestation Manifest",
        f"schema_version: {SCHEMA_VERSION}",
        f"timestamp_utc: {manifest.timestamp_utc}",
        (
            f"artifacts: {len(manifest.artifacts)} "
            f"({manifest.present_count} present, {manifest.absent_count} absent)"
        ),
        f"manifest_sha256: {manifest.manifest_sha256}",
        "",
    ]
    for entry in manifest.artifacts:
        marker = "PRESENT" if entry.exists else "ABSENT "
        details = [
            f"mode={entry.mode_octal or '-'}",
            f"bytes={entry.size_bytes if entry.size_bytes is not None else '-'}",
        ]
        if entry.secret_denied:
            details.append("sha256=DENIED")
        elif entry.sha256:
            details.append(f"sha256={entry.sha256}")
        else:
            details.append(f"sha256=- ({entry.entry_type})")
        if entry.error:
            details.append(f"error={entry.error}")
        lines.append(f"{marker} {entry.component}/{entry.name} {' '.join(details)}")
        lines.append(f"        {entry.path}")
    return "\n".join(lines)


def format_verify_human(result: VerifyResult) -> str:
    lines = [
        "Wright OSS Sovereign Ecosystem Artifact Attestation Verify",
        f"schema_version: {SCHEMA_VERSION}",
        f"manifest: {result.manifest_path}",
        f"manifest timestamp: {result.manifest_timestamp_utc or 'unknown'}",
        (
            "manifest integrity: "
            f"{'OK' if result.integrity_valid else 'FAILED'} "
            f"(sha256 {result.integrity_actual})"
        ),
        "",
    ]
    for entry in result.entries:
        suffix = ""
        if entry.reasons:
            suffix = f" [{', '.join(entry.reasons)}]"
        if (
            entry.status == STATUS_VERIFIED
            and entry.actual is not None
            and not entry.actual.get("exists")
        ):
            suffix = " (absent at generation and now)"
        lines.append(f"{entry.status:<8} {entry.component}/{entry.name}{suffix}")
    summary = "  ".join(
        f"{status}={result.summary[status]}" for status in STATUS_ORDER
    )
    lines.extend(
        [
            "",
            f"summary: {summary}",
            f"result: {result.status} (exit {result.exit_code})",
        ]
    )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=GENERATOR,
        description=(
            "Build or verify the Wright OSS Sovereign Ecosystem artifact "
            "attestation manifest (schema wright-oss-manifest-v1)."
        ),
        epilog=(
            "Exit codes: 0 attestation match, 1 operational error, "
            "2 manifest drift or integrity failure."
        ),
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--generate",
        action="store_true",
        help="attest the configured artifacts and build a manifest",
    )
    mode.add_argument(
        "--verify",
        metavar="MANIFEST",
        help="verify a saved manifest against the live filesystem",
    )
    parser.add_argument(
        "--output",
        metavar="PATH",
        help="write the generated manifest JSON to PATH",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit machine-readable JSON on stdout",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.output and not args.generate:
        parser.error("--output requires --generate")

    try:
        if args.generate:
            manifest = build_manifest()
            written: Path | None = None
            if args.output:
                written = write_manifest(manifest, args.output)
            if args.json:
                print(json.dumps(manifest.to_dict(), indent=2))
            else:
                print(format_generate_human(manifest))
                if written is not None:
                    print(f"\nwrote manifest: {written}")
            return EXIT_OK

        result = verify_manifest(args.verify)
        if args.json:
            print(json.dumps(result.to_dict(), indent=2))
        else:
            print(format_verify_human(result))
        return result.exit_code
    except (ManifestError, SecretPathError, OSError) as exc:
        print(f"{GENERATOR}: error: {exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
