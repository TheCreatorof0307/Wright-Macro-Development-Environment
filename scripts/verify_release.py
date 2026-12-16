#!/usr/bin/env python3
"""Verify a Wright SDE release bundle produced by scripts/build_release.py.

Checks, without extracting anything:

* ``SHA256SUMS`` - every listed file exists and matches its sha256.
* ``provenance.json`` - schema, product version against ``VERSION``, tarball
  name/sha256/byte length, files-manifest digest.
* tarball contents - every member is confined under ``wright-sde-<VERSION>/``,
  has no absolute or ``..`` paths, is a regular file / directory / symlink, and
  matches the per-file sha256, byte length, mode and symlink target recorded in
  provenance (and nothing is missing or extra).
* signing - ML-DSA-65 provenance is reported honestly: ``unconfigured`` is a
  warning by default and a failure with ``--require-signature``; a claimed
  signature cannot be cryptographically verified offline without the PQ
  verifier CLI, so it is reported UNVERIFIED.

Exit codes: 0 verified, 1 verification failed, 2 usage error.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tarfile
from pathlib import Path, PurePosixPath

EXIT_OK = 0
EXIT_ERROR = 1

SCHEMA_PROVENANCE = "wright-sde-release-provenance/v1"
PRODUCT = "wright-sde"
HASH_CHUNK = 1024 * 1024
SUMS_RE = re.compile(r"^([0-9a-f]{64})  ([A-Za-z0-9._+-]+)$")
MODE_RE = re.compile(r"^[0-7]{4}$")


class VerifyFailure(RuntimeError):
    """Release verification failure; the message carries the exact reason."""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(HASH_CHUNK):
            h.update(chunk)
    return h.hexdigest()


def canonical_json(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


class Verifier:
    def __init__(self) -> None:
        self.checks = 0
        self.failures = 0

    def check(self, ok: bool, label: str, detail: str = "") -> bool:
        self.checks += 1
        if not ok:
            self.failures += 1
        suffix = f" [{detail}]" if detail and not ok else ""
        print(f"{'PASS' if ok else 'FAIL'} {label}{suffix}")
        return ok

    def warn(self, label: str, detail: str = "") -> None:
        self.checks += 1
        suffix = f" [{detail}]" if detail else ""
        print(f"WARN {label}{suffix}")


def parse_sums(path: Path) -> dict[str, str]:
    sums: dict[str, str] = {}
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        match = SUMS_RE.match(line)
        if not match:
            raise VerifyFailure(f"SHA256SUMS:{lineno}: malformed line: {line!r}")
        digest, name = match.groups()
        if "/" in name or "\\" in name or name in (".", ".."):
            raise VerifyFailure(f"SHA256SUMS:{lineno}: unsafe file name: {name!r}")
        if name in sums:
            raise VerifyFailure(f"SHA256SUMS:{lineno}: duplicate entry: {name!r}")
        sums[name] = digest
    if not sums:
        raise VerifyFailure("SHA256SUMS is empty")
    return sums


def verify(out_dir: Path, version_override: str | None, require_signature: bool) -> int:
    v = Verifier()
    root = Path(__file__).resolve().parent.parent

    version_file = root / "VERSION"
    expected_version = version_override
    if expected_version is None:
        expected_version = version_file.read_text(encoding="utf-8").strip() if version_file.is_file() else None
    v.check(expected_version is not None, "VERSION available", str(version_file))

    provenance_path = out_dir / "provenance.json"
    if not v.check(provenance_path.is_file(), "provenance.json present", str(provenance_path)):
        return summarize(v)
    try:
        provenance = json.loads(provenance_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        v.check(False, "provenance.json parses", str(exc))
        return summarize(v)
    v.check(True, "provenance.json parses")

    v.check(provenance.get("schema") == SCHEMA_PROVENANCE, "provenance schema", str(provenance.get("schema")))
    v.check(provenance.get("product") == PRODUCT, "provenance product", str(provenance.get("product")))
    version = provenance.get("version")
    v.check(version == expected_version, "provenance version matches VERSION", f"{version} != {expected_version}")

    sums_path = out_dir / "SHA256SUMS"
    sums: dict[str, str] = {}
    if v.check(sums_path.is_file(), "SHA256SUMS present", str(sums_path)):
        try:
            sums = parse_sums(sums_path)
            v.check(True, "SHA256SUMS parses")
        except VerifyFailure as exc:
            v.check(False, "SHA256SUMS parses", str(exc))
        for name, digest in sums.items():
            target = out_dir / name
            if v.check(target.is_file(), f"sums target exists: {name}", str(target)):
                v.check(sha256_file(target) == digest, f"sums sha256 matches: {name}")

    artifacts = provenance.get("artifacts") or []
    if not v.check(len(artifacts) == 1, "exactly one artifact record", str(len(artifacts))):
        return summarize(v)
    artifact = artifacts[0]
    tar_name = f"{PRODUCT}-{version}.tar.gz"
    v.check(artifact.get("name") == tar_name, "artifact name", str(artifact.get("name")))
    tar_path = out_dir / tar_name
    if not v.check(tar_path.is_file(), "tarball present", str(tar_path)):
        return summarize(v)
    actual_sha = sha256_file(tar_path)
    actual_bytes = tar_path.stat().st_size
    v.check(actual_sha == artifact.get("sha256"), "tarball sha256 matches provenance", f"{actual_sha} != {artifact.get('sha256')}")
    v.check(actual_bytes == artifact.get("bytes"), "tarball byte length matches provenance", f"{actual_bytes} != {artifact.get('bytes')}")
    if tar_name in sums:
        v.check(sums[tar_name] == actual_sha, "tarball sha256 matches SHA256SUMS")
    else:
        v.check(False, "tarball listed in SHA256SUMS", tar_name)

    files = provenance.get("files")
    if not v.check(isinstance(files, list) and files, "provenance files manifest present"):
        return summarize(v)
    recorded: dict[str, dict] = {}
    manifest_ok = True
    for entry in files:
        if not (
            isinstance(entry, dict)
            and isinstance(entry.get("path"), str)
            and entry.get("kind") in ("file", "symlink")
            and isinstance(entry.get("sha256"), str)
            and len(entry["sha256"]) == 64
            and isinstance(entry.get("bytes"), int)
            and entry["bytes"] >= 0
            and isinstance(entry.get("mode"), str)
            and MODE_RE.match(entry["mode"])
        ):
            manifest_ok = False
            break
        rel = PurePosixPath(entry["path"])
        if rel.is_absolute() or ".." in rel.parts or entry["path"] in recorded:
            manifest_ok = False
            break
        recorded[entry["path"]] = entry
    v.check(manifest_ok, "provenance files manifest well-formed")
    recorded_manifest_sha = (provenance.get("source") or {}).get("files_manifest_sha256")
    v.check(
        hashlib.sha256(canonical_json(files)).hexdigest() == recorded_manifest_sha,
        "files-manifest sha256 matches provenance",
    )

    prefix = f"{PRODUCT}-{version}/"
    prefix_root = prefix.rstrip("/")
    seen: set[str] = set()
    seen_names: set[str] = set()
    tar_ok = True
    duplicates = 0
    try:
        with tarfile.open(tar_path, "r:gz") as tar:
            for member in tar:
                name = member.name
                pure = PurePosixPath(name)
                if pure.is_absolute() or ".." in pure.parts:
                    v.check(False, "tar member path safe", name)
                    tar_ok = False
                    continue
                if member.isdir():
                    if name.rstrip("/") == prefix_root or name.startswith(prefix):
                        continue
                    v.check(False, "tar directory confined to release prefix", name)
                    tar_ok = False
                    continue
                if not name.startswith(prefix):
                    v.check(False, "tar member confined to release prefix", name)
                    tar_ok = False
                    continue
                if name in seen_names:
                    duplicates += 1
                    continue
                seen_names.add(name)
                rel = name[len(prefix):]
                seen.add(rel)
                entry = recorded.get(rel)
                if entry is None:
                    v.check(False, "tar member recorded in provenance", rel)
                    tar_ok = False
                    continue
                if member.issym():
                    ok = entry["kind"] == "symlink" and entry.get("link_target") == member.linkname
                    v.check(ok, f"symlink target matches: {rel}")
                    tar_ok = tar_ok and ok
                elif member.isfile():
                    extracted = tar.extractfile(member)
                    if extracted is None:
                        v.check(False, f"tar member readable: {rel}")
                        tar_ok = False
                        continue
                    h = hashlib.sha256()
                    size = 0
                    while chunk := extracted.read(HASH_CHUNK):
                        h.update(chunk)
                        size += len(chunk)
                    ok = (
                        entry["kind"] == "file"
                        and h.hexdigest() == entry["sha256"]
                        and size == entry["bytes"]
                        and (member.mode & 0o777) == int(entry["mode"], 8)
                    )
                    v.check(ok, f"tar member matches provenance: {rel}")
                    tar_ok = tar_ok and ok
                else:
                    v.check(False, "tar member type supported", f"{rel} type={member.type!r}")
                    tar_ok = False
    except (tarfile.TarError, OSError) as exc:
        v.check(False, "tarball readable", str(exc))
        return summarize(v)
    v.check(duplicates == 0, "no duplicate tar members", str(duplicates))
    missing = sorted(set(recorded) - seen)
    v.check(not missing, "every provenance entry present in tarball", f"{len(missing)} missing: {missing[:5]}")
    v.check(tar_ok, "all tar members verified")

    signing = provenance.get("signing") or {}
    status = signing.get("status")
    if status == "unconfigured":
        if require_signature:
            v.check(False, "ML-DSA-65 provenance signature present", "signing=unconfigured")
        else:
            v.warn("ML-DSA-65 provenance signature unconfigured", str(signing.get("reason", ""))[:160])
    elif status == "signed":
        has_fields = all(signing.get(f) for f in ("alg", "domain", "root", "signature"))
        v.check(has_fields, "signed provenance carries ML-DSA-65 fields")
        if require_signature:
            v.check(False, "ML-DSA-65 signature cryptographically verified", "no offline PQ verifier CLI available")
        else:
            v.warn("ML-DSA-65 signature present but UNVERIFIED offline", "no PQ verifier CLI available")
    else:
        v.check(False, "signing status recognized", str(status))
    receipt = signing.get("kernel_ci_receipt")
    if receipt:
        print(f"INFO kernel CI PQ receipt referenced: {receipt.get('source')} (run {receipt.get('run_id')})")

    return summarize(v)


def summarize(v: Verifier) -> int:
    if v.failures:
        print(f"RELEASE_VERIFY_FAILED {v.failures} failure(s) out of {v.checks} check(s)")
        return EXIT_ERROR
    print(f"RELEASE_VERIFIED {v.checks} check(s) passed")
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify a Wright SDE release bundle")
    parser.add_argument("--dir", type=Path, default=None, help="release directory (default: <root>/dist)")
    parser.add_argument("--version", default=None, help="expected version (default: VERSION file)")
    parser.add_argument(
        "--require-signature",
        action="store_true",
        help="fail when ML-DSA-65 provenance is unconfigured or unverifiable",
    )
    args = parser.parse_args(argv)
    root = Path(__file__).resolve().parent.parent
    out_dir = (args.dir or (root / "dist")).resolve()
    if not out_dir.is_dir():
        print(f"RELEASE_VERIFY_FAILED: not a directory: {out_dir}", file=sys.stderr)
        return EXIT_ERROR
    return verify(out_dir, args.version, args.require_signature)


if __name__ == "__main__":
    raise SystemExit(main())
