#!/usr/bin/env python3
"""Build a verifiable Wright SDE release bundle.

Creates, in the output directory:

* ``wright-sde-<VERSION>.tar.gz`` - deterministic tarball of the source tree
  (tracked + untracked-but-not-ignored files) plus built binaries when present.
* ``SHA256SUMS`` - sha256 of the tarball.
* ``provenance.json`` - machine-readable provenance for the tarball.

Signing: ``wright-kerneld pq-sign`` signs both the release tarball and
``SHA256SUMS`` with the node's persistent ML-DSA-65 (FIPS 204) authority
(``pq.rs`` receipts). Detached envelope files (``*.mldsa65.json``) and the
signatures/public key are embedded in ``provenance.json``. The release gate
fails unless the worktree is clean; provenance records commit, toolchain, and
an SBOM generated from ``Cargo.lock``.

Operator: M. Host: PolyARCH.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import tarfile
import tomllib
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

EXIT_OK = 0
EXIT_ERROR = 1

SCHEMA_PROVENANCE = "wright-sde-release-provenance/v1"
SCHEMA_SBOM = "wright-sde-sbom/v1"
PRODUCT = "wright-sde"
PQ_ALG = "ML-DSA-65"
PQ_DOMAIN_TARBALL = "wright-sde-release-tarball-v1"
PQ_DOMAIN_SHA256SUMS = "wright-sde-release-sha256sums-v1"
SIGNATURE_SUFFIX = ".mldsa65.json"

# Runtime / VCS / build state that must never enter a release tarball even if
# a checkout has them untracked and not ignored.
EXCLUDED_DIRS = {
    ".git",
    ".cache",
    ".pytest_cache",
    ".ruff_cache",
    ".wright",
    "__pycache__",
    "build",
    "target",
}
EXCLUDED_SUFFIXES = (".pyc", ".pyo")

HASH_CHUNK = 1024 * 1024


class ReleaseError(RuntimeError):
    """A release invariant was violated."""


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(HASH_CHUNK):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_stream(fh) -> tuple[str, int]:
    h = hashlib.sha256()
    size = 0
    while chunk := fh.read(HASH_CHUNK):
        h.update(chunk)
        size += len(chunk)
    return h.hexdigest(), size


def run_capture(cmd: list[str], cwd: Path | None = None) -> str | None:
    try:
        out = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if out.returncode != 0:
        return None
    return out.stdout.strip()


def first_line(text: str | None) -> str | None:
    if not text:
        return None
    return text.splitlines()[0].strip()


def canonical_json(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


# ---------------------------------------------------------------------------
# Version
# ---------------------------------------------------------------------------


def read_version(root: Path) -> str:
    version_file = root / "VERSION"
    if not version_file.is_file():
        raise ReleaseError(f"missing VERSION file at {version_file}")
    version = version_file.read_text(encoding="utf-8").strip()
    if not re.fullmatch(r"\d+\.\d+\.\d+([.-][0-9A-Za-z.-]+)?", version):
        raise ReleaseError(f"VERSION is not a valid version: {version!r}")
    return version


def cross_check_version(root: Path, version: str) -> None:
    workspace = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
    ws_version = workspace.get("workspace", {}).get("package", {}).get("version")
    crate_toml = root / "crates" / "wright-kerneld" / "Cargo.toml"
    crate_version = tomllib.loads(crate_toml.read_text(encoding="utf-8"))["package"]["version"]
    if isinstance(crate_version, dict) and crate_version.get("workspace") is True:
        crate_version = ws_version
    cmake_text = (root / "CMakeLists.txt").read_text(encoding="utf-8")
    match = re.search(r"^project\(wright_sde VERSION ([0-9][0-9.]*)", cmake_text, re.MULTILINE)
    cmake_version = match.group(1) if match else None
    seen = {
        "VERSION": version,
        "Cargo.toml [workspace.package]": ws_version,
        "crates/wright-kerneld/Cargo.toml": crate_version,
        "CMakeLists.txt": cmake_version,
    }
    mismatched = {name: value for name, value in seen.items() if value != version}
    if mismatched:
        raise ReleaseError(f"version mismatch against VERSION={version}: {mismatched}")


# ---------------------------------------------------------------------------
# Source inventory
# ---------------------------------------------------------------------------


def is_excluded(rel: PurePosixPath) -> bool:
    if any(part in EXCLUDED_DIRS for part in rel.parts[:-1]):
        return True
    if rel.name in EXCLUDED_DIRS:
        return True
    return rel.name.endswith(EXCLUDED_SUFFIXES)


def git_source_paths(root: Path) -> list[str] | None:
    out = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        capture_output=True,
        check=False,
    )
    if out.returncode != 0:
        return None
    return sorted({p for p in out.stdout.decode("utf-8", "surrogateescape").split("\0") if p})


def walk_source_paths(root: Path) -> list[str]:
    paths = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDED_DIRS)
        for name in sorted(filenames):
            rel = Path(dirpath, name).relative_to(root).as_posix()
            if not is_excluded(PurePosixPath(rel)):
                paths.append(rel)
    return sorted(paths)


def collect_sources(root: Path) -> list[str]:
    paths = git_source_paths(root)
    if paths is None:
        paths = walk_source_paths(root)
    kept = []
    for rel in paths:
        if is_excluded(PurePosixPath(rel)):
            continue
        full = root / rel
        if not (full.is_file() or full.is_symlink()):
            raise ReleaseError(f"source path listed but missing on disk: {rel}")
        kept.append(rel)
    if not kept:
        raise ReleaseError("no source files found")
    return kept


# ---------------------------------------------------------------------------
# Binaries
# ---------------------------------------------------------------------------


def cargo_target_dir(root: Path) -> Path:
    env = os.environ.get("CARGO_TARGET_DIR")
    if env:
        p = Path(env)
        return p if p.is_absolute() else root / p
    config = root / ".cargo" / "config.toml"
    if config.is_file():
        match = re.search(r'^target-dir\s*=\s*"([^"]+)"', config.read_text(encoding="utf-8"), re.MULTILINE)
        if match:
            p = Path(match.group(1))
            return p if p.is_absolute() else root / p
    return root / "target"


def discover_binaries(root: Path, kernel_bin: Path | None = None) -> list[dict]:
    """Return unique built binaries, release builds preferred over debug."""
    candidates: list[tuple[Path, str]] = []
    if kernel_bin is not None:
        candidates.append((kernel_bin, "rust-release"))
    target = cargo_target_dir(root)
    candidates += [
        (target / "release" / "wright-kerneld", "rust-release"),
        (target / "debug" / "wright-kerneld", "rust-debug"),
    ]
    for env_name, kind in (("WRIGHT_UI_BIN", "cmake-ui"), ("WRIGHT_IPC_TEST_BIN", "cmake-ipc-test")):
        env_path = os.environ.get(env_name)
        if env_path:
            candidates.append((Path(env_path), kind))
    candidates += [
        (root / "build" / "wright-ui", "cmake-ui"),
        (root / "build" / "wright-ipc-test", "cmake-ipc-test"),
    ]
    found: dict[str, dict] = {}
    for path, kind in candidates:
        if not path.is_file() or not os.access(path, os.X_OK):
            continue
        name = path.name
        if name in found:
            # Keep the first hit: release/current-build locations win.
            continue
        found[name] = {
            "name": name,
            "source_path": str(path),
            "kind": kind,
            "sha256": sha256_file(path),
            "bytes": path.stat().st_size,
            "tar_path": f"bin/{name}",
        }
    return [found[name] for name in sorted(found)]


# ---------------------------------------------------------------------------
# Tarball
# ---------------------------------------------------------------------------


def entry_for(root: Path, rel: str, tar_path: str) -> dict:
    full = root / rel
    st = full.lstat()
    if full.is_symlink():
        target = os.readlink(full)
        return {
            "path": tar_path,
            "kind": "symlink",
            "mode": 0o777,
            "sha256": sha256_bytes(target.encode()),
            "bytes": 0,
            "link_target": target,
        }
    if not full.is_file():
        raise ReleaseError(f"unsupported file type in release: {rel}")
    return {
        "path": tar_path,
        "kind": "file",
        "mode": 0o755 if st.st_mode & 0o111 else 0o644,
        "sha256": sha256_file(full),
        "bytes": st.st_size,
    }


def write_deterministic_tarball(tar_path: Path, root: Path, entries: list[dict], source_date_epoch: int) -> None:
    dirs: set[str] = set()
    for entry in entries:
        for parent in PurePosixPath(entry["path"]).parents:
            if str(parent) not in ("", "."):
                dirs.add(str(parent))
    with open(tar_path, "wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=9) as gz:
            with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tar:
                for directory in sorted(dirs):
                    info = tarfile.TarInfo(directory + "/")
                    info.type = tarfile.DIRTYPE
                    info.mode = 0o755
                    info.uid = info.gid = 0
                    info.uname = info.gname = ""
                    info.mtime = source_date_epoch
                    tar.addfile(info)
                by_path = {entry["path"]: entry for entry in entries}
                for path in sorted(by_path):
                    entry = by_path[path]
                    if entry.get("source_abs"):
                        src = Path(entry["source_abs"])
                    else:
                        src = root / entry["source_rel"]
                    info = tar.gettarinfo(str(src), arcname=path)
                    info.uid = info.gid = 0
                    info.uname = info.gname = ""
                    info.mtime = source_date_epoch
                    info.pax_headers = {}
                    if info.issym():
                        tar.addfile(info)
                    elif info.isfile():
                        info.mode = entry["mode"]
                        with open(src, "rb") as fh:
                            tar.addfile(info, fh)
                    else:
                        raise ReleaseError(f"unsupported tar entry type for {path}")


# ---------------------------------------------------------------------------
# Provenance
# ---------------------------------------------------------------------------


def kernel_ci_receipt(root: Path) -> dict | None:
    """Latest PQ receipt from the kernel's own CI/CD PACKAGE stage, if any."""
    artifacts = root / ".wright" / "ci-artifacts"
    if not artifacts.is_dir():
        return None
    best: tuple[int, Path, dict] | None = None
    for path in sorted(artifacts.glob("*/provenance.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        key = int(data.get("completed_epoch_ms") or 0)
        if best is None or key > best[0]:
            best = (key, path, data)
    if best is None:
        return None
    _, path, data = best
    receipt = data.get("pq_receipt") or {}
    return {
        "source": path.relative_to(root).as_posix(),
        "run_id": data.get("run_id"),
        "alg": receipt.get("alg"),
        "domain": receipt.get("domain"),
        "root": receipt.get("root"),
        "public_fingerprint": receipt.get("public_fingerprint"),
        "note": "attests the kernel CI/CD PACKAGE stage of that run, not this release tarball",
    }


def git_metadata(root: Path) -> dict:
    head = run_capture(["git", "-C", str(root), "rev-parse", "HEAD"])
    branch = run_capture(["git", "-C", str(root), "rev-parse", "--abbrev-ref", "HEAD"])
    status = run_capture(["git", "-C", str(root), "status", "--porcelain"])
    exact_tag = run_capture(["git", "-C", str(root), "describe", "--tags", "--exact-match"])
    return {
        "git_head": head,
        "git_commit": head,
        "git_branch": branch,
        "git_tag": exact_tag,
        "git_dirty": bool(status),
    }


def require_clean_tree(root: Path) -> None:
    proc = subprocess.run(
        ["git", "-C", str(root), "status", "--porcelain"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if proc.returncode != 0:
        raise ReleaseError(f"git status failed: {proc.stderr.strip()[:300]}")
    dirty = [line for line in proc.stdout.splitlines() if line.strip()]
    if dirty:
        preview = "; ".join(dirty[:8])
        raise ReleaseError(
            "clean-tree rule violated: git status --porcelain is not empty "
            f"({len(dirty)} entries): {preview}"
        )


def toolchain() -> dict:
    def rustc_verbose() -> dict | None:
        raw = run_capture(["rustc", "-vV"])
        if not raw:
            return None
        out: dict[str, str] = {}
        for line in raw.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                out[k.strip()] = v.strip()
        return out or None

    rv = rustc_verbose()
    return {
        "rustc": first_line(run_capture(["rustc", "--version"])),
        "rustc_host": (rv or {}).get("host"),
        "rustc_llvm": (rv or {}).get("LLVM version"),
        "cargo": first_line(run_capture(["cargo", "--version"])),
        "cmake": first_line(run_capture(["cmake", "--version"])),
        "cc": first_line(run_capture(["cc", "--version"])),
        "openssl": first_line(run_capture(["openssl", "version"])),
        "python": platform.python_version(),
    }


def generate_sbom(root: Path) -> dict:
    lock_path = root / "Cargo.lock"
    if not lock_path.is_file():
        raise ReleaseError(f"missing Cargo.lock for SBOM: {lock_path}")
    try:
        lock = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ReleaseError(f"Cargo.lock parse failed for SBOM: {exc}") from exc
    packages = []
    for pkg in sorted(
        lock.get("package", []),
        key=lambda p: (str(p.get("name", "")), str(p.get("version", ""))),
    ):
        if not isinstance(pkg, dict) or not pkg.get("name") or not pkg.get("version"):
            continue
        packages.append(
            {
                "name": str(pkg["name"]),
                "version": str(pkg["version"]),
                "source": pkg.get("source"),
                "checksum": pkg.get("checksum"),
            }
        )
    return {
        "schema": SCHEMA_SBOM,
        "cargo_lock": {"path": "Cargo.lock", "sha256": sha256_file(lock_path)},
        "packages": packages,
    }


def find_kernel_bin(root: Path, override: str | None = None) -> Path | None:
    candidates: list[Path] = []
    if override:
        p = Path(override)
        candidates.append(p if p.is_absolute() else root / p)
    env_bin = os.environ.get("WRIGHT_KERNELD_BIN")
    if env_bin:
        p = Path(env_bin)
        candidates.append(p if p.is_absolute() else root / p)
    target = cargo_target_dir(root)
    candidates += [target / "release" / "wright-kerneld", target / "debug" / "wright-kerneld"]
    candidates += [
        root / "target" / "release" / "wright-kerneld",
        root / "target" / "debug" / "wright-kerneld",
    ]
    for c in candidates:
        if c.is_file() and os.access(c, os.X_OK):
            return c
    return None


def run_pq_sign(
    kernel_bin: Path,
    input_path: Path,
    domain: str,
    key_dir: str | None = None,
) -> dict:
    cmd = [
        str(kernel_bin),
        "pq-sign",
        "--input",
        str(input_path),
        "--domain",
        domain,
        "--json",
    ]
    if key_dir:
        cmd += ["--key-dir", key_dir]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120, check=False)
    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip()
        raise ReleaseError(f"pq-sign failed for {input_path.name} (exit {proc.returncode}): {detail[:500]}")
    try:
        envelope = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise ReleaseError(f"pq-sign emitted invalid JSON: {exc}: {proc.stdout[:200]!r}") from exc
    required = ("alg", "domain", "root", "signature_hex", "public_fingerprint", "public_pem")
    if not isinstance(envelope, dict) or any(not envelope.get(k) for k in required):
        raise ReleaseError(f"pq-sign envelope missing required fields: {sorted(envelope) if isinstance(envelope, dict) else type(envelope)}")
    if envelope["alg"] != PQ_ALG or envelope["domain"] != domain:
        raise ReleaseError(f"pq-sign envelope alg/domain mismatch: {envelope.get('alg')}/{envelope.get('domain')}")
    return envelope


def signing_block(
    root: Path,
    out_dir: Path,
    artifacts: list[tuple[str, str, Path]],
    kernel_bin: Path | None,
    key_dir: str | None,
    unsigned: bool,
) -> dict:
    """Sign artifact files via the kernel ML-DSA-65 CLI and emit detached envelopes."""
    if unsigned:
        return {
            "status": "unconfigured",
            "alg": PQ_ALG,
            "reason": "signing explicitly disabled with --unsigned (not a release-grade bundle)",
            "kernel_ci_receipt": kernel_ci_receipt(root),
        }
    if kernel_bin is None:
        raise ReleaseError(
            "pq-sign requires a built wright-kerneld binary; build with cargo build --release "
            "or pass --kernel-bin / set CARGO_TARGET_DIR"
        )
    envelopes: list[dict] = []
    for name, domain, path in artifacts:
        env = run_pq_sign(kernel_bin, path, domain, key_dir)
        env_file = f"{name}{SIGNATURE_SUFFIX}"
        (out_dir / env_file).write_text(
            json.dumps(env, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        envelopes.append(
            {
                "name": name,
                "domain": domain,
                "envelope_file": env_file,
                **{k: env[k] for k in ("alg", "domain", "root", "signature_hex", "public_fingerprint", "public_pem")},
            }
        )
    fingerprints = {e["public_fingerprint"] for e in envelopes}
    if len(fingerprints) != 1:
        raise ReleaseError("ML-DSA-65 signing produced inconsistent public key fingerprints")
    first = envelopes[0]
    return {
        "status": "signed",
        "alg": PQ_ALG,
        "public_fingerprint": first["public_fingerprint"],
        "public_pem": first["public_pem"],
        "artifacts": envelopes,
        "kernel_ci_receipt": kernel_ci_receipt(root),
    }


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def build(
    root: Path,
    out_dir: Path,
    include_binaries: bool,
    source_date_epoch: int,
    kernel_bin: Path | None = None,
    key_dir: str | None = None,
    unsigned: bool = False,
) -> dict:
    require_clean_tree(root)
    version = read_version(root)
    cross_check_version(root, version)
    sources = collect_sources(root)
    binaries = discover_binaries(root, kernel_bin) if include_binaries else []

    prefix = f"{PRODUCT}-{version}"
    entries: list[dict] = []
    for rel in sources:
        entry = entry_for(root, rel, f"{prefix}/{rel}")
        entry["source_rel"] = rel
        entries.append(entry)
    for binary in binaries:
        entry = {
            "path": f"{prefix}/{binary['tar_path']}",
            "kind": "file",
            "mode": 0o755,
            "sha256": binary["sha256"],
            "bytes": binary["bytes"],
            "source_abs": binary["source_path"],
            "binary_kind": binary["kind"],
        }
        entries.append(entry)
    entries.sort(key=lambda e: e["path"])

    if any(not entry.get("source_rel") and not entry.get("source_abs") for entry in entries):
        raise ReleaseError("internal: tar entry without a source path")

    out_dir.mkdir(parents=True, exist_ok=True)
    tar_name = f"{prefix}.tar.gz"
    tar_path = out_dir / tar_name
    write_deterministic_tarball(tar_path, root, entries, source_date_epoch)
    tar_sha = sha256_file(tar_path)
    tar_bytes = tar_path.stat().st_size
    sums_path = out_dir / "SHA256SUMS"
    sums_path.write_text(f"{tar_sha}  {tar_name}\n", encoding="utf-8")

    signing = signing_block(
        root,
        out_dir,
        [
            (tar_name, PQ_DOMAIN_TARBALL, tar_path),
            ("SHA256SUMS", PQ_DOMAIN_SHA256SUMS, sums_path),
        ],
        kernel_bin,
        key_dir,
        unsigned,
    )

    manifest = [
        {
            "path": PurePosixPath(entry["path"]).relative_to(prefix).as_posix(),
            "kind": entry["kind"],
            "mode": f"{entry['mode']:04o}",
            "sha256": entry["sha256"],
            "bytes": entry["bytes"],
            **({"link_target": entry["link_target"]} if "link_target" in entry else {}),
        }
        for entry in entries
    ]

    provenance = {
        "schema": SCHEMA_PROVENANCE,
        "product": PRODUCT,
        "version": version,
        "generated_utc": utc_now(),
        "generator": {"name": "scripts/build_release.py", "python": platform.python_version()},
        "source": {
            **git_metadata(root),
            "file_count": len(manifest),
            "files_manifest_sha256": sha256_bytes(canonical_json(manifest)),
        },
        "host": {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "node": platform.node(),
        },
        "toolchain": toolchain(),
        "sbom": generate_sbom(root),
        "binaries": [
            {
                "name": binary["name"],
                "kind": binary["kind"],
                "tar_path": binary["tar_path"],
                "source_path": binary["source_path"],
                "sha256": binary["sha256"],
                "bytes": binary["bytes"],
            }
            for binary in binaries
        ],
        "artifacts": [{"name": tar_name, "sha256": tar_sha, "bytes": tar_bytes}],
        "files": manifest,
        "signing": signing,
    }

    provenance_path = out_dir / "provenance.json"
    provenance_path.write_text(json.dumps(provenance, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return provenance


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build wright-sde-<VERSION>.tar.gz + SHA256SUMS + signed provenance.json",
    )
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--out", type=Path, default=None, help="output directory (default: <root>/dist)")
    parser.add_argument("--no-binaries", action="store_true", help="source-only tarball")
    parser.add_argument("--kernel-bin", default=None, help="path to wright-kerneld built with pq-sign")
    parser.add_argument("--pq-key-dir", default=None, help="override PQ node key directory (default: kernel state dir)")
    parser.add_argument(
        "--unsigned",
        action="store_true",
        help="explicitly skip ML-DSA-65 signing (not release-grade; verify_release --require-signature rejects it)",
    )
    parser.add_argument(
        "--source-date-epoch",
        type=int,
        default=int(os.environ.get("SOURCE_DATE_EPOCH", "0")),
        help="normalized mtime for reproducible tarballs (default: SOURCE_DATE_EPOCH or 0)",
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()
    out_dir = (args.out or (root / "dist")).resolve()
    kernel_bin = find_kernel_bin(root, args.kernel_bin)
    if not args.unsigned and kernel_bin is None:
        print(
            "RELEASE_BUILD_FAILED: pq-sign requires a built wright-kerneld binary "
            "(pass --kernel-bin or set CARGO_TARGET_DIR)",
            file=sys.stderr,
        )
        return EXIT_ERROR
    try:
        provenance = build(
            root,
            out_dir,
            not args.no_binaries,
            args.source_date_epoch,
            kernel_bin=kernel_bin,
            key_dir=args.pq_key_dir,
            unsigned=args.unsigned,
        )
    except (ReleaseError, OSError, KeyError, tomllib.TOMLDecodeError) as exc:
        print(f"RELEASE_BUILD_FAILED: {exc}", file=sys.stderr)
        return EXIT_ERROR
    artifact = provenance["artifacts"][0]
    print(f"RELEASE_BUILD_OK version={provenance['version']} tarball={artifact['name']}")
    print(f"  sha256:   {artifact['sha256']}")
    print(f"  bytes:    {artifact['bytes']}")
    print(f"  files:    {provenance['source']['file_count']}")
    print(f"  binaries: {len(provenance['binaries'])}")
    print(f"  sbom:     {len(provenance['sbom']['packages'])} Cargo packages")
    print(f"  signing:  {provenance['signing']['status']} ({provenance['signing']['alg']})")
    print(f"  out:      {out_dir}")
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
