#!/usr/bin/env python3
"""Wright MDE whole-workspace backup, verify and safe restore.

Production data-safety utility (stdlib only). Creates an integrity-manifested
archive of a workspace, using SQLite's online backup API for consistent
database snapshots, with an optional OpenSSL AES-256-CBC/PBKDF2 encryption
envelope. Restore verifies every file hash before publishing into an empty
target directory and refuses unsafe paths/symlinks.

Secret-bearing filenames are always excluded (same denylist family as the
kernel workspace scanner) and never written into manifests.

Usage:
  wright_backup.py create  --workspace DIR --out FILE [--passphrase-env VAR]
                           [--include-caches]
  wright_backup.py verify  --archive FILE [--passphrase-env VAR]
  wright_backup.py restore --archive FILE --into DIR [--passphrase-env VAR]

Exit codes: 0 ok, 1 operational/validation error, 2 usage error.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path, PurePosixPath
from typing import Any

FORMAT = "wright-workspace-backup/v1"
MANIFEST_PATH = "__wright_backup__/manifest.json"
OPENSSL_ITER = "600000"

# Build/cache directories are excluded unless --include-caches is requested.
CACHE_DIRS = {
    "target", "build", "dist", "node_modules", ".pytest_cache", ".ruff_cache",
    "__pycache__", ".mypy_cache", ".cache", ".git-cache",
}
# Always-excluded secret material (never copied, never listed in manifests).
SECRET_NAMES = {
    ".env", ".env.local", ".secrets", ".secrets.env", ".git-credentials",
    "credentials.json", "id_rsa", "id_ed25519", "id_ecdsa",
    "USB_PASSWORDS.txt", ".redis_password", ".autonomous_secret.key",
    ".tensa_env", "tensa_config.json.gpg",
}
SECRET_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".kdbx")
SECRET_COMPONENTS = {
    (".aws", "credentials"), (".ssh", "id_rsa"), (".ssh", "id_ed25519"),
}
SQLITE_MAGIC = b"SQLite format 3\x00"
SQLITE_EXTENSIONS = {".db", ".sqlite", ".sqlite3"}
SKIP_SQLITE_SIDECARS = (".db-wal", ".db-shm", ".sqlite-wal", ".sqlite-shm", "-wal", "-shm")
SKIP_LOCK_SUFFIXES = (".lock",)


class BackupError(RuntimeError):
    pass


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _is_secret_path(rel: PurePosixPath) -> bool:
    parts = rel.parts
    if not parts:
        return False
    if parts[-1] in SECRET_NAMES:
        return True
    lower = parts[-1].lower()
    if lower.startswith(".env.") or lower.startswith(".secrets.") or lower == ".env" or lower.endswith(".env"):
        return True
    if lower.endswith(SECRET_SUFFIXES):
        return True
    for i in range(len(parts) - 1):
        if (parts[i], parts[i + 1]) in SECRET_COMPONENTS:
            return True
    return False


def _is_cache_path(rel: PurePosixPath) -> bool:
    if any(part in CACHE_DIRS for part in rel.parts[:-1]):
        return True
    return rel.name in CACHE_DIRS


def _is_sqlite_sidecar(rel: PurePosixPath) -> bool:
    name = rel.name
    if any(name.endswith(s) for s in SKIP_SQLITE_SIDECARS):
        return True
    if any(name.endswith(s) for s in SKIP_LOCK_SUFFIXES):
        return True
    return False


def _looks_like_sqlite(path: Path) -> bool:
    try:
        with path.open("rb") as f:
            return f.read(16) == SQLITE_MAGIC
    except OSError:
        return False


def _snapshot_sqlite(src: Path, staged_dir: Path, rel: PurePosixPath) -> Path:
    """Create a consistent snapshot via sqlite3 online backup API."""
    dst = staged_dir / ("db-" + hashlib.sha256(str(rel).encode()).hexdigest() + ".sqlite")
    dst.parent.mkdir(parents=True, exist_ok=True)
    src_uri = "file:" + str(src) + "?mode=ro"
    try:
        src_conn = sqlite3.connect(src_uri, uri=True, timeout=5.0)
        dst_conn = sqlite3.connect(str(dst))
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
            src_conn.close()
    except sqlite3.Error as exc:
        try:
            dst.unlink(missing_ok=True)
        except OSError:
            pass
        raise BackupError(f"sqlite snapshot failed for {rel}: {exc}") from exc
    return dst


def _require_passphrase(env_name: str, action: str) -> str:
    value = os.environ.get(env_name, "")
    if not value:
        raise BackupError(f"{action} requires passphrase environment variable {env_name}")
    return value


def _encrypt_file(plain: Path, out_path: Path, passphrase_env: str) -> None:
    passphrase = os.environ.get(passphrase_env, "")
    if not passphrase:
        raise BackupError(f"encryption requested but {passphrase_env} is empty")
    env = dict(os.environ)
    env[passphrase_env] = passphrase
    tmp = out_path.with_name(out_path.name + ".tmp")
    cmd = [
        "openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-iter", OPENSSL_ITER,
        "-md", "sha256", "-salt", "-pass", f"env:{passphrase_env}",
        "-in", str(plain), "-out", str(tmp),
    ]
    proc = subprocess.run(cmd, capture_output=True, env=env)
    if proc.returncode != 0:
        tmp.unlink(missing_ok=True)
        raise BackupError("openssl encryption failed: " + proc.stderr.decode("utf-8", "replace").strip()[:200])
    try:
        os.chmod(tmp, 0o600)
        os.replace(tmp, out_path)
    except OSError as exc:
        tmp.unlink(missing_ok=True)
        raise BackupError(f"cannot publish encrypted archive: {exc}") from exc


def _archive_is_encrypted(path: Path) -> bool:
    with path.open("rb") as f:
        head = f.read(8)
    return head == b"Salted__"


def _decrypt_file(archive: Path, dest: Path, passphrase_env: str) -> bool:
    """Return True if archive was encrypted and decrypted into dest."""
    if not _archive_is_encrypted(archive):
        return False
    passphrase = os.environ.get(passphrase_env, "")
    if not passphrase:
        raise BackupError(f"archive is encrypted; set passphrase env {passphrase_env}")
    env = dict(os.environ)
    env[passphrase_env] = passphrase
    cmd = [
        "openssl", "enc", "-d", "-aes-256-cbc", "-pbkdf2", "-iter", OPENSSL_ITER,
        "-md", "sha256", "-pass", f"env:{passphrase_env}",
        "-in", str(archive), "-out", str(dest),
    ]
    proc = subprocess.run(cmd, capture_output=True, env=env)
    if proc.returncode != 0:
        dest.unlink(missing_ok=True)
        raise BackupError("openssl decryption failed (wrong passphrase or corrupt archive)")
    return True


def _read_archive_manifest(archive: Path, passphrase_env: str, work: Path) -> tuple[dict[str, Any], Path, bool]:
    plain = archive
    encrypted = _archive_is_encrypted(archive)
    if encrypted:
        plain = work / "decrypted.tar.gz"
        _decrypt_file(archive, plain, passphrase_env)
    manifest_bytes: bytes | None = None
    try:
        with tarfile.open(plain, "r:gz") as tf:
            for member in tf.getmembers():
                if member.name == MANIFEST_PATH:
                    f = tf.extractfile(member)
                    if f is None:
                        raise BackupError("manifest entry is not a regular file")
                    manifest_bytes = f.read(16 * 1024 * 1024)
                    break
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise BackupError(f"cannot read archive: {exc}") from exc
    if manifest_bytes is None:
        raise BackupError("archive manifest missing")
    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BackupError(f"archive manifest invalid: {exc}") from exc
    if manifest.get("format") != FORMAT:
        raise BackupError("unsupported backup format")
    return manifest, plain, encrypted


def cmd_create(args: argparse.Namespace) -> int:
    workspace = Path(args.workspace).resolve()
    if not workspace.is_dir():
        raise BackupError(f"workspace is not a directory: {workspace}")
    out_path = Path(args.out).resolve()
    if out_path.exists():
        raise BackupError(f"refusing to overwrite existing archive: {out_path}")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    include_caches = bool(args.include_caches)
    entries: list[dict[str, Any]] = []
    skipped_secrets = 0
    skipped_symlinks = 0
    skipped_special = 0
    total_bytes = 0

    with tempfile.TemporaryDirectory(prefix="wright-backup-") as tmp_s:
        tmp = Path(tmp_s)
        staged_db = tmp / "db"
        staged_db.mkdir()
        tar_tmp = tmp / "archive.tar.gz"
        with tarfile.open(tar_tmp, "w:gz", compresslevel=6) as tf:
            for root, dirs, files in os.walk(workspace, topdown=True, followlinks=False):
                root_path = Path(root)
                rel_root = PurePosixPath(root_path.relative_to(workspace).as_posix())
                kept_dirs: list[str] = []
                for d in sorted(dirs):
                    rel_d = rel_root / d if str(rel_root) != "." else PurePosixPath(d)
                    full_d = root_path / d
                    if full_d.is_symlink():
                        skipped_symlinks += 1
                        continue
                    if not include_caches and d in CACHE_DIRS:
                        continue
                    if _is_secret_path(rel_d):
                        skipped_secrets += 1
                        continue
                    kept_dirs.append(d)
                dirs[:] = kept_dirs
                for fname in sorted(files):
                    rel = rel_root / fname if str(rel_root) != "." else PurePosixPath(fname)
                    full = root_path / fname
                    if _is_secret_path(rel):
                        skipped_secrets += 1
                        continue
                    if _is_sqlite_sidecar(rel):
                        continue
                    if not include_caches and _is_cache_path(rel):
                        continue
                    try:
                        st = full.lstat()
                    except OSError:
                        continue
                    if stat.S_ISLNK(st.st_mode):
                        skipped_symlinks += 1
                        continue
                    if not stat.S_ISREG(st.st_mode):
                        skipped_special += 1
                        continue
                    source = full
                    try:
                        if (rel.suffix.lower() in SQLITE_EXTENSIONS or rel.name.endswith(".db")) and _looks_like_sqlite(full):
                            source = _snapshot_sqlite(full, staged_db, rel)
                    except OSError:
                        pass
                    digest = _sha256_file(source)
                    size = source.stat().st_size
                    tf.add(str(source), arcname=str(rel), recursive=False)
                    entries.append({
                        "path": str(rel),
                        "sha256": digest,
                        "bytes": size,
                        "sqlite_snapshot": source != full,
                    })
                    total_bytes += size
            entries.sort(key=lambda e: e["path"])
            manifest = {
                "format": FORMAT,
                "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "workspace_name": workspace.name,
                "include_caches": include_caches,
                "encrypted": bool(args.passphrase_env),
                "files": entries,
                "file_count": len(entries),
                "total_bytes": total_bytes,
                "skipped_secrets": skipped_secrets,
                "skipped_symlinks": skipped_symlinks,
                "skipped_special": skipped_special,
            }
            manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
            info = tarfile.TarInfo(MANIFEST_PATH)
            info.size = len(manifest_bytes)
            info.mode = 0o600
            info.mtime = int(time.time())
            tf.addfile(info, io.BytesIO(manifest_bytes))
        if args.passphrase_env:
            _encrypt_file(tar_tmp, out_path, args.passphrase_env)
        else:
            tmp_out = out_path.with_name(out_path.name + ".tmp")
            shutil.copyfile(tar_tmp, tmp_out)
            os.chmod(tmp_out, 0o600)
            os.replace(tmp_out, out_path)

    archive_sha = _sha256_file(out_path)
    sidecar = out_path.with_name(out_path.name + ".sha256")
    sidecar.write_text(f"{archive_sha}  {out_path.name}\n", encoding="utf-8")
    print(json.dumps({
        "ok": True,
        "action": "create",
        "archive": str(out_path),
        "archive_sha256": archive_sha,
        "encrypted": bool(args.passphrase_env),
        "file_count": len(entries),
        "total_bytes": total_bytes,
        "skipped_secrets": skipped_secrets,
        "skipped_symlinks": skipped_symlinks,
        "skipped_special": skipped_special,
    }, indent=2, sort_keys=True))
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    archive = Path(args.archive).resolve()
    if not archive.is_file():
        raise BackupError(f"archive not found: {archive}")
    with tempfile.TemporaryDirectory(prefix="wright-verify-") as tmp_s:
        tmp = Path(tmp_s)
        manifest, plain, encrypted = _read_archive_manifest(archive, args.passphrase_env, tmp)
        expected = {e["path"]: e for e in manifest.get("files", [])}
        seen: set[str] = set()
        problems: list[str] = []
        with tarfile.open(plain, "r:gz") as tf:
            for member in tf.getmembers():
                if member.name == MANIFEST_PATH or member.isdir():
                    continue
                if not member.isfile():
                    problems.append(f"unsupported member type: {member.name}")
                    continue
                if member.name not in expected:
                    problems.append(f"unexpected member: {member.name}")
                    continue
                f = tf.extractfile(member)
                if f is None:
                    problems.append(f"unreadable member: {member.name}")
                    continue
                h = hashlib.sha256()
                size = 0
                for chunk in iter(lambda: f.read(1024 * 1024), b""):
                    h.update(chunk)
                    size += len(chunk)
                exp = expected[member.name]
                if size != exp["bytes"] or h.hexdigest() != exp["sha256"]:
                    problems.append(f"hash/size mismatch: {member.name}")
                seen.add(member.name)
        missing = sorted(set(expected) - seen)
        for path in missing:
            problems.append(f"missing member: {path}")
        ok = not problems
        print(json.dumps({
            "ok": ok,
            "action": "verify",
            "archive": str(archive),
            "encrypted": encrypted,
            "file_count": manifest.get("file_count", len(expected)),
            "total_bytes": manifest.get("total_bytes", 0),
            "problems": problems[:20],
        }, indent=2, sort_keys=True))
        return 0 if ok else 1


def _safe_member_path(base: Path, name: str) -> Path:
    if not name or name.startswith("/") or "\\" in name:
        raise BackupError(f"unsafe archive member path: {name}")
    pure = PurePosixPath(name)
    if any(part in ("..", "") for part in pure.parts):
        raise BackupError(f"archive path traversal rejected: {name}")
    dest = base.joinpath(*pure.parts)
    if not dest.resolve().is_relative_to(base.resolve()):
        raise BackupError(f"archive path escapes target: {name}")
    return dest


def cmd_restore(args: argparse.Namespace) -> int:
    archive = Path(args.archive).resolve()
    if not archive.is_file():
        raise BackupError(f"archive not found: {archive}")
    dest = Path(args.into).resolve()
    if dest.exists() and (not dest.is_dir() or any(dest.iterdir())):
        raise BackupError(f"restore target must be empty or absent: {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="wright-restore-", dir=str(dest.parent)) as tmp_s:
        tmp = Path(tmp_s)
        manifest, plain, encrypted = _read_archive_manifest(archive, args.passphrase_env, tmp)
        expected = {e["path"]: e for e in manifest.get("files", [])}
        staged = tmp / "staged"
        staged.mkdir()
        with tarfile.open(plain, "r:gz") as tf:
            for member in tf.getmembers():
                if member.name == MANIFEST_PATH or member.isdir():
                    continue
                if not member.isfile() or member.name not in expected:
                    raise BackupError(f"unexpected archive member: {member.name}")
                target = _safe_member_path(staged, member.name)
                target.parent.mkdir(parents=True, exist_ok=True)
                f = tf.extractfile(member)
                if f is None:
                    raise BackupError(f"unreadable member: {member.name}")
                with target.open("wb") as out:
                    shutil.copyfileobj(f, out)
                os.chmod(target, 0o600)
                exp = expected[member.name]
                if target.stat().st_size != exp["bytes"] or _sha256_file(target) != exp["sha256"]:
                    raise BackupError(f"restored file failed integrity check: {member.name}")
        if not dest.exists():
            os.replace(staged, dest)
        else:
            for item in sorted(staged.iterdir()):
                os.replace(item, dest / item.name)
    print(json.dumps({
        "ok": True,
        "action": "restore",
        "archive": str(archive),
        "into": str(dest),
        "file_count": manifest.get("file_count", 0),
        "total_bytes": manifest.get("total_bytes", 0),
        "encrypted": encrypted,
    }, indent=2, sort_keys=True))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    c = sub.add_parser("create")
    c.add_argument("--workspace", required=True)
    c.add_argument("--out", required=True)
    c.add_argument("--passphrase-env", default=None,
                   help="Encrypt the archive with the passphrase read from this environment variable.")
    c.add_argument("--include-caches", action="store_true")
    c.set_defaults(func=cmd_create)
    v = sub.add_parser("verify")
    v.add_argument("--archive", required=True)
    v.add_argument("--passphrase-env", default="WRIGHT_BACKUP_PASSPHRASE")
    v.set_defaults(func=cmd_verify)
    r = sub.add_parser("restore")
    r.add_argument("--archive", required=True)
    r.add_argument("--into", required=True)
    r.add_argument("--passphrase-env", default="WRIGHT_BACKUP_PASSPHRASE")
    r.set_defaults(func=cmd_restore)
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except BackupError as exc:
        sys.stderr.write(f"wright_backup: {exc}\n")
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
