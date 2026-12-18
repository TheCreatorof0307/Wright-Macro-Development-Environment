#!/usr/bin/env python3
"""Safety regression tests for scripts/wright_backup.py (backup/verify/restore)."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKUP = REPO_ROOT / "scripts" / "wright_backup.py"


def run_backup(args, env=None):
    return subprocess.run(
        [sys.executable, str(BACKUP), *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
    )


def build_workspace(root: Path) -> Path:
    ws = root / "workspace"
    (ws / "build").mkdir(parents=True)
    (ws / "build" / "cache.bin").write_text("cache")
    (ws / "src").mkdir(parents=True)
    (ws / "src" / "main.py").write_text("print('hello')\n")
    (ws / "secret.env").write_text("SHOULD_NOT_BE_ARCHIVED=1\n")
    (ws / ".env").write_text("SHOULD_NOT_BE_ARCHIVED=2\n")
    os.symlink("/etc/passwd", ws / "escape-link")
    db = sqlite3.connect(ws / "state.db")
    db.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)")
    db.execute("INSERT INTO t (v) VALUES ('alpha'), ('beta')")
    db.commit()
    db.close()
    return ws


class BackupTests(unittest.TestCase):
    def test_backup_verify_restore_and_secret_exclusion(self):
        with tempfile.TemporaryDirectory(prefix="wright-backup-test-") as td:
            root = Path(td)
            ws = build_workspace(root)
            archive = root / "backup.wbackup"
            created = run_backup(["create", "--workspace", str(ws), "--out", str(archive)])
            self.assertEqual(created.returncode, 0, created.stderr)
            summary = json.loads(created.stdout)
            self.assertTrue(summary["ok"])
            self.assertEqual(summary["file_count"], 2)
            self.assertEqual(summary["skipped_secrets"], 2)
            self.assertEqual(summary["skipped_symlinks"], 1)
            self.assertFalse((archive.with_name(archive.name + ".sha256")).read_text().startswith("0000"))

            with tarfile.open(archive, "r:gz") as tf:
                manifest = json.loads(tf.extractfile("__wright_backup__/manifest.json").read().decode())
            names = sorted(entry["path"] for entry in manifest["files"])
            self.assertEqual(names, ["src/main.py", "state.db"])
            self.assertTrue(any(entry.get("sqlite_snapshot") for entry in manifest["files"]))

            verified = run_backup(["verify", "--archive", str(archive)])
            self.assertEqual(verified.returncode, 0, verified.stdout + verified.stderr)
            self.assertTrue(json.loads(verified.stdout)["ok"])

            dest = root / "restored"
            restored = run_backup(["restore", "--archive", str(archive), "--into", str(dest)])
            self.assertEqual(restored.returncode, 0, restored.stderr)
            self.assertEqual((dest / "src" / "main.py").read_text(), "print('hello')\n")
            self.assertFalse((dest / "secret.env").exists())
            self.assertFalse((dest / ".env").exists())
            self.assertFalse((dest / "escape-link").exists())
            con = sqlite3.connect(dest / "state.db")
            try:
                rows = con.execute("SELECT v FROM t ORDER BY id").fetchall()
            finally:
                con.close()
            self.assertEqual(rows, [("alpha",), ("beta",)])

            # Restoring into a non-empty directory is refused.
            nonempty = root / "nonempty"
            nonempty.mkdir()
            (nonempty / "keep.txt").write_text("keep")
            refused = run_backup(["restore", "--archive", str(archive), "--into", str(nonempty)])
            self.assertNotEqual(refused.returncode, 0)
            self.assertTrue((nonempty / "keep.txt").exists())

    def test_encrypted_backup_round_trip_and_wrong_passphrase(self):
        with tempfile.TemporaryDirectory(prefix="wright-backup-enc-") as td:
            root = Path(td)
            ws = build_workspace(root)
            archive = root / "enc.wbackup"
            env = dict(os.environ, WRIGHT_TEST_PASSPHRASE="correct horse battery staple")
            created = run_backup(
                ["create", "--workspace", str(ws), "--out", str(archive), "--passphrase-env", "WRIGHT_TEST_PASSPHRASE"],
                env=env,
            )
            self.assertEqual(created.returncode, 0, created.stderr)
            self.assertTrue(json.loads(created.stdout)["encrypted"])
            self.assertEqual(archive.read_bytes()[:8], b"Salted__")

            no_pass = run_backup(["verify", "--archive", str(archive)])
            self.assertNotEqual(no_pass.returncode, 0)
            wrong_env = dict(os.environ, WRONG_PASS="not the passphrase")
            wrong = run_backup(
                ["verify", "--archive", str(archive), "--passphrase-env", "WRONG_PASS"],
                env=wrong_env,
            )
            self.assertNotEqual(wrong.returncode, 0)
            verified = run_backup(
                ["verify", "--archive", str(archive), "--passphrase-env", "WRIGHT_TEST_PASSPHRASE"],
                env=env,
            )
            self.assertEqual(verified.returncode, 0, verified.stderr)
            dest = root / "restored"
            restored = run_backup(
                ["restore", "--archive", str(archive), "--into", str(dest), "--passphrase-env", "WRIGHT_TEST_PASSPHRASE"],
                env=env,
            )
            self.assertEqual(restored.returncode, 0, restored.stderr)
            self.assertEqual((dest / "src" / "main.py").read_text(), "print('hello')\n")

    def test_tampered_archive_fails_verification(self):
        with tempfile.TemporaryDirectory(prefix="wright-backup-tamper-") as td:
            root = Path(td)
            ws = build_workspace(root)
            archive = root / "backup.wbackup"
            created = run_backup(["create", "--workspace", str(ws), "--out", str(archive)])
            self.assertEqual(created.returncode, 0, created.stderr)
            tampered = root / "tampered.wbackup"
            data = bytearray(archive.read_bytes())
            data[len(data) // 2] ^= 0xFF
            tampered.write_bytes(bytes(data))
            result = run_backup(["verify", "--archive", str(tampered)])
            self.assertNotEqual(result.returncode, 0)

            # Restore refuses an archive whose member content was modified.
            # Rebuild a valid tar.gz with one corrupted file body but intact manifest.
            corrupt = root / "corrupt.wbackup"
            with tarfile.open(archive, "r:gz") as src, tarfile.open(corrupt, "w:gz") as dst:
                for member in src.getmembers():
                    if member.name == "src/main.py":
                        payload = b"print('tampered')\n"
                        member.size = len(payload)
                        import io
                        dst.addfile(member, io.BytesIO(payload))
                    else:
                        f = src.extractfile(member) if member.isfile() else None
                        dst.addfile(member, f)
            bad_restore = run_backup(["restore", "--archive", str(corrupt), "--into", str(root / "bad-dest")])
            self.assertNotEqual(bad_restore.returncode, 0)
            self.assertFalse((root / "bad-dest" / "src" / "main.py").exists())


if __name__ == "__main__":
    unittest.main()
