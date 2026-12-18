#!/usr/bin/env python3
"""Safety regression tests for the Wright Super-Agent MCP bridge policy layer.

These tests exercise the bridge's local security boundary without needing a
live kernel daemon: scoped profile selection, workspace allowlist, command
policy, token file validation, secret redaction, and allowlist exclusions.
"""

from __future__ import annotations

import importlib.util
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SERVER_PATH = REPO_ROOT / "scripts" / "wright_mcp_server.py"


def load_server():
    spec = importlib.util.spec_from_file_location("wright_mcp_server_under_test", SERVER_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class McpBridgePolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = load_server()

    def test_default_profile_is_readonly_scoped_session(self):
        # Default env has no WRIGHT_MCP_PROFILE: must be least privilege.
        self.assertEqual(self.m.PROFILE, "readonly")
        self.assertEqual(self.m.PROFILE_ROLE, "ReadOnlyObserver")
        self.assertEqual(self.m.PROFILE_TIER, 0)

    def test_session_minting_rpc_is_not_allowlisted(self):
        self.assertNotIn("rde_session_open", self.m.ALLOWED_SET)
        self.assertNotIn("agent_provider_get_credential", self.m.ALLOWED_SET)
        self.assertNotIn("agent_vault_unlock", self.m.ALLOWED_SET)

    def test_unbounded_roots_are_rejected(self):
        for root in ("/", "/proc", "/sys", "/dev", "/run", "/etc", "/usr", "/tmp"):
            with self.subTest(root=root):
                self.assertTrue(self.m._is_unbounded_root(root))
                self.assertFalse(self.m._workspace_allowed(root))

    def test_workspace_allowlist_confines_roots(self):
        with tempfile.TemporaryDirectory(prefix="wright-mcp-allow-") as td:
            ws = os.path.realpath(td)
            saved = self.m.ALLOWED_WORKSPACE_ROOTS
            try:
                self.m.ALLOWED_WORKSPACE_ROOTS = [ws]
                self.assertEqual(self.m._check_workspace_root(ws), ws)
                with self.assertRaises(ValueError):
                    self.m._check_workspace_root("/")
                with self.assertRaises(ValueError):
                    self.m._check_workspace_root(os.path.dirname(ws))
                # Path traversal inside the workspace still cannot escape it.
                with self.assertRaises(ValueError):
                    self.m._resolve_rel("../outside", ws)
            finally:
                self.m.ALLOWED_WORKSPACE_ROOTS = saved

    def test_destructive_executables_and_force_push_blocked(self):
        for name, args in [
            ("rm", ["-rf", "/tmp/x"]),
            ("rm", ["file.txt"]),
            ("curl", ["http://example.invalid"]),
            ("wget", ["http://example.invalid"]),
            ("nc", ["127.0.0.1", "4444"]),
            ("sudo", ["id"]),
            ("dd", ["if=/dev/zero", "of=/dev/sda"]),
            ("sh", ["-c", "id"]),
            ("bash", ["-c", "id"]),
            ("xargs", ["rm"]),
            ("mkfs.ext4", ["/dev/sda1"]),
            ("git", ["push", "--force"]),
            ("git", ["push", "-f"]),
        ]:
            with self.subTest(name=name, args=args):
                with self.assertRaises(ValueError):
                    self.m._check_exec_policy(name, args)
        for name, args in [("echo", ["ok"]), ("cargo", ["test", "-j", "2"]), ("git", ["push", "origin", "main"])]:
            with self.subTest(allowed=name):
                self.m._check_exec_policy(name, args)

    def test_shell_policy_fails_closed_by_default(self):
        original = self.m.SHELL_ALLOWED
        try:
            self.m.SHELL_ALLOWED = False
            with self.assertRaises(ValueError):
                self.m._check_shell_policy("echo hi")
            self.m.SHELL_ALLOWED = True
            self.m._check_shell_policy("echo hi")
            for dangerous in (
                "rm -rf /tmp/never",
                "rm -fr /tmp/never",
                "curl http://example.invalid",
                "wget http://example.invalid",
                "sudo ls",
                "dd if=/dev/zero of=/dev/sda",
                "git push --force origin main",
                "echo x > /etc/hosts",
                ":(){ :|:& };:",
            ):
                with self.subTest(dangerous=dangerous):
                    with self.assertRaises(ValueError):
                        self.m._check_shell_policy(dangerous)
        finally:
            self.m.SHELL_ALLOWED = original

    def test_token_file_permissions_enforced(self):
        with tempfile.TemporaryDirectory(prefix="wright-mcp-token-") as td:
            root = Path(td)
            good = root / "good.token"
            good.write_text("a" * 64)
            os.chmod(good, 0o600)
            self.assertEqual(self.m._read_token_file(good), "a" * 64)
            bad = root / "bad.token"
            bad.write_text("b" * 64)
            os.chmod(bad, 0o644)
            with self.assertRaises(self.m.TokenError):
                self.m._read_token_file(bad)
            link = root / "link.token"
            os.symlink(good, link)
            with self.assertRaises(self.m.TokenError):
                self.m._read_token_file(link)
            empty = root / "empty.token"
            empty.write_text("")
            os.chmod(empty, 0o600)
            with self.assertRaises(self.m.TokenError):
                self.m._read_token_file(empty)

    def test_secret_redaction(self):
        token = "deadbeef" * 8
        self.m._KNOWN_TOKENS.add(token)
        try:
            self.assertNotIn(token, self.m._redact_secrets(f"error: token={token} leaked"))
            self.assertIn("[REDACTED]", self.m._redact_secrets(f"error: token={token} leaked"))
        finally:
            self.m._KNOWN_TOKENS.discard(token)


    def test_readonly_profile_gates_generic_rpc_and_records_denial(self):
        with tempfile.TemporaryDirectory(prefix="wright-mcp-denial-") as td:
            log_path = Path(td) / "denials.jsonl"
            saved_log = self.m.DENIAL_LOG
            saved_profile = self.m.PROFILE
            try:
                self.m.DENIAL_LOG = log_path
                self.m.PROFILE = "readonly"
                self.assertNotIn("crud_create", self.m._READONLY_RPC_METHODS)
                self.assertNotIn("job_spawn", self.m._READONLY_RPC_METHODS)
                self.assertNotIn("workspace_provision", self.m._READONLY_RPC_METHODS)
                self.assertIn("crud_read", self.m._READONLY_RPC_METHODS)
                self.assertTrue(self.m._READONLY_RPC_METHODS <= self.m.ALLOWED_SET)
                res = self.m.rpc_call("crud_create", {"rel_path": "x", "content": "y"})
                self.assertFalse(res["ok"])
                self.assertIn("readonly MCP profile", res["error"])
                self.assertTrue(log_path.exists())
                receipt = log_path.read_text()
                self.assertIn("crud_create", receipt)
                self.assertIn("readonly", receipt)
                lines = [line for line in receipt.splitlines() if line.strip()]
                self.assertGreaterEqual(len(lines), 1)
            finally:
                self.m.DENIAL_LOG = saved_log
                self.m.PROFILE = saved_profile

    def test_denial_log_redacts_tokens(self):
        with tempfile.TemporaryDirectory(prefix="wright-mcp-denial-redact-") as td:
            log_path = Path(td) / "denials.jsonl"
            saved_log = self.m.DENIAL_LOG
            token = "cafebabe" * 8
            self.m._KNOWN_TOKENS.add(token)
            try:
                self.m.DENIAL_LOG = log_path
                self.m._record_denial("job_spawn", f"denied token={token}")
                self.assertNotIn(token, log_path.read_text())
                self.assertIn("[REDACTED]", log_path.read_text())
            finally:
                self.m.DENIAL_LOG = saved_log
                self.m._KNOWN_TOKENS.discard(token)

    def test_home_descendant_allowlist_and_empty_workspace_fail_closed(self):
        saved_home = self.m.HOME_DESCENDANTS_ALLOWED
        saved_roots = self.m.ALLOWED_WORKSPACE_ROOTS
        try:
            self.m.HOME_DESCENDANTS_ALLOWED = True
            self.m.ALLOWED_WORKSPACE_ROOTS = []
            home = self.m._home_real()
            if home:
                self.assertFalse(self.m._workspace_allowed(home))
                self.assertTrue(self.m._workspace_allowed(os.path.join(home, "projects", "sample")))
                self.assertFalse(self.m._workspace_allowed(os.path.join(home, ".ssh", "keys")))
                self.assertFalse(self.m._workspace_allowed(os.path.join(home, "..", "escape")))
            with self.assertRaises(ValueError):
                self.m._check_workspace_root("")
            with self.assertRaises(ValueError):
                self.m._check_workspace_root("   ")
        finally:
            self.m.HOME_DESCENDANTS_ALLOWED = saved_home
            self.m.ALLOWED_WORKSPACE_ROOTS = saved_roots

    def test_invalid_profile_fails_closed_at_startup(self):
        env = dict(os.environ)
        env["WRIGHT_MCP_PROFILE"] = "superuser"
        env["WRIGHT_WORKSPACE_ROOT"] = str(REPO_ROOT)
        proc = subprocess.run(
            [sys.executable, str(SERVER_PATH)],
            input="",
            capture_output=True,
            text=True,
            env=env,
            cwd=str(REPO_ROOT),
            timeout=15,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("WRIGHT_MCP_PROFILE", proc.stderr)


if __name__ == "__main__":
    unittest.main()
