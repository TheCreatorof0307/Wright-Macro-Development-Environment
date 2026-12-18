#!/usr/bin/env python3
"""Safety regression tests for scripts/wright_mcp_autoconfig.py consent/pinning."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
AUTOCONFIG = REPO_ROOT / "scripts" / "wright_mcp_autoconfig.py"


def load_autoconfig():
    spec = importlib.util.spec_from_file_location("wright_mcp_autoconfig_under_test", AUTOCONFIG)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class AutoconfigConsentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = load_autoconfig()

    def setUp(self):
        self.td = tempfile.TemporaryDirectory(prefix="wright-autoconfig-")
        root = Path(self.td.name)
        self.state = root / "state"
        self.log = self.state / "mcp-autoconfig.log"
        self.manifest = self.state / "mcp-autoconfig.json"
        self.m.STATE_DIR = self.state
        self.m.LOG_PATH = self.log
        self.m.MANIFEST_PATH = self.manifest

    def tearDown(self):
        self.td.cleanup()

    def _run_main(self, argv, has_cli=("opencode",), configured=()):
        out = io.StringIO()
        err = io.StringIO()

        def fake_find(name):
            return f"/fake/bin/{name}" if name in has_cli else None

        def fake_has(cli):
            return cli.rsplit("/", 1)[-1] in configured

        with mock.patch.object(self.m, "_find_cli", side_effect=fake_find), \
             mock.patch.object(self.m, "_has_server", side_effect=fake_has), \
             mock.patch.object(self.m, "_run", return_value=(True, "rc=0")) as run, \
             contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = self.m.main(argv)
        return rc, out.getvalue(), err.getvalue(), run

    def test_no_consent_makes_no_changes(self):
        rc, stdout, stderr, run = self._run_main(["--non-interactive"])
        self.assertEqual(rc, 0)
        run.assert_not_called()
        payload = json.loads(stdout)
        self.assertFalse(payload["applied"])
        self.assertTrue(payload["consent_required"])
        self.assertEqual(payload["default_profile"], "readonly")
        self.assertEqual(payload["agents"]["opencode"]["status"], "would-attach")
        self.assertEqual(
            payload["agents"]["opencode"]["command"],
            ["/fake/bin/opencode", "mcp", "add", "--global", "wright-super-agent", "--",
             self.m.PYTHON, str(self.m.SERVER_SCRIPT)],
        )
        self.assertFalse(self.manifest.exists())

    def test_quiet_ui_mode_is_plan_only_and_logs_consent_required(self):
        rc, stdout, stderr, run = self._run_main(["--quiet"])
        self.assertEqual(rc, 0)
        run.assert_not_called()
        self.assertEqual(stdout, "")
        self.assertFalse(self.manifest.exists())
        self.assertIn("consent-required", self.log.read_text())

    def test_interactive_decline_makes_no_changes(self):
        with mock.patch.object(self.m.sys.stdin, "isatty", return_value=True), \
             mock.patch("builtins.input", return_value="n"):
            rc, stdout, stderr, run = self._run_main([])
        self.assertEqual(rc, 0)
        run.assert_not_called()
        self.assertIn("Server SHA-256:", stderr)
        self.assertIn("Default bridge profile: readonly", stderr)
        self.assertFalse(self.manifest.exists())

    def test_interactive_accept_registers_and_pins_hash(self):
        with mock.patch.object(self.m.sys.stdin, "isatty", return_value=True), \
             mock.patch("builtins.input", return_value="y"):
            rc, stdout, stderr, run = self._run_main([])
        self.assertEqual(rc, 0)
        run.assert_called_once()
        payload = json.loads(stdout)
        self.assertTrue(payload["applied"])
        self.assertEqual(payload["agents"]["opencode"]["status"], "attached")
        self.assertTrue(self.manifest.exists())
        self.assertEqual(stat.S_IMODE(self.manifest.stat().st_mode), 0o600)
        manifest = json.loads(self.manifest.read_text())
        self.assertEqual(manifest["server_sha256"], self.m.server_sha256())
        self.assertEqual(manifest["default_profile"], "readonly")
        self.assertEqual(manifest["agents"]["opencode"]["status"], "attached")

    def test_yes_registers_all_present_agents(self):
        rc, stdout, stderr, run = self._run_main(["--yes"], has_cli=("opencode", "claude", "codex"))
        self.assertEqual(rc, 0)
        self.assertEqual(run.call_count, 3)
        payload = json.loads(stdout)
        self.assertEqual(payload["agents"]["gemini"]["status"], "not-present")
        self.assertEqual(set(payload["attached"]), {"opencode", "claude", "codex"})
        self.assertFalse(payload["failed"])

    def test_already_configured_agent_is_not_modified(self):
        rc, stdout, stderr, run = self._run_main(["--yes"], configured=("opencode",))
        self.assertEqual(rc, 0)
        run.assert_not_called()
        payload = json.loads(stdout)
        self.assertEqual(payload["agents"]["opencode"]["status"], "already-configured")

    def test_check_detects_missing_and_matching_manifest(self):
        rc, stdout, _, _ = self._run_main(["--check"], has_cli=("opencode",), configured=("opencode",))
        self.assertEqual(rc, 3)
        result = json.loads(stdout)
        self.assertFalse(result["hash_match"])
        self.assertIn("manifest missing", result["manifest_error"])

        rc, stdout, _, _ = self._run_main(["--yes"], has_cli=("opencode",))
        self.assertEqual(rc, 0)
        rc, stdout, _, _ = self._run_main(["--check"], has_cli=("opencode",), configured=("opencode",))
        self.assertEqual(rc, 0, stdout)
        result = json.loads(stdout)
        self.assertTrue(result["hash_match"])
        self.assertTrue(result["configured"]["opencode"])

        # Tamper the pin: check must fail closed.
        manifest = json.loads(self.manifest.read_text())
        manifest["server_sha256"] = "0" * 64
        self.manifest.write_text(json.dumps(manifest))
        rc, stdout, _, _ = self._run_main(["--check"], has_cli=("opencode",), configured=("opencode",))
        self.assertEqual(rc, 3)
        self.assertFalse(json.loads(stdout)["hash_match"])

    def test_dry_run_never_applies_even_with_yes(self):
        rc, stdout, _, run = self._run_main(["--dry-run", "--yes"])
        self.assertEqual(rc, 0)
        run.assert_not_called()
        self.assertTrue(json.loads(stdout)["dry_run"])


if __name__ == "__main__":
    unittest.main()
