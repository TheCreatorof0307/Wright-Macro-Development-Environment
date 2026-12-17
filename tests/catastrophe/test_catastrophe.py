#!/usr/bin/env python3
"""Unittest/pytest discovery wrapper for tests/catastrophe/run_catastrophe.py.

Each case is a strict test (no skips, no xfail).  Known-pending cases fail
until the corresponding CDDRM remediation is implemented and the binaries are
rebuilt; see README.md for the current pending table.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from catastrophe_cases import CASES  # noqa: E402
from run_catastrophe import format_outcome, run_case_outcome  # noqa: E402


def _make_case_test(case_id: str):
    def test(self: unittest.TestCase) -> None:
        outcome = run_case_outcome(case_id)
        if not outcome.passed:
            self.fail("\n" + format_outcome(outcome))

    test.__name__ = f"test_{case_id}"
    test.__doc__ = CASES[case_id]["title"]
    return test


class CatastropheP0Tests(unittest.TestCase):
    maxDiff = None


for _case_id in CASES:
    setattr(CatastropheP0Tests, f"test_{_case_id}", _make_case_test(_case_id))


if __name__ == "__main__":
    unittest.main(verbosity=2)
