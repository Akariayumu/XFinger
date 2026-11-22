#!/usr/bin/env python3
"""CLI contract tests for build/xfingerctl on macOS."""

from __future__ import annotations

from pathlib import Path
import subprocess
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
CLI_BIN = REPO_ROOT / "build" / "xfingerctl"


class XFingerCtlTests(unittest.TestCase):
    def test_help_lists_all_subcommands(self) -> None:
        self.assertTrue(CLI_BIN.is_file(), f"Missing binary: {CLI_BIN}")
        proc = subprocess.run([str(CLI_BIN), "--help"], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        for sub in ("hwinfo", "probe", "capture", "enroll", "verify"):
            self.assertIn(sub, proc.stdout)

    def test_unknown_subcommand_exits_nonzero(self) -> None:
        proc = subprocess.run([str(CLI_BIN), "nonexistent-subcmd"], capture_output=True, text=True, check=False)
        self.assertNotEqual(proc.returncode, 0)

    def test_hwinfo_graceful_message_when_kext_not_loaded_or_unprivileged(self) -> None:
        proc = subprocess.run([str(CLI_BIN), "hwinfo"], capture_output=True, text=True, check=False)
        combined = proc.stdout + proc.stderr
        if proc.returncode == 0:
            self.assertIn("abiVersion", combined)
        else:
            self.assertTrue(
                ("FocalTechSPI kext not loaded" in combined) or ("failed to open FocalTechSPI" in combined),
                msg=f"Unexpected hwinfo output: {combined!r}",
            )


if __name__ == "__main__":
    unittest.main()
