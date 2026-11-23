#!/usr/bin/env python3
"""Regression tests for scripts/install.sh bootout synchronization & PowerKeyDialog hook."""

from __future__ import annotations

from pathlib import Path
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
INSTALL_SH = REPO_ROOT / "scripts" / "install.sh"
BUILD_APP_SH = REPO_ROOT / "scripts" / "build-app.sh"


class InstallScriptTests(unittest.TestCase):
    def test_install_waits_for_async_bootout_and_updates_powerkeydialog(self) -> None:
        text = INSTALL_SH.read_text(encoding="utf-8")
        self.assertIn("launchctl print system/io.xstation.xfingerd", text)
        self.assertIn("powerkey/install.sh", text)

    def test_build_app_codesigns_xfingerd_for_stable_keychain_acl(self) -> None:
        text = BUILD_APP_SH.read_text(encoding="utf-8")
        self.assertRegex(
            text,
            r'codesign\s+--force[^\n]*--sign\s+"\$SIGN_IDENTITY"[^\n]*build/xfingerd',
        )


if __name__ == "__main__":
    unittest.main()
