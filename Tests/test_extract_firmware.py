#!/usr/bin/env python3
"""Unit tests for scripts/extract-firmware.py."""

from __future__ import annotations

import hashlib
import importlib.util
from pathlib import Path
import stat
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = REPO_ROOT / "scripts" / "extract-firmware.py"


def _load_extractor():
    if not SCRIPT_PATH.is_file():
        raise FileNotFoundError(f"Missing {SCRIPT_PATH}")
    spec = importlib.util.spec_from_file_location("extract_firmware", SCRIPT_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["extract_firmware"] = mod
    spec.loader.exec_module(mod)
    return mod


class ExtractFirmwareTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="xf_fw_test_")
        self.tmp = Path(self._td.name)

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_extracts_verified_v20381_offset_and_skips_unmatched(self) -> None:
        mod = _load_extractor()

        # Synthesize a 304,000-byte v2.0.3.81 DLL with a custom test catalog entry
        # at FT9361's exact v2.0.3.81 offset (220176, length 10396) plus non-matching bytes elsewhere.
        payload_9361 = b"FT9361-FW-TEST-" + bytes((i * 31) & 0xFF for i in range(10396 - 15))
        sha_9361 = hashlib.sha256(payload_9361).hexdigest()

        dll_bytes = bytearray(b"\x00" * 304000)
        dll_bytes[220176 : 220176 + 10396] = payload_9361
        dll_path = self.tmp / "ftWbioUmdfDriverV2.dll"
        dll_path.write_bytes(dll_bytes)

        test_catalog = (
            mod.FirmwareSpec(
                filename="ft9361.bin",
                size=10396,
                sha256=sha_9361,
                offsets=(220176, 489824, 437264),
            ),
            mod.FirmwareSpec(
                filename="ft9338.bin",
                size=14184,
                sha256="ca4490163a1754639e945da3bd6ecbb4a498138962d611fc825dc129819efc46",
                offsets=(195664, 465312),
            ),
        )

        dest_dir = self.tmp / "out_fw"
        extracted = mod.extract_from_dll(dll_path, dest_dir, catalog=test_catalog, allow_partial=True)
        self.assertEqual(extracted, ["ft9361.bin"])
        out_file = dest_dir / "ft9361.bin"
        self.assertTrue(out_file.is_file())
        self.assertEqual(out_file.read_bytes(), payload_9361)
        self.assertFalse((dest_dir / "ft9338.bin").exists())
        self.assertEqual(stat.S_IMODE(out_file.stat().st_mode), 0o644)

        # Idempotent re-run when destdir already holds verified blobs (even without DLL)
        verified = mod.verify_existing_dir(dest_dir, catalog=(test_catalog[0],))
        self.assertEqual(verified, ["ft9361.bin"])

    def test_refuses_symlink_in_destdir_and_input(self) -> None:
        mod = _load_extractor()
        payload = b"A" * 6096
        sha = hashlib.sha256(payload).hexdigest()
        spec = (mod.FirmwareSpec("ft9368-pramboot.bin", 6096, sha, (257392,)),)

        dll_bytes = bytearray(b"\x00" * 304000)
        dll_bytes[257392 : 257392 + 6096] = payload
        dll_path = self.tmp / "real.dll"
        dll_path.write_bytes(dll_bytes)

        # Refuses symlink input DLL
        sym_dll = self.tmp / "sym.dll"
        sym_dll.symlink_to(dll_path)
        with self.assertRaises((OSError, ValueError)):
            mod.extract_from_dll(sym_dll, self.tmp / "out1", catalog=spec, allow_partial=False)

        # Refuses symlink target inside destdir
        dest_dir = self.tmp / "out2"
        dest_dir.mkdir(parents=True)
        victim = self.tmp / "victim.bin"
        victim.write_bytes(b"original")
        (dest_dir / "ft9368-pramboot.bin").symlink_to(victim)
        with self.assertRaises((OSError, ValueError)):
            mod.extract_from_dll(dll_path, dest_dir, catalog=spec, allow_partial=False)
        self.assertEqual(victim.read_bytes(), b"original")

    def test_default_catalog_covers_xstation_v20381_offsets(self) -> None:
        mod = _load_extractor()
        by_name = {item.filename: item for item in mod.DEFAULT_CATALOG}
        self.assertIn(195664, by_name["ft9338.bin"].offsets)
        self.assertIn(209856, by_name["ft9348.bin"].offsets)
        self.assertIn(220176, by_name["ft9361.bin"].offsets)
        self.assertIn(257392, by_name["ft9368-pramboot.bin"].offsets)
        self.assertIn(263488, by_name["ft9536.bin"].offsets)


if __name__ == "__main__":
    unittest.main()
