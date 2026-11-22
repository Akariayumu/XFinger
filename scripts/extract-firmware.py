#!/usr/bin/env python3
"""Read-only SHA-256-verified FTE3600 firmware extractor from OEM Windows driver DLL.

Scans /Volumes/System/Windows/System32/DriverStore/FileRepository/ftwbioumdfdriverv2.inf_amd64_*/ftWbioUmdfDriverV2.dll
strictly read-only (O_RDONLY | O_NOFOLLOW), verifies exact payload sizes and SHA-256 digests,
and atomically writes verified firmware binaries to --destdir with mode 0644.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import glob
import hashlib
import os
from pathlib import Path
import secrets
import stat
import sys
from typing import Sequence


@dataclass(frozen=True)
class FirmwareSpec:
    filename: str
    size: int
    sha256: str
    offsets: tuple[int, ...]


# Covers both X-STATION V2's v2.0.3.81 (304,000 B) offsets and upstream v2.0.3.99/.100/.102 offsets.
DEFAULT_CATALOG: tuple[FirmwareSpec, ...] = (
    FirmwareSpec(
        filename="ft9338.bin",
        size=14184,
        sha256="ca4490163a1754639e945da3bd6ecbb4a498138962d611fc825dc129819efc46",
        offsets=(195664, 465312, 412752),
    ),
    FirmwareSpec(
        filename="ft9348.bin",
        size=10312,
        sha256="48d658d588c297a5d749c1f4bd6a0f5bd3d6ede59040e1674f95fe9db08eede2",
        offsets=(209856, 479504, 426944),
    ),
    FirmwareSpec(
        filename="ft9361.bin",
        size=10396,
        sha256="027d776b0f4da0857037bbfe6bd114f52394061c67e8459528f9b2e30114e64f",
        offsets=(220176, 489824, 437264, 141824),
    ),
    FirmwareSpec(
        filename="ft9368-app.bin",
        size=27120,
        sha256="9997aafac8eb9a1aecc7ba5b41212004fe1b325e7bdd1ea9ca08ae54b803e2e0",
        offsets=(500224, 447664),
    ),
    FirmwareSpec(
        filename="ft9368-pramboot.bin",
        size=6096,
        sha256="c93a807eaaa34d9e79fbab77b86e910a419fd633ea98b628b72c64b285ffd191",
        offsets=(257392, 527344, 474784),
    ),
    FirmwareSpec(
        filename="ft9536.bin",
        size=11934,
        sha256="4a62b5d9a8a7b4620bec7843763b030632a5a37a54c4cb7ed2cd96d5c7451e79",
        offsets=(263488, 533440, 480880),
    ),
)

MAX_DLL_BYTES = 16 * 1024 * 1024
DEFAULT_WINDOWS_GLOB = (
    "/Volumes/System/Windows/System32/DriverStore/FileRepository/"
    "ftwbioumdfdriverv2.inf_amd64_*/ftWbioUmdfDriverV2.dll"
)


def read_regular_readonly(path: Path, max_bytes: int = MAX_DLL_BYTES) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{path}: not a regular file")
        if st.st_size <= 0 or st.st_size > max_bytes:
            raise ValueError(f"{path}: unexpected file size {st.st_size}")
        chunks: list[bytes] = []
        remaining = st.st_size
        while remaining > 0:
            buf = os.read(fd, min(65536, remaining))
            if not buf:
                break
            chunks.append(buf)
            remaining -= len(buf)
        data = b"".join(chunks)
        if len(data) != st.st_size:
            raise ValueError(f"{path}: short read")
        return data
    finally:
        os.close(fd)


def find_payload_in_dll(dll_data: bytes, spec: FirmwareSpec) -> bytes | None:
    # 1. Check documented version offsets first (O(1))
    for off in spec.offsets:
        if 0 <= off and off + spec.size <= len(dll_data):
            cand = dll_data[off : off + spec.size]
            if hashlib.sha256(cand).hexdigest() == spec.sha256:
                return cand

    # 2. Fallback 8-byte aligned scan across DLL
    limit = len(dll_data) - spec.size
    for off in range(0, max(0, limit + 1), 8):
        cand = dll_data[off : off + spec.size]
        if hashlib.sha256(cand).hexdigest() == spec.sha256:
            return cand
    return None


def verify_existing_dir(
    dest_dir: Path,
    catalog: Sequence[FirmwareSpec] = DEFAULT_CATALOG,
) -> list[str]:
    if not dest_dir.is_dir() or dest_dir.is_symlink():
        return []
    verified: list[str] = []
    for spec in catalog:
        p = dest_dir / spec.filename
        if p.is_symlink() or not p.is_file():
            continue
        try:
            raw = read_regular_readonly(p, max_bytes=spec.size)
        except (OSError, ValueError):
            continue
        if len(raw) == spec.size and hashlib.sha256(raw).hexdigest() == spec.sha256:
            verified.append(spec.filename)
    return verified


def atomic_write_payloads(dest_dir: Path, items: Sequence[tuple[FirmwareSpec, bytes]]) -> list[str]:
    if dest_dir.exists() and dest_dir.is_symlink():
        raise ValueError(f"Refusing symlink destination directory: {dest_dir}")
    dest_dir.mkdir(mode=0o755, parents=True, exist_ok=True)

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    dir_fd = os.open(dest_dir, dir_flags)
    staged: list[tuple[str, str]] = []
    try:
        for spec, payload in items:
            if len(payload) != spec.size or hashlib.sha256(payload).hexdigest() != spec.sha256:
                raise ValueError(f"{spec.filename}: internal verification failure")
            try:
                st = os.stat(spec.filename, dir_fd=dir_fd, follow_symlinks=False)
                if not stat.S_ISREG(st.st_mode):
                    raise ValueError(f"{dest_dir / spec.filename}: refusing non-regular file or symlink")
            except FileNotFoundError:
                pass

            tmp_name = f".xfinger-fw-{secrets.token_hex(8)}"
            fd = os.open(
                tmp_name,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0),
                0o600,
                dir_fd=dir_fd,
            )
            staged.append((tmp_name, spec.filename))
            with os.fdopen(fd, "wb") as f:
                f.write(payload)
                f.flush()
                os.fchmod(f.fileno(), 0o644)
                os.fsync(f.fileno())

        for tmp_name, final_name in staged:
            os.replace(tmp_name, final_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        try:
            os.fsync(dir_fd)
        except OSError:
            pass
        return [spec.filename for spec, _ in items]
    finally:
        for tmp_name, _ in staged:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except FileNotFoundError:
                pass
        os.close(dir_fd)


def extract_from_dll(
    dll_path: Path,
    dest_dir: Path,
    catalog: Sequence[FirmwareSpec] = DEFAULT_CATALOG,
    allow_partial: bool = True,
) -> list[str]:
    dll_data = read_regular_readonly(dll_path)
    matched: list[tuple[FirmwareSpec, bytes]] = []
    for spec in catalog:
        payload = find_payload_in_dll(dll_data, spec)
        if payload is not None:
            matched.append((spec, payload))
        elif not allow_partial:
            raise ValueError(f"{spec.filename}: no SHA-256-verified slice found in {dll_path}")

    if not matched:
        raise ValueError(f"No SHA-256-verified FTE3600 firmware slices found in {dll_path}")

    return atomic_write_payloads(dest_dir, matched)


def discover_default_dll() -> Path | None:
    matches = sorted(glob.glob(DEFAULT_WINDOWS_GLOB))
    return Path(matches[-1]) if matches else None


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Extract SHA-256-verified FTE3600 firmware slices from OEM Windows DLL.")
    parser.add_argument("--input", type=Path, default=None, help="Path to ftWbioUmdfDriverV2.dll (auto-detected under /Volumes/System if omitted).")
    parser.add_argument(
        "--destdir",
        type=Path,
        default=Path("/Library/Application Support/XFinger/firmware"),
        help="Destination directory for verified .bin files.",
    )
    parser.add_argument("--if-needed", action="store_true", help="Succeed if destdir already holds verified blobs or if /Volumes/System is unmounted.")
    args = parser.parse_args(argv)

    dll_path = args.input or discover_default_dll()
    if dll_path is None or not dll_path.exists():
        existing = verify_existing_dir(args.destdir)
        if existing:
            print(f"Verified existing firmware in {args.destdir}: {', '.join(existing)}")
            return 0
        if args.if_needed:
            print("Windows OEM DLL not mounted; skipping firmware extraction (firmwareless chips like FW9369 unaffected).")
            return 0
        print("Error: ftWbioUmdfDriverV2.dll not found (mount /Volumes/System or pass --input).", file=sys.stderr)
        return 1

    extracted = extract_from_dll(dll_path, args.destdir, allow_partial=True)
    print(f"Extracted {len(extracted)} verified firmware file(s) from {dll_path} -> {args.destdir}: {', '.join(extracted)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
