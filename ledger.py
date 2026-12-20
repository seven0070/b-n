#!/usr/bin/env python3
"""Ledger for the abstract 80-byte group."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Iterator

import bitcoin80

GROUP_NAME = "abstract"
GROUP_DIR = Path(GROUP_NAME)
VALUES_NAME = "values.bin"
MANIFEST_NAME = "ledger.json"
README_NAME = "README.md"
WRITE_BUFFER = 80 * 8192


class LedgerError(ValueError):
    """Raised when the abstract ledger cannot be written, read, or verified."""


def values_path(directory: Path) -> Path:
    return directory / VALUES_NAME


def manifest_path(directory: Path) -> Path:
    return directory / MANIFEST_NAME


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def write_abstract_group(
    directory: Path = GROUP_DIR,
    count: int = bitcoin80.EXPECTED_COUNT,
) -> dict[str, object]:
    if count < 0:
        raise LedgerError("count must be >= 0")
    if count > bitcoin80.MAX_GENERATE:
        raise LedgerError(f"count must be <= {bitcoin80.MAX_GENERATE}")
    directory.mkdir(parents=True, exist_ok=True)
    path = values_path(directory)
    digest = hashlib.sha256()
    written = 0
    buffer = bytearray()
    first = None
    last = None
    with path.open("wb") as handle:
        for value in bitcoin80.generate_abstract_headers(count=count):
            bitcoin80.check_header_conditions(value)
            if len(value) != bitcoin80.HEADER_SIZE:
                raise LedgerError(f"abstract value was {len(value)} bytes")
            if first is None:
                first = value
            last = value
            buffer.extend(value)
            written += 1
            if len(buffer) >= WRITE_BUFFER:
                handle.write(buffer)
                digest.update(buffer)
                buffer.clear()
        if buffer:
            handle.write(buffer)
            digest.update(buffer)
    expected_bytes = count * bitcoin80.HEADER_SIZE
    actual_bytes = path.stat().st_size
    if written != count or actual_bytes != expected_bytes:
        raise LedgerError(
            f"ledger wrote {written} records / {actual_bytes} bytes, "
            f"expected {count} / {expected_bytes}"
        )
    manifest = {
        "group": GROUP_NAME,
        "kind": "abstract-header",
        "conditions": [
            "80-byte serialized header",
            "version int32 little-endian",
            "previous hash 32 bytes internal order",
            "merkle root 32 bytes internal order",
            "timestamp uint32 little-endian",
            "bits uint32 little-endian",
            "nonce uint32 little-endian",
        ],
        "record_bytes": bitcoin80.HEADER_SIZE,
        "count": count,
        "total_bytes": actual_bytes,
        "sha256": digest.hexdigest(),
        "first_hex": first.hex() if first is not None else "",
        "last_hex": last.hex() if last is not None else "",
        "storage": str(path),
    }
    manifest_path(directory).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (directory / README_NAME).write_text(
        (
            "# abstract\n\n"
            "Ledger of mathematical abstract 80-byte headers.\n\n"
            "Each record follows the Bitcoin 80-byte header conditions.\n"
            "Values are generated locally and are not fetched from the chain.\n\n"
            f"- count: {count}\n"
            f"- bytes: {actual_bytes}\n"
            f"- sha256: {manifest['sha256']}\n"
            f"- storage: {VALUES_NAME}\n"
        ),
        encoding="utf-8",
    )
    return manifest


def load_manifest(directory: Path = GROUP_DIR) -> dict[str, object]:
    path = manifest_path(directory)
    if not path.exists():
        raise LedgerError(f"missing ledger manifest {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise LedgerError("ledger manifest must be an object")
    return data


def record_count(directory: Path = GROUP_DIR) -> int:
    path = values_path(directory)
    if not path.exists():
        raise LedgerError(f"missing ledger values {path}")
    size = path.stat().st_size
    if size % bitcoin80.HEADER_SIZE != 0:
        raise LedgerError("ledger values are not a multiple of 80 bytes")
    return size // bitcoin80.HEADER_SIZE


def get_value(index: int, directory: Path = GROUP_DIR) -> bytes:
    count = record_count(directory)
    if index < 0 or index >= count:
        raise LedgerError(f"index {index} is outside 0..{count - 1}")
    with values_path(directory).open("rb") as handle:
        handle.seek(index * bitcoin80.HEADER_SIZE)
        value = handle.read(bitcoin80.HEADER_SIZE)
    if len(value) != bitcoin80.HEADER_SIZE:
        raise LedgerError(f"ledger record {index} is {len(value)} bytes")
    return value


def iter_values(directory: Path = GROUP_DIR) -> Iterator[bytes]:
    path = values_path(directory)
    with path.open("rb") as handle:
        while True:
            value = handle.read(bitcoin80.HEADER_SIZE)
            if not value:
                break
            if len(value) != bitcoin80.HEADER_SIZE:
                raise LedgerError("truncated abstract ledger record")
            yield value


def verify_abstract_group(directory: Path = GROUP_DIR) -> dict[str, object]:
    manifest = load_manifest(directory)
    path = values_path(directory)
    count = record_count(directory)
    expected_count = int(manifest["count"])
    expected_bytes = int(manifest["total_bytes"])
    if count != expected_count:
        raise LedgerError(f"ledger count {count} != manifest {expected_count}")
    if path.stat().st_size != expected_bytes:
        raise LedgerError("ledger byte size does not match manifest")
    digest = _sha256_file(path)
    if digest != manifest["sha256"]:
        raise LedgerError("ledger sha256 does not match manifest")
    checked = 0
    previous_hash = b"\x00" * bitcoin80.HASH_SIZE
    for index, value in enumerate(iter_values(directory)):
        header = bitcoin80.check_header_conditions(value)
        expected = bitcoin80.make_abstract_header(index, previous_hash)
        if value != expected:
            raise LedgerError(f"abstract record {index} does not match the header conditions")
        if header.prev_hash != previous_hash:
            raise LedgerError(f"abstract record {index} previous hash does not link")
        previous_hash = bitcoin80.header_hash(value)
        checked += 1
    if checked != count:
        raise LedgerError("ledger verification did not read every record")
    first = get_value(0, directory) if count else b""
    last = get_value(count - 1, directory) if count else b""
    if count and first.hex() != manifest["first_hex"]:
        raise LedgerError("first abstract value does not match manifest")
    if count and last.hex() != manifest["last_hex"]:
        raise LedgerError("last abstract value does not match manifest")
    return {
        "group": GROUP_NAME,
        "kind": "abstract-header",
        "verified": True,
        "count": count,
        "record_bytes": bitcoin80.HEADER_SIZE,
        "total_bytes": path.stat().st_size,
        "sha256": digest,
        "first_hex": first.hex() if count else "",
        "last_hex": last.hex() if count else "",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Store and read the abstract 80-byte ledger")
    parser.add_argument("--dir", default=str(GROUP_DIR))
    sub = parser.add_subparsers(dest="command", required=True)
    write = sub.add_parser("write", help="Generate and store the abstract group")
    write.add_argument("--count", type=int, default=bitcoin80.EXPECTED_COUNT)
    sub.add_parser("info", help="Show the ledger manifest")
    get = sub.add_parser("get", help="Read one stored 80-byte value")
    get.add_argument("index", type=int)
    sub.add_parser("verify", help="Verify every stored abstract value")
    args = parser.parse_args(argv)
    directory = Path(args.dir)
    try:
        if args.command == "write":
            report = write_abstract_group(directory, args.count)
        elif args.command == "info":
            report = load_manifest(directory)
        elif args.command == "get":
            value = get_value(args.index, directory)
            sys.stdout.write(value.hex() + "\n")
            return 0
        elif args.command == "verify":
            report = verify_abstract_group(directory)
        else:
            parser.error(f"unknown command {args.command}")
            return 2
        sys.stdout.write(json.dumps(report, indent=2) + "\n")
        return 0
    except (LedgerError, bitcoin80.HeaderError, OSError, KeyError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
