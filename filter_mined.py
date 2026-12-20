#!/usr/bin/env python3
"""Subtract the mined 80-byte count from the mathematical 80-byte group."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

import bitcoin80

HEADER_SIZE = bitcoin80.HEADER_SIZE
WRITE_BUFFER = HEADER_SIZE * 8192

ABSTRACT_DIR = Path("abstract")
MINED_DIR = Path("mined")
REMAINING_DIR = Path("remaining")
VALUES_NAME = "values.bin"
MINED_VALUES_NAME = "headers.bin"
MATCH_NAME = "match.json"
README_NAME = "README.md"


class FilterError(ValueError):
    """Raised when mined and mathematical 80-byte groups cannot be subtracted."""


def values_path(directory: Path) -> Path:
    return directory / VALUES_NAME


def mined_values_path(directory: Path) -> Path:
    return directory / MINED_VALUES_NAME


def match_path(directory: Path) -> Path:
    return directory / MATCH_NAME


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def record_count(path: Path) -> int:
    if not path.exists():
        raise FilterError(f"missing 80-byte group {path}")
    size = path.stat().st_size
    if size % HEADER_SIZE != 0:
        raise FilterError(f"{path} is not a multiple of 80 bytes")
    return size // HEADER_SIZE


def get_record(path: Path, index: int) -> bytes:
    count = record_count(path)
    if index < 0 or index >= count:
        raise FilterError(f"index {index} is outside 0..{count - 1}")
    with path.open("rb") as handle:
        handle.seek(index * HEADER_SIZE)
        value = handle.read(HEADER_SIZE)
    if len(value) != HEADER_SIZE:
        raise FilterError(f"{path} record {index} is {len(value)} bytes")
    return value


def iter_records(path: Path):
    if not path.exists():
        raise FilterError(f"missing 80-byte group {path}")
    size = path.stat().st_size
    if size % HEADER_SIZE != 0:
        raise FilterError(f"{path} is not a multiple of 80 bytes")
    with path.open("rb") as handle:
        index = 0
        while True:
            value = handle.read(HEADER_SIZE)
            if not value:
                break
            if len(value) != HEADER_SIZE:
                raise FilterError(f"truncated record in {path}")
            yield index, value
            index += 1


def load_record_set(path: Path) -> set[bytes]:
    unique: set[bytes] = set()
    count = 0
    for _, value in iter_records(path):
        bitcoin80.check_header_conditions(value)
        unique.add(value)
        count += 1
    if len(unique) != count:
        raise FilterError(f"{path} has duplicate 80-byte records")
    return unique


def count_exact_matches(abstract_path: Path, mined: set[bytes]) -> tuple[int, list[int]]:
    matched_count = 0
    matched_indices: list[int] = []
    for index, value in iter_records(abstract_path):
        bitcoin80.check_header_conditions(value)
        if value in mined:
            matched_count += 1
            if len(matched_indices) < 32:
                matched_indices.append(index)
    return matched_count, matched_indices


def match_and_filter(
    abstract_dir: Path = ABSTRACT_DIR,
    mined_dir: Path = MINED_DIR,
    remaining_dir: Path = REMAINING_DIR,
) -> dict[str, object]:
    abstract_values = values_path(abstract_dir)
    mined_values = mined_values_path(mined_dir)
    mathematical_count = record_count(abstract_values)
    mined = load_record_set(mined_values)
    mined_count = len(mined)
    if mined_count > mathematical_count:
        raise FilterError("mined count is larger than the mathematical group")
    exact_matches, matched_indices = count_exact_matches(abstract_values, mined)
    remaining_count = mathematical_count - mined_count
    start_index = mined_count
    remaining_dir.mkdir(parents=True, exist_ok=True)
    out = values_path(remaining_dir)
    digest = hashlib.sha256()
    buffer = bytearray()
    written = 0
    first = None
    last = None
    with abstract_values.open("rb") as source, out.open("wb") as handle:
        source.seek(start_index * HEADER_SIZE)
        while written < remaining_count:
            value = source.read(HEADER_SIZE)
            if len(value) != HEADER_SIZE:
                raise FilterError("mathematical group ended before the remainder was written")
            bitcoin80.check_header_conditions(value)
            if first is None:
                first = value
            last = value
            buffer.extend(value)
            written += 1
            if len(buffer) >= WRITE_BUFFER:
                handle.write(buffer)
                digest.update(buffer)
                buffer.clear()
        leftover = source.read(1)
        if leftover:
            raise FilterError("mathematical group has records after the remainder slice")
        if buffer:
            handle.write(buffer)
            digest.update(buffer)
    remaining_bytes = out.stat().st_size
    expected_bytes = remaining_count * HEADER_SIZE
    if written != remaining_count or remaining_bytes != expected_bytes:
        raise FilterError(
            f"remaining wrote {written} records / {remaining_bytes} bytes, "
            f"expected {remaining_count} / {expected_bytes}"
        )
    report = {
        "mathematical_group": "abstract",
        "mined_group": "mined",
        "remaining_group": "remaining",
        "record_bytes": HEADER_SIZE,
        "mathematical_count": mathematical_count,
        "mined_count": mined_count,
        "removed": mined_count,
        "removed_mathematical_indices": f"0..{mined_count - 1}" if mined_count else "",
        "kept_mathematical_indices": (
            f"{start_index}..{mathematical_count - 1}" if remaining_count else ""
        ),
        "exact_matches": exact_matches,
        "matched_indices": matched_indices,
        "remaining_count": remaining_count,
        "remaining_bytes": remaining_bytes,
        "remaining_sha256": digest.hexdigest(),
        "first_remaining_hex": first.hex() if first is not None else "",
        "last_remaining_hex": last.hex() if last is not None else "",
        "subtraction": f"{mathematical_count} - {mined_count} = {remaining_count}",
        "storage": str(out),
    }
    match_path(remaining_dir).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (remaining_dir / README_NAME).write_text(
        (
            "# remaining\n\n"
            "Mathematical 80-byte headers after subtracting the mined count.\n\n"
            f"- mathematical: {mathematical_count}\n"
            f"- mined: {mined_count}\n"
            f"- subtraction: {mathematical_count} - {mined_count} = {remaining_count}\n"
            f"- removed mathematical indices: {report['removed_mathematical_indices']}\n"
            f"- kept mathematical indices: {report['kept_mathematical_indices']}\n"
            f"- exact 80-byte matches with mined: {exact_matches}\n"
            f"- remaining: {remaining_count}\n"
            f"- bytes: {remaining_bytes}\n"
            f"- sha256: {report['remaining_sha256']}\n"
            f"- storage: {VALUES_NAME}\n"
        ),
        encoding="utf-8",
    )
    return report


def verify_remaining(
    abstract_dir: Path = ABSTRACT_DIR,
    mined_dir: Path = MINED_DIR,
    remaining_dir: Path = REMAINING_DIR,
) -> dict[str, object]:
    report = json.loads(match_path(remaining_dir).read_text(encoding="utf-8"))
    abstract_values = values_path(abstract_dir)
    mined_values = mined_values_path(mined_dir)
    remaining_path = values_path(remaining_dir)
    mathematical_count = record_count(abstract_values)
    mined_count = record_count(mined_values)
    remaining_count = record_count(remaining_path)
    expected_remaining = mathematical_count - mined_count
    if remaining_count != expected_remaining:
        raise FilterError(
            f"remaining count {remaining_count} != {mathematical_count} - {mined_count}"
        )
    digest = _sha256_file(remaining_path)
    if digest != report["remaining_sha256"]:
        raise FilterError("remaining sha256 does not match match.json")
    if remaining_count:
        first = get_record(remaining_path, 0)
        last = get_record(remaining_path, remaining_count - 1)
        expected_first = get_record(abstract_values, mined_count)
        expected_last = get_record(abstract_values, mathematical_count - 1)
        if first != expected_first:
            raise FilterError("first remaining header is not the mathematical header after the mined count")
        if last != expected_last:
            raise FilterError("last remaining header is not the last mathematical header")
        bitcoin80.check_header_conditions(first)
        bitcoin80.check_header_conditions(last)
    checked = 0
    with abstract_values.open("rb") as source:
        source.seek(mined_count * HEADER_SIZE)
        for index, value in iter_records(remaining_path):
            bitcoin80.check_header_conditions(value)
            expected = source.read(HEADER_SIZE)
            if expected != value:
                raise FilterError(
                    f"remaining record {index} is not mathematical record {mined_count + index}"
                )
            checked += 1
        if source.read(1):
            raise FilterError("mathematical group has records after the remainder slice")
    if checked != remaining_count:
        raise FilterError("remaining verification did not read every record")
    if mathematical_count != int(report["mathematical_count"]):
        raise FilterError("mathematical count does not match match.json")
    if mined_count != int(report["mined_count"]):
        raise FilterError("mined count does not match match.json")
    if remaining_count != int(report["remaining_count"]):
        raise FilterError("remaining count does not match match.json")
    if remaining_count != mathematical_count - mined_count:
        raise FilterError("remaining count does not equal the subtraction")
    return {
        "verified": True,
        "mathematical_count": mathematical_count,
        "mined_count": mined_count,
        "removed": mined_count,
        "remaining_count": remaining_count,
        "remaining_bytes": remaining_path.stat().st_size,
        "remaining_sha256": digest,
        "subtraction": f"{mathematical_count} - {mined_count} = {remaining_count}",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Subtract the mined count from the mathematical 80-byte group"
    )
    parser.add_argument("--abstract-dir", default=str(ABSTRACT_DIR))
    parser.add_argument("--mined-dir", default=str(MINED_DIR))
    parser.add_argument("--remaining-dir", default=str(REMAINING_DIR))
    parser.add_argument("--verify-only", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.verify_only:
            report = verify_remaining(
                Path(args.abstract_dir),
                Path(args.mined_dir),
                Path(args.remaining_dir),
            )
        else:
            report = match_and_filter(
                Path(args.abstract_dir),
                Path(args.mined_dir),
                Path(args.remaining_dir),
            )
        sys.stdout.write(json.dumps(report, indent=2) + "\n")
        return 0
    except (FilterError, bitcoin80.HeaderError, OSError, KeyError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
