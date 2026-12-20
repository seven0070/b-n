#!/usr/bin/env python3
"""Match mined 80-byte headers against the mathematical abstract group and keep the remainder."""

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
    """Raised when mined and mathematical 80-byte groups cannot be matched or filtered."""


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


def match_and_filter(
    abstract_dir: Path = ABSTRACT_DIR,
    mined_dir: Path = MINED_DIR,
    remaining_dir: Path = REMAINING_DIR,
) -> dict[str, object]:
    abstract_values = values_path(abstract_dir)
    mined_values = mined_values_path(mined_dir)
    mined = load_record_set(mined_values)
    remaining_dir.mkdir(parents=True, exist_ok=True)
    out = values_path(remaining_dir)
    digest = hashlib.sha256()
    buffer = bytearray()
    mathematical_count = 0
    matched_count = 0
    remaining_count = 0
    first = None
    last = None
    matched_indices: list[int] = []
    with out.open("wb") as handle:
        for index, value in iter_records(abstract_values):
            bitcoin80.check_header_conditions(value)
            mathematical_count += 1
            if value in mined:
                matched_count += 1
                if len(matched_indices) < 32:
                    matched_indices.append(index)
                continue
            if first is None:
                first = value
            last = value
            buffer.extend(value)
            remaining_count += 1
            if len(buffer) >= WRITE_BUFFER:
                handle.write(buffer)
                digest.update(buffer)
                buffer.clear()
        if buffer:
            handle.write(buffer)
            digest.update(buffer)
    remaining_bytes = out.stat().st_size
    expected_bytes = remaining_count * HEADER_SIZE
    if remaining_bytes != expected_bytes:
        raise FilterError(
            f"remaining wrote {remaining_bytes} bytes, expected {expected_bytes}"
        )
    if mathematical_count != remaining_count + matched_count:
        raise FilterError("match counts do not add up")
    report = {
        "mathematical_group": "abstract",
        "mined_group": "mined",
        "remaining_group": "remaining",
        "record_bytes": HEADER_SIZE,
        "mathematical_count": mathematical_count,
        "mined_count": len(mined),
        "exact_matches": matched_count,
        "removed": matched_count,
        "remaining_count": remaining_count,
        "remaining_bytes": remaining_bytes,
        "remaining_sha256": digest.hexdigest(),
        "first_remaining_hex": first.hex() if first is not None else "",
        "last_remaining_hex": last.hex() if last is not None else "",
        "matched_indices": matched_indices,
        "storage": str(out),
    }
    match_path(remaining_dir).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (remaining_dir / README_NAME).write_text(
        (
            "# remaining\n\n"
            "Mathematical 80-byte headers after removing exact mined matches.\n\n"
            f"- mathematical: {mathematical_count}\n"
            f"- mined: {len(mined)}\n"
            f"- exact matches removed: {matched_count}\n"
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
    mined = load_record_set(mined_values_path(mined_dir))
    remaining_path = values_path(remaining_dir)
    digest = _sha256_file(remaining_path)
    if digest != report["remaining_sha256"]:
        raise FilterError("remaining sha256 does not match match.json")
    remaining_iter = iter_records(remaining_path)
    remaining_count = 0
    leftover_matches = 0
    mathematical_count = 0
    matched_count = 0
    for _, value in iter_records(values_path(abstract_dir)):
        mathematical_count += 1
        if value in mined:
            matched_count += 1
            continue
        try:
            _, remaining_value = next(remaining_iter)
        except StopIteration as exc:
            raise FilterError("remaining is missing a mathematical header") from exc
        bitcoin80.check_header_conditions(remaining_value)
        remaining_count += 1
        if remaining_value in mined:
            leftover_matches += 1
        if remaining_value != value:
            raise FilterError("remaining order does not follow the mathematical group")
    if leftover_matches:
        raise FilterError(f"remaining still contains {leftover_matches} mined headers")
    try:
        next(remaining_iter)
    except StopIteration:
        pass
    else:
        raise FilterError("remaining has extra records")
    if remaining_count != int(report["remaining_count"]):
        raise FilterError("remaining count does not match match.json")
    if mathematical_count != int(report["mathematical_count"]):
        raise FilterError("mathematical count does not match match.json")
    if matched_count != int(report["exact_matches"]):
        raise FilterError("exact match count does not match match.json")
    if len(mined) != int(report["mined_count"]):
        raise FilterError("mined count does not match match.json")
    return {
        "verified": True,
        "mathematical_count": mathematical_count,
        "mined_count": len(mined),
        "exact_matches": matched_count,
        "removed": matched_count,
        "remaining_count": remaining_count,
        "remaining_bytes": remaining_path.stat().st_size,
        "remaining_sha256": digest,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Filter mined 80-byte headers out of the mathematical abstract group"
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
