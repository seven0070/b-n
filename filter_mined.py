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
HASHES_NAME = "hashes.txt"
MATCH_NAME = "match.json"
README_NAME = "README.md"
HASH_LINE_SIZE = 65


class FilterError(ValueError):
    """Raised when mined and mathematical 80-byte groups cannot be subtracted."""


def values_path(directory: Path) -> Path:
    return directory / VALUES_NAME


def mined_values_path(directory: Path) -> Path:
    return directory / MINED_VALUES_NAME


def match_path(directory: Path) -> Path:
    return directory / MATCH_NAME


def hashes_path(directory: Path) -> Path:
    return directory / HASHES_NAME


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
    hash_report = write_remaining_hashes(remaining_dir)
    report.update(hash_report)
    match_path(remaining_dir).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def write_remaining_hashes(remaining_dir: Path = REMAINING_DIR) -> dict[str, object]:
    remaining_path = values_path(remaining_dir)
    remaining_count = record_count(remaining_path)
    out = hashes_path(remaining_dir)
    digest = hashlib.sha256()
    first_hash = ""
    last_hash = ""
    written = 0
    with out.open("wb") as handle:
        for index, value in iter_records(remaining_path):
            bitcoin80.check_header_conditions(value)
            display = bitcoin80.display_hash(bitcoin80.header_hash(value))
            line = (display + "\n").encode("ascii")
            if len(line) != HASH_LINE_SIZE:
                raise FilterError(f"remaining hash line {index} was {len(line)} bytes")
            handle.write(line)
            digest.update(line)
            if written == 0:
                first_hash = display
            last_hash = display
            written += 1
    if written != remaining_count:
        raise FilterError(f"wrote {written} remaining hashes, expected {remaining_count}")
    report = {
        "hash_algorithm": "sha256d",
        "hash_count": written,
        "hash_index_range": f"0..{written - 1}" if written else "",
        "first_hash": first_hash,
        "last_hash": last_hash,
        "hashes_sha256": digest.hexdigest(),
        "hashes_storage": str(out),
    }
    if match_path(remaining_dir).exists():
        payload = json.loads(match_path(remaining_dir).read_text(encoding="utf-8"))
        payload.update(report)
        match_path(remaining_dir).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        (remaining_dir / README_NAME).write_text(
            (
                "# remaining\n\n"
                "Mathematical 80-byte headers after subtracting the mined count.\n"
                "Each remaining header is double-hashed with SHA256d.\n\n"
                f"- mathematical: {payload.get('mathematical_count', '')}\n"
                f"- mined: {payload.get('mined_count', '')}\n"
                f"- subtraction: {payload.get('subtraction', '')}\n"
                f"- removed mathematical indices: {payload.get('removed_mathematical_indices', '')}\n"
                f"- kept mathematical indices: {payload.get('kept_mathematical_indices', '')}\n"
                f"- exact 80-byte matches with mined: {payload.get('exact_matches', '')}\n"
                f"- remaining: {payload.get('remaining_count', written)}\n"
                f"- bytes: {payload.get('remaining_bytes', '')}\n"
                f"- sha256: {payload.get('remaining_sha256', '')}\n"
                f"- hashes: {written}\n"
                f"- hash index range: {report['hash_index_range']}\n"
                f"- first hash: {first_hash}\n"
                f"- last hash: {last_hash}\n"
                f"- hashes sha256: {report['hashes_sha256']}\n"
                f"- storage: {VALUES_NAME}\n"
                f"- hashes storage: {HASHES_NAME}\n"
            ),
            encoding="utf-8",
        )
    return report


def verify_remaining_hashes(remaining_dir: Path = REMAINING_DIR) -> dict[str, object]:
    remaining_path = values_path(remaining_dir)
    hash_file = hashes_path(remaining_dir)
    if not hash_file.exists():
        raise FilterError(f"missing remaining hashes {hash_file}")
    remaining_count = record_count(remaining_path)
    digest = hashlib.sha256()
    checked = 0
    first_hash = ""
    last_hash = ""
    with hash_file.open("rb") as handle:
        for index, value in iter_records(remaining_path):
            line = handle.readline()
            if len(line) != HASH_LINE_SIZE or not line.endswith(b"\n"):
                raise FilterError(f"remaining hash line {index} is malformed")
            digest.update(line)
            stored = line[:-1].decode("ascii")
            expected = bitcoin80.display_hash(bitcoin80.header_hash(value))
            if stored != expected:
                raise FilterError(f"remaining hash {index} does not match double-SHA256")
            if checked == 0:
                first_hash = stored
            last_hash = stored
            checked += 1
        extra = handle.read(1)
        if extra:
            raise FilterError("remaining hashes file has extra lines")
    if checked != remaining_count:
        raise FilterError("remaining hash count does not match remaining headers")
    return {
        "hashes_verified": True,
        "hash_algorithm": "sha256d",
        "hash_count": checked,
        "hash_index_range": f"0..{checked - 1}" if checked else "",
        "first_hash": first_hash,
        "last_hash": last_hash,
        "hashes_sha256": digest.hexdigest(),
    }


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
    hash_report = verify_remaining_hashes(remaining_dir)
    if int(report.get("hash_count", remaining_count)) != remaining_count:
        raise FilterError("manifest hash count does not match remaining headers")
    if report.get("hashes_sha256") and report["hashes_sha256"] != hash_report["hashes_sha256"]:
        raise FilterError("remaining hashes sha256 does not match match.json")
    return {
        "verified": True,
        "mathematical_count": mathematical_count,
        "mined_count": mined_count,
        "removed": mined_count,
        "remaining_count": remaining_count,
        "remaining_bytes": remaining_path.stat().st_size,
        "remaining_sha256": digest,
        "subtraction": f"{mathematical_count} - {mined_count} = {remaining_count}",
        **hash_report,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Subtract the mined count from the mathematical 80-byte group"
    )
    parser.add_argument("--abstract-dir", default=str(ABSTRACT_DIR))
    parser.add_argument("--mined-dir", default=str(MINED_DIR))
    parser.add_argument("--remaining-dir", default=str(REMAINING_DIR))
    parser.add_argument("--verify-only", action="store_true")
    parser.add_argument("--hash-only", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.verify_only and args.hash_only:
            raise FilterError("--verify-only and --hash-only cannot be combined")
        if args.verify_only:
            report = verify_remaining(
                Path(args.abstract_dir),
                Path(args.mined_dir),
                Path(args.remaining_dir),
            )
        elif args.hash_only:
            report = write_remaining_hashes(Path(args.remaining_dir))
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
