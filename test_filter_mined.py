#!/usr/bin/env python3
"""Tests for subtracting the mined count from mathematical 80-byte headers."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import bitcoin80
import filter_mined
import ledger


def _write_headers(path: Path, headers: list[bytes]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"".join(headers))


class FilterMinedTests(unittest.TestCase):
    def test_subtracts_mined_count_from_mathematical_headers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            abstract_dir = root / "abstract"
            mined_dir = root / "mined"
            remaining_dir = root / "remaining"
            ledger.write_abstract_group(abstract_dir, count=5)
            abstract_headers = [ledger.get_value(index, abstract_dir) for index in range(5)]
            genesis = bytes.fromhex(bitcoin80.GENESIS_HEADER_HEX)
            extra = bitcoin80.parse_header(genesis)
            second_mined = bitcoin80.serialize_header(
                bitcoin80.BlockHeader(
                    version=extra.version,
                    prev_hash=extra.prev_hash,
                    merkle_root=extra.merkle_root,
                    timestamp=extra.timestamp,
                    bits=extra.bits,
                    nonce=extra.nonce + 1,
                )
            )
            _write_headers(filter_mined.mined_values_path(mined_dir), [genesis, second_mined])
            report = filter_mined.match_and_filter(abstract_dir, mined_dir, remaining_dir)
            self.assertEqual(report["mathematical_count"], 5)
            self.assertEqual(report["mined_count"], 2)
            self.assertEqual(report["removed"], 2)
            self.assertEqual(report["remaining_count"], 3)
            self.assertEqual(report["subtraction"], "5 - 2 = 3")
            remaining = [value for _, value in filter_mined.iter_records(filter_mined.values_path(remaining_dir))]
            self.assertEqual(remaining, abstract_headers[2:])
            verified = filter_mined.verify_remaining(abstract_dir, mined_dir, remaining_dir)
            self.assertTrue(verified["verified"])
            self.assertEqual(verified["remaining_count"], 3)
            self.assertEqual(verified["hash_count"], 3)
            self.assertEqual(verified["hash_index_range"], "0..2")
            hashes = filter_mined.hashes_path(remaining_dir).read_text(encoding="ascii").splitlines()
            self.assertEqual(len(hashes), 3)
            for header, stored in zip(remaining, hashes):
                self.assertEqual(stored, bitcoin80.display_hash(bitcoin80.header_hash(header)))

    def test_default_subtraction_is_5949126(self) -> None:
        self.assertEqual(bitcoin80.EXPECTED_COUNT, 6_930_000)
        self.assertEqual(6_930_000 - 980_874, 5_949_126)
        self.assertEqual(5_949_126 * bitcoin80.HEADER_SIZE, 475_930_080)
        self.assertEqual(5_949_126 - 1, 5_949_125)

    def test_detects_wrong_remaining_slice(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            abstract_dir = root / "abstract"
            mined_dir = root / "mined"
            remaining_dir = root / "remaining"
            ledger.write_abstract_group(abstract_dir, count=4)
            genesis = bytes.fromhex(bitcoin80.GENESIS_HEADER_HEX)
            _write_headers(filter_mined.mined_values_path(mined_dir), [genesis])
            filter_mined.match_and_filter(abstract_dir, mined_dir, remaining_dir)
            remaining_path = filter_mined.values_path(remaining_dir)
            remaining_path.write_bytes(ledger.get_value(0, abstract_dir) + remaining_path.read_bytes()[80:])
            payload = json.loads(filter_mined.match_path(remaining_dir).read_text(encoding="utf-8"))
            payload["remaining_sha256"] = filter_mined._sha256_file(remaining_path)
            filter_mined.match_path(remaining_dir).write_text(json.dumps(payload) + "\n", encoding="utf-8")
            with self.assertRaises(filter_mined.FilterError):
                filter_mined.verify_remaining(abstract_dir, mined_dir, remaining_dir)

    def test_detects_wrong_remaining_double_hash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            abstract_dir = root / "abstract"
            mined_dir = root / "mined"
            remaining_dir = root / "remaining"
            ledger.write_abstract_group(abstract_dir, count=4)
            genesis = bytes.fromhex(bitcoin80.GENESIS_HEADER_HEX)
            _write_headers(filter_mined.mined_values_path(mined_dir), [genesis])
            filter_mined.match_and_filter(abstract_dir, mined_dir, remaining_dir)
            hash_file = filter_mined.hashes_path(remaining_dir)
            lines = hash_file.read_text(encoding="ascii").splitlines()
            lines[1] = "00" * 32
            hash_file.write_text("\n".join(lines) + "\n", encoding="ascii")
            with self.assertRaises(filter_mined.FilterError):
                filter_mined.verify_remaining_hashes(remaining_dir)


if __name__ == "__main__":
    unittest.main()
