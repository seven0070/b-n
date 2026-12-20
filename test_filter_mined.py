#!/usr/bin/env python3
"""Tests for matching mined headers against mathematical 80-byte headers."""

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
    def test_removes_exact_mined_matches_and_keeps_the_rest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            abstract_dir = root / "abstract"
            mined_dir = root / "mined"
            remaining_dir = root / "remaining"
            ledger.write_abstract_group(abstract_dir, count=5)
            abstract_headers = [ledger.get_value(index, abstract_dir) for index in range(5)]
            extra = bitcoin80.serialize_header(
                bitcoin80.parse_header_hex(bitcoin80.GENESIS_HEADER_HEX)
            )
            _write_headers(filter_mined.mined_values_path(mined_dir), [abstract_headers[1], extra, abstract_headers[3]])
            report = filter_mined.match_and_filter(abstract_dir, mined_dir, remaining_dir)
            self.assertEqual(report["mathematical_count"], 5)
            self.assertEqual(report["mined_count"], 3)
            self.assertEqual(report["exact_matches"], 2)
            self.assertEqual(report["removed"], 2)
            self.assertEqual(report["remaining_count"], 3)
            self.assertEqual(report["matched_indices"], [1, 3])
            remaining = [value for _, value in filter_mined.iter_records(filter_mined.values_path(remaining_dir))]
            self.assertEqual(remaining, [abstract_headers[0], abstract_headers[2], abstract_headers[4]])
            verified = filter_mined.verify_remaining(abstract_dir, mined_dir, remaining_dir)
            self.assertTrue(verified["verified"])
            self.assertEqual(verified["remaining_count"], 3)

    def test_zero_matches_keeps_every_mathematical_header(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            abstract_dir = root / "abstract"
            mined_dir = root / "mined"
            remaining_dir = root / "remaining"
            ledger.write_abstract_group(abstract_dir, count=4)
            genesis = bytes.fromhex(bitcoin80.GENESIS_HEADER_HEX)
            _write_headers(filter_mined.mined_values_path(mined_dir), [genesis])
            report = filter_mined.match_and_filter(abstract_dir, mined_dir, remaining_dir)
            self.assertEqual(report["exact_matches"], 0)
            self.assertEqual(report["remaining_count"], 4)
            self.assertEqual(
                filter_mined.values_path(remaining_dir).read_bytes(),
                filter_mined.values_path(abstract_dir).read_bytes(),
            )

    def test_detects_mined_header_left_in_remaining(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            abstract_dir = root / "abstract"
            mined_dir = root / "mined"
            remaining_dir = root / "remaining"
            ledger.write_abstract_group(abstract_dir, count=3)
            matched = ledger.get_value(0, abstract_dir)
            _write_headers(filter_mined.mined_values_path(mined_dir), [matched])
            filter_mined.match_and_filter(abstract_dir, mined_dir, remaining_dir)
            remaining_path = filter_mined.values_path(remaining_dir)
            remaining_path.write_bytes(matched + remaining_path.read_bytes())
            payload = json.loads(filter_mined.match_path(remaining_dir).read_text(encoding="utf-8"))
            payload["remaining_count"] = 3
            payload["remaining_sha256"] = filter_mined._sha256_file(remaining_path)
            filter_mined.match_path(remaining_dir).write_text(json.dumps(payload) + "\n", encoding="utf-8")
            with self.assertRaises(filter_mined.FilterError):
                filter_mined.verify_remaining(abstract_dir, mined_dir, remaining_dir)


if __name__ == "__main__":
    unittest.main()
