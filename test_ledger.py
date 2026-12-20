#!/usr/bin/env python3
"""Tests for the abstract 80-byte ledger."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import bitcoin80
import ledger


class LedgerTests(unittest.TestCase):
    def test_write_get_and_verify_small_group(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            manifest = ledger.write_abstract_group(directory, count=5)
            self.assertEqual(manifest["group"], "abstract")
            self.assertEqual(manifest["count"], 5)
            self.assertEqual(manifest["record_bytes"], 80)
            self.assertEqual(manifest["total_bytes"], 400)
            self.assertEqual(ledger.record_count(directory), 5)
            self.assertEqual(ledger.get_value(0, directory), bytes(80))
            self.assertEqual(ledger.get_value(4, directory), (4).to_bytes(80, "big"))
            report = ledger.verify_abstract_group(directory)
            self.assertTrue(report["verified"])
            self.assertEqual(report["count"], 5)

    def test_rejects_out_of_range_index(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            ledger.write_abstract_group(directory, count=2)
            with self.assertRaises(ledger.LedgerError):
                ledger.get_value(2, directory)

    def test_detects_tampered_record(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            ledger.write_abstract_group(directory, count=3)
            path = ledger.values_path(directory)
            data = bytearray(path.read_bytes())
            data[80] ^= 0x01
            path.write_bytes(data)
            with self.assertRaises(ledger.LedgerError):
                ledger.verify_abstract_group(directory)

    def test_default_count_matches_expected_abstract_group(self) -> None:
        self.assertEqual(bitcoin80.EXPECTED_COUNT, 6_930_000)
        self.assertEqual(bitcoin80.EXPECTED_COUNT * bitcoin80.HEADER_SIZE, 554_400_000)


if __name__ == "__main__":
    unittest.main()
