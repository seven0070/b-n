#!/usr/bin/env python3
"""Offline tests for mined-header parsing and 80-byte verification."""

from __future__ import annotations

import unittest

import bitcoin80
import sync_mined

BLOCK1_HEADER_HEX = (
    "010000006fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000"
    "982051fd1e4ba744bbbe680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e"
    "61bc6649ffff001d01e36299"
)
BLOCK1_HASH = "00000000839a8e6886ab5951d76f411475428afc90947ee320161bbf18eb6048"


class CompactSizeTests(unittest.TestCase):
    def test_headers_count_uses_compact_size(self) -> None:
        genesis = bytes.fromhex(bitcoin80.GENESIS_HEADER_HEX)
        payload = sync_mined._compact_size(1) + genesis + b"\x00"
        headers = sync_mined._parse_headers_payload(payload)
        self.assertEqual(headers, [genesis])
        self.assertEqual(len(headers[0]), 80)


class MinedHeaderRuleTests(unittest.TestCase):
    def test_genesis_and_block1_are_80_bytes_and_linked(self) -> None:
        genesis = bytes.fromhex(bitcoin80.GENESIS_HEADER_HEX)
        block1 = bytes.fromhex(BLOCK1_HEADER_HEX)
        self.assertEqual(len(genesis), 80)
        self.assertEqual(len(block1), 80)
        parsed_genesis = bitcoin80.parse_header(genesis)
        parsed_block1 = bitcoin80.parse_header(block1)
        self.assertEqual(parsed_genesis.serialize(), genesis)
        self.assertEqual(parsed_block1.serialize(), block1)
        self.assertEqual(parsed_genesis.block_hash_display(), bitcoin80.GENESIS_HASH_DISPLAY)
        self.assertEqual(parsed_block1.block_hash_display(), BLOCK1_HASH)
        self.assertEqual(parsed_block1.prev_hash, parsed_genesis.block_hash())


if __name__ == "__main__":
    unittest.main()
