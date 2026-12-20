#!/usr/bin/env python3
"""Tests for the 80-byte Bitcoin header generator."""

from __future__ import annotations

import io
import unittest
from contextlib import redirect_stdout

import bitcoin80


class HeaderCodecTests(unittest.TestCase):
    def test_genesis_is_80_bytes_and_matches_known_hash(self) -> None:
        raw = bytes.fromhex(bitcoin80.GENESIS_HEADER_HEX)
        self.assertEqual(len(raw), 80)
        header = bitcoin80.parse_header(raw)
        self.assertEqual(header.serialize(), raw)
        self.assertEqual(header.block_hash_display(), bitcoin80.GENESIS_HASH_DISPLAY)
        self.assertEqual(header.version, 1)
        self.assertEqual(header.timestamp, 1231006505)
        self.assertEqual(header.bits, 0x1D00FFFF)
        self.assertEqual(header.nonce, 2083236893)

    def test_encode_round_trip(self) -> None:
        header = bitcoin80.BlockHeader(
            version=2,
            prev_hash=bytes.fromhex(
                "b6ff0b1b1680a2862a30ca44d346d9e8910d334beb48ca0c0000000000000000"
            ),
            merkle_root=bytes.fromhex(
                "9d10aa52ee949386ca9385695f04ede270dda20810decd12bc9b048aaab31471"
            ),
            timestamp=1415239972,
            bits=0x181BC330,
            nonce=0x64089FFE,
        )
        raw = header.serialize()
        self.assertEqual(len(raw), 80)
        self.assertEqual(bitcoin80.parse_header(raw), header)

    def test_rejects_wrong_length(self) -> None:
        with self.assertRaises(bitcoin80.HeaderError):
            bitcoin80.parse_header(b"\x00" * 79)
        with self.assertRaises(bitcoin80.HeaderError):
            bitcoin80.header_hash(b"\x00" * 81)


class GeneratorTests(unittest.TestCase):
    def test_generate_bytes_emits_every_requested_80_byte_value(self) -> None:
        values = list(bitcoin80.generate_80_bytes(count=5))
        self.assertEqual(len(values), 5)
        for item in values:
            self.assertEqual(len(item), 80)
        self.assertEqual(values[0], bytes(80))
        self.assertEqual(values[1], bytes(79) + b"\x01")
        self.assertEqual(values[4], bytes(79) + b"\x04")
        self.assertEqual(len(set(values)), 5)

    def test_generate_bytes_wraps_and_stays_80(self) -> None:
        start = b"\xff" * 80
        values = list(bitcoin80.generate_80_bytes(start=start, count=2))
        self.assertEqual(values[0], start)
        self.assertEqual(values[1], bytes(80))
        self.assertEqual(len(values[1]), 80)

    def test_generate_abstract_headers_follow_80_byte_conditions(self) -> None:
        values = list(bitcoin80.generate_abstract_headers(count=5))
        self.assertEqual(len(values), 5)
        previous_hash = b"\x00" * 32
        for index, item in enumerate(values):
            self.assertEqual(len(item), 80)
            header = bitcoin80.check_header_conditions(item)
            self.assertEqual(header.version, bitcoin80.ABSTRACT_VERSION)
            self.assertEqual(header.prev_hash, previous_hash)
            self.assertEqual(header.merkle_root, bitcoin80.abstract_merkle_root(index))
            self.assertEqual(header.timestamp, bitcoin80.ABSTRACT_TIME0 + index)
            self.assertEqual(header.bits, bitcoin80.ABSTRACT_BITS)
            self.assertEqual(header.nonce, index)
            previous_hash = bitcoin80.header_hash(item)
        self.assertEqual(len(set(values)), 5)
        self.assertNotEqual(values[0], bytes.fromhex(bitcoin80.GENESIS_HEADER_HEX))

    def test_generate_nonce_headers_are_80_bytes_and_unique(self) -> None:
        template = bitcoin80.parse_header_hex(bitcoin80.GENESIS_HEADER_HEX)
        values = list(
            bitcoin80.generate_nonce_headers(template, start_nonce=0, count=8)
        )
        self.assertEqual(len(values), 8)
        for index, item in enumerate(values):
            self.assertEqual(len(item), 80)
            parsed = bitcoin80.parse_header(item)
            self.assertEqual(parsed.nonce, index)
            self.assertEqual(parsed.prev_hash, template.prev_hash)
            self.assertEqual(parsed.merkle_root, template.merkle_root)
        self.assertEqual(len(set(values)), 8)

    def test_expected_count_is_6930000_headers_of_80_bytes(self) -> None:
        self.assertEqual(bitcoin80.EXPECTED_COUNT, 6_930_000)
        self.assertEqual(bitcoin80.MAX_GENERATE, 6_930_000)
        self.assertEqual(bitcoin80.HEADER_SIZE, 80)
        self.assertEqual(bitcoin80.EXPECTED_COUNT * bitcoin80.HEADER_SIZE, 554_400_000)

    def test_generate_rejects_unbounded_or_huge_counts(self) -> None:
        with self.assertRaises(bitcoin80.HeaderError):
            list(bitcoin80.generate_80_bytes(count=bitcoin80.MAX_GENERATE + 1))
        with self.assertRaises(bitcoin80.HeaderError):
            list(bitcoin80.generate_80_bytes(count=-1))


class CliTests(unittest.TestCase):
    def test_cli_genesis_hash(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = bitcoin80.main(["hash", bitcoin80.GENESIS_HEADER_HEX])
        self.assertEqual(code, 0)
        self.assertEqual(buf.getvalue().strip(), bitcoin80.GENESIS_HASH_DISPLAY)

    def test_cli_generate_bytes_prints_80_byte_hex_lines(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = bitcoin80.main(["generate-bytes", "--count", "3"])
        self.assertEqual(code, 0)
        lines = [line for line in buf.getvalue().splitlines() if line]
        self.assertEqual(len(lines), 3)
        for line in lines:
            self.assertEqual(len(bytes.fromhex(line)), 80)

    def test_cli_generate_bytes_defaults_count_to_expected(self) -> None:
        parser = bitcoin80._build_parser()
        args = parser.parse_args(["generate-bytes"])
        self.assertEqual(args.count, bitcoin80.EXPECTED_COUNT)
        nonce_args = parser.parse_args(["generate-nonce"])
        self.assertEqual(nonce_args.count, bitcoin80.EXPECTED_COUNT)


if __name__ == "__main__":
    unittest.main()
