#!/usr/bin/env python3
"""Generate, parse, and hash 80-byte Bitcoin block headers."""

from __future__ import annotations

import argparse
import hashlib
import struct
import sys
from dataclasses import dataclass
from typing import Iterable, Iterator, Sequence

HEADER_SIZE = 80
HASH_SIZE = 32
NONCE_MAX = 0xFFFFFFFF
EXPECTED_COUNT = 6_930_000
MAX_GENERATE = EXPECTED_COUNT
ABSTRACT_VERSION = 1
ABSTRACT_TIME0 = 1231006505
ABSTRACT_BITS = 0x1D00FFFF

GENESIS_HEADER_HEX = (
    "01000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a"
    "29ab5f49"
    "ffff001d"
    "1dac2b7c"
)
GENESIS_HASH_DISPLAY = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"


class HeaderError(ValueError):
    """Raised when a header or field cannot be encoded or decoded."""


@dataclass(frozen=True)
class BlockHeader:
    version: int
    prev_hash: bytes
    merkle_root: bytes
    timestamp: int
    bits: int
    nonce: int

    def serialize(self) -> bytes:
        return serialize_header(self)

    def block_hash(self) -> bytes:
        return header_hash(self.serialize())

    def block_hash_display(self) -> str:
        return display_hash(self.block_hash())


def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def header_hash(header: bytes) -> bytes:
    if len(header) != HEADER_SIZE:
        raise HeaderError(f"header must be {HEADER_SIZE} bytes, got {len(header)}")
    return sha256d(header)


def display_hash(internal: bytes) -> str:
    if len(internal) != HASH_SIZE:
        raise HeaderError(f"hash must be {HASH_SIZE} bytes, got {len(internal)}")
    return internal[::-1].hex()


def parse_display_hash(value: str) -> bytes:
    raw = _parse_hex(value, HASH_SIZE, "hash")
    return raw[::-1]


def _parse_hex(value: str, size: int, label: str) -> bytes:
    text = value.strip().lower()
    if text.startswith("0x"):
        text = text[2:]
    if len(text) != size * 2:
        raise HeaderError(f"{label} must be {size} bytes ({size * 2} hex chars)")
    try:
        data = bytes.fromhex(text)
    except ValueError as exc:
        raise HeaderError(f"{label} is not valid hex") from exc
    if len(data) != size:
        raise HeaderError(f"{label} must be {size} bytes")
    return data


def _check_u32(value: int, label: str, signed: bool = False) -> int:
    if signed:
        if not -(1 << 31) <= value <= (1 << 31) - 1:
            raise HeaderError(f"{label} must fit in int32")
        return value
    if not 0 <= value <= NONCE_MAX:
        raise HeaderError(f"{label} must fit in uint32")
    return value


def serialize_header(header: BlockHeader) -> bytes:
    version = _check_u32(header.version, "version", signed=True)
    timestamp = _check_u32(header.timestamp, "timestamp")
    bits = _check_u32(header.bits, "bits")
    nonce = _check_u32(header.nonce, "nonce")
    if len(header.prev_hash) != HASH_SIZE:
        raise HeaderError("prev_hash must be 32 bytes in internal order")
    if len(header.merkle_root) != HASH_SIZE:
        raise HeaderError("merkle_root must be 32 bytes in internal order")
    packed = struct.pack(
        "<i32s32sIII",
        version,
        header.prev_hash,
        header.merkle_root,
        timestamp,
        bits,
        nonce,
    )
    if len(packed) != HEADER_SIZE:
        raise HeaderError(f"serialized header was {len(packed)} bytes")
    return packed


def parse_header(data: bytes) -> BlockHeader:
    if len(data) != HEADER_SIZE:
        raise HeaderError(f"header must be {HEADER_SIZE} bytes, got {len(data)}")
    version, prev_hash, merkle_root, timestamp, bits, nonce = struct.unpack(
        "<i32s32sIII", data
    )
    return BlockHeader(
        version=version,
        prev_hash=prev_hash,
        merkle_root=merkle_root,
        timestamp=timestamp,
        bits=bits,
        nonce=nonce,
    )


def parse_header_hex(value: str) -> BlockHeader:
    return parse_header(_parse_hex(value, HEADER_SIZE, "header"))


def increment_80(value: bytes) -> bytes:
    if len(value) != HEADER_SIZE:
        raise HeaderError(f"value must be {HEADER_SIZE} bytes, got {len(value)}")
    buf = bytearray(value)
    _increment_80_inplace(buf)
    return bytes(buf)


def _increment_80_inplace(buf: bytearray) -> None:
    for index in range(HEADER_SIZE - 1, -1, -1):
        if buf[index] != 0xFF:
            buf[index] += 1
            return
        buf[index] = 0


def generate_80_bytes(
    start: bytes | None = None,
    count: int = EXPECTED_COUNT,
) -> Iterator[bytes]:
    if count < 0:
        raise HeaderError("count must be >= 0")
    if count > MAX_GENERATE:
        raise HeaderError(f"count must be <= {MAX_GENERATE}")
    current = bytearray(HEADER_SIZE) if start is None else bytearray(start)
    if len(current) != HEADER_SIZE:
        raise HeaderError(f"start must be {HEADER_SIZE} bytes, got {len(current)}")
    for _ in range(count):
        yield bytes(current)
        _increment_80_inplace(current)


def abstract_merkle_root(index: int) -> bytes:
    if index < 0:
        raise HeaderError("index must be >= 0")
    return sha256d(b"abstract-merkle" + index.to_bytes(8, "big"))


def make_abstract_header(index: int, prev_hash: bytes) -> bytes:
    timestamp = ABSTRACT_TIME0 + index
    if timestamp > NONCE_MAX:
        raise HeaderError("abstract timestamp exceeded uint32")
    return serialize_header(
        BlockHeader(
            version=ABSTRACT_VERSION,
            prev_hash=prev_hash,
            merkle_root=abstract_merkle_root(index),
            timestamp=timestamp,
            bits=ABSTRACT_BITS,
            nonce=index,
        )
    )


def check_header_conditions(data: bytes) -> BlockHeader:
    if len(data) != HEADER_SIZE:
        raise HeaderError(f"header must be {HEADER_SIZE} bytes, got {len(data)}")
    header = parse_header(data)
    if header.serialize() != data:
        raise HeaderError("header failed 80-byte condition round trip")
    if len(header.prev_hash) != HASH_SIZE or len(header.merkle_root) != HASH_SIZE:
        raise HeaderError("header hash fields must be 32 bytes")
    return header


def generate_abstract_headers(count: int = EXPECTED_COUNT) -> Iterator[bytes]:
    if count < 0:
        raise HeaderError("count must be >= 0")
    if count > MAX_GENERATE:
        raise HeaderError(f"count must be <= {MAX_GENERATE}")
    prev_hash = b"\x00" * HASH_SIZE
    for index in range(count):
        header = make_abstract_header(index, prev_hash)
        check_header_conditions(header)
        yield header
        prev_hash = header_hash(header)


def generate_nonce_headers(
    template: BlockHeader,
    start_nonce: int = 0,
    count: int = EXPECTED_COUNT,
) -> Iterator[bytes]:
    if count < 0:
        raise HeaderError("count must be >= 0")
    if count > MAX_GENERATE:
        raise HeaderError(f"count must be <= {MAX_GENERATE}")
    start_nonce = _check_u32(start_nonce, "start_nonce")
    for offset in range(count):
        nonce = start_nonce + offset
        if nonce > NONCE_MAX:
            raise HeaderError("nonce range exceeded uint32")
        yield serialize_header(
            BlockHeader(
                version=template.version,
                prev_hash=template.prev_hash,
                merkle_root=template.merkle_root,
                timestamp=template.timestamp,
                bits=template.bits,
                nonce=nonce,
            )
        )


def format_header(header: BlockHeader) -> str:
    raw = header.serialize()
    lines = [
        f"bytes: {len(raw)}",
        f"hex: {raw.hex()}",
        f"version: {header.version}",
        f"prev_hash: {display_hash(header.prev_hash)}",
        f"merkle_root: {display_hash(header.merkle_root)}",
        f"timestamp: {header.timestamp}",
        f"bits: {header.bits:#010x}",
        f"nonce: {header.nonce}",
        f"block_hash: {header.block_hash_display()}",
    ]
    return "\n".join(lines)


def _emit_generated(values: Iterable[bytes], with_hash: bool, binary: bool) -> None:
    out = sys.stdout.buffer if binary else sys.stdout
    for item in values:
        if len(item) != HEADER_SIZE:
            raise HeaderError(f"generated value was {len(item)} bytes")
        if binary:
            out.write(item)
        elif with_hash:
            out.write(f"{item.hex()} {display_hash(header_hash(item))}\n")
        else:
            out.write(f"{item.hex()}\n")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Bitcoin 80-byte header generator. "
            f"Default generate count is {EXPECTED_COUNT} headers of {HEADER_SIZE} bytes."
        )
    )
    sub = parser.add_subparsers(dest="command", required=True)

    encode = sub.add_parser("encode", help="Build one 80-byte header from fields")
    encode.add_argument("--version", type=int, default=1)
    encode.add_argument("--prev-hash", default="00" * HASH_SIZE, help="display-order hex")
    encode.add_argument("--merkle-root", required=True, help="display-order hex")
    encode.add_argument("--timestamp", type=int, required=True)
    encode.add_argument("--bits", required=True, help="compact target, hex or int")
    encode.add_argument("--nonce", type=int, default=0)

    decode = sub.add_parser("decode", help="Parse an 80-byte header")
    decode.add_argument("header_hex")

    hashed = sub.add_parser("hash", help="Double-SHA256 an 80-byte header")
    hashed.add_argument("header_hex")

    genesis = sub.add_parser("genesis", help="Print the Bitcoin genesis 80-byte header")
    genesis.add_argument("--decode", action="store_true")

    gen_bytes = sub.add_parser(
        "generate-bytes",
        help="Emit sequential 80-byte values, incrementing as a 640-bit counter",
    )
    gen_bytes.add_argument("--start", default="00" * HEADER_SIZE, help="80-byte hex start")
    gen_bytes.add_argument("--count", type=int, default=EXPECTED_COUNT)
    gen_bytes.add_argument("--hash", action="store_true")
    gen_bytes.add_argument("--binary", action="store_true", help="write raw 80-byte records")

    gen_nonce = sub.add_parser(
        "generate-nonce",
        help="Emit 80-byte headers that differ only in the nonce field",
    )
    gen_nonce.add_argument("--template", default=GENESIS_HEADER_HEX)
    gen_nonce.add_argument("--start-nonce", type=int, default=0)
    gen_nonce.add_argument("--count", type=int, default=EXPECTED_COUNT)
    gen_nonce.add_argument("--hash", action="store_true")
    gen_nonce.add_argument("--binary", action="store_true", help="write raw 80-byte records")

    gen_abstract = sub.add_parser(
        "generate-abstract",
        help="Emit mathematical 80-byte headers that follow the header conditions",
    )
    gen_abstract.add_argument("--count", type=int, default=EXPECTED_COUNT)
    gen_abstract.add_argument("--hash", action="store_true")
    gen_abstract.add_argument("--binary", action="store_true", help="write raw 80-byte records")

    return parser


def _parse_bits(value: str) -> int:
    text = value.strip().lower()
    if text.startswith("0x"):
        return int(text, 16)
    if any(ch in "abcdef" for ch in text):
        return int(text, 16)
    return int(text, 10)


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "encode":
            header = BlockHeader(
                version=args.version,
                prev_hash=parse_display_hash(args.prev_hash),
                merkle_root=parse_display_hash(args.merkle_root),
                timestamp=args.timestamp,
                bits=_parse_bits(args.bits),
                nonce=args.nonce,
            )
            raw = header.serialize()
            sys.stdout.write(format_header(header) + "\n")
            if len(raw) != HEADER_SIZE:
                raise HeaderError("encoded header was not 80 bytes")
            return 0
        if args.command == "decode":
            sys.stdout.write(format_header(parse_header_hex(args.header_hex)) + "\n")
            return 0
        if args.command == "hash":
            raw = _parse_hex(args.header_hex, HEADER_SIZE, "header")
            sys.stdout.write(display_hash(header_hash(raw)) + "\n")
            return 0
        if args.command == "genesis":
            header = parse_header_hex(GENESIS_HEADER_HEX)
            if args.decode:
                sys.stdout.write(format_header(header) + "\n")
            else:
                sys.stdout.write(GENESIS_HEADER_HEX + "\n")
            if header.block_hash_display() != GENESIS_HASH_DISPLAY:
                raise HeaderError("genesis hash mismatch")
            return 0
        if args.command == "generate-bytes":
            start = _parse_hex(args.start, HEADER_SIZE, "start")
            if args.binary and args.hash:
                raise HeaderError("--binary and --hash cannot be combined")
            _emit_generated(generate_80_bytes(start, args.count), args.hash, args.binary)
            return 0
        if args.command == "generate-nonce":
            if args.binary and args.hash:
                raise HeaderError("--binary and --hash cannot be combined")
            template = parse_header_hex(args.template)
            _emit_generated(
                generate_nonce_headers(template, args.start_nonce, args.count),
                args.hash,
                args.binary,
            )
            return 0
        if args.command == "generate-abstract":
            if args.binary and args.hash:
                raise HeaderError("--binary and --hash cannot be combined")
            _emit_generated(generate_abstract_headers(args.count), args.hash, args.binary)
            return 0
        parser.error(f"unknown command {args.command}")
        return 2
    except HeaderError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
