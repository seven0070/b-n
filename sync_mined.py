#!/usr/bin/env python3
"""Download already mined Bitcoin headers and cross-verify the 80-byte layout."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import socket
import struct
import sys
import time
import urllib.request
from pathlib import Path
from typing import Iterable

import bitcoin80

MAGIC = bytes.fromhex("f9beb4d9")
PROTOCOL_VERSION = 70016
DEFAULT_PORT = 8333
GROUP_DIR = Path("mined")
SEED_HOSTS = (
    "seed.bitcoin.sipa.be",
    "dnsseed.bluematt.me",
    "seed.bitcoin.wiz.biz",
    "dnsseed.bitcoin.dashjr.org",
)
ESPLORA = "https://blockstream.info/api"
USER_AGENT = "b-n-header-sync/1.0"


class SyncError(RuntimeError):
    """Raised when mined headers cannot be downloaded or verified."""


def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def _http_get(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=30) as response:
        return response.read()


def esplora_tip_height() -> int:
    return int(_http_get(f"{ESPLORA}/blocks/tip/height").decode().strip())


def esplora_block_hash(height: int) -> str:
    return _http_get(f"{ESPLORA}/block-height/{height}").decode().strip()


def esplora_header_hex(block_hash: str) -> str:
    return _http_get(f"{ESPLORA}/block/{block_hash}/header").decode().strip()


def _compact_size(value: int) -> bytes:
    if value < 0xFD:
        return bytes([value])
    if value <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", value)
    if value <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", value)
    return b"\xff" + struct.pack("<Q", value)


def _read_compact_size(buf: bytes, offset: int) -> tuple[int, int]:
    if offset >= len(buf):
        raise SyncError("truncated compact size")
    first = buf[offset]
    if first < 0xFD:
        return first, offset + 1
    if first == 0xFD:
        return struct.unpack_from("<H", buf, offset + 1)[0], offset + 3
    if first == 0xFE:
        return struct.unpack_from("<I", buf, offset + 1)[0], offset + 5
    return struct.unpack_from("<Q", buf, offset + 1)[0], offset + 9


def _message(command: str, payload: bytes = b"") -> bytes:
    cmd = command.encode("ascii") + b"\x00" * (12 - len(command))
    checksum = sha256d(payload)[:4]
    return MAGIC + cmd + struct.pack("<I", len(payload)) + checksum + payload


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        piece = sock.recv(size - len(chunks))
        if not piece:
            raise SyncError("peer closed the connection")
        chunks.extend(piece)
    return bytes(chunks)


def _read_message(sock: socket.socket) -> tuple[str, bytes]:
    header = _recv_exact(sock, 24)
    if header[:4] != MAGIC:
        raise SyncError(f"unexpected magic {header[:4].hex()}")
    command = header[4:16].split(b"\x00", 1)[0].decode("ascii")
    length = struct.unpack("<I", header[16:20])[0]
    checksum = header[20:24]
    payload = _recv_exact(sock, length) if length else b""
    if sha256d(payload)[:4] != checksum:
        raise SyncError(f"checksum mismatch for {command}")
    return command, payload


def _network_address() -> bytes:
    mapped = bytes.fromhex("00000000000000000000ffff") + socket.inet_aton("0.0.0.0")
    return struct.pack("<Q", 0) + mapped + struct.pack(">H", DEFAULT_PORT)


def _version_payload() -> bytes:
    payload = struct.pack("<iQq", PROTOCOL_VERSION, 0, int(time.time()))
    payload += _network_address()
    payload += _network_address()
    payload += struct.pack("<Q", int.from_bytes(os.urandom(8), "little"))
    agent = b"/b-n-header-sync:0.1/"
    payload += _compact_size(len(agent)) + agent
    payload += struct.pack("<i?", 0, False)
    return payload


def _resolve_peers() -> list[str]:
    peers: list[str] = []
    seen: set[str] = set()
    for host in SEED_HOSTS:
        try:
            infos = socket.getaddrinfo(host, DEFAULT_PORT, type=socket.SOCK_STREAM)
        except socket.gaierror:
            continue
        for info in infos:
            ip = info[4][0]
            if ip not in seen:
                seen.add(ip)
                peers.append(ip)
    if not peers:
        raise SyncError("no Bitcoin peers resolved from DNS seeds")
    return peers


def _handshake(sock: socket.socket) -> None:
    sock.sendall(_message("version", _version_payload()))
    saw_verack = False
    deadline = time.time() + 20
    while time.time() < deadline:
        command, payload = _read_message(sock)
        if command == "version":
            sock.sendall(_message("verack"))
        elif command == "ping":
            sock.sendall(_message("pong", payload[:8]))
        elif command == "verack":
            saw_verack = True
            break
    if not saw_verack:
        raise SyncError("peer did not complete handshake")


def _parse_headers_payload(payload: bytes) -> list[bytes]:
    count, offset = _read_compact_size(payload, 0)
    headers: list[bytes] = []
    for _ in range(count):
        header = payload[offset : offset + bitcoin80.HEADER_SIZE]
        if len(header) != bitcoin80.HEADER_SIZE:
            raise SyncError("truncated header in headers message")
        offset += bitcoin80.HEADER_SIZE
        tx_count, offset = _read_compact_size(payload, offset)
        if tx_count != 0:
            raise SyncError("headers message included unexpected transactions")
        headers.append(header)
    return headers


def _getheaders(sock: socket.socket, locator_internal: bytes) -> list[bytes]:
    payload = struct.pack("<i", PROTOCOL_VERSION)
    payload += _compact_size(1) + locator_internal + b"\x00" * 32
    sock.sendall(_message("getheaders", payload))
    deadline = time.time() + 30
    while time.time() < deadline:
        command, response = _read_message(sock)
        if command == "ping":
            sock.sendall(_message("pong", response[:8]))
            continue
        if command == "headers":
            return _parse_headers_payload(response)
    raise SyncError("timed out waiting for headers")


def download_mined_headers(peers: Iterable[str] | None = None) -> list[bytes]:
    last_error: Exception | None = None
    candidates = list(peers) if peers is not None else _resolve_peers()
    for ip in candidates[:12]:
        sock = None
        try:
            sock = socket.create_connection((ip, DEFAULT_PORT), timeout=15)
            sock.settimeout(30)
            _handshake(sock)
            genesis = bytes.fromhex(bitcoin80.GENESIS_HEADER_HEX)
            headers = [genesis]
            locator = bitcoin80.header_hash(genesis)
            while True:
                batch = _getheaders(sock, locator)
                if not batch:
                    break
                headers.extend(batch)
                locator = bitcoin80.header_hash(batch[-1])
                sys.stderr.write(f"downloaded {len(headers)} mined headers from {ip}\n")
                if len(batch) < 2000:
                    break
            if len(headers) < 2:
                raise SyncError(f"peer {ip} returned too few headers")
            return headers
        except Exception as exc:  # noqa: BLE001 - try the next public peer
            last_error = exc
            sys.stderr.write(f"peer {ip} failed: {exc}\n")
        finally:
            if sock is not None:
                sock.close()
    raise SyncError(f"unable to download mined headers: {last_error}")


def cross_verify_headers(headers: list[bytes]) -> dict[str, object]:
    if not headers:
        raise SyncError("no mined headers to verify")
    previous_hash = b"\x00" * 32
    hashes: list[str] = []
    for height, raw in enumerate(headers):
        if len(raw) != bitcoin80.HEADER_SIZE:
            raise SyncError(f"mined header {height} is {len(raw)} bytes")
        parsed = bitcoin80.parse_header(raw)
        if parsed.serialize() != raw:
            raise SyncError(f"mined header {height} failed 80-byte round trip")
        if parsed.prev_hash != previous_hash:
            raise SyncError(f"mined header {height} previous hash does not link")
        block_hash = parsed.block_hash()
        hashes.append(bitcoin80.display_hash(block_hash))
        previous_hash = block_hash
    if headers[0] != bytes.fromhex(bitcoin80.GENESIS_HEADER_HEX):
        raise SyncError("first mined header is not the genesis header")
    if hashes[0] != bitcoin80.GENESIS_HASH_DISPLAY:
        raise SyncError("genesis hash mismatch")

    tip_height = esplora_tip_height()
    sample_heights = sorted(
        {
            0,
            1,
            9,
            10,
            100,
            210_000,
            480_000,
            min(len(headers) - 1, tip_height),
            len(headers) - 1,
        }
    )
    samples = []
    for height in sample_heights:
        if height >= len(headers):
            continue
        explorer_hash = esplora_block_hash(height)
        explorer_header = esplora_header_hex(explorer_hash)
        local_header = headers[height].hex()
        local_hash = hashes[height]
        if explorer_header != local_header:
            raise SyncError(f"header mismatch at height {height}")
        if explorer_hash != local_hash:
            raise SyncError(f"hash mismatch at height {height}")
        samples.append(
            {
                "height": height,
                "hash": local_hash,
                "header_hex": local_header,
                "bytes": bitcoin80.HEADER_SIZE,
            }
        )
    return {
        "group": "mined",
        "source": "bitcoin-p2p-headers",
        "cross_checked_with": ESPLORA,
        "header_bytes": bitcoin80.HEADER_SIZE,
        "mined_count": len(headers),
        "mined_bytes": len(headers) * bitcoin80.HEADER_SIZE,
        "explorer_tip_height": tip_height,
        "genesis_hash": hashes[0],
        "tip_hash": hashes[-1],
        "chain_links_verified": True,
        "round_trip_verified": True,
        "samples": samples,
    }


def write_mined_group(headers: list[bytes], report: dict[str, object], directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    headers_path = directory / "headers.bin"
    hashes_path = directory / "hashes.txt"
    report_path = directory / "verify.json"
    with headers_path.open("wb") as handle:
        for raw in headers:
            handle.write(raw)
    hashes = report_hashes(headers)
    hashes_path.write_text("".join(f"{item}\n" for item in hashes), encoding="utf-8")
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (directory / "README.md").write_text(
        (
            "# mined\n\n"
            "Already mined Bitcoin block headers, each exactly 80 bytes.\n\n"
            f"- count: {report['mined_count']}\n"
            f"- bytes: {report['mined_bytes']}\n"
            f"- genesis: {report['genesis_hash']}\n"
            f"- tip: {report['tip_hash']}\n"
        ),
        encoding="utf-8",
    )


def report_hashes(headers: list[bytes]) -> list[str]:
    return [bitcoin80.display_hash(bitcoin80.header_hash(raw)) for raw in headers]


def verify_written_group(directory: Path) -> dict[str, object]:
    headers_path = directory / "headers.bin"
    data = headers_path.read_bytes()
    if len(data) % bitcoin80.HEADER_SIZE != 0:
        raise SyncError("mined/headers.bin is not a multiple of 80 bytes")
    headers = [
        data[offset : offset + bitcoin80.HEADER_SIZE]
        for offset in range(0, len(data), bitcoin80.HEADER_SIZE)
    ]
    return cross_verify_headers(headers)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sync and cross-verify mined 80-byte headers")
    parser.add_argument("--out", default=str(GROUP_DIR))
    parser.add_argument("--verify-only", action="store_true")
    args = parser.parse_args(argv)
    directory = Path(args.out)
    try:
        if args.verify_only:
            report = verify_written_group(directory)
        else:
            headers = download_mined_headers()
            report = cross_verify_headers(headers)
            write_mined_group(headers, report, directory)
        sys.stdout.write(json.dumps(report, indent=2) + "\n")
        return 0
    except (SyncError, bitcoin80.HeaderError, OSError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
