# b-n

Bitcoin 80-byte header generator.

A Bitcoin block header is exactly 80 bytes: version, previous hash, merkle root, timestamp, bits, and nonce. This tool builds, parses, and hashes those headers, and it can emit sequential 80-byte values.

The generator emits `6,930,000` values of `80` bytes by default. That is `554,400,000` bytes in total. `--count` can request a smaller run, and the cap is `6,930,000`.

## Usage

```bash
python3 bitcoin80.py genesis --decode
python3 bitcoin80.py hash "$(python3 bitcoin80.py genesis)"
python3 bitcoin80.py generate-bytes --count 5
python3 bitcoin80.py generate-bytes --binary > headers-80.bin
python3 bitcoin80.py generate-abstract --count 5
python3 bitcoin80.py generate-nonce --count 5 --hash
python3 bitcoin80.py encode \
  --merkle-root 4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b \
  --timestamp 1231006505 \
  --bits 0x1d00ffff \
  --nonce 2083236893
```

## Abstract ledger

The abstract group is a mathematical set of general 80-byte headers. Each record follows the Bitcoin header conditions: version, previous hash, merkle root, timestamp, bits, and nonce. Values are generated locally and are not fetched from the chain. `ledger.py` stores them as concatenated 80-byte records in `abstract/values.bin`.

```bash
python3 ledger.py write
python3 ledger.py info
python3 ledger.py get 0
python3 ledger.py verify
```

## Mined group

Already mined Bitcoin headers are stored in `mined/`. Each record is the 80-byte header from the Bitcoin rules, cross-checked against the live chain.

```bash
python3 sync_mined.py
python3 sync_mined.py --verify-only
```

## Remaining after mined filter

`filter_mined.py` subtracts the mined count from the mathematical 80-byte group: `6,930,000 - 980,874 = 5,949,126`. It keeps mathematical records `980,874` through `6,929,999` and stores those `5,949,126` headers in `remaining/`. Each remaining header is then double-hashed with SHA256d. The hash indices run from `0` through `5,949,125`.

```bash
python3 filter_mined.py
python3 filter_mined.py --hash-only
python3 filter_mined.py --verify-only
```

## Tests

```bash
python3 -m unittest test_bitcoin80.py test_sync_mined.py test_ledger.py test_filter_mined.py
```
