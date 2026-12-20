# b-n

Bitcoin 80-byte header generator.

A Bitcoin block header is exactly 80 bytes: version, previous hash, merkle root, timestamp, bits, and nonce. This tool builds, parses, and hashes those headers, and it can emit sequential 80-byte values.

There are `2^640` possible 80-byte strings, so the generator never tries to emit every value. Each generate command requires `--count` and caps it at 1,000,000.

## Usage

```bash
python3 bitcoin80.py genesis --decode
python3 bitcoin80.py hash "$(python3 bitcoin80.py genesis)"
python3 bitcoin80.py generate-bytes --count 5
python3 bitcoin80.py generate-nonce --count 5 --hash
python3 bitcoin80.py encode \
  --merkle-root 4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b \
  --timestamp 1231006505 \
  --bits 0x1d00ffff \
  --nonce 2083236893
```

## Tests

```bash
python3 -m unittest test_bitcoin80.py
```
