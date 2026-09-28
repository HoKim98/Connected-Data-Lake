#!/usr/bin/env python3
"""Build the compact Qwen byte BPE table from the published tokenizer JSON."""

import hashlib
import json
import struct
from pathlib import Path


MODEL = Path("/mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct")
SOURCE = MODEL / "tokenizer.json"
TARGET = MODEL / "tokenizer-polytime-bpe.bin"
ORDINARY = 151_643
MERGES = 151_387


def byte_alphabet():
    direct = set(range(33, 127)) | set(range(161, 173)) | set(range(174, 256))
    result = []
    missing = 0
    for byte in range(256):
        if byte in direct:
            result.append(chr(byte))
        else:
            result.append(chr(256 + missing))
            missing += 1
    assert missing == 68
    return result


def build():
    original = SOURCE.read_bytes()
    document = json.loads(original)
    model = document["model"]
    vocab = model["vocab"]
    merges = model["merges"]
    assert len(vocab) == ORDINARY and len(merges) == MERGES
    assert model["type"] == "BPE" and model["ignore_merges"] is False
    assert set(vocab.values()) == set(range(ORDINARY))
    alphabet = byte_alphabet()
    reverse = {char: byte for byte, char in enumerate(alphabet)}
    initial = [vocab[char] for char in alphabet]
    by_id = [None] * ORDINARY
    for piece, identifier in vocab.items():
        by_id[identifier] = bytes(reverse[char] for char in piece)
    pool = bytearray()
    descriptors = bytearray()
    for piece in by_id:
        assert piece is not None
        descriptors.extend(struct.pack("<II", len(pool), len(piece)))
        pool.extend(piece)
    indexed_merges = []
    for rank, (left, right) in enumerate(merges):
        indexed_merges.append((vocab[left], vocab[right], vocab[left + right], rank))
    indexed_merges.sort(key=lambda entry: entry[:2])
    assert len({entry[:2] for entry in indexed_merges}) == MERGES
    digest = hashlib.sha256(original).digest()
    output = bytearray(b"QBPE0001")
    output.extend(digest)
    output.extend(struct.pack("<III", ORDINARY, MERGES, len(pool)))
    output.extend(struct.pack("<256I", *initial))
    output.extend(descriptors)
    for entry in indexed_merges:
        output.extend(struct.pack("<4I", *entry))
    output.extend(pool)
    TARGET.write_bytes(output)
    print("source_sha256", digest.hex())
    print("compact_sha256", hashlib.sha256(output).hexdigest())
    print("compact_bytes", len(output))


if __name__ == "__main__":
    build()
