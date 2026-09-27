#!/usr/bin/env python3
"""Stage one published GPT-OSS BF16 8x16 projection tile for RNGD's guest ABI."""

import argparse
import hashlib
import json
import struct
from pathlib import Path


TENSOR = "model.layers.0.self_attn.k_proj.weight"
SHAPE = [512, 2880]
ROWS = 8
COLUMNS = 16
INPUT_AT = 0
OUTPUT_AT = 64
SCRATCH_AT = 96
WEIGHTS_AT = 256
MEMORY_BYTES = 4096


def read_tile(checkpoint: Path, row_start: int, column_start: int) -> tuple[str, bytes]:
    index = json.loads((checkpoint / "model.safetensors.index.json").read_text())
    shard_name = index["weight_map"][TENSOR]
    shard = checkpoint / shard_name
    with shard.open("rb") as stream:
        header_size = struct.unpack("<Q", stream.read(8))[0]
        if header_size > 16 * 1024 * 1024:
            raise ValueError("safetensors header exceeds fixture bound")
        header = json.loads(stream.read(header_size))
        tensor = header[TENSOR]
        if tensor["dtype"] != "BF16" or tensor["shape"] != SHAPE:
            raise ValueError("published projection dtype or shape changed")
        start, end = tensor["data_offsets"]
        if end - start != SHAPE[0] * SHAPE[1] * 2:
            raise ValueError("published projection byte extent changed")
        base = 8 + header_size + start
        tile = bytearray()
        for row in range(row_start, row_start + ROWS):
            stream.seek(base + (row * SHAPE[1] + column_start) * 2)
            values = stream.read(COLUMNS * 2)
            if len(values) != COLUMNS * 2:
                raise ValueError("short checkpoint tile read")
            tile.extend(values)
    return shard_name, bytes(tile)


def exact_bf16(bits: int) -> bool:
    exponent = bits & 0x7F80
    return bits == 0 or (exponent != 0 and exponent != 0x7F80)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkpoint", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--row-start", type=int, default=0)
    parser.add_argument("--column-start", type=int, default=0)
    parser.add_argument("--hot-column", type=int, default=0)
    args = parser.parse_args()
    if not (0 <= args.row_start <= SHAPE[0] - ROWS and args.row_start % ROWS == 0):
        parser.error("row start must select an aligned eight-row tile")
    if not (
        0 <= args.column_start <= SHAPE[1] - COLUMNS
        and args.column_start % COLUMNS == 0
    ):
        parser.error("column start must select an aligned sixteen-column tile")
    if not 0 <= args.hot_column < COLUMNS:
        parser.error("hot column must be inside the tile")

    shard, raw = read_tile(args.checkpoint, args.row_start, args.column_start)
    bf16 = struct.unpack("<128H", raw)
    if any(not exact_bf16(value) for value in bf16):
        raise ValueError("tile contains an operand outside RNGD's exact BF16 domain")
    memory = bytearray(MEMORY_BYTES)
    inputs = [0.0] * COLUMNS
    inputs[args.hot_column] = 1.0
    memory[INPUT_AT : INPUT_AT + 64] = struct.pack("<16f", *inputs)
    fp32_bits = [value << 16 for value in bf16]
    memory[WEIGHTS_AT : WEIGHTS_AT + 512] = struct.pack("<128I", *fp32_bits)
    expected_bits = [
        fp32_bits[row * COLUMNS + args.hot_column] for row in range(ROWS)
    ]
    expected = struct.pack("<8I", *expected_bits)

    args.output_dir.mkdir(parents=True, exist_ok=True)
    (args.output_dir / "guest-memory.bin").write_bytes(memory)
    (args.output_dir / "expected-fp32.bin").write_bytes(expected)
    manifest = {
        "model": "furiosa-ai/gpt-oss-120b",
        "tensor": TENSOR,
        "shard": shard,
        "shape": SHAPE,
        "tile": [ROWS, COLUMNS],
        "row_start": args.row_start,
        "column_start": args.column_start,
        "hot_column": args.hot_column,
        "guest_offsets": {
            "input": INPUT_AT,
            "output": OUTPUT_AT,
            "scratch": SCRATCH_AT,
            "weights": WEIGHTS_AT,
        },
        "raw_bf16_sha256": hashlib.sha256(raw).hexdigest(),
        "guest_memory_sha256": hashlib.sha256(memory).hexdigest(),
        "expected_output_hex": expected.hex(),
        "expected_fp32_bits": [f"{value:08x}" for value in expected_bits],
    }
    (args.output_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    )


if __name__ == "__main__":
    main()
