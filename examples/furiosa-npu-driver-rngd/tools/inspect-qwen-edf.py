#!/usr/bin/env python3
"""Summarize length-prefixed CBOR records in an RNGD model EDF bundle."""

import argparse
import io
import struct
import zipfile
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Blob:
    offset: int
    size: int


def read_uint(stream: io.BytesIO, argument: int) -> int:
    if argument < 24:
        return argument
    width = {24: 1, 25: 2, 26: 4, 27: 8}[argument]
    return int.from_bytes(stream.read(width), "big")


def decode(stream: io.BytesIO):
    lead = stream.read(1)[0]
    major, argument = lead >> 5, lead & 31
    if major == 7:
        if argument == 20:
            return False
        if argument == 21:
            return True
        if argument == 22:
            return None
        if argument == 25:
            return struct.unpack(">e", stream.read(2))[0]
        if argument == 26:
            return struct.unpack(">f", stream.read(4))[0]
        if argument == 27:
            return struct.unpack(">d", stream.read(8))[0]
        return ("simple", argument)
    size = read_uint(stream, argument)
    if major == 0:
        return size
    if major == 1:
        return -size - 1
    if major == 2:
        offset = stream.tell()
        stream.seek(size, io.SEEK_CUR)
        return Blob(offset, size)
    if major == 3:
        return stream.read(size).decode("utf-8")
    if major == 4:
        return [decode(stream) for _ in range(size)]
    if major == 5:
        return {decode(stream): decode(stream) for _ in range(size)}
    if major == 6:
        return ("tag", size, decode(stream))
    raise ValueError((major, argument, stream.tell()))


def show(value, path="root", depth=0, max_depth=8):
    if depth > max_depth:
        return
    if isinstance(value, dict):
        print(f"{path}: map[{len(value)}]")
        for key, child in value.items():
            show(child, f"{path}/{key}", depth + 1, max_depth)
    elif isinstance(value, list):
        print(f"{path}: array[{len(value)}]")
        for index, child in enumerate(value[:5]):
            show(child, f"{path}/{index}", depth + 1, max_depth)
    elif isinstance(value, Blob):
        print(f"{path}: bytes[{value.size}] @+{value.offset}")
    else:
        print(f"{path}: {str(value)[:120]}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("zip_path", type=Path)
    parser.add_argument("--entry")
    parser.add_argument("--depth", type=int, default=6)
    args = parser.parse_args()
    with zipfile.ZipFile(args.zip_path) as bundle:
        names = [args.entry] if args.entry else bundle.namelist()
        for name in names:
            raw = bundle.read(name)
            payload_size = int.from_bytes(raw[:8], "little")
            stream = io.BytesIO(raw[8:])
            value = decode(stream)
            print(f"EDF {name} file={len(raw)} payload={payload_size} parsed={stream.tell()}")
            show(value, depth=0, max_depth=args.depth)


if __name__ == "__main__":
    main()
