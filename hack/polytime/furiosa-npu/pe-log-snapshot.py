#!/usr/bin/env python3
"""Read the RNGD PE firmware log rings through the own BAR4 character node."""

import mmap
import os
import struct
import sys
import time


RING_BYTES = 1 << 20
RING_ENTRIES = (RING_BYTES - 16) // 8
PE_COUNT = 8
BAR4_OFFSET = 0x0F700000


def word(region, offset):
    return struct.unpack_from("<Q", region, offset)[0]


def entry(region, pe, index):
    return word(region, pe * RING_BYTES + 16 + (index % RING_ENTRIES) * 8)


def capture(region, output, heads):
    for pe in range(PE_COUNT):
        base = pe * RING_BYTES
        tail = word(region, base)
        head = word(region, base + 8)
        if tail >= RING_ENTRIES or head >= RING_ENTRIES:
            output.write(f"PE{pe} invalid ring cursor head={head} tail={tail}\n")
            continue
        if heads[pe] is None:
            heads[pe] = head
            output.write(f"PE{pe} ring head={head} tail={tail}\n")
        cursor = heads[pe]
        for _ in range(1024):
            if cursor == tail:
                break
            raw = entry(region, pe, cursor)
            sequence = raw & 15
            timestamp = (raw >> 4) & ((1 << 50) - 1)
            length = raw >> 54
            if length > 1024:
                output.write(f"PE{pe} invalid message length={length} cursor={cursor}\n")
                cursor = tail
                break
            cursor = (cursor + 1) % RING_ENTRIES
            data = bytearray()
            for _ in range((length + 7) // 8):
                data.extend(struct.pack("<Q", entry(region, pe, cursor)))
                cursor = (cursor + 1) % RING_ENTRIES
            message = bytes(data[:length]).decode("utf-8", "replace")
            output.write(f"PE{pe} seq={sequence} ts={timestamp} {message.rstrip()}\n")
        heads[pe] = cursor
    output.flush()


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: pe-log-snapshot.py OUTPUT")
    target = sys.argv[1]
    os.makedirs(os.path.dirname(target), exist_ok=True)
    with open("/dev/rngd/npu0bar4", "rb", buffering=0) as window:
        with mmap.mmap(window.fileno(), PE_COUNT * RING_BYTES,
                       access=mmap.ACCESS_READ, offset=BAR4_OFFSET) as region:
            heads = [None] * PE_COUNT
            with open(target, "w", encoding="utf-8", buffering=1) as output:
                while not os.path.exists("/mnt/build/polytime-stage2-own-qwen-fxb-vm/trace/stop"):
                    capture(region, output, heads)
                    time.sleep(0.25)
                capture(region, output, heads)


if __name__ == "__main__":
    main()
