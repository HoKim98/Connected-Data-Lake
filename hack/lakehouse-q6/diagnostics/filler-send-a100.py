#!/usr/bin/env python3
"""Line-rate filler sender. Runs on the storage host in the host namespace.

Opens N TCP streams to the receiver and pushes a memory-resident buffer with
zero-copy sendfile from a warm temporary file until the stop file appears.
The kernel path (page cache to NIC) costs little processor and rides the
host route, not the pod veth, so it composes with the gateway-path load.
"""

import os
import socket
import sys
import tempfile
import threading
import time


def stream(target, size, stop_path):
    with tempfile.TemporaryFile(dir="/dev/shm") as source:
        source.truncate(size)
        sock = socket.create_connection((target, 47100), timeout=5)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 0)
        try:
            while not os.path.exists(stop_path):
                offset = 0
                while offset < size:
                    sent = os.sendfile(sock.fileno(), source.fileno(), offset, size - offset)
                    if sent == 0:
                        return
                    offset += sent
        except OSError:
            pass
        finally:
            sock.close()


def main():
    if len(sys.argv) != 4:
        print(
            "usage: filler-send-a100.py TARGET_IP STREAMS STOP_FILE",
            file=sys.stderr,
        )
        sys.exit(64)
    target, streams, stop_path = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    if os.path.exists(stop_path):
        os.unlink(stop_path)
    size = 256 << 20
    threads = [
        threading.Thread(target=stream, args=(target, size, stop_path), daemon=True)
        for _ in range(streams)
    ]
    for thread in threads:
        thread.start()
    while not os.path.exists(stop_path):
        time.sleep(1)
    for thread in threads:
        thread.join(timeout=5)


if __name__ == "__main__":
    main()
