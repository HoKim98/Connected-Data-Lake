#!/usr/bin/env python3
"""Line-rate filler receiver. Runs on the load host in the host namespace.

Accepts N sender streams and discards bytes as fast as recv allows. Prints
one aggregate received-bytes line per two seconds; exits when the stop file
appears.
"""

import os
import socket
import sys
import threading
import time

PORT = 47100
BUF = 1 << 20


def serve(stop_path, counters, lock):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("0.0.0.0", PORT))
    listener.listen(64)
    listener.settimeout(1.0)
    threads = []
    while not os.path.exists(stop_path):
        try:
            conn, _ = listener.accept()
        except socket.timeout:
            continue
        thread = threading.Thread(
            target=drain, args=(conn, stop_path, counters, lock), daemon=True
        )
        thread.start()
        threads.append(thread)
    listener.close()


def drain(conn, stop_path, counters, lock):
    conn.settimeout(2.0)
    local = 0
    try:
        while not os.path.exists(stop_path):
            try:
                chunk = conn.recv(BUF)
            except socket.timeout:
                continue
            if not chunk:
                break
            local += len(chunk)
            if local >= (64 << 20):
                with lock:
                    counters[0] += local
                local = 0
    finally:
        with lock:
            counters[0] += local
        conn.close()


def main():
    if len(sys.argv) != 3:
        print("usage: filler-recv-c404.py STOP_FILE LOG_FILE", file=sys.stderr)
        sys.exit(64)
    stop_path, log_path = sys.argv[1], sys.argv[2]
    if os.path.exists(stop_path):
        os.unlink(stop_path)
    counters = [0]
    lock = threading.Lock()
    acceptor = threading.Thread(
        target=serve, args=(stop_path, counters, lock), daemon=True
    )
    acceptor.start()
    previous = 0
    with open(log_path, "w") as log:
        while not os.path.exists(stop_path):
            time.sleep(2)
            with lock:
                total = counters[0]
            log.write(
                "utc=%s filler_rx_bps=%d\n"
                % (
                    time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    (total - previous) // 2,
                )
            )
            log.flush()
            previous = total
    acceptor.join(timeout=3)


if __name__ == "__main__":
    main()
