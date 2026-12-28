#!/usr/bin/env python3
"""Single-threaded, in-process benchmark of the SQL packet engine."""
import argparse
import platform
import sqlite3
import struct
import time
from dnsql import Engine


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("-n", type=int, default=5000)
    args = p.parse_args()
    if args.n < 1:
        p.error("-n must be positive")
    query = struct.pack("!6H", 1, 256, 1, 0, 0, 0) + b'\x07example\x04test\0\0\x01\0\x01'
    engine = Engine()
    try:
        for _ in range(100):
            engine.reply(query)
        start = time.perf_counter()
        for _ in range(args.n):
            engine.reply(query)
        elapsed = time.perf_counter() - start
    finally:
        engine.close()
    print(f"sqlite {sqlite3.sqlite_version} / {platform.machine()}")
    print(f"{args.n:,} queries in {elapsed:.3f}s")
    print(f"{args.n/elapsed:,.0f} queries/sec; {elapsed/args.n*1e6:,.1f} us/query")
    print("single-threaded, no UDP overhead")


if __name__ == "__main__":
    main()
