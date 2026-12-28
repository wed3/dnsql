#!/usr/bin/env python3
"""UDP transport for DNSQL. All DNS processing takes place in dns.sql."""
import argparse
import socket
import sqlite3
from pathlib import Path

ROOT = Path(__file__).resolve().parent


class Engine:
    def __init__(self, zone=ROOT / "zone.sql"):
        if sqlite3.sqlite_version_info < (3, 35, 0):
            raise RuntimeError("DNSQL requires SQLite 3.35+ (materialized CTEs)")
        self.db = sqlite3.connect(":memory:")
        self.db.executescript((ROOT / "schema.sql").read_text())
        self.db.executescript(Path(zone).read_text())
        self.db.execute("PRAGMA query_only = ON")
        self.query = (ROOT / "dns.sql").read_text()

    def reply(self, packet):
        row = self.db.execute(self.query, {"packet": packet}).fetchone()
        return bytes.fromhex(row[0]) if row else None

    def close(self):
        self.db.close()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=5353)
    p.add_argument("--zone", type=Path, default=ROOT / "zone.sql")
    args = p.parse_args()
    engine = Engine(args.zone)
    with socket.socket(socket.AF_INET6 if ":" in args.host else socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((args.host, args.port))
        print(f"listening on {args.host}:{sock.getsockname()[1]} (sqlite {sqlite3.sqlite_version})", flush=True)
        try:
            while True:
                packet, peer = sock.recvfrom(65535)
                response = engine.reply(packet)
                if response is not None:
                    sock.sendto(response, peer)
        except KeyboardInterrupt:
            pass
        finally:
            engine.close()


if __name__ == "__main__":
    main()
