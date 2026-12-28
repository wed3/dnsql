"""Independent DNS wire encoder/decoder; not imported by the server."""
import ipaddress
import random
import socket
import struct
import subprocess
import sys
import unittest
from pathlib import Path

from dnsql import Engine

ROOT = Path(__file__).resolve().parents[1]


def wire_name(name):
    return b"".join(bytes([len(s)]) + s.encode("ascii")
                    for s in name.rstrip(".").split(".") if s) + b"\0"


def query(name="example.test.", qtype=1, *, txid=0xCAFE, flags=0x0100,
          qclass=1, edns=False):
    extra = bytes.fromhex("00002904D0000000000000") if edns else b""
    return (struct.pack("!6H", txid, flags, 1, 0, 0, bool(extra))
            + wire_name(name) + struct.pack("!HH", qtype, qclass) + extra)


def read_name(data, pos):
    """Decode names in test responses, including compression pointers."""
    labels, visited, end = [], set(), None
    while True:
        if pos in visited or pos >= len(data):
            raise ValueError("invalid name")
        visited.add(pos)
        n = data[pos]
        if n & 192 == 192:
            if pos + 1 >= len(data):
                raise ValueError("truncated pointer")
            if end is None:
                end = pos + 2
            pos = ((n & 63) << 8) | data[pos + 1]
        elif n == 0:
            return ".".join(labels) + ".", end if end is not None else pos + 1
        elif n > 63 or pos + n >= len(data):
            raise ValueError("invalid label")
        else:
            labels.append(data[pos + 1:pos + 1 + n].decode("ascii"))
            pos += n + 1


def decode(data):
    txid, flags, qd, an, ns, ar = struct.unpack_from("!6H", data)
    pos, questions, sections = 12, [], []
    for _ in range(qd):
        name, pos = read_name(data, pos)
        qtype, qclass = struct.unpack_from("!HH", data, pos)
        pos += 4
        questions.append((name, qtype, qclass))
    for count in (an, ns, ar):
        section = []
        for _ in range(count):
            name, pos = read_name(data, pos)
            rtype, rclass, ttl, size = struct.unpack_from("!HHIH", data, pos)
            pos += 10
            if pos + size > len(data):
                raise ValueError("truncated RDATA")
            section.append((name, rtype, rclass, ttl, data[pos:pos + size]))
            pos += size
        sections.append(section)
    if pos != len(data):
        raise ValueError("unexpected trailing bytes")
    return txid, flags, questions, *sections


class WireTests(unittest.TestCase):
    def setUp(self):
        self.engine = Engine()

    def tearDown(self):
        self.engine.close()

    def ask(self, *args, **kw):
        answer = self.engine.reply(query(*args, **kw))
        self.assertIsNotNone(answer)
        self.assertLessEqual(len(answer), 512)
        return decode(answer)

    def test_a(self):
        txid, flags, q, an, ns, ar = self.ask()
        self.assertEqual((txid, flags), (0xCAFE, 0x8500))
        self.assertEqual(q, [("example.test.", 1, 1)])
        self.assertEqual(an, [("example.test.", 1, 1, 300, bytes([192, 0, 2, 42]))])
        self.assertEqual((ns, ar), ([], []))

    def test_aaaa(self):
        self.assertEqual(self.ask(qtype=28)[3][0][4], ipaddress.IPv6Address("2001:db8::42").packed)

    def test_txt(self):
        self.assertEqual(self.ask(qtype=16)[3][0][4], b"\x11select * from dns")

    def test_ns_and_soa(self):
        self.assertEqual(self.ask(qtype=2)[3][0][4], wire_name("ns.example.test."))
        soa = self.ask(qtype=6)[3][0][4]
        mname, offset = read_name(soa, 0)
        rname, offset = read_name(soa, offset)
        self.assertEqual((mname, rname), ("ns.example.test.", "hostmaster.example.test."))
        self.assertEqual(struct.unpack_from("!5I", soa, offset), (1, 3600, 600, 86400, 300))

    def test_case_and_rd(self):
        txid, flags, q, an, _, _ = self.ask("ExAmPlE.TeSt.", txid=7, flags=0)
        self.assertEqual((txid, flags), (7, 0x8400))
        self.assertEqual(q[0][0], "ExAmPlE.TeSt.")
        self.assertEqual(an[0][4], bytes([192, 0, 2, 42]))

    def test_edns_query_legacy_response(self):
        self.assertEqual(self.ask(edns=True)[3][0][4], bytes([192, 0, 2, 42]))
        self.assertEqual(self.ask(edns=True)[5], [])

    def test_nxdomain(self):
        response = self.ask("missing.example.test.")
        self.assertEqual(response[1], 0x8503)
        self.assertEqual(response[3], [])
        self.assertEqual(response[4][0][0:2], ("example.test.", 6))

    def test_nodata_and_empty_nonterminal(self):
        for name in ("www.example.test.", "empty.example.test."):
            response = self.ask(name, 28)
            self.assertEqual(response[1], 0x8500)
            self.assertEqual(response[3], [])
            self.assertEqual(response[4][0][0:2], ("example.test.", 6))

    def test_refused_non_authoritative(self):
        for name in ("example.org.", "badexample.test.", "test.", "."):
            response = self.ask(name)
            self.assertEqual(response[1], 0x8105)
            self.assertEqual(response[3:], ([], [], []))

    def test_other_class_or_zone_transfer(self):
        self.assertEqual(self.ask(qclass=3)[1], 0x8105)
        self.assertEqual(self.ask(qtype=252)[1], 0x8105)

    def test_unknown_type_and_any(self):
        self.assertEqual(self.ask(qtype=65000)[1], 0x8500)
        self.assertEqual(self.ask(qtype=65000)[3], [])
        self.assertEqual({rr[1] for rr in self.ask(qtype=255)[3]}, {1, 2, 6, 16, 28})

    def test_unsupported_opcode(self):
        self.assertEqual(self.ask(flags=0x0900)[1], 0x8904)

    def test_malformed(self):
        header = struct.pack("!6H", 7, 0x0100, 1, 0, 0, 0)
        long_name = (b"\x3f" + b"a" * 63) * 4 + b"\0"
        bad_packets = [
            header, header + b"\x07example", header + b"\xc0\x0c\x00\x01\x00\x01",
            header + b"\x40" + b"a"*64 + b"\0\x00\x01\x00\x01",
            header + long_name + b"\x00\x01\x00\x01",
            query()[:-1], query() + b"\0", query(edns=True)[:-1],
            struct.pack("!6H", 7, 0x0100, 0, 0, 0, 0),
            struct.pack("!6H", 7, 0x0100, 2, 0, 0, 0) + query()[12:],
        ]
        for packet in bad_packets:
            with self.subTest(packet=packet.hex()):
                response = decode(self.engine.reply(packet))
                self.assertEqual(response[1] & 15, 1)
                self.assertEqual(response[2:], ([], [], [], []))

    def test_ignore_short_oversize_and_responses(self):
        for packet in (b"", b"x"*11, b"x"*4097, query(flags=0x8000)):
            self.assertIsNone(self.engine.reply(packet))

    def test_binary_labels_do_not_collide_with_txt_names(self):
        packet = (struct.pack("!6H", 1, 0, 1, 0, 0, 0)
                  + bytes([12]) + b"example.test" + b"\0\x00\x01\x00\x01")
        self.assertEqual(decode(self.engine.reply(packet))[1], 0x8005)

    def test_truncation(self):
        # Seed oversized fixture before switching the database to read-only.
        self.engine.db.execute("PRAGMA query_only = OFF")
        owner = wire_name("example.test.")
        for i in range(20):
            self.engine.db.execute("INSERT INTO records VALUES(?,?,?,?)",
                                   (owner, 16, 300, bytes([50, i]) + b"x"*49))
        self.engine.db.execute("PRAGMA query_only = ON")
        response = self.ask(qtype=16)
        self.assertEqual(response[1], 0x8700)
        self.assertEqual(response[3:], ([], [], []))

    def test_deterministic_random_datagrams(self):
        rng = random.Random(2026)
        for _ in range(200):
            packet = rng.randbytes(rng.randrange(0, 200))
            response = self.engine.reply(packet)
            if response is not None:
                self.assertEqual(response[:2], packet[:2])
                self.assertLessEqual(len(response), 512)
                self.assertEqual(decode(response)[1] & 0x8000, 0x8000)

    def test_single_sql_statement(self):
        # sqlite3.execute rejects multiple statements; no UDFs or extensions.
        row = self.engine.db.execute(self.engine.query, {"packet": query()}).fetchone()
        self.assertEqual(bytes.fromhex(row[0]), self.engine.reply(query()))
        self.assertEqual(self.engine.db.execute("PRAGMA query_only").fetchone(), (1,))


class UDPTests(unittest.TestCase):
    def test_live_udp(self):
        process = subprocess.Popen([sys.executable, str(ROOT / "dnsql.py"), "--port", "0"],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            line = process.stdout.readline()
            self.assertIn("listening on", line)
            port = int(line.split(":")[1].split()[0])
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.settimeout(2)
                for qtype, expected in ((1, bytes([192, 0, 2, 42])), (28, ipaddress.IPv6Address("2001:db8::42").packed)):
                    client.sendto(query(qtype=qtype, edns=True), ("127.0.0.1", port))
                    reply, peer = client.recvfrom(4096)
                    self.assertEqual(peer, ("127.0.0.1", port))
                    self.assertEqual(decode(reply)[3][0][4], expected)
        finally:
            process.terminate()
            process.communicate(timeout=3)


if __name__ == "__main__":
    unittest.main()
