# dnsql

A UDP authoritative DNS server in one SQLite `SELECT` statement.

## run

```sh
python3 dnsql.py --port 53535
dig @127.0.0.1 -p 53535 example.test A
dig @127.0.0.1 -p 53535 example.test AAAA
dig @127.0.0.1 -p 53535 example.test TXT
dig @127.0.0.1 -p 53535 missing.example.test A
```

The sample zone returns `192.0.2.42`, `2001:db8::42`, and
`"select * from dns"`. 

## references

- [RFC 1035 — Domain names: implementation and specification](https://www.rfc-editor.org/rfc/rfc1035)
- [RFC 6891 — Extension mechanisms for DNS](https://www.rfc-editor.org/rfc/rfc6891)
- [SQLite: WITH clause](https://www.sqlite.org/lang_with.html)

## benchmarks

AMD Ryzen 9 5950X, Arch Linux, SQLite 3.55.0.
Each server was restricted to one CPU core and queried over UDP
loopback using dnsperf 2.16.0.

| Server | Peak QPS | Single-query latency | Packet loss at peak |
|---|---:|---:|---:|
| dnsmasq 2.93 | 187,800 | 12 µs | 0.05% |
| BIND 9.20.32 | 179,764 | 14 µs | 0.05% |
| CoreDNS 1.14.3 | 81,050 | 23 µs | 0.04% |
| **dnsql** | **11,909** | **92 µs** | **0.74%** |

dnsql also sustained 5,000 queries per second with zero packet loss.

Reproduce with:

    ./benchmark-all.sh

[Full benchmark results](benchmarks/results-2026-12-27.txt)

## license

Zero-Clause BSD (0BSD).
