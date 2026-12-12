# DNS-Cookie-Race-Shield: Kaminsky Fast-Race DNS Cache Poisoning & RFC 7873/5452 Defense

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Python: 3.10+](https://img.shields.io/badge/Python-3.10%2B-brightgreen.svg)](https://www.python.org/)
[![Tests: 6 Passing](https://img.shields.io/badge/Tests-6_Passing-success.svg)](tests/)

**DNS-Cookie-Race-Shield** implements and benchmarks an adversarial Red/Blue DNS protocol defense against Kaminsky-style fast-race cache poisoning, `(TXID, source-port)` tuple leaks, and out-of-bailiwick glue injection over isolated `127.0.0.1` loopback UDP sockets.

```mermaid
flowchart LR
    A[Kaminsky Race Spoofer<br/>128x Burst + Bailiwick Poison] --> B[RFC 5452 + 0x20 Gate<br/>CSPRNG TXID/Port + Bit-5 Case]
    B --> C[RFC 7873 Cookie Engine<br/>SipHash-2-4 / HMAC-SHA256 + BADCOOKIE]
    C --> D[RFC 2181 Bailiwick Filter<br/>Sanitized Recursive Cache]
```

## Architecture

- **Red Engine (`src/dns_cookie_race_shield/red_engine/`)**:
  - `KaminskyRaceSpoofer`: Generates randomized-subdomain cache-miss probes, forged `NS` delegations, out-of-bailiwick glue `A` payloads, `(TXID, port)` bursts, exact-tuple oracle-leak attacks, and forged EDNS(0) DNS Cookie packets.
  - `DnsRaceEvaluator` & `IsolatedLoopbackDnsHarness`: Benchmarks multi-trial Kaminsky sweeps across four `DefenseProfile` tiers and runs live kernel `127.0.0.1` loopback UDP races on ephemeral high ports without touching host interfaces or `/etc/resolv.conf`.
- **Blue Engine (`src/dns_cookie_race_shield/blue_engine/`)**:
  - `DnsWireCodec` & `siphash24`: Zero-dependency RFC 1035 wire parser/serializer with cycle-guarded pointer decompression, exact-case label compression, RFC 6891 `OPT` (`BADCOOKIE = 23`), RFC 7873 Option Code `10`, and verified `SipHash-2-4`.
  - `Dns0x20Encoder` & `BailiwickFilter`: `draft-vixie-dnsext-dns0x20` bit-5 randomization/verification and RFC 2181/5452 bailiwick sanitization.
  - `DnsCookieEngine`, `AuthoritativeCookieServer` & `ShieldedRecursiveResolver`: RFC 7873 Client/Server Cookie generation and constant-time validation (`siphash24` 16 B and OpenSSL `hmac_sha256` 24 B) with dual-secret rotation grace, `BADCOOKIE` (`RCODE 23`) challenge recovery, and mismatch-burst anomaly tracking.

## Stage 1 Empirical Results (Linux 7.0.0-44-generic / OpenSSL C)

| Defense Profile | 200-Trial Kaminsky Race (128 Spoofs/Trial) | Valid Resolved / `BADCOOKIE` Rec. | Mean / P99 Validation | 100-Trial `(TXID, Port)` Oracle Leak |
| :--- | :--- | :--- | :--- | :--- |
| `baseline_static` | **100.0%** (200/200) | 0 / 0 | 20.30 us / 33.67 us | -- |
| `rfc5452_entropy` | **0.5%** (1/200) | 199 / 0 | 16.95 us / 30.61 us | **100.0%** (100/100) |
| `entropy_plus_0x20` | **0.0%** (0/200) | 200 / 0 | 16.90 us / 30.76 us | **0.0%** (0/100) |
| `full_cookie_shield` | **0.0%** (0/200) | 200 / 1 | 19.86 us / 36.47 us | **0.0%** (0/100) |

- **Cookie PRF Microbenchmarks (5,000 ops)**: OpenSSL `HMAC-SHA256` (24 B) signed in **4.38 us** and verified in **4.69 us** (`207,706.9 ops/s`); pure-Python `SipHash-2-4` (16 B, RFC 7873 Appendix B.1) signed in **16.80 us** and verified in **18.18 us** (`54,616.4 ops/s`).
- **Live Isolated `127.0.0.1` Loopback UDP Race (50 trials, 32 spoofs/trial)**: `baseline_static` suffered **50/50 (100.0%)** poisoning (`34.62 us` mean), whereas `full_cookie_shield` achieved **0/50 (0.0%)** poisoning and **50/50** resolutions under both `siphash24` (`34.34 us`) and `hmac_sha256` (`35.85 us`).

## Quick Start
```bash
pytest -v
PYTHONPATH=src python3 benchmarks/benchmark_stage1_dns.py
```

## Documentation
- Protocol specification: [`docs/protocol_architecture.md`](docs/protocol_architecture.md)
- IEEE manuscript: [`paper/paper.md`](paper/paper.md) and [`paper/paper.tex`](paper/paper.tex)

## Author
**Raman Tondro** (`RMNO21`, `tondroraman83@gmail.com`)
