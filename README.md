# DNS-Cookie-Race-Shield: Kaminsky Fast-Race DNS Cache Poisoning & RFC 7873/5452 Defense

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25630160.svg)](https://doi.org/10.5281/zenodo.25630160)

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Python: 3.10+](https://img.shields.io/badge/Python-3.10%2B-brightgreen.svg)](https://www.python.org/)
[![Tests: 24 Passing](https://img.shields.io/badge/Tests-24_Passing-success.svg)](tests/)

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
  - `DnsRaceEvaluator`, `IsolatedLoopbackDnsHarness`, `ForwarderStripEvaluator`, `MultiResolverStressHarness`, `AdaptiveRaceAndRotationEvaluator`, `AmplificationReflectionEvaluator` & `DnsDispersionAndScalingAnalyzer`: Benchmarks multi-trial Kaminsky sweeps, `0x20`-stripping middlebox downgrade trade-offs, concurrent multi-worker races across `127.0.0.1` UDP/TCP and `AF_UNIX` `SOCK_DGRAM`/`SOCK_STREAM` sockets with forged `TC=1` injection, adaptive anti-race escalation, 10-epoch key rotations, spoofed-IP TXT amplification floods, 20-trial quantile dispersion, NAT birthday collision scaling, and multi-thread `RLock` contention without touching host interfaces or `/etc/resolv.conf`.
- **Blue Engine (`src/dns_cookie_race_shield/blue_engine/`)**:
  - `DnsWireCodec` & `siphash24`: Zero-dependency RFC 1035 wire parser/serializer with cycle-guarded pointer decompression, exact-case label compression, multi-chunk `TXT` RDATA, RFC 7766 `!H` TCP stream framing, RFC 6891 `OPT` (`BADCOOKIE = 23`), RFC 7873 Option Code `10`, and verified `SipHash-2-4`.
  - `Dns0x20Encoder` & `BailiwickFilter`: `draft-vixie-dnsext-dns0x20` bit-5 randomization/verification and atomic pre-commit RFC 2181/5452 bailiwick sanitization.
  - `DnsCookieEngine`, `AuthoritativeCookieServer` & `ShieldedRecursiveResolver`: Thread-safe (`RLock`) RFC 7873 Client/Server Cookie generation and constant-time validation (`siphash24` 16 B and OpenSSL `hmac_sha256` 24 B) with dual-secret epoch rotation grace, `BADCOOKIE` (`RCODE 23`) challenge recovery, cookie-guarded `0x20` fallback, authenticated `TC=1` TCP truncation fallback, and adaptive `NORMAL <-> ELEVATED` race escalation with self-healing cooldown.
  - `DnsAmplificationRateGuard`: RFC 7873 Section 5.4 reflection guard with isolated authenticated/unauthenticated prefix token buckets, identical-tuple `(prefix, qname, qtype)` RRL throttling, and probabilistic `TC=1` slip / silent drop enforcement.
  - `AuthoritativeDualStackDaemon` & `CaseStrippingForwarderDaemon`: Non-blocking `selectors.DefaultSelector` UDP/TCP and `AF_UNIX` daemons guarded by `assert_isolated_endpoint`.
  - `DnsSecurityProofAuditor`: Formal 8-invariant property verification suite (`INV-1..INV-8`, `281/281` trials).

## Stage 1 Empirical Results (Linux 7.0.0-44-generic / OpenSSL C)

| Defense Profile | 200-Trial Kaminsky Race (128 Spoofs/Trial) | Valid Resolved / `BADCOOKIE` Rec. | Mean / P99 Validation | 100-Trial `(TXID, Port)` Oracle Leak |
| :--- | :--- | :--- | :--- | :--- |
| `baseline_static` | **100.0%** (200/200) | 0 / 0 | 20.30 us / 33.67 us | -- |
| `rfc5452_entropy` | **0.5%** (1/200) | 199 / 0 | 16.95 us / 30.61 us | **100.0%** (100/100) |
| `entropy_plus_0x20` | **0.0%** (0/200) | 200 / 0 | 16.90 us / 30.76 us | **0.0%** (0/100) |
| `full_cookie_shield` | **0.0%** (0/200) | 200 / 1 | 19.86 us / 36.47 us | **0.0%** (0/100) |

- **Cookie PRF Microbenchmarks (5,000 ops)**: OpenSSL `HMAC-SHA256` (24 B) signed in **4.38 us** and verified in **4.69 us** (`207,706.9 ops/s`); pure-Python `SipHash-2-4` (16 B, RFC 7873 Appendix B.1) signed in **16.80 us** and verified in **18.18 us** (`54,616.4 ops/s`).
- **Live Isolated `127.0.0.1` Loopback UDP Race (50 trials, 32 spoofs/trial)**: `baseline_static` suffered **50/50 (100.0%)** poisoning (`34.62 us` mean), whereas `full_cookie_shield` achieved **0/50 (0.0%)** poisoning and **50/50** resolutions under both `siphash24` (`34.34 us`) and `hmac_sha256` (`35.85 us`).

## Stage 2 Empirical Results (`0x20`-Stripping Forwarders & Multi-Resolver TCP/AF_UNIX Stress)

| Profile / Fallback Policy | Forwarder Mode | Oracle Leak | Poison Rate | Availability | Mean Validation |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `entropy_plus_0x20` (`strict`) | `strip_lowercase` | No | **0.0%** (0/100) | **0.0%** (0/100) | 13.15 us |
| `entropy_plus_0x20` (`naive_downgrade`) | `strip_lowercase` | Yes | **100.0%** (100/100) | **0.0%** (0/100) | 9.17 us |
| `full_cookie_shield` (`cookie_guarded`) | `strip_lowercase` | Yes | **0.0%** (0/100) | **100.0%** (100/100) | 10.42 us |

- **8-Worker Concurrent Socket Stress (200 queries, 25% `TC=1` oversized `TXT`, 16 spoofs/query w/ forged `TC=1`)**: Behind `strip_lowercase`, `entropy_plus_0x20` (`strict`) dropped to **0.0%** availability, whereas `full_cookie_shield` (`cookie_guarded`) achieved **0/200 (0.0%)** poisoning, **100.0%** availability, **56/56** `TC=1` TCP recoveries, and **2,400** forged `TC=1` packets blocked pre-TCP across both `127.0.0.1` UDP/TCP (`175.9 qps` `siphash24`, `168.5 qps` `hmac_sha256`) and `AF_UNIX` (`191.8 qps` `siphash24`, `166.4 qps` `hmac_sha256`).
- **Concurrency Scaling (`w=1..16`, `160` queries, `full_cookie_shield` + `hmac_sha256`)**: Throughput scaled from `244.4 qps` (`w=1`) to `435.8 qps` (`w=8`) on `127.0.0.1` UDP/TCP and from `259.5 qps` (`w=1`) to `418.9 qps` (`w=4`) / `403.1 qps` (`w=8`) on `AF_UNIX`, sustaining **0** poisonings and **100.0%** availability across all worker counts.

## Stage 3 Empirical Results (Adaptive Escalation, Key Rotation & Amplification Guard)

- **Adaptive Anti-Race Escalation & Self-Healing (`40 clean -> 60 attack x 64 spoofs -> 40 cooldown`)**: `adaptive_strict_0x20_udp` and `adaptive_tcp_escalate` both triggered escalation at the burst threshold (`32`), enforced strict `0x20` (`12` blocks in UDP mode) or escalated `68` active-attack queries to TCP, sustained **0/140 (0.0%)** poisoning and **100.0%** availability (`20.50-20.54 us` mean validation), and self-healed back to `normal` after `10` consecutive clean responses.
- **RFC 7873 Dual-Secret Key Rotation Sweep (`10 epochs x 50 queries + evicted E-2 checks`, `508` total queries)**: Both `siphash24` (`94.37 us` mean / `115.25 us` P99 full server turnaround) and `hmac_sha256` (`66.82 us` / `75.69 us`) resolved **508/508 (100.0%)** queries with **9/9** zero-downtime `E-1` grace hits, **8/8** evicted `E-2` `BADCOOKIE` recoveries, **10/10** forged rejections, and **10/10** expired rejections.

| Transport | Defense Mode | Flood In / Out (B) | Amp. Factor | `SLIP_TC` / `DROP` | Legit Avail. | Mean Guard Eval |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `in_process` | `unprotected_open` | 21,680 / 361,360 | **16.67x** | 0 / 0 | 100.0% (40/40) | -- |
| `in_process` | `cookie_only` | 21,680 / 86,800 | **4.00x** | 0 / 0 | 100.0% (40/40) | -- |
| `in_process` | `cookie_plus_rrl` | 21,680 / 5,590 | **0.26x** | 100 / 295 | **100.0%** (40/40) | 14.20 us |
| `loopback_udp_tcp` | `unprotected_open` | 21,680 / 361,360 | **16.67x** | 0 / 0 | 100.0% (40/40) | -- |
| `loopback_udp_tcp` | `cookie_only` | 21,680 / 86,800 | **4.00x** | 0 / 0 | 100.0% (40/40) | -- |
| `loopback_udp_tcp` | `cookie_plus_rrl` | 21,680 / 8,485 | **0.39x** | 98 / 290 | **100.0%** (40/40) | 57.86 us |

## Stage 4 Empirical Results (Dispersion, Birthday Scaling, Thread Contention & 8-Invariant Audit)

- **20-Trial Quantile Dispersion (`20 x 250 = 5,000 ops`)**: OpenSSL `HMAC-SHA256` signed in `4.41 us` (95% CI `[4.37, 4.44] us`, `CV=0.017`, `P99=5.24 us`, `226,927.9 ops/s`) and verified in `4.93 us` (95% CI `[4.90, 4.97] us`, `CV=0.016`, `P99=5.59 us`, `1.16x` `P99/P50`); `DnsWireCodec.encode` averaged `6.51 us` (`153,608.8 ops/s`), `DnsWireCodec.decode` averaged `10.15 us` (`98,530.8 ops/s`), `RateGuard.evaluate` averaged `8.14 us` (`122,835.6 ops/s`), and full `ShieldedRecursiveResolver` validation averaged `28.62 us` (95% CI `[28.31, 28.92] us`, `CV=0.023`, `P99=42.20 us`, `34,942.5 ops/s`).
- **Birthday Collision Scaling Under Constrained NAT Port Pools (`S=512`, 200 trials)**: Under `P=4, q=32` (`H_eff=18.00 b`, theoretical `6.06%`), `rfc5452_entropy` suffered **11/200 (5.50%)** poisoning (`5/200` at `P=4, q=16`; `2/200` at `P=16, q=64`; `1/200` at `P=64, q=64`), whereas `entropy_plus_0x20` (`35-39 b`) and `full_cookie_shield` (`99-103 b`) achieved **0/200 (0.00%)** across all five configurations.
- **Shared Resolver `RLock` Thread Contention (`1,200` queries, `4` spoofs/query, `full_cookie_shield` + `hmac_sha256`)**: Preserved **1,200/1,200** resolutions, **0** poisonings, and **4,800/4,800** spoof rejections across `w=1..16`, quantifying shared lock serialization from `2,945.6 qps` (`P50=288.33 us`, `P99=687.21 us`) at `w=1` to `486.1-499.7 qps` (`P50=16.42-30.80 ms`) at `w=8..16`.
- **Formal 8-Invariant Security Proof Audit (`DnsSecurityProofAuditor`)**: Verified **8/8** invariants and **281/281** property trials (`INV-1` wire bounds `45/45`, `INV-2` tuple binding `50/50`, `INV-3` `0x20` + guarded fallback `48/48`, `INV-4` cookie unforgeability/IP binding `46/46`, `INV-5` rotation grace & TCP bypass `10/10`, `INV-6` atomic bailiwick sanitization `21/21`, `INV-7` post-auth `TC=1` ordering `37/37`, `INV-8` RRL isolation & host safety `24/24`).

## Quick Start
```bash
pytest -v
PYTHONPATH=src python3 benchmarks/benchmark_stage1_dns.py
PYTHONPATH=src python3 benchmarks/benchmark_stage2_multi_resolver.py
PYTHONPATH=src python3 benchmarks/benchmark_stage3_adaptive_guard.py
PYTHONPATH=src python3 benchmarks/benchmark_stage4_dispersion_and_audit.py
```

## Documentation
- Protocol specification: [`docs/protocol_architecture.md`](docs/protocol_architecture.md)
- IEEE manuscript: [`paper/paper.md`](paper/paper.md) and [`paper/paper.tex`](paper/paper.tex)

## Author
**Raman Tondro** (`RMNO21`, `tondroraman83@gmail.com`)
