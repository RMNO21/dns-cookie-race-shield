# Mitigating Kaminsky-Style Fast-Race DNS Cache Poisoning with RFC 5452 Entropy, 0x20 Case Binding, and RFC 7873 Cryptographic Cookies

**Author**: Raman Tondro (RMNO21) (`tondroraman83@gmail.com`)  
**Target Submission**: IEEE S&P / ACM CCS Workshop on Network & Naming Security

---

## Abstract
Off-path recursive DNS resolvers remain vulnerable to Kaminsky-style cache poisoning when predictable transaction identifiers (TXIDs), static UDP source ports, or leaked tuple states allow forged authoritative answers to win the resolution race. While RFC 5452 source-port randomization expands blind guessing complexity from $2^{16}$ to roughly $2^{32}$ states, high-rate bursts still exhibit non-zero collision probability and collapse immediately if an adversary observes or predicts `(TXID, port)` tuples. We present **DNS-Cookie-Race-Shield**, a layered Red/Blue protocol engine combining a cycle-guarded RFC 1035 wire codec, RFC 5452 CSPRNG `(TXID, port)` tuple binding, `draft-vixie-dnsext-dns0x20` bit-5 mixed-case validation, RFC 2181 bailiwick glue sanitization, and RFC 7873 EDNS(0) DNS Cookies (`SipHash-2-4` and OpenSSL `HMAC-SHA256`) with automatic `BADCOOKIE` (`RCODE 23`) challenge recovery. Evaluated on a 16-core Intel Core Ultra 9 285H under Linux `7.0.0-44-generic` (Python 3.14.4, OpenSSL C) across simulated races and isolated `127.0.0.1` loopback UDP sockets without altering host interfaces, OpenSSL `HMAC-SHA256` server cookies sign in 4.38 $\mu$s and verify in 4.69 $\mu$s (207,706.9 ops/s), while pure-Python `SipHash-2-4` signs in 16.80 $\mu$s and verifies in 18.18 $\mu$s. Across 200 Kaminsky race trials with 128 spoofs per trial (25,600 forged frames), a static baseline suffered 200/200 (100.0%) poisoning and RFC 5452 entropy alone leaked 1/200 (0.5%) random collisions, whereas `FULL_COOKIE_SHIELD` achieved 0/200 (0.0%) poisoning with 200/200 legitimate resolutions at 19.86 $\mu$s mean validation latency. Under an exact `(TXID, port)` side-channel oracle leak (100 trials), RFC 5452 entropy suffered 100/100 (100.0%) poisoning while `FULL_COOKIE_SHIELD` blocked 100% of forged frames (0/100 poisoned), and live `127.0.0.1` UDP loopback socket races confirmed 0/50 (0.0%) poisoning versus 50/50 (100.0%) on the baseline.

---

## 1. Introduction & Threat Model
The Kaminsky cache poisoning attack bypasses per-record TTL barriers by querying non-existent randomized subdomains (`k0.target.example`, `k1.target.example`, ...) to force repeated upstream cache misses while flooding the recursive resolver with forged authoritative responses carrying poisoned `NS` delegation and glue `A` records (RFC 1035). If a single forged packet matches the pending `(txid, dst_port, qname, qtype)` tuple before the genuine authoritative server replies, the poisoned delegation persists across the entire parent domain.

RFC 5452 mitigates naive blind spoofing by combining 16-bit CSPRNG `TXID` selection with ephemeral UDP source-port randomization across `[1024, 65535]`. However, RFC 5452 relies purely on unauthenticated transport randomness: if NAT translation tables constrain port entropy, if a side channel leaks the active source port, or if an attacker sustains large packet-per-second bursts across multiple queries, off-path forgery succeeds.

We model an off-path adversary $\mathcal{A}$ capable of:
1. Triggering repeated recursive cache misses via randomized subdomain queries.
2. Blasting high-rate forged UDP responses across guessed `(TXID, dst_port)` pairs carrying in-bailiwick or out-of-bailiwick `NS` and glue `A` payloads.
3. Exploiting side-channel `(TXID, port)` oracle leaks to inject exact-tuple forged responses with canonical lowercase `QNAME`s and randomized 24-byte `EDNS0` cookie guesses.

---

## 2. Layered Protocol & Defense Architecture

### 2.1 Cycle-Guarded RFC 1035 / RFC 7873 Wire Codec
`DnsWireCodec` implements zero-dependency serialization and parsing for the 12-byte DNS header (`!HHHHHH`), `A`/`AAAA`/`NS`/`CNAME`/`TXT` resource records, and RFC 6891 `OPT` (`TYPE=41`) pseudo-records carrying 12-bit extended RCODEs (`BADCOOKIE = 23` via upper 8 bits of `OPT.TTL`). Label decompression tracks visited pointer offsets to reject cyclic compression loops (`ValueError`) before parsing RDATA. Outbound label compression keys suffixes by exact ASCII case so `0x20` bit patterns in `QNAME`s are never normalized to lowercase by pointer reuse.

### 2.2 Ordered Pre-Cache Defense Pipeline
`ShieldedRecursiveResolver` evaluates incoming responses through five ordered gates prior to touching the LRU cache:
1. **Wire & Flag Validation**: Rejects malformed frames (`MALFORMED_WIRE`) and inbound non-response packets (`NOT_RESPONSE`).
2. **RFC 5452 Tuple Binding**: Matches `(txid, dest_port, canonical_qname, qtype, server_ip, server_port)` against `PendingQueryState` (`TXID_MISMATCH`, `PORT_MISMATCH`, `TUPLE_MISMATCH`).
3. **`draft-vixie-dnsext-dns0x20` Mixed-Case Verification**: Randomizes bit-5 casing across all ASCII letters in outbound queries (`Dns0x20Encoder`), adding $b_{0\text{x}20}$ bits of per-query entropy and dropping canonicalized spoofs (`CASE_0X20_MISMATCH`).
4. **RFC 7873 Cryptographic DNS Cookies & `BADCOOKIE` Recovery**: `DnsCookieEngine` attaches an 8-byte `SipHash-2-4` Client Cookie (`SipHash(K_client, server_ip || client_ip)`) and any cached Server Cookie via EDNS(0) Option Code `10`. Server Cookies pack `version=1 (1 B) || reserved (3 B) || timestamp (4 B)` followed by either an 8-byte `SipHash-2-4` tag (16 B total per RFC 7873 Appendix B.1) or a 16-byte truncated OpenSSL `HMAC-SHA256` tag (24 B total), verified in constant time (`hmac.compare_digest`) with dual-secret rotation grace and `max_cookie_age_s` freshness bounds. Upon receiving `RCODE=23 (BADCOOKIE)` from `AuthoritativeCookieServer` over UDP, the resolver caches the signed Server Cookie and retries with a fresh `(TXID, port)` pair (`rebuild_badcookie_retry`). Over TCP (RFC 7766), `AuthoritativeCookieServer` omits `BADCOOKIE` per RFC 7873 Section 5.3 because the TCP handshake already validates source reachability. To prevent attacker-induced denial of service, mismatch-burst alerts (`under_race_attack_zones`) record anomaly telemetry without dropping valid cookie-authenticated traffic from the authoritative IP.
5. **Cookie-Guarded `0x20` Fallback & `TC=1` Truncation Ordering**: When legacy forwarders normalize `QNAME` casing (`CaseStrippingForwarderDaemon`), strict `0x20` drops legitimate replies, whereas unauthenticated lowercase fallback re-exposes the resolver to `(TXID, port)` leaks. In `cookie_guarded` mode, `ShieldedRecursiveResolver` permits a canonical lowercase retry (`rebuild_0x20_fallback_query`) only if the inbound packet carries a verified 64-bit Client Cookie. Similarly, `TC=1` truncation triggers `!H`-prefixed TCP or `AF_UNIX SOCK_STREAM` fallback (`rebuild_tcp_fallback_query`) strictly after tuple, `0x20`, and cookie authentication so forged `TC=1` packets are dropped pre-TCP (`spoofed_tc_rejected`).
6. **Atomic RFC 2181 / RFC 5452 Bailiwick Glue Sanitization**: `BailiwickFilter` verifies every Answer, Authority, and Additional record against `zone_apex` (`OUT_OF_BAILIWICK_GLUE`) atomically prior to touching the LRU cache, eliminating partial-cache taint when an in-bailiwick Answer precedes rogue glue.

### 2.3 Adaptive Anti-Race Escalation & Reflection Rate Guard
When `adaptive_escalation` is enabled on `ShieldedRecursiveResolver`, mismatch bursts exceeding `burst_quarantine_threshold` transition the target authoritative peer from `NORMAL` to `ELEVATED`. In `ELEVATED` state, the resolver avoids recently probed UDP source ports, disables `0x20` downgrade over UDP unless a valid Server Cookie is present (`strict_0x20_during_race`), and optionally upgrades outbound resolution to TCP (`escalate_to_tcp_on_race`). After `cooldown_clean_responses` consecutive clean responses, the state machine resets burst counters and returns to `NORMAL`.

On the authoritative side, `DnsAmplificationRateGuard` implements RFC 7873 Section 5.4 reflection mitigation over UDP via three mechanisms: (1) separated unauthenticated (`unauth_rps`/`unauth_burst`) and authenticated (`auth_rps`/`auth_burst`) prefix token buckets (`/24` IPv4, `/48` IPv6) so spoofed-IP floods never starve genuine cookie-bearing clients on the same prefix; (2) per-`(prefix, qname, qtype)` identical-tuple RRL throttling (`rrl_tuple_rps`) to clamp replayed harvested cookies; and (3) a `SLIP_TC` stride (`slip_ratio=4`) emitting header-only `TC=1` truncation slips while silently dropping (`b""`) remaining excess flood frames. Cookie-less UDP queries against a server enforcing `require_server_cookie=True` receive compact header-only `TC=1` responses rather than full answers.

---

## 3. Empirical Evaluation

All experiments executed on a 16-core Intel Core Ultra 9 285H running Linux `7.0.0-44-generic` (Python 3.14.4, OpenSSL C bindings via `cryptography`). Live socket races used private `127.0.0.1` ephemeral UDP ports while keeping host interface `wlo1` and `/etc/resolv.conf` untouched.

### 3.1 Wire Codec & RFC 7873 Cookie PRF Microbenchmarks
| Operation (5,000 Iterations) | Mean ($\mu$s) | P99 ($\mu$s) | Throughput (ops/s) |
| :--- | :--- | :--- | :--- |
| `DnsWireCodec.encode` (with OPT+COOKIE) | 19.99 | 27.10 | 49,221.5 |
| `DnsWireCodec.decode` (with OPT+COOKIE) | 19.47 | 25.93 | 50,975.0 |
| `SipHash-2-4` (24 B input, pure Python) | 16.41 | 19.03 | 60,428.0 |
| Cookie `SipHash-2-4` Sign (16 B) | 16.80 | 21.70 | 59,110.3 |
| Cookie `SipHash-2-4` Verify (16 B) | 18.18 | 24.29 | 54,616.4 |
| Cookie `HMAC-SHA256` Sign (24 B, OpenSSL C) | 4.38 | 4.93 | 221,763.1 |
| Cookie `HMAC-SHA256` Verify (24 B, OpenSSL C) | 4.69 | 5.32 | 207,706.9 |

C-backed OpenSSL `HMAC-SHA256` signs and verifies server cookies 3.8x faster than pure-Python `SipHash-2-4` (4.38--4.69 $\mu$s vs. 16.80--18.18 $\mu$s), whereas `SipHash-2-4` yields an 8-byte shorter wire cookie (16 B vs. 24 B) matching RFC 7873 Appendix B.1.

### 3.2 Kaminsky Fast-Race & Exact-Tuple Oracle-Leak Evaluations
| Defense Profile | 200-Trial Race Poison Rate (128 Spoofs/Trial) | Valid Resolved / `BADCOOKIE` Rec. | Mean / P99 Val. ($\mu$s) | 100-Trial `(TXID, Port)` Oracle-Leak Poison Rate |
| :--- | :--- | :--- | :--- | :--- |
| `baseline_static` | **100.0%** (200/200) | 0 / 0 | 20.30 / 33.67 | -- |
| `rfc5452_entropy` | **0.5%** (1/200) | 199 / 0 | 16.95 / 30.61 | **100.0%** (100/100) |
| `entropy_plus_0x20` | **0.0%** (0/200) | 200 / 0 | 16.90 / 30.76 | **0.0%** (0/100) |
| `full_cookie_shield` | **0.0%** (0/200) | 200 / 1 | 19.86 / 36.47 | **0.0%** (0/100) |

Across 25,600 spoof packets in the standard Kaminsky race (`128` spoofs/trial), `baseline_static` succumbed in 200/200 trials, while `rfc5452_entropy` still suffered 1/200 (0.5%) random poisoning from the 6,400 port-matched TXID guesses (`txid_mismatch: 6,369`, `tuple_mismatch: 19,107`). Adding `0x20` casing and RFC 7873 cookies reduced poisoning to **0/200 (0.0%)** while adding only 2.91 $\mu$s mean validation overhead over `rfc5452_entropy` (19.86 $\mu$s vs. 16.95 $\mu$s). Under an exact `(TXID, port)` oracle leak (`100` trials), `rfc5452_entropy` collapsed completely (100/100 poisoned), whereas `entropy_plus_0x20` and `full_cookie_shield` blocked all 100 exact-tuple spoofs via `case_0x20_mismatch` and 64-bit Client Cookies.

### 3.3 Live Isolated `127.0.0.1` Loopback UDP Races
Across 50 live kernel UDP race trials (32 concurrent spoof datagrams per trial on ephemeral `127.0.0.1` sockets):
- **`baseline_static` (`siphash24`)**: **50/50 (100.0%)** poisoned (`mean=34.62` $\mu$s, `P99=68.87` $\mu$s).
- **`rfc5452_entropy` (`siphash24`)**: **0/50 (0.0%)** poisoned, 50/50 resolved (`mean=40.94` $\mu$s, `P99=114.38` $\mu$s).
- **`full_cookie_shield` (`siphash24`)**: **0/50 (0.0%)** poisoned, 50/50 resolved, 1 `BADCOOKIE` bootstrap recovery (`mean=34.34` $\mu$s, `P99=144.08` $\mu$s).
- **`full_cookie_shield` (`hmac_sha256`)**: **0/50 (0.0%)** poisoned, 50/50 resolved, 1 `BADCOOKIE` bootstrap recovery (`mean=35.85` $\mu$s, `P99=141.85` $\mu$s).

### 3.4 `0x20`-Stripping Forwarders & Multi-Resolver TCP/`AF_UNIX` Stress
To evaluate middlebox interference and concurrent socket contention, we deployed `AuthoritativeDualStackDaemon` (non-blocking `selectors.DefaultSelector` with `max_udp_payload=512` B) fronted by `CaseStrippingForwarderDaemon` over both `127.0.0.1` UDP/TCP and private `AF_UNIX` `SOCK_DGRAM`/`SOCK_STREAM` sockets.

| Profile / Fallback Policy | Forwarder Mode | Oracle Leak | Poison Rate | Availability | Mean Val. ($\mu$s) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `entropy_plus_0x20` (`strict`) | `strip_lowercase` | No | **0.0%** (0/100) | **0.0%** (0/100) | 13.15 |
| `entropy_plus_0x20` (`naive_downgrade`) | `strip_lowercase` | No | **0.0%** (0/100) | **100.0%** (100/100) | 8.78 |
| `entropy_plus_0x20` (`naive_downgrade`) | `strip_lowercase` | Yes | **100.0%** (100/100) | **0.0%** (0/100) | 9.17 |
| `full_cookie_shield` (`cookie_guarded`) | `strip_lowercase` | No | **0.0%** (0/100) | **100.0%** (100/100) | 10.34 |
| `full_cookie_shield` (`cookie_guarded`) | `strip_lowercase` | Yes | **0.0%** (0/100) | **100.0%** (100/100) | 10.42 |

Strict `0x20` lost all availability (0/100) behind a case-normalizing middlebox, while naive unauthenticated fallback collapsed to **100/100 (100.0%)** poisoning once `(TXID, port)` was leaked. Cookie-guarded fallback under `full_cookie_shield` preserved **100.0%** resolution availability and **0.0%** poisoning even under exact `(TXID, port)` oracle leaks (`10.42` $\mu$s mean validation).

Under 8-worker concurrent socket stress (200 queries, 25% oversized `TXT` payloads forcing `TC=1`, 16 concurrent spoofs per query with forged `TC=1` flags):
- `baseline_static` (`127.0.0.1`, transparent) suffered **200/200 (100.0%)** poisoning (`657.1 qps`).
- `rfc5452_entropy` (`127.0.0.1`, transparent) resolved **100.0%** with **56/56** `TC=1` TCP recoveries and **1,200** forged `TC=1` packets blocked (`457.9 qps`, `P50=16.07` ms, `P99=39.76` ms).
- `entropy_plus_0x20` (`strict`, `strip_lowercase`) failed **0.0%** availability.
- `full_cookie_shield` (`cookie_guarded`, `strip_lowercase`) sustained **0/200 (0.0%)** poisoning, **100.0%** availability, **56/56** `TC=1` stream recoveries, and **2,400** forged `TC=1` packets blocked pre-TCP across `127.0.0.1` (`175.9 qps` `siphash24`, `168.5 qps` `hmac_sha256`) and `AF_UNIX` (`191.8 qps` `siphash24`, `166.4 qps` `hmac_sha256`).

Across worker concurrency scaling sweeps ($w \in \{1, 4, 8, 16\}$, 160 queries, 25% `TC=1`, `full_cookie_shield` + `HMAC-SHA256`), aggregate throughput increased from `244.4 qps` ($w=1$, `P50=3.74` ms) to `435.8 qps` ($w=8$, `P50=16.22` ms) and `416.3 qps` ($w=16$, `P50=32.70` ms) on `127.0.0.1`, and from `259.5 qps` ($w=1$, `P50=3.70` ms) to `418.9 qps` ($w=4$, `P50=8.26` ms) and `403.1 qps` ($w=8$, `P50=17.74` ms) on `AF_UNIX`, with **0** poisonings and **100.0%** availability at every concurrency tier.

### 3.5 Adaptive Anti-Race Escalation, Key Rotation & Amplification Rate Guard
Across a 140-query three-phase Kaminsky workload (`40` clean $\rightarrow$ `60` attack at `64` spoofs/query with exact-tuple oracle and `0x20` downgrade probes $\rightarrow$ `40` cooldown), both `adaptive_strict_0x20_udp` and `adaptive_tcp_escalate` transitioned cleanly from `NORMAL` to `ELEVATED` at burst threshold `32` (`esc/deesc = 1/1`), enforced `12` strict `0x20` blocks (UDP) or upgraded `68` active-attack queries to TCP, sustained **0/140 (0.0%)** poisoning and **100.0%** availability (`20.50--20.54` $\mu$s mean validation), and self-healed back to `NORMAL` after `10` clean responses. Across a 10-epoch dual-secret key rotation sweep (`508` total queries, including evicted `E-2` probes), both `SipHash-2-4` (`94.37` $\mu$s mean / `115.25` $\mu$s P99 full server turnaround) and `HMAC-SHA256` (`66.82` $\mu$s / `75.69` $\mu$s) resolved **508/508 (100.0%)** queries with **9/9** zero-downtime `E-1` grace hits, **8/8** evicted `E-2` `BADCOOKIE` recoveries, **10/10** forged rejections, and **10/10** expired cookie rejections.

| Transport | Defense Mode | Flood In / Out (B) | Amp. Factor | `SLIP_TC` / `DROP` | Legit Avail. | Mean Guard ($\mu$s) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `in_process` | `unprotected_open` | 21,680 / 361,360 | **16.67x** | 0 / 0 | 100.0% (40/40) | -- |
| `in_process` | `cookie_only` | 21,680 / 86,800 | **4.00x** | 0 / 0 | 100.0% (40/40) | -- |
| `in_process` | `cookie_plus_rrl` | 21,680 / 5,590 | **0.26x** | 100 / 295 | **100.0%** (40/40) | 14.20 |
| `loopback_udp_tcp` | `unprotected_open` | 21,680 / 361,360 | **16.67x** | 0 / 0 | 100.0% (40/40) | -- |
| `loopback_udp_tcp` | `cookie_only` | 21,680 / 86,800 | **4.00x** | 0 / 0 | 100.0% (40/40) | -- |
| `loopback_udp_tcp` | `cookie_plus_rrl` | 21,680 / 8,485 | **0.39x** | 98 / 290 | **100.0%** (40/40) | 57.86 |

Under a 400-query spoofed `TXT` reflection flood (`20%` replayed harvested Server Cookies, `80%` unauthenticated probes) interleaved with `40` legitimate cookie-authenticated `TXT` queries, `unprotected_open` amplified inbound traffic by **16.67x** (`21,680 B` $\rightarrow$ `361,360 B`). Enforcing RFC 7873 cookies alone (`cookie_only`) reduced amplification to **4.00x** (`86,800 B`), yet left the 20% harvested-cookie subset unthrottled. Pairing cookies with `DnsAmplificationRateGuard` (`cookie_plus_rrl`) suppressed outbound flood volume by **98.45%** (`in_process`, **0.26x**) and **97.65%** (`127.0.0.1` `loopback_udp_tcp`, **0.39x**) while preserving **40/40 (100.0%)** legitimate client availability even when attacker and client shared the `127.0.0.1` `/24` prefix.

### 3.6 Quantile Dispersion, Birthday Collision Scaling & Thread Contention
To characterize tail dispersion across repeated trials, `DnsDispersionAndScalingAnalyzer` collected `20` independent trials of `250` samples (`5,000` operations per primitive) and computed Student-t 95% confidence intervals alongside nonparametric `P25`/`P50`/`P75`/`IQR`/`P95`/`P99` quantiles.

| Operation (20 Trials x 250 Samples) | Mean ($\mu$s) | 95% CI ($\mu$s) | CV | P50 / IQR ($\mu$s) | P99 ($\mu$s) | `P99/P50` | Throughput (ops/s) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `DnsWireCodec.encode` (`OPT+COOKIE`) | 6.51 | [6.42, 6.60] | 0.031 | 6.29 / 0.24 | 10.34 | 1.64x | 153,608.8 |
| `DnsWireCodec.decode` (`OPT+COOKIE`) | 10.15 | [10.08, 10.22] | 0.014 | 9.88 / 0.28 | 17.55 | 1.78x | 98,530.8 |
| Cookie `SipHash-2-4` Sign (16 B) | 16.71 | [16.64, 16.78] | 0.009 | 16.35 / 0.48 | 25.88 | 1.58x | 59,841.9 |
| Cookie `SipHash-2-4` Verify (16 B) | 17.44 | [17.34, 17.53] | 0.011 | 17.04 / 0.49 | 29.33 | 1.72x | 57,346.8 |
| Cookie `HMAC-SHA256` Sign (24 B) | 4.41 | [4.37, 4.44] | 0.017 | 4.31 / 0.16 | 5.24 | 1.22x | 226,927.9 |
| Cookie `HMAC-SHA256` Verify (24 B) | 4.93 | [4.90, 4.97] | 0.016 | 4.84 / 0.16 | 5.59 | 1.16x | 202,667.8 |
| `ShieldedResolver` Validate (Full) | 28.62 | [28.31, 28.92] | 0.023 | 28.13 / 1.55 | 42.20 | 1.50x | 34,942.5 |
| `RateGuard.evaluate` (Prefix+RRL) | 8.14 | [8.06, 8.22] | 0.022 | 7.94 / 0.29 | 13.00 | 1.64x | 122,835.6 |

All eight primitives exhibited tight trial-level stability (`CV` between `0.009` and `0.031`), with OpenSSL `HMAC-SHA256` verification displaying the flattest tail (`1.16x` `P99/P50`) and full `ShieldedRecursiveResolver` validation sustaining `34,942.5 ops/s` (`28.62` $\mu$s mean).

We next measured multi-query Kaminsky birthday collision scaling when carrier-grade NATs or stateful firewalls restrict ephemeral source ports to a pool of size $P \in \{4, 16, 64\}$ with $q \in \{16, 32, 64\}$ concurrent pending slots for the target QNAME under $S = 512$ spoof bursts across `200` trials. With effective entropy $H_{\text{eff}} = 16 + \log_2 P$ bits for `rfc5452_entropy`, the collision probability $P_{\text{coll}} = 1 - (1 - q / 2^{H_{\text{eff}}})^S$ predicts `3.08%` (`P=4, q=16`), `6.06%` (`P=4, q=32`), `0.78%` (`P=16, q=16`), `3.08%` (`P=16, q=64`), and `0.78%` (`P=64, q=64`). Empirical races matched the analytical curve closely: `rfc5452_entropy` was poisoned in **5/200 (2.50%)**, **11/200 (5.50%)**, **1/200 (0.50%)**, **2/200 (1.00%)**, and **1/200 (0.50%)** trials respectively. In contrast, `entropy_plus_0x20` ($H_{\text{eff}} = 35\text{--}39$ bits) and `full_cookie_shield` ($H_{\text{eff}} = 99\text{--}103$ bits) maintained **0/200 (0.00%)** poisoning across all five NAT-constrained regimes.

Under shared-instance `RLock` thread contention (`1,200` concurrent queries, `4` spoofs/query, `full_cookie_shield` + `HMAC-SHA256`), `ShieldedRecursiveResolver` and `AuthoritativeCookieServer` preserved **1,200/1,200** valid resolutions, **0** poisonings, and **4,800/4,800** spoof rejections across $w \in \{1, 2, 4, 8, 16\}$ threads. Single-worker throughput reached `2,945.6 qps` (`P50=288.33` $\mu$s, `P99=687.21` $\mu$s, `2.38x`), whereas shared `RLock` and Python GIL serialization reduced aggregate throughput to `1,638.3 qps` ($w=2$), `1,135.1 qps` ($w=4$, `P99/P50=30.20x`), `486.1 qps` ($w=8$), and `499.7 qps` ($w=16$, `P50=30.80` ms, `P99=42.99` ms). This confirms that multi-worker resolver deployments should shard pending state per worker thread rather than sharing a single locked pending dictionary.

### 3.7 Formal 8-Invariant Security Proof Audit
`DnsSecurityProofAuditor` executed `281` deterministic property checks across eight formal invariants (`INV-1` through `INV-8`), passing **8/8** invariants (`281/281` trials):
- **`INV-1` (RFC 1035 / 6891, `45/45`)**: Rejects self-referential and 2-hop cyclic compression pointers, truncated headers (`0..11 B`), and preserves exact `0x20` wire casing across compressed answers.
- **`INV-2` (RFC 5452, `50/50`)**: Enforces 5-tuple binding across `TXID`, destination port, `QNAME`, `QTYPE`, and server IP/port.
- **`INV-3` (`dns0x20`, `48/48`)**: Rejects canonical lowercase spoofs in `strict` mode and blocks unauthenticated downgrades in `cookie_guarded` mode.
- **`INV-4` (RFC 7873 Sec. 5.1 / App. B.1, `46/46`)**: Rejects single-byte tag mutations across every byte offset, cross-client-IP replays, and expired timestamps for both `SipHash-2-4` and `HMAC-SHA256`.
- **`INV-5` (RFC 7873 Sec. 5.2 / 5.3, `10/10`)**: Validates zero-downtime `E-1` rotation grace, evicted `E-2` `BADCOOKIE` recovery over UDP, and RFC 7873 Section 5.3 `BADCOOKIE` omission over TCP.
- **`INV-6` (RFC 2181 / 5452, `21/21`)**: Enforces atomic pre-commit bailiwick sanitization across Answer, Authority, and Additional records; during initial audit development, `INV-6` exposed and eliminated a partial-commit ordering bug where an in-bailiwick Answer could be cached before rogue Additional glue rejected the packet.
- **`INV-7` (RFC 1035 / 7766, `37/37`)**: Confirms forged `TC=1` frames failing tuple or cookie validation never trigger TCP fallback (`24/24` blocked pre-TCP) while authentic `TC=1` triggers stream recovery (`12/12`).
- **`INV-8` (RFC 7873 Sec. 5.4, `24/24`)**: Verifies isolated `/24` unauthenticated vs authenticated RRL buckets, identical-tuple throttling, TCP bypass, and `assert_isolated_endpoint` rejection of host NIC or non-temporary UNIX paths.

---

## 4. Conclusion
Combining RFC 5452 `(TXID, port)` entropy, `0x20` bit-5 case randomization, atomic RFC 2181 bailiwick sanitization, RFC 7873 DNS Cookies with dual-secret epoch rotation, adaptive `NORMAL <-> ELEVATED` race escalation, and separated-bucket reflection RRL eliminates blind Kaminsky collisions under constrained NAT pools (`5.50%` down to `0.00%`), exact-tuple oracle leaks (`100.0%` down to `0.0%`), and spoofed `TXT` reflection amplification (`16.67x` down to `0.26x--0.39x`), verified across `8/8` formal security invariants (`281/281` trials) and `28.62` $\mu$s full validation latency.
