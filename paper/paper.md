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
4. **RFC 7873 Cryptographic DNS Cookies & `BADCOOKIE` Recovery**: `DnsCookieEngine` attaches an 8-byte `SipHash-2-4` Client Cookie (`SipHash(K_client, server_ip || client_ip)`) and any cached Server Cookie via EDNS(0) Option Code `10`. Server Cookies pack `version=1 (1 B) || reserved (3 B) || timestamp (4 B)` followed by either an 8-byte `SipHash-2-4` tag (16 B total per RFC 7873 Appendix B.1) or a 16-byte truncated OpenSSL `HMAC-SHA256` tag (24 B total), verified in constant time (`hmac.compare_digest`) with dual-secret rotation grace and `max_cookie_age_s` freshness bounds. Upon receiving `RCODE=23 (BADCOOKIE)` from `AuthoritativeCookieServer`, the resolver caches the signed Server Cookie and retries with a fresh `(TXID, port)` pair (`rebuild_badcookie_retry`). To prevent attacker-induced denial of service, mismatch-burst alerts (`under_race_attack_zones`) record anomaly telemetry without dropping valid cookie-authenticated traffic from the authoritative IP.
5. **RFC 2181 / RFC 5452 Bailiwick Glue Sanitization**: `BailiwickFilter` drops responses containing any Authority or Additional record outside `zone_apex` (`OUT_OF_BAILIWICK_GLUE`).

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

---

## 4. Conclusion
Combining RFC 5452 `(TXID, port)` entropy, `0x20` bit-5 case randomization, RFC 2181 bailiwick sanitization, and RFC 7873 cryptographic DNS Cookies closes both blind Kaminsky race collisions (0.5% to 0.0%) and exact `(TXID, port)` oracle leaks (100.0% to 0.0%) at sub-20 $\mu$s validation cost.
