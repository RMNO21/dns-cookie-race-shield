# DNS-Cookie-Race-Shield Protocol & Defense Architecture

## Threat Model: Kaminsky Fast-Race Cache Poisoning
Standard recursive DNS resolution over UDP (RFC 1035) exposes caches to off-path response spoofing whenever an attacker can induce a cache miss for randomized subdomains (`<rand>.target.example`) and race forged authoritative responses against the upstream server. If a forged packet matches the resolver's pending `(txid, dest_port, qname, qtype)` tuple before the genuine authoritative reply arrives, the attacker can inject rogue `NS` delegation records and glue `A` records to hijack the entire parent zone.

## Wire Framing & Cryptographic Primitives (`dns_codec.py`)
1. **RFC 1035 Wire Codec with Exact-Case Compression**: `DnsWireCodec` encodes and decodes the 12-byte DNS header (`!HHHHHH`), pointer-compressed domain labels with cycle-guarded decompression, standard `A`/`AAAA`/`NS`/`CNAME`/`TXT` resource records, and RFC 6891 `OPT` (`TYPE=41`) pseudo-records carrying extended 12-bit RCODEs (`BADCOOKIE = 23`). Label compression keys suffixes by exact ASCII case so `draft-vixie-dnsext-dns0x20` bit patterns remain intact on the wire.
2. **RFC 7873 EDNS(0) Option Code 10 (`COOKIE`)**: Encapsulates an 8-byte Client Cookie (`client_cookie`) and an optional 8-to-32-byte Server Cookie (`server_cookie`).
3. **Dual PRF Cookie Backends (`DnsCookieEngine`)**:
   - **SipHash-2-4 (RFC 7873 Appendix B.1)**: Produces a 16-byte Server Cookie (`version=1 (1B) || reserved (3B) || timestamp (4B) || SipHash-2-4(secret_16, client_cookie || meta || client_ip)`).
   - **OpenSSL HMAC-SHA256**: Produces a 24-byte Server Cookie (`meta (8B) || HMAC-SHA256(secret_32, ...)[0:16]`) using C-backed `cryptography` bindings.
   - **Dual-Secret Rotation**: Retains `_prev_server_secret` across key rotations and enforces `max_cookie_age_s` freshness with constant-time `hmac.compare_digest`.

## Ordered Pre-Cache Validation Pipeline (`ShieldedRecursiveResolver`)
Incoming UDP datagrams pass through sequential validation gates prior to cache insertion:
1. **Wire & Flag Integrity**: Rejects truncated packets and cyclic compression pointers (`MALFORMED_WIRE`), and drops queries sent to the response path (`NOT_RESPONSE`).
2. **RFC 5452 Tuple & Entropy Binding**: Requires CSPRNG 16-bit `txid`, randomized ephemeral UDP source port (`[1024, 65535]`), and exact `(txid, dest_port, canonical_qname, qtype, server_ip, server_port)` match (`TXID_MISMATCH`, `PORT_MISMATCH`, `TUPLE_MISMATCH`).
3. **draft-vixie-dnsext-dns0x20 Mixed-Case Echo**: Randomizes bit-5 casing across all ASCII letters in outbound `QNAME`s and requires exact bit-for-bit echo (`CASE_0X20_MISMATCH`).
4. **RFC 7873 Client Cookie & `BADCOOKIE` Recovery**: Verifies the 8-byte Client Cookie in constant time (`COOKIE_MISSING`, `COOKIE_MISMATCH`). On `RCODE=23 (BADCOOKIE)`, caches the returned Server Cookie and re-issues the query with a fresh `(txid, src_port)` pair.
5. **RFC 2181 / RFC 5452 Bailiwick Sanitization**: Rejects any Answer, Authority, or Additional record outside `zone_apex` (`OUT_OF_BAILIWICK_GLUE`) before touching the LRU cache.

## Host Network Safety Isolation
All live socket evaluations (`IsolatedLoopbackDnsHarness`) bind strictly to ephemeral `127.0.0.1` loopback high ports and never read, write, or alter host interfaces (`wlo1`), default routes, or `/etc/resolv.conf`.
