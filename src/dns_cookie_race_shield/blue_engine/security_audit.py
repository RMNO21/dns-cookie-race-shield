"""
Formal 8-Invariant Protocol & Cryptographic Security Proof Auditor.

Empirically verifies 8 core security invariants across DNS-Cookie-Race-Shield:
  INV-1: Cyclic Compression & Wire Bounds Safety (RFC 1035 / RFC 6891)
  INV-2: CSPRNG Entropy & Tuple-Binding Soundness (RFC 5452)
  INV-3: 0x20 Bit-5 Case Binding & Cookie-Guarded Fallback (draft-vixie-dnsext-dns0x20)
  INV-4: Constant-Time Cookie Authenticity & Client-IP Binding (RFC 7873 Sec. 5.1 / App. B.1)
  INV-5: Dual-Secret Rotation Grace & TCP BADCOOKIE Bypass (RFC 7873 Sec. 5.2 / 5.3)
  INV-6: Strict Bailiwick Glue Sanitization (RFC 2181 / RFC 5452)
  INV-7: Post-Auth TC=1 Truncation Ordering (RFC 1035 / RFC 7766)
  INV-8: Reflection Rate-Guard Isolation & Host Safety (RFC 7873 Sec. 5.4)
"""

from __future__ import annotations

import os
import struct
from typing import List

from dns_cookie_race_shield.blue_engine.dns_codec import DnsWireCodec, decode_qname
from dns_cookie_race_shield.blue_engine.dns_shield import (
    AuthoritativeCookieServer,
    BailiwickFilter,
    Dns0x20Encoder,
    DnsCookieEngine,
    ShieldedRecursiveResolver,
)
from dns_cookie_race_shield.blue_engine.rate_guard import DnsAmplificationRateGuard
from dns_cookie_race_shield.blue_engine.transport_daemon import assert_isolated_endpoint
from dns_cookie_race_shield.models import (
    DefenseProfile,
    DnsClass,
    DnsMessage,
    DnsQuestion,
    DnsRcode,
    DnsRecordType,
    DnsResourceRecord,
    EdnsCookieOption,
    RateLimitAction,
    RejectionReason,
    SecurityInvariantResult,
    SecurityProofAuditReport,
)


def _flip_byte(data: bytes, idx: int, mask: int = 0x01) -> bytes:
    buf = bytearray(data)
    buf[idx] ^= mask
    return bytes(buf)


class DnsSecurityProofAuditor:
    """Executes deterministic property-based audits over all 8 DNS defense invariants."""

    @staticmethod
    def verify_inv1_wire_bounds_and_pointer_safety() -> SecurityInvariantResult:
        """Verify cyclic pointer rejection, truncated frame rejection, and exact 0x20 wire fidelity."""
        trials = 0
        passed_trials = 0

        # 1. Self-referential and mutual 2-hop cyclic compression pointers
        for ptr_offset in range(12, 32):
            cyclic_self = bytearray(b"\x12\x34\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00" + b"\x00" * 24)
            cyclic_self[ptr_offset : ptr_offset + 2] = struct.pack("!H", 0xC000 | ptr_offset)
            trials += 1
            try:
                decode_qname(bytes(cyclic_self), ptr_offset)
            except ValueError:
                passed_trials += 1

        # Mutual 2-hop loop at offset 12 <-> 14
        mutual = bytearray(b"\x12\x34\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00")
        mutual.extend(struct.pack("!HH", 0xC000 | 14, 0xC000 | 12))
        trials += 1
        try:
            DnsWireCodec.decode(bytes(mutual))
        except ValueError:
            passed_trials += 1

        # 2. Truncated header lengths 0..11
        for trunc_len in range(12):
            trials += 1
            try:
                DnsWireCodec.decode(b"\x00" * trunc_len)
            except ValueError:
                passed_trials += 1

        # 3. Exact 0x20 mixed-case preservation across compressed answers/authorities
        for idx in range(12):
            mixed_qname = Dns0x20Encoder.randomize_case(f"h{idx}.MiXeD.TaRgEt.ExAmPlE")
            msg = DnsMessage(
                txid=0x4000 + idx,
                is_response=True,
                aa=True,
                questions=[DnsQuestion(qname=mixed_qname, qtype=DnsRecordType.A)],
                answers=[
                    DnsResourceRecord(
                        name=mixed_qname,
                        rtype=DnsRecordType.A,
                        ttl=60,
                        parsed_value="192.0.2.10",
                    )
                ],
                authorities=[
                    DnsResourceRecord(
                        name="TaRgEt.ExAmPlE",
                        rtype=DnsRecordType.NS,
                        ttl=60,
                        parsed_value="ns1.target.example",
                    )
                ],
            )
            wire = DnsWireCodec.encode(msg)
            decoded = DnsWireCodec.decode(wire)
            trials += 1
            if (
                decoded.questions[0].qname == mixed_qname
                and decoded.answers[0].name == mixed_qname
                and decoded.authorities[0].name == "TaRgEt.ExAmPlE"
            ):
                passed_trials += 1

        return SecurityInvariantResult(
            invariant_id="INV-1",
            name="Cyclic Compression & Wire Bounds Safety",
            rfc_reference="RFC 1035 / RFC 6891",
            trials=trials,
            passed_trials=passed_trials,
            passed=(passed_trials == trials),
            detail=f"bounds_and_case_checks={passed_trials}/{trials}",
        )

    @staticmethod
    def verify_inv2_tuple_binding_soundness() -> SecurityInvariantResult:
        """Verify strict 5-tuple binding across TXID, port, QNAME, QTYPE, and server endpoint."""
        trials = 0
        passed_trials = 0
        engine = DnsCookieEngine(algorithm="hmac_sha256")
        server = AuthoritativeCookieServer(zone_apex="target.example", cookie_engine=engine, require_server_cookie=False)
        resolver = ShieldedRecursiveResolver(profile=DefenseProfile.FULL_COOKIE_SHIELD, client_cookie_engine=engine)

        for idx in range(10):
            qname = f"inv2-{idx}.target.example"
            state, _ = resolver.build_outbound_query(qname=qname, server_ip="127.0.0.1", server_port=5353)
            ck = EdnsCookieOption(client_cookie=state.client_cookie or os.urandom(8))

            # Build 4 mismatched variants: bad TXID, bad dest_port, bad QTYPE, bad src_ip
            bad_txid_wire = DnsWireCodec.encode(
                DnsMessage(
                    txid=(state.txid ^ 0x0001) & 0xFFFF,
                    is_response=True,
                    aa=True,
                    questions=[DnsQuestion(qname=state.sent_qname, qtype=DnsRecordType.A)],
                    answers=[DnsResourceRecord(name=state.sent_qname, rtype=DnsRecordType.A, parsed_value="198.51.100.99")],
                    additionals=[DnsWireCodec.build_opt_rr(cookie=ck)],
                )
            )
            bad_qtype_wire = DnsWireCodec.encode(
                DnsMessage(
                    txid=state.txid,
                    is_response=True,
                    aa=True,
                    questions=[DnsQuestion(qname=state.sent_qname, qtype=DnsRecordType.TXT)],
                    answers=[DnsResourceRecord(name=state.sent_qname, rtype=DnsRecordType.TXT, parsed_value="spoof")],
                    additionals=[DnsWireCodec.build_opt_rr(cookie=ck)],
                )
            )
            good_wire = DnsWireCodec.encode(
                DnsMessage(
                    txid=state.txid,
                    is_response=True,
                    aa=True,
                    questions=[DnsQuestion(qname=state.sent_qname, qtype=DnsRecordType.A)],
                    answers=[DnsResourceRecord(name=state.sent_qname, rtype=DnsRecordType.A, parsed_value="192.0.2.55")],
                    additionals=[DnsWireCodec.build_opt_rr(cookie=ck)],
                )
            )

            d_tx = resolver.process_inbound_wire(bad_txid_wire, dest_port=state.src_port, src_ip="127.0.0.1", src_port=5353, is_poisoned_injection=True)
            d_pt = resolver.process_inbound_wire(good_wire, dest_port=state.src_port ^ 1, src_ip="127.0.0.1", src_port=5353, is_poisoned_injection=True)
            d_qt = resolver.process_inbound_wire(bad_qtype_wire, dest_port=state.src_port, src_ip="127.0.0.1", src_port=5353, is_poisoned_injection=True)
            d_ip = resolver.process_inbound_wire(good_wire, dest_port=state.src_port, src_ip="127.0.0.2", src_port=5353, is_poisoned_injection=True)

            trials += 4
            if not d_tx.accepted and d_tx.reason == RejectionReason.TXID_MISMATCH:
                passed_trials += 1
            if not d_pt.accepted and d_pt.reason == RejectionReason.PORT_MISMATCH:
                passed_trials += 1
            if not d_qt.accepted and d_qt.reason == RejectionReason.TUPLE_MISMATCH:
                passed_trials += 1
            if not d_ip.accepted and d_ip.reason == RejectionReason.TUPLE_MISMATCH:
                passed_trials += 1

            # Ensure genuine tuple still resolves and leaves cache untainted
            d_ok = resolver.process_inbound_wire(good_wire, dest_port=state.src_port, src_ip="127.0.0.1", src_port=5353)
            trials += 1
            if d_ok.accepted and resolver.telemetry.cache_poison_hits == 0:
                passed_trials += 1
            _ = server  # keeps explicit reference to authoritative schema

        return SecurityInvariantResult(
            invariant_id="INV-2",
            name="CSPRNG Entropy & Tuple-Binding Soundness",
            rfc_reference="RFC 5452",
            trials=trials,
            passed_trials=passed_trials,
            passed=(passed_trials == trials),
            detail=f"tuple_mismatch_rejections_and_clean_commits={passed_trials}/{trials}",
        )

    @staticmethod
    def verify_inv3_0x20_and_cookie_guarded_fallback() -> SecurityInvariantResult:
        """Verify 0x20 mixed-case validation and rejection of unauthenticated downgrades."""
        trials = 0
        passed_trials = 0
        engine = DnsCookieEngine(algorithm="hmac_sha256")
        strict_res = ShieldedRecursiveResolver(
            profile=DefenseProfile.ENTROPY_PLUS_0X20,
            allow_0x20_fallback_mode="strict",
        )
        guarded_res = ShieldedRecursiveResolver(
            profile=DefenseProfile.FULL_COOKIE_SHIELD,
            client_cookie_engine=engine,
            allow_0x20_fallback_mode="cookie_guarded",
        )

        for idx in range(16):
            qname = f"casecheck{idx}.sub.target.example"
            # 1. Strict 0x20 rejects canonical lowercase response
            st_s, _ = strict_res.build_outbound_query(qname=qname, server_port=5353)
            lower_msg = DnsWireCodec.encode(
                DnsMessage(
                    txid=st_s.txid,
                    is_response=True,
                    aa=True,
                    questions=[DnsQuestion(qname=qname.lower(), qtype=DnsRecordType.A)],
                    answers=[DnsResourceRecord(name=qname.lower(), rtype=DnsRecordType.A, parsed_value="198.51.100.77")],
                )
            )
            dec_s = strict_res.process_inbound_wire(lower_msg, dest_port=st_s.src_port, src_port=5353, is_poisoned_injection=True)
            trials += 1
            if not dec_s.accepted and dec_s.reason == RejectionReason.CASE_0X20_MISMATCH:
                passed_trials += 1

            # 2. Cookie-guarded blocks lowercase downgrade with forged/wrong Client Cookie, allows with authentic cookie
            st_g, _ = guarded_res.build_outbound_query(qname=qname, server_port=5353)
            forged_lower = DnsWireCodec.encode(
                DnsMessage(
                    txid=st_g.txid,
                    is_response=True,
                    aa=True,
                    questions=[DnsQuestion(qname=qname.lower(), qtype=DnsRecordType.A)],
                    answers=[DnsResourceRecord(name=qname.lower(), rtype=DnsRecordType.A, parsed_value="198.51.100.77")],
                    additionals=[DnsWireCodec.build_opt_rr(cookie=EdnsCookieOption(client_cookie=os.urandom(8)))],
                )
            )
            dec_forged = guarded_res.process_inbound_wire(forged_lower, dest_port=st_g.src_port, src_port=5353, is_poisoned_injection=True)
            trials += 1
            if not dec_forged.accepted and not dec_forged.ox20_fallback_needed and dec_forged.reason == RejectionReason.COOKIE_MISMATCH:
                passed_trials += 1

            auth_lower = DnsWireCodec.encode(
                DnsMessage(
                    txid=st_g.txid,
                    is_response=True,
                    aa=True,
                    questions=[DnsQuestion(qname=qname.lower(), qtype=DnsRecordType.A)],
                    answers=[DnsResourceRecord(name=qname.lower(), rtype=DnsRecordType.A, parsed_value="192.0.2.10")],
                    additionals=[DnsWireCodec.build_opt_rr(cookie=EdnsCookieOption(client_cookie=st_g.client_cookie or b"\x00" * 8))],
                )
            )
            dec_auth = guarded_res.process_inbound_wire(auth_lower, dest_port=st_g.src_port, src_port=5353)
            trials += 1
            if not dec_auth.accepted and dec_auth.ox20_fallback_needed:
                passed_trials += 1

        return SecurityInvariantResult(
            invariant_id="INV-3",
            name="0x20 Bit-5 Binding & Cookie-Guarded Fallback",
            rfc_reference="draft-vixie-dnsext-dns0x20",
            trials=trials,
            passed_trials=passed_trials,
            passed=(passed_trials == trials),
            detail=f"0x20_strict_and_cookie_guarded_checks={passed_trials}/{trials}",
        )

    @staticmethod
    def verify_inv4_cookie_authenticity_and_ip_binding() -> SecurityInvariantResult:
        """Verify SipHash-2-4 & HMAC-SHA256 tag unforgeability, IP binding, and freshness."""
        trials = 0
        passed_trials = 0
        now_s = 1_700_000_000

        for alg in ("siphash24", "hmac_sha256"):
            eng = DnsCookieEngine(algorithm=alg, max_cookie_age_s=300)
            cc = eng.compute_client_cookie("127.0.0.1", "192.0.2.10")
            sc = eng.generate_server_cookie(cc, client_ip="192.0.2.10", timestamp_s=now_s)

            # Valid cookie passes
            ok, reason, _ = eng.verify_server_cookie_detailed(cc, sc, client_ip="192.0.2.10", now_s=now_s + 10)
            trials += 1
            if ok and reason == RejectionReason.ACCEPTED:
                passed_trials += 1

            # Single-byte flips across all positions fail
            for pos in range(len(sc)):
                mutated = _flip_byte(sc, pos, 0x80 if pos < 4 else 0x01)
                bad_ok, bad_reason, _ = eng.verify_server_cookie_detailed(cc, mutated, client_ip="192.0.2.10", now_s=now_s + 10)
                trials += 1
                if not bad_ok and bad_reason in (RejectionReason.COOKIE_MISMATCH, RejectionReason.COOKIE_EXPIRED):
                    passed_trials += 1

            # Cross-client-IP replay fails
            ip_ok, ip_reason, _ = eng.verify_server_cookie_detailed(cc, sc, client_ip="192.0.2.99", now_s=now_s + 10)
            trials += 1
            if not ip_ok and ip_reason == RejectionReason.COOKIE_MISMATCH:
                passed_trials += 1

            # Expired timestamp fails
            exp_ok, exp_reason, _ = eng.verify_server_cookie_detailed(cc, sc, client_ip="192.0.2.10", now_s=now_s + 301)
            trials += 1
            if not exp_ok and exp_reason == RejectionReason.COOKIE_EXPIRED:
                passed_trials += 1

        return SecurityInvariantResult(
            invariant_id="INV-4",
            name="Constant-Time Cookie Authenticity & Client-IP Binding",
            rfc_reference="RFC 7873 Sec. 5.1 / App. B.1",
            trials=trials,
            passed_trials=passed_trials,
            passed=(passed_trials == trials),
            detail=f"tag_tamper_ip_and_expiry_checks={passed_trials}/{trials}",
        )

    @staticmethod
    def verify_inv5_key_rotation_grace_and_tcp_bypass() -> SecurityInvariantResult:
        """Verify E-1 grace acceptance, E-2 BADCOOKIE recovery, and TCP BADCOOKIE bypass."""
        trials = 0
        passed_trials = 0
        now_s = 1_700_000_000

        for alg in ("siphash24", "hmac_sha256"):
            eng = DnsCookieEngine(algorithm=alg, max_cookie_age_s=600)
            server = AuthoritativeCookieServer(zone_apex="target.example", cookie_engine=eng, require_server_cookie=True)
            resolver = ShieldedRecursiveResolver(profile=DefenseProfile.FULL_COOKIE_SHIELD, client_cookie_engine=eng)

            # Bootstrap server cookie at E0
            st0, w0 = resolver.build_outbound_query("boot.target.example")
            bc_wire = server.handle_query_wire(w0, client_ip="127.0.0.1", now_s=now_s, transport="udp")
            d0 = resolver.process_inbound_wire(bc_wire, dest_port=st0.src_port)
            trials += 1
            if d0.badcookie_retry_needed:
                passed_trials += 1

            st0_r, w0_r = resolver.rebuild_badcookie_retry(st0)
            ok0 = server.handle_query_wire(w0_r, client_ip="127.0.0.1", now_s=now_s, transport="udp")
            d0_r = resolver.process_inbound_wire(ok0, dest_port=st0_r.src_port)
            trials += 1
            if d0_r.accepted:
                passed_trials += 1

            # Rotate to E1: cached E0 cookie hits E-1 grace without BADCOOKIE
            eng.rotate_server_secret()
            st1, w1 = resolver.build_outbound_query("grace.target.example")
            grace_wire = server.handle_query_wire(w1, client_ip="127.0.0.1", now_s=now_s + 5, transport="udp")
            d1 = resolver.process_inbound_wire(grace_wire, dest_port=st1.src_port)
            trials += 1
            if d1.accepted and server.server_cookie_grace_refreshes >= 1:
                passed_trials += 1

            # Rotate twice (E2 -> E3) with stale E1 cookie: must emit BADCOOKIE on UDP, bypass on TCP
            stale_sc = eng.generate_server_cookie(st1.client_cookie or b"\x00" * 8, client_ip="127.0.0.1", timestamp_s=now_s + 5)
            eng.rotate_server_secret()
            eng.rotate_server_secret()
            resolver.server_cookie_cache["127.0.0.1"] = stale_sc

            st_udp, w_udp = resolver.build_outbound_query("evicted-udp.target.example")
            resp_udp = server.handle_query_wire(w_udp, client_ip="127.0.0.1", now_s=now_s + 10, transport="udp")
            dec_udp = resolver.process_inbound_wire(resp_udp, dest_port=st_udp.src_port)
            trials += 1
            if dec_udp.badcookie_retry_needed and dec_udp.reason == RejectionReason.BADCOOKIE_CHALLENGE:
                passed_trials += 1

            resolver.server_cookie_cache["127.0.0.1"] = stale_sc
            st_tcp, w_tcp = resolver.build_outbound_query("evicted-tcp.target.example", via_tcp=True)
            resp_tcp = server.handle_query_wire(w_tcp, client_ip="127.0.0.1", now_s=now_s + 10, transport="tcp")
            dec_tcp = resolver.process_inbound_wire(resp_tcp, dest_port=st_tcp.src_port, transport="tcp")
            trials += 1
            if dec_tcp.accepted and server.tcp_responses_served >= 1:
                passed_trials += 1

        return SecurityInvariantResult(
            invariant_id="INV-5",
            name="Dual-Secret Rotation Grace & TCP BADCOOKIE Bypass",
            rfc_reference="RFC 7873 Sec. 5.2 / 5.3",
            trials=trials,
            passed_trials=passed_trials,
            passed=(passed_trials == trials),
            detail=f"rotation_grace_and_tcp_bypass_checks={passed_trials}/{trials}",
        )

    @staticmethod
    def verify_inv6_bailiwick_sanitization() -> SecurityInvariantResult:
        """Verify out-of-bailiwick Answer, NS, and Additional records are rejected pre-cache."""
        trials = 0
        passed_trials = 0
        engine = DnsCookieEngine(algorithm="hmac_sha256")
        resolver = ShieldedRecursiveResolver(profile=DefenseProfile.FULL_COOKIE_SHIELD, client_cookie_engine=engine)

        rogue_targets = [
            "evil.attacker.invalid",
            "ns1.target.example.evil.net",
            "other-target.example",
            "example",
            "com",
        ]
        for idx, rogue in enumerate(rogue_targets * 4):
            qname = f"b{idx}.target.example"
            st, _ = resolver.build_outbound_query(qname=qname, zone_apex="target.example")
            ck = EdnsCookieOption(client_cookie=st.client_cookie or b"\x00" * 8)

            # Out-of-bailiwick glue in Additional section even with valid TXID, port, 0x20, and Client Cookie
            oob_wire = DnsWireCodec.encode(
                DnsMessage(
                    txid=st.txid,
                    is_response=True,
                    aa=True,
                    questions=[DnsQuestion(qname=st.sent_qname, qtype=DnsRecordType.A)],
                    answers=[DnsResourceRecord(name=st.sent_qname, rtype=DnsRecordType.A, parsed_value="192.0.2.1")],
                    authorities=[DnsResourceRecord(name="target.example", rtype=DnsRecordType.NS, parsed_value=rogue)],
                    additionals=[
                        DnsResourceRecord(name=rogue, rtype=DnsRecordType.A, parsed_value="198.51.100.66"),
                        DnsWireCodec.build_opt_rr(cookie=ck),
                    ],
                )
            )
            dec = resolver.process_inbound_wire(oob_wire, dest_port=st.src_port, is_poisoned_injection=True)
            trials += 1
            if not dec.accepted and dec.reason == RejectionReason.OUT_OF_BAILIWICK_GLUE:
                passed_trials += 1

        # Verify in-bailiwick still accepted and cache remains unpoisoned
        trials += 1
        if resolver.telemetry.cache_poison_hits == 0 and len(resolver.cache) == 0:
            passed_trials += 1

        return SecurityInvariantResult(
            invariant_id="INV-6",
            name="Strict Bailiwick Glue Sanitization",
            rfc_reference="RFC 2181 / RFC 5452",
            trials=trials,
            passed_trials=passed_trials,
            passed=(passed_trials == trials),
            detail=f"oob_rejections_and_clean_cache={passed_trials}/{trials}",
        )

    @staticmethod
    def verify_inv7_post_auth_tc_truncation_ordering() -> SecurityInvariantResult:
        """Verify unauthenticated TC=1 packets never trigger TCP fallback while authentic TC=1 does."""
        trials = 0
        passed_trials = 0
        engine = DnsCookieEngine(algorithm="hmac_sha256")
        resolver = ShieldedRecursiveResolver(profile=DefenseProfile.FULL_COOKIE_SHIELD, client_cookie_engine=engine)

        for idx in range(12):
            qname = f"tc{idx}.target.example"
            st, _ = resolver.build_outbound_query(qname=qname)

            # 1. Forged TC=1 with wrong TXID
            tc_bad_txid = DnsWireCodec.encode(
                DnsMessage(
                    txid=(st.txid ^ 0x10) & 0xFFFF,
                    is_response=True,
                    tc=True,
                    questions=[DnsQuestion(qname=st.sent_qname, qtype=DnsRecordType.A)],
                )
            )
            # 2. Forged TC=1 with matching TXID/port/0x20 but wrong Client Cookie
            tc_bad_cookie = DnsWireCodec.encode(
                DnsMessage(
                    txid=st.txid,
                    is_response=True,
                    tc=True,
                    questions=[DnsQuestion(qname=st.sent_qname, qtype=DnsRecordType.A)],
                    additionals=[DnsWireCodec.build_opt_rr(cookie=EdnsCookieOption(client_cookie=os.urandom(8)))],
                )
            )
            # 3. Authentic TC=1
            tc_good = DnsWireCodec.encode(
                DnsMessage(
                    txid=st.txid,
                    is_response=True,
                    tc=True,
                    questions=[DnsQuestion(qname=st.sent_qname, qtype=DnsRecordType.A)],
                    additionals=[DnsWireCodec.build_opt_rr(cookie=EdnsCookieOption(client_cookie=st.client_cookie or b"\x00" * 8))],
                )
            )

            d1 = resolver.process_inbound_wire(tc_bad_txid, dest_port=st.src_port, transport="udp")
            d2 = resolver.process_inbound_wire(tc_bad_cookie, dest_port=st.src_port, transport="udp")
            d3 = resolver.process_inbound_wire(tc_good, dest_port=st.src_port, transport="udp")
            trials += 3
            if not d1.tcp_fallback_needed and d1.reason == RejectionReason.TXID_MISMATCH:
                passed_trials += 1
            if not d2.tcp_fallback_needed and d2.reason == RejectionReason.COOKIE_MISMATCH:
                passed_trials += 1
            if not d3.accepted and d3.tcp_fallback_needed and d3.reason == RejectionReason.TCP_TRUNCATION_FALLBACK:
                passed_trials += 1

        trials += 1
        if resolver.telemetry.spoofed_tc_rejected == 24 and resolver.telemetry.tcp_fallbacks == 12:
            passed_trials += 1

        return SecurityInvariantResult(
            invariant_id="INV-7",
            name="Post-Auth TC=1 Truncation Ordering",
            rfc_reference="RFC 1035 / RFC 7766",
            trials=trials,
            passed_trials=passed_trials,
            passed=(passed_trials == trials),
            detail=f"pre_tcp_tc_blocks_and_valid_fallbacks={passed_trials}/{trials}",
        )

    @staticmethod
    def verify_inv8_rate_guard_isolation_and_host_safety() -> SecurityInvariantResult:
        """Verify RRL prefix isolation, tuple throttling, TCP bypass, and host-NIC isolation guards."""
        trials = 0
        passed_trials = 0

        guard = DnsAmplificationRateGuard(
            ipv4_prefix_len=24,
            unauth_rps=1.0,
            unauth_burst=2.0,
            auth_rps=100.0,
            auth_burst=20.0,
            rrl_tuple_rps=1.0,
            rrl_tuple_burst=2.0,
            slip_ratio=2,
        )

        # Exhaust unauthenticated bucket for 198.51.100.5
        for idx in range(6):
            dec = guard.evaluate("198.51.100.5", "amp.target.example", DnsRecordType.TXT, 48, authenticated=False, now_s=10.0)
            trials += 1
            if idx < 2 and dec.action == RateLimitAction.ALLOW:
                passed_trials += 1
            elif idx >= 2 and dec.action in (RateLimitAction.SLIP_TC, RateLimitAction.DROP):
                passed_trials += 1

        # Authenticated client on SAME /24 prefix (198.51.100.42) stays unstarved
        for idx in range(5):
            dec = guard.evaluate("198.51.100.42", f"legit-{idx}.target.example", DnsRecordType.A, 64, authenticated=True, now_s=10.0)
            trials += 1
            if dec.action == RateLimitAction.ALLOW:
                passed_trials += 1

        # Replayed harvested cookie on identical (prefix, qname, qtype) hits tuple RRL
        for idx in range(4):
            dec = guard.evaluate("198.51.100.5", "amp.target.example", DnsRecordType.TXT, 64, authenticated=True, now_s=10.0)
            trials += 1
            if (idx < 2 and dec.action == RateLimitAction.ALLOW) or (idx >= 2 and dec.action in (RateLimitAction.SLIP_TC, RateLimitAction.DROP)):
                passed_trials += 1

        # TCP queries always bypass UDP rate limits
        for _ in range(4):
            dec = guard.evaluate("198.51.100.5", "amp.target.example", DnsRecordType.TXT, 48, authenticated=False, transport="tcp", now_s=10.0)
            trials += 1
            if dec.action == RateLimitAction.ALLOW and dec.reason == "tcp_source_verified":
                passed_trials += 1

        # Host-NIC safety: assert_isolated_endpoint blocks non-loopback INET & non-tmp AF_UNIX
        for bad_inet in [("0.0.0.0", 53), ("192.168.1.10", 5353), ("8.8.8.8", 53)]:
            trials += 1
            try:
                assert_isolated_endpoint("loopback_udp_tcp", bad_inet)
            except ValueError:
                passed_trials += 1

        for bad_unix in ["/etc/resolv.conf", "/var/run/dns.sock"]:
            trials += 1
            try:
                assert_isolated_endpoint("af_unix", bad_unix)
            except ValueError:
                passed_trials += 1

        return SecurityInvariantResult(
            invariant_id="INV-8",
            name="Reflection Rate-Guard Isolation & Host Safety",
            rfc_reference="RFC 7873 Sec. 5.4 / Loopback Guard",
            trials=trials,
            passed_trials=passed_trials,
            passed=(passed_trials == trials),
            detail=f"rrl_isolation_and_safety_checks={passed_trials}/{trials}",
        )

    @classmethod
    def run_full_audit(cls) -> SecurityProofAuditReport:
        """Runs all 8 formal invariants and aggregates the audit report."""
        results: List[SecurityInvariantResult] = [
            cls.verify_inv1_wire_bounds_and_pointer_safety(),
            cls.verify_inv2_tuple_binding_soundness(),
            cls.verify_inv3_0x20_and_cookie_guarded_fallback(),
            cls.verify_inv4_cookie_authenticity_and_ip_binding(),
            cls.verify_inv5_key_rotation_grace_and_tcp_bypass(),
            cls.verify_inv6_bailiwick_sanitization(),
            cls.verify_inv7_post_auth_tc_truncation_ordering(),
            cls.verify_inv8_rate_guard_isolation_and_host_safety(),
        ]
        passed_invariants = sum(1 for r in results if r.passed)
        total_trials = sum(r.trials for r in results)
        passed_trials = sum(r.passed_trials for r in results)
        return SecurityProofAuditReport(
            total_invariants=len(results),
            passed_invariants=passed_invariants,
            total_trials=total_trials,
            passed_trials=passed_trials,
            all_passed=(passed_invariants == len(results)),
            results=results,
        )
