"""Stage 1 unit and integration tests for DNS-Cookie-Race-Shield."""

from __future__ import annotations

import os
import struct

import pytest

from dns_cookie_race_shield.blue_engine import (
    AuthoritativeCookieServer,
    BailiwickFilter,
    Dns0x20Encoder,
    DnsCookieEngine,
    DnsWireCodec,
    ShieldedRecursiveResolver,
    siphash24,
)
from dns_cookie_race_shield.models import (
    DefenseProfile,
    DnsClass,
    DnsMessage,
    DnsQuestion,
    DnsRcode,
    DnsRecordType,
    DnsResourceRecord,
    EdnsCookieOption,
    RejectionReason,
)
from dns_cookie_race_shield.red_engine import DnsRaceEvaluator, IsolatedLoopbackDnsHarness


def test_siphash24_official_vector_and_wire_codec_roundtrip() -> None:
    key = bytes(range(16))
    msg = bytes(range(15))
    # Official SipHash-2-4 test vector: 0xa129ca6149be45e5 (little-endian bytes)
    digest = siphash24(key, msg)
    assert digest == bytes.fromhex("e545be4961ca29a1")

    cookie = EdnsCookieOption(client_cookie=b"\x01\x02\x03\x04\x05\x06\x07\x08", server_cookie=b"\xaa" * 16)
    pkt = DnsMessage(
        txid=0x4A2B,
        is_response=True,
        aa=True,
        rcode=DnsRcode.BADCOOKIE,
        questions=[DnsQuestion(qname="wWw.TaRgEt.ExAmPlE", qtype=DnsRecordType.A)],
        answers=[
            DnsResourceRecord(
                name="wWw.TaRgEt.ExAmPlE",
                rtype=DnsRecordType.A,
                ttl=120,
                parsed_value="192.0.2.10",
            )
        ],
        authorities=[
            DnsResourceRecord(
                name="target.example",
                rtype=DnsRecordType.NS,
                ttl=300,
                parsed_value="ns1.target.example",
            )
        ],
        additionals=[DnsWireCodec.build_opt_rr(cookie=cookie, ext_rcode=DnsRcode.BADCOOKIE >> 4)],
    )
    wire = DnsWireCodec.encode(pkt)
    decoded = DnsWireCodec.decode(wire)
    assert decoded.txid == 0x4A2B
    assert decoded.rcode == DnsRcode.BADCOOKIE
    assert decoded.questions[0].qname == "wWw.TaRgEt.ExAmPlE"
    assert decoded.answers[0].parsed_value == "192.0.2.10"
    assert decoded.authorities[0].parsed_value == "ns1.target.example"
    dec_cookie = decoded.extract_cookie()
    assert dec_cookie == cookie

    # Compression pointer cycle guard
    loop_pkt = struct.pack("!HHHHHH", 1, 0, 1, 0, 0, 0) + b"\xc0\x0c\x00\x01\x00\x01"
    with pytest.raises(ValueError, match="cyclic"):
        DnsWireCodec.decode(loop_pkt)


@pytest.mark.parametrize("algorithm", ["siphash24", "hmac_sha256"])
def test_cookie_engine_rotation_expiry_and_badcookie_recovery(algorithm: str) -> None:
    engine = DnsCookieEngine(algorithm=algorithm, max_cookie_age_s=60)
    cc = engine.compute_client_cookie("127.0.0.1", "127.0.0.1")
    assert len(cc) == 8

    sc = engine.generate_server_cookie(cc, "127.0.0.1", timestamp_s=1000)
    ok, reason = engine.verify_server_cookie(cc, sc, "127.0.0.1", now_s=1010)
    assert ok is True and reason == RejectionReason.ACCEPTED

    # Dual-secret rotation still honors previous secret during grace window
    engine.rotate_server_secret()
    ok_rot, _ = engine.verify_server_cookie(cc, sc, "127.0.0.1", now_s=1020)
    assert ok_rot is True

    # Expired timestamp rejected
    ok_exp, reason_exp = engine.verify_server_cookie(cc, sc, "127.0.0.1", now_s=5000)
    assert ok_exp is False and reason_exp == RejectionReason.COOKIE_EXPIRED

    # Tampered server cookie rejected
    bad_sc = bytearray(sc)
    bad_sc[-1] ^= 0xFF
    ok_bad, reason_bad = engine.verify_server_cookie(cc, bytes(bad_sc), "127.0.0.1", now_s=1010)
    assert ok_bad is False and reason_bad == RejectionReason.COOKIE_MISMATCH

    # BADCOOKIE RCODE 23 challenge-recovery handshake
    auth = AuthoritativeCookieServer("target.example", cookie_engine=engine, require_server_cookie=True)
    resolver = ShieldedRecursiveResolver(profile=DefenseProfile.FULL_COOKIE_SHIELD, client_cookie_engine=engine)
    state, q_wire = resolver.build_outbound_query("host1.target.example")
    resp1 = auth.handle_query_wire(q_wire, client_ip="127.0.0.1")
    dec1 = resolver.process_inbound_wire(resp1, dest_port=state.src_port, src_ip="127.0.0.1", src_port=53)
    assert dec1.accepted is False
    assert dec1.reason == RejectionReason.BADCOOKIE_CHALLENGE
    assert dec1.badcookie_retry_needed is True

    retry_state, retry_wire = resolver.rebuild_badcookie_retry(state)
    resp2 = auth.handle_query_wire(retry_wire, client_ip="127.0.0.1")
    dec2 = resolver.process_inbound_wire(resp2, dest_port=retry_state.src_port, src_ip="127.0.0.1", src_port=53)
    assert dec2.accepted is True
    assert resolver.telemetry.badcookie_recoveries == 1


def test_0x20_case_and_bailiwick_sanitization() -> None:
    randomized = Dns0x20Encoder.randomize_case("alpha.target.example")
    assert randomized.lower() == "alpha.target.example"
    assert Dns0x20Encoder.count_entropy_bits(randomized) == 18
    assert BailiwickFilter.is_in_bailiwick("ns1.target.example", "target.example") is True
    assert BailiwickFilter.is_in_bailiwick("ns-evil.attacker.invalid", "target.example") is False

    resolver = ShieldedRecursiveResolver(profile=DefenseProfile.ENTROPY_PLUS_0X20)
    state, _ = resolver.build_outbound_query("subhost.target.example")
    # Spoofed answer with lowercase QNAME fails 0x20 check
    lower_pkt = DnsWireCodec.encode(
        DnsMessage(
            txid=state.txid,
            is_response=True,
            aa=True,
            questions=[DnsQuestion(qname="subhost.target.example")],
            answers=[DnsResourceRecord(name="subhost.target.example", rtype=DnsRecordType.A, parsed_value="198.51.100.66")],
        )
    )
    dec_case = resolver.process_inbound_wire(lower_pkt, dest_port=state.src_port, src_ip="127.0.0.1", src_port=53)
    assert dec_case.accepted is False
    assert dec_case.reason == RejectionReason.CASE_0X20_MISMATCH

    # Exact-case answer with out-of-bailiwick glue fails BailiwickFilter
    oob_pkt = DnsWireCodec.encode(
        DnsMessage(
            txid=state.txid,
            is_response=True,
            aa=True,
            questions=[DnsQuestion(qname=state.sent_qname)],
            answers=[DnsResourceRecord(name=state.sent_qname, rtype=DnsRecordType.A, parsed_value="192.0.2.100")],
            authorities=[DnsResourceRecord(name="target.example", rtype=DnsRecordType.NS, parsed_value="ns.evil.com")],
            additionals=[DnsResourceRecord(name="ns.evil.com", rtype=DnsRecordType.A, parsed_value="198.51.100.66")],
        )
    )
    dec_oob = resolver.process_inbound_wire(oob_pkt, dest_port=state.src_port, src_ip="127.0.0.1", src_port=53)
    assert dec_oob.accepted is False
    assert dec_oob.reason == RejectionReason.OUT_OF_BAILIWICK_GLUE


def test_kaminsky_race_poisoning_blocked_under_oracle_leak() -> None:
    baseline_rep = DnsRaceEvaluator.run_kaminsky_race_sweep(
        profile=DefenseProfile.BASELINE_STATIC,
        trials=25,
        spoofs_per_trial=32,
        oracle_tuple_leak=False,
    )
    assert baseline_rep.poisoned_trials == 25

    shield_rep = DnsRaceEvaluator.run_kaminsky_race_sweep(
        profile=DefenseProfile.FULL_COOKIE_SHIELD,
        trials=25,
        spoofs_per_trial=32,
        oracle_tuple_leak=True,
    )
    assert shield_rep.poisoned_trials == 0
    assert shield_rep.legitimate_resolved == 25
    assert shield_rep.badcookie_recoveries == 1


def test_isolated_loopback_udp_dns_race() -> None:
    baseline = IsolatedLoopbackDnsHarness.run_live_loopback_race(
        profile=DefenseProfile.BASELINE_STATIC,
        trials=15,
        spoofs_per_trial=24,
    )
    assert baseline.poisoned_trials > 0

    shielded = IsolatedLoopbackDnsHarness.run_live_loopback_race(
        profile=DefenseProfile.FULL_COOKIE_SHIELD,
        trials=15,
        spoofs_per_trial=24,
    )
    assert shielded.poisoned_trials == 0
    assert shielded.legitimate_resolved == 15
