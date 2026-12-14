"""Stage 2 tests: TCP truncation fallback, 0x20-stripping forwarders, and isolated multi-resolver AF_UNIX/loopback stress."""

from __future__ import annotations

import pytest

from dns_cookie_race_shield.blue_engine import (
    AuthoritativeCookieServer,
    DnsCookieEngine,
    DnsWireCodec,
    ShieldedRecursiveResolver,
    assert_isolated_endpoint,
)
from dns_cookie_race_shield.models import (
    DefenseProfile,
    DnsMessage,
    DnsQuestion,
    DnsRcode,
    DnsRecordType,
    DnsResourceRecord,
    RejectionReason,
)
from dns_cookie_race_shield.red_engine import (
    ForwarderStripEvaluator,
    KaminskyRaceSpoofer,
    MultiResolverStressHarness,
)


def test_tcp_framing_multichunk_txt_and_isolation_guards() -> None:
    long_txt = "A" * 310 + "-END"
    msg = DnsMessage(
        txid=0xCAFE,
        is_response=True,
        aa=True,
        questions=[DnsQuestion(qname="bigtxt.target.example", qtype=DnsRecordType.TXT)],
        answers=[DnsResourceRecord(name="bigtxt.target.example", rtype=DnsRecordType.TXT, parsed_value=long_txt)],
    )
    framed = DnsWireCodec.encode_tcp(msg)
    decoded, consumed = DnsWireCodec.decode_tcp(framed)
    assert consumed == len(framed)
    assert decoded.txid == 0xCAFE
    assert decoded.answers[0].parsed_value == long_txt

    # Host network isolation guard must reject non-127.0.0.1 and non-temp AF_UNIX paths
    assert_isolated_endpoint("loopback_udp_tcp", ("127.0.0.1", 5353))
    with pytest.raises(ValueError, match="Unsafe INET"):
        assert_isolated_endpoint("loopback_udp_tcp", ("192.168.1.1", 53))
    with pytest.raises(ValueError, match="Unsafe AF_UNIX"):
        assert_isolated_endpoint("af_unix", "/etc/resolv.conf")


def test_tc_truncation_fallback_and_forged_tc_immunity() -> None:
    engine = DnsCookieEngine(algorithm="hmac_sha256")
    auth = AuthoritativeCookieServer(
        zone_apex="target.example",
        cookie_engine=engine,
        require_server_cookie=True,
        max_udp_payload=512,
    )
    auth.set_multi_records(
        "bigtxt.target.example",
        DnsRecordType.TXT,
        [f"seg-{i}:" + ("Z" * 180) for i in range(5)],
    )
    resolver = ShieldedRecursiveResolver(
        profile=DefenseProfile.FULL_COOKIE_SHIELD,
        client_cookie_engine=engine,
        udp_payload_size=512,
    )
    spoofer = KaminskyRaceSpoofer(zone_apex="target.example", seed=7)

    state, q_wire = resolver.build_outbound_query("bigtxt.target.example", qtype=DnsRecordType.TXT)

    # Off-path forged TC=1 packet without valid cookie must be rejected BEFORE TCP fallback
    forged_tc = spoofer.craft_poison_response(
        qname=state.sent_qname,
        txid=state.txid,
        qtype=DnsRecordType.TXT,
        tc=True,
    )
    dec_forged = resolver.process_inbound_wire(
        forged_tc, dest_port=state.src_port, src_ip="127.0.0.1", src_port=53, transport="udp"
    )
    assert dec_forged.accepted is False
    assert dec_forged.tcp_fallback_needed is False
    assert resolver.telemetry.spoofed_tc_rejected == 1
    assert resolver.telemetry.tcp_fallbacks == 0

    # Legitimate UDP query triggers BADCOOKIE -> retry -> TC=1 truncation -> TCP recovery
    resp_bc = auth.handle_query_wire(q_wire, client_ip="127.0.0.1", transport="udp")
    dec_bc = resolver.process_inbound_wire(
        resp_bc, dest_port=state.src_port, src_ip="127.0.0.1", src_port=53, transport="udp"
    )
    assert dec_bc.reason == RejectionReason.BADCOOKIE_CHALLENGE
    assert dec_bc.badcookie_retry_needed is True

    state2, q_wire2 = resolver.rebuild_badcookie_retry(state)
    resp_tc = auth.handle_query_wire(q_wire2, client_ip="127.0.0.1", transport="udp")
    dec_tc = resolver.process_inbound_wire(
        resp_tc, dest_port=state2.src_port, src_ip="127.0.0.1", src_port=53, transport="udp"
    )
    assert dec_tc.reason == RejectionReason.TCP_TRUNCATION_FALLBACK
    assert dec_tc.tcp_fallback_needed is True

    state3, tcp_wire = resolver.rebuild_tcp_fallback_query(state2)
    resp_full = auth.handle_query_wire(tcp_wire, client_ip="127.0.0.1", transport="tcp")
    dec_full = resolver.process_inbound_wire(
        resp_full, dest_port=state3.src_port, src_ip="127.0.0.1", src_port=53, transport="tcp"
    )
    assert dec_full.accepted is True
    assert dec_full.cached_records >= 1
    assert resolver.telemetry.tcp_fallbacks == 1
    assert resolver.telemetry.tcp_recoveries == 1
    assert resolver.telemetry.badcookie_recoveries == 1


def test_0x20_stripping_forwarder_security_vs_availability() -> None:
    strict_rep = ForwarderStripEvaluator.run_strip_evaluation(
        profile=DefenseProfile.ENTROPY_PLUS_0X20,
        ox20_fallback_mode="strict",
        forwarder_mode="strip_lowercase",
        trials=20,
        spoofs_per_trial=16,
        oracle_tuple_leak=False,
    )
    assert strict_rep.poisoned_trials == 0
    assert strict_rep.legitimate_resolved == 0

    naive_rep = ForwarderStripEvaluator.run_strip_evaluation(
        profile=DefenseProfile.ENTROPY_PLUS_0X20,
        ox20_fallback_mode="naive_downgrade",
        forwarder_mode="strip_lowercase",
        trials=20,
        spoofs_per_trial=16,
        oracle_tuple_leak=True,
    )
    assert naive_rep.poisoned_trials == 20

    guarded_rep = ForwarderStripEvaluator.run_strip_evaluation(
        profile=DefenseProfile.FULL_COOKIE_SHIELD,
        ox20_fallback_mode="cookie_guarded",
        forwarder_mode="strip_lowercase",
        trials=20,
        spoofs_per_trial=16,
        oracle_tuple_leak=True,
    )
    assert guarded_rep.poisoned_trials == 0
    assert guarded_rep.legitimate_resolved == 20
    assert guarded_rep.ox20_fallbacks == 20


@pytest.mark.parametrize("transport", ["loopback_udp_tcp", "af_unix"])
@pytest.mark.parametrize("forwarder_mode", ["transparent", "strip_lowercase"])
def test_multi_resolver_isolated_stress_with_tcp_fallback(transport: str, forwarder_mode: str) -> None:
    rep = MultiResolverStressHarness.run_concurrent_stress(
        transport=transport,
        profile=DefenseProfile.FULL_COOKIE_SHIELD,
        cookie_algorithm="hmac_sha256",
        forwarder_mode=forwarder_mode,
        ox20_fallback_mode="cookie_guarded",
        worker_count=4,
        queries_per_worker=12,
        spoofs_per_query=12,
        oversized_txt_ratio=0.25,
        max_udp_payload=512,
        forged_tc_ratio=True,
    )
    assert rep.total_queries == 48
    assert rep.poisoned_trials == 0
    assert rep.legitimate_resolved == 48
    assert rep.availability_pct == 100.0
    assert rep.tcp_fallbacks == 12
    assert rep.tcp_recoveries == 12
    assert rep.spoofed_tc_blocked > 0
    if forwarder_mode == "strip_lowercase":
        assert rep.ox20_downgrades == 48
