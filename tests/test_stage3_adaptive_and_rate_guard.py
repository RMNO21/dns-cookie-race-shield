"""Stage 3 tests: Adaptive anti-race escalation, key rotation sweeps, and DNS amplification/reflection rate guard."""

from __future__ import annotations

import pytest

from dns_cookie_race_shield.blue_engine import DnsAmplificationRateGuard
from dns_cookie_race_shield.models import DefenseProfile, DnsRecordType, RateLimitAction
from dns_cookie_race_shield.red_engine import (
    AdaptiveRaceAndRotationEvaluator,
    AmplificationReflectionEvaluator,
)


def test_rate_guard_bucket_isolation_tuple_rrl_and_tcp_bypass() -> None:
    guard = DnsAmplificationRateGuard(
        ipv4_prefix_len=24,
        unauth_rps=2.0,
        unauth_burst=3.0,
        auth_rps=100.0,
        auth_burst=50.0,
        rrl_tuple_rps=2.0,
        rrl_tuple_burst=4.0,
        slip_ratio=2,
    )

    # 1. Exhaust unauthenticated bucket for 198.51.100.10
    actions = [
        guard.evaluate("198.51.100.10", "amp.target.example", DnsRecordType.TXT, 48, authenticated=False, now_s=1.0).action
        for _ in range(7)
    ]
    assert actions[:3] == [RateLimitAction.ALLOW] * 3
    assert actions[3:] == [
        RateLimitAction.SLIP_TC,
        RateLimitAction.DROP,
        RateLimitAction.SLIP_TC,
        RateLimitAction.DROP,
    ]

    # 2. Authenticated legitimate client in the SAME /24 prefix (198.51.100.25) is NOT starved
    auth_dec = guard.evaluate(
        "198.51.100.25", "legit.target.example", DnsRecordType.TXT, 64, authenticated=True, now_s=1.0
    )
    assert auth_dec.action == RateLimitAction.ALLOW

    # 3. Replayed harvested cookie hitting identical (prefix, qname, qtype) triggers tuple RRL
    tuple_actions = [
        guard.evaluate("198.51.100.10", "amp.target.example", DnsRecordType.TXT, 64, authenticated=True, now_s=1.0).action
        for _ in range(6)
    ]
    assert tuple_actions[:4] == [RateLimitAction.ALLOW] * 4
    assert tuple_actions[4:] == [RateLimitAction.SLIP_TC, RateLimitAction.DROP]

    # 4. TCP source-verified queries always bypass UDP rate limits
    tcp_dec = guard.evaluate(
        "198.51.100.10", "amp.target.example", DnsRecordType.TXT, 48, authenticated=False, transport="tcp", now_s=1.0
    )
    assert tcp_dec.action == RateLimitAction.ALLOW
    assert tcp_dec.reason == "tcp_source_verified"


def test_adaptive_anti_race_escalation_and_self_healing_cooldown() -> None:
    rep = AdaptiveRaceAndRotationEvaluator.run_adaptive_escalation_eval(
        profile=DefenseProfile.FULL_COOKIE_SHIELD,
        adaptive_escalation=True,
        escalate_to_tcp=True,
        phase_a_clean=20,
        phase_b_attack=40,
        phase_c_cooldown=20,
        spoofs_per_attack_query=48,
        burst_threshold=24,
        cooldown_clean_responses=8,
        cookie_algorithm="hmac_sha256",
    )
    assert rep.poisoned_trials == 0
    assert rep.availability_pct == 100.0
    assert rep.escalations_triggered >= 1
    assert rep.deescalations_completed >= 1
    assert rep.tcp_escalated_queries > 0
    assert rep.final_zone_state == "normal"


@pytest.mark.parametrize("algorithm", ["siphash24", "hmac_sha256"])
def test_key_rotation_grace_window_and_evicted_epoch_recovery(algorithm: str) -> None:
    rep = AdaptiveRaceAndRotationEvaluator.run_key_rotation_sweep(
        cookie_algorithm=algorithm,
        epochs_rotated=6,
        queries_per_epoch=20,
        max_cookie_age_s=300,
    )
    assert rep.poisoned_trials == 0
    assert rep.availability_pct == 100.0
    assert rep.grace_window_hits >= 5
    assert rep.evicted_epoch_recoveries >= 4
    assert rep.forged_cookie_rejections == 6
    assert rep.expired_cookie_rejections == 6


@pytest.mark.parametrize("transport", ["in_process", "loopback_udp_tcp"])
def test_amplification_reflection_guard_reduces_amp_factor_preserving_legit(transport: str) -> None:
    open_rep = AmplificationReflectionEvaluator.run_amplification_benchmark(
        defense_mode="unprotected_open",
        transport=transport,
        flood_queries=80,
        legit_queries=12,
        harvested_cookie_ratio=0.20,
    )
    assert open_rep.amplification_factor > 10.0

    guarded_rep = AmplificationReflectionEvaluator.run_amplification_benchmark(
        defense_mode="cookie_plus_rrl",
        transport=transport,
        flood_queries=160,
        legit_queries=16,
        harvested_cookie_ratio=0.20,
    )
    assert guarded_rep.amplification_factor < 1.0
    assert guarded_rep.rrl_drops > 0
    assert guarded_rep.rrl_slips_tc > 0
    assert guarded_rep.legit_resolved == 16
    assert guarded_rep.legit_availability_pct == 100.0
