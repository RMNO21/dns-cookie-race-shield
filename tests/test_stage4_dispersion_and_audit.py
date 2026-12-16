"""Stage 4 tests: Quantile dispersion, birthday collision scaling, thread contention, and 8-invariant audit."""

from __future__ import annotations

import pytest

from dns_cookie_race_shield.blue_engine import DnsSecurityProofAuditor
from dns_cookie_race_shield.models import DefenseProfile
from dns_cookie_race_shield.red_engine import DnsDispersionAndScalingAnalyzer


def test_quantile_dispersion_summary_math_and_crypto_sweep() -> None:
    summary = DnsDispersionAndScalingAnalyzer.summarize_trial_means(
        operation="synthetic_op",
        trial_means_us=[10.0, 11.0, 12.0, 13.0, 14.0],
        all_samples_us=[float(x) for x in range(1, 101)],
        samples_per_trial=20,
    )
    assert summary.trials == 5
    assert summary.mean_us == pytest.approx(12.0)
    assert summary.ci95_low_us < summary.mean_us < summary.ci95_high_us
    assert summary.p50_us == pytest.approx(50.5)
    assert summary.iqr_us == pytest.approx(summary.p75_us - summary.p25_us)
    assert summary.p25_us <= summary.p50_us <= summary.p75_us <= summary.p95_us <= summary.p99_us
    assert summary.tail_ratio_p99_p50 > 1.0

    summaries = DnsDispersionAndScalingAnalyzer.run_crypto_and_codec_dispersion(trials=6, samples_per_trial=40)
    assert len(summaries) == 8
    by_op = {s.operation: s for s in summaries}
    for s in summaries:
        assert s.mean_us > 0.0
        assert s.ci95_low_us <= s.mean_us <= s.ci95_high_us
        assert s.p25_us <= s.p50_us <= s.p75_us <= s.p95_us <= s.p99_us
        assert s.throughput_ops_s > 0.0
    assert by_op["Cookie HMAC-SHA256 Verify (24B)"].mean_us < by_op["Cookie SipHash-2-4 Verify (16B)"].mean_us


def test_birthday_collision_scaling_under_constrained_nat_pools() -> None:
    with pytest.raises(ValueError):
        DnsDispersionAndScalingAnalyzer.run_birthday_collision_scaling(
            profile=DefenseProfile.RFC5452_ENTROPY,
            port_pool_size=0,
            concurrent_queries_q=4,
        )

    rfc_pt = DnsDispersionAndScalingAnalyzer.run_birthday_collision_scaling(
        profile=DefenseProfile.RFC5452_ENTROPY,
        port_pool_size=4,
        concurrent_queries_q=32,
        spoofs_per_trial=512,
        trials=80,
        seed=9001,
    )
    assert rfc_pt.theoretical_collision_prob_pct > 5.0
    assert rfc_pt.empirical_poisoned_trials > 0

    cookie_pt = DnsDispersionAndScalingAnalyzer.run_birthday_collision_scaling(
        profile=DefenseProfile.FULL_COOKIE_SHIELD,
        port_pool_size=4,
        concurrent_queries_q=32,
        spoofs_per_trial=512,
        trials=80,
        seed=9001,
    )
    assert cookie_pt.effective_entropy_bits >= 80.0
    assert cookie_pt.theoretical_collision_prob_pct == 0.0
    assert cookie_pt.empirical_poisoned_trials == 0
    assert cookie_pt.legitimate_resolved == 80


@pytest.mark.parametrize("workers", [1, 8])
def test_resolver_thread_contention_sweep_preserves_safety(workers: int) -> None:
    pt = DnsDispersionAndScalingAnalyzer.run_thread_contention_sweep(
        profile=DefenseProfile.FULL_COOKIE_SHIELD,
        cookie_algorithm="hmac_sha256",
        workers=workers,
        total_queries=160,
        spoofs_per_query=4,
    )
    assert pt.legitimate_resolved == 160
    assert pt.poisoned_trials == 0
    assert pt.spoofs_rejected == 640
    assert pt.throughput_qps > 0.0
    assert pt.p50_latency_us <= pt.p95_latency_us <= pt.p99_latency_us
    assert pt.tail_ratio_p99_p50 >= 1.0


def test_formal_8_invariant_security_proof_audit() -> None:
    report = DnsSecurityProofAuditor.run_full_audit()
    assert report.total_invariants == 8
    assert report.passed_invariants == 8
    assert report.all_passed is True
    assert report.total_trials >= 200
    assert report.passed_trials == report.total_trials
    assert [r.invariant_id for r in report.results] == [f"INV-{i}" for i in range(1, 9)]
    assert all(r.passed for r in report.results)
