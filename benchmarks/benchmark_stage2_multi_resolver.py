"""
Stage 2 Empirical Benchmarks:
  1. 0x20-Stripping Forwarder Security vs. Availability Matrix (100 trials x 32 spoofs)
  2. Multi-Resolver Concurrent Isolated Socket Stress (loopback_udp_tcp vs af_unix, 8 workers x 25 queries)
  3. Worker Concurrency Scaling Sweep (w = 1, 4, 8, 16) with TC=1 Truncation Fallback & Forged TC Injection
"""

from __future__ import annotations

from dns_cookie_race_shield.models import DefenseProfile
from dns_cookie_race_shield.red_engine import (
    ForwarderStripEvaluator,
    MultiResolverStressHarness,
)


def run_forwarder_strip_matrix() -> None:
    print("=" * 108)
    print(" 1. 0x20-STRIPPING FORWARDER SECURITY VS. AVAILABILITY MATRIX (100 TRIALS x 32 SPOOFS/TRIAL)")
    print("=" * 108)
    cases = [
        (DefenseProfile.ENTROPY_PLUS_0X20, "strict", False),
        (DefenseProfile.ENTROPY_PLUS_0X20, "naive_downgrade", False),
        (DefenseProfile.ENTROPY_PLUS_0X20, "naive_downgrade", True),
        (DefenseProfile.FULL_COOKIE_SHIELD, "cookie_guarded", False),
        (DefenseProfile.FULL_COOKIE_SHIELD, "cookie_guarded", True),
    ]
    for prof, mode, oracle in cases:
        rep = ForwarderStripEvaluator.run_strip_evaluation(
            profile=prof,
            ox20_fallback_mode=mode,
            forwarder_mode="strip_lowercase",
            trials=100,
            spoofs_per_trial=32,
            oracle_tuple_leak=oracle,
            cookie_algorithm="hmac_sha256",
        )
        print(
            f"{rep.profile:<20} | mode={rep.ox20_fallback_mode:<15} | oracle={str(rep.oracle_tuple_leak):<5} | "
            f"poison={rep.poisoned_trials:3d}/{rep.trials} ({rep.poison_rate_pct:5.1f}%) | "
            f"avail={rep.legitimate_resolved:3d}/{rep.trials} ({rep.availability_pct:5.1f}%) | "
            f"0x20_fb={rep.ox20_fallbacks:3d} | val_mean={rep.mean_validation_us:5.2f} us"
        )


def run_multi_resolver_profile_comparison() -> None:
    print("\n" + "=" * 108)
    print(" 2. MULTI-RESOLVER CONCURRENT SOCKET STRESS (8 WORKERS x 25 QUERIES = 200 QUERIES, 25% TC=1, 16 SPOOFS/Q)")
    print("=" * 108)
    configs = [
        ("loopback_udp_tcp", DefenseProfile.BASELINE_STATIC, "hmac_sha256", "transparent", "strict"),
        ("loopback_udp_tcp", DefenseProfile.RFC5452_ENTROPY, "hmac_sha256", "transparent", "strict"),
        ("loopback_udp_tcp", DefenseProfile.ENTROPY_PLUS_0X20, "hmac_sha256", "strip_lowercase", "strict"),
        ("loopback_udp_tcp", DefenseProfile.FULL_COOKIE_SHIELD, "siphash24", "strip_lowercase", "cookie_guarded"),
        ("loopback_udp_tcp", DefenseProfile.FULL_COOKIE_SHIELD, "hmac_sha256", "strip_lowercase", "cookie_guarded"),
        ("af_unix", DefenseProfile.FULL_COOKIE_SHIELD, "siphash24", "strip_lowercase", "cookie_guarded"),
        ("af_unix", DefenseProfile.FULL_COOKIE_SHIELD, "hmac_sha256", "strip_lowercase", "cookie_guarded"),
    ]
    for transport, prof, alg, fwd_mode, fb_mode in configs:
        rep = MultiResolverStressHarness.run_concurrent_stress(
            transport=transport,
            profile=prof,
            cookie_algorithm=alg,
            forwarder_mode=fwd_mode,
            ox20_fallback_mode=fb_mode,
            worker_count=8,
            queries_per_worker=25,
            spoofs_per_query=16,
            oversized_txt_ratio=0.25,
            max_udp_payload=512,
            forged_tc_ratio=True,
        )
        print(
            f"{rep.transport:<16} | {rep.profile:<19} | {rep.cookie_algorithm:<11} | fwd={rep.forwarder_mode:<15} | "
            f"poison={rep.poisoned_trials:3d} ({rep.poison_rate_pct:5.1f}%) | avail={rep.availability_pct:5.1f}% | "
            f"tcp_fb={rep.tcp_recoveries:2d}/{rep.tcp_fallbacks:2d} | spoof_tc_blk={rep.spoofed_tc_blocked:4d} | "
            f"qps={rep.throughput_qps:6.1f} | RTT P50={rep.p50_rtt_us:6.1f} P99={rep.p99_rtt_us:7.1f} us"
        )


def run_worker_scaling_sweep() -> None:
    print("\n" + "=" * 108)
    print(" 3. CONCURRENT WORKER SCALING SWEEP (FULL_COOKIE_SHIELD + HMAC-SHA256, 160 QUERIES, 25% TC=1)")
    print("=" * 108)
    for transport in ("loopback_udp_tcp", "af_unix"):
        for w in (1, 4, 8, 16):
            q_per_w = 160 // w
            rep = MultiResolverStressHarness.run_concurrent_stress(
                transport=transport,
                profile=DefenseProfile.FULL_COOKIE_SHIELD,
                cookie_algorithm="hmac_sha256",
                forwarder_mode="transparent",
                ox20_fallback_mode="cookie_guarded",
                worker_count=w,
                queries_per_worker=q_per_w,
                spoofs_per_query=12,
                oversized_txt_ratio=0.25,
                max_udp_payload=512,
                forged_tc_ratio=True,
            )
            print(
                f"{rep.transport:<16} | w={w:2d} | Q={rep.total_queries:3d} | "
                f"poison={rep.poisoned_trials} | avail={rep.availability_pct:5.1f}% | "
                f"tcp_rec={rep.tcp_recoveries:2d} | spoof_tc_blk={rep.spoofed_tc_blocked:4d} | "
                f"wall={rep.wall_time_s:5.3f}s | qps={rep.throughput_qps:6.1f} | "
                f"RTT mean={rep.mean_rtt_us:6.1f} P50={rep.p50_rtt_us:6.1f} P99={rep.p99_rtt_us:7.1f} us"
            )


if __name__ == "__main__":
    run_forwarder_strip_matrix()
    run_multi_resolver_profile_comparison()
    run_worker_scaling_sweep()
