"""
Stage 3 Empirical Benchmarks:
  1. Adaptive Anti-Race Entropy Escalation & Self-Healing Cooldown (40 clean -> 60 attack -> 40 cooldown)
  2. RFC 7873 Zero-Downtime Dual-Secret Key Rotation Sweep (10 epochs x 50 queries)
  3. DNS Amplification/Reflection Rate Guard (400-query TXT flood + 40 legit clients, in_process & loopback_udp_tcp)
"""

from __future__ import annotations

from dns_cookie_race_shield.models import DefenseProfile
from dns_cookie_race_shield.red_engine import (
    AdaptiveRaceAndRotationEvaluator,
    AmplificationReflectionEvaluator,
)


def run_adaptive_escalation_benchmark() -> None:
    print("=" * 108)
    print(" 1. ADAPTIVE ANTI-RACE ESCALATION & SELF-HEALING (40 CLEAN -> 60 ATTACK x 64 SPOOFS -> 40 COOLDOWN)")
    print("=" * 108)
    configs = [
        (DefenseProfile.FULL_COOKIE_SHIELD, False, False, "static_cookie_shield"),
        (DefenseProfile.FULL_COOKIE_SHIELD, True, False, "adaptive_strict_0x20_udp"),
        (DefenseProfile.FULL_COOKIE_SHIELD, True, True, "adaptive_tcp_escalate"),
    ]
    for prof, adaptive, esc_tcp, label in configs:
        rep = AdaptiveRaceAndRotationEvaluator.run_adaptive_escalation_eval(
            profile=prof,
            adaptive_escalation=adaptive,
            escalate_to_tcp=esc_tcp,
            phase_a_clean=40,
            phase_b_attack=60,
            phase_c_cooldown=40,
            spoofs_per_attack_query=64,
            burst_threshold=32,
            cooldown_clean_responses=10,
            cookie_algorithm="hmac_sha256",
        )
        print(
            f"{label:<25} | poison={rep.poisoned_trials}/{rep.phase_a_clean_queries + rep.phase_b_attack_queries + rep.phase_c_cooldown_queries} "
            f"({rep.poison_rate_pct:4.1f}%) | avail={rep.availability_pct:5.1f}% | "
            f"esc/deesc={rep.escalations_triggered}/{rep.deescalations_completed} | "
            f"tcp_esc={rep.tcp_escalated_queries:2d} | strict0x20={rep.strict_0x20_blocks:2d} | "
            f"port_rot={rep.quarantined_ports_rotated:2d} | val={rep.mean_validation_us:5.2f}/{rep.p99_validation_us:5.2f} us | "
            f"final={rep.final_zone_state}"
        )


def run_key_rotation_benchmark() -> None:
    print("\n" + "=" * 108)
    print(" 2. RFC 7873 DUAL-SECRET KEY ROTATION SWEEP (10 EPOCHS x 50 QUERIES + EVICTED E-2 RECOVERY)")
    print("=" * 108)
    for alg in ("siphash24", "hmac_sha256"):
        rep = AdaptiveRaceAndRotationEvaluator.run_key_rotation_sweep(
            cookie_algorithm=alg,
            epochs_rotated=10,
            queries_per_epoch=50,
            max_cookie_age_s=300,
        )
        print(
            f"{rep.cookie_algorithm:<12} | Q={rep.total_queries:3d} | resolved={rep.legitimate_resolved}/{rep.total_queries} "
            f"({rep.availability_pct:5.1f}%) | grace_hits={rep.grace_window_hits:2d} | "
            f"evicted_rec={rep.evicted_epoch_recoveries:2d} | forged_rej={rep.forged_cookie_rejections:2d} | "
            f"exp_rej={rep.expired_cookie_rejections:2d} | verify={rep.mean_verify_us:5.2f}/{rep.p99_verify_us:5.2f} us"
        )


def run_amplification_guard_benchmark() -> None:
    print("\n" + "=" * 108)
    print(" 3. DNS AMPLIFICATION & REFLECTION RATE GUARD (400 TXT FLOOD [20% HARVESTED] + 40 LEGIT CLIENTS)")
    print("=" * 108)
    for transport in ("in_process", "loopback_udp_tcp"):
        for mode in ("unprotected_open", "cookie_only", "cookie_plus_rrl"):
            rep = AmplificationReflectionEvaluator.run_amplification_benchmark(
                defense_mode=mode,
                transport=transport,
                flood_queries=400,
                legit_queries=40,
                harvested_cookie_ratio=0.20,
                cookie_algorithm="hmac_sha256",
            )
            print(
                f"{rep.transport:<16} | {rep.defense_mode:<17} | in={rep.flood_bytes_in:6d} B | "
                f"out={rep.flood_bytes_out:7d} B | amp={rep.amplification_factor:5.2f}x | "
                f"badcookie={rep.badcookie_challenges:3d} | slip={rep.rrl_slips_tc:3d} | "
                f"drop={rep.rrl_drops:3d} | legit={rep.legit_resolved}/{rep.legit_queries} "
                f"({rep.legit_availability_pct:5.1f}%) | guard={rep.mean_guard_eval_us:5.2f} us"
            )


if __name__ == "__main__":
    run_adaptive_escalation_benchmark()
    run_key_rotation_benchmark()
    run_amplification_guard_benchmark()
