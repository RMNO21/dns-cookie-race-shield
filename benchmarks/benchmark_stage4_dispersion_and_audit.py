"""
Stage 4 Empirical Benchmarks:
  1. 20-Trial Quantile Dispersion & Student-t 95% Confidence Intervals
  2. Multi-Query Kaminsky Birthday Collision Scaling Under Constrained NAT Port Pools
  3. Multi-Thread Shared Resolver RLock Contention Sweep (w=1..16)
  4. Formal 8-Invariant Security Proof Audit (INV-1..INV-8)
"""

from __future__ import annotations

import dataclasses
import datetime
import json
import os
import platform
import time
from pathlib import Path

from dns_cookie_race_shield.blue_engine import DnsSecurityProofAuditor
from dns_cookie_race_shield.models import DefenseProfile
from dns_cookie_race_shield.red_engine import DnsDispersionAndScalingAnalyzer


def run_dispersion_benchmark() -> list[dict]:
    print("=" * 116)
    print(" 1. 20-TRIAL QUANTILE DISPERSION & STUDENT-T 95% CI (20 TRIALS x 250 SAMPLES = 5,000 OPS/OPERATION)")
    print("=" * 116)
    summaries = DnsDispersionAndScalingAnalyzer.run_crypto_and_codec_dispersion(trials=20, samples_per_trial=250)
    for s in summaries:
        print(
            f"{s.operation:<34} | mean={s.mean_us:6.2f} us (95% CI [{s.ci95_low_us:6.2f}, {s.ci95_high_us:6.2f}]) | "
            f"CV={s.cv:5.3f} | P50={s.p50_us:6.2f} | IQR={s.iqr_us:5.2f} | P95={s.p95_us:6.2f} | "
            f"P99={s.p99_us:6.2f} ({s.tail_ratio_p99_p50:4.2f}x) | {s.throughput_ops_s:9.1f} ops/s"
        )
    return [dataclasses.asdict(s) for s in summaries]


def run_birthday_collision_benchmark() -> list[dict]:
    print("\n" + "=" * 116)
    print(" 2. BIRTHDAY COLLISION SCALING UNDER CONSTRAINED NAT PORT POOLS (S=512 SPOOFS/TRIAL, 200 TRIALS)")
    print("=" * 116)
    scenarios = [
        (4, 16),
        (4, 32),
        (16, 16),
        (16, 64),
        (64, 64),
    ]
    rows: list[dict] = []
    for pool_p, q_conc in scenarios:
        for prof in (DefenseProfile.RFC5452_ENTROPY, DefenseProfile.ENTROPY_PLUS_0X20, DefenseProfile.FULL_COOKIE_SHIELD):
            pt = DnsDispersionAndScalingAnalyzer.run_birthday_collision_scaling(
                profile=prof,
                port_pool_size=pool_p,
                concurrent_queries_q=q_conc,
                spoofs_per_trial=512,
                trials=200,
                cookie_algorithm="hmac_sha256",
                seed=2026 + pool_p * 100 + q_conc,
            )
            rows.append(dataclasses.asdict(pt))
            print(
                f"{pt.profile:<20} | P={pt.port_pool_size:2d} | q={pt.concurrent_queries_q:2d} | "
                f"H_eff={pt.effective_entropy_bits:5.2f} b | theo={pt.theoretical_collision_prob_pct:6.2f}% | "
                f"emp={pt.empirical_poisoned_trials:3d}/{pt.trials} ({pt.empirical_poison_rate_pct:5.2f}%) | "
                f"resolved={pt.legitimate_resolved:3d} | val={pt.mean_validation_us:5.2f} us"
            )
    return rows


def run_thread_contention_benchmark() -> list[dict]:
    print("\n" + "=" * 116)
    print(" 3. SHARED RESOLVER THREAD CONTENTION SWEEP (1,200 QUERIES, 4 SPOOFS/QUERY, FULL_COOKIE_SHIELD)")
    print("=" * 116)
    rows: list[dict] = []
    for w in (1, 2, 4, 8, 16):
        pt = DnsDispersionAndScalingAnalyzer.run_thread_contention_sweep(
            profile=DefenseProfile.FULL_COOKIE_SHIELD,
            cookie_algorithm="hmac_sha256",
            workers=w,
            total_queries=1200,
            spoofs_per_query=4,
        )
        rows.append(dataclasses.asdict(pt))
        print(
            f"w={pt.workers:2d} | resolved={pt.legitimate_resolved}/{pt.total_queries} | "
            f"poison={pt.poisoned_trials} | spoofs_rej={pt.spoofs_rejected:4d} | "
            f"wall={pt.wall_time_s:6.4f} s | qps={pt.throughput_qps:8.1f} | "
            f"P50={pt.p50_latency_us:7.2f} us | P95={pt.p95_latency_us:7.2f} us | "
            f"P99={pt.p99_latency_us:7.2f} us ({pt.tail_ratio_p99_p50:5.2f}x)"
        )
    return rows


def run_security_proof_audit_benchmark() -> dict:
    print("\n" + "=" * 116)
    print(" 4. FORMAL 8-INVARIANT SECURITY PROOF AUDIT (INV-1..INV-8)")
    print("=" * 116)
    report = DnsSecurityProofAuditor.run_full_audit()
    for r in report.results:
        status = "PASS" if r.passed else "FAIL"
        print(
            f"[{status}] {r.invariant_id} | {r.name:<52} | {r.rfc_reference:<28} | "
            f"{r.passed_trials:3d}/{r.trials:3d} | {r.detail}"
        )
    print(
        f"SUMMARY: {report.passed_invariants}/{report.total_invariants} invariants passed | "
        f"{report.passed_trials}/{report.total_trials} total property trials passed | all_passed={report.all_passed}"
    )
    return dataclasses.asdict(report)


if __name__ == "__main__":
    t0 = time.perf_counter()
    dispersion = run_dispersion_benchmark()
    birthday = run_birthday_collision_benchmark()
    threads = run_thread_contention_benchmark()
    audit = run_security_proof_audit_benchmark()
    wall_s = round(time.perf_counter() - t0, 3)

    out_path = Path(__file__).resolve().parent.parent / "data" / "stage4_results.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "metadata": {
            "project": "dns-cookie-race-shield",
            "script": "benchmarks/benchmark_stage4_dispersion_and_audit.py",
            "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "cpu_count": os.cpu_count(),
            "total_wall_s": wall_s,
        },
        "dispersion": dispersion,
        "birthday_collision": birthday,
        "thread_contention": threads,
        "invariant_audit": audit,
    }
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"\nSaved raw telemetry to {out_path}")
