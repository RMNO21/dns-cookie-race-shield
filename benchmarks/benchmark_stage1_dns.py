"""
Stage 1 Empirical Benchmarks:
  1. RFC 1035 / RFC 7873 Wire Codec & Cookie PRF (SipHash-2-4 vs HMAC-SHA256) Latency
  2. Kaminsky Fast-Race Cache Poisoning Sweep Across DefenseProfile Tiers
  3. Exact (TXID, Source-Port) Oracle-Leak Race Comparison
  4. Live Isolated 127.0.0.1 Loopback UDP Resolver-vs-Spoofer Race
"""

from __future__ import annotations

import os
import time
from typing import Callable, List

from dns_cookie_race_shield.blue_engine import DnsCookieEngine, DnsWireCodec, siphash24
from dns_cookie_race_shield.models import (
    DefenseProfile,
    DnsMessage,
    DnsQuestion,
    DnsRecordType,
    DnsResourceRecord,
    EdnsCookieOption,
    WireCodecBenchmarkPoint,
)
from dns_cookie_race_shield.red_engine import DnsRaceEvaluator, IsolatedLoopbackDnsHarness


def _bench_op(name: str, fn: Callable[[], object], iterations: int = 5000) -> WireCodecBenchmarkPoint:
    for _ in range(100):
        fn()
    lat_us: List[float] = []
    t_start = time.perf_counter_ns()
    for _ in range(iterations):
        t0 = time.perf_counter_ns()
        fn()
        lat_us.append((time.perf_counter_ns() - t0) / 1000.0)
    total_s = (time.perf_counter_ns() - t_start) / 1e9
    lat_us.sort()
    p99 = lat_us[min(len(lat_us) - 1, int(0.99 * (len(lat_us) - 1)))]
    return WireCodecBenchmarkPoint(
        operation=name,
        iterations=iterations,
        mean_us=sum(lat_us) / len(lat_us),
        p99_us=p99,
        throughput_ops_s=iterations / total_s,
    )


def run_codec_and_cookie_benchmarks() -> None:
    print("=" * 96)
    print(" 1. RFC 1035 WIRE CODEC & RFC 7873 COOKIE PRF MICROBENCHMARKS")
    print("=" * 96)
    sip_engine = DnsCookieEngine(algorithm="siphash24")
    hmac_engine = DnsCookieEngine(algorithm="hmac_sha256")
    cc = os.urandom(8)
    sc_sip = sip_engine.generate_server_cookie(cc, "127.0.0.1")
    sc_hmac = hmac_engine.generate_server_cookie(cc, "127.0.0.1")
    key16 = os.urandom(16)
    sample_data = os.urandom(24)

    sample_msg = DnsMessage(
        txid=0x1234,
        is_response=True,
        aa=True,
        questions=[DnsQuestion(qname="wWw.TeSt99.TaRgEt.ExAmPlE", qtype=DnsRecordType.A)],
        answers=[DnsResourceRecord(name="wWw.TeSt99.TaRgEt.ExAmPlE", rtype=DnsRecordType.A, parsed_value="192.0.2.100")],
        authorities=[DnsResourceRecord(name="target.example", rtype=DnsRecordType.NS, parsed_value="ns1.target.example")],
        additionals=[
            DnsResourceRecord(name="ns1.target.example", rtype=DnsRecordType.A, parsed_value="192.0.2.53"),
            DnsWireCodec.build_opt_rr(cookie=EdnsCookieOption(client_cookie=cc, server_cookie=sc_sip)),
        ],
    )
    sample_wire = DnsWireCodec.encode(sample_msg)

    points = [
        _bench_op("DnsWireCodec.encode (with OPT+COOKIE)", lambda: DnsWireCodec.encode(sample_msg)),
        _bench_op("DnsWireCodec.decode (with OPT+COOKIE)", lambda: DnsWireCodec.decode(sample_wire)),
        _bench_op("SipHash-2-4 (24B input)", lambda: siphash24(key16, sample_data)),
        _bench_op("Cookie SipHash-2-4 Sign (16B)", lambda: sip_engine.generate_server_cookie(cc, "127.0.0.1")),
        _bench_op("Cookie SipHash-2-4 Verify (16B)", lambda: sip_engine.verify_server_cookie(cc, sc_sip, "127.0.0.1")),
        _bench_op("Cookie HMAC-SHA256 Sign (24B)", lambda: hmac_engine.generate_server_cookie(cc, "127.0.0.1")),
        _bench_op("Cookie HMAC-SHA256 Verify (24B)", lambda: hmac_engine.verify_server_cookie(cc, sc_hmac, "127.0.0.1")),
    ]
    for pt in points:
        print(
            f"{pt.operation:<42} | mean={pt.mean_us:5.2f} us | P99={pt.p99_us:5.2f} us | "
            f"{pt.throughput_ops_s:10.1f} ops/s"
        )


def run_race_defense_benchmarks() -> None:
    print("\n" + "=" * 96)
    print(" 2. KAMINSKY FAST-RACE CACHE POISONING SWEEP (200 TRIALS x 128 SPOOFS/TRIAL)")
    print("=" * 96)
    for prof in (
        DefenseProfile.BASELINE_STATIC,
        DefenseProfile.RFC5452_ENTROPY,
        DefenseProfile.ENTROPY_PLUS_0X20,
        DefenseProfile.FULL_COOKIE_SHIELD,
    ):
        rep = DnsRaceEvaluator.run_kaminsky_race_sweep(
            profile=prof,
            trials=200,
            spoofs_per_trial=128,
            oracle_tuple_leak=False,
        )
        print(
            f"{rep.profile:<20} | poison={rep.poisoned_trials:3d}/{rep.trials} ({rep.poison_rate_pct:5.1f}%) | "
            f"resolved={rep.legitimate_resolved:3d} | badcookie_rec={rep.badcookie_recoveries:2d} | "
            f"val_mean={rep.mean_validation_us:5.2f} us P99={rep.p99_validation_us:5.2f} us | "
            f"rejects={rep.rejected_breakdown}"
        )

    print("\n" + "=" * 96)
    print(" 3. EXACT (TXID, PORT) ORACLE-LEAK RACE (100 TRIALS x 32 SPOOFS/TRIAL)")
    print("=" * 96)
    for prof in (
        DefenseProfile.RFC5452_ENTROPY,
        DefenseProfile.ENTROPY_PLUS_0X20,
        DefenseProfile.FULL_COOKIE_SHIELD,
    ):
        rep = DnsRaceEvaluator.run_kaminsky_race_sweep(
            profile=prof,
            trials=100,
            spoofs_per_trial=32,
            oracle_tuple_leak=True,
        )
        print(
            f"{rep.profile:<20} | poison={rep.poisoned_trials:3d}/{rep.trials} ({rep.poison_rate_pct:5.1f}%) | "
            f"resolved={rep.legitimate_resolved:3d} | val_mean={rep.mean_validation_us:5.2f} us | "
            f"rejects={rep.rejected_breakdown}"
        )


def run_live_loopback_benchmarks() -> None:
    print("\n" + "=" * 96)
    print(" 4. LIVE ISOLATED 127.0.0.1 LOOPBACK UDP RACE (50 TRIALS x 32 SPOOFS/TRIAL)")
    print("=" * 96)
    for prof, alg in (
        (DefenseProfile.BASELINE_STATIC, "siphash24"),
        (DefenseProfile.RFC5452_ENTROPY, "siphash24"),
        (DefenseProfile.FULL_COOKIE_SHIELD, "siphash24"),
        (DefenseProfile.FULL_COOKIE_SHIELD, "hmac_sha256"),
    ):
        rep = IsolatedLoopbackDnsHarness.run_live_loopback_race(
            profile=prof,
            trials=50,
            spoofs_per_trial=32,
            cookie_algorithm=alg,
        )
        print(
            f"{rep.profile:<20} ({alg:<11}) | poison={rep.poisoned_trials:2d}/{rep.trials} ({rep.poison_rate_pct:5.1f}%) | "
            f"resolved={rep.legitimate_resolved:2d} | badcookie={rep.badcookie_recoveries:2d} | "
            f"val_mean={rep.mean_validation_us:5.2f} us P99={rep.p99_validation_us:5.2f} us"
        )


if __name__ == "__main__":
    run_codec_and_cookie_benchmarks()
    run_race_defense_benchmarks()
    run_live_loopback_benchmarks()
