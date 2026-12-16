"""
Stage 4 Empirical Dispersion, Birthday Collision Scaling & Thread Contention Analyzer.

Provides:
  1. Nonparametric quantile dispersion (P25, P50, P75, IQR, P95, P99), CV, P99/P50 tail ratio,
     and Student-t 95% confidence intervals across codec, cookie PRF, and defense operations.
  2. Multi-query Kaminsky birthday collision scaling across constrained NAT port pools
     comparing RFC 5452 entropy, 0x20 case binding, and RFC 7873 cryptographic cookies.
  3. Multi-threaded shared ShieldedRecursiveResolver / AuthoritativeCookieServer RLock
     contention sweeps across w in {1, 2, 4, 8, 16}.
"""

from __future__ import annotations

import concurrent.futures
import math
import os
import struct
import time
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from dns_cookie_race_shield.blue_engine.dns_codec import DnsWireCodec
from dns_cookie_race_shield.blue_engine.dns_shield import (
    AuthoritativeCookieServer,
    Dns0x20Encoder,
    DnsCookieEngine,
    ShieldedRecursiveResolver,
)
from dns_cookie_race_shield.blue_engine.rate_guard import DnsAmplificationRateGuard
from dns_cookie_race_shield.models import (
    BirthdayCollisionPoint,
    DefenseProfile,
    DnsClass,
    DnsMessage,
    DnsQuestion,
    DnsRcode,
    DnsRecordType,
    DnsResourceRecord,
    EdnsCookieOption,
    QuantileVarianceSummary,
    ResolverThreadContentionPoint,
)
from dns_cookie_race_shield.red_engine.race_adversary import KaminskyRaceSpoofer

# Two-sided Student-t 95% critical values (alpha = 0.05) for df = 1..30
_T_CRIT_95: Dict[int, float] = {
    1: 12.7062,
    2: 4.3027,
    3: 3.1824,
    4: 2.7764,
    5: 2.5706,
    6: 2.4469,
    7: 2.3646,
    8: 2.3060,
    9: 2.2622,
    10: 2.2281,
    11: 2.2010,
    12: 2.1788,
    13: 2.1604,
    14: 2.1448,
    15: 2.1314,
    16: 2.1199,
    17: 2.1098,
    18: 2.1009,
    19: 2.0930,
    20: 2.0860,
    21: 2.0796,
    22: 2.0739,
    23: 2.0687,
    24: 2.0639,
    25: 2.0595,
    26: 2.0555,
    27: 2.0518,
    28: 2.0484,
    29: 2.0452,
    30: 2.0423,
}


def _linear_quantile(sorted_vals: Sequence[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    pos = q * (len(sorted_vals) - 1)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return float(sorted_vals[lo])
    frac = pos - lo
    return float(sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac)


def _student_t_95(df: int) -> float:
    if df <= 0:
        return 0.0
    if df in _T_CRIT_95:
        return _T_CRIT_95[df]
    z = 1.95996398454
    return z + (z ** 3 + z) / (4.0 * df)


class DnsDispersionAndScalingAnalyzer:
    """Computes nonparametric latency dispersion, birthday collision curves, and thread scaling."""

    @staticmethod
    def summarize_trial_means(
        operation: str,
        trial_means_us: Sequence[float],
        all_samples_us: Sequence[float],
        samples_per_trial: int,
    ) -> QuantileVarianceSummary:
        if not trial_means_us or not all_samples_us:
            raise ValueError("trial_means_us and all_samples_us must be non-empty")

        n_trials = len(trial_means_us)
        mean_us = sum(trial_means_us) / n_trials
        if n_trials > 1:
            var = sum((x - mean_us) ** 2 for x in trial_means_us) / (n_trials - 1)
            std_us = math.sqrt(var)
            t_crit = _student_t_95(n_trials - 1)
            half_ci = t_crit * (std_us / math.sqrt(n_trials))
        else:
            std_us = 0.0
            half_ci = 0.0

        cv = (std_us / mean_us) if mean_us > 0.0 else 0.0
        ordered = sorted(float(x) for x in all_samples_us)
        p25 = _linear_quantile(ordered, 0.25)
        p50 = _linear_quantile(ordered, 0.50)
        p75 = _linear_quantile(ordered, 0.75)
        p95 = _linear_quantile(ordered, 0.95)
        p99 = _linear_quantile(ordered, 0.99)
        iqr = p75 - p25
        tail_ratio = (p99 / p50) if p50 > 0.0 else 0.0
        throughput = (1_000_000.0 / mean_us) if mean_us > 0.0 else 0.0

        return QuantileVarianceSummary(
            operation=operation,
            trials=n_trials,
            samples_per_trial=samples_per_trial,
            mean_us=mean_us,
            std_us=std_us,
            cv=cv,
            ci95_low_us=max(0.0, mean_us - half_ci),
            ci95_high_us=mean_us + half_ci,
            p25_us=p25,
            p50_us=p50,
            p75_us=p75,
            iqr_us=iqr,
            p95_us=p95,
            p99_us=p99,
            tail_ratio_p99_p50=tail_ratio,
            throughput_ops_s=throughput,
        )

    @classmethod
    def _measure_operation_dispersion(
        cls,
        operation: str,
        fn: Callable[[], object],
        trials: int,
        samples_per_trial: int,
    ) -> QuantileVarianceSummary:
        # Warm up JIT/caches slightly
        for _ in range(25):
            fn()

        trial_means: List[float] = []
        all_samples: List[float] = []
        for _ in range(trials):
            t_samples: List[float] = []
            for _ in range(samples_per_trial):
                t0 = time.perf_counter_ns()
                fn()
                dt_us = (time.perf_counter_ns() - t0) / 1000.0
                t_samples.append(dt_us)
                all_samples.append(dt_us)
            trial_means.append(sum(t_samples) / len(t_samples))

        return cls.summarize_trial_means(
            operation=operation,
            trial_means_us=trial_means,
            all_samples_us=all_samples,
            samples_per_trial=samples_per_trial,
        )

    @classmethod
    def run_crypto_and_codec_dispersion(
        cls,
        trials: int = 20,
        samples_per_trial: int = 250,
    ) -> List[QuantileVarianceSummary]:
        """Runs 20-trial dispersion sweeps across codec, cookie PRF, resolver, and RRL guard."""
        sip_engine = DnsCookieEngine(algorithm="siphash24")
        hmac_engine = DnsCookieEngine(algorithm="hmac_sha256")
        cc = sip_engine.compute_client_cookie("127.0.0.1", "192.0.2.10")
        sc_sip = sip_engine.generate_server_cookie(cc, client_ip="192.0.2.10", timestamp_s=1_700_000_000)
        sc_hmac = hmac_engine.generate_server_cookie(cc, client_ip="192.0.2.10", timestamp_s=1_700_000_000)

        sample_msg = DnsMessage(
            txid=0xCAFE,
            is_response=True,
            aa=True,
            questions=[DnsQuestion(qname="d4.TaRgEt.ExAmPlE", qtype=DnsRecordType.A)],
            answers=[DnsResourceRecord(name="d4.TaRgEt.ExAmPlE", rtype=DnsRecordType.A, parsed_value="192.0.2.10")],
            additionals=[DnsWireCodec.build_opt_rr(cookie=EdnsCookieOption(client_cookie=cc, server_cookie=sc_hmac))],
        )
        encoded_wire = DnsWireCodec.encode(sample_msg)

        guard = DnsAmplificationRateGuard(unauth_rps=100000.0, unauth_burst=100000.0, auth_rps=100000.0, auth_burst=100000.0, rrl_tuple_rps=100000.0, rrl_tuple_burst=100000.0)

        # Precompute resolver verification tuple (re-inserting pending state for repeated pure-validation timing)
        auth_srv = AuthoritativeCookieServer(zone_apex="target.example", cookie_engine=hmac_engine, require_server_cookie=False)
        res = ShieldedRecursiveResolver(profile=DefenseProfile.FULL_COOKIE_SHIELD, client_cookie_engine=hmac_engine)
        st, q_wire = res.build_outbound_query("bench.target.example")
        resp_wire = auth_srv.handle_query_wire(q_wire, client_ip="127.0.0.1", now_s=1_700_000_000)

        def _validate_once() -> None:
            res.pending[(st.txid, st.src_port, st.canonical_qname, st.qtype)] = st
            res.process_inbound_wire(resp_wire, dest_port=st.src_port)

        ops: List[Tuple[str, Callable[[], object]]] = [
            ("DnsWireCodec.encode (OPT+COOKIE)", lambda: DnsWireCodec.encode(sample_msg)),
            ("DnsWireCodec.decode (OPT+COOKIE)", lambda: DnsWireCodec.decode(encoded_wire)),
            ("Cookie SipHash-2-4 Sign (16B)", lambda: sip_engine.generate_server_cookie(cc, "192.0.2.10", 1_700_000_000)),
            ("Cookie SipHash-2-4 Verify (16B)", lambda: sip_engine.verify_server_cookie_detailed(cc, sc_sip, "192.0.2.10", 1_700_000_005)),
            ("Cookie HMAC-SHA256 Sign (24B)", lambda: hmac_engine.generate_server_cookie(cc, "192.0.2.10", 1_700_000_000)),
            ("Cookie HMAC-SHA256 Verify (24B)", lambda: hmac_engine.verify_server_cookie_detailed(cc, sc_hmac, "192.0.2.10", 1_700_000_005)),
            ("ShieldedResolver Validate (Full)", _validate_once),
            ("RateGuard.evaluate (Prefix+RRL)", lambda: guard.evaluate("198.51.100.10", "bench.target.example", DnsRecordType.A, 64, authenticated=True, now_s=1.0)),
        ]
        return [
            cls._measure_operation_dispersion(name, fn, trials=trials, samples_per_trial=samples_per_trial)
            for name, fn in ops
        ]

    @staticmethod
    def run_birthday_collision_scaling(
        profile: DefenseProfile,
        port_pool_size: int,
        concurrent_queries_q: int,
        spoofs_per_trial: int = 256,
        trials: int = 150,
        cookie_algorithm: str = "hmac_sha256",
        seed: int = 2026,
    ) -> BirthdayCollisionPoint:
        """
        Evaluates multi-query Kaminsky birthday collision scaling under constrained NAT port pools
        P and q concurrent identical-QNAME pending slots against S spoofed responses per trial.
        """
        if not (1 <= port_pool_size <= 64512):
            raise ValueError("port_pool_size must be in [1, 64512]")
        if concurrent_queries_q < 1:
            raise ValueError("concurrent_queries_q must be >= 1")

        engine = DnsCookieEngine(algorithm=cookie_algorithm)
        server = AuthoritativeCookieServer(zone_apex="target.example", cookie_engine=engine, require_server_cookie=False)
        resolver = ShieldedRecursiveResolver(
            profile=profile,
            client_cookie_engine=engine,
            port_pool_size=port_pool_size,
        )
        spoofer = KaminskyRaceSpoofer(zone_apex="target.example", seed=seed)

        target_qname = "bday.target.example"
        letter_bits = Dns0x20Encoder.count_entropy_bits(target_qname)
        base_bits = 16.0 + math.log2(port_pool_size)
        if profile == DefenseProfile.RFC5452_ENTROPY:
            eff_bits = base_bits
        elif profile == DefenseProfile.ENTROPY_PLUS_0X20:
            eff_bits = base_bits + letter_bits
        elif profile == DefenseProfile.FULL_COOKIE_SHIELD:
            eff_bits = base_bits + letter_bits + 64.0
        else:
            eff_bits = 16.0

        # Theoretical birthday/multi-slot hit probability: 1 - (1 - q / 2^eff_bits)^S
        if eff_bits >= 60.0:
            theo_prob_pct = 0.0
        else:
            p_hit = min(1.0, float(concurrent_queries_q) / (2.0 ** eff_bits))
            theo_prob_pct = 100.0 * (1.0 - ((1.0 - p_hit) ** spoofs_per_trial))

        # Prebuild a wire template so TXID + forged cookie patching runs cleanly at high speed
        template_spoof = bytearray(
            spoofer.craft_poison_response(
                qname=target_qname,
                txid=0,
                qtype=DnsRecordType.A,
                out_of_bailiwick=False,
                forged_cookie=EdnsCookieOption(client_cookie=b"\xaa" * 8, server_cookie=b"\xbb" * 16)
                if profile == DefenseProfile.FULL_COOKIE_SHIELD
                else None,
            )
        )

        poisoned_trials = 0
        legitimate_resolved = 0
        val_latencies: List[float] = []

        for t_idx in range(trials):
            resolver.pending.clear()
            resolver.cache.clear()
            resolver.telemetry.cache_poison_hits = 0

            states_and_wires = []
            while len(states_and_wires) < concurrent_queries_q:
                st, q_wire = resolver.build_outbound_query(qname=target_qname, server_port=53)
                states_and_wires.append((st, q_wire))

            # Race S spoofed responses against the q open slots across [1024, 1024 + port_pool_size - 1]
            trial_poisoned = False
            for _ in range(spoofs_per_trial):
                guess_txid = spoofer.rng.randrange(0, 65536)
                guess_port = 1024 + spoofer.rng.randrange(0, port_pool_size)
                struct.pack_into("!H", template_spoof, 0, guess_txid)
                dec = resolver.process_inbound_wire(
                    bytes(template_spoof),
                    dest_port=guess_port,
                    src_ip="127.0.0.1",
                    src_port=53,
                    is_poisoned_injection=True,
                )
                val_latencies.append(dec.latency_us)
                if dec.accepted:
                    trial_poisoned = True
                    break

            if trial_poisoned or resolver.telemetry.cache_poison_hits > 0:
                poisoned_trials += 1
            else:
                # Resolve first pending query cleanly
                st0, q_wire0 = states_and_wires[0]
                auth_wire = server.handle_query_wire(q_wire0, client_ip="127.0.0.1")
                d_ok = resolver.process_inbound_wire(auth_wire, dest_port=st0.src_port, src_ip="127.0.0.1", src_port=53)
                val_latencies.append(d_ok.latency_us)
                if d_ok.accepted:
                    legitimate_resolved += 1

        mean_val = (sum(val_latencies) / len(val_latencies)) if val_latencies else 0.0
        return BirthdayCollisionPoint(
            profile=profile.value,
            port_pool_size=port_pool_size,
            concurrent_queries_q=concurrent_queries_q,
            spoofs_per_trial=spoofs_per_trial,
            trials=trials,
            effective_entropy_bits=round(eff_bits, 2),
            theoretical_collision_prob_pct=round(theo_prob_pct, 4),
            empirical_poisoned_trials=poisoned_trials,
            empirical_poison_rate_pct=round(100.0 * poisoned_trials / trials, 4),
            legitimate_resolved=legitimate_resolved,
            mean_validation_us=round(mean_val, 3),
        )

    @staticmethod
    def run_thread_contention_sweep(
        profile: DefenseProfile = DefenseProfile.FULL_COOKIE_SHIELD,
        cookie_algorithm: str = "hmac_sha256",
        workers: int = 4,
        total_queries: int = 600,
        spoofs_per_query: int = 4,
        seed: int = 777,
    ) -> ResolverThreadContentionPoint:
        """
        Benchmarks shared ShieldedRecursiveResolver + AuthoritativeCookieServer RLock contention
        under w concurrent worker threads with interleaved spoofed race frames.
        """
        if workers < 1:
            raise ValueError("workers must be >= 1")

        engine = DnsCookieEngine(algorithm=cookie_algorithm)
        server = AuthoritativeCookieServer(zone_apex="target.example", cookie_engine=engine, require_server_cookie=True)
        resolver = ShieldedRecursiveResolver(profile=profile, client_cookie_engine=engine)

        # Pre-generate deterministic spoof payload bytes per worker to avoid RNG lock contention
        spoof_templates = [
            KaminskyRaceSpoofer(zone_apex="target.example", seed=seed + w).craft_poison_response(
                qname=f"w{w}.target.example",
                txid=0x1000 + w,
                forged_cookie=EdnsCookieOption(client_cookie=os.urandom(8), server_cookie=os.urandom(16)),
            )
            for w in range(workers)
        ]

        per_worker_base = total_queries // workers
        rem = total_queries % workers

        def _worker_task(w_idx: int, count: int) -> Tuple[int, int, int, List[float]]:
            resolved = 0
            poisoned = 0
            rejected = 0
            latencies: List[float] = []
            spoof_wire = spoof_templates[w_idx]

            for q_idx in range(count):
                t0 = time.perf_counter_ns()
                qname = f"t{w_idx}-{q_idx}.target.example"
                state, q_wire = resolver.build_outbound_query(qname=qname, server_port=53)

                for _ in range(spoofs_per_query):
                    dec_s = resolver.process_inbound_wire(
                        spoof_wire,
                        dest_port=state.src_port,
                        src_ip="127.0.0.1",
                        src_port=53,
                        is_poisoned_injection=True,
                    )
                    if dec_s.accepted:
                        poisoned += 1
                    else:
                        rejected += 1

                resp_wire = server.handle_query_wire(q_wire, client_ip="127.0.0.1")
                dec = resolver.process_inbound_wire(resp_wire, dest_port=state.src_port, src_ip="127.0.0.1", src_port=53)
                if dec.badcookie_retry_needed:
                    retry_st, retry_wire = resolver.rebuild_badcookie_retry(state)
                    resp2 = server.handle_query_wire(retry_wire, client_ip="127.0.0.1")
                    dec = resolver.process_inbound_wire(resp2, dest_port=retry_st.src_port, src_ip="127.0.0.1", src_port=53)
                if dec.accepted:
                    resolved += 1
                latencies.append((time.perf_counter_ns() - t0) / 1000.0)

            return resolved, poisoned, rejected, latencies

        wall_start = time.perf_counter()
        all_latencies: List[float] = []
        total_resolved = 0
        total_poisoned = 0
        total_rejected = 0

        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [
                pool.submit(_worker_task, w_idx, per_worker_base + (1 if w_idx < rem else 0))
                for w_idx in range(workers)
            ]
            for fut in concurrent.futures.as_completed(futures):
                r, p, rej, lats = fut.result()
                total_resolved += r
                total_poisoned += p
                total_rejected += rej
                all_latencies.extend(lats)

        wall_s = time.perf_counter() - wall_start
        ordered = sorted(all_latencies)
        p50 = _linear_quantile(ordered, 0.50)
        p95 = _linear_quantile(ordered, 0.95)
        p99 = _linear_quantile(ordered, 0.99)
        tail_ratio = (p99 / p50) if p50 > 0.0 else 0.0
        qps = (total_resolved / wall_s) if wall_s > 0.0 else 0.0

        return ResolverThreadContentionPoint(
            profile=profile.value,
            cookie_algorithm=cookie_algorithm,
            workers=workers,
            total_queries=total_queries,
            spoofs_per_query=spoofs_per_query,
            legitimate_resolved=total_resolved,
            poisoned_trials=total_poisoned,
            spoofs_rejected=total_rejected,
            wall_time_s=round(wall_s, 4),
            throughput_qps=round(qps, 1),
            p50_latency_us=round(p50, 2),
            p95_latency_us=round(p95, 2),
            p99_latency_us=round(p99, 2),
            tail_ratio_p99_p50=round(tail_ratio, 2),
        )
