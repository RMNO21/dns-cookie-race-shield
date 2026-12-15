"""
Red Engine (Stage 3): Adaptive Anti-Race Escalation Evaluator, Key Rotation Sweep Harness,
and DNS Amplification/Reflection Flood Attacker.
"""

from __future__ import annotations

import os
import socket
import time
from typing import Dict, List, Optional, Tuple

from dns_cookie_race_shield.blue_engine.dns_codec import DnsWireCodec
from dns_cookie_race_shield.blue_engine.dns_shield import (
    AuthoritativeCookieServer,
    DnsCookieEngine,
    ShieldedRecursiveResolver,
)
from dns_cookie_race_shield.blue_engine.rate_guard import DnsAmplificationRateGuard
from dns_cookie_race_shield.blue_engine.transport_daemon import AuthoritativeDualStackDaemon
from dns_cookie_race_shield.models import (
    AdaptiveEscalationReport,
    AmplificationGuardReport,
    DefenseProfile,
    DnsClass,
    DnsMessage,
    DnsQuestion,
    DnsRcode,
    DnsRecordType,
    EdnsCookieOption,
    EscalationState,
    KeyRotationSweepReport,
    RejectionReason,
)
from dns_cookie_race_shield.red_engine.race_adversary import KaminskyRaceSpoofer


def _quantile(sorted_vals: List[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, int(q * (len(sorted_vals) - 1)))
    return sorted_vals[idx]


class AdaptiveRaceAndRotationEvaluator:
    """
    Evaluates Stage 3 adaptive escalation/self-healing under multi-phase Kaminsky attacks
    and zero-downtime RFC 7873 dual-secret key rotation sweeps.
    """

    @staticmethod
    def run_adaptive_escalation_eval(
        profile: DefenseProfile = DefenseProfile.FULL_COOKIE_SHIELD,
        adaptive_escalation: bool = True,
        escalate_to_tcp: bool = True,
        phase_a_clean: int = 30,
        phase_b_attack: int = 50,
        phase_c_cooldown: int = 30,
        spoofs_per_attack_query: int = 64,
        burst_threshold: int = 32,
        cooldown_clean_responses: int = 10,
        cookie_algorithm: str = "hmac_sha256",
    ) -> AdaptiveEscalationReport:
        auth = AuthoritativeCookieServer(
            zone_apex="target.example",
            server_ip="127.0.0.1",
            cookie_engine=DnsCookieEngine(algorithm=cookie_algorithm),
            require_server_cookie=(profile == DefenseProfile.FULL_COOKIE_SHIELD),
        )
        resolver = ShieldedRecursiveResolver(
            profile=profile,
            client_cookie_engine=DnsCookieEngine(algorithm=cookie_algorithm),
            client_ip="127.0.0.1",
            burst_quarantine_threshold=burst_threshold,
            allow_0x20_fallback_mode="cookie_guarded",
            adaptive_escalation=adaptive_escalation,
            escalate_to_tcp_on_race=escalate_to_tcp,
            strict_0x20_during_race=True,
            cooldown_clean_responses=cooldown_clean_responses,
        )
        spoofer = KaminskyRaceSpoofer(zone_apex="target.example", seed=3030)

        latencies: List[float] = []
        poisoned_trials = 0
        legit_resolved = 0
        total_queries = phase_a_clean + phase_b_attack + phase_c_cooldown

        for idx in range(total_queries):
            in_attack_phase = phase_a_clean <= idx < (phase_a_clean + phase_b_attack)
            qname = f"adapt{idx}.target.example"
            state, query_wire = resolver.build_outbound_query(
                qname=qname,
                qtype=DnsRecordType.A,
                server_ip="127.0.0.1",
                server_port=53,
                zone_apex="target.example",
            )

            trial_poisoned = False
            if in_attack_phase:
                burst = spoofer.generate_race_burst(
                    canonical_qname=state.canonical_qname,
                    target_port=state.src_port,
                    burst_count=spoofs_per_attack_query,
                    txid_hint=(state.txid - 4) & 0xFFFF,
                    include_forged_cookie=(profile == DefenseProfile.FULL_COOKIE_SHIELD),
                    oracle_exact_txid_and_port=(state.txid if idx % 10 == 0 else None),
                )
                for pkt, dport in burst:
                    dec = resolver.process_inbound_wire(
                        pkt,
                        dest_port=dport,
                        src_ip="127.0.0.1",
                        src_port=53,
                        is_poisoned_injection=True,
                        transport=("tcp" if state.via_tcp else "udp"),
                    )
                    latencies.append(dec.latency_us)
                    if dec.accepted:
                        trial_poisoned = True
                        break

                # Also probe strict 0x20 downgrade defense during active attack
                if not trial_poisoned and profile == DefenseProfile.FULL_COOKIE_SHIELD and idx % 5 == 0 and state.client_cookie:
                    downgrade_probe = spoofer.craft_poison_response(
                        qname=state.canonical_qname,
                        txid=state.txid,
                        forged_cookie=EdnsCookieOption(client_cookie=state.client_cookie, server_cookie=None),
                    )
                    dec_dg = resolver.process_inbound_wire(
                        downgrade_probe,
                        dest_port=state.src_port,
                        src_ip="127.0.0.1",
                        src_port=53,
                        is_poisoned_injection=True,
                        transport=("tcp" if state.via_tcp else "udp"),
                    )
                    latencies.append(dec_dg.latency_us)
                    if dec_dg.accepted:
                        trial_poisoned = True

            if trial_poisoned:
                poisoned_trials += 1
                continue

            transport = "tcp" if state.via_tcp else "udp"
            resp_wire = auth.handle_query_wire(query_wire, client_ip="127.0.0.1", transport=transport)
            dec = resolver.process_inbound_wire(
                resp_wire,
                dest_port=state.src_port,
                src_ip="127.0.0.1",
                src_port=53,
                is_poisoned_injection=False,
                transport=transport,
            )
            latencies.append(dec.latency_us)
            if dec.badcookie_retry_needed:
                state, retry_wire = resolver.rebuild_badcookie_retry(state)
                r_transport = "tcp" if state.via_tcp else "udp"
                retry_resp = auth.handle_query_wire(retry_wire, client_ip="127.0.0.1", transport=r_transport)
                dec = resolver.process_inbound_wire(
                    retry_resp,
                    dest_port=state.src_port,
                    src_ip="127.0.0.1",
                    src_port=53,
                    is_poisoned_injection=False,
                    transport=r_transport,
                )
                latencies.append(dec.latency_us)
            if dec.accepted:
                legit_resolved += 1

        sorted_lat = sorted(latencies)
        final_state = resolver.zone_escalation_state.get("127.0.0.1:53", EscalationState.NORMAL).value
        return AdaptiveEscalationReport(
            profile=profile.value,
            escalate_to_tcp=escalate_to_tcp,
            phase_a_clean_queries=phase_a_clean,
            phase_b_attack_queries=phase_b_attack,
            phase_c_cooldown_queries=phase_c_cooldown,
            spoofs_per_attack_query=spoofs_per_attack_query,
            poisoned_trials=poisoned_trials,
            poison_rate_pct=(poisoned_trials / total_queries * 100.0) if total_queries else 0.0,
            legitimate_resolved=legit_resolved,
            availability_pct=(legit_resolved / total_queries * 100.0) if total_queries else 0.0,
            escalations_triggered=resolver.telemetry.race_escalations,
            deescalations_completed=resolver.telemetry.race_deescalations,
            tcp_escalated_queries=resolver.telemetry.tcp_escalated_queries,
            strict_0x20_blocks=resolver.telemetry.strict_0x20_enforced,
            quarantined_ports_rotated=resolver.telemetry.quarantined_ports_rotated,
            mean_validation_us=sum(latencies) / len(latencies) if latencies else 0.0,
            p99_validation_us=_quantile(sorted_lat, 0.99),
            final_zone_state=final_state,
        )

    @staticmethod
    def run_key_rotation_sweep(
        cookie_algorithm: str = "hmac_sha256",
        epochs_rotated: int = 6,
        queries_per_epoch: int = 50,
        max_cookie_age_s: int = 300,
    ) -> KeyRotationSweepReport:
        server_engine = DnsCookieEngine(algorithm=cookie_algorithm, max_cookie_age_s=max_cookie_age_s)
        auth = AuthoritativeCookieServer(
            zone_apex="target.example",
            server_ip="127.0.0.1",
            cookie_engine=server_engine,
            require_server_cookie=True,
        )
        resolver = ShieldedRecursiveResolver(
            profile=DefenseProfile.FULL_COOKIE_SHIELD,
            client_cookie_engine=DnsCookieEngine(algorithm=cookie_algorithm),
            client_ip="127.0.0.1",
        )

        base_now_s = 1_765_000_000
        epoch_cookies: List[bytes] = []
        verify_latencies: List[float] = []
        legit_resolved = 0
        poisoned_trials = 0
        evicted_epoch_recoveries = 0
        forged_rejections = 0
        expired_rejections = 0
        total_queries = 0

        for epoch in range(epochs_rotated):
            if epoch > 0:
                server_engine.rotate_server_secret()

            # Test evicted epoch (E-2) recovery via BADCOOKIE
            if len(epoch_cookies) >= 2:
                stale_cookie = epoch_cookies[-2]
                resolver.server_cookie_cache["127.0.0.1"] = stale_cookie
                state, q_wire = resolver.build_outbound_query(
                    qname=f"evicted-e{epoch}.target.example",
                    server_ip="127.0.0.1",
                    server_port=53,
                    zone_apex="target.example",
                )
                total_queries += 1
                resp = auth.handle_query_wire(q_wire, client_ip="127.0.0.1", now_s=base_now_s + epoch * 10)
                dec = resolver.process_inbound_wire(resp, dest_port=state.src_port, src_ip="127.0.0.1", src_port=53)
                if dec.badcookie_retry_needed:
                    state, retry_wire = resolver.rebuild_badcookie_retry(state)
                    retry_resp = auth.handle_query_wire(retry_wire, client_ip="127.0.0.1", now_s=base_now_s + epoch * 10)
                    dec2 = resolver.process_inbound_wire(retry_resp, dest_port=state.src_port, src_ip="127.0.0.1", src_port=53)
                    if dec2.accepted:
                        legit_resolved += 1
                        evicted_epoch_recoveries += 1

            # Restore E-1 cookie (if present) so the first query of epoch E exercises the grace window
            if epoch_cookies:
                resolver.server_cookie_cache["127.0.0.1"] = epoch_cookies[-1]

            for q_idx in range(queries_per_epoch):
                total_queries += 1
                cur_s = base_now_s + epoch * 10
                state, q_wire = resolver.build_outbound_query(
                    qname=f"rot-e{epoch}-q{q_idx}.target.example",
                    server_ip="127.0.0.1",
                    server_port=53,
                    zone_apex="target.example",
                )
                t0 = time.perf_counter_ns()
                resp = auth.handle_query_wire(q_wire, client_ip="127.0.0.1", now_s=cur_s)
                verify_latencies.append((time.perf_counter_ns() - t0) / 1000.0)

                dec = resolver.process_inbound_wire(resp, dest_port=state.src_port, src_ip="127.0.0.1", src_port=53)
                if dec.badcookie_retry_needed:
                    state, retry_wire = resolver.rebuild_badcookie_retry(state)
                    retry_resp = auth.handle_query_wire(retry_wire, client_ip="127.0.0.1", now_s=cur_s)
                    dec = resolver.process_inbound_wire(
                        retry_resp, dest_port=state.src_port, src_ip="127.0.0.1", src_port=53
                    )
                if dec.accepted:
                    legit_resolved += 1

                # Probe forged and expired cookies at the start of each epoch
                if q_idx == 0 and state.client_cookie is not None:
                    sc_len = 16 if cookie_algorithm == "siphash24" else 24
                    ok_forged, r_forged, _ = server_engine.verify_server_cookie_detailed(
                        state.client_cookie, os.urandom(sc_len), client_ip="127.0.0.1", now_s=cur_s
                    )
                    if not ok_forged and r_forged == RejectionReason.COOKIE_MISMATCH:
                        forged_rejections += 1

                    fresh_sc = resolver.server_cookie_cache.get("127.0.0.1")
                    if fresh_sc is not None:
                        ok_exp, r_exp, _ = server_engine.verify_server_cookie_detailed(
                            state.client_cookie,
                            fresh_sc,
                            client_ip="127.0.0.1",
                            now_s=cur_s + max_cookie_age_s + 5,
                        )
                        if not ok_exp and r_exp == RejectionReason.COOKIE_EXPIRED:
                            expired_rejections += 1

            if "127.0.0.1" in resolver.server_cookie_cache:
                epoch_cookies.append(resolver.server_cookie_cache["127.0.0.1"])

        sorted_lat = sorted(verify_latencies)
        return KeyRotationSweepReport(
            cookie_algorithm=cookie_algorithm,
            epochs_rotated=epochs_rotated,
            queries_per_epoch=queries_per_epoch,
            total_queries=total_queries,
            grace_window_hits=server_engine.grace_window_hits,
            evicted_epoch_recoveries=evicted_epoch_recoveries,
            forged_cookie_rejections=forged_rejections,
            expired_cookie_rejections=expired_rejections,
            legitimate_resolved=legit_resolved,
            availability_pct=(legit_resolved / total_queries * 100.0) if total_queries else 0.0,
            poisoned_trials=poisoned_trials,
            mean_verify_us=sum(verify_latencies) / len(verify_latencies) if verify_latencies else 0.0,
            p99_verify_us=_quantile(sorted_lat, 0.99),
        )


class AmplificationReflectionEvaluator:
    """
    Simulates spoofed-source DNS amplification/reflection floods (large TXT payloads)
    interleaved with legitimate cookie-authenticated clients across three server modes:
      - unprotected_open: require_server_cookie=False, rate_guard=None
      - cookie_only: require_server_cookie=True, rate_guard=None
      - cookie_plus_rrl: require_server_cookie=True, rate_guard=DnsAmplificationRateGuard
    """

    @staticmethod
    def _build_amp_query(qname: str, txid: int, cookie: Optional[EdnsCookieOption] = None) -> bytes:
        additionals = [DnsWireCodec.build_opt_rr(cookie=cookie, udp_payload_size=1232)]
        msg = DnsMessage(
            txid=txid & 0xFFFF,
            is_response=False,
            rd=True,
            questions=[DnsQuestion(qname=qname, qtype=DnsRecordType.TXT, qclass=DnsClass.IN)],
            additionals=additionals,
        )
        return DnsWireCodec.encode(msg)

    @staticmethod
    def _resolve_legit_loopback(
        resolver: ShieldedRecursiveResolver,
        legit_sock: socket.socket,
        legit_port: int,
        daemon: AuthoritativeDualStackDaemon,
        qname: str,
    ) -> bool:
        assert daemon.dgram_endpoint is not None and daemon.stream_endpoint is not None
        ls, lq = resolver.build_outbound_query(
            qname,
            qtype=DnsRecordType.TXT,
            server_port=daemon.logical_port,
        )
        for _ in range(3):
            resolver.pending.pop((ls.txid, ls.src_port, ls.canonical_qname, ls.qtype), None)
            ls.src_port = legit_port
            resolver.pending[(ls.txid, legit_port, ls.canonical_qname, ls.qtype)] = ls
            if ls.via_tcp:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tsock:
                    tsock.settimeout(1.0)
                    tsock.connect(daemon.stream_endpoint)
                    DnsWireCodec.send_tcp_wire(tsock, lq)
                    lr = DnsWireCodec.recv_tcp_wire(tsock)
                ldec = resolver.process_inbound_wire(
                    lr,
                    dest_port=legit_port,
                    src_ip="127.0.0.1",
                    src_port=daemon.logical_port,
                    transport="tcp",
                )
            else:
                legit_sock.sendto(lq, daemon.dgram_endpoint)
                lr, _ = legit_sock.recvfrom(8192)
                ldec = resolver.process_inbound_wire(
                    lr,
                    dest_port=legit_port,
                    src_ip="127.0.0.1",
                    src_port=daemon.logical_port,
                    transport="udp",
                )
            if ldec.accepted:
                return True
            if ldec.badcookie_retry_needed:
                ls, lq = resolver.rebuild_badcookie_retry(ls)
                continue
            if ldec.tcp_fallback_needed:
                ls, lq = resolver.rebuild_tcp_fallback_query(ls)
                continue
            return False
        return False
        additionals = [DnsWireCodec.build_opt_rr(cookie=cookie, udp_payload_size=1232)]
        msg = DnsMessage(
            txid=txid & 0xFFFF,
            is_response=False,
            rd=True,
            questions=[DnsQuestion(qname=qname, qtype=DnsRecordType.TXT, qclass=DnsClass.IN)],
            additionals=additionals,
        )
        return DnsWireCodec.encode(msg)

    @classmethod
    def run_amplification_benchmark(
        cls,
        defense_mode: str = "cookie_plus_rrl",
        transport: str = "in_process",
        flood_queries: int = 400,
        legit_queries: int = 40,
        harvested_cookie_ratio: float = 0.20,
        cookie_algorithm: str = "hmac_sha256",
    ) -> AmplificationGuardReport:
        if defense_mode not in ("unprotected_open", "cookie_only", "cookie_plus_rrl"):
            raise ValueError(f"Unsupported defense_mode: {defense_mode}")
        if transport not in ("in_process", "loopback_udp_tcp"):
            raise ValueError(f"Unsupported transport: {transport}")

        rate_guard: Optional[DnsAmplificationRateGuard] = None
        if defense_mode == "cookie_plus_rrl":
            rate_guard = DnsAmplificationRateGuard(
                ipv4_prefix_len=24,
                unauth_rps=4.0,
                unauth_burst=4.0,
                auth_rps=500.0,
                auth_burst=200.0,
                rrl_tuple_rps=3.0,
                rrl_tuple_burst=2.0,
                slip_ratio=4,
            )

        require_cookie = defense_mode != "unprotected_open"
        auth = AuthoritativeCookieServer(
            zone_apex="target.example",
            server_ip="127.0.0.1",
            cookie_engine=DnsCookieEngine(algorithm=cookie_algorithm),
            require_server_cookie=require_cookie,
            max_udp_payload=1232,
            rate_guard=rate_guard,
        )
        txt_chunks = [f"amp-chunk-{i:02d}:" + ("A" * 180) for i in range(4)]
        auth.set_multi_records("amp.target.example", DnsRecordType.TXT, txt_chunks)
        for i in range(legit_queries):
            auth.set_multi_records(f"legit-{i}.target.example", DnsRecordType.TXT, txt_chunks)

        victim_ip = "198.51.100.10"
        legit_ip = "127.0.0.1" if transport == "loopback_udp_tcp" else "198.51.100.25"
        attacker_cookie_client = b"\xaa\xbb\xcc\xdd\x11\x22\x33\x44"
        harvested_sc = auth.cookie_engine.generate_server_cookie(
            attacker_cookie_client, client_ip=victim_ip, timestamp_s=int(time.time())
        )

        resolver = ShieldedRecursiveResolver(
            profile=DefenseProfile.FULL_COOKIE_SHIELD,
            client_cookie_engine=DnsCookieEngine(algorithm=cookie_algorithm),
            client_ip=legit_ip,
            udp_payload_size=1232,
        )

        flood_bytes_in = 0
        flood_bytes_out = 0
        legit_resolved = 0

        if transport == "in_process":
            # Bootstrap legitimate client Server Cookie before flood arrives
            s0, q0 = resolver.build_outbound_query("legit-boot.target.example", qtype=DnsRecordType.TXT)
            r0 = auth.handle_query_wire(q0, client_ip=legit_ip, monotonic_s=0.0)
            d0 = resolver.process_inbound_wire(r0, dest_port=s0.src_port)
            if d0.badcookie_retry_needed:
                s0, q0 = resolver.rebuild_badcookie_retry(s0)
                r0 = auth.handle_query_wire(q0, client_ip=legit_ip, monotonic_s=0.001)
                resolver.process_inbound_wire(r0, dest_port=s0.src_port)

            harvested_stride = max(1, int(round(1.0 / harvested_cookie_ratio))) if harvested_cookie_ratio > 0 else 0
            legit_stride = max(1, flood_queries // max(1, legit_queries))
            legit_sent = 0
            sim_t = 0.01

            for f_idx in range(flood_queries):
                sim_t += 0.0005  # 2,000 pps spoofed reflection flood
                use_harvested = harvested_stride > 0 and (f_idx % harvested_stride == 0)
                cookie_opt = (
                    EdnsCookieOption(client_cookie=attacker_cookie_client, server_cookie=harvested_sc)
                    if use_harvested
                    else None
                )
                q_wire = cls._build_amp_query("amp.target.example", txid=1000 + f_idx, cookie=cookie_opt)
                flood_bytes_in += len(q_wire)
                resp_wire = auth.handle_query_wire(q_wire, client_ip=victim_ip, monotonic_s=sim_t)
                flood_bytes_out += len(resp_wire)

                if legit_sent < legit_queries and (f_idx % legit_stride == 0):
                    ls, lq = resolver.build_outbound_query(
                        f"legit-{legit_sent}.target.example", qtype=DnsRecordType.TXT
                    )
                    lr = auth.handle_query_wire(lq, client_ip=legit_ip, monotonic_s=sim_t)
                    ldec = resolver.process_inbound_wire(lr, dest_port=ls.src_port)
                    if ldec.badcookie_retry_needed:
                        ls, lq = resolver.rebuild_badcookie_retry(ls)
                        lr = auth.handle_query_wire(lq, client_ip=legit_ip, monotonic_s=sim_t)
                        ldec = resolver.process_inbound_wire(lr, dest_port=ls.src_port)
                    if ldec.accepted:
                        legit_resolved += 1
                    legit_sent += 1

            while legit_sent < legit_queries:
                sim_t += 0.001
                ls, lq = resolver.build_outbound_query(f"legit-{legit_sent}.target.example", qtype=DnsRecordType.TXT)
                lr = auth.handle_query_wire(lq, client_ip=legit_ip, monotonic_s=sim_t)
                ldec = resolver.process_inbound_wire(lr, dest_port=ls.src_port)
                if ldec.accepted:
                    legit_resolved += 1
                legit_sent += 1
        else:
            # Live isolated 127.0.0.1 UDP/TCP daemon benchmark
            with AuthoritativeDualStackDaemon(server=auth, transport="loopback_udp_tcp") as daemon:
                assert daemon.dgram_endpoint is not None and daemon.stream_endpoint is not None
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as flood_sock, socket.socket(
                    socket.AF_INET, socket.SOCK_DGRAM
                ) as legit_sock:
                    flood_sock.settimeout(0.003)
                    legit_sock.settimeout(1.0)
                    legit_sock.bind(("127.0.0.1", 0))
                    legit_port = int(legit_sock.getsockname()[1])

                    # Bootstrap legitimate client Server Cookie
                    cls._resolve_legit_loopback(
                        resolver, legit_sock, legit_port, daemon, "legit-boot.target.example"
                    )

                    # Flood over 127.0.0.1 UDP (note: 127.0.0.1 shares prefix with legit_ip, testing auth/unauth separation!)
                    harvested_local = auth.cookie_engine.generate_server_cookie(
                        attacker_cookie_client, client_ip="127.0.0.1", timestamp_s=int(time.time())
                    )
                    harvested_stride = (
                        max(1, int(round(1.0 / harvested_cookie_ratio))) if harvested_cookie_ratio > 0 else 0
                    )
                    legit_stride = max(1, flood_queries // max(1, legit_queries))
                    legit_sent = 0

                    for f_idx in range(flood_queries):
                        use_harvested = harvested_stride > 0 and (f_idx % harvested_stride == 0)
                        cookie_opt = (
                            EdnsCookieOption(client_cookie=attacker_cookie_client, server_cookie=harvested_local)
                            if use_harvested
                            else None
                        )
                        fq = cls._build_amp_query("amp.target.example", txid=2000 + f_idx, cookie=cookie_opt)
                        flood_bytes_in += len(fq)
                        flood_sock.sendto(fq, daemon.dgram_endpoint)
                        try:
                            f_resp, _ = flood_sock.recvfrom(8192)
                            flood_bytes_out += len(f_resp)
                        except socket.timeout:
                            pass

                        if legit_sent < legit_queries and (f_idx % legit_stride == 0):
                            if cls._resolve_legit_loopback(
                                resolver, legit_sock, legit_port, daemon, f"legit-{legit_sent}.target.example"
                            ):
                                legit_resolved += 1
                            legit_sent += 1

                    while legit_sent < legit_queries:
                        if cls._resolve_legit_loopback(
                            resolver, legit_sock, legit_port, daemon, f"legit-{legit_sent}.target.example"
                        ):
                            legit_resolved += 1
                        legit_sent += 1

        mean_guard_us = (
            sum(rate_guard.eval_latencies_us) / len(rate_guard.eval_latencies_us)
            if rate_guard is not None and rate_guard.eval_latencies_us
            else 0.0
        )
        amp_factor = (flood_bytes_out / flood_bytes_in) if flood_bytes_in else 0.0
        return AmplificationGuardReport(
            defense_mode=defense_mode,
            transport=transport,
            flood_queries=flood_queries,
            legit_queries=legit_queries,
            flood_bytes_in=flood_bytes_in,
            flood_bytes_out=flood_bytes_out,
            amplification_factor=amp_factor,
            badcookie_challenges=auth.badcookie_issued,
            rrl_slips_tc=auth.rrl_slips_sent,
            rrl_drops=auth.rrl_drops,
            legit_resolved=legit_resolved,
            legit_availability_pct=(legit_resolved / legit_queries * 100.0) if legit_queries else 0.0,
            mean_guard_eval_us=mean_guard_us,
        )
