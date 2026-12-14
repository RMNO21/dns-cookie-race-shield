"""
Red Engine (Stage 2): 0x20-Stripping Forwarder Attack Evaluator & Multi-Resolver
Isolated Loopback (UDP/TCP) / AF_UNIX (DGRAM/STREAM) Concurrent Stress Harness.
"""

from __future__ import annotations

import os
import socket
import tempfile
import threading
import time
from typing import Dict, List, Optional, Tuple

from dns_cookie_race_shield.blue_engine.dns_codec import DnsWireCodec
from dns_cookie_race_shield.blue_engine.dns_shield import (
    AuthoritativeCookieServer,
    DnsCookieEngine,
    ShieldedRecursiveResolver,
)
from dns_cookie_race_shield.blue_engine.transport_daemon import (
    AuthoritativeDualStackDaemon,
    CaseStrippingForwarderDaemon,
    EndpointType,
)
from dns_cookie_race_shield.models import (
    DefenseProfile,
    DnsMessage,
    DnsQuestion,
    DnsRecordType,
    ForwarderStripReport,
    MultiResolverStressReport,
    PendingQueryState,
    RejectionReason,
)
from dns_cookie_race_shield.red_engine.race_adversary import KaminskyRaceSpoofer


def _bind_worker_state_to_port(
    resolver: ShieldedRecursiveResolver,
    state: PendingQueryState,
    port_num: int,
) -> None:
    resolver.pending.pop((state.txid, state.src_port, state.canonical_qname, state.qtype), None)
    state.src_port = port_num
    resolver.pending[(state.txid, port_num, state.canonical_qname, state.qtype)] = state


def _quantile(sorted_vals: List[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, int(q * (len(sorted_vals) - 1)))
    return sorted_vals[idx]


class ForwarderStripEvaluator:
    """
    Evaluates the security-vs-availability trade-off when a middlebox forwarder
    strips draft-vixie-dnsext-dns0x20 mixed-case bits under Kaminsky racing
    and exact (TXID, port) oracle leaks.
    """

    @staticmethod
    def _strip_query_0x20(query_wire: bytes) -> bytes:
        msg = DnsWireCodec.decode(query_wire)
        stripped = DnsMessage(
            txid=msg.txid,
            is_response=msg.is_response,
            opcode=msg.opcode,
            aa=msg.aa,
            tc=msg.tc,
            rd=msg.rd,
            ra=msg.ra,
            rcode=msg.rcode,
            questions=[DnsQuestion(qname=q.qname.lower(), qtype=q.qtype, qclass=q.qclass) for q in msg.questions],
            answers=msg.answers,
            authorities=msg.authorities,
            additionals=msg.additionals,
        )
        return DnsWireCodec.encode(stripped)

    @classmethod
    def run_strip_evaluation(
        cls,
        profile: DefenseProfile,
        ox20_fallback_mode: str = "cookie_guarded",
        forwarder_mode: str = "strip_lowercase",
        trials: int = 100,
        spoofs_per_trial: int = 32,
        oracle_tuple_leak: bool = False,
        cookie_algorithm: str = "hmac_sha256",
    ) -> ForwarderStripReport:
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
            allow_0x20_fallback_mode=ox20_fallback_mode,
        )
        spoofer = KaminskyRaceSpoofer(zone_apex="target.example", seed=2026)

        poisoned_trials = 0
        legit_resolved = 0
        latencies: List[float] = []

        for i in range(trials):
            qname = f"fwd{i}.target.example"
            state, query_wire = resolver.build_outbound_query(
                qname=qname,
                qtype=DnsRecordType.A,
                server_ip="127.0.0.1",
                server_port=53,
                zone_apex="target.example",
            )

            # Simulate up to 3 protocol exchanges (e.g. 0x20 fallback + BADCOOKIE retry)
            resolved_this_trial = False
            poisoned_this_trial = False
            for _step in range(3):
                oracle_txid = state.txid if oracle_tuple_leak else None
                burst = spoofer.generate_race_burst(
                    canonical_qname=state.canonical_qname,
                    target_port=state.src_port,
                    burst_count=spoofs_per_trial,
                    oracle_exact_txid_and_port=oracle_txid,
                    include_forged_cookie=(profile == DefenseProfile.FULL_COOKIE_SHIELD),
                )
                for pkt, dport in burst:
                    dec = resolver.process_inbound_wire(
                        pkt,
                        dest_port=dport,
                        src_ip="127.0.0.1",
                        src_port=53,
                        is_poisoned_injection=True,
                    )
                    latencies.append(dec.latency_us)
                    if dec.accepted:
                        poisoned_this_trial = True
                        break
                if poisoned_this_trial:
                    break

                outbound = cls._strip_query_0x20(query_wire) if forwarder_mode == "strip_lowercase" else query_wire
                resp_wire = auth.handle_query_wire(outbound, client_ip="127.0.0.1")
                dec = resolver.process_inbound_wire(
                    resp_wire,
                    dest_port=state.src_port,
                    src_ip="127.0.0.1",
                    src_port=53,
                    is_poisoned_injection=False,
                )
                latencies.append(dec.latency_us)
                if dec.accepted:
                    resolved_this_trial = True
                    break
                if dec.ox20_fallback_needed:
                    state, query_wire = resolver.rebuild_0x20_fallback_query(
                        state, badcookie_also=dec.badcookie_retry_needed
                    )
                    continue
                if dec.badcookie_retry_needed:
                    state, query_wire = resolver.rebuild_badcookie_retry(state)
                    continue
                break

            if poisoned_this_trial:
                poisoned_trials += 1
            elif resolved_this_trial:
                legit_resolved += 1

        return ForwarderStripReport(
            forwarder_mode=forwarder_mode,
            profile=profile.value,
            ox20_fallback_mode=ox20_fallback_mode,
            oracle_tuple_leak=oracle_tuple_leak,
            trials=trials,
            spoofs_per_trial=spoofs_per_trial,
            poisoned_trials=poisoned_trials,
            poison_rate_pct=(poisoned_trials / trials * 100.0) if trials else 0.0,
            legitimate_resolved=legit_resolved,
            availability_pct=(legit_resolved / trials * 100.0) if trials else 0.0,
            ox20_fallbacks=resolver.telemetry.ox20_downgrade_fallbacks,
            ox20_downgrade_blocked=resolver.telemetry.ox20_downgrade_blocked,
            mean_validation_us=sum(latencies) / len(latencies) if latencies else 0.0,
            rejected_breakdown=dict(resolver.telemetry.rejected_by_reason),
        )


class MultiResolverStressHarness:
    """
    Runs K concurrent isolated ShieldedRecursiveResolver workers against an
    AuthoritativeDualStackDaemon (with optional CaseStrippingForwarderDaemon)
    over either 127.0.0.1 UDP/TCP or AF_UNIX SOCK_DGRAM/SOCK_STREAM sockets,
    under active Kaminsky race + forged TC=1 truncation injection.
    """

    @staticmethod
    def _send_stream_query(
        transport: str,
        stream_endpoint: EndpointType,
        query_wire: bytes,
    ) -> bytes:
        family = socket.AF_INET if transport == "loopback_udp_tcp" else socket.AF_UNIX
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(2.0)
            sock.connect(stream_endpoint)
            DnsWireCodec.send_tcp_wire(sock, query_wire)
            return DnsWireCodec.recv_tcp_wire(sock)

    @classmethod
    def run_concurrent_stress(
        cls,
        transport: str = "loopback_udp_tcp",
        profile: DefenseProfile = DefenseProfile.FULL_COOKIE_SHIELD,
        cookie_algorithm: str = "hmac_sha256",
        forwarder_mode: str = "transparent",
        ox20_fallback_mode: str = "cookie_guarded",
        worker_count: int = 8,
        queries_per_worker: int = 20,
        spoofs_per_query: int = 16,
        oversized_txt_ratio: float = 0.25,
        max_udp_payload: int = 512,
        forged_tc_ratio: bool = True,
    ) -> MultiResolverStressReport:
        if transport not in ("loopback_udp_tcp", "af_unix"):
            raise ValueError(f"Unsupported transport: {transport}")

        auth_server = AuthoritativeCookieServer(
            zone_apex="target.example",
            server_ip="127.0.0.1",
            ns_name="ns1.target.example",
            ns_ip="192.0.2.53",
            default_a_ip="192.0.2.100",
            cookie_engine=DnsCookieEngine(algorithm=cookie_algorithm),
            require_server_cookie=(profile == DefenseProfile.FULL_COOKIE_SHIELD),
            max_udp_payload=max_udp_payload,
        )
        # Pre-register oversized TXT payloads (~900 B) that exceed max_udp_payload=512 to trigger real TC=1
        large_txt_chunks = [
            f"chunk-{idx:02d}:" + ("X" * 180)
            for idx in range(5)
        ]
        for w in range(worker_count):
            for q_idx in range(queries_per_worker):
                qname = f"w{w}-q{q_idx}.target.example"
                auth_server.set_multi_records(qname, DnsRecordType.TXT, large_txt_chunks)

        worker_temp_dir: Optional[tempfile.TemporaryDirectory[str]] = None
        if transport == "af_unix":
            worker_temp_dir = tempfile.TemporaryDirectory(prefix="dns_cookie_workers_")

        metrics_lock = threading.Lock()
        rtts_us: List[float] = []
        agg_rejected: Dict[str, int] = {}
        totals = {
            "resolved": 0,
            "poisoned": 0,
            "badcookie_rec": 0,
            "tcp_fallbacks": 0,
            "tcp_recoveries": 0,
            "spoofed_tc_blocked": 0,
            "ox20_downgrades": 0,
            "spoofs_sent": 0,
        }

        with AuthoritativeDualStackDaemon(
            server=auth_server,
            transport=transport,
            response_delay_s=0.0002,
        ) as auth_daemon:
            fwd_ctx: Optional[CaseStrippingForwarderDaemon] = None
            if forwarder_mode != "direct":
                assert auth_daemon.dgram_endpoint is not None and auth_daemon.stream_endpoint is not None
                fwd_ctx = CaseStrippingForwarderDaemon(
                    upstream_dgram=auth_daemon.dgram_endpoint,
                    upstream_stream=auth_daemon.stream_endpoint,
                    transport=transport,
                    mode=forwarder_mode,
                    response_delay_s=0.0,
                ).start()

            try:
                target_dgram = fwd_ctx.dgram_endpoint if fwd_ctx else auth_daemon.dgram_endpoint
                target_stream = fwd_ctx.stream_endpoint if fwd_ctx else auth_daemon.stream_endpoint
                target_port = fwd_ctx.logical_port if fwd_ctx else auth_daemon.logical_port
                assert target_dgram is not None and target_stream is not None

                def _worker(worker_id: int) -> None:
                    resolver = ShieldedRecursiveResolver(
                        profile=profile,
                        client_cookie_engine=DnsCookieEngine(algorithm=cookie_algorithm),
                        client_ip="127.0.0.1",
                        allow_0x20_fallback_mode=ox20_fallback_mode,
                        udp_payload_size=max_udp_payload,
                    )
                    spoofer = KaminskyRaceSpoofer(zone_apex="target.example", seed=500 + worker_id)

                    if transport == "loopback_udp_tcp":
                        res_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                        res_sock.bind(("127.0.0.1", 0))
                        res_endpoint: EndpointType = res_sock.getsockname()
                        worker_port = int(res_endpoint[1])
                        spoof_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    else:
                        assert worker_temp_dir is not None
                        res_path = os.path.join(worker_temp_dir.name, f"w{worker_id}_res.sock")
                        spoof_path = os.path.join(worker_temp_dir.name, f"w{worker_id}_spoof.sock")
                        res_sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
                        res_sock.bind(res_path)
                        res_endpoint = res_path
                        worker_port = 53000 + worker_id
                        spoof_sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
                        spoof_sock.bind(spoof_path)

                    res_sock.settimeout(1.5)
                    local_rtts: List[float] = []
                    local_resolved = 0
                    local_poisoned = 0
                    local_spoofs = 0

                    try:
                        txt_stride = max(1, int(round(1.0 / oversized_txt_ratio))) if oversized_txt_ratio > 0 else 0
                        for q_idx in range(queries_per_worker):
                            use_txt = txt_stride > 0 and (q_idx % txt_stride == 0)
                            qtype = DnsRecordType.TXT if use_txt else DnsRecordType.A
                            qname = f"w{worker_id}-q{q_idx}.target.example"

                            t0_ns = time.perf_counter_ns()
                            state, query_wire = resolver.build_outbound_query(
                                qname=qname,
                                qtype=qtype,
                                server_ip="127.0.0.1",
                                server_port=target_port,
                                zone_apex="target.example",
                            )
                            _bind_worker_state_to_port(resolver, state, worker_port)

                            trial_done = False
                            for _attempt in range(4):
                                txid_hint = (state.txid - 4) & 0xFFFF if profile == DefenseProfile.BASELINE_STATIC else None
                                burst = spoofer.generate_race_burst(
                                    canonical_qname=state.canonical_qname,
                                    target_port=worker_port,
                                    burst_count=spoofs_per_query,
                                    txid_hint=txid_hint,
                                    include_forged_cookie=(profile == DefenseProfile.FULL_COOKIE_SHIELD),
                                    qtype=qtype,
                                    forged_tc=forged_tc_ratio,
                                )
                                for pkt, _ in burst:
                                    try:
                                        spoof_sock.sendto(pkt, res_endpoint)
                                        local_spoofs += 1
                                    except OSError:
                                        pass

                                res_sock.sendto(query_wire, target_dgram)

                                deadline = time.monotonic() + 1.5
                                need_retry = False
                                while time.monotonic() < deadline:
                                    try:
                                        pkt, peer = res_sock.recvfrom(8192)
                                    except socket.timeout:
                                        break
                                    is_legit = peer == target_dgram
                                    dec = resolver.process_inbound_wire(
                                        pkt,
                                        dest_port=worker_port,
                                        src_ip="127.0.0.1",
                                        src_port=target_port,
                                        is_poisoned_injection=not is_legit,
                                        transport="udp",
                                    )
                                    if dec.accepted:
                                        if is_legit:
                                            local_resolved += 1
                                        else:
                                            local_poisoned += 1
                                        trial_done = True
                                        break
                                    if dec.ox20_fallback_needed:
                                        state, query_wire = resolver.rebuild_0x20_fallback_query(
                                            state, badcookie_also=dec.badcookie_retry_needed
                                        )
                                        _bind_worker_state_to_port(resolver, state, worker_port)
                                        need_retry = True
                                        break
                                    if dec.badcookie_retry_needed:
                                        state, query_wire = resolver.rebuild_badcookie_retry(state)
                                        _bind_worker_state_to_port(resolver, state, worker_port)
                                        need_retry = True
                                        break
                                    if dec.tcp_fallback_needed:
                                        state, tcp_query = resolver.rebuild_tcp_fallback_query(state)
                                        _bind_worker_state_to_port(resolver, state, worker_port)
                                        tcp_reply = cls._send_stream_query(transport, target_stream, tcp_query)
                                        tcp_dec = resolver.process_inbound_wire(
                                            tcp_reply,
                                            dest_port=worker_port,
                                            src_ip="127.0.0.1",
                                            src_port=target_port,
                                            is_poisoned_injection=False,
                                            transport="tcp",
                                        )
                                        if tcp_dec.accepted:
                                            local_resolved += 1
                                        trial_done = True
                                        break
                                    if is_legit and dec.reason not in (
                                        RejectionReason.TXID_MISMATCH,
                                        RejectionReason.PORT_MISMATCH,
                                        RejectionReason.TUPLE_MISMATCH,
                                    ):
                                        # Legitimate reply for current query was permanently rejected (e.g. strict 0x20 under strip)
                                        trial_done = True
                                        break

                                # Drain stray spoof packets queued for this query
                                res_sock.settimeout(0.001)
                                while True:
                                    try:
                                        res_sock.recvfrom(8192)
                                    except socket.timeout:
                                        break
                                res_sock.settimeout(1.5)

                                if trial_done or not need_retry:
                                    break

                            local_rtts.append((time.perf_counter_ns() - t0_ns) / 1000.0)
                    finally:
                        res_sock.close()
                        spoof_sock.close()

                    with metrics_lock:
                        rtts_us.extend(local_rtts)
                        totals["resolved"] += local_resolved
                        totals["poisoned"] += local_poisoned
                        totals["badcookie_rec"] += resolver.telemetry.badcookie_recoveries
                        totals["tcp_fallbacks"] += resolver.telemetry.tcp_fallbacks
                        totals["tcp_recoveries"] += resolver.telemetry.tcp_recoveries
                        totals["spoofed_tc_blocked"] += resolver.telemetry.spoofed_tc_rejected
                        totals["ox20_downgrades"] += resolver.telemetry.ox20_downgrade_fallbacks
                        totals["spoofs_sent"] += local_spoofs
                        for reason_k, count in resolver.telemetry.rejected_by_reason.items():
                            agg_rejected[reason_k] = agg_rejected.get(reason_k, 0) + count

                t_wall0 = time.perf_counter()
                threads = [threading.Thread(target=_worker, args=(w,)) for w in range(worker_count)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join()
                wall_s = max(1e-6, time.perf_counter() - t_wall0)
            finally:
                if fwd_ctx is not None:
                    fwd_ctx.stop()
                if worker_temp_dir is not None:
                    worker_temp_dir.cleanup()

        total_queries = worker_count * queries_per_worker
        rtts_sorted = sorted(rtts_us)
        return MultiResolverStressReport(
            transport=transport,
            profile=profile.value,
            cookie_algorithm=cookie_algorithm,
            forwarder_mode=forwarder_mode,
            worker_count=worker_count,
            queries_per_worker=queries_per_worker,
            total_queries=total_queries,
            legitimate_resolved=totals["resolved"],
            availability_pct=(totals["resolved"] / total_queries * 100.0) if total_queries else 0.0,
            poisoned_trials=totals["poisoned"],
            poison_rate_pct=(totals["poisoned"] / total_queries * 100.0) if total_queries else 0.0,
            badcookie_recoveries=totals["badcookie_rec"],
            tcp_fallbacks=totals["tcp_fallbacks"],
            tcp_recoveries=totals["tcp_recoveries"],
            spoofed_tc_blocked=totals["spoofed_tc_blocked"],
            ox20_downgrades=totals["ox20_downgrades"],
            total_spoofs_sent=totals["spoofs_sent"],
            wall_time_s=wall_s,
            throughput_qps=total_queries / wall_s,
            mean_rtt_us=sum(rtts_us) / len(rtts_us) if rtts_us else 0.0,
            p50_rtt_us=_quantile(rtts_sorted, 0.50),
            p95_rtt_us=_quantile(rtts_sorted, 0.95),
            p99_rtt_us=_quantile(rtts_sorted, 0.99),
            rejected_breakdown=agg_rejected,
        )
