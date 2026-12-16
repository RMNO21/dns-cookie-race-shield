"""
Blue Engine: RFC 5452 Entropy, 0x20 Case Randomization, Bailiwick Sanitization,
RFC 7873 DNS Cookies (SipHash-2-4 / HMAC-SHA256) & BADCOOKIE Recovery.
"""

from __future__ import annotations

import hmac
import ipaddress
import os
import secrets
import struct
import threading
import time
from collections import OrderedDict
from typing import Dict, List, Optional, Tuple

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.hmac import HMAC

from dns_cookie_race_shield.blue_engine.dns_codec import DnsWireCodec, siphash24
from dns_cookie_race_shield.blue_engine.rate_guard import DnsAmplificationRateGuard
from dns_cookie_race_shield.models import (
    DNS_COOKIE_CLIENT_LEN,
    CacheEntry,
    DefenseProfile,
    DnsClass,
    DnsMessage,
    DnsQuestion,
    DnsRcode,
    DnsRecordType,
    DnsResourceRecord,
    EdnsCookieOption,
    EscalationState,
    PendingQueryState,
    RateLimitAction,
    RejectionReason,
    ResolverTelemetry,
    ValidationDecision,
)

_COOKIE_META_STRUCT = struct.Struct("!B3sI")


class Dns0x20Encoder:
    """Implements draft-vixie-dnsext-dns0x20 QNAME bit-5 case randomization and verification."""

    @staticmethod
    def randomize_case(qname: str, rng: Optional[secrets.SystemRandom] = None) -> str:
        rand = rng or secrets.SystemRandom()
        out_chars: List[str] = []
        for ch in qname:
            if "a" <= ch <= "z" or "A" <= ch <= "Z":
                out_chars.append(ch.upper() if rand.getrandbits(1) else ch.lower())
            else:
                out_chars.append(ch)
        return "".join(out_chars)

    @staticmethod
    def count_entropy_bits(qname: str) -> int:
        return sum(1 for ch in qname if "a" <= ch <= "z" or "A" <= ch <= "Z")

    @staticmethod
    def exact_case_match(sent_qname: str, received_qname: str) -> bool:
        return sent_qname.rstrip(".") == received_qname.rstrip(".")


class BailiwickFilter:
    """Enforces RFC 2181 / RFC 5452 in-bailiwick checks on Authority and Additional RRsets."""

    @staticmethod
    def canonicalize(name: str) -> str:
        return name.rstrip(".").lower()

    @staticmethod
    def is_in_bailiwick(rr_name: str, zone_apex: str) -> bool:
        norm_rr = BailiwickFilter.canonicalize(rr_name)
        norm_apex = BailiwickFilter.canonicalize(zone_apex)
        if not norm_apex:
            return True
        return norm_rr == norm_apex or norm_rr.endswith("." + norm_apex)


class DnsCookieEngine:
    """
    RFC 7873 DNS Cookie generator and constant-time validator.
    Supports RFC 7873 Appendix B.1 SipHash-2-4 (16-byte server cookie) and
    OpenSSL HMAC-SHA256 (24-byte server cookie) with dual-secret key rotation.
    """

    def __init__(
        self,
        algorithm: str = "siphash24",
        client_secret: Optional[bytes] = None,
        server_secret: Optional[bytes] = None,
        max_cookie_age_s: int = 3600,
    ) -> None:
        if algorithm not in ("siphash24", "hmac_sha256"):
            raise ValueError(f"Unsupported cookie algorithm: {algorithm}")
        self.algorithm = algorithm
        self.max_cookie_age_s = max_cookie_age_s
        self._client_secret = client_secret or os.urandom(16)
        self._server_secret = server_secret or os.urandom(32 if algorithm == "hmac_sha256" else 16)
        self._prev_server_secret: Optional[bytes] = None
        self.server_key_epoch: int = 0
        self.client_key_epoch: int = 0
        self.current_key_hits: int = 0
        self.grace_window_hits: int = 0
        self._lock = threading.RLock()

    def rotate_server_secret(self, new_secret: Optional[bytes] = None) -> int:
        with self._lock:
            self._prev_server_secret = self._server_secret
            key_len = 32 if self.algorithm == "hmac_sha256" else 16
            self._server_secret = new_secret or os.urandom(key_len)
            self.server_key_epoch += 1
            return self.server_key_epoch

    def rotate_client_secret(self, new_secret: Optional[bytes] = None) -> int:
        with self._lock:
            self._client_secret = new_secret or os.urandom(16)
            self.client_key_epoch += 1
            return self.client_key_epoch

    def _prf(self, secret: bytes, data: bytes) -> bytes:
        if self.algorithm == "siphash24":
            return siphash24(secret[:16], data)
        mac = HMAC(secret, hashes.SHA256())
        mac.update(data)
        return mac.finalize()[:16]

    @staticmethod
    def _ip_bytes(ip_str: str) -> bytes:
        return ipaddress.ip_address(ip_str).packed

    def compute_client_cookie(self, server_ip: str, client_ip: str = "127.0.0.1") -> bytes:
        payload = self._ip_bytes(server_ip) + self._ip_bytes(client_ip)
        with self._lock:
            secret = self._client_secret[:16]
        tag = siphash24(secret, payload)
        return tag[:DNS_COOKIE_CLIENT_LEN]

    def generate_server_cookie(
        self,
        client_cookie: bytes,
        client_ip: str,
        timestamp_s: Optional[int] = None,
    ) -> bytes:
        if len(client_cookie) != DNS_COOKIE_CLIENT_LEN:
            raise ValueError("Client cookie must be 8 bytes")
        ts = int(time.time()) if timestamp_s is None else int(timestamp_s)
        meta = _COOKIE_META_STRUCT.pack(1, b"\x00\x00\x00", ts & 0xFFFFFFFF)
        with self._lock:
            secret = self._server_secret
        digest = self._prf(secret, client_cookie + meta + self._ip_bytes(client_ip))
        return meta + digest

    def verify_server_cookie_detailed(
        self,
        client_cookie: bytes,
        server_cookie: Optional[bytes],
        client_ip: str,
        now_s: Optional[int] = None,
    ) -> Tuple[bool, RejectionReason, str]:
        if len(client_cookie) != DNS_COOKIE_CLIENT_LEN or server_cookie is None:
            return False, RejectionReason.COOKIE_MISSING, "none"

        expected_len = 16 if self.algorithm == "siphash24" else 24
        if len(server_cookie) != expected_len:
            return False, RejectionReason.COOKIE_MISMATCH, "none"

        version, _res, ts = _COOKIE_META_STRUCT.unpack_from(server_cookie, 0)
        if version != 1:
            return False, RejectionReason.COOKIE_MISMATCH, "none"

        cur_s = int(time.time()) if now_s is None else int(now_s)
        if abs(cur_s - ts) > self.max_cookie_age_s:
            return False, RejectionReason.COOKIE_EXPIRED, "none"

        tag = server_cookie[_COOKIE_META_STRUCT.size :]
        auth_input = client_cookie + server_cookie[: _COOKIE_META_STRUCT.size] + self._ip_bytes(client_ip)

        with self._lock:
            cur_secret = self._server_secret
            prev_secret = self._prev_server_secret

        expected_cur = self._prf(cur_secret, auth_input)
        if hmac.compare_digest(tag, expected_cur):
            with self._lock:
                self.current_key_hits += 1
            return True, RejectionReason.ACCEPTED, "current"

        if prev_secret is not None:
            expected_prev = self._prf(prev_secret, auth_input)
            if hmac.compare_digest(tag, expected_prev):
                with self._lock:
                    self.grace_window_hits += 1
                return True, RejectionReason.ACCEPTED, "previous"

        return False, RejectionReason.COOKIE_MISMATCH, "none"

    def verify_server_cookie(
        self,
        client_cookie: bytes,
        server_cookie: Optional[bytes],
        client_ip: str,
        now_s: Optional[int] = None,
    ) -> Tuple[bool, RejectionReason]:
        valid, reason, _epoch_kind = self.verify_server_cookie_detailed(
            client_cookie, server_cookie, client_ip=client_ip, now_s=now_s
        )
        return valid, reason


class AuthoritativeCookieServer:
    """
    Authoritative DNS responder implementing RFC 7873 Server Cookies and BADCOOKIE (RCODE 23).
    Echoes question QNAME verbatim to preserve draft-vixie-dnsext-dns0x20 bit patterns.
    """

    def __init__(
        self,
        zone_apex: str,
        server_ip: str = "127.0.0.1",
        ns_name: str = "ns1.target.example",
        ns_ip: str = "192.0.2.53",
        default_a_ip: str = "192.0.2.100",
        cookie_engine: Optional[DnsCookieEngine] = None,
        require_server_cookie: bool = True,
        max_udp_payload: int = 1232,
        rate_guard: Optional[DnsAmplificationRateGuard] = None,
    ) -> None:
        self.zone_apex = BailiwickFilter.canonicalize(zone_apex)
        self.server_ip = server_ip
        self.ns_name = ns_name
        self.ns_ip = ns_ip
        self.default_a_ip = default_a_ip
        self.cookie_engine = cookie_engine or DnsCookieEngine()
        self.require_server_cookie = require_server_cookie
        self.max_udp_payload = max_udp_payload
        self.rate_guard = rate_guard
        self.records: Dict[Tuple[str, int], str] = {}
        self.multi_records: Dict[Tuple[str, int], List[str]] = {}
        self.badcookie_issued = 0
        self.truncated_responses = 0
        self.responses_served = 0
        self.tcp_responses_served = 0
        self.server_cookie_grace_refreshes = 0
        self.rrl_slips_sent = 0
        self.rrl_drops = 0
        self._lock = threading.RLock()

    def set_record(self, qname: str, rtype: int, value: str) -> None:
        with self._lock:
            self.records[(BailiwickFilter.canonicalize(qname), int(rtype))] = value

    def set_multi_records(self, qname: str, rtype: int, values: List[str]) -> None:
        with self._lock:
            self.multi_records[(BailiwickFilter.canonicalize(qname), int(rtype))] = list(values)

    def handle_query_wire(
        self,
        query_wire: bytes,
        client_ip: str = "127.0.0.1",
        now_s: Optional[int] = None,
        transport: str = "udp",
        monotonic_s: Optional[float] = None,
    ) -> bytes:
        msg = DnsWireCodec.decode(query_wire)
        if msg.is_response or not msg.questions:
            resp = DnsMessage(txid=msg.txid, is_response=True, rcode=DnsRcode.FORMERR)
            return DnsWireCodec.encode(resp)

        q = msg.questions[0]
        canon = BailiwickFilter.canonicalize(q.qname)
        cookie = msg.extract_cookie()
        client_opt_udp_size = 512
        for rr in msg.additionals:
            if rr.rtype == DnsRecordType.OPT:
                client_opt_udp_size = max(512, rr.rclass)
                break
        effective_udp_limit = min(client_opt_udp_size, self.max_udp_payload)

        valid_sc = False
        epoch_kind = "none"
        if cookie is not None:
            valid_sc, _reason, epoch_kind = self.cookie_engine.verify_server_cookie_detailed(
                cookie.client_cookie, cookie.server_cookie, client_ip=client_ip, now_s=now_s
            )

        if self.rate_guard is not None:
            guard_dec = self.rate_guard.evaluate(
                client_ip=client_ip,
                canonical_qname=canon,
                qtype=q.qtype,
                query_len=len(query_wire),
                authenticated=valid_sc,
                transport=transport,
                now_s=monotonic_s,
            )
            if guard_dec.action == RateLimitAction.DROP:
                with self._lock:
                    self.rrl_drops += 1
                return b""
            if guard_dec.action == RateLimitAction.SLIP_TC:
                slip_resp = DnsMessage(
                    txid=msg.txid,
                    is_response=True,
                    aa=True,
                    tc=True,
                    rd=msg.rd,
                    ra=False,
                    rcode=DnsRcode.NOERROR,
                    questions=[q],
                )
                slip_wire = DnsWireCodec.encode(slip_resp)
                self.rate_guard.record_response_bytes(len(slip_wire))
                with self._lock:
                    self.rrl_slips_sent += 1
                return slip_wire

        additionals: List[DnsResourceRecord] = []
        opt_rr: Optional[DnsResourceRecord] = None
        if cookie is not None:
            fresh_sc = self.cookie_engine.generate_server_cookie(
                cookie.client_cookie, client_ip=client_ip, timestamp_s=now_s
            )
            opt_cookie = EdnsCookieOption(client_cookie=cookie.client_cookie, server_cookie=fresh_sc)
            # RFC 7873 Section 5.3: TCP 3-way handshake already authenticates client_ip,
            # so BADCOOKIE challenges are only emitted over UDP.
            if transport == "udp" and self.require_server_cookie and not valid_sc:
                with self._lock:
                    self.badcookie_issued += 1
                resp = DnsMessage(
                    txid=msg.txid,
                    is_response=True,
                    aa=True,
                    rd=msg.rd,
                    rcode=DnsRcode.BADCOOKIE,
                    questions=[q],
                    additionals=[DnsWireCodec.build_opt_rr(cookie=opt_cookie, ext_rcode=DnsRcode.BADCOOKIE >> 4)],
                )
                bc_wire = DnsWireCodec.encode(resp)
                if self.rate_guard is not None:
                    self.rate_guard.record_response_bytes(len(bc_wire))
                return bc_wire
            if valid_sc and epoch_kind == "previous":
                with self._lock:
                    self.server_cookie_grace_refreshes += 1
            opt_rr = DnsWireCodec.build_opt_rr(cookie=opt_cookie, udp_payload_size=self.max_udp_payload)
            additionals.append(opt_rr)
        elif transport == "udp" and self.require_server_cookie:
            with self._lock:
                self.truncated_responses += 1
            trunc_resp = DnsMessage(
                txid=msg.txid,
                is_response=True,
                aa=True,
                tc=True,
                rd=msg.rd,
                ra=False,
                rcode=DnsRcode.NOERROR,
                questions=[q],
            )
            trunc_wire = DnsWireCodec.encode(trunc_resp)
            if self.rate_guard is not None:
                self.rate_guard.record_response_bytes(len(trunc_wire))
            return trunc_wire

        with self._lock:
            multi_vals = self.multi_records.get((canon, q.qtype))
            single_val = self.records.get((canon, q.qtype), self.default_a_ip if q.qtype == DnsRecordType.A else "")

        values = multi_vals if multi_vals is not None else ([single_val] if single_val else [])
        answers: List[DnsResourceRecord] = [
            DnsResourceRecord(
                name=q.qname,
                rtype=q.qtype,
                rclass=DnsClass.IN,
                ttl=300,
                parsed_value=val,
            )
            for val in values
        ]

        authorities = [
            DnsResourceRecord(
                name=self.zone_apex,
                rtype=DnsRecordType.NS,
                rclass=DnsClass.IN,
                ttl=300,
                parsed_value=self.ns_name,
            )
        ]
        additionals.insert(
            0,
            DnsResourceRecord(
                name=self.ns_name,
                rtype=DnsRecordType.A,
                rclass=DnsClass.IN,
                ttl=300,
                parsed_value=self.ns_ip,
            ),
        )

        resp = DnsMessage(
            txid=msg.txid,
            is_response=True,
            aa=True,
            rd=msg.rd,
            ra=False,
            rcode=DnsRcode.NOERROR,
            questions=[q],
            answers=answers,
            authorities=authorities,
            additionals=additionals,
        )
        wire = DnsWireCodec.encode(resp)
        if transport == "udp" and len(wire) > effective_udp_limit:
            with self._lock:
                self.truncated_responses += 1
            trunc_resp = DnsMessage(
                txid=msg.txid,
                is_response=True,
                aa=True,
                tc=True,
                rd=msg.rd,
                ra=False,
                rcode=DnsRcode.NOERROR,
                questions=[q],
                additionals=[opt_rr] if opt_rr is not None else [],
            )
            trunc_wire = DnsWireCodec.encode(trunc_resp)
            if self.rate_guard is not None:
                self.rate_guard.record_response_bytes(len(trunc_wire))
            return trunc_wire

        if self.rate_guard is not None:
            self.rate_guard.record_response_bytes(len(wire))
        with self._lock:
            self.responses_served += 1
            if transport == "tcp":
                self.tcp_responses_served += 1
        return wire


class ShieldedRecursiveResolver:
    """
    Stateful Recursive DNS Resolver implementing layered defenses across DefenseProfile tiers:
      1. RFC 5452 CSPRNG TXID + Ephemeral Source Port Randomization + Tuple Binding
      2. draft-vixie-dnsext-dns0x20 Exact Mixed-Case Bit Verification
      3. RFC 2181 / 5452 Strict Bailiwick Glue Sanitization
      4. RFC 7873 Client+Server Cookies, BADCOOKIE (RCODE 23) Recovery & Burst Quarantine
    """

    def __init__(
        self,
        profile: DefenseProfile = DefenseProfile.FULL_COOKIE_SHIELD,
        client_cookie_engine: Optional[DnsCookieEngine] = None,
        client_ip: str = "127.0.0.1",
        max_cache_entries: int = 4096,
        burst_quarantine_threshold: int = 128,
        allow_0x20_fallback_mode: str = "cookie_guarded",
        udp_payload_size: int = 1232,
        adaptive_escalation: bool = False,
        escalate_to_tcp_on_race: bool = True,
        strict_0x20_during_race: bool = True,
        cooldown_clean_responses: int = 10,
        port_pool_size: Optional[int] = None,
    ) -> None:
        if allow_0x20_fallback_mode not in ("strict", "naive_downgrade", "cookie_guarded"):
            raise ValueError(f"Unsupported 0x20 fallback mode: {allow_0x20_fallback_mode}")
        if port_pool_size is not None and not (1 <= port_pool_size <= 64512):
            raise ValueError("port_pool_size must be in [1, 64512]")
        self.profile = profile
        self.client_cookie_engine = client_cookie_engine or DnsCookieEngine()
        self.client_ip = client_ip
        self.max_cache_entries = max_cache_entries
        self.burst_quarantine_threshold = burst_quarantine_threshold
        self.allow_0x20_fallback_mode = allow_0x20_fallback_mode
        self.udp_payload_size = udp_payload_size
        self.adaptive_escalation = adaptive_escalation
        self.escalate_to_tcp_on_race = escalate_to_tcp_on_race
        self.strict_0x20_during_race = strict_0x20_during_race
        self.cooldown_clean_responses = cooldown_clean_responses
        self.port_pool_size = port_pool_size

        self._lock = threading.RLock()
        self._rng = secrets.SystemRandom()
        self._baseline_seq_txid = 1000
        self.pending: Dict[Tuple[int, int, str, int], PendingQueryState] = {}
        self.server_cookie_cache: Dict[str, bytes] = {}
        self.cache: OrderedDict[Tuple[str, int], CacheEntry] = OrderedDict()
        self.telemetry = ResolverTelemetry()
        self.mismatch_bursts: Dict[str, int] = {}
        self.under_race_attack_zones: set[str] = set()
        self.zone_escalation_state: Dict[str, EscalationState] = {}
        self.zone_clean_streak: Dict[str, int] = {}
        self.probed_ports: set[int] = set()

    def _pick_ephemeral_port(self) -> int:
        pool_max = 65535 if self.port_pool_size is None else (1024 + self.port_pool_size - 1)
        return self._rng.randint(1024, pool_max)

    def build_outbound_query(
        self,
        qname: str,
        qtype: int = DnsRecordType.A,
        server_ip: str = "127.0.0.1",
        server_port: int = 53,
        zone_apex: str = "target.example",
        use_0x20: Optional[bool] = None,
        via_tcp: bool = False,
        udp_payload_size: Optional[int] = None,
    ) -> Tuple[PendingQueryState, bytes]:
        with self._lock:
            return self._build_outbound_query_locked(
                qname=qname,
                qtype=qtype,
                server_ip=server_ip,
                server_port=server_port,
                zone_apex=zone_apex,
                use_0x20=use_0x20,
                via_tcp=via_tcp,
                udp_payload_size=udp_payload_size,
            )

    def _build_outbound_query_locked(
        self,
        qname: str,
        qtype: int = DnsRecordType.A,
        server_ip: str = "127.0.0.1",
        server_port: int = 53,
        zone_apex: str = "target.example",
        use_0x20: Optional[bool] = None,
        via_tcp: bool = False,
        udp_payload_size: Optional[int] = None,
    ) -> Tuple[PendingQueryState, bytes]:
        canonical = BailiwickFilter.canonicalize(qname)
        supports_0x20 = self.profile in (DefenseProfile.ENTROPY_PLUS_0X20, DefenseProfile.FULL_COOKIE_SHIELD)
        ox20_active = supports_0x20 if use_0x20 is None else (use_0x20 and supports_0x20)

        peer_tag = f"{server_ip}:{server_port}"
        is_elevated = (
            self.adaptive_escalation
            and self.zone_escalation_state.get(peer_tag) == EscalationState.ELEVATED
        )
        effective_via_tcp = via_tcp or (is_elevated and self.escalate_to_tcp_on_race)
        if effective_via_tcp and not via_tcp:
            self.telemetry.tcp_escalated_queries += 1

        if self.profile == DefenseProfile.BASELINE_STATIC:
            self._baseline_seq_txid = (self._baseline_seq_txid + 1) & 0xFFFF
            txid = self._baseline_seq_txid
            src_port = 53000
            sent_qname = canonical
        else:
            txid = secrets.randbits(16)
            src_port = self._pick_ephemeral_port()
            if self.adaptive_escalation and src_port in self.probed_ports:
                for _ in range(8):
                    candidate_port = self._pick_ephemeral_port()
                    if candidate_port not in self.probed_ports:
                        src_port = candidate_port
                        self.telemetry.quarantined_ports_rotated += 1
                        break
            sent_qname = Dns0x20Encoder.randomize_case(canonical, self._rng) if ox20_active else canonical

        additionals: List[DnsResourceRecord] = []
        client_cookie: Optional[bytes] = None
        edns_udp = self.udp_payload_size if udp_payload_size is None else udp_payload_size
        if self.profile == DefenseProfile.FULL_COOKIE_SHIELD:
            client_cookie = self.client_cookie_engine.compute_client_cookie(server_ip, self.client_ip)
            cached_sc = self.server_cookie_cache.get(server_ip)
            additionals.append(
                DnsWireCodec.build_opt_rr(
                    cookie=EdnsCookieOption(client_cookie=client_cookie, server_cookie=cached_sc),
                    udp_payload_size=edns_udp,
                )
            )
        elif edns_udp != 512:
            additionals.append(DnsWireCodec.build_opt_rr(cookie=None, udp_payload_size=edns_udp))

        msg = DnsMessage(
            txid=txid,
            is_response=False,
            rd=True,
            questions=[DnsQuestion(qname=sent_qname, qtype=qtype, qclass=DnsClass.IN)],
            additionals=additionals,
        )
        wire = DnsWireCodec.encode(msg)

        state = PendingQueryState(
            txid=txid,
            src_port=src_port,
            sent_qname=sent_qname,
            canonical_qname=canonical,
            qtype=qtype,
            qclass=DnsClass.IN,
            server_ip=server_ip,
            server_port=server_port,
            zone_apex=BailiwickFilter.canonicalize(zone_apex),
            client_cookie=client_cookie,
            created_ns=time.perf_counter_ns(),
            ox20_enabled=ox20_active,
            via_tcp=effective_via_tcp,
        )
        self.pending[(txid, src_port, canonical, qtype)] = state
        self.telemetry.queries_sent += 1
        return state, wire

    def _find_pending_for_baseline(self, txid: int, canonical: str, qtype: int) -> Optional[PendingQueryState]:
        for key, state in self.pending.items():
            if key[0] == txid and key[2] == canonical and key[3] == qtype:
                return state
        return None

    def _reject(
        self,
        reason: RejectionReason,
        zone_or_peer: str,
        start_ns: int,
        was_truncated: bool = False,
        probed_port: Optional[int] = None,
    ) -> ValidationDecision:
        self.telemetry.record_rejection(reason)
        if was_truncated and reason != RejectionReason.TCP_TRUNCATION_FALLBACK:
            self.telemetry.spoofed_tc_rejected += 1
        if reason in (
            RejectionReason.TXID_MISMATCH,
            RejectionReason.PORT_MISMATCH,
            RejectionReason.CASE_0X20_MISMATCH,
            RejectionReason.COOKIE_MISMATCH,
            RejectionReason.COOKIE_MISSING,
        ):
            if self.adaptive_escalation and probed_port is not None and reason in (
                RejectionReason.TXID_MISMATCH,
                RejectionReason.PORT_MISMATCH,
            ):
                if len(self.probed_ports) >= 4096:
                    self.probed_ports.clear()
                self.probed_ports.add(probed_port)
            self.mismatch_bursts[zone_or_peer] = self.mismatch_bursts.get(zone_or_peer, 0) + 1
            if self.adaptive_escalation:
                self.zone_clean_streak[zone_or_peer] = 0
            if (
                self.mismatch_bursts[zone_or_peer] >= self.burst_quarantine_threshold
                and zone_or_peer not in self.under_race_attack_zones
            ):
                self.under_race_attack_zones.add(zone_or_peer)
                self.telemetry.race_alerts_triggered += 1
                if self.adaptive_escalation and self.zone_escalation_state.get(zone_or_peer) != EscalationState.ELEVATED:
                    self.zone_escalation_state[zone_or_peer] = EscalationState.ELEVATED
                    self.telemetry.race_escalations += 1
        elapsed_us = (time.perf_counter_ns() - start_ns) / 1000.0
        return ValidationDecision(accepted=False, reason=reason, latency_us=elapsed_us)

    def _commit_cache(self, name: str, rtype: int, value: str, ttl: int, source: str, poisoned: bool) -> None:
        key = (BailiwickFilter.canonicalize(name), rtype)
        if key in self.cache:
            self.cache.move_to_end(key)
        self.cache[key] = CacheEntry(
            qname=key[0],
            rtype=rtype,
            value=value,
            ttl=ttl,
            authoritative_source=source,
            poisoned=poisoned,
        )
        if poisoned:
            self.telemetry.cache_poison_hits += 1
        while len(self.cache) > self.max_cache_entries:
            self.cache.popitem(last=False)

    def process_inbound_wire(
        self,
        packet: bytes,
        dest_port: int,
        src_ip: str = "127.0.0.1",
        src_port: int = 53,
        is_poisoned_injection: bool = False,
        transport: str = "udp",
    ) -> ValidationDecision:
        with self._lock:
            return self._process_inbound_wire_locked(
                packet=packet,
                dest_port=dest_port,
                src_ip=src_ip,
                src_port=src_port,
                is_poisoned_injection=is_poisoned_injection,
                transport=transport,
            )

    def _process_inbound_wire_locked(
        self,
        packet: bytes,
        dest_port: int,
        src_ip: str = "127.0.0.1",
        src_port: int = 53,
        is_poisoned_injection: bool = False,
        transport: str = "udp",
    ) -> ValidationDecision:
        start_ns = time.perf_counter_ns()
        self.telemetry.responses_received += 1
        peer_tag = f"{src_ip}:{src_port}"

        try:
            msg = DnsWireCodec.decode(packet)
        except ValueError:
            return self._reject(RejectionReason.MALFORMED_WIRE, peer_tag, start_ns)

        if not msg.is_response or not msg.questions:
            return self._reject(RejectionReason.NOT_RESPONSE, peer_tag, start_ns, was_truncated=msg.tc)

        q = msg.questions[0]
        canon = BailiwickFilter.canonicalize(q.qname)
        key = (msg.txid, dest_port, canon, q.qtype)
        state = self.pending.get(key)

        if state is None:
            # Distinguish TXID vs port/tuple mismatch for empirical telemetry
            if self.profile == DefenseProfile.BASELINE_STATIC:
                state = self._find_pending_for_baseline(msg.txid, canon, q.qtype)
                if state is not None and dest_port != state.src_port:
                    return self._reject(RejectionReason.PORT_MISMATCH, peer_tag, start_ns, was_truncated=msg.tc)
            if state is None:
                same_port = any(
                    k[0] != msg.txid and k[1] == dest_port and k[2] == canon and k[3] == q.qtype
                    for k in self.pending
                )
                if same_port:
                    return self._reject(
                        RejectionReason.TXID_MISMATCH, peer_tag, start_ns, was_truncated=msg.tc, probed_port=dest_port
                    )
                same_txid = any(
                    k[0] == msg.txid and k[1] != dest_port and k[2] == canon and k[3] == q.qtype
                    for k in self.pending
                )
                if same_txid:
                    return self._reject(
                        RejectionReason.PORT_MISMATCH, peer_tag, start_ns, was_truncated=msg.tc, probed_port=dest_port
                    )
                return self._reject(RejectionReason.TUPLE_MISMATCH, peer_tag, start_ns, was_truncated=msg.tc)

        if src_ip != state.server_ip or src_port != state.server_port:
            return self._reject(RejectionReason.TUPLE_MISMATCH, peer_tag, start_ns, was_truncated=msg.tc)

        # Gate 2 & Gate 3: draft-vixie-dnsext-dns0x20 + RFC 7873 Cookie binding
        learned_sc: Optional[bytes] = None
        if state.ox20_enabled and not Dns0x20Encoder.exact_case_match(state.sent_qname, q.qname):
            if self.allow_0x20_fallback_mode == "strict":
                return self._reject(RejectionReason.CASE_0X20_MISMATCH, peer_tag, start_ns, was_truncated=msg.tc)
            if self.allow_0x20_fallback_mode == "naive_downgrade":
                self.telemetry.record_rejection(RejectionReason.CASE_0X20_MISMATCH)
                self.telemetry.ox20_downgrade_fallbacks += 1
                elapsed_us = (time.perf_counter_ns() - start_ns) / 1000.0
                return ValidationDecision(
                    accepted=False,
                    reason=RejectionReason.CASE_0X20_MISMATCH,
                    ox20_fallback_needed=True,
                    latency_us=elapsed_us,
                )
            # cookie_guarded mode: permit 0x20 downgrade ONLY if RFC 7873 Client Cookie verifies
            if self.profile != DefenseProfile.FULL_COOKIE_SHIELD:
                self.telemetry.ox20_downgrade_blocked += 1
                return self._reject(RejectionReason.CASE_0X20_MISMATCH, peer_tag, start_ns, was_truncated=msg.tc)
            resp_cookie = msg.extract_cookie()
            if resp_cookie is None or state.client_cookie is None:
                self.telemetry.ox20_downgrade_blocked += 1
                return self._reject(RejectionReason.COOKIE_MISSING, peer_tag, start_ns, was_truncated=msg.tc)
            if not hmac.compare_digest(resp_cookie.client_cookie, state.client_cookie):
                self.telemetry.ox20_downgrade_blocked += 1
                return self._reject(RejectionReason.COOKIE_MISMATCH, peer_tag, start_ns, was_truncated=msg.tc)
            if (
                self.adaptive_escalation
                and self.strict_0x20_during_race
                and self.zone_escalation_state.get(peer_tag) == EscalationState.ELEVATED
                and transport != "tcp"
                and resp_cookie.server_cookie is None
            ):
                self.telemetry.strict_0x20_enforced += 1
                self.telemetry.ox20_downgrade_blocked += 1
                return self._reject(RejectionReason.CASE_0X20_MISMATCH, peer_tag, start_ns, was_truncated=msg.tc)
            if resp_cookie.server_cookie is not None:
                learned_sc = resp_cookie.server_cookie
                self.server_cookie_cache[state.server_ip] = learned_sc
            self.telemetry.record_rejection(RejectionReason.CASE_0X20_MISMATCH)
            self.telemetry.ox20_downgrade_fallbacks += 1
            if msg.rcode == DnsRcode.BADCOOKIE:
                self.telemetry.badcookie_challenges += 1
            elapsed_us = (time.perf_counter_ns() - start_ns) / 1000.0
            return ValidationDecision(
                accepted=False,
                reason=RejectionReason.CASE_0X20_MISMATCH,
                badcookie_retry_needed=(msg.rcode == DnsRcode.BADCOOKIE and learned_sc is not None),
                ox20_fallback_needed=True,
                server_cookie_learned=learned_sc,
                latency_us=elapsed_us,
            )

        # Gate 3: RFC 7873 Client Cookie & BADCOOKIE recovery
        if self.profile == DefenseProfile.FULL_COOKIE_SHIELD:
            resp_cookie = msg.extract_cookie()
            if resp_cookie is None or state.client_cookie is None:
                return self._reject(RejectionReason.COOKIE_MISSING, peer_tag, start_ns, was_truncated=msg.tc)
            if not hmac.compare_digest(resp_cookie.client_cookie, state.client_cookie):
                return self._reject(RejectionReason.COOKIE_MISMATCH, peer_tag, start_ns, was_truncated=msg.tc)
            if resp_cookie.server_cookie is not None:
                learned_sc = resp_cookie.server_cookie
                self.server_cookie_cache[state.server_ip] = learned_sc

            if msg.rcode == DnsRcode.BADCOOKIE:
                self.telemetry.badcookie_challenges += 1
                self.telemetry.record_rejection(RejectionReason.BADCOOKIE_CHALLENGE)
                elapsed_us = (time.perf_counter_ns() - start_ns) / 1000.0
                return ValidationDecision(
                    accepted=False,
                    reason=RejectionReason.BADCOOKIE_CHALLENGE,
                    badcookie_retry_needed=(learned_sc is not None),
                    server_cookie_learned=learned_sc,
                    latency_us=elapsed_us,
                )

        # Gate 4: RFC 1035 / RFC 7766 TC=1 Truncation Fallback (only after authentication gates pass)
        if transport == "udp" and msg.tc:
            self.telemetry.record_rejection(RejectionReason.TCP_TRUNCATION_FALLBACK)
            self.telemetry.tcp_fallbacks += 1
            elapsed_us = (time.perf_counter_ns() - start_ns) / 1000.0
            return ValidationDecision(
                accepted=False,
                reason=RejectionReason.TCP_TRUNCATION_FALLBACK,
                tcp_fallback_needed=True,
                server_cookie_learned=learned_sc,
                latency_us=elapsed_us,
            )

        # Gate 5: RFC 2181 / 5452 Bailiwick glue filtering (atomic pre-commit verification)
        enforce_bailiwick = self.profile != DefenseProfile.BASELINE_STATIC
        records_to_commit: List[DnsResourceRecord] = []

        for rr in (*msg.answers, *msg.authorities, *msg.additionals):
            if rr.rtype == DnsRecordType.OPT or rr.parsed_value is None:
                continue
            if enforce_bailiwick and not BailiwickFilter.is_in_bailiwick(rr.name, state.zone_apex):
                return self._reject(RejectionReason.OUT_OF_BAILIWICK_GLUE, peer_tag, start_ns)
            records_to_commit.append(rr)

        cached_count = 0
        for rr in records_to_commit:
            self._commit_cache(rr.name, rr.rtype, rr.parsed_value, rr.ttl, peer_tag, is_poisoned_injection)
            cached_count += 1

        self.pending.pop((state.txid, state.src_port, state.canonical_qname, state.qtype), None)
        self.telemetry.responses_accepted += 1
        if state.had_badcookie_retry:
            self.telemetry.badcookie_recoveries += 1
        if state.via_tcp:
            self.telemetry.tcp_recoveries += 1
        if not state.ox20_enabled and self.profile in (DefenseProfile.ENTROPY_PLUS_0X20, DefenseProfile.FULL_COOKIE_SHIELD):
            self.telemetry.ox20_downgrade_recoveries += 1

        if self.adaptive_escalation and not is_poisoned_injection:
            if self.zone_escalation_state.get(peer_tag) == EscalationState.ELEVATED:
                streak = self.zone_clean_streak.get(peer_tag, 0) + 1
                self.zone_clean_streak[peer_tag] = streak
                if streak >= self.cooldown_clean_responses:
                    self.zone_escalation_state[peer_tag] = EscalationState.NORMAL
                    self.under_race_attack_zones.discard(peer_tag)
                    self.mismatch_bursts[peer_tag] = 0
                    self.zone_clean_streak[peer_tag] = 0
                    self.telemetry.race_deescalations += 1

        elapsed_us = (time.perf_counter_ns() - start_ns) / 1000.0
        return ValidationDecision(
            accepted=True,
            reason=RejectionReason.ACCEPTED,
            cached_records=cached_count,
            server_cookie_learned=learned_sc,
            latency_us=elapsed_us,
        )

    def _rebuild_retry(
        self,
        prior_state: PendingQueryState,
        use_0x20: bool,
        via_tcp: bool,
        had_badcookie: Optional[bool] = None,
    ) -> Tuple[PendingQueryState, bytes]:
        with self._lock:
            self.pending.pop(
                (prior_state.txid, prior_state.src_port, prior_state.canonical_qname, prior_state.qtype),
                None,
            )
            new_state, wire = self._build_outbound_query_locked(
                qname=prior_state.canonical_qname,
                qtype=prior_state.qtype,
                server_ip=prior_state.server_ip,
                server_port=prior_state.server_port,
                zone_apex=prior_state.zone_apex,
                use_0x20=use_0x20,
                via_tcp=via_tcp,
            )
            new_state.retries = prior_state.retries + 1
            new_state.had_badcookie_retry = prior_state.had_badcookie_retry if had_badcookie is None else had_badcookie
            return new_state, wire

    def rebuild_badcookie_retry(self, prior_state: PendingQueryState) -> Tuple[PendingQueryState, bytes]:
        """Re-issues a pending query with a fresh TXID/port and the learned RFC 7873 server cookie."""
        return self._rebuild_retry(
            prior_state,
            use_0x20=prior_state.ox20_enabled,
            via_tcp=prior_state.via_tcp,
            had_badcookie=True,
        )

    def rebuild_0x20_fallback_query(
        self, prior_state: PendingQueryState, badcookie_also: bool = False
    ) -> Tuple[PendingQueryState, bytes]:
        """Re-issues a pending query with canonical lowercase QNAME after verified 0x20-stripping."""
        return self._rebuild_retry(
            prior_state,
            use_0x20=False,
            via_tcp=prior_state.via_tcp,
            had_badcookie=(prior_state.had_badcookie_retry or badcookie_also),
        )

    def rebuild_tcp_fallback_query(self, prior_state: PendingQueryState) -> Tuple[PendingQueryState, bytes]:
        """Re-issues a pending query over TCP / stream transport after a verified TC=1 truncation."""
        return self._rebuild_retry(
            prior_state,
            use_0x20=prior_state.ox20_enabled,
            via_tcp=True,
            had_badcookie=prior_state.had_badcookie_retry,
        )
