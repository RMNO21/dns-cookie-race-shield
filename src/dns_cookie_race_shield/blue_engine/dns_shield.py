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
import time
from collections import OrderedDict
from typing import Dict, List, Optional, Tuple

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.hmac import HMAC

from dns_cookie_race_shield.blue_engine.dns_codec import DnsWireCodec, siphash24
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
    PendingQueryState,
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

    def rotate_server_secret(self, new_secret: Optional[bytes] = None) -> None:
        self._prev_server_secret = self._server_secret
        key_len = 32 if self.algorithm == "hmac_sha256" else 16
        self._server_secret = new_secret or os.urandom(key_len)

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
        tag = siphash24(self._client_secret[:16], payload)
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
        digest = self._prf(self._server_secret, client_cookie + meta + self._ip_bytes(client_ip))
        return meta + digest

    def verify_server_cookie(
        self,
        client_cookie: bytes,
        server_cookie: Optional[bytes],
        client_ip: str,
        now_s: Optional[int] = None,
    ) -> Tuple[bool, RejectionReason]:
        if len(client_cookie) != DNS_COOKIE_CLIENT_LEN or server_cookie is None:
            return False, RejectionReason.COOKIE_MISSING

        expected_len = 16 if self.algorithm == "siphash24" else 24
        if len(server_cookie) != expected_len:
            return False, RejectionReason.COOKIE_MISMATCH

        version, _res, ts = _COOKIE_META_STRUCT.unpack_from(server_cookie, 0)
        if version != 1:
            return False, RejectionReason.COOKIE_MISMATCH

        cur_s = int(time.time()) if now_s is None else int(now_s)
        if abs(cur_s - ts) > self.max_cookie_age_s:
            return False, RejectionReason.COOKIE_EXPIRED

        tag = server_cookie[_COOKIE_META_STRUCT.size :]
        auth_input = client_cookie + server_cookie[: _COOKIE_META_STRUCT.size] + self._ip_bytes(client_ip)

        expected_cur = self._prf(self._server_secret, auth_input)
        if hmac.compare_digest(tag, expected_cur):
            return True, RejectionReason.ACCEPTED

        if self._prev_server_secret is not None:
            expected_prev = self._prf(self._prev_server_secret, auth_input)
            if hmac.compare_digest(tag, expected_prev):
                return True, RejectionReason.ACCEPTED

        return False, RejectionReason.COOKIE_MISMATCH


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
    ) -> None:
        self.zone_apex = BailiwickFilter.canonicalize(zone_apex)
        self.server_ip = server_ip
        self.ns_name = ns_name
        self.ns_ip = ns_ip
        self.default_a_ip = default_a_ip
        self.cookie_engine = cookie_engine or DnsCookieEngine()
        self.require_server_cookie = require_server_cookie
        self.records: Dict[Tuple[str, int], str] = {}
        self.badcookie_issued = 0
        self.responses_served = 0

    def set_record(self, qname: str, rtype: int, value: str) -> None:
        self.records[(BailiwickFilter.canonicalize(qname), int(rtype))] = value

    def handle_query_wire(self, query_wire: bytes, client_ip: str = "127.0.0.1", now_s: Optional[int] = None) -> bytes:
        msg = DnsWireCodec.decode(query_wire)
        if msg.is_response or not msg.questions:
            resp = DnsMessage(txid=msg.txid, is_response=True, rcode=DnsRcode.FORMERR)
            return DnsWireCodec.encode(resp)

        q = msg.questions[0]
        canon = BailiwickFilter.canonicalize(q.qname)
        cookie = msg.extract_cookie()

        additionals: List[DnsResourceRecord] = []
        if cookie is not None:
            valid_sc, _reason = self.cookie_engine.verify_server_cookie(
                cookie.client_cookie, cookie.server_cookie, client_ip=client_ip, now_s=now_s
            )
            fresh_sc = self.cookie_engine.generate_server_cookie(
                cookie.client_cookie, client_ip=client_ip, timestamp_s=now_s
            )
            opt_cookie = EdnsCookieOption(client_cookie=cookie.client_cookie, server_cookie=fresh_sc)
            if self.require_server_cookie and not valid_sc:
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
                return DnsWireCodec.encode(resp)
            additionals.append(DnsWireCodec.build_opt_rr(cookie=opt_cookie))

        ip_val = self.records.get((canon, q.qtype), self.default_a_ip if q.qtype == DnsRecordType.A else "")
        answers: List[DnsResourceRecord] = []
        if ip_val:
            answers.append(
                DnsResourceRecord(
                    name=q.qname,
                    rtype=q.qtype,
                    rclass=DnsClass.IN,
                    ttl=300,
                    parsed_value=ip_val,
                )
            )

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

        self.responses_served += 1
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
        return DnsWireCodec.encode(resp)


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
    ) -> None:
        self.profile = profile
        self.client_cookie_engine = client_cookie_engine or DnsCookieEngine()
        self.client_ip = client_ip
        self.max_cache_entries = max_cache_entries
        self.burst_quarantine_threshold = burst_quarantine_threshold

        self._rng = secrets.SystemRandom()
        self._baseline_seq_txid = 1000
        self.pending: Dict[Tuple[int, int, str, int], PendingQueryState] = {}
        self.server_cookie_cache: Dict[str, bytes] = {}
        self.cache: OrderedDict[Tuple[str, int], CacheEntry] = OrderedDict()
        self.telemetry = ResolverTelemetry()
        self.mismatch_bursts: Dict[str, int] = {}
        self.under_race_attack_zones: set[str] = set()

    def build_outbound_query(
        self,
        qname: str,
        qtype: int = DnsRecordType.A,
        server_ip: str = "127.0.0.1",
        server_port: int = 53,
        zone_apex: str = "target.example",
    ) -> Tuple[PendingQueryState, bytes]:
        canonical = BailiwickFilter.canonicalize(qname)

        if self.profile == DefenseProfile.BASELINE_STATIC:
            self._baseline_seq_txid = (self._baseline_seq_txid + 1) & 0xFFFF
            txid = self._baseline_seq_txid
            src_port = 53000
            sent_qname = canonical
        else:
            txid = secrets.randbits(16)
            src_port = self._rng.randint(1024, 65535)
            if self.profile in (DefenseProfile.ENTROPY_PLUS_0X20, DefenseProfile.FULL_COOKIE_SHIELD):
                sent_qname = Dns0x20Encoder.randomize_case(canonical, self._rng)
            else:
                sent_qname = canonical

        additionals: List[DnsResourceRecord] = []
        client_cookie: Optional[bytes] = None
        if self.profile == DefenseProfile.FULL_COOKIE_SHIELD:
            client_cookie = self.client_cookie_engine.compute_client_cookie(server_ip, self.client_ip)
            cached_sc = self.server_cookie_cache.get(server_ip)
            additionals.append(
                DnsWireCodec.build_opt_rr(
                    cookie=EdnsCookieOption(client_cookie=client_cookie, server_cookie=cached_sc)
                )
            )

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
        )
        self.pending[(txid, src_port, canonical, qtype)] = state
        self.telemetry.queries_sent += 1
        return state, wire

    def _find_pending_for_baseline(self, txid: int, canonical: str, qtype: int) -> Optional[PendingQueryState]:
        for key, state in self.pending.items():
            if key[0] == txid and key[2] == canonical and key[3] == qtype:
                return state
        return None

    def _reject(self, reason: RejectionReason, zone_or_peer: str, start_ns: int) -> ValidationDecision:
        self.telemetry.record_rejection(reason)
        if reason in (
            RejectionReason.TXID_MISMATCH,
            RejectionReason.PORT_MISMATCH,
            RejectionReason.CASE_0X20_MISMATCH,
            RejectionReason.COOKIE_MISMATCH,
            RejectionReason.COOKIE_MISSING,
        ):
            self.mismatch_bursts[zone_or_peer] = self.mismatch_bursts.get(zone_or_peer, 0) + 1
            if (
                self.mismatch_bursts[zone_or_peer] >= self.burst_quarantine_threshold
                and zone_or_peer not in self.under_race_attack_zones
            ):
                self.under_race_attack_zones.add(zone_or_peer)
                self.telemetry.race_alerts_triggered += 1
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
    ) -> ValidationDecision:
        start_ns = time.perf_counter_ns()
        self.telemetry.responses_received += 1
        peer_tag = f"{src_ip}:{src_port}"

        try:
            msg = DnsWireCodec.decode(packet)
        except ValueError:
            return self._reject(RejectionReason.MALFORMED_WIRE, peer_tag, start_ns)

        if not msg.is_response or not msg.questions:
            return self._reject(RejectionReason.NOT_RESPONSE, peer_tag, start_ns)

        q = msg.questions[0]
        canon = BailiwickFilter.canonicalize(q.qname)
        key = (msg.txid, dest_port, canon, q.qtype)
        state = self.pending.get(key)

        if state is None:
            # Distinguish TXID vs port/tuple mismatch for empirical telemetry
            if self.profile == DefenseProfile.BASELINE_STATIC:
                state = self._find_pending_for_baseline(msg.txid, canon, q.qtype)
                if state is not None and dest_port != state.src_port:
                    return self._reject(RejectionReason.PORT_MISMATCH, peer_tag, start_ns)
            if state is None:
                same_port = any(k[1] == dest_port and k[2] == canon for k in self.pending)
                if same_port:
                    return self._reject(RejectionReason.TXID_MISMATCH, peer_tag, start_ns)
                same_txid = any(k[0] == msg.txid and k[2] == canon for k in self.pending)
                if same_txid:
                    return self._reject(RejectionReason.PORT_MISMATCH, peer_tag, start_ns)
                return self._reject(RejectionReason.TUPLE_MISMATCH, peer_tag, start_ns)

        if src_ip != state.server_ip or src_port != state.server_port:
            return self._reject(RejectionReason.TUPLE_MISMATCH, peer_tag, start_ns)

        # Gate 2: draft-vixie-dnsext-dns0x20 exact mixed-case echo check
        if self.profile in (DefenseProfile.ENTROPY_PLUS_0X20, DefenseProfile.FULL_COOKIE_SHIELD):
            if not Dns0x20Encoder.exact_case_match(state.sent_qname, q.qname):
                return self._reject(RejectionReason.CASE_0X20_MISMATCH, peer_tag, start_ns)

        # Gate 3: RFC 7873 Client Cookie & BADCOOKIE recovery
        learned_sc: Optional[bytes] = None
        if self.profile == DefenseProfile.FULL_COOKIE_SHIELD:
            resp_cookie = msg.extract_cookie()
            if resp_cookie is None or state.client_cookie is None:
                return self._reject(RejectionReason.COOKIE_MISSING, peer_tag, start_ns)
            if not hmac.compare_digest(resp_cookie.client_cookie, state.client_cookie):
                return self._reject(RejectionReason.COOKIE_MISMATCH, peer_tag, start_ns)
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

        # Gate 4: RFC 2181 / 5452 Bailiwick glue filtering
        enforce_bailiwick = self.profile != DefenseProfile.BASELINE_STATIC
        cached_count = 0

        for rr in msg.answers:
            if rr.parsed_value is None:
                continue
            if enforce_bailiwick and not BailiwickFilter.is_in_bailiwick(rr.name, state.zone_apex):
                return self._reject(RejectionReason.OUT_OF_BAILIWICK_GLUE, peer_tag, start_ns)
            self._commit_cache(rr.name, rr.rtype, rr.parsed_value, rr.ttl, peer_tag, is_poisoned_injection)
            cached_count += 1

        for rr in (*msg.authorities, *msg.additionals):
            if rr.rtype == DnsRecordType.OPT or rr.parsed_value is None:
                continue
            if enforce_bailiwick and not BailiwickFilter.is_in_bailiwick(rr.name, state.zone_apex):
                return self._reject(RejectionReason.OUT_OF_BAILIWICK_GLUE, peer_tag, start_ns)
            self._commit_cache(rr.name, rr.rtype, rr.parsed_value, rr.ttl, peer_tag, is_poisoned_injection)
            cached_count += 1

        self.pending.pop((state.txid, state.src_port, state.canonical_qname, state.qtype), None)
        self.telemetry.responses_accepted += 1
        if state.retries > 0:
            self.telemetry.badcookie_recoveries += 1

        elapsed_us = (time.perf_counter_ns() - start_ns) / 1000.0
        return ValidationDecision(
            accepted=True,
            reason=RejectionReason.ACCEPTED,
            cached_records=cached_count,
            server_cookie_learned=learned_sc,
            latency_us=elapsed_us,
        )

    def rebuild_badcookie_retry(self, prior_state: PendingQueryState) -> Tuple[PendingQueryState, bytes]:
        """Re-issues a pending query with a fresh TXID/port and the learned RFC 7873 server cookie."""
        self.pending.pop(
            (prior_state.txid, prior_state.src_port, prior_state.canonical_qname, prior_state.qtype),
            None,
        )
        new_state, wire = self.build_outbound_query(
            qname=prior_state.canonical_qname,
            qtype=prior_state.qtype,
            server_ip=prior_state.server_ip,
            server_port=prior_state.server_port,
            zone_apex=prior_state.zone_apex,
        )
        new_state.retries = prior_state.retries + 1
        return new_state, wire
