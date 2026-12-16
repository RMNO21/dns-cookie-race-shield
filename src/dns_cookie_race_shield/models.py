"""
Data models, protocol constants, and telemetry schemas for DNS-Cookie-Race-Shield.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum, Enum
from typing import Dict, List, Optional, Tuple


DNS_HEADER_SIZE = 12
EDNS_OPT_COOKIE_CODE = 10
DNS_COOKIE_CLIENT_LEN = 8
DNS_COOKIE_SERVER_SIPHASH_LEN = 16  # RFC 7873 Appendix B.1: 4B flags/ver + 4B ts + 8B SipHash-2-4
DNS_COOKIE_SERVER_HMAC_LEN = 24     # 4B flags/ver + 4B ts + 16B truncated HMAC-SHA256


class DnsRecordType(IntEnum):
    A = 1
    NS = 2
    CNAME = 5
    TXT = 16
    AAAA = 28
    OPT = 41


class DnsClass(IntEnum):
    IN = 1


class DnsRcode(IntEnum):
    NOERROR = 0
    FORMERR = 1
    SERVFAIL = 2
    NXDOMAIN = 3
    REFUSED = 5
    BADCOOKIE = 23


class DefenseProfile(str, Enum):
    BASELINE_STATIC = "baseline_static"
    RFC5452_ENTROPY = "rfc5452_entropy"
    ENTROPY_PLUS_0X20 = "entropy_plus_0x20"
    FULL_COOKIE_SHIELD = "full_cookie_shield"


class EscalationState(str, Enum):
    NORMAL = "normal"
    ELEVATED = "elevated"


class RateLimitAction(str, Enum):
    ALLOW = "allow"
    SLIP_TC = "slip_tc"
    DROP = "drop"


class RejectionReason(str, Enum):
    ACCEPTED = "accepted"
    MALFORMED_WIRE = "malformed_wire"
    NOT_RESPONSE = "not_response"
    TXID_MISMATCH = "txid_mismatch"
    PORT_MISMATCH = "port_mismatch"
    TUPLE_MISMATCH = "tuple_mismatch"
    QNAME_MISMATCH = "qname_mismatch"
    CASE_0X20_MISMATCH = "case_0x20_mismatch"
    OUT_OF_BAILIWICK_GLUE = "out_of_bailiwick_glue"
    COOKIE_MISSING = "cookie_missing"
    COOKIE_MISMATCH = "cookie_mismatch"
    COOKIE_EXPIRED = "cookie_expired"
    BADCOOKIE_CHALLENGE = "badcookie_challenge"
    TCP_TRUNCATION_FALLBACK = "tcp_truncation_fallback"
    OX20_DOWNGRADE_BLOCKED = "ox20_downgrade_blocked"
    RACE_THRESHOLD_ALERT = "race_threshold_alert"


@dataclass(frozen=True)
class DnsQuestion:
    qname: str
    qtype: int = DnsRecordType.A
    qclass: int = DnsClass.IN


@dataclass(frozen=True)
class EdnsCookieOption:
    client_cookie: bytes
    server_cookie: Optional[bytes] = None


@dataclass(frozen=True)
class DnsResourceRecord:
    name: str
    rtype: int
    rclass: int = DnsClass.IN
    ttl: int = 300
    rdata: bytes = b""
    parsed_value: Optional[str] = None
    edns_cookie: Optional[EdnsCookieOption] = None


@dataclass
class DnsMessage:
    txid: int
    is_response: bool = False
    opcode: int = 0
    aa: bool = False
    tc: bool = False
    rd: bool = True
    ra: bool = False
    rcode: int = DnsRcode.NOERROR
    questions: List[DnsQuestion] = field(default_factory=list)
    answers: List[DnsResourceRecord] = field(default_factory=list)
    authorities: List[DnsResourceRecord] = field(default_factory=list)
    additionals: List[DnsResourceRecord] = field(default_factory=list)

    def extract_cookie(self) -> Optional[EdnsCookieOption]:
        for rr in self.additionals:
            if rr.rtype == DnsRecordType.OPT and rr.edns_cookie is not None:
                return rr.edns_cookie
        return None


@dataclass
class PendingQueryState:
    txid: int
    src_port: int
    sent_qname: str
    canonical_qname: str
    qtype: int
    qclass: int
    server_ip: str
    server_port: int
    zone_apex: str
    client_cookie: Optional[bytes]
    created_ns: int
    retries: int = 0
    ox20_enabled: bool = True
    via_tcp: bool = False
    had_badcookie_retry: bool = False


@dataclass(frozen=True)
class CacheEntry:
    qname: str
    rtype: int
    value: str
    ttl: int
    authoritative_source: str
    poisoned: bool = False


@dataclass(frozen=True)
class ValidationDecision:
    accepted: bool
    reason: RejectionReason
    cached_records: int = 0
    badcookie_retry_needed: bool = False
    tcp_fallback_needed: bool = False
    ox20_fallback_needed: bool = False
    server_cookie_learned: Optional[bytes] = None
    latency_us: float = 0.0


@dataclass
class ResolverTelemetry:
    queries_sent: int = 0
    responses_received: int = 0
    responses_accepted: int = 0
    badcookie_challenges: int = 0
    badcookie_recoveries: int = 0
    tcp_fallbacks: int = 0
    tcp_recoveries: int = 0
    spoofed_tc_rejected: int = 0
    ox20_downgrade_fallbacks: int = 0
    ox20_downgrade_recoveries: int = 0
    ox20_downgrade_blocked: int = 0
    cache_poison_hits: int = 0
    race_alerts_triggered: int = 0
    race_escalations: int = 0
    race_deescalations: int = 0
    tcp_escalated_queries: int = 0
    strict_0x20_enforced: int = 0
    quarantined_ports_rotated: int = 0
    rejected_by_reason: Dict[str, int] = field(default_factory=dict)

    def record_rejection(self, reason: RejectionReason) -> None:
        key = reason.value
        self.rejected_by_reason[key] = self.rejected_by_reason.get(key, 0) + 1


@dataclass(frozen=True)
class RaceAttackReport:
    profile: str
    trials: int
    spoof_packets_per_trial: int
    total_spoofs_sent: int
    poisoned_trials: int
    poison_rate_pct: float
    legitimate_resolved: int
    badcookie_recoveries: int
    mean_validation_us: float
    p99_validation_us: float
    rejected_breakdown: Dict[str, int]


@dataclass(frozen=True)
class WireCodecBenchmarkPoint:
    operation: str
    iterations: int
    mean_us: float
    p99_us: float
    throughput_ops_s: float


@dataclass(frozen=True)
class ForwarderStripReport:
    forwarder_mode: str
    profile: str
    ox20_fallback_mode: str
    oracle_tuple_leak: bool
    trials: int
    spoofs_per_trial: int
    poisoned_trials: int
    poison_rate_pct: float
    legitimate_resolved: int
    availability_pct: float
    ox20_fallbacks: int
    ox20_downgrade_blocked: int
    mean_validation_us: float
    rejected_breakdown: Dict[str, int]


@dataclass(frozen=True)
class MultiResolverStressReport:
    transport: str
    profile: str
    cookie_algorithm: str
    forwarder_mode: str
    worker_count: int
    queries_per_worker: int
    total_queries: int
    legitimate_resolved: int
    availability_pct: float
    poisoned_trials: int
    poison_rate_pct: float
    badcookie_recoveries: int
    tcp_fallbacks: int
    tcp_recoveries: int
    spoofed_tc_blocked: int
    ox20_downgrades: int
    total_spoofs_sent: int
    wall_time_s: float
    throughput_qps: float
    mean_rtt_us: float
    p50_rtt_us: float
    p95_rtt_us: float
    p99_rtt_us: float
    rejected_breakdown: Dict[str, int]


@dataclass(frozen=True)
class RateGuardDecision:
    action: RateLimitAction
    prefix_key: str
    authenticated: bool
    reason: str


@dataclass(frozen=True)
class AdaptiveEscalationReport:
    profile: str
    escalate_to_tcp: bool
    phase_a_clean_queries: int
    phase_b_attack_queries: int
    phase_c_cooldown_queries: int
    spoofs_per_attack_query: int
    poisoned_trials: int
    poison_rate_pct: float
    legitimate_resolved: int
    availability_pct: float
    escalations_triggered: int
    deescalations_completed: int
    tcp_escalated_queries: int
    strict_0x20_blocks: int
    quarantined_ports_rotated: int
    mean_validation_us: float
    p99_validation_us: float
    final_zone_state: str


@dataclass(frozen=True)
class KeyRotationSweepReport:
    cookie_algorithm: str
    epochs_rotated: int
    queries_per_epoch: int
    total_queries: int
    grace_window_hits: int
    evicted_epoch_recoveries: int
    forged_cookie_rejections: int
    expired_cookie_rejections: int
    legitimate_resolved: int
    availability_pct: float
    poisoned_trials: int
    mean_verify_us: float
    p99_verify_us: float


@dataclass(frozen=True)
class AmplificationGuardReport:
    defense_mode: str
    transport: str
    flood_queries: int
    legit_queries: int
    flood_bytes_in: int
    flood_bytes_out: int
    amplification_factor: float
    badcookie_challenges: int
    rrl_slips_tc: int
    rrl_drops: int
    legit_resolved: int
    legit_availability_pct: float
    mean_guard_eval_us: float


@dataclass(frozen=True)
class QuantileVarianceSummary:
    operation: str
    trials: int
    samples_per_trial: int
    mean_us: float
    std_us: float
    cv: float
    ci95_low_us: float
    ci95_high_us: float
    p25_us: float
    p50_us: float
    p75_us: float
    iqr_us: float
    p95_us: float
    p99_us: float
    tail_ratio_p99_p50: float
    throughput_ops_s: float


@dataclass(frozen=True)
class BirthdayCollisionPoint:
    profile: str
    port_pool_size: int
    concurrent_queries_q: int
    spoofs_per_trial: int
    trials: int
    effective_entropy_bits: float
    theoretical_collision_prob_pct: float
    empirical_poisoned_trials: int
    empirical_poison_rate_pct: float
    legitimate_resolved: int
    mean_validation_us: float


@dataclass(frozen=True)
class ResolverThreadContentionPoint:
    profile: str
    cookie_algorithm: str
    workers: int
    total_queries: int
    spoofs_per_query: int
    legitimate_resolved: int
    poisoned_trials: int
    spoofs_rejected: int
    wall_time_s: float
    throughput_qps: float
    p50_latency_us: float
    p95_latency_us: float
    p99_latency_us: float
    tail_ratio_p99_p50: float


@dataclass(frozen=True)
class SecurityInvariantResult:
    invariant_id: str
    name: str
    rfc_reference: str
    trials: int
    passed_trials: int
    passed: bool
    detail: str


@dataclass(frozen=True)
class SecurityProofAuditReport:
    total_invariants: int
    passed_invariants: int
    total_trials: int
    passed_trials: int
    all_passed: bool
    results: List[SecurityInvariantResult]
