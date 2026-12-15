"""
Blue Engine (Stage 3): RFC 7873 Section 5.4 DNS Amplification & Reflection Rate Guard
with Separate Authenticated/Unauthenticated Token Buckets, Identical-Tuple RRL,
and Probabilistic TC=1 Slip Mitigation.
"""

from __future__ import annotations

import ipaddress
import threading
import time
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

from dns_cookie_race_shield.models import RateGuardDecision, RateLimitAction


@dataclass
class _TokenBucket:
    tokens: float
    last_refill_s: float

    def consume(self, rate_per_s: float, capacity: float, now_s: float, cost: float = 1.0) -> bool:
        elapsed = max(0.0, now_s - self.last_refill_s)
        self.tokens = min(capacity, self.tokens + elapsed * rate_per_s)
        self.last_refill_s = now_s
        if self.tokens >= cost:
            self.tokens -= cost
            return True
        return False


class DnsAmplificationRateGuard:
    """
    Stateful authoritative DNS Response Rate Limiter (RRL) & Reflection Guard.

    Enforces three defensive layers over UDP:
      1. Separate token buckets for unauthenticated (missing/invalid Server Cookie)
         versus cookie-authenticated traffic so spoofed-IP floods cannot starve
         cookie-authenticated clients sharing the same network prefix.
      2. Identical-tuple (prefix, qname, qtype) RRL window to throttle amplification
         even if an attacker replays a recently harvested Server Cookie.
      3. Configurable SLIP_TC stride (emitting empty header-only TC=1 responses to
         force source-verifying TCP fallback for genuine clients) and silent DROP.
    """

    def __init__(
        self,
        ipv4_prefix_len: int = 24,
        ipv6_prefix_len: int = 48,
        unauth_rps: float = 5.0,
        unauth_burst: float = 10.0,
        auth_rps: float = 200.0,
        auth_burst: float = 100.0,
        rrl_tuple_rps: float = 10.0,
        rrl_tuple_burst: float = 20.0,
        slip_ratio: int = 2,
        max_tracked_keys: int = 8192,
    ) -> None:
        if slip_ratio < 0:
            raise ValueError("slip_ratio must be >= 0 (0 disables slip, dropping all excess)")
        self.ipv4_prefix_len = ipv4_prefix_len
        self.ipv6_prefix_len = ipv6_prefix_len
        self.unauth_rps = unauth_rps
        self.unauth_burst = unauth_burst
        self.auth_rps = auth_rps
        self.auth_burst = auth_burst
        self.rrl_tuple_rps = rrl_tuple_rps
        self.rrl_tuple_burst = rrl_tuple_burst
        self.slip_ratio = slip_ratio
        self.max_tracked_keys = max_tracked_keys

        self._lock = threading.Lock()
        self._unauth_buckets: Dict[str, _TokenBucket] = {}
        self._auth_buckets: Dict[str, _TokenBucket] = {}
        self._tuple_buckets: Dict[Tuple[str, str, int], _TokenBucket] = {}
        self._excess_counters: Dict[str, int] = {}

        # Telemetry counters
        self.queries_evaluated = 0
        self.allowed_count = 0
        self.slips_tc = 0
        self.drops = 0
        self.bytes_in = 0
        self.bytes_out = 0
        self.eval_latencies_us: list[float] = []

    def _prefix_key(self, ip_str: str) -> str:
        addr = ipaddress.ip_address(ip_str)
        plen = self.ipv4_prefix_len if addr.version == 4 else self.ipv6_prefix_len
        net = ipaddress.ip_network(f"{addr}/{plen}", strict=False)
        return str(net)

    def _evict_if_full(self, mapping: dict) -> None:
        if len(mapping) >= self.max_tracked_keys:
            oldest_key = next(iter(mapping))
            del mapping[oldest_key]

    def _slip_or_drop(self, counter_key: str) -> RateLimitAction:
        if self.slip_ratio == 0:
            return RateLimitAction.DROP
        count = self._excess_counters.get(counter_key, 0) + 1
        if len(self._excess_counters) >= self.max_tracked_keys and counter_key not in self._excess_counters:
            oldest = next(iter(self._excess_counters))
            del self._excess_counters[oldest]
        self._excess_counters[counter_key] = count
        if count % self.slip_ratio == 1:
            return RateLimitAction.SLIP_TC
        return RateLimitAction.DROP

    def evaluate(
        self,
        client_ip: str,
        canonical_qname: str,
        qtype: int,
        query_len: int,
        authenticated: bool,
        transport: str = "udp",
        now_s: Optional[float] = None,
    ) -> RateGuardDecision:
        t0 = time.perf_counter_ns()
        cur_s = time.monotonic() if now_s is None else float(now_s)
        prefix = self._prefix_key(client_ip)

        with self._lock:
            self.queries_evaluated += 1
            self.bytes_in += query_len

            if transport == "tcp":
                self.allowed_count += 1
                self.eval_latencies_us.append((time.perf_counter_ns() - t0) / 1000.0)
                return RateGuardDecision(
                    action=RateLimitAction.ALLOW,
                    prefix_key=prefix,
                    authenticated=authenticated,
                    reason="tcp_source_verified",
                )

            if not authenticated:
                bucket = self._unauth_buckets.get(prefix)
                if bucket is None:
                    self._evict_if_full(self._unauth_buckets)
                    bucket = _TokenBucket(tokens=self.unauth_burst, last_refill_s=cur_s)
                    self._unauth_buckets[prefix] = bucket
                if not bucket.consume(self.unauth_rps, self.unauth_burst, cur_s):
                    action = self._slip_or_drop(f"unauth:{prefix}")
                    if action == RateLimitAction.SLIP_TC:
                        self.slips_tc += 1
                    else:
                        self.drops += 1
                    self.eval_latencies_us.append((time.perf_counter_ns() - t0) / 1000.0)
                    return RateGuardDecision(
                        action=action,
                        prefix_key=prefix,
                        authenticated=False,
                        reason="unauthenticated_reflection_rate_limit",
                    )
            else:
                auth_bucket = self._auth_buckets.get(prefix)
                if auth_bucket is None:
                    self._evict_if_full(self._auth_buckets)
                    auth_bucket = _TokenBucket(tokens=self.auth_burst, last_refill_s=cur_s)
                    self._auth_buckets[prefix] = auth_bucket
                if not auth_bucket.consume(self.auth_rps, self.auth_burst, cur_s):
                    action = self._slip_or_drop(f"auth:{prefix}")
                    if action == RateLimitAction.SLIP_TC:
                        self.slips_tc += 1
                    else:
                        self.drops += 1
                    self.eval_latencies_us.append((time.perf_counter_ns() - t0) / 1000.0)
                    return RateGuardDecision(
                        action=action,
                        prefix_key=prefix,
                        authenticated=True,
                        reason="authenticated_prefix_rate_limit",
                    )

                tuple_key = (prefix, canonical_qname, int(qtype))
                t_bucket = self._tuple_buckets.get(tuple_key)
                if t_bucket is None:
                    self._evict_if_full(self._tuple_buckets)
                    t_bucket = _TokenBucket(tokens=self.rrl_tuple_burst, last_refill_s=cur_s)
                    self._tuple_buckets[tuple_key] = t_bucket
                if not t_bucket.consume(self.rrl_tuple_rps, self.rrl_tuple_burst, cur_s):
                    action = self._slip_or_drop(f"tuple:{prefix}:{canonical_qname}:{qtype}")
                    if action == RateLimitAction.SLIP_TC:
                        self.slips_tc += 1
                    else:
                        self.drops += 1
                    self.eval_latencies_us.append((time.perf_counter_ns() - t0) / 1000.0)
                    return RateGuardDecision(
                        action=action,
                        prefix_key=prefix,
                        authenticated=True,
                        reason="identical_tuple_rrl_limit",
                    )

            self.allowed_count += 1
            self.eval_latencies_us.append((time.perf_counter_ns() - t0) / 1000.0)
            return RateGuardDecision(
                action=RateLimitAction.ALLOW,
                prefix_key=prefix,
                authenticated=authenticated,
                reason="within_budget",
            )

    def record_response_bytes(self, wire_len: int) -> None:
        with self._lock:
            self.bytes_out += wire_len

    def amplification_factor(self) -> float:
        with self._lock:
            if self.bytes_in == 0:
                return 0.0
            return self.bytes_out / self.bytes_in
