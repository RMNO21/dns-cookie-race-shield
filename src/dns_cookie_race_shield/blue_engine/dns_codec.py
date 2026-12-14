"""
Zero-dependency RFC 1035 / RFC 6891 / RFC 7873 DNS wire codec and SipHash-2-4 PRF.
"""

from __future__ import annotations

import ipaddress
import socket
import struct
from typing import Dict, List, Optional, Tuple

from dns_cookie_race_shield.models import (
    DNS_COOKIE_CLIENT_LEN,
    DNS_HEADER_SIZE,
    EDNS_OPT_COOKIE_CODE,
    DnsClass,
    DnsMessage,
    DnsQuestion,
    DnsRcode,
    DnsRecordType,
    DnsResourceRecord,
    EdnsCookieOption,
)

_DNS_HEADER_STRUCT = struct.Struct("!HHHHHH")
_QUESTION_TAIL_STRUCT = struct.Struct("!HH")
_RR_TAIL_STRUCT = struct.Struct("!HHIH")
_EDNS_OPT_STRUCT = struct.Struct("!HH")
_TCP_LEN_STRUCT = struct.Struct("!H")
_MASK64 = 0xFFFFFFFFFFFFFFFF


def _rotl64(val: int, bits: int) -> int:
    return ((val << bits) | (val >> (64 - bits))) & _MASK64


def _sipround(v0: int, v1: int, v2: int, v3: int) -> Tuple[int, int, int, int]:
    v0 = (v0 + v1) & _MASK64
    v1 = _rotl64(v1, 13)
    v1 ^= v0
    v0 = _rotl64(v0, 32)
    v2 = (v2 + v3) & _MASK64
    v3 = _rotl64(v3, 16)
    v3 ^= v2
    v0 = (v0 + v3) & _MASK64
    v3 = _rotl64(v3, 21)
    v3 ^= v0
    v2 = (v2 + v1) & _MASK64
    v1 = _rotl64(v1, 17)
    v1 ^= v2
    v2 = _rotl64(v2, 32)
    return v0, v1, v2, v3


def siphash24(key16: bytes, data: bytes) -> bytes:
    """
    Computes 64-bit SipHash-2-4 per Aumasson & Bernstein (RFC 7873 Appendix B.1).
    Returns 8 bytes in standard little-endian order.
    """
    if len(key16) != 16:
        raise ValueError("SipHash-2-4 requires a 16-byte key")

    k0, k1 = struct.unpack("<QQ", key16)
    v0 = 0x736F6D6570736575 ^ k0
    v1 = 0x646F72616E646F6D ^ k1
    v2 = 0x6C7967656E657261 ^ k0
    v3 = 0x7465646279746573 ^ k1

    full_blocks = (len(data) // 8) * 8
    for off in range(0, full_blocks, 8):
        m = int.from_bytes(data[off : off + 8], "little")
        v3 ^= m
        v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
        v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
        v0 ^= m

    tail = data[full_blocks:]
    b = (len(data) & 0xFF) << 56
    for idx, byte in enumerate(tail):
        b |= byte << (8 * idx)

    v3 ^= b
    v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
    v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
    v0 ^= b

    v2 ^= 0xFF
    for _ in range(4):
        v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)

    out = (v0 ^ v1 ^ v2 ^ v3) & _MASK64
    return out.to_bytes(8, "little")


def encode_qname(name: str, compression_table: Optional[Dict[str, int]] = None, base_offset: int = 0) -> bytes:
    """Encodes a DNS domain name into wire labels, optionally using RFC 1035 compression."""
    stripped = name.rstrip(".")
    if not stripped:
        return b"\x00"

    labels = stripped.split(".")
    out = bytearray()
    for idx in range(len(labels)):
        suffix = ".".join(labels[idx:])
        if compression_table is not None and suffix in compression_table:
            ptr = compression_table[suffix]
            if ptr < 0x4000:
                out.extend(struct.pack("!H", 0xC000 | ptr))
                return bytes(out)

        label_bytes = labels[idx].encode("ascii")
        if not (1 <= len(label_bytes) <= 63):
            raise ValueError(f"Invalid DNS label length: {labels[idx]!r}")
        if compression_table is not None:
            pos = base_offset + len(out)
            if pos < 0x4000 and suffix not in compression_table:
                compression_table[suffix] = pos
        out.append(len(label_bytes))
        out.extend(label_bytes)

    out.append(0)
    return bytes(out)


def decode_qname(packet: bytes, offset: int) -> Tuple[str, int]:
    """
    Decodes an RFC 1035 domain name with bounded pointer resolution to reject pointer loops.
    Preserves original ASCII casing for draft-vixie-dnsext-dns0x20 verification.
    """
    labels: List[str] = []
    cur = offset
    next_offset: Optional[int] = None
    visited: set[int] = set()
    total_len = 0

    while True:
        if cur >= len(packet):
            raise ValueError("Truncated DNS name")
        length = packet[cur]
        if length == 0:
            if next_offset is None:
                next_offset = cur + 1
            break
        if (length & 0xC0) == 0xC0:
            if cur + 1 >= len(packet):
                raise ValueError("Truncated DNS compression pointer")
            ptr = ((length & 0x3F) << 8) | packet[cur + 1]
            if ptr >= len(packet) or ptr in visited:
                raise ValueError("Invalid or cyclic DNS compression pointer")
            visited.add(cur)
            if next_offset is None:
                next_offset = cur + 2
            cur = ptr
            continue
        if (length & 0xC0) != 0:
            raise ValueError("Reserved DNS label bits set")
        cur += 1
        if cur + length > len(packet):
            raise ValueError("Truncated DNS label")
        total_len += length + 1
        if total_len > 255:
            raise ValueError("DNS QNAME exceeds 255 octets")
        labels.append(packet[cur : cur + length].decode("ascii"))
        cur += length

    if next_offset is None:
        next_offset = cur + 1
    return ".".join(labels), next_offset


class DnsWireCodec:
    """Encodes and decodes RFC 1035 DNS packets with EDNS(0) RFC 7873 COOKIE support."""

    @staticmethod
    def build_opt_rr(cookie: Optional[EdnsCookieOption] = None, udp_payload_size: int = 1232, ext_rcode: int = 0) -> DnsResourceRecord:
        rdata = b""
        if cookie is not None:
            if len(cookie.client_cookie) != DNS_COOKIE_CLIENT_LEN:
                raise ValueError("Client cookie must be exactly 8 bytes per RFC 7873")
            opt_val = cookie.client_cookie
            if cookie.server_cookie is not None:
                if not (8 <= len(cookie.server_cookie) <= 32):
                    raise ValueError("Server cookie must be 8..32 bytes per RFC 7873")
                opt_val += cookie.server_cookie
            rdata = _EDNS_OPT_STRUCT.pack(EDNS_OPT_COOKIE_CODE, len(opt_val)) + opt_val

        # RFC 6891 TTL layout: upper 8 bits = extended RCODE, next 8 bits = EDNS version (0), lower 16 bits = flags (0)
        ttl = ((ext_rcode & 0xFF) << 24)
        return DnsResourceRecord(
            name="",
            rtype=DnsRecordType.OPT,
            rclass=udp_payload_size,
            ttl=ttl,
            rdata=rdata,
            edns_cookie=cookie,
        )

    @staticmethod
    def _encode_rdata(rr: DnsResourceRecord, comp: Dict[str, int], rdata_offset: int) -> bytes:
        if rr.rdata:
            return rr.rdata
        if rr.rtype == DnsRecordType.A and rr.parsed_value:
            return ipaddress.IPv4Address(rr.parsed_value).packed
        if rr.rtype == DnsRecordType.AAAA and rr.parsed_value:
            return ipaddress.IPv6Address(rr.parsed_value).packed
        if rr.rtype in (DnsRecordType.NS, DnsRecordType.CNAME) and rr.parsed_value:
            return encode_qname(rr.parsed_value, comp, base_offset=rdata_offset)
        if rr.rtype == DnsRecordType.TXT and rr.parsed_value is not None:
            raw = rr.parsed_value.encode("utf-8")
            if not raw:
                return b"\x00"
            chunks = bytearray()
            for off in range(0, len(raw), 255):
                seg = raw[off : off + 255]
                chunks.append(len(seg))
                chunks.extend(seg)
            return bytes(chunks)
        if rr.rtype == DnsRecordType.OPT:
            return rr.rdata
        raise ValueError(f"Cannot encode RDATA for type {rr.rtype}")

    @staticmethod
    def _decode_opt_cookie(rdata: bytes) -> Optional[EdnsCookieOption]:
        pos = 0
        while pos + 4 <= len(rdata):
            opt_code, opt_len = _EDNS_OPT_STRUCT.unpack_from(rdata, pos)
            pos += 4
            if pos + opt_len > len(rdata):
                raise ValueError("Truncated EDNS0 option")
            opt_data = rdata[pos : pos + opt_len]
            pos += opt_len
            if opt_code == EDNS_OPT_COOKIE_CODE:
                if opt_len != 8 and not (16 <= opt_len <= 40):
                    raise ValueError(f"Invalid RFC 7873 COOKIE option length: {opt_len}")
                client_cookie = opt_data[:8]
                server_cookie = opt_data[8:] if opt_len > 8 else None
                return EdnsCookieOption(client_cookie=client_cookie, server_cookie=server_cookie)
        return None

    @staticmethod
    def encode(msg: DnsMessage, compress: bool = True) -> bytes:
        ext_rcode = (msg.rcode >> 4) & 0xFF
        base_rcode = msg.rcode & 0x0F

        flags = (
            ((1 if msg.is_response else 0) << 15)
            | ((msg.opcode & 0x0F) << 11)
            | ((1 if msg.aa else 0) << 10)
            | ((1 if msg.tc else 0) << 9)
            | ((1 if msg.rd else 0) << 8)
            | ((1 if msg.ra else 0) << 7)
            | base_rcode
        )

        additionals = list(msg.additionals)
        if ext_rcode != 0:
            has_opt = any(rr.rtype == DnsRecordType.OPT for rr in additionals)
            if not has_opt:
                additionals.append(DnsWireCodec.build_opt_rr(ext_rcode=ext_rcode))
            else:
                additionals = [
                    DnsResourceRecord(
                        name=rr.name,
                        rtype=rr.rtype,
                        rclass=rr.rclass,
                        ttl=(ext_rcode << 24) | (rr.ttl & 0x00FFFFFF),
                        rdata=rr.rdata,
                        parsed_value=rr.parsed_value,
                        edns_cookie=rr.edns_cookie,
                    )
                    if rr.rtype == DnsRecordType.OPT
                    else rr
                    for rr in additionals
                ]

        buf = bytearray(
            _DNS_HEADER_STRUCT.pack(
                msg.txid & 0xFFFF,
                flags,
                len(msg.questions),
                len(msg.answers),
                len(msg.authorities),
                len(additionals),
            )
        )
        comp: Optional[Dict[str, int]] = {} if compress else None

        for q in msg.questions:
            buf.extend(encode_qname(q.qname, comp, base_offset=len(buf)))
            buf.extend(_QUESTION_TAIL_STRUCT.pack(q.qtype, q.qclass))

        for rr in (*msg.answers, *msg.authorities, *additionals):
            if rr.rtype == DnsRecordType.OPT:
                buf.append(0)
            else:
                buf.extend(encode_qname(rr.name, comp, base_offset=len(buf)))
            rdata_offset = len(buf) + _RR_TAIL_STRUCT.size
            rdata = DnsWireCodec._encode_rdata(rr, comp if comp is not None else {}, rdata_offset)
            buf.extend(_RR_TAIL_STRUCT.pack(rr.rtype, rr.rclass, rr.ttl, len(rdata)))
            buf.extend(rdata)

        return bytes(buf)

    @staticmethod
    def decode(packet: bytes) -> DnsMessage:
        if len(packet) < DNS_HEADER_SIZE:
            raise ValueError("DNS packet shorter than 12-byte header")

        txid, flags, qdcount, ancount, nscount, arcount = _DNS_HEADER_STRUCT.unpack_from(packet, 0)
        is_response = bool((flags >> 15) & 0x1)
        opcode = (flags >> 11) & 0x0F
        aa = bool((flags >> 10) & 0x1)
        tc = bool((flags >> 9) & 0x1)
        rd = bool((flags >> 8) & 0x1)
        ra = bool((flags >> 7) & 0x1)
        base_rcode = flags & 0x0F
        ext_rcode = 0

        pos = DNS_HEADER_SIZE
        questions: List[DnsQuestion] = []
        for _ in range(qdcount):
            qname, pos = decode_qname(packet, pos)
            if pos + _QUESTION_TAIL_STRUCT.size > len(packet):
                raise ValueError("Truncated DNS question")
            qtype, qclass = _QUESTION_TAIL_STRUCT.unpack_from(packet, pos)
            pos += _QUESTION_TAIL_STRUCT.size
            questions.append(DnsQuestion(qname=qname, qtype=qtype, qclass=qclass))

        def _parse_rrs(count: int) -> List[DnsResourceRecord]:
            nonlocal pos, ext_rcode
            out: List[DnsResourceRecord] = []
            for _ in range(count):
                name, pos = decode_qname(packet, pos)
                if pos + _RR_TAIL_STRUCT.size > len(packet):
                    raise ValueError("Truncated DNS RR header")
                rtype, rclass, ttl, rdlength = _RR_TAIL_STRUCT.unpack_from(packet, pos)
                pos += _RR_TAIL_STRUCT.size
                if pos + rdlength > len(packet):
                    raise ValueError("Truncated DNS RDATA")
                rdata_start = pos
                rdata = packet[pos : pos + rdlength]
                pos += rdlength

                parsed_value: Optional[str] = None
                edns_cookie: Optional[EdnsCookieOption] = None
                if rtype == DnsRecordType.A and rdlength == 4:
                    parsed_value = str(ipaddress.IPv4Address(rdata))
                elif rtype == DnsRecordType.AAAA and rdlength == 16:
                    parsed_value = str(ipaddress.IPv6Address(rdata))
                elif rtype in (DnsRecordType.NS, DnsRecordType.CNAME):
                    parsed_value, _ = decode_qname(packet, rdata_start)
                elif rtype == DnsRecordType.TXT and rdlength >= 1:
                    chunks: List[bytes] = []
                    txt_pos = 0
                    while txt_pos < rdlength:
                        txt_len = rdata[txt_pos]
                        txt_pos += 1
                        if txt_pos + txt_len > rdlength:
                            break
                        chunks.append(rdata[txt_pos : txt_pos + txt_len])
                        txt_pos += txt_len
                    parsed_value = b"".join(chunks).decode("utf-8", errors="replace")
                elif rtype == DnsRecordType.OPT:
                    ext_rcode = (ttl >> 24) & 0xFF
                    edns_cookie = DnsWireCodec._decode_opt_cookie(rdata)

                out.append(
                    DnsResourceRecord(
                        name=name,
                        rtype=rtype,
                        rclass=rclass,
                        ttl=ttl,
                        rdata=rdata,
                        parsed_value=parsed_value,
                        edns_cookie=edns_cookie,
                    )
                )
            return out

        answers = _parse_rrs(ancount)
        authorities = _parse_rrs(nscount)
        additionals = _parse_rrs(arcount)

        return DnsMessage(
            txid=txid,
            is_response=is_response,
            opcode=opcode,
            aa=aa,
            tc=tc,
            rd=rd,
            ra=ra,
            rcode=(ext_rcode << 4) | base_rcode,
            questions=questions,
            answers=answers,
            authorities=authorities,
            additionals=additionals,
        )

    @staticmethod
    def encode_tcp(msg: DnsMessage, compress: bool = True) -> bytes:
        """Encodes a DNS message with a 2-byte big-endian RFC 7766 TCP length prefix."""
        wire = DnsWireCodec.encode(msg, compress=compress)
        return _TCP_LEN_STRUCT.pack(len(wire)) + wire

    @staticmethod
    def decode_tcp(framed: bytes) -> Tuple[DnsMessage, int]:
        """Decodes a length-prefixed RFC 7766 TCP DNS frame and returns (DnsMessage, bytes_consumed)."""
        if len(framed) < 2:
            raise ValueError("Truncated TCP DNS length prefix")
        (msg_len,) = _TCP_LEN_STRUCT.unpack_from(framed, 0)
        if msg_len < DNS_HEADER_SIZE or 2 + msg_len > len(framed):
            raise ValueError("Invalid or incomplete TCP DNS frame")
        return DnsWireCodec.decode(framed[2 : 2 + msg_len]), 2 + msg_len

    @staticmethod
    def recv_exact(sock: socket.socket, nbytes: int) -> bytes:
        buf = bytearray()
        while len(buf) < nbytes:
            chunk = sock.recv(nbytes - len(buf))
            if not chunk:
                raise EOFError("Stream closed before reading full DNS TCP frame")
            buf.extend(chunk)
        return bytes(buf)

    @classmethod
    def recv_tcp_wire(cls, sock: socket.socket, max_frame_bytes: int = 65535) -> bytes:
        hdr = cls.recv_exact(sock, 2)
        (msg_len,) = _TCP_LEN_STRUCT.unpack(hdr)
        if msg_len < DNS_HEADER_SIZE or msg_len > max_frame_bytes:
            raise ValueError(f"Invalid TCP DNS frame length: {msg_len}")
        return cls.recv_exact(sock, msg_len)

    @staticmethod
    def send_tcp_wire(sock: socket.socket, wire: bytes) -> None:
        sock.sendall(_TCP_LEN_STRUCT.pack(len(wire)) + wire)
