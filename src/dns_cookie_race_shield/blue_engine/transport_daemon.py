"""
Isolated Dual-Stack (UDP/TCP over 127.0.0.1 and AF_UNIX DGRAM/STREAM)
Authoritative DNS Daemon and 0x20-Stripping Forwarder Middlebox.
Strictly bound to 127.0.0.1 or private temporary AF_UNIX paths; never touches host NICs.
"""

from __future__ import annotations

import os
import selectors
import socket
import struct
import tempfile
import threading
import time
from typing import Dict, Optional, Tuple, Union

from dns_cookie_race_shield.blue_engine.dns_codec import DnsWireCodec
from dns_cookie_race_shield.blue_engine.dns_shield import AuthoritativeCookieServer
from dns_cookie_race_shield.models import DnsMessage, DnsQuestion

EndpointType = Union[Tuple[str, int], str]
_TCP_LEN_STRUCT = struct.Struct("!H")


def assert_isolated_endpoint(transport: str, addr: EndpointType) -> None:
    """Enforces host-network safety by allowing only 127.0.0.1 or private temp AF_UNIX paths."""
    if transport == "loopback_udp_tcp":
        if not isinstance(addr, tuple) or addr[0] != "127.0.0.1":
            raise ValueError(f"Unsafe INET bind rejected: {addr!r}")
    elif transport == "af_unix":
        tmp_root = os.path.realpath(tempfile.gettempdir())
        if not isinstance(addr, str) or not os.path.realpath(addr).startswith(tmp_root):
            raise ValueError(f"Unsafe AF_UNIX path rejected: {addr!r}")
    else:
        raise ValueError(f"Unsupported transport mode: {transport}")


class _StreamConnState:
    """Non-blocking stream buffer for RFC 7766 !H-prefixed DNS frames."""

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self.rx_buf = bytearray()
        self.tx_buf = bytearray()


class AuthoritativeDualStackDaemon:
    """
    Non-blocking selectors.DefaultSelector authoritative DNS daemon serving
    both datagram (UDP / AF_UNIX SOCK_DGRAM) and stream (TCP / AF_UNIX SOCK_STREAM)
    endpoints concurrently.
    """

    def __init__(
        self,
        server: AuthoritativeCookieServer,
        transport: str = "loopback_udp_tcp",
        response_delay_s: float = 0.0,
    ) -> None:
        if transport not in ("loopback_udp_tcp", "af_unix"):
            raise ValueError(f"Unsupported transport: {transport}")
        self.server = server
        self.transport = transport
        self.response_delay_s = response_delay_s

        self._temp_dir: Optional[tempfile.TemporaryDirectory[str]] = None
        self._selector = selectors.DefaultSelector()
        self._dgram_sock: Optional[socket.socket] = None
        self._stream_listen_sock: Optional[socket.socket] = None
        self._stream_conns: Dict[socket.socket, _StreamConnState] = {}
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

        self.dgram_endpoint: Optional[EndpointType] = None
        self.stream_endpoint: Optional[EndpointType] = None
        self.logical_port: int = 53

    def start(self) -> "AuthoritativeDualStackDaemon":
        if self.transport == "loopback_udp_tcp":
            dgram = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            dgram.bind(("127.0.0.1", 0))
            dgram.setblocking(False)
            self.dgram_endpoint = dgram.getsockname()
            self.logical_port = int(self.dgram_endpoint[1])

            stream = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            stream.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            stream.bind(("127.0.0.1", 0))
            stream.listen(128)
            stream.setblocking(False)
            self.stream_endpoint = stream.getsockname()
        else:
            self._temp_dir = tempfile.TemporaryDirectory(prefix="dns_cookie_auth_")
            dgram_path = os.path.join(self._temp_dir.name, "auth_dgram.sock")
            stream_path = os.path.join(self._temp_dir.name, "auth_stream.sock")
            assert_isolated_endpoint("af_unix", dgram_path)
            assert_isolated_endpoint("af_unix", stream_path)

            dgram = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            dgram.bind(dgram_path)
            dgram.setblocking(False)
            self.dgram_endpoint = dgram_path
            self.logical_port = 53

            stream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            stream.bind(stream_path)
            stream.listen(128)
            stream.setblocking(False)
            self.stream_endpoint = stream_path

        self._dgram_sock = dgram
        self._stream_listen_sock = stream
        self._selector.register(dgram, selectors.EVENT_READ, data="dgram")
        self._selector.register(stream, selectors.EVENT_READ, data="accept")

        self._stop_event.clear()
        self._thread = threading.Thread(target=self._serve_loop, daemon=True)
        self._thread.start()
        return self

    def _serve_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                events = self._selector.select(timeout=0.02)
            except OSError:
                break
            for key, mask in events:
                tag = key.data
                if tag == "dgram":
                    self._handle_dgram_read()
                elif tag == "accept":
                    self._handle_stream_accept()
                elif isinstance(tag, _StreamConnState):
                    self._handle_stream_io(tag, mask)

    def _handle_dgram_read(self) -> None:
        assert self._dgram_sock is not None
        while True:
            try:
                data, peer = self._dgram_sock.recvfrom(8192)
            except BlockingIOError:
                break
            except OSError:
                break
            if not peer:
                continue
            if self.response_delay_s > 0:
                time.sleep(self.response_delay_s)
            client_ip = peer[0] if isinstance(peer, tuple) else "127.0.0.1"
            reply = self.server.handle_query_wire(data, client_ip=client_ip, transport="udp")
            if reply:
                try:
                    self._dgram_sock.sendto(reply, peer)
                except OSError:
                    pass

    def _handle_stream_accept(self) -> None:
        assert self._stream_listen_sock is not None
        while True:
            try:
                conn, _peer = self._stream_listen_sock.accept()
            except BlockingIOError:
                break
            except OSError:
                break
            conn.setblocking(False)
            state = _StreamConnState(conn)
            self._stream_conns[conn] = state
            self._selector.register(conn, selectors.EVENT_READ, data=state)

    def _close_stream_conn(self, state: _StreamConnState) -> None:
        try:
            self._selector.unregister(state.sock)
        except Exception:
            pass
        self._stream_conns.pop(state.sock, None)
        try:
            state.sock.close()
        except OSError:
            pass

    def _handle_stream_io(self, state: _StreamConnState, mask: int) -> None:
        if mask & selectors.EVENT_READ:
            try:
                chunk = state.sock.recv(8192)
            except BlockingIOError:
                chunk = b""
            except OSError:
                self._close_stream_conn(state)
                return
            if not chunk:
                if not state.tx_buf:
                    self._close_stream_conn(state)
                    return
            else:
                state.rx_buf.extend(chunk)
                while len(state.rx_buf) >= 2:
                    (msg_len,) = _TCP_LEN_STRUCT.unpack_from(state.rx_buf, 0)
                    if len(state.rx_buf) < 2 + msg_len:
                        break
                    query_wire = bytes(state.rx_buf[2 : 2 + msg_len])
                    del state.rx_buf[: 2 + msg_len]
                    reply = self.server.handle_query_wire(query_wire, client_ip="127.0.0.1", transport="tcp")
                    state.tx_buf.extend(_TCP_LEN_STRUCT.pack(len(reply)) + reply)

        if state.tx_buf:
            try:
                sent = state.sock.send(state.tx_buf)
                del state.tx_buf[:sent]
            except BlockingIOError:
                pass
            except OSError:
                self._close_stream_conn(state)
                return

        if state.sock in self._stream_conns:
            events = selectors.EVENT_READ | (selectors.EVENT_WRITE if state.tx_buf else 0)
            try:
                self._selector.modify(state.sock, events, data=state)
            except Exception:
                pass

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        for state in list(self._stream_conns.values()):
            self._close_stream_conn(state)
        for sock in (self._dgram_sock, self._stream_listen_sock):
            if sock is not None:
                try:
                    self._selector.unregister(sock)
                except Exception:
                    pass
                try:
                    sock.close()
                except OSError:
                    pass
        try:
            self._selector.close()
        except Exception:
            pass
        if self._temp_dir is not None:
            self._temp_dir.cleanup()

    def __enter__(self) -> "AuthoritativeDualStackDaemon":
        return self.start()

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.stop()


class CaseStrippingForwarderDaemon:
    """
    Isolated forwarder middlebox supporting 'transparent' and 'strip_lowercase'
    (0x20-stripping) modes over both datagram and stream sockets.
    """

    def __init__(
        self,
        upstream_dgram: EndpointType,
        upstream_stream: EndpointType,
        transport: str = "loopback_udp_tcp",
        mode: str = "strip_lowercase",
        response_delay_s: float = 0.0,
    ) -> None:
        if mode not in ("transparent", "strip_lowercase"):
            raise ValueError(f"Unsupported forwarder mode: {mode}")
        if transport not in ("loopback_udp_tcp", "af_unix"):
            raise ValueError(f"Unsupported transport: {transport}")
        assert_isolated_endpoint(transport, upstream_dgram)
        assert_isolated_endpoint(transport, upstream_stream)

        self.upstream_dgram = upstream_dgram
        self.upstream_stream = upstream_stream
        self.transport = transport
        self.mode = mode
        self.response_delay_s = response_delay_s

        self._temp_dir: Optional[tempfile.TemporaryDirectory[str]] = None
        self._dgram_sock: Optional[socket.socket] = None
        self._upstream_dgram_sock: Optional[socket.socket] = None
        self._stream_listen_sock: Optional[socket.socket] = None
        self._stop_event = threading.Event()
        self._dgram_thread: Optional[threading.Thread] = None
        self._stream_thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()

        self.dgram_endpoint: Optional[EndpointType] = None
        self.stream_endpoint: Optional[EndpointType] = None
        self.logical_port: int = 53
        self.queries_forwarded = 0
        self.queries_0x20_stripped = 0

    def _transform_query(self, query_wire: bytes) -> bytes:
        if self.mode == "transparent":
            return query_wire
        msg = DnsWireCodec.decode(query_wire)
        if not msg.questions:
            return query_wire
        stripped_qs = [
            DnsQuestion(qname=q.qname.lower(), qtype=q.qtype, qclass=q.qclass)
            for q in msg.questions
        ]
        if any(sq.qname != orig.qname for sq, orig in zip(stripped_qs, msg.questions)):
            with self._lock:
                self.queries_0x20_stripped += 1
        rewritten = DnsMessage(
            txid=msg.txid,
            is_response=msg.is_response,
            opcode=msg.opcode,
            aa=msg.aa,
            tc=msg.tc,
            rd=msg.rd,
            ra=msg.ra,
            rcode=msg.rcode,
            questions=stripped_qs,
            answers=msg.answers,
            authorities=msg.authorities,
            additionals=msg.additionals,
        )
        return DnsWireCodec.encode(rewritten)

    def start(self) -> "CaseStrippingForwarderDaemon":
        if self.transport == "loopback_udp_tcp":
            self._dgram_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._dgram_sock.bind(("127.0.0.1", 0))
            self.dgram_endpoint = self._dgram_sock.getsockname()
            self.logical_port = int(self.dgram_endpoint[1])

            self._upstream_dgram_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._upstream_dgram_sock.bind(("127.0.0.1", 0))
            self._upstream_dgram_sock.settimeout(1.0)

            self._stream_listen_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._stream_listen_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._stream_listen_sock.bind(("127.0.0.1", 0))
            self._stream_listen_sock.listen(128)
            self.stream_endpoint = self._stream_listen_sock.getsockname()
        else:
            self._temp_dir = tempfile.TemporaryDirectory(prefix="dns_cookie_fwd_")
            dgram_path = os.path.join(self._temp_dir.name, "fwd_dgram.sock")
            up_dgram_path = os.path.join(self._temp_dir.name, "fwd_up_dgram.sock")
            stream_path = os.path.join(self._temp_dir.name, "fwd_stream.sock")
            assert_isolated_endpoint("af_unix", dgram_path)
            assert_isolated_endpoint("af_unix", stream_path)

            self._dgram_sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            self._dgram_sock.bind(dgram_path)
            self.dgram_endpoint = dgram_path
            self.logical_port = 53

            self._upstream_dgram_sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            self._upstream_dgram_sock.bind(up_dgram_path)
            self._upstream_dgram_sock.settimeout(1.0)

            self._stream_listen_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self._stream_listen_sock.bind(stream_path)
            self._stream_listen_sock.listen(128)
            self.stream_endpoint = stream_path

        self._stop_event.clear()
        self._dgram_thread = threading.Thread(target=self._dgram_loop, daemon=True)
        self._stream_thread = threading.Thread(target=self._stream_accept_loop, daemon=True)
        self._dgram_thread.start()
        self._stream_thread.start()
        return self

    def _dgram_loop(self) -> None:
        assert self._dgram_sock is not None and self._upstream_dgram_sock is not None
        self._dgram_sock.settimeout(0.05)
        while not self._stop_event.is_set():
            try:
                data, client_addr = self._dgram_sock.recvfrom(8192)
            except socket.timeout:
                continue
            except OSError:
                break
            if not client_addr:
                continue
            if self.response_delay_s > 0:
                time.sleep(self.response_delay_s)
            fwd_wire = self._transform_query(data)
            with self._lock:
                self.queries_forwarded += 1
            try:
                self._upstream_dgram_sock.sendto(fwd_wire, self.upstream_dgram)
                reply, _ = self._upstream_dgram_sock.recvfrom(8192)
                self._dgram_sock.sendto(reply, client_addr)
            except OSError:
                continue

    def _handle_stream_client(self, client_sock: socket.socket) -> None:
        family = socket.AF_INET if self.transport == "loopback_udp_tcp" else socket.AF_UNIX
        up_sock: Optional[socket.socket] = None
        try:
            client_sock.settimeout(1.0)
            up_sock = socket.socket(family, socket.SOCK_STREAM)
            up_sock.settimeout(1.0)
            up_sock.connect(self.upstream_stream)
            while not self._stop_event.is_set():
                try:
                    query_wire = DnsWireCodec.recv_tcp_wire(client_sock)
                except (EOFError, socket.timeout, OSError):
                    break
                fwd_wire = self._transform_query(query_wire)
                with self._lock:
                    self.queries_forwarded += 1
                DnsWireCodec.send_tcp_wire(up_sock, fwd_wire)
                reply_wire = DnsWireCodec.recv_tcp_wire(up_sock)
                DnsWireCodec.send_tcp_wire(client_sock, reply_wire)
        except OSError:
            pass
        finally:
            if up_sock is not None:
                up_sock.close()
            client_sock.close()

    def _stream_accept_loop(self) -> None:
        assert self._stream_listen_sock is not None
        self._stream_listen_sock.settimeout(0.05)
        while not self._stop_event.is_set():
            try:
                conn, _ = self._stream_listen_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_stream_client, args=(conn,), daemon=True).start()

    def stop(self) -> None:
        self._stop_event.set()
        for sock in (self._dgram_sock, self._upstream_dgram_sock, self._stream_listen_sock):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        if self._dgram_thread is not None:
            self._dgram_thread.join(timeout=2.0)
        if self._stream_thread is not None:
            self._stream_thread.join(timeout=2.0)
        if self._temp_dir is not None:
            self._temp_dir.cleanup()

    def __enter__(self) -> "CaseStrippingForwarderDaemon":
        return self.start()

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.stop()
