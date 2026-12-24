#!/usr/bin/env python3
"""Single-threaded SOCKS5 CONNECT proxy."""

import codecs
import errno
import random
import selectors
import socket
import struct
import sys
import time
from contextlib import suppress
from dataclasses import dataclass, field
from enum import Enum, auto

from config import Address, parse_args
from dns_wire import HEADER, Name, make_query, parse_answer

READ = selectors.EVENT_READ
WRITE = selectors.EVENT_WRITE
BUFFER_LIMIT = 64 * 1024
DNS_TIMEOUT = 1.0
DNS_ATTEMPTS = 3
# Windows SelectSelector has a limited number of sockets per set.
MAX_CLIENTS = 240 if sys.platform == "win32" else 1024
CONNECT_ERRORS = {
    errno.ENETUNREACH: 3,
    errno.EHOSTUNREACH: 4,
    errno.ETIMEDOUT: 4,
    errno.ECONNREFUSED: 5,
}


class State(Enum):
    GREETING = auto()
    REQUEST = auto()
    RESOLVING = auto()
    CONNECTING = auto()
    RELAY = auto()
    CLOSING = auto()
    CLOSED = auto()


@dataclass
class Side:
    sock: socket.socket
    out: bytearray = field(default_factory=bytearray)
    eof: bool = False
    shut: bool = False

    def __post_init__(self):
        self.sock.setblocking(False)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    def flush(self):
        if not self.out:
            return
        try:
            sent = self.sock.send(self.out)
        except BlockingIOError:
            return
        if not sent:
            raise ConnectionError("socket closed during send")
        del self.out[:sent]

    def forward_fin(self, peer):
        if self.eof and not peer.out and not peer.shut:
            with suppress(OSError):
                peer.sock.shutdown(socket.SHUT_WR)
            peer.shut = True


@dataclass
class Query:
    query_id: int
    packet: bytes
    name: Name
    attempts: int = 0
    waiting_to_send: bool = False


class Session:
    def __init__(self, proxy, client: socket.socket):
        self.proxy = proxy
        self.client = Side(client)
        self.remote: Side | None = None
        self.state = State.GREETING
        self.buffer = bytearray()
        self.port = 0
        self.query: Query | None = None
        self.deadline = time.monotonic() + 30

    def close(self):
        self.state = State.CLOSED
        self.proxy.sessions.discard(self)
        self.cancel_query()
        for side in (self.client, self.remote):
            if side and side.sock.fileno() != -1:
                self.proxy.watch(side.sock, 0)
                side.sock.close()

    def cancel_query(self):
        if self.query:
            self.proxy.pending.pop(self.query.query_id, None)
            self.query = None

    def deny(self, code: int):
        self.cancel_query()
        self.client.out.extend(bytes([5, code, 0, 1]) + bytes(6))
        self.state = State.CLOSING
        self.deadline = time.monotonic() + 5

    def handshake(self):
        # A read may contain a partial header, several frames, or early payload.
        data = self.buffer
        if self.state == State.GREETING:
            if len(data) < 2 or len(data) < 2 + data[1]:
                return
            if data[0] != 5:
                self.close()
                return
            end = 2 + data[1]
            if 0 not in data[2:end]:
                self.client.out.extend(b"\x05\xff")
                self.state = State.CLOSING
                self.deadline = time.monotonic() + 5
                return
            self.client.out.extend(b"\x05\x00")
            del data[:end]
            self.state = State.REQUEST

        if len(data) < 4:
            return
        version, command, reserved, address_type = data[:4]
        if version != 5 or reserved:
            return self.deny(1)
        if command != 1:
            return self.deny(7)
        if address_type not in (1, 3):
            return self.deny(8)
        if len(data) < 5:
            return
        end = 10 if address_type == 1 else 7 + data[4]
        if len(data) < end:
            return
        self.port = struct.unpack_from("!H", data, end - 2)[0]
        start = 4 if address_type == 1 else 5
        address = bytes(data[start:end - 2])
        del data[:end]
        if address_type == 1:
            self.connect(socket.inet_ntoa(address))
        else:
            self.resolve(address)

    def resolve(self, host: bytes):
        query_id = random.randrange(65536)
        while query_id in self.proxy.pending:
            query_id = (query_id + 1) % 65536
        try:
            packet, name = make_query(query_id, host)
        except ValueError:
            return self.deny(4)
        self.state = State.RESOLVING
        self.query = Query(query_id, packet, name)
        self.proxy.pending[query_id] = self
        self.send_query()

    def send_query(self):
        query = self.query
        if not query.waiting_to_send:
            query.attempts += 1
            self.deadline = time.monotonic() + DNS_TIMEOUT
        query.waiting_to_send = False
        try:
            self.proxy.udp.sendto(query.packet, self.proxy.resolver)
        except BlockingIOError:
            query.waiting_to_send = True
        except OSError:
            # Retry a failed UDP send only when the timer expires.
            pass

    def expire(self):
        if self.state == State.RESOLVING and self.query.attempts < DNS_ATTEMPTS:
            self.query.waiting_to_send = False
            self.send_query()
        elif self.state in (State.RESOLVING, State.CONNECTING):
            self.deny(4)
        else:
            self.close()

    def connect(self, ip: str):
        self.cancel_query()
        self.state = State.CONNECTING
        self.deadline = time.monotonic() + 15
        try:
            self.remote = Side(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            self.remote.sock.connect((ip, self.port))
        except BlockingIOError:
            return
        except OSError as error:
            return self.deny(CONNECT_ERRORS.get(error.errno, 1))
        self.connected()

    def connected(self):
        try:
            error = self.remote.sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            if error:
                return self.deny(CONNECT_ERRORS.get(error, 1))
            ip, port = self.remote.sock.getsockname()
        except OSError:
            return self.deny(1)
        bound = socket.inet_aton(ip) + struct.pack("!H", port)
        self.client.out.extend(b"\x05\x00\x00\x01" + bound)
        self.remote.out = self.buffer
        self.buffer = bytearray()
        self.state = State.RELAY
        self.deadline = None

    def read(self, side: Side):
        if self.state in (State.GREETING, State.REQUEST):
            data = side.sock.recv(BUFFER_LIMIT - len(self.buffer))
            if not data:
                return self.close()
            self.buffer.extend(data)
            self.handshake()
        elif self.state == State.RELAY:
            peer = self.remote if side is self.client else self.client
            data = side.sock.recv(BUFFER_LIMIT - len(peer.out))
            if data:
                peer.out.extend(data)
                peer.flush()
            else:
                side.eof = True

    def handle(self, side: Side, events: int):
        if self.state == State.CLOSED:
            return
        try:
            if events & WRITE:
                if side is self.remote and self.state == State.CONNECTING:
                    self.connected()
                if self.state != State.CLOSING or side is self.client:
                    side.flush()
            if events & READ:
                self.read(side)
        except BlockingIOError:
            pass
        except OSError:
            self.close()
        self.update()

    def update(self):
        if self.state == State.CLOSED:
            return
        if self.state == State.CLOSING and not self.client.out:
            return self.close()

        client, remote = self.client, self.remote
        client_mask = WRITE if client.out else 0
        remote_mask = 0
        if self.state in (State.GREETING, State.REQUEST):
            client_mask |= READ
        elif self.state == State.CONNECTING:
            remote_mask = WRITE
        elif self.state == State.RELAY:
            client.forward_fin(remote)
            remote.forward_fin(client)
            if client.shut and remote.shut:
                return self.close()
            # Stop reading from a side until its peer has room for more data.
            if not client.eof and len(remote.out) < BUFFER_LIMIT:
                client_mask |= READ
            if not remote.eof and len(client.out) < BUFFER_LIMIT:
                remote_mask |= READ
            if remote.out:
                remote_mask |= WRITE

        self.proxy.watch(client.sock, client_mask, (self, client))
        if remote:
            self.proxy.watch(remote.sock, remote_mask, (self, remote))


class Proxy:
    def __init__(self, port: int, resolver: Address):
        self.selector = selectors.DefaultSelector()
        self.resolver = resolver
        self.pending: dict[int, Session] = {}
        self.sessions: set[Session] = set()
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setblocking(False)
        if sys.platform != "win32":
            self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", port))
        self.listener.listen(128)
        self.accept_after = 0.0
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.setblocking(False)
        self.udp.bind(("0.0.0.0", 0))

    def watch(self, sock: socket.socket, mask: int, data=None):
        key = self.selector.get_map().get(sock)
        if not mask:
            if key:
                self.selector.unregister(sock)
        elif not key:
            self.selector.register(sock, mask, data)
        elif key.events != mask:
            self.selector.modify(sock, mask, data)

    def accept(self):
        for _ in range(min(32, MAX_CLIENTS - len(self.sessions))):
            try:
                client, _ = self.listener.accept()
            except BlockingIOError:
                return
            except OSError:
                self.accept_after = time.monotonic() + 0.25
                return
            try:
                session = Session(self, client)
            except OSError:
                client.close()
                continue
            self.sessions.add(session)
            session.update()

    def receive_dns(self):
        # Limit each batch so TCP traffic and timers also get a turn.
        for _ in range(32):
            try:
                packet, sender = self.udp.recvfrom(65535)
            except OSError:
                return
            if sender != self.resolver or len(packet) < HEADER.size:
                continue
            query_id = int.from_bytes(packet[:2], "big")
            session = self.pending.get(query_id)
            if not session:
                continue
            try:
                ip = parse_answer(packet, session.query.name)
            except (ValueError, struct.error):
                session.deny(4)
            else:
                if ip is None:
                    continue
                session.connect(ip)
            session.update()

    def prepare(self) -> float | None:
        now = time.monotonic()
        nearest = None
        for session in list(self.sessions):
            if session.deadline is None:
                continue
            if session.deadline <= now:
                session.expire()
                session.update()
            if session.state != State.CLOSED:
                if nearest is None or session.deadline < nearest:
                    nearest = session.deadline

        accepting = len(self.sessions) < MAX_CLIENTS and now >= self.accept_after
        if self.accept_after > now and (nearest is None or self.accept_after < nearest):
            nearest = self.accept_after
        self.watch(self.listener, READ if accepting else 0)
        writable = any(s.query.waiting_to_send for s in self.pending.values())
        self.watch(self.udp, (READ | WRITE) if writable else READ)
        return None if nearest is None else max(0.0, nearest - time.monotonic())

    def run(self):
        try:
            while True:
                timeout = self.prepare()
                for key, events in self.selector.select(timeout):
                    if key.fileobj is self.listener:
                        self.accept()
                    elif key.fileobj is self.udp:
                        if events & READ:
                            self.receive_dns()
                        if events & WRITE:
                            for session in self.pending.values():
                                if session.query.waiting_to_send:
                                    session.send_query()
                    else:
                        session, side = key.data
                        session.handle(side, events)
        finally:
            for session in list(self.sessions):
                session.close()
            self.selector.close()
            self.listener.close()
            self.udp.close()


def main():
    port, resolver = parse_args()
    codecs.lookup("idna")  # Load the domain codec before entering the event loop.
    try:
        proxy = Proxy(port, resolver)
        print(f"SOCKS5 127.0.0.1:{port}  DNS {resolver[0]}:{resolver[1]}", flush=True)
        proxy.run()
    except KeyboardInterrupt:
        pass
    except OSError as error:
        sys.exit(f"SOCKS5: {error}")


if __name__ == "__main__":
    main()
