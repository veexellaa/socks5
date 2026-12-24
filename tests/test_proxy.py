"""Black-box checks with real loopback TCP connections and a fake UDP resolver."""
import os
import socket
import struct
import subprocess
import sys
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HOST = "127.0.0.1"
IP = socket.inet_aton(HOST)
ROOT = Path(__file__).resolve().parents[1]
COMMAND = [sys.executable, str(ROOT / "proxy.py")]
HELLO = b"\x05\x03\x02\x01\x00"


def exactly(sock, size):
    data = bytearray()
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise EOFError(f"received {len(data)} of {size} bytes")
        data.extend(part)
    return bytes(data)


def request(port, name=None):
    address = b"\x01" + IP if name is None else bytes([3, len(name)]) + name
    return b"\x05\x01\x00" + address + struct.pack("!H", port)


def answer(query, flags=0x8180, records=()):
    return (query[:2] + struct.pack("!5H", flags, 1, len(records), 0, 0)
            + query[12:] + b"".join(records))


def record(owner=b"\xc0\x0c", kind=1, data=IP):
    return owner + struct.pack("!HHIH", kind, 1, 60, len(data)) + data


def local_socket(kind=socket.SOCK_STREAM):
    sock = socket.socket(socket.AF_INET, kind)
    sock.bind((HOST, 0))
    sock.settimeout(5)
    return sock


class ProxyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dns = local_socket(socket.SOCK_DGRAM)
        cls.addClassCleanup(cls.dns.close)
        with local_socket() as port:
            cls.address = port.getsockname()
        cls.proc = subprocess.Popen(
            [*COMMAND, str(cls.address[1]), f"{HOST}:{cls.dns.getsockname()[1]}"],
            stdout=subprocess.PIPE,
        )
        cls.addClassCleanup(cls.stop_proxy)
        if not cls.proc.stdout.readline().startswith(b"SOCKS5 "):
            raise RuntimeError("proxy failed to start")

    @classmethod
    def stop_proxy(cls):
        cls.proc.terminate()
        cls.proc.wait(timeout=5)
        cls.proc.stdout.close()

    def setUp(self):
        self.target = self.enterContext(local_socket())
        self.target.listen(32)
        self.port = self.target.getsockname()[1]
        self.dns.settimeout(2)

    def client(self, negotiate=True):
        sock = self.enterContext(socket.create_connection(self.address, 6))
        if negotiate:
            sock.sendall(HELLO)
            self.assertEqual(exactly(sock, 2), b"\x05\x00")
        return sock

    def success(self, sock):
        data = exactly(sock, 10)
        self.assertEqual(data[:8], b"\x05\x00\x00\x01" + IP)
        peer, address = self.target.accept()
        self.enterContext(peer)
        peer.settimeout(6)
        self.assertEqual(struct.unpack("!H", data[8:])[0], address[1])
        return peer

    def failure(self, sock, code):
        self.assertEqual(exactly(sock, 10), bytes([5, code, 0, 1]) + bytes(6))
        self.assertEqual(sock.recv(1), b"")

    def tunnel(self):
        client = self.client()
        client.sendall(request(self.port))
        return client, self.success(client)

    def test_bad_arguments(self):
        for args in [[], ["0"], ["65536"], ["a"], ["1080", "dns:53"],
                     ["1080", "1.1.1.1"], ["1080", "127.0.0.1:0"]]:
            with self.subTest(args=args):
                result = subprocess.run([*COMMAND, *args], capture_output=True, timeout=5)
                self.assertEqual(result.returncode, 2)

    def test_reject_methods(self):
        for msg in [b"\x05\x00", b"\x05\x02\x01\x02"]:
            sock = self.client(False)
            sock.sendall(msg)
            self.assertEqual(exactly(sock, 2), b"\x05\xff")
            self.assertEqual(sock.recv(1), b"")

    def test_unsupported(self):
        for cmd, atyp, code in [(2, 1, 7), (3, 1, 7), (1, 4, 8), (1, 9, 8)]:
            sock = self.client()
            sock.sendall(bytes([5, cmd, 0, atyp]) + bytes(18 if atyp == 4 else 6))
            self.failure(sock, code)

    def test_refused(self):
        with local_socket() as unused:
            sock = self.client()
            sock.sendall(request(unused.getsockname()[1]))
            self.failure(sock, 5)

    def test_bad_request_and_invalid_domains(self):
        sock = self.client()
        sock.sendall(b"\x05\x01\x01\x01" + IP + b"\x00\x50")
        self.failure(sock, 1)
        for name in (b"", b"bad..test", b"x" * 64, b"\xff", b"host\x00.test"):
            with self.subTest(name=name):
                sock = self.client()
                sock.sendall(request(self.port, name))
                self.failure(sock, 4)
        self.tunnel()

    def test_fragmented(self):
        sock = self.client(False)
        for message in (HELLO, request(self.port)):
            for byte in message:
                sock.sendall(bytes([byte]))
                time.sleep(0.005)
            if message == HELLO:
                self.assertEqual(exactly(sock, 2), b"\x05\x00")
        self.success(sock)

    def test_pipelined_and_client_fin(self):
        sock = self.client(False)
        payload = os.urandom(180000)
        sock.sendall(HELLO + request(self.port) + payload)
        sock.shutdown(socket.SHUT_WR)
        self.assertEqual(exactly(sock, 2), b"\x05\x00")
        peer = self.success(sock)
        self.assertEqual(exactly(peer, len(payload)), payload)
        self.assertEqual(peer.recv(1), b"")
        peer.sendall(b"after FIN")
        peer.shutdown(socket.SHUT_WR)
        self.assertEqual(exactly(sock, 9), b"after FIN")
        self.assertEqual(sock.recv(1), b"")

    def test_server_fin(self):
        sock, peer = self.tunnel()
        peer.shutdown(socket.SHUT_WR)
        self.assertEqual(sock.recv(1), b"")
        sock.sendall(b"response")
        sock.shutdown(socket.SHUT_WR)
        self.assertEqual(exactly(peer, 8), b"response")
        self.assertEqual(peer.recv(1), b"")

    def test_parallel_full_duplex(self):
        tunnels = [self.tunnel() for _ in range(8)]
        up, down = os.urandom(1024 * 1024), os.urandom(1024 * 1024)
        with ThreadPoolExecutor(max_workers=32) as pool:
            jobs = []
            for client, peer in tunnels:
                for src, dst, data in [(client, peer, up), (peer, client, down)]:
                    jobs.append((pool.submit(src.sendall, data), pool.submit(exactly, dst, len(data)), data))
            for write, read, expected in jobs:
                write.result()
                self.assertEqual(read.result(), expected)

    @unittest.skipUnless(Path("/proc/self/task").is_dir(), "Linux procfs required")
    def test_single_thread_and_idle_cpu(self):
        tunnels = [self.tunnel() for _ in range(16)]
        proc = Path("/proc") / str(self.proc.pid)
        self.assertEqual(len(list((proc / "task").iterdir())), 1)

        def cpu_ticks():
            fields = (proc / "stat").read_text().split()
            return int(fields[13]) + int(fields[14])

        before = cpu_ticks()
        time.sleep(0.5)
        self.assertLessEqual(cpu_ticks() - before, 2)
        for sock, peer in tunnels:
            peer.sendall(b"x")
            self.assertEqual(sock.recv(1), b"x")

    def test_slow_reader_and_recovery(self):
        client, peer = self.tunnel()
        data = os.urandom(8 * 1024 * 1024)
        with ThreadPoolExecutor(max_workers=1) as pool:
            write = pool.submit(client.sendall, data)
            time.sleep(0.15)
            peer.sendall(b"ok")
            self.assertEqual(exactly(client, 2), b"ok")
            self.tunnel()
            self.assertEqual(exactly(peer, len(data)), data)
            write.result()
        linger = "HH" if os.name == "nt" else "ii"
        peer.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack(linger, 1, 0))
        peer.close()
        self.tunnel()

    def lookup(self, name=b"www.example.test"):
        sock = self.client()
        sock.sendall(request(self.port, name))
        query, address = self.dns.recvfrom(512)
        self.assertEqual(query[2:12], b"\x01\x00\x00\x01" + bytes(6))
        self.assertEqual(query[12:], b"".join(bytes([len(s)]) + s for s in name.split(b"."))
                         + b"\x00\x00\x01\x00\x01")
        return sock, query, address

    def test_dns_matching_compression_and_alias(self):
        sock, query, addr = self.lookup()
        alias = b"\x03cdn\xc0\x10"
        good = answer(query, records=[record(alias), record(kind=5, data=alias)])
        with local_socket(socket.SOCK_DGRAM) as wrong:
            wrong.sendto(answer(query, 0x8183), addr)
        self.dns.sendto(answer(query.replace(b"www", b"zzz"), 0x8183), addr)
        self.dns.sendto(good, addr)
        self.success(sock)

    def test_dns_errors_and_truncation(self):
        for flags, records in [(0x8183, []), (0x8182, []), (0x8180, []), (0x8380, []),
                               (0x8180, [record(b"\xc0\xff")]), (0x8180, [record()[:-1]])]:
            sock, query, addr = self.lookup()
            self.dns.sendto(answer(query, flags, records), addr)
            self.failure(sock, 4)
        sock, query, addr = self.lookup()
        self.dns.sendto(answer(query, 0x8380, [record()]), addr)
        self.success(sock)

    def test_dns_out_of_order(self):
        one, a, addr = self.lookup(b"one.test")
        two, b, addr2 = self.lookup(b"two.test")
        self.assertEqual(addr, addr2)
        self.assertNotEqual(a[:2], b[:2])
        self.dns.sendto(answer(b, records=[record()]), addr)
        self.success(two)
        self.dns.sendto(answer(a, 0x8183), addr)
        self.failure(one, 4)

    def test_dns_early_data_and_fin(self):
        client = self.client(False)
        client.sendall(HELLO + request(self.port, b"host.test") + b"early bytes")
        client.shutdown(socket.SHUT_WR)
        self.assertEqual(exactly(client, 2), b"\x05\x00")
        query, address = self.dns.recvfrom(512)
        self.dns.sendto(answer(query, records=[record()]), address)
        peer = self.success(client)
        self.assertEqual(exactly(peer, 11), b"early bytes")
        self.assertEqual(peer.recv(1), b"")
        peer.sendall(b"late")
        self.assertEqual(exactly(client, 4), b"late")

    def test_dns_retries_and_independent_clients(self):
        start = time.monotonic()
        lost, a, addr = self.lookup(b"lost.test")
        delayed, b, _ = self.lookup(b"delayed.test")
        for attempt in (2, 3):
            self.assertCountEqual([self.dns.recvfrom(512), self.dns.recvfrom(512)],
                                  [(a, addr), (b, addr)])
            self.assertGreater(time.monotonic() - start, 0.9 * (attempt - 1))
            self.tunnel()
        self.dns.sendto(answer(b, records=[record()]), addr)
        self.success(delayed)
        self.failure(lost, 4)
        self.assertGreater(time.monotonic() - start, 2.8)
        self.dns.settimeout(0.15)
        with self.assertRaises(socket.timeout):
            self.dns.recvfrom(512)
        self.tunnel()


if __name__ == "__main__":
    unittest.main(verbosity=2)
