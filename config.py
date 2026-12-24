"""Command line and system DNS configuration. Only used at startup."""

import argparse
import sys
from ipaddress import IPv4Address
from pathlib import Path

Address = tuple[str, int]


def port(value: str) -> int:
    if not value.isascii() or not value.isdecimal() or not 1 <= int(value) <= 65535:
        raise ValueError("port must be a number from 1 to 65535")
    return int(value)


def resolver_address(value: str) -> Address:
    host, _, number = value.partition(":")
    return str(IPv4Address(host)), port(number)


def windows_dns() -> str:
    import ctypes as ct

    # GetNetworkParams returns a FIXED_INFO structure followed by its DNS list.
    class DnsEntry(ct.Structure):
        pass

    DnsEntry._fields_ = [
        ("next", ct.POINTER(DnsEntry)),
        ("address", ct.c_char * 16),
        ("mask", ct.c_char * 16),
        ("context", ct.c_ulong),
    ]

    class NetworkInfo(ct.Structure):
        _fields_ = [
            ("hostname", ct.c_char * 132),
            ("domain", ct.c_char * 132),
            ("current", ct.POINTER(DnsEntry)),
            ("servers", DnsEntry),
        ]

    get_params = ct.windll.iphlpapi.GetNetworkParams
    size = ct.c_ulong()
    if get_params(None, ct.byref(size)) != 111:  # ERROR_BUFFER_OVERFLOW
        raise OSError("cannot read Windows network configuration")
    buffer = ct.create_string_buffer(size.value)
    status = get_params(buffer, ct.byref(size))
    if status:
        raise ct.WinError(status)

    entry = NetworkInfo.from_buffer(buffer).servers
    while True:
        if entry.address and entry.address != b"0.0.0.0":
            return str(IPv4Address(entry.address.decode("ascii")))
        if not entry.next:
            raise OSError("no IPv4 DNS server configured")
        entry = entry.next.contents


def system_dns() -> str:
    if sys.platform == "win32":
        return windows_dns()
    with Path("/etc/resolv.conf").open(encoding="ascii", errors="replace") as config:
        for line in config:
            fields = line.split()
            if len(fields) >= 2 and fields[0] == "nameserver":
                try:
                    return str(IPv4Address(fields[1]))
                except ValueError:
                    continue
    raise OSError("no IPv4 nameserver in /etc/resolv.conf")


def parse_args() -> tuple[int, Address]:
    parser = argparse.ArgumentParser(description="Local SOCKS5 CONNECT proxy")
    parser.add_argument("port", type=port, help="TCP port on 127.0.0.1")
    parser.add_argument("dns", nargs="?", type=resolver_address, metavar="IPv4:port",
                        help="UDP resolver (default: system DNS on port 53)")
    args = parser.parse_args()
    try:
        return args.port, args.dns or (system_dns(), 53)
    except (OSError, ValueError) as error:
        parser.error(f"{error}. Specify a DNS resolver as IPv4:port.")
