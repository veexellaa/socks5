"""Encoding of recursive IN/A queries and parsing of DNS answers over UDP."""

import socket
import struct

HEADER = struct.Struct("!6H")
QUESTION = struct.Struct("!HH")
RECORD = struct.Struct("!HHIH")
A = 1
IN = 1
CNAME = 5
Name = tuple[bytes, ...]


def make_query(query_id: int, host: bytes) -> tuple[bytes, Name]:
    domain = host.decode("utf-8").encode("idna").removesuffix(b".")
    labels = tuple(domain.lower().split(b"."))
    if (len(domain) > 253 or b"\0" in domain
            or any(not 1 <= len(label) <= 63 for label in labels)):
        raise ValueError("invalid DNS name")
    name = b"".join(bytes([len(label)]) + label for label in labels)
    header = HEADER.pack(query_id, 0x0100, 1, 0, 0, 0)  # Recursion desired
    return header + name + b"\0" + QUESTION.pack(A, IN), labels


def read_name(packet: bytes, pos: int) -> tuple[Name, int]:
    """Decode labels, returning the offset after the original compressed name."""
    labels = []
    end = None
    length = 1
    jumps = 0
    while pos < len(packet):
        size = packet[pos]
        pos += 1
        if not size:
            return tuple(labels), end or pos
        if size & 0xC0 == 0xC0:
            jumps += 1
            if pos >= len(packet) or jumps > 64:
                raise ValueError("invalid compression pointer")
            target = ((size & 0x3F) << 8) | packet[pos]
            if target < HEADER.size or target >= pos - 1:
                raise ValueError("invalid compression offset")
            end = end or pos + 1
            pos = target
            continue
        length += size + 1
        if size > 63 or length > 255 or pos + size > len(packet):
            raise ValueError("invalid DNS label")
        labels.append(packet[pos:pos + size].lower())
        pos += size
    raise ValueError("incomplete DNS name")


def parse_answer(packet: bytes, expected: Name) -> str | None:
    """Return an IPv4 address, ignore unrelated packets, raise on DNS failure."""
    _, flags, questions, answers, _, _ = HEADER.unpack_from(packet)
    if flags & 0xF800 != 0x8000:  # Standard query response
        return None
    if questions != 1:
        raise ValueError("missing DNS question")
    name, pos = read_name(packet, HEADER.size)
    if name != expected or QUESTION.unpack_from(packet, pos) != (A, IN):
        return None
    if flags & 0x0F:
        raise ValueError("DNS error response")
    pos += QUESTION.size

    # Only accept records belonging to the requested name or its aliases.
    # Record order can vary. A complete address is usable even with TC set.
    addresses = {}
    aliases = {}
    for _ in range(answers):
        owner, pos = read_name(packet, pos)
        kind, cls, _, size = RECORD.unpack_from(packet, pos)
        pos += RECORD.size
        end = pos + size
        if end > len(packet):
            raise ValueError("truncated DNS record")
        if cls == IN and kind == A and size == 4:
            addresses[owner] = socket.inet_ntoa(packet[pos:end])
        elif cls == IN and kind == CNAME:
            alias, after = read_name(packet, pos)
            if after != end:
                raise ValueError("invalid CNAME length")
            aliases[owner] = alias
        pos = end

        current = expected
        for _ in range(17):
            if current in addresses:
                return addresses[current]
            if current not in aliases:
                break
            current = aliases[current]
    raise ValueError("no matching A record")
