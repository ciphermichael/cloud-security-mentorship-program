"""Write capture.pcap, a small synthetic packet capture.

Addresses come from the ranges reserved for documentation. Nothing is captured
from a real network, so no special permission is needed.
"""

from __future__ import annotations

import base64
import ipaddress
import struct
from pathlib import Path

CLIENT, DNS, WEB = "192.0.2.10", "192.0.2.53", "198.51.100.20"
SYN, ACK, PSH, FIN, RST = 0x02, 0x10, 0x08, 0x01, 0x04
RAW_IPV4 = 228  # Link type: packets start with an IPv4 header
START = 1_764_464_400


def checksum(data: bytes) -> int:
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ip(source: str, target: str, protocol: int, segment: bytes) -> bytes:
    addresses = ipaddress.ip_address(source).packed + ipaddress.ip_address(target).packed
    head = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(segment), 1, 0x4000, 64, protocol, 0)
    head = head[:10] + struct.pack("!H", checksum(head + addresses)) + addresses
    return head + segment


def _with_checksum(src: str, dst: str, protocol: int, segment: bytes, offset: int) -> bytes:
    pseudo = ipaddress.ip_address(src).packed + ipaddress.ip_address(dst).packed
    pseudo += struct.pack("!BBH", 0, protocol, len(segment))
    value = struct.pack("!H", checksum(pseudo + segment))
    return ip(src, dst, protocol, segment[:offset] + value + segment[offset + 2 :])


def udp(src: str, sport: int, dst: str, dport: int, data: bytes) -> bytes:
    return _with_checksum(
        src, dst, 17, struct.pack("!4H", sport, dport, 8 + len(data), 0) + data, 6
    )


def tcp(
    src: str, sport: int, dst: str, dport: int, seq: int, ack: int, flags: int, data: bytes = b""
) -> bytes:
    head = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 64240, 0, 0)
    return _with_checksum(src, dst, 6, head + data, 16)


def dns(answer: str | None) -> bytes:
    name = b"".join(bytes([len(p)]) + p for p in (b"booking", b"harbourline", b"example")) + b"\0"
    question = name + struct.pack("!2H", 1, 1)
    if answer is None:
        return struct.pack("!6H", 7, 0x0100, 1, 0, 0, 0) + question
    record = struct.pack("!3HIH", 0xC00C, 1, 1, 60, 4) + ipaddress.ip_address(answer).packed
    return struct.pack("!6H", 7, 0x8180, 1, 1, 0, 0) + question + record


def packets() -> list[bytes]:
    login = base64.b64encode(b"maya:Not-A-Real-Password").decode()
    request = (
        "GET /staff HTTP/1.1\r\nHost: booking.harbourline.example\r\n"
        f"Authorization: Basic {login}\r\n\r\n"
    ).encode()
    reply = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nHello"
    r, p = 1 + len(request), 1 + len(reply)
    a, b = (CLIENT, 50100, WEB, 80), (WEB, 80, CLIENT, 50100)
    result = [
        udp(CLIENT, 53100, DNS, 53, dns(None)),
        udp(DNS, 53, CLIENT, 53100, dns(WEB)),
        tcp(*a, 0, 0, SYN),
        tcp(*b, 0, 1, SYN | ACK),
        tcp(*a, 1, 1, ACK),
        tcp(*a, 1, 1, PSH | ACK, request),
        tcp(*b, 1, r, PSH | ACK, reply),
        tcp(*a, r, p, FIN | ACK),
        tcp(*b, p, r + 1, FIN | ACK),
        tcp(*a, r + 1, p + 1, ACK),
    ]
    result += [tcp(CLIENT, 50200, WEB, 5432, 0, 0, SYN)] * 3
    result += [
        tcp(CLIENT, 50300, WEB, 8080, 0, 0, SYN),
        tcp(WEB, 8080, CLIENT, 50300, 0, 1, RST | ACK),
    ]
    return result


def main() -> None:
    output = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, RAW_IPV4)
    for index, packet in enumerate(packets()):
        output += struct.pack("<4I", START + index, 0, len(packet), len(packet)) + packet
    Path("capture.pcap").write_bytes(output)
    print("Created capture.pcap")


if __name__ == "__main__":
    main()
