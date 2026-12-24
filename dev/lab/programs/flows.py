"""Summarize captures (pcap or pcapng, Ethernet): {"SOURCE PORT DESTINATION PORT PROTOCOL": bytes of data}.

Captures of dropped packets (link type NFLOG) give {"RULE SOURCE DESTINATION": packets}."""
import collections
import json
import struct
import sys


def packets(data):
    if data[:4] == b"\x0a\x0d\x0d\x0a":
        at = 0
        while at + 12 <= len(data):
            kind, length = struct.unpack_from("<II", data, at)
            if length < 12:  # a power failure leaves zeros at the end of a file
                break
            if kind == 6:
                size = struct.unpack_from("<I", data, at + 20)[0]
                yield data[at + 28:at + 28 + size]
            at += length
    else:
        at = 24
        while at + 16 <= len(data):
            size = struct.unpack_from("<I", data, at + 8)[0]
            yield data[at + 16:at + 16 + size]
            at += 16 + size


flows = collections.Counter()
for name in sys.argv[1:]:
    with open(name, "rb") as f:
        content = f.read()
    if content[:4] == b"\xd4\xc3\xb2\xa1" and content[20:22] == b"\xef\x00":
        for p in packets(content):
            at, rule, ip = 4, "", b""
            while at + 4 <= len(p):
                length, kind = struct.unpack_from("<HH", p, at)
                if kind == 10:
                    rule = p[at + 4:at + length].rstrip(b"\0").decode()
                elif kind == 9:
                    ip = p[at + 4:at + length]
                at += max(length + 3 & ~3, 4)
            flows[" ".join([rule, *(".".join(map(str, ip[a:a + 4])) for a in (12, 16))])] += 1
        continue
    for p in packets(content):
        if p[12:14] != b"\x08\x00":
            flows["not IPv4"] += 1
            continue
        header, protocol = 4 * (p[14] & 15), p[23]
        source, destination = (".".join(map(str, p[a:a + 4])) for a in (26, 30))
        ports = struct.unpack_from("!HH", p, 14 + header) if protocol in (6, 17) else (0, 0)
        if protocol == 6:  # without TCP headers: their number changes when a kernel joins or divides packets
            header += p[14 + header + 12] >> 4 << 2
        flows[f"{source} {ports[0]} {destination} {ports[1]} {protocol}"] += struct.unpack_from("!H", p, 16)[0] - header
print(json.dumps(flows))
