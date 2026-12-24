"""Ranges of IPv4 addresses. A range is a network (192.0.2.0/24), an address, or FIRST-LAST."""
import ipaddress


def parse(text):
    first, dash, last = text.partition("-")
    if dash:
        return list(ipaddress.summarize_address_range(ipaddress.IPv4Address(first.strip()),
                                                      ipaddress.IPv4Address(last.strip())))
    return [ipaddress.IPv4Network(text.strip())]


def networks(ranges, exclude=()):
    """Return the ranges as sorted networks, without overlaps and excluded addresses."""
    result = list(ipaddress.collapse_addresses(n for r in ranges for n in parse(r)))
    for hole in (n for r in exclude for n in parse(r)):
        kept = []
        for n in result:
            if n.subnet_of(hole):
                continue
            kept += n.address_exclude(hole) if hole.subnet_of(n) else [n]
        result = kept
    return sorted(result)


def addresses(nets):
    """Every address of the networks. On a shared network the first and the last one are ordinary addresses too."""
    return [ipaddress.IPv4Address(i) for n in nets for i in range(int(n[0]), int(n[-1]) + 1)]


def contains(nets, address):
    return any(ipaddress.ip_address(address) in n for n in nets)
