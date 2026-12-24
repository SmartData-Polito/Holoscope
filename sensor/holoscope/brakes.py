"""Brakes of an experiment, from its resource in the cluster.

The chart writes every value, and the cluster refuses a resource that lacks one or exceeds the ceiling of the platform. A
sensor checks them again, against its own ceilings: it applies no experiment whose brakes it does not know completely.
"""
import re

from .config import ConfigError

UNITS = {"Ki": 1 << 10, "Mi": 1 << 20, "Gi": 1 << 30}
TIMES = {"s": 1, "m": 60, "h": 3600}
# Highest values that the kernel applies as written. nft shortens a higher number of packets or of bytes per second to
# 32 bits, and refuses a higher budget or time. The kernel holds a rate as whole nanoseconds for each packet, which is
# exact to 0.1 % up to MOST packets in a second.
MOST = 1 << 20           # packets, connections or addresses
LARGEST = (1 << 63) - 1  # bytes of a budget
FASTEST = (1 << 32) - 1  # bytes in a second
LONGEST = 99999999       # seconds


def within(number, highest):
    if number > highest:
        raise ValueError(f"above {highest}")
    return number


def count(value):
    if isinstance(value, int) and not isinstance(value, bool) and value > 0:
        return within(value, MOST)
    raise ValueError("not a positive number")


def size(value, highest=LARGEST):
    m = re.fullmatch(r"([1-9][0-9]{0,11})(Ki|Mi|Gi)", value) if isinstance(value, str) else None
    if m:
        return within(int(m[1]) * UNITS[m[2]], highest)
    raise ValueError("not a size such as 100Mi")


def rate(value):
    return size(value, FASTEST)


def duration(value):
    m = re.fullmatch(r"([1-9][0-9]{0,8})([smh])", value) if isinstance(value, str) else None
    if m:
        return within(int(m[1]) * TIMES[m[2]], LONGEST)
    raise ValueError("not a duration such as 15m")


def flag(value):
    if isinstance(value, bool):
        return value
    raise ValueError("neither true nor false")


def ports(value):
    if isinstance(value, list) and all(isinstance(p, int) and not isinstance(p, bool) and 0 < p < 65536 for p in value):
        return sorted(value)
    raise ValueError("not a list of ports")


BRAKES = {
    "client": {"newPerMinute": count, "concurrent": count, "bytesPerHour": size, "udpAnswersPerMinute": count},
    "network": {"newPerMinute": count},
    "honeypot": {"concurrent": count, "bytesPerSecond": rate, "receivedPerHour": size},
    "outbound": {"enabled": flag, "newPerMinute": count, "concurrent": count, "destinationsPerHour": count,
                 "newPerDestinationPerMinute": count, "bytesPerConnection": size, "bytesPerHour": size,
                 "receivedPerConnection": size, "packetsPerSecond": count, "longestConnection": duration,
                 "dnsPerMinute": count, "blockedPorts": ports, "expiresAfter": duration},
    "closure": {"refusedPerMinute": count, "first": duration, "longest": duration},
}
LIMITS = {f"{group}.{key}": read for group, keys in BRAKES.items() for key, read in keys.items() if read not in (flag, ports)}
# Brakes of which the higher value is the stricter one. The ceiling of a sensor is their lowest value.
LOWEST = {"closure.first", "closure.longest"}


def parse(given, ceiling):
    """Return {"GROUP.KEY": number} with all brakes, or raise ConfigError. "ceiling" has the same names."""
    result = {}
    if not isinstance(given, dict):
        raise ConfigError("the experiment has no brakes")
    for group, keys in BRAKES.items():
        values = given.get(group)
        if not isinstance(values, dict):
            raise ConfigError(f"brakes.{group} is missing")
        for key, read in keys.items():
            name = f"{group}.{key}"
            try:
                result[name] = read(values.get(key))
            except ValueError as e:
                raise ConfigError(f"brakes.{name}: {e}: {values.get(key)!r}") from None
            if name in ceiling and name in LOWEST and result[name] < ceiling[name]:
                raise ConfigError(f"brakes.{name}: {values[key]} is below the lowest value of this sensor")
            if name in ceiling and name not in LOWEST and result[name] > ceiling[name]:
                raise ConfigError(f"brakes.{name}: {values[key]} is above the ceiling of this sensor")
        if set(values) - set(keys):
            raise ConfigError(f"brakes.{group}: unknown: {', '.join(sorted(set(values) - set(keys)))}")
    return result


def ceilings(given):
    """Return the ceilings of a sensor as numbers: {"honeypot.bytesPerSecond": "1Mi"}. See LOWEST for the closure."""
    result = {}
    for name, value in given.items():
        if name not in LIMITS:
            raise ConfigError(f"ceiling: unknown brake: {name}")
        try:
            result[name] = LIMITS[name](value)
        except ValueError as e:
            raise ConfigError(f"ceiling.{name}: {e}: {value!r}") from None
    return result
