"""Configuration of a sensor: /etc/holoscope/sensor.json, with the defaults below. Unknown settings are errors."""
import ipaddress
import json
import re

from . import ranges

KIB, MIB, GIB = 1 << 10, 1 << 20, 1 << 30


class ConfigError(Exception):
    """The configuration or a request of a honeypot is invalid."""


# Limits of the sensor, for all its honeypots together. The brakes of each honeypot belong to its experiment, see brakes.py.
LIMITS = {
    "bytes_per_second": 4 * MIB,   # sent by all honeypots, outbound connections included. The rules hold 32 bits.
    "conntrack_percent": 80,       # use of the connection table that closes all outbound access
    "max_silence": 21600,          # seconds without an answer of the cluster that close all outbound access
}

# Ports where a short message is enough to log in, spread or send mail.
BLOCKED_PORTS = [22, 23, 25, 135, 139, 445, 465, 587, 1433, 2222, 2323, 3306, 3389, 5432, 5555, 5900, 6379, 27017,
                 37215, 52869]

# Ranges that are blocked for all honeypots. A packet to one of them puts the honeypot in quarantine.
INTERNAL = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
            "192.0.0.0/24", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4"]

CAPTURE = {
    "directory": "/var/lib/holoscope/capture",
    "seconds": 3600,
    "file_bytes": 1 * GIB,
    # Packets are stored completely while the disk has space.
    "reduced_below_percent": 25,  # free space below which only the first bytes of each packet are stored
    "reduced_packet_bytes": 128,
    "paused_below_percent": 10,   # free space below which nothing is stored
}

# Logs and captured files of the honeypots. They wait in the honeypots when the disk is full, with the limits of CAPTURE:
# captured files below reduced_below_percent, logs below paused_below_percent.
LOGS = {
    "directory": "/var/lib/holoscope/logs",
    "seconds": 3600,
    "file_bytes": 256 * MIB,             # of one log in this time. Further lines are dropped.
    "captured_files": 1000,              # of one honeypot in this time. Others wait in the honeypot.
    "captured_bytes": 1 * GIB,
    "largest_captured_file": 64 * MIB,
}

CONTROL = {"interface": "control0", "controller": "", "endpoint": "", "ports": [22]}


def merged(name, defaults, given):
    if not isinstance(given, dict):
        raise ConfigError(f"{name}: not a group of settings: {given!r}")
    unknown = set(given) - set(defaults)
    if unknown:
        raise ConfigError(f"{name}: unknown settings: {', '.join(sorted(unknown))}")
    result = {**defaults, **given}
    for key, value in result.items():
        if isinstance(defaults[key], int) and (not isinstance(value, int) or isinstance(value, bool) or value < 1):
            raise ConfigError(f"{name}.{key}: not a positive number: {value!r}")
        if isinstance(defaults[key], str) and not isinstance(value, str):
            raise ConfigError(f"{name}.{key}: not a text: {value!r}")
    return result


def interface(name, value):
    """Return the name of an interface. The rules contain it between quotation marks."""
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", value):
        raise ConfigError(f"{name}: not the name of an interface: {value!r}")
    return value


def ports(name, value):
    if not isinstance(value, list) or not all(isinstance(p, int) and not isinstance(p, bool) and 0 < p < 65536 for p in value):
        raise ConfigError(f"{name}: not a list of ports: {value!r}")
    return value


def texts(name, value):
    if not isinstance(value, list) or not all(isinstance(t, str) for t in value):
        raise ConfigError(f"{name}: not a list of addresses or ranges: {value!r}")
    return value


def address(value):
    """Return one IPv4 address in the form that the rules contain, None for another value."""
    try:
        return str(ipaddress.IPv4Address(value)) if isinstance(value, str) else None
    except ValueError:
        return None


class Sensor:
    """Validated configuration: the rules contain its values as text.

    "own" are the addresses of the sensor, "gateways" the routers that it uses.
    """

    KEYS = {"interface", "pod_interface", "routed", "arp", "exclude", "management", "control", "resolvers", "protected",
            "blocked_ports", "limits", "ceiling", "capture", "logs"}

    def __init__(self, config, own=(), gateways=()):
        if not isinstance(config, dict):
            raise ConfigError("the configuration is not a group of settings")
        unknown = set(config) - self.KEYS
        if unknown:
            raise ConfigError(f"unknown settings: {', '.join(sorted(unknown))}")
        if not config.get("interface"):
            raise ConfigError("interface is required")
        self.interface = interface("interface", config["interface"])
        self.pod_interface = interface("pod_interface", config.get("pod_interface", "cni0"))
        routed, arp, protected = (texts(name, config.get(name, [])) for name in ("routed", "arp", "protected"))
        self.exclude = texts("exclude", config.get("exclude", []))
        self.resolvers = [address(r) for r in texts("resolvers", config.get("resolvers", []))]
        if None in self.resolvers:
            raise ConfigError(f"resolvers: invalid address: {config['resolvers']!r}")
        self.blocked_ports = sorted(set(ports("blocked_ports", config.get("blocked_ports", BLOCKED_PORTS))))
        self.limits = merged("limits", LIMITS, config.get("limits", {}))
        if self.limits["bytes_per_second"] >= 1 << 32:
            raise ConfigError(f"limits.bytes_per_second: above {(1 << 32) - 1}")
        self.ceiling = config.get("ceiling", {})  # of single brakes, which brakes.ceilings() checks
        if not isinstance(self.ceiling, dict):
            raise ConfigError(f"ceiling: not a group of settings: {self.ceiling!r}")
        self.capture = merged("capture", CAPTURE, config.get("capture", {}))
        self.logs = merged("logs", LOGS, config.get("logs", {}))
        self.control = merged("control", CONTROL, config["control"]) if config.get("control") else None
        if self.control:
            c = self.control
            c.update(interface=interface("control.interface", c["interface"]), ports=ports("control.ports", c["ports"]),
                     controller=address(c["controller"]), endpoint=address(c["endpoint"]))
            if not (c["controller"] and c["endpoint"] and c["ports"]):
                raise ConfigError("control: controller, endpoint and ports are required, with one address each")
        management = config.get("management", [])
        if not isinstance(management, list) or not all(isinstance(m, dict) and set(m) == {"port", "sources"} for m in management):
            raise ConfigError(f"management: not a list of ports with their sources: {management!r}")
        try:
            # The rules contain the sources as networks.
            self.management = [{"port": ports("management", [m["port"]])[0],
                                "sources": [str(n) for n in ranges.networks(texts("management", m["sources"]))]}
                               for m in management]
            self.own = [str(ipaddress.IPv4Address(str(a))) for a in own]
            outside = self.exclude + self.own + [str(g) for g in gateways]
            self.arp = ranges.networks(arp, outside)
            self.captured = ranges.networks(routed + arp, outside)
            self.internal = ranges.networks(INTERNAL + self.own)
            endpoint = [self.control["endpoint"]] if self.control else []
            # The sensor routes its captured addresses to itself: a packet of a honeypot to one of them never leaves it.
            self.protected = ranges.networks(INTERNAL + outside + endpoint + protected + [str(n) for n in self.captured])
        except (ValueError, KeyError, TypeError) as e:
            raise ConfigError(f"invalid address or range: {e}") from None
        if not all(m["sources"] for m in self.management):
            raise ConfigError("management: a port needs sources")
        if self.capture["paused_below_percent"] >= self.capture["reduced_below_percent"]:
            raise ConfigError("capture: paused_below_percent must be less than reduced_below_percent")
        if not self.captured:
            raise ConfigError("no captured address: set routed or arp")
        if self.control:
            if self.control["interface"] == self.interface:
                raise ConfigError("control: the control network needs an interface of its own")
            for name in ("controller", "endpoint"):
                if ranges.contains(self.captured, self.control[name]):
                    raise ConfigError(f"control.{name} is a captured address: {self.control[name]}")
        if not self.control and not self.management:
            raise ConfigError("the sensor would be unreachable: set control or management")

    def admits(self, interface, client, port):
        """Return whether the rules accept a connection of this client to a port of the sensor."""
        if interface == self.interface:
            return ":" not in client and any(port == m["port"] and ranges.contains(ranges.networks(m["sources"]), client)
                       for m in self.management)
        if self.control and interface == self.control["interface"]:
            return client == self.control["controller"] and port in self.control["ports"]
        return interface != self.pod_interface


def load(path, own=(), gateways=()):
    with open(path, encoding="utf-8") as f:
        try:
            return Sensor(json.load(f), own, gateways)
        except json.JSONDecodeError as e:
            raise ConfigError(f"{path}: {e}") from None
