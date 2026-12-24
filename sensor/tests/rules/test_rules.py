"""Sends real packets through the generated rules. Runs inside the container started by run.sh.

Namespaces: the container is the sensor; "out" is the Internet, "pod" and "pod2" are honeypots, "ctl" the controller.
Every brake has a test that stays below its limit, exceeds it, and reads the counter of this brake.
"""
import contextlib
import json
import os
import re
import socket
import struct
import subprocess
import sys
import threading
import time
import unittest

sys.path[:0] = [os.path.join(os.path.dirname(os.path.abspath(__file__)), *up) for up in (("..",), ("..", ".."))]
import experiments  # noqa: E402
from holoscope import agent, brakes, config, rules, system  # noqa: E402

POD, POD2, SENSOR, WEB, SOURCE = "10.42.0.9", "10.42.0.10", "198.51.100.2", "203.0.113.5", "203.0.113.64"
NEIGHBOUR = "198.51.100.7"  # another machine in the network of the sensor
REMOTE = [f"192.88.99.{i}" for i in range(10, 60)]  # unused public range (RFC 7526), only inside the container
CLIENTS = [f"192.0.2.{i}" for i in range(1, 60)]
OPEN = {"outbound.enabled": True}
NAMESPACES = {}


def sh(*lines):
    for line in lines:
        r = subprocess.run(line, shell=True, capture_output=True, text=True)
        if r.returncode:
            raise RuntimeError(f"{line}: {r.stderr}")
    return r.stdout


def chains():
    return {c["chain"]["name"] for c in json.loads(sh("nft -j list chains"))["nftables"] if "chain" in c}


@contextlib.contextmanager
def namespace(name):
    """Sockets created inside belong to this namespace and can be used outside."""
    os.setns(NAMESPACES[name], os.CLONE_NEWNET)
    try:
        yield
    finally:
        os.setns(NAMESPACES["sensor"], os.CLONE_NEWNET)


def make(ns, kind=socket.SOCK_STREAM, timeout=0.4, source=None):
    with namespace(ns):
        s = socket.socket(socket.AF_INET, kind)
    s.settimeout(timeout)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if source:
        s.bind((source, 0))
    return s


def connect(ns, address, port=80, source=None, timeout=0.4):
    """Return the connected socket, or None."""
    s = make(ns, source=source, timeout=timeout)
    try:
        s.connect((address, port))
        return s
    except OSError:
        s.close()
        return None


def finish(s, seconds=5):
    """Close a connection and wait until the other side has closed it too. No packet of it follows."""
    s.settimeout(seconds)
    s.shutdown(socket.SHUT_WR)
    with contextlib.suppress(OSError):
        while s.recv(1 << 16):
            pass
    s.close()


def acknowledged(s, sent):
    """Bytes that have reached the other side."""
    return sent - struct.unpack("i", __import__("fcntl").ioctl(s, 0x5411, b"\0\0\0\0"))[0]


def push(s, total, piece=1000, seconds=1.5):
    """Send up to "total" bytes and return how many arrived."""
    sent, end = 0, time.time() + seconds
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.settimeout(0.2)
    while sent < total and time.time() < end:
        with contextlib.suppress(OSError):
            sent += s.send(b"x" * min(piece, total - sent))
    time.sleep(0.2)
    return acknowledged(s, sent)


def pull(s, total, seconds=1.5):
    """Ask the server for "total" bytes and return how many arrive."""
    s.sendall(b"give %d" % total)
    got, end = 0, time.time() + seconds
    s.settimeout(0.2)
    while got < total and time.time() < end:
        with contextlib.suppress(OSError):
            data = s.recv(1 << 16)
            if not data:
                break
            got += len(data)
    return got


def serve(ns, ports, kind=socket.SOCK_STREAM):
    """Servers: "who" returns the address of the client, "give N" returns N bytes, anything else is read."""
    def handle(c, peer):
        with contextlib.suppress(OSError), c:
            data = c.recv(100)
            if data.startswith(b"who"):
                c.sendall(peer[0].encode())
            elif data.startswith(b"give"):
                c.sendall(b"y" * int(data.split()[1]))
            while c.recv(1 << 16):
                pass

    def loop(s):
        while True:
            c, peer = s.accept()
            threading.Thread(target=handle, args=(c, peer), daemon=True).start()

    def datagrams(s):
        while True:
            data, peer = s.recvfrom(2000)
            with contextlib.suppress(OSError):
                s.sendto(b"answer", peer)

    for port in ports:
        s = make(ns, kind, None)
        s.bind(("0.0.0.0", port))
        if kind == socket.SOCK_STREAM:
            s.listen(500)
        threading.Thread(target=loop if kind == socket.SOCK_STREAM else datagrams, args=(s,), daemon=True).start()


def rule_keys(text):
    """Yield (key, line). The key names a rule by its chain and text, independent of limits and addresses."""
    chain = ""
    for line in text.split("\n"):
        if m := re.match(r"  ?chain (\S+) \{", line):
            chain = plain(m[1])
        rule = line.startswith("    ") and not line.startswith("    type ")
        key = re.sub(r"[0-9][0-9./]*( mbytes| kbytes)?", "N", plain(line.strip()))
        yield (f"{chain}: {re.sub(r'N(, N)+', 'N', key)}" if rule else ""), line


def plain(text):
    """Leave out the name and digest of the experiment."""
    return re.sub(r"\bx_\w+?_[0-9a-f]{8}_", "x_", text)


def without(text, removed):
    """Remove one rule, to prove that a test notices it. See mutate.py."""
    return "\n".join(line for key, line in rule_keys(text) if not removed or key != removed)


def applicable(text):
    """Leave out the rule that changes packets, which the kernel permits in the first network namespace only."""
    return text.replace('    iifname "wan" ip ttl 1 ip ttl set 2\n', "")


def print_rules():
    s = sensor(management=[{"port": 22, "sources": ["192.0.2.1"]}])
    text = rules.base(s) + rules.experiment(s, "fetcher", limits({"outbound.enabled": True}))[1]
    text += rules.addresses(s, HONEYPOTS, [(POD, SOURCE)])
    print("\n".join(dict.fromkeys(k for k, _ in rule_keys(text) if k)))


def described(packet):
    """Return protocol, addresses, ports and TCP flags of an IPv4 packet, for the message of a failed test."""
    if len(packet) < 20 or packet[0] >> 4 != 4:
        return packet[:40].hex()
    protocol, rest = packet[9], packet[(packet[0] & 15) * 4:]
    ports = struct.unpack_from("!HH", rest) if protocol in (6, 17) and len(rest) >= 4 else ("", "")
    flags = f" flags {rest[13]:#04x}" if protocol == 6 and len(rest) >= 14 else ""
    return (f"protocol {protocol} {socket.inet_ntoa(packet[12:16])}:{ports[0]} > {socket.inet_ntoa(packet[16:20])}:{ports[1]}"
            f"{flags} length {len(packet)}")


class DropLog:
    """Reads the log group of the dropped packets, as the capture does."""

    def __init__(self):
        self.socket = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12)  # NETLINK_NETFILTER
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
        self.socket.bind((0, 0))
        self.configure(1, b"\x01")                              # bind to the group
        self.configure(2, struct.pack("!IBB", 0xffff, 2, 0))    # copy packets
        self.configure(5, struct.pack("!I", 1))                 # deliver each packet at once
        self.socket.settimeout(0.15)

    def configure(self, kind, value):
        attribute = struct.pack("HH", 4 + len(value), kind) + value.ljust(len(value) + 3 & ~3, b"\0")
        body = struct.pack("!BBH", 0, 0, rules.LOG_GROUP) + attribute
        self.socket.send(struct.pack("IHHII", 16 + len(body), 4 << 8 | 1, 5, 0, 0) + body)
        code = struct.unpack_from("i", self.socket.recv(4096), 16)[0]
        if code:
            raise OSError(-code, "log group")

    def read(self):
        """Return [(rule, packet)] since the last call."""
        found = []
        with contextlib.suppress(TimeoutError):
            while data := self.socket.recv(1 << 18):
                at = 0
                while at + 16 <= len(data):
                    length, kind = struct.unpack_from("IH", data, at)
                    if kind == 4 << 8:
                        attributes, a = {}, at + 20
                        while a + 4 <= at + length:
                            size, name = struct.unpack_from("HH", data, a)
                            attributes[name & 0x3fff] = data[a + 4:a + size]
                            a += max(size + 3 & ~3, 4)
                        found.append((attributes.get(10, b"").rstrip(b"\0").decode(), attributes.get(9, b"")))
                    at += max(length + 3 & ~3, 16)
        return found


def setUpModule():
    for name in ("out", "pod", "pod2", "ctl"):
        sh(f"ip netns add {name}")
        NAMESPACES[name] = os.open(f"/run/netns/{name}", os.O_RDONLY)
    NAMESPACES["sensor"] = os.open("/proc/self/ns/net", os.O_RDONLY)

    def inside(name, *lines):
        sh(*[f"nsenter --net=/run/netns/{name} {line}" for line in lines])
    sh("ip link set lo up", "ip link add cni0 type bridge", "ip addr add 10.42.0.1/24 dev cni0", "ip link set cni0 up")
    for name, address in (("pod", POD), ("pod2", POD2)):
        sh(f"ip link add {name} type veth peer name eth0 netns {name}", f"ip link set {name} master cni0 up")
        inside(name, f"ip addr add {address}/24 dev eth0", "ip link set eth0 up", "ip link set lo up",
               "ip route add default via 10.42.0.1")
    for link, name, here, there in (("wan", "out", f"{SENSOR}/24", "198.51.100.1/24"),
                                    ("control0", "ctl", "10.99.0.2/24", "10.99.0.1/24")):
        sh(f"ip link add {link} type veth peer name eth0 netns {name}", f"ip addr add {here} dev {link}", f"ip link set {link} up")
        inside(name, f"ip addr add {there} dev eth0", "ip link set eth0 up", "ip link set lo up")
    inside("out", "ip route add 203.0.113.0/24 via 198.51.100.2", "ip route add 10.0.0.0/8 via 198.51.100.2",
           f"ip addr add {NEIGHBOUR}/24 dev eth0", *[f"ip addr add {a}/32 dev lo" for a in REMOTE + CLIENTS])
    inside("ctl", "ip addr add 10.99.0.7/24 dev eth0", "ip route add default via 10.99.0.2")
    sh("ip route add default via 198.51.100.1", "ip link add holoscope0 type dummy", "ip link set holoscope0 up",
       "ip route add 203.0.113.0/24 dev holoscope0")
    serve("out", [22, 53, 80, 81])
    serve("out", [53, 99], socket.SOCK_DGRAM)
    serve("pod", [80, 30000])
    serve("pod", [99], socket.SOCK_DGRAM)
    serve("pod2", [80])
    serve("sensor", [22, 80, 6443])
    serve("ctl", [80])


def sensor(own=(SENSOR, "198.51.100.1"), **settings):
    return config.Sensor({"interface": "wan", "routed": ["203.0.113.0/24"], "resolvers": ["198.51.100.1"],
                          "protected": ["192.88.99.50"], "control": {"controller": "10.99.0.1", "endpoint": "192.88.99.51"},
                          **settings}, own)


def limits(changes):
    return brakes.parse(experiments.brakes(changes), {})


# Two honeypots: one with its own ports, one that answers on all TCP ports of a range.
HONEYPOTS = [("web", [config.ranges.ipaddress.IPv4Network(WEB)], [("tcp", "80", 80), ("udp", "99", 99)], POD),
             ("range", [config.ranges.parse("203.0.113.16/28")[0]], [("tcp", "1-65535", 30000)], POD)]


class Rules(unittest.TestCase):
    log = None

    def load(self, changes=None, lease=60, quarantined=(), **settings):
        """Install fresh rules with these brakes for the first pod. The second one has the defaults."""
        self.sensor, limited = sensor(**settings), limits(changes or {})
        self.prefix, text = rules.experiment(self.sensor, "web", limited)
        other, more = rules.experiment(self.sensor, "other", limits({}))
        outbound = limited["outbound.enabled"]
        text = "flush ruleset\n" + rules.base(self.sensor) + text + more + rules.assign({POD: self.prefix, POD2: other})
        text += rules.addresses(self.sensor, HONEYPOTS, [(POD, SOURCE)] if outbound else [])
        self.leases = {POD: (self.prefix, lease)} if outbound else {}
        text += rules.permissions(self.leases, quarantined)
        text = applicable(without(text, os.environ.get("HOLOSCOPE_REMOVE")))
        # Connections of the previous test end here. After the change they would count as traffic of this one.
        subprocess.run(["conntrack", "-F"], capture_output=True)
        r = subprocess.run(["nft", "-f", "-"], input=text, text=True, capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        if self.log:
            self.log.socket.close()  # a log group has one reader
        self.log = DropLog()
        self.addCleanup(self.log.socket.close)

    def change(self, text):
        subprocess.run(["nft", "-f", "-"], input=applicable(text), text=True, check=True)

    def dropped(self, name):
        """Packets that a brake has dropped."""
        if name in rules.BRAKES:
            name = f"{self.prefix}_{name}"
        out = json.loads(sh(f"nft -j list counter inet holoscope {name}"))
        return out["nftables"][1]["counter"]["packets"]

    def only(self, name):
        """Check that this rule dropped packets and no other one, and that the log has these packets with its name. Return them."""
        acted = {c["counter"]["name"].removeprefix(self.prefix + "_")
                 for c in json.loads(sh("nft -j list counters table inet holoscope"))["nftables"]
                 if c.get("counter", {}).get("packets")}
        # Late packets of closed connections can occur in every test.
        strays = {"stray_inbound", "stray_outbound"} - {name}
        self.assertEqual(acted - strays, {name} if name else set())
        copies = self.log.read()
        self.assertEqual({r for r, _ in copies} - strays, {name} if name else set(),
                         [(r, described(p)) for r, p in copies if r not in strays | {name}][:5])
        return [p for r, p in copies if r == name]

    def refused(self):
        out = json.loads(sh("nft -j list set inet holoscope refused"))["nftables"][1]["set"].get("elem", [])
        return {(e["elem"]["val"]["concat"][0], e["elem"]["val"]["concat"][1], e["elem"]["val"]["concat"][3]) for e in out}

    def share(self):
        """Give the second pod the experiment of the first one, as when a pod replaces another."""
        self.leases[POD2] = self.leases[POD]
        self.change(rules.assign({POD: self.prefix, POD2: self.prefix}) + rules.permissions(self.leases, [])
                    + rules.addresses(self.sensor, HONEYPOTS, [(POD, SOURCE), (POD2, SOURCE)]))


class Containment(Rules):
    def test_honeypot_answers_with_the_real_client_address(self):
        self.load()
        s = connect("out", WEB, source=CLIENTS[0])
        s.sendall(b"who")
        self.assertEqual(s.recv(50).decode(), CLIENTS[0])
        self.only(None)

    def test_a_protected_network_replaces_its_addresses_in_the_kernel(self):
        """The fixed rules are loaded over those of the kernel, where the set has the addresses of the last load."""
        self.load(OPEN, protected=["192.88.99.50", "192.88.99.60"])
        self.assertIsNone(connect("pod", "192.88.99.50"))
        wider = sensor(protected=["192.88.99.48/28", "192.88.99.60"])
        subprocess.run(["nft", "-c", "-f", "-"], input=applicable(rules.base(wider)), text=True, check=True)
        self.change(rules.base(wider))
        listed = subprocess.run(["nft", "list", "set", *rules.TABLE.split(), "protected"], capture_output=True, text=True, check=True).stdout
        self.assertIn("192.88.99.48/28", listed)
        self.assertNotIn("192.88.99.50", listed)
        self.assertIsNone(connect("pod", "192.88.99.49"))
        self.assertIsNotNone(connect("pod", REMOTE[0]), "the experiments stay")
        self.change(rules.base(sensor(protected=["192.88.99.50"])))
        self.assertIsNotNone(connect("pod", "192.88.99.49"), "an address that has left the set")
        self.assertIsNone(connect("pod", "192.88.99.50"))

    def test_honeypot_without_outbound_access_reaches_nothing(self):
        self.load()
        targets = [(REMOTE[0], 80), (REMOTE[0], 81), (SENSOR, 22), (SENSOR, 6443), ("10.42.0.1", 22), ("10.99.0.1", 80),
                   ("10.99.0.2", 22), ("198.51.100.1", 53)]
        for address, port in targets:
            self.assertIsNone(connect("pod", address, port, timeout=0.2), f"{address}:{port}")
        self.assertEqual(self.refused(), {(POD, a, p) for a, p in targets})
        self.assertGreaterEqual(self.dropped("denied"), len(targets))
        self.assertEqual(agent.refused_pods(system), {POD: self.dropped("denied")})
        for forget in (system.forget_refused, lambda pods: agent.forget_refused(system, pods)):
            forget([POD2])
        self.assertEqual((len(self.refused()), list(agent.refused_pods(system))), (len(targets), [POD]))
        for forget in (system.forget_refused, lambda pods: agent.forget_refused(system, pods)):
            forget([POD])
        self.assertEqual((self.refused(), agent.refused_pods(system)), (set(), {}))

    def test_attempts_are_counted_when_the_table_of_destinations_is_full(self):
        """One honeypot can fill the table. The kernel still counts the refused packets of every pod."""
        self.load()
        self.change("".join(f"add element inet holoscope refused {{ {POD} . {REMOTE[1]} . tcp . {port} }}\n" for port in range(1, 4097)))
        self.assertIsNone(connect("pod", REMOTE[0], 80, timeout=0.2))
        self.assertIsNone(connect("pod2", REMOTE[0], 80, timeout=0.2))
        self.assertEqual({r for r in self.refused() if r[1] == REMOTE[0]}, set())
        found = agent.refused_pods(system)
        self.assertEqual(set(found), {POD, POD2})
        self.assertGreaterEqual(min(found.values()), 1)
        self.assertEqual(sum(found.values()), self.dropped("denied"))

    def test_a_captured_address_is_refused_to_honeypots(self):
        """The packet is counted and is an attempt, with or without outbound access."""
        silent = "203.0.113.200"  # no honeypot has this address
        for changes in ({}, OPEN):
            self.load(changes)
            for number, address in enumerate((WEB, silent), 1):
                self.assertIsNone(connect("pod", address, 80, timeout=0.2))
                self.assertGreaterEqual(self.dropped("denied"), number)
            self.assertEqual(self.refused(), {(POD, WEB, 80), (POD, silent, 80)})
            self.only("denied")

    def test_refused_packets_are_recorded_completely(self):
        """They never reach the network, so the log has the only copy."""
        for changes in ({}, OPEN):
            self.load(changes)
            make("pod", socket.SOCK_DGRAM).sendto(b"secret" * 200, (REMOTE[0], 99))
            time.sleep(0.1)
            packets = [p for r, p in self.log.read() if r == "denied"]
            self.assertEqual(len(packets), 1)
            self.assertIn(b"secret" * 200, packets[0])

    def test_scans_of_the_sensor_are_recorded(self):
        self.load()
        self.assertIsNone(connect("out", SENSOR, 6443, source=CLIENTS[0], timeout=0.2))
        self.only("sensor_port")

    def test_refused_control_packets_are_counted_only(self):
        self.load()
        self.assertIsNone(connect("ctl", "10.99.0.2", 6443, source="10.99.0.1", timeout=0.2))
        self.assertIsNone(connect("ctl", REMOTE[0], 80, source="10.99.0.1", timeout=0.2))
        self.assertGreater(self.dropped("control_refused"), 0)
        self.assertGreater(self.dropped("not_forwarded"), 0)
        self.assertEqual({r for r, _ in self.log.read()} - {"stray_outbound"}, set())

    def test_pods_are_not_reachable_by_their_own_address(self):
        self.load()
        for port in (80, 30000):
            self.assertIsNone(connect("out", POD, port, timeout=0.2))
        self.only("pod_address")
        self.assertIsNotNone(connect("out", WEB))

    def test_stray_packets_do_not_reach_honeypots(self):
        self.load()
        with namespace("pod"):
            listener = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        with namespace("out"):
            sender = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        listener.settimeout(0.3)
        for flags in (0x10, 0x04, 0x11, 0x12):
            sender.sendto(struct.pack("!HHIIBBHHH", 5000, 80, 1, 1, 0x50, flags, 1000, 0, 0), (POD, 0))
        self.assertRaises(OSError, listener.recv, 100)
        self.only("stray_inbound")

    def test_silent_addresses_do_not_show_a_router(self):
        """A packet for a silent address ends before the routing, which would answer an ended time to live with an ICMP message.

        Packets for a honeypot pass the routing. The rule that raises their time to live is tested in the lab, see applicable().
        """
        self.load()
        with namespace("out"):
            listener = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        listener.settimeout(0.3)
        s = make("out", socket.SOCK_DGRAM)
        for ttl in (1, 2, 64):
            s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
            s.sendto(b"x", ("203.0.113.200", 33434))
        self.assertRaises(OSError, listener.recv, 100)

    def test_sensor_never_sends_from_a_captured_address(self):
        self.load()
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)

        def packet(source):
            return struct.pack("!BBHHHBBH4s4sHHHH", 0x45, 0, 28, 0, 0, 64, 17, 0, socket.inet_aton(source),
                               socket.inet_aton(REMOTE[0]), 5000, 99, 8, 0)
        s.sendto(packet(SENSOR), (REMOTE[0], 0))
        self.assertRaises(PermissionError, s.sendto, packet("203.0.113.200"), (REMOTE[0], 0))

    def test_targets_exist(self):
        """Control: the same destinations answer the sensor, so the silence above comes from the rules."""
        self.load()
        for address, port in ((REMOTE[0], 80), (REMOTE[0], 81), (SENSOR, 22), ("10.99.0.1", 80), (POD, 80), (POD2, 80), (NEIGHBOUR, 80),
                              (REMOTE[40], 80), (REMOTE[41], 80), ("198.51.100.1", 80)):
            s = connect("sensor", address, port)
            self.assertIsNotNone(s, f"{address}:{port}")
            finish(s)  # the last packet of a pod would arrive in the next test, as a packet that the sensor refuses

    def test_datagrams_of_a_honeypot_are_refused(self):
        for changes in ({}, OPEN):
            self.load(changes)
            s = make("pod", socket.SOCK_DGRAM)
            s.sendto(b"x", (REMOTE[0], 99))
            self.assertRaises(OSError, s.recv, 10)
            self.assertIn((POD, REMOTE[0], 99), self.refused())

    def test_stray_packets_are_not_attempts(self):
        """A late packet of a finished connection must not look like an attack of the honeypot."""
        self.load()
        with namespace("pod"):
            s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        for flags in (0x10, 0x04, 0x11, 0x12):
            s.sendto(struct.pack("!HHIIBBHHH", 80, 5000, 1, 1, 0x50, flags, 1000, 0, 0), (REMOTE[0], 0))
        time.sleep(0.2)
        self.assertEqual(self.refused(), set())
        self.only("stray_outbound")

    def test_quarantine_silences_one_honeypot(self):
        self.load(OPEN, quarantined=[POD])
        self.change(rules.addresses(self.sensor, [HONEYPOTS[0], ("range", *HONEYPOTS[1][1:2], [("tcp", "1-65535", 80)], POD2)], [(POD, SOURCE)]))
        self.assertIsNone(connect("pod", REMOTE[0]))
        self.only("quarantined")
        self.assertIsNone(connect("out", WEB))
        self.assertIsNotNone(connect("out", "203.0.113.20"))

    def test_a_quarantined_honeypot_receives_nothing(self):
        self.load()
        with namespace("pod"):
            listener = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_UDP)
        self.addCleanup(listener.close)
        listener.settimeout(0.3)
        client = make("out", socket.SOCK_DGRAM, source=CLIENTS[0])
        client.sendto(b"before", (WEB, 99))
        self.assertIn(b"before", listener.recv(100))  # control: the honeypot receives the datagram of a client
        self.change(rules.permissions({}, [POD]))
        client.sendto(b"after", (WEB, 99))
        self.assertRaises(OSError, listener.recv, 100)
        self.assertIsNone(connect("out", WEB, timeout=0.2))
        self.assertTrue(all(p[16:20] == socket.inet_aton(POD) for p in self.only("quarantined_inbound")))

    def test_permission_expires_without_the_agent(self):
        self.load(OPEN, lease=1)
        s = connect("pod", REMOTE[0])
        self.assertIsNotNone(s)
        time.sleep(1.3)
        self.assertEqual(push(s, 100, seconds=0.3), 0)
        self.assertIsNone(connect("pod", REMOTE[0]))
        self.assertIsNotNone(connect("out", WEB))

    def test_renewal_keeps_connections_and_budgets(self):
        self.load({**OPEN, "outbound.destinationsPerHour": 1}, lease=1)
        s = connect("pod", REMOTE[0])
        for _ in range(3):
            time.sleep(0.5)
            self.change(rules.base(self.sensor) + rules.permissions(self.leases, []))
        self.assertEqual(push(s, 100, seconds=0.3), 100)
        self.assertIsNone(connect("pod", REMOTE[1]))

    @unittest.skipIf(os.environ.get("HOLOSCOPE_REMOVE"), "reads the text of the rules, which says nothing about a removed one")
    def test_the_kernel_holds_the_highest_values_as_written(self):
        """brakes.py refuses the values above these, which nft shortens or refuses."""
        most, budget = brakes.MOST, "8589934591Gi"
        self.load({**OPEN, **dict.fromkeys((
            "client.newPerMinute", "client.concurrent", "client.udpAnswersPerMinute", "network.newPerMinute", "honeypot.concurrent",
            "outbound.newPerMinute", "outbound.concurrent", "outbound.destinationsPerHour", "outbound.newPerDestinationPerMinute",
            "outbound.packetsPerSecond", "outbound.dnsPerMinute"), most), **dict.fromkeys((
                "client.bytesPerHour", "honeypot.receivedPerHour", "outbound.bytesPerConnection", "outbound.bytesPerHour",
                "outbound.receivedPerConnection"), budget),
            "honeypot.bytesPerSecond": "4194303Ki", "outbound.longestConnection": "99999999s"}, lease=brakes.LONGEST)
        listed = sh("nft list table inet holoscope")
        for text, rules_with_it in ((f"ct count over {most}", 3), (f"limit rate over {most}/minute burst {most} packets", 2),
                                    (f"limit rate over {most}/minute burst {most // 3} packets", 4),
                                    (f"limit rate over {most}/second burst {most} packets", 1), ("quota over 8796093021184 mbytes", 5),
                                    ("limit rate over 4194303 kbytes/second burst 4194303 kbytes", 1),
                                    (f"ct reply bytes > {8589934591 << 30}", 2), (f"size {most}", 1), ("timeout 1157d9h46m39s", 2)):
            self.assertEqual(listed.count(text), rules_with_it, text)
        self.assertIsNotNone(connect("pod", REMOTE[0]))
        self.assertEqual(pull(connect("out", WEB), 100000), 100000)
        self.only(None)

    def test_changed_brakes_replace_the_former_ones(self):
        """The change applies to new packets at once, and nothing of the former rules remains."""
        self.load(OPEN)
        kept = connect("out", WEB, source=CLIENTS[0])
        self.assertIsNotNone(connect("pod", REMOTE[0]))
        for enabled in (True, False):  # the second one also closes the outbound access
            former = self.prefix
            self.prefix, text = rules.experiment(self.sensor, "web", limits({"outbound.enabled": enabled, "client.concurrent": 3}))
            leases = {POD: (self.prefix, 60)} if enabled else {}
            self.change(text)
            other = next(p for p in rules.prefixes(chains()) if p.startswith("x_other"))
            self.change(rules.assign({POD: self.prefix, POD2: other}) + rules.permissions(leases, []))
            self.change(rules.forget({former}, agent.objects(system)))
            self.assertNotIn(former, sh("nft list ruleset"))
            self.assertEqual(connect("pod", REMOTE[0]) is not None, enabled)
        self.assertEqual(pull(kept, 1000), 1000)
        found = [connect("out", WEB, source=CLIENTS[2], timeout=0.2) for _ in range(5)]
        self.assertEqual(sum(s is not None for s in found), 3)

    def test_rules_of_a_former_version_are_removed(self):
        """A former version has given its experiment one set more, and a set and a counter less than this one."""
        self.load(OPEN)
        former = "x_web_00000000"
        text = "".join(line for line in rules.experiment_rules(self.sensor, former, limits(OPEN)).splitlines(True)
                       if "out_closed" not in line and "closedDestination" not in line)
        self.change(text.replace("{\n", f"{{\n  set {former}_former {{ type ipv4_addr; }}\n", 1))
        listed = sh("nft list table inet holoscope")
        self.assertTrue(f"chain {former}_new" in listed and f"set {former}_former" in listed and f"{former}_out_closed" not in listed)
        self.change(rules.forget({former}, agent.objects(system)))
        self.assertNotIn(former, sh("nft list ruleset"))
        self.assertIsNotNone(connect("pod", REMOTE[0]))
        self.assertIsNotNone(connect("out", WEB))

    def test_a_pod_without_an_experiment_is_silent(self):
        self.load(OPEN)
        self.change(rules.assign({}) + rules.permissions({}, []))
        self.assertIsNone(connect("out", WEB))
        self.only("no_experiment")
        self.assertIsNone(connect("pod", REMOTE[0], timeout=0.2))
        self.assertGreater(self.dropped("denied"), 0)

    def test_honeypots_do_not_reach_each_other(self):
        self.load(OPEN)
        for port in (80, 22):
            self.assertIsNone(connect("pod", POD2, port, timeout=0.2))
            self.assertIsNone(connect("pod2", POD, port, timeout=0.2))
        self.assertGreater(json.loads(sh("nft -j list counter bridge holoscope between_pods"))["nftables"][1]["counter"]["packets"], 0)

    def test_brakes_of_one_honeypot_do_not_count_for_another(self):
        self.load({"client.newPerMinute": 5})
        text = rules.addresses(self.sensor, [HONEYPOTS[0], ("range", *HONEYPOTS[1][1:2], [("tcp", "1-65535", 80)], POD2)])
        self.change(text)
        self.assertEqual(sum(connect("out", WEB, source=CLIENTS[0], timeout=0.15) is not None for _ in range(7)), 5)
        self.assertEqual(sum(connect("out", "203.0.113.20", source=CLIENTS[0], timeout=0.15) is not None for _ in range(7)), 7)

    def test_ports_of_the_sensor(self):
        self.load()
        self.assertIsNone(connect("out", SENSOR, 22))
        self.assertIsNone(connect("out", SENSOR, 6443))
        self.load(management=[{"port": 22, "sources": [f"{CLIENTS[0]}/32"]}])
        self.assertIsNotNone(connect("out", SENSOR, 22, source=CLIENTS[0]))
        self.assertIsNone(connect("out", SENSOR, 22, source=CLIENTS[1]))
        self.assertIsNone(connect("out", SENSOR, 80, source=CLIENTS[0]))

    def test_control_network(self):
        self.load()
        self.assertIsNotNone(connect("ctl", "10.99.0.2", 22, source="10.99.0.1"))
        self.assertIsNotNone(connect("sensor", "10.99.0.1", 80))
        self.assertIsNone(connect("ctl", "10.99.0.2", 6443, source="10.99.0.1"))
        self.assertIsNone(connect("ctl", "10.99.0.2", 22, source="10.99.0.7"))

    def test_sensor_is_not_a_router(self):
        self.load()
        self.assertIsNone(connect("ctl", POD, 80, source="10.99.0.1"))
        self.assertIsNone(connect("ctl", REMOTE[0], 80, source="10.99.0.1"))
        self.assertIsNone(connect("out", "10.99.0.1", 80))

    def test_silent_addresses(self):
        self.load()
        for port in (22, 80, 6443):
            self.assertIsNone(connect("out", "203.0.113.200", port, timeout=0.2))

    def test_port_range(self):
        self.load()
        for port in (1, 22, 6443, 65535):
            s = connect("out", "203.0.113.20", port, source=CLIENTS[2])
            s.sendall(b"who")
            self.assertEqual(s.recv(50).decode(), CLIENTS[2])


class InboundBrakes(Rules):
    def count(self, sources, address=WEB, timeout=0.15):
        """Open one connection for each source. Return the sockets that connected."""
        return [s for s in (connect("out", address, source=a, timeout=timeout) for a in sources) if s]

    def test_client_new_per_minute(self):
        self.load({"client.newPerMinute": 5})
        self.assertEqual(len(self.count([CLIENTS[0]] * 8)), 5)
        self.only("client_newPerMinute")
        self.assertEqual(len(self.count([CLIENTS[1]] * 3)), 3)

    def test_network_new_per_minute(self):
        self.load({"network.newPerMinute": 6})
        self.assertEqual(len(self.count(CLIENTS[:9])), 6)
        self.only("network_newPerMinute")
        self.assertEqual(len(self.count(REMOTE[:3])), 3)

    def test_client_concurrent(self):
        self.load({"client.concurrent": 4})
        first = self.count([CLIENTS[0]] * 7)
        self.assertEqual(len(first), 4)
        self.only("client_concurrent")
        self.assertEqual(len(self.count([CLIENTS[1]])), 1)
        for s in first:
            s.close()
        time.sleep(0.3)
        self.assertEqual(len(self.count([CLIENTS[0]])), 1)

    def test_honeypot_concurrent(self):
        self.load({"honeypot.concurrent": 6})
        kept = self.count(CLIENTS[:9])
        self.assertEqual(len(kept), 6)
        self.only("honeypot_concurrent")

    def test_client_bytes_per_hour(self):
        self.load({"client.bytesPerHour": "200Ki"})
        self.assertEqual(pull(connect("out", WEB, source=CLIENTS[0]), 100000), 100000)
        self.only(None)
        self.assertLess(pull(connect("out", WEB, source=CLIENTS[0]), 400000, 0.8), 120000)
        self.only("client_bytesPerHour")
        self.assertEqual(pull(connect("out", WEB, source=CLIENTS[1]), 100000), 100000)

    def test_honeypot_bytes_per_second(self):
        self.load({"honeypot.bytesPerSecond": "100Ki"})
        got = pull(connect("out", WEB), 5000000, 2)
        self.assertLess(got, 450000)
        self.assertGreater(got, 50000)
        self.only("honeypot_bytesPerSecond")

    def test_sensor_bytesPerSecond(self):
        self.load(limits={"bytes_per_second": 100000})
        self.assertLess(pull(connect("out", WEB), 5000000, 2), 450000)
        self.only("sensor_bytesPerSecond")

    def test_sensor_bytesPerSecond_includes_outbound_connections(self):
        self.load({**OPEN, "outbound.bytesPerConnection": "1Gi", "outbound.bytesPerHour": "1Gi", "outbound.packetsPerSecond": 1 << 20},
                  limits={"bytes_per_second": 100000})
        self.assertLess(push(connect("pod", REMOTE[0]), 5000000, 60000, 2), 450000)
        self.only("sensor_bytesPerSecond")

    def test_udp_answers_per_minute(self):
        self.load({"client.udpAnswersPerMinute": 30})
        s, got = make("out", socket.SOCK_DGRAM, 0.05, CLIENTS[0]), 0
        for _ in range(25):
            s.sendto(b"x", (WEB, 99))
            with contextlib.suppress(OSError):
                got += bool(s.recv(10))
        self.assertEqual(got, 10)
        self.only("client_udpAnswersPerMinute")

    def test_honeypot_received_per_hour(self):
        self.load({**OPEN, "honeypot.receivedPerHour": "300Ki"})
        self.assertEqual(pull(connect("pod", REMOTE[0]), 200000), 200000)
        self.only(None)
        self.assertLess(pull(connect("pod", REMOTE[0]), 400000, 0.8), 120000)
        self.only("honeypot_receivedPerHour")

    def test_honeypot_received_per_hour_is_one_budget_for_all_pods(self):
        self.load({**OPEN, "honeypot.receivedPerHour": "300Ki"})
        self.share()
        self.assertEqual(pull(connect("pod", REMOTE[0]), 200000), 200000)
        self.assertLess(pull(connect("pod2", REMOTE[0]), 400000, 0.8), 120000)
        self.only("honeypot_receivedPerHour")


class OutboundBrakes(Rules):
    def reach(self, addresses, port=81):
        return [s for s in (connect("pod", a, port, timeout=0.15) for a in addresses) if s]

    def test_connection_leaves_from_a_captured_address(self):
        self.load(OPEN)
        s = connect("pod", REMOTE[0])
        s.sendall(b"who")
        self.assertEqual(s.recv(50).decode(), SOURCE)
        self.only(None)

    def test_other_honeypots_get_no_permission(self):
        self.load(OPEN)
        self.assertIsNone(connect("pod2", REMOTE[0]))

    def test_protected(self):
        self.load(OPEN)
        # In the configuration, the endpoint of the controller, and the router.
        for address in (REMOTE[40], REMOTE[41], "198.51.100.1"):
            before = self.dropped("outbound_protected")
            self.assertIsNone(connect("pod", address, 80, timeout=0.2), address)
            self.assertGreater(self.dropped("outbound_protected"), before, address)
            self.assertIn((POD, address, 80), self.refused())
        self.only("outbound_protected")

    def test_a_public_machine_next_to_the_sensor_is_a_destination_like_any_other(self):
        self.load(OPEN)
        self.assertIsNotNone(connect("pod", NEIGHBOUR, 80))
        self.only(None)

    def test_internal_destinations_with_outbound_access(self):
        self.load(OPEN)
        for address, port in ((SENSOR, 22), ("10.42.0.1", 22), ("10.99.0.1", 80), (SENSOR, 6443)):
            self.assertIsNone(connect("pod", address, port, timeout=0.2))
            self.assertIn((POD, address, port), self.refused())

    def test_blocked_ports(self):
        self.load({**OPEN, "outbound.blockedPorts": [81]})
        self.assertIsNotNone(connect("pod", REMOTE[0], 80))
        self.only(None)
        self.assertIsNone(connect("pod", REMOTE[0], 22))
        self.assertIsNone(connect("pod", REMOTE[0], 81))
        self.only("outbound_blockedPorts")
        self.assertEqual(self.refused(), {(POD, REMOTE[0], 22), (POD, REMOTE[0], 81)})

    def test_closed_destination(self):
        """A closed destination is refused before the budgets. Its open connections continue, and it opens again by itself."""
        self.load({**OPEN, "outbound.newPerMinute": 18, "outbound.concurrent": 100})  # burst of 6
        kept = connect("pod", REMOTE[0])
        self.change(rules.permissions(self.leases, [], {self.prefix: {REMOTE[0]: 600, REMOTE[5]: 600}}))
        self.assertEqual(self.reach([REMOTE[0]] * 9 + [REMOTE[5]]), [])
        self.assertIn((POD, REMOTE[0], 81), self.refused())
        kept.sendall(b"who")
        self.assertEqual(kept.recv(50).decode(), SOURCE)
        self.assertEqual(len(self.reach(REMOTE[1:4])), 3, "the refused connections have taken nothing from the budget")
        # The agent sends the closed destinations again in each round, with the time that is left.
        self.change(rules.permissions(self.leases, [], {self.prefix: {REMOTE[0]: 2}}))
        self.assertEqual(len(self.reach([REMOTE[5]])), 1, "an address that the agent leaves out is open")
        self.assertEqual(self.reach([REMOTE[0]]), [])
        time.sleep(2.2)
        self.assertEqual(len(self.reach([REMOTE[0]])), 1)
        self.assertEqual(len(self.only("outbound_closedDestination")), 11)

    def test_new_per_minute(self):
        self.load({**OPEN, "outbound.newPerMinute": 18, "outbound.concurrent": 100})  # burst of 6
        self.assertEqual(len(self.reach(REMOTE[:9])), 6)
        self.only("outbound_newPerMinute")

    def test_concurrent(self):
        self.load({**OPEN, "outbound.concurrent": 3, "outbound.newPerMinute": 600})
        kept = self.reach(REMOTE[:6])
        self.assertEqual(len(kept), 3)
        self.only("outbound_concurrent")
        for s in kept:
            s.close()
        time.sleep(0.3)
        self.assertEqual(len(self.reach(REMOTE[:1])), 1)

    def test_new_per_destination(self):
        self.load({**OPEN, "outbound.newPerDestinationPerMinute": 15, "outbound.newPerMinute": 600, "outbound.concurrent": 100})  # burst of 5
        self.assertEqual(len(self.reach([REMOTE[0]] * 8)), 5)
        self.only("outbound_newPerDestinationPerMinute")
        self.assertEqual(len(self.reach([REMOTE[1]] * 2)), 2)

    def test_destinations_per_hour(self):
        self.load({**OPEN, "outbound.destinationsPerHour": 7, "outbound.newPerMinute": 600, "outbound.concurrent": 100})
        self.assertEqual(len(self.reach(REMOTE[:12])), 7)
        self.only("outbound_destinationsPerHour")
        self.assertEqual(len(self.reach(REMOTE[:2])), 2)

    def test_bytes_per_connection(self):
        self.load({**OPEN, "outbound.bytesPerConnection": "20Ki"})
        s = connect("pod", REMOTE[0])
        self.assertEqual(push(s, 15000), 15000)
        self.only(None)
        self.assertLess(push(s, 100000, seconds=0.5), 6000)
        self.only("outbound_bytesPerConnection")
        self.assertEqual(self.refused(), set())  # the rest of an accepted connection is not another attempt
        self.assertEqual(push(connect("pod", REMOTE[0]), 15000), 15000)

    def test_bytes_per_hour(self):
        self.load({**OPEN, "outbound.bytesPerHour": "39Ki"})
        arrived = [push(connect("pod", a), 15000, seconds=0.4) for a in REMOTE[:4]]
        self.assertEqual(arrived[:2], [15000, 15000])
        self.assertLess(sum(arrived), 40000)
        self.only("outbound_bytesPerHour")

    def test_bytes_per_hour_is_one_budget_for_all_pods(self):
        self.load({**OPEN, "outbound.bytesPerHour": "39Ki"})
        self.share()
        arrived = [push(connect(ns, a), 15000, seconds=0.4) for ns, a in (("pod", REMOTE[0]), ("pod2", REMOTE[0]), ("pod2", REMOTE[1]))]
        self.assertEqual(arrived[:2], [15000, 15000])
        self.assertLess(sum(arrived), 40000)
        self.only("outbound_bytesPerHour")

    def test_small_segments_count(self):
        """A honeypot chooses the size of its segments. Each one with payload counts, with its headers."""
        for name, other in (("outbound.bytesPerConnection", "outbound.bytesPerHour"), ("outbound.bytesPerHour", "outbound.bytesPerConnection")):
            self.load({**OPEN, name: "20Ki", other: "1Gi"})
            self.assertLess(push(connect("pod", REMOTE[0]), 60000, piece=28), 20 << 10)
            self.only(name.replace(".", "_"))

    def test_acknowledgements_do_not_count(self):
        """The acknowledgements of a download of 32 MiB pass limits of 2Ki for the bytes that the honeypot sends."""
        self.load({**OPEN, "outbound.bytesPerConnection": "2Ki", "outbound.bytesPerHour": "2Ki", "outbound.receivedPerConnection": "64Mi"})
        self.assertEqual(pull(connect("pod", REMOTE[0]), 32 << 20, 20), 32 << 20)
        self.only(None)

    def test_received_per_connection(self):
        self.load({**OPEN, "outbound.receivedPerConnection": "300Ki"})
        self.assertEqual(pull(connect("pod", REMOTE[0]), 200000), 200000)
        self.only(None)
        s = connect("pod", REMOTE[0])
        self.assertLess(pull(s, 20000000, 1), 300 << 10)
        s.send(b"more" * 25)
        time.sleep(0.2)
        copies = self.only("outbound_receivedPerConnection")
        # The brake drops both directions of the connection: what the honeypot would receive, and what it sends afterwards.
        self.assertTrue(any(p[16:20] == socket.inet_aton(POD) for p in copies))
        self.assertTrue(any(b"more" * 25 in p for p in copies))

    def test_longest_connection(self):
        self.load({**OPEN, "outbound.longestConnection": "1s"})
        s = connect("pod", REMOTE[0])
        self.assertEqual(push(s, 100, seconds=0.3), 100)
        self.only(None)
        for _ in range(8):  # traffic must not prolong the connection
            time.sleep(0.2)
            with contextlib.suppress(OSError):
                s.send(b"x" * 200)
        before = acknowledged(s, 0)
        self.assertLess(before, 0)
        time.sleep(0.5)
        self.assertLess(acknowledged(s, 0), 0)
        self.only("outbound_longestConnection")
        self.assertIsNotNone(connect("pod", REMOTE[0]))

    def test_packets_per_second(self):
        self.load({**OPEN, "outbound.packetsPerSecond": 50, "outbound.dnsPerMinute": 1 << 20})
        s, got = make("pod", socket.SOCK_DGRAM, 0.2), 0  # datagrams, because TCP joins small packets
        begin = time.time()
        for _ in range(300):
            s.sendto(b"query", ("10.43.0.10", 53))
        allowed = 50 + 50 * (time.time() - begin) + 10
        with contextlib.suppress(OSError):
            while s.recv(10):
                got += 1
        self.assertGreaterEqual(got, 50)
        self.assertLess(got, allowed)
        self.only("outbound_packetsPerSecond")

    def test_dns(self):
        self.load({**OPEN, "outbound.dnsPerMinute": 15})  # burst of 5
        s, got = make("pod", socket.SOCK_DGRAM, 0.1), 0
        for _ in range(8):
            s.sendto(b"query", ("10.43.0.10", 53))  # any address: the sensor sends queries to the resolver of the site
            with contextlib.suppress(OSError):
                got += bool(s.recv(10))
        self.assertEqual(got, 5)
        self.only("outbound_dnsPerMinute")
        self.load(OPEN)
        self.assertIsNotNone(connect("pod", "10.43.0.10", 53))

    def test_dns_counts_for_the_sensor(self):
        self.load({**OPEN, "outbound.dnsPerMinute": 1 << 20, "outbound.packetsPerSecond": 1 << 20}, limits={"bytes_per_second": 20000})
        s, got = make("pod", socket.SOCK_DGRAM, 0.05), 0
        for _ in range(40):
            s.sendto(b"q" * 1400, ("10.43.0.10", 53))
            with contextlib.suppress(OSError):
                got += bool(s.recv(10))
        self.assertLess(got, 40)
        self.only("sensor_bytesPerSecond")


if __name__ == "__main__":
    if sys.argv[1:] == ["--rules"]:
        print_rules()
    else:
        unittest.main(verbosity=int(os.environ.get("VERBOSITY") or 1), warnings="ignore",
                      failfast=bool(os.environ.get("HOLOSCOPE_FAILFAST")))
