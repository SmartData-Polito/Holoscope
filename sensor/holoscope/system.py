"""Commands that read or change the sensor."""
import errno
import json
import os
import socket
import stat
import struct
import subprocess
import threading
import time

from . import api, ranges, rules, store
from .alive import report as alive, silence  # noqa: F401  the agent reaches them through its host

DUMMY = "holoscope0"
SOURCES = "/var/lib/holoscope/agent/sources.json"
CONFIGURATION = "/etc/holoscope/sensor.json"
EVENTS = os.environ.get("HOLOSCOPE_EVENTS", "/var/lib/holoscope/agent/events")
DAY = 256 << 20  # bytes of events that the file of one day stores
TIMEOUT = 60     # seconds that a command may take
STOP = 20        # seconds that a recording program has to end after the signal
RETRY = 60       # longest pause before a recording program starts again, in seconds
KEPT = 4096      # bytes at the end of the error output of a recording program that are kept
NEIGHBOURS = "/proc/sys/net/ipv4/neigh"


def modified(path=CONFIGURATION):
    try:
        return os.stat(path).st_mtime_ns
    except OSError:
        return 0


STARTED_WITH = modified()


def changed():
    """Return whether the configuration has changed since the start of this program."""
    return modified() != STARTED_WITH


def stamp(seconds):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(seconds))


def day_file(path):
    """Open the file of the events of a day to add lines.

    The export deletes files of this directory, so its user can also give them another content. A link or a pipe with
    the name of the file is refused: the writer can be root.
    """
    descriptor = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY, 0o666)
    if stat.S_ISREG(os.fstat(descriptor).st_mode):
        return open(descriptor, "a", encoding="utf-8")
    os.close(descriptor)
    raise OSError(errno.EINVAL, "not a regular file", path)


def log(event):
    """Write an event as one JSON line to the journal and to a file for each day.

    The file of a day stores events until it has DAY bytes. The event "events-not-stored" is its last line, and the later
    events of that day are in the journal only.
    """
    now = time.time()
    line = json.dumps({"@timestamp": stamp(now), **event})
    print(line, flush=True)
    try:
        os.makedirs(EVENTS, exist_ok=True)
        with day_file(os.path.join(EVENTS, time.strftime("%Y%m%d.jsonl", time.gmtime(now)))) as f:
            size = os.fstat(f.fileno()).st_size
            if size >= DAY:
                return
            if size + len(line) + 1 >= DAY:
                full = json.dumps({"@timestamp": stamp(now), "event": "events-not-stored", "bytes": DAY})
                print(full, flush=True)
                line += "\n" + full
            f.write(line + "\n")
            f.flush()
            os.fsync(f.fileno())
    except OSError as e:
        print(json.dumps({"event": "event-not-stored", "error": str(e)}), flush=True)


def run(command, text=None, check=True):
    """Return the output of a command, empty after a failure that the caller accepts. A command that does not end is killed."""
    try:
        r = subprocess.run(command, input=text, capture_output=True, text=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"{' '.join(command)}: no end after {TIMEOUT} seconds") from None
    if check and r.returncode:
        raise RuntimeError(f"{' '.join(command)}: {r.stderr.strip()}")
    return r.stdout if r.returncode == 0 else ""


def end(process):
    """End a program with the signal that lets it close its files, and kill it if it runs STOP seconds later."""
    if process.poll() is None:
        process.terminate()
    try:
        process.wait(timeout=STOP)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


class Messages:
    """Reads the error output of a running program in a thread: the program never waits for a reader."""

    def __init__(self, pipe):
        self.pipe, self.kept = pipe, b""
        self.thread = threading.Thread(target=self.read, daemon=True)
        self.thread.start()

    def read(self):
        while data := os.read(self.pipe.fileno(), 1 << 16):
            self.kept = (self.kept + data)[-KEPT:]

    def last(self, lines=4):
        """Return the last lines of a program that has ended."""
        self.thread.join(5)
        if not self.thread.is_alive():  # a child of the program can keep the output open
            self.pipe.close()
        return self.kept.decode("utf-8", "replace").strip().split("\n")[-lines:]


class Restarts:
    """Pause before the next start of a program that ends at once.

    The first restart has no pause. Each further run of less than RETRY seconds doubles it, from 1 second up to RETRY.
    """

    def __init__(self):
        self.started, self.quick, self.next = 0.0, 0, 0.0

    def begin(self):
        self.started = time.monotonic()

    def end(self, alone):
        """Note the end of a run. "alone" states that the program has ended without a signal of the service."""
        now = time.monotonic()
        self.quick = self.quick + 1 if alone and now - self.started < RETRY else 0
        self.next = now + (min(1 << min(self.quick - 2, 6), RETRY) if self.quick > 1 else 0)

    def due(self):
        return time.monotonic() >= self.next


def nft(text):
    """Apply rules as one transaction: all of them or none."""
    run(["nft", "-f", "-"], text)


def nft_json(*words):
    """Return the objects that nft lists. A failure raises: an empty answer would read as a kernel without entries."""
    return json.loads(run(["nft", "-j", *words]))["nftables"]


def own_addresses():
    return [a["local"] for i in json.loads(run(["ip", "-j", "-4", "addr"]) or "[]") for a in i["addr_info"]]


def gateways(interface):
    routes = json.loads(run(["ip", "-j", "-4", "route", "show", "dev", interface]) or "[]")
    return [r["gateway"] for r in routes if "gateway" in r]


def interface_of(address):
    """Interface that has this address, empty if there is none."""
    found = [i["ifname"] for i in json.loads(run(["ip", "-j", "addr"]) or "[]")
             for a in i["addr_info"] if a["local"] == address]
    return found[0] if found else ""


def read_cluster():
    """Return the experiments and pods of this sensor. The namespace of the sensor has its name."""
    return api.Cluster(os.environ["HOLOSCOPE_SENSOR"]).read()


def report(name, status):
    api.Cluster(os.environ["HOLOSCOPE_SENSOR"]).report(name, status)


def publish_sources(sources):
    """Give the list of cluster.sources() to the services of the recordings, which have no access to the cluster."""
    store.replace(SOURCES, json.dumps(sources, indent=1))


def counters(*tables):
    """Return {counter: (packets, bytes)} of these tables, or of the containment. A table that the kernel lacks has none."""
    present = {f"{t['table']['family']} {t['table']['name']}" for t in nft_json("list", "tables") if "table" in t}
    return {c["counter"]["name"]: (c["counter"]["packets"], c["counter"]["bytes"])
            for table in tables or (rules.TABLE, rules.BRIDGE) if table in present
            for c in nft_json("list", "counters", "table", *table.split()) if "counter" in c}


def refused_connections():
    """Return {(pod address, destination, protocol, port): packets} of the refused connections."""
    found = {}
    for item in nft_json("list", "set", *rules.TABLE.split(), "refused"):
        for e in item.get("set", {}).get("elem", []):
            e = e["elem"]
            source, destination, protocol, port = e["val"]["concat"]
            found[(source, destination, str(protocol), int(port))] = e["counter"]["packets"]
    return found


def forget_refused(addresses):
    """Remove the refused connections of these pods. Otherwise an agent that starts again counts them as new."""
    for key in refused_connections():
        if key[0] in addresses:
            nft(f"delete element {rules.TABLE} refused {{ {' . '.join(map(str, key))} }}\n")


def chains():
    return {c["chain"]["name"] for c in nft_json("list", "chains") if "chain" in c and c["chain"]["table"] == "holoscope"}


def number(path, default=0):
    try:
        with open(path, encoding="ascii") as f:
            return int(f.read())
    except (OSError, ValueError):
        return default


def conntrack_percent():
    used, limit = (number(f"/proc/sys/net/netfilter/nf_conntrack_{n}") for n in ("count", "max"))
    return 100 * used // limit if limit else 0


def accounting():
    return number("/proc/sys/net/netfilter/nf_conntrack_acct") == 1


def users(sensor):
    """Send ARP probes (RFC 5227) and return {address: hardware address} of the machines that answer."""
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
    s.bind((sensor.interface, 0))
    mac, found, wanted = s.getsockname()[4], {}, ranges.addresses(sensor.arp)
    for _ in range(2):
        for a in wanted:
            s.send(b"\xff" * 6 + mac + b"\x08\x06" + struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + mac + bytes(4) +
                   bytes(6) + a.packed)
            time.sleep(0.002)
        s.settimeout(0.2)
        end = time.monotonic() + 1.5
        while time.monotonic() < end:
            try:
                f = s.recv(64)
            except TimeoutError:
                continue
            if f[20:22] == b"\x00\x02" and f[22:28] != mac:
                found[ranges.ipaddress.IPv4Address(f[28:32])] = f[22:28].hex(":")
    return {a: m for a, m in sorted(found.items()) if a in set(wanted)}


def address_commands(sensor):
    """Commands for "ip -batch": routes and ARP entries of the captured addresses.

    The kernel answers ARP through proxy entries. They require a route to another interface, hence the dummy interface.
    Captured addresses are never assigned to the sensor, because its own services would answer on them.
    """
    yield f"route flush dev {DUMMY}"
    for n in sensor.captured:
        yield f"route replace {n} dev {DUMMY}"
    for a in ranges.addresses(sensor.arp):
        yield f"neigh replace proxy {a} dev {sensor.interface}"


def release_addresses(sensor):
    proxies = json.loads(run(["ip", "-j", "neigh", "show", "proxy", "dev", sensor.interface]) or "[]")
    run(["ip", "-batch", "-"], "".join(f"neigh del proxy {p['dst']} dev {sensor.interface}\n" for p in proxies))
    run(["ip", "link", "del", DUMMY], check=False)


def take_addresses(sensor):
    # Rules first: no packet for a captured address reaches the sensor without them.
    nft(rules.silence(sensor))
    release_addresses(sensor)
    run(["ip", "link", "add", DUMMY, "type", "dummy"])
    run(["ip", "link", "set", DUMMY, "up"])
    run(["sysctl", "-qw", "net.ipv4.ip_forward=1"])
    # Written as a file: the name of an interface can contain a dot, which separates the parts of a name of sysctl.
    with open(f"{NEIGHBOURS}/{sensor.interface}/proxy_delay", "w", encoding="ascii") as f:
        f.write("0\n")
    run(["ip", "-batch", "-"], "\n".join(address_commands(sensor)) + "\n")
