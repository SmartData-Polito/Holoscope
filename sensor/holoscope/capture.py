"""Packet capture, and its comparison with the counters of the kernel.

Three recordings:
  traffic   all packets of the captured addresses on the capture interface, including those that a rule drops later
  dropped   packets that the containment has dropped, with the name of the rule as prefix (link type NFLOG), including
            those that a honeypot tried to send
  connections   new connections of the honeypots with their captured address, see connections.py
The filter of "traffic" selects the captured addresses and excludes the addresses of the sensor and the controller. The
administration, the control network, software updates and DNS queries of the sensor use other addresses.

Counters in the kernel see every frame of the interface. After each file an event compares them with the stored packets
and contains the number of excluded packets.
"""
import collections
import ipaddress
import mmap
import os
import re
import shutil
import signal
import struct
import subprocess
import time

from . import connections, rules, store, system

TABLE = "netdev holoscope_count"
MARGIN = 5      # percent of the disk that must be free above a limit before the capture returns to the better mode
REPORT = 300    # seconds between two accounts while nothing is stored
STALLED = 120   # seconds, beyond two periods without a change of its files, after which the packet recorder starts again


def excluded(sensor):
    """Return (addresses of the controller, addresses of the sensor), which the capture excludes."""
    control = sorted({sensor.control["controller"], sensor.control["endpoint"]}) if sensor.control else []
    return control, sorted(set(sensor.own) - set(control))


def expression(sensor):
    """Return the filter of the recording "traffic"."""
    unwanted = [f"host {a}" for group in excluded(sensor) for a in group]
    wanted = " or ".join(f"net {n}" for n in sensor.captured)
    return f"ip and ({wanted})" + (f" and not ({' or '.join(unwanted)})" if unwanted else "")


def counting(sensor):
    """Return the rules that count all frames of the capture interface. Every frame belongs to one category."""
    control, own = excluded(sensor)
    lines = [f"  counter {name}_{direction} {{ }}" for name in ("control", "sensor", "captured", "ipv6", "arp", "other")
             for direction in ("in", "out")]
    for direction in ("in", "out"):
        body = []
        for name, addresses in (("control", control), ("sensor", own), ("captured", sensor.captured)):
            if addresses:
                items = f"{{ {', '.join(map(str, addresses))} }}"
                # Packets of the captured addresses are divided by address, as in the summary of a file.
                sides = ("out", "in") if name == "captured" else (direction, direction)
                body += [f"    ip {end} {items} counter name {name}_{side} accept" for end, side in zip(("saddr", "daddr"), sides)]
        body += [f"    meta protocol ip6 counter name ipv6_{direction} accept",
                 f"    meta protocol arp counter name arp_{direction} accept",
                 f"    counter name other_{direction}"]
        hook = "ingress" if direction == "in" else "egress"
        lines += [f"  chain {direction} {{",
                  f'    type filter hook {hook} device "{sensor.interface}" priority 0; policy accept;', *body, "  }"]
    return "\n".join([f"table {TABLE}", f"delete table {TABLE}", f"table {TABLE} {{", *lines, "}", ""])


def mode(settings, free_percent, current=None):
    """Return how to store now: "full", "reduced" (first bytes of each packet) or "paused".

    A better mode than the current one needs some space above the limit: each change interrupts the recording.
    """
    margin = {"paused": (MARGIN, MARGIN), "reduced": (0, MARGIN)}.get(current, (0, 0))
    if free_percent < settings["paused_below_percent"] + margin[0]:
        return "paused"
    return "reduced" if free_percent < settings["reduced_below_percent"] + margin[1] else "full"


def units(block):
    """Return the time units per second that a pcapng interface description declares."""
    at = 16
    while at + 5 <= len(block):
        code, length = struct.unpack_from("<HH", block, at)
        if code == 9:  # if_tsresol
            return 2 ** (block[at + 4] & 127) if block[at + 4] & 128 else 10 ** block[at + 4]
        if code == 0:
            break
        at += 4 + (length + 3 & ~3)
    return 10 ** 6


def packets(data, rest=None):
    """Yield (seconds, packet) of a capture file, pcap or pcapng, little endian.

    The reading stops at a truncated end and at zeros: both are usual after a power failure. The list "rest" receives
    the number of bytes behind the last complete packet.
    """
    at = 0
    if data[:4] == b"\x0a\x0d\x0d\x0a":
        interfaces = []
        while at + 12 <= len(data):
            kind, length = struct.unpack_from("<II", data, at)
            if length < (32 if kind == 6 else 12) or at + length > len(data):
                break
            if kind == 1:
                interfaces.append(units(data[at:at + length - 4]))
            if kind == 6:
                interface, high, low, size = struct.unpack_from("<IIII", data, at + 8)
                yield (high << 32 | low) / interfaces[interface], data[at + 28:at + 28 + min(size, 64)]
            at += length
    elif data[:4] == b"\xd4\xc3\xb2\xa1":
        at = 24
        while at + 16 <= len(data):
            seconds, fraction, size = struct.unpack_from("<III", data, at)
            if not seconds or at + 16 + size > len(data):
                break
            yield seconds + fraction / 1e6, data[at + 16:at + 16 + min(size, 256)]
            at += 16 + size
    elif data:
        raise ValueError("neither pcap nor pcapng")
    if rest is not None:
        rest.append(max(len(data) - at, 0))


def reason(packet):
    """Return the prefix of a packet with the link type NFLOG."""
    at = 4
    while at + 4 <= len(packet):
        length, kind = struct.unpack_from("<HH", packet, at)
        if kind == 10:
            return packet[at + 4:at + length].rstrip(b"\0").decode("ascii", "replace")
        at += max(length + 3 & ~3, 4)
    return "unknown"


class Recording:
    """Runs one recording program and moves its finished files from active/NAME/ to ready/."""

    def __init__(self, name, command, directory, log, summary):
        self.name, self.command, self.log, self.summary = name, command, log, summary
        self.active = os.path.join(directory, "active", name)
        self.ready = os.path.join(directory, "ready")
        self.process, self.messages, self.since, self.restarts = None, None, 0, system.Restarts()
        for folder in (self.active, self.ready):
            os.makedirs(folder, exist_ok=True)

    def finish(self, path):
        """Move a finished file. The new name has the time of the first packet, or of the file if there is none.

        A damaged file is moved and reported as well. It must not stop the recording. The event has "truncated", the bytes
        behind the last complete packet, when the file ends early, and "unreadable", the error, when its content is damaged.
        """
        size, rest = os.path.getsize(path), []
        begin = time.strftime(store.STAMP, time.gmtime(os.path.getmtime(path)))
        try:
            with open(path, "rb") as f:
                summary = self.summary(packets(mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) if size else b"", rest))
            first = summary.pop("begin")
            if first:
                begin = time.strftime(store.STAMP, time.gmtime(first))
            if rest[0]:
                summary["truncated"] = rest[0]
        except (ArithmeticError, LookupError, OSError, ValueError, struct.error) as e:
            summary = {"unreadable": f"{type(e).__name__}: {e}"}
        name = store.move(path, self.ready, f"{self.name}-{begin}", os.path.splitext(path)[1])
        self.log({"event": "capture-file", "recording": self.name, "file": name, "bytes": size, **summary})

    def order(self, name):
        """Sort key of a file: the sequence number that dumpcap puts in a name, and the time of the last change without one."""
        m = re.fullmatch(r".*?_(\d+)(_\d+)?\.\w+", name)
        return (int(m[1]), 0, name) if m else (0, os.stat(os.path.join(self.active, name)).st_mtime_ns, name)

    def finished(self):
        """Names of the finished files: all but the most recent one while the program runs."""
        names = sorted(os.listdir(self.active), key=self.order)
        return names[:-1] if self.process else names

    def collect(self):
        for name in self.finished():
            self.finish(os.path.join(self.active, name))
            system.alive()  # a start can find many files of a former run

    def start(self, how):
        self.collect()  # files of a program that ended without notice, for example by a power failure
        command = self.command(how, self.active)
        self.process = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        self.messages, self.since = system.Messages(self.process.stderr), time.time()
        self.restarts.begin()
        end = time.monotonic() + 5
        while not os.listdir(self.active) and self.process.poll() is None and time.monotonic() < end:
            time.sleep(0.02)
        self.log({"event": "capture-start", "recording": self.name, "mode": how, "command": " ".join(command)})

    def ended(self):
        return self.process is not None and self.process.poll() is not None

    def due(self):
        """Return whether the program can start: one that has ended at once waits, see system.Restarts."""
        return not self.process and self.restarts.due()

    def idle(self, now):
        """Return the seconds since the running program has changed a file, or since its start if it has no file."""
        if not self.process or self.ended():
            return 0
        return now - max((os.stat(os.path.join(self.active, n)).st_mtime for n in os.listdir(self.active)), default=self.since)

    def stop(self):
        if not self.process:
            return
        alone = self.ended()
        system.end(self.process)
        self.log({"event": "capture-stop", "recording": self.name, "code": self.process.returncode,
                  "messages": self.messages.last()})
        self.restarts.end(alone)
        self.process = None
        self.collect()


class Service:
    """The recordings, the mode that the free space allows, and the account."""

    def __init__(self, sensor, log, nft=None, counters=None, sources=system.SOURCES):
        self.sensor, self.log, self.nft, self.counters = sensor, log, nft, counters
        self.mode, self.since, self.reported = None, time.time(), 0
        self.stored = collections.Counter()
        self.addresses = {int(a) for n in sensor.captured for a in n} if sum(n.num_addresses for n in sensor.captured) < 1 << 20 \
            else None
        folder = sensor.capture["directory"]
        self.traffic = Recording("traffic", self.traffic_command, folder, log, self.traffic_summary)
        self.dropped = Recording("dropped", self.dropped_command, folder, log, self.dropped_summary)
        self.connections = connections.Recording(sensor, log, sources)

    def traffic_command(self, how, folder):
        s = self.sensor.capture
        cut = ["-s", str(s["reduced_packet_bytes"])] if how == "reduced" else []
        return ["dumpcap", "-q", "-i", self.sensor.interface, "-f", expression(self.sensor), *cut, "-B", "32",
                "-b", f"duration:{s['seconds']}", "-b", f"filesize:{max(s['file_bytes'] // 1000, 1)}",
                "-w", os.path.join(folder, "traffic.pcapng")]

    def dropped_command(self, _how, folder):
        # dumpcap loses packets of a log group without a message.
        return ["tcpdump", "-i", f"nflog:{rules.LOG_GROUP}", "-U", "-n", "-G", str(self.sensor.capture["seconds"]),
                "-w", os.path.join(folder, "dropped-%Y%m%d%H%M%S.pcap")]

    def is_captured(self, address):
        if self.addresses is not None:
            return address in self.addresses
        a = ipaddress.ip_address(address)
        return any(a in n for n in self.sensor.captured)

    def traffic_summary(self, found):
        count, begin, end = collections.Counter(), None, None
        for seconds, p in found:
            begin = seconds if begin is None else begin
            end = seconds
            count["out" if self.is_captured(int.from_bytes(p[26:30], "big")) else "in"] += 1
        self.stored.update(count)
        return {"begin": begin, "end": end, "packets_in": count["in"], "packets_out": count["out"]}

    @staticmethod
    def dropped_summary(found):
        reasons, begin, end = collections.Counter(), None, None
        for seconds, p in found:
            begin = seconds if begin is None else begin
            end = seconds
            reasons[reason(p)] += 1
        return {"begin": begin, "end": end, "packets": sum(reasons.values()), "rules": dict(reasons)}

    def account(self, seen, now, former=False):
        """Report what the interface has seen and what was stored since the start of the service.

        "missing_in" counts packets to captured addresses that are not in a file, for example during an interruption. It
        is exact after a stop. While the program runs it can contain packets of the current file. Sent packets are not
        compared: the counters see them before the kernel divides large ones.

        The account of a former run has the counters that a start has found, and the packets of the files that this run
        has left in active/. Its files in ready/ are in its own accounts, so this account has no "missing_in".
        """
        self.reported = now
        received = seen.get("captured_in", (0, 0))[0]
        left_out = {name: {"packets": n, "bytes": size} for name, (n, size) in sorted(seen.items())
                    if not name.startswith("captured") and n}
        run = {"former": True} if former else {"since": int(self.since), "mode": self.mode, "missing_in": received - self.stored["in"]}
        self.log({"event": "capture-account", **run, "received": received, "stored": self.stored["in"],
                  "sent": seen.get("captured_out", (0, 0))[0], "stored_out": self.stored["out"], "left_out": left_out})

    def free_percent(self):
        usage = shutil.disk_usage(self.sensor.capture["directory"])
        return 100 * usage.free // usage.total

    def step(self, now):
        """One round: move finished files, change the mode if necessary, restart a program that has ended or stalled.

        dumpcap begins a file in every period, also without packets. One that changes no file for two periods has stalled.
        """
        seen = None
        if self.traffic.finished():
            seen = self.counters()  # first, because reading a large file takes seconds
            self.traffic.collect()
        self.dropped.collect()
        how = mode(self.sensor.capture, self.free_percent(), self.mode)
        idle = self.traffic.idle(now)
        stalled = idle > 2 * self.sensor.capture["seconds"] + STALLED
        if stalled:
            self.log({"event": "capture-stalled", "recording": "traffic", "seconds": int(idle)})
        changed = how != self.mode or self.traffic.ended() or stalled
        if changed:
            self.traffic.stop()
            self.mode = how
            if how == "paused":
                self.log({"event": "capture-paused", "free_percent": self.free_percent()})
        if how != "paused" and self.traffic.due():
            self.traffic.start(how)
            changed = True
        if changed:
            seen = self.counters()
        if how == "paused":
            self.connections.stop(now)
            self.dropped.stop()
        else:
            if self.dropped.ended():
                self.dropped.stop()
            if self.dropped.due():
                self.dropped.start(how)
            self.connections.step(now)
        if seen is not None or (how == "paused" and now - self.reported >= REPORT):
            self.account(seen or self.counters(), now)

    def stop(self):
        self.traffic.stop()
        self.account(self.counters(), time.time())
        self.dropped.stop()
        self.connections.stop(time.time())

    def recover(self):
        """Store what a former run has left: its files, and its counters before the table that counts is created again."""
        self.traffic.collect()
        self.dropped.collect()
        self.connections.recover()
        found = self.counters()
        if any(count for count, _ in found.values()):
            self.account(found, time.time(), former=True)
        self.stored.clear()
        self.nft(counting(self.sensor))

    def run(self):
        stopping = []
        signal.signal(signal.SIGTERM, lambda *_: stopping.append(True))
        self.recover()
        self.log({"event": "capture-service", "filter": expression(self.sensor), **self.sensor.capture})
        while not stopping:
            self.step(time.time())
            system.alive()
            time.sleep(1)
        self.stop()
