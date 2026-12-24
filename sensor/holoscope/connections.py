"""Connections of the honeypots, from the connection tracking of the kernel.

A honeypot sees the address of its pod and its own port. This recording has the captured address and port of each new
connection. The address and port of the client, and the time, lead to the lines in the log of the honeypot.
"""
import fcntl
import json
import os
import re
import subprocess
import time

from . import ranges, store, system

COMMAND = ["conntrack", "--event", "--event-mask", "NEW", "--family", "ipv4", "--output", "timestamp",
           "--buffer-size", "8388608"]
# Both directions of a connection: the packet as it arrived, and the expected answer.
FIELDS = r"src=([\d.]+) dst=([\d.]+) sport=(\d+) dport=(\d+)"
NEW = re.compile(rf"\[(\d+)\.(\d+)\]\s+\[NEW\] (\w+) .*?{FIELDS} .*?{FIELDS}")


class Recording:
    """Runs conntrack and writes one line for each connection to connections-TIME.jsonl.

    The messages of conntrack arrive with the connections, in one pipe that every round empties.
    """

    def __init__(self, sensor, log, sources):
        self.sensor, self.log, self.sources = sensor, log, sources
        self.active, self.ready = (os.path.join(sensor.capture["directory"], n) for n in ("active/connections", "ready"))
        os.makedirs(self.active, exist_ok=True)
        self.process = self.lines = self.read_at = self.unread = None
        self.rest, self.messages, self.names, self.restarts = b"", [], {}, system.Restarts()

    def recover(self):
        """Move the file of an earlier run, without a last line that is not complete."""
        for name in sorted(os.listdir(self.active)):
            path = os.path.join(self.active, name)
            with open(path, "r+b") as f:
                f.seek(max(0, os.path.getsize(path) - 65536))
                start, tail = f.tell(), f.read()
                f.truncate(start + tail.rfind(b"\n") + 1)
            store.move(path, self.ready, name.removesuffix(".jsonl"), ".jsonl")

    def start(self):
        self.process = subprocess.Popen(COMMAND, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.rest, self.messages = b"", []
        os.set_blocking(self.process.stdout.fileno(), False)
        fcntl.fcntl(self.process.stdout, fcntl.F_SETPIPE_SZ, 1 << 20)
        self.restarts.begin()
        self.log({"event": "capture-start", "recording": "connections", "command": " ".join(COMMAND)})

    def read_names(self):
        """Read {address of a pod: name of the honeypot} from the list of the agent.

        A list that cannot be read is one event, and the names of the last list stay. A file that cannot be opened is
        read again in the next round, and one with another content than a list when it changes.
        """
        try:
            changed, error = os.stat(self.sources).st_mtime_ns, None
            if changed != self.read_at:
                with open(self.sources, encoding="utf-8") as f:
                    text = f.read()
                self.read_at = changed
                self.names = {p["address"]: p["honeypot"] for p in json.loads(text)}
        except FileNotFoundError:
            return
        except (OSError, ValueError, TypeError, LookupError, RecursionError) as e:
            error = f"{type(e).__name__}: {e}"
            if error != self.unread:
                self.log({"event": "sources-unreadable", "error": error})
        self.unread = error

    def describe(self, line):
        """Return the event of a connection to or from a honeypot, None for all others."""
        m = NEW.match(line)
        if not m:
            return None
        seconds, fraction, protocol, source, destination, source_port, port, peer, back, peer_port, back_port = m.groups()
        event = {"@timestamp": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(int(seconds))) + f".{fraction}Z",
                 "event": "connection", "protocol": protocol}
        if ranges.contains(self.sensor.captured, destination):
            return {**event, "direction": "in", "honeypot": self.names.get(peer, ""),
                    "source_ip": source, "source_port": int(source_port), "captured_ip": destination, "captured_port": int(port),
                    "honeypot_ip": peer, "honeypot_port": int(peer_port)}
        if ranges.contains(self.sensor.captured, back):  # a connection of a honeypot leaves from a captured address
            return {**event, "direction": "out", "honeypot": self.names.get(source, ""),
                    "honeypot_ip": source, "honeypot_port": int(source_port), "captured_ip": back, "captured_port": int(back_port),
                    "destination_ip": destination, "destination_port": int(port)}
        return None

    def read(self):
        """Yield the lines that conntrack has written since the last round."""
        while True:
            try:
                data = os.read(self.process.stdout.fileno(), 1 << 20)
            except BlockingIOError:
                return
            if not data:
                return
            *lines, self.rest = (self.rest + data).split(b"\n")
            yield from (line.decode("ascii", "replace") for line in lines)

    def copy(self, now):
        """Store the new connections."""
        self.read_names()
        for line in self.read():
            event = self.describe(line)
            if event:
                self.lines = self.lines or store.Lines(self.active, self.ready, "connections", now)
                self.lines.write(json.dumps(event).encode())
            elif "[NEW]" not in line and line.strip():
                self.messages = [*self.messages[-3:], line.strip()]
                if "ENOBUFS" in line:  # more connections than conntrack can read
                    self.log({"event": "connections-lost", "message": line.strip()})
        if self.lines:
            self.lines.sync()

    def step(self, now):
        """One round. A program that has ended starts again in a later one, see system.Restarts."""
        if not self.process:
            if not self.restarts.due():
                return
            self.start()
        self.copy(now)
        limits = self.sensor.capture
        if self.lines and (self.lines.ends(now, limits["seconds"]) or self.lines.bytes >= limits["file_bytes"]):
            self.close()
        if self.process.poll() is not None:
            self.stop(now)

    def close(self):
        if self.lines:
            lines, self.lines = self.lines, None
            self.log({"event": "capture-file", "recording": "connections", "file": lines.close(), "bytes": lines.bytes,
                      "connections": lines.lines})

    def stop(self, now):
        if not self.process:
            return
        alone = self.process.poll() is not None
        system.end(self.process)
        self.copy(now)  # what is left in the pipe
        self.process.stdout.close()
        self.close()
        self.log({"event": "capture-stop", "recording": "connections", "code": self.process.returncode, "messages": self.messages})
        self.restarts.end(alone)
        self.process = None
