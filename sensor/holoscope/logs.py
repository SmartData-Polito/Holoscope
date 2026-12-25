"""Collection of what the honeypots record: container output, log files and captured files.

Each pod declares its sources, see cluster.sources(). The agent writes the list of the pods to system.SOURCES. This service
copies new lines several times a second into one file for each source and hour, logs/ready/HONEYPOT-SOURCE-TIME.jsonl,
and captured files to logs/files/DATE-SHA256. The controller fetches both, see export.py.

A honeypot may be under the control of an attacker, and all its files with it. The service
- opens regular files below the volume of the pod, and follows no link
- limits the size of a line, of a file, and the number and size of the files in an hour
- limits the events that one honeypot causes in an hour, and counts the others
- treats the content as data: a line that is not a JSON object becomes the text of one

The check of a honeypot can cause lines of its own, such as a connection from the pod itself. A pod declares them with a
regular expression for a log. The service leaves out the lines that the expression finds, and counts them in an event.

The volumes of a honeypot are small and in memory. The service releases the memory of log lines that it has stored, and
removes captured files an hour after it has stored them, or earlier when the volume is more than half full.
"""
import base64
import ctypes
import errno
import hashlib
import itertools
import json
import os
import re
import shutil
import signal
import stat
import time

from . import capture, store, system

VOLUMES = "/var/lib/kubelet/pods"
OUTPUT = "/var/log/pods"

PAUSE = 0.2       # seconds between two rounds. The volumes of a deleted pod exist for less than a second after its last line
CHUNK = 8 << 20   # bytes of one log that a round copies
LINE = 4 << 20    # longest line. A longer one is divided
LINES = 100_000   # lines of one log that a round copies, about: the other honeypots do not wait for a flood of short lines
PAGE = 4096
FREE = 1 << 20    # bytes of a log that are released at a time
QUIET = 60        # seconds without a change that complete a captured file
KEEP = 3600       # seconds that a stored file stays in the honeypot, where commands of the attacker can use it
ENTRIES = 2000    # entries of a directory that a round examines
EVENTS = 100      # events that one honeypot can cause in a period. Further ones are counted
COMPRESSED = (".gz", ".bz2", ".xz", ".zst")  # copies of logs that were stored before

FOLDER = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
FILE = os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
PLANTED = {errno.ELOOP, errno.ENOTDIR, errno.EISDIR, errno.ENXIO, errno.EINVAL}  # a link or another kind of file
RECORD = re.compile(rb"(\S+) (stdout|stderr) ([FP])\S*(?: (.*))?", re.S)  # format of the container runtime (CRI)
LIBC = ctypes.CDLL(None, use_errno=True)


def refuse(word):
    raise ValueError(word)


def entry(data, stamp, **fields):
    """Return a line as a JSON object. An object stays unchanged, all other content becomes the text of a new one.

    A carriage return at the end of an object is removed: a program that ends its lines with CR LF writes it. An object with
    another carriage return is text as well: a reader of the stored file can take it for the end of a line.
    """
    try:
        text = data.decode()
        line = data[:-1] if data[-1:] == b"\r" else data
        if text[:1] == "{" and b"\r" not in line and isinstance(json.loads(text, parse_constant=refuse), dict):
            return line
        fields["text"] = text
    except UnicodeDecodeError:
        fields["data_base64"] = base64.b64encode(data).decode()
    except (ValueError, RecursionError):
        fields["text"] = text
    return json.dumps({"@timestamp": stamp, **fields}).encode()


def utc(now):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))


def readable(name):
    """Return the name of a file for an event. Bytes that are not UTF-8 become \\xNN."""
    return os.fsencode(name).decode("utf-8", "backslashreplace")


def file_lines(data, stamp, final, skip=None):
    """Return (bytes used, entries) of a part of a log file. The last line is used when it is complete.

    skip: a function that tells whether a line is left out.
    """
    used, count = data.rfind(b"\n") + 1, data.count(b"\n")
    if count > LINES:
        used = data.rfind(b"\n", 0, len(data) * LINES // count) + 1 or data.find(b"\n") + 1
    if not used and (final or len(data) >= LINE):
        used = min(len(data), LINE)

    def entries():  # one at a time: millions of short lines would need much memory
        at = 0
        while at < used:
            end = data.find(b"\n", at, used)
            end = min(used if end < 0 else end, at + LINE)
            if end > at and not (skip and skip(data[at:end])):
                yield entry(data[at:end], stamp)
            at = end + (data[end:end + 1] == b"\n")
    return used, entries()


def output_lines(data, stamp, final, skip=None):
    """Return (bytes used, entries) of a part of the container output.

    The runtime divides long lines: all parts but the last one have the mark P. The used bytes end where no line is open.
    skip: a function that tells whether a line is left out. It receives the lines of the used bytes, without the fields
    of the runtime.
    """
    used, at, lines, complete, opened = 0, 0, [], 0, {}

    def finish(stream):
        when, parts = opened.pop(stream)
        if any(parts):
            lines.append((b"".join(parts), when, {"stream": stream}))

    while (end := data.find(b"\n", at)) >= 0:
        start, at = at, end + 1
        m = RECORD.fullmatch(data, start, end)
        if m:
            stream = m[2].decode()
            parts = opened.setdefault(stream, (m[1].decode("ascii", "replace"), []))[1]
            parts.append(m[4] or b"")
            if m[3] == b"F" or sum(map(len, parts)) >= LINE:
                finish(stream)
        else:
            lines.append((data[start:end], stamp, {}))
        if not opened:
            used, complete = at, len(lines)
    if not used and len(data) >= CHUNK or final:
        for stream in list(opened):
            finish(stream)
        if final and data[at:]:
            lines.append((data[at:], stamp, {}))
            at = len(data)
        used, complete = at, len(lines)
    return used, [entry(line, when, **fields) for line, when, fields in lines[:complete] if not (skip and skip(line))]


def output_order(name):
    """Sort key of the container output: the number of the start, then files that the kubelet has rotated."""
    m = re.fullmatch(r"(\d{1,9})\.log(\.\d{8}-\d{6})?", name)
    return m and (int(m[1]), not m[2], name)


def open_folder(path, *parts):
    """Open a directory. The parts come from a honeypot or lead into its volume: none of them can be a link."""
    folder = os.open(path, FOLDER)
    for part in parts:
        try:
            inner = os.open(part, FOLDER, dir_fd=folder)
        finally:
            os.close(folder)
        folder = inner
    return folder


def open_file(folder, name, mode=os.O_RDONLY):
    """Open a regular file of a directory, None if it does not exist. A link or another kind of file is an error."""
    try:
        descriptor = os.open(name, mode | FILE, dir_fd=folder)
    except FileNotFoundError:
        return None
    if stat.S_ISREG(os.fstat(descriptor).st_mode):
        return descriptor
    os.close(descriptor)
    raise OSError(errno.EINVAL, "not a regular file", name)


def release(descriptor, end):
    """Give back the memory of a stored part of a log. The size of the file and the position of its writer stay."""
    if LIBC.fallocate(descriptor, 3, ctypes.c_long(PAGE), ctypes.c_long(end - PAGE)):  # PUNCH_HOLE | KEEP_SIZE
        raise OSError(ctypes.get_errno(), "fallocate")


class Service:
    def __init__(self, sensor, log, sources=system.SOURCES, volumes=VOLUMES, output=OUTPUT):
        self.settings, self.limits, self.log = sensor.logs, sensor.capture, log
        self.sources, self.volumes, self.output = sources, volumes, output
        folder = self.settings["directory"]
        self.active, self.ready, self.files = (os.path.join(folder, n) for n in ("active", "ready", "files"))
        for path in (self.active, self.ready, self.files):
            os.makedirs(path, exist_ok=True)
        self.state_path, self.saved = os.path.join(folder, "state.json"), None
        self.pods, self.mode = {}, "full"
        self.current, self.dropped = {}, {}      # (honeypot, source): file, and bytes that its limit has dropped
        self.checks = {}                         # "HONEYPOT/SOURCE": lines of the check that this period has left out
        self.period, self.count, self.reported, self.told = None, {}, set(), {}
        self.changed, self.released, self.to_release = {}, {}, []
        self.held = {}                           # container output that stays open: {uid: {inode: descriptor}}
        self.recover()

    # State: positions in the logs, captured files that are stored, the length of each file in active/, and the lines
    # of the checks that are counted and not reported yet

    def recover(self):
        """Complete the files of an earlier run. Lines behind the stored length are copied again from their source."""
        try:
            with open(self.state_path, encoding="utf-8") as f:
                state = json.load(f)
        except FileNotFoundError:
            state = {}
        self.positions, self.stored = state.get("positions", {}), state.get("stored", {})
        self.checks = state.get("checks", {})
        for name in sorted(os.listdir(self.active)):
            path, length = os.path.join(self.active, name), state.get("active", {}).get(name, 0)
            if length:
                os.truncate(path, min(length, os.path.getsize(path)))
                store.move(path, self.ready, name.removesuffix(".jsonl"), ".jsonl")
            else:
                os.remove(path)  # no line of it has been confirmed, or the copy of a captured file was not complete

    def save(self):
        """Store the copied lines first and then the positions behind them."""
        for lines in self.current.values():
            lines.sync()
        text = json.dumps({"positions": self.positions, "stored": self.stored, "checks": self.checks,
                           "active": {os.path.basename(f.path): f.synced for f in self.current.values()}})
        if text != self.saved:
            store.replace(self.state_path, text)
            self.saved = text

    # Logs

    def lines_of(self, honeypot, source, now):
        key = (honeypot, source)
        if key not in self.current:
            self.current[key], self.dropped[key] = store.Lines(self.active, self.ready, f"{honeypot}-{source}", now), 0
        return self.current[key]

    def close(self, key):
        lines, dropped = self.current.pop(key), self.dropped.pop(key)
        self.log({"event": "log-file", "honeypot": key[0], "source": key[1], "file": lines.close(), "bytes": lines.bytes,
                  "lines": lines.lines, "dropped_bytes": dropped})

    def write(self, key, entries, now):
        """Store lines until the file is full. Return the bytes of the lines that are lost then, with their ends."""
        entries = iter(entries)
        for line in entries:
            lines = self.lines_of(*key, now)
            if lines.bytes + len(line) >= self.settings["file_bytes"]:
                self.tell({"event": "logs-dropped", "honeypot": key[0], "source": key[1], "reason": "file_bytes"})
                return len(line) + 1 + sum(len(lost) + 1 for lost in entries)
            lines.write(line)
        return 0

    def of_check(self, key, expression):
        """Return a function that tells whether a line comes from the check of the honeypot, and counts those lines."""
        if not expression:
            return None
        search, name = re.compile(expression.encode()).search, "/".join(key)

        def skip(line):
            if not search(line):
                return False
            self.checks[name] = self.checks.get(name, 0) + 1
            return True
        return skip

    def follow(self, pod, source, folder, names, parse, volume, now):
        """Copy the new lines of one log, from its oldest file to the current one. Return whether there is more.

        The container output stays open: the end of a file that the cluster has deleted is read as well. Open files in a
        volume would prevent the cluster from removing it.
        """
        where, key, prefix = {"honeypot": pod["honeypot"], "source": source}, (pod["honeypot"], source), f"{pod['uid']}/{source}"
        skip = self.of_check(key, pod.get("check", {}).get(source))
        positions = self.positions.setdefault(prefix, {})
        budget, present, held = CHUNK, set(), {} if volume else self.held.setdefault(pod["uid"], {})
        deleted = {inode: d for inode, d in held.items() if not os.fstat(d).st_nlink}
        for number, name in enumerate([*deleted.values(), *names], 1):
            try:
                descriptor = os.dup(name) if number <= len(deleted) else open_file(folder, name, os.O_RDWR if volume else os.O_RDONLY)
            except OSError as e:
                self.fault(pod, source, e)
                continue
            if descriptor is None:
                continue
            with open(descriptor, "rb", buffering=0) as f:
                status, final = os.fstat(descriptor), number <= len(deleted) or number < len(deleted) + len(names)
                f.seek(0)
                inode, head = str(status.st_ino), f.read(32).hex()
                if not volume and inode not in held:
                    held[inode] = os.dup(descriptor)
                present.add(inode)
                at = positions.get(inode)
                if at and status.st_size < at["offset"]:
                    self.tell({"event": "log-shortened", **where, "bytes": at["offset"] - status.st_size})
                    at = None
                if not at or not head.startswith(at["head"]):  # a new file can have the inode of a deleted one
                    at = {"offset": 0}
                at.update(head=head, size=status.st_size)
                positions[inode] = at
                while budget > 0 and at["offset"] < status.st_size:
                    if self.dropped.get(key):  # nothing more is stored before the next file
                        self.dropped[key] += status.st_size - at["offset"]
                        at["offset"] = status.st_size
                        break
                    f.seek(at["offset"])
                    data = f.read(CHUNK)
                    used, entries = parse(data, utc(now), final and at["offset"] + len(data) >= status.st_size, skip)
                    if not used:
                        break
                    lost = self.write(key, entries, now)
                    if lost:
                        self.dropped[key] += lost
                    at["offset"] += used
                    budget -= len(data)
                if volume and at["offset"] - self.released.get((prefix, inode), PAGE) >= (PAGE if final else FREE):
                    self.to_release.append((os.dup(descriptor), (prefix, inode), at["offset"]))
        for inode in deleted:
            at = positions.get(inode)
            if at and at["offset"] >= at["size"]:
                os.close(held.pop(inode))
        for inode in [i for i in positions if i not in present]:
            at = positions.pop(inode)
            self.released.pop((prefix, inode), None)
            if at["size"] > at["offset"]:
                self.tell({"event": "logs-dropped", **where, "reason": "deleted", "bytes": at["size"] - at["offset"]})
        return budget <= 0

    def release_stored(self):
        """Release the memory of the lines that save() has stored."""
        for descriptor, key, end in self.to_release:
            try:
                release(descriptor, end)
                self.released[key] = end
            finally:
                os.close(descriptor)
        self.to_release = []

    # Captured files

    def left(self, pod, source, name, reason, **fields):
        """Report once in a period, with the first file, that captured files stay in the honeypot and why."""
        if self.first(pod, source, reason):
            self.tell({"event": "captured-file-left", "honeypot": pod["honeypot"], "source": source, "name": readable(name),
                       "reason": reason, **fields})

    def crowded(self, pod, source, entries):
        """Report once in a period a directory with more entries than a round examines. Return the examined names."""
        examined = [e.name for e in itertools.islice(entries, ENTRIES)]
        if len(examined) >= ENTRIES and self.first(pod, source, "entries"):
            self.tell({"event": "source-crowded", "honeypot": pod["honeypot"], "source": source, "entries": ENTRIES})
        return examined

    def gather(self, pod, source, folder, now):
        """Store one complete file of a directory, and remove old ones. Return whether others may wait."""
        prefix, present, other = f"{pod['uid']}/{source}/", [], None
        with os.scandir(folder) as entries:
            examined = self.crowded(pod, source, entries)
        for name in examined:
            try:
                s = os.stat(name, dir_fd=folder, follow_symlinks=False)
            except FileNotFoundError:
                continue
            if stat.S_ISREG(s.st_mode) and s.st_size:
                present.append((name, [s.st_ino, s.st_size, s.st_mtime_ns]))
            elif not stat.S_ISREG(s.st_mode) and not stat.S_ISDIR(s.st_mode):
                other = other or name
        if other:  # a link, a pipe or a device
            self.fault(pod, source, OSError(errno.EINVAL, "not a regular file", other))
        tried = None  # result of the one copy of a round: a honeypot that changes its files makes every copy useless
        for name, mark in present:
            key = prefix + name
            if self.stored.get(key, {}).get("mark") == mark:
                continue
            if self.changed.get(key, (None,))[0] != mark:
                self.changed[key] = (mark, now)
            complete = re.fullmatch("[0-9a-f]{64}", name) or now - self.changed[key][1] >= QUIET or pod.get("ending")
            if complete and tried is None:
                tried = self.copy(pod, source, folder, name, mark, now)
                if tried:
                    self.stored[key] = {"mark": mark, "time": int(now)}
        # Only the names of this round are known. With ENTRIES entries or more, a file outside of them is new when it returns.
        names = {prefix + name for name, _ in present}
        for known in (self.stored, self.changed):
            for key in [k for k in known if k.startswith(prefix) and k not in names]:
                del known[key]
        self.remove(folder, prefix, dict(present), now)
        return bool(tried)

    def copy(self, pod, source, folder, name, mark, now):
        """Store one file under its SHA-256. Return whether it is stored, or None if no content was read."""
        count = self.count.setdefault(pod["honeypot"], [0, 0])
        if mark[1] > self.settings["largest_captured_file"]:
            return self.left(pod, source, name, "largest_captured_file", bytes=mark[1])
        for reason, reached in (("captured_files", count[0] >= self.settings["captured_files"]),
                                ("captured_bytes", count[1] + mark[1] > self.settings["captured_bytes"]),
                                ("disk", self.mode != "full")):
            if reached:
                return self.left(pod, source, name, reason)
        descriptor = open_file(folder, name)
        if descriptor is None:
            return None
        partial, digest, size = os.path.join(self.active, "captured"), hashlib.sha256(), 0
        with open(descriptor, "rb", buffering=0) as f, open(partial, "wb") as out:
            while size <= mark[1] and (data := f.read(1 << 20)):
                out.write(data)
                digest.update(data)
                size += len(data)
            s = os.fstat(descriptor)
            if [s.st_ino, s.st_size, s.st_mtime_ns] != mark or size != mark[1]:
                self.left(pod, source, name, "changing")
                return False
            out.flush()
            os.fsync(out.fileno())
        value = digest.hexdigest()
        os.replace(partial, os.path.join(self.files, f"{time.strftime('%Y%m%d', time.gmtime(now))}-{value}"))
        store.sync(self.files)
        count[0], count[1] = count[0] + 1, count[1] + size
        self.log({"event": "captured-file", "honeypot": pod["honeypot"], "source": source, "name": readable(name), "bytes": size,
                  "sha256": value, "modified": utc(min(max(mark[2] // 10**9, 0), 1 << 34))})
        return True

    def remove(self, folder, prefix, present, now):
        """Remove stored files that are old, and the oldest ones while the volume is more than half full."""
        for key in sorted((k for k in self.stored if k.startswith(prefix)), key=lambda k: self.stored[k]["time"]):
            volume, name = os.fstatvfs(folder), key.removeprefix(prefix)
            if now - self.stored[key]["time"] < KEEP and 2 * volume.f_bavail >= volume.f_blocks:
                break
            if present.get(name) == self.stored[key]["mark"]:
                os.unlink(name, dir_fd=folder)
            del self.stored[key]

    # Rounds

    def load_pods(self):
        """Read the list of the agent. The files of a deleted pod can exist for some seconds after it has left the list.

        What a pod leaves unread when its volumes disappear is an event for each log.
        """
        try:
            with open(self.sources, encoding="utf-8") as f:
                listed = {p["uid"]: p for p in json.load(f)}
        except FileNotFoundError:
            listed = {}
        ended = {uid: {**p, "ending": True} for uid, p in self.pods.items()
                 if uid not in listed and (os.path.isdir(self.output_folder(p)) or self.held.get(uid))}
        former, self.pods = self.pods, {**ended, **listed}
        self.let_go([uid for uid in self.held if uid not in self.pods])
        gone = {uid for uid in {k.split("/")[0] for known in (self.positions, self.stored, self.changed) for k in known}
                if self.gone(uid)}
        for key in [k for k in self.positions if k.split("/")[0] in gone]:
            uid, _, source = key.partition("/")
            unread = sum(max(at["size"] - at["offset"], 0) for at in self.positions[key].values())
            if unread:
                self.tell({"event": "logs-dropped", "honeypot": former.get(uid, {}).get("honeypot", ""), "source": source,
                           "reason": "pod_gone", "bytes": unread})
        for known in (self.positions, self.stored, self.changed):
            for key in [k for k in known if k.split("/")[0] in gone]:
                del known[key]
        self.released = {k: end for k, end in self.released.items() if k[0] in self.positions}

    def let_go(self, uids):
        for uid in uids:
            for descriptor in self.held.pop(uid).values():
                os.close(descriptor)

    def gone(self, uid):
        return uid not in self.pods and not os.path.isdir(os.path.join(self.volumes, uid))

    def output_folder(self, pod):
        return os.path.join(self.output, f"{pod['namespace']}_{pod['pod']}_{pod['uid']}", pod["container"])

    def volume_folder(self, pod, source, parts):
        return open_folder(os.path.join(self.volumes, pod["uid"], "volumes/kubernetes.io~empty-dir", source["volume"]), *parts)

    def pod_round(self, pod, kind, now):
        """Copy what is new in the logs or in the captured files of one pod. Return whether there is more.

        A source that does not exist yet, or any more, is no fault.
        """
        more = False

        def attempt(source, path, function):
            nonlocal more
            try:
                folder = path()
            except FileNotFoundError:
                return
            except OSError as e:
                return self.fault(pod, source, e)
            try:
                more = function(folder) or more
            except OSError as e:
                self.fault(pod, source, e)
            finally:
                os.close(folder)

        def output(folder):
            with os.scandir(folder) as entries:
                names = sorted(filter(output_order, self.crowded(pod, pod["output"], entries)), key=output_order)
            return self.follow(pod, pod["output"], folder, names, output_lines, False, now)

        def log(name, base):
            def function(folder):
                with os.scandir(folder) as entries:  # a honeypot renames its log to BASE.SUFFIX and begins a new one
                    old = [n for n in self.crowded(pod, name, entries) if n.startswith(base + ".") and not n.endswith(COMPRESSED)]
                old.sort(key=lambda n: (os.stat(n, dir_fd=folder, follow_symlinks=False).st_mtime_ns, n))
                return self.follow(pod, name, folder, [*old, base], file_lines, True, now)
            return function

        if kind == "files":
            for name, source in pod["files"].items():
                attempt(name, lambda s=source: self.volume_folder(pod, s, s["path"]), lambda f, n=name: self.gather(pod, n, f, now))
            return more
        for name, source in pod["logs"].items():
            *parts, base = source["path"]
            attempt(name, lambda s=source, p=parts: self.volume_folder(pod, s, p), log(name, base))
        if os.path.isdir(self.output_folder(pod)):
            attempt(pod["output"], lambda: open_folder(self.output_folder(pod)), output)
        elif self.held.get(pod["uid"]):
            rest = self.follow(pod, pod["output"], None, [], output_lines, False, now)
            if not rest:
                self.let_go([pod["uid"]])
            more = rest or more
        return more

    def fault(self, pod, source, error):
        """Report once in a period each kind of error of a source. Those that a honeypot causes on purpose have their own event."""
        if self.first(pod, source, error.errno):
            self.tell({"event": "source-refused" if error.errno in PLANTED else "logs-error", "honeypot": pod["honeypot"],
                       "source": source, "error": f"{type(error).__name__}: {error}"})

    def first(self, pod, source, kind):
        """Return whether a period has had no event of this kind for this source. No part of the key comes from a honeypot."""
        key = (pod["uid"], source, kind)
        if key in self.reported:
            return False
        self.reported.add(key)
        return True

    def tell(self, event):
        """Write an event that a honeypot can cause. Above EVENTS of them in a period, the events of a honeypot are counted."""
        count = self.told[event["honeypot"]] = self.told.get(event["honeypot"], 0) + 1
        if count <= EVENTS:
            self.log(event)

    def summarize(self):
        """Write the lines of the checks and the number of events that tell() has left out, and begin to count again."""
        for name, count in sorted(self.checks.items()):
            honeypot, _, source = name.partition("/")
            self.log({"event": "check-lines", "honeypot": honeypot, "source": source, "lines": count})
        for honeypot, count in self.told.items():
            if count > EVENTS:
                self.log({"event": "events-suppressed", "honeypot": honeypot, "events": count - EVENTS})
        self.told, self.checks = {}, {}

    def free_percent(self):
        usage = shutil.disk_usage(self.active)
        return 100 * usage.free // usage.total

    def round(self, now):
        """Return whether a log has more lines than one round copies."""
        mode = capture.mode(self.limits, self.free_percent(), self.mode)
        if mode != self.mode:
            self.log({"event": f"logs-{mode}", "free_percent": self.free_percent()})
            self.mode = mode
        period = int(now) // self.settings["seconds"]
        if period != self.period:
            self.summarize()
            self.period, self.count, self.reported = period, {}, set()
        for key in [k for k, lines in self.current.items() if lines.ends(now, self.settings["seconds"])]:
            self.close(key)
        self.load_pods()
        if mode == "paused":
            self.let_go(list(self.held))  # an open file occupies the disk after its deletion
            more = False
        else:  # the logs of all pods first: those of a deleted pod exist for a short time
            more = any([self.pod_round(pod, kind, now) for kind in ("logs", "files") for pod in self.pods.values()])
        self.save()
        self.release_stored()
        return more

    def stop(self):
        for key in list(self.current):
            self.close(key)
        self.summarize()
        self.save()

    def run(self):
        stopping = []
        signal.signal(signal.SIGTERM, lambda *_: stopping.append(True))
        os.umask(0o027)  # the export belongs to the group
        former = system.silence()  # time since the last round of the former run in this pod
        self.log({"event": "logs-service", **self.settings, **({} if former is None else {"silent": former})})
        system.alive()
        while not stopping and not system.changed():  # the kubelet starts the service again, with the new configuration
            more = self.round(time.time())
            system.alive()
            if not more:
                time.sleep(PAUSE)
        self.round(time.time())
        self.stop()
