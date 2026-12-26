"""Hands finished recordings, logs, captured files and the telemetry to the controller, which fetches them over the control network.

SSH runs this for the key of the controller, whatever command the controller sends (see roles/recording). It can:
  list              one JSON line for each finished file except the telemetry: name and bytes
  list telemetry    the same for the files of the telemetry, the oldest first
  get NAME OFFSET   the content from this byte on
  hash NAME         the SHA-256 of the content
  done NAME SHA256  confirm that the controller has stored this content. The file is then deleted
The events of the current day are in a file that still grows. It is offered on the next day.
"""
import hashlib
import json
import os
import re
import shlex
import shutil
import stat
import time


class ExportError(Exception):
    pass


def files(sensor, events, now):
    """Return {name: (path, bytes)} of the regular files that do not change any more."""
    capture, logs = sensor.capture["directory"], sensor.logs["directory"]
    today = time.strftime("%Y%m%d.jsonl", time.gmtime(now))
    result = {}
    for kind, folder, finished in (("telemetry", os.path.join(os.path.dirname(capture), "telemetry", "ready"), lambda n: True),
                                   ("packets", os.path.join(capture, "ready"), lambda n: True),
                                   ("logs", os.path.join(logs, "ready"), lambda n: True),
                                   ("files", os.path.join(logs, "files"), lambda n: True),
                                   ("events-logs", os.path.join(logs, "events"), lambda n: n < today),
                                   ("events-capture", os.path.join(capture, "events"), lambda n: n < today),
                                   ("events-agent", events, lambda n: n < today)):
        for name in sorted(os.listdir(folder)) if os.path.isdir(folder) else []:
            path = os.path.join(folder, name)
            try:
                status = os.lstat(path)
            except FileNotFoundError:
                continue
            if finished(name) and stat.S_ISREG(status.st_mode):
                result[f"{kind}/{name}"] = (path, status.st_size)
    return result


def content(path):
    """Open a listed file. A link or another kind of file that has taken its name since is refused."""
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY)
    if stat.S_ISREG(os.fstat(descriptor).st_mode):
        return open(descriptor, "rb")
    os.close(descriptor)
    raise ExportError("not a regular file")


def serve(request, sensor, events, output, now=None):
    """Answer one request. A valid name is one of the listed recordings."""
    words = shlex.split(request)
    present = files(sensor, events, time.time() if now is None else now)
    if words in (["list"], ["list", "telemetry"]):
        for name, (_, size) in present.items():
            if name.startswith("telemetry/") == (len(words) == 2):
                output.write(json.dumps({"name": name, "bytes": size}).encode() + b"\n")
        return
    if not words or {"get": 3, "hash": 2, "done": 3}.get(words[0]) != len(words):
        raise ExportError("unknown request")
    if words[1] not in present:
        raise ExportError(f"no finished file {words[1]!r}")
    path = present[words[1]][0]
    with content(path) as f:
        if words[0] == "get":
            if not re.fullmatch(r"\d{1,15}", words[2]):
                raise ExportError("the offset is not a number")
            f.seek(int(words[2]))
            shutil.copyfileobj(f, output, 1 << 20)
            return
        value = hashlib.file_digest(f, "sha256").hexdigest()
    if words[0] == "hash":
        output.write(value.encode() + b"\n")
        return
    if value != words[2]:
        raise ExportError("the content is different")
    os.remove(path)
    output.write(b"confirmed\n")
