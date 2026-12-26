"""Requests of the controller to the export, on directories with the structure of a sensor."""
import hashlib
import io
import json
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
from holoscope import export  # noqa: E402

FOLDERS = {"packets": "capture/ready", "logs": "logs/ready", "files": "logs/files", "events-logs": "logs/events",
           "events-capture": "capture/events", "events-agent": "agent/events", "telemetry": "telemetry/ready"}


class Requests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = folder.name
        for path in FOLDERS.values():
            os.makedirs(os.path.join(self.home, path))

        class Sensor:
            capture, logs = {"directory": os.path.join(self.home, "capture")}, {"directory": os.path.join(self.home, "logs")}
        self.sensor = Sensor

    def write(self, name, data):
        kind, _, file = name.partition("/")
        with open(os.path.join(self.home, FOLDERS[kind], file), "wb") as f:
            f.write(data)

    def exists(self, name):
        kind, _, file = name.partition("/")
        return os.path.lexists(os.path.join(self.home, FOLDERS[kind], file))

    def ask(self, request):
        output = io.BytesIO()
        export.serve(request, self.sensor, os.path.join(self.home, "agent/events"), output)
        return output.getvalue()

    def test_a_confirmed_file_is_deleted(self):
        today = time.strftime("%Y%m%d.jsonl", time.gmtime())
        names = ["packets/traffic-20261220T100000Z.pcapng", "logs/web-events-20261220T100000Z.jsonl", f"files/20261220-{'a' * 64}",
                 "events-logs/20261201.jsonl", "events-capture/20261201.jsonl", "events-agent/20261201.jsonl"]
        for name in names:
            self.write(name, name.encode())
        for kind in ("events-logs", "events-capture", "events-agent"):
            self.write(f"{kind}/{today}", b"the events of this day")
        listed = [json.loads(line) for line in self.ask("list").splitlines()]
        self.assertEqual(sorted((e["name"], e["bytes"]) for e in listed), sorted((name, len(name)) for name in names))
        for name in names:
            value = hashlib.sha256(name.encode()).hexdigest()
            self.assertEqual((self.ask(f"get {name} 3"), self.ask(f"hash {name}")), (name.encode()[3:], value.encode() + b"\n"))
            with self.assertRaises(export.ExportError):
                self.ask(f"done {name} {'0' * 64}")
            self.assertTrue(self.exists(name))
            self.assertEqual((self.ask(f"done {name} {value}"), self.exists(name)), (b"confirmed\n", False), name)
        self.assertEqual(self.ask("list"), b"")
        for kind in ("events-logs", "events-capture", "events-agent"):
            with self.assertRaises(export.ExportError):
                self.ask(f"get {kind}/{today} 0")
            self.assertTrue(self.exists(f"{kind}/{today}"))

    def test_the_telemetry_has_its_own_list(self):
        names = [f"telemetry/telemetry-20261226T1000{n:02d}Z-{n:08d}.jsonl" for n in (11, 2, 1)]
        for name in names:
            self.write(name, b"{}\n")
        self.write("logs/web-events-20261220T100000Z.jsonl", b"{}\n")
        self.assertEqual([json.loads(line)["name"] for line in self.ask("list telemetry").splitlines()], sorted(names))
        self.assertEqual([json.loads(line)["name"] for line in self.ask("list").splitlines()], ["logs/web-events-20261220T100000Z.jsonl"])
        self.assertEqual(self.ask(f"done {names[0]} {hashlib.sha256(b'{}' + bytes([10])).hexdigest()}"), b"confirmed\n")
        self.assertFalse(self.exists(names[0]))
        with self.assertRaises(export.ExportError):
            self.ask("list packets")

    def test_links_and_pipes_are_not_files(self):
        secret = os.path.join(self.home, "secret")
        with open(secret, "wb") as f:
            f.write(b"secret")
        os.symlink(secret, os.path.join(self.home, "capture/ready/link"))
        os.mkfifo(os.path.join(self.home, "logs/ready/pipe"))
        os.mkdir(os.path.join(self.home, "logs/files/folder"))
        self.assertEqual(self.ask("list"), b"")
        for name in ("packets/link", "logs/pipe", "files/folder"):
            with self.assertRaises(export.ExportError):
                self.ask(f"get {name} 0")

    def test_a_file_that_becomes_a_link_or_a_pipe_after_the_list_is_refused(self):
        secret, path, real = os.path.join(self.home, "secret"), os.path.join(self.home, "capture/ready/traffic"), export.files
        self.addCleanup(setattr, export, "files", real)
        with open(secret, "wb") as f:
            f.write(b"secret")
        for replace in (lambda: os.symlink(secret, path), lambda: os.mkfifo(path)):
            def files(*arguments, replace=replace):
                found = real(*arguments)
                os.remove(path)
                replace()
                return found
            for request in ("get packets/traffic 0", "hash packets/traffic", f"done packets/traffic {hashlib.sha256(b'secret').hexdigest()}"):
                self.write("packets/traffic", b"packets")
                export.files, output = files, io.BytesIO()
                with self.assertRaises((export.ExportError, OSError)):
                    export.serve(request, self.sensor, os.path.join(self.home, "agent/events"), output)
                export.files = real
                self.assertEqual(output.getvalue(), b"")
                os.remove(path)
        with open(secret, "rb") as f:
            self.assertEqual(f.read(), b"secret")


if __name__ == "__main__":
    unittest.main()
