"""Collection of logs and captured files from directories with the structure of the kubelet and the container runtime."""
import base64
import hashlib
import json
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
from holoscope import alive, config, logs, system  # noqa: E402

HOUR = 1_797_789_600  # 2026-12-20T18:00:00Z
STAMP = "2026-12-20T18:00:00.000000001Z"


def record(text, stream="stdout", tag="F"):
    return f"{STAMP} {stream} {tag} ".encode() + (text if isinstance(text, bytes) else text.encode()) + b"\n"


class Lines(unittest.TestCase):
    def test_objects_stay_unchanged_and_other_content_becomes_text(self):
        for line in (b'{"a": 1}', b'{"a":"\\u0000\\n\\r", "b" : 1e5}', '{"a": "é"}'.encode(), b"{}"):
            self.assertEqual(logs.entry(line, "T"), line)
            self.assertEqual(logs.entry(line + b"\r", "T"), line, "lines that end with CR LF")
        for line in (b"text", b'{"a": 1', b'{"a": NaN}', b"[1]", b"1", b'{"a": 1} x', b'{"a":' + b"[" * 100_000, b'{"a":' * 100_000,
                     b'{"a": ' + b"9" * 5000 + b"}", b'{"a": 1}\r\r', b'{"a":\r1}', b'\r{"a": 1}', b"text\r"):
            self.assertEqual(json.loads(logs.entry(line, "T", stream="stderr")), {"@timestamp": "T", "stream": "stderr", "text": line.decode()})
        self.assertEqual(json.loads(logs.entry(b"\xff\x00", "T")), {"@timestamp": "T", "data_base64": base64.b64encode(b"\xff\x00").decode()})

    def test_only_complete_lines_of_a_file_are_used(self):
        def lines(data, final=False):
            used, entries = logs.file_lines(data, "T", final)
            return used, list(entries)
        self.assertEqual(lines(b'{"a":1}\n\n{"b":2}\n{"c"'), (17, [b'{"a":1}', b'{"b":2}']))
        self.assertEqual(lines(b'{"c"'), (0, []))
        self.assertEqual(lines(b'{"c"', True)[0], 4)
        long = b"x" * (2 * logs.LINE + 5) + b"\n{}\n"
        used, found = lines(long)
        self.assertEqual((used, [len(json.loads(e).get("text", "")) for e in found]), (len(long), [logs.LINE, logs.LINE, 5, 0]))
        self.assertEqual(lines(b"x" * (logs.LINE + 5))[0], logs.LINE)

    def test_a_flood_of_short_lines_is_copied_in_parts(self):
        for data in (b"1\n" * 1_000_000, b"x" * 1_000_000 + b"\n" * 1_000_000):
            at = rounds = 0
            while at < len(data):
                used, entries = logs.file_lines(data[at:], "T", False)
                self.assertGreater(used, 0)
                at, rounds = at + used, rounds + 1
            self.assertGreater(rounds, 2)

    def test_container_output(self):
        data = record('{"a":1}') + record("oops", "stderr") + record('{"b":', tag="P") + record("warning", "stderr") + record('"c"}')
        used, found = logs.output_lines(data, "T", False)
        self.assertEqual(used, len(data))
        self.assertEqual([found[0], found[3]], [b'{"a":1}', b'{"b":"c"}'])
        self.assertEqual([json.loads(e) for e in found[1:3]], [{"@timestamp": STAMP, "stream": "stderr", "text": t} for t in ("oops", "warning")])

    def test_lines_can_be_left_out(self):
        def skip(line):
            return line.startswith(b"check")
        used, entries = logs.file_lines(b'{"a":1}\ncheck 1\n{"b":2}\ncheck', "T", False, skip)
        self.assertEqual((used, list(entries)), (24, [b'{"a":1}', b'{"b":2}']))
        data = record('{"a":1}') + record("check 1", "stderr") + record("che", tag="P") + record("ck 2") + record('{"b":2}') + b"check 3\n"
        self.assertEqual(logs.output_lines(data, "T", False, skip), (len(data), [b'{"a":1}', b'{"b":2}']))
        seen = []
        data = record("che", tag="P") + record("check 9", "stderr")  # a line is open: no byte is used and no line is examined
        self.assertEqual((logs.output_lines(data, "T", False, lambda line: seen.append(line) or True), seen), ((0, []), []))
        data += record("ck 2")
        self.assertEqual((logs.output_lines(data, "T", False, lambda line: seen.append(line) or True), seen),
                         ((len(data), []), [b"check 9", b"check 2"]))

    def test_an_open_line_waits_for_its_end(self):
        data = record('{"a":1}') + record('{"b":', tag="P") + record("warning", "stderr")
        self.assertEqual(logs.output_lines(data, "T", False), (len(record('{"a":1}')), [b'{"a":1}']))
        used, found = logs.output_lines(data + b"2026", "T", True)
        self.assertEqual((used, [json.loads(e).get("text") for e in found]), (len(data) + 4, [None, "warning", '{"b":', "2026"]))

    def test_a_line_without_end_is_divided(self):
        part = record(b"x" * 16000, tag="P")
        data = (part * (logs.CHUNK // len(part) + 1))[:logs.CHUNK]
        used, found = logs.output_lines(data, "T", False)
        self.assertGreater(used, logs.LINE)
        self.assertTrue(all(len(e) < logs.LINE + 20000 for e in found))

    def test_order_of_the_container_output(self):
        names = ["1.log", "0.log", "0.log.20261220-180000", "10.log", "0.log.20261220-170000.gz", "x", "0.log.20261220-170000"]
        self.assertEqual(sorted(filter(logs.output_order, names), key=logs.output_order),
                         ["0.log.20261220-170000", "0.log.20261220-180000", "0.log", "1.log", "10.log"])


class Collection(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder, self.events = folder.name, []
        self.volumes, self.output = os.path.join(self.folder, "pods"), os.path.join(self.folder, "output")
        self.add_pod("u1")
        self.service = self.start()
        self.addCleanup(lambda: self.service.stop())

    def start(self, **limits):
        sensor = config.Sensor({"interface": "wan", "routed": ["203.0.113.0/24"], "management": [{"port": 22, "sources": ["192.0.2.1"]}],
                            "logs": {"directory": os.path.join(self.folder, "logs"), **limits}})
        service = logs.Service(sensor, self.events.append, os.path.join(self.folder, "sources.json"), self.volumes, self.output)
        service.free_percent = lambda: self.free
        self.free = 50
        return service

    def test_the_service_reports_each_round_and_the_silence_of_the_former_run(self):
        report, reports, rounds = system.alive, [], []
        for name, value in (("changed", None), ("alive", lambda: (reports.append(len(rounds)), report()))):
            self.addCleanup(setattr, system, name, getattr(system, name))
            setattr(system, name, value)
        self.addCleanup(setattr, alive, "FILE", alive.FILE)
        alive.FILE = os.path.join(self.folder, "alive")
        self.addCleanup(setattr, logs, "PAUSE", logs.PAUSE)
        logs.PAUSE = 0
        mask = os.umask(0)
        self.addCleanup(os.umask, mask)

        def run():
            ended = iter([False, False, True])
            system.changed = lambda: next(ended)
            self.service.round = lambda now: rounds.append(now)
            self.service.run()
            return [e for e in self.events if e["event"] == "logs-service"][-1]

        self.assertNotIn("silent", run())
        self.assertEqual(reports, [0, 1, 2])  # at the start, and after each round of the loop
        old = time.time() - 200
        os.utime(alive.FILE, (old, old))
        self.assertIn(run()["silent"], (200, 201))

    def add_pod(self, uid, **fields):
        pod = {"honeypot": "web", "namespace": "honeypots", "pod": "web-1", "uid": uid, "address": "", "container": "honeypot", "ending": False,
               "output": "output", "logs": {"events": {"volume": "v", "path": ["log", "app.json"]}}, "files": {"downloads": {"volume": "v", "path": ["files"]}}, **fields}
        self.container = os.path.join(self.output, f"honeypots_web-1_{uid}", "honeypot")
        self.volume = os.path.join(self.volumes, uid, "volumes/kubernetes.io~empty-dir/v")
        for path in (self.container, f"{self.volume}/log", f"{self.volume}/files"):
            os.makedirs(path)
        self.list_pods(pod)
        return pod

    def list_pods(self, *pods):
        with open(os.path.join(self.folder, "sources.json"), "w", encoding="utf-8") as f:
            json.dump(pods, f)

    def append(self, path, data):
        with open(path, "ab") as f:
            f.write(data)

    def log(self, data, name="app.json"):
        self.append(f"{self.volume}/log/{name}", data)

    def captured(self, name, data):
        self.append(f"{self.volume}/files/{name}", data)

    def ready(self, kind="ready"):
        found = {}
        for name in sorted(os.listdir(os.path.join(self.folder, "logs", kind))):
            with open(os.path.join(self.folder, "logs", kind, name), "rb") as f:
                found[name] = f.read()
        return found

    def rounds(self, now):
        while self.service.round(now):
            pass

    def named(self, event):
        return [e for e in self.events if e["event"] == event]

    def test_lines_of_the_check_are_left_out_and_counted(self):
        self.add_pod("u2", check={"events": '"src_ip": ?"127\\.0\\.0\\.1"', "output": r"^\S+ \[[^\]]+,127\.0\.0\.1\] "})
        client = b'{"src_ip":"198.51.100.7","input":"echo \\"src_ip\\":\\"127.0.0.1\\""}\n'
        self.log(b'{"src_ip":"127.0.0.1","eventid":"connect"}\n' + client + b'{"src_ip": "127.0.0.1","eventid":"closed"}\n')
        self.append(f"{self.container}/0.log", record("T [ssh,1,127.0.0.1] New connection") + record("T [ssh,2,198.51.100.7] CMD: [ssh,1,127.0.0.1] x")
                    + record("T [HoneyPot", tag="P") + record("SSHTransport,0,127.0.0.1] connection lost"))
        self.service.round(HOUR + 5)
        self.assertEqual(self.named("check-lines"), [])
        self.service.round(HOUR + 3600)
        self.assertEqual(self.ready()["web-events-20261220T180005Z.jsonl"], client)
        self.assertEqual([json.loads(line)["text"] for line in self.ready()["web-output-20261220T180005Z.jsonl"].splitlines()],
                         ["T [ssh,2,198.51.100.7] CMD: [ssh,1,127.0.0.1] x"])
        self.assertEqual(self.named("check-lines"), [{"event": "check-lines", "honeypot": "web", "source": "events", "lines": 2},
                                                     {"event": "check-lines", "honeypot": "web", "source": "output", "lines": 2}])
        self.assertEqual([(e["source"], e["lines"]) for e in self.named("log-file")], [("events", 1), ("output", 1)])
        self.service.round(HOUR + 7200)
        self.assertEqual(len(self.named("check-lines")), 2)

    def test_counted_lines_of_the_check_are_reported_after_a_failure(self):
        self.add_pod("u2", check={"events": "^check"})
        self.log(b"check\n{}\ncheck\n")
        self.service.round(HOUR + 5)
        self.service = self.start()  # the former run has not stopped
        self.service.round(HOUR + 6)
        self.assertEqual(self.named("check-lines"), [{"event": "check-lines", "honeypot": "web", "source": "events", "lines": 2}])
        self.service.stop()
        self.assertEqual(len(self.named("check-lines")), 1)

    def test_lines_of_an_hour_are_in_one_file(self):
        self.log(b'{"n":1}\n')
        self.append(f"{self.container}/0.log", record("text"))
        self.service.round(HOUR + 5)
        self.log(b'{"n":2}\n{"n"')
        self.service.round(HOUR + 3599)
        self.assertEqual(self.ready(), {})
        self.log(b":3}\n")
        self.service.round(HOUR + 3600)
        self.assertEqual(self.ready(), {"web-events-20261220T180005Z.jsonl": b'{"n":1}\n{"n":2}\n',
                                        "web-output-20261220T180005Z.jsonl": json.dumps({"@timestamp": STAMP, "stream": "stdout", "text": "text"}).encode() + b"\n"})
        self.service.stop()
        self.assertEqual(self.ready()["web-events-20261220T190000Z.jsonl"], b'{"n":3}\n')
        self.assertEqual([(e["source"], e["lines"], e["bytes"]) for e in self.named("log-file")][0], ("events", 2, 16))

    def test_a_renamed_log_is_completed(self):
        self.log(b'{"n":1}\n')
        self.service.round(HOUR)
        self.log(b'{"n":2}\n')
        os.rename(f"{self.volume}/log/app.json", f"{self.volume}/log/app.json.2026-12-20")
        self.log(b'{"n":3}\n')
        self.append(f"{self.volume}/log/app.json.1.gz", b"compressed")
        self.append(f"{self.container}/0.log", record('{"n":1}'))
        self.service.round(HOUR + 1)
        self.append(f"{self.container}/0.log", record('{"n":2}'))
        os.rename(f"{self.container}/0.log", f"{self.container}/0.log.20261220-180001")
        self.append(f"{self.container}/0.log", record('{"n":3}'))
        self.append(f"{self.container}/1.log", record('{"n":4}'))
        self.service.round(HOUR + 2)
        self.service.stop()
        self.assertEqual(list(self.ready().values()), [b'{"n":1}\n{"n":2}\n{"n":3}\n', b'{"n":1}\n{"n":2}\n{"n":3}\n{"n":4}\n'])

    def test_a_restart_continues_at_the_same_line(self):
        self.log(b'{"n":1}\n')
        self.service.round(HOUR)
        self.service.stop()
        self.log(b'{"n":2}\n')
        self.service = self.start()
        self.service.round(HOUR + 1)
        self.service.stop()
        self.assertEqual(list(self.ready().values()), [b'{"n":1}\n', b'{"n":2}\n'])

    def test_every_line_is_stored_once_after_a_crash(self):
        self.log(b'{"n":1}\n')
        self.service.round(HOUR)
        (current,) = os.listdir(f"{self.folder}/logs/active")
        self.append(f"{self.folder}/logs/active/{current}", b'{"n":2}\n{"n"')  # copied before the crash, without the new position
        self.append(f"{self.folder}/logs/active/captured", b"half a file")
        self.log(b'{"n":2}\n')
        for lines in self.service.current.values():
            lines.file.close()
        self.service = self.start()
        self.service.round(HOUR + 1)
        self.service.stop()
        self.assertEqual(list(self.ready().values()), [b'{"n":1}\n', b'{"n":2}\n'])
        self.assertEqual((self.ready("files"), os.listdir(f"{self.folder}/logs/active")), ({}, []))

    def test_logs_of_a_replaced_pod_are_kept(self):
        self.log(b'{"n":1}\n')
        self.service.round(HOUR)
        self.log(b'{"n":2}\n')
        self.captured("sample", b"program")
        self.add_pod("u2")
        self.log(b'{"n":3}\n')
        self.service.round(HOUR + 1)
        self.service.stop()
        self.assertEqual(list(self.ready().values()), [b'{"n":1}\n{"n":2}\n{"n":3}\n'])
        self.assertEqual(len(self.ready("files")), 1, "a pod that ends is not given time to complete its files")
        for path in (f"{self.volumes}/u1", f"{self.output}/honeypots_web-1_u1"):
            os.rename(path, path + ".deleted")
        self.service.round(HOUR + 2)
        self.assertEqual({k.split("/")[0] for k in self.service.positions}, {"u2"})
        self.assertEqual(self.service.stored, {})

    def test_memory_of_stored_lines_is_released(self):
        line = b'{"n":"' + b"x" * 1000 + b'"}\n'
        with open(f"{self.volume}/log/app.json", "ab", buffering=0) as writer:  # the honeypot keeps its position
            for _ in range(3):
                writer.write(line * 3000)
                self.service.round(HOUR)
                s = os.stat(f"{self.volume}/log/app.json")
                self.assertLess(s.st_blocks * 512, logs.FREE + 2 * logs.PAGE)
            size = s.st_size
        os.rename(f"{self.volume}/log/app.json", f"{self.volume}/log/app.json.1")
        self.log(b'{"n":1}\n')
        self.service.round(HOUR)
        s = os.stat(f"{self.volume}/log/app.json.1")
        self.assertEqual((s.st_size, s.st_blocks * 512 <= 2 * logs.PAGE), (size, True))
        self.service.stop()
        self.assertEqual(list(self.ready().values()), [line * 9000 + b'{"n":1}\n'])

    def test_limit_of_a_log(self):
        self.service = self.start(file_bytes=1000)
        self.log(b'{"n":1}\n' * 200)
        self.service.round(HOUR)
        self.log(b'{"n":2}\n' * 10)
        self.service.round(HOUR + 1)
        self.service.round(HOUR + 3600)
        self.log(b'{"n":3}\n')
        self.service.round(HOUR + 3601)
        self.service.stop()
        self.assertEqual(list(self.ready().values()), [b'{"n":1}\n' * 125, b'{"n":3}\n'])
        self.assertEqual([e["reason"] for e in self.named("logs-dropped")], ["file_bytes"])
        self.assertEqual([e["dropped_bytes"] for e in self.named("log-file")], [75 * 8 + 10 * 8, 0])

    def test_a_long_log_is_copied_in_parts(self):
        self.log(b'{"n":"' + b"x" * 990 + b'"}\n')
        with open(f"{self.volume}/log/app.json", "rb") as f:
            line = f.read()
        self.log(line * 20_000)
        rounds = 1
        while self.service.round(HOUR):
            rounds += 1
        self.service.stop()
        self.assertEqual((rounds, list(self.ready().values()) == [line * 20_001]), (3, True))

    def test_a_shortened_log_is_reported(self):
        self.log(b'{"n":1}\n{"n":2}\n')
        self.service.round(HOUR)
        with open(f"{self.volume}/log/app.json", "wb") as f:
            f.write(b'{"n":3}\n')
        self.service.round(HOUR + 1)
        self.assertEqual(self.named("log-shortened")[0]["bytes"], 8)
        self.service.stop()
        self.assertEqual(list(self.ready().values()), [b'{"n":1}\n{"n":2}\n{"n":3}\n'])

    def test_lines_that_were_deleted_before_the_copy_are_reported(self):
        self.log(b'{"n":1}\n{"open"')
        self.service.round(HOUR)
        os.remove(f"{self.volume}/log/app.json")
        self.service.round(HOUR + 1)
        self.assertEqual([(e["source"], e["reason"], e["bytes"]) for e in self.named("logs-dropped")], [("events", "deleted", 7)])

    def test_lines_of_a_pod_that_has_gone_are_reported(self):
        self.log(b'{"n":1}\n{"open"')
        self.service.round(HOUR)
        self.list_pods()
        shutil.rmtree(self.volumes)
        shutil.rmtree(self.output)
        self.service.round(HOUR + 1)
        self.assertEqual([(e["honeypot"], e["source"], e["reason"], e["bytes"]) for e in self.named("logs-dropped")],
                         [("web", "events", "pod_gone", 7)])
        self.assertEqual(self.service.positions, {})
        self.service.stop()

    def test_the_end_of_a_deleted_output_is_copied(self):
        """The cluster deletes the output of a pod directly after its last line."""
        output = f"{self.container}/0.log"
        self.append(output, record('{"n":1}'))
        self.service.round(HOUR)
        self.append(output, record('{"n":2}') + record("open", tag="P"))
        os.remove(output)
        self.append(output, record('{"n":3}'))
        self.service.round(HOUR + 1)
        self.append(output, record('{"n":4}') * 3 * (logs.CHUNK // len(record('{"n":4}'))))
        self.list_pods()
        shutil.rmtree(self.output)
        self.assertTrue(self.service.round(HOUR + 2), "a round copies a part")
        self.rounds(HOUR + 2)
        self.service.round(HOUR + 3)
        self.assertEqual((self.service.held, self.service.pods, self.named("logs-dropped")), ({}, {}, []))
        self.service.stop()
        (lines,) = (text.splitlines() for text in self.ready().values())
        self.assertEqual([lines[0], lines[1], json.loads(lines[2])["text"], lines[3]], [b'{"n":1}', b'{"n":2}', "open", b'{"n":3}'])
        self.assertEqual((len(lines) - 4, set(lines[4:])), (3 * (logs.CHUNK // len(record('{"n":4}'))), {b'{"n":4}'}))

    def test_a_full_disk_closes_deleted_files(self):
        self.append(f"{self.container}/0.log", record("x"))
        self.service.round(HOUR)
        self.assertEqual(len(self.service.held["u1"]), 1)
        self.free = 1
        self.service.round(HOUR + 1)
        self.assertEqual(self.service.held, {})

    def test_logs_do_not_wait_for_captured_files(self):
        for i in range(3):
            self.captured(str(i) * 64, b"x" * (i + 1))
        self.assertTrue(self.service.round(HOUR))
        self.assertEqual(len(self.ready("files")), 1)
        self.rounds(HOUR)
        self.assertEqual(len(self.ready("files")), 3)

    def test_captured_files(self):
        program, other = b"#!/bin/sh\n", b"x" * 100
        value = hashlib.sha256(program).hexdigest()
        self.captured(value, program)           # a complete file: its name is a checksum
        self.captured("tmp1", other)            # possibly in progress
        self.captured("empty", b"")
        self.service.round(HOUR)
        self.assertEqual(self.ready("files"), {f"20261220-{value}": program})
        self.captured("tmp1", b"y")
        self.service.round(HOUR + logs.QUIET)
        self.assertEqual(len(self.ready("files")), 1)
        self.service.round(HOUR + 2 * logs.QUIET)
        self.assertEqual(self.ready("files")[f"20261220-{hashlib.sha256(other + b'y').hexdigest()}"], other + b"y")
        e = self.named("captured-file")[0]
        self.assertEqual((e["honeypot"], e["source"], e["name"], e["sha256"], e["bytes"]), ("web", "downloads", value, value, 10))
        self.service.round(HOUR + 3599)
        self.assertEqual(len(os.listdir(f"{self.volume}/files")), 3, "the attacker can use the files")
        self.service.round(HOUR + 2 * logs.QUIET + 3600)
        self.assertEqual(os.listdir(f"{self.volume}/files"), ["empty"])
        self.assertEqual(len(self.named("captured-file")), 2)

    def test_stored_files_are_known_after_a_restart(self):
        self.captured("a" * 64, b"1")
        self.service.round(HOUR)
        self.service.stop()
        self.service = self.start()
        self.service.round(HOUR + 1)
        self.assertEqual(len(self.named("captured-file")), 1)

    def test_a_full_volume_loses_its_oldest_stored_files(self):
        real = os.fstatvfs
        self.addCleanup(setattr, os, "fstatvfs", real)
        for i in range(4):
            self.captured(str(i) * 64, b"x" * (i + 1))
            self.service.round(HOUR + i)

        class Volume:
            f_blocks, f_bavail = 100, 30
        def usage(folder):
            Volume.f_bavail = 30 + 10 * (4 - len(os.listdir(folder)))
            return Volume
        os.fstatvfs = usage
        self.service.round(HOUR + 5)
        self.assertEqual(sorted(n[0] for n in os.listdir(f"{self.volume}/files")), ["2", "3"])

    def test_limits_of_captured_files(self):
        self.service = self.start(captured_files=2, largest_captured_file=100, captured_bytes=150)
        for name, size in (("a", 101), ("b", 90), ("c", 70), ("d", 50), ("e", 1)):
            self.captured(name * 64, b"x" * size)
            self.service.round(HOUR)
        self.assertEqual(sorted(len(d) for d in self.ready("files").values()), [50, 90])
        self.assertEqual([(e["name"][0], e["reason"]) for e in self.named("captured-file-left")][:2],
                         [("a", "largest_captured_file"), ("c", "captured_bytes")])
        self.assertEqual([e["reason"] for e in self.named("captured-file-left")][2:], ["captured_files"])
        self.rounds(HOUR + 3600)
        self.assertEqual(sorted(len(d) for d in self.ready("files").values()), [1, 50, 70, 90])

    def test_links_and_special_files(self):
        """The honeypot can replace any of its files. Nothing outside its volume is read, changed or removed."""
        secret = os.path.join(self.folder, "secret")
        self.append(secret, b'{"secret":1}\n')
        os.symlink(secret, f"{self.volume}/files/{'a' * 64}")
        os.mkfifo(f"{self.volume}/files/{'b' * 64}")
        os.mkdir(f"{self.volume}/files/{'c' * 64}")
        os.symlink(secret, f"{self.volume}/log/app.json")
        os.symlink(secret, f"{self.volume}/log/app.json.1")
        self.service.round(HOUR)
        os.remove(f"{self.volume}/log/app.json.1")
        os.remove(f"{self.volume}/log/app.json")
        os.mkfifo(f"{self.volume}/log/app.json")
        self.service.round(HOUR + 1)
        os.remove(f"{self.volume}/log/app.json")
        os.rmdir(f"{self.volume}/log")
        os.symlink(self.folder, f"{self.volume}/log")
        self.append(f"{self.folder}/app.json", b'{"secret":2}\n')
        os.rename(f"{self.volume}/files", f"{self.volume}/former")
        os.symlink(self.folder, f"{self.volume}/files")
        self.service.round(HOUR + 7200)
        self.service.stop()
        self.assertEqual((self.ready(), self.ready("files")), ({}, {}))
        for path, content in ((secret, b'{"secret":1}\n'), (f"{self.folder}/app.json", b'{"secret":2}\n')):
            with open(path, "rb") as f:
                self.assertEqual(f.read(), content)
        # First hour: the links of the log, the link and the pipe among the captured files, the pipe of the log. Then both directories.
        self.assertEqual([e["source"] for e in self.named("source-refused")], ["events", "downloads", "events", "events", "downloads"])
        self.assertEqual(self.named("logs-error"), [])

    def test_names_of_a_honeypot_do_not_multiply_the_events(self):
        self.service = self.start(largest_captured_file=10)
        for number in range(3):
            for i in range(50):
                self.captured(f"{number:032x}{i:032x}", b"x" * 11)
                os.symlink(self.folder, f"{self.volume}/log/app.json.{number}-{i}")
            self.service.round(HOUR + number)
        self.assertEqual([(e["event"], e["source"]) for e in self.events], [("source-refused", "events"), ("captured-file-left", "downloads")])
        self.assertEqual(len(self.service.reported), 2)

    def test_events_of_a_honeypot_are_limited_in_an_hour(self):
        self.addCleanup(setattr, logs, "EVENTS", logs.EVENTS)
        logs.EVENTS = 5

        def shorten(now, times):
            for _ in range(times):
                for content in (b'{"n":1}\n{"n":2}\n', b'{"n":1}\n'):
                    with open(f"{self.volume}/log/app.json", "wb") as f:
                        f.write(content)
                    self.service.round(now)
        shorten(HOUR, 8)
        self.assertEqual((len(self.named("log-shortened")), self.named("events-suppressed")), (5, []))
        self.service.round(HOUR + 3600)
        self.assertEqual([(e["honeypot"], e["events"]) for e in self.named("events-suppressed")], [("web", 3)])
        shorten(HOUR + 3600, 6)
        self.service.stop()
        self.assertEqual((len(self.named("log-shortened")), [e["events"] for e in self.named("events-suppressed")]), (10, [3, 1]))

    def test_a_directory_with_many_entries(self):
        """A round examines a part of it. The state has the files of this part only, and an event reports the directory."""
        self.addCleanup(setattr, logs, "ENTRIES", logs.ENTRIES)
        logs.ENTRIES = 20
        for number in range(4):
            for name in os.listdir(f"{self.volume}/files"):
                os.remove(f"{self.volume}/files/{name}")
            for i in range(25):
                self.captured(f"{number}-{i}", b"x")
                self.log(b"", f"app.json.{i}")
            self.service.round(HOUR + number)
            self.assertLessEqual(len(self.service.changed), 20)
        self.rounds(HOUR + logs.QUIET + 3)
        self.assertLessEqual(len(self.service.stored), 20)
        self.service.round(HOUR + 3600)
        self.assertEqual([(e["source"], e["entries"]) for e in self.named("source-crowded")], [("events", 20), ("downloads", 20)] * 2)

    def test_a_file_that_changes_during_its_copy_ends_the_copies_of_a_round(self):
        names, opened, real = [str(i) * 64 for i in range(5)], [], logs.open_file
        self.addCleanup(setattr, logs, "open_file", real)

        def changing(folder, name, mode=os.O_RDONLY):
            descriptor = real(folder, name, mode)
            if name in names:  # the honeypot writes to the file that the service has opened
                opened.append(name)
                self.captured(name, b"x")
            return descriptor
        logs.open_file = changing
        for name in names:
            self.captured(name, name.encode())
        for number in range(3):
            self.assertFalse(self.service.round(HOUR + number))
        self.assertEqual((len(opened), self.ready("files")), (3, {}))
        self.assertEqual([(e["source"], e["reason"]) for e in self.named("captured-file-left")], [("downloads", "changing")])
        logs.open_file = real
        self.rounds(HOUR + 3)
        self.assertEqual(len(self.ready("files")), 5)

    def test_unusual_names(self):
        for name in (b"\xff\n\x1b[31m", b"-rf", "é".encode(), b"a" * 255):
            with open(os.fsencode(f"{self.volume}/files/") + name, "wb") as f:
                f.write(name)
        self.service.round(HOUR)
        self.rounds(HOUR + logs.QUIET)
        self.assertEqual(len(self.ready("files")), 4)
        self.assertTrue(all(json.dumps(e).isascii() for e in self.events))
        self.assertEqual(sorted(e["name"] for e in self.named("captured-file")), sorted(["\\xff\n\x1b[31m", "-rf", "é", "a" * 255]))
        self.service.round(HOUR + logs.QUIET + logs.KEEP)
        self.assertEqual(os.listdir(f"{self.volume}/files"), [])

    def test_a_full_disk(self):
        self.captured("a" * 64, b"1")
        self.log(b'{"n":1}\n')
        self.free = 20
        self.service.round(HOUR)
        self.assertEqual((self.ready("files"), len(os.listdir(f"{self.folder}/logs/active"))), ({}, 1))
        self.free = 5
        self.log(b'{"n":2}\n')
        self.service.round(HOUR + 1)
        self.free = 50
        self.service.round(HOUR + 2)
        self.service.stop()
        self.assertEqual((list(self.ready().values()), len(self.ready("files"))), ([b'{"n":1}\n{"n":2}\n'], 1))
        self.assertEqual([e["event"] for e in self.events if e["event"] in ("logs-reduced", "logs-paused", "logs-full")],
                         ["logs-reduced", "logs-paused", "logs-full"])

    def test_without_the_list_of_the_agent(self):
        os.remove(os.path.join(self.folder, "sources.json"))
        self.assertFalse(self.service.round(HOUR))


if __name__ == "__main__":
    unittest.main()
