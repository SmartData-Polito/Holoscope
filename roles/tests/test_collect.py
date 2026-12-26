"""Collector and sensor together: SSH is replaced by a program that gives the request to the export of the sensor."""
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
loader = importlib.machinery.SourceFileLoader("holoscope_collect", os.path.join(ROOT, "roles", "collect", "files", "holoscope-collect"))
collect = importlib.util.module_from_spec(importlib.util.spec_from_loader("holoscope_collect", loader))
sys.dont_write_bytecode = True
loader.exec_module(collect)

# Arguments: directory of the sensor, request. The file "fault" changes the behaviour.
SENSOR = f"""
import io, os, sys
sys.path.insert(0, {os.path.join(ROOT, 'sensor')!r})
sys.dont_write_bytecode = True
from holoscope import export
home, request = sys.argv[1:]
class Site: capture, logs = {{"directory": os.path.join(home, "capture")}}, {{"directory": os.path.join(home, "logs")}}
fault = open(os.path.join(home, "fault")).read() if os.path.exists(os.path.join(home, "fault")) else ""
out = io.BytesIO()
try:
    if fault == "silent": sys.exit("no connection")
    if fault == "long error": sys.exit("x" * (1 << 20) + " the end of the error output")
    if fault == "noise":
        import resource
        resource.setrlimit(resource.RLIMIT_FSIZE, (1 << 20, 1 << 20))  # error output that goes to a file ends this program
        while True: os.write(2, bytes(65536))
    if fault == "hang " + request.split()[0]:
        import time
        time.sleep(60)
    if fault == "crash" and request.startswith("done"): sys.exit("connection lost")
    kept = os.path.join(home, "events", request.split()[1].split("/")[1]) if fault == "keep" and request.startswith("done") else None
    content = open(kept, "rb").read() if kept else b""
    export.serve(request, Site, os.path.join(home, "events"), out)
    if kept: open(kept, "wb").write(content)  # a sensor that keeps the events that the controller has confirmed
except export.ExportError as e:
    sys.exit(str(e))
data = out.getvalue()
if request.startswith("get"):
    if fault == "cut": sys.stdout.buffer.write(data[:len(data) // 2]); sys.stdout.flush(); os._exit(1)
    if fault == "short": data = data[:len(data) // 2]
    if fault == "damage": data = bytes([data[0] ^ 1]) + data[1:]
    if fault == "flood": data = data * 3
if request.startswith("list") and fault.startswith("{{"): data = fault.encode()
sys.stdout.buffer.write(data)
"""
NAME = "traffic-20261220T100000Z.pcapng"
STORED = f"raw/packets/site=campus/sensor=sensor-1/date=2026-12-20/{NAME}"


class Pair(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home, self.storage = os.path.join(folder.name, "sensor"), os.path.join(folder.name, "storage")
        for d in (f"{self.home}/capture/ready", f"{self.home}/capture/events", f"{self.home}/events", f"{self.home}/logs/ready",
                  f"{self.home}/logs/files", f"{self.home}/telemetry/ready", f"{self.storage}/state"):
            os.makedirs(d)
        self.data, self.compressed = os.urandom(3 << 20), set()  # names of the compressed files that stored() has read
        self.write(f"capture/ready/{NAME}", self.data)
        self.sensor = collect.Sensor("sensor-1", "", "campus", {"directory": self.storage, "reserve_percent": 0,
                                                  "ssh": [sys.executable, "-c", SENSOR, self.home]})

    def write(self, name, data):
        with open(os.path.join(self.home, name), "wb") as f:
            f.write(data)

    def fault(self, text):
        self.write("fault", text.encode())

    def run_once(self):
        stdout, sys.stdout = sys.stdout, open(os.devnull, "w", encoding="utf-8")
        try:
            good = self.sensor.once()
        finally:
            sys.stdout.close()
            sys.stdout = stdout
        with open(f"{self.storage}/state/sensor-1.json", encoding="utf-8") as f:
            return good, json.load(f)

    def stored(self):
        found = {}
        for d, _, names in os.walk(f"{self.storage}/raw"):
            for n in names:
                path = os.path.join(d, n)
                with open(path, "rb") as f:
                    data = f.read()
                if n.endswith(".zst"):  # the name without the ending, and the content
                    data = subprocess.run(["zstd", "-q", "-d", "-c", path], stdout=subprocess.PIPE, check=True).stdout
                    self.compressed.add(n)
                found[os.path.relpath(path, self.storage).removesuffix(".zst")] = data
        return found

    def at_sensor(self):
        return os.path.exists(f"{self.home}/capture/ready/{NAME}")


class Collect(Pair):
    def complete(self):
        good, state = self.run_once()
        self.assertTrue(good, state)
        self.assertEqual((self.stored(), self.compressed), ({STORED: self.data}, {NAME + ".zst"}))
        self.assertFalse(self.at_sensor())

    def test_connection_uses_the_port_of_the_sensor(self):
        sensor = collect.Sensor("sensor-1", "10.99.0.2", "campus", {"directory": self.storage, "key": "/k"}, 9999)
        self.assertEqual(sensor.ssh[-3:], ["-p", "9999", "holoscope-capture@10.99.0.2"])
        self.assertIn("22", collect.Sensor("sensor-1", "10.99.0.2", "campus", {"directory": self.storage, "key": "/k"}).ssh)

    def test_recording_is_stored_and_then_deleted(self):
        self.complete()
        self.assertTrue(self.run_once()[0])

    def test_interrupted_transfer_continues(self):
        self.fault("cut")
        self.assertFalse(self.run_once()[0])
        self.assertTrue(self.at_sensor())
        self.assertEqual(len(self.stored()[STORED + ".partial"]), len(self.data) // 2)
        self.fault("")
        self.assertEqual(self.run_once()[1]["bytes"], len(self.data) - len(self.data) // 2)
        self.assertEqual(self.stored(), {STORED: self.data})

    def test_crash_before_the_confirmation(self):
        self.fault("crash")
        self.assertFalse(self.run_once()[0])
        self.assertEqual(self.stored(), {STORED: self.data})
        self.assertTrue(self.at_sensor())
        self.fault("")
        self.assertEqual(self.run_once()[1]["bytes"], 0, "the file is not transferred again")
        self.assertFalse(self.at_sensor())

    def test_damaged_or_excessive_content_is_not_stored(self):
        for fault in ("damage", "flood"):
            self.fault(fault)
            self.assertFalse(self.run_once()[0])
            self.assertNotIn(STORED, self.stored())
            self.assertTrue(self.at_sensor())
            for _ in range(2):  # what remains of the failed transfer is discarded
                self.fault("")
                if self.run_once()[0]:
                    break
            self.assertEqual(self.stored(), {STORED: self.data})
            os.remove(os.path.join(self.storage, STORED + ".zst"))
            self.write(f"capture/ready/{NAME}", self.data)

    def test_silent_sensor_is_an_error(self):
        self.fault("silent")
        good, state = self.run_once()
        self.assertFalse(good)
        self.assertIsNone(state["last_success"])
        self.assertIn("no connection", state["problems"][0])

    def test_sensor_that_sends_nothing_ends_its_round(self):
        for request in ("list", "get"):
            self.fault("hang " + request)
            self.sensor.seconds, begin = 1, time.monotonic()
            good, state = self.run_once()
            self.assertFalse(good)
            self.assertIn("no data", state["problems"][0])
            self.assertLess(time.monotonic() - begin, 5)

    def test_error_output_is_not_an_answer(self):
        self.fault("noise")
        silence, collect.SILENCE = collect.SILENCE, 1
        self.addCleanup(setattr, collect, "SILENCE", silence)
        begin = time.monotonic()
        good, state = self.run_once()
        self.assertFalse(good)
        self.assertIn("no data", state["problems"][0])
        self.assertLess(time.monotonic() - begin, 5)

    def test_end_of_a_long_error_output_is_reported(self):
        self.fault("long error")
        self.assertTrue(self.run_once()[1]["problems"][0].endswith("the end of the error output"))

    def share_of(self, size):
        """Let the files of the sensor use this number of bytes."""
        self.sensor.share = 100 * size / shutil.disk_usage(self.storage).total

    def test_one_sensor_does_not_fill_the_storage(self):
        """Transfers that end early count with the announced size."""
        for hour in range(11, 16):
            self.write(f"capture/ready/traffic-20261220T{hour}0000Z.pcapng", self.data)
        self.share_of(2.5 * len(self.data))
        self.fault("cut")
        for size in (len(self.data) // 2, len(self.data) * 3 // 4):
            good, state = self.run_once()
            self.assertFalse(good)
            self.assertIn("of this sensor", state["problems"][-1])
            self.assertEqual([len(data) for data in self.stored().values()], [size, size])
        self.fault("")
        self.assertEqual(self.run_once()[1]["files"], 2)
        self.assertEqual(sum(map(len, self.stored().values())), 2 * len(self.data))

    def test_compressed_size_counts_in_the_share(self):
        """Five files fit into the share of two and a half, because each uses less after its compression."""
        for hour in range(11, 15):
            self.write(f"capture/ready/traffic-20261220T{hour}0000Z.pcapng", bytes(len(self.data)))
        self.write(f"capture/ready/{NAME}", bytes(len(self.data)))
        self.share_of(2.5 * len(self.data))
        self.assertEqual(self.run_once()[1]["files"], 5)
        used = self.sensor.used
        self.sensor.measure()
        self.assertEqual((used, self.sensor.files), (self.sensor.used, 5))

    def test_failed_compression_keeps_the_file_at_the_sensor(self):
        """zstd fails, or writes another content. The complete transfer is used again."""
        folder = os.path.join(self.home, "bin")
        os.mkdir(folder)
        former = os.environ["PATH"]
        self.addCleanup(os.environ.__setitem__, "PATH", former)
        zstd = shutil.which("zstd")
        for script in ("echo no space left >&2; exit 1",
                       f'for last; do :; done; case " $* " in *" -d "*) exec {zstd} "$@" ;; esac; echo other > "$last"; exec {zstd} "$@"'):
            with open(f"{folder}/zstd", "w", encoding="utf-8") as f:
                f.write("#!/bin/sh\n" + script + "\n")
            os.chmod(f"{folder}/zstd", 0o755)
            os.environ["PATH"] = f"{folder}:{former}"
            good, state = self.run_once()
            os.environ["PATH"] = former
            self.assertFalse(good)
            self.assertIn("not compressed", state["problems"][0])
            self.assertTrue(self.at_sensor())
            self.assertEqual(list(self.stored()), [STORED + ".partial"])
        for _ in range(2):  # the second script has damaged the transferred file, which is fetched again
            if self.run_once()[0]:
                break
        self.complete()

    def test_transferred_file_beside_the_stored_one_is_deleted(self):
        """The controller stopped after it stored the compressed file."""
        self.fault("crash")
        self.run_once()
        with open(os.path.join(self.storage, STORED + ".partial"), "wb") as f:
            f.write(self.data)
        self.fault("")
        self.complete()

    def test_small_files_count_in_the_share(self):
        os.remove(f"{self.home}/capture/ready/{NAME}")
        for hour in range(11, 16):
            self.write(f"capture/ready/traffic-20261220T{hour}0000Z.pcapng", b"")
        self.share_of(2.5 * collect.SMALLEST)
        good, state = self.run_once()
        self.assertFalse(good)
        self.assertIn("of this sensor", state["problems"][-1])
        self.assertEqual(len(self.stored()), 2)

    def test_number_of_files_of_one_sensor(self):
        for hour in range(11, 16):
            self.write(f"capture/ready/traffic-20261220T{hour}0000Z.pcapng", b"")
        self.sensor.most = 3
        good, state = self.run_once()
        self.assertFalse(good)
        self.assertIn("more than 3 files", state["problems"][-1])
        self.assertEqual(len(self.stored()), 3)

    def test_unfinished_transfer_of_a_withdrawn_file_is_deleted(self):
        self.fault("cut")
        self.run_once()
        for fault in ("silent", "cut"):  # no list, or the file is offered
            self.fault(fault)
            self.run_once()
            self.assertIn(STORED + ".partial", self.stored())
        os.remove(f"{self.home}/capture/ready/{NAME}")
        self.write("logs/ready/web-events-20261220T100000Z.jsonl", b"{}\n")
        self.fault("")
        longest, collect.LIST = collect.LIST, 10  # no complete list
        self.addCleanup(setattr, collect, "LIST", longest)
        self.run_once()
        self.assertIn(STORED + ".partial", self.stored())
        collect.LIST = longest
        self.assertTrue(self.run_once()[0])
        self.assertNotIn(STORED + ".partial", self.stored())

    def test_unfinished_transfer_is_not_hashed(self):
        hashed, digest = [], collect.digest
        collect.digest = lambda path: hashed.append(path) or digest(path)
        self.addCleanup(setattr, collect, "digest", digest)
        self.fault("short")
        self.assertFalse(self.run_once()[0])
        self.assertEqual((hashed, len(self.stored()[STORED + ".partial"])), ([], len(self.data) // 2))

    def test_file_larger_than_one_upload_stays_at_the_sensor(self):
        self.fault(json.dumps({"name": f"packets/{NAME}", "bytes": (5 << 30) + 1}))
        self.assertIn("unexpected size", self.run_once()[1]["problems"][0])
        self.assertEqual((self.stored(), self.at_sensor()), ({}, True))

    def test_long_list_continues_in_the_next_round(self):
        self.write("logs/ready/web-events-20261220T100000Z.jsonl", b"{}\n")
        longest, collect.LIST = collect.LIST, 100  # the first of the two files
        self.addCleanup(setattr, collect, "LIST", longest)
        rounds = [self.run_once() for _ in range(3)]
        self.assertEqual([(good, state["files"]) for good, state in rounds], [(True, 1), (True, 1), (True, 0)])

    def test_long_list_without_files(self):
        self.fault("{}\n" * 100000)
        good, state = self.run_once()
        self.assertFalse(good)
        self.assertLessEqual(len(state["problems"]), collect.PROBLEMS + 1)

    def test_problems_are_short(self):
        self.fault("".join(json.dumps({"name": f"packets/{NAME}{'a' * 1000}", "bytes": "9" * 100000}) + "\n" for _ in range(30)))
        good, state = self.run_once()
        self.assertEqual((good, len(state["problems"])), (False, collect.PROBLEMS + 1))
        self.assertLessEqual(max(map(len, state["problems"])), collect.MESSAGE)
        self.assertLess(os.path.getsize(self.sensor.state_path), 10000)

    def test_line_that_the_parser_refuses(self):
        offered = json.dumps({"name": f"packets/{NAME}", "bytes": len(self.data)})
        self.fault('{"name": ' + "[" * 200000 + "\n" + offered + "\n")
        good, state = self.run_once()
        self.assertEqual((good, state["problems"]), (False, ["the list has a line that describes no file"]))
        self.assertEqual(self.stored(), {STORED: self.data})

    def test_failure_of_any_kind_is_a_problem_of_the_sensor(self):
        self.sensor.measure = lambda: 1 / 0
        good, state = self.run_once()
        self.assertEqual((good, state["last_success"]), (False, None))
        self.assertIn("ZeroDivisionError", state["problems"][0])

    def test_damaged_state_is_replaced(self):
        for content in ('{"last_success": "2026-12-20T10:00:00Z", "known"', "[]", '{"known": 1, "last_success": null}', "\xff"):
            with open(self.sensor.state_path, "w", encoding="latin-1") as f:
                f.write(content)
            good, state = self.run_once()
            self.assertEqual((good, state["last_success"], len(state["problems"])), (False, None, 1), content)
            self.assertIn("state", state["problems"][0])
            good, state = self.run_once()
            self.assertTrue(good and state["last_success"], content)
        self.assertEqual(self.stored(), {STORED: self.data})

    def test_stored_file_is_never_replaced(self):
        self.complete()
        self.write(f"capture/ready/{NAME}", b"other")
        self.assertFalse(self.run_once()[0])
        self.assertEqual(self.stored(), {STORED: self.data})
        self.assertTrue(self.at_sensor())

    def test_names_of_a_taken_over_sensor(self):
        for name in ("packets/../../../etc/passwd", "packets/traffic-20261220/../x", "/etc/passwd", "packets/traffic-x", "other/20261220", "", "logs/../20261220T100000Z.jsonl",
                     "logs/a/b-20261220T100000Z.jsonl", "logs/cowrie-events-20261220T100000Z.sh", "files/20261220-x", f"files/20261220-{'A' * 64}",
                     f"files/{'a' * 64}", "logs/Cowrie-20261220T1.jsonl", "packets/connections-20261220T1", "events-other/20261220.jsonl",
                     f"packets/{NAME}.partial", "packets/dropped-20261220.partial", "events-agent/20261220.partial",
                     "packets/traffic-20261301T100000Z.pcapng", "packets/dropped-20260230", "events-agent/00000101.jsonl",
                     f"files/20261232-{'a' * 64}", "logs/web-99999999T1.jsonl", "telemetry/telemetry-20261226T100000Z-1.jsonl",
                     "telemetry/other-20261226T100000Z-00000001.jsonl", "telemetry/telemetry-20261226T100000Z-00000001.jsonl.partial",
                     "telemetry/../telemetry-20261226T100000Z-00000001.jsonl", "telemetry/telemetry-20261332T100000Z-00000001.jsonl"):
            with self.assertRaises(collect.CollectError, msg=name):
                collect.place("campus", "sensor-1", name)
        self.fault(json.dumps({"name": f"packets/{NAME}", "bytes": -1}))
        self.assertFalse(self.run_once()[0])
        self.assertEqual(self.stored(), {})

    def test_logs_and_captured_files(self):
        os.remove(f"{self.home}/capture/ready/{NAME}")
        program, place = b"#!/bin/sh\n", "site=campus/sensor=sensor-1/date=2026-12-20"
        value = hashlib.sha256(program).hexdigest()
        self.write("logs/ready/cowrie-events-20261220T100000Z.jsonl", b"{}\n")
        self.write("capture/ready/connections-20261220T100000Z-1.jsonl", b"{}\n")
        self.write(f"logs/files/20261220-{value}", program)
        self.assertEqual(self.run_once()[1]["files"], 3)
        self.assertEqual(self.stored(), {f"raw/logs/{place}/cowrie-events-20261220T100000Z.jsonl": b"{}\n",
                                         f"raw/logs/{place}/connections-20261220T100000Z-1.jsonl": b"{}\n",
                                         f"raw/files/{place}/{value}": program})
        for folder in ("logs/ready", "logs/files", "capture/ready"):
            self.assertEqual(os.listdir(f"{self.home}/{folder}"), [], "the sensor deletes what the controller has stored")
        self.write(f"logs/files/20261220-{value}", program)  # captured again on the same day
        self.assertEqual(self.run_once()[1]["bytes"], 0)
        self.assertEqual(os.listdir(f"{self.home}/logs/files"), [])

    def test_captured_file_with_a_wrong_name(self):
        os.remove(f"{self.home}/capture/ready/{NAME}")
        self.write(f"logs/files/20261220-{'a' * 64}", b"other")
        good, state = self.run_once()
        self.assertFalse(good)
        self.assertIn("not the checksum", state["problems"][0])
        self.assertEqual(self.stored(), {})

    def test_full_storage(self):
        self.sensor.reserve = 100
        good, state = self.run_once()
        self.assertFalse(good)
        self.assertIn("free", state["problems"][0])
        self.assertTrue(self.at_sensor())

    def test_events_of_finished_days(self):
        os.remove(f"{self.home}/capture/ready/{NAME}")
        today = time.strftime("%Y%m%d.jsonl", time.gmtime())
        for folder in ("events", "capture/events"):
            self.write(f"{folder}/20261201.jsonl", folder.encode())
            self.write(f"{folder}/{today}", b"not finished")
        self.assertEqual(self.run_once()[1]["files"], 2)
        self.assertEqual(self.stored(), {"raw/events/site=campus/sensor=sensor-1/date=2026-12-01/agent-20261201.jsonl": b"events",
                                         "raw/events/site=campus/sensor=sensor-1/date=2026-12-01/capture-20261201.jsonl": b"capture/events"})
        self.assertEqual([os.listdir(f"{self.home}/{folder}") for folder in ("events", "capture/events")], [[today], [today]])
        self.assertEqual(self.run_once()[1]["files"], 0)

    def test_events_that_a_sensor_keeps_are_copied_once(self):
        os.remove(f"{self.home}/capture/ready/{NAME}")
        self.write("events/20261201.jsonl", b"events")
        self.fault("keep")
        self.assertEqual(self.run_once()[1]["files"], 1)
        self.assertTrue(os.path.exists(f"{self.home}/events/20261201.jsonl"))
        hashed, digest = [], collect.digest
        collect.digest = lambda path: hashed.append(path) or digest(path)
        self.addCleanup(setattr, collect, "digest", digest)
        good, state = self.run_once()
        self.assertEqual((good, state["files"], hashed), (True, 0, []))
        self.fault("silent")
        self.assertEqual(self.run_once()[1]["known"], {"events-agent/20261201.jsonl": 6})  # a round without the list forgets nothing

    def test_a_confirmed_file_that_the_sensor_has_deleted_is_forgotten(self):
        os.remove(f"{self.home}/capture/ready/{NAME}")
        for _ in range(2):  # the second file has the name and the length of the first one
            self.write("events/20261201.jsonl", b"events")
            self.assertEqual(self.run_once()[1]["files"], 1)
            self.assertFalse(os.path.exists(f"{self.home}/events/20261201.jsonl"))
            self.assertEqual(self.run_once()[1]["known"], {})


class Program(Pair):
    """The program with its configuration file, and twelve sensors that have no files."""
    def setUp(self):
        super().setUp()
        os.remove(f"{self.home}/capture/ready/{NAME}")

    def run_program(self, *arguments):
        config = os.path.join(self.storage, "collect.json")
        with open(config, "w", encoding="utf-8") as f:
            json.dump({"directory": self.storage, "ssh": self.sensor.ssh,
                       "sensors": {f"sensor-{i}": {"address": "", "site": "campus"} for i in range(1, 13)}}, f)
        stdout, argv, sys.stdout = sys.stdout, sys.argv, io.StringIO()
        try:
            sys.argv = ["holoscope-collect", *(arguments or [config])]
            collect.main()
            return 0, sys.stdout.getvalue()
        except SystemExit as e:
            return e.code, sys.stdout.getvalue()
        finally:
            sys.stdout, sys.argv = stdout, argv

    def successes(self):
        result = {}
        for name in os.listdir(f"{self.storage}/state"):
            with open(f"{self.storage}/state/{name}", encoding="utf-8") as f:
                result[name] = json.load(f)["last_success"] is not None
        return result

    def test_all_sensors(self):
        self.assertEqual(self.run_program()[0], 0)
        self.assertEqual(self.successes(), {f"sensor-{i}.json": True for i in range(1, 13)})

    def test_failure_of_one_sensor_leaves_the_others(self):
        ask = collect.Sensor.ask

        def faulty(sensor, *request, **options):
            if sensor.name == "sensor-1":
                raise RuntimeError("fault")
            return ask(sensor, *request, **options)
        collect.Sensor.ask = faulty
        self.addCleanup(setattr, collect.Sensor, "ask", ask)
        self.assertEqual(self.run_program()[0], 1)
        self.assertEqual(self.successes(), {f"sensor-{i}.json": i > 1 for i in range(1, 13)})

    def test_help(self):
        for option in ("-h", "--help"):
            status, text = self.run_program(option)
            self.assertEqual(status, 0)
            self.assertIn("Usage: holoscope-collect [CONFIG]", text)


class Requests(Pair):
    """What the key of the controller can do at a sensor."""
    def test_only_finished_files_are_reachable(self):
        self.write("capture/secret", b"secret")
        os.symlink(f"{self.home}/capture/secret", f"{self.home}/capture/ready/traffic-20261220T110000Z.pcapng")
        for request in (("get", "packets/../secret", "0"), ("get", "packets/traffic-20261220T110000Z.pcapng", "0"), ("rm", "-rf"), ("sh",),
                        ("get", f"packets/{NAME}", "-1"), ("done", f"packets/{NAME}", hashlib.sha256(b"").hexdigest()), ("hash",), ("",)):
            with self.assertRaises(collect.CollectError, msg=request):
                self.sensor.ask(*request)
        self.assertTrue(self.at_sensor())


class Telemetry(Pair):
    """The second run, which fetches the telemetry into a storage of its own."""

    def setUp(self):
        super().setUp()
        self.config = {"directory": self.storage, "reserve_percent": 0, "telemetry": True, "every": 60, "largest": 1000, "day_bytes": 2500}
        self.sensor = self.sensor_with({**self.config, "ssh": [sys.executable, "-c", SENSOR, self.home]})

    def sensor_with(self, config):
        return collect.Sensor("sensor-1", "", "campus", config)

    def add(self, number, data=b"{}\n", folder="telemetry/ready"):
        name = f"telemetry-20261226T1000{number:02d}Z-{number:08d}.jsonl"
        self.write(f"{folder}/{name}", data)
        return f"raw/telemetry/site=campus/sensor=sensor-1/date=2026-12-26/{name}"

    def test_only_the_telemetry_in_the_order_of_its_numbers(self):
        names, order, fetch = [self.add(n, b"%d\n" % n) for n in (3, 1, 2)], [], self.sensor.fetch
        self.sensor.fetch = lambda name, size: order.append(name) or fetch(name, size)
        self.assertTrue(self.run_once()[0])
        self.assertEqual(self.stored(), dict(zip(names, (b"3\n", b"1\n", b"2\n"))))
        self.assertEqual(order, sorted(order))
        self.assertEqual((os.listdir(f"{self.home}/telemetry/ready"), self.at_sensor()), ([], True))

    def test_the_other_run_leaves_the_telemetry(self):
        name = self.add(1)
        self.sensor = self.sensor_with({"directory": self.storage, "reserve_percent": 0, "ssh": [sys.executable, "-c", SENSOR, self.home]})
        self.assertTrue(self.run_once()[0])
        self.assertEqual(list(self.stored()), [STORED])
        self.fault(json.dumps({"name": "telemetry/" + os.path.basename(name), "bytes": 3}))
        self.assertIn("unexpected name", self.run_once()[1]["problems"][0])

    def test_a_sensor_that_offers_other_files_or_too_much(self):
        self.fault(json.dumps({"name": f"packets/{NAME}", "bytes": len(self.data)}))
        self.assertIn("unexpected name", self.run_once()[1]["problems"][0])
        self.fault("")
        self.add(1, bytes(1001))
        self.assertIn("unexpected size", self.run_once()[1]["problems"][0])
        os.remove(f"{self.home}/telemetry/ready/telemetry-20261226T100001Z-00000001.jsonl")
        for number in (2, 3, 4):
            self.add(number, bytes(1000))
        good, state = self.run_once()
        self.assertEqual((good, state["files"], len(self.stored())), (False, 2, 2))
        self.assertIn("in one day", state["problems"][0])
        self.assertEqual(self.run_once()[1]["files"], 0, "the count continues after a new start")
        with open(self.sensor.state_path, encoding="utf-8") as f:
            state = json.load(f)
        with open(self.sensor.state_path, "w", encoding="utf-8") as f:
            json.dump({**state, "day": ["2026-12-01", 2000]}, f)
        self.assertEqual(self.run_once()[1]["files"], 1, "a new day begins with zero")

    def test_a_failed_transfer_does_not_count(self):
        self.add(1, bytes(1000))
        self.fault("damage")
        for _ in range(4):
            self.assertFalse(self.run_once()[0])
        self.fault("")
        self.assertTrue(self.run_once()[0])

    def test_the_controller_itself(self):
        folder = f"{self.home}/telemetry/ready"
        self.sensor = collect.Controller("controller", folder, "controller", self.config)
        names = [os.path.basename(self.add(n, b"%d\n" % n)) for n in (1, 2)]
        with open(f"{self.storage}/state/controller.json", "w", encoding="utf-8") as f:
            json.dump({"last_success": None, "known": {}}, f)  # a state without the count of the day
        state = self.sensor.collect()
        self.assertEqual((state["problems"], state["files"]), ([], 2))
        self.assertEqual(self.stored(), {f"raw/telemetry/site=controller/sensor=controller/date=2026-12-26/{n}": b"%d\n" % i for i, n in enumerate(names, 1)})
        self.assertEqual(os.listdir(folder), [])

    def test_rounds_print_a_change_of_the_problems_only(self):
        told, results = [], iter([[], [], ["a"], ["a"], [], []])

        def collect_once():
            problems = next(results, None)
            if problems is None:
                raise KeyboardInterrupt
            return {"problems": problems, "known": {}}
        self.sensor.collect, self.sensor.tell = collect_once, lambda state: told.append(state["problems"])
        with self.assertRaises(KeyboardInterrupt):
            self.sensor.repeat(0)
        self.assertEqual(told, [["a"], []])


if __name__ == "__main__":
    unittest.main()
