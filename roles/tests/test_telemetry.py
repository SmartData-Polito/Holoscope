"""The telemetry of a machine: files, chain, limits, logs, and what it reads from a machine that an attacker may control."""
import glob
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
loader = importlib.machinery.SourceFileLoader("holoscope_telemetry", os.path.join(ROOT, "roles", "telemetry", "files", "holoscope-telemetry"))
telemetry = importlib.util.module_from_spec(importlib.util.spec_from_loader("holoscope_telemetry", loader))
sys.dont_write_bytecode = True
loader.exec_module(telemetry)

START = 1_800_000_000


class Machine:
    """A machine with a state that the test sets."""

    def __init__(self):
        self.found = {"listening": ["tcp 0.0.0.0:22 sshd"], "keys": {}}

    def metrics(self):
        return {"uptime": 1.0}

    def inventory(self):
        return dict(self.found)


class Journal:
    def __init__(self, cursor, begin):
        self.cursor, self.begin, self.waiting, self.lost, self.more = cursor, begin, [], "", False

    def lines(self):
        lines, self.waiting = self.waiting, []
        return lines

    def add(self, message, cursor, **fields):
        self.waiting.append(json.dumps({"__REALTIME_TIMESTAMP": f"{START}000000", "__CURSOR": cursor, "_BOOT_ID": "b", "MESSAGE": message, **fields}).encode())


class Site(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = folder.name
        os.makedirs(f"{self.home}/events")
        self.config = {"machine": "sensor-1", "version": "2.1.0", "directory": f"{self.home}/telemetry", "seconds": 180, "reserve_percent": 0,
                       "logs": {"agent": f"{self.home}/events", "audit": f"{self.home}/audit.log"}}
        self.now = START
        self.service = self.start()

    def start(self):
        s = telemetry.Service(self.config)
        s.machine, s.journal = Machine(), Journal(s.journal.cursor, s.journal.begin)
        self.addCleanup(lambda: [log.file.close() for log in s.logs.values() if log.file])
        self.addCleanup(lambda: s.chain.file and s.chain.file.close())
        return s

    def round(self, seconds=1, **options):
        self.now += seconds
        return self.service.round(self.now, **options)

    def files(self):
        """Return [(name, lines, SHA-256)] of the finished files."""
        found = []
        for path in sorted(glob.glob(f"{self.home}/telemetry/ready/*")):
            with open(path, "rb") as f:
                data = f.read()
            found.append((os.path.basename(path), [json.loads(line) for line in data.splitlines()], hashlib.sha256(data).hexdigest()))
        return found

    def lines(self, stream):
        return [line for _, lines, _ in self.files() for line in lines if line["stream"] == stream]

    def check_chain(self, first=1):
        former = None
        for number, (name, lines, value) in enumerate(self.files(), first):
            head = lines[0]
            self.assertRegex(name, rf"^telemetry-\d{{8}}T\d{{6}}Z-{number:08d}\.jsonl$")
            self.assertEqual((head["stream"], head["number"], head["former"], head["machine"]), ("file", number, former, "sensor-1"))
            former = value


class Files(Site):
    def test_each_file_names_the_one_before_it(self):
        for _ in range(12):
            self.round(60)
        self.check_chain()
        self.assertEqual([len([e for e in lines if e["stream"] == "metrics"]) for _, lines, _ in self.files()], [2, 3, 3, 3])

    def test_a_restart_continues_the_chain(self):
        self.service.journal.add("one", "c1")
        self.round()
        self.round(end=True)
        self.service = self.start()
        self.assertEqual(self.service.journal.cursor, "c1")
        self.round()
        self.round(end=True)
        self.assertEqual(len(self.files()), 2)
        self.check_chain()

    def test_a_power_failure_loses_and_doubles_nothing(self):
        self.service.journal.add("confirmed", "c1")
        self.round()
        self.service.save()
        self.service.journal.add("behind the state", "c2")
        self.round()
        self.service.chain.file.flush()
        self.service = self.start()  # without the end of the former run
        self.assertEqual(self.service.journal.cursor, "c1")
        self.service.journal.add("behind the state", "c2")
        self.round()
        self.round(end=True)
        self.check_chain()
        self.assertEqual([e["message"] for e in self.lines("journal")], ["confirmed", "behind the state"])

    def test_the_journal_begins_at_the_first_start(self):
        """The first inventory takes long. A restart before the first line of the journal keeps the time of the first start."""
        begin = self.service.journal.begin
        self.assertLessEqual(abs(begin - time.time()), 5)
        self.service.journal.begin = begin - 100
        self.service.save()
        self.service = self.start()
        self.assertEqual((self.service.journal.cursor, self.service.journal.begin), (None, begin - 100))
        self.service.journal.add("line", "c1")
        self.round()
        self.assertEqual(self.service.journal.begin, START)

    def test_a_failure_after_the_move_of_a_file(self):
        self.round()
        self.service.save()
        self.service.chain.close()  # and no state after it
        self.service = self.start()
        self.round()
        self.round(end=True)
        self.assertEqual(len(self.files()), 2)
        self.check_chain()

    def test_a_lost_state_begins_a_new_chain(self):
        self.round()
        self.round(end=True)
        former = self.files()[0][1][0]["chain"]
        os.remove(f"{self.home}/telemetry/state.json")
        self.service = self.start()
        self.round(200)
        self.round(end=True)
        heads = [lines[0] for _, lines, _ in self.files()]
        self.assertEqual([h["number"] for h in heads], [1, 1])
        self.assertEqual((heads[0]["chain"], heads[1]["chain"] == former), (former, False))


    def test_a_damaged_state_begins_a_new_chain(self):
        self.round()
        self.round(end=True)
        with open(f"{self.home}/telemetry/state.json", "w", encoding="utf-8") as f:
            f.write('{"chain": ')
        self.service = self.start()
        self.round(200)
        self.round(end=True)
        self.assertEqual([lines[0]["number"] for _, lines, _ in self.files()], [1, 1])
        self.assertIn("the state is not readable, and a new chain begins", self.lines("metrics")[-1]["problems"])


class Lines(Site):
    def test_logins_have_their_own_stream(self):
        self.service.boot = "b"
        self.service.journal.add("Accepted publickey for root", "c1", SYSLOG_FACILITY="4", _PID="17", SYSLOG_IDENTIFIER="sshd-session")
        self.service.journal.add([104, 255, 105], "c2", _SYSTEMD_UNIT="x.service", _BOOT_ID="former")
        self.service.journal.add(None, "c3")
        self.service.journal.waiting.append(b"no json")
        self.round()
        self.round(60)
        self.round(end=True)
        self.assertEqual([(e["message"], e["pid"], e["facility"]) for e in self.lines("logins")], [("Accepted publickey for root", 17, 4)])
        others = self.lines("journal")
        self.assertEqual([(e["message"], e.get("boot"), e.get("cut")) for e in others], [("h\\xffi", "former", None), ("", None, None)])
        self.assertEqual(len([p for e in self.lines("metrics") for p in e.get("problems", []) if p.startswith("journal: ")]), 1)

    def test_a_flood_of_one_stream_is_counted_and_leaves_the_others(self):
        self.service.allowances = {stream: telemetry.Allowance(20_000) for stream in telemetry.DAY}
        for n in range(200):
            self.service.journal.add("x" * 100, f"c{n}")
        self.service.journal.add("the login", "c200", SYSLOG_FACILITY="10")
        self.round()
        self.round(60)
        self.round(end=True)
        kept, left = len(self.lines("journal")), self.lines("metrics")[-1]["left_out"]["journal"]
        self.assertTrue(0 < kept < 20, kept)
        self.assertEqual(kept + left["lines"], 200)
        self.assertEqual([e["message"] for e in self.lines("logins")], ["the login"])
        self.assertEqual(self.service.journal.cursor, "c200")

    def test_logs_end_while_too_much_waits_and_the_metrics_continue(self):
        self.config["waiting_bytes"] = 100
        self.service = self.start()
        for _ in range(8):
            self.service.journal.add("a line", "c")
            self.round(60)
        self.round(end=True)
        metrics = self.lines("metrics")
        self.assertGreater(len(metrics), 6)
        self.assertTrue(metrics[-1]["waiting"]["full"])
        self.assertGreater(metrics[-1]["left_out"]["journal"]["lines"], 2)

    def test_a_long_line_is_cut(self):
        data = telemetry.encode({"@timestamp": "t", "stream": "audit", "request": '"\\' * 100_000})
        line = json.loads(data)
        self.assertLessEqual(len(data), telemetry.LINE)
        self.assertEqual((line["cut"], line["stream"], line["bytes"] > 100_000), (True, "audit", True))

    def test_values_of_secrets_are_masked(self):
        for message, value in (
                ("COMMAND=/usr/bin/mysql -u root --password=hunter2 db", "hunter2"), ("COMMAND=/usr/bin/x --token hunter2 -v", "hunter2"),
                ("AWS_SECRET_ACCESS_KEY=hunter2 started", "hunter2"), (json.dumps({"password": "hunter2" + " and more"}), "hunter2"),
                ("curl https://user:hunter2@example.org/", "hunter2"), ("Authorization: Bearer hunter2hunter2", "hunter2"),
                ("POST log=admin&pwd=hunter2&x=1", "hunter2")):
            self.assertNotIn(value, telemetry.mask(message))
            self.assertIn("[masked]", telemetry.mask(message))
        for message in ("Failed password for invalid user admin from 192.0.2.7 port 40000 ssh2", "root : PWD=/root ; USER=root ; COMMAND=/usr/bin/id",
                        "Accepted publickey for lab from 192.0.2.7: ED25519 SHA256:abc", "pam_unix(sudo:session): session opened for user root"):
            self.assertEqual(telemetry.mask(message), message)

    def test_the_lag_is_in_the_metrics(self):
        for more in (True, False):
            self.service.journal.more, self.service.journal.begin = more, int(time.time()) - 500
            self.round(60)
            self.service.journal.more = False
        self.round(end=True)
        lags = [e["lag"] for e in self.lines("metrics")]
        self.assertTrue(499 <= lags[0] <= 502 and lags[1] == 0, lags)

    def test_masking_takes_no_long_time(self):
        for part in ("1", "-", "a-", "pass", "://a:", "token=", '"', "password "):
            begin = time.monotonic()
            telemetry.mask((part * 4096)[:4096])
            self.assertLess(time.monotonic() - begin, 0.5, part)


class Follow(unittest.TestCase):
    """The program journalctl, replaced by one that prints what the test gives."""

    def journal(self, script, cursor=None):
        journal, popen = telemetry.Journal(cursor, 1000), subprocess.Popen
        self.commands = []

        def start(command, **options):
            self.commands.append(command)
            return popen([sys.executable, "-c", script], **options)
        self.addCleanup(setattr, telemetry.subprocess, "Popen", popen)
        telemetry.subprocess.Popen = start
        self.addCleanup(lambda: journal.process and journal.process.stdout.close())
        self.addCleanup(journal.stop)
        return journal

    def test_a_line_of_many_megabytes_is_left_out(self):
        journal = self.journal("import sys, time; sys.stdout.write('one\\n' + 'x' * (5 << 20) + '\\ntwo\\n'); sys.stdout.flush(); time.sleep(20)")
        found, end, longest = [], time.monotonic() + 10, 0
        while found[-1:] != [b"two"] and time.monotonic() < end:
            found += journal.lines()
            longest = max(longest, len(journal.rest))
            time.sleep(0.01)
        self.assertEqual((found, longest <= telemetry.PIECE), ([b"one", b"two"], True))
        self.assertIn("left out", journal.lost)

    def test_many_lines_are_read_without_a_pause(self):
        journal = self.journal("import time\nfor n in range(20000): print('x' * 100)\nimport sys; sys.stdout.flush(); time.sleep(20)")
        count, end, more = 0, time.monotonic() + 10, 0
        while count < 20000 and time.monotonic() < end:
            count += len(journal.lines())
            more += journal.more
            time.sleep(0 if journal.more else 0.05)
        self.assertEqual((count, more > 0), (20000, True))
        journal.lines()
        self.assertFalse(journal.more)

    def test_a_program_that_ends_starts_again_after_a_pause(self):
        journal = self.journal("print('line')", "c1")
        found, end = [], time.monotonic() + 5
        while not journal.lost and time.monotonic() < end:
            found += journal.lines()
        self.assertEqual((found, journal.lines(), len(self.commands)), ([b"line"], [], 1))
        self.assertEqual(self.commands[0][-2:], ["--after-cursor", "c1"])
        journal.begun -= 11
        journal.lines()
        self.assertEqual(len(self.commands), 2)

    def test_without_a_position_it_begins_at_a_time(self):
        journal = self.journal("import time; time.sleep(20)")
        journal.lines()
        self.assertEqual(self.commands[0][-2:], ["--since", "@1000"])


class Logs(Site):
    def write(self, name, *lines, mode="a"):
        with open(f"{self.home}/{name}", mode, encoding="utf-8") as f:
            f.write("".join(f"{line}\n" for line in lines))

    def today(self):
        return time.strftime("events/%Y%m%d.jsonl", time.gmtime())

    def finish(self):
        self.round()
        self.round(60)
        self.round(end=True)

    def test_events_and_requests(self):
        self.round()
        self.write(self.today(), json.dumps({"@timestamp": "t", "event": "dropped", "source": "x"}), "no json", "[1]")
        self.write("audit.log", json.dumps({"kind": "Event", "requestReceivedTimestamp": "r", "verb": "get"}))
        self.finish()
        events = self.lines("events")
        self.assertEqual({k: events[0][k] for k in ("@timestamp", "stream", "service", "event", "source")},
                         {"@timestamp": "t", "stream": "events", "service": "agent", "event": "dropped", "source": "x"})
        self.assertEqual([e["text"] for e in events[1:]], ["no json", "[1]"])
        self.assertEqual([(e["@timestamp"], e["request"]) for e in self.lines("audit")], [("r", {"verb": "get"})])

    def test_a_replaced_log_is_read_to_its_end(self):
        self.write("audit.log", '{"n": 0}')
        self.service = self.start()  # the first run began without this file, and has read nothing
        self.round()
        self.write("audit.log", '{"n": 1}')
        os.rename(f"{self.home}/audit.log", f"{self.home}/audit-1.log")
        self.write("audit.log", '{"n": 2}')
        self.round()
        self.finish()
        self.assertEqual([e["request"]["n"] for e in self.lines("audit")], [0, 1, 2])

    def test_a_log_that_was_replaced_during_a_restart(self):
        self.write("audit.log", '{"n": 1}')
        self.round()
        self.round(end=True)
        self.write("audit.log", '{"n": 2}')
        os.rename(f"{self.home}/audit.log", f"{self.home}/audit-1.log")
        self.write("audit.log", '{"n": 3}')
        self.service = self.start()
        self.round(200)
        self.finish()
        self.assertEqual([e["request"]["n"] for e in self.lines("audit")], [1, 2, 3])

    def test_the_first_run_begins_at_the_end_of_a_log(self):
        os.remove(f"{self.home}/telemetry/state.json")
        self.write("audit.log", '{"n": 1}')
        self.service = self.start()
        self.write("audit.log", '{"n": 2}')
        self.finish()
        self.assertEqual([e["request"]["n"] for e in self.lines("audit")], [2])

    def test_a_shortened_or_planted_log_is_reported(self):
        self.write("audit.log", '{"n": 1}', '{"n": 2}')
        self.round()
        self.write("audit.log", '{"n": 3}', mode="w")
        self.round()
        os.symlink("/etc/passwd", f"{self.home}/{self.today()}")
        self.finish()
        problems = " ".join(p for e in self.lines("metrics") for p in e.get("problems", []))
        self.assertIn("audit: the file is shorter than before", problems)
        self.assertIn("agent: ", problems)
        self.assertEqual([e["request"]["n"] for e in self.lines("audit")], [1, 2, 3])
        self.assertEqual(self.lines("events"), [])


class Inventory(Site):
    def test_a_change_is_written_at_the_next_examination(self):
        self.round()
        self.round(telemetry.CHECK)
        self.service.machine.found["keys"] = {"/root/.ssh/authorized_keys": ["SHA256:x attacker"]}
        self.round(telemetry.CHECK)
        self.round(telemetry.REPEAT)
        self.round(end=True)
        self.assertEqual([(e["reason"], e["changed"], "keys" in e, "listening" in e) for e in self.lines("inventory")],
                         [("start", [], True, True), ("change", ["keys"], True, False), ("hour", [], True, True)])

    def test_a_long_inventory_is_divided(self):
        found = {"files": {f"/etc/{n:050d}": "a" * 64 for n in range(3000)}, "modules": ["x"]}
        lines = telemetry.inventory_lines({"stream": "inventory"}, found)
        self.assertTrue(all(len(telemetry.encode(line)) <= telemetry.LINE and "cut" not in line for line in lines))
        files = {}
        for line in lines:
            files.update(line.get("files", {}))
        self.assertEqual((files, [line["modules"] for line in lines if "modules" in line]), (found["files"], [["x"]]))
        lines = telemetry.inventory_lines({"stream": "inventory"}, {"files": {f"/etc/{n:050d}": "a" * 64 for n in range(30_000)}})
        self.assertEqual((len(lines), lines[-1]["cut"]), (telemetry.PARTS + 1, True))

    def test_an_inventory_that_changes_without_an_end_is_limited(self):
        self.service.allowances["inventory"] = telemetry.Allowance(20_000)
        for n in range(60):
            self.service.machine.found["keys"] = {"x": [f"{n} " + "a" * 200]}
            self.round(telemetry.CHECK)
        self.round(60)
        self.round(end=True)
        kept, left = len(self.lines("inventory")), self.lines("metrics")[-1]["left_out"]["inventory"]["lines"]
        self.assertTrue(0 < kept < 10 and kept + left == 60, (kept, left))

    def test_a_directory_with_very_many_files(self):
        limit, telemetry.FILES, count, telemetry.ENTRIES = telemetry.FILES, 3, telemetry.ENTRIES, 4
        self.addCleanup(setattr, telemetry, "FILES", limit)
        self.addCleanup(setattr, telemetry, "ENTRIES", count)
        os.makedirs(f"{self.home}/many")
        os.symlink("/", f"{self.home}/many/root")  # a link that a search must not follow
        for n in range(9):
            with open(f"{self.home}/many/{n}", "wb") as f:
                f.write(b"a")
        m = telemetry.Machine({"patterns": [f"{self.home}/many/**"], "folders": {"many": f"{self.home}/many"}})
        self.assertEqual((len(m.files()), m.files()[f"{self.home}/many/**"]), (4, "more than 3 files"))
        self.assertEqual({k: m.folders()["many"][k] for k in ("files", "more")}, {"files": 4, "more": True})

    def test_a_damaged_result_of_the_collection(self):
        os.makedirs(f"{self.home}/state")
        for name, data in (("a", '{"last_success": "t", "problems": ["x"], "known": {}}'), ("b", "{"), ("c", "[]")):
            with open(f"{self.home}/state/{name}.json", "w", encoding="utf-8") as f:
                f.write(data)
        found = telemetry.Machine({"collection": {"recordings": f"{self.home}/state"}}).collection()
        self.assertEqual((found["a"]["recordings"]["problems"], found["b"], found["c"]), (["x"], *[{"recordings": {"unreadable": e}} for e in ("JSONDecodeError", "AttributeError")]))

    def test_the_parts_of_this_machine(self):
        """Each function runs on the machine of the test. Those that need rights or programs can fail, and the others have a result."""
        config = {"disks": ["/"], "units": ["cron.service"], "folders": {"here": self.home}, "patterns": [f"{self.home}/files/**"]}
        os.makedirs(f"{self.home}/files/sub")
        with open(f"{self.home}/files/sub/a", "w", encoding="utf-8") as f:
            f.write("a")
        os.symlink("/etc/shadow", f"{self.home}/files/link")
        os.mkfifo(f"{self.home}/files/pipe")
        m = telemetry.Machine(config)
        found = m.metrics()
        for name in ("uptime", "load", "processes", "cpu", "memory", "disk", "io", "network", "clock", "folders"):
            self.assertIn(name, found, found.get("errors"))
        self.assertGreater(found["memory"]["available"], 0)
        found = m.inventory()
        self.assertEqual(found["files"], {f"{self.home}/files/sub/a": hashlib.sha256(b"a").hexdigest(), f"{self.home}/files/link": "-> /etc/shadow",
                                          f"{self.home}/files/pipe": "not read, 0 bytes"})
        self.assertIn("root", found["accounts"])
        self.assertNotIn("$", json.dumps(found["accounts"]))

    def test_rules_without_the_random_names_of_k3s(self):
        def sums(*tables):
            telemetry.run = lambda *_: "".join(f"table {name} {{\n{body}}}\n" for name, body in tables)
            return telemetry.Machine.rules()
        self.addCleanup(setattr, telemetry, "run", telemetry.run)
        chain = "\tchain KUBE-POD-FW-{0} {{\n\t\tip saddr 10.42.0.{1} accept\n\t}}\n\n"
        first = sums(("ip filter", chain.format("A" * 16, 2) + chain.format("B" * 16, 3)), ("inet holoscope", "\ta\n\tb\n"))
        self.assertEqual(sums(("ip filter", chain.format("C" * 16, 3) + chain.format("D2" * 8, 2)), ("inet holoscope", "\ta\n\tb\n")), first)
        other = sums(("ip filter", chain.format("A" * 16, 2) + chain.format("B" * 16, 4)), ("inet holoscope", "\tb\n\ta\n"))
        self.assertTrue(other["ip filter"] != first["ip filter"] and other["inet holoscope"] != first["inet holoscope"])

    def test_a_changed_file_gets_a_new_checksum(self):
        path = f"{self.home}/program"
        m = telemetry.Machine({"patterns": [path]})
        for data in (b"one", b"two"):
            with open(path, "wb") as f:
                f.write(data)
            self.assertEqual(m.files(), {path: hashlib.sha256(data).hexdigest()})

    def test_keys_have_a_fingerprint(self):
        key = f"{self.home}/id"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "a person", "-f", key], check=True)
        os.makedirs(f"{self.home}/.ssh")
        with open(f"{key}.pub", encoding="utf-8") as f, open(f"{self.home}/.ssh/authorized_keys", "w", encoding="utf-8") as out:
            out.write(f'# a comment\nrestrict,command="x y" {f.read()}broken line\n')
        expected = subprocess.run(["ssh-keygen", "-l", "-f", f"{key}.pub"], capture_output=True, text=True, check=True).stdout.split()[1]
        real = telemetry.pwd.getpwall
        self.addCleanup(setattr, telemetry.pwd, "getpwall", real)
        telemetry.pwd.getpwall = lambda: [real()[0].__class__(("x", "x", 1, 1, "", self.home, "/bin/sh"))]
        self.assertEqual(telemetry.Machine({}).keys(), {f"{self.home}/.ssh/authorized_keys": [f"{expected} a person"]})
        os.remove(f"{self.home}/.ssh/authorized_keys")
        os.mkfifo(f"{self.home}/.ssh/authorized_keys")  # reading it must not wait for a writer
        self.assertEqual(telemetry.Machine({}).keys(), {})


class Documents(unittest.TestCase):
    """docs/telemetry.md has the fields and the limits of the program and of the playbook."""

    @classmethod
    def setUpClass(cls):
        with open(os.path.join(ROOT, "docs", "telemetry.md"), encoding="utf-8") as f:
            cls.text = f.read()

    def names(self, heading):
        """Names in the first column of the table below a heading."""
        table = self.text.split(f"\n## {heading}\n")[1].split("\n## ")[0]
        return {name for row in re.findall(r"^\| (`.+?) \|", table, re.M) for name in re.findall(r"`(\w+)`", row)}

    def test_streams_and_fields(self):
        machine = telemetry.Machine({"tunnel": {"interface": "x"}, "folders": {}, "collection": {}, "upload": {}, "cluster": {}, "disks": [], "units": [], "patterns": []})
        parts = []
        machine.collect = lambda functions: parts.append(set(functions)) or {}
        machine.metrics()
        machine.inventory()
        self.assertEqual(self.names("Metrics") - {"connections", "waiting", "lag", "left_out", "errors", "problems"}, (parts[0] - {"connections"}) | {"folders", "collection", "upload", "cluster"})
        self.assertEqual(self.names("Inventory"), parts[1])
        self.assertEqual(self.names("Files") - {"stream", "chain", "former"}, {"file", "metrics", *telemetry.DAY})

    def test_limits(self):
        with open(os.path.join(ROOT, "roles", "telemetry", "files", "holoscope-telemetry.service"), encoding="utf-8") as f:
            service = f.read()
        with open(os.path.join(ROOT, "roles", "telemetry", "tasks", "controller.yml"), encoding="utf-8") as f:
            controller = f.read()
        self.assertIn("5 % of one processor, 128 MB", self.text)
        self.assertTrue("CPUQuota=5%" in service and "MemoryMax=128M" in service)
        self.assertIn("`journal` 90 MiB, `events` 50 MiB, `logins`, `audit` and `inventory` 20 MiB each", self.text)
        self.assertEqual({k: v >> 20 for k, v in telemetry.DAY.items()}, {"journal": 90, "events": 50, "logins": 20, "audit": 20, "inventory": 20})
        self.assertIn("512 MiB in a day, and 5 % of its disk", self.text)
        self.assertTrue("'day_bytes': 512 * 1048576" in controller and "'sensor_percent': 5" in controller and "'largest': 32 * 1048576" in controller)
        self.assertIn(f"every {telemetry.CHECK // 60} minutes", self.text)
        self.assertLess(telemetry.LINE, 64 << 10)


if __name__ == "__main__":
    unittest.main()
