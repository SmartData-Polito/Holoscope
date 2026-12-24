"""Commands of the sensor and the file of the events, with programs and directories in place of those of a sensor."""
import contextlib
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
from holoscope import alive, config, system  # noqa: E402


class System(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name

    def replace(self, name, value):
        self.addCleanup(setattr, system, name, getattr(system, name))
        setattr(system, name, value)

    def test_a_command_that_does_not_end_is_killed(self):
        self.replace("TIMEOUT", 0.3)
        for check in (True, False):
            begin = time.monotonic()
            with self.assertRaisesRegex(RuntimeError, "sleep 30: no end"):
                system.run(["sleep", "30"], check=check)
            self.assertLess(time.monotonic() - begin, 5)

    def test_a_round_is_reported_in_the_time_of_a_file(self):
        path = os.path.join(self.folder, "alive")
        self.assertIsNone(system.silence(path))
        system.alive(path)
        self.assertEqual(system.silence(path), 0)
        os.utime(path, (time.time() - 500, time.time() - 500))
        self.assertIn(system.silence(path), (500, 501))
        system.alive(path)
        self.assertEqual(system.silence(path), 0)
        system.alive(os.path.join(self.folder, "absent", "alive"))  # outside a pod there is no directory, and no file
        self.assertFalse(os.path.exists(os.path.join(self.folder, "absent")))

    def test_a_round_is_reported_to_systemd(self):
        path = os.path.join(self.folder, "notify")
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as receiver:
            receiver.bind(path)
            receiver.settimeout(2)
            self.addCleanup(os.environ.pop, "NOTIFY_SOCKET", None)
            os.environ["NOTIFY_SOCKET"] = path
            system.alive(os.path.join(self.folder, "absent", "alive"))
            self.assertEqual(receiver.recv(64), b"WATCHDOG=1")

    def test_a_report_that_fails_is_written_once(self):
        self.addCleanup(os.environ.pop, "NOTIFY_SOCKET", None)
        self.addCleanup(alive.failed.clear)
        os.environ["NOTIFY_SOCKET"] = os.path.join(self.folder, "absent")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            for _ in range(3):
                system.alive(os.path.join(self.folder, "alive"))
        (line,) = out.getvalue().splitlines()
        self.assertEqual(json.loads(line)["event"], "alive-not-reported")

    def test_the_check_of_a_pod_fails_without_a_recent_round(self):
        self.addCleanup(setattr, alive, "FILE", alive.FILE)
        alive.FILE = os.path.join(self.folder, "alive")

        def check():
            try:
                alive.main()
            except SystemExit as ended:
                return ended.code
            return None

        self.assertIn("no round", check())
        system.alive()
        self.assertIsNone(check())
        old = time.time() - alive.STALE - 1
        os.utime(alive.FILE, (old, old))
        self.assertRegex(check(), "no round for 18[12] seconds")

    def test_the_check_of_a_pod_loads_no_other_module_of_the_program(self):
        """The kubelet starts the check every 30 seconds."""
        root = os.path.join(os.path.dirname(__file__), "..", "..")
        loaded = subprocess.run([sys.executable, "-B", "-P", "-c", "import sys, holoscope.alive; print(sorted(m for m in sys.modules if m.startswith('holoscope')))"],
                                capture_output=True, text=True, cwd=root, env={**os.environ, "PYTHONPATH": root})
        self.assertEqual(loaded.stdout.strip(), "['holoscope', 'holoscope.alive']", loaded.stderr)

    def nft(self, script):
        """Put a program "nft" with this shell text first in the search path."""
        path = os.path.join(self.folder, "nft")
        with open(path, "w", encoding="utf-8") as f:
            f.write("#!/bin/sh\n" + script)
        os.chmod(path, 0o755)
        self.addCleanup(os.environ.__setitem__, "PATH", os.environ["PATH"])
        os.environ["PATH"] = self.folder + os.pathsep + os.environ["PATH"]

    def test_a_failure_of_nft_is_not_an_empty_answer(self):
        """An empty answer would mean that the kernel has no entries, and the agent would count all of them again later."""
        self.nft('echo "Error: Could not process rule: Resource temporarily unavailable" >&2; exit 1\n')
        for read in (lambda: system.nft_json("list", "tables"), system.refused_connections, system.chains, system.counters):
            with self.assertRaisesRegex(RuntimeError, "Resource temporarily unavailable"):
                read()

    def test_a_table_that_the_kernel_lacks_has_no_counters(self):
        tables = {"nftables": [{"metainfo": {}}, {"table": {"family": "inet", "name": "holoscope"}}]}
        listed = {"nftables": [{"counter": {"name": "denied", "table": "holoscope", "packets": 3, "bytes": 180}}]}
        self.nft(f"""case "$*" in
"-j list tables") echo '{json.dumps(tables)}' ;;
"-j list counters table inet holoscope") echo '{json.dumps(listed)}' ;;
*) echo "Error: No such file or directory" >&2; exit 1 ;;
esac
""")
        self.assertEqual(system.counters(), {"denied": (3, 180)})
        self.assertEqual(system.counters("netdev holoscope_count"), {})

    def test_the_events_of_a_day_have_a_limit(self):
        self.replace("EVENTS", os.path.join(self.folder, "events"))
        self.replace("DAY", 2000)
        journal = io.StringIO()
        with contextlib.redirect_stdout(journal):
            for number in range(100):
                system.log({"event": "test", "number": number})
        (name,) = os.listdir(system.EVENTS)
        with open(os.path.join(system.EVENTS, name), encoding="utf-8") as f:
            stored = [json.loads(line) for line in f]
        printed = [json.loads(line) for line in journal.getvalue().splitlines()]
        self.assertEqual([e["number"] for e in printed if e["event"] == "test"], list(range(100)))
        self.assertEqual([e["event"] for e in stored if e["event"] != "test"], ["events-not-stored"])
        self.assertEqual((stored[-1]["event"], stored[-1]["bytes"], stored[-1] in printed), ("events-not-stored", 2000, True))
        self.assertEqual([e["number"] for e in stored[:-1]], list(range(len(stored) - 1)))
        size = os.path.getsize(os.path.join(system.EVENTS, name))
        self.assertTrue(2000 <= size < 2000 + 200, size)

    def test_a_link_or_a_pipe_in_place_of_the_events_receives_nothing(self):
        """The user of the export can write to the directories of the events of the pods, which are root."""
        self.replace("EVENTS", os.path.join(self.folder, "events"))
        os.mkdir(system.EVENTS)
        path, other = os.path.join(system.EVENTS, time.strftime("%Y%m%d.jsonl", time.gmtime())), os.path.join(self.folder, "other")
        with open(other, "w", encoding="utf-8") as f:
            f.write("{}\n")
        for place in (lambda: os.symlink(other, path), lambda: os.symlink(os.path.join(self.folder, "absent"), path), lambda: os.mkfifo(path)):
            place()
            journal = io.StringIO()
            with contextlib.redirect_stdout(journal):
                system.log({"event": "test"})
            self.assertEqual([json.loads(line)["event"] for line in journal.getvalue().splitlines()], ["test", "event-not-stored"])
            os.remove(path)
        with open(other, encoding="utf-8") as f:
            self.assertEqual(f.read(), "{}\n")
        self.assertEqual(sorted(os.listdir(self.folder)), ["events", "other"])
        with contextlib.redirect_stdout(io.StringIO()):
            system.log({"event": "test"})
        with open(path, encoding="utf-8") as f:
            self.assertEqual(json.loads(f.read())["event"], "test")

    def test_the_proxy_delay_of_an_interface_with_a_dot(self):
        """sysctl takes the dot in "wan.100" for the separator of its names."""
        commands = []
        self.replace("run", lambda command, text=None, check=True: commands.append(command) or "")
        self.replace("NEIGHBOURS", self.folder)
        os.mkdir(os.path.join(self.folder, "wan.100"))
        with open(os.path.join(self.folder, "wan.100", "proxy_delay"), "w", encoding="ascii") as f:
            f.write("80\n")
        system.take_addresses(config.Sensor({"interface": "wan.100", "routed": ["203.0.113.0/24"],
                                             "management": [{"port": 22, "sources": ["192.0.2.1"]}]}))
        with open(os.path.join(self.folder, "wan.100", "proxy_delay"), encoding="ascii") as f:
            self.assertEqual(f.read(), "0\n")
        self.assertEqual([c for c in commands if any("proxy_delay" in word for word in c)], [])
        self.assertIn(["sysctl", "-qw", "net.ipv4.ip_forward=1"], commands)

    def test_the_pause_before_a_start_grows_to_a_minute(self):
        restarts, pauses = system.Restarts(), []
        for _ in range(9):
            restarts.begin()
            restarts.end(True)
            pauses.append(round(restarts.next - time.monotonic()))
        self.assertEqual(pauses, [0, 1, 2, 4, 8, 16, 32, 60, 60])
        self.assertFalse(restarts.due())
        restarts.begin()
        restarts.started -= system.RETRY  # a run of a minute
        restarts.end(True)
        self.assertTrue(restarts.due())
        restarts.begin()
        restarts.end(True)
        restarts.begin()
        restarts.end(False)  # stopped by the service
        self.assertTrue(restarts.due())


if __name__ == "__main__":
    unittest.main()
