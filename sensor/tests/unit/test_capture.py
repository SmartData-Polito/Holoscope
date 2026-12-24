import collections
import json
import os
import random
import signal
import struct
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
from holoscope import capture, config, system  # noqa: E402


def pcap(*packets, seconds=1_790_000_000):
    return struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1) + b"".join(
        struct.pack("<IIII", seconds + i, 0, len(p), len(p)) + p for i, p in enumerate(packets))


def pcapng(*packets, seconds=1_790_000_000, resolution=9):
    """dumpcap declares nanoseconds (9). Without a declaration (None) the unit is a microsecond."""
    out = struct.pack("<III", 0x0a0d0d0a, 28, 0x1a2b3c4d) + bytes(12) + struct.pack("<I", 28)
    options = b"" if resolution is None else struct.pack("<HH4sHHB3xHH", 2, 3, b"wan", 9, 1, resolution, 0, 0)
    units = {None: 10**6, 0x94: 2**20}.get(resolution) or 10**resolution
    out += struct.pack("<IIHHI", 1, 20 + len(options), 1, 0, 0) + options + struct.pack("<I", 20 + len(options))
    for i, p in enumerate(packets):
        body = p.ljust(len(p) + 3 & ~3, b"\0")
        stamp, length = (seconds + i) * units, 32 + len(body)
        out += struct.pack("<IIIIIII", 6, length, 0, stamp >> 32, stamp & 0xffffffff, len(p), len(p)) + body + \
            struct.pack("<I", length)
    return out


def frame(source, destination):
    return bytes(12) + b"\x08\x00" + bytes(12) + bytes(map(int, source.split("."))) + bytes(map(int, destination.split(".")))


def logged(rule):
    prefix = rule.encode() + b"\0"
    return bytes(4) + struct.pack("<HH", 8, 1) + bytes(4) + \
        struct.pack("<HH", 4 + len(prefix), 10) + prefix.ljust(len(prefix) + 3 & ~3, b"\0") + struct.pack("<HH", 24, 9) + bytes(20)


class Mode(unittest.TestCase):
    def test_packets_are_complete_while_the_disk_has_space(self):
        s = config.CAPTURE
        self.assertEqual([capture.mode(s, p) for p in (100, 25, 24, 10, 9)], ["full", "full", "reduced", "reduced", "paused"])

    def test_the_mode_does_not_flap(self):
        s = config.CAPTURE
        self.assertEqual([capture.mode(s, p, "reduced") for p in (24, 26, 29, 30)], ["reduced", "reduced", "reduced", "full"])
        self.assertEqual([capture.mode(s, p, "paused") for p in (9, 14, 15, 29, 30)],
                         ["paused", "paused", "reduced", "reduced", "full"])

    def test_limits_must_be_in_order(self):
        with self.assertRaises(config.ConfigError):
            config.Sensor({"interface": "wan", "routed": ["203.0.113.0/24"], "management": [{"port": 22, "sources": ["192.0.2.1"]}],
                         "capture": {"paused_below_percent": 30}})


class Files(unittest.TestCase):
    def test_damaged_files_are_kept_and_reported(self):
        """After a power failure the content can be anything. Every file must reach ready/, without an exception."""
        good = {"pcap": pcap(*[logged("denied")] * 4), "pcapng": pcapng(*[frame("192.0.2.1", "203.0.113.9")] * 4)}
        chance, events = random.Random(1), []
        contents = [bytes(4096), b"x" * 100, good["pcapng"] + bytes(4096), good["pcap"] + bytes(1 << 24)]
        for _ in range(300):
            for data in good.values():
                damaged = bytearray(data)
                for _ in range(chance.randint(1, 4)):
                    damaged[chance.randrange(len(damaged))] = chance.randrange(256)
                contents.append(bytes(damaged))
        with tempfile.TemporaryDirectory() as folder:
            sensor = config.Sensor({"interface": "wan", "routed": ["203.0.113.0/24"], "capture": {"directory": folder},
                                "management": [{"port": 22, "sources": ["192.0.2.1"]}]})
            service = capture.Service(sensor, events.append)
            for recording in (service.traffic, service.dropped):
                for i, data in enumerate(contents):
                    with open(os.path.join(recording.active, f"{i:04}.x"), "wb") as f:
                        f.write(data)
                recording.collect()
                self.assertEqual(os.listdir(recording.active), [])
            self.assertEqual(len(os.listdir(service.traffic.ready)), 2 * len(contents))
        self.assertEqual(len(events), 2 * len(contents))
        self.assertEqual(["unreadable" in e for e in events[:4]], [True, True, False, False])
        self.assertEqual([e.get("truncated") for e in events[:4]], [None, None, 4096, 1 << 24])

    def test_time_units(self):
        for resolution in (None, 6, 9, 0x94):
            data = pcapng(frame("192.0.2.1", "203.0.113.9"), resolution=resolution)
            self.assertEqual([t for t, _ in capture.packets(data)], [1_790_000_000], resolution)

    def test_both_formats(self):
        for build in (pcap, pcapng):
            data = build(frame("192.0.2.1", "203.0.113.9"), frame("203.0.113.9", "192.0.2.1"))
            self.assertEqual([p[26:30] for _, p in capture.packets(data)], [bytes([192, 0, 2, 1]), bytes([203, 0, 113, 9])])
            self.assertEqual([t for t, _ in capture.packets(data)], [1_790_000_000, 1_790_000_001])

    def test_a_file_that_ends_in_a_packet_has_the_packets_before_it(self):
        one, other = frame("192.0.2.1", "203.0.113.9"), frame("203.0.113.9", "192.0.2.1")
        for build in (pcap, pcapng):
            data = build(one, other)
            size = len(data) - len(build(one))  # bytes of the second packet in the file
            for cut in range(1, size):
                rest = []
                found = [p[26:30] for _, p in capture.packets(data[:-cut], rest)]
                self.assertEqual((found, rest), ([bytes([192, 0, 2, 1])], [size - cut]), (build.__name__, cut))
            for content, behind in ((data, 0), (data + bytes(100), 100)):  # zeros follow the packets after a power failure
                rest = []
                self.assertEqual((len(list(capture.packets(content, rest))), rest), (2, [behind]), build.__name__)

    def test_a_truncated_file_is_reported(self):
        events, complete = [], pcapng(*[frame("192.0.2.1", "203.0.113.9")] * 2)
        with tempfile.TemporaryDirectory() as folder:
            sensor = config.Sensor({"interface": "wan", "routed": ["203.0.113.0/24"], "capture": {"directory": folder},
                                "management": [{"port": 22, "sources": ["192.0.2.1"]}]})
            recording = capture.Service(sensor, events.append).traffic
            for number, data in enumerate((complete, complete[:-7], complete + bytes(512))):
                with open(os.path.join(recording.active, f"traffic_0000{number}.pcapng"), "wb") as f:
                    f.write(data)
            recording.collect()
        self.assertEqual([(e["packets_in"], e.get("truncated")) for e in events], [(2, None), (1, 61), (2, 512)])
        self.assertEqual([e for e in events if "unreadable" in e], [])

    def test_the_sequence_number_of_dumpcap_gives_the_order(self):
        """The file that dumpcap writes is the last one, whatever the times of the files say. tcpdump has no number."""
        with tempfile.TemporaryDirectory() as folder:
            sensor = config.Sensor({"interface": "wan", "routed": ["203.0.113.0/24"], "capture": {"directory": folder},
                                "management": [{"port": 22, "sources": ["192.0.2.1"]}]})
            service = capture.Service(sensor, lambda e: None)
            for recording, names in ((service.traffic, ["traffic_99999_20261220100000.pcapng", "traffic_100000_20261220090000.pcapng"]),
                                     (service.dropped, ["dropped-20261220110000.pcap", "dropped-20261220100000.pcap"])):
                for number, name in enumerate(names):  # the times: dumpcap in the reverse order, tcpdump in this order
                    with open(os.path.join(recording.active, name), "wb"):
                        pass
                    changed = 1_797_000_000 + number * (-1 if recording.name == "traffic" else 1)
                    os.utime(os.path.join(recording.active, name), (changed, changed))
                self.assertEqual(recording.finished(), names)
                recording.process = True
                self.assertEqual(recording.finished(), names[:1])

    def test_rule_of_a_dropped_packet(self):
        s = capture.Service.dropped_summary(capture.packets(pcap(logged("denied"), logged("client_concurrent"), logged("denied"))))
        self.assertEqual((s["packets"], s["rules"]), (3, {"denied": 2, "client_concurrent": 1}))


class Counting(unittest.TestCase):
    def test_every_frame_has_one_category(self):
        sensor = config.Sensor({"interface": "wan", "routed": ["203.0.113.0/24"],
                            "control": {"controller": "10.99.0.1", "endpoint": "198.18.0.10"}}, ["198.51.100.2"])
        text = capture.counting(sensor)
        for direction in ("in", "out"):
            chain = text.split(f"  chain {direction} {{")[1].split("\n  }")[0].strip().split("\n")[1:]
            order = [line.split("counter name ")[1].split()[0] for line in chain]
            self.assertEqual(order[4:6], ["captured_out", "captured_in"])
            self.assertEqual(order[:4] + order[6:], [f"{n}_{direction}" for n in ("control", "control", "sensor", "sensor",
                                                                                 "ipv6", "arp", "other")])
            self.assertTrue(all(line.endswith("accept") for line in chain[:-1]))


class Service(unittest.TestCase):
    """Uses programs in place of dumpcap and tcpdump that write files in the same way."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder, self.events, self.seen = folder.name, [], {}
        path = os.environ["PATH"]
        self.addCleanup(os.environ.update, PATH=path)
        os.environ["PATH"] = folder.name + ":" + path
        sensor = config.Sensor({"interface": "wan", "routed": ["203.0.113.0/24"], "management": [{"port": 22, "sources": ["192.0.2.1"]}],
                            "capture": {"directory": os.path.join(self.folder, "data")}})
        self.program("tcpdump", 'for a; do last=$a; done; : > "${last/\\%*/1.pcap}"; trap "exit 0" TERM; while :; do sleep 0.02; done')
        self.program("conntrack", 'trap "exit 0" TERM; while :; do sleep 0.02; done')
        self.service = capture.Service(sensor, self.events.append, counters=lambda: self.seen, sources=os.path.join(self.folder, "sources.json"))
        self.service.free_percent = lambda: self.free
        self.free = 50
        self.addCleanup(self.service.dropped.stop)
        self.addCleanup(self.service.traffic.stop)
        self.addCleanup(self.service.connections.stop, 0)

    def program(self, name, body):
        path = os.path.join(self.folder, name)
        with open(path, "w", encoding="utf-8") as f:
            f.write(f"#!/bin/bash\n{body}\n")
        os.chmod(path, 0o755)

    def recorder(self, *files):
        """A dumpcap that has written these files. The last one is still open."""
        lines = ['for a; do [[ $a == */active/* ]] && base=${a%.pcapng}; done']
        for i, content in enumerate(files, 1):
            with open(os.path.join(self.folder, f"content{i}"), "wb") as f:
                f.write(content)
            lines.append(f'cp "{self.folder}/content{i}" "${{base}}_0000{i}.pcapng"; sleep 0.02')
        self.program("dumpcap", "\n".join(lines + ['trap "exit 0" TERM', "while :; do sleep 0.02; done"]))

    def test_the_service_reports_each_round_and_each_file_of_a_former_run(self):
        reports = []
        self.addCleanup(setattr, system, "alive", system.alive)
        system.alive = lambda: reports.append(len(self.events))
        self.addCleanup(signal.signal, signal.SIGTERM, signal.getsignal(signal.SIGTERM))
        for name in ("a", "b"):
            with open(os.path.join(self.service.traffic.active, name), "wb") as f:
                f.write(b"no capture file")
        self.service.nft = lambda text: None
        self.service.step = lambda now: signal.raise_signal(signal.SIGTERM)
        self.service.run()
        self.assertEqual(len(self.named("capture-file", "traffic")), 2)
        self.assertEqual(len(reports), 3)  # two files that the start has found, and one round

    def named(self, event, recording=None):
        return [e for e in self.events if e["event"] == event and recording in (None, e.get("recording"))]

    def ready(self):
        return sorted(os.listdir(os.path.join(self.folder, "data", "ready")))

    def wait(self, condition, seconds=5):
        end = time.monotonic() + seconds
        while not condition() and time.monotonic() < end:
            time.sleep(0.02)
        self.assertTrue(condition())

    def shorten(self, name, value):
        self.addCleanup(setattr, system, name, getattr(system, name))
        setattr(system, name, value)

    def test_only_finished_files_become_ready(self):
        self.recorder(pcapng(frame("192.0.2.1", "203.0.113.9")), pcapng(frame("192.0.2.2", "203.0.113.9"), seconds=1_790_003_600))
        self.service.step(0)
        time.sleep(0.2)
        self.service.step(1)
        self.assertEqual(self.ready(), ["traffic-20260921T141320Z.pcapng"])
        self.service.traffic.stop()
        self.assertEqual(self.ready(), ["traffic-20260921T141320Z.pcapng", "traffic-20260921T151320Z.pcapng"])
        self.assertEqual([(e["packets_in"], e["packets_out"]) for e in self.named("capture-file")], [(1, 0), (1, 0)])

    def test_account_shows_what_is_missing(self):
        inside = frame("192.0.2.1", "203.0.113.9")
        self.recorder(pcapng(inside, inside, frame("203.0.113.9", "192.0.2.1")))
        self.service.step(0)
        self.seen = {"captured_in": (5, 300), "captured_out": (1, 60), "control_in": (9, 9000), "arp_in": (0, 0)}
        self.service.stop()
        account = self.named("capture-account")[-1]
        self.assertEqual((account["received"], account["stored"], account["missing_in"]), (5, 2, 3))
        self.assertEqual(account["left_out"], {"control_in": {"packets": 9, "bytes": 9000}})

    def test_files_of_a_crash_are_kept_and_never_overwritten(self):
        for _ in range(2):
            with open(os.path.join(self.folder, "data", "active", "traffic", "traffic_00007.pcapng"), "wb") as f:
                f.write(pcapng(*[frame("192.0.2.1", "203.0.113.9")] * 2)[:-7])
            self.service.traffic.collect()
        self.assertEqual(self.ready(), ["traffic-20260921T141320Z-1.pcapng", "traffic-20260921T141320Z.pcapng"])

    def test_connections_have_their_captured_address(self):
        answer = "[UNREPLIED] src={} dst={} sport={} dport={}"
        lines = ["[1797788843.209419]\t    [NEW] tcp      6 120 SYN_SENT src=192.0.2.5 dst=203.0.113.70 sport=59939 dport=22 " +
                 answer.format("10.42.0.4", "192.0.2.5", 2222, 59939),
                 "[1797788846.865314]\t    [NEW] udp      17 30 src=10.42.0.4 dst=192.88.99.10 sport=61491 dport=80 " +
                 answer.format("192.88.99.10", "203.0.113.64", 80, 61491),
                 "[1797788846.578903]\t    [NEW] tcp      6 120 SYN_SENT src=127.0.0.1 dst=127.0.0.1 sport=46602 dport=6443 " +
                 answer.format("127.0.0.1", "127.0.0.1", 6443, 46602),
                 "[1797788847.000001]\t    [NEW] icmp     1 30 src=192.0.2.5 dst=203.0.113.70 type=8 code=0 id=1"]
        with open(os.path.join(self.folder, "lines"), "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        with open(os.path.join(self.folder, "sources.json"), "w", encoding="utf-8") as f:
            f.write('[{"address": "10.42.0.4", "honeypot": "cowrie"}]')
        # The program writes after the first round, which would otherwise find its lines, or its end, on a fast machine.
        self.program("conntrack", f'until [ -e {self.folder}/go ]; do sleep 0.01; done; cat {self.folder}/lines; '
                                  'echo "WARNING: We have hit ENOBUFS! We are losing events." >&2; echo end; exit 1')
        self.recorder(pcapng())
        self.service.connections.step(1_797_788_843)
        with open(os.path.join(self.folder, "go"), "w", encoding="utf-8"):
            pass
        self.service.connections.process.wait()
        self.service.connections.step(1_797_788_844)
        self.assertEqual(self.ready(), ["connections-20261220T174724Z.jsonl"])
        with open(os.path.join(self.folder, "data", "ready", self.ready()[0]), encoding="utf-8") as f:
            found = [json.loads(line) for line in f]
        self.assertEqual(found, [
            {"@timestamp": "2026-12-20T17:47:23.209419Z", "event": "connection", "protocol": "tcp", "direction": "in", "honeypot": "cowrie",
             "source_ip": "192.0.2.5", "source_port": 59939, "captured_ip": "203.0.113.70", "captured_port": 22,
             "honeypot_ip": "10.42.0.4", "honeypot_port": 2222},
            {"@timestamp": "2026-12-20T17:47:26.865314Z", "event": "connection", "protocol": "udp", "direction": "out", "honeypot": "cowrie",
             "honeypot_ip": "10.42.0.4", "honeypot_port": 61491, "captured_ip": "203.0.113.64", "captured_port": 61491,
             "destination_ip": "192.88.99.10", "destination_port": 80}])
        self.assertEqual(len(self.named("connections-lost")), 1)
        self.assertEqual((self.named("capture-stop")[-1]["code"], self.named("capture-stop")[-1]["messages"][-1]), (1, "end"))

    def test_connections_of_a_crash(self):
        active = self.service.connections.active
        with open(os.path.join(active, "connections-20261220T100000Z.jsonl"), "wb") as f:
            f.write(b'{"a": 1}\n{"a"' + bytes(100))
        self.service.connections.recover()
        with open(os.path.join(self.folder, "data", "ready", "connections-20261220T100000Z.jsonl"), "rb") as f:
            self.assertEqual(f.read(), b'{"a": 1}\n')

    def test_dumpcap_is_restarted(self):
        self.program("dumpcap", "echo broken >&2; exit 3")
        for i in range(3):
            self.service.step(i)
            time.sleep(0.05)
        stops = self.named("capture-stop", "traffic")
        self.assertEqual(len(stops), 2)
        self.assertEqual((stops[0]["code"], stops[0]["messages"]), (3, ["broken"]))

    def test_a_program_that_ends_at_once_waits_before_its_next_start(self):
        for name in ("dumpcap", "tcpdump", "conntrack"):
            self.program(name, "exit 1")

        def starts():
            return collections.Counter(e["recording"] for e in self.named("capture-start"))
        end = time.monotonic() + 5
        while len(self.named("capture-start")) < 6 and time.monotonic() < end:
            self.service.step(0)
            time.sleep(0.02)
        end = time.monotonic() + 0.5
        while time.monotonic() < end:
            self.service.step(0)
            time.sleep(0.02)
        self.assertEqual(starts(), {"traffic": 2, "dropped": 2, "connections": 2})

    def test_a_recorder_never_waits_for_a_reader_of_its_messages(self):
        """The pipe of the error output holds 64 KiB. dumpcap writes a line for each file, and both programs write warnings."""
        body = ('for a; do [[ $a == */active/* ]] && folder=${a%/*}; done; : > "$folder/1.pcap"\n'
                'yes "a line of the error output" | head -n 12000 >&2; echo "the last line" >&2; : > "$folder/2.pcap"\n'
                'trap "exit 0" TERM; while :; do sleep 0.02; done')
        self.program("dumpcap", body)
        self.program("tcpdump", body)
        self.service.step(0)
        for recording in (self.service.traffic, self.service.dropped):
            self.wait(lambda r=recording: len(os.listdir(r.active)) == 2)
            recording.stop()
            self.assertEqual(self.named("capture-stop", recording.name)[0]["messages"], ["a line of the error output"] * 3 + ["the last line"])

    def test_messages_of_conntrack_are_read_with_its_connections(self):
        """The pipe of conntrack holds 1 MiB."""
        told = os.path.join(self.folder, "told")
        self.program("conntrack", f'yes "an error" | head -n 150000 >&2; echo "the last line" >&2; : > {told}\n'
                                  'trap "exit 0" TERM; while :; do sleep 0.02; done')
        end = time.monotonic() + 5
        while not os.path.exists(told) and time.monotonic() < end:
            self.service.connections.step(0)
            time.sleep(0.02)
        self.assertTrue(os.path.exists(told))
        self.service.connections.stop(0)
        self.assertEqual(self.named("capture-stop", "connections")[0]["messages"], ["an error"] * 3 + ["the last line"])

    def test_a_recorder_that_changes_no_file_is_started_again(self):
        self.recorder(pcapng(frame("192.0.2.1", "203.0.113.9")))
        self.service.step(0)
        periods = 2 * self.service.sensor.capture["seconds"]
        self.service.step(time.time() + periods + 100)
        self.assertEqual((self.named("capture-stalled"), len(self.named("capture-start", "traffic"))), ([], 1))
        self.service.step(time.time() + periods + 130)
        (stalled,) = self.named("capture-stalled")
        self.assertEqual((stalled["recording"], stalled["seconds"] >= periods + 120), ("traffic", True))
        self.assertEqual((len(self.named("capture-stop", "traffic")), len(self.named("capture-start", "traffic"))), (1, 2))
        self.assertEqual(self.ready(), ["traffic-20260921T141320Z.pcapng"])
        self.service.step(time.time())
        self.assertEqual(len(self.named("capture-stalled")), 1)

    def test_a_program_that_ignores_the_signal_is_killed(self):
        self.shorten("STOP", 0.3)
        deaf = os.path.join(self.folder, "deaf")
        self.program("dumpcap", 'trap "" TERM; for a; do [[ $a == */active/* ]] && : > "${a%.pcapng}_00001.pcapng"; done; while :; do sleep 0.02; done')
        self.program("conntrack", f'trap "" TERM; : > {deaf}; while :; do sleep 0.02; done')
        self.service.traffic.start("full")
        self.service.connections.step(0)
        self.wait(lambda: os.path.exists(deaf))
        begin = time.monotonic()
        self.service.traffic.stop()
        self.service.connections.stop(0)
        self.assertLess(time.monotonic() - begin, 5)
        self.assertEqual([e["code"] for e in self.named("capture-stop")], [-9, -9])

    def test_a_start_reports_the_counters_of_the_former_run(self):
        """The table that counts is created again at a start. Packets since the last account of the former run are in its counters only."""
        inside, order = frame("192.0.2.1", "203.0.113.9"), []
        self.service.nft = lambda text: order.append(len(self.named("capture-account")))
        self.service.recover()
        self.assertEqual((self.named("capture-account"), order), ([], [0]), "no counters at the first start")
        with open(os.path.join(self.service.traffic.active, "traffic_00003.pcapng"), "wb") as f:
            f.write(pcapng(inside, inside))
        self.seen = {"captured_in": (7, 420), "captured_out": (1, 60), "sensor_in": (2, 100), "arp_in": (0, 0)}
        self.service.recover()
        (account,) = self.named("capture-account")
        self.assertEqual({k: v for k, v in account.items() if k != "event"},
                         {"former": True, "received": 7, "stored": 2, "sent": 1, "stored_out": 0, "left_out": {"sensor_in": {"packets": 2, "bytes": 100}}})
        self.assertEqual((order, self.service.stored), ([0, 1], collections.Counter()))

    def test_an_unreadable_list_of_the_agent_keeps_the_names(self):
        path, connections = os.path.join(self.folder, "sources.json"), self.service.connections
        contents = ['[{"address": "10.42.0.4", "honeypot": "cowrie"}]', '[{"address"', '{"a": 1}', "[1]", "null", "\xff",
                    '[{"address": "10.42.0.5", "honeypot": "web"}]']
        names = []
        for number, content in enumerate(contents, 1):
            with open(path, "w", encoding="latin-1") as f:
                f.write(content)
            os.utime(path, ns=(number, number))
            for _ in range(3):
                connections.read_names()
            names.append(connections.names)
        self.assertEqual(names, [{"10.42.0.4": "cowrie"}] * 6 + [{"10.42.0.5": "web"}])
        self.assertEqual(len(self.named("sources-unreadable")), 5)
        if os.geteuid():  # root opens every file
            with open(path, "w", encoding="utf-8") as f:
                f.write('[{"address": "10.42.0.6", "honeypot": "scan"}]')
            os.chmod(path, 0)
            for _ in range(3):
                connections.read_names()
            self.assertEqual((connections.names, len(self.named("sources-unreadable"))), ({"10.42.0.5": "web"}, 6))
            os.chmod(path, 0o644)
            connections.read_names()
            self.assertEqual(connections.names, {"10.42.0.6": "scan"})
        os.remove(path)
        connections.read_names()
        self.assertEqual(len(connections.names), 1)
        self.assertLessEqual(len(self.named("sources-unreadable")), 6)

    def test_a_full_disk_reduces_and_pauses_with_an_account(self):
        self.recorder(pcapng())
        modes = []
        for now, self.free in ((0, 50), (1, 20), (2, 5), (3, 5), (400, 5), (401, 50)):
            self.service.step(now)
            modes.append(self.service.mode)
        self.assertEqual(modes, ["full", "reduced", "paused", "paused", "paused", "full"])
        commands = [e["command"] for e in self.named("capture-start") if e["recording"] == "traffic"]
        self.assertEqual(["-s 128" in c for c in commands], [False, True, False])
        self.assertEqual(len(self.named("capture-paused")), 1)
        self.assertEqual([e["mode"] for e in self.named("capture-account")], ["full", "reduced", "paused", "paused", "full"])


if __name__ == "__main__":
    unittest.main()
