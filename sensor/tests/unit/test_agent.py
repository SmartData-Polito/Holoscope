import contextlib
import http.server
import io
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path[:0] = [os.path.join(os.path.dirname(__file__), *up) for up in (("..",), ("..", ".."))]
from experiments import ROOT, experiment, pod  # noqa: E402
from holoscope import __main__ as command  # noqa: E402
from holoscope import agent, api, cluster, config, guard, rules, system  # noqa: E402


def sensor(**settings):
    return config.Sensor({"interface": "wan", "routed": ["203.0.113.0/24"], "resolvers": ["198.51.100.1"],
                          "control": {"controller": "10.99.0.1", "endpoint": "198.18.0.10"}, **settings}, ["198.51.100.2"])


class Experiments(unittest.TestCase):
    def read(self, *experiments, pods=(), **settings):
        honeypots, found = cluster.read(sensor(**settings), experiments, pods)
        return {h.name: h for h in honeypots}, found

    def test_ready_pod_is_used(self):
        pods = [pod("web", "10.42.0.9", created="2"), pod("web", "10.42.0.8"), pod("web", "10.42.0.10", False, "3"),
                pod("web", "10.42.0.11", created="4", deletionTimestamp="5")]
        honeypots, found = self.read(experiment("web", "203.0.113.8/30"), pods=pods)
        self.assertEqual(honeypots["web"].pod, "10.42.0.9")
        self.assertEqual(set(found["web"]), {"10.42.0.8", "10.42.0.9", "10.42.0.10", "10.42.0.11"})
        self.assertEqual([str(n) for n in honeypots["web"].nets], ["203.0.113.8/30"])
        self.assertEqual(honeypots["web"].refused, "")

    def test_ports(self):
        honeypots, _ = self.read(
            experiment("a", "203.0.113.1", ports=[{"port": 80, "targetPort": 8080}, {"port": 53, "protocol": "UDP", "targetPort": 5353}]),
            experiment("b", "203.0.113.2", tcpPorts="1-65535"))
        self.assertEqual(honeypots["a"].rule_ports(), [("tcp", "80", 8080), ("udp", "53", 5353)])
        self.assertEqual(honeypots["b"].rule_ports(), [("tcp", "1-65535", 8080)])

    def test_invalid_experiments_are_refused(self):
        for text, item in {
                "does not capture 198.51.100.0/31": experiment("a", "198.51.100.0/28"),
                "invalid address": experiment("a", "anything"),
                "does not capture 192.88.99.8/32": experiment("a", "203.0.113.0/24", "192.88.99.8"),
                "does not capture any address": experiment("a"),
                "does not capture 198.51.100.2": experiment("a", "198.51.100.2"),
                "invalid ports": experiment("a", "203.0.113.1", tcpPorts="1-65535 drop"),
                "invalid ports: 0": experiment("a", "203.0.113.1", tcpPorts="0-99999"),
                "invalid port: '80 drop'": experiment("a", "203.0.113.1", ports=[{"port": "80 drop", "targetPort": 80}]),
                "invalid protocol": experiment("a", "203.0.113.1", ports=[{"port": 80, "targetPort": 80, "protocol": "SCTP"}]),
                "no ports": experiment("a", "203.0.113.1", ports=[]),
                "no brakes": experiment("a", "203.0.113.1", brakes=None),
                "brakes.client is missing": experiment("a", "203.0.113.1", brakes={}),
                "invalid name": experiment("h } accept", "203.0.113.1")}.items():
            (found,) = self.read(item)[0].values()
            self.assertIn(text, found.refused)
            self.assertEqual((found.nets, found.pod, found.brakes), ([], "", None))

    def test_the_ceiling_of_the_sensor(self):
        item = experiment("a", "203.0.113.1", changes={"honeypot.bytesPerSecond": "2Mi"})
        self.assertEqual(self.read(item, ceiling={"honeypot.bytesPerSecond": "2Mi"})[0]["a"].refused, "")
        self.assertIn("above the ceiling", self.read(item, ceiling={"honeypot.bytesPerSecond": "1Mi"})[0]["a"].refused)

    def test_an_address_and_port_belongs_to_one_experiment(self):
        ssh = [{"port": 22, "targetPort": 2222}]
        for first, second, conflict in (
                (experiment("a", "203.0.113.0/28"), experiment("b", "203.0.113.8"), True),
                (experiment("a", "203.0.113.0/28"), experiment("b", "203.0.113.8", ports=ssh), False),
                (experiment("a", "203.0.113.0/28", tcpPorts="1-1000"), experiment("b", "203.0.113.8", ports=ssh), True),
                (experiment("a", "203.0.113.0/28", tcpPorts="1000-2000"), experiment("b", "203.0.113.8", ports=ssh), False),
                (experiment("a", "203.0.113.0/28"), experiment("b", "203.0.113.16/28"), False)):
            honeypots = self.read(second, first)[0]
            self.assertEqual(bool(honeypots["b"].refused), conflict)
            self.assertEqual(honeypots["a"].refused, "")

    def test_the_older_experiment_keeps_an_address(self):
        honeypots = self.read(experiment("a", "203.0.113.1", created="2026-02-01T00:00:00Z"), experiment("b", "203.0.113.1"))[0]
        self.assertIn("belongs to the experiment b", honeypots["a"].refused)
        self.assertEqual(honeypots["b"].refused, "")


class Sources(unittest.TestCase):
    """What a pod records, as the service of the logs receives it."""

    def declared(self, value, **meta):
        text = value if isinstance(value, str) else json.dumps(value)
        return cluster.sources([pod("web", "10.42.0.9", annotations={cluster.COLLECT: text}, **meta)])

    def test_paths_belong_to_a_volume(self):
        (found,), refused = self.declared({"output": "events", "logs": {"a": "/log/x/app.json", "b": "/log/old/b"}, "files": {"c": "/log", "d": "/log/up/load"}})
        self.assertEqual(refused, {})
        self.assertEqual(found["logs"], {"a": {"volume": "w1", "path": ["x", "app.json"]}, "b": {"volume": "w2", "path": ["b"]}})
        self.assertEqual(found["files"], {"c": {"volume": "w1", "path": []}, "d": {"volume": "w1", "path": ["up", "load"]}})
        self.assertEqual([found[k] for k in ("honeypot", "namespace", "pod", "uid", "address", "container", "output", "ending")],
                         ["web", "sensor-1", "web-10.42.0.9", "10.42.0.9", "10.42.0.9", "honeypot", "events", False])

    def test_container_output_needs_no_declaration(self):
        (found,), refused = cluster.sources([pod("web", "10.42.0.9", deletionTimestamp="5")])
        self.assertEqual((found["output"], found["logs"], found["files"], found["ending"], refused), ("output", {}, {}, True, {}))

    def test_lines_of_the_check(self):
        lines = {"a": '"src_ip": ?"127', "output": r"^\S+ \[x\] "}
        (found,), refused = self.declared({"logs": {"a": "/log/a"}, "check": lines})
        self.assertEqual((refused, found["check"]), ({}, lines))
        self.assertEqual(cluster.sources([pod("web", "10.42.0.9")])[0][0]["check"], {})
        for value in ({"check": {"other": "x"}}, {"check": {"output": ""}}, {"check": {"output": "x" * 201}}, {"check": {"output": "("}},
                      {"check": {"output": 5}}, {"check": ["output"]}, {"check": "output"}, {"check": {"c": "x"}, "files": {"c": "/log"}}):
            (found,), refused = self.declared(value)
            self.assertEqual((len(refused), found["check"]), (1, {}), value)

    def test_invalid_declarations_are_refused_and_the_output_remains(self):
        for value in ("{", "[]", "1", {"other": 1}, {"logs": {"a": "/etc/passwd"}}, {"logs": {"a": "/log"}}, {"logs": {"a": "/logs/a"}},
                      {"logs": {"a": "/log/../etc/passwd"}}, {"logs": {"a": "log/a"}}, {"logs": {"a": "/log//a"}}, {"logs": {"a": "/etc/app/a"}},
                      {"logs": {"a/b": "/log/a"}}, {"logs": {"output": "/log/a"}}, {"output": ""}, {"output": None}, {"files": {"A": "/log"}},
                      {"files": {"a": 5}}, {"files": ["/log"]}, {"logs": {"a": ["/log/a"]}}):
            (found,), refused = self.declared(value)
            self.assertEqual(len(refused), 1, value)
            self.assertEqual((found["output"], found["logs"], found["files"]), ("output", {}, {}), value)


class Reactions(unittest.TestCase):
    def setUp(self):
        self.sensor, self.state = sensor(), guard.new_state()

    CLOSURE = {"closure.refusedPerMinute": 60, "closure.first": 900, "closure.longest": 86400,
               "outbound.newPerMinute": 30, "outbound.destinationsPerHour": 100}
    LIMITS = {"cowrie": {"outbound.enabled": True, **CLOSURE}, "wordpress": {"outbound.enabled": False, **CLOSURE}}

    def react(self, now, *attempts, limits=None):
        return [e for e in guard.react(self.sensor, self.state, now, attempts, limits or self.LIMITS)
                if e["event"] not in ("refused", "refused-others", "refused-unrecorded")]

    def scan(self, count):
        return [("cowrie", f"192.88.99.{i + 1}", 25, "tcp", 1) for i in range(count)]

    def test_connection_without_outbound_access_is_a_takeover(self):
        events = self.react(0, ("wordpress", "192.88.99.8", 80, "tcp", 1))
        self.assertEqual([e["event"] for e in events], ["quarantined"])
        self.assertEqual(self.react(10**9), [])
        self.assertTrue(self.state["honeypots"]["wordpress"]["quarantined"])

    def test_an_internal_destination_with_outbound_access_counts_as_any_other(self):
        """A client chooses the destinations of a honeypot with outbound access: one packet must not silence it."""
        for address in ("10.42.0.1", "192.168.1.1", "169.254.169.254", "198.51.100.2", "10.99.0.1", "127.0.0.1", "100.64.0.1"):
            self.state = guard.new_state()
            events = guard.react(self.sensor, self.state, 0, [("cowrie", address, 22, "tcp", 1)], self.LIMITS)
            self.assertEqual([(e["event"], e["internal"]) for e in events], [("refused", True)], address)
            self.assertEqual(self.state["honeypots"]["cowrie"]["quarantined"], "", address)
            self.assertEqual([e["event"] for e in self.react(1, ("cowrie", address, 22, "tcp", 60))], ["destination-closed"], address)

    def test_an_internal_destination_without_outbound_access_is_a_takeover(self):
        for address, port in (("10.42.0.1", 22), ("10.43.0.10", 53), ("192.88.99.8", 53)):
            self.state = guard.new_state()
            self.assertEqual([e["event"] for e in self.react(0, ("wordpress", address, port, "udp", 1))], ["quarantined"], address)

    def test_packets_without_a_recorded_destination(self):
        """Without outbound access they are a takeover. With it each one counts as a destination."""
        events = guard.react(self.sensor, self.state, 0, [("wordpress", None, None, None, 1), ("cowrie", None, None, None, 30)], self.LIMITS)
        self.assertEqual([(e["event"], e["honeypot"]) for e in events],
                         [("refused-unrecorded", "wordpress"), ("quarantined", "wordpress"), ("refused-unrecorded", "cowrie")])
        self.assertIn("did not record", self.state["honeypots"]["wordpress"]["quarantined"])
        self.assertEqual([e["event"] for e in self.react(1, ("cowrie", None, None, None, 1))], ["closed"])

    def test_a_scan_is_reported_without_flooding_the_log(self):
        attempts = [("cowrie", f"192.88.99.{i}", 80, "tcp", 2) for i in range(1, 201)]
        events = guard.react(self.sensor, self.state, 0, attempts, self.LIMITS)
        self.assertEqual(sum(e["event"] == "refused" for e in events), guard.DETAILS)
        rest = [e for e in events if e["event"] == "refused-others"]
        self.assertEqual((rest[0]["destinations"], rest[0]["packets"]), (200 - guard.DETAILS, 2 * (200 - guard.DETAILS)))

    def test_few_refusals_have_no_consequence(self):
        self.assertEqual(self.react(0, ("cowrie", "192.88.99.200", 25, "tcp", 60), *self.scan(29)), [])
        self.assertEqual(self.react(61, ("cowrie", "192.88.99.200", 25, "tcp", 60), *self.scan(29)), [])

    def test_refusals_at_one_destination_close_this_destination_only(self):
        """Many clients send the honeypot to one server. Its other destinations stay open, and so does the access."""
        self.assertEqual(self.react(0, ("cowrie", "192.88.99.8", 80, "tcp", 40), ("cowrie", "192.88.99.9", 80, "tcp", 60)), [])
        events = self.react(30, ("cowrie", "192.88.99.8", 21, "tcp", 21))
        self.assertEqual(events, [{"event": "destination-closed", "honeypot": "cowrie", "destination": "192.88.99.8", "seconds": 900,
                                   "reason": "61 refused packets in 60 s"}])
        e = self.state["honeypots"]["cowrie"]
        self.assertEqual((e["destinations"], e["closed_until"], e["strikes"]), ({"192.88.99.8": 930}, 0, 0))
        self.assertEqual(guard.closed_destinations(self.state, 100), {"cowrie": {"192.88.99.8": 830}})
        self.assertEqual(self.react(31, ("cowrie", "192.88.99.8", 80, "tcp", 5000)), [], "a closed destination is closed once")

    def test_a_destination_that_opens_again_begins_a_new_minute(self):
        """Packets that were refused during the closure do not close it again, and each closure lasts the same time."""
        self.assertEqual(len(self.react(0, ("cowrie", "192.88.99.8", 80, "tcp", 61))), 1)
        for now in range(3, 900, 3):
            self.assertEqual(self.react(now, ("cowrie", "192.88.99.8", 80, "tcp", 20)), [], now)
        self.assertEqual(self.react(900, ("cowrie", "192.88.99.8", 80, "tcp", 5000)), [], "refused before the closure ended")
        self.assertEqual(guard.closed_destinations(self.state, 900), {"cowrie": {}})
        self.assertEqual(self.react(903, ("cowrie", "192.88.99.8", 80, "tcp", 60)), [])
        events = self.react(906, ("cowrie", "192.88.99.8", 80, "tcp", 1))
        self.assertEqual([(e["event"], e["seconds"], e["reason"]) for e in events], [("destination-closed", 900, "61 refused packets in 60 s")])

    def test_refusals_at_many_destinations_close_the_outbound_access_longer_each_time(self):
        """A honeypot that is refused at more destinations in a minute than it may open connections is out of control."""
        self.assertEqual(self.react(0, *self.scan(30)), [])
        now, seconds = 100, []
        for _ in range(9):
            events = self.react(now, *self.scan(31))
            self.assertEqual([(e["event"], e["reason"]) for e in events], [("closed", "refused at 31 destinations in 60 s")])
            seconds.append(events[0]["seconds"])
            self.assertEqual(self.react(now + 1, ("cowrie", "192.88.99.8", 25, "tcp", 500)), [])
            now += seconds[-1] + 61
        self.assertEqual(seconds[:4], [900, 1800, 3600, 7200])
        self.assertEqual(seconds[-1], 86400)
        self.assertEqual(self.react(now + 2 * 86400, *self.scan(31))[0]["seconds"], 900)
        self.assertEqual(self.state["honeypots"]["cowrie"]["destinations"], {}, "a scan closes no single destination")

    def test_a_scan_that_continues_closes_the_access_again_when_it_opens(self):
        self.assertEqual(self.react(0, *self.scan(31))[0]["seconds"], 900)
        self.assertEqual(self.react(880, *self.scan(31)), [])
        self.assertEqual([(e["event"], e["seconds"]) for e in self.react(900)], [("closed", 1800)])

    def test_closed_destinations_count_as_refused_destinations(self):
        """A honeypot that insists on many closed destinations is refused at many destinations."""
        hammered = [("cowrie", f"192.88.99.{i}", 80, "tcp", 61) for i in range(1, 31)]
        self.assertEqual([e["event"] for e in self.react(0, *hammered)], ["destination-closed"] * 30)
        again = [("cowrie", f"192.88.99.{i}", 80, "tcp", 1) for i in range(1, 31)]
        self.assertEqual(self.react(100, *again), [])
        self.assertEqual([e["event"] for e in self.react(103, ("cowrie", "192.88.99.200", 80, "tcp", 1))], ["closed"])

    def test_more_closed_destinations_than_destinations_of_an_hour_close_the_access(self):
        limits = {"cowrie": {**self.LIMITS["cowrie"], "outbound.destinationsPerHour": 3}}
        for i in range(1, 4):
            self.assertEqual([e["event"] for e in self.react(100 * i, ("cowrie", f"192.88.99.{i}", 80, "tcp", 61), limits=limits)],
                             ["destination-closed"])
        events = self.react(400, ("cowrie", "192.88.99.4", 80, "tcp", 61), limits=limits)
        self.assertEqual([(e["event"], e.get("reason")) for e in events][1:], [("closed", "4 closed destinations")])

    def test_the_state_of_a_former_version(self):
        """It has refused packets without their destination, and no closed destinations."""
        self.state["honeypots"]["cowrie"] = {"quarantined": "", "closed_until": 0, "strikes": 2, "refused": [[0, 30], [1, 40]]}
        self.assertEqual(self.react(2, ("cowrie", "192.88.99.8", 80, "tcp", 60)), [])
        self.assertEqual(self.state["honeypots"]["cowrie"],
                         {"quarantined": "", "closed_until": 0, "strikes": 2, "refused": [[2, "192.88.99.8", 60, True]], "destinations": {}})
        self.assertEqual(guard.closed_destinations({"stopped": False, "honeypots": {"cowrie": {"closed_until": 0}}}, 5), {"cowrie": {}})

    def test_connection_of_an_ended_experiment_has_no_consequence(self):
        """Its pod has no traffic, and the next experiment with this name begins without a quarantine."""
        self.assertEqual(self.react(0, ("former", "192.88.99.8", 80, "tcp", 1)), [])
        self.assertNotIn("former", self.state["honeypots"])

    def test_conditions_that_close_everything(self):
        self.assertEqual(guard.sensor_closed(self.sensor, 80, 21600, True), "")
        for arguments in ((81, 0, True), (0, 21601, True), (0, None, True), (0, 0, False)):
            self.assertTrue(guard.sensor_closed(self.sensor, *arguments), arguments)


class Host:
    """Stands for the sensor and the cluster: records the rules and returns prepared observations."""

    def __init__(self, experiments, pods):
        self.experiments, self.pods, self.rules, self.events, self.reports, self.sources = experiments, pods, [], [], [], []
        self.refused, self.totals, self.count = {}, {}, {}
        self.loaded, self.tables = set(rules.FIXED), {rules.TABLE, rules.BRIDGE, rules.NET}
        self.named = {"set": set(), "counter": set()}
        self.maps = {"to_honeypot": set(), "from_honeypot": set()}
        self.answers, self.conntrack, self.counting, self.refuses = True, 0, True, None
        self.rounds, self.former = 0, None

    def flush(self):
        """Another program removes all rules."""
        self.loaded, self.tables, self.maps = set(), set(), {name: set() for name in self.maps}
        self.named = {kind: set() for kind in self.named}

    def read_cluster(self):
        if not self.answers:
            raise OSError("no answer")
        return json.loads(json.dumps([self.experiments, self.pods]))

    def report(self, name, status):
        self.reports.append((name, status["state"], status["outbound"]))
        next(e for e in self.experiments if e["metadata"]["name"] == name)["status"] = status

    def nft(self, text):
        """Keep what the kernel would have after these rules.

        It refuses all of them if they contain the text "refuses", or delete a chain, set or counter that it does not have.
        """
        if self.refuses and self.refuses in text:
            raise RuntimeError("nft -f -: Error: Could not process rule")
        named = {kind: set(names) for kind, names in {"chain": self.loaded, **self.named}.items()}
        for line in text.split("\n"):
            words = line.split()
            if line[:2] == "  " and line[2:3] != " " and words[0] in named:
                named[words[0]].add(words[1])
            elif words[:1] == ["delete"] and words[1] in named:
                if words[4] not in named[words[1]]:
                    raise RuntimeError(f"nft -f -: Error: No such file or directory\n{line}")
                named[words[1]].remove(words[4])
        self.loaded, self.named = named.pop("chain"), named
        self.rules.append(text)
        for line in text.split("\n"):
            words = line.split()
            if line.startswith("table "):
                self.tables.add(" ".join(words[1:3]))
            elif line.startswith("delete table "):
                self.tables.discard(" ".join(words[2:4]))
            elif line.startswith("flush map ") and words[4] in self.maps:
                self.maps[words[4]] = set()
            elif line.startswith("add element ") and words[4] in self.maps:
                self.maps[words[4]].add(words[6])

    def nft_json(self, *words):
        if words == ("list", "tables"):
            return [{"metainfo": {}}, *({"table": dict(zip(("family", "name"), t.split()))} for t in sorted(self.tables))]
        if words == ("-t", "list", "table", *rules.TABLE.split()):
            return [{kind: {"name": name}} for kind, names in {"chain": self.loaded, **self.named}.items() for name in sorted(names)]
        if words == ("list", "maps", "table", *rules.TABLE.split()):
            return [{"map": {"name": name, "elem": [[a, {"jump": {}}] for a in sorted(found)]}} for name, found in self.maps.items()]
        if words == ("list", "set", *rules.TABLE.split(), "refused_pods"):
            return [{"set": {"name": "refused_pods", "elem": [{"elem": {"val": a, "counter": {"packets": n}}} for a, n in self.totals.items()]}}]
        raise AssertionError(words)

    def publish_sources(self, sources):
        self.sources.append(sources)

    def log(self, event):
        self.events.append(event)

    def refused_connections(self):
        return dict(self.refused)

    def counters(self):
        return dict(self.count)

    def chains(self):
        return set(self.loaded)

    def conntrack_percent(self):
        return self.conntrack

    def accounting(self):
        return self.counting

    def changed(self):
        return True

    def alive(self):
        self.rounds += 1

    def silence(self):
        return self.former


class Agent(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        for name in ("STATE", "ANSWER"):
            self.addCleanup(setattr, agent, name, getattr(agent, name))
            setattr(agent, name, os.path.join(folder.name, name))
        self.host = Host([experiment("cowrie", "203.0.113.64/27", changes={"outbound.enabled": True}), experiment("web", "203.0.113.0/26")],
                         [pod("cowrie", "10.42.0.9"), pod("web", "10.42.0.7")])
        self.agent = agent.Agent(sensor(), self.host)

    def permissions(self, now=1000):
        """Run one round and return its permissions: pod addresses with outbound access and in quarantine."""
        self.host.rules.clear()
        self.agent.round(now)
        text = next(r for r in self.host.rules if f"flush set {rules.TABLE} quarantine" in r)
        lines = text.split("\n")
        return [line.split()[6] for line in lines if line.startswith("add element inet holoscope outbound")], \
               [line.split()[6] for line in lines if line.startswith("add element inet holoscope quarantine")]

    def events(self, name):
        return [e for e in self.host.events if e["event"] == name]

    def closed(self):
        """Return the closed destinations that the last round has sent: {experiment: {destination: time}}."""
        text = next(r for r in self.host.rules if f"flush set {rules.TABLE} quarantine" in r)
        found = {m[1]: {} for m in re.finditer(rf"^flush set {rules.TABLE} x_(\w+)_[0-9a-f]{{8}}_out_closed$", text, re.M)}
        for m in re.finditer(rf"^add element {rules.TABLE} x_(\w+)_[0-9a-f]{{8}}_out_closed \{{ (\S+) timeout (\S+) \}}$", text, re.M):
            found[m[1]][m[2]] = m[3]
        return found

    def experiments(self):
        return sorted(rules.prefixes(self.host.loaded))

    def test_only_experiments_with_outbound_access_get_permission(self):
        self.assertEqual(self.permissions(), (["10.42.0.9"], []))
        self.assertTrue(any('ip saddr 10.42.0.9 oifname "wan" snat to 203.0.113.64' in r for r in self.host.rules))
        self.assertEqual(self.host.reports, [("cowrie", "Active", "open"), ("web", "Active", "none")])

    def test_brakes_are_in_force_before_the_addresses(self):
        self.permissions()
        *experiments, last = self.host.rules
        self.assertEqual(["  chain x_" in r for r in experiments], [True, True])
        order = [last.index(text) for text in ("to_honeypot {", f"table {rules.NAT}", "outbound {")]
        self.assertEqual(order, sorted(order), "one transaction: the brakes of each pod, its addresses, its permission")

    def test_nothing_changes_without_a_reason(self):
        self.permissions()
        self.host.events.clear()
        self.assertEqual(self.permissions(1003), (["10.42.0.9"], []))
        self.assertEqual((len(self.host.rules), len(self.host.reports), self.host.events), (1, 2, []))

    def test_an_unchanged_state_is_reported_every_minute(self):
        for now in (1000, 1030, 1059, 1060, 1090):
            self.permissions(now)
        self.assertEqual([r[0] for r in self.host.reports], ["cowrie", "web"] * 2)
        self.assertEqual(self.host.experiments[0]["status"]["reportedAt"], "1970-01-01T00:17:40Z")

    def test_a_changed_brake_replaces_the_rules_of_one_experiment(self):
        self.permissions()
        cowrie, web = self.experiments()
        self.host.experiments[0]["spec"]["brakes"]["client"]["concurrent"] = 3
        self.permissions()
        self.assertEqual(self.experiments()[1], web)
        self.assertNotEqual(self.experiments()[0], cowrie)
        self.assertIn("ct count over 3 ", self.host.rules[0])
        self.assertTrue(self.host.rules[-1].startswith("flush chain"))  # the former rules disappear last
        self.assertNotIn(cowrie, self.host.rules[1])

    def test_rules_of_a_former_version_are_removed_as_the_kernel_has_them(self):
        """A former version has given the experiment one set more, and a set and a counter less than this one."""
        self.permissions()
        cowrie, web = self.experiments()
        self.host.named["set"].remove(f"{cowrie}_out_closed")
        self.host.named["counter"].remove(f"{cowrie}_outbound_closedDestination")
        self.host.named["set"].add(f"{cowrie}_former")
        self.host.experiments[0]["spec"]["brakes"]["client"]["concurrent"] = 3
        self.permissions()
        names = self.host.loaded | self.host.named["set"] | self.host.named["counter"]
        self.assertEqual([name for name in sorted(names) if name.startswith(cowrie)], [])
        self.assertEqual(self.experiments()[1], web)
        self.assertIn(f"{web}_client_new", names)
        self.assertIn(f"{self.experiments()[0]}_out_closed", names)

    def test_an_experiment_that_ends_leaves_nothing(self):
        self.permissions()
        self.host.experiments.pop()
        self.host.pods.pop()
        self.permissions()
        self.assertEqual([p.split("_")[1] for p in self.experiments()], ["cowrie"])
        self.assertNotIn("10.42.0.7", "".join(self.host.rules))
        self.assertNotIn("203.0.113.0/26", "".join(self.host.rules))
        self.assertEqual(self.events("experiment-ended"), [{"event": "experiment-ended", "honeypot": "web"}])

    def test_each_day_states_its_experiments(self):
        day = 20_000 * 86400
        self.permissions(day + 5)
        self.assertEqual(self.events("experiments"), [{"event": "experiments", "honeypots": ["cowrie", "web"]}])
        self.permissions(day + 86399)
        images = {p["status"]["podIP"]: p["spec"]["containers"][0]["image"] for p in self.host.pods}
        self.assertEqual([(e["honeypot"], e["image"]) for e in self.events("experiment")],
                         [("cowrie", images["10.42.0.9"]), ("web", images[self.events("experiment")[1]["pod"]])])
        self.assertEqual(images["10.42.0.9"], f"registry.example/cowrie@sha256:{'0' * 64}")
        self.host.experiments.pop()
        self.host.pods.pop()
        self.permissions(day + 86400)
        self.assertEqual(self.events("experiments")[1:], [{"event": "experiments", "honeypots": ["cowrie"]}])
        self.assertEqual([e["honeypot"] for e in self.events("experiment")], ["cowrie", "web", "cowrie"])
        self.assertEqual(self.events("experiment")[0], self.events("experiment")[2])
        self.assertEqual(self.events("experiment-ended"), [{"event": "experiment-ended", "honeypot": "web"}])
        self.host.experiments.pop()
        self.host.pods.pop()
        self.permissions(day + 2 * 86400)
        self.assertEqual(self.events("experiments")[2:], [{"event": "experiments", "honeypots": []}])

    def test_a_refused_experiment_gets_nothing(self):
        self.host.experiments[1] = experiment("web", "192.88.99.0/26")
        self.permissions()
        self.assertNotIn("10.42.0.7", "".join(self.host.rules))
        self.assertEqual(self.host.reports[1], ("web", "Refused", "none"))
        self.assertIn("does not capture", self.host.experiments[1]["status"]["message"])
        self.assertEqual(len(self.events("refused-experiment")), 1)

    def test_a_long_message_is_cut_to_what_the_cluster_accepts(self):
        """The cluster refuses a report whose message has more than 16384 characters."""
        self.host.experiments[1] = experiment("web", *[f"192.88.{i // 100}.{2 * (i % 100)}" for i in range(2000)])
        self.permissions()
        message = self.host.experiments[1]["status"]["message"]
        self.assertEqual((self.host.reports[1], len(message)), (("web", "Refused", "none"), agent.MESSAGE))
        self.assertLess(agent.MESSAGE, 16384)
        self.agent.round(1003)  # the experiment has the message that the agent compares
        self.assertEqual(len(self.host.reports), 2)

    def test_a_pod_that_is_not_ready_gets_no_address(self):
        self.host.pods[1] = pod("web", "10.42.0.7", False)
        self.permissions()
        self.assertNotIn("203.0.113.0/26 : ", "".join(self.host.rules))
        self.assertEqual(self.host.reports[1], ("web", "Waiting", "none"))

    def test_a_closed_honeypot_keeps_its_budgets(self):
        self.permissions()
        before = self.experiments()
        self.host.refused = {("10.42.0.9", f"192.88.99.{i}", "tcp", 25): 1 for i in range(1, 32)}
        self.assertEqual(self.permissions(), ([], []))
        self.assertEqual(self.experiments(), before)
        self.assertEqual(self.host.reports[-1], ("cowrie", "Active", "closed"))

    def test_a_closed_destination_is_in_the_kernel_for_the_time_that_is_left(self):
        """Each round replaces the closed destinations of every experiment with outbound access, and of no other one."""
        self.assertEqual((self.permissions(), self.closed()), ((["10.42.0.9"], []), {"cowrie": {}}))
        self.host.refused = {("10.42.0.9", "192.88.99.8", "tcp", 80): 61, ("10.42.0.9", "192.88.99.9", "tcp", 80): 60}
        self.assertEqual((self.permissions(1003), self.closed()), ((["10.42.0.9"], []), {"cowrie": {"192.88.99.8": "900s"}}))
        self.assertEqual((self.permissions(1900), self.closed()), ((["10.42.0.9"], []), {"cowrie": {"192.88.99.8": "3s"}}))
        self.assertEqual((self.permissions(1903), self.closed()), ((["10.42.0.9"], []), {"cowrie": {}}))
        self.assertEqual([(e["destination"], e["seconds"]) for e in self.events("destination-closed")], [("192.88.99.8", 900)])
        self.assertEqual(set(self.host.reports), {("cowrie", "Active", "open"), ("web", "Active", "none")})

    def test_without_the_cluster_the_experiments_stay_and_everything_is_recorded(self):
        self.permissions()
        self.host.answers = False
        self.host.refused = {("10.42.0.7", "192.88.99.8", "tcp", 80): 1}
        self.host.count = {"denied": (1, 60)}
        self.assertEqual(self.permissions(1010), (["10.42.0.9"], ["10.42.0.7"]))
        self.assertEqual(self.permissions(1000 + 21600), (["10.42.0.9"], ["10.42.0.7"]))
        self.assertEqual(self.permissions(1000 + 21601), ([], ["10.42.0.7"]))
        self.assertEqual(self.permissions(1000 + 21604), ([], ["10.42.0.7"]))
        for name in ("refused", "quarantined", "dropped", "cluster-silent", "outbound-closed"):
            self.assertEqual(len(self.events(name)), 1, name)
        self.host.answers = True
        self.assertEqual(self.permissions(1000 + 21607), (["10.42.0.9"], ["10.42.0.7"]))

    def test_a_restart_without_the_cluster_uses_the_last_answer(self):
        self.permissions()
        self.host.answers = False
        self.agent = agent.Agent(sensor(), self.host)
        self.assertEqual(self.permissions(1010), (["10.42.0.9"], []))
        self.agent = agent.Agent(sensor(), self.host)
        self.assertEqual(self.permissions(1000 + 21601), ([], []))

    def test_a_first_start_without_the_cluster_opens_nothing(self):
        self.host.answers = False
        self.assertEqual(self.permissions(), ([], []))
        self.assertEqual(self.experiments(), [])

    def test_removed_rules_are_loaded_again(self):
        self.permissions()
        self.host.flush()
        self.assertEqual(self.permissions(), (["10.42.0.9"], []))
        self.assertEqual(len(self.events("rules-loaded")), 1)
        self.assertLessEqual(set(rules.FIXED), self.host.loaded)
        self.assertEqual(len(self.experiments()), 2)
        self.assertEqual(self.host.tables, {rules.TABLE, rules.BRIDGE, rules.NET, rules.NAT})
        self.assertEqual(self.host.maps, {"to_honeypot": {"10.42.0.7", "10.42.0.9"}, "from_honeypot": {"10.42.0.7", "10.42.0.9"}})

    def test_fixed_rules_of_another_version_are_replaced(self):
        """A missing chain or table of the fixed rules loads them again. The maps and addresses stay."""
        for remove in (lambda: self.host.loaded.discard("drop_received"), lambda: self.host.tables.discard(rules.BRIDGE),
                       lambda: self.host.tables.discard(rules.NET)):
            self.permissions()
            self.host.events.clear()
            remove()
            self.permissions()
            self.assertEqual(self.events("rules-loaded"), [{"event": "rules-loaded"}])
            self.assertEqual([r.startswith(f"table {rules.TABLE}") for r in self.host.rules], [True, False])
            self.assertNotIn(rules.NAT, self.host.rules[1])

    def test_emptied_maps_and_removed_addresses_are_sent_again(self):
        """Another program loads the fixed rules after it has removed all rules: the chains exist, the rest is missing."""
        self.permissions()
        for remove, text in ((lambda: self.host.maps["to_honeypot"].clear(), "to_honeypot { 10.42.0.9 "),
                             (lambda: self.host.maps["from_honeypot"].discard("10.42.0.7"), "from_honeypot { 10.42.0.7 "),
                             (lambda: self.host.tables.discard(rules.NAT), f"table {rules.NAT} {{")):
            remove()
            self.assertEqual(self.permissions(), (["10.42.0.9"], []))
            self.assertIn(text, self.host.rules[0])
            self.assertEqual((len(self.host.rules), self.events("rules-loaded")), (1, []))
            self.permissions()
            self.assertNotIn(text, self.host.rules[0])

    def test_rules_that_the_kernel_refuses_stop_one_experiment(self):
        """The others get their rules, permissions and quarantine."""
        with agent.changing_state() as state:
            guard.entry(state, "cowrie")["quarantined"] = "by a person"
        self.host.refuses = "  chain x_web_"
        for now in (1000, 1003):
            self.assertEqual(self.permissions(now), ([], ["10.42.0.9"]))
        self.assertEqual([p.split("_")[1] for p in self.experiments()], ["cowrie"])
        self.assertEqual(self.host.maps["to_honeypot"], {"10.42.0.9"})
        self.assertEqual(self.host.reports[:2], [("cowrie", "Quarantined", "closed"), ("web", "Refused", "none")])
        (refusal,) = self.events("refused-experiment")
        self.assertEqual(refusal["honeypot"], "web")
        self.assertTrue(refusal["reason"].startswith("the kernel refuses the rules: nft -f -: Error"), refusal)
        self.host.refuses = None
        self.permissions(1006)
        self.assertEqual((self.host.maps["to_honeypot"], self.host.reports[-1]), ({"10.42.0.7", "10.42.0.9"}, ("web", "Active", "none")))

    def test_the_quarantine_is_loaded_when_the_kernel_refuses_the_rest(self):
        self.permissions()
        self.host.refused = {("10.42.0.7", "192.88.99.8", "tcp", 80): 1}
        self.host.pods.append(pod("web", "10.42.0.30", created="2"))
        self.host.refuses = f"table {rules.NAT} {{"
        self.host.rules.clear()
        self.assertRaises(RuntimeError, self.agent.round, 1003)
        self.assertEqual(self.host.rules[-1], rules.permissions({}, ["10.42.0.30", "10.42.0.7"]))
        self.host.refuses = None
        self.assertEqual(self.permissions(1006), (["10.42.0.9"], ["10.42.0.30", "10.42.0.7"]))
        self.assertEqual(self.host.maps["to_honeypot"], {"10.42.0.7", "10.42.0.9", "10.42.0.30"})

    def test_an_error_of_one_round_does_not_end_the_agent(self):
        self.addCleanup(setattr, agent.time, "sleep", agent.time.sleep)
        agent.time.sleep = lambda seconds: None
        for error in (RuntimeError, ValueError, KeyError, OSError, TypeError, AttributeError):
            ended = iter([False, False, True])
            self.host.changed = lambda: next(ended)
            self.host.chains = lambda: (_ for _ in ()).throw(error("unexpected"))
            self.host.events.clear()
            self.agent.run()
            self.assertEqual([e["error"] for e in self.events("agent-error")], [f"{error.__name__}: {error('unexpected')}"] * 2)

    def test_the_loop_reports_each_round_and_the_silence_of_the_former_run(self):
        self.addCleanup(setattr, agent.time, "sleep", agent.time.sleep)
        agent.time.sleep = lambda seconds: None
        ended = iter([False, False, True])
        self.host.changed = lambda: next(ended)
        self.agent.run()
        self.assertEqual(self.host.rounds, 3)  # the start and two rounds
        self.assertNotIn("silent", self.events("agent-start")[0])
        self.host.former, self.host.changed = 240, lambda: True
        self.agent.run()
        self.assertEqual(self.events("agent-start")[1]["silent"], 240)

    def test_a_round_that_fails_is_reported_as_a_round(self):
        self.addCleanup(setattr, agent.time, "sleep", agent.time.sleep)
        agent.time.sleep = lambda seconds: None
        ended = iter([False, True])
        self.host.changed = lambda: next(ended)
        self.host.chains = lambda: (_ for _ in ()).throw(RuntimeError("unexpected"))
        self.agent.run()
        self.assertEqual((self.host.rounds, len(self.events("agent-error"))), (2, 1))

    def restart(self, count, **ended):
        self.host.pods[0]["status"]["containerStatuses"] = [{"ready": True, "restartCount": count, "lastState": {"terminated": ended}}]

    def test_a_restart_of_a_honeypot_is_reported_once(self):
        self.agent.round(1000)
        self.assertEqual(self.events("honeypot-restarted"), [])
        self.restart(2, reason="Error", exitCode=137, finishedAt="2026-01-01T00:00:10Z")
        self.agent.round(1003)
        self.agent.round(1006)
        self.assertEqual(self.events("honeypot-restarted"), [
            {"event": "honeypot-restarted", "honeypot": "cowrie", "pod": "cowrie-10.42.0.9", "restarts": 2, "added": 2,
             "reason": "Error", "exit_code": 137, "ended": "2026-01-01T00:00:10Z"}])
        # An agent that starts again has the numbers of the last round, and reports the next restart alone.
        self.agent = agent.Agent(sensor(), self.host)
        self.agent.round(1009)
        self.assertEqual(len(self.events("honeypot-restarted")), 1)
        self.restart(3, reason="OOMKilled", exitCode=137, finishedAt="2026-01-01T00:01:00Z")
        self.agent.round(1012)
        last = self.events("honeypot-restarted")[-1]
        self.assertEqual((last["restarts"], last["added"], last["reason"]), (3, 1, "OOMKilled"))

    def test_a_container_that_starts_again_keeps_the_brakes_and_budgets_of_its_experiment(self):
        """During the restart the pod has no captured address and no outbound access. Its chains, which hold the budgets, stay."""
        self.assertEqual(self.permissions(1000), (["10.42.0.9"], []))
        chains = self.experiments()
        self.host.pods[0]["status"]["containerStatuses"] = [{"ready": False, "restartCount": 1, "lastState": {"terminated": {"exitCode": 137}}}]
        self.assertEqual(self.permissions(1003), ([], []))
        self.assertEqual(self.experiments(), chains)
        self.assertEqual(self.host.maps["to_honeypot"], {"10.42.0.7", "10.42.0.9"})
        (nat,) = [r for r in self.host.rules if f"table {rules.NAT} {{" in r]
        self.assertTrue("10.42.0.7" in nat and "10.42.0.9" not in nat, nat)
        self.assertEqual(self.host.reports[-1], ("cowrie", "Waiting", "closed"))
        self.host.pods[0]["status"]["containerStatuses"][0]["ready"] = True
        self.assertEqual(self.permissions(1006), (["10.42.0.9"], []))
        self.assertEqual(self.experiments(), chains)
        self.assertFalse(any(line.startswith("delete chain") for r in self.host.rules for line in r.split("\n")))
        self.assertEqual(self.host.reports[-1], ("cowrie", "Active", "open"))

    def test_the_restarts_of_a_pod_end_with_it(self):
        self.restart(1, reason="Error", exitCode=2)
        self.agent.round(1000)
        self.assertEqual(agent.load_state()["restarts"], {"10.42.0.9": 1})
        self.host.pods[:] = [pod("cowrie", "10.42.0.12"), pod("web", "10.42.0.7")]
        self.agent.round(1003)
        self.assertNotIn("restarts", agent.load_state())
        self.assertEqual(len(self.events("honeypot-restarted")), 1)

    def test_commands_and_agent_do_not_lose_changes(self):
        def command(name):
            for i in range(50):
                with agent.changing_state() as state:
                    guard.entry(state, f"{name}{i}")["quarantined"] = "by a person"
        threads = [threading.Thread(target=command, args=(n,)) for n in "abc"]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len(agent.load_state()["honeypots"]), 150)

    def test_conditions_of_the_sensor(self):
        for name, bad, good in (("conntrack", 95, 0), ("counting", False, True)):
            setattr(self.host, name, bad)
            self.assertEqual(self.permissions(), ([], []), name)
            setattr(self.host, name, good)
            self.assertEqual(self.permissions(), (["10.42.0.9"], []), name)

    def test_takeover_is_remembered_by_name(self):
        self.permissions()
        self.host.refused = {("10.42.0.7", "192.88.99.8", "tcp", 80): 1}
        self.assertEqual(self.permissions(), (["10.42.0.9"], ["10.42.0.7"]))
        self.assertEqual(self.host.reports[-1], ("web", "Quarantined", "none"))
        self.host.pods[-1] = pod("web", "10.42.0.30")
        self.assertEqual(self.permissions(), (["10.42.0.9"], ["10.42.0.30"]))
        self.agent = agent.Agent(sensor(), self.host)
        self.assertEqual(self.permissions(1010), (["10.42.0.9"], ["10.42.0.30"]))

    def test_the_same_refusal_counts_once(self):
        self.host.refused = {("10.42.0.9", "192.88.99.8", "tcp", 25): 50}
        for now in range(1000, 1030, 3):
            self.assertEqual(self.permissions(now), (["10.42.0.9"], []))
        self.assertEqual(self.closed(), {"cowrie": {}})
        self.host.refused = {("10.42.0.9", "192.88.99.8", "tcp", 25): 70}
        self.assertEqual((self.permissions(1031), self.closed()), ((["10.42.0.9"], []), {"cowrie": {"192.88.99.8": "900s"}}))

    def test_a_restart_counts_no_refusal_twice(self):
        self.host.refused = {("10.42.0.9", "192.88.99.8", "tcp", 25): 50}
        self.host.totals = {"10.42.0.9": 50}
        self.assertEqual(self.permissions(1000), (["10.42.0.9"], []))
        for now in (1003, 1006):
            self.agent = agent.Agent(sensor(), self.host)
            self.assertEqual(self.permissions(now), (["10.42.0.9"], []))
        self.assertEqual([e["packets"] for e in self.events("refused")], [50])
        self.host.refused = {("10.42.0.9", "192.88.99.8", "tcp", 25): 61}
        self.host.totals = {"10.42.0.9": 61}
        self.agent = agent.Agent(sensor(), self.host)
        self.assertEqual((self.permissions(1009), self.closed()), ((["10.42.0.9"], []), {"cowrie": {"192.88.99.8": "900s"}}))
        self.assertEqual(([e["packets"] for e in self.events("refused")], self.events("refused-unrecorded")), ([50, 11], []))

    def test_the_numbers_of_another_start_of_the_machine_are_not_used(self):
        """The kernel has new entries then. Each of their packets counts, also with the number of a former entry."""
        self.host.refused = {("10.42.0.7", "192.88.99.8", "tcp", 80): 1}
        self.host.totals = {"10.42.0.7": 1}
        self.assertEqual(self.permissions(1000)[1], ["10.42.0.7"])
        with agent.changing_state() as state:
            state["honeypots"]["web"]["quarantined"] = ""
        self.assertEqual(self.permissions(1003)[1], [])
        self.addCleanup(setattr, agent, "BOOT", agent.BOOT)
        agent.BOOT = os.path.join(os.path.dirname(agent.STATE), "boot")
        with open(agent.BOOT, "w", encoding="ascii") as f:
            f.write("another\n")
        self.agent = agent.Agent(sensor(), self.host)
        self.assertEqual(self.permissions(1006)[1], ["10.42.0.7"])

    def test_the_numbers_are_not_used_after_the_time_of_an_entry(self):
        self.host.refused = {("10.42.0.9", "192.88.99.8", "tcp", 25): 50}
        self.assertEqual(self.permissions(1000), (["10.42.0.9"], []))
        self.agent = agent.Agent(sensor(), self.host)
        self.assertEqual(self.permissions(1000 + rules.REFUSED_SECONDS - 1), (["10.42.0.9"], []))
        self.agent = agent.Agent(sensor(), self.host)
        self.permissions(1000 + rules.REFUSED_SECONDS)
        self.assertEqual([e["packets"] for e in self.events("refused")], [50, 50])

    def test_a_lower_number_is_a_new_entry(self):
        key = ("10.42.0.9", "192.88.99.8", "tcp", 25)
        for packets in (50, 3, 3, 4):
            self.host.refused = {key: packets}
            self.permissions()
        self.assertEqual([e["packets"] for e in self.events("refused")], [50, 3, 1])

    def test_an_unchanged_number_writes_no_state(self):
        self.host.refused = {("10.42.0.1", "224.0.0.251", "udp", 5353): 4, ("10.42.0.1", "224.0.0.252", "udp", 5355): 2}
        self.host.totals = {"10.42.0.1": 6}
        self.permissions(1000)
        written = os.stat(agent.STATE).st_mtime_ns
        self.host.refused = dict(reversed(self.host.refused.items()))
        for now in (1003, 1006):
            self.permissions(now)
        self.assertEqual(os.stat(agent.STATE).st_mtime_ns, written)
        self.host.refused, self.host.totals = {}, {}
        self.permissions(1009)
        self.assertNotIn("seen", agent.load_state())

    def test_packets_without_recorded_destination_are_attempts(self):
        """The kernel counts the packets of each pod also when its table of refused connections is full."""
        self.permissions()
        self.host.totals = {"10.42.0.7": 3, "10.42.0.9": 20, "10.42.0.1": 2}
        self.assertEqual(self.permissions(1003), (["10.42.0.9"], ["10.42.0.7"]))
        self.assertIn("did not record", agent.load_state()["honeypots"]["web"]["quarantined"])
        self.host.totals["10.42.0.9"] = 40
        self.assertEqual(self.permissions(1006), ([], ["10.42.0.7"]))
        self.assertEqual([(e.get("honeypot", e.get("source")), e["packets"]) for e in self.events("refused-unrecorded")],
                         [("10.42.0.1", 2), ("web", 3), ("cowrie", 20), ("cowrie", 20)])

    def test_recorded_packets_are_not_counted_again_from_the_totals(self):
        key = ("10.42.0.9", "192.88.99.8", "tcp", 25)
        # The totals are read before the connections: in the second round one packet has arrived between the two.
        for now, total, recorded in ((1000, 10, 10), (1003, 12, 13), (1006, 13, 13), (1009, 20, 15)):
            self.host.totals, self.host.refused = {"10.42.0.9": total}, {key: recorded}
            self.permissions(now)
        self.assertEqual([e["packets"] for e in self.events("refused")], [10, 3, 2])
        self.assertEqual([e["packets"] for e in self.events("refused-unrecorded")], [5])

    def test_a_quarantine_ends_with_its_experiment(self):
        """It lasts while a pod of the experiment is left. An experiment that a person applies again starts without it."""
        self.host.refused = {("10.42.0.7", "192.88.99.10", "tcp", 80): 1}
        self.assertEqual(self.permissions()[1], ["10.42.0.7"])
        web = self.host.experiments.pop()
        self.assertEqual(self.permissions(1003)[1], ["10.42.0.7"])
        last = self.host.pods.pop([p["status"]["podIP"] for p in self.host.pods].index("10.42.0.7"))
        self.assertEqual(self.permissions(1006)[1], [])
        self.host.experiments.append(web)
        self.host.pods.append(last)
        self.assertEqual(self.permissions(1009)[1], [])

    def test_only_honeypots_are_quarantined(self):
        self.permissions()
        self.host.refused = {("10.42.0.1", "224.0.0.252", "udp", 5355): 1}
        self.assertEqual(self.permissions(), (["10.42.0.9"], []))
        self.assertEqual([e["source"] for e in self.events("refused")], ["10.42.0.1"])
        self.assertNotIn("10.42.0.1", agent.load_state()["honeypots"])

    def test_every_drop_is_an_event(self):
        self.permissions()
        name = f"{self.experiments()[0]}_client_concurrent"
        self.host.count = {name: (5, 300)}
        self.permissions()
        self.host.count = {name: (7, 420), "denied": (1, 60)}
        self.permissions()
        self.permissions()
        self.assertEqual([(e.get("honeypot"), e["rule"], e["packets"], e["bytes"]) for e in self.events("dropped")],
                         [("cowrie", "client_concurrent", 5, 300), (None, "denied", 1, 60), ("cowrie", "client_concurrent", 2, 120)])

    def test_addresses_of_pods_are_recorded(self):
        self.permissions()
        self.permissions()
        self.host.pods[-1] = pod("web", "10.42.0.30")
        self.permissions()
        self.assertEqual([e["addresses"]["web"] for e in self.events("pods")], [["10.42.0.7"], ["10.42.0.30"]])

    def test_changes_of_the_recordings_are_published(self):
        self.permissions()
        self.permissions()
        self.host.pods[-1] = pod("web", "10.42.0.7", deletionTimestamp="5", annotations={cluster.COLLECT: "{"})
        self.permissions()
        self.assertEqual([s[1]["ending"] for s in self.host.sources], [False, True])
        self.assertEqual(len(self.events("refused-experiment")), 1)

    def test_stop_silences_all_pods(self):
        with agent.changing_state() as state:
            state["stopped"] = True
        self.assertEqual(self.permissions(), ([], ["10.42.0.7", "10.42.0.9"]))
        self.assertEqual({r[1] for r in self.host.reports}, {"Stopped"})


class Server(http.server.BaseHTTPRequestHandler):
    """Answers each request with the status in the path, for example /200."""

    def answer(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        content = json.dumps({"method": self.command, "body": body, "token": self.headers["Authorization"]}).encode()
        self.send_response(int(self.path[1:4]))
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    do_GET = do_PATCH = answer

    def log_message(self, *_):
        pass


class Commands(unittest.TestCase):
    """The commands of persons, with the files of the agent in a folder of the test."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        for name in ("STATE", "ANSWER"):
            self.addCleanup(setattr, agent, name, getattr(agent, name))
            setattr(agent, name, os.path.join(folder.name, name))
        self.addCleanup(setattr, system, "log", system.log)
        self.events = []
        system.log = self.events.append
        self.configuration = os.path.join(folder.name, "sensor.json")
        with open(self.configuration, "w", encoding="utf-8") as f:
            json.dump({"interface": "none0", "routed": ["203.0.113.0/24"], "control": {"controller": "10.99.0.1", "endpoint": "198.18.0.10"}}, f)
        with open(agent.ANSWER, "w", encoding="utf-8") as f:
            json.dump({"experiments": [experiment("web", "203.0.113.0/26")], "pods": [pod("web", "10.42.0.7"), pod("former", "10.42.0.8")]}, f)

    def run_command(self, *arguments):
        """Return the exit code and the error output."""
        self.addCleanup(setattr, sys, "argv", sys.argv)
        sys.argv = ["holoscope", "--config", self.configuration, *arguments]
        output = io.StringIO()
        with contextlib.redirect_stderr(output):
            try:
                command.main()
            except SystemExit as e:
                if isinstance(e.code, str):
                    return 1, e.code
                return e.code or 0, output.getvalue()
        return 0, output.getvalue()

    def test_quarantine_needs_a_name_of_the_last_answer(self):
        for name in ("wbe", "cowrie"):
            code, message = self.run_command("quarantine", name)
            self.assertEqual((code, message), (1, f"holoscope: the last answer of the cluster has no experiment {name}"))
        self.assertEqual((agent.load_state(), self.events), (guard.new_state(), []))
        # An experiment, and the pod that is left of an experiment that has ended.
        for name in ("web", "former"):
            self.assertEqual(self.run_command("quarantine", name)[0], 0)
            self.assertEqual(agent.load_state()["honeypots"][name]["quarantined"], "by a person")
        self.assertEqual(self.events[-1], {"event": "command", "command": "quarantine", "honeypot": "former"})

    def test_quarantine_without_an_answer_of_the_cluster_is_refused(self):
        os.remove(agent.ANSWER)
        self.assertEqual(self.run_command("quarantine", "web")[0], 1)
        self.assertEqual(agent.load_state(), guard.new_state())

    def test_release_removes_what_the_kernel_has_counted_for_the_pods(self):
        """An agent that starts later finds no packet of the time before the release."""
        listed = {"refused": [{"elem": {"val": {"concat": [a, "192.88.99.8", "tcp", 80]}, "counter": {"packets": 2, "bytes": 120}}}
                              for a in ("10.42.0.7", "10.42.0.9")],
                  "refused_pods": [{"elem": {"val": a, "counter": {"packets": 2, "bytes": 120}}} for a in ("10.42.0.7", "10.42.0.9")]}
        sent = []
        for name, stand_in in (("nft_json", lambda *words: [{"set": {"name": words[-1], "elem": listed[words[-1]]}}]), ("nft", sent.append)):
            self.addCleanup(setattr, system, name, getattr(system, name))
            setattr(system, name, stand_in)
        with agent.changing_state() as state:
            guard.entry(state, "web").update(quarantined="by a person", strikes=2, destinations={"192.88.99.8": 10**10})
        self.assertEqual(self.run_command("release", "web")[0], 0)
        self.assertEqual(sent, [f"delete element {rules.TABLE} refused {{ 10.42.0.7 . 192.88.99.8 . tcp . 80 }}\n",
                                f"delete element {rules.TABLE} refused_pods {{ 10.42.0.7 }}\n"])
        self.assertEqual(agent.load_state()["honeypots"]["web"],
                         {"quarantined": "", "closed_until": 0, "strikes": 0, "refused": [], "destinations": {}})

    def test_status_shows_the_closed_destinations(self):
        for name, stand_in in (("conntrack_percent", lambda: 0), ("accounting", lambda: True), ("counters", dict)):
            self.addCleanup(setattr, system, name, getattr(system, name))
            setattr(system, name, stand_in)
        now = int(time.time())
        with agent.changing_state() as state:
            guard.entry(state, "web").update(destinations={"192.88.99.8": now + 600, "192.88.99.9": now - 1})
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(self.run_command("status")[0], 0)
        found = json.loads(output.getvalue())["experiments"]["web"]
        self.assertEqual(found["closed_destinations"], {"192.88.99.8": system.stamp(now + 600)})

    def test_mistakes_show_the_name_of_the_command(self):
        for arguments in ((), ("nothing",)):
            code, message = self.run_command(*arguments)
            self.assertNotEqual(code, 0)
            self.assertTrue(message.startswith("usage: holoscope [--config FILE] COMMAND [ARGUMENT]\n"), message)
            self.assertNotIn("python", message)
        self.assertIn("holoscope: error: ", self.run_command()[1])
        self.assertEqual(self.run_command("release")[1], "holoscope: release needs the name of a honeypot")


@unittest.skipUnless(shutil.which("openssl"), "needs the program openssl for the certificates of the test")
class Api(unittest.TestCase):
    """Requests through TLS to a server whose certificate is in the account of the pod."""

    @classmethod
    def setUpClass(cls):
        cls.keys = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.keys.cleanup)
        for name in ("cluster", "other"):
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", f"/CN={name}",
                            "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", os.path.join(cls.keys.name, f"{name}.key"),
                            "-out", os.path.join(cls.keys.name, f"{name}.crt")], check=True, capture_output=True)

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name
        with open(os.path.join(self.folder, "token"), "w", encoding="ascii") as f:
            f.write("secret\n")
        self.trust("cluster")
        self.server = http.server.HTTPServer(("127.0.0.1", 0), Server)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(os.path.join(self.keys.name, "cluster.crt"), os.path.join(self.keys.name, "cluster.key"))
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.cluster = api.Cluster("sensor-1", port=self.server.server_port, account=self.folder, seconds=2)

    def trust(self, name):
        shutil.copy(os.path.join(self.keys.name, f"{name}.crt"), os.path.join(self.folder, "ca.crt"))

    def test_requests(self):
        self.assertEqual(self.cluster.request("PATCH", "/200", {"a": 1}), {"method": "PATCH", "body": '{"a": 1}', "token": "Bearer secret"})

    def test_a_refusal_is_no_answer(self):
        for path in ("/403", "/500", "/302"):
            self.assertRaises(OSError, self.cluster.request, "GET", path)

    def test_a_server_with_another_certificate_gets_no_request(self):
        self.trust("other")
        self.assertRaises(ssl.SSLCertVerificationError, self.cluster.request, "GET", "/200")
        self.trust("cluster")
        self.cluster.address = ("localhost", self.server.server_port)  # a name that the certificate does not contain
        self.assertRaises(ssl.SSLCertVerificationError, self.cluster.request, "GET", "/200")


if __name__ == "__main__":
    unittest.main()
