import os
import re
import sys
import unittest

sys.path[:0] = [os.path.join(os.path.dirname(__file__), *up) for up in (("..",), ("..", ".."))]
import experiments  # noqa: E402
from holoscope import brakes, capture, config, ranges, rules  # noqa: E402

BASE = {"interface": "wan", "routed": ["203.0.113.0/24"], "arp": ["192.0.2.0/24"], "exclude": ["192.0.2.5"],
        "control": {"controller": "10.99.0.1", "endpoint": "198.18.0.10"}}
OWN, ROUTER = ["192.0.2.2"], ["192.0.2.1"]


def sensor(**settings):
    return config.Sensor({**BASE, **settings}, OWN, ROUTER)


class Ranges(unittest.TestCase):
    def count(self, *args):
        return len(ranges.addresses(ranges.networks(*args)))

    def test_forms(self):
        self.assertEqual(self.count(["192.0.2.0/24"]), 256)
        self.assertEqual(self.count(["192.0.2.3-192.0.2.80", "192.0.2.90-192.0.2.126"]), 78 + 37)
        self.assertEqual(self.count(["192.0.2.7"]), 1)

    def test_overlaps_and_exclusions(self):
        self.assertEqual(self.count(["192.0.2.0/25", "192.0.2.0/24"], ["192.0.2.1", "192.0.2.200-192.0.2.209"]), 245)
        self.assertEqual(self.count(["192.0.2.0/24"], ["192.0.0.0/16"]), 0)


class Configuration(unittest.TestCase):
    def refused(self, text, **settings):
        with self.assertRaisesRegex(config.ConfigError, text):
            sensor(**settings)

    def test_own_and_excluded_addresses_are_never_captured(self):
        s = sensor()
        for a in OWN + ROUTER + ["192.0.2.5"]:
            self.assertFalse(ranges.contains(s.captured, a))
            self.assertTrue(ranges.contains(s.protected, a))

    def test_mistakes_are_refused(self):
        self.refused("unknown settings: interfaces", interfaces="wan")
        self.refused("limits: unknown settings", limits={"bytes": 3})
        self.refused("not a positive number", limits={"max_silence": 0})
        self.refused("not a positive number", limits={"max_silence": True})
        self.refused("not a positive number", limits={"max_silence": "10"})
        self.refused("invalid address", routed=["203.0.113.0/33"])
        self.refused("invalid address", resolvers=["dns.example"])
        self.refused("no captured address", routed=[], arp=[])

    def test_values_that_the_rules_contain_as_text_are_checked(self):
        control = BASE["control"]
        for text, settings in {
                "interface: not the name": {"interface": 'wan" accept comment "'},
                "pod_interface: not the name": {"pod_interface": "cni0 cni1"},
                "control.interface: not the name": {"control": {**control, "interface": "a-name-of-16-chars"}},
                "control.ports: not a list of ports": {"control": {**control, "ports": "22"}},
                "control.ports: not a list of ports: [0]": {"control": {**control, "ports": [0]}},
                "control: controller, endpoint and ports": {"control": {**control, "ports": []}},
                "control: controller, endpoint and ports are required": {"control": {**control, "controller": "10.99.0.0/24"}},
                "control: not a group of settings": {"control": ["10.99.0.1"]},
                "blocked_ports: not a list of ports": {"blocked_ports": ["22 } accept"]},
                "blocked_ports: not a list of ports: [65536]": {"blocked_ports": [65536]},
                "management: not a list of ports with their sources": {"management": [{"port": 22}]},
                "management: not a list of ports: ['22']": {"management": [{"port": "22", "sources": ["192.0.2.0/24"]}]},
                "management: not a list of addresses": {"management": [{"port": 22, "sources": "192.0.2.0/24"}]},
                "invalid address or range": {"management": [{"port": 22, "sources": ["192.0.2.9 } accept"]}]},
                "management: a port needs sources": {"management": [{"port": 22, "sources": []}]},
                "resolvers: invalid address": {"resolvers": ["192.0.2.0/24"]},
                "resolvers: not a list of addresses": {"resolvers": "192.0.2.53"},
                "exclude: not a list of addresses": {"exclude": [5]},
                "limits.bytes_per_second: above 4294967295": {"limits": {"bytes_per_second": 1 << 32}},
                "limits: not a group of settings": {"limits": [1]},
                "ceiling: not a group of settings": {"ceiling": "1Mi"},
                "capture.directory: not a text": {"capture": {"directory": 5}}}.items():
            self.refused(re.escape(text), **settings)
        self.assertRaisesRegex(config.ConfigError, "not a group of settings", config.Sensor, [])
        self.assertRaisesRegex(config.ConfigError, "invalid address or range", config.Sensor, BASE, ["192.0.2.2/33"])

    def test_the_rules_get_the_sources_as_networks(self):
        s = sensor(management=[{"port": 22, "sources": [" 192.0.2.8-192.0.2.11", "192.0.2.9", "198.18.5.5"]}])
        self.assertEqual(s.management, [{"port": 22, "sources": ["192.0.2.8/30", "198.18.5.5/32"]}])
        self.assertIn('iifname "wan" ip saddr { 192.0.2.8/30, 198.18.5.5/32 } tcp dport 22 accept', rules.base(s))

    def test_the_addresses_of_the_sensor_are_protected_and_its_neighbours_are_not(self):
        """Its own addresses are no captured addresses. A public machine next to the sensor is a destination like any other."""
        s = config.Sensor({**BASE, "arp": ["192.0.2.0/25"]}, ["192.0.2.2", "198.51.100.2", "198.18.7.7"], ROUTER)
        self.assertEqual(s.own, ["192.0.2.2", "198.51.100.2", "198.18.7.7"])
        for a in ("192.0.2.2", "192.0.2.3", "198.51.100.2", "198.18.7.7"):  # the sensor, and a captured address of its own
            self.assertTrue(ranges.contains(s.protected, a), a)
        for a in ("192.0.2.200", "198.51.100.14", "198.18.7.8"):
            self.assertFalse(ranges.contains(s.protected, a), a)
        self.assertTrue(ranges.contains(s.captured, "192.0.2.3"))
        self.assertFalse(ranges.contains(s.captured, "192.0.2.2"))
        self.assertFalse(ranges.contains(s.internal, "192.0.2.200"))
        self.assertRaisesRegex(config.ConfigError, "invalid address", config.Sensor, BASE, ["192.0.2.2/24"], ROUTER)

    def test_control_network_is_separate(self):
        self.refused("interface of its own", control={**BASE["control"], "interface": "wan"})
        self.refused("captured address", control={**BASE["control"], "endpoint": "203.0.113.9"})
        self.refused("captured address", control={**BASE["control"], "controller": "203.0.113.9"})
        self.refused("required", control={"controller": "10.99.0.1"})

    def test_sensor_stays_reachable(self):
        self.refused("unreachable", control=None)
        self.assertEqual(len(sensor(control=None, management=[{"port": 22, "sources": ["0.0.0.0/0"]}]).management), 1)

    def test_connection_of_the_administrator(self):
        s = sensor(management=[{"port": 2022, "sources": ["192.0.2.0/24", "198.18.5.5"]}])
        for interface, client, port, expected in (
                ("wan", "192.0.2.9", 2022, True), ("wan", "198.18.5.5", 2022, True), ("wan", "192.0.2.9", 22, False),
                ("wan", "198.18.5.6", 2022, False), ("wan", "2001:db8::1", 22, False), ("control0", "10.99.0.1", 22, True), ("control0", "10.99.0.3", 22, False),
                ("control0", "10.99.0.1", 80, False), ("mgmt", "10.0.2.2", 22, True), ("cni0", "10.42.0.3", 22, False)):
            self.assertEqual(s.admits(interface, client, port), expected, (interface, client, port))

    def test_controller_and_private_ranges_are_protected(self):
        s = sensor(protected=["192.88.99.128/25"])
        for a in ("198.18.0.10", "10.99.0.1", "192.168.1.1", "169.254.169.254", "203.0.113.9", "192.88.99.130"):
            self.assertTrue(ranges.contains(s.protected, a), a)
        self.assertFalse(ranges.contains(s.protected, "192.88.99.8"))


class Brakes(unittest.TestCase):
    def parse(self, ceiling=None, **changes):
        return brakes.parse(experiments.brakes({k.replace("__", "."): v for k, v in changes.items()}), brakes.ceilings(ceiling or {}))

    def test_the_defaults_of_the_chart(self):
        found = self.parse()
        self.assertEqual((found["client.bytesPerHour"], found["closure.longest"], found["outbound.enabled"]), (100 << 20, 86400, False))
        self.assertEqual({k.partition(".")[0] for k in found}, set(experiments.DEFAULTS))

    def test_every_brake_exists_in_the_rules(self):
        s = sensor(resolvers=["192.0.2.53"])
        prefix, text = rules.experiment(s, "x", self.parse(outbound__enabled=True))
        names = {f"{group}_{key}" for group, keys in brakes.BRAKES.items() for key in keys}
        # The agent applies these, or they are the time of an entry in a set.
        elsewhere = {"outbound_enabled", "outbound_expiresAfter", "closure_refusedPerMinute", "closure_first", "closure_longest"}
        self.assertEqual(names - elsewhere, set(rules.BRAKES) - {"outbound_protected", "outbound_closedDestination"})
        for name in rules.BRAKES:
            self.assertRegex(text, rf"counter name {prefix}_{name} goto drop_{name}\n")
            self.assertIn(f"  chain drop_{name} {{\n", rules.base(s))

    def test_no_drop_without_a_counter(self):
        """Every way to lose a packet is counted, by the rule itself or by the rules before it in its chain."""
        s = sensor(resolvers=["192.0.2.53"])
        text = rules.base(s) + rules.experiment(s, "x", self.parse(outbound__enabled=True))[1]
        silent, chain, seen = set(), "", False
        for line in text.split("\n"):
            if m := re.match(r"  chain (\S+) \{$", line):
                chain, seen = m[1], False
            seen = seen or line.startswith("    counter name ")
            if line.startswith("    ") and line.endswith("drop") and "counter name" not in line and not seen:
                silent.add(chain)
            if (m := re.search(r"goto drop_(\w+)$", line)) and m[1] in rules.BRAKES:
                self.assertIn(f"_{m[1]} goto", line, "the rule of a brake counts the packet itself")
            if line.endswith("goto drop_received"):
                self.assertIn("_outbound_receivedPerConnection goto", line, "the rule of a brake counts the packet itself")
        self.assertEqual(silent - {f"drop_{n}" for n in rules.BRAKES}, {"drop_received", "refuse", "silent_in", "silent_out"},
                         "The rules that lead to refuse and drop_received count. The capture has the packets for silent addresses.")

    def test_the_names_of_the_fixed_chains(self):
        """The agent loads the fixed rules again when one of these chains is missing."""
        text = rules.base(sensor()).split(f"table {rules.BRIDGE}")[0]
        self.assertEqual(sorted(rules.FIXED), sorted(set(re.findall(r"^  chain (\S+) \{", text, re.M))))

    def test_limits_reach_the_rules(self):
        s = sensor(resolvers=["192.0.2.53"])
        for name in set(brakes.LIMITS) - {"outbound.expiresAfter", "closure.refusedPerMinute", "closure.first", "closure.longest"}:
            text = rules.experiment(s, "x", {**self.parse(outbound__enabled=True), name: 7919})[1]
            self.assertIn("7919", text, name)
        self.assertIn("timeout 7919s", rules.permissions({"10.42.0.9": ("x", 7919)}, []))
        self.assertIn("7919 bytes/second", rules.base(sensor(limits={"bytes_per_second": 7919})))

    def test_values_above_the_ceiling_of_the_sensor_are_refused(self):
        ceiling = {"client.concurrent": 64, "outbound.bytesPerHour": "1Mi", "closure.refusedPerMinute": 60}
        self.parse(ceiling)
        for changes in ({"client__concurrent": 65}, {"outbound__bytesPerHour": "1025Ki"}, {"closure__refusedPerMinute": 61}):
            with self.assertRaisesRegex(config.ConfigError, "above the ceiling"):
                self.parse(ceiling, **changes)

    def test_the_ceiling_of_a_closure_is_its_shortest_time(self):
        """A shorter closure is the weaker brake."""
        ceiling = {"closure.first": "15m", "closure.longest": "24h"}
        self.parse(ceiling)
        self.parse(ceiling, closure__first="1h", closure__longest="48h")
        for changes in ({"closure__first": "899s"}, {"closure__longest": "23h"}):
            with self.assertRaisesRegex(config.ConfigError, "below the lowest value"):
                self.parse(ceiling, **changes)

    def test_values_that_the_kernel_would_not_apply_as_written_are_refused(self):
        highest = {"client__concurrent": brakes.MOST, "outbound__packetsPerSecond": brakes.MOST, "honeypot__bytesPerSecond": "4194303Ki",
                   "client__bytesPerHour": "8589934591Gi", "outbound__longestConnection": "99999999s", "closure__longest": "27777h"}
        self.parse(**highest)
        for name, value in {"client__concurrent": brakes.MOST + 1, "outbound__packetsPerSecond": 1 << 32, "honeypot__bytesPerSecond": "4Gi",
                            "client__bytesPerHour": "8589934592Gi", "outbound__longestConnection": "100000000s",
                            "outbound__expiresAfter": "27778h"}.items():
            with self.assertRaisesRegex(config.ConfigError, "above [0-9]+: ", msg=name):
                self.parse(**{name: value})
        self.assertRaisesRegex(config.ConfigError, "above", brakes.ceilings, {"honeypot.bytesPerSecond": "4Gi"})

    def test_mistakes_in_a_ceiling_are_refused(self):
        for ceiling in ({"client.concurent": 3}, {"client.concurrent": "3"}, {"outbound.bytesPerHour": 1000}, {"outbound.enabled": True}):
            self.assertRaises(config.ConfigError, brakes.ceilings, ceiling)

    def test_invalid_brakes_are_refused(self):
        for name, values in {"client__concurrent": (0, -1, "5", True, 1.5, None), "client__bytesPerHour": (0, 5, "5", "5M", "0Ki", "1.5Mi", "5Mi "),
                             "closure__first": (5, "5", "0s", "5d", "5m\n"), "outbound__enabled": (0, "true", None),
                             "outbound__blockedPorts": ([0], "22", ["22 } accept"], [True], None), "client__concurent": (3,)}.items():
            for value in values:
                with self.assertRaises(config.ConfigError, msg=f"{name} {value!r}"):
                    self.parse(**{name: value})
        for given in (None, [], {}, {"client": None}):
            self.assertRaises(config.ConfigError, brakes.parse, given, {})

    def test_ports_of_the_sensor_stay_blocked(self):
        text = rules.experiment(sensor(), "x", self.parse(outbound__enabled=True, outbound__blockedPorts=[8081]))[1]
        self.assertRegex(text, r"tcp dport \{ 22, 23, 25, .*8081")

    def test_changed_program_gets_another_prefix(self):
        before = rules.experiment(sensor(), "x", self.parse())[0]
        original = rules.experiment_rules
        self.addCleanup(setattr, rules, "experiment_rules", original)
        rules.experiment_rules = lambda *a: original(*a).replace("goto denied", "drop")
        self.assertNotEqual(rules.experiment(sensor(), "x", self.parse())[0], before)

    def test_changed_brakes_get_another_prefix(self):
        names = {rules.experiment(s, "x", self.parse(outbound__enabled=True, **changes))[0] for s, changes in
                 ((sensor(), {}), (sensor(), {"outbound__concurrent": 3}), (sensor(blocked_ports=[22]), {}))}
        self.assertEqual(len(names), 3)
        self.assertEqual(rules.experiment(sensor(), "x", self.parse())[0], rules.experiment(sensor(), "x", self.parse(client__concurrent=64))[0])

    def test_names(self):
        """The name of an experiment is part of names in the kernel, also when it looks like one of them."""
        for name in ("a", "a-b", "x-0a1b2c3d", "web-2"):
            prefix, text = rules.experiment(sensor(), name, self.parse())
            chains = set(re.findall(r"^  chain (\S+) \{$", text, re.M))
            self.assertEqual(rules.prefixes(chains | {"from_pod", "drop_denied"}), {prefix})
            self.assertEqual(rules.split_counter(f"{prefix}_client_newPerMinute"), (name, "client_newPerMinute"))
        self.assertEqual(rules.split_counter("sensor_bytesPerSecond"), ("", "sensor_bytesPerSecond"))


class Filter(unittest.TestCase):
    def test_filter_selects_captured_and_rejects_control(self):
        f = capture.expression(sensor())
        self.assertTrue(f.startswith("ip and (net 192.0.2.0/32 or net 192.0.2.3/32 or net 192.0.2.4/32 or net 192.0.2.6/31 "))
        self.assertEqual(f.split(" and not (")[1], "host 10.99.0.1 or host 198.18.0.10 or host 192.0.2.2)")

    def test_traffic_with_the_router_is_captured(self):
        self.assertNotIn("192.0.2.1 ", capture.expression(sensor()).split(" and not (")[1])


if __name__ == "__main__":
    unittest.main()
