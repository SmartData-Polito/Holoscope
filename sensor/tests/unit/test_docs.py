"""The documents state the limits and names that the program has."""
import os
import re
import sys
import unittest

import yaml

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..")
sys.path.insert(0, os.path.join(ROOT, "sensor"))
from holoscope import agent, brakes, capture, cluster, config, logs, rules, system  # noqa: E402

UNITS = {"KiB": 1 << 10, "MiB": 1 << 20, "GiB": 1 << 30}


def number(text):
    value, _, unit = text.strip().partition(" ")
    return int(value) * UNITS.get(unit, 1)


def read(name):
    with open(os.path.join(ROOT, "docs", name), encoding="utf-8") as f:
        return f.read()


def highest(rule):
    """Highest value of a brake in the resource of the cluster."""
    checks = [c["message"].split()[-1] for c in rule.get("x-kubernetes-validations", []) if c["message"].startswith("the highest value is")]
    return str(rule.get("maximum", "")) or (checks[0] if checks else "")


class Documents(unittest.TestCase):
    def test_brakes(self):
        with open(os.path.join(ROOT, "chart", "values.yaml"), encoding="utf-8") as f:
            defaults = yaml.safe_load(f)["brakes"]
        with open(os.path.join(ROOT, "roles", "platform", "files", "experiments.yaml"), encoding="utf-8") as f:
            schema = yaml.safe_load(f)["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"]["brakes"]
        text = read("containment.md")
        rows = dict(re.findall(r"^\| `([a-z]+\.\w+)` \| ([^|]+\|[^|]+)\|", text, re.M))
        for group in ("client", "network", "honeypot", "outbound"):
            for key in brakes.BRAKES[group]:
                value = defaults[group][key]
                expected = str(value).lower() if isinstance(value, bool) else str(value)
                self.assertEqual([v.strip() for v in rows[f"{group}.{key}"].split("|")],
                                 [expected, highest(schema["properties"][group]["properties"][key])], f"{group}.{key}")
        for key, value in defaults["closure"].items():
            limit = highest(schema["properties"]["closure"]["properties"][key])
            self.assertIn(f"`closure.{key}` ({value}{', highest ' + limit if limit else ''})", text)

    def test_limits(self):
        rows = dict(re.findall(r"^\| `(\w+)` \| ([^|]+)\|", read("containment.md"), re.M))
        for name, value in config.LIMITS.items():
            self.assertEqual(number(rows[name]), value, name)

    def test_names_in_the_records(self):
        """Every name that an event or a dropped packet can have is explained, or follows from the name of a brake."""
        sensor = config.Sensor({"interface": "wan", "routed": ["203.0.113.0/24"], "control": {"controller": "10.99.0.1", "endpoint": "198.18.0.10"}})
        names = re.findall(r"^  counter (\w+) \{", rules.base(sensor), re.M)
        names += [n for n in rules.BRAKES if n.replace("_", ".") not in {f"{g}.{k}" for g, keys in brakes.BRAKES.items() for k in keys}]
        text = read("containment.md")
        self.assertEqual([n for n in names if f"`{n}`" not in text], [])

    def test_blocked_ports(self):
        listed = re.search(r"spread or send mail: ([0-9, \n]+)\.", read("containment.md"))[1]
        self.assertEqual([int(p) for p in re.split(r"[,\s]+", listed)], config.BLOCKED_PORTS)

    def test_capture(self):
        rows = dict(re.findall(r"^\| `(\w+)` \| ([^|]+)\|", read("design.md"), re.M))
        for name, value in config.CAPTURE.items():
            if name != "directory":
                self.assertEqual(number(rows[name]), value, name)

    def test_logs(self):
        text = read("design.md")
        rows = dict(re.findall(r"^\| `logs\.(\w+)` \| ([^|]+)\|", text, re.M))
        self.assertEqual({k: number(v) for k, v in rows.items()}, {k: v for k, v in config.LOGS.items() if k != "directory"})

    def test_events_of_the_recordings(self):
        """Every event of the capture, of the logs and of the file of the events is explained, and the limits are those of the program."""
        text, found = read("design.md"), {f"logs-{mode}" for mode in ("full", "reduced", "paused")}
        for name in ("logs.py", "connections.py", "capture.py", "system.py"):
            with open(os.path.join(ROOT, "sensor", "holoscope", name), encoding="utf-8") as f:
                events = set(re.findall(r'"event": "([a-z-]+)"', f.read())) - {"connection"}  # a line of connections-*.jsonl
            self.assertGreater(len(events), 1, name)
            found |= events
        self.assertEqual([e for e in sorted(found) if f"`{e}`" not in text], [])
        self.assertGreater(len(found), 20)
        for limit in (f"has {logs.ENTRIES} entries or more", f"examines {logs.ENTRIES} of", f"more than {logs.EVENTS} of the events",
                      f"above {logs.EVENTS},", f"after {logs.QUIET} seconds without a change", f"until it has {system.DAY >> 20} MiB",
                      f"and {capture.STALLED} seconds more", f"from 1 second to {system.RETRY} seconds", f"is {capture.MARGIN} percent of the disk above"):
            self.assertIn(limit, text)

    def test_record_of_the_experiments(self):
        """The events of the agent that state the honeypot of an address are explained, and the limit of an expression is that of the program."""
        text = read("design.md")
        with open(agent.__file__, encoding="utf-8") as f:
            events = set(re.findall(r'"event": "(experiment[a-z-]*|pods)"', f.read()))
        self.assertEqual(events, {"experiments", "experiment", "experiment-ended", "pods"})
        self.assertEqual([e for e in sorted(events) if f"| `{e}` |" not in text], [])
        self.assertIn(f"with up to {cluster.EXPRESSION} characters", read("experiments.md"))

    def test_variables_of_the_inventory(self):
        """Every variable in the documents exists in a role, and those that a person sets are in the documents."""
        text = read("deployment.md") + read("storage.md")
        roles = ""
        for folder, _, names in os.walk(os.path.join(ROOT, "roles")):
            for name in names:
                if name.endswith((".yml", ".j2")):
                    with open(os.path.join(folder, name), encoding="utf-8") as f:
                        roles += f.read()
        documented = set(re.findall(r"^\| `((?:control|controller|holoscope|platform|collect|upload|k3s)_\w+)` \|", text, re.M))
        self.assertGreater(len(documented), 20)
        self.assertEqual([v for v in sorted(documented) if not re.search(rf"\b{v}\b", roles)], [])
        settings = set()
        for role in ("rules", "upload", "collect"):
            with open(os.path.join(ROOT, "roles", role, "defaults", "main.yml"), encoding="utf-8") as f:
                settings |= set(yaml.safe_load(f))
        self.assertEqual(sorted(settings - documented - {"holoscope_max_connections"}), [])


if __name__ == "__main__":
    unittest.main()
