"""The examples follow the format of an experiment, Helm refuses files with an error, and all parts know the same brakes,
states and highest resources."""
import ast
import copy
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

import jinja2
import yaml

CHART = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
ROOT = os.path.join(CHART, "..")
EXAMPLES = os.path.join(ROOT, "experiments")
IMAGE = "registry.example/honeypot:1@sha256:" + "0" * 64  # a release writes the images of this repository
sys.path.insert(0, os.path.join(ROOT, "sensor"))
sys.dont_write_bytecode = True
from holoscope import agent, brakes, cluster, config  # noqa: E402


def helm(values, chart=CHART):
    r = subprocess.run(["helm", "template", "test", chart, "-f", "-"], input=json.dumps(values), capture_output=True, text=True)
    return r.returncode, r.stderr


def stored(value):
    """An object without its empty settings, as the cluster stores it."""
    if isinstance(value, dict):
        return {k: stored(v) for k, v in value.items() if v is not None}
    return [stored(v) for v in value] if isinstance(value, list) else value


def objects(values, name="test"):
    """Return {kind: [object]} of an experiment."""
    values = {**values, "settings": {"image": IMAGE, **values.get("settings", {})}}
    r = subprocess.run(["helm", "template", name, CHART, "-f", "-"], input=json.dumps(values), capture_output=True, text=True)
    if r.returncode:
        raise AssertionError(r.stderr)
    result = {}
    for o in yaml.safe_load_all(r.stdout):
        result.setdefault(o["kind"], []).append(stored(o))
    return result


def example(name):
    with open(os.path.join(EXAMPLES, name + ".yaml"), encoding="utf-8") as f:
        return yaml.safe_load(f)


def names(groups):
    return {f"{group}.{key}" for group, keys in groups.items() for key in keys}


def quantity(text):
    """Value of a quantity of Kubernetes with the units of the definitions: 2, 500m, 384Mi, 1Gi."""
    number, unit = re.fullmatch(r"(\d+)(m|Ki|Mi|Gi)?", str(text)).groups()
    return int(number) * {None: 1, "m": 0.001, "Ki": 2**10, "Mi": 2**20, "Gi": 2**30}[unit]


def resource():
    """Schema of an experiment in the cluster."""
    with open(os.path.join(ROOT, "roles", "platform", "files", "experiments.yaml"), encoding="utf-8") as f:
        return yaml.safe_load(f)["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]


class Format(unittest.TestCase):
    def refused(self, name, change, expected):
        values = copy.deepcopy(example(name))
        change(values)
        code, message = helm(values)
        self.assertNotEqual(code, 0, "accepted")
        self.assertIn("specifications of the schema", message)
        for word in expected.split("."):  # versions of Helm write the path of a setting in different ways
            self.assertRegex(message, rf"(?<![\w-]){word}(?![\w-])")

    def test_refused(self):
        cases = {
            "no sensor": ("cowrie", lambda v: v.pop("sensors"), "sensors"),
            "sensor without address": ("cowrie", lambda v: v["sensors"].update({"sensor-1": []}), "sensors.sensor-1"),
            "invalid address": ("cowrie", lambda v: v["sensors"].update({"sensor-1": ["203.0.113"]}), "sensors.sensor-1"),
            "unknown setting": ("cowrie", lambda v: v.update(sensor="sensor-1"), "sensor"),
            "misspelled brake": ("cowrie", lambda v: v["brakes"]["client"].update(newPerMinutes=10), "brakes.client.newPerMinutes"),
            "brake removed": ("cowrie", lambda v: v["brakes"]["client"].update(concurrent=None), "brakes.client.concurrent"),
            "group of brakes removed": ("cowrie", lambda v: v["brakes"].update(client=None), "brakes.client"),
            "all brakes removed": ("cowrie", lambda v: v.update(brakes=None), "brakes"),
            "brake of zero": ("cowrie", lambda v: v["brakes"]["client"].update(newPerMinute=0), "brakes.client.newPerMinute"),
            "bytes without unit": ("cowrie", lambda v: v["brakes"].update(honeypot={"bytesPerSecond": 2000000}), "brakes.honeypot.bytesPerSecond"),
            "unknown unit of time": ("cowrie", lambda v: v["brakes"].update(closure={"longest": "1d"}), "brakes.closure.longest"),
            "image without digest": ("cowrie", lambda v: v["settings"].update(image="docker.io/cowrie/cowrie:latest"), "settings.image"),
            "resources of another kind": ("cowrie", lambda v: v["settings"].update(resources={"claims": {"memory": "1Gi"}}), "settings.resources"),
            "limit that is a number": ("cowrie", lambda v: v["settings"].update(resources={"limits": {"memory": 1024}}),
                                       "settings.resources.limits.memory"),
            "no honeypot": ("cowrie", lambda v: v.pop("honeypot"), "honeypot"),
            "check with an empty command": ("cowrie", lambda v: v["settings"].update(check={"command": []}), "settings.check.command"),
            "check with a command that is text": ("cowrie", lambda v: v["settings"].update(check={"command": "true"}), "settings.check.command"),
            "check with an unknown setting": ("cowrie", lambda v: v["settings"].update(check={"period": 5}), "settings.check.period"),
            "check without time to start": ("cowrie", lambda v: v["settings"].update(check={"start": 0}), "settings.check.start"),
            "lines of a check that are no text": ("cowrie", lambda v: v["settings"].update(check={"lines": {"output": 5}}), "settings.check.lines.output"),
        }
        for what, (name, change, expected) in cases.items():
            with self.subTest(what):
                self.refused(name, change, expected)


    def test_refused_names(self):
        """Helm refuses a name that would add settings to an object. Its message has the pattern of the name, and the place in some versions only."""
        with open(os.path.join(CHART, "values.schema.json"), encoding="utf-8") as f:
            definitions = json.load(f)["definitions"]
        variable, path, source = definitions["env"]["propertyNames"]["pattern"], definitions["path"]["pattern"], definitions["source"]["pattern"]
        cases = {
            "variable with a line break": ({"env": {"A\nB": "x"}}, variable),
            "variable with other settings": ({"env": {"A, valueFrom: {secretKeyRef: {name: s, key: k}}}  #": "x"}}, variable),
            "writable directory with other settings": ({"writable": {"/data, subPath: x": "1Mi"}}, path),
            "directory of files with a line break": ({"files": {"/etc/a\nb": {"f": "x"}}}, path),
            "collected directory with a space": ({"collect": {"files": {"samples": "/var/lib/a b"}}}, path),
            "lines of a check for a source with a space": ({"check": {"command": ["/check"], "lines": {"a b": "x"}}}, source),
        }
        for what, (settings, pattern) in cases.items():
            with self.subTest(what):
                values = example("cowrie")
                values["settings"].update(settings)
                code, message = helm(values)
                self.assertNotEqual(code, 0, "accepted")
                self.assertIn("specifications of the schema", message)
                self.assertIn(pattern, message)


class Objects(unittest.TestCase):
    def test_examples(self):
        """Each example has one experiment, one DaemonSet and one policy for each sensor, and the sensor accepts it."""
        examples = [os.path.basename(p)[:-5] for p in glob.glob(os.path.join(EXAMPLES, "*.yaml"))]
        self.assertGreaterEqual(len(examples), 2)
        for name in examples:
            values = example(name)
            with self.subTest(name):
                found = objects(values)
                self.check(values, found)

    def check(self, values, found):
        for kind in ("Experiment", "DaemonSet", "NetworkPolicy"):
            self.assertEqual({o["metadata"]["namespace"] for o in found[kind]}, set(values["sensors"]), kind)
        for o in found["DaemonSet"]:
            pod = o["spec"]["template"]["spec"]
            term = pod["affinity"]["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]["nodeSelectorTerms"][0]
            self.assertEqual(term["matchFields"][0]["values"], [o["metadata"]["namespace"]])
            outbound = values.get("brakes", {}).get("outbound", {}).get("enabled")
            # The rules send the queries of a honeypot with outbound access to a resolver of the sensor, whatever their address.
            self.assertEqual(pod["dnsConfig"]["nameservers"], ["10.43.0.10" if outbound else "127.0.0.1"])
            self.assertEqual((pod["runtimeClassName"], pod["automountServiceAccountToken"]), ("gvisor", False))
            meta = o["spec"]["template"]["metadata"]
            running = {"metadata": {**meta, "name": "p", "namespace": o["metadata"]["namespace"], "uid": "u", "creationTimestamp": "1"}, "spec": pod}
            self.assertEqual(cluster.sources([running])[1], {})
        for o in found["Experiment"]:
            self.assertEqual(o["spec"]["addresses"], values["sensors"][o["metadata"]["namespace"]])
            self.assertTrue(cluster.ports(o["spec"]))
            brakes.parse(o["spec"]["brakes"], brakes.ceilings({}))

    def test_honeypots(self):
        for path in glob.glob(os.path.join(CHART, "honeypots", "*.yaml")):
            name = os.path.basename(path)[:-5]
            with open(path, encoding="utf-8") as f:
                content = yaml.safe_load(f).get("content")
            values = {"honeypot": name, "sensors": {"sensor-1": ["203.0.113.1"]}, "settings": {"content": "site"} if content else {}}
            with self.subTest(name):
                self.check(values, objects(values))

    def test_names_are_text(self):
        """Names that YAML reads as a number or a truth value stay the text of the experiment."""
        values = {"honeypot": "wordpress", "sensors": {"no": ["203.0.113.1"], "123": ["203.0.113.2"]},
                  "settings": {"content": "456", "env": {"NO": "1", "NULL": "2"}, "files": {"/etc/site": {"a": "b"}}, "writable": {"/tmp": "1Mi"}}}
        found = objects(values, "789")
        for kind in ("Experiment", "DaemonSet", "NetworkPolicy", "ConfigMap"):
            self.assertEqual({o["metadata"]["namespace"] for o in found[kind]}, {"no", "123"}, kind)
            for o in found[kind]:
                self.assertRegex(o["metadata"]["name"], "^789(-[0-9a-f]{8})?$" if kind == "ConfigMap" else "^789$")
        for o in found["DaemonSet"]:
            pod = o["spec"]["template"]["spec"]
            self.assertEqual({e["name"]: e["value"] for e in pod["containers"][0]["env"]}, {"NO": "1", "NULL": "2"})
            self.assertEqual({m["mountPath"] for m in pod["containers"][0]["volumeMounts"]}, {"/etc/site", "/persona", "/tmp", "/uploads"})
            volumes = {v["name"].split("-")[0]: v for v in pod["volumes"]}
            self.assertEqual(volumes["content"]["secret"]["secretName"], "456")
            self.assertRegex(volumes["files"]["configMap"]["name"], "^789-[0-9a-f]{8}$")
            self.assertEqual({v["emptyDir"]["sizeLimit"] for v in pod["volumes"] if "emptyDir" in v}, {"1Mi", "32Mi"})

    def refused_definition(self, definition, expected):
        """Helm refuses an experiment with this definition of a honeypot, in a copy of the chart."""
        with tempfile.TemporaryDirectory() as directory:
            chart = shutil.copytree(CHART, os.path.join(directory, "chart"), ignore=shutil.ignore_patterns("tests"))
            with open(os.path.join(chart, "honeypots", "other.yaml"), "w", encoding="utf-8") as f:
                yaml.safe_dump(definition, f)
            code, message = helm({"honeypot": "other", "sensors": {"sensor-1": ["203.0.113.1"]}}, chart)
        self.assertNotEqual(code, 0, "accepted")
        self.assertIn(expected, message)

    def test_limits(self):
        """A honeypot has a limit for its processor time, its memory and its files, in its definition or in the experiment."""
        limits = {"cpu": "1", "memory": "64Mi", "ephemeral-storage": "64Mi"}
        definition = {"image": IMAGE, "ports": [{"port": 80, "targetPort": 8080}]}
        cases = {"no resources": ({}, "cpu"), "no limits": ({"resources": {"requests": {"memory": "64Mi"}}}, "cpu")}
        for missing in ("cpu", "memory", "ephemeral-storage"):
            cases[f"no limit for {missing}"] = ({"resources": {"limits": {k: v for k, v in limits.items() if k != missing}}}, missing)
        for what, (resources, missing) in cases.items():
            with self.subTest(what):
                self.refused_definition({**definition, **resources}, f"has no limit for {missing}")
        found = objects({"honeypot": "responder", "sensors": {"sensor-1": ["203.0.113.1"]}, "settings": {"resources": {"limits": {"memory": "96Mi"}}}})
        container = found["DaemonSet"][0]["spec"]["template"]["spec"]["containers"][0]
        self.assertEqual((container["resources"]["limits"]["memory"], container["resources"]["limits"]["ephemeral-storage"]), ("96Mi", "64Mi"))

    def test_checks(self):
        """Each honeypot of this chart has a check, which the kubelet runs inside the pod: at the start and afterwards."""
        for path in glob.glob(os.path.join(CHART, "honeypots", "*.yaml")):
            name = os.path.basename(path)[:-5]
            with open(path, encoding="utf-8") as f:
                definition = yaml.safe_load(f)
            values = {"honeypot": name, "sensors": {"sensor-1": ["203.0.113.1"]}, "settings": {"content": "site"} if definition.get("content") else {}}
            container = objects(values)["DaemonSet"][0]["spec"]["template"]["spec"]["containers"][0]
            command = definition["check"]["command"]
            with self.subTest(name):
                self.assertEqual(container["startupProbe"], {"exec": {"command": command}, "periodSeconds": 5, "timeoutSeconds": 10,
                                                             "failureThreshold": -(-definition["check"].get("start", 60) // 5)})
                self.assertEqual(container["livenessProbe"], {"exec": {"command": command}, "periodSeconds": 30, "timeoutSeconds": 10,
                                                              "failureThreshold": 3})
                self.assertNotIn("readinessProbe", container)

    def test_lines_of_a_check(self):
        """The pod declares the lines that its check causes, for the sensor that leaves them out of the logs."""
        def declared(name, **settings):
            values = {"honeypot": name, "sensors": {"sensor-1": ["203.0.113.1"]}, "settings": settings}
            return json.loads(objects(values)["DaemonSet"][0]["spec"]["template"]["metadata"]["annotations"]["holoscope.io/collect"])
        with open(os.path.join(CHART, "honeypots", "cowrie.yaml"), encoding="utf-8") as f:
            lines = yaml.safe_load(f)["check"]["lines"]
        found = declared("cowrie")
        self.assertEqual((found["check"], sorted(found)), (lines, ["check", "files", "logs"]))
        local = b'{"session":"a9c580267c78","protocol":"ssh","src_ip":"127.0.0.1","src_port":49200,"dst_ip":"127.0.0.1","dst_port":2222,'
        events = [local + b'"eventid":"cowrie.session.connect","message":"New connection: 127.0.0.1:49200 (127.0.0.1:2222) [session: a9c580267c78]"}',
                  local + b'"duration_ms":2,"eventid":"cowrie.session.closed","message":"Connection lost after 2 milliseconds"}',
                  b'{"eventid": "cowrie.session.closed", "src_ip": "127.0.0.1"}',
                  local + b'"eventid":"cowrie.login.success","username":"root"}',
                  b'{"session":"0c1f","src_ip":"198.51.100.7","dst_ip":"127.0.0.1","eventid":"cowrie.session.connect"}',
                  b'{"session":"0c1f","src_ip":"198.51.100.7","eventid":"cowrie.command.input",'
                  b'"input":"echo \\"src_ip\\":\\"127.0.0.1\\",\\"eventid\\":\\"cowrie.session.closed\\""}']
        self.assertEqual([bool(re.search(lines["events"].encode(), line)) for line in events], [True, True, True, False, False, False])
        output = [b"2026-12-25T01:35:10.717509Z [ssh,a9c580267c78,127.0.0.1] New connection: 127.0.0.1:49200 (127.0.0.1:2222) [session: a9c580267c78]",
                  b"2026-12-25T01:35:10.719713Z [HoneyPotSSHTransport,0,127.0.0.1] connection lost",
                  b"2026-12-25T01:35:10.720603Z [ssh,a9c580267c78,127.0.0.1] Connection lost after 2 milliseconds",
                  b"2026-12-25T01:35:10.713895Z [cowrie.ssh.factory.CowrieSSHFactory] No moduli, no diffie-hellman-group-exchange-sha1",
                  b"2026-12-25T01:35:11.000000Z [HoneyPotSSHTransport,1,127.0.0.1] CMD: id",
                  b"2026-12-25T01:35:11.000000Z [HoneyPotSSHTransport,5,198.51.100.7] CMD: echo [ssh,x,127.0.0.1] New connection: x"]
        self.assertEqual([bool(re.search(lines["output"].encode(), line)) for line in output], [True, True, True, False, False, False])
        self.assertNotIn("check", declared("responder"))
        self.assertEqual(declared("responder", check={"command": ["/bin/check"], "lines": {"output": "^check "}})["check"], {"output": "^check "})

    def test_check_of_an_experiment(self):
        """An experiment changes the check of its honeypot. The time to start counts in checks of 5 seconds."""
        values = {"honeypot": "responder", "sensors": {"sensor-1": ["203.0.113.1"]}, "settings": {"check": {"command": ["/bin/check", "-a"], "start": 7}}}
        container = objects(values)["DaemonSet"][0]["spec"]["template"]["spec"]["containers"][0]
        self.assertEqual((container["startupProbe"]["exec"]["command"], container["startupProbe"]["failureThreshold"]), (["/bin/check", "-a"], 2))
        self.assertEqual(container["livenessProbe"]["exec"]["command"], ["/bin/check", "-a"])

    def test_check_without_command(self):
        definition = {"image": IMAGE, "ports": [{"port": 80, "targetPort": 8080}], "check": {"start": 30},
                      "resources": {"limits": {"cpu": "1", "memory": "64Mi", "ephemeral-storage": "64Mi"}}}
        self.refused_definition(definition, "the check of the honeypot other has no command")

    def test_definition_without_check(self):
        with tempfile.TemporaryDirectory() as directory:
            chart = shutil.copytree(CHART, os.path.join(directory, "chart"), ignore=shutil.ignore_patterns("tests"))
            with open(os.path.join(chart, "honeypots", "other.yaml"), "w", encoding="utf-8") as f:
                yaml.safe_dump({"image": IMAGE, "ports": [{"port": 80, "targetPort": 8080}],
                                "resources": {"limits": {"cpu": "1", "memory": "64Mi", "ephemeral-storage": "64Mi"}}}, f)
            r = subprocess.run(["helm", "template", "test", chart, "-f", "-"], capture_output=True, text=True,
                               input=json.dumps({"honeypot": "other", "sensors": {"sensor-1": ["203.0.113.1"]}}))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("Probe", r.stdout)

    def test_image_of_a_definition(self):
        """The image of a definition has a digest, as the one of an experiment."""
        definition = {"ports": [{"port": 80, "targetPort": 8080}], "resources": {"limits": {"cpu": "1", "memory": "64Mi", "ephemeral-storage": "64Mi"}}}
        for image in ("docker.io/library/nginx:latest", "docker.io/library/nginx@sha256:0000", 1):
            with self.subTest(image):
                self.refused_definition({**definition, "image": image}, "has no digest")

    def test_content(self):
        code, message = helm({"honeypot": "wordpress", "sensors": {"sensor-1": ["203.0.113.1"]}})
        self.assertNotEqual(code, 0)
        self.assertIn("needs settings.content", message)

    def test_unknown_honeypot(self):
        code, message = helm({"honeypot": "nothing", "sensors": {"sensor-1": ["203.0.113.1"]}})
        self.assertNotEqual(code, 0)
        self.assertIn("This chart has: cowrie, responder, wordpress", message)


class Brakes(unittest.TestCase):
    """The chart, its schema, the resource of the cluster and the sensor have the same brakes."""

    @classmethod
    def setUpClass(cls):
        with open(os.path.join(CHART, "values.yaml"), encoding="utf-8") as f:
            cls.values = yaml.safe_load(f)["brakes"]
        with open(os.path.join(CHART, "values.schema.json"), encoding="utf-8") as f:
            cls.schema = json.load(f)["properties"]["brakes"]["properties"]
        cls.resource = resource()["spec"]["properties"]["brakes"]

    def test_names(self):
        self.assertEqual(names({g: s["properties"] for g, s in self.schema.items()}), names(self.values))
        self.assertEqual(names({g: s["required"] for g, s in self.schema.items()}), names(self.values))
        groups = self.resource["properties"]
        self.assertEqual(names({g: s["properties"] for g, s in groups.items()}), names(self.values))
        self.assertEqual(names({g: groups[g]["required"] for g in self.resource["required"]}), names(self.values))
        self.assertEqual(names(brakes.BRAKES), names(self.values))

    def test_defaults_are_below_the_ceilings(self):
        ceilings = {}
        for group, content in self.resource["properties"].items():
            for key, rule in content["properties"].items():
                highest = [v["message"].split()[-1] for v in rule.get("x-kubernetes-validations", []) if v["message"].startswith("the highest value is")]
                if "maximum" in rule:
                    ceilings[f"{group}.{key}"] = rule["maximum"]
                elif highest:
                    ceilings[f"{group}.{key}"] = highest[0]
        self.assertGreater(len(ceilings), 15)
        self.assertTrue(brakes.parse(self.values, brakes.ceilings(ceilings)))
        for name, highest in ceilings.items():
            group, key = name.split(".")
            values = copy.deepcopy(self.values)
            values[group][key] = highest + 1 if isinstance(highest, int) else f"{int(highest[:-1]) + 1}{highest[-1]}" if highest[-1] in "smh" \
                else f"{int(highest[:-2]) + 1}{highest[-2:]}"
            with self.subTest(name), self.assertRaises(config.ConfigError):
                brakes.parse(values, brakes.ceilings(ceilings))

    def test_closure_has_a_lowest_time(self):
        """The cluster has a lowest time for a closure, and the defaults are above it."""
        for key in ("first", "longest"):
            rule = self.resource["properties"]["closure"]["properties"][key]
            lowest = [v for v in rule.get("x-kubernetes-validations", []) if v["message"].startswith("the lowest value is")]
            with self.subTest(key):
                self.assertEqual([(v["rule"], v["message"]) for v in lowest], [("duration(self) >= duration('60s')", "the lowest value is 60s")])
                self.assertGreaterEqual(brakes.duration(self.values["closure"][key]), 60)


class State(unittest.TestCase):
    """The cluster accepts the states that the agent of a sensor reports, and no text without a length."""

    def test_states(self):
        status = resource()["status"]["properties"]
        with open(agent.__file__, encoding="utf-8") as f:
            report = next(n for n in ast.walk(ast.parse(f.read())) if isinstance(n, ast.FunctionDef) and n.name == "report")
        texts = {n.value for n in ast.walk(report) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
        outbound = next(v for d in ast.walk(report) if isinstance(d, ast.Dict) for k, v in zip(d.keys, d.values)
                        if isinstance(k, ast.Constant) and k.value == "outbound")
        self.assertEqual(set(status["state"]["enum"]), {t for t in texts if t.istitle()})
        self.assertEqual(set(status["outbound"]["enum"]), {n.value for n in ast.walk(outbound) if isinstance(n, ast.Constant)})
        for key in ("message", "pod"):
            self.assertIn("maxLength", status[key], key)


class Resources(unittest.TestCase):
    """Each namespace of a sensor has highest resources for the container of a honeypot, and the definitions are below them."""

    @classmethod
    def setUpClass(cls):
        platform = os.path.join(ROOT, "roles", "platform")
        with open(os.path.join(platform, "defaults", "main.yml"), encoding="utf-8") as f:
            cls.highest = yaml.safe_load(f)["platform_honeypot_limits"]
        environment = jinja2.Environment(loader=jinja2.FileSystemLoader(os.path.join(platform, "templates")), undefined=jinja2.StrictUndefined)
        environment.filters["to_json"] = json.dumps
        text = environment.get_template("holoscope.yaml.j2").render(
            groups={"sensors": ["sensor-2", "sensor-1"]}, images={"agent": IMAGE}, capture_user=47000, platform_honeypot_limits=cls.highest)
        cls.objects = [o for o in yaml.safe_load_all(text) if o]

    def test_each_sensor_has_them(self):
        self.assertEqual(set(self.highest), {"cpu", "memory", "ephemeral-storage"})
        sensors = {o["metadata"]["name"] for o in self.objects if o["kind"] == "Namespace" and "holoscope.io/sensor" in o["metadata"]["labels"]}
        self.assertEqual(sensors, {"sensor-1", "sensor-2"})
        ranges = {o["metadata"]["namespace"]: o["spec"]["limits"] for o in self.objects if o["kind"] == "LimitRange"}
        self.assertEqual(ranges, {s: [{"type": "Container", "max": self.highest}] for s in sensors})

    def test_the_services_of_a_sensor_have_a_check(self):
        """The agent and the logs report their rounds in a volume of the pod, and the kubelet reads it. systemd watches the capture."""
        sets = {o["metadata"]["name"]: o["spec"]["template"]["spec"] for o in self.objects if o["kind"] == "DaemonSet"}
        self.assertEqual(set(sets), {"logs", "agent-sensor-1", "agent-sensor-2"})
        sys.path.insert(0, os.path.join(ROOT, "sensor"))
        from holoscope import alive
        for name, spec in sets.items():
            with self.subTest(name):
                (container,) = spec["containers"]
                probe = container["livenessProbe"]
                self.assertEqual(probe["exec"]["command"], ["python3", "-P", "-m", "holoscope.alive"])
                self.assertGreater(probe["timeoutSeconds"], 1)
                self.assertGreaterEqual(probe["failureThreshold"], 3)
                mounts = {m["mountPath"]: m["name"] for m in container["volumeMounts"]}
                volume = next(v for v in spec["volumes"] if v["name"] == mounts[os.path.dirname(alive.FILE)])
                self.assertEqual(volume["emptyDir"]["medium"], "Memory")
        with open(os.path.join(ROOT, "roles", "recording", "files", "holoscope-capture.service"), encoding="utf-8") as f:
            unit = f.read().split("\n")
        self.assertTrue({"WatchdogSec=300s", "NotifyAccess=main", "Restart=always"} <= set(unit), unit)

    def test_definitions_are_below_them(self):
        paths = glob.glob(os.path.join(CHART, "honeypots", "*.yaml"))
        self.assertGreaterEqual(len(paths), 3)
        for path in paths:
            with open(path, encoding="utf-8") as f:
                limits = yaml.safe_load(f)["resources"]["limits"]
            for key, highest in self.highest.items():
                with self.subTest(os.path.basename(path), key=key):
                    self.assertLessEqual(quantity(limits[key]), quantity(highest))


if __name__ == "__main__":
    unittest.main()
