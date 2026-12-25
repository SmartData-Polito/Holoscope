"""Experiments of a sensor, read from the resources of the cluster.

An experiment (experiments.holoscope.io) has the captured addresses, ports and brakes of its honeypot. Its pod has the label
holoscope.io/experiment with the same name, and the annotation holoscope.io/collect: what it records, see sources().
"""
import json
import re
from dataclasses import dataclass, field

from . import brakes, ranges
from .config import ConfigError

LABEL = "holoscope.io/experiment"
COLLECT = "holoscope.io/collect"
NAME = r"[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?"
EXPRESSION = 200  # longest regular expression for the lines of a check


@dataclass
class Honeypot:
    name: str
    generation: int = 0
    nets: list = field(default_factory=list)
    ports: list = field(default_factory=list)  # (protocol, first public port, last one, port of the pod)
    brakes: dict = None
    pod: str = ""      # address of the ready pod
    image: str = ""    # of this pod
    refused: str = ""  # why the sensor does not apply the experiment
    status: dict = field(default_factory=dict)  # as the cluster has it

    @property
    def outbound(self):
        return bool(self.brakes and self.brakes["outbound.enabled"])

    def rule_ports(self):
        return [(protocol, str(first) if first == last else f"{first}-{last}", port) for protocol, first, last, port in self.ports]


def pod_addresses(items):
    """Return {experiment: [(not ready, address)]} of the pods that exist, the most recent ready one first.

    The kubelet of the sensor reports the state of the containers. The condition "Ready" of a pod is no measure: the server
    sets it to False for all pods of a sensor that was out of contact, although they run.
    """
    result = {}
    for p in sorted(items, key=lambda p: p["metadata"]["creationTimestamp"], reverse=True):
        address = p.get("status", {}).get("podIP")
        if not address:
            continue
        containers = p["status"].get("containerStatuses", [])
        ready = "deletionTimestamp" not in p["metadata"] and bool(containers) and all(c["ready"] for c in containers)
        result.setdefault(p["metadata"]["labels"][LABEL], []).append((not ready, address))
    return {name: sorted(found, key=lambda x: x[0]) for name, found in result.items()}


def restarts(pods):
    """Return {uid of a pod: starts of its container after the first one, with the last end} of the pods that had one.

    The kubelet restarts a container that has ended or that fails its check. The last end has the reason and the exit
    code that the kubelet reports. After failed checks the kubelet sends the signal TERM, and KILL 5 seconds later: a
    program that these signals end has the code 143 or 137, and one that ends itself at TERM its own code.
    """
    found = {}
    for p in pods:
        for c in p.get("status", {}).get("containerStatuses", []):
            if c.get("restartCount"):
                ended = (c.get("lastState") or {}).get("terminated") or {}
                found[p["metadata"]["uid"]] = {
                    "honeypot": p["metadata"]["labels"][LABEL], "pod": p["metadata"]["name"], "restarts": c["restartCount"],
                    "reason": ended.get("reason", ""), "exit_code": ended.get("exitCode"), "ended": ended.get("finishedAt", "")}
    return found


def port_number(value, least=1):
    if not isinstance(value, int) or isinstance(value, bool) or not least <= value <= 65535:
        raise ConfigError(f"invalid port: {value!r}")
    return value


def ports(spec):
    """Return the ports of an experiment. With "tcpPorts" ("FIRST-LAST") all these go to the first port of the pod."""
    given = spec.get("ports") or []
    if not given:
        raise ConfigError("no ports")
    if spec.get("tcpPorts"):
        m = re.fullmatch(r"([0-9]{1,5})-([0-9]{1,5})", spec["tcpPorts"])
        if not m or not 1 <= int(m[1]) <= int(m[2]) <= 65535:
            raise ConfigError(f"invalid ports: {spec['tcpPorts']}")
        return [("tcp", int(m[1]), int(m[2]), port_number(given[0].get("targetPort")))]
    result = []
    for p in given:
        if p.get("protocol", "TCP") not in ("TCP", "UDP"):
            raise ConfigError(f"invalid protocol: {p['protocol']!r}")
        public = port_number(p.get("port"))
        result.append((p.get("protocol", "TCP").lower(), public, public, port_number(p.get("targetPort"))))
    return result


def networks(sensor, wanted):
    """Return the captured ranges of an experiment."""
    try:
        nets = ranges.networks(wanted or [], sensor.exclude + sensor.own)
    except (ValueError, TypeError, AttributeError) as e:
        raise ConfigError(f"invalid address: {e}") from None
    outside = [str(n) for n in nets if not any(n.subnet_of(c) for c in sensor.captured)]
    if outside or not nets:
        raise ConfigError(f"this sensor does not capture {', '.join(outside or map(str, wanted or ['any address']))}")
    return nets


def read(sensor, experiments, pods):
    """Return the honeypots and {experiment: pod addresses}. The oldest experiment keeps an address that two of them have."""
    addresses = pod_addresses(pods)
    images = {p.get("status", {}).get("podIP"): p["spec"]["containers"][0].get("image", "") for p in pods}
    ceiling = brakes.ceilings(sensor.ceiling)
    honeypots, claims = [], []
    for item in sorted(experiments, key=lambda e: (e["metadata"]["creationTimestamp"], e["metadata"]["name"])):
        meta, spec = item["metadata"], item.get("spec") or {}
        h = Honeypot(meta["name"], meta.get("generation", 0), status=item.get("status") or {})
        honeypots.append(h)
        try:
            if not re.fullmatch(NAME, h.name):
                raise ConfigError(f"invalid name: {h.name}")
            nets, wanted, limits = networks(sensor, spec.get("addresses")), ports(spec), brakes.parse(spec.get("brakes"), ceiling)
            mine = [(n, protocol, first, last) for n in nets for protocol, first, last, _ in wanted]
            for n, protocol, first, last in mine:
                for other, n2, protocol2, first2, last2 in claims:
                    if n.overlaps(n2) and protocol == protocol2 and first <= last2 and first2 <= last:
                        raise ConfigError(f"{n} {protocol} {first} belongs to the experiment {other}")
        except ConfigError as e:
            h.refused = str(e)
            continue
        claims += [(h.name, *c) for c in mine]
        h.nets, h.ports, h.brakes = nets, wanted, limits
        ready = [a for not_ready, a in addresses.get(h.name, []) if not not_ready]
        h.pod = ready[0] if ready else ""
        h.image = images.get(h.pod, "")
    return honeypots, {name: [a for _, a in found] for name, found in addresses.items()}


def declared(spec, text):
    """Return the sources of a pod, with the volume that contains each path."""
    try:
        wanted = json.loads(text)
        unknown = set(wanted) - {"output", "logs", "files", "check"}
        if unknown:
            raise ConfigError(f"unknown: {', '.join(sorted(unknown))}")
        output, logs, files = wanted.get("output", "output"), wanted.get("logs", {}), wanted.get("files", {})
        check = wanted.get("check", {})
        names = [output, *logs]
        if len(set(names)) < len(names) or not all(re.fullmatch("[a-z0-9]{1,20}", n) for n in [*names, *files]):
            raise ConfigError("a source needs a name of its own, of lower case letters and digits")
        if set(check) - set(names) or not all(isinstance(e, str) and 0 < len(e) <= EXPRESSION for e in check.values()):
            raise ConfigError(f"the lines of the check have the output or a log, and an expression of up to {EXPRESSION} characters")
        for expression in check.values():
            re.compile(expression.encode())
        paths = {p: p.split("/")[1:] for p in [*logs.values(), *files.values()]}
        if not all(p.startswith("/") and not {"", ".", ".."} & set(parts) for p, parts in paths.items()):
            raise ConfigError("a path begins with / and has no empty part, . or ..")
    except (ValueError, TypeError, AttributeError, re.error) as e:
        raise ConfigError(f"invalid: {e}") from None
    volumes = {v["name"] for v in spec.get("volumes", []) if "emptyDir" in v}
    mounts = {tuple(m["mountPath"].split("/")[1:]): m["name"] for m in spec["containers"][0].get("volumeMounts", [])
              if m["name"] in volumes}

    def place(path, least):
        parts = paths[path]
        mount = next((parts[:n] for n in range(len(parts), 0, -1) if tuple(parts[:n]) in mounts), None)
        if mount is None or len(parts) - len(mount) < least:
            raise ConfigError(f"{path} is not below a writable directory")
        return {"volume": mounts[tuple(mount)], "path": parts[len(mount):]}

    return {"output": output, "logs": {n: place(p, 1) for n, p in logs.items()}, "files": {n: place(p, 0) for n, p in files.items()},
            "check": check}


def sources(pods):
    """Return what each pod records, for the service in logs.py, and {experiment: reason} of refused declarations.

    The declaration is {"output": NAME, "logs": {NAME: PATH}, "files": {NAME: PATH}, "check": {NAME: EXPRESSION}}: the name
    for the container output, log files, directories with captured files, and for a log or the output the regular
    expression of the lines that the check of the honeypot causes. Every setting is optional. The paths are in volumes of
    the pod. A pod has its declaration itself, because it still writes when its experiment is already removed.
    """
    found, refused = [], {}
    for p in sorted(pods, key=lambda p: p["metadata"]["name"]):
        meta, spec = p["metadata"], p["spec"]
        name = meta["labels"][LABEL]
        if not re.fullmatch(NAME, name):
            continue
        try:
            wanted = declared(spec, meta.get("annotations", {}).get(COLLECT, "{}"))
        except ConfigError as e:
            refused[name] = f"collect: {e}"
            wanted = declared(spec, "{}")
        found.append({"honeypot": name, "namespace": meta["namespace"], "pod": meta["name"], "uid": meta["uid"],
                      "address": p.get("status", {}).get("podIP", ""), "container": spec["containers"][0]["name"],
                      "ending": "deletionTimestamp" in meta, **wanted})
    return found, refused
