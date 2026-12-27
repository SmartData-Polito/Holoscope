"""One file starts, changes and ends an experiment on all its sensors, and the cluster or the sensor refuses wrong ones."""
import json
import re
import time

from common import (EXPERIMENTS, SENSORS, active, apply, events, expect, experiments, helm, kubectl, on_sensors, playbook, pods, quick, ssh, together,
                    wait_for)


def limits(sensor):
    """Return the highest number of connections of one client in the rules of "scan"."""
    rules = ssh(sensor, "sudo nft list table inet holoscope")
    return re.findall(r"@x_scan_\w+_client_connections \{ ip saddr ct count over (\d+)", rules)


def start():
    code, _, out = playbook("experiments")
    expect("one playbook applies the files of all experiments", code == 0, "" if code == 0 else out[-3000:])
    seconds = active(timeout=5)
    expect("all sensors have the experiments when it ends", seconds is not None, f"after {seconds} s")
    targets = ["203.0.113.5:80", "198.51.100.112:80", "203.0.113.70:22", "198.51.100.104:22", "203.0.113.96:5000", "198.51.100.64:5000"]
    seconds = wait_for("answers", lambda: quick(*targets) == ["open"] * 6, 60)  # Cowrie starts slowly
    expect("the honeypots answer on both sensors", seconds is not None, f"after {seconds} s")
    stated = on_sensors(lambda s: (len(events(s, "", "experiments")),
                                   sorted({e["honeypot"] for e in events(s, "", "experiment") if e["addresses"] and e["pod"] and e.get("image")})))
    expect("the events of each sensor state its honeypots with their addresses and images",
           all(lists and {n for n, where in EXPERIMENTS.items() if s in where} <= set(named) for s, (lists, named) in stated.items()), stated)


def change():
    """A brake changes in the kernel of both sensors, and the honeypots keep running."""
    before = pods("scan")
    expect("the brakes are in the kernel", on_sensors(limits) == {s: ["64"] for s in SENSORS}, on_sensors(limits))
    apply("scan", "--set brakes.client.concurrent=3")
    seconds = wait_for("changed brake", lambda: on_sensors(limits) == {s: ["3"] for s in SENSORS}, 20)
    expect("a changed brake reaches both sensors, without a restart of the honeypots", seconds is not None and pods("scan") == before,
           f"after {seconds} s")
    script = ("import socket\nfor a in ('203.0.113.96', '198.51.100.64'):\n  kept = []\n  for _ in range(6):\n"
              "    s = socket.socket(); s.settimeout(1)\n    try: s.connect((a, 80)); kept.append(s)\n    except OSError: pass\n  print(len(kept))\n")
    counts = ssh("internet", "python3 -", script).split()
    expect("the changed brake acts", counts == ["3", "3"], f"{counts} connections of 6")
    apply("scan")
    wait_for("former brake", lambda: on_sensors(limits) == {s: ["64"] for s in SENSORS}, 20)


def refusals():
    out = apply("scan", "--set brakes.outbound.concurrent=500")
    expect("the cluster refuses a brake above the ceiling of the platform", "UPGRADE FAILED" in out and "less than or equal" in out, out[-150:])
    out = apply("scan", "--set brakes.client=null")
    expect("Helm refuses an experiment without a brake", "schema" in out and "deployed" not in out, out[-150:])
    before = pods()
    code, changes, out = playbook("experiments")
    expect("after a refused change the file is applied again, and the honeypots keep running", code == 0 and changes == {"lab-controller": 2} and
           pods() == before, changes if code == 0 else out[-3000:])
    foreign = 'honeypot: responder\nsensors: {sensor-1: [198.51.100.90]}\n'
    taken = 'honeypot: responder\nsensors: {sensor-2: ["198.51.100.112-198.51.100.119"]}\n'
    together(lambda: apply("foreign", text=foreign), lambda: apply("taken", text=taken))

    def refused():
        found = experiments()
        return {n: found[s, n].get("message") for s, n in (("sensor-1", "foreign"), ("sensor-2", "taken")) if found[s, n].get("state") == "Refused"}
    wait_for("refusals", lambda: len(refused()) == 2, 20)
    expect("a sensor refuses the address of another sensor, and one of another experiment", "does not capture" in refused().get("foreign", "") and
           "belongs to the experiment web" in refused().get("taken", ""), refused())
    expect("the first experiment keeps its address", quick("198.51.100.112:80", "198.51.100.90:80") == ["open", "silent"])
    together(lambda: helm("uninstall foreign"), lambda: helm("uninstall taken"))


def admission():
    """The cluster refuses a pod that would run outside gVisor."""
    pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "x", "namespace": "sensor-1"}, "spec": {
        "automountServiceAccountToken": False, "securityContext": {"runAsNonRoot": True, "runAsUser": 999, "seccompProfile": {"type": "RuntimeDefault"}},
        "containers": [{"name": "x", "image": "x", "securityContext": {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}}}]}}
    refused = kubectl("create --dry-run=server -f - 2>&1", json.dumps(pod))
    pod["spec"]["runtimeClassName"] = "gvisor"
    accepted = kubectl("create --dry-run=server -f - 2>&1", json.dumps(pod))
    expect("the cluster refuses a pod outside gVisor", "honeypots run in gVisor" in refused and "created" in accepted, refused[-120:])


def run():
    start()
    together(change, admission)
    refusals()


def end():
    """The removal of the experiments leaves nothing on the sensors."""
    together(*(lambda n=n: helm(f"uninstall {n}") for n in EXPERIMENTS))

    def left(sensor):
        rules = ssh(sensor, "sudo nft list ruleset 2>/dev/null | grep -cE 'x_[a-z]+_[0-9a-f]{8}|dnat to|snat to'")
        return [int(rules), len(json.loads(kubectl(f"get pods,configmaps,networkpolicies -n {sensor} -l holoscope.io/experiment -o json"))["items"])]
    seconds = wait_for("removal", lambda: on_sensors(left) == {s: [0, 0] for s in SENSORS}, 60)
    expect("the removal leaves no rule and no pod", seconds is not None, f"after {seconds} s, {on_sensors(left)}")
    time.sleep(1)
    expect("the captured addresses are silent again", quick("203.0.113.5:80", "198.51.100.64:5000") == ["silent"] * 2)
