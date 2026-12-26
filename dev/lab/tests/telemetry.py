"""Telemetry of the three machines in the storage: content, chain of the files, a cut tunnel, ended programs, and an attacker who is
root on sensor-2."""
import base64
import hashlib
import json
import shlex
import subprocess
import time

from common import SENSORS, expect, now, on_sensors, ssh, together, wait_for
from failures import cut, join

FOLDER, OBJECTS = "/var/lib/holoscope/telemetry", "/srv/objects/telemetry/raw/telemetry"
PLACES = {"controller": "site=controller/sensor=controller", "sensor-1": "site=lab-1/sensor=sensor-1", "sensor-2": "site=lab-2/sensor=sensor-2"}
NAMES = {"controller": "lab-controller", "sensor-1": "sensor-1", "sensor-2": "sensor-2"}
PERIOD = 30          # telemetry_seconds of the lab
ARRIVAL = 4 * PERIOD  # seconds until a line is in the storage: the rest of its file, the collection and the upload
LINE, FILE = 64 << 10, 32 << 20
contents = {}        # {name of the object: plain content}
former = set()       # objects from before this test, which leaves gaps


def objects(machine):
    found = ssh("internet", f"sudo find {OBJECTS}/{PLACES[machine]} -name '*.zst' 2>/dev/null").splitlines()
    return [n for n in found if n.startswith("/") and n not in former]


def files(machine):
    """Return [(name, content)] of the stored files of a machine, in the order of their names."""
    names = objects(machine)
    for group in [new[i:i + 50] for new in [[n for n in names if n not in contents]] for i in range(0, len(new), 50)]:
        found = ssh("internet", f"for f in {' '.join(map(shlex.quote, group))}; do sudo base64 -w 0 $f; echo; done").splitlines()
        for name, data in zip(group, found):
            r = subprocess.run(["zstd", "-q", "-d", "-c"], input=base64.b64decode(data), capture_output=True)
            contents[name] = r.stdout if r.returncode == 0 else b""
    return sorted((n.rpartition("/")[2], contents[n]) for n in names)


def lines(machine, stream, start=""):
    start = start.removesuffix("Z")  # the times of the lines have milliseconds
    return [e for _, data in files(machine) for e in map(json.loads, data.splitlines()) if e["stream"] == stream and e["@timestamp"] >= start]


def examine(machine):
    """Return what the chain of the files shows: missing numbers, other checksums and new chains."""
    found, last = [], None
    for name, data in files(machine):
        head = json.loads(data.split(b"\n", 1)[0])
        if last and head["chain"] != last["chain"]:
            found.append("new chain")
        elif last and head["number"] != last["number"] + 1:
            found.append("missing")
        elif last and head["former"] != last["sha256"]:
            found.append("changed")
        if head["machine"] != NAMES[machine] or f"-{head['number']:08d}." not in name:
            found.append("other name")
        last = {**head, "sha256": hashlib.sha256(data).hexdigest()}
    return found


def check_content():
    """Each machine sends all of its streams, without an error. The machines can have started a minute ago: the state that counts
    is the first complete one."""
    def complete(machine):
        metrics = lines(machine, "metrics")
        return metrics and "errors" not in metrics[-1] and lines(machine, "inventory") and lines(machine, "logins")
    seconds = wait_for("first files", lambda: all(complete(m) for m in PLACES), 2 * ARRIVAL, 5)
    expect("telemetry: the files of all machines arrive in their bucket", seconds is not None, {m: len(files(m)) for m in PLACES})
    for machine in PLACES:
        metrics, inventory = lines(machine, "metrics")[-1], {}
        for line in lines(machine, "inventory"):
            inventory.update(line)
        errors = metrics.get("errors", {}) | inventory.get("errors", {})
        expect(f"telemetry: each part of the state of {machine} is there", not errors and not metrics.get("left_out") and metrics["clock"] and
               metrics["units"]["k3s.service"]["state"] == "active" and any(" sshd" in e or "systemd" in e for e in inventory["listening"]) and
               inventory["accounts"]["root"] and "inet holoscope" in " ".join(inventory["rules"]) and
               len(inventory["files"].get("/usr/local/sbin/holoscope-telemetry", "")) == 64, errors or sorted(metrics))
        long = [n for n, data in files(machine) if len(data) > FILE or any(len(line) > LINE for line in data.splitlines())]
        expect(f"telemetry: the files and lines of {machine} are within their limits", not long, long[:3])
    controller = lines("controller", "metrics")[-1]
    expect("telemetry: the controller sees the sensors, the pods and the experiments", set(controller["cluster"]["nodes"]) == set(SENSORS) and
           all(n["ready"] for n in controller["cluster"]["nodes"].values()) and "sensor-1/ssh" in controller["cluster"]["experiments"] and
           set(controller["tunnel"]) == set(SENSORS) and all(t["handshake"] is not None for t in controller["tunnel"].values()),
           {k: controller[k] for k in ("tunnel",)} | {"nodes": controller["cluster"]["nodes"]})
    expect("telemetry: the controller has the results of its collections and uploads", set(controller["collection"]) == {*SENSORS, "controller"} and
           all("telemetry" in controller["collection"][s] for s in SENSORS) and "telemetry" in controller["upload"], controller["collection"])
    frame = ssh("internet", f"sudo sh -c 'zstd -l -v $(find {OBJECTS} -name \"*.zst\" | head -n 1)' 2>&1")
    expect("telemetry: a file is one frame with its size and a checksum", "Decompressed Size" in frame and "XXH64" in frame, frame[-300:])


def check_records():
    """The tests before this one have caused events on the sensors and requests to the cluster."""
    services = {e["service"] for e in lines("sensor-1", "events")}
    expect("telemetry: the events of a sensor are there", {"agent", "capture"} <= services, services)
    requests = lines("controller", "audit")
    expect("telemetry: the requests to the cluster are there", bool(requests), requests[-1:])


def check_restarts():
    """The program ends without notice several times, also while it writes. No line is missing or doubled."""
    script = ("for n in $(seq 1 600); do logger -t numbered $n; sleep 0.05; done & "
              "for n in 1 2 3; do sleep 7; systemctl kill -s KILL holoscope-telemetry; done; wait")
    on_sensors(lambda s: ssh(s, f"sudo bash -c {shlex.quote(script)}", timeout=120))

    def numbers(s):
        return [int(e["message"]) for e in lines(s, "journal") if e.get("identifier") == "numbered"]
    wait_for("numbered lines", lambda: all(len(numbers(s)) >= 600 for s in SENSORS), ARRIVAL + 30, 5)
    found = {s: numbers(s) for s in SENSORS}
    expect("telemetry: after three ends without notice each line of the journal is there once", all(n == list(range(1, 601)) for n in found.values()),
           {s: (len(n), len(set(n))) for s, n in found.items()})
    expect("telemetry: the chain of the files has no gap", not any(examine(m) for m in PLACES), {m: examine(m) for m in PLACES})


def check_cut():
    """The files wait at the sensor while the tunnel is cut, and arrive in their order."""
    before = len(files("sensor-1"))
    cut("198.18.3.2")
    try:
        time.sleep(3 * PERIOD)
        waiting = int(ssh("sensor-1", f"sudo ls {FOLDER}/ready | wc -l"))
        silent = len(files("sensor-1"))
        other = lines("controller", "metrics")[-1]
    finally:
        join()
    seconds = wait_for("the waiting files", lambda: len(files("sensor-1")) >= silent + waiting, 180, 5)
    expect("telemetry: files wait during a cut of the tunnel, and arrive afterwards", waiting >= 2 and seconds is not None and not examine("sensor-1"),
           f"{before} files before, {waiting} waited, after {seconds} s, {examine('sensor-1')}")
    expect("telemetry: the controller reports the sensor that does not answer", other["tunnel"]["sensor-1"]["handshake"] >= PERIOD, other["tunnel"]["sensor-1"])


def check_attack():
    """An attacker is root on sensor-2. What was sent stays, and what the attacker changes later is visible."""
    start, unit = now("sensor-2"), "holoscope-telemetry"
    planted = ("mkdir -p /root/.ssh; echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g planted' >> /root/.ssh/authorized_keys; "
               "cp /usr/bin/python3 /tmp/planted; cd /; "
               "systemd-run -q --collect --unit=planted /tmp/planted -m http.server 4445; "
               "logger -p auth.info -t planted 'login of the attacker'")
    ssh("sensor-2", f"sudo sh -c {shlex.quote(planted)}")

    def seen():
        return {k for e in lines("sensor-2", "inventory", start) for k in e["changed"]}

    def port():
        return [p for e in lines("sensor-2", "inventory", start) for p in e.get("listening") or [] if ":4445 " in p and "planted" in p]
    seconds = wait_for("inventory", lambda: {"keys", "listening", "programs"} <= seen() and port(), 4 * PERIOD + ARRIVAL, 5)
    last = {}
    for e in lines("sensor-2", "inventory", start):
        last.update(e)
    expect("telemetry: a new key, a new port and a program in /tmp are in the inventory", seconds is not None and
           any("planted" in k for k in last["keys"].get("/root/.ssh/authorized_keys", [])) and port() and
           any("/tmp/planted" in p for p in last["programs"]), f"after {seconds} s: {seen()}")
    clean = ("systemctl stop planted; rm -f /tmp/planted; sed -i '/planted/d' /root/.ssh/authorized_keys; "
             "journalctl -q --rotate; journalctl -q --vacuum-time=1s; rm -f /var/log/auth.log")
    ssh("sensor-2", f"sudo sh -c {shlex.quote(clean)} 2>&1")

    def login():
        return [e for e in lines("sensor-2", "logins", start) if e["message"] == "login of the attacker"]
    wait_for("login", login, ARRIVAL, 5)
    kept = login()
    expect("telemetry: a login stays in the storage after the attacker has deleted the logs of the sensor", len(kept) == 1, kept)

    # Several files wait: one is deleted, another one is changed.
    ssh("controller", "sudo systemctl stop holoscope-collect-telemetry")
    wait_for("waiting files", lambda: int(ssh("sensor-2", f"sudo ls {FOLDER}/ready | wc -l")) >= 5, 6 * PERIOD + 30, 3)
    names = ssh("sensor-2", f"sudo ls {FOLDER}/ready").splitlines()
    ssh("sensor-2", f"sudo sh -c {shlex.quote(f'cd {FOLDER}/ready; rm {names[1]}; sed -i 2d {names[3]}')}")
    # Files that the controller must refuse: too large, a link to a secret, another name.
    refused = "telemetry-20261201T000000Z-00000001.jsonl"
    ssh("sensor-2", f"sudo sh -c {shlex.quote(f'cd {FOLDER}/ready; truncate -s 33M {refused}; ln -s /etc/shadow telemetry-20261202T000000Z-00000001.jsonl; echo x > ..sensor-1')}")
    ssh("controller", "sudo systemctl start holoscope-collect-telemetry")
    wait_for("gaps", lambda: {"missing", "changed"} <= set(examine("sensor-2")), ARRIVAL + 60, 5)
    expect("telemetry: a deleted and a changed file are visible in the chain", sorted(set(examine("sensor-2"))) == ["changed", "missing"], examine("sensor-2"))

    def problems():
        return " ".join(p for e in lines("controller", "metrics", start) for p in e["collection"]["sensor-2"]["telemetry"]["problems"])
    wait_for("problems", lambda: "unexpected size" in problems() and "unexpected name" in problems(), ARRIVAL + 60, 5)
    expect("telemetry: the controller refuses other files and reports them", "unexpected size" in problems() and "unexpected name" in problems() and
           not any("20261201T" in n or "20261202T" in n for n, _ in files("sensor-2")), problems()[:300])
    expect("telemetry: the other machines are not affected", not examine("controller") and not examine("sensor-1"), len(files("sensor-1")))
    ssh("sensor-2", f"sudo sh -c {shlex.quote(f'cd {FOLDER}/ready; rm -f {refused} telemetry-20261202T000000Z-00000001.jsonl ..sensor-1')}")

    ssh("sensor-2", f"sudo sh -c 'systemctl stop {unit}; rm {FOLDER}/state.json; systemctl start {unit}'")
    seconds = wait_for("new chain", lambda: "new chain" in examine("sensor-2"), ARRIVAL + 30, 5)
    expect("telemetry: a sensor that loses its state begins another chain", seconds is not None, examine("sensor-2"))


def check_flood():
    """Very many lines at sensor-2: each one is stored or counted, however long the program needs for them."""
    start, number, text = now("sensor-2"), 25000, "x" * 900

    def left_out(line):
        return line["left_out"].get("journal", {}).get("lines", 0)
    before = left_out(lines("sensor-2", "metrics")[-1])
    ssh("sensor-2", f"for i in $(seq 1 25); do yes {text} | head -n {number // 25} | logger -t flood; sleep 1; done", timeout=120)

    def found():
        stored = sum(e.get("identifier") == "flood" for e in lines("sensor-2", "journal", start))
        return stored, left_out(lines("sensor-2", "metrics", start)[-1]) - before
    wait_for("lines of the flood", lambda: sum(found()) >= number, 480, 5)
    stored, counted = found()
    size, lag = sum(len(data) for _, data in files("sensor-2")), [e["lag"] for e in lines("sensor-2", "metrics", start)]
    # Other lines of these minutes can be above the limit as well.
    expect("telemetry: each line of a flood of the journal is stored or counted, and the stored bytes have a limit",
           number <= stored + counted < number + 1000 and counted > 10000 and size < 40 << 20,
           f"{stored} lines stored, {counted} counted, {size >> 20} MiB, seconds behind {lag}")


def check_costs():
    """What the program uses, within its limits."""
    def costs(machine):
        read = "systemctl show holoscope-telemetry -p CPUUsageNSec -p ActiveEnterTimestampMonotonic; sed 's/ .*//; s/^/uptime=/' /proc/uptime; " \
               "sed -n -E 's/^(anon|kernel) /\\1=/p' /sys/fs/cgroup/system.slice/holoscope-telemetry.service/memory.stat"
        v = {k: float(x) for k, x in (line.split("=") for line in ssh(machine, f"sudo sh -c {shlex.quote(read)}").split())}
        seconds = max(v["uptime"] - v["ActiveEnterTimestampMonotonic"] / 1e6, 1)
        return {"seconds": round(seconds), "cpu_percent": round(v["CPUUsageNSec"] / 1e7 / seconds, 2), "memory_mb": int(v["anon"] + v["kernel"]) >> 20}
    found = dict(zip(PLACES, together(*(lambda m=m: costs(m) for m in PLACES))))
    expect("telemetry: the program stays below 5 percent of a processor and 100 MB", all(c["cpu_percent"] < 5.5 and c["memory_mb"] < 100 for c in found.values()), found)


def run():
    # The files that follow begin with a whole inventory.
    together(*(lambda m=m: ssh(m, "sudo systemctl stop holoscope-telemetry") for m in PLACES))
    wait_for("the last files", lambda: all(ssh(m, f"sudo ls {FOLDER}/ready | wc -l") == "0" for m in PLACES), ARRIVAL, 3)
    time.sleep(PERIOD)
    check_records()
    for machine in PLACES:
        former.update(objects(machine))
    together(*(lambda m=m: ssh(m, "sudo systemctl start holoscope-telemetry") for m in PLACES))
    check_content()
    check_restarts()
    check_cut()
    check_attack()
    check_flood()
    check_costs()
