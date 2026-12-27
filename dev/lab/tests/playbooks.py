"""The playbooks for the operation of a site: experiments, verify, access, restart, remove-sensor, and the examination at the end of site."""
import json
import os
import shutil
import tempfile

import collection
import experiments
from common import LAB, SENSORS, STATE, active, expect, kubectl, on_sensors, playbook, pods, ssh, wait_for

BOOT = "cat /proc/sys/kernel/random/boot_id"


def ended(result):
    """Text for a playbook that ended in another way than expected."""
    return result[2][-3000:]


def files():
    """The experiments follow their files, and nothing else changes."""
    before = pods()
    result = playbook("experiments")
    expect("unchanged files change nothing", result[0] == 0 and result[1] == {"lab-controller": 0} and pods() == before, result[1] or ended(result))
    with tempfile.TemporaryDirectory() as folder:
        shutil.copytree(f"{LAB}/experiments", folder, dirs_exist_ok=True)
        with open(f"{folder}/scan.yaml", "a", encoding="utf-8") as f:
            f.write("brakes: {client: {concurrent: 3}}\n")
        other = "-e", f"experiments_directory={folder}"
        result = playbook("experiments", "--check", *other)
        expect("--check shows the difference and applies nothing", result[0] == 0 and "concurrent: 3" in result[2] and
               on_sensors(experiments.limits) == {s: ["64"] for s in SENSORS}, "" if result[0] == 0 else ended(result))
        result = playbook("experiments", *other)
        seconds = wait_for("changed brake", lambda: on_sensors(experiments.limits) == {s: ["3"] for s in SENSORS}, 20)
        expect("a changed file changes its experiment, and the honeypots keep running", result[0] == 0 and seconds is not None and pods() == before,
               f"after {seconds} s" if result[0] == 0 else ended(result))
        result = playbook("experiments", *other, "-e", "end=scan")
        expect("an experiment that has a file does not end", result[0] != 0 and "scan.yaml first" in result[2] and pods() == before)
        os.remove(f"{folder}/probe.yaml")
        result = playbook("experiments", *other, "-e", "verify_wait=0")
        expect("an experiment without a file is reported", result[0] != 0 and "the experiment probe runs and has no file" in result[2],
               "" if result[0] else ended(result))
        result = playbook("experiments", *other, "-e", "end=probe")
        expect("an experiment without a file ends", result[0] == 0 and not pods("probe"), "" if result[0] == 0 else ended(result))
    result = playbook("experiments")
    expect("the former files start and change the experiments again", result[0] == 0 and active(timeout=5) is not None,
           "" if result[0] == 0 else ended(result))


def faults():
    """The examination finds a fault at the machine that has it, and an installation stops there."""
    collection.collect()  # the last round can have failed at the sensor without power of the part "failures"
    result = playbook("verify")
    expect("a site without a fault passes, with its deliveries", result[0] == 0 and "sensor-1 packets:" in result[2] and
           "sensor-2 telemetry:" in result[2] and not any(result[1].values()), result[1] if result[0] == 0 else ended(result))
    ssh("sensor-1", "sudo mv /usr/bin/tcpdump /usr/bin/tcpdump.away; sudo pkill -x tcpdump")
    try:
        result = playbook("verify", "-e", "verify_wait=0")
        expect("a recorder that does not run is a problem of its sensor", result[0] != 0 and "no tcpdump runs" in result[2] and
               "sensor-2 has no problem" in result[2], "" if result[0] else ended(result))
        result = playbook("site", "--limit", ",".join(SENSORS), "-e", "verify_wait=0")
        install = result[2].partition("PLAY [Install the sensors]")[2]
        expect("an installation stops at a sensor with a problem, before the next one", result[0] != 0 and "no tcpdump runs" in install and
               "[sensor-2]" not in install, "" if result[0] else ended(result))
    finally:
        ssh("sensor-1", "sudo mv /usr/bin/tcpdump.away /usr/bin/tcpdump")
    seconds = wait_for("recorder", lambda: ssh("sensor-1", "pgrep -cx tcpdump") == "1", 90)
    expect("the recorder starts again", seconds is not None, f"after {seconds} s")


def access():
    """SSH accepts no password. A change that locks the administrator out ends by itself."""
    result = playbook("access")
    expect("SSH accepts keys only on all machines", result[0] == 0 and len(result[1]) == 3, result[1] if result[0] == 0 else ended(result))
    result = playbook("access")
    expect("a second run changes nothing", result[0] == 0 and not any(result[1].values()), result[1] if result[0] == 0 else ended(result))
    with tempfile.NamedTemporaryFile("w", suffix=".conf") as f:
        f.write("AllowUsers nobody\n")
        f.flush()
        files = json.dumps({"access_seconds": 90, "access_files": [
            {"src": f.name, "dest": "/etc/ssh/sshd_config.d/01-closed.conf", "mode": "0644", "command": "systemctl reload ssh"}]})
        result = playbook("access", "--limit", "sensor-2", "-e", files)
    seconds = wait_for("access", lambda: "00-holoscope.conf" in (found := ssh("sensor-2", "ls /etc/ssh/sshd_config.d")) and "01-closed.conf" not in found, 120)
    expect("a file that locks the administrator out is undone", result[0] != 0 and "Open a new connection" in result[2] and seconds is not None,
           f"after {seconds} s" if result[0] else ended(result))


def restart():
    """A sensor restarts if an update asks for it, or if a person does, and the playbook waits for its honeypots."""
    before = ssh("sensor-2", BOOT)
    ssh("sensor-2", "sudo rm -f /run/reboot-required")
    result = playbook("restart", "--limit", "sensor-2")
    expect("a machine that waits for no restart keeps running", result[0] == 0 and ssh("sensor-2", BOOT) == before, "" if result[0] == 0 else ended(result))
    ssh("sensor-2", "sudo touch /run/reboot-required")
    result = playbook("restart", "--limit", "sensor-2")
    expect("a machine restarts after an update, and its services run at the end", result[0] == 0 and ssh("sensor-2", BOOT) != before,
           "" if result[0] == 0 else ended(result))
    expect("its honeypots are active again", active() is not None)


def run():
    active()
    files()
    faults()
    access()
    restart()


def nodes():
    return sorted(n["metadata"]["name"] for n in json.loads(kubectl("get nodes -o json"))["items"])


def end():
    """The experiments end. A sensor leaves the site with three steps, and returns as a new one."""
    experiments.end()
    result = playbook("remove-sensor", "-e", "sensor=sensor-2")
    expect("a sensor of the inventory is not removed", result[0] != 0 and "from the inventory" in result[2] and nodes() == list(SENSORS), nodes())
    with open(f"{LAB}/inventory.yml", encoding="utf-8") as f:
        text = f.read()
    smaller = os.path.join(STATE, "inventory-of-one-sensor.yml")
    with open(smaller, "w", encoding="utf-8") as f:
        f.write(text.partition("        sensor-2:")[0])
    results = [playbook("site", "--limit", "controller", inventory=smaller), playbook("remove-sensor", "-e", "sensor=sensor-2", inventory=smaller)]
    left = nodes(), kubectl("get namespace sensor-2 --ignore-not-found -o name")
    expect("a sensor outside the inventory leaves the cluster", [r[0] for r in results] == [0, 0] and left == (["sensor-1"], ""),
           left if not any(r[0] for r in results) else [ended(r) for r in results if r[0]])
    os.remove(smaller)
    result = playbook("site")
    expect("the sensor returns with the playbook of a new sensor", result[0] == 0 and nodes() == list(SENSORS), nodes() if result[0] == 0 else ended(result))
