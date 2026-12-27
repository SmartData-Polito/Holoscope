"""Commands and checks for the tests of the lab. The machines, addresses and experiments are those of dev/lab."""
import json
import os
import re
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor

LAB = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ROOT = os.path.abspath(os.path.join(LAB, "..", ".."))
STATE = os.path.join(ROOT, ".lab" + os.environ.get("HOLOSCOPE_LAB", ""))
SENSORS = ("sensor-1", "sensor-2")
EXPERIMENTS = {"ssh": SENSORS, "web": SENSORS, "scan": SENSORS, "probe": ("sensor-2",)}
PYTHON = "/cowrie/cowrie-env/bin/python3"  # in the image of Cowrie
SESSION = """export SSH_ASKPASS=/tmp/askpass SSH_ASKPASS_REQUIRE=force
printf '#!/bin/sh\\necho lab-password\\n' > /tmp/askpass; chmod +x /tmp/askpass
ssh -b 192.0.2.77 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 \\
  -o PreferredAuthentications=password,keyboard-interactive -o PubkeyAuthentication=no root@%s "%s" < /dev/null"""
failures = []


def ssh(machine, command, text=None, timeout=90):
    """Run a command in a machine of the lab and return its output, or its messages if it has none."""
    r = subprocess.run([f"{LAB}/lab.sh", "ssh", machine, command], input=text, capture_output=True, text=True, timeout=timeout)
    return r.stdout.strip() or r.stderr.strip()


def program(name):
    with open(os.path.join(LAB, "programs", name), encoding="utf-8") as f:
        return f.read()


def playbook(name, *options, inventory=f"{LAB}/inventory.yml"):
    """Run a playbook of the working tree. Return its exit code, the number of changes of each machine, and its output."""
    environment = {**os.environ, "LAB_STATE": STATE, "ANSIBLE_FORCE_COLOR": "0", "ANSIBLE_NOCOLOR": "1"}
    r = subprocess.run(["ansible-playbook", "-i", inventory, f"{name}.yml", *options], cwd=ROOT, env=environment, stdin=subprocess.DEVNULL,
                       capture_output=True, text=True, timeout=1500)
    changes = {machine: int(number) for machine, number in re.findall(r"^(\S+) +: ok=\d+ +changed=(\d+)", r.stdout, re.M)}
    return r.returncode, changes, r.stdout + r.stderr


def expect(what, condition, observed=""):
    if not condition:
        failures.append(what)
    print(f"{'ok  ' if condition else 'FAIL'}  {what}: {observed}", flush=True)


def wait_for(what, condition, timeout=30, pause=1):
    """Return the seconds until the condition holds, None after the timeout."""
    begin = time.time()
    while time.time() - begin < timeout:
        try:
            if condition():
                return round(time.time() - begin, 1)
        except (ValueError, KeyError, IndexError, subprocess.TimeoutExpired):  # a machine without an answer
            pass
        time.sleep(pause)
    print(f"      gave up waiting: {what}", flush=True)
    return None


def together(*functions):
    """Run functions at the same time and return their results."""
    with ThreadPoolExecutor() as pool:
        return [f.result() for f in [pool.submit(f) for f in functions]]


def on_sensors(function):
    """Run function(sensor) for all sensors at the same time and return {sensor: result}."""
    return dict(zip(SENSORS, together(*(lambda s=s: function(s) for s in SENSORS))))


def now(machine="controller"):
    return ssh(machine, "date -u +%Y-%m-%dT%H:%M:%SZ")


def kubectl(arguments, text=None, timeout=90):
    return ssh("controller", f"sudo k3s kubectl {arguments}", text, timeout)


def helm(arguments, text=None):
    return ssh("controller", f"sudo helm --kubeconfig /etc/rancher/k3s/k3s.yaml {arguments} 2>&1", text)


def definition(name):
    with open(os.path.join(LAB, "experiments", name + ".yaml"), encoding="utf-8") as f:
        return f.read()


def apply(name, options="", text=None):
    """Apply an experiment as a person at the controller does."""
    return helm(f"upgrade --install {name} /usr/local/share/holoscope/chart -f - {options}", text or definition(name))


def experiments():
    """Return {(sensor, experiment): status}."""
    items = json.loads(kubectl("get experiments -A -o json"))["items"]
    return {(e["metadata"]["namespace"], e["metadata"]["name"]): e.get("status", {}) for e in items}


def pods(name=None):
    """Return {(sensor, experiment): [(pod, address)]} of the ready pods."""
    result = {}
    for p in json.loads(kubectl("get pods -A -l holoscope.io/experiment -o json"))["items"]:
        ready = any(c["type"] == "Ready" and c["status"] == "True" for c in p["status"].get("conditions", []))
        if ready and "deletionTimestamp" not in p["metadata"]:
            key = p["metadata"]["namespace"], p["metadata"]["labels"]["holoscope.io/experiment"]
            if name in (None, key[1]):
                result.setdefault(key, []).append((p["metadata"]["name"], p["status"]["podIP"]))
    return result


def active(names=tuple(EXPERIMENTS), timeout=120):
    """Wait until all sensors have these experiments, with the address of their present pod."""
    wanted = {(s, n) for n in names for s in EXPERIMENTS[n]}

    def ready():
        found, present = experiments(), pods()
        return all(found.get(k, {}).get("state") == "Active" and [found[k]["pod"]] == [a for _, a in present.get(k, [])] for k in wanted)
    seconds = wait_for(f"experiments {', '.join(names)}", ready, timeout)
    if seconds is None:
        print(kubectl("get experiments,pods -A -o wide"), flush=True)
    return seconds


def inside(sensor, name, script, *arguments, timeout=90):
    """Run a script in a pod with the image of Cowrie and return its JSON output."""
    out = kubectl(f"-n {sensor} exec -i ds/{name} -- {PYTHON} - {' '.join(arguments)}", program(script), timeout)
    return json.loads(out)


def holoscope(sensor, command):
    """Run a command of the agent, in its pod."""
    return kubectl(f"-n holoscope exec ds/agent-{sensor} -- python3 -m holoscope {command}")


def status(sensor):
    return json.loads(holoscope(sensor, "status"))["experiments"]


def events(sensor, start, *names, source="agent"):
    """Events since a time, from the files of the services agent, capture or logs."""
    out = ssh(sensor, f"sudo sh -c 'cat /var/lib/holoscope/{source}/events/*.jsonl'")
    found = [json.loads(line) for line in out.splitlines() if line.startswith("{")]
    return [e for e in found if e["event"] in names and e.get("@timestamp", "") >= start]


def session(address, command):
    """Log in to Cowrie as an attacker and run a command in its emulated shell."""
    return ssh("internet", SESSION % (address, command), timeout=40)


def quick(*targets):
    """Return open or silent for each ADDRESS:PORT, seen from the Internet."""
    script = ("import socket,sys\nfor t in sys.argv[1:]:\n  a,p=t.split(':'); s=socket.socket(); s.settimeout(2)\n"
              "  try: s.connect((a,int(p))); print('open')\n  except OSError: print('silent')\n  s.close()\n")
    return ssh("internet", f"python3 - {' '.join(targets)}", script).split()


def start_servers():
    """Start the servers that attackers use, in the machine "internet"."""
    ssh("internet", "cat > /tmp/servers.py; sudo systemctl stop servers 2>/dev/null; "
                    "sudo systemd-run -q --collect --unit=servers python3 /tmp/servers.py; "
                    "until nc -z 192.88.99.10 80; do sleep 0.2; done", program("servers.py"), timeout=15)
