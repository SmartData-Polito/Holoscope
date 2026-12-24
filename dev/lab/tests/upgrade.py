"""A site of a former release that receives the working tree. upgrade.sh runs these parts around the installation."""
import json

from common import active, events, expect, inside, kubectl, now, on_sensors, pods, ssh, start_servers, status, wait_for

RECORD = "upgrade.json"  # in the controller, which keeps running


def running():
    return {f"{sensor}/{name}": sorted(pod for pod, _ in found) for (sensor, name), found in sorted(pods().items())}


def before():
    """The former release closes the outbound access of a honeypot. The record has the end of the closure and the pods."""
    expect("upgrade: the experiments of the former release are active", active() is not None)
    inside("sensor-1", "ssh", "takeover.py", "scan")
    seconds = wait_for("closure", lambda: status("sensor-1")["ssh"]["closed_until"])
    record = {"start": now(), "closed_until": status("sensor-1")["ssh"]["closed_until"], "pods": running()}
    expect("upgrade: the former release closes the outbound access after a scan", seconds is not None, record["closed_until"])
    ssh("controller", f"cat > {RECORD}", json.dumps(record))


def rolled_out():
    """The pods of the agents and of the logs are those of the installed definition, and run on every sensor."""
    found = json.loads(kubectl("get daemonsets -n holoscope -o json"))["items"]
    return bool(found) and all(
        d["status"].get("observedGeneration") == d["metadata"]["generation"]
        and d["status"]["desiredNumberScheduled"] == d["status"].get("updatedNumberScheduled") == d["status"].get("numberReady")
        for d in found)


def after():
    """The site after the installation, before a person applies an experiment again."""
    former = json.loads(ssh("controller", f"cat {RECORD}"))
    seconds = wait_for("pods of the installed definition", rolled_out, 180, 3)
    expect("upgrade: the agents and the logs of the working tree run on all sensors", seconds is not None, f"{seconds} s")
    seconds = active()
    expect("upgrade: the experiments stay active without a new application", seconds is not None, f"{seconds} s")
    expect("upgrade: the honeypots keep their pods", running() == former["pods"], running())
    # A release with the program of the former one leaves the agents running, and the fixed rules come from the agent or
    # from the installation, whichever is first: neither has an event on every sensor.
    found = on_sensors(lambda s: sorted({e["event"] for e in events(s, former["start"], "agent-error", "refused-experiment")}))
    expect("upgrade: the agents have no error and refuse no experiment", not any(found.values()), found)
    start_servers()
    entry, fetched = status("sensor-1")["ssh"], inside("sensor-1", "ssh", "takeover.py", "fetch")["fetch"]
    if now("sensor-1") < former["closed_until"]:  # both observations are of the closure
        kept = entry["closed_until"] == former["closed_until"] and entry["outbound"] == "closed" and fetched is None
    else:  # an installation that takes as long as the closure: the access opens at its end
        kept = wait_for("end of the closure", lambda: status("sensor-1")["ssh"]["outbound"] == "open", 60) is not None
    expect("upgrade: the outbound access that the former release closed stays closed until the same time", kept,
           f"until {former['closed_until']}, {entry['outbound']} until {entry['closed_until']!r}, fetched {fetched}")
    expect("upgrade: the honeypot of the other sensor keeps its access",
           inside("sensor-2", "ssh", "takeover.py", "fetch")["fetch"] is not None)
