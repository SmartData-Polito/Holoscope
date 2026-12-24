"""An attacker is root on sensor-2 and uses all its credentials against the cluster, the controller and sensor-1."""
import json

from common import active, expect, kubectl, on_sensors, pods, program, quick, ssh, wait_for


def run():
    kubectl("delete csr attack --ignore-not-found")
    counters = "sudo nft -j list counters table inet holoscope"
    pod = pods("ssh")["sensor-1", "ssh"][0][0]
    brakes = kubectl("get experiments -A -o jsonpath='{.items[*].spec}'")
    r = json.loads(ssh("sensor-2", f"sudo python3 - sensor-2 sensor-1 {pod}", program("sensor_root.py")))
    for what, (code, message) in r["refused"].items():
        refused = code in (401, 403) or "denied request" in message or "does not match auth node name" in message
        expect(f"the attacker cannot {what}", refused, f"{code} {message}")
    for what in ("give the other sensor an owner that does not exist", "give the other sensor a finalizer", "give the other sensor an annotation"):
        code, message = r["refused"][what]
        expect(f"the policy of the cluster refuses to {what}", code == 422 and "network settings of a sensor" in message, f"{code} {message}")
    expect("the other sensor is in the cluster and has no owner", r["owners of the other sensor"] == [], r["owners of the other sensor"])
    signed = kubectl("get csr attack --ignore-not-found -o jsonpath='{.status.certificate}'")
    expect("nobody signs a certificate for the attacker", signed == "", f"answer to the request: {r['request for a certificate']}")
    expect("the shared account sees sensors, pods, namespaces and network policies of the cluster", all(n > 0 for n in r["visible"].values()), r["visible"])
    ports = r["controller"]
    expect("the controller offers the port of the API and no other", {p for p, a in ports.items() if a != "silent"} == {"6443"}, ports)
    expect("the attacker does not reach the other sensor", set(r["other sensor"].values()) == {"silent"}, r["other sensor"])
    expect("nothing passes through the controller", set(r["behind the controller"].values()) == {"silent"}, r["behind the controller"])
    expect("the tunnel refuses the address of another sensor", r["with the address of the other sensor"] == "silent", r["with the address of the other sensor"])
    counted = {c["counter"]["name"]: c["counter"]["packets"] for c in json.loads(ssh("controller", counters))["nftables"] if "counter" in c}
    expect("the controller counts the attempts", counted["from_sensors"] > 0, counted)
    expect("the brakes are the same as before", kubectl("get experiments -A -o jsonpath='{.items[*].spec}'") == brakes)
    seconds = wait_for("sensor-2", lambda: "sensor-2 Ready" in " ".join(kubectl("get nodes --no-headers").split()), 90)
    expect("both sensors work after the attack", seconds is not None and active() is not None and
           quick("203.0.113.5:80", "198.51.100.112:80") == ["open"] * 2, on_sensors(lambda s: ssh(s, "systemctl is-active k3s wg-quick@control0")))
    kubectl("delete csr attack --ignore-not-found")
