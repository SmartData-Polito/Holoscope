"""holoscope [--config FILE] COMMAND [ARGUMENT]

Operation, in the pod of the agent
  status            state of the experiments and of the brakes
  quarantine NAME   silence a honeypot until it is released. Its pod stays.
  release NAME      end the quarantine and the closures of a honeypot: its outbound access and single destinations
  stop, start       silence all honeypots of the sensor, or end this. The packet capture continues.

Services in the cluster, which run until stopped
  agent             apply the experiments and supervise the honeypots
  logs              collect the logs and captured files of the honeypots

Services and installation of the sensor
  capture           capture the traffic of the captured addresses. Runs until stopped.
  addresses         take the captured addresses, without an answer to anybody
  remove            give the captured addresses back
  rules             print the fixed rules
  filter            print the filter of the packet capture
  check             captured addresses that another machine uses
  export            hand finished recordings to the controller. Started by SSH only, see export.py.
  admits CONNECTION check that the rules keep an SSH connection possible. CONNECTION is the variable SSH_CONNECTION.
"""
import argparse
import json
import os
import sys
import time

from . import agent, brakes, capture, cluster, config, export, guard, logs, rules, system


def status(sensor):
    state, now = agent.load_state(), time.time()
    answer, answered = agent.load_answer()
    honeypots = cluster.read(sensor, answer["experiments"], answer["pods"])[0] if answer else []
    closed = guard.sensor_closed(sensor, system.conntrack_percent(), int(now - answered) if answered else None, system.accounting())
    permitted = {h.name for h in guard.permitted(state, now, honeypots, closed)}
    result = {"stopped": state["stopped"], "last_answer_of_the_cluster": answered and system.stamp(answered),
              "outbound_closed": closed, "limits": sensor.limits, "ceiling": sensor.ceiling, "experiments": {}}
    for h in honeypots:
        e = state["honeypots"].get(h.name, {})
        until = e.get("closed_until", 0)
        result["experiments"][h.name] = {
            "refused": h.refused, "addresses": [str(n) for n in h.nets], "ports": h.rule_ports(), "pod": h.pod,
            "quarantined": e.get("quarantined", ""),
            "outbound": "none" if not h.outbound else "open" if h.name in permitted else "closed",
            "closed_until": system.stamp(until) if until > now else "",
            "closed_destinations": {d: system.stamp(t) for d, t in sorted(e.get("destinations", {}).items()) if t > now},
            "brakes": h.brakes}
    result["dropped"] = {k: {"packets": v[0], "bytes": v[1]} for k, v in system.counters().items() if v[0]}
    return result


def change(command, name, function):
    """Change the state for the agent, and record it."""
    with agent.changing_state() as state:
        function(guard.entry(state, name) if name else state)
    system.log({"event": "command", "command": command, "honeypot": name})


def main():
    parser = argparse.ArgumentParser(prog="holoscope", usage=__doc__, add_help=False)
    parser.add_argument("--config", default=system.CONFIGURATION)
    parser.add_argument("command")
    parser.add_argument("arguments", nargs="*")
    a = parser.parse_args()
    try:
        sensor = config.load(a.config)
        brakes.ceilings(sensor.ceiling)
        if os.path.exists(f"/sys/class/net/{sensor.interface}"):
            sensor = config.load(a.config, system.own_addresses(), system.gateways(sensor.interface))
    except (config.ConfigError, OSError) as e:
        sys.exit(f"holoscope: {e}")
    name = a.arguments[0] if a.arguments else ""
    if a.command in ("quarantine", "release") and not name:
        sys.exit(f"holoscope: {a.command} needs the name of a honeypot")
    if a.command == "status":
        print(json.dumps(status(sensor), indent=2))
    elif a.command == "rules":
        print(rules.base(sensor), end="")
    elif a.command == "filter":
        print(capture.expression(sensor))
    elif a.command == "check":
        used = system.users(sensor)
        for address, mac in used.items():
            print(f"{address} is used by {mac}")
        sys.exit(1 if used else 0)
    elif a.command == "admits":
        client, _, server, port = " ".join(a.arguments).split()
        if not sensor.admits(system.interface_of(server), client, int(port)):
            sys.exit(f"holoscope: the rules would refuse {client} at port {port} of {server}")
    elif a.command == "agent":
        agent.Agent(sensor).run()
    elif a.command == "capture":
        capture.Service(sensor, system.log, system.nft, lambda: system.counters(capture.TABLE)).run()
    elif a.command == "logs":
        logs.Service(sensor, system.log).run()
    elif a.command == "export":
        try:
            export.serve(os.environ.get("SSH_ORIGINAL_COMMAND", ""), sensor, system.EVENTS, sys.stdout.buffer)
        except (export.ExportError, OSError, ValueError) as e:
            sys.exit(f"holoscope: {e}")
    elif a.command == "addresses":
        system.take_addresses(sensor)
    elif a.command == "remove":
        system.release_addresses(sensor)
        system.nft(f"table {rules.NET}\ndelete table {rules.NET}\n")
    elif a.command == "quarantine":
        # The agent keeps the state of the experiments and pods of the last answer of the cluster, and of no other name.
        answer = agent.load_answer()[0]
        honeypots, pods = cluster.read(sensor, answer["experiments"], answer["pods"]) if answer else ([], {})
        if name not in {h.name for h in honeypots} | set(pods):
            sys.exit(f"holoscope: the last answer of the cluster has no experiment {name}")
        change(a.command, name, lambda e: e.update(quarantined="by a person"))
    elif a.command == "release":
        answer = agent.load_answer()[0]
        pods = cluster.read(sensor, answer["experiments"], answer["pods"])[1].get(name, []) if answer else []
        system.forget_refused(pods)
        agent.forget_refused(system, pods)
        change(a.command, name, lambda e: e.update(quarantined="", closed_until=0, strikes=0, refused=[], destinations={}))
    elif a.command in ("stop", "start"):
        change(a.command, "", lambda s: s.update(stopped=a.command == "stop"))
    else:
        parser.print_usage(sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
