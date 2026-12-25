"""Main loop of a sensor: applies the experiments, renews outbound permissions, and reacts to refused connections.

An experiment takes effect in this order: its brakes are in the kernel, then its pod may answer, then it gets its addresses.
Without an answer of the cluster the experiments stay as they are. The last answer is on the disk, for a restart in this time.
"""
import contextlib
import fcntl
import json
import os
import time

from . import cluster, guard, rules, store, system

INTERVAL = 3  # seconds
REPORT = 60   # seconds between two reports of an unchanged experiment
MESSAGE = 16000  # characters of the message of a report. The cluster refuses a report whose message has more than 16384.
STATE = "/var/lib/holoscope/agent/state.json"
ANSWER = "/var/lib/holoscope/agent/cluster.json"  # last answer of the cluster. Its time is the one of the file.
BOOT = "/proc/sys/kernel/random/boot_id"          # changes when the machine starts, with empty tables in the kernel


def load_state():
    try:
        with open(STATE, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return guard.new_state()


@contextlib.contextmanager
def changing_state():
    """Give the state, and store it afterwards if it has changed. Commands of persons and the agent take turns."""
    os.makedirs(os.path.dirname(STATE), exist_ok=True)
    with open(STATE + ".lock", "w", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        state = load_state()
        before = json.dumps(state)
        yield state
        if json.dumps(state) != before:
            with open(STATE + ".new", "w", encoding="utf-8") as f:
                json.dump(state, f, indent=1)
                f.flush()
                os.fsync(f.fileno())
            os.replace(STATE + ".new", STATE)
            # A quarantine must hold after a power failure too: the new name also has to reach the disk.
            folder = os.open(os.path.dirname(STATE), os.O_RDONLY)
            os.fsync(folder)
            os.close(folder)


def load_answer():
    """Return the last answer of the cluster and its time, (None, None) if there was none."""
    try:
        with open(ANSWER, encoding="utf-8") as f:
            return json.load(f), int(os.stat(ANSWER).st_mtime)
    except (OSError, ValueError):
        return None, None


def boot():
    try:
        with open(BOOT, encoding="ascii") as f:
            return f.read().strip()
    except OSError:
        return ""


def listed(host, kind, *words):
    """Return {name: elements} of the sets or maps that the kernel lists: listed(host, "map", "maps", "table", "inet", "holoscope")."""
    return {item[kind]["name"]: item[kind].get("elem", []) for item in host.nft_json("list", *words) if kind in item}


def tables(host):
    """Return the tables of the kernel, each as "FAMILY NAME"."""
    return {f"{item['table']['family']} {item['table']['name']}" for item in host.nft_json("list", "tables") if "table" in item}


def objects(host):
    """Return (kind, name) of the chains, sets and counters that the kernel has for the containment, without their content."""
    return {(kind, item[kind]["name"]) for item in host.nft_json("-t", "list", "table", *rules.TABLE.split())
            for kind in ("chain", "set", "counter") if kind in item}


def refused_pods(host):
    """Return {pod address: refused packets}. The kernel counts them also when its table of refused connections is full."""
    found = listed(host, "set", "set", *rules.TABLE.split(), "refused_pods").get("refused_pods", [])
    return {e["elem"]["val"]: e["elem"]["counter"]["packets"] for e in found}


def forget_refused(host, addresses):
    """Remove the numbers of refused packets of these pods, as system.forget_refused() removes their refused connections."""
    for address in sorted(set(addresses) & set(refused_pods(host))):
        host.nft(f"delete element {rules.TABLE} refused_pods {{ {address} }}\n")


def added(number, before):
    """Return what a counter of the kernel has gained. A lower number belongs to another entry, which began at zero."""
    return number - before if number >= before else number


class Agent:
    def __init__(self, sensor, host=system):
        self.sensor, self.host = sensor, host
        self.answer, self.answered = load_answer()
        self.honeypots, self.pods, self.sources, self.invalid = [], {}, None, {}
        self.prefixes, self.assigned, self.addresses = {}, None, None  # in the kernel
        self.applied, self.refusals, self.reason = {}, {}, None        # as last reported
        self.day = None                                                # of the last list of the experiments
        self.unloaded, self.ahead, self.boot, self.counting = {}, {}, boot(), False
        self.counts, self.reported = {}, {}
        self.stopped = self.silent = False

    def new_attempts(self, state, owners, now):
        """Return the refused connections since the last round: (honeypot, destination, port, protocol, packets).

        The destination is None for packets that the kernel counted for their pod only, because its table of refused
        connections was full. Packets that come from no honeypot, for example from the bridge of the pods itself, are
        only recorded.

        The numbers of the last round are part of the state, so that an agent that starts again counts no packet twice.
        It uses them after the same start of the machine, and while an entry that they count can still be in the kernel.
        """
        seen = state.get("seen", {})
        if not self.counting and (seen.get("boot") != self.boot or now - seen.get("at", 0) >= rules.REFUSED_SECONDS):
            seen = {}
        self.counting = True
        connections, pods = seen.get("connections", {}), seen.get("pods", {})
        # The totals are read first. A packet between the two readings is in the connections of this round and in the
        # totals of the next one, where "ahead" keeps it from counting again.
        totals, present = refused_pods(self.host), self.host.refused_connections()
        found, recorded, ahead = [], {}, {}
        for key, n in sorted(present.items()):
            source, destination, protocol, port = key
            packets = added(n, connections.get(" ".join(map(str, key)), 0))
            if packets:
                found.append((source, destination, port, protocol, packets))
                recorded[source] = recorded.get(source, 0) + packets
        for source in sorted(set(totals) | set(recorded)):
            more = added(totals.get(source, 0), pods.get(source, 0)) - recorded.get(source, 0) - self.ahead.get(source, 0)
            if more > 0:
                found.append((source, None, None, None, more))
            elif more < 0:
                ahead[source] = min(-more, recorded.get(source, 0))
        self.ahead = ahead
        counted = {"connections": {" ".join(map(str, key)): n for key, n in sorted(present.items())},
                   "pods": dict(sorted(totals.items()))}
        if present or totals:
            unchanged = counted == {"connections": connections, "pods": pods}
            state["seen"] = {"boot": self.boot, "at": seen.get("at", now) if unchanged else now, **counted}
        else:
            state.pop("seen", None)
        attempts = []
        for source, destination, port, protocol, packets in found:
            if source in owners:
                attempts.append((owners[source], destination, port, protocol, packets))
            elif destination is None:
                self.host.log({"event": "refused-unrecorded", "source": source, "packets": packets})
            else:
                self.host.log({"event": "refused", "source": source, "destination": destination, "port": port,
                               "protocol": protocol, "packets": packets})
        return attempts

    def dropped(self):
        """Return an event for each rule that has dropped packets since the last round."""
        present, events = self.host.counters(), []
        for name, (packets, size) in sorted(present.items()):
            before = self.counts.get(name, (0, 0))
            if packets > before[0]:
                experiment, rule = rules.split_counter(name)
                events.append({"event": "dropped", **({"honeypot": experiment} if experiment else {}), "rule": rule,
                               "packets": packets - before[0], "bytes": size - before[1]})
        self.counts = present
        return events

    def restarted(self, state):
        """Return an event for each honeypot whose container has started again since the last round.

        The event has the number of all restarts of the pod, those that it adds, and the last end. The numbers of the
        last round are part of the state: an agent that starts again reports each restart once. Restarts during a
        silence of the cluster are in the first answer after it.
        """
        found = cluster.restarts(self.answer["pods"]) if self.answer else {}
        seen = state.get("restarts", {})
        events = [{"event": "honeypot-restarted", **r, "added": r["restarts"] - seen.get(uid, 0)}
                  for uid, r in sorted(found.items()) if r["restarts"] > seen.get(uid, 0)]
        if found:
            state["restarts"] = {uid: r["restarts"] for uid, r in sorted(found.items())}
        else:
            state.pop("restarts", None)
        return events

    def ask(self, now):
        """Read the experiments and pods. Without an answer the last one remains."""
        try:
            experiments, pods = self.host.read_cluster()
            answer = {"experiments": experiments, "pods": pods}
        except (OSError, ValueError, KeyError, TypeError) as e:
            if not self.silent:
                self.host.log({"event": "cluster-silent", "reason": str(e)[:300]})
            self.silent = True
            return
        if self.silent:
            self.host.log({"event": "cluster-answers"})
        self.silent, self.answered = False, now
        if answer != self.answer:
            store.replace(ANSWER, json.dumps(answer))
            self.answer = answer
        os.utime(ANSWER, (now, now))

    def round(self, now):
        host, sensor = self.host, self.sensor
        self.ask(now)
        chains, present = host.chains(), tables(host)
        if not set(rules.FIXED) <= chains or not {rules.BRIDGE, rules.NET} <= present:
            # Another program has removed rules, or the kernel has the fixed rules of another version of this program.
            host.nft(rules.base(sensor))
            host.log({"event": "rules-loaded"})
            chains = host.chains()
        if rules.NAT not in present:
            self.addresses = None
        if self.answer:
            self.read()
        owners = {a: name for name, found in self.pods.items() for a in found}
        limits = {h.name: h.brakes for h in self.honeypots if h.brakes}
        with changing_state() as state:
            events = guard.react(sensor, state, now, self.new_attempts(state, owners, now), limits) + self.dropped()
            for e in events + self.restarted(state):
                host.log(e)
            if self.answer:  # the state of an experiment ends with it
                present = {h.name for h in self.honeypots} | set(self.pods)
                state["honeypots"] = {name: e for name, e in state["honeypots"].items() if name in present}
        if state["stopped"] != self.stopped:
            host.log({"event": "stopped" if state["stopped"] else "started"})
            self.stopped = state["stopped"]
        open_for = self.apply(state, now, chains)
        if not self.silent:
            self.report(state, open_for, now)

    def read(self):
        """Take the experiments, pods and recordings from the last answer."""
        host = self.host
        self.honeypots, pods = cluster.read(self.sensor, self.answer["experiments"], self.answer["pods"])
        sources, self.invalid = cluster.sources(self.answer["pods"])
        if sources != self.sources:
            host.publish_sources(sources)
            self.sources = sources
        if pods != self.pods:  # the capture of dropped packets has the addresses of the pods
            host.log({"event": "pods", "addresses": pods})
            self.pods = pods
        refusals = {**self.invalid, **{h.name: h.refused for h in self.honeypots if h.refused}}
        for name, reason in refusals.items():
            if self.refusals.get(name) != reason:
                host.log({"event": "refused-experiment", "honeypot": name, "reason": reason})
        self.refusals = refusals

    def apply(self, state, now, chains):
        """Bring the experiments into the kernel. Return the names of the honeypots that have outbound access."""
        host, sensor = self.host, self.sensor
        existing, prefixes, unloaded = rules.prefixes(chains), {}, {}
        for h in self.honeypots:
            if h.refused:
                continue
            prefix, text = rules.experiment(sensor, h.name, h.brakes)
            if prefix not in existing:
                try:
                    host.nft(text)
                except RuntimeError as e:  # the other experiments keep their rules, permissions and quarantine
                    h.refused = unloaded[h.name] = f"the kernel refuses the rules: {str(e)[:300]}"
                    if self.unloaded.get(h.name) != h.refused:
                        host.log({"event": "refused-experiment", "honeypot": h.name, "reason": h.refused})
                    continue
            prefixes[h.name] = prefix
        self.unloaded = unloaded
        accepted = [h for h in self.honeypots if not h.refused]
        silence = max(now - self.answered, 0) if self.answered else None
        reason = guard.sensor_closed(sensor, host.conntrack_percent(), silence, host.accounting())
        if reason != self.reason:
            # The seconds of the silence change in each round.
            if not (reason and self.reason and reason.split(" for ")[0] == self.reason.split(" for ")[0]):
                host.log({"event": "outbound-closed" if reason else "outbound-open", "reason": reason})
            self.reason = reason
        permitted = guard.permitted(state, now, accepted, reason)
        quarantined = guard.quarantined(state, self.pods)
        closed = guard.closed_destinations(state, now)
        text = rules.permissions({h.pod: (prefixes[h.name], h.brakes["outbound.expiresAfter"]) for h in permitted}, quarantined,
                                 {prefixes[h.name]: closed.get(h.name, {}) for h in accepted if h.outbound})
        pods = {a: prefixes[h.name] for h in accepted for a in self.pods.get(h.name, [])}
        assigned = rules.assign(pods)
        addresses = rules.addresses(sensor, [(h.name, h.nets, h.rule_ports(), h.pod) for h in accepted if h.pod],
                                    [(h.pod, h.nets[0][0]) for h in accepted if h.outbound and h.pod])
        # The maps are sent again when the kernel has other addresses in them: another program can have emptied them.
        maps = listed(host, "map", "maps", "table", *rules.TABLE.split())
        if any({e[0] for e in maps.get(name, [])} != set(pods) for name in ("to_honeypot", "from_honeypot")):
            self.assigned = None
        try:
            # One transaction: a permission without the captured address would let a connection leave from that of the sensor.
            host.nft((assigned if assigned != self.assigned else "") + (addresses if addresses != self.addresses else "") + text)
        except RuntimeError:
            # The quarantine does not depend on the rest. No honeypot keeps a permission.
            host.nft(rules.permissions({}, quarantined))
            raise
        self.assigned, self.addresses = assigned, addresses
        old = existing - set(prefixes.values())
        if old:
            host.nft(rules.forget(old, objects(host)))
        applied = {h.name: {"addresses": [str(n) for n in h.nets], "ports": h.rule_ports(), "pod": h.pod, "image": h.image,
                            "brakes": h.brakes} for h in accepted}
        day = now // 86400  # the events of each day in UTC state all experiments, also those that have not changed
        if day != self.day:
            host.log({"event": "experiments", "honeypots": sorted(applied)})
        for name, settings in applied.items():
            if day != self.day or self.applied.get(name) != settings:
                host.log({"event": "experiment", "honeypot": name, **settings})
        for name in set(self.applied) - set(applied):
            host.log({"event": "experiment-ended", "honeypot": name})
        self.applied, self.day = applied, day
        return {h.name for h in permitted}

    def report(self, state, open_for, now):
        """Write the state of each experiment to the cluster: when it changes, and as a sign of life."""
        for h in self.honeypots:
            e = state["honeypots"].get(h.name, {})
            message = h.refused or self.invalid.get(h.name, "")
            if h.refused:
                name = "Refused"
            elif state["stopped"]:
                name = "Stopped"
            elif e.get("quarantined"):
                name, message = "Quarantined", e["quarantined"]
            elif not h.pod:
                name = "Waiting"
            else:
                name = "Active"
            status = {"state": name, "message": message[:MESSAGE], "pod": h.pod, "observedGeneration": h.generation,
                      "outbound": "none" if not h.outbound else "open" if h.name in open_for else "closed"}
            if any(h.status.get(k) != v for k, v in status.items()) or now - self.reported.get(h.name, 0) >= REPORT:
                try:
                    self.host.report(h.name, {**status, "reportedAt": system.stamp(now)})
                    self.reported[h.name] = now
                except (OSError, ValueError) as error:  # the next round repeats it
                    self.host.log({"event": "status-not-written", "honeypot": h.name, "reason": str(error)[:300]})

    def run(self):
        self.counts = self.host.counters()
        # "silent" is the time since the last round of the former run in this pod: above alive.STALE after a restart
        # that the check of the pod has caused.
        former = self.host.silence()
        self.host.log({"event": "agent-start", "captured": [str(n) for n in self.sensor.captured], "limits": self.sensor.limits,
                       "ceiling": self.sensor.ceiling, "dropped_before": {k: v for k, v in self.counts.items() if v[0]},
                       **({} if former is None else {"silent": former})})
        self.host.alive()
        while not self.host.changed():  # the kubelet starts the agent again, with the new configuration
            try:
                self.round(int(time.time()))
            except (RuntimeError, ValueError, KeyError, OSError, TypeError, AttributeError) as e:
                self.host.log({"event": "agent-error", "error": f"{type(e).__name__}: {e}"})
            self.host.alive()  # a round that fails is reported by its event, and the loop continues
            time.sleep(INTERVAL)
