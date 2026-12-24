"""Reactions to what the honeypots do. Pure functions: observations and state in, new state and events out.

Four reactions, from the weakest:
  destination closed   one honeypot loses one destination for some time
  closed               one honeypot loses its outbound access for some time. It still answers clients.
  quarantined          one honeypot neither answers nor connects, until a person releases it. Its pod stays for examination.
  stopped              all honeypots of the sensor are quarantined, by a person
A honeypot is quarantined when it behaves as its program cannot: a connection although its experiment has no outbound
access. With outbound access, clients choose the destinations of a honeypot. Many clients that send it to one server
cause refusals for this destination, which is then closed alone. A honeypot that is refused at many destinations in a
short time is out of control, and loses the whole access. Refused packets to the sensor, the cluster or a private range
count as all others.
"""
from . import ranges

WINDOW = 60
DETAILS = 50  # refused destinations that each round reports one by one. The others are summed up.
DAY = 86400


def new_state():
    return {"stopped": False, "honeypots": {}}


def entry(state, name):
    return state["honeypots"].setdefault(
        name, {"quarantined": "", "closed_until": 0, "strikes": 0, "refused": [], "destinations": {}})


def react(sensor, state, now, attempts, brakes):
    """Apply the attempts since the last call to the state and return the events.

    attempts: (honeypot, destination, port, protocol, packets) of refused connections. The destination is None for packets
    that the kernel counted without it, because its table of the refused connections was full.
    brakes: {honeypot: brakes of its experiment}. The pod of an experiment that has ended or is refused has no traffic at all.
    Its attempts are recorded and have no consequence, also for a later experiment with this name.

    The state of a honeypot has the refused packets of the last WINDOW seconds, each as [time, destination, packets, open].
    "open" is false for a packet that was refused while its destination or the whole access was closed. Such a packet
    does not close its destination again: a destination that opens again begins a new minute.
    """
    events, reported, others = [], {}, {}
    for name, destination, port, protocol, packets in attempts:
        internal = destination is not None and ranges.contains(sensor.internal, destination)
        reported[name] = reported.get(name, 0) + 1
        if destination is None:
            events.append({"event": "refused-unrecorded", "honeypot": name, "packets": packets})
        elif reported[name] <= DETAILS:
            events.append({"event": "refused", "honeypot": name, "destination": destination, "port": port,
                           "protocol": protocol, "packets": packets, "internal": internal})
        else:
            count, total = others.get(name, (0, 0))
            others[name] = (count + 1, total + packets)
        if name not in brakes:
            continue
        e = entry(state, name)
        # A closure that has ended since the last call is still in the state: these packets belong to its time.
        was_open = now >= e["closed_until"] and destination not in e.get("destinations", {})
        e["refused"].append([now, destination, packets, was_open])
        if not brakes[name].get("outbound.enabled") and not e["quarantined"]:
            e["quarantined"] = f"connection to {destination}:{port} without outbound access" if destination is not None else \
                "connection without outbound access, to a destination that the kernel did not record"
            events.append({"event": "quarantined", "honeypot": name, "reason": e["quarantined"]})
    events += [{"event": "refused-others", "honeypot": name, "destinations": count, "packets": total}
               for name, (count, total) in others.items()]
    for name, e in state["honeypots"].items():
        # The state of a former version has refused packets without their destination, and no closed destinations.
        e["refused"] = [r for r in e["refused"] if len(r) == 4 and now - r[0] < WINDOW]
        e["destinations"] = {d: until for d, until in e.get("destinations", {}).items() if until > now}
        limits = brakes.get(name)
        if not limits or not limits.get("outbound.enabled") or e["quarantined"] or now < e["closed_until"]:
            continue
        events += close(name, e, now, limits)
    return events


def close(name, e, now, limits):
    """Close the destinations of a honeypot that it insists on, or its whole access when the refusals are spread.

    The closed destinations of a honeypot are at most outbound.destinationsPerHour, and those of one call more.
    """
    events, closed, counted, unrecorded = [], e["destinations"], {}, 0
    for _, destination, packets, was_open in e["refused"]:
        if destination is None:
            unrecorded += packets
        else:
            counted[destination] = counted.get(destination, 0) + (packets if was_open else 0)
    # A packet without a recorded destination counts as a destination of its own: the table of the kernel is full
    # when the destinations are many.
    spread, reason = len(counted) + unrecorded, ""
    if spread > limits["outbound.newPerMinute"]:
        reason = f"refused at {spread} destinations in {WINDOW} s"
    else:
        for destination, packets in sorted(counted.items()):
            if packets > limits["closure.refusedPerMinute"] and destination not in closed:
                closed[destination] = now + limits["closure.first"]
                events.append({"event": "destination-closed", "honeypot": name, "destination": destination,
                               "seconds": limits["closure.first"], "reason": f"{packets} refused packets in {WINDOW} s"})
        if len(closed) > limits["outbound.destinationsPerHour"]:
            reason = f"{len(closed)} closed destinations"
    if reason:
        e["strikes"] = e["strikes"] + 1 if now - e["closed_until"] < DAY else 1
        seconds = min(limits["closure.first"] * 2 ** min(e["strikes"] - 1, 20), limits["closure.longest"])
        e["closed_until"], e["refused"] = now + seconds, []
        events.append({"event": "closed", "honeypot": name, "seconds": seconds, "strikes": e["strikes"], "reason": reason})
    return events


def closed_destinations(state, now):
    """Return {honeypot: {destination: seconds that its closure still lasts}}."""
    return {name: {d: until - now for d, until in sorted(e.get("destinations", {}).items()) if until > now}
            for name, e in state["honeypots"].items()}


def sensor_closed(sensor, conntrack_percent, silence, accounting):
    """Return why no honeypot of the sensor may have outbound access, or an empty text.

    silence: seconds since the last answer of the cluster, None if there was none.
    accounting: the kernel counts the bytes of connections, which some brakes need.
    """
    if not accounting:
        return "the kernel does not count the bytes of connections"
    if conntrack_percent > sensor.limits["conntrack_percent"]:
        return f"connection table {conntrack_percent}% full"
    if silence is None or silence > sensor.limits["max_silence"]:
        return "no answer of the cluster" + (f" for {silence} s" if silence is not None else "")
    return ""


def permitted(state, now, honeypots, closed):
    """Return the honeypots that keep their outbound access."""
    if state["stopped"] or closed:
        return []
    result = []
    for h in honeypots:
        e = state["honeypots"].get(h.name)
        if h.outbound and h.pod and not (e and (e["quarantined"] or now < e["closed_until"])):
            result.append(h)
    return result


def quarantined(state, pods):
    """Return the addresses of all pods that must be silent."""
    return [a for name, addresses in pods.items() for a in addresses
            if state["stopped"] or state["honeypots"].get(name, {}).get("quarantined")]
