"""nftables rules, as text.

Fixed rules, loaded before the network starts (base):
  inet holoscope       protects the sensor and drops all traffic of the pods, except that of the experiments
  bridge holoscope     keeps the pods of the sensor apart, whose packets to each other stay in the bridge
  ip holoscope_net     keeps captured addresses silent
Rules of the agent:
  inet holoscope       chains for each experiment with its brakes, and maps from the address of a pod to its chains
  ip holoscope_nat     gives captured addresses to the honeypots
A pod that is in no map neither receives nor sends a packet. Outbound permissions expire unless the agent renews them.

Each rule is one line. A packet that is dropped by one chain stays dropped, whatever other tables say. Every drop in the
tables "holoscope" has a counter, and a copy of the packet goes to the log group LOG_GROUP with the name of the rule, see
capture.py. The table that keeps captured addresses silent drops without a counter.
"""
import hashlib
import re

TABLE = "inet holoscope"
BRIDGE = "bridge holoscope"
NET = "ip holoscope_net"
NAT = "ip holoscope_nat"
LOG_GROUP = 100
REFUSED_SECONDS = 600  # time after its last packet that the kernel keeps the entry of a refused connection

# Reasons to drop a packet. A brake GROUP.KEY of an experiment has the name GROUP_KEY.
# Dropped on the way to a honeypot: the capture of the traffic already has the complete packet.
INBOUND_BRAKES = ["client_newPerMinute", "network_newPerMinute", "client_concurrent", "honeypot_concurrent",
                  "honeypot_receivedPerHour"]
# Dropped before they leave: these packets are in no other capture.
ANSWER_BRAKES = ["client_udpAnswersPerMinute", "client_bytesPerHour", "honeypot_bytesPerSecond"]
# In the order in which a packet meets them. A packet that one of them drops counts as an attempt.
OUTBOUND_BRAKES = ["outbound_packetsPerSecond", "outbound_bytesPerHour", "outbound_receivedPerConnection",
                   "outbound_dnsPerMinute", "outbound_protected", "outbound_blockedPorts", "outbound_closedDestination",
                   "outbound_newPerMinute", "outbound_concurrent", "outbound_newPerDestinationPerMinute",
                   "outbound_destinationsPerHour", "outbound_bytesPerConnection", "outbound_longestConnection"]
BRAKES = INBOUND_BRAKES + ANSWER_BRAKES + OUTBOUND_BRAKES
# The same for all experiments.
INBOUND = ["stray_inbound", "pod_address", "no_experiment", "quarantined_inbound"]
UNSEEN = ["quarantined", "stray_outbound", "sensor_bytesPerSecond", "sensor_port"]
# Chains of the fixed rules in TABLE. The agent loads the fixed rules again when one of them is missing.
FIXED = [*(f"drop_{n}" for n in INBOUND + UNSEEN + BRAKES), "drop_received", "refuse", "denied", "sensor_rate", "from_pod",
         "to_pod", "forward", "input"]
# A TCP packet without payload is as long as its two headers. A packet with IP options is in no entry.
PAYLOAD = "ip hdrlength . ip length . tcp doff != { " + ", ".join(f"5 . {20 + 4 * n} . {n}" for n in range(5, 16)) + " }"


def elements(items):
    return f"elements = {{ {', '.join(str(i) for i in items)} }}; " if items else ""


def burst(rate):
    return max(rate // 3, 5)


def record(reason, size=0):
    """Rule that copies a packet, or its first bytes, to the log group. The counters also contain what is above the rate."""
    cut = f" snaplen {size}" if size else ""
    return f'    limit rate 100/second burst 1000 packets log prefix "{reason}" group {LOG_GROUP}{cut}'


def drop(reason, statement):
    """Rule that drops a packet for a reason that is the same for all experiments."""
    return f"    {statement} goto drop_{reason}"


def base(sensor):
    """The fixed rules. Loading them again keeps the experiments, permissions and quarantine."""
    wan, pods = sensor.interface, sensor.pod_interface
    # The set is declared empty, emptied and filled: a network that contains an address of the set in the kernel
    # cannot be added to it.
    declared = "  set protected { type ipv4_addr; flags interval; }"
    protected = f"  set protected {{ type ipv4_addr; flags interval; {elements(sensor.protected)}}}"
    sets = f"""
  set quarantine {{ type ipv4_addr; }}
  map to_honeypot {{ type ipv4_addr : verdict; }}
  map from_honeypot {{ type ipv4_addr : verdict; }}
  map outbound {{ type ipv4_addr : verdict; flags timeout; }}
  set refused {{ type ipv4_addr . ipv4_addr . inet_proto . inet_service; size 4096; flags dynamic,timeout; timeout {REFUSED_SECONDS}s; }}
  set refused_pods {{ type ipv4_addr; size 1024; flags dynamic,timeout; timeout {REFUSED_SECONDS}s; }}
{declared}"""
    management = [f'    iifname "{wan}" ip saddr {{ {", ".join(m["sources"])} }} tcp dport {int(m["port"])} accept'
                  for m in sensor.management]
    control_in = []
    if sensor.control:
        c = sensor.control
        control_in = [
            f'    iifname "{c["interface"]}" ct state established,related accept',
            f'    iifname "{c["interface"]}" ip saddr {c["controller"]} tcp dport {{ {", ".join(map(str, c["ports"]))} }} accept',
            f'    iifname "{c["interface"]}" counter name control_refused drop']
    rate = sensor.limits["bytes_per_second"]
    chains = {
        **{f"drop_{n}": [f"    counter name {n}", record(n, 128), "    drop"] for n in INBOUND},
        **{f"drop_{n}": [f"    counter name {n}", record(n), "    drop"] for n in UNSEEN},
        # Packets that a brake drops are counted by the experiment.
        **{f"drop_{n}": [record(n, 128), "    drop"] for n in INBOUND_BRAKES},
        **{f"drop_{n}": [record(n), "    drop"] for n in ANSWER_BRAKES},
        # Packets to a honeypot on a connection that it opened.
        "drop_received": [record("outbound_receivedPerConnection", 128), "    drop"],
        # Attempts are recorded for the agent. Stray packets of finished connections are not attempts. The number of
        # each pod comes first: it is recorded also when the table of the destinations is full.
        "refuse": ["    tcp flags & (syn | ack) != syn drop",
                   "    meta l4proto { tcp, udp } update @refused_pods { ip saddr counter }",
                   "    meta l4proto { tcp, udp } update @refused { ip saddr . ip daddr . meta l4proto . th dport counter }",
                   "    drop"],
        "denied": ["    counter name denied", record("denied"), "    goto refuse"],
        **{f"drop_{n}": [record(n), "    goto refuse"] for n in OUTBOUND_BRAKES},
        "sensor_rate": [drop("sensor_bytesPerSecond", f"limit rate over {rate} bytes/second burst {rate} bytes")],
        "from_pod": [
            drop("quarantined", "ip saddr @quarantine"),
            drop("stray_outbound", "ct state invalid"),
            "    ip saddr vmap @from_honeypot",
            "    goto denied"],
        "to_pod": [
            drop("quarantined_inbound", "ip daddr @quarantine"),
            "    ip daddr vmap @to_honeypot",
            "    goto drop_no_experiment"],
        # The sensor forwards packets between the captured network and the honeypots, and drops all others.
        "forward": [
            f'    iifname "{pods}" oifname "{wan}" goto from_pod',
            f'    iifname "{pods}" goto denied',
            f'    iifname "{wan}" oifname "{pods}" goto to_pod',
            "    counter name not_forwarded drop"],
        "input": [
            f'    iifname "{pods}" ct direction reply ct state established accept',
            f'    iifname "{pods}" goto denied',
            *control_in,
            f'    iifname "{wan}" ct state established,related accept',
            *management,
            drop("sensor_port", f'iifname "{wan}"')],
    }
    hooks = {"forward": "type filter hook forward priority -150; policy drop;",
             "input": "type filter hook input priority -150; policy accept;"}
    out = [f"table {TABLE} {{{sets}"]
    out += [f"  counter {c} {{ }}" for c in [*INBOUND, *UNSEEN, "denied", "control_refused", "not_forwarded"]]
    out += [f"  chain {name} {{ {hooks.get(name, '')} }}" for name in chains]
    out += ["}"] + [f"flush chain {TABLE} {name}" for name in chains] + [f"flush set {TABLE} protected"]
    out += [f"table {TABLE} {{", protected]
    for name, lines in chains.items():
        out += [f"  chain {name} {{", *lines, "  }"]
    return "\n".join(out + ["}", ""]) + separate(sensor) + silence(sensor)


def separate(sensor):
    """Table that drops every frame from one pod to another.

    With the kernel parameter bridge-nf-call-iptables, which K3s sets, these packets also pass the chain "forward". The
    priority lets it record them first.
    """
    return "\n".join([
        f"table {BRIDGE} {{", "  counter between_pods { }", "  chain forward { type filter hook forward priority 100; policy accept; }", "}",
        f"flush chain {BRIDGE} forward", f"table {BRIDGE} {{", "  chain forward {",
        f'    meta ibrname "{sensor.pod_interface}" counter name between_pods drop', "  }", "}", ""])


def silence(sensor):
    """Table that keeps captured addresses silent: packets from outside for them that no honeypot takes end here."""
    return "\n".join([
        f"table {NET}", f"delete table {NET}", f"table {NET} {{",
        f"  set captured {{ type ipv4_addr; flags interval; {elements(sensor.captured)}}}",
        "  chain silent_in {", "    type filter hook prerouting priority 0;",
        f'    iifname "{sensor.interface}" ip daddr @captured drop', f'    iifname "{sensor.interface}" ip ttl 1 ip ttl set 2', "  }",
        "  chain silent_out {", "    type filter hook output priority 0;", "    ip saddr @captured drop", "  }",
        "}", ""])


def experiment(sensor, name, brakes):
    """Return (prefix, rules) for the brakes of an experiment.

    The prefix depends on the rules. Unchanged brakes therefore keep their chains and budgets when the agent restarts.
    Changed ones, and a new version of this program, get new chains.
    """
    digest = hashlib.sha256(experiment_rules(sensor, "x", brakes).encode()).hexdigest()[:8]
    prefix = f"x_{name}_{digest}"
    return prefix, experiment_rules(sensor, prefix, brakes)


def prefixes(chains):
    """Return the prefixes of the experiments, from the names of all chains."""
    return {m[1] for m in (re.fullmatch(r"(x_.+_[0-9a-f]{8})_to", c) for c in chains) if m}


def split_counter(name):
    """Return (experiment, reason) for the name of a counter. The experiment is empty for a rule of the sensor."""
    m = re.fullmatch(r"x_(.+)_[0-9a-f]{8}_([a-z]+_[A-Za-z]+)", name)
    return (m[1], m[2]) if m else ("", name)


def experiment_rules(sensor, x, b):
    def brake(name, statement):
        return f"    {statement} counter name {x}_{name} goto drop_{name}"

    def per(rate, unit="minute", first=None):
        return f"limit rate over {rate}/{unit} burst {first or rate} packets"

    minute, hour = "flags dynamic,timeout; timeout 2m;", "flags dynamic,timeout; timeout 1h;"
    lines = [
        f"table {TABLE} {{",
        f"  set {x}_client_new {{ type ipv4_addr; size 65536; {minute} }}",
        f"  set {x}_network_new {{ type ipv4_addr; size 65536; {minute} }}",
        f"  set {x}_client_connections {{ type ipv4_addr; size 65536; flags dynamic; }}",
        f"  set {x}_client_bytes {{ type ipv4_addr; size 65536; {hour} }}",
        f"  set {x}_udp_answers {{ type ipv4_addr; size 65536; {minute} }}",
        *[f"  counter {x}_{n} {{ }}" for n in INBOUND_BRAKES + ANSWER_BRAKES],
        *(outbound_rules(sensor, x, b, brake, per) if b["outbound.enabled"] else []),
        f"  chain {x}_to {{",
        # The kernel has counted the packet before this rule: the first packet above the limit is dropped.
        f"    meta l4proto tcp ct direction reply ct reply bytes > {b['outbound.receivedPerConnection']} "
        f"counter name {x}_outbound_receivedPerConnection goto drop_received" if b["outbound.enabled"] else "",
        # A quota without end, that a timer of the set begins again after an hour.
        brake("honeypot_receivedPerHour", f"ct direction reply add @{x}_received {{ meta nfproto quota over {b['honeypot.receivedPerHour']} bytes }}")
        if b["outbound.enabled"] else "",
        "    ct state established,related accept",
        drop("stray_inbound", "ct state != new"),
        # Clients reach a honeypot through its captured addresses. Packets to the address of its pod are dropped.
        drop("pod_address", "ct status & dnat != dnat"),
        brake("client_newPerMinute", f"update @{x}_client_new {{ ip saddr {per(b['client.newPerMinute'])} }}"),
        brake("network_newPerMinute", f"update @{x}_network_new {{ ip saddr & 255.255.255.0 {per(b['network.newPerMinute'])} }}"),
        brake("client_concurrent", f"add @{x}_client_connections {{ ip saddr ct count over {b['client.concurrent']} }}"),
        brake("honeypot_concurrent", f"ct count over {b['honeypot.concurrent']}"),
        "    accept",
        "  }",
        f"  chain {x}_answer {{",
        brake("client_udpAnswersPerMinute", f"meta l4proto udp update @{x}_udp_answers {{ ip daddr "
              f"{per(b['client.udpAnswersPerMinute'], first=burst(b['client.udpAnswersPerMinute']))} }}"),
        brake("client_bytesPerHour", f"add @{x}_client_bytes {{ ip daddr quota over {b['client.bytesPerHour']} bytes }}"),
        brake("honeypot_bytesPerSecond", f"limit rate over {b['honeypot.bytesPerSecond']} bytes/second burst {b['honeypot.bytesPerSecond']} bytes"),
        "    jump sensor_rate",
        "    accept",
        "  }",
        f"  chain {x}_from {{",
        f"    ct direction reply ct state established jump {x}_answer",
        "    ip saddr vmap @outbound",
        "    goto denied",
        "  }", "}"]
    return "\n".join(line for line in lines if line) + "\n"


def outbound_rules(sensor, x, b, brake, per):
    """Sets, counters and chains for the connections that the honeypot opens."""
    blocked = sorted(set(sensor.blocked_ports) | set(b["outbound.blockedPorts"]))
    session = "ip saddr . tcp sport . ip daddr . tcp dport"
    hour = "flags dynamic,timeout; timeout 1h;"
    dns = []
    if sensor.resolvers:
        servers = f"ip daddr {{ {', '.join(sensor.resolvers)} }} meta l4proto {{ tcp, udp }} th dport 53"
        dns = [brake("outbound_dnsPerMinute", f"{servers} {per(b['outbound.dnsPerMinute'], first=burst(b['outbound.dnsPerMinute']))}"),
               f"    {servers} jump sensor_rate", f"    {servers} accept"]
    # The budgets of an hour have one entry for the experiment, so that a pod that replaces another one continues its
    # budget. The second place is for the entry of the hour before, until the kernel removes it.
    return [
        f"  set {x}_received {{ type nf_proto; size 2; {hour} }}",
        f"  set {x}_out_rate {{ type ipv4_addr; size {max(4 * b['outbound.destinationsPerHour'], 64)}; flags dynamic,timeout; timeout 2m; }}",
        f"  set {x}_out_seen {{ type ipv4_addr; size {b['outbound.destinationsPerHour']}; {hour} }}",
        f"  set {x}_out_hour {{ type nf_proto; size 2; {hour} }}",
        f"  set {x}_out_sessions {{ type ipv4_addr . inet_service . ipv4_addr . inet_service; size 4096; "
        f"flags dynamic,timeout; timeout {b['outbound.longestConnection']}s; }}",
        # Destinations that the agent has closed, see guard.close(). Each entry has the time that its closure still lasts.
        f"  set {x}_out_closed {{ type ipv4_addr; size {b['outbound.destinationsPerHour'] + b['outbound.newPerMinute']}; flags timeout; }}",
        *[f"  counter {x}_{n} {{ }}" for n in OUTBOUND_BRAKES],
        f"  chain {x}_new {{",
        brake("outbound_protected", "ip daddr @protected"),
        brake("outbound_blockedPorts", f"tcp dport {{ {', '.join(map(str, blocked))} }}") if blocked else "",
        # Before the budgets: a connection to a closed destination takes nothing from them.
        brake("outbound_closedDestination", f"ip daddr @{x}_out_closed"),
        brake("outbound_newPerMinute", per(b["outbound.newPerMinute"], first=burst(b["outbound.newPerMinute"]))),
        brake("outbound_concurrent", f"ct count over {b['outbound.concurrent']}"),
        brake("outbound_newPerDestinationPerMinute", f"update @{x}_out_rate {{ ip daddr "
              f"{per(b['outbound.newPerDestinationPerMinute'], first=burst(b['outbound.newPerDestinationPerMinute']))} }}"),
        # A full set accepts no other destination, which the second rule then refuses.
        f"    add @{x}_out_seen {{ ip daddr }}",
        brake("outbound_destinationsPerHour", f"ip daddr != @{x}_out_seen"),
        f"    add @{x}_out_sessions {{ {session} quota over {b['outbound.bytesPerConnection']} bytes }} goto refuse",
        "  }",
        f"  chain {x}_out {{",
        brake("outbound_packetsPerSecond", per(b["outbound.packetsPerSecond"], "second")),
        *dns,
        "    meta l4proto != tcp goto denied",
        # Packets without payload are acknowledgements, whose number follows from what is received. Every packet with
        # payload counts with its headers.
        brake("outbound_bytesPerHour", f"{PAYLOAD} add @{x}_out_hour {{ meta nfproto quota over {b['outbound.bytesPerHour']} bytes }}"),
        brake("outbound_receivedPerConnection", f"ct reply bytes > {b['outbound.receivedPerConnection']}"),
        f"    ct state new jump {x}_new",
        # This check precedes the next rule, which would otherwise create the entry of an expired connection again.
        brake("outbound_longestConnection", f"{session} != @{x}_out_sessions"),
        brake("outbound_bytesPerConnection", f"{PAYLOAD} add @{x}_out_sessions {{ {session} quota over {b['outbound.bytesPerConnection']} bytes }}"),
        "    jump sensor_rate",
        "    accept",
        "  }"]


def assign(pods):
    """Replace the maps from the address of each pod to the chains of its experiment: {address: prefix}."""
    out = [f"flush map {TABLE} to_honeypot", f"flush map {TABLE} from_honeypot"]
    for address, x in sorted(pods.items()):
        out += [f"add element {TABLE} to_honeypot {{ {address} : jump {x}_to }}",
                f"add element {TABLE} from_honeypot {{ {address} : jump {x}_from }}"]
    return "\n".join(out) + "\n"


def forget(old, objects):
    """Remove the rules of experiments that ended or changed. No map leads to them any more.

    objects: (kind, name) of the chains, sets and counters that the kernel has. Those under the prefixes are removed: a
    former version of this program has given its experiments other sets and counters.
    """
    found = sorted((kind, name) for kind, name in objects if any(name.startswith(f"{x}_") for x in old))
    out = [f"flush chain {TABLE} {name}" for kind, name in found if kind == "chain"]
    out += [f"delete {kind} {TABLE} {name}" for kind in ("chain", "set", "counter") for k, name in found if k == kind]
    return "\n".join(out) + "\n"


def permissions(leases, quarantined, closed=None):
    """Replace all outbound permissions, {pod address: (prefix, seconds)}, and the quarantined pod addresses.

    Without leases (None) the present permissions stay until they expire. closed: {prefix: {destination: seconds}} with
    the closed destinations of each experiment that has outbound access. They replace those in the kernel.
    """
    out = [f"flush set {TABLE} quarantine"] + ([f"flush map {TABLE} outbound"] if leases is not None else [])
    out += [f"add element {TABLE} outbound {{ {a} timeout {seconds}s : jump {x}_out }}" for a, (x, seconds) in sorted((leases or {}).items())]
    out += [f"add element {TABLE} quarantine {{ {a} }}" for a in sorted(quarantined)]
    for x, destinations in sorted((closed or {}).items()):
        out.append(f"flush set {TABLE} {x}_out_closed")
        out += [f"add element {TABLE} {x}_out_closed {{ {d} timeout {seconds}s }}" for d, seconds in sorted(destinations.items())]
    return "\n".join(out) + "\n"


def addresses(sensor, honeypots=(), sources=()):
    """Table that gives captured addresses to the honeypots.

    honeypots: (name, networks, [(protocol, public ports, port of the pod)], address of the pod). Ports: "22" or "1-65535".
    sources: (address of the pod, captured address) for honeypots with outbound access. Their connections leave from a
    captured address, so that they are part of the capture and do not reveal the address of the sensor.
    """
    out = [f"table {NAT}", f"delete table {NAT}", f"table {NAT} {{"]
    dnat, snat = [], []
    for i, (name, nets, ports, pod) in enumerate(honeypots):
        out.append(f"  map honeypot{i} {{ type ipv4_addr : ipv4_addr; flags interval; "
                   f"{elements([f'{n} : {pod}' for n in nets])}}}")
        dnat += [f'    iifname "{sensor.interface}" {protocol} dport {public} dnat to ip daddr map @honeypot{i} : {port}'
                 f' comment "{name}"' for protocol, public, port in ports]
    for pod, address in sources:
        snat.append(f'    ip saddr {pod} oifname "{sensor.interface}" snat to {address}')
        if sensor.resolvers:
            dnat += [f'    iifname "{sensor.pod_interface}" ip saddr {pod} {protocol} dport 53 dnat to {sensor.resolvers[0]}'
                     for protocol in ("udp", "tcp")]
    return "\n".join(out + [
        "  chain to_honeypot {", "    type nat hook prerouting priority -101;", *dnat, "  }",
        "  chain from_honeypot {", "    type nat hook postrouting priority 99;", *snat, "  }", "}", ""])
