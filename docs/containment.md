# Containment and brakes

Each sensor limits the traffic of its honeypots with nftables rules in its kernel. The limits apply to every honeypot, also
after an attacker has taken control of it. The rules have two parts:

- The fixed rules load before the network starts. They drop all packets from and to honeypots.
- The agent adds the rules of each experiment: its brakes, then the permission for its pod, then its captured addresses. A
  honeypot without brakes has no traffic.

| Direction | Rule |
|---|---|
| Client to honeypot | Allowed at the captured addresses of the experiment, within its brakes |
| Answer of the honeypot | Allowed on connections that a client opened, within its brakes |
| Connection opened by the honeypot | Allowed with `outbound: {enabled: true}`, within its brakes |

The rules block these destinations for all honeypots: the sensor and its routers, the cluster and its API, other honeypots,
the control network, private ranges, the captured addresses of the sensor, and the networks in `holoscope_protected`.
Every other public address is a destination within the brakes, also a machine next to the sensor and a captured address
of another sensor.

## Brakes of an experiment

The file of an [experiment](experiments.md) changes single values. The cluster refuses values above the highest one. Each
sensor applies the brakes to its own traffic, so a client that contacts three sensors has three times the allowance.

| Brake | Default | Highest | Excess |
|---|---|---|---|
| `client.newPerMinute` | 300 | 3000 | New connections of one address are dropped |
| `client.concurrent` | 64 | 1000 | New connections of one address are dropped |
| `client.bytesPerHour` | 100Mi | 1Gi | Answers to one address are dropped |
| `client.udpAnswersPerMinute` | 30 | 300 | Datagrams to one address are dropped. This limits reflection to forged addresses |
| `network.newPerMinute` | 900 | 9000 | New connections of one /24 are dropped |
| `honeypot.concurrent` | 3000 | 30000 | New connections are dropped |
| `honeypot.bytesPerSecond` | 2Mi | 8Mi | Answers are dropped |
| `honeypot.receivedPerHour` | 1Gi | 8Gi | Files fetched by the honeypot are dropped |

With `outbound: {enabled: true}` a honeypot opens connections. Cowrie needs them for the downloads that its attackers start
with `wget`. The outbound brakes admit the traffic of a download: few connections to few addresses, few bytes sent, many
bytes received.

| Brake | Default | Highest | Meaning |
|---|---|---|---|
| `outbound.enabled` | false | | Permission to open connections |
| `outbound.newPerMinute` | 30 | 60 | New connections |
| `outbound.concurrent` | 10 | 20 | Simultaneous connections |
| `outbound.destinationsPerHour` | 100 | 200 | Different addresses |
| `outbound.newPerDestinationPerMinute` | 10 | 10 | New connections to one address |
| `outbound.bytesPerConnection` | 16Ki | 64Ki | Bytes sent in one connection, in segments with data |
| `outbound.bytesPerHour` | 1Mi | 4Mi | Bytes sent in all connections, in segments with data |
| `outbound.receivedPerConnection` | 32Mi | 64Mi | Bytes received in one connection. The first packet above the value is dropped |
| `outbound.packetsPerSecond` | 1000 | 2000 | Packets sent |
| `outbound.longestConnection` | 10m | 15m | Duration of a connection |
| `outbound.dnsPerMinute` | 60 | 120 | DNS queries to the resolvers of the sensor |
| `outbound.blockedPorts` | [] | | Ports that are blocked in addition to those below |
| `outbound.expiresAfter` | 60s | 10m | Duration of the permission without renewal |

- The permission covers TCP, and DNS to the resolvers in `holoscope_resolvers`.
- The rules block ports where a short message is enough to log in, spread or send mail: 22, 23, 25, 135, 139, 445, 465, 587,
  1433, 2222, 2323, 3306, 3389, 5432, 5555, 5900, 6379, 27017, 37215, 52869.
- Connections leave from the first captured address of the experiment and are part of the packet capture.

The agent renews the permission every 3 seconds while all conditions hold. If the agent fails, the permission expires and the
rules block all outbound traffic, including open connections.

The budgets of an hour, `honeypot.receivedPerHour` and `outbound.bytesPerHour`, belong to the experiment. A pod that replaces
another one continues them.

After a pause, a rate admits a first group of packets at once, and then its value in each interval. The first interval
carries up to:

- twice the value for `client.newPerMinute`, `network.newPerMinute` and `outbound.packetsPerSecond`,
- three times the value for `honeypot.bytesPerSecond` and for `bytes_per_second` of the sensor,
- the value plus a third of it, or plus 5 for values below 15, for `client.udpAnswersPerMinute`, `outbound.newPerMinute`,
  `outbound.newPerDestinationPerMinute` and `outbound.dnsPerMinute`.

## Limits of a sensor

They apply to all experiments of the sensor together. The inventory changes them with
`holoscope_settings: {limits: {...}}`.

| Setting | Default | Effect |
|---|---|---|
| `bytes_per_second` | 4 MiB | Traffic of all honeypots above this rate is dropped, outbound connections included |
| `conntrack_percent` | 80 | A fuller connection table closes the outbound access of all honeypots |
| `max_silence` | 21600 | Seconds without an answer of the cluster that close the outbound access of all honeypots |

`holoscope_settings: {ceiling: {"honeypot.bytesPerSecond": 1Mi}}` sets the highest value of a brake on one sensor. For
`closure.first` and `closure.longest` the value is the shortest time. The sensor refuses an experiment outside these values,
and reports the state `Refused` with the name of the brake.

## Reactions

| State | Cause | Effect | End |
|---|---|---|---|
| Destination closed | More refused packets to one address in one minute than `closure.refusedPerMinute` (60, highest 600) | The honeypot opens no connection to this address. Its open connections and its other destinations continue | After `closure.first` (15m) |
| Closed | Refused packets to more addresses in one minute than `outbound.newPerMinute`, or more closed destinations than `outbound.destinationsPerHour` | The honeypot loses its outbound access and continues to answer clients | After `closure.first`. Each further closure within a day doubles the time, up to `closure.longest` (24h). The lowest value of both is 60s |
| Quarantined | A connection attempt of a honeypot without outbound access | All packets from and to the honeypot are dropped. Its pod stays for examination | `release`, or the end of the experiment |
| Outbound closed at the sensor | A limit of the sensor, or missing byte counters in the kernel | All honeypots lose their outbound access | When the condition ends |
| Stopped | `stop` | All honeypots of the sensor are silent. The capture continues | `start` |

A refused packet of a honeypot is an attempt when it begins a TCP connection or is a UDP datagram. The agent writes an event
`refused` with the destination, the port and the number of packets, and `refused-unrecorded` with the number of packets
alone when the table of the kernel for the destinations is full. The event `refused` marks a destination that is the
sensor, the cluster or a private range with `internal`. Such a packet counts as any other refused one.

Clients choose the destinations of a honeypot with outbound access. Many clients that send it to one server exceed the
budget of this address: the agent closes the address alone, with the event `destination-closed`, and the refused
connections to it take nothing from the budgets of the others. When the address opens again, the packets that were
refused during its closure do not count, and the next closure lasts the same time. A honeypot that is refused at many
addresses within a minute is out of control and loses the whole access, with the event `closed`. Here the packets that
are refused during the closure count: a scan that continues closes the access again when it opens, for twice the time.
A packet without a recorded destination counts as an address of its own.

States survive a restart and a power failure of the sensor. These commands run on the controller:

```sh
agent() { kubectl exec -n holoscope ds/agent-$1 -- python3 -m holoscope "${@:2}"; }
agent sensor-1 status              # experiments, brakes in force, limits that acted
agent sensor-1 quarantine ssh      # silence one honeypot
agent sensor-1 release ssh         # end a quarantine, a closure and all closed destinations
agent sensor-1 stop                # silence all honeypots of the sensor
agent sensor-1 start
kubectl logs -n holoscope ds/agent-sensor-1
```

## Failures

| Failure | Honeypots | Outbound access | Recording |
|---|---|---|---|
| Agent stops | Answer with their brakes. A new pod stays silent | Ends after `outbound.expiresAfter` | Continues |
| Agent ends no round for 3 minutes | As above, until the sensor restarts the agent, see [Checks](design.md#checks) | Returns with the agent | Continues |
| A honeypot accepts no connection | The sensor restarts its container after 3 failed checks. Its addresses are silent until the first check passes | Returns with the honeypot. The budgets of the experiment continue | Continues. The agent writes `honeypot-restarted` |
| A honeypot reaches its memory limit | The kernel ends its sandbox, and the sensor builds a new one. A sandbox that stays at the limit answers late: its check runs out of time, and the sensor restarts the container | Returns with the honeypot. The budgets of the experiment continue | Continues. The agent writes `honeypot-restarted` |
| Controller or tunnel stops | Answer. Changes arrive when the controller is back | Ends after `max_silence` | Continues on the disk of the sensor |
| Sensor restarts while the controller is off | Silent until the controller is back | None | Continues |
| Another program removes all rules | Without limits until the agent loads them again, within 3 seconds | Without limits in this time | Continues |

## Evidence

Every rule that drops a packet from a honeypot, to a honeypot or to the sensor counts it. Within 3 seconds the agent writes
an event `dropped` with the name of the rule, packets and bytes. The recording `dropped-*.pcap` receives a copy of the packet
with the name of the rule, see [Recordings](design.md#recordings). A brake `GROUP.KEY` has the name `GROUP_KEY`. The other
names are:

| Rule | Packet |
|---|---|
| `denied` | From a honeypot without outbound access, or from any honeypot to the sensor or to a captured address |
| `outbound_protected` | From a honeypot with outbound access to a blocked destination |
| `outbound_closedDestination` | From a honeypot with outbound access to a closed destination |
| `quarantined` | From a honeypot in quarantine |
| `quarantined_inbound` | To a honeypot in quarantine |
| `no_experiment` | To the pod of no experiment |
| `pod_address` | From outside to the internal address of a honeypot |
| `sensor_bytesPerSecond` | Above `bytes_per_second` of the sensor |
| `sensor_port` | From outside to the sensor itself |
| `stray_inbound`, `stray_outbound` | Outside a known connection |
| `control_refused`, `not_forwarded`, `between_pods` | On the control network, between separate networks, or between two pods. The events have their number |

The rules that keep captured addresses silent have no counter. They end the packets from outside for an address that no
honeypot takes, which the packet capture records, and the packets that the sensor itself sends from a captured address.

## Rights of a sensor

The cluster gives a sensor these rights:

- It reaches the API of the cluster on the controller, TCP port 6443, and no other port. The controller forwards no packet, so
  sensors have no path to each other.
- It reads the experiments of its own namespace. Of an experiment it writes the state only.
- It reads the secrets of its own pods. The secrets, files and experiments of other sensors are refused.
- It reports its own state. Of another sensor it changes the network settings of flannel only: the cluster refuses a change
  of the state, the labels, the owners, the finalizers and the other annotations.
- The cluster refuses a pod that a sensor creates in the namespace of a sensor, and a sensor whose name is outside the
  inventory.
- It sees the names, addresses, images and settings of all pods, the names of all sensors, and the network policies. K3s
  needs this right for its network. Private values belong in a content, which is a secret.

The controller admits a new sensor with a token. The playbook deletes it after the start of the sensor, and the cluster after
15 minutes. Afterwards the sensor has a certificate for its own name.

### Record of the requests

The controller records the requests to the API in `/var/lib/rancher/k3s/server/logs/audit.log`, one JSON object on each line:

- each change in the cluster, also one of an administrator,
- each request of a sensor outside its routine, with the answer. A taken-over sensor that tries its credentials on other
  objects appears here with its address, and the answer 401, 403 or 422 for a refused request.

The routine of a sensor is its lease, its own state, its own experiments, and the lists that every sensor may read. A line has
the identity, the action, the object, the address of the sender and the answer, without content. All administrators use the
identity of the controller, so the record does not tell them apart. A file has at most 50 MB, and the controller keeps 19 former
files, compressed. Requests for certificates (`/v1-k3s`) go to K3s itself and are not in the record.

```sh
cd /var/lib/rancher/k3s/server/logs
grep -E '"code":(401|403|422)' audit.log | jq -c '[.requestReceivedTimestamp, .sourceIPs[0], .user.username, .verb, .requestURI]'
```

## Files of the honeypots

A honeypot writes to volumes in memory. The program `logs` reads them on the sensor, see
[Logs and captured files](design.md#logs-and-captured-files). The honeypot has no connection to the program and no
information about it. The program treats all files as data of an attacker:

- It opens regular files below the volume of the pod. Links, pipes and devices cause an event.
- It copies content without executing it, and stores captured files under the checksum of their content.
- The WordPress honeypot keeps the files that clients upload. It writes them under their checksum, starts no process and
  sends no uploaded content to a client, see
  [Files from clients](../honeypots/wordpress/README.md#files-from-clients). It has no outbound access, so any connection
  that it opens leads to its quarantine.
- Its limits apply to the size of lines and files and to their number. The volumes limit the memory, and the limit
  `ephemeral-storage` of the honeypot the disk space of the container output. The cluster replaces a pod that exceeds
  it at its next measurement: a honeypot that writes at full speed can use more than 1 GB for some seconds. The chart
  refuses a honeypot without a limit for `cpu`, memory and `ephemeral-storage`. The cluster refuses a container above
  `platform_honeypot_limits`, by default 2 CPUs, 1Gi of memory and 1Gi of `ephemeral-storage`.
- Its container has a read-only image, and the capabilities `DAC_OVERRIDE` and `FOWNER` for the files of other users. Its pod
  has no token of the cluster, and the rules of the sensor drop its packets.
- It reads the volumes below one directory of the sensor, which holds the volumes of all pods: also the secrets with the
  contents of the honeypots, and the token of the agent.

## Residual risks

- The service `holoscope-telemetry` reads all files of its machine and can change the network settings, because the kernel shows
  the rules and the tunnel only with this right. It reads lines of the journal, which contain text of attackers, with the
  Python standard library. It has no open port, and systemd confines its writes to its own directory.
- Whoever controls the controller controls every sensor and every brake.
- The API of the cluster is open to all sensors. An error in K3s could give a sensor more rights than those above.
- An attacker who controls a honeypot can write false lines to its log, or stop it. The packet capture and
  `connections-*.jsonl` are independent of the honeypot.
- An attacker who finds an error in the parser of the logs gets access to the logs on the sensor and to all volumes of its
  pods: those of the other honeypots, their secrets, and the token of the agent for the cluster. The parser reads lines and
  JSON objects with the Python standard library.
- A honeypot with outbound access can send short requests, such as web exploits, to open ports of
  `outbound.destinationsPerHour` addresses per hour, with `outbound.newPerMinute` connections per minute: 100 and 30 by
  default, 200 and 60 with the highest values. A honeypot without outbound access opens no connection.
- A honeypot with outbound access can receive commands from a control server, because they resemble a download.
- The limits for one address use tables of 65536 entries. An entry of `client.bytesPerHour` stays for one hour, an entry of
  `client.newPerMinute`, `network.newPerMinute` and `client.udpAnswersPerMinute` for 2 minutes after its last packet. While
  a table is full, its limit acts for the addresses in it, and the other addresses have no limit of their own: after
  answers to 65536 addresses within one hour (18 per second) for `client.bytesPerHour`, and after packets of 65536 addresses
  within 2 minutes (546 per second) for the others. `honeypot.concurrent`, `honeypot.bytesPerSecond` and `bytes_per_second`
  of the sensor limit the traffic of all addresses together.
- An attacker who leaves gVisor and controls the kernel of the sensor can remove the rules. The firewall of the site should
  also limit the traffic of the sensor.
