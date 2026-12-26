# Design

Sensors at several sites answer scans and attacks on unused addresses with honeypots and record the traffic of these
addresses. One controller runs the experiments on all of them. The design treats every honeypot and every sensor as a machine
that an attacker may control:

- The kernel of the sensor limits the honeypots. A honeypot has no traffic without its limits.
- A sensor has rights for its own experiments only, see [Rights of a sensor](containment.md#rights-of-a-sensor).
- Recordings are independent of the cluster and of the honeypots. They stay unchanged.

## Networks

```
 scanners, attackers                                  controller: K3s server, collection, upload
        |                                                       |
        |  captured addresses                                   |  control network (WireGuard)
        v                                                       v
 +------[capture interface]-----------------------------[control0]------+
 |   packet capture     honeypots (gVisor)     agent     K3s, SSH       |   sensor
 +----------------------------------------------------------------------+
```

| | Capture interface | Control network |
|---|---|---|
| Purpose | Traffic of the captured addresses | Cluster, administration and transport of the recordings |
| Reachable at the sensor | Honeypots, at their addresses | SSH, from the controller |
| Reachable at the controller | | API of the cluster, from the sensors |
| Direction | Clients connect to the honeypots | The sensor opens the tunnel, also behind address translation |

Honeypots of one sensor have no path to each other, to the control network or to other sensors. The capture interface also
carries the encrypted packets of the tunnel and the software updates of the sensor. The capture filter excludes both.

## Cluster

| Part | Place | Function |
|---|---|---|
| K3s server | Controller | API and state of the cluster. The controller runs no pods |
| K3s agent | Sensor | Starts the pods of the sensor. The network of the pods is flannel, with packets of 1500 bytes |
| Namespace with the name of each sensor | | Experiments of this sensor |
| Namespace `holoscope` | | Agents and collection of the logs |

The chart turns the file of an experiment into these objects, for each sensor in the file:

| Object | Function |
|---|---|
| `Experiment` (`holoscope.io/v1`) | Addresses, ports and brakes. The agent of the sensor applies them and writes their state |
| `DaemonSet` | Runs the honeypot on this sensor |
| `NetworkPolicy` | Limits the network of the honeypot also while the rules of the agent are absent |
| `ConfigMap` | Files of the honeypot |

## Sensor

| Function | Choice | Reason |
|---|---|---|
| Operating system | Ubuntu 26.04 or Debian 13 | Kernels with gVisor support and the nftables functions of the rules |
| Isolation of honeypots | gVisor | Separate kernel interface for each honeypot, also on virtual machines |
| Captured addresses | Proxy ARP of the kernel and a dummy interface | The addresses are separate from the services of the sensor |
| Address to honeypot | nftables maps from captured addresses to the pod | One honeypot serves whole networks and port ranges, and sees the address of the client |
| Containment | nftables tables on the host | They cover pods and host processes, see [Containment and brakes](containment.md) |
| Packet capture | dumpcap | Capture filter in the kernel, rotation by time and size |
| Captured address of a connection | Connection tracking of the kernel | Honeypots see the address of their pod |

Captured addresses without a honeypot are silent. The rules also suppress ICMP messages of the sensor for captured
addresses.

One program, `sensor/holoscope`, has all functions of the sensor. It runs in three places:

| Service | Place | Function |
|---|---|---|
| `agent` | Pod with the network of the sensor and the capability `NET_ADMIN` | Reads the experiments of its sensor every 3 seconds. Sets rules and addresses, renews outbound permissions, reacts to refused connections, reports the state |
| `logs` | Pod with access to the volumes of the honeypots | Collects logs and captured files |
| `capture` | systemd service `holoscope-capture` | Records packets and connections, from the start of the sensor, without the cluster |

These parts are on the host, installed by the playbook, because they work before the cluster or without it: the fixed rules,
the tunnel, the captured addresses, the capture, the [telemetry](telemetry.md), SSH and K3s.

### Checks

Each part that runs has a check of its function. The sensor itself runs the checks and restarts the part, also without
the controller.

| Part | Check | Restart |
|---|---|---|
| Honeypot | The command `check` of its definition, inside the pod, every 30 seconds. The responder and WordPress connect to each of their ports on loopback. The program closes such a connection at once and writes no event. Cowrie passes while its log has changed in the last 5 minutes, and otherwise shows its SSH banner on loopback | The kubelet restarts the container after 3 failed checks in a row. A check that has not ended after 10 seconds has failed. The pod, its volumes and its address stay |
| `agent`, `logs` | The time since the main loop has ended a round, every 30 seconds. The check fails above 3 minutes | As for a honeypot |
| `holoscope-capture` | The main loop reports each round to systemd | systemd ends the service after 5 minutes without a report, and starts it 5 seconds later |
| `holoscope-telemetry` | The main loop reports each round to systemd | As for the capture. The next start continues after the last line |
| K3s | The end of its process | systemd starts it 5 seconds later |

A check that the runtime cannot start counts as no result: the kubelet writes an event of the cluster and tries again
30 seconds later.

A honeypot is not ready before its first check passes, within the time `check.start` of its definition. Until then the
agent gives it no address, and its experiment has the state `Waiting`. The same holds while a container starts again.

The fixed rules, the captured addresses and the tunnel are settings of the kernel, without a process. The agent loads
missing rules in each round. The timers of the controller start the collection and the upload again 10 minutes after each
run, also after one that has failed or that systemd has ended at its time limit.

| Evidence | Content |
|---|---|
| `honeypot-restarted` | Event of the agent for a container of a honeypot that has started again: `restarts` (all of the pod), `added` (since the last event), and `reason`, `exit_code` and `ended` of the last end. After failed checks the kubelet sends the signal TERM, and KILL 5 seconds later: the responder and WordPress end with the code 143 or 137, and Cowrie with 0 when it ends itself. A program that ends alone has its own code, and one that exceeds its memory the reason `OOMKilled`. After a restart of the sensor the reason is `Unknown` and the code 255. Restarts during a silence of the cluster are in the first event after it |
| `agent-start`, `logs-service` | Start of the program. `silent` has the seconds since the last round of the former run in the same pod: more than 180 after a restart that the check has caused |
| `capture-service` without a `capture-stop` before it | Start of the capture after an end without notice. The journal of systemd has the reason |

A check connection to Cowrie comes from `127.0.0.1`. Cowrie records it as the events `cowrie.session.connect` and
`cowrie.session.closed` with this `src_ip`, and in five lines of its output: at most once in 5 minutes, and never while
clients connect more often. The sensor leaves out these two events and the three lines of the output that name this
source, and counts them in the event `check-lines`, see [Logs and captured files](#logs-and-captured-files). Two lines
of the output stay: every connection causes them, and they name no client. Other events of a session from `127.0.0.1`
are stored. The connection stays inside the pod, so the packet capture and the connection records do not contain it.

### Packet capture

The filter selects the captured addresses. It excludes the addresses of the sensor, the controller and the machines in
`holoscope_exclude`. The inventory changes these settings with `holoscope_settings: {capture: {...}}`:

| Setting | Default | Meaning |
|---|---|---|
| `seconds` | 3600 | Duration of a file |
| `file_bytes` | 1 GiB | Size of a file |
| `reduced_below_percent` | 25 | Free space of the disk below which the capture stores the first bytes of each packet |
| `reduced_packet_bytes` | 128 | Number of these bytes |
| `paused_below_percent` | 10 | Free space of the disk below which the capture pauses |

A complete file moves from `active/` to `ready/`, where the collector reads it.

### Recordings

| Recording | Content |
|---|---|
| `traffic-*.pcapng` | Packets of the captured addresses, including those that a rule drops later. With little free space a file has the first bytes of each packet, or the capture pauses, see [Packet capture](#packet-capture) |
| `dropped-*.pcap` | Packets that a rule has dropped, with the name of the rule as prefix (link type NFLOG). It contains the first 1000 packets of each rule and then up to 100 per second. A dropped packet from a client has its first 128 bytes here, and `traffic-*.pcapng` has all of it. Packets that a honeypot tried to send are complete in this file |
| `connections-*.jsonl` | New connections to and from the honeypots, see [Connections](#connections) |
| `events/*.jsonl` | One file for each day with reactions, refused connections, commands of administrators, changes of addresses, and the packets and bytes that each rule has dropped |

Counters in the kernel see every frame of the capture interface. After each file, the event `capture-account` compares
them with the recordings:

| Field | Meaning |
|---|---|
| `received`, `stored`, `missing_in` | Packets to captured addresses in the kernel, in the files, and their difference. The difference shows interruptions and overload |
| `sent`, `stored_out` | Packets from captured addresses in the kernel and in the files. The kernel may divide large packets after it counts them, so the values can differ |
| `left_out` | Packets and bytes that the filter excludes, with one entry `NAME_in` and one `NAME_out` for the two directions. `NAME` is `control` (control network), `sensor` (the sensor itself), `ipv6`, `arp` or `other` |

A start of the service finds the counters of the run before it, and sets them to zero. It writes them first as a
`capture-account` with the field `former`. In this event `stored` and `stored_out` count the files that the former run
has left in `active/`, and `since`, `mode` and `missing_in` are absent.

| Event | Cause |
|---|---|
| `capture-service` | Start of the service, with the filter and the settings |
| `capture-start`, `capture-stop` | Start and end of a recording program. `capture-start` has the command, `capture-stop` the exit code and the last lines of the error output. A program that ends at once several times starts after a pause, which doubles from 1 second to 60 seconds |
| `capture-file` | A file is complete and in `ready/`, with its size and its packets. `truncated` is the number of bytes behind the last complete packet of a file that ends early. `unreadable` is the error of a file with damaged content |
| `capture-paused` | The free space is below `paused_below_percent`. All recordings stop until the free space is 5 percent of the disk above this limit |
| `capture-stalled` | dumpcap has changed no file for two periods of `seconds` and 120 seconds more. The service starts it again |
| `sources-unreadable` | The capture cannot read the list of the pods. `connections-*.jsonl` keeps the names of the last list |

After a power failure, the recording in progress is kept. A file that ends early or has damaged content has the field
`truncated` or `unreadable` in its event `capture-file`. Packets that the kernel had not written to the disk before the
failure are lost. In this case the event `capture-service` follows without a `capture-stop`. The counter `control_refused`
contains the refused packets of the control network.

The events are on the sensor, in `/var/lib/holoscope/agent/events/` (agent and commands), `/var/lib/holoscope/capture/events/`
(recordings) and `/var/lib/holoscope/logs/events/` (logs and captured files). Each directory has one file for each day in
UTC. The controller fetches the file of a finished day, and the sensor deletes it when the controller confirms its copy.
A file stores events until it has 256 MiB. Its last line is then the event `events-not-stored`, and the later events of
that day are in the journal of the service only. An event that cannot be written to its file is in the journal, followed
by `event-not-stored`. The journal also has `alive-not-reported` when a service cannot report a round for its check.

### Honeypot of an address

The packets of all captured addresses are in the same recordings. The events of the agent state which honeypot has an
address, and since when:

| Event | Content |
|---|---|
| `experiments` | Names of the honeypots on the sensor: at the start of the agent, and in its first round of each day in UTC. An `experiment` follows for each name, so the file of each day states all experiments of the sensor |
| `experiment` | A honeypot with its `addresses`, its `ports` (protocol, ports of the addresses, port of the pod), the address of its `pod`, the `image` of this pod and its `brakes`. The agent also writes it when one of these values changes |
| `experiment-ended` | The honeypot has left the sensor |
| `pods` | Addresses of the pods of each honeypot, when they change |

An address belongs to the honeypot of the last `experiment` that lists it, until an `experiment` of this honeypot
without the address, or its `experiment-ended`. The honeypot answers while the event has a `pod`, with the program of
`image`. A captured address that no experiment lists gives no answer. In the storage these events are in `raw/events`,
in the files `agent-DATE.jsonl.zst`.

### Logs and captured files

The definition of a honeypot in `chart/honeypots` states what it records. The paths are in directories of `writable`:

```yaml
collect:
  output: output      # name for the container output
  logs:               # files that grow, one record on each line
    events: /cowrie/cowrie-git/var/log/cowrie/cowrie.json
  files:              # directories with captured files
    downloads: /cowrie/cowrie-git/var/lib/cowrie/downloads
```

| Honeypot | Source | Content |
|---|---|---|
| Cowrie | `events` | Log of Cowrie: connections, logins, commands, downloads |
| | `output` | Messages of the program |
| | `downloads`, `tty` (files) | Files that attackers fetch or upload, and recordings of their terminals |
| WordPress | `events` | Requests, with the results of logins and the names of uploaded files |
| | `uploads` (files) | Files that clients upload, see [Files from clients](../honeypots/wordpress/README.md#files-from-clients) |
| Responder | `events` | Connections with their first message |

The program copies new lines five times a second and stores them on the disk of the sensor. The file
`EXPERIMENT-SOURCE-TIME.jsonl` contains the lines of one hour in UTC, and `TIME` is the time of its first line. A restart of
the program ends the file earlier.

A new pod continues the file of the former one. The cluster deletes the volumes of a pod less than one second after its end.
Log files can lose lines of this time if the disk of the sensor is busy. The container output is complete, because the
program keeps it open.

A line that is a JSON object is stored without a change, apart from a carriage return at its end, which is removed.
Other content, and an object with another carriage return, becomes an object with the fields `@timestamp`, `stream`
(container output) and `text`, or `data_base64` if it is not UTF-8. Lines of more than 4 MiB are divided.

A captured file is stored as `DATE-SHA256` when its name is a checksum, or after 60 seconds without a change. The event
`captured-file` contains the honeypot, the source, the original name, the size and the checksum. Bytes of a name that are
not UTF-8 are written as `\xNN`. Each round stores at most one file of a directory.

| Setting | Default | Meaning |
|---|---|---|
| `logs.seconds` | 3600 | Duration of a file |
| `logs.file_bytes` | 256 MiB | Size of a file. Further lines of this period are dropped |
| `logs.captured_files` | 1000 | Captured files of one honeypot in this time. Others wait in the honeypot |
| `logs.captured_bytes` | 1 GiB | Size of all captured files of one honeypot in this time |
| `logs.largest_captured_file` | 64 MiB | Size of one captured file. A larger one stays in the honeypot |

The volumes of the honeypots are in memory and have a fixed size. The program releases the memory of stored lines. It
removes a captured file one hour after it has stored it, or earlier when the volume is more than half full.

The limits of free space are those of the packet capture. Below `reduced_below_percent` captured files wait in the
honeypots, and below `paused_below_percent` the logs wait too.

| Event | Cause |
|---|---|
| `logs-service` | Start of the program, with its settings |
| `log-file` | A file of lines is complete and in `ready/`, with its `lines` and `bytes`. `dropped_bytes` counts the lines above `file_bytes` |
| `logs-dropped` | Lines that are not stored. `reason` is `file_bytes` (lines above this limit), `deleted` (the honeypot deleted a log before the copy) or `pod_gone` (the volumes of a pod disappeared before the copy). The last two have the number of `bytes` |
| `check-lines` | Lines that the check of a honeypot has caused and that the service has left out in a period of `logs.seconds`, see `check.lines` in [New honeypots](experiments.md#new-honeypots): `honeypot`, `source` and the number of `lines` |
| `log-shortened` | The honeypot has shortened its log |
| `captured-file-left` | Captured files stay in the honeypot. `reason` is the limit, `disk` (little free space) or `changing` (a file changed during its copy). The event names the first file of each reason in a period |
| `source-crowded` | A directory has 2000 entries or more. Each round examines 2000 of them, and the others wait. A stored file that leaves this part and returns to it is stored again |
| `logs-reduced`, `logs-paused`, `logs-full` | Change of the mode for little free space, and return to complete collection |
| `source-refused` | A log, a directory or a captured file of the honeypot is a link, a pipe or another kind of file |
| `logs-error` | A source cannot be read |
| `events-suppressed` | A honeypot has caused more than 100 of the events `logs-dropped`, `log-shortened`, `captured-file-left`, `source-crowded`, `source-refused` and `logs-error` in a period of `logs.seconds`. `events` is the number of events above 100, which are not written |

### Connections

`connections-*.jsonl` contains one event for each new connection to or from a honeypot:

| Field | Content |
|---|---|
| `direction` | `in`: opened by a client. `out`: opened by a honeypot |
| `source_ip`, `source_port` | Client |
| `captured_ip`, `captured_port` | Captured address, and the port that the client contacted. For `out`, the address and port that the server sees |
| `honeypot`, `honeypot_ip`, `honeypot_port` | Name of the experiment, address and port of its pod |
| `destination_ip`, `destination_port` | Server that the honeypot contacted |

The address and port of the client, together with the time, identify the lines of the same connection in the log of the
honeypot: `source_ip` and `source_port` in the logs of WordPress and the responder, `src_ip` and `src_port` in
the event `cowrie.session.connect` of Cowrie. The event `connections-lost` reports connections that exceed the speed of
the recording. They are in the packet capture.
