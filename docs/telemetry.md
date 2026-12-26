# Telemetry

Each machine, the controller and the sensors, records its own state, its logs and the changes of its configuration. The
files go to the storage within a few minutes, apart from the recordings. They serve two purposes: to notice a failure, and
to examine a machine that an attacker controls or has controlled.

The service `holoscope-telemetry` runs on each machine outside the cluster, and continues while the cluster or the tunnel is
down. It writes one file every 3 minutes (`telemetry_seconds`):

```
raw/telemetry/site=SITE/sensor=NAME/date=YYYY-MM-DD/telemetry-TIME-NUMBER.jsonl.zst
```

The controller has the names `site=controller` and `sensor=controller`. The controller fetches and sends the telemetry with
services of its own, `holoscope-collect-telemetry` and `holoscope-upload-telemetry`, so a large recording does not delay it.
See [Storage](storage.md) for the transport and the bucket.

## Files

A file has one JSON object on each line, with `@timestamp` in UTC and `stream`:

| `stream` | Content |
|---|---|
| `file` | First line: `machine` (name in the inventory), `version` of the release, `boot`, `chain`, `number`, `former` |
| `metrics` | State of the machine, once a minute |
| `inventory` | Ports, accounts, keys, programs, settings and rules: all once an hour, and the changed parts after a change |
| `logins` | Lines of the journal with the facility `auth` or `authpriv`: SSH, sudo, changes of the user |
| `journal` | All other lines of the journal, also those of the kernel and of K3s |
| `events` | Events of a sensor, see [Design](design.md#recordings), with the `service` that wrote them: `agent`, `logs` or `capture` |
| `audit` | [Requests to the API](containment.md#record-of-the-requests) of the cluster, on the controller |

The events and the requests are in the telemetry within minutes. The complete files of the events follow with the recordings
on the next day.

A line has at most 64 KiB. A longer one keeps its beginning in `text`, with `"cut": true` and its size in `bytes`. A message of
the journal keeps its first 4096 characters, also with `"cut": true`. A file has at
most 32 MiB before the compression, and the controller refuses a larger one. Each file is one zstd frame with the size and a
checksum of its content.

The program replaces the values of passwords, tokens and keys in the lines of the journal with `[masked]`. It recognizes them by
the names before them, such as `--password`, `token=` or `Authorization: Bearer`, so a value without such a name stays.

### Chain of the files

`number` is one higher in each file of a machine, and `former` is the SHA-256 of the file before it, without the compression.
Two consecutive files show these facts:

| Observation | Meaning |
|---|---|
| A number is missing | A file was deleted at the machine, or waits after a failed transfer. The collector tries again every minute |
| `former` is not the checksum of the file before | One of the two files was changed at the machine after the next one began |
| `chain` is another one | The machine has lost its state: a new installation, or a deletion of `/var/lib/holoscope/telemetry` |
| No file arrives | The machine, its tunnel or the service has stopped. The `metrics` of the controller have the state of the tunnel and of the collection |

A restart continues the chain, also after a power failure. Lines of the journal and of the logs are then read again from the last
confirmed position: none is missing and none is there twice.

## Metrics

| Field | Content |
|---|---|
| `uptime`, `load`, `processes`, `cpu`, `memory`, `pressure` | Values of the kernel. `cpu` has seconds since the start of the machine, `pressure` the percentage of the last minute in which programs waited |
| `disk`, `io`, `network` | Space and free entries of the disks, bytes of the disks and of the interfaces since the start |
| `clock` | Whether the clock is synchronized, and its largest error |
| `connections` | Entries of the connection tracking and their limit |
| `units`, `failed` | State, restarts and memory of the services of Holoscope, and all units that have failed |
| `tunnel` | Seconds since the last handshake, and bytes. The controller has an entry for each sensor |
| `folders` | Files that wait at a sensor, with their size and the age of the oldest (`oldest`) and of the last change (`changed`) |
| `collection`, `upload` | Results of the last collection of each sensor and of the last upload, on the controller |
| `cluster` | Sensors, pods and experiments in the API, on the controller |
| `waiting` | Files of the telemetry that wait for the controller |
| `lag` | Seconds that the lines of the journal are behind the time, 0 in normal operation. After very many lines the program needs some minutes, because of its limit for the processor |
| `left_out` | Lines and bytes that the [limits](#limits) have left out since `started`, for each stream |
| `errors`, `problems` | Parts of the state that were not readable, and problems with the logs |

## Inventory

The program examines the machine every 5 minutes. `reason` is `start`, `hour` or `change`, and `changed` names the parts that
differ from the examination before. A line with the reason `change` has these parts only, and the others have all parts. An
inventory above 60 KB has several lines with the same `@timestamp`.

| Field | Content |
|---|---|
| `system` | Operating system, kernel, command line of the kernel, and `tainted` |
| `listening` | Ports that accept connections or datagrams, with their programs |
| `accounts`, `groups` | Accounts with a shell, whether a password opens them, and the members of the groups with rights |
| `keys` | Fingerprints and comments of the keys that open an account over SSH |
| `files` | SHA-256 of programs and settings: `/usr/local`, the services, SSH, sudo, PAM, cron, K3s, Holoscope, and the list of the packages |
| `modules`, `rules` | Modules of the kernel, and a checksum of each table of the firewall without its counters and sets |
| `programs` | Programs outside the pods that run from a temporary directory, from memory, or from a file that is deleted or replaced. An update of a package puts a service here until its restart |
| `updates` | Last update of the package lists, last automatic installation, and whether a restart is due |

## Limits

| Limit | Value |
|---|---|
| Processor, memory | 5 % of one processor, 128 MB |
| Bytes in 24 hours, before the compression | `journal` 90 MiB, `events` 50 MiB, `logins`, `audit` and `inventory` 20 MiB each. A tenth can come at once |
| Files that wait at the machine | 1 GiB, or less than 10 % of the disk free. Above it only `metrics` and `inventory` continue |
| Files of one machine that the controller accepts | 512 MiB in a day, and 5 % of its disk |

Each line above a limit is counted in `left_out`.

## A machine under the control of an attacker

An attacker who is root on a machine can stop the program, or let it write false values from then on. These facts remain:

- What the controller has fetched stays. The files of the telemetry are at the machine for about one minute after their end, so the
  storage has the lines before the attack and those of its beginning.
- A deletion or change of a waiting file is visible in the [chain](#chain-of-the-files), and a stopped program as silence.
- The controller has its own view of a sensor: the tunnel, the collection, the node and the pods.
- A sensor writes files under its own name only, with the limits above. Its content is data of an attacker for the program
  that reads it.

The chain of the controller, and that of every sensor, proves nothing against an attacker who controls the controller. A bucket
with versions and object lock keeps what has arrived there.
