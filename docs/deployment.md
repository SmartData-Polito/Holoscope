# Deployment

Playbooks install and operate a site. They run on the computer of the administrator, need `ansible-core` (tested with 2.22),
and connect to the machines over SSH with a user that can use `sudo`.

| Playbook | Purpose |
|---|---|
| `site.yml` | [Installation](#installation) and [update](#update) of the controller and the sensors |
| `access.yml` | [SSH with keys only](#access) on all machines, and the keys of the administrators |
| `experiments.yml` | Start, change and end of the [experiments](experiments.md) |
| `verify.yml` | [Examination](#examination) of the site, without a change |
| `restart.yml` | [Restart](#restart) of machines after an update of their system |
| `remove-sensor.yml` | [Removal of a sensor](#removal-of-a-sensor) |

## Release

A [release](https://github.com/SmartData-Polito/Holoscope/releases) is an archive with the playbook, the programs and the
chart. `chart/images.yaml` in it has the images of this version with their digests. The sensors download the images from
`ghcr.io` and `docker.io`. All machines download K3s, the sensors gVisor and the controller Helm, in the versions of
`versions.yml` and with their checksums.

```sh
curl -fLO https://github.com/SmartData-Polito/Holoscope/releases/download/v2.1.1/holoscope-2.1.1.tar.gz
curl -fLO https://github.com/SmartData-Polito/Holoscope/releases/download/v2.1.1/holoscope-2.1.1.tar.gz.sha256
sha256sum --check holoscope-2.1.1.tar.gz.sha256
tar -xzf holoscope-2.1.1.tar.gz
cd holoscope-2.1.1
```

## Inventory

The inventory has the controller and all sensors. Keep it in a private repository, because it has the observed addresses. Git
ignores the directory `sites/` for this purpose.

```yaml
# sites/NAME/inventory.yml
controller:
  hosts:
    controller-1:
      ansible_host: 192.0.2.10
      ansible_user: admin
      control_address: 10.99.0.1/24
      controller_endpoint: 192.0.2.10
      controller_management: [198.51.100.0/24]
sensors:
  hosts:
    sensor-1:
      ansible_host: 192.0.2.20
      ansible_user: admin
      control_address: 10.99.0.2/32
      holoscope_site: campus
      holoscope_interface: eth0
      holoscope_routed: [203.0.113.0/24]
      holoscope_management: [{port: 22, sources: [198.51.100.0/24]}]
```

### Control network

| Variable | Content |
|---|---|
| `control_address` | Address in the control network: `10.99.0.1/24` at the controller, `10.99.0.2/32` at a sensor. Required for each machine. A sensor has one address with `/32`, which no other machine has |
| `controller_endpoint` | IPv4 address where the sensors reach the controller. Required |
| `control_port` | UDP port of WireGuard on the controller. Default 51820 |
| `control_ssh_port` | Port of SSH on a sensor, as a number. Default 22 |
| `keys` | Directory with the public keys of the machines, which the playbook writes. Default `keys` beside the inventory |

### Sensors

| Variable | Content |
|---|---|
| `holoscope_site` | Name of the place in the [storage](storage.md): lower case letters, digits and hyphens. Required |
| `holoscope_interface` | Interface that receives the captured traffic. Required |
| `holoscope_routed` | Ranges that the network routes to the sensor |
| `holoscope_arp` | Ranges on the network of the sensor. The sensor answers ARP requests for them |
| `holoscope_exclude` | Addresses in these ranges that belong to other machines |
| `holoscope_management` | Ports of the sensor that stay reachable on the capture interface, with their sources. Default: none. SSH is always reachable from the controller through the control network |
| `holoscope_resolvers` | DNS servers for honeypots with outbound access |
| `holoscope_protected` | Public networks that the rules block for all honeypots, such as the one of the controller |
| `holoscope_settings` | `limits` and `ceiling`, see [Containment and brakes](containment.md#limits-of-a-sensor), `blocked_ports`, which replaces the list of ports that the rules block for [outbound connections](containment.md#brakes-of-an-experiment), `capture` and `logs`, see [Design](design.md) |
| `k3s_registries` | Settings of the [registries](https://docs.k3s.io/installation/private-registry) of K3s |

The rules of a sensor filter its capture interface, the tunnel `control0` and the network of its pods. A further
interface of a sensor is outside these rules.

### Controller

| Variable | Content |
|---|---|
| `controller_management` | Networks with access to SSH. Required |
| `controller_forbidden` | Networks that the rules block for outgoing connections |
| `controller_permitted` | Exceptions in these networks: `[{address: ADDRESS, port: PORT}]`, with `protocol: udp` for UDP |
| `platform_contents` | Files for honeypots: `{NAME: DIRECTORY}`. Every sensor gets each content as a secret, see [Experiments](experiments.md#settings-of-a-honeypot) |
| `platform_honeypot_limits` | Highest `cpu`, `memory` and `ephemeral-storage` of the container of a honeypot. The cluster refuses a honeypot above them. An inventory that changes one value gives all three. Default `{cpu: "2", memory: 1Gi, ephemeral-storage: 1Gi}` |
| `collect_directory` | Directory of the recordings. Default `/srv/holoscope` |
| `collect_sensor_percent` | Share of the disk that the files of one sensor may use. Default 25 |
| `collect_sensor_files` | Number of files of one sensor that the storage of the controller may hold. Default 250000 |

`telemetry_seconds` is the duration of a file of the [telemetry](telemetry.md), for all machines. Default 180.

[Storage](storage.md#upload) has the variables of the upload.

## Access

```sh
ansible-playbook -i sites/NAME/inventory.yml access.yml
```

The playbook closes SSH for passwords on all machines: `/etc/ssh/sshd_config.d/00-holoscope.conf`. The inventory can add more
files that decide over the access, such as the keys of the administrators:

```yaml
access_files:
  - {src: "{{ inventory_dir }}/administrators.pub", dest: /root/.ssh/authorized_keys, mode: "0600"}
  - {src: "{{ inventory_dir }}/network.yaml", dest: /etc/netplan/01-network.yaml, mode: "0600", command: netplan apply}
```

`owner` is the user of the file, by default `root`, and `command` puts a changed file into effect. The playbook changes one
machine after the other and opens a new connection after each change. Without this connection the former files return 5 minutes
later. A restart of the machine in these 5 minutes keeps the new files.

## Installation

```sh
ansible-playbook -i sites/NAME/inventory.yml site.yml
```

The playbook runs in the directory of the release, with the `ansible.cfg` of that directory. It stops at its start if the
configuration of Ansible turns the facts of a machine into variables (`inject_facts_as_vars`), or if the inventory gives a
sensor a `control_address` or a `control_ssh_port` that is not valid.

The playbook installs the controller first and then one sensor after the other. It writes the public keys of the machines
beside the inventory. The private keys stay on the machines.

The rules replace the service `nftables` of the machine. The playbook stops before a change if the new rules would refuse its
own connection. After a change of the rules or of the tunnel it opens a new connection. Without this connection the machine
returns to its former state 5 minutes later, or when it starts again.

The playbook examines each machine at its end, and stops before the next one if a service, a recorder or the agent does not
run. `verify_wait` is the time in seconds that a machine has to reach this state, by default 300.

The sensors are then nodes of the cluster and record the traffic of their addresses. [Experiments](experiments.md) start the
honeypots:

```sh
ansible-playbook -i sites/NAME/inventory.yml experiments.yml
ansible-playbook -i sites/NAME/inventory.yml verify.yml
```

### New sensor

Add the sensor to the inventory and run the playbook for the controller and this sensor:

```sh
ansible-playbook -i sites/NAME/inventory.yml site.yml --limit controller-1,sensor-2
```

## Update

Run the playbook of the new release with the same inventory. `--check --diff` shows the changes of files first. The rules
of a sensor appear only in the real run, because the new program generates them.

- The honeypots keep running, also while K3s restarts.
- The capture restarts when its program changes. The event `capture-account` with the field `former` has the packets that
  arrived until the next start.
- A new version of a honeypot starts with `experiments.yml`.

To return to the former release, run its playbook. K3s supports this while the first two numbers of its version are the same.

## Examination

```sh
ansible-playbook -i sites/NAME/inventory.yml verify.yml
```

The playbook changes nothing. It fails if one of these conditions does not hold, and names the machine and the problem:

| Part | Condition |
|---|---|
| Machines | The services run. A sensor records packets, dropped packets and connections, and its agent has answers of the cluster |
| Cluster | The sensors are those of the inventory. Each experiment has a file, is `Active`, and runs with its present settings |
| Data | The last collection of each sensor and the last upload had no problem. They are at most one hour old, those of the telemetry 15 minutes. A sensor that has delivered recordings has a new one in the last 3 hours |

The output has the files that the storage has confirmed in the last 24 hours, with their number and size for each sensor and
kind. `-e hour=2026-12-20T09` selects one hour in UTC, for a comparison with the content of the storage. Notes report states
that need no action at once: an update that takes effect with the next restart, a unit of the system that has failed, and
outbound access that the brakes have closed.

With `--limit controller-1` the playbook examines the site without a connection to the sensors.

## Restart

```sh
ansible-playbook -i sites/NAME/inventory.yml restart.yml
```

The playbook restarts the machines with the file `/run/reboot-required`, one at a time, the controller last. It examines each
machine after the restart, and stops if one does not return to the right state. `-e upgrade=true` first installs the waiting
packages of the distribution. `-e force=true` restarts all machines, or those of `--limit`.

A sensor records nothing during its restart. While the controller restarts, the sensors continue as in
[Failures](containment.md#failures).

## Operation

| Task | Command, on the controller |
|---|---|
| State of the experiments | `kubectl get experiments -A` |
| Limits that acted, reactions | `kubectl logs -n holoscope ds/agent-SENSOR` |
| Restarts after failed checks | `kubectl get pods -A` (column `RESTARTS`), and the events of [Checks](design.md#checks) |
| Silence a honeypot or a sensor | See [Reactions](containment.md#reactions) |
| Result of the collection and of the upload | `systemctl status holoscope-collect holoscope-upload` |
| State of all machines | `systemctl status holoscope-telemetry holoscope-collect-telemetry holoscope-upload-telemetry`, and the [telemetry](telemetry.md) in the storage |
| Refused requests of a sensor, changes in the cluster | See [Record of the requests](containment.md#record-of-the-requests) |
| SSH to a sensor | Address `control_address` of the sensor |
| A sensor is missing in `kubectl get nodes` | Run the playbook for the controller and this sensor, as for a [new sensor](#new-sensor) |

### Loss of the controller

The sensors continue as in [Failures](containment.md#failures). They accept only a controller with the same key, so keep a
copy of `/etc/wireguard/control0.key` of the controller outside the controller. To replace the controller:

1. Put the key on the new machine, with the owner `root` and the mode `0600`.
2. Run the playbook for all machines. The sensors join the new cluster.
3. Run `experiments.yml`.

Files that the controller had collected but not uploaded are lost. Without the key, the playbook needs another way to the
sensors, see `holoscope_management`.

### Removal of a sensor

1. Delete the sensor from the files of the experiments, and run `experiments.yml`.
2. Delete it from the inventory, update the controller, and delete the node of the sensor:

   ```sh
   ansible-playbook -i sites/NAME/inventory.yml site.yml --limit controller-1
   ansible-playbook -i sites/NAME/inventory.yml remove-sensor.yml -e sensor=sensor-2
   ```
