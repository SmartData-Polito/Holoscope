# Holoscope

Holoscope collects data about scans and attacks on the Internet with distributed honeypots. Sensors receive the traffic of
unused IP addresses, record it and answer with honeypots. One controller runs experiments on all sensors: a file
states the honeypot, its addresses on each sensor and its limits, and one playbook applies it.

```yaml
# sites/NAME/experiments/ssh.yaml
honeypot: cowrie
sensors:
  sensor-1: [203.0.113.64/27]
  sensor-2: [198.51.100.104/29]
brakes:
  client: {newPerMinute: 120}
  outbound: {enabled: true}
```

```sh
ansible-playbook -i sites/NAME/inventory.yml experiments.yml
```

| Component | Function |
|---|---|
| Controller | Server of a [K3s](https://k3s.io/) cluster, hub of the control network (WireGuard), collection and upload of the recordings |
| Sensor | Node of the cluster at a site with unused addresses. Records the traffic and runs the honeypots in [gVisor](https://gvisor.dev/) |
| Telemetry | State, logs and changes of each machine, sent to the storage within minutes |
| Agent | Applies the experiments on its sensor: firewall rules with the limits of each honeypot, and the captured addresses |
| Honeypots | [Cowrie](https://github.com/cowrie/cowrie) for SSH and Telnet, a WordPress site, and a responder for all TCP ports |

## Requirements

| Machine | Requirements |
|---|---|
| Administrator | Linux with Ansible |
| Controller | Ubuntu 24.04, Ubuntu 26.04 or Debian 13 on x86-64, 2 GB of memory, an IPv4 address that the sensors reach on UDP port 51820, and disk space for the recordings |
| Sensor | Ubuntu 26.04 or Debian 13 on x86-64, 3 GB of memory, 15 GB of free disk, and unused IPv4 addresses on its network or routed to it |

## Installation

1. Download a [release](https://github.com/SmartData-Polito/Holoscope/releases) and unpack it.
2. Write an [inventory](docs/deployment.md#inventory) with the controller and the sensors.
3. Install all machines:

   ```sh
   ansible-playbook -i sites/NAME/inventory.yml site.yml
   ```

4. Write the files of the [experiments](docs/experiments.md) and start them:

   ```sh
   ansible-playbook -i sites/NAME/inventory.yml experiments.yml
   ansible-playbook -i sites/NAME/inventory.yml verify.yml
   ```

## Documentation

| Document | Content |
|---|---|
| [Experiments](docs/experiments.md) | Start, change and end experiments, honeypots and their settings |
| [Deployment](docs/deployment.md) | Playbooks, inventory, installation, updates, examination, operation |
| [Containment and brakes](docs/containment.md) | Limits of the traffic, reactions, rights of a sensor, residual risks |
| [Design](docs/design.md) | Networks, components, recordings and their formats |
| [Telemetry](docs/telemetry.md) | State and logs of the machines, limits, and what they show about a machine under attack |
| [Storage](docs/storage.md) | Collection of the recordings and upload to an S3 storage |
| [WordPress honeypot](honeypots/wordpress/README.md) | Creation of a site, log format |
| [Development](dev/README.md) | Checks, lab and releases |

## Contact

Open an issue to report a problem or to join the network.
