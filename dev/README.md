# Development

| Command | Purpose |
|---|---|
| `check.sh` | Checks of the programs, rules, honeypots, chart, playbook, documents and secrets |
| `lab/run.sh` | Installation and tests of a complete site in virtual machines |
| `lab/upgrade.sh` | Installation of the working tree over a former release in the same machines, and all tests |
| `../release/images.sh` | Images of the agent and of the honeypots |

## Releases

The workflow `check.yml` runs `check.sh` for each push and pull request. The workflow `release.yml` runs for a version tag:

```sh
git tag v2.0.0
git push origin v2.0.0
```

It builds the images once, runs `check.sh`, tests the images with `lab/run.sh` and with `lab/upgrade.sh`, pushes them to
`ghcr.io`, and creates a draft release. `FORMER` in `release.yml` names the release where the upgrade starts: the one
that sites run before the new one. The archive of the release has the files of the tag and `chart/images.yaml` with the digests of the images. A
maintainer publishes the draft.

## Lab

`dev/lab` runs a controller and two sensors in QEMU virtual machines, without root privileges. A fourth machine is the
Internet.

| Machine | Role | Addresses |
|---|---|---|
| `internet` | Router, DNS, scanners, servers of attackers, registry of the images, S3 storage | `198.51.100.1`, `198.18.3.1`, `198.18.1.1`, clients `192.0.2.0/24`, servers `192.88.99.0/24` |
| `controller` | Controller on Ubuntu 24.04 | `198.18.1.10`, `10.99.0.1` in the tunnel |
| `sensor-1` | Sensor on Ubuntu 26.04 with routed addresses | `198.18.3.2`, `10.99.0.2` in the tunnel, captures `203.0.113.0/24` |
| `sensor-2` | Sensor on Debian 13 that answers ARP | `198.51.100.2`, `10.99.0.3` in the tunnel, captures `198.51.100.64/26` |

The addresses are private or reserved for documentation and tests. The servers of attackers use `192.88.99.0/24`, a
public range that is out of use (RFC 7526).

### Requirements

Linux with read and write access to `/dev/kvm`, 9 GB of free memory, 15 GB of disk, Docker, Ansible, and
`qemu-system-x86_64`, `qemu-img`, `xorriso`, `curl`, `jq` and `ssh`.

### Use

`dev/lab/run.sh` installs a site on empty machines and runs all tests. The steps are:

```sh
dev/lab/lab.sh up --online                  # first start: downloads the images of the systems
dev/lab/deploy.sh                           # builds the images of the working tree and runs the playbook
dev/lab/lab.sh down && dev/lab/lab.sh up    # restart without the Internet
dev/lab/test.py                             # all tests, or the parts given as arguments
dev/lab/lab.sh ssh controller
```

`dev/lab/upgrade.sh TAG` installs the release of a tag on empty machines and runs its tests of the experiments and of
the traffic. It installs the working tree over it while the machines and the honeypots keep running, and checks that the
experiments stay active with their pods, that no agent has an error or refuses an experiment, and that an outbound access
that the former release closed stays closed. All tests follow.

The state of the lab is in `.lab/`, which git ignores. `HOLOSCOPE_LAB=1` to `9` select a separate lab with its own machines,
ports and state (`.lab1/`).

| File | Content |
|---|---|
| `lab/inventory.yml` | Inventory of the lab |
| `lab/experiments/` | Experiments of the tests |
| `lab/tests/` | Parts of `test.py`: `experiments`, `traffic`, `collection`, `telemetry`, `attack`, `failures`, `playbooks`, `removal`, and those of `upgrade.sh` |
| `lab/programs/` | Programs of the attackers and servers, which run in the machines and in the honeypots |

### Network isolation

- Offline mode is the default and confines the machines to the networks of the lab. Run attacks in this mode. `test.py`
  requires it.
- Online mode (`--online`) connects the machines to public IPv4 addresses for the installation of software. A rule in the
  machine `internet` blocks private ranges.
- The host reaches the machines over SSH on `127.0.0.1`, ports 2201 (`internet`), 2202 (`sensor-1`), 2203 (`controller`) and
  2204 (`sensor-2`).
