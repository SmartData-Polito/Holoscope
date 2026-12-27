# Experiments

An experiment is one honeypot on one or more sensors. Its file is `experiments/NAME.yaml` beside the inventory
(`experiments_directory` sets another directory), and `NAME` is the name of the experiment. The file has four parts:

| Part | Content |
|---|---|
| `honeypot` | Name of a definition in `chart/honeypots`: `cowrie`, `responder` or `wordpress` |
| `sensors` | Captured addresses of the honeypot on each sensor, as networks (`203.0.113.0/28`), addresses or ranges (`203.0.113.50-203.0.113.60`) |
| `settings` | Changes to the definition of the honeypot, optional |
| `brakes` | Changes to the limits, optional. [Containment and brakes](containment.md#brakes-of-an-experiment) has all limits with their defaults |

[experiments/](../experiments) has examples.

## Start, change and end

```sh
ansible-playbook -i sites/NAME/inventory.yml experiments.yml               # apply new and changed files
ansible-playbook -i sites/NAME/inventory.yml experiments.yml --check       # show the differences, without a change
ansible-playbook -i sites/NAME/inventory.yml experiments.yml -e end=ssh    # end the experiment ssh, after the deletion of its file
```

The playbook checks all files before the first change, and applies those that differ from the running experiments. It ends
when all sensors have the experiments, or fails after 5 minutes (`verify_wait`) with the ones that a sensor does not have. An
experiment that runs without a file is an error, so a deleted file does not end an experiment by itself.

A changed file also moves an experiment: the honeypot starts on sensors that are new in the file, and ends on those that are no
longer in it. A changed limit replaces the rules of the experiment within some seconds, and the honeypot keeps running. A
changed image or setting replaces the honeypot, also after an update of Holoscope that has a new image.

Helm on the controller keeps the experiments. `kubectl get experiments -A` shows their state on each sensor, and
`helm history ssh` the files that were applied before.

## Refusals

| Place | Refuses |
|---|---|
| Helm, before the first change | Unknown settings, missing limits, images without a digest, honeypots without a limit for `cpu`, `memory` or `ephemeral-storage` |
| Cluster | Limits above the ceiling of the platform, a closure shorter than 60s, resources above the highest ones of the platform, pods outside gVisor |
| Sensor | Addresses that it does not capture, addresses of another experiment, limits above its own ceiling |

A refusal is the error of the playbook. The sensor also writes its refusal to the state of the experiment. The older of two
experiments keeps an address that both have.

## State

```
NAMESPACE   NAME   STATE    OUTBOUND   ADDRESSES                 REPORTED   MESSAGE
sensor-1    ssh    Active   open       ["203.0.113.64/27"]       12s
sensor-2    ssh    Active   open       ["198.51.100.104/29"]     9s
```

| State | Meaning |
|---|---|
| `Active` | The honeypot runs and has its addresses |
| `Waiting` | The honeypot has not passed its first check: it starts, or its container starts again |
| `Refused` | The sensor does not apply the experiment. `MESSAGE` has the reason |
| `Quarantined` | The honeypot has behaved as its program cannot, or a person has put it in quarantine, see [Reactions](containment.md#reactions) |
| `Stopped` | A person has silenced all honeypots of the sensor |

`OUTBOUND` is `open`, `closed`, or `none` for experiments without outbound access. A sensor reports every change and at
least once a minute. An older time in `REPORTED` shows that the sensor has no contact with the controller.

`kubectl logs -n SENSOR ds/EXPERIMENT` shows the output of a honeypot, and `kubectl describe pod -n SENSOR` why a honeypot
does not start.

## Settings of a honeypot

`settings` replaces single values of the definition:

| Setting | Content |
|---|---|
| `image` | Image with its digest: `NAME@sha256:...` |
| `args`, `env` | Arguments and environment of the program. The name of a variable has letters, digits and `_` |
| `files` | Files of the honeypot: `{DIRECTORY: {NAME: CONTENT}}` |
| `content` | Name of an entry of `platform_contents`, see below |
| `writable` | Directories that the honeypot can change, with their size in memory: `{DIRECTORY: 32Mi}` |
| `collect` | Logs and captured files that the sensor records, see [Design](design.md#logs-and-captured-files) |
| `check` | Check of the honeypot, see [New honeypots](#new-honeypots) |
| `resources` | Requests and limits of `cpu`, `memory` and `ephemeral-storage`, each value as text: `{limits: {memory: 256Mi}}` |

A directory begins with `/` and has letters, digits, `.`, `_`, `-` and `/`. Each honeypot has a limit for `cpu`, `memory` and
`ephemeral-storage`, in its definition or in `settings`. The cluster refuses a honeypot whose container asks for more than
`platform_honeypot_limits` of the [inventory](deployment.md#controller), by default 2 processors, 1Gi of memory and 1Gi of
`ephemeral-storage`.

The WordPress honeypot needs a [persona](../honeypots/wordpress/README.md), the recorded answers of a site. The setting
`passwords` of the persona opens its administration to clients that find a password. The inventory gives each persona a
name in `platform_contents`, and the experiment uses this name:

```yaml
honeypot: wordpress
sensors:
  sensor-1: [203.0.113.0/26]
settings: {content: my-persona}
```

## New honeypots

A file `chart/honeypots/NAME.yaml` adds a honeypot. `cowrie.yaml` in this directory is a complete example with a public
image. The honeypot runs as an unprivileged user with a read-only image, and listens on ports above 1023.

| Setting | Content |
|---|---|
| `image` | Image with its digest. The images of this repository come from `chart/images.yaml` of the release |
| `user` | Number of the user. Default 65534 |
| `ports` | Ports of the captured addresses and of the program: `[{port: 22, targetPort: 2222}]`, with `protocol: UDP` for UDP |
| `tcpPorts` | Range of TCP ports that all go to the first entry of `ports`: `"1-65535"` |
| `content` | Directory where the program expects the content that each experiment names |
| `check` | `command`: program of the image with its arguments, which ends with 0 while the honeypot accepts connections. `start`: seconds that the honeypot has to pass its first check, from 5 to 900. Default 60. `lines`: for a log of `collect` or for the output, a regular expression of Python with up to 200 characters, which finds the lines of the check |

The other settings are those of the table above.

The sensor runs `check.command` inside the pod: every 5 seconds until it passes, then every 30 seconds. It restarts the
container after 3 failures in a row, see [Checks](design.md#checks). A command that connects to the honeypot uses the
loopback address, so that the rules and the brakes of the sensor do not see it. A honeypot that records such a
connection names these lines in `check.lines`, as `chart/honeypots/cowrie.yaml` does: the sensor leaves them out of the
stored logs and counts them in the event `check-lines`. A definition without `check` has no check. The check of the responder and of WordPress
connects to the ports of their default arguments: an experiment that changes a port in `args` also sets `check.command`
with the same argument.

```yaml
check:
  command: [/responder, -check]
  start: 60
```
