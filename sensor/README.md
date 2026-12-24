# Sensor

| Path | Content |
|---|---|
| `holoscope/` | Program of the sensor: rules, agent, packet capture, collection of logs and export. It uses the Python standard library |
| `Dockerfile` | Image of the agent and of the collection of logs |
| `tests/unit/` | Configuration, experiments, reactions, recordings, collection of logs, export, and the limits and names in the documents |
| `tests/rules/` | Packets through the generated rules in containers, up to and above every limit |

The playbook installs the same program on the host, for the fixed rules, the captured addresses, the capture and the export.
`python3 -m holoscope` without arguments lists its commands.

## Tests

```sh
python3 -m unittest discover tests/unit
tests/rules/run.sh             # needs Docker
tests/rules/mutate.py          # removes one rule at a time and expects a failed test
```
