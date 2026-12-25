"""Resources of the cluster for the tests, with the default brakes of the chart."""
import copy
import os

import yaml

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
with open(os.path.join(ROOT, "chart", "values.yaml"), encoding="utf-8") as f:
    DEFAULTS = yaml.safe_load(f)["brakes"]


def brakes(changes=None):
    """The default brakes, changed by {"GROUP.KEY": value}."""
    result = copy.deepcopy(DEFAULTS)
    for name, value in (changes or {}).items():
        group, key = name.split(".")
        result[group][key] = value
    return result


def experiment(name, *addresses, created="2026-01-01T00:00:00Z", changes=None, **spec):
    return {"metadata": {"name": name, "namespace": "sensor-1", "generation": 1, "creationTimestamp": created},
            "spec": {"addresses": list(addresses), "ports": [{"port": 80, "targetPort": 8080}], "brakes": brakes(changes), **spec}}


def pod(name, address, ready=True, created="1", annotations=None, **meta):
    """A pod with two volumes below /log, one below /etc/app that it cannot change, and a container with another one."""
    return {"metadata": {"name": f"{name}-{address}", "namespace": "sensor-1", "uid": address, "creationTimestamp": created,
                         "labels": {"holoscope.io/experiment": name}, "annotations": annotations or {}, **meta},
            "spec": {"containers": [{"name": "honeypot", "image": f"registry.example/{name}@sha256:{'0' * 64}", "volumeMounts": [
                {"name": "w1", "mountPath": "/log"}, {"name": "w2", "mountPath": "/log/old"}, {"name": "f1", "mountPath": "/etc/app"}]}],
                "volumes": [{"name": "w1", "emptyDir": {}}, {"name": "w2", "emptyDir": {}}, {"name": "f1", "configMap": {}}]},
            "status": {"podIP": address, "conditions": [{"type": "Ready", "status": "False"}], "containerStatuses": [{"ready": ready}]}}
