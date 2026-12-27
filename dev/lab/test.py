#!/usr/bin/env python3
"""Tests of a complete site in the lab. The machines must run offline, installed by deploy.sh.

Usage: test.py [PART...]      default: all parts, in this order
  experiments   start, change and refusal of experiments
  traffic       attacks from the Internet, capture, logs, and attackers who control a honeypot
  collection    recordings and logs on their way to the storage
  telemetry     state and logs of the machines on their way to the storage, also from a sensor that an attacker controls
  attack        an attacker who controls a sensor
  failures      stopped agent, cut tunnel, failed checks, restarts of the controller and of a sensor
  playbooks     changed files of experiments, examination of a site with faults, access over SSH, restart of a sensor
  removal       end of all experiments, removal of a sensor and its return

Parts of upgrade.sh, which installs the working tree over a former release:
  before-upgrade   closes the outbound access of a honeypot and records the site
  after-upgrade    the experiments, the pods, the agents and the closure after the installation
"""
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "tests"))
import attack  # noqa: E402
import collection  # noqa: E402
import common  # noqa: E402
import experiments  # noqa: E402
import failures  # noqa: E402
import playbooks  # noqa: E402
import telemetry  # noqa: E402
import traffic  # noqa: E402
import upgrade  # noqa: E402

PARTS = {"experiments": experiments.run, "traffic": traffic.run, "collection": collection.run, "telemetry": telemetry.run,
         "attack": attack.run, "failures": failures.run, "playbooks": playbooks.run, "removal": playbooks.end}
UPGRADE = {"before-upgrade": upgrade.before, "after-upgrade": upgrade.after}


def main():
    names = sys.argv[1:] or list(PARTS)
    if set(names) - set(PARTS) - set(UPGRADE):
        sys.exit(__doc__)
    if "online: no" not in subprocess.run([f"{HERE}/lab.sh", "status"], capture_output=True, text=True).stdout:
        sys.exit("The lab must be offline: lab.sh down && lab.sh up")
    for name in names:
        begin = time.time()
        print(f"== {name}", flush=True)
        (PARTS | UPGRADE)[name]()
        print(f"      {time.time() - begin:.0f} s", flush=True)
    print(f"{len(common.failures)} failed")
    sys.exit(bool(common.failures))


if __name__ == "__main__":
    main()
