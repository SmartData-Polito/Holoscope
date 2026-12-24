#!/usr/bin/env python3
"""Prove that the rule tests notice every rule: remove one rule at a time and expect a failure.

A rule counts as tested if a test fails without it, and fails again when it runs alone. Unchanged rules run among the
others as control: if one of these runs fails, the result is not reliable.
Usage: mutate.py [TEXT]     only rules that contain TEXT
"""
import concurrent.futures
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def without_effect(rule):
    """Return why the removal of a rule cannot be noticed, or None."""
    if rule == 'silent_in: iifname "wan" ip ttl N ip ttl set N':
        return "the kernel permits it in the first network namespace only. The lab tests it."
    # The packet returns to rules that drop it. A packet for a pod returns to "to_pod", which ends in a drop. An answer
    # returns to the chain "from" of its experiment, whose rules for the connections of the honeypot refuse it. The others
    # return to "forward", which has the policy drop. The two exceptions return to a rule that accepts.
    if re.fullmatch(r"drop_(?!sensor_port|sensor_bytesPerSecond)\w+: drop", rule):
        return "the chain that the packet returns to drops it"
    if re.fullmatch(r"\w+_from: goto denied", rule):
        return 'the chain "from_pod" continues with the same rule'
    return None


def run(rule, *arguments, quick=False):
    r = subprocess.run([f"{HERE}/run.sh", *arguments], capture_output=True, text=True,
                       env={**os.environ, "HOLOSCOPE_REMOVE": rule, "HOLOSCOPE_FAILFAST": "1" if quick else ""})
    return r.returncode, r.stdout, re.findall(r"^(?:FAIL|ERROR): (\S+) \(__main__\.(\w+)", r.stderr, re.M)


def examine(rule):
    """Return the tests that fail without the rule, confirmed by a second run of these tests alone.

    The quick run ends at the first failure of each group. That failure can be a consequence of the previous test, which
    the second run does not confirm. All tests then decide.
    """
    for quick in (True, False):
        code, _, failed = run(rule, quick=quick and bool(rule))
        names = [f"{group}.{test}" for test, group in failed]
        if not rule or not code:
            return names or (["?"] if code else [])
        confirmed = [f"{group}.{test}" for test, group in run(rule, *names)[2]] if names else []
        if confirmed:
            return confirmed
    return []


def main():
    names = [n for n in run("", "--rules")[1].split("\n") if n and not without_effect(n)]
    names = [n for n in names if len(sys.argv) < 2 or sys.argv[1] in n]
    third = max(len(names) // 3, 1)
    work = [""] + names[:third] + [""] + names[third:2 * third] + [""] + names[2 * third:] + [""]
    unnoticed, broken = [], 0
    with concurrent.futures.ThreadPoolExecutor(max(os.cpu_count() * 3 // 4, 1)) as pool:
        for rule, tests in zip(work, pool.map(examine, work)):
            names_of_tests = ", ".join(t.split(".test_")[-1] for t in tests[:3]) + (" ..." if len(tests) > 3 else "")
            if not rule:
                broken += bool(tests)
                print(f"control: {names_of_tests or 'ok'}", flush=True)
            elif not tests:
                unnoticed.append(rule)
                print(f"NOT NOTICED  {rule}", flush=True)
            else:
                print(f"{rule}\n    noticed by {names_of_tests}", flush=True)
    print(f"{len(names) - len(unnoticed)} of {len(names)} rules are tested, {broken} controls failed")
    sys.exit(bool(unnoticed or broken))


if __name__ == "__main__":
    main()
