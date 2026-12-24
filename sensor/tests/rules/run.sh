#!/usr/bin/env bash
# Run the rule tests in containers without network. Needs Docker, no other privileges.
# Without arguments, the groups of tests run at the same time. Arguments select tests: run.sh OutboundBrakes.test_concurrent
set -uo pipefail
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)
docker image inspect holoscope-rules >/dev/null 2>&1 || docker build -q -t holoscope-rules "$root/sensor/tests/rules" >/dev/null || exit 1

container() {
  docker run --rm --network none --sysctl net.ipv4.ip_forward=1 --sysctl net.netfilter.nf_conntrack_acct=1 \
    --sysctl net.netfilter.nf_conntrack_tcp_loose=0 --cap-add NET_ADMIN --cap-add SYS_ADMIN \
    --security-opt seccomp=unconfined --security-opt apparmor=unconfined -v "$root/sensor:/holoscope/sensor:ro" -v "$root/chart:/holoscope/chart:ro" \
    -e PYTHONDONTWRITEBYTECODE=1 -e HOLOSCOPE_REMOVE="${HOLOSCOPE_REMOVE:-}" -e HOLOSCOPE_FAILFAST -e VERBOSITY holoscope-rules \
    timeout 170 python3 /holoscope/sensor/tests/rules/test_rules.py "$@"
}

if (( $# )); then container "$@"; exit; fi
failed=0; jobs=()
for group in Containment InboundBrakes OutboundBrakes; do container "$group" & jobs+=($!); done
for job in "${jobs[@]}"; do wait "$job" || failed=1; done
exit "$failed"
