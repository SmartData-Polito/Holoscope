#!/usr/bin/env bash
# Install a site on empty machines and run all tests. The machines of this lab lose their disks.
# HOLOSCOPE_LAB selects the lab, see lab.sh. HOLOSCOPE_IMAGES=ready uses the images in dist/images, without a build.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

# Ansible without collections, as in the pipeline: the playbook uses ansible-core only.
collections=$(mktemp -d)
trap 'rmdir "$collections"' EXIT
export ANSIBLE_COLLECTIONS_SCAN_SYS_PATH=False ANSIBLE_COLLECTIONS_PATH=$collections

"$here/lab.sh" down
"$here/lab.sh" reset internet controller sensor-1 sensor-2
"$here/lab.sh" up --online
"$here/deploy.sh"
"$here/lab.sh" down
"$here/lab.sh" up
"$here/test.py"
"$here/lab.sh" down
