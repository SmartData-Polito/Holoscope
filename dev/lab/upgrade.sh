#!/usr/bin/env bash
# Install a former release on empty machines, install the working tree over it while the machines and the honeypots
# keep running, and run all tests. The machines of this lab lose their disks.
# Usage: upgrade.sh TAG       the former release, a tag in this clone
# HOLOSCOPE_LAB selects the lab, see lab.sh. HOLOSCOPE_IMAGES=ready uses the images in dist/images for the working tree.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$here/../.." && pwd)
[[ $# -eq 1 ]] || { sed -n '4s/^# //p' "${BASH_SOURCE[0]}" >&2; exit 2; }
git -C "$root" rev-parse --verify --quiet "$1^{commit}" >/dev/null || { echo "upgrade: no tag $1 in this clone" >&2; exit 2; }

collections=$(mktemp -d) former=$(mktemp -d)
trap 'rmdir "$collections"; rm -rf "$former"' EXIT
export ANSIBLE_COLLECTIONS_SCAN_SYS_PATH=False ANSIBLE_COLLECTIONS_PATH=$collections

# The files of the former release, with the state of this lab. Its images are built from its sources by the program of
# the working tree: the program of a release names a tool at a registry, which can have removed it since.
git -C "$root" archive "$1" | tar -x -C "$former"
for state in .lab ".lab${HOLOSCOPE_LAB:-}"; do
  mkdir -p "$root/$state"
  ln -sfn "$root/$state" "$former/$state"
done
cp "$root/release/images.sh" "$former/release/images.sh"
rm -rf "$root/.lab${HOLOSCOPE_LAB:-}/persona"  # each release records one in its own format

"$here/lab.sh" down
"$here/lab.sh" reset internet controller sensor-1 sensor-2
"$here/lab.sh" up --online
env -u HOLOSCOPE_IMAGES "$former/dev/lab/deploy.sh"
"$here/lab.sh" down
"$here/lab.sh" up
"$former/dev/lab/test.py" experiments traffic || echo "upgrade: $1 fails tests of its own" >&2
"$here/test.py" before-upgrade

# Only the machine "internet" restarts, for the access that the installation needs.
"$here/lab.sh" down internet
"$here/lab.sh" up --online internet
"$here/deploy.sh" --check  # the dry run that docs/deployment.md describes for an update
"$here/deploy.sh"
"$here/lab.sh" down internet
"$here/lab.sh" up internet

failed=0
"$here/test.py" after-upgrade || failed=1
"$here/test.py" || failed=1
[[ $failed -eq 0 ]] || exit 1  # the machines keep running after a failure
"$here/lab.sh" down
