#!/usr/bin/env bash
# Lab of QEMU virtual machines for Holoscope sites. Runs without root and needs access to /dev/kvm.
# State (images, disks, keys) is kept in .lab/ at the top of the repository. HOLOSCOPE_LAB=1 to 9 selects another lab
# with its own VMs, ports and state (.lab1/ to .lab9/), so that tests can run at the same time.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$here/../.." && pwd)
number=${HOLOSCOPE_LAB:-}
[[ $number =~ ^[1-9]?$ ]] || { echo "lab: HOLOSCOPE_LAB is a number from 1 to 9" >&2; exit 1; }
state=$root/.lab$number
images=$root/.lab/images

usage() {
  cat <<USAGE
Usage: lab.sh COMMAND [VM...]

  up [--online] [VM...]  start the VMs (default: all)
  down [VM...]           shut the VMs down
  reset VM...            stop the VMs and discard their disks
  status                 list the VMs and whether the lab is online
  ssh VM [COMMAND...]    open a shell or run a command in a VM

--online gives the "internet" VM access to the real Internet, and the other VMs access through it.
Use it to install software only. Attack and containment tests require an offline lab.
USAGE
}

die() { echo "lab: $*" >&2; exit 1; }
all_vms() { for f in "$here"/*/vm.conf; do basename "$(dirname "$f")"; done; }
pid_of() { cat "$state/$1/pid" 2>/dev/null || true; }

running() {
  local pid args; pid=$(pid_of "$1")
  [[ -n $pid && -r /proc/$pid/cmdline ]] || return 1
  mapfile -d '' -t args < "/proc/$pid/cmdline"
  [[ ${args[2]:-} == "holoscope-lab$number-$1" ]]
}

load() {
  [[ -f $here/$1/vm.conf ]] || die "unknown VM: $1 (available: $(all_vms | xargs))"
  # shellcheck source=/dev/null
  source "$here/$1/vm.conf"
  SSH_PORT=$((SSH_PORT + 10 * ${number:-0}))
}

# Set the variables of a system: image, its directory on the server, and the file with the checksums.
select_system() {
  case $1 in
    ubuntu-24.04) image=ubuntu-24.04-server-cloudimg-amd64.img url=https://cloud-images.ubuntu.com/releases/noble/release sums=SHA256SUMS ;;
    ubuntu-26.04) image=ubuntu-26.04-server-cloudimg-amd64.img url=https://cloud-images.ubuntu.com/releases/resolute/release sums=SHA256SUMS ;;
    debian-13) image=debian-13-generic-amd64.qcow2 url=https://cloud.debian.org/images/cloud/trixie/latest sums=SHA512SUMS ;;
    *) die "unknown system: $1" ;;
  esac
}

download_image() {
  local expected check=sha256sum
  [[ -f $images/$image.ok ]] && return
  mkdir -p "$images"
  [[ $sums == SHA512SUMS ]] && check=sha512sum
  [[ -f $images/$image ]] || curl -fL -o "$images/$image" "$url/$image"
  expected=$(curl -fsSL "$url/$sums" | awk -v f="$image" '$2 == f || $2 == "*" f {print $1}')
  [[ -n $expected && $expected == "$($check < "$images/$image" | cut -d' ' -f1)" ]] || die "checksum mismatch: $image"
  touch "$images/$image.ok"
}

prepare_state() {
  mkdir -p "$state"
  [[ -f $state/id_ed25519 ]] || ssh-keygen -q -t ed25519 -N '' -C holoscope-lab -f "$state/id_ed25519"
}

create_disk() {
  local vm=$1 dir=$state/$1 users
  [[ -f $dir/disk.qcow2 ]] && return
  select_system "$SYSTEM"
  download_image
  mkdir -p "$dir/seed"
  qemu-img create -q -f qcow2 -F qcow2 -b "$images/$image" "$dir/disk.qcow2" "$DISK"
  printf 'instance-id: %s-%s\nlocal-hostname: %s\n' "$vm" "$(date +%s)" "$vm" > "$dir/seed/meta-data"
  users=$here/$vm/user-data
  [[ -f $users ]] || users=$here/machine-user-data
  sed "s|@SSH_KEY@|$(cat "$state/id_ed25519.pub")|" "$users" > "$dir/seed/user-data"
  cp "$here/$vm/network-config" "$dir/seed/network-config"
  xorriso -as mkisofs -quiet -V cidata -J -r -o "$dir/seed.iso" "$dir/seed" 2>/dev/null
}

start() {
  local vm=$1 restrict=on dir=$state/$1 links=() link
  if running "$vm"; then echo "$vm: already running"; return; fi
  [[ $vm == internet && $online == yes ]] && restrict=off
  create_disk "$vm"
  # shellcheck disable=SC2153  # LINKS comes from vm.conf
  for link in $LINKS; do  # one datagram socket for each end of a cable
    links+=(-netdev "dgram,id=l${link%:*},local.type=inet,local.host=127.0.0.1,local.port=23${number:-0}${link%:*},remote.type=inet,remote.host=127.0.0.1,remote.port=23${number:-0}${link#*:}"
      -device "virtio-net-pci,netdev=l${link%:*},mac=52:54:00:00:02:${link%:*}")
  done
  qemu-system-x86_64 -name "holoscope-lab$number-$vm" -machine q35,accel=kvm -cpu host -smp "$CPUS" -m "$MEMORY" \
    -drive "file=$dir/disk.qcow2,if=virtio,discard=unmap" \
    -drive "file=$dir/seed.iso,if=virtio,format=raw,readonly=on" \
    -netdev "user,id=mgmt,restrict=$restrict,hostfwd=tcp:127.0.0.1:$SSH_PORT-:22" \
    -device "virtio-net-pci,netdev=mgmt,mac=52:54:00:00:01:$ID" \
    "${links[@]}" \
    -device virtio-rng-pci -display none -serial "file:$dir/console.log" \
    -monitor "unix:$dir/monitor,server,nowait" -pidfile "$dir/pid" -daemonize
  [[ $vm == internet ]] && echo "$online" > "$state/online"
  echo "$vm: started"
}

in_vm() {
  local vm=$1; shift
  load "$vm"
  ssh -q -i "$state/id_ed25519" -p "$SSH_PORT" -o IdentitiesOnly=yes -o UserKnownHostsFile=/dev/null \
    -o StrictHostKeyChecking=no -o ConnectTimeout=3 lab@127.0.0.1 "$@"
}

wait_ready() {
  local vm=$1 deadline=$((SECONDS + 240))
  until in_vm "$vm" true 2>/dev/null; do
    running "$vm" || die "$vm stopped during boot; see $state/$vm/console.log"
    (( SECONDS < deadline )) || die "$vm did not answer in time; see $state/$vm/console.log"
    sleep 1
  done
  in_vm "$vm" 'cloud-init status --wait >/dev/null; (( $? != 1 ))' || die "$vm: cloud-init failed; run: lab.sh ssh $vm cloud-init status --long"
  echo "$vm: ready"
}

stop() {
  local vm=$1 pid; pid=$(pid_of "$vm")
  running "$vm" || return 0
  in_vm "$vm" sudo poweroff 2>/dev/null || true
  for _ in $(seq 30); do running "$vm" || break; sleep 1; done
  if running "$vm"; then kill "$pid"; fi
  rm -f "$state/$vm/pid"
  [[ $vm == internet ]] && rm -f "$state/online"
  echo "$vm: stopped"
}

command=${1:-}; shift || true
online=no
if [[ ${1:-} == --online ]]; then online=yes; shift; fi
case $command in
  up)
    vms=("$@"); (( ${#vms[@]} )) || mapfile -t vms < <(all_vms)
    prepare_state
    for vm in "${vms[@]}"; do load "$vm"; start "$vm"; done
    for vm in "${vms[@]}"; do wait_ready "$vm"; done ;;
  down)
    vms=("$@"); (( ${#vms[@]} )) || mapfile -t vms < <(all_vms)
    for vm in "${vms[@]}"; do stop "$vm"; done ;;
  reset)
    (( $# )) || die "reset needs the name of at least one VM"
    for vm in "$@"; do
      load "$vm"; stop "$vm"
      rm -rf "${state:?}/$vm"; echo "$vm: disk discarded"
    done ;;
  status)
    for vm in $(all_vms); do if running "$vm"; then echo "$vm: running"; else echo "$vm: stopped"; fi; done
    echo "online: $(cat "$state/online" 2>/dev/null || echo no)" ;;
  ssh)
    (( $# )) || die "ssh needs the name of a VM"
    in_vm "$@" ;;
  *) usage; [[ -z $command || $command == help || $command == --help ]] ;;
esac
