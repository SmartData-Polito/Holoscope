#!/usr/bin/env bash
# Build the images and install the controller and both sensors in the lab, with the playbook of a real site.
# Usage: deploy.sh [OPTION...]      options of ansible-playbook
#
# The machine "internet" has the registry. Programs that the playbook downloads are taken from ~/.cache/holoscope.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$here/../.." && pwd)
export LAB_STATE=$root/.lab${HOLOSCOPE_LAB:-}
cache=${XDG_CACHE_HOME:-$HOME/.cache}/holoscope
version() { sed -n "s/^$1: *\"\\{0,1\\}\\([^\" ]*\\)\"\\{0,1\\}.*/\\1/p" "$root/versions.yml"; }

fetch() {  # FILE URL CHECKSUM-PROGRAM CHECKSUM
  [[ -f $cache/$1 ]] && echo "$4  $cache/$1" | "$3" --check --quiet 2>/dev/null && return
  mkdir -p "$cache"
  curl -fsSL --retry 3 -o "$cache/$1.new" "$2"
  echo "$4  $cache/$1.new" | "$3" --check --quiet
  mv "$cache/$1.new" "$cache/$1"
}

place() {  # MACHINE FILE PATH
  "$here/lab.sh" ssh "$1" "sudo test -s '$3' || { sudo mkdir -p '$(dirname "$3")'; sudo tee '$3.new' >/dev/null; sudo mv '$3.new' '$3'; }" < "$cache/$2"
}

k3s=$(version k3s_version) gvisor=$(version gvisor_version) helm=$(version helm_version)
fetch "k3s-$k3s" "https://github.com/k3s-io/k3s/releases/download/${k3s/+/%2B}/k3s" sha256sum "$(version k3s_sha256)" &
fetch "gvisor-$gvisor.tar.zstd" "https://storage.googleapis.com/gvisor/releases/release/$gvisor/x86_64/gvisor.tar.zstd" sha512sum "$(version gvisor_sha512)" &
fetch "helm-$helm.tar.gz" "https://get.helm.sh/helm-$helm-linux-amd64.tar.gz" sha256sum "$(version helm_sha256)" &
[[ ${HOLOSCOPE_IMAGES:-} == ready ]] || "$root/release/images.sh" build &
for job in $(jobs -p); do wait "$job"; done

# The images of this repository. Those of others come with all their platforms, which their digest covers.
tar -C "$root/dist" -cf - images | "$here/lab.sh" ssh internet 'rm -rf images; tar -xf -; for name in agent responder wordpress; do
  skopeo copy -q --preserve-digests --dest-tls-verify=false oci:images/$name:latest docker://127.0.0.1:5000/smartdata-polito/holoscope/$name:lab
done'
for image in "$(version pause_image)" "$(sed -n 's/^image: //p' "$root/chart/honeypots/cowrie.yaml")"; do
  name=${image#docker.io/}
  "$here/lab.sh" ssh internet "skopeo inspect --raw --tls-verify=false docker://127.0.0.1:5000/${name%%:*}@${image#*@} >/dev/null 2>&1 ||
    skopeo copy -q --all --preserve-digests --retry-times 3 --dest-tls-verify=false docker://docker.io/${name%%:*}@${image#*@} docker://127.0.0.1:5000/${name%%:*}:lab"
done

for machine in controller sensor-1 sensor-2; do
  {
    place "$machine" "k3s-$k3s" "/opt/holoscope/k3s-$k3s/k3s"
    if [[ $machine == controller ]]; then place "$machine" "helm-$helm.tar.gz" "/opt/holoscope/helm-$helm.tar.gz"
    else place "$machine" "gvisor-$gvisor.tar.zstd" "/opt/holoscope/gvisor-$gvisor.tar.zstd"; fi
  } &
done
for job in $(jobs -p); do wait "$job"; done

# Storage for the recordings, with a certificate and a key of the lab, and the content of the WordPress honeypot.
"$here/lab.sh" ssh internet 'mkdir -p gateway; cat > gateway/gateway.py; cd gateway
  [ -s certificate.pem ] || openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 90 -subj /CN=gateway \
    -addext subjectAltName=IP:198.18.1.1 -keyout key.pem -out certificate.pem 2>/dev/null
  printf "[Service]\nExecStart=python3 %s/gateway.py %s/certificate.pem %s/key.pem /srv/objects\n[Install]\nWantedBy=multi-user.target\n" \
    "$PWD" "$PWD" "$PWD" | sudo tee /etc/systemd/system/gateway.service >/dev/null
  sudo systemctl daemon-reload; sudo systemctl enable --quiet gateway; sudo systemctl restart gateway' < "$here/programs/gateway.py"
"$here/lab.sh" ssh internet 'cat gateway/certificate.pem' | "$here/lab.sh" ssh controller '
  sudo tee /usr/local/share/ca-certificates/lab-gateway.crt >/dev/null; sudo update-ca-certificates >/dev/null 2>&1; sudo mkdir -p /etc/holoscope
  printf "AWS_ACCESS_KEY_ID=lab\nAWS_SECRET_ACCESS_KEY=lab\n" | sudo tee /etc/holoscope/s3.env >/dev/null'
# A persona of a release before 2.1.0 has no passwords.
grep -qs '"passwords"' "$LAB_STATE/persona/persona.json" || "$root/honeypots/wordpress/make-persona.sh" "$root/honeypots/wordpress/persona.example.json" "$LAB_STATE/persona"

cd "$root"
ansible-playbook -i "$here/inventory.yml" site.yml "$@"
