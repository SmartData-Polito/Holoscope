#!/usr/bin/env bash
# Build the images of the agent and of the honeypots, and write their digests to chart/images.yaml.
# Usage: images.sh build                        images in dist/images, as OCI directories
#        images.sh push REGISTRY TAG [OPTION]   copy them unchanged, for example to ghcr.io/smartdata-polito/holoscope
set -euo pipefail
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
# The registry removes the manifest of a tag that it builds again. The tags that end in "-immutable" keep theirs.
skopeo_image=quay.io/skopeo/stable:v1.25.1-immutable@sha256:497c4983a5dd1bfb85d953edabb534f6d34ddee7db19871d45a3f8eff0173281
repository=ghcr.io/smartdata-polito/holoscope
declare -A sources=([agent]=sensor [responder]=honeypots/responder [wordpress]=honeypots/wordpress)

# The files belong to the user who runs this script. Root in a container of a rootless Docker is this user.
user=(--user "$(id -u):$(id -g)")
[[ $(docker info --format '{{.SecurityOptions}}') != *name=rootless* ]] || user=()

# Credentials of a registry come from the file that REGISTRY_AUTH_FILE names.
skopeo() {
  docker run --rm --network host "${user[@]}" -e HOME=/tmp -v "$root/dist/images:/images" \
    ${REGISTRY_AUTH_FILE:+-v "$REGISTRY_AUTH_FILE:/auth.json:ro" -e REGISTRY_AUTH_FILE=/auth.json} "$skopeo_image" "$@"
}

build() {
  local name=$1
  docker build -q -t "holoscope-$name:latest" "$root/${sources[$name]}" >/dev/null
  rm -rf "$root/dist/images/$name" "$root/dist/images/$name.tar"
  docker save -o "$root/dist/images/$name.tar" "holoscope-$name:latest"
  skopeo copy -q "docker-archive:/images/$name.tar" "oci:/images/$name:latest"
  rm "$root/dist/images/$name.tar"
  echo "$name: $repository/$name@$(skopeo inspect --format '{{.Digest}}' "oci:/images/$name:latest")" > "$root/dist/images/$name.digest"
}

case ${1:-} in
  build)
    mkdir -p "$root/dist/images"
    jobs=()
    for name in "${!sources[@]}"; do build "$name" & jobs+=($!); done
    for job in "${jobs[@]}"; do wait "$job"; done
    { echo "# Written by release/images.sh"; sort "$root"/dist/images/*.digest; } > "$root/chart/images.yaml"
    cat "$root/chart/images.yaml" ;;
  push)
    [[ $# -ge 3 ]] || { echo "usage: images.sh push REGISTRY TAG [OPTION]" >&2; exit 2; }
    for name in "${!sources[@]}"; do
      skopeo copy -q --preserve-digests "${@:4}" "oci:/images/$name:latest" "docker://$2/$name:$3"
      echo "$2/$name:$3"
    done ;;
  *) sed -n '2,4s/^# //p' "${BASH_SOURCE[0]}" >&2; exit 2 ;;
esac
