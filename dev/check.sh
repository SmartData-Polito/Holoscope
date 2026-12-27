#!/usr/bin/env bash
# All checks that need no lab and no credentials. Needs Docker, Helm, Ansible and Python 3.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

go_image=golang:1-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa
shellcheck_image=koalaman/shellcheck@sha256:58f379f5dc85dd049c9795f66706745f7cf9c8638f5149f4a5b87c0d42de4149
kubeconform_image=ghcr.io/yannh/kubeconform@sha256:faffaf43f95aa6425306e1ab8d6fcad72acb9049158f38e574c085ea1ec0f64e
betterleaks_image=ghcr.io/betterleaks/betterleaks@sha256:71cbc4c4a4e5778ee99f178c0ddd1cfd5c7df2619c95b159fe3514e0dab27cf3
actionlint_image=rhysd/actionlint@sha256:b1934ee5f1c509618f2508e6eb47ee0d3520686341fec936f3b79331f9315667
version1=9bbf376b44a0ee7bf819215e34961823a4b7cfe6  # last commit of version 1
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Files of the working tree that git tracks or would add
files() { git ls-files -co --exclude-standard -- "$@" | while read -r f; do [[ -f $f ]] && echo "$f"; done; }

# Shell scripts are the files whose first line names a shell.
# SC2016: commands for another machine. SC2329: functions called through a variable.
check_shell() {
  local f first
  files . | while read -r f; do
    IFS= read -r first < "$f"
    if [[ $first =~ ^#!.*[\ /](ba)?sh(\ |$) ]]; then echo "$f"; fi
  done | xargs docker run --rm -v "$PWD:/mnt:ro" "$shellcheck_image" --exclude=SC2016,SC2329
}

check_python() {
  files . | grep '\.py$' | xargs python3 -c '
import ast, sys
for name in sys.argv[1:]:
    ast.parse(open(name).read(), name)' &&
    python3 -B -m unittest discover sensor/tests/unit 2>&1 &&
    python3 -B -m unittest discover -s roles/tests 2>&1
}

check_rules() { sensor/tests/rules/run.sh; }

check_go() {
  local cache=${XDG_CACHE_HOME:-$HOME/.cache}/holoscope-go
  mkdir -p "$cache"
  docker run --rm -v "$PWD/honeypots:/src:ro" -v "$cache:/cache" -e GOCACHE=/cache -e CGO_ENABLED=0 "$go_image" sh -c '
    for module in wordpress responder; do
      cd /src/$module && test -z "$(gofmt -l .)" && go vet ./... && go test ./... || exit 1
    done'
}

# Format of the experiments, the objects of the chart, and the agreement of all parts about the brakes
check_chart() {
  local file
  python3 -B -m unittest discover -s chart/tests 2>&1 || return 1
  for file in experiments/*.yaml dev/lab/experiments/*.yaml; do
    echo ---
    helm template "$(basename "$file" .yaml)" chart -f "$file" --set-string "settings.image=registry.example/image@sha256:$(printf '0%.0s' {1..64})" || return 1
  done > "$work/objects.yaml"
  docker run --rm -i "$kubeconform_image" -strict -summary -skip Experiment < "$work/objects.yaml"
}

check_ansible() { grep -l '^  hosts:' ./*.yml | LAB_STATE=/nowhere xargs ansible-playbook -i dev/lab/inventory.yml --syntax-check; }

# Workflows, with the shell commands inside. Actions have a fixed commit.
check_workflows() {
  docker run --rm -v "$PWD:/repo:ro" -w /repo "$actionlint_image" -color=false || return 1
  ! grep -rnE 'uses: +[^.]' .github | grep -vE '@[0-9a-f]{40}  # v'
}

# Secrets in the files of the working tree, and in the commits after the last one of version 1.
check_secrets() {
  local common
  mkdir "$work/tree"
  files . | tar --no-recursion -T - -cf - | tar -xf - -C "$work/tree"
  docker run --rm --network none -v "$work/tree:/tree:ro" -v "$PWD/dev/secret-scan.toml:/secret-scan.toml:ro" \
    "$betterleaks_image" /tree --config /secret-scan.toml --redact || return 1
  git cat-file -e "$version1^{commit}" 2>/dev/null || { echo "the clone lacks the history: fetch all commits"; return 1; }
  # A worktree keeps its commits in the directory of the first checkout. Both have the same paths in the container.
  common=$(git rev-parse --path-format=absolute --git-common-dir)
  docker run --rm --network none -v "$PWD:$PWD:ro" -v "$common:$common:ro" -v "$PWD/dev/secret-scan.toml:/secret-scan.toml:ro" \
    "$betterleaks_image" git "$PWD" --revision="$version1..HEAD" --config /secret-scan.toml --redact
}

# IPv4 and IPv6 addresses in these files are private or reserved for documentation, never those of a real site.
# 192.88.99.0/24 is a public range without a user (RFC 7526), which stands for the servers of attackers.
check_addresses() {
  files . | python3 -c '
import ipaddress, re, sys
bad = 0
for name in sys.stdin.read().split("\n"):
    if not name:
        continue
    for number, line in enumerate(open(name, encoding="utf-8", errors="replace"), 1):
        found = re.findall(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.]*\d)", line)
        # Text that begins like a public IPv6 address, with a first group from 2000 to 3fff. The parser decides what is one.
        found += [t.rstrip(".") for t in re.findall(r"(?<![\w:.])[23][0-9A-Fa-f]{3}:[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*(?![\w:])", line)]
        for text in found:
            try:
                address = ipaddress.ip_address(text)
            except ValueError:
                continue
            if address.is_global and not address.is_multicast and not text.startswith("192.88.99."):
                bad += 1
                print(f"{name}:{number}: {text}")
sys.exit(bool(bad))'
}

# Documents link to files that exist.
check_documents() {
  files . | grep '\.md$' | python3 -c '
import os, re, sys
bad = 0
for name in sys.stdin.read().split():
    for link in re.findall(r"\]\((?!https?:|#)([^)#]+)", open(name, encoding="utf-8").read()):
        if not os.path.exists(os.path.join(os.path.dirname(name), link)):
            bad += 1
            print(f"{name}: {link} does not exist")
sys.exit(bool(bad))'
}

checks=(shell python rules go chart ansible workflows secrets addresses documents)
for c in "${checks[@]}"; do ( "check_$c" > "$work/$c.log" 2>&1; echo $? > "$work/$c.rc" ) & done
wait
failed=0
for c in "${checks[@]}"; do
  if [[ $(cat "$work/$c.rc") == 0 ]]; then echo "ok    $c"; else failed=1; echo "FAIL  $c"; sed 's/^/      /' "$work/$c.log"; fi
done
exit "$failed"
