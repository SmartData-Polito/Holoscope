#!/usr/bin/env bash
# Record a persona from a genuine WordPress site that runs in temporary local containers.
# Usage: make-persona.sh SETTINGS.json OUTPUT_DIRECTORY
#
# SETTINGS.json: host, title, users (the first one is the administrator), plugins (name: version) and, optionally,
# passwords (user: [accepted passwords]), theme and theme_version, email of the administrator, wordpress (image tag) and
# ajax (action: answer). Plugins and themes are downloaded from wordpress.org.
set -euo pipefail
database_image=mariadb:11@sha256:2b25eed044d8a905fc485627cd479a424b44561ae5f5a39b63cc3e89edbb20d8
tools_image=wordpress:cli@sha256:50ab25a2d8495c847057edad73787e26b8246c984d238090efe0cc001e93897c
here=$(cd "$(dirname "$0")" && pwd)
settings=$(realpath "$1"); out=$2
get() { jq -r "$1" "$settings"; }
image=$(get '.wordpress // "php8.3-apache@sha256:8d801e7fb2d029f6c8c98c64e342bd20aff3e35eb0f7a6bb9b7cb303d126bfa4"')
name=holoscope-persona-$$
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
password=$(head -c 18 /dev/urandom | base64 | tr -d '/+')
limits=$(mktemp)

cleanup() { docker rm -fv "$name-db" "$name" >/dev/null 2>&1 || true; docker network rm "$name" >/dev/null 2>&1 || true; rm -f "$limits"; }
trap cleanup EXIT
host=$(get .host)
# The limits of an upload that the honeypot applies, see maxFile and maxPost in uploads.go
printf 'upload_max_filesize=8M\npost_max_size=12M\n' > "$limits"
chmod 644 "$limits"
docker network create "$name" >/dev/null
# The pages of some plugins show the name of the database server.
docker run -d --name "$name-db" --network "$name" --network-alias db -e MARIADB_DATABASE=wp -e MARIADB_USER=wp \
  -e MARIADB_PASSWORD="$password" -e MARIADB_RANDOM_ROOT_PASSWORD=1 "$database_image" >/dev/null
settings_db=(-e WORDPRESS_DB_HOST=db -e WORDPRESS_DB_USER=wp -e "WORDPRESS_DB_PASSWORD=$password" -e WORDPRESS_DB_NAME=wp)
# The site reaches itself under its name: WordPress tests a changed file of a theme with a request to itself.
docker run -d --name "$name" --network "$name" --add-host "$host:127.0.0.1" -p "127.0.0.1:$port:80" \
  -v "$limits:/usr/local/etc/php/conf.d/uploads.ini:ro" "${settings_db[@]}" "wordpress:$image" >/dev/null
for _ in $(seq 60); do
  [[ $(curl -s -o /dev/null -m 3 -w '%{http_code}' "http://127.0.0.1:$port/wp-admin/install.php") == 200 ]] && break
  sleep 1
done
wp() { docker run --rm --network "$name" --volumes-from "$name" --user 33 "${settings_db[@]}" "$tools_image" wp "$@"; }
password_of() { jq -r --arg user "$1" --arg other "$password" '.passwords[$user][0] // $other' "$settings"; }

administrator=$(get '.users[0]')
wp core install --url="http://$host" --title="$(get .title)" --admin_user="$administrator" \
  --admin_password="$(password_of "$administrator")" --admin_email="$(get '.email // "webmaster@" + .host')" --skip-email --quiet
while read -r user; do
  [[ -z $user ]] || wp user create "$user" "$user@$host" --role=author --user_pass="$(password_of "$user")" --quiet
done < <(get '.users[1:][]')
wp rewrite structure '/%postname%/' --hard --quiet 2>/dev/null
theme=$(get '.theme // ""')
if [[ -n $theme ]]; then
  version=$(get '.theme_version // ""')
  wp theme install "$theme" ${version:+--version="$version"} --activate --quiet
fi
theme=$(wp option get stylesheet)
installed=(akismet) # part of every WordPress installation
while IFS=$'\t' read -r plugin version; do
  [[ -z $plugin ]] && continue
  if wp plugin install "$plugin" --version="$version" --quiet; then
    installed+=("$plugin")
    wp plugin activate "$plugin" --quiet || echo "$plugin $version: installed, activation failed" >&2
  else
    echo "$plugin $version: not available, left out of the persona" >&2
  fi
done < <(get '.plugins // {} | to_entries[] | [.key, .value] | @tsv')

mkdir -p "$out"
jq --arg theme "$theme" --args '{host, users, unknown: "nobody-here", passwords: (.passwords // {}), theme: $theme, ajax: (.ajax // {}),
  plugins: ({akismet: "bundled"} + (.plugins // {}) | with_entries(select(.key | IN($ARGS.positional[]))))}' \
  "${installed[@]}" < "$settings" > "$out/persona.json"
python3 "$here/testdata/record.py" 127.0.0.1 "$port" "$out/persona.json" "$out/answers.json"
if grep -qi holoscope "$out/answers.json"; then echo "the recorded pages contain the name of this project" >&2; exit 1; fi
python3 "$here/testdata/pack.py" "$out/answers.json" "$out/answers.json.gz"
rm "$out/answers.json"
echo "persona recorded in $out: ${#installed[@]} plugins, theme $theme"
