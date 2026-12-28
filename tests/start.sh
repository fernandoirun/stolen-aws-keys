#!/usr/bin/env bash
# Start Splunk with the app installed, and come back when it answers. Asks for SPLUNK_PASSWORD.
# Any other app can be given as a .tgz file: tests/start.sh botsv3_data_set.tgz
#
# The two ACCEPT lines below accept Splunk's licence and its General Terms on behalf of whoever runs this.
# Read them first: https://www.splunk.com/en_us/legal/splunk-general-terms.html
set -euo pipefail
more="$(for file in "$@"; do realpath "$file"; done)"
cd "$(dirname "$0")/.."

# Splunk Enterprise 10.4.6, with the trial licence it comes with.
image="${IMAGE:-splunk/splunk@sha256:3d97c5bbe14248688d311dc2cef21a6a2bb859faf448421b0df2a0a214869982}"
apps="$(mktemp -d)"
chmod 755 "$apps"
tar -czf "$apps/key_watch.tgz" --transform 's,^app,key_watch,' app
tar -czf "$apps/key_watch_lab.tgz" --transform 's,^tests/lab,key_watch_lab,' tests/lab
list=/tmp/apps/key_watch_lab.tgz,/tmp/apps/key_watch.tgz
for file in $more; do
  cp "$file" "$apps/"
  list="$list,/tmp/apps/$(basename "$file")"
done

docker run -d --name splunk \
  -p 127.0.0.1:8089:8089 -p 127.0.0.1:8000:8000 \
  --add-host host.docker.internal:host-gateway \
  -v "$apps:/tmp/apps:ro" \
  -e SPLUNK_APPS_URL="$list" \
  -e SPLUNK_START_ARGS=--accept-license \
  -e SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com \
  -e SPLUNK_PASSWORD \
  "$image" > /dev/null

for _ in $(seq 120); do
  state="$(docker inspect -f '{{.State.Status}} {{.State.Health.Status}}' splunk)"
  case "$state" in
    *" healthy") echo "Splunk is ready"; exit 0 ;;
    exited*) break ;;
  esac
  sleep 3
done
docker logs --tail 80 splunk
echo "Splunk did not start" >&2
exit 1
