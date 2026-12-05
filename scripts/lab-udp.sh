#!/usr/bin/env bash
# Scans the UDP lab with the UDP option on and checks every UDP check finds its problem.
#
#   ./scripts/lab-udp.sh
#
# UDP scans need root, so the scan runs with sudo when you aren't root. It
# checks which checks found something, not a whole saved report like the TCP
# lab, because UDP answers and the DNS lookup vary between runs.
set -euo pipefail
cd "$(dirname "$0")/.."

workdir=$(mktemp -d)
compose=(docker compose -f lab/udp/docker-compose.yml -p "nuqs-udp-lab-$$")
cleanup() {
  local result=$1
  if (( result != 0 )); then
    echo "UDP lab failed (exit $result). Service state and logs before teardown:" >&2
    "${compose[@]}" ps --all >&2 || true
    "${compose[@]}" logs --no-color --tail 50 >&2 || true
    [[ -f "$workdir/report.json" ]] && cat "$workdir/report.json" >&2
  fi
  "${compose[@]}" down --rmi local || true
  rm -rf -- "$workdir" || true
  exit "$result"
}
trap 'cleanup "$?"' EXIT

# Its own data folder, so these scans stay out of your history.
export NUQS_DATA_DIR="$workdir/data"
sudo=()
(( EUID != 0 )) && sudo=(sudo --preserve-env=NUQS_DATA_DIR)

go build -o "$workdir/nuqs" ./cmd/nuqs
"${compose[@]}" up -d --build --wait --wait-timeout 180
sleep 5 # ntpd takes a moment before it answers

want=(dns-open-resolver snmp-default-community ntp-monlist)
# UDP can drop a packet, so one more try before calling it a failure.
for try in 1 2; do
  ${sudo[@]+"${sudo[@]}"} "$workdir/nuqs" scan --json --no-save --udp -p 22 127.0.0.1 > "$workdir/report.json"
  missing=$(python3 - "$workdir/report.json" "${want[@]}" <<'PY'
import json, sys
found = {f["check_id"] for f in json.load(open(sys.argv[1])).get("findings") or []}
print(" ".join(c for c in sys.argv[2:] if c not in found))
PY
)
  [[ -z "$missing" ]] && break
  echo "Try $try: not found yet: $missing" >&2
  sleep 5
done
if [[ -n "$missing" ]]; then
  echo "UDP lab: these checks found nothing: $missing" >&2
  exit 1
fi
echo "UDP lab: found ${want[*]}"
