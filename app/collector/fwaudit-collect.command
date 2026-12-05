#!/bin/bash
# fwaudit collector for macOS (also works on Linux). Nothing to install: uses bash and curl from the OS.
#
# Fetches the configuration and policy hit counts from a FortiGate via its REST API and sends them to fwaudit.
# Run it on your own laptop while you are on the customer's network or VPN. The API token never leaves
# your laptop: only the config (with secrets encrypted as on the device) and the hit counts are sent.
#
# How to run (in Terminal):
#   bash ~/Downloads/fwaudit-collect.command                 you will be asked for the details
#   bash fwaudit-collect.command --host 10.0.0.1 --customer "Customer Ltd"
#   ... --save-only     save the files locally instead of uploading them
#   ... --insecure      accept the FortiGate's self-signed certificate
#
# Token: taken from the environment variable FGT_TOKEN, otherwise you are asked (input is hidden).
# Create a REST API admin with a read-only profile and trusted host = your IP (see the README).
set -u

HOST_=""; CUSTOMER=""; CONSULTANT="${USER:-}"; SERVER="https://fwaudit.kloevevej46.dk"
SAVE_ONLY=0; INSECURE=0; INTERACTIVE=0

while [ $# -gt 0 ]; do
  case "$1" in
    --host) HOST_="$2"; shift 2 ;;
    --customer) CUSTOMER="$2"; shift 2 ;;
    --consultant) CONSULTANT="$2"; shift 2 ;;
    --server) SERVER="$2"; shift 2 ;;
    --save-only) SAVE_ONLY=1; shift ;;
    --insecure) INSECURE=1; shift ;;
    -h|--help) sed -n '2,16p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1"; exit 1 ;;
  esac
done

fail() {
  printf '\n\033[31m%s\033[0m\n' "$1"
  [ "$INTERACTIVE" = 1 ] && read -r -p "Press Enter to close " _
  exit 1
}

printf '\033[36mfwaudit collector\033[0m\n'
if [ -z "$HOST_" ]; then
  INTERACTIVE=1
  read -r -p "FortiGate IP or name (optionally with :port): " HOST_
  [ -z "$HOST_" ] && fail "No FortiGate given."
  read -r -p "Customer name for the report (optional): " CUSTOMER
  read -r -p "Does the FortiGate use a self-signed certificate? (y/N) " a
  case "$a" in y*|Y*|j*|J*) INSECURE=1 ;; esac
  read -r -p "Upload to $SERVER? Answer n to only save the files locally (Y/n) " a
  case "$a" in n*|N*) SAVE_ONLY=1 ;; esac
fi

TOKEN="${FGT_TOKEN:-}"
if [ -z "$TOKEN" ]; then
  read -r -s -p "FortiGate API token: " TOKEN; echo
fi
[ -z "$TOKEN" ] && fail "No API token given."

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
chmod 700 "$WORK"
# The token goes in a header file, so it never shows up in the process list
printf 'Authorization: Bearer %s\n' "$TOKEN" > "$WORK/auth"
chmod 600 "$WORK/auth"
unset TOKEN

K=""; [ "$INSECURE" = 1 ] && K="-k"

fgt() { # fgt <path> <outfile> [POST json]
  local code
  if [ "${3:-}" = "POST" ]; then
    code=$(curl -sS $K --max-time 120 -H @"$WORK/auth" -H "Content-Type: application/json" -X POST \
      -d "$4" -o "$2" -w '%{http_code}' "https://$HOST_$1") || return 99
  else
    code=$(curl -sS $K --max-time 120 -H @"$WORK/auth" -o "$2" -w '%{http_code}' "https://$HOST_$1") || return 99
  fi
  case "$code" in
    200) return 0 ;;
    401) fail "The FortiGate rejected the token (401). Check the token and the trusted host on the API admin." ;;
    403) fail "The FortiGate denied access (403) to $1. The API profile is missing read permission." ;;
    405) return 5 ;;
    *) return 1 ;;
  esac
}

echo "Fetching config from $HOST_ ..."
fgt "/api/v2/monitor/system/config/backup?scope=global" "$WORK/conf"
rc=$?
if [ $rc = 99 ]; then
  fail "Could not connect to $HOST_. If it uses a self-signed certificate, run again with --insecure."
fi
if [ $rc != 0 ]; then
  # FortiOS 7.6+ uses POST with JSON; older versions use GET with query parameters
  fgt "/api/v2/monitor/system/config/backup" "$WORK/conf" POST '{"destination":"file","scope":"global"}' \
    || fail "Could not fetch the config from $HOST_."
fi
head -c 40 "$WORK/conf" | grep -qE '^(#config-version|config )' \
  || fail "The answer does not look like a FortiGate config. Check the API profile (sysgrp read)."

echo "Fetching hit counts ..."
HITS=1
fgt "/api/v2/monitor/firewall/policy?global=1" "$WORK/hits" || { HITS=0; echo "  Warning: no hit counts. Continuing without them."; }
rm -f "$WORK/auth"

STAMP="$(date +%Y%m%d-%H%M)"
SAFE="$(printf '%s' "$HOST_" | tr ':/' '__')"

if [ "$SAVE_ONLY" = 1 ]; then
  DIR="$HOME/Downloads"; [ -d "$DIR" ] || DIR="$PWD"
  cp "$WORK/conf" "$DIR/$SAFE-$STAMP.conf" && echo "Saved: $DIR/$SAFE-$STAMP.conf"
  if [ "$HITS" = 1 ]; then
    cp "$WORK/hits" "$DIR/$SAFE-$STAMP-hitcounts.json" && echo "Saved: $DIR/$SAFE-$STAMP-hitcounts.json"
  fi
  echo "Upload the files at $SERVER"
  [ "$INTERACTIVE" = 1 ] && read -r -p "Press Enter to close " _
  exit 0
fi

echo "Sending to $SERVER ..."
# Relative file names: works with every curl build (also Git Bash on Windows)
ARGS=(-sS --max-time 120 -A "fwaudit-collect-sh/1.0" --form-string "customer=$CUSTOMER"
      --form-string "consultant=$CONSULTANT" -F "config=@conf;filename=$SAFE.conf")
[ "$HITS" = 1 ] && ARGS+=(-F "hits=@hits;filename=$SAFE-hitcounts.json")
RES="$(cd "$WORK" && curl "${ARGS[@]}" "${SERVER%/}/api/upload")" || fail "Upload to $SERVER failed."
URLPATH="$(printf '%s' "$RES" | sed -n 's/.*"url" *: *"\([^"]*\)".*/\1/p')"
[ -z "$URLPATH" ] && fail "fwaudit answered: $RES"
URL="${SERVER%/}$URLPATH"
printf '\n\033[32mReport ready (valid for 60 minutes):\033[0m\n  %s\n' "$URL"
if [ "$INTERACTIVE" = 1 ]; then
  command -v open >/dev/null 2>&1 && open "$URL"
  read -r -p "Press Enter to close " _
fi
exit 0
