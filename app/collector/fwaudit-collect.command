#!/bin/bash
# fwaudit collector for macOS (also works on Linux). Nothing to install: uses bash and curl from the OS.
#
# Fetches the configuration and policy hit counts from a FortiGate via its REST API and sends them to fwaudit.
# Run it on your own laptop while you are on the customer's network or VPN. Your login never leaves your
# laptop: it is only sent to the FortiGate. Only the config (with secrets encrypted as on the device) and
# the hit counts are sent to fwaudit.
#
# How to run (in Terminal):
#   bash ~/Downloads/fwaudit-collect.command                 you will be asked for the details
#   bash fwaudit-collect.command --host 10.0.0.1 --customer "Customer Ltd"
#   ... --save-only     save the files locally instead of uploading them
#   ... --insecure      accept the FortiGate's self-signed certificate
#   ... --user admin    log in with an admin account (you are asked for the password)
#
# Login: either an admin username and password (like the web GUI; a read-only admin is enough), or an
# API token from the environment variable FGT_TOKEN or typed in. Input of secrets is hidden.
# For scripted use the password can come from FGT_PASSWORD. The collector logs out again when done.
set -u

HOST_=""; CUSTOMER=""; CONSULTANT="${USER:-}"; SERVER="https://fwaudit.kloevevej46.dk"; FGT_USER=""
SAVE_ONLY=0; INSECURE=0; INTERACTIVE=0

while [ $# -gt 0 ]; do
  case "$1" in
    --host) HOST_="$2"; shift 2 ;;
    --customer) CUSTOMER="$2"; shift 2 ;;
    --consultant) CONSULTANT="$2"; shift 2 ;;
    --server) SERVER="$2"; shift 2 ;;
    --save-only) SAVE_ONLY=1; shift ;;
    --insecure) INSECURE=1; shift ;;
    --user) FGT_USER="$2"; shift 2 ;;
    -h|--help) sed -n '2,19p' "$0"; exit 0 ;;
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
  read -r -p "Upload the result to ${SERVER}? Answer n to only save the files locally (Y/n) " a
  case "$a" in n*|N*) SAVE_ONLY=1 ;; esac
fi

TOKEN="${FGT_TOKEN:-}"
PASSWORD=""
if [ -z "$TOKEN" ] && [ -z "$FGT_USER" ] && [ "$INTERACTIVE" = 1 ]; then
  read -r -p "FortiGate admin username (leave empty to use an API token instead): " FGT_USER
fi
if [ -n "$FGT_USER" ]; then
  PASSWORD="${FGT_PASSWORD:-}"
  [ -z "$PASSWORD" ] && { read -r -s -p "Password for $FGT_USER: " PASSWORD; echo; }
  [ -z "$PASSWORD" ] && fail "No password given."
elif [ -z "$TOKEN" ]; then
  read -r -s -p "FortiGate API token: " TOKEN; echo
  [ -z "$TOKEN" ] && fail "No API token given."
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
chmod 700 "$WORK"
JAR="$WORK/cookies"; : > "$JAR"; chmod 600 "$JAR"
K=""; [ "$INSECURE" = 1 ] && K="-k"

# Many FortiGates run the web GUI (and the REST API) on another port than 443 (admin-sport).
# If no port was given and 443 does not answer, find it: port 80 usually redirects to the right one.
case "$HOST_" in
  *:[0-9]*) ;;
  *)
    if ! curl -s -k --connect-timeout 3 --max-time 6 -o /dev/null "https://$HOST_/"; then
      FOUND=$(curl -s --connect-timeout 3 --max-time 6 -o /dev/null -w '%{redirect_url}' "http://$HOST_/" \
              | sed -n 's#^https://[^/:]*:\([0-9][0-9]*\).*#\1#p')
      if [ -z "$FOUND" ]; then
        for p in 8443 4443 10443; do
          if curl -s -k --connect-timeout 3 --max-time 6 -o /dev/null "https://$HOST_:$p/"; then FOUND=$p; break; fi
        done
      fi
      [ -z "$FOUND" ] && fail "Could not reach $HOST_ on port 443, 8443, 4443 or 10443. Check that https is allowed on the interface you connect to (set allowaccess), or give the port: $HOST_:<port>"
      echo "Port 443 does not answer. Using the web GUI port $FOUND."
      HOST_="$HOST_:$FOUND"
    fi ;;
esac

# Secrets go in files, so they never show up in the process list
if [ -n "$FGT_USER" ]; then
  echo "Logging in to $HOST_ as $FGT_USER ..."
  printf '%s' "$PASSWORD" > "$WORK/pw"; chmod 600 "$WORK/pw"
  # Same login as the web GUI. FortiOS 7.6 and later: POST /api/v2/authentication with JSON.
  # Older versions: POST /logincheck with a form. Both give a session cookie and a CSRF token.
  json_escape() { printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/	/\\t/g'; }
  printf '{"username":"%s","password":"%s","ack_pre_disclaimer":true}' \
    "$(json_escape "$FGT_USER")" "$(json_escape "$PASSWORD")" > "$WORK/login.json"
  chmod 600 "$WORK/login.json"; unset PASSWORD
  # Relative file names inside $WORK: work with every curl build (also Git Bash on Windows)
  ANSWER=$(cd "$WORK" && curl -sS $K --max-time 60 -b cookies -c cookies -H "Content-Type: application/json" \
    --data @login.json "https://$HOST_/api/v2/authentication") \
    || fail "Could not connect to $HOST_. If it uses a self-signed certificate, run again with --insecure."
  STATUS=$(printf '%s' "$ANSWER" | sed -n 's/.*"status_message" *: *"\([A-Z_]*\)".*/\1/p')
  ERROR=$(printf '%s' "$ANSWER" | sed -n 's/.*"error_message" *: *"\([A-Z_]*\)".*/\1/p')
  if [ "$STATUS" = "LOGIN_ACCEPT_POST_LOGIN_DISCLAIMER" ]; then
    ANSWER=$(cd "$WORK" && curl -sS $K --max-time 60 -b cookies -c cookies -H "Content-Type: application/json" \
      --data '{"ack_post_disclaimer":true}' "https://$HOST_/api/v2/authentication")
    STATUS=$(printf '%s' "$ANSWER" | sed -n 's/.*"status_message" *: *"\([A-Z_]*\)".*/\1/p')
  fi
  LOGIN_STYLE=new
  if [ -z "$STATUS" ]; then
    # No JSON answer: an older FortiOS without the new login API
    LOGIN_STYLE=old
    ANSWER=$(cd "$WORK" && curl -sS $K --max-time 60 -b cookies -c cookies --data "ajax=1" \
      --data-urlencode "username=$FGT_USER" --data-urlencode "secretkey@pw" "https://$HOST_/logincheck") \
      || fail "Could not connect to $HOST_. If it uses a self-signed certificate, run again with --insecure."
    case "$ANSWER" in
      1*) STATUS=LOGIN_SUCCESS ;;
      2*) STATUS=LOGIN_FAILED; ERROR=LOCKED_OUT ;;
      3*) STATUS=LOGIN_TFA ;;
      *) STATUS=LOGIN_FAILED ;;
    esac
  fi
  rm -f "$WORK/pw" "$WORK/login.json"
  case "$STATUS" in
    LOGIN_SUCCESS) ;;
    LOGIN_TFA) fail "This admin uses two-factor authentication. Run again and use an API token instead." ;;
    LOGIN_CHANGE_PWD_NEEDED) fail "The FortiGate wants a new password for $FGT_USER. Log in to the web GUI once and change it, then run again." ;;
    *) [ "$ERROR" = "LOCKED_OUT" ] && fail "The admin account is locked out after too many attempts. Wait and try again."
       fail "Login failed: wrong username or password, or this Mac is not in the admin's trusted hosts. ($STATUS${ERROR:+ / $ERROR})" ;;
  esac
  CSRF=$(awk -F'\t' '$6 ~ /^ccsrf_?token/ && $7 != "" && $7 != "\"\"" {print $7}' "$JAR" | tail -1 | tr -d '"')
  if [ -n "$CSRF" ]; then printf 'X-CSRFTOKEN: %s\n' "$CSRF" > "$WORK/auth"; else : > "$WORK/auth"; fi
else
  printf 'Authorization: Bearer %s\n' "$TOKEN" > "$WORK/auth"
fi
chmod 600 "$WORK/auth"
unset TOKEN

logout() {
  [ -n "$FGT_USER" ] || return 0
  if [ "${LOGIN_STYLE:-}" = new ]; then
    curl -sS $K --max-time 20 -b "$JAR" -H @"$WORK/auth" -X DELETE -o /dev/null "https://$HOST_/api/v2/authentication" 2>/dev/null
  else
    curl -sS $K --max-time 20 -b "$JAR" -H @"$WORK/auth" -X POST -o /dev/null "https://$HOST_/logout" 2>/dev/null
  fi
  return 0
}

fgt() { # fgt <path> <outfile> [POST json]
  local code
  if [ "${3:-}" = "POST" ]; then
    code=$(curl -sS $K --max-time 120 -b "$JAR" -H @"$WORK/auth" -H "Content-Type: application/json" -X POST \
      -d "$4" -o "$2" -w '%{http_code}' "https://$HOST_$1") || return 99
  else
    code=$(curl -sS $K --max-time 120 -b "$JAR" -H @"$WORK/auth" -o "$2" -w '%{http_code}' "https://$HOST_$1") || return 99
  fi
  case "$code" in
    200) return 0 ;;
    401) [ -n "$FGT_USER" ] && fail "The FortiGate did not accept the login session (401). Try an API token instead."
         fail "The FortiGate rejected the token (401). Check the token and the trusted host on the API admin." ;;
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

# Live Wi-Fi and switch status (only what the monitor API offers; fwaudit drops client MACs, IPs and names)
echo "Fetching live Wi-Fi and switch status ..."
soft_json() { # soft_json <path> <file>: never stops the script; writes null when there is no usable answer
  local code
  code=$(curl -sS $K --max-time 60 -b "$JAR" -H @"$WORK/auth" -o "$2" -w '%{http_code}' "https://$HOST_$1" 2>/dev/null)
  if [ "$code" = 200 ] && head -c 1 "$2" | grep -q '[{[]'; then return 0; fi
  echo null > "$2"; return 1
}
LIVE=0
soft_json "/api/v2/monitor/wifi/managed_ap" "$WORK/l_ap" && LIVE=1
soft_json "/api/v2/monitor/wifi/client" "$WORK/l_cl" && LIVE=1
soft_json "/api/v2/monitor/wifi/rogue_ap" "$WORK/l_rg" && LIVE=1
if soft_json "/api/v2/monitor/switch-controller/managed-switch/status" "$WORK/l_sw" \
   || soft_json "/api/v2/monitor/switch-controller/managed-switch" "$WORK/l_sw"; then LIVE=1; fi
if [ "$LIVE" = 1 ]; then
  { printf '{"collector":"fwaudit-sh","collected":"%s","wifi_managed_ap":' "$(date '+%Y-%m-%d %H:%M')"
    cat "$WORK/l_ap"; printf ',"wifi_client":'; cat "$WORK/l_cl"; printf ',"wifi_rogue_ap":'; cat "$WORK/l_rg"
    printf ',"switch_status":'; cat "$WORK/l_sw"; printf '}'; } > "$WORK/live"
else
  echo "  No managed FortiAPs or FortiSwitches answered. Continuing without live data."
fi
logout
rm -f "$WORK/auth" "$JAR"

STAMP="$(date +%Y%m%d-%H%M)"
SAFE="$(printf '%s' "$HOST_" | tr ':/' '__')"

if [ "$SAVE_ONLY" = 1 ]; then
  DIR="$HOME/Downloads"; [ -d "$DIR" ] || DIR="$PWD"
  cp "$WORK/conf" "$DIR/$SAFE-$STAMP.conf" && echo "Saved: $DIR/$SAFE-$STAMP.conf"
  if [ "$HITS" = 1 ]; then
    cp "$WORK/hits" "$DIR/$SAFE-$STAMP-hitcounts.json" && echo "Saved: $DIR/$SAFE-$STAMP-hitcounts.json"
  fi
  if [ "$LIVE" = 1 ]; then
    cp "$WORK/live" "$DIR/$SAFE-$STAMP-live.json" && echo "Saved: $DIR/$SAFE-$STAMP-live.json"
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
[ "$LIVE" = 1 ] && ARGS+=(-F "runtime=@live;filename=$SAFE-live.json")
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
