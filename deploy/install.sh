#!/usr/bin/env bash
# Installs or updates fwaudit on the server (same server and Caddy as the meal planner).
# Safe to run again. Run as the user tr.
set -euo pipefail

REPO="https://github.com/thomasraabo/fwaudit.git"   # public repository, no deploy key needed
DIR="$HOME/fwaudit"
DOMAIN="fwaudit.kloevevej46.dk"
CADDY=/srv/caddy

say() { printf '\n\033[1;33m==> %s\033[0m\n' "$*"; }

# 1. Fetch or update the code
if [ -d "$DIR/.git" ]; then
  say "Updating the code"
  git -C "$DIR" remote set-url origin "$REPO"
  git -C "$DIR" pull --ff-only
else
  say "Fetching the code"
  git clone "$REPO" "$DIR"
fi
cd "$DIR"

# 2. .env with strong random values (first time only)
NEW_PW=""
if [ ! -f .env ]; then
  NEW_PW=$(openssl rand -base64 18 | tr -d '/+=' | cut -c1-20)
  cat > .env <<EOF
COMPOSE_FILE=docker-compose.yml:deploy/docker-compose.prod.yml
FWAUDIT_ADMIN_PASSWORD=$NEW_PW
SECRET_KEY=$(openssl rand -hex 32)
EOF
  chmod 600 .env
fi

# 3. Build and start
docker network inspect proxy >/dev/null 2>&1 || { echo "The network 'proxy' does not exist. Is Caddy running in $CADDY?"; exit 1; }
say "Building and starting fwaudit (a few minutes the first time)"
docker compose up -d --build

# 4. Caddy
if ! cmp -s deploy/caddy/fwaudit.caddy "$CADDY/sites/fwaudit.caddy"; then
  say "Adding $DOMAIN to Caddy"
  cp deploy/caddy/fwaudit.caddy "$CADDY/sites/fwaudit.caddy"
  docker compose -f "$CADDY/docker-compose.yml" exec -T caddy caddy reload --config /etc/caddy/Caddyfile
fi

# 5. Tests and health check
say "Running tests"
docker compose -f docker-compose.yml --profile test run --rm --build test

say "Waiting for https://$DOMAIN (certificate from Let's Encrypt)"
for i in $(seq 1 30); do
  if [ "$(curl -s --max-time 5 "https://$DOMAIN/health" || true)" = "ok" ]; then
    say "fwaudit is running at https://$DOMAIN"
    if [ -n "$NEW_PW" ]; then
      echo "Admin password for https://$DOMAIN/settings:  $NEW_PW"
      echo "(also stored in $DIR/.env)"
    fi
    exit 0
  fi
  sleep 5
done
echo "Not answering on https yet. Check: docker compose -f $CADDY/docker-compose.yml logs --tail 50 caddy"
exit 1
