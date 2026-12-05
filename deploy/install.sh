#!/usr/bin/env bash
# Installerer eller opdaterer fwaudit på serveren (samme server og Caddy som madplanen).
# Kan køres igen uden skade. Kør som brugeren tr.
set -euo pipefail

REPO="git@github-fwaudit:thomasraabo/fwaudit.git"
DIR="$HOME/fwaudit"
KEY="$HOME/.ssh/github_fwaudit"
DOMAIN="fwaudit.kloevevej46.dk"
CADDY=/srv/caddy

say() { printf '\n\033[1;33m==> %s\033[0m\n' "$*"; }

# 1. Deploy-nøgle til GitHub (kun læseadgang til dette repo)
mkdir -p ~/.ssh && chmod 700 ~/.ssh
if [ ! -f "$KEY" ]; then
  ssh-keygen -q -t ed25519 -f "$KEY" -N "" -C "fwaudit-server"
fi
if ! grep -q "Host github-fwaudit" ~/.ssh/config 2>/dev/null; then
  printf '\nHost github-fwaudit\n    HostName github.com\n    User git\n    IdentityFile %s\n    IdentitiesOnly yes\n' "$KEY" >> ~/.ssh/config
  chmod 600 ~/.ssh/config
fi
grep -q "^github.com" ~/.ssh/known_hosts 2>/dev/null || ssh-keyscan -t ed25519 github.com >> ~/.ssh/known_hosts 2>/dev/null

if ! git ls-remote "$REPO" >/dev/null 2>&1; then
  say "Serveren skal have lov til at hente repoet"
  echo "1. Åbn: https://github.com/thomasraabo/fwaudit/settings/keys/new"
  echo "2. Title: fwaudit-server   (lad 'Allow write access' være slået fra)"
  echo "3. Key: kopiér linjen herunder"
  echo
  cat "$KEY.pub"
  echo
  read -rp "Tryk Enter, når nøglen er gemt på GitHub ... "
  until git ls-remote "$REPO" >/dev/null 2>&1; do
    read -rp "GitHub afviser stadig nøglen. Tjek og tryk Enter for at prøve igen ... "
  done
fi

# 2. Hent eller opdatér koden
if [ -d "$DIR/.git" ]; then
  say "Opdaterer koden"
  git -C "$DIR" pull --ff-only
else
  say "Henter koden"
  git clone "$REPO" "$DIR"
fi
cd "$DIR"

# 3. .env med stærke tilfældige værdier (kun første gang)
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

# 4. Byg og start
docker network inspect proxy >/dev/null 2>&1 || { echo "Netværket 'proxy' findes ikke. Kører Caddy i $CADDY?"; exit 1; }
say "Bygger og starter fwaudit (et par minutter første gang)"
docker compose up -d --build

# 5. Caddy
if ! cmp -s deploy/caddy/fwaudit.caddy "$CADDY/sites/fwaudit.caddy"; then
  say "Tilføjer $DOMAIN i Caddy"
  cp deploy/caddy/fwaudit.caddy "$CADDY/sites/fwaudit.caddy"
  docker compose -f "$CADDY/docker-compose.yml" exec -T caddy caddy reload --config /etc/caddy/Caddyfile
fi

# 6. Tests og sundhedstjek
say "Kører tests"
docker compose -f docker-compose.yml --profile test run --rm --build test

say "Venter på https://$DOMAIN (certifikat fra Let's Encrypt)"
for i in $(seq 1 30); do
  if [ "$(curl -s --max-time 5 "https://$DOMAIN/health" || true)" = "ok" ]; then
    say "fwaudit kører på https://$DOMAIN"
    if [ -n "$NEW_PW" ]; then
      echo "Admin-kode til https://$DOMAIN/indstillinger:  $NEW_PW"
      echo "(står også i $DIR/.env)"
    fi
    exit 0
  fi
  sleep 5
done
echo "Svarer ikke på https endnu. Tjek: docker compose -f $CADDY/docker-compose.yml logs --tail 50 caddy"
exit 1
