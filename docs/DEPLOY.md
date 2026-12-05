# fwaudit on the server

Same server as the meal planner: 192.168.1.10, user `tr`. Address: https://fwaudit.kloevevej46.dk.
The shared Caddy in `/srv/caddy` sits in front and gets its certificate from Let's Encrypt.

```
internet → router :80/:443 → Caddy (/srv/caddy)
                               ├─ mad.kloevevej46.dk     → madplan-web:8000
                               └─ fwaudit.kloevevej46.dk → fwaudit-web:8000 (network "proxy")
```

fwaudit has no database and no open port on the server. It can only be reached through Caddy.

## Quick route: the install script

`deploy/install.sh` does everything: code, `.env` with strong passwords, build, Caddy, tests and health check.
It can be run again for updates. The repository is public, so it is cloned over HTTPS and no deploy key is needed.
First time (as `tr` on the server):

```bash
git clone https://github.com/thomasraabo/fwaudit.git ~/fwaudit && bash ~/fwaudit/deploy/install.sh
```

Update later:

```bash
bash ~/fwaudit/deploy/install.sh
```

The admin password for the settings page is printed the first time and is stored in `~/fwaudit/.env`:

```bash
grep ADMIN ~/fwaudit/.env
```

The steps below do the same by hand.

## Before the first installation

DNS: create `fwaudit.kloevevej46.dk` A → the home's public IP (same as `mad.kloevevej46.dk`).
Check: `dig +short fwaudit.kloevevej46.dk`

## Installation

```bash
git clone https://github.com/thomasraabo/fwaudit.git ~/fwaudit
cd ~/fwaudit && cp .env.example .env && nano .env
```

`.env` on the server:

```
COMPOSE_FILE=docker-compose.yml:deploy/docker-compose.prod.yml
FWAUDIT_ADMIN_PASSWORD=<long random>
SECRET_KEY=<long random>
```

Long random strings: `openssl rand -base64 32`

```bash
docker compose up -d --build
cp deploy/caddy/fwaudit.caddy /srv/caddy/sites/
docker compose -f /srv/caddy/docker-compose.yml exec caddy caddy reload --config /etc/caddy/Caddyfile
curl -s https://fwaudit.kloevevej46.dk/health      # should answer "ok"
```

Open https://fwaudit.kloevevej46.dk/settings, log in with the admin password and add the OpenRouter key.
The model is preselected. On openrouter.ai, free endpoints must be allowed in the privacy settings,
otherwise OpenRouter rejects the calls.

## Update

```bash
cd ~/fwaudit && git pull && docker compose up -d --build
docker compose -f docker-compose.yml --profile test run --rm --build test
curl -s https://fwaudit.kloevevej46.dk/health
```

A restart deletes all open audits (they only live in memory). Do not update in the middle of a customer workshop.

## Backup

There is nothing to back up apart from `.env` and the settings volume (`fwaudit_settings`) with the OpenRouter key.
Both can be recreated.

## Security

- The container runs as non-root with a read-only file system and `no-new-privileges`.
- Configurations are never written to disk. Uploads are at most 15 MB per file.
- Rate limits per IP: 30 uploads per 10 min, 10 AI analyses per hour, 5 login attempts per 15 min.
- Consider restricting access in Caddy (e.g. NetNordic IPs only or basic auth) if the tool should not be public:
  ```
  @blocked not remote_ip 1.2.3.0/24
  respond @blocked 403
  ```
