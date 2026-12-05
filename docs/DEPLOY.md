# fwaudit på serveren

Samme server som madplanen: 192.168.1.10, bruger `tr`. Adresse: https://fwaudit.kloevevej46.dk.
Den fælles Caddy i `/srv/caddy` står foran og henter selv certifikat fra Let's Encrypt.

```
internet → router :80/:443 → Caddy (/srv/caddy)
                               ├─ mad.kloevevej46.dk     → madplan-web:8000
                               └─ fwaudit.kloevevej46.dk → fwaudit-web:8000 (netværket "proxy")
```

fwaudit har ingen database og ingen åben port på serveren. Den kan kun nås gennem Caddy.

## Hurtig vej: install-scriptet

`deploy/install.sh` gør det hele: deploy-nøgle, kode, `.env` med stærke koder, build, Caddy, tests og sundhedstjek.
Det kan køres igen ved opdateringer. Første gang (som `tr` på serveren):

```bash
ssh-keygen -q -t ed25519 -f ~/.ssh/github_fwaudit -N "" -C fwaudit-server; printf '\nHost github-fwaudit\n    HostName github.com\n    User git\n    IdentityFile ~/.ssh/github_fwaudit\n    IdentitiesOnly yes\n' >> ~/.ssh/config; cat ~/.ssh/github_fwaudit.pub
```

Læg nøglen på https://github.com/thomasraabo/fwaudit/settings/keys/new (uden skriveadgang), og kør:

```bash
git clone git@github-fwaudit:thomasraabo/fwaudit.git ~/fwaudit && bash ~/fwaudit/deploy/install.sh
```

Opdatering senere: `bash ~/fwaudit/deploy/install.sh`

Trinene herunder er det samme gjort i hånden.

## Før første installation

1. DNS: opret `fwaudit.kloevevej46.dk` A → hjemmets offentlige IP (samme som `mad.kloevevej46.dk`).
   Tjek: `dig +short fwaudit.kloevevej46.dk`
2. Serveren skal kunne hente repoet. Opret en deploy-nøgle (read-only er nok):
   ```bash
   ssh-keygen -t ed25519 -f ~/.ssh/github_fwaudit -N "" -C fwaudit-server
   cat ~/.ssh/github_fwaudit.pub      # læg i GitHub: repo → Settings → Deploy keys
   ```
   Tilføj i `~/.ssh/config`:
   ```
   Host github-fwaudit
       HostName github.com
       IdentityFile ~/.ssh/github_fwaudit
   ```

## Installation

```bash
git clone git@github-fwaudit:thomasraabo/fwaudit.git ~/fwaudit
cd ~/fwaudit && cp .env.example .env && nano .env
```

`.env` på serveren:

```
COMPOSE_FILE=docker-compose.yml:deploy/docker-compose.prod.yml
FWAUDIT_ADMIN_PASSWORD=<lang tilfældig>
SECRET_KEY=<lang tilfældig>
```

Lange tilfældige strenge: `openssl rand -base64 32`

```bash
docker compose up -d --build
cp deploy/caddy/fwaudit.caddy /srv/caddy/sites/
docker compose -f /srv/caddy/docker-compose.yml exec caddy caddy reload --config /etc/caddy/Caddyfile
curl -s https://fwaudit.kloevevej46.dk/health      # skal svare "ok"
```

Åbn https://fwaudit.kloevevej46.dk/indstillinger, log ind med admin-koden og indsæt OpenRouter-nøglen.
Modellen er forudvalgt. På openrouter.ai skal gratis endpoints være tilladt i privatlivsindstillingerne,
ellers afviser OpenRouter kaldene.

## Opdatering

```bash
cd ~/fwaudit && git pull && docker compose up -d --build
docker compose -f docker-compose.yml --profile test run --rm --build test
curl -s https://fwaudit.kloevevej46.dk/health
```

En genstart sletter alle åbne audits (de ligger kun i hukommelsen). Opdatér ikke midt i en kundeworkshop.

## Backup

Der er intet at tage backup af ud over `.env`, og settings-volumen (`fwaudit_settings`) med OpenRouter-nøglen.
Begge kan genskabes.

## Sikkerhed

- Containeren kører som ikke-root med read-only filsystem og `no-new-privileges`.
- Konfigurationer skrives aldrig til disk. Upload er højst 15 MB pr. fil.
- Hastighedsbegrænsning pr. IP: 30 uploads pr. 10 min, 10 AI-analyser pr. time, 5 login-forsøg pr. 15 min.
- Overvej at begrænse adgangen i Caddy (fx kun NetNordic-IP'er eller basic auth), hvis toolet ikke skal være offentligt:
  ```
  @blocked not remote_ip 1.2.3.0/24
  respond @blocked 403
  ```
