#!/usr/bin/env python3
"""fwaudit collector: henter config og hitcounts fra en FortiGate via REST API og sender dem til fwaudit.

Køres på konsulentens egen maskine, mens den er på kundens net/VPN. API-token forlader aldrig maskinen:
kun config (med krypterede hemmeligheder som på enheden) og hitcounts sendes videre.

Brug:
  python3 fwaudit-collect.py --host 10.0.0.1 --customer "Kunde A/S"
  python3 fwaudit-collect.py --host 10.0.0.1 --save-only          # gem filer lokalt, upload selv
  python3 fwaudit-collect.py --host fgt.kunde.local:8443 --insecure  # selvsigneret certifikat

Token: læses fra miljøvariablen FGT_TOKEN eller spørges der om (vises ikke på skærmen).
Opret en REST API-admin med en read-only profil (se README) og trusted host = din IP.
Kun Python 3.8+ standardbibliotek, ingen installation.
"""
import argparse
import datetime
import getpass
import json
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid

DEFAULT_SERVER = "https://fwaudit.kloevevej46.dk"


def fgt_get(host, path, token, ctx, timeout=60):
    url = f"https://{host}{path}"
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}", "Accept": "*/*"})
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as r:
            return r.read()
    except urllib.error.HTTPError as e:
        if e.code == 401:
            sys.exit("FortiGate afviste token (401). Tjek token og trusted host på API-admin.")
        if e.code == 403:
            sys.exit(f"FortiGate nægtede adgang (403) til {path}. API-profilen mangler læseret.")
        if e.code == 405:
            raise
        sys.exit(f"FortiGate svarede {e.code} på {path}.")
    except urllib.error.URLError as e:
        if isinstance(getattr(e, "reason", None), ssl.SSLCertVerificationError):
            sys.exit("Certifikatet kunne ikke verificeres. Brug --insecure for selvsigneret certifikat, "
                     "eller --cafile.")
        sys.exit(f"Kunne ikke forbinde til {host}: {e.reason}")


def backup(host, token, ctx):
    # FortiOS 7.6+ bruger POST med JSON; ældre bruger GET med query-parametre
    try:
        return fgt_get(host, "/api/v2/monitor/system/config/backup?scope=global", token, ctx)
    except urllib.error.HTTPError:
        url = f"https://{host}/api/v2/monitor/system/config/backup"
        req = urllib.request.Request(url, data=json.dumps({"destination": "file", "scope": "global"}).encode(),
                                     method="POST", headers={"Authorization": f"Bearer {token}",
                                                             "Content-Type": "application/json"})
        with urllib.request.urlopen(req, context=ctx, timeout=120) as r:
            return r.read()


def upload(server, files, fields):
    boundary = uuid.uuid4().hex
    body = b""
    for k, v in fields.items():
        body += (f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n").encode()
    for k, (name, data) in files.items():
        body += (f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"; filename=\"{name}\"\r\n"
                 "Content-Type: application/octet-stream\r\n\r\n").encode() + data + b"\r\n"
    body += f"--{boundary}--\r\n".encode()
    req = urllib.request.Request(server.rstrip("/") + "/api/upload", data=body, method="POST", headers={
        "Content-Type": f"multipart/form-data; boundary={boundary}", "User-Agent": "fwaudit-collect/1.0"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.loads(r.read().decode())


def main():
    ap = argparse.ArgumentParser(description="Hent FortiGate-config og hitcounts til fwaudit.")
    ap.add_argument("--host", required=True, help="FortiGate IP/navn, evt. med :port")
    ap.add_argument("--customer", default="", help="Kundenavn til rapporten")
    ap.add_argument("--consultant", default=os.environ.get("USER", ""), help="Dit navn til rapporten")
    ap.add_argument("--server", default=DEFAULT_SERVER, help="fwaudit-adresse")
    ap.add_argument("--save-only", action="store_true", help="Gem filer lokalt i stedet for upload")
    ap.add_argument("--insecure", action="store_true", help="Acceptér selvsigneret certifikat på FortiGate")
    ap.add_argument("--cafile", help="CA-fil til FortiGate-certifikatet")
    a = ap.parse_args()

    token = os.environ.get("FGT_TOKEN") or getpass.getpass("FortiGate API-token: ")
    ctx = ssl.create_default_context(cafile=a.cafile)
    if a.insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    print(f"Henter config fra {a.host} ...")
    conf = backup(a.host, token, ctx)
    if not conf.lstrip().startswith((b"#config-version", b"config ")):
        sys.exit("Svaret ligner ikke en FortiGate-config. Tjek API-profilen (sysgrp read).")
    print("Henter hitcounts ...")
    try:
        hits = fgt_get(a.host, "/api/v2/monitor/firewall/policy?global=1", token, ctx)
    except SystemExit as e:
        print(f"  Advarsel: {e}. Fortsætter uden hitcounts.")
        hits = None
    del token

    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M")
    safe = a.host.replace(":", "_").replace("/", "_")
    if a.save_only:
        cf = f"{safe}-{stamp}.conf"
        open(cf, "wb").write(conf)
        print(f"Gemt: {cf}")
        if hits:
            hf = f"{safe}-{stamp}-hitcounts.json"
            open(hf, "wb").write(hits)
            print(f"Gemt: {hf}")
        print(f"Upload filerne på {a.server}")
        return
    files = {"config": (f"{safe}.conf", conf)}
    if hits:
        files["hits"] = (f"{safe}-hitcounts.json", hits)
    print(f"Sender til {a.server} ...")
    res = upload(a.server, files, {"customer": a.customer, "consultant": a.consultant})
    print("Rapport klar (gyldig i 60 minutter):")
    print("  " + a.server.rstrip("/") + res["url"])


if __name__ == "__main__":
    main()
