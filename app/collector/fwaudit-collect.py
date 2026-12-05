#!/usr/bin/env python3
"""fwaudit collector: fetches config and hit counts from a FortiGate via the REST API and sends them to fwaudit.

Run it on the consultant's own laptop while on the customer's network/VPN. The API token never leaves the
laptop: only the config (with secrets encrypted as on the device) and the hit counts are sent on.

Usage:
  python3 fwaudit-collect.py --host 10.0.0.1 --customer "Customer Ltd"
  python3 fwaudit-collect.py --host 10.0.0.1 --save-only          # save files locally, upload yourself
  python3 fwaudit-collect.py --host fgt.customer.local:8443 --insecure  # self-signed certificate

Token: read from the environment variable FGT_TOKEN or prompted for (not shown on screen).
Create a REST API admin with a read-only profile (see README) and trusted host = your IP.
Python 3.8+ standard library only, nothing to install. Windows and macOS users can use the
PowerShell (.ps1) or shell (.command) collector instead, which need no Python at all.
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
            sys.exit("The FortiGate rejected the token (401). Check the token and the trusted host on the API admin.")
        if e.code == 403:
            sys.exit(f"The FortiGate denied access (403) to {path}. The API profile is missing read permission.")
        if e.code == 405:
            raise
        sys.exit(f"The FortiGate answered {e.code} on {path}.")
    except urllib.error.URLError as e:
        if isinstance(getattr(e, "reason", None), ssl.SSLCertVerificationError):
            sys.exit("The certificate could not be verified. Use --insecure for a self-signed certificate, "
                     "or --cafile.")
        sys.exit(f"Could not connect to {host}: {e.reason}")


def backup(host, token, ctx):
    # FortiOS 7.6+ uses POST with JSON; older versions use GET with query parameters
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
    ap = argparse.ArgumentParser(description="Fetch FortiGate config and hit counts for fwaudit.")
    ap.add_argument("--host", required=True, help="FortiGate IP/name, optionally with :port")
    ap.add_argument("--customer", default="", help="Customer name for the report")
    ap.add_argument("--consultant", default=os.environ.get("USER", ""), help="Your name for the report")
    ap.add_argument("--server", default=DEFAULT_SERVER, help="fwaudit address")
    ap.add_argument("--save-only", action="store_true", help="Save files locally instead of uploading")
    ap.add_argument("--insecure", action="store_true", help="Accept a self-signed certificate on the FortiGate")
    ap.add_argument("--cafile", help="CA file for the FortiGate certificate")
    a = ap.parse_args()

    token = os.environ.get("FGT_TOKEN") or getpass.getpass("FortiGate API-token: ")
    ctx = ssl.create_default_context(cafile=a.cafile)
    if a.insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    print(f"Fetching config from {a.host} ...")
    conf = backup(a.host, token, ctx)
    if not conf.lstrip().startswith((b"#config-version", b"config ")):
        sys.exit("The answer does not look like a FortiGate config. Check the API profile (sysgrp read).")
    print("Fetching hit counts ...")
    try:
        hits = fgt_get(a.host, "/api/v2/monitor/firewall/policy?global=1", token, ctx)
    except SystemExit as e:
        print(f"  Warning: {e}. Continuing without hit counts.")
        hits = None
    del token

    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M")
    safe = a.host.replace(":", "_").replace("/", "_")
    if a.save_only:
        cf = f"{safe}-{stamp}.conf"
        open(cf, "wb").write(conf)
        print(f"Saved: {cf}")
        if hits:
            hf = f"{safe}-{stamp}-hitcounts.json"
            open(hf, "wb").write(hits)
            print(f"Saved: {hf}")
        print(f"Upload the files at {a.server}")
        return
    files = {"config": (f"{safe}.conf", conf)}
    if hits:
        files["hits"] = (f"{safe}-hitcounts.json", hits)
    print(f"Sending to {a.server} ...")
    res = upload(a.server, files, {"customer": a.customer, "consultant": a.consultant})
    print("Report ready (valid for 60 minutes):")
    print("  " + a.server.rstrip("/") + res["url"])


if __name__ == "__main__":
    main()
