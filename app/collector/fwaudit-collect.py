#!/usr/bin/env python3
"""fwaudit collector: fetches config and hit counts from a FortiGate via the REST API and sends them to fwaudit.

Run it on the consultant's own laptop while on the customer's network/VPN. Your login never leaves the
laptop: it is only sent to the FortiGate. Only the config (with secrets encrypted as on the device) and
the hit counts are sent to fwaudit.

Usage:
  python3 fwaudit-collect.py --host 10.0.0.1 --customer "Customer Ltd"
  python3 fwaudit-collect.py --host 10.0.0.1 --save-only          # save files locally, upload yourself
  python3 fwaudit-collect.py --host fgt.customer.local:8443 --insecure  # self-signed certificate
  python3 fwaudit-collect.py --host 10.0.0.1 --user admin         # log in with an admin account

Login: an admin username and password (like the web GUI; a read-only admin is enough, password from
FGT_PASSWORD or prompted for), or an API token (FGT_TOKEN or prompted for). Secrets are never shown.
The collector logs out of the FortiGate again when it is done.
Python 3.8+ standard library only, nothing to install. Windows and macOS users can use the
Windows (.cmd) or macOS (.command) collector instead, which need no Python at all.
"""
import argparse
import datetime
import getpass
import http.client
import http.cookiejar
import json
import os
import re
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid

DEFAULT_SERVER = "https://fwaudit.kloevevej46.dk"


def _port_open(host, port):
    try:
        socket.create_connection((host, port), timeout=3).close()
        return True
    except OSError:
        return False


def find_port(host):
    """Many FortiGates run the web GUI (and the REST API) on another port than 443 (admin-sport).
    If no port was given and 443 does not answer, find it: port 80 usually redirects to the right one."""
    if re.search(r":\d+$", host) or _port_open(host, 443):
        return host
    found = None
    try:
        c = http.client.HTTPConnection(host, 80, timeout=5)
        c.request("GET", "/")
        loc = c.getresponse().getheader("Location") or ""
        c.close()
        m = re.match(r"https://[^/:]+:(\d+)", loc)
        found = int(m.group(1)) if m else None
    except OSError:
        pass
    if not found:
        found = next((p for p in (8443, 4443, 10443) if _port_open(host, p)), None)
    if not found:
        sys.exit(f"Could not reach {host} on port 443, 8443, 4443 or 10443. Check that https is allowed on the "
                 f"interface you connect to (set allowaccess), or give the port: {host}:<port>")
    print(f"Port 443 does not answer. Using the web GUI port {found}.")
    return f"{host}:{found}"


class Fgt:
    """Talks to the FortiGate with an API token or a GUI-style admin login (session cookie + CSRF token)."""

    def __init__(self, host, ctx, token=None):
        self.host, self.ctx = host, ctx
        self.headers = {"Accept": "*/*"}
        if token:
            self.headers["Authorization"] = f"Bearer {token}"
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx),
                                                  urllib.request.HTTPCookieProcessor(self.jar))
        self.session = False

    def _post_login(self, path, body, ctype):
        """POST that also returns the body of 4xx answers."""
        req = urllib.request.Request(f"https://{self.host}{path}", data=body, method="POST",
                                     headers={"Content-Type": ctype})
        try:
            with self.opener.open(req, timeout=60) as r:
                return r.read().decode(errors="replace").strip()
        except urllib.error.HTTPError as e:
            return e.read().decode(errors="replace").strip()
        except urllib.error.URLError as e:
            self._conn_error(e)

    def login(self, user, password):
        """Same login as the web GUI. FortiOS 7.6 and later: POST /api/v2/authentication with JSON.
        Older versions: POST /logincheck with a form. Both give a session cookie and a CSRF token."""
        self.style = "new"

        def status(text):
            try:
                d = json.loads(text)
                return d.get("status_message"), d.get("error_message")
            except (ValueError, AttributeError):
                return None, None
        ans = self._post_login("/api/v2/authentication", json.dumps(
            {"username": user, "password": password, "ack_pre_disclaimer": True}).encode(), "application/json")
        msg, err = status(ans)
        if msg == "LOGIN_ACCEPT_POST_LOGIN_DISCLAIMER":
            msg, err = status(self._post_login("/api/v2/authentication", b'{"ack_post_disclaimer":true}',
                                               "application/json"))
        if not msg:  # no JSON answer: an older FortiOS without the new login API
            self.style = "old"
            ans = self._post_login("/logincheck", urllib.parse.urlencode(
                {"ajax": "1", "username": user, "secretkey": password}).encode(), "application/x-www-form-urlencoded")
            msg, err = {"1": ("LOGIN_SUCCESS", None), "2": ("LOGIN_FAILED", "LOCKED_OUT"),
                        "3": ("LOGIN_TFA", None)}.get(ans[:1], ("LOGIN_FAILED", None))
        if msg == "LOGIN_SUCCESS":
            csrf = next((c.value.strip('"') for c in self.jar
                         if c.name.startswith(("ccsrf_token", "ccsrftoken")) and c.value.strip('"')), None)
            if csrf:
                self.headers["X-CSRFTOKEN"] = csrf
            self.session = True
            return
        if msg == "LOGIN_TFA":
            sys.exit("This admin uses two-factor authentication. Run again and use an API token instead.")
        if msg == "LOGIN_CHANGE_PWD_NEEDED":
            sys.exit(f"The FortiGate wants a new password for {user}. Log in to the web GUI once and change it, "
                     "then run again.")
        if err == "LOCKED_OUT":
            sys.exit("The admin account is locked out after too many attempts. Wait and try again.")
        sys.exit("Login failed: wrong username or password, or this machine is not in the admin's trusted hosts. "
                 f"({msg}{' / ' + err if err else ''})")

    def logout(self):
        if self.session:
            path, method = (("/api/v2/authentication", "DELETE") if getattr(self, "style", "old") == "new"
                            else ("/logout", "POST"))
            try:
                self.opener.open(urllib.request.Request(f"https://{self.host}{path}", data=b"", method=method,
                                                        headers=self.headers), timeout=20).close()
            except (urllib.error.URLError, OSError):
                pass
            self.session = False

    def _conn_error(self, e):
        if isinstance(getattr(e, "reason", None), ssl.SSLCertVerificationError):
            sys.exit("The certificate could not be verified. Use --insecure for a self-signed certificate, "
                     "or --cafile.")
        sys.exit(f"Could not connect to {self.host}: {getattr(e, 'reason', e)}")

    def request(self, path, body=None, timeout=120):
        headers = dict(self.headers)
        if body is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(f"https://{self.host}{path}", headers=headers,
                                     data=json.dumps(body).encode() if body is not None else None,
                                     method="POST" if body is not None else "GET")
        try:
            with self.opener.open(req, timeout=timeout) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code == 401:
                sys.exit("The FortiGate did not accept the login session (401). Try an API token instead."
                         if self.session else
                         "The FortiGate rejected the token (401). Check the token and the trusted host on the API admin.")
            if e.code == 403:
                sys.exit(f"The FortiGate denied access (403) to {path}. The API profile is missing read permission.")
            if e.code in (404, 405):
                raise
            sys.exit(f"The FortiGate answered {e.code} on {path}.")
        except urllib.error.URLError as e:
            self._conn_error(e)

    def soft_json(self, path):
        """A monitor answer as parsed JSON, or None. Never stops the collector."""
        req = urllib.request.Request(f"https://{self.host}{path}", headers=dict(self.headers))
        try:
            with self.opener.open(req, timeout=60) as r:
                return json.loads(r.read().decode(errors="replace"))
        except (urllib.error.URLError, OSError, ValueError):
            return None

    def live(self):
        parts = {"wifi_managed_ap": self.soft_json("/api/v2/monitor/wifi/managed_ap"),
                 "wifi_client": self.soft_json("/api/v2/monitor/wifi/client"),
                 "wifi_rogue_ap": self.soft_json("/api/v2/monitor/wifi/rogue_ap"),
                 "switch_status": self.soft_json("/api/v2/monitor/switch-controller/managed-switch/status")
                 or self.soft_json("/api/v2/monitor/switch-controller/managed-switch")}
        if not any(v is not None for v in parts.values()):
            return None
        return json.dumps({"collector": "fwaudit-py", "collected": datetime.datetime.now().strftime("%Y-%m-%d %H:%M"),
                           **parts}).encode()

    def backup(self):
        # FortiOS 7.6+ uses POST with JSON; older versions use GET with query parameters
        try:
            return self.request("/api/v2/monitor/system/config/backup?scope=global")
        except urllib.error.HTTPError:
            try:
                return self.request("/api/v2/monitor/system/config/backup", {"destination": "file", "scope": "global"})
            except urllib.error.HTTPError as e:
                sys.exit(f"The FortiGate answered {e.code} when asked for the config backup.")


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
    ap.add_argument("--user", help="Log in with this admin account instead of an API token")
    a = ap.parse_args()

    ctx = ssl.create_default_context(cafile=a.cafile)
    if a.insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    a.host = find_port(a.host)
    token = os.environ.get("FGT_TOKEN")
    if a.user:
        fgt = Fgt(a.host, ctx)
        password = os.environ.get("FGT_PASSWORD") or getpass.getpass(f"Password for {a.user}: ")
        print(f"Logging in to {a.host} as {a.user} ...")
        fgt.login(a.user, password)
        del password
    else:
        fgt = Fgt(a.host, ctx, token or getpass.getpass("FortiGate API token: "))
    del token

    print(f"Fetching config from {a.host} ...")
    conf = fgt.backup()
    if not conf.lstrip().startswith((b"#config-version", b"config ")):
        sys.exit("The answer does not look like a FortiGate config. Check the API profile (sysgrp read).")
    print("Fetching hit counts ...")
    try:
        hits = fgt.request("/api/v2/monitor/firewall/policy?global=1")
    except (SystemExit, urllib.error.HTTPError) as e:
        print(f"  Warning: {e}. Continuing without hit counts.")
        hits = None
    # Live Wi-Fi and switch status (only what the monitor API offers; fwaudit drops client MACs, IPs and names)
    print("Fetching live Wi-Fi and switch status ...")
    live = fgt.live()
    if live is None:
        print("  No managed FortiAPs or FortiSwitches answered. Continuing without live data.")
    fgt.logout()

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
        if live:
            lf = f"{safe}-{stamp}-live.json"
            open(lf, "wb").write(live)
            print(f"Saved: {lf}")
        print(f"Upload the files at {a.server}")
        return
    files = {"config": (f"{safe}.conf", conf)}
    if hits:
        files["hits"] = (f"{safe}-hitcounts.json", hits)
    if live:
        files["runtime"] = (f"{safe}-live.json", live)
    print(f"Sending to {a.server} ...")
    res = upload(a.server, files, {"customer": a.customer, "consultant": a.consultant})
    print("Report ready (valid for 60 minutes):")
    print("  " + a.server.rstrip("/") + res["url"])


if __name__ == "__main__":
    main()
