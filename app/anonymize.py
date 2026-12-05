"""Removes secrets and anonymises data before anything is shown or sent to an AI model."""
import ipaddress
import re

from fortiparse import Block, Stmt

SECRET_KEYS = re.compile(
    r"(passw|passwd|psksecret|secret|private-key|^key$|-key$|keyword|certificate|token|auth-pwd|priv-pwd|"
    r"community|ppk-secret|sso-password|server-key|ca-key|^cert$|^csr$|passphrase|hash|^key-[a-z]+$)", re.I)

_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def is_secret(key):
    return bool(key and SECRET_KEYS.search(key)) and key not in ("password-policy", "two-factor", "keylife",
                                                                  "keylifeseconds", "keylifekbs")


def mask_tree(root):
    """Changes the tree in place: secret values become ******."""
    from fortiparse import Token
    for it in root.walk():
        if isinstance(it, Stmt) and it.cmd == "set" and (is_secret(it.key) or any(
                t.val.startswith("ENC ") or "-----BEGIN" in t.val for t in it.args)):
            it.args = [Token("******")]


class IpMapper:
    """Consistent pseudonymisation: public addresses -> 203.0.113.x / 198.51.100.x (documentation ranges),
    private ones are kept (they say something about segmentation but nothing about the customer)."""

    def __init__(self):
        self.map = {}

    def ip(self, s):
        try:
            a = ipaddress.IPv4Address(s)
        except ValueError:
            return s
        if a.is_private or a.is_loopback or a.is_unspecified or a.is_multicast or a.is_link_local \
                or int(a) >= int(ipaddress.IPv4Address("255.0.0.0")):
            return s
        if s not in self.map:
            n = len(self.map)
            self.map[s] = f"203.0.113.{n % 250 + 1}" if n < 250 else f"198.51.100.{(n - 250) % 250 + 1}"
        return self.map[s]

    def text(self, s):
        return _IPV4.sub(lambda m: self.ip(m.group(0)), s)


DROP_KEYS = {"comments", "comment", "description", "alias", "hostname", "email", "email-to", "sms-phone",
             "contact-info", "location", "fqdn", "server", "login-banner", "banner", "url", "domain",
             "remote-gw-match", "peerid", "localid", "local-gw", "username", "admin-email"}
