"""Branding. Logos are embedded as data URIs so the exported report is one self-contained file."""
import base64
import os

_STATIC = os.path.join(os.path.dirname(__file__), "static")


def _uri(name):
    with open(os.path.join(_STATIC, name), "rb") as f:
        return "data:image/png;base64," + base64.b64encode(f.read()).decode()


BRAND = {
    "name": "NetNordic",
    "company": "NetNordic Denmark A/S",
    "legal": "NetNordic Denmark A/S · Tobaksvejen 2 A, 2860 Søborg, Denmark · CVR 33636431",
    "web": "netnordic.com",
    "logo_white": _uri("netnordic-logo-white.png"),
    "logo_navy": _uri("netnordic-logo-navy.png"),
}
