"""Opløsning af adresse-, service- og interface-objekter til mængder, så regler kan sammenlignes."""
import ipaddress

FULL = (0, 2**32 - 1)


def _ip(s):
    return int(ipaddress.IPv4Address(s))


def _merge(iv):
    iv = sorted(iv)
    out = []
    for lo, hi in iv:
        if out and lo <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], hi))
        else:
            out.append((lo, hi))
    return out


def _covers(outer, inner):
    """Er alle intervaller i inner dækket af outer (begge sammenflettede)?"""
    for lo, hi in inner:
        if not any(a <= lo and hi <= b for a, b in outer):
            return False
    return True


class Set_:
    """En mængde af ranges (IP eller porte) plus navne, vi ikke kan regne på (fqdn, geo, ...)."""
    __slots__ = ("all", "ranges", "tokens")

    def __init__(self, all_=False, ranges=None, tokens=None):
        self.all = all_
        self.ranges = _merge(ranges or [])
        self.tokens = set(tokens or [])

    def union(self, other):
        return Set_(self.all or other.all, self.ranges + other.ranges, self.tokens | other.tokens)

    def covers(self, other):
        if self.all:
            return True
        if other.all:
            return False
        return other.tokens <= self.tokens and _covers(self.ranges, other.ranges)


class Resolver:
    def __init__(self, ctx):
        self.addr = {e.name: e for e in ctx.cfg_edits("firewall address")}
        self.addrgrp = {e.name: e for e in ctx.cfg_edits("firewall addrgrp")}
        self.vip = {e.name: e for e in ctx.cfg_edits("firewall vip")}
        self.vipgrp = {e.name: e for e in ctx.cfg_edits("firewall vipgrp")}
        self.svc = {e.name: e for e in ctx.cfg_edits("firewall service custom")}
        self.svcgrp = {e.name: e for e in ctx.cfg_edits("firewall service group")}
        zones = {e.name: e.getall("interface") for e in ctx.cfg_edits("system zone")}
        self.zones = zones
        self._cache = {}

    # ---- adresser ----
    def address(self, names, depth=0):
        s = Set_()
        for n in names:
            s = s.union(self._address1(n, depth))
        return s

    def _address1(self, name, depth):
        key = ("a", name)
        if key in self._cache:
            return self._cache[key]
        r = Set_(tokens=[name])
        if name == "all":
            r = Set_(True)
        elif name == "none":
            r = Set_()
        elif name in self.addr:
            r = self._addr_obj(self.addr[name])
        elif name in self.addrgrp and depth < 10:
            g = self.addrgrp[name]
            if g.get("exclude") == "enable":
                r = Set_(tokens=[name])
            else:
                r = self.address(g.getall("member"), depth + 1)
        elif name in self.vip:
            ext = self.vip[name].get("extip", "")
            r = Set_(tokens=[name])
            try:
                lo, _, hi = ext.partition("-")
                r = Set_(ranges=[(_ip(lo), _ip(hi or lo))], tokens=[name])
            except ValueError:
                pass
        self._cache[key] = r
        return r

    def _addr_obj(self, e):
        t = e.get("type", "ipmask")
        try:
            if t == "ipmask":
                v = e.getall("subnet") or ["0.0.0.0", "0.0.0.0"]
                net = ipaddress.IPv4Network(f"{v[0]}/{v[1]}" if len(v) > 1 else v[0], strict=False)
                if net.prefixlen == 0:
                    return Set_(True)
                return Set_(ranges=[(int(net.network_address), int(net.broadcast_address))])
            if t == "iprange":
                return Set_(ranges=[(_ip(e.get("start-ip")), _ip(e.get("end-ip")))])
        except (ValueError, TypeError):
            pass
        return Set_(tokens=[e.name])

    def is_broad_address(self, names):
        """'all' eller et net på /8 eller større."""
        s = self.address(names)
        if s.all:
            return True
        return any(hi - lo >= 2**24 - 1 for lo, hi in s.ranges)

    # ---- services ----
    def service(self, names, depth=0):
        s = Set_()
        for n in names:
            s = s.union(self._service1(n, depth))
        return s

    def _service1(self, name, depth):
        key = ("s", name)
        if key in self._cache:
            return self._cache[key]
        r = Set_(tokens=[name])
        if name == "ALL":
            r = Set_(True)
        elif name in self.svc:
            r = self._svc_obj(self.svc[name])
        elif name in self.svcgrp and depth < 10:
            r = self.service(self.svcgrp[name].getall("member"), depth + 1)
        self._cache[key] = r
        return r

    def _svc_obj(self, e):
        proto = e.get("protocol", "TCP/UDP/SCTP")
        if proto in ("IP",) and e.get("protocol-number", "0") == "0":
            return Set_(True)
        if proto != "TCP/UDP/SCTP" and proto != "TCP/UDP/UDP-Lite/SCTP":
            return Set_(tokens=[f"{proto}:{e.name}"])
        ranges = []
        for idx, key in enumerate(("tcp-portrange", "udp-portrange", "sctp-portrange")):
            base = idx * 65536
            for pr in e.getall(key):
                dst = pr.split(":")[0]
                lo, _, hi = dst.partition("-")
                try:
                    lo_i, hi_i = int(lo), int(hi or lo)
                except ValueError:
                    continue
                ranges.append((base + lo_i, base + hi_i))
        if not ranges:
            return Set_(tokens=[e.name])
        if _covers(_merge(ranges), [(0, 65535), (65536, 131071)]):
            return Set_(True)
        return Set_(ranges=ranges)

    def tcp_ports(self, names):
        """Destinationsporte (TCP+UDP) en service-liste åbner for. None betyder alle."""
        s = self.service(names)
        if s.all:
            return None
        ports = set()
        for lo, hi in s.ranges:
            for p in range(lo, min(hi, lo + 70000) + 1):
                ports.add(p % 65536)
        return ports

    # ---- interfaces ----
    def interfaces(self, names):
        if "any" in names:
            return Set_(True)
        out = set()
        for n in names:
            out.add(n)
            out.update(self.zones.get(n, []))
        return Set_(tokens=out)
