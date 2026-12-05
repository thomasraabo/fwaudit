"""All checks. Each check returns a list of Finding.

fix_mode:
  auto     - safe change, included in the change script by default
  optional - can be applied but needs judgement (e.g. may lock out an admin). Not selected by default
  manual   - guidance only (needs input such as IP ranges or a redesign). Written as comments in the script
"""
import hashlib
import re

from objects import Resolver
from fortiparse import quote

CATEGORIES = ["Rule base", "Administration", "VPN and remote access", "Logging and monitoring",
              "Security profiles", "System and firmware", "Objects and housekeeping"]


class Finding:
    def __init__(self, check, severity, category, title, what, why, fix, nis2, cis=None,
                 objects=None, cli="", fix_mode="manual", ctx=None, key=None):
        self.check = check
        self.severity = severity
        self.category = category
        self.title = title
        self.what = what
        self.why = why
        self.fix = fix
        self.nis2 = nis2
        self.cis = cis
        self.objects = objects or []
        self.cli = cli.strip("\n")
        self.fix_mode = fix_mode if cli else "manual"
        self.vdom = ctx.name if ctx and ctx.multi else None
        self.key = key or ""
        self.fp = hashlib.sha1(f"{check}|{self.vdom}|{self.key}".encode()).hexdigest()[:12]

    def to_dict(self):
        return {k: getattr(self, k) for k in ("check", "severity", "category", "title", "what", "why", "fix",
                                               "nis2", "cis", "objects", "cli", "fix_mode", "vdom", "fp")}


# ---------- helpers ----------

def q(v):
    return quote(v)


def wrap(ctx, body, scope="vdom"):
    """Wrap a CLI snippet in 'config global' or 'config vdom/edit X' on multi-VDOM devices."""
    body = body.strip("\n")
    if not ctx.multi:
        return body
    ind = "\n".join("    " + ln if ln else ln for ln in body.splitlines())
    if scope == "global":
        return f"config global\n{ind}\nend"
    return f"config vdom\n    edit {q(ctx.name)}\n" + "\n".join("    " + ln for ln in ind.splitlines()) + "\n    next\nend"


def edit_block(path, name, lines):
    body = "\n".join("        " + ln for ln in lines)
    return f"config {path}\n    edit {q(name)}\n{body}\n    next\nend"


def setting_block(path, lines):
    body = "\n".join("    " + ln for ln in lines)
    return f"config {path}\n{body}\nend"


def pol_label(p):
    name = p.get("name")
    return f"#{p.name}" + (f" «{name}»" if name else "")


def wan_interfaces(ctx):
    """Internet-facing interfaces: role wan, SD-WAN members and zones containing them."""
    wan = set()
    for e in ctx.glob.config("system interface").edits() if ctx.glob.config("system interface") else []:
        if e.get("role") == "wan" or e.get("mode") == "pppoe":
            wan.add(e.name)
    sd = ctx.cfg("system sdwan") or ctx.cfg("system virtual-wan-link")
    if sd and sd.get("status") == "enable":
        wan.add("virtual-wan-link")
        for m in sd.config("members").edits() if sd.config("members") else []:
            if m.get("interface"):
                wan.add(m.get("interface"))
        for z in sd.config("zone").edits() if sd.config("zone") else []:
            wan.add(z.name)
    for z in ctx.cfg_edits("system zone"):
        if set(z.getall("interface")) & wan:
            wan.add(z.name)
    return wan


def policies(ctx):
    b = ctx.cfg("firewall policy")
    return b.edits() if b else []


def is_accept(p):
    return p.get("action", "deny") == "accept"


def enabled(p):
    return p.get("status", "enable") != "disable"


def dstaddr(p):
    if p.get("internet-service") == "enable":
        return ["__isdb__"]
    return p.getall("dstaddr")


def svc(p):
    if p.get("internet-service") == "enable":
        return ["__isdb__"]
    return p.getall("service")


RISKY_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 135: "MS-RPC", 139: "NetBIOS", 161: "SNMP", 389: "LDAP",
               445: "SMB", 1433: "MS SQL", 1521: "Oracle", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
               5900: "VNC", 5985: "WinRM", 5986: "WinRM", 6379: "Redis", 9200: "Elasticsearch", 27017: "MongoDB"}

PROFILE_KEYS = ("av-profile", "ips-sensor", "webfilter-profile", "application-list", "dnsfilter-profile",
                "profile-group", "file-filter-profile", "emailfilter-profile")


# ---------- rule base ----------

def check_policies(ctx, R, wan):
    out = []
    pols = policies(ctx)
    any_any, broad_wan, svc_all, nolog, deny_nolog, disabled, nodoc, noutm, noips = ([] for _ in range(9))
    for p in pols:
        if not enabled(p):
            disabled.append(p)
            continue
        src_i, dst_i = set(p.getall("srcintf")), set(p.getall("dstintf"))
        from_wan = bool(src_i & wan) or "any" in src_i
        to_wan = bool(dst_i & wan) or "any" in dst_i
        if is_accept(p):
            src_all = R.address(p.getall("srcaddr")).all
            dst_all = R.address(dstaddr(p)).all
            s_all = R.service(svc(p)).all
            if src_all and dst_all and s_all:
                any_any.append((p, from_wan))
            elif from_wan and src_all and (dst_all or R.is_broad_address(dstaddr(p))):
                broad_wan.append(p)
            elif s_all:
                svc_all.append(p)
            lt = p.get("logtraffic", "utm")
            if lt == "disable":
                nolog.append(p)
            if to_wan and not from_wan and not any(p.has(k) for k in PROFILE_KEYS):
                noutm.append(p)
            if from_wan and not p.has("ips-sensor") and not p.has("profile-group"):
                noips.append(p)
        else:
            if p.get("logtraffic", "disable") == "disable":
                deny_nolog.append(p)
        if not p.get("name") and not p.get("comments"):
            nodoc.append(p)

    for p, fw in any_any:
        out.append(Finding(
            "FW-001", "critical" if fw else "high", "Rule base",
            f"Any-any policy allows everything: {pol_label(p)}",
            f"Policy {pol_label(p)} allows all traffic from {', '.join(p.getall('srcintf'))} to "
            f"{', '.join(p.getall('dstintf'))}: all sources, all destinations, all services.",
            "An any-any policy effectively removes the firewall between the two zones. An attacker who gets "
            "onto one machine can move freely onwards." + (" The policy comes from the internet side, so "
            "everything behind it is exposed." if fw else ""),
            "Find out which traffic is actually used (FortiAnalyzer/FortiView or policy hit counts), replace "
            "the policy with specific policies for the required sources, destinations and services, and let "
            "everything else hit the implicit deny.",
            ["a", "i"], "Firewall policies: avoid 'all' in source, destination and service",
            [pol_label(p)], f"# Manual: replace policy {p.name} with specific policies. Example:\n"
            + "# " + wrap(ctx, edit_block("firewall policy", p.name, [
                'set srcaddr "<source-net>"', 'set dstaddr "<destination>"', 'set service "<services>"'])
            ).replace("\n", "\n# "), "manual", ctx, p.name))
    for p in broad_wan:
        out.append(Finding(
            "FW-002", "high", "Rule base", f"Broad access from the internet: {pol_label(p)}",
            f"Policy {pol_label(p)} allows traffic from any source on the internet to a broad target "
            f"({', '.join(dstaddr(p))}) with {', '.join(svc(p))}.",
            "Anyone on the internet can reach the internal addresses the policy covers. This adds unnecessary "
            "attack surface.",
            "Restrict the destination to the specific servers (VIP) and services. Preferably restrict the "
            "source with geo-blocking or known partner IPs.", ["a", "i"], "Firewall policies: least privilege",
            [pol_label(p)], "", "manual", ctx, p.name))
    if svc_all:
        out.append(Finding(
            "FW-003", "medium", "Rule base", f"{len(svc_all)} policies allow all services (ALL)",
            "The policies allow every port and protocol between the given sources and destinations.",
            "This makes it easy for malware and attackers to use ports that are not needed, e.g. SMB and RDP "
            "for lateral movement.",
            "Replace 'ALL' with the services actually in use. Policy hit counts and FortiView show which.",
            ["a", "i"], "Firewall policies: avoid service ALL", [pol_label(p) for p in svc_all], "", "manual",
            ctx, ",".join(p.name for p in svc_all)))
    if nolog:
        cli = "\n".join(wrap(ctx, edit_block("firewall policy", p.name, ["set logtraffic all"])) for p in nolog)
        out.append(Finding(
            "FW-006", "high", "Logging and monitoring", f"{len(nolog)} accept policies do not log",
            "The policies have 'set logtraffic disable'. Traffic passing through leaves no trace.",
            "Without logs an incident can be neither detected, investigated nor reported. NIS2 requires an "
            "early warning of a significant incident within 24 hours and a notification within 72 hours.",
            "Enable logging of all sessions (logtraffic all) and send the logs to FortiAnalyzer or a SIEM.",
            ["b", "f"], "Logging: log all firewall policies", [pol_label(p) for p in nolog], cli, "auto", ctx,
            ",".join(p.name for p in nolog)))
    if deny_nolog:
        cli = "\n".join(wrap(ctx, edit_block("firewall policy", p.name, ["set logtraffic all"]))
                        for p in deny_nolog)
        out.append(Finding(
            "FW-007", "low", "Logging and monitoring", f"{len(deny_nolog)} deny policies do not log blocked attempts",
            "Policies with action deny do not log the traffic they stop.",
            "Blocked attempts are often the first sign of scanning or a compromised machine.",
            "Enable 'Log violation traffic' (logtraffic all) on deny policies.", ["b"],
            "Logging: log denied traffic", [pol_label(p) for p in deny_nolog], cli, "auto", ctx,
            ",".join(p.name for p in deny_nolog)))
    if noutm:
        out.append(Finding(
            "FW-008", "medium", "Security profiles", f"{len(noutm)} internet-bound policies without security profiles",
            "The policies allow traffic out to the internet without antivirus, IPS, web filter, DNS filter or "
            "application control.",
            "Users and servers can download malware and talk to known command-and-control servers without the "
            "firewall stepping in.",
            "Add at least IPS, antivirus, web filter and DNS filter, plus SSL inspection where possible. "
            "Requires valid FortiGuard licences.", ["e", "g"], "Security profiles on outbound traffic",
            [pol_label(p) for p in noutm],
            "# Example (profile names must exist on the device):\n" + "\n".join(
                "# " + wrap(ctx, edit_block("firewall policy", p.name, [
                    'set utm-status enable', 'set ips-sensor "default"', 'set av-profile "default"',
                    'set webfilter-profile "default"', 'set dnsfilter-profile "default"',
                    'set ssl-ssl-profile "certificate-inspection"'])).replace("\n", "\n# ") for p in noutm[:3]),
            "manual", ctx, ",".join(p.name for p in noutm)))
    if noips:
        out.append(Finding(
            "FW-009", "high", "Security profiles", f"{len(noips)} inbound policies from the internet without IPS",
            "Policies that allow traffic in from the internet have no IPS sensor.",
            "Published servers (VIP) are the most exposed systems. Without IPS, known vulnerabilities are not "
            "blocked until they are patched.",
            "Add an IPS sensor (e.g. 'protect_http_server' or 'default') to all inbound policies.",
            ["e"], "IPS on published services", [pol_label(p) for p in noips],
            "\n".join(wrap(ctx, edit_block("firewall policy", p.name, ["set utm-status enable",
                                                                       'set ips-sensor "default"'] + (
                [] if p.has("ssl-ssl-profile") else ['set ssl-ssl-profile "certificate-inspection"'])))
                      for p in noips), "optional", ctx, ",".join(p.name for p in noips)))
    if disabled:
        cli = wrap(ctx, "config firewall policy\n" + "\n".join(f"    delete {p.name}" for p in disabled) + "\nend")
        out.append(Finding(
            "FW-010", "low", "Objects and housekeeping", f"{len(disabled)} disabled policies",
            "Policies with status disable are still in the rule base.",
            "Old policies make the rule base harder to understand and can be enabled by mistake.",
            "Delete policies that will not be used again. Record the decision in your change log.",
            ["a", "i"], "Rule base housekeeping", [pol_label(p) for p in disabled], cli, "optional", ctx,
            ",".join(p.name for p in disabled)))
    if nodoc:
        out.append(Finding(
            "FW-011", "low", "Rule base", f"{len(nodoc)} policies without name or comment",
            "The policies have neither a name nor a comment.",
            "Without a purpose and an owner nobody can tell whether the policy is still needed. This makes "
            "rule reviews hard.",
            "Give each policy a name and a comment with purpose, owner and ticket/change number.",
            ["a", "i"], "Policy documentation", [pol_label(p) for p in nodoc], "", "manual", ctx,
            ",".join(p.name for p in nodoc)))
    out += check_shadow(ctx, R, pols)
    return out


def check_shadow(ctx, R, pols):
    """A policy is shadowed if an earlier active policy matches everything it matches."""
    out = []
    act = [p for p in pols if enabled(p)]
    sets = []
    for p in act:
        simple = (p.get("srcaddr-negate", "disable") == "disable" and p.get("dstaddr-negate", "disable") == "disable"
                  and p.get("service-negate", "disable") == "disable" and not p.has("groups") and not p.has("users")
                  and p.get("internet-service") != "enable" and p.get("internet-service-src") != "enable")
        sets.append((p, simple, R.interfaces(p.getall("srcintf")), R.interfaces(p.getall("dstintf")),
                     R.address(p.getall("srcaddr")), R.address(dstaddr(p)), R.service(svc(p)),
                     p.get("schedule", "always")))
    for j, (b, bs, bsi, bdi, bsa, bda, bsv, bsch) in enumerate(sets):
        if not bs:
            continue
        for a, as_, asi, adi, asa, ada, asv, asch in sets[:j]:
            if not as_ or asch != "always" and asch != bsch:
                continue
            if asi.covers(bsi) and adi.covers(bdi) and asa.covers(bsa) and ada.covers(bda) and asv.covers(bsv):
                same = a.get("action", "deny") == b.get("action", "deny")
                sev = "low" if same else "medium"
                text = ("The policy can be deleted without changing behaviour." if same else
                        f"The policy is never used. It would {b.get('action', 'deny')} the traffic, but "
                        f"{pol_label(a)} already {a.get('action', 'deny')}s it first. This is often a mistake.")
                out.append(Finding(
                    "FW-004", sev, "Rule base", f"Shadowed policy: {pol_label(b)} is never hit",
                    f"Policy {pol_label(b)} is fully covered by the earlier policy {pol_label(a)} (same or "
                    "broader interfaces, addresses and services). " + text,
                    "Shadowed policies give a false sense of security: you think access is controlled by one "
                    "policy, but a different one is matching.",
                    "Check the hit count on both policies. Delete the shadowed policy, or move it above the broad "
                    "policy if it was meant to apply.", ["a", "f"],
                    "Rule review: shadowed and redundant policies", [pol_label(b), f"shadowed by {pol_label(a)}"],
                    wrap(ctx, f"config firewall policy\n    delete {b.name}\nend") if same else
                    f"# Manual: move policy {b.name} above {a.name} if it is meant to apply:\n" +
                    "# " + wrap(ctx, f"config firewall policy\n    move {b.name} before {a.name}\nend")
                    .replace("\n", "\n# "), "optional" if same else "manual", ctx, f"{b.name}<{a.name}"))
                break
    return out


def check_vips(ctx, R, wan):
    out = []
    used_vips = {}
    for p in policies(ctx):
        if enabled(p) and is_accept(p):
            for d in p.getall("dstaddr"):
                used_vips.setdefault(d, []).append(p)
    for v in ctx.cfg_edits("firewall vip"):
        pols = used_vips.get(v.name, [])
        if not pols:
            continue
        if v.get("portforward", "disable") != "enable":
            open_ports = None
            for p in pols:
                ports = R.tcp_ports(svc(p))
                open_ports = ports if open_ports is None or ports is None else open_ports | ports
                if ports is None:
                    open_ports = None
                    break
            if open_ports is None:
                out.append(Finding(
                    "FW-012", "critical", "Rule base", f"VIP {v.name} exposes all ports",
                    f"VIP {v.name} ({v.get('extip')} → {' '.join(v.getall('mappedip'))}) does not use "
                    "port forwarding, and the policy allows service ALL. The server is fully open to the internet.",
                    "Every service on the server, including management and file sharing, can be reached from "
                    "the whole internet.",
                    "Enable port forwarding or restrict the service in the policy to the required ports (e.g. HTTPS).",
                    ["a", "i"], "Publishing: only required ports", [v.name] + [pol_label(p) for p in pols], "",
                    "manual", ctx, v.name))
                continue
            risky = sorted(p for p in open_ports if p in RISKY_PORTS)
        else:
            ext = v.get("extport", "")
            lo, _, hi = ext.partition("-")
            try:
                rng = range(int(lo), int(hi or lo) + 1)
            except ValueError:
                rng = range(0)
            risky = [p for p in rng if p in RISKY_PORTS]
        if risky:
            names = ", ".join(f"{RISKY_PORTS[p]} ({p})" for p in risky[:8])
            out.append(Finding(
                "FW-013", "high", "Rule base", f"VIP {v.name} exposes risky services: {names}",
                f"VIP {v.name} makes {names} reachable from the internet.",
                "These services are among the most attacked. RDP and SMB on the internet are a classic way in "
                "for ransomware.",
                "Close the ports from the outside. Use VPN with MFA or ZTNA for administration and remote access.",
                ["i", "j"], "Publishing: no management protocols on the internet",
                [v.name], "", "manual", ctx, v.name))
    if used_vips and not ctx.cfg_edits("firewall DoS-policy") and any(
            v.name in used_vips for v in ctx.cfg_edits("firewall vip")):
        out.append(Finding(
            "FW-014", "low", "Security profiles", "No DoS policy on the internet interface",
            "There are published servers (VIP) but no DoS policy.",
            "A DoS policy protects both the firewall and the servers against floods and scans.",
            "Create a DoS policy on the WAN interface with anomaly thresholds in 'monitor' first and 'block' "
            "once the levels are tuned.", ["c"], "DoS protection", [], "", "manual", ctx, "dos"))
    return out


# ---------- administration ----------

def check_admin(ctx, wan):
    out = []
    g = ctx.glob
    ifc = g.config("system interface")
    for e in ifc.edits() if ifc else []:
        acc = e.getall("allowaccess")
        if not acc:
            continue
        on_wan = e.name in wan
        weak = [a for a in acc if a in ("http", "telnet")]
        if weak:
            new = [a for a in acc if a not in ("http", "telnet")]
            out.append(Finding(
                "ADM-001", "critical" if on_wan else "high", "Administration",
                f"Unencrypted administration ({', '.join(weak)}) on {e.name}",
                f"Interface {e.name} allows {', '.join(weak)}" + (" and faces the internet." if on_wan else "."),
                "Usernames and passwords are sent in clear text and can be intercepted.",
                "Remove http and telnet. Use https and ssh.", ["h", "i"], "Administration: encrypted protocols only",
                [e.name], wrap(ctx, edit_block("system interface", e.name,
                                               ["set allowaccess " + " ".join(new) if new else "unset allowaccess"]),
                               "global"), "auto", ctx, e.name))
        mgmt = [a for a in acc if a in ("https", "ssh", "snmp", "http", "telnet", "radius-acct", "fabric")]
        if on_wan and mgmt:
            keep = [a for a in acc if a not in ("https", "ssh", "snmp", "http", "telnet", "radius-acct", "fabric")]
            out.append(Finding(
                "ADM-002", "high", "Administration", f"Administration open to the internet on {e.name}",
                f"WAN interface {e.name} allows {', '.join(mgmt)}.",
                "The FortiGate management interface has had several critical vulnerabilities that have been "
                "actively exploited. Management exposed to the internet is one of the most common ways in.",
                "Remove administration from WAN. Manage via VPN, a dedicated management network or "
                "FortiManager. If it is required, restrict it with trusted hosts and a local-in policy.",
                ["i", "e"], "Administration: not on WAN", [e.name],
                wrap(ctx, edit_block("system interface", e.name,
                                     ["set allowaccess " + " ".join(keep) if keep else "unset allowaccess"]),
                     "global"), "optional", ctx, e.name))
        if on_wan and "ping" in acc and not mgmt:
            pass
    adm = g.config("system admin")
    no_trust, no_mfa = [], []
    for a in adm.edits() if adm else []:
        trusted = [a.getall(f"trusthost{i}") for i in range(1, 11)]
        trusted = [t for t in trusted if t and " ".join(t) not in ("0.0.0.0 0.0.0.0", "0.0.0.0/0")]
        if not trusted:
            no_trust.append(a.name)
        if a.get("two-factor", "disable") == "disable" and a.get("remote-auth", "disable") != "enable":
            no_mfa.append(a.name)
    if no_trust:
        out.append(Finding(
            "ADM-003", "high", "Administration", f"{len(no_trust)} administrators without trusted hosts",
            "The administrator accounts can log in from any IP address.",
            "Trusted hosts limit where a login can be attempted from at all. This stops brute force and misuse "
            "of leaked passwords from outside.",
            "Set trusthost1-10 to the management network and VPN pool for each administrator.", ["i"],
            "Administration: trusted hosts", no_trust,
            "# Manual: insert your management network:\n# " + wrap(ctx, "\n".join(
                edit_block("system admin", n, ["set trusthost1 <mgmt-net> <mask>"]) for n in no_trust),
                "global").replace("\n", "\n# "), "manual", ctx, ",".join(no_trust)))
    if no_mfa:
        out.append(Finding(
            "ADM-004", "high", "Administration", f"{len(no_mfa)} administrators without MFA",
            "The administrators log in with a password only.",
            "NIS2 explicitly mentions multi-factor authentication. Otherwise a leaked password gives full "
            "control of the firewall.",
            "Enable FortiToken (or at least email/SMS), or use remote-auth via RADIUS/SAML with MFA.",
            ["j", "i"], "Administration: MFA", no_mfa,
            "# Requires a FortiToken assigned per user:\n# " + wrap(ctx, "\n".join(
                edit_block("system admin", n, ["set two-factor fortitoken", 'set fortitoken "<serial-number>"'])
                for n in no_mfa), "global").replace("\n", "\n# "), "manual", ctx, ",".join(no_mfa)))
    if adm and adm.edit("admin"):
        out.append(Finding(
            "ADM-005", "medium", "Administration", "The default account 'admin' exists",
            "An administrator is still called 'admin'.",
            "Attackers always try 'admin' first. A known username halves the work of a brute-force attack.",
            "Create personal administrator accounts, and delete or rename 'admin'. Personal accounts also give "
            "traceability in the logs.", ["i"], "Administration: no default account", ["admin"], "", "manual", ctx,
            "admin"))

    gl = g.config("system global")
    if gl is not None:
        fixes = []

        def gfind(cid, sev, title, what, why, fix, nis2, cis, line, mode="auto"):
            fixes.append(Finding(cid, sev, "Administration", title, what, why, fix, nis2, cis, ["system global"],
                                 wrap(ctx, setting_block("system global", [line]), "global"), mode, ctx, cid))

        to = int(gl.get("admintimeout", "5") or 5)
        if to > 15:
            gfind("ADM-006", "medium", f"Admin sessions only time out after {to} minutes",
                  f"admintimeout is {to} minutes.", "A forgotten open session can be misused by others.",
                  "Set the timeout to 5-10 minutes.", ["i"], "Administration: idle timeout", "set admintimeout 10")
        if gl.get("strong-crypto", "enable") == "disable":
            gfind("ADM-007", "high", "Strong cryptography is disabled",
                  "strong-crypto is disable, so weak ciphers and protocols are allowed for administration.",
                  "Weak ciphers can be broken or downgraded by an attacker.", "Enable strong-crypto.",
                  ["h"], "Cryptography: strong-crypto", "set strong-crypto enable")
        ssl = gl.getall("admin-https-ssl-versions")
        if any(v in ("tlsv1-0", "tlsv1-1") for v in ssl):
            gfind("ADM-008", "medium", "Outdated TLS allowed for administration",
                  f"admin-https-ssl-versions is {' '.join(ssl)}.",
                  "TLS 1.0 and 1.1 are outdated and have known weaknesses.", "Allow TLS 1.2 and 1.3 only.",
                  ["h"], "Cryptography: TLS 1.2+", "set admin-https-ssl-versions tlsv1-2 tlsv1-3")
        if gl.get("pre-login-banner", "disable") == "disable":
            gfind("ADM-009", "low", "No warning banner before login",
                  "pre-login-banner is not enabled.",
                  "A banner makes it clear that unauthorised access is prohibited. This strengthens any "
                  "later police report.", "Enable pre-login-banner and adjust the text.", ["g"],
                  "Administration: login banner", "set pre-login-banner enable")
        thr = int(gl.get("admin-lockout-threshold", "3") or 3)
        dur = int(gl.get("admin-lockout-duration", "60") or 60)
        if thr > 5 or dur < 60:
            fixes.append(Finding(
                "ADM-010", "low", "Administration", "Weak lockout after failed logins",
                f"Locks after {thr} attempts for {dur} seconds.", "Makes brute-forcing passwords easier.",
                "Lock after at most 3-5 attempts for at least 300 seconds.", ["i"], "Administration: lockout",
                ["system global"], wrap(ctx, setting_block("system global", [
                    "set admin-lockout-threshold 3", "set admin-lockout-duration 300"]), "global"), "auto", ctx,
                "lockout"))
        if gl.get("admin-maintainer", "enable") == "enable" and gl.has("admin-maintainer"):
            gfind("ADM-011", "low", "The maintainer account is active",
                  "admin-maintainer is enable. The account can reset the password with physical access.",
                  "Physical access to the console gives full control.", "Disable maintainer if the device is "
                  "not physically secured.", ["i"], "Physical security: maintainer account",
                  "set admin-maintainer disable", "optional")
        if gl.get("private-data-encryption", "disable") == "disable":
            gfind("ADM-012", "low", "Private data in the configuration is not additionally encrypted",
                  "private-data-encryption is not enabled.",
                  "Secrets in a config backup are encrypted with a shared, well-known key. If a backup leaks, "
                  "PSKs and passwords can be recovered.",
                  "Enable private-data-encryption with a device-specific key (store the key safely, otherwise "
                  "the backup cannot be restored on new hardware).", ["h"],
                  "Cryptography: protect secrets in backups", "set private-data-encryption enable", "manual")
        out += fixes

    pp = g.config("system password-policy")
    if pp is None or pp.get("status", "disable") == "disable":
        out.append(Finding(
            "ADM-013", "medium", "Administration", "No password policy for administrators",
            "system password-policy is not enabled.", "Administrators can choose short and weak passwords.",
            "Require at least 12 characters with upper case, lower case, digits and special characters.",
            ["i", "g"], "Administration: password policy",
            ["system password-policy"], wrap(ctx, setting_block("system password-policy", [
                "set status enable", "set apply-to admin-password", "set minimum-length 12",
                "set min-lower-case-letter 1", "set min-upper-case-letter 1", "set min-non-alphanumeric 1",
                "set min-number 1"]), "global"), "auto", ctx, "pwpolicy"))

    snmp = g.config("system snmp community")
    for c in snmp.edits() if snmp else []:
        if c.get("status", "enable") == "disable":
            continue
        nm = c.get("name", "")
        weak = nm.lower() in ("public", "private", "community", "snmp")
        out.append(Finding(
            "ADM-014", "high" if weak else "medium", "Administration",
            f"SNMP v1/v2c is enabled" + (f" with default community '{nm}'" if weak else ""),
            "SNMP v1/v2c uses a clear-text community string and has no real authentication.",
            "The community string can be intercepted, and SNMP can reveal the layout of the whole network.",
            "Use SNMPv3 with authPriv (SHA and AES), and restrict it to the monitoring server.", ["h", "i"],
            "SNMP: v3 with encryption only", [nm or c.name], wrap(ctx, setting_block("system snmp community", [
                f"delete {c.name}"]), "global"), "optional", ctx, c.name))
    su = g.config("system snmp user")
    for u in su.edits() if su else []:
        if u.get("security-level", "no-auth-no-priv") != "auth-priv":
            out.append(Finding(
                "ADM-015", "medium", "Administration", f"SNMPv3 user {u.name} without encryption",
                f"security-level is {u.get('security-level', 'no-auth-no-priv')}.",
                "Data is sent unencrypted.", "Set security-level auth-priv with SHA256 and AES256.", ["h"],
                "SNMP: authPriv", [u.name], "", "manual", ctx, u.name))

    ai = g.config("system auto-install")
    if ai is None or ai.get("auto-install-config", "enable") == "enable" or ai.get("auto-install-image", "enable") == "enable":
        out.append(Finding(
            "ADM-016", "low", "Administration", "USB auto-install is enabled",
            "The device loads config and firmware from a USB stick at reboot.",
            "With physical access someone can load a different configuration or firmware.",
            "Disable auto-install.", ["i"], "Physical security: USB auto-install", ["system auto-install"],
            wrap(ctx, setting_block("system auto-install", ["set auto-install-config disable",
                                                            "set auto-install-image disable"]), "global"),
            "auto", ctx, "autoinstall"))
    return out


# ---------- logging ----------

def check_logging(ctx):
    out = []
    g = ctx.glob

    def on(path):
        b = ctx.cfg(path)
        return b is not None and b.get("status", "disable") == "enable"

    faz = any(on(p) for p in ("log fortianalyzer setting", "log fortianalyzer2 setting",
                              "log fortianalyzer3 setting", "log fortianalyzer-cloud setting"))
    sys_ = [p for p in ("log syslogd setting", "log syslogd2 setting", "log syslogd3 setting",
                        "log syslogd4 setting") if on(p)]
    cloud = on("log fortiguard setting")
    if not (faz or sys_ or cloud):
        out.append(Finding(
            "LOG-001", "high", "Logging and monitoring", "No central logging",
            "Neither FortiAnalyzer, syslog nor FortiGuard Cloud logging is enabled. Logs are kept only "
            "locally on the device.",
            "Local logs are limited and are lost on failure or deletion. An attacker with admin access can "
            "erase the traces. Without central logs it is hard to meet the NIS2 requirements for incident "
            "handling and reporting.",
            "Send logs to FortiAnalyzer, FortiAnalyzer Cloud or a SIEM, and keep them for at least 12 months "
            "(check your own requirements).", ["b", "f"], "Logging: central logs", [],
            "# Manual: specify your FortiAnalyzer:\n# " + wrap(ctx, setting_block("log fortianalyzer setting", [
                "set status enable", "set server <faz-ip>", "set enc-algorithm high", "set upload-option realtime"]),
                "global").replace("\n", "\n# "), "manual", ctx, "central"))
    for p in sys_:
        b = ctx.cfg(p)
        if b.get("mode", "udp") == "udp" or b.get("enc-algorithm", "disable") == "disable":
            out.append(Finding(
                "LOG-002", "medium", "Logging and monitoring", f"Syslog is sent unencrypted ({p.split()[1]})",
                "Syslog is sent over UDP without encryption.",
                "Logs can be read or forged in transit, and UDP packets can be lost without anyone noticing.",
                "Use reliable (TCP) with TLS if the receiver supports it.", ["b", "h"], "Logging: secure transport",
                [p], wrap(ctx, setting_block(p, ["set mode reliable", "set enc-algorithm high"]), "global"),
                "optional", ctx, p))
    ls = ctx.cfg("log setting")
    if ls is None or ls.get("fwpolicy-implicit-log", "disable") == "disable":
        out.append(Finding(
            "LOG-003", "medium", "Logging and monitoring", "Implicit deny is not logged",
            "Traffic hitting the final hidden deny policy is not logged.",
            "You do not see scans and blocked attempts, which are early signs of an attack.",
            "Enable fwpolicy-implicit-log. Keep an eye on the log volume.", ["b"], "Logging: implicit deny",
            ["log setting"], wrap(ctx, setting_block("log setting", ["set fwpolicy-implicit-log enable"])),
            "auto", ctx, "implicit"))
    ntp = g.config("system ntp")
    if ntp is not None and ntp.get("ntpsync", "enable") == "disable":
        out.append(Finding(
            "LOG-004", "medium", "Logging and monitoring", "Time synchronisation (NTP) is disabled",
            "ntpsync is disable.", "Wrong timestamps make it hard to correlate logs during an incident.",
            "Enable NTP towards FortiGuard or your own NTP servers.", ["b"], "Logging: NTP", ["system ntp"],
            wrap(ctx, setting_block("system ntp", ["set ntpsync enable"]), "global"), "auto", ctx, "ntp"))
    return out


# ---------- VPN ----------

WEAK_ENC = {"des": "high", "3des": "medium", "null": "critical"}
WEAK_HASH = {"md5": "high", "sha1": "medium"}


def _weak_props(props):
    worst, bad = None, []
    order = ["critical", "high", "medium"]
    for pr in props:
        enc, _, h = pr.partition("-")
        for part, table in ((enc, WEAK_ENC), (h, WEAK_HASH)):
            if part in table:
                bad.append(pr)
                s = table[part]
                if worst is None or order.index(s) < order.index(worst):
                    worst = s
    return worst, sorted(set(bad))


def check_vpn(ctx):
    out = []
    p1 = ctx.cfg_edits("vpn ipsec phase1-interface") + ctx.cfg_edits("vpn ipsec phase1")
    p1_path = {e.name: ("vpn ipsec phase1-interface" if e in ctx.cfg_edits("vpn ipsec phase1-interface")
                        else "vpn ipsec phase1") for e in p1}
    for e in p1:
        props = e.getall("proposal")
        worst, bad = _weak_props(props)
        dh = e.getall("dhgrp")
        weak_dh = [d for d in dh if d in ("1", "2", "5")]
        lines = []
        if bad:
            good = [p for p in props if p not in bad] or ["aes256-sha256"]
            lines.append("set proposal " + " ".join(good))
        if weak_dh:
            lines.append("set dhgrp " + (" ".join(d for d in dh if d not in weak_dh) or "20 21"))
        if bad or weak_dh:
            sev = worst or "high"
            if weak_dh and sev == "medium":
                sev = "high"
            out.append(Finding(
                "VPN-001", sev, "VPN and remote access", f"Weak encryption in IPsec tunnel {e.name}",
                "The tunnel allows " + ", ".join(bad + [f"DH group {d}" for d in weak_dh]) + ".",
                "Weak algorithms can be broken or downgraded. This can expose the traffic in the tunnel.",
                "Use AES-GCM or AES256 with SHA256 or better, and DH group 19, 20 or 21. The peer must be "
                "changed at the same time, otherwise the tunnel goes down.", ["h"], "VPN: strong IKE algorithms",
                [e.name], wrap(ctx, edit_block(p1_path[e.name], e.name, lines)), "optional", ctx, e.name))
        if e.get("ike-version", "1") == "1":
            aggressive = e.get("mode", "main") == "aggressive"
            out.append(Finding(
                "VPN-002", "high" if aggressive else "medium", "VPN and remote access",
                f"IPsec tunnel {e.name} uses IKEv1" + (" in aggressive mode" if aggressive else ""),
                "The tunnel uses IKEv1" + (" with aggressive mode, where the PSK hash is sent unencrypted."
                                           if aggressive else "."),
                "IKEv1 is outdated. Aggressive mode makes it possible to crack the pre-shared key offline.",
                "Switch to IKEv2 together with the peer.", ["h"], "VPN: IKEv2", [e.name],
                wrap(ctx, edit_block(p1_path[e.name], e.name, ["set ike-version 2"])), "optional", ctx, e.name))
        if e.get("type", "static") == "dynamic" and e.get("authmethod", "psk") == "psk":
            out.append(Finding(
                "VPN-003", "medium", "VPN and remote access", f"Dial-up VPN {e.name} uses a pre-shared key (PSK)",
                "Remote users are authenticated with a shared key.",
                "A single leaked client config reveals the key for everyone.",
                "Use certificates or EAP with user authentication and MFA.", ["j", "h"], "VPN: user authentication",
                [e.name], "", "manual", ctx, e.name))
        if e.get("dpd", "on-demand") == "disable":
            out.append(Finding(
                "VPN-004", "low", "VPN and remote access", f"Dead peer detection is disabled on {e.name}",
                "dpd is disable.", "Peer failures are detected late, and failover works poorly.",
                "Enable DPD (on-idle).", ["c"], "VPN: DPD", [e.name],
                wrap(ctx, edit_block(p1_path[e.name], e.name, ["set dpd on-idle"])), "auto", ctx, e.name))
    p2s = ctx.cfg_edits("vpn ipsec phase2-interface") + ctx.cfg_edits("vpn ipsec phase2")
    for e in p2s:
        path = "vpn ipsec phase2-interface" if e in ctx.cfg_edits("vpn ipsec phase2-interface") else "vpn ipsec phase2"
        worst, bad = _weak_props(e.getall("proposal"))
        lines = []
        if bad:
            lines.append("set proposal " + (" ".join(p for p in e.getall("proposal") if p not in bad)
                                            or "aes256-sha256"))
        if e.get("pfs", "enable") == "disable":
            lines += ["set pfs enable", "set dhgrp 20"]
        if lines:
            out.append(Finding(
                "VPN-005", worst or "medium", "VPN and remote access", f"Weak phase 2 in {e.name}",
                ("Weak algorithms: " + ", ".join(bad) + ". " if bad else "") +
                ("Perfect Forward Secrecy is disabled." if e.get("pfs", "enable") == "disable" else ""),
                "Without PFS a compromised key can expose past traffic.",
                "Use strong algorithms and enable PFS. The peer must be changed at the same time.", ["h"],
                "VPN: phase 2 and PFS", [e.name], wrap(ctx, edit_block(path, e.name, lines)), "optional", ctx, e.name))

    ssl = ctx.cfg("vpn ssl settings")
    ssl_on = False
    if ssl is not None and ssl.has("source-interface"):
        ssl_on = True
    if any("ssl.root" in p.getall("srcintf") or any(i.startswith("ssl.") for i in p.getall("srcintf"))
           for p in policies(ctx) if enabled(p)):
        ssl_on = True
    if ssl_on:
        out.append(Finding(
            "VPN-006", "high", "VPN and remote access", "SSL VPN is in use",
            "SSL VPN is configured and has active policies.",
            "SSL VPN on FortiGate has had a long series of critical vulnerabilities that have been exploited "
            "at scale. Fortinet has removed SSL VPN tunnel mode in newer FortiOS versions and recommends "
            "IPsec VPN or ZTNA.",
            "Plan a migration to IPsec dial-up (IKEv2) with MFA or to ZTNA. Until then: keep firmware up to "
            "date, require MFA and restrict access with geo-blocking.", ["e", "j"], "Remote access: IPsec/ZTNA",
            [], "", "manual", ctx, "sslvpn"))
        mv = ssl.get("ssl-min-proto-ver", "tls1-2") if ssl is not None else "tls1-2"
        if mv in ("tls1-0", "tls1-1"):
            out.append(Finding(
                "VPN-007", "high", "VPN and remote access", f"SSL VPN allows {mv}",
                f"ssl-min-proto-ver is {mv}.", "Outdated TLS versions can be downgraded and broken.",
                "Require TLS 1.2 or later.", ["h"], "Remote access: TLS 1.2+", ["vpn ssl settings"],
                wrap(ctx, setting_block("vpn ssl settings", ["set ssl-min-proto-ver tls1-2"])), "auto", ctx, "sslmin"))
    users = [u for u in ctx.cfg_edits("user local") if u.get("type", "password") == "password"
             and u.get("status", "enable") != "disable" and u.get("two-factor", "disable") == "disable"]
    if users:
        out.append(Finding(
            "VPN-008", "high" if ssl_on else "medium", "VPN and remote access",
            f"{len(users)} local users without MFA",
            "Local users (typically VPN users) log in with a password only.",
            "Stolen passwords are the most common way in through VPN. NIS2 requires MFA where appropriate.",
            "Assign FortiToken or use SAML/RADIUS with MFA. Remove local users that are not in use.",
            ["j", "i"], "Remote access: MFA", [u.name for u in users], "", "manual", ctx,
            ",".join(u.name for u in users)))
    return out


# ---------- system and firmware ----------

def check_system(ctx, info):
    out = []
    v = info.get("version")
    if v:
        major = tuple(int(x) for x in v.split("."))
        if major < (7, 0, 0):
            sev, txt = "high", "The version is very old and is probably outside Fortinet support."
        elif major < (7, 4, 0):
            sev, txt = "medium", "The version is older. Check the support status and whether there are known vulnerabilities."
        else:
            sev, txt = "info", "Check that it is the latest patch in the release train."
        out.append(Finding(
            "SYS-001", sev, "System and firmware", f"FortiOS {v} (build {info.get('build')})",
            f"The configuration is from FortiOS {v} on {info.get('model') or 'an unknown model'}. {txt}",
            "Fortinet firewalls are a popular target, and several vulnerabilities have been exploited within "
            "days of disclosure.",
            "Compare the version with Fortinet PSIRT (fortiguard.com/psirt) and Fortinet's recommended "
            "upgrade path. Plan fixed patch windows.", ["e"], "Firmware: up to date and supported",
            [f"{info.get('model')} {v}"], "", "manual", ctx, "fw"))
    au = ctx.glob.config("system autoupdate schedule")
    if au is not None and au.get("status", "enable") == "disable":
        out.append(Finding(
            "SYS-002", "medium", "System and firmware", "Automatic signature updates are disabled",
            "FortiGuard updates do not run automatically.", "IPS, AV and web filter signatures become outdated.",
            "Enable automatic updates.", ["e"], "Signatures: automatic updates",
            ["system autoupdate schedule"], wrap(ctx, setting_block("system autoupdate schedule", [
                "set status enable", "set frequency automatic"]), "global"), "auto", ctx, "autoupdate"))
    ha = ctx.glob.config("system ha")
    if ha is None or ha.get("mode", "standalone") == "standalone":
        out.append(Finding(
            "SYS-003", "info", "System and firmware", "No HA cluster",
            "The device runs on its own (standalone).",
            "If the device fails, connectivity is lost until it is replaced. That can be acceptable but should "
            "be a conscious decision in your continuity plan.",
            "Consider HA (active-passive) for critical sites, and make sure there is a config backup and a "
            "spare-parts plan.", ["c"], "Business continuity", [], "", "manual", ctx, "ha"))
    return out


# ---------- unused objects ----------

DEFAULT_OBJECTS = {
    "all", "none", "FIREWALL_AUTH_PORTAL_ADDRESS", "FABRIC_DEVICE", "SSLVPN_TUNNEL_ADDR1", "SSLVPN_TUNNEL_IPv6_ADDR1",
    "login.microsoftonline.com", "login.microsoft.com", "login.windows.net", "gmail.com", "wildcard.google.com",
    "wildcard.dropbox.com", "EMS_ALL_UNKNOWN_CLIENTS", "EMS_ALL_UNMANAGEABLE_CLIENTS", "G Suite", "Microsoft Office 365",
    "always", "default-darrp-optimize", "ALL", "ALL_TCP", "ALL_UDP", "ALL_ICMP", "ALL_ICMP6", "GRE", "AH", "ESP",
    "AOL", "BGP", "DHCP", "DNS", "FINGER", "FTP", "FTP_GET", "FTP_PUT", "GOPHER", "H323", "HTTP", "HTTPS", "IKE",
    "IMAP", "IMAPS", "Internet-Locator-Service", "IRC", "L2TP", "LDAP", "NetMeeting", "NFS", "NNTP", "NTP", "OSPF",
    "PC-Anywhere", "PING", "TIMESTAMP", "INFO_REQUEST", "INFO_ADDRESS", "ONC-RPC", "DCE-RPC", "POP3", "POP3S", "PPTP",
    "QUAKE", "RAUDIO", "REXEC", "RIP", "RLOGIN", "RSH", "SCCP", "SIP", "SIP-MSNmessenger", "SAMBA", "SMTP", "SMTPS",
    "SNMP", "SSH", "SYSLOG", "TALK", "TELNET", "TFTP", "MGCP", "UUCP", "VDOLIVE", "WAIS", "WINFRAME", "X-WINDOWS",
    "PING6", "MS-SQL", "MYSQL", "RDP", "VNC", "DHCP6", "SQUID", "SOCKS", "WINS", "RADIUS", "RADIUS-OLD",
    "CVSPSERVER", "AFS3", "TRACEROUTE", "RTSP", "MMS", "KERBEROS", "LDAP_UDP", "SMB", "NONE", "webproxy",
    "Email Access", "Web Access", "File Access", "Authentication", "Remote Access", "Tunneling", "VoIP, Messaging & Other Applications",
    "Network Services", "Windows AD", "Exchange Server", "Web Proxy",
}

OBJ_PATHS = [("firewall address", "addresses"), ("firewall addrgrp", "address groups"),
             ("firewall service custom", "services"), ("firewall service group", "service groups"),
             ("firewall vip", "VIPs"), ("firewall vipgrp", "VIP groups"), ("firewall ippool", "IP pools"),
             ("firewall schedule recurring", "schedules"), ("firewall schedule onetime", "schedules")]


def check_unused(ctx, all_contexts):
    out = []
    defined = {}
    for path, label in OBJ_PATHS:
        b = ctx.cfg(path)
        for e in b.edits() if b else []:
            if e.name in DEFAULT_OBJECTS or e.get("type") == "interface-subnet" and e.get("fabric-object") == "enable":
                continue
            defined[(path, e.name)] = e
    if not defined:
        return out
    # count references: every set value outside the object's own definition
    refs = {}
    roots = {id(ctx.vdom): ctx.vdom, id(ctx.glob): ctx.glob}
    for r in roots.values():
        for it in r.walk():
            if hasattr(it, "cmd") and it.cmd == "set":
                for v in it.values:
                    refs.setdefault(v, []).append(it)
    owner = {}
    for (path, name), e in defined.items():
        for it in e.walk():
            owner[id(it)] = name
    unused = {}
    for (path, name), e in defined.items():
        users = [st for st in refs.get(name, []) if owner.get(id(st)) != name]
        if not users:
            unused.setdefault(path, []).append(name)
    total = sum(len(v) for v in unused.values())
    if not total:
        return out
    lines = []
    for path, names in unused.items():
        lines.append(f"config {path}\n" + "\n".join(f"    delete {q(n)}" for n in names) + "\nend")
    # groups first, otherwise their members cannot be deleted
    lines.sort(key=lambda s: 0 if "grp" in s.split("\n")[0] or "group" in s.split("\n")[0] else 1)
    objs = [f"{n} ({dict(OBJ_PATHS)[p]})" for p, ns in unused.items() for n in ns]
    out.append(Finding(
        "OBJ-001", "low", "Objects and housekeeping", f"{total} unused objects",
        "The objects are not used in any policy, group or other configuration.",
        "Unused objects make the configuration harder to review and increase the risk of mistakes when they "
        "are later reused for something else.",
        "Delete them. FortiOS itself refuses to delete an object that is still in use. Run the script again "
        "if groups have to be deleted before their members.", ["i"], "Housekeeping: unused objects", objs,
        wrap(ctx, "\n".join(lines)), "optional", ctx, "unused"))
    # duplicate addresses
    seen = {}
    for e in ctx.cfg_edits("firewall address"):
        sig = (e.get("type", "ipmask"), " ".join(e.getall("subnet")), e.get("start-ip"), e.get("end-ip"),
               e.get("fqdn"), e.get("country"))
        if sig != ("ipmask", "", None, None, None, None):
            seen.setdefault(sig, []).append(e.name)
    dups = [names for names in seen.values() if len(names) > 1]
    if dups:
        out.append(Finding(
            "OBJ-002", "low", "Objects and housekeeping", f"{len(dups)} sets of duplicate address objects",
            "Several objects point to exactly the same address.",
            "Duplicates make it unclear which object to use, and rule reviews become harder.",
            "Consolidate into one object per address and update the policies.", ["i"], "Housekeeping: duplicates",
            [" = ".join(d) for d in dups], "", "manual", ctx, "dups"))
    return out


def run_all(root, header_info_):
    from fortiparse import contexts
    ctxs = contexts(root)
    findings = []
    done_global = False
    for ctx in ctxs:
        R = Resolver(ctx)
        wan = wan_interfaces(ctx)
        findings += check_policies(ctx, R, wan)
        findings += check_vips(ctx, R, wan)
        findings += check_vpn(ctx)
        findings += check_unused(ctx, ctxs)
        if not ctx.multi:
            findings += check_logging(ctx)
        if not done_global:
            findings += check_admin(ctx, wan_all(ctxs))
            findings += check_system(ctx, header_info_)
            if ctx.multi:
                findings += check_logging(ctx)
            done_global = True
    return ctxs, findings


def wan_all(ctxs):
    s = set()
    for c in ctxs:
        s |= wan_interfaces(c)
    return s
