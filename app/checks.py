"""Alle kontroller. Hver kontrol giver en liste af Finding.

fix_mode:
  auto     - sikker ændring, medtages som standard i ændringsscriptet
  optional - kan anvendes, men kræver en vurdering (fx kan låse en admin ude). Fravalgt som standard
  manual   - kun vejledning (kræver input som IP-net eller redesign). Står som kommentar i scriptet
"""
import hashlib
import re

from objects import Resolver
from fortiparse import quote

CATEGORIES = ["Regelsæt", "Administration", "VPN og fjernadgang", "Logging og overvågning",
              "Sikkerhedsprofiler", "System og firmware", "Objekter og oprydning"]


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


# ---------- hjælpere ----------

def q(v):
    return quote(v)


def wrap(ctx, body, scope="vdom"):
    """Pak et CLI-uddrag ind i 'config global' eller 'config vdom/edit X' ved multi-VDOM."""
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
    """Interfaces mod internettet: role wan, SD-WAN-medlemmer og zoner med sådanne medlemmer."""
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


# ---------- regelsæt ----------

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
            "FW-001", "critical" if fw else "high", "Regelsæt",
            f"Any-any regel tillader alt: {pol_label(p)}",
            f"Regel {pol_label(p)} tillader al trafik fra {', '.join(p.getall('srcintf'))} til "
            f"{', '.join(p.getall('dstintf'))}: alle kilder, alle destinationer, alle services.",
            "En any-any regel ophæver i praksis firewallen mellem de to zoner. Kommer en angriber ind på én "
            "maskine, kan vedkommende bevæge sig frit videre." + (" Reglen kommer fra internet-siden, så alt "
            "bag den er eksponeret." if fw else ""),
            "Find ud af hvilken trafik der faktisk bruges (FortiAnalyzer/FortiView eller policy-hitcounts), "
            "erstat reglen med specifikke regler for de nødvendige kilder, destinationer og services, og lad "
            "resten ramme implicit deny.",
            ["a", "i"], "Firewall-politikker: undgå 'all' i kilde, destination og service",
            [pol_label(p)], f"# Manuel: erstat regel {p.name} med specifikke regler. Eksempel:\n"
            + "# " + wrap(ctx, edit_block("firewall policy", p.name, [
                'set srcaddr "<kildenet>"', 'set dstaddr "<destination>"', 'set service "<services>"'])
            ).replace("\n", "\n# "), "manual", ctx, p.name))
    for p in broad_wan:
        out.append(Finding(
            "FW-002", "high", "Regelsæt", f"Bred adgang fra internettet: {pol_label(p)}",
            f"Regel {pol_label(p)} tillader trafik fra alle kilder på internettet til et bredt mål "
            f"({', '.join(dstaddr(p))}) med {', '.join(svc(p))}.",
            "Alle på internettet kan nå de interne adresser, reglen dækker. Det giver unødig angrebsflade.",
            "Begræns destinationen til de konkrete servere (VIP) og services. Begræns gerne kilden med "
            "geo-blokering eller kendte partner-IP'er.", ["a", "i"], "Firewall-politikker: mindst mulige adgang",
            [pol_label(p)], "", "manual", ctx, p.name))
    if svc_all:
        out.append(Finding(
            "FW-003", "medium", "Regelsæt", f"{len(svc_all)} regler tillader alle services (ALL)",
            "Reglerne tillader alle porte og protokoller mellem de angivne kilder og destinationer.",
            "Det gør det let for malware og angribere at bruge porte, der ikke er brug for, fx SMB og RDP "
            "til lateral bevægelse.",
            "Udskift 'ALL' med de services, der reelt bruges. Policy-hitcounts og FortiView viser hvilke.",
            ["a", "i"], "Firewall-politikker: undgå service ALL", [pol_label(p) for p in svc_all], "", "manual",
            ctx, ",".join(p.name for p in svc_all)))
    if nolog:
        cli = "\n".join(wrap(ctx, edit_block("firewall policy", p.name, ["set logtraffic all"])) for p in nolog)
        out.append(Finding(
            "FW-006", "high", "Logging og overvågning", f"{len(nolog)} tilladende regler logger ikke",
            "Reglerne har 'set logtraffic disable'. Trafik, der går igennem, efterlader ingen spor.",
            "Uden log kan en hændelse hverken opdages, undersøges eller rapporteres. NIS2 kræver, at en "
            "væsentlig hændelse kan varsles inden for 24 timer og beskrives inden for 72 timer.",
            "Slå logging til for alle sessioner (logtraffic all) og send loggen til FortiAnalyzer eller SIEM.",
            ["b", "f"], "Logging: log alle firewall-politikker", [pol_label(p) for p in nolog], cli, "auto", ctx,
            ",".join(p.name for p in nolog)))
    if deny_nolog:
        cli = "\n".join(wrap(ctx, edit_block("firewall policy", p.name, ["set logtraffic all"]))
                        for p in deny_nolog)
        out.append(Finding(
            "FW-007", "low", "Logging og overvågning", f"{len(deny_nolog)} blokerende regler logger ikke afviste forsøg",
            "Regler med action deny logger ikke den trafik, de stopper.",
            "Afviste forsøg er ofte det første tegn på scanning eller en kompromitteret maskine.",
            "Slå 'Log violation traffic' til (logtraffic all) på deny-regler.", ["b"],
            "Logging: log afvist trafik", [pol_label(p) for p in deny_nolog], cli, "auto", ctx,
            ",".join(p.name for p in deny_nolog)))
    if noutm:
        out.append(Finding(
            "FW-008", "medium", "Sikkerhedsprofiler", f"{len(noutm)} regler mod internettet uden sikkerhedsprofiler",
            "Reglerne tillader trafik ud på internettet uden antivirus, IPS, webfilter, DNS-filter eller "
            "application control.",
            "Brugere og servere kan hente malware og tale med kendte command-and-control servere, uden at "
            "firewallen griber ind.",
            "Tilføj som minimum IPS, antivirus, webfilter og DNS-filter, og SSL-inspektion hvor det er muligt. "
            "Kræver gyldige FortiGuard-licenser.", ["e", "g"], "Sikkerhedsprofiler på udgående trafik",
            [pol_label(p) for p in noutm],
            "# Eksempel (profilnavne skal findes på enheden):\n" + "\n".join(
                "# " + wrap(ctx, edit_block("firewall policy", p.name, [
                    'set utm-status enable', 'set ips-sensor "default"', 'set av-profile "default"',
                    'set webfilter-profile "default"', 'set dnsfilter-profile "default"',
                    'set ssl-ssl-profile "certificate-inspection"'])).replace("\n", "\n# ") for p in noutm[:3]),
            "manual", ctx, ",".join(p.name for p in noutm)))
    if noips:
        out.append(Finding(
            "FW-009", "high", "Sikkerhedsprofiler", f"{len(noips)} regler ind fra internettet uden IPS",
            "Regler, der tillader trafik ind fra internettet, har ingen IPS-sensor.",
            "Publicerede servere (VIP) er de mest udsatte systemer. Uden IPS bliver kendte sårbarheder ikke "
            "blokeret, før de er patchet.",
            "Tilføj en IPS-sensor (fx 'protect_http_server' eller 'default') på alle indgående regler.",
            ["e"], "IPS på publicerede tjenester", [pol_label(p) for p in noips],
            "\n".join(wrap(ctx, edit_block("firewall policy", p.name, ["set utm-status enable",
                                                                       'set ips-sensor "default"'] + (
                [] if p.has("ssl-ssl-profile") else ['set ssl-ssl-profile "certificate-inspection"'])))
                      for p in noips), "optional", ctx, ",".join(p.name for p in noips)))
    if disabled:
        cli = wrap(ctx, "config firewall policy\n" + "\n".join(f"    delete {p.name}" for p in disabled) + "\nend")
        out.append(Finding(
            "FW-010", "low", "Objekter og oprydning", f"{len(disabled)} deaktiverede regler",
            "Regler med status disable ligger stadig i regelsættet.",
            "Gamle regler gør regelsættet sværere at gennemskue og kan blive slået til ved en fejl.",
            "Slet regler, der ikke skal bruges igen. Dokumentér beslutningen i jeres change-log.",
            ["a", "i"], "Oprydning i regelsæt", [pol_label(p) for p in disabled], cli, "optional", ctx,
            ",".join(p.name for p in disabled)))
    if nodoc:
        out.append(Finding(
            "FW-011", "low", "Regelsæt", f"{len(nodoc)} regler uden navn eller kommentar",
            "Reglerne har hverken navn eller kommentar.",
            "Uden formål og ejer kan ingen afgøre, om reglen stadig er nødvendig. Det gør regel-reviews svære.",
            "Giv hver regel et navn og en kommentar med formål, ejer og ticket/change-nummer.",
            ["a", "i"], "Dokumentation af regler", [pol_label(p) for p in nodoc], "", "manual", ctx,
            ",".join(p.name for p in nodoc)))
    out += check_shadow(ctx, R, pols)
    return out


def check_shadow(ctx, R, pols):
    """En regel er skygget, hvis en tidligere aktiv regel matcher alt det, den matcher."""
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
                text = ("Reglen kan slettes uden at ændre adfærden." if same else
                        f"Reglen bliver aldrig brugt. Den ville have {b.get('action', 'deny')}, men "
                        f"{pol_label(a)} {a.get('action', 'deny')}er trafikken først. Det er ofte en fejl.")
                out.append(Finding(
                    "FW-004", sev, "Regelsæt", f"Skygget regel: {pol_label(b)} rammes aldrig",
                    f"Regel {pol_label(b)} dækkes helt af den tidligere regel {pol_label(a)} (samme eller "
                    "bredere interfaces, adresser og services). " + text,
                    "Skyggede regler giver en falsk tryghed: man tror, en adgang er styret af en bestemt regel, "
                    "men det er en anden, der rammer.",
                    "Tjek hitcount på begge regler. Slet den skyggede regel, eller flyt den op over den brede "
                    "regel, hvis det var meningen, den skulle gælde.", ["a", "f"],
                    "Regel-review: skyggede og overflødige regler", [pol_label(b), f"skygget af {pol_label(a)}"],
                    wrap(ctx, f"config firewall policy\n    delete {b.name}\nend") if same else
                    f"# Manuel: flyt regel {b.name} op før {a.name}, hvis den skal gælde:\n" +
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
                    "FW-012", "critical", "Regelsæt", f"VIP {v.name} eksponerer alle porte",
                    f"VIP {v.name} ({v.get('extip')} → {' '.join(v.getall('mappedip'))}) bruger ikke "
                    "port-forwarding, og reglen tillader service ALL. Serveren er helt åben mod internettet.",
                    "Alle tjenester på serveren, også administration og fildeling, kan nås fra hele internettet.",
                    "Slå port-forwarding til eller begræns servicen i reglen til de nødvendige porte (fx HTTPS).",
                    ["a", "i"], "Publicering: kun nødvendige porte", [v.name] + [pol_label(p) for p in pols], "",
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
                "FW-013", "high", "Regelsæt", f"VIP {v.name} eksponerer risikable tjenester: {names}",
                f"VIP {v.name} gør {names} tilgængelig fra internettet.",
                "Disse tjenester er blandt de mest angrebne. RDP og SMB på internettet er en klassisk vej ind "
                "for ransomware.",
                "Luk portene udefra. Brug VPN med MFA eller ZTNA til administration og fjernadgang.",
                ["i", "j"], "Publicering: ingen administrationsprotokoller på internettet",
                [v.name], "", "manual", ctx, v.name))
    if used_vips and not ctx.cfg_edits("firewall DoS-policy") and any(
            v.name in used_vips for v in ctx.cfg_edits("firewall vip")):
        out.append(Finding(
            "FW-014", "low", "Sikkerhedsprofiler", "Ingen DoS-politik på internet-interfacet",
            "Der er publicerede servere (VIP), men ingen DoS-politik.",
            "En DoS-politik beskytter både firewallen og serverne mod floods og scanninger.",
            "Opret en DoS-politik på WAN-interfacet med anomali-tærskler i 'monitor' først og 'block' når "
            "niveauet er tunet.", ["c"], "DoS-beskyttelse", [], "", "manual", ctx, "dos"))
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
                f"Ukrypteret administration ({', '.join(weak)}) på {e.name}",
                f"Interface {e.name} tillader {', '.join(weak)}" + (" og vender mod internettet." if on_wan else "."),
                "Brugernavn og adgangskode sendes i klar tekst og kan opsnappes.",
                "Fjern http og telnet. Brug https og ssh.", ["h", "i"], "Administration: kun krypterede protokoller",
                [e.name], wrap(ctx, edit_block("system interface", e.name,
                                               ["set allowaccess " + " ".join(new) if new else "unset allowaccess"]),
                               "global"), "auto", ctx, e.name))
        mgmt = [a for a in acc if a in ("https", "ssh", "snmp", "http", "telnet", "radius-acct", "fabric")]
        if on_wan and mgmt:
            keep = [a for a in acc if a not in ("https", "ssh", "snmp", "http", "telnet", "radius-acct", "fabric")]
            out.append(Finding(
                "ADM-002", "high", "Administration", f"Administration åben mod internettet på {e.name}",
                f"WAN-interfacet {e.name} tillader {', '.join(mgmt)}.",
                "Administrationsinterfacet på FortiGate har haft flere kritiske sårbarheder, som er blevet "
                "udnyttet aktivt. Åben administration mod internettet er en af de hyppigste veje ind.",
                "Fjern administration fra WAN. Administrér via VPN, et dedikeret management-net eller "
                "FortiManager. Er det nødvendigt, så begræns med trusted hosts og local-in policy.",
                ["i", "e"], "Administration: ikke på WAN", [e.name],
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
            "ADM-003", "high", "Administration", f"{len(no_trust)} administratorer uden trusted hosts",
            "Administratorkontiene kan logge ind fra enhver IP-adresse.",
            "Trusted hosts begrænser, hvorfra man overhovedet kan forsøge at logge ind. Det stopper "
            "brute-force og misbrug af lækkede adgangskoder udefra.",
            "Sæt trusthost1-10 til management-net og VPN-pool for hver administrator.", ["i"],
            "Administration: trusted hosts", no_trust,
            "# Manuel: indsæt jeres management-net:\n# " + wrap(ctx, "\n".join(
                edit_block("system admin", n, ["set trusthost1 <mgmt-net> <maske>"]) for n in no_trust),
                "global").replace("\n", "\n# "), "manual", ctx, ",".join(no_trust)))
    if no_mfa:
        out.append(Finding(
            "ADM-004", "high", "Administration", f"{len(no_mfa)} administratorer uden MFA",
            "Administratorerne logger ind med kun adgangskode.",
            "NIS2 nævner direkte multifaktorgodkendelse. En lækket adgangskode giver ellers fuld kontrol over "
            "firewallen.",
            "Slå FortiToken (eller e-mail/SMS som minimum) til, eller brug remote-auth via RADIUS/SAML med MFA.",
            ["j", "i"], "Administration: MFA", no_mfa,
            "# Kræver FortiToken tildelt pr. bruger:\n# " + wrap(ctx, "\n".join(
                edit_block("system admin", n, ["set two-factor fortitoken", 'set fortitoken "<serienummer>"'])
                for n in no_mfa), "global").replace("\n", "\n# "), "manual", ctx, ",".join(no_mfa)))
    if adm and adm.edit("admin"):
        out.append(Finding(
            "ADM-005", "medium", "Administration", "Standardkontoen 'admin' findes",
            "Administratoren hedder stadig 'admin'.",
            "Angribere prøver altid 'admin' først. Et kendt brugernavn halverer arbejdet ved brute-force.",
            "Opret personlige administratorkonti, og slet eller omdøb 'admin'. Personlige konti giver også "
            "sporbarhed i loggen.", ["i"], "Administration: ingen standardkonto", ["admin"], "", "manual", ctx,
            "admin"))

    gl = g.config("system global")
    if gl is not None:
        fixes = []

        def gfind(cid, sev, title, what, why, fix, nis2, cis, line, mode="auto"):
            fixes.append(Finding(cid, sev, "Administration", title, what, why, fix, nis2, cis, ["system global"],
                                 wrap(ctx, setting_block("system global", [line]), "global"), mode, ctx, cid))

        to = int(gl.get("admintimeout", "5") or 5)
        if to > 15:
            gfind("ADM-006", "medium", f"Admin-sessioner udløber først efter {to} minutter",
                  f"admintimeout er {to} minutter.", "En glemt, åben session kan misbruges af andre.",
                  "Sæt timeout til 5-10 minutter.", ["i"], "Administration: idle timeout", "set admintimeout 10")
        if gl.get("strong-crypto", "enable") == "disable":
            gfind("ADM-007", "high", "Stærk kryptografi er slået fra",
                  "strong-crypto er disable, så svage ciphers og protokoller er tilladt til administration.",
                  "Svage ciphers kan brydes eller nedgraderes af en angriber.", "Slå strong-crypto til.",
                  ["h"], "Kryptografi: strong-crypto", "set strong-crypto enable")
        ssl = gl.getall("admin-https-ssl-versions")
        if any(v in ("tlsv1-0", "tlsv1-1") for v in ssl):
            gfind("ADM-008", "medium", "Forældet TLS tilladt til administration",
                  f"admin-https-ssl-versions er {' '.join(ssl)}.",
                  "TLS 1.0 og 1.1 er forældede og har kendte svagheder.", "Tillad kun TLS 1.2 og 1.3.",
                  ["h"], "Kryptografi: TLS 1.2+", "set admin-https-ssl-versions tlsv1-2 tlsv1-3")
        if gl.get("pre-login-banner", "disable") == "disable":
            gfind("ADM-009", "low", "Ingen advarselsbanner før login",
                  "pre-login-banner er ikke slået til.",
                  "Et banner gør det tydeligt, at uautoriseret adgang er forbudt. Det styrker en eventuel "
                  "politianmeldelse.", "Slå pre-login-banner til og tilpas teksten.", ["g"],
                  "Administration: login-banner", "set pre-login-banner enable")
        thr = int(gl.get("admin-lockout-threshold", "3") or 3)
        dur = int(gl.get("admin-lockout-duration", "60") or 60)
        if thr > 5 or dur < 60:
            fixes.append(Finding(
                "ADM-010", "low", "Administration", "Svag lockout ved forkerte logins",
                f"Låses efter {thr} forsøg i {dur} sekunder.", "Gør brute-force af adgangskoder lettere.",
                "Lås efter højst 3-5 forsøg i mindst 300 sekunder.", ["i"], "Administration: lockout",
                ["system global"], wrap(ctx, setting_block("system global", [
                    "set admin-lockout-threshold 3", "set admin-lockout-duration 300"]), "global"), "auto", ctx,
                "lockout"))
        if gl.get("admin-maintainer", "enable") == "enable" and gl.has("admin-maintainer"):
            gfind("ADM-011", "low", "Maintainer-kontoen er aktiv",
                  "admin-maintainer er enable. Kontoen kan nulstille adgangskoden med fysisk adgang.",
                  "Fysisk adgang til konsollen giver fuld kontrol.", "Slå maintainer fra, hvis enheden ikke "
                  "står fysisk sikret.", ["i"], "Fysisk sikkerhed: maintainer-konto",
                  "set admin-maintainer disable", "optional")
        if gl.get("private-data-encryption", "disable") == "disable":
            gfind("ADM-012", "low", "Private data i konfigurationen er ikke ekstra krypteret",
                  "private-data-encryption er ikke slået til.",
                  "Hemmeligheder i en config-backup er krypteret med en fælles, kendt nøgle. Lækker en backup, "
                  "kan PSK'er og adgangskoder gendannes.",
                  "Slå private-data-encryption til med en enhedsspecifik nøgle (husk at gemme nøglen sikkert, "
                  "ellers kan backuppen ikke gendannes på ny hardware).", ["h"],
                  "Kryptografi: beskyt hemmeligheder i backup", "set private-data-encryption enable", "manual")
        out += fixes

    pp = g.config("system password-policy")
    if pp is None or pp.get("status", "disable") == "disable":
        out.append(Finding(
            "ADM-013", "medium", "Administration", "Ingen adgangskodepolitik for administratorer",
            "system password-policy er ikke slået til.", "Administratorer kan vælge korte og svage koder.",
            "Kræv mindst 12 tegn med store, små, tal og specialtegn.", ["i", "g"], "Administration: password policy",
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
            f"SNMP v1/v2c er slået til" + (f" med standard-community '{nm}'" if weak else ""),
            "SNMP v1/v2c bruger en community-streng i klar tekst og har ingen rigtig godkendelse.",
            "Community-strengen kan opsnappes, og SNMP kan afsløre hele netværkets opbygning.",
            "Brug SNMPv3 med authPriv (SHA og AES), og begræns til monitoreringsserveren.", ["h", "i"],
            "SNMP: kun v3 med kryptering", [nm or c.name], wrap(ctx, setting_block("system snmp community", [
                f"delete {c.name}"]), "global"), "optional", ctx, c.name))
    su = g.config("system snmp user")
    for u in su.edits() if su else []:
        if u.get("security-level", "no-auth-no-priv") != "auth-priv":
            out.append(Finding(
                "ADM-015", "medium", "Administration", f"SNMPv3-bruger {u.name} uden kryptering",
                f"security-level er {u.get('security-level', 'no-auth-no-priv')}.",
                "Data sendes ukrypteret.", "Sæt security-level auth-priv med SHA256 og AES256.", ["h"],
                "SNMP: authPriv", [u.name], "", "manual", ctx, u.name))

    ai = g.config("system auto-install")
    if ai is None or ai.get("auto-install-config", "enable") == "enable" or ai.get("auto-install-image", "enable") == "enable":
        out.append(Finding(
            "ADM-016", "low", "Administration", "USB auto-install er slået til",
            "Enheden indlæser config og firmware fra et USB-stik ved genstart.",
            "Med fysisk adgang kan nogen lægge en anden konfiguration eller firmware ind.",
            "Slå auto-install fra.", ["i"], "Fysisk sikkerhed: USB auto-install", ["system auto-install"],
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
            "LOG-001", "high", "Logging og overvågning", "Ingen central logning",
            "Der er hverken FortiAnalyzer, syslog eller FortiGuard Cloud logging slået til. Loggen ligger kun "
            "lokalt på enheden.",
            "Lokal log er begrænset og forsvinder ved fejl eller sletning. En angriber med admin-adgang kan "
            "slette sporene. Uden central log er det svært at opfylde NIS2's krav om hændelseshåndtering og "
            "rapportering.",
            "Send loggen til FortiAnalyzer, FortiAnalyzer Cloud eller SIEM, og behold den i mindst 12 måneder "
            "(tjek egne krav).", ["b", "f"], "Logging: central log", [],
            "# Manuel: angiv jeres FortiAnalyzer:\n# " + wrap(ctx, setting_block("log fortianalyzer setting", [
                "set status enable", "set server <faz-ip>", "set enc-algorithm high", "set upload-option realtime"]),
                "global").replace("\n", "\n# "), "manual", ctx, "central"))
    for p in sys_:
        b = ctx.cfg(p)
        if b.get("mode", "udp") == "udp" or b.get("enc-algorithm", "disable") == "disable":
            out.append(Finding(
                "LOG-002", "medium", "Logging og overvågning", f"Syslog sendes ukrypteret ({p.split()[1]})",
                "Syslog sendes over UDP uden kryptering.",
                "Log kan læses eller forfalskes undervejs, og UDP-pakker kan forsvinde uden at nogen opdager det.",
                "Brug reliable (TCP) med TLS, hvis modtageren understøtter det.", ["b", "h"], "Logging: sikker transport",
                [p], wrap(ctx, setting_block(p, ["set mode reliable", "set enc-algorithm high"]), "global"),
                "optional", ctx, p))
    ls = ctx.cfg("log setting")
    if ls is None or ls.get("fwpolicy-implicit-log", "disable") == "disable":
        out.append(Finding(
            "LOG-003", "medium", "Logging og overvågning", "Implicit deny logges ikke",
            "Trafik, der rammer den sidste skjulte deny-regel, bliver ikke logget.",
            "Man ser ikke scanninger og blokerede forsøg, som er tidlige tegn på et angreb.",
            "Slå fwpolicy-implicit-log til. Hold øje med logmængden.", ["b"], "Logging: implicit deny",
            ["log setting"], wrap(ctx, setting_block("log setting", ["set fwpolicy-implicit-log enable"])),
            "auto", ctx, "implicit"))
    ntp = g.config("system ntp")
    if ntp is not None and ntp.get("ntpsync", "enable") == "disable":
        out.append(Finding(
            "LOG-004", "medium", "Logging og overvågning", "Tidssynkronisering (NTP) er slået fra",
            "ntpsync er disable.", "Forkerte tidsstempler gør det svært at sammenholde logs ved en hændelse.",
            "Slå NTP til mod FortiGuard eller jeres egne NTP-servere.", ["b"], "Logging: NTP", ["system ntp"],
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
                "VPN-001", sev, "VPN og fjernadgang", f"Svag kryptering i IPsec-tunnel {e.name}",
                "Tunnelen tillader " + ", ".join(bad + [f"DH-gruppe {d}" for d in weak_dh]) + ".",
                "Svage algoritmer kan brydes eller nedgraderes. Det kan afsløre trafikken i tunnelen.",
                "Brug AES-GCM eller AES256 med SHA256 eller bedre, og DH-gruppe 19, 20 eller 21. Modparten skal "
                "ændres samtidig, ellers går tunnelen ned.", ["h"], "VPN: stærke IKE-algoritmer", [e.name],
                wrap(ctx, edit_block(p1_path[e.name], e.name, lines)), "optional", ctx, e.name))
        if e.get("ike-version", "1") == "1":
            aggressive = e.get("mode", "main") == "aggressive"
            out.append(Finding(
                "VPN-002", "high" if aggressive else "medium", "VPN og fjernadgang",
                f"IPsec-tunnel {e.name} bruger IKEv1" + (" i aggressive mode" if aggressive else ""),
                "Tunnelen bruger IKEv1" + (" med aggressive mode, hvor PSK-hashen sendes ukrypteret." if aggressive
                                           else "."),
                "IKEv1 er forældet. Aggressive mode gør det muligt at knække den delte nøgle offline.",
                "Skift til IKEv2 sammen med modparten.", ["h"], "VPN: IKEv2", [e.name],
                wrap(ctx, edit_block(p1_path[e.name], e.name, ["set ike-version 2"])), "optional", ctx, e.name))
        if e.get("type", "static") == "dynamic" and e.get("authmethod", "psk") == "psk":
            out.append(Finding(
                "VPN-003", "medium", "VPN og fjernadgang", f"Dial-up VPN {e.name} bruger delt nøgle (PSK)",
                "Fjernbrugere godkendes med en fælles nøgle.",
                "Én lækket klient-config afslører nøglen for alle.",
                "Brug certifikater eller EAP med brugergodkendelse og MFA.", ["j", "h"], "VPN: brugergodkendelse",
                [e.name], "", "manual", ctx, e.name))
        if e.get("dpd", "on-demand") == "disable":
            out.append(Finding(
                "VPN-004", "low", "VPN og fjernadgang", f"Dead peer detection er slået fra på {e.name}",
                "dpd er disable.", "Nedbrud på modparten opdages sent, og failover virker dårligt.",
                "Slå DPD til (on-idle).", ["c"], "VPN: DPD", [e.name],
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
                "VPN-005", worst or "medium", "VPN og fjernadgang", f"Svag phase 2 i {e.name}",
                ("Svage algoritmer: " + ", ".join(bad) + ". " if bad else "") +
                ("Perfect Forward Secrecy er slået fra." if e.get("pfs", "enable") == "disable" else ""),
                "Uden PFS kan en kompromitteret nøgle afsløre tidligere trafik.",
                "Brug stærke algoritmer og slå PFS til. Modparten skal ændres samtidig.", ["h"],
                "VPN: phase 2 og PFS", [e.name], wrap(ctx, edit_block(path, e.name, lines)), "optional", ctx, e.name))

    ssl = ctx.cfg("vpn ssl settings")
    ssl_on = False
    if ssl is not None and ssl.has("source-interface"):
        ssl_on = True
    if any("ssl.root" in p.getall("srcintf") or any(i.startswith("ssl.") for i in p.getall("srcintf"))
           for p in policies(ctx) if enabled(p)):
        ssl_on = True
    if ssl_on:
        out.append(Finding(
            "VPN-006", "high", "VPN og fjernadgang", "SSL VPN er i brug",
            "SSL VPN er sat op og har aktive regler.",
            "SSL VPN på FortiGate har haft en lang række kritiske sårbarheder, som er udnyttet i stor stil. "
            "Fortinet har fjernet SSL VPN tunnel mode i nyere FortiOS-versioner og anbefaler IPsec VPN eller ZTNA.",
            "Planlæg migrering til IPsec dial-up (IKEv2) med MFA eller til ZTNA. Indtil da: hold firmware "
            "opdateret, kræv MFA og begræns adgang med geo-blokering.", ["e", "j"], "Fjernadgang: IPsec/ZTNA",
            [], "", "manual", ctx, "sslvpn"))
        mv = ssl.get("ssl-min-proto-ver", "tls1-2") if ssl is not None else "tls1-2"
        if mv in ("tls1-0", "tls1-1"):
            out.append(Finding(
                "VPN-007", "high", "VPN og fjernadgang", f"SSL VPN tillader {mv}",
                f"ssl-min-proto-ver er {mv}.", "Forældede TLS-versioner kan nedgraderes og brydes.",
                "Kræv TLS 1.2 eller nyere.", ["h"], "Fjernadgang: TLS 1.2+", ["vpn ssl settings"],
                wrap(ctx, setting_block("vpn ssl settings", ["set ssl-min-proto-ver tls1-2"])), "auto", ctx, "sslmin"))
    users = [u for u in ctx.cfg_edits("user local") if u.get("type", "password") == "password"
             and u.get("status", "enable") != "disable" and u.get("two-factor", "disable") == "disable"]
    if users:
        out.append(Finding(
            "VPN-008", "high" if ssl_on else "medium", "VPN og fjernadgang",
            f"{len(users)} lokale brugere uden MFA",
            "Lokale brugere (typisk VPN-brugere) logger ind med kun adgangskode.",
            "Stjålne adgangskoder er den mest almindelige vej ind via VPN. NIS2 kræver MFA, hvor det er relevant.",
            "Tildel FortiToken eller brug SAML/RADIUS med MFA. Fjern lokale brugere, der ikke bruges.",
            ["j", "i"], "Fjernadgang: MFA", [u.name for u in users], "", "manual", ctx,
            ",".join(u.name for u in users)))
    return out


# ---------- system og firmware ----------

def check_system(ctx, info):
    out = []
    v = info.get("version")
    if v:
        major = tuple(int(x) for x in v.split("."))
        if major < (7, 0, 0):
            sev, txt = "high", "Versionen er meget gammel og er sandsynligvis uden for Fortinets support."
        elif major < (7, 4, 0):
            sev, txt = "medium", "Versionen er ældre. Tjek supportstatus og om der er kendte sårbarheder."
        else:
            sev, txt = "info", "Tjek, at det er seneste patch i versionsserien."
        out.append(Finding(
            "SYS-001", sev, "System og firmware", f"FortiOS {v} (build {info.get('build')})",
            f"Konfigurationen er fra FortiOS {v} på {info.get('model') or 'ukendt model'}. {txt}",
            "Fortinet-firewalls er et yndet mål, og flere sårbarheder er blevet udnyttet få dage efter "
            "offentliggørelse.",
            "Sammenhold versionen med Fortinet PSIRT (fortiguard.com/psirt) og Fortinets anbefalede "
            "upgrade path. Planlæg faste patch-vinduer.", ["e"], "Firmware: opdateret og supporteret",
            [f"{info.get('model')} {v}"], "", "manual", ctx, "fw"))
    au = ctx.glob.config("system autoupdate schedule")
    if au is not None and au.get("status", "enable") == "disable":
        out.append(Finding(
            "SYS-002", "medium", "System og firmware", "Automatisk opdatering af signaturer er slået fra",
            "FortiGuard-opdateringer kører ikke automatisk.", "IPS-, AV- og webfilter-signaturer bliver forældede.",
            "Slå automatisk opdatering til.", ["e"], "Signaturer: automatisk opdatering",
            ["system autoupdate schedule"], wrap(ctx, setting_block("system autoupdate schedule", [
                "set status enable", "set frequency automatic"]), "global"), "auto", ctx, "autoupdate"))
    ha = ctx.glob.config("system ha")
    if ha is None or ha.get("mode", "standalone") == "standalone":
        out.append(Finding(
            "SYS-003", "info", "System og firmware", "Ingen HA-klynge",
            "Enheden kører alene (standalone).",
            "Går enheden ned, er forbindelsen væk, indtil den er erstattet. Det kan være fint, men bør være "
            "en bevidst beslutning i jeres beredskabsplan.",
            "Vurdér HA (active-passive) for kritiske lokationer, og sørg for config-backup og en "
            "reservedels-plan.", ["c"], "Driftskontinuitet", [], "", "manual", ctx, "ha"))
    return out


# ---------- ubrugte objekter ----------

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

OBJ_PATHS = [("firewall address", "adresser"), ("firewall addrgrp", "adressegrupper"),
             ("firewall service custom", "services"), ("firewall service group", "servicegrupper"),
             ("firewall vip", "VIP'er"), ("firewall vipgrp", "VIP-grupper"), ("firewall ippool", "IP-pools"),
             ("firewall schedule recurring", "tidsplaner"), ("firewall schedule onetime", "tidsplaner")]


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
    # tæl referencer: alle set-værdier uden for objektets egen definition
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
    # grupper først, ellers kan medlemmer ikke slettes
    lines.sort(key=lambda s: 0 if "grp" in s.split("\n")[0] or "group" in s.split("\n")[0] else 1)
    objs = [f"{n} ({dict(OBJ_PATHS)[p]})" for p, ns in unused.items() for n in ns]
    out.append(Finding(
        "OBJ-001", "low", "Objekter og oprydning", f"{total} ubrugte objekter",
        "Objekterne bruges ikke i nogen regel, gruppe eller anden konfiguration.",
        "Ubrugte objekter gør konfigurationen tungere at gennemgå og øger risikoen for fejl, når de "
        "genbruges til noget andet senere.",
        "Slet dem. FortiOS afviser selv at slette et objekt, der stadig er i brug. Kør scriptet igen, hvis "
        "grupper skal slettes før deres medlemmer.", ["i"], "Oprydning: ubrugte objekter", objs,
        wrap(ctx, "\n".join(lines)), "optional", ctx, "unused"))
    # dublerede adresser
    seen = {}
    for e in ctx.cfg_edits("firewall address"):
        sig = (e.get("type", "ipmask"), " ".join(e.getall("subnet")), e.get("start-ip"), e.get("end-ip"),
               e.get("fqdn"), e.get("country"))
        if sig != ("ipmask", "", None, None, None, None):
            seen.setdefault(sig, []).append(e.name)
    dups = [names for names in seen.values() if len(names) > 1]
    if dups:
        out.append(Finding(
            "OBJ-002", "low", "Objekter og oprydning", f"{len(dups)} sæt af dublerede adresseobjekter",
            "Flere objekter peger på præcis samme adresse.",
            "Dubletter gør det uklart, hvilket objekt der skal bruges, og regel-reviews bliver sværere.",
            "Saml til ét objekt pr. adresse og opdatér reglerne.", ["i"], "Oprydning: dubletter",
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
