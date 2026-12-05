"""AI-anbefalinger via OpenRouter.

Der sendes ALDRIG rå konfiguration. Kun et anonymiseret overblik: hemmeligheder fjernet, offentlige IP'er
erstattet, kommentarer/hostnavne fjernet og (valgfrit) objekt- og regelnavne erstattet med koder.
Gratis modeller på OpenRouter logger prompts hos udbyderen.
"""
import json
import re
import urllib.error
import urllib.request

from anonymize import IpMapper
from checks import Resolver, policies
from nis2 import AREAS
from overview import policy_table

API = "https://openrouter.ai/api/v1"
UA = "fwaudit/1.0 (self-hosted)"
# Valgt december 2026: stort kontekstvindue, god til lange strukturerede input og JSON-svar.
DEFAULT_MODEL = "nvidia/nemotron-3-super-120b-a12b:free"
FALLBACK_MODEL = "google/gemma-4-31b-it:free"
MAX_PROMPT_CHARS = 120_000
PERSON_CHECKS = {"VPN-008", "ADM-003", "ADM-004", "ADM-005"}


class AIError(Exception):
    pass


class Namer:
    """Erstatter navne med koder (streng anonymisering)."""
    KEEP = {"all", "any", "ALL", "none", "always", "accept", "deny", "virtual-wan-link", "ssl.root"}

    def __init__(self, enabled):
        self.enabled = enabled
        self.map = {}

    def __call__(self, name, kind="obj"):
        if not self.enabled or name in self.KEEP or not name:
            return name
        key = (kind, name)
        if key not in self.map:
            self.map[key] = f"{kind}{sum(1 for k in self.map if k[0] == kind) + 1}"
        return self.map[key]

    def text(self, s):
        if not self.enabled:
            return s
        for (kind, name), code in sorted(self.map.items(), key=lambda kv: -len(kv[0][1])):
            if len(name) >= 3:
                s = s.replace(name, code)
        return s


def build_context(audit, strict=False):
    ipm = IpMapper()
    nm = Namer(strict)
    people = Namer(True)  # bruger- og adminnavne er persondata og sendes aldrig
    ov = audit.overview
    ctx_out = {
        "device": {"model": ov["model"], "fortios": ov["version"], "build": ov["build"], "ha": ov["ha"],
                   "vdoms": len(ov["vdoms"]) or 1, "admins": ov["admins"], "central_logging": ov["logging"],
                   "hitcounts_supplied": bool(audit.hits)},
        "interfaces": [{"name": nm(i["name"], "if"), "role": i["role"], "type": i["type"],
                        "ip": ipm.text(i["ip"]), "allowaccess": i["allowaccess"], "wan": i["wan"]}
                       for i in ov["interfaces"]],
        "vdoms": [],
    }
    for c, v in zip(audit.ctxs, ov["vdom"]):
        R = Resolver(c)
        addr = []
        for e in c.cfg_edits("firewall address")[:300]:
            val = " ".join(e.getall("subnet")) or (f"{e.get('start-ip')}-{e.get('end-ip')}" if e.has("start-ip")
                                                    else e.get("type", "ipmask"))
            addr.append(f"{nm(e.name)}={ipm.text(val)}")
        grps = [f"{nm(g.name)}=[{','.join(nm(m) for m in g.getall('member'))}]"
                for g in c.cfg_edits("firewall addrgrp")[:150]]
        vips = [f"{nm(e.name)}: {ipm.text(e.get('extip', ''))}->{' '.join(e.getall('mappedip'))}"
                f"{' port ' + e.get('extport', '') if e.get('portforward') == 'enable' else ' (alle porte)'}"
                for e in c.cfg_edits("firewall vip")[:100]]
        rows = []
        for r in policy_table(c):
            hit = ""
            if audit.hits:
                h = (audit.hits.get(c.name) or audit.hits.get(None) or {}).get(r["id"])
                hit = f" hits={h['hits']}" if h else ""
            rows.append(
                f"{r['seq']}. id={r['id']} {r['status']} {','.join(nm(x, 'if') for x in r['srcintf'])}->"
                f"{','.join(nm(x, 'if') for x in r['dstintf'])} src={','.join(nm(x) for x in r['srcaddr'])} "
                f"dst={','.join(nm(x) for x in r['dstaddr'])} svc={','.join(r['service'])} {r['action']} "
                f"nat={r['nat']} log={r['log']} prof={','.join(r['profiles']) or '-'}"
                + (f" users={','.join(people(u, 'id') for u in r['users'])}" if r["users"] else "") + hit)
        ctx_out["vdoms"].append({
            "name": nm(c.name, "vdom") if c.multi else "root", "stats": {k: v[k] for k in (
                "policies", "enabled", "accept", "deny", "with_profiles", "log_all", "deep_inspection",
                "vips", "static_routes", "sdwan", "local_users", "local_in", "sslvpn")},
            "ipsec": [{**t, "name": nm(t["name"], "vpn"), "interface": nm(t["interface"] or "", "if")}
                      for t in v["ipsec"]],
            "security_profiles": v["profiles"], "addresses": addr, "address_groups": grps, "vips": vips,
            "policies_in_order": rows,
        })
    def t(s):
        s = nm.text(ipm.text(s))
        return re.sub(r" «[^»]*»", "", s) if strict else s  # regelnavne
    findings = [{"id": f.check, "severity": f.severity, "title": t(f.title),
                 "objects": [people(o, "bruger") if f.check in PERSON_CHECKS else t(o) for o in f.objects[:15]]}
                for f in audit.findings]
    return ctx_out, findings


SYSTEM = (
    "Du er senior sikkerhedskonsulent med speciale i Fortinet FortiGate (NSE 7-niveau) og NIS2. Du laver "
    "audit af firewall-konfigurationer for danske virksomheder. Du følger Fortinets best practice og "
    "hardening guide samt CIS-benchmark for FortiGate. Du skriver klart og konkret dansk uden fyld. "
    "Du opfinder aldrig fakta: kan noget ikke ses af data, så sig det. CLI skal være gyldig FortiOS-syntaks "
    "for den angivne version.")


def prompt(ctx, findings):
    areas = "; ".join(f"{k}) {v}" for k, v in AREAS.items())
    body = json.dumps({"config_overview": ctx, "rule_engine_findings": findings}, ensure_ascii=False,
                      separators=(",", ":"))
    if len(body) > MAX_PROMPT_CHARS:
        for v in ctx["vdoms"]:
            v["addresses"] = v["addresses"][:80]
            v["policies_in_order"] = v["policies_in_order"][:150]
        body = json.dumps({"config_overview": ctx, "rule_engine_findings": findings}, ensure_ascii=False,
                          separators=(",", ":"))[:MAX_PROMPT_CHARS]
    return (
        "Her er et anonymiseret overblik over en FortiGate-konfiguration og de fund, vores regelmotor allerede "
        "har lavet. Reglerne står i evalueringsrækkefølge.\n\n" + body + "\n\n"
        "Opgave:\n"
        "1. Forstå arkitekturen: zoner, segmentering, publicerede tjenester, VPN, administration.\n"
        "2. Find forbedringer, regelmotoren IKKE har fundet (fx manglende segmentering mellem interne net, "
        "regler der kan samles, server-net der kan nå internettet frit, manglende local-in policy, "
        "manglende geo-blokering af publicerede tjenester, SD-WAN, ZTNA-muligheder). Gentag ikke fundene.\n"
        "3. Prioritér de 5-8 vigtigste handlinger samlet set, med begrundelse i risiko.\n"
        f"4. Vurdér NIS2 artikel 21, stk. 2 ({areas}) ud fra hvad konfigurationen kan vise. "
        "Status: ok, delvis, mangler eller kan_ikke_vurderes.\n"
        "5. Skriv en kort ledelsesopsummering (3-5 sætninger, uden teknisk jargon).\n\n"
        "Svar KUN med ét JSON-objekt på formen:\n"
        '{"management_summary":"...","architecture":"kort teknisk beskrivelse af opbygningen",'
        '"priorities":[{"title":"...","why":"...","how":"...","effort":"lav|middel|høj","nis2":["i"],'
        '"related":["FW-001"]}],'
        '"additional_findings":[{"title":"...","severity":"critical|high|medium|low","detail":"...",'
        '"recommendation":"...","cli":"FortiOS CLI eller tom streng"}],'
        '"nis2":[{"area":"a","status":"ok|delvis|mangler|kan_ikke_vurderes","comment":"..."}],'
        '"quick_wins":["..."]}')


def _post(body, key, timeout=240):
    req = urllib.request.Request(API + "/chat/completions", data=json.dumps(body).encode(), method="POST",
                                 headers={"User-Agent": UA, "Content-Type": "application/json",
                                          "Authorization": f"Bearer {key}", "X-Title": "fwaudit"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode())


def _get(url, timeout=20):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode())


def free_models(get=_get):
    data = get(API + "/models")["data"]
    free = [m for m in data if str(m.get("pricing", {}).get("prompt")) in ("0", "0.0")
            and str(m.get("pricing", {}).get("completion")) in ("0", "0.0")
            and (m.get("context_length") or 0) >= 64000
            and "text" in ((m.get("architecture") or {}).get("output_modalities") or ["text"])]
    return sorted(({"id": m["id"], "name": m.get("name") or m["id"], "context": m.get("context_length")}
                   for m in free), key=lambda m: m["name"].lower())


ERRORS = {
    401: "OpenRouter-nøglen virker ikke. Tjek den under Indstillinger.",
    402: "Der er ikke kredit nok på OpenRouter-kontoen til den model.",
    403: "OpenRouter afviste forespørgslen (tjek privatlivsindstillinger for gratis modeller på openrouter.ai).",
    404: "Modellen findes ikke længere på OpenRouter. Vælg en anden under Indstillinger.",
    429: "OpenRouters gratis loft er nået, eller modellen er overbelastet. Prøv igen om lidt.",
}


def parse_json(text):
    text = re.sub(r"(?s)<think>.*?</think>", "", text or "").strip()
    text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text)
    start = text.find("{")
    if start < 0:
        raise AIError("AI-svaret indeholdt ikke JSON.")
    depth, instr, esc = 0, False, False
    for i in range(start, len(text)):
        c = text[i]
        if instr:
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                instr = False
        elif c == '"':
            instr = True
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                try:
                    return json.loads(text[start:i + 1])
                except ValueError:
                    break
    raise AIError("AI-svaret var ikke gyldig JSON. Prøv igen eller vælg en anden model.")


def clean(res):
    """Sørg for at strukturen altid er som forventet, så skabelonen ikke fejler."""
    def s(v):
        return v if isinstance(v, str) else ("" if v is None else str(v))

    def lst(v):
        return v if isinstance(v, list) else []
    sev_ok = {"critical", "high", "medium", "low"}
    return {
        "management_summary": s(res.get("management_summary")),
        "architecture": s(res.get("architecture")),
        "priorities": [{"title": s(p.get("title")), "why": s(p.get("why")), "how": s(p.get("how")),
                        "effort": s(p.get("effort")), "nis2": [s(x) for x in lst(p.get("nis2"))],
                        "related": [s(x) for x in lst(p.get("related"))]}
                       for p in lst(res.get("priorities")) if isinstance(p, dict)][:10],
        "additional_findings": [{"title": s(p.get("title")), "severity": s(p.get("severity")).lower()
                                 if s(p.get("severity")).lower() in sev_ok else "medium",
                                 "detail": s(p.get("detail")), "recommendation": s(p.get("recommendation")),
                                 "cli": s(p.get("cli"))}
                                for p in lst(res.get("additional_findings")) if isinstance(p, dict)][:15],
        "nis2": [{"area": s(p.get("area")).strip("() ").lower()[:1], "status": s(p.get("status")),
                  "comment": s(p.get("comment"))} for p in lst(res.get("nis2")) if isinstance(p, dict)],
        "quick_wins": [s(x) for x in lst(res.get("quick_wins"))][:10],
    }


def analyse(audit, api_key, model=None, fallback=None, strict=False, post=_post):
    if not api_key:
        raise AIError("Der er ingen OpenRouter-nøgle. Indsæt den under Indstillinger.")
    ctx, findings = build_context(audit, strict)
    msgs = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": prompt(ctx, findings)}]
    models = [m for m in (model or DEFAULT_MODEL, fallback or FALLBACK_MODEL) if m]
    last = None
    for m in dict.fromkeys(models):
        body = {"model": m, "temperature": 0.2, "max_tokens": 8000, "messages": msgs,
                "response_format": {"type": "json_object"}}
        try:
            try:
                resp = post(body, api_key)
            except urllib.error.HTTPError as e:
                if e.code != 400:
                    raise
                body.pop("response_format")  # ikke alle gratis modeller kan det
                resp = post(body, api_key)
            if "error" in resp:
                code = (resp["error"] or {}).get("code")
                last = AIError(ERRORS.get(code, f"Modellen {m} gav en fejl."))
                continue
            text = resp["choices"][0]["message"].get("content") or ""
            out = clean(parse_json(text))
            out["model"] = m
            return out
        except urllib.error.HTTPError as e:
            last = AIError(ERRORS.get(e.code, f"OpenRouter svarede med fejl {e.code}."))
            if e.code in (401, 402):
                break
        except (urllib.error.URLError, TimeoutError):
            last = AIError("Kunne ikke få forbindelse til OpenRouter. Prøv igen senere.")
        except (KeyError, IndexError, TypeError):
            last = AIError("OpenRouter gav ikke noget brugbart svar.")
        except AIError as e:
            last = e
    raise last or AIError("AI-analysen fejlede.")
