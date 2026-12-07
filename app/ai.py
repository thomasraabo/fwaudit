"""AI recommendations via OpenRouter.

Raw configuration is NEVER sent. Only an anonymised overview: secrets removed, public IPs replaced,
comments/hostnames removed and (optionally) object and policy names replaced with codes.
Free models on OpenRouter log prompts at the provider.
"""
import json
import re
import time
import urllib.error
import urllib.request

from anonymize import IpMapper
from checks import Resolver, policies
from nis2 import AREAS
from overview import policy_table

API = "https://openrouter.ai/api/v1"
UA = "fwaudit/1.0 (self-hosted)"
# Chosen December 2026: large context window, good at long structured input and JSON answers.
# The fallback is OpenRouter's free router, which picks whichever free model is available right now.
DEFAULT_MODEL = "nvidia/nemotron-3-ultra-550b-a55b:free"
FALLBACK_MODEL = "openrouter/free"
FREE_ROUTER = "openrouter/free"
MAX_PROMPT_CHARS = 120_000
PERSON_CHECKS = {"VPN-008", "ADM-003", "ADM-004", "ADM-005"}


class AIError(Exception):
    pass


class Namer:
    """Replaces names with codes (strict anonymisation)."""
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


def _anon_sdwan(sd, nm, ipm):
    if not sd:
        return None
    return {"members": [{"interface": nm(m["interface"] or "", "if"), "zone": nm(m["zone"] or "", "zone"),
                         "gateway": ipm.text(m["gateway"] or "")} for m in sd["members"]],
            "health_checks": [{"name": nm(h["name"], "hc"), "targets": len(h["servers"]), "protocol": h["protocol"],
                               "members": h["members"], "slas": h["slas"]} for h in sd["health_checks"]],
            "rules": [{"mode": r["mode"]} for r in sd["rules"]]}


def build_context(audit, strict=False):
    ipm = IpMapper()
    nm = Namer(strict)
    people = Namer(True)  # user and admin names are personal data and are never sent
    ssid_codes = Namer(True)  # SSIDs often contain the company name, so they are always replaced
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
                f"{' port ' + e.get('extport', '') if e.get('portforward') == 'enable' else ' (all ports)'}"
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
            "sdwan": _anon_sdwan(v.get("sdwan_detail"), nm, ipm),
            "advpn": [{"name": nm(t["name"], "vpn"), "role": t["role"]} for t in v.get("advpn") or []],
            "bgp": v.get("bgp"),
            "wifi": None if not v.get("wifi") else {
                "aps": v["wifi"]["aps"],
                "ssids": [{"name": ssid_codes(s["ssid"], "ssid"), "interface": nm(s["name"], "if"),
                           "security": s["security"], "guest": s["guest"], "vlan": s["vlan"],
                           "local_bridging": s["local_bridging"], "hidden": not s["broadcast"]}
                          for s in v["wifi"]["ssids"]]},
            "switches": None if not v.get("switches") else {
                "count": len(v["switches"]), "ports": sum(s["ports"] for s in v["switches"])},
        })
    ctx_out["config_sections"] = [f"{i['section']}={i['entries']}" for i in ov.get("inventory", [])][:400]
    rt = getattr(audit, "runtime", None)
    if rt:
        aps = rt.get("aps") or []
        ctx_out["live"] = {
            "aps_total": len(aps), "aps_online": sum(1 for a in aps if a["online"]),
            "ap_firmware": sorted({a["firmware"] for a in aps if a["firmware"]}),
            "radios": [{"band": r["band"], "channel": r["channel"], "util": r["util"], "clients": r["clients"],
                        "noise": r["noise"]} for a in aps for r in a["radios"]][:200],
            "clients": None if not rt.get("clients") else {
                k: rt["clients"].get(k) for k in ("total", "users", "iot", "mesh", "by_band", "weak", "with_signal",
                                                  "low_snr")},
            "rogue_aps": None if rt.get("rogues") is None else {
                "total": len(rt["rogues"]),
                "unclassified": sum(1 for r in rt["rogues"] if r["status"] not in ("accepted", "suppressed")),
                "on_wire": sum(1 for r in rt["rogues"] if r["on_wire"])},
            "ap_uplinks_mbps": [a["uplink"]["speed"] for a in aps if a.get("uplink")],
            "switches": None if rt.get("switches") is None else {
                "total": len(rt["switches"]), "online": sum(1 for s in rt["switches"] if s["online"]),
                "ports": [{"up": sum(1 for p in s.get("ports") or [] if p["up"]),
                           "total": len(s.get("ports") or []),
                           "slow_or_half": sum(1 for p in s.get("ports") or [] if p["up"] and not p["infra"]
                                               and (p["speed"] < 1000 or p["duplex"] == "half")),
                           "poe_used_w": s.get("poe_used"), "poe_budget_w": s.get("poe_budget")}
                          for s in rt["switches"]]},
        }
    def t(s):
        s = nm.text(ipm.text(s))
        return re.sub(r" «[^»]*»", "", s) if strict else s  # policy names
    findings = [{"id": f.check, "severity": f.severity, "title": t(f.title),
                 "objects": [people(o, "user") if f.check in PERSON_CHECKS
                             else ssid_codes(o, "ssid") if f.check.startswith(("WIFI", "WRT"))
                             else t(o) for o in f.objects[:15]]}
                for f in audit.findings]
    return ctx_out, findings


SYSTEM = (
    "You are a senior security consultant specialising in Fortinet FortiGate (NSE 7 level) and NIS2. You "
    "audit firewall configurations for European organisations. You follow Fortinet's best practice and "
    "hardening guide as well as the CIS benchmark for FortiGate. You write clear, concrete English without "
    "filler. You never invent facts: if something cannot be seen in the data, say so. CLI must be valid "
    "FortiOS syntax for the given version.")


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
        "Here is an anonymised overview of a FortiGate configuration and the findings our rule engine has "
        "already produced. The policies are listed in evaluation order.\n\n" + body + "\n\n"
        "Task:\n"
        "1. Understand the architecture: zones, segmentation, published services, VPN and ADVPN overlay, SD-WAN "
        "and routing, Wi-Fi (SSIDs, guest separation, AP management), FortiSwitch access layer, administration. "
        "If 'live' data is present, use it too (AP status, channels and load, clients, rogue APs, switch status). "
        "'config_sections' lists every section in the configuration.\n"
        "2. Find improvements the rule engine has NOT found (e.g. missing segmentation between internal "
        "networks, policies that can be consolidated, server networks with free internet access, missing "
        "local-in policy, missing geo-blocking of published services, SD-WAN, ZTNA opportunities). Do not "
        "repeat the existing findings.\n"
        "3. Pick the TOP 5 actions overall (exactly 5, most important first), justified by risk. Each one is "
        "a concrete action a consultant can carry out, not a general principle.\n"
        f"4. Assess NIS2 Article 21(2) ({areas}) based on what the configuration can show. "
        "Status: ok, partial, missing or cannot_assess.\n"
        "5. Write a management summary for a non-technical manager.\n\n"
        "Writing rules (strict, the text is shown directly in a customer report):\n"
        "- management_summary: 3 to 5 short sentences, at most 90 words in total. State the overall "
        "condition, the biggest risk and what to do first. No jargon, no lists.\n"
        "- architecture: 2 to 4 short sentences, at most 70 words.\n"
        "- top5 title: an imperative action, at most 10 words (e.g. \"Remove the SSH publication to the "
        "internet\"). why: one sentence, at most 25 words. how: one or two sentences, at most 40 words.\n"
        "- additional_findings: at most 6 items. detail and recommendation: one sentence each.\n"
        "- quick_wins: at most 5 items, each at most 15 words.\n"
        "- nis2 comment: at most 20 words.\n"
        "- Never include your reasoning, drafts, notes about these rules, word counts or remarks about JSON. "
        "Write only the final text inside the JSON values.\n\n"
        "Answer ONLY with one JSON object of the form:\n"
        '{"management_summary":"...","architecture":"...",'
        '"top5":[{"title":"...","why":"...","how":"...","effort":"low|medium|high","nis2":["i"],'
        '"related":["FW-001"]}],'
        '"additional_findings":[{"title":"...","severity":"critical|high|medium|low","detail":"...",'
        '"recommendation":"...","cli":"FortiOS CLI or empty string"}],'
        '"nis2":[{"area":"a","status":"ok|partial|missing|cannot_assess","comment":"..."}],'
        '"quick_wins":["..."]}')


def _post(body, key, timeout=130):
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
    # Only real free variants (":free") and the free router; zero-priced previews/stealth models are left out
    free = [m for m in data if (m.get("id", "").endswith(":free") or m.get("id") == FREE_ROUTER)
            and str(m.get("pricing", {}).get("prompt")) in ("0", "0.0")
            and str(m.get("pricing", {}).get("completion")) in ("0", "0.0")
            and (m.get("context_length") or 0) >= 64000
            and "text" in ((m.get("architecture") or {}).get("output_modalities") or ["text"])]
    return sorted(({"id": m["id"], "name": m.get("name") or m["id"], "context": m.get("context_length")}
                   for m in free), key=lambda m: m["name"].lower())


ERRORS = {
    401: "The OpenRouter key does not work. Check it under Settings.",
    402: "There is not enough credit on the OpenRouter account for that model.",
    403: "OpenRouter rejected the request (check the privacy settings for free models on openrouter.ai).",
    404: "The model no longer exists on OpenRouter. Choose another one under Settings.",
    429: "The free models are busy right now (rate limited by the provider). Try again in a minute.",
}


def parse_json(text):
    text = re.sub(r"(?s)<think>.*?</think>", "", text or "").strip()
    text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text)
    start = text.find("{")
    if start < 0:
        raise AIError("The AI answer contained no JSON.")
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
    raise AIError("The AI answer was not valid JSON. Try again or choose another model.")


# Sentences where the model talks about its own output instead of the firewall ("Now producing the final JSON")
_META = re.compile(
    r"\b(json|internal reasoning|reasoning|sentence count|word count|\d+\s*-\s*\d+\s+sentences?|"
    r"this (text|summary|section) (is|will|was)|summary field|end of summary|final answer|as an ai|"
    r"the above is|truncated|here is the|i will|i have|let me|now producing|requirement(s)? above)\b", re.I)
_SENT = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9\"'(])")


def sentences(text):
    text = re.sub(r"\s+", " ", text or "").strip()
    return [x.strip() for x in _SENT.split(text) if x.strip()] if text else []


def tidy(text, max_sentences, max_chars):
    """Keep the first real sentences, drop the model's remarks about itself, and cap the length."""
    keep = [x for x in sentences(text) if not _META.search(x)][:max_sentences]
    out = " ".join(keep)
    if len(out) > max_chars:
        cut = out[:max_chars].rsplit(" ", 1)[0].rstrip(",;:")
        out = cut + "…"
    return out


def short(text, max_chars):
    text = re.sub(r"\s+", " ", text or "").strip()
    if _META.search(text) and len(sentences(text)) > 1:
        text = tidy(text, 3, max_chars)
    return text if len(text) <= max_chars else text[:max_chars].rsplit(" ", 1)[0].rstrip(",;:.") + "…"


EFFORT = {"low": "low", "lav": "low", "medium": "medium", "middel": "medium", "moderate": "medium",
          "high": "high", "høj": "high"}


def clean(res):
    """Make the AI answer short and readable, and always shaped as the template expects."""
    def s(v):
        return v if isinstance(v, str) else ("" if v is None else str(v))

    def lst(v):
        return v if isinstance(v, list) else []
    sev_ok = {"critical", "high", "medium", "low"}
    top = lst(res.get("top5")) or lst(res.get("priorities")) or lst(res.get("top_5"))
    top5 = []
    for p in top:
        if not isinstance(p, dict) or not s(p.get("title")).strip():
            continue
        top5.append({"title": short(s(p.get("title")), 90), "why": short(s(p.get("why")), 220),
                     "how": short(s(p.get("how")), 320),
                     "effort": EFFORT.get(s(p.get("effort")).strip().lower(), ""),
                     "nis2": [s(x).strip("() ").lower()[:1] for x in lst(p.get("nis2")) if s(x).strip()][:4],
                     "related": [s(x) for x in lst(p.get("related")) if re.match(r"^[A-Z]{2,4}-\d{3}$", s(x))][:4]})
        if len(top5) == 5:
            break
    return {
        "management_summary": tidy(s(res.get("management_summary")), 5, 700),
        "architecture": tidy(s(res.get("architecture")), 4, 500),
        "top5": top5,
        "additional_findings": [{"title": short(s(p.get("title")), 100),
                                 "severity": s(p.get("severity")).lower()
                                 if s(p.get("severity")).lower() in sev_ok else "medium",
                                 "detail": short(s(p.get("detail")), 300),
                                 "recommendation": short(s(p.get("recommendation")), 300),
                                 "cli": s(p.get("cli"))[:3000]}
                                for p in lst(res.get("additional_findings"))
                                if isinstance(p, dict) and s(p.get("title")).strip()][:6],
        "nis2": [{"area": s(p.get("area")).strip("() ").lower()[:1], "status": s(p.get("status")),
                  "comment": short(s(p.get("comment")), 160)} for p in lst(res.get("nis2")) if isinstance(p, dict)],
        "quick_wins": [short(s(x), 140) for x in lst(res.get("quick_wins")) if s(x).strip()][:5],
    }


MAX_MODELS = 6  # how many models to try in total before giving up
TIME_BUDGET = 150  # seconds; no new model is started after this
DAILY_LIMIT = ("OpenRouter's daily limit for free models has been used up on this key (about 50 requests a day "
               "without credits, 1000 a day once at least 10 USD of credits has been bought). Try again tomorrow, "
               "add credits on openrouter.ai, or choose a paid model under Settings.")


def _error_text(e):
    """The error message OpenRouter put in the body of an HTTP error, if any."""
    try:
        data = json.loads(e.read().decode(errors="replace"))
        err = data.get("error") or {}
        meta = err.get("metadata") or {}
        return " ".join(str(x) for x in (err.get("message"), meta.get("raw"), meta.get("provider_name")) if x)
    except Exception:
        return ""


def _daily_limit(text):
    t = (text or "").lower()
    return "per-day" in t or "per day" in t or "free-models-per-day" in t


def _more_free_models():
    """Other free models when the chosen ones are busy: the free router first, then largest context first."""
    try:
        ids = [m["id"] for m in sorted(free_models(), key=lambda m: -(m.get("context") or 0))]
    except Exception:
        ids = []
    return [FREE_ROUTER] + [i for i in ids if i != FREE_ROUTER]


def analyse(audit, api_key, model=None, fallback=None, strict=False, post=_post, more_models=_more_free_models):
    """Tries the chosen model, then the fallback, then (if those are busy) other free models."""
    if not api_key:
        raise AIError("There is no OpenRouter key. Add it under Settings.")
    ctx, findings = build_context(audit, strict)
    msgs = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": prompt(ctx, findings)}]
    queue = list(dict.fromkeys(m for m in (model or DEFAULT_MODEL, fallback or FALLBACK_MODEL) if m))
    tried, busy, last, extended = [], [], None, False
    started = time.monotonic()
    while queue and len(tried) < MAX_MODELS:
        if tried and time.monotonic() - started > TIME_BUDGET:
            break  # stay well inside the web server's 300 s timeout
        m = queue.pop(0)
        tried.append(m)
        body = {"model": m, "temperature": 0.2, "max_tokens": 8000, "messages": msgs,
                "response_format": {"type": "json_object"}}
        retry_other = False
        try:
            try:
                resp = post(body, api_key)
            except urllib.error.HTTPError as e:
                if e.code != 400:
                    raise
                body.pop("response_format")  # not all free models support it
                resp = post(body, api_key)
            if "error" in resp:
                err = resp["error"] or {}
                code = err.get("code")
                text = f"{err.get('message', '')} {(err.get('metadata') or {}).get('raw', '')}"
                if code == 429 and _daily_limit(text):
                    raise AIError(DAILY_LIMIT)
                last = AIError(ERRORS.get(code, f"The model {m} returned an error."))
                retry_other = True
            else:
                text = resp["choices"][0]["message"].get("content") or ""
                out = clean(parse_json(text))
                out["model"] = m
                if len(tried) > 1:
                    out["note"] = "Answered by " + m + " because " + ", ".join(tried[:-1]) + " did not answer."
                return out
        except urllib.error.HTTPError as e:
            text = _error_text(e)
            if e.code == 429 and _daily_limit(text):
                raise AIError(DAILY_LIMIT)
            last = AIError(ERRORS.get(e.code, f"OpenRouter answered with error {e.code}."))
            if e.code in (401, 402):
                break
            retry_other = e.code in (404, 408, 429, 500, 502, 503, 504)
        except (urllib.error.URLError, TimeoutError):
            last = AIError("Could not connect to OpenRouter. Try again later.")
            retry_other = True
        except (KeyError, IndexError, TypeError):
            last = AIError("OpenRouter did not return a usable answer.")
            retry_other = True
        except AIError as e:
            if str(e) == DAILY_LIMIT:
                raise
            last = e
            retry_other = True
        if retry_other:
            busy.append(m)
            if not queue and not extended:
                extended = True
                queue = [x for x in more_models() if x not in tried]
    if last is not None and busy and len(tried) > 1:
        raise AIError(f"{last} Tried {len(tried)} models: {', '.join(tried)}.")
    raise last or AIError("The AI analysis failed.")
