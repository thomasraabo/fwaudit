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


def build_context(audit, strict=False):
    ipm = IpMapper()
    nm = Namer(strict)
    people = Namer(True)  # user and admin names are personal data and are never sent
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
        })
    def t(s):
        s = nm.text(ipm.text(s))
        return re.sub(r" «[^»]*»", "", s) if strict else s  # policy names
    findings = [{"id": f.check, "severity": f.severity, "title": t(f.title),
                 "objects": [people(o, "user") if f.check in PERSON_CHECKS else t(o) for o in f.objects[:15]]}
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
        "1. Understand the architecture: zones, segmentation, published services, VPN, administration.\n"
        "2. Find improvements the rule engine has NOT found (e.g. missing segmentation between internal "
        "networks, policies that can be consolidated, server networks with free internet access, missing "
        "local-in policy, missing geo-blocking of published services, SD-WAN, ZTNA opportunities). Do not "
        "repeat the existing findings.\n"
        "3. Prioritise the 5-8 most important actions overall, justified by risk.\n"
        f"4. Assess NIS2 Article 21(2) ({areas}) based on what the configuration can show. "
        "Status: ok, partial, missing or cannot_assess.\n"
        "5. Write a short management summary (3-5 sentences, no technical jargon).\n\n"
        "Answer ONLY with one JSON object of the form:\n"
        '{"management_summary":"...","architecture":"short technical description of the design",'
        '"priorities":[{"title":"...","why":"...","how":"...","effort":"low|medium|high","nis2":["i"],'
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


def clean(res):
    """Make sure the structure is always as expected, so the template does not fail."""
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
