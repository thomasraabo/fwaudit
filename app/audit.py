"""Ties it all together: parsing, checks, overview, score and comparison."""
import math

import checks
import overview
import runtime
from catalog import features, results
from fortiparse import header_info, parse
from nis2 import SEV_WEIGHT, SEVERITIES, coverage


class Audit:
    def __init__(self, text, filename="", hits=None, runtime_data=None):
        self.text = text
        self.filename = filename
        self.root, self.header = parse(text)
        self.info = header_info(self.header)
        self.ctxs, findings = checks.run_all(self.root, self.info)
        self.hits = hits
        self.runtime = runtime_data
        if hits:
            import hitcounts
            findings += hitcounts.check_hits(self.ctxs, hits)
        if runtime_data:
            findings += runtime.check(self.ctxs, runtime_data, self.info.get("version"))
        self.findings = sorted(findings, key=lambda f: (SEVERITIES.index(f.severity), f.check))
        self.overview = overview.build(self.root, self.header, self.info, self.ctxs)
        self.features = features(self.ctxs)
        if runtime.has_wifi(runtime_data):
            self.features.add("wifi_live")
        if runtime.has_switch(runtime_data):
            self.features.add("switch_live")
        self.results = results(self.findings, bool(hits), self.features)
        self.nis2 = coverage([f for f in self.findings if f.severity != "info"])
        self.score, self.grade = score(self.findings)

    def by_fp(self):
        return {f.fp: f for f in self.findings}

    def counts(self):
        return {s: sum(1 for f in self.findings if f.severity == s) for s in SEVERITIES}

    def top(self, n=5):
        """'Fix first': highest severity, and for equal severity the easy (auto) ones before the hard ones."""
        order = {"auto": 0, "optional": 1, "manual": 2}
        cand = [f for f in self.findings if f.severity in ("critical", "high", "medium")]
        return sorted(cand, key=lambda f: (SEVERITIES.index(f.severity), order[f.fix_mode]))[:n]


def score(findings):
    worst = {}
    for f in findings:
        w = SEV_WEIGHT[f.severity]
        worst[f.check] = max(worst.get(f.check, 0), w)
    # Decaying curve: one critical gives about 88, and a very bad config does not simply end at 0
    s = round(100 * math.exp(-sum(worst.values()) / 120))
    grade = "A" if s >= 90 else "B" if s >= 75 else "C" if s >= 60 else "D" if s >= 40 else "E"
    return s, grade


def _items(findings):
    out = {}
    for f in findings:
        objs = f.objects or [f.title]
        for o in objs:
            out[(f.check, f.vdom, o)] = f
    return out


def compare(current, previous):
    """What has been fixed, and what is new, since the previous config."""
    cur, prev = _items(current.findings), _items(previous.findings)
    fixed = sorted({(k[0], prev[k].title if len(prev[k].objects) <= 1 else f"{k[2]}: {prev[k].title}")
                    for k in prev if k not in cur})
    new = sorted({(k[0], cur[k].title if len(cur[k].objects) <= 1 else f"{k[2]}: {cur[k].title}")
                  for k in cur if k not in prev})
    return {"fixed": fixed, "new": new, "prev_score": previous.score, "prev_grade": previous.grade,
            "prev_version": previous.info.get("version")}
