"""fwaudit: upload a FortiGate/FortiManager configuration and get a report, recommendations and fixes.

Nothing is stored on disk. An audit is kept in memory for STORE_TTL seconds and then disappears.
"""
import csv
import datetime
import hmac
import io
import json
import os
import re
import secrets
import threading
import time

from flask import (Flask, Response, abort, g, jsonify, redirect, render_template, request, session, url_for)

import ai
import remediate
import runtime
from brand import BRAND
from audit import Audit, compare
from fortiparse import ParseError
from hitcounts import HitError, parse_hits
from nis2 import AREAS, SEV_LABEL, SEVERITIES

VERSION = "1.5.2"
STORE_TTL = int(os.environ.get("STORE_TTL", "3600"))
MAX_UPLOAD = 15 * 1024 * 1024
DATA_DIR = os.environ.get("DATA_DIR", "/data")
SETTINGS_FILE = os.path.join(DATA_DIR, "settings.json")

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD * 2
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict",
                  SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE") == "1")
if os.environ.get("BEHIND_PROXY") == "1":
    from werkzeug.middleware.proxy_fix import ProxyFix
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

_store, _lock = {}, threading.Lock()
_rate, _rate_lock = {}, threading.Lock()

STATUS_LABEL = {"open": "Open", "fix": "To be fixed", "accepted": "Accepted risk", "na": "Not applicable"}

# Every output the report offers: label, file suffix, mime type, how it is previewed
OUTPUTS = {
    "report": ("Report (HTML)", "report.html", "text/html; charset=utf-8", "frame"),
    "pdf": ("Report (PDF)", "report.pdf", "application/pdf", "frame"),
    "script": ("Change script", "changes.txt", "text/plain; charset=utf-8", "text"),
    "rollback": ("Rollback", "rollback.txt", "text/plain; charset=utf-8", "text"),
    "config": ("Corrected config", "corrected.conf", "text/plain; charset=utf-8", "text"),
    "plan": ("Change plan", "change-plan.txt", "text/plain; charset=utf-8", "text"),
    "csv": ("CSV", "findings.csv", "text/csv; charset=utf-8", "table"),
    "json": ("JSON", "audit.json", "application/json; charset=utf-8", "text"),
}


# ---------- store and rate limiting ----------

def put(entry):
    rid = secrets.token_urlsafe(16)
    now = time.time()
    with _lock:
        for k in [k for k, v in _store.items() if now - v["created"] > STORE_TTL]:
            del _store[k]
        if len(_store) >= 300:
            del _store[min(_store, key=lambda k: _store[k]["created"])]
        entry["created"] = now
        _store[rid] = entry
    return rid


def get(rid):
    with _lock:
        e = _store.get(rid)
        if not e or time.time() - e["created"] > STORE_TTL:
            _store.pop(rid, None)
            abort(404)
        return e


def limited(kind, limit, window):
    ip = request.remote_addr or "?"
    now = time.time()
    with _rate_lock:
        hits = [t for t in _rate.get((kind, ip), []) if now - t < window]
        if len(hits) >= limit:
            _rate[(kind, ip)] = hits
            return True
        hits.append(now)
        _rate[(kind, ip)] = hits
        if len(_rate) > 5000:
            _rate.clear()
    return False


# ---------- settings ----------

def settings():
    s = {"openrouter_key": os.environ.get("OPENROUTER_API_KEY", ""), "model": ai.DEFAULT_MODEL,
         "fallback_model": ai.FALLBACK_MODEL}
    try:
        with open(SETTINGS_FILE) as f:
            s.update({k: v for k, v in json.load(f).items() if v})
    except (OSError, ValueError):
        pass
    # Earlier default models that OpenRouter has since removed from the free list
    if s.get("model") in RETIRED_DEFAULTS:
        s["model"] = ai.DEFAULT_MODEL
    if s.get("fallback_model") in RETIRED_DEFAULTS:
        s["fallback_model"] = ai.FALLBACK_MODEL
    return s


RETIRED_DEFAULTS = {"nvidia/nemotron-3-super-120b-a12b:free", "google/gemma-4-31b-it:free"}


def save_settings(s):
    os.makedirs(DATA_DIR, exist_ok=True)
    tmp = SETTINGS_FILE + ".tmp"
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        json.dump(s, f)
    os.replace(tmp, SETTINGS_FILE)


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(24)
    return session["csrf"]


def check_csrf():
    if not hmac.compare_digest(request.form.get("csrf", ""), session.get("csrf", "-")):
        abort(400)


app.jinja_env.globals.update(csrf_token=csrf_token, BRAND=BRAND, SEV_LABEL=SEV_LABEL, AREAS=AREAS,
                             VERSION=VERSION, SEVERITIES=SEVERITIES, MODE_LABEL=remediate.MODE_LABEL,
                             STATUS_LABEL=STATUS_LABEL, OUTPUTS=OUTPUTS, sentences=ai.sentences)


@app.after_request
def headers(resp):
    # Previews of the report and PDF are shown in a frame on our own page
    ancestors = "'self'" if g.get("frameable") else "'none'"
    resp.headers.setdefault("Content-Security-Policy",
                            "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                            f"script-src 'self'; frame-ancestors {ancestors}; base-uri 'none'; form-action 'self'")
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"
    return resp


# ---------- upload ----------

def _decode(raw):
    for enc in ("utf-8-sig", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", "replace")


def _read(field):
    f = request.files.get(field)
    if not f or not f.filename:
        return None, None
    raw = f.read(MAX_UPLOAD + 1)
    if len(raw) > MAX_UPLOAD:
        raise ValueError("The file is larger than 15 MB.")
    return _decode(raw), f.filename


def do_upload():
    text, name = _read("config")
    if not text:
        text = request.form.get("config_text", "")
        name = "pasted text"
    if not text.strip():
        raise ValueError("Choose a configuration file.")
    hits = None
    htext, _ = _read("hits")
    if htext:
        hits = parse_hits(htext)
    live = None
    rtext, _ = _read("runtime")
    if rtext:
        live = runtime.parse(rtext)
    a = Audit(text, name, hits, live)
    cmp_ = None
    ptext, pname = _read("previous")
    if ptext:
        cmp_ = compare(a, Audit(ptext, pname))
    meta = {"customer": request.form.get("customer", "")[:120].strip(),
            "consultant": request.form.get("consultant", "")[:120].strip(),
            "device": a.overview.get("hostname") or a.info.get("model") or "", "change": ""}
    return put({"audit": a, "meta": meta, "compare": cmp_, "ai": None, "state": {}})


@app.get("/")
def index():
    return render_template("index.html", ttl=STORE_TTL // 60)


@app.post("/upload")
def upload():
    if limited("upload", 30, 600):
        return render_template("index.html", error="Too many uploads. Wait a few minutes.",
                               ttl=STORE_TTL // 60), 429
    try:
        rid = do_upload()
    except (ParseError, HitError, ValueError) as e:
        return render_template("index.html", error=str(e), ttl=STORE_TTL // 60), 400
    except RecursionError:
        return render_template("index.html", error="The configuration is nested too deeply.",
                               ttl=STORE_TTL // 60), 400
    return redirect(url_for("report", rid=rid))


@app.post("/api/upload")
def api_upload():
    """Used by the collector scripts."""
    if limited("upload", 30, 600):
        return jsonify(error="Too many uploads."), 429
    try:
        rid = do_upload()
    except (ParseError, HitError, ValueError) as e:
        return jsonify(error=str(e)), 400
    return jsonify(url=url_for("report", rid=rid), id=rid)


@app.errorhandler(413)
def too_big(_):
    return render_template("index.html", error="The file is too large (max 15 MB).", ttl=STORE_TTL // 60), 413


@app.errorhandler(404)
def not_found(_):
    return render_template("index.html", error="The report no longer exists. Reports are deleted automatically "
                           f"after {STORE_TTL // 60} minutes. Please upload again.", ttl=STORE_TTL // 60), 404


# ---------- report ----------

def long_date(d):
    return d.strftime("%d %B %Y").lstrip("0")


def _ctx(rid, e, export=False):
    a = e["audit"]
    cats = {}
    for f in a.findings:
        cats.setdefault(f.category, []).append(f)
    from checks import CATEGORIES
    return dict(rid=rid, a=a, meta=e["meta"], cmp=e["compare"], ai_result=e["ai"], counts=a.counts(),
                top=a.top(), cats=[(c, cats[c]) for c in CATEGORIES if c in cats], export=export,
                checklist=[(c, [r for r in a.results if r["category"] == c]) for c in CATEGORIES
                           if any(r["category"] == c for r in a.results)],
                state=e.get("state", {}), today=datetime.date.today().isoformat(),
                today_long=long_date(datetime.date.today()),
                expires=int((e["created"] + STORE_TTL - time.time()) // 60))


@app.get("/r/<rid>")
def report(rid):
    return render_template("report.html", **_ctx(rid, get(rid)))


@app.post("/r/<rid>/ai")
def run_ai(rid):
    e = get(rid)
    if limited("ai", 10, 3600):
        return jsonify(error="Too many AI analyses from your address. Try again shortly."), 429
    s = settings()
    try:
        res = ai.analyse(e["audit"], s["openrouter_key"], s.get("model"), s.get("fallback_model"),
                         strict=request.form.get("strict") == "1")
    except ai.AIError as ex:
        return jsonify(error=str(ex)), 502
    e["ai"] = res
    return jsonify(res)


def _state_from_form(e):
    a = e["audit"]
    fps = {f.fp for f in a.findings}
    sel = {fp for fp in request.form.getlist("sel") if fp in fps}
    status = {fp: request.form.get(f"status_{fp}", "open") for fp in fps}
    notes = {fp: request.form.get(f"note_{fp}", "")[:2000].strip() for fp in fps}
    for k in ("customer", "consultant", "change", "device"):
        if k in request.form:
            e["meta"][k] = request.form.get(k, "")[:120].strip()
    e["state"] = {"sel": sel, "status": status, "notes": notes}
    return sel, status, notes


def _saved_state(e):
    """The selection last posted from the report, or the defaults (all safe fixes) if none yet."""
    st = e.get("state") or {}
    if "sel" not in st:
        st = {"sel": {f.fp for f in e["audit"].findings if f.fix_mode == "auto"}, "status": {}, "notes": {}}
    return st["sel"], st["status"], st["notes"]


def _fname(e, suffix):
    base = re.sub(r"[^A-Za-z0-9_.-]+", "_", (e["meta"].get("customer") or "") + "_" +
                  (e["meta"].get("device") or "fortigate")).strip("_") or "fwaudit"
    return f"{base}_{datetime.date.today().isoformat()}_{suffix}"


def _csv_rows(a, status, notes):
    rows = [["ID", "Check", "Severity", "Category", "VDOM", "Title", "Objects", "Recommendation", "NIS2",
             "Status", "Note", "Fix"]]
    for f in a.findings:
        rows.append([f.fp, f.check, SEV_LABEL[f.severity], f.category, f.vdom or "", f.title,
                     ", ".join(f.objects), f.fix, ",".join(f.nis2), STATUS_LABEL.get(status.get(f.fp), "Open"),
                     notes.get(f.fp, ""), remediate.MODE_LABEL[f.fix_mode]])
    return rows


def _report_html(rid, e):
    css = open(os.path.join(app.static_folder, "style.css"), encoding="utf-8").read()
    return render_template("report.html", css=css, **_ctx(rid, e, export=True))


def build_output(rid, e, kind, sel, status, notes):
    """Returns the body (str or bytes) of one output."""
    a = e["audit"]
    # findings marked 'accepted risk' or 'not applicable' are left out of the changes
    fix_sel = {fp for fp in sel if status.get(fp) not in ("accepted", "na")}
    if kind == "script":
        s, rb = remediate.script(a.findings, fix_sel, e["meta"], a.root)
        return s + "\n" + rb
    if kind == "rollback":
        return remediate.script(a.findings, fix_sel, e["meta"], a.root)[1]
    if kind == "config":
        return remediate.full_config(a.text, a.findings, fix_sel)[0]
    if kind == "plan":
        return remediate.change_plan(a.findings, fix_sel, e["meta"], notes)
    if kind == "csv":
        buf = io.StringIO()
        csv.writer(buf, delimiter=";").writerows(_csv_rows(a, status, notes))
        return "﻿" + buf.getvalue()
    if kind == "json":
        data = {"tool": f"fwaudit {VERSION}", "date": datetime.date.today().isoformat(), "meta": e["meta"],
                "device": {k: a.overview[k] for k in ("model", "version", "build", "hostname", "ha", "vdoms")},
                "score": a.score, "grade": a.grade,
                "findings": [{**f.to_dict(), "status": status.get(f.fp, "open"), "note": notes.get(f.fp, "")}
                             for f in a.findings], "ai": e["ai"], "compare": e["compare"]}
        return json.dumps(data, ensure_ascii=False, indent=2)
    if kind == "report":
        return _report_html(rid, e)
    if kind == "pdf":
        try:
            from weasyprint import HTML
        except (ImportError, OSError):
            abort(503, "PDF generation is not available on this server.")
        return HTML(string=_report_html(rid, e), base_url=request.host_url).write_pdf()
    abort(404)


def _file(body, name, mime, inline=False):
    disp = "inline" if inline else "attachment"
    return Response(body, mimetype=mime.split(";")[0], headers={
        "Content-Disposition": f'{disp}; filename="{name}"', "Content-Type": mime})


@app.post("/r/<rid>/export/<kind>")
def export(rid, kind):
    """Direct download (also used by scripts)."""
    if kind not in OUTPUTS:
        abort(404)
    e = get(rid)
    sel, status, notes = _state_from_form(e)
    _, suffix, mime, _ = OUTPUTS[kind]
    return _file(build_output(rid, e, kind, sel, status, notes), _fname(e, suffix), mime)


@app.post("/r/<rid>/view/<kind>")
def view(rid, kind):
    """Shows the output on a page, with a button to download it as a file."""
    if kind not in OUTPUTS:
        abort(404)
    e = get(rid)
    sel, status, notes = _state_from_form(e)
    label, suffix, mime, how = OUTPUTS[kind]
    body, rows = None, None
    if how == "text":
        body = build_output(rid, e, kind, sel, status, notes)
    elif how == "table":
        rows = _csv_rows(e["audit"], status, notes)
    return render_template("view.html", rid=rid, kind=kind, label=label, how=how, body=body, rows=rows,
                           filename=_fname(e, suffix), meta=e["meta"],
                           expires=int((e["created"] + STORE_TTL - time.time()) // 60))


@app.get("/r/<rid>/file/<kind>")
def file(rid, kind):
    """The file for the selection last made on the report. ?inline=1 shows it in the preview frame."""
    if kind not in OUTPUTS:
        abort(404)
    e = get(rid)
    sel, status, notes = _saved_state(e)
    _, suffix, mime, _ = OUTPUTS[kind]
    inline = request.args.get("inline") == "1"
    if inline:
        g.frameable = True
    return _file(build_output(rid, e, kind, sel, status, notes), _fname(e, suffix), mime, inline)


@app.errorhandler(503)
def unavailable(ex):
    return Response(getattr(ex, "description", "Unavailable"), 503, mimetype="text/plain")


# ---------- settings page ----------

def admin_ok():
    return session.get("admin") is True


@app.route("/settings", methods=["GET", "POST"])
def settings_page():
    pw = os.environ.get("FWAUDIT_ADMIN_PASSWORD", "")
    msg = err = None
    if request.method == "POST":
        check_csrf()
        if request.form.get("action") == "login":
            if limited("login", 5, 900):
                err = "Too many attempts. Wait 15 minutes."
            elif pw and hmac.compare_digest(request.form.get("password", ""), pw):
                session.clear()
                session["admin"] = True
                csrf_token()
            else:
                err = "Wrong password." if pw else "FWAUDIT_ADMIN_PASSWORD is not set on the server."
        elif request.form.get("action") == "logout":
            session.clear()
        elif admin_ok() and request.form.get("action") == "save":
            s = settings()
            new_key = request.form.get("openrouter_key", "").strip()
            if new_key:
                s["openrouter_key"] = new_key
            if request.form.get("clear_key"):
                s["openrouter_key"] = ""
            s["model"] = (request.form.get("model_custom", "").strip() or request.form.get("model", "").strip()
                          or ai.DEFAULT_MODEL)[:200]
            s["fallback_model"] = request.form.get("fallback_model", "").strip()
            save_settings(s)
            msg = "Saved."
    s = settings()
    models, merr = [], None
    if admin_ok():
        try:
            models = ai.free_models()
        except Exception:
            merr = "Could not fetch the model list from OpenRouter right now."
    return render_template("settings.html", admin=admin_ok(), s=s, has_key=bool(s["openrouter_key"]),
                           key_hint=("…" + s["openrouter_key"][-4:]) if s["openrouter_key"] else "", models=models,
                           merr=merr, msg=msg, err=err, default=ai.DEFAULT_MODEL, fallback=ai.FALLBACK_MODEL)


@app.get("/indstillinger")
def old_settings():
    return redirect(url_for("settings_page"), 301)


# ---------- collectors ----------

COLLECTORS = {
    "windows": ("fwaudit-collect.cmd", "application/octet-stream"),
    "powershell": ("fwaudit-collect.ps1", "text/plain; charset=utf-8"),
    "mac": ("fwaudit-collect.command", "text/plain; charset=utf-8"),
    "python": ("fwaudit-collect.py", "text/x-python; charset=utf-8"),
}

# Double-click launcher for Windows. Windows blocks .ps1 files by default (execution policy), so the .cmd
# extracts the PowerShell script that follows the marker to a temp file and runs it with -ExecutionPolicy
# Bypass for this one run only. Nothing on the PC is changed.
CMD_HEADER = (
    "@echo off\r\n"
    "rem fwaudit collector for Windows. Double-click to run. Nothing to install.\r\n"
    "rem The PowerShell script is embedded below the marker line.\r\n"
    "set \"FWAUDIT_SELF=%~f0\"\r\n"
    "powershell -NoProfile -ExecutionPolicy Bypass -Command \"$s=[IO.File]::ReadAllText($env:FWAUDIT_SELF);"
    " $m='#'+'#FWAUDIT-PS1#'+'#'; $t=Join-Path $env:TEMP ('fwaudit-collect-'+[guid]::NewGuid().ToString('N')+'.ps1');"
    " [IO.File]::WriteAllText($t, $s.Substring($s.IndexOf($m)+$m.Length));"
    " try { & powershell -NoProfile -ExecutionPolicy Bypass -File $t } finally { Remove-Item $t -ErrorAction SilentlyContinue }\"\r\n"
    "exit /b\r\n"
    "##FWAUDIT-PS1##\r\n")


def _collector_body(os_):
    folder = os.path.join(os.path.dirname(__file__), "collector")
    if os_ == "windows":
        with open(os.path.join(folder, "fwaudit-collect.ps1"), encoding="utf-8") as f:
            ps1 = f.read().replace("\r\n", "\n").replace("\n", "\r\n")
        return (CMD_HEADER + ps1).encode("ascii")
    with open(os.path.join(folder, COLLECTORS[os_][0]), "rb") as f:
        return f.read()


@app.get("/collector")
@app.get("/collector/<os_>")
def collector(os_="python"):
    if os_ not in COLLECTORS:
        abort(404)
    name, mime = COLLECTORS[os_]
    return _file(_collector_body(os_), name, mime)


@app.get("/health")
def health():
    return "ok"
