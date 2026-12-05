"""fwaudit: upload en FortiGate/FortiManager-konfiguration og få en rapport, anbefalinger og rettelser.

Intet gemmes på disk. En audit ligger i hukommelsen i STORE_TTL sekunder og forsvinder derefter.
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

from flask import (Flask, Response, abort, jsonify, redirect, render_template, request, session, url_for)

import ai
import remediate
from brand import BRAND
from audit import Audit, compare
from fortiparse import ParseError
from hitcounts import HitError, parse_hits
from nis2 import AREAS, SEV_DA, SEVERITIES

VERSION = "1.1.0"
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


# ---------- lager og hastighedsbegrænsning ----------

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


# ---------- indstillinger ----------

def settings():
    s = {"openrouter_key": os.environ.get("OPENROUTER_API_KEY", ""), "model": ai.DEFAULT_MODEL,
         "fallback_model": ai.FALLBACK_MODEL}
    try:
        with open(SETTINGS_FILE) as f:
            s.update({k: v for k, v in json.load(f).items() if v})
    except (OSError, ValueError):
        pass
    return s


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


app.jinja_env.globals.update(csrf_token=csrf_token, BRAND=BRAND, SEV_DA=SEV_DA, AREAS=AREAS, VERSION=VERSION,
                             SEVERITIES=SEVERITIES, MODE_DA=remediate.MODE_DA)


@app.after_request
def headers(resp):
    resp.headers.setdefault("Content-Security-Policy",
                            "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                            "script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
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
        raise ValueError("Filen er større end 15 MB.")
    return _decode(raw), f.filename


def do_upload():
    text, name = _read("config")
    if not text:
        text = request.form.get("config_text", "")
        name = "indsat tekst"
    if not text.strip():
        raise ValueError("Vælg en konfigurationsfil.")
    hits = None
    htext, _ = _read("hits")
    if htext:
        hits = parse_hits(htext)
    a = Audit(text, name, hits)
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
        return render_template("index.html", error="For mange uploads. Vent et par minutter.",
                               ttl=STORE_TTL // 60), 429
    try:
        rid = do_upload()
    except (ParseError, HitError, ValueError) as e:
        return render_template("index.html", error=str(e), ttl=STORE_TTL // 60), 400
    except RecursionError:
        return render_template("index.html", error="Konfigurationen er for dybt indlejret.", ttl=STORE_TTL // 60), 400
    return redirect(url_for("report", rid=rid))


@app.post("/api/upload")
def api_upload():
    """Bruges af collector-scriptet."""
    if limited("upload", 30, 600):
        return jsonify(error="For mange uploads."), 429
    try:
        rid = do_upload()
    except (ParseError, HitError, ValueError) as e:
        return jsonify(error=str(e)), 400
    return jsonify(url=url_for("report", rid=rid), id=rid)


@app.errorhandler(413)
def too_big(_):
    return render_template("index.html", error="Filen er for stor (højst 15 MB).", ttl=STORE_TTL // 60), 413


@app.errorhandler(404)
def not_found(_):
    return render_template("index.html", error="Rapporten findes ikke længere. Rapporter slettes automatisk "
                           f"efter {STORE_TTL // 60} minutter. Upload igen.", ttl=STORE_TTL // 60), 404


# ---------- rapport ----------

MAANEDER = ["januar", "februar", "marts", "april", "maj", "juni", "juli", "august", "september", "oktober",
            "november", "december"]


def dato(d):
    return f"{d.day}. {MAANEDER[d.month - 1]} {d.year}"

def _ctx(rid, e, export=False):
    a = e["audit"]
    cats = {}
    for f in a.findings:
        cats.setdefault(f.category, []).append(f)
    from checks import CATEGORIES
    return dict(rid=rid, a=a, meta=e["meta"], cmp=e["compare"], ai_result=e["ai"], counts=a.counts(),
                top=a.top(), cats=[(c, cats[c]) for c in CATEGORIES if c in cats], export=export,
                state=e.get("state", {}), today=datetime.date.today().isoformat(), today_long=dato(datetime.date.today()),
                expires=int((e["created"] + STORE_TTL - time.time()) // 60))


@app.get("/r/<rid>")
def report(rid):
    return render_template("report.html", **_ctx(rid, get(rid)))


@app.post("/r/<rid>/ai")
def run_ai(rid):
    e = get(rid)
    if limited("ai", 10, 3600):
        return jsonify(error="For mange AI-analyser fra din adresse. Prøv igen om lidt."), 429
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


def _fname(e, suffix):
    base = re.sub(r"[^A-Za-z0-9_.-]+", "_", (e["meta"].get("customer") or "") + "_" +
                  (e["meta"].get("device") or "fortigate")).strip("_") or "fwaudit"
    return f"{base}_{datetime.date.today().isoformat()}_{suffix}"


def _download(body, name, mime="text/plain; charset=utf-8"):
    return Response(body, mimetype=mime.split(";")[0], headers={
        "Content-Disposition": f'attachment; filename="{name}"', "Content-Type": mime})


@app.post("/r/<rid>/export/<kind>")
def export(rid, kind):
    e = get(rid)
    a = e["audit"]
    sel, status, notes = _state_from_form(e)
    # fund markeret 'accepteret risiko' eller 'ikke relevant' kommer ikke med i ændringer
    fix_sel = {fp for fp in sel if status.get(fp) not in ("accepted", "na")}
    if kind == "script":
        s, rb = remediate.script(a.findings, fix_sel, e["meta"], a.root)
        return _download(s + "\n" + rb, _fname(e, "aendringer.txt"))
    if kind == "rollback":
        _, rb = remediate.script(a.findings, fix_sel, e["meta"], a.root)
        return _download(rb, _fname(e, "rollback.txt"))
    if kind == "config":
        conf, _ = remediate.full_config(a.text, a.findings, fix_sel)
        return _download(conf, _fname(e, "rettet.conf"))
    if kind == "plan":
        return _download(remediate.change_plan(a.findings, fix_sel, e["meta"], notes), _fname(e, "change-plan.txt"))
    if kind == "csv":
        buf = io.StringIO()
        w = csv.writer(buf, delimiter=";")
        w.writerow(["ID", "Kontrol", "Alvor", "Kategori", "VDOM", "Titel", "Objekter", "Anbefaling", "NIS2",
                    "Status", "Note", "Rettelse"])
        st_da = {"open": "Åben", "fix": "Rettes", "accepted": "Accepteret risiko", "na": "Ikke relevant"}
        for f in a.findings:
            w.writerow([f.fp, f.check, SEV_DA[f.severity], f.category, f.vdom or "", f.title,
                        ", ".join(f.objects), f.fix, ",".join(f.nis2), st_da.get(status.get(f.fp), "Åben"),
                        notes.get(f.fp, ""), remediate.MODE_DA[f.fix_mode]])
        return _download("﻿" + buf.getvalue(), _fname(e, "fund.csv"), "text/csv; charset=utf-8")
    if kind == "json":
        data = {"tool": f"fwaudit {VERSION}", "date": datetime.date.today().isoformat(), "meta": e["meta"],
                "device": {k: a.overview[k] for k in ("model", "version", "build", "hostname", "ha", "vdoms")},
                "score": a.score, "grade": a.grade,
                "findings": [{**f.to_dict(), "status": status.get(f.fp, "open"), "note": notes.get(f.fp, "")}
                             for f in a.findings], "ai": e["ai"], "compare": e["compare"]}
        return _download(json.dumps(data, ensure_ascii=False, indent=2), _fname(e, "audit.json"),
                         "application/json; charset=utf-8")
    if kind == "report":
        css = open(os.path.join(app.static_folder, "style.css"), encoding="utf-8").read()
        html = render_template("report.html", css=css, **_ctx(rid, e, export=True))
        return _download(html, _fname(e, "rapport.html"), "text/html; charset=utf-8")
    abort(404)


# ---------- indstillinger ----------

def admin_ok():
    return session.get("admin") is True


@app.route("/indstillinger", methods=["GET", "POST"])
def settings_page():
    pw = os.environ.get("FWAUDIT_ADMIN_PASSWORD", "")
    msg = err = None
    if request.method == "POST":
        check_csrf()
        if request.form.get("action") == "login":
            if limited("login", 5, 900):
                err = "For mange forsøg. Vent 15 minutter."
            elif pw and hmac.compare_digest(request.form.get("password", ""), pw):
                session.clear()
                session["admin"] = True
                csrf_token()
            else:
                err = "Forkert kode." if pw else "FWAUDIT_ADMIN_PASSWORD er ikke sat på serveren."
        elif request.form.get("action") == "logout":
            session.clear()
        elif admin_ok() and request.form.get("action") == "save":
            s = settings()
            new_key = request.form.get("openrouter_key", "").strip()
            if new_key:
                s["openrouter_key"] = new_key
            if request.form.get("clear_key"):
                s["openrouter_key"] = ""
            s["model"] = request.form.get("model", "").strip() or ai.DEFAULT_MODEL
            s["fallback_model"] = request.form.get("fallback_model", "").strip()
            save_settings(s)
            msg = "Gemt."
    s = settings()
    models, merr = [], None
    if admin_ok():
        try:
            models = ai.free_models()
        except Exception:
            merr = "Kunne ikke hente modellisten fra OpenRouter lige nu."
    return render_template("settings.html", admin=admin_ok(), s=s, has_key=bool(s["openrouter_key"]),
                           key_hint=("…" + s["openrouter_key"][-4:]) if s["openrouter_key"] else "", models=models,
                           merr=merr, msg=msg, err=err, default=ai.DEFAULT_MODEL, fallback=ai.FALLBACK_MODEL)


@app.get("/collector")
def collector():
    path = os.path.join(os.path.dirname(__file__), "collector", "fwaudit-collect.py")
    return _download(open(path, encoding="utf-8").read(), "fwaudit-collect.py", "text/x-python; charset=utf-8")


@app.get("/health")
def health():
    return "ok"
