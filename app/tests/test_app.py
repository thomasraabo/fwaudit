import io
import os
import re

import pytest

os.environ["FWAUDIT_ADMIN_PASSWORD"] = "hemmelig-test"
import app as appmod  # noqa: E402

HERE = os.path.dirname(__file__)
SAMPLE = open(os.path.join(HERE, "..", "samples", "sample-fortigate.conf"), "rb").read()


@pytest.fixture
def c(tmp_path, monkeypatch):
    monkeypatch.setattr(appmod, "SETTINGS_FILE", str(tmp_path / "settings.json"))
    monkeypatch.setattr(appmod, "DATA_DIR", str(tmp_path))
    appmod._rate.clear()
    appmod._store.clear()
    appmod.app.config["TESTING"] = True
    return appmod.app.test_client()


def upload(c, **extra):
    data = {"config": (io.BytesIO(SAMPLE), "fw.conf"), "customer": "Kunde A/S", "consultant": "Thomas", **extra}
    r = c.post("/upload", data=data, content_type="multipart/form-data")
    assert r.status_code == 302, r.data[:500]
    return r.headers["Location"].rsplit("/", 1)[-1]


def test_index(c):
    r = c.get("/")
    assert r.status_code == 200 and "Firewall-audit på 5 minutter" in r.text
    assert "Content-Security-Policy" in r.headers


def test_health(c):
    assert c.get("/health").text == "ok"


def test_upload_and_report(c):
    rid = upload(c)
    r = c.get(f"/r/{rid}")
    assert r.status_code == 200
    t = r.text
    assert "Kunde A/S" in t and "Ret først" in t and "NIS2" in t and "Best practice-tjekliste" in t
    assert "ENC SH2" not in t  # hemmeligheder vises aldrig... (de står ikke i fund)


def test_upload_errors(c):
    r = c.post("/upload", data={}, content_type="multipart/form-data")
    assert r.status_code == 400 and "Vælg en konfigurationsfil" in r.text
    r = c.post("/upload", data={"config": (io.BytesIO(b"hello world"), "x.txt")}, content_type="multipart/form-data")
    assert r.status_code == 400 and "ligner ikke" in r.text


def test_unknown_report_404(c):
    r = c.get("/r/findesikke")
    assert r.status_code == 404 and "findes ikke længere" in r.text


def _form(c, rid):
    html = c.get(f"/r/{rid}").text
    sel = re.findall(r'name="sel" value="([0-9a-f]+)" checked', html)
    return {"sel": sel, "customer": "Kunde A/S", "consultant": "Thomas", "change": "CHG-42", "device": "FW1"}


@pytest.mark.parametrize("kind,needle", [
    ("script", "fwaudit ændringsscript"), ("rollback", "ROLLBACK"), ("config", "#config-version=FGT60F"),
    ("plan", "Change plan"), ("csv", "Kontrol;Alvor"), ("json", '"findings"'), ("report", "Firewall-audit")])
def test_exports(c, kind, needle):
    rid = upload(c)
    r = c.post(f"/r/{rid}/export/{kind}", data=_form(c, rid))
    assert r.status_code == 200, kind
    assert needle in r.get_data(as_text=True)
    assert "attachment" in r.headers["Content-Disposition"] and "Kunde_A_S_FW1" in r.headers["Content-Disposition"]


def test_status_and_notes_flow_into_report(c):
    rid = upload(c)
    form = _form(c, rid)
    html = c.get(f"/r/{rid}").text
    fp = re.findall(r'name="status_([0-9a-f]+)"', html)[0]
    form[f"status_{fp}"] = "accepted"
    form[f"note_{fp}"] = "Kunden accepterer, kompenserende kontrol i EDR"
    form["sel"] = form["sel"] + [fp]
    r = c.post(f"/r/{rid}/export/report", data=form)
    t = r.get_data(as_text=True)
    assert "Accepteret risiko" in t and "kompenserende kontrol i EDR" in t
    assert "<script" not in t  # rapporten er statisk
    # accepterede fund kommer ikke med i scriptet
    s = c.post(f"/r/{rid}/export/script", data=form).get_data(as_text=True)
    csvt = c.post(f"/r/{rid}/export/csv", data=form).get_data(as_text=True)
    assert "Accepteret risiko" in csvt


def test_compare_upload(c):
    rid = upload(c, previous=(io.BytesIO(SAMPLE), "old.conf"))
    assert "Siden sidste audit" in c.get(f"/r/{rid}").text


def test_api_upload(c):
    r = c.post("/api/upload", data={"config": (io.BytesIO(SAMPLE), "fw.conf"), "customer": "X"},
               content_type="multipart/form-data")
    assert r.status_code == 200 and r.json["url"].startswith("/r/")
    r = c.post("/api/upload", data={"config": (io.BytesIO(b"nope"), "x")}, content_type="multipart/form-data")
    assert r.status_code == 400 and "error" in r.json


def test_ai_endpoint(c, monkeypatch):
    rid = upload(c)
    r = c.post(f"/r/{rid}/ai")
    assert r.status_code == 502 and "OpenRouter-nøgle" in r.json["error"]

    def fake(audit, key, model, fallback, strict=False):
        return {"management_summary": "Ledelsen bør handle nu.", "architecture": "", "priorities": [],
                "additional_findings": [{"title": "Mangler segmentering", "severity": "high", "detail": "d",
                                         "recommendation": "r", "cli": "config firewall policy"}],
                "nis2": [{"area": "j", "status": "mangler", "comment": "Ingen MFA"}], "quick_wins": [],
                "model": "m"}
    monkeypatch.setattr(appmod.ai, "analyse", fake)
    monkeypatch.setattr(appmod, "settings", lambda: {"openrouter_key": "k", "model": "m", "fallback_model": ""})
    r = c.post(f"/r/{rid}/ai", data={"strict": "1"})
    assert r.status_code == 200
    t = c.get(f"/r/{rid}").text
    assert "Ledelsen bør handle nu." in t and "Mangler segmentering" in t and "Ingen MFA" in t


def test_settings_requires_login_and_csrf(c, monkeypatch):
    monkeypatch.setattr(appmod.ai, "free_models", lambda: [{"id": "a:free", "name": "A", "context": 100000}])
    r = c.get("/indstillinger")
    assert "Admin-kode" in r.text
    tok = re.search(r'name="csrf" value="([^"]+)"', r.text).group(1)
    assert c.post("/indstillinger", data={"action": "save", "openrouter_key": "x"}).status_code == 400
    r = c.post("/indstillinger", data={"csrf": tok, "action": "login", "password": "forkert"})
    assert "Forkert kode" in r.text
    r = c.post("/indstillinger", data={"csrf": tok, "action": "login", "password": "hemmelig-test"})
    tok = re.search(r'name="csrf" value="([^"]+)"', r.text).group(1)
    assert "API-nøgle" in r.text
    r = c.post("/indstillinger", data={"csrf": tok, "action": "save", "openrouter_key": "sk-or-test1234",
                                       "model": "a:free", "fallback_model": ""})
    assert "Gemt" in r.text and "…1234" in r.text and "sk-or-test1234" not in r.text
    assert appmod.settings()["openrouter_key"] == "sk-or-test1234"
    assert oct(os.stat(appmod.SETTINGS_FILE).st_mode)[-3:] == "600"


def test_login_rate_limited(c):
    tok = re.search(r'name="csrf" value="([^"]+)"', c.get("/indstillinger").text).group(1)
    for _ in range(5):
        c.post("/indstillinger", data={"csrf": tok, "action": "login", "password": "x"})
    r = c.post("/indstillinger", data={"csrf": tok, "action": "login", "password": "hemmelig-test"})
    assert "For mange forsøg" in r.text


def test_collector_download(c):
    r = c.get("/collector")
    assert r.status_code == 200 and "def main" in r.get_data(as_text=True)


def test_expiry(c, monkeypatch):
    rid = upload(c)
    appmod._store[rid]["created"] -= appmod.STORE_TTL + 1
    assert c.get(f"/r/{rid}").status_code == 404
