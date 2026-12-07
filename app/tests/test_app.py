import io
import os
import re
import sys

import markupsafe
import pytest

os.environ["FWAUDIT_ADMIN_PASSWORD"] = "secret-test"
import app as appmod  # noqa: E402

HERE = os.path.dirname(__file__)
SAMPLE = open(os.path.join(HERE, "..", "samples", "sample-fortigate.conf"), "rb").read()

try:
    import weasyprint  # noqa: F401
    HAVE_PDF = True
except (ImportError, OSError):
    HAVE_PDF = False


@pytest.fixture
def c(tmp_path, monkeypatch):
    monkeypatch.setattr(appmod, "SETTINGS_FILE", str(tmp_path / "settings.json"))
    monkeypatch.setattr(appmod, "DATA_DIR", str(tmp_path))
    appmod._rate.clear()
    appmod._store.clear()
    appmod.app.config["TESTING"] = True
    return appmod.app.test_client()


def upload(c, **extra):
    data = {"config": (io.BytesIO(SAMPLE), "fw.conf"), "customer": "Customer Ltd", "consultant": "Thomas", **extra}
    r = c.post("/upload", data=data, content_type="multipart/form-data")
    assert r.status_code == 302, r.data[:500]
    return r.headers["Location"].rsplit("/", 1)[-1]


def test_index(c):
    r = c.get("/")
    assert r.status_code == 200 and "Firewall audit in 5 minutes" in r.text
    assert "Content-Security-Policy" in r.headers
    assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]


def test_health(c):
    assert c.get("/health").text == "ok"


def test_upload_and_report(c):
    rid = upload(c)
    r = c.get(f"/r/{rid}")
    assert r.status_code == 200
    t = r.text
    assert "Customer Ltd" in t and "Fix first" in t and "NIS2" in t and "Best practice checklist" in t
    assert "ENC SH2" not in t  # secrets are never shown (they are not in the findings)
    for k in appmod.OUTPUTS:
        assert f"/r/{rid}/view/{k}" in t


def test_findings_and_checklist_fold_by_category(c):
    rid = upload(c)
    t = c.get(f"/r/{rid}").text
    findings = t.split('id="findings"')[1].split('id="checklist"')[0]
    groups = re.findall(r'<details class="catgroup"\s*>', findings)
    assert groups and len(groups) == findings.count('class="catgroup"')  # all closed in the web view
    assert '<span class="catname">Administration</span>' in findings and 'data-fold="open"' in findings
    checklist = t.split('id="checklist"')[1]
    assert re.findall(r'<details class="catgroup"\s*>', checklist) and "passed</span>" in checklist
    # Rule base comes before Administration in both, like the category order of the findings
    assert checklist.index("Rule base") < checklist.index("Administration")
    e = c.post(f"/r/{rid}/export/report", data={"sel": []}).get_data(as_text=True)
    assert e.count('class="catgroup" open') == e.count('class="catgroup"')  # export shows everything


def test_upload_errors(c):
    r = c.post("/upload", data={}, content_type="multipart/form-data")
    assert r.status_code == 400 and "Choose a configuration file" in r.text
    r = c.post("/upload", data={"config": (io.BytesIO(b"hello world"), "x.txt")}, content_type="multipart/form-data")
    assert r.status_code == 400 and "does not look like" in r.text


def test_unknown_report_404(c):
    r = c.get("/r/doesnotexist")
    assert r.status_code == 404 and "no longer exists" in r.text


def _form(c, rid):
    html = c.get(f"/r/{rid}").text
    sel = re.findall(r'name="sel" value="([0-9a-f]+)" checked', html)
    return {"sel": sel, "customer": "Customer Ltd", "consultant": "Thomas", "change": "CHG-42", "device": "FW1"}


NEEDLES = [("script", "fwaudit change script"), ("rollback", "ROLLBACK"), ("config", "#config-version=FGT60F"),
           ("plan", "Change plan"), ("csv", "Check;Severity"), ("json", '"findings"'), ("report", "Firewall audit")]


@pytest.mark.parametrize("kind,needle", NEEDLES)
def test_exports(c, kind, needle):
    rid = upload(c)
    r = c.post(f"/r/{rid}/export/{kind}", data=_form(c, rid))
    assert r.status_code == 200, kind
    assert needle in r.get_data(as_text=True)
    assert "attachment" in r.headers["Content-Disposition"] and "Customer_Ltd_FW1" in r.headers["Content-Disposition"]


@pytest.mark.parametrize("kind,needle", NEEDLES)
def test_view_shows_output_and_offers_file(c, kind, needle):
    rid = upload(c)
    v = c.post(f"/r/{rid}/view/{kind}", data=_form(c, rid))
    assert v.status_code == 200
    t = v.text
    assert f"/r/{rid}/file/{kind}" in t and "Download file" in t and "Back to report" in t
    assert "data-auto" not in t  # no automatic download
    if kind in ("script", "rollback", "config", "plan", "json"):
        assert str(markupsafe.escape(needle)) in t  # shown on the page
    if kind == "csv":
        assert "<th>Severity</th>" in t
    # the file uses the selection posted from the report
    f = c.get(f"/r/{rid}/file/{kind}")
    assert f.status_code == 200 and "attachment" in f.headers["Content-Disposition"]
    assert "Customer_Ltd_FW1" in f.headers["Content-Disposition"]
    assert needle in f.get_data(as_text=True)


def test_view_selection_is_used_for_file(c):
    rid = upload(c)
    form = _form(c, rid)
    form["sel"] = []
    c.post(f"/r/{rid}/view/script", data=form)
    s = c.get(f"/r/{rid}/file/script").get_data(as_text=True)
    assert "# --- [" not in s  # nothing selected, so no change blocks


def test_inline_preview_can_be_framed(c):
    rid = upload(c)
    r = c.get(f"/r/{rid}/file/report?inline=1")
    assert r.status_code == 200 and r.headers["Content-Disposition"].startswith("inline")
    assert "frame-ancestors 'self'" in r.headers["Content-Security-Policy"]
    r = c.get(f"/r/{rid}/file/report")
    assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]


@pytest.mark.skipif(not HAVE_PDF, reason="WeasyPrint is not installed (it is in the Docker image)")
def test_pdf(c):
    rid = upload(c)
    c.post(f"/r/{rid}/view/pdf", data=_form(c, rid))
    r = c.get(f"/r/{rid}/file/pdf")
    assert r.status_code == 200 and r.mimetype == "application/pdf" and r.data[:5] == b"%PDF-"
    assert ".pdf" in r.headers["Content-Disposition"]


def test_unknown_output_404(c):
    rid = upload(c)
    assert c.post(f"/r/{rid}/view/nope", data={}).status_code == 404
    assert c.get(f"/r/{rid}/file/nope").status_code == 404


def test_status_and_notes_flow_into_report(c):
    rid = upload(c)
    form = _form(c, rid)
    html = c.get(f"/r/{rid}").text
    fp = re.findall(r'name="status_([0-9a-f]+)"', html)[0]
    form[f"status_{fp}"] = "accepted"
    form[f"note_{fp}"] = "Customer accepts, compensating control in EDR"
    form["sel"] = form["sel"] + [fp]
    r = c.post(f"/r/{rid}/export/report", data=form)
    t = r.get_data(as_text=True)
    assert "Accepted risk" in t and "compensating control in EDR" in t
    assert "<script" not in t  # the report is static
    csvt = c.post(f"/r/{rid}/export/csv", data=form).get_data(as_text=True)
    assert "Accepted risk" in csvt


def test_branch_with_live_data_report(c):
    conf = open(os.path.join(HERE, "..", "samples", "sample-branch.conf"), "rb").read()
    live = open(os.path.join(HERE, "..", "samples", "sample-runtime.json"), "rb").read()
    r = c.post("/upload", data={"config": (io.BytesIO(conf), "b.conf"), "runtime": (io.BytesIO(live), "rt.json"),
                                "customer": "Branch"}, content_type="multipart/form-data")
    assert r.status_code == 302
    rid = r.headers["Location"].rsplit("/", 1)[-1]
    t = c.get(f"/r/{rid}").text
    for s in ("Live status from the FortiGate", "1 of 2 online", "Wi-Fi", "FortiSwitch", "SD-WAN, VPN overlay",
              "ACME-Guest", "Everything in the configuration", "evil twin"):
        assert s in t, s
    assert "laptop-jens" not in t and "aa:bb:cc" not in t
    e = c.post(f"/r/{rid}/export/report", data={"sel": []}).get_data(as_text=True)
    assert "Live status from the FortiGate" in e
    bad = c.post("/upload", data={"config": (io.BytesIO(conf), "b.conf"), "runtime": (io.BytesIO(b"x"), "rt.json")},
                 content_type="multipart/form-data")
    assert bad.status_code == 400 and "live data" in bad.text


def test_compare_upload(c):
    rid = upload(c, previous=(io.BytesIO(SAMPLE), "old.conf"))
    assert "Since the last audit" in c.get(f"/r/{rid}").text


def test_api_upload(c):
    r = c.post("/api/upload", data={"config": (io.BytesIO(SAMPLE), "fw.conf"), "customer": "X"},
               content_type="multipart/form-data")
    assert r.status_code == 200 and r.json["url"].startswith("/r/")
    r = c.post("/api/upload", data={"config": (io.BytesIO(b"nope"), "x")}, content_type="multipart/form-data")
    assert r.status_code == 400 and "error" in r.json


def test_ai_endpoint(c, monkeypatch):
    rid = upload(c)
    r = c.post(f"/r/{rid}/ai")
    assert r.status_code == 502 and "OpenRouter key" in r.json["error"]

    def fake(audit, key, model, fallback, strict=False):
        return {"management_summary": "Management should act now.", "architecture": "",
                "top5": [{"title": "Remove the SSH publication", "why": "Exposed.", "how": "Delete the VIP.",
                          "effort": "low", "nis2": ["i"], "related": ["FW-013"]}],
                "additional_findings": [{"title": "Missing segmentation", "severity": "high", "detail": "d",
                                         "recommendation": "r", "cli": "config firewall policy"}],
                "nis2": [{"area": "j", "status": "missing", "comment": "No MFA"}], "quick_wins": [],
                "model": "m"}
    monkeypatch.setattr(appmod.ai, "analyse", fake)
    monkeypatch.setattr(appmod, "settings", lambda: {"openrouter_key": "k", "model": "m", "fallback_model": ""})
    r = c.post(f"/r/{rid}/ai", data={"strict": "1"})
    assert r.status_code == 200
    t = c.get(f"/r/{rid}").text
    assert "Management should act now." in t and "Missing segmentation" in t and "No MFA" in t
    assert "Top 5 actions" in t and "Remove the SSH publication" in t and "Low effort" in t
    e = c.post(f"/r/{rid}/export/report", data=_form(c, rid)).get_data(as_text=True)
    assert "Top 5 actions" in e and "Remove the SSH publication" in e


def test_settings_requires_login_and_csrf(c, monkeypatch):
    monkeypatch.setattr(appmod.ai, "free_models", lambda: [{"id": "a:free", "name": "A", "context": 100000}])
    r = c.get("/settings")
    assert "Admin password" in r.text
    tok = re.search(r'name="csrf" value="([^"]+)"', r.text).group(1)
    assert c.post("/settings", data={"action": "save", "openrouter_key": "x"}).status_code == 400
    r = c.post("/settings", data={"csrf": tok, "action": "login", "password": "wrong"})
    assert "Wrong password" in r.text
    r = c.post("/settings", data={"csrf": tok, "action": "login", "password": "secret-test"})
    tok = re.search(r'name="csrf" value="([^"]+)"', r.text).group(1)
    assert "API key" in r.text
    r = c.post("/settings", data={"csrf": tok, "action": "save", "openrouter_key": "sk-or-test1234",
                                  "model": "a:free", "fallback_model": ""})
    assert "Saved" in r.text and "…1234" in r.text and "sk-or-test1234" not in r.text
    assert appmod.settings()["openrouter_key"] == "sk-or-test1234"
    # real dropdowns with every free model, the saved one selected
    assert '<select name="model">' in r.text and '<select name="fallback_model">' in r.text
    assert '<option value="a:free" selected>' in r.text
    r = c.post("/settings", data={"csrf": tok, "action": "save", "model": "a:free", "fallback_model": "",
                                  "model_custom": "vendor/paid-model"})
    assert appmod.settings()["model"] == "vendor/paid-model" and "vendor/paid-model (current)" in r.text
    if sys.platform != "win32":
        assert oct(os.stat(appmod.SETTINGS_FILE).st_mode)[-3:] == "600"


def test_old_settings_url_redirects(c):
    r = c.get("/indstillinger")
    assert r.status_code == 301 and r.headers["Location"].endswith("/settings")


def test_login_rate_limited(c):
    tok = re.search(r'name="csrf" value="([^"]+)"', c.get("/settings").text).group(1)
    for _ in range(5):
        c.post("/settings", data={"csrf": tok, "action": "login", "password": "x"})
    r = c.post("/settings", data={"csrf": tok, "action": "login", "password": "secret-test"})
    assert "Too many attempts" in r.text


def test_windows_cmd_launcher(c):
    raw = c.get("/collector/windows").data
    assert raw.startswith(b"@echo off\r\n") and b"-ExecutionPolicy Bypass" in raw
    head, _, ps1 = raw.partition(b"##FWAUDIT-PS1##")
    assert b"exit /b" in head and b"Invoke-WebRequest" in ps1
    assert b"\n" not in raw.replace(b"\r\n", b"")  # CRLF only, as cmd.exe expects
    assert all(b < 128 for b in raw)


@pytest.mark.parametrize("os_,name,needle", [
    ("windows", "fwaudit-collect.cmd", "@echo off"),
    ("powershell", "fwaudit-collect.ps1", "Invoke-WebRequest"),
    ("mac", "fwaudit-collect.command", "#!/bin/bash"),
    ("python", "fwaudit-collect.py", "def main"),
])
def test_collector_download(c, os_, name, needle):
    r = c.get(f"/collector/{os_}")
    assert r.status_code == 200 and needle in r.get_data(as_text=True)
    assert name in r.headers["Content-Disposition"]
    assert c.get("/collector").status_code == 200
    assert c.get("/collector/amiga").status_code == 404


def test_collector_ps1_is_ascii():
    # Windows PowerShell 5.1 reads scripts without a BOM as ANSI, so keep it plain ASCII
    raw = open(os.path.join(HERE, "..", "collector", "fwaudit-collect.ps1"), "rb").read()
    assert all(b < 128 for b in raw)


def test_no_danish_left_in_ui(c):
    rid = upload(c)
    pages = [c.get("/").text, c.get(f"/r/{rid}").text, c.get("/settings").text,
             c.post(f"/r/{rid}/view/plan", data=_form(c, rid)).text,
             c.post(f"/r/{rid}/export/report", data=_form(c, rid)).get_data(as_text=True)]
    for t in pages:
        t = re.sub(r"<style>.*?</style>", "", t, flags=re.S)
        t = re.sub(r'src="data:[^"]+"', "", t)
        t = t.replace("Søborg", "")  # company address in the footer
        assert not re.search(r"[æøåÆØÅ]", t), re.search(r".{40}[æøåÆØÅ].{40}", t)


def test_expiry(c, monkeypatch):
    rid = upload(c)
    appmod._store[rid]["created"] -= appmod.STORE_TTL + 1
    assert c.get(f"/r/{rid}").status_code == 404
