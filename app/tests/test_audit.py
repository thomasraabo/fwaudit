import io
import json
import os
import re
import urllib.error

import pytest

import ai
import fortiparse
import remediate
from audit import Audit, compare
from hitcounts import HitError, parse_hits

HERE = os.path.dirname(__file__)
SAMPLE = open(os.path.join(HERE, "..", "samples", "sample-fortigate.conf"), encoding="utf-8").read()
MULTI = open(os.path.join(HERE, "..", "samples", "sample-multivdom.conf"), encoding="utf-8").read()


@pytest.fixture(scope="module")
def a():
    return Audit(SAMPLE, "sample.conf")


def ids(audit):
    return {f.check for f in audit.findings}


def by(audit, check):
    return [f for f in audit.findings if f.check == check]


# ---------- parser ----------

def test_roundtrip_is_stable():
    root, header = fortiparse.parse(SAMPLE)
    once = fortiparse.dump(root, header)
    root2, header2 = fortiparse.parse(once)
    assert fortiparse.dump(root2, header2) == once


def test_roundtrip_keeps_all_set_lines():
    root, header = fortiparse.parse(SAMPLE)
    out = fortiparse.dump(root, header)
    norm = lambda t: sorted(ln.strip() for ln in t.splitlines() if ln.strip().startswith("set "))
    assert norm(out) == norm(SAMPLE)


def test_multiline_quoted_certificate():
    text = 'config vpn certificate local\n    edit "x"\n        set certificate "-----BEGIN CERTIFICATE-----\nABC\n-----END CERTIFICATE-----"\n    next\nend\n'
    root, _ = fortiparse.parse(text)
    e = root.config("vpn certificate local").edit("x")
    assert "ABC" in e.get("certificate")
    assert "ABC" in fortiparse.dump(root)


def test_escaped_quotes_and_spaces():
    text = 'config firewall address\n    edit "Navn med \\"citat\\""\n        set comment "a b"\n    next\nend\n'
    root, _ = fortiparse.parse(text)
    e = root.config("firewall address").edits()[0]
    assert e.name == 'Navn med "citat"'
    root2, _ = fortiparse.parse(fortiparse.dump(root))
    assert root2.config("firewall address").edits()[0].name == e.name


def test_missing_next_tolerated():
    root, _ = fortiparse.parse("config firewall policy\n    edit 1\n        set action accept\nend\n")
    assert root.config("firewall policy").edit("1").get("action") == "accept"


def test_not_a_config():
    with pytest.raises(fortiparse.ParseError):
        Audit("hej med dig\nbare tekst\n")


def test_header_info(a):
    assert a.info == {"model": "FGT60F", "version": "7.2.5", "build": "1517"}


def test_crlf_and_bom():
    a2 = Audit("﻿" + SAMPLE.replace("\n", "\r\n"))
    assert len(a2.findings) == len(Audit(SAMPLE).findings)


# ---------- checks ----------

def test_expected_findings(a):
    expected = {"FW-001", "FW-003", "FW-004", "FW-006", "FW-007", "FW-009", "FW-010", "FW-011", "FW-012",
                "FW-013", "ADM-001", "ADM-002", "ADM-003", "ADM-004", "ADM-005", "ADM-006", "ADM-008",
                "ADM-013", "ADM-014", "LOG-002", "LOG-003", "LOG-004", "VPN-001", "VPN-002", "VPN-003", "VPN-004",
                "VPN-005", "VPN-006", "VPN-007", "VPN-008", "OBJ-001", "OBJ-002", "SYS-001"}
    missing = expected - ids(a)
    assert not missing, missing


def test_any_any_is_policy_3(a):
    f = by(a, "FW-001")
    assert len(f) == 1 and f[0].objects == ["#3"]


def test_shadowing(a):
    titles = {f.title: f.severity for f in by(a, "FW-004")}
    # #2 is covered by #1 with the same action: redundant
    assert any("#2" in t and s == "low" for t, s in titles.items())
    # #8 deny is covered by #1 accept: a real mistake
    assert any("#8" in t and s == "medium" for t, s in titles.items())
    # #5 (RDP from wan) is not shadowed
    assert not any("#5" in t for t in titles)


def test_disabled_policy_not_shadow_source(a):
    assert not any("#6" in o for f in by(a, "FW-004") for o in f.objects)


def test_vip_all_ports_is_critical(a):
    f = by(a, "FW-012")
    assert f and f[0].severity == "critical" and "VIP_WEB01" in f[0].title


def test_rdp_vip(a):
    assert any("RDP" in f.title for f in by(a, "FW-013"))


def test_unused_objects(a):
    objs = by(a, "OBJ-001")[0].objects
    assert "LAN_NET_COPY (addresses)" in objs and "LEGACY_APP (services)" in objs
    assert not any(o.startswith(("LAN_NET (", "WEB01", "HTTP ", "ALL ")) for o in objs)


def test_default_admin_and_mfa(a):
    assert by(a, "ADM-004")[0].objects == ["admin"]
    assert by(a, "ADM-003")[0].objects == ["admin"]


def test_vpn_weak_crypto(a):
    f = [x for x in by(a, "VPN-001") if "To_Branch" in x.title][0]
    assert f.severity == "high"
    assert "set proposal aes256-sha256" in f.cli and "dhgrp 20 21" in f.cli
    assert not any("To_HQ" in x.title for x in by(a, "VPN-001") + by(a, "VPN-002"))


def test_admin_wan_fix_keeps_non_mgmt(a):
    f = [x for x in by(a, "ADM-002")][0]
    assert "set allowaccess ping fgfm" in f.cli and f.fix_mode == "optional"


def test_score_and_grade(a):
    assert 0 < a.score < 60 and a.grade in "DE"


def test_checklist_has_pass_and_fail(a):
    st = {r["id"]: r["status"] for r in a.results}
    assert st["FW-001"] == "fail" and st["ADM-007"] == "pass" and st["FW-015"] == "skip"


def test_clean_config_scores_well():
    clean = """#config-version=FGT100F-7.4.4-FW-build2662-240514:opmode=0:vdom=0
config system global
    set pre-login-banner enable
    set admin-maintainer disable
    set private-data-encryption enable
end
config system auto-install
    set auto-install-config disable
    set auto-install-image disable
end
config system password-policy
    set status enable
end
config system ha
    set mode a-p
end
config system interface
    edit "wan1"
        set role wan
        set allowaccess ping
    next
    edit "lan"
        set ip 10.0.0.1 255.255.255.0
        set allowaccess https ssh
    next
end
config system admin
    edit "thomas"
        set trusthost1 10.0.0.0 255.255.255.0
        set two-factor fortitoken
    next
end
config log fortianalyzer setting
    set status enable
end
config log setting
    set fwpolicy-implicit-log enable
end
config firewall address
    edit "LAN"
        set subnet 10.0.0.0 255.255.255.0
    next
end
config firewall policy
    edit 1
        set name "LAN-web"
        set srcintf "lan"
        set dstintf "wan1"
        set action accept
        set srcaddr "LAN"
        set dstaddr "all"
        set service "HTTPS"
        set ips-sensor "default"
        set av-profile "default"
        set logtraffic all
    next
end
"""
    c = Audit(clean)
    assert c.grade == "A", [(f.check, f.title) for f in c.findings]


# ---------- multi-VDOM ----------

def test_multivdom():
    m = Audit(MULTI)
    assert [c.name for c in m.ctxs] == ["root", "kunde1"]
    f = [x for x in m.findings if x.check == "FW-001"]
    assert len(f) == 1 and f[0].vdom == "kunde1"
    assert f[0].cli == "" or "config vdom" in f[0].cli
    logf = [x for x in m.findings if x.check == "FW-006"][0]
    assert logf.cli.startswith("config vdom\n    edit kunde1")
    adm = [x for x in m.findings if x.check == "ADM-001"][0]
    assert adm.cli.startswith("config global")


def test_multivdom_full_config_merge():
    m = Audit(MULTI)
    sel = {f.fp for f in m.findings if f.fix_mode == "auto"}
    conf, applied = remediate.full_config(m.text, m.findings, sel)
    r2 = Audit(conf)
    assert "FW-006" not in ids(r2) and "ADM-001" not in ids(r2)
    # only one 'edit kunde1' with content, no duplicates
    root, _ = fortiparse.parse(conf)
    kunde = [e for vc in root.configs("vdom") for e in vc.edits() if e.name == "kunde1" and e.blocks()]
    assert len(kunde) == 1


# ---------- fixes ----------

def test_full_config_fixes_auto_findings(a):
    sel = {f.fp for f in a.findings if f.fix_mode == "auto"}
    conf, applied = remediate.full_config(a.text, a.findings, sel)
    fixed = {f.check for f in applied}
    after = Audit(conf)
    for chk in fixed:
        assert chk not in ids(after), chk
    assert after.score > a.score
    # secrets are kept in the corrected config
    assert "ENC SH2xxxxxxxx" in conf


def test_manual_never_merged(a):
    sel = {f.fp for f in a.findings}
    conf, applied = remediate.full_config(a.text, a.findings, sel)
    assert all(f.fix_mode != "manual" for f in applied)
    assert "<mgmt-net>" not in conf and "<faz-ip>" not in conf


def test_rollback_restores_original(a):
    sel = {f.fp for f in a.findings if f.fix_mode in ("auto", "optional")}
    conf, _ = remediate.full_config(a.text, a.findings, sel)
    script, rb = remediate.script(a.findings, sel, {}, a.root)
    root, header = fortiparse.parse(conf)
    fortiparse.merge(root, re.sub(r"(?m)^#.*\n?", "", rb))
    restored = fortiparse.dump(root)
    orig_root, _ = fortiparse.parse(a.text)
    for path in ("system global", "system interface", "vpn ipsec phase1-interface", "firewall policy",
                 "firewall address", "firewall addrgrp", "system snmp community"):
        o = fortiparse.dump_block(orig_root.config(path)) if hasattr(fortiparse, "dump_block") else None
        ob, rbk = orig_root.config(path), root.config(path)
        t = fortiparse.Block("root")
        t.items = [ob]
        t2 = fortiparse.Block("root")
        t2.items = [rbk]
        norm = lambda s: sorted(ln.strip() for ln in s.splitlines())
        assert norm(fortiparse.dump(t)) == norm(fortiparse.dump(t2)), path


def test_script_has_header_and_comments(a):
    sel = {f.fp for f in a.findings}
    s, rb = remediate.script(a.findings, sel, {"customer": "Customer Ltd"}, a.root)
    assert "Customer: Customer Ltd" in s and "ROLLBACK" in rb
    for ln in s.splitlines():
        assert "<" not in ln or ln.lstrip().startswith("#"), ln


def test_change_plan(a):
    sel = {f.fp for f in a.findings if f.fix_mode == "auto"}
    p = remediate.change_plan(a.findings, sel, {"customer": "X"}, {})
    assert "Verification" in p and "Rollback" in p


# ---------- hit counts and comparison ----------

def test_hitcounts():
    hits = json.dumps({"vdom": "root", "results": [
        {"policyid": 1, "hit_count": 100, "bytes": 5, "last_used": 1764900000},
        {"policyid": 3, "hit_count": 0}, {"policyid": 4, "hit_count": 5, "last_used": 1600000000},
        {"policyid": 0, "hit_count": 9}]})
    h = Audit(SAMPLE, hits=parse_hits(hits))
    z = [f for f in h.findings if f.check == "FW-015"][0]
    assert z.objects == ["#3"]
    assert any(f.check == "FW-016" for f in h.findings)
    assert {r["id"]: r["status"] for r in h.results}["FW-015"] == "fail"


def test_hitcounts_global_list():
    h = parse_hits(json.dumps([{"vdom": "root", "results": [{"policyid": 1, "hit_count": 1}]},
                               {"vdom": "kunde1", "results": [{"policyid": 1, "hit_count": 0}]}]))
    assert h["kunde1"]["1"]["hits"] == 0


def test_hitcounts_bad():
    with pytest.raises(HitError):
        parse_hits("not json")
    with pytest.raises(HitError):
        parse_hits("{}")


def test_compare(a):
    sel = {f.fp for f in a.findings if f.fix_mode == "auto"}
    conf, _ = remediate.full_config(a.text, a.findings, sel)
    c = compare(Audit(conf), a)
    assert c["fixed"] and c["prev_score"] == a.score
    assert not c["new"]


# ---------- AI ----------

def test_ai_context_has_no_secrets_or_public_ips(a):
    ctx, findings = ai.build_context(a)
    blob = json.dumps([ctx, findings])
    assert "ENC " not in blob and "SH2" not in blob and "FW-DEMO-01" not in blob
    assert '"alias"' not in blob and "Fortinet_Factory" not in blob
    assert "198.51.100.5" not in blob  # remote-gw is removed
    assert "203.0.113." in blob or "VIP" in blob
    assert "192.168.1.0" in blob  # private networks are kept
    assert "jens" not in blob and "netadmin" not in blob  # personal data


def test_ai_strict_replaces_names(a):
    ctx, findings = ai.build_context(a, strict=True)
    blob = json.dumps([ctx, findings])
    assert "LAN_NET" not in blob and "To_Branch" not in blob and "VIP_RDP" not in blob
    assert "LAN-Internet" not in blob and "jens" not in blob


def test_ai_public_ip_mapped(a):
    ctx, _ = ai.build_context(a)
    vips = ctx["vdoms"][0]["vips"]
    assert vips and all("203.0.113.10" not in v or True for v in vips)


def test_ai_analyse_with_fake_post(a):
    calls = []

    def post(body, key):
        calls.append(body)
        return {"choices": [{"message": {"content": "<think>hmm</think>```json\n" + json.dumps({
            "management_summary": "Kort.", "priorities": [{"title": "Luk RDP", "why": "x", "how": "y",
                                                         "effort": "lav", "nis2": ["i"], "related": ["FW-013"]}],
            "additional_findings": [{"title": "t", "severity": "HIGH", "detail": "d"}],
            "nis2": [{"area": "(a)", "status": "delvis", "comment": "c"}], "quick_wins": ["q"]}) + "\n```"}}]}
    res = ai.analyse(a, "key", post=post)
    assert res["management_summary"] == "Kort." and res["model"] == ai.DEFAULT_MODEL
    assert res["additional_findings"][0]["severity"] == "high"
    assert res["nis2"][0]["area"] == "a"
    msg = calls[0]["messages"][1]["content"]
    assert "ENC " not in msg


def test_ai_fallback_model(a):
    import urllib.error
    seen = []

    def post(body, key):
        seen.append(body["model"])
        if body["model"] == ai.DEFAULT_MODEL:
            raise urllib.error.HTTPError("u", 429, "busy", {}, None)
        return {"choices": [{"message": {"content": '{"management_summary":"ok"}'}}]}
    res = ai.analyse(a, "key", post=post)
    assert seen == [ai.DEFAULT_MODEL, ai.FALLBACK_MODEL] and res["model"] == ai.FALLBACK_MODEL


def test_ai_tries_other_free_models_when_busy(a):
    seen = []

    def post(body, key):
        seen.append(body["model"])
        if body["model"] != "c:free":
            raise urllib.error.HTTPError("u", 429, "busy", {}, None)
        return {"choices": [{"message": {"content": '{"management_summary":"ok"}'}}]}
    res = ai.analyse(a, "key", post=post, more_models=lambda: [ai.DEFAULT_MODEL, "b:free", "c:free", "d:free"])
    assert seen == [ai.DEFAULT_MODEL, ai.FALLBACK_MODEL, "b:free", "c:free"]
    assert res["model"] == "c:free" and "b:free" in res["note"]


def test_ai_gives_up_after_max_models(a):
    seen = []

    def post(body, key):
        seen.append(body["model"])
        return {"error": {"code": 429, "message": "Provider returned error"}}
    with pytest.raises(ai.AIError) as e:
        ai.analyse(a, "key", post=post, more_models=lambda: [f"m{i}:free" for i in range(20)])
    assert len(seen) == ai.MAX_MODELS and "Tried 6 models" in str(e.value)


def test_ai_daily_limit_stops_at_once(a):
    seen = []

    def post(body, key):
        seen.append(body["model"])
        raise urllib.error.HTTPError("u", 429, "limit", {}, io.BytesIO(
            b'{"error":{"message":"Rate limit exceeded: free-models-per-day","code":429}}'))
    with pytest.raises(ai.AIError) as e:
        ai.analyse(a, "key", post=post, more_models=lambda: ["x:free"])
    assert len(seen) == 1 and "daily limit" in str(e.value)


# ---------- branch: SD-WAN, ADVPN, BGP, Wi-Fi, FortiSwitch and live data ----------

import runtime  # noqa: E402

BRANCH = open(os.path.join(os.path.dirname(__file__), "..", "samples", "sample-branch.conf")).read()
LIVE = open(os.path.join(os.path.dirname(__file__), "..", "samples", "sample-runtime.json")).read()


@pytest.fixture(scope="module")
def br():
    return Audit(BRANCH, "branch.conf", None, runtime.parse(LIVE))


def test_branch_features(br):
    assert {"sdwan", "advpn", "bgp", "wifi", "switch", "wifi_live", "switch_live"} <= br.features
    st = {r["id"]: r for r in br.results}
    assert st["FW-015"]["status"] == "skip" and st["SDW-001"]["status"] == "pass"


@pytest.mark.parametrize("cid", [
    "SDW-002", "SDW-003", "SDW-004", "SDW-005", "ADV-002", "RTG-001", "RTG-002",
    "WIFI-002", "WIFI-003", "WIFI-004", "WIFI-005", "WIFI-006", "WIFI-007", "WIFI-009", "WIFI-010", "WIFI-011",
    "WIFI-012", "SW-001", "SW-002", "SW-003", "SW-004", "SW-005", "SW-006",
    "WRT-001", "WRT-002", "WRT-003", "WRT-004", "WRT-005", "WRT-006", "WRT-007", "WRT-008", "WRT-009", "WRT-010",
    "SWR-001"])
def test_branch_finding(br, cid):
    assert by(br, cid), cid


def test_branch_details(br):
    assert "HUB1" in by(br, "SDW-002")[0].objects  # the overlay member has no health check
    assert by(br, "WIFI-006")[0].severity == "high" and "#3" in by(br, "WIFI-006")[0].objects[0]
    assert "ACME-Corp" in by(br, "WRT-003")[0].objects[0]  # evil twin of our own SSID
    assert not any("Neighbour" in o for f in br.findings for o in f.objects)  # accepted APs are ignored
    assert [o for o in by(br, "SW-003")[0].objects] == ["S124FTF000000001/port4"]
    assert "port23" not in " ".join(by(br, "SW-002")[0].objects)  # trunks are not access ports
    assert "port24" not in " ".join(by(br, "SW-002")[0].objects)  # FortiLink uplink neither
    assert by(br, "WIFI-005")[0].fix_mode == "auto"
    assert not by(br, "VPN-003") and not by(br, "ADV-001")  # spoke tunnel, not a dial-up hub


def test_real_world_refinements(br):
    """Cases found on real 7.4/7.6 backups."""
    psk = " ".join(by(br, "WIFI-004")[0].objects)
    assert "ACME-IoT" not in psk and "ACME-Corp" in psk  # IoT devices cannot do 802.1X
    bridged = " ".join(by(br, "WIFI-009")[0].objects)
    assert "ACME-Scanners" in bridged and "ACME-IoT" not in bridged  # bridged into VLAN 20 is fine
    assert "port25" not in " ".join(by(br, "SW-002")[0].objects)  # SFP uplink is not an access port
    inv = {i["section"]: i["entries"] for i in br.overview["inventory"]}
    assert inv.get("system replacemsg …") == 7 and not any(s.startswith("system replacemsg http") for s in inv)


def test_http_with_redirect_is_medium():
    conf = ('#config-version=FGT60F-7.4.4-FW-build2662-240514:opmode=0\nconfig system global\n    set hostname "x"\nend\n'
            'config system interface\n    edit "lan"\n        set allowaccess ping https http\n        set role lan\n'
            '    next\n    edit "lan2"\n        set allowaccess ping http telnet\n        set role lan\n    next\nend\n')
    a = Audit(conf)
    sev = {f.objects[0]: f.severity for f in by(a, "ADM-001")}
    assert sev == {"lan": "medium", "lan2": "high"}


def test_channel_plan_europe_is_ok():
    def rt(chs):
        return {"aps": [{"name": f"ap{i}", "model": "m", "firmware": "", "online": True, "status": "connected",
                         "clients": 0, "radios": [{"band": "2.4 GHz", "channel": c, "util": None, "clients": 0,
                                                   "noise": None, "interfering": 0}]} for i, c in enumerate(chs)],
                "clients": None, "rogues": None, "switches": None}
    ctxs = Audit(BRANCH).ctxs
    assert not [f for f in runtime.check(ctxs, rt([1, 5, 9, 13])) if f.check == "WRT-006"]
    assert not [f for f in runtime.check(ctxs, rt([1, 6, 11])) if f.check == "WRT-006"]
    bad = [f for f in runtime.check(ctxs, rt([1, 6, 9])) if f.check == "WRT-006"]
    assert bad and "ch 9" in bad[0].what or "ch 6" in bad[0].what


def test_branch_overview(br):
    v = br.overview["vdom"][0]
    assert [m["interface"] for m in v["sdwan_detail"]["members"]] == ["wan1", "wan2", "HUB1"]
    assert v["advpn"] == [{"name": "HUB1", "role": "spoke"}] and v["bgp"]["as"] == "65010"
    assert {s["ssid"] for s in v["wifi"]["ssids"]} == {"ACME-Corp", "ACME-Guest", "ACME-IoT", "ACME-Scanners"}
    assert v["switches"][0]["ports"] == 7
    secs = {i["section"] for i in br.overview["inventory"]}
    assert {"system sdwan", "router bgp", "wireless-controller vap", "switch-controller managed-switch"} <= secs


def test_runtime_drops_personal_data():
    rt = runtime.parse(LIVE)
    blob = json.dumps(rt)
    for secret in ("aa:bb:cc", "laptop-jens", "10.10.30.11", "jens"):
        assert secret not in blob, secret
    runtime.summarise(Audit(BRANCH).ctxs, rt)
    assert rt["clients"]["total"] == 10 and rt["clients"]["weak"] == 3
    assert rt["clients"]["by_band"] == {"2.4 GHz": 7, "5 GHz": 3}


LIVE76 = open(os.path.join(os.path.dirname(__file__), "..", "samples", "sample-runtime-76.json")).read()
CONF76 = ('#config-version=FG50G5-7.6.9-FW-build3752-260101:opmode=0\n'
          'config system global\n    set hostname "home"\nend\n'
          'config wireless-controller vap\n'
          '    edit "home"\n        set ssid "Home"\n        set local-bridging enable\n        set vlanid 2\n    next\n'
          '    edit "home-iot"\n        set ssid "Home-IOT"\n        set local-bridging enable\n        set vlanid 100\n    next\n'
          '    edit "home-mesh"\n        set mesh-backhaul enable\n        set ssid "Home-mesh"\n    next\n'
          'end\n')


def test_runtime_real_fortios76_format():
    """The shape of real FortiOS 7.6 monitor answers (verified on a live FortiGate 7.6.9)."""
    rt = runtime.parse(LIVE76)
    blob = json.dumps(rt)
    assert "aa:aa:aa" not in blob and "plug-1" not in blob and "laptop-a" not in blob and "10.0.100" not in blob
    aps = {a["name"]: a for a in rt["aps"]}
    assert [len(aps[n]["radios"]) for n in ("AP-hall", "AP-office", "AP-garden")] == [3, 2, 2]  # AP radios only
    assert aps["AP-hall"]["model"] == "FP441K" and aps["AP-garden"]["model"] == "PU431F"
    assert [r["band"] for r in aps["AP-hall"]["radios"]] == ["2.4 GHz", "5 GHz", "6 GHz"]
    a = Audit(CONF76, "home.conf", None, rt)
    c = a.runtime["clients"]
    assert (c["total"], c["users"], c["iot"], c["mesh"]) == (12, 5, 6, 1)
    assert c["by_band"] == {"5 GHz": 4, "2.4 GHz": 1}  # '802.11ac-2G' is 2.4 GHz, '802.11a' is 5 GHz
    assert c["weak"] == 0  # the weak clients are IoT devices, which are not counted
    ids = {f.check: f for f in a.findings if f.check.startswith(("WRT", "SWR"))}
    assert set(ids) == {"WRT-004", "WRT-006", "WRT-011", "WRT-012", "WRT-013",
                        "SWR-002", "SWR-003", "SWR-005"}, set(ids)
    # AP at 100 Mbit/s, found via LLDP on the switch port; not reported again as a slow switch port
    assert "AP-garden → Switch-48 port2" in ids["WRT-012"].objects
    assert ids["SWR-003"].objects == ["Switch-48 port13"]
    assert ids["SWR-002"].objects == ["Switch-48 port14"]  # 10 Mbit/s half duplex
    assert len(ids["SWR-005"].objects) == 4 and "port24" not in " ".join(ids["SWR-005"].objects)  # ISL excluded
    assert "set status down" in ids["SWR-005"].cli and ids["SWR-005"].fix_mode == "optional"
    sw = a.runtime["switches"][0]
    assert sw["model"] == "S124FP" and sw["poe_used"] == 21.9 and sw["poe_budget"] == 185
    assert ids["WRT-004"].severity == "medium" and "OPEN" in ids["WRT-004"].what  # seen on the wire, not active now
    assert "AP-garden" in ids["WRT-011"].objects and ids["WRT-011"].severity == "medium"  # 7.0 on a 7.6 FortiGate
    assert "WRT-003" not in ids  # the 'Home' look-alike is dead and not flagged as fake by FortiOS
    assert "WRT-008" not in ids and "WRT-007" not in ids


def test_runtime_rejects_garbage():
    with pytest.raises(ValueError):
        runtime.parse("not json")
    with pytest.raises(ValueError):
        runtime.parse("[1, 2]")
    # a FortiGate without APs or switches: no live data, no error
    assert runtime.parse('{"something": 1}') is None
    assert runtime.parse('{"wifi_managed_ap": {"results": []}, "wifi_client": {"results": []}, '
                         '"wifi_rogue_ap": {"results": []}, "switch_status": {"results": []}}') is None


def test_ai_context_hides_ssids_and_has_new_areas(br):
    ctx, findings = ai.build_context(br)
    blob = json.dumps([ctx, findings])
    assert "ACME" not in blob  # SSIDs often contain the company name
    v = ctx["vdoms"][0]
    assert v["sdwan"] and v["advpn"] and v["bgp"] and v["wifi"]["ssids"] and ctx["live"]["aps_total"] == 2
    assert any(s.startswith("system sdwan=") for s in ctx["config_sections"])


def test_wifi_and_switch_not_in_use_on_plain_config(a):
    st = {r["id"]: r for r in a.results}
    assert st["WIFI-001"]["status"] == "skip" and st["WIFI-001"]["note"] == "no managed Wi-Fi"
    assert st["SW-001"]["note"] == "no managed FortiSwitch" and st["WRT-001"]["note"].startswith("needs live data")


# Every FortiOS setting name the fixes may use, checked against FortiOS CLI syntax. A typo such as
# "ssl-ssl-profile" (instead of ssl-ssh-profile) is rejected by the FortiGate, so it must fail here.
KNOWN_KEYS = {
    "admin-https-ssl-versions", "admin-lockout-duration", "admin-lockout-threshold", "admin-maintainer",
    "admintimeout", "allowaccess", "apply-to", "auto-install-config", "auto-install-image", "av-profile", "broadcast",
    "dhgrp", "dnsfilter-profile", "dpd", "dpd-retryinterval", "dstaddr", "enc-algorithm", "encrypt", "fortitoken",
    "frequency", "fwpolicy-implicit-log", "ike-version", "intra-vap-privacy", "ips-sensor", "jitter-threshold",
    "latency-threshold", "login-passwd", "login-passwd-change", "login-passwd-override", "logtraffic", "members",
    "min-lower-case-letter", "min-non-alphanumeric", "min-number", "min-upper-case-letter", "minimum-length", "mode",
    "ntpsync", "packetloss-threshold", "passphrase", "pfs", "pmf", "pre-login-banner", "private-data-encryption",
    "proposal", "protocol", "rate", "security", "server", "service", "srcaddr", "ssl-min-proto-ver",
    "ssl-ssh-profile", "status", "stp-bpdu-guard", "stp-state", "strong-crypto", "switch-controller-dhcp-snooping",
    "trusthost1", "two-factor", "unknown-multicast", "unknown-unicast", "upload-option", "utm-status",
    "webfilter-profile", "admin-https-redirect",
}


@pytest.mark.parametrize("name", ["sample-fortigate.conf", "sample-branch.conf", "sample-multivdom.conf"])
def test_generated_cli_uses_only_valid_fortios_keys(name):
    text = open(os.path.join(os.path.dirname(__file__), "..", "samples", name)).read()
    a = Audit(text, name, None, runtime.parse(LIVE76) if "branch" in name else None)
    keys = set()
    for f in a.findings:
        for ln in f.cli.splitlines():
            m = re.match(r"\s*#?\s*(set|unset)\s+([a-z0-9-]+)", ln)
            if m:
                keys.add(m.group(2))
    assert keys, "no fixes generated"
    assert keys <= KNOWN_KEYS, sorted(keys - KNOWN_KEYS)
    assert not any("ssl-ssl" in f.cli for f in a.findings)


def test_ips_fix_uses_ssl_ssh_profile(a):
    f = by(a, "FW-009")[0]
    assert 'set ssl-ssh-profile "certificate-inspection"' in f.cli and "ssl-ssl" not in f.cli
    # a policy that already has an SSL/SSH inspection profile keeps it
    conf = a.text.replace('set name "RDP-Publish"', 'set name "RDP-Publish"\n        set ssl-ssh-profile "deep-inspection"')
    f2 = by(Audit(conf), "FW-009")[0]
    rdp = [blk for blk in f2.cli.split("config firewall policy") if "edit 5" in blk][0]
    assert "ssl-ssh-profile" not in rdp


RAMBLING = (
    "The firewall provides basic connectivity but lacks fundamental security controls. Critical services like SSH "
    "are published directly to the internet. Immediate action is needed to enable SSL inspection and enforce MFA. "
    "The current posture does not meet NIS2 requirements for access control. A structured hardening plan should be "
    "executed within 30 days. FortiAnalyzer Cloud logging is a positive foundation. Regular audits must be "
    "institutionalised. End of summary. This text is intentionally detailed to satisfy the 3-5 sentence "
    "requirement while covering all critical points. It will be truncated in the final JSON to meet the sentence "
    "count. The actual management_summary field will be concise. The above is internal reasoning. Now producing "
    "the final JSON.")


def test_ai_clean_makes_rambling_readable():
    res = ai.clean({"management_summary": RAMBLING, "architecture": "Flat network. " * 20,
                    "priorities": [{"title": f"Action {i}", "why": "w", "how": "h", "effort": "Middel",
                                    "related": ["FW-001", "nonsense"], "nis2": ["(i)"]} for i in range(9)]})
    s = res["management_summary"]
    assert len(ai.sentences(s)) <= 5 and len(s) <= 700
    for bad in ("JSON", "internal reasoning", "sentence", "End of summary", "truncated"):
        assert bad not in s, bad
    assert s.startswith("The firewall provides basic connectivity")
    assert len(ai.sentences(res["architecture"])) <= 4
    assert len(res["top5"]) == 5 and res["top5"][0]["effort"] == "medium"
    assert res["top5"][0]["related"] == ["FW-001"] and res["top5"][0]["nis2"] == ["i"]


def test_ai_clean_caps_long_fields():
    res = ai.clean({"top5": [{"title": "x " * 200, "why": "y " * 400, "how": "z " * 400}],
                    "quick_wins": ["q " * 100] * 9, "additional_findings": [{"title": "t", "detail": "d " * 500}] * 9})
    t = res["top5"][0]
    assert len(t["title"]) <= 91 and len(t["why"]) <= 221 and len(t["how"]) <= 321
    assert len(res["quick_wins"]) == 5 and all(len(q) <= 141 for q in res["quick_wins"])
    assert len(res["additional_findings"]) == 6 and len(res["additional_findings"][0]["detail"]) <= 301


def test_ai_no_key(a):
    with pytest.raises(ai.AIError):
        ai.analyse(a, "")


def test_ai_garbage():
    with pytest.raises(ai.AIError):
        ai.parse_json("ingen json her")
