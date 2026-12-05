"""Change script, rollback script, change plan and the corrected full configuration."""
import datetime

import fortiparse
from fortiparse import Block, Stmt, dump, parse

MODE_LABEL = {"auto": "Safe", "optional": "Needs review", "manual": "Manual"}


def _active(cli):
    """Lines without comments."""
    return "\n".join(ln for ln in cli.splitlines() if not ln.lstrip().startswith("#")).strip()


def full_config(original_text, findings, selected):
    """Merges the selected fixes into a fresh copy of the original config."""
    root, header = parse(original_text)
    applied = []
    for f in findings:
        if f.fp in selected and f.fix_mode != "manual":
            snip = _active(f.cli)
            if snip:
                fortiparse.merge(root, snip)
                applied.append(f)
    note = [f"#fwaudit: {len(applied)} fixes merged {datetime.date.today().isoformat()}. "
            "Review before restoring."]
    return dump(root, header + note), applied


def rollback(original_root, snippet):
    """Builds CLI that sets the affected values back to the original."""
    sroot, _ = parse(snippet) if snippet.strip() else (Block("root"), [])
    out = []
    _rb(original_root, sroot, 0, out)
    return "\n".join(out)


def _find(target, it):
    if target is None:
        return None
    if it.kind == "config":
        if it.name == "vdom":
            return target.config("vdom")
        return target.config(it.name)
    if target.kind == "config" and target.name == "vdom" and target.parent is not None:
        # pick the VDOM block that has content
        best = None
        for vc in target.parent.configs("vdom"):
            e = vc.edit(it.name)
            if e is not None and (best is None or e.blocks()):
                best = e
        return best
    return target.edit(it.name)


def _rb(orig, src, depth, out):
    ind = "    " * depth
    for it in src.items:
        if isinstance(it, Block):
            o = _find(orig, it)
            if it.kind == "edit" and (o is None):
                if src.kind == "config" and src.name != "vdom":
                    out.append(f"{ind}delete {it.name_raw}")  # did not exist before
                continue
            sub = []
            _rb(o, it, depth + 1, sub)
            if sub:
                head = f"config {it.name_raw}" if it.kind == "config" else f"edit {it.name_raw}"
                out += [ind + head] + sub + [ind + ("end" if it.kind == "config" else "next")]
        elif isinstance(it, Stmt):
            if it.cmd in ("set", "unset", "append", "unselect"):
                old = None
                if orig is not None:
                    for x in orig.items:
                        if isinstance(x, Stmt) and x.cmd == "set" and x.key == it.key:
                            old = x
                if old is not None:
                    out.append(ind + " ".join(["set", old.key] + [t.raw for t in old.args]))
                else:
                    out.append(f"{ind}unset {it.key}")
            elif it.cmd == "delete" and orig is not None:
                e = orig.edit(it.key)
                if e is not None:
                    tmp = Block("root")
                    tmp.items.append(e)
                    out += [ind + ln for ln in dump(tmp).rstrip("\n").splitlines()]
            elif it.cmd == "move":
                out.append(f"{ind}# Move policy {it.key} back manually")


def script(findings, selected, meta, original_root):
    """Change script with comments, ordering and a rollback section."""
    sel = [f for f in findings if f.fp in selected]
    today = datetime.date.today().isoformat()
    head = [
        "# ============================================================",
        "# fwaudit change script",
        f"# Customer: {meta.get('customer') or '-'}   Device: {meta.get('device') or '-'}   Date: {today}",
        f"# Consultant: {meta.get('consultant') or '-'}   Change: {meta.get('change') or '-'}",
        "# Review each block before running it. Take a backup first:",
        "#   execute backup config ...  (or GUI: Backup > Configuration)",
        "# Run in a maintenance window. Changes marked 'Needs review' can affect operations.",
        "# ============================================================", ""]
    body = []
    rb = []
    for f in sel:
        body.append(f"# --- [{f.check}] {f.title} ({MODE_LABEL[f.fix_mode]}) ---")
        if f.fix_mode == "manual":
            body.append("# Manual change, needs input. Do not run as is.")
            body += [ln if ln.startswith("#") else "# " + ln for ln in f.cli.splitlines()] if f.cli else [
                "# " + f.fix]
        else:
            body.append(f.cli)
            r = rollback(original_root, _active(f.cli))
            if r:
                rb.append(f"# --- rollback [{f.check}] {f.title} ---\n{r}")
        body.append("")
    rb.reverse()  # the last change is rolled back first
    rbtext = "\n".join(["# ============================================================",
                        "# ROLLBACK: sets the changed values back to the uploaded config",
                        "# ============================================================"] + rb) + "\n"
    return "\n".join(head + body) + "\n", rbtext


def change_plan(findings, selected, meta, notes):
    """Text for a change request / MOP."""
    sel = [f for f in findings if f.fp in selected]
    lines = [f"Change plan: firewall hardening {meta.get('device') or ''}".strip(),
             f"Customer: {meta.get('customer') or '-'}   Consultant: {meta.get('consultant') or '-'}   "
             f"Date: {datetime.date.today().isoformat()}", "",
             "Prerequisites:",
             "- Full config backup taken and stored off the device",
             "- Console or out-of-band access ready if admin access is changed",
             "- Peers informed if VPN settings are changed", "",
             "Steps:"]
    for i, f in enumerate(sel, 1):
        risk = {"auto": "Low", "optional": "Medium", "manual": "Depends on design"}[f.fix_mode]
        lines.append(f"{i}. [{f.check}] {f.title}")
        lines.append(f"   Action: {f.fix}")
        lines.append(f"   Risk: {risk}. Impact: {_impact(f)}")
        lines.append(f"   Verification: {_verify(f)}")
        if notes.get(f.fp):
            lines.append(f"   Note: {notes[f.fp]}")
    lines += ["", "Rollback: run the rollback script or restore the backup."]
    return "\n".join(lines) + "\n"


def _impact(f):
    if f.check.startswith("VPN"):
        return "The tunnel renegotiates and may be down until the peer has been changed."
    if f.check in ("ADM-002", "ADM-003"):
        return "May interrupt administrative access. Test from the management network before logging out."
    if f.check.startswith("FW") or f.check.startswith("OBJ"):
        return "May affect traffic handled by the policy/object."
    return "No expected impact on traffic."


def _verify(f):
    if f.check.startswith("VPN"):
        return "diagnose vpn ike gateway list / tunnel status in the GUI."
    if f.check.startswith("LOG") or f.check in ("FW-006", "FW-007"):
        return "Check that new logs appear in Log & Report / FortiAnalyzer."
    if f.check.startswith("ADM"):
        return "Log in again from the management network and confirm access."
    return "show <section> and test the affected traffic."
