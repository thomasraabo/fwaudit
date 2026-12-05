"""Ændringsscript, rollback-script, change-plan og den rettede fulde konfiguration."""
import datetime

import fortiparse
from fortiparse import Block, Stmt, dump, parse

MODE_DA = {"auto": "Sikker", "optional": "Kræver vurdering", "manual": "Manuel"}


def _active(cli):
    """Linjer uden kommentarer."""
    return "\n".join(ln for ln in cli.splitlines() if not ln.lstrip().startswith("#")).strip()


def full_config(original_text, findings, selected):
    """Fletter de valgte rettelser ind i en frisk kopi af den originale config."""
    root, header = parse(original_text)
    applied = []
    for f in findings:
        if f.fp in selected and f.fix_mode != "manual":
            snip = _active(f.cli)
            if snip:
                fortiparse.merge(root, snip)
                applied.append(f)
    note = [f"#fwaudit: {len(applied)} rettelser flettet ind {datetime.date.today().isoformat()}. "
            "Gennemgå før gendannelse."]
    return dump(root, header + note), applied


def rollback(original_root, snippet):
    """Laver CLI, der sætter de berørte værdier tilbage til originalen."""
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
        # vælg den VDOM-blok med indhold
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
                    out.append(f"{ind}delete {it.name_raw}")  # fandtes ikke før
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
                out.append(f"{ind}# Flyt regel {it.key} tilbage manuelt")


def script(findings, selected, meta, original_root):
    """Ændringsscript med kommentarer, rækkefølge og en rollback-del."""
    sel = [f for f in findings if f.fp in selected]
    today = datetime.date.today().isoformat()
    head = [
        "# ============================================================",
        "# fwaudit ændringsscript",
        f"# Kunde: {meta.get('customer') or '-'}   Enhed: {meta.get('device') or '-'}   Dato: {today}",
        f"# Konsulent: {meta.get('consultant') or '-'}   Change: {meta.get('change') or '-'}",
        "# Gennemgå hver blok før kørsel. Tag backup først:",
        "#   execute backup config ...  (eller GUI: Backup > Configuration)",
        "# Kør i en servicevindue. Ændringer markeret 'Kræver vurdering' kan påvirke drift.",
        "# ============================================================", ""]
    body = []
    rb = []
    for f in sel:
        body.append(f"# --- [{f.check}] {f.title} ({MODE_DA[f.fix_mode]}) ---")
        if f.fix_mode == "manual":
            body.append("# Manuel ændring, kræver input. Kør ikke som den står.")
            body += [ln if ln.startswith("#") else "# " + ln for ln in f.cli.splitlines()] if f.cli else [
                "# " + f.fix]
        else:
            body.append(f.cli)
            r = rollback(original_root, _active(f.cli))
            if r:
                rb.append(f"# --- rollback [{f.check}] {f.title} ---\n{r}")
        body.append("")
    rb.reverse()  # sidste ændring rulles tilbage først
    rbtext = "\n".join(["# ============================================================",
                        "# ROLLBACK: sætter de ændrede værdier tilbage til den uploadede config",
                        "# ============================================================"] + rb) + "\n"
    return "\n".join(head + body) + "\n", rbtext


def change_plan(findings, selected, meta, notes):
    """Tekst til change request / MOP."""
    sel = [f for f in findings if f.fp in selected]
    lines = [f"Change plan: firewall-hardening {meta.get('device') or ''}".strip(),
             f"Kunde: {meta.get('customer') or '-'}   Konsulent: {meta.get('consultant') or '-'}   "
             f"Dato: {datetime.date.today().isoformat()}", "",
             "Forudsætninger:",
             "- Fuld config-backup taget og gemt uden for enheden",
             "- Konsol- eller out-of-band-adgang klar, hvis admin-adgang ændres",
             "- Modparter informeret, hvis VPN-indstillinger ændres", "",
             "Trin:"]
    for i, f in enumerate(sel, 1):
        risk = {"auto": "Lav", "optional": "Middel", "manual": "Afhænger af design"}[f.fix_mode]
        lines.append(f"{i}. [{f.check}] {f.title}")
        lines.append(f"   Handling: {f.fix}")
        lines.append(f"   Risiko: {risk}. Påvirkning: {_impact(f)}")
        lines.append(f"   Verifikation: {_verify(f)}")
        if notes.get(f.fp):
            lines.append(f"   Note: {notes[f.fp]}")
    lines += ["", "Rollback: kør rollback-scriptet eller gendan backuppen."]
    return "\n".join(lines) + "\n"


def _impact(f):
    if f.check.startswith("VPN"):
        return "Tunnelen genforhandles og kan være nede, til modparten er ændret."
    if f.check in ("ADM-002", "ADM-003"):
        return "Kan afbryde administrativ adgang. Test fra management-net før logout."
    if f.check.startswith("FW") or f.check.startswith("OBJ"):
        return "Kan påvirke trafik, som reglen/objektet håndterer."
    return "Ingen forventet påvirkning af trafik."


def _verify(f):
    if f.check.startswith("VPN"):
        return "diagnose vpn ike gateway list / tunnel-status i GUI."
    if f.check.startswith("LOG") or f.check in ("FW-006", "FW-007"):
        return "Tjek at nye logs kommer frem i Log & Report / FortiAnalyzer."
    if f.check.startswith("ADM"):
        return "Log ind igen fra management-net og bekræft adgang."
    return "show <sektion> og test den berørte trafik."
