"""Parser and serializer for FortiOS CLI configuration (FortiGate backup and FortiManager CLI export).

The configuration becomes a tree of Block (config/edit) and Stmt (set/unset/delete etc.).
The tree can be written out again, and a CLI snippet can be merged in (used for the corrected config).
"""
import re

_NEEDS_QUOTE = re.compile(r'[\s"\'\\]')


class Token:
    __slots__ = ("val", "raw")

    def __init__(self, val, raw=None):
        self.val = val
        self.raw = raw if raw is not None else quote(val)

    def __repr__(self):
        return f"Token({self.val!r})"


def quote(val):
    if val == "" or _NEEDS_QUOTE.search(val):
        return '"' + val.replace("\\", "\\\\").replace('"', '\\"') + '"'
    return val


class Stmt:
    """A line such as set/unset/delete/append/select/clear/purge."""
    __slots__ = ("cmd", "key", "args")

    def __init__(self, cmd, key=None, args=None):
        self.cmd = cmd
        self.key = key
        self.args = args or []

    @property
    def values(self):
        return [t.val for t in self.args]


class Block:
    """config <path> or edit <name>. kind: root, config, edit."""
    __slots__ = ("kind", "name", "name_raw", "items", "parent")

    def __init__(self, kind, name="", name_raw=None, parent=None):
        self.kind = kind
        self.name = name
        self.name_raw = name_raw if name_raw is not None else quote(name)
        self.items = []
        self.parent = parent

    # ---- lookups ----
    def get(self, key, default=None):
        """First value of 'set key'."""
        for it in self.items:
            if isinstance(it, Stmt) and it.cmd == "set" and it.key == key:
                return it.values[0] if it.values else ""
        return default

    def getall(self, key):
        for it in self.items:
            if isinstance(it, Stmt) and it.cmd == "set" and it.key == key:
                return it.values
        return []

    def has(self, key):
        return any(isinstance(it, Stmt) and it.cmd == "set" and it.key == key for it in self.items)

    def config(self, path):
        for it in self.items:
            if isinstance(it, Block) and it.kind == "config" and it.name == path:
                return it
        return None

    def configs(self, path):
        return [it for it in self.items if isinstance(it, Block) and it.kind == "config" and it.name == path]

    def edits(self):
        return [it for it in self.items if isinstance(it, Block) and it.kind == "edit"]

    def edit(self, name):
        for it in self.items:
            if isinstance(it, Block) and it.kind == "edit" and it.name == name:
                return it
        return None

    def blocks(self):
        return [it for it in self.items if isinstance(it, Block)]

    def walk(self):
        """All blocks and lines in the tree (depth first)."""
        for it in self.items:
            yield it
            if isinstance(it, Block):
                yield from it.walk()

    def path(self):
        parts, b = [], self
        while b is not None and b.kind != "root":
            parts.append(("config " if b.kind == "config" else "edit ") + b.name)
            b = b.parent
        return " > ".join(reversed(parts))

    def __repr__(self):
        return f"Block({self.kind} {self.name!r}, {len(self.items)} items)"


class ParseError(ValueError):
    pass


def tokenize(text):
    """Splits the text into lines of tokens. Quoted strings may span several lines (certificates)."""
    lines, cur, i, n = [], [], 0, len(text)
    comments = []
    at_line_start = True
    while i < n:
        c = text[i]
        if c == "\n":
            if cur:
                lines.append(cur)
                cur = []
            at_line_start = True
            i += 1
            continue
        if c in " \t\r":
            i += 1
            continue
        if c == "#" and at_line_start and not cur:
            j = text.find("\n", i)
            j = n if j < 0 else j
            comments.append((len(lines), text[i:j].rstrip("\r")))
            i = j
            continue
        at_line_start = False
        if c in "\"'":
            q, j, buf = c, i + 1, []
            while j < n and text[j] != q:
                if text[j] == "\\" and j + 1 < n:
                    buf.append(text[j + 1])
                    j += 2
                    continue
                buf.append(text[j])
                j += 1
            cur.append(Token("".join(buf), text[i:j + 1]))
            i = j + 1
            continue
        j = i
        while j < n and text[j] not in " \t\r\n":
            if text[j] == "\\" and j + 1 < n:
                j += 2
                continue
            j += 1
        raw = text[i:j]
        cur.append(Token(raw.replace("\\ ", " "), raw))
        i = j
    if cur:
        lines.append(cur)
    return lines, comments


def parse(text):
    """Returns (root, header) where header is the comment lines at the top (e.g. #config-version=...)."""
    text = text.replace("﻿", "")
    lines, comments = tokenize(text)
    header = [c for idx, c in comments if idx == 0]
    root = Block("root")
    stack = [root]
    for ln in lines:
        word = ln[0].val
        top = stack[-1]
        if word == "config":
            if len(ln) < 2:
                continue
            b = Block("config", " ".join(t.val for t in ln[1:]), " ".join(t.raw for t in ln[1:]), top)
            top.items.append(b)
            stack.append(b)
        elif word == "edit":
            if len(ln) < 2:
                continue
            b = Block("edit", ln[1].val, ln[1].raw, top)
            top.items.append(b)
            stack.append(b)
        elif word == "next":
            if top.kind == "edit":
                stack.pop()
        elif word == "end":
            if top.kind == "edit":  # a missing 'next' is tolerated
                stack.pop()
                top = stack[-1]
            if top.kind == "config":
                stack.pop()
        elif word in ("set", "unset", "append", "select", "unselect") and len(ln) >= 2:
            top.items.append(Stmt(word, ln[1].val, ln[2:]))
        elif word in ("delete", "purge", "clear", "rename", "move", "abort"):
            top.items.append(Stmt(word, ln[1].val if len(ln) > 1 else None, ln[2:]))
        else:
            top.items.append(Stmt(word, None, ln[1:]))
    if not any(isinstance(it, Block) for it in root.items):
        raise ParseError("The file does not look like a FortiGate/FortiManager CLI configuration.")
    return root, header


def dump(root, header=None):
    out = list(header or [])
    _dump(root, 0, out)
    return "\n".join(out) + "\n"


def _dump(block, depth, out):
    ind = "    " * depth
    for it in block.items:
        if isinstance(it, Block):
            if it.kind == "config":
                out.append(f"{ind}config {it.name_raw}")
                _dump(it, depth + 1, out)
                out.append(f"{ind}end")
            else:
                out.append(f"{ind}edit {it.name_raw}")
                _dump(it, depth + 1, out)
                out.append(f"{ind}next")
        else:
            parts = [it.cmd] + ([it.key] if it.key is not None else []) + [t.raw for t in it.args]
            out.append(ind + " ".join(parts))


# ---------- Contexts (VDOM) ----------

class Context:
    """A VDOM (or the whole device without VDOMs). glob is where 'system ...' lives."""

    def __init__(self, name, vdom, glob, multi):
        self.name = name
        self.vdom = vdom
        self.glob = glob
        self.multi = multi

    def cfg(self, path):
        """Find 'config <path>' in the VDOM, otherwise in global."""
        return self.vdom.config(path) or self.glob.config(path)

    def cfg_edits(self, path):
        b = self.cfg(path)
        return b.edits() if b else []


def contexts(root):
    """Finds VDOMs. Without VDOMs the whole root is one context."""
    vdom_cfgs = root.configs("vdom")
    if not vdom_cfgs:
        return [Context("root", root, root, False)]
    glob = root.config("global") or root
    found = {}
    for vc in vdom_cfgs:
        for e in vc.edits():
            # The first 'config vdom' only declares the names; the one with content wins
            if e.blocks() or e.name not in found:
                found[e.name] = e
    return [Context(name, b, glob, True) for name, b in found.items()]


def header_info(header):
    """Model and firmware from '#config-version=FGT60F-7.2.5-FW-build1517-230606:opmode=0:...'."""
    info = {"model": None, "version": None, "build": None}
    for line in header:
        m = re.search(r"#config-version=([A-Z0-9]+)-(\d+\.\d+\.\d+)-FW-build(\d+)", line)
        if m:
            info.update(model=m.group(1), version=m.group(2), build=m.group(3))
    return info


# ---------- Merging changes ----------

def merge(root, snippet):
    """Merges a CLI snippet into the tree the way FortiOS would: set replaces, unset removes,
    delete removes an edit. Lines starting with # are skipped."""
    sroot, _ = parse(snippet) if snippet.strip() else (Block("root"), [])
    _merge(root, sroot)


def _find_vdom_edit(target, name):
    """In multi-VDOM files 'config vdom' appears several times. Pick the edit with content."""
    best = None
    for vc in target.configs("vdom"):
        e = vc.edit(name)
        if e is not None and (best is None or e.blocks()):
            best = e
    return best


def _merge(target, src):
    for it in src.items:
        if isinstance(it, Block):
            if it.kind == "config":
                tb = target.config(it.name)
                if tb is None:
                    tb = Block("config", it.name, it.name_raw, target)
                    target.items.append(tb)
                if it.name == "vdom":
                    for e in it.edits():
                        te = _find_vdom_edit(target, e.name) or tb.edit(e.name)
                        if te is None:
                            te = Block("edit", e.name, e.name_raw, tb)
                            tb.items.append(te)
                        _merge(te, e)
                else:
                    _merge(tb, it)
            else:
                te = target.edit(it.name)
                if te is None:
                    te = Block("edit", it.name, it.name_raw, target)
                    target.items.append(te)
                _merge(te, it)
        else:
            _apply(target, it)


def _apply(target, st):
    if st.cmd == "set":
        for i, old in enumerate(target.items):
            if isinstance(old, Stmt) and old.cmd == "set" and old.key == st.key:
                target.items[i] = st
                return
        # new 'set' lines go before sub-blocks so the order resembles FortiOS
        pos = next((i for i, x in enumerate(target.items) if isinstance(x, Block)), len(target.items))
        target.items.insert(pos, st)
    elif st.cmd == "unset":
        target.items = [x for x in target.items
                        if not (isinstance(x, Stmt) and x.cmd == "set" and x.key == st.key)]
    elif st.cmd == "delete":
        target.items = [x for x in target.items
                        if not (isinstance(x, Block) and x.kind == "edit" and x.name == st.key)]
    elif st.cmd == "append":
        for old in target.items:
            if isinstance(old, Stmt) and old.cmd == "set" and old.key == st.key:
                old.args = old.args + [a for a in st.args if a.val not in old.values]
                return
        target.items.append(Stmt("set", st.key, st.args))
    elif st.cmd == "unselect":
        for old in target.items:
            if isinstance(old, Stmt) and old.cmd == "set" and old.key == st.key:
                rm = set(st.values)
                old.args = [a for a in old.args if a.val not in rm]
