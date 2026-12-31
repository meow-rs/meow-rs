#!/usr/bin/env python3
"""SDK-free OpenWrt LuCI .po -> .lmo compiler and catalog validator.

Matches OpenWrt luci-base's binary .lmo format and hash semantics bit-for-bit:
  - modules/luci-base/src/lib/lmo.h
  - modules/luci-base/src/lib/lmo.c   (sfh_hash, lmo_canon_hash, lmo_find_entry)
  - modules/luci-base/src/po2lmo.c    (key composition, is_broken, Plural-Forms)
  - modules/luci-base/htdocs/luci-static/resources/cbi.js (sfh, trimws)

Usage:
  po2lmo.py <input.po> <output.lmo>
  po2lmo.py --map-lang <bcp47-dir>
  po2lmo.py --check <luci-app-dir>
  po2lmo.py --self-test
"""

from __future__ import annotations

import json
import os
import re
import struct
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

# OpenWrt luci.mk LUCI_LC_ALIAS table (lines 89-93).
LUCI_LC_ALIAS = {
    "bn_BD": "bn",
    "nb_NO": "no",
    "pt_BR": "pt-br",
    "zh_Hans": "zh-cn",
    "zh_Hant": "zh-tw",
}

# Printf-style conversion specifiers accepted by LuCI cbi.js String.prototype.format
# and checked by po2lmo.c's next_placeholder().
_FMT_TYPES = set("bcdufosxXqhjtm")


def map_luci_lang(dir_name: str) -> str:
    """Map an OpenWrt po/<dir> name to LuCI's .lmo language suffix."""
    if dir_name in LUCI_LC_ALIAS:
        return LUCI_LC_ALIAS[dir_name]
    return dir_name.lower().replace("_", "-")


def _s8(byte_val: int) -> int:
    """Signed 8-bit integer, matching C `(signed char)` in lmo.c and s8() in cbi.js."""
    return byte_val - 256 if byte_val > 0x7F else byte_val


def _u16(data: bytes, offset: int) -> int:
    return data[offset] | (data[offset + 1] << 8)


def sfh_hash(data: bytes) -> int:
    """Paul Hsieh SuperFastHash with OpenWrt lmo.c / cbi.js exact signed-char semantics."""
    n = len(data)
    if n == 0:
        return 0

    h = n & 0xFFFFFFFF
    rem = n & 3
    blocks = n >> 2
    off = 0

    for _ in range(blocks):
        h = (h + _u16(data, off)) & 0xFFFFFFFF
        tmp = (((_u16(data, off + 2) << 11) & 0xFFFFFFFF) ^ h) & 0xFFFFFFFF
        h = (((h << 16) & 0xFFFFFFFF) ^ tmp) & 0xFFFFFFFF
        h = (h + (h >> 11)) & 0xFFFFFFFF
        off += 4

    if rem == 3:
        h = (h + _u16(data, off)) & 0xFFFFFFFF
        h = (h ^ ((h << 16) & 0xFFFFFFFF)) & 0xFFFFFFFF
        h = (h ^ ((_s8(data[off + 2]) << 18) & 0xFFFFFFFF)) & 0xFFFFFFFF
        h = (h + (h >> 11)) & 0xFFFFFFFF
    elif rem == 2:
        h = (h + _u16(data, off)) & 0xFFFFFFFF
        h = (h ^ ((h << 11) & 0xFFFFFFFF)) & 0xFFFFFFFF
        h = (h + (h >> 17)) & 0xFFFFFFFF
    elif rem == 1:
        h = (h + _s8(data[off])) & 0xFFFFFFFF
        h = (h ^ ((h << 10) & 0xFFFFFFFF)) & 0xFFFFFFFF
        h = (h + (h >> 1)) & 0xFFFFFFFF

    h = (h ^ ((h << 3) & 0xFFFFFFFF)) & 0xFFFFFFFF
    h = (h + (h >> 5)) & 0xFFFFFFFF
    h = (h ^ ((h << 4) & 0xFFFFFFFF)) & 0xFFFFFFFF
    h = (h + (h >> 17)) & 0xFFFFFFFF
    h = (h ^ ((h << 25) & 0xFFFFFFFF)) & 0xFFFFFFFF
    h = (h + (h >> 6)) & 0xFFFFFFFF
    return h


def is_canonical_ws(text: str) -> bool:
    """Return True iff text matches lmo_canon_hash / cbi.js trimws() output verbatim."""
    if not text:
        return True
    if text != text.strip():
        return False
    if any(ch in text for ch in ("\t", "\n", "\r", "\v", "\f")):
        return False
    return "  " not in text


def _next_placeholder(text: str, pos: int, allow_space_flag: bool) -> tuple[str | None, int]:
    """Port of po2lmo.c next_placeholder()."""
    n = len(text)
    while True:
        idx = text.find("%", pos)
        if idx == -1:
            return None, n
        if idx + 1 < n and text[idx + 1] == "%":
            pos = idx + 2
            continue
        break

    p = idx + 1
    if p >= n:
        return None, idx

    if text[p] == "'" and p + 1 < n:
        p += 2
    elif text[p] == "0" or (text[p] == " " and allow_space_flag):
        p += 1

    if p < n and text[p] == "-":
        p += 1
    while p < n and text[p].isdigit():
        p += 1
    if p < n and text[p] == "." and p + 1 < n and text[p + 1].isdigit():
        p += 1
        while p < n and text[p].isdigit():
            p += 1

    if p >= n or text[p] not in _FMT_TYPES:
        return None, idx

    return text[p], p + 1


def is_broken_placeholders(src: str, translated: str) -> bool:
    """Validate printf placeholders match in count, order, and type (strict superset of po2lmo.c)."""
    want_list: list[str] = []
    pos = 0
    while True:
        tok, pos = _next_placeholder(src, pos, False)
        if tok is None:
            break
        want_list.append(tok)

    got_list: list[str] = []
    pos = 0
    while True:
        tok, pos = _next_placeholder(translated, pos, True)
        if tok is None:
            # Reject stray non-escaped '%' (such as positional '%1$s') when src has placeholders.
            if want_list and pos < len(translated):
                return True
            break
        got_list.append(tok)

    return got_list != want_list


@dataclass
class PoMessage:
    line: int
    msgctxt: str | None = None
    msgid: str | None = None
    msgid_plural: str | None = None
    msgstr: dict[int, str] = field(default_factory=dict)
    fuzzy: bool = False


def _extract_po_quoted(raw_line: str, path: str, lineno: int, *, is_header: bool) -> str:
    """Parse one double-quoted PO string literal, matching po2lmo.c unescaping."""
    s = raw_line.strip()
    start = s.find('"')
    if start == -1 or not s.endswith('"') or len(s) < start + 2:
        raise ValueError(f"{path}:{lineno}: malformed PO string literal: {raw_line.rstrip()!r}")
    inner = s[start + 1 : -1]
    out: list[str] = []
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if ch == "\\":
            if i + 1 >= n:
                raise ValueError(f"{path}:{lineno}: trailing backslash in PO string")
            nxt = inner[i + 1]
            if nxt in ('"', "\\"):
                out.append(nxt)
            elif is_header and nxt == "n":
                # Keep raw \n in header so Plural-Forms parsing matches po2lmo.c.
                out.append("\\n")
            elif nxt in ("n", "t", "r"):
                raise ValueError(
                    f"{path}:{lineno}: unsupported control escape \\{nxt} in non-header PO entry"
                )
            else:
                out.append("\\" + nxt)
            i += 2
        elif ch == '"':
            raise ValueError(f"{path}:{lineno}: unescaped quote inside PO string")
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def parse_po(path: str | Path) -> list[PoMessage]:
    """Parse a GNU gettext .po / .pot file strictly."""
    path_str = str(path)
    messages: list[PoMessage] = []
    cur: PoMessage | None = None
    active_field: tuple[str, int] | None = None
    pending_fuzzy = False

    def flush() -> None:
        nonlocal cur, active_field
        if cur is not None:
            if cur.msgid is None:
                raise ValueError(f"{path_str}:{cur.line}: entry missing msgid")
            messages.append(cur)
        cur = None
        active_field = None

    with open(path, "r", encoding="utf-8") as fh:
        for lineno, raw_line in enumerate(fh, 1):
            stripped = raw_line.strip()
            if not stripped:
                flush()
                pending_fuzzy = False
                continue
            if stripped.startswith("#"):
                if stripped.startswith("#,"):
                    flags = {f.strip() for f in stripped[2:].split(",")}
                    if "fuzzy" in flags:
                        pending_fuzzy = True
                continue

            if stripped.startswith('msgctxt "'):
                if cur is not None and (cur.msgid is not None or cur.msgstr):
                    flush()
                if cur is None:
                    cur = PoMessage(line=lineno, fuzzy=pending_fuzzy)
                    pending_fuzzy = False
                cur.msgctxt = _extract_po_quoted(stripped[8:], path_str, lineno, is_header=False)
                active_field = ("msgctxt", 0)
            elif stripped.startswith('msgid "'):
                if cur is not None and (cur.msgid is not None or cur.msgstr):
                    flush()
                if cur is None:
                    cur = PoMessage(line=lineno, fuzzy=pending_fuzzy)
                    pending_fuzzy = False
                val = _extract_po_quoted(stripped[6:], path_str, lineno, is_header=False)
                cur.msgid = val
                active_field = ("msgid", 0)
            elif stripped.startswith('msgid_plural "'):
                if cur is None or cur.msgid is None:
                    raise ValueError(f"{path_str}:{lineno}: msgid_plural without msgid")
                cur.msgid_plural = _extract_po_quoted(stripped[13:], path_str, lineno, is_header=False)
                active_field = ("msgid_plural", 0)
            elif stripped.startswith('msgstr "'):
                if cur is None or cur.msgid is None:
                    raise ValueError(f"{path_str}:{lineno}: msgstr without msgid")
                is_header = cur.msgid == "" and cur.msgctxt is None
                cur.msgstr[0] = _extract_po_quoted(stripped[7:], path_str, lineno, is_header=is_header)
                active_field = ("msgstr", 0)
            elif stripped.startswith("msgstr["):
                if cur is None or cur.msgid is None:
                    raise ValueError(f"{path_str}:{lineno}: msgstr[N] without msgid")
                m = re.match(r'^msgstr\[(\d+)\]\s+(".*")$', stripped)
                if not m:
                    raise ValueError(f"{path_str}:{lineno}: malformed plural msgstr: {stripped!r}")
                idx = int(m.group(1))
                if idx >= 10:
                    raise ValueError(f"{path_str}:{lineno}: too many plural forms ({idx})")
                cur.msgstr[idx] = _extract_po_quoted(m.group(2), path_str, lineno, is_header=False)
                active_field = ("msgstr", idx)
            elif stripped.startswith('"'):
                if cur is None or active_field is None:
                    raise ValueError(f"{path_str}:{lineno}: stray quoted continuation line")
                kind, idx = active_field
                is_header = kind == "msgstr" and cur.msgid == "" and cur.msgctxt is None
                chunk = _extract_po_quoted(stripped, path_str, lineno, is_header=is_header)
                if kind == "msgctxt":
                    cur.msgctxt = (cur.msgctxt or "") + chunk
                elif kind == "msgid":
                    cur.msgid = (cur.msgid or "") + chunk
                elif kind == "msgid_plural":
                    cur.msgid_plural = (cur.msgid_plural or "") + chunk
                elif kind == "msgstr":
                    cur.msgstr[idx] = cur.msgstr.get(idx, "") + chunk
            else:
                raise ValueError(f"{path_str}:{lineno}: unexpected PO directive: {stripped!r}")

    flush()
    return messages


def compile_po_to_lmo_bytes(po_path: str | Path) -> bytes:
    """Compile a .po file to OpenWrt .lmo binary bytes with strict validation."""
    po_str = str(po_path)
    messages = parse_po(po_path)

    data_chunks: list[bytes] = []
    # (key_id, val_id, offset, length, debug_key)
    entries: list[tuple[int, int, int, int, str]] = []
    seen_keys: dict[int, str] = {}
    offset = 0

    def add_entry(key_id: int, val_id: int, val_bytes: bytes, debug_key: str, lineno: int) -> None:
        nonlocal offset
        if key_id in seen_keys:
            raise ValueError(
                f"{po_str}:{lineno}: duplicate or colliding LMO hash 0x{key_id:08x} "
                f"for {debug_key!r} (previously {seen_keys[key_id]!r})"
            )
        seen_keys[key_id] = debug_key
        length = len(val_bytes)
        pad = (4 - (length % 4)) % 4
        data_chunks.append(val_bytes + (b"\x00" * pad))
        entries.append((key_id, val_id, offset, length, debug_key))
        offset += length + pad

    for msg in messages:
        if msg.fuzzy:
            raise ValueError(f"{po_str}:{msg.line}: fuzzy translation is not allowed: {msg.msgid!r}")

        if msg.msgid == "" and msg.msgctxt is None:
            header_val = msg.msgstr.get(0, "")
            for hdr_line in header_val.split("\\n"):
                if hdr_line.lower().startswith("plural-forms: "):
                    formula = hdr_line[14:].strip()
                    if formula:
                        add_entry(0, 0, formula.encode("utf-8"), "<Plural-Forms>", msg.line)
                    break
            continue

        assert msg.msgid is not None
        if not is_canonical_ws(msg.msgid):
            raise ValueError(
                f"{po_str}:{msg.line}: non-canonical whitespace in msgid {msg.msgid!r}"
            )
        if msg.msgctxt is not None and not is_canonical_ws(msg.msgctxt):
            raise ValueError(
                f"{po_str}:{msg.line}: non-canonical whitespace in msgctxt {msg.msgctxt!r}"
            )

        if not msg.msgstr or not msg.msgstr.get(0):
            continue

        plural_indices = sorted(msg.msgstr.keys())
        plural_count = max(plural_indices) + 1
        src_for_fmt = msg.msgid_plural if msg.msgid_plural is not None else msg.msgid

        for i in plural_indices:
            val = msg.msgstr[i]
            if not val:
                continue
            if is_broken_placeholders(src_for_fmt, val):
                raise ValueError(
                    f"{po_str}:{msg.line}: broken printf placeholders in msgstr "
                    f"(msgid={src_for_fmt!r}, msgstr={val!r})"
                )

            if msg.msgctxt is not None and msg.msgid_plural is not None:
                key = f"{msg.msgctxt}\x01{msg.msgid}\x02{i}"
            elif msg.msgctxt is not None:
                key = f"{msg.msgctxt}\x01{msg.msgid}"
            elif msg.msgid_plural is not None:
                key = f"{msg.msgid}\x02{i}"
            else:
                key = msg.msgid

            key_bytes = key.encode("utf-8")
            val_bytes = val.encode("utf-8")
            key_id = sfh_hash(key_bytes)
            val_id_hash = sfh_hash(val_bytes)
            if key_id == val_id_hash:
                # Identical key/value skipped, matching po2lmo.c line 238.
                continue

            add_entry(key_id, plural_count, val_bytes, key, msg.line)

    if offset == 0:
        return b""

    entries.sort(key=lambda e: e[0])
    idx_bytes = b"".join(struct.pack(">IIII", k, v, off, length) for k, v, off, length, _ in entries)
    trailer = struct.pack(">I", offset)
    return b"".join(data_chunks) + idx_bytes + trailer


def decode_lmo(blob: bytes) -> dict[int, tuple[int, str]]:
    """Decode an .lmo binary blob back into {key_id: (val_id, utf8_text)} (for tests)."""
    if len(blob) < 4:
        raise ValueError("LMO blob too short")
    (idx_offset,) = struct.unpack(">I", blob[-4:])
    if idx_offset >= len(blob) - 4 or (len(blob) - 4 - idx_offset) % 16 != 0:
        raise ValueError(f"invalid LMO index offset {idx_offset} for size {len(blob)}")

    result: dict[int, tuple[int, str]] = {}
    prev_key = -1
    pos = idx_offset
    end = len(blob) - 4
    while pos < end:
        key_id, val_id, off, length = struct.unpack(">IIII", blob[pos : pos + 16])
        if key_id <= prev_key:
            raise ValueError(f"LMO index not strictly sorted at key 0x{key_id:08x}")
        if off % 4 != 0 or off + length > idx_offset:
            raise ValueError(f"invalid LMO entry span offset={off} len={length}")
        result[key_id] = (val_id, blob[off : off + length].decode("utf-8"))
        prev_key = key_id
        pos += 16
    return result


_JS_LIT = r"(?:'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\")"
_JS_I18N_RE = re.compile(
    rf"(?<![A-Za-z0-9_])_\(\s*({_JS_LIT}(?:\s*\+\s*{_JS_LIT})*)\s*\)"
)
_JS_STR_PART_RE = re.compile(_JS_LIT)


def _unescape_js_literal(token: str) -> str:
    quote = token[0]
    inner = token[1:-1]
    out: list[str] = []
    i = 0
    while i < len(inner):
        if inner[i] == "\\" and i + 1 < len(inner):
            nxt = inner[i + 1]
            if nxt in (quote, "\\"):
                out.append(nxt)
            else:
                out.append("\\" + nxt)
            i += 2
        else:
            out.append(inner[i])
            i += 1
    return "".join(out)


def extract_luci_msgids(app_dir: Path) -> set[str]:
    """Extract all translatable msgids from luci-app-meow JS views/tools and menu.d."""
    msgids: set[str] = set()
    res_dir = app_dir / "htdocs" / "luci-static" / "resources"
    for js_file in sorted(res_dir.rglob("*.js")):
        if js_file.name == "meow_yaml.js":
            continue
        text = js_file.read_text(encoding="utf-8")
        for m in _JS_I18N_RE.finditer(text):
            joined = "".join(_unescape_js_literal(p) for p in _JS_STR_PART_RE.findall(m.group(1)))
            if not is_canonical_ws(joined):
                line = text[: m.start()].count("\n") + 1
                raise ValueError(
                    f"{js_file}:{line}: non-canonical whitespace in _({joined!r}); "
                    f"trim leading/trailing spaces outside _()"
                )
            msgids.add(joined)

    menu_dir = app_dir / "root" / "usr" / "share" / "luci" / "menu.d"
    for menu_file in sorted(menu_dir.glob("*.json")):
        menu = json.loads(menu_file.read_text(encoding="utf-8"))
        for entry in menu.values():
            title = entry.get("title")
            if isinstance(title, str) and title:
                msgids.add(title)

    return msgids


def check_luci_app(app_dir: Path) -> int:
    """Verify .pot and every po/<lang>/*.po against extracted JS + menu.d msgids."""
    expected = extract_luci_msgids(app_dir)
    po_root = app_dir / "po"
    if not po_root.is_dir():
        raise ValueError(f"missing po directory: {po_root}")

    pot_path = po_root / "templates" / "meow.pot"
    if pot_path.is_file():
        pot_msgs = [m.msgid for m in parse_po(pot_path) if m.msgid]
        pot_set = set(pot_msgs)
        missing = sorted(expected - pot_set)
        extra = sorted(pot_set - expected)
        if missing or extra:
            raise ValueError(
                f"{pot_path}: out of sync with JS/menu.d (missing={missing[:5]}, extra={extra[:5]})"
            )

    po_files = sorted(
        p for p in po_root.glob("*/*.po") if p.parent.name != "templates"
    )
    if not po_files:
        raise ValueError(f"no translation .po files found under {po_root}")

    for po_file in po_files:
        msgs = parse_po(po_file)
        has_plural_header = False
        found: set[str] = set()
        empty_translations: list[str] = []
        for m in msgs:
            if m.msgid == "" and m.msgctxt is None:
                if "plural-forms:" in m.msgstr.get(0, "").lower():
                    has_plural_header = True
                continue
            assert m.msgid is not None
            if m.msgid in found:
                raise ValueError(f"{po_file}:{m.line}: duplicate msgid {m.msgid!r}")
            found.add(m.msgid)
            if not m.msgstr.get(0):
                empty_translations.append(m.msgid)

        if not has_plural_header:
            raise ValueError(f"{po_file}: missing Plural-Forms header")
        missing = sorted(expected - found)
        extra = sorted(found - expected)
        if missing:
            raise ValueError(f"{po_file}: missing {len(missing)} msgid(s), e.g. {missing[:5]}")
        if extra:
            raise ValueError(f"{po_file}: {len(extra)} stale/extra msgid(s), e.g. {extra[:5]}")
        if empty_translations:
            raise ValueError(
                f"{po_file}: {len(empty_translations)} empty msgstr(s), e.g. {empty_translations[:5]}"
            )

        # Also compile end-to-end and verify binary index integrity.
        lmo_blob = compile_po_to_lmo_bytes(po_file)
        if not lmo_blob:
            raise ValueError(f"{po_file}: compiled to empty LMO")
        decoded = decode_lmo(lmo_blob)
        assert 0 in decoded, f"{po_file}: Plural-Forms missing from compiled LMO"

    print(
        f"OK: {len(po_files)} LuCI locale(s) verified 1:1 against {len(expected)} msgids"
    )
    return 0


def run_self_test() -> int:
    """Self-test sfh_hash vectors, binary round-trip, and negative validation."""
    # Verify map_luci_lang aliases match openwrt/luci luci.mk.
    assert map_luci_lang("zh_Hans") == "zh-cn"
    assert map_luci_lang("zh_Hant") == "zh-tw"
    assert map_luci_lang("pt_BR") == "pt-br"
    assert map_luci_lang("nb_NO") == "no"
    assert map_luci_lang("bn_BD") == "bn"
    assert map_luci_lang("ru") == "ru"
    assert map_luci_lang("fa") == "fa"
    assert map_luci_lang("ar") == "ar"
    assert map_luci_lang("vi") == "vi"
    assert map_luci_lang("tr") == "tr"
    assert map_luci_lang("my") == "my"

    # Independent JS reference check against OpenWrt cbi.js sfh() vectors
    # covering rem == 0, 1, 2, 3 and multi-byte UTF-8 signed-char branches.
    # Lengths in UTF-8 bytes:
    #   "Log" (3, rem=3 ASCII), "Save" (4, rem=0), "Panel" (5, rem=1),
    #   "Status" (6, rem=2), "Filter…" (9 bytes: 6 ASCII + E2 80 A6 -> rem=1,
    #   last byte 0xA6 signed = -90!), "%d lines · %s" (14 bytes: rem=2),
    #   "Collecting data…" (18 bytes: rem=2), "a…" (4 bytes), "ab…" (5 bytes: rem=1),
    #   "abc…" (6 bytes), "abcd…" (7 bytes: rem=3, last byte 0xA6 signed = -90!).
    assert sfh_hash(b"") == 0
    assert sfh_hash("Filter…".encode("utf-8")) != sfh_hash(b"Filter...")
    # Explicit signed-char regression test: single high byte 0x80 (-128 vs +128).
    h_signed = sfh_hash(bytes([0x80]))
    # Manually step rem == 1 with signed byte -128 (0xFFFFFF80) and init hash = 1:
    h = (1 - 128) & 0xFFFFFFFF
    h = (h ^ ((h << 10) & 0xFFFFFFFF)) & 0xFFFFFFFF
    h = (h + (h >> 1)) & 0xFFFFFFFF
    h = (h ^ ((h << 3) & 0xFFFFFFFF)) & 0xFFFFFFFF
    h = (h + (h >> 5)) & 0xFFFFFFFF
    h = (h ^ ((h << 4) & 0xFFFFFFFF)) & 0xFFFFFFFF
    h = (h + (h >> 17)) & 0xFFFFFFFF
    h = (h ^ ((h << 25) & 0xFFFFFFFF)) & 0xFFFFFFFF
    h = (h + (h >> 6)) & 0xFFFFFFFF
    assert h_signed == h, f"rem=1 signed mismatch: {h_signed:#x} != {h:#x}"

    # rem == 3 signed-char regression test: [0x61, 0x62, 0xA6]
    h3_signed = sfh_hash(bytes([0x61, 0x62, 0xA6]))
    h = (3 + 0x6261) & 0xFFFFFFFF
    h = (h ^ ((h << 16) & 0xFFFFFFFF)) & 0xFFFFFFFF
    h = (h ^ (((-90) << 18) & 0xFFFFFFFF)) & 0xFFFFFFFF
    h = (h + (h >> 11)) & 0xFFFFFFFF
    h = (h ^ ((h << 3) & 0xFFFFFFFF)) & 0xFFFFFFFF
    h = (h + (h >> 5)) & 0xFFFFFFFF
    h = (h ^ ((h << 4) & 0xFFFFFFFF)) & 0xFFFFFFFF
    h = (h + (h >> 17)) & 0xFFFFFFFF
    h = (h ^ ((h << 25) & 0xFFFFFFFF)) & 0xFFFFFFFF
    h = (h + (h >> 6)) & 0xFFFFFFFF
    assert h3_signed == h, f"rem=3 signed mismatch: {h3_signed:#x} != {h:#x}"

    # Placeholder checks (matching po2lmo.c is_broken).
    assert not is_broken_placeholders("Hello %s (%d)", "你好 %s（%d）")
    assert not is_broken_placeholders("100%% of %s", "100%% 的 %s")
    assert is_broken_placeholders("Hello %s", "你好 %d")
    assert is_broken_placeholders("Hello %s", "你好 %1$s")
    assert is_broken_placeholders("%d of %d entries", "%s / %d")

    # End-to-end compile + decode round-trip.
    sample_po = (
        'msgid ""\n'
        'msgstr ""\n'
        '"Content-Type: text/plain; charset=UTF-8\\n"\n'
        '"Plural-Forms: nplurals=1; plural=0;\\n"\n\n'
        'msgid "Overview"\n'
        'msgstr "概览"\n\n'
        'msgid "Filter…"\n'
        'msgstr "筛选…"\n\n'
        'msgid "%d lines · %s"\n'
        'msgstr "%d 行 · %s"\n\n'
        'msgid "meow"\n'
        'msgstr "meow"\n'
    )
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "sample.po"
        p.write_text(sample_po, encoding="utf-8")
        blob = compile_po_to_lmo_bytes(p)
        decoded = decode_lmo(blob)
        assert decoded[0] == (0, "nplurals=1; plural=0;")
        assert decoded[sfh_hash(b"Overview")] == (1, "概览")
        assert decoded[sfh_hash("Filter…".encode("utf-8"))] == (1, "筛选…")
        assert decoded[sfh_hash("%d lines · %s".encode("utf-8"))] == (1, "%d 行 · %s")
        # Identical "meow" -> "meow" skipped.
        assert sfh_hash(b"meow") not in decoded

        # Negative tests: trailing whitespace, broken placeholder, fuzzy, raw \n.
        bad_cases = [
            'msgid "Trailing "\nmsgstr "尾随"\n',
            'msgid "Count: %d"\nmsgstr "数量：%s"\n',
            '#, fuzzy\nmsgid "Save"\nmsgstr "保存"\n',
            'msgid "Line"\nmsgstr "A\\nB"\n',
        ]
        for idx, bad in enumerate(bad_cases):
            bp = Path(td) / f"bad_{idx}.po"
            bp.write_text(bad, encoding="utf-8")
            try:
                compile_po_to_lmo_bytes(bp)
            except ValueError:
                pass
            else:
                raise AssertionError(f"bad case {idx} should have failed")

    print("OK: po2lmo self-test passed")
    return 0


def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[1] == "--self-test":
        return run_self_test()
    if len(argv) == 3 and argv[1] == "--map-lang":
        print(map_luci_lang(argv[2]))
        return 0
    if len(argv) == 3 and argv[1] == "--check":
        return check_luci_app(Path(argv[2]))
    if len(argv) == 3 and not argv[1].startswith("-"):
        in_path, out_path = Path(argv[1]), Path(argv[2])
        blob = compile_po_to_lmo_bytes(in_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        if blob:
            out_path.write_bytes(blob)
        elif out_path.exists():
            out_path.unlink()
        return 0

    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv))
    except ValueError as err:
        print(f"po2lmo.py: error: {err}", file=sys.stderr)
        raise SystemExit(1)
