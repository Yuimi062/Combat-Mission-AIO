#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Generate and verify the hook manifest from Hooks::Init in hooks.cpp.

Reads descriptor registrations in ``Hooks::Init``, checks consistency against
``hooks.h``, ``RefreshHookList``, ``InstallAll``, and ``UninstallAll``, and
updates the generated section of ``aio/docs/hook_manifest.md`` (plus an optional
JSON summary).
"""

from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

TOOLS_DIR = Path(__file__).resolve().parent
AIO_ROOT = TOOLS_DIR.parent
REPO_ROOT = AIO_ROOT.parent

DEFAULT_SOURCE = AIO_ROOT / "middleware/src/hooks.cpp"
DEFAULT_HEADER = AIO_ROOT / "middleware/src/hooks.h"
DEFAULT_MARKDOWN = AIO_ROOT / "docs/hook_manifest.md"
DEFAULT_JSON = AIO_ROOT / ".tmp/hook-manifest-audit.json"

BEGIN_MARKER = "<!-- BEGIN GENERATED HOOK MANIFEST (aio/tools/generate_hook_manifest.py) -->"
END_MARKER = "<!-- END GENERATED HOOK MANIFEST -->"

# Hooks::Init statements that are known not to register, reorder or mutate any
# descriptor or m_hooks entry. They are accepted verbatim and never rendered as
# registrations; every other unknown statement stays a hard error. Each entry is
# the whole normalized statement, so a new call site must be documented here.
NON_REGISTERING_INIT_CALLS = {
    # Conditional D40 smallarm selector draw source (registry only; no hook,
    # no descriptor, no m_hooks entry).
    "InstallHooksUniformSource(host_base)",
}

DESCRIPTOR_RE = re.compile(r"^(s_hk[0-9A-Za-z_]+)\.([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$", re.S)
PUSH_RE = re.compile(r"^m_hooks\s*\.\s*push_back\s*\(\s*(s_hk[0-9A-Za-z_]+)\s*\)$", re.S)
AUX_ASSIGN_RE = re.compile(r"^(s_hk[0-9A-Za-z_]+)\s*=\s*(.*)$", re.S)
LOCAL_DECL_RE = re.compile(
    r"^(?:(?:const|static|unsigned|signed)\s+)*"
    r"(?:uint(?:8|16|32|64)_t|int(?:8|16|32|64)_t|size_t|uintptr_t|intptr_t|int|long|short|char|bool|auto|float|double|std::[A-Za-z_:<>]+)"
    r"\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$",
    re.S,
)
PLAIN_ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$", re.S)
STATUS_RE = re.compile(r"^HookStatus::([A-Za-z_][A-Za-z0-9_]*)$")
HEX_RE = re.compile(r"0x[0-9A-Fa-f]+")
INT_RE = re.compile(r"^(?:0x[0-9A-Fa-f]+|\d+)$")

IDENTITY_FIELDS = (
    "hook_id",
    "symbol_name",
    "target_rva",
    "target_va",
    "stolen_len",
    "detour_func",
    "status",
)
STRING_FIELDS = {"hook_id", "symbol_name", "description", "calibration_note"}

# Fields present in HookDescriptor but not assigned by Hooks::Init.
HEADER_ONLY_FIELDS = {"original_bytes", "signature_verify"}


class InputError(Exception):
    """Bad CLI input or unreadable file."""


class ManifestError(Exception):
    """A source construct that the generator refuses to interpret."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def normalize_space(value: str) -> str:
    return re.sub(r"\s+", " ", value).strip()


def read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return path.read_text(encoding="utf-8-sig")


class SourceView:
    """Comment/string-stripped view of a C++ translation unit."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.code, self.comments, self.strings = self._strip()
        self.newlines = [i for i, ch in enumerate(text) if ch == "\n"]

    def _strip(self) -> Tuple[str, List[Dict[str, Any]], List[Dict[str, Any]]]:
        text = self.text
        code = list(text)
        comments: List[Dict[str, Any]] = []
        strings: List[Dict[str, Any]] = []
        i = 0
        n = len(text)

        def blank(start: int, end: int) -> None:
            for pos in range(start, end):
                if text[pos] not in "\r\n":
                    code[pos] = " "

        while i < n:
            two = text[i:i + 2]
            if two == "//":
                start = i
                i += 2
                while i < n and text[i] not in "\r\n":
                    if text[i] == "\\" and i + 1 < n and text[i + 1] in "\r\n":
                        i += 2
                        continue
                    i += 1
                comments.append({"start": start, "end": i, "text": text[start + 2:i]})
                blank(start, i)
            elif two == "/*":
                start = i
                i += 2
                while i + 1 < n and text[i:i + 2] != "*/":
                    i += 1
                i = min(n, i + 2)
                comments.append({"start": start, "end": i, "text": text[start:i]})
                blank(start, i)
            elif text[i] == '"':
                start = i
                i += 1
                value: List[str] = []
                while i < n:
                    ch = text[i]
                    if ch == "\\" and i + 1 < n:
                        value.append(text[i:i + 2])
                        i += 2
                        continue
                    if ch == '"':
                        i += 1
                        break
                    value.append(ch)
                    i += 1
                strings.append({"start": start, "end": i, "value": "".join(value)})
                blank(start, i)
            elif text[i] == "'":
                start = i
                i += 1
                while i < n:
                    if text[i] == "\\" and i + 1 < n:
                        i += 2
                        continue
                    if text[i] == "'":
                        i += 1
                        break
                    i += 1
                blank(start, i)
            else:
                i += 1
        return "".join(code), comments, strings

    def line_of(self, offset: int) -> int:
        return bisect.bisect_right(self.newlines, offset) + 1

    def original(self, start: int, end: int) -> str:
        return self.text[start:end]


def find_braced_body(view: SourceView, signature: str, has_params: bool = True) -> Tuple[int, int, int]:
    """Return (open_brace, close_brace, signature_line) for signature(...) {body}."""
    code = view.code
    tail = r"\s*\([^;{}]*\)\s*\{" if has_params else r"\s*\{"
    match = re.search(signature + tail, code)
    if not match:
        raise ManifestError(f"cannot find function body for {signature!r}")
    open_brace = code.index("{", match.start())
    depth = 0
    for pos in range(open_brace, len(code)):
        ch = code[pos]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return open_brace, pos, view.line_of(match.start())
    raise ManifestError(f"unbalanced braces for {signature!r}")


def split_statements(view: SourceView, start: int, end: int) -> List[Dict[str, Any]]:
    """Split a function body into top-level ';' statements (initializer braces kept)."""
    code = view.code
    statements: List[Dict[str, Any]] = []
    stmt_start = start
    paren = bracket = brace = 0
    i = start
    while i < end:
        ch = code[i]
        if ch == "(":
            paren += 1
        elif ch == ")":
            paren -= 1
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            bracket -= 1
        elif ch == "{":
            brace += 1
        elif ch == "}":
            brace -= 1
        elif ch == ";" and paren == 0 and bracket == 0 and brace == 0:
            raw = code[stmt_start:i]
            if raw.strip():
                lead = len(raw) - len(raw.lstrip())
                token_start = stmt_start + lead
                statements.append({
                    "segment_start": stmt_start,
                    "start": token_start,
                    "end": i + 1,
                    "text": raw.strip(),
                    "line": view.line_of(token_start),
                    "end_line": view.line_of(i),
                })
            stmt_start = i + 1
        i += 1
    tail = code[stmt_start:end]
    if tail.strip():
        raise ManifestError(
            f"unterminated statement at line {view.line_of(stmt_start)}: {normalize_space(tail)[:120]!r}"
        )
    return statements


def header_descriptor_fields(view: SourceView) -> List[str]:
    open_brace, close_brace, _ = find_braced_body(view, r"struct\s+HookDescriptor", has_params=False)
    body = view.code[open_brace + 1:close_brace]
    fields: List[str] = []
    for raw in body.split(";"):
        line = normalize_space(raw)
        if not line or line.startswith("//"):
            continue
        # Function-pointer members (e.g. `bool (*signature_verify)(uintptr_t, const uint8_t*, size_t)`)
        # contain parentheses but are still one field: extract them as (*name).
        fnptr = re.search(r"\(\s*\*\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)", line)
        if fnptr:
            fields.append(fnptr.group(1))
            continue
        if "(" in line:
            continue
        match = re.search(r"([A-Za-z_][A-Za-z0-9_]*)\s*$", line)
        if match:
            fields.append(match.group(1))
    return fields


def string_values_in_span(view: SourceView, start: int, end: int) -> List[str]:
    return [item["value"] for item in view.strings if start <= item["start"] < end]


def extract_hex(text: str) -> List[str]:
    return HEX_RE.findall(text)


def address_literals(text: str) -> List[str]:
    values = []
    for token in extract_hex(text):
        try:
            value = int(token, 16)
        except ValueError:
            continue
        # Host VAs in this 32-bit image are below 0x01000000 (0x00400000..).
        # Larger literals are sign-extended immediates, not addresses.
        if 0x10000 <= value < 0x01000000:
            values.append(token)
    return values


def hex_value(token: str) -> int:
    return int(token, 16)


def unique_in_order(values: Iterable[str]) -> List[str]:
    seen = set()
    out = []
    for value in values:
        key = hex_value(value)
        if key in seen:
            continue
        seen.add(key)
        out.append(value)
    return out


def uint_field(expression: str, field: str, line: int) -> int:
    expression = normalize_space(expression)
    if not INT_RE.match(expression):
        raise ManifestError(
            f"{field} at line {line} is not an integer literal: {expression!r}"
        )
    try:
        if expression.lower().startswith("0x"):
            return int(expression, 16)
        return int(expression, 10)
    except ValueError as exc:
        raise ManifestError(
            f"{field} at line {line} is not a valid integer literal: {expression!r}"
        ) from exc


def validate_initializer(expression: str, context: str, line: int) -> None:
    """Accept only the non-registering initializer shapes present in Hooks::Init.

    This is deliberately not a C++ expression evaluator: an opaque call on the
    right-hand side could mutate a descriptor or m_hooks and silently change the
    registered set, so it is a hard error.
    """
    expr = normalize_space(expression)
    cast = re.match(r"^(?:static|reinterpret)_cast\s*<[^<>]+>\s*\((.*)\)$", expr, re.S)
    if cast:
        validate_initializer(cast.group(1), context, line)
        return
    if expr == "nullptr" or INT_RE.match(expr):
        return
    if re.match(r"^m_host_base\s*\+\s*(?:0x[0-9A-Fa-f]+|[A-Za-z_][A-Za-z0-9_]*)$", expr):
        return
    if re.match(
        r"^s_hk[A-Za-z0-9_]+\s*-\s*\(\s*s_hk[A-Za-z0-9_]+\.target_va\s*\+\s*\d+\s*\)$",
        expr,
    ):
        return
    if re.match(
        r"^s_hk[A-Za-z0-9_]+\.target_va\s*\+\s*s_hk[A-Za-z0-9_]+\.stolen_len$",
        expr,
    ):
        return
    if re.match(r"^s_hk[A-Za-z0-9_]+(?:\.[A-Za-z_][A-Za-z0-9_]*)?$", expr):
        return
    if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", expr):
        return
    raise ManifestError(
        f"unsupported initializer for {context} at line {line}: {expr!r} "
        "(opaque expressions are refused because they can change registration order/identity)"
    )


def enum_values(view: SourceView, enum_name: str) -> List[str]:
    open_brace, close_brace, _ = find_braced_body(
        view, r"enum\s+class\s+" + re.escape(enum_name), has_params=False
    )
    body = view.code[open_brace + 1:close_brace]
    return re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\b", body)


def parse_definition(view: SourceView, handler: str) -> Optional[Dict[str, Any]]:
    """Locate the handler definition (not a call) in this translation unit."""
    pattern = re.compile(
        r"(?m)^([^\n;{}]*?)\b" + re.escape(handler) + r"\s*\([^;{}]*\)\s*\{"
    )
    for match in pattern.finditer(view.code):
        lead = match.group(1)
        if "=" in lead or "." in lead or "->" in lead:
            continue
        if re.search(r"\b(?:call|jmp|return)\b", lead):
            continue
        line = view.line_of(match.start())
        return {
            "line": line,
            "naked": "__declspec" in lead and "naked" in lead,
            "signature": normalize_space(lead + handler),
        }
    return None


def classify_install_calls(
    view: SourceView, body_start: int, body_end: int, errors: List[str]
) -> Dict[str, Dict[str, Any]]:
    statements = split_statements(view, body_start, body_end)
    calls: Dict[str, Dict[str, Any]] = {}
    for stmt in statements:
        text = stmt["text"]
        for match in re.finditer(r"\bInstallHook\s*\(\s*(s_hk[0-9A-Za-z_]+)\s*\)", text):
            name = match.group(1)
            call_offset = stmt["start"] + match.start()
            gate = "unknown"
            detail = ""
            if re.match(r"^InstallHook\s*\(", text):
                gate = "unconditional"
                detail = "return value ignored"
            elif re.match(r"^if\s*\(", text):
                open_paren = text.index("(")
                depth = 0
                close_paren = -1
                for idx in range(open_paren, len(text)):
                    if text[idx] == "(":
                        depth += 1
                    elif text[idx] == ")":
                        depth -= 1
                        if depth == 0:
                            close_paren = idx
                            break
                if close_paren < 0:
                    errors.append(f"unbalanced if() around InstallHook({name}) at line {stmt['line']}")
                    continue
                cond_end_offset = stmt["start"] + close_paren
                if match.start() < close_paren:
                    if "&&" in text[open_paren:close_paren] or "||" in text[open_paren:close_paren]:
                        gate = "conditional"
                        detail = "short-circuit condition"
                    else:
                        then_text = text[close_paren + 1:]
                        flag = re.search(r"\b(all_ok|core_ok)\s*=\s*false\b", then_text)
                        gate = "checked"
                        detail = f"return checked into {flag.group(1)}" if flag else "return checked"
                else:
                    gate = "conditional"
                    detail = "inside if body"
            elif re.match(r"^(?:for|while|switch|do)\b", text):
                gate = "conditional"
                detail = "inside loop/switch body"
            else:
                # A call nested in an expression we do not model.
                gate = "unknown"
                detail = "unrecognized containing statement"

            if name in calls:
                errors.append(
                    f"InstallAll calls InstallHook({name}) more than once "
                    f"(lines {calls[name]['line']} and {view.line_of(call_offset)})"
                )
                continue
            calls[name] = {
                "gate": gate,
                "detail": detail,
                "line": view.line_of(call_offset),
                "statement_line": stmt["line"],
            }
    return calls


def uninstall_calls(view: SourceView, body_start: int, body_end: int) -> List[str]:
    body = view.code[body_start:body_end]
    return re.findall(r"\bUninstallHook\s*\(\s*(s_hk[0-9A-Za-z_]+)\s*\)", body)


def refresh_pushes(view: SourceView, body_start: int, body_end: int) -> List[str]:
    body = view.code[body_start:body_end]
    return re.findall(r"m_hooks\s*\.\s*push_back\s*\(\s*(s_hk[0-9A-Za-z_]+)\s*\)", body)


def first_difference(left: Sequence[str], right: Sequence[str]) -> Optional[Dict[str, Any]]:
    for index, (a, b) in enumerate(zip(left, right)):
        if a != b:
            return {"index": index, "left": a, "right": b}
    if len(left) != len(right):
        return {"index": min(len(left), len(right)), "left": None, "right": None}
    return None


def classify_statements(
    view: SourceView, body_start: int, body_end: int, errors: List[str]
) -> Tuple[List[Dict[str, Any]], Dict[str, List[Dict[str, Any]]], Dict[str, int]]:
    statements = split_statements(view, body_start, body_end)
    field_assignments: Dict[str, List[Dict[str, Any]]] = {}
    pushes: List[Dict[str, Any]] = []
    aux_statements: List[Dict[str, Any]] = []
    other_count = 0
    saw_push = False

    for stmt in statements:
        text = stmt["text"]
        if re.match(r"^(?:if|else|for|while|switch|do|return|goto|break|continue)\b", text):
            errors.append(
                f"unsupported control flow in Hooks::Init at line {stmt['line']}: {normalize_space(text)[:100]!r}"
            )
            continue
        desc = DESCRIPTOR_RE.match(text)
        if desc:
            name, field, expression = desc.group(1), desc.group(2), desc.group(3)
            entry = {
                "field": field,
                "expression": normalize_space(expression),
                "line": stmt["line"],
                "start": stmt["start"],
                "segment_start": stmt["segment_start"],
                "end": stmt["end"],
            }
            if field in STRING_FIELDS:
                rhs_clean = normalize_space(expression)
                values = string_values_in_span(view, stmt["start"], stmt["end"])
                entry["values"] = values
                entry["expression"] = "".join(values)
                if field in {"hook_id", "symbol_name"}:
                    if rhs_clean:
                        errors.append(
                            f"{name}.{field} at line {stmt['line']} has non-literal RHS tokens "
                            f"{rhs_clean!r}; only one bare string literal is accepted"
                        )
                    if len(values) != 1 or not values[0]:
                        errors.append(
                            f"{name}.{field} at line {stmt['line']} is not exactly one non-empty "
                            f"string literal (found {len(values)})"
                        )
                elif not values:
                    errors.append(
                        f"{name}.{field} at line {stmt['line']} has no string literal"
                    )
            field_assignments.setdefault(name, []).append(entry)
            continue
        push = PUSH_RE.match(text)
        if push:
            pushes.append({"name": push.group(1), "line": stmt["line"], "start": stmt["start"]})
            saw_push = True
            continue
        if re.match(r"^m_hooks\s*\.\s*clear\s*\(\s*\)$", text):
            if saw_push:
                errors.append(
                    f"m_hooks.clear() after a descriptor push at line {stmt['line']} "
                    "would change the registered set"
                )
            else:
                other_count += 1
            continue
        if text.startswith("m_hooks"):
            errors.append(
                f"unsupported m_hooks statement in Hooks::Init at line {stmt['line']}: "
                f"{normalize_space(text)[:120]!r}"
            )
            continue
        aux = AUX_ASSIGN_RE.match(text)
        if aux:
            expression = normalize_space(aux.group(2))
            validate_initializer(expression, aux.group(1), stmt["line"])
            aux_statements.append({
                "variable": aux.group(1),
                "expression": expression,
                "line": stmt["line"],
                "start": stmt["start"],
            })
            continue
        local = LOCAL_DECL_RE.match(text)
        if local:
            expression = normalize_space(local.group(2))
            validate_initializer(expression, local.group(1), stmt["line"])
            aux_statements.append({
                "variable": local.group(1),
                "expression": expression,
                "line": stmt["line"],
                "start": stmt["start"],
            })
            continue
        plain = PLAIN_ASSIGN_RE.match(text)
        if plain:
            expression = normalize_space(plain.group(2))
            validate_initializer(expression, plain.group(1), stmt["line"])
            other_count += 1
            continue
        if re.match(r"^(?:AIO_LOG_[A-Za-z0-9_]+|Logger::[A-Za-z0-9_]+)\s*\(", text):
            other_count += 1
            continue
        if normalize_space(text) in NON_REGISTERING_INIT_CALLS:
            other_count += 1
            continue
        errors.append(
            f"unsupported statement in Hooks::Init at line {stmt['line']}: {normalize_space(text)[:140]!r}"
        )
    return pushes, field_assignments, {
        "statements": len(statements),
        "aux_statements": len(aux_statements),
        "other_statements": other_count,
        "aux": aux_statements,
    }


def build_manifest(source_path: Path, header_path: Path) -> Dict[str, Any]:
    source_text = read_text(source_path)
    header_text = read_text(header_path)
    view = SourceView(source_text)
    header_view = SourceView(header_text)
    errors: List[str] = []
    warnings: List[str] = []

    header_fields = header_descriptor_fields(header_view)
    header_status_values = enum_values(header_view, "HookStatus")
    if not header_status_values:
        errors.append("cannot read HookStatus enumerators from hooks.h")
    declared = re.findall(
        r"static\s+HookDescriptor\s+([A-Za-z_][A-Za-z0-9_]*)\s*;", header_view.code
    )
    if len(set(declared)) != len(declared):
        duplicates = sorted({name for name in declared if declared.count(name) > 1})
        errors.append(f"duplicate HookDescriptor declaration in hooks.h: {', '.join(duplicates)}")

    init_open, init_close, init_line = find_braced_body(view, r"void\s+Hooks::Init")
    install_open, install_close, install_line = find_braced_body(view, r"bool\s+Hooks::InstallAll")
    refresh_open, refresh_close, refresh_line = find_braced_body(view, r"void\s+Hooks::RefreshHookList")
    uninstall_open, uninstall_close, uninstall_line = find_braced_body(view, r"(?:void|bool)\s+Hooks::UninstallAll")

    pushes, assignments, init_meta = classify_statements(view, init_open + 1, init_close, errors)
    aux_statements = init_meta["aux"]

    init_order = [item["name"] for item in pushes]
    if len(set(init_order)) != len(init_order):
        duplicates = sorted({name for name in init_order if init_order.count(name) > 1})
        errors.append(f"duplicate m_hooks.push_back registration: {', '.join(duplicates)}")

    push_line = {item["name"]: item["line"] for item in pushes}
    push_start = {item["name"]: item["start"] for item in pushes}

    # Registration order is the order of the first descriptor assignment, which
    # gives every descriptor a bounded source segment for literal/prose evidence.
    first_assignment: Dict[str, Dict[str, Any]] = {}
    for name, entries in assignments.items():
        first_assignment[name] = min(entries, key=lambda item: item["start"])
    assignment_order = sorted(first_assignment, key=lambda name: first_assignment[name]["start"])

    hooks: List[Dict[str, Any]] = []
    for name in init_order:
        entries = assignments.get(name, [])
        if not entries:
            errors.append(f"{name} is pushed at line {push_line[name]} but has no descriptor assignment")
            continue
        after_push = [entry for entry in entries if entry["start"] > push_start[name]]
        if after_push:
            lines = ", ".join(str(entry["line"]) for entry in after_push)
            errors.append(
                f"{name} has descriptor field assignments after its push_back (line {push_line[name]}): {lines}"
            )
        fields: Dict[str, Dict[str, Any]] = {}
        reassigned = []
        for entry in entries:
            if entry["start"] > push_start[name]:
                continue
            if entry["field"] in fields:
                reassigned.append({
                    "field": entry["field"],
                    "earlier_line": fields[entry["field"]]["line"],
                    "later_line": entry["line"],
                })
            fields[entry["field"]] = entry
        for field_name in fields:
            if field_name not in header_fields:
                errors.append(
                    f"{name}.{field_name} at line {fields[field_name]['line']} is not a HookDescriptor field"
                )
        for required in IDENTITY_FIELDS:
            if required not in fields:
                errors.append(f"{name} pushed at line {push_line[name]} lacks identity field {required!r}")

        def field_expr(field_name: str) -> Optional[str]:
            item = fields.get(field_name)
            return item["expression"] if item else None

        hook_id = field_expr("hook_id")
        symbol = field_expr("symbol_name")
        status_expr = field_expr("status")
        target_rva_expr = field_expr("target_rva")
        target_va_expr = field_expr("target_va")
        detour_expr = field_expr("detour_func")
        stolen_expr = field_expr("stolen_len")

        status = None
        if status_expr is not None:
            match = STATUS_RE.match(status_expr)
            if not match:
                errors.append(f"{name}.status at line {fields['status']['line']} is not a HookStatus enumerator: {status_expr!r}")
            elif match.group(1) not in header_status_values:
                errors.append(
                    f"{name}.status at line {fields['status']['line']} uses unknown enumerator "
                    f"{match.group(1)!r}; hooks.h has {sorted(header_status_values)}"
                )
            else:
                status = match.group(1)
        target_rva = None
        if target_rva_expr is not None:
            try:
                target_rva = uint_field(target_rva_expr, f"{name}.target_rva", fields["target_rva"]["line"])
            except ManifestError as exc:
                errors.append(str(exc))
        expected_va = f"m_host_base + {name}.target_rva"
        if target_va_expr is not None and normalize_space(target_va_expr) != expected_va:
            errors.append(
                f"{name}.target_va at line {fields['target_va']['line']} is {target_va_expr!r}; expected {expected_va!r}"
            )
        handler = None
        if detour_expr is not None:
            match = re.match(r"^reinterpret_cast\s*<\s*void\s*\*\s*>\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)$", normalize_space(detour_expr))
            if not match:
                errors.append(f"{name}.detour_func at line {fields['detour_func']['line']} is not a handler symbol: {detour_expr!r}")
            else:
                handler = match.group(1)
        stolen_len = None
        if stolen_expr is not None:
            try:
                stolen_len = uint_field(stolen_expr, f"{name}.stolen_len", fields["stolen_len"]["line"])
            except ManifestError as exc:
                errors.append(str(exc))

        # Segment for source-cited literals: from this descriptor's first
        # assignment to the next descriptor's first assignment (or this push).
        first = first_assignment[name]
        later_starts = [
            first_assignment[other]["segment_start"]
            for other in assignment_order
            if first_assignment[other]["start"] > first["start"]
        ]
        next_start = min(later_starts) if later_starts else push_start[name]
        segment_start = first["segment_start"]
        segment_end = min(next_start, push_start[name])
        segment_aux = [
            item for item in aux_statements
            if segment_start <= item["start"] < segment_end
        ]
        expr_literals = unique_in_order(
            literal
            for item in segment_aux
            for literal in address_literals(item["expression"])
        )
        comment_text = "\n".join(
            item["text"] for item in view.comments
            if segment_start <= item["start"] < segment_end
        )
        prose_text = comment_text + "\n" + "\n".join(
            fields[f]["expression"] for f in ("description", "calibration_note") if f in fields
        )
        prose_literals = unique_in_order(address_literals(prose_text))
        excluded = set()
        if target_rva is not None:
            excluded.add(target_rva)
            excluded.add(target_rva + 0x00400000)
        excluded.add(0x00400000)
        cited = [
            literal for literal in unique_in_order(expr_literals + prose_literals)
            if hex_value(literal) not in excluded
        ]
        definition = parse_definition(view, handler) if handler else None
        handler_form = (
            "naked" if definition and definition["naked"]
            else "ordinary" if definition
            else "external"
        )
        hook_kind = "unknown"
        hooks.append({
            "index": len(hooks),
            "variable": name,
            "hook_id": hook_id,
            "symbol_name": symbol,
            "target_rva": target_rva,
            "target_rva_hex": f"0x{target_rva:08X}" if target_rva is not None else None,
            "target_va_expression": target_va_expr,
            "site_expression": f"m_host_base + {name}.target_rva",
            "stolen_len": stolen_len,
            "handler": handler,
            "handler_form": handler_form,
            "hook_kind": hook_kind,
            "hook_kind_reason": "not a HookDescriptor field; target site kind needs separate native evidence",
            "handler_definition_line": definition["line"] if definition else None,
            "status": status,
            "disabled": status == "Disabled",
            "install_gate": None,
            "install_gate_detail": None,
            "install_line": None,
            "fields": {
                field_name: {
                    "expression": item["expression"],
                    "line": item["line"],
                }
                for field_name, item in fields.items()
            },
            "reassigned_fields": reassigned,
            "push_line": push_line[name],
            "source_lines": {
                "first_assignment": min(entry["line"] for entry in entries),
                "hook_id": fields["hook_id"]["line"] if "hook_id" in fields else None,
                "push": push_line[name],
            },
            "aux_refs": [
                {
                    "variable": item["variable"],
                    "expression": item["expression"],
                    "line": item["line"],
                }
                for item in segment_aux
            ],
            "source_cited_refs": cited,
            "description": field_expr("description"),
            "calibration_note": field_expr("calibration_note"),
        })

    # Cross-check sets.
    init_set = set(init_order)
    declared_set = set(declared)
    refresh_order = refresh_pushes(view, refresh_open + 1, refresh_close)
    if len(set(refresh_order)) != len(refresh_order):
        duplicates = sorted({name for name in refresh_order if refresh_order.count(name) > 1})
        errors.append(f"duplicate m_hooks.push_back in RefreshHookList: {', '.join(duplicates)}")
    refresh_set = set(refresh_order)
    install_calls = classify_install_calls(view, install_open + 1, install_close, errors)
    uninstall = uninstall_calls(view, uninstall_open + 1, uninstall_close)
    if len(set(uninstall)) != len(uninstall):
        duplicates = sorted({name for name in uninstall if uninstall.count(name) > 1})
        errors.append(f"duplicate UninstallHook call: {', '.join(duplicates)}")
    uninstall_set = set(uninstall)

    for name in sorted(init_set - declared_set):
        errors.append(f"{name} is registered in Hooks::Init but not declared in hooks.h")
    for name in sorted(declared_set - init_set):
        errors.append(f"{name} is declared in hooks.h but never pushed in Hooks::Init")
    for name in sorted(init_set - refresh_set):
        errors.append(f"{name} is registered in Hooks::Init but missing from RefreshHookList")
    for name in sorted(refresh_set - init_set):
        errors.append(f"{name} is pushed by RefreshHookList but not registered in Hooks::Init")
    for name in sorted(set(install_calls) - init_set):
        errors.append(f"InstallAll calls {name}, which is not registered in Hooks::Init")
    for name in sorted(init_set - set(install_calls)):
        errors.append(f"{name} is registered but has no InstallAll() call")
    for name in sorted(init_set - uninstall_set):
        errors.append(f"{name} is registered but has no UninstallAll() call")
    for name in sorted(uninstall_set - init_set):
        errors.append(f"UninstallAll references {name}, which is not registered")

    for hook in hooks:
        call = install_calls.get(hook["variable"])
        if call:
            hook["install_gate"] = call["gate"]
            hook["install_gate_detail"] = call["detail"]
            hook["install_line"] = call["line"]

    hook_id_counts: Dict[str, int] = {}
    for hook in hooks:
        if hook["hook_id"]:
            hook_id_counts[hook["hook_id"]] = hook_id_counts.get(hook["hook_id"], 0) + 1
    for hook_id, count in sorted(hook_id_counts.items()):
        if count > 1:
            errors.append(f"duplicate registered hook_id {hook_id!r} ({count} descriptors)")

    reserve_literals = [
        int(value) for value in re.findall(
            r"m_hooks\s*\.\s*reserve\s*\(\s*(\d+)\s*\)", view.code[refresh_open:refresh_close]
        )
    ]
    if any(value != len(init_order) for value in reserve_literals):
        warnings.append(
            "m_hooks.reserve(...) in RefreshHookList uses a literal that does not equal the "
            f"registration count ({reserve_literals} vs {len(init_order)}); reserve() is only a hint"
        )

    status_counts: Dict[str, int] = {}
    handler_form_counts: Dict[str, int] = {}
    hook_kind_counts: Dict[str, int] = {}
    gate_counts: Dict[str, int] = {}
    effect_counts: Dict[str, int] = {}

    def install_effect(hook: Dict[str, Any]) -> str:
        gate = hook["install_gate"]
        detail = hook["install_gate_detail"] or ""
        if gate == "checked":
            if "core_ok" in detail:
                return "checked_core_ok"
            if "all_ok" in detail:
                return "checked_all_ok"
            return "checked_other"
        if gate == "unconditional":
            return "ignored"
        if gate == "conditional":
            return "conditional"
        return "absent"

    for hook in hooks:
        status_counts[hook["status"] or "UNKNOWN"] = status_counts.get(hook["status"] or "UNKNOWN", 0) + 1
        handler_form_counts[hook["handler_form"]] = handler_form_counts.get(hook["handler_form"], 0) + 1
        hook_kind_counts[hook["hook_kind"]] = hook_kind_counts.get(hook["hook_kind"], 0) + 1
        gate_counts[hook["install_gate"] or "absent"] = gate_counts.get(hook["install_gate"] or "absent", 0) + 1
        effect = install_effect(hook)
        effect_counts[effect] = effect_counts.get(effect, 0) + 1

    json_result = {
        "schema": "aio.hook_manifest.generated.v1",
        "evidence_grade": "VERIFIED-STATIC",
        "scope": "Hooks::Init descriptor assignments and push_back order; header declarations; InstallAll/UninstallAll/RefreshHookList call sets",
        "inputs": {
            "source": relative(source_path),
            "source_sha256": sha256_bytes(source_text.encode("utf-8")),
            "header": relative(header_path),
            "header_sha256": sha256_bytes(header_text.encode("utf-8")),
        },
        "function_lines": {
            "Init": init_line,
            "InstallAll": install_line,
            "RefreshHookList": refresh_line,
            "UninstallAll": uninstall_line,
        },
        "counts": {
            "descriptors": len(hooks),
            "init_push_back": len(init_order),
            "header_declarations": len(declared),
            "refresh_push_back": len(refresh_order),
            "install_calls": len(install_calls),
            "uninstall_calls": len(uninstall),
            "unique_hook_ids": len(hook_id_counts),
            "status": status_counts,
            "handler_form": handler_form_counts,
            "hook_kind": hook_kind_counts,
            "install_gate": gate_counts,
            "install_effect": effect_counts,
        },
        "sets": {
            "init_order": init_order,
            "refresh_order": refresh_order,
            "header_declarations": declared,
            "install_call_order": list(install_calls),
            "uninstall_order": uninstall,
            "init_equals_refresh_set": init_set == refresh_set,
            "init_equals_install_set": init_set == set(install_calls),
            "init_equals_uninstall_set": init_set == uninstall_set,
            "init_equals_header_set": init_set == declared_set,
            "init_equals_refresh_order": init_order == refresh_order,
            "first_order_difference": first_difference(init_order, refresh_order),
        },
        "reserve_literals": reserve_literals,
        "hooks": hooks,
        "errors": errors,
        "warnings": warnings,
    }
    return json_result


def fmt_line(value: Optional[int]) -> str:
    return f"L{value}" if value else "?"


def render_generated_block(result: Dict[str, Any]) -> str:
    counts = result["counts"]
    sets = result["sets"]
    inputs = result["inputs"]
    errors = result["errors"]
    lines: List[str] = []
    lines.append(BEGIN_MARKER)
    lines.append("")
    lines.append("### Summary")
    lines.append("")
    lines.append(f"- Sources: `{inputs['source']}` (`{inputs['source_sha256'][:12]}`), "
                 f"`{inputs['header']}` (`{inputs['header_sha256'][:12]}`)")
    lines.append("")
    lines.append("| Metric | Count | Details |")
    lines.append("|:---|:--:|:---|")
    lines.append(f"| Registered descriptors | **{counts['descriptors']}** | `Hooks::Init` `m_hooks.push_back` order |")
    lines.append(f"| Header declarations | **{counts['header_declarations']}** | `hooks.h` `static HookDescriptor` |")
    lines.append(f"| `RefreshHookList` entries | **{counts['refresh_push_back']}** | `Hooks::RefreshHookList` |")
    lines.append(f"| `InstallAll` / `UninstallAll` calls | **{counts['install_calls']}** / **{counts['uninstall_calls']}** | `Hooks::InstallAll` / `Hooks::UninstallAll` |")
    status = counts["status"]
    lines.append(f"| Initial status | **{status.get('Uninstalled', 0)}** / **{status.get('Disabled', 0)}** | `Uninstalled` / `Disabled` |")
    forms = counts["handler_form"]
    lines.append(
        f"| Handler forms | **{forms.get('naked', 0)}** / **{forms.get('ordinary', 0)}** / **{forms.get('external', 0)}** | "
        "`naked` / `ordinary` / `external` (defined in another TU) |"
    )
    effects = counts["install_effect"]
    lines.append(
        f"| Install paths | **{effects.get('checked_all_ok', 0) + effects.get('checked_core_ok', 0) + effects.get('checked_other', 0)}** / "
        f"**{effects.get('conditional', 0)}** / **{effects.get('absent', 0)}** | "
        "unconditional checked / conditional / other |"
    )
    lines.append("")
    consistent = (
        sets["init_equals_header_set"]
        and sets["init_equals_refresh_set"]
        and sets["init_equals_install_set"]
        and sets["init_equals_uninstall_set"]
    )
    order_note = (
        "matching order"
        if sets["init_equals_refresh_order"]
        else f"different order starting at index {sets['first_order_difference']['index']} "
             f"(`Init`: `{sets['first_order_difference']['left']}`, "
             f"`RefreshHookList`: `{sets['first_order_difference']['right']}`)"
    )
    lines.append(
        f"- Registration sets (`Init`, `hooks.h`, `RefreshHookList`, `InstallAll`, `UninstallAll`): "
        f"{'all match' if consistent else '**mismatch detected**'} (`RefreshHookList` has {order_note})."
    )
    if errors:
        lines.append("")
        lines.append("**Errors**")
        lines.append("")
        for error in errors:
            lines.append(f"- {error}")
    lines.append("")
    lines.append(f"### Hooks ({counts['descriptors']}, in `Hooks::Init` order)")
    lines.append("")
    lines.append("| # | Hook | Target (Symbol @ RVA) | Handler | Form | Description | Install | Source |")
    lines.append("|--:|:---|:---|:---|:---|:---|:---|:---|")
    for hook in result["hooks"]:
        hook_id = hook["hook_id"] or "-"
        if hook["disabled"]:
            hook_cell = f"`{hook_id}` (disabled)"
        else:
            hook_cell = f"`{hook_id}`"
        symbol = hook["symbol_name"] or "-"
        rva = hook["target_rva_hex"] or "-"
        handler = hook["handler"] or "-"
        if hook["handler_definition_line"]:
            handler_text = f"`{handler}` ({fmt_line(hook['handler_definition_line'])})"
        else:
            handler_text = f"`{handler}` (external)"
        desc = (hook["description"] or "-").replace("|", "\\|")
        gate = hook["install_gate"] or "-"
        gate_detail = hook["install_gate_detail"] or ""
        if gate == "checked" and gate_detail:
            gate_text = f"checked ({gate_detail.replace('return checked into ', '')})"
        else:
            gate_text = gate
        source = f"hooks.cpp:L{hook['source_lines']['hook_id']}"
        lines.append(
            f"| {hook['index'] + 1} | {hook_cell} | `{symbol} @ {rva}` | {handler_text} | "
            f"{hook['handler_form']} | {desc} | {gate_text} | {source} |"
        )
    lines.append("")
    lines.append(END_MARKER)
    return "\n".join(lines)


def update_markdown(markdown: Path, block: str) -> None:
    text = read_text(markdown)
    if BEGIN_MARKER not in text or END_MARKER not in text:
        raise ManifestError(
            f"{markdown} does not contain the generated-block markers; add them before regenerating"
        )
    pattern = re.compile(re.escape(BEGIN_MARKER) + r".*?" + re.escape(END_MARKER), re.S)
    text = pattern.sub(lambda _: block, text, count=1)
    markdown.write_text(text, encoding="utf-8", newline="\n")


def relative(path: Path) -> str:
    try:
        return path.resolve().relative_to(REPO_ROOT.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate the AIO hook manifest from Hooks::Init in hooks.cpp."
    )
    parser.add_argument("--source", type=Path, default=DEFAULT_SOURCE)
    parser.add_argument("--header", type=Path, default=DEFAULT_HEADER)
    parser.add_argument("--markdown", type=Path, default=DEFAULT_MARKDOWN)
    parser.add_argument("--json", type=Path, default=None,
                        help="write the full audit JSON here (default: aio/.tmp/hook-manifest-audit.json)")
    parser.add_argument("--no-json", action="store_true", help="do not write the audit JSON")
    parser.add_argument("--check", action="store_true",
                        help="compare against the current markdown and exit 3 on mismatch")
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)

    json_path = None if args.no_json else (args.json if args.json else DEFAULT_JSON)
    try:
        result = build_manifest(args.source.resolve(), args.header.resolve())
    except (OSError, InputError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except ManifestError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    result["inputs"]["markdown"] = relative(args.markdown)
    if json_path is not None:
        json_path.parent.mkdir(parents=True, exist_ok=True)
        json_path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")

    if result["errors"]:
        for error in result["errors"]:
            print(f"error: {error}", file=sys.stderr)
        print(
            f"generate_hook_manifest: {len(result['errors'])} error(s), "
            f"{len(result['warnings'])} warning(s); markdown not written",
            file=sys.stderr,
        )
        return 2

    block = render_generated_block(result)
    if args.check:
        current = read_text(args.markdown)
        if block not in current:
            print(f"check failed: {relative(args.markdown)} is not up to date", file=sys.stderr)
            regenerate = [
                sys.executable,
                str(Path(__file__).resolve()),
                "--source", str(args.source.resolve()),
                "--header", str(args.header.resolve()),
                "--markdown", str(args.markdown.resolve()),
                "--no-json",
            ]
            print("regenerate with:", file=sys.stderr)
            print(f"  {subprocess.list2cmdline(regenerate)}", file=sys.stderr)
            return 3
        if not args.quiet:
            print("check ok: hook manifest is up to date")
        return 0

    update_markdown(args.markdown, block)
    if not args.quiet:
        counts = result["counts"]
        print(
            "wrote {md} (+{json}) | descriptors={d} status={status} handler_form={forms} hook_kind={hook_kind} gates={gates} warnings={w}".format(
                md=relative(args.markdown),
                json=relative(json_path) if json_path else "no json",
                d=counts["descriptors"],
                status=counts["status"],
                forms=counts["handler_form"],
                hook_kind=counts["hook_kind"],
                gates=counts["install_effect"],
                w=len(result["warnings"]),
            )
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
