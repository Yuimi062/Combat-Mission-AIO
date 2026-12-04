#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""One resolved source profile-row set for the CMBS personnel domain.

Two captures of the same source table exist in the aio tree, and two readers
used to disagree about what "captured" means:

* the normalized infantry equipment capture keeps only the rows an earlier
  template scan referenced
  (``memory_layout.profile_definition_rows.referenced_rows``);
* the authoritative native capture keeps the bounded five-row window the
  source selector itself can recurse over
  (``source_profile_definition_fallback_rows``).

The profile compiler (``convert_cmbs_personnel_profile``) already resolves the
second window, validates it against the first on every overlapping index and
compiles the demanded rows.  The closure catalog and the personnel source graph
read only the first, so source profile row 4 -- which the crew definitions of a
real run name -- was reported as "not captured" even while this same run
allocated its private row.

This module is the single resolver both sides use.  It performs the same
geometry checks the compiler performs (base, stride, contiguous 0x3C4-byte
indexed addresses, five-entry window) and requires byte equality between the
two captures on every index that both carry.  A row is therefore never invented
from one document when the other contradicts it, and every returned row keeps
its own capture reference and window kind.

The native capture is optional: a missing file keeps the previous referenced-row
behaviour with an explicit ``native_window_status`` instead of silently
pretending the window was checked.  A present-but-inconsistent capture raises,
because that is an evidence contradiction, not an absent dependency.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Iterable, Optional

ROW_BYTES = 0x3C4
NATIVE_WINDOW_ROWS = 5
NATIVE_PROGRAM = "cmbs_unpacked.exe"
NATIVE_CAPTURE_RELATIVE = Path("analysis") / "porting_wave55_native_cmbs.json"
SCHEMA = "aio.cmx2.source-profile-row-set.v1"


def load_document(path: Path) -> Optional[Dict[str, Any]]:
    """Read one JSON capture, returning ``None`` when the file is absent."""
    path = Path(path)
    if not path.is_file():
        return None
    with open(path, "r", encoding="utf-8") as stream:
        document = json.load(stream)
    if not isinstance(document, dict):
        raise ValueError(f"{path} is not a JSON object")
    return document


def _referenced_raw(row: Any, index: str, label: str, row_bytes: int) -> bytes:
    try:
        raw = bytes(row["raw_bytes"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(
            f"{label} profile row {index} has invalid raw_bytes") from exc
    if len(raw) != row_bytes:
        raise ValueError(
            f"{label} profile row {index} length is {len(raw)}, "
            f"expected {row_bytes}")
    return raw


def native_profile_window(native_capture: Dict[str, Any], *, base: int,
                          row_bytes: int = ROW_BYTES,
                          program: Optional[str] = NATIVE_PROGRAM,
                          label: str = "CMBS") -> Dict[str, Any]:
    """Validate the bounded native profile-row window (rows 0..N-1).

    Returns ``{"base", "row_bytes", "entries": {index: {index, address,
    raw_bytes}}, "capture_ref"}``.  Every message matches the compiler's
    historical wording so a caller swap cannot change its failure surface.
    """
    if program is not None and native_capture.get("program") != program:
        raise ValueError(f"{label} native capture is not {program}")
    captured = native_capture.get("source_profile_definition_fallback_rows")
    if not isinstance(captured, dict):
        raise ValueError(
            f"{label} native capture lacks the bounded profile fallback rows 0..4")
    if (int(captured.get("stride_bytes", -1)) != row_bytes
            or int(captured.get("read_length_bytes", -1)) != row_bytes):
        raise ValueError(
            f"{label} fallback profile capture does not use 0x{row_bytes:X}-byte rows")
    if int(captured.get("base", "0"), 16) != base:
        raise ValueError(
            f"{label} fallback profile base differs from the referenced-row capture")
    entries = captured.get("entries", [])
    by_index: Dict[int, Dict[str, Any]] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError(f"{label} fallback profile capture has a non-object entry")
        by_index[int(entry["index"])] = entry
    expected = set(range(NATIVE_WINDOW_ROWS))
    if set(by_index) != expected:
        raise ValueError(
            f"expected fallback profile rows 0..{NATIVE_WINDOW_ROWS - 1}, "
            f"got {sorted(by_index)}")

    result: Dict[int, Dict[str, Any]] = {}
    for index in range(NATIVE_WINDOW_ROWS):
        entry = by_index[index]
        expected_address = base + index * row_bytes
        if int(entry.get("address", "0"), 16) != expected_address:
            raise ValueError(
                f"{label} fallback row {index} address does not match "
                f"base + index*0x{row_bytes:X}")
        try:
            raw = bytes.fromhex(entry["raw_hex"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(
                f"{label} fallback row {index} has invalid raw_hex") from exc
        if len(raw) != row_bytes:
            raise ValueError(
                f"{label} fallback row {index} length is {len(raw)}, "
                f"expected {row_bytes}")
        result[index] = {
            "index": index,
            "address": f"0x{expected_address:08X}",
            "raw_bytes": list(raw),
        }
    return {
        "base": base,
        "row_bytes": row_bytes,
        "entries": result,
        "capture_ref": f"source_profile_definition_fallback_rows/entries",
    }


def merge_profile_rows(referenced_rows: Dict[str, Any],
                       native_window: Optional[Dict[str, Any]], *,
                       base: Optional[int], row_bytes: int = ROW_BYTES,
                       capture_ref: str, native_ref: Optional[str] = None,
                       label: str = "CMBS") -> Dict[str, Dict[str, Any]]:
    """Merge the referenced rows with the native window into one row set.

    Overlapping indices must agree byte for byte; the native window only adds
    indices the referenced-row capture never needed.  Each returned row keeps
    the raw bytes, its computed row address and the windows it came from.
    """
    rows: Dict[str, Dict[str, Any]] = {}
    for key, row in sorted(referenced_rows.items(), key=lambda item: int(item[0])):
        index = int(key)
        raw = _referenced_raw(row, key, label, row_bytes)
        address = (base + index * row_bytes) if base is not None else None
        rows[str(index)] = {
            "source_profile_definition_index": index,
            "source_row_address": (f"0x{address:08X}" if address is not None else None),
            "raw_bytes": list(raw),
            "capture_windows": ["referenced_row"],
            "capture_ref": f"{capture_ref}/memory_layout/profile_definition_rows/"
                            f"referenced_rows/{key}",
        }
    if native_window is None:
        return rows
    for index, entry in native_window["entries"].items():
        raw_list = entry["raw_bytes"]
        key = str(index)
        if key in rows:
            if rows[key]["raw_bytes"] != raw_list:
                raise ValueError(
                    f"{label} native fallback row {index} disagrees with the "
                    "reachable-row capture")
            rows[key]["capture_windows"].append("native_fallback_window")
            rows[key]["native_window_verified"] = True
            rows[key]["native_capture_ref"] = f"{native_ref}#/entries/{index}"
            continue
        rows[key] = {
            "source_profile_definition_index": index,
            "source_row_address": entry["address"],
            "raw_bytes": raw_list,
            "capture_windows": ["native_fallback_window"],
            "capture_ref": f"{native_ref}#/entries/{index}",
            "native_window_verified": True,
        }
    return rows


def resolve_captured_profile_rows(capture: Dict[str, Any], *,
                                  native_capture: Optional[Dict[str, Any]] = None,
                                  capture_ref: str,
                                  native_ref: Optional[str] = None,
                                  row_bytes: int = ROW_BYTES,
                                  program: Optional[str] = NATIVE_PROGRAM,
                                  label: str = "CMBS") -> Dict[str, Any]:
    """Resolve the complete captured profile row set and its provenance."""
    layout = capture.get("memory_layout")
    if not isinstance(layout, dict):
        raise ValueError(f"{label} capture has no memory_layout: {capture_ref}")
    profile_layout = layout.get("profile_definition_rows")
    rows: Dict[str, Dict[str, Any]] = {}
    base: Optional[int] = None
    native_window: Optional[Dict[str, Any]] = None
    native_status = "not_provided"
    if isinstance(profile_layout, dict):
        stride = int(profile_layout.get("row_stride", -1))
        if stride != row_bytes:
            raise ValueError(
                f"{label} profile capture row stride {stride} is not "
                f"0x{row_bytes:X}")
        base = int(profile_layout.get("row_base", "0"), 16)
        referenced = profile_layout.get("referenced_rows") or {}
        if not isinstance(referenced, dict):
            raise ValueError(
                f"{label} profile capture referenced_rows is not an object: "
                f"{capture_ref}")
        if native_capture is not None:
            native_window = native_profile_window(
                native_capture, base=base, row_bytes=row_bytes,
                program=program, label=label)
            native_status = "loaded"
        rows = merge_profile_rows(
            referenced, native_window, base=base, row_bytes=row_bytes,
            capture_ref=capture_ref, native_ref=native_ref, label=label)
    elif native_capture is not None:
        native_status = "skipped_no_referenced_row_layout"
    added = sorted(
        int(index) for index, row in rows.items()
        if row["capture_windows"] == ["native_fallback_window"])
    overlap = sorted(
        int(index) for index, row in rows.items()
        if len(row["capture_windows"]) == 2)
    return {
        "schema": SCHEMA,
        "row_base": (f"0x{base:08X}" if base is not None else None),
        "row_bytes": row_bytes,
        "capture_ref": capture_ref,
        "native_capture_ref": native_ref,
        "native_window_status": native_status,
        "rows": rows,
        "summary": {
            "row_count": len(rows),
            "referenced_row_count": sum(
                1 for row in rows.values()
                if "referenced_row" in row["capture_windows"]),
            "native_window_row_count": sum(
                1 for row in rows.values()
                if "native_fallback_window" in row["capture_windows"]),
            "rows_without_referenced_window": added,
            "rows_verified_in_both_windows": overlap,
            "index_domain": "profile_definition_index",
            "row_start_evidence": (
                "native consumer computes base + profile_index * 0x3C4 and "
                "passes that address to the profile consumer"),
        },
    }
