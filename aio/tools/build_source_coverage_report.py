#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Build a machine-readable cross-source coverage/unknown-interval report (G09).

Inputs are existing evidence artifacts; this tool never rewrites them.

  --source-fields  REQUIRED  cmx2-aio-source-fields/v1 PE artifact
                             (records carry raw_va/raw_offset/raw_size/raw_bytes
                             as a hex string, decoded_fields, unknown_spans,
                             overlap_spans and canonical byte_accounting).
  --capture        OPTIONAL  cmx2-aio-infantry-reachable/v4 capture artifact.
                             Its memory_layout entries carry per-record
                             cmx2-aio-memory-source-fields/v1 inventories; the
                             carrier is raw_bytes as a byte list (not PE hex).
  --closure        OPTIONAL  explicit reference-closure JSON. Accepts the
                             existing aio.cmx2.source-reference-closure.v1
                             object directly, or a document that nests it under
                             "source_reference_closure". When absent, the
                             source-fields document's own PE-embedded closure is
                             used; a capture-embedded closure is only the
                             fallback. Otherwise the closure/reachability
                             domain stays UNKNOWN.
  --output         REQUIRED  report path. Overwriting any input is refused.

Report schema: cmx2-aio-source-coverage-report/v1

Accounting axes are kept separate:
  * decoded_bytes  = union of byte positions covered by decoded_fields
                     (recomputed with parser_cmbs._build_field_accounting).
  * unknown_bytes  = record_bytes - decoded_bytes; these bytes are listed as
                     unknown_spans and never assigned semantics.
  * A decoded field whose evidence grade is UNKNOWN still occupies decoded
    bytes. Semantic evidence and byte coverage are independent axes and are
    not folded together.
  * within-record overlap_bytes = weighted duplicate bytes inside one record:
    sum over byte positions of (covering field count - 1), matching canonical
    overlap_bytes. The unique overlap footprint (positions covered more than
    once, counted once) is a separate reported metric, not a substitute.
  * PE record_bytes_total is the sum of row raw sizes. The union of raw_offset
    ranges ("source unique bytes covered") is reported separately together with
    repeated-coverage ranges; it is byte presence only, never semantic
    completion.
  * PE row VAs use the producer formula base_va + source_index * stride.
    source_index_base is the first valid/emitted index metadata; it does not
    move or subtract from the physical table origin.
  * Capture records are live memory slices with no absolute address; their
    physical allocation origin stays UNKNOWN and no cross-record union is
    computed.

PE and capture sources are namespaced ("pe:<entity_type>",
"capture:memory_layout.<domain>"). Equal-looking numeric ids are never merged,
intersected or equated across sources or stages.
"""

import argparse
import datetime
import json
import os
import struct
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_TOOLS_DIR = Path(__file__).resolve().parent
if str(_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(_TOOLS_DIR))

from parser_cmbs import (  # canonical accounting convention, not a second one
    FIELD_EVIDENCE_LEVELS,
    SOURCE_FIELDS_SCHEMA,
    _build_field_accounting,
)

REPORT_SCHEMA = "cmx2-aio-source-coverage-report/v1"
MEMORY_SOURCE_FIELDS_SCHEMA = "cmx2-aio-memory-source-fields/v1"
CLOSURE_SCHEMA = "aio.cmx2.source-reference-closure.v1"
PE_SOURCE = "pe"
CAPTURE_SOURCE = "capture"
RECORD_CONTAINER_KEYS = (
    "referenced_records",
    "referenced_slices",
    "referenced_rows",
    "records",
    "rows",
)
CLOSURE_CORE_KEYS = frozenset({
    "schema",
    "extension_schema",
    "source_title",
    "root_policy",
    "slot_dword_semantics",
    "roots",
    "formation_ids",
    "formation_rows",
    "edges",
    "edge_count",
    "resolved_formation_edges",
    "capture_required_edges",
    "unresolved_edges",
    "unresolved_counts_by_type_tag",
    "dangling_formation_references",
    "formation_nodes",
    "cycle_witnesses",
    "cycle_witness_semantics",
    "shared_sub_formation_references",
    "status",
    "capture_validation",
})


class InputError(Exception):
    """Raised for unusable arguments or input documents (exit code 2)."""


# ---------------------------------------------------------------------------
# Small deterministic helpers
# ---------------------------------------------------------------------------

def _is_int(value: Any) -> bool:
    return type(value) is int


def _hex_int(value: Any) -> Optional[int]:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text.lower().startswith("0x"):
        text = text[2:]
    if not text:
        return None
    try:
        return int(text, 16)
    except ValueError:
        return None


def _hex_bytes(value: Any) -> Optional[bytes]:
    if not isinstance(value, str):
        return None
    try:
        return bytes.fromhex(value)
    except ValueError:
        return None


def _escape_pointer_token(token: Any) -> str:
    return str(token).replace("~", "~0").replace("/", "~1")


def _ptr(base: str, token: Any) -> str:
    return f"{base}/{_escape_pointer_token(token)}"


def _sortable_id(value: Any) -> Tuple[int, int, str]:
    if _is_int(value):
        return (0, value, "")
    if isinstance(value, str):
        try:
            return (0, int(value, 10), "")
        except ValueError:
            return (1, 0, value)
    return (2, 0, str(value))


def _id_from_key(key: Any) -> Any:
    if _is_int(key):
        return key
    if isinstance(key, str):
        try:
            return int(key, 10)
        except ValueError:
            return key
    return key


def _load_json(path: Path, role: str) -> Dict[str, Any]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise InputError(f"cannot read {role} JSON at {path}: {exc}")
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise InputError(f"invalid {role} JSON at {path}: {exc}")
    if not isinstance(document, dict):
        raise InputError(f"{role} JSON root at {path} must be an object")
    return document


def _input_meta(path: Path) -> Dict[str, Any]:
    resolved = path.resolve()
    size: Optional[int]
    try:
        size = resolved.stat().st_size
    except OSError:
        size = None
    return {
        "path": str(path),
        "resolved_path": str(resolved),
        "size_bytes": size,
    }


def _normalized(path: Path) -> str:
    return os.path.normcase(os.path.realpath(str(path)))


def _guard_output(output: Path, inputs: List[Tuple[str, Optional[Path]]]) -> None:
    if output.exists() and output.is_dir():
        raise InputError(f"output path {output} is a directory")
    output_key = _normalized(output)
    for label, path in inputs:
        if path is None:
            continue
        if _normalized(path) == output_key:
            raise InputError(
                f"refusing to overwrite {label} input at {path} with the report"
            )
        if output.exists() and path.exists():
            try:
                if os.path.samefile(str(output), str(path)):
                    raise InputError(
                        f"refusing to overwrite {label} input at {path} "
                        f"with the report (same file)"
                    )
            except OSError:
                pass


def _atomic_write(path: Path, document: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(document, ensure_ascii=False, indent=2) + "\n"
    handle, temp_name = tempfile.mkstemp(
        prefix=path.name + ".", suffix=".tmp", dir=str(path.parent)
    )
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(text)
        os.replace(temp_name, path)
    except BaseException:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise


class Audit:
    """Collects fatal-in-report issues, warnings and pass/fail check counters."""

    def __init__(self) -> None:
        self.errors: List[Dict[str, str]] = []
        self.warnings: List[Dict[str, str]] = []
        self.checks: Dict[str, Dict[str, int]] = {}

    def error(self, code: str, path: str, message: str) -> None:
        self.errors.append({"code": code, "path": path, "message": message})

    def warning(self, code: str, path: str, message: str) -> None:
        self.warnings.append({"code": code, "path": path, "message": message})

    def observe(self, name: str, passed: bool) -> None:
        bucket = self.checks.setdefault(name, {"total": 0, "failed": 0})
        bucket["total"] += 1
        if not passed:
            bucket["failed"] += 1

    def as_document(self, status: str) -> Dict[str, Any]:
        return {
            "status": status,
            "error_count": len(self.errors),
            "warning_count": len(self.warnings),
            "checks": {
                name: dict(bucket) for name, bucket in sorted(self.checks.items())
            },
            "errors": sorted(
                self.errors,
                key=lambda item: (
                    item.get("path", ""),
                    item.get("code", ""),
                    item.get("message", ""),
                ),
            ),
            "warnings": sorted(
                self.warnings,
                key=lambda item: (
                    item.get("path", ""),
                    item.get("code", ""),
                    item.get("message", ""),
                ),
            ),
        }


# ---------------------------------------------------------------------------
# Raw carriers
# ---------------------------------------------------------------------------

def _decode_pe_raw(record: Dict[str, Any], record_path: str,
                   audit: Audit) -> Optional[bytes]:
    carrier = record.get("raw_bytes")
    declared_size = record.get("raw_size")
    if not isinstance(carrier, str):
        audit.error(
            "pe_raw_bytes_missing",
            _ptr(record_path, "raw_bytes"),
            "PE source record raw_bytes must be a hexadecimal string",
        )
        return None
    try:
        raw = bytes.fromhex(carrier)
    except ValueError:
        audit.error(
            "pe_raw_bytes_invalid_hex",
            _ptr(record_path, "raw_bytes"),
            "PE source record raw_bytes is not hexadecimal",
        )
        return None
    if not _is_int(declared_size):
        audit.error(
            "pe_raw_size_missing",
            _ptr(record_path, "raw_size"),
            "PE source record raw_size must be an integer",
        )
        return None
    valid = len(raw) == declared_size
    audit.observe("record_raw_slice_length", valid)
    if not valid:
        audit.error(
            "pe_raw_size_mismatch",
            record_path,
            f"raw_size {declared_size} does not match {len(raw)} decoded bytes",
        )
        return None
    return raw


def _decode_capture_raw(record: Dict[str, Any], record_path: str,
                        audit: Audit) -> Tuple[Optional[bytes], str]:
    carrier = record.get("raw_bytes")
    source_fields = record.get("source_fields")
    accounting = (
        source_fields.get("byte_accounting")
        if isinstance(source_fields, dict)
        else None
    )
    declared_size = accounting.get("record_bytes") if isinstance(accounting, dict) else None
    raw: Optional[bytes] = None
    form = "unknown"
    if isinstance(carrier, list):
        form = "byte-list"
        if not all(_is_int(value) and 0 <= value <= 255 for value in carrier):
            audit.error(
                "capture_raw_bytes_invalid_list",
                _ptr(record_path, "raw_bytes"),
                "capture raw_bytes list must contain integers in 0..255",
            )
            return None, form
        raw = bytes(carrier)
    elif isinstance(carrier, str):
        form = "hex-string"
        audit.warning(
            "capture_raw_bytes_hex_string",
            _ptr(record_path, "raw_bytes"),
            "capture carrier is a hex string; the expected carrier is a byte list",
        )
        try:
            raw = bytes.fromhex(carrier)
        except ValueError:
            audit.error(
                "capture_raw_bytes_invalid_hex",
                _ptr(record_path, "raw_bytes"),
                "capture raw_bytes string is not hexadecimal",
            )
            return None, form
    else:
        audit.error(
            "capture_raw_bytes_missing",
            _ptr(record_path, "raw_bytes"),
            "capture record is missing its raw_bytes byte list",
        )
        return None, form
    if _is_int(declared_size) and declared_size != len(raw):
        audit.error(
            "capture_record_bytes_mismatch",
            _ptr(_ptr(_ptr(record_path, "source_fields"), "byte_accounting"),
                 "record_bytes"),
            f"declared record_bytes {declared_size} does not match "
            f"{len(raw)} carrier bytes",
        )
    return raw, form


# ---------------------------------------------------------------------------
# Per-record audit
# ---------------------------------------------------------------------------

def _duplicate_segments(fields: List[Dict[str, Any]],
                        size: int) -> List[Dict[str, Any]]:
    boundaries = {0, size}
    for field in fields:
        boundaries.add(field["offset"])
        boundaries.add(field["offset"] + field["width"])
    ordered = sorted(boundaries)
    segments: List[Dict[str, Any]] = []
    for left, right in zip(ordered, ordered[1:]):
        covering = [
            field["name"]
            for field in fields
            if field["offset"] <= left and right <= field["offset"] + field["width"]
        ]
        if len(covering) > 1:
            segments.append({
                "offset": left,
                "width": right - left,
                "fields": sorted(str(name) for name in covering),
            })
    return segments


def _empty_accounting(declared_size: Any) -> Dict[str, Any]:
    return {
        "raw_slice_valid": False,
        "raw_size": declared_size if _is_int(declared_size) else None,
        "decoded_bytes": None,
        "unknown_bytes": None,
        "overlap_bytes": None,
        "decoded": {
            "field_count": 0,
            "union_bytes": None,
            "width_sum_bytes": None,
            "evidence": {},
            "fields": [],
        },
        "unknown": {
            "bytes": None,
            "span_count": 0,
            "declared_width_bytes": None,
            "union_bytes": None,
            "spans": [],
        },
        "overlap": {
            "canonical_overlap_bytes": None,
            "unique_footprint_bytes": None,
            "span_count": 0,
            "span_footprint_bytes": None,
            "span_weighted_duplicate_bytes": None,
            "spans_without_declared_fields": 0,
            "spans": [],
        },
        "declared_byte_accounting": None,
        "recomputed_canonical": None,
        "audit": {
            "matches_declared": False,
            "canonical_matches_independent": False,
        },
    }


def _declared_record_size(record: Dict[str, Any]) -> Any:
    """Finds the declared record byte count in PE or capture record layouts."""
    if _is_int(record.get("raw_size")):
        return record["raw_size"]
    accounting = record.get("byte_accounting")
    if isinstance(accounting, dict) and _is_int(accounting.get("record_bytes")):
        return accounting["record_bytes"]
    nested = record.get("source_fields")
    if isinstance(nested, dict):
        nested_accounting = nested.get("byte_accounting")
        if (
            isinstance(nested_accounting, dict)
            and _is_int(nested_accounting.get("record_bytes"))
        ):
            return nested_accounting["record_bytes"]
    return None


def _audit_record(record: Dict[str, Any], raw: Optional[bytes],
                  record_path: str, audit: Audit) -> Dict[str, Any]:
    if raw is None:
        return _empty_accounting(_declared_record_size(record))
    size = len(raw)

    fields_value = record.get("decoded_fields")
    if not isinstance(fields_value, list):
        audit.error(
            "decoded_fields_missing",
            _ptr(record_path, "decoded_fields"),
            "decoded_fields must be a list",
        )
        fields_value = []

    valid_fields: List[Dict[str, Any]] = []
    field_rows: List[Dict[str, Any]] = []
    for index, field in enumerate(fields_value):
        field_path = _ptr(_ptr(record_path, "decoded_fields"), index)
        if not isinstance(field, dict):
            audit.error(
                "decoded_field_not_object", field_path,
                "decoded field entry must be an object",
            )
            continue
        offset = field.get("offset")
        width = field.get("width")
        if not _is_int(offset) or not _is_int(width) or width <= 0:
            audit.error(
                "decoded_field_range_invalid", field_path,
                "decoded field offset/width must be integers with width > 0",
            )
            continue
        in_range = 0 <= offset and offset + width <= size
        audit.observe("field_range_within_record", in_range)
        if not in_range:
            audit.error(
                "decoded_field_out_of_bounds", field_path,
                f"field +0x{offset:X}/0x{width:X} exceeds record size 0x{size:X}",
            )
            continue
        evidence = field.get("evidence")
        if evidence not in FIELD_EVIDENCE_LEVELS:
            audit.error(
                "decoded_field_evidence_invalid", field_path,
                f"evidence grade {evidence!r} is not one of "
                f"{list(FIELD_EVIDENCE_LEVELS)}",
            )
        name_value = field.get("name")
        if not isinstance(name_value, str) or not name_value:
            audit.error(
                "decoded_field_name_invalid", field_path,
                "decoded field name must be a non-empty string",
            )
            continue
        raw_hex = field.get("raw_hex")
        if isinstance(raw_hex, str):
            try:
                field_raw = bytes.fromhex(raw_hex)
            except ValueError:
                audit.error(
                    "decoded_field_raw_hex_invalid", _ptr(field_path, "raw_hex"),
                    "raw_hex is not hexadecimal",
                )
            else:
                matches = field_raw == raw[offset:offset + width]
                audit.observe("field_raw_hex_matches_slice", matches)
                if not matches:
                    audit.error(
                        "decoded_field_raw_hex_mismatch",
                        _ptr(field_path, "raw_hex"),
                        "raw_hex does not equal the record raw slice at "
                        f"+0x{offset:X}/0x{width:X}",
                    )
        else:
            audit.warning(
                "decoded_field_raw_hex_absent", field_path,
                "decoded field has no raw_hex; only offset/width were audited",
            )
        valid_fields.append(field)
        field_rows.append({
            "json_pointer": field_path,
            "name": field.get("name"),
            "offset": offset,
            "width": width,
            "encoding": field.get("encoding"),
            "evidence": evidence,
        })

    coverage = [0] * size
    for field in valid_fields:
        start = field["offset"]
        for position in range(start, start + field["width"]):
            coverage[position] += 1
    union_bytes = sum(1 for count in coverage if count > 0)
    duplicate_bytes = sum(count - 1 for count in coverage if count > 1)
    width_sum = sum(field["width"] for field in valid_fields)

    evidence_totals: Dict[str, Dict[str, int]] = {
        grade: {"field_count": 0, "width_bytes": 0}
        for grade in FIELD_EVIDENCE_LEVELS
    }
    for field in valid_fields:
        grade = field.get("evidence")
        if grade not in evidence_totals:
            continue
        evidence_totals[grade]["field_count"] += 1
        evidence_totals[grade]["width_bytes"] += field["width"]

    # --- unknown spans -----------------------------------------------------
    unknown_value = record.get("unknown_spans")
    if not isinstance(unknown_value, list):
        audit.error(
            "unknown_spans_missing", _ptr(record_path, "unknown_spans"),
            "unknown_spans must be a list",
        )
        unknown_value = []
    unknown_coverage = [0] * size
    unknown_rows: List[Dict[str, Any]] = []
    unknown_declared_width = 0
    for index, span in enumerate(unknown_value):
        span_path = _ptr(_ptr(record_path, "unknown_spans"), index)
        if not isinstance(span, dict):
            audit.error(
                "unknown_span_not_object", span_path,
                "unknown span entry must be an object",
            )
            continue
        offset = span.get("offset")
        width = span.get("width")
        if not _is_int(offset) or not _is_int(width) or width <= 0:
            audit.error(
                "unknown_span_range_invalid", span_path,
                "unknown span offset/width must be integers with width > 0",
            )
            continue
        if offset < 0 or offset + width > size:
            audit.error(
                "unknown_span_out_of_bounds", span_path,
                f"span +0x{offset:X}/0x{width:X} exceeds record size 0x{size:X}",
            )
            continue
        if any(coverage[position] for position in range(offset, offset + width)):
            audit.error(
                "unknown_span_overlaps_decoded", span_path,
                "span covers bytes that a decoded field already covers",
            )
        if any(unknown_coverage[position] for position in range(offset, offset + width)):
            audit.error(
                "unknown_span_overlaps_unknown", span_path,
                "span overlaps another unknown span",
            )
        for position in range(offset, offset + width):
            unknown_coverage[position] += 1
        unknown_declared_width += width
        unknown_rows.append({
            "json_pointer": span_path,
            "offset": offset,
            "width": width,
            "evidence": span.get("evidence"),
        })

    gaps = [
        position for position in range(size)
        if coverage[position] == 0 and unknown_coverage[position] == 0
    ]
    unknown_union = sum(1 for count in unknown_coverage if count > 0)
    unknown_partition_ok = (
        not gaps
        and unknown_union == size - union_bytes
        and unknown_declared_width == unknown_union
    )
    audit.observe("unknown_span_partition", unknown_partition_ok)
    if gaps:
        audit.error(
            "unknown_span_gap", _ptr(record_path, "unknown_spans"),
            f"{len(gaps)} byte(s) covered by no decoded field and no unknown "
            f"span (first at +0x{gaps[0]:X})",
        )
    if unknown_union != size - union_bytes:
        audit.error(
            "unknown_span_union_mismatch", _ptr(record_path, "unknown_spans"),
            f"unknown union {unknown_union} != record_bytes - decoded_bytes "
            f"{size - union_bytes}",
        )
    if unknown_declared_width != unknown_union:
        audit.error(
            "unknown_span_overlap_width", _ptr(record_path, "unknown_spans"),
            f"span widths sum {unknown_declared_width} != unknown union "
            f"{unknown_union}",
        )

    # --- overlap spans -----------------------------------------------------
    # Canonical overlap_bytes is weighted: at a byte covered by n decoded
    # fields it contributes (n - 1). The unique overlap footprint is a
    # different metric: byte positions covered more than once, counted once.
    # The two are reported separately and never compared to each other.
    duplicate_segments = _duplicate_segments(valid_fields, size)
    duplicate_positions = sum(1 for count in coverage if count > 1)
    canonical_weighted = sum(
        segment["width"] * (len(segment["fields"]) - 1)
        for segment in duplicate_segments
    )
    audit.observe(
        "overlap_weighted_matches_per_byte",
        canonical_weighted == duplicate_bytes,
    )
    if canonical_weighted != duplicate_bytes:
        audit.error(
            "overlap_weighted_mismatch", record_path,
            f"segment multiplicity sum {canonical_weighted} != per-byte "
            f"weighted duplicate bytes {duplicate_bytes}",
        )
    expected_by_offset = {
        segment["offset"]: segment for segment in duplicate_segments
    }
    overlap_value = record.get("overlap_spans")
    if not isinstance(overlap_value, list):
        audit.error(
            "overlap_spans_missing", _ptr(record_path, "overlap_spans"),
            "overlap_spans must be a list",
        )
        overlap_value = []
    overlap_coverage = [0] * size
    overlap_rows: List[Dict[str, Any]] = []
    span_weighted = 0
    spans_without_declared_fields = 0
    for index, span in enumerate(overlap_value):
        span_path = _ptr(_ptr(record_path, "overlap_spans"), index)
        if not isinstance(span, dict):
            audit.error(
                "overlap_span_not_object", span_path,
                "overlap span entry must be an object",
            )
            continue
        offset = span.get("offset")
        width = span.get("width")
        if not _is_int(offset) or not _is_int(width) or width <= 0:
            audit.error(
                "overlap_span_range_invalid", span_path,
                "overlap span offset/width must be integers with width > 0",
            )
            continue
        if offset < 0 or offset + width > size:
            audit.error(
                "overlap_span_out_of_bounds", span_path,
                f"span +0x{offset:X}/0x{width:X} exceeds record size 0x{size:X}",
            )
            continue
        covering = sorted(
            str(field["name"])
            for field in valid_fields
            if field["offset"] <= offset
            and offset + width <= field["offset"] + field["width"]
        )
        expected = expected_by_offset.get(offset)
        if len(covering) < 2:
            audit.error(
                "overlap_span_without_duplicate_coverage", span_path,
                "span is not covered by more than one decoded field",
            )
        if expected is None or expected["width"] != width:
            audit.error(
                "overlap_span_not_a_canonical_boundary", span_path,
                "span does not match a recomputed duplicate-coverage segment",
            )
        declared_span_fields = span.get("fields")
        if (
            isinstance(declared_span_fields, list)
            and all(isinstance(name, str) for name in declared_span_fields)
        ):
            fields_checked = True
            declared_sorted = sorted(declared_span_fields)
            if declared_sorted != covering:
                audit.error(
                    "overlap_span_declared_fields_mismatch", span_path,
                    f"declared fields {declared_sorted} != recomputed covering "
                    f"fields {covering}",
                )
        else:
            fields_checked = False
            spans_without_declared_fields += 1
            audit.warning(
                "overlap_span_fields_absent", span_path,
                "span has no declared fields list; field-name coverage was "
                "not audited",
            )
        if any(
            coverage[position] <= 1
            for position in range(offset, offset + width)
        ):
            audit.error(
                "overlap_span_not_duplicated", span_path,
                "span covers a byte that is not covered by more than one "
                "decoded field",
            )
        if any(overlap_coverage[position] for position in range(offset, offset + width)):
            audit.error(
                "overlap_span_overlaps_overlap", span_path,
                "span overlaps another overlap span",
            )
        for position in range(offset, offset + width):
            overlap_coverage[position] += 1
        multiplicity = len(covering)
        span_weighted += width * max(0, multiplicity - 1)
        overlap_rows.append({
            "json_pointer": span_path,
            "offset": offset,
            "width": width,
            "fields": covering,
            "fields_checked": fields_checked,
            "multiplicity": multiplicity,
        })

    overlap_footprint = sum(1 for count in overlap_coverage if count > 0)
    overlap_footprint_ok = overlap_footprint == duplicate_positions
    overlap_weighted_ok = span_weighted == duplicate_bytes
    audit.observe("overlap_span_footprint", overlap_footprint_ok)
    audit.observe("overlap_span_weighted_bytes", overlap_weighted_ok)
    if not overlap_footprint_ok:
        audit.error(
            "overlap_span_footprint_mismatch", _ptr(record_path, "overlap_spans"),
            f"span footprint {overlap_footprint} != unique overlap footprint "
            f"{duplicate_positions}",
        )
    if not overlap_weighted_ok:
        audit.error(
            "overlap_span_weighted_mismatch", _ptr(record_path, "overlap_spans"),
            f"span weighted duplicates {span_weighted} != canonical weighted "
            f"overlap bytes {duplicate_bytes}",
        )

    # --- declared / canonical accounting -----------------------------------
    declared = record.get("byte_accounting")
    computed = {
        "record_bytes": size,
        "decoded_bytes": union_bytes,
        "unknown_bytes": size - union_bytes,
        "overlap_bytes": duplicate_bytes,
        "fully_covered_by_decoded_fields": size - union_bytes == 0,
    }
    if isinstance(declared, dict):
        matches_declared = True
        for key, expected_value in computed.items():
            if declared.get(key) != expected_value:
                matches_declared = False
                audit.error(
                    "byte_accounting_mismatch",
                    _ptr(record_path, "byte_accounting"),
                    f"{key}: declared {declared.get(key)!r} != recomputed "
                    f"{expected_value!r}",
                )
    else:
        matches_declared = False
        audit.error(
            "byte_accounting_missing", _ptr(record_path, "byte_accounting"),
            "byte_accounting must be an object",
        )
    audit.observe("byte_accounting_matches_recompute", matches_declared)

    canonical = _build_field_accounting(raw, valid_fields)["byte_accounting"]
    canonical_subset = {key: canonical.get(key) for key in computed}
    canonical_matches = all(
        canonical_subset.get(key) == value for key, value in computed.items()
    )
    audit.observe("canonical_accounting_matches_independent", canonical_matches)
    if not canonical_matches:
        audit.error(
            "canonical_accounting_disagreement", record_path,
            f"parser_cmbs canonical accounting {canonical_subset} != independent "
            f"recompute {computed}",
        )

    return {
        "raw_slice_valid": True,
        "raw_size": size,
        "decoded_bytes": union_bytes,
        "unknown_bytes": size - union_bytes,
        "overlap_bytes": duplicate_bytes,
        "decoded": {
            "field_count": len(valid_fields),
            "union_bytes": union_bytes,
            "width_sum_bytes": width_sum,
            "evidence": evidence_totals,
            "fields": field_rows,
        },
        "unknown": {
            "bytes": size - union_bytes,
            "span_count": len(unknown_rows),
            "declared_width_bytes": unknown_declared_width,
            "union_bytes": unknown_union,
            "spans": unknown_rows,
        },
        "overlap": {
            "canonical_overlap_bytes": duplicate_bytes,
            "unique_footprint_bytes": duplicate_positions,
            "span_count": len(overlap_rows),
            "span_footprint_bytes": overlap_footprint,
            "span_weighted_duplicate_bytes": span_weighted,
            "spans_without_declared_fields": spans_without_declared_fields,
            "spans": overlap_rows,
        },
        "declared_byte_accounting": (
            {key: declared.get(key) for key in computed}
            if isinstance(declared, dict) else None
        ),
        "recomputed_canonical": canonical_subset,
        "audit": {
            "matches_declared": matches_declared,
            "canonical_matches_independent": canonical_matches,
        },
    }


# ---------------------------------------------------------------------------
# Row geometry
# ---------------------------------------------------------------------------

def _pe_context(document: Dict[str, Any], audit: Audit) -> Dict[str, Any]:
    source_binary = document.get("source_binary")
    if not isinstance(source_binary, dict):
        audit.warning(
            "pe_source_binary_missing", "/source_binary",
            "source_binary is absent; VA-to-file-offset geometry is UNKNOWN",
        )
        source_binary = {}
    image_base = _hex_int(source_binary.get("image_base"))
    if image_base is None:
        audit.warning(
            "pe_image_base_missing", "/source_binary/image_base",
            "image_base is absent or not hexadecimal; VA geometry is UNKNOWN",
        )
    sections_value = source_binary.get("sections")
    sections = sections_value if isinstance(sections_value, list) else []
    clean_sections: List[Dict[str, Any]] = []
    for index, section in enumerate(sections):
        if not isinstance(section, dict):
            audit.warning(
                "pe_section_not_object", _ptr("/source_binary/sections", index),
                "PE section entry must be an object",
            )
            continue
        clean_sections.append(section)
    return {
        "file_name": source_binary.get("file_name"),
        "file_size": source_binary.get("file_size"),
        "image_base": image_base,
        "image_base_hex": source_binary.get("image_base"),
        "sections": clean_sections,
    }


def _find_pe_section(sections: List[Dict[str, Any]], image_base: int,
                     va: int) -> Tuple[Optional[Dict[str, Any]], Optional[int]]:
    for section in sections:
        section_va = _hex_int(section.get("virtual_address"))
        virtual_size = section.get("virtual_size")
        if section_va is None or not _is_int(virtual_size):
            continue
        start = image_base + section_va
        if start <= va < start + virtual_size:
            return section, start
    return None, None


def _pe_va_to_file_offset(context: Dict[str, Any], va: int
                          ) -> Tuple[Optional[int], Optional[Dict[str, Any]], Optional[str]]:
    """Maps a virtual address through source_binary image_base + sections.

    Returns (file_offset, section, failure_reason). No VA-0x400000 shortcut and
    no guessed base: when image_base or the section mapping is unavailable the
    conversion fails explicitly instead of inventing an offset.
    """
    image_base = context.get("image_base")
    if image_base is None:
        return None, None, "image_base is absent or invalid in source_binary"
    if not _is_int(va) or va < 0:
        return None, None, "virtual address is not a non-negative integer"
    section, section_start = _find_pe_section(
        context.get("sections") or [], image_base, va
    )
    if section is None:
        return None, None, "virtual address is outside every declared section"
    pointer = section.get("pointer_to_raw_data")
    if not _is_int(pointer):
        return None, None, "section pointer_to_raw_data is missing or not an integer"
    return pointer + (va - section_start), section, None


def _pe_row_geometry(record: Dict[str, Any], record_path: str,
                     layout: Optional[Dict[str, Any]], context: Dict[str, Any],
                     audit: Audit) -> Dict[str, Any]:
    va = _hex_int(record.get("raw_va"))
    raw_offset = record.get("raw_offset")
    declared_size = record.get("raw_size")
    info: Dict[str, Any] = {
        "space": "pe_file_offset",
        "raw_va": record.get("raw_va"),
        "raw_offset": raw_offset,
        "image_base": context.get("image_base_hex"),
        "section": None,
        "section_relative_offset": None,
        "file_offset_matches_va": None,
        "section_file_extent_ok": None,
        "row_layout": None,
    }
    image_base = context.get("image_base")
    if va is None:
        audit.error(
            "pe_raw_va_invalid", _ptr(record_path, "raw_va"),
            "raw_va must be a hexadecimal string",
        )
    elif not _is_int(raw_offset):
        audit.error(
            "pe_raw_offset_invalid", _ptr(record_path, "raw_offset"),
            "raw_offset must be an integer file offset",
        )
    elif image_base is None:
        info["va_to_offset_status"] = "UNKNOWN (image_base missing)"
    else:
        section, section_start = _find_pe_section(context["sections"],
                                                  image_base, va)
        if section is None:
            audit.error(
                "pe_va_outside_sections", _ptr(record_path, "raw_va"),
                f"VA {record.get('raw_va')} is outside every declared section",
            )
        else:
            pointer = section.get("pointer_to_raw_data")
            extent = section.get("file_backed_extent")
            raw_data_size = section.get("size_of_raw_data")
            if not _is_int(pointer):
                audit.error(
                    "pe_section_pointer_invalid",
                    _ptr("/source_binary/sections", section.get("name")),
                    "section pointer_to_raw_data must be an integer",
                )
            else:
                expected_offset = pointer + (va - section_start)
                matches = expected_offset == raw_offset
                audit.observe("pe_va_to_file_offset", matches)
                if not matches:
                    audit.error(
                        "pe_va_file_offset_mismatch", record_path,
                        f"VA {record.get('raw_va')} maps to file offset "
                        f"0x{expected_offset:X}, record says 0x{raw_offset:X}",
                    )
                extent_ok = True
                if _is_int(declared_size):
                    limit_value = extent if _is_int(extent) else raw_data_size
                    if _is_int(limit_value):
                        extent_ok = (
                            raw_offset >= pointer
                            and raw_offset + declared_size <= pointer + limit_value
                        )
                    else:
                        extent_ok = False
                audit.observe("pe_record_inside_section_extent", extent_ok)
                if not extent_ok:
                    audit.error(
                        "pe_record_outside_section_extent", record_path,
                        f"record bytes 0x{raw_offset:X}.."
                        f"0x{raw_offset + (declared_size or 0):X} exceed the "
                        f"{section.get('name')} file-backed extent",
                    )
                info.update({
                    "section": section.get("name"),
                    "section_relative_offset": raw_offset - pointer,
                    "file_offset_matches_va": matches,
                    "section_file_extent_ok": extent_ok,
                })

    if isinstance(layout, dict):
        base_va = _hex_int(layout.get("base_va"))
        stride = layout.get("stride")
        index_base = layout.get("source_index_base", 0)
        source_index = record.get("source_index")
        if (
            base_va is not None
            and _is_int(stride)
            and _is_int(source_index)
        ):
            # The producer formula is base_va + source_index * stride for
            # every existing domain: base_va is the physical slot-0 table
            # base. source_index_base records the first valid/emitted index
            # and does not move the table origin.
            expected_va = base_va + source_index * stride
            layout_ok = va is not None and expected_va == va
            audit.observe("pe_row_layout_geometry", layout_ok)
            if not layout_ok:
                audit.error(
                    "pe_row_layout_va_mismatch", record_path,
                    f"VA {record.get('raw_va')} != declared layout "
                    f"0x{expected_va:08X} for index {source_index}",
                )
            relation = None
            if _is_int(declared_size):
                if declared_size == stride:
                    relation = "equals_stride"
                elif declared_size < stride:
                    relation = "shorter_than_stride"
                else:
                    relation = "longer_than_stride"
            info["row_layout"] = {
                "base_va": layout.get("base_va"),
                "stride": stride,
                "source_index_base": index_base,
                "formula": "base_va + source_index * stride",
                "index_base_semantics": (
                    "source_index_base is the first valid/emitted index "
                    "metadata; it does not move the physical table origin"
                ),
                "expected_va": f"0x{expected_va:08X}",
                "va_matches_row_layout": layout_ok,
                "raw_size_relation_to_stride": relation,
            }
        else:
            audit.warning(
                "pe_row_layout_incomplete", record_path,
                "row layout lacks base_va/stride/source_index; "
                "VA/index geometry not evaluated",
            )
    return info


def _borrowed_bytes(value: Any) -> int:
    total = 0
    if isinstance(value, list):
        for item in value:
            if isinstance(item, dict) and _is_int(item.get("width_bytes")):
                total += item["width_bytes"]
    elif isinstance(value, dict):
        if _is_int(value.get("width_bytes")):
            total += value["width_bytes"]
    return total


def _capture_row_geometry(record: Dict[str, Any], container: Dict[str, Any],
                          record_path: str, raw_size: Optional[int],
                          audit: Audit) -> Dict[str, Any]:
    source_fields = record.get("source_fields")
    geometry = (
        source_fields.get("native_geometry")
        if isinstance(source_fields, dict)
        else None
    )
    info: Dict[str, Any] = {
        "space": "live_memory_slice",
        "absolute_address": "UNKNOWN",
        "raw_va": None,
        "raw_offset": None,
        "slice_base_expression": None,
        "row_stride_bytes": None,
        "captured_slice_bytes": None,
        "file_offset": None,
        "physical_allocation_origin": "UNKNOWN",
        "record_extent_status": "UNKNOWN",
        "view_geometry": None,
    }
    if not isinstance(geometry, dict):
        audit.error(
            "capture_native_geometry_missing",
            _ptr(_ptr(record_path, "source_fields"), "native_geometry"),
            "capture record is missing native_geometry",
        )
        return info

    captured = geometry.get("captured_slice_bytes")
    info.update({
        "slice_base_expression": geometry.get("slice_base_expression"),
        "row_stride_bytes": geometry.get("row_stride_bytes"),
        "captured_slice_bytes": captured,
        "file_offset_note": geometry.get("file_offset_note"),
        "geometry_note": geometry.get("geometry_note"),
    })
    if _is_int(captured) and _is_int(raw_size):
        matches = captured == raw_size
        audit.observe("capture_slice_bytes_match", matches)
        if not matches:
            audit.error(
                "capture_slice_bytes_mismatch", record_path,
                f"captured_slice_bytes {captured} != carrier length {raw_size}",
            )
    elif not _is_int(captured):
        audit.error(
            "capture_slice_bytes_missing", record_path,
            "captured_slice_bytes must be an integer",
        )
    if geometry.get("file_offset") is not None:
        audit.error(
            "capture_file_offset_present", record_path,
            "a live memory capture must not claim a PE file offset",
        )

    stride = geometry.get("row_stride_bytes")
    container_stride = None
    for key in ("stride", "row_stride"):
        if _is_int(container.get(key)):
            container_stride = container[key]
            break
    stride_matches: Optional[bool] = None
    if _is_int(stride) and _is_int(container_stride):
        stride_matches = stride == container_stride
        if not stride_matches:
            audit.warning(
                "capture_row_stride_mismatch", record_path,
                f"row_stride_bytes {stride} != container stride "
                f"{container_stride}",
            )
    info["row_stride_matches_container"] = stride_matches

    view = geometry.get("view_geometry")
    if isinstance(view, dict):
        info["view_geometry"] = {
            "slice_offset": view.get(
                "slice_offset_from_indexed_record",
                view.get("slice_offset_from_reader_window"),
            ),
            "this_record_bytes_in_view": view.get(
                "this_record_bytes_in_view",
                view.get("view_bytes_of_this_row_payload"),
            ),
            "borrowed_suffix_bytes": _borrowed_bytes(
                view.get("borrowed_suffix")
            ),
            "borrowed_suffix_is_not_record_semantics": True,
            "record_extent_status": view.get(
                "record_extent_status", "UNKNOWN"
            ),
            "physical_allocation_origin": view.get(
                "physical_allocation_origin", "UNKNOWN"
            ),
        }
        info["physical_allocation_origin"] = view.get(
            "physical_allocation_origin", "UNKNOWN"
        )
        info["record_extent_status"] = view.get(
            "record_extent_status", "UNKNOWN"
        )
    return info


# ---------------------------------------------------------------------------
# Interval accounting for PE source bytes
# ---------------------------------------------------------------------------

def _union_segments(intervals: List[Dict[str, Any]]) -> List[Tuple[int, int]]:
    if not intervals:
        return []
    ordered = sorted((item["start"], item["end"]) for item in intervals)
    merged: List[List[int]] = []
    for start, end in ordered:
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return [(start, end) for start, end in merged]


def _repeated_segments(intervals: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    events: List[Tuple[int, int]] = []
    for item in intervals:
        events.append((item["start"], 1))
        events.append((item["end"], -1))
    events.sort()
    segments: List[Dict[str, Any]] = []
    count = 0
    previous: Optional[int] = None
    index = 0
    while index < len(events):
        position = events[index][0]
        if previous is not None and position > previous and count > 1:
            covering = [
                f"{item['domain']}#{item['source_index']}"
                for item in intervals
                if item["start"] <= previous and item["end"] >= position
            ]
            segments.append({
                "start": previous,
                "end_exclusive": position,
                "width": position - previous,
                "covering": covering,
            })
        while index < len(events) and events[index][0] == position:
            count += events[index][1]
            index += 1
        previous = position
    merged: List[Dict[str, Any]] = []
    for segment in segments:
        if (
            merged
            and merged[-1]["end_exclusive"] == segment["start"]
            and merged[-1]["covering"] == segment["covering"]
        ):
            merged[-1]["end_exclusive"] = segment["end_exclusive"]
            merged[-1]["width"] += segment["width"]
        else:
            merged.append(segment)
    return merged


def _coverage_segments(intervals: List[Dict[str, Any]], start: int,
                       end: int) -> List[Dict[str, Any]]:
    """Clipped per-byte coverage runs for [start, end) as (start, end, count)."""
    events: List[Tuple[int, int]] = []
    for item in intervals:
        low = max(item["start"], start)
        high = min(item["end"], end)
        if high > low:
            events.append((low, 1))
            events.append((high, -1))
    events.sort()
    segments: List[Dict[str, Any]] = []
    count = 0
    previous: Optional[int] = None
    index = 0
    while index < len(events):
        position = events[index][0]
        if previous is not None and position > previous:
            segments.append({
                "start": previous,
                "end_exclusive": position,
                "width": position - previous,
                "count": count,
            })
        while index < len(events) and events[index][0] == position:
            count += events[index][1]
            index += 1
        previous = position
    return segments


def _intersection_length(union: List[Tuple[int, int]], start: int,
                         end: int) -> int:
    total = 0
    for left, right in union:
        low = max(left, start)
        high = min(right, end)
        if high > low:
            total += high - low
    return total


def _intersection_of_unions(left: List[Tuple[int, int]],
                            right: List[Tuple[int, int]]) -> int:
    total = 0
    for left_start, left_end in left:
        for right_start, right_end in right:
            low = max(left_start, right_start)
            high = min(left_end, right_end)
            if high > low:
                total += high - low
    return total


def _build_pe_byte_identity(intervals: List[Dict[str, Any]],
                            layouts: Dict[str, Any],
                            context: Dict[str, Any],
                            audit: Audit) -> Dict[str, Any]:
    record_bytes_total = sum(item["end"] - item["start"] for item in intervals)
    union = _union_segments(intervals)
    unique_bytes = sum(end - start for start, end in union)
    repeated = _repeated_segments(intervals)
    repeated_bytes = record_bytes_total - unique_bytes

    sections = context.get("sections") or []
    by_section: Dict[str, Dict[str, Any]] = {}
    section_intervals: List[Dict[str, Any]] = []
    for section in sections:
        pointer = section.get("pointer_to_raw_data")
        extent = section.get("file_backed_extent")
        if not _is_int(pointer) or not _is_int(extent):
            continue
        section_intervals.append({
            "start": pointer,
            "end": pointer + extent,
            "domain": "section",
            "source_index": section.get("name"),
        })
        by_section[str(section.get("name"))] = {
            "file_start": pointer,
            "file_end_exclusive": pointer + extent,
            "unique_bytes_covered": _intersection_length(
                union, pointer, pointer + extent
            ),
        }
    section_union = _union_segments(section_intervals)
    covered_in_sections = _intersection_of_unions(union, section_union)

    declared_rows: List[Dict[str, Any]] = []
    declared_ranges: List[Tuple[int, int]] = []
    if isinstance(layouts, dict):
        for domain in sorted(layouts):
            layout = layouts[domain]
            if not isinstance(layout, dict):
                continue
            ranges = layout.get("shared_source_byte_ranges")
            if not isinstance(ranges, list):
                continue
            for index, entry in enumerate(ranges):
                pointer_path = _ptr(
                    _ptr(
                        _ptr("/row_layouts", domain),
                        "shared_source_byte_ranges",
                    ),
                    index,
                )
                if not isinstance(entry, dict):
                    audit.error(
                        "pe_shared_range_not_object", pointer_path,
                        "shared_source_byte_ranges entry must be an object",
                    )
                    continue
                declared_va = _hex_int(entry.get("address"))
                declared_file_offset = entry.get("file_offset")
                width = entry.get("width")
                declared_space = None
                section_name = None
                declared_file_start = None
                conversion_reason = None
                if isinstance(entry.get("address"), str):
                    declared_space = "virtual_address"
                    if declared_va is None:
                        audit.error(
                            "pe_shared_range_address_invalid", pointer_path,
                            "address must be a hexadecimal virtual address",
                        )
                elif _is_int(declared_file_offset):
                    declared_space = "pe_file_offset"
                else:
                    audit.error(
                        "pe_shared_range_address_missing", pointer_path,
                        "entry has neither hexadecimal address (VA) nor integer "
                        "file_offset",
                    )
                if not _is_int(width) or width <= 0:
                    audit.error(
                        "pe_shared_range_width_invalid", pointer_path,
                        "width must be a positive integer",
                    )
                    width = None
                if width is not None and declared_space is not None:
                    if declared_space == "virtual_address" and declared_va is not None:
                        (
                            declared_file_start,
                            section,
                            conversion_reason,
                        ) = _pe_va_to_file_offset(context, declared_va)
                        if section is not None:
                            section_name = section.get("name")
                    elif (
                        declared_space == "pe_file_offset"
                        and _is_int(declared_file_offset)
                    ):
                        declared_file_start = declared_file_offset
                    if declared_file_start is None and declared_va is not None:
                        audit.error(
                            "pe_shared_range_va_unmapped", pointer_path,
                            f"cannot map declared address "
                            f"{entry.get('address')!r} to a PE file offset: "
                            f"{conversion_reason}",
                        )
                    else:
                        declared_ranges.append(
                            (declared_file_start, declared_file_start + width)
                        )

                min_coverage = 0
                repeated_subranges: List[Dict[str, Any]] = []
                covering: List[str] = []
                tile_ok = False
                if width is not None and declared_file_start is not None:
                    range_start = declared_file_start
                    range_end = range_start + width
                    coverage_segments = _coverage_segments(
                        intervals, range_start, range_end
                    )
                    covered = sum(seg["width"] for seg in coverage_segments)
                    tile_ok = (
                        covered == width
                        and bool(coverage_segments)
                        and coverage_segments[0]["start"] == range_start
                        and coverage_segments[-1]["end_exclusive"] == range_end
                    )
                    min_coverage = min(
                        (seg["count"] for seg in coverage_segments), default=0
                    )
                    for segment in coverage_segments:
                        if segment["count"] < 2:
                            continue
                        segment_covering = sorted({
                            f"{item['domain']}#{item['source_index']}"
                            for item in intervals
                            if item["start"] <= segment["start"]
                            and item["end"] >= segment["end_exclusive"]
                        })
                        repeated_subranges.append({
                            "start": segment["start"],
                            "end_exclusive": segment["end_exclusive"],
                            "width": segment["width"],
                            "covering": segment_covering,
                        })
                        covering.extend(segment_covering)
                    covering = sorted(set(covering))

                ok = tile_ok and min_coverage >= 2
                audit.observe("pe_declared_shared_range_verified", ok)
                if width is None:
                    status = "invalid_width"
                elif declared_file_start is None:
                    status = "unmapped"
                elif not ok:
                    status = "not_repeatedly_covered"
                    audit.error(
                        "pe_shared_range_not_repeatedly_covered", pointer_path,
                        f"declared range {entry.get('address')!r} (file offset "
                        f"0x{declared_file_start:X}, width {width}) is not fully "
                        f"covered by at least two records "
                        f"(tiled={tile_ok}, min_coverage={min_coverage})",
                    )
                else:
                    status = "verified"
                declared_rows.append({
                    "json_pointer": pointer_path,
                    "declared_address": entry.get("address"),
                    "declared_address_space": declared_space,
                    "declared_file_offset": entry.get("file_offset"),
                    "derived_file_offset": declared_file_start,
                    "derived_file_offset_hex": (
                        f"0x{declared_file_start:08X}"
                        if _is_int(declared_file_start) else None
                    ),
                    "section": section_name,
                    "width": width,
                    "status": status,
                    "min_coverage": (
                        min_coverage
                        if declared_file_start is not None else None
                    ),
                    "repeated_subranges": repeated_subranges,
                    "covering": covering,
                    "coordinate_space_note": (
                        "declared address is virtual_address; record ranges and "
                        "repeated segments are pe_file_offset; derived_file_offset "
                        "comes from source_binary image_base + section mapping"
                    ),
                    "note": entry.get("note"),
                })

    for segment in repeated:
        overlaps_declared = any(
            range_start < segment["end_exclusive"]
            and segment["start"] < range_end
            for range_start, range_end in declared_ranges
        )
        if not overlaps_declared:
            audit.warning(
                "pe_undeclared_shared_source_range",
                "/row_layouts",
                f"repeated coverage at 0x{segment['start']:X} width "
                f"{segment['width']} is not declared in row_layouts",
            )

    return {
        "space": "pe_file_offset",
        "coordinate_spaces": {
            "row_raw_va": "virtual_address",
            "record_ranges_and_repeated_segments": "pe_file_offset",
            "shared_range_declared_address": (
                "virtual_address mapped through source_binary image_base + "
                "sections to pe_file_offset; no VA-minus-image_base shortcut"
            ),
        },
        "record_count_with_offsets": len(intervals),
        "record_bytes_total": record_bytes_total,
        "unique_bytes_covered": unique_bytes,
        "repeated_coverage_bytes": repeated_bytes,
        "shared_ranges": repeated,
        "declared_shared_source_byte_ranges": declared_rows,
        "by_section": by_section,
        "bytes_outside_declared_sections": unique_bytes - covered_in_sections,
        "semantic_completion_claimed": False,
        "interpretation": (
            "Byte presence only. unique_bytes_covered is the union of the "
            "record raw_offset ranges in this one PE input; it is not the whole "
            "image, not parsed coverage, and not a semantic-completion claim. "
            "repeated_coverage_bytes counts bytes covered by more than one "
            "record (for example the descriptor/secondary alias)."
        ),
    }


# ---------------------------------------------------------------------------
# PE domains
# ---------------------------------------------------------------------------

def _compose_row(record: Dict[str, Any], record_path: str,
                 raw_carrier: Dict[str, Any],
                 accounting: Dict[str, Any], geometry: Dict[str, Any],
                 provenance: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "source_index": record.get("source_index"),
        "json_pointer": record_path,
        "raw_va": record.get("raw_va"),
        "raw_offset": record.get("raw_offset"),
        "raw_size": accounting.get("raw_size"),
        "raw_slice_valid": accounting.get("raw_slice_valid"),
        "raw_carrier": raw_carrier,
        "decoded_bytes": accounting.get("decoded_bytes"),
        "unknown_bytes": accounting.get("unknown_bytes"),
        "overlap_bytes": accounting.get("overlap_bytes"),
        "geometry": geometry,
        "decoded": accounting.get("decoded"),
        "unknown": accounting.get("unknown"),
        "overlap": accounting.get("overlap"),
        "declared_byte_accounting": accounting.get("declared_byte_accounting"),
        "recomputed_canonical": accounting.get("recomputed_canonical"),
        "accounting_matches_declared": accounting.get("audit", {}).get(
            "matches_declared"
        ),
        "canonical_matches_independent": accounting.get("audit", {}).get(
            "canonical_matches_independent"
        ),
        "provenance": provenance,
    }


def _aggregate_rows(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    valid_rows = [
        row for row in rows
        if row.get("decoded_bytes") is not None
    ]
    evidence_totals: Dict[str, Dict[str, int]] = {
        grade: {"field_count": 0, "width_bytes": 0}
        for grade in FIELD_EVIDENCE_LEVELS
    }
    for row in valid_rows:
        evidence = row.get("decoded", {}).get("evidence", {})
        if not isinstance(evidence, dict):
            continue
        for grade, values in evidence.items():
            if not isinstance(values, dict):
                continue
            bucket = evidence_totals.setdefault(
                grade, {"field_count": 0, "width_bytes": 0}
            )
            bucket["field_count"] += values.get("field_count", 0)
            bucket["width_bytes"] += values.get("width_bytes", 0)
    return {
        "record_count": len(rows),
        "rows_with_invalid_raw": len(rows) - len(valid_rows),
        "record_bytes_total": sum(
            row["raw_size"] for row in rows if _is_int(row.get("raw_size"))
        ),
        "decoded_bytes_total": sum(
            row["decoded_bytes"] for row in valid_rows
        ),
        "unknown_bytes_total": sum(
            row["unknown_bytes"] for row in valid_rows
        ),
        "within_record_overlap_bytes_total": sum(
            row["overlap_bytes"] for row in valid_rows
        ),
        "within_record_unique_overlap_footprint_bytes_total": sum(
            row["overlap"].get("unique_footprint_bytes") or 0
            for row in valid_rows
            if isinstance(row.get("overlap"), dict)
        ),
        "fully_covered_records": sum(
            1 for row in valid_rows if row["unknown_bytes"] == 0
        ),
        "evidence_width_bytes": evidence_totals,
    }


def _build_pe_domains(document: Dict[str, Any], layouts: Dict[str, Any],
                      context: Dict[str, Any],
                      audit: Audit) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    records = document.get("records")
    if not isinstance(records, list):
        raise InputError("source-fields records must be a list")

    groups: Dict[str, List[Tuple[int, Dict[str, Any], str]]] = {}
    for index, record in enumerate(records):
        record_path = _ptr("/records", index)
        if not isinstance(record, dict):
            audit.error(
                "pe_record_not_object", record_path,
                "source-fields record must be an object",
            )
            continue
        entity_type = record.get("entity_type")
        key = entity_type if isinstance(entity_type, str) and entity_type else "UNKNOWN"
        groups.setdefault(key, []).append((index, record, record_path))

    # A declared row layout with no emitted rows is a legal empty domain, not a
    # silently missing one; keep it visible with zero rows.
    for layout_key in layouts:
        if isinstance(layout_key, str) and layout_key not in groups:
            groups[layout_key] = []

    domains: Dict[str, Any] = {}
    intervals: List[Dict[str, Any]] = []
    for entity_type in sorted(groups):
        layout = layouts.get(entity_type) if isinstance(layouts, dict) else None
        if not isinstance(layout, dict):
            layout = None
        entries = sorted(
            groups[entity_type],
            key=lambda item: _sortable_id(item[1].get("source_index")),
        )
        rows: List[Dict[str, Any]] = []
        parsed_ids: List[Any] = []
        extractors = set()
        for _, record, record_path in entries:
            raw = _decode_pe_raw(record, record_path, audit)
            accounting = _audit_record(record, raw, record_path, audit)
            geometry = _pe_row_geometry(record, record_path, layout,
                                        context, audit)
            provenance = {
                "source": "pe_source_fields",
                "schema": document.get("schema"),
                "extractor": record.get("extractor"),
                "record_note_pointer": _ptr(record_path, "note"),
            }
            extractor = record.get("extractor")
            if isinstance(extractor, str):
                extractors.add(extractor)
            row = _compose_row(
                record, record_path,
                {
                    "field": "raw_bytes",
                    "form": "hex-string",
                    "length": len(raw) if raw is not None else None,
                },
                accounting, geometry, provenance,
            )
            rows.append(row)
            source_index = record.get("source_index")
            if _is_int(source_index):
                parsed_ids.append(source_index)
            if (
                _is_int(record.get("raw_offset"))
                and _is_int(record.get("raw_size"))
                and record["raw_size"] > 0
            ):
                intervals.append({
                    "start": record["raw_offset"],
                    "end": record["raw_offset"] + record["raw_size"],
                    "domain": entity_type,
                    "source_index": source_index,
                })

        totals = _aggregate_rows(rows)
        declared_count = layout.get("count") if layout else None
        if _is_int(declared_count) and declared_count != len(rows):
            audit.warning(
                "pe_domain_count_mismatch", f"/row_layouts/{entity_type}",
                f"declared count {declared_count} != emitted rows {len(rows)}",
            )
        capacity_status = "UNKNOWN"
        count_scope = "UNKNOWN"
        if layout:
            capacity_status = layout.get("native_capacity_status") or "NOT_STATED"
            count_scope = layout.get("count_scope") or "declared_count"
        domains[f"{PE_SOURCE}:{entity_type}"] = {
            "source": PE_SOURCE,
            "domain_key": f"{PE_SOURCE}:{entity_type}",
            "entity_type": entity_type,
            "role": "source_fields",
            "record_count": len(rows),
            "empty": not rows,
            "parsed_ids": sorted(set(parsed_ids), key=_sortable_id),
            "parsed_id_kind": "source_index",
            "parsed_ids_are_not_reachability": True,
            "provenance": {
                "source": "pe_source_fields",
                "schema": document.get("schema"),
                "source_title": document.get("source_title") or "UNKNOWN",
                "source_version": document.get("source_version") or "UNKNOWN",
                "extractor": document.get("extractor"),
                "record_extractors": sorted(extractors),
                "source_binary": {
                    "file_name": context.get("file_name"),
                    "file_size": context.get("file_size"),
                    "image_base": context.get("image_base_hex"),
                },
                "row_layout": layout,
            },
            "geometry": {
                "space": "pe_file_offset",
                "image_base": context.get("image_base_hex"),
                "row_layout_status": "declared" if layout else "absent",
                "row_layout_formula": "base_va + source_index * stride",
                "source_index_base_semantics": (
                    "first valid/emitted index metadata; does not move the "
                    "physical table origin"
                ),
                "row_layout": layout,
            },
            "capacity": {
                "declared_count": declared_count,
                "count_scope": count_scope,
                "native_capacity_status": capacity_status,
                "count_note": layout.get("count_note") if layout else None,
                "initialization_stage": (
                    layout.get("initialization_stage") if layout else None
                ),
                "initialization_note": (
                    layout.get("initialization_note") if layout else None
                ),
            },
            "byte_totals": totals,
            "rows": rows,
        }
    return domains, intervals


# ---------------------------------------------------------------------------
# Capture domains
# ---------------------------------------------------------------------------

def _iter_container_records(value: Any, base_path: str
                            ) -> List[Tuple[Any, Any, str]]:
    records: List[Tuple[Any, Any, str]] = []
    if isinstance(value, dict):
        for key in sorted(value, key=_sortable_id):
            records.append((_id_from_key(key), key, _ptr(base_path, key)))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            records.append((index, index, _ptr(base_path, index)))
    return records


def _is_host_container(name: str, container: Dict[str, Any]) -> bool:
    if name.startswith("host_"):
        return True
    scope = container.get("consumer_scope")
    return isinstance(scope, str) and "host" in scope.lower()


def _container_record_count(container: Dict[str, Any]) -> Optional[int]:
    total = 0
    found = False
    for key in RECORD_CONTAINER_KEYS:
        value = container.get(key)
        if isinstance(value, (dict, list)):
            total += len(value)
            found = True
    return total if found else None


def _build_capture_domains(capture: Dict[str, Any],
                           audit: Audit) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    layout = capture.get("memory_layout")
    if not isinstance(layout, dict):
        raise InputError("capture memory_layout must be an object")
    inventory = capture.get("source_field_inventory")
    if not isinstance(inventory, dict):
        raise InputError("capture source_field_inventory must be an object")
    if inventory.get("schema") != MEMORY_SOURCE_FIELDS_SCHEMA:
        raise InputError(
            f"capture source_field_inventory schema must be "
            f"{MEMORY_SOURCE_FIELDS_SCHEMA!r}, got "
            f"{inventory.get('schema')!r}"
        )

    declared_counts = inventory.get("record_counts")
    if not isinstance(declared_counts, dict):
        declared_counts = {}

    domains: Dict[str, Any] = {}
    metadata_sections: List[Dict[str, Any]] = []
    host_domains: List[Dict[str, Any]] = []
    totals = {
        "record_count": 0,
        "record_bytes_total": 0,
        "decoded_bytes_total": 0,
        "unknown_bytes_total": 0,
        "within_record_overlap_bytes_total": 0,
        "within_record_unique_overlap_footprint_bytes_total": 0,
        "fully_covered_records": 0,
        "rows_with_invalid_raw": 0,
    }

    for name in sorted(layout):
        container = layout.get(name)
        if name == "program" or not isinstance(container, dict):
            metadata_sections.append({
                "name": name,
                "role": "metadata",
                "value": container,
                "note": "not a record container; no source accounting",
            })
            continue
        if _is_host_container(name, container):
            host_domains.append({
                "domain_key": f"{CAPTURE_SOURCE}:memory_layout.{name}",
                "role": "host_capture",
                "status": "not_attempted",
                "reason": inventory.get("host_capture_scope") or (
                    "host capture carries no source_fields inventory; "
                    "numeric index equality is not a source-host identity"
                ),
                "declared_record_count": _container_record_count(container),
                "container_keys": sorted(container),
                "source_accounting": "not_attempted",
            })
            continue

        container_key = None
        for candidate in RECORD_CONTAINER_KEYS:
            value = container.get(candidate)
            if isinstance(value, (dict, list)):
                container_key = candidate
                break
        if container_key is None:
            metadata_sections.append({
                "name": name,
                "role": "metadata_or_unrecognized",
                "container_keys": sorted(container),
                "note": "no recognized record container; no source accounting",
            })
            continue

        base_path = f"/memory_layout/{_escape_pointer_token(name)}/" \
                    f"{_escape_pointer_token(container_key)}"
        entries = _iter_container_records(container[container_key], base_path)
        rows: List[Dict[str, Any]] = []
        parsed_ids: List[Any] = []
        record_kinds = set()
        identity_domains = set()
        completeness_notes = set()

        for source_id, source_id_raw, record_path in entries:
            record = container[container_key].get(source_id_raw) \
                if isinstance(container[container_key], dict) \
                else container[container_key][source_id_raw]
            if not isinstance(record, dict):
                audit.error(
                    "capture_record_not_object", record_path,
                    "capture record must be an object",
                )
                continue
            source_fields = record.get("source_fields")
            if not isinstance(source_fields, dict):
                audit.error(
                    "capture_source_fields_missing", record_path,
                    "capture source record is missing source_fields",
                )
            elif source_fields.get("schema") != MEMORY_SOURCE_FIELDS_SCHEMA:
                audit.error(
                    "capture_source_fields_schema_mismatch",
                    _ptr(record_path, "source_fields"),
                    f"source_fields schema {source_fields.get('schema')!r} != "
                    f"{MEMORY_SOURCE_FIELDS_SCHEMA!r}",
                )
            else:
                record_kind = source_fields.get("record_kind")
                if isinstance(record_kind, str):
                    record_kinds.add(record_kind)
                identity = source_fields.get("identity_domain")
                if isinstance(identity, str):
                    identity_domains.add(identity)
                provenance = source_fields.get("provenance")
                if isinstance(provenance, dict):
                    completeness = provenance.get("completeness")
                    if isinstance(completeness, str):
                        completeness_notes.add(completeness)

            raw, carrier_form = _decode_capture_raw(record, record_path, audit)
            # Capture field entries live inside source_fields, unlike the PE
            # artifact where they sit at record top level. Pointers must name
            # the real location in the input document.
            if isinstance(source_fields, dict):
                audit_document = source_fields
                audit_path = _ptr(record_path, "source_fields")
            else:
                audit_document = record
                audit_path = record_path
            accounting = _audit_record(
                audit_document, raw, audit_path, audit
            )
            raw_size = accounting.get("raw_size")
            geometry = _capture_row_geometry(
                record, container, record_path, raw_size, audit
            )
            source_fields = (
                record.get("source_fields")
                if isinstance(record.get("source_fields"), dict)
                else {}
            )
            provenance = source_fields.get("provenance")
            row_provenance = {
                "source": "capture",
                "json_pointer": _ptr(
                    _ptr(record_path, "source_fields"), "provenance"
                ),
                "capture_source": (
                    provenance.get("capture_source")
                    if isinstance(provenance, dict) else None
                ),
                "completeness": (
                    provenance.get("completeness")
                    if isinstance(provenance, dict) else None
                ),
                "program": source_fields.get("program"),
                "identity_domain": source_fields.get("identity_domain"),
                "record_kind": source_fields.get("record_kind"),
            }
            row = _compose_row(
                record, record_path,
                {
                    "field": "raw_bytes",
                    "form": carrier_form,
                    "length": len(raw) if raw is not None else None,
                },
                accounting, geometry, row_provenance,
            )
            row["source_index"] = source_id
            row["source_id_raw"] = source_id_raw
            row["raw_offset"] = None
            rows.append(row)
            parsed_ids.append(source_id)

        domain_totals = _aggregate_rows(rows)
        for key in totals:
            totals[key] += domain_totals[key]

        declared_count = declared_counts.get(name)
        if _is_int(declared_count) and declared_count != len(rows):
            audit.warning(
                "capture_domain_count_mismatch",
                f"/source_field_inventory/record_counts/{name}",
                f"declared count {declared_count} != emitted rows {len(rows)}",
            )
        if name not in declared_counts:
            audit.warning(
                "capture_domain_not_in_inventory",
                f"/memory_layout/{name}",
                "source domain has no record_counts entry",
            )

        metadata = {
            key: container[key] for key in sorted(container)
            if key != container_key
        }
        domains[f"{CAPTURE_SOURCE}:memory_layout.{name}"] = {
            "source": CAPTURE_SOURCE,
            "domain_key": f"{CAPTURE_SOURCE}:memory_layout.{name}",
            "container": name,
            "record_kind": (
                next(iter(record_kinds)) if len(record_kinds) == 1
                else ("mixed" if record_kinds else "UNKNOWN")
            ),
            "record_kinds": sorted(record_kinds),
            "role": "source_fields",
            "record_count": len(rows),
            "empty": not rows,
            "parsed_ids": sorted(set(parsed_ids), key=_sortable_id),
            "parsed_id_kind": "container_key",
            "parsed_ids_are_not_reachability": True,
            "provenance": {
                "source": "capture",
                "schema": capture.get("schema"),
                "source_title": capture.get("source_title") or "UNKNOWN",
                "source_version": capture.get("source_version") or "UNKNOWN",
                "extractor": inventory.get("extractor"),
                "inventory_scope": inventory.get("scope"),
                "identity_domains": sorted(identity_domains),
                "completeness_notes": sorted(completeness_notes),
            },
            "geometry": {
                "space": "live_memory_slice",
                "absolute_address": "UNKNOWN",
                "container_metadata": metadata,
                "captured_slice_bytes_total": domain_totals["record_bytes_total"],
                "physical_allocation_origin": "UNKNOWN",
            },
            "capacity": {
                "declared_count": declared_count,
                "count_scope": "reachable_captured_records",
                "native_capacity_status": "UNKNOWN",
                "count_note": (
                    "capture inventories only reachable emitted rows; native "
                    "table capacities and unreferenced rows are not established"
                ),
            },
            "byte_totals": domain_totals,
            "rows": rows,
        }

    # Declared inventory entries with no matching memory_layout domain.
    layout_keys = set(layout)
    for key in sorted(declared_counts):
        if key not in layout_keys:
            audit.warning(
                "capture_declared_count_without_domain",
                f"/source_field_inventory/record_counts/{key}",
                "declared record count names no memory_layout domain",
            )

    source_identity = {
        "space": "live_memory_slice",
        "record_count": totals["record_count"],
        "record_bytes_total": totals["record_bytes_total"],
        "within_record_overlap_bytes_total": totals[
            "within_record_overlap_bytes_total"
        ],
        "unique_bytes_covered": "UNKNOWN",
        "repeated_coverage_bytes": "UNKNOWN",
        "cross_record_dedupe_attempted": False,
        "reason": (
            "capture records name address expressions but no absolute address; "
            "physical allocation origin is UNKNOWN, so no cross-record union, "
            "dedupe or overlap claim is made"
        ),
        "semantic_completion_claimed": False,
    }
    extras = {
        "metadata_sections": metadata_sections,
        "host_domains": host_domains,
        "source_byte_identity": source_identity,
        "totals": totals,
    }
    return domains, extras


# ---------------------------------------------------------------------------
# Closure / reachability
# ---------------------------------------------------------------------------

def _resolve_closure(cli_document: Optional[Dict[str, Any]],
                     capture_document: Optional[Dict[str, Any]],
                     pe_document: Optional[Dict[str, Any]]
                     ) -> Tuple[Optional[Dict[str, Any]], str, str, Any, Any]:
    capture_embedded = None
    if isinstance(capture_document, dict):
        value = capture_document.get("source_reference_closure")
        if isinstance(value, dict):
            capture_embedded = value
    pe_embedded = None
    if isinstance(pe_document, dict):
        value = pe_document.get("source_reference_closure")
        if isinstance(value, dict):
            pe_embedded = value
    if cli_document is not None:
        if isinstance(cli_document.get("source_reference_closure"), dict):
            return (
                cli_document["source_reference_closure"],
                "cli",
                "/source_reference_closure",
                capture_embedded,
                pe_embedded,
            )
        return cli_document, "cli", "", capture_embedded, pe_embedded
    if pe_embedded is not None:
        return (
            pe_embedded,
            "pe_embedded",
            "/source_reference_closure",
            capture_embedded,
            pe_embedded,
        )
    if capture_embedded is not None:
        return (
            capture_embedded,
            "capture_embedded",
            "/source_reference_closure",
            capture_embedded,
            pe_embedded,
        )
    return None, "none", "", None, None


def _build_closure_section(closure: Optional[Dict[str, Any]], origin: str,
                           base: str, capture_embedded: Any,
                           pe_embedded: Any,
                           capture_document: Optional[Dict[str, Any]],
                           audit: Audit) -> Dict[str, Any]:
    if closure is None:
        return {
            "available": False,
            "origin": "none",
            "status": "UNKNOWN",
            "reason": (
                "no --closure input, no capture source_reference_closure and "
                "no PE source_reference_closure; roots, reachable id sets and "
                "domain closure are UNKNOWN"
            ),
            "capture_embedded_present": False,
            "pe_embedded_present": False,
            "reachable_id_sets": {"status": "UNKNOWN"},
            "capacity": {"status": "UNKNOWN"},
        }

    schema = closure.get("schema")
    edges_value = closure.get("edges")
    if not isinstance(edges_value, list):
        audit.warning(
            "closure_edges_missing", _ptr(base, "edges") if base else "/edges",
            "closure has no edges list",
        )
        edges_value = []
    edges = [
        (index, edge) for index, edge in enumerate(edges_value)
        if isinstance(edge, dict)
    ]

    resolution_counts: Dict[str, int] = {}
    for _, edge in edges:
        key = str(edge.get("resolution"))
        resolution_counts[key] = resolution_counts.get(key, 0) + 1
    actual_unresolved = [
        (index, edge) for index, edge in edges
        if edge.get("resolution") == "unresolved"
    ]
    actual_unresolved_counts: Dict[str, int] = {}
    for _, edge in actual_unresolved:
        key = str(edge.get("type_tag"))
        actual_unresolved_counts[key] = actual_unresolved_counts.get(key, 0) + 1

    # The exporter `resolution` stays legacy/exporter-scope. The PE parse adds
    # an independent `pe_source_resolution` per edge; tag 4 can remain
    # exporter-unresolved while the PE row was emitted, and tag 3/5/6 can fail
    # on the PE read while the exporter scope says capture_required. Never
    # collapse the two axes into one unresolved set.
    pe_edges = [
        (index, edge) for index, edge in edges
        if (
            isinstance(edge.get("pe_source_resolution"), str)
            and edge["pe_source_resolution"]
        )
    ]
    has_pe_axis = bool(pe_edges)
    pe_resolution_counts: Dict[str, int] = {}
    pe_unresolved: List[Tuple[int, Dict[str, Any]]] = []
    pe_unresolved_counts: Dict[str, int] = {}
    for index, edge in pe_edges:
        pe_resolution = edge["pe_source_resolution"]
        pe_resolution_counts[pe_resolution] = (
            pe_resolution_counts.get(pe_resolution, 0) + 1
        )
        if pe_resolution == "unresolved":
            pe_unresolved.append((index, edge))
            key = str(edge.get("type_tag"))
            pe_unresolved_counts[key] = pe_unresolved_counts.get(key, 0) + 1
    if has_pe_axis and len(pe_edges) != len(edges):
        audit.warning(
            "closure_pe_axis_partial",
            _ptr(base, "edges") if base else "/edges",
            f"{len(pe_edges)}/{len(edges)} edges carry pe_source_resolution; "
            f"the remaining edges are exporter-scope only",
        )
    pe_reasons: Dict[Tuple[Any, str], int] = {}
    for index, edge in pe_unresolved:
        reason = edge.get("pe_unresolved_reason")
        key = (edge.get("type_tag"), reason if isinstance(reason, str) else "")
        pe_reasons[key] = pe_reasons.get(key, 0) + 1
        if not isinstance(reason, str) or not reason:
            audit.warning(
                "closure_pe_unresolved_reason_absent",
                _ptr(_ptr(base, "edges"), index) if base
                else _ptr("/edges", index),
                "pe_source_resolution is unresolved but "
                "pe_unresolved_reason is absent",
            )
    pe_reason_rows = [
        {"type_tag": key[0], "reason": key[1], "count": count}
        for key, count in sorted(
            pe_reasons.items(),
            key=lambda item: (_sortable_id(item[0][0]), item[0][1]),
        )
    ]

    declared_pe_count = closure.get("unresolved_formation_edge_count")
    declared_pe_edges = closure.get("unresolved_formation_edges")
    if has_pe_axis:
        if _is_int(declared_pe_count) and declared_pe_count != len(pe_unresolved):
            audit.error(
                "closure_pe_unresolved_count_mismatch",
                _ptr(base, "unresolved_formation_edge_count")
                if base else "/unresolved_formation_edge_count",
                f"declared {declared_pe_count} != recomputed PE-unresolved "
                f"edges {len(pe_unresolved)}",
            )
        if isinstance(declared_pe_edges, list):
            pe_edge_fields = (
                "owner_formation_id",
                "slot_index",
                "type_tag",
                "type_name",
                "target_id",
                "pe_source_resolution",
                "pe_unresolved_reason",
            )

            def _pe_edge_signature(edge: Dict[str, Any]) -> str:
                return json.dumps(
                    {field: edge.get(field) for field in pe_edge_fields},
                    sort_keys=True,
                    ensure_ascii=False,
                    separators=(",", ":"),
                )

            declared_signatures: List[str] = []
            declared_shape_ok = True
            for index, edge in enumerate(declared_pe_edges):
                if not isinstance(edge, dict):
                    declared_shape_ok = False
                    audit.error(
                        "closure_pe_unresolved_edge_not_object",
                        _ptr(
                            _ptr(base, "unresolved_formation_edges"), index
                        ) if base else _ptr(
                            "/unresolved_formation_edges", index
                        ),
                        "declared PE unresolved edge must be an object",
                    )
                    continue
                declared_signatures.append(_pe_edge_signature(edge))
            recomputed_signatures = [
                _pe_edge_signature(edge) for _, edge in pe_unresolved
            ]
            content_ok = (
                declared_shape_ok
                and sorted(declared_signatures) == sorted(recomputed_signatures)
            )
            audit.observe("pe_unresolved_edges_content", content_ok)
            if not content_ok and declared_shape_ok:
                audit.error(
                    "closure_pe_unresolved_edges_mismatch",
                    _ptr(base, "unresolved_formation_edges")
                    if base else "/unresolved_formation_edges",
                    f"declared {len(declared_pe_edges)} unresolved formation "
                    f"edges do not match recomputed {len(pe_unresolved)} by "
                    f"content (owner/slot/type/target/PE resolution); "
                    f"same count alone is not accepted",
                )
        else:
            audit.warning(
                "closure_pe_unresolved_edges_absent",
                _ptr(base, "unresolved_formation_edges")
                if base else "/unresolved_formation_edges",
                "PE-source axis present but no unresolved_formation_edges list",
            )
    elif (
        isinstance(declared_pe_edges, list)
        or declared_pe_count is not None
    ):
        audit.warning(
            "closure_pe_axis_declared_without_edge_fields",
            _ptr(base, "unresolved_formation_edges")
            if base else "/unresolved_formation_edges",
            "closure declares PE unresolved formation edges but edges carry "
            "no pe_source_resolution",
        )

    declared_edge_count = closure.get("edge_count")
    if _is_int(declared_edge_count):
        if declared_edge_count != len(edges_value):
            audit.error(
                "closure_edge_count_mismatch",
                _ptr(base, "edge_count") if base else "/edge_count",
                f"declared edge_count {declared_edge_count} != "
                f"{len(edges_value)} edges",
            )
    else:
        audit.warning(
            "closure_edge_count_absent",
            _ptr(base, "edge_count") if base else "/edge_count",
            "closure has no edge_count",
        )

    declared_unresolved_scope: Optional[str] = None
    declared_unresolved = closure.get("unresolved_edges")
    if isinstance(declared_unresolved, list):
        declared_length = len(declared_unresolved)
        if declared_length == len(actual_unresolved):
            declared_unresolved_scope = "exporter_legacy"
        elif has_pe_axis and declared_length == len(pe_unresolved):
            declared_unresolved_scope = "pe_source"
        else:
            audit.error(
                "closure_unresolved_count_mismatch",
                _ptr(base, "unresolved_edges") if base else "/unresolved_edges",
                f"unresolved_edges has {declared_length} entries; it matches "
                f"neither exporter_legacy {len(actual_unresolved)} nor "
                f"pe_source {len(pe_unresolved)}",
            )
        if declared_unresolved_scope == "exporter_legacy":
            detail_source = [
                (index, edge) for index, edge in enumerate(declared_unresolved)
                if isinstance(edge, dict)
            ]
            detail_base = (
                _ptr(base, "unresolved_edges") if base else "/unresolved_edges"
            )
        else:
            detail_source = actual_unresolved
            detail_base = _ptr(base, "edges") if base else "/edges"
    else:
        audit.warning(
            "closure_unresolved_edges_absent",
            _ptr(base, "unresolved_edges") if base else "/unresolved_edges",
            "closure has no unresolved_edges list",
        )
        detail_source = actual_unresolved
        detail_base = _ptr(base, "edges") if base else "/edges"

    declared_counts_scope: Optional[str] = None
    declared_counts = closure.get("unresolved_counts_by_type_tag")
    if isinstance(declared_counts, dict):
        normalized = {
            str(key): value for key, value in declared_counts.items()
        }
        if normalized == actual_unresolved_counts:
            declared_counts_scope = "exporter_legacy"
        elif has_pe_axis and normalized == pe_unresolved_counts:
            declared_counts_scope = "pe_source"
        else:
            audit.error(
                "closure_unresolved_counts_mismatch",
                _ptr(base, "unresolved_counts_by_type_tag")
                if base else "/unresolved_counts_by_type_tag",
                f"declared {normalized} matches neither exporter_legacy "
                f"{actual_unresolved_counts} nor pe_source "
                f"{pe_unresolved_counts}",
            )
    else:
        audit.warning(
            "closure_unresolved_counts_absent",
            _ptr(base, "unresolved_counts_by_type_tag")
            if base else "/unresolved_counts_by_type_tag",
            "closure has no unresolved_counts_by_type_tag",
        )

    roots_value = closure.get("roots")
    roots = [
        value for value in roots_value if _is_int(value)
    ] if isinstance(roots_value, list) else []
    formation_ids_value = closure.get("formation_ids")
    formation_ids = [
        value for value in formation_ids_value if _is_int(value)
    ] if isinstance(formation_ids_value, list) else []
    formation_rows = closure.get("formation_rows")
    if _is_int(formation_rows):
        if isinstance(roots_value, list) and len(roots_value) != formation_rows:
            audit.error(
                "closure_root_count_mismatch",
                _ptr(base, "roots") if base else "/roots",
                f"{len(roots_value)} roots != formation_rows {formation_rows}",
            )
        if (
            isinstance(formation_ids_value, list)
            and len(formation_ids_value) != formation_rows
        ):
            audit.error(
                "closure_formation_id_count_mismatch",
                _ptr(base, "formation_ids") if base else "/formation_ids",
                f"{len(formation_ids_value)} formation ids != formation_rows "
                f"{formation_rows}",
            )

    declared_resolved = closure.get("resolved_formation_edges")
    actual_resolved = resolution_counts.get("formation_row_resolved", 0)
    if _is_int(declared_resolved) and declared_resolved != actual_resolved:
        audit.warning(
            "closure_resolved_formation_count_mismatch",
            _ptr(base, "resolved_formation_edges")
            if base else "/resolved_formation_edges",
            f"declared {declared_resolved} != recomputed {actual_resolved}",
        )
    declared_capture_required = closure.get("capture_required_edges")
    actual_capture_required = sum(
        count for key, count in resolution_counts.items()
        if key.startswith("capture_required")
    )
    if (
        _is_int(declared_capture_required)
        and declared_capture_required != actual_capture_required
    ):
        audit.warning(
            "closure_capture_required_count_mismatch",
            _ptr(base, "capture_required_edges")
            if base else "/capture_required_edges",
            f"declared {declared_capture_required} != recomputed "
            f"{actual_capture_required}",
        )

    unresolved_details: List[Dict[str, Any]] = []
    reasons: Dict[Tuple[Any, str], int] = {}
    for index, edge in detail_source:
        reason = edge.get("unresolved_reason")
        type_tag = edge.get("type_tag")
        key = (type_tag, reason if isinstance(reason, str) else "")
        reasons[key] = reasons.get(key, 0) + 1
        unresolved_details.append({
            "json_pointer": _ptr(detail_base, index),
            "owner_formation_id": edge.get("owner_formation_id"),
            "slot_index": edge.get("slot_index"),
            "type_tag": type_tag,
            "type_name": edge.get("type_name"),
            "target_id": edge.get("target_id"),
            "target_identity_domain": edge.get("target_identity_domain"),
            "unresolved_reason": reason,
            "capture_status": edge.get("capture_status"),
        })
    reason_rows = [
        {"type_tag": key[0], "reason": key[1], "count": count}
        for key, count in sorted(
            reasons.items(),
            key=lambda item: (_sortable_id(item[0][0]), item[0][1]),
        )
    ]

    pe_unresolved_details: List[Dict[str, Any]] = []
    for index, edge in pe_unresolved:
        pe_unresolved_details.append({
            "json_pointer": (
                _ptr(_ptr(base, "edges"), index) if base
                else _ptr("/edges", index)
            ),
            "owner_formation_id": edge.get("owner_formation_id"),
            "slot_index": edge.get("slot_index"),
            "type_tag": edge.get("type_tag"),
            "type_name": edge.get("type_name"),
            "target_id": edge.get("target_id"),
            "exporter_resolution": edge.get("resolution"),
            "pe_source_resolution": edge.get("pe_source_resolution"),
            "pe_unresolved_reason": edge.get("pe_unresolved_reason"),
            "pe_target_identity_domain": edge.get("pe_target_identity_domain"),
            "pe_note": edge.get("pe_note"),
        })

    extension_keys: Dict[str, Any] = {}
    for key in sorted(closure):
        if key in CLOSURE_CORE_KEYS:
            continue
        value = closure[key]
        entry: Dict[str, Any] = {
            "json_pointer": _ptr(base, key) if base else f"/{key}",
            "value_type": type(value).__name__,
        }
        if isinstance(value, (list, dict)):
            entry["count"] = len(value)
            entry["count_semantics"] = (
                "container elements; not a failure count"
            )
        extension_keys[key] = entry

    declared_id_sets: Dict[str, Any] = {}
    for key in sorted(closure):
        if not isinstance(closure[key], list):
            continue
        if key.endswith("_ids") or key.startswith("reachable_"):
            if key == "formation_ids":
                continue
            declared_id_sets[key] = {
                "count": len(closure[key]),
                "json_pointer": _ptr(base, key) if base else f"/{key}",
            }

    legacy_exporter_scope = {
        "scope": "exporter_legacy",
        "resolution_counts": {
            key: resolution_counts[key] for key in sorted(resolution_counts)
        },
        "count": len(actual_unresolved),
        "unresolved_count": len(actual_unresolved),
        "counts_by_type_tag": actual_unresolved_counts,
        "declared_unresolved_scope": declared_unresolved_scope,
        "declared_counts_scope": declared_counts_scope,
        "declared_counts_by_type_tag": (
            {str(key): value for key, value in declared_counts.items()}
            if isinstance(declared_counts, dict) else None
        ),
        "recomputed_counts_by_type_tag": actual_unresolved_counts,
        "reasons": reason_rows,
        "edges": unresolved_details,
        "declared_resolved_formation_edges": declared_resolved,
        "declared_capture_required_edges": declared_capture_required,
        "note": (
            "legacy/exporter scope only: exporter `resolution`, "
            "capture_required_edges and exporter unresolved_edges. It is not "
            "PE closure truth and is never merged into the PE-source axis."
        ),
    }
    pe_scope = {
        "available": has_pe_axis,
        "count": len(pe_unresolved),
        "counts_by_type_tag": pe_unresolved_counts,
        "reasons": pe_reason_rows,
        "edges": pe_unresolved_details,
        "declared_unresolved_formation_edge_count": declared_pe_count,
        "declared_unresolved_formation_edges_pointer": (
            _ptr(base, "unresolved_formation_edges") if base
            else "/unresolved_formation_edges"
        ),
        "declared_unresolved_formation_edges_count": (
            len(declared_pe_edges)
            if isinstance(declared_pe_edges, list) else None
        ),
        "note": (
            "PE-source axis from pe_source_resolution/pe_unresolved_reason. "
            "It is not merged with exporter_legacy `resolution`."
        ),
    }
    if has_pe_axis:
        selected_unresolved = pe_scope
        resolution_axis = "pe_source"
    else:
        selected_unresolved = legacy_exporter_scope
        resolution_axis = "exporter_legacy"

    def _extension_level(key: str, note: str,
                         failure_lists: bool = False) -> Dict[str, Any]:
        value = closure.get(key)
        entry: Dict[str, Any] = {
            "present": value is not None,
            "json_pointer": _ptr(base, key) if base else f"/{key}",
            "note": note,
        }
        if isinstance(value, dict):
            entry["container"] = "mapping"
            entry["domain_count"] = len(value)
            entry["container_element_count"] = len(value)
            entry["count_semantics"] = (
                "container elements (mapping domains); not a failure count"
            )
            if failure_lists:
                total = 0
                known = True
                for sub_value in value.values():
                    if isinstance(sub_value, list):
                        total += len(sub_value)
                    else:
                        known = False
                entry["failure_count"] = total if known else None
                entry["failure_count_status"] = (
                    "computed_from_list_lengths" if known else "UNKNOWN_SHAPE"
                )
            else:
                entry["failure_count"] = None
                entry["failure_count_status"] = "NOT_A_FAILURE_MAPPING"
        elif isinstance(value, list):
            entry["container"] = "list"
            entry["item_count"] = len(value)
            entry["container_element_count"] = len(value)
            entry["count_semantics"] = (
                "container elements; a failure count only when this key is a "
                "failure list"
            )
            entry["failure_count"] = (
                len(value) if failure_lists else None
            )
            entry["failure_count_status"] = (
                "list_length" if failure_lists else "NOT_A_FAILURE_MAPPING"
            )
        else:
            entry["container"] = "absent" if value is None else "other"
            entry["container_element_count"] = None
            entry["count_semantics"] = (
                "UNKNOWN (value is not a list or mapping)"
            )
            entry["failure_count"] = None
            entry["failure_count_status"] = (
                "ABSENT" if value is None else "UNKNOWN_SHAPE"
            )
        return entry

    unresolved_source_references = _extension_level(
        "unresolved_source_references",
        "source-reference-chain level; counted separately and never mixed "
        "into formation-edge unresolved counts",
    )
    read_failures = _extension_level(
        "read_failures",
        "PE read-failure level; failure_count sums list lengths across mapping "
        "domains and is never mixed into formation-edge unresolved counts",
        failure_lists=True,
    )
    source_chain_partial = {
        "status": "PARTIAL",
        "reason": (
            "the source inventory does not close every source reference; "
            "unresolved_source_references and read_failures are separate "
            "levels, and appearance_source/support_source carry additional "
            "unresolved_source_references and unresolved stages. PARTIAL does "
            "not mean formation edges are all closed or that formation "
            "unresolved is zero"
        ),
    }

    return {
        "available": True,
        "origin": origin,
        "schema": schema,
        "schema_recognized": schema == CLOSURE_SCHEMA,
        "source_title": closure.get("source_title") or "UNKNOWN",
        "status": closure.get("status"),
        "status_semantics": (
            "producer status is echoed; it does not establish reachability. "
            "`unresolved` below is the selected resolution axis; the other "
            "axis is retained under legacy_exporter_scope."
        ),
        "resolution_axis": resolution_axis,
        "root_policy": closure.get("root_policy"),
        "slot_dword_semantics": closure.get("slot_dword_semantics"),
        "capture_validation": closure.get("capture_validation"),
        "extension_schema": closure.get("extension_schema"),
        "extension_keys": extension_keys,
        "extension_note": (
            "additive producer detail surfaced by JSON pointer; never merged "
            "into edge counts, roots, unresolved sets or reachability"
        ),
        "source_chain": source_chain_partial,
        "extension_unresolved_source_references": unresolved_source_references,
        "extension_read_failures": read_failures,
        "formation_rows_declared": formation_rows,
        "roots": sorted(set(roots)),
        "formation_ids": sorted(set(formation_ids)),
        "parsed_id_semantics": (
            "normalized formation ids; they are not native capacities and not "
            "a complete reachable-set proof"
        ),
        "edge_totals": {
            "declared_edge_count": declared_edge_count,
            "actual_edge_count": len(edges_value),
            "note": (
                "neutral edge counts only; exporter resolution, "
                "capture_required_edges and resolved_formation_edges live in "
                "legacy_exporter_scope"
            ),
        },
        "pe_resolution_counts": pe_resolution_counts,
        "pe_unresolved": pe_scope,
        "legacy_exporter_scope": legacy_exporter_scope,
        "unresolved": selected_unresolved,
        "cycle_witnesses": (
            len(closure.get("cycle_witnesses"))
            if isinstance(closure.get("cycle_witnesses"), list) else None
        ),
        "cycle_witness_semantics": closure.get("cycle_witness_semantics"),
        "shared_sub_formation_references": (
            len(closure.get("shared_sub_formation_references"))
            if isinstance(closure.get("shared_sub_formation_references"), list)
            else None
        ),
        "dangling_formation_references": (
            len(closure.get("dangling_formation_references"))
            if isinstance(closure.get("dangling_formation_references"), list)
            else None
        ),
        "declared_id_sets": declared_id_sets,
        "reachable_id_sets": {
            "status": (
                "declared" if declared_id_sets else "UNKNOWN"
            ),
            "reason": (
                None if declared_id_sets else
                "this closure publishes roots/formation ids and aggregate "
                "counts only; no per-domain reachable id lists are present"
            ),
        },
        "capacity": {
            "status": "UNKNOWN",
            "reason": "closure enumerates references, not native table capacity",
        },
        "capture_embedded_present": capture_embedded is not None,
        "capture_embedded_schema": (
            capture_embedded.get("schema")
            if isinstance(capture_embedded, dict) else None
        ),
        "pe_embedded_present": pe_embedded is not None,
        "pe_embedded_schema": (
            pe_embedded.get("schema")
            if isinstance(pe_embedded, dict) else None
        ),
        "embedded_comparison": "NOT COMPARED",
        "source_title_from_capture": (
            capture_document.get("source_title")
            if isinstance(capture_document, dict) else None
        ),
    }


# ---------------------------------------------------------------------------
# Document assembly
# ---------------------------------------------------------------------------

CREW_VIEW_SOURCE_SCHEMA = "aio.crew-view-source-records/v1"
CREW_VIEW_TEAM_BASE_VA = 0x00B88890
CREW_VIEW_TEAM_STRIDE = 0x54
CREW_VIEW_OFFSET = 0x04
CREW_VIEW_FIELD_BYTES = 0x50
CREW_VIEW_SLOT_ARRAY_OFFSET = 0x18
CREW_VIEW_SLOT_STRIDE = 0x08
CREW_DEFINITION_SLICE_BASE_VA = 0x00C41D14
CREW_DEFINITION_SLICE_STRIDE = 0x18
CREW_DEFINITION_ROLE_OFFSET = 0x04


def _crew_view_section(document: Dict[str, Any],
                       audit: Audit) -> Optional[Dict[str, Any]]:
    """Audits the crew view that the personnel_team family carries.

    The crew template is the ``+0x04`` window of a ``personnel_team`` row, not a
    second family. This section therefore proves the cross-view closure from
    the document itself: every crew view the source metadata publishes must have
    an emitted team record with the same bytes, every slot's crew-definition
    slice must be emitted with the same role key, and every referenced role row
    must be emitted. It never claims host conversion or capacity.
    """
    view = document.get("crew_view_source")
    if view is None:
        return None
    if not isinstance(view, dict):
        audit.error("crew_view_source_not_object", "/crew_view_source",
                    "crew_view_source must be an object")
        return {"available": False, "reason": "invalid crew_view_source"}
    metadata = view.get("metadata")
    if not isinstance(metadata, dict) or metadata.get(
            "schema") != CREW_VIEW_SOURCE_SCHEMA:
        audit.error(
            "crew_view_metadata_schema", "/crew_view_source/metadata",
            f"crew view metadata must declare {CREW_VIEW_SOURCE_SCHEMA!r}")
        return {"available": False, "reason": "crew view metadata schema mismatch"}

    by_family: Dict[str, Dict[int, Dict[str, Any]]] = {}
    for index, record in enumerate(document.get("records") or []):
        if not isinstance(record, dict):
            continue
        family = record.get("entity_type")
        source_index = record.get("source_index")
        if not isinstance(family, str) or type(source_index) is not int:
            continue
        by_family.setdefault(family, {}).setdefault(source_index, record)
    team_rows = by_family.get("personnel_team") or {}
    template_rows = by_family.get("personnel_soldier_template") or {}
    role_rows = by_family.get("crew_role_definition") or {}

    templates = view.get("crew_templates") or []
    if not isinstance(templates, list):
        audit.error("crew_view_templates_not_list",
                    "/crew_view_source/crew_templates",
                    "crew_templates must be a list")
        templates = []

    unresolved = list(view.get("unresolved_template_ids") or [])
    views_resolved = 0
    slot_edges = 0
    slot_edges_resolved = 0
    role_edges_resolved = 0
    role_edges_unresolved = 0
    for position, template in enumerate(templates):
        path = _ptr("/crew_view_source/crew_templates", position)
        template_id = template.get("source_crew_template_id")
        if type(template_id) is not int:
            audit.error("crew_view_template_id_invalid", _ptr(path, "source_crew_template_id"),
                        "crew template id must be an integer")
            continue
        team = team_rows.get(template_id)
        expected_va = CREW_VIEW_TEAM_BASE_VA + template_id * CREW_VIEW_TEAM_STRIDE
        if team is None:
            audit.error(
                "crew_view_team_row_missing", _ptr(path, "source_crew_template_id"),
                f"no personnel_team row {template_id} is emitted for the crew view")
            continue
        team_raw = _hex_bytes(team.get("raw_bytes"))
        if team_raw is None or len(team_raw) != CREW_VIEW_TEAM_STRIDE:
            audit.error("crew_view_team_row_bytes", _ptr(path, "source_crew_template_id"),
                        f"personnel_team[{template_id}] raw_bytes is not a "
                        f"0x{CREW_VIEW_TEAM_STRIDE:X}-byte payload")
            continue
        if _hex_int(team.get("raw_va")) != expected_va:
            audit.error(
                "crew_view_team_row_va", _ptr(path, "source_crew_template_id"),
                f"personnel_team[{template_id}] raw_va does not match "
                f"0x{expected_va:08X}")
            continue
        declared_view = template.get("crew_view_raw_hex")
        actual_view = team_raw[CREW_VIEW_OFFSET:
                               CREW_VIEW_OFFSET + CREW_VIEW_FIELD_BYTES]
        if not isinstance(declared_view, str) or _hex_bytes(declared_view) != actual_view:
            audit.error(
                "crew_view_bytes_mismatch", _ptr(path, "crew_view_raw_hex"),
                f"crew view {template_id} bytes disagree with the emitted team row")
            continue
        views_resolved += 1
        for slot_position, slot in enumerate(template.get("slots") or []):
            slot_edges += 1
            slot_index = slot.get("slot_index")
            crew_row = slot.get("crew_definition_row")
            offset = (CREW_VIEW_SLOT_ARRAY_OFFSET
                      + (slot_index if isinstance(slot_index, int) else 0)
                      * CREW_VIEW_SLOT_STRIDE)
            if isinstance(slot_index, int) and offset + 8 <= len(actual_view):
                pair = struct.unpack_from("<2I", actual_view, offset)
                if pair != (crew_row, slot.get("seat_value")):
                    audit.error(
                        "crew_view_slot_mismatch",
                        _ptr(path, "slots"),
                        f"crew view {template_id} slot {slot_index} disagrees with "
                        "the emitted team row")
            edge_resolution = next(
                (edge.get("resolution")
                 for edge in template.get("crew_definition_edges") or []
                 if edge.get("slot_index") == slot_index), None)
            template_row = template_rows.get(crew_row)
            if template_row is None:
                message = (
                    f"crew view {template_id} slot {slot_index} references "
                    f"personnel_soldier_template {crew_row}, which is not emitted")
                if edge_resolution == "emitted_source_record":
                    audit.error("crew_definition_row_missing",
                                _ptr(path, "slots"), message)
                else:
                    audit.warning("crew_definition_row_unresolved",
                                  _ptr(path, "slots"), message)
                continue
            slice_raw = _hex_bytes(template_row.get("raw_bytes"))
            expected_slice_va = (CREW_DEFINITION_SLICE_BASE_VA
                                 + crew_row * CREW_DEFINITION_SLICE_STRIDE)
            if (slice_raw is None or len(slice_raw) < CREW_DEFINITION_SLICE_STRIDE
                    or _hex_int(template_row.get("raw_va")) != expected_slice_va):
                audit.error(
                    "crew_definition_slice_geometry",
                    _ptr(path, "slots"),
                    f"personnel_soldier_template {crew_row} does not carry the "
                    f"expected 0x{CREW_DEFINITION_SLICE_STRIDE:X} slice at "
                    f"0x{expected_slice_va:08X}")
                continue
            slot_edges_resolved += 1
            role_index = struct.unpack_from(
                "<I", slice_raw, CREW_DEFINITION_ROLE_OFFSET)[0]
            if role_index not in role_rows:
                role_edges_unresolved += 1
                audit.warning(
                    "crew_role_row_unresolved",
                    _ptr(path, "slots"),
                    f"crew-definition slice {crew_row} references role "
                    f"{role_index}, which is not emitted (the source metadata "
                    "records the role-table read status)")
            else:
                role_edges_resolved += 1

    return {
        "available": True,
        "schema": metadata.get("schema"),
        "entity_family": "personnel_team",
        "view_geometry": metadata.get("crew_view"),
        "crew_definition_slice": metadata.get("crew_definition_slice"),
        "referenced_template_count": len(metadata.get("reference_index", {})
                                         .get("crew_view", {})
                                         .get("referenced_indices") or []),
        "published_crew_view_count": len(templates),
        "crew_view_rows_resolved": views_resolved,
        "crew_view_rows_unresolved": len(unresolved),
        "unresolved_template_ids": sorted(unresolved),
        "slot_edge_count": slot_edges,
        "slot_edges_resolved": slot_edges_resolved,
        "role_edges_resolved": role_edges_resolved,
        "role_edges_unresolved": role_edges_unresolved,
        "note": (
            "the crew view is the +0x04 consumer window of the emitted "
            "personnel_team rows; its +0x50 is the next team row's +0x00 and is "
            "not modelled. No host mapping, capacity or runtime claim"),
    }


def build_document(source_fields_path: Path, capture_path: Optional[Path],
                   closure_path: Optional[Path]) -> Dict[str, Any]:
    audit = Audit()

    pe_document = _load_json(source_fields_path, "source-fields")
    if pe_document.get("schema") != SOURCE_FIELDS_SCHEMA:
        raise InputError(
            f"source-fields schema must be {SOURCE_FIELDS_SCHEMA!r}, got "
            f"{pe_document.get('schema')!r}"
        )
    records = pe_document.get("records")
    if not isinstance(records, list):
        raise InputError("source-fields records must be a list")
    layouts_value = pe_document.get("row_layouts")
    if not isinstance(layouts_value, dict):
        audit.warning(
            "pe_row_layouts_missing", "/row_layouts",
            "row_layouts is absent; PE rows carry no declared layout",
        )
        layouts_value = {}

    pe_context = _pe_context(pe_document, audit)
    pe_domains, intervals = _build_pe_domains(
        pe_document, layouts_value, pe_context, audit
    )
    pe_identity = _build_pe_byte_identity(
        intervals, layouts_value, pe_context, audit
    )
    crew_view = _crew_view_section(pe_document, audit)

    capture_document: Optional[Dict[str, Any]] = None
    capture_domains: Dict[str, Any] = {}
    capture_extras: Optional[Dict[str, Any]] = None
    if capture_path is not None:
        capture_document = _load_json(capture_path, "capture")
        capture_domains, capture_extras = _build_capture_domains(
            capture_document, audit
        )

    closure_cli: Optional[Dict[str, Any]] = None
    if closure_path is not None:
        closure_cli = _load_json(closure_path, "closure")
    closure_value, closure_origin, closure_base, capture_embedded, pe_embedded = (
        _resolve_closure(closure_cli, capture_document, pe_document)
    )
    closure_sections: Dict[str, Dict[str, Any]] = {}
    if closure_cli is not None:
        closure_sections["cli"] = _build_closure_section(
            closure_value, "cli", closure_base,
            capture_embedded, pe_embedded,
            capture_document, audit,
        )
    if pe_embedded is not None:
        closure_sections["pe_embedded"] = _build_closure_section(
            pe_embedded, "pe_embedded", "/source_reference_closure",
            capture_embedded, pe_embedded,
            capture_document, audit,
        )
    if capture_embedded is not None:
        closure_sections["capture_embedded"] = _build_closure_section(
            capture_embedded, "capture_embedded", "/source_reference_closure",
            capture_embedded, pe_embedded,
            capture_document, audit,
        )
    if not closure_sections:
        closure_sections["none"] = _build_closure_section(
            None, "none", "", capture_embedded, pe_embedded,
            capture_document, audit,
        )
    primary_origin = (
        closure_origin if closure_origin in closure_sections
        else sorted(closure_sections)[0]
    )
    primary_closure = closure_sections[primary_origin]
    for origin, section in closure_sections.items():
        if origin == "none":
            continue
        if origin == primary_origin:
            section["selection_role"] = "primary"
            continue
        section["selection_role"] = "unused_embedded"
        section["unused_reason"] = (
            "another closure has precedence for `primary`; this closure is "
            "retained separately and its counts are not applied to the "
            "selected source"
        )
    unused_embedded_closures = [
        {
            "origin": origin,
            "schema": section.get("schema"),
            "edge_count": (
                section.get("edge_totals", {}).get("actual_edge_count")
            ),
            "reason": section.get("unused_reason"),
        }
        for origin, section in closure_sections.items()
        if origin != "none" and origin != primary_origin
    ]
    closure_section = {
        "available": primary_closure.get("available", False),
        "primary_origin": primary_origin,
        "provenance": {
            "origins_present": sorted(
                origin for origin in closure_sections if origin != "none"
            ),
            "cli_provided": closure_cli is not None,
            "capture_embedded_present": capture_embedded is not None,
            "pe_embedded_present": pe_embedded is not None,
            "selection_policy": (
                "the `primary` section follows CLI > pe_embedded > "
                "capture_embedded; every present closure is also reported "
                "separately in `sections` and is never merged"
            ),
            "embedded_comparison": {
                "status": "not_compared",
                "reason": (
                    "PE-source and capture closures describe different "
                    "source/stage domains; no equality is asserted"
                ),
            },
        },
        "unused_embedded_closures": unused_embedded_closures,
        "sections": closure_sections,
        "cli": closure_sections.get("cli"),
        "pe": closure_sections.get("pe_embedded"),
        "capture": closure_sections.get("capture_embedded"),
        "primary": primary_closure,
    }

    domains: Dict[str, Any] = {}
    domains.update(pe_domains)
    domains.update(capture_domains)
    domains = {key: domains[key] for key in sorted(domains)}

    pe_records = len(records)
    capture_records = (
        capture_extras["totals"]["record_count"] if capture_extras else 0
    )
    if audit.errors:
        audit_status = "issues"
    elif pe_records == 0 and capture_records == 0:
        audit_status = "empty"
    else:
        audit_status = "clean"

    summary = {
        "domain_count": len(domains),
        "pe_record_count": pe_records,
        "pe_domain_count": len(pe_domains),
        "pe_entity_type_count": len(pe_domains),
        "pe_record_bytes_total": pe_identity["record_bytes_total"],
        "pe_unique_bytes_covered": pe_identity["unique_bytes_covered"],
        "pe_repeated_coverage_bytes": pe_identity["repeated_coverage_bytes"],
        "pe_decoded_bytes_total": sum(
            domain["byte_totals"]["decoded_bytes_total"]
            for domain in pe_domains.values()
        ),
        "pe_unknown_bytes_total": sum(
            domain["byte_totals"]["unknown_bytes_total"]
            for domain in pe_domains.values()
        ),
        "pe_within_record_overlap_bytes_total": sum(
            domain["byte_totals"]["within_record_overlap_bytes_total"]
            for domain in pe_domains.values()
        ),
        "pe_records_fully_covered": sum(
            domain["byte_totals"]["fully_covered_records"]
            for domain in pe_domains.values()
        ),
        "capture_present": capture_extras is not None,
        "capture_record_count": capture_records,
        "capture_domain_count": len(capture_domains),
        "capture_record_bytes_total": (
            capture_extras["totals"]["record_bytes_total"]
            if capture_extras else 0
        ),
        "capture_decoded_bytes_total": (
            capture_extras["totals"]["decoded_bytes_total"]
            if capture_extras else 0
        ),
        "capture_unknown_bytes_total": (
            capture_extras["totals"]["unknown_bytes_total"]
            if capture_extras else 0
        ),
        "capture_within_record_overlap_bytes_total": (
            capture_extras["totals"]["within_record_overlap_bytes_total"]
            if capture_extras else 0
        ),
        "capture_host_domain_count": (
            len(capture_extras["host_domains"]) if capture_extras else 0
        ),
        "closure_available": closure_section["available"],
        "closure_primary_origin": closure_section["primary_origin"],
        "closure_origins": closure_section["provenance"]["origins_present"],
        "closure_unresolved_reference_counts": {
            origin: {
                "exporter_legacy": (
                    section.get("legacy_exporter_scope", {}).get(
                        "unresolved_count"
                    )
                    if section.get("available") else None
                ),
                "pe_source": (
                    section.get("pe_unresolved", {}).get("count")
                    if section.get("pe_unresolved", {}).get("available")
                    else None
                ),
            }
            for origin, section in closure_section["sections"].items()
            if origin != "none"
        },
        "closure_unresolved_reference_count": (
            primary_closure.get("pe_unresolved", {}).get("count")
            if primary_closure.get("pe_unresolved", {}).get("available")
            else primary_closure.get("unresolved", {}).get("count", 0)
        ) if primary_closure.get("available") else 0,
        "closure_unresolved_reference_axis": (
            "pe_source"
            if primary_closure.get("pe_unresolved", {}).get("available")
            else "exporter_legacy"
        ),
        "closure_summary_scope": {
            "origin": closure_section["primary_origin"],
            "resolution_axis": primary_closure.get(
                "resolution_axis", "UNKNOWN"
            ),
            "note": (
                "these closure counts belong only to the selected closure "
                "origin/resolution_axis; every other closure is reported under "
                "closure.sections with its own axis"
            ),
        },
        "crew_view_available": crew_view is not None,
        "crew_view_published": (
            crew_view.get("published_crew_view_count") if crew_view else 0),
        "crew_view_rows_resolved": (
            crew_view.get("crew_view_rows_resolved") if crew_view else 0),
        "crew_view_rows_unresolved": (
            crew_view.get("crew_view_rows_unresolved") if crew_view else 0),
        "crew_view_slot_edges": (
            crew_view.get("slot_edge_count") if crew_view else 0),
        "crew_view_slot_edges_resolved": (
            crew_view.get("slot_edges_resolved") if crew_view else 0),
        "audit_error_count": len(audit.errors),
        "audit_warning_count": len(audit.warnings),
    }

    inputs: Dict[str, Any] = {
        "source_fields": {
            **_input_meta(source_fields_path),
            "role": "source_fields",
            "schema": pe_document.get("schema"),
            "source_title": pe_document.get("source_title") or "UNKNOWN",
            "source_version": pe_document.get("source_version") or "UNKNOWN",
            "producer": {
                "extractor": pe_document.get("extractor"),
                "generated_at": pe_document.get("generated_at"),
            },
            "field_semantics_scope": pe_document.get("field_semantics_scope"),
            "record_count": pe_records,
            "entity_types": sorted(pe_domains.keys()),
            "row_layout_count": len(layouts_value),
            "source_binary": pe_document.get("source_binary"),
            "source_text_section_count": (
                len(pe_document.get("source_text_sections"))
                if isinstance(pe_document.get("source_text_sections"), list)
                else 0
            ),
        },
        "capture": None,
        "closure": {
            "provided": closure_path is not None,
            "origin": closure_origin,
            "path": str(closure_path) if closure_path is not None else None,
            "embedded_present": (
                capture_embedded is not None or pe_embedded is not None
            ),
            "capture_embedded_present": capture_embedded is not None,
            "pe_embedded_present": pe_embedded is not None,
        },
    }
    if capture_path is not None and capture_document is not None:
        inventory = capture_document.get("source_field_inventory")
        inputs["capture"] = {
            **_input_meta(capture_path),
            "role": "capture",
            "schema": capture_document.get("schema"),
            "source_title": capture_document.get("source_title") or "UNKNOWN",
            "source_version": capture_document.get("source_version") or "UNKNOWN",
            "source_field_inventory": inventory,
            "declared_scope": capture_document.get("scope"),
            "memory_layout_domain_count": len(
                capture_document.get("memory_layout") or {}
            ),
            "record_count": capture_records,
        }

    document: Dict[str, Any] = {
        "schema": REPORT_SCHEMA,
        "generated_at": datetime.datetime.now(
            datetime.timezone.utc
        ).isoformat(),
        "tool": {
            "name": "build_source_coverage_report.py",
            "version": "1.0.0",
            "role": "parse-side coverage audit (no schema/db validation)",
        },
        "inputs": inputs,
        "policy": {
            "sources_namespaced": True,
            "cross_source_merge_performed": False,
            "cross_source_numeric_id_equality_asserted": False,
            "cross_source_numeric_id_analysis": "NOT PERFORMED",
            "byte_axes": {
                "decoded_bytes": (
                    "union of byte positions covered by decoded_fields, "
                    "recomputed with parser_cmbs._build_field_accounting"
                ),
                "unknown_bytes": (
                    "record_bytes - decoded_bytes; unknown_spans never assign "
                    "semantics to these bytes"
                ),
                "field_width_bytes_sum": (
                    "sum of decoded field widths; exceeds decoded_bytes by the "
                    "duplicate coverage when fields overlap"
                ),
                "within_record_overlap_bytes": (
                    "weighted duplicate bytes inside one record: sum over byte "
                    "positions of (covering field count - 1) = canonical "
                    "overlap_bytes"
                ),
                "unique_overlap_footprint_bytes": (
                    "byte positions covered by more than one decoded field, "
                    "counted once; not comparable to the weighted duplicate "
                    "byte count"
                ),
                "record_bytes_total": (
                    "sum of record raw sizes as listed; not a source-unique "
                    "byte count"
                ),
                "source_unique_bytes": (
                    "union of record raw ranges in the same address space; byte "
                    "presence only, never a semantic-completion claim"
                ),
            },
            "semantic_decoding_vs_byte_coverage": (
                "A decoded field graded UNKNOWN still occupies decoded bytes and "
                "is NOT counted in unknown_spans. Byte coverage and semantic "
                "evidence are independent axes and are reported separately."
            ),
            "geometry": (
                "PE rows report file/VA geometry from the declared source_binary "
                "and row_layouts, using base_va + source_index * stride; "
                "source_index_base is first valid/emitted index metadata and "
                "does not move the table origin. capture rows are live memory "
                "slices with no absolute address, so their "
                "physical_allocation_origin and record_extent_status stay exactly "
                "as claimed (UNKNOWN included)."
            ),
            "reachability": (
                "Parsed ids and emitted rows are not reachability or capacity "
                "claims. Roots/reachable sets come only from an explicit closure "
                "input or a closure embedded in an actual input document; "
                "otherwise they are UNKNOWN."
            ),
            "not_attempted": (
                "Host captures and metadata-only capture sections are listed as "
                "not_attempted; their bytes and ids are not interpreted."
            ),
        },
        "audit": audit.as_document(audit_status),
        "domains": domains,
        "source_byte_identity": {
            "pe": pe_identity,
            "capture": (
                capture_extras["source_byte_identity"] if capture_extras else None
            ),
        },
        "capture_metadata": {
            "metadata_sections": (
                capture_extras["metadata_sections"] if capture_extras else []
            ),
            "host_domains": (
                capture_extras["host_domains"] if capture_extras else []
            ),
        },
        "closure": closure_section,
        "crew_view": crew_view,
        "cross_source": {
            "namespaced_domains": sorted(domains.keys()),
            "merge_performed": False,
            "numeric_id_equality_asserted": False,
            "note": (
                "PE source fields and capture memory slices are different "
                "producers/stages and address spaces; equal-looking numeric ids "
                "are not merged, intersected or equated."
            ),
            "byte_space_comparison": (
                "NOT COMPARABLE: PE offsets index one file; capture records are "
                "live memory slices with UNKNOWN absolute origin"
            ),
        },
        "summary": summary,
    }
    return document


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Build a machine-readable cross-source coverage/unknown-interval "
            "report from canonical source-field evidence. Inputs are read-only."
        )
    )
    parser.add_argument(
        "--source-fields", type=Path, required=True,
        help="canonical cmx2-aio-source-fields/v1 PE artifact",
    )
    parser.add_argument(
        "--capture", type=Path, default=None,
        help="optional capture artifact carrying memory_layout source_fields",
    )
    parser.add_argument(
        "--closure", type=Path, default=None,
        help="optional explicit reference-closure JSON (existing closure schema)",
    )
    parser.add_argument(
        "--output", type=Path, required=True,
        help="report output path; overwriting an input is refused",
    )
    args = parser.parse_args(argv)

    inputs = [
        ("--source-fields", args.source_fields),
        ("--capture", args.capture),
        ("--closure", args.closure),
    ]
    try:
        _guard_output(args.output, inputs)
        document = build_document(
            args.source_fields, args.capture, args.closure
        )
    except InputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    _atomic_write(args.output, document)
    print(json.dumps({
        "output": str(args.output),
        "status": document["audit"]["status"],
        "audit_error_count": document["summary"]["audit_error_count"],
        "audit_warning_count": document["summary"]["audit_warning_count"],
        "domain_count": document["summary"]["domain_count"],
        "pe_record_count": document["summary"]["pe_record_count"],
        "pe_record_bytes_total": document["summary"]["pe_record_bytes_total"],
        "pe_unique_bytes_covered": document["summary"]["pe_unique_bytes_covered"],
        "pe_repeated_coverage_bytes": document["summary"][
            "pe_repeated_coverage_bytes"
        ],
        "capture_record_count": document["summary"]["capture_record_count"],
        "capture_record_bytes_total": document["summary"][
            "capture_record_bytes_total"
        ],
        "closure_available": document["summary"]["closure_available"],
        "closure_primary_origin": document["summary"][
            "closure_primary_origin"
        ],
        "closure_unresolved_reference_axis": document["summary"][
            "closure_unresolved_reference_axis"
        ],
        "closure_unresolved_reference_count": document["summary"][
            "closure_unresolved_reference_count"
        ],
    }, ensure_ascii=False))
    return 3 if document["audit"]["error_count"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
