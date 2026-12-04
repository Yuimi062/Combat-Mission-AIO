#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Loader-facing vehicle-row admission shared by the pack and its closure.

The pack producer and the pre-pack root closure must agree on exactly one rule
for "can this source vehicle ship a loader row": the same finished
``<source_title>_<id>_row.json`` plus ``.bin`` pair, the same byte/token/stride
checks, and the same blocker wording.  This module owns that rule; it reads no
pack state and applies no pool/purchase policy.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

AIO_LOADER_VEHICLE_SLOT_BAND = (6000, 6999)
AIO_LOADER_VEHICLE_ROW_SCHEMA = "aio.loader-vehicle-rows.v1"
AIO_VEHICLE_ROW_BIN_SIZE = 0x24F8
# The CMBS 0x26A8 source row this converter reads. It is a property of the
# converter's own layout pair, not of the loader band.
AIO_VEHICLE_SOURCE_ROW_SIZE = 0x26A8
AIO_VEHICLE_PERSISTENT_TOKEN_OFFSET = 0x4
# row +0x2482: the 48-byte model/collision asset token window written by
# FUN_00735200; FUN_00766D30 reads it and appends ".mdr" to build the LOD name.
AIO_VEHICLE_ROW_MODEL_TOKEN_OFFSET = 0x2482
AIO_VEHICLE_ROW_MODEL_TOKEN_BYTES = 0x30
AIO_MAX_SIGNED_VEHICLE_TOKEN = 0x7FFF
AIO_HOST_TEMPLATE_VEHICLE_RANGE = (1, 179)
AIO_ROW_VERIFICATION_TIERS = (
    "VERIFIED_CROSS_TITLE_ROW_CONSUMER_CLOSED",
    "UNVERIFIED_CROSS_TITLE_CANDIDATE",
)
POOL_REFERENCE_RELATIVE = Path("reference") / "cmbs_pool_reference.json"


def _load_json(path: Path) -> Any:
    with open(path, "r", encoding="utf-8") as stream:
        return json.load(stream)


def resolve_pool_reference_path(db_dir: Path, explicit: Optional[Path] = None) -> Path:
    path = Path(explicit) if explicit is not None else Path(db_dir) / POOL_REFERENCE_RELATIVE
    if not path.is_file():
        raise FileNotFoundError(
            "CMBS pool remap needs the canonical pool reference catalog (display labels and "
            f"retained host-equivalent semantic claims); looked for: {path}. Pass --pool-reference "
            "<path> or place it at <db-dir>/reference/cmbs_pool_reference.json. Deployed mods/ and "
            ".tmp fixture copies are not read, and host mappings are never guessed.")
    return path


def _row_inventory_source_ammo_ids(row_data: Dict[str, Any]) -> List[int]:
    """Source ammo ids the row's inventory actually references (0 = empty slot)."""
    ids: List[int] = []
    for field in row_data.get("fields") or []:
        if not isinstance(field, dict):
            continue
        name = field.get("name")
        if (field.get("family") != "inventory" or not isinstance(name, str)
                or not name.endswith(".ammo_id")):
            continue
        value = field.get("source_value")
        if isinstance(value, bool) or not isinstance(value, int):
            continue
        if value > 0:
            ids.append(value)
    return ids


def _format_vehicle_row_blockers(row_data: Dict[str, Any]) -> str:
    """Render the producer's blocking entries as one reviewable line."""
    entries = row_data.get("blocking")
    parts: List[str] = []
    if isinstance(entries, list):
        for entry in entries:
            if not isinstance(entry, dict):
                parts.append(str(entry))
                continue
            detail = str(entry.get("reason") or "blocking")
            if entry.get("count") is not None:
                detail += f" x{entry['count']}"
            offsets = entry.get("offsets")
            if isinstance(offsets, list) and offsets:
                shown = [str(offset) for offset in offsets[:6]]
                if len(offsets) > len(shown):
                    shown.append(f"+{len(offsets) - len(shown)} more")
                detail += " (" + ", ".join(shown) + ")"
            parts.append(detail)
    reasons = row_data.get("blocking_reasons")
    if isinstance(reasons, list) and reasons and not parts:
        parts = [str(reason) for reason in reasons]
    return "; ".join(parts) if parts else "the producer reports unresolved fields"


def _row_model_token(binary: bytes) -> Optional[str]:
    """Return the NUL-terminated model token the row carries at +0x2482."""
    window = binary[AIO_VEHICLE_ROW_MODEL_TOKEN_OFFSET:
                    AIO_VEHICLE_ROW_MODEL_TOKEN_OFFSET + AIO_VEHICLE_ROW_MODEL_TOKEN_BYTES]
    end = window.find(b"\x00")
    if end <= 0:
        return None
    return window[:end].decode("ascii", "replace")






def build_loader_vehicle_rows(aio_root: Path, title_upper: str, *,
                              slot_band: Tuple[int, int],
                              rows_dir: Optional[Path] = None,
                              normalized_catalog_shipped: bool = False,
                              source_rows_by_id: Optional[Dict[int, bytes]] = None) -> Dict[str, Any]:
    """Build loader-shaped vehicle rows from the finished 0x24F8 row producer.

    Each row is one ``<source_title>_<id>_row.json`` plus the ``.bin`` it names.
    The binary is copied byte-for-byte: the loader rewrites byte +0x00 to its own
    merged-table row at install time, so a packed row never carries an
    install-time index and the pack never pre-rewrites it.  Nothing is repaired
    or inferred here: a row the producer does not mark runnable, an absent or
    short binary, a digest disagreement, a duplicate identity or token, or a
    token that disagrees with the row bytes becomes a blocker for that source
    vehicle instead of a substitute row.

    Rows stay candidates: the producer has no consumer-closed verifier contract,
    so no row is labelled verified.

    ``source_rows_by_id`` supplies the stage-1 effective bytes this pack ships for
    the admitted source ids. Those records remain provenance; unknown source bytes
    are diagnostic, not a reason to discard the host-layout candidate.
    """
    if rows_dir is None:
        raise ValueError(
            "a declared runtime subset requires the finished vehicle row directory "
            "(--vehicle-rows-dir)")
    rows_dir = Path(rows_dir)
    if not rows_dir.is_dir():
        raise ValueError(f"vehicle row directory does not exist: {rows_dir}")
    row_files = sorted(rows_dir.glob("*_row.json"))
    if not row_files:
        raise ValueError(f"vehicle row directory holds no *_row.json: {rows_dir}")
    index_path = rows_dir / "rows_index.json"
    index = _load_json(index_path)
    producer_inputs = index.get("producer_inputs")
    converter_path = Path(__file__).with_name("vehicle_row_crosswalk.py").resolve()
    if not isinstance(producer_inputs, dict) or str(converter_path) not in producer_inputs:
        raise ValueError(f"{index_path}: regenerate vehicle rows with the current converter")
    for input_name, expected_digest in producer_inputs.items():
        input_path = Path(input_name)
        if (not input_path.is_file()
                or hashlib.sha256(input_path.read_bytes()).hexdigest() != expected_digest):
            raise ValueError(f"{index_path}: stale vehicle export; changed input {input_path}; "
                             "regenerate rows before packing")
    indexed_ids = {entry["source_vehicle_id"] for entry in index["rows"]}

    rows: Dict[int, Dict[str, Any]] = {}
    blockers: Dict[int, Dict[str, Any]] = {}
    tokens: Dict[int, int] = {}
    inventory_ammo: Dict[int, List[int]] = {}

    def block(source_vehicle_id: int, code: str, reason: str) -> None:
        blockers[source_vehicle_id] = {
            "code": code, "source_vehicle_id": source_vehicle_id, "reason": reason}

    for row_file in row_files:
        row_data = _load_json(row_file)
        if not isinstance(row_data, dict):
            raise ValueError(f"vehicle row document is not an object: {row_file}")
        source_vehicle_id = row_data.get("source_vehicle_id")
        if isinstance(source_vehicle_id, bool) or not isinstance(source_vehicle_id, int):
            raise ValueError(
                f"vehicle row document has no integer source_vehicle_id: {row_file}")
        if source_vehicle_id in rows or source_vehicle_id in blockers:
            block(source_vehicle_id, "VEHICLE_ROW_IDENTITY_DUPLICATE",
                  f"a second row document claims source vehicle {source_vehicle_id}: "
                  f"{row_file.name}")
            continue
        if source_vehicle_id not in indexed_ids:
            raise ValueError(f"{row_file}: residual row outside this generation's rows_index")
        row_title = row_data.get("source_title")
        if not isinstance(row_title, str) or row_title.strip().upper() != title_upper:
            block(source_vehicle_id, "VEHICLE_ROW_SOURCE_TITLE_MISMATCH",
                  f"{row_file.name} declares source_title {row_title!r}, not {title_upper!r}")
            continue
        row_blockers = list(row_data.get("blocking_reasons") or [])
        if row_data.get("blocking") and not row_blockers:
            row_blockers = ["blocking"]
        if row_blockers:
            block(source_vehicle_id, "VEHICLE_ROW_HAS_BLOCKERS",
                  f"{row_file.name} still reports unresolved fields: "
                  + ", ".join(sorted(set(map(str, row_blockers)))))
            continue
        if row_data.get("status") != "runnable" or row_data.get("runnable") is False:
            block(source_vehicle_id, "VEHICLE_ROW_NOT_RUNNABLE",
                  f"{row_file.name} is {row_data.get('status')!r}: "
                  + _format_vehicle_row_blockers(row_data))
            continue
        bin_name = row_data.get("runtime_row_file")
        if not isinstance(bin_name, str) or not bin_name:
            block(source_vehicle_id, "VEHICLE_ROW_LACKS_BINARY_NAME",
                  f"{row_file.name} does not name a runtime row binary")
            continue
        binary_path = rows_dir / bin_name
        if not binary_path.is_file():
            block(source_vehicle_id, "VEHICLE_ROW_BINARY_MISSING",
                  f"{binary_path} is missing beside a runnable row document")
            continue
        binary = binary_path.read_bytes()
        if len(binary) != AIO_VEHICLE_ROW_BIN_SIZE:
            block(source_vehicle_id, "VEHICLE_ROW_BINARY_SIZE",
                  f"{binary_path} is {len(binary)} bytes, not {AIO_VEHICLE_ROW_BIN_SIZE}")
            continue
        digest = hashlib.sha256(binary).hexdigest()
        # The producer always ships row_sha256; a row without it has no proof that
        # the bytes beside it are the bytes it describes, so it cannot be admitted
        # on a directory-presence argument.
        declared_digest = row_data.get("row_sha256")
        if not isinstance(declared_digest, str) or len(declared_digest) != 64:
            block(source_vehicle_id, "VEHICLE_ROW_DIGEST_UNRECORDED",
                  f"{row_file.name} records no 64-hex row_sha256 for {bin_name}")
            continue
        if declared_digest != digest:
            block(source_vehicle_id, "VEHICLE_ROW_BINARY_DIGEST_MISMATCH",
                  f"{binary_path} sha256 {digest} differs from the row's {declared_digest}")
            continue
        # Both strides are the row's own provenance and must be the exact pair this
        # converter emits (0x26A8 source -> 0x24F8 host). A recorded but different
        # value describes a different layout, so presence alone is not a proof.
        source_stride = row_data.get("source_row_stride")
        host_stride = row_data.get("host_row_stride")
        wrong_strides = [
            f"{name}={value!r} (expected 0x{expected:X})"
            for name, value, expected in (
                ("source_row_stride", source_stride, AIO_VEHICLE_SOURCE_ROW_SIZE),
                ("host_row_stride", host_stride, AIO_VEHICLE_ROW_BIN_SIZE))
            if value != expected and not (isinstance(value, str)
                                          and value.strip().lower() == f"0x{expected:x}")
        ]
        if wrong_strides:
            block(source_vehicle_id, "VEHICLE_ROW_STRIDE_UNRECORDED",
                  f"{row_file.name} records {', '.join(wrong_strides)}")
            continue
        source_row = (source_rows_by_id or {}).get(source_vehicle_id)
        if source_row is None:
            block(source_vehicle_id, "VEHICLE_ROW_SOURCE_RECORD_MISSING",
                  f"{row_file.name}: stage-1 source row is unavailable for smoke seed check")
            continue
        fields = {field.get("name"): field for field in row_data.get("fields") or []}
        seed_key = fields.get("smoke_seed.grenade_installed_row") or {}
        seed_count = fields.get("smoke_seed.count") or {}
        if (seed_key.get("source_raw_hex") != source_row[0x250C:0x2510].hex()
                or seed_count.get("source_raw_hex") != source_row[0x2510:0x2512].hex()
                or seed_key.get("mapped_host_id") != int.from_bytes(binary[0x2434:0x2438], "little")
                or seed_count.get("value") != int.from_bytes(binary[0x2438:0x243A], "little", signed=True)):
            block(source_vehicle_id, "VEHICLE_ROW_SMOKE_SEED_MISMATCH",
                  f"{row_file.name}: smoke seed source/provenance/binary disagree")
            continue
        declared_token = row_data.get("persistent_token")
        if isinstance(declared_token, bool) or not isinstance(declared_token, int):
            block(source_vehicle_id, "PERSISTENT_TOKEN_UNRECORDED",
                  f"{row_file.name} records no integer persistent_token")
            continue
        persistent_token = int.from_bytes(
            binary[AIO_VEHICLE_PERSISTENT_TOKEN_OFFSET:
                   AIO_VEHICLE_PERSISTENT_TOKEN_OFFSET + 4], "little", signed=False)
        if not 1 <= persistent_token <= AIO_MAX_SIGNED_VEHICLE_TOKEN:
            block(source_vehicle_id, "PERSISTENT_TOKEN_INVALID",
                  f"row +0x04 token {persistent_token} is outside [1, 0x7FFF]")
            continue
        if declared_token != persistent_token:
            block(source_vehicle_id, "PERSISTENT_TOKEN_DISAGREES_WITH_ROW_BYTES",
                  f"row +0x04 token {persistent_token} differs from the recorded "
                  f"persistent_token {declared_token}")
            continue
        if persistent_token in tokens:
            block(source_vehicle_id, "PERSISTENT_TOKEN_DUPLICATE",
                  f"token {persistent_token} is already used by source vehicle "
                  f"{tokens[persistent_token]}")
            continue
        host_template = row_data.get("host_template_vehicle_id")
        if host_template is not None and (
                isinstance(host_template, bool) or not isinstance(host_template, int)
                or not AIO_HOST_TEMPLATE_VEHICLE_RANGE[0] <= host_template
                <= AIO_HOST_TEMPLATE_VEHICLE_RANGE[1]):
            block(source_vehicle_id, "HOST_TEMPLATE_OUT_OF_RANGE",
                  f"host_template_vehicle_id {host_template!r} is outside "
                  f"{AIO_HOST_TEMPLATE_VEHICLE_RANGE}")
            continue
        tier = row_data.get("verification_tier")
        if tier is None:
            tier = "UNVERIFIED_CROSS_TITLE_CANDIDATE"
        elif tier not in AIO_ROW_VERIFICATION_TIERS:
            raise ValueError(
                f"{row_file.name} declares unknown verification_tier {tier!r}, "
                f"not one of {AIO_ROW_VERIFICATION_TIERS}")
        virtual_slot = slot_band[0] + source_vehicle_id
        if virtual_slot > slot_band[1]:
            block(source_vehicle_id, "VIRTUAL_SLOT_OUT_OF_BAND",
                  f"virtual slot {virtual_slot} leaves the vehicle slot band {slot_band}")
            continue
        template_evidence = row_data.get("host_template_evidence") or {}
        tokens[persistent_token] = source_vehicle_id
        inventory_ammo[source_vehicle_id] = sorted(
            set(_row_inventory_source_ammo_ids(row_data)))
        row_model_token = _row_model_token(binary)
        rows[source_vehicle_id] = {
            "schema": AIO_LOADER_VEHICLE_ROW_SCHEMA,
            "virtual_slot": virtual_slot,
            "virtual_slot_index": virtual_slot,
            "source_title": title_upper,
            "source_vehicle_id": source_vehicle_id,
            "persistent_token": persistent_token,
            "host_template_vehicle_id": host_template,
            "host_template_token": template_evidence.get("host_token"),
            "name": template_evidence.get("source_display_name")
                    or f"Vehicle_{source_vehicle_id}",
            "runtime_row_file": bin_name,
            "runtime_status": "host_layout_candidate",
            # Admission is the producer's own verdict, consumed here verbatim: the
            # producer is the only writer that can name a required-but-unmapped
            # host payload, and this module never guesses one from residual counts.
            "runtime_ready": True,
            "resource_dependencies": sorted(set(row_data.get("resource_dependencies") or [])),
            "name_dependency": row_data.get("name_dependency"),
            "model_target": row_data.get("model_target"),
            "row_model_token": row_model_token,
            "source_record": {
                "catalog": "data/source_vehicle_records.json",
                "row_id": source_vehicle_id,
                "source_stage": (row_data.get("source_stage")
                                 or (row_data.get("source_record") or {}).get("source_stage")
                                 or "FUN_0073CF70"),
                "raw_sha256": (row_data.get("source_record") or {}).get("raw_sha256"),
                "effective_sha256": (row_data.get("source_record") or {}).get("effective_sha256"),
                "raw_equals_effective": (row_data.get("source_record") or {}).get(
                    "raw_equals_effective"),
                "note": ("the converter read this record's effective bytes; the hash pair is the "
                         "producer's own binding and is compared against the pack's "
                         "data/source_vehicle_records.json row of the same id"),
            },
            # The stage-2 normalizer document is emitted by the pack builder, not by
            # this producer. Name it only when the build actually ships it, so a row
            # never points at a catalog file the pack does not carry.
            **({"source_normalized_record": {
                "catalog": "data/source_vehicle_records_stage2.json",
                "row_id": source_vehicle_id,
                "source_stage": "static_application_to_captured_stage1_inputs",
                "converter_input": False,
                "note": ("parallel reference only: the stage-2 normalizer result is NOT what the "
                         "converter read and must never be diffed against the packed row as if "
                         "it were the conversion input"),
            }} if normalized_catalog_shipped else {}),
            "blocking_reasons": list(row_data.get("blocking_reasons") or []),
            "runtime_ready_basis": (
                "loader admission gate for the host_layout_candidates tier: the producer row "
                f"status is {row_data.get('status')!r}, the binary is {AIO_VEHICLE_ROW_BIN_SIZE} "
                "bytes, its sha256 matches the row's row_sha256, and both row strides are "
                "recorded; the loader assigns the merged-table row at install time. Non-blocking "
                "gaps the producer counted but did not escalate stay listed in "
                "evidence.unresolved_non_blocking_count and make no admission claim; this is NOT "
                "a verified cross-title conversion"),
            "verification": {
                "status": tier,
                "producer_claims": {
                    "status": row_data.get("status"),
                    "runnable": row_data.get("runnable"),
                    "manifest_tier_hint": row_data.get("manifest_tier_hint"),
                    "verification_tier": tier,
                    "row_sha256": row_data.get("row_sha256"),
                },
            },
            "evidence": {
                "producer_row_ref": str(row_file),
                "producer_row_sha256": digest,
                "runtime_row_sha256": digest,
                "row_persistent_token": persistent_token,
                "row_self_index_pre_install": int.from_bytes(binary[0:4], "little", signed=False),
                "row_self_index_note": (
                    "the loader rewrites +0x00 to its merged-table row at install time; the "
                    "packed byte is the producer value and is never pre-rewritten"),
                "host_template_grade": template_evidence.get("grade"),
                "host_template_evidence": template_evidence.get("source"),
                "host_template_role": template_evidence.get("role"),
                "field_counts": row_data.get("field_counts"),
                "unresolved_non_blocking_count": row_data.get("unresolved_non_blocking_count"),
                "unresolved_non_blocking_by_family": row_data.get(
                    "unresolved_non_blocking_by_family"),
                "row_model_token": row_model_token,
                "row_model_token_offset": f"+0x{AIO_VEHICLE_ROW_MODEL_TOKEN_OFFSET:04X}",
            },
        }

    return {
        "rows": rows,
        "blockers": blockers,
        "binary_dir": rows_dir,
        "inventory_ammo_ids": inventory_ammo,
        "binary_digests": {
            source_vehicle_id: row["evidence"]["runtime_row_sha256"]
            for source_vehicle_id, row in rows.items()},
    }
