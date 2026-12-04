#!/usr/bin/env python3
"""Unified final closure gate (B06, B07, B11) before pack manifest emission.

Consolidates:
- B06: Full published Name closure across all private/loader tables
  (including ``specialist_teams_membership.json`` ``host_label_name_index``
  and ``pools.json`` candidate arrays) deciding the adapter-named Name archive necessity.
- B07: 5-class resource state / asset manifest consistency & completeness.
- B11: BRZ archive TOC/payload bounds, manifest archive declaration symmetry, and clean pack layout.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
import struct
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from brz_tool import create_brz, parse_brz_toc

# Private tables that publish Name ordinals inside their row bytes.
NAME_ROW_SLOT_TABLES: Tuple[Tuple[str, str, str, Tuple[Tuple[str, int], ...]], ...] = (
    ("primary_native_rows", "rows", "raw_hex", (("weapon_name", 0x0C), ("category_name", 0x14))),
    ("ammo_native_rows", "rows", "raw_hex", (("short_name", 0x04), ("full_name", 0x08))),
    ("smallarm_union", "rows", "row_hex", (("name1", 0x0C), ("name2", 0x10), ("category", 0x14))),
    ("squad_rows", "rows", "row_hex", (("name", 0x08), ("short_name", 0x0C))),
)

_NEGATIVE_ASSET_STATUS_TOKENS = frozenset({
    "FAILED",
    "MISSING",
    "BLOCKED",
    "REJECTED",
})

_ALLOWED_PACK_ROOT_ENTRIES = frozenset(
    {"data", "mappings", "assets", "reports", "source_snapshots", "manifest.json"}
)
_REQUIRED_PACK_DIRS = ("data", "mappings", "assets", "reports")


class FinalClosureError(ValueError):
    """Raised when B06/B07/B11 final pack closure invariants fail."""


def compute_staged_tree_digests(pack_dir: Path) -> Dict[str, str]:
    """Hash every regular file under *pack_dir* (POSIX relative path -> lowercase sha256 hex)."""
    root = Path(pack_dir).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"staged pack directory is missing: {root}")
    digests: Dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise FinalClosureError(f"staged pack directory contains symlink: {path}")
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        hasher = hashlib.sha256()
        with path.open("rb") as stream:
            while chunk := stream.read(65536):
                hasher.update(chunk)
        digests[rel] = hasher.hexdigest()
    return dict(sorted(digests.items()))


def verify_name_resource_dependency(
    namespace: Dict[str, Any], dependency: Dict[str, Any]
) -> Dict[str, Any]:
    """Prove the prepared namespace carries exactly the ordinals the rows mapped."""
    if namespace.get("schema") != "aio.cmbs.name-namespace.v1":
        raise ValueError("expected the prepared CMBS Name namespace")
    entries = {int(entry["source_index"]): entry for entry in namespace.get("entries") or []}
    max_prepared = int((namespace.get("summary") or {}).get("max_prepared_host_index", -1))
    problems: List[str] = []
    verified: List[Dict[str, Any]] = []
    for field in dependency.get("fields") or []:
        source_value = field.get("source_value")
        if source_value is None:
            problems.append(
                f"{field.get('source_vehicle_id')} {field.get('name')}: no source_value"
            )
            continue
        entry = entries.get(int(source_value))
        if entry is None:
            problems.append(
                f"{field.get('source_vehicle_id')} {field.get('name')}: source Name "
                f"{source_value} is not captured in the namespace"
            )
            continue
        route = field.get("name_route")
        mapped = field.get("mapped_host_id")
        if route == "prepared_host_name_index":
            if entry.get("existing_host_name_index") is not None:
                problems.append(
                    f"{field.get('source_vehicle_id')} {field.get('name')}: source Name "
                    f"{source_value} already exists as host ordinal "
                    f"{entry.get('existing_host_name_index')}, so it is not an appended ordinal"
                )
                continue
            if entry.get("prepared_host_index") != mapped:
                problems.append(
                    f"{field.get('source_vehicle_id')} {field.get('name')}: row wrote {mapped} but "
                    f"the namespace prepares {entry.get('prepared_host_index')} for source Name "
                    f"{source_value}"
                )
                continue
            if int(mapped) > max_prepared:
                problems.append(
                    f"{field.get('source_vehicle_id')} {field.get('name')}: prepared ordinal {mapped} "
                    f"leaves the prepared namespace (max {max_prepared})"
                )
                continue
        elif route == "existing_host_name_index":
            existing = entry.get("existing_host_name_index")
            if existing is not None and existing != mapped:
                problems.append(
                    f"{field.get('source_vehicle_id')} {field.get('name')}: row wrote host ordinal "
                    f"{mapped} but the namespace matches source Name {source_value} to {existing}"
                )
                continue
            if existing is None:
                problems.append(
                    f"{field.get('source_vehicle_id')} {field.get('name')}: row claims a host-native "
                    f"ordinal for source Name {source_value}, which has no exact host block"
                )
                continue
        verified.append({
            "source_vehicle_id": field.get("source_vehicle_id"),
            "name": field.get("name"),
            "source_value": source_value,
            "mapped_host_id": mapped,
            "name_route": route,
            "prepared_host_index": entry.get("prepared_host_index"),
        })
    return {
        "ok": not problems,
        "problems": problems,
        "verified_fields": verified,
        "verified_count": len(verified),
    }


def _declared_appended_name_indices(document: Any) -> Tuple[List[int], List[str]]:
    indices: List[int] = []
    problems: List[str] = []

    def take(values: Any, label: str) -> None:
        if values is None:
            return
        if not isinstance(values, (list, tuple)):
            problems.append(f"{label}: appended Name indices are not an array")
            return
        for value in values:
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                problems.append(
                    f"{label}: appended Name index {value!r} is not a non-negative int"
                )
                continue
            indices.append(value)

    if isinstance(document, dict):
        take(document.get("required_appended_name_indices"), "document")
        dependency = document.get("name_dependency")
        if isinstance(dependency, dict):
            take(dependency.get("prepared_indices"), "document name_dependency")
    return indices, problems


def _byte_row_name_ordinals(
    row: Dict[str, Any],
    byte_key: str,
    slots: Tuple[Tuple[str, int], ...],
    label: str,
) -> Tuple[List[Tuple[str, int]], List[str]]:
    values: List[Tuple[str, int]] = []
    problems: List[str] = []
    raw = row.get(byte_key)
    if not isinstance(raw, str):
        problems.append(f"{label}: row carries no {byte_key} bytes")
        return values, problems
    try:
        payload = bytes.fromhex(raw)
    except ValueError:
        problems.append(f"{label}: {byte_key} is not hex")
        return values, problems
    for field_name, offset in slots:
        if offset + 4 > len(payload):
            problems.append(
                f"{label}: {field_name} offset 0x{offset:X} leaves the {len(payload)}-byte row"
            )
            continue
        (value,) = struct.unpack_from("<I", payload, offset)
        if isinstance(value, bool):
            continue
        values.append((field_name, int(value)))
    return values, problems


def name_reference_closure(
    namespace: Dict[str, Any],
    documents: Sequence[Tuple[str, Any]],
    vehicle_rows: Optional[Dict[int, Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Decide whether the shipped pack needs the prepared Name archive across all published tables."""
    entries = namespace.get("entries")
    if not isinstance(entries, list) or not entries:
        raise ValueError("expected the prepared CMBS Name namespace with entries")
    summary = namespace.get("summary") or {}
    host_count = summary.get("original_host_entries")
    if isinstance(host_count, bool) or not isinstance(host_count, int) or host_count <= 0:
        raise ValueError("the prepared Name namespace does not declare original_host_entries")
    prepared_by_ordinal: Dict[int, Dict[str, Any]] = {}
    for entry in entries:
        prepared = entry.get("prepared_host_index")
        if isinstance(prepared, int) and not isinstance(prepared, bool):
            prepared_by_ordinal[prepared] = entry

    appended: Dict[int, List[str]] = {}
    host_slots: Set[int] = set()
    zero_fields = 0
    problems: List[str] = []
    scanned_tables: List[Dict[str, Any]] = []

    def note_appended(ordinal: int, label: str, entry: Optional[Dict[str, Any]]) -> None:
        if entry is None:
            problems.append(
                f"{label}: appended Name ordinal {ordinal} is not carried by the prepared "
                "namespace, so the shipped archive could not resolve it"
            )
            return
        appended.setdefault(ordinal, []).append(label)

    def classify(value: int, label: str) -> None:
        nonlocal zero_fields
        if value == 0:
            zero_fields += 1
            return
        if value >= host_count:
            note_appended(value, label, prepared_by_ordinal.get(value))
            return
        host_slots.add(value)

    # 1) producer-declared appended sets (document level).
    for label, document in documents:
        declared, declared_problems = _declared_appended_name_indices(document)
        problems.extend(declared_problems)
        for ordinal in declared:
            note_appended(
                ordinal,
                f"{label} required_appended_name_indices",
                prepared_by_ordinal.get(ordinal),
            )

    # 2) row slots whose layout is verified.
    table_by_label = {table[0]: table for table in NAME_ROW_SLOT_TABLES}
    for label, document in documents:
        table = table_by_label.get(label)
        if table is None or not isinstance(document, dict):
            continue
        _, rows_key, byte_key, slots = table
        rows = document.get(rows_key)
        if not isinstance(rows, list):
            continue
        declared_fields = 0
        for position, row in enumerate(rows):
            if not isinstance(row, dict):
                problems.append(f"{label} row {position} is not an object")
                continue
            row_label = f"{label} row {position}"
            values, row_problems = _byte_row_name_ordinals(row, byte_key, slots, row_label)
            if row_problems and not values:
                problems.extend(row_problems)
                continue
            problems.extend(row_problems)
            for field_name, value in values:
                declared_fields += 1
                classify(value, f"{row_label} {field_name}")
        scanned_tables.append({
            "document": label,
            "rows": len(rows),
            "name_fields": declared_fields,
            "offset_source": byte_key,
        })

    # 2b) crew_template_rows: header_0x08 / header_0x0C Name ordinals.
    for label, document in documents:
        if label != "crew_template_rows" or not isinstance(document, dict):
            continue
        rows = document.get("rows")
        if not isinstance(rows, list):
            continue
        ct_fields = 0
        for position, row in enumerate(rows):
            if not isinstance(row, dict):
                problems.append(f"{label} row {position} is not an object")
                continue
            row_label = f"{label} row {position}"
            for field_name, byte_offset in (("header_0x08", 0x08), ("header_0x0C", 0x0C)):
                value = row.get(field_name)
                if isinstance(value, int) and not isinstance(value, bool):
                    if value < 0:
                        problems.append(
                            f"{row_label} {field_name} has negative Name ordinal {value}"
                        )
                        continue
                    ct_fields += 1
                    classify(value, f"{row_label} {field_name}")
                    continue
                hex_values, hex_problems = _byte_row_name_ordinals(
                    row, "row_hex", ((field_name, byte_offset),), row_label
                )
                if hex_problems:
                    problems.extend(hex_problems)
                for _fld, hex_val in hex_values:
                    ct_fields += 1
                    classify(hex_val, f"{row_label} {field_name}")
        scanned_tables.append({
            "document": label,
            "rows": len(rows),
            "name_fields": ct_fields,
            "offset_source": "header_0x08_header_0x0C",
        })

    # 2c) pools: shadow_pools[].name_id + all 5 candidate arrays' str_id fields.
    for label, document in documents:
        if label != "pools" or not isinstance(document, dict):
            continue
        rows = document.get("shadow_pools")
        if not isinstance(rows, list):
            continue
        pool_fields = 0
        for position, row in enumerate(rows):
            if not isinstance(row, dict):
                problems.append(f"{label} shadow_pools[{position}] is not an object")
                continue
            slot = row.get("cmbs_pool_slot", position)
            row_label = f"{label} shadow_pools[{position}] (slot {slot})"
            name_id = row.get("name_id")
            if isinstance(name_id, int) and not isinstance(name_id, bool):
                if name_id < 0:
                    problems.append(f"{row_label} name_id has negative Name ordinal {name_id}")
                else:
                    pool_fields += 1
                    classify(name_id, f"{row_label} name_id")
            elif "name_id" in row:
                problems.append(f"{row_label} name_id is not an integer ({name_id!r})")
            for cand_key in (
                "candidates",
                "personnel_candidates",
                "formation_candidates",
                "nested_pool_candidates",
                "support_candidates",
            ):
                cands = row.get(cand_key)
                if not isinstance(cands, list):
                    continue
                for c_idx, cand in enumerate(cands):
                    if not isinstance(cand, dict):
                        problems.append(f"{row_label} {cand_key}[{c_idx}] is not an object")
                        continue
                    str_id = cand.get("str_id")
                    if isinstance(str_id, int) and not isinstance(str_id, bool):
                        if str_id < 0:
                            problems.append(
                                f"{row_label} {cand_key}[{c_idx}] str_id has negative Name ordinal {str_id}"
                            )
                        else:
                            pool_fields += 1
                            classify(str_id, f"{row_label} {cand_key}[{c_idx}] str_id")
                    elif "str_id" in cand:
                        problems.append(
                            f"{row_label} {cand_key}[{c_idx}] str_id is not an integer ({str_id!r})"
                        )
        scanned_tables.append({
            "document": label,
            "rows": len(rows),
            "name_fields": pool_fields,
            "offset_source": "name_id_and_candidate_str_id",
        })

    # 2d) specialist_teams_membership: records[].host_label_name_index (B06).
    for label, document in documents:
        if label != "specialist_teams_membership" or not isinstance(document, dict):
            continue
        rows = document.get("records")
        if not isinstance(rows, list):
            continue
        spec_fields = 0
        for position, row in enumerate(rows):
            if not isinstance(row, dict):
                problems.append(f"{label} records[{position}] is not an object")
                continue
            ordinal = row.get("record_ordinal", position)
            row_label = f"{label} records[{position}] (ordinal {ordinal})"
            val = row.get("host_label_name_index")
            if isinstance(val, bool) or not isinstance(val, int) or val < 0:
                problems.append(
                    f"{row_label} host_label_name_index {val!r} is not a non-negative int"
                )
                continue
            spec_fields += 1
            classify(val, f"{row_label} host_label_name_index")
        scanned_tables.append({
            "document": label,
            "rows": len(rows),
            "name_fields": spec_fields,
            "offset_source": "host_label_name_index",
        })

    # 3) descriptor-style documents with name_binding_mode.
    for label, document in documents:
        if not isinstance(document, dict):
            continue
        rows = document.get("rows")
        if not isinstance(rows, list):
            continue
        bound = 0
        for position, row in enumerate(rows):
            if not isinstance(row, dict):
                continue
            mode = row.get("name_binding_mode")
            if mode is None:
                continue
            bound += 1
            value = row.get("host_name_index")
            if mode == "EXISTING_HOST_NAME":
                if isinstance(value, bool) or not isinstance(value, int):
                    problems.append(
                        f"{label} row {position}: EXISTING_HOST_NAME carries no integer "
                        f"host_name_index ({value!r})"
                    )
                elif value >= host_count:
                    problems.append(
                        f"{label} row {position}: EXISTING_HOST_NAME ordinal {value} is not a "
                        f"host slot (< {host_count}); the producer's host binding is not one"
                    )
                elif value != 0:
                    host_slots.add(value)
            elif mode == "PREPARED_APPEND_NAME":
                if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                    problems.append(
                        f"{label} row {position}: PREPARED_APPEND_NAME carries no positive "
                        f"integer host_name_index ({value!r})"
                    )
                else:
                    note_appended(
                        value,
                        f"{label} row {position} host_name_index",
                        prepared_by_ordinal.get(value),
                    )
            elif mode in ("ZERO_SENTINEL_PRESERVED", "EMPTY_TEXT", "UNRESOLVED_WROTE_ZERO"):
                zero_fields += 1
            else:
                problems.append(f"{label} row {position}: unknown name_binding_mode {mode!r}")
        if bound:
            scanned_tables.append({
                "document": label,
                "descriptor_rows": len(rows),
                "binding_rows": bound,
            })

    # 4) vehicle closure's own declared dependency.
    vehicle_declared = 0
    if vehicle_rows:
        for source_vehicle_id, row in sorted(vehicle_rows.items()):
            dependency = row.get("name_dependency")
            if not isinstance(dependency, dict):
                continue
            vehicle_declared += 1
            for value in dependency.get("prepared_indices") or []:
                ordinal = int(value)
                note_appended(
                    ordinal,
                    f"vehicle {source_vehicle_id} prepared_indices",
                    prepared_by_ordinal.get(ordinal),
                )

    return {
        "ok": not problems,
        "problems": problems,
        "required": bool(appended),
        "prepared_indices": sorted(appended),
        "host_slot_indices": sorted(host_slots),
        "appended_references": {str(k): v for k, v in sorted(appended.items())},
        "zero_fields": zero_fields,
        "host_entry_count": host_count,
        "prepared_entry_count": len(prepared_by_ordinal),
        "vehicle_rows_declaring": vehicle_declared,
        "scanned": scanned_tables,
        "reason": (
            "published fields write prepared appended Name ordinals; the archive is the "
            "only route for them"
            if appended
            else "every published non-zero Name field writes a host strings.txt slot; no "
            "prepared archive is required"
        ),
    }


def verify_archive_payload(archive_path: Path, *, entry_count: int, toc_size: int) -> int:
    """Refuse an archive with zero entries or missing payload; return on-disk size."""
    size = archive_path.stat().st_size
    if entry_count <= 0:
        raise FinalClosureError(
            f"archive {archive_path} declares no entry; a pack never installs an empty "
            "archive under a Data path"
        )
    if size <= toc_size:
        raise FinalClosureError(
            f"archive {archive_path} carries no payload ({size} bytes, TOC {toc_size} "
            f"bytes, {entry_count} entr(ies)); a pack never installs an empty archive"
        )
    return size


def resolve_and_materialize_name_closure(
    *,
    pack_dir: Path,
    assets_dir: Path,
    name_resource_name: str,
    name_namespace: Dict[str, Any],
    name_documents: Sequence[Tuple[str, Any]],
    subset_vehicle_rows: Optional[Dict[int, Dict[str, Any]]] = None,
    subset_name_dependency: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Run full B06 Name closure (including specialist_teams_membership) and write names BRZ if needed."""
    name_closure = name_reference_closure(
        name_namespace, name_documents, vehicle_rows=subset_vehicle_rows
    )
    if not name_closure["ok"]:
        raise FinalClosureError(
            "a published private-row Name field does not resolve in the prepared Name "
            "namespace; refusing to build the pack:\n"
            + "\n".join(f"  - {problem}" for problem in name_closure["problems"])
        )
    name_check: Optional[Dict[str, Any]] = None
    if subset_name_dependency is not None:
        name_check = verify_name_resource_dependency(name_namespace, subset_name_dependency)
        if not name_check["ok"]:
            raise FinalClosureError(
                "the prepared Name resource does not carry the closure rows' mapped ordinals; "
                f"refusing to emit {name_resource_name}:\n"
                + "\n".join(f"  - {problem}" for problem in name_check["problems"])
            )

    name_dependency = {
        "required": name_closure["required"],
        "resource": name_resource_name,
        "prepared_indices": name_closure["prepared_indices"],
        "declaring_rows": (subset_name_dependency or {}).get("declaring_rows") or [],
        "fields": (subset_name_dependency or {}).get("fields") or [],
        "closure": {
            "required": name_closure["required"],
            "host_entry_count": name_closure["host_entry_count"],
            "prepared_entry_count": name_closure["prepared_entry_count"],
            "host_slot_fields": len(name_closure["host_slot_indices"]),
            "host_slot_indices": name_closure["host_slot_indices"],
            "zero_fields": name_closure["zero_fields"],
            "appended_references": name_closure["appended_references"],
            "scanned": name_closure["scanned"],
            "reason": name_closure["reason"],
            "rule": (
                "required = the set of prepared appended ordinals the published rows "
                "actually write; a producer's prepared_host_name_index fallback is not "
                "a dependency"
            ),
        },
    }
    name_namespace["closure_name_dependency"] = {
        "required": name_dependency["required"],
        "resource": name_resource_name,
        "prepared_indices": name_dependency["prepared_indices"],
        "declaring_rows": name_dependency["declaring_rows"],
        "verified_fields": (
            name_check["verified_count"] if name_check is not None else 0
        ),
        "closure": name_dependency["closure"],
        "verification": (
            "published private-row fields write prepared appended Name ordinals "
            "carried by this prepared resource"
            if name_dependency["required"]
            else "every published private-row Name field writes a host strings.txt "
            "slot; the prepared archive is not required"
        ),
        "tier": "VERIFIED",
    }
    name_namespace["pack_resource_path"] = "assets/name_dictionary/text/strings.txt"
    name_archive_file = pack_dir / "assets" / "archives" / name_resource_name
    if not name_dependency["required"]:
        if name_archive_file.exists():
            name_archive_file.unlink()
        name_namespace["archive"] = None
    else:
        name_archive_rel = f"assets/archives/{name_resource_name}"
        name_count, name_toc_size, _name_size = create_brz(
            str(assets_dir / "name_dictionary/text"),
            str(pack_dir / name_archive_rel),
            root="text",
        )
        name_size = verify_archive_payload(
            pack_dir / name_archive_rel, entry_count=name_count, toc_size=name_toc_size
        )
        name_namespace["archive"] = {
            "pack_path": name_archive_rel,
            "entry_count": name_count,
            "size_bytes": name_size,
        }
    return name_dependency


def collect_declared_archives(manifest_obj: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """Collect every declared pack BRZ archive descriptor inside manifest_obj."""
    found: Dict[str, Dict[str, Any]] = {}

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            pack_path = node.get("pack_path")
            if isinstance(pack_path, str):
                norm = pack_path.replace("\\", "/")
                if norm.startswith("assets/archives/") and norm.lower().endswith(".brz"):
                    name = Path(norm).name.lower()
                    prev = found.get(name)
                    if prev is None:
                        found[name] = {
                            "pack_path": norm,
                            "install_rel_path": node.get("install_rel_path"),
                            "entry_count": node.get("entry_count"),
                            "toc_size": node.get("toc_size"),
                            "size_bytes": node.get("size_bytes"),
                        }
                    else:
                        for key in ("entry_count", "toc_size", "size_bytes"):
                            a, b = prev.get(key), node.get(key)
                            if a is not None and b is not None and a != b:
                                raise FinalClosureError(
                                    f"manifest archive {name} disagrees on {key}: {a} != {b}"
                                )
                            if a is None and b is not None:
                                prev[key] = b
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(manifest_obj)
    return found


def _verify_pack_tree(pack_dir: Path) -> None:
    for rel in _REQUIRED_PACK_DIRS:
        if not (pack_dir / rel).is_dir():
            raise FinalClosureError(f"pack directory missing required tree {rel!r}: {pack_dir}")
    stray = sorted(
        entry.name
        for entry in pack_dir.iterdir()
        if entry.name not in _ALLOWED_PACK_ROOT_ENTRIES
    )
    if stray:
        raise FinalClosureError(f"pack directory contains unexpected root entries {stray}: {pack_dir}")
    retired_portrait_rows = pack_dir / "data" / "portrait_key_rows.json"
    if retired_portrait_rows.exists():
        raise FinalClosureError(f"retired artifact present in pack tree: {retired_portrait_rows}")


def _resolve_pack_loose_file(pack_dir: Path, rel_path: str) -> Optional[Path]:
    norm = Path(rel_path)
    direct = pack_dir / norm
    if direct.is_file():
        return direct
    under_assets = pack_dir / "assets" / norm
    if under_assets.is_file():
        return under_assets
    return None


def _verify_asset_statuses_and_archives(
    *,
    pack_dir: Path,
    manifest_obj: Dict[str, Any],
    asset_manifest_entries: Sequence[Dict[str, Any]],
) -> Dict[str, Any]:
    declared_archives = collect_declared_archives(manifest_obj)
    archives_dir = pack_dir / "assets" / "archives"
    disk_archives = (
        {p.name.lower(): p for p in sorted(archives_dir.glob("*.brz"))}
        if archives_dir.is_dir()
        else {}
    )
    missing_archives = sorted(set(declared_archives) - set(disk_archives))
    if missing_archives:
        raise FinalClosureError(
            f"manifest declares archives missing from {archives_dir}: {missing_archives}"
        )
    orphan_archives = sorted(set(disk_archives) - set(declared_archives))
    if orphan_archives:
        raise FinalClosureError(
            f"undeclared orphan .brz archives present in {archives_dir}: {orphan_archives}"
        )

    tocs_by_archive: Dict[str, Tuple[Path, Dict[str, Dict[str, Any]]]] = {}
    verified_archive_summaries: Dict[str, Dict[str, Any]] = {}
    for arch_name, arch_path in sorted(disk_archives.items()):
        disk_size = arch_path.stat().st_size
        with arch_path.open("rb") as stream:
            _version, count, toc_size, entries = parse_brz_toc(stream)
        if count <= 0 or len(entries) != count:
            raise FinalClosureError(
                f"archive {arch_path} invalid entry count {count} vs parsed {len(entries)}"
            )
        if disk_size <= toc_size:
            raise FinalClosureError(
                f"archive {arch_path} size {disk_size} <= TOC {toc_size}"
            )
        entry_map: Dict[str, Dict[str, Any]] = {}
        for entry in entries:
            key = str(entry["name"]).lower()
            if key in entry_map:
                raise FinalClosureError(
                    f"archive {arch_path} contains duplicate entry {entry['name']!r}"
                )
            off = int(entry["offset"])
            sz = int(entry["size"])
            if off < toc_size or sz < 0 or off + sz > disk_size:
                raise FinalClosureError(
                    f"archive {arch_path} entry {entry['name']!r} range [{off}..{off + sz}) "
                    f"exceeds file size {disk_size}"
                )
            entry_map[key] = entry
        decl = declared_archives[arch_name]
        if decl.get("entry_count") is not None and int(decl["entry_count"]) != count:
            raise FinalClosureError(
                f"archive {arch_name} entry_count {count} != manifest {decl['entry_count']}"
            )
        if decl.get("toc_size") is not None and int(decl["toc_size"]) != toc_size:
            raise FinalClosureError(
                f"archive {arch_name} toc_size {toc_size} != manifest {decl['toc_size']}"
            )
        if decl.get("size_bytes") is not None and int(decl["size_bytes"]) != disk_size:
            raise FinalClosureError(
                f"archive {arch_name} size_bytes {disk_size} != manifest {decl['size_bytes']}"
            )
        tocs_by_archive[arch_name] = (arch_path, entry_map)
        verified_archive_summaries[arch_name] = {
            "entry_count": count,
            "toc_size": toc_size,
            "size_bytes": disk_size,
        }

    negative_statuses: List[Dict[str, Any]] = []
    checked_loose = 0
    checked_archive_entries = 0
    problems: List[str] = []

    for item in asset_manifest_entries:
        status = str(item.get("status") or "")
        tokens = set(status.upper().split("_"))
        if tokens & _NEGATIVE_ASSET_STATUS_TOKENS:
            negative_statuses.append({
                "filename": item.get("filename"),
                "type": item.get("type"),
                "status": status,
            })
            continue

        install_arch = item.get("install_archive_rel_path")
        payload_loc = item.get("payload_location")
        if install_arch:
            arch_name = Path(str(install_arch)).name.lower()
            entry_name = str(item.get("archive_entry_name") or item.get("filename") or "").lower()
            if arch_name not in tocs_by_archive:
                problems.append(
                    f"asset {item.get('filename')!r} declares missing archive {arch_name!r}"
                )
                continue
            _arch_path, entry_map = tocs_by_archive[arch_name]
            if entry_name not in entry_map:
                problems.append(
                    f"asset {item.get('filename')!r} missing entry {entry_name!r} in {arch_name!r}"
                )
                continue
            checked_archive_entries += 1
            toc_entry = entry_map[entry_name]
            expected_size = item.get("size_bytes")
            if expected_size is not None and int(expected_size) != int(toc_entry["size"]):
                problems.append(
                    f"asset {entry_name!r} size {toc_entry['size']} in {arch_name!r} != {expected_size}"
                )

        if payload_loc != "archive":
            rel_candidates = [
                p for p in (item.get("pack_path"), item.get("materialized_path")) if isinstance(p, str) and p
            ]
            # Only verify loose copy presence for explicitly loose-shipped non-optional assets.
            if (
                rel_candidates
                and "NOT_SELECTED" not in status.upper()
                and not (install_arch and item.get("pack_path") is None and item.get("materialized_path") is None)
            ):
                resolved_loose = None
                for rel in rel_candidates:
                    if rel.replace("\\", "/").startswith("assets/archives/"):
                        resolved_loose = pack_dir / rel
                        break
                    resolved_loose = _resolve_pack_loose_file(pack_dir, rel)
                    if resolved_loose is not None:
                        break
                if resolved_loose is None or not resolved_loose.is_file():
                    problems.append(
                        f"loose/materialized asset missing on disk: {rel_candidates[0]!r} (status={status!r})"
                    )
                else:
                    checked_loose += 1

    if negative_statuses:
        raise FinalClosureError(
            "asset manifest contains negative/failed resource states (B07): "
            + str(negative_statuses[:10])
        )
    if problems:
        raise FinalClosureError(
            "resource/archive closure check failed (B07/B11):\n"
            + "\n".join(f"  - {p}" for p in problems[:25])
        )

    return {
        "archive_count": len(verified_archive_summaries),
        "archives": verified_archive_summaries,
        "asset_manifest_count": len(asset_manifest_entries),
        "checked_archive_entries": checked_archive_entries,
        "checked_loose_assets": checked_loose,
    }


def validate_published_closure(
    *,
    pack_dir: Path,
    manifest_obj: Dict[str, Any],
    asset_manifest_entries: Sequence[Dict[str, Any]],
    name_dependency: Optional[Dict[str, Any]] = None,
    name_resource_name: str,
) -> Dict[str, Any]:
    """Run B06/B07/B11 unified final closure checks immediately before writing manifest.json."""
    resolved_pack = Path(pack_dir).resolve()
    _verify_pack_tree(resolved_pack)

    name_arch = resolved_pack / "assets" / "archives" / name_resource_name
    if name_dependency is not None:
        required = bool(name_dependency.get("required"))
        if required and not name_arch.is_file():
            raise FinalClosureError(
                f"Name closure requires {name_resource_name}, but {name_arch} was not written"
            )
        if not required and name_arch.exists():
            raise FinalClosureError(
                f"Name closure marks {name_resource_name} unnecessary, but orphan archive exists at {name_arch}"
            )

    resource_summary = _verify_asset_statuses_and_archives(
        pack_dir=resolved_pack,
        manifest_obj=manifest_obj,
        asset_manifest_entries=asset_manifest_entries,
    )
    return {
        "ok": True,
        "schema": "aio.cmx2.final-closure.v1",
        "name_archive_required": (bool(name_dependency.get("required")) if name_dependency else None),
        "name_prepared_indices": list((name_dependency or {}).get("prepared_indices") or []),
        **resource_summary,
    }
