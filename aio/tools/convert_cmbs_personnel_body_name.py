#!/usr/bin/env python3
"""Convert the captured result-2 body-name payload and materialize its MDS family."""
from __future__ import annotations

import argparse
import json
import shutil
import struct
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SOURCE_BASE = 0xB60634
HOST_BASE = 0xB686C4
STRIDE = 0x44
PAYLOAD_BYTES = 0x40
TARGET_STEM_PREFIX = "aio_cmbs_"


def _load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _body_rows(capture: dict[str, Any], base: int) -> list[dict[str, Any]]:
    scan = capture["appearance_native_key_reader_scan"]
    observed = {row["body_name_index_u32"] for row in scan["entries"]}
    windows = scan["referenced_body_name_consumer_windows"]
    if (int(windows["base"], 16) != base or windows["stride_bytes"] != STRIDE
            or windows["read_length_bytes"] != STRIDE):
        raise ValueError("body-name indexed-window geometry changed")
    rows = windows["entries"]
    if (len(rows) != len(observed)
            or {row["index"] for row in rows} != observed):
        raise ValueError("body-name windows do not cover the native appearance reader indices")
    checked = []
    for position, row in enumerate(rows):
        index = row["index"]
        address = base + index * STRIDE
        raw = bytes.fromhex(row["raw_hex"])
        prefix = bytes.fromhex(row["preceding_4byte_window_hex"])
        if (type(index) is not int or row.get("status") != "captured"
                or int(row["address"], 16) != address
                or row.get("read_length_bytes") != STRIDE or len(raw) != STRIDE
                or int(row["preceding_4byte_window_address"], 16) != address - 4
                or len(prefix) != 4 or struct.unpack("<I", prefix)[0] != index):
            raise ValueError("body-name prefix or consumer-window geometry changed")
        checked.append({"index": index, "position": position, "raw": raw,
                        "payload": raw[:PAYLOAD_BYTES], "prefix": prefix})
    by_index = {row["index"]: row for row in checked}
    for row in checked:
        following = by_index.get(row["index"] + 1)
        if following is not None and row["raw"][PAYLOAD_BYTES:] != following["prefix"]:
            raise ValueError("body-name +0x40 no longer matches the next external index")
    return checked


def _ascii_field(raw: bytes, offset: int, width: int) -> str:
    field = raw[offset:offset + width]
    if len(field) != width or b"\0" not in field:
        raise ValueError("body-name fixed string field is unavailable or unterminated")
    return field.split(b"\0", 1)[0].decode("ascii")


def build_personnel_body_name_projection(
    root: Path = ROOT, *, body_catalog: dict[str, Any],
    body_catalog_ref: str, body_directory: Path | None = None,
    target_name_index: int | None = None, materialize_aliases: bool = False,
) -> dict[str, Any]:
    root = Path(root).resolve()
    source = _load(root / "analysis/porting_wave55_native_cmbs.json")
    host = _load(root / "analysis/porting_wave55_native_cmsf2.json")
    if (source.get("program") != "cmbs_unpacked.exe"
            or host.get("program") != "CM Shock Force 2.exe"):
        raise ValueError("unexpected native program identities")
    source_rows = _body_rows(source, SOURCE_BASE)
    host_rows = _body_rows(host, HOST_BASE)
    prefix = next(row for row in source["appearance_native_key_reader_scan"]["entries"]
                  if row["reader_index"] == 2)
    if prefix["redirect_u32"] != 2:
        raise ValueError("this scoped body conversion requires source result-2 self redirection")
    source_index = prefix["body_name_index_u32"]
    source_row = next(row for row in source_rows if row["index"] == source_index)
    raw = source_row["payload"]
    source_stem = _ascii_field(raw, 0, 0x30)
    suffix = _ascii_field(raw, 0x30, 0x10)
    # Only the captured empty suffix path is approved. Nonempty suffixes feed
    # another bitmap lookup and require their own asset-family conversion.
    if suffix:
        raise ValueError("nonempty body-name skin suffix needs an explicit resource mapping")
    if (body_catalog.get("source_title") != "CMBS"
            or body_catalog.get("target_title") != "CMSF2"):
        raise ValueError("unexpected body catalog provenance")
    identity = [row for row in body_catalog["source_identity_chains"]
                if row["source_outer_result_index"] == 2]
    if len(identity) != 1 or identity[0]["source_body_stem"] != source_stem:
        raise ValueError("source result-2 body catalog identity differs from native data")
    target_stem = TARGET_STEM_PREFIX + source_stem
    encoded = target_stem.encode("ascii")
    if len(encoded) >= 0x30:
        raise ValueError("body alias does not fit the native 48-byte stem field")
    target_payload = encoded + b"\0" * (0x30 - len(encoded)) + raw[0x30:0x40]
    used_host_indices = {row["index"] for row in host_rows}
    if target_name_index is not None:
        if (type(target_name_index) is not int or not 0 <= target_name_index <= 0xFFFFFFFF
                or target_name_index in used_host_indices):
            raise ValueError("target body-name index must not replace a reader-observed native row")

    family = []
    bases = [row for row in body_catalog["source_assets_materialized"]
             if row["source_body_stem"] == source_stem]
    if len(bases) != 1 or bases[0]["source_lookup_key"] != source_stem + ".mds":
        raise ValueError("this scoped body family requires exactly the captured unnumbered base MDS")
    family.append(("source_assets_materialized",
                   body_catalog["source_assets_materialized"].index(bases[0]), bases[0], ""))
    for row in body_catalog["lod_mds_candidates"]:
        if (row["selected_base_candidate"] == source_stem
                and row.get("selected_source_match") is not None
                and not row.get("output_relative_path")):
            raise ValueError("a selected source body LOD was not materialized")
    lods = [(i, row) for i, row in enumerate(body_catalog["lod_mds_candidates"])
            if row["selected_base_candidate"] == source_stem
            and row.get("output_relative_path")]
    ordinals = [row["lod_ordinal"] for _, row in lods]
    if sorted(ordinals) != list(range(1, len(ordinals) + 1)):
        raise ValueError("materialized body LODs must retain their contiguous native ordinals")
    for i, row in lods:
        suffix_part = "-lod-" + str(row["lod_ordinal"])
        if (row["native_generated_suffix"] != suffix_part
                or row["source_lookup_key"] != source_stem + suffix_part + ".mds"):
            raise ValueError("body LOD alias would change the native filename family")
        family.append(("lod_mds_candidates", i, row, suffix_part))

    if materialize_aliases and body_directory is None:
        raise ValueError("current body_directory is required for alias materialization")
    directory = Path(body_directory).resolve() if body_directory is not None else None
    aliases = []
    for section, position, row, suffix_part in family:
        if (row.get("source_parse_status") != "PARSED_SOURCE_STRUCTURE_ONLY"
                or row.get("source_parse_consumed_bytes") != row.get("size_bytes")
                or row.get("source_parse_payload_size") != row.get("size_bytes")):
            raise ValueError("body alias requires a complete parse of the selected source MDS")
        relative = Path("aliases/models") / (target_stem + suffix_part + ".mds")
        materialized = False
        if materialize_aliases:
            source_file = (directory / row["output_relative_path"]).resolve()
            target_file = (directory / relative).resolve()
            if (not source_file.is_relative_to(directory)
                    or not target_file.is_relative_to(directory)
                    or source_file.stat().st_size != row["size_bytes"]):
                raise ValueError("body materialization path/size is inconsistent with its catalog")
            target_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source_file, target_file)
            materialized = True
        aliases.append({
            "source_catalog_ref": f"{body_catalog_ref}#/{section}/{position}",
            "source_parse_ref": row["source_parse_ref"],
            "source_lookup_key": row["source_lookup_key"],
            "target_lookup_key": target_stem + suffix_part + ".mds",
            "target_relative_path": relative.as_posix(),
            "size_bytes": row["size_bytes"], "materialized_in_current_pack": materialized,
            "payload_transformation": "exact source MDS bytes; filename alias only",
        })
    return {
        "schema": "aio.cmx2.personnel-body-name-projection.wave63.v1",
        "source_title": "CMBS", "target_title": "CMSF2", "runtime_ready": False,
        "source_appearance_result_id": 2, "source_body_name_index": source_index,
        "source_body_stem": source_stem, "target_body_stem": target_stem,
        "target_name_index": target_name_index, "target_row_registered": False,
        "target_native_index_prefix_hex": (
            struct.pack("<I", target_name_index).hex() if target_name_index is not None else None),
        "target_payload_bytes": PAYLOAD_BYTES, "target_payload_hex": target_payload.hex(),
        "body_name_payload_conversion_complete": True,
        "stem_field_bytes": 0x30, "skin_suffix_field_bytes": 0x10,
        "skin_suffix": {"source": suffix, "target": "", "status": "empty sentinel preserved"},
        "source_capture_ref": (
            "analysis/porting_wave55_native_cmbs.json#/appearance_native_key_reader_scan/"
            f"referenced_body_name_consumer_windows/entries/{source_row['position']}"),
        "layout": {"stride_bytes": STRIDE, "preceding_index_bytes": 4,
                   "consumer_payload_bytes": PAYLOAD_BYTES,
                   "captured_plus_0x40": "following row index; excluded from payload"},
        "reader_observed_host_name_indices": sorted(used_host_indices),
        "aliases": aliases,
        "summary": {"body_name_payloads": 1, "alias_files": len(aliases),
                    "materialized_alias_files": sum(row["materialized_in_current_pack"] for row in aliases),
                    "complete_host_personnel_profiles_emitted": 0},
        "limits": [
            "Reader-derived name indices are not a capacity or free-row claim.",
            "An explicit target index is an unregistered binding; no index is allocated by this converter.",
            "MDS bytes and internal names are preserved; a structural source parse does not prove CMSF2 rendering.",
            "Aliases remain in the offline personnel-body directory; no installation archive or deployment is produced.",
        ],
    }


FAMILIES_SCHEMA = "aio.cmx2.personnel-body-name-families.v1"


def build_personnel_body_name_families(
    appearance_rows: dict[str, Any], *, appearance_rows_ref: str,
    native_rows: int = 18,
) -> dict[str, Any]:
    """Build the pack-level multi-family body-name document from converted rows.

    The rows come from the appearance producer's already-converted
    ``private_body_name_rows`` so the families are exactly the ones the pack's
    appearance rows demand -- never a fixed list. Each family keeps its source
    stem, its allocated local index and the full MDS alias family (base plus
    contiguous numbered LODs) whose files the pack stage already ships.

    The loader accepts this document as ``data/personnel_body_name_projection.json``
    (schema ``aio.cmx2.personnel-body-name-families.v1``) and registers every row;
    it verifies each family's alias files exist in the pack before publishing the
    name, so a name can never resolve to a missing body resource.
    """
    if appearance_rows.get("schema") != "aio.cmx2.personnel-appearance-private-rows.v1":
        raise ValueError(
            f"appearance rows {appearance_rows_ref} is not "
            f"aio.cmx2.personnel-appearance-private-rows.v1")
    if appearance_rows.get("source_title") != "CMBS" or appearance_rows.get("target_title") != "CMSF2":
        raise ValueError("unexpected appearance-row provenance")
    source_rows = appearance_rows.get("private_body_name_rows") or []
    expected_next = native_rows
    families = []
    for position, row in enumerate(source_rows):
        if not isinstance(row, dict):
            raise ValueError(f"body-name row {position} is not an object")
        index = row.get("target_name_index")
        stem = row.get("target_stem")
        payload_hex = row.get("payload_hex")
        aliases = row.get("aliases") or []
        if type(index) is not int or index != expected_next:
            raise ValueError(
                f"body-name row {position} carries index {index!r}; the appearance producer "
                f"must allocate contiguous indices from {native_rows}")
        if not isinstance(stem, str) or not stem:
            raise ValueError(f"body-name row {position} has no target stem")
        if not isinstance(payload_hex, str):
            raise ValueError(f"body-name row {position} has no payload")
        if not isinstance(aliases, list) or not aliases:
            raise ValueError(
                f"body-name row {position} ({stem}) ships no MDS alias family; a name row "
                "without its source body resource must not be published")
        names = sorted(alias.get("target_lookup_key") for alias in aliases
                       if isinstance(alias, dict))
        if len(names) != len(aliases):
            raise ValueError(f"body-name row {position} has a malformed alias entry")
        base = stem + ".mds"
        lods = {}
        for name in names:
            if not isinstance(name, str) or not name.startswith(stem):
                raise ValueError(
                    f"body-name row {position} alias {name!r} does not name its stem {stem!r}")
            if name == base:
                continue
            prefix = stem + "-lod-"
            if not name.startswith(prefix) or not name.endswith(".mds"):
                raise ValueError(
                    f"body-name row {position} alias {name!r} is neither the base MDS nor a "
                    "numbered LOD")
            number = name[len(prefix):-len(".mds")]
            if not number.isdigit() or number != str(int(number)) or int(number) < 1:
                raise ValueError(
                    f"body-name row {position} alias {name!r} is not a canonical LOD number")
            lods[int(number)] = name
        if base not in names:
            raise ValueError(f"body-name row {position} ships no base MDS {base}")
        if sorted(lods) != list(range(1, len(lods) + 1)):
            raise ValueError(
                f"body-name row {position} LOD aliases are not contiguous from LOD 1")
        families.append({
            "target_name_index": index,
            "target_stem": stem,
            "source_stem": row.get("source_stem"),
            "payload_size_bytes": row.get("payload_size_bytes", 64),
            "payload_hex": payload_hex,
            "base_request": base,
            "lod_requests": [lods[number] for number in sorted(lods)],
            "aliases": aliases,
        })
        expected_next += 1
    if not families:
        raise ValueError(
            f"appearance rows {appearance_rows_ref} carry no converted body-name family")
    return {
        "schema": FAMILIES_SCHEMA,
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "body_name_row_count": len(families),
        "native_reader_rows": native_rows,
        "source_appearance_rows_ref": appearance_rows_ref,
        "body_name_rows": families,
        "loader_contract": (
            "PakLoader::RegisterPersonnelBodyNameRows registers every row, verifies the base and "
            "numbered LOD .mds files exist in the pack's assets/personnel_body, and assigns each "
            "row the pack-local index the producer declared. A family whose alias family is not "
            "shipped refuses the load instead of publishing a dead name."),
        "runtime_ready": False,
        "limits": [
            "A registered name row proves the source body resource is requested by name; it does "
            "not prove CMSF2 rendering, skeleton or material compatibility.",
            "No host body is substituted for a source family.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--body-catalog", type=Path)
    parser.add_argument("--body-catalog-ref")
    parser.add_argument("--target-name-index", type=int)
    parser.add_argument("--materialize-aliases", action="store_true")
    parser.add_argument("--appearance-private-rows", type=Path,
                        help="converted appearance private rows; builds the multi-family "
                             "pack-level document data/personnel_body_name_projection.json")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    if args.appearance_private_rows:
        if args.body_catalog or args.target_name_index is not None:
            raise ValueError("--appearance-private-rows cannot be combined with the "
                             "single-body options")
        result = build_personnel_body_name_families(
            _load(args.appearance_private_rows),
            appearance_rows_ref=args.appearance_private_rows.as_posix())
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n",
                               encoding="utf-8")
        print(json.dumps({
            "body_name_rows": result["body_name_row_count"],
            "families": {row["target_stem"]: {"index": row["target_name_index"],
                                              "base": row["base_request"],
                                              "lods": len(row["lod_requests"])}
                         for row in result["body_name_rows"]}}))
        return 0
    if not args.body_catalog:
        raise ValueError("--body-catalog is required unless --appearance-private-rows is given")
    result = build_personnel_body_name_projection(
        body_catalog=_load(args.body_catalog),
        body_catalog_ref=args.body_catalog_ref or args.body_catalog.as_posix(),
        body_directory=args.body_catalog.parent, target_name_index=args.target_name_index,
        materialize_aliases=args.materialize_aliases)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result["summary"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
