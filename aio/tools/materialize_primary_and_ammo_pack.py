#!/usr/bin/env python3
"""Materialize the primary and ammo native row documents for one isolated pack.

The documents are *pack inputs*.  Every path is explicit: the CLI has no
default that writes into an installed or fixture pack, and it refuses any output
under ``mods/`` (that tree belongs to the game installation, not to a producer
run).  The documents keep the schemas their loader reads
(``aio.primary-native-rows.v1`` / ``aio.ammo-native-rows.v2``), so no provenance
key can be added inside them; the run report carries the provenance instead.
Ammo rows are v2 because a private row's +0x14 may now carry a pack-local
descriptor reference; there is no v1 emission path or compatibility shim.

Ammo rows come from ``aio.tools.ammo_row_crosswalk`` unchanged: the mixed
native-reuse / private / blocked decision, the shadow id domain and the blocked
reasons all stay with that producer.  ``--source-export-dir`` is forwarded to it
so the source rows can come from the canonical unified export; the accepted
keyword set is read from ``build_documents`` itself, so a producer-side input
addition reaches this tool without a second copy of the argument list.

Beside the Ammo rows this tool writes the producer's ``aio.ammo-private-descriptors.v1``
document (default ``ammo_private_descriptor_rows.json`` next to
``--ammo-native-out``).  It carries one host-layout private descriptor row per
source descriptor whose Name text conflicts with the host descriptor, and the
private Ammo rows that use it carry ``PRIVATE_DESCRIPTOR_REFERENCE_BASE + ordinal``
at +0x14.  The runtime, not this producer, assigns the cross-pack union descriptor
index and rewrites that reference; no append index is baked in here.

``--ammo-demand-out-dir`` is the demand-driven Ammo mode: it runs
``aio.tools.produce_root_ammo_records`` from one ``--ammo-demand-inputs`` JSON
(option -> value) so the request set comes from the declared roots and the native
rows, private descriptors, counter categories and private 0x28 model views are
derived from that same run.  With ``--shared-view-dir`` the mode also verifies every
private view's token against the shared view producer's registry and
``pack_asset_index``, including the staged model bytes; a view without an indexed,
byte-verified asset is a failure, not a mapped flag.  The static
``--ammo-native-out`` mode stays for evidence crosswalks and cannot be combined
with it.

The primary document is the *legacy 56-row fixture* path.  Its producer
asserts 56 source rows, rewrites +0x00 with the enumeration index, derives the
host persistent key as ``3001 + i`` and truncates each source row to 512 bytes.
That is a fixture definition, not a general primary conversion, so the CLI
demands an explicit ``--primary-source`` and reports the scope it wrote.

Station artifacts: the PE-direct refresh prepares one
``aio.station-private-descriptors.v2`` document for the private station
classes and projects it to ``aio.cmx2.station-descriptor-rows.v1``.  The
descriptor ids considered are the ones ``source_station_records`` publishes as
private-row candidates, so class rules stay with that producer.  Class-11
(APS) rows keep the source payload verbatim and select a proven 0x30-byte
parameter row.  Class-1 (primary-selector) rows are emitted only when
``--primary-row-bindings`` names a complete private primary row: the payload
DWORD's low 16 bits become that row's reference tag
(``0x8000 + physical ordinal - 118``) so the class-1 factory's exact tag
resolver reaches the appended row, while the physical ordinal, the persistent
key and the native alias cells are never written into the payload.  Class-14
(scalar) rows carry the source payload verbatim plus the producer's own
``class14_scalar`` block and no payload index or primary binding.
"""
from __future__ import annotations

import argparse
import hashlib
import inspect
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ammo_row_crosswalk  # noqa: E402  (sibling module in aio/tools)
import produce_root_ammo_records  # noqa: E402  (demand-driven Ammo producer)

# Same band the vehicle row's station keys carry; kept here as a literal so the
# report stays readable without importing the vehicle converter.
PRIVATE_STATION_DESCRIPTOR_REFERENCE_BASE = 0x41000000

PRIMARY_DOCUMENT_SCOPE = {
    "schema": "aio.primary-native-rows.v1",
    "producer": "materialize_primary_rows",
    "row_count_expected": 56,
    "host_row_stride_bytes": 512,
    "index_field": "+0x00 rewritten with the source enumeration index",
    "persistent_key_rule": "3001 + index",
    "source_bytes": "first 512 bytes of each source row",
    "generic_primary_conversion": False,
    "note": (
        "fixture definition only: the row id is the enumeration index and the "
        "persistent key is a fixed arithmetic band, so this document must not be "
        "read as proof that an arbitrary source primary row converts"),
}


def materialize_primary_rows(cmbs_wave55_path: Path, bindings_dir: Path,
                             output_path: Path) -> dict:
    with open(cmbs_wave55_path, "r", encoding="utf-8") as f:
        cmbs_data = json.load(f)

    entries = cmbs_data["primary_native_key_reader_rows"]["entries"]
    assert len(entries) == 56, f"Expected 56 primary entries, got {len(entries)}"

    # Read model name bindings if present
    model_name_path = bindings_dir / "primary_model_name_field_bindings.json"
    model_name_updates = {}
    if model_name_path.exists():
        with open(model_name_path, "r", encoding="utf-8") as f:
            mn_data = json.load(f)
            for proj in mn_data.get("primary_field_projections", []):
                s_idx = proj["source_primary_index"]
                fields = proj.get("fields", [])
                for fld in fields:
                    offset = fld["target_offset_bytes"]
                    raw_hex = fld.get("planned_host_raw_hex")
                    if raw_hex:
                        model_name_updates.setdefault(s_idx, []).append((offset, bytes.fromhex(raw_hex)))

    out_rows = []
    for i, entry in enumerate(entries):
        raw_hex = entry["raw_hex"]
        source_bytes = bytearray(bytes.fromhex(raw_hex)[:512])
        assert len(source_bytes) == 512

        # 1. Update index at 0..3 (little-endian uint32)
        source_bytes[0:4] = i.to_bytes(4, "little")

        # 2. Assign host_persistent_key (3001 + i) at 4..7 (little-endian uint32)
        host_persistent_key = 3001 + i
        source_bytes[4:8] = host_persistent_key.to_bytes(4, "little")

        # 3. Apply model name updates if available
        if i in model_name_updates:
            for offset, val_bytes in model_name_updates[i]:
                if offset + len(val_bytes) <= 512:
                    source_bytes[offset:offset + len(val_bytes)] = val_bytes

        # Verify key at 4..7 matches host_persistent_key
        embedded_key = int.from_bytes(source_bytes[4:8], "little")
        assert embedded_key == host_persistent_key

        out_rows.append({
            "host_persistent_key": host_persistent_key,
            "raw_hex": source_bytes.hex()
        })

    doc = {
        "schema": "aio.primary-native-rows.v1",
        "host_row_stride_bytes": 512,
        "complete_host_records": True,
        "rows": out_rows
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2)

    return {
        "primary_rows_emitted": len(out_rows),
        "first_key": 3001,
        "last_key": 3056,
        "primary_source": str(cmbs_wave55_path),
        "model_name_bindings": str(model_name_path) if model_name_path.exists() else None,
        "scope": PRIMARY_DOCUMENT_SCOPE,
    }


def _ammo_build_kwargs(repo_root: Path, inputs_path: Path | None,
                       source_export_dir: Path | None) -> tuple[dict, list[str]]:
    """Resolve ``ammo_row_crosswalk.build_documents`` keyword arguments.

    ``DEFAULT_PATHS`` stays the base; ``--ammo-inputs`` (a JSON object of
    keyword -> path) overrides individual entries.  The accepted keyword set is
    taken from the producer's own signature, so an input the producer adds later
    is passed through here instead of being silently dropped.
    """
    paths = {name: str(repo_root / rel)
             for name, rel in ammo_row_crosswalk.DEFAULT_PATHS.items()}
    if inputs_path is not None:
        overrides = json.loads(inputs_path.read_text(encoding="utf-8-sig"))
        if not isinstance(overrides, dict):
            raise SystemExit(f"--ammo-inputs must hold a JSON object: {inputs_path}")
        paths.update({str(k): str(v) for k, v in overrides.items()})

    accepted = inspect.signature(ammo_row_crosswalk.build_documents).parameters
    kwargs = {key: value for key, value in paths.items() if key in accepted}
    ignored = sorted(set(paths) - set(kwargs))

    if source_export_dir is not None:
        if "source_export_dir" not in accepted:
            raise SystemExit(
                "ammo_row_crosswalk.build_documents does not accept source_export_dir; "
                "the canonical export input is not wired in the ammo producer yet")
        kwargs["source_export_dir"] = str(source_export_dir)
    return kwargs, ignored


def materialize_ammo_rows(
    output_path: Path,
    crosswalk_path: Path | None = None,
    repo_root: Path | None = None,
    *,
    inputs_path: Path | None = None,
    source_export_dir: Path | None = None,
    private_descriptors_path: Path | None = None,
) -> dict:
    """Build ``ammo_native_rows.json`` from the CMBS->CMSF2 ammo row crosswalk.

    Shadow ids/keys and every rewritten field come from aio.tools.ammo_row_crosswalk;
    no id arithmetic or active-row range is assumed here.  Rows the crosswalk decides
    as ``native_row_reused`` are the host's own rows and are deliberately *not* packed;
    the document may therefore be empty, which the loader reads as "no private ammo
    table to install" rather than as a missing input.  Blocked records keep their
    reserved shadow id but are never emitted as private rows.  The Ammo document
    is ``aio.ammo-native-rows.v2``; the companion ``aio.ammo-private-descriptors.v1``
    document is written beside it (or to ``private_descriptors_path``) and carries
    the one host-layout private descriptor row each name-conflicting source
    descriptor needs.  No union descriptor index is assigned here.
    """
    root = repo_root or Path(__file__).resolve().parent.parent.parent
    kwargs, ignored = _ammo_build_kwargs(root, inputs_path, source_export_dir)
    crosswalk, native = ammo_row_crosswalk.build_documents(**kwargs)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(native, f, indent=2)
    if crosswalk_path is not None:
        crosswalk_path.parent.mkdir(parents=True, exist_ok=True)
        with open(crosswalk_path, "w", encoding="utf-8") as f:
            json.dump(crosswalk, f, indent=2)
    private_descriptors = crosswalk["private_descriptors"]
    if private_descriptors_path is not None:
        private_descriptors_path.parent.mkdir(parents=True, exist_ok=True)
        with open(private_descriptors_path, "w", encoding="utf-8") as f:
            json.dump(private_descriptors, f, indent=2)

    ids = [r["host_ammo_id"] for r in native["rows"]]
    reuse = crosswalk["native_reuse"]
    result = {
        "ammo_rows_emitted": len(native["rows"]),
        "native_rows_schema": native["schema"],
        "private_row_count": len(native["rows"]),
        "native_reused_count": reuse["reused_row_count"],
        "native_reused": [
            {"source_id": entry["source_id"], "host_ammo_id": entry["host_ammo_id"]}
            for entry in reuse["reused"]
        ],
        "shadow_base": ammo_row_crosswalk.SHADOW_BASE,
        "first_id": min(ids) if ids else None,
        "last_id": max(ids) if ids else None,
        "closure_size": crosswalk["closure"]["count"],
        "blocked": crosswalk["status_counts"].get("blocked", 0),
        "private_descriptors": {
            "schema": private_descriptors["schema"],
            "path": str(private_descriptors_path) if private_descriptors_path is not None else None,
            **private_descriptors["summary"],
            "reference_base": "0x%08X" % ammo_row_crosswalk.PRIVATE_DESCRIPTOR_REFERENCE_BASE,
            "index_allocation": "runtime_cross_pack_union",
        },
        "native_rows_path": str(output_path),
        "crosswalk_path": str(crosswalk_path) if crosswalk_path is not None else None,
        "build_documents_kwargs": {k: str(v) for k, v in kwargs.items()},
        "ignored_input_keys": ignored,
        "mode": "static_crosswalk",
        "model_selector_blocked_ids": sorted(
            int(record["source_id"]) for record in crosswalk.get("records") or []
            if "blocked:model_selector_map" in (record.get("reasons") or [])),
        "private_model_views": {"row_count": 0,
                                "document": "not produced by the static crosswalk"},
        "rule": ("the static crosswalk classifies model selectors only; the duplicate-view "
                 "sibling rule and the private 0x28 view allocation need the root-driven run. "
                 "A pack must take --ammo-demand-out-dir (produce_root_ammo_records) plus the "
                 "shared view producer's assets, not this document"),
    }
    if "source_input" in crosswalk:
        result["source_input"] = crosswalk["source_input"]
    return result


AMMO_ROOT_DOCUMENTS = (
    "ammo_native_rows.json",
    "ammo_private_descriptor_rows.json",
    "ammo_crosswalk.json",
    "ammo_private_model_views.json",
    "ammo_private_counter_categories.json",
    "ammo_model_view_row_coherence.json",
    "ammo_request_selection.json",
    "ammo_producer_report.json",
)


def materialize_root_ammo_documents(out_dir: Path, inputs_path: Path) -> dict:
    """Run the root-driven Ammo producer so one demand set yields every document.

    ``inputs_path`` is a JSON object of ``produce_root_ammo_records`` option name ->
    value (paths as strings, repeatable options as arrays, flags as ``true``).  The
    producer derives the request set from the declared roots, resolves the model and
    counter domains the closure actually uses, and writes the seven co-emitted
    documents.  This is the mode a pack must use when its Ammo rows are a formation
    demand rather than a title-wide evidence crosswalk: a private row, its private
    descriptor, its counter category and its 0x28 model-view row then come from one
    allocation instead of four separate files.
    """
    payload = json.loads(Path(inputs_path).read_text(encoding="utf-8-sig"))
    if not isinstance(payload, dict):
        raise SystemExit(f"--ammo-demand-inputs must hold a JSON object: {inputs_path}")
    if "out_dir" in payload:
        raise SystemExit(
            "--ammo-demand-inputs must not carry out_dir; --ammo-demand-out-dir names it")
    argv: list[str] = ["--out-dir", str(out_dir)]
    for key in sorted(payload):
        value = payload[key]
        flag = "--" + str(key).replace("_", "-")
        if isinstance(value, bool):
            if value:
                argv.append(flag)
            continue
        if value is None:
            continue
        if isinstance(value, list):
            for item in value:
                argv.extend([flag, str(item)])
            continue
        argv.extend([flag, str(value)])
    returncode = produce_root_ammo_records.main(argv)
    present = {name: str(out_dir / name) for name in AMMO_ROOT_DOCUMENTS
               if (out_dir / name).is_file()}
    missing = [name for name in AMMO_ROOT_DOCUMENTS if name not in present]
    return {
        "mode": "root_driven",
        "out_dir": str(out_dir),
        "inputs": str(inputs_path),
        "returncode": int(returncode),
        "documents": present,
        "missing_documents": missing,
        "rule": ("the root producer's request set is the only id source; the rows, private "
                 "descriptors, counter categories and 0x28 model views are derived from it "
                 "in one run"),
    }


def verify_root_ammo_model_views(out_dir: Path, shared_view_dir: Path,
                                 registry_path: Path | None = None) -> dict:
    """Check the demand run's private views against the shared view pack assets.

    The registry defaults to the one the shared view producer wrote into
    ``shared_view_dir/data``: that is the document the pack ships, so verifying
    against it proves the rows, the registry and the staged ``.mdr`` files are one
    chain.  The producer's own verifier owns the rules; this wrapper only reads the
    two documents and forwards the shared directory.
    """
    shared_view_dir = Path(shared_view_dir)
    registry_path = (Path(registry_path) if registry_path is not None
                     else shared_view_dir / "data" / "ammo_model_view_asset_registry.json")
    if not registry_path.is_file():
        raise SystemExit(
            f"Ammo model-view chain check needs the shared registry: {registry_path}")
    model_views_path = Path(out_dir) / "ammo_private_model_views.json"
    if not model_views_path.is_file():
        raise SystemExit(f"Ammo model-view chain check needs {model_views_path}")
    model_views = json.loads(model_views_path.read_text(encoding="utf-8-sig"))
    registry, _meta = produce_root_ammo_records.load_model_asset_registry(registry_path)
    return produce_root_ammo_records.verify_model_view_chain(
        model_views, registry, shared_view_dir)


STATION_PACK_SCHEMA = "aio.cmx2.station-descriptor-rows.v1"
STATION_PACK_PAYLOAD_BYTES = 24
STATION_PACK_ROW_BYTES = 28
STATION_PACK_REFERENCE_BASE = 0x41000000
STATION_PACK_HOST_PREFIX_ROWS = 109
STATION_PACK_HOST_TABLE_END_VA = 0x00B8F35C
HOST_VEHICLE_RECORD_STRIDE = 0x24F8
# Classes a private row may carry.  Class 11 (APS) rows use the payload index as
# a proven parameter-row selector; class 1 (primary-selector) rows replace the
# payload low 16 bits with the primary reference tag and have no parameter row.
# Class 14 rows are scalar rows: their classification block is produced by
# source_station_records and is only carried through here.  Class 2 (launcher)
# rows carry a source smallarm id whose +0x0E DWORD is replaced by the same-run
# smallarm union's dense index; the binding and the untouched source payload are
# produced by source_station_records from the union document passed here.
# Class 12 rows carry the source 24 payload bytes verbatim: their payload index
# addresses a 0x10-byte table both titles read, and the producer emits the row
# only when both images prove the table rows at that index are equal, so the
# wrapper only re-checks that equality block and the payload.
# Class 3 (mortar) rows carry the source profile index in the payload +0x0E DWORD
# replaced by 0x4D000000|source profile id; the standalone mortar profile union
# binds that tag to the union row it assigned, and the same-run profile document
# passed here proves the descriptor names a converted profile.
STATION_PACK_PRIVATE_CLASSES = (1, 2, 3, 5, 11, 12, 14)
STATION_PACK_APS_CLASS = 11
STATION_PACK_CLASS1_CLASS = 1
STATION_PACK_CLASS2_CLASS = 2
STATION_PACK_CLASS3_CLASS = 3
STATION_PACK_CLASS5_CLASS = 5
STATION_PACK_CLASS12_CLASS = 12
STATION_PACK_CLASS14_CLASS = 14
# The class-5 pool reference tag a private descriptor payload +0x0E carries
# until the runtime pool union binds the assigned pool row (the module constant
# is station_payload_domain.CLASS5_POOL_REFERENCE_BASE).
STATION_PACK_CLASS5_POOL_REFERENCE_BASE = 0x4E000000
STATION_PACK_CLASS5_POOL_REFERENCE_MASK = 0x00FFFFFF
STATION_PACK_CLASS5_POOL_DOCUMENT_SCHEMA = "aio.cmx2.grenade-class5-pool.v1"
# The class-3 mortar reference tag a private descriptor payload +0x0E carries
# until the runtime profile union binds the assigned union row (the module
# constants are station_mortar_union.h's MORTAR_PROFILE_REFERENCE_BASE/MASK and
# MORTAR_PROFILE_NATIVE_ROWS).
STATION_PACK_CLASS3_PROFILE_REFERENCE_BASE = 0x4D000000
STATION_PACK_CLASS3_PROFILE_REFERENCE_MASK = 0x00FFFFFF
STATION_PACK_CLASS3_NATIVE_PROFILE_ROWS = 11
STATION_PACK_MORTAR_PROFILE_DOCUMENT_SCHEMA = "aio.cmx2.station-mortar-profiles.v1"
STATION_PACK_CLASS2_UNION_SCHEMA = "aio.cmx2.smallarm-union.v1"
STATION_PACK_CLASS2_UNION_NATIVE_ROWS = 31
# The source vehicle table's proven extent (0x00C4F020, 0x26A8-byte rows); the
# class-2 candidate scan walks exactly these rows' 20-slot station lists.
SOURCE_VEHICLE_ROW_COUNT = 89
STATION_PACK_PAYLOAD_DWORD_OFFSET_IN_PAYLOAD = 0x0E
STATION_PACK_PRIMARY_REFERENCE_TAG_BASE = 0x8000
STATION_PACK_PRIMARY_REFERENCE_ANCHOR_ORDINAL = 118


def _host_station_table(host_exe: Path) -> dict:
    """Read the host 109-row id-first table and its successor boundary.

    Refuses a binary whose table does not match the proven census: row ids must
    equal their index, no row may carry class 11, and the four bytes at
    0x00B8F35C must be zero (row 109 would start there and run into the
    referenced float table at 0x00B8F360).
    """
    import parser_cmbs
    import source_station_records as station

    pe = parser_cmbs.MiniPE(str(host_exe))
    table = pe.read_bytes_at_va(
        station.HOST_STATION_DESCRIPTOR_PHYSICAL_BASE,
        station.HOST_STATION_DESCRIPTOR_ROW_COUNT * STATION_PACK_ROW_BYTES)
    ids = [int.from_bytes(table[i * STATION_PACK_ROW_BYTES:
                                i * STATION_PACK_ROW_BYTES + 4], "little")
           for i in range(station.HOST_STATION_DESCRIPTOR_ROW_COUNT)]
    classes = [int.from_bytes(table[i * STATION_PACK_ROW_BYTES + 4:
                                    i * STATION_PACK_ROW_BYTES + 8], "little")
               for i in range(station.HOST_STATION_DESCRIPTOR_ROW_COUNT)]
    if ids != list(range(station.HOST_STATION_DESCRIPTOR_ROW_COUNT)):
        raise SystemExit(
            f"host table at 0x{station.HOST_STATION_DESCRIPTOR_PHYSICAL_BASE:08X} "
            f"does not carry id == row index; refusing to produce private rows "
            f"for a different host build")
    class11 = [i for i, value in enumerate(classes) if value == 11]
    if class11:
        raise SystemExit(
            f"host table already carries class-11 rows {class11}; the private-row "
            f"path assumes the proven census has none")
    tail = pe.read_bytes_at_va(station.HOST_STATION_DESCRIPTOR_TABLE_END, 4)
    successor = pe.read_bytes_at_va(
        station.HOST_STATION_DESCRIPTOR_SUCCESSOR_TABLE, 24)
    if tail != b"\x00" * 4:
        raise SystemExit(
            f"host bytes at 0x{station.HOST_STATION_DESCRIPTOR_TABLE_END:08X} are "
            f"not zero; the append geometry changed, refusing to bake an index")
    return {
        "project": host_exe.name,
        "size_bytes": host_exe.stat().st_size,
        "sha256": _sha256_file(host_exe),
        "physical_base_va": "0x%08X" % station.HOST_STATION_DESCRIPTOR_PHYSICAL_BASE,
        "class_base_va": "0x%08X" % station.HOST_STATION_DESCRIPTOR_CLASS_BASE,
        "row_count": station.HOST_STATION_DESCRIPTOR_ROW_COUNT,
        "id_equals_index_all_rows": True,
        "class11_row_count": 0,
        "table_end_va": "0x%08X" % station.HOST_STATION_DESCRIPTOR_TABLE_END,
        "table_end_bytes_hex": tail.hex(),
        "successor_table_va": "0x%08X" % station.HOST_STATION_DESCRIPTOR_SUCCESSOR_TABLE,
        "successor_table_head_hex": successor.hex(),
        "in_place_append": "impossible: row 109 starts at 0x%08X and overlaps the "
                           "referenced float table at 0x%08X" % (
                               station.HOST_STATION_DESCRIPTOR_TABLE_END,
                               station.HOST_STATION_DESCRIPTOR_SUCCESSOR_TABLE),
    }


def _station_parameter_rows(source_exe: Path, host_exe: Path) -> dict:
    """Verify the 5x48-byte parameter rows byte-for-byte and return the evidence."""
    import parser_cmbs
    import source_station_records as station

    source_pe = parser_cmbs.MiniPE(str(source_exe))
    host_pe = parser_cmbs.MiniPE(str(host_exe))
    src = source_pe.read_bytes_at_va(
        station.APS_PARAMETER_TABLE_SOURCE_VA, station.APS_PARAMETER_DOMAIN_BYTES)
    host = host_pe.read_bytes_at_va(
        station.APS_PARAMETER_TABLE_HOST_VA, station.APS_PARAMETER_DOMAIN_BYTES)
    if src != host:
        differing = [
            index for index in range(station.APS_PARAMETER_ROWS_PROVEN)
            if src[index * station.APS_PARAMETER_STRIDE:
                   (index + 1) * station.APS_PARAMETER_STRIDE] !=
               host[index * station.APS_PARAMETER_STRIDE:
                    (index + 1) * station.APS_PARAMETER_STRIDE]]
        raise SystemExit(
            "APS parameter rows are not byte-identical between source and host; "
            f"differing rows: {differing}.  No private descriptor row may claim "
            "a byte-verified parameter window")
    return {
        "rows": station.APS_PARAMETER_ROWS_PROVEN,
        "row_bytes": station.APS_PARAMETER_ROW_BYTES,
        "domain_bytes": station.APS_PARAMETER_DOMAIN_BYTES,
        "source_base_va": "0x%08X" % station.APS_PARAMETER_TABLE_SOURCE_VA,
        "host_base_va": "0x%08X" % station.APS_PARAMETER_TABLE_HOST_VA,
        "byte_identical": True,
        "sha256": hashlib.sha256(src).hexdigest(),
        "source_exe_sha256": _sha256_file(source_exe),
        "host_exe_sha256": _sha256_file(host_exe),
    }


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _station_reference_sites(path: Path) -> tuple[list[dict], dict]:
    """Read the converter's rows_index.json and return reference sites.

    Only runnable rows can be installed, so only they may declare sites; a
    blocked row's offsets are reported as skipped instead of being silently
    shipped (the loader would fail on a site whose private vehicle row is absent).
    """
    try:
        document = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise SystemExit(f"cannot read --station-vehicle-sites {path}: {exc}")
    rows = document.get("rows") if isinstance(document, dict) else None
    if not isinstance(rows, list):
        raise SystemExit(
            f"--station-vehicle-sites {path} is not a rows_index.json with a rows array")
    sites: list[dict] = []
    skipped: list[dict] = []
    seen: set[int] = set()
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            raise SystemExit(f"rows_index rows[{index}] is not an object")
        offsets = row.get("station_private_reference_offsets") or []
        if not offsets:
            continue
        vehicle_id = row.get("source_vehicle_id")
        if type(vehicle_id) is not int or vehicle_id <= 0:
            raise SystemExit(
                f"rows_index rows[{index}] declares station references but no "
                f"valid source_vehicle_id")
        if row.get("status") != "runnable":
            skipped.append({
                "source_vehicle_id": vehicle_id,
                "status": row.get("status"),
                "offsets": offsets,
                "reason": "the row is not runnable, so the pack ships no vehicle row "
                          "for it; a site would reference an absent union row",
            })
            continue
        if vehicle_id in seen:
            raise SystemExit(
                f"source_vehicle_id {vehicle_id} appears twice in rows_index")
        normalized = []
        for offset in offsets:
            if type(offset) is not int or offset < 0:
                raise SystemExit(
                    f"rows_index rows[{index}] has a non-integer host offset {offset!r}")
            if offset + 4 > HOST_VEHICLE_RECORD_STRIDE:
                raise SystemExit(
                    f"rows_index rows[{index}] offset +0x{offset:X} is outside the "
                    f"0x{HOST_VEHICLE_RECORD_STRIDE:X} host vehicle row")
            normalized.append(offset)
        seen.add(vehicle_id)
        sites.append({
            "source_vehicle_id": vehicle_id,
            "host_offsets": sorted(set(normalized)),
            "row_ref": f"rows_index#/rows/{index}",
        })
    return sites, {
        "path": str(path),
        "rows": len(rows),
        "sites": len(sites),
        "reference_fields": sum(len(site["host_offsets"]) for site in sites),
        "skipped_non_runnable": skipped,
    }


def _project_station_descriptor_pack_document(
        document: dict, vehicle_sites: list[dict], producers: dict,
        smallarm_union: dict | None = None,
        class5_pool: dict | None = None,
        mortar_profiles: dict[int, dict] | None = None) -> dict:
    """Project ``aio.station-private-descriptors.v2`` to the loader's pack schema.

    ``aio.cmx2.station-descriptor-rows.v1`` is the schema the middleware loader
    reads: each row carries the 24 payload bytes that follow the id plus the
    reference value the vehicle fields already hold.  The loader/installer --
    not this producer -- composes ``[109+i][payload]`` and rewrites the
    0x41000000+ordinal references, so no union index is baked here.

    Three classes share the document and the same ordinal namespace:

    * class 11 (APS): the payload is the source row's 24 bytes verbatim and its
      payload index selects a proven parameter row.
    * class 1 (primary-selector): the payload's low 16 bits are the primary
      reference tag the exact resolver maps to the physical primary ordinal.
      The rest of the payload is still the source row's bytes verbatim.
    * class 14 (scalar): the payload is the source row's 24 bytes verbatim and the
      producer's ``class14_scalar`` block is carried unchanged; the wrapper derives
      no scalar rule of its own.
    * class 5 (vehicle smoke/loadout pool): the source payload's +0x0E DWORD is a
      source pool index; the producer replaced it with ``0x4E000000|pool index``
      and the class-5 pool union binds it to the assigned pool row.  The wrapper
      re-checks that one-DWORD transform against the untouched source payload and
      the same-run pool document (including each pool row's resolved host sound
      identity), never copying a source sound id.
    * class 3 (mortar profile): the source payload's +0x0E DWORD is a source
      class-3 profile index; the producer replaced it with
      ``0x4D000000|source profile id`` and the standalone profile union binds the
      tag to the union row it assigned.  The wrapper re-checks the one-DWORD
      transform and requires the same-run profile document
      (``--station-mortar-profiles``) to convert the descriptor, so a class-3 row
      is never installed without its profile.
    """
    rows: list[dict] = []
    class5_pool_rows: dict[int, dict] = {}
    class5_pool_count = 0
    if class5_pool is not None:
        if class5_pool.get("schema") != STATION_PACK_CLASS5_POOL_DOCUMENT_SCHEMA:
            raise SystemExit(
                f"class-5 pool document declares schema {class5_pool.get('schema')!r}, "
                f"expected {STATION_PACK_CLASS5_POOL_DOCUMENT_SCHEMA}")
        if class5_pool.get("ok") is not True:
            raise SystemExit(
                "class-5 pool document is not a successful conversion: "
                + "; ".join(class5_pool.get("refusal_reasons") or ["no reason recorded"]))
        for entry in class5_pool.get("pool_rows") or []:
            if not isinstance(entry, dict):
                raise SystemExit("class-5 pool document carries a non-object pool row")
            class5_pool_rows[int(entry["source_pool_index"])] = entry
        class5_pool_count = len(class5_pool_rows)
    union_rows_by_index: dict[int, dict] | None = None
    union_entry_count: int | None = None
    if smallarm_union is not None:
        union_native_rows = int(smallarm_union.get("native_rows"))
        union_entry_count = union_native_rows + len(smallarm_union.get("rows") or [])
        union_rows_by_index = {}
        for union_row in smallarm_union.get("rows") or []:
            union_rows_by_index[int(union_row["index"])] = union_row
    for row in document.get("rows") or []:
        payload = bytes.fromhex(row["payload_hex"])
        physical = bytes.fromhex(row["source_physical_row_hex"])
        if len(payload) != STATION_PACK_PAYLOAD_BYTES:
            raise SystemExit(
                f"station private row {row.get('descriptor_ordinal')} does not carry "
                f"a 24-byte payload")
        if len(physical) != STATION_PACK_ROW_BYTES:
            raise SystemExit(
                f"station private row {row.get('descriptor_ordinal')} provenance is "
                f"not the 28-byte physical row")
        if int.from_bytes(physical[0:4], "little") != row["source_descriptor_id"]:
            raise SystemExit(
                f"station private row {row.get('descriptor_ordinal')} provenance id "
                f"does not equal source_descriptor_id")
        row_class = int.from_bytes(physical[4:8], "little")
        if row_class not in STATION_PACK_PRIVATE_CLASSES:
            raise SystemExit(
                f"station private row {row.get('descriptor_ordinal')} class "
                f"{row_class} is not one of {STATION_PACK_PRIVATE_CLASSES}")
        source_payload = physical[4:]
        if row_class == STATION_PACK_APS_CLASS:
            if source_payload != payload:
                raise SystemExit(
                    f"station private row {row.get('descriptor_ordinal')} payload is "
                    f"not the physical row's bytes +0x04..+0x1B")
            payload_index = row["parameter_row_index"]
            if payload_index > 4:
                raise SystemExit(
                    f"station private row {row.get('descriptor_ordinal')} payload "
                    f"index {payload_index} is outside the proven parameter rows")
        elif row_class == STATION_PACK_CLASS1_CLASS:
            tag = row.get("primary_reference_tag")
            binding = row.get("primary_binding") or {}
            if not isinstance(tag, int) or isinstance(tag, bool) or not 0 < tag <= 0xFFFF:
                raise SystemExit(
                    f"class-1 station private row {row.get('descriptor_ordinal')} "
                    f"carries no 16-bit primary reference tag")
            low = STATION_PACK_PAYLOAD_DWORD_OFFSET_IN_PAYLOAD
            if (payload[low:low + 2] != tag.to_bytes(2, "little")
                    or source_payload[:low] != payload[:low]
                    or source_payload[low + 2:] != payload[low + 2:]):
                raise SystemExit(
                    f"class-1 station private row {row.get('descriptor_ordinal')} "
                    f"payload is not the source row's bytes with the low 16 bits of "
                    f"the payload DWORD replaced by the reference tag")
            if int.from_bytes(payload[low + 2:low + 4], "little") != 0:
                raise SystemExit(
                    f"class-1 station private row {row.get('descriptor_ordinal')} "
                    f"payload DWORD high half is not zero")
            target = binding.get("target_primary_ordinal")
            if binding.get("target_reference_value_u32") != tag or not isinstance(
                    target, int) or isinstance(target, bool):
                raise SystemExit(
                    f"class-1 station private row {row.get('descriptor_ordinal')} "
                    f"binding does not carry the tag and physical ordinal")
            if tag != (STATION_PACK_PRIMARY_REFERENCE_TAG_BASE + target
                       - STATION_PACK_PRIMARY_REFERENCE_ANCHOR_ORDINAL):
                raise SystemExit(
                    f"class-1 station private row {row.get('descriptor_ordinal')} "
                    f"tag is not 0x8000 + physical ordinal - "
                    f"{STATION_PACK_PRIMARY_REFERENCE_ANCHOR_ORDINAL}")
            payload_index = None
        elif row_class == STATION_PACK_CLASS2_CLASS:
            # Class 2: the source payload's +0x0E DWORD is a source smallarm id
            # and the installed row's DWORD is the same-run union's dense index.
            # The producer already resolved the index against that union; this
            # wrapper re-checks that the one-DWORD transform holds and that the
            # binding still names the source id the untouched bytes carry.
            if len(row.get("source_payload_hex") or "") != (
                    STATION_PACK_PAYLOAD_BYTES * 2):
                raise SystemExit(
                    f"class-2 station private row {row.get('descriptor_ordinal')} "
                    f"carries no source_payload_hex; the verbatim source payload is "
                    f"required to check the one-DWORD transform")
            source_payload = bytes.fromhex(row["source_payload_hex"])
            binding = row.get("class2_smallarm_binding")
            if not isinstance(binding, dict):
                raise SystemExit(
                    f"class-2 station private row {row.get('descriptor_ordinal')} "
                    f"carries no class2_smallarm_binding")
            for label in ("source_smallarm_id", "target_smallarm_union_row",
                          "union_entry_count"):
                value = binding.get(label)
                if isinstance(value, bool) or not isinstance(value, int):
                    raise SystemExit(
                        f"class-2 station private row {row.get('descriptor_ordinal')} "
                        f"binding {label} is not an integer")
            low = STATION_PACK_PAYLOAD_DWORD_OFFSET_IN_PAYLOAD
            source_dword = int.from_bytes(source_payload[low:low + 4], "little")
            if source_dword != binding["source_smallarm_id"]:
                raise SystemExit(
                    f"class-2 station private row {row.get('descriptor_ordinal')} "
                    f"source payload +0x0E DWORD {source_dword} is not its binding's "
                    f"source smallarm id")
            expected = bytearray(source_payload)
            expected[low:low + 4] = binding["target_smallarm_union_row"].to_bytes(
                4, "little")
            if payload != bytes(expected):
                raise SystemExit(
                    f"class-2 station private row {row.get('descriptor_ordinal')} "
                    f"payload is not the source 24 bytes with only the +0x0E DWORD "
                    f"replaced by union row {binding['target_smallarm_union_row']}")
            if source_payload[:low] != payload[:low] or (
                    source_payload[low + 4:] != payload[low + 4:]):
                raise SystemExit(
                    f"class-2 station private row {row.get('descriptor_ordinal')} "
                    f"payload changed bytes other than the +0x0E DWORD")
            # The dense index is only meaningful in the union the pack ships.
            # A station document produced against another run (a different
            # entry count or a different row at the same index) must not be
            # projected onto this run's union: that would install a station
            # pointing at another weapon.  The document's own class2_union
            # provenance, the binding and the actual union row are all checked.
            if union_rows_by_index is None:
                raise SystemExit(
                    f"class-2 station private row {row.get('descriptor_ordinal')} "
                    f"needs --station-smallarm-union: a class-2 dense index that "
                    f"was not checked against the union the pack ships cannot be "
                    f"installed")
            declared_union = document.get("class2_union") or {}
            declared_count = declared_union.get("entry_count")
            if declared_count is not None and declared_count != union_entry_count:
                raise SystemExit(
                    f"station private document class2_union entry_count "
                    f"{declared_count} is not the same-run union's "
                    f"{union_entry_count}")
            if binding["union_entry_count"] != union_entry_count:
                raise SystemExit(
                    f"class-2 station private row {row.get('descriptor_ordinal')} "
                    f"binding union_entry_count {binding['union_entry_count']} is "
                    f"not the same-run union's {union_entry_count}")
            target_union_row = binding["target_smallarm_union_row"]
            union_row = union_rows_by_index.get(target_union_row)
            if union_row is None:
                raise SystemExit(
                    f"class-2 station private row {row.get('descriptor_ordinal')} "
                    f"target union row {target_union_row} is not a produced row of "
                    f"the same-run union")
            if union_row.get("source_smallarm_id") != binding["source_smallarm_id"]:
                raise SystemExit(
                    f"class-2 station private row {row.get('descriptor_ordinal')} "
                    f"target union row {target_union_row} names source smallarm "
                    f"{union_row.get('source_smallarm_id')}, not the binding's "
                    f"{binding['source_smallarm_id']}")
            if union_row.get("runtime_ready") is not True:
                raise SystemExit(
                    f"class-2 station private row {row.get('descriptor_ordinal')} "
                    f"target union row {target_union_row} is not runtime_ready in "
                    f"the same-run union")
            payload_index = None
            binding = None
        elif row_class == STATION_PACK_CLASS3_CLASS:
            # Class 3: the source payload's +0x0E DWORD is the class-3 profile
            # index the host dispatch loads; the producer replaced it with
            # 0x4D000000|source profile id and the standalone profile union binds
            # that tag to the union row it assigned. Only that one DWORD may
            # differ from the source payload, and the same-run profile document
            # must convert this descriptor to the very profile the tag names, so a
            # class-3 station row is never installed without its profile.
            if mortar_profiles is None:
                raise SystemExit(
                    f"class-3 station private row {row.get('descriptor_ordinal')} "
                    f"needs --station-mortar-profiles: the 0x4D000000|profile tag "
                    f"has no installable target without the same-run profile document")
            low = STATION_PACK_PAYLOAD_DWORD_OFFSET_IN_PAYLOAD
            source_profile_index = int.from_bytes(source_payload[low:low + 4], "little")
            if source_profile_index & 0xFFFF0000:
                raise SystemExit(
                    f"class-3 station private row {row.get('descriptor_ordinal')} "
                    f"source payload +0x0E DWORD 0x{source_profile_index:08X} has a "
                    f"nonzero high half; the host dispatch loads the full DWORD")
            expected_tag = (STATION_PACK_CLASS3_PROFILE_REFERENCE_BASE
                            | source_profile_index)
            if int.from_bytes(payload[low:low + 4], "little") != expected_tag:
                raise SystemExit(
                    f"class-3 station private row {row.get('descriptor_ordinal')} "
                    f"payload +0x0E DWORD is not the profile reference tag "
                    f"0x{expected_tag:08X} for source profile {source_profile_index}")
            if source_payload[:low] != payload[:low] or (
                    source_payload[low + 4:] != payload[low + 4:]):
                raise SystemExit(
                    f"class-3 station private row {row.get('descriptor_ordinal')} "
                    f"payload changed bytes other than the +0x0E DWORD")
            descriptor_id = int(row["source_descriptor_id"])
            profile = mortar_profiles.get(descriptor_id)
            if profile is None:
                raise SystemExit(
                    f"class-3 station private row {row.get('descriptor_ordinal')} "
                    f"(source descriptor {descriptor_id}) has no profile document "
                    f"binding; the descriptor must be one the profile producer "
                    f"converted from its own source profile row")
            if profile.get("source_profile_id") != source_profile_index:
                raise SystemExit(
                    f"class-3 station private row {row.get('descriptor_ordinal')} "
                    f"payload names source profile {source_profile_index}, while the "
                    f"profile document binds {profile.get('source_profile_id')}")
            declared = row.get("mortar_profile")
            if not isinstance(declared, dict):
                raise SystemExit(
                    f"class-3 station private row {row.get('descriptor_ordinal')} "
                    f"carries no mortar_profile block from source_station_records; "
                    f"the wrapper does not derive the profile identity")
            if declared.get("source_profile_id") != source_profile_index:
                raise SystemExit(
                    f"class-3 station private row {row.get('descriptor_ordinal')} "
                    f"mortar_profile source_profile_id is not the payload's profile "
                    f"{source_profile_index}")
            host_row_hex = declared.get("host_row_hex")
            if (not isinstance(host_row_hex, str)
                    or len(host_row_hex) != 0x150 * 2):
                raise SystemExit(
                    f"class-3 station private row {row.get('descriptor_ordinal')} "
                    f"mortar_profile host_row_hex is not the 0x150-byte profile row")
            payload_index = None
            binding = None
        elif row_class == STATION_PACK_CLASS5_CLASS:
            # Class 5: the source payload's +0x0E DWORD is a source pool index
            # that the producer replaced with 0x4E000000|pool index; the
            # class-5 pool union binds that tag to the assigned union pool row
            # before the native case-1 consumer reads it. Only that one DWORD
            # may differ from the source payload, and the pool row the tag
            # names must be the same-run conversion of that source pool row
            # (the descriptor's own source_payload_hex proves the source index).
            if len(row.get("source_payload_hex") or "") != (
                    STATION_PACK_PAYLOAD_BYTES * 2):
                raise SystemExit(
                    f"class-5 station private row {row.get('descriptor_ordinal')} "
                    f"carries no source_payload_hex; the verbatim source payload is "
                    f"required to check the one-DWORD pool transform")
            if class5_pool is None:
                raise SystemExit(
                    f"class-5 station private row {row.get('descriptor_ordinal')} "
                    f"needs --station-class5-pool: the 0x4E000000|pool tag has no "
                    f"installable target without the same-run pool document")
            source_payload = bytes.fromhex(row["source_payload_hex"])
            low = STATION_PACK_PAYLOAD_DWORD_OFFSET_IN_PAYLOAD
            source_pool_index = int.from_bytes(source_payload[low:low + 4], "little")
            if source_pool_index & 0xFFFF0000:
                raise SystemExit(
                    f"class-5 station private row {row.get('descriptor_ordinal')} "
                    f"source payload +0x0E DWORD 0x{source_pool_index:08X} has a "
                    f"nonzero high half; the host dispatch multiplies the full DWORD")
            expected_tag = (STATION_PACK_CLASS5_POOL_REFERENCE_BASE
                            | source_pool_index)
            if int.from_bytes(payload[low:low + 4], "little") != expected_tag:
                raise SystemExit(
                    f"class-5 station private row {row.get('descriptor_ordinal')} "
                    f"payload +0x0E DWORD is not the pool reference tag "
                    f"0x{expected_tag:08X} for source pool index {source_pool_index}")
            if source_payload[:low] != payload[:low] or (
                    source_payload[low + 4:] != payload[low + 4:]):
                raise SystemExit(
                    f"class-5 station private row {row.get('descriptor_ordinal')} "
                    f"payload changed bytes other than the +0x0E DWORD")
            pool_row = class5_pool_rows.get(source_pool_index)
            if pool_row is None:
                raise SystemExit(
                    f"class-5 station private row {row.get('descriptor_ordinal')} "
                    f"names source pool index {source_pool_index}, which the same-run "
                    f"pool document ({class5_pool_count} row(s)) does not convert")
            bindings_by_descriptor = {
                int(entry["source_descriptor_id"]): entry
                for entry in class5_pool.get("descriptor_bindings") or []
                if isinstance(entry, dict)}
            pool_binding = bindings_by_descriptor.get(
                int(row["source_descriptor_id"]))
            if pool_binding is None:
                raise SystemExit(
                    f"class-5 station private row {row.get('descriptor_ordinal')} "
                    f"(source descriptor {row['source_descriptor_id']}) has no pool "
                    f"document binding; the descriptor must be one the pool producer "
                    f"converted from its own source pool row")
            if pool_binding.get("source_pool_index") != source_pool_index:
                raise SystemExit(
                    f"class-5 station private row {row.get('descriptor_ordinal')} "
                    f"binds source pool index {source_pool_index}, while the pool "
                    f"document binds {pool_binding.get('source_pool_index')}")
            if pool_binding.get("union_pool_row") != pool_row.get("union_pool_row"):
                raise SystemExit(
                    f"class-5 station private row {row.get('descriptor_ordinal')} "
                    f"pool union row {pool_binding.get('union_pool_row')} is not the "
                    f"pool row's assigned union row {pool_row.get('union_pool_row')}")
            sound = pool_row.get("sound_identity")
            if not isinstance(sound, dict):
                raise SystemExit(
                    f"class-5 pool row {source_pool_index} carries no sound identity; "
                    f"a raw source +0x28 is never installed")
            if sound.get("status") not in ("resolved_private_sound_identity",
                                           "resolved_sound_identity",
                                           "silent_no_sound"):
                raise SystemExit(
                    f"class-5 pool row {source_pool_index} sound identity status "
                    f"{sound.get('status')!r} is not installable")
            pool_row_bytes = bytes.fromhex(pool_row.get("row_hex") or "")
            if len(pool_row_bytes) != 0x2C:
                raise SystemExit(
                    f"class-5 pool row {source_pool_index} row_hex is not a 0x2C-byte row")
            if sound.get("status") == "resolved_private_sound_identity":
                private_sound = sound.get("private_definition_id")
                if (isinstance(private_sound, bool) or not isinstance(private_sound, int)
                        or private_sound <= 0):
                    raise SystemExit(
                        f"class-5 pool row {source_pool_index} private sound identity has "
                        "no private definition id")
                if int.from_bytes(pool_row_bytes[0x28:0x2C], "little") != private_sound:
                    raise SystemExit(
                        f"class-5 pool row {source_pool_index} +0x28 is not its private "
                        f"sound id {private_sound}")
            # Raw-byte consistency: only the two rewritten fields (the
            # 0x48000000|grenade tag at +0x00 and the sound id at +0x28) may
            # differ from the source row, so an edited document cannot smuggle
            # a different payload through this projection.
            source_bytes = bytes.fromhex(pool_row.get("source_row_hex") or "")
            if len(source_bytes) != 0x2C:
                raise SystemExit(
                    f"class-5 pool row {source_pool_index} source_row_hex is not a "
                    "0x2C-byte row")
            if pool_row_bytes[0x04:0x28] != source_bytes[0x04:0x28]:
                raise SystemExit(
                    f"class-5 pool row {source_pool_index} row_hex differs from its source "
                    "row outside the rewritten tag/sound fields")
            projection_pool = {
                "source_pool_index": source_pool_index,
                "source_grenade_id": pool_row.get("source_grenade_id"),
                "grenade_reference_tag": pool_row.get("grenade_reference_tag"),
                "union_pool_row": pool_row.get("union_pool_row"),
                "row_hex": pool_row.get("row_hex"),
                "source_row_hex": pool_row.get("source_row_hex"),
                "sound_identity": dict(sound),
                "unresolved_fields": pool_row.get("unresolved_fields"),
                "pool_reference_value_u32": expected_tag,
                "pool_reference_hex": "0x%08X" % expected_tag,
            }
            if pool_row.get("unresolved_fields"):
                raise SystemExit(
                    f"class-5 pool row {source_pool_index} carries unresolved fields: "
                    + ", ".join(str(value) for value in pool_row["unresolved_fields"]))
            payload_index = None
            binding = None
        elif row_class == STATION_PACK_CLASS12_CLASS:
            # Class 12: the 24 payload bytes install verbatim because the
            # payload index addresses a 0x10-byte table both titles read; the
            # producer emitted the row only after proving the source and host
            # table rows at that index are byte-identical.  The wrapper carries
            # that block and re-checks the payload and index, but never rewrites
            # a byte (there is no tag/index transform for this class).
            if source_payload != payload:
                raise SystemExit(
                    f"class-12 station private row {row.get('descriptor_ordinal')} "
                    f"payload is not the physical row's bytes +0x04..+0x1B")
            table = row.get("class12_payload_table")
            if not isinstance(table, dict):
                raise SystemExit(
                    f"class-12 station private row {row.get('descriptor_ordinal')} "
                    f"carries no class12_payload_table block from "
                    f"source_station_records; the wrapper does not derive the "
                    f"table equality")
            payload_index = table.get("payload_index")
            if (isinstance(payload_index, bool) or not isinstance(payload_index, int)
                    or not 0 <= payload_index < 5):
                raise SystemExit(
                    f"class-12 station private row {row.get('descriptor_ordinal')} "
                    f"payload index {payload_index!r} is outside the proven 0..4 "
                    f"table rows")
            source_table_hex = table.get("source_table_row_hex")
            host_table_hex = table.get("host_table_row_hex")
            if (not isinstance(source_table_hex, str) or not isinstance(host_table_hex, str)
                    or source_table_hex != host_table_hex
                    or len(source_table_hex) != 0x10 * 2):
                raise SystemExit(
                    f"class-12 station private row {row.get('descriptor_ordinal')} "
                    f"does not carry byte-identical 0x10-byte source/host table rows")
            offset = table.get("payload_dword_offset",
                               STATION_PACK_PAYLOAD_DWORD_OFFSET_IN_PAYLOAD)
            if offset != STATION_PACK_PAYLOAD_DWORD_OFFSET_IN_PAYLOAD:
                raise SystemExit(
                    f"class-12 station private row {row.get('descriptor_ordinal')} "
                    f"payload index offset {offset} is not the consumed +0x0E dword")
            value = int.from_bytes(payload[offset:offset + 4], "little")
            if value != payload_index:
                raise SystemExit(
                    f"class-12 station private row {row.get('descriptor_ordinal')} "
                    f"payload +0x0E dword {value} is not its declared index "
                    f"{payload_index}")
            dword = row.get("payload_dword") or {}
            if dword.get("install_value_u32") != payload_index:
                raise SystemExit(
                    f"class-12 station private row {row.get('descriptor_ordinal')} "
                    f"declares install value {dword.get('install_value_u32')!r}, not "
                    f"the source payload index")
            binding = None
        elif row_class == STATION_PACK_CLASS14_CLASS:
            # The scalar rule belongs to source_station_records: this wrapper carries the
            # producer's classification block unchanged and only checks that the block and
            # the verbatim payload agree.  No payload index, primary tag or binding is
            # written for a class-14 row.
            if source_payload != payload:
                raise SystemExit(
                    f"class-14 station private row {row.get('descriptor_ordinal')} "
                    f"payload is not the physical row's bytes +0x04..+0x1B")
            scalar = row.get("class14_scalar")
            if not isinstance(scalar, dict):
                raise SystemExit(
                    f"class-14 station private row {row.get('descriptor_ordinal')} "
                    f"carries no class14_scalar block from source_station_records; the "
                    f"wrapper does not derive the scalar semantics")
            for forbidden in ("payload_index", "primary_binding", "primary_reference_tag"):
                if row.get(forbidden) is not None:
                    raise SystemExit(
                        f"class-14 station private row {row.get('descriptor_ordinal')} "
                        f"carries {forbidden}, which belongs to another class")
            offset = scalar.get("payload_offset",
                                STATION_PACK_PAYLOAD_DWORD_OFFSET_IN_PAYLOAD)
            width = scalar.get("payload_width_bytes", 4)
            if offset != STATION_PACK_PAYLOAD_DWORD_OFFSET_IN_PAYLOAD or width != 4:
                raise SystemExit(
                    f"class-14 station private row {row.get('descriptor_ordinal')} "
                    f"scalar is offset {offset} width {width}, not the consumed "
                    f"+0x0E dword")
            value = int.from_bytes(payload[offset:offset + width], "little")
            if scalar.get("value_u32") != value:
                raise SystemExit(
                    f"class-14 station private row {row.get('descriptor_ordinal')} "
                    f"scalar value does not equal payload+0x0E dword 0x{value:08X}")
            payload_index = None
            binding = None
        ordinal = row["descriptor_ordinal"]
        reference = row["descriptor_reference_value_u32"]
        if reference != STATION_PACK_REFERENCE_BASE + ordinal:
            raise SystemExit(
                f"station private row {ordinal} reference 0x{reference:08X} does not "
                f"match base+ordinal")
        projected = {
            "descriptor_ordinal": ordinal,
            "reference_value": reference,
            "source_descriptor_id": row["source_descriptor_id"],
            "payload_hex": payload.hex(),
            "class": row_class,
            "evidence_ref": "station_private_descriptors#/rows/" + str(ordinal),
        }
        if row_class == STATION_PACK_APS_CLASS:
            projected["payload_index"] = payload_index
        elif row_class == STATION_PACK_CLASS1_CLASS:
            projected["primary_reference_tag"] = row["primary_reference_tag"]
            projected["primary_binding"] = {
                "target_primary_ordinal": binding["target_primary_ordinal"],
                "target_condition_value": binding.get(
                    "target_condition_value", binding["target_primary_ordinal"]),
                "target_persistent_key": binding.get("target_persistent_key"),
                "target_reference_value_u32": binding["target_reference_value_u32"],
                "requires_selector_resolver": True,
                "source_primary_index": binding.get("source_primary_index"),
            }
        elif row_class == STATION_PACK_CLASS2_CLASS:
            source_binding = row["class2_smallarm_binding"]
            projected["class2_smallarm_binding"] = {
                "source_smallarm_id": source_binding["source_smallarm_id"],
                "target_smallarm_union_row": source_binding[
                    "target_smallarm_union_row"],
                "union_entry_count": source_binding["union_entry_count"],
                "target_union_row_runtime_ready": source_binding.get(
                    "target_union_row_runtime_ready"),
                "target_model_stem": source_binding.get("target_model_stem"),
            }
            projected["source_payload_hex"] = row["source_payload_hex"]
        elif row_class == STATION_PACK_CLASS12_CLASS:
            table = row["class12_payload_table"]
            projected["class12_payload_table"] = {
                "payload_index": table["payload_index"],
                "payload_dword_offset": table.get(
                    "payload_dword_offset",
                    STATION_PACK_PAYLOAD_DWORD_OFFSET_IN_PAYLOAD),
                "source_table_row_hex": table["source_table_row_hex"],
                "host_table_row_hex": table["host_table_row_hex"],
                "source_consumer_sites": table.get("source_consumer_sites"),
                "host_consumer_sites": table.get("host_consumer_sites"),
                "constructor": table.get("constructor"),
                "payload_transform": row.get("payload_transform"),
            }
        elif row_class == STATION_PACK_CLASS5_CLASS:
            # Class-5 rows carry the producer's pool binding verbatim: the pool
            # row bytes (with the host sound id at +0x28 and the Grenade tag at
            # +0x00), the untouched source payload and the pool reference tag
            # the loader will bind.  The loader re-checks every value.
            projected["class5_pool_row"] = dict(projection_pool)
            projected["source_payload_hex"] = row["source_payload_hex"]
        elif row_class == STATION_PACK_CLASS3_CLASS:
            # Class-3 rows carry the producer's profile declaration: the source
            # profile identity the payload tag names, the converted 0x150-byte
            # row and the Ammo bindings the profile document resolved.  The
            # loader re-checks the identity against the payload and the
            # installed union binds the tag.
            declared = row["mortar_profile"]
            projected["mortar_profile"] = {
                "source_title": declared.get("source_title"),
                "source_profile_id": declared["source_profile_id"],
                "source_row_hex": declared.get("source_row_hex"),
                "host_row_hex": declared["host_row_hex"],
                "prepared_union_row": declared.get("prepared_union_row"),
                "prepared_stream_key": declared.get("prepared_stream_key"),
                "profile_reference_value_u32": (
                    STATION_PACK_CLASS3_PROFILE_REFERENCE_BASE
                    | declared["source_profile_id"]),
                "ammo_bindings": [
                    {
                        "slot": binding.get("slot"),
                        "source_ammo_id": binding.get("source_ammo_id"),
                        "host_ammo_id": binding.get("host_ammo_id"),
                        "host_row_domain": binding.get("host_row_domain"),
                    }
                    for binding in declared.get("ammo_bindings") or []
                    if isinstance(binding, dict)],
            }
            projected["source_payload_hex"] = row["source_physical_row_hex"][8:]
        else:
            projected["class14_scalar"] = dict(row["class14_scalar"])
        rows.append(projected)
    if rows and not vehicle_sites:
        raise SystemExit(
            "station private rows require --station-vehicle-sites with at least one "
            "runnable vehicle row: without sites the loader appends the rows but "
            "never rewrites the vehicle station keys, and every read would index "
            "past the table")
    if vehicle_sites and not rows:
        raise SystemExit(
            "--station-vehicle-sites lists reference sites but the document carries "
            "no private station rows")
    return {
        "schema": STATION_PACK_SCHEMA,
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "row_layout": {
            "physical_row_bytes": STATION_PACK_ROW_BYTES,
            "id": {
                "offset": 0,
                "bytes": 4,
                "value": "installer_assigned_union_index",
                "rule": "the native consumers index class_base + id*0x1C, so the "
                        "installed row's +0x00 must equal the union row it is "
                        "appended at (109+ordinal); the source id at the same "
                        "offset is a different domain and is never copied here",
            },
            "payload": {
                "offset": 4,
                "bytes": STATION_PACK_PAYLOAD_BYTES,
                "value": "source physical row +0x04..+0x1B, except the class-1 "
                         "payload low 16 bits (primary reference tag) and the "
                         "class-2 +0x0E DWORD (same-run smallarm union index); "
                         "class 12 installs the source 24 bytes verbatim",
                "fields": {
                    "class_u32": 0,
                    "fam_u32": 4,
                    "f08_f32": 8,
                    "c0C_u8": 12,
                    "c0D_u8": 13,
                    "payload_unaligned_u32": 14,
                    "d12_u32": 18,
                    "c16_u8": 22,
                    "trailing_u8": 23,
                },
                "by_class": {
                    "11": {
                        "semantics": "aps_parameter_row_index",
                        "payload_index": "proven parameter row 0..4",
                        "transform": "verbatim",
                    },
                    "1": {
                        "semantics": "primary_reference_tag",
                        "primary_reference_tag": "0x8000 + physical primary "
                                                 "ordinal - 118",
                        "transform": "payload DWORD low 16 bits replaced",
                        "requires": "exact tag resolver in the runtime before the "
                                    "class-1 factory stores +0x5C",
                    },
                    "2": {
                        "semantics": "smallarm_union_dense_index",
                        "class2_smallarm_binding": (
                            "{source_smallarm_id, target_smallarm_union_row, "
                            "union_entry_count}"),
                        "source_payload_hex": (
                            "the untouched source 24 bytes; its +0x0E DWORD is the "
                            "binding's source smallarm id"),
                        "transform": "payload +0x0E DWORD replaced by the union index",
                        "requires": (
                            "the same-run aio.cmx2.smallarm-union.v1 the pack ships "
                            "(data/smallarm_union.json); the loader resolves the "
                            "binding against that document"),
                    },
                    "14": {
                        "semantics": "scalar_magnitude",
                        "class14_scalar": "carried from source_station_records",
                        "transform": "verbatim",
                        "requires": "the producer's class14_scalar block: payload "
                                    "offset 14, width 4, value_u32 = payload+0x0E "
                                    "dword, source consumer 0x00790528, host "
                                    "consumer 0x00788A88",
                    },
                    "5": {
                        "semantics": "class5_pool_row_reference",
                        "class5_pool_row": (
                            "{source_pool_index, source_grenade_id, union_pool_row, "
                            "row_hex, sound_identity}"),
                        "source_payload_hex": (
                            "the untouched source 24 bytes; its +0x0E DWORD is the "
                            "source pool index"),
                        "transform": (
                            "payload +0x0E DWORD replaced by 0x4E000000|source pool "
                            "index"),
                        "requires": (
                            "the same-run aio.cmx2.grenade-class5-pool.v1 document "
                            "(data/grenade_class5_pool_rows.json) and the Grenade "
                            "table union it points at; the loader binds the tag to "
                            "the assigned union pool row, and the pool row's +0x28 "
                            "is the host sound id resolved by definition name"),
                    },
                    "12": {
                        "semantics": "class12_payload_table_index",
                        "class12_payload_table": (
                            "{payload_index, source_table_row_hex, "
                            "host_table_row_hex, consumer sites}"),
                        "transform": "verbatim",
                        "requires": (
                            "the producer's class12_payload_table block: both "
                            "0x10-byte table rows at the payload index read from "
                            "the two images must be byte-identical, and no host "
                            "native class-12 descriptor carries the source payload"),
                    },
                    "3": {
                        "semantics": "mortar_profile_reference",
                        "mortar_profile": (
                            "{source_title, source_profile_id, source_row_hex, "
                            "host_row_hex, ammo_bindings}"),
                        "source_payload_hex": (
                            "the untouched source 24 bytes; its +0x0E DWORD is the "
                            "source class-3 profile index"),
                        "transform": (
                            "payload +0x0E DWORD replaced by "
                            "0x4D000000|source profile id"),
                        "requires": (
                            "the same-run aio.cmx2.station-mortar-profiles.v1 "
                            "document (data/station_mortar_profiles.json); the "
                            "loader binds the tag to the union profile row the "
                            "standalone profile union assigned, and every converted "
                            "Ammo slot is resolved from the Ammo rows that same "
                            "load installed (never the document's preview ids)"),
                    },
                },
            },
            "host_append": {
                "prefix_rows": STATION_PACK_HOST_PREFIX_ROWS,
                "host_table_end_va": "0x%08X" % STATION_PACK_HOST_TABLE_END_VA,
                "in_place_append": "impossible: the table end overlaps the "
                                   "referenced float table; the runtime union "
                                   "installer relocates the table",
            },
            "reference_band": "0x%08X + ordinal (vehicle station key and both "
                              "cross-station reference lists)" % (
                                  STATION_PACK_REFERENCE_BASE),
            "native_union": {
                "prefix_rows": STATION_PACK_HOST_PREFIX_ROWS,
                "prefix_row_bytes": STATION_PACK_ROW_BYTES,
                "appended_rows": len(rows),
                "appended_classes": sorted({row["class"] for row in rows}),
                "installer": "InstallStationDescriptorTableUnion",
                "rule": "the installed table is [109 native rows][appended rows]; "
                        "each appended row's +0x00 equals its union index and the "
                        "0x41000000+ordinal references are rewritten to it",
            },
        },
        "rows": rows,
        "vehicle_reference_sites": vehicle_sites,
        "reference_encoding": document.get("reference_encoding"),
        "parameter_rows": document.get("parameter_rows"),
        "class5_pool": (
            None if class5_pool is None else {
                "document": "data/grenade_class5_pool_rows.json",
                "schema": class5_pool.get("schema"),
                "pool_rows": class5_pool_count,
                "descriptor_bindings": len(class5_pool.get("descriptor_bindings") or []),
                "demanded_source_grenade_ids": list(
                    class5_pool.get("demanded_source_grenade_ids") or []),
            }),
        "smallarm_union": (
            None if smallarm_union is None else {
                "document": "data/smallarm_union.json",
                "schema": smallarm_union.get("schema"),
                "native_rows": smallarm_union.get("native_rows"),
                "entry_count": (
                    STATION_PACK_CLASS2_UNION_NATIVE_ROWS
                    + len(smallarm_union.get("rows") or [])),
                "rule": (
                    "a class-2 row's payload +0x0E DWORD is the dense index of the "
                    "source smallarm id its binding names in this exact document; "
                    "the loader resolves the binding through it"),
            }),
        "evidence": {
            "producers": producers,
            "source_document_schema": document.get("schema"),
            "ordinal_namespace": document.get("ordinal_namespace"),
            "physical_row_layout": document.get("physical_row_layout"),
            "class1_evidence": document.get("class1_evidence"),
            "class2_evidence": document.get("class2_evidence"),
            "native_consumer": document.get("evidence", {}).get(
                "runtime_consumer_contract"),
        },
    }


def _write_station_artifacts(
        document: dict, output_path: Path | None, source_records_path: Path | None,
        vehicle_sites_path: Path | None, producers: dict,
        smallarm_union: dict | None = None,
        smallarm_union_path: Path | None = None,
        class5_pool: dict | None = None,
        mortar_profiles: dict[int, dict] | None = None) -> dict:
    """Write the requested station artifacts.

    ``source_records_path`` receives the source-stage document verbatim
    (aio.station-private-descriptors.v2, physical 28-byte provenance).  It is
    what the vehicle converter reads to learn the ordinals, and it carries no
    install promise.

    ``output_path`` receives the pack install document
    (aio.cmx2.station-descriptor-rows.v1), which must declare the vehicle
    reference sites: installing rows without rewriting the vehicle station keys
    would leave every private reference indexing past the table, so that
    combination is refused here rather than shipped.
    """
    report: dict[str, object] = {}
    summary = document.get("summary") or {}
    if source_records_path is not None:
        source_records_path.parent.mkdir(parents=True, exist_ok=True)
        with open(source_records_path, "w", encoding="utf-8") as handle:
            json.dump(document, handle, indent=2)
        report["station_private_source_records"] = {
            "schema": document.get("schema"),
            "path": str(source_records_path),
            "row_count": summary.get("row_count"),
            "class_counts": summary.get("class_counts"),
            "payload_bytes_per_row": STATION_PACK_PAYLOAD_BYTES,
            "source_descriptor_ids": summary.get("source_descriptor_ids"),
            "gaps": summary.get("gaps"),
            "reference_base": "0x%08X" % STATION_PACK_REFERENCE_BASE,
            "index_allocation": "runtime_cross_pack_union",
            "producers": producers,
        }
    if output_path is None:
        return report
    sites, sites_meta = ([], {"path": None, "sites": 0})
    if vehicle_sites_path is not None:
        sites, sites_meta = _station_reference_sites(vehicle_sites_path)
    pack_document = _project_station_descriptor_pack_document(
        document, sites, producers, smallarm_union, class5_pool,
        mortar_profiles)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as handle:
        json.dump(pack_document, handle, indent=2)
    report["station_private_descriptors"] = {
        "schema": pack_document["schema"],
        "source_document_schema": document.get("schema"),
        "path": str(output_path),
        "row_count": summary.get("row_count"),
        "class_counts": summary.get("class_counts"),
        "payload_bytes_per_row": STATION_PACK_PAYLOAD_BYTES,
        "source_descriptor_ids": summary.get("source_descriptor_ids"),
        "gaps": summary.get("gaps"),
        "reference_base": "0x%08X" % STATION_PACK_REFERENCE_BASE,
        "index_allocation": "runtime_cross_pack_union",
        "vehicle_reference_sites": sites_meta,
        "smallarm_union": pack_document.get("smallarm_union"),
        "class5_pool": pack_document.get("class5_pool"),
        "class5_row_count": sum(
            1 for row in pack_document["rows"]
            if row.get("class") == STATION_PACK_CLASS5_CLASS),
        "class2_row_count": sum(
            1 for row in pack_document["rows"]
            if row.get("class") == STATION_PACK_CLASS2_CLASS),
        "class3_row_count": sum(
            1 for row in pack_document["rows"]
            if row.get("class") == STATION_PACK_CLASS3_CLASS),
        "class3_profile_bindings": [
            {
                "source_descriptor_id": row["source_descriptor_id"],
                "source_profile_id": row["mortar_profile"]["source_profile_id"],
                "profile_reference_value_u32": (
                    row["mortar_profile"]["profile_reference_value_u32"]),
            }
            for row in pack_document["rows"]
            if row.get("class") == STATION_PACK_CLASS3_CLASS],
        "runtime_install_ready": bool(pack_document["rows"] and sites),
        "producers": producers,
    }
    return report


def materialize_station_private_descriptors(
        source_export_dir: Path, output_path: Path | None = None,
        source_records_path: Path | None = None,
        vehicle_sites_path: Path | None = None) -> dict:
    """Write the station artifacts from the canonical export.

    The source private descriptor document is read through
    ``source_record_input`` (one parse); the producer never re-derives rows here.
    The export document is already prepared, so it cannot gain class-1 rows in
    this path: those need the PE extent plus the primary bindings (see
    ``materialize_station_private_descriptors_from_pe``).
    """
    import source_record_input

    station = source_record_input.read_station_private_descriptors(source_export_dir)
    document = station.get("document")
    if document is None:
        raise SystemExit(
            "station outputs need a canonical export whose "
            "vehicle_station_source carries station_private_descriptors; "
            f"{source_export_dir} has none: {station.get('note')}")
    report = _write_station_artifacts(
        document, output_path, source_records_path, vehicle_sites_path,
        {"source": "canonical_export", "export_dir": str(source_export_dir)})
    for key in ("station_private_descriptors", "station_private_source_records"):
        if key in report:
            report[key]["source_export_dir"] = str(source_export_dir)
            report[key]["class1_rows"] = "not prepared in the export path"
    return report


def _station_private_descriptor_candidates(
        extent: dict, requested_ids: Sequence[int] | None = None) -> set[int]:
    """Descriptor ids the station producer declared as private-row candidates.

    ``source_station_records.read_source_descriptor_extent`` owns which source
    classes may become private rows and what each class's payload means; this
    wrapper only takes the id set it publishes.  ``private_row_candidate_ids`` is
    the union the station producer has already validated (class 11 and class 14);
    an extent without that key falls back to the class-11 list instead of
    re-deriving a class rule here.

    ``requested_ids`` are the descriptor ids this run's vehicles actually
    reference.  Class-2 (launcher) descriptors are added from that set only: a
    class-2 row is installable solely against the same-run smallarm union, so an
    id no vehicle references contributes no row and no gap.
    """
    ids = extent.get("private_row_candidate_ids")
    if ids is None:
        ids = set(extent["class11_ids"])
    else:
        ids = {int(value) for value in ids}
    if requested_ids is None:
        return ids
    requested = {int(value) for value in requested_ids}
    class2_ids = set(extent.get("class2_ids") or ())
    if not class2_ids:
        class2_ids = {
            index for index, raw in extent["rows"].items()
            if int.from_bytes(raw[DESCRIPTOR_CATEGORY_OFFSET:
                                  DESCRIPTOR_CATEGORY_OFFSET + 4], "little")
            == STATION_PACK_CLASS2_CLASS}
    ids.update(class2_ids & requested)
    # Class-12 rows are emitted only for descriptors this run's vehicles
    # reference: the row exists to install the source payload index at a private
    # descriptor id, so an unreferenced row contributes nothing and costs an
    # ordinal another class could use.
    class12_ids = set(extent.get("class12_ids") or ())
    ids.update(class12_ids & requested)
    # Class-5 (vehicle smoke/loadout) rows are emitted only for descriptors this
    # run's vehicle station lists reference: the row exists to install the
    # source pool index at a private descriptor id, so an unreferenced
    # descriptor contributes nothing and costs an ordinal another class could
    # use.  The pool row itself comes from the same-run pool document.
    class5_ids = set(extent.get("class5_ids") or ())
    ids.update(class5_ids & requested)
    return ids


def _referenced_descriptor_ids(source_exe: Path) -> set[int]:
    """Every descriptor id the source's own 89-row vehicle table references.

    The native active-station query reads the 20-slot list at row +0x16C6
    (stride 0x76) and stops at the first zero slot, so the scan is exactly that
    walk over the proven table extent ``0x00C4F020 + id*0x26A8``.  The result is
    the set of descriptors a vehicle row can reach *before* the materializer's
    parent copy runs; a class-2 row is only prepared for an id in this set, so a
    descriptor no vehicle references costs no row and no gap.
    """
    import parser_cmbs
    import source_station_records as station

    pe = parser_cmbs.MiniPE(str(source_exe))
    referenced: set[int] = set()
    for vehicle_index in range(SOURCE_VEHICLE_ROW_COUNT):
        raw = pe.read_bytes_at_va(
            station.VEHICLE_BASE_VA + vehicle_index * station.VEHICLE_STRIDE,
            station.STATION_LIST_END_OFFSET)
        if len(raw) < station.STATION_LIST_END_OFFSET:
            raise SystemExit(
                f"source vehicle row {vehicle_index} is short; the station list "
                f"cannot be read from the PE")
        for slot in range(station.STATION_SLOT_LIMIT):
            offset = station.STATION_LIST_OFFSET + slot * station.STATION_ENTRY_STRIDE
            descriptor_id = int.from_bytes(raw[offset:offset + 4], "little")
            if descriptor_id == 0:
                break
            referenced.add(descriptor_id)
    return referenced


def _load_smallarm_union_document(path: Path) -> dict:
    """Read the same-run smallarm union the class-2 station rows bind to.

    The station producer and the pack must read one document: the class-2
    payload is that union's dense index, so a different union would point the
    station at another weapon.  Structural problems raise here instead of
    producing rows whose payload index was checked against a different table.
    """
    import source_station_records as station

    try:
        document = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise SystemExit(f"cannot read --station-smallarm-union {path}: {exc}")
    station._index_smallarm_union_for_class2(document, str(path))
    return document


def _mortar_profiles_by_descriptor(path: Path | None
                                   ) -> dict[int, dict]:
    """Read the same-run mortar producer document into descriptor->profile.

    The class-3 station producer consumes one conversion per source descriptor.
    The runtime pack document carries the profile entries plus the
    ``descriptor_bindings`` pairs (source descriptor id -> source profile id);
    those are joined here without inventing a second identity domain. A class-3
    descriptor with no binding keeps its typed gap.
    """
    if path is None:
        return {}
    try:
        document = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise SystemExit(f"cannot read --station-mortar-profiles {path}: {exc}")
    if document.get("schema") != "aio.cmx2.station-mortar-profiles.v1":
        raise SystemExit(
            f"--station-mortar-profiles {path} is not "
            "aio.cmx2.station-mortar-profiles.v1")
    profiles: dict[int, dict] = {}
    for entry in document.get("profiles") or []:
        profile_id = entry.get("source_profile_id")
        if not isinstance(profile_id, int) or isinstance(profile_id, bool):
            raise SystemExit(
                f"{path}: mortar profile has no integer source_profile_id")
        profiles[profile_id] = {
            **entry,
            "ok": True,
            "unresolved_reasons": [],
            "name": {"host_name_index": entry.get("host_name_index")},
            "consumer_sites": document.get("consumer_sites"),
            "ammo_consumer_views": [],
        }
    by_descriptor: dict[int, dict] = {}
    for binding in document.get("descriptor_bindings") or []:
        descriptor_id = binding.get("source_descriptor_id")
        profile_id = binding.get("source_profile_id")
        if (not isinstance(descriptor_id, int) or isinstance(descriptor_id, bool)
                or not isinstance(profile_id, int) or isinstance(profile_id, bool)):
            raise SystemExit(
                f"{path}: mortar descriptor binding lacks integer ids")
        profile = profiles.get(profile_id)
        if profile is None:
            raise SystemExit(
                f"{path}: descriptor {descriptor_id} names profile {profile_id}, "
                "which the document does not carry")
        by_descriptor[descriptor_id] = profile
    return by_descriptor


def materialize_station_private_descriptors_from_pe(
        source_exe: Path, host_exe: Path, output_path: Path | None = None,
        source_records_path: Path | None = None,
        vehicle_sites_path: Path | None = None,
        primary_row_bindings_path: Path | None = None,
        smallarm_union_path: Path | None = None,
        class5_pool_path: Path | None = None,
        mortar_profiles_path: Path | None = None) -> dict:
    """Refresh the station artifacts from the PE bytes only.

    Reads the 79-row source extent, both 5x48-byte parameter tables and the host
    109-row census; no 117 MB export is parsed and no index is baked.  This is
    the small-range refresh the pipeline needs after a producer change: run it
    once with ``source_records_path`` to feed the vehicle converter, then again
    with ``output_path`` plus that run's ``rows_index.json`` for the install
    document.

    ``primary_row_bindings_path`` is the primary producer's
    ``aio.primary-native-row-bindings.v1`` document.  With it the class-1
    station descriptors of the same source extent are prepared as private rows
    in the one v2 ordinal namespace (payload low 16 bits = the bound private
    primary row's reference tag); without it only the class-11 rows are emitted,
    because no target authority exists to name a class-1 primary row.

    ``smallarm_union_path`` is the same-run ``aio.cmx2.smallarm-union.v1``
    document (the one the pack ships as ``data/smallarm_union.json``).  With it
    every class-2 (launcher) station descriptor this run's vehicle rows
    reference is prepared as a private row whose +0x0E DWORD is that union's
    dense index of the source smallarm id the source payload names.  Without it
    class-2 descriptors are typed gaps; no index is ever guessed.

    ``class5_pool_path`` is the same-run ``aio.cmx2.grenade-class5-pool.v1``
    document (shipped as ``data/grenade_class5_pool_rows.json``).  Every class-5
    (vehicle smoke/loadout) station descriptor is then prepared as a private row
    whose +0x0E DWORD is ``0x4E000000|source pool index`` and whose pool row is
    the same-run conversion of that source pool row; without it class-5
    descriptors are typed gaps with the producer's own reasons.
    """
    import parser_cmbs
    import source_station_records as station

    extent = station.read_source_descriptor_extent(
        parser_cmbs.MiniPE(str(source_exe)))
    geometry = extent["geometry"]
    if not geometry["row0_all_zero"]:
        raise SystemExit("source descriptor row 0 is not the all-zero sentinel")
    if geometry["last_row_class"] != 9:
        raise SystemExit(
            f"source descriptor row {geometry['row_count'] - 1} class is "
            f"{geometry['last_row_class']}, not the observed 9")
    if not geometry["next_domain_is_zero"]:
        raise SystemExit(
            f"source bytes at 0x{station.DESCRIPTOR_NEXT_DOMAIN_VA:08X} are not the "
            f"next domain's zero sentinel; the 79-row extent no longer holds")
    smallarm_union_document = None
    class5_pool_document = None
    class2_ids: list[int] = []
    requested_ids = _referenced_descriptor_ids(source_exe)
    class2_ids = sorted(
        descriptor_id for descriptor_id in requested_ids
        if descriptor_id in set(extent.get("class2_ids") or ()))
    if smallarm_union_path is not None:
        smallarm_union_document = _load_smallarm_union_document(smallarm_union_path)
    if class5_pool_path is not None:
        class5_pool_document = json.loads(
            Path(class5_pool_path).read_text(encoding="utf-8-sig"))
        if class5_pool_document.get("schema") != STATION_PACK_CLASS5_POOL_DOCUMENT_SCHEMA:
            raise SystemExit(
                f"{class5_pool_path}: expected {STATION_PACK_CLASS5_POOL_DOCUMENT_SCHEMA}, "
                f"got {class5_pool_document.get('schema')!r}")
        if class5_pool_document.get("ok") is not True:
            raise SystemExit(
                f"{class5_pool_path}: the class-5 pool conversion was not successful: "
                + "; ".join(class5_pool_document.get("refusal_reasons")
                            or ["no reason recorded"]))
    used_ids = _station_private_descriptor_candidates(extent, requested_ids)
    mortar_profiles_document = _mortar_profiles_by_descriptor(mortar_profiles_path)
    if mortar_profiles_document:
        # Only descriptors this run's vehicles reach cost a row; the profile
        # document may be title-wide, but the station output is per closure.
        referenced_set = ({int(value) for value in (requested_ids or ())}
                          if requested_ids is not None else None)
        used_ids.update(
            descriptor_id for descriptor_id in mortar_profiles_document
            if referenced_set is None or descriptor_id in referenced_set)
    bindings_document = None
    class1_ids: list[int] = []
    if primary_row_bindings_path is not None:
        bindings_document = json.loads(
            Path(primary_row_bindings_path).read_text(encoding="utf-8-sig"))
        class1_document = station.prepare_station_class1_descriptor_rows(extent["rows"])
        class1_ids = [entry["source_descriptor_id"]
                      for entry in class1_document["descriptors"]]
        used_ids.update(class1_ids)
    if not used_ids:
        raise SystemExit(
            "source table carries no descriptor row the station producer declared as "
            "a private-row candidate and no bound class-1 row; nothing to prepare")
    parameter_rows = _station_parameter_rows(source_exe, host_exe)
    host_table = _host_station_table(host_exe)
    windows = {
        payload: (f"parameter row {payload}: 48-byte row byte-identical host/source "
                  f"(sha256 {parameter_rows['sha256']})")
        for payload in range(station.APS_PARAMETER_ROWS_PROVEN)
    }
    class12_ids = sorted(
        descriptor_id for descriptor_id in requested_ids
        if descriptor_id in set(extent.get("class12_ids") or ()))

    class _ImageReader:
        """Expose ``read(va, size)`` over the PE reader the extent came from.

        ``station_payload_domain`` reads the 0x10-byte class-12 table rows
        through ``image.read``; ``parser_cmbs.MiniPE`` names the same operation
        ``read_bytes_at_va``.  This adapter is the one call-site bridge, so the
        station producer receives the live PE bytes rather than a document
        path that cannot prove the table equality.
        """

        def __init__(self, pe: Any) -> None:
            self._pe = pe

        def read(self, va: int, size: int) -> bytes:
            return self._pe.read_bytes_at_va(va, size)

    # Both images are the same PEs the extent geometry and host census were read
    # from.  The class-12 producer reads the 0x10-byte table row at the payload
    # index in each title and refuses the row unless the bytes are equal; the
    # document-only path cannot prove that and stays a typed gap.
    document, _refs = station.prepare_station_private_descriptor_rows(
        sorted(used_ids), extent["rows"], windows,
        class1_primary_bindings=bindings_document,
        smallarm_union_document=smallarm_union_document,
        class5_pool_document=class5_pool_document,
        mortar_profiles=mortar_profiles_document or None,
        source_image=_ImageReader(parser_cmbs.MiniPE(str(source_exe))),
        host_image=_ImageReader(parser_cmbs.MiniPE(str(host_exe))))
    producers = {
        "source": "pe_direct",
        "source_exe": str(source_exe),
        "host_exe": str(host_exe),
        "source_extent": geometry,
        "host_station_table": host_table,
        "primary_row_bindings": (str(primary_row_bindings_path)
                                 if primary_row_bindings_path is not None else None),
        "class1_descriptor_ids_considered": class1_ids,
        "class1_identity_document": (
            "source_station_records.prepare_station_class1_descriptor_rows over the "
            "same 79-row extent (the station-class1-descriptors.v1 document's own "
            "producer), so the private rows and that identity document agree"),
        "smallarm_union": (str(smallarm_union_path)
                           if smallarm_union_path is not None else None),
        "class5_pool": (str(class5_pool_path)
                        if class5_pool_path is not None else None),
        "mortar_profiles": (str(mortar_profiles_path)
                            if mortar_profiles_path is not None else None),
        "class2_descriptor_ids_considered": class2_ids,
        "class12_descriptor_ids_considered": class12_ids,
        "class12_rule": (
            "class-12 descriptors referenced by the source's own 89-row vehicle "
            "station lists; the payload is an index into the 0x10-byte table both "
            "titles read, so the source 24 payload bytes install verbatim.  A row "
            "is emitted only when both images prove the source and host table "
            "rows at that index are byte-identical; the host has no native "
            "class-12 descriptor at the source payload, so no native row is "
            "substituted"),
        "class2_rule": (
            "class-2 descriptors referenced by the source's own 89-row vehicle "
            "station lists; each one's payload is a source smallarm id resolved "
            "against the same-run union.  A row is emitted only when that union "
            "target is runtime_ready: a model-required target must name a model "
            "asset that matches, while an explicit sourced mounted-only target "
            "needs no MDR (a nonzero tag must be declared identity-only, and a "
            "tag-zero target carries no model stem); an unresolved union row "
            "stays a typed gap"),
    }
    report = _write_station_artifacts(
        document, output_path, source_records_path, vehicle_sites_path, producers,
        smallarm_union_document, smallarm_union_path, class5_pool_document,
        mortar_profiles_document)
    for key in ("station_private_descriptors", "station_private_source_records"):
        if key in report:
            report[key]["parameter_rows"] = parameter_rows
            report[key]["host_station_table"] = host_table
            report[key]["primary_row_bindings"] = producers["primary_row_bindings"]
            report[key]["smallarm_union"] = producers["smallarm_union"]
            report[key]["class5_pool"] = producers["class5_pool"]
            report[key]["mortar_profiles"] = producers["mortar_profiles"]
            report[key]["class2_descriptor_ids_considered"] = class2_ids
    return report


def materialize_station_class1_descriptors_from_pe(
        source_exe: Path, output_path: Path) -> dict:
    """Write the class-1 station descriptor identity document from PE bytes.

    Only the 79-row id-first source extent is read.  No host table is needed
    because this document assigns no host descriptor and no install index: it
    exists so the primary producer and the vehicle converter can bind a class-1
    station's payload selector to a real target primary row.
    """
    import parser_cmbs
    import source_station_records as station

    extent = station.read_source_descriptor_extent(parser_cmbs.MiniPE(str(source_exe)))
    document = station.prepare_station_class1_descriptor_rows(extent["rows"])
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as handle:
        json.dump(document, handle, indent=2)
    summary = document["summary"]
    return {
        "station_class1_descriptors": {
            "schema": document["schema"],
            "path": str(output_path),
            "row_count": summary["row_count"],
            "source_descriptor_ids": summary["source_descriptor_ids"],
            "payload_out_of_domain": summary["payload_out_of_domain"],
            "source_exe": str(source_exe),
            "source_extent": extent["geometry"],
            "install_promise": "none",
        }
    }


def _refuse_installed_pack_outputs(paths: list[Path], repo_root: Path) -> None:
    mods_root = (repo_root / "mods").resolve()
    for path in paths:
        resolved = path.resolve()
        if resolved == mods_root or mods_root in resolved.parents:
            raise SystemExit(
                f"refusing to write a producer document under the game's mods tree: {path}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Materialize isolated pack input documents (primary fixture / ammo rows)")
    parser.add_argument("--ammo-native-out", type=Path,
                        help="write aio.ammo-native-rows.v2 here (pack data/ammo_native_rows.json)")
    parser.add_argument("--ammo-crosswalk-out", type=Path,
                        help="optional: also write the aio.ammo-crosswalk.v1 document")
    parser.add_argument("--ammo-private-descriptors-out", type=Path,
                        help="write aio.ammo-private-descriptors.v1 here (pack "
                             "data/ammo_private_descriptor_rows.json); defaults to "
                             "ammo_private_descriptor_rows.json beside --ammo-native-out")
    parser.add_argument("--station-private-descriptors-out", type=Path,
                        help="write aio.cmx2.station-descriptor-rows.v1 here (pack "
                             "data/station_descriptor_rows.json: 24-byte payloads plus "
                             "vehicle reference sites), covering class-11 APS rows and "
                             "the class-1 primary-reference rows prepared from "
                             "--primary-row-bindings; needs --station-source-exe or "
                             "--source-export-dir")
    parser.add_argument("--station-source-records-out", type=Path,
                        help="write aio.station-private-descriptors.v2 here (source-stage "
                             "physical rows for the vehicle converter); carries no install "
                             "promise and needs no vehicle sites")
    parser.add_argument("--station-class1-descriptors-out", type=Path,
                        help="write aio.station-class1-descriptors.v1 here: every category-1 "
                             "station descriptor with its raw 28-byte row and payload "
                             "selector rule.  Needs --station-source-exe (PE-direct 79-row "
                             "extent); assigns no host descriptor and no install index")
    parser.add_argument("--ammo-inputs", type=Path,
                        help="JSON object mapping ammo_row_crosswalk.build_documents keyword -> path; "
                             "omitted keys keep DEFAULT_PATHS")
    parser.add_argument("--ammo-demand-out-dir", type=Path,
                        help="write the root-driven Ammo document set (native rows, crosswalk, "
                             "private descriptors, 0x28 model views, counter categories, request "
                             "selection, report) into this directory; the pack consumes that "
                             "directory as --ammo-root-dir")
    parser.add_argument("--ammo-demand-inputs", type=Path,
                        help="JSON object of produce_root_ammo_records option -> value (paths as "
                             "strings, repeatable options as arrays, flags as true) for "
                             "--ammo-demand-out-dir")
    parser.add_argument("--ammo-model-asset-registry", type=Path,
                        help="aio.cmx2.ammo-model-view-asset-registry.v1 used by the chain check; "
                             "defaults to the shared view producer's registry under "
                             "--shared-view-dir")
    parser.add_argument("--shared-view-dir", type=Path,
                        help="shared view producer output; with --ammo-demand-out-dir it verifies "
                             "every private 0x28 view against "
                             "data/shared_model_view_pack_assets.json and the staged model bytes")
    parser.add_argument("--source-export-dir", type=Path,
                        help="canonical unified source export root; forwarded to the ammo producer "
                             "as source_export_dir, and read for the station private document when "
                             "--station-source-exe is absent")
    parser.add_argument("--station-source-exe", type=Path,
                        help="CMBS executable for the PE-direct station refresh (79-row extent + "
                             "5x48 parameter rows); cannot be combined with a "
                             "station document from --source-export-dir")
    parser.add_argument("--station-host-exe", type=Path,
                        help="CMSF2 executable whose 109-row station table and 240-byte parameter "
                             "domain are verified during the PE-direct refresh")
    parser.add_argument("--station-vehicle-sites", type=Path,
                        help="vehicle converter rows_index.json carrying "
                             "station_private_reference_offsets; required when the station "
                             "document has rows, because the loader needs the sites to rewrite "
                             "the vehicle station keys")
    parser.add_argument("--station-smallarm-union", type=Path,
                        help="the same-run aio.cmx2.smallarm-union.v1 document the pack ships "
                             "(data/smallarm_union.json).  A class-2 station descriptor's "
                             "payload is a source smallarm id the host reads as a dense union "
                             "index, so with this document every class-2 descriptor the "
                             "vehicles reference is prepared as a private row whose +0x0E "
                             "DWORD is that union row's index.  Without it class-2 "
                             "descriptors stay typed gaps; no index is guessed")
    parser.add_argument("--primary-row-bindings", type=Path,
                        help="aio.primary-native-row-bindings.v1 document from the primary "
                             "producer; with --station-source-exe it prepares the class-1 "
                             "station descriptors as private rows whose payload low 16 bits "
                             "carry the bound private primary row's reference tag")
    parser.add_argument("--station-class5-pool", type=Path,
                        help="same-run aio.cmx2.grenade-class5-pool.v1 document "
                             "(convert_cmbs_grenade_class5_pool.py, shipped as "
                             "data/grenade_class5_pool_rows.json).  With it every class-5 "
                             "vehicle smoke/loadout station descriptor the vehicles reference "
                             "is prepared as a private row whose +0x0E DWORD is "
                             "0x4E000000|source pool index, bound to that pool row's assigned "
                             "union row; without it class-5 descriptors stay typed gaps")
    parser.add_argument("--station-mortar-profiles", type=Path,
                        help="same-run aio.cmx2.station-mortar-profiles.v1 document "
                             "(produce_cmbs_mortar_profiles.py, shipped as "
                             "data/station_mortar_profiles.json).  With it every class-3 "
                             "mortar station descriptor the vehicles reference is prepared "
                             "as a private row whose +0x0E DWORD is "
                             "0x4D000000|source profile id, bound by the standalone mortar "
                             "profile union; without it class-3 descriptors stay typed gaps")
    parser.add_argument("--primary-out", type=Path,
                        help="LEGACY 56-row fixture document (aio.primary-native-rows.v1)")
    parser.add_argument("--primary-source", type=Path,
                        help="legacy primary key reader rows (porting_wave55_native_cmbs.json)")
    parser.add_argument("--primary-bindings-dir", type=Path,
                        help="directory holding primary_model_name_field_bindings.json")
    parser.add_argument("--report-out", type=Path,
                        help="optional JSON run report; never written inside a pack")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent.parent
    if (args.ammo_native_out is None and args.primary_out is None
            and args.station_private_descriptors_out is None
            and args.station_source_records_out is None
            and args.station_class1_descriptors_out is None
            and args.ammo_demand_out_dir is None):
        parser.error("name at least one output: --ammo-native-out, --ammo-demand-out-dir, "
                     "--primary-out, --station-private-descriptors-out, "
                     "--station-source-records-out and/or --station-class1-descriptors-out")
    if args.ammo_demand_out_dir is not None:
        if args.ammo_demand_inputs is None:
            parser.error("--ammo-demand-out-dir needs --ammo-demand-inputs")
        if (args.ammo_native_out is not None or args.ammo_crosswalk_out is not None
                or args.ammo_private_descriptors_out is not None):
            parser.error(
                "--ammo-demand-out-dir is the demand-driven Ammo mode: it writes the native "
                "rows, crosswalk and private descriptors itself, so it cannot be combined "
                "with --ammo-native-out, --ammo-crosswalk-out or "
                "--ammo-private-descriptors-out")
        if args.ammo_inputs is not None:
            parser.error("--ammo-inputs configures the static crosswalk mode; the demand mode "
                         "takes its inputs from --ammo-demand-inputs")
    else:
        if args.ammo_demand_inputs is not None:
            parser.error("--ammo-demand-inputs needs --ammo-demand-out-dir")
        if args.shared_view_dir is not None or args.ammo_model_asset_registry is not None:
            parser.error("--shared-view-dir and --ammo-model-asset-registry verify the "
                         "demand-driven Ammo views; give --ammo-demand-out-dir")
    if args.primary_out is not None and args.primary_source is None:
        parser.error("--primary-out needs an explicit --primary-source")
    if args.primary_row_bindings is not None and (
            args.station_private_descriptors_out is None
            and args.station_source_records_out is None):
        parser.error("--primary-row-bindings is only used by the station artifacts")
    if args.primary_row_bindings is not None and not Path(
            args.primary_row_bindings).is_file():
        parser.error(f"--primary-row-bindings is missing: {args.primary_row_bindings}")
    if args.station_smallarm_union is not None and (
            args.station_private_descriptors_out is None
            and args.station_source_records_out is None):
        parser.error("--station-smallarm-union is only used by the station artifacts")
    if args.station_class5_pool is not None and (
            args.station_private_descriptors_out is None
            and args.station_source_records_out is None):
        parser.error("--station-class5-pool is only used by the station artifacts")
    if args.station_class5_pool is not None and not Path(
            args.station_class5_pool).is_file():
        parser.error(f"--station-class5-pool is missing: {args.station_class5_pool}")
    if args.station_mortar_profiles is not None and (
            args.station_private_descriptors_out is None
            and args.station_source_records_out is None):
        parser.error("--station-mortar-profiles is only used by the station artifacts")
    if args.station_mortar_profiles is not None and not Path(
            args.station_mortar_profiles).is_file():
        parser.error(
            f"--station-mortar-profiles is missing: {args.station_mortar_profiles}")
    if args.station_smallarm_union is not None and not Path(
            args.station_smallarm_union).is_file():
        parser.error(
            f"--station-smallarm-union is missing: {args.station_smallarm_union}")
    private_descriptors_out = args.ammo_private_descriptors_out
    if private_descriptors_out is None and args.ammo_native_out is not None:
        private_descriptors_out = args.ammo_native_out.with_name(
            "ammo_private_descriptor_rows.json")

    outputs = [p for p in (args.ammo_native_out, args.ammo_crosswalk_out,
                           private_descriptors_out, args.primary_out,
                           args.station_private_descriptors_out,
                           args.station_source_records_out,
                           args.station_class1_descriptors_out,
                           args.ammo_demand_out_dir,
                           args.report_out) if p is not None]
    _refuse_installed_pack_outputs(outputs, repo_root)

    report: dict = {"producer": "materialize_primary_and_ammo_pack",
                    "repo_root": str(repo_root)}
    if args.primary_out is not None:
        bindings = args.primary_bindings_dir or (repo_root / "aio" / "db" / "derived" / "equipment")
        report["primary"] = materialize_primary_rows(
            args.primary_source, bindings, args.primary_out)
        report["primary"]["output"] = str(args.primary_out)
    if args.ammo_native_out is not None:
        report["ammo"] = materialize_ammo_rows(
            args.ammo_native_out,
            crosswalk_path=args.ammo_crosswalk_out,
            repo_root=repo_root,
            inputs_path=args.ammo_inputs,
            source_export_dir=args.source_export_dir,
            private_descriptors_path=private_descriptors_out)
    if args.ammo_demand_out_dir is not None:
        args.ammo_demand_out_dir.mkdir(parents=True, exist_ok=True)
        report["ammo_root"] = materialize_root_ammo_documents(
            args.ammo_demand_out_dir, args.ammo_demand_inputs)
        if report["ammo_root"]["missing_documents"]:
            report["ammo_root"]["returncode"] = report["ammo_root"]["returncode"] or 1
        if args.shared_view_dir is not None:
            verification = verify_root_ammo_model_views(
                args.ammo_demand_out_dir, args.shared_view_dir,
                args.ammo_model_asset_registry)
            (args.ammo_demand_out_dir
             / "ammo_model_view_asset_verification.json").write_text(
                json.dumps(verification, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                encoding="utf-8")
            report["ammo_model_view_asset_verification"] = {
                key: verification[key]
                for key in ("shared_view_dir", "contract", "checked", "errors", "warnings")}
            if verification["errors"]:
                report["ammo_root"]["returncode"] = 1
    if (args.station_private_descriptors_out is not None
            or args.station_source_records_out is not None):
        if args.station_source_exe is not None and args.source_export_dir is not None:
            parser.error("give either --station-source-exe or --source-export-dir for "
                         "the station artifacts, not both: they are two inputs for one "
                         "authority")
        if args.station_source_exe is None and args.source_export_dir is None:
            parser.error("station outputs need --station-source-exe (PE-direct "
                         "refresh) or --source-export-dir (canonical export)")
        if args.station_source_exe is not None:
            if args.station_host_exe is None:
                parser.error("--station-source-exe needs --station-host-exe: the "
                             "parameter rows are verified against the host table")
            report.update(materialize_station_private_descriptors_from_pe(
                args.station_source_exe, args.station_host_exe,
                output_path=args.station_private_descriptors_out,
                source_records_path=args.station_source_records_out,
                vehicle_sites_path=args.station_vehicle_sites,
                primary_row_bindings_path=args.primary_row_bindings,
                smallarm_union_path=args.station_smallarm_union,
                class5_pool_path=args.station_class5_pool,
                mortar_profiles_path=args.station_mortar_profiles))
        else:
            if args.station_host_exe is not None:
                parser.error("--station-host-exe is only used by the PE-direct refresh")
            if args.primary_row_bindings is not None:
                parser.error("--primary-row-bindings applies to the PE-direct station "
                             "refresh: the export document is already prepared and "
                             "cannot gain class-1 rows here")
            if args.station_smallarm_union is not None:
                parser.error("--station-smallarm-union applies to the PE-direct "
                             "station refresh: the export document is already "
                             "prepared and cannot gain class-2 rows here")
            if args.station_class5_pool is not None:
                parser.error("--station-class5-pool applies to the PE-direct "
                             "station refresh: the export document is already "
                             "prepared and cannot gain class-5 rows here")
            if args.station_mortar_profiles is not None:
                parser.error("--station-mortar-profiles applies to the PE-direct "
                             "station refresh: the export document is already "
                             "prepared and cannot gain class-3 rows here")
            report.update(materialize_station_private_descriptors(
                args.source_export_dir,
                output_path=args.station_private_descriptors_out,
                source_records_path=args.station_source_records_out,
                vehicle_sites_path=args.station_vehicle_sites))

    if args.station_class1_descriptors_out is not None:
        if args.station_source_exe is None:
            parser.error("--station-class1-descriptors-out needs --station-source-exe: "
                         "the 79-row class-1 extent is read from the source PE")
        report.update(materialize_station_class1_descriptors_from_pe(
            args.station_source_exe, args.station_class1_descriptors_out))

    if args.report_out is not None:
        args.report_out.parent.mkdir(parents=True, exist_ok=True)
        args.report_out.write_text(json.dumps(report, indent=2, ensure_ascii=False),
                                   encoding="utf-8")
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return int((report.get("ammo_root") or {}).get("returncode", 0))


if __name__ == "__main__":
    raise SystemExit(main())
