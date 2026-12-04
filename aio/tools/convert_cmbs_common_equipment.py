#!/usr/bin/env python3
"""Validate two explicit CMBS-to-CMSF2 native equipment aliases.

This is a narrow identity binding for the common smallarm/ammo rows.  It does
not convert or emit either native record and it does not make the binding
runtime-ready.  IDs not named by the explicit binding file remain unmapped.

The smallarm row's +0x040 is the ``Packet_Sound`` event id, and the same
0x54-stride sound-definition table backs the primary getter's +0x154/+0x158
fields.  A native-reuse alias installs no row bytes, so a consumer of the alias
reads the host row's own +0x040.  This converter publishes the captured
title-local pair, the AIO private id derived from the *CMBS* index through
``build_resource_manifest.aio_sound_private_id``, and a
``sound_reference_status`` that records which links of the private-sound chain
are already proven (the union-row path serves the private definition) and that
this alias path is the one still carrying the host index.  It cannot resolve the
definition name or ship its .wav; those need the sound producer's registry read
and the source archive.
"""

from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path
from typing import Any

try:  # the private sound id is a published contract, not a second definition
    from .build_resource_manifest import aio_sound_private_id
except ImportError:
    from build_resource_manifest import aio_sound_private_id


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BINDINGS = ROOT / "db/identity/cmbs_common_equipment.json"
DEFAULT_OUTPUT = ROOT / "db/derived/equipment/cmbs_common_equipment_wave54.json"
SOURCE_SMALLARM_CAPTURE = ROOT / "analysis/porting_wave36_smallarm_record_reads.json"
HOST_SMALLARM_CAPTURE = ROOT / "analysis/porting_wave52_smallarm_row_hex.json"
SOURCE_AMMO_CAPTURE = ROOT / "db/derived/equipment/cmbs_ammo_ghidra.json"
HOST_AMMO_CAPTURE = ROOT / "db/derived/equipment/cmsf2_ammo_ghidra.json"

SMALLARM_DIFF_DWORDS = (0x00, 0x0C, 0x10, 0x14, 0x40, 0x54, 0x178)
AMMO_DIFF_DWORDS = (0x00, 0x04, 0x54, 0x58)
SMALLARM_TOKEN_OFFSET = 0x04
AMMO_TOKEN_OFFSET = 0x10
SMALLARM_SOURCE = (6, 4, 0x2A4, "/cmbs_unpacked.exe", 0x00BF7138)
SMALLARM_HOST = (19, 4, 0x1CC, "/CM Shock Force 2.exe", 0x00C14594)
AMMO_SOURCE = (481, 54, 0x6C, "/cmbs_unpacked.exe", 0x00C047F0)
AMMO_HOST = (503, 54, 0x6C, "/CM Shock Force 2.exe", 0x00C02940)

# The smallarm row's +0x040 is the Packet_Sound event id read by the
# Launcher/HeavyLauncher vtable slot +0x114 (CMBS 0x005C2260 -> FUN_006D31F0,
# CMSF2 FUN_005BBF70 -> FUN_006CAE60).  Both titles index a 0x54-stride
# sound-definition table (CMBS 0x00D47AE4, 1258 accepted indices; CMSF2
# 0x00E24E24, 1264), the same table behind the primary getter's +0x154/+0x158
# fields.  The captured row pair carries 68 and 73: the numbers are title-local
# and differ, so the CMBS index -- never the CMSF2 one -- selects the AIO
# private id.
SMALLARM_SOUND_FIELD_OFFSET = 0x40
SOURCE_SMALLARM_SOUND_DEFINITION_ID = 68
HOST_SMALLARM_SOUND_DEFINITION_ID = 73


def _load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected a JSON object: {path}")
    return value


def _hex_bytes(value: Any, *, expected_length: int, label: str) -> bytes:
    if not isinstance(value, str):
        raise ValueError(f"{label}: raw bytes must be a hex string")
    try:
        raw = bytes.fromhex(value)
    except ValueError as exc:
        raise ValueError(f"{label}: malformed hex") from exc
    if len(raw) != expected_length:
        raise ValueError(f"{label}: expected {expected_length} bytes, got {len(raw)}")
    return raw


def _u32(raw: bytes, offset: int) -> int:
    return struct.unpack_from("<I", raw, offset)[0]


def _capture_address(value: Any, expected: int, label: str) -> None:
    if not isinstance(value, str):
        raise ValueError(f"{label}: missing captured address")
    try:
        address = int(value, 16)
    except ValueError as exc:
        raise ValueError(f"{label}: invalid captured address") from exc
    if address != expected:
        raise ValueError(f"{label}: expected address 0x{expected:08X}, got 0x{address:08X}")


def _get_smallarm_records(root: Path) -> tuple[bytes, bytes]:
    source_doc = _load_json(root / SOURCE_SMALLARM_CAPTURE.relative_to(ROOT))
    host_doc = _load_json(root / HOST_SMALLARM_CAPTURE.relative_to(ROOT))
    if source_doc.get("schema") != "aio.cmx2.wave36.smallarm-record-exact-reads.v1":
        raise ValueError("unexpected source smallarm capture schema")
    if host_doc.get("schema") != "aio.cmx2.wave52.smallarm-row-exact-reads.v1":
        raise ValueError("unexpected host smallarm capture schema")

    source = source_doc.get("records", {}).get("source_id6")
    host = host_doc.get("records", {}).get("host_id19_comparison_only")
    if not isinstance(source, dict) or not isinstance(host, dict):
        raise ValueError("required captured smallarm rows are missing")
    if source.get("program") != SMALLARM_SOURCE[3] or host.get("program") != SMALLARM_HOST[3]:
        raise ValueError("smallarm row capture belongs to an unexpected Ghidra program")
    if source.get("length") != SMALLARM_SOURCE[2] or host.get("length") != SMALLARM_HOST[2]:
        raise ValueError("smallarm row capture length metadata mismatch")
    _capture_address(source.get("address"), SMALLARM_SOURCE[4], "source smallarm row")
    _capture_address(host.get("address"), SMALLARM_HOST[4], "host smallarm row")
    return (
        _hex_bytes(source.get("hex"), expected_length=SMALLARM_SOURCE[2], label="source smallarm row"),
        _hex_bytes(host.get("hex"), expected_length=SMALLARM_HOST[2], label="host smallarm row"),
    )


def _get_ammo_rows(root: Path) -> tuple[bytes, bytes]:
    source_doc = _load_json(root / SOURCE_AMMO_CAPTURE.relative_to(ROOT))
    host_doc = _load_json(root / HOST_AMMO_CAPTURE.relative_to(ROOT))
    expected = (
        (source_doc, "CMBS", AMMO_SOURCE),
        (host_doc, "CMSF2", AMMO_HOST),
    )
    result: list[bytes] = []
    for doc, title, identity in expected:
        row_id, _token, stride, program, base = identity
        if doc.get("schema") != "aio.ghidra.ammo.capture.v1" or doc.get("title") != title:
            raise ValueError(f"unexpected {title} Ammo capture schema/title")
        if doc.get("program") != program or doc.get("stride") != stride:
            raise ValueError(f"unexpected {title} Ammo capture program/stride")
        if int(doc.get("base", "0"), 16) != base:
            raise ValueError(f"unexpected {title} Ammo table base")
        rows = doc.get("rows")
        if not isinstance(rows, list):
            raise ValueError(f"{title} Ammo capture rows are missing")
        matches = [row for row in rows if isinstance(row, dict) and row.get("id") == row_id]
        if len(matches) != 1:
            raise ValueError(f"expected exactly one {title} Ammo row {row_id}")
        entry = matches[0]
        _capture_address(entry.get("address"), base + row_id * stride, f"{title} Ammo row {row_id}")
        result.append(_hex_bytes(entry.get("raw_hex"), expected_length=stride,
                                 label=f"{title} Ammo row {row_id}"))
    return result[0], result[1]


def _sound_definition_reference(source_row: bytes, host_row: bytes) -> dict[str, Any]:
    """Name the Packet_Sound definition identity the bound row pair resolves.

    A native-reuse alias writes no row bytes, so a consumer of the alias reads
    the host row's +0x040 and plays the CMSF2 definition at that index.  The AIO
    private id is a function of the CMBS index only: the private domain is keyed
    by the source table, so 2048 + 73 belongs to CMBS row 73 (``grenade launcher
    m203``), never to this event.

    The definition name lives in the CMBS table and is resolved by the sound
    producer, not here.  The union path already carries this identity
    (``convert_cmbs_smallarm_records.py --aio-private-sound`` writes
    ``aio_sound_private_id(source +0x040)``), so this record states the alias
    path's residue rather than a title-wide absence.
    """
    source_id = _u32(source_row, SMALLARM_SOUND_FIELD_OFFSET)
    host_id = _u32(host_row, SMALLARM_SOUND_FIELD_OFFSET)
    if (source_id, host_id) != (SOURCE_SMALLARM_SOUND_DEFINITION_ID,
                                HOST_SMALLARM_SOUND_DEFINITION_ID):
        raise ValueError(
            f"smallarm +0x{SMALLARM_SOUND_FIELD_OFFSET:X} is ({source_id}, {host_id}), "
            f"not the captured ({SOURCE_SMALLARM_SOUND_DEFINITION_ID}, "
            f"{HOST_SMALLARM_SOUND_DEFINITION_ID})")
    return {
        "field_offset_bytes": SMALLARM_SOUND_FIELD_OFFSET,
        "field_domain": "Packet_Sound event id",
        "consumer": ("Launcher/HeavyLauncher vtable +0x114 getter; CMBS 0x005C2260 -> "
                     "FUN_006D31F0, CMSF2 FUN_005BBF70 -> FUN_006CAE60 (Packet_Sound)"),
        "definition_table": {
            "source": {"program": "cmbs_unpacked.exe", "name_base_va": "0x00D47AE4",
                       "stride_bytes": 0x54, "accepted_index_count": 1258},
            "host": {"program": "CM Shock Force 2.exe", "name_base_va": "0x00E24E24",
                     "stride_bytes": 0x54, "accepted_index_count": 1264},
        },
        "source_definition_id": source_id,
        "host_row_definition_id": host_id,
        "source_definition_name": None,
        "source_definition_name_status": "not_resolved_by_this_converter",
        "source_definition_name_note": (
            "the name is the NUL string at the CMBS table base + id*0x54; this converter "
            "reads only the persisted row captures, and the sound producer owns that read"),
        "private_definition_id": aio_sound_private_id(source_id),
        "private_identity_rule": (
            "aio_sound_private_id = 2048 + CMBS definition index "
            "(tools/build_resource_manifest.py); never the CMSF2 index"),
        "host_index_private_id_collision": {
            "private_definition_id": aio_sound_private_id(host_id),
            "belongs_to_cmbs_definition_id": host_id,
            "note": ("the CMSF2 index 73 is CMBS definition 73's private id, which the "
                     "shipped export binds to a different weapon; using the host index as "
                     "the source id would play another source definition"),
        },
        "status": "alias_path_carries_host_definition_id",
        "alias_writes_row_bytes": False,
        "union_path_status": "served",
        "union_path_evidence": (
            ".tmp/SoundRowProof-20261117/smallarm_records.json: source smallarm 6's private "
            "row writes +0x040=2116 with status AIO_PRIVATE_SOUND_DEFINITION; "
            ".tmp/SoundExportSmallarm-20261117/out/sound_definitions.txt: id 2116 "
            "aio_cmbs_launcher at-4 missile"),
        "residual_edge": (
            "this alias ships no row, so a pack that carries the alias without a union row "
            "for source 6 still reads CMSF2 definition 73 (CMBS 73 'grenade launcher m203'); "
            "the union row is only produced by the smallarm stage's --aio-private-sound path"),
    }


def _validate_binding(binding_doc: dict[str, Any], root: Path) -> tuple[dict[str, int], dict[str, int], list[dict[str, Any]], dict[str, Any]]:
    if binding_doc.get("schema") != "aio.cmx2.common-equipment.v1":
        raise ValueError("unexpected common-equipment binding schema")
    if binding_doc.get("source_title") != "CMBS" or binding_doc.get("target_title") != "CMSF2":
        raise ValueError("binding must explicitly target CMBS to CMSF2")
    bindings = binding_doc.get("bindings")
    if not isinstance(bindings, dict):
        raise ValueError("binding file must contain a bindings object")
    expected_rows = {
        "smallarm": [(6, 19, 4, 4)],
        "ammo": [(481, 503, 54, 54)],
    }
    normalized: dict[str, list[dict[str, Any]]] = {}
    for kind, expected in expected_rows.items():
        rows = bindings.get(kind)
        if not isinstance(rows, list) or len(rows) != len(expected):
            raise ValueError(f"bindings.{kind} must contain exactly the explicitly approved row(s)")
        normalized[kind] = []
        for row, (source_id, host_id, source_token, host_token) in zip(rows, expected, strict=True):
            if not isinstance(row, dict):
                raise ValueError(f"bindings.{kind} entries must be objects")
            actual = tuple(row.get(key) for key in ("source_id", "host_id", "source_token", "host_token"))
            if actual != (source_id, host_id, source_token, host_token):
                raise ValueError(f"bindings.{kind}: explicit identity binding does not match approved scope")
            normalized[kind].append({
                "source_id": source_id,
                "host_id": host_id,
                "source_token": source_token,
                "host_token": host_token,
            })

    source_smallarm, host_smallarm = _get_smallarm_records(root)
    source_ammo, host_ammo = _get_ammo_rows(root)
    if (_u32(source_smallarm, 0) != 6 or _u32(host_smallarm, 0) != 19
            or _u32(source_ammo, 0) != 481 or _u32(host_ammo, 0) != 503):
        raise ValueError("captured row self-ID does not match the explicit binding")
    if (_u32(source_smallarm, SMALLARM_TOKEN_OFFSET) != 4
            or _u32(host_smallarm, SMALLARM_TOKEN_OFFSET) != 4):
        raise ValueError("smallarm persistent token does not match explicit binding")
    if (_u32(source_ammo, AMMO_TOKEN_OFFSET) != 54
            or _u32(host_ammo, AMMO_TOKEN_OFFSET) != 54):
        raise ValueError("Ammo persistent token does not match explicit binding")
    if _u32(source_smallarm, 0x54) != 481 or _u32(host_smallarm, 0x54) != 503:
        raise ValueError("smallarm first Ammo ID does not match explicit Ammo binding")
    for source_row, host_row, fields in (
        (source_smallarm, host_smallarm,
         ((0x0C, 425, 443), (0x10, 2165, 2279), (0x14, 439, 457),
          (SMALLARM_SOUND_FIELD_OFFSET, SOURCE_SMALLARM_SOUND_DEFINITION_ID,
           HOST_SMALLARM_SOUND_DEFINITION_ID), (0x178, 98, 103))),
        (source_ammo, host_ammo, ((0x04, 425, 443), (0x54, 6, 8), (0x58, 20, 33))),
    ):
        for offset, source_value, host_value in fields:
            if (_u32(source_row, offset), _u32(host_row, offset)) != (source_value, host_value):
                raise ValueError(f"title-local field {offset:#x} differs from the explicit AT-4C evidence")

    smallarm_diffs = [offset for offset in range(0, 0x1CC, 4)
                      if source_smallarm[offset:offset + 4] != host_smallarm[offset:offset + 4]]
    if smallarm_diffs != list(SMALLARM_DIFF_DWORDS):
        raise ValueError(f"smallarm common-window DWORD differences differ from evidence: {smallarm_diffs}")
    ammo_diffs = [offset for offset in range(0, 0x6C, 4)
                  if source_ammo[offset:offset + 4] != host_ammo[offset:offset + 4]]
    if ammo_diffs != list(AMMO_DIFF_DWORDS):
        raise ValueError(f"Ammo DWORD differences differ from evidence: {ammo_diffs}")

    evidence = binding_doc.get("evidence", [])
    if not isinstance(evidence, list) or any(not isinstance(item, str) for item in evidence):
        raise ValueError("evidence must be a list of path/reference strings")
    smallarm_map = {"6": 19}
    ammo_map = {"481": 503}
    sound_reference = _sound_definition_reference(source_smallarm, host_smallarm)
    summary = [
        {
            "kind": "smallarm",
            "source_id": 6,
            "host_id": 19,
            "source_token": 4,
            "host_token": 4,
            "mapping_kind": "native_host_reuse",
            "shared_record_bytes": 0x1CC,
            "verified_difference_dword_offsets": [f"0x{x:X}" for x in smallarm_diffs],
            "source_record_tail_bytes_not_projected": 0x2A4 - 0x1CC,
            "sound_definition_reference": sound_reference,
        },
        {
            "kind": "ammo",
            "source_id": 481,
            "host_id": 503,
            "source_token": 54,
            "host_token": 54,
            "mapping_kind": "native_host_reuse",
            "record_bytes": 0x6C,
            "verified_difference_dword_offsets": [f"0x{x:X}" for x in ammo_diffs],
            "consumer_scope": "smallarm initialization Ammo-ID reference only",
        },
    ]
    return smallarm_map, ammo_map, summary, sound_reference


def build_common_equipment_bindings(root: Path, bindings_path: Path | None = None) -> dict[str, Any]:
    """Validate the one approved binding and return explicit ID maps."""
    binding_file = bindings_path or (root / "db/identity/cmbs_common_equipment.json")
    binding_doc = _load_json(binding_file)
    smallarm_map, ammo_map, summary, sound_reference = _validate_binding(binding_doc, root)
    evidence = list(binding_doc.get("evidence", []))
    evidence.extend([
        "analysis/porting_wave36_smallarm_record_reads.json",
        "analysis/porting_wave52_smallarm_row_hex.json",
        "db/derived/equipment/cmbs_ammo_ghidra.json",
        "db/derived/equipment/cmsf2_ammo_ghidra.json",
    ])
    return {
        "schema": "aio.cmx2.common-equipment-aliases.wave54.v1",
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "runtime_ready": False,
        "native_host_reuse_only": True,
        "target_raw_records_emitted": False,
        "write_intents": [],
        "smallarm_map": smallarm_map,
        "ammo_map": ammo_map,
        "bindings": summary,
        "sound_definition_requests": [sound_reference],
        "sound_reference_status": {
            "schema": "aio.cmx2.common-equipment.sound-reference.v1",
            "b19_real_sound_reference": False,
            "state": "open",
            "acceptance": (
                "the installed row must carry the AIO private definition id at +0x040 and the "
                "pack must ship that definition's CMBS .wav under the private key"),
            "first_missing_edge": (
                "the static native alias writes no row bytes: a pack that installs the alias "
                f"without a union row for the source id keeps CMSF2 index "
                f"{HOST_SMALLARM_SOUND_DEFINITION_ID} at +0x040 and never serves CMBS "
                f"definition {SOURCE_SMALLARM_SOUND_DEFINITION_ID}"),
            "closed_paths": [
                "requirement: convert_cmbs_primary_resources.py::_smallarm_sound_references reads "
                "rows[].source_head.row_hex +0x40 and merges the ids into "
                "aio.sound-definition-requirements.v1",
                "export: build_resource_manifest.py builds private id = 2048 + CMBS index and "
                "ships aio_cmbs_<name>.wav plus sound_definitions.txt",
                "row write: convert_cmbs_smallarm_records.py --aio-private-sound writes "
                "aio_sound_private_id(source +0x40) into the union row",
                "pack declaration: pack_builder.py::_copy_private_sound_assets scans smallarm "
                "union rows at +0x40 and refuses a private id with no shipped definition",
                "loader registration: pak_loader.cpp::LoadPrivateSoundDefinitions registers "
                "assets/sounds/sound_definitions.txt; aio_sound_private.cpp serves ids >= 0x800",
            ],
            "open_paths": [
                "convert_cmbs_common_equipment.py: this alias document is the only installed "
                "identity for source 6 in a run whose smallarm stage produced no union row, and "
                "the pack consumer rewrites +0x154/+0x158 only",
            ],
            "evidence_refs": [
                "analysis/porting_wave29_asset_host_path.md#smallarm-0x040-demand-2026-11-17",
                ".tmp/SoundRowProof-20261117/smallarm_records.json",
                ".tmp/SoundExportSmallarm-20261117/out/sound_definitions.txt",
                "db/derived/equipment/cmbs_smallarm_sound_consumer_trace.json",
            ],
            "loader_check": {
                "status": "implemented_compile_only",
                "owner": "B19 sound owner (this task)",
                "site": ("middleware/src/pak_loader.cpp LoadPersonnelSmallarmPrivateRows, "
                         "2895-2917: immediately after the payload copy and before "
                         "AddPersonnelSmallarmPrivateRow"),
                "rule": ("read +0x040; for a value inside [aio::kPrivateSoundIdBase, "
                         "aio::kPrivateSoundIdLimit) require aio::FindPrivateSoundDefinition, else "
                         "log the row index, source id and sound id and refuse the pack. Values "
                         "outside the private domain keep their existing meaning: default-mode "
                         "host registry indices (0..0x4EF) are never refused by range."),
                "mirrors": ("pak_loader.cpp LoadPrimaryNativeRows 1267-1289 (private +0x154/+0x158 "
                            "check); definitions register at 8817 before union rows load at 8842"),
                "fixture_conflict_guard": (
                    "do not reject by range: .tmp/deploy-backup-20261116-163923/cmbs_runtime/"
                    "data/smallarm_union.json carries host indices 43..74 from the default mode"),
                "compile_check": {
                    "command": ("cmd.exe /c .tmp\\B19SoundLoadCheck-20261117\\compile.bat -> "
                                "call vcvars32.bat; cl /nologo /c /O2 /EHsc /std:c++17 /utf-8 "
                                "/Isrc /W4 /D_CRT_SECURE_NO_WARNINGS src\\pak_loader.cpp "
                                "/Fo:.tmp\\B19SoundLoadCheck-20261117\\pak_loader.obj"),
                    "exit_code": 0,
                    "log": ".tmp/B19SoundLoadCheck-20261117/compile.log",
                    "object": ".tmp/B19SoundLoadCheck-20261117/pak_loader.obj",
                    "warnings": ("one pre-existing C4456 at src\\pak_loader.cpp(5629) in "
                                 "LoadStationDescriptorRows, unrelated to this block"),
                    "scope": "compile only: no link, no DLL replacement, no deploy, no game",
                },
                "behaviour_verification": "not performed: no offline entry can execute this code path without linking a module, so the accept/reject behaviour of the new check is unverified",
            },
            "loader_gap": (
                "residual: the new registration check is compiled but not executed; the runtime "
                "outcome for an unregistered private +0x040 id (previously silent no-playback via "
                "aio_sound_private.cpp:306-307) is now a load refusal only by inspection"),
            "loader_note": (
                "serving itself is implemented: aio_sound_private.cpp serves registered ids at or "
                "above 0x800; the check added here is the registration gate in front of that"),
            "loader_observation": (
                "pak_loader.cpp::LoadPrimaryNativeRows refuses a private +0x154/+0x158 id with no "
                "registered definition; LoadPersonnelSmallarmPrivateRows now carries the same "
                "check for +0x040"),
            "private_definition_shipped_by_this_binding": False,
            "name_resolution_source": (
                "tools/convert_cmbs_primary_resources.py reads the CMBS 0x00D47AE4 table; this "
                "converter reads persisted row captures only"),
            "measured_consumer_checks": {
                "scope": ("pure-function calls only, against the persisted proof artifacts; no pack "
                          "argv, no game, no build"),
                "union_document": ".tmp/SoundRowProof-20261117/data/smallarm_union.json",
                "sound_export": ".tmp/SoundExportSmallarm-20261117/out",
                "import_cmbs_content.ImportRun._verify_smallarm_sound_binding": {
                    "real_union_+0x40=2116": "accept",
                    "host_index_73": "reject",
                    "zero": "accept",
                    "private_3000_unshipped": "reject",
                },
                "pack_builder._copy_private_sound_assets": {
                    "real_union_+0x40=2116": ("accept: definitions=38, shipped_files=42, "
                                              "archive_entries=42, "
                                              "install_rel_path=Data/z_aio_cmbs_sounds.brz, "
                                              "smallarm_referenced_private_ids includes 2116"),
                    "host_index_73": ("accept: sub-private values are not scanned, so the copy "
                                      "succeeds and nothing records the host index"),
                    "private_3000_unshipped": "reject: no shipped definition for [3000]",
                },
                "asymmetry": ("pack_builder._copy_private_sound_assets guards only the private "
                              "range (0x800..0x4800); import_cmbs_content."
                              "_verify_smallarm_sound_binding also refuses a host/source-range "
                              "index, so the two consumers disagree on exactly the alias border "
                              "this document names"),
            },
        },
        "evidence": evidence,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bindings", type=Path, default=DEFAULT_BINDINGS)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    result = build_common_equipment_bindings(ROOT, args.bindings)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {args.output}")
    print("validated native-host reuse aliases: smallarm 6->19; Ammo 481->503")
    request = result["sound_definition_requests"][0]
    print("sound: smallarm +0x40 CMBS definition "
          f"{request['source_definition_id']} -> AIO private "
          f"{request['private_definition_id']} (host row carries "
          f"{request['host_row_definition_id']}); union path {request['union_path_status']}, "
          "static alias path carries the host index, B19 open")
    print("runtime_ready=false; target records and write intents are not emitted")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
