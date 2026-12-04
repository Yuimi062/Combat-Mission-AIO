#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Public pack document readers, Name-domain helpers, and primary evidence assemblers.

Shared between ``pack_builder.py`` and standalone producers/orchestrators so no
producer imports private symbols from ``pack_builder``.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


AIO_NAME_NAMESPACE_SCHEMA = "aio.cmbs.name-namespace.v1"
AIO_SOUND_PRIVATE_IDENTITY_SCHEMA = "aio.sound-private-identity.v1"
PERSONNEL_GROUP_ROUTES_SCHEMA = "aio.cmx2.personnel-group-rows.v1"
FORTIFICATION_MINFIELD_IDENTITY_SCHEMA = (
    "aio.cmx2.fortification-minefield-identity.v2"
)

# The documents project_primary_ammo_dependency_fields.consumer_rule opens.  Each of
# its three roots contributes its own set, and a capture that has the root but not the
# files fails inside consumer_rule instead of here, so the check names the files.
PRIMARY_AMMO_EVIDENCE_FILES: Tuple[Tuple[str, str], ...] = (
    # caller_root: the two lookup listings (source and host programs)
    ("toolchain-batch6-primary-http", "source-primary-lookup-listing.json"),
    ("toolchain-batch6-primary-http", "host-primary-lookup-listing.json"),
    # factory_root: results/<side>/tasks/<label>-primary-ammo-factory.json
    ("toolchain-batch11-primary-ammo", "results/cmbs/tasks/source-primary-ammo-factory.json"),
    ("toolchain-batch11-primary-ammo", "results/cmsf2/tasks/host-primary-ammo-factory.json"),
    # operands_root: results/<side>/tasks/<label>-ammo-model-constructor.json
    ("toolchain-batch11-ballistic-operands",
     "results/cmbs/tasks/source-ammo-model-constructor.json"),
    ("toolchain-batch11-ballistic-operands",
     "results/cmsf2/tasks/host-ammo-model-constructor.json"),
)


def load_json(path: Path) -> Any:
    if not path.exists():
        raise FileNotFoundError(f"File not found: {path}")
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def attach_primary_model_assets(db_dir: Path, data_dir: Path) -> dict | None:
    """Package existing source snapshots while retaining unresolved host usage."""
    path = db_dir / "derived/materialized_primary_models/primary_model_assets.json"
    if not path.is_file():
        return None
    component = load_json(path)
    if (component.get("schema") != "aio.cmbs.primary-model-candidates.wave1.v1"
            or component.get("source_title") != "CMBS" or component.get("target_title") != "CMSF2"
            or component.get("runtime_ready") is not False or component.get("host_compatibility_established") is not False
            or component.get("source_payload_root_kind") != "repository_relative_path"):
        raise ValueError("Primary model snapshots must retain their source-only scope and payload origin")
    repo = db_dir.parent.resolve()
    source_root = (repo / component["source_payload_root"]).resolve()
    if not source_root.is_relative_to(repo / ".tmp"):
        raise ValueError("Primary model source snapshots must come from the isolated research directory")
    pack_root = data_dir.parent.resolve()
    destination_root = pack_root / "source_snapshots/primary_models"
    count, total_bytes = 0, 0
    for candidate in component["candidate_assets"]:
        for holder in (candidate, candidate.get("conditional_txt_fallback", {})):
            if not holder.get("source_payload_materialized"):
                continue
            payload = holder["source_payload"]
            relative = Path(payload["relative_path"])
            if relative.is_absolute() or ".." in relative.parts:
                raise ValueError("Primary model payload paths must stay within their source snapshot root")
            source = (source_root / relative).resolve()
            if not source.is_relative_to(source_root) or source.stat().st_size != payload["size_bytes"]:
                raise ValueError(f"Primary model source payload is missing or has a different size: {source}")
            destination = destination_root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, destination)
            payload["package_ref"] = destination.relative_to(pack_root).as_posix()
            count += 1
            total_bytes += payload["size_bytes"]
    component["source_capture_root_provenance"] = component["source_payload_root"]
    component["source_payload_root"] = destination_root.relative_to(pack_root).as_posix()
    component["source_payload_root_kind"] = "package_relative_path"
    component["summary"].update(source_payloads_packaged=count, source_payload_bytes_packaged=total_bytes)
    output = data_dir / "native_primary_model_asset_candidates.json"
    with output.open("w", encoding="utf-8") as stream:
        json.dump(component, stream, ensure_ascii=False, separators=(",", ":"))
        stream.write("\n")
    return {"ref": "data/" + output.name, **component["summary"], "runtime_ready": False,
            "scope": "source snapshots only; no host asset identity, compatibility or active installation"}


def sound_private_identity(sound_export_dir: Path) -> Dict[int, Dict[str, Any]]:
    """Map each source sound resource id to the private definition the export owns.

    ``sound_export.json`` is the sound producer's own identity document: one
    ``definitions[]`` row per source resource identity that names the AIO private
    definition id. The primary rows carry the *source* resource id in +0x154 and
    +0x158; only this map may turn that id into the private one.
    """
    export_file = Path(sound_export_dir) / "sound_export.json"
    if not export_file.is_file():
        raise FileNotFoundError(f"sound export document is missing: {export_file}")
    export = load_json(export_file)
    if export.get("schema") != AIO_SOUND_PRIVATE_IDENTITY_SCHEMA:
        raise ValueError(f"{export_file} is not {AIO_SOUND_PRIVATE_IDENTITY_SCHEMA}")
    mapping: Dict[int, Dict[str, Any]] = {}
    for definition in export.get("definitions") or []:
        if not isinstance(definition, dict):
            raise ValueError(f"{export_file} carries a non-object definition")
        source_id = definition.get("source_resource_id")
        private_id = definition.get("private_definition_id")
        if type(source_id) is not int or type(private_id) is not int:
            continue
        if source_id in mapping:
            raise ValueError(f"{export_file} maps source resource {source_id} twice")
        mapping[source_id] = {
            "private_definition_id": private_id,
            "private_definition_name": definition.get("private_definition_name"),
        }
    if not mapping:
        raise ValueError(f"{export_file} declares no source->private sound identity")
    return mapping


def apply_private_sound_bindings(resources: Dict[str, Any],
                                 identity: Dict[int, Dict[str, Any]]) -> Dict[str, Any]:
    """Retarget the +0x154/+0x158 sound fields at the private definition ids.

    The DB document keeps the source resource id in ``source_value_u32`` with
    status ``scoped_native_resource_reuse`` and writes the *native host* index as
    the target. With a private sound export, those two fields must instead carry
    the AIO private definition id (the producer's ``mapped()`` behaviour): the
    host's own rows and files stay untouched, and the module's detour reads the
    private table. Every other projection is left exactly as captured; a source
    id with no private definition keeps its native reuse and is counted so the
    pack report states how much of the domain still reads host rows.
    """
    rewritten = 0
    retained_native = 0
    for projection in resources["primary_field_projections"]:
        overrides: Dict[int, Optional[str]] = {}
        for field in projection["fields"]:
            offset = field["source_offset_bytes"]
            if offset not in (0x154, 0x158):
                continue
            value = field["source_value_u32"]
            if value == 0:
                field["status"] = "verified_zero_gate_literal"
                field["target_value_u32"] = 0
                overrides[offset] = (0).to_bytes(4, "little").hex()
                continue
            detail = identity.get(int(value))
            if detail is None:
                retained_native += 1
                continue
            private_id = int(detail["private_definition_id"])
            field["status"] = "aio_private_sound_definition"
            field["target_value_u32"] = private_id
            field["private_definition_id"] = private_id
            field["private_definition_name"] = detail.get("private_definition_name")
            if offset == 0x154:
                for branch in field.get("wrapper_commutation") or []:
                    translated = identity.get(int(branch.get("source_result") or 0))
                    translated_id = (int(translated["private_definition_id"])
                                     if translated is not None else None)
                    branch["translated_source_result"] = translated_id
                    branch["host_result"] = private_id
                    branch["agrees"] = translated_id == private_id
            overrides[offset] = private_id.to_bytes(4, "little").hex()
            rewritten += 1
        seen = set()
        intents = []
        for intent in projection.get("host_field_write_intents") or []:
            offset = intent["offset_bytes"]
            if offset in overrides:
                if overrides[offset] is not None:
                    intents.append({"offset_bytes": offset, "raw_hex": overrides[offset]})
                seen.add(offset)
            else:
                intents.append(intent)
        for offset, raw_hex in overrides.items():
            if offset not in seen and raw_hex is not None:
                intents.append({"offset_bytes": offset, "raw_hex": raw_hex})
        projection["host_field_write_intents"] = intents
    resources.setdefault("summary", {})
    resources["summary"]["sound_private_fields"] = rewritten
    resources["summary"]["sound_native_reuse_retained"] = retained_native
    return resources


def relative_to_aio(root: Path, path: Path) -> str:
    """Report a path relative to the workspace root when it is inside it."""
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return str(path)


def missing_primary_ammo_evidence(root: Path) -> List[str]:
    """Return ``"<relative path> (<file|details>)"`` for every capture consumer_rule needs.

    Nothing is resolved through a directory test: a root that exists while its task
    files do not is exactly the case that used to reach consumer_rule and fail there.
    Two kinds of entry are reported -- the document consumer_rule hands to ``_read``
    (``file``) and the capture a task file points at through ``details_ref``
    (``details``), because ``_function`` follows that reference one step later.
    """
    missing: List[str] = []
    for relative_dir, filename in PRIMARY_AMMO_EVIDENCE_FILES:
        path = root / ".tmp" / relative_dir / filename
        if not path.is_file():
            missing.append(f"{relative_to_aio(root, path)} (file)")
            continue
        try:
            task = load_json(path)
        except (OSError, ValueError) as error:
            missing.append(f"{relative_to_aio(root, path)} (unreadable: {error})")
            continue
        details_ref = task.get("details_ref") if isinstance(task, dict) else None
        if not isinstance(details_ref, str) or not details_ref:
            continue
        details_path = path.parent.parent / details_ref
        if not details_path.is_file():
            missing.append(f"{relative_to_aio(root, details_path)} (details)")
    return missing


def attach_primary_consumer_evidence(db_dir: Path, data_dir: Path,
                                     name_namespace: dict | None = None,
                                     resource_bindings: dict | None = None,
                                     sound_identity: Dict[int, Dict[str, Any]] | None = None
                                     ) -> dict | None:
    """Copy optional record-type observations without approving runtime rows."""
    path = db_dir / "derived/equipment/primary_pair_consumer_evidence.json"
    if not path.is_file():
        return None
    from personnel_dependency_slice import _primary_pair_getter_rule

    evidence = load_json(path)
    matched = _primary_pair_getter_rule(evidence)
    if matched is None:
        raise ValueError(f"invalid conditional primary consumer evidence: {path}")
    index, rule = matched
    inventory_path = db_dir / "derived/equipment/primary_consumer_inventory.json"
    inventory_summary = None
    if inventory_path.is_file():
        inventory = load_json(inventory_path)
        if (inventory.get("schema") != "aio.primary-consumer-inventory.v1"
                or inventory.get("source_title") != "CMBS" or inventory.get("target_title") != "CMSF2"
                or inventory.get("runtime_ready") is not False
                or inventory.get("identity_mapping_status") != "unmapped"
                or inventory.get("field_conversions_authorized") != 0):
            raise ValueError("primary consumer inventory must remain native observations")
        with open(data_dir / "native_primary_consumer_inventory.json", "w", encoding="utf-8") as stream:
            json.dump(inventory, stream, ensure_ascii=False, separators=(",", ":"))
            stream.write("\n")
        rule["consumer_inventory_ref"] = "data/native_primary_consumer_inventory.json"
        inventory_summary = {"ref": "data/native_primary_consumer_inventory.json",
                             **{side: inventory[side]["summary"] for side in ("source", "target")}}
        if "simple_method_correspondences" in inventory:
            inventory_summary["simple_method_correspondences"] = inventory["simple_method_correspondences"]["summary"]
    resource_path = db_dir / "derived/equipment/primary_resource_field_bindings.json"
    resource_summary = None
    if resource_bindings is not None or resource_path.is_file():
        resources = (resource_bindings if resource_bindings is not None
                     else load_json(resource_path))
        if (resources.get("schema") != "aio.primary-resource-field-bindings.v1"
                or resources.get("source_title") != "CMBS" or resources.get("target_title") != "CMSF2"
                or resources.get("runtime_ready") is not False
                or resources.get("complete_host_primary_records_emitted") != 0):
            raise ValueError("primary resource fields must remain scoped sparse conversions")
        if sound_identity:
            resources = apply_private_sound_bindings(resources, sound_identity)
        source_rows = {row["native_row_index"]: row for row in rule["source"]["rows"]}
        side_index_rows = {}
        if resources.get("primary_0x150_side_table_projection"):
            native = load_json(db_dir.parent / "analysis/porting_wave55_native_cmbs.json")
            scan = native["primary_native_key_reader_rows"]
            if (native.get("program") != "cmbs_unpacked.exe"
                    or int(scan["row_base"], 16) != 0x00BFA8B0
                    or scan.get("row_stride_bytes") != 0x2D8):
                raise ValueError("primary side-index fields require the captured CMBS physical rows")
            side_index_rows = {row["index"]: row for row in scan["entries"]}
        for projection in resources["primary_field_projections"]:
            actual = source_rows[projection["source_primary_index"]]
            observed = {field["row_offset_bytes"]: field["value_u32"]
                        for field in actual["field_projection"].values()}
            if side_index_rows:
                native_row = side_index_rows[projection["source_primary_index"]]
                raw = bytes.fromhex(native_row["raw_hex"])
                if (native_row.get("status") != "captured" or len(raw) != 0x2D8
                        or int(native_row["address"], 16) != int(actual["physical_row_address"], 16)):
                    raise ValueError("primary side-index source row coordinates disagree")
                observed[0x150] = int.from_bytes(raw[0x150:0x154], "little")
            if (projection.get("target_primary_index") is not None
                    or any(observed.get(field["source_offset_bytes"]) != field["source_value_u32"]
                           for field in projection["fields"])):
                raise ValueError("primary resource projection disagrees with captured source fields")
        with open(data_dir / "native_primary_resource_field_bindings.json", "w", encoding="utf-8") as stream:
            json.dump(resources, stream, ensure_ascii=False, separators=(",", ":"))
            stream.write("\n")
        rule["scoped_resource_field_bindings_ref"] = "data/native_primary_resource_field_bindings.json"
        rule["identity_mapping_domain"] = "primary_kind0_table_index"
        resource_summary = {"ref": "data/native_primary_resource_field_bindings.json", **resources["summary"]}
    scalar_path = db_dir / "derived/equipment/primary_scalar_field_bindings.json"
    scalar_summary = None
    if scalar_path.is_file():
        scalars = load_json(scalar_path)
        if (scalars.get("schema") != "aio.primary-scalar-field-bindings.v1"
                or scalars.get("source_title") != "CMBS" or scalars.get("target_title") != "CMSF2"
                or scalars.get("runtime_ready") is not False
                or scalars.get("identity_mapping_status") != "unmapped"
                or scalars.get("complete_host_primary_records_emitted") != 0
                or any(row.get("target_primary_index") is not None for row in scalars["primary_field_projections"])):
            raise ValueError("primary scalar plans must retain unmapped identity and sparse field scope")
        with open(data_dir / "native_primary_scalar_field_bindings.json", "w", encoding="utf-8") as stream:
            json.dump(scalars, stream, ensure_ascii=False, separators=(",", ":"))
            stream.write("\n")
        rule["scoped_scalar_field_bindings_ref"] = "data/native_primary_scalar_field_bindings.json"
        scalar_summary = {"ref": "data/native_primary_scalar_field_bindings.json", **scalars["summary"]}
    codec_path = db_dir / "derived/equipment/primary_key_codec.json"
    codec_summary = None
    if codec_path.is_file():
        codec = load_json(codec_path)
        if (codec.get("schema") != "aio.primary-key-codec-observations.v1"
                or codec.get("source_title") != "CMBS" or codec.get("target_title") != "CMSF2"
                or codec.get("runtime_ready") is not False
                or codec.get("identity_mapping_status") != "unmapped"
                or codec.get("private_keys_registered") != 0):
            raise ValueError("primary native key observations must not imply private key registration")
        with open(data_dir / "native_primary_key_codec.json", "w", encoding="utf-8") as stream:
            json.dump(codec, stream, ensure_ascii=False, separators=(",", ":"))
            stream.write("\n")
        rule["native_key_codec_ref"] = "data/native_primary_key_codec.json"
        codec_summary = {"ref": "data/native_primary_key_codec.json", **codec["summary"]}
    additional = {}
    # The completion projection (+0x178/+0x17C model-name index, +0x188
    # category code, +0x1C8 verbatim flag) is derived from the shipped
    # CMBS/CMSF2 images and their static captures, never from a per-run import.
    # A --db-dir that is a partial imported snapshot (for example the
    # importer's shared evidence copy) still consumes the canonical component
    # instead of silently omitting the planned bytes; every caller goes through
    # this one copy list.
    completion_path = db_dir / "derived/equipment/primary_completion_field_bindings.json"
    if not completion_path.is_file():
        canonical_completion = (Path(__file__).resolve().parent.parent
                                / "db/derived/equipment/primary_completion_field_bindings.json")
        if canonical_completion.is_file():
            completion_path = canonical_completion
    for filename, schema, link in (
            ("primary_step_profile_bindings.json", "aio.primary-step-profile-bindings.v1", "step_profile_bindings"),
            ("primary_completion_field_bindings.json", "aio.primary-completion-field-bindings.v1", "completion_field_bindings"),
            ("primary_ammo_slot_bindings.json", "aio.primary-ammo-slot-bindings.v1", "ammo_slot_bindings"),
            ("native_ammo_table_reference_inventory.json", "aio.native-ammo-table-reference-inventory.v1", "ammo_table_reference_inventory"),
            ("native_ammo_key_lookup_consumers.json", "aio.native-ammo-key-lookup-consumers.v1", "ammo_key_lookup_consumers"),
            ("native_ammo_descriptor_reference_routes.json", "aio.native-ammo-descriptor-reference-routes.v1", "ammo_descriptor_reference_routes"),
            ("native_descriptor_leaf_call_inputs.json", "aio.native-descriptor-leaf-call-inputs.v1", "descriptor_leaf_call_inputs"),
            ("tag33_state_header_codec.json", "aio.native-tag33-state-header-codec.v1", "tag33_state_header_codec"),
            ("primary_ballistic_simple_consumers.json", "aio.primary-ballistic-simple-consumers.v1", "ballistic_simple_consumers"),
            ("name_parser_compatibility.json", "aio.name-parser-compatibility.v1", "name_parser_compatibility"),
            ("primary_label_field_bindings.json", "aio.primary-label-field-bindings.v1", "label_field_bindings"),
            ("primary_selector_field_bindings.json", "aio.primary-selector-field-bindings.v1", "selector_field_bindings"),
            ("primary_class_code_field_bindings.json", "aio.primary-class-code-field-bindings.v1", "class_code_field_bindings"),
            ("primary_flag_field_bindings.json", "aio.primary-flag-field-bindings.v1", "flag_field_bindings"),
            ("primary_constructor_routes.json", "aio.primary-constructor-routes.v1", "primary_constructor_routes"),
            ("primary_identity_dependencies.json", "aio.primary-identity-dependencies.v1", "primary_identity_dependencies"),
            ("primary_model_dependencies.json", "aio.primary-model-dependencies.v1", "primary_model_dependencies"),
            ("primary_model_name_field_bindings.json", "aio.primary-model-name-field-bindings.v1", "model_name_field_bindings"),
            ("weapon_stream_codec.json", "aio.weapon-stream-interface-codec.v1", "weapon_stream_codec"),
            ("ammo_physical_descriptor_plans.json", "aio.ammo.physical-descriptor-plans.v1", "ammo_physical_descriptor_plans"),
            ("cmbs_name_mismatch_ammo_batch_plan.json", "aio.cmbs.name-mismatch-ammo-batch-plan.v1", "name_mismatch_ammo_batch_plan"),
            ("weapon_factory_dispatch.json", "aio.weapon-factory-dispatch.v1", "weapon_factory_dispatch")):
        aio_root = Path(__file__).resolve().parent.parent
        cmbs_capture = aio_root / "analysis" / "porting_wave55_native_cmbs.json"
        cmsf2_capture = aio_root / "analysis" / "porting_wave55_native_cmsf2.json"
        component_path = (completion_path
                          if filename == "primary_completion_field_bindings.json"
                          else db_dir / "derived/equipment" / filename)
        if filename == "primary_label_field_bindings.json" and cmbs_capture.is_file() and cmsf2_capture.is_file():
            import convert_cmbs_primary_labels
            component = convert_cmbs_primary_labels.build_labels(
                cmbs_capture, cmsf2_capture, aio_root)
        elif not component_path.is_file():
            continue
        else:
            component = load_json(component_path)
        if (component.get("schema") != schema or component.get("runtime_ready") is not False
                or component.get("source_title") != "CMBS" or component.get("target_title") != "CMSF2"):
            raise ValueError(f"Invalid scoped native primary component: {component_path}")
        output_name = filename if filename.startswith("native_") else "native_" + filename
        with open(data_dir / output_name, "w", encoding="utf-8") as stream:
            json.dump(component, stream, ensure_ascii=False, separators=(",", ":"))
            stream.write("\n")
        rule[link + "_ref"] = "data/" + output_name
        additional[link] = {"ref": "data/" + output_name, **component["summary"]}
    namespace_path = data_dir.parent / "mappings/name_namespace.json"
    # The ammo dependency-field projection reads the captured primary HTTP listing
    # from the source workspace.  An isolated source-only db does not carry it, so
    # the projection is produced only when that listing exists; otherwise the field
    # stays unset and no substitute document is invented.
    missing_evidence = missing_primary_ammo_evidence(db_dir.parent)
    if name_namespace is not None and not missing_evidence:
        from project_primary_ammo_dependency_fields import export as project_ammo_fields
        ammo_fields = project_ammo_fields(db_dir.parent, namespace_path, all_active=False,
                                         namespace=name_namespace)
        output_name = "native_primary_ammo_dependency_field_projections.json"
        with open(data_dir / output_name, "w", encoding="utf-8") as stream:
            json.dump(ammo_fields, stream, ensure_ascii=False, separators=(",", ":"))
            stream.write("\n")
        rule["ammo_dependency_field_projections_ref"] = "data/" + output_name
        additional["ammo_dependency_field_projections"] = {
            "ref": "data/" + output_name, **ammo_fields["summary"]}
    else:
        # Explicit absence: the reader of this evidence document must be able to see
        # that the projection was not produced and why, instead of finding a field
        # silently missing next to one that was.
        rule["ammo_dependency_field_projections_status"] = (
            "not_produced_missing_source_capture"
            if name_namespace is not None else "not_produced_no_name_namespace")
        rule["ammo_dependency_field_projections_reason"] = (
            "the primary ammo consumer evidence this projection validates is absent; the "
            "projection is not derived from a substitute source"
            if name_namespace is not None
            else "no prepared Name namespace was resolved for this build")
        rule["ammo_dependency_field_projections_missing_files"] = missing_evidence
    rule["sparse_record_plan_ref"] = "data/native_primary_sparse_record_plans.json"
    with open(data_dir / "native_primary_consumer_evidence.json", "w", encoding="utf-8") as stream:
        json.dump(evidence, stream, ensure_ascii=False, separators=(",", ":"))
        stream.write("\n")
    from compose_primary_record_plans import compose_primary_record_plans
    sparse = compose_primary_record_plans(data_dir)
    with open(data_dir / "native_primary_sparse_record_plans.json", "w", encoding="utf-8") as stream:
        json.dump(sparse, stream, ensure_ascii=False, separators=(",", ":"))
        stream.write("\n")
    return {
        "ref": f"data/native_primary_consumer_evidence.json#/rules/{index}",
        "source_rows_observed": len(rule["source"].get("rows", [])),
        "host_rows_observed": len(rule["target"].get("rows", [])),
        "identity_mapping_status": "unmapped",
        "scoped_resource_field_bindings": resource_summary,
        "scoped_scalar_field_bindings": scalar_summary,
        "native_key_codec": codec_summary,
        "consumer_inventory": inventory_summary,
        "sparse_record_plans": {"ref": "data/native_primary_sparse_record_plans.json", **sparse["summary"]},
        "source_model_assets": attach_primary_model_assets(db_dir, data_dir),
        **additional,
        "runtime_ready": False,
    }


def pool_name_dictionary(db_dir: Path) -> List[Dict[str, Any]]:
    """Read the source title's real UI Name dictionary (strings.txt Name order).

    ``materialize_cmbs_names.py`` validates ``db/dictionaries/cmbs_names.json``
    against the raw strings.txt ``Name`` blocks and builds the prepared namespace
    from that exact order, so this dictionary is the authority for what a source
    ordinal actually says.  The producer re-reads it instead of trusting a
    numeric range, and it must agree with the prepared namespace entry texts.
    """
    path = db_dir / "dictionaries" / "cmbs_names.json"
    if not path.is_file():
        raise FileNotFoundError(f"CMBS Name dictionary is missing: {path}")
    entries = load_json(path)
    if not isinstance(entries, list) or not entries:
        raise ValueError(f"CMBS Name dictionary is not a non-empty list: {path}")
    for index, entry in enumerate(entries):
        if (not isinstance(entry, dict) or entry.get("source_index") != index
                or not isinstance(entry.get("text"), str)):
            raise ValueError(f"CMBS Name dictionary entry {index} is malformed: {path}")
    return entries


class PoolNameDomain:
    """The prepared CMBS Name namespace as the pack's real UI Name domain.

    ``materialize_cmbs_names.py`` keeps every original host Name block and
    appends every nonzero source Name block, so a prepared ordinal resolves in
    the strings.txt ``Name`` section the native name getter reads.  A complete
    raw-block match reuses an existing host ordinal; every other nonzero source
    Name uses its appended ordinal, which makes the pack depend on the shipped
    ``z_aio_cmbs_names.brz`` archive.  Source ordinal 0 is the native sentinel
    and stays 0.
    """

    def __init__(self, namespace: Dict[str, Any],
                 dictionary: List[Dict[str, Any]]) -> None:
        if (not isinstance(namespace, dict)
                or namespace.get("schema") != AIO_NAME_NAMESPACE_SCHEMA):
            raise ValueError(
                f"expected the prepared CMBS Name namespace ({AIO_NAME_NAMESPACE_SCHEMA})")
        entries = namespace.get("entries")
        if not isinstance(entries, list) or len(entries) != len(dictionary):
            raise ValueError(
                "prepared CMBS Name namespace entries do not match the source Name dictionary")
        summary = namespace.get("summary") or {}
        max_prepared = summary.get("max_prepared_host_index")
        if isinstance(max_prepared, bool) or not isinstance(max_prepared, int):
            max_prepared = None
        for index, (entry, dictionary_entry) in enumerate(zip(entries, dictionary)):
            if not isinstance(entry, dict) or entry.get("source_index") != index:
                raise ValueError(f"prepared CMBS Name namespace entry {index} is malformed")
            if entry.get("source_text") != dictionary_entry["text"]:
                raise ValueError(
                    f"prepared CMBS Name namespace entry {index} text disagrees with the source "
                    "Name dictionary")
            prepared = entry.get("prepared_host_index")
            if isinstance(prepared, bool) or not isinstance(prepared, int) or prepared < 0:
                raise ValueError(
                    f"prepared CMBS Name namespace entry {index} has no prepared host ordinal")
            existing = entry.get("existing_host_name_index")
            if existing is not None and (
                    isinstance(existing, bool) or not isinstance(existing, int) or existing < 0):
                raise ValueError(
                    f"prepared CMBS Name namespace entry {index} has an invalid existing host "
                    "ordinal")
        self.entries = entries
        self.max_prepared = max_prepared
        self._cache: Dict[int, Dict[str, Any]] = {}

    def map(self, source_name_id: int, label: str) -> Dict[str, Any]:
        """Rewrite one source Name ordinal into the prepared host domain."""
        if (isinstance(source_name_id, bool) or not isinstance(source_name_id, int)
                or source_name_id < 0):
            raise ValueError(f"{label}: {source_name_id!r} is not a non-negative Name ordinal")
        cached = self._cache.get(source_name_id)
        if cached is not None:
            return cached
        if source_name_id == 0:
            result = {
                "source_name_id": 0,
                "host_name_id": 0,
                "name_route": "zero_sentinel_preserved",
                "source_text": "",
            }
        elif source_name_id >= len(self.entries):
            raise ValueError(
                f"{label}: source Name ordinal {source_name_id} is not captured in the prepared "
                f"CMBS Name namespace (max {len(self.entries) - 1})")
        else:
            entry = self.entries[source_name_id]
            existing = entry.get("existing_host_name_index")
            if existing is not None:
                host, route = int(existing), "existing_host_name_index"
            else:
                host, route = int(entry["prepared_host_index"]), "prepared_host_name_index"
                if self.max_prepared is not None and host > self.max_prepared:
                    raise ValueError(
                        f"{label}: prepared host ordinal {host} for source Name "
                        f"{source_name_id} leaves the prepared namespace "
                        f"(max {self.max_prepared})")
            result = {
                "source_name_id": source_name_id,
                "host_name_id": host,
                "name_route": route,
                "source_text": entry["source_text"],
            }
        self._cache[source_name_id] = result
        return result


def read_pool_name_namespace_catalog(db_dir: Path,
                                     names_resource_dir: Optional[Path]) -> Dict[str, Any]:
    """Load the prepared CMBS Name catalog without writing the pack tree.

    A declared-subset closure produces the pool document before the pack's own
    name resource is materialized, so the catalog is read (``--names-resource-dir``)
    or deduced from the current dictionaries here; the materialized resource is
    re-checked against every emitted pool ordinal before the pack is written.
    """
    if names_resource_dir is not None:
        catalog_path = Path(names_resource_dir) / "name_namespace.json"
        catalog = load_json(catalog_path)
        if not isinstance(catalog, dict) or catalog.get("schema") != AIO_NAME_NAMESPACE_SCHEMA:
            raise ValueError(
                f"{catalog_path} does not declare the {AIO_NAME_NAMESPACE_SCHEMA} schema")
        return catalog
    from materialize_cmbs_names import build_name_namespace
    catalog, _merged = build_name_namespace(db_dir.parent)
    return catalog


def read_personnel_group_rows(path: Path) -> Dict[str, Any]:
    """Read the personnel-group producer's squad/team host routes.

    The producer (``convert_cmbs_personnel_groups.py``) owns the conversion and
    the native evidence; this reader only projects the route identity the pack
    needs: ``(type_tag, source_id) -> host_target_slot`` plus an explicit
    blocker when no host row exists.  Two shapes are accepted so a producer can
    either emit one flat ``routes`` list or separate ``squads``/``teams``
    collections:

    * ``{"routes": [{"type_tag": 5|6, "source_id": N, ...}]}``
    * ``{"squads": [...], "teams": [...]}`` with ``source_squad_id`` /
      ``source_team_id`` (``source_id`` is accepted as the alias).

    A route is emittable only when it names a positive integer
    ``host_target_slot`` and does not carry a blocker; nothing is derived from
    a name, a same-looking number, or a missing field.
    """
    path = Path(path)
    document = load_json(path)
    if not isinstance(document, dict):
        raise ValueError(f"{path} is not a JSON object")
    schema = document.get("schema")
    if schema is not None and schema not in (PERSONNEL_GROUP_ROUTES_SCHEMA,
                                             FORTIFICATION_MINFIELD_IDENTITY_SCHEMA):
        if not any(key in document for key in (
                "routes", "squads", "teams", "minefield_unit_records",
                "fortification_unit_records")):
            raise ValueError(
                f"{path} declares schema {schema!r} and exposes no routes/squads/teams")
    rows: List[Dict[str, Any]] = []
    for key, tag, id_keys in (
            ("routes", None, ("source_id",)),
            ("squads", 5, ("source_squad_id", "source_id")),
            ("teams", 6, ("source_team_id", "source_id")),
            ("support_unit_records", 9, ("source_id",)),
            ("air_support_unit_records", 10, ("source_id",)),
            ("minefield_unit_records", 7, ("source_id",)),
            ("fortification_unit_records", 11, ("source_id",))):
        entries = document.get(key)
        if entries is None:
            continue
        if not isinstance(entries, list):
            raise ValueError(f"{path} {key} is not a list")
        for index, entry in enumerate(entries):
            if not isinstance(entry, dict):
                raise ValueError(f"{path} {key}[{index}] is not an object")
            entry_tag = tag if tag is not None else entry.get("type_tag")
            if isinstance(entry_tag, bool) or entry_tag not in (5, 6, 7, 9, 10, 11):
                raise ValueError(
                    f"{path} {key}[{index}] has no valid type_tag (expected 5, 6, 7, "
                    "9, 10 or 11)")
            if entry_tag == 9 and key != "support_unit_records":
                raise ValueError(
                    f"{path} {key}[{index}] declares type_tag 9 outside "
                    "support_unit_records; the flat route list carries only type 5/6")
            if entry_tag == 10 and key != "air_support_unit_records":
                raise ValueError(
                    f"{path} {key}[{index}] declares type_tag 10 outside "
                    "air_support_unit_records; the flat route list carries only type 5/6")
            if entry_tag == 7 and key != "minefield_unit_records":
                raise ValueError(
                    f"{path} {key}[{index}] declares type_tag 7 outside "
                    "minefield_unit_records; the identity route keeps (7, id)")
            if entry_tag == 11 and key != "fortification_unit_records":
                raise ValueError(
                    f"{path} {key}[{index}] declares type_tag 11 outside "
                    "fortification_unit_records; the identity route keeps (11, id)")
            source_id = None
            for id_key in id_keys:
                value = entry.get(id_key)
                if isinstance(value, int) and not isinstance(value, bool) and value > 0:
                    source_id = value
                    break
            if source_id is None:
                raise ValueError(
                    f"{path} {key}[{index}] has no valid source id ({'/'.join(id_keys)})")
            rows.append({"type_tag": int(entry_tag), "source_id": source_id, "entry": entry,
                         "collection": key, "index": index})

    routes: Dict[Tuple[int, int], Dict[str, Any]] = {}
    for row in rows:
        key = (row["type_tag"], row["source_id"])
        if key in routes:
            raise ValueError(
                f"{path} routes type_tag {key[0]} source {key[1]} more than once")
        entry = row["entry"]
        blocker = entry.get("blocker")
        blocker = dict(blocker) if isinstance(blocker, dict) else None
        slot = entry.get("host_target_slot", entry.get("host_slot",
                                                       entry.get("target_slot")))
        emittable = (
            entry.get("emittable", entry.get("runtime_ready", False)) is True
            and isinstance(slot, int) and not isinstance(slot, bool) and slot > 0
            and blocker is None)
        if not emittable and blocker is None:
            blocker = {
                "code": "PERSONNEL_HOST_ROUTE_MISSING",
                "reason": (
                    f"tag-{key[0]} source record {key[1]} has no host runtime row in "
                    f"{path.name} (no positive host_target_slot or an explicit non-ready "
                    "status); its source dependencies are carried by the closure report but "
                    "the loader cannot spawn it"),
            }
        routes[key] = {
            "emittable": emittable,
            "type_tag": key[0],
            "source_id": key[1],
            "host_target_slot": int(slot) if isinstance(slot, int)
            and not isinstance(slot, bool) and slot > 0 else None,
            "kind": entry.get("kind") or entry.get("route") or "personnel_group_row",
            "row_ref": entry.get("row_ref"),
            "target_identity_domain": entry.get("target_identity_domain"),
            "soldier_template_rows": entry.get("soldier_template_rows")
            or entry.get("soldier_templates"),
            "blocker": blocker,
            "collection": row["collection"],
            "collection_index": row["index"],
        }
    return {
        "path": str(path),
        "document": document,
        "routes": routes,
        "counts": {
            "total": len(routes),
            "emittable": sum(1 for route in routes.values() if route["emittable"]),
            "squad_routes": sum(1 for key in routes if key[0] == 5),
            "team_routes": sum(1 for key in routes if key[0] == 6),
            "support_routes": sum(1 for key in routes if key[0] == 9),
            "support_emittable": sum(1 for key, route in routes.items()
                                     if key[0] == 9 and route["emittable"]),
            "air_support_routes": sum(1 for key in routes if key[0] == 10),
            "air_support_emittable": sum(1 for key, route in routes.items()
                                         if key[0] == 10 and route["emittable"]),
            "minefield_routes": sum(1 for key in routes if key[0] == 7),
            "minefield_emittable": sum(1 for key, route in routes.items()
                                       if key[0] == 7 and route["emittable"]),
            "fortification_routes": sum(1 for key in routes if key[0] == 11),
            "fortification_emittable": sum(1 for key, route in routes.items()
                                           if key[0] == 11 and route["emittable"]),
        },
    }
