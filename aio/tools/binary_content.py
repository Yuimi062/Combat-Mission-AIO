"""Encode the remaining pack content documents into the runtime table.

Each encoder keeps the fields the existing registration function reads:
row bytes, persistent identity, bindings, and sound status. It does not
invent a second table registry.
"""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Iterable, Optional

from binary_pack_codec import (
    REF_POOL_META,
    REF_ROW_META,
    CompileError,
    _as_i32,
    _as_u32,
    _load,
    _unhex,
)

REF_NAME_ALIAS = 34
REF_SMALLARM_ALIAS = 35
REF_AMMO_ALIAS = 36
REF_CONDITIONAL = 37
REF_STATION_BINDING = 38
REF_STATION_SITE = 39
REF_MORTAR_AMMO = 40
REF_GRENADE_CLASS = 41
REF_GRENADE_NATIVE = 42
REF_CLASS5_SOUND = 43
REF_CLASS5_BINDING = 44
REF_AIR_WEAPON = 45
REF_NATION = 46
REF_MEMBERSHIP = 47
REF_FORTIFICATION = 48
REF_CAPABILITY = 49
REF_EQUIPMENT = 50
REF_POOL_CANDIDATE = 51

DEDICATED_FILES = (
    "primary_native_rows.json",
    "name_view_union.json",
    "squad_rows.json",
    "smallarm_union.json",
    "station_descriptor_rows.json",
    "station_mortar_profiles.json",
    "grenade_private_rows.json",
    "grenade_class5_pool_rows.json",
    "support_union_rows.json",
    "air_support_union_rows.json",
    "pools.json",
    "vehicle_single_vehicle_membership.json",
    "specialist_teams_membership.json",
    "nation_soft_factors.json",
    "fortification_minefield_routes.json",
    "personnel_appearance_private_rows.json",
    "private_personnel_d40_crew_rows.json",
    "personnel_weapon_set_private_rows.json",
    "personnel_body_name_projection.json",
    "personnel_static_descriptor3_projection.json",
    "personnel_group_rows.json",
    "native_equipment_bindings.json",
    "personnel_equipment_projection.json",
    "wave3_indep_capabilities.json",
)


def _u32(item, key: str, where: str, default: Optional[int] = None,
         minimum: int = 0, maximum: int = 0xFFFFFFFF) -> int:
    if not isinstance(item, dict) or key not in item or item[key] is None:
        if default is None:
            raise CompileError(f"{where} lacks {key}")
        return default
    return _as_u32(item[key], f"{where} {key}", minimum, maximum)


def _opt_u32(item, key: str, where: str) -> Optional[int]:
    if not isinstance(item, dict) or key not in item or item[key] is None:
        return None
    return _as_u32(item[key], f"{where} {key}")


def _opt_i32_bits(item, key: str, where: str) -> int:
    if not isinstance(item, dict) or key not in item or item[key] is None:
        return 0
    return _as_i32(item[key], f"{where} {key}") & 0xFFFFFFFF


def _hex(item, keys: Iterable[str], size: int, where: str) -> bytes:
    if not isinstance(item, dict):
        raise CompileError(f"{where} is not an object")
    for key in keys:
        if key in item and isinstance(item[key], str):
            return _unhex(item[key], size, f"{where} {key}")
    raise CompileError(f"{where} has no row bytes")


def _pad(payload: bytes, stride: int, where: str) -> bytes:
    if len(payload) > stride:
        raise CompileError(f"{where} is {len(payload)} bytes, stride is {stride}")
    return payload + bytes(stride - len(payload))


def _prefix_row(prefix: int, logical: bytes, stride: int, where: str) -> bytes:
    if 4 + len(logical) > stride:
        raise CompileError(f"{where} logical row does not fit stride {stride}")
    row = prefix.to_bytes(4, "little") + logical
    return row + bytes(stride - len(row))


def encode_remaining(writer, data_dir: Path) -> list:
    consumed = []
    encoders = (
        ("primary_native_rows.json", _encode_primary),
        ("name_view_union.json", _encode_name_view),
        ("squad_rows.json", _encode_squad),
        ("smallarm_union.json", _encode_smallarm),
        ("station_descriptor_rows.json", _encode_station),
        ("station_mortar_profiles.json", _encode_mortar),
        ("grenade_private_rows.json", _encode_grenade),
        ("grenade_class5_pool_rows.json", _encode_class5),
        ("support_union_rows.json", _encode_support),
        ("air_support_union_rows.json", _encode_air),
        ("pools.json", _encode_pools),
        ("vehicle_single_vehicle_membership.json", _encode_single_membership),
        ("specialist_teams_membership.json", _encode_specialist_membership),
        ("nation_soft_factors.json", _encode_nation),
        ("fortification_minefield_routes.json", _encode_fortification),
        ("personnel_appearance_private_rows.json", _encode_appearance),
        ("private_personnel_d40_crew_rows.json", _encode_d40),
        ("personnel_weapon_set_private_rows.json", _encode_weapon_set),
        ("personnel_body_name_projection.json", _encode_body_name),
        ("personnel_static_descriptor3_projection.json", _encode_static_descriptor),
        ("personnel_group_rows.json", _encode_group_routes),
        ("personnel_equipment_projection.json", _encode_equipment_projection),
        ("native_equipment_bindings.json", _encode_equipment_bindings),
        ("wave3_indep_capabilities.json", _encode_capabilities),
    )
    for name, encoder in encoders:
        path = data_dir / name
        if not path.is_file():
            continue
        encoder(writer, path)
        consumed.append(path)
    return consumed


def _encode_primary(writer, path: Path) -> None:
    doc = _load(path)
    if doc.get("schema") != "aio.primary-native-rows.v1":
        raise CompileError(f"{path.name}: primary schema mismatch")
    if _u32(doc, "host_row_stride_bytes", path.name) != 0x200 or doc.get("complete_host_records") is not True:
        raise CompileError(f"{path.name}: primary record declaration mismatch")
    rows = doc.get("rows")
    if not isinstance(rows, list):
        raise CompileError(f"{path.name}: primary rows are missing")
    if not rows:
        return
    section = writer.section(24, 0x200, identity=True)
    seen = set()
    for index, item in enumerate(rows):
        if not isinstance(item, dict) or set(item) != {"host_persistent_key", "raw_hex"}:
            raise CompileError(f"{path.name}: primary row {index} must contain exactly two fields")
        key = _u32(item, "host_persistent_key", f"{path.name} row {index}", minimum=1, maximum=0x7FFF)
        if key in seen:
            raise CompileError(f"{path.name}: duplicate primary key {key}")
        seen.add(key)
        raw = _unhex(item["raw_hex"], 0x200, f"{path.name} row {index}")
        embedded = int.from_bytes(raw[4:8], "little")
        if embedded != key:
            raise CompileError(f"{path.name}: primary row {index} payload key disagrees")
        section.add(raw, (key, embedded, index, 0))


def _add_name_view(writer, target: int, logical: bytes, where: str) -> int:
    section = writer.section(27, 0x30, identity=True)
    raw = _prefix_row(target, logical, 0x30, where)
    for index, identity in enumerate(section.identities):
        if identity[0] != target:
            continue
        if section.rows[index] != raw:
            raise CompileError(f"{where} conflicts with shared name-view row {target}")
        return index
    return section.add(raw, (target, target + 1, target, 0))


def _encode_name_view(writer, path: Path) -> None:
    doc = _load(path)
    if doc.get("schema") != "aio.cmx2.name-view-union.v1":
        raise CompileError(f"{path.name}: name-view schema mismatch")
    rows = doc.get("rows")
    if not isinstance(rows, list):
        raise CompileError(f"{path.name}: name-view rows are missing")
    for index, item in enumerate(rows):
        where = f"{path.name} row {index}"
        target = _opt_u32(item, "target_view_index", where)
        if target is None:
            target = _opt_u32(item, "index", where)
        if target is None or target < 328:
            raise CompileError(f"{where} target row must be >= 328")
        logical = _hex(item, ("payload_hex", "logical_row_hex", "raw_hex"), 0x2C, where)
        metadata = item.get("metadata_dwords")
        if metadata is not None:
            if not isinstance(metadata, list) or len(metadata) != 3:
                raise CompileError(f"{where} metadata_dwords must hold three dwords")
            logical = bytearray(logical)
            for dword_index, value in enumerate(metadata):
                logical[0x20 + dword_index * 4:0x24 + dword_index * 4] = _as_u32(
                    value, f"{where} metadata").to_bytes(4, "little")
            logical = bytes(logical)
        declared = _opt_u32(item, "target_id_plus_one", where)
        if declared is not None and declared != target + 1:
            raise CompileError(f"{where} target_id_plus_one disagrees with row {target}")
        row_index = _add_name_view(writer, target, logical, where)
        for key in ("source_view_index", "previous_index"):
            local = _opt_u32(item, key, where)
            if local is None:
                continue
            writer.add_ref(REF_NAME_ALIAS, 27, row_index, target_source_key=local, aux0=target)


def _encode_squad(writer, path: Path) -> None:
    doc = _load(path)
    if doc.get("schema") != "aio.cmx2.squad-union.v1":
        raise CompileError(f"{path.name}: squad schema mismatch")
    native = _opt_u32(doc, "native_rows", path.name)
    if native is not None and native != 125:
        raise CompileError(f"{path.name}: squad native_rows disagrees with 125")
    rows = doc.get("rows")
    if not isinstance(rows, list):
        raise CompileError(f"{path.name}: squad rows are missing")
    section = writer.section(28, 0x28, identity=True)
    for index, item in enumerate(rows):
        where = f"{path.name} row {index}"
        source = _u32(item, "source_squad_id", where, minimum=1)
        ordinal = _opt_u32(item, "descriptor_ordinal", where)
        if ordinal is None:
            ordinal = index
        raw = _hex(item, ("row_hex", "payload_hex", "raw_hex"), 0x28, where)
        token = int.from_bytes(raw[4:8], "little")
        declared = _opt_u32(item, "token", where)
        if declared is not None and declared != token:
            raise CompileError(f"{where} token disagrees with its payload")
        nation = _opt_u32(item, "source_nation", where)
        has_nation = nation is not None and nation <= 2
        aux = (1 if has_nation else 0) | ((nation or 0) << 8)
        section.add(raw, (source, token, ordinal, aux))


def _encode_smallarm(writer, path: Path) -> None:
    doc = _load(path)
    if doc.get("schema") != "aio.cmx2.smallarm-union.v1":
        raise CompileError(f"{path.name}: smallarm schema mismatch")
    rows = doc.get("rows")
    if not isinstance(rows, list):
        raise CompileError(f"{path.name}: smallarm rows are missing")
    declared_zero = {}
    for item in doc.get("tag_zero_rows") or []:
        if isinstance(item, dict) and item.get("status") == "MOUNTED_ONLY_TAG_ZERO_ROW_EMITTED":
            source = _u32(item, "source_smallarm_id", f"{path.name} tag_zero")
            declared_zero[source] = item
    section = writer.section(33, 0x1CC, identity=True)
    seen_zero = set()
    for index, item in enumerate(rows):
        where = f"{path.name} row {index}"
        source = _u32(item, "source_smallarm_id", where, minimum=1)
        union_index = _u32(item, "index", where)
        if union_index < 31:
            raise CompileError(f"{where} overlaps the native smallarm rows")
        token = _u32(item, "persist_token", where, default=0)
        raw = _hex(item, ("row_hex", "payload_hex", "raw_hex"), 0x1CC, where)
        ready = 1 if item.get("runtime_ready") is True else 0
        tag_zero = 0
        if source in declared_zero:
            shipped = int.from_bytes(raw[0x178:0x17C], "little")
            if shipped != 0:
                raise CompileError(f"{where} is declared tag-zero but +0x178 carries {shipped}")
            tag_zero = 1
            seen_zero.add(source)
        section.add(raw, (source, token, union_index, ready | (tag_zero << 1)))
        writer.add_ref(REF_SMALLARM_ALIAS, 33, index, target_source_key=source, aux0=union_index)
    missing = set(declared_zero) - seen_zero
    if missing:
        raise CompileError(f"{path.name}: tag-zero declaration has no shipped row: {sorted(missing)}")
    tags = doc.get("tag_entries") or []
    if tags:
        for index, item in enumerate(tags):
            where = f"{path.name} tag {index}"
            tag_index = _u32(item, "index", where, minimum=328)
            name = _unhex(item.get("name_bytes_hex", ""), 32, f"{where} name")
            metadata = item.get("metadata_dwords")
            if not isinstance(metadata, list) or len(metadata) != 3:
                raise CompileError(f"{where} needs three metadata dwords")
            row = bytearray(0x2C)
            row[0:32] = name
            for dword_index, value in enumerate(metadata):
                row[32 + dword_index * 4:36 + dword_index * 4] = _as_u32(
                    value, f"{where} metadata").to_bytes(4, "little")
            id_plus = _u32(item, "id_plus_one", where)
            if id_plus != tag_index + 1:
                raise CompileError(f"{where} id_plus_one disagrees with row {tag_index}")
            row_index = _add_name_view(writer, tag_index, bytes(row), where)
            writer.add_ref(REF_NAME_ALIAS, 27, row_index,
                           target_source_key=tag_index, flags=1)
            for key in ("legacy_index", "previous_index"):
                local = _opt_u32(item, key, where)
                if local is None or local == tag_index:
                    continue
                if local >= 328:
                    raise CompileError(f"{where} {key} is already inside the private window")
                writer.add_ref(REF_NAME_ALIAS, 27, row_index, target_source_key=local, aux0=tag_index)
    for index, item in enumerate(doc.get("ammo_aliases") or []):
        where = f"{path.name} ammo alias {index}"
        writer.add_ref(
            REF_AMMO_ALIAS, 33, index,
            target_source_key=_u32(item, "source_ammo_id", where),
            aux0=_u32(item, "target_ammo_id", where))
    for index, item in enumerate(doc.get("conditional_smallarm_selectors") or []):
        where = f"{path.name} selector {index}"
        threshold = float(item.get("threshold"))
        step = float(item.get("threshold_step"))
        writer.add_ref(
            REF_CONDITIONAL, 33, index,
            target_source_key=_u32(item, "selector_class_id", where),
            aux0=_u32(item, "default_branch_source_smallarm_id", where),
            aux1=_u32(item, "uniform_lt_threshold_branch_source_smallarm_id", where),
            aux2=_u32(item, "threshold_step_caller_bound", where),
            reserved0=struct.unpack("<I", struct.pack("<f", threshold))[0],
            reserved1=struct.unpack("<I", struct.pack("<f", step))[0],
            flags=1)
        for kind, key in ((1, "source_d40_ids"), (2, "branch_source_smallarm_ids")):
            values = item.get(key)
            if not isinstance(values, list):
                raise CompileError(f"{where} lacks {key}")
            for value_index, value in enumerate(values):
                writer.add_ref(
                    REF_CONDITIONAL, 33, index, flags=kind << 8,
                    aux0=_as_u32(value, f"{where} {key}"), aux1=value_index,
                    target_source_key=_u32(item, "selector_class_id", where))


def _encode_station(writer, path: Path) -> None:
    doc = _load(path)
    if doc.get("schema") != "aio.cmx2.station-descriptor-rows.v1":
        raise CompileError(f"{path.name}: station schema mismatch")
    rows = doc.get("rows")
    if not isinstance(rows, list):
        raise CompileError(f"{path.name}: station rows are missing")
    section = writer.section(38, 0x1C, identity=True)
    for index, item in enumerate(rows):
        where = f"{path.name} row {index}"
        source = _u32(item, "source_descriptor_id", where, minimum=1)
        ordinal = _u32(item, "descriptor_ordinal", where)
        reference = _u32(item, "reference_value", where)
        payload = _hex(item, ("payload_hex", "row_hex"), 0x18, where)
        section.add(_prefix_row(ordinal, payload, 0x1C, where), (source, reference, ordinal, 0))
        binding = item.get("primary_binding") if isinstance(item.get("primary_binding"), dict) else {}
        if binding.get("target_persistent_key") is not None:
            writer.add_ref(REF_STATION_BINDING, 38, index, flags=1,
                           target_source_key=_u32(binding, "target_persistent_key", where, minimum=1))
        smallarm = binding.get("class2_smallarm") if isinstance(binding.get("class2_smallarm"), dict) else item.get("class2_smallarm_binding")
        if isinstance(smallarm, dict):
            target_row = _opt_u32(smallarm, "target_smallarm_union_row", where)
            if target_row is None:
                target_row = _u32(smallarm, "target_row", where, default=0)
            writer.add_ref(REF_STATION_BINDING, 38, index, flags=2,
                           target_source_key=_u32(smallarm, "source_smallarm_id", where),
                           aux0=target_row,
                           aux1=_u32(smallarm, "union_entry_count", where, default=0))
        pool = item.get("class5_pool_row") if isinstance(item.get("class5_pool_row"), dict) else None
        if pool is None and isinstance(item.get("class5_pool"), dict):
            pool = item.get("class5_pool")
        if pool is None and isinstance(binding.get("class5_pool_row"), dict):
            pool = binding.get("class5_pool_row")
        if pool is None and isinstance(binding.get("class5_pool"), dict):
            pool = binding.get("class5_pool")
        if isinstance(pool, dict):
            writer.add_ref(REF_STATION_BINDING, 38, index, flags=5,
                           aux0=_u32(pool, "source_pool_index", where),
                           aux1=_u32(pool, "union_pool_row", where, default=0),
                           aux2=_u32(pool, "source_grenade_id", where, default=0))
        mortar = item.get("mortar_profile") if isinstance(item.get("mortar_profile"), dict) else None
        if mortar is None and isinstance(binding.get("mortar_profile"), dict):
            mortar = binding.get("mortar_profile")
        if isinstance(mortar, dict):
            writer.add_ref(REF_STATION_BINDING, 38, index, flags=3,
                           target_source_key=_u32(mortar, "source_profile_id", where))
    for site_key, flag in (("vehicle_reference_sites", 1), ("vehicle_slot_station_sites", 2)):
        for index, item in enumerate(doc.get(site_key) or []):
            if not isinstance(item, dict):
                raise CompileError(f"{path.name} {site_key} {index} is not an object")
            vehicle = _u32(item, "source_vehicle_id", f"{site_key} {index}", minimum=1)
            offsets = item.get("host_offsets") or item.get("offsets") or []
            if not isinstance(offsets, list) or not offsets:
                raise CompileError(f"{path.name} {site_key} {index} has no offsets")
            for offset in offsets:
                writer.add_ref(REF_STATION_SITE, 38, index, flags=flag,
                               target_source_key=vehicle,
                               aux0=_as_u32(offset, f"{site_key} offset"))


def _encode_mortar(writer, path: Path) -> None:
    doc = _load(path)
    if doc.get("schema") != "aio.cmx2.station-mortar-profiles.v1":
        raise CompileError(f"{path.name}: mortar schema mismatch")
    profiles = doc.get("profiles")
    if not isinstance(profiles, list):
        raise CompileError(f"{path.name}: mortar profiles are missing")
    section = writer.section(39, 0x150, identity=True)
    for index, item in enumerate(profiles):
        where = f"{path.name} profile {index}"
        source = _u32(item, "source_profile_id", where, minimum=1)
        raw = _hex(item, ("host_row_hex", "row_hex"), 0x150, where)
        if _opt_u32(item, "host_row_bytes", where) not in (None, 0x150):
            raise CompileError(f"{where} host_row_bytes is not 0x150")
        section.add(raw, (source, _u32(item, "source_stream_key_u32", where, default=0),
                          _u32(item, "host_name_index", where),
                          _u32(item, "source_name_index_u32", where, default=0)))
        title = item.get("source_title") if isinstance(item.get("source_title"), str) else ""
        writer.add_string_ref(REF_ROW_META, 39, index, title, target_source_key=source,
                              flags=1 if item.get("requires_name_resource_extension") is True else 0)
        for binding_index, binding in enumerate(item.get("ammo_bindings") or []):
            if not isinstance(binding, dict):
                raise CompileError(f"{where} ammo binding {binding_index} is not an object")
            native = binding.get("host_row_domain") == "native"
            writer.add_ref(REF_MORTAR_AMMO, 39, index, flags=1 if native else 0,
                           aux0=_u32(binding, "slot", f"{where} binding", default=binding_index),
                           aux1=_u32(binding, "source_ammo_id", f"{where} binding", default=0),
                           aux2=_u32(binding, "host_ammo_id", f"{where} binding", default=0))


def _encode_grenade(writer, path: Path) -> None:
    doc = _load(path)
    if doc.get("schema") != "aio.cmx2.grenade-private-rows.v1":
        raise CompileError(f"{path.name}: grenade schema mismatch")
    rows = doc.get("rows")
    if not isinstance(rows, list):
        raise CompileError(f"{path.name}: grenade rows are missing")
    section = writer.section(40, 0x2C, identity=True)
    for index, item in enumerate(rows):
        where = f"{path.name} row {index}"
        source = _u32(item, "source_grenade_id", where, minimum=1)
        payload = _hex(item, ("payload_hex",), 0x24, where)
        if _opt_u32(item, "payload_bytes", where) not in (None, 0x24):
            raise CompileError(f"{where} payload_bytes must be 36")
        save_key = _u32(item, "source_save_key", where, default=0)
        row = source.to_bytes(4, "little") + save_key.to_bytes(4, "little") + payload
        section.add(row, (source, save_key, index, 0))
        binding = item.get("class_binding") if isinstance(item.get("class_binding"), dict) else None
        if not isinstance(binding, dict):
            raise CompileError(f"{where} has no class_binding")
        mode = binding.get("mode")
        if mode not in ("NATIVE_EQUIVALENT", "APPEND_SOURCE_ROW"):
            raise CompileError(f"{where} has unsupported class mode {mode!r}")
        class_row = _unhex(binding.get("class_row_hex", ""), 0x0C, f"{where} class")
        name = item.get("name_binding") if isinstance(item.get("name_binding"), dict) else {}
        resolver = name.get("resolver_text") if isinstance(name.get("resolver_text"), str) else ""
        source_name = item.get("source_name") if isinstance(item.get("source_name"), str) else ""
        writer.add_string_ref(
            REF_GRENADE_CLASS, 40, index, resolver + "\x1f" + source_name,
            flags=1 if mode == "NATIVE_EQUIVALENT" else 0,
            target_source_key=source,
            aux0=_u32(binding, "source_class_id", where),
            aux1=_u32(binding, "native_class_id", where, default=0) if mode == "NATIVE_EQUIVALENT" else 0,
            reserved0=int.from_bytes(class_row[0:4], "little"),
            reserved1=int.from_bytes(class_row[4:8], "little"))
        writer.add_ref(REF_GRENADE_CLASS, 40, index, flags=2,
                       aux0=int.from_bytes(class_row[8:12], "little"),
                       aux1=_u32(item, "source_name_index", where, default=0))
    policy = doc.get("identity_policy") if isinstance(doc.get("identity_policy"), dict) else {}
    for index, item in enumerate(policy.get("native_bound_rows") or []):
        where = f"{path.name} native bound {index}"
        title = item.get("source_title") if isinstance(item.get("source_title"), str) else ""
        if not title:
            raise CompileError(f"{where} has no source_title")
        writer.add_string_ref(
            REF_GRENADE_NATIVE, 40, index, title,
            target_source_key=_u32(item, "source_grenade_id", where),
            aux0=_u32(item, "host_id", where))


def _encode_class5(writer, path: Path) -> None:
    doc = _load(path)
    if doc.get("schema") != "aio.cmx2.grenade-class5-pool.v1":
        raise CompileError(f"{path.name}: class5 schema mismatch")
    rows = doc.get("pool_rows")
    if not isinstance(rows, list):
        raise CompileError(f"{path.name}: class5 pool rows are missing")
    section = writer.section(43, 0x30, identity=True)
    for index, item in enumerate(rows):
        where = f"{path.name} pool {index}"
        pool_index = _u32(item, "source_pool_index", where)
        grenade = _u32(item, "source_grenade_id", where, minimum=1)
        logical = _hex(item, ("row_hex",), 0x2C, where)
        union_row = _u32(item, "union_pool_row", where)
        section.add(_prefix_row(union_row, logical, 0x30, where), (pool_index, grenade, union_row, 0))
        sound = item.get("sound_identity") if isinstance(item.get("sound_identity"), dict) else {}
        status = sound.get("status") if isinstance(sound.get("status"), str) else ""
        if status == "resolved_private_sound_identity":
            raw_name = sound.get("private_definition_name") or sound.get("sound_name") or sound.get("name")
        else:
            raw_name = sound.get("sound_name") or sound.get("name")
        name = raw_name if isinstance(raw_name, str) else ""
        writer.add_string_ref(
            REF_CLASS5_SOUND, 43, index, status + "\x1f" + name,
            target_source_key=pool_index,
            aux0=_u32(sound, "source_sound_id", where, default=0),
            aux1=_u32(sound, "host_sound_id", where, default=0),
            aux2=_u32(sound, "private_definition_id", where, default=0))
    for index, item in enumerate(doc.get("descriptor_bindings") or []):
        where = f"{path.name} binding {index}"
        writer.add_ref(REF_CLASS5_BINDING, 43, index,
                       target_source_key=_u32(item, "source_descriptor_id", where),
                       aux0=_u32(item, "source_pool_index", where),
                       aux1=_u32(item, "union_pool_row", where))


def _encode_support(writer, path: Path) -> None:
    doc = _load(path)
    if doc.get("schema") != "aio.cmx2.support-union-rows.v2":
        raise CompileError(f"{path.name}: support schema mismatch")
    selectors = writer.section(29, 0x14, identity=True)
    for index, item in enumerate(doc.get("selector_rows") or []):
        where = f"{path.name} selector {index}"
        source = _u32(item, "source_id", where, minimum=1)
        payload_id = _u32(item, "source_payload_id", where, minimum=1)
        raw = _hex(item, ("row_hex",), 0x14, where)
        selectors.add(raw, (source, payload_id, _u32(item, "stream_key", where), 0))
    payloads = writer.section(30, 0xB0, identity=True)
    for index, item in enumerate(doc.get("payload_rows") or []):
        where = f"{path.name} payload {index}"
        source = _u32(item, "source_payload_id", where, minimum=1)
        raw = _hex(item, ("row_hex",), 0xB0, where)
        payloads.add(raw, (source, _u32(item, "stream_key", where),
                           _u32(item, "source_mortar_profile_id", where, default=0), 0))


def _encode_air(writer, path: Path) -> None:
    doc = _load(path)
    if doc.get("schema") != "aio.cmx2.air-support-union-rows.v1":
        raise CompileError(f"{path.name}: air schema mismatch")
    aircraft_rows = doc.get("aircraft_rows")
    if aircraft_rows is None and isinstance(doc.get("aircraft_table"), dict):
        aircraft_rows = doc["aircraft_table"].get("appended_rows")
    aircraft = writer.section(44, 0x80, identity=True)
    for index, item in enumerate(aircraft_rows or []):
        where = f"{path.name} aircraft {index}"
        source = _u32(item, "source_id", where, minimum=1)
        raw = _hex(item, ("row_hex",), 0x80, where)
        aircraft.add(raw, (source, _u32(item, "stream_id", where),
                           _u32(item, "source_window_index", where),
                           _u32(item, "union_row", where, default=0)))
        for entry_index, entry in enumerate(item.get("entries") or []):
            if not isinstance(entry, dict):
                raise CompileError(f"{where} entry {entry_index} is not an object")
            count = entry["count_i16"] if ("count_i16" in entry and entry["count_i16"] is not None) else entry.get("count", 0)
            if isinstance(count, bool) or not isinstance(count, int) or count < -0x8000 or count > 0x7FFF:
                raise CompileError(f"{where} entry {entry_index} count is not an int16")
            writer.add_ref(REF_AIR_WEAPON, 44, index,
                           aux0=_u32(entry, "slot_index", f"{where} entry", default=entry_index),
                           aux1=_u32(entry, "source_weapon_id", f"{where} entry"),
                           aux2=count & 0xFFFFFFFF)
    window_rows = doc.get("window_rows")
    if window_rows is None and isinstance(doc.get("window_table"), dict):
        window_rows = doc["window_table"].get("appended_rows")
    windows = writer.section(45, 0x3C, identity=True)
    for index, item in enumerate(window_rows or []):
        where = f"{path.name} window {index}"
        source = _u32(item, "source_window_index", where)
        windows.add(_hex(item, ("row_hex",), 0x3C, where),
                    (source, _u32(item, "union_row", where, default=0), index, 0))
    weapon_rows = doc.get("weapon_rows")
    if weapon_rows is None and isinstance(doc.get("weapon_table"), dict):
        weapon_rows = doc["weapon_table"].get("appended_rows")
    weapons = writer.section(46, 0x50, identity=True)
    for index, item in enumerate(weapon_rows or []):
        where = f"{path.name} weapon {index}"
        source = _u32(item, "source_weapon_id", where, minimum=1)
        weapons.add(_hex(item, ("row_hex",), 0x50, where),
                    (source, _u32(item, "union_row", where, default=0), index, 0))


def _candidate_ref(writer, pool_index: int, slot: int, child_type: int, source_id: int,
                   source_token: int, str_id: int, source_str_id: int) -> None:
    writer.add_ref(REF_POOL_CANDIDATE, 23, pool_index, flags=child_type,
                   aux0=slot, aux1=source_id, aux2=source_token,
                   reserved0=str_id & 0xFFFFFFFF, reserved1=source_str_id & 0xFFFFFFFF,
                   target_source_key=source_id)


def _encode_pools(writer, path: Path) -> None:
    doc = _load(path)
    if doc.get("schema") != "aio.pool_remap.v2":
        raise CompileError(f"{path.name}: pool schema mismatch")
    host_eq = doc.get("host_equivalent_pools", doc.get("direct_remaps"))
    if isinstance(host_eq, list):
        for index, item in enumerate(host_eq):
            where = f"{path.name} host pool {index}"
            writer.add_ref(REF_POOL_META, 23, index, flags=1,
                           aux0=_u32(item, "cmbs_pool_slot", where, minimum=1, maximum=65535),
                           aux1=_u32(item, "host_slot", where, minimum=1, maximum=119))
    pools = doc.get("shadow_pools")
    if not isinstance(pools, list) or not pools:
        return
    section = writer.section(23, 0xD0, identity=True)
    for index, item in enumerate(pools):
        where = f"{path.name} shadow {index}"
        if not isinstance(item, dict):
            raise CompileError(f"{where} is not an object")
        slot = _u32(item, "cmbs_pool_slot", where, minimum=1, maximum=65535)
        token = _opt_u32(item, "persistent_token", where)
        if token is None:
            token = 0
        elif token < 1 or token > 0x7FFF:
            raise CompileError(f"{where} persistent_token is outside 1..0x7FFF")
        name_id = _u32(item, "name_id", where)
        captured = _u32(item, "captured_name_id", where)
        if captured == 0 and name_id != 0:
            raise CompileError(f"{where} source name 0 cannot carry a host name")
        if captured != 0 and name_id == 0:
            raise CompileError(f"{where} has no host name_id mapping")
        flags = _u32(item, "flags", where, default=0)
        row = bytearray(0xD0)
        row[0:4] = slot.to_bytes(4, "little", signed=False)
        row[4:8] = token.to_bytes(4, "little")
        row[8:12] = name_id.to_bytes(4, "little")
        row[12:16] = flags.to_bytes(4, "little")
        # Fixed candidate fields are compiled here; runtime resolves identities in place.
        section.add(bytes(row), (slot, token, name_id, captured))
        name = item.get("name") if isinstance(item.get("name"), str) else ""
        writer.add_string_ref(REF_POOL_META, 23, index, name, flags=2,
                              target_source_key=slot, aux0=token, aux1=name_id, aux2=captured)
        next_slot = 0
        for array_name, child_expected, id_key, token_key in (
                ("candidates", 4, "source_vehicle_id", None),
                ("personnel_candidates", None, "source_target_id", None),
                ("formation_candidates", 2, "source_formation_id", "source_formation_token"),
                ("support_candidates", 9, "source_support_id", None),
                ("nested_pool_candidates", 3, "target_pool_slot", None)):
            values = item.get(array_name)
            if values is None:
                continue
            if not isinstance(values, list):
                raise CompileError(f"{where} {array_name} is not an array")
            for cand_index, cand in enumerate(values):
                if not isinstance(cand, dict):
                    raise CompileError(f"{where} {array_name} {cand_index} is not an object")
                if cand.get("deliverable") is not True:
                    continue
                child = _u32(cand, "child_type", f"{where} {array_name}")
                if child_expected is not None and child != child_expected and array_name != "personnel_candidates":
                    raise CompileError(f"{where} {array_name} child_type {child} is not {child_expected}")
                if array_name == "personnel_candidates" and child not in (5, 6):
                    raise CompileError(f"{where} personnel child_type must be 5 or 6")
                source_id = _u32(cand, id_key, f"{where} {array_name}", default=0) if id_key else 0
                source_token = _u32(cand, token_key, f"{where} {array_name}", default=0) if token_key else 0
                cand_slot = _opt_u32(cand, "candidate_slot", f"{where} {array_name}")
                if cand_slot is None:
                    cand_slot = next_slot
                if cand_slot > 7:
                    raise CompileError(f"{where} candidate_slot {cand_slot} exceeds 7")
                next_slot = max(next_slot, cand_slot + 1)
                str_id = _opt_u32(cand, "str_id", where) or 0
                tier = _opt_i32_bits(cand, "tier", where)
                param1 = _opt_i32_bits(cand, "param1", where)
                param2 = _opt_i32_bits(cand, "param2", where)
                struct.pack_into("<6I", row, 0x10 + cand_slot * 0x18,
                                 child, source_id if child == 3 else 0, str_id, tier, param1, param2)
                _candidate_ref(
                    writer, index, cand_slot, child, source_id, source_token,
                    str_id,
                    _opt_u32(cand, "source_str_id", where) or 0)
                if array_name == "candidates":
                    template = cand.get("host_template_vehicle_id")
                    template_id = 0 if template in (None, 0) else _as_u32(template, "host_template_vehicle_id", 1, 179)
                    struct.pack_into("<I", row, 0x14 + cand_slot * 0x18, template_id)
                    writer.add_ref(REF_POOL_CANDIDATE, 23, index, flags=0x100 | child,
                                   aux0=cand_slot, aux1=source_id, aux2=template_id,
                                   reserved0=tier,
                                   reserved1=param1,
                                   target_source_key=param2)
        section.rows[index] = bytes(row)


def _encode_membership_routes(writer, path: Path, kind_flag: int) -> None:
    doc = _load(path)
    records = doc.get("records")
    if not isinstance(records, list):
        raise CompileError(f"{path.name}: membership records are missing")
    for index, item in enumerate(records):
        where = f"{path.name} record {index}"
        if kind_flag == 1:
            writer.add_ref(REF_MEMBERSHIP, 0, index, flags=1,
                           aux0=_u32(item, "source_side", where),
                           aux1=_u32(item, "source_category", where),
                           aux2=_u32(item, "source_vehicle_row", where),
                           reserved0=_u32(item, "source_crew_row", where, default=0),
                           width=_u32(item, "record_ordinal", where, default=index))
        else:
            writer.add_ref(REF_MEMBERSHIP, 0, index, flags=2,
                           aux0=_u32(item, "source_side", where),
                           aux1=_u32(item, "source_category", where),
                           aux2=_u32(item, "source_team_row", where, minimum=1),
                           reserved0=_u32(item, "source_label_name_index", where, default=0),
                           reserved1=_u32(item, "host_label_name_index", where, default=0),
                           target_source_key=_u32(item, "initial_tier", where, default=0),
                           field_offset=_u32(item, "node_type", where),
                           width=_u32(item, "record_ordinal", where, default=index))
    cells = (((doc.get("category_routes") or {}).get("cells")) or [])
    for index, item in enumerate(cells):
        where = f"{path.name} route {index}"
        route = item.get("route") if isinstance(item, dict) else None
        aio = route == "aio_category"
        writer.add_ref(REF_MEMBERSHIP, 0, index, flags=4 | kind_flag | (8 if aio else 0) |
                       (16 if item.get("claimed_by_membership") is True else 0),
                       aux0=_u32(item, "source_side", where),
                       aux1=_u32(item, "source_category_row", where, default=_u32(item, "source_category", where, default=0)),
                       aux2=0 if aio else _u32(item, "host_category_row", where, default=0),
                       target_source_key=_u32(item, "aio_category_id", where, default=0) if aio else 0,
                       reserved0=_u32(item, "aio_nation", where, maximum=7))


def _encode_single_membership(writer, path: Path) -> None:
    doc = _load(path)
    if doc.get("schema") != "aio.cmx2.single-vehicle-membership.v1":
        raise CompileError(f"{path.name}: single-vehicle membership schema mismatch")
    _encode_membership_routes(writer, path, 1)


def _encode_specialist_membership(writer, path: Path) -> None:
    doc = _load(path)
    if doc.get("schema") != "aio.cmx2.specialist-teams-membership.v1":
        raise CompileError(f"{path.name}: specialist membership schema mismatch")
    _encode_membership_routes(writer, path, 2)


def _encode_nation(writer, path: Path) -> None:
    doc = _load(path)
    if doc.get("schema") != "aio.cmx2.nation-soft-factors/v1":
        raise CompileError(f"{path.name}: nation schema mismatch")
    nations = doc.get("nations")
    if not isinstance(nations, list):
        raise CompileError(f"{path.name}: nations are missing")

    def pack_tuple(item, where: str) -> tuple:
        values = [_u32(item, key, where, maximum=100) for key in ("lead", "exp", "mot", "fit", "sup")]
        packed = values[0] | (values[1] << 8) | (values[2] << 16) | (values[3] << 24)
        return packed, values[4]

    for item in nations:
        where = f"{path.name} nation"
        nation = _u32(item, "aio_bs_nation", where, maximum=2)
        default = item.get("nation_default")
        if not isinstance(default, dict):
            raise CompileError(f"{where} {nation} lacks nation_default")
        packed, sup = pack_tuple(default, f"{where} default")
        writer.add_ref(REF_NATION, 0, nation, flags=1, aux0=0, aux1=packed, aux2=sup)
        cats = item.get("host_categories")
        if not isinstance(cats, dict):
            raise CompileError(f"{where} {nation} lacks host_categories")
        for cat in range(1, 16):
            key = str(cat)
            if key not in cats:
                raise CompileError(f"{where} {nation} lacks host_category {cat}")
            packed, sup = pack_tuple(cats[key], f"{where} category {cat}")
            writer.add_ref(REF_NATION, 0, nation, flags=2, aux0=cat, aux1=packed, aux2=sup)


def _encode_fortification(writer, path: Path) -> None:
    doc = _load(path)
    if doc.get("schema") != "aio.cmx2.fortification-minefield-routes.v1":
        raise CompileError(f"{path.name}: fortification schema mismatch")
    native = _opt_u32(doc, "native_rows", path.name)
    if native is not None and native != 8:
        raise CompileError(f"{path.name}: fortification native_rows disagrees with 8")
    stride = _opt_u32(doc, "row_stride_bytes", path.name)
    if stride is not None and stride != 0x30:
        raise CompileError(f"{path.name}: fortification stride is not 0x30")
    routes = doc.get("routes")
    if not isinstance(routes, list):
        raise CompileError(f"{path.name}: routes are missing")
    for index, item in enumerate(routes):
        where = f"{path.name} route {index}"
        tag = _u32(item, "type_tag", where)
        source = _u32(item, "source_id", where, minimum=1)
        slot = _u32(item, "host_target_slot", where)
        if tag not in (7, 11) or slot != source:
            raise CompileError(f"{where} is not an identity route")
        if tag == 7 and slot >= 5:
            raise CompileError(f"{where} is outside the tag-7 table")
        if tag == 11 and slot >= 8:
            raise CompileError(f"{where} is outside the tag-11 table")
        writer.add_ref(REF_FORTIFICATION, 0, index, aux0=tag, aux1=source, aux2=slot)


def _add_body_name(writer, item: dict, where: str) -> None:
    declared = _u32(item, "target_name_index", where, minimum=18)
    stem = item.get("target_stem")
    if not isinstance(stem, str) or not stem:
        raise CompileError(f"{where}: body stem is missing")
    try:
        encoded = stem.encode("ascii")
    except UnicodeEncodeError as error:
        raise CompileError(f"{where}: body stem is not ASCII") from error
    payload = _hex(item, ("payload_hex",), 0x40, where)
    if len(encoded) >= 0x30 or payload != encoded + bytes(0x40 - len(encoded)):
        raise CompileError(f"{where}: body payload is not the declared NUL-padded stem")
    raw = _prefix_row(declared, payload, 0x44, where)
    section = writer.section(25, 0x44, identity=True)
    for index, identity in enumerate(section.identities):
        if identity[0] == declared:
            if section.rows[index] != raw:
                raise CompileError(f"{where}: body index {declared} has conflicting payloads")
            return
    index = len(section.rows)
    section.add(raw, (declared, 0, declared, 0))
    writer.add_string_ref(REF_ROW_META, 25, index, stem, target_source_key=declared)


def _add_static_descriptor(writer, item: dict, where: str) -> None:
    source = _u32(item, "source_descriptor_index", where)
    declared = _u32(item, "target_descriptor_index", where, minimum=137)
    key = _u32(item, "target_persistent_key_u32", where, minimum=1, maximum=0x7FFF)
    payload = _hex(item, ("payload_hex",), 0x38, where)
    if struct.unpack_from("<I", payload)[0] != key:
        raise CompileError(f"{where}: descriptor payload disagrees with its persistent key")
    raw = _prefix_row(declared, payload, 0x3C, where)
    identity = (source, key, declared, 0)
    section = writer.section(26, 0x3C, identity=True)
    for index, prior in enumerate(section.identities):
        if prior[0] == source:
            if prior != identity or section.rows[index] != raw:
                raise CompileError(f"{where}: descriptor {source} has conflicting rows")
            return
    section.add(raw, identity)


def _encode_appearance(writer, path: Path) -> None:
    doc = _load(path)
    if doc.get("schema") != "aio.cmx2.personnel-appearance-private-rows.v1":
        raise CompileError(f"{path.name}: appearance schema mismatch")
    for index, item in enumerate(doc.get("private_body_name_rows") or []):
        _add_body_name(writer, item, f"{path.name} body {index}")
    for index, item in enumerate(doc.get("private_descriptor_rows") or []):
        _add_static_descriptor(writer, item, f"{path.name} descriptor {index}")
    rows = doc.get("rows")
    if not isinstance(rows, list):
        return
    section = writer.section(37, 0xFF0, identity=True)
    private_span = 0
    for index, item in enumerate(rows):
        where = f"{path.name} row {index}"
        result = _u32(item, "source_appearance_result_id", where, default=_u32(item, "result_id", where, default=0))
        target = _opt_u32(item, "target_appearance_row_index", where)
        phys = _opt_u32(item, "target_appearance_physical_row_index", where)
        if target is None:
            target = phys
        if target is None or target < 59 or (phys is not None and phys != target):
            raise CompileError(f"{where} has invalid target appearance row index")
        raw = _hex(item, ("payload_hex", "row_hex", "raw_hex"), 0xFF0, where)
        nation = _opt_u32(item, "source_nation", where)
        aux = (1 if nation is not None and nation <= 2 else 0) | ((nation or 0) << 8)
        ordinal = target - 59 if target >= 59 else index
        private_span = max(private_span, ordinal + 1)
        for projection in item.get("slot_condition_projection") or []:
            if not isinstance(projection, dict):
                raise CompileError(f"{where} condition projection is not an object")
            slot = _u32(projection, "slot_index", where, maximum=35)
            for write in projection.get("writes") or []:
                if not isinstance(write, dict):
                    raise CompileError(f"{where} condition write is not an object")
                if write.get("status") != "PRIMARY_CONDITION_MAPPED":
                    continue
                writer.add_ref(
                    REF_CONDITIONAL, 37, index, flags=1,
                    aux0=slot,
                    aux1=_u32(write, "position", where, maximum=19),
                    target_source_key=_u32(write, "target_persistent_key", where, minimum=1))
        section.add(raw, (result, _u32(item, "target_persistent_key_u32", where), ordinal, aux))
    if private_span:
        writer.add_ref(REF_ROW_META, 37, 0, flags=20, target_source_key=private_span)


def _encode_d40(writer, path: Path) -> None:
    doc = _load(path)
    if doc.get("schema") != "aio.private-personnel-d40-crew-rows.v1":
        raise CompileError(f"{path.name}: d40 schema mismatch")
    rows = doc.get("private_d40_rows") or []
    if rows:
        section = writer.section(32, 0x40, identity=True)
        for index, item in enumerate(rows):
            if not isinstance(item, dict):
                continue
            status = item.get("status")
            if status == "BLOCKED_UNRESOLVED_FIELDS":
                continue
            if status != "ALLOCATED_COMPLETE_PAYLOAD":
                raise CompileError(f"{path.name} d40 row {index} has unknown status {status!r}")
            payload = _hex(item, ("payload_hex",), 0x3C, f"{path.name} d40 {index}")
            source = _u32(item, "source_d40_id", f"{path.name} d40 {index}")
            ordinal = _u32(item, "descriptor_ordinal", f"{path.name} d40 {index}", default=index)
            section.add(_prefix_row(ordinal, payload, 0x40, f"d40 {index}"),
                        (ordinal, _u32(item, "source_template_id", f"d40 {index}"), ordinal, 0))
            writer.add_ref(REF_ROW_META, 32, len(section.rows) - 1, flags=10,
                           target_source_key=source)
    crews = doc.get("private_crew_definition_rows") or []
    if crews:
        section = None
        for index, item in enumerate(crews):
            where = f"{path.name} crew {index}"
            if not isinstance(item, dict):
                raise CompileError(f"{where} is not an object")
            status = item.get("status")
            if status == "BLOCKED_UNRESOLVED_FIELDS":
                blocked_val = item.get("source_crew_definition_row")
                if blocked_val is None:
                    blocked_val = item.get("source_id", 0)
                blocked_source = _as_u32(blocked_val, f"{where} source", 0)
                writer.add_string_ref(REF_ROW_META, 35, index, str(status), flags=2,
                                      target_source_key=blocked_source)
                continue
            if status != "ALLOCATED_COMPLETE_ROW":
                raise CompileError(f"{where} has unknown status {status!r}")
            raw = _hex(item, ("payload_hex", "row_hex"), 0x18, where)
            source_val = item.get("source_crew_definition_row")
            if source_val is None:
                source_val = item.get("source_id")
            source = _as_u32(source_val, f"{where} source", 1)
            payload_token = int.from_bytes(raw[4:8], "little")
            declared_token = _opt_u32(item, "token", where)
            if declared_token is not None and declared_token != payload_token:
                raise CompileError(f"{where} token disagrees with its payload")
            explicit_nation = _opt_u32(item, "source_nation", where)
            if explicit_nation is not None and explicit_nation > 2:
                raise CompileError(f"{where} source_nation {explicit_nation} exceeds 2")
            rpc = item.get("root_profile_context")
            if rpc is not None and not isinstance(rpc, dict):
                raise CompileError(f"{where} root_profile_context is not an object")
            ctx_nation = None
            if isinstance(rpc, dict):
                inputs = rpc.get("selector_inputs")
                if isinstance(inputs, dict):
                    first_input = inputs.get("first")
                    if (isinstance(first_input, int) and not isinstance(first_input, bool)
                            and 0 <= first_input <= 2):
                        ctx_nation = first_input
            if explicit_nation is not None and ctx_nation is not None and explicit_nation != ctx_nation:
                raise CompileError(
                    f"{where} source_nation {explicit_nation} conflicts with "
                    f"root_profile_context {ctx_nation}")
            nation = explicit_nation if explicit_nation is not None else ctx_nation
            aux = (1 if nation is not None else 0) | ((nation or 0) << 8)
            if section is None:
                section = writer.section(35, 0x18, identity=True)
            row_index = len(section.rows)
            section.add(raw, (source, payload_token, _u32(item, "descriptor_ordinal", where, default=index), aux))
            if isinstance(rpc, dict) and rpc.get("resolution_status") == "RESOLVED":
                selected_app = rpc.get("selected_source_appearance_result_id")
                if selected_app is None and isinstance(rpc.get("appearance_target"), dict):
                    selected_app = rpc["appearance_target"].get("source_appearance_result_id")
                if (isinstance(selected_app, int) and not isinstance(selected_app, bool)
                        and selected_app >= 0):
                    writer.add_ref(REF_ROW_META, 35, row_index, flags=1,
                                   target_source_key=source, aux0=selected_app)
    profiles = doc.get("private_profile_rows") or []
    if profiles:
        section = writer.section(36, 0x3C4, identity=True)
        for index, item in enumerate(profiles):
            where = f"{path.name} profile {index}"
            if not isinstance(item, dict):
                raise CompileError(f"{where} is not an object")
            status = item.get("status")
            source = _u32(item, "source_profile_row_id", where, default=0)
            if status in ("ALLOCATED_STRUCTURE_PENDING_APPEARANCE_ROWS",
                          "BLOCKED_UNRESOLVED_SELECTOR_RESULTS"):
                writer.add_string_ref(REF_ROW_META, 36, index, str(status), flags=2,
                                      target_source_key=source)
                continue
            if status != "ALLOCATED_COMPLETE_PROFILE_ROW":
                raise CompileError(f"{where} has unknown status {status!r}")
            raw = _hex(item, ("payload_hex",), 0x3C4, where)
            ordinal = _u32(item, "descriptor_ordinal", where, default=index)
            selectors = _u32(item, "selector_entry_count", where, minimum=1)
            section.add(raw, (source, 0, ordinal, selectors))
            for sel_index, sel in enumerate(item.get("selector_results") or []):
                if not isinstance(sel, dict):
                    continue
                result = sel.get("source_appearance_result_id")
                preds = ((sel.get("predicates") or {}).get("first") or {})
                nation = preds.get("source")
                if not isinstance(result, int) or isinstance(result, bool) or result < 0:
                    continue
                if not isinstance(nation, int) or isinstance(nation, bool) or nation < 0 or nation > 2:
                    continue
                writer.add_ref(REF_ROW_META, 36, index, flags=1,
                               target_source_key=source, aux0=result, aux1=nation)
    _add_weapon_set_rows(writer, doc.get("private_d38_rows") or [], path.name)
    combinations = doc.get("private_d38_combination_pairs") or {}
    for pair in combinations.get("pairs") or []:
        where = f"{path.name} combination"
        identity = _u32(pair, "combination_identity", where)
        if identity & 0xFFFF0000 != 0x49000000:
            raise CompileError(f"{where} has an invalid selector identity")
        writer.add_ref(REF_ROW_META, 31, 0, flags=12,
                       target_source_key=identity & 0xFFFF,
                       field_offset=_u32(pair, "primary_logical_ordinal", where),
                       aux0=_u32(pair, "primary_persistent_key", where, minimum=1),
                       aux1=_u32(pair, "secondary_logical_ordinal", where),
                       aux2=_u32(pair, "secondary_persistent_key", where, minimum=1))


def _add_weapon_set_rows(writer, rows, where: str) -> None:
    if not isinstance(rows, list):
        raise CompileError(f"{where}: D38 rows are not an array")
    section = writer.section(31, 0x38, identity=True)
    for index, item in enumerate(rows):
        context = f"{where} D38 {index}"
        if not isinstance(item, dict):
            raise CompileError(f"{context} is not an object")
        if item.get("status") == "BLOCKED_UNRESOLVED_FIELDS":
            continue
        payload = _hex(item, ("payload_hex",), 0x34, context)
        source = _u32(item, "source_d38_id", context,
                      default=_u32(item, "source_weapon_set_id", context, default=0), minimum=1)
        if source == 0:
            raise CompileError(f"{context} has no source weapon-set identity")
        ordinal = _u32(item, "descriptor_ordinal", context)
        row_index = len(section.rows)
        section.add(_prefix_row(ordinal, payload, 0x38, context), (source, 0, ordinal, 0))
        combo = item.get("combination_selector_resolution")
        if isinstance(combo, dict):
            primary = combo.get("primary") or {}
            secondary = combo.get("secondary") or {}
            writer.add_ref(REF_ROW_META, 31, row_index, flags=11,
                           target_source_key=_u32(combo, "combination_identity", context),
                           field_offset=_u32(primary, "logical_ordinal", context),
                           aux0=_u32(primary, "persistent_key", context, minimum=1),
                           aux1=_u32(secondary, "logical_ordinal", context),
                           aux2=_u32(secondary, "persistent_key", context, minimum=1))
        for field in item.get("field_initialization") or []:
            if field.get("field") != "primary_selector":
                continue
            resolution = field.get("resolution") or {}
            key = _u32(resolution, "target_persistent_key", context, default=0)
            if key and not isinstance(combo, dict):
                writer.add_ref(REF_ROW_META, 31, row_index, flags=10,
                               target_source_key=key)
            if field.get("status") == "SOURCE_BYTES_PRESERVED_UNRESOLVED":
                writer.add_ref(REF_ROW_META, 31, row_index, flags=13)


def _encode_weapon_set(writer, path: Path) -> None:
    doc = _load(path)
    _add_weapon_set_rows(writer, doc.get("rows") or doc.get("private_rows") or [], path.name)


def _encode_body_name(writer, path: Path) -> None:
    doc = _load(path)
    schema = doc.get("schema")
    if schema == "aio.cmx2.personnel-body-name-families.v1":
        rows = doc.get("body_name_rows")
        if not isinstance(rows, list):
            raise CompileError(f"{path.name}: body-name families are missing")
    elif schema == "aio.cmx2.personnel-body-name-projection.wave63.v1":
        if doc.get("target_name_index") is None:
            return
        rows = [{"target_name_index": doc["target_name_index"],
                 "target_stem": doc.get("target_body_stem"),
                 "payload_hex": doc.get("target_payload_hex")}]
    else:
        raise CompileError(f"{path.name}: body-name schema mismatch")
    for index, item in enumerate(rows):
        _add_body_name(writer, item, f"{path.name} body {index}")


def _encode_static_descriptor(writer, path: Path) -> None:
    doc = _load(path)
    if (doc.get("status") == "source_and_asset_verified_waiting_for_explicit_native_ids" and
            doc.get("payload_hex") is None and doc.get("target_descriptor_id") is None and
            doc.get("target_persistent_key_i16") is None):
        return
    rows = doc.get("rows")
    if rows is None and doc.get("source_descriptor_id") is not None:
        rows = [{"source_descriptor_index": doc["source_descriptor_id"],
                 "target_descriptor_index": doc.get("target_descriptor_id"),
                 "target_persistent_key_u32": doc.get("target_persistent_key_i16"),
                 "payload_hex": doc.get("payload_hex")}]
    if not isinstance(rows, list):
        raise CompileError(f"{path.name}: static-descriptor rows are missing")
    for index, item in enumerate(rows):
        _add_static_descriptor(writer, item, f"{path.name} descriptor {index}")


def _encode_group_routes(writer, path: Path) -> None:
    doc = _load(path)
    routes = doc.get("routes")
    if not isinstance(routes, list):
        raise CompileError(f"{path.name}: group routes are missing")
    for index, item in enumerate(routes):
        if not isinstance(item, dict) or item.get("emittable") is not True:
            continue
        writer.add_ref(REF_ROW_META, 28, index, flags=0x100,
                       aux0=_u32(item, "type_tag", f"{path.name} route {index}"),
                       aux1=_u32(item, "source_id", f"{path.name} route {index}"),
                       aux2=_u32(item, "host_target_slot", f"{path.name} route {index}", default=0))


def _encode_alias_map(writer, path: Path, key: str, kind: int) -> None:
    doc = _load(path)
    mapping = doc.get(key) or []
    if isinstance(mapping, dict):
        items = [{"source": source, "target": target} for source, target in mapping.items()]
    else:
        items = mapping
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            continue
        source = item.get("source_id", item.get("source", item.get("source_ammo_id", item.get("source_smallarm_id"))))
        target = item.get("target_id", item.get("target", item.get("target_ammo_id", item.get("host_id"))))
        if source is None or target is None:
            continue
        writer.add_ref(kind, 33, index,
                       target_source_key=_as_u32(source, f"{path.name} alias source"),
                       aux0=_as_u32(target, f"{path.name} alias target"))


def _encode_equipment_bindings(writer, path: Path) -> None:
    _encode_alias_map(writer, path, "smallarm_map", REF_SMALLARM_ALIAS)
    _encode_alias_map(writer, path, "ammo_map", REF_AMMO_ALIAS)


def _encode_equipment_projection(writer, path: Path) -> None:
    """Keep the fields LoadPersonnelEquipmentProjection registers. Alias maps in
    this document are evidence; the loader does not register them."""
    doc = _load(path)

    def positive(value) -> bool:
        return isinstance(value, int) and not isinstance(value, bool) and value > 0

    bindings = doc.get("personnel_soldier_ammo_request_bindings")
    if bindings is not None:
        if not isinstance(bindings, list):
            raise CompileError(f"{path.name}: ammo request bindings are not a list")
        for index, item in enumerate(bindings):
            where = f"{path.name} binding {index}"
            if not isinstance(item, dict):
                raise CompileError(f"{where} is not an object")
            source = _u32(item, "source_template_id", where, minimum=1)
            slot = _u32(item, "request_slot", where, maximum=2)
            d40 = _u32(item, "source_d40_id", where, default=0)
            packet = _u32(item, "source_packet_id", where, default=0)
            base = _u32(item, "base_count", where, default=0)
            host = item.get("target_packet_id")
            host_id = host if positive(host) else 0
            status = "HOST_RESOLVED" if host_id else (
                item["status"] if isinstance(item.get("status"), str) else "NO_HOST_RESOLUTION")
            writer.add_string_ref(
                REF_EQUIPMENT, 0, index, status, flags=1,
                target_source_key=source, aux0=d40, aux1=slot, aux2=packet,
                field_offset=base, width=host_id)

    rows = doc.get("rows")
    if rows is None:
        return
    if not isinstance(rows, list):
        raise CompileError(f"{path.name}: rows is not a list")
    for index, row in enumerate(rows):
        where = f"{path.name} row {index}"
        if not isinstance(row, dict):
            raise CompileError(f"{where} is not an object")
        source = _u32(row, "source_template_id", where, minimum=1)
        target = row.get("target_personnel_template_id", None)
        has_host = target is not None
        host = _as_u32(target, where, 0) if has_host else 0
        status = row.get("target_personnel_template_status")
        status = status if isinstance(status, str) else ""
        if not has_host and status not in ("", "NO_PRIVATE_CREW_ROW"):
            raise CompileError(f"{where} claims status {status} without a host template")
        if has_host and status == "NO_PRIVATE_CREW_ROW":
            raise CompileError(f"{where} carries a host template and NO_PRIVATE_CREW_ROW")
        smallarm = 0
        has_smallarm = False
        reference = row.get("source_smallarm_reference")
        if isinstance(reference, dict):
            raw_smallarm = reference.get("target_native_smallarm_id")
            if positive(raw_smallarm):
                kind = reference.get("mapping_kind")
                if kind == "native_host_reuse":
                    has_smallarm = True
                    smallarm = raw_smallarm
                elif (kind == "shared_union_row"
                      and reference.get("target_smallarm_row_kind") == "union"
                      and reference.get("target_union_row_index") == raw_smallarm
                      and reference.get("target_smallarm_record_emitted") is True):
                    has_smallarm = True
                    smallarm = raw_smallarm
                else:
                    raise CompileError(f"{where} smallarm {raw_smallarm} failed the union gate")
        support = 0
        has_support = False
        support_source = False
        support_ref = row.get("source_support_reference")
        if isinstance(support_ref, dict):
            declaration = support_ref.get("declaration")
            if declaration == "native_support_row":
                support = _u32(support_ref, "host_support_row", where, minimum=1, maximum=10)
                has_support = True
            elif declaration == "support_weapon_is_source_id":
                support = _u32(support_ref, "source_support_id", where, minimum=1, maximum=0xFFFFFF)
                has_support = True
                support_source = True
            else:
                raise CompileError(f"{where} has an unknown support declaration")
        bits = (1 if has_host else 0) | (2 if has_smallarm else 0) | (4 if has_support else 0) | (8 if support_source else 0)
        writer.add_string_ref(
            REF_EQUIPMENT, 1, index, status, flags=2,
            target_source_key=source, aux0=host, aux1=_u32(row, "source_d40_id", where, default=0),
            aux2=bits, field_offset=smallarm, width=support)
        requests = row.get("source_soldier_ammo_requests")
        if requests is None:
            continue
        if not isinstance(requests, list):
            raise CompileError(f"{where} ammo requests are not a list")
        seen = set()
        for slot_index, request in enumerate(requests):
            slot_where = f"{where} ammo {slot_index}"
            if not isinstance(request, dict):
                raise CompileError(f"{slot_where} is not an object")
            slot = _u32(request, "request_slot", slot_where, maximum=2)
            if slot in seen:
                raise CompileError(f"{where} declares request slot {slot} twice")
            seen.add(slot)
            base = _u32(request, "base_count", slot_where)
            target_packet = request.get("target_packet_id", None)
            unmapped = False
            packet = 0
            slot_status = request.get("status") if isinstance(request.get("status"), str) else ""
            if target_packet is None and "target_packet_id" in request:
                if not slot_status.startswith("UNMAPPED_"):
                    raise CompileError(f"{slot_where} null target needs an UNMAPPED_ status")
                unmapped = True
            elif positive(target_packet):
                packet = target_packet
            else:
                raise CompileError(f"{slot_where} has no host packet id")
            writer.add_string_ref(
                REF_EQUIPMENT, 1, index, slot_status, flags=3 | (0x10 if unmapped else 0),
                target_source_key=source, aux0=slot, aux1=packet, aux2=base)


def _encode_capabilities(writer, path: Path) -> None:
    doc = _load(path)
    per_id = doc.get("per_id")
    if not isinstance(per_id, dict) or not per_id:
        raise CompileError(f"{path.name}: capabilities lack per_id")
    supported = doc.get("supported_indep_ids") or []
    for index, item in enumerate(per_id.values()):
        if not isinstance(item, dict):
            raise CompileError(f"{path.name}: capability {index} is not an object")
        variants = item.get("valid_variants") or [0]
        if not isinstance(variants, list) or not variants:
            raise CompileError(f"{path.name}: capability {item.get('id')} has no variants")
        text = ",".join(str(_as_u32(value, "variant")) for value in variants)
        flags = (1 if item.get("has_lod1") is True else 0) | (2 if item.get("has_roof_submesh") is not False else 0)
        writer.add_string_ref(REF_CAPABILITY, 0, index, text, flags=flags,
                              target_source_key=_u32(item, "id", path.name),
                              aux0=_u32(item, "max_levels", path.name),
                              aux1=_u32(item, "max_wall_levels", path.name),
                              aux2=len(supported))
