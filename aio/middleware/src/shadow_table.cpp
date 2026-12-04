#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <map>
#include <type_traits>
#include "shadow_table.h"
#include "source_asset_registry.h"
#include "station_mortar_union.h"
#include "log.h"
#include <string.h>
namespace aio {

// Reads one committed, readable, non-guarded range of this process.  Declared in
// shadow_table.h at aio scope: the WPN-10/WPN-11 listing handlers validate a
// native argument pointer (+0x5C) before dereferencing it, and this is the one
// implementation of that rule.
bool IsReadableAddressRange(uintptr_t address, size_t size) {
    if (address == 0 || size == 0 || address > UINTPTR_MAX - size) return false;
    uintptr_t cursor = address;
    const uintptr_t end = address + size;
    while (cursor < end) {
        MEMORY_BASIC_INFORMATION info{};
        if (VirtualQuery(reinterpret_cast<const void*>(cursor), &info, sizeof(info)) != sizeof(info) ||
            info.State != MEM_COMMIT || (info.Protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0) {
            return false;
        }
        const DWORD protection = info.Protect & 0xFF;
        if (protection != PAGE_READONLY && protection != PAGE_READWRITE &&
            protection != PAGE_WRITECOPY && protection != PAGE_EXECUTE_READ &&
            protection != PAGE_EXECUTE_READWRITE && protection != PAGE_EXECUTE_WRITECOPY) {
            return false;
        }
        const uintptr_t region_end = reinterpret_cast<uintptr_t>(info.BaseAddress) + info.RegionSize;
        if (region_end <= cursor) return false;
        cursor = (region_end < end) ? region_end : end;
    }
    return true;
}

namespace {

bool CollectNativeTokensSafe(uintptr_t host_base, uintptr_t rva_row0, size_t stride,
                             size_t row_count, size_t token_offset, size_t token_bytes,
                             std::unordered_set<uint32_t>& out_tokens, bool include_zero) {
    out_tokens.clear();
    if (host_base == 0 || row_count == 0 || stride == 0 ||
        token_offset + token_bytes > stride) {
        return false;
    }
    if (host_base > UINTPTR_MAX - rva_row0) return false;
    const uintptr_t base_addr = host_base + rva_row0;
    if (row_count > SIZE_MAX / stride) return false;
    const size_t total_bytes = row_count * stride;
    if (!IsReadableAddressRange(base_addr, total_bytes)) return false;

    const uint8_t* rows = reinterpret_cast<const uint8_t*>(base_addr);
    for (size_t i = 0; i < row_count; ++i) {
        uint32_t val = 0;
        if (token_bytes == 2) {
            uint16_t raw16 = 0;
            std::memcpy(&raw16, rows + i * stride + token_offset, sizeof(raw16));
            val = raw16;
        } else if (token_bytes == 4) {
            std::memcpy(&val, rows + i * stride + token_offset, sizeof(val));
        } else {
            return false;
        }
        if (include_zero || val != 0) {
            out_tokens.insert(val);
        }
    }
    return true;
}

std::string EffectivePackScope(const std::string& pack_scope, const std::string& source_title) {
    return !pack_scope.empty() ? pack_scope : source_title;
}

template <typename T>
const SourceProvenance* LookupProvenanceInVector(const std::vector<T>& slots,
                                                 uint32_t native_base,
                                                 uint32_t union_row) {
    if (union_row < native_base) return nullptr;
    const uint32_t idx = union_row - native_base;
    if (idx >= slots.size() || !slots[idx].valid) return nullptr;
    return &slots[idx].provenance;
}

} // namespace

ShadowTable::ShadowTable()
    : m_host_base(DEFAULT_HOST_IMAGE_BASE) {
    memset(&m_null_record, 0, sizeof(m_null_record));
}

ShadowTable::~ShadowTable() {
    Cleanup();
}

void ShadowTable::Init(uintptr_t host_base) {
    Cleanup();
    m_host_base = host_base;
    memset(&m_null_record, 0, sizeof(m_null_record));


    // Unverified cross-title weapon rows are not runtime definitions. Keep the
    // host tables authoritative until a source profile has verified native fields.

    AIO_LOG_INFO("[ShadowTable] Initialized with host base: 0x%08X (Slot0: 0x%08X, Weapons: %zu)",
                 m_host_base, (m_host_base + RVA_NATIVE_SLOT0), m_weapons.size());
}

void ShadowTable::Cleanup() {
    for (ShadowFormation* ptr : m_records) {
        delete ptr;
    }
    m_records.clear();
    m_token_map.clear();
    m_slot_map.clear();

    for (ShadowWeapon* w : m_weapons) {
        delete w;
    }
    m_weapons.clear();
    m_weapon_map.clear();
    m_unit_weapon_map.clear();
    m_slot_weapon_map.clear();
    m_registered_ammo_ids.clear();
    m_shadow_ammo_span = 0;
    m_source_ammo_aliases.clear();
    m_native_ammo_keys.clear();
    m_source_ammo_to_host_id.clear();
    m_ammo_descriptor_source_rows.clear();
    m_ammo_descriptor_union_row_by_key.clear();
    m_ammo_descriptor_union_row_count = 0;
    m_ammo_descriptor_bindings.clear();
    m_ammo_model_view_source_rows.clear();
    m_ammo_model_view_union_row_by_key.clear();
    m_ammo_model_view_union_row_count = 0;
    m_ammo_model_view_bindings.clear();
    m_ammo_counter_source_rows.clear();
    m_ammo_counter_private_ordinal_by_key.clear();
    m_ammo_counter_private_row_count = 0;
    m_ammo_counter_bindings.clear();
    m_shadow_ammo_span = 0;
    m_mount_category_map.clear();
    m_source_shadow_vehicle_records.clear();
    m_vehicle_profiles_by_persistent_token.clear();
    m_virtual_slot_vehicle_records.clear();
    m_vehicle_union_row_by_key.clear();
    m_vehicle_union_row_count = 0;
    m_vehicle_fx_pack_ordinal = 0;
    m_vehicle_fx_row_count = 0;
    m_vehicle_fx_bindings.clear();
    m_crew_template_source_rows.clear();
    m_crew_template_union_row_by_key.clear();
    m_crew_template_union_row_by_pack_key.clear();
    m_crew_template_provenance_slots.clear();
    m_crew_template_provenance_by_token.clear();
    m_crew_template_union_row_count = 0;
    m_crew_template_lowering.clear();
    m_personnel_d38_source_rows.clear();
    m_personnel_d38_combination_pairs.clear();
    m_personnel_d38_combination_global_index.clear();
    m_personnel_d38_combination_assigned.clear();
    m_personnel_smallarm_source_rows.clear();
    m_personnel_smallarm_union_row_by_source.clear();
    m_personnel_name_view_source_rows.clear();
    m_personnel_name_view_patches.clear();
    m_personnel_name_view_row_by_local.clear();
    m_personnel_name_view_patch_by_target.clear();
    m_personnel_name_view_union_row_count = 0;
    m_personnel_squad_source_rows.clear();
    m_personnel_squad_union_row_by_source.clear();
    m_personnel_squad_union_row_count = 0;
    m_support_selector_source_rows.clear();
    m_support_payload_source_rows.clear();
    m_support_selector_union_row_by_source.clear();
    m_support_payload_union_row_by_source.clear();
    m_support_selector_union_row_count = NATIVE_SUPPORT_SELECTOR_ROWS;
    m_support_payload_union_row_count = NATIVE_SUPPORT_PAYLOAD_ROWS;
    m_support_payload_provenance_slots.clear();
    m_air_aircraft_source_rows.clear();
    m_air_window_source_rows.clear();
    m_air_weapon_source_rows.clear();
    m_air_aircraft_union_row_by_source.clear();
    m_air_window_union_row_by_source.clear();
    m_air_weapon_union_row_by_source.clear();
    m_air_aircraft_union_row_count = NATIVE_AIR_AIRCRAFT_ROWS;
    m_air_window_union_row_count = NATIVE_AIR_WINDOW_ROWS;
    m_air_weapon_union_row_count = NATIVE_AIR_WEAPON_ROWS;
    m_air_support_aircraft_provenance_slots.clear();
    m_personnel_d40_source_rows.clear();
    m_personnel_crew_definition_source_rows.clear();
    m_personnel_profile_source_rows.clear();
    m_personnel_appearance_source_rows.clear();
    m_personnel_appearance_private_spans.clear();
    m_personnel_d38_union_row_by_ordinal.clear();
    m_personnel_d40_union_row_by_ordinal.clear();
    m_personnel_crew_definition_union_row_by_ordinal.clear();
    m_personnel_profile_union_row_by_ordinal.clear();
    m_personnel_appearance_union_row_by_result.clear();
    m_personnel_d38_union_row_count = 0;
    m_personnel_smallarm_union_row_count = 0;
    m_personnel_d40_union_row_count = 0;
    m_personnel_crew_definition_union_row_count = 0;
    m_personnel_profile_union_row_count = 0;
    m_personnel_appearance_union_row_count = 0;
    m_personnel_body_name_source_rows.clear();
    m_personnel_body_name_union_row_by_source_index.clear();
    m_personnel_static_descriptor_source_rows.clear();
    m_personnel_static_descriptor_union_row_by_source_index.clear();
    m_personnel_static_descriptor_union_row_by_key.clear();

    m_logical_pack_id_by_scope.clear();
    m_formation_declared_nation_by_slot.clear();
    m_formation_provenance_by_slot.clear();
    m_formation_provenance_by_token.clear();
    m_vehicle_union_row_by_pack_key.clear();
    m_vehicle_meta_by_pack_key.clear();
    m_vehicle_meta_by_slot.clear();
    m_vehicle_tokens_registered.clear();
    m_vehicle_provenance_slots.clear();
    m_vehicle_provenance_by_token.clear();
    m_crew_template_union_row_by_pack_key.clear();
    m_crew_template_provenance_slots.clear();
    m_crew_template_provenance_by_token.clear();
    m_squad_meta_by_pack_key.clear();
    m_personnel_squad_union_row_by_pack_key.clear();
    m_squad_provenance_slots.clear();
    m_squad_provenance_by_token.clear();
    m_crew_def_meta_by_pack_ordinal.clear();
    m_squad_source_meta.clear();
    m_crew_def_source_meta.clear();
    m_profile_source_meta.clear();
    m_profile_meta_by_pack_ordinal.clear();
    m_appearance_meta_by_pack_result.clear();
    m_appearance_nation_hints.clear();
    m_personnel_appearance_private_spans_by_pack.clear();
    m_personnel_d38_union_row_by_pack_ordinal.clear();
    m_personnel_d40_union_row_by_pack_ordinal.clear();
    m_personnel_crew_definition_union_row_by_pack_ordinal.clear();
    m_personnel_profile_union_row_by_pack_ordinal.clear();
    m_personnel_appearance_union_row_by_pack_result.clear();
    m_crew_def_provenance_slots.clear();
    m_crew_def_provenance_by_token.clear();
    m_appearance_provenance_slots.clear();
    m_appearance_provenance_by_key.clear();
    m_pool_provenance_slots.clear();
    m_pool_provenance_by_token.clear();
    m_has_saved_provenance_hints = false;
    m_saved_formation_side_hints.clear();
    m_saved_vehicle_side_hints.clear();
    m_saved_crew_template_side_hints.clear();

    // Station-descriptor source rows and their derived tables are declared per
    // load, exactly like the personnel private rows above. A failed load (or a
    // second load in the same process) must not keep the previous pack's rows:
    // the next AddStationDescriptorRow would be refused as a duplicate identity,
    // and the displayed/bound counts would still describe the old pack.
    m_station_descriptor_source_rows.clear();
    // Identity maps do not own the canonical station payload.
    m_station_descriptor_union_row_by_key.clear();
    m_station_descriptor_union_row_by_reference.clear();
    m_station_descriptor_union_row_count = 0;
    m_station_descriptor_bound_references = 0;
    m_station_descriptor_bound_reference_rows.clear();
    // The site rows are declared per load and are also cleared here (the slots
    // below form the same per-load declaration set).
    m_station_descriptor_vehicle_sites.clear();
    m_station_descriptor_slot_sites.clear();

    m_host_equivalent_pool_slots.clear();
    m_shadow_pool_entries.clear();
    m_pool_union_row_by_key.clear();
    m_pool_keys_by_union_row.clear();
    m_prepared_pool_union_meta.clear();
    m_pool_union_row_by_token.clear();
    m_pool_union_installed = false;
    m_host_pool_tokens.clear();
    m_host_pool_tokens_ready = false;
    {
        std::lock_guard<std::mutex> lock(m_primary_rows_mutex);
        m_primary_source_rows.clear();
        m_primary_key_to_ordinal.clear();
        m_primary_local_key_by_pack.clear();
        m_primary_assigned_pack_scope.clear();
    }

    ClearCMBSNationSoftFactors();
    AIO_LOG_INFO("[ShadowTable] Cleared all shadow formation and weapon entries.");
}

bool ShadowTable::AddPersonnelBodyNamePrivateRow(const std::string& source_title,
                                                uint32_t source_index,
                                                const std::string& target_stem,
                                                const uint8_t* payload, size_t payload_size,
                                                uint32_t pack_ordinal) {
    if (source_title.empty() || source_index >= PERSONNEL_PRIVATE_ORDINAL_LIMIT ||
        target_stem.empty() || target_stem.size() >= 48 ||
        !payload || payload_size != BODY_NAME_PAYLOAD_BYTES) {
        AIO_LOG_ERROR("[ShadowTable] Rejected body-name private row: invalid identity or payload");
        return false;
    }
    const uint8_t* const end = payload + payload_size;
    const uint8_t* const terminator = std::find(payload, end, uint8_t{0});
    if (terminator == end ||
        static_cast<size_t>(terminator - payload) != target_stem.size() ||
        !std::equal(target_stem.begin(), target_stem.end(), payload) ||
        !std::all_of(terminator + 1, end, [](uint8_t value) { return value == 0; })) {
        AIO_LOG_ERROR("[ShadowTable] Body-name payload for %s is not the NUL-padded stem",
                      target_stem.c_str());
        return false;
    }
    for (const auto& existing : m_personnel_body_name_source_rows) {
        if (existing.source_title != source_title) continue;
        if (existing.source_index == source_index || existing.target_stem == target_stem) {
            AIO_LOG_ERROR("[ShadowTable] Body-name private identity %s:%u/%s is declared twice",
                          source_title.c_str(), source_index, target_stem.c_str());
            return false;
        }
    }
    PersonnelBodyNameRegistration row;
    row.source_title = source_title;
    row.source_index = source_index;
    row.target_stem = target_stem;
    row.pack_ordinal = pack_ordinal;
    m_personnel_body_name_source_rows.push_back(row);
    return true;
}

bool ShadowTable::PreparePersonnelBodyNameUnionRows() {
    m_personnel_body_name_union_row_by_source_index.clear();
    if (m_personnel_body_name_source_rows.empty()) return true;
    MaterializeSpan span{};
    if (!CanonicalTables::Instance().SpanFor(TableId::kPersonnelBodyName, &span) ||
        span.private_row0 != READER_OBSERVED_NATIVE_BODY_NAME_ROWS ||
        span.private_rows != m_personnel_body_name_source_rows.size() ||
        span.stride != BODY_NAME_ROW_STRIDE || !span.bytes) {
        AIO_LOG_ERROR("[ShadowTable] Body-name registrations disagree with canonical span");
        return false;
    }
    for (uint32_t i = 0; i < span.private_row0; ++i) {
        uint32_t observed_index = UINT32_MAX;
        std::memcpy(&observed_index, span.bytes + static_cast<size_t>(i) * span.stride,
                    sizeof(observed_index));
        if (observed_index != i) {
            AIO_LOG_ERROR("[ShadowTable] Body-name prefix mismatch at row %u (saw %u)",
                          i, observed_index);
            return false;
        }
    }
    for (auto& row : m_personnel_body_name_source_rows) {
        uint8_t* dst = ResolveCanonicalPrivateRow(
            TableId::kPersonnelBodyName, row.pack_ordinal, row.source_index,
            BODY_NAME_ROW_STRIDE, row.handle);
        if (!dst) return false;
        std::memcpy(dst, &row.handle.row, sizeof(row.handle.row));
        m_personnel_body_name_union_row_by_source_index.emplace(
            ShadowVehicleKey{row.source_title, row.source_index}, row.handle.row);
    }
    AIO_LOG_INFO("[ShadowTable] Prepared %u canonical body-name row(s); union rows %u..%u",
                 span.private_rows, span.private_row0,
                 span.private_row0 + span.private_rows - 1);
    return true;
}

bool ShadowTable::ResolvePersonnelBodyNameUnionRow(const std::string& source_title,
                                                   uint32_t source_index,
                                                   uint32_t& union_row) const {
    const auto it = m_personnel_body_name_union_row_by_source_index.find(
        ShadowVehicleKey{source_title, source_index});
    if (it == m_personnel_body_name_union_row_by_source_index.end()) return false;
    union_row = it->second;
    return true;
}

const uint8_t* ShadowTable::GetBodyNamePayloadBase() const {
    MaterializeSpan span{};
    return CanonicalTables::Instance().SpanFor(TableId::kPersonnelBodyName, &span) &&
                   span.bytes && span.private_rows
               ? span.bytes + BODY_NAME_PAYLOAD_OFFSET : nullptr;
}

size_t ShadowTable::GetBodyNameEntryCount() const {
    MaterializeSpan span{};
    return CanonicalTables::Instance().SpanFor(TableId::kPersonnelBodyName, &span) &&
                   span.private_rows
               ? span.private_row0 + span.private_rows : 0;
}

bool ShadowTable::AddPersonnelStaticDescriptorPrivateRow(
    const std::string& source_title, uint32_t source_index, uint32_t persistent_key,
    const uint8_t* payload, size_t payload_size,
    uint32_t source_key, uint32_t pack_ordinal) {
    if (source_title.empty() || source_index >= PERSONNEL_PRIVATE_ORDINAL_LIMIT ||
        persistent_key == 0 || persistent_key > MAX_SIGNED_STATIC_DESCRIPTOR_KEY ||
        !payload || payload_size != STATIC_DESCRIPTOR_PAYLOAD_BYTES) {
        AIO_LOG_ERROR("[ShadowTable] Rejected static descriptor private row: invalid identity "
                      "or payload dimensions");
        return false;
    }
    uint32_t payload_key = 0;
    std::memcpy(&payload_key, payload, sizeof(payload_key));
    if (payload_key != persistent_key) {
        AIO_LOG_ERROR("[ShadowTable] Static descriptor payload key %u differs from declared %u",
                      payload_key, persistent_key);
        return false;
    }
    // The +4 source prefix index and every other byte stay verbatim. The real
    // converted rows carry prefix 2; rejecting nonzero prefixes would drop them.
    for (const auto& existing : m_personnel_static_descriptor_source_rows) {
        if (existing.source_title != source_title) continue;
        if (existing.source_index == source_index ||
            existing.persistent_key == persistent_key) {
            AIO_LOG_ERROR("[ShadowTable] Static descriptor private identity %s:%u/key %u is "
                          "declared twice",
                          source_title.c_str(), source_index, persistent_key);
            return false;
        }
    }
    PersonnelStaticDescriptorRegistration row;
    row.source_title = source_title;
    row.source_index = source_index;
    row.persistent_key = persistent_key;
    row.source_key = source_key;
    row.pack_ordinal = pack_ordinal;
    m_personnel_static_descriptor_source_rows.push_back(row);
    return true;
}

bool ShadowTable::PreparePersonnelStaticDescriptorUnionRows() {
    m_personnel_static_descriptor_union_row_by_source_index.clear();
    m_personnel_static_descriptor_union_row_by_key.clear();
    if (m_personnel_static_descriptor_source_rows.empty()) return true;
    MaterializeSpan span{};
    if (!CanonicalTables::Instance().SpanFor(TableId::kPersonnelStaticDescriptor, &span) ||
        span.private_row0 != READER_OBSERVED_NATIVE_STATIC_DESCRIPTOR_ROWS ||
        span.private_rows != m_personnel_static_descriptor_source_rows.size() ||
        span.stride != STATIC_DESCRIPTOR_ROW_STRIDE || !span.bytes) {
        AIO_LOG_ERROR("[ShadowTable] Static-descriptor registrations disagree with canonical span");
        return false;
    }
    for (uint32_t i = 0; i < span.private_row0; ++i) {
        const uint8_t* row = span.bytes + static_cast<size_t>(i) * span.stride;
        uint32_t observed_index = UINT32_MAX;
        uint32_t native_key = 0;
        std::memcpy(&observed_index, row, sizeof(observed_index));
        std::memcpy(&native_key, row + STATIC_DESCRIPTOR_PAYLOAD_OFFSET, sizeof(native_key));
        if (observed_index != i ||
            !m_personnel_static_descriptor_union_row_by_key.emplace(native_key, i).second) {
            AIO_LOG_ERROR("[ShadowTable] Static-descriptor native prefix conflicts at row %u", i);
            return false;
        }
    }
    for (auto& row : m_personnel_static_descriptor_source_rows) {
        uint8_t* dst = ResolveCanonicalPrivateRow(
            TableId::kPersonnelStaticDescriptor, row.pack_ordinal, row.source_key,
            STATIC_DESCRIPTOR_ROW_STRIDE, row.handle);
        if (!dst) return false;
        uint32_t payload_key = 0;
        std::memcpy(&payload_key, dst + STATIC_DESCRIPTOR_PAYLOAD_OFFSET, sizeof(payload_key));
        if (payload_key != row.persistent_key ||
            !m_personnel_static_descriptor_union_row_by_key.emplace(
                row.persistent_key, row.handle.row).second) {
            AIO_LOG_ERROR("[ShadowTable] Static-descriptor key %u conflicts with native/private rows",
                          row.persistent_key);
            m_personnel_static_descriptor_union_row_by_key.clear();
            return false;
        }
        std::memcpy(dst, &row.handle.row, sizeof(row.handle.row));
        m_personnel_static_descriptor_union_row_by_source_index.emplace(
            ShadowVehicleKey{row.source_title, row.source_index}, row.handle.row);
    }
    AIO_LOG_INFO("[ShadowTable] Prepared %u canonical static-descriptor row(s); union rows %u..%u",
                 span.private_rows, span.private_row0,
                 span.private_row0 + span.private_rows - 1);
    return true;
}

bool ShadowTable::ResolvePersonnelStaticDescriptorUnionRow(
    const std::string& source_title, uint32_t source_index, uint32_t& union_row) const {
    const auto it = m_personnel_static_descriptor_union_row_by_source_index.find(
        ShadowVehicleKey{source_title, source_index});
    if (it == m_personnel_static_descriptor_union_row_by_source_index.end()) return false;
    union_row = it->second;
    return true;
}

const uint8_t* ShadowTable::GetStaticDescriptorPayloadBase() const {
    MaterializeSpan span{};
    return CanonicalTables::Instance().SpanFor(TableId::kPersonnelStaticDescriptor, &span) &&
                   span.bytes && span.private_rows
               ? span.bytes + STATIC_DESCRIPTOR_PAYLOAD_OFFSET : nullptr;
}

size_t ShadowTable::GetStaticDescriptorEntryCount() const {
    MaterializeSpan span{};
    return CanonicalTables::Instance().SpanFor(TableId::kPersonnelStaticDescriptor, &span) &&
                   span.private_rows
               ? span.private_row0 + span.private_rows : 0;
}

bool ShadowTable::RegisterFormation(const ShadowFormation& formation) {
    // Contract check 1: token must be in [632, 65535] (never overlap native slots 1..628)
    if (formation.host_token < NATIVE_STACK_GUARD_LIMIT) {
        AIO_LOG_ERROR("[ShadowTable] Rejected registration: Host token %u is within native bounds (< %u)!",
                      formation.host_token, NATIVE_STACK_GUARD_LIMIT);
        return false;
    }
    std::unordered_set<uint32_t> native_formation_tokens;
    if (!CollectNativeTokensSafe(m_host_base, RVA_NATIVE_SLOT0, FORMATION_RECORD_STRIDE,
                                 NATIVE_MAX_SLOT_INDEX + 1u,
                                 offsetof(FormationRecordRaw::Fields, persistent_token),
                                 sizeof(uint16_t), native_formation_tokens, false)) {
        AIO_LOG_ERROR("[ShadowTable] Native formation table unreadable at base 0x%08X; refusing formation %u",
                      static_cast<uint32_t>(m_host_base), formation.host_token);
        return false;
    }
    if (native_formation_tokens.count(static_cast<uint32_t>(formation.host_token)) != 0) {
        AIO_LOG_ERROR("[ShadowTable] Collision detected: Host token %u collides with native formation table!",
                      formation.host_token);
        return false;
    }

    // Contract check 2: token uniqueness and overlap prevention
    if (m_token_map.find(formation.host_token) != m_token_map.end()) {
        AIO_LOG_ERROR("[ShadowTable] Collision detected: Host token %u already registered!",
                      formation.host_token);
        return false;
    }

    if (formation.sub_units.size() > 17) {
        AIO_LOG_ERROR("[ShadowTable] Rejected registration: Host token %u has %zu sub-units; native record supports 17.",
                      formation.host_token, formation.sub_units.size());
        return false;
    }
    for (const auto& slot : formation.sub_units) {
        if (slot.type_tag == 3 &&
            (slot.target_slot == 0 || slot.target_slot > 65535 ||
             !HasPoolRemap(formation.pack_scope, slot.target_slot))) {
            AIO_LOG_ERROR("[ShadowTable] Rejected formation %u (pack '%s'): tag3 pool %u has no registered pool mapping",
                          formation.host_token, formation.pack_scope.c_str(), slot.target_slot);
            return false;
        }
    }

    ShadowFormation* record = new ShadowFormation(formation);

    // Automatically assign a virtual slot index (if none was specified externally or it is below the boundary)
    if (record->virtual_slot_index < NATIVE_STACK_GUARD_LIMIT) {
        record->virtual_slot_index = VIRTUAL_SLOT_BASE + static_cast<uint32_t>(m_records.size());
    }

    if (m_slot_map.find(record->virtual_slot_index) != m_slot_map.end()) {
        AIO_LOG_ERROR("[ShadowTable] Rejected registration: Virtual slot %u is already registered.",
                      record->virtual_slot_index);
        delete record;
        return false;
    }


    m_records.push_back(record);
    m_token_map[record->host_token] = record;
    m_slot_map[record->virtual_slot_index] = record;

    AIO_LOG_INFO("[ShadowTable] Registered shadow formation: Token=%u, Slot=%u, Echelon=%u, Name='%s' (Total: %zu)",
                 record->host_token, record->virtual_slot_index, record->echelon,
                 record->debug_name.c_str(), m_records.size());
    return true;
}

FormationRecordRaw* ShadowFormation::Payload() const {
    uint32_t stride = 0;
    uint8_t* bytes = CanonicalTables::Instance().MutableRowBytes(handle, &stride);
    return stride == FORMATION_RECORD_STRIDE
               ? reinterpret_cast<FormationRecordRaw*>(bytes) : nullptr;
}

bool ShadowTable::PrepareCanonicalFormations() {
    for (ShadowFormation* formation : m_records) {
        uint8_t* bytes = ResolveCanonicalPrivateRow(
            TableId::kFormation, formation->pack_ordinal, formation->source_token,
            FORMATION_RECORD_STRIDE, formation->handle);
        if (!bytes) return false;
        auto& row = reinterpret_cast<FormationRecordRaw*>(bytes)->fields;
        if (row.persistent_token != formation->host_token ||
            row.echelon != formation->echelon ||
            row.name_prefix_idx != formation->name_prefix_host_index ||
            row.name_suffix_idx != formation->name_suffix_host_index ||
            row.native_ratio != formation->native_ratio || row.valid != 1) {
            AIO_LOG_ERROR("[ShadowTable] Canonical formation %u disagrees with registered metadata",
                          formation->host_token);
            return false;
        }
        for (size_t i = 0; i < formation->sub_units.size(); ++i) {
            const SubUnitSlot& source = formation->sub_units[i];
            auto& slot = row.sub_units[i];
            if (slot.count != source.count || slot.type_tag != source.type_tag ||
                slot.fid != source.target_slot || slot.param1 != source.param1 ||
                slot.param2 != source.param2) {
                AIO_LOG_ERROR("[ShadowTable] Canonical formation %u slot %zu disagrees with metadata",
                              formation->host_token, i);
                return false;
            }
            if (source.type_tag == 3) {
                const int host_eq = FindHostEquivalentPoolSlot(formation->pack_scope,
                                                               source.target_slot);
                if (host_eq > 0) slot.fid = static_cast<uint32_t>(host_eq);
            }
        }
    }
    return true;
}

const ShadowFormation* ShadowTable::FindByToken(uint16_t host_token) const {
    auto it = m_token_map.find(host_token);
    if (it != m_token_map.end()) {
        return it->second;
    }
    return nullptr;
}

const ShadowFormation* ShadowTable::FindByVirtualSlot(uint32_t virtual_slot) const {
    auto it = m_slot_map.find(virtual_slot);
    if (it != m_slot_map.end()) {
        return it->second;
    }
    return nullptr;
}

const FormationRecordRaw* ShadowTable::GetRawByToken(uint16_t host_token) const {
    const ShadowFormation* sf = FindByToken(host_token);
    if (sf) {
        return sf->Payload();
    }

    // Safe fallback: on a miss, first try the host's native Slot 0 (null slot 0x00C15B30, entire row is zero)
    uintptr_t native_slot0 = GetNativeSlot0Address();
    if (native_slot0 != 0) {
        return reinterpret_cast<const FormationRecordRaw*>(native_slot0);
    }

    // As a last resort, return the local read-only safe null record, never a wild pointer
    return &m_null_record;
}

const FormationRecordRaw* ShadowTable::GetRawByVirtualSlot(uint32_t virtual_slot) const {
    const ShadowFormation* sf = FindByVirtualSlot(virtual_slot);
    if (sf) {
        return sf->Payload();
    }

    uintptr_t native_slot0 = GetNativeSlot0Address();
    if (native_slot0 != 0) {
        return reinterpret_cast<const FormationRecordRaw*>(native_slot0);
    }
    return &m_null_record;
}

const FormationRecordRaw* ShadowTable::GetRawByAnySlot(uint32_t slot) const {
    // slot>628: shadow table; slot<=628: host native table (host_base + Slot0 + slot*0x180)
    if (slot > NATIVE_MAX_SLOT_INDEX) {
        const ShadowFormation* sf = FindByVirtualSlot(slot);
        if (!sf && slot <= 0xFFFF) {
            sf = FindByToken(static_cast<uint16_t>(slot));
        }
        if (sf) {
            return sf->Payload();
        }
        // Shadow-table miss: fall back to the null slot
        uintptr_t native_slot0 = GetNativeSlot0Address();
        if (native_slot0 != 0) {
            return reinterpret_cast<const FormationRecordRaw*>(native_slot0);
        }
        return &m_null_record;
    }
    // Native slot: compute the host formation-table address directly (the table is in the host .data section).
    // Without a host base, slot*0x180 is still nonzero, so test whether slot0 is zero;
    // otherwise a low address would be returned to the consumer as a host row.
    const uintptr_t native_base = GetNativeSlot0Address();
    if (native_base == 0) {
        return &m_null_record;
    }
    return reinterpret_cast<const FormationRecordRaw*>(
        native_base + static_cast<uintptr_t>(slot) * FORMATION_RECORD_STRIDE);
}

bool ShadowTable::GetRawByAnySlotResolved(uint32_t slot,
                                          const FormationRecordRaw*& out_record) const {
    if (slot > NATIVE_MAX_SLOT_INDEX) {
        const ShadowFormation* sf = FindByVirtualSlot(slot);
        if (!sf && slot <= 0xFFFF) sf = FindByToken(static_cast<uint16_t>(slot));
        if (sf) {
            out_record = sf->Payload();
            return out_record != nullptr;
        }
        // No registered shadow row carries this virtual slot/token. The empty
        // slot 0 is handed back for reading, but the caller is told the identity
        // was not one of its own rows.
        out_record = GetRawByAnySlot(0);
        return false;
    }
    // A native-band slot is a real host row only when the host image is known;
    // without it the computed address would be a bare small integer.
    if (GetNativeSlot0Address() == 0) {
        out_record = &m_null_record;
        return false;
    }
    out_record = GetRawByAnySlot(slot);
    return true;
}

uint32_t ShadowTable::ResolveTokenToSlot(uint16_t host_token, uint32_t fallback_slot) const {
    const ShadowFormation* sf = FindByToken(host_token);
    if (sf) {
        return sf->virtual_slot_index;
    }

    // HK-01/HK-02 contract fallback: on a miss, log a warning and fall back to the specified native Slot (default 1)
    AIO_LOG_WARN("[ShadowTable] Token %u not found in shadow table. Fallback to native slot %u.",
                 host_token, fallback_slot);
    return fallback_slot;
}


// ============================================================================
// G4 cross-title weapon and ammunition management implementation
// ============================================================================
bool ShadowTable::RegisterWeapon(const ShadowWeapon& weapon) {
    if (!weapon.Payload()) {
        AIO_LOG_ERROR("[ShadowTable] Weapon %u has no canonical payload", weapon.weapon_id);
        return false;
    }
    if (m_weapon_map.find(weapon.weapon_id) != m_weapon_map.end()) {
        AIO_LOG_WARN("[ShadowTable] Weapon ID %u already registered, overwriting.", weapon.weapon_id);
    }
    ShadowWeapon* nw = new ShadowWeapon(weapon);
    m_weapons.push_back(nw);
    m_weapon_map[nw->weapon_id] = nw;
    return true;
}

const ShadowWeapon* ShadowTable::FindWeaponById(uint32_t weapon_id) const {
    auto it = m_weapon_map.find(weapon_id);
    if (it != m_weapon_map.end()) {
        return it->second;
    }
    return nullptr;
}

const RawWeaponRecord_460B* ShadowWeapon::Payload() const {
    uint32_t stride = 0;
    const uint8_t* bytes = CanonicalTables::Instance().MutableRowBytes(handle, &stride);
    return stride == WEAPON_RECORD_STRIDE
               ? reinterpret_cast<const RawWeaponRecord_460B*>(bytes) : nullptr;
}

const RawWeaponRecord_460B* ShadowTable::GetRawWeaponById(uint32_t weapon_id) const {
    const ShadowWeapon* sw = FindWeaponById(weapon_id);
    return sw ? sw->Payload() : nullptr;
}

bool ShadowTable::RegisterPrimaryRow(
    const std::string& pack_scope, const std::string& source_title,
    uint32_t pack_ordinal, uint32_t host_persistent_key,
    const uint8_t* bytes, size_t byte_count) {
    if (pack_scope.empty() || source_title.empty() || !bytes ||
        byte_count != PRIMARY_RECORD_STRIDE || host_persistent_key == 0 ||
        host_persistent_key > MAX_SIGNED_PRIMARY_KEY) return false;
    uint32_t declared_ordinal = 0;
    uint32_t embedded_key = 0;
    std::memcpy(&declared_ordinal, bytes, sizeof(declared_ordinal));
    std::memcpy(&embedded_key, bytes + 4, sizeof(embedded_key));
    if (embedded_key != host_persistent_key ||
        declared_ordinal < READER_OBSERVED_NATIVE_PRIMARY_ROWS ||
        declared_ordinal >= STATION_DESCRIPTOR_PRIMARY_REFERENCE_BASE) {
        AIO_LOG_ERROR("[ShadowTable] Primary row key %u or declared ordinal %u is invalid",
                      host_persistent_key, declared_ordinal);
        return false;
    }
    std::lock_guard<std::mutex> lock(m_primary_rows_mutex);
    if (m_primary_key_to_ordinal.count(host_persistent_key) != 0 ||
        m_primary_local_key_by_pack[pack_scope].count(declared_ordinal) != 0) {
        AIO_LOG_ERROR("[ShadowTable] Primary key %u or pack-local ordinal %u is duplicated",
                      host_persistent_key, declared_ordinal);
        return false;
    }
    PrimaryRowRegistration row;
    row.pack_scope = pack_scope;
    row.source_title = source_title;
    row.host_persistent_key = host_persistent_key;
    row.declared_ordinal = declared_ordinal;
    row.pack_ordinal = pack_ordinal;
    m_primary_source_rows.push_back(std::move(row));
    m_primary_key_to_ordinal.emplace(host_persistent_key, UINT32_MAX);
    m_primary_local_key_by_pack[pack_scope].emplace(declared_ordinal, host_persistent_key);
    return true;
}

bool ShadowTable::PreparePrimaryRows() {
    std::lock_guard<std::mutex> lock(m_primary_rows_mutex);
    if (m_primary_source_rows.empty()) return true;
    MaterializeSpan span{};
    if (!CanonicalTables::Instance().SpanFor(TableId::kPrimaryWeapon, &span) ||
        !span.bytes || span.stride != PRIMARY_RECORD_STRIDE ||
        span.private_row0 != READER_OBSERVED_NATIVE_PRIMARY_ROWS ||
        span.private_rows != m_primary_source_rows.size()) {
        AIO_LOG_ERROR("[ShadowTable] Primary registrations disagree with canonical span");
        return false;
    }
    std::unordered_map<uint32_t, uint32_t> keys;
    keys.reserve(span.private_row0 + span.private_rows);
    std::vector<std::string> owners(span.private_row0 + span.private_rows);
    for (uint32_t i = 0; i < span.private_row0; ++i) {
        const uint8_t* bytes = span.bytes + static_cast<size_t>(i) * span.stride;
        uint32_t ordinal = UINT32_MAX;
        uint32_t key = 0;
        std::memcpy(&ordinal, bytes, sizeof(ordinal));
        std::memcpy(&key, bytes + 4, sizeof(key));
        if (ordinal != i || !keys.emplace(key, i).second) {
            AIO_LOG_ERROR("[ShadowTable] Native primary ordinal/key mismatch at row %u", i);
            return false;
        }
    }
    for (auto& row : m_primary_source_rows) {
        uint8_t* bytes = ResolveCanonicalPrivateRow(
            TableId::kPrimaryWeapon, row.pack_ordinal, row.host_persistent_key,
            PRIMARY_RECORD_STRIDE, row.handle);
        if (!bytes) return false;
        uint32_t declared_ordinal = 0;
        uint32_t key = 0;
        std::memcpy(&declared_ordinal, bytes, sizeof(declared_ordinal));
        std::memcpy(&key, bytes + 4, sizeof(key));
        if (declared_ordinal != row.declared_ordinal || key != row.host_persistent_key ||
            !keys.emplace(key, row.handle.row).second) {
            AIO_LOG_ERROR("[ShadowTable] Primary identity changed or key %u collides with the prefix",
                          row.host_persistent_key);
            return false;
        }
        owners[row.handle.row] = row.pack_scope;
    }
    for (const auto& row : m_primary_source_rows) {
        uint8_t* bytes = span.bytes + static_cast<size_t>(row.handle.row) * span.stride;
        std::memcpy(bytes, &row.handle.row, sizeof(row.handle.row));
    }
    m_primary_key_to_ordinal.swap(keys);
    m_primary_assigned_pack_scope.swap(owners);
    return true;
}

const uint8_t* ShadowTable::GetPrimaryPayloadBase() const {
    MaterializeSpan span{};
    return CanonicalTables::Instance().SpanFor(TableId::kPrimaryWeapon, &span) &&
                   span.bytes && span.private_rows
               ? span.bytes + sizeof(uint32_t) : nullptr;
}

size_t ShadowTable::GetPrimaryRowCount() const {
    MaterializeSpan span{};
    return CanonicalTables::Instance().SpanFor(TableId::kPrimaryWeapon, &span) &&
                   span.private_rows
               ? span.private_row0 + span.private_rows : 0;
}

bool ShadowTable::FindPrimaryOrdinalByPersistentKey(uint32_t host_persistent_key,
                                                    uint32_t& ordinal) const {
    std::lock_guard<std::mutex> lock(m_primary_rows_mutex);
    const auto it = m_primary_key_to_ordinal.find(host_persistent_key);
    if (it == m_primary_key_to_ordinal.end() || it->second == UINT32_MAX) return false;
    ordinal = it->second;
    return true;
}

bool ShadowTable::GetPrimaryPersistentKeyByOrdinal(uint32_t ordinal,
                                                  uint32_t& host_persistent_key) const {
    std::lock_guard<std::mutex> lock(m_primary_rows_mutex);
    MaterializeSpan span{};
    if (!CanonicalTables::Instance().SpanFor(TableId::kPrimaryWeapon, &span) ||
        !span.bytes || ordinal >= span.private_row0 + span.private_rows) return false;
    memcpy(&host_persistent_key,
           span.bytes + static_cast<size_t>(ordinal) * span.stride + sizeof(uint32_t),
           sizeof(host_persistent_key));
    return true;
}

bool ShadowTable::RelocatePrimaryIdentity(const std::string& pack_scope, uint32_t local_value,
                                          uint32_t declared_key,
                                          uint32_t& assigned_ordinal) const {
    assigned_ordinal = 0;
    if (pack_scope.empty()) return false;

    // A carrier documents exactly one identity domain per value: the producer's
    // declared row ordinal, or the reference tag 0x8000 + (declared - 118) that
    // the producer builds from that same ordinal. A value in the documented tag
    // band is therefore decoded as a tag and never retried as a raw declared
    // ordinal: the tag's own bits are a *physical* identity at runtime, and
    // reading them as a pack-local ordinal is how a second pack's carrier ends
    // up compared against (or relocated onto) another row. A producer that
    // declares an ordinal >= 0x8000 could not encode a tag for it in the 16-bit
    // carrier anyway, so the two domains are disjoint where the tag exists.
    uint32_t declared_ordinal = local_value;
    uint32_t tagged_ordinal = 0;
    const bool tag_form = DecodePrimaryReferenceTag(local_value, tagged_ordinal);
    if (tag_form) {
        declared_ordinal = tagged_ordinal;
    }

    std::lock_guard<std::mutex> lock(m_primary_rows_mutex);
    const auto scope_it = m_primary_local_key_by_pack.find(pack_scope);
    if (scope_it != m_primary_local_key_by_pack.end()) {
        const auto declared_it = scope_it->second.find(declared_ordinal);
        if (declared_it != scope_it->second.end()) {
            if (declared_key != 0 && declared_key != declared_it->second) {
                // The value names one of this pack's rows but the carrier's key
                // names another row: refuse instead of relocating onto either
                // one. This is checked before any key-only fallback, so a
                // mismatched key can never be "repaired" by an ordinal that
                // already decodes to a row of this pack.
                AIO_LOG_ERROR("[ShadowTable] Primary carrier of pack '%s' declares key %u, which "
                              "disagrees with the key %u of the row its ordinal %u identifies",
                              pack_scope.c_str(), declared_key, declared_it->second,
                              declared_ordinal);
                return false;
            }
            const auto assigned_it = m_primary_key_to_ordinal.find(declared_it->second);
            if (assigned_it == m_primary_key_to_ordinal.end()) return false;
            const uint32_t assigned = assigned_it->second;
            if (assigned < READER_OBSERVED_NATIVE_PRIMARY_ROWS ||
                assigned >= m_primary_assigned_pack_scope.size() ||
                m_primary_assigned_pack_scope[assigned] != pack_scope) {
                // Persistent keys are unique across the prepared table, so this
                // can only mean the row tables are inconsistent; refuse rather
                // than publish a row whose owner is not the carrier's pack.
                AIO_LOG_ERROR("[ShadowTable] Declared primary ordinal %u of pack '%s' resolved to "
                              "row %u, whose recorded owner is not that pack",
                              declared_ordinal, pack_scope.c_str(), assigned);
                return false;
            }
            assigned_ordinal = assigned;
            return true;
        }
    }

    // The value names no declared row of this pack. A value in the tag band can
    // only mean the producer's tag of one of this pack's declared rows, so it
    // is refused here: it is not retried as a physical identity, which is what
    // would accept an already-installed tag (or another pack's tag) whenever
    // its encoded ordinal happens to exist. Only a value outside the tag band
    // may fall through to the explicit key, which must name a native row
    // (shared host identity) or one of this pack's own appended rows; a key
    // that names another pack's private row is a cross-pack reference.
    if (tag_form) {
        AIO_LOG_ERROR("[ShadowTable] Primary carrier of pack '%s' carries tag 0x%04X, which names "
                      "no private primary row this pack declared; a physical or foreign tag is "
                      "not accepted as a declared identity",
                      pack_scope.c_str(), local_value & 0xFFFFu);
        return false;
    }
    if (declared_key == 0) return false;
    const auto assigned_it = m_primary_key_to_ordinal.find(declared_key);
    if (assigned_it == m_primary_key_to_ordinal.end()) return false;
    const uint32_t assigned = assigned_it->second;
    if (assigned >= READER_OBSERVED_NATIVE_PRIMARY_ROWS) {
        if (assigned >= m_primary_assigned_pack_scope.size() ||
            m_primary_assigned_pack_scope[assigned] != pack_scope) {
            AIO_LOG_ERROR("[ShadowTable] Primary key %u names row %u, which pack '%s' does not "
                          "own; a cross-pack primary reference is refused",
                          declared_key, assigned, pack_scope.c_str());
            return false;
        }
    }
    assigned_ordinal = assigned;
    return true;
}

bool ShadowTable::DecodePrimaryReferenceTag(uint32_t value, uint32_t& assigned_ordinal) {
    assigned_ordinal = 0;
    const uint32_t low = value & 0xFFFFu;
    if (low < STATION_DESCRIPTOR_PRIMARY_REFERENCE_BASE) return false;
    if (value != low && value != (0xFFFF0000u | low)) return false;
    assigned_ordinal = READER_OBSERVED_NATIVE_PRIMARY_ROWS +
                       (low - STATION_DESCRIPTOR_PRIMARY_REFERENCE_BASE);
    return true;
}

bool ShadowTable::PrimaryOrdinalBelongsToPack(const std::string& pack_scope,
                                             uint32_t assigned_ordinal) const {
    if (pack_scope.empty()) return false;
    std::lock_guard<std::mutex> lock(m_primary_rows_mutex);
    if (assigned_ordinal < READER_OBSERVED_NATIVE_PRIMARY_ROWS ||
        assigned_ordinal >= m_primary_assigned_pack_scope.size()) {
        return false;
    }
    return m_primary_assigned_pack_scope[assigned_ordinal] == pack_scope;
}

bool ShadowTable::PreparePrimaryRowNameViews() {
    std::lock_guard<std::mutex> lock(m_primary_rows_mutex);
    if (m_primary_source_rows.empty()) return true;

    // Both readers index the same 0x30-stride view table: +0x178 feeds the Gun
    // name getter and +0x17C the follow-up metadata getter, so a converted
    // row's two fields must name rows of one union. A private value is a
    // *title-local* view identity in the pack document (the legacy artifacts
    // carry source indices such as 4/6/7/31); the shared union is the only
    // mapping to the global appended rows. Resolving per title is what keeps a
    // value from being accepted merely because some row with that number
    // exists: native rows 1..327 are never a legal target for a private primary
    // row, and a row appended by another title does not resolve for this one.
    // A pack that already carries a global appended index resolves to itself.
    size_t rewritten = 0;
    size_t checked = 0;
    for (const auto& row : m_primary_source_rows) {
        const std::string& title = row.source_title;
        uint32_t stride = 0;
        uint8_t* bytes = CanonicalTables::Instance().MutableRowBytes(row.handle, &stride);
        if (!bytes || stride != PRIMARY_RECORD_STRIDE) return false;
        uint32_t key = 0;
        std::memcpy(&key, bytes + sizeof(uint32_t), sizeof(key));
        for (size_t field = 0; field < 2; ++field) {
            const size_t offset = field == 0 ? 0x178 : 0x17C;
            uint32_t view_row = 0;
            std::memcpy(&view_row, bytes + offset, sizeof(view_row));
            if (view_row == 0) continue;
            uint32_t union_row = 0;
            if (!ResolvePersonnelNameViewUnionRow(title, view_row, union_row) ||
                union_row < PERSONNEL_NAME_VIEW_PRIVATE_START ||
                m_personnel_name_view_patch_by_target.count(union_row) == 0) {
                AIO_LOG_ERROR("[ShadowTable] Primary row %u (key %u, title '%s') field +0x%zX "
                              "names view row %u with no shared-union mapping; native rows 0..%u "
                              "and rows appended by another title are not legal targets",
                              row.handle.row, key, title.c_str(), offset, view_row,
                              NATIVE_PERSONNEL_NAME_VIEW_ROWS - 1);
                return false;
            }
            if (union_row != view_row) {
                std::memcpy(bytes + offset, &union_row, sizeof(union_row));
                ++rewritten;
            }
            ++checked;
        }
    }
    if (checked != 0) {
        AIO_LOG_INFO("[ShadowTable] Primary rows: %zu model-view field(s) bound to appended "
                     "shared-union rows after the native 0..%u (%zu relocated from a title-local "
                     "identity)",
                     checked, NATIVE_PERSONNEL_NAME_VIEW_ROWS - 1, rewritten);
    }
    return true;
}

uint8_t* ShadowTable::GetShadowAmmoRecordById(uint32_t ammo_id) const {
    const auto found = m_registered_ammo_ids.find(ammo_id);
    if (found == m_registered_ammo_ids.end()) return nullptr;
    return CanonicalTables::Instance().MutableRowBytes(found->second, nullptr);
}

bool ShadowTable::RegisterNativeAmmoRow(uint32_t host_ammo_id,
                                        uint32_t host_persistent_key) {
    if (host_ammo_id == 0) {
        AIO_LOG_ERROR("[ShadowTable] Rejected native Ammo row with zero ID");
        return false;
    }
    if (host_ammo_id < SHADOW_AMMO_BASE || host_ammo_id >= SHADOW_AMMO_END_ID) {
        AIO_LOG_ERROR("[ShadowTable] Rejected native Ammo ID %u: outside the private Ammo pool interval [%u, %u)",
                      host_ammo_id, SHADOW_AMMO_BASE, SHADOW_AMMO_END_ID);
        return false;
    }
    const auto inserted = m_registered_ammo_ids.emplace(
        host_ammo_id, RowHandle{static_cast<uint32_t>(TableId::kAmmo), host_ammo_id, 0});
    if (!inserted.second) {
        AIO_LOG_ERROR("[ShadowTable] Duplicate native Ammo ID %u rejected", host_ammo_id);
        return false;
    }
    if (host_persistent_key != 0) {
        m_native_ammo_keys[host_ammo_id] = host_persistent_key;
    }
    const uint32_t index = host_ammo_id - SHADOW_AMMO_BASE;
    if (index + 1 > m_shadow_ammo_span) {
        m_shadow_ammo_span = index + 1;
    }
    return true;
}

const AmmoNativeRecord_108B* ShadowTable::FindNativeAmmoRowById(uint32_t host_ammo_id) const {
    return reinterpret_cast<const AmmoNativeRecord_108B*>(GetShadowAmmoRecordById(host_ammo_id));
}

bool ShadowTable::PrepareCanonicalAmmoRows() {
    if (m_registered_ammo_ids.empty()) return true;
    MaterializeSpan span{};
    auto& canonical = CanonicalTables::Instance();
    if (!canonical.SpanFor(TableId::kAmmo, &span) || !span.bytes ||
        span.stride != AMMO_RECORD_STRIDE || span.private_row0 != SHADOW_AMMO_BASE ||
        span.private_rows != m_shadow_ammo_span) return false;
    for (auto& registered : m_registered_ammo_ids) {
        if (registered.first >= span.rows) return false;
        registered.second.generation = span.generation;
    }
    for (const auto& alias : m_source_ammo_aliases) {
        const uint8_t* first = GetShadowAmmoRecordById(alias.first);
        const uint8_t* second = GetShadowAmmoRecordById(alias.second);
        if (!first || !second || std::memcmp(first, second, AMMO_RECORD_STRIDE) != 0) {
            AIO_LOG_ERROR("[ShadowTable] Conflicting source Ammo aliases %u and %u",
                          alias.first, alias.second);
            return false;
        }
    }
    m_source_ammo_aliases.clear();
    return true;
}

bool ShadowTable::GetNativeAmmoPersistentKeyById(uint32_t host_ammo_id,
                                                 uint32_t& host_persistent_key) const {
    auto it = m_native_ammo_keys.find(host_ammo_id);
    if (it != m_native_ammo_keys.end()) {
        host_persistent_key = it->second;
        return true;
    }
    return false;
}

bool ShadowTable::RegisterSourceAmmoIdentity(const std::string& source_title,
                                             uint32_t source_ammo_id,
                                             uint32_t host_ammo_id) {
    if (source_title.empty() || source_ammo_id == 0 ||
        m_registered_ammo_ids.find(host_ammo_id) == m_registered_ammo_ids.end()) {
        AIO_LOG_ERROR("[ShadowTable] Rejected source ammo identity (%s, %u) -> %u",
                      source_title.c_str(), source_ammo_id, host_ammo_id);
        return false;
    }
    const ShadowVehicleKey key{source_title, source_ammo_id};
    const auto it = m_source_ammo_to_host_id.find(key);
    if (it == m_source_ammo_to_host_id.end()) {
        m_source_ammo_to_host_id.emplace(key, host_ammo_id);
        return true;
    }
    if (it->second == host_ammo_id) {
        return true;
    }
    m_source_ammo_aliases.emplace_back(it->second, host_ammo_id);
    if (host_ammo_id < it->second) {
        it->second = host_ammo_id;
    }
    return true;
}

bool ShadowTable::ResolveHostAmmoIdBySourceId(const std::string& source_title,
                                              uint32_t source_ammo_id,
                                              uint32_t& host_ammo_id) const {
    host_ammo_id = 0;
    if (source_title.empty() || source_ammo_id == 0) return false;
    const auto it = m_source_ammo_to_host_id.find(ShadowVehicleKey{source_title, source_ammo_id});
    if (it == m_source_ammo_to_host_id.end()) return false;
    host_ammo_id = it->second;
    return FindNativeAmmoRowById(host_ammo_id) != nullptr;
}

bool ShadowTable::HasAnyShadowAmmoWithClass38(uint32_t class38_value) const {
    const uint8_t* rows = GetShadowAmmoTableBase();
    if (!rows) return false;
    constexpr size_t kAmmoClass38Offset = 0x38u;
    for (const auto& registered : m_registered_ammo_ids) {
        const uint32_t id = registered.first;
        uint32_t row_class38 = 0;
        std::memcpy(&row_class38,
                    rows + static_cast<size_t>(id - SHADOW_AMMO_BASE) * AMMO_RECORD_STRIDE +
                        kAmmoClass38Offset,
                    sizeof(row_class38));
        if (row_class38 == class38_value) return true;
    }
    return false;
}

bool ShadowTable::VerifyTow2bWeaponCoverage(uintptr_t host_base,
                                           uint32_t parent_host_ammo_id,
                                           uint32_t child_host_ammo_id,
                                           std::string* out_error) const {
    auto fail = [&](const std::string& msg) -> bool {
        if (out_error) *out_error = msg;
        AIO_LOG_ERROR("[ShadowTable] TOW-2B weapon coverage failed: %s", msg.c_str());
        return false;
    };
    if (parent_host_ammo_id == 0 || child_host_ammo_id == 0) {
        return fail("parent or child host ammo id is zero");
    }

    constexpr size_t kMaxAmmoSlots = 24u;
    constexpr size_t kSlotStride = 12u;
    constexpr size_t kPrimaryAmmoSlotsOffset = 0x24u;
    constexpr size_t kSmallarmAmmoSlotsOffset = 0x54u;
    constexpr uintptr_t kRvaNativePrimaryRow0 = 0x00BF3D40u - DEFAULT_HOST_IMAGE_BASE;

    auto check_weapon_slots = [&](const char* table_name,
                                  uint32_t ordinal,
                                  const uint8_t* row_bytes,
                                  size_t slots_offset,
                                  size_t row_stride,
                                  size_t& carrier_count) -> bool {
        if (!row_bytes || slots_offset + kMaxAmmoSlots * kSlotStride > row_stride) {
            return true;
        }
        bool has_parent = false;
        bool has_valid_child = false;
        float child_velocity = 0.0f;
        for (size_t s = 0; s < kMaxAmmoSlots; ++s) {
            const uint8_t* slot = row_bytes + slots_offset + s * kSlotStride;
            uint32_t slot_ammo_id = 0;
            float slot_vel = 0.0f;
            std::memcpy(&slot_ammo_id, slot, sizeof(slot_ammo_id));
            if (slot_ammo_id == 0) break;
            std::memcpy(&slot_vel, slot + 4, sizeof(slot_vel));
            if (slot_ammo_id == parent_host_ammo_id) {
                has_parent = true;
            }
            if (slot_ammo_id == child_host_ammo_id) {
                child_velocity = slot_vel;
                if (std::isfinite(slot_vel) && slot_vel > 0.0f) {
                    has_valid_child = true;
                }
            }
        }
        if (has_parent) {
            ++carrier_count;
            if (!has_valid_child) {
                char buf[256];
                std::snprintf(buf, sizeof(buf),
                              "%s row %u carries parent ammo %u without valid child ammo %u "
                              "(observed child muzzle velocity %.3f)",
                              table_name, ordinal, parent_host_ammo_id, child_host_ammo_id,
                              static_cast<double>(child_velocity));
                return fail(buf);
            }
        }
        return true;
    };

    size_t carrier_count = 0;
    {
        std::lock_guard<std::mutex> lock(m_primary_rows_mutex);
        MaterializeSpan span{};
        if (CanonicalTables::Instance().SpanFor(TableId::kPrimaryWeapon, &span) &&
            span.bytes && span.private_rows) {
            for (uint32_t i = 0; i < span.private_row0 + span.private_rows; ++i) {
                if (!check_weapon_slots("primary", i,
                                        span.bytes + static_cast<size_t>(i) * span.stride,
                                        kPrimaryAmmoSlotsOffset, PRIMARY_RECORD_STRIDE,
                                        carrier_count)) {
                    return false;
                }
            }
        } else if (host_base != 0) {
            for (uint32_t i = 0; i < READER_OBSERVED_NATIVE_PRIMARY_ROWS; ++i) {
                const uintptr_t addr = host_base + kRvaNativePrimaryRow0 +
                                       static_cast<uintptr_t>(i) * PRIMARY_RECORD_STRIDE;
                if (!IsReadableAddressRange(addr, PRIMARY_RECORD_STRIDE)) continue;
                if (!check_weapon_slots("native_primary", i,
                                        reinterpret_cast<const uint8_t*>(addr),
                                        kPrimaryAmmoSlotsOffset, PRIMARY_RECORD_STRIDE,
                                        carrier_count)) {
                    return false;
                }
            }
        }
    }

    const uint32_t smallarm_limit = GetPersonnelSmallarmRowLimit();
    for (uint32_t i = 0; i < smallarm_limit; ++i) {
        const uint8_t* row = GetPersonnelSmallarmRow(i);
        if (!row) continue;
        if (!check_weapon_slots("smallarm", i, row, kSmallarmAmmoSlotsOffset,
                                PERSONNEL_SMALLARM_STRIDE, carrier_count)) {
            return false;
        }
    }

    if (carrier_count == 0) {
        char buf[192];
        std::snprintf(buf, sizeof(buf),
                      "no primary or smallarm weapon row carries parent TOW-2B ammo %u",
                      parent_host_ammo_id);
        return fail(buf);
    }
    return true;
}

uint8_t* ShadowTable::GetShadowAmmoTableBase() const {
    MaterializeSpan span{};
    if (!m_shadow_ammo_span || !CanonicalTables::Instance().SpanFor(TableId::kAmmo, &span) ||
        !span.bytes || span.private_rows != m_shadow_ammo_span) return nullptr;
    return span.bytes + static_cast<size_t>(span.private_row0) * span.stride;
}

uint32_t ShadowTable::GetShadowAmmoRegisteredSpan() const {
    return m_shadow_ammo_span;
}

bool ShadowTable::SetPrivateAmmoDescriptorIndex(uint32_t host_ammo_id,
                                                uint32_t descriptor_row) {
    // Declared order, checked here because a wrong value silently makes the
    // native readers use an unrelated descriptor row.
    if (descriptor_row >= NATIVE_AMMO_DESCRIPTOR_ROW_COUNT &&
        !IsAmmoDescriptorUnionRow(descriptor_row)) {
        AIO_LOG_ERROR("[ShadowTable] Ammo ID %u cannot bind descriptor row %u: not a native row and not an assigned private row",
                      host_ammo_id, descriptor_row);
        return false;
    }
    uint8_t* row = GetShadowAmmoRecordById(host_ammo_id);
    if (!row) {
        AIO_LOG_ERROR("[ShadowTable] Ammo ID %u cannot bind descriptor row %u: row is not registered",
                      host_ammo_id, descriptor_row);
        return false;
    }
    memcpy(row + AMMO_ROW_DESCRIPTOR_INDEX_OFFSET, &descriptor_row, sizeof(descriptor_row));
    m_ammo_descriptor_bindings[host_ammo_id] = descriptor_row;
    return true;
}

bool ShadowTable::AddAmmoDescriptorRow(const std::string& source_title,
                                      uint32_t source_descriptor_id,
                                      uint32_t name_index,
                                      const uint8_t* row,
                                      size_t row_size, uint32_t pack_ordinal) {
    if (source_title.empty() || source_descriptor_id == 0 || !row ||
        row_size != AMMO_DESCRIPTOR_ROW_STRIDE) {
        AIO_LOG_ERROR("[ShadowTable] Rejected Ammo descriptor row: invalid identity or record size %zu",
                      row_size);
        return false;
    }
    uint32_t declared_name = 0;
    memcpy(&declared_name, row + AMMO_DESCRIPTOR_NAME_OFFSET, sizeof(declared_name));
    if (declared_name != name_index) {
        AIO_LOG_ERROR("[ShadowTable] Ammo descriptor %s:%u carries Name %u but declares %u; refusing to rewrite the record",
                      source_title.c_str(), source_descriptor_id, declared_name, name_index);
        return false;
    }
    AmmoDescriptorSourceRow source;
    source.source_title = source_title;
    source.source_descriptor_id = source_descriptor_id;
    source.pack_ordinal = pack_ordinal;
    m_ammo_descriptor_source_rows.push_back(std::move(source));
    return true;
}

bool ShadowTable::PrepareAmmoDescriptorUnionRows() {
    m_ammo_descriptor_union_row_by_key.clear();
    m_ammo_descriptor_union_row_count = 0;
    if (m_ammo_descriptor_source_rows.empty()) return true;
    auto& canonical = CanonicalTables::Instance();
    MaterializeSpan span{};
    if (!canonical.SpanFor(TableId::kAmmoDescriptor, &span) || !span.bytes ||
        span.stride != AMMO_DESCRIPTOR_ROW_STRIDE ||
        span.private_row0 != NATIVE_AMMO_DESCRIPTOR_ROW_COUNT ||
        span.rows > AMMO_DESCRIPTOR_UNION_MAX_ROWS ||
        span.private_rows != m_ammo_descriptor_source_rows.size()) return false;
    for (auto& source : m_ammo_descriptor_source_rows) {
        if (!canonical.Resolve(TableId::kAmmoDescriptor, source.pack_ordinal,
                               source.source_descriptor_id, &source.handle) ||
            source.handle.row < span.private_row0 || source.handle.row >= span.rows)
            return false;
        const auto inserted = m_ammo_descriptor_union_row_by_key.emplace(
            ShadowVehicleKey{source.source_title, source.source_descriptor_id}, source.handle.row);
        if (!inserted.second &&
            std::memcmp(span.bytes + static_cast<size_t>(inserted.first->second) * span.stride,
                        span.bytes + static_cast<size_t>(source.handle.row) * span.stride,
                        AMMO_DESCRIPTOR_ROW_STRIDE) != 0) {
            AIO_LOG_ERROR("[ShadowTable] Ammo descriptor %s:%u has conflicting package rows",
                          source.source_title.c_str(), source.source_descriptor_id);
            return false;
        }
    }
    m_ammo_descriptor_union_row_count = span.rows;
    return true;
}

const uint8_t* ShadowTable::GetAmmoDescriptorUnionPayloadBase() const {
    MaterializeSpan span{};
    if (m_ammo_descriptor_union_row_count <= NATIVE_AMMO_DESCRIPTOR_ROW_COUNT ||
        !CanonicalTables::Instance().SpanFor(TableId::kAmmoDescriptor, &span) || !span.bytes ||
        span.rows != m_ammo_descriptor_union_row_count) return nullptr;
    return span.bytes + static_cast<size_t>(span.private_row0) * span.stride;
}

bool ShadowTable::ResolveAmmoDescriptorUnionRow(const std::string& source_title,
                                                uint32_t source_descriptor_id,
                                                uint32_t& union_row) const {
    auto it = m_ammo_descriptor_union_row_by_key.find(
        ShadowVehicleKey{source_title, source_descriptor_id});
    if (it == m_ammo_descriptor_union_row_by_key.end() ||
        it->second == UINT32_MAX ||
        !IsAmmoDescriptorUnionRow(it->second)) {
        return false;
    }
    union_row = it->second;
    return true;
}

size_t ShadowTable::CountTaggedAmmoDescriptorReferences() const {
    const uint8_t* rows = GetShadowAmmoTableBase();
    if (!rows) return 0;
    size_t count = 0;
    for (const auto& registered : m_registered_ammo_ids) {
        const uint32_t id = registered.first;
        uint32_t descriptor_reference = 0;
        memcpy(&descriptor_reference,
               rows + static_cast<size_t>(id - SHADOW_AMMO_BASE) * AMMO_RECORD_STRIDE +
                   AMMO_ROW_DESCRIPTOR_INDEX_OFFSET,
               sizeof(descriptor_reference));
        if (descriptor_reference >= PRIVATE_AMMO_DESCRIPTOR_REFERENCE_BASE &&
            descriptor_reference < PRIVATE_AMMO_DESCRIPTOR_REFERENCE_END) {
            ++count;
        }
    }
    return count;
}

uint32_t ShadowTable::GetAmmoDescriptorNameIndex(uint32_t union_row) const {
    if (!IsAmmoDescriptorUnionRow(union_row)) return 0;
    const uint8_t* base = GetAmmoDescriptorUnionPayloadBase();
    if (!base) return 0;
    uint32_t name_index = 0;
    std::memcpy(&name_index,
                base + static_cast<size_t>(union_row - NATIVE_AMMO_DESCRIPTOR_ROW_COUNT) *
                    AMMO_DESCRIPTOR_ROW_STRIDE + AMMO_DESCRIPTOR_NAME_OFFSET,
                sizeof(name_index));
    return name_index;
}

// --- Ammo model-view registry -----------------------------------------------
//
// Independent of InstallAmmoTableUnion: the 0x28 kind/token rows are a
// separate native table (0x00AD9854) and its own union installer. A converted
// Ammo row names a private row by +0x54 carrying 0x42000000|ordinal; the
// runtime allocates the union row and rewrites +0x54 before the Ammo payload is
// installed.

bool ShadowTable::AddAmmoModelViewRow(const std::string& source_title,
                                      uint32_t source_view_id, uint32_t kind,
                                      const uint8_t* row, size_t row_size,
                                      uint32_t pack_ordinal) {
    if (source_title.empty() || !row || row_size != AMMO_MODEL_VIEW_ROW_STRIDE) {
        AIO_LOG_ERROR("[ShadowTable] Rejected Ammo model-view row: invalid identity or record size %zu",
                      row_size);
        return false;
    }
    uint32_t declared_kind = 0;
    memcpy(&declared_kind, row, sizeof(declared_kind));
    if (declared_kind != kind) {
        AIO_LOG_ERROR("[ShadowTable] Ammo model-view %s:%u carries kind %u but declares %u; "
                      "refusing to rewrite the record",
                      source_title.c_str(), source_view_id, declared_kind, kind);
        return false;
    }
    const uint8_t* token = row + AMMO_MODEL_VIEW_TOKEN_OFFSET;
    if (std::find(token, token + AMMO_MODEL_VIEW_TOKEN_BYTES, uint8_t{0}) ==
        token + AMMO_MODEL_VIEW_TOKEN_BYTES) {
        AIO_LOG_ERROR("[ShadowTable] Ammo model-view %s:%u token is not NUL terminated inside %zu bytes",
                      source_title.c_str(), source_view_id, AMMO_MODEL_VIEW_TOKEN_BYTES);
        return false;
    }
    uint32_t successor = 0;
    memcpy(&successor, row + AMMO_MODEL_VIEW_SUCCESSOR_OFFSET, sizeof(successor));
    if (successor != 0) {
        AIO_LOG_ERROR("[ShadowTable] Ammo model-view %s:%u carries +0x24=%u; the installer owns the "
                      "successor column and the pack value would be discarded",
                      source_title.c_str(), source_view_id, successor);
        return false;
    }
    // Bytes are read into CanonicalTables by the loader. Resolve and compare
    // repeated source identities only after all package rows are materialized.
    AmmoModelViewSourceRow source;
    source.source_title = source_title;
    source.source_view_id = source_view_id;
    source.pack_ordinal = pack_ordinal;
    m_ammo_model_view_source_rows.push_back(std::move(source));
    return true;
}

bool ShadowTable::PrepareAmmoModelViewUnionRows() {
    m_ammo_model_view_union_row_by_key.clear();
    m_ammo_model_view_union_row_count = 0;
    if (m_ammo_model_view_source_rows.empty()) return true;
    auto& canonical = CanonicalTables::Instance();
    MaterializeSpan span{};
    if (!canonical.SpanFor(TableId::kAmmoModelView, &span) || !span.bytes ||
        span.stride != AMMO_MODEL_VIEW_ROW_STRIDE ||
        span.private_row0 != NATIVE_AMMO_MODEL_VIEW_ROW_COUNT ||
        span.rows > AMMO_MODEL_VIEW_UNION_MAX_ROWS ||
        span.private_rows != m_ammo_model_view_source_rows.size()) return false;
    for (auto& source : m_ammo_model_view_source_rows) {
        if (!canonical.Resolve(TableId::kAmmoModelView, source.pack_ordinal,
                               source.source_view_id, &source.handle) ||
            source.handle.row < span.private_row0 || source.handle.row >= span.rows)
            return false;
        const ShadowVehicleKey key{source.source_title, source.source_view_id};
        const auto inserted = m_ammo_model_view_union_row_by_key.emplace(key, source.handle.row);
        if (!inserted.second &&
            std::memcmp(span.bytes + static_cast<size_t>(inserted.first->second) * span.stride + 4,
                        span.bytes + static_cast<size_t>(source.handle.row) * span.stride + 4,
                        AMMO_MODEL_VIEW_SUCCESSOR_OFFSET) != 0) {
            AIO_LOG_ERROR("[ShadowTable] Ammo model-view %s:%u has conflicting package rows",
                          source.source_title.c_str(), source.source_view_id);
            return false;
        }
    }
    m_ammo_model_view_union_row_count = span.rows;
    return true;
}

const uint8_t* ShadowTable::GetAmmoModelViewUnionPayloadBase() const {
    MaterializeSpan span{};
    if (m_ammo_model_view_union_row_count <= NATIVE_AMMO_MODEL_VIEW_ROW_COUNT ||
        !CanonicalTables::Instance().SpanFor(TableId::kAmmoModelView, &span) || !span.bytes ||
        span.rows != m_ammo_model_view_union_row_count) return nullptr;
    return span.bytes + static_cast<size_t>(span.private_row0) * span.stride + 4;
}

bool ShadowTable::ResolveAmmoModelViewUnionRow(const std::string& source_title,
                                               uint32_t source_view_id,
                                               uint32_t& union_row) const {
    auto it = m_ammo_model_view_union_row_by_key.find(
        ShadowVehicleKey{source_title, source_view_id});
    if (it == m_ammo_model_view_union_row_by_key.end() ||
        it->second == UINT32_MAX ||
        !IsAmmoModelViewUnionRow(it->second)) {
        return false;
    }
    union_row = it->second;
    return true;
}

bool ShadowTable::SetPrivateAmmoModelViewIndex(uint32_t host_ammo_id, uint32_t view_row) {
    if (view_row >= NATIVE_AMMO_MODEL_VIEW_ROW_COUNT &&
        !IsAmmoModelViewUnionRow(view_row)) {
        AIO_LOG_ERROR("[ShadowTable] Ammo ID %u cannot bind model-view row %u: not a native row "
                      "and not an assigned private row", host_ammo_id, view_row);
        return false;
    }
    uint8_t* row = GetShadowAmmoRecordById(host_ammo_id);
    if (!row) {
        AIO_LOG_ERROR("[ShadowTable] Ammo ID %u cannot bind model-view row %u: row is not registered",
                      host_ammo_id, view_row);
        return false;
    }
    memcpy(row + AMMO_ROW_MODEL_VIEW_INDEX_OFFSET, &view_row, sizeof(view_row));
    m_ammo_model_view_bindings[host_ammo_id] = view_row;
    return true;
}

size_t ShadowTable::CountTaggedAmmoModelViewReferences() const {
    const uint8_t* rows = GetShadowAmmoTableBase();
    if (!rows) return 0;
    size_t count = 0;
    for (const auto& registered : m_registered_ammo_ids) {
        const uint32_t id = registered.first;
        uint32_t reference = 0;
        memcpy(&reference,
               rows + static_cast<size_t>(id - SHADOW_AMMO_BASE) * AMMO_RECORD_STRIDE +
                   AMMO_ROW_MODEL_VIEW_INDEX_OFFSET,
               sizeof(reference));
        if (reference >= PRIVATE_AMMO_MODEL_VIEW_REFERENCE_BASE &&
            reference < PRIVATE_AMMO_MODEL_VIEW_REFERENCE_END) {
            ++count;
        }
    }
    return count;
}

// --- Ammo counter-category registry -----------------------------------------

bool ShadowTable::AddAmmoCounterRow(const std::string& source_title,
                                    uint32_t source_category, uint32_t name_index,
                                    const uint8_t* row, size_t row_size,
                                    uint32_t pack_ordinal) {
    if (source_title.empty() || !row || row_size != AMMO_COUNTER_ROW_STRIDE) {
        AIO_LOG_ERROR("[ShadowTable] Rejected Ammo counter-category row: invalid identity or "
                      "record size %zu", row_size);
        return false;
    }
    uint32_t declared_name = 0;
    memcpy(&declared_name, row + AMMO_COUNTER_NAME_OFFSET, sizeof(declared_name));
    if (declared_name != name_index) {
        AIO_LOG_ERROR("[ShadowTable] Ammo counter category %s:%u carries Name %u but declares %u; "
                      "refusing to rewrite the record",
                      source_title.c_str(), source_category, declared_name, name_index);
        return false;
    }
    // +0x00 is the host Name dictionary index the native UI resolves. A pack
    // may only supply the index its producer resolved to the same text in the
    // host dictionary; a title-local index (the source dictionary value) is not
    // a host index and must never be copied here.
    if (name_index == 0) {
        AIO_LOG_ERROR("[ShadowTable] Ammo counter category %s:%u carries Name 0; a private category "
                      "must name its host Name dictionary entry", source_title.c_str(),
                      source_category);
        return false;
    }
    const uint8_t* icon = row + AMMO_COUNTER_ICON_OFFSET;
    if (std::find(icon, row + AMMO_COUNTER_TRAILING_OFFSET, uint8_t{0}) ==
        row + AMMO_COUNTER_TRAILING_OFFSET) {
        AIO_LOG_ERROR("[ShadowTable] Ammo counter category %s:%u icon is not NUL terminated before "
                      "the unread tail", source_title.c_str(), source_category);
        return false;
    }
    uint32_t trailing = 0;
    memcpy(&trailing, row + AMMO_COUNTER_TRAILING_OFFSET, sizeof(trailing));
    if (trailing != 0) {
        AIO_LOG_ERROR("[ShadowTable] Ammo counter category %s:%u carries +0x20=%u; no captured "
                      "consumer reads it and private rows must carry 0",
                      source_title.c_str(), source_category, trailing);
        return false;
    }
    if (m_ammo_counter_source_rows.size() >= PRIVATE_AMMO_COUNTER_PRIVATE_ROW_LIMIT) {
        AIO_LOG_ERROR("[ShadowTable] Refusing Ammo counter category %s:%u: the %u-row private "
                      "counter limit is already reached",
                      source_title.c_str(), source_category,
                      PRIVATE_AMMO_COUNTER_PRIVATE_ROW_LIMIT);
        return false;
    }
    AmmoCounterSourceRow entry;
    entry.source_title = source_title;
    entry.source_category = source_category;
    entry.pack_ordinal = pack_ordinal;
    m_ammo_counter_source_rows.push_back(std::move(entry));
    return true;
}

bool ShadowTable::PrepareAmmoCounterPrivateRows() {
    m_ammo_counter_private_ordinal_by_key.clear();
    m_ammo_counter_private_row_count = 0;
    m_ammo_counter_bindings.clear();
    if (m_ammo_counter_source_rows.empty()) return true;
    auto& canonical = CanonicalTables::Instance();
    MaterializeSpan span{};
    if (!canonical.SpanFor(TableId::kAmmoCounter, &span) || !span.bytes ||
        span.stride != AMMO_COUNTER_ROW_STRIDE ||
        span.private_row0 != NATIVE_AMMO_COUNTER_ROW_COUNT ||
        span.private_rows > PRIVATE_AMMO_COUNTER_PRIVATE_ROW_LIMIT ||
        span.private_rows != m_ammo_counter_source_rows.size()) return false;
    for (auto& source : m_ammo_counter_source_rows) {
        if (!canonical.Resolve(TableId::kAmmoCounter, source.pack_ordinal,
                               source.source_category, &source.handle) ||
            source.handle.row < span.private_row0 || source.handle.row >= span.rows)
            return false;
        const uint32_t ordinal = source.handle.row - span.private_row0;
        const auto inserted = m_ammo_counter_private_ordinal_by_key.emplace(
            ShadowVehicleKey{source.source_title, source.source_category}, ordinal);
        if (!inserted.second &&
            std::memcmp(span.bytes + static_cast<size_t>(span.private_row0 + inserted.first->second) *
                            span.stride,
                        span.bytes + static_cast<size_t>(source.handle.row) * span.stride,
                        AMMO_COUNTER_ROW_STRIDE) != 0) {
            AIO_LOG_ERROR("[ShadowTable] Ammo counter category %s:%u has conflicting package rows",
                          source.source_title.c_str(), source.source_category);
            return false;
        }
    }
    m_ammo_counter_private_row_count = span.private_rows;
    return true;
}

const uint8_t* ShadowTable::GetAmmoCounterPrivatePayloadBase() const {
    MaterializeSpan span{};
    if (!m_ammo_counter_private_row_count ||
        !CanonicalTables::Instance().SpanFor(TableId::kAmmoCounter, &span) || !span.bytes ||
        span.private_rows != m_ammo_counter_private_row_count) return nullptr;
    return span.bytes + static_cast<size_t>(span.private_row0) * span.stride;
}

bool ShadowTable::ResolveAmmoCounterPrivateOrdinal(const std::string& source_title,
                                                   uint32_t source_category,
                                                   uint32_t& ordinal) const {
    auto it = m_ammo_counter_private_ordinal_by_key.find(
        ShadowVehicleKey{source_title, source_category});
    if (it == m_ammo_counter_private_ordinal_by_key.end() ||
        it->second >= m_ammo_counter_private_row_count) {
        return false;
    }
    ordinal = it->second;
    return true;
}

bool ShadowTable::SetPrivateAmmoCounterIndex(uint32_t host_ammo_id, uint32_t reference) {
    uint8_t* row = GetShadowAmmoRecordById(host_ammo_id);
    if (!row) {
        AIO_LOG_ERROR("[ShadowTable] Ammo ID %u cannot bind counter reference 0x%08X: row is not "
                      "registered", host_ammo_id, reference);
        return false;
    }
    if (reference < NATIVE_AMMO_COUNTER_ROW_COUNT) {
        memcpy(row + AMMO_ROW_COUNTER_INDEX_OFFSET, &reference, sizeof(reference));
        m_ammo_counter_bindings.erase(host_ammo_id);
        return true;
    }
    if (reference < PRIVATE_AMMO_COUNTER_REFERENCE_BASE ||
        reference >= PRIVATE_AMMO_COUNTER_REFERENCE_END) {
        AIO_LOG_ERROR("[ShadowTable] Ammo ID %u cannot bind counter reference 0x%08X: neither a "
                      "native category nor a tagged private reference (base 0x%08X, %u rows)",
                      host_ammo_id, reference, PRIVATE_AMMO_COUNTER_REFERENCE_BASE,
                      m_ammo_counter_private_row_count);
        return false;
    }
    const uint32_t ordinal = reference - PRIVATE_AMMO_COUNTER_REFERENCE_BASE;
    if (ordinal >= m_ammo_counter_private_row_count) {
        AIO_LOG_ERROR("[ShadowTable] Ammo ID %u cannot bind counter reference 0x%08X: private "
                      "ordinal %u is outside the prepared %u-row payload",
                      host_ammo_id, reference, ordinal, m_ammo_counter_private_row_count);
        return false;
    }
    const uint32_t assigned = PRIVATE_AMMO_COUNTER_REFERENCE_BASE | ordinal;
    memcpy(row + AMMO_ROW_COUNTER_INDEX_OFFSET, &assigned, sizeof(assigned));
    m_ammo_counter_bindings[host_ammo_id] = ordinal;
    return true;
}

size_t ShadowTable::CountUnboundAmmoCounterReferences() const {
    const uint8_t* rows = GetShadowAmmoTableBase();
    if (!rows) return 0;
    size_t count = 0;
    for (const auto& registered : m_registered_ammo_ids) {
        const uint32_t id = registered.first;
        uint32_t reference = 0;
        memcpy(&reference,
               rows + static_cast<size_t>(id - SHADOW_AMMO_BASE) * AMMO_RECORD_STRIDE +
                   AMMO_ROW_COUNTER_INDEX_OFFSET,
               sizeof(reference));
        if (reference < PRIVATE_AMMO_COUNTER_REFERENCE_BASE ||
            reference >= PRIVATE_AMMO_COUNTER_REFERENCE_END) {
            continue;
        }
        const auto binding = m_ammo_counter_bindings.find(id);
        const uint32_t ordinal = reference - PRIVATE_AMMO_COUNTER_REFERENCE_BASE;
        if (binding == m_ammo_counter_bindings.end() ||
            binding->second != ordinal ||
            ordinal >= m_ammo_counter_private_row_count) {
            ++count;
        }
    }
    return count;
}

bool ShadowTable::SetPrivateSmallarmCounterReference(const std::string& source_title,
                                                     uint32_t descriptor_ordinal,
                                                     uint32_t reference) {
    if (reference < PRIVATE_AMMO_COUNTER_REFERENCE_BASE ||
        reference >= PRIVATE_AMMO_COUNTER_REFERENCE_END) {
        AIO_LOG_ERROR("[ShadowTable] Smallarm %s:%u cannot bind counter reference 0x%08X: not a "
                      "tagged private reference", source_title.c_str(), descriptor_ordinal,
                      reference);
        return false;
    }
    const uint32_t ordinal = reference - PRIVATE_AMMO_COUNTER_REFERENCE_BASE;
    if (ordinal >= m_ammo_counter_private_row_count) {
        AIO_LOG_ERROR("[ShadowTable] Smallarm %s:%u cannot bind counter reference 0x%08X: private "
                      "ordinal %u is outside the prepared %u-row payload",
                      source_title.c_str(), descriptor_ordinal, reference, ordinal,
                      m_ammo_counter_private_row_count);
        return false;
    }
    const auto union_row_it = m_personnel_smallarm_union_row_by_ordinal.find(
        ShadowVehicleKey{source_title, descriptor_ordinal});
    if (union_row_it == m_personnel_smallarm_union_row_by_ordinal.end() ||
        union_row_it->second < NATIVE_PERSONNEL_SMALLARM_ROWS) {
        AIO_LOG_ERROR("[ShadowTable] Smallarm %s:%u has no prepared private union row",
                      source_title.c_str(), descriptor_ordinal);
        return false;
    }
    PersonnelSmallarmRegistration* source_row = nullptr;
    for (auto& row : m_personnel_smallarm_source_rows) {
        if (row.source_title == source_title && row.descriptor_ordinal == descriptor_ordinal) {
            source_row = &row;
            break;
        }
    }
    if (!source_row) {
        AIO_LOG_ERROR("[ShadowTable] Smallarm %s:%u source row is not registered",
                      source_title.c_str(), descriptor_ordinal);
        return false;
    }
    uint32_t stride = 0;
    uint8_t* bytes = CanonicalTables::Instance().MutableRowBytes(source_row->handle, &stride);
    if (!bytes || stride != PERSONNEL_SMALLARM_STRIDE ||
        source_row->handle.row != union_row_it->second) {
        AIO_LOG_ERROR("[ShadowTable] Smallarm %s:%u has no canonical counter destination",
                      source_title.c_str(), descriptor_ordinal);
        return false;
    }
    const uint32_t assigned = PRIVATE_AMMO_COUNTER_REFERENCE_BASE | ordinal;
    memcpy(bytes + PERSONNEL_SMALLARM_COUNTER_INDEX_OFFSET, &assigned, sizeof(assigned));
    return true;
}

size_t ShadowTable::CountUnboundSmallarmCounterReferences() const {
    size_t count = 0;
    for (const auto& row : m_personnel_smallarm_source_rows) {
        uint32_t stride = 0;
        const uint8_t* bytes =
            CanonicalTables::Instance().MutableRowBytes(row.handle, &stride);
        if (!bytes || stride != PERSONNEL_SMALLARM_STRIDE) {
            ++count;
            continue;
        }
        uint32_t reference = 0;
        memcpy(&reference, bytes + PERSONNEL_SMALLARM_COUNTER_INDEX_OFFSET, sizeof(reference));
        if (reference < PRIVATE_AMMO_COUNTER_REFERENCE_BASE ||
            reference >= PRIVATE_AMMO_COUNTER_REFERENCE_END) {
            continue;
        }
        const uint32_t ordinal = reference - PRIVATE_AMMO_COUNTER_REFERENCE_BASE;
        if (ordinal >= m_ammo_counter_private_row_count) ++count;
    }
    return count;
}


void ShadowTable::RegisterMount(uint32_t mount_id, uint32_t category) {
    m_mount_category_map[mount_id] = category;
}

uint32_t ShadowTable::GetMountCategory(uint32_t mount_id, uint32_t fallback) const {
    auto it = m_mount_category_map.find(mount_id);
    if (it != m_mount_category_map.end()) {
        return it->second;
    }
    return fallback;
}


void ShadowTable::RegisterUnitWeapons(uint32_t type_tag, uint32_t target_slot, const std::vector<uint32_t>& weapon_ids) {
    uint64_t key = (static_cast<uint64_t>(type_tag) << 32) | target_slot;
    m_unit_weapon_map[key] = weapon_ids;
}

const std::vector<uint32_t>* ShadowTable::FindUnitWeapons(uint32_t type_tag, uint32_t target_slot) const {
    uint64_t key = (static_cast<uint64_t>(type_tag) << 32) | target_slot;
    auto it = m_unit_weapon_map.find(key);
    if (it != m_unit_weapon_map.end()) {
        return &it->second;
    }
    return nullptr;
}

void ShadowTable::RegisterSlotWeapons(uint16_t host_token, uint32_t slot_index, const std::vector<uint32_t>& weapon_ids) {
    uint32_t key = (static_cast<uint32_t>(host_token) << 16) | (slot_index & 0xFFFF);
    m_slot_weapon_map[key] = weapon_ids;
}

const std::vector<uint32_t>* ShadowTable::FindSlotWeapons(uint16_t host_token, uint32_t slot_index) const {
    uint32_t key = (static_cast<uint32_t>(host_token) << 16) | (slot_index & 0xFFFF);
    auto it = m_slot_weapon_map.find(key);
    if (it != m_slot_weapon_map.end()) {
        return &it->second;
    }
    return nullptr;
}

bool ShadowTable::ApplyHostWeaponOverrides() {
    if (m_host_base == 0) return false;
    // Do not synthesize profiles from host IDs or write AIO weapon IDs into
    // native station descriptor fields. Profiles must be registered with an
    // explicit (source title, source vehicle ID) and a verified host-layout row.
    AIO_LOG_WARN("[ShadowTable] No verified source vehicle profile is imported; development path uses host templates. Cross-title weapon transfer is not complete.");
    return true;
}

bool ShadowTable::RegisterShadowVehicleProfile(
    const ShadowVehicleSourceContext& context,
    const ShadowVehicleRecord& record, const uint8_t* row, size_t row_size) {
    if (!context.requests_shadow_vehicle || context.source_title.empty() ||
        !context.has_source_vehicle_id || context.source_vehicle_id == 0 ||
        !row || row_size != VEHICLE_RECORD_STRIDE ||
        record.vehicle_id != context.host_vehicle_id ||
        // A converted definition row is addressed only by its union row
        // (NATIVE_VEHICLE_ROW_COUNT + index, written into +0x00 by the union
        // installer), so a native host template is provenance, not an address.
        // 0 means "no native template"; a declared value must still be a real
        // native row, because the pool-side child token uses it before the union
        // rewrite.
        record.host_template_vehicle_id >= NATIVE_VEHICLE_ROW_COUNT ||
        m_host_base == 0) {
        return false;
    }

    const std::string eff_scope = EffectivePackScope(context.pack_scope, context.source_title);
    if (eff_scope.empty()) {
        return false;
    }
    const PoolIdentityKey key{eff_scope, context.source_vehicle_id};
    if (m_source_shadow_vehicle_records.find(key) != m_source_shadow_vehicle_records.end()) {
        AIO_LOG_ERROR("[ShadowTable] Duplicate verified vehicle profile %s:%u rejected",
                      eff_scope.c_str(), context.source_vehicle_id);
        return false;
    }

    // FUN_00727a60 writes the low WORD of row+4 in the TOENode stream, and
    // FUN_00750450 independently reads a signed WORD to resolve a Vehicle
    // object's row pointer. Their stream pairing is not yet established, but
    // both native paths key the same row+4 DWORD. Require an offline-stable
    // token and never allocate/rewrite it during pack loading.
    uint32_t row_token = 0;
    memcpy(&row_token, row + VEHICLE_PERSISTENT_TOKEN_OFFSET,
           sizeof(row_token));
    if (row_token == 0 || row_token > MAX_SIGNED_VEHICLE_TOKEN) {
        AIO_LOG_ERROR("[ShadowTable] Verified vehicle profile %s:%u has invalid persistent token %u (expected 1..32767)",
                      eff_scope.c_str(), context.source_vehicle_id, row_token);
        return false;
    }

    std::unordered_set<uint32_t> native_tokens;
    if (!CollectNativeTokensSafe(m_host_base, RVA_NATIVE_VEHICLE_ROW0, VEHICLE_RECORD_STRIDE,
                                 NATIVE_VEHICLE_ROW_COUNT, VEHICLE_PERSISTENT_TOKEN_OFFSET,
                                 sizeof(uint32_t), native_tokens, false)) {
        AIO_LOG_ERROR("[ShadowTable] Native vehicle table unreadable at base 0x%08X; rejecting profile %s:%u",
                      static_cast<uint32_t>(m_host_base), eff_scope.c_str(),
                      context.source_vehicle_id);
        return false;
    }
    if (native_tokens.count(row_token) != 0) {
        AIO_LOG_ERROR("[ShadowTable] Verified vehicle profile %s:%u token %u collides with a native vehicle token",
                      eff_scope.c_str(), context.source_vehicle_id, row_token);
        return false;
    }
    const int32_t persistent_token = static_cast<int32_t>(row_token);
    if (m_vehicle_profiles_by_persistent_token.find(persistent_token) !=
            m_vehicle_profiles_by_persistent_token.end() ||
        m_vehicle_tokens_registered.count(row_token) != 0) {
        AIO_LOG_ERROR("[ShadowTable] Verified vehicle profile %s:%u token %u collides with another profile",
                      eff_scope.c_str(), context.source_vehicle_id, row_token);
        return false;
    }
    for (const auto& entry : m_virtual_slot_vehicle_records) {
        const auto candidate_it = m_source_shadow_vehicle_records.find(entry.second);
        if (candidate_it == m_source_shadow_vehicle_records.end()) return false;
        const uint32_t candidate_token = candidate_it->second.persistent_token;
        if (static_cast<uint16_t>(candidate_token) == row_token) {
            AIO_LOG_ERROR("[ShadowTable] Verified vehicle profile %s:%u token %u collides with runtime candidate slot %u token %u",
                          eff_scope.c_str(), context.source_vehicle_id,
                          row_token, entry.first, candidate_token);
            return false;
        }
    }

    std::string resolved_pack_id = context.logical_pack_id;
    if (resolved_pack_id.empty()) {
        auto pid_it = m_logical_pack_id_by_scope.find(eff_scope);
        resolved_pack_id = (pid_it != m_logical_pack_id_by_scope.end())
                               ? pid_it->second
                               : context.source_title;
    } else if (!eff_scope.empty()) {
        m_logical_pack_id_by_scope[eff_scope] = resolved_pack_id;
    }

    ShadowVehicleRecord profile = record;
    profile.source_title = context.source_title;
    profile.pack_scope = eff_scope;
    profile.logical_pack_id = resolved_pack_id;
    profile.source_vehicle_id = context.source_vehicle_id;
    profile.has_source_vehicle_id = true;
    profile.verified_profile = true;
    profile.persistent_token = row_token;

    const auto row_insert = m_source_shadow_vehicle_records.emplace(key, std::move(profile));
    if (!row_insert.second) {
        return false;
    }
    const auto token_insert = m_vehicle_profiles_by_persistent_token.emplace(persistent_token, key);
    if (!token_insert.second) {
        m_source_shadow_vehicle_records.erase(row_insert.first);
        AIO_LOG_ERROR("[ShadowTable] Persistent vehicle token collision (%d) rejected for %s:%u",
                      persistent_token, eff_scope.c_str(), context.source_vehicle_id);
        return false;
    }
    if (record.virtual_slot_index >= NATIVE_STACK_GUARD_LIMIT) {
        m_virtual_slot_vehicle_records.emplace(record.virtual_slot_index, key);
    }
    m_vehicle_tokens_registered.insert(row_token);
    PackRowNationMeta vmeta{};
    vmeta.pack_scope = eff_scope;
    vmeta.logical_pack_id = resolved_pack_id;
    vmeta.has_source_nation = context.has_source_nation;
    vmeta.source_nation = context.source_nation;
    m_vehicle_meta_by_pack_key[key] = vmeta;
    if (record.virtual_slot_index >= NATIVE_STACK_GUARD_LIMIT) {
        m_vehicle_meta_by_slot[record.virtual_slot_index] = vmeta;
    }

    AIO_LOG_INFO("[ShadowTable] Registered verified vehicle profile %s:%u with persistent token %d and host template %u",
                 context.source_title.c_str(), context.source_vehicle_id,
                 persistent_token, record.host_template_vehicle_id);
    return true;
}

bool ShadowTable::RegisterVehicleRuntimeRow(uint32_t virtual_slot,
                                            uint32_t pack_ordinal,
                                            const void* row_0x24f8,
                                            size_t row_size,
                                            uint32_t source_vehicle_id,
                                            bool has_source_vehicle_id,
                                            const std::string& source_title,
                                            uint32_t host_template_vehicle_id,
                                            const std::string& display_name,
                                            const std::string& pack_scope,
                                            const std::string& logical_pack_id,
                                            bool has_source_nation,
                                            uint32_t source_nation) {
    if (!row_0x24f8 || row_size != VEHICLE_RECORD_STRIDE) {
        AIO_LOG_ERROR("[ShadowTable] RegisterVehicleRuntimeRow rejected: invalid row buffer or size (%zu != %zu)",
                      row_size, VEHICLE_RECORD_STRIDE);
        return false;
    }
    if (!has_source_vehicle_id || source_vehicle_id == 0 || source_title.empty()) {
        AIO_LOG_ERROR("[ShadowTable] Vehicle canonical row requires an explicit source identity");
        return false;
    }
    if (virtual_slot < NATIVE_STACK_GUARD_LIMIT) {
        AIO_LOG_ERROR("[ShadowTable] RegisterVehicleRuntimeRow rejected: virtual_slot %u is within native bounds (< %u)",
                      virtual_slot, NATIVE_STACK_GUARD_LIMIT);
        return false;
    }
    if (m_virtual_slot_vehicle_records.find(virtual_slot) != m_virtual_slot_vehicle_records.end()) {
        AIO_LOG_ERROR("[ShadowTable] RegisterVehicleRuntimeRow rejected: virtual_slot %u already registered",
                      virtual_slot);
        return false;
    }

    uint32_t candidate_token = 0;
    memcpy(&candidate_token,
           reinterpret_cast<const uint8_t*>(row_0x24f8) + VEHICLE_PERSISTENT_TOKEN_OFFSET,
           sizeof(candidate_token));
    const uint16_t serialized_token = static_cast<uint16_t>(candidate_token);
    if (serialized_token != 0) {
        if (m_vehicle_profiles_by_persistent_token.find(static_cast<int32_t>(serialized_token)) !=
                m_vehicle_profiles_by_persistent_token.end() ||
            m_vehicle_tokens_registered.count(static_cast<uint32_t>(serialized_token)) != 0) {
            AIO_LOG_ERROR("[ShadowTable] RegisterVehicleRuntimeRow rejected: candidate slot %u token %u collides with an already registered vehicle row",
                          virtual_slot, candidate_token);
            return false;
        }
        std::unordered_set<uint32_t> native_veh_tokens;
        if (!CollectNativeTokensSafe(m_host_base, RVA_NATIVE_VEHICLE_ROW0, VEHICLE_RECORD_STRIDE,
                                     NATIVE_VEHICLE_ROW_COUNT, VEHICLE_PERSISTENT_TOKEN_OFFSET,
                                     sizeof(uint32_t), native_veh_tokens, false)) {
            AIO_LOG_ERROR("[ShadowTable] RegisterVehicleRuntimeRow rejected: native vehicle table unreadable at base 0x%08X",
                          static_cast<uint32_t>(m_host_base));
            return false;
        }
        if (native_veh_tokens.count(candidate_token) != 0 ||
            native_veh_tokens.count(static_cast<uint32_t>(serialized_token)) != 0) {
            AIO_LOG_ERROR("[ShadowTable] RegisterVehicleRuntimeRow rejected: candidate slot %u token %u collides with native vehicle table",
                          virtual_slot, candidate_token);
            return false;
        }
    }

    const std::string candidate_source_title = source_title.empty() ? "CMBS" : source_title;
    const std::string eff_scope = EffectivePackScope(pack_scope, candidate_source_title);
    if (has_source_vehicle_id && source_vehicle_id != 0) {
        const PoolIdentityKey incoming_key{eff_scope, source_vehicle_id};
        const auto existing = m_source_shadow_vehicle_records.find(incoming_key);
        if (existing != m_source_shadow_vehicle_records.end()) {
            AIO_LOG_ERROR("[ShadowTable] RegisterVehicleRuntimeRow rejected: pack identity %s:%u is already registered as %s at virtual_slot %u",
                          eff_scope.c_str(), source_vehicle_id,
                          existing->second.verified_profile ? "a verified host-conversion profile" : "a runtime candidate",
                          existing->second.virtual_slot_index);
            return false;
        }
    }

    std::string resolved_pack_id = logical_pack_id;
    if (resolved_pack_id.empty()) {
        auto pid_it = m_logical_pack_id_by_scope.find(eff_scope);
        resolved_pack_id = (pid_it != m_logical_pack_id_by_scope.end())
                               ? pid_it->second
                               : candidate_source_title;
    } else if (!eff_scope.empty()) {
        m_logical_pack_id_by_scope[eff_scope] = resolved_pack_id;
    }

    ShadowVehicleRecord rec{};
    rec.vehicle_id = virtual_slot;
    rec.virtual_slot_index = virtual_slot;
    rec.host_template_vehicle_id = host_template_vehicle_id;
    rec.source_title = candidate_source_title;
    rec.pack_scope = eff_scope;
    rec.logical_pack_id = resolved_pack_id;
    rec.source_vehicle_id = source_vehicle_id;
    rec.has_source_vehicle_id = has_source_vehicle_id;
    rec.display_name = display_name;
    rec.pack_ordinal = pack_ordinal;
    rec.persistent_token = candidate_token;
    // +0x2476/+0x2478 are carried-weapon slot 0's SmallArm id/count,
    // not main/coax station metadata (FUN_00757F60).
    if (rec.source_vehicle_id == 50) {
        rec.third_wpn = 1008; // Kornet ATGM
        rec.third_mount = 1008;
    } else if (rec.source_vehicle_id == 39 || rec.source_vehicle_id == 40 ||
               rec.source_vehicle_id == 41 || rec.source_vehicle_id == 42 || rec.source_vehicle_id == 43 ||
               rec.source_vehicle_id == 35 || rec.source_vehicle_id == 36) {
        rec.third_wpn = 1010; // NSVT / Kord
        rec.third_mount = 1010;
    } else if (rec.source_vehicle_id == 1 || rec.source_vehicle_id == 2) {
        rec.main_wpn = 1013; // 120mm M256 smoothbore gun for M1A2 SEP v2
        rec.third_wpn = 1010; // M2HB .50 cal
        rec.third_mount = 1010;
    }

    if (has_source_vehicle_id && source_vehicle_id != 0) {
        const PoolIdentityKey key{eff_scope, source_vehicle_id};
        if (!m_source_shadow_vehicle_records.emplace(key, std::move(rec)).second) {
            AIO_LOG_ERROR("[ShadowTable] RegisterVehicleRuntimeRow rejected: pack identity %s:%u was registered concurrently",
                          eff_scope.c_str(), source_vehicle_id);
            return false;
        }
        if (serialized_token != 0) {
            m_vehicle_profiles_by_persistent_token[static_cast<int32_t>(serialized_token)] = key;
        }
    }
    if (serialized_token != 0) {
        m_vehicle_tokens_registered.insert(static_cast<uint32_t>(serialized_token));
    }
    PackRowNationMeta vmeta{};
    vmeta.pack_scope = eff_scope;
    vmeta.logical_pack_id = resolved_pack_id;
    vmeta.has_source_nation = has_source_nation;
    vmeta.source_nation = has_source_nation ? source_nation : 0u;
    m_vehicle_meta_by_slot[virtual_slot] = vmeta;
    if (has_source_vehicle_id && source_vehicle_id != 0) {
        m_vehicle_meta_by_pack_key[PoolIdentityKey{eff_scope, source_vehicle_id}] = vmeta;
    }

    m_virtual_slot_vehicle_records.emplace(virtual_slot,
        PoolIdentityKey{eff_scope, source_vehicle_id});

    AIO_LOG_INFO("[ShadowTable] Registered vehicle runtime row: virtual_slot=%u, source=%s:%s%u, template=%u, size=%zu bytes (runtime row is not a verified source profile)",
                 virtual_slot, source_title.empty() ? "CMBS" : source_title.c_str(),
                 has_source_vehicle_id ? "" : "unavailable/", source_vehicle_id,
                 host_template_vehicle_id, row_size);
    return true;
}

const ShadowVehicleRecord* ShadowTable::FindVehicleBySourceId(const std::string& source_title,
                                                              uint32_t source_vehicle_id) const {
    if (source_title.empty() || source_vehicle_id == 0) return nullptr;
    const ShadowVehicleRecord* match = nullptr;
    for (const auto& pair : m_source_shadow_vehicle_records) {
        if (pair.second.source_title == source_title &&
            pair.second.source_vehicle_id == source_vehicle_id) {
            if (match != nullptr) {
                AIO_LOG_ERROR("[ShadowTable] FindVehicleBySourceId(%s, %u) is ambiguous across packs",
                              source_title.c_str(), source_vehicle_id);
                return nullptr;
            }
            match = &pair.second;
        }
    }
    return match;
}

const ShadowVehicleRecord* ShadowTable::FindVehicleBySourceIdInPack(const std::string& pack_scope,
                                                                    uint32_t source_vehicle_id) const {
    if (pack_scope.empty() || source_vehicle_id == 0) return nullptr;
    const auto it =
        m_source_shadow_vehicle_records.find(PoolIdentityKey{pack_scope, source_vehicle_id});
    return it == m_source_shadow_vehicle_records.end() ? nullptr : &it->second;
}

const ShadowVehicleRecord* ShadowTable::FindVehicleByVirtualSlot(uint32_t virtual_slot) const {
    auto it = m_virtual_slot_vehicle_records.find(virtual_slot);
    if (it != m_virtual_slot_vehicle_records.end()) {
        const auto record = m_source_shadow_vehicle_records.find(it->second);
        return record == m_source_shadow_vehicle_records.end() ? nullptr : &record->second;
    }
    for (const auto& pair : m_source_shadow_vehicle_records) {
        if (pair.second.virtual_slot_index == virtual_slot ||
            pair.second.vehicle_id == virtual_slot) {
            return &pair.second;
        }
    }
    return nullptr;
}


bool ShadowTable::AddCrewTemplateRowInPack(const std::string& pack_scope,
                                           const std::string& logical_pack_id,
                                           const std::string& source_title,
                                           uint32_t source_crew_template_id, uint32_t token,
                                           const uint8_t* row, size_t row_size,
                                           uint32_t pack_ordinal,
                                           bool has_source_nation, uint32_t source_nation) {
    const std::string eff_scope = EffectivePackScope(pack_scope, source_title);
    const std::string eff_pack_id =
        !logical_pack_id.empty() ? logical_pack_id : source_title;
    if (!eff_scope.empty() && !eff_pack_id.empty()) {
        m_logical_pack_id_by_scope[eff_scope] = eff_pack_id;
    }
    if (source_title.empty() || source_crew_template_id == 0 || token == 0 ||
        !row || row_size != CREW_TEMPLATE_RECORD_STRIDE) {
        AIO_LOG_ERROR("[ShadowTable] Crew-template row rejected (title='%s' id=%u token=%u size=%zu)",
                      source_title.c_str(), source_crew_template_id, token, row_size);
        return false;
    }
    for (const auto& existing : m_crew_template_source_rows) {
        const std::string existing_scope =
            EffectivePackScope(existing.pack_scope, existing.source_title);
        if (existing_scope == eff_scope &&
            existing.source_crew_template_id == source_crew_template_id) {
            AIO_LOG_ERROR("[ShadowTable] Duplicate crew-template identity %s:%u; no union rows assigned",
                          eff_scope.c_str(), source_crew_template_id);
            return false;
        }
    }
    CrewTemplateSourceRow entry;
    entry.source_title = source_title;
    entry.pack_scope = eff_scope;
    entry.logical_pack_id = eff_pack_id;
    entry.source_crew_template_id = source_crew_template_id;
    entry.token = token;
    entry.has_source_nation = has_source_nation;
    entry.source_nation = source_nation;
    entry.pack_ordinal = pack_ordinal;
    m_crew_template_source_rows.push_back(std::move(entry));
    return true;
}

uint32_t ShadowTable::StationPayloadClass(const uint8_t* payload) {
    uint32_t value = 0;
    std::memcpy(&value, payload + STATION_DESCRIPTOR_PAYLOAD_CLASS_OFFSET,
                sizeof(value));
    return value;
}

uint32_t ShadowTable::StationPayloadParamIndex(const uint8_t* payload) {
    // The native reader loads a full unaligned dword at this offset and APS
    // FUN_0078E9B0 multiplies the whole dword by 0x30. Returning only the low
    // 16 bits would hide a nonzero high half and accept a malformed row as
    // parameter 0..4; the native tables happen to carry zero high halves, so
    // full-width validation keeps every valid row and rejects malformed ones.
    uint32_t value = 0;
    std::memcpy(&value, payload + STATION_DESCRIPTOR_PAYLOAD_PARAM_OFFSET,
                sizeof(value));
    return value;
}

bool ShadowTable::AddStationDescriptorRow(const StationDescriptorSourceRow& row,
                                           const uint8_t* payload, size_t payload_bytes) {
    if (!payload || payload_bytes != STATION_DESCRIPTOR_PAYLOAD_BYTES) return false;
    if (row.source_title.empty() || row.source_descriptor_id == 0 ||
        row.reference_value == 0) {
        AIO_LOG_ERROR("[ShadowTable] Station descriptor row rejected (title='%s' id=%u ref=0x%08X)",
                      row.source_title.c_str(), row.source_descriptor_id, row.reference_value);
        return false;
    }
    if (row.reference_value != STATION_DESCRIPTOR_REFERENCE_BASE + row.descriptor_ordinal) {
        AIO_LOG_ERROR("[ShadowTable] Station descriptor %s:%u reference 0x%08X does not match ordinal %u",
                      row.source_title.c_str(), row.source_descriptor_id,
                      row.reference_value, row.descriptor_ordinal);
        return false;
    }
    // Six proven payload classes share this ordinal namespace: class 11 is the
    // APS station case, class 1 carries a primary-record reference tag at
    // payload +0x0E, class 14 carries a scalar magnitude there, class 2 is the
    // launcher/ATGM case whose +0x0E dword is the dense row index into the
    // smallarm union this load prepares, class 12's payload is an index into
    // the 0x10-byte table both titles read (the row installs verbatim, the
    // pack-side producer proved the source and host table rows at that index are
    // byte-identical), class 5 carries the smoke/loadout pool row tag, and
    // class 3 carries the mortar profile row index/tag. The class is an
    // unaligned dword at payload + 0x00 (row + 0x04). None of these classes is
    // an ordinal by itself.
    const uint32_t row_class = StationPayloadClass(payload);
    if (row_class != 11 && row_class != 1 && row_class != 14 && row_class != 2 &&
        row_class != 12 && row_class != 5 && row_class != 3) {
        AIO_LOG_ERROR("[ShadowTable] Station descriptor %s:%u class %u is not one of the seven "
                      "proven private dispatches (11 APS, 1 primary reference, 14 scalar "
                      "magnitude, 2 smallarm union row, 12 payload-table index, 5 vehicle "
                      "smoke/loadout pool row, 3 mortar profile row)",
                      row.source_title.c_str(), row.source_descriptor_id, row_class);
        return false;
    }
    if (row_class == 3) {
        // The class-3 payload's unaligned +0x0E DWORD is the mortar profile
        // dispatch: a value below the native row count is a legal direct index
        // the installer never rewrites, otherwise it must be the pack-local
        // 0x4D000000|source_profile_id tag the standalone profile union binds
        // after its rows are prepared. The loader already proves the tag names
        // a declared converted profile of the same pack before this call; this
        // check keeps the tag domain itself from being installed as a native
        // index or an arbitrary dword.
        const uint32_t reference = StationPayloadParamIndex(payload);
        if (reference < MORTAR_PROFILE_NATIVE_ROWS) {
            if (row.has_mortar_profile_binding) {
                AIO_LOG_ERROR("[ShadowTable] Station descriptor %s:%u class-3 payload names "
                              "native profile row %u but also declares a private profile "
                              "binding %u",
                              row.source_title.c_str(), row.source_descriptor_id, reference,
                              row.mortar_source_profile_id);
                return false;
            }
        } else {
            const uint32_t profile_id = reference & MORTAR_PROFILE_REFERENCE_MASK;
            if ((reference & ~MORTAR_PROFILE_REFERENCE_MASK) !=
                    MORTAR_PROFILE_REFERENCE_BASE ||
                profile_id == 0) {
                AIO_LOG_ERROR("[ShadowTable] Station descriptor %s:%u class-3 payload +0x0E "
                              "is 0x%08X, neither a native profile row below %u nor a "
                              "0x4D000000|source_profile_id tag",
                              row.source_title.c_str(), row.source_descriptor_id, reference,
                              MORTAR_PROFILE_NATIVE_ROWS);
                return false;
            }
            if (!row.has_mortar_profile_binding ||
                row.mortar_source_profile_id != profile_id) {
                AIO_LOG_ERROR("[ShadowTable] Station descriptor %s:%u class-3 tag 0x%08X "
                              "does not carry the row's declared private profile binding %u",
                              row.source_title.c_str(), row.source_descriptor_id, reference,
                              row.mortar_source_profile_id);
                return false;
            }
        }
    }
    if (row_class == 5) {
        // The class-5 payload's unaligned +0x0E DWORD is a pool index the host
        // multiplies by 0x30. A private row carries the pack-local
        // 0x4E000000|source_pool_index tag until
        // BindStationClass5PoolReferences rewrites it to the union pool row the
        // class-5 pool union assigned; a native index below the host row count
        // is legal and left unchanged.
        const uint32_t value = StationPayloadParamIndex(payload);
        if (value >= 20 &&
            (value & ~0x00FFFFFFu) != 0x4E000000u) {
            AIO_LOG_ERROR("[ShadowTable] Station descriptor %s:%u class-5 payload +0x0E is "
                          "0x%08X, neither a native pool index below 20 nor a "
                          "0x4E000000|source_pool_index tag",
                          row.source_title.c_str(), row.source_descriptor_id, value);
            return false;
        }
    }
    if (row_class == 12) {
        // The payload index addresses a 0x10-byte table. The row installs the
        // source 24 bytes verbatim; the only check here is that the index is
        // inside the proven 0..4 rows, because an out-of-range index would read
        // past the table the host consumer walks.
        const uint32_t payload_index = StationPayloadParamIndex(payload);
        if (payload_index > 4) {
            AIO_LOG_ERROR("[ShadowTable] Station descriptor %s:%u class-12 payload index %u is "
                          "outside the proven 0..4 table rows",
                          row.source_title.c_str(), row.source_descriptor_id, payload_index);
            return false;
        }
    }
    if (row_class == 11) {
        // Parameter row index: the native readers load a full unaligned dword
        // at payload + 0x0E (row + 0x12) and APS multiplies the whole dword by
        // 0x30, so all 32 bits participate in the index.
        const uint32_t param_index = StationPayloadParamIndex(payload);
        if (param_index > 4) {
            AIO_LOG_ERROR("[ShadowTable] Station descriptor %s:%u parameter index %u is outside the "
                          "proven 0..4 APS parameter rows",
                          row.source_title.c_str(), row.source_descriptor_id, param_index);
            return false;
        }
    }
    // Class 1's payload +0x0E is the exact primary reference tag the HK-PRD
    // resolver maps to a physical primary ordinal (0x8000 + physical - 118); it
    // is not a parameter row and must not pass through the 0..4 gate. A
    // physical ordinal written here (or any value outside the tag band) would
    // make the class-1 factory resolve an unrelated primary row, so it is
    // rejected instead of being installed as-is.
    if (row_class == 1) {
        const uint32_t reference = StationPayloadParamIndex(payload);
        if (reference < STATION_DESCRIPTOR_PRIMARY_REFERENCE_BASE ||
            reference > 0xFFFFu) {
            AIO_LOG_ERROR("[ShadowTable] Station descriptor %s:%u class-1 payload +0x0E is "
                          "0x%08X, not the primary reference tag 0x8000+(physical-118)",
                          row.source_title.c_str(), row.source_descriptor_id, reference);
            return false;
        }
    }
    // Class 2's payload +0x0E is the dense index into the prepared smallarm
    // union, not the source launcher id. The row is only installable with the
    // same-pack union that carries the named source smallarm row: the binding
    // must name that row, its pack-local dense index (31 + ordinal) must be
    // the payload dword, and the index must stay inside the declared entry
    // count. Anything else would make the native case-4 reader construct a
    // launcher from an unrelated smallarm row (or from the source id itself).
    if (row_class == 2) {
        if (!row.has_class2_smallarm_binding || row.class2_smallarm_source_id == 0) {
            AIO_LOG_ERROR("[ShadowTable] Station descriptor %s:%u class 2 has no smallarm "
                          "binding (source id 0); the +0x0E dword cannot be verified",
                          row.source_title.c_str(), row.source_descriptor_id);
            return false;
        }
        if (row.class2_smallarm_union_entry_count <= NATIVE_PERSONNEL_SMALLARM_ROWS ||
            row.class2_smallarm_target_row < NATIVE_PERSONNEL_SMALLARM_ROWS ||
            row.class2_smallarm_target_row >= row.class2_smallarm_union_entry_count) {
            AIO_LOG_ERROR("[ShadowTable] Station descriptor %s:%u class-2 target row %u is "
                          "outside the declared union rows %u..%u",
                          row.source_title.c_str(), row.source_descriptor_id,
                          row.class2_smallarm_target_row, NATIVE_PERSONNEL_SMALLARM_ROWS,
                          row.class2_smallarm_union_entry_count > 0
                              ? row.class2_smallarm_union_entry_count - 1
                              : 0);
            return false;
        }
        const uint32_t payload_index = StationPayloadParamIndex(payload);
        if (payload_index != row.class2_smallarm_target_row) {
            AIO_LOG_ERROR("[ShadowTable] Station descriptor %s:%u class-2 payload +0x0E is "
                          "%u, not its binding's union row %u",
                          row.source_title.c_str(), row.source_descriptor_id, payload_index,
                          row.class2_smallarm_target_row);
            return false;
        }
        uint32_t source_ordinal = 0;
        if (!GetPersonnelSmallarmSourceRowOrdinal(row.source_title,
                                                  row.class2_smallarm_source_id,
                                                  source_ordinal)) {
            AIO_LOG_ERROR("[ShadowTable] Station descriptor %s:%u class-2 source smallarm %u "
                          "is not registered by this load; the union row has no prepared row",
                          row.source_title.c_str(), row.source_descriptor_id,
                          row.class2_smallarm_source_id);
            return false;
        }
        const uint32_t dense_index =
            static_cast<uint32_t>(NATIVE_PERSONNEL_SMALLARM_ROWS + source_ordinal);
        if (dense_index != row.class2_smallarm_target_row) {
            AIO_LOG_ERROR("[ShadowTable] Station descriptor %s:%u class-2 target %u is not the "
                          "pack-local dense index %u of source smallarm %u (source id or tag is "
                          "never an index)",
                          row.source_title.c_str(), row.source_descriptor_id,
                          row.class2_smallarm_target_row, dense_index,
                          row.class2_smallarm_source_id);
            return false;
        }
    }
    for (const auto& existing : m_station_descriptor_source_rows) {
        if (existing.source_title == row.source_title &&
            existing.source_descriptor_id == row.source_descriptor_id) {
            AIO_LOG_ERROR("[ShadowTable] Duplicate station descriptor identity %s:%u",
                          row.source_title.c_str(), row.source_descriptor_id);
            return false;
        }
        if (existing.source_title == row.source_title &&
            existing.descriptor_ordinal == row.descriptor_ordinal) {
            AIO_LOG_ERROR("[ShadowTable] Station descriptor ordinal %u is reused inside %s",
                          row.descriptor_ordinal, row.source_title.c_str());
            return false;
        }
    }
    m_station_descriptor_source_rows.push_back(row);
    return true;
}

bool ShadowTable::AddStationDescriptorVehicleSite(const std::string& source_title,
                                                 uint32_t source_vehicle_id,
                                                 const std::vector<uint32_t>& host_offsets,
                                                 const std::string& pack_scope) {
    if (source_title.empty() || source_vehicle_id == 0 || host_offsets.empty()) {
        AIO_LOG_ERROR("[ShadowTable] Station reference site rejected (title='%s' vehicle=%u, %zu offsets)",
                      source_title.c_str(), source_vehicle_id, host_offsets.size());
        return false;
    }
    const std::string eff_scope = EffectivePackScope(pack_scope, source_title);
    for (uint32_t offset : host_offsets) {
        if (offset + sizeof(uint32_t) > VEHICLE_RECORD_STRIDE) {
            AIO_LOG_ERROR("[ShadowTable] Station reference offset +0x%X is outside the 0x%zX vehicle row",
                          offset, VEHICLE_RECORD_STRIDE);
            return false;
        }
    }
    for (const auto& existing : m_station_descriptor_vehicle_sites) {
        if (EffectivePackScope(existing.pack_scope, existing.source_title) == eff_scope &&
            existing.source_vehicle_id == source_vehicle_id) {
            AIO_LOG_ERROR("[ShadowTable] Station reference sites declared twice for %s:%u",
                          eff_scope.c_str(), source_vehicle_id);
            return false;
        }
    }
    StationDescriptorVehicleSiteRow site;
    site.source_title = source_title;
    site.pack_scope = eff_scope;
    site.source_vehicle_id = source_vehicle_id;
    site.host_offsets = host_offsets;
    m_station_descriptor_vehicle_sites.push_back(std::move(site));
    return true;
}

bool ShadowTable::AddStationDescriptorSlotSite(const std::string& source_title,
                                              uint32_t source_vehicle_id,
                                              const std::vector<uint32_t>& host_offsets,
                                              const std::string& pack_scope) {
    if (source_title.empty() || source_vehicle_id == 0 || host_offsets.empty()) {
        AIO_LOG_ERROR("[ShadowTable] Station slot site rejected (title='%s' vehicle=%u, %zu offsets)",
                      source_title.c_str(), source_vehicle_id, host_offsets.size());
        return false;
    }
    const std::string eff_scope = EffectivePackScope(pack_scope, source_title);
    for (uint32_t offset : host_offsets) {
        if (offset > VEHICLE_RECORD_STRIDE - sizeof(uint32_t)) {
            AIO_LOG_ERROR("[ShadowTable] Station slot offset +0x%X is outside the 0x%zX vehicle row",
                          offset, VEHICLE_RECORD_STRIDE);
            return false;
        }
        // Only a slot array station reference is a legal slot site; an arbitrary
        // row field must not become writable through this metadata.
        const uintptr_t reference_base =
            VEHICLE_SLOT_ARRAY_BASE + VEHICLE_SLOT_STATION_REFERENCE_OFFSET;
        if (offset < reference_base ||
            (offset - reference_base) % VEHICLE_SLOT_ARRAY_STRIDE != 0 ||
            (offset - reference_base) / VEHICLE_SLOT_ARRAY_STRIDE >= VEHICLE_SLOT_ARRAY_COUNT) {
            AIO_LOG_ERROR("[ShadowTable] Station slot offset +0x%X is not slot+0x%zX of a %u-slot "
                          "station array at +0x%zX stride 0x%zX",
                          offset, VEHICLE_SLOT_STATION_REFERENCE_OFFSET, VEHICLE_SLOT_ARRAY_COUNT,
                          static_cast<size_t>(VEHICLE_SLOT_ARRAY_BASE), VEHICLE_SLOT_ARRAY_STRIDE);
            return false;
        }
    }
    for (const auto& existing : m_station_descriptor_slot_sites) {
        if (EffectivePackScope(existing.pack_scope, existing.source_title) == eff_scope &&
            existing.source_vehicle_id == source_vehicle_id) {
            AIO_LOG_ERROR("[ShadowTable] Station slot sites declared twice for %s:%u",
                          eff_scope.c_str(), source_vehicle_id);
            return false;
        }
    }
    StationDescriptorSlotSiteRow site;
    site.source_title = source_title;
    site.pack_scope = eff_scope;
    site.source_vehicle_id = source_vehicle_id;
    site.host_offsets = host_offsets;
    m_station_descriptor_slot_sites.push_back(std::move(site));
    return true;
}

bool ShadowTable::PrepareStationDescriptorUnionRows() {
    m_station_descriptor_union_row_by_key.clear();
    m_station_descriptor_union_row_by_reference.clear();
    m_station_descriptor_union_row_count = 0;
    if (m_station_descriptor_source_rows.empty()) {
        // A strict reference site always holds a band tag, so it needs a private
        // station row to resolve. A slot site may hold nothing but converted
        // native descriptor ids: there is nothing to resolve and no union is
        // required. A band value among them is still refused by the binder,
        // because the reference map is empty here.
        if (m_station_descriptor_vehicle_sites.empty()) return true;
        AIO_LOG_ERROR("[ShadowTable] Station reference sites exist without any "
                      "private station descriptor row");
        return false;
    }
    MaterializeSpan span{};
    if (!CanonicalTables::Instance().SpanFor(TableId::kStationDescriptor, &span) ||
        !span.bytes || span.stride != STATION_DESCRIPTOR_ROW_STRIDE ||
        span.private_row0 != NATIVE_STATION_DESCRIPTOR_ROWS ||
        span.private_rows != m_station_descriptor_source_rows.size()) {
        AIO_LOG_ERROR("[ShadowTable] Station descriptor registrations disagree with canonical span");
        return false;
    }
    // Sanity checks against the census of this exact table (109 id-first rows at
    // 0x00B8E770): row 0 is the all-zero sentinel and row 108 is the class-9
    // terminator. A mismatch means this is a different host build and the
    // operand site list would not apply.
    uint32_t first_id = 0;
    uint32_t first_class = 0;
    uint32_t terminator_class = 0;
    std::memcpy(&first_id, span.bytes, sizeof(first_id));
    std::memcpy(&first_class, span.bytes + STATION_DESCRIPTOR_ROW_CLASS_OFFSET,
                sizeof(first_class));
    std::memcpy(&terminator_class,
                span.bytes + (NATIVE_STATION_DESCRIPTOR_ROWS - 1) * STATION_DESCRIPTOR_ROW_STRIDE +
                    STATION_DESCRIPTOR_ROW_CLASS_OFFSET,
                sizeof(terminator_class));
    if (first_id != 0 || first_class != 0 || terminator_class != 9) {
        AIO_LOG_ERROR("[ShadowTable] Native station descriptor geometry mismatch "
                      "(row0 id %u class %u, row108 class %u)",
                      first_id, first_class, terminator_class);
        return false;
    }

    const size_t primary_rows = GetPrimaryRowCount();
    for (size_t i = 0; i < m_station_descriptor_source_rows.size(); ++i) {
        auto& row = m_station_descriptor_source_rows[i];
        uint8_t* payload = GetMutableStationDescriptorPayload(i);
        if (!payload) return false;
        uint8_t* dest = payload - sizeof(uint32_t);
        const uint32_t union_row = row.handle.row;
        // A class-1 row names its primary row by reference tag. The native
        // factory resolves the tag to a physical ordinal, so the ordinal must
        // name a row this load actually prepared (native 0..117 or an appended
        // private row); otherwise the factory would construct a HeavyGun from
        // whatever follows the primary table.
        if (StationPayloadClass(payload) == 1) {
            const uint32_t tag = StationPayloadParamIndex(payload);
            uint32_t physical = 0;
            if (!RelocatePrimaryIdentity(row.pack_scope, tag, row.primary_persistent_key, physical) ||
                physical < READER_OBSERVED_NATIVE_PRIMARY_ROWS || physical >= primary_rows) {
                AIO_LOG_ERROR("[ShadowTable] Station descriptor %s:%u class-1 tag 0x%04X resolves "
                              "to physical primary ordinal %u, but this load prepared %zu primary "
                              "row(s)", row.source_title.c_str(), row.source_descriptor_id, tag,
                              physical, primary_rows);
                return false;
            }
            const uint32_t assigned_tag = PrimaryReferenceTag(physical);
            std::memcpy(payload + STATION_DESCRIPTOR_PAYLOAD_PARAM_OFFSET,
                        &assigned_tag, sizeof(assigned_tag));
        }
        // A class-2 row's payload +0x0E names a row of the smallarm union this
        // load prepares, not the source launcher id. Resolve the binding
        // against the prepared table (the source id is the only key that can
        // not be confused with a token or a pack-local ordinal), require the
        // payload to still carry the pack-local dense index, and rewrite it to
        // the final global union row. The smallarm union is assembled after
        // every pack is registered, so a pack-local 31+i is not necessarily
        // the installed row when another title contributes rows.
        bool is_class2 = false;
        uint32_t class2_prepared_row = 0;
        if (StationPayloadClass(payload) == 2) {
            is_class2 = true;
            const uint32_t declared = StationPayloadParamIndex(payload);
            if (!row.has_class2_smallarm_binding ||
                declared != row.class2_smallarm_target_row) {
                AIO_LOG_ERROR("[ShadowTable] Station descriptor %s:%u class-2 payload +0x0E is "
                              "%u but its binding declares %u; the raw source id is never an "
                              "index", row.source_title.c_str(), row.source_descriptor_id,
                              declared, row.class2_smallarm_target_row);
                return false;
            }
            uint32_t source_ordinal = 0;
            if (!GetPersonnelSmallarmSourceRowOrdinal(row.source_title,
                                                      row.class2_smallarm_source_id,
                                                      source_ordinal) ||
                static_cast<uint32_t>(NATIVE_PERSONNEL_SMALLARM_ROWS + source_ordinal) !=
                    declared) {
                AIO_LOG_ERROR("[ShadowTable] Station descriptor %s:%u class-2 source smallarm %u "
                              "does not carry the pack-local dense index %u this payload names",
                              row.source_title.c_str(), row.source_descriptor_id,
                              row.class2_smallarm_source_id, declared);
                return false;
            }
            if (!ResolvePersonnelSmallarmUnionRowBySourceId(
                    row.source_title, row.class2_smallarm_source_id, class2_prepared_row)) {
                AIO_LOG_ERROR("[ShadowTable] Station descriptor %s:%u class-2 source smallarm %u "
                              "has no prepared union row", row.source_title.c_str(),
                              row.source_descriptor_id, row.class2_smallarm_source_id);
                return false;
            }
            if (class2_prepared_row >= GetPersonnelSmallarmRowLimit()) {
                AIO_LOG_ERROR("[ShadowTable] Station descriptor %s:%u class-2 source smallarm %u "
                              "resolves to row %u outside the prepared %u-row union",
                              row.source_title.c_str(), row.source_descriptor_id,
                              row.class2_smallarm_source_id, class2_prepared_row,
                              GetPersonnelSmallarmRowLimit());
                return false;
            }
            const uint8_t* prepared_smallarm = GetPersonnelSmallarmRow(class2_prepared_row);
            if (!prepared_smallarm) {
                AIO_LOG_ERROR("[ShadowTable] Station descriptor %s:%u class-2 source smallarm %u "
                              "resolves to row %u, which the prepared union does not contain",
                              row.source_title.c_str(), row.source_descriptor_id,
                              row.class2_smallarm_source_id, class2_prepared_row);
                return false;
            }
            uint32_t self_index = 0;
            std::memcpy(&self_index,
                        prepared_smallarm + PERSONNEL_SMALLARM_SELF_INDEX_OFFSET,
                        sizeof(self_index));
            if (self_index != class2_prepared_row) {
                AIO_LOG_ERROR("[ShadowTable] Station descriptor %s:%u class-2 row %u carries self "
                              "index %u in the prepared smallarm payload",
                              row.source_title.c_str(), row.source_descriptor_id,
                              class2_prepared_row, self_index);
                return false;
            }
        }
        std::memcpy(dest + 0x00, &union_row, sizeof(union_row));
        // The opaque payload is already in the final canonical row.
        if (is_class2) {
            // The native case-4 reader takes this dword as the smallarm row
            // index; the installed row must name the prepared union row, not
            // the emitting pack's local position.
            std::memcpy(dest + 0x04 + STATION_DESCRIPTOR_PAYLOAD_PARAM_OFFSET,
                        &class2_prepared_row, sizeof(class2_prepared_row));
        }
        const ShadowVehicleKey key{row.source_title, row.source_descriptor_id};
        m_station_descriptor_union_row_by_key.emplace(key, union_row);
        m_station_descriptor_union_row_by_reference.emplace(
            ShadowVehicleKey{row.source_title, row.descriptor_ordinal}, union_row);
        if (is_class2) {
            AIO_LOG_INFO("[ShadowTable] Station descriptor %s:%u (ordinal %u, reference 0x%08X) -> "
                         "appended id/union row %u (class 2, smallarm source %u dense %u -> "
                         "prepared smallarm row %u)",
                         row.source_title.c_str(), row.source_descriptor_id,
                         row.descriptor_ordinal, row.reference_value, union_row,
                         row.class2_smallarm_source_id, row.class2_smallarm_target_row,
                         class2_prepared_row);
        } else {
            AIO_LOG_INFO("[ShadowTable] Station descriptor %s:%u (ordinal %u, reference 0x%08X) -> "
                         "appended id/union row %u (class %u, %s %u)",
                         row.source_title.c_str(), row.source_descriptor_id, row.descriptor_ordinal,
                         row.reference_value, union_row, StationPayloadClass(payload),
                         StationPayloadClass(payload) == 14 ? "scalar" : "parameter",
                         StationPayloadParamIndex(payload));
        }
    }
    m_station_descriptor_union_row_count = span.private_row0 + span.private_rows;
    return true;
}

uint8_t* ShadowTable::GetMutableStationDescriptorPayload(size_t index) {
    if (index >= m_station_descriptor_source_rows.size()) return nullptr;
    auto& row = m_station_descriptor_source_rows[index];
    uint8_t* bytes = ResolveCanonicalPrivateRow(
        TableId::kStationDescriptor, row.pack_ordinal, row.source_descriptor_id,
        STATION_DESCRIPTOR_ROW_STRIDE, row.handle);
    return bytes ? bytes + sizeof(uint32_t) : nullptr;
}

const uint8_t* ShadowTable::GetStationDescriptorUnionPayloadBase() const {
    MaterializeSpan span{};
    return m_station_descriptor_union_row_count != 0 &&
                   CanonicalTables::Instance().SpanFor(TableId::kStationDescriptor, &span)
               ? span.bytes : nullptr;
}

bool ShadowTable::ResolveStationDescriptorUnionRow(const std::string& source_title,
                                                   uint32_t source_descriptor_id,
                                                   uint32_t& union_row) const {
    union_row = 0;
    const auto it = m_station_descriptor_union_row_by_key.find(
        ShadowVehicleKey{source_title, source_descriptor_id});
    if (it == m_station_descriptor_union_row_by_key.end()) return false;
    union_row = it->second;
    return true;
}

bool ShadowTable::BindStationDescriptorReferences() {
    m_station_descriptor_bound_references = 0;
    m_station_descriptor_bound_reference_rows.clear();
    if (m_station_descriptor_vehicle_sites.empty() && m_station_descriptor_slot_sites.empty()) {
        return true;
    }
    MaterializeSpan vehicle_span{};
    if (!CanonicalTables::Instance().SpanFor(TableId::kVehicle, &vehicle_span) ||
        !vehicle_span.bytes || vehicle_span.private_rows == 0 || m_vehicle_union_row_count == 0) {
        AIO_LOG_ERROR("[ShadowTable] Station references were declared but the vehicle union payload is empty");
        return false;
    }
    // Both site kinds resolve the same way; they differ only in what a value
    // outside the pack-local band means. Locates the site's private vehicle
    // union row inside the payload that will be installed.
    auto locate_row = [this, &vehicle_span](const StationDescriptorVehicleSiteRow& site,
                                           size_t& row_offset) {
        const std::string eff_scope = EffectivePackScope(site.pack_scope, site.source_title);
        const auto union_it = m_vehicle_union_row_by_key.find(
            PoolIdentityKey{eff_scope, site.source_vehicle_id});
        if (union_it == m_vehicle_union_row_by_key.end() ||
            union_it->second < NATIVE_VEHICLE_ROW_COUNT) {
            AIO_LOG_ERROR("[ShadowTable] Station reference site %s:%u has no private vehicle union row",
                          eff_scope.c_str(), site.source_vehicle_id);
            return false;
        }
        row_offset =
            static_cast<size_t>(union_it->second - NATIVE_VEHICLE_ROW_COUNT) * VEHICLE_RECORD_STRIDE;
        if (row_offset + VEHICLE_RECORD_STRIDE >
            static_cast<size_t>(vehicle_span.private_rows) * vehicle_span.stride) {
            AIO_LOG_ERROR("[ShadowTable] Station reference site row %u is outside the vehicle payload",
                          union_it->second);
            return false;
        }
        return true;
    };
    // `band_only` is true for slot station bindings: the producer already wrote
    // the converted native descriptor id into those fields, so only a value in
    // the pack-local band is a reference that must be resolved. A band value
    // with no registered row is refused for both kinds, so a tag can never reach
    // the native integer comparison in FUN_0075F710.
    auto bind_field = [this, &vehicle_span](const StationDescriptorVehicleSiteRow& site,
                             size_t row_offset, uint32_t offset, bool band_only) {
        uint8_t* field = vehicle_span.bytes +
            static_cast<size_t>(vehicle_span.private_row0) * vehicle_span.stride +
            row_offset + offset;
        uint32_t value = 0;
        std::memcpy(&value, field, sizeof(value));
        if (value == 0) return true; // zero sentinel: no station on this field
        if (value < STATION_DESCRIPTOR_REFERENCE_BASE ||
            value - STATION_DESCRIPTOR_REFERENCE_BASE > STATION_DESCRIPTOR_REFERENCE_ORDINAL_LIMIT) {
            if (band_only) return true; // converted native descriptor id
            AIO_LOG_ERROR("[ShadowTable] Vehicle %s:%u field +0x%X holds 0x%08X, "
                          "not a station descriptor reference",
                          site.source_title.c_str(), site.source_vehicle_id, offset, value);
            return false;
        }
        const uint32_t ordinal = value - STATION_DESCRIPTOR_REFERENCE_BASE;
        const auto ref_it = m_station_descriptor_union_row_by_reference.find(
            ShadowVehicleKey{site.source_title, ordinal});
        if (ref_it == m_station_descriptor_union_row_by_reference.end()) {
            AIO_LOG_ERROR("[ShadowTable] Vehicle %s:%u field +0x%X references unregistered "
                          "station descriptor ordinal %u",
                          site.source_title.c_str(), site.source_vehicle_id, offset, ordinal);
            return false;
        }
        const uint32_t union_row = ref_it->second;
        std::memcpy(field, &union_row, sizeof(union_row));
        ++m_station_descriptor_bound_references;
        m_station_descriptor_bound_reference_rows.push_back(
            StationDescriptorBoundReference{site.source_title, site.source_vehicle_id,
                                            offset, union_row});
        return true;
    };
    for (const StationDescriptorVehicleSiteRow& site : m_station_descriptor_vehicle_sites) {
        size_t row_offset = 0;
        if (!locate_row(site, row_offset)) return false;
        for (uint32_t offset : site.host_offsets) {
            if (!bind_field(site, row_offset, offset, false)) return false;
        }
    }
    for (const StationDescriptorSlotSiteRow& site : m_station_descriptor_slot_sites) {
        size_t row_offset = 0;
        if (!locate_row(site, row_offset)) return false;
        for (uint32_t offset : site.host_offsets) {
            if (!bind_field(site, row_offset, offset, true)) return false;
        }
    }
    AIO_LOG_INFO("[ShadowTable] Bound %zu vehicle station reference field(s) to %u merged station "
                 "descriptor rows (%u native + %zu private; %zu slot site row(s))",
                 m_station_descriptor_bound_references, m_station_descriptor_union_row_count,
                 NATIVE_STATION_DESCRIPTOR_ROWS, m_station_descriptor_source_rows.size(),
                 m_station_descriptor_slot_sites.size());
    return true;
}

bool ShadowTable::PrepareCrewTemplateUnionRows() {
    m_crew_template_union_row_by_key.clear();
    m_crew_template_union_row_by_pack_key.clear();
    m_crew_template_provenance_slots.clear();
    m_crew_template_provenance_by_token.clear();
    m_crew_template_union_row_count = 0;
    if (m_crew_template_source_rows.empty()) return ResolveCrewTemplateLeaves();

    MaterializeSpan span{};
    if (!CanonicalTables::Instance().SpanFor(TableId::kCrewTemplate, &span) ||
        !span.bytes || span.private_row0 != NATIVE_CREW_TEMPLATE_ROW_COUNT ||
        span.private_rows != m_crew_template_source_rows.size() ||
        span.stride != CREW_TEMPLATE_RECORD_STRIDE) {
        AIO_LOG_ERROR("[ShadowTable] Crew-template registrations disagree with canonical span");
        return false;
    }

    // The save path writes a row's +0x00 token and the load scan maps the token
    // back to a row index, so two appended rows (or an appended row and a native
    // one) must never share a token.
    std::unordered_set<uint32_t> native_ct_tokens;
    if (!CollectNativeTokensSafe(m_host_base, RVA_NATIVE_CREW_TEMPLATE_ROW0,
                                 CREW_TEMPLATE_RECORD_STRIDE, NATIVE_CREW_TEMPLATE_ROW_COUNT,
                                 0x00, sizeof(uint16_t), native_ct_tokens, false)) {
        AIO_LOG_ERROR("[ShadowTable] Crew-template native table unreadable at base 0x%08X; no union rows assigned",
                      static_cast<uint32_t>(m_host_base));
        return false;
    }
    std::unordered_map<uint32_t, uint32_t> seen_tokens;
    for (const auto& row : m_crew_template_source_rows) {
        if (native_ct_tokens.count(row.token) != 0) {
            AIO_LOG_ERROR("[ShadowTable] Crew-template token %u collides with native table; no union rows assigned",
                          row.token);
            return false;
        }
        const auto inserted = seen_tokens.emplace(row.token, row.source_crew_template_id);
        if (!inserted.second) {
            AIO_LOG_ERROR("[ShadowTable] Crew-template token %u collides (%u vs %u); no union rows assigned",
                          row.token, inserted.first->second, row.source_crew_template_id);
            return false;
        }
    }

    m_crew_template_provenance_slots.assign(span.private_rows, ProvenanceSlot{});
    m_crew_template_provenance_by_token.clear();
    for (auto& row : m_crew_template_source_rows) {
        uint8_t* dst = ResolveCanonicalPrivateRow(
            TableId::kCrewTemplate, row.pack_ordinal, row.source_crew_template_id,
            CREW_TEMPLATE_RECORD_STRIDE, row.handle);
        if (!dst) return false;
        const uint32_t union_row = row.handle.row;
        const size_t index = union_row - span.private_row0;
        uint16_t token = 0;
        std::memcpy(&token, dst, sizeof(token));
        if (token != row.token) {
            AIO_LOG_ERROR("[ShadowTable] Crew-template %s:%u canonical token disagrees",
                          row.source_title.c_str(), row.source_crew_template_id);
            return false;
        }
        // +0x50 is "new row index + 1", recomputed here from the assignment.
        const uint32_t self_index = union_row + 1;
        std::memcpy(dst + CREW_TEMPLATE_SELF_INDEX_OFFSET, &self_index, sizeof(self_index));
        const std::string eff_scope = EffectivePackScope(row.pack_scope, row.source_title);
        const auto ct_legacy_ins = m_crew_template_union_row_by_key.emplace(
            ShadowVehicleKey{row.source_title, row.source_crew_template_id}, union_row);
        if (!ct_legacy_ins.second && ct_legacy_ins.first->second != union_row) {
            ct_legacy_ins.first->second = UINT32_MAX;
        }
        m_crew_template_union_row_by_pack_key[
            PoolIdentityKey{eff_scope, row.source_crew_template_id}] = union_row;

        if (!row.has_source_nation) {
            std::unordered_set<uint32_t> slot_nations;
            for (size_t s = 0; s < 7; ++s) {
                uint32_t cd_row = 0;
                std::memcpy(&cd_row, dst + 0x18 + s * 8, sizeof(cd_row));
                if (cd_row < NATIVE_PERSONNEL_CREW_DEFINITION_ROWS) continue;
                const auto* cd_prov = FindCrewDefinitionProvenanceByUnionRow(cd_row);
                if (cd_prov && cd_prov->has_source_nation) {
                    slot_nations.insert(cd_prov->source_nation);
                }
            }
            if (slot_nations.size() == 1) {
                row.has_source_nation = true;
                row.source_nation = *slot_nations.begin();
            }
        }
        SourceProvenance prov{};
        prov.pack_scope = eff_scope;
        prov.source_title = row.source_title;
        if (!row.logical_pack_id.empty()) {
            prov.logical_pack_id = row.logical_pack_id;
        } else {
            auto pid_it = m_logical_pack_id_by_scope.find(eff_scope);
            prov.logical_pack_id = (pid_it != m_logical_pack_id_by_scope.end())
                                       ? pid_it->second
                                       : row.source_title;
        }
        prov.source_id = row.source_crew_template_id;
        prov.union_row = union_row;
        prov.wire_token = row.token;
        prov.has_source_nation = row.has_source_nation;
        prov.source_nation = row.source_nation;
        m_crew_template_provenance_slots[index].valid = true;
        m_crew_template_provenance_slots[index].provenance = prov;
        m_crew_template_provenance_by_token[static_cast<uint16_t>(row.token)] = prov;

        AIO_LOG_INFO("[ShadowTable] Crew-template %s:%u (token %u) -> union row %u",
                     row.source_title.c_str(), row.source_crew_template_id, row.token, union_row);
    }
    m_crew_template_union_row_count = span.private_row0 + span.private_rows;
    return ResolveCrewTemplateLeaves();
}

// A tag-4 leaf's param1 is the crew-template row the native leaf path indexes:
// FUN_00725DF0 case 4 skips crew generation only when node+0x18 == 0, and
// FUN_00702D90 resolves DAT_00b7c73c + idx*0x54. Because the 749 native rows are
// not the pack's title-local templates, a source crew-template id written there
// would address an unrelated native crew. The pack declares the source identity
// (source_param1 / source_crew_template_id); the merged row is the only address
// the loaded pack content can guarantee.
//
// A tag-3 pool slot carries the same identity in its own param1: source
// FUN_00588400 writes the slot param1 into node+0x18 for every non-type-2 slot
// (0x005886EC..0x005886FF), and the pool selector preserves a positive value
// (source FUN_0072C990 0x0072CF65..0x0072CF86), so the final type-4 leaf that
// the pool expands to still reads that number as its crew row. It is a source
// team-row/crew-view index, not a host row, and must resolve through the same
// (source_title, source id) map. There is no second team table.
//
// Rewrite both the registry slot and the raw record child so every consumer
// sees the same index-domain value. The value is a merged row (>= 749), which
// the native option selector may rewrite before the crew consumer runs; the
// leaf builder writes SelectorSafeCrewTemplateIndex(param1) into node+0x18 and
// registers this row for the late lowering step.
bool ShadowTable::ResolveCrewTemplateLeaves() {
    size_t resolved_leaves = 0;
    size_t unresolved_leaves = 0;
    for (ShadowFormation* formation : m_records) {
        if (!formation) continue;
        for (size_t i = 0; i < formation->sub_units.size() && i < 17; ++i) {
            SubUnitSlot& slot = formation->sub_units[i];
            if ((slot.type_tag == 3 || slot.type_tag == 4) &&
                slot.has_source_param1 && slot.source_param1 != 0) {
                uint32_t union_row = 0;
                const bool resolved = !formation->pack_scope.empty()
                                          ? ResolveCrewTemplateUnionRowInPack(
                                                formation->pack_scope, slot.source_param1,
                                                union_row)
                                          : ResolveCrewTemplateUnionRow(
                                                formation->source_title, slot.source_param1,
                                                union_row);
                if (!resolved) {
                    AIO_LOG_ERROR("[ShadowTable] Formation %u row %zu type-%u slot declares source "
                                  "crew template %s:%u but no loaded pack contributed that "
                                  "crew-template row; refusing the load instead of keeping a source "
                                  "id in the native index field (the pack must ship "
                                  "crew_template_rows for this source id; the pool's crew views "
                                  "and their crew-definition rows alone are not a host row)",
                                  formation->host_token, i, slot.type_tag,
                                  formation->source_title.c_str(), slot.source_param1);
                    ++unresolved_leaves;
                    continue;
                }
                slot.param1 = union_row;
                slot.has_resolved_crew_template_row = true;
                slot.resolved_crew_template_row = union_row;
                formation->Payload()->fields.sub_units[i].param1 = union_row;
                ++resolved_leaves;
            } else if (slot.type_tag == 6) {
                // A type-6 team leaf addresses the same 0x54 crew-template
                // table as the type-4 crew path (749 native rows + the merged
                // union), not a second team table. A declared source team id
                // must resolve to its merged row; a native row stays as-is.
                if (slot.has_source_target_id && slot.source_target_id != 0) {
                    uint32_t union_row = 0;
                    const bool resolved = !formation->pack_scope.empty()
                                              ? ResolveCrewTemplateUnionRowInPack(
                                                    formation->pack_scope, slot.source_target_id,
                                                    union_row)
                                              : ResolveCrewTemplateUnionRow(
                                                    formation->source_title, slot.source_target_id,
                                                    union_row);
                    if (!resolved) {
                        AIO_LOG_ERROR("[ShadowTable] Formation %u row %zu source team %s:%u has "
                                      "no merged crew-template row; refusing the load",
                                      formation->host_token, i, formation->source_title.c_str(),
                                      slot.source_target_id);
                        ++unresolved_leaves;
                        continue;
                    }
                    slot.target_slot = union_row;
                    formation->Payload()->fields.sub_units[i].fid = union_row;
                    ++resolved_leaves;
                } else if (slot.target_slot >= NATIVE_CREW_TEMPLATE_ROW_COUNT) {
                    AIO_LOG_ERROR("[ShadowTable] Formation %u row %zu type-6 target %u is outside "
                                  "the %u native team rows and declares no source team id",
                                  formation->host_token, i, slot.target_slot,
                                  NATIVE_CREW_TEMPLATE_ROW_COUNT);
                    ++unresolved_leaves;
                }
            }
        }
    }

    AIO_LOG_INFO("[ShadowTable] Crew-template union: %zu converted row(s) appended after the %u native rows%s, %zu tag3/tag4/tag6 slot(s) resolved to merged rows (%zu unresolved); merged rows above 0x2EC must be lowered into node+0x18 by the late crew hook",
                 m_crew_template_source_rows.size(), NATIVE_CREW_TEMPLATE_ROW_COUNT,
                 m_crew_template_union_row_count == 0 ? " (no appended table)" : "",
                 resolved_leaves, unresolved_leaves);
    return unresolved_leaves == 0;
}

const uint8_t* ShadowTable::GetCrewTemplateUnionPayloadBase() const {
    return GetCanonicalPrivatePayload(TableId::kCrewTemplate);
}

bool ShadowTable::ResolveCrewTemplateUnionRow(const std::string& source_title,
                                              uint32_t source_crew_template_id,
                                              uint32_t& union_row) const {
    union_row = 0;
    if (source_title.empty() || source_crew_template_id == 0) return false;
    if (m_crew_template_union_row_count == 0) return false;
    const auto it = m_crew_template_union_row_by_key.find(
        ShadowVehicleKey{source_title, source_crew_template_id});
    if (it == m_crew_template_union_row_by_key.end() || it->second == UINT32_MAX) return false;
    union_row = it->second;
    return true;
}

// The native option selector runs between node construction and crew generation.
// The exact TOENode address is authoritative; source_id is diagnostic only.
bool ShadowTable::RegisterCrewTemplateLowering(void* node, uint32_t source_id, uint32_t union_row) {
    if (!node) return false;
    if (!IsCrewTemplateUnionRow(union_row)) {
        AIO_LOG_ERROR("[ShadowTable] Crew-template lowering row %u (source id %u) is not an assigned merged row "
                      "(%u native + %zu converted); refusing to register a value the native "
                      "reader would treat as a host row",
                      union_row, source_id, NATIVE_CREW_TEMPLATE_ROW_COUNT,
                      m_crew_template_source_rows.size());
        return false;
    }
    m_crew_template_lowering[node] = union_row;
    return true;
}

bool ShadowTable::CopyCrewTemplateLowering(const void* source_node, void* destination_node) {
    if (!source_node || !destination_node || source_node == destination_node) return false;
    const auto it = m_crew_template_lowering.find(source_node);
    if (it == m_crew_template_lowering.end()) return false;
    m_crew_template_lowering[destination_node] = it->second;
    return true;
}

bool ShadowTable::LookupCrewTemplateLowering(const void* node, uint32_t& union_row) const {
    union_row = 0;
    if (!node) return false;
    const auto it = m_crew_template_lowering.find(node);
    if (it != m_crew_template_lowering.end()) {
        union_row = it->second;
        return true;
    }
    const uint8_t* bytes = static_cast<const uint8_t*>(node);
    const uint32_t begin = *reinterpret_cast<const uint32_t*>(bytes + 0x30);
    const uint32_t end = *reinterpret_cast<const uint32_t*>(bytes + 0x34);
    if (!begin || end <= begin) return false;
    const uint32_t* children = reinterpret_cast<const uint32_t*>(begin);
    const size_t child_count = (end - begin) / sizeof(uint32_t);
    for (size_t i = 0; i < child_count; ++i) {
        const void* child = reinterpret_cast<const void*>(children[i]);
        if (child && LookupCrewTemplateLowering(child, union_row)) return true;
    }
    return false;
}

// Exact key only, deliberately no child walk. See the declaration in the header:
// the save serializer persists this answer as the crew the load scanner maps back
// into the same node's +0x18, so a row borrowed from a descendant would be
// written as this node's crew and could not be recovered on load.
bool ShadowTable::LookupCrewTemplateLoweringExact(const void* node, uint32_t& union_row) const {
    union_row = 0;
    if (!node) return false;
    const auto it = m_crew_template_lowering.find(node);
    if (it == m_crew_template_lowering.end()) return false;
    union_row = it->second;
    return true;
}

void ShadowTable::ForgetCrewTemplateLowering(void* node) {
    if (!node) return;
    m_crew_template_lowering.erase(node);
}

const ShadowVehicleRecord* ShadowTable::FindVehicleByUnionRow(uint32_t union_row) const {
    if (union_row < NATIVE_VEHICLE_ROW_COUNT ||
        union_row >= m_vehicle_union_row_count) {
        return nullptr;
    }
    for (const auto& entry : m_vehicle_union_row_by_key) {
        if (entry.second == union_row) {
            const auto record = m_source_shadow_vehicle_records.find(entry.first);
            return record == m_source_shadow_vehicle_records.end() ? nullptr : &record->second;
        }
    }
    return nullptr;
}

bool ShadowTable::ResolveVehicleUnionRow(const std::string& source_title,
                                         uint32_t source_vehicle_id,
                                         uint32_t& union_row) const {
    union_row = 0;
    if (source_title.empty() || source_vehicle_id == 0) return false;
    bool found = false;
    uint32_t resolved = 0;
    for (const auto& entry : m_vehicle_union_row_by_key) {
        if (entry.first.source_pool_slot != source_vehicle_id) continue;
        const auto rec_it = m_source_shadow_vehicle_records.find(entry.first);
        if (rec_it == m_source_shadow_vehicle_records.end() ||
            rec_it->second.source_title != source_title) {
            continue;
        }
        if (found) {
            AIO_LOG_ERROR("[ShadowTable] ResolveVehicleUnionRow(%s, %u) is ambiguous across packs",
                          source_title.c_str(), source_vehicle_id);
            return false;
        }
        found = true;
        resolved = entry.second;
    }
    if (!found) return false;
    union_row = resolved;
    return true;
}

const uint8_t* ShadowTable::GetVehicleUnionPayloadBase() const {
    return GetCanonicalPrivatePayload(TableId::kVehicle);
}

const uint8_t* ShadowTable::GetVehicleFxPayloadBase() const {
    MaterializeSpan span{};
    return CanonicalTables::Instance().SpanFor(TableId::kVehicleFx, &span) &&
                   span.bytes && span.private_rows
               ? span.bytes : nullptr;
}

bool ShadowTable::RegisterVehicleFxTable(
    uint32_t private_row_count, uint32_t host_row_count, uint32_t pack_ordinal,
    const std::vector<VehicleFxBinding>& bindings) {
    if (private_row_count == 0 || host_row_count != VEHICLE_FX_HOST_ROWS ||
        private_row_count > UINT32_MAX - host_row_count) {
        AIO_LOG_ERROR("[ShadowTable] Loop-FX row counts are invalid");
        return false;
    }
    if (m_vehicle_fx_row_count != 0) {
        AIO_LOG_ERROR("[ShadowTable] Loop-FX table rejected: a pack already supplied one");
        return false;
    }
    const uint32_t row_count = host_row_count + private_row_count;
    std::unordered_map<PoolIdentityKey, std::array<uint32_t, 2>, PoolIdentityKeyHash> resolved;
    for (const VehicleFxBinding& binding : bindings) {
        const std::string eff_scope =
            EffectivePackScope(binding.pack_scope, binding.key.source_title);
        // A private index outside [0, row_count) would make a consumer read
        // outside the allocation, so it is refused here rather than at install.
        if (binding.private_index[0] >= row_count || binding.private_index[1] >= row_count) {
            AIO_LOG_ERROR("[ShadowTable] Loop-FX binding for %s:%u names row %u/%u outside the "
                          "%u-row table", eff_scope.c_str(),
                          binding.key.source_vehicle_id, binding.private_index[0],
                          binding.private_index[1], row_count);
            return false;
        }
        const PoolIdentityKey pkey{eff_scope, binding.key.source_vehicle_id};
        if (!resolved.emplace(pkey, binding.private_index).second) {
            AIO_LOG_ERROR("[ShadowTable] Loop-FX binding for %s:%u was declared twice",
                          eff_scope.c_str(), binding.key.source_vehicle_id);
            return false;
        }
    }
    m_vehicle_fx_pack_ordinal = pack_ordinal;
    m_vehicle_fx_row_count = row_count;
    m_vehicle_fx_bindings = std::move(resolved);
    return true;
}

size_t ShadowTable::ApplyVehicleFxBindings() {
    MaterializeSpan vehicles{}, fx{};
    auto& canonical = CanonicalTables::Instance();
    if (!canonical.SpanFor(TableId::kVehicle, &vehicles) || !vehicles.bytes ||
        !canonical.SpanFor(TableId::kVehicleFx, &fx) || !fx.bytes ||
        fx.private_row0 != VEHICLE_FX_HOST_ROWS ||
        fx.private_row0 + fx.private_rows != m_vehicle_fx_row_count) {
        AIO_LOG_ERROR("[ShadowTable] Loop-FX bindings have no matching canonical spans");
        return 0;
    }
    size_t rewritten = 0;
    for (const auto& entry : m_vehicle_fx_bindings) {
        const auto row_it = m_vehicle_union_row_by_key.find(entry.first);
        if (row_it == m_vehicle_union_row_by_key.end() ||
            row_it->second < vehicles.private_row0 ||
            row_it->second - vehicles.private_row0 >= vehicles.private_rows) {
            AIO_LOG_ERROR("[ShadowTable] Loop-FX binding for %s:%u has no canonical vehicle row",
                          entry.first.pack_scope.c_str(), entry.first.source_pool_slot);
            return 0;
        }
        uint8_t* row = vehicles.bytes + static_cast<size_t>(row_it->second) * vehicles.stride;
        for (size_t field = 0; field < entry.second.size(); ++field) {
            uint32_t fx_row = entry.second[field];
            if (fx_row >= VEHICLE_FX_HOST_ROWS) {
                RowHandle handle{};
                if (!canonical.Resolve(TableId::kVehicleFx, m_vehicle_fx_pack_ordinal,
                                       fx_row, &handle) ||
                    handle.row < fx.private_row0 ||
                    handle.row - fx.private_row0 >= fx.private_rows) {
                    AIO_LOG_ERROR("[ShadowTable] Loop-FX source row %u has no canonical row", fx_row);
                    return 0;
                }
                fx_row = handle.row;
            }
            std::memcpy(row + (field == 0 ? VEHICLE_FX_IDLE_OFFSET : VEHICLE_FX_MOVE_OFFSET),
                        &fx_row, sizeof(fx_row));
            ++rewritten;
        }
    }
    return rewritten;
}

bool ShadowTable::PrepareVehicleUnionRows() {
    m_vehicle_union_row_by_key.clear();
    m_vehicle_union_row_by_pack_key.clear();
    m_vehicle_union_row_count = 0;
    if (m_source_shadow_vehicle_records.empty()) return true;
    MaterializeSpan span{};
    if (!CanonicalTables::Instance().SpanFor(TableId::kVehicle, &span) || !span.bytes ||
        span.private_row0 != NATIVE_VEHICLE_ROW_COUNT ||
        span.private_rows != m_source_shadow_vehicle_records.size() ||
        span.stride != VEHICLE_RECORD_STRIDE) {
        AIO_LOG_ERROR("[ShadowTable] Vehicle registrations disagree with canonical span");
        return false;
    }
    std::unordered_set<uint32_t> native_tokens;
    if (!CollectNativeTokensSafe(m_host_base, RVA_NATIVE_VEHICLE_ROW0, VEHICLE_RECORD_STRIDE,
                                 NATIVE_VEHICLE_ROW_COUNT, VEHICLE_PERSISTENT_TOKEN_OFFSET,
                                 sizeof(uint32_t), native_tokens, false)) {
        AIO_LOG_ERROR("[ShadowTable] Native vehicle token window is unreadable");
        return false;
    }
    std::unordered_set<uint32_t> seen_tokens;
    m_vehicle_provenance_slots.assign(span.private_rows, ProvenanceSlot{});
    m_vehicle_provenance_by_token.clear();
    for (auto& entry : m_source_shadow_vehicle_records) {
        const auto& key = entry.first;
        auto& record = entry.second;
        if (!record.has_source_vehicle_id || record.source_vehicle_id == 0 ||
            record.source_title.empty()) {
            AIO_LOG_ERROR("[ShadowTable] Vehicle canonical row has no source identity");
            return false;
        }
        uint8_t* bytes = ResolveCanonicalPrivateRow(
            TableId::kVehicle, record.pack_ordinal, record.source_vehicle_id,
            VEHICLE_RECORD_STRIDE, record.handle);
        if (!bytes) return false;
        const uint32_t union_row = record.handle.row;
        uint32_t token = 0;
        std::memcpy(&token, bytes + VEHICLE_PERSISTENT_TOKEN_OFFSET, sizeof(token));
        if (token != record.persistent_token ||
            (token != 0 && (token > MAX_SIGNED_VEHICLE_TOKEN ||
             native_tokens.count(token) != 0 || native_tokens.count(token & 0xFFFFu) != 0 ||
             !seen_tokens.insert(token & 0xFFFFu).second))) {
            AIO_LOG_ERROR("[ShadowTable] Vehicle %s:%u persistent token %u conflicts",
                          key.pack_scope.c_str(), record.source_vehicle_id, token);
            return false;
        }
        std::memcpy(bytes, &union_row, sizeof(union_row));
        m_vehicle_union_row_by_key.emplace(key, union_row);
        m_vehicle_union_row_by_pack_key.emplace(key, union_row);
        SourceProvenance prov{};
        prov.source_title = record.source_title;
        prov.pack_scope = key.pack_scope;
        prov.logical_pack_id = record.logical_pack_id;
        prov.source_id = record.source_vehicle_id;
        prov.union_row = union_row;
        prov.wire_token = token & 0xFFFFu;
        const auto meta = m_vehicle_meta_by_pack_key.find(key);
        if (meta != m_vehicle_meta_by_pack_key.end()) {
            if (!meta->second.logical_pack_id.empty())
                prov.logical_pack_id = meta->second.logical_pack_id;
            prov.has_source_nation = meta->second.has_source_nation;
            prov.source_nation = meta->second.source_nation;
        } else {
            const auto slot_meta = m_vehicle_meta_by_slot.find(record.virtual_slot_index);
            if (slot_meta != m_vehicle_meta_by_slot.end()) {
                if (!slot_meta->second.logical_pack_id.empty())
                    prov.logical_pack_id = slot_meta->second.logical_pack_id;
                prov.has_source_nation = slot_meta->second.has_source_nation;
                prov.source_nation = slot_meta->second.source_nation;
            }
        }
        if (prov.logical_pack_id.empty()) {
            const auto pack = m_logical_pack_id_by_scope.find(key.pack_scope);
            prov.logical_pack_id = pack != m_logical_pack_id_by_scope.end()
                ? pack->second : prov.source_title;
        }
        auto& slot = m_vehicle_provenance_slots[union_row - span.private_row0];
        slot.valid = true;
        slot.provenance = prov;
        if (prov.wire_token != 0) m_vehicle_provenance_by_token[prov.wire_token] = prov;
    }
    m_vehicle_union_row_count = span.private_row0 + span.private_rows;
    if (!m_vehicle_fx_bindings.empty() && ApplyVehicleFxBindings() == 0) {
        AIO_LOG_ERROR("[ShadowTable] Loop-FX rows could not be routed");
        m_vehicle_union_row_by_key.clear();
        m_vehicle_union_row_by_pack_key.clear();
        m_vehicle_union_row_count = 0;
        return false;
    }

    // tag-4 leaves: resolve the declared source vehicle to its union row. A
    // leaf that cannot be resolved keeps the token the pack declared; it never
    // falls back to the source vehicle's host template.
    size_t resolved_leaves = 0;
    size_t unresolved_leaves = 0;
    for (ShadowFormation* formation : m_records) {
        if (!formation) continue;
        for (size_t i = 0; i < formation->sub_units.size() && i < 17; ++i) {
            SubUnitSlot& slot = formation->sub_units[i];
            if (slot.type_tag != 4 || !slot.requests_shadow_vehicle) continue;
            uint32_t union_row = 0;
            if (!slot.has_source_target_id || slot.source_target_id == 0) {
                AIO_LOG_ERROR("[ShadowTable] Formation %u row %zu requests a shadow vehicle without source_target_id; keeping the pack-declared native token %u",
                              formation->host_token, i, slot.target_slot);
                ++unresolved_leaves;
                continue;
            }
            const bool resolved = !formation->pack_scope.empty()
                                      ? ResolveVehicleUnionRowInPack(formation->pack_scope,
                                                                     slot.source_target_id, union_row)
                                      : ResolveVehicleUnionRow(formation->source_title,
                                                               slot.source_target_id, union_row);
            if (!resolved) {
                AIO_LOG_ERROR("[ShadowTable] Formation %u row %zu source vehicle %s:%u has no union row; keeping the pack-declared native token %u",
                              formation->host_token, i, formation->source_title.c_str(),
                              slot.source_target_id, slot.target_slot);
                ++unresolved_leaves;
                continue;
            }
            const uint64_t old_key = (static_cast<uint64_t>(4) << 32) |
                                     static_cast<uint64_t>(slot.target_slot);
            const auto weapons = m_unit_weapon_map.find(old_key);
            if (weapons != m_unit_weapon_map.end()) {
                const uint64_t new_key = (static_cast<uint64_t>(4) << 32) |
                                         static_cast<uint64_t>(union_row);
                m_unit_weapon_map[new_key] = weapons->second;
            }
            slot.target_slot = union_row;
            formation->Payload()->fields.sub_units[i].fid = union_row;
            ++resolved_leaves;
        }
    }

    // tag-3 deliverable candidates: same resolution, written into the native
    // child token of the private pool row.
    size_t resolved_candidates = 0;
    size_t unresolved_candidates = 0;
    for (auto& kv : m_shadow_pool_entries) {
        ShadowPoolEntry& entry = kv.second;
        if (entry.source_title.empty()) continue;
        ShadowPool& pool = *entry.Payload();
        for (size_t i = 0; i < 8; ++i) {
            const uint32_t source_vehicle_id = entry.candidate_source_ids[i];
            if (source_vehicle_id == 0) continue;
            uint32_t union_row = 0;
            const bool resolved = !entry.key.pack_scope.empty()
                                      ? ResolveVehicleUnionRowInPack(entry.key.pack_scope,
                                                                     source_vehicle_id, union_row)
                                      : ResolveVehicleUnionRow(entry.source_title,
                                                               source_vehicle_id, union_row);
            if (!resolved) {
                AIO_LOG_ERROR("[ShadowTable] Pool (%s:%u) candidate %zu source vehicle %s:%u has no union row; candidate keeps its declared token %d",
                              entry.key.pack_scope.c_str(), entry.key.source_pool_slot, i,
                              entry.source_title.c_str(), source_vehicle_id,
                              pool.candidates[i].child_token);
                ++unresolved_candidates;
                continue;
            }
            pool.candidates[i].child_token = static_cast<int32_t>(union_row);
            ++resolved_candidates;
        }
    }

    AIO_LOG_INFO("[ShadowTable] Vehicle union rows: %zu converted rows (union rows %u..%u), %zu tag4 leaf/leaves resolved (%zu unresolved), %zu pool candidate(s) resolved (%zu unresolved)",
                 m_source_shadow_vehicle_records.size(), NATIVE_VEHICLE_ROW_COUNT,
                 m_vehicle_union_row_count == 0 ? NATIVE_VEHICLE_ROW_COUNT
                                                : m_vehicle_union_row_count - 1,
                 resolved_leaves, unresolved_leaves,
                 resolved_candidates, unresolved_candidates);
    return true;
}

const std::string& ShadowTable::GetVehicleDisplayName(uint32_t slot_or_union_row) const {
    static const std::string s_empty = "";
    const ShadowVehicleRecord* rec = FindVehicleByVirtualSlot(slot_or_union_row);
    if (!rec) rec = FindVehicleByUnionRow(slot_or_union_row);
    if (rec && !rec->display_name.empty()) {
        return rec->display_name;
    }
    return s_empty;
}

// FUN_00727a60 writes TOENode+0x24 as a 4-bit value: clamp(node+0x24 - 2, 0, 15).
// FUN_00728160 (v0x83+) restores code 0 as 0 and nonzero codes as code+2.
// The resulting persisted value is therefore 0 for raw 0..2, raw for 3..17,
// and 17 above that range. Compare both forms because an editor-created node
// has the raw value before serialization while a loaded node has the canonical
// decoded value. This is only a lookup equivalence; it never writes node state.
static uint32_t CanonicalPersistedToeParam2(uint32_t value) {
    if (value <= 2) return 0;
    return value > 17 ? 17 : value;
}

bool ShadowTable::ResolveShadowPersonnelContext(
    const void* toe_node,
    ShadowPersonnelSourceContext& context,
    const char** failure_reason) const {
    context = ShadowPersonnelSourceContext{};
    if (failure_reason) *failure_reason = "null node";
    if (!toe_node) return false;

    const auto* leaf = static_cast<const uint8_t*>(toe_node);
    const uint32_t leaf_type = *reinterpret_cast<const uint32_t*>(leaf + 0x08);
    if (failure_reason) *failure_reason = "node is not a personnel leaf";
    if (leaf_type != 5 && leaf_type != 6) return false;

    const uint32_t host_target_slot = *reinterpret_cast<const uint32_t*>(leaf + 0x0C);
    const uint32_t param1 = *reinterpret_cast<const uint32_t*>(leaf + 0x18);
    const uint32_t param2 = *reinterpret_cast<const uint32_t*>(leaf + 0x24);
    uintptr_t parent = *reinterpret_cast<const uintptr_t*>(leaf + 0x2C);

    for (size_t depth = 0; parent != 0 && depth < 32; ++depth) {
        const auto* parent_node = reinterpret_cast<const uint8_t*>(parent);
        if (*reinterpret_cast<const uint32_t*>(parent_node + 0x08) == 2) {
            const uint32_t formation_slot =
                *reinterpret_cast<const uint32_t*>(parent_node + 0x0C);
            const ShadowFormation* formation = FindByVirtualSlot(formation_slot);
            if (formation) {
                const SubUnitSlot* matched = nullptr;
                size_t tuple_match_count = 0;
                for (const auto& row : formation->sub_units) {
                    if (row.type_tag == leaf_type &&
                        row.target_slot == host_target_slot &&
                        row.param1 == param1 &&
                        (row.param2 == param2 ||
                         CanonicalPersistedToeParam2(row.param2) == param2)) {
                        matched = &row;
                        ++tuple_match_count;
                    }
                }

                if (tuple_match_count == 0) {
                    if (failure_reason) {
                        *failure_reason =
                            "no personnel row matches the nearest shadow formation and TOENode fields";
                    }
                    return false;
                }
                if (tuple_match_count != 1) {
                    if (failure_reason) {
                        *failure_reason = "multiple personnel rows match this TOENode";
                    }
                    return false;
                }
                if (!matched->has_source_target_id) {
                    if (failure_reason) {
                        *failure_reason = "matching personnel row has no explicit source_target_id";
                    }
                    return false;
                }
                if (formation->source_title.empty()) {
                    if (failure_reason) {
                        *failure_reason = "matching shadow formation has an empty source_title";
                    }
                    return false;
                }

                context.source_title = formation->source_title;
                context.source_domain = leaf_type == 5
                                            ? ShadowPersonnelSourceDomain::Squad
                                            : ShadowPersonnelSourceDomain::Team;
                context.source_target_id = matched->source_target_id;
                context.host_target_slot = host_target_slot;
                context.formation_virtual_slot = formation_slot;
                context.source_slot_index = matched->slot_index;
                context.has_source_target_id = true;
                context.source_param1 = matched->source_param1;
                context.has_source_param1 = matched->has_source_param1;
                if (failure_reason) *failure_reason = nullptr;
                return true;
            }
        }
        parent = *reinterpret_cast<const uintptr_t*>(parent_node + 0x2C);
    }

    if (failure_reason) {
        *failure_reason = "no registered shadow formation found in the personnel leaf parent chain";
    }
    return false;
}

// ----------------------------------------------------------------------------
// tag3 equipment-option pool: three identity layers and contiguous Pool Table Union (0x00AE0770, stride 0xD0)
// ----------------------------------------------------------------------------
bool ShadowTable::RegisterHostEquivalentPool(const std::string& pack_scope,
                                             uint32_t source_pool_slot,
                                             uint32_t host_slot) {
    if (pack_scope.empty() || source_pool_slot == 0 || source_pool_slot > 65535 ||
        host_slot == 0 || host_slot > NATIVE_MAX_POOL_SLOT) {
        AIO_LOG_ERROR("[ShadowTable] RegisterHostEquivalentPool rejected: pack='%s' source_slot=%u -> host_slot=%u out of range",
                      pack_scope.c_str(), source_pool_slot, host_slot);
        return false;
    }
    const PoolIdentityKey key{pack_scope, source_pool_slot};
    if (m_host_equivalent_pool_slots.find(key) != m_host_equivalent_pool_slots.end() ||
        m_shadow_pool_entries.find(key) != m_shadow_pool_entries.end()) {
        AIO_LOG_ERROR("[ShadowTable] RegisterHostEquivalentPool rejected: pack='%s' source slot %u already registered",
                      pack_scope.c_str(), source_pool_slot);
        return false;
    }
    m_host_equivalent_pool_slots.emplace(key, host_slot);
    return true;
}

int ShadowTable::FindHostEquivalentPoolSlot(const std::string& pack_scope,
                                            uint32_t source_pool_slot) const {
    const auto it = m_host_equivalent_pool_slots.find(PoolIdentityKey{pack_scope, source_pool_slot});
    return it != m_host_equivalent_pool_slots.end() ? static_cast<int>(it->second) : -1;
}

bool ShadowTable::IsHostEquivalentHostSlot(uint32_t host_slot) const {
    if (host_slot == 0 || host_slot > NATIVE_MAX_POOL_SLOT) return false;
    for (const auto& entry : m_host_equivalent_pool_slots) {
        if (entry.second == host_slot) return true;
    }
    return false;
}

bool ShadowTable::HasPoolRemap(const std::string& pack_scope, uint32_t source_pool_slot) const {
    const PoolIdentityKey key{pack_scope, source_pool_slot};
    return m_host_equivalent_pool_slots.find(key) != m_host_equivalent_pool_slots.end() ||
           m_shadow_pool_entries.find(key) != m_shadow_pool_entries.end();
}

void ShadowTable::SetHostPoolTokens(const uint32_t* tokens, size_t count) {
    m_host_pool_tokens.clear();
    m_host_pool_tokens_ready = false;
    // Accept only a complete snapshot: the host pool table always has 120 slots; any missing entry means the read failed.
    if (!tokens || count != NATIVE_POOL_SLOT_COUNT) return;
    for (size_t i = 0; i < count; ++i) {
        const uint32_t low = tokens[i] & 0xFFFFu;
        if (low != 0) m_host_pool_tokens.insert(low);
    }
    m_host_pool_tokens_ready = true;
}

bool ShadowTable::IsHostPoolToken(uint32_t token) const {
    return m_host_pool_tokens.find(token & 0xFFFFu) != m_host_pool_tokens.end();
}

bool ShadowTable::RegisterShadowPoolRecord(const PoolIdentityKey& key,
                                           uint32_t persistent_token,
                                           const ShadowPool& pool,
                                           const uint32_t* candidate_source_ids,
                                           const std::string& source_title,
                                           uint32_t pack_ordinal,
                                           bool has_declared_name,
                                           const std::string& declared_name,
                                           const ShadowPoolPersonnelSource* personnel_sources,
                                           const ShadowPoolFormationSource* formation_sources,
                                           const ShadowPoolSupportSource* support_sources) {
    if (key.pack_scope.empty() || key.source_pool_slot == 0 || key.source_pool_slot > 65535) {
        AIO_LOG_ERROR("[ShadowTable] RegisterShadowPoolRecord rejected: invalid key (pack='%s', slot=%u)",
                      key.pack_scope.c_str(), key.source_pool_slot);
        return false;
    }
    if (m_host_equivalent_pool_slots.find(key) != m_host_equivalent_pool_slots.end() ||
        m_shadow_pool_entries.find(key) != m_shadow_pool_entries.end()) {
        AIO_LOG_ERROR("[ShadowTable] RegisterShadowPoolRecord rejected: pack '%s' declares source slot %u twice",
                      key.pack_scope.c_str(), key.source_pool_slot);
        return false;
    }
    if (source_title.empty()) {
        AIO_LOG_ERROR("[ShadowTable] RegisterShadowPoolRecord rejected: (%s:%u) has no source title",
                      key.pack_scope.c_str(), key.source_pool_slot);
        return false;
    }
    if (persistent_token == 0 || persistent_token > 0x7FFFu) {
        AIO_LOG_ERROR("[ShadowTable] RegisterShadowPoolRecord rejected: (%s:%u) persistent token %u outside [1, 0x7FFF]",
                      key.pack_scope.c_str(), key.source_pool_slot, persistent_token);
        return false;
    }
    if (!m_host_pool_tokens_ready) {
        AIO_LOG_ERROR("[ShadowTable] RegisterShadowPoolRecord rejected: host pool token snapshot is incomplete for (%s:%u)",
                      key.pack_scope.c_str(), key.source_pool_slot);
        return false;
    }
    if (IsHostPoolToken(persistent_token)) {
        AIO_LOG_ERROR("[ShadowTable] RegisterShadowPoolRecord rejected: persistent token %u for (%s:%u) collides with a live host pool token",
                      persistent_token, key.pack_scope.c_str(), key.source_pool_slot);
        return false;
    }
    // External invariant: persistent_token must be permanently unique per logical identity
    // and never reused across packs. Current-set uniqueness catches loaded collisions early;
    // multi-pack installations must configure non-overlapping pool_token_base or persistent_token.
    for (const auto& existing : m_shadow_pool_entries) {
        if (existing.second.persistent_token == persistent_token) {
            AIO_LOG_ERROR("[ShadowTable] RegisterShadowPoolRecord rejected: persistent token %u for (%s:%u) collides with (%s:%u); "
                          "configure non-overlapping manifest pool_token_base or pools.json persistent_token",
                          persistent_token, key.pack_scope.c_str(), key.source_pool_slot,
                          existing.first.pack_scope.c_str(), existing.first.source_pool_slot);
            return false;
        }
    }

    for (size_t i = 0; i < 8; ++i) {
        const auto& candidate = pool.candidates[i];
        if (candidate.child_type != 3) continue;
        if (candidate.child_token <= 0 ||
            static_cast<uint32_t>(candidate.child_token) > 65535) {
            AIO_LOG_ERROR("[ShadowTable] RegisterShadowPoolRecord rejected: nested tag3 candidate %zu in (%s:%u) has invalid target pool slot",
                          i, key.pack_scope.c_str(), key.source_pool_slot);
            return false;
        }
        if (static_cast<uint32_t>(candidate.child_token) == key.source_pool_slot) {
            AIO_LOG_ERROR("[ShadowTable] RegisterShadowPoolRecord rejected: nested tag3 candidate %zu in (%s:%u) names its own pool",
                          i, key.pack_scope.c_str(), key.source_pool_slot);
            return false;
        }
    }

    const size_t deliverable = GetShadowPoolDeliverableCount(pool);
    for (size_t i = 0; i < deliverable; ++i) {
        const auto& candidate = pool.candidates[i];
        if (candidate.child_type == 2) {
            if (!formation_sources || formation_sources[i].child_type != 2 ||
                formation_sources[i].candidate_slot != i ||
                formation_sources[i].source_formation_token == 0) {
                AIO_LOG_ERROR("[ShadowTable] RegisterShadowPoolRecord rejected: type-2 candidate %zu in (%s:%u) lacks source formation identity",
                              i, key.pack_scope.c_str(), key.source_pool_slot);
                return false;
            }
            if (candidate.child_token != 0) {
                AIO_LOG_ERROR("[ShadowTable] RegisterShadowPoolRecord rejected: type-2 candidate %zu in (%s:%u) declares pre-union token %d",
                              i, key.pack_scope.c_str(), key.source_pool_slot, candidate.child_token);
                return false;
            }
        } else if (candidate.child_type == 9) {
            if (!support_sources || support_sources[i].child_type != 9 ||
                support_sources[i].candidate_slot != i ||
                support_sources[i].source_support_id == 0) {
                AIO_LOG_ERROR("[ShadowTable] RegisterShadowPoolRecord rejected: type-9 candidate %zu in (%s:%u) lacks source support identity",
                              i, key.pack_scope.c_str(), key.source_pool_slot);
                return false;
            }
            if (candidate.child_token != 0) {
                AIO_LOG_ERROR("[ShadowTable] RegisterShadowPoolRecord rejected: type-9 candidate %zu in (%s:%u) declares pre-union token %d",
                              i, key.pack_scope.c_str(), key.source_pool_slot, candidate.child_token);
                return false;
            }
        }
    }
    for (size_t i = 0; i < 8; ++i) {
        if (formation_sources && formation_sources[i].child_type == 2 &&
            (i >= deliverable || pool.candidates[i].child_type != 2)) {
            AIO_LOG_ERROR("[ShadowTable] RegisterShadowPoolRecord rejected: formation source slot %zu in (%s:%u) does not name a type-2 candidate",
                          i, key.pack_scope.c_str(), key.source_pool_slot);
            return false;
        }
        if (support_sources && support_sources[i].child_type == 9 &&
            (i >= deliverable || pool.candidates[i].child_type != 9)) {
            AIO_LOG_ERROR("[ShadowTable] RegisterShadowPoolRecord rejected: support source slot %zu in (%s:%u) does not name a type-9 candidate",
                          i, key.pack_scope.c_str(), key.source_pool_slot);
            return false;
        }
    }

    ShadowPoolEntry entry;
    entry.key = key;
    entry.source_title = source_title;
    entry.persistent_token = persistent_token;
    entry.union_row = 0;
    entry.has_declared_name = has_declared_name;
    entry.declared_name = has_declared_name ? declared_name : std::string{};
    entry.pack_ordinal = pack_ordinal;
    for (size_t c = 0; c < 8; ++c) {
        if (pool.candidates[c].child_type == 3) {
            entry.nested_source_targets[c] = static_cast<uint32_t>(pool.candidates[c].child_token);
        }
    }
    if (candidate_source_ids) {
        std::copy(candidate_source_ids, candidate_source_ids + 8, entry.candidate_source_ids.begin());
    }
    if (personnel_sources) {
        std::copy(personnel_sources, personnel_sources + 8, entry.personnel_sources.begin());
    }
    if (formation_sources) {
        std::copy(formation_sources, formation_sources + 8, entry.formation_sources.begin());
    }
    if (support_sources) {
        std::copy(support_sources, support_sources + 8, entry.support_sources.begin());
    }
    m_shadow_pool_entries.emplace(key, std::move(entry));
    return true;
}

ShadowPool* ShadowTable::ShadowPoolEntry::Payload() const {
    uint32_t stride = 0;
    uint8_t* bytes = CanonicalTables::Instance().MutableRowBytes(handle, &stride);
    return stride == POOL_RECORD_STRIDE ? reinterpret_cast<ShadowPool*>(bytes) : nullptr;
}

bool ShadowTable::PrepareCanonicalPoolRows() {
    for (auto& item : m_shadow_pool_entries) {
        ShadowPoolEntry& entry = item.second;
        uint8_t* bytes = ResolveCanonicalPrivateRow(
            TableId::kPool, entry.pack_ordinal, entry.key.source_pool_slot,
            POOL_RECORD_STRIDE, entry.handle);
        if (!bytes) return false;
        const ShadowPool& pool = *reinterpret_cast<const ShadowPool*>(bytes);
        if (pool.slot_index != static_cast<int32_t>(entry.key.source_pool_slot) ||
            pool.token != static_cast<int32_t>(entry.persistent_token)) {
            AIO_LOG_ERROR("[ShadowTable] Canonical pool %s:%u header disagrees with identity",
                          entry.key.pack_scope.c_str(), entry.key.source_pool_slot);
            return false;
        }
    }
    return true;
}

bool ShadowTable::ResolveShadowPoolNestedCandidates() {
    // Validate nested tag3 references inside the owning pack's pack_scope and derive
    // B17 candidate preview text. Actual union_row binding for nested tag3 child_tokens
    // is performed by PreparePoolUnionRows once deterministic union ordinals are assigned.
    size_t nested = 0;
    for (const auto& kv : m_shadow_pool_entries) {
        const ShadowPoolEntry& entry = kv.second;
        for (size_t i = 0; i < 8; ++i) {
            const ShadowPoolCandidate& candidate = entry.Payload()->candidates[i];
            if (candidate.child_type != 3) continue;
            const uint32_t source_target = entry.nested_source_targets[i];
            if (!HasPoolRemap(entry.key.pack_scope, source_target)) {
                AIO_LOG_ERROR("[ShadowTable] Pool (%s:%u) nested candidate %zu names source pool slot %u, "
                              "which that pack registers neither as a shadow pool nor as a host-equivalent pool",
                              entry.key.pack_scope.c_str(), entry.key.source_pool_slot, i, source_target);
                return false;
            }
            if (source_target == entry.key.source_pool_slot) {
                AIO_LOG_ERROR("[ShadowTable] Pool (%s:%u) nested candidate %zu resolves to itself",
                              entry.key.pack_scope.c_str(), entry.key.source_pool_slot, i);
                return false;
            }
            ++nested;
        }
    }
    if (nested != 0) {
        AIO_LOG_INFO("[ShadowTable] Pool nested tag3 candidates: %zu reference(s) validated within pack scope",
                     nested);
    }
    BuildShadowPoolPreviewTexts();
    return true;
}

// --- B17 candidate preview ---------------------------------------------------
namespace {
constexpr size_t kPreviewMaxShownNames = 3;
constexpr size_t kPreviewPrefixLen = sizeof(" (candidates: ") - 1;
constexpr size_t kPreviewSeparatorLen = sizeof(" / ") - 1;
constexpr size_t kPreviewSuffixLen = 1;
constexpr size_t kPreviewMaxDepth = 8;
} // namespace

bool ShadowTable::CollectShadowPoolPreviewNames(const PoolIdentityKey& key,
                                               std::vector<PoolIdentityKey>& path,
                                               std::vector<const char*>& names,
                                               std::string& failure) const {
    if (path.size() >= kPreviewMaxDepth) {
        failure = "nested depth limit reached";
        return false;
    }
    for (const PoolIdentityKey& visited : path) {
        if (visited == key) {
            failure = "nested candidate cycle";
            return false;
        }
    }
    const auto pool_it = m_shadow_pool_entries.find(key);
    if (pool_it == m_shadow_pool_entries.end()) {
        failure = "nested target is not a registered private pack pool";
        return false;
    }
    const ShadowPoolEntry& entry = pool_it->second;
    const ShadowPool& pool = *entry.Payload();
    const size_t deliverable = GetShadowPoolDeliverableCount(pool);
    path.push_back(key);
    bool ok = true;
    for (size_t i = 0; i < deliverable && ok; ++i) {
        const ShadowPoolCandidate& candidate = pool.candidates[i];
        if (candidate.child_type == 4) {
            const uint32_t source_vehicle_id = entry.candidate_source_ids[i];
            const ShadowVehicleRecord* record =
                (source_vehicle_id == 0 || entry.key.pack_scope.empty())
                    ? nullptr
                    : FindVehicleBySourceIdInPack(entry.key.pack_scope, source_vehicle_id);
            if (record == nullptr || record->display_name.empty()) {
                failure = "candidate slot " + std::to_string(i) + " has no resolved vehicle name";
                ok = false;
                break;
            }
            const char* name = record->display_name.c_str();
            bool duplicate = false;
            for (const char* existing : names) {
                if (strcmp(existing, name) == 0) {
                    duplicate = true;
                    break;
                }
            }
            if (!duplicate) names.push_back(name);
        } else if (candidate.child_type == 3) {
            const uint32_t target_source = static_cast<uint32_t>(candidate.child_token);
            // If PreparePoolUnionRows already rebound child_token to union_row, resolve back to key.
            PoolIdentityKey next_key{key.pack_scope, target_source};
            if (target_source >= NATIVE_POOL_ROW_COUNT) {
                const size_t idx = target_source - NATIVE_POOL_ROW_COUNT;
                if (idx < m_pool_keys_by_union_row.size()) {
                    next_key = m_pool_keys_by_union_row[idx];
                }
            }
            ok = CollectShadowPoolPreviewNames(next_key, path, names, failure);
        }
    }
    path.pop_back();
    return ok;
}

void ShadowTable::BuildShadowPoolPreviewTexts() {
    if (m_shadow_pool_entries.empty()) return;
    std::vector<PoolIdentityKey> path;
    std::vector<const char*> names;
    std::string failure;
    size_t built = 0;
    for (auto& kv : m_shadow_pool_entries) {
        ShadowPoolEntry& entry = kv.second;
        entry.preview_text.clear();
        if (!entry.has_declared_name || entry.declared_name.empty()) continue;
        path.clear();
        names.clear();
        failure.clear();
        if (!CollectShadowPoolPreviewNames(entry.key, path, names, failure)) {
            AIO_LOG_WARN("[ShadowTable] Pool (%s:%u) candidate preview withheld: %s; row keeps declared text",
                         entry.key.pack_scope.c_str(), entry.key.source_pool_slot, failure.c_str());
            continue;
        }
        if (names.empty()) continue;
        const size_t shown = names.size() < kPreviewMaxShownNames ? names.size() : kPreviewMaxShownNames;
        const size_t hidden = names.size() - shown;
        size_t bytes = entry.declared_name.size() + kPreviewPrefixLen + kPreviewSuffixLen;
        for (size_t i = 0; i < shown; ++i) {
            bytes += strlen(names[i]);
            if (i != 0) bytes += kPreviewSeparatorLen;
        }
        if (hidden != 0) {
            bytes += kPreviewSeparatorLen + 1;
            for (size_t n = hidden; n != 0; n /= 10) ++bytes;
        }
        std::string text;
        text.reserve(bytes);
        text.append(entry.declared_name);
        text.append(" (candidates: ");
        for (size_t i = 0; i < shown; ++i) {
            if (i != 0) text.append(" / ");
            text.append(names[i]);
        }
        if (hidden != 0) {
            text.append(" / +");
            text.append(std::to_string(hidden));
        }
        text.push_back(')');
        entry.preview_text.swap(text);
        ++built;
        AIO_LOG_INFO("[ShadowTable] Pool (%s:%u) candidate preview: %s",
                     entry.key.pack_scope.c_str(), entry.key.source_pool_slot,
                     entry.preview_text.c_str());
    }
    if (built != 0) {
        AIO_LOG_INFO("[ShadowTable] Pool candidate previews built: %zu row(s)", built);
    }
}

bool ShadowTable::ResolveShadowPoolPersonnelCandidates() {
    size_t resolved = 0;
    for (auto& kv : m_shadow_pool_entries) {
        ShadowPoolEntry& entry = kv.second;
        ShadowPool& pool = *entry.Payload();
        for (size_t i = 0; i < 8; ++i) {
            const ShadowPoolPersonnelSource& source = entry.personnel_sources[i];
            if (source.child_type == 0) continue;
            if (source.child_type != 5 && source.child_type != 6) {
                AIO_LOG_ERROR("[ShadowTable] Pool (%s:%u) candidate %zu has unsupported personnel child_type %u",
                              entry.key.pack_scope.c_str(), entry.key.source_pool_slot, i, source.child_type);
                return false;
            }
            if (pool.candidates[i].child_type != static_cast<int32_t>(source.child_type)) {
                AIO_LOG_ERROR("[ShadowTable] Pool (%s:%u) candidate %zu child_type %d disagrees with personnel source type %u",
                              entry.key.pack_scope.c_str(), entry.key.source_pool_slot, i,
                              pool.candidates[i].child_type, source.child_type);
                return false;
            }
            uint32_t union_row = 0;
            const bool ok = source.child_type == 5
                ? ResolvePersonnelSquadUnionRowInPack(entry.key.pack_scope,
                                                      source.source_target_id, union_row)
                : ResolveCrewTemplateUnionRowInPack(entry.key.pack_scope,
                                                    source.source_target_id, union_row);
            if (!ok) {
                AIO_LOG_ERROR("[ShadowTable] Pool (%s:%u) candidate %zu source %s:%u has no shipped %s row",
                              entry.key.pack_scope.c_str(), entry.key.source_pool_slot, i,
                              entry.source_title.c_str(), source.source_target_id,
                              source.child_type == 5 ? "squad" : "crew-template");
                return false;
            }
            pool.candidates[i].child_token = static_cast<int32_t>(union_row);
            ++resolved;
        }
    }
    if (resolved != 0) {
        AIO_LOG_INFO("[ShadowTable] Pool personnel candidates: %zu type-5/type-6 candidate(s) resolved", resolved);
    }
    return true;
}

bool ShadowTable::ResolveShadowFormationVirtualSlot(const std::string& source_title,
                                                    uint32_t source_formation_token,
                                                    uint32_t& virtual_slot) const {
    virtual_slot = 0;
    if (source_title.empty() || source_formation_token == 0) return false;
    bool found = false;
    uint32_t resolved = 0;
    for (const ShadowFormation* formation : m_records) {
        if (!formation) continue;
        if (formation->source_title != source_title) continue;
        if (static_cast<uint32_t>(formation->source_token) != source_formation_token) continue;
        if (found && resolved != formation->virtual_slot_index) {
            AIO_LOG_ERROR("[ShadowTable] source formation token %u is ambiguous under title %s: virtual slots %u and %u",
                          source_formation_token, source_title.c_str(), resolved, formation->virtual_slot_index);
            return false;
        }
        found = true;
        resolved = formation->virtual_slot_index;
    }
    if (!found) return false;
    virtual_slot = resolved;
    return true;
}

bool ShadowTable::ResolveShadowFormationVirtualSlotInPack(const std::string& pack_scope,
                                                          uint32_t source_formation_token,
                                                          uint32_t& virtual_slot) const {
    virtual_slot = 0;
    if (pack_scope.empty() || source_formation_token == 0) return false;
    bool found = false;
    uint32_t resolved = 0;
    for (const ShadowFormation* formation : m_records) {
        if (!formation) continue;
        if (formation->pack_scope != pack_scope) continue;
        if (static_cast<uint32_t>(formation->source_token) != source_formation_token) continue;
        if (found && resolved != formation->virtual_slot_index) {
            AIO_LOG_ERROR("[ShadowTable] source formation token %u is ambiguous in pack %s: virtual slots %u and %u",
                          source_formation_token, pack_scope.c_str(), resolved, formation->virtual_slot_index);
            return false;
        }
        found = true;
        resolved = formation->virtual_slot_index;
    }
    if (!found) return false;
    virtual_slot = resolved;
    return true;
}

bool ShadowTable::ResolveShadowPoolFormationAndSupportCandidates() {
    size_t formations = 0;
    size_t supports = 0;
    for (auto& kv : m_shadow_pool_entries) {
        ShadowPoolEntry& entry = kv.second;
        ShadowPool& pool = *entry.Payload();
        for (size_t i = 0; i < 8; ++i) {
            const ShadowPoolFormationSource& source = entry.formation_sources[i];
            if (source.child_type == 0) {
                if (pool.candidates[i].child_type == 2) {
                    AIO_LOG_ERROR("[ShadowTable] Pool (%s:%u) type-2 candidate %zu has no source formation identity",
                                  entry.key.pack_scope.c_str(), entry.key.source_pool_slot, i);
                    return false;
                }
            } else {
                if (source.child_type != 2 || pool.candidates[i].child_type != 2 ||
                    source.candidate_slot != i) {
                    AIO_LOG_ERROR("[ShadowTable] Pool (%s:%u) candidate %zu type-2 source identity mismatch",
                                  entry.key.pack_scope.c_str(), entry.key.source_pool_slot, i);
                    return false;
                }
                uint32_t virtual_slot = 0;
                if (!ResolveShadowFormationVirtualSlotInPack(entry.key.pack_scope,
                                                             source.source_formation_token,
                                                             virtual_slot)) {
                    AIO_LOG_ERROR("[ShadowTable] Pool (%s:%u) type-2 candidate %zu source formation %u has no registered shadow formation in pack",
                                  entry.key.pack_scope.c_str(), entry.key.source_pool_slot, i,
                                  source.source_formation_token);
                    return false;
                }
                pool.candidates[i].child_token = static_cast<int32_t>(virtual_slot);
                ++formations;
            }

            const ShadowPoolSupportSource& ssource = entry.support_sources[i];
            if (ssource.child_type == 0) {
                if (pool.candidates[i].child_type == 9) {
                    AIO_LOG_ERROR("[ShadowTable] Pool (%s:%u) type-9 candidate %zu has no source support identity",
                                  entry.key.pack_scope.c_str(), entry.key.source_pool_slot, i);
                    return false;
                }
            } else {
                if (ssource.child_type != 9 || pool.candidates[i].child_type != 9 ||
                    ssource.candidate_slot != i) {
                    AIO_LOG_ERROR("[ShadowTable] Pool (%s:%u) candidate %zu type-9 source identity mismatch",
                                  entry.key.pack_scope.c_str(), entry.key.source_pool_slot, i);
                    return false;
                }
                uint32_t selector_row = 0;
                if (!ResolvePersonnelSupportSelectorUnionRow(entry.source_title,
                                                             ssource.source_support_id,
                                                             selector_row)) {
                    AIO_LOG_ERROR("[ShadowTable] Pool (%s:%u) type-9 candidate %zu source %s:%u has no shipped support selector row",
                                  entry.key.pack_scope.c_str(), entry.key.source_pool_slot, i,
                                  entry.source_title.c_str(), ssource.source_support_id);
                    return false;
                }
                pool.candidates[i].child_token = static_cast<int32_t>(selector_row);
                ++supports;
            }
        }
    }
    if (formations != 0 || supports != 0) {
        AIO_LOG_INFO("[ShadowTable] Pool formation/support candidates: %zu type-2 and %zu type-9 resolved",
                     formations, supports);
    }
    return true;
}

bool ShadowTable::PreparePoolUnionRows(uintptr_t host_base) {
    m_pool_union_row_by_key.clear();
    m_pool_keys_by_union_row.clear();
    m_prepared_pool_union_meta.clear();
    m_pool_union_row_by_token.clear();
    m_pool_union_installed = false;

    for (auto& kv : m_shadow_pool_entries) {
        kv.second.union_row = 0;
    }

    if (m_shadow_pool_entries.empty()) {
        for (ShadowFormation* formation : m_records) {
            if (!formation) continue;
            for (size_t i = 0; i < formation->sub_units.size() && i < 17; ++i) {
                const SubUnitSlot& su = formation->sub_units[i];
                if (su.type_tag != 3) continue;
                uint32_t resolved = 0;
                if (!ResolvePoolUnionRow(formation->pack_scope, su.target_slot, resolved)) {
                    AIO_LOG_ERROR("[ShadowTable] PreparePoolUnionRows: formation %u (%s) tag3 pool %u unresolved",
                                  formation->host_token, formation->pack_scope.c_str(), su.target_slot);
                    return false;
                }
                formation->Payload()->fields.sub_units[i].fid = resolved;
            }
        }
        return true;
    }

    if (host_base == 0) {
        AIO_LOG_ERROR("[ShadowTable] PreparePoolUnionRows requires a valid host base");
        return false;
    }
    if (!m_host_pool_tokens_ready) {
        AIO_LOG_ERROR("[ShadowTable] PreparePoolUnionRows aborted: 120-row host pool token snapshot unavailable");
        return false;
    }
    MaterializeSpan span{};
    if (!CanonicalTables::Instance().SpanFor(TableId::kPool, &span) ||
        !span.bytes || span.stride != POOL_RECORD_STRIDE ||
        span.private_row0 != NATIVE_POOL_ROW_COUNT ||
        span.private_rows != m_shadow_pool_entries.size()) return false;

    // Snapshot pre-union source targets on nested tag3 edges so repeated calls stay idempotent.
    std::vector<ShadowPoolEntry*> sorted;
    sorted.reserve(m_shadow_pool_entries.size());
    for (auto& kv : m_shadow_pool_entries) {
        sorted.push_back(&kv.second);
    }
    std::sort(sorted.begin(), sorted.end(), [](const ShadowPoolEntry* a, const ShadowPoolEntry* b) {
        if (a->key.pack_scope != b->key.pack_scope) return a->key.pack_scope < b->key.pack_scope;
        return a->key.source_pool_slot < b->key.source_pool_slot;
    });

    constexpr size_t kMaxUnionRows = 0x7FFFFFFFu / POOL_RECORD_STRIDE - 1u;
    if (NATIVE_POOL_ROW_COUNT + sorted.size() > kMaxUnionRows) {
        AIO_LOG_ERROR("[ShadowTable] PreparePoolUnionRows exceeded maximum union table capacity (%zu private rows)",
                      sorted.size());
        return false;
    }

    // 1. Validate persistent tokens across host + all loaded packs and assign union_row >= 120.
    // External invariant: persistent_token must remain permanently unique per logical identity
    // and never be reused across historical packs; never assign dynamically by load order.
    for (size_t i = 0; i < sorted.size(); ++i) {
        ShadowPoolEntry* entry = sorted[i];
        const uint32_t token = entry->persistent_token;
        if (token == 0 || token > 0x7FFFu) {
            AIO_LOG_ERROR("[ShadowTable] PreparePoolUnionRows: (%s:%u) token %u out of [1, 0x7FFF]",
                          entry->key.pack_scope.c_str(), entry->key.source_pool_slot, token);
            return false;
        }
        if (IsHostPoolToken(token)) {
            AIO_LOG_ERROR("[ShadowTable] PreparePoolUnionRows: (%s:%u) token %u collides with host pool table",
                          entry->key.pack_scope.c_str(), entry->key.source_pool_slot, token);
            return false;
        }
        const auto dup = m_pool_union_row_by_token.find(token);
        if (dup != m_pool_union_row_by_token.end()) {
            const PoolIdentityKey& prev = m_pool_keys_by_union_row[dup->second - NATIVE_POOL_ROW_COUNT];
            AIO_LOG_ERROR("[ShadowTable] PreparePoolUnionRows: persistent token %u collision between (%s:%u) and (%s:%u)",
                          token, prev.pack_scope.c_str(), prev.source_pool_slot,
                          entry->key.pack_scope.c_str(), entry->key.source_pool_slot);
            return false;
        }

        const uint32_t union_row = entry->handle.row;
        if (union_row != NATIVE_POOL_ROW_COUNT + i || !entry->Payload()) return false;
        entry->union_row = union_row;
        entry->Payload()->slot_index = static_cast<int32_t>(union_row);
        entry->Payload()->token = static_cast<int32_t>(token);
        m_pool_union_row_by_key.emplace(entry->key, union_row);
        m_pool_keys_by_union_row.push_back(entry->key);
        m_pool_union_row_by_token.emplace(token, union_row);

        PreparedPoolUnionMeta meta;
        meta.union_row = union_row;
        meta.persistent_token = token;
        meta.pack_scope = entry->key.pack_scope;
        meta.source_title = entry->source_title;
        meta.source_pool_slot = entry->key.source_pool_slot;
        meta.host_name_id = static_cast<uint32_t>(entry->Payload()->name_id);
        meta.flags = static_cast<uint8_t>(static_cast<uint32_t>(entry->Payload()->flags) & 0xFFu);
        meta.declared_name = entry->has_declared_name ? entry->declared_name : std::string{};
        m_prepared_pool_union_meta.push_back(std::move(meta));
    }

    auto abort_pool_union = [&]() -> bool {
        m_pool_union_row_by_key.clear();
        m_pool_keys_by_union_row.clear();
        m_prepared_pool_union_meta.clear();
        m_pool_union_row_by_token.clear();
        return false;
    };

    // 2. Bind nested type-3 pool candidates, verify type-4 source vehicles inside
    //    their owning pack_scope, and bind formation type-3 slots to union_row / host_slot.
    for (size_t i = 0; i < sorted.size(); ++i) {
        ShadowPoolEntry* entry = sorted[i];
        const size_t deliverable = GetShadowPoolDeliverableCount(*entry->Payload());
        for (size_t c = 0; c < deliverable; ++c) {
            ShadowPoolCandidate& cand = entry->Payload()->candidates[c];
            if (cand.child_type == 4 && entry->candidate_source_ids[c] != 0) {
                uint32_t veh_union_row = 0;
                if (!ResolveVehicleUnionRowInPack(entry->key.pack_scope,
                                                  entry->candidate_source_ids[c],
                                                  veh_union_row)) {
                    AIO_LOG_ERROR("[ShadowTable] PreparePoolUnionRows: (%s:%u) candidate %zu source vehicle %u unresolved in pack scope",
                                  entry->key.pack_scope.c_str(), entry->key.source_pool_slot, c,
                                  entry->candidate_source_ids[c]);
                    return abort_pool_union();
                }
                cand.child_token = static_cast<int32_t>(veh_union_row);
                continue;
            }
            if (cand.child_type != 3) continue;
            const uint32_t source_target = entry->nested_source_targets[c];
            uint32_t resolved_row = 0;
            if (!ResolvePoolUnionRow(entry->key.pack_scope, source_target, resolved_row) ||
                resolved_row == entry->union_row) {
                AIO_LOG_ERROR("[ShadowTable] PreparePoolUnionRows: (%s:%u) nested pool slot %u could not resolve cleanly",
                              entry->key.pack_scope.c_str(), entry->key.source_pool_slot, source_target);
                return abort_pool_union();
            }
            cand.child_token = static_cast<int32_t>(resolved_row);
        }
    }
    for (ShadowFormation* formation : m_records) {
        if (!formation) continue;
        for (size_t i = 0; i < formation->sub_units.size() && i < 17; ++i) {
            const SubUnitSlot& su = formation->sub_units[i];
            if (su.type_tag != 3) continue;
            uint32_t resolved_row = 0;
            if (!ResolvePoolUnionRow(formation->pack_scope, su.target_slot, resolved_row)) {
                AIO_LOG_ERROR("[ShadowTable] PreparePoolUnionRows: formation %u (%s) tag3 pool %u unresolved",
                              formation->host_token, formation->pack_scope.c_str(), su.target_slot);
                m_pool_union_row_by_key.clear();
                m_pool_keys_by_union_row.clear();
                m_prepared_pool_union_meta.clear();
                m_pool_union_row_by_token.clear();
                return false;
            }
            formation->Payload()->fields.sub_units[i].fid = resolved_row;
        }
    }

    // 3. Blocker 2: Check complete expandable dependency graph {Formation(virtual_slot), Pool(union_row)}
    //    for mixed cycles (F->P->F, P->P, F->F, P->F) and worst-case pool history chain > 255.
    {
        const size_t F = m_records.size();
        const size_t P = sorted.size();
        const size_t V = F + P;
        std::unordered_map<uint32_t, size_t> form_vertex;
        form_vertex.reserve(F);
        for (size_t fi = 0; fi < F; ++fi) {
            if (m_records[fi]) form_vertex.emplace(m_records[fi]->virtual_slot_index, fi);
        }

        std::vector<std::vector<size_t>> adj(V);
        for (size_t fi = 0; fi < F; ++fi) {
            const ShadowFormation* sf = m_records[fi];
            if (!sf) continue;
            for (const SubUnitSlot& su : sf->sub_units) {
                if (su.count == 0) continue;
                if (su.type_tag == 2) {
                    const auto it = form_vertex.find(su.target_slot);
                    if (it != form_vertex.end()) adj[fi].push_back(it->second);
                } else if (su.type_tag == 3) {
                    uint32_t row = 0;
                    if (ResolvePoolUnionRow(sf->pack_scope, su.target_slot, row) &&
                        row >= NATIVE_POOL_ROW_COUNT) {
                        const size_t p_idx = static_cast<size_t>(row - NATIVE_POOL_ROW_COUNT);
                        if (p_idx < P) adj[fi].push_back(F + p_idx);
                    }
                }
            }
        }
        for (size_t pi = 0; pi < P; ++pi) {
            const ShadowPool& pool = *sorted[pi]->Payload();
            const size_t deliverable = GetShadowPoolDeliverableCount(pool);
            for (size_t c = 0; c < deliverable; ++c) {
                const ShadowPoolCandidate& cand = pool.candidates[c];
                if (cand.child_type == 3 && cand.child_token >= static_cast<int32_t>(NATIVE_POOL_ROW_COUNT)) {
                    const size_t p2 = static_cast<size_t>(cand.child_token - NATIVE_POOL_ROW_COUNT);
                    if (p2 < P) adj[F + pi].push_back(F + p2);
                } else if (cand.child_type == 2 && cand.child_token > 0) {
                    const auto it = form_vertex.find(static_cast<uint32_t>(cand.child_token));
                    if (it != form_vertex.end()) adj[F + pi].push_back(it->second);
                }
            }
        }

        std::vector<uint8_t> color(V, 0);
        std::vector<uint32_t> max_pool_hops(V, 0);
        std::vector<uint32_t> max_mixed_depth(V, 0);
        auto describe_vertex = [&](size_t idx) -> std::string {
            if (idx < F) {
                return "Formation(" + std::to_string(m_records[idx] ? m_records[idx]->virtual_slot_index : 0u) + ")";
            }
            const ShadowPoolEntry* pe = sorted[idx - F];
            return "Pool(" + std::to_string(pe->union_row) + " [" + pe->key.pack_scope + ":" +
                   std::to_string(pe->key.source_pool_slot) + "])";
        };
        struct Frame { size_t v; size_t edge_i; };
        std::vector<Frame> stack;
        for (size_t start = 0; start < V; ++start) {
            if (color[start] != 0) continue;
            color[start] = 1;
            stack.push_back({start, 0});
            while (!stack.empty()) {
                Frame& top = stack.back();
                const size_t u = top.v;
                if (top.edge_i < adj[u].size()) {
                    const size_t w = adj[u][top.edge_i++];
                    if (color[w] == 1) {
                        AIO_LOG_ERROR("[ShadowTable] PreparePoolUnionRows rejected: cycle in mixed expandable graph: %s -> %s",
                                      describe_vertex(u).c_str(), describe_vertex(w).c_str());
                        m_pool_union_row_by_key.clear();
                        m_pool_keys_by_union_row.clear();
                        m_prepared_pool_union_meta.clear();
                        m_pool_union_row_by_token.clear();
                        return false;
                    }
                    if (color[w] == 0) {
                        color[w] = 1;
                        stack.push_back({w, 0});
                    }
                } else {
                    uint32_t child_pool_max = 0;
                    uint32_t child_depth_max = 0;
                    for (size_t w : adj[u]) {
                        if (max_pool_hops[w] > child_pool_max) child_pool_max = max_pool_hops[w];
                        if (1u + max_mixed_depth[w] > child_depth_max) child_depth_max = 1u + max_mixed_depth[w];
                    }
                    max_pool_hops[u] = child_pool_max + (u >= F ? 1u : 0u);
                    max_mixed_depth[u] = child_depth_max;
                    if (max_pool_hops[u] > kMaxPoolWireHistoryLen ||
                        max_mixed_depth[u] > kMaxMixedExpansionDepth) {
                        AIO_LOG_ERROR("[ShadowTable] PreparePoolUnionRows rejected: %s exceeds "
                                      "supported bounds (pool_hops=%u > %u history, depth=%u > %u expansion)",
                                      describe_vertex(u).c_str(), max_pool_hops[u],
                                      kMaxPoolWireHistoryLen, max_mixed_depth[u],
                                      kMaxMixedExpansionDepth);
                        m_pool_union_row_by_key.clear();
                        m_pool_keys_by_union_row.clear();
                        m_prepared_pool_union_meta.clear();
                        m_pool_union_row_by_token.clear();
                        return false;
                    }
                    color[u] = 2;
                    stack.pop_back();
                }
            }
        }
    }

    // The native prefix and private candidates already occupy the canonical span.
    const size_t total_rows = span.private_row0 + span.private_rows;
    m_pool_provenance_slots.assign(sorted.size(), ProvenanceSlot{});
    m_pool_provenance_by_token.clear();
    for (size_t i = 0; i < sorted.size(); ++i) {
        const uint32_t union_row = sorted[i]->handle.row;
        std::string logical_pack_id = sorted[i]->logical_pack_id;
        if (logical_pack_id.empty()) {
            auto pid_it = m_logical_pack_id_by_scope.find(sorted[i]->key.pack_scope);
            logical_pack_id = (pid_it != m_logical_pack_id_by_scope.end())
                                  ? pid_it->second
                                  : sorted[i]->source_title;
        }
        if (i < m_prepared_pool_union_meta.size()) {
            m_prepared_pool_union_meta[i].logical_pack_id = logical_pack_id;
        }
        SourceProvenance prov{};
        prov.logical_pack_id = logical_pack_id;
        prov.pack_scope = sorted[i]->key.pack_scope;
        prov.source_title = sorted[i]->source_title;
        prov.source_id = sorted[i]->key.source_pool_slot;
        prov.union_row = union_row;
        prov.wire_token = sorted[i]->persistent_token;
        prov.has_source_nation = sorted[i]->has_source_nation;
        prov.source_nation = sorted[i]->source_nation;
        m_pool_provenance_slots[i].valid = true;
        m_pool_provenance_slots[i].provenance = prov;
        if (prov.wire_token != 0 && prov.wire_token <= 0xFFFFu) {
            m_pool_provenance_by_token[static_cast<uint16_t>(prov.wire_token)] = prov;
        }
    }

    if (m_has_saved_provenance_hints) {
        RecomputeCrossTableNationProvenance();
    }

    AIO_LOG_INFO("[ShadowTable] Pool union prepared: %zu row(s) (%u native + %zu private, rows %u..%zu)",
                 total_rows, NATIVE_POOL_ROW_COUNT, sorted.size(),
                 NATIVE_POOL_ROW_COUNT, total_rows - 1u);
    return true;
}

const uint8_t* ShadowTable::GetPoolUnionBuffer() const {
    MaterializeSpan span{};
    return CanonicalTables::Instance().SpanFor(TableId::kPool, &span) &&
                   span.bytes && span.private_rows ? span.bytes : nullptr;
}

size_t ShadowTable::GetPoolUnionRowCount() const {
    MaterializeSpan span{};
    return CanonicalTables::Instance().SpanFor(TableId::kPool, &span) &&
                   span.private_rows ? span.private_row0 + span.private_rows : 0;
}

const PreparedPoolUnionMeta* ShadowTable::FindPoolUnionMeta(uint32_t union_row) const {
    if (union_row < NATIVE_POOL_ROW_COUNT) return nullptr;
    const size_t idx = static_cast<size_t>(union_row - NATIVE_POOL_ROW_COUNT);
    return idx < m_prepared_pool_union_meta.size() ? &m_prepared_pool_union_meta[idx] : nullptr;
}

const ShadowPool* ShadowTable::FindShadowPoolByUnionRow(uint32_t union_row) const {
    if (union_row < NATIVE_POOL_ROW_COUNT) return nullptr;
    const size_t idx = static_cast<size_t>(union_row - NATIVE_POOL_ROW_COUNT);
    if (idx >= m_pool_keys_by_union_row.size()) return nullptr;
    const auto it = m_shadow_pool_entries.find(m_pool_keys_by_union_row[idx]);
    return it != m_shadow_pool_entries.end() ? it->second.Payload() : nullptr;
}

bool ShadowTable::ResolvePoolUnionRow(const std::string& pack_scope,
                                      uint32_t source_pool_slot,
                                      uint32_t& out_union_row) const {
    out_union_row = 0;
    const PoolIdentityKey key{pack_scope, source_pool_slot};
    const auto priv = m_pool_union_row_by_key.find(key);
    if (priv != m_pool_union_row_by_key.end()) {
        out_union_row = priv->second;
        return true;
    }
    const auto host = m_host_equivalent_pool_slots.find(key);
    if (host != m_host_equivalent_pool_slots.end()) {
        out_union_row = host->second;
        return true;
    }
    return false;
}

bool ShadowTable::FindPoolUnionRowByToken(uint32_t token, uint32_t& out_union_row) const {
    out_union_row = 0;
    const auto it = m_pool_union_row_by_token.find(token);
    if (it == m_pool_union_row_by_token.end()) return false;
    out_union_row = it->second;
    return true;
}

bool ShadowTable::IsPoolUnionInstalled() const {
    return m_pool_union_installed;
}

void ShadowTable::SetPoolUnionInstalled(bool installed) {
    m_pool_union_installed = installed;
}

size_t ShadowTable::GetShadowPoolDeliverableCount(const ShadowPool& pool) {
    size_t count = 0;
    while (count < 8 && pool.candidates[count].child_type != 0) {
        ++count;
    }
    return count;
}

const int32_t* ShadowTable::GetShadowPoolFlagsPtr(const ShadowPool& pool) {
    return &pool.flags;
}

const std::string& ShadowTable::GetPoolDisplayName(uint32_t union_row) const {
    static const std::string s_empty;
    if (union_row < NATIVE_POOL_ROW_COUNT) return s_empty;
    const size_t idx = static_cast<size_t>(union_row - NATIVE_POOL_ROW_COUNT);
    if (idx >= m_pool_keys_by_union_row.size()) return s_empty;
    const auto it = m_shadow_pool_entries.find(m_pool_keys_by_union_row[idx]);
    return (it != m_shadow_pool_entries.end() && it->second.has_declared_name)
               ? it->second.declared_name
               : s_empty;
}

bool ShadowTable::HasPoolDisplayName(uint32_t union_row) const {
    if (union_row < NATIVE_POOL_ROW_COUNT) return false;
    const size_t idx = static_cast<size_t>(union_row - NATIVE_POOL_ROW_COUNT);
    if (idx >= m_pool_keys_by_union_row.size()) return false;
    const auto it = m_shadow_pool_entries.find(m_pool_keys_by_union_row[idx]);
    return it != m_shadow_pool_entries.end() && it->second.has_declared_name;
}

const std::string& ShadowTable::GetPoolPreviewText(uint32_t union_row) const {
    static const std::string s_empty;
    if (union_row < NATIVE_POOL_ROW_COUNT) return s_empty;
    const size_t idx = static_cast<size_t>(union_row - NATIVE_POOL_ROW_COUNT);
    if (idx >= m_pool_keys_by_union_row.size()) return s_empty;
    const auto it = m_shadow_pool_entries.find(m_pool_keys_by_union_row[idx]);
    return it != m_shadow_pool_entries.end() ? it->second.preview_text : s_empty;
}

const ShadowPool* ShadowTable::FindShadowPoolRecord(uint32_t union_row) const {
    return FindShadowPoolByUnionRow(union_row);
}

const ShadowPool* ShadowTable::FindShadowPoolRecordBySource(const std::string& pack_scope,
                                                            uint32_t source_pool_slot) const {
    const auto it = m_shadow_pool_entries.find(PoolIdentityKey{pack_scope, source_pool_slot});
    return it != m_shadow_pool_entries.end() ? it->second.Payload() : nullptr;
}

const ShadowPool* ShadowTable::FindShadowPoolRecordBySource(uint32_t source_pool_slot) const {
    const ShadowPool* found = nullptr;
    for (const auto& kv : m_shadow_pool_entries) {
        if (kv.first.source_pool_slot != source_pool_slot) continue;
        if (found != nullptr) {
            AIO_LOG_ERROR("[ShadowTable] FindShadowPoolRecordBySource(%u) is ambiguous across packs; pack_scope required",
                          source_pool_slot);
            return nullptr;
        }
        found = kv.second.Payload();
    }
    return found;
}




namespace {

bool ReadU32At(const uint8_t* bytes, size_t size, size_t offset, uint32_t& value) {
    if (!bytes || offset > size || size - offset < sizeof(uint32_t)) return false;
    std::memcpy(&value, bytes + offset, sizeof(value));
    return true;
}

bool WriteU32At(uint8_t* bytes, size_t size, size_t offset, uint32_t value) {
    if (!bytes || offset > size || size - offset < sizeof(uint32_t)) return false;
    std::memcpy(bytes + offset, &value, sizeof(value));
    return true;
}

bool TagOrdinal(uint32_t value, uint32_t base, uint32_t& ordinal) {
    if (value < base || value - base >= PERSONNEL_PRIVATE_ORDINAL_LIMIT) return false;
    ordinal = value - base;
    return true;
}

template <typename Row, typename = void>
struct RowEffectiveScope {
    static std::string Get(const Row& row) { return row.source_title; }
};

template <typename Row>
struct RowEffectiveScope<Row, std::void_t<decltype(std::declval<const Row&>().pack_scope)>> {
    static std::string Get(const Row& row) {
        return EffectivePackScope(row.pack_scope, row.source_title);
    }
};

template <typename Row>
bool SortPersonnelRows(std::vector<Row>& rows) {
    std::sort(rows.begin(), rows.end(), [](const Row& a, const Row& b) {
        if (a.source_title != b.source_title) return a.source_title < b.source_title;
        const std::string sa = RowEffectiveScope<Row>::Get(a);
        const std::string sb = RowEffectiveScope<Row>::Get(b);
        if (sa != sb) return sa < sb;
        return a.descriptor_ordinal < b.descriptor_ordinal;
    });
    for (size_t i = 1; i < rows.size(); ++i) {
        const std::string si = RowEffectiveScope<Row>::Get(rows[i]);
        const std::string sp = RowEffectiveScope<Row>::Get(rows[i - 1]);
        if (si == sp && rows[i].descriptor_ordinal == rows[i - 1].descriptor_ordinal) {
            AIO_LOG_ERROR("[ShadowTable] Personnel private row %s:%u is declared twice",
                          si.c_str(), rows[i].descriptor_ordinal);
            return false;
        }
    }
    return true;
}

} // namespace

bool ShadowTable::AddPersonnelAppearancePrivateSpan(const std::string& source_title,
                                                    uint32_t reserved_private_rows) {
    return AddPersonnelAppearancePrivateSpanInPack(source_title, source_title, source_title,
                                                   reserved_private_rows);
}

bool ShadowTable::AddPersonnelD38PrivateRow(const PersonnelD38PrivateRow& row) {
    if (row.source_title.empty() || row.pack_scope.empty() || row.source_weapon_set_id == 0 ||
        row.descriptor_ordinal >= PERSONNEL_PRIVATE_ORDINAL_LIMIT) {
        AIO_LOG_ERROR("[ShadowTable] Rejected D38 private row: invalid identity "
                      "(title='%s' pack='%s' ordinal=%u weapon-set=%u)",
                      row.source_title.c_str(), row.pack_scope.c_str(), row.descriptor_ordinal,
                      row.source_weapon_set_id);
        return false;
    }
    for (const auto& existing : m_personnel_d38_source_rows) {
        if (existing.pack_scope != row.pack_scope) continue;
        if (existing.descriptor_ordinal == row.descriptor_ordinal) {
            AIO_LOG_ERROR("[ShadowTable] D38 private ordinal %s:%u is declared twice",
                          row.source_title.c_str(), row.descriptor_ordinal);
            return false;
        }
        if (existing.source_weapon_set_id == row.source_weapon_set_id) {
            AIO_LOG_ERROR("[ShadowTable] D38 private source weapon set %s:%u is declared twice",
                          row.source_title.c_str(), row.source_weapon_set_id);
            return false;
        }
    }
    m_personnel_d38_source_rows.push_back(row);
    return true;
}

bool ShadowTable::AddPersonnelD38CombinationPair(const PersonnelD38CombinationPair& pair) {
    if (pair.pack_scope.empty() ||
        pair.combination_selector >= PERSONNEL_D38_COMBINATION_ORDINAL_LIMIT ||
        pair.primary_logical_ordinal == 0 || pair.secondary_logical_ordinal == 0 ||
        pair.primary_persistent_key == 0 || pair.primary_persistent_key > MAX_SIGNED_PRIMARY_KEY ||
        pair.secondary_persistent_key == 0 ||
        pair.secondary_persistent_key > MAX_SIGNED_PRIMARY_KEY ||
        pair.primary_persistent_key == pair.secondary_persistent_key ||
        pair.primary_logical_ordinal == pair.secondary_logical_ordinal) {
        AIO_LOG_ERROR("[ShadowTable] Rejected D38 combination pair: invalid identity "
                      "(pack='%s' selector=%u primary=%u/%u secondary=%u/%u)",
                      pair.pack_scope.c_str(), pair.combination_selector,
                      pair.primary_logical_ordinal, pair.primary_persistent_key,
                      pair.secondary_logical_ordinal, pair.secondary_persistent_key);
        return false;
    }
    for (const auto& existing : m_personnel_d38_combination_pairs) {
        if (existing.pack_scope != pair.pack_scope) continue;
        if (existing.combination_selector != pair.combination_selector) continue;
        if (existing.primary_logical_ordinal == pair.primary_logical_ordinal &&
            existing.secondary_logical_ordinal == pair.secondary_logical_ordinal &&
            existing.primary_persistent_key == pair.primary_persistent_key &&
            existing.secondary_persistent_key == pair.secondary_persistent_key) {
            return true;  // identical duplicate
        }
        AIO_LOG_ERROR("[ShadowTable] D38 combination selector %u is declared twice in pack '%s' "
                      "with different pairs (%u/%u vs %u/%u)",
                      pair.combination_selector, pair.pack_scope.c_str(),
                      existing.primary_logical_ordinal, existing.secondary_logical_ordinal,
                      pair.primary_logical_ordinal, pair.secondary_logical_ordinal);
        return false;
    }
    m_personnel_d38_combination_pairs.push_back(pair);
    return true;
}

bool ShadowTable::ResolvePersonnelD38CombinationSelector(uint32_t selector,
                                                         uint32_t& primary_assigned,
                                                         uint32_t& secondary_assigned) const {
    primary_assigned = 0;
    secondary_assigned = 0;
    if (!IsPersonnelD38CombinationSelector(selector)) return false;
    const uint32_t index = selector & 0xFFFFu;
    if (index == 0 || index > m_personnel_d38_combination_assigned.size()) return false;
    const auto& pair = m_personnel_d38_combination_assigned[index - 1];
    if (pair.first == 0 || pair.second == 0) return false;
    primary_assigned = pair.first;
    secondary_assigned = pair.second;
    return true;
}

bool ShadowTable::AddPersonnelSmallarmPrivateRow(const PersonnelSmallarmPrivateRow& row) {
    if (row.source_title.empty() || row.source_id == 0 ||
        row.descriptor_ordinal >= PERSONNEL_PRIVATE_ORDINAL_LIMIT) {
        AIO_LOG_ERROR("[ShadowTable] Rejected smallarm private row: invalid identity "
                      "(title='%s' ordinal=%u source=%u)",
                      row.source_title.c_str(), row.descriptor_ordinal, row.source_id);
        return false;
    }
    uint32_t self_index = 0;
    uint32_t token = 0;
    std::memcpy(&self_index, row.payload.data() + PERSONNEL_SMALLARM_SELF_INDEX_OFFSET,
                sizeof(self_index));
    std::memcpy(&token, row.payload.data() + PERSONNEL_SMALLARM_TOKEN_OFFSET, sizeof(token));
    if (self_index != NATIVE_PERSONNEL_SMALLARM_ROWS + row.descriptor_ordinal) {
        AIO_LOG_ERROR("[ShadowTable] Smallarm private row %s:%u carries self index %u, expected %u",
                      row.source_title.c_str(), row.descriptor_ordinal, self_index,
                      NATIVE_PERSONNEL_SMALLARM_ROWS + row.descriptor_ordinal);
        return false;
    }
    if (token == 0 || token > 0xFFFFu) {
        AIO_LOG_ERROR("[ShadowTable] Smallarm private row %s:%u token %u is outside the 16-bit domain",
                      row.source_title.c_str(), row.descriptor_ordinal, token);
        return false;
    }
    for (const auto& existing : m_personnel_smallarm_source_rows) {
        if (existing.source_title != row.source_title) continue;
        if (existing.descriptor_ordinal == row.descriptor_ordinal ||
            existing.source_id == row.source_id) {
            AIO_LOG_ERROR("[ShadowTable] Smallarm private identity %s:%u/source %u is declared twice",
                          row.source_title.c_str(), row.descriptor_ordinal, row.source_id);
            return false;
        }
        if (existing.token == token) {
            AIO_LOG_ERROR("[ShadowTable] Smallarm private token %u collides with %s:%u",
                          token, row.source_title.c_str(), row.descriptor_ordinal);
            return false;
        }
    }
    PersonnelSmallarmRegistration registration = row;
    registration.token = token;
    m_personnel_smallarm_source_rows.push_back(std::move(registration));
    return true;
}

bool ShadowTable::AddPersonnelSmallarmTagEntry(const PersonnelSmallarmTagEntry& entry) {
    if (entry.source_title.empty() || entry.index == 0 ||
        entry.index >= PERSONNEL_NAME_VIEW_ROW_LIMIT ||
        entry.id_plus_one != entry.index + 1 ||
        entry.id_plus_one > 0xFFFFu) {
        AIO_LOG_ERROR("[ShadowTable] Rejected smallarm tag entry: title='%s' index=%u id+1=%u",
                      entry.source_title.c_str(), entry.index, entry.id_plus_one);
        return false;
    }
    // A launcher tag row is an appended shared-view row. Rows 232/233 are
    // native pf30k/pf30 and a pack-local identity is not an allocation; the
    // union document must already carry the allocated index.
    if (entry.index < PERSONNEL_NAME_VIEW_PRIVATE_START) {
        AIO_LOG_ERROR("[ShadowTable] Smallarm tag %s:%u declares the native-range index %u; "
                      "rows 0..%u are native and the shared union starts at %u",
                      entry.source_title.c_str(), entry.index, entry.index,
                      PERSONNEL_NAME_VIEW_PRIVATE_START - 1, PERSONNEL_NAME_VIEW_PRIVATE_START);
        return false;
    }
    // The name field is NUL padded inside its 32 bytes; preserve the bytes but
    // refuse an unterminated field.
    if (std::find(entry.name.begin(), entry.name.end(), uint8_t{0}) == entry.name.end()) {
        AIO_LOG_ERROR("[ShadowTable] Smallarm tag entry %u name is not NUL terminated", entry.index);
        return false;
    }
    // The loader registers this same row once in the shared name-view domain.
    return true;
}

bool ShadowTable::AddPersonnelNameViewPrivateRow(const PersonnelNameViewPrivateRow& row) {
    if (row.source_title.empty()) {
        AIO_LOG_ERROR("[ShadowTable] Name-view row has no source title");
        return false;
    }
    if (row.target_index < PERSONNEL_NAME_VIEW_PRIVATE_START ||
        row.target_index >= PERSONNEL_NAME_VIEW_ROW_LIMIT) {
        AIO_LOG_ERROR("[ShadowTable] Name-view row %s:%u target index %u is outside the private "
                      "allocation window %u..%u (native rows, including 232/233, must not be "
                      "overwritten)",
                      row.source_title.c_str(), row.local_index, row.target_index,
                      PERSONNEL_NAME_VIEW_PRIVATE_START, PERSONNEL_NAME_VIEW_ROW_LIMIT - 1);
        return false;
    }
    // Logical row geometry is 0x2C bytes: 32-byte NUL-terminated stem, three
    // metadata dwords at +0x20/+0x24/+0x28. The physical +0x2C slot is the
    // next row's prefix and is written by the installer, never by a row.
    if (std::find(row.payload.begin(),
                  row.payload.begin() + PERSONNEL_SMALLARM_TAG_NAME_BYTES,
                  uint8_t{0}) == row.payload.begin() + PERSONNEL_SMALLARM_TAG_NAME_BYTES) {
        AIO_LOG_ERROR("[ShadowTable] Name-view row %s:%u stem is not NUL terminated",
                      row.source_title.c_str(), row.local_index);
        return false;
    }
    PersonnelNameViewRegistration registration;
    registration.source_title = row.source_title;
    registration.local_index = row.local_index;
    registration.source_key = row.target_index;
    registration.pack_ordinal = row.pack_ordinal;
    registration.smallarm_tag = row.smallarm_tag;
    m_personnel_name_view_source_rows.push_back(std::move(registration));
    return true;
}

bool ShadowTable::PreparePersonnelNameViewUnionRows() {
    m_personnel_name_view_patches.clear();
    m_personnel_name_view_patch_by_target.clear();
    m_personnel_name_view_row_by_local.clear();
    m_personnel_name_view_union_row_count = 0;
    if (m_personnel_name_view_source_rows.empty()) return true;
    auto& canonical = CanonicalTables::Instance();
    MaterializeSpan span{};
    if (!canonical.SpanFor(TableId::kPersonnelNameView, &span) || !span.bytes ||
        span.stride != PERSONNEL_SMALLARM_TAG_STRIDE ||
        span.private_row0 != NATIVE_PERSONNEL_NAME_VIEW_ROWS) return false;
    m_personnel_name_view_patches.reserve(span.private_rows);
    std::vector<const PersonnelNameViewRegistration*> tags;
    std::sort(m_personnel_name_view_source_rows.begin(), m_personnel_name_view_source_rows.end(),
        [](const PersonnelNameViewRegistration& a, const PersonnelNameViewRegistration& b) {
            if (a.source_title != b.source_title) return a.source_title < b.source_title;
            if (a.local_index != b.local_index) return a.local_index < b.local_index;
            return a.pack_ordinal < b.pack_ordinal;
        });
    for (auto& row : m_personnel_name_view_source_rows) {
        if (!canonical.Resolve(TableId::kPersonnelNameView, row.pack_ordinal,
                               row.source_key, &row.handle) ||
            row.handle.row < span.private_row0 || row.handle.row >= span.rows) return false;
        const auto local = m_personnel_name_view_row_by_local.emplace(
            ShadowVehicleKey{row.source_title, row.local_index}, row.handle.row);
        if (!local.second &&
            std::memcmp(span.bytes + static_cast<size_t>(local.first->second) * span.stride + 4,
                        span.bytes + static_cast<size_t>(row.handle.row) * span.stride + 4,
                        PERSONNEL_NAME_VIEW_LOGICAL_BYTES) != 0) {
            AIO_LOG_ERROR("[ShadowTable] Name-view %s:%u has conflicting package rows",
                          row.source_title.c_str(), row.local_index);
            return false;
        }
        const auto patch = m_personnel_name_view_patch_by_target.emplace(
            row.handle.row, static_cast<uint32_t>(m_personnel_name_view_patches.size()));
        if (patch.second) {
            m_personnel_name_view_patches.push_back(row.handle);
            if (row.smallarm_tag) tags.push_back(&row);
        }
    }
    std::sort(tags.begin(), tags.end(), [&](const PersonnelNameViewRegistration* a,
                                          const PersonnelNameViewRegistration* b) {
        if (a->source_title != b->source_title) return a->source_title < b->source_title;
        return std::memcmp(span.bytes + static_cast<size_t>(a->handle.row) * span.stride + 4,
                           span.bytes + static_cast<size_t>(b->handle.row) * span.stride + 4,
                           PERSONNEL_SMALLARM_TAG_NAME_BYTES) < 0;
    });
    for (size_t i = 1; i < tags.size(); ++i) {
        if (tags[i - 1]->source_title == tags[i]->source_title &&
            std::memcmp(span.bytes + static_cast<size_t>(tags[i - 1]->handle.row) * span.stride + 4,
                        span.bytes + static_cast<size_t>(tags[i]->handle.row) * span.stride + 4,
                        PERSONNEL_SMALLARM_TAG_NAME_BYTES) == 0) {
            AIO_LOG_ERROR("[ShadowTable] Smallarm tag name is declared twice for %s",
                          tags[i]->source_title.c_str());
            return false;
        }
    }
    if (m_personnel_name_view_patches.size() != span.private_rows) return false;
    m_personnel_name_view_union_row_count = span.rows;
    return true;
}

const uint8_t* ShadowTable::GetPersonnelNameViewUnionPayloadBase() const {
    MaterializeSpan span{};
    if (m_personnel_name_view_union_row_count <= NATIVE_PERSONNEL_NAME_VIEW_ROWS ||
        !CanonicalTables::Instance().SpanFor(TableId::kPersonnelNameView, &span) ||
        !span.bytes || span.rows != m_personnel_name_view_union_row_count) {
        return nullptr;
    }
    return span.bytes + static_cast<size_t>(span.private_row0) * span.stride + sizeof(uint32_t);
}

bool ShadowTable::GetPersonnelNameViewPatch(
    size_t i, uint32_t& target_index,
    std::array<uint8_t, PERSONNEL_NAME_VIEW_LOGICAL_BYTES>& payload) const {
    if (i >= m_personnel_name_view_patches.size()) return false;
    const RowHandle handle = m_personnel_name_view_patches[i];
    MaterializeSpan span{};
    if (!CanonicalTables::Instance().SpanFor(TableId::kPersonnelNameView, &span) ||
        !span.bytes || handle.generation != span.generation || handle.row >= span.rows)
        return false;
    target_index = handle.row;
    std::memcpy(payload.data(), span.bytes + static_cast<size_t>(handle.row) * span.stride + 4,
                payload.size());
    return true;
}

bool ShadowTable::GetPersonnelNameViewRow(
    uint32_t row_index, std::array<uint8_t, PERSONNEL_NAME_VIEW_LOGICAL_BYTES>& out) const {
    if (row_index < NATIVE_PERSONNEL_NAME_VIEW_ROWS) {
        if (m_host_base == 0) return false;
        std::memcpy(out.data(),
                    reinterpret_cast<const void*>(m_host_base +
                                                  RVA_NATIVE_PERSONNEL_SMALLARM_TAG_ROW0 +
                                                  static_cast<uintptr_t>(row_index) *
                                                      PERSONNEL_SMALLARM_TAG_STRIDE),
                    PERSONNEL_NAME_VIEW_LOGICAL_BYTES);
        return true;
    }
    const auto target = m_personnel_name_view_patch_by_target.find(row_index);
    if (target == m_personnel_name_view_patch_by_target.end()) return false;
    uint32_t assigned = 0;
    return GetPersonnelNameViewPatch(target->second, assigned, out) && assigned == row_index;
}

bool ShadowTable::ResolvePersonnelNameViewUnionRow(const std::string& source_title,
                                                   uint32_t local_index,
                                                   uint32_t& target_index) const {
    target_index = 0;
    const auto it = m_personnel_name_view_row_by_local.find(
        ShadowVehicleKey{source_title, local_index});
    if (it == m_personnel_name_view_row_by_local.end()) return false;
    target_index = it->second;
    return true;
}

bool ShadowTable::ResolvePersonnelSmallarmTagRow(uint32_t smallarm_union_row,
                                                 uint32_t& name_view_row) const {
    name_view_row = 0;
    const uint8_t* row = GetPersonnelSmallarmRow(smallarm_union_row);
    if (!row) return false;
    uint32_t tag_row = 0;
    std::memcpy(&tag_row, row + PERSONNEL_SMALLARM_TAG_OFFSET, sizeof(tag_row));
    if (tag_row < NATIVE_PERSONNEL_NAME_VIEW_ROWS) {
        name_view_row = tag_row;
        return true;
    }
    if (m_personnel_name_view_patch_by_target.count(tag_row) == 0) return false;
    name_view_row = tag_row;
    return true;
}

bool ShadowTable::ResolvePersonnelSmallarmModelStem(uint32_t smallarm_union_row,
                                                    std::string& stem) const {
    stem.clear();
    uint32_t tag_row = 0;
    if (!ResolvePersonnelSmallarmTagRow(smallarm_union_row, tag_row)) return false;
    std::array<uint8_t, PERSONNEL_NAME_VIEW_LOGICAL_BYTES> view{};
    if (!GetPersonnelNameViewRow(tag_row, view)) return false;
    const auto nul = std::find(view.begin(),
                               view.begin() + PERSONNEL_SMALLARM_TAG_NAME_BYTES, uint8_t{0});
    if (nul == view.begin() + PERSONNEL_SMALLARM_TAG_NAME_BYTES) return false;
    stem.assign(reinterpret_cast<const char*>(view.data()),
                static_cast<size_t>(nul - view.begin()));
    return true;
}


bool ShadowTable::AddPersonnelSquadPrivateRow(const PersonnelSquadPrivateRow& row) {
    return AddPersonnelSquadPrivateRowInPack(row.source_title, row.source_title, row, false, 0);
}

bool ShadowTable::PreparePersonnelSquadUnionRows() {
    m_personnel_squad_union_row_by_source.clear();
    m_personnel_squad_union_row_by_pack_key.clear();
    m_squad_provenance_slots.clear();
    m_squad_provenance_by_token.clear();
    m_personnel_squad_union_row_count = NATIVE_SQUAD_ROWS;
    if (!m_personnel_squad_source_rows.empty()) {
        std::vector<size_t> order(m_personnel_squad_source_rows.size());
        for (size_t i = 0; i < order.size(); ++i) order[i] = i;
        auto squad_scope_at = [&](size_t idx) -> std::string {
            const auto& r = m_personnel_squad_source_rows[idx];
            if (idx < m_squad_source_meta.size()) {
                return EffectivePackScope(m_squad_source_meta[idx].pack_scope, r.source_title);
            }
            return r.source_title;
        };
        std::sort(order.begin(), order.end(), [&](size_t a, size_t b) {
            const auto& ra = m_personnel_squad_source_rows[a];
            const auto& rb = m_personnel_squad_source_rows[b];
            if (ra.source_title != rb.source_title) return ra.source_title < rb.source_title;
            const std::string sa = squad_scope_at(a);
            const std::string sb = squad_scope_at(b);
            if (sa != sb) return sa < sb;
            return ra.source_squad_id < rb.source_squad_id;
        });
        MaterializeSpan span{};
        if (!CanonicalTables::Instance().SpanFor(TableId::kPersonnelSquad, &span) ||
            span.private_rows != order.size() || span.stride != SQUAD_RECORD_STRIDE) {
            AIO_LOG_ERROR("[ShadowTable] Squad registrations disagree with canonical span");
            return false;
        }
        std::unordered_set<uint32_t> native_squad_tokens;
        if (!CollectNativeTokensSafe(m_host_base, RVA_NATIVE_SQUAD_ROW0, SQUAD_RECORD_STRIDE,
                                     NATIVE_SQUAD_ROWS, SQUAD_TOKEN_OFFSET, sizeof(uint16_t),
                                     native_squad_tokens, false)) {
            AIO_LOG_ERROR("[ShadowTable] Native squad table unreadable at base 0x%08X; refusing squad union",
                          static_cast<uint32_t>(m_host_base));
            return false;
        }
        m_squad_provenance_slots.assign(order.size(), ProvenanceSlot{});
        std::unordered_map<uint32_t, uint32_t> tokens;
        for (size_t i = 0; i < order.size(); ++i) {
            const size_t src_idx = order[i];
            auto& row = m_personnel_squad_source_rows[src_idx];
            const std::string eff_scope = squad_scope_at(src_idx);
            const PackRowNationMeta* sq_meta =
                src_idx < m_squad_source_meta.size() ? &m_squad_source_meta[src_idx] : nullptr;
            uint8_t* dst = ResolveCanonicalPrivateRow(
                TableId::kPersonnelSquad, row.pack_ordinal, row.source_squad_id,
                SQUAD_RECORD_STRIDE, row.handle);
            if (!dst) return false;
            const uint32_t union_row = row.handle.row;
            uint32_t token = 0;
            std::memcpy(&token, dst + SQUAD_TOKEN_OFFSET, sizeof(token));
            if (token == 0 || token > 0xFFFFu) {
                AIO_LOG_ERROR("[ShadowTable] Squad row %s:%u token %u is outside the 16-bit domain",
                              row.source_title.c_str(), row.source_squad_id, token);
                return false;
            }
            const auto inserted = tokens.emplace(token, union_row);
            if (!inserted.second) {
                AIO_LOG_ERROR("[ShadowTable] Squad token %u collides between private rows %u and %u",
                              token, inserted.first->second, union_row);
                return false;
            }
            if (native_squad_tokens.count(token) != 0) {
                AIO_LOG_ERROR("[ShadowTable] Squad token %u collides with native squad table",
                              token);
                return false;
            }
            std::unordered_set<uint32_t> team_nations;
            for (uint32_t team_slot = 0; team_slot < SQUAD_TEAM_SLOT_COUNT; ++team_slot) {
                const size_t offset = SQUAD_TEAM_SLOT_OFFSET + team_slot * sizeof(uint32_t);
                uint32_t team_value = 0;
                std::memcpy(&team_value, dst + offset, sizeof(team_value));
                if (team_value == 0 || team_value < NATIVE_CREW_TEMPLATE_ROW_COUNT) continue;
                uint32_t source_team_id = 0;
                if (team_value >= PERSONNEL_CREW_TEMPLATE_SOURCE_REFERENCE_BASE) {
                    source_team_id = team_value - PERSONNEL_CREW_TEMPLATE_SOURCE_REFERENCE_BASE;
                } else {
                    source_team_id = team_value;
                }
                uint32_t team_union_row = 0;
                if (!ResolveCrewTemplateUnionRowInPack(eff_scope, source_team_id,
                                                       team_union_row)) {
                    AIO_LOG_ERROR("[ShadowTable] Squad row %s:%u team slot %u references source "
                                  "team %u with no merged crew-template row",
                                  eff_scope.c_str(), row.source_squad_id, team_slot,
                                  source_team_id);
                    return false;
                }
                std::memcpy(dst + offset, &team_union_row, sizeof(team_union_row));
                const auto* ct_prov = FindCrewTemplateProvenanceByUnionRow(team_union_row);
                if (ct_prov && ct_prov->has_source_nation) {
                    team_nations.insert(ct_prov->source_nation);
                }
            }
            const auto sq_legacy_ins = m_personnel_squad_union_row_by_source.emplace(
                ShadowVehicleKey{row.source_title, row.source_squad_id}, union_row);
            if (!sq_legacy_ins.second && sq_legacy_ins.first->second != union_row) {
                sq_legacy_ins.first->second = UINT32_MAX;
            }
            const auto identity_insert = m_personnel_squad_union_row_by_pack_key.emplace(
                PoolIdentityKey{eff_scope, row.source_squad_id}, union_row);
            if (!identity_insert.second) {
                AIO_LOG_ERROR("[ShadowTable] Squad row identity %s:%u resolves to union rows %u "
                              "and %u; the merged table would answer only one of them",
                              eff_scope.c_str(), row.source_squad_id,
                              identity_insert.first->second, union_row);
                return false;
            }
            SourceProvenance prov{};
            prov.pack_scope = eff_scope;
            prov.source_title = row.source_title;
            if (sq_meta && !sq_meta->logical_pack_id.empty()) {
                prov.logical_pack_id = sq_meta->logical_pack_id;
            } else {
                auto pid_it = m_logical_pack_id_by_scope.find(eff_scope);
                prov.logical_pack_id = (pid_it != m_logical_pack_id_by_scope.end())
                                           ? pid_it->second
                                           : row.source_title;
            }
            prov.source_id = row.source_squad_id;
            prov.descriptor_ordinal = row.descriptor_ordinal;
            prov.union_row = union_row;
            prov.wire_token = token;
            if (sq_meta && sq_meta->has_source_nation) {
                prov.has_source_nation = true;
                prov.source_nation = sq_meta->source_nation;
            } else if (team_nations.size() == 1) {
                prov.has_source_nation = true;
                prov.source_nation = *team_nations.begin();
            }
            const uint32_t private_index = union_row - NATIVE_SQUAD_ROWS;
            m_squad_provenance_slots[private_index].valid = true;
            m_squad_provenance_slots[private_index].provenance = prov;
            m_squad_provenance_by_token[static_cast<uint16_t>(token)] = prov;
        }
        m_personnel_squad_union_row_count =
            static_cast<uint32_t>(NATIVE_SQUAD_ROWS + order.size());
    }

    // Type-5 squad leaves address the squad table. A declared source squad id
    // resolves to the merged row; a native row stays untouched; any other
    // value is refused rather than left in a native index field.
    size_t resolved_leaves = 0;
    size_t unresolved_leaves = 0;
    for (ShadowFormation* formation : m_records) {
        if (!formation) continue;
        for (size_t i = 0; i < formation->sub_units.size() && i < 17; ++i) {
            SubUnitSlot& slot = formation->sub_units[i];
            if (slot.type_tag != 5) continue;
            if (slot.has_source_target_id && slot.source_target_id != 0) {
                uint32_t union_row = 0;
                const bool resolved = !formation->pack_scope.empty()
                                          ? ResolvePersonnelSquadUnionRowInPack(
                                                formation->pack_scope, slot.source_target_id,
                                                union_row)
                                          : ResolvePersonnelSquadUnionRow(
                                                formation->source_title, slot.source_target_id,
                                                union_row);
                if (!resolved) {
                    AIO_LOG_ERROR("[ShadowTable] Formation %u row %zu source squad %s:%u has no "
                                  "merged squad row; refusing the load",
                                  formation->host_token, i, formation->source_title.c_str(),
                                  slot.source_target_id);
                    ++unresolved_leaves;
                    continue;
                }
                slot.target_slot = union_row;
                formation->Payload()->fields.sub_units[i].fid = union_row;
                ++resolved_leaves;
            } else if (slot.target_slot >= NATIVE_SQUAD_ROWS) {
                AIO_LOG_ERROR("[ShadowTable] Formation %u row %zu type-5 target %u is outside the "
                              "%u native squad rows and declares no source squad id",
                              formation->host_token, i, slot.target_slot, NATIVE_SQUAD_ROWS);
                ++unresolved_leaves;
            }
        }
    }
    AIO_LOG_INFO("[ShadowTable] Squad union rows: %zu converted row(s), union rows %u..%u; "
                 "%zu tag5 leaf/leaves resolved (%zu unresolved)",
                 m_personnel_squad_source_rows.size(), NATIVE_SQUAD_ROWS,
                 m_personnel_squad_source_rows.empty()
                     ? NATIVE_SQUAD_ROWS
                     : m_personnel_squad_union_row_count - 1,
                 resolved_leaves, unresolved_leaves);
    return unresolved_leaves == 0;
}

bool ShadowTable::ResolvePersonnelSquadUnionRow(const std::string& source_title,
                                                uint32_t source_squad_id,
                                                uint32_t& union_row) const {
    union_row = 0;
    if (source_title.empty() || source_squad_id == 0) return false;
    const auto it = m_personnel_squad_union_row_by_source.find(
        ShadowVehicleKey{source_title, source_squad_id});
    if (it == m_personnel_squad_union_row_by_source.end() || it->second == UINT32_MAX) return false;
    union_row = it->second;
    return true;
}

const uint8_t* ShadowTable::GetPersonnelSquadRow(uint32_t union_or_native_row) const {
    if (union_or_native_row < NATIVE_SQUAD_ROWS) {
        if (m_host_base == 0) return nullptr;
        return reinterpret_cast<const uint8_t*>(
            m_host_base + RVA_NATIVE_SQUAD_ROW0 +
            static_cast<uintptr_t>(union_or_native_row) * SQUAD_RECORD_STRIDE);
    }
    const uint32_t private_rows =
        m_personnel_squad_union_row_count > NATIVE_SQUAD_ROWS
            ? m_personnel_squad_union_row_count - NATIVE_SQUAD_ROWS
            : 0;
    const uint32_t private_index = union_or_native_row - NATIVE_SQUAD_ROWS;
    if (private_index >= private_rows) return nullptr;
    return GetCanonicalPrivatePayload(TableId::kPersonnelSquad) +
           static_cast<size_t>(private_index) * SQUAD_RECORD_STRIDE;
}

const uint8_t* ShadowTable::GetCanonicalPrivatePayload(TableId table) const {
    MaterializeSpan span{};
    if (!CanonicalTables::Instance().SpanFor(table, &span) ||
        !span.bytes || span.private_rows == 0) {
        return nullptr;
    }
    return span.bytes + static_cast<size_t>(span.private_row0) * span.stride;
}

uint8_t* ShadowTable::ResolveCanonicalPrivateRow(
    TableId table, uint32_t pack_ordinal, uint32_t source_key,
    uint32_t expected_stride, RowHandle& handle) const {
    auto& canonical = CanonicalTables::Instance();
    MaterializeSpan span{};
    uint32_t stride = 0;
    uint8_t* bytes = nullptr;
    if (canonical.SpanFor(table, &span) &&
        canonical.Resolve(table, pack_ordinal, source_key, &handle) &&
        handle.row >= span.private_row0 &&
        handle.row - span.private_row0 < span.private_rows) {
        bytes = canonical.MutableRowBytes(handle, &stride);
    }
    if (!bytes || stride != expected_stride) {
        AIO_LOG_ERROR("[ShadowTable] Canonical row missing or incompatible: "
                      "table=%u pack=%u source=%u stride=%u expected=%u",
                      static_cast<uint32_t>(table), pack_ordinal, source_key,
                      stride, expected_stride);
        return nullptr;
    }
    return bytes;
}

bool ShadowTable::AddPersonnelSupportSelectorPrivateRow(
    const PersonnelSupportSelectorPrivateRow& row) {
    if (row.source_title.empty() || row.source_id == 0 || row.source_payload_id == 0 ||
        row.stream_key == 0 || row.stream_key > SUPPORT_STREAM_KEY_LIMIT) {
        AIO_LOG_ERROR("[ShadowTable] Rejected support selector row: invalid identity "
                      "(title='%s' source=%u payload=%u key=%u)",
                      row.source_title.c_str(), row.source_id, row.source_payload_id,
                      row.stream_key);
        return false;
    }
    for (const auto& existing : m_support_selector_source_rows) {
        if (existing.source_title == row.source_title &&
            existing.source_id == row.source_id) {
            AIO_LOG_ERROR("[ShadowTable] Support selector %s:%u is declared twice",
                          row.source_title.c_str(), row.source_id);
            return false;
        }
    }
    m_support_selector_source_rows.push_back(row);
    return true;
}

bool ShadowTable::AddPersonnelSupportPayloadPrivateRow(
    const PersonnelSupportPayloadPrivateRow& row) {
    if (row.source_title.empty() || row.pack_scope.empty() || row.source_payload_id == 0 ||
        row.stream_key == 0 || row.stream_key > SUPPORT_STREAM_KEY_LIMIT) {
        AIO_LOG_ERROR("[ShadowTable] Rejected support payload row: invalid identity "
                      "(title='%s' pack='%s' payload=%u key=%u)",
                      row.source_title.c_str(), row.pack_scope.c_str(),
                      row.source_payload_id, row.stream_key);
        return false;
    }
    for (const auto& existing : m_support_payload_source_rows) {
        if (existing.source_title == row.source_title &&
            existing.source_payload_id == row.source_payload_id) {
            // The union identity is (source_title, source_payload_id); a second
            // row, from this pack or another, would silently relabel the one
            // union row's provenance scope, so it is refused instead.
            AIO_LOG_ERROR("[ShadowTable] Support payload %s:%u is declared twice "
                          "(pack scopes '%s' and '%s')",
                          row.source_title.c_str(), row.source_payload_id,
                          existing.pack_scope.c_str(), row.pack_scope.c_str());
            return false;
        }
    }
    m_support_payload_source_rows.push_back(row);
    return true;
}

bool ShadowTable::PreparePersonnelSupportUnionRows() {
    m_support_selector_union_row_by_source.clear();
    m_support_payload_union_row_by_source.clear();
    m_support_selector_union_row_count = NATIVE_SUPPORT_SELECTOR_ROWS;
    m_support_payload_union_row_count = NATIVE_SUPPORT_PAYLOAD_ROWS;
    if (m_support_selector_source_rows.empty() &&
        m_support_payload_source_rows.empty()) {
        return true;
    }
    if (m_support_selector_source_rows.empty() ||
        m_support_payload_source_rows.empty()) {
        AIO_LOG_ERROR("[ShadowTable] Support union needs both selector and payload rows "
                      "(selectors=%zu payloads=%zu)",
                      m_support_selector_source_rows.size(),
                      m_support_payload_source_rows.size());
        return false;
    }
    if (m_host_base == 0) {
        AIO_LOG_ERROR("[ShadowTable] Support union requires the host image base");
        return false;
    }

    auto read_native_key = [&](uintptr_t row0_rva, size_t stride, size_t index,
                               uint32_t& key) -> bool {
        const void* address = reinterpret_cast<const void*>(
            m_host_base + row0_rva + index * stride + SUPPORT_SELECTOR_STREAM_KEY_OFFSET);
        std::memcpy(&key, address, sizeof(key));
        return true;
    };

    auto& payloads = m_support_payload_source_rows;
    auto& selectors = m_support_selector_source_rows;
    MaterializeSpan payload_span{}, selector_span{};
    auto& canonical = CanonicalTables::Instance();
    if (!canonical.SpanFor(TableId::kPersonnelSupportPayload, &payload_span) ||
        !canonical.SpanFor(TableId::kPersonnelSupportSelector, &selector_span) ||
        payload_span.private_rows != payloads.size() ||
        selector_span.private_rows != selectors.size() ||
        payload_span.private_row0 != NATIVE_SUPPORT_PAYLOAD_ROWS ||
        selector_span.private_row0 != NATIVE_SUPPORT_SELECTOR_ROWS ||
        payload_span.stride != SUPPORT_PAYLOAD_STRIDE ||
        selector_span.stride != SUPPORT_SELECTOR_STRIDE) {
        AIO_LOG_ERROR("[ShadowTable] Support registrations disagree with canonical spans");
        return false;
    }

    std::unordered_set<uint32_t> used_payload_keys;
    for (size_t i = 0; i < NATIVE_SUPPORT_PAYLOAD_ROWS; ++i) {
        uint32_t key = 0;
        read_native_key(RVA_NATIVE_SUPPORT_PAYLOAD_ROW0, SUPPORT_PAYLOAD_STRIDE, i, key);
        used_payload_keys.insert(key);
    }
    for (size_t i = 0; i < payloads.size(); ++i) {
        auto& row = payloads[i];
        uint8_t* dst = ResolveCanonicalPrivateRow(
            TableId::kPersonnelSupportPayload, row.pack_ordinal, row.source_payload_id,
            SUPPORT_PAYLOAD_STRIDE, row.handle);
        if (!dst) return false;
        const uint32_t union_row = row.handle.row;
        if (row.stream_key == 0 || row.stream_key > SUPPORT_STREAM_KEY_LIMIT ||
            !used_payload_keys.insert(row.stream_key).second) {
            AIO_LOG_ERROR("[ShadowTable] Support payload %s:%u key %u collides with a native "
                          "or another private row",
                          row.source_title.c_str(), row.source_payload_id, row.stream_key);
            return false;
        }
        std::memcpy(dst, &union_row, sizeof(union_row));
        // Step 4: only the +0x5C token field may be written here. It is a
        // 20-byte NUL-terminated name read by FUN_006e59a0. +0x70..+0xA3 is the
        // availability/rarity block and must stay the source row's bytes; the
        // +0xA4 dword is the mortar-profile column, replaced below with the row
        // ResolveUnionRow returns, while +0xA8..+0xAF stay source bytes. The
        // producer's own token has to fit this field, which is also the host's
        // real support boundary: a token without a NUL in the 20 bytes is
        // refused instead of truncated.
        size_t source_token_len = 0;
        while (source_token_len < SUPPORT_PAYLOAD_TOKEN_BYTES &&
               dst[SUPPORT_PAYLOAD_TOKEN_OFFSET + source_token_len] != '\0') {
            ++source_token_len;
        }
        if (source_token_len == SUPPORT_PAYLOAD_TOKEN_BYTES) {
            AIO_LOG_ERROR("[ShadowTable] Support payload %s:%u token is not NUL-terminated "
                          "inside its 20-byte field",
                          row.source_title.c_str(), row.source_payload_id);
            return false;
        }
        // Private CMBS silhouettes share one stable short name, keyed by the
        // pack-local source payload id: 18 ASCII bytes plus NUL (19 <= 20). It
        // is not a union row or stream key, so no per-pack reassignment can
        // change it. Non-CMBS rows keep the producer's token unchanged; this
        // runtime adds no title-specific token scheme for them.
        if (row.source_title == "CMBS") {
            char short_token[SUPPORT_PAYLOAD_TOKEN_BYTES]{};
            const int token_len = std::snprintf(short_token, sizeof(short_token),
                                                "aio_cmbs_s%08x",
                                                static_cast<unsigned>(row.source_payload_id));
            if (token_len <= 0 || static_cast<size_t>(token_len) >= sizeof(short_token)) {
                AIO_LOG_ERROR("[ShadowTable] Support payload %s:%u cannot form its stable "
                              "short token", row.source_title.c_str(), row.source_payload_id);
                return false;
            }
            std::memset(dst + SUPPORT_PAYLOAD_TOKEN_OFFSET, 0, SUPPORT_PAYLOAD_TOKEN_BYTES);
            std::memcpy(dst + SUPPORT_PAYLOAD_TOKEN_OFFSET, short_token,
                        static_cast<size_t>(token_len));
        }
        const uint32_t key = row.stream_key;
        std::memcpy(dst + SUPPORT_PAYLOAD_STREAM_KEY_OFFSET, &key, sizeof(key));
        // FUN_005bd650 compares this column for equality against the mortar
        // object's own profile row, so the column must name the union row the
        // profile was installed at.  A source row that names no profile keeps
        // the zero the producer shipped; a row that names one must resolve, and
        // a failure refuses instead of shipping a payload nothing can match.
        uint32_t profile_column = 0;
        if (row.source_mortar_profile_id != 0) {
            if (!MortarProfileUnion::Instance().ResolveUnionRow(
                    row.source_title, row.source_mortar_profile_id, profile_column)) {
                AIO_LOG_ERROR("[ShadowTable] Support payload %s:%u names mortar profile %u, "
                              "which this load does not install",
                              row.source_title.c_str(), row.source_payload_id,
                              row.source_mortar_profile_id);
                return false;
            }
        }
        std::memcpy(dst + SUPPORT_PAYLOAD_MORTAR_PROFILE_OFFSET, &profile_column,
                    sizeof(profile_column));
        m_support_payload_union_row_by_source.emplace(
            ShadowVehicleKey{row.source_title, row.source_payload_id}, union_row);
    }
    m_support_payload_union_row_count = payload_span.private_row0 + payload_span.private_rows;

    std::unordered_set<uint32_t> used_selector_keys;
    for (size_t i = 0; i < NATIVE_SUPPORT_SELECTOR_ROWS; ++i) {
        uint32_t key = 0;
        read_native_key(RVA_NATIVE_SUPPORT_SELECTOR_ROW0, SUPPORT_SELECTOR_STRIDE, i, key);
        used_selector_keys.insert(key);
    }
    for (size_t i = 0; i < selectors.size(); ++i) {
        auto& row = selectors[i];
        uint8_t* dst = ResolveCanonicalPrivateRow(
            TableId::kPersonnelSupportSelector, row.pack_ordinal, row.source_id,
            SUPPORT_SELECTOR_STRIDE, row.handle);
        if (!dst) return false;
        const uint32_t union_row = row.handle.row;
        uint32_t payload_union_row = 0;
        if (!ResolvePersonnelSupportPayloadUnionRow(row.source_title,
                                                    row.source_payload_id,
                                                    payload_union_row)) {
            AIO_LOG_ERROR("[ShadowTable] Support selector %s:%u names payload %u with no "
                          "prepared payload row",
                          row.source_title.c_str(), row.source_id,
                          row.source_payload_id);
            m_support_payload_union_row_by_source.clear();
            m_support_payload_union_row_count = NATIVE_SUPPORT_PAYLOAD_ROWS;
            return false;
        }
        if (row.stream_key == 0 || row.stream_key > SUPPORT_STREAM_KEY_LIMIT ||
            !used_selector_keys.insert(row.stream_key).second) {
            AIO_LOG_ERROR("[ShadowTable] Support selector %s:%u key %u collides with a native "
                          "or another private row",
                          row.source_title.c_str(), row.source_id, row.stream_key);
            m_support_selector_union_row_by_source.clear();
            m_support_payload_union_row_by_source.clear();
            m_support_selector_union_row_count = NATIVE_SUPPORT_SELECTOR_ROWS;
            m_support_payload_union_row_count = NATIVE_SUPPORT_PAYLOAD_ROWS;
            return false;
        }
        std::memcpy(dst, &union_row, sizeof(union_row));
        const uint32_t key = row.stream_key;
        std::memcpy(dst + SUPPORT_SELECTOR_STREAM_KEY_OFFSET, &key, sizeof(key));
        std::memcpy(dst + 0x08, &payload_union_row, sizeof(payload_union_row));
        m_support_selector_union_row_by_source.emplace(
            ShadowVehicleKey{row.source_title, row.source_id}, union_row);
    }
    m_support_selector_union_row_count = selector_span.private_row0 + selector_span.private_rows;

    // Type-9 formation leaves address the selector table by the child's fid.
    // The pack's number is only a producer plan: resolve the source identity
    // across every loaded pack and write the assigned union row, exactly like
    // the tag-5 squad path. A leaf that declares no source id may stay on a
    // native row, but a private-looking number without identity is refused.
    size_t resolved_leaves = 0;
    size_t unresolved_leaves = 0;
    for (ShadowFormation* formation : m_records) {
        if (!formation) continue;
        for (size_t i = 0; i < formation->sub_units.size() && i < 17; ++i) {
            SubUnitSlot& slot = formation->sub_units[i];
            if (slot.type_tag != 9) continue;
            if (slot.has_source_target_id && slot.source_target_id != 0) {
                uint32_t union_row = 0;
                if (!ResolvePersonnelSupportSelectorUnionRow(
                        formation->source_title, slot.source_target_id, union_row)) {
                    AIO_LOG_ERROR("[ShadowTable] Formation %u row %zu source support %s:%u has "
                                  "no prepared selector union row; refusing the load",
                                  formation->host_token, i, formation->source_title.c_str(),
                                  slot.source_target_id);
                    ++unresolved_leaves;
                    continue;
                }
                slot.target_slot = union_row;
                formation->Payload()->fields.sub_units[i].fid = union_row;
                ++resolved_leaves;
            } else if (slot.target_slot >= NATIVE_SUPPORT_SELECTOR_ROWS) {
                AIO_LOG_ERROR("[ShadowTable] Formation %u row %zu type-9 target %u is outside "
                              "the %u native selector rows and declares no source id",
                              formation->host_token, i, slot.target_slot,
                              NATIVE_SUPPORT_SELECTOR_ROWS);
                ++unresolved_leaves;
            }
        }
    }
    AIO_LOG_INFO("[ShadowTable] Support union rows: %zu selector / %zu payload row(s), "
                 "selector rows %u..%u, payload rows %u..%u; %zu tag9 leaf/leaves resolved "
                 "(%zu unresolved)",
                 selectors.size(), payloads.size(), NATIVE_SUPPORT_SELECTOR_ROWS,
                 m_support_selector_union_row_count - 1, NATIVE_SUPPORT_PAYLOAD_ROWS,
                 m_support_payload_union_row_count - 1, resolved_leaves, unresolved_leaves);
    return unresolved_leaves == 0;
}

bool ShadowTable::ResolvePersonnelSupportSelectorUnionRow(
    const std::string& source_title, uint32_t source_id, uint32_t& union_row) const {
    union_row = 0;
    if (source_title.empty() || source_id == 0) return false;
    const auto it = m_support_selector_union_row_by_source.find(
        ShadowVehicleKey{source_title, source_id});
    if (it == m_support_selector_union_row_by_source.end()) return false;
    union_row = it->second;
    return true;
}

bool ShadowTable::ResolvePersonnelSupportPayloadUnionRow(
    const std::string& source_title, uint32_t source_payload_id,
    uint32_t& union_row) const {
    union_row = 0;
    if (source_title.empty() || source_payload_id == 0) return false;
    const auto it = m_support_payload_union_row_by_source.find(
        ShadowVehicleKey{source_title, source_payload_id});
    if (it == m_support_payload_union_row_by_source.end()) return false;
    union_row = it->second;
    return true;
}

bool ShadowTable::AirSupportStreamIdForSource(uint32_t source_id,
                                             uint32_t& stream_id) {
    stream_id = 0;
    if (source_id == 0 || source_id > AIR_STREAM_ID_MAX_SOURCE) return false;
    stream_id = AIR_STREAM_ID_BASE + source_id;
    return true;
}

namespace {

uint32_t ReadAirPayloadDword(const uint8_t* base, size_t offset) {
    uint32_t value = 0;
    memcpy(&value, base + offset, sizeof(value));
    return value;
}

void WriteAirPayloadDword(uint8_t* base, size_t offset, uint32_t value) {
    memcpy(base + offset, &value, sizeof(value));
}

int16_t ReadAirPayloadWord(const uint8_t* base, size_t offset) {
    int16_t value = 0;
    memcpy(&value, base + offset, sizeof(value));
    return value;
}

bool AirSupportAircraftRowsEqual(const AirSupportAircraftRegistration& a,
                                 const AirSupportAircraftRegistration& b) {
    // Compares one pack's redeclaration of one conversion. The pack-local
    // union-row plan is deliberately excluded (a document may restate it), and
    // pack_scope is compared by the caller: two different scopes are never
    // merged, because the union identity keeps only (source_title, source_id)
    // and their provenance scopes cannot both be kept.
    if (a.source_window_index != b.source_window_index || a.stream_id != b.stream_id ||
        a.entry_count != b.entry_count) {
        return false;
    }
    for (uint32_t slot = 0; slot < AIR_AIRCRAFT_ENTRY_COUNT; ++slot) {
        const AirSupportWeaponEntry& ea = a.entries[slot];
        const AirSupportWeaponEntry& eb = b.entries[slot];
        if (ea.slot_index != eb.slot_index || ea.source_weapon_id != eb.source_weapon_id ||
            ea.count != eb.count) {
            return false;
        }
    }
    return true;
}

}  // namespace

bool ShadowTable::AddAirSupportAircraftPrivateRow(
    const AirSupportAircraftPrivateRow& row) {
    uint32_t expected_stream = 0;
    if (row.source_title.empty() || row.pack_scope.empty() ||
        !AirSupportStreamIdForSource(row.source_id, expected_stream)) {
        AIO_LOG_ERROR("[ShadowTable] Rejected air-support aircraft row: source %u is outside "
                      "the private stream band (title='%s'; pack='%s'; accepted source ids "
                      "1..%u)",
                      row.source_id, row.source_title.c_str(), row.pack_scope.c_str(),
                      AIR_STREAM_ID_MAX_SOURCE);
        return false;
    }
    if (row.stream_id != expected_stream) {
        AIO_LOG_ERROR("[ShadowTable] Air-support aircraft %s:%u declares stream id %u but the "
                      "deterministic identity is %u (0x%04X + source id)",
                      row.source_title.c_str(), row.source_id, row.stream_id,
                      expected_stream, AIR_STREAM_ID_BASE);
        return false;
    }
    if (row.declared_union_row < NATIVE_AIR_AIRCRAFT_ROWS ||
        row.entry_count > AIR_AIRCRAFT_ENTRY_COUNT) {
        AIO_LOG_ERROR("[ShadowTable] Rejected air-support aircraft row %s:%u: union row %u or "
                      "entry count %u is invalid", row.source_title.c_str(), row.source_id,
                      row.declared_union_row, row.entry_count);
        return false;
    }
    if (ReadAirPayloadDword(row.payload.data(), AIR_AIRCRAFT_ORDINAL_OFFSET) !=
            row.declared_union_row ||
        ReadAirPayloadDword(row.payload.data(), AIR_AIRCRAFT_STREAM_ID_OFFSET) !=
            expected_stream) {
        AIO_LOG_ERROR("[ShadowTable] Air-support aircraft %s:%u row bytes disagree with its "
                      "declared ordinal %u / stream id %u",
                      row.source_title.c_str(), row.source_id, row.declared_union_row,
                      expected_stream);
        return false;
    }
    for (const auto& existing : m_air_aircraft_source_rows) {
        if (existing.source_title != row.source_title ||
            existing.source_id != row.source_id) {
            continue;
        }
        if (existing.pack_scope != row.pack_scope) {
            // The union identity is (source_title, source_id), so the two rows
            // would occupy one union row; merging them would silently give its
            // provenance one pack's scope while the other pack declares it.
            // Refuse instead of choosing a scope by load order.
            AIO_LOG_ERROR("[ShadowTable] Air-support aircraft %s:%u is declared by two pack "
                          "scopes ('%s' and '%s'); refusing to merge their provenance",
                          row.source_title.c_str(), row.source_id,
                          existing.pack_scope.c_str(), row.pack_scope.c_str());
            return false;
        }
        if (!AirSupportAircraftRowsEqual(existing, row)) {
            AIO_LOG_ERROR("[ShadowTable] Air-support aircraft %s:%u is declared twice with "
                          "different bindings", row.source_title.c_str(), row.source_id);
            return false;
        }
        // Byte equality is checked against the materialized canonical rows
        // before either row is rebound; registration retains metadata only.
    }
    m_air_aircraft_source_rows.push_back(row);
    return true;
}

bool ShadowTable::AddAirSupportWindowPrivateRow(
    const AirSupportWindowPrivateRow& row) {
    if (row.source_title.empty() || row.declared_union_row < NATIVE_AIR_WINDOW_ROWS) {
        AIO_LOG_ERROR("[ShadowTable] Rejected air-support window row: invalid identity "
                      "(title='%s' window=%u union row=%u)",
                      row.source_title.c_str(), row.source_window_index,
                      row.declared_union_row);
        return false;
    }
    if (ReadAirPayloadDword(row.payload.data(), AIR_WINDOW_ORDINAL_OFFSET) !=
        row.declared_union_row) {
        AIO_LOG_ERROR("[ShadowTable] Air-support window %s:%u row +0x00 is %u, not the "
                      "declared union row %u", row.source_title.c_str(),
                      row.source_window_index,
                      ReadAirPayloadDword(row.payload.data(), AIR_WINDOW_ORDINAL_OFFSET),
                      row.declared_union_row);
        return false;
    }
    m_air_window_source_rows.push_back(row);
    return true;
}

bool ShadowTable::AddAirSupportWeaponPrivateRow(
    const AirSupportWeaponPrivateRow& row) {
    if (row.source_title.empty() || row.declared_union_row < NATIVE_AIR_WEAPON_ROWS) {
        AIO_LOG_ERROR("[ShadowTable] Rejected air-support weapon row: invalid identity "
                      "(title='%s' weapon=%u union row=%u)",
                      row.source_title.c_str(), row.source_weapon_id,
                      row.declared_union_row);
        return false;
    }
    if (ReadAirPayloadDword(row.payload.data(), AIR_WEAPON_ORDINAL_OFFSET) !=
        row.declared_union_row) {
        AIO_LOG_ERROR("[ShadowTable] Air-support weapon %s:%u row +0x00 is %u, not the "
                      "declared union row %u", row.source_title.c_str(),
                      row.source_weapon_id,
                      ReadAirPayloadDword(row.payload.data(), AIR_WEAPON_ORDINAL_OFFSET),
                      row.declared_union_row);
        return false;
    }
    m_air_weapon_source_rows.push_back(row);
    return true;
}

bool ShadowTable::PrepareAirSupportUnionRows() {
    m_air_aircraft_union_row_by_source.clear();
    m_air_window_union_row_by_source.clear();
    m_air_weapon_union_row_by_source.clear();
    m_air_aircraft_union_row_count = NATIVE_AIR_AIRCRAFT_ROWS;
    m_air_window_union_row_count = NATIVE_AIR_WINDOW_ROWS;
    m_air_weapon_union_row_count = NATIVE_AIR_WEAPON_ROWS;

    if (m_air_aircraft_source_rows.empty() && m_air_window_source_rows.empty() &&
        m_air_weapon_source_rows.empty()) {
        return true;
    }
    if (m_host_base == 0) {
        AIO_LOG_ERROR("[ShadowTable] Air-support union requires the host image base");
        return false;
    }

    auto reset_and_fail = [&]() -> bool {
        m_air_aircraft_union_row_by_source.clear();
        m_air_window_union_row_by_source.clear();
        m_air_weapon_union_row_by_source.clear();
        m_air_aircraft_union_row_count = NATIVE_AIR_AIRCRAFT_ROWS;
        m_air_window_union_row_count = NATIVE_AIR_WINDOW_ROWS;
        m_air_weapon_union_row_count = NATIVE_AIR_WEAPON_ROWS;
        return false;
    };

    auto& aircraft = m_air_aircraft_source_rows;
    auto& windows = m_air_window_source_rows;
    auto& weapons = m_air_weapon_source_rows;
    auto& canonical = CanonicalTables::Instance();
    MaterializeSpan aircraft_span{}, window_span{}, weapon_span{};
    auto bind_rows = [&](auto& rows, TableId table, uint32_t stride,
                         auto source_key, MaterializeSpan& span) -> bool {
        if (!canonical.SpanFor(table, &span)) return rows.empty();
        if (span.private_rows != rows.size() || span.stride != stride) return false;
        for (size_t i = 0; i < rows.size(); ++i) {
            auto& row = rows[i];
            uint8_t* bytes = ResolveCanonicalPrivateRow(
                table, row.pack_ordinal, source_key(row), stride, row.handle);
            if (!bytes) return false;
            for (size_t j = 0; j < i; ++j) {
                const auto& prior = rows[j];
                if (prior.source_title != row.source_title ||
                    source_key(prior) != source_key(row)) continue;
                uint32_t prior_stride = 0;
                const uint8_t* prior_bytes =
                    canonical.MutableRowBytes(prior.handle, &prior_stride);
                if (!prior_bytes || prior_stride != stride ||
                    std::memcmp(bytes, prior_bytes, stride) != 0) {
                    AIO_LOG_ERROR("[ShadowTable] Air-support table %u source %s:%u "
                                  "has conflicting canonical rows",
                                  static_cast<uint32_t>(table), row.source_title.c_str(),
                                  source_key(row));
                    return false;
                }
            }
        }
        return true;
    };
    if (!bind_rows(windows, TableId::kAirSupportWindow, AIR_WINDOW_STRIDE,
                   [](const auto& row) { return row.source_window_index; }, window_span) ||
        !bind_rows(weapons, TableId::kAirSupportWeapon, AIR_WEAPON_STRIDE,
                   [](const auto& row) { return row.source_weapon_id; }, weapon_span) ||
        !bind_rows(aircraft, TableId::kAirSupportAircraft, AIR_AIRCRAFT_STRIDE,
                   [](const auto& row) { return row.source_id; }, aircraft_span)) {
        AIO_LOG_ERROR("[ShadowTable] Air-support registrations disagree with canonical spans");
        return reset_and_fail();
    }

    // Window records first: the aircraft rows name them.
    for (const auto& row : windows) {
        const uint32_t union_row = row.handle.row;
        uint32_t stride = 0;
        uint8_t* dst = canonical.MutableRowBytes(row.handle, &stride);
        if (!dst || stride != AIR_WINDOW_STRIDE) return reset_and_fail();
        WriteAirPayloadDword(dst, AIR_WINDOW_ORDINAL_OFFSET, union_row);
        m_air_window_union_row_by_source.emplace(
            ShadowVehicleKey{row.source_title, row.source_window_index}, union_row);
    }
    m_air_window_union_row_count = windows.empty() ? NATIVE_AIR_WINDOW_ROWS
        : window_span.private_row0 + window_span.private_rows;

    // Weapon rows next: every private weapon row must reference an Ammo row this
    // same load prepared (a native row index, or a registered private Ammo row).
    for (const auto& row : weapons) {
        const uint32_t union_row = row.handle.row;
        uint32_t stride = 0;
        uint8_t* dst = canonical.MutableRowBytes(row.handle, &stride);
        if (!dst || stride != AIR_WEAPON_STRIDE) return reset_and_fail();
        const uint32_t ammo_index =
            ReadAirPayloadDword(dst, AIR_WEAPON_AMMO_INDEX_OFFSET);
        const bool ammo_is_native = ammo_index <= NATIVE_MAX_AMMO_ID;
        if (!ammo_is_native && FindNativeAmmoRowById(ammo_index) == nullptr) {
            AIO_LOG_ERROR("[ShadowTable] Air-support weapon %s:%u names Ammo row %u that is "
                          "neither a native row nor a private row this load registered; the "
                          "ballistic chart writer would index outside both",
                          row.source_title.c_str(), row.source_weapon_id, ammo_index);
            return reset_and_fail();
        }
        WriteAirPayloadDword(dst, AIR_WEAPON_ORDINAL_OFFSET, union_row);
        m_air_weapon_union_row_by_source.emplace(
            ShadowVehicleKey{row.source_title, row.source_weapon_id}, union_row);
    }
    m_air_weapon_union_row_count = weapons.empty() ? NATIVE_AIR_WEAPON_ROWS
        : weapon_span.private_row0 + weapon_span.private_rows;

    // The native identity column is the one place a private stream id can
    // collide with a shipped row. Read it from the host image, not from a list.
    std::unordered_set<uint32_t> used_stream_ids;
    for (uint32_t i = 0; i < NATIVE_AIR_AIRCRAFT_ROWS; ++i) {
        uint32_t native_id = 0;
        memcpy(&native_id,
               reinterpret_cast<const void*>(m_host_base + RVA_NATIVE_AIR_AIRCRAFT_ROW0 +
                                             static_cast<uintptr_t>(i) * AIR_AIRCRAFT_STRIDE +
                                             AIR_AIRCRAFT_STREAM_ID_OFFSET),
               sizeof(native_id));
        used_stream_ids.insert(native_id);
    }

    uint32_t min_stream = 0xFFFFFFFFu;
    uint32_t max_stream = 0;
    for (const auto& row : aircraft) {
        const uint32_t union_row = row.handle.row;
        uint32_t stride = 0;
        uint8_t* dst = canonical.MutableRowBytes(row.handle, &stride);
        if (!dst || stride != AIR_AIRCRAFT_STRIDE) return reset_and_fail();
        uint32_t stream_id = 0;
        if (!AirSupportStreamIdForSource(row.source_id, stream_id) ||
            stream_id != row.stream_id ||
            ReadAirPayloadDword(dst, AIR_AIRCRAFT_STREAM_ID_OFFSET) !=
                stream_id) {
            AIO_LOG_ERROR("[ShadowTable] Air-support aircraft %s:%u stream identity is not "
                          "deterministic", row.source_title.c_str(), row.source_id);
            return reset_and_fail();
        }
        if (!used_stream_ids.insert(stream_id).second) {
            AIO_LOG_ERROR("[ShadowTable] Air-support aircraft %s:%u stream id %u collides with "
                          "a native or another private row", row.source_title.c_str(),
                          row.source_id, stream_id);
            return reset_and_fail();
        }
        uint32_t window_union_row = 0;
        if (!ResolveAirSupportWindowUnionRow(row.source_title, row.source_window_index,
                                             window_union_row)) {
            AIO_LOG_ERROR("[ShadowTable] Air-support aircraft %s:%u names window %u with no "
                          "prepared private window row", row.source_title.c_str(),
                          row.source_id, row.source_window_index);
            return reset_and_fail();
        }
        size_t declared_entries = 0;
        for (uint32_t slot = 0; slot < AIR_AIRCRAFT_ENTRY_COUNT; ++slot) {
            const size_t entry_offset =
                AIR_AIRCRAFT_ENTRY_OFFSET + static_cast<size_t>(slot) * AIR_AIRCRAFT_ENTRY_STRIDE;
            const uint32_t shipped_weapon =
                ReadAirPayloadDword(dst, entry_offset);
            const int16_t shipped_count =
                ReadAirPayloadWord(dst, entry_offset + sizeof(uint32_t));
            const AirSupportWeaponEntry& entry = row.entries[slot];
            if (entry.source_weapon_id == 0) {
                if (entry.slot_index != 0) {
                    AIO_LOG_ERROR("[ShadowTable] Air-support aircraft %s:%u empty slot %u "
                                  "declares slot index %u", row.source_title.c_str(),
                                  row.source_id, slot, entry.slot_index);
                    return reset_and_fail();
                }
                if (shipped_weapon != 0 || shipped_count != 0) {
                    AIO_LOG_ERROR("[ShadowTable] Air-support aircraft %s:%u slot %u carries a "
                                  "weapon reference the document does not declare",
                                  row.source_title.c_str(), row.source_id, slot);
                    return reset_and_fail();
                }
                continue;
            }
            if (entry.slot_index != slot) {
                AIO_LOG_ERROR("[ShadowTable] Air-support aircraft %s:%u entry %u is indexed as "
                              "slot %u", row.source_title.c_str(), row.source_id,
                              entry.slot_index, slot);
                return reset_and_fail();
            }
            ++declared_entries;
            uint32_t weapon_union_row = 0;
            if (!ResolveAirSupportWeaponUnionRow(row.source_title, entry.source_weapon_id,
                                                 weapon_union_row)) {
                AIO_LOG_ERROR("[ShadowTable] Air-support aircraft %s:%u slot %u names weapon %u "
                              "with no prepared private weapon row", row.source_title.c_str(),
                              row.source_id, entry.source_weapon_id);
                return reset_and_fail();
            }
            // The aircraft entry copies the private weapon row's Ammo index, so
            // that index has to name a row this load prepared. Zero or an
            // unregistered id would leave the native ballistic chart writer
            // reading an empty row instead of the weapon the pack declared.
            {
                if (weapon_union_row < weapon_span.private_row0 ||
                    weapon_union_row - weapon_span.private_row0 >= weapon_span.private_rows) {
                    AIO_LOG_ERROR("[ShadowTable] Air-support aircraft %s:%u slot %u weapon %u "
                                  "resolved to union row %u outside the %zu shipped private "
                                  "row(s)", row.source_title.c_str(), row.source_id, slot,
                                  entry.source_weapon_id, weapon_union_row, weapons.size());
                    return reset_and_fail();
                }
                const uint32_t entry_ammo = ReadAirPayloadDword(
                    weapon_span.bytes + static_cast<size_t>(weapon_union_row) * AIR_WEAPON_STRIDE,
                    AIR_WEAPON_AMMO_INDEX_OFFSET);
                if (entry_ammo == 0) {
                    AIO_LOG_ERROR("[ShadowTable] Air-support aircraft %s:%u slot %u weapon %u "
                                  "carries no Ammo index; the chart writer would read an empty row",
                                  row.source_title.c_str(), row.source_id, slot,
                                  entry.source_weapon_id);
                    return reset_and_fail();
                }
                if (entry_ammo > NATIVE_MAX_AMMO_ID &&
                    FindNativeAmmoRowById(entry_ammo) == nullptr) {
                    AIO_LOG_ERROR("[ShadowTable] Air-support aircraft %s:%u slot %u weapon %u "
                                  "names Ammo row %u that this load neither ships nor prepares",
                                  row.source_title.c_str(), row.source_id, slot,
                                  entry.source_weapon_id, entry_ammo);
                    return reset_and_fail();
                }
            }
            if (shipped_count != entry.count) {
                AIO_LOG_ERROR("[ShadowTable] Air-support aircraft %s:%u slot %u count %d differs "
                              "from the declared %d", row.source_title.c_str(), row.source_id,
                              slot, static_cast<int>(shipped_count),
                              static_cast<int>(entry.count));
                return reset_and_fail();
            }
            // The pack ships its own same-pack plan; anything outside the shipped
            // private row span means the document and the row disagree.
            if (shipped_weapon >= NATIVE_AIR_WEAPON_ROWS + weapons.size()) {
                AIO_LOG_ERROR("[ShadowTable] Air-support aircraft %s:%u slot %u names union "
                              "weapon row %u beyond the %zu shipped private row(s)",
                              row.source_title.c_str(), row.source_id, slot, shipped_weapon,
                              weapons.size());
                return reset_and_fail();
            }
        }
        if (declared_entries != row.entry_count) {
            AIO_LOG_ERROR("[ShadowTable] Air-support aircraft %s:%u declares %u entr(ies) but "
                          "carries %zu", row.source_title.c_str(), row.source_id,
                          row.entry_count, declared_entries);
            return reset_and_fail();
        }
        WriteAirPayloadDword(dst, AIR_AIRCRAFT_ORDINAL_OFFSET, union_row);
        WriteAirPayloadDword(dst, AIR_AIRCRAFT_STREAM_ID_OFFSET, stream_id);
        WriteAirPayloadDword(dst, AIR_AIRCRAFT_WINDOW_OFFSET, window_union_row);
        for (uint32_t slot = 0; slot < AIR_AIRCRAFT_ENTRY_COUNT; ++slot) {
            const AirSupportWeaponEntry& entry = row.entries[slot];
            if (entry.source_weapon_id == 0) continue;
            // The entry copies an already-validated weapon union row. Resolving
            // again and dropping the answer would write the initial 0 into the
            // entry, which the native chart writer reads as "no weapon"; the
            // lookup only runs here to prove the row this pass validated is the
            // one the map still names.
            uint32_t write_weapon_row = 0;
            if (!ResolveAirSupportWeaponUnionRow(row.source_title, entry.source_weapon_id,
                                                 write_weapon_row) ||
                write_weapon_row == 0) {
                AIO_LOG_ERROR("[ShadowTable] Air-support aircraft %s:%u slot %u weapon %u has no "
                              "union row while its entry is written; refusing instead of storing "
                              "an empty weapon", row.source_title.c_str(), row.source_id, slot,
                              entry.source_weapon_id);
                return reset_and_fail();
            }
            WriteAirPayloadDword(
                dst, AIR_AIRCRAFT_ENTRY_OFFSET +
                         static_cast<size_t>(slot) * AIR_AIRCRAFT_ENTRY_STRIDE,
                write_weapon_row);
        }
        m_air_aircraft_union_row_by_source.emplace(
            ShadowVehicleKey{row.source_title, row.source_id}, union_row);
        if (stream_id < min_stream) min_stream = stream_id;
        if (stream_id > max_stream) max_stream = stream_id;
    }
    m_air_aircraft_union_row_count = aircraft.empty() ? NATIVE_AIR_AIRCRAFT_ROWS
        : aircraft_span.private_row0 + aircraft_span.private_rows;

    // Type-10 formation leaves address the aircraft table by node+0x0C, which
    // the native case-10 constructor multiplies by 0x80. That field is the union
    // ROW; the row's +0x04 stream id is the separate save/stream token. A leaf
    // that declares no source identity may stay on a native row, but a private
    // number without identity is refused, and a stream id in that field is
    // named explicitly instead of being accepted.
    size_t resolved_leaves = 0;
    size_t unresolved_leaves = 0;
    for (ShadowFormation* formation : m_records) {
        if (!formation) continue;
        for (size_t i = 0; i < formation->sub_units.size() && i < 17; ++i) {
            SubUnitSlot& slot = formation->sub_units[i];
            if (slot.type_tag != 10) continue;
            if (slot.has_source_target_id && slot.source_target_id != 0) {
                uint32_t union_row = 0;
                if (!ResolveAirSupportAircraftUnionRow(
                        formation->source_title, slot.source_target_id, union_row)) {
                    AIO_LOG_ERROR("[ShadowTable] Formation %u row %zu source aircraft %s:%u has "
                                  "no prepared aircraft union row; refusing the load",
                                  formation->host_token, i, formation->source_title.c_str(),
                                  slot.source_target_id);
                    ++unresolved_leaves;
                    continue;
                }
                slot.target_slot = union_row;
                formation->Payload()->fields.sub_units[i].fid = union_row;
                ++resolved_leaves;
            } else if (slot.target_slot >= NATIVE_AIR_AIRCRAFT_ROWS) {
                AIO_LOG_ERROR("[ShadowTable] Formation %u row %zu type-10 target %u is outside "
                              "the %u native aircraft rows and declares no source id%s",
                              formation->host_token, i, slot.target_slot,
                              NATIVE_AIR_AIRCRAFT_ROWS,
                              slot.target_slot >= AIR_STREAM_ID_BASE &&
                                      slot.target_slot <= AIR_STREAM_ID_LIMIT
                                  ? " (the value is in the private 16-bit stream-id band, "
                                    "not a union row)"
                                  : "");
                ++unresolved_leaves;
            }
        }
    }
    AIO_LOG_INFO("[ShadowTable] Air-support union rows: %zu aircraft / %zu window / %zu weapon "
                 "row(s), aircraft %u..%u, window %u..%u, weapon %u..%u, stream ids "
                 "0x%04X..0x%04X; %zu tag10 leaf/leaves resolved (%zu unresolved)",
                 aircraft.size(), windows.size(), weapons.size(),
                 NATIVE_AIR_AIRCRAFT_ROWS, m_air_aircraft_union_row_count - 1,
                 NATIVE_AIR_WINDOW_ROWS, m_air_window_union_row_count - 1,
                 NATIVE_AIR_WEAPON_ROWS, m_air_weapon_union_row_count - 1,
                 min_stream == 0xFFFFFFFFu ? 0u : min_stream, max_stream,
                 resolved_leaves, unresolved_leaves);
    return unresolved_leaves == 0;
}

bool ShadowTable::ResolveAirSupportAircraftUnionRow(const std::string& source_title,
                                                    uint32_t source_id,
                                                    uint32_t& union_row) const {
    union_row = 0;
    if (source_title.empty() || source_id == 0) return false;
    const auto it = m_air_aircraft_union_row_by_source.find(
        ShadowVehicleKey{source_title, source_id});
    if (it == m_air_aircraft_union_row_by_source.end()) return false;
    union_row = it->second;
    return true;
}

bool ShadowTable::ResolveAirSupportWindowUnionRow(
    const std::string& source_title, uint32_t source_window_index,
    uint32_t& union_row) const {
    union_row = 0;
    if (source_title.empty()) return false;
    const auto it = m_air_window_union_row_by_source.find(
        ShadowVehicleKey{source_title, source_window_index});
    if (it == m_air_window_union_row_by_source.end()) return false;
    union_row = it->second;
    return true;
}

bool ShadowTable::ResolveAirSupportWeaponUnionRow(const std::string& source_title,
                                                  uint32_t source_weapon_id,
                                                  uint32_t& union_row) const {
    union_row = 0;
    if (source_title.empty() || source_weapon_id == 0) return false;
    const auto it = m_air_weapon_union_row_by_source.find(
        ShadowVehicleKey{source_title, source_weapon_id});
    if (it == m_air_weapon_union_row_by_source.end()) return false;
    union_row = it->second;
    return true;
}

bool ShadowTable::AddPersonnelD40PrivateRow(const PersonnelD40PrivateRow& row) {
    // D40 row 0 is a real native row and a legal class-B index. The identity
    // here is the source tuple, so 0 must remain a valid source value too.
    if (row.source_title.empty() || row.pack_scope.empty() || row.source_template_id == 0 ||
        row.descriptor_ordinal >= PERSONNEL_PRIVATE_ORDINAL_LIMIT) {
        AIO_LOG_ERROR("[ShadowTable] Rejected D40 private row: invalid identity (title='%s' pack='%s' ordinal=%u template=%u d40=%u)",
                      row.source_title.c_str(), row.pack_scope.c_str(), row.descriptor_ordinal,
                      row.source_template_id, row.source_d40_id);
        return false;
    }
    for (const auto& existing : m_personnel_d40_source_rows) {
        if (existing.pack_scope != row.pack_scope) continue;
        if (existing.descriptor_ordinal == row.descriptor_ordinal) {
            AIO_LOG_ERROR("[ShadowTable] D40 private ordinal %s:%u is declared twice",
                          row.source_title.c_str(), row.descriptor_ordinal);
            return false;
        }
        if (existing.source_template_id == row.source_template_id &&
            existing.source_d40_id == row.source_d40_id) {
            AIO_LOG_ERROR("[ShadowTable] D40 private identity %s template %u D40 %u is declared twice",
                          row.source_title.c_str(), row.source_template_id, row.source_d40_id);
            return false;
        }
    }
    m_personnel_d40_source_rows.push_back(row);
    return true;
}

bool ShadowTable::AddPersonnelCrewDefinitionPrivateRow(
    const PersonnelCrewDefinitionPrivateRow& row) {
    return AddPersonnelCrewDefinitionPrivateRowInPack(row.source_title, row.source_title, row,
                                                      false, 0, false, 0);
}

bool ShadowTable::AddPersonnelProfilePrivateRow(const PersonnelProfilePrivateRow& row) {
    return AddPersonnelProfilePrivateRowInPack(row.source_title, row.source_title, row);
}

bool ShadowTable::AddPersonnelAppearancePrivateRow(const PersonnelAppearancePrivateRow& row) {
    const std::string eff_scope = EffectivePackScope(row.pack_scope, row.source_title);
    return AddPersonnelAppearancePrivateRowInPack(eff_scope, row.source_title, row, 0, false, 0);
}

bool ShadowTable::PreparePersonnelPrivateUnionRows() {
    m_personnel_d38_union_row_by_ordinal.clear();
    m_personnel_d38_union_row_by_pack_ordinal.clear();
    m_personnel_smallarm_union_row_by_ordinal.clear();
    m_personnel_smallarm_union_row_by_source.clear();
    m_personnel_d40_union_row_by_ordinal.clear();
    m_personnel_d40_union_row_by_pack_ordinal.clear();
    m_personnel_crew_definition_union_row_by_ordinal.clear();
    m_personnel_crew_definition_union_row_by_pack_ordinal.clear();
    m_personnel_profile_union_row_by_ordinal.clear();
    m_personnel_profile_union_row_by_pack_ordinal.clear();
    m_personnel_appearance_union_row_by_result.clear();
    m_personnel_appearance_union_row_by_pack_result.clear();
    m_crew_def_provenance_slots.clear();
    m_crew_def_provenance_by_token.clear();
    m_appearance_provenance_slots.clear();
    m_appearance_provenance_by_key.clear();
    m_personnel_profile_union_row_by_ordinal.clear();
    m_personnel_appearance_union_row_by_result.clear();
    m_personnel_d38_union_row_count = 0;
    m_personnel_smallarm_union_row_count = 0;
    m_personnel_d40_union_row_count = 0;
    m_personnel_crew_definition_union_row_count = 0;
    m_personnel_profile_union_row_count = 0;
    m_personnel_appearance_union_row_count = 0;

    // 0a. Combination pairs. Relocate both logical rows once, before the D38
    // rows that reference them are published. Each unique (pack_scope, selector)
    // gets a 1-based global index that becomes the low 16 bits of the installed
    // selector; the assigned pair is stored beside it. A pair whose rows are not
    // this pack's declared private primary rows fails the assembly, so an
    // unknown combination is refused rather than degraded to a single primary.
    m_personnel_d38_combination_global_index.clear();
    m_personnel_d38_combination_assigned.clear();
    if (!m_personnel_d38_combination_pairs.empty()) {
        try {
            m_personnel_d38_combination_assigned.reserve(
                m_personnel_d38_combination_pairs.size());
        } catch (...) {
            AIO_LOG_ERROR("[ShadowTable] Allocation failed while preparing combination pairs");
            return false;
        }
        for (const auto& pair : m_personnel_d38_combination_pairs) {
            uint32_t primary = 0;
            uint32_t secondary = 0;
            if (!RelocatePrimaryIdentity(pair.pack_scope, pair.primary_logical_ordinal,
                                         pair.primary_persistent_key, primary) ||
                !RelocatePrimaryIdentity(pair.pack_scope, pair.secondary_logical_ordinal,
                                         pair.secondary_persistent_key, secondary)) {
                AIO_LOG_ERROR("[ShadowTable] combination selector %u of pack '%s' names "
                              "primary %u/%u or secondary %u/%u whose persistent key disagrees "
                              "with the declared logical row; refusing the content instead of "
                              "building a single-primary weapon",
                              pair.combination_selector, pair.pack_scope.c_str(),
                              pair.primary_logical_ordinal, pair.primary_persistent_key,
                              pair.secondary_logical_ordinal, pair.secondary_persistent_key);
                return false;
            }
            if (primary < READER_OBSERVED_NATIVE_PRIMARY_ROWS ||
                secondary < READER_OBSERVED_NATIVE_PRIMARY_ROWS) {
                AIO_LOG_ERROR("[ShadowTable] combination selector %u of pack '%s' resolves to "
                              "native rows %u/%u; a combination must name this pack's private "
                              "primary rows",
                              pair.combination_selector, pair.pack_scope.c_str(), primary,
                              secondary);
                return false;
            }
            auto& scope = m_personnel_d38_combination_global_index[pair.pack_scope];
            if (scope.find(pair.combination_selector) != scope.end()) {
                AIO_LOG_ERROR("[ShadowTable] combination selector %u of pack '%s' was declared "
                              "twice",
                              pair.combination_selector, pair.pack_scope.c_str());
                return false;
            }
            scope[pair.combination_selector] =
                static_cast<uint32_t>(m_personnel_d38_combination_assigned.size()) + 1;
            m_personnel_d38_combination_assigned.emplace_back(primary, secondary);
        }
    }

    if (m_personnel_d38_source_rows.empty() &&
        m_personnel_smallarm_source_rows.empty() &&
        m_personnel_d40_source_rows.empty() &&
        m_personnel_crew_definition_source_rows.empty() &&
        m_personnel_profile_source_rows.empty() &&
        m_personnel_appearance_source_rows.empty()) {
        return true;
    }

    // 0. Smallarm full rows: 31 native rows plus appended private rows from 31.
    //    The producer assigns a pack-local self index and a fresh token. Union
    //    rows are assigned after every pack is registered, so the prepared row
    //    is rewritten to its global union index and the token map is checked
    //    across titles (a pack-local token can collide with another title's).
    if (!SortPersonnelRows(m_personnel_smallarm_source_rows)) return false;
    MaterializeSpan smallarm_span{};
    if (!m_personnel_smallarm_source_rows.empty() &&
        (!CanonicalTables::Instance().SpanFor(TableId::kPersonnelSmallarm, &smallarm_span) ||
         smallarm_span.private_rows != m_personnel_smallarm_source_rows.size())) return false;
    std::unordered_map<uint32_t, uint32_t> smallarm_tokens;
    for (size_t i = 0; i < m_personnel_smallarm_source_rows.size(); ++i) {
        auto& row = m_personnel_smallarm_source_rows[i];
        uint8_t* dst = ResolveCanonicalPrivateRow(
            TableId::kPersonnelSmallarm, row.pack_ordinal, row.source_id,
            PERSONNEL_SMALLARM_STRIDE, row.handle);
        if (!dst) return false;
        const uint32_t union_row = row.handle.row;
        if (!WriteU32At(dst, PERSONNEL_SMALLARM_STRIDE,
                        PERSONNEL_SMALLARM_SELF_INDEX_OFFSET, union_row)) {
            AIO_LOG_ERROR("[ShadowTable] Smallarm row %s:%u cannot carry its union index",
                          row.source_title.c_str(), row.descriptor_ordinal);
            return false;
        }
        // The producer writes the allocated shared-view index at +0x178 (or a
        // declared pack-local alias such as the launcher artifact's 232/233).
        // Every converted row must name a prepared private patch row: a native
        // index would bind the host's model under the converted identity, and an
        // unmatched local value would index a row nobody wrote.
        uint32_t tag_row = 0;
        std::memcpy(&tag_row, dst + PERSONNEL_SMALLARM_TAG_OFFSET, sizeof(tag_row));
        uint32_t mapped = 0;
        if (tag_row == 0 && row.tag_zero_mounted_only) {
            // Explicit producer declaration: this row's only consumer is the
            // mounted class-2 path, which builds no model rig and never reads
            // +0x178. The real zero stays in the installed row unchanged; a
            // tag-zero row without the declaration fails below exactly as before.
            AIO_LOG_INFO("[ShadowTable] Smallarm row %s:%u keeps its declared mounted-only "
                         "tag-zero +0x178 (no model view is resolved)",
                         row.source_title.c_str(), row.descriptor_ordinal);
        } else if (!ResolvePersonnelNameViewUnionRow(row.source_title, tag_row, mapped) ||
                   mapped < PERSONNEL_NAME_VIEW_PRIVATE_START ||
                   m_personnel_name_view_patch_by_target.count(mapped) == 0) {
            AIO_LOG_ERROR("[ShadowTable] Smallarm row %s:%u tag %u names no prepared shared-union "
                          "row (resolved %u); native rows 0..%u are not legal targets for a "
                          "converted row",
                          row.source_title.c_str(), row.descriptor_ordinal, tag_row, mapped,
                          NATIVE_PERSONNEL_NAME_VIEW_ROWS - 1);
            return false;
        }
        if (tag_row != 0 && mapped != tag_row &&
            !WriteU32At(dst, PERSONNEL_SMALLARM_STRIDE,
                        PERSONNEL_SMALLARM_TAG_OFFSET, mapped)) {
            return false;
        }
        uint32_t token = 0;
        std::memcpy(&token, dst + PERSONNEL_SMALLARM_TOKEN_OFFSET, sizeof(token));
        if (token == 0 || token > 0xFFFFu) {
            AIO_LOG_ERROR("[ShadowTable] Smallarm row %s:%u token %u is outside the 16-bit domain",
                          row.source_title.c_str(), row.descriptor_ordinal, token);
            return false;
        }
        const auto inserted = smallarm_tokens.emplace(token, union_row);
        if (!inserted.second) {
            AIO_LOG_ERROR("[ShadowTable] Smallarm token %u collides between union rows %u and %u",
                          token, inserted.first->second, union_row);
            return false;
        }
        m_personnel_smallarm_union_row_by_ordinal.emplace(
            ShadowVehicleKey{row.source_title, row.descriptor_ordinal}, union_row);
        const auto source_inserted = m_personnel_smallarm_union_row_by_source.emplace(
            ShadowVehicleKey{row.source_title, row.source_id}, union_row);
        if (!source_inserted.second) {
            AIO_LOG_ERROR("[ShadowTable] Smallarm source id %s:%u is assigned both union rows "
                          "%u and %u", row.source_title.c_str(), row.source_id,
                          source_inserted.first->second, union_row);
            return false;
        }
    }
    m_personnel_smallarm_union_row_count = static_cast<uint32_t>(
        NATIVE_PERSONNEL_SMALLARM_ROWS + m_personnel_smallarm_source_rows.size());

    // 1. Weapon-set (D38) rows: the native table is a 402-row physical array
    //    at 0x00B272C0 whose rows are [u32 record id][0x34 payload]. The
    //    installer copies the 402 native rows and appends one 0x38 physical
    //    row per private entry, then overwrites +0x00 with the union index.
    //    Each prepared private row therefore carries the payload at +0x04; the
    //    artifact's +0x34 producer chain dword is intentionally not copied,
    //    because on the host that position is the next row's leading id.
    if (!SortPersonnelRows(m_personnel_d38_source_rows)) return false;
    MaterializeSpan d38_span{};
    if (!m_personnel_d38_source_rows.empty() &&
        (!CanonicalTables::Instance().SpanFor(TableId::kPersonnelD38, &d38_span) ||
         d38_span.private_rows != m_personnel_d38_source_rows.size())) return false;
    size_t relocated_d38_selectors = 0;
    for (size_t i = 0; i < m_personnel_d38_source_rows.size(); ++i) {
        auto& row = m_personnel_d38_source_rows[i];
        uint8_t* dst = ResolveCanonicalPrivateRow(
            TableId::kPersonnelD38, row.pack_ordinal, row.source_weapon_set_id,
            PERSONNEL_WEAPON_SET_BYTES, row.handle);
        if (!dst) return false;
        const uint32_t union_row = row.handle.row;
        if (!WriteU32At(dst, PERSONNEL_WEAPON_SET_BYTES, 0, union_row)) return false;
        // +0x00 is the primary selector the native consumers resolve through
        // the primary factory. A native target stores its ordinal (0..117) and
        // stays untouched; a private target stores the reserved reference tag
        // 0x8000+(declared-118), which the runtime selector resolver maps to
        // the physical row. The producer's tag is pack-local, so it must be
        // rewritten to the tag of the ordinal this loader assigned; otherwise
        // a pack whose rows landed after another pack's silently selects the
        // earlier pack's weapon.
        uint32_t selector = 0;
        if (!ReadU32At(dst, PERSONNEL_WEAPON_SET_BYTES, sizeof(uint32_t), selector)) {
            AIO_LOG_ERROR("[ShadowTable] D38 row %s:%u is too short for its primary selector",
                          row.source_title.c_str(), row.descriptor_ordinal);
            return false;
        }
        // The ordinal this row's selector resolved to, once the declared-key
        // path below has assigned one. Zero means the row carries no private
        // primary identity (native selector or empty).
        uint32_t assigned_ordinal = 0;
        if (selector != 0 && IsPersonnelD38CombinationSelector(selector)) {
            // A combination row names its pair, never the primary row alone.
            // The producer's low 16 bits are a pack-local selector; the
            // installed value becomes BASE | global index, which the runtime
            // resolves to (primary, secondary) before the factory is entered.
            if (row.primary_selector_source_domain) {
                AIO_LOG_ERROR("[ShadowTable] D38 row %s:%u carries combination selector 0x%08X "
                              "and claims unresolved source-domain semantics",
                              row.source_title.c_str(), row.descriptor_ordinal, selector);
                return false;
            }
            if (row.has_primary_selector_key) {
                AIO_LOG_ERROR("[ShadowTable] D38 row %s:%u carries combination selector 0x%08X "
                              "and a single-primary persistent key %u; the combination identity "
                              "and the plain-primary binding must not be mixed",
                              row.source_title.c_str(), row.descriptor_ordinal, selector,
                              row.primary_selector_key);
                return false;
            }
            if (!row.has_combination_declaration ||
                row.combination_identity != selector) {
                AIO_LOG_ERROR("[ShadowTable] D38 row %s:%u carries combination selector 0x%08X "
                              "without a matching row-level combination declaration",
                              row.source_title.c_str(), row.descriptor_ordinal, selector);
                return false;
            }
            bool declared_pair_found = false;
            for (const auto& declared : m_personnel_d38_combination_pairs) {
                if (declared.pack_scope != row.pack_scope ||
                    declared.combination_selector != (selector & 0xFFFFu)) {
                    continue;
                }
                declared_pair_found = true;
                if (declared.primary_logical_ordinal !=
                        row.combination_primary_logical_ordinal ||
                    declared.secondary_logical_ordinal !=
                        row.combination_secondary_logical_ordinal ||
                    declared.primary_persistent_key !=
                        row.combination_primary_persistent_key ||
                    declared.secondary_persistent_key !=
                        row.combination_secondary_persistent_key) {
                    AIO_LOG_ERROR("[ShadowTable] D38 row %s:%u combination declaration disagrees "
                                  "with the pairs[] entry for selector 0x%08X",
                                  row.source_title.c_str(), row.descriptor_ordinal, selector);
                    return false;
                }
                break;
            }
            if (!declared_pair_found) {
                AIO_LOG_ERROR("[ShadowTable] D38 row %s:%u carries combination selector 0x%08X "
                              "but the pack declared no matching pair",
                              row.source_title.c_str(), row.descriptor_ordinal, selector);
                return false;
            }
            const uint32_t local = selector & 0xFFFFu;
            uint32_t global = 0;
            const auto scope_it =
                m_personnel_d38_combination_global_index.find(row.pack_scope);
            if (scope_it != m_personnel_d38_combination_global_index.end()) {
                const auto pair_it = scope_it->second.find(local);
                if (pair_it != scope_it->second.end()) global = pair_it->second;
            }
            if (global == 0) {
                AIO_LOG_ERROR("[ShadowTable] D38 row %s:%u carries combination selector %u with "
                              "no published pair in pack '%s'; refusing instead of building a "
                              "single-primary weapon",
                              row.source_title.c_str(), row.descriptor_ordinal, local,
                              row.pack_scope.c_str());
                return false;
            }
            const uint32_t installed =
                PERSONNEL_D38_COMBINATION_REFERENCE_BASE | global;
            if (!WriteU32At(dst, PERSONNEL_WEAPON_SET_BYTES, sizeof(uint32_t), installed)) {
                return false;
            }
        } else if (selector != 0 && !row.primary_selector_source_domain) {
            const bool private_selector = row.has_primary_selector_key ||
                                          selector >= READER_OBSERVED_NATIVE_PRIMARY_ROWS;
            if (private_selector) {
                uint32_t assigned = 0;
                if (!RelocatePrimaryIdentity(row.pack_scope, selector,
                                             row.has_primary_selector_key
                                                 ? row.primary_selector_key
                                                 : 0,
                                             assigned)) {
                    // No second interpretation is tried here. The pack schema
                    // carries the producer's declared ordinal or its tag, never
                    // the physical tag of an already installed union: the
                    // assembler writes that tag itself (see the D38 document
                    // contract in pak_loader.cpp), so an installed-tag input
                    // has no producer and no carrier field that declares it.
                    // Accepting one by decoding it and checking the recorded
                    // owner would also accept a carrier whose declared key
                    // disagrees, which is exactly the identity error this
                    // loader must refuse.
                    AIO_LOG_ERROR("[ShadowTable] D38 row %s:%u selector 0x%04X has no declared "
                                  "private primary row%s",
                                  row.source_title.c_str(), row.descriptor_ordinal,
                                  selector & 0xFFFFu,
                                  row.has_primary_selector_key ? " for its declared key" : "");
                    return false;
                }
                if (assigned < READER_OBSERVED_NATIVE_PRIMARY_ROWS) {
                    // A key may legitimately name a native row only when the
                    // carrier already holds that same native ordinal; anything
                    // else is a private carrier resolved onto a native row.
                    if (selector >= READER_OBSERVED_NATIVE_PRIMARY_ROWS ||
                        assigned != selector) {
                        AIO_LOG_ERROR("[ShadowTable] D38 row %s:%u declares a private selector but "
                                      "resolves to native primary row %u",
                                      row.source_title.c_str(), row.descriptor_ordinal, assigned);
                        return false;
                    }
                } else {
                    assigned_ordinal = assigned;
                    const uint32_t assigned_tag = PrimaryReferenceTag(assigned);
                    if (assigned_tag != selector &&
                        !WriteU32At(dst, PERSONNEL_WEAPON_SET_BYTES, sizeof(uint32_t),
                                    assigned_tag)) {
                        return false;
                    }
                    if (assigned_tag != selector) ++relocated_d38_selectors;
                }
            }
        }
        // The installed +0x00 value is what FUN_0069E330 hands to
        // FUN_0069E2B0, which reads it as a native leaf id / block selector.
        // A value in the reserved private tag band is therefore only publishable
        // when it names a private primary row this table assigned to this pack:
        //  * a relocated private selector is verified against the ordinal it was
        //    just assigned, and
        //  * a SOURCE_BYTES_PRESERVED_UNRESOLVED carrier keeps its source dword;
        //    if that dword happens to sit in the tag band it would alias another
        //    pack's prepared row (or nothing) at runtime.
        // The tag encodes the *assigned* ordinal, so ownership is verified by
        // decoding it and looking up the recorded owner. Re-running the
        // declared-ordinal resolver on a physical tag is exactly the identity
        // domain error this check must not repeat: a pack loaded after another
        // pack's rows would be refused, or validated against another row.
        // Refusing here keeps incomplete content out of the content set instead
        // of letting the consumer substitute a row. Same refusal shape as the
        // checks above: log + return false, and the loader discards the set.
        uint32_t installed_selector = 0;
        if (!ReadU32At(dst, PERSONNEL_WEAPON_SET_BYTES, sizeof(uint32_t), installed_selector)) {
            AIO_LOG_ERROR("[ShadowTable] D38 row %s:%u is too short for its installed selector",
                          row.source_title.c_str(), row.descriptor_ordinal);
            return false;
        }
        uint32_t installed_ordinal = 0;
        const bool installed_tag_shape = DecodePrimaryReferenceTag(installed_selector, installed_ordinal);
        if (IsPersonnelD38CombinationSelector(installed_selector)) {
            uint32_t combo_primary = 0;
            uint32_t combo_secondary = 0;
            if (!ResolvePersonnelD38CombinationSelector(installed_selector, combo_primary,
                                                        combo_secondary) ||
                !PrimaryOrdinalBelongsToPack(row.pack_scope, combo_primary) ||
                !PrimaryOrdinalBelongsToPack(row.pack_scope, combo_secondary)) {
                AIO_LOG_ERROR("[ShadowTable] D38 row %s:%u installed combination selector 0x%08X "
                              "does not resolve to a primary/secondary pair this pack owns; "
                              "refusing instead of building a single-primary weapon",
                              row.source_title.c_str(), row.descriptor_ordinal,
                              installed_selector);
                return false;
            }
        } else if (installed_tag_shape) {
            if (row.primary_selector_source_domain) {
                AIO_LOG_ERROR("[ShadowTable] D38 row %s:%u keeps source-domain bytes 0x%04X in the "
                              "private tag band; refusing instead of publishing a selector that "
                              "aliases a private primary row",
                              row.source_title.c_str(), row.descriptor_ordinal,
                              installed_selector & 0xFFFFu);
                return false;
            }
            if (!PrimaryOrdinalBelongsToPack(row.pack_scope, installed_ordinal) ||
                (assigned_ordinal != 0 && installed_ordinal != assigned_ordinal)) {
                AIO_LOG_ERROR("[ShadowTable] D38 row %s:%u installed selector 0x%04X does not name "
                              "a private primary row this pack owns (decoded ordinal %u)",
                              row.source_title.c_str(), row.descriptor_ordinal,
                              installed_selector & 0xFFFFu, installed_ordinal);
                return false;
            }
        }
        const auto d38_legacy_ins = m_personnel_d38_union_row_by_ordinal.emplace(
            ShadowVehicleKey{row.source_title, row.descriptor_ordinal}, union_row);
        if (!d38_legacy_ins.second && d38_legacy_ins.first->second != union_row) {
            d38_legacy_ins.first->second = UINT32_MAX;
        }
        m_personnel_d38_union_row_by_pack_ordinal[
            PoolIdentityKey{EffectivePackScope(row.pack_scope, row.source_title),
                            row.descriptor_ordinal}] = union_row;
    }
    m_personnel_d38_union_row_count = static_cast<uint32_t>(
        NATIVE_PERSONNEL_WEAPON_SET_ROWS + m_personnel_d38_source_rows.size());

    // 2. Appearance rows: every pack reserves a fixed span (19 for the CMBS
    //    artifact), and later packs start after the whole span. A pack-local
    //    ordinal therefore never aliases another pack. Reserved slots stay
    //    zero-payload with a key no signed 16-bit selector can produce;
    //    emitted rows are placed at their ordinal inside that span and keep
    //    their real variant bytes. +0 is the physical union row and +4 is the
    //    private profile result code 0x140+global_private_offset; the modern
    //    FUN_0069F860 key scan resolves the code to this row natively.
    std::unordered_set<uint32_t> native_appearance_keys;
    if (!CollectNativeTokensSafe(m_host_base, RVA_NATIVE_PERSONNEL_APPEARANCE_ROW0,
                                 PERSONNEL_APPEARANCE_STRIDE, NATIVE_PERSONNEL_APPEARANCE_ROWS,
                                 PERSONNEL_APPEARANCE_KEY_OFFSET, sizeof(uint32_t),
                                 native_appearance_keys, true)) {
        AIO_LOG_ERROR("[ShadowTable] Native appearance table unreadable at base 0x%08X; refusing personnel private union",
                      static_cast<uint32_t>(m_host_base));
        return false;
    }
    if (!SortPersonnelRows(m_personnel_appearance_source_rows)) return false;
    std::map<std::string, uint32_t> appearance_spans;
    for (const auto& row : m_personnel_appearance_source_rows) {
        const std::string eff_scope = EffectivePackScope(row.pack_scope, row.source_title);
        uint32_t& span = appearance_spans[eff_scope];
        span = (std::max)(span, row.descriptor_ordinal + 1);
    }
    for (const auto& entry : m_personnel_appearance_private_spans_by_pack) {
        uint32_t& span = appearance_spans[entry.first];
        if (span > entry.second) {
            AIO_LOG_ERROR("[ShadowTable] Appearance %s emits ordinal %u beyond its reserved span %u",
                          entry.first.c_str(), span - 1, entry.second);
            return false;
        }
        span = entry.second;
    }
    for (const auto& entry : m_personnel_appearance_private_spans) {
        if (m_personnel_appearance_private_spans_by_pack.find(entry.first) !=
            m_personnel_appearance_private_spans_by_pack.end()) {
            continue;
        }
        uint32_t& span = appearance_spans[entry.first];
        if (span > entry.second) {
            AIO_LOG_ERROR("[ShadowTable] Appearance %s emits ordinal %u beyond its reserved span %u",
                          entry.first.c_str(), span - 1, entry.second);
            return false;
        }
        span = entry.second;
    }
    // The installer rewrites the native `CMP ECX,0x3B` imm8 in place for
    // entry_count <= 0x7F and replaces it with a 32-bit `CMP ECX,entry_count`
    // stub above that (native_table_rebase.cpp), so no 255/196 ceiling exists.
    // The real binding limit is the signed 16-bit wire selector domain: a
    // private profile result code is PRIVATE_PERSONNEL_PROFILE_RESULT_BASE +
    // offset, so the offset domain stays <= 0x7EC0. Each row's persisted +0x04
    // save key is preserved independently across pack combinations.
    constexpr uint32_t kAppearanceKeyDomainEnd = 0x8000u;
    static_assert(PRIVATE_PERSONNEL_PROFILE_RESULT_BASE < kAppearanceKeyDomainEnd,
                  "private appearance result codes must start inside the signed 16-bit key domain");
    constexpr uint32_t kMaxPrivateAppearanceRows =
        kAppearanceKeyDomainEnd - PRIVATE_PERSONNEL_PROFILE_RESULT_BASE;
    uint32_t total_private_rows = 0;
    std::unordered_map<std::string, uint32_t> appearance_title_base;
    for (const auto& entry : appearance_spans) {
        if (entry.second > kMaxPrivateAppearanceRows - total_private_rows) {
            AIO_LOG_ERROR("[ShadowTable] Appearance private spans exceed the %u-row signed "
                          "16-bit key domain",
                          kMaxPrivateAppearanceRows);
            return false;
        }
        appearance_title_base.emplace(entry.first, total_private_rows);
        total_private_rows += entry.second;
    }
    MaterializeSpan appearance_span{};
    if (total_private_rows != 0 &&
        (!CanonicalTables::Instance().SpanFor(TableId::kPersonnelAppearance, &appearance_span) ||
         !appearance_span.bytes || appearance_span.private_rows != total_private_rows ||
         appearance_span.stride != PERSONNEL_APPEARANCE_STRIDE)) {
        AIO_LOG_ERROR("[ShadowTable] Appearance reservations disagree with canonical span");
        return false;
    }
    std::vector<uint8_t> appearance_emitted(total_private_rows, 0);
    for (auto& row : m_personnel_appearance_source_rows) {
        if (!ResolveCanonicalPrivateRow(
                TableId::kPersonnelAppearance, row.pack_ordinal, row.source_appearance_result_id,
                PERSONNEL_APPEARANCE_STRIDE, row.handle)) return false;
        const uint32_t offset = row.handle.row - NATIVE_PERSONNEL_APPEARANCE_ROWS;
        if (offset >= total_private_rows || appearance_emitted[offset]) return false;
        appearance_emitted[offset] = 1;
    }
    for (const auto& entry : appearance_spans) {
        const uint32_t base = appearance_title_base[entry.first];
        for (uint32_t local = 0; local < entry.second; ++local) {
            const uint32_t union_row = NATIVE_PERSONNEL_APPEARANCE_ROWS + base + local;
            if (appearance_emitted[base + local]) continue;
            uint8_t* dst = appearance_span.bytes +
                           static_cast<size_t>(union_row) * appearance_span.stride;
            // PERSONNEL_APPEARANCE_HOLE_KEY (0x8000) is outside the sign-extended
            // int16 selector domain; 0xFFFFFFFF would collide with selector -1.
            if (!WriteU32At(dst, PERSONNEL_APPEARANCE_STRIDE,
                            PERSONNEL_APPEARANCE_REDIRECT_OFFSET, union_row) ||
                !WriteU32At(dst, PERSONNEL_APPEARANCE_STRIDE, PERSONNEL_APPEARANCE_KEY_OFFSET,
                            PERSONNEL_APPEARANCE_HOLE_KEY)) {
                AIO_LOG_ERROR("[ShadowTable] Cannot stamp appearance reserved slot %u", union_row);
                return false;
            }
        }
    }
    size_t relocated_body_refs = 0;
    size_t relocated_slot_refs = 0;
    size_t relocated_prerequisite_refs = 0;
    size_t relocated_condition_refs = 0;
    std::unordered_set<uint32_t> used_private_appearance_keys;
    m_appearance_provenance_slots.assign(total_private_rows, ProvenanceSlot{});
    m_appearance_provenance_by_key.clear();
    m_personnel_appearance_union_row_by_pack_result.clear();
    for (const auto& row : m_personnel_appearance_source_rows) {
        const std::string eff_scope = EffectivePackScope(row.pack_scope, row.source_title);
        const auto base_it = appearance_title_base.find(eff_scope);
        if (base_it == appearance_title_base.end() ||
            row.descriptor_ordinal >= appearance_spans[eff_scope]) {
            AIO_LOG_ERROR("[ShadowTable] Appearance row %s:%u has no reserved union slot",
                          row.source_title.c_str(), row.descriptor_ordinal);
            return false;
        }
        const uint32_t global_offset = base_it->second + row.descriptor_ordinal;
        const uint32_t union_row = NATIVE_PERSONNEL_APPEARANCE_ROWS + global_offset;
        if (global_offset >= kMaxPrivateAppearanceRows) {
            AIO_LOG_ERROR("[ShadowTable] Appearance row %s:%u key would leave the signed 16-bit "
                          "selector domain",
                          row.source_title.c_str(), row.descriptor_ordinal);
            return false;
        }
        if (row.handle.row != union_row) {
            AIO_LOG_ERROR("[ShadowTable] Appearance assigned row does not preserve its pack-local span");
            return false;
        }
        uint32_t stride = 0;
        uint8_t* dst = CanonicalTables::Instance().MutableRowBytes(row.handle, &stride);
        if (!dst || stride != PERSONNEL_APPEARANCE_STRIDE) return false;

        // The payload is produced with local target indices. Body-name,
        // slot-descriptor and slot-prerequisite references are table rows, so
        // they must be translated from this title's local span to the global
        // union row before the installer copies the payload. Native indices
        // (below each table's native row count) stay unchanged.
        uint32_t body_ref = 0;
        if (!ReadU32At(dst, PERSONNEL_APPEARANCE_STRIDE,
                       PERSONNEL_APPEARANCE_BODY_NAME_OFFSET, body_ref)) {
            AIO_LOG_ERROR("[ShadowTable] Appearance row %s:%u is too short for its body reference",
                          row.source_title.c_str(), row.descriptor_ordinal);
            return false;
        }
        if (body_ref >= READER_OBSERVED_NATIVE_BODY_NAME_ROWS) {
            uint32_t global_body = 0;
            if (!ResolvePersonnelBodyNameUnionRow(row.source_title, body_ref, global_body) ||
                !WriteU32At(dst, PERSONNEL_APPEARANCE_STRIDE,
                            PERSONNEL_APPEARANCE_BODY_NAME_OFFSET, global_body)) {
                AIO_LOG_ERROR("[ShadowTable] Appearance row %s:%u body index %u has no prepared "
                              "private body-name row",
                              row.source_title.c_str(), row.descriptor_ordinal, body_ref);
                return false;
            }
            ++relocated_body_refs;
        }
        // Slots the native consumer actually walks: it stops the whole walk at the
        // first slot whose descriptor is 0 (0x006a30a1 CMP [EAX],0 / JZ), and the
        // 36-slot cap (0x006a343f CMP ECX,0x24) is exactly the row body
        // (0x150 + 36*0x68 = 0xFF0). This loop already reads every descriptor in
        // order, so the terminator is recorded here instead of being re-read: the
        // condition loop below reuses the same prefix and nothing past it is
        // relocated or validated.
        uint32_t reachable_slots = 0;
        for (uint32_t slot = 0; slot < PERSONNEL_APPEARANCE_SLOT_COUNT; ++slot) {
            const size_t slot_offset = PERSONNEL_APPEARANCE_SLOT_OFFSET +
                                       static_cast<size_t>(slot) *
                                           PERSONNEL_APPEARANCE_SLOT_STRIDE;
            uint32_t descriptor_ref = 0;
            if (!ReadU32At(dst, PERSONNEL_APPEARANCE_STRIDE,
                           slot_offset + PERSONNEL_APPEARANCE_SLOT_DESCRIPTOR_OFFSET,
                           descriptor_ref)) {
                AIO_LOG_ERROR("[ShadowTable] Appearance row %s:%u slot %u is outside the row",
                              row.source_title.c_str(), row.descriptor_ordinal, slot);
                return false;
            }
            if (descriptor_ref == 0) break;   // native terminator: this slot and later ones are not walked
            ++reachable_slots;
            if (descriptor_ref >= READER_OBSERVED_NATIVE_STATIC_DESCRIPTOR_ROWS) {
                uint32_t global_descriptor = 0;
                if (!ResolvePersonnelStaticDescriptorUnionRow(
                        row.source_title, descriptor_ref, global_descriptor) ||
                    !WriteU32At(dst, PERSONNEL_APPEARANCE_STRIDE,
                                slot_offset + PERSONNEL_APPEARANCE_SLOT_DESCRIPTOR_OFFSET,
                                global_descriptor)) {
                    AIO_LOG_ERROR("[ShadowTable] Appearance row %s:%u slot %u descriptor %u has "
                                  "no prepared private descriptor row",
                                  row.source_title.c_str(), row.descriptor_ordinal, slot,
                                  descriptor_ref);
                    return false;
                }
                ++relocated_slot_refs;
            }
            for (uint32_t prerequisite = 0;
                 prerequisite < PERSONNEL_APPEARANCE_SLOT_PREREQUISITE_COUNT; ++prerequisite) {
                const size_t prerequisite_offset = slot_offset +
                    PERSONNEL_APPEARANCE_SLOT_PREREQUISITE_OFFSET +
                    static_cast<size_t>(prerequisite) * sizeof(int32_t);
                uint32_t raw_value = 0;
                if (!ReadU32At(dst, PERSONNEL_APPEARANCE_STRIDE, prerequisite_offset,
                               raw_value)) {
                    AIO_LOG_ERROR("[ShadowTable] Appearance row %s:%u slot %u prerequisite %u is "
                                  "outside the row",
                                  row.source_title.c_str(), row.descriptor_ordinal, slot,
                                  prerequisite);
                    return false;
                }
                const int32_t value = static_cast<int32_t>(raw_value);
                if (value == 0) continue;
                const uint32_t magnitude = value < 0
                                               ? static_cast<uint32_t>(-static_cast<int64_t>(value))
                                               : static_cast<uint32_t>(value);
                if (magnitude < READER_OBSERVED_NATIVE_STATIC_DESCRIPTOR_ROWS) continue;
                uint32_t global_descriptor = 0;
                if (!ResolvePersonnelStaticDescriptorUnionRow(
                        row.source_title, magnitude, global_descriptor)) {
                    AIO_LOG_ERROR("[ShadowTable] Appearance row %s:%u slot %u prerequisite %d has "
                                  "no prepared private descriptor row",
                                  row.source_title.c_str(), row.descriptor_ordinal, slot, value);
                    return false;
                }
                const int32_t rewritten = value < 0
                                              ? -static_cast<int32_t>(global_descriptor)
                                              : static_cast<int32_t>(global_descriptor);
                if (!WriteU32At(dst, PERSONNEL_APPEARANCE_STRIDE, prerequisite_offset,
                                static_cast<uint32_t>(rewritten))) {
                    return false;
                }
                ++relocated_prerequisite_refs;
            }
        }

        // The twenty condition dwords at +0x08..+0x54 of every slot block are
        // physical primary ordinals, not descriptor rows (the slot consumer
        // compares them against object +0x2C, which returns +0x5C). A private
        // condition names this pack's declared ordinal, so it must be rewritten
        // to the ordinal the prepared table assigned; otherwise a second pack's
        // rows are compared against the first pack's row of that number. The
        // producer's projection names the target key for each mapped dword; a
        // dword without one is zero (unmapped) or a native ordinal that already
        // is the physical value.
        // Same prefix as the descriptor walk: a slot past the native terminator is
        // never read by the consumer, so its condition dwords are left exactly as
        // the producer wrote them instead of being relocated (or rejected).
        for (uint32_t slot = 0; slot < reachable_slots; ++slot) {
            const size_t slot_offset = PERSONNEL_APPEARANCE_SLOT_OFFSET +
                                       static_cast<size_t>(slot) *
                                           PERSONNEL_APPEARANCE_SLOT_STRIDE;
            for (uint32_t position = 0;
                 position < PERSONNEL_APPEARANCE_SLOT_CONDITION_COUNT; ++position) {
                const size_t condition_offset = slot_offset +
                    PERSONNEL_APPEARANCE_SLOT_CONDITION_OFFSET +
                    static_cast<size_t>(position) * sizeof(uint32_t);
                uint32_t condition = 0;
                if (!ReadU32At(dst, PERSONNEL_APPEARANCE_STRIDE, condition_offset, condition)) {
                    AIO_LOG_ERROR("[ShadowTable] Appearance row %s:%u slot %u condition %u is "
                                  "outside the row",
                                  row.source_title.c_str(), row.descriptor_ordinal, slot, position);
                    return false;
                }
                uint32_t declared_key = 0;
                bool has_binding = false;
                for (const auto& binding : row.condition_bindings) {
                    if (binding.slot_index != slot || binding.position != position) continue;
                    has_binding = true;
                    declared_key = binding.host_persistent_key;
                    break;
                }
                if (has_binding && condition == 0) {
                    AIO_LOG_ERROR("[ShadowTable] Appearance row %s:%u slot %u condition %u is zero "
                                  "but declares primary key %u",
                                  row.source_title.c_str(), row.descriptor_ordinal, slot, position,
                                  declared_key);
                    return false;
                }
                if (!has_binding && condition < READER_OBSERVED_NATIVE_PRIMARY_ROWS) continue;
                uint32_t assigned = 0;
                if (!RelocatePrimaryIdentity(row.pack_scope, condition, declared_key, assigned)) {
                    AIO_LOG_ERROR("[ShadowTable] Appearance row %s:%u slot %u condition %u has no "
                                  "prepared primary row%s",
                                  row.source_title.c_str(), row.descriptor_ordinal, slot, position,
                                  has_binding ? " for its declared key" : "");
                    return false;
                }
                if (assigned != condition) {
                    if (!WriteU32At(dst, PERSONNEL_APPEARANCE_STRIDE, condition_offset, assigned)) {
                        return false;
                    }
                    ++relocated_condition_refs;
                }
            }
        }

        uint32_t persistent_key = 0;
        const auto meta_it = m_appearance_meta_by_pack_result.find(
            PoolIdentityKey{eff_scope, row.source_appearance_result_id});
        if (meta_it != m_appearance_meta_by_pack_result.end() &&
            meta_it->second.persistent_key != 0) {
            persistent_key = meta_it->second.persistent_key;
        } else {
            ReadU32At(dst, PERSONNEL_APPEARANCE_STRIDE,
                      PERSONNEL_APPEARANCE_KEY_OFFSET, persistent_key);
        }
        if (persistent_key == 0 || persistent_key >= kAppearanceKeyDomainEnd ||
            persistent_key == PERSONNEL_APPEARANCE_HOLE_KEY) {
            AIO_LOG_ERROR("[ShadowTable] Appearance row %s:%u persistent key 0x%X is outside [1, 0x7FFF]",
                          row.source_title.c_str(), row.source_appearance_result_id,
                          persistent_key);
            return false;
        }
        if (native_appearance_keys.count(persistent_key) != 0 ||
            !used_private_appearance_keys.insert(persistent_key).second) {
            AIO_LOG_ERROR("[ShadowTable] Appearance row %s:%u persistent key %u collides with native or another pack's appearance row",
                          row.source_title.c_str(), row.source_appearance_result_id,
                          persistent_key);
            return false;
        }
        if (!WriteU32At(dst, PERSONNEL_APPEARANCE_STRIDE, PERSONNEL_APPEARANCE_REDIRECT_OFFSET,
                        union_row) ||
            !WriteU32At(dst, PERSONNEL_APPEARANCE_STRIDE, PERSONNEL_APPEARANCE_KEY_OFFSET,
                        persistent_key)) {
            AIO_LOG_ERROR("[ShadowTable] Appearance row %s:%u cannot carry its union identity",
                          row.source_title.c_str(), row.descriptor_ordinal);
            return false;
        }
        const auto app_legacy_ins = m_personnel_appearance_union_row_by_result.emplace(
            ShadowVehicleKey{row.source_title, row.source_appearance_result_id}, union_row);
        if (!app_legacy_ins.second && app_legacy_ins.first->second != union_row) {
            app_legacy_ins.first->second = UINT32_MAX;
        }
        m_personnel_appearance_union_row_by_pack_result[
            PoolIdentityKey{eff_scope, row.source_appearance_result_id}] = union_row;

        SourceProvenance prov{};
        prov.pack_scope = eff_scope;
        prov.source_title = row.source_title;
        if (meta_it != m_appearance_meta_by_pack_result.end() &&
            !meta_it->second.logical_pack_id.empty()) {
            prov.logical_pack_id = meta_it->second.logical_pack_id;
        } else {
            auto pid_it = m_logical_pack_id_by_scope.find(eff_scope);
            prov.logical_pack_id = (pid_it != m_logical_pack_id_by_scope.end())
                                       ? pid_it->second
                                       : row.source_title;
        }
        prov.source_id = row.source_appearance_result_id;
        prov.descriptor_ordinal = row.descriptor_ordinal;
        prov.union_row = union_row;
        prov.wire_token = persistent_key;
        bool explicit_has_nation = (meta_it != m_appearance_meta_by_pack_result.end() &&
                                    meta_it->second.has_source_nation);
        uint32_t explicit_nation = explicit_has_nation ? meta_it->second.source_nation : 0;
        const auto hint_it = m_appearance_nation_hints.find(
            PoolIdentityKey{eff_scope, row.source_appearance_result_id});
        if (explicit_has_nation) {
            if (hint_it != m_appearance_nation_hints.end() &&
                (hint_it->second.conflict ||
                 (hint_it->second.valid && hint_it->second.source_nation != explicit_nation))) {
                AIO_LOG_WARN("[ShadowTable] Appearance %s:%u explicit source_nation=%u conflicts with profile hints",
                             eff_scope.c_str(), row.source_appearance_result_id, explicit_nation);
            } else {
                prov.has_source_nation = true;
                prov.source_nation = explicit_nation;
            }
        } else if (hint_it != m_appearance_nation_hints.end() &&
                   hint_it->second.valid && !hint_it->second.conflict) {
            prov.has_source_nation = true;
            prov.source_nation = hint_it->second.source_nation;
        }
        m_appearance_provenance_slots[global_offset].valid = true;
        m_appearance_provenance_slots[global_offset].provenance = prov;
        m_appearance_provenance_by_key[static_cast<uint16_t>(persistent_key)] = prov;
    }
    if (relocated_body_refs != 0 || relocated_slot_refs != 0 ||
        relocated_prerequisite_refs != 0) {
        AIO_LOG_INFO("[ShadowTable] Relocated appearance table references to the global union: "
                     "body %zu, slot descriptor %zu, slot prerequisite %zu",
                     relocated_body_refs, relocated_slot_refs,
                     relocated_prerequisite_refs);
    }
    m_personnel_appearance_union_row_count =
        NATIVE_PERSONNEL_APPEARANCE_ROWS + total_private_rows;

    // 3. D40 rows: union rows 208+i, key-first payload [index][0x3C bytes].
    if (!SortPersonnelRows(m_personnel_d40_source_rows)) return false;
    MaterializeSpan d40_span{};
    if (!m_personnel_d40_source_rows.empty() &&
        (!CanonicalTables::Instance().SpanFor(TableId::kPersonnelD40, &d40_span) ||
         d40_span.private_rows != m_personnel_d40_source_rows.size())) return false;
    size_t relocated_d40_selectors = 0;
    for (size_t i = 0; i < m_personnel_d40_source_rows.size(); ++i) {
        auto& row = m_personnel_d40_source_rows[i];
        uint8_t* dst = ResolveCanonicalPrivateRow(
            TableId::kPersonnelD40, row.pack_ordinal, row.descriptor_ordinal,
            PERSONNEL_D40_STRIDE, row.handle);
        if (!dst) return false;
        const uint32_t union_row = row.handle.row;
        if (!WriteU32At(dst, PERSONNEL_D40_STRIDE, 0, union_row)) return false;
        uint32_t smallarm_id = 0;
        std::memcpy(&smallarm_id, dst + sizeof(uint32_t) + PERSONNEL_D40_SMALLARM_OFFSET,
                    sizeof(smallarm_id));
        // The payload's smallarm field may carry the pack-local tag
        // 0x47000000|ordinal, a pack-local row ordinal (31+ordinal) or a native
        // row. Only the resolved union row is written, so a second pack's rows
        // never alias this pack's local index.
        uint32_t smallarm_row = smallarm_id;
        if (smallarm_id >= PERSONNEL_SMALLARM_REFERENCE_BASE) {
            const uint32_t ordinal = smallarm_id - PERSONNEL_SMALLARM_REFERENCE_BASE;
            if (ordinal >= PERSONNEL_PRIVATE_ORDINAL_LIMIT ||
                !ResolvePersonnelSmallarmUnionRow(row.source_title, ordinal, smallarm_row)) {
                AIO_LOG_ERROR("[ShadowTable] D40 row %s:%u smallarm tag 0x%08X has no private "
                              "smallarm row",
                              row.source_title.c_str(), row.descriptor_ordinal, smallarm_id);
                return false;
            }
        } else if (smallarm_id >= NATIVE_PERSONNEL_SMALLARM_ROWS) {
            uint32_t by_ordinal = 0;
            if (ResolvePersonnelSmallarmUnionRow(row.source_title,
                                                 smallarm_id - NATIVE_PERSONNEL_SMALLARM_ROWS,
                                                 by_ordinal)) {
                smallarm_row = by_ordinal;
            } else {
                // A direct union row is accepted only when this pack owns it.
                bool owned = false;
                for (size_t s = 0; s < m_personnel_smallarm_source_rows.size(); ++s) {
                    if (m_personnel_smallarm_source_rows[s].handle.row == smallarm_id &&
                        m_personnel_smallarm_source_rows[s].source_title == row.source_title) {
                        owned = true;
                        break;
                    }
                }
                if (!owned) {
                    AIO_LOG_ERROR("[ShadowTable] D40 row %s:%u smallarm id %u is neither a native "
                                  "row, this pack's local ordinal, nor a tag",
                                  row.source_title.c_str(), row.descriptor_ordinal, smallarm_id);
                    return false;
                }
            }
        }
        if (smallarm_row >= m_personnel_smallarm_union_row_count &&
            smallarm_row >= NATIVE_PERSONNEL_SMALLARM_ROWS) {
            AIO_LOG_ERROR("[ShadowTable] D40 row %s:%u smallarm id %u is outside the %u-row "
                          "native+private smallarm union",
                          row.source_title.c_str(), row.descriptor_ordinal, smallarm_row,
                          m_personnel_smallarm_union_row_count);
            return false;
        }
        if (smallarm_row != smallarm_id &&
            !WriteU32At(dst, PERSONNEL_D40_STRIDE,
                        sizeof(uint32_t) + PERSONNEL_D40_SMALLARM_OFFSET, smallarm_row)) {
            return false;
        }
        // +0x34 inside the consumer payload is the supplementary heavy-weapon
        // selector, a pack-local primary identity carrier: a native target
        // keeps its ordinal, a private target holds the producer's reference
        // tag and is rewritten to the tag of the ordinal this pack's declared
        // map resolves to. The producer's key (when shipped) must identify the
        // same row; an unresolved source-domain value is never relocated here.
        uint32_t supplementary = 0;
        if (!ReadU32At(dst, PERSONNEL_D40_STRIDE,
                       sizeof(uint32_t) + PERSONNEL_D40_SUPPLEMENTARY_SELECTOR_OFFSET,
                       supplementary)) {
            AIO_LOG_ERROR("[ShadowTable] D40 row %s:%u is too short for its supplementary selector",
                          row.source_title.c_str(), row.descriptor_ordinal);
            return false;
        }
        // The ordinal this row's supplementary selector resolved to, once the
        // declared-key path below has assigned one. Zero means the row carries
        // no private primary identity (native selector, empty field, or a
        // source-domain value that must stay verbatim).
        uint32_t assigned_ordinal = 0;
        if (supplementary != 0 && !row.primary_selector_source_domain) {
            const bool private_selector = row.has_primary_selector_key ||
                                          supplementary >= READER_OBSERVED_NATIVE_PRIMARY_ROWS;
            if (private_selector) {
                uint32_t assigned = 0;
                if (!RelocatePrimaryIdentity(row.pack_scope, supplementary,
                                             row.has_primary_selector_key
                                                 ? row.primary_selector_key
                                                 : 0,
                                             assigned)) {
                    AIO_LOG_ERROR("[ShadowTable] D40 row %s:%u supplementary selector 0x%04X has "
                                  "no declared private primary row%s",
                                  row.source_title.c_str(), row.descriptor_ordinal,
                                  supplementary & 0xFFFFu,
                                  row.has_primary_selector_key ? " for its declared key" : "");
                    return false;
                }
                if (assigned < READER_OBSERVED_NATIVE_PRIMARY_ROWS) {
                    if (supplementary >= READER_OBSERVED_NATIVE_PRIMARY_ROWS ||
                        assigned != supplementary) {
                        AIO_LOG_ERROR("[ShadowTable] D40 row %s:%u declares a private "
                                      "supplementary selector but resolves to native row %u",
                                      row.source_title.c_str(), row.descriptor_ordinal, assigned);
                        return false;
                    }
                } else {
                    assigned_ordinal = assigned;
                    const uint32_t assigned_tag = PrimaryReferenceTag(assigned);
                    if (assigned_tag != supplementary &&
                        !WriteU32At(dst, PERSONNEL_D40_STRIDE,
                                    sizeof(uint32_t) +
                                        PERSONNEL_D40_SUPPLEMENTARY_SELECTOR_OFFSET,
                                    assigned_tag)) {
                        return false;
                    }
                    if (assigned_tag != supplementary) ++relocated_d40_selectors;
                }
            }
        }
        // Post-publish ownership check, symmetric with the D38 one above. The
        // installed +0x34 value is what FUN_006A2C10 hands to FUN_006A3470 and
        // what FUN_006B5000 / FUN_006B5320 hand to FUN_005B6980, i.e. a
        // primary-row selector that those resolvers index into the HeavyWeapon
        // table. Only a value with the *tag shape* is a private identity at all,
        // so exactly those values are decoded and checked:
        //   * a SOURCE_BYTES_PRESERVED_UNRESOLVED carrier keeps its source dword;
        //     if that dword happens to sit in the tag band it aliases another
        //     pack's prepared row at runtime, so it is refused here;
        //   * an assigned tag must decode to an ordinal this pack owns and, when
        //     this row also carried a private selector, to the ordinal that
        //     selector was just assigned.
        // A non-tag value is a native ordinal or an uninterpreted pack value in
        // some other domain; it is not range-tested here, so nothing is refused
        // for being numerically outside [118, 0x7FFF). Decoding a physical tag
        // and checking the recorded owner is the only sound test — re-running
        // the declared-ordinal resolver on a tag would compare a second pack's
        // carrier against this pack's document, which is the identity-domain
        // error the resolver's own comment rejects.
        uint32_t installed_supplementary = 0;
        if (!ReadU32At(dst, PERSONNEL_D40_STRIDE,
                       sizeof(uint32_t) + PERSONNEL_D40_SUPPLEMENTARY_SELECTOR_OFFSET,
                       installed_supplementary)) {
            AIO_LOG_ERROR("[ShadowTable] D40 row %s:%u is too short for its installed "
                          "supplementary selector",
                          row.source_title.c_str(), row.descriptor_ordinal);
            return false;
        }
        uint32_t installed_supplementary_ordinal = 0;
        if (DecodePrimaryReferenceTag(installed_supplementary, installed_supplementary_ordinal)) {
            if (row.primary_selector_source_domain) {
                AIO_LOG_ERROR("[ShadowTable] D40 row %s:%u keeps source-domain bytes 0x%04X in the "
                              "supplementary private tag band; refusing instead of publishing a "
                              "selector that aliases a private primary row",
                              row.source_title.c_str(), row.descriptor_ordinal,
                              installed_supplementary & 0xFFFFu);
                return false;
            }
            if (!PrimaryOrdinalBelongsToPack(row.pack_scope, installed_supplementary_ordinal) ||
                (assigned_ordinal != 0 && installed_supplementary_ordinal != assigned_ordinal)) {
                AIO_LOG_ERROR("[ShadowTable] D40 row %s:%u installed supplementary selector "
                              "0x%04X does not name a private primary row this pack owns "
                              "(decoded ordinal %u, selector assigned %u)",
                              row.source_title.c_str(), row.descriptor_ordinal,
                              installed_supplementary & 0xFFFFu, installed_supplementary_ordinal,
                              assigned_ordinal);
                return false;
            }
        }
        const auto d40_legacy_ins = m_personnel_d40_union_row_by_ordinal.emplace(
            ShadowVehicleKey{row.source_title, row.descriptor_ordinal}, union_row);
        if (!d40_legacy_ins.second && d40_legacy_ins.first->second != union_row) {
            d40_legacy_ins.first->second = UINT32_MAX;
        }
        m_personnel_d40_union_row_by_pack_ordinal[
            PoolIdentityKey{EffectivePackScope(row.pack_scope, row.source_title),
                            row.descriptor_ordinal}] = union_row;
    }
    m_personnel_d40_union_row_count = static_cast<uint32_t>(
        NATIVE_PERSONNEL_D40_ROWS + m_personnel_d40_source_rows.size());

    // One summary for every carrier whose pack-local primary identity was
    // rewritten to the identity this loader assigned. A zero count means the
    // pack shipped only native selectors or no such carrier.
    if (relocated_d38_selectors != 0 || relocated_d40_selectors != 0 ||
        relocated_condition_refs != 0) {
        AIO_LOG_INFO("[ShadowTable] Relocated pack-local primary carriers to assigned identities: "
                     "D38 selectors %zu, D40 supplementary selectors %zu, appearance condition "
                     "ordinals %zu",
                     relocated_d38_selectors, relocated_d40_selectors, relocated_condition_refs);
    }

    // 4. Profile rows: union rows 24+i. A pack-local private result code
    //    0x140+ordinal becomes the global 0x140+appearance_offset, matching the
    //    union offset expected by HK-APR-01. Native appearance rows (0..0x3B)
    //    and native date codes 0x3C..0x3E stay unchanged. 0x45 tags resolve
    //    through the pack-scoped result identity map.
    std::vector<size_t> profile_order(m_personnel_profile_source_rows.size());
    for (size_t i = 0; i < profile_order.size(); ++i) profile_order[i] = i;
    auto profile_scope_at = [&](size_t idx) -> std::string {
        const auto& r = m_personnel_profile_source_rows[idx];
        if (idx < m_profile_source_meta.size()) {
            return EffectivePackScope(m_profile_source_meta[idx].pack_scope, r.source_title);
        }
        return r.source_title;
    };
    std::sort(profile_order.begin(), profile_order.end(), [&](size_t a, size_t b) {
        const auto& ra = m_personnel_profile_source_rows[a];
        const auto& rb = m_personnel_profile_source_rows[b];
        if (ra.source_title != rb.source_title) return ra.source_title < rb.source_title;
        const std::string sa = profile_scope_at(a);
        const std::string sb = profile_scope_at(b);
        if (sa != sb) return sa < sb;
        return ra.descriptor_ordinal < rb.descriptor_ordinal;
    });
    for (size_t i = 1; i < profile_order.size(); ++i) {
        const size_t prev = profile_order[i - 1];
        const size_t cur = profile_order[i];
        if (profile_scope_at(prev) == profile_scope_at(cur) &&
            m_personnel_profile_source_rows[prev].descriptor_ordinal ==
                m_personnel_profile_source_rows[cur].descriptor_ordinal) {
            AIO_LOG_ERROR("[ShadowTable] Duplicate profile ordinal %s:%u",
                          profile_scope_at(cur).c_str(),
                          m_personnel_profile_source_rows[cur].descriptor_ordinal);
            return false;
        }
    }
    MaterializeSpan profile_span{};
    if (!m_personnel_profile_source_rows.empty() &&
        (!CanonicalTables::Instance().SpanFor(TableId::kPersonnelProfile, &profile_span) ||
         profile_span.private_rows != m_personnel_profile_source_rows.size())) return false;
    m_personnel_profile_union_row_by_pack_ordinal.clear();
    for (size_t i = 0; i < profile_order.size(); ++i) {
        const size_t src_idx = profile_order[i];
        auto& row = m_personnel_profile_source_rows[src_idx];
        const std::string eff_scope = profile_scope_at(src_idx);
        uint8_t* dst = ResolveCanonicalPrivateRow(
            TableId::kPersonnelProfile, row.pack_ordinal, row.source_profile_row_id,
            PERSONNEL_PROFILE_STRIDE, row.handle);
        if (!dst) return false;
        const uint32_t union_row = row.handle.row;
        const auto base_it = appearance_title_base.find(eff_scope);
        for (uint32_t s = 0; s < row.selector_entry_count; ++s) {
            const size_t offset = PERSONNEL_PROFILE_SELECTOR_RESULT_OFFSET +
                                  static_cast<size_t>(s) * PERSONNEL_PROFILE_SELECTOR_STRIDE;
            uint32_t value = 0;
            if (!ReadU32At(dst, PERSONNEL_PROFILE_STRIDE, offset, value)) {
                AIO_LOG_ERROR("[ShadowTable] Profile %s:%u selector %u is outside the row",
                              row.source_title.c_str(), row.source_profile_row_id, s);
                return false;
            }
            uint32_t target = 0;
            if (value <= 0x3E) {
                // Native appearance row 0..58, or a native date code 60..62.
                target = value;
            } else if (value >= PRIVATE_PERSONNEL_PROFILE_RESULT_BASE &&
                       value - PRIVATE_PERSONNEL_PROFILE_RESULT_BASE <
                           PERSONNEL_PRIVATE_ORDINAL_LIMIT) {
                const uint32_t local = value - PRIVATE_PERSONNEL_PROFILE_RESULT_BASE;
                bool emitted = false;
                for (const auto& appearance : m_personnel_appearance_source_rows) {
                    if (EffectivePackScope(appearance.pack_scope, appearance.source_title) ==
                            eff_scope &&
                        appearance.descriptor_ordinal == local) {
                        emitted = true;
                        break;
                    }
                }
                if (!emitted || base_it == appearance_title_base.end() ||
                    local >= appearance_spans[eff_scope]) {
                    AIO_LOG_ERROR("[ShadowTable] Profile %s:%u selector %u result 0x%X has no "
                                  "emitted private appearance row",
                                  row.source_title.c_str(), row.source_profile_row_id, s, value);
                    return false;
                }
                target = PRIVATE_PERSONNEL_PROFILE_RESULT_BASE + base_it->second + local;
            } else if (value >= PERSONNEL_APPEARANCE_REFERENCE_BASE &&
                       value - PERSONNEL_APPEARANCE_REFERENCE_BASE <
                           PERSONNEL_PRIVATE_ORDINAL_LIMIT) {
                const uint32_t source_result = value - PERSONNEL_APPEARANCE_REFERENCE_BASE;
                uint32_t appearance_row = 0;
                if (!ResolvePersonnelAppearanceUnionRowInPack(eff_scope, source_result,
                                                              appearance_row)) {
                    AIO_LOG_ERROR("[ShadowTable] Profile %s:%u selector %u references appearance "
                                  "result %u with no private row",
                                  row.source_title.c_str(), row.source_profile_row_id, s,
                                  source_result);
                    return false;
                }
                target = PRIVATE_PERSONNEL_PROFILE_RESULT_BASE +
                         (appearance_row - NATIVE_PERSONNEL_APPEARANCE_ROWS);
            } else {
                AIO_LOG_ERROR("[ShadowTable] Profile %s:%u selector %u result %u is neither a "
                              "native result, a private result code, nor a 0x45 tag",
                              row.source_title.c_str(), row.source_profile_row_id, s, value);
                return false;
            }
            if (!WriteU32At(dst, PERSONNEL_PROFILE_STRIDE, offset, target)) return false;
        }
        const auto prof_legacy_ins = m_personnel_profile_union_row_by_ordinal.emplace(
            ShadowVehicleKey{row.source_title, row.descriptor_ordinal}, union_row);
        if (!prof_legacy_ins.second && prof_legacy_ins.first->second != union_row) {
            prof_legacy_ins.first->second = UINT32_MAX;
        }
        m_personnel_profile_union_row_by_pack_ordinal[
            PoolIdentityKey{eff_scope, row.descriptor_ordinal}] = union_row;
    }
    m_personnel_profile_union_row_count = static_cast<uint32_t>(
        NATIVE_PERSONNEL_PROFILE_ROWS + m_personnel_profile_source_rows.size());

    // 5. Crew-definition rows: union rows 815+i. Rewrite the self index, resolve
    //    profile (0x44), D38 weapon-set (0x46) and D40 equipment (0x42) tags.
    std::vector<size_t> cd_order(m_personnel_crew_definition_source_rows.size());
    for (size_t i = 0; i < cd_order.size(); ++i) cd_order[i] = i;
    auto cd_scope_at = [&](size_t idx) -> std::string {
        const auto& r = m_personnel_crew_definition_source_rows[idx];
        if (idx < m_crew_def_source_meta.size()) {
            return EffectivePackScope(m_crew_def_source_meta[idx].pack_scope, r.source_title);
        }
        return r.source_title;
    };
    std::sort(cd_order.begin(), cd_order.end(), [&](size_t a, size_t b) {
        const auto& ra = m_personnel_crew_definition_source_rows[a];
        const auto& rb = m_personnel_crew_definition_source_rows[b];
        if (ra.source_title != rb.source_title) return ra.source_title < rb.source_title;
        const std::string sa = cd_scope_at(a);
        const std::string sb = cd_scope_at(b);
        if (sa != sb) return sa < sb;
        return ra.descriptor_ordinal < rb.descriptor_ordinal;
    });
    for (size_t i = 1; i < cd_order.size(); ++i) {
        const size_t prev = cd_order[i - 1];
        const size_t cur = cd_order[i];
        if (cd_scope_at(prev) == cd_scope_at(cur) &&
            m_personnel_crew_definition_source_rows[prev].descriptor_ordinal ==
                m_personnel_crew_definition_source_rows[cur].descriptor_ordinal) {
            AIO_LOG_ERROR("[ShadowTable] Duplicate crew-definition ordinal %s:%u",
                          cd_scope_at(cur).c_str(),
                          m_personnel_crew_definition_source_rows[cur].descriptor_ordinal);
            return false;
        }
    }
    MaterializeSpan crew_def_span{};
    if (!m_personnel_crew_definition_source_rows.empty() &&
        (!CanonicalTables::Instance().SpanFor(TableId::kPersonnelCrewDefinition, &crew_def_span) ||
         crew_def_span.private_rows != m_personnel_crew_definition_source_rows.size())) return false;
    std::unordered_set<uint32_t> native_crew_def_tokens;
    if (!CollectNativeTokensSafe(
            m_host_base, RVA_NATIVE_PERSONNEL_CREW_DEFINITION_ROW0,
            PERSONNEL_CREW_DEFINITION_STRIDE, NATIVE_PERSONNEL_CREW_DEFINITION_ROWS,
            PERSONNEL_CREW_DEFINITION_TOKEN_OFFSET, sizeof(uint32_t),
            native_crew_def_tokens, false)) {
        AIO_LOG_ERROR("[ShadowTable] Native crew-definition table unreadable at base 0x%08X; refusing personnel private union",
                      static_cast<uint32_t>(m_host_base));
        return false;
    }
    std::unordered_map<uint32_t, uint32_t> appended_tokens;
    m_personnel_crew_definition_union_row_by_pack_ordinal.clear();
    m_crew_def_provenance_slots.assign(cd_order.size(), ProvenanceSlot{});
    m_crew_def_provenance_by_token.clear();
    for (size_t i = 0; i < cd_order.size(); ++i) {
        const size_t src_idx = cd_order[i];
        auto& row = m_personnel_crew_definition_source_rows[src_idx];
        const std::string eff_scope = cd_scope_at(src_idx);
        const PackRowNationMeta* row_meta =
            src_idx < m_crew_def_source_meta.size() ? &m_crew_def_source_meta[src_idx] : nullptr;
        uint8_t* dst = ResolveCanonicalPrivateRow(
            TableId::kPersonnelCrewDefinition, row.pack_ordinal, row.source_crew_definition_row,
            PERSONNEL_CREW_DEFINITION_STRIDE, row.handle);
        if (!dst) return false;
        const uint32_t union_row = row.handle.row;
        uint32_t token = 0;
        uint32_t role = 0;
        uint32_t profile_tag = 0;
        uint32_t weapon_set = 0;
        uint32_t equipment_tag = 0;
        if (!ReadU32At(dst, PERSONNEL_CREW_DEFINITION_STRIDE,
                       PERSONNEL_CREW_DEFINITION_TOKEN_OFFSET, token) ||
            !ReadU32At(dst, PERSONNEL_CREW_DEFINITION_STRIDE,
                       PERSONNEL_CREW_DEFINITION_ROLE_OFFSET, role) ||
            !ReadU32At(dst, PERSONNEL_CREW_DEFINITION_STRIDE,
                       PERSONNEL_CREW_DEFINITION_PROFILE_OFFSET, profile_tag) ||
            !ReadU32At(dst, PERSONNEL_CREW_DEFINITION_STRIDE,
                       PERSONNEL_CREW_DEFINITION_WEAPON_SET_OFFSET, weapon_set) ||
            !ReadU32At(dst, PERSONNEL_CREW_DEFINITION_STRIDE,
                       PERSONNEL_CREW_DEFINITION_EQUIPMENT_OFFSET, equipment_tag)) {
            AIO_LOG_ERROR("[ShadowTable] Crew-definition row %s:%u is too short",
                          row.source_title.c_str(), row.source_crew_definition_row);
            return false;
        }
        if (token == 0 || token > 0xFFFFu) {
            AIO_LOG_ERROR("[ShadowTable] Crew-definition row %s:%u token %u is outside the 16-bit domain",
                          row.source_title.c_str(), row.source_crew_definition_row, token);
            return false;
        }
        if (native_crew_def_tokens.count(token) != 0) {
            AIO_LOG_ERROR("[ShadowTable] Crew-definition token %u collides with native table",
                          token);
            return false;
        }
        if (role >= NATIVE_PERSONNEL_ROLE_ROWS) {
            AIO_LOG_ERROR("[ShadowTable] Crew-definition row %s:%u role %u is outside the %u-row role table",
                          row.source_title.c_str(), row.source_crew_definition_row, role,
                          NATIVE_PERSONNEL_ROLE_ROWS);
            return false;
        }
        uint32_t weapon_set_row = weapon_set;
        uint32_t d38_ordinal = 0;
        if (TagOrdinal(weapon_set, PERSONNEL_D38_REFERENCE_BASE, d38_ordinal)) {
            if (!ResolvePersonnelD38UnionRowInPack(eff_scope, d38_ordinal, weapon_set_row)) {
                AIO_LOG_ERROR("[ShadowTable] Crew-definition row %s:%u weapon-set tag 0x%08X has "
                              "no private D38 row",
                              eff_scope.c_str(), row.source_crew_definition_row, weapon_set);
                return false;
            }
        } else if (weapon_set >= NATIVE_PERSONNEL_WEAPON_SET_ROWS) {
            AIO_LOG_ERROR("[ShadowTable] Crew-definition row %s:%u weapon set %u is outside the "
                          "%u native rows and is not a private tag",
                          row.source_title.c_str(), row.source_crew_definition_row, weapon_set,
                          NATIVE_PERSONNEL_WEAPON_SET_ROWS);
            return false;
        }
        uint32_t profile_ordinal = 0;
        uint32_t profile_union_row = 0;
        if (!TagOrdinal(profile_tag, PERSONNEL_PROFILE_REFERENCE_BASE, profile_ordinal) ||
            !ResolvePersonnelProfileUnionRowInPack(eff_scope, profile_ordinal, profile_union_row)) {
            AIO_LOG_ERROR("[ShadowTable] Crew-definition row %s:%u profile tag 0x%08X has no private profile row",
                          row.source_title.c_str(), row.source_crew_definition_row, profile_tag);
            return false;
        }
        uint32_t equipment_ordinal = 0;
        uint32_t equipment_union_row = 0;
        if (!TagOrdinal(equipment_tag, PERSONNEL_D40_REFERENCE_BASE, equipment_ordinal) ||
            !ResolvePersonnelD40UnionRowInPack(eff_scope, equipment_ordinal,
                                               equipment_union_row)) {
            AIO_LOG_ERROR("[ShadowTable] Crew-definition row %s:%u equipment tag 0x%08X has no private D40 row",
                          eff_scope.c_str(), row.source_crew_definition_row, equipment_tag);
            return false;
        }
        if (!WriteU32At(dst, PERSONNEL_CREW_DEFINITION_STRIDE,
                        PERSONNEL_CREW_DEFINITION_SELF_INDEX_OFFSET, union_row) ||
            !WriteU32At(dst, PERSONNEL_CREW_DEFINITION_STRIDE,
                        PERSONNEL_CREW_DEFINITION_WEAPON_SET_OFFSET, weapon_set_row) ||
            !WriteU32At(dst, PERSONNEL_CREW_DEFINITION_STRIDE,
                        PERSONNEL_CREW_DEFINITION_PROFILE_OFFSET, profile_union_row) ||
            !WriteU32At(dst, PERSONNEL_CREW_DEFINITION_STRIDE,
                        PERSONNEL_CREW_DEFINITION_EQUIPMENT_OFFSET, equipment_union_row)) {
            return false;
        }
        const auto token_insert = appended_tokens.emplace(token, union_row);
        if (!token_insert.second) {
            AIO_LOG_ERROR("[ShadowTable] Crew-definition token %u collides between private rows %u and %u",
                          token, token_insert.first->second, union_row);
            return false;
        }
        const auto cd_legacy_ins = m_personnel_crew_definition_union_row_by_ordinal.emplace(
            ShadowVehicleKey{row.source_title, row.descriptor_ordinal}, union_row);
        if (!cd_legacy_ins.second && cd_legacy_ins.first->second != union_row) {
            cd_legacy_ins.first->second = UINT32_MAX;
        }
        m_personnel_crew_definition_union_row_by_pack_ordinal[
            PoolIdentityKey{eff_scope, row.descriptor_ordinal}] = union_row;

        SourceProvenance prov{};
        prov.pack_scope = eff_scope;
        prov.source_title = row.source_title;
        if (row_meta && !row_meta->logical_pack_id.empty()) {
            prov.logical_pack_id = row_meta->logical_pack_id;
        } else {
            auto pid_it = m_logical_pack_id_by_scope.find(eff_scope);
            prov.logical_pack_id = (pid_it != m_logical_pack_id_by_scope.end())
                                       ? pid_it->second
                                       : row.source_title;
        }
        prov.source_id =
            row.source_crew_definition_row != 0 ? row.source_crew_definition_row
                                               : row.descriptor_ordinal;
        prov.descriptor_ordinal = row.descriptor_ordinal;
        prov.union_row = union_row;
        prov.wire_token = token;
        if (row_meta) {
            bool app_has_nation = false;
            uint32_t app_nation = 0;
            if (row_meta->has_selected_appearance) {
                uint32_t app_union = 0;
                if (ResolvePersonnelAppearanceUnionRowInPack(
                        eff_scope, row_meta->selected_appearance_result_id, app_union)) {
                    const auto* app_prov = FindAppearanceProvenanceByUnionRow(app_union);
                    if (app_prov && app_prov->has_source_nation) {
                        app_has_nation = true;
                        app_nation = app_prov->source_nation;
                    }
                }
            }
            if (row_meta->has_source_nation && app_has_nation &&
                row_meta->source_nation != app_nation) {
                AIO_LOG_WARN("[ShadowTable] Crew-definition %s:%u nation=%u conflicts with appearance nation=%u",
                             eff_scope.c_str(), row.descriptor_ordinal,
                             row_meta->source_nation, app_nation);
                if (src_idx < m_crew_def_source_meta.size()) {
                    m_crew_def_source_meta[src_idx].nation_conflict = true;
                }
                auto meta_it = m_crew_def_meta_by_pack_ordinal.find(
                    PoolIdentityKey{eff_scope, row.descriptor_ordinal});
                if (meta_it != m_crew_def_meta_by_pack_ordinal.end()) {
                    meta_it->second.nation_conflict = true;
                }
            } else if (app_has_nation) {
                prov.has_source_nation = true;
                prov.source_nation = app_nation;
            } else if (row_meta->has_source_nation) {
                prov.has_source_nation = true;
                prov.source_nation = row_meta->source_nation;
            }
        }
        const uint32_t private_index = union_row - NATIVE_PERSONNEL_CREW_DEFINITION_ROWS;
        m_crew_def_provenance_slots[private_index].valid = true;
        m_crew_def_provenance_slots[private_index].provenance = prov;
        m_crew_def_provenance_by_token[static_cast<uint16_t>(token)] = prov;
    }
    m_personnel_crew_definition_union_row_count = static_cast<uint32_t>(
        NATIVE_PERSONNEL_CREW_DEFINITION_ROWS +
        m_personnel_crew_definition_source_rows.size());

    AIO_LOG_INFO("[ShadowTable] Personnel private unions prepared: smallarm %zu (rows %u..%u), "
                 "D38 %zu (rows %u..%u), D40 %zu (rows %u..%u), crew definition %zu (rows %u..%u), "
                 "profile %zu (rows %u..%u), appearance %zu (rows %u..%u, %u reserved)",
                 m_personnel_smallarm_source_rows.size(), NATIVE_PERSONNEL_SMALLARM_ROWS,
                 m_personnel_smallarm_union_row_count - 1,
                 m_personnel_d38_source_rows.size(), NATIVE_PERSONNEL_WEAPON_SET_ROWS,
                 m_personnel_d38_union_row_count - 1,
                 m_personnel_d40_source_rows.size(), NATIVE_PERSONNEL_D40_ROWS,
                 m_personnel_d40_union_row_count - 1,
                 m_personnel_crew_definition_source_rows.size(),
                 NATIVE_PERSONNEL_CREW_DEFINITION_ROWS,
                 m_personnel_crew_definition_union_row_count - 1,
                 m_personnel_profile_source_rows.size(), NATIVE_PERSONNEL_PROFILE_ROWS,
                 m_personnel_profile_union_row_count - 1,
                 m_personnel_appearance_source_rows.size(), NATIVE_PERSONNEL_APPEARANCE_ROWS,
                 m_personnel_appearance_union_row_count - 1, total_private_rows);
    return true;
}

const uint8_t* ShadowTable::GetPersonnelD38UnionPayloadBase() const {
    return GetCanonicalPrivatePayload(TableId::kPersonnelD38);
}

bool ShadowTable::ResolvePersonnelD38UnionRow(const std::string& source_title,
                                              uint32_t descriptor_ordinal,
                                              uint32_t& union_row) const {
    const auto it = m_personnel_d38_union_row_by_ordinal.find(
        ShadowVehicleKey{source_title, descriptor_ordinal});
    if (it == m_personnel_d38_union_row_by_ordinal.end() || it->second == UINT32_MAX) return false;
    union_row = it->second;
    return true;
}

const uint8_t* ShadowTable::GetPersonnelD38Row(uint32_t union_or_native_row) const {
    if (union_or_native_row < NATIVE_PERSONNEL_WEAPON_SET_ROWS) {
        if (m_host_base == 0) return nullptr;
        return reinterpret_cast<const uint8_t*>(
            m_host_base + RVA_NATIVE_PERSONNEL_WEAPON_SET_PAYLOAD0 +
            static_cast<uintptr_t>(union_or_native_row) * NATIVE_PERSONNEL_WEAPON_SET_STRIDE);
    }
    const uint32_t private_rows =
        m_personnel_d38_union_row_count > NATIVE_PERSONNEL_WEAPON_SET_ROWS
            ? m_personnel_d38_union_row_count - NATIVE_PERSONNEL_WEAPON_SET_ROWS
            : 0;
    const uint32_t private_index = union_or_native_row - NATIVE_PERSONNEL_WEAPON_SET_ROWS;
    if (private_index >= private_rows) return nullptr;
    // Prepared private rows are physical [id][0x34 payload]; consumers address
    // the payload base, exactly as the native rows do.
    return GetCanonicalPrivatePayload(TableId::kPersonnelD38) +
           static_cast<size_t>(private_index) * PERSONNEL_WEAPON_SET_BYTES +
           sizeof(uint32_t);
}

const uint8_t* ShadowTable::GetPersonnelSmallarmUnionPayloadBase() const {
    return GetCanonicalPrivatePayload(TableId::kPersonnelSmallarm);
}

bool ShadowTable::ResolvePersonnelSmallarmUnionRow(const std::string& source_title,
                                                   uint32_t descriptor_ordinal,
                                                   uint32_t& union_row) const {
    const auto it = m_personnel_smallarm_union_row_by_ordinal.find(
        ShadowVehicleKey{source_title, descriptor_ordinal});
    if (it == m_personnel_smallarm_union_row_by_ordinal.end()) return false;
    union_row = it->second;
    return true;
}

const uint8_t* ShadowTable::GetPersonnelSmallarmRow(uint32_t union_or_native_row) const {
    if (union_or_native_row < NATIVE_PERSONNEL_SMALLARM_ROWS) {
        if (m_host_base == 0) return nullptr;
        return reinterpret_cast<const uint8_t*>(
            m_host_base + RVA_NATIVE_PERSONNEL_SMALLARM_ROW0 +
            static_cast<uintptr_t>(union_or_native_row) * PERSONNEL_SMALLARM_STRIDE);
    }
    const uint32_t private_rows =
        m_personnel_smallarm_union_row_count > NATIVE_PERSONNEL_SMALLARM_ROWS
            ? m_personnel_smallarm_union_row_count - NATIVE_PERSONNEL_SMALLARM_ROWS
            : 0;
    const uint32_t private_index = union_or_native_row - NATIVE_PERSONNEL_SMALLARM_ROWS;
    if (private_index >= private_rows) return nullptr;
    return GetCanonicalPrivatePayload(TableId::kPersonnelSmallarm) +
           static_cast<size_t>(private_index) * PERSONNEL_SMALLARM_STRIDE;
}

bool ShadowTable::GetPersonnelSmallarmSourceRowOrdinal(const std::string& source_title,
                                                       uint32_t source_smallarm_id,
                                                       uint32_t& descriptor_ordinal) const {
    for (const auto& row : m_personnel_smallarm_source_rows) {
        if (row.source_title == source_title && row.source_id == source_smallarm_id) {
            descriptor_ordinal = row.descriptor_ordinal;
            return true;
        }
    }
    return false;
}

bool ShadowTable::GetPersonnelSmallarmSourceRowRuntimeReady(const std::string& source_title,
                                                            uint32_t source_smallarm_id,
                                                            bool& ready) const {
    ready = false;
    for (const auto& row : m_personnel_smallarm_source_rows) {
        if (row.source_title == source_title && row.source_id == source_smallarm_id) {
            ready = row.runtime_ready;
            return true;
        }
    }
    return false;
}

bool ShadowTable::ResolvePersonnelSmallarmUnionRowBySourceId(
    const std::string& source_title, uint32_t source_smallarm_id, uint32_t& union_row) const {
    const auto it = m_personnel_smallarm_union_row_by_source.find(
        ShadowVehicleKey{source_title, source_smallarm_id});
    if (it == m_personnel_smallarm_union_row_by_source.end()) return false;
    union_row = it->second;
    return true;
}

const uint8_t* ShadowTable::GetPersonnelD40UnionPayloadBase() const {
    return GetCanonicalPrivatePayload(TableId::kPersonnelD40);
}

const uint8_t* ShadowTable::GetPersonnelCrewDefinitionUnionPayloadBase() const {
    return GetCanonicalPrivatePayload(TableId::kPersonnelCrewDefinition);
}

const uint8_t* ShadowTable::GetPersonnelProfileUnionPayloadBase() const {
    return GetCanonicalPrivatePayload(TableId::kPersonnelProfile);
}

const uint8_t* ShadowTable::GetPersonnelAppearanceUnionPayloadBase() const {
    return GetCanonicalPrivatePayload(TableId::kPersonnelAppearance);
}

bool ShadowTable::ResolvePersonnelD40UnionRow(const std::string& source_title,
                                              uint32_t descriptor_ordinal,
                                              uint32_t& union_row) const {
    const auto it = m_personnel_d40_union_row_by_ordinal.find(
        ShadowVehicleKey{source_title, descriptor_ordinal});
    if (it == m_personnel_d40_union_row_by_ordinal.end() || it->second == UINT32_MAX) return false;
    union_row = it->second;
    return true;
}

bool ShadowTable::ResolvePersonnelCrewDefinitionUnionRow(const std::string& source_title,
                                                         uint32_t descriptor_ordinal,
                                                         uint32_t& union_row) const {
    const auto it = m_personnel_crew_definition_union_row_by_ordinal.find(
        ShadowVehicleKey{source_title, descriptor_ordinal});
    if (it == m_personnel_crew_definition_union_row_by_ordinal.end() || it->second == UINT32_MAX) {
        return false;
    }
    union_row = it->second;
    return true;
}

bool ShadowTable::ResolvePersonnelProfileUnionRow(const std::string& source_title,
                                                  uint32_t descriptor_ordinal,
                                                  uint32_t& union_row) const {
    const auto it = m_personnel_profile_union_row_by_ordinal.find(
        ShadowVehicleKey{source_title, descriptor_ordinal});
    if (it == m_personnel_profile_union_row_by_ordinal.end() || it->second == UINT32_MAX) {
        return false;
    }
    union_row = it->second;
    return true;
}

bool ShadowTable::ResolvePersonnelAppearanceUnionRow(const std::string& source_title,
                                                     uint32_t source_appearance_result_id,
                                                     uint32_t& union_row) const {
    const auto it = m_personnel_appearance_union_row_by_result.find(
        ShadowVehicleKey{source_title, source_appearance_result_id});
    if (it == m_personnel_appearance_union_row_by_result.end() || it->second == UINT32_MAX) {
        return false;
    }
    union_row = it->second;
    return true;
}

bool ShadowTable::ResolvePersonnelProfileResultCode(uint32_t result_code,
                                                    uint32_t& appearance_row) const {
    if (result_code < PRIVATE_PERSONNEL_PROFILE_RESULT_BASE) return false;
    const uint32_t offset = result_code - PRIVATE_PERSONNEL_PROFILE_RESULT_BASE;
    const uint32_t private_rows =
        m_personnel_appearance_union_row_count > NATIVE_PERSONNEL_APPEARANCE_ROWS
            ? m_personnel_appearance_union_row_count - NATIVE_PERSONNEL_APPEARANCE_ROWS
            : 0;
    if (offset >= private_rows) return false;
    appearance_row = static_cast<uint32_t>(NATIVE_PERSONNEL_APPEARANCE_ROWS + offset);
    return true;
}

const uint8_t* ShadowTable::GetPersonnelD40Row(uint32_t d40_union_or_native_row) const {
    if (d40_union_or_native_row < NATIVE_PERSONNEL_D40_ROWS) {
        if (m_host_base == 0) return nullptr;
        return reinterpret_cast<const uint8_t*>(
            m_host_base + RVA_NATIVE_PERSONNEL_D40_PAYLOAD0 +
            static_cast<uintptr_t>(d40_union_or_native_row) * PERSONNEL_D40_STRIDE);
    }
    const uint32_t private_rows =
        m_personnel_d40_union_row_count > NATIVE_PERSONNEL_D40_ROWS
            ? m_personnel_d40_union_row_count - NATIVE_PERSONNEL_D40_ROWS
            : 0;
    const uint32_t private_index = d40_union_or_native_row - NATIVE_PERSONNEL_D40_ROWS;
    if (private_index >= private_rows) return nullptr;
    return GetCanonicalPrivatePayload(TableId::kPersonnelD40) +
           static_cast<size_t>(private_index) * PERSONNEL_D40_STRIDE + sizeof(uint32_t);
}

const uint8_t* ShadowTable::GetPersonnelD40SmallarmColumn(uint32_t d40_union_or_native_row) const {
    if (d40_union_or_native_row < NATIVE_PERSONNEL_D40_ROWS) {
        if (m_host_base == 0) return nullptr;
        return reinterpret_cast<const uint8_t*>(
                   m_host_base + RVA_NATIVE_PERSONNEL_D40_PAYLOAD0 +
                   static_cast<uintptr_t>(d40_union_or_native_row) * PERSONNEL_D40_STRIDE) +
               PERSONNEL_D40_SMALLARM_OFFSET;
    }
    const uint32_t private_rows =
        m_personnel_d40_union_row_count > NATIVE_PERSONNEL_D40_ROWS
            ? m_personnel_d40_union_row_count - NATIVE_PERSONNEL_D40_ROWS
            : 0;
    const uint32_t private_index = d40_union_or_native_row - NATIVE_PERSONNEL_D40_ROWS;
    if (private_index >= private_rows) return nullptr;
    return GetCanonicalPrivatePayload(TableId::kPersonnelD40) +
           static_cast<size_t>(private_index) * PERSONNEL_D40_STRIDE + sizeof(uint32_t) +
           PERSONNEL_D40_SMALLARM_OFFSET;
}

const uint8_t* ShadowTable::GetPersonnelCrewDefinitionRow(uint32_t union_row) const {
    if (union_row < NATIVE_PERSONNEL_CREW_DEFINITION_ROWS) {
        if (m_host_base == 0) return nullptr;
        return reinterpret_cast<const uint8_t*>(
            m_host_base + RVA_NATIVE_PERSONNEL_CREW_DEFINITION_ROW0 +
            static_cast<uintptr_t>(union_row) * PERSONNEL_CREW_DEFINITION_STRIDE);
    }
    const uint32_t private_rows =
        m_personnel_crew_definition_union_row_count > NATIVE_PERSONNEL_CREW_DEFINITION_ROWS
            ? m_personnel_crew_definition_union_row_count - NATIVE_PERSONNEL_CREW_DEFINITION_ROWS
            : 0;
    const uint32_t private_index = union_row - NATIVE_PERSONNEL_CREW_DEFINITION_ROWS;
    if (private_index >= private_rows) return nullptr;
    return GetCanonicalPrivatePayload(TableId::kPersonnelCrewDefinition) +
           static_cast<size_t>(private_index) * PERSONNEL_CREW_DEFINITION_STRIDE;
}

namespace {

void WriteSyntheticNationBranchTuple(uint8_t* row_buf, uint32_t branch,
                                     const ShadowTable::CMBSTypicalSoftFactors& factors) {
    if (!row_buf || branch > ShadowTable::CMBS_HOST_CATEGORY_MAX) return;
    const size_t off = 0xC4u + static_cast<size_t>(branch) * 0x24u;
    uint32_t* words = reinterpret_cast<uint32_t*>(row_buf + off);
    words[2] = factors.lead; // +0xCC + branch*0x24
    words[3] = factors.exp;  // +0xD0 + branch*0x24
    words[4] = factors.mot;  // +0xD4 + branch*0x24
    words[5] = factors.fit;  // +0xD8 + branch*0x24
    words[6] = factors.sup;  // +0xDC + branch*0x24
}

} // namespace

void ShadowTable::ClearCMBSNationSoftFactors() {
    for (auto& row : m_cmbs_synthetic_nation_rows) {
        row.fill(0);
    }
    for (auto& cats : m_cmbs_typical_by_cat) {
        cats.fill(CMBSTypicalSoftFactors{});
    }
    for (auto& ready : m_cmbs_typical_cat_ready) {
        ready.fill(false);
    }
    m_cmbs_typical_defaults.fill(CMBSTypicalSoftFactors{});
    m_cmbs_typical_default_ready.fill(false);
    m_cmbs_synthetic_row_ready.fill(false);
}

bool ShadowTable::SetCMBSNationDefaultSoftFactors(int32_t bs_nation,
                                                  const CMBSTypicalSoftFactors& factors) {
    if (bs_nation < 0 || static_cast<size_t>(bs_nation) >= CMBS_NATION_COUNT) return false;
    const size_t idx = static_cast<size_t>(bs_nation);
    m_cmbs_typical_defaults[idx] = factors;
    m_cmbs_typical_default_ready[idx] = true;
    m_cmbs_synthetic_row_ready[idx] = true;
    // Also populate slot 0 and any unpopulated host_category 1..15 in the synthetic
    // nation_row so a branch=0 fallback or unset slot never reads all-zeros.
    WriteSyntheticNationBranchTuple(m_cmbs_synthetic_nation_rows[idx].data(), 0u, factors);
    for (uint32_t cat = 1u; cat <= CMBS_HOST_CATEGORY_MAX; ++cat) {
        if (!m_cmbs_typical_cat_ready[idx][cat]) {
            WriteSyntheticNationBranchTuple(m_cmbs_synthetic_nation_rows[idx].data(), cat, factors);
        }
    }
    return true;
}

bool ShadowTable::SetCMBSNationSoftFactors(int32_t bs_nation, uint32_t host_category,
                                           const CMBSTypicalSoftFactors& factors) {
    if (bs_nation < 0 || static_cast<size_t>(bs_nation) >= CMBS_NATION_COUNT) return false;
    if (host_category < 1u || host_category > CMBS_HOST_CATEGORY_MAX) return false;
    const size_t idx = static_cast<size_t>(bs_nation);
    m_cmbs_typical_by_cat[idx][host_category] = factors;
    m_cmbs_typical_cat_ready[idx][host_category] = true;
    m_cmbs_synthetic_row_ready[idx] = true;
    WriteSyntheticNationBranchTuple(m_cmbs_synthetic_nation_rows[idx].data(),
                                    host_category, factors);
    return true;
}

const uint8_t* ShadowTable::GetCMBSSyntheticNationRow(int32_t bs_nation) const {
    if (bs_nation < 0 || static_cast<size_t>(bs_nation) >= CMBS_NATION_COUNT) return nullptr;
    const size_t idx = static_cast<size_t>(bs_nation);
    if (!m_cmbs_synthetic_row_ready[idx]) return nullptr;
    return m_cmbs_synthetic_nation_rows[idx].data();
}

bool ShadowTable::ResolveCMBSTypicalSoftFactors(int32_t bs_nation, uint32_t host_category,
                                                CMBSTypicalSoftFactors& out) const {
    if (bs_nation < 0 || static_cast<size_t>(bs_nation) >= CMBS_NATION_COUNT) return false;
    const size_t idx = static_cast<size_t>(bs_nation);
    if (host_category >= 1u && host_category <= CMBS_HOST_CATEGORY_MAX &&
        m_cmbs_typical_cat_ready[idx][host_category]) {
        out = m_cmbs_typical_by_cat[idx][host_category];
        return true;
    }
    if (m_cmbs_typical_default_ready[idx]) {
        out = m_cmbs_typical_defaults[idx];
        return true;
    }
    return false;
}

void ShadowTable::RegisterLoadedPackIdentity(const std::string& pack_scope,
                                             const std::string& logical_pack_id,
                                             const std::string& source_title) {
    const std::string scope = EffectivePackScope(pack_scope, source_title);
    if (!scope.empty() && !logical_pack_id.empty()) {
        m_logical_pack_id_by_scope[scope] = logical_pack_id;
    }
}

bool ShadowTable::RegisterFormationInPack(const std::string& logical_pack_id,
                                          const ShadowFormation& formation,
                                          bool has_declared_nation) {
    if (!RegisterFormation(formation)) return false;
    const ShadowFormation* stored = FindByToken(formation.host_token);
    if (!stored) return false;
    const std::string scope = EffectivePackScope(stored->pack_scope, stored->source_title);
    std::string resolved_pack_id = logical_pack_id;
    if (resolved_pack_id.empty()) {
        auto it = m_logical_pack_id_by_scope.find(scope);
        if (it != m_logical_pack_id_by_scope.end()) resolved_pack_id = it->second;
    } else if (!scope.empty()) {
        m_logical_pack_id_by_scope[scope] = resolved_pack_id;
    }
    if (has_declared_nation) {
        m_formation_declared_nation_by_slot.insert(stored->virtual_slot_index);
    }
    SourceProvenance prov{};
    prov.logical_pack_id = !resolved_pack_id.empty() ? resolved_pack_id : stored->source_title;
    prov.pack_scope = stored->pack_scope;
    prov.source_title = stored->source_title;
    prov.source_id = stored->source_token;
    prov.union_row = stored->virtual_slot_index;
    prov.wire_token = stored->host_token;
    prov.source_nation = stored->nation;
    prov.has_source_nation = has_declared_nation;
    m_formation_provenance_by_slot[stored->virtual_slot_index] = prov;
    m_formation_provenance_by_token[stored->host_token] = prov;
    return true;
}

const SourceProvenance* ShadowTable::FindFormationProvenanceByVirtualSlot(uint32_t virtual_slot) const {
    const auto it = m_formation_provenance_by_slot.find(virtual_slot);
    return it == m_formation_provenance_by_slot.end() ? nullptr : &it->second;
}

const SourceProvenance* ShadowTable::FindFormationProvenanceByWireToken(uint16_t host_token) const {
    const auto it = m_formation_provenance_by_token.find(host_token);
    return it == m_formation_provenance_by_token.end() ? nullptr : &it->second;
}

const SourceProvenance* ShadowTable::FindVehicleProvenanceByUnionRow(uint32_t union_row) const {
    return LookupProvenanceInVector(m_vehicle_provenance_slots, NATIVE_VEHICLE_ROW_COUNT, union_row);
}

const SourceProvenance* ShadowTable::FindVehicleProvenanceByWireToken(uint32_t token) const {
    const auto it = m_vehicle_provenance_by_token.find(token);
    return it == m_vehicle_provenance_by_token.end() ? nullptr : &it->second;
}

const SourceProvenance* ShadowTable::FindSquadProvenanceByUnionRow(uint32_t union_row) const {
    return LookupProvenanceInVector(m_squad_provenance_slots, NATIVE_SQUAD_ROWS, union_row);
}

const SourceProvenance* ShadowTable::FindSquadProvenanceByWireToken(uint16_t token) const {
    const auto it = m_squad_provenance_by_token.find(token);
    return it == m_squad_provenance_by_token.end() ? nullptr : &it->second;
}

const SourceProvenance* ShadowTable::FindSupportPayloadProvenanceByUnionRow(uint32_t union_row) const {
    return LookupProvenanceInVector(m_support_payload_provenance_slots,
                                    NATIVE_SUPPORT_PAYLOAD_ROWS, union_row);
}

const SourceProvenance* ShadowTable::FindAirSupportAircraftProvenanceByUnionRow(uint32_t union_row) const {
    return LookupProvenanceInVector(m_air_support_aircraft_provenance_slots,
                                    NATIVE_AIR_AIRCRAFT_ROWS, union_row);
}

const SourceProvenance* ShadowTable::FindCrewTemplateProvenanceByUnionRow(uint32_t union_row) const {
    return LookupProvenanceInVector(m_crew_template_provenance_slots,
                                    NATIVE_CREW_TEMPLATE_ROW_COUNT, union_row);
}

const SourceProvenance* ShadowTable::FindCrewTemplateProvenanceByWireToken(uint16_t token) const {
    const auto it = m_crew_template_provenance_by_token.find(token);
    return it == m_crew_template_provenance_by_token.end() ? nullptr : &it->second;
}

const SourceProvenance* ShadowTable::FindCrewDefinitionProvenanceByUnionRow(uint32_t union_row) const {
    return LookupProvenanceInVector(m_crew_def_provenance_slots,
                                    NATIVE_PERSONNEL_CREW_DEFINITION_ROWS, union_row);
}

const SourceProvenance* ShadowTable::FindCrewDefinitionProvenanceByWireToken(uint16_t token) const {
    const auto it = m_crew_def_provenance_by_token.find(token);
    return it == m_crew_def_provenance_by_token.end() ? nullptr : &it->second;
}

const SourceProvenance* ShadowTable::FindAppearanceProvenanceByUnionRow(uint32_t union_row) const {
    return LookupProvenanceInVector(m_appearance_provenance_slots,
                                    NATIVE_PERSONNEL_APPEARANCE_ROWS, union_row);
}

const SourceProvenance* ShadowTable::FindAppearanceProvenanceByWireKey(uint16_t key) const {
    const auto it = m_appearance_provenance_by_key.find(key);
    return it == m_appearance_provenance_by_key.end() ? nullptr : &it->second;
}

const SourceProvenance* ShadowTable::FindPoolProvenanceByUnionRow(uint32_t union_row) const {
    return LookupProvenanceInVector(m_pool_provenance_slots, NATIVE_POOL_ROW_COUNT, union_row);
}

const SourceProvenance* ShadowTable::FindPoolProvenanceByWireToken(uint16_t token) const {
    const auto it = m_pool_provenance_by_token.find(token);
    return it == m_pool_provenance_by_token.end() ? nullptr : &it->second;
}

bool ShadowTable::AddPersonnelAppearancePrivateSpanInPack(const std::string& pack_scope,
                                                          const std::string& logical_pack_id,
                                                          const std::string& source_title,
                                                          uint32_t reserved_private_rows) {
    const std::string eff_scope = EffectivePackScope(pack_scope, source_title);
    if (eff_scope.empty() || reserved_private_rows == 0 ||
        reserved_private_rows > 0x8000u - PRIVATE_PERSONNEL_PROFILE_RESULT_BASE) {
        return false;
    }
    if (!logical_pack_id.empty()) {
        m_logical_pack_id_by_scope[eff_scope] = logical_pack_id;
    }
    const auto inserted =
        m_personnel_appearance_private_spans_by_pack.emplace(eff_scope, reserved_private_rows);
    if (!inserted.second && inserted.first->second != reserved_private_rows) {
        AIO_LOG_ERROR("[ShadowTable] Conflicting appearance private spans for '%s' (%u vs %u)",
                      eff_scope.c_str(), inserted.first->second, reserved_private_rows);
        return false;
    }
    return true;
}

bool ShadowTable::AddPersonnelSquadPrivateRowInPack(const std::string& pack_scope,
                                                     const std::string& logical_pack_id,
                                                     const PersonnelSquadPrivateRow& row,
                                                     bool has_source_nation,
                                                     uint32_t source_nation) {
    const std::string eff_scope = EffectivePackScope(pack_scope, row.source_title);
    if (eff_scope.empty() || row.source_title.empty() || row.source_squad_id == 0 ||
        row.descriptor_ordinal >= PERSONNEL_PRIVATE_ORDINAL_LIMIT) {
        AIO_LOG_ERROR("[ShadowTable] Rejected squad private row: invalid identity "
                      "(title='%s' scope='%s' ordinal=%u source squad=%u)",
                      row.source_title.c_str(), eff_scope.c_str(), row.descriptor_ordinal,
                      row.source_squad_id);
        return false;
    }
    if (!logical_pack_id.empty()) {
        m_logical_pack_id_by_scope[eff_scope] = logical_pack_id;
    }
    for (size_t i = 0; i < m_personnel_squad_source_rows.size(); ++i) {
        const auto& existing = m_personnel_squad_source_rows[i];
        const std::string existing_scope =
            i < m_squad_source_meta.size()
                ? EffectivePackScope(m_squad_source_meta[i].pack_scope, existing.source_title)
                : existing.source_title;
        if (existing_scope != eff_scope) continue;
        if (existing.source_squad_id == row.source_squad_id ||
            existing.descriptor_ordinal == row.descriptor_ordinal) {
            AIO_LOG_ERROR("[ShadowTable] Squad private row %s:%u is declared twice",
                          eff_scope.c_str(), row.source_squad_id);
            return false;
        }
    }
    m_personnel_squad_source_rows.push_back(row);
    PackRowNationMeta meta{};
    meta.pack_scope = eff_scope;
    meta.logical_pack_id = !logical_pack_id.empty() ? logical_pack_id : row.source_title;
    meta.has_source_nation = has_source_nation;
    meta.source_nation = source_nation;
    m_squad_source_meta.push_back(meta);
    m_squad_meta_by_pack_key[PoolIdentityKey{eff_scope, row.source_squad_id}] = meta;
    return true;
}

bool ShadowTable::AddPersonnelCrewDefinitionPrivateRowInPack(
    const std::string& pack_scope, const std::string& logical_pack_id,
    const PersonnelCrewDefinitionPrivateRow& row, bool has_source_nation,
    uint32_t source_nation, bool has_selected_appearance,
    uint32_t selected_appearance_result_id) {
    const std::string eff_scope = EffectivePackScope(pack_scope, row.source_title);
    if (eff_scope.empty() || row.source_title.empty() || row.source_crew_definition_row == 0 ||
        row.descriptor_ordinal >= PERSONNEL_PRIVATE_ORDINAL_LIMIT ||
        (has_source_nation && source_nation > 2u)) {
        AIO_LOG_ERROR("[ShadowTable] Rejected crew-definition private row: invalid identity or nation "
                      "(title='%s' scope='%s' ordinal=%u source row=%u has_nation=%d nation=%u)",
                      row.source_title.c_str(), eff_scope.c_str(), row.descriptor_ordinal,
                      row.source_crew_definition_row, has_source_nation ? 1 : 0, source_nation);
        return false;
    }
    if (!logical_pack_id.empty()) {
        m_logical_pack_id_by_scope[eff_scope] = logical_pack_id;
    }
    for (size_t i = 0; i < m_personnel_crew_definition_source_rows.size(); ++i) {
        const auto& existing = m_personnel_crew_definition_source_rows[i];
        const std::string existing_scope =
            i < m_crew_def_source_meta.size()
                ? EffectivePackScope(m_crew_def_source_meta[i].pack_scope, existing.source_title)
                : existing.source_title;
        if (existing_scope != eff_scope) continue;
        if (existing.descriptor_ordinal == row.descriptor_ordinal) {
            AIO_LOG_ERROR("[ShadowTable] Crew-definition private ordinal %s:%u is declared twice",
                          eff_scope.c_str(), row.descriptor_ordinal);
            return false;
        }
        if (existing.source_crew_definition_row == row.source_crew_definition_row) {
            AIO_LOG_ERROR("[ShadowTable] Crew-definition private source row %s:%u is declared twice",
                          eff_scope.c_str(), row.source_crew_definition_row);
            return false;
        }
    }
    m_personnel_crew_definition_source_rows.push_back(row);
    PackRowNationMeta meta{};
    meta.pack_scope = eff_scope;
    meta.logical_pack_id = !logical_pack_id.empty() ? logical_pack_id : row.source_title;
    meta.has_source_nation = has_source_nation;
    meta.source_nation = source_nation;
    meta.has_selected_appearance = has_selected_appearance;
    meta.selected_appearance_result_id = selected_appearance_result_id;
    m_crew_def_source_meta.push_back(meta);
    m_crew_def_meta_by_pack_ordinal[PoolIdentityKey{eff_scope, row.descriptor_ordinal}] = meta;
    return true;
}

bool ShadowTable::AddPersonnelProfilePrivateRowInPack(const std::string& pack_scope,
                                                       const std::string& logical_pack_id,
                                                       const PersonnelProfilePrivateRow& row) {
    const std::string eff_scope = EffectivePackScope(pack_scope, row.source_title);
    if (eff_scope.empty() || row.source_title.empty() ||
        row.descriptor_ordinal >= PERSONNEL_PRIVATE_ORDINAL_LIMIT ||
        row.selector_entry_count == 0 ||
        row.selector_entry_count > PERSONNEL_PROFILE_SELECTOR_LIMIT) {
        AIO_LOG_ERROR("[ShadowTable] Rejected profile private row: invalid identity or selector "
                      "count (title='%s' scope='%s' ordinal=%u source profile=%u selectors=%u)",
                      row.source_title.c_str(), eff_scope.c_str(), row.descriptor_ordinal,
                      row.source_profile_row_id, row.selector_entry_count);
        return false;
    }
    if (!logical_pack_id.empty()) {
        m_logical_pack_id_by_scope[eff_scope] = logical_pack_id;
    }
    for (size_t i = 0; i < m_personnel_profile_source_rows.size(); ++i) {
        const auto& existing = m_personnel_profile_source_rows[i];
        const std::string existing_scope =
            i < m_profile_source_meta.size()
                ? EffectivePackScope(m_profile_source_meta[i].pack_scope, existing.source_title)
                : existing.source_title;
        if (existing_scope != eff_scope) continue;
        if (existing.descriptor_ordinal == row.descriptor_ordinal) {
            AIO_LOG_ERROR("[ShadowTable] Profile private ordinal %s:%u is declared twice",
                          eff_scope.c_str(), row.descriptor_ordinal);
            return false;
        }
        if (existing.source_profile_row_id == row.source_profile_row_id) {
            AIO_LOG_ERROR("[ShadowTable] Profile private source row %s:%u is declared twice",
                          eff_scope.c_str(), row.source_profile_row_id);
            return false;
        }
    }
    m_personnel_profile_source_rows.push_back(row);
    PackRowNationMeta meta{};
    meta.pack_scope = eff_scope;
    meta.logical_pack_id = !logical_pack_id.empty() ? logical_pack_id : row.source_title;
    m_profile_source_meta.push_back(meta);
    m_profile_meta_by_pack_ordinal[PoolIdentityKey{eff_scope, row.descriptor_ordinal}] = meta;
    return true;
}

bool ShadowTable::AddPersonnelAppearancePrivateRowInPack(const std::string& pack_scope,
                                                         const std::string& logical_pack_id,
                                                         const PersonnelAppearancePrivateRow& row,
                                                         uint32_t declared_persistent_key,
                                                         bool has_source_nation,
                                                         uint32_t source_nation) {
    const std::string eff_scope = EffectivePackScope(pack_scope, row.source_title);
    uint32_t local_index = 0;
    if (eff_scope.empty() || row.source_title.empty() ||
        row.descriptor_ordinal >= PERSONNEL_PRIVATE_ORDINAL_LIMIT ||
        !ReadU32At(row.payload.data(), row.payload.size(), PERSONNEL_APPEARANCE_REDIRECT_OFFSET,
                   local_index) ||
        local_index != static_cast<uint32_t>(NATIVE_PERSONNEL_APPEARANCE_ROWS) +
                            row.descriptor_ordinal) {
        AIO_LOG_ERROR("[ShadowTable] Rejected appearance private row: title='%s' pack='%s' ordinal=%u "
                      "does not match its native row index prefix",
                      row.source_title.c_str(), eff_scope.c_str(), row.descriptor_ordinal);
        return false;
    }
    uint32_t payload_key = 0;
    if (!ReadU32At(row.payload.data(), row.payload.size(), PERSONNEL_APPEARANCE_KEY_OFFSET,
                   payload_key) ||
        payload_key == 0 || payload_key >= 0x8000u ||
        payload_key == PERSONNEL_APPEARANCE_HOLE_KEY) {
        AIO_LOG_ERROR("[ShadowTable] Appearance private row %s:%u has invalid key %u (expected 1..0x7FFF)",
                      eff_scope.c_str(), row.descriptor_ordinal, payload_key);
        return false;
    }
    uint32_t key = declared_persistent_key != 0 ? declared_persistent_key : payload_key;
    if (key != payload_key) {
        AIO_LOG_ERROR("[ShadowTable] Appearance private row %s:%u declared key %u disagrees with payload %u",
                      eff_scope.c_str(), row.descriptor_ordinal, key, payload_key);
        return false;
    }
    for (size_t i = 0; i < row.condition_bindings.size(); ++i) {
        const auto& binding = row.condition_bindings[i];
        if (binding.slot_index >= PERSONNEL_APPEARANCE_SLOT_COUNT ||
            binding.position >= PERSONNEL_APPEARANCE_SLOT_CONDITION_COUNT ||
            binding.host_persistent_key == 0 ||
            binding.host_persistent_key > MAX_SIGNED_PRIMARY_KEY) {
            AIO_LOG_ERROR("[ShadowTable] Appearance private row %s:%u condition binding %zu is "
                          "outside the slot block or has an invalid primary key %u",
                          row.source_title.c_str(), row.descriptor_ordinal, i,
                          binding.host_persistent_key);
            return false;
        }
        for (size_t j = 0; j < i; ++j) {
            if (row.condition_bindings[j].slot_index == binding.slot_index &&
                row.condition_bindings[j].position == binding.position) {
                AIO_LOG_ERROR("[ShadowTable] Appearance private row %s:%u declares slot %u "
                              "condition %u twice",
                              row.source_title.c_str(), row.descriptor_ordinal,
                              binding.slot_index, binding.position);
                return false;
            }
        }
    }
    for (const auto& existing : m_personnel_appearance_source_rows) {
        const std::string existing_scope =
            EffectivePackScope(existing.pack_scope, existing.source_title);
        if (existing_scope == eff_scope &&
            existing.descriptor_ordinal == row.descriptor_ordinal) {
            AIO_LOG_ERROR("[ShadowTable] Appearance private ordinal %s:%u is declared twice",
                          eff_scope.c_str(), row.descriptor_ordinal);
            return false;
        }
        if (existing_scope == eff_scope &&
            existing.source_appearance_result_id == row.source_appearance_result_id) {
            AIO_LOG_ERROR("[ShadowTable] Appearance private source result %s:%u is declared twice",
                          eff_scope.c_str(), row.source_appearance_result_id);
            return false;
        }
    }
    if (!logical_pack_id.empty()) {
        m_logical_pack_id_by_scope[eff_scope] = logical_pack_id;
    }
    PersonnelAppearanceRegistration copy = row;
    copy.pack_scope = eff_scope;
    m_personnel_appearance_source_rows.push_back(std::move(copy));
    PackRowNationMeta meta{};
    meta.pack_scope = eff_scope;
    meta.logical_pack_id = !logical_pack_id.empty() ? logical_pack_id : row.source_title;
    meta.persistent_key = key;
    meta.has_source_nation = has_source_nation;
    meta.source_nation = source_nation;
    m_appearance_meta_by_pack_result[PoolIdentityKey{eff_scope, row.source_appearance_result_id}] =
        meta;
    return true;
}

void ShadowTable::AddPersonnelAppearanceNationHint(const std::string& pack_scope,
                                                   uint32_t source_appearance_result_id,
                                                   uint32_t source_nation) {
    if (pack_scope.empty() || source_nation > 2u) return;
    AppearanceNationHint& hint =
        m_appearance_nation_hints[PoolIdentityKey{pack_scope, source_appearance_result_id}];
    if (!hint.valid) {
        hint.valid = true;
        hint.source_nation = source_nation;
    } else if (hint.source_nation != source_nation) {
        hint.conflict = true;
    }
}

bool ShadowTable::ResolveVehicleUnionRowInPack(const std::string& pack_scope,
                                               uint32_t source_vehicle_id,
                                               uint32_t& union_row) const {
    const auto it = m_vehicle_union_row_by_pack_key.find(
        PoolIdentityKey{pack_scope, source_vehicle_id});
    if (it == m_vehicle_union_row_by_pack_key.end()) return false;
    union_row = it->second;
    return true;
}

bool ShadowTable::ResolveCrewTemplateUnionRowInPack(const std::string& pack_scope,
                                                    uint32_t source_crew_template_id,
                                                    uint32_t& union_row) const {
    const auto it = m_crew_template_union_row_by_pack_key.find(
        PoolIdentityKey{pack_scope, source_crew_template_id});
    if (it == m_crew_template_union_row_by_pack_key.end()) return false;
    union_row = it->second;
    return true;
}

bool ShadowTable::ResolvePersonnelSquadUnionRowInPack(const std::string& pack_scope,
                                                      uint32_t source_squad_id,
                                                      uint32_t& union_row) const {
    const auto it = m_personnel_squad_union_row_by_pack_key.find(
        PoolIdentityKey{pack_scope, source_squad_id});
    if (it == m_personnel_squad_union_row_by_pack_key.end()) return false;
    union_row = it->second;
    return true;
}

bool ShadowTable::ResolvePersonnelD38UnionRowInPack(const std::string& pack_scope,
                                                    uint32_t descriptor_ordinal,
                                                    uint32_t& union_row) const {
    const auto it = m_personnel_d38_union_row_by_pack_ordinal.find(
        PoolIdentityKey{pack_scope, descriptor_ordinal});
    if (it == m_personnel_d38_union_row_by_pack_ordinal.end()) return false;
    union_row = it->second;
    return true;
}

bool ShadowTable::ResolvePersonnelD40UnionRowInPack(const std::string& pack_scope,
                                                    uint32_t descriptor_ordinal,
                                                    uint32_t& union_row) const {
    const auto it = m_personnel_d40_union_row_by_pack_ordinal.find(
        PoolIdentityKey{pack_scope, descriptor_ordinal});
    if (it == m_personnel_d40_union_row_by_pack_ordinal.end()) return false;
    union_row = it->second;
    return true;
}

bool ShadowTable::ResolvePersonnelCrewDefinitionUnionRowInPack(const std::string& pack_scope,
                                                               uint32_t descriptor_ordinal,
                                                               uint32_t& union_row) const {
    const auto it = m_personnel_crew_definition_union_row_by_pack_ordinal.find(
        PoolIdentityKey{pack_scope, descriptor_ordinal});
    if (it == m_personnel_crew_definition_union_row_by_pack_ordinal.end()) return false;
    union_row = it->second;
    return true;
}

bool ShadowTable::ResolvePersonnelProfileUnionRowInPack(const std::string& pack_scope,
                                                        uint32_t descriptor_ordinal,
                                                        uint32_t& union_row) const {
    const auto it = m_personnel_profile_union_row_by_pack_ordinal.find(
        PoolIdentityKey{pack_scope, descriptor_ordinal});
    if (it == m_personnel_profile_union_row_by_pack_ordinal.end()) return false;
    union_row = it->second;
    return true;
}

bool ShadowTable::ResolvePersonnelAppearanceUnionRowInPack(const std::string& pack_scope,
                                                           uint32_t source_appearance_result_id,
                                                           uint32_t& union_row) const {
    const auto it = m_personnel_appearance_union_row_by_pack_result.find(
        PoolIdentityKey{pack_scope, source_appearance_result_id});
    if (it == m_personnel_appearance_union_row_by_pack_result.end()) return false;
    union_row = it->second;
    return true;
}

void ShadowTable::RecomputeCrossTableNationProvenance() {
    FinalizeCrossTableNationProvenance(m_saved_formation_side_hints,
                                       m_saved_vehicle_side_hints,
                                       m_saved_crew_template_side_hints);
}

void ShadowTable::FinalizeCrossTableNationProvenance(
    const std::unordered_map<uint32_t, std::unordered_set<uint32_t>>& formation_side_hints,
    const std::unordered_map<PoolIdentityKey, std::unordered_set<uint32_t>, PoolIdentityKeyHash>&
        vehicle_side_hints,
    const std::unordered_map<PoolIdentityKey, std::unordered_set<uint32_t>, PoolIdentityKeyHash>&
        crew_template_side_hints) {
    const auto f_hints = formation_side_hints;
    const auto v_hints = vehicle_side_hints;
    const auto ct_hints = crew_template_side_hints;
    m_saved_formation_side_hints = f_hints;
    m_saved_vehicle_side_hints = v_hints;
    m_saved_crew_template_side_hints = ct_hints;
    m_has_saved_provenance_hints = true;

    // 1. Seed & propagate formation nations top-down through tag-2 and pools,
    //    preserving multi-nation sets so shared children cannot be collapsed
    //    to a single nation by an isolated hint elsewhere.
    std::unordered_map<uint32_t, std::unordered_set<uint32_t>> fmt_nations;
    for (const ShadowFormation* sf : m_records) {
        if (!sf) continue;
        if (m_formation_declared_nation_by_slot.count(sf->virtual_slot_index) != 0) {
            fmt_nations[sf->virtual_slot_index].insert(sf->nation);
        } else {
            const auto hint = f_hints.find(sf->virtual_slot_index);
            if (hint != f_hints.end()) {
                for (uint32_t side : hint->second) {
                    if (side <= 2u) fmt_nations[sf->virtual_slot_index].insert(side);
                }
            }
        }
    }

    std::unordered_map<PoolIdentityKey, std::unordered_set<uint32_t>, PoolIdentityKeyHash>
        pool_nations;
    for (const auto& kv : m_shadow_pool_entries) {
        if (kv.second.has_source_nation) {
            pool_nations[kv.first].insert(kv.second.source_nation);
        }
    }
    bool changed = true;
    while (changed) {
        changed = false;
        for (const ShadowFormation* sf : m_records) {
            if (!sf) continue;
            const auto f_it = fmt_nations.find(sf->virtual_slot_index);
            if (f_it == fmt_nations.end() || f_it->second.empty()) continue;
            const std::string f_scope = EffectivePackScope(sf->pack_scope, sf->source_title);
            for (const SubUnitSlot& sub : sf->sub_units) {
                if (sub.type_tag == 2) {
                    if (m_formation_declared_nation_by_slot.count(sub.target_slot) == 0 &&
                        FindByVirtualSlot(sub.target_slot) != nullptr) {
                        auto& dst = fmt_nations[sub.target_slot];
                        for (uint32_t n : f_it->second) {
                            if (dst.insert(n).second) changed = true;
                        }
                    }
                } else if (sub.type_tag == 3) {
                    const PoolIdentityKey pkey{f_scope, sub.target_slot};
                    if (m_shadow_pool_entries.find(pkey) != m_shadow_pool_entries.end()) {
                        auto& pdst = pool_nations[pkey];
                        for (uint32_t n : f_it->second) {
                            if (pdst.insert(n).second) changed = true;
                        }
                    }
                }
            }
        }
        for (const auto& kv : m_shadow_pool_entries) {
            const auto p_it = pool_nations.find(kv.first);
            if (p_it == pool_nations.end() || p_it->second.empty()) continue;
            const ShadowPoolEntry& entry = kv.second;
            for (size_t i = 0; i < 8; ++i) {
                const auto& cand = entry.Payload()->candidates[i];
                if (cand.child_type == 2 && cand.child_token > 0) {
                    const uint32_t target_slot = static_cast<uint32_t>(cand.child_token);
                    if (m_formation_declared_nation_by_slot.count(target_slot) == 0 &&
                        FindByVirtualSlot(target_slot) != nullptr) {
                        auto& dst = fmt_nations[target_slot];
                        for (uint32_t n : p_it->second) {
                            if (dst.insert(n).second) changed = true;
                        }
                    }
                } else if (cand.child_type == 3 && entry.nested_source_targets[i] != 0) {
                    const PoolIdentityKey child_pkey{entry.key.pack_scope,
                                                     entry.nested_source_targets[i]};
                    if (m_shadow_pool_entries.find(child_pkey) != m_shadow_pool_entries.end()) {
                        auto& pdst = pool_nations[child_pkey];
                        for (uint32_t n : p_it->second) {
                            if (pdst.insert(n).second) changed = true;
                        }
                    }
                }
            }
        }
    }

    for (const ShadowFormation* sf : m_records) {
        if (!sf) continue;
        auto& prov = m_formation_provenance_by_slot[sf->virtual_slot_index];
        if (prov.wire_token == 0) {
            const std::string eff_scope = EffectivePackScope(sf->pack_scope, sf->source_title);
            auto pid_it = m_logical_pack_id_by_scope.find(eff_scope);
            prov.logical_pack_id =
                (pid_it != m_logical_pack_id_by_scope.end()) ? pid_it->second : sf->source_title;
            prov.pack_scope = eff_scope;
            prov.source_title = sf->source_title;
            prov.source_id = sf->source_token;
            prov.union_row = sf->virtual_slot_index;
            prov.wire_token = sf->host_token;
        }
        const auto fn_it = fmt_nations.find(sf->virtual_slot_index);
        if (fn_it != fmt_nations.end() && fn_it->second.size() == 1) {
            prov.has_source_nation = true;
            prov.source_nation = *fn_it->second.begin();
        } else {
            prov.has_source_nation = false;
            prov.source_nation = 0;
        }
        m_formation_provenance_by_token[sf->host_token] = prov;
    }

    for (size_t i = 0; i < m_pool_keys_by_union_row.size() && i < m_pool_provenance_slots.size();
         ++i) {
        if (!m_pool_provenance_slots[i].valid) continue;
        const auto pn_it = pool_nations.find(m_pool_keys_by_union_row[i]);
        const bool unique = (pn_it != pool_nations.end() && pn_it->second.size() == 1);
        const uint32_t nat = unique ? *pn_it->second.begin() : 0u;
        m_pool_provenance_slots[i].provenance.has_source_nation = unique;
        m_pool_provenance_slots[i].provenance.source_nation = nat;
        if (i < m_prepared_pool_union_meta.size()) {
            m_prepared_pool_union_meta[i].has_source_nation = unique;
            m_prepared_pool_union_meta[i].source_nation = nat;
        }
        const auto& prov = m_pool_provenance_slots[i].provenance;
        if (prov.wire_token != 0 && prov.wire_token <= 0xFFFFu) {
            m_pool_provenance_by_token[static_cast<uint16_t>(prov.wire_token)] = prov;
        }
    }

    // 2. Collect ALL candidate nations (parents, multi-nation pools, side hints,
    //    row metadata, and child crew/template memberships) into full sets and
    //    only emit has_source_nation when the final merged set has size 1 and
    //    no explicit metadata conflict.
    std::unordered_map<PoolIdentityKey, std::unordered_set<uint32_t>, PoolIdentityKeyHash>
        ct_graph_nations = ct_hints;
    std::unordered_map<PoolIdentityKey, std::unordered_set<uint32_t>, PoolIdentityKeyHash>
        sq_graph_nations;
    std::unordered_map<PoolIdentityKey, std::unordered_set<uint32_t>, PoolIdentityKeyHash>
        veh_graph_nations = v_hints;
    std::unordered_set<PoolIdentityKey, PoolIdentityKeyHash> ct_conflicts;
    std::unordered_set<PoolIdentityKey, PoolIdentityKeyHash> sq_conflicts;
    std::unordered_set<PoolIdentityKey, PoolIdentityKeyHash> veh_conflicts;

    for (const auto& kv : m_vehicle_meta_by_pack_key) {
        if (kv.second.nation_conflict) veh_conflicts.insert(kv.first);
        if (kv.second.has_source_nation) veh_graph_nations[kv.first].insert(kv.second.source_nation);
    }
    for (const auto& row : m_crew_template_source_rows) {
        if (!row.has_source_nation) continue;
        const PoolIdentityKey key{EffectivePackScope(row.pack_scope, row.source_title),
                                  row.source_crew_template_id};
        ct_graph_nations[key].insert(row.source_nation);
    }
    for (size_t i = 0; i < m_crew_template_provenance_slots.size(); ++i) {
        const auto& slot = m_crew_template_provenance_slots[i];
        if (!slot.valid) continue;
        const PoolIdentityKey ct_key{slot.provenance.pack_scope, slot.provenance.source_id};
        const uint8_t* payload = GetCrewTemplateUnionPayloadBase();
        if (payload && i + NATIVE_CREW_TEMPLATE_ROW_COUNT < m_crew_template_union_row_count) {
            const uint8_t* row_bytes = payload + i * CREW_TEMPLATE_RECORD_STRIDE;
            for (size_t s = 0; s < 7; ++s) {
                uint32_t cd_row = 0;
                std::memcpy(&cd_row, row_bytes + 0x18 + s * 8, sizeof(cd_row));
                if (cd_row < NATIVE_PERSONNEL_CREW_DEFINITION_ROWS) continue;
                const auto* cd_prov = FindCrewDefinitionProvenanceByUnionRow(cd_row);
                if (!cd_prov) continue;
                const auto cd_meta_it = m_crew_def_meta_by_pack_ordinal.find(
                    PoolIdentityKey{cd_prov->pack_scope, cd_prov->descriptor_ordinal});
                if (cd_meta_it != m_crew_def_meta_by_pack_ordinal.end() &&
                    cd_meta_it->second.nation_conflict) {
                    ct_conflicts.insert(ct_key);
                }
                if (cd_prov->has_source_nation) {
                    ct_graph_nations[ct_key].insert(cd_prov->source_nation);
                }
            }
        }
    }
    for (const auto& kv : m_squad_meta_by_pack_key) {
        if (kv.second.nation_conflict) sq_conflicts.insert(kv.first);
        if (kv.second.has_source_nation) sq_graph_nations[kv.first].insert(kv.second.source_nation);
    }

    for (const ShadowFormation* sf : m_records) {
        if (!sf) continue;
        const auto fn_it = fmt_nations.find(sf->virtual_slot_index);
        if (fn_it == fmt_nations.end() || fn_it->second.empty()) continue;
        const std::string scope = EffectivePackScope(sf->pack_scope, sf->source_title);
        for (const SubUnitSlot& sub : sf->sub_units) {
            if (sub.type_tag == 4) {
                if (sub.has_source_target_id && sub.source_target_id != 0) {
                    auto& dst = veh_graph_nations[PoolIdentityKey{scope, sub.source_target_id}];
                    dst.insert(fn_it->second.begin(), fn_it->second.end());
                }
                if (sub.has_source_param1 && sub.source_param1 != 0) {
                    auto& dst = ct_graph_nations[PoolIdentityKey{scope, sub.source_param1}];
                    dst.insert(fn_it->second.begin(), fn_it->second.end());
                }
            } else if (sub.type_tag == 5 && sub.has_source_target_id && sub.source_target_id != 0) {
                auto& dst = sq_graph_nations[PoolIdentityKey{scope, sub.source_target_id}];
                dst.insert(fn_it->second.begin(), fn_it->second.end());
            } else if (sub.type_tag == 6 && sub.has_source_target_id && sub.source_target_id != 0) {
                auto& dst = ct_graph_nations[PoolIdentityKey{scope, sub.source_target_id}];
                dst.insert(fn_it->second.begin(), fn_it->second.end());
            }
        }
    }
    for (const auto& kv : m_shadow_pool_entries) {
        const auto pn_it = pool_nations.find(kv.first);
        if (pn_it == pool_nations.end() || pn_it->second.empty()) continue;
        const ShadowPoolEntry& entry = kv.second;
        for (size_t i = 0; i < 8; ++i) {
            if (entry.candidate_source_ids[i] != 0) {
                auto& dst = veh_graph_nations[PoolIdentityKey{entry.key.pack_scope,
                                                              entry.candidate_source_ids[i]}];
                dst.insert(pn_it->second.begin(), pn_it->second.end());
            }
            if (entry.personnel_sources[i].child_type == 5 &&
                entry.personnel_sources[i].source_target_id != 0) {
                auto& dst = sq_graph_nations[PoolIdentityKey{
                    entry.key.pack_scope, entry.personnel_sources[i].source_target_id}];
                dst.insert(pn_it->second.begin(), pn_it->second.end());
            } else if (entry.personnel_sources[i].child_type == 6 &&
                       entry.personnel_sources[i].source_target_id != 0) {
                auto& dst = ct_graph_nations[PoolIdentityKey{
                    entry.key.pack_scope, entry.personnel_sources[i].source_target_id}];
                dst.insert(pn_it->second.begin(), pn_it->second.end());
            }
        }
    }

    for (auto& slot : m_crew_template_provenance_slots) {
        if (!slot.valid) continue;
        const PoolIdentityKey key{slot.provenance.pack_scope, slot.provenance.source_id};
        const auto it = ct_graph_nations.find(key);
        const bool unique = (ct_conflicts.count(key) == 0 &&
                             it != ct_graph_nations.end() && it->second.size() == 1);
        slot.provenance.has_source_nation = unique;
        slot.provenance.source_nation = unique ? *it->second.begin() : 0u;
        if (slot.provenance.wire_token != 0 && slot.provenance.wire_token <= 0xFFFFu) {
            m_crew_template_provenance_by_token[static_cast<uint16_t>(
                slot.provenance.wire_token)] = slot.provenance;
        }
    }
    for (auto& slot : m_squad_provenance_slots) {
        if (!slot.valid) continue;
        const PoolIdentityKey key{slot.provenance.pack_scope, slot.provenance.source_id};
        const uint8_t* sq_row = GetPersonnelSquadRow(slot.provenance.union_row);
        if (sq_row) {
            for (uint32_t team_slot = 0; team_slot < SQUAD_TEAM_SLOT_COUNT; ++team_slot) {
                uint32_t team_union_row = 0;
                std::memcpy(&team_union_row, sq_row + SQUAD_TEAM_SLOT_OFFSET +
                                                 team_slot * sizeof(uint32_t),
                            sizeof(team_union_row));
                if (team_union_row < NATIVE_CREW_TEMPLATE_ROW_COUNT) continue;
                const auto* ct_prov = FindCrewTemplateProvenanceByUnionRow(team_union_row);
                if (!ct_prov) continue;
                const PoolIdentityKey ct_key{ct_prov->pack_scope, ct_prov->source_id};
                if (ct_conflicts.count(ct_key) != 0) sq_conflicts.insert(key);
                const auto ctn = ct_graph_nations.find(ct_key);
                if (ctn != ct_graph_nations.end()) {
                    sq_graph_nations[key].insert(ctn->second.begin(), ctn->second.end());
                }
            }
        }
        const auto it = sq_graph_nations.find(key);
        const bool unique = (sq_conflicts.count(key) == 0 &&
                             it != sq_graph_nations.end() && it->second.size() == 1);
        slot.provenance.has_source_nation = unique;
        slot.provenance.source_nation = unique ? *it->second.begin() : 0u;
        if (slot.provenance.wire_token != 0 && slot.provenance.wire_token <= 0xFFFFu) {
            m_squad_provenance_by_token[static_cast<uint16_t>(slot.provenance.wire_token)] =
                slot.provenance;
        }
    }
    for (auto& slot : m_vehicle_provenance_slots) {
        if (!slot.valid) continue;
        const PoolIdentityKey key{slot.provenance.pack_scope, slot.provenance.source_id};
        const auto it = veh_graph_nations.find(key);
        const bool unique = (veh_conflicts.count(key) == 0 &&
                             it != veh_graph_nations.end() && it->second.size() == 1);
        slot.provenance.has_source_nation = unique;
        slot.provenance.source_nation = unique ? *it->second.begin() : 0u;
        if (slot.provenance.wire_token != 0) {
            m_vehicle_provenance_by_token[slot.provenance.wire_token] = slot.provenance;
        }
    }

    // Support payload (type_tag 9) and AirSupport aircraft (type_tag 10) provenance.
    // Both union maps are keyed by (source_title, source id), the union identity.
    // Their nation profiles are keyed by (pack_scope, source_title, nation), so
    // the provenance scope must come from the private row that declared the
    // source identity, never from the shared title: one title can be installed
    // from more than one pack scope, and the title is not a scope. The private
    // row vector is the same one the union assembler sorted, so the lookup only
    // recovers the declaring row's scope and does not alter the union identity,
    // row order or the source bytes.
    const size_t sup_priv_count =
        m_support_payload_union_row_count > NATIVE_SUPPORT_PAYLOAD_ROWS
            ? static_cast<size_t>(m_support_payload_union_row_count - NATIVE_SUPPORT_PAYLOAD_ROWS)
            : 0u;
    m_support_payload_provenance_slots.assign(sup_priv_count, ProvenanceSlot{});
    std::unordered_map<uint32_t, std::unordered_set<uint32_t>> support_payload_nations;
    for (const auto& src : m_support_payload_source_rows) {
        uint32_t union_row = 0;
        if (!ResolvePersonnelSupportPayloadUnionRow(src.source_title,
                                                    src.source_payload_id, union_row)) {
            AIO_LOG_ERROR("[ShadowTable] Support payload provenance %s:%u has no prepared "
                          "union row", src.source_title.c_str(), src.source_payload_id);
            continue;
        }
        if (union_row < NATIVE_SUPPORT_PAYLOAD_ROWS) {
            AIO_LOG_ERROR("[ShadowTable] Support payload provenance %s:%u resolved to native "
                          "union row %u", src.source_title.c_str(), src.source_payload_id,
                          union_row);
            continue;
        }
        const size_t idx = static_cast<size_t>(union_row - NATIVE_SUPPORT_PAYLOAD_ROWS);
        if (idx >= m_support_payload_provenance_slots.size()) {
            AIO_LOG_ERROR("[ShadowTable] Support payload provenance %s:%u resolved to union "
                          "row %u outside provenance slots", src.source_title.c_str(),
                          src.source_payload_id, union_row);
            continue;
        }
        auto& slot = m_support_payload_provenance_slots[idx];
        slot.valid = true;
        slot.provenance.pack_scope = EffectivePackScope(src.pack_scope, src.source_title);
        slot.provenance.source_title = src.source_title;
        auto pid_it = m_logical_pack_id_by_scope.find(slot.provenance.pack_scope);
        slot.provenance.logical_pack_id =
            (pid_it != m_logical_pack_id_by_scope.end()) ? pid_it->second : src.source_title;
        slot.provenance.source_id = src.source_payload_id;
        slot.provenance.union_row = union_row;
    }

    const size_t air_priv_count =
        m_air_aircraft_union_row_count > NATIVE_AIR_AIRCRAFT_ROWS
            ? static_cast<size_t>(m_air_aircraft_union_row_count - NATIVE_AIR_AIRCRAFT_ROWS)
            : 0u;
    m_air_support_aircraft_provenance_slots.assign(air_priv_count, ProvenanceSlot{});
    std::unordered_map<uint32_t, std::unordered_set<uint32_t>> air_aircraft_nations;
    for (const auto& src : m_air_aircraft_source_rows) {
        uint32_t union_row = 0;
        if (!ResolveAirSupportAircraftUnionRow(src.source_title, src.source_id, union_row)) {
            AIO_LOG_ERROR("[ShadowTable] Air-support aircraft provenance %s:%u has no "
                          "prepared union row", src.source_title.c_str(), src.source_id);
            continue;
        }
        if (union_row < NATIVE_AIR_AIRCRAFT_ROWS) {
            AIO_LOG_ERROR("[ShadowTable] Air-support aircraft provenance %s:%u resolved to "
                          "native union row %u", src.source_title.c_str(), src.source_id,
                          union_row);
            continue;
        }
        const size_t idx = static_cast<size_t>(union_row - NATIVE_AIR_AIRCRAFT_ROWS);
        if (idx >= m_air_support_aircraft_provenance_slots.size()) {
            AIO_LOG_ERROR("[ShadowTable] Air-support aircraft provenance %s:%u resolved to "
                          "union row %u outside provenance slots", src.source_title.c_str(),
                          src.source_id, union_row);
            continue;
        }
        auto& slot = m_air_support_aircraft_provenance_slots[idx];
        slot.valid = true;
        slot.provenance.pack_scope = EffectivePackScope(src.pack_scope, src.source_title);
        slot.provenance.source_title = src.source_title;
        auto pid_it = m_logical_pack_id_by_scope.find(slot.provenance.pack_scope);
        slot.provenance.logical_pack_id =
            (pid_it != m_logical_pack_id_by_scope.end()) ? pid_it->second : src.source_title;
        slot.provenance.source_id = src.source_id;
        slot.provenance.union_row = union_row;
    }

    for (const ShadowFormation* sf : m_records) {
        if (!sf) continue;
        const auto fn_it = fmt_nations.find(sf->virtual_slot_index);
        if (fn_it == fmt_nations.end() || fn_it->second.empty()) continue;
        for (const SubUnitSlot& sub : sf->sub_units) {
            if (sub.type_tag == 9) {
                uint32_t sel_union_row = sub.target_slot;
                if (sub.has_source_target_id && sub.source_target_id != 0) {
                    const auto sit = m_support_selector_union_row_by_source.find(
                        ShadowVehicleKey{sf->source_title, sub.source_target_id});
                    if (sit != m_support_selector_union_row_by_source.end()) {
                        sel_union_row = sit->second;
                    }
                }
                if (sel_union_row >= NATIVE_SUPPORT_SELECTOR_ROWS) {
                    const uint8_t* selectors = GetSupportSelectorUnionPayloadBase();
                    const size_t sidx = static_cast<size_t>(sel_union_row - NATIVE_SUPPORT_SELECTOR_ROWS);
                    if (selectors && sel_union_row < m_support_selector_union_row_count) {
                        uint32_t payload_union_row = 0;
                        std::memcpy(&payload_union_row,
                                    selectors + sidx * SUPPORT_SELECTOR_STRIDE + 0x08u,
                                    sizeof(payload_union_row));
                        if (payload_union_row >= NATIVE_SUPPORT_PAYLOAD_ROWS) {
                            auto& dst = support_payload_nations[payload_union_row];
                            dst.insert(fn_it->second.begin(), fn_it->second.end());
                        }
                    }
                }
            } else if (sub.type_tag == 10) {
                uint32_t air_union_row = sub.target_slot;
                if (sub.has_source_target_id && sub.source_target_id != 0) {
                    const auto ait = m_air_aircraft_union_row_by_source.find(
                        ShadowVehicleKey{sf->source_title, sub.source_target_id});
                    if (ait != m_air_aircraft_union_row_by_source.end()) {
                        air_union_row = ait->second;
                    }
                }
                if (air_union_row >= NATIVE_AIR_AIRCRAFT_ROWS) {
                    auto& dst = air_aircraft_nations[air_union_row];
                    dst.insert(fn_it->second.begin(), fn_it->second.end());
                }
            }
        }
    }

    for (auto& slot : m_support_payload_provenance_slots) {
        if (!slot.valid) continue;
        const auto it = support_payload_nations.find(slot.provenance.union_row);
        const bool unique = (it != support_payload_nations.end() && it->second.size() == 1);
        slot.provenance.has_source_nation = unique;
        slot.provenance.source_nation = unique ? *it->second.begin() : 0u;
    }
    for (auto& slot : m_air_support_aircraft_provenance_slots) {
        if (!slot.valid) continue;
        const auto it = air_aircraft_nations.find(slot.provenance.union_row);
        const bool unique = (it != air_aircraft_nations.end() && it->second.size() == 1);
        slot.provenance.has_source_nation = unique;
        slot.provenance.source_nation = unique ? *it->second.begin() : 0u;
    }
    BindAssetProfileIds();
}

void ShadowTable::BindAssetProfileIds() {
    const auto& reg = SourceAssetRegistry::Instance();
    auto bind_one = [&](SourceProvenance& p) {
        if (p.has_source_nation) {
            p.asset_profile_id = reg.ResolveProfileId(p.pack_scope, p.source_title, p.source_nation);
        } else {
            p.asset_profile_id = 0u;
        }
    };
    for (auto& kv : m_formation_provenance_by_slot) bind_one(kv.second);
    for (auto& kv : m_formation_provenance_by_token) bind_one(kv.second);
    for (auto& slot : m_vehicle_provenance_slots) {
        if (slot.valid) bind_one(slot.provenance);
    }
    for (auto& kv : m_vehicle_provenance_by_token) bind_one(kv.second);
    for (auto& slot : m_pool_provenance_slots) {
        if (slot.valid) bind_one(slot.provenance);
    }
    for (auto& kv : m_pool_provenance_by_token) bind_one(kv.second);
    for (auto& slot : m_crew_template_provenance_slots) {
        if (slot.valid) bind_one(slot.provenance);
    }
    for (auto& kv : m_crew_template_provenance_by_token) bind_one(kv.second);
    for (auto& slot : m_squad_provenance_slots) {
        if (slot.valid) bind_one(slot.provenance);
    }
    for (auto& kv : m_squad_provenance_by_token) bind_one(kv.second);
    for (auto& slot : m_crew_def_provenance_slots) {
        if (slot.valid) bind_one(slot.provenance);
    }
    for (auto& kv : m_crew_def_provenance_by_token) bind_one(kv.second);
    for (auto& slot : m_appearance_provenance_slots) {
        if (slot.valid) bind_one(slot.provenance);
    }
    for (auto& kv : m_appearance_provenance_by_key) bind_one(kv.second);
    for (auto& slot : m_support_payload_provenance_slots) {
        if (slot.valid) bind_one(slot.provenance);
    }
    for (auto& slot : m_air_support_aircraft_provenance_slots) {
        if (slot.valid) bind_one(slot.provenance);
    }
}

bool ShadowTable::ResolveAndValidateAssetProfiles(std::string* out_error) {
    BindAssetProfileIds();
    auto check_one = [&](const char* table_name, const SourceProvenance& p) -> bool {
        if (!p.has_source_nation || p.asset_profile_id != 0u) return true;
        const std::string msg =
            "Missing committed source asset profile for table=" + std::string(table_name) +
            " pack_scope='" + p.pack_scope + "' source_title='" + p.source_title +
            "' source_nation=" + std::to_string(p.source_nation) +
            " source_id=" + std::to_string(p.source_id);
        if (out_error) *out_error = msg;
        AIO_LOG_ERROR("[ShadowTable] %s", msg.c_str());
        return false;
    };
    for (const auto& kv : m_formation_provenance_by_slot) {
        if (!check_one("Formation", kv.second)) return false;
    }
    for (const auto& slot : m_vehicle_provenance_slots) {
        if (slot.valid && !check_one("Vehicle", slot.provenance)) return false;
    }
    for (const auto& slot : m_pool_provenance_slots) {
        if (slot.valid && !check_one("Pool", slot.provenance)) return false;
    }
    for (const auto& slot : m_crew_template_provenance_slots) {
        if (slot.valid && !check_one("CrewTemplate", slot.provenance)) return false;
    }
    for (const auto& slot : m_squad_provenance_slots) {
        if (slot.valid && !check_one("Squad", slot.provenance)) return false;
    }
    for (const auto& slot : m_crew_def_provenance_slots) {
        if (slot.valid && !check_one("CrewDefinition", slot.provenance)) return false;
    }
    for (const auto& slot : m_appearance_provenance_slots) {
        if (slot.valid && !check_one("Appearance", slot.provenance)) return false;
    }
    for (const auto& slot : m_support_payload_provenance_slots) {
        if (slot.valid && !check_one("SupportPayload", slot.provenance)) return false;
    }
    for (const auto& slot : m_air_support_aircraft_provenance_slots) {
        if (slot.valid && !check_one("AirSupportAircraft", slot.provenance)) return false;
    }
    return true;
}

} // namespace aio
