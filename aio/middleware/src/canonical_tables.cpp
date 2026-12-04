#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include "canonical_tables.h"
#include "shadow_table.h"
#include "grenade_table_union.h"
#include "grenade_class5_pool_union.h"
#include "station_mortar_union.h"
#include "foliage_table_union.h"
#include "facade_style_table_union.h"
#include "roof_style_table_union.h"
#include "primary_private_route.h"
#include "log.h"

#include <algorithm>
#include <cstring>
#include <limits>
#include <string>
#include <vector>

namespace aio {
namespace {

struct InternalSpec {
    TableSpecInfo pub;
    uint32_t tail_bytes = 0;
};

constexpr uint32_t kRw = kTableFlagWritable;
constexpr uint32_t kNative = kTableFlagNativeInstall | kTableFlagWritable;

// slack_rows is the installer's own sentinel, not a content row.
// tail_bytes is extra committed bytes after the row grid (primary producer tail).
constexpr InternalSpec kSpecs[] = {
    {{TableId::kFormation, FORMATION_RECORD_STRIDE, 0, 0, 0, 16, kRw}, 0},
    {{TableId::kWeapon, WEAPON_RECORD_STRIDE, 0, 0, 0, 16, kRw}, 0},
    {{TableId::kPurchase, 80, 0, 0, 0, 16, kRw}, 0},
    {{TableId::kPurchaseCategory, 48, 0, 0, 0, 16, kRw}, 0},
    {{TableId::kAvailability, 0x0C, 0, 0, 0, 16, kRw}, 0},
    {{TableId::kStringPool, 1, 0, 0, 0, 16, kRw}, 0},
    {{TableId::kResourceRef, 64, 0, 0, 0, 16, kRw}, 0},
    {{TableId::kWeatherClimate, 8, 0, 0, 0, 16, kRw}, 0},
    {{TableId::kWave1Terrain, 96, 0, 0, 0, 16, kRw}, 0},
    {{TableId::kSourceAssetProfile, 64, 0, 0, 0, 16, kRw}, 0},

    {{TableId::kVehicle, VEHICLE_RECORD_STRIDE, NATIVE_VEHICLE_ROW_COUNT,
      NATIVE_VEHICLE_ROW_COUNT, 8, 16, kNative}, 0},
    {{TableId::kVehicleFx, VEHICLE_FX_RECORD_STRIDE, VEHICLE_FX_HOST_ROWS,
      VEHICLE_FX_HOST_ROWS, 0, 16, kNative}, 0},
    {{TableId::kAmmo, AMMO_RECORD_STRIDE, NATIVE_MAX_AMMO_ID + 1, SHADOW_AMMO_BASE,
      0, 16, kNative}, 0},
    {{TableId::kAmmoDescriptor, AMMO_DESCRIPTOR_ROW_STRIDE, NATIVE_AMMO_DESCRIPTOR_ROW_COUNT,
      NATIVE_AMMO_DESCRIPTOR_ROW_COUNT, 0, 16, kNative}, 0},
    {{TableId::kAmmoModelView, AMMO_MODEL_VIEW_ROW_STRIDE, NATIVE_AMMO_MODEL_VIEW_ROW_COUNT,
      NATIVE_AMMO_MODEL_VIEW_ROW_COUNT, 0, 16, kNative}, 4},
    {{TableId::kAmmoCounter, AMMO_COUNTER_ROW_STRIDE, NATIVE_AMMO_COUNTER_ROW_COUNT,
      NATIVE_AMMO_COUNTER_ROW_COUNT, 0, 16, kNative}, 0},
    {{TableId::kCrewTemplate, CREW_TEMPLATE_RECORD_STRIDE, NATIVE_CREW_TEMPLATE_ROW_COUNT,
      NATIVE_CREW_TEMPLATE_ROW_COUNT, 0, 16, kNative}, 0},
    {{TableId::kPool, POOL_RECORD_STRIDE, NATIVE_POOL_ROW_COUNT, NATIVE_POOL_ROW_COUNT,
      1, 16, kNative}, 0},
    {{TableId::kPrimaryWeapon, PRIMARY_RECORD_STRIDE, READER_OBSERVED_NATIVE_PRIMARY_ROWS,
      READER_OBSERVED_NATIVE_PRIMARY_ROWS, 0, 16, kNative}, 0x24},
    {{TableId::kPersonnelBodyName, BODY_NAME_ROW_STRIDE, READER_OBSERVED_NATIVE_BODY_NAME_ROWS,
      READER_OBSERVED_NATIVE_BODY_NAME_ROWS, 0, 16, kNative}, 0},
    {{TableId::kPersonnelStaticDescriptor, STATIC_DESCRIPTOR_ROW_STRIDE,
      READER_OBSERVED_NATIVE_STATIC_DESCRIPTOR_ROWS,
      READER_OBSERVED_NATIVE_STATIC_DESCRIPTOR_ROWS, 0, 16, kNative}, 0},
    {{TableId::kPersonnelNameView, 0x30,
      NATIVE_PERSONNEL_NAME_VIEW_ROWS, NATIVE_PERSONNEL_NAME_VIEW_ROWS, 0, 16, kNative}, 4},
    {{TableId::kPersonnelSquad, SQUAD_RECORD_STRIDE, NATIVE_SQUAD_ROWS, NATIVE_SQUAD_ROWS,
      1, 16, kNative}, 0},
    {{TableId::kPersonnelSupportSelector, SUPPORT_SELECTOR_STRIDE, NATIVE_SUPPORT_SELECTOR_ROWS,
      NATIVE_SUPPORT_SELECTOR_ROWS, 1, 16, kNative}, 0},
    {{TableId::kPersonnelSupportPayload, SUPPORT_PAYLOAD_STRIDE, NATIVE_SUPPORT_PAYLOAD_ROWS,
      NATIVE_SUPPORT_PAYLOAD_ROWS, 1, 16, kNative}, 0},
    {{TableId::kPersonnelD38, 0x38, 402, 402, 1, 16, kNative}, 0},
    {{TableId::kPersonnelD40, PERSONNEL_D40_STRIDE, NATIVE_PERSONNEL_D40_ROWS,
      NATIVE_PERSONNEL_D40_ROWS, 1, 16, kNative}, 0},
    {{TableId::kPersonnelSmallarm, PERSONNEL_SMALLARM_STRIDE, NATIVE_PERSONNEL_SMALLARM_ROWS,
      NATIVE_PERSONNEL_SMALLARM_ROWS, 1, 16, kNative}, 0},
    {{TableId::kPersonnelCrewDefinition, PERSONNEL_CREW_DEFINITION_STRIDE,
      NATIVE_PERSONNEL_CREW_DEFINITION_ROWS, NATIVE_PERSONNEL_CREW_DEFINITION_ROWS, 0, 16, kNative}, 0},
    {{TableId::kPersonnelProfile, PERSONNEL_PROFILE_STRIDE, NATIVE_PERSONNEL_PROFILE_ROWS,
      NATIVE_PERSONNEL_PROFILE_ROWS, 0, 16, kNative}, 0},
    {{TableId::kPersonnelAppearance, PERSONNEL_APPEARANCE_STRIDE, NATIVE_PERSONNEL_APPEARANCE_ROWS,
      NATIVE_PERSONNEL_APPEARANCE_ROWS, 0, 16, kNative}, 0},
    {{TableId::kStationDescriptor, STATION_DESCRIPTOR_ROW_STRIDE, NATIVE_STATION_DESCRIPTOR_ROWS,
      NATIVE_STATION_DESCRIPTOR_ROWS, 0, 16, kNative}, 0},
    {{TableId::kStationMortar, MORTAR_PROFILE_STRIDE, MORTAR_PROFILE_NATIVE_ROWS,
      MORTAR_PROFILE_NATIVE_ROWS, 1, 16, kNative}, 0},
    {{TableId::kGrenadeRow, GRENADE_ROW_STRIDE, 15, 15, 1, 16, kNative}, 0},
    {{TableId::kGrenadeName, GRENADE_NAME_STRIDE, 8, 8, 0, 16, kNative}, 0},
    {{TableId::kGrenadeClass, 0x0C, 5, 5, 0, 16, kNative}, 0},
    {{TableId::kGrenadeClass5Pool, GRENADE_CLASS5_POOL_STRIDE, GRENADE_CLASS5_POOL_NATIVE_ROWS,
      GRENADE_CLASS5_POOL_NATIVE_ROWS, 0, 16, kNative}, 0},
    {{TableId::kAirSupportAircraft, AIR_AIRCRAFT_STRIDE, NATIVE_AIR_AIRCRAFT_ROWS,
      NATIVE_AIR_AIRCRAFT_ROWS, 1, 16, kNative}, 0},
    {{TableId::kAirSupportWindow, AIR_WINDOW_STRIDE, NATIVE_AIR_WINDOW_ROWS,
      NATIVE_AIR_WINDOW_ROWS, 1, 16, kNative}, 0},
    {{TableId::kAirSupportWeapon, AIR_WEAPON_STRIDE, NATIVE_AIR_WEAPON_ROWS,
      NATIVE_AIR_WEAPON_ROWS, 1, 16, kNative}, 0},
    {{TableId::kFoliageSpecies, FoliageTableUnion::kSpeciesStride, FoliageTableUnion::kNativeSpeciesCount,
      FoliageTableUnion::kNativeSpeciesCount, 1, 16, kNative | kTableFlagFixedHostIds}, 0},
    {{TableId::kFoliagePlacement, FoliageTableUnion::kPlacementStride,
      FoliageTableUnion::kNativePlacementCount, FoliageTableUnion::kNativePlacementCount,
      1, 16, kNative | kTableFlagFixedHostIds}, 0},
    {{TableId::kFacadeStyle, FacadeStyleTableUnion::kRowStride, FacadeStyleTableUnion::kNativeCount,
      FacadeStyleTableUnion::kNativeCount, 1, 16, kNative | kTableFlagFixedHostIds}, 0},
    {{TableId::kRoofStyle, RoofStyleTableUnion::kRowStride, RoofStyleTableUnion::kNativeCount,
      RoofStyleTableUnion::kNativeCount, 1, 16, kNative | kTableFlagFixedHostIds}, 0},
};

static_assert(SHADOW_AMMO_BASE == 596, "ammo private rows start at 596");
static_assert(NATIVE_PERSONNEL_SMALLARM_ROWS == 31, "SoldierView arm A floor");
static_assert(MORTAR_PROFILE_NATIVE_ROWS == 11, "SoldierView arm B floor");

const InternalSpec* FindSpec(TableId id) {
    for (const InternalSpec& spec : kSpecs) {
        if (spec.pub.id == id) return &spec;
    }
    return nullptr;
}

const InternalSpec* FindSpecByRaw(uint32_t raw) {
    if (raw == 0 || raw >= kTableIdLimit) return nullptr;
    return FindSpec(static_cast<TableId>(raw));
}

bool AddU64(uint64_t a, uint64_t b, uint64_t* out) {
    if (a > (std::numeric_limits<uint64_t>::max)() - b) return false;
    *out = a + b;
    return true;
}

bool AlignUpSize(size_t value, size_t align, size_t* out) {
    if (align == 0 || value > (std::numeric_limits<size_t>::max)() - (align - 1)) return false;
    *out = (value + align - 1) & ~(align - 1);
    return true;
}

struct PackRec {
    uint32_t ordinal = 0;
    std::string scope;
    std::string title;
    std::string logical_id;
};

struct IdentRec {
    uint32_t table_id = 0;
    uint32_t pack_ordinal = 0;
    uint32_t source_key = 0;
    uint32_t persistent_token = 0;
    uint32_t source_index = 0;
    uint32_t aux = 0;
    uint32_t final_row = 0;
    uint32_t title_ord = 0;
};

struct DerivedRec {
    DerivedTablePlanInput input;
    uint32_t final_row = 0;
    uint32_t title_ord = 0;
};

struct PartRec {
    TableId id = TableId::kNone;
    uint8_t* base = nullptr;
    uint32_t rows = 0;
    uint32_t stride = 0;
    uint32_t prefix_rows = 0;
    uint32_t native_rows = 0;
    uint32_t private_rows = 0;
    size_t slack_rows = 0;
    size_t content_bytes = 0;
    size_t committed = 0;
    bool prefix_initialized = false;
};

struct HostRec {
    uint32_t id = 0;
    uint8_t* base = nullptr;
    size_t committed = 0;
};

struct ArenaState {
    uint32_t generation = 0;
    bool planned = false;
    bool materialized = false;
    bool committed = false;
    bool retain_failure = false;
    uintptr_t host_base = 0;
    void* reservation = nullptr;
    size_t reservation_bytes = 0;
    std::vector<PackRec> packs;
    std::vector<IdentRec> idents;
    std::vector<PlannedTable> planned_tables;
    std::vector<DerivedRec> derived;
    std::vector<PartRec> parts;
    std::vector<HostRec> hosts;
};

ArenaState& State() {
    static ArenaState* state = new ArenaState();
    return *state;
}

const PackRec* FindPack(const ArenaState& state, uint32_t ordinal) {
    for (const PackRec& pack : state.packs) {
        if (pack.ordinal == ordinal) return &pack;
    }
    return nullptr;
}

const PlannedTable* FindPlanned(const ArenaState& state, TableId id) {
    for (const PlannedTable& table : state.planned_tables) {
        if (table.table_id == static_cast<uint32_t>(id)) return &table;
    }
    return nullptr;
}

PartRec* FindPart(ArenaState& state, TableId id) {
    for (PartRec& part : state.parts) {
        if (part.id == id) return &part;
    }
    return nullptr;
}

const PartRec* FindPart(const ArenaState& state, TableId id) {
    for (const PartRec& part : state.parts) {
        if (part.id == id) return &part;
    }
    return nullptr;
}

void FreeReservation(ArenaState& state) {
    if (state.reservation != nullptr) {
        VirtualFree(state.reservation, 0, MEM_RELEASE);
        state.reservation = nullptr;
    }
    state.reservation_bytes = 0;
    state.parts.clear();
    state.hosts.clear();
    state.materialized = false;
    state.committed = false;
    state.host_base = 0;
}
void DropPlan(ArenaState& state) {
    FreeReservation(state);
    state.planned = false;
    state.packs.clear();
    state.idents.clear();
    state.derived.clear();
    state.planned_tables.clear();
    state.retain_failure = false;
}

void BumpGeneration(ArenaState& state) {
    state.generation = state.generation == 0xFFFFFFFFu ? 1u : state.generation + 1u;
}

bool IdentityRequired(const InternalSpec& spec) {
    if (spec.pub.id == TableId::kStringPool) return false;
    if ((spec.pub.flags & kTableFlagFixedHostIds) != 0) return false;
    if ((spec.pub.flags & kTableFlagNativeInstall) != 0) return true;
    return spec.pub.id == TableId::kFormation || spec.pub.id == TableId::kWeapon;
}

}  // namespace

const TableSpecInfo* TableSpec(TableId id) {
    const InternalSpec* spec = FindSpec(id);
    return spec != nullptr ? &spec->pub : nullptr;
}

const TableSpecInfo* TableSpecById(uint32_t section_id) {
    const InternalSpec* spec = FindSpecByRaw(section_id);
    return spec != nullptr ? &spec->pub : nullptr;
}

CanonicalTables& CanonicalTables::Instance() {
    static CanonicalTables* instance = new CanonicalTables();
    return *instance;
}

bool CanonicalTables::Plan(const PackIdentityInput* packs, uint32_t pack_count,
                           const TableLoadInput* inputs, uint32_t input_count,
                           const RowIdentityInput* identities, uint32_t identity_count,
                           const DerivedTablePlanInput* derived, uint32_t derived_count,
                           LoadPlan* out) {
    if (out == nullptr) return false;
    *out = {};
    ArenaState& state = State();
    if (state.planned || state.retain_failure) {
        AIO_LOG_ERROR("[CanonicalTables] Plan refused: planned=%d retain_failure=%d",
                      state.planned ? 1 : 0, state.retain_failure ? 1 : 0);
        return false;
    }
    if ((pack_count != 0 && packs == nullptr) ||
        (input_count != 0 && inputs == nullptr) ||
        (identity_count != 0 && identities == nullptr) ||
        (derived_count != 0 && derived == nullptr)) {
        AIO_LOG_ERROR("[CanonicalTables] Plan refused: null input pointer");
        return false;
    }

    std::vector<PackRec> pack_recs;
    pack_recs.reserve(pack_count);
    for (uint32_t i = 0; i < pack_count; ++i) {
        for (const PackRec& prior : pack_recs) {
            if (prior.ordinal == packs[i].pack_ordinal) {
                AIO_LOG_ERROR("[CanonicalTables] Plan refused: duplicate pack_ordinal %u",
                              packs[i].pack_ordinal);
                return false;
            }
        }
        PackRec rec;
        rec.ordinal = packs[i].pack_ordinal;
        if (packs[i].pack_scope != nullptr) rec.scope = packs[i].pack_scope;
        if (packs[i].source_title != nullptr) rec.title = packs[i].source_title;
        if (packs[i].logical_pack_id != nullptr) rec.logical_id = packs[i].logical_pack_id;
        pack_recs.push_back(std::move(rec));
    }

    struct Agg {
        const InternalSpec* spec = nullptr;
        uint32_t private_rows = 0;
        uint32_t stride = 0;
        uint64_t bytes = 0;
        bool seen = false;
    };
    Agg agg[kTableIdLimit]{};
    struct AppearanceSpan {
        uint32_t pack_ordinal;
        uint32_t rows;
        uint32_t base = 0;
        std::string scope;
    };
    std::vector<AppearanceSpan> appearance_spans;
    uint32_t appearance_records = 0;

    for (uint32_t i = 0; i < input_count; ++i) {
        const TableLoadInput& in = inputs[i];
        const InternalSpec* spec = FindSpecByRaw(in.table_id);
        if (spec == nullptr) {
            if (in.required != 0) {
                AIO_LOG_ERROR("[CanonicalTables] Plan refused: unknown required table_id %u",
                              in.table_id);
                return false;
            }
            continue;
        }
        if (in.layout_version != 0 && in.layout_version != kCanonicalLayoutVersion) {
            AIO_LOG_ERROR("[CanonicalTables] Plan refused: table %u incompatible layout_version %u",
                          in.table_id, in.layout_version);
            return false;
        }
        if (pack_count != 0) {
            bool known = false;
            for (const PackRec& pack : pack_recs) {
                if (pack.ordinal == in.pack_ordinal) known = true;
            }
            if (!known) {
                AIO_LOG_ERROR("[CanonicalTables] Plan refused: table %u unknown pack_ordinal %u",
                              in.table_id, in.pack_ordinal);
                return false;
            }
        }
        Agg& slot = agg[in.table_id];
        slot.spec = spec;
        slot.seen = true;
        const uint32_t stride = spec->pub.stride != 0 ? spec->pub.stride : in.record_stride;
        if (stride == 0 || (spec->pub.stride != 0 && in.record_stride != spec->pub.stride)) {
            AIO_LOG_ERROR("[CanonicalTables] Plan refused: table %u stride %u != spec stride %u",
                          in.table_id, in.record_stride, spec->pub.stride);
            return false;
        }
        if (slot.stride == 0) slot.stride = stride;
        else if (slot.stride != stride) {
            AIO_LOG_ERROR("[CanonicalTables] Plan refused: table %u inconsistent stride %u vs %u",
                          in.table_id, slot.stride, stride);
            return false;
        }
        uint32_t contributed_rows = in.record_count;
        if (in.table_id == static_cast<uint32_t>(TableId::kPersonnelAppearance)) {
            if (in.private_span < in.record_count ||
                in.private_span > 0x8000u - PRIVATE_PERSONNEL_PROFILE_RESULT_BASE) {
                AIO_LOG_ERROR("[CanonicalTables] Plan refused: table %u invalid private_span %u (count %u)",
                              in.table_id, in.private_span, in.record_count);
                return false;
            }
            const PackRec* owner = nullptr;
            for (const auto& pack : pack_recs) {
                if (pack.ordinal == in.pack_ordinal) owner = &pack;
            }
            if (!owner) {
                AIO_LOG_ERROR("[CanonicalTables] Plan refused: table %u missing owner pack %u",
                              in.table_id, in.pack_ordinal);
                return false;
            }
            for (const auto& prior : appearance_spans) {
                if (prior.pack_ordinal == in.pack_ordinal || prior.scope == owner->scope) {
                    AIO_LOG_ERROR("[CanonicalTables] Plan refused: table %u duplicate appearance span (pack %u)",
                                  in.table_id, in.pack_ordinal);
                    return false;
                }
            }
            appearance_spans.push_back({in.pack_ordinal, in.private_span, 0, owner->scope});
            if (in.record_count > UINT32_MAX - appearance_records) {
                AIO_LOG_ERROR("[CanonicalTables] Plan refused: table %u appearance record overflow",
                              in.table_id);
                return false;
            }
            appearance_records += in.record_count;
            contributed_rows = in.private_span;
        } else if (in.private_span != 0) {
            AIO_LOG_ERROR("[CanonicalTables] Plan refused: table %u unexpected private_span %u",
                          in.table_id, in.private_span);
            return false;
        }
        if ((spec->pub.flags & kTableFlagFixedHostIds) != 0) {
            if (slot.private_rows && in.record_count && slot.private_rows != in.record_count) {
                AIO_LOG_ERROR("[CanonicalTables] Plan refused: fixed-host table %u count %u != %u",
                              in.table_id, in.record_count, slot.private_rows);
                return false;
            }
            if (in.record_count) slot.private_rows = in.record_count;
        } else {
            if (contributed_rows > 0xFFFFFFFFu - slot.private_rows) {
                AIO_LOG_ERROR("[CanonicalTables] Plan refused: table %u private_rows overflow",
                              in.table_id);
                return false;
            }
            slot.private_rows += contributed_rows;
        }
        uint64_t row_bytes = 0;
        if (!AddU64(static_cast<uint64_t>(in.record_count) * stride, 0, &row_bytes) ||
            (in.byte_size != 0 && in.byte_size != row_bytes) ||
            !AddU64(slot.bytes, row_bytes, &slot.bytes)) {
            AIO_LOG_ERROR("[CanonicalTables] Plan refused: table %u byte_size %llu != expected %llu",
                          in.table_id, static_cast<unsigned long long>(in.byte_size),
                          static_cast<unsigned long long>(row_bytes));
            return false;
        }
    }
    std::sort(appearance_spans.begin(), appearance_spans.end(),
              [](const AppearanceSpan& a, const AppearanceSpan& b) { return a.scope < b.scope; });
    uint32_t appearance_rows = 0;
    for (auto& span : appearance_spans) {
        if (span.rows > 0x8000u - PRIVATE_PERSONNEL_PROFILE_RESULT_BASE - appearance_rows) {
            AIO_LOG_ERROR("[CanonicalTables] Plan refused: table %u total appearance rows exceed limit",
                          static_cast<uint32_t>(TableId::kPersonnelAppearance));
            return false;
        }
        span.base = appearance_rows;
        appearance_rows += span.rows;
    }
    const uint32_t ammo_records = agg[static_cast<uint32_t>(TableId::kAmmo)].private_rows;
    uint32_t ammo_span = 0;


    std::vector<IdentRec> idents;
    idents.reserve(identity_count);
    for (uint32_t i = 0; i < identity_count; ++i) {
        const RowIdentityInput& in = identities[i];
        if (FindSpecByRaw(in.table_id) == nullptr) {
            AIO_LOG_ERROR("[CanonicalTables] Plan refused: identity references unknown table %u",
                          in.table_id);
            return false;
        }
        if (in.table_id == static_cast<uint32_t>(TableId::kAmmo)) {
            if (in.source_key < SHADOW_AMMO_BASE || in.source_key >= SHADOW_AMMO_END_ID) {
                AIO_LOG_ERROR("[CanonicalTables] Plan refused: table %u ammo key %u out of range [%u, %u)",
                              in.table_id, in.source_key, SHADOW_AMMO_BASE, SHADOW_AMMO_END_ID);
                return false;
            }
            ammo_span = (std::max)(ammo_span, in.source_key - SHADOW_AMMO_BASE + 1);
        } else if (in.table_id == static_cast<uint32_t>(TableId::kPersonnelAppearance)) {
            const AppearanceSpan* owner = nullptr;
            for (const auto& span : appearance_spans) {
                if (span.pack_ordinal == in.pack_ordinal) owner = &span;
            }
            if (!owner || in.source_index >= owner->rows) {
                AIO_LOG_ERROR("[CanonicalTables] Plan refused: table %u source_index %u out of span (pack %u)",
                              in.table_id, in.source_index, in.pack_ordinal);
                return false;
            }
            for (const auto& prior : idents) {
                if (prior.table_id == in.table_id && prior.pack_ordinal == in.pack_ordinal &&
                    prior.source_index == in.source_index) {
                    AIO_LOG_ERROR("[CanonicalTables] Plan refused: table %u duplicate source_index %u (pack %u)",
                                  in.table_id, in.source_index, in.pack_ordinal);
                    return false;
                }
            }
        }
        uint32_t title_ord = 0;
        bool known = false;
        for (uint32_t p = 0; p < pack_recs.size(); ++p) {
            if (pack_recs[p].ordinal == in.pack_ordinal) {
                title_ord = p;
                known = true;
                break;
            }
        }
        if (!known && pack_count != 0) {
            AIO_LOG_ERROR("[CanonicalTables] Plan refused: identity table %u unknown pack_ordinal %u",
                          in.table_id, in.pack_ordinal);
            return false;
        }
        for (const IdentRec& prior : idents) {
            if (prior.table_id == in.table_id && prior.source_key == in.source_key &&
                (prior.pack_ordinal == in.pack_ordinal ||
                 in.table_id == static_cast<uint32_t>(TableId::kAmmo))) {
                AIO_LOG_ERROR("[CanonicalTables] Plan refused: table %u duplicate source_key %u (pack %u)",
                              in.table_id, in.source_key, in.pack_ordinal);
                return false;
            }
        }
        IdentRec rec;
        rec.table_id = in.table_id;
        rec.pack_ordinal = in.pack_ordinal;
        rec.source_key = in.source_key;
        rec.persistent_token = in.persistent_token;
        rec.source_index = in.source_index;
        rec.aux = in.aux;
        rec.title_ord = title_ord;
        idents.push_back(rec);
    }
    // Ammo keys are already allocated host IDs, including any deliberate holes.
    agg[static_cast<uint32_t>(TableId::kAmmo)].private_rows = ammo_span;
    std::vector<DerivedRec> derived_recs;
    derived_recs.reserve(derived_count);
    for (uint32_t i = 0; i < derived_count; ++i) {
        const DerivedTablePlanInput& in = derived[i];
        const uint32_t kind = in.derived_kind;
        if (kind < static_cast<uint32_t>(DerivedRowKind::kHostOnly) ||
            kind > static_cast<uint32_t>(DerivedRowKind::kGrenadeClass)) {
            AIO_LOG_ERROR("[CanonicalTables] Plan refused: derived table %u invalid kind %u",
                          in.table_id, kind);
            return false;
        }
        uint32_t title_ord = 0;
        bool known = false;
        for (uint32_t p = 0; p < pack_recs.size(); ++p) {
            if (pack_recs[p].ordinal == in.pack_ordinal) { title_ord = p; known = true; break; }
        }
        if (!known) {
            AIO_LOG_ERROR("[CanonicalTables] Plan refused: derived table %u unknown pack_ordinal %u",
                          in.table_id, in.pack_ordinal);
            return false;
        }
        if (in.parent_table_id != 0) {
            bool parent_found = false;
            for (const IdentRec& parent : idents) {
                if (parent.table_id == in.parent_table_id && parent.pack_ordinal == in.pack_ordinal &&
                    parent.source_key == in.parent_source_key) { parent_found = true; break; }
            }
            if (!parent_found) {
                AIO_LOG_ERROR("[CanonicalTables] Plan refused: derived table %u missing parent (%u:%u, pack %u)",
                              in.table_id, in.parent_table_id, in.parent_source_key, in.pack_ordinal);
                return false;
            }
        } else if (in.parent_source_key != 0) {
            AIO_LOG_ERROR("[CanonicalTables] Plan refused: derived table %u parent_source_key %u without parent_table_id",
                          in.table_id, in.parent_source_key);
            return false;
        }
        if (in.table_id == 0) {
            if (in.record_count != 0 || in.record_stride != 0 || in.parent_table_id == 0) {
                AIO_LOG_ERROR("[CanonicalTables] Plan refused: metadata derived entry invalid (count=%u, stride=%u, parent=%u)",
                              in.record_count, in.record_stride, in.parent_table_id);
                return false;
            }
            continue;
        }
        const InternalSpec* spec = FindSpecByRaw(in.table_id);
        if (in.table_id == static_cast<uint32_t>(TableId::kPersonnelAppearance)) {
            AIO_LOG_ERROR("[CanonicalTables] Plan refused: table %u cannot receive derived rows",
                          in.table_id);
            return false;
        }
        if (spec == nullptr || in.record_count != 1 || in.required == 0 ||
            (in.layout_version != 0 && in.layout_version != kCanonicalLayoutVersion)) {
            AIO_LOG_ERROR("[CanonicalTables] Plan refused: derived table %u invalid spec/count/layout",
                          in.table_id);
            return false;
        }
        const uint32_t stride = spec->pub.stride != 0 ? spec->pub.stride : in.record_stride;
        if (stride == 0 || stride != in.record_stride ||
            (spec->pub.stride != 0 && stride != spec->pub.stride)) {
            AIO_LOG_ERROR("[CanonicalTables] Plan refused: derived table %u stride %u != spec %u",
                          in.table_id, in.record_stride, spec->pub.stride);
            return false;
        }
        Agg& slot = agg[in.table_id];
        if (slot.stride != 0 && slot.stride != stride) {
            AIO_LOG_ERROR("[CanonicalTables] Plan refused: derived table %u stride conflict %u vs %u",
                          in.table_id, slot.stride, stride);
            return false;
        }
        slot.spec = spec;
        slot.stride = stride;
        slot.seen = true;
        if (slot.private_rows == 0xFFFFFFFFu) return false;
        ++slot.private_rows;
        uint64_t bytes = 0;
        if (!AddU64(slot.bytes, stride, &bytes)) return false;
        slot.bytes = bytes;
        DerivedRec rec;
        rec.input = in;
        rec.title_ord = title_ord;
        derived_recs.push_back(rec);
    }

    std::vector<PlannedTable> planned;
    for (uint32_t raw = 1; raw < kTableIdLimit; ++raw) {
        if (!agg[raw].seen) continue;
        const InternalSpec& spec = *agg[raw].spec;
        uint32_t derived_table_count = 0;
        for (const DerivedRec& rec : derived_recs) {
            if (rec.input.table_id == raw) ++derived_table_count;
        }
        uint32_t ident_count = 0;
        for (const IdentRec& ident : idents) {
            if (ident.table_id == raw) ++ident_count;
        }
        const uint64_t total_identities = static_cast<uint64_t>(ident_count) + derived_table_count;
        const uint32_t required_identities = raw == static_cast<uint32_t>(TableId::kAmmo)
            ? ammo_records : raw == static_cast<uint32_t>(TableId::kPersonnelAppearance)
            ? appearance_records : agg[raw].private_rows;
        if (IdentityRequired(spec) && total_identities != required_identities) {
            AIO_LOG_ERROR("[CanonicalTables] Plan refused: table %u identities %llu != required %u (ident=%u, derived=%u)",
                          raw, static_cast<unsigned long long>(total_identities),
                          required_identities, ident_count, derived_table_count);
            return false;
        }
        const uint64_t grid = static_cast<uint64_t>(spec.pub.prefix_rows) + agg[raw].private_rows +
                              spec.pub.slack_rows;
        uint64_t bytes = 0;
        if (grid > 0 && (agg[raw].stride == 0 ||
                         grid > (std::numeric_limits<uint64_t>::max)() / agg[raw].stride)) {
            AIO_LOG_ERROR("[CanonicalTables] Plan refused: table %u grid byte overflow", raw);
            return false;
        }
        bytes = grid * agg[raw].stride;
        if (!AddU64(bytes, spec.tail_bytes, &bytes) || bytes > 0x7FFFFFFFu) {
            AIO_LOG_ERROR("[CanonicalTables] Plan refused: table %u byte size exceeds 2GB", raw);
            return false;
        }

        std::vector<uint32_t> order;
        order.reserve(static_cast<size_t>(total_identities));
        for (uint32_t i = 0; i < idents.size(); ++i) {
            if (idents[i].table_id == raw) order.push_back(i);
        }
        std::vector<uint32_t> derived_order;
        for (uint32_t i = 0; i < derived_recs.size(); ++i) {
            if (derived_recs[i].input.table_id == raw) derived_order.push_back(i);
        }

        std::sort(order.begin(), order.end(), [&](uint32_t a, uint32_t b) {
            const IdentRec& ia = idents[a];
            const IdentRec& ib = idents[b];
            if (raw == static_cast<uint32_t>(TableId::kPool)) {
                const std::string& sa = pack_recs[ia.title_ord].scope;
                const std::string& sb = pack_recs[ib.title_ord].scope;
                if (sa != sb) return sa < sb;
                return ia.source_key < ib.source_key;
            }
            const std::string& ta = pack_recs.empty() ? std::string() : pack_recs[ia.title_ord].title;
            const std::string& tb = pack_recs.empty() ? std::string() : pack_recs[ib.title_ord].title;
            if (ta != tb) return ta < tb;
            if (ia.source_index != ib.source_index) return ia.source_index < ib.source_index;
            if (ia.pack_ordinal != ib.pack_ordinal) return ia.pack_ordinal < ib.pack_ordinal;
            return ia.source_key < ib.source_key;
        });
        for (uint32_t n = 0; n < order.size(); ++n) {
            uint64_t row = raw == static_cast<uint32_t>(TableId::kAmmo)
                ? idents[order[n]].source_key : static_cast<uint64_t>(spec.pub.prefix_rows) + n;
            if (raw == static_cast<uint32_t>(TableId::kPersonnelAppearance)) {
                const IdentRec& ident = idents[order[n]];
                bool found = false;
                for (const auto& span : appearance_spans) {
                    if (span.pack_ordinal != ident.pack_ordinal) continue;
                    row = static_cast<uint64_t>(spec.pub.prefix_rows) + span.base + ident.source_index;
                    found = true;
                    break;
                }
                if (!found) return false;
            }
            if (row > 0xFFFFFFFFu) return false;
            idents[order[n]].final_row = static_cast<uint32_t>(row);
        }
        std::sort(derived_order.begin(), derived_order.end(), [&](uint32_t a, uint32_t b) {
            const DerivedRec& da = derived_recs[a];
            const DerivedRec& db = derived_recs[b];
            const std::string& ta = pack_recs[da.title_ord].title;
            const std::string& tb = pack_recs[db.title_ord].title;
            if (ta != tb) return ta < tb;
            if (da.input.parent_source_key != db.input.parent_source_key)
                return da.input.parent_source_key < db.input.parent_source_key;
            if (da.input.derived_index != db.input.derived_index)
                return da.input.derived_index < db.input.derived_index;
            if (da.input.pack_ordinal != db.input.pack_ordinal)
                return da.input.pack_ordinal < db.input.pack_ordinal;
            return da.input.derived_kind < db.input.derived_kind;
        });
        for (uint32_t n = 0; n < derived_order.size(); ++n) {
            const uint64_t row = static_cast<uint64_t>(spec.pub.prefix_rows) + order.size() + n;
            if (row > 0xFFFFFFFFu) return false;
            derived_recs[derived_order[n]].final_row = static_cast<uint32_t>(row);
        }

        PlannedTable table;
        table.table_id = raw;
        table.native_rows = spec.pub.native_rows;
        table.prefix_rows = spec.pub.prefix_rows;
        table.private_rows = agg[raw].private_rows;
        table.slack_rows = spec.pub.slack_rows;
        table.stride = agg[raw].stride;
        table.align = spec.pub.align;
        table.byte_size = bytes;
        table.writable = 1;
        planned.push_back(table);
    }

    const uint32_t generation = state.generation == 0 ? 1u : state.generation;
    for (PlannedTable& table : planned) table.generation = generation;
    state.generation = generation;
    state.packs = std::move(pack_recs);
    state.idents = std::move(idents);
    state.planned_tables = std::move(planned);
    state.derived = std::move(derived_recs);
    state.planned = true;
    state.materialized = false;
    state.committed = false;
    out->generation = generation;
    out->pack_count = pack_count;
    out->table_count = static_cast<uint32_t>(state.planned_tables.size());
    return true;
}

bool CanonicalTables::Planned(TableId table, PlannedTable* out) const {
    if (out == nullptr || !State().planned) return false;
    const PlannedTable* found = FindPlanned(State(), table);
    if (found == nullptr) return false;
    *out = *found;
    return true;
}


bool CanonicalTables::BeginMaterialize(uintptr_t host_base) {
    ArenaState& state = State();
    if (!state.planned || state.retain_failure) return false;
    if (state.materialized) return state.host_base == host_base;
    for (const PlannedTable& table : state.planned_tables) {
        const InternalSpec* spec = FindSpecByRaw(table.table_id);
        if (spec != nullptr && spec->pub.native_rows != 0 && host_base == 0) return false;
    }

    SYSTEM_INFO info{};
    GetSystemInfo(&info);
    const size_t page = info.dwPageSize != 0 ? info.dwPageSize : 4096u;
    size_t total = 0;
    struct Lay {
        TableId id;
        size_t offset;
        size_t commit;
        size_t content;
    };
    std::vector<Lay> lays;
    lays.reserve(state.planned_tables.size());
    for (const PlannedTable& table : state.planned_tables) {
        if (table.byte_size == 0) continue;
        size_t commit = 0;
        if (!AlignUpSize(static_cast<size_t>(table.byte_size), page, &commit)) return false;
        size_t offset = 0;
        if (!AlignUpSize(total, page, &offset)) return false;
        if (offset > (std::numeric_limits<size_t>::max)() - commit - page) return false;
        lays.push_back(Lay{static_cast<TableId>(table.table_id), offset, commit,
                           static_cast<size_t>(table.byte_size)});
        total = offset + commit + page;
    }
    const PlannedTable* primary = FindPlanned(state, TableId::kPrimaryWeapon);
    size_t alias_offset = 0;
    size_t alias_commit = 0;
    if (primary != nullptr && primary->private_rows != 0) {
        const uint64_t entries = static_cast<uint64_t>(kPrivateWeaponLeafIdBase) +
                                 primary->private_rows;
        const uint64_t raw = entries * 12u;
        if (raw == 0 || raw > 0x7FFFFFFFu) return false;
        if (!AlignUpSize(static_cast<size_t>(raw), page, &alias_commit)) return false;
        if (!AlignUpSize(total, page, &alias_offset)) return false;
        if (alias_offset > (std::numeric_limits<size_t>::max)() - alias_commit - page) return false;
        total = alias_offset + alias_commit + page;
    }
    size_t reserve_bytes = 0;
    const size_t gran = info.dwAllocationGranularity != 0 ? info.dwAllocationGranularity : 65536u;
    if (total == 0) {
        state.materialized = true;
        state.host_base = host_base;
        return true;
    }
    if (!AlignUpSize(total, gran, &reserve_bytes)) return false;

    void* reservation = VirtualAlloc(nullptr, reserve_bytes, MEM_RESERVE, PAGE_NOACCESS);
    if (reservation == nullptr) return false;

    auto* base = static_cast<uint8_t*>(reservation);
    std::vector<PartRec> parts;
    parts.reserve(lays.size());
    for (const Lay& lay : lays) {
        void* committed = VirtualAlloc(base + lay.offset, lay.commit, MEM_COMMIT, PAGE_READWRITE);
        if (committed == nullptr) {
            VirtualFree(reservation, 0, MEM_RELEASE);
            return false;
        }
        const PlannedTable* planned = FindPlanned(state, lay.id);
        PartRec part;
        part.id = lay.id;
        part.base = base + lay.offset;
        part.stride = planned != nullptr ? planned->stride : 0;
        part.prefix_rows = planned != nullptr ? planned->prefix_rows : 0;
        part.native_rows = planned != nullptr ? planned->native_rows : 0;
        part.private_rows = planned != nullptr ? planned->private_rows : 0;
        part.slack_rows = planned != nullptr ? planned->slack_rows : 0;
        part.content_bytes = lay.content;
        part.rows = part.prefix_rows + part.private_rows + part.slack_rows;
        part.committed = lay.commit;
        parts.push_back(part);
    }
    std::vector<HostRec> hosts;
    if (alias_commit != 0) {
        void* committed = VirtualAlloc(base + alias_offset, alias_commit, MEM_COMMIT, PAGE_READWRITE);
        if (committed == nullptr) {
            VirtualFree(reservation, 0, MEM_RELEASE);
            return false;
        }
        HostRec host;
        host.id = static_cast<uint32_t>(HostRegion::kWeaponAlias);
        host.base = base + alias_offset;
        host.committed = alias_commit;
        hosts.push_back(host);
    }
    state.reservation = reservation;
    state.reservation_bytes = reserve_bytes;
    state.parts = std::move(parts);
    state.hosts = std::move(hosts);
    state.host_base = host_base;
    state.materialized = true;
    return true;
}

bool CanonicalTables::SpanFor(TableId table, MaterializeSpan* out) {
    if (out == nullptr) return false;
    *out = {};
    ArenaState& state = State();
    if (!state.materialized) return false;
    const PartRec* part = FindPart(state, table);
    const PlannedTable* planned = FindPlanned(state, table);
    if (part == nullptr || planned == nullptr || part->base == nullptr || part->stride == 0) return false;
    out->table_id = static_cast<uint32_t>(table);
    out->bytes = part->base;
    out->rows = part->rows;
    out->stride = part->stride;
    out->private_row0 = part->prefix_rows;
    out->private_rows = part->private_rows;
    out->generation = state.generation;
    return true;
}

bool CanonicalTables::Resolve(TableId table, uint32_t pack_ordinal, uint32_t source_key,
                              RowHandle* out) const {
    if (out == nullptr || !State().planned) return false;
    const uint32_t raw = static_cast<uint32_t>(table);
    for (const IdentRec& ident : State().idents) {
        if (ident.table_id == raw && ident.pack_ordinal == pack_ordinal &&
            ident.source_key == source_key) {
            out->table_id = raw;
            out->row = ident.final_row;
            out->generation = State().generation;
            return true;
        }
    }
    return false;
}
bool CanonicalTables::ResolveDerived(TableId table, uint32_t pack_ordinal,
                                    uint32_t parent_table_id, uint32_t parent_source_key,
                                    uint32_t derived_kind, uint32_t derived_index,
                                    RowHandle* out) const {
    if (out == nullptr || !State().planned) return false;
    for (const DerivedRec& rec : State().derived) {
        const auto& in = rec.input;
        if (in.table_id == static_cast<uint32_t>(table) && in.pack_ordinal == pack_ordinal &&
            in.parent_table_id == parent_table_id && in.parent_source_key == parent_source_key &&
            in.derived_kind == derived_kind && in.derived_index == derived_index) {
            out->table_id = in.table_id;
            out->row = rec.final_row;
            out->generation = State().generation;
            return true;
        }
    }
    return false;
}
bool CanonicalTables::InitializeNativePrefix(TableId table, const uint8_t* bytes,
                                             size_t byte_count) {
    ArenaState& state = State();
    if (!state.materialized || bytes == nullptr) return false;
    PartRec* part = FindPart(state, table);
    if (part == nullptr || part->base == nullptr || part->stride == 0) return false;
    const size_t expected = static_cast<size_t>(part->native_rows) * part->stride;
    const size_t full_prefix = static_cast<size_t>(part->prefix_rows) * part->stride;
    if (byte_count != expected || full_prefix > part->content_bytes || part->prefix_initialized)
        return false;
    __try {
        std::memcpy(part->base, bytes, expected);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
    part->prefix_initialized = true;
    return true;
}
bool CanonicalTables::NativePrefixInitialized(TableId table) const {
    const PartRec* part = FindPart(State(), table);
    return part != nullptr && part->prefix_initialized;
}
bool CanonicalTables::Commit() {
    ArenaState& state = State();
    if (!state.materialized || state.retain_failure) return false;
    for (const PartRec& part : state.parts) {
        if (part.native_rows != 0 && !part.prefix_initialized) return false;
    }
    state.committed = true;
    return true;
}

TableView CanonicalTables::View(TableId table) const {
    TableView view;
    const ArenaState& state = State();
    if (!state.committed) return view;
    const PartRec* part = FindPart(state, table);
    if (part == nullptr || part->base == nullptr) return view;
    view.base = part->base;
    view.rows = part->prefix_rows + part->private_rows;
    view.stride = part->stride;
    view.generation = state.generation;
    return view;
}

const uint8_t* CanonicalTables::RowBytes(RowHandle handle, uint32_t* stride) const {
    if (stride != nullptr) *stride = 0;
    const ArenaState& state = State();
    if (!state.committed || !handle.valid() || handle.generation != state.generation) return nullptr;
    const PartRec* part = FindPart(state, static_cast<TableId>(handle.table_id));
    if (part == nullptr || part->base == nullptr || part->stride == 0) return nullptr;
    if (handle.row >= part->prefix_rows + part->private_rows) return nullptr;
    const size_t off = static_cast<size_t>(handle.row) * part->stride;
    if (off > part->committed - part->stride) return nullptr;
    if (stride != nullptr) *stride = part->stride;
    return part->base + off;
}

uint8_t* CanonicalTables::MutableRowBytes(RowHandle handle, uint32_t* stride) {
    if (stride) *stride = 0;
    ArenaState& state = State();
    if (!state.materialized || !handle.valid() || handle.generation != state.generation)
        return nullptr;
    PartRec* part = FindPart(state, static_cast<TableId>(handle.table_id));
    if (!part || !part->base || !part->stride ||
        handle.row >= part->prefix_rows + part->private_rows) return nullptr;
    if (stride) *stride = part->stride;
    return part->base + static_cast<size_t>(handle.row) * part->stride;
}

uint32_t CanonicalTables::PlannedRowCount(TableId table) const {
    const ArenaState& state = State();
    if (!state.planned) return 0;
    const PlannedTable* planned = FindPlanned(state, table);
    if (planned == nullptr) return 0;
    return planned->prefix_rows + planned->private_rows;
}

uint32_t CanonicalTables::PublishedRowCount(TableId table) const {
    if (!State().committed) return 0;
    return PlannedRowCount(table);
}

uint32_t CanonicalTables::Generation() const {
    return State().generation;
}

bool CanonicalTables::SoldierViewPlannedRows(uint32_t arm, uint32_t* out) const {
    if (out == nullptr || !State().planned) return false;
    const TableId id = arm == 0 ? TableId::kPersonnelSmallarm : TableId::kStationMortar;
    const uint32_t floor = arm == 0 ? NATIVE_PERSONNEL_SMALLARM_ROWS : MORTAR_PROFILE_NATIVE_ROWS;
    if (arm > 1) return false;
    const uint32_t planned = PlannedRowCount(id);
    *out = planned != 0 ? planned : floor;
    return *out != 0;
}

bool CanonicalTables::Materialized() const {
    return State().materialized;
}

uint8_t* CanonicalTables::BorrowPartition(TableId table, size_t bytes) {
    ArenaState& state = State();
    if (!state.materialized || bytes == 0) return nullptr;
    PartRec* part = FindPart(state, table);
    if (part == nullptr || part->base == nullptr || bytes > part->content_bytes) return nullptr;
    return part->base;
}

uint8_t* CanonicalTables::BorrowHostRegion(HostRegion region, size_t bytes) {
    ArenaState& state = State();
    if (!state.materialized || bytes == 0) return nullptr;
    const uint32_t id = static_cast<uint32_t>(region);
    for (HostRec& host : state.hosts) {
        if (host.id == id && host.base != nullptr && bytes <= host.committed) return host.base;
    }
    return nullptr;
}

bool CanonicalTables::AddressInReservation(const void* pointer) const {
    const ArenaState& state = State();
    if (pointer == nullptr || state.reservation == nullptr || state.reservation_bytes == 0) return false;
    const auto addr = reinterpret_cast<uintptr_t>(pointer);
    const auto base = reinterpret_cast<uintptr_t>(state.reservation);
    return addr >= base && addr - base < state.reservation_bytes;
}

void CanonicalTables::RetainAfterRestoreFailure() {
    State().retain_failure = true;
}

void CanonicalTables::AbandonUnpatched() {
    ArenaState& state = State();
    if (state.retain_failure) return;
    DropPlan(state);
    BumpGeneration(state);
}

bool CanonicalTables::ReleaseAfterRestore() {
    ArenaState& state = State();
    if (state.retain_failure) return false;
    DropPlan(state);
    BumpGeneration(state);
    return true;
}

bool CanonicalTables::RetainedAfterRestoreFailure() const {
    return State().retain_failure;
}

}  // namespace aio
