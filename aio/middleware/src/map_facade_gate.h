#pragma once

#ifndef AIO_MAP_FACADE_GATE_H
#define AIO_MAP_FACADE_GATE_H

#include <cstddef>
#include <cstdint>
#include <vector>

namespace aio {

enum class RoofCrosswalkVersion : uint8_t {
    Native = 0,
    V1 = 1,
    V2 = 2,
};

struct IndepMapRequirement {
    int32_t id = -1;
    uint32_t max_floors = 0;
};

struct MapCapabilityLimits {
    size_t facade_limit = 32;
    bool wave1_terrain_unlock = false;
    bool wave2_foliage_union = false;
    size_t roof_limit = 8;
    RoofCrosswalkVersion roof_crosswalk_version = RoofCrosswalkVersion::Native;
    bool indep_buildings_enabled = false;
    bool wall_damage_hook_ready = false;
    bool weather_climate_enabled = false;
    bool weather_climate_snow_supported = false;
    uint32_t allowed_weather_mask = 0x0000000Fu;
    uint32_t allowed_ground_mask = 0x0000000Fu;
    uint32_t allowed_month_mask = 0x00000070u;
    uint32_t allowed_temp_mask = 0x0000001Fu;
    std::vector<int32_t> allowed_years = {2008};
};

enum class MapGateRefusalKind : uint8_t {
    None = 0,
    ParseError = 1,
    FacadeStyle = 2,
    Wave1Ground = 3,
    Wave1Flavor = 4,
    Wave2Foliage = 5,
    RoofStyle = 6,
    IndepBuilding = 7,
    WallDamageSidecar = 8,
    WeatherClimate = 9,
};

struct MapGateResult {
    bool allowed = true;
    bool refused = false;
    MapGateRefusalKind kind = MapGateRefusalKind::None;
    uint32_t item_index = 0;
    uint32_t sub_index = 0;
    uint32_t sub_index2 = 0;
    int32_t offending_id = 0;
    const char* detail = nullptr;
    bool has_inner_digest = false;
    uint64_t inner_fnv1a64 = 0;
    bool has_map_body_digest = false;
    uint64_t map_body_fnv1a64 = 0;
    uint32_t declared_map_body_len = 0;
    uint32_t actual_map_body_len = 0;
    uint32_t building_count = 0;
    bool requires_wall_damage_sidecar = false;
    bool has_wall_damage_id = false;
    uint64_t wall_damage_sidecar_id = 0;
    bool has_cmbs_tag = false;
    bool has_roof_v2_tag = false;
    std::vector<IndepMapRequirement> indep_reqs;

    void RecordIndepFloorRequirement(int32_t id, uint32_t floors) {
        for (auto& r : indep_reqs) {
            if (r.id == id) {
                if (floors > r.max_floors) r.max_floors = floors;
                return;
            }
        }
        indep_reqs.push_back(IndepMapRequirement{id, floors});
    }

    bool HasIndepId(int32_t id) const {
        for (const auto& r : indep_reqs) {
            if (r.id == id) return true;
        }
        return false;
    }

    uint32_t RequiredFloorsForId(int32_t id) const {
        for (const auto& r : indep_reqs) {
            if (r.id == id) return r.max_floors;
        }
        return 0;
    }
};

// Queries active live host capability limits (facade/roof/wave1/wave2/indep/wall_damage).
MapCapabilityLimits QueryLiveMapCapabilityLimits();

// Predicate helpers shared with runtime map/bts loaders.
bool IsWave1GroundCode(uint8_t code);
bool IsWave1FlavorCategory(int8_t cat);
bool IsWave2FoliageCode(uint8_t code);

// Validates raw .btt container bytes against active Wave 1/2/3 host capabilities.
// Non-applicable native formats (ftype != 0, legacy ver/inner_ver < 0x9B, mode != 0)
// return true; supported v0x9B .btt parse/decompression/bounds errors fail closed
// (returns false with out_result->refused = true and kind = ParseError).
bool ValidateBttBytesForHostCapabilities(const uint8_t* data,
                                         size_t size,
                                         const MapCapabilityLimits& limits,
                                         MapGateResult* out_result);

// Backward-compatible wrapper checking only facade_limit (Wave 1/2 treated as enabled).
bool ValidateBttBytesForHostFacadeLimit(const uint8_t* data,
                                        size_t size,
                                        size_t active_limit,
                                        uint32_t* out_bad_bldg,
                                        uint32_t* out_bad_floor,
                                        uint32_t* out_bad_wall,
                                        uint8_t* out_bad_style,
                                        bool* out_refused);

// Validates outer CMx2 container header for .bts (ftype == 2, 1 <= ver <= 0x9B, comp <= 1).
bool ValidateBtsOuterHeader(const uint8_t* data,
                            size_t size,
                            const char** out_err = nullptr);

// Validates raw .btt/.bts/.cam/.btd container bytes against live host capabilities
// and (for .btt) model availability + optional/required wall-damage sidecar.
bool ValidateLoadedMapStreamBytes(const uint8_t* data,
                                  size_t size,
                                  int file_type,
                                  const char* btt_path,
                                  bool clear_active_sidecar,
                                  bool load_active_sidecar,
                                  MapGateResult* out_result = nullptr);

// Called from HK-MAP-FACADE (FUN_0074a880 post-load gate). Reads the loaded
// MemoryStream read-only, clears WallDamageSidecar on .btt, refuses .btt maps
// exceeding active host capabilities or invalid .bts/corrupt outer containers.
bool ValidateLoadedMapFacadeStyles(const void* memory_stream,
                                   int file_type,
                                   uint8_t compressed,
                                   const char* btt_path = nullptr,
                                   MapGateResult* out_result = nullptr);

} // namespace aio

#endif // AIO_MAP_FACADE_GATE_H
