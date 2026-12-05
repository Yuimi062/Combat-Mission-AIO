#include "map_facade_gate.h"
#include "native_table_rebase.h"
#include "wave1_terrain_unlock.h"
#include "foliage_table_union.h"
#include "roof_style_table_union.h"
#include "indep_building_runtime.h"
#include "wall_damage_sidecar.h"
#include "weather_climate_unlock.h"
#include "log.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <algorithm>
#include <cctype>
#include <cstring>
#include <vector>

namespace aio {
namespace {

constexpr size_t kNativeFacadeLimit = 32;
constexpr uint16_t kSupportedBttVersion = 0x9B;
constexpr size_t kMaxDecompressedMapBytes = 128u * 1024u * 1024u;
constexpr size_t kMaxLzssWindow = 0x3FFFu;

struct LenCode {
    uint16_t code;
    uint8_t width;
};

// Exact 33 (code, bit_length) entries at VA 0x00B741C0 (matching codec.py).
constexpr LenCode kLengthCodes[33] = {
    {0, 2},    {2, 2},    {6, 3},    {14, 4},   {4, 4},    {30, 5},
    {14, 5},   {12, 5},   {62, 6},   {30, 6},   {26, 6},   {126, 7},
    {62, 7},   {54, 7},   {254, 8},  {126, 8},  {110, 8},  {510, 9},
    {254, 9},  {222, 9},  {1022, 10},{511, 10}, {446, 10}, {2046, 11},
    {1021, 11},{895, 11}, {894, 11}, {4094, 12},{2041, 12},{2040, 12},
    {8191, 13},{8190, 13},{5, 4},
};

struct BitReader {
    const uint8_t* data;
    size_t bit_pos;
    size_t total_bits;

    bool Read(uint8_t width, uint32_t& out) {
        if (width > 32 || bit_pos + width > total_bits) return false;
        uint32_t value = 0;
        size_t pos = bit_pos;
        const size_t end = pos + width;
        while (pos < end) {
            const size_t byte_idx = pos >> 3;
            const size_t bit_in_byte = pos & 7u;
            const size_t take = (std::min)(8u - bit_in_byte, end - pos);
            const size_t shift = 8u - bit_in_byte - take;
            const uint32_t mask = (1u << take) - 1u;
            value = (value << take) | ((data[byte_idx] >> shift) & mask);
            pos += take;
        }
        bit_pos = end;
        out = value;
        return true;
    }
};

uint16_t ReadU16LE(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

int16_t ReadI16LE(const uint8_t* p) {
    return static_cast<int16_t>(ReadU16LE(p));
}

uint32_t ReadU32LE(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

bool IsWave1GroundCodeImpl(uint8_t code) {
    return code == 9 || code == 10 || code == 14 || code == 29 || code == 46;
}

bool IsWave1FlavorCategoryImpl(int8_t cat) {
    return (cat >= 34 && cat <= 50) || (cat >= 52 && cat <= 55);
}

bool IsWave2FoliageCodeImpl(uint8_t code) {
    return code >= 37 && code <= 44;
}

const char* RefusalKindName(MapGateRefusalKind kind) {
    switch (kind) {
    case MapGateRefusalKind::None: return "None";
    case MapGateRefusalKind::ParseError: return "ParseError";
    case MapGateRefusalKind::FacadeStyle: return "FacadeStyle";
    case MapGateRefusalKind::Wave1Ground: return "Wave1Ground";
    case MapGateRefusalKind::Wave1Flavor: return "Wave1Flavor";
    case MapGateRefusalKind::Wave2Foliage: return "Wave2Foliage";
    case MapGateRefusalKind::RoofStyle: return "RoofStyle";
    case MapGateRefusalKind::IndepBuilding: return "IndepBuilding";
    case MapGateRefusalKind::WallDamageSidecar: return "WallDamageSidecar";
    case MapGateRefusalKind::WeatherClimate: return "WeatherClimate";
    default: return "Unknown";
    }
}

uint8_t LookupLength(uint8_t width, uint32_t code) {
    for (size_t i = 0; i < 33; ++i) {
        if (kLengthCodes[i].width == width && kLengthCodes[i].code == code) {
            return static_cast<uint8_t>(i + 1);
        }
    }
    return 0;
}

bool DecodeHistory(const uint8_t* data, size_t size, std::vector<uint8_t>& output) {
    BitReader bits{data, 0, size * 8u};
    output.clear();
    uint8_t distance_width = 1;

    while (true) {
        uint32_t code = 0;
        if (!bits.Read(2, code)) return false;
        uint8_t length = LookupLength(2, code);
        if (length == 0) {
            for (uint8_t width = 3; width <= 13; ++width) {
                uint32_t bit = 0;
                if (!bits.Read(1, bit)) return false;
                code = (code << 1) | bit;
                length = LookupLength(width, code);
                if (length != 0) break;
            }
        }
        if (length == 0) return false;

        if (length == 1) {
            if (output.size() >= kMaxDecompressedMapBytes) return false;
            uint32_t lit = 0;
            if (!bits.Read(8, lit)) return false;
            output.push_back(static_cast<uint8_t>(lit));
        } else {
            uint8_t width = distance_width;
            if (distance_width >= 13) {
                uint32_t sel = 0;
                if (!bits.Read(1, sel)) return false;
                if (sel != 0) width = 9;
            }
            uint32_t distance = 0;
            if (!bits.Read(width, distance)) return false;
            if (distance == 0) break;
            const size_t max_dist = (std::min)(output.size(), kMaxLzssWindow);
            if (distance > max_dist) return false;
            if (length > kMaxDecompressedMapBytes - output.size()) return false;
            for (uint8_t k = 0; k < length; ++k) {
                output.push_back(output[output.size() - distance]);
            }
        }
        while (distance_width < 14 && output.size() >= ((1u << distance_width) - 1u)) {
            ++distance_width;
        }
    }
    return true;
}

bool DecodeRuns(const uint8_t* data, size_t size, std::vector<uint8_t>& output) {
    if (size < 2) return false;
    const uint8_t escape = data[0];
    const uint8_t marker_count = data[1];
    if (marker_count > 3 || size < 2u + marker_count) return false;
    const uint8_t* markers = data + 2;
    size_t pos = 2u + marker_count;
    output.clear();

    while (pos < size) {
        const uint8_t token = data[pos++];
        if (token == escape) {
            if (pos >= size) return false;
            const uint8_t encoded_count = data[pos++];
            if (encoded_count == 0) {
                if (output.size() >= kMaxDecompressedMapBytes) return false;
                output.push_back(escape);
            } else {
                if (pos >= size) return false;
                const uint8_t value = data[pos++];
                const size_t count = static_cast<size_t>(encoded_count) + 1u;
                if (count > kMaxDecompressedMapBytes - output.size()) return false;
                output.insert(output.end(), count, value);
            }
        } else {
            size_t run_len = 0;
            for (uint8_t m = 0; m < marker_count; ++m) {
                if (token == markers[m]) {
                    run_len = static_cast<size_t>(m) + 3u;
                    break;
                }
            }
            if (run_len > 0) {
                if (pos >= size) return false;
                const uint8_t value = data[pos++];
                if (run_len > kMaxDecompressedMapBytes - output.size()) return false;
                output.insert(output.end(), run_len, value);
            } else {
                if (output.size() >= kMaxDecompressedMapBytes) return false;
                output.push_back(token);
            }
        }
    }
    return true;
}

bool EqualsAsciiIgnoreCase(const uint8_t* data, size_t len, const char* literal) {
    const size_t lit_len = std::strlen(literal);
    if (len != lit_len) return false;
    for (size_t i = 0; i < len; ++i) {
        const unsigned char a = static_cast<unsigned char>(data[i]);
        const unsigned char b = static_cast<unsigned char>(literal[i]);
        if (std::tolower(a) != std::tolower(b)) return false;
    }
    return true;
}

bool StartsWithAsciiIgnoreCase(const uint8_t* data, size_t len, const char* prefix) {
    const size_t pfx_len = std::strlen(prefix);
    if (len < pfx_len) return false;
    for (size_t i = 0; i < pfx_len; ++i) {
        const unsigned char a = static_cast<unsigned char>(data[i]);
        const unsigned char b = static_cast<unsigned char>(prefix[i]);
        if (std::tolower(a) != std::tolower(b)) return false;
    }
    return true;
}

struct ParsedMeta1Tags {
    bool has_wall_damage = false;
    bool has_wall_damage_id = false;
    uint64_t wall_damage_sidecar_id = 0;
    bool has_cmbs = false;
    bool has_roof_v2 = false;
};

bool ParseMeta1Tags(const uint8_t* m1,
                    size_t meta1_len,
                    ParsedMeta1Tags& out_tags,
                    const char*& out_err) {
    out_tags = ParsedMeta1Tags{};
    if (meta1_len == 0) return true;
    size_t mpos = 0;
    auto skip_u16_str = [&](const char* err) -> bool {
        if (2u > meta1_len - mpos) {
            out_err = err;
            return false;
        }
        const uint16_t sl = ReadU16LE(m1 + mpos);
        mpos += 2u;
        if (sl > meta1_len - mpos) {
            out_err = err;
            return false;
        }
        mpos += sl;
        return true;
    };

    if (4u > meta1_len - mpos) {
        out_err = "truncated CMx2 meta1 leading bytes";
        return false;
    }
    mpos += 4u;
    if (!skip_u16_str("truncated CMx2 meta1 str1")) return false;
    if (!skip_u16_str("truncated CMx2 meta1 str2")) return false;
    if (4u > meta1_len - mpos) {
        out_err = "truncated CMx2 meta1 img length";
        return false;
    }
    const uint32_t img_len = ReadU32LE(m1 + mpos);
    mpos += 4u;
    if (img_len > meta1_len - mpos) {
        out_err = "truncated CMx2 meta1 img body";
        return false;
    }
    mpos += img_len;
    if (!skip_u16_str("truncated CMx2 meta1 str3")) return false;

    if (1u > meta1_len - mpos) {
        out_err = "truncated CMx2 meta1 mod_tags_present";
        return false;
    }
    const uint8_t mod_tags_present = m1[mpos++];
    if (mod_tags_present != 0) {
        if (4u > meta1_len - mpos) {
            out_err = "truncated CMx2 meta1 mod_tags count";
            return false;
        }
        const uint32_t tag_count = ReadU32LE(m1 + mpos);
        mpos += 4u;
        if (tag_count > (meta1_len - mpos) / 2u) {
            out_err = "invalid CMx2 meta1 mod_tags count";
            return false;
        }
        for (uint32_t i = 0; i < tag_count; ++i) {
            if (2u > meta1_len - mpos) {
                out_err = "truncated CMx2 meta1 mod_tag length";
                return false;
            }
            const uint16_t tlen = ReadU16LE(m1 + mpos);
            mpos += 2u;
            if (tlen > meta1_len - mpos) {
                out_err = "truncated CMx2 meta1 mod_tag payload";
                return false;
            }
            if (EqualsAsciiIgnoreCase(m1 + mpos, tlen, "aio-wall-damage")) {
                out_tags.has_wall_damage = true;
            } else if (StartsWithAsciiIgnoreCase(m1 + mpos, tlen, "aio-wd-")) {
                uint64_t parsed_id = 0;
                if (tlen != 23u ||
                    !ParseFnv1a64Hex(reinterpret_cast<const char*>(m1 + mpos + 7u), 16u, parsed_id)) {
                    out_err = "malformed CMx2 meta1 aio-wd-* tag";
                    return false;
                }
                if (out_tags.has_wall_damage_id && out_tags.wall_damage_sidecar_id != parsed_id) {
                    out_err = "conflicting CMx2 meta1 aio-wd-* tags";
                    return false;
                }
                out_tags.has_wall_damage_id = true;
                out_tags.wall_damage_sidecar_id = parsed_id;
            } else if (EqualsAsciiIgnoreCase(m1 + mpos, tlen, "cmbs")) {
                out_tags.has_cmbs = true;
            } else if (EqualsAsciiIgnoreCase(m1 + mpos, tlen, "aio-roof-v2")) {
                out_tags.has_roof_v2 = true;
            }
            mpos += tlen;
        }
    }
    if (meta1_len - mpos != 19u) {
        out_err = "malformed CMx2 meta1 trailing block";
        return false;
    }
    return true;
}

bool ParseOuterContainerToMeta1(const uint8_t* data,
                                 size_t size,
                                 int expected_ftype,
                                 uint8_t& out_title_id,
                                 uint16_t& out_ver,
                                 uint8_t& out_comp,
                                 ParsedMeta1Tags& out_tags,
                                 size_t& out_after_meta1,
                                 const char*& out_err) {
    out_tags = ParsedMeta1Tags{};
    out_after_meta1 = 0;
    if (!data || size < 25) {
        out_err = "truncated outer CMx2 container header";
        return false;
    }
    size_t cur = 16; // magic
    out_title_id = data[cur];
    const uint8_t ftype = data[cur + 1];
    out_ver = ReadU16LE(data + cur + 2);
    out_comp = data[cur + 4];
    cur += 5;

    if (static_cast<int>(ftype) != expected_ftype) {
        out_err = "outer CMx2 container ftype mismatch";
        return false;
    }
    if (out_ver == 0 || out_ver > kSupportedBttVersion) {
        out_err = "unsupported CMx2 outer container version";
        return false;
    }
    if (out_comp > 1) {
        out_err = "invalid CMx2 outer container compression flag";
        return false;
    }
    if (out_ver < kSupportedBttVersion) {
        return true; // legacy native container; no v0x9B meta1 parse required
    }

    if (4u > size - cur) {
        out_err = "truncated CMx2 header mask";
        return false;
    }
    const uint32_t mask = ReadU32LE(data + cur);
    cur += 4;
    if (mask == 0xFFFFFFFFu) {
        if (2u > size - cur) {
            out_err = "truncated CMx2 FUN_00640B70 list 1 count";
            return false;
        }
        const uint16_t c1 = ReadU16LE(data + cur);
        cur += 2u;
        if (static_cast<size_t>(c1) > size - cur) {
            out_err = "truncated CMx2 FUN_00640B70 list 1 body";
            return false;
        }
        cur += c1;
        if (2u > size - cur) {
            out_err = "truncated CMx2 FUN_00640B70 list 2 count";
            return false;
        }
        const uint16_t c2 = ReadU16LE(data + cur);
        cur += 2u;
        if (static_cast<size_t>(c2) > (size - cur) / 2u) {
            out_err = "truncated CMx2 FUN_00640B70 list 2 body";
            return false;
        }
        cur += static_cast<size_t>(c2) * 2u;
    }

    if (8u > size - cur) {
        out_err = "truncated CMx2 campaign flag/padding";
        return false;
    }
    cur += 8;

    if (out_ver >= 0x66) {
        for (int i = 0; i < 2; ++i) {
            if (cur >= size) {
                out_err = "truncated CMx2 FUN_006340B0 presence";
                return false;
            }
            const uint8_t present = data[cur++];
            if (present) {
                const size_t span = 5u + (out_ver < 0x5B ? 4u : 0u) + (out_ver >= 0x67 ? 1u : 0u) +
                                    2u + (out_ver >= 0x5B ? 12u : 0u);
                if (span > size - cur) {
                    out_err = "truncated CMx2 FUN_006340B0 record";
                    return false;
                }
                cur += span;
            }
        }
    }

    if (4u > size - cur) {
        out_err = "truncated CMx2 meta1 length";
        return false;
    }
    const uint32_t meta1_len = ReadU32LE(data + cur);
    cur += 4;
    if (meta1_len > size - cur) {
        out_err = "truncated CMx2 meta1 body";
        return false;
    }
    if (!ParseMeta1Tags(data + cur, meta1_len, out_tags, out_err)) {
        return false;
    }
    cur += meta1_len;
    out_after_meta1 = cur;
    return true;
}

bool CopyStreamHeaderAndBuffer(const void* memory_stream,
                               const uint8_t*& out_data,
                               uint32_t& out_size) {
    __try {
        const auto* base = static_cast<const uint8_t*>(memory_stream);
        out_data = *reinterpret_cast<const uint8_t* const*>(base + 0x430);
        out_size = *reinterpret_cast<const uint32_t*>(base + 0x43C);
        return out_data != nullptr && out_size > 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool ValidateOuterContainerHeaderForType(const uint8_t* data,
                                         size_t size,
                                         int expected_ftype,
                                         const char** out_err) {
    auto fail = [&](const char* msg) -> bool {
        if (out_err) *out_err = msg;
        return false;
    };
    if (!data || size < 25) {
        return fail("truncated outer CMx2 container header");
    }
    const uint8_t ftype = data[17];
    const uint16_t ver = ReadU16LE(data + 18);
    const uint8_t comp = data[20];
    if (static_cast<int>(ftype) != expected_ftype) {
        return fail("outer CMx2 container ftype mismatch");
    }
    if (ver == 0 || ver > kSupportedBttVersion) {
        return fail("unsupported CMx2 outer container version");
    }
    if (comp > 1) {
        return fail("invalid CMx2 outer container compression flag");
    }
    return true;
}

MapCapabilityLimits QueryLiveHostLimits() {
    MapCapabilityLimits limits{};
    limits.facade_limit =
        FacadeStyleUnionInstalled() ? GetFacadeStyleRowCount() : kNativeFacadeLimit;
    limits.wave1_terrain_unlock = Wave1TerrainUnlock::Instance().IsInstalled();
    limits.wave2_foliage_union = FoliageTableUnion::Instance().IsInstalled();
    const bool roof_installed = RoofStyleTableUnion::Instance().IsInstalled();
    limits.roof_limit = roof_installed
                            ? RoofStyleTableUnion::Instance().GetActiveUnionCount()
                            : RoofStyleTableUnion::kNativeCount;
    limits.roof_crosswalk_version =
        !roof_installed
            ? RoofCrosswalkVersion::Native
            : (RoofStyleTableUnion::Instance().IsV2Active()
                   ? RoofCrosswalkVersion::V2
                   : RoofCrosswalkVersion::V1);
    limits.indep_buildings_enabled =
        IndepBuildingRuntime::Instance().IsEnabled() &&
        IndepBuildingRuntime::Instance().AreHooksReady();
    limits.wall_damage_hook_ready = WallDamageSidecar::Instance().IsHookReady();
    const auto& wc = WeatherClimateUnlock::Instance();
    limits.weather_climate_enabled = wc.IsInstalled();
    if (wc.IsInstalled()) {
        limits.weather_climate_snow_supported = wc.IsSnowSupported();
        limits.allowed_weather_mask = wc.AllowedWeatherMask();
        limits.allowed_ground_mask = wc.AllowedGroundMask();
        limits.allowed_month_mask = wc.AllowedMonthMask();
        limits.allowed_temp_mask = wc.AllowedTempMask();
        limits.allowed_years.assign(wc.AllowedYears().begin(), wc.AllowedYears().end());
    }
    return limits;
}

bool IsWave1GroundCode(uint8_t code) { return IsWave1GroundCodeImpl(code); }
bool IsWave1FlavorCategory(int8_t cat) { return IsWave1FlavorCategoryImpl(cat); }
bool IsWave2FoliageCode(uint8_t code) { return IsWave2FoliageCodeImpl(code); }

} // namespace

MapCapabilityLimits QueryLiveMapCapabilityLimits() {
    return QueryLiveHostLimits();
}

bool IsWave1GroundCode(uint8_t code) {
    return IsWave1GroundCodeImpl(code);
}

bool IsWave1FlavorCategory(int8_t cat) {
    return IsWave1FlavorCategoryImpl(cat);
}

bool IsWave2FoliageCode(uint8_t code) {
    return IsWave2FoliageCodeImpl(code);
}

bool ValidateBtsOuterHeader(const uint8_t* data, size_t size, const char** out_err) {
    return ValidateOuterContainerHeaderForType(data, size, 2, out_err);
}

bool ValidateLoadedMapStreamBytes(const uint8_t* data,
                                  size_t size,
                                  int file_type,
                                  const char* btt_path,
                                  bool clear_active_sidecar,
                                  bool load_active_sidecar,
                                  MapGateResult* out_result) {
    if (file_type == 2) {
        const char* err = nullptr;
        if (!ValidateBtsOuterHeader(data, size, &err)) {
            if (out_result) {
                MapGateResult r{};
                r.allowed = false;
                r.refused = true;
                r.kind = MapGateRefusalKind::ParseError;
                r.detail = err;
                *out_result = r;
            }
            AIO_LOG_ERROR("[HK-MAP-FACADE] Refusing .bts load: %s", err ? err : "invalid outer header");
            return false;
        }
        MapGateResult r{};
        if (size > 25u) {
            uint8_t title_id = 0;
            uint16_t ver = 0;
            uint8_t comp = 0;
            ParsedMeta1Tags tags{};
            size_t after_meta1 = 0;
            if (!ParseOuterContainerToMeta1(data, size, 2, title_id, ver, comp, tags, after_meta1, err)) {
                r.allowed = false;
                r.refused = true;
                r.kind = MapGateRefusalKind::ParseError;
                r.detail = err ? err : "failed to parse .bts meta1 container";
                if (out_result) *out_result = r;
                AIO_LOG_ERROR("[HK-MAP-FACADE] Refusing .bts load: meta1 parse error (%s)",
                              r.detail);
                return false;
            }
            r.requires_wall_damage_sidecar = tags.has_wall_damage;
            r.has_wall_damage_id = tags.has_wall_damage_id;
            r.wall_damage_sidecar_id = tags.wall_damage_sidecar_id;
            r.has_cmbs_tag = tags.has_cmbs;
            r.has_roof_v2_tag = tags.has_roof_v2;
            const MapCapabilityLimits limits = QueryLiveHostLimits();
            if (r.has_roof_v2_tag && limits.roof_crosswalk_version != RoofCrosswalkVersion::V2) {
                r.allowed = false;
                r.refused = true;
                r.kind = MapGateRefusalKind::RoofStyle;
                r.detail = ".bts carries aio-roof-v2 tag without active v2 roof table";
                if (out_result) *out_result = r;
                AIO_LOG_ERROR("[HK-MAP-FACADE] Refusing .bts load: aio-roof-v2 requires active cmbs_to_cmsf2_roof_style_v2");
                return false;
            }
        }
        // .bts persists native wall damage inside its own stream; never reuse active .btt sidecar state.
        if (load_active_sidecar && clear_active_sidecar) {
            WallDamageSidecar::Instance().Clear();
        }
        if (out_result) {
            *out_result = r;
        }
        return true;
    }

    if (file_type == 1 || file_type == 3) {
        const char* err = nullptr;
        if (!ValidateOuterContainerHeaderForType(data, size, file_type, &err)) {
            if (out_result) {
                MapGateResult r{};
                r.allowed = false;
                r.refused = true;
                r.kind = MapGateRefusalKind::ParseError;
                r.detail = err;
                *out_result = r;
            }
            AIO_LOG_ERROR("[HK-MAP-FACADE] Refusing ftype=%d load: %s",
                          file_type, err ? err : "invalid outer header");
            return false;
        }
        MapGateResult r{};
        if (file_type == 1 && size > 25u) {
            uint8_t title_id = 0;
            uint16_t ver = 0;
            uint8_t comp = 0;
            ParsedMeta1Tags tags{};
            size_t after_meta1 = 0;
            if (!ParseOuterContainerToMeta1(data, size, 1, title_id, ver, comp, tags, after_meta1, err)) {
                r.allowed = false;
                r.refused = true;
                r.kind = MapGateRefusalKind::ParseError;
                r.detail = err ? err : "failed to parse .cam meta1 container";
                if (out_result) *out_result = r;
                AIO_LOG_ERROR("[HK-MAP-FACADE] Refusing .cam load: meta1 parse error (%s)",
                              r.detail);
                return false;
            }
            r.requires_wall_damage_sidecar = tags.has_wall_damage;
            r.has_cmbs_tag = tags.has_cmbs;
            r.has_roof_v2_tag = tags.has_roof_v2;
            const MapCapabilityLimits limits = QueryLiveHostLimits();
            if (r.has_roof_v2_tag && limits.roof_crosswalk_version != RoofCrosswalkVersion::V2) {
                r.allowed = false;
                r.refused = true;
                r.kind = MapGateRefusalKind::RoofStyle;
                r.detail = ".cam carries aio-roof-v2 tag without active v2 roof table";
                if (out_result) *out_result = r;
                AIO_LOG_ERROR("[HK-MAP-FACADE] Refusing .cam load: aio-roof-v2 requires active cmbs_to_cmsf2_roof_style_v2");
                return false;
            }
        }
        if (out_result) {
            *out_result = r;
        }
        return true;
    }

    if (file_type != 0) {
        if (out_result) {
            MapGateResult r{};
            r.allowed = false;
            r.refused = true;
            r.kind = MapGateRefusalKind::ParseError;
            r.detail = "unrecognized CMx2 container file_type";
            *out_result = r;
        }
        AIO_LOG_ERROR("[HK-MAP-FACADE] Refusing load with unrecognized file_type=%d", file_type);
        return false;
    }

    if (load_active_sidecar && clear_active_sidecar) {
        WallDamageSidecar::Instance().Clear();
    }

    const MapCapabilityLimits limits = QueryLiveHostLimits();
    MapGateResult res{};
    if (!ValidateBttBytesForHostCapabilities(data, size, limits, &res)) {
        if (out_result) *out_result = res;
        AIO_LOG_ERROR("[HK-MAP-FACADE] Refusing .btt load: kind=%s item=%u sub=(%u,%u) id=%d "
                      "detail='%s' (facade_limit=%zu roof_limit=%zu indep=%s wd_hook=%s wave1=%s wave2=%s)",
                      RefusalKindName(res.kind), res.item_index, res.sub_index, res.sub_index2,
                      res.offending_id, res.detail ? res.detail : "",
                      limits.facade_limit, limits.roof_limit,
                      limits.indep_buildings_enabled ? "ENABLED" : "DISABLED",
                      limits.wall_damage_hook_ready ? "READY" : "NOT_READY",
                      limits.wave1_terrain_unlock ? "INSTALLED" : "NOT_INSTALLED",
                      limits.wave2_foliage_union ? "INSTALLED" : "NOT_INSTALLED");
        return false;
    }

    for (const auto& req : res.indep_reqs) {
        std::string model_err;
        if (!IndepBuildingRuntime::Instance().ValidateIndepModelAvailable(
                req.id, req.max_floors, &model_err)) {
            res.allowed = false;
            res.refused = true;
            res.kind = MapGateRefusalKind::IndepBuilding;
            res.offending_id = req.id;
            res.detail = "ValidateIndepModelAvailable failed";
            if (out_result) *out_result = res;
            AIO_LOG_ERROR("[HK-MAP-FACADE] Refusing .btt load: kind=IndepBuilding id=%d floors=%u detail='%s'",
                          req.id, req.max_floors, model_err.c_str());
            return false;
        }
    }

    const bool has_path = (btt_path != nullptr && btt_path[0] != '\0');
    WallDamageIdentity expected_id{};
    expected_id.inner_fnv1a64 = res.inner_fnv1a64;
    expected_id.map_body_fnv1a64 = res.map_body_fnv1a64;
    expected_id.sidecar_id = res.wall_damage_sidecar_id;
    expected_id.building_count = res.building_count;
    expected_id.has_map_body_fnv1a64 = res.has_map_body_digest;
    expected_id.has_sidecar_id = res.has_wall_damage_id;

    if (load_active_sidecar) {
        if (has_path && (res.requires_wall_damage_sidecar || res.has_inner_digest)) {
            std::string sidecar_err;
            if (!WallDamageSidecar::Instance().LoadForBttPath(
                    btt_path, expected_id, res.requires_wall_damage_sidecar, &sidecar_err)) {
                res.allowed = false;
                res.refused = true;
                res.kind = MapGateRefusalKind::WallDamageSidecar;
                res.detail = "LoadForBttPath failed";
                if (out_result) *out_result = res;
                AIO_LOG_ERROR("[HK-MAP-FACADE] Refusing .btt load: kind=WallDamageSidecar '%s': %s",
                              btt_path, sidecar_err.c_str());
                return false;
            }
        } else if (res.requires_wall_damage_sidecar) {
            std::string sidecar_err;
            if (!res.has_inner_digest ||
                !res.has_map_body_digest ||
                !res.has_wall_damage_id ||
                !WallDamageSidecar::Instance().TryActivateFromVerifiedCache(
                    expected_id, &sidecar_err)) {
                res.allowed = false;
                res.refused = true;
                res.kind = MapGateRefusalKind::WallDamageSidecar;
                res.detail = "aio-wall-damage pathless stream has no verified cached sidecar";
                if (out_result) *out_result = res;
                AIO_LOG_ERROR("[HK-MAP-FACADE] Refusing .btt load: kind=WallDamageSidecar %s",
                              sidecar_err.c_str());
                return false;
            }
        }
    } else if (res.requires_wall_damage_sidecar) {
        const bool cached = res.has_inner_digest &&
                            res.has_map_body_digest &&
                            res.has_wall_damage_id &&
                            WallDamageSidecar::Instance().HasVerifiedCache(expected_id);
        if (!cached) {
            std::string sidecar_err;
            if (!has_path || !res.has_inner_digest || !res.has_map_body_digest || !res.has_wall_damage_id ||
                !WallDamageSidecar::Instance().ValidateSidecarFileReadOnly(
                    btt_path, expected_id, true, &sidecar_err)) {
                res.allowed = false;
                res.refused = true;
                res.kind = MapGateRefusalKind::WallDamageSidecar;
                res.detail = "non-mutating check missing verified wall-damage sidecar";
                if (out_result) *out_result = res;
                AIO_LOG_ERROR("[HK-MAP-FACADE] Refusing .btt stream: kind=WallDamageSidecar '%s': %s",
                              has_path ? btt_path : "<pathless>", sidecar_err.c_str());
                return false;
            }
        }
    }

    if (out_result) *out_result = res;
    return true;
}

bool ValidateBttBytesForHostCapabilities(const uint8_t* data,
                                         size_t size,
                                         const MapCapabilityLimits& limits,
                                         MapGateResult* out_result) {
    MapGateResult res{};
    auto write_result = [&]() {
        if (out_result) *out_result = res;
    };
    auto fail_parse = [&](const char* detail) -> bool {
        res.allowed = false;
        res.refused = true;
        res.kind = MapGateRefusalKind::ParseError;
        res.detail = detail;
        write_result();
        return false;
    };
    auto fail_cap = [&](MapGateRefusalKind kind,
                        uint32_t item,
                        uint32_t sub1,
                        uint32_t sub2,
                        int32_t offending,
                        const char* detail) -> bool {
        res.allowed = false;
        res.refused = true;
        res.kind = kind;
        res.item_index = item;
        res.sub_index = sub1;
        res.sub_index2 = sub2;
        res.offending_id = offending;
        res.detail = detail;
        write_result();
        return false;
    };

    if (!data || size < 25) {
        return fail_parse("truncated .btt outer header");
    }

    size_t cur = 16; // magic
    const uint8_t title_id = data[cur];
    const uint8_t ftype = data[cur + 1];
    const uint16_t ver = ReadU16LE(data + cur + 2);
    const uint8_t comp = data[cur + 4];
    cur += 5;

    if (ftype != 0) {
        write_result();
        return true; // only .btt maps
    }
    if (ver < kSupportedBttVersion) {
        write_result();
        return true; // legacy native .btt format
    }
    if (ver > kSupportedBttVersion) {
        return fail_parse("unsupported .btt outer version > 0x9B");
    }
    if (comp > 1) {
        return fail_parse("invalid .btt compression flag");
    }

    if (4u > size - cur) return fail_parse("truncated .btt header mask");
    const uint32_t mask = ReadU32LE(data + cur);
    cur += 4;
    if (mask == 0xFFFFFFFFu) {
        if (2u > size - cur) return fail_parse("truncated .btt FUN_00640B70 list 1 count");
        const uint16_t c1 = ReadU16LE(data + cur);
        cur += 2u;
        if (static_cast<size_t>(c1) > size - cur) {
            return fail_parse("truncated .btt FUN_00640B70 list 1 body");
        }
        cur += c1;
        if (2u > size - cur) return fail_parse("truncated .btt FUN_00640B70 list 2 count");
        const uint16_t c2 = ReadU16LE(data + cur);
        cur += 2u;
        if (static_cast<size_t>(c2) > (size - cur) / 2u) {
            return fail_parse("truncated .btt FUN_00640B70 list 2 body");
        }
        cur += static_cast<size_t>(c2) * 2u;
    }

    if (8u > size - cur) return fail_parse("truncated .btt campaign flag/padding");
    cur += 8;

    if (ver >= 0x66) {
        for (int i = 0; i < 2; ++i) {
            if (cur >= size) return fail_parse("truncated .btt FUN_006340B0 presence");
            const uint8_t present = data[cur++];
            if (present) {
                const size_t span = 5u + (ver < 0x5B ? 4u : 0u) + (ver >= 0x67 ? 1u : 0u) +
                                    2u + (ver >= 0x5B ? 12u : 0u);
                if (span > size - cur) return fail_parse("truncated .btt FUN_006340B0 record");
                cur += span;
            }
        }
    }

    if (4u > size - cur) return fail_parse("truncated .btt meta1 length");
    const uint32_t meta1_len = ReadU32LE(data + cur);
    cur += 4;
    if (meta1_len > size - cur) return fail_parse("truncated .btt meta1 body");
    {
        ParsedMeta1Tags tags{};
        const char* m1_err = nullptr;
        if (!ParseMeta1Tags(data + cur, meta1_len, tags, m1_err)) {
            return fail_parse(m1_err ? m1_err : "malformed .btt meta1");
        }
        res.requires_wall_damage_sidecar = tags.has_wall_damage;
        res.has_wall_damage_id = tags.has_wall_damage_id;
        res.wall_damage_sidecar_id = tags.wall_damage_sidecar_id;
        res.has_cmbs_tag = tags.has_cmbs;
        res.has_roof_v2_tag = tags.has_roof_v2;
    }
    if (res.has_wall_damage_id && !res.requires_wall_damage_sidecar) {
        return fail_cap(MapGateRefusalKind::WallDamageSidecar,
                        0, 0, 0, 0,
                        ".btt carries aio-wd-* tag without aio-wall-damage");
    }
    if (res.requires_wall_damage_sidecar && !res.has_wall_damage_id) {
        return fail_cap(MapGateRefusalKind::WallDamageSidecar,
                        0, 0, 0, 0,
                        ".btt carries aio-wall-damage tag without required aio-wd-* tag");
    }
    if (res.has_roof_v2_tag && limits.roof_crosswalk_version != RoofCrosswalkVersion::V2) {
        return fail_cap(MapGateRefusalKind::RoofStyle,
                        0, 0, 0, 0,
                        ".btt carries aio-roof-v2 tag without active v2 roof table");
    }
    cur += meta1_len;

    if (4u > size - cur) return fail_parse("truncated .btt meta2 length");
    const uint32_t meta2_len = ReadU32LE(data + cur);
    cur += 4;
    if (meta2_len > size - cur) return fail_parse("truncated .btt meta2 body");
    cur += meta2_len;

    if (title_id == 0 && ver > 0x94) {
        if (2u > size - cur) return fail_parse("truncated .btt compat version");
        cur += 2;
    }
    if (cur >= size) return fail_parse("missing .btt inner payload");

    std::vector<uint8_t> decompressed;
    const uint8_t* raw = data + cur;
    size_t raw_len = size - cur;
    if (comp == 1) {
        if (raw_len < 4u) return fail_parse("missing compressed .btt frame length");
        const uint32_t frame_len = ReadU32LE(raw);
        if (frame_len == 0 || frame_len > raw_len - 4u) {
            return fail_parse("invalid compressed .btt frame length");
        }
        std::vector<uint8_t> intermediate;
        if (!DecodeHistory(raw + 4, frame_len, intermediate)) {
            return fail_parse(".btt LZSS history decode failed");
        }
        if (!DecodeRuns(intermediate.data(), intermediate.size(), decompressed)) {
            return fail_parse(".btt RLE runs decode failed");
        }
        raw = decompressed.data();
        raw_len = decompressed.size();
    }

    size_t rpos = 0;
    if (0x115u + 1u > raw_len - rpos) return fail_parse("truncated .btt FUN_0074A9D0 prefix");
    rpos += 0x115u;
    const uint8_t pad_74a9d0 = raw[rpos++];
    if (pad_74a9d0 > raw_len - rpos) return fail_parse("truncated .btt FUN_0074A9D0 pad");
    rpos += pad_74a9d0;

    if (rpos >= raw_len) return fail_parse("truncated .btt FUN_0074A330 flag");
    const uint8_t flag_74a330 = raw[rpos++];
    if (flag_74a330 == 1) {
        if (3u > raw_len - rpos) return fail_parse("truncated .btt FUN_0074A330 header");
        rpos += 1;
        const uint16_t s1 = ReadU16LE(raw + rpos);
        rpos += 2;
        if (s1 > raw_len - rpos) return fail_parse("truncated .btt FUN_0074A330 string 1");
        rpos += s1;
        if (2u > raw_len - rpos) return fail_parse("truncated .btt FUN_0074A330 string 2 len");
        const uint16_t s2 = ReadU16LE(raw + rpos);
        rpos += 2;
        if (static_cast<size_t>(s2) + 1u > raw_len - rpos) {
            return fail_parse("truncated .btt FUN_0074A330 string 2");
        }
        rpos += static_cast<size_t>(s2) + 1u;
    } else if (flag_74a330 != 0) {
        return fail_parse("invalid .btt FUN_0074A330 flag");
    }

    if (3u > raw_len - rpos) return fail_parse("truncated .btt inner mode/version");
    const uint8_t mode = raw[rpos++];
    if (mode != 0) {
        write_result();
        return true; // non-scenario/map inner mode
    }
    const uint16_t inner_ver = ReadU16LE(raw + rpos);
    rpos += 2;
    if (inner_ver < kSupportedBttVersion) {
        write_result();
        return true;
    }
    if (inner_ver > kSupportedBttVersion) {
        return fail_parse("unsupported .btt inner version > 0x9B");
    }

    if (16u > raw_len - rpos) return fail_parse("truncated .btt FUN_004F9380 header");
    const uint32_t declared_map_body_len = ReadU32LE(raw + rpos);
    const size_t map_body_start = rpos + 4u;
    res.declared_map_body_len = declared_map_body_len;
    const int16_t width = ReadI16LE(raw + rpos + 8);
    const int16_t height = ReadI16LE(raw + rpos + 10);
    if (width < 0 || height < 0) return fail_parse("negative .btt grid dimensions");
    rpos += 12;

    // 1. FUN_0059AEF0 buildings
    const uint32_t b_count = ReadU32LE(raw + rpos);
    rpos += 4;
    const uint16_t eff_ver = (std::min)(ver, inner_ver);
    const size_t ver_bytes = (eff_ver >= 0x3B) ? 2u : (eff_ver >= 0x35 ? 1u : 0u);

    bool uses_extended_roof_or_indep = res.requires_wall_damage_sidecar;
    for (uint32_t b = 0; b < b_count; ++b) {
        if (11u + ver_bytes + 4u > raw_len - rpos) {
            return fail_parse("truncated .btt building record");
        }
        const uint8_t roof_style = raw[rpos + 8u];
        if (static_cast<size_t>(roof_style) >= limits.roof_limit) {
            return fail_cap(MapGateRefusalKind::RoofStyle,
                            b, 0, 0, static_cast<int32_t>(roof_style),
                            "roof style >= active limit");
        }
        if (roof_style >= RoofStyleTableUnion::kNativeCount) {
            uses_extended_roof_or_indep = true;
        }
        const int16_t version_i16 =
            (eff_ver >= 0x3B)
                ? ReadI16LE(raw + rpos + 11u)
                : (eff_ver >= 0x35
                       ? static_cast<int16_t>(static_cast<int8_t>(raw[rpos + 11u]))
                       : int16_t{-1});
        if (version_i16 >= 0) {
            uses_extended_roof_or_indep = true;
            const int32_t indep_id = static_cast<int32_t>(version_i16);
            if (!limits.indep_buildings_enabled || !IsSupportedIndepId(indep_id)) {
                return fail_cap(MapGateRefusalKind::IndepBuilding,
                                b, 0, 0, indep_id,
                                limits.indep_buildings_enabled
                                    ? "unsupported independent building ID in active pack"
                                    : "independent building requires wave3_indep_building_assets");
            }
        }
        rpos += 11u + ver_bytes;
        const uint32_t floor_count = ReadU32LE(raw + rpos);
        rpos += 4;
        if (floor_count > (raw_len - rpos) / 12u) {
            return fail_parse(".btt building floor count exceeds remaining bytes");
        }
        if (version_i16 >= 0) {
            res.RecordIndepFloorRequirement(static_cast<int32_t>(version_i16), floor_count);
        }
        for (uint32_t fl = 0; fl < floor_count; ++fl) {
            const uint8_t* row = raw + rpos;
            rpos += 12;
            for (uint32_t w = 0; w < 4; ++w) {
                const uint8_t style = row[w * 3u];
                if (static_cast<size_t>(style) >= limits.facade_limit) {
                    return fail_cap(MapGateRefusalKind::FacadeStyle,
                                    b, fl, w, static_cast<int32_t>(style),
                                    "facade style >= active limit");
                }
            }
        }
    }
    if (limits.roof_crosswalk_version == RoofCrosswalkVersion::V2 &&
        uses_extended_roof_or_indep && !res.has_roof_v2_tag) {
        return fail_cap(MapGateRefusalKind::RoofStyle,
                        0, 0, 0, 0,
                        "unversioned or v1 extended map/building missing aio-roof-v2 tag");
    }

    // 2. FUN_0059B0C0 extra records (7B each)
    if (4u > raw_len - rpos) return fail_parse("truncated .btt extra record count");
    const uint32_t e_count = ReadU32LE(raw + rpos);
    rpos += 4;
    if (e_count > (raw_len - rpos) / 7u) {
        return fail_parse(".btt extra record count exceeds remaining bytes");
    }
    rpos += static_cast<size_t>(e_count) * 7u;

    // 3. FUN_004FE300 compact objects (8B each; signed category_i8 at +2)
    if (4u > raw_len - rpos) return fail_parse("truncated .btt compact object count");
    const uint32_t c_count = ReadU32LE(raw + rpos);
    rpos += 4;
    if (c_count > (raw_len - rpos) / 8u) {
        return fail_parse(".btt compact object count exceeds remaining bytes");
    }
    for (uint32_t c = 0; c < c_count; ++c) {
        const int8_t cat = static_cast<int8_t>(raw[rpos + 2u]);
        rpos += 8u;
        if (!limits.wave1_terrain_unlock && IsWave1FlavorCategoryImpl(cat)) {
            return fail_cap(MapGateRefusalKind::Wave1Flavor,
                            c, 0, 0, static_cast<int32_t>(cat),
                            "Wave 1 compact object flavor requires Wave1TerrainUnlock");
        }
    }

    // 4. Variable-length grid cells (width * height)
    const uint64_t cell_count = static_cast<uint64_t>(width) * static_cast<uint64_t>(height);
    if (cell_count > (raw_len - rpos) / 5u) {
        return fail_parse(".btt grid cell count exceeds remaining bytes");
    }
    const uint32_t uwidth = static_cast<uint32_t>(width);
    for (uint64_t idx = 0; idx < cell_count; ++idx) {
        if (5u > raw_len - rpos) return fail_parse("truncated .btt grid cell");
        const uint8_t b0 = raw[rpos];
        const uint8_t b2 = raw[rpos + 2u];
        const uint8_t b3 = raw[rpos + 3u];
        rpos += 5u;

        const bool string_present = (b0 >> 7) != 0;
        const uint8_t ground_code = b0 & 0x3Fu;
        const uint8_t foliage_code =
            static_cast<uint8_t>(((b2 & 0x1Fu) << 2) | ((b3 >> 6) & 0x03u));

        const uint32_t cell_x = uwidth ? static_cast<uint32_t>(idx % uwidth) : 0u;
        const uint32_t cell_y = uwidth ? static_cast<uint32_t>(idx / uwidth) : 0u;

        if (!limits.wave1_terrain_unlock && IsWave1GroundCodeImpl(ground_code)) {
            return fail_cap(MapGateRefusalKind::Wave1Ground,
                            static_cast<uint32_t>(idx), cell_x, cell_y,
                            static_cast<int32_t>(ground_code),
                            "Wave 1 ground code requires Wave1TerrainUnlock");
        }
        if (!limits.wave2_foliage_union && IsWave2FoliageCodeImpl(foliage_code)) {
            return fail_cap(MapGateRefusalKind::Wave2Foliage,
                            static_cast<uint32_t>(idx), cell_x, cell_y,
                            static_cast<int32_t>(foliage_code),
                            "Wave 2 foliage code requires FoliageTableUnion");
        }
        if (string_present) {
            if (2u > raw_len - rpos) return fail_parse("truncated .btt grid cell string len");
            const uint16_t slen = ReadU16LE(raw + rpos);
            rpos += 2u;
            if (slen > raw_len - rpos) return fail_parse("truncated .btt grid cell string payload");
            rpos += slen;
        }
    }

    if (res.requires_wall_damage_sidecar && !limits.wall_damage_hook_ready) {
        return fail_cap(MapGateRefusalKind::WallDamageSidecar,
                        0, 0, 0, 0,
                        "meta1 requires aio-wall-damage sidecar but HK-WALL-DAMAGE hook is not ready");
    }

    // 5..7. Variable-length FUN_0059BDF0 post-grid cells + vectors (48B) + optional FUN_00636FF0 scenario_tail
    for (uint64_t idx = 0; idx < cell_count; ++idx) {
        if (rpos >= raw_len) return fail_parse("truncated .btt post-grid cell len");
        const uint8_t plen = raw[rpos++];
        if (plen >= 0x80u) return fail_parse("invalid .btt post-grid cell len");
        if (static_cast<size_t>(plen) + 4u > raw_len - rpos) {
            return fail_parse("truncated .btt post-grid cell payload");
        }
        rpos += static_cast<size_t>(plen) + 4u;
    }
    if (48u > raw_len - rpos) {
        return fail_parse("truncated .btt post-grid vectors");
    }
    rpos += 48u;
    const size_t map_body_end = rpos;
    const size_t actual_map_body_size = map_body_end - map_body_start;
    if (actual_map_body_size > 0xFFFFFFFFu) {
        return fail_parse(".btt map body length exceeds uint32");
    }
    res.actual_map_body_len = static_cast<uint32_t>(actual_map_body_size);
    if (res.declared_map_body_len != res.actual_map_body_len) {
        return fail_parse(".btt declared map body length mismatch");
    }
    res.has_map_body_digest = true;
    res.map_body_fnv1a64 = ComputeFnv1a64(raw + map_body_start, actual_map_body_size);

    if (8ull <= static_cast<uint64_t>(raw_len - map_body_end)) {
        const size_t sc_off = map_body_end;
        const uint32_t ceba0_len = ReadU32LE(raw + sc_off);
        if (ceba0_len <= raw_len - sc_off - 4u) {
            const size_t ws_off = sc_off + 4u + static_cast<size_t>(ceba0_len);
            if (4u <= raw_len - ws_off) {
                const uint32_t ws_len = ReadU32LE(raw + ws_off);
                const size_t ws_data = ws_off + 4u;
                if (ws_len >= 16u && ws_len <= raw_len - ws_data) {
                    const uint8_t* ws = raw + ws_data;
                    const int8_t month = static_cast<int8_t>(ws[0]);
                    const uint16_t year = ReadU16LE(ws + 1);
                    const int8_t weather = static_cast<int8_t>(ws[11]);
                    const int8_t temp = static_cast<int8_t>(ws[14]);
                    const int8_t ground = static_cast<int8_t>(ws[15]);

                    if (!limits.weather_climate_snow_supported &&
                        (weather >= 13 || ground >= 5)) {
                        return fail_cap(MapGateRefusalKind::WeatherClimate,
                                        0, 0, 0,
                                        static_cast<int32_t>(weather >= 13 ? weather : ground),
                                        "scenario requires snow weather/ground which is unsupported in non-snow release");
                    }
                    if (weather < 0 || weather >= 17 ||
                        (limits.allowed_weather_mask & (1u << static_cast<uint32_t>(weather))) == 0) {
                        return fail_cap(MapGateRefusalKind::WeatherClimate,
                                        0, 0, 0, static_cast<int32_t>(weather),
                                        "scenario weather requires WeatherClimateUnlock");
                    }
                    if (ground < 0 || ground >= 9 ||
                        (limits.allowed_ground_mask & (1u << static_cast<uint32_t>(ground))) == 0) {
                        return fail_cap(MapGateRefusalKind::WeatherClimate,
                                        0, 0, 0, static_cast<int32_t>(ground),
                                        "scenario ground condition requires WeatherClimateUnlock");
                    }
                    const bool year_ok = std::find(limits.allowed_years.begin(),
                                                   limits.allowed_years.end(),
                                                   static_cast<int32_t>(year)) != limits.allowed_years.end();
                    if (!year_ok) {
                        return fail_cap(MapGateRefusalKind::WeatherClimate,
                                        0, 0, 0, static_cast<int32_t>(year),
                                        "scenario year requires WeatherClimateUnlock");
                    }
                    if (month < 0 || month >= 12 ||
                        (limits.allowed_month_mask & (1u << static_cast<uint32_t>(month))) == 0) {
                        return fail_cap(MapGateRefusalKind::WeatherClimate,
                                        0, 0, 0, static_cast<int32_t>(month),
                                        "scenario month requires WeatherClimateUnlock");
                    }
                    if (temp < 0 || temp > 6 ||
                        (limits.allowed_temp_mask & (1u << static_cast<uint32_t>(temp))) == 0) {
                        return fail_cap(MapGateRefusalKind::WeatherClimate,
                                        0, 0, 0, static_cast<int32_t>(temp),
                                        "scenario temperature requires WeatherClimateUnlock");
                    }
                }
            }
        }
    }

    res.has_inner_digest = true;
    res.inner_fnv1a64 = ComputeFnv1a64(raw, raw_len);
    res.building_count = b_count;
    write_result();
    return true;
}

bool ValidateBttBytesForHostFacadeLimit(const uint8_t* data,
                                        size_t size,
                                        size_t active_limit,
                                        uint32_t* out_bad_bldg,
                                        uint32_t* out_bad_floor,
                                        uint32_t* out_bad_wall,
                                        uint8_t* out_bad_style,
                                        bool* out_refused) {
    MapCapabilityLimits limits{};
    limits.facade_limit = active_limit;
    limits.wave1_terrain_unlock = true;
    limits.wave2_foliage_union = true;
    limits.wall_damage_hook_ready = true;
    limits.weather_climate_enabled = true;
    limits.allowed_weather_mask = 0x1FFFu;
    limits.allowed_ground_mask = 0x001Fu;
    limits.allowed_month_mask = 0x0FFFu;
    limits.allowed_temp_mask = 0x003Fu;
    limits.allowed_years = {2008, 2017};
    MapGateResult res{};
    const bool ok = ValidateBttBytesForHostCapabilities(data, size, limits, &res);
    if (out_refused) *out_refused = res.refused;
    if (!ok && res.kind == MapGateRefusalKind::FacadeStyle) {
        if (out_bad_bldg) *out_bad_bldg = res.item_index;
        if (out_bad_floor) *out_bad_floor = res.sub_index;
        if (out_bad_wall) *out_bad_wall = res.sub_index2;
        if (out_bad_style) *out_bad_style = static_cast<uint8_t>(res.offending_id);
    }
    return ok;
}

bool ValidateLoadedMapFacadeStyles(const void* memory_stream,
                                   int file_type,
                                   uint8_t /*compressed*/,
                                   const char* btt_path,
                                   MapGateResult* out_result) {
    if (out_result) {
        *out_result = MapGateResult{};
    }
    auto set_early_parse_err = [&](const char* detail) {
        if (out_result) {
            out_result->allowed = false;
            out_result->refused = true;
            out_result->kind = MapGateRefusalKind::ParseError;
            out_result->detail = detail;
        }
        return false;
    };
    if (!memory_stream) {
        if (file_type == 0) {
            WallDamageSidecar::Instance().Clear();
        }
        if (file_type == 1) {
            return true;
        }
        AIO_LOG_ERROR("[HK-MAP-FACADE] Refusing ftype=%d load: null memory_stream", file_type);
        return set_early_parse_err("null memory_stream");
    }

    const uint8_t* data = nullptr;
    uint32_t size = 0;
    if (!CopyStreamHeaderAndBuffer(memory_stream, data, size)) {
        if (file_type == 0) {
            WallDamageSidecar::Instance().Clear();
        }
        AIO_LOG_ERROR("[HK-MAP-FACADE] Refusing ftype=%d load: unreadable or empty MemoryStream buffer",
                      file_type);
        return set_early_parse_err("unreadable or empty MemoryStream buffer");
    }

    return ValidateLoadedMapStreamBytes(data, size, file_type, btt_path,
                                        /*clear_active_sidecar=*/true,
                                        /*load_active_sidecar=*/true,
                                        out_result);
}

} // namespace aio
