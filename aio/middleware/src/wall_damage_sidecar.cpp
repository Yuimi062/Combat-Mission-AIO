#include "wall_damage_sidecar.h"
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>

namespace aio {
namespace {

bool ReadFileText(const std::filesystem::path& path, std::string& out_text) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) return false;
    std::ostringstream oss;
    oss << ifs.rdbuf();
    out_text = oss.str();
    return true;
}

bool EqualsCaseInsensitiveHex16(const std::string& a, const std::string& b) {
    if (a.size() != 16 || b.size() != 16) return false;
    for (size_t i = 0; i < 16; ++i) {
        const unsigned char ca = static_cast<unsigned char>(a[i]);
        const unsigned char cb = static_cast<unsigned char>(b[i]);
        if (!std::isxdigit(ca) || !std::isxdigit(cb)) return false;
        if (std::tolower(ca) != std::tolower(cb)) return false;
    }
    return true;
}

// Minimal strict JSON cursor for aio.scenario-wall-damage.v1
struct JsonCursor {
    const std::string& s;
    size_t pos = 0;

    void SkipWs() {
        while (pos < s.size() && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\r' || s[pos] == '\n')) {
            ++pos;
        }
    }
    bool Expect(char ch) {
        SkipWs();
        if (pos >= s.size() || s[pos] != ch) return false;
        ++pos;
        return true;
    }
    bool ParseString(std::string& out) {
        SkipWs();
        if (pos >= s.size() || s[pos] != '"') return false;
        ++pos;
        out.clear();
        while (pos < s.size()) {
            const char c = s[pos++];
            if (c == '"') return true;
            if (static_cast<unsigned char>(c) < 0x20) return false;
            if (c == '\\') {
                if (pos >= s.size()) return false;
                const char esc = s[pos++];
                switch (esc) {
                case '"': case '\\': case '/': out.push_back(esc); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                default: return false;
                }
            } else {
                out.push_back(c);
            }
        }
        return false;
    }
    bool ParseUInt32(uint32_t& out) {
        SkipWs();
        if (pos >= s.size() || !std::isdigit(static_cast<unsigned char>(s[pos]))) return false;
        if (s[pos] == '0' && pos + 1 < s.size() && std::isdigit(static_cast<unsigned char>(s[pos + 1]))) {
            return false;
        }
        uint64_t val = 0;
        while (pos < s.size() && std::isdigit(static_cast<unsigned char>(s[pos]))) {
            val = val * 10u + static_cast<uint64_t>(s[pos] - '0');
            if (val > 0xFFFFFFFFULL) return false;
            ++pos;
        }
        if (pos < s.size() && (s[pos] == '.' || s[pos] == 'e' || s[pos] == 'E')) {
            return false; // reject non-integer numbers
        }
        out = static_cast<uint32_t>(val);
        return true;
    }
    bool SkipAnyValue() {
        SkipWs();
        if (pos >= s.size()) return false;
        const char c = s[pos];
        if (c == '"') {
            std::string dummy;
            return ParseString(dummy);
        }
        if (c == '{') {
            ++pos;
            SkipWs();
            if (pos < s.size() && s[pos] == '}') { ++pos; return true; }
            while (true) {
                std::string k;
                if (!ParseString(k) || !Expect(':') || !SkipAnyValue()) return false;
                SkipWs();
                if (pos < s.size() && s[pos] == ',') { ++pos; continue; }
                if (pos < s.size() && s[pos] == '}') { ++pos; return true; }
                return false;
            }
        }
        if (c == '[') {
            ++pos;
            SkipWs();
            if (pos < s.size() && s[pos] == ']') { ++pos; return true; }
            while (true) {
                if (!SkipAnyValue()) return false;
                SkipWs();
                if (pos < s.size() && s[pos] == ',') { ++pos; continue; }
                if (pos < s.size() && s[pos] == ']') { ++pos; return true; }
                return false;
            }
        }
        if (s.compare(pos, 4, "true") == 0) { pos += 4; return true; }
        if (s.compare(pos, 5, "false") == 0) { pos += 5; return true; }
        if (s.compare(pos, 4, "null") == 0) { pos += 4; return true; }
        if (c == '-' || std::isdigit(static_cast<unsigned char>(c))) {
            if (c == '-') ++pos;
            if (pos >= s.size() || !std::isdigit(static_cast<unsigned char>(s[pos]))) return false;
            while (pos < s.size() && (std::isdigit(static_cast<unsigned char>(s[pos])) ||
                   s[pos] == '.' || s[pos] == 'e' || s[pos] == 'E' || s[pos] == '+' || s[pos] == '-')) {
                ++pos;
            }
            return true;
        }
        return false;
    }
};

struct CanonicalEntryTuple {
    uint32_t building = 0;
    uint32_t floor = 0;
    uint32_t wall = 0;
};

void AppendU32LE(std::vector<uint8_t>& buf, uint32_t v) {
    buf.push_back(static_cast<uint8_t>(v & 0xFFu));
    buf.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
    buf.push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
    buf.push_back(static_cast<uint8_t>((v >> 24) & 0xFFu));
}

uint64_t ComputeEntriesSidecarId(
    uint32_t building_count,
    const std::unordered_map<uint32_t, std::vector<WallDamageEntry>>& by_building) {
    std::vector<CanonicalEntryTuple> sorted;
    for (const auto& kv : by_building) {
        for (const auto& e : kv.second) {
            sorted.push_back(CanonicalEntryTuple{kv.first, e.floor_idx, e.wall_idx});
        }
    }
    std::sort(sorted.begin(), sorted.end(), [](const CanonicalEntryTuple& a, const CanonicalEntryTuple& b) {
        if (a.building != b.building) return a.building < b.building;
        if (a.floor != b.floor) return a.floor < b.floor;
        return a.wall < b.wall;
    });
    std::vector<uint8_t> raw;
    raw.reserve(8u + sorted.size() * 12u);
    AppendU32LE(raw, building_count);
    AppendU32LE(raw, static_cast<uint32_t>(sorted.size()));
    for (const auto& t : sorted) {
        AppendU32LE(raw, t.building);
        AppendU32LE(raw, t.floor);
        AppendU32LE(raw, t.wall);
    }
    return ComputeFnv1a64(raw.data(), raw.size());
}

bool SameByBuildingEntries(
    const std::unordered_map<uint32_t, std::vector<WallDamageEntry>>& a,
    const std::unordered_map<uint32_t, std::vector<WallDamageEntry>>& b) {
    if (a.size() != b.size()) return false;
    for (const auto& kv : a) {
        const auto it = b.find(kv.first);
        if (it == b.end() || it->second.size() != kv.second.size()) return false;
        for (size_t i = 0; i < kv.second.size(); ++i) {
            if (kv.second[i].floor_idx != it->second[i].floor_idx ||
                kv.second[i].wall_idx != it->second[i].wall_idx) {
                return false;
            }
        }
    }
    return true;
}

bool ParseAndValidateSidecarFile(const std::string& btt_path,
                                 const WallDamageIdentity& expected,
                                 bool require_sidecar,
                                 std::unordered_map<uint32_t, std::vector<WallDamageEntry>>& out_parsed,
                                 size_t& out_total,
                                 uint64_t& out_map_body_fnv1a64,
                                 uint64_t& out_sidecar_id,
                                 bool& out_loaded_file,
                                 std::string* out_err) {
    out_parsed.clear();
    out_total = 0;
    out_map_body_fnv1a64 = 0;
    out_sidecar_id = 0;
    out_loaded_file = false;
    auto fail = [&](const std::string& msg) -> bool {
        if (out_err) *out_err = msg;
        return false;
    };
    if (btt_path.empty()) {
        if (require_sidecar) {
            return fail("Wall-damage sidecar required by .btt meta1 tag 'aio-wall-damage', but btt_path is empty");
        }
        return true;
    }

    std::error_code ec;
    std::filesystem::path sidecar_path(btt_path);
    sidecar_path.replace_extension(".aio_wall_damage.json");
    const bool exists = std::filesystem::exists(sidecar_path, ec);
    if (ec) {
        return fail("Failed to stat wall-damage sidecar: " + sidecar_path.string());
    }
    if (!exists) {
        if (require_sidecar) {
            return fail("Required wall-damage sidecar missing: " + sidecar_path.string());
        }
        return true;
    }

    std::string raw;
    if (!ReadFileText(sidecar_path, raw)) {
        return fail("Failed to read wall-damage sidecar: " + sidecar_path.string());
    }

    JsonCursor cur{raw, 0};
    if (!cur.Expect('{')) {
        return fail("Invalid wall-damage sidecar JSON object in " + sidecar_path.string());
    }

    bool saw_schema = false;
    bool saw_hash = false;
    bool saw_map_body_hash = false;
    bool saw_sidecar_id = false;
    bool saw_bldg_count = false;
    bool saw_entries = false;
    std::string doc_schema;
    std::string doc_hash;
    std::string doc_map_body_hash;
    std::string doc_sidecar_id;
    uint32_t doc_bldg_count = 0;
    std::unordered_map<uint32_t, std::vector<WallDamageEntry>> parsed;
    size_t total = 0;

    cur.SkipWs();
    if (cur.pos < raw.size() && raw[cur.pos] == '}') {
        return fail("Empty wall-damage sidecar JSON in " + sidecar_path.string());
    }
    while (true) {
        std::string key;
        if (!cur.ParseString(key) || !cur.Expect(':')) {
            return fail("Malformed key/value in wall-damage sidecar JSON");
        }
        if (key == "schema") {
            if (saw_schema || !cur.ParseString(doc_schema)) {
                return fail("Invalid or duplicate schema in wall-damage sidecar");
            }
            saw_schema = true;
        } else if (key == "btt_inner_fnv1a64") {
            if (saw_hash || !cur.ParseString(doc_hash)) {
                return fail("Invalid or duplicate btt_inner_fnv1a64 in wall-damage sidecar");
            }
            saw_hash = true;
        } else if (key == "map_body_fnv1a64") {
            if (saw_map_body_hash || !cur.ParseString(doc_map_body_hash)) {
                return fail("Invalid or duplicate map_body_fnv1a64 in wall-damage sidecar");
            }
            saw_map_body_hash = true;
        } else if (key == "sidecar_id") {
            if (saw_sidecar_id || !cur.ParseString(doc_sidecar_id)) {
                return fail("Invalid or duplicate sidecar_id in wall-damage sidecar");
            }
            saw_sidecar_id = true;
        } else if (key == "building_count") {
            if (saw_bldg_count || !cur.ParseUInt32(doc_bldg_count)) {
                return fail("Invalid or duplicate building_count in wall-damage sidecar");
            }
            saw_bldg_count = true;
        } else if (key == "entries") {
            if (saw_entries || !cur.Expect('[')) {
                return fail("Invalid or duplicate entries array in wall-damage sidecar");
            }
            saw_entries = true;
            cur.SkipWs();
            if (cur.pos < raw.size() && raw[cur.pos] == ']') {
                ++cur.pos;
            } else {
                while (true) {
                    uint32_t bldg_idx = 0, floor_idx = 0, wall_idx = 0;
                    if (!cur.Expect('[') ||
                        !cur.ParseUInt32(bldg_idx) || !cur.Expect(',') ||
                        !cur.ParseUInt32(floor_idx) || !cur.Expect(',') ||
                        !cur.ParseUInt32(wall_idx) || !cur.Expect(']')) {
                        return fail("Wall-damage sidecar entry must be [u32, u32, u32]");
                    }
                    if (bldg_idx >= expected.building_count || wall_idx >= 4u) {
                        return fail("Wall-damage sidecar entry index out of bounds");
                    }
                    parsed[bldg_idx].push_back(WallDamageEntry{floor_idx, wall_idx});
                    ++total;
                    cur.SkipWs();
                    if (cur.pos < raw.size() && raw[cur.pos] == ',') {
                        ++cur.pos;
                        continue;
                    }
                    if (cur.pos < raw.size() && raw[cur.pos] == ']') {
                        ++cur.pos;
                        break;
                    }
                    return fail("Malformed entries array in wall-damage sidecar");
                }
            }
        } else {
            if (!cur.SkipAnyValue()) {
                return fail("Malformed field value in wall-damage sidecar");
            }
        }

        cur.SkipWs();
        if (cur.pos < raw.size() && raw[cur.pos] == ',') {
            ++cur.pos;
            continue;
        }
        if (cur.pos < raw.size() && raw[cur.pos] == '}') {
            ++cur.pos;
            break;
        }
        return fail("Expected ',' or '}' in wall-damage sidecar JSON");
    }
    cur.SkipWs();
    if (cur.pos != raw.size()) {
        return fail("Trailing bytes in wall-damage sidecar JSON");
    }

    if (!saw_schema || doc_schema != "aio.scenario-wall-damage.v1") {
        return fail("Wall-damage sidecar schema mismatch in " + sidecar_path.string());
    }
    const std::string expected_hex = FormatFnv1a64Hex(expected.inner_fnv1a64);
    if (!saw_hash || !EqualsCaseInsensitiveHex16(doc_hash, expected_hex)) {
        return fail("Wall-damage sidecar btt_inner_fnv1a64 mismatch (expected " + expected_hex + ")");
    }
    if (!saw_bldg_count || doc_bldg_count != expected.building_count) {
        return fail("Wall-damage sidecar building_count mismatch");
    }
    if (!saw_entries) {
        return fail("Wall-damage sidecar missing entries array");
    }
    if (require_sidecar && total == 0) {
        return fail("Required wall-damage sidecar contains zero entries: " + sidecar_path.string());
    }

    const uint64_t computed_id = ComputeEntriesSidecarId(expected.building_count, parsed);
    const std::string computed_id_hex = FormatFnv1a64Hex(computed_id);
    if (saw_sidecar_id) {
        if (!EqualsCaseInsensitiveHex16(doc_sidecar_id, computed_id_hex)) {
            return fail("Wall-damage sidecar sidecar_id conflicts with entries payload");
        }
    } else if (expected.has_sidecar_id) {
        return fail("Wall-damage sidecar missing required sidecar_id field");
    }
    if (expected.has_sidecar_id && computed_id != expected.sidecar_id) {
        return fail("Wall-damage sidecar sidecar_id mismatches .btt meta1 aio-wd identity");
    }

    uint64_t parsed_map_body_hash = 0;
    if (saw_map_body_hash) {
        if (!ParseFnv1a64Hex(doc_map_body_hash.data(), doc_map_body_hash.size(), parsed_map_body_hash)) {
            return fail("Wall-damage sidecar map_body_fnv1a64 is not 16-char hex");
        }
        if (expected.has_map_body_fnv1a64 && parsed_map_body_hash != expected.map_body_fnv1a64) {
            return fail("Wall-damage sidecar map_body_fnv1a64 mismatch");
        }
    } else if (expected.has_map_body_fnv1a64) {
        return fail("Wall-damage sidecar missing required map_body_fnv1a64 field");
    }

    out_parsed = std::move(parsed);
    out_total = total;
    out_map_body_fnv1a64 = expected.has_map_body_fnv1a64 ? expected.map_body_fnv1a64 : parsed_map_body_hash;
    out_sidecar_id = computed_id;
    out_loaded_file = true;
    return true;
}

} // namespace

uint64_t ComputeFnv1a64(const uint8_t* data, size_t size) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < size; ++i) {
        h ^= static_cast<uint64_t>(data[i]);
        h *= 1099511628211ULL;
    }
    return h;
}

std::string FormatFnv1a64Hex(uint64_t value) {
    char buf[17]{};
    std::snprintf(buf, sizeof(buf), "%016llx", static_cast<unsigned long long>(value));
    return std::string(buf);
}

bool ParseFnv1a64Hex(const char* text, size_t len, uint64_t& out_value) {
    out_value = 0;
    if (!text || len != 16u) return false;
    uint64_t acc = 0;
    for (size_t i = 0; i < 16u; ++i) {
        const unsigned char c = static_cast<unsigned char>(text[i]);
        uint64_t nib = 0;
        if (c >= '0' && c <= '9') nib = static_cast<uint64_t>(c - '0');
        else if (c >= 'a' && c <= 'f') nib = static_cast<uint64_t>(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') nib = static_cast<uint64_t>(c - 'A' + 10);
        else return false;
        acc = (acc << 4u) | nib;
    }
    out_value = acc;
    return true;
}

WallDamageSidecar& WallDamageSidecar::Instance() {
    static WallDamageSidecar inst;
    return inst;
}

void WallDamageSidecar::Clear() {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_has_active.store(false, std::memory_order_release);
    m_inner_fnv1a64 = 0;
    m_map_body_fnv1a64 = 0;
    m_sidecar_id = 0;
    m_building_count = 0;
    m_total_entries = 0;
    m_by_building.clear();
}

void WallDamageSidecar::SetHookReady(bool ready) {
    m_hook_ready.store(ready, std::memory_order_release);
    if (!ready) {
        ClearVerifiedCache();
    }
}

void WallDamageSidecar::ClearVerifiedCache() {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_verified_cache.clear();
}

bool WallDamageSidecar::LoadForBttPath(const std::string& btt_path,
                                       uint64_t expected_inner_fnv1a64,
                                       uint32_t expected_building_count,
                                       bool require_sidecar,
                                       std::string* out_err) {
    WallDamageIdentity id{};
    id.inner_fnv1a64 = expected_inner_fnv1a64;
    id.building_count = expected_building_count;
    return LoadForBttPath(btt_path, id, require_sidecar, out_err);
}

bool WallDamageSidecar::LoadForBttPath(const std::string& btt_path,
                                       const WallDamageIdentity& expected_identity,
                                       bool require_sidecar,
                                       std::string* out_err) {
    Clear();
    std::unordered_map<uint32_t, std::vector<WallDamageEntry>> parsed;
    size_t total = 0;
    uint64_t parsed_map_body = 0;
    uint64_t parsed_sidecar_id = 0;
    bool loaded_file = false;
    if (!ParseAndValidateSidecarFile(btt_path, expected_identity, require_sidecar,
                                     parsed, total, parsed_map_body, parsed_sidecar_id,
                                     loaded_file, out_err)) {
        return false;
    }
    if (!loaded_file) {
        return true;
    }

    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_inner_fnv1a64 = expected_identity.inner_fnv1a64;
        m_map_body_fnv1a64 = parsed_map_body;
        m_sidecar_id = parsed_sidecar_id;
        m_building_count = expected_identity.building_count;
        m_total_entries = total;
        m_by_building = std::move(parsed);
        m_has_active.store(total > 0, std::memory_order_release);
        if (total > 0) {
            bool updated = false;
            for (auto& ce : m_verified_cache) {
                if (ce.inner_fnv1a64 == expected_identity.inner_fnv1a64 &&
                    ce.map_body_fnv1a64 == parsed_map_body &&
                    ce.sidecar_id == parsed_sidecar_id &&
                    ce.building_count == expected_identity.building_count) {
                    ce.total_entries = total;
                    ce.by_building = m_by_building;
                    updated = true;
                    break;
                }
            }
            if (!updated) {
                if (m_verified_cache.size() >= 32u) {
                    m_verified_cache.erase(m_verified_cache.begin());
                }
                m_verified_cache.push_back(VerifiedCacheEntry{
                    expected_identity.inner_fnv1a64, parsed_map_body, parsed_sidecar_id,
                    expected_identity.building_count, total, m_by_building});
            }
        }
    }
    return true;
}

bool WallDamageSidecar::ValidateSidecarFileReadOnly(const std::string& btt_path,
                                                    uint64_t expected_inner_fnv1a64,
                                                    uint32_t expected_building_count,
                                                    bool require_sidecar,
                                                    std::string* out_err) const {
    WallDamageIdentity id{};
    id.inner_fnv1a64 = expected_inner_fnv1a64;
    id.building_count = expected_building_count;
    return ValidateSidecarFileReadOnly(btt_path, id, require_sidecar, out_err);
}

bool WallDamageSidecar::ValidateSidecarFileReadOnly(const std::string& btt_path,
                                                    const WallDamageIdentity& expected_identity,
                                                    bool require_sidecar,
                                                    std::string* out_err) const {
    std::unordered_map<uint32_t, std::vector<WallDamageEntry>> parsed;
    size_t total = 0;
    uint64_t dummy_map_body = 0;
    uint64_t dummy_sidecar_id = 0;
    bool loaded_file = false;
    return ParseAndValidateSidecarFile(btt_path, expected_identity, require_sidecar,
                                       parsed, total, dummy_map_body, dummy_sidecar_id,
                                       loaded_file, out_err);
}

bool WallDamageSidecar::HasVerifiedCache(uint64_t expected_inner_fnv1a64,
                                         uint32_t expected_building_count) const {
    WallDamageIdentity id{};
    id.inner_fnv1a64 = expected_inner_fnv1a64;
    id.building_count = expected_building_count;
    return HasVerifiedCache(id);
}

bool WallDamageSidecar::HasVerifiedCache(const WallDamageIdentity& expected_identity) const {
    std::lock_guard<std::mutex> lock(m_mutex);
    const VerifiedCacheEntry* found = nullptr;
    for (const auto& ce : m_verified_cache) {
        if (ce.total_entries == 0 || ce.building_count != expected_identity.building_count) {
            continue;
        }
        if (expected_identity.has_map_body_fnv1a64 && ce.map_body_fnv1a64 != expected_identity.map_body_fnv1a64) {
            continue;
        }
        if (expected_identity.has_sidecar_id && ce.sidecar_id != expected_identity.sidecar_id) {
            continue;
        }
        const bool match_inner = (ce.inner_fnv1a64 == expected_identity.inner_fnv1a64);
        const bool match_body_and_id =
            expected_identity.has_map_body_fnv1a64 && expected_identity.has_sidecar_id &&
            ce.map_body_fnv1a64 == expected_identity.map_body_fnv1a64 &&
            ce.sidecar_id == expected_identity.sidecar_id;
        if (!match_inner && !match_body_and_id) {
            continue;
        }
        if (!found) {
            found = &ce;
        } else if (found->total_entries != ce.total_entries ||
                   !SameByBuildingEntries(found->by_building, ce.by_building)) {
            return false;
        }
    }
    return found != nullptr;
}

bool WallDamageSidecar::TryActivateFromVerifiedCache(uint64_t expected_inner_fnv1a64,
                                                     uint32_t expected_building_count,
                                                     std::string* out_err) {
    WallDamageIdentity id{};
    id.inner_fnv1a64 = expected_inner_fnv1a64;
    id.building_count = expected_building_count;
    return TryActivateFromVerifiedCache(id, out_err);
}

bool WallDamageSidecar::TryActivateFromVerifiedCache(const WallDamageIdentity& expected_identity,
                                                     std::string* out_err) {
    Clear();
    std::lock_guard<std::mutex> lock(m_mutex);
    const VerifiedCacheEntry* found = nullptr;
    for (const auto& ce : m_verified_cache) {
        if (ce.total_entries == 0 || ce.building_count != expected_identity.building_count) {
            continue;
        }
        if (expected_identity.has_map_body_fnv1a64 && ce.map_body_fnv1a64 != expected_identity.map_body_fnv1a64) {
            continue;
        }
        if (expected_identity.has_sidecar_id && ce.sidecar_id != expected_identity.sidecar_id) {
            continue;
        }
        const bool match_inner = (ce.inner_fnv1a64 == expected_identity.inner_fnv1a64);
        const bool match_body_and_id =
            expected_identity.has_map_body_fnv1a64 && expected_identity.has_sidecar_id &&
            ce.map_body_fnv1a64 == expected_identity.map_body_fnv1a64 &&
            ce.sidecar_id == expected_identity.sidecar_id;
        if (!match_inner && !match_body_and_id) {
            continue;
        }
        if (!found) {
            found = &ce;
        } else if (found->total_entries != ce.total_entries ||
                   !SameByBuildingEntries(found->by_building, ce.by_building)) {
            if (out_err) {
                *out_err = "Conflicting cached wall-damage sidecar payloads for same map_body + sidecar_id";
            }
            return false;
        }
    }
    if (found) {
        m_inner_fnv1a64 = expected_identity.inner_fnv1a64;
        m_map_body_fnv1a64 = found->map_body_fnv1a64;
        m_sidecar_id = found->sidecar_id;
        m_building_count = expected_identity.building_count;
        m_total_entries = found->total_entries;
        m_by_building = found->by_building;
        m_has_active.store(true, std::memory_order_release);
        return true;
    }
    if (out_err) {
        *out_err = "Wall-damage sidecar required by meta1 'aio-wall-damage', but pathless stream has no verified cached sidecar";
    }
    return false;
}

void WallDamageSidecar::CopyEntriesForBuilding(int32_t building_idx,
                                               std::vector<WallDamageEntry>& out_entries) const {
    out_entries.clear();
    if (building_idx < 0 || !m_has_active.load(std::memory_order_acquire)) {
        return;
    }
    std::lock_guard<std::mutex> lock(m_mutex);
    const auto it = m_by_building.find(static_cast<uint32_t>(building_idx));
    if (it != m_by_building.end()) {
        out_entries = it->second;
    }
}

uint64_t WallDamageSidecar::ActiveInnerFnv1a64() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_inner_fnv1a64;
}

uint64_t WallDamageSidecar::ActiveMapBodyFnv1a64() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_map_body_fnv1a64;
}

uint64_t WallDamageSidecar::ActiveSidecarId() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_sidecar_id;
}

uint32_t WallDamageSidecar::ActiveBuildingCount() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_building_count;
}

size_t WallDamageSidecar::TotalEntryCount() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_total_entries;
}

} // namespace aio
