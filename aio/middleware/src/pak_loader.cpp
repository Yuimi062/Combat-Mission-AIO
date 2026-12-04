#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "pak_loader.h"
#include "hooks.h"
#include "source_asset_registry.h"
#include "qb_adapter.h"
#include "shadow_table.h"
#include "editor_selector.h"
#include "personnel_equipment.h"
#include "grenade_table_union.h"
#include "grenade_class5_pool_union.h"
#include "station_mortar_union.h"
#include "aio_sound_private.h"
#include "wave1_terrain_unlock.h"
#include "weather_climate_unlock.h"
#include "foliage_table_union.h"
#include "facade_style_table_union.h"
#include "roof_style_table_union.h"
#include "indep_building_runtime.h"
#include "native_table_rebase.h"
#include "log.h"
#include <fstream>
#include <sstream>
#include <cctype>
#include <cstdlib>
#include <algorithm>
#include <cmath>
#include <cstring>
#include <filesystem>
#include <initializer_list>
#include <map>
#include <set>
#include <unordered_map>

namespace aio {

// Static global empty value used as a safe return when operator[] finds no match
static const JsonValue s_null_json;

const JsonValue& JsonValue::operator[](const std::string& key) const {
    if (type == JsonType::Object) {
        for (const auto& kv : obj_val) {
            if (kv.first == key) return kv.second;
        }
    }
    return s_null_json;
}

const JsonValue& JsonValue::operator[](size_t index) const {
    if (type == JsonType::Array && index < arr_val.size()) {
        return arr_val[index];
    }
    return s_null_json;
}

// ============================================================================
// MiniJson recursive-descent parser implementation
// ============================================================================
namespace {

class JsonParser {
public:
    JsonParser(const char* src, size_t len, bool reject_duplicate_keys = true)
        : m_src(src), m_len(len), m_pos(0), m_reject_duplicate_keys(reject_duplicate_keys) {}

    bool Parse(JsonValue& out_val, std::string* out_err) {
        if (m_len >= 3 && static_cast<unsigned char>(m_src[0]) == 0xEF &&
            static_cast<unsigned char>(m_src[1]) == 0xBB &&
            static_cast<unsigned char>(m_src[2]) == 0xBF) m_pos = 3;
        SkipWhitespace();
        if (m_pos >= m_len) {
            SetError("Empty input", out_err);
            return false;
        }

        if (!ParseValue(out_val, out_err)) {
            return false;
        }

        SkipWhitespace();
        if (m_pos != m_len) {
            SetError("Trailing content after JSON value", out_err);
            return false;
        }
        return true;
    }

private:
    void SkipWhitespace() {
        while (m_pos < m_len) {
            char c = m_src[m_pos];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                m_pos++;
            } else {
                break;
            }
        }
    }

    char Peek() const {
        return (m_pos < m_len) ? m_src[m_pos] : '\0';
    }

    char Get() {
        return (m_pos < m_len) ? m_src[m_pos++] : '\0';
    }

    void SetError(const std::string& msg, std::string* out_err) {
        if (out_err) {
            *out_err = msg + " at pos " + std::to_string(m_pos);
        }
    }

    bool ParseValue(JsonValue& val, std::string* out_err) {
        SkipWhitespace();
        char c = Peek();
        if (c == '{') return ParseObject(val, out_err);
        if (c == '[') return ParseArray(val, out_err);
        if (c == '"') return ParseString(val, out_err);
        if (c == 't' || c == 'f') return ParseBool(val, out_err);
        if (c == 'n') return ParseNull(val, out_err);
        if (c == '-' || std::isdigit(static_cast<unsigned char>(c))) return ParseNumber(val, out_err);

        SetError(std::string("Unexpected character: '") + c + "'", out_err);
        return false;
    }

    bool ParseObject(JsonValue& val, std::string* out_err) {
        Get(); // consume '{'
        val.type = JsonType::Object;
        val.obj_val.clear();

        SkipWhitespace();
        if (Peek() == '}') {
            Get();
            return true;
        }

        while (m_pos < m_len) {
            SkipWhitespace();
            if (Peek() != '"') {
                SetError("Expected string key in object", out_err);
                return false;
            }

            JsonValue key_val;
            if (!ParseString(key_val, out_err)) return false;

            SkipWhitespace();
            if (Get() != ':') {
                SetError("Expected ':' after object key", out_err);
                return false;
            }

            JsonValue item_val;
            if (!ParseValue(item_val, out_err)) return false;

            if (m_reject_duplicate_keys && val.contains(key_val.str_val)) {
                SetError("Duplicate object key", out_err);
                return false;
            }

            val.obj_val.emplace_back(key_val.str_val, std::move(item_val));

            SkipWhitespace();
            char next = Peek();
            if (next == '}') {
                Get();
                return true;
            }
            if (next == ',') {
                Get();
                continue;
            }

            SetError("Expected ',' or '}' in object", out_err);
            return false;
        }

        SetError("Unterminated object", out_err);
        return false;
    }

    bool ParseArray(JsonValue& val, std::string* out_err) {
        Get(); // consume '['
        val.type = JsonType::Array;
        val.arr_val.clear();

        SkipWhitespace();
        if (Peek() == ']') {
            Get();
            return true;
        }

        while (m_pos < m_len) {
            JsonValue item_val;
            if (!ParseValue(item_val, out_err)) return false;

            val.arr_val.push_back(std::move(item_val));

            SkipWhitespace();
            char next = Peek();
            if (next == ']') {
                Get();
                return true;
            }
            if (next == ',') {
                Get();
                continue;
            }

            SetError("Expected ',' or ']' in array", out_err);
            return false;
        }

        SetError("Unterminated array", out_err);
        return false;
    }

    bool ParseString(JsonValue& val, std::string* out_err) {
        Get(); // consume '"'
        val.type = JsonType::String;
        val.str_val.clear();

        while (m_pos < m_len) {
            char c = Get();
            if (c == '"') {
                return true;
            }
            if (c == '\\') {
                if (m_pos >= m_len) break;
                char esc = Get();
                switch (esc) {
                    case '"':  val.str_val += '"'; break;
                    case '\\': val.str_val += '\\'; break;
                    case '/':  val.str_val += '/'; break;
                    case 'b':  val.str_val += '\b'; break;
                    case 'f':  val.str_val += '\f'; break;
                    case 'n':  val.str_val += '\n'; break;
                    case 'r':  val.str_val += '\r'; break;
                    case 't':  val.str_val += '\t'; break;
                    case 'u': {
                        auto read_hex4 = [&](uint32_t& code) {
                            code = 0;
                            for (int i = 0; i < 4; ++i) {
                                if (m_pos == m_len) return false;
                                const char h = Get();
                                unsigned digit;
                                if (h >= '0' && h <= '9') digit = h - '0';
                                else if (h >= 'a' && h <= 'f') digit = h - 'a' + 10;
                                else if (h >= 'A' && h <= 'F') digit = h - 'A' + 10;
                                else return false;
                                code = code * 16 + digit;
                            }
                            return true;
                        };
                        uint32_t code = 0;
                        if (!read_hex4(code)) {
                            SetError("Invalid Unicode escape", out_err);
                            return false;
                        }
                        if (code >= 0xD800 && code <= 0xDBFF) {
                            uint32_t low = 0;
                            if (m_pos + 2 > m_len || Get() != '\\' || Get() != 'u' ||
                                !read_hex4(low) || low < 0xDC00 || low > 0xDFFF) {
                                SetError("Invalid Unicode surrogate pair", out_err);
                                return false;
                            }
                            code = 0x10000 + ((code - 0xD800) << 10) + low - 0xDC00;
                        } else if (code >= 0xDC00 && code <= 0xDFFF) {
                            SetError("Unpaired Unicode surrogate", out_err);
                            return false;
                        }
                        if (code < 0x80) val.str_val += static_cast<char>(code);
                        else if (code < 0x800) {
                            val.str_val += static_cast<char>(0xC0 | (code >> 6));
                            val.str_val += static_cast<char>(0x80 | (code & 0x3F));
                        } else if (code < 0x10000) {
                            val.str_val += static_cast<char>(0xE0 | (code >> 12));
                            val.str_val += static_cast<char>(0x80 | ((code >> 6) & 0x3F));
                            val.str_val += static_cast<char>(0x80 | (code & 0x3F));
                        } else {
                            val.str_val += static_cast<char>(0xF0 | (code >> 18));
                            val.str_val += static_cast<char>(0x80 | ((code >> 12) & 0x3F));
                            val.str_val += static_cast<char>(0x80 | ((code >> 6) & 0x3F));
                            val.str_val += static_cast<char>(0x80 | (code & 0x3F));
                        }
                        break;
                    }
                    default:
                        SetError("Invalid string escape", out_err);
                        return false;
                }
            } else {
                if (static_cast<unsigned char>(c) < 0x20) {
                    SetError("Unescaped control character in string", out_err);
                    return false;
                }
                val.str_val += c;
            }
        }

        SetError("Unterminated string", out_err);
        return false;
    }

    bool ParseNumber(JsonValue& val, std::string* out_err) {
        size_t start = m_pos;
        if (Peek() == '-') Get();
        if (!std::isdigit(static_cast<unsigned char>(Peek()))) {
            SetError("Expected number digits", out_err);
            return false;
        }
        if (Peek() == '0') Get();
        else while (m_pos < m_len && std::isdigit(static_cast<unsigned char>(Peek()))) Get();
        if (Peek() == '.') {
            Get();
            if (!std::isdigit(static_cast<unsigned char>(Peek()))) {
                SetError("Expected fraction digits", out_err);
                return false;
            }
            while (m_pos < m_len && std::isdigit(static_cast<unsigned char>(Peek()))) Get();
        }
        if (Peek() == 'e' || Peek() == 'E') {
            Get();
            if (Peek() == '+' || Peek() == '-') Get();
            if (!std::isdigit(static_cast<unsigned char>(Peek()))) {
                SetError("Expected exponent digits", out_err);
                return false;
            }
            while (m_pos < m_len && std::isdigit(static_cast<unsigned char>(Peek()))) Get();
        }

        std::string num_str(m_src + start, m_pos - start);
        val.type = JsonType::Number;
        val.num_val = std::strtod(num_str.c_str(), nullptr);
        if (!std::isfinite(val.num_val)) {
            SetError("Number outside supported range", out_err);
            return false;
        }
        return true;
    }

    bool ParseBool(JsonValue& val, std::string* out_err) {
        if (m_len - m_pos >= 4 && strncmp(m_src + m_pos, "true", 4) == 0) {
            m_pos += 4;
            val.type = JsonType::Bool;
            val.bool_val = true;
            return true;
        }
        if (m_len - m_pos >= 5 && strncmp(m_src + m_pos, "false", 5) == 0) {
            m_pos += 5;
            val.type = JsonType::Bool;
            val.bool_val = false;
            return true;
        }
        SetError("Expected boolean literal", out_err);
        return false;
    }

    bool ParseNull(JsonValue& val, std::string* out_err) {
        if (m_len - m_pos >= 4 && strncmp(m_src + m_pos, "null", 4) == 0) {
            m_pos += 4;
            val.type = JsonType::Null;
            return true;
        }
        SetError("Expected null literal", out_err);
        return false;
    }

    const char* m_src;
    size_t m_len;
    size_t m_pos;
    bool m_reject_duplicate_keys;
};

} // namespace

bool JsonValue::Parse(const std::string& json_text, JsonValue& out_value,
                      std::string* out_err, bool reject_duplicate_keys) {
    JsonParser parser(json_text.data(), json_text.size(), reject_duplicate_keys);
    return parser.Parse(out_value, out_err);
}

// ============================================================================
// PakLoader business loading implementation
// ============================================================================

namespace {
bool IsUnsignedInteger(const JsonValue& value, uint32_t minimum = 0,
                       uint32_t maximum = UINT32_MAX) {
    return value.is_number() && std::isfinite(value.as_double()) &&
           value.as_double() >= minimum && value.as_double() <= maximum &&
           std::floor(value.as_double()) == value.as_double();
}
}

bool PakLoader::ReadFileToString(const std::string& path, std::string& out_content) {
    std::ifstream file(path, std::ios::in | std::ios::binary);
    if (!file.is_open()) {
        return false;
    }
    std::ostringstream ss;
    ss << file.rdbuf();
    out_content = ss.str();
    return true;
}

bool PakLoader::LoadRegistryFile(const std::string& registry_path, std::vector<InstalledPackEntry>& out_packs) {
    std::string content;
    if (!ReadFileToString(registry_path, content)) {
        AIO_LOG_WARN("[PakLoader] Pack registry not found: %s", registry_path.c_str());
        return false;
    }

    JsonValue root;
    std::string err;
    if (!JsonValue::Parse(content, root, &err)) {
        AIO_LOG_ERROR("[PakLoader] Failed to parse pack registry JSON: %s (%s)", registry_path.c_str(), err.c_str());
        return false;
    }

    const JsonValue& installed = root["installed_packs"];
    if (!installed.is_array()) {
        AIO_LOG_ERROR("[PakLoader] Registry has invalid or missing 'installed_packs' array: %s", registry_path.c_str());
        return false;
    }

    for (size_t i = 0; i < installed.size(); ++i) {
        const JsonValue& p = installed[i];
        InstalledPackEntry entry;
        entry.pack_id = p["pack_id"].as_string();
        entry.pack_version = p["pack_version"].as_string();
        entry.install_path = p["install_path"].as_string();
        entry.asset_path = p["asset_path"].as_string();
        entry.enabled = p["enabled"].as_bool();

        const JsonValue& range = p["token_range"];
        if (range.is_array() && range.size() == 2 &&
            IsUnsignedInteger(range[0], NATIVE_STACK_GUARD_LIMIT, 65535) &&
            IsUnsignedInteger(range[1], NATIVE_STACK_GUARD_LIMIT, 65535)) {
            entry.token_start = range[0].as_uint32();
            entry.token_end = range[1].as_uint32();
        } else {
            entry.token_start = 0;
            entry.token_end = 0;
        }

        if (entry.enabled && (entry.pack_id.empty() || entry.install_path.empty() ||
            entry.token_start == 0 || entry.token_start > entry.token_end)) {
            AIO_LOG_ERROR("[PakLoader] Enabled registry entry %zu has invalid identity/path/token range", i);
            return false;
        }

        out_packs.push_back(entry);
    }

    return true;
}

bool PakLoader::ParseManifest(const std::string& manifest_path, PackManifest& out_manifest) {
    std::string content;
    if (!ReadFileToString(manifest_path, content)) {
        AIO_LOG_ERROR("[PakLoader] Failed to read manifest file: %s", manifest_path.c_str());
        return false;
    }

    JsonValue root;
    std::string err;
    if (!JsonValue::Parse(content, root, &err)) {
        AIO_LOG_ERROR("[PakLoader] Failed to parse manifest JSON: %s (%s)", manifest_path.c_str(), err.c_str());
        return false;
    }

    out_manifest.pack_id = root["pack_id"].as_string();
    out_manifest.pack_version = root["pack_version"].as_string();
    out_manifest.db_schema_version = root["db_schema_version"].as_string();

    const JsonValue& target_host = root["target_host"];
    out_manifest.target_title = target_host["title"].as_string();
    out_manifest.target_executable = target_host["executable"].as_string();
    out_manifest.target_version_exact = target_host["version_exact"].as_string();

    const JsonValue& source = root["source"];
    out_manifest.source_title = source["title"].as_string();
    if (root.contains("runtime_content_status")) {
        if (!root["runtime_content_status"].is_string()) {
            AIO_LOG_ERROR("[PakLoader] Invalid runtime_content_status in %s", manifest_path.c_str());
            return false;
        }
        out_manifest.runtime_content_status = root["runtime_content_status"].as_string();
    }
    if (root.contains("content_domains")) {
        const JsonValue& domains = root["content_domains"];
        if (!domains.is_object()) {
            AIO_LOG_ERROR("[PakLoader] Invalid content_domains in %s", manifest_path.c_str());
            return false;
        }
        if (domains.contains("vehicle_definitions")) {
            const JsonValue& vehicles = domains["vehicle_definitions"];
            if (!vehicles.is_object() || !vehicles.contains("status") ||
                !vehicles["status"].is_string()) {
                AIO_LOG_ERROR("[PakLoader] Invalid content_domains.vehicle_definitions in %s", manifest_path.c_str());
                return false;
            }
            out_manifest.vehicle_definition_status = vehicles["status"].as_string();
        }
        if (domains.contains("wave1_map_assets")) {
            const JsonValue& w1 = domains["wave1_map_assets"];
            if (!w1.is_object() || !w1.contains("status") || !w1["status"].is_string()) {
                AIO_LOG_ERROR("[PakLoader] Invalid content_domains.wave1_map_assets in %s", manifest_path.c_str());
                return false;
            }
            const std::string status = w1["status"].as_string();
            if (status == "declared_and_shipped") {
                if (!w1.contains("schema") || !w1["schema"].is_string() ||
                    w1["schema"].as_string() != "aio.wave1-map-terrain-unlock.v1" ||
                    !w1.contains("document") || !w1["document"].is_string() ||
                    w1["document"].as_string().empty()) {
                    AIO_LOG_ERROR("[PakLoader] Incomplete content_domains.wave1_map_assets in %s", manifest_path.c_str());
                    return false;
                }
                out_manifest.has_wave1_map_assets = true;
            } else if (status != "not_produced") {
                AIO_LOG_ERROR("[PakLoader] Unsupported content_domains.wave1_map_assets status '%s' in %s",
                              status.c_str(), manifest_path.c_str());
                return false;
            }
        }
        if (domains.contains("wave2_foliage_assets")) {
            const JsonValue& w2 = domains["wave2_foliage_assets"];
            if (!w2.is_object() || !w2.contains("status") || !w2["status"].is_string()) {
                AIO_LOG_ERROR("[PakLoader] Invalid content_domains.wave2_foliage_assets in %s", manifest_path.c_str());
                return false;
            }
            const std::string status = w2["status"].as_string();
            if (status == "declared_and_shipped") {
                if (!w2.contains("schema") || !w2["schema"].is_string() ||
                    w2["schema"].as_string() != "aio.wave2-foliage-union.v1" ||
                    !w2.contains("document") || !w2["document"].is_string() ||
                    w2["document"].as_string().empty()) {
                    AIO_LOG_ERROR("[PakLoader] Incomplete content_domains.wave2_foliage_assets in %s", manifest_path.c_str());
                    return false;
                }
                out_manifest.has_wave2_foliage_assets = true;
            } else if (status != "not_produced") {
                AIO_LOG_ERROR("[PakLoader] Unsupported content_domains.wave2_foliage_assets status '%s' in %s",
                              status.c_str(), manifest_path.c_str());
                return false;
            }
        }
        if (domains.contains("weather_climate")) {
            const JsonValue& wc = domains["weather_climate"];
            if (!wc.is_object() || !wc.contains("status") || !wc["status"].is_string()) {
                AIO_LOG_ERROR("[PakLoader] Invalid content_domains.weather_climate in %s", manifest_path.c_str());
                return false;
            }
            const std::string status = wc["status"].as_string();
            if (status == "declared_and_shipped") {
                if (!wc.contains("schema") || !wc["schema"].is_string() ||
                    wc["schema"].as_string() != "aio.weather-climate-unlock.v1" ||
                    !wc.contains("document") || !wc["document"].is_string() ||
                    wc["document"].as_string().empty()) {
                    AIO_LOG_ERROR("[PakLoader] Incomplete content_domains.weather_climate in %s", manifest_path.c_str());
                    return false;
                }
                out_manifest.has_weather_climate = true;
            } else if (status != "not_produced") {
                AIO_LOG_ERROR("[PakLoader] Unsupported content_domains.weather_climate status '%s' in %s",
                              status.c_str(), manifest_path.c_str());
                return false;
            }
        }
        if (domains.contains("wave3_building_assets")) {
            const JsonValue& w3 = domains["wave3_building_assets"];
            if (!w3.is_object() || !w3.contains("status") || !w3["status"].is_string()) {
                AIO_LOG_ERROR("[PakLoader] Invalid content_domains.wave3_building_assets in %s", manifest_path.c_str());
                return false;
            }
            const std::string status = w3["status"].as_string();
            if (status == "declared_and_shipped") {
                if (!w3.contains("schema") || !w3["schema"].is_string() ||
                    w3["schema"].as_string() != "aio.wave3-facade-style-union.v1" ||
                    !w3.contains("document") || !w3["document"].is_string() ||
                    w3["document"].as_string().empty()) {
                    AIO_LOG_ERROR("[PakLoader] Incomplete content_domains.wave3_building_assets in %s", manifest_path.c_str());
                    return false;
                }
                out_manifest.has_wave3_building_assets = true;
                if (w3.contains("roof_document")) {
                    if (!w3["roof_document"].is_string() || w3["roof_document"].as_string().empty() ||
                        !w3.contains("roof_crosswalk_id") || !w3["roof_crosswalk_id"].is_string() ||
                        w3["roof_crosswalk_id"].as_string().empty()) {
                        AIO_LOG_ERROR("[PakLoader] Incomplete roof_document metadata in wave3_building_assets of %s",
                                      manifest_path.c_str());
                        return false;
                    }
                    out_manifest.has_wave3_roof_union = true;
                }
            } else if (status != "not_produced") {
                AIO_LOG_ERROR("[PakLoader] Unsupported content_domains.wave3_building_assets status '%s' in %s",
                              status.c_str(), manifest_path.c_str());
                return false;
            }
        }
        if (domains.contains("wave3_indep_building_assets")) {
            const JsonValue& w3i = domains["wave3_indep_building_assets"];
            if (!w3i.is_object() || !w3i.contains("status") || !w3i["status"].is_string()) {
                AIO_LOG_ERROR("[PakLoader] Invalid content_domains.wave3_indep_building_assets in %s", manifest_path.c_str());
                return false;
            }
            const std::string status = w3i["status"].as_string();
            if (status == "declared_and_shipped") {
                if (!w3i.contains("schema") || !w3i["schema"].is_string() ||
                    w3i["schema"].as_string() != "aio.wave3-indep-building-assets.v1" ||
                    !w3i.contains("pack_path") || !w3i["pack_path"].is_string() ||
                    w3i["pack_path"].as_string().empty()) {
                    AIO_LOG_ERROR("[PakLoader] Incomplete content_domains.wave3_indep_building_assets in %s", manifest_path.c_str());
                    return false;
                }
                out_manifest.has_wave3_indep_building_assets = true;
                out_manifest.wave3_indep_building_archive = w3i["pack_path"].as_string();
                if (w3i.contains("capabilities_document")) {
                    if (!w3i["capabilities_document"].is_string() ||
                        w3i["capabilities_document"].as_string().empty()) {
                        AIO_LOG_ERROR("[PakLoader] Invalid capabilities_document in wave3_indep_building_assets of %s",
                                      manifest_path.c_str());
                        return false;
                    }
                    out_manifest.wave3_indep_capabilities_document =
                        w3i["capabilities_document"].as_string();
                }
                if (w3i.contains("supported_indep_ids") && w3i["supported_indep_ids"].is_array()) {
                    for (const JsonValue& v : w3i["supported_indep_ids"].arr_val) {
                        if (!v.is_number()) {
                            AIO_LOG_ERROR("[PakLoader] Non-numeric supported_indep_ids entry in %s",
                                          manifest_path.c_str());
                            return false;
                        }
                    }
                }
            } else if (status != "not_produced") {
                AIO_LOG_ERROR("[PakLoader] Unsupported content_domains.wave3_indep_building_assets status '%s' in %s",
                              status.c_str(), manifest_path.c_str());
                return false;
            }
        }
    }

    const JsonValue& token_alloc = root["token_allocations"]["formation_token_range"];
    if (!IsUnsignedInteger(token_alloc["start"], NATIVE_STACK_GUARD_LIMIT, 65535) ||
        !IsUnsignedInteger(token_alloc["end"], NATIVE_STACK_GUARD_LIMIT, 65535)) {
        AIO_LOG_ERROR("[PakLoader] Manifest has invalid formation token range: %s", manifest_path.c_str());
        return false;
    }
    out_manifest.token_start = token_alloc["start"].as_uint32();
    out_manifest.token_end = token_alloc["end"].as_uint32();

    auto parse_pool_base = [&](const JsonValue& value, const char* label) -> bool {
        if (!IsUnsignedInteger(value, 1, 0x7FFFu)) {
            AIO_LOG_ERROR("[PakLoader] Manifest has invalid %s (expected 1..32767): %s",
                          label, manifest_path.c_str());
            return false;
        }
        const uint32_t parsed = value.as_uint32();
        if (out_manifest.has_pool_token_base && out_manifest.pool_token_base != parsed) {
            AIO_LOG_ERROR("[PakLoader] Manifest declares conflicting %s (%u vs %u): %s",
                          label, out_manifest.pool_token_base, parsed, manifest_path.c_str());
            return false;
        }
        out_manifest.pool_token_base = parsed;
        out_manifest.has_pool_token_base = true;
        return true;
    };
    const JsonValue& token_allocs = root["token_allocations"];
    if (token_allocs.is_object() && token_allocs.contains("pool_token_base") &&
        !token_allocs["pool_token_base"].is_null()) {
        if (!parse_pool_base(token_allocs["pool_token_base"], "token_allocations.pool_token_base")) {
            return false;
        }
    }
    if (root.contains("pool_token_base") && !root["pool_token_base"].is_null()) {
        if (!parse_pool_base(root["pool_token_base"], "pool_token_base")) {
            return false;
        }
    }

    const JsonValue& caps = root["capabilities"];
    if (caps.is_array()) {
        for (size_t i = 0; i < caps.size(); ++i) {
            if (!caps[i].is_object() || !caps[i].contains("cap_id") ||
                !caps[i]["cap_id"].is_string() ||
                caps[i]["cap_id"].as_string().empty()) {
                AIO_LOG_ERROR("[PakLoader] Manifest capability %zu has no cap_id in %s", i,
                              manifest_path.c_str());
                return false;
            }
            out_manifest.capabilities.push_back(caps[i]["cap_id"].as_string());
            // This runtime has no capability adapter for any family. "ported" is
            // the only status that claims runtime behaviour, so it is the one a
            // pack cannot declare here; a refused declaration is not silently
            // downgraded to "listed only".
            if (caps[i].contains("status") && caps[i]["status"].is_string() &&
                caps[i]["status"].as_string() == "ported") {
                AIO_LOG_ERROR("[PakLoader] Manifest declares capability '%s' as ported; this "
                              "runtime implements no capability adapter, so the pack cannot be "
                              "loaded as if it did", caps[i]["cap_id"].as_string().c_str());
                return false;
            }
        }
    }

    const JsonValue& summary = root["content_summary"];
    out_manifest.formation_count = summary["formation_count"].as_uint32();


    if (root.contains("runtime_support_requirements")) {
        const JsonValue& reqs = root["runtime_support_requirements"];
        if (!reqs.is_array()) {
            AIO_LOG_ERROR("[PakLoader] Manifest runtime_support_requirements is not an array: %s",
                          manifest_path.c_str());
            return false;
        }
        for (size_t i = 0; i < reqs.size(); ++i) {
            const JsonValue& req = reqs[i];
            if (!req.is_object() || !req.contains("feature") || !req["feature"].is_string()) {
                AIO_LOG_ERROR("[PakLoader] Manifest runtime_support_requirements[%zu] is malformed: %s",
                              i, manifest_path.c_str());
                return false;
            }
            if (req.contains("required_host_version")) {
                if (!req["required_host_version"].is_string() ||
                    req["required_host_version"].as_string() != out_manifest.target_version_exact) {
                    AIO_LOG_ERROR("[PakLoader] Manifest runtime_support_requirements[%zu] host version mismatch",
                                  i);
                    return false;
                }
            }
            const std::string& feature = req["feature"].as_string();
            const bool is_tow2b_domain =
                req.contains("domain") && req["domain"].is_string() &&
                req["domain"].as_string() == "ammo_class38" &&
                req.contains("dispatch_index") && req["dispatch_index"].is_number() &&
                req["dispatch_index"].as_uint32() == 27u;
            if (feature == "tow2b_class27_efp" || is_tow2b_domain) {
                out_manifest.requires_tow2b_class27_repair = true;
                if (req.contains("child_persistent_key_crosscheck") &&
                    !req["child_persistent_key_crosscheck"].is_null()) {
                    if (!IsUnsignedInteger(req["child_persistent_key_crosscheck"],
                                           1u, UINT32_MAX)) {
                        AIO_LOG_ERROR("[PakLoader] Manifest runtime_support_requirements[%zu] "
                                      "has invalid child_persistent_key_crosscheck",
                                      i);
                        return false;
                    }
                    out_manifest.has_tow2b_child_persistent_key_crosscheck = true;
                    out_manifest.tow2b_child_persistent_key_crosscheck =
                        req["child_persistent_key_crosscheck"].as_uint32();
                }
            }
        }
    }
    const JsonValue& runtime_tables = root["runtime_tables"];
    if (!root.contains("runtime_tables") || !runtime_tables.is_object()) {
        AIO_LOG_ERROR("[PakLoader] Manifest has no runtime_tables object: %s",
                      manifest_path.c_str());
        return false;
    }
    if (!runtime_tables.contains("path") || !runtime_tables["path"].is_string() ||
        runtime_tables["path"].as_string() != binary_pack::RuntimeTablesRelativePath()) {
        AIO_LOG_ERROR("[PakLoader] runtime_tables.path is missing or not %s: %s",
                      binary_pack::RuntimeTablesRelativePath(), manifest_path.c_str());
        return false;
    }
    if (!runtime_tables.contains("format") || !runtime_tables["format"].is_string() ||
        runtime_tables["format"].as_string() != "aio.runtime-tables.v1") {
        AIO_LOG_ERROR("[PakLoader] runtime_tables.format is not aio.runtime-tables.v1: %s",
                      manifest_path.c_str());
        return false;
    }
    if (!IsUnsignedInteger(runtime_tables["layout_version"], kCanonicalLayoutVersion,
                           kCanonicalLayoutVersion) ||
        !IsUnsignedInteger(runtime_tables["host_abi"], binary_pack::kHostAbiX86,
                           binary_pack::kHostAbiX86)) {
        AIO_LOG_ERROR("[PakLoader] runtime_tables layout_version/host_abi is missing or unsupported: %s",
                      manifest_path.c_str());
        return false;
    }
    if (!runtime_tables.contains("host_profile") || !runtime_tables["host_profile"].is_string() ||
        runtime_tables["host_profile"].as_string() != "CMSF2 v2.13") {
        AIO_LOG_ERROR("[PakLoader] runtime_tables.host_profile is not CMSF2 v2.13: %s",
                      manifest_path.c_str());
        return false;
    }
    if (!runtime_tables.contains("source_title") || !runtime_tables["source_title"].is_string() ||
        runtime_tables["source_title"].as_string().empty() ||
        runtime_tables["source_title"].as_string() != out_manifest.source_title) {
        AIO_LOG_ERROR("[PakLoader] runtime_tables.source_title does not match manifest source.title: %s",
                      manifest_path.c_str());
        return false;
    }
    out_manifest.has_runtime_tables = true;
    out_manifest.runtime_tables_path = runtime_tables["path"].as_string();
    out_manifest.runtime_tables_format = runtime_tables["format"].as_string();
    out_manifest.runtime_tables_layout_version = runtime_tables["layout_version"].as_uint32();
    out_manifest.runtime_tables_host_abi = runtime_tables["host_abi"].as_uint32();
    out_manifest.runtime_tables_host_profile = runtime_tables["host_profile"].as_string();
    out_manifest.runtime_tables_source_title = runtime_tables["source_title"].as_string();

    return true;
}

















struct ShippedKeyStore {
    const std::set<std::string>* stems;
};

static bool ShippedKeyExists(const char* key, void* user) {
    const ShippedKeyStore* store = static_cast<const ShippedKeyStore*>(user);
    return store->stems->count(key) != 0;
}

static void CollectServedKey(const char* key, void* user) {
    static_cast<std::set<std::string>*>(user)->insert(key);
}

bool PakLoader::LoadPrivateSoundDefinitions(const std::string& pack_dir,
                                            PackManifest& manifest) {
    const std::filesystem::path path =
        std::filesystem::path(pack_dir) / "assets" / "sounds" / "sound_definitions.txt";
    std::error_code ec;
    if (!std::filesystem::exists(path, ec)) {
        if (ec) {
            AIO_LOG_ERROR("[PakLoader] Cannot inspect sound definitions path: %s",
                          path.string().c_str());
            return false;
        }
        // A pack that ships no private sound definition registers nothing; the
        // native definition table stays exactly as shipped.
        return true;
    }
    std::string content;
    if (!ReadFileToString(path.string(), content)) {
        AIO_LOG_ERROR("[PakLoader] Cannot read sound definitions: %s", path.string().c_str());
        return false;
    }
    aio::PrivateSoundRegistrationSummary summary{};
    std::string error;
    // Every definition must actually be served by a shipped file, and every
    // shipped file must be a key the dispatcher really probes.
    //
    // The consumption key is not a directory-wide count: aio::DispatchPrivateSound
    // probes exactly the keys built from one definition's registered name
    // (aio_sound_private.cpp, the row->state block):
    //   * the bare key   "<name>"      -- served when it exists and "<name> 0"
    //                                     does not;
    //   * numbered keys  "<name> <n>"  -- n = 0,1,2,... counted by the engine
    //                                     store test until the first gap (bounded
    //                                     at 0x7FFF), then one is chosen at random.
    // So a definition with neither the bare key nor "<name> 0" can never emit
    // audio, and a numbered file past the first gap is unreachable. Both are a
    // pack claiming delivery it does not ship, and a .wav whose stem is not one
    // of these exact keys belongs to no definition at all. All three are refused
    // instead of being counted.
    //
    // This check runs BEFORE registration on purpose. Registration mutates the
    // module's process-wide definition set, and the set has no per-batch undo, so
    // a pack refused here must not have registered anything: otherwise its ids
    // stay served for later packs (and for the running game) while the content
    // that referenced them was dropped. The line shape is the one
    // aio::LoadPrivateSoundDefinitionText defines (CRLF stripped, '#' and empty
    // lines skipped, exactly six tab fields); its authoritative validation of
    // params, id domain and conflicts still runs afterwards and is all-or-
    // nothing on its own.
    //
    // Scope: this only proves the pack carries the bytes. It says nothing about
    // whether the engine can see them. aio::DispatchPrivateSound resolves a key
    // through the engine's own store test (aio_sound_private.cpp StoreHas ->
    // FUN_0068EE90) against the Data index, and never reads a pack directory, so
    // the shipped files must also be installed where that index looks — the
    // pack's z_aio_*.brz archive copied to Data, or an equivalent loose copy.
    // The archive declaration is therefore still required delivery, not a
    // redundant convenience; a pack that passes this check is complete, not
    // proven audible.
    const std::filesystem::path sounds_dir =
        std::filesystem::path(pack_dir) / "assets" / "sounds";
    std::set<std::string> shipped_stems;
    {
        // Errors are reported from the call that produced them: an increment
        // failure ends the enumeration, so it must be checked after the loop and
        // not only inside the body, and an entry query failure is an error, never
        // "this entry is not a file".
        std::error_code enumerate_error;
        const std::filesystem::directory_iterator end;
        std::filesystem::directory_iterator it(sounds_dir, enumerate_error);
        if (enumerate_error) {
            AIO_LOG_ERROR("[PakLoader] Cannot open sound asset directory (%s): %s",
                          sounds_dir.string().c_str(), enumerate_error.message().c_str());
            return false;
        }
        for (; it != end; it.increment(enumerate_error)) {
            if (enumerate_error) break;
            std::error_code entry_error;
            const bool regular = it->is_regular_file(entry_error);
            if (entry_error) {
                AIO_LOG_ERROR("[PakLoader] Cannot inspect sound entry %s: %s",
                              it->path().string().c_str(), entry_error.message().c_str());
                return false;
            }
            if (!regular) continue;
            const std::filesystem::path& file = it->path();
            if (file.extension() != ".wav") continue;
            shipped_stems.insert(file.stem().string());
        }
        if (enumerate_error) {
            AIO_LOG_ERROR("[PakLoader] Enumerating sound assets stopped early (%s): %s",
                          sounds_dir.string().c_str(), enumerate_error.message().c_str());
            return false;
        }
    }

    std::set<std::string> served_stems;
    size_t definitions_without_delivery = 0;
    std::string first_without_delivery;
    size_t definition_lines = 0;
    {
        size_t line_start = 0;
        while (line_start < content.size()) {
            size_t line_end = line_start;
            while (line_end < content.size() && content[line_end] != '\n') ++line_end;
            size_t length = line_end - line_start;
            const char* line = content.data() + line_start;
            line_start = line_end + 1;
            if (length != 0 && line[length - 1] == '\r') --length;
            if (length == 0 || line[0] == '#') continue;
            // Six tab-separated fields, the name is the last one (it may contain
            // spaces but no tab, so a seventh field is a format error here too).
            const char* name = nullptr;
            size_t name_length = 0;
            size_t tabs = 0;
            for (size_t i = 0; i < length; ++i) {
                if (line[i] != '\t') continue;
                if (++tabs == 5) name = line + i + 1;
                if (tabs > 5) break;
            }
            if (tabs != 5 || name == nullptr) {
                AIO_LOG_ERROR("[PakLoader] Sound definition line does not have six tab-separated "
                              "fields: %s", path.string().c_str());
                return false;
            }
            name_length = static_cast<size_t>((line + length) - name);
            if (name_length == 0 || name_length >= aio::kPrivateSoundNameBytes) {
                AIO_LOG_ERROR("[PakLoader] Sound definition name does not fit the %zu-byte "
                              "definition window: %s", aio::kPrivateSoundNameBytes,
                              path.string().c_str());
                return false;
            }
            const std::string definition_name(name, name_length);
            ++definition_lines;
            // The key rule is aio::ProbePrivateSoundVariants -- the same function
            // the runtime dispatcher calls -- with the pack's shipped files as
            // the existence store. Nothing here restates the rule: the helper
            // decides what is served and reports every served key through the
            // sink, so load-time verification cannot drift from dispatch.
            ShippedKeyStore shipped{&shipped_stems};
            const int variants = aio::ProbePrivateSoundVariants(
                definition_name.c_str(), &ShippedKeyExists, &shipped,
                &CollectServedKey, &served_stems);
            if (variants == -2 && definitions_without_delivery++ == 0) {
                first_without_delivery = definition_name;
            }
        }
    }
    if (definition_lines == 0) {
        AIO_LOG_ERROR("[PakLoader] Sound definitions document carries no definition: %s",
                      path.string().c_str());
        return false;
    }
    if (definitions_without_delivery != 0) {
        AIO_LOG_ERROR("[PakLoader] %zu private sound definition(s) ship no key the dispatcher "
                      "probes (first: '%s' needs either '<name>.wav' or '<name> 0.wav'): %s",
                      definitions_without_delivery, first_without_delivery.c_str(),
                      sounds_dir.string().c_str());
        return false;
    }
    size_t unreachable_files = 0;
    std::string first_unreachable_file;
    for (const std::string& stem : shipped_stems) {
        if (served_stems.count(stem) != 0) continue;
        ++unreachable_files;
        if (first_unreachable_file.empty()) first_unreachable_file = stem;
    }
    if (unreachable_files != 0) {
        AIO_LOG_ERROR("[PakLoader] %zu shipped .wav file(s) are not a key any dispatcher probe can "
                      "reach (first: '%s'): a numbered key must start at '<name> 0.wav' and stay "
                      "consecutive, and a bare '<name>.wav' is only served when no numbered "
                      "sibling exists; %s",
                      unreachable_files, first_unreachable_file.c_str(),
                      sounds_dir.string().c_str());
        return false;
    }
    // Proven delivered: now register. This is the only step that changes the
    // module's process-wide set, and it is all-or-nothing on its own, so a refusal
    // above leaves no definition behind for this pack or any later one.
    if (!aio::LoadPrivateSoundDefinitionText(content.data(), content.size(), &summary, &error)) {
        AIO_LOG_ERROR("[PakLoader] Sound definitions refused (%s): %s", path.string().c_str(),
                      error.c_str());
        return false;
    }
    const size_t delivered_files = served_stems.size();
    // The engine's store index did not change, but every cached bare/numbered
    // probe answer was resolved against the previous definition set.
    aio::InvalidatePrivateSoundCache();
    manifest.sound_definition_count = static_cast<uint32_t>(summary.definitions);
    manifest.sound_definition_file_count = static_cast<uint32_t>(delivered_files);
    AIO_LOG_INFO("[PakLoader] Private sound definitions from %s: %zu definition(s) registered "
                 "(%zu new, %zu already present), %zu delivered .wav file(s), every definition "
                 "served by its own dispatch key; native rows and the state cache are untouched. "
                 "The bytes are shipped with the pack; the engine store only sees them once the "
                 "pack's sound archive (or an equivalent loose copy) is installed under Data",
                 path.string().c_str(), summary.definitions, summary.added,
                 summary.already_present, delivered_files);
    return true;
}

// Construction-order dependency, stated plainly: the equipment registry is a
// function-local static too, and function-local statics are destroyed in reverse
// construction order. Cleanup() (called from ~PakLoader) clears that registry, so
// the registry has to OUTLIVE this object. Constructing it here, before this
// PakLoader's own static is registered, means the registry's destruction is
// registered first and therefore runs last: at teardown PakLoader::Cleanup still
// sees a live registry instead of an already-destroyed map.
//
// The body only default-constructs empty containers - no IO, no logging, no table
// building - and nothing in personnel_equipment refers back to PakLoader, so this
// cannot re-enter the singleton.
PakLoader::PakLoader() {
    (void)PersonnelEquipmentRegistry::Instance();
}

void PakLoader::Cleanup() {
    // The equipment registry is scoped to the pack set being torn down, exactly
    // like the manifests below: aliases, template bindings, crew-slot identities
    // and the smallarm row limit all describe rows this load registered. It is
    // cleared here, at the head of the teardown, so an alias can never outlive
    // the rows it names. This deliberately does not touch any ShadowTable
    // vector: a failed load calls ShadowTable::Cleanup() right after this, and
    // once the install phase has handed a prepared payload to the host nothing
    // in this function invalidates it.
    // Lifecycle order: clear UnitView image cache and runtime entity provenance
    // maps BEFORE clearing SourceAssetRegistry so no live entity or cached
    // view can outlive immutable asset profile pointers.
    ResetUnitViewImageCache();
    ResetRuntimeEntityProvenance();
    SourceAssetRegistry::Instance().Clear();
    PersonnelEquipmentRegistry::Instance().Clear();
    m_open_runtime_tables.clear();
    m_derived_plan.clear();
    m_derived_spans.clear();
    m_pending_personnel_packs.clear();
    m_pending_crew_templates.clear();
    m_pending_crew_slot_identities.clear();
    m_pending_equipment.clear();
    m_allocated_ranges.clear();
    m_purchase_categories.clear();
    m_purchase_entries.clear();
    m_single_vehicle_membership.clear();
    m_single_vehicle_cell_routes.clear();
    m_specialist_teams_membership.clear();
    m_specialist_teams_cell_routes.clear();
    // The private sound definitions belong to the pack set being unloaded; the
    // module keeps its hook state (owned by the hook installer) but serves no id.
    aio::ResetPrivateSoundDefinitions();
}


bool PakLoader::BindStationDescriptorRows() {
    if (!ShadowTable::Instance().BindStationDescriptorReferences()) return false;
    AIO_LOG_INFO("[PakLoader] Station descriptor binding rewrote %zu vehicle field(s)",
                 ShadowTable::Instance().StationDescriptorBoundReferenceCount());
    return true;
}

bool PakLoader::PrepareMortarProfileUnion() {
    auto& table = ShadowTable::Instance();
    // (source_title, source Ammo id) -> the private Ammo row this load
    // registered. The pair comes from the Ammo producer's explicit
    // `source_ammo_id` declaration on each converted row: the host id and the
    // row's +0x10 token are both reassigned by the conversion, so neither can
    // recover the source ordinal. A row that declares no source id contributes
    // no binding, and a profile slot that still cannot resolve refuses the load
    // (it never falls back to the document's preview id).
    std::map<std::pair<std::string, uint32_t>, uint32_t> by_identity;
    size_t mapped = 0;
    size_t shared_identical = 0;
    for (const auto& manifest : m_loaded_manifests) {
        for (const auto& source_pair : manifest.ammo_source_ids) {
            const uint32_t host_ammo_id = source_pair.first;
            const uint32_t source_ammo_id = source_pair.second;
            if (source_ammo_id == 0 || table.FindNativeAmmoRowById(host_ammo_id) == nullptr) {
                continue;
            }
            const auto identity = std::make_pair(manifest.source_title, source_ammo_id);
            const auto existing = by_identity.find(identity);
            if (existing == by_identity.end()) {
                by_identity.emplace(identity, host_ammo_id);
                ++mapped;
                continue;
            }
            if (existing->second == host_ammo_id) continue;
            // Two packs of one title registering the same source identity must
            // carry the same converted row; otherwise the profile would depend
            // on which pack won the load order, which the union contract
            // forbids. Identical rows collapse to the lower id deterministically.
            const auto* first = table.FindNativeAmmoRowById(existing->second);
            const auto* second = table.FindNativeAmmoRowById(host_ammo_id);
            if (first == nullptr || second == nullptr ||
                std::memcmp(first->bytes.data(), second->bytes.data(),
                            sizeof(AmmoNativeRecord_108B)) != 0) {
                AIO_LOG_ERROR("[PakLoader] Source Ammo %u of title '%s' maps to two "
                              "different converted rows (%u and %u); the mortar Ammo "
                              "resolver has no load-order-independent answer",
                              source_ammo_id, manifest.source_title.c_str(),
                              existing->second, host_ammo_id);
                return false;
            }
            if (host_ammo_id < existing->second) existing->second = host_ammo_id;
            ++shared_identical;
        }
    }
    MortarProfileUnion::Instance().SetAmmoResolver(
        [by_identity](const std::string& source_title, uint32_t source_ammo_id,
                      uint32_t& union_ammo_id) -> bool {
            const auto it = by_identity.find(std::make_pair(source_title, source_ammo_id));
            if (it == by_identity.end()) return false;
            union_ammo_id = it->second;
            return true;
        });
    std::string error;
    if (!MortarProfileUnion::Instance().PrepareUnionRows(&error)) {
        AIO_LOG_ERROR("[PakLoader] Mortar profile preparation failed: %s", error.c_str());
        return false;
    }
    const MortarProfileStats stats = MortarProfileUnion::Instance().Stats();
    AIO_LOG_INFO("[PakLoader] Mortar profiles: %zu private profile(s), %zu union row(s), "
                 "%zu converted Ammo binding(s) resolved, %zu native Ammo binding(s), "
                 "%zu source Ammo identity mapping(s) (%zu shared identical row(s))",
                 stats.private_rows, stats.union_rows, stats.resolved_ammo_bindings,
                 stats.native_ammo_bindings, mapped, shared_identical);
    return true;
}

bool PakLoader::BindStationMortarRows() {
    auto& table = ShadowTable::Instance();
    const size_t row_count = table.GetStationDescriptorSourceRowCount();
    size_t bound = 0;
    size_t native_rows = 0;
    for (size_t i = 0; i < row_count; ++i) {
        const auto* row = table.GetStationDescriptorSourceRow(i);
        uint8_t* payload = table.GetMutableStationDescriptorPayload(i);
        if (row == nullptr || payload == nullptr) {
            AIO_LOG_ERROR("[PakLoader] Station descriptor row %zu disappeared before the "
                          "class-3 mortar binding", i);
            return false;
        }
        if (ShadowTable::StationPayloadClass(payload) != 3) continue;
        uint32_t value = 0;
        std::memcpy(&value, payload + STATION_DESCRIPTOR_PAYLOAD_PARAM_OFFSET,
                    sizeof(value));
        if (value < MORTAR_PROFILE_NATIVE_ROWS) {
            if (row->has_mortar_profile_binding) {
                AIO_LOG_ERROR("[PakLoader] Station descriptor %s:%u class-3 payload names "
                              "native profile row %u but also declares a private profile "
                              "binding %u",
                              row->source_title.c_str(), row->source_descriptor_id, value,
                              row->mortar_source_profile_id);
                return false;
            }
            ++native_rows;
            continue;
        }
        if (!row->has_mortar_profile_binding) {
            AIO_LOG_ERROR("[PakLoader] Station descriptor %s:%u class-3 payload 0x%08X is "
                          "neither a native profile row nor a bound private reference; the "
                          "row ships no mortar_profile declaration",
                          row->source_title.c_str(), row->source_descriptor_id, value);
            return false;
        }
        if ((value & 0xFF000000u) != (MORTAR_PROFILE_REFERENCE_BASE & 0xFF000000u) ||
            (value & MORTAR_PROFILE_REFERENCE_MASK) != row->mortar_source_profile_id) {
            AIO_LOG_ERROR("[PakLoader] Station descriptor %s:%u class-3 payload 0x%08X is not "
                          "the declared 0x4D000000|%u reference",
                          row->source_title.c_str(), row->source_descriptor_id, value,
                          row->mortar_source_profile_id);
            return false;
        }
        uint32_t union_row = 0;
        if (!MortarProfileUnion::Instance().ResolveUnionRow(
                row->source_title, row->mortar_source_profile_id, union_row)) {
            AIO_LOG_ERROR("[PakLoader] Station descriptor %s:%u names source mortar profile "
                          "%u, which this load does not install",
                          row->source_title.c_str(), row->source_descriptor_id,
                          row->mortar_source_profile_id);
            return false;
        }
        std::string bind_error;
        if (!MortarProfileUnion::Instance().BindStationDescriptorPayload(
                row->source_title, payload, STATION_DESCRIPTOR_PAYLOAD_BYTES, &bind_error)) {
            AIO_LOG_ERROR("[PakLoader] Station descriptor %s:%u class-3 payload binding "
                          "failed: %s", row->source_title.c_str(),
                          row->source_descriptor_id, bind_error.c_str());
            return false;
        }
        uint32_t resolved = 0;
        std::memcpy(&resolved, payload + STATION_DESCRIPTOR_PAYLOAD_PARAM_OFFSET,
                    sizeof(resolved));
        if (resolved != union_row) {
            AIO_LOG_ERROR("[PakLoader] Station descriptor %s:%u class-3 payload +0x0E is %u "
                          "after binding, not the assigned union profile row %u",
                          row->source_title.c_str(), row->source_descriptor_id, resolved,
                          union_row);
            return false;
        }
        ++bound;
    }
    if (bound || native_rows) {
        AIO_LOG_INFO("[PakLoader] Class-3 station descriptor binding rewrote %zu profile "
                     "reference(s); %zu row(s) name a native profile index",
                     bound, native_rows);
    }
    return true;
}

bool PakLoader::BindStationClass5PoolRows() {
    auto& table = ShadowTable::Instance();
    const size_t row_count = table.GetStationDescriptorSourceRowCount();
    size_t bound = 0;
    for (size_t i = 0; i < row_count; ++i) {
        const auto* row = table.GetStationDescriptorSourceRow(i);
        uint8_t* payload = table.GetMutableStationDescriptorPayload(i);
        if (row == nullptr || payload == nullptr) {
            AIO_LOG_ERROR("[PakLoader] Station descriptor row %zu disappeared before the class-5 "
                          "binding", i);
            return false;
        }
        uint32_t payload_class = 0;
        std::memcpy(&payload_class, payload + STATION_DESCRIPTOR_PAYLOAD_CLASS_OFFSET,
                    sizeof(payload_class));
        if (payload_class != 5) continue;
        if (!row->has_class5_pool_binding) {
            AIO_LOG_ERROR("[PakLoader] Station descriptor %s:%u class-5 row has no pool binding",
                          row->source_title.c_str(), row->source_descriptor_id);
            return false;
        }
        // The binder resolves the tag through the pool union this load
        // prepared and refuses a tag whose source pool row is not registered.
        // It also checks the registered union row against the document's own
        // deterministic assignment, so a stale document cannot point the
        // descriptor at another pack's pool row.
        uint32_t resolved = 0;
        if (!GrenadeClass5PoolUnion::Instance().ResolveDescriptorPoolRow(
                row->source_title, row->source_descriptor_id, resolved)) {
            AIO_LOG_ERROR("[PakLoader] Station descriptor %s:%u class-5 row names source pool %u, "
                          "which this load does not install",
                          row->source_title.c_str(), row->source_descriptor_id,
                          row->class5_source_pool_index);
            return false;
        }
        if (resolved != row->class5_union_pool_row) {
            AIO_LOG_ERROR("[PakLoader] Station descriptor %s:%u class-5 row declares union pool "
                          "row %u, but this load assigns %u",
                          row->source_title.c_str(), row->source_descriptor_id,
                          row->class5_union_pool_row, resolved);
            return false;
        }
        std::string bind_error;
        if (!GrenadeClass5PoolUnion::Instance().BindStationDescriptorPayload(
                row->source_title, payload, STATION_DESCRIPTOR_PAYLOAD_BYTES, &bind_error)) {
            AIO_LOG_ERROR("[PakLoader] Station descriptor %s:%u class-5 payload binding failed: %s",
                          row->source_title.c_str(), row->source_descriptor_id,
                          bind_error.c_str());
            return false;
        }
        uint32_t bound_value = 0;
        std::memcpy(&bound_value, payload + STATION_DESCRIPTOR_PAYLOAD_PARAM_OFFSET,
                    sizeof(bound_value));
        if (bound_value != resolved) {
            AIO_LOG_ERROR("[PakLoader] Station descriptor %s:%u class-5 payload +0x0E is %u after "
                          "binding, not the assigned union pool row %u",
                          row->source_title.c_str(), row->source_descriptor_id, bound_value,
                          resolved);
            return false;
        }
        ++bound;
    }
    if (bound) {
        AIO_LOG_INFO("[PakLoader] Class-5 station descriptor binding rewrote %zu pool row "
                     "reference(s)", bound);
    }
    return true;
}


bool PakLoader::BindAmmoDescriptorRows() {
    // Non-const: the binding step writes the resolved union row into the Ammo
    // row's +0x14 (SetPrivateAmmoDescriptorIndex).
    auto& table = ShadowTable::Instance();
    size_t bound = 0;
    bool ok = true;
    for (const auto& manifest : m_loaded_manifests) {
        for (const auto& binding : manifest.ammo_descriptor_bindings) {
            uint32_t source_descriptor_id = 0;
            bool found_ordinal = false;
            for (const auto& ordinal : manifest.ammo_descriptor_ordinals) {
                if (ordinal.first == binding.descriptor_ordinal) {
                    source_descriptor_id = ordinal.second;
                    found_ordinal = true;
                    break;
                }
            }
            if (!found_ordinal) {
                // A tagged reference with no doc row is a hard error: falling
                // back to a native descriptor would silently bind another
                // cartridge's payload.
                AIO_LOG_ERROR("[PakLoader] Ammo %u references private descriptor ordinal %u, but pack %s declares no such row",
                              binding.host_ammo_id, binding.descriptor_ordinal,
                              manifest.pack_id.c_str());
                ok = false;
                continue;
            }
            uint32_t descriptor_row = 0;
            if (!table.ResolveAmmoDescriptorUnionRow(
                    manifest.source_title, source_descriptor_id, descriptor_row)) {
                AIO_LOG_ERROR("[PakLoader] Ammo %u references converted descriptor %s:%u, but no loaded pack contributed that row",
                              binding.host_ammo_id, manifest.source_title.c_str(),
                              source_descriptor_id);
                ok = false;
                continue;
            }
            if (!table.SetPrivateAmmoDescriptorIndex(binding.host_ammo_id, descriptor_row)) {
                AIO_LOG_ERROR("[PakLoader] Ammo %u could not bind descriptor row %u",
                              binding.host_ammo_id, descriptor_row);
                ok = false;
                continue;
            }
            ++bound;
        }
    }
    if (!ok) return false;
    if (bound) {
        AIO_LOG_INFO("[PakLoader] Bound %zu private Ammo rows to their allocated Ammo descriptor union rows", bound);
    }
    return true;
}


bool PakLoader::BindAmmoModelViewRows() {
    auto& table = ShadowTable::Instance();
    size_t bound = 0;
    bool ok = true;
    for (const auto& manifest : m_loaded_manifests) {
        for (const auto& binding : manifest.ammo_model_view_bindings) {
            uint32_t source_view_id = 0;
            bool found_ordinal = false;
            for (const auto& ordinal : manifest.ammo_model_view_ordinals) {
                if (ordinal.first == binding.view_ordinal) {
                    source_view_id = ordinal.second;
                    found_ordinal = true;
                    break;
                }
            }
            if (!found_ordinal) {
                AIO_LOG_ERROR("[PakLoader] Ammo %u references private model-view ordinal %u, but "
                              "pack %s declares no such row",
                              binding.host_ammo_id, binding.view_ordinal,
                              manifest.pack_id.c_str());
                ok = false;
                continue;
            }
            uint32_t view_row = 0;
            if (!table.ResolveAmmoModelViewUnionRow(manifest.source_title, source_view_id,
                                                    view_row)) {
                AIO_LOG_ERROR("[PakLoader] Ammo %u references converted model view %s:%u, but no "
                              "loaded pack contributed that row",
                              binding.host_ammo_id, manifest.source_title.c_str(),
                              source_view_id);
                ok = false;
                continue;
            }
            if (!table.SetPrivateAmmoModelViewIndex(binding.host_ammo_id, view_row)) {
                AIO_LOG_ERROR("[PakLoader] Ammo %u could not bind model-view row %u",
                              binding.host_ammo_id, view_row);
                ok = false;
                continue;
            }
            ++bound;
        }
    }
    if (!ok) return false;
    if (bound) {
        AIO_LOG_INFO("[PakLoader] Bound %zu private Ammo rows to their allocated model-view union "
                     "rows", bound);
    }
    return true;
}

bool PakLoader::BindAmmoCounterRows() {
    auto& table = ShadowTable::Instance();
    size_t ammo_bound = 0;
    size_t smallarm_bound = 0;
    bool ok = true;
    for (const auto& manifest : m_loaded_manifests) {
        for (uint32_t host_ammo_id : manifest.ammo_native_row_ids) {
            const uint8_t* row = table.GetShadowAmmoRecordById(host_ammo_id);
            if (!row) {
                AIO_LOG_ERROR("[PakLoader] Ammo %u is not registered while binding its counter "
                              "reference", host_ammo_id);
                ok = false;
                continue;
            }
            uint32_t reference = 0;
            memcpy(&reference, row + AMMO_ROW_COUNTER_INDEX_OFFSET, sizeof(reference));
            if (reference < PRIVATE_AMMO_COUNTER_REFERENCE_BASE ||
                reference >= PRIVATE_AMMO_COUNTER_REFERENCE_END) {
                continue; // native category or zero: nothing to rebind
            }
            const uint32_t pack_ordinal = reference - PRIVATE_AMMO_COUNTER_REFERENCE_BASE;
            uint32_t source_category = 0;
            bool found = false;
            for (const auto& declared : manifest.ammo_counter_ordinals) {
                if (declared.first == pack_ordinal) {
                    source_category = declared.second;
                    found = true;
                    break;
                }
            }
            if (!found) {
                AIO_LOG_ERROR("[PakLoader] Ammo %u carries private counter-category ordinal %u, "
                              "but pack %s declares no such row",
                              host_ammo_id, pack_ordinal, manifest.pack_id.c_str());
                ok = false;
                continue;
            }
            uint32_t ordinal = 0;
            if (!table.ResolveAmmoCounterPrivateOrdinal(manifest.source_title, source_category,
                                                        ordinal)) {
                AIO_LOG_ERROR("[PakLoader] Ammo %u references converted counter category %s:%u, but "
                              "no loaded pack contributed that row",
                              host_ammo_id, manifest.source_title.c_str(), source_category);
                ok = false;
                continue;
            }
            if (!table.SetPrivateAmmoCounterIndex(
                    host_ammo_id, PRIVATE_AMMO_COUNTER_REFERENCE_BASE | ordinal)) {
                AIO_LOG_ERROR("[PakLoader] Ammo %u could not bind private counter ordinal %u",
                              host_ammo_id, ordinal);
                ok = false;
                continue;
            }
            ++ammo_bound;
        }
        for (const auto& binding : manifest.smallarm_counter_bindings) {
            uint32_t ordinal = 0;
            if (!table.ResolveAmmoCounterPrivateOrdinal(manifest.source_title,
                                                        binding.source_category, ordinal)) {
                AIO_LOG_ERROR("[PakLoader] Smallarm %s:%u references converted counter category %u, "
                              "but no loaded pack contributed that row",
                              manifest.source_title.c_str(), binding.descriptor_ordinal,
                              binding.source_category);
                ok = false;
                continue;
            }
            if (!table.SetPrivateSmallarmCounterReference(
                    manifest.source_title, binding.descriptor_ordinal,
                    PRIVATE_AMMO_COUNTER_REFERENCE_BASE | ordinal)) {
                AIO_LOG_ERROR("[PakLoader] Smallarm %s:%u could not bind private counter ordinal %u",
                              manifest.source_title.c_str(), binding.descriptor_ordinal, ordinal);
                ok = false;
                continue;
            }
            ++smallarm_bound;
        }
    }
    if (!ok) return false;
    if (ammo_bound || smallarm_bound) {
        AIO_LOG_INFO("[PakLoader] Bound %zu private Ammo row(s) and %zu converted smallarm row(s) "
                     "to their assigned private counter ordinals", ammo_bound, smallarm_bound);
    }
    return true;
}


namespace {

bool ReadRefs(const binary_pack::BinaryPack& file,
              std::vector<binary_pack::ResourceRefDisk>* out, std::string* error) {
    binary_pack::DirectoryEntry entry{};
    if (!file.Find(TableId::kResourceRef, &entry)) return true;
    out->resize(entry.count);
    for (uint32_t i = 0; i < entry.count; ++i) {
        if (!file.ReadRecord(entry, i, &(*out)[i], sizeof((*out)[i]), error)) return false;
    }
    return true;
}

}  // namespace

bool PakLoader::WriteDerivedSpans(std::string* error) {
    auto fail = [&](const char* msg) {
        if (error) *error = msg;
        return false;
    };
    std::vector<size_t> order(m_derived_spans.size());
    for (size_t i = 0; i < order.size(); ++i) order[i] = i;
    std::sort(order.begin(), order.end(), [&](size_t a, size_t b) {
        const DerivedSpanWrite& da = m_derived_spans[a];
        const DerivedSpanWrite& db = m_derived_spans[b];
        if (da.table_id != db.table_id) return da.table_id < db.table_id;
        if (da.source_title != db.source_title) return da.source_title < db.source_title;
        if (da.parent_source_key != db.parent_source_key)
            return da.parent_source_key < db.parent_source_key;
        if (da.derived_index != db.derived_index) return da.derived_index < db.derived_index;
        if (da.pack_ordinal != db.pack_ordinal) return da.pack_ordinal < db.pack_ordinal;
        return da.derived_kind < db.derived_kind;
    });
    auto& tables = CanonicalTables::Instance();
    for (size_t cursor = 0; cursor < order.size();) {
        const uint32_t table_id = m_derived_spans[order[cursor]].table_id;
        size_t end = cursor + 1;
        while (end < order.size() && m_derived_spans[order[end]].table_id == table_id) ++end;
        MaterializeSpan span{};
        if (!tables.SpanFor(static_cast<TableId>(table_id), &span) ||
            span.bytes == nullptr || span.stride == 0) {
            return fail("derived table has no materialized span");
        }
        const size_t count = end - cursor;
        if (count > span.private_rows) return fail("derived span is shorter than planned rows");
        const uint32_t identity_rows = span.private_rows - static_cast<uint32_t>(count);
        for (size_t n = 0; n < count; ++n) {
            const DerivedSpanWrite& item = m_derived_spans[order[cursor + n]];
            if (item.bytes.size() != span.stride) return fail("derived row stride mismatch");
            const uint32_t row = span.private_row0 + identity_rows + static_cast<uint32_t>(n);
            if (row >= span.rows) return fail("derived row is outside the span");
            std::memcpy(span.bytes + static_cast<size_t>(row) * span.stride,
                        item.bytes.data(), item.bytes.size());
        }
        cursor = end;
    }
    m_derived_spans.clear();
    return true;
}

bool PakLoader::EnsureGrenadeClassPrefixInput(std::vector<TableLoadInput>* tables,
                                              std::string* error) {
    if (tables == nullptr) return false;
    for (const TableLoadInput& input : *tables) {
        if (input.table_id == static_cast<uint32_t>(TableId::kGrenadeClass)) return true;
    }
    for (const DerivedTablePlanInput& derived : m_derived_plan) {
        if (derived.table_id == static_cast<uint32_t>(TableId::kGrenadeClass)) return true;
    }
    for (const OpenRuntimeTable& open : m_open_runtime_tables) {
        std::vector<binary_pack::ResourceRefDisk> refs;
        if (!ReadRefs(open.file, &refs, error)) return false;
        bool native = false;
        for (const binary_pack::ResourceRefDisk& ref : refs) {
            if (ref.kind == binary_pack::kRefGrenadeClass && ref.owner_table == 40 &&
                ref.flags == 1) {
                native = true;
                break;
            }
        }
        if (!native) continue;
        // Reserves the native prefix only. record_count 0 is not a verified row.
        TableLoadInput input{};
        input.table_id = static_cast<uint32_t>(TableId::kGrenadeClass);
        input.pack_ordinal = open.pack_ordinal;
        input.layout_version = kCanonicalLayoutVersion;
        input.record_count = 0;
        input.record_stride = static_cast<uint32_t>(GRENADE_CLASS_STRIDE);
        input.required = 1;
        tables->push_back(input);
        return true;
    }
    return true;
}

bool PakLoader::CheckNativeEquivalentGrenadeClasses(std::string* error) {
    auto fail = [&](const char* message) {
        if (error) *error = message;
        return false;
    };
    for (const OpenRuntimeTable& open : m_open_runtime_tables) {
        const PackManifest* matched = nullptr;
        for (const PackManifest& item : m_loaded_manifests) {
            if (item.pack_scope == open.pack_dir) {
                matched = &item;
                break;
            }
        }
        std::vector<binary_pack::ResourceRefDisk> refs;
        if (!ReadRefs(open.file, &refs, error)) return false;
        struct ClassBits {
            uint8_t bytes[GRENADE_CLASS_STRIDE]{};
            bool native = false;
            uint32_t native_id = 0;
            bool head = false;
            bool tail = false;
        };
        std::map<uint32_t, ClassBits> classes;
        for (const binary_pack::ResourceRefDisk& ref : refs) {
            if (ref.kind != binary_pack::kRefGrenadeClass || ref.owner_table != 40) continue;
            ClassBits& bits = classes[ref.owner_index];
            if (ref.flags == 2) {
                std::memcpy(bits.bytes + 8, &ref.aux0, 4);
                bits.tail = true;
            } else {
                std::memcpy(bits.bytes, &ref.reserved0, 4);
                std::memcpy(bits.bytes + 4, &ref.reserved1, 4);
                bits.native = ref.flags == 1;
                bits.native_id = ref.aux1;
                bits.head = true;
            }
        }
        binary_pack::DirectoryEntry rows{};
        const bool has_rows = open.file.Find(TableId::kGrenadeRow, &rows) && rows.count != 0;
        for (const auto& item : classes) {
            if (!item.second.native) continue;
            if (!has_rows || item.first >= rows.count) {
                return fail("native-equivalent Grenade class has no row");
            }
        }
        if (!has_rows) continue;
        for (uint32_t i = 0; i < rows.count; ++i) {
            const auto found = classes.find(i);
            if (found == classes.end() || !found->second.head || !found->second.tail) {
                return fail("Grenade row has no complete class binding");
            }
            const ClassBits& bits = found->second;
            if (!bits.native) continue;
            if (bits.native_id >= GRENADE_NATIVE_CLASS_ROWS) {
                return fail("native-equivalent Grenade class id is outside the native prefix");
            }
            if (matched == nullptr || matched->source_title.empty()) {
                return fail("native-equivalent Grenade class has no manifest title");
            }
            binary_pack::IdentityDisk ident{};
            if (!open.file.ReadIdentity(rows, i, &ident, error)) return false;
            if (!GrenadeTableUnion::Instance().ConfirmNativeClassBytes(
                    matched->source_title, ident.source_key, bits.bytes, error)) {
                return false;
            }
        }
    }
    return true;
}

bool PakLoader::ConsumeDedicatedSections(
    OpenRuntimeTable& open, PackManifest& manifest,
    const std::vector<binary_pack::ResourceRefDisk>& refs, std::string* error) {
    auto fail = [&](const char* message) {
        if (error) *error = message;
        AIO_LOG_ERROR("[PakLoader] %s", message);
        return false;
    };
    auto text_of = [&](const binary_pack::ResourceRefDisk& ref, std::string* out) {
        if (ref.string_length == 0) {
            out->clear();
            return true;
        }
        return open.file.ReadString(ref.string_offset, ref.string_length, out, error);
    };
    ShadowTable& table = ShadowTable::Instance();

    binary_pack::DirectoryEntry entry{};
    if (open.file.Find(TableId::kPrimaryWeapon, &entry) && entry.count != 0) {
        if (entry.stride != PRIMARY_RECORD_STRIDE) return fail("Primary stride is not 512");
        std::set<uint32_t> sounds;
        for (uint32_t i = 0; i < entry.count; ++i) {
            binary_pack::IdentityDisk ident{};
            uint8_t raw[PRIMARY_RECORD_STRIDE] = {};
            if (!open.file.ReadRecord(entry, i, raw, sizeof(raw), error) ||
                !open.file.ReadIdentity(entry, i, &ident, error)) return false;
            uint32_t embedded = 0;
            std::memcpy(&embedded, raw + 4, 4);
            if (embedded != ident.source_key) return fail("Primary payload key disagrees with identity");
            if (!table.RegisterPrimaryRow(manifest.pack_scope, manifest.source_title,
                                          open.pack_ordinal, ident.source_key,
                                          raw, sizeof(raw))) {
                return fail("Primary row registration failed");
            }
            for (size_t sound_offset : {static_cast<size_t>(0x154), static_cast<size_t>(0x158)}) {
                uint32_t sound_id = 0;
                std::memcpy(&sound_id, raw + sound_offset, 4);
                if (sound_id >= aio::kPrivateSoundIdBase && sound_id < aio::kPrivateSoundIdLimit) {
                    sounds.insert(sound_id);
                }
            }
        }
        for (uint32_t sound_id : sounds) {
            if (!aio::FindPrivateSoundDefinition(sound_id, nullptr)) {
                return fail("Primary row names a private sound this pack did not register");
            }
        }
    }

    if (open.file.Find(TableId::kPersonnelNameView, &entry) && entry.count != 0) {
        if (entry.stride != 0x30) return fail("Name-view stride is not 0x30");
        for (uint32_t i = 0; i < entry.count; ++i) {
            uint8_t raw[0x30] = {};
            binary_pack::IdentityDisk ident{};
            if (!open.file.ReadRecord(entry, i, raw, sizeof(raw), error) ||
                !open.file.ReadIdentity(entry, i, &ident, error)) return false;
            PersonnelNameViewPrivateRow row;
            row.source_title = manifest.source_title;
            row.local_index = ident.source_key;
            row.target_index = ident.source_key;
            row.pack_ordinal = open.pack_ordinal;
            for (const auto& ref : refs) {
                if (ref.kind == binary_pack::kRefNameAlias && ref.owner_table == 27 &&
                    ref.owner_index == i && ref.flags == 1) row.smallarm_tag = true;
            }
            std::memcpy(row.payload.data(), raw + 4, PERSONNEL_NAME_VIEW_LOGICAL_BYTES);
            if (row.smallarm_tag) {
                PersonnelSmallarmTagEntry tag;
                tag.source_title = row.source_title;
                tag.index = row.target_index;
                tag.id_plus_one = ident.persistent_token;
                std::memcpy(tag.name.data(), row.payload.data(), tag.name.size());
                std::memcpy(tag.metadata.data(), row.payload.data() + tag.name.size(),
                            sizeof(tag.metadata));
                if (!table.AddPersonnelSmallarmTagEntry(tag)) return fail("Smallarm tag was refused");
            }
            if (!table.AddPersonnelNameViewPrivateRow(row)) return fail("Name-view row was refused");
            for (const auto& ref : refs) {
                if (ref.kind != binary_pack::kRefNameAlias || ref.owner_table != 27 ||
                    ref.owner_index != i || ref.flags != 0) continue;
                PersonnelNameViewPrivateRow alias = row;
                alias.local_index = ref.target_source_key;
                if (!table.AddPersonnelNameViewPrivateRow(alias)) return fail("Name-view alias was refused");
            }
        }
    }

    if (open.file.Find(TableId::kPersonnelSquad, &entry) && entry.count != 0) {
        if (entry.stride != SQUAD_RECORD_STRIDE) return fail("Squad stride is not 0x28");
        for (uint32_t i = 0; i < entry.count; ++i) {
            PersonnelSquadPrivateRow row;
            row.pack_ordinal = open.pack_ordinal;
            binary_pack::IdentityDisk ident{};
            if (!open.file.ReadRecord(entry, i, row.payload.data(), SQUAD_RECORD_STRIDE, error) ||
                !open.file.ReadIdentity(entry, i, &ident, error)) return false;
            row.source_title = manifest.source_title;
            row.source_squad_id = ident.source_key;
            row.descriptor_ordinal = ident.source_index;
            const bool has_nation = (ident.aux & 1u) != 0;
            if (!table.AddPersonnelSquadPrivateRowInPack(
                    manifest.pack_scope, manifest.pack_id, row, has_nation, ident.aux >> 8)) {
                return fail("Squad row was refused");
            }
        }
    }

    if (open.file.Find(TableId::kPersonnelSmallarm, &entry) && entry.count != 0) {
        if (entry.stride != PERSONNEL_SMALLARM_STRIDE) return fail("Smallarm stride is not 0x1CC");
        for (uint32_t i = 0; i < entry.count; ++i) {
            PersonnelSmallarmPrivateRow row;
            row.pack_ordinal = open.pack_ordinal;
            binary_pack::IdentityDisk ident{};
            if (!open.file.ReadRecord(entry, i, row.payload.data(), PERSONNEL_SMALLARM_STRIDE, error) ||
                !open.file.ReadIdentity(entry, i, &ident, error)) return false;
            row.source_title = manifest.source_title;
            row.source_id = ident.source_key;
            if (ident.source_index < NATIVE_PERSONNEL_SMALLARM_ROWS)
                return fail("Smallarm declared row overlaps the native prefix");
            row.descriptor_ordinal = ident.source_index - NATIVE_PERSONNEL_SMALLARM_ROWS;
            row.runtime_ready = (ident.aux & 1u) != 0;
            row.tag_zero_mounted_only = (ident.aux & 2u) != 0;
            uint32_t counter_category = 0;
            std::memcpy(&counter_category,
                        row.payload.data() + PERSONNEL_SMALLARM_COUNTER_INDEX_OFFSET,
                        sizeof(counter_category));
            if (counter_category >= NATIVE_AMMO_COUNTER_ROW_COUNT) {
                if (counter_category < PRIVATE_AMMO_COUNTER_REFERENCE_BASE ||
                    counter_category >= PRIVATE_AMMO_COUNTER_REFERENCE_END) {
                    return fail("Smallarm counter-category reference is outside native and private bands");
                }
                const uint32_t pack_ordinal =
                    counter_category - PRIVATE_AMMO_COUNTER_REFERENCE_BASE;
                uint32_t source_category = 0;
                bool found = false;
                for (const auto& declared : manifest.ammo_counter_ordinals) {
                    if (declared.first == pack_ordinal) {
                        source_category = declared.second;
                        found = true;
                        break;
                    }
                }
                if (!found) {
                    return fail("Smallarm private counter-category ordinal is not declared by this pack");
                }
                PackManifest::SmallarmCounterBinding binding{};
                binding.descriptor_ordinal = row.descriptor_ordinal;
                binding.source_category = source_category;
                manifest.smallarm_counter_bindings.push_back(binding);
            }
            if (!table.AddPersonnelSmallarmPrivateRow(row)) return fail("Smallarm row was refused");
        }
    }

    std::map<uint32_t, PersonnelConditionalSelectorSource> selectors;
    for (const auto& ref : refs) {
        if (ref.kind != binary_pack::kRefConditional || ref.owner_table != 33) continue;
        auto& source = selectors[ref.owner_index];
        source.source_title = manifest.source_title;
        source.pack_scope = manifest.pack_scope;
        source.selector_class_id = ref.target_source_key;
        if (ref.flags == 1) {
            source.default_branch_source_smallarm_id = ref.aux0;
            source.alternate_branch_source_smallarm_id = ref.aux1;
            source.threshold_step_caller_bound = ref.aux2;
            std::memcpy(&source.threshold, &ref.reserved0, 4);
            std::memcpy(&source.threshold_step, &ref.reserved1, 4);
        } else if (ref.flags == 0x100) {
            if (source.source_d40_ids.size() <= ref.aux1) source.source_d40_ids.resize(ref.aux1 + 1);
            source.source_d40_ids[ref.aux1] = ref.aux0;
        } else if (ref.flags == 0x200) {
            if (source.branch_source_smallarm_ids.size() <= ref.aux1) {
                source.branch_source_smallarm_ids.resize(ref.aux1 + 1);
            }
            source.branch_source_smallarm_ids[ref.aux1] = ref.aux0;
        }
    }
    for (auto& item : selectors) {
        if (!PersonnelEquipmentRegistry::Instance().StageConditionalSmallarmSelectorSource(item.second)) {
            return fail("Conditional smallarm selector was refused");
        }
    }
    for (const auto& ref : refs) {
        if (ref.kind == binary_pack::kRefSmallarmAlias && ref.owner_table == 33 &&
            !PersonnelEquipmentRegistry::Instance().AddSmallArmAlias(
                manifest.source_title, ref.target_source_key, ref.aux0, "runtime-table")) {
            return fail("Smallarm alias was refused");
        }
        if (ref.kind == binary_pack::kRefAmmoAlias &&
            !PersonnelEquipmentRegistry::Instance().AddAmmoAlias(
                manifest.source_title, ref.target_source_key, ref.aux0, "runtime-table")) {
            return fail("Ammo alias was refused");
        }
    }

    if (open.file.Find(TableId::kGrenadeRow, &entry) && entry.count != 0) {
        if (entry.stride != 0x2C) return fail("Grenade stride is not 0x2C");
        struct ClassBits { uint8_t bytes[12]{}; bool native = false; uint32_t native_id = 0;
                           uint32_t class_id = 0; uint32_t name_index = 0; bool head = false; bool tail = false;
                           std::string resolver; std::string source_name; };
        std::map<uint32_t, ClassBits> classes;
        for (const auto& ref : refs) {
            if (ref.kind != binary_pack::kRefGrenadeClass || ref.owner_table != 40) continue;
            auto& bits = classes[ref.owner_index];
            if (ref.flags == 2) {
                std::memcpy(bits.bytes + 8, &ref.aux0, 4);
                bits.name_index = ref.aux1;
                bits.tail = true;
            } else {
                std::memcpy(bits.bytes, &ref.reserved0, 4);
                std::memcpy(bits.bytes + 4, &ref.reserved1, 4);
                bits.native = ref.flags == 1;
                bits.native_id = ref.aux1;
                bits.class_id = ref.aux0;
                bits.head = true;
                std::string packed;
                if (!text_of(ref, &packed)) return false;
                const size_t split = packed.find('\x1f');
                bits.resolver = split == std::string::npos ? packed : packed.substr(0, split);
                bits.source_name = split == std::string::npos ? std::string() : packed.substr(split + 1);
            }
        }
        struct DecodedGrenade {
            uint32_t index = 0;
            uint32_t source_key = 0;
        };
        std::vector<DecodedGrenade> decoded;
        decoded.reserve(entry.count);
        std::map<uint32_t, uint32_t> row_of_source;
        for (uint32_t i = 0; i < entry.count; ++i) {
            uint8_t raw[0x2C] = {};
            binary_pack::IdentityDisk ident{};
            if (!open.file.ReadRecord(entry, i, raw, sizeof(raw), error) ||
                !open.file.ReadIdentity(entry, i, &ident, error)) return false;
            const auto found = classes.find(i);
            if (found == classes.end() || !found->second.head || !found->second.tail) {
                return fail("Grenade row has no complete class binding");
            }
            if (ident.source_key == 0) return fail("Grenade row has no source id");
            if (!row_of_source.emplace(ident.source_key, i).second) {
                return fail("Grenade source id is duplicated in the pack");
            }
            decoded.push_back(DecodedGrenade{i, ident.source_key});
        }
        std::map<std::string, uint32_t> introducer_of;
        std::map<std::string, bool> native_of;
        for (const auto& item : decoded) {
            const ClassBits& bits = classes[item.index];
            const std::string key(reinterpret_cast<const char*>(bits.bytes), GRENADE_CLASS_STRIDE);
            const auto seen = native_of.find(key);
            if (seen != native_of.end() && seen->second != bits.native) {
                return fail("Grenade class bytes are both native-equivalent and derived");
            }
            native_of.emplace(key, bits.native);
            if (bits.native) continue;
            const auto placed = introducer_of.emplace(key, item.source_key);
            if (!placed.second && item.source_key < placed.first->second) {
                placed.first->second = item.source_key;
            }
        }
        std::vector<uint32_t> introducers;
        introducers.reserve(introducer_of.size());
        for (const auto& item : introducer_of) introducers.push_back(item.second);
        std::sort(introducers.begin(), introducers.end());
        std::map<uint32_t, uint32_t> rank_of;
        for (uint32_t rank = 0; rank < introducers.size(); ++rank) {
            rank_of.emplace(introducers[rank], rank);
        }
        for (const auto& item : decoded) {
            const ClassBits& bits = classes[item.index];
            GrenadeSourceRow row;
            row.source_title = manifest.source_title;
            row.pack_ordinal = open.pack_ordinal;
            row.source_grenade_id = item.source_key;
            row.source_name = bits.source_name;
            row.source_class_id = bits.class_id;
            row.class_native_equivalent = bits.native;
            row.native_class_id = bits.native ? bits.native_id : 0;
            row.source_name_tail = bits.name_index;
            if (!bits.native) {
                const std::string key(reinterpret_cast<const char*>(bits.bytes),
                                      GRENADE_CLASS_STRIDE);
                row.class_introducer_source_key = introducer_of[key];
                row.class_derived_index = rank_of[row.class_introducer_source_key];
            }
            if (!GrenadeTableUnion::Instance().AddPrivateRow(row, error)) return false;
        }
        std::vector<std::pair<uint32_t, uint32_t>> order;
        order.reserve(decoded.size());
        for (const auto& item : decoded) order.emplace_back(item.source_key, item.index);
        std::sort(order.begin(), order.end());
        std::map<std::string, uint32_t> seen_class;
        for (uint32_t sorted = 0; sorted < order.size(); ++sorted) {
            const ClassBits& bits = classes[order[sorted].second];
            DerivedTablePlanInput name{};
            name.table_id = static_cast<uint32_t>(TableId::kGrenadeName);
            name.layout_version = kCanonicalLayoutVersion;
            name.record_count = 1;
            name.record_stride = static_cast<uint32_t>(GRENADE_NAME_STRIDE);
            name.pack_ordinal = open.pack_ordinal;
            name.parent_table_id = static_cast<uint32_t>(TableId::kGrenadeRow);
            name.parent_source_key = order[sorted].first;
            name.derived_kind = static_cast<uint32_t>(DerivedRowKind::kGrenadeName);
            name.derived_index = sorted;
            name.required = 1;
            m_derived_plan.push_back(name);
            if (bits.resolver.size() > GRENADE_NAME_TAIL_OFFSET) {
                return fail("Grenade name text does not fit the 0x18 name row");
            }
            DerivedSpanWrite name_span;
            name_span.table_id = name.table_id;
            name_span.pack_ordinal = name.pack_ordinal;
            name_span.parent_table_id = name.parent_table_id;
            name_span.parent_source_key = name.parent_source_key;
            name_span.derived_kind = name.derived_kind;
            name_span.derived_index = name.derived_index;
            name_span.source_title = manifest.source_title;
            name_span.bytes.assign(GRENADE_NAME_STRIDE, 0);
            std::memcpy(name_span.bytes.data(), bits.resolver.data(), bits.resolver.size());
            m_derived_spans.push_back(std::move(name_span));
            if (bits.native) continue;
            const std::string key(reinterpret_cast<const char*>(bits.bytes), GRENADE_CLASS_STRIDE);
            if (!seen_class.emplace(key, 0).second) continue;
            const auto intro = introducer_of.find(key);
            const auto rank = intro == introducer_of.end() ? rank_of.end()
                                                           : rank_of.find(intro->second);
            if (intro == introducer_of.end() || rank == rank_of.end()) {
                return fail("Grenade derived class has no introducer");
            }
            DerivedTablePlanInput cls = name;
            cls.table_id = static_cast<uint32_t>(TableId::kGrenadeClass);
            cls.record_stride = static_cast<uint32_t>(GRENADE_CLASS_STRIDE);
            cls.derived_kind = static_cast<uint32_t>(DerivedRowKind::kGrenadeClass);
            cls.parent_source_key = intro->second;
            cls.derived_index = rank->second;
            m_derived_plan.push_back(cls);
            DerivedSpanWrite class_span;
            class_span.table_id = cls.table_id;
            class_span.pack_ordinal = cls.pack_ordinal;
            class_span.parent_table_id = cls.parent_table_id;
            class_span.parent_source_key = cls.parent_source_key;
            class_span.derived_kind = cls.derived_kind;
            class_span.derived_index = cls.derived_index;
            class_span.source_title = manifest.source_title;
            class_span.bytes.assign(bits.bytes, bits.bytes + GRENADE_CLASS_STRIDE);
            m_derived_spans.push_back(std::move(class_span));
        }
        for (const auto& ref : refs) {
            if (ref.kind != binary_pack::kRefGrenadeNative) continue;
            GrenadeNativeBinding binding;
            if (!text_of(ref, &binding.source_title) || binding.source_title.empty()) {
                return fail("Grenade native binding has no source title");
            }
            binding.source_grenade_id = ref.target_source_key;
            binding.host_row = ref.aux0;
            if (!GrenadeTableUnion::Instance().AddNativeBinding(binding, error)) return false;
        }
    }

    if (open.file.Find(TableId::kStationDescriptor, &entry) && entry.count != 0) {
        if (entry.stride != 0x1C) return fail("Station descriptor stride is not 0x1C");
        for (uint32_t i = 0; i < entry.count; ++i) {
            uint8_t raw[0x1C] = {};
            binary_pack::IdentityDisk ident{};
            if (!open.file.ReadRecord(entry, i, raw, sizeof(raw), error) ||
                !open.file.ReadIdentity(entry, i, &ident, error)) return false;
            ShadowTable::StationDescriptorSourceRow row;
            row.source_title = manifest.source_title;
            row.source_descriptor_id = ident.source_key;
            row.descriptor_ordinal = ident.source_index;
            row.reference_value = ident.persistent_token;
            row.pack_scope = manifest.pack_scope;
            row.pack_ordinal = open.pack_ordinal;
            for (const auto& ref : refs) {
                if (ref.kind != binary_pack::kRefStationBinding || ref.owner_index != i) continue;
                if (ref.flags == 1) {
                    row.primary_persistent_key = ref.target_source_key;
                } else if (ref.flags == 2) {
                    row.has_class2_smallarm_binding = true;
                    row.class2_smallarm_source_id = ref.target_source_key;
                    row.class2_smallarm_target_row = ref.aux0;
                    row.class2_smallarm_union_entry_count = ref.aux1;
                } else if (ref.flags == 5) {
                    row.has_class5_pool_binding = true;
                    row.class5_source_pool_index = ref.aux0;
                    row.class5_union_pool_row = ref.aux1;
                    row.class5_source_grenade_id = ref.aux2;
                } else if (ref.flags == 3) {
                    row.has_mortar_profile_binding = true;
                    row.mortar_source_profile_id = ref.target_source_key;
                }
            }
            if (!table.AddStationDescriptorRow(row, raw + 4, sizeof(raw) - 4))
                return fail("Station descriptor row was refused");
        }
    }
    std::map<std::pair<uint32_t, uint32_t>, std::vector<uint32_t>> sites;
    for (const auto& ref : refs) {
        if (ref.kind != binary_pack::kRefStationSite) continue;
        sites[{ref.flags, ref.target_source_key}].push_back(ref.aux0);
        DerivedTablePlanInput site{};
        site.table_id = 0;
        site.layout_version = kCanonicalLayoutVersion;
        site.record_count = 0;
        site.record_stride = 0;
        site.pack_ordinal = open.pack_ordinal;
        site.parent_table_id = static_cast<uint32_t>(TableId::kVehicle);
        site.parent_source_key = ref.target_source_key;
        site.derived_kind = static_cast<uint32_t>(DerivedRowKind::kParentRecord);
        site.derived_index = ref.aux0;
        site.flags = ref.flags;
        site.required = 1;
        m_derived_plan.push_back(site);
    }
    for (const auto& item : sites) {
        const bool slot = item.first.first == 2;
        const bool ok = slot
            ? table.AddStationDescriptorSlotSite(manifest.source_title, item.first.second,
                                                 item.second, manifest.pack_scope)
            : table.AddStationDescriptorVehicleSite(manifest.source_title, item.first.second,
                                                    item.second, manifest.pack_scope);
        if (!ok) return fail("Station site was refused");
    }

    if (open.file.Find(TableId::kStationMortar, &entry) && entry.count != 0) {
        if (entry.stride != 0x150) return fail("Mortar profile stride is not 0x150");
        for (uint32_t i = 0; i < entry.count; ++i) {
            MortarSourceProfile profile;
            binary_pack::IdentityDisk ident{};
            if (!open.file.ReadRecord(entry, i, profile.row, sizeof(profile.row), error) ||
                !open.file.ReadIdentity(entry, i, &ident, error)) return false;
            uint32_t record_name_index = 0;
            std::memcpy(&record_name_index, profile.row + 0x08, sizeof(record_name_index));
            if (record_name_index != ident.source_index) {
                return fail("Mortar profile +0x08 does not equal identity source_index");
            }
            profile.source_title = manifest.source_title;
            profile.source_profile_id = ident.source_key;
            profile.source_stream_key = ident.persistent_token;
            profile.host_name_index = ident.source_index;
            profile.source_name_index = ident.aux;
            for (const auto& ref : refs) {
                if (ref.kind == binary_pack::kRefRowMeta && ref.owner_table == 39 &&
                    ref.owner_index == i) {
                    profile.requires_name_resource_extension = ref.flags == 1;
                    std::string title;
                    if (!text_of(ref, &title)) return false;
                    if (!title.empty()) profile.source_title = title;
                }
                if (ref.kind != binary_pack::kRefMortarAmmo || ref.owner_index != i) continue;
                MortarAmmoBinding binding;
                binding.slot = ref.aux0;
                binding.source_ammo_id = ref.aux1;
                binding.host_ammo_id = ref.aux2;
                binding.native_host_row = ref.flags == 1;
                profile.ammo_bindings.push_back(binding);
            }
            if (!MortarProfileUnion::Instance().AddPrivateProfile(
                    profile, open.pack_ordinal, error)) return false;
        }
    }

    if (open.file.Find(TableId::kGrenadeClass5Pool, &entry) && entry.count != 0) {
        if (entry.stride != 0x30) return fail("Class5 pool stride is not 0x30");
        for (uint32_t i = 0; i < entry.count; ++i) {
            uint8_t raw[0x30] = {};
            binary_pack::IdentityDisk ident{};
            if (!open.file.ReadRecord(entry, i, raw, sizeof(raw), error) ||
                !open.file.ReadIdentity(entry, i, &ident, error)) return false;
            GrenadeClass5PoolSourceRow row;
            row.source_title = manifest.source_title;
            row.source_pool_index = ident.source_key;
            row.source_grenade_id = ident.persistent_token;
            row.pack_ordinal = open.pack_ordinal;
            row.declared_union_pool_row = ident.source_index;
            std::memcpy(row.row, raw + 4, GRENADE_CLASS5_POOL_ROW_BYTES);
            for (const auto& ref : refs) {
                if (ref.kind != binary_pack::kRefClass5Sound || ref.owner_index != i) continue;
                std::string packed;
                if (!text_of(ref, &packed)) return false;
                const size_t split = packed.find('\x1f');
                row.sound_status = split == std::string::npos ? packed : packed.substr(0, split);
                row.sound_name = split == std::string::npos ? std::string() : packed.substr(split + 1);
                row.source_sound_id = ref.aux0;
                row.host_sound_id = ref.aux1;
                row.private_definition_id = ref.aux2;
                row.private_definition_name = row.sound_name;
            }
            if (!GrenadeClass5PoolUnion::Instance().AddPoolRow(row, error)) return false;
        }
        for (const auto& ref : refs) {
            if (ref.kind != binary_pack::kRefClass5Binding) continue;
            GrenadeClass5PoolDescriptorBinding binding;
            binding.source_title = manifest.source_title;
            binding.source_descriptor_id = ref.target_source_key;
            binding.source_pool_index = ref.aux0;
            binding.declared_union_pool_row = ref.aux1;
            if (!GrenadeClass5PoolUnion::Instance().AddDescriptorBinding(binding, error)) return false;
        }
    }

    if (open.file.Find(static_cast<TableId>(23), &entry) && entry.count != 0) {
        if (entry.stride != 0xD0) return fail("Shadow pool stride is not 0xD0");
        for (uint32_t i = 0; i < entry.count; ++i) {
            ShadowPool pool{};
            binary_pack::IdentityDisk ident{};
            if (!open.file.ReadRecord(entry, i, &pool, sizeof(pool), error) ||
                !open.file.ReadIdentity(entry, i, &ident, error)) return false;
            std::string declared_name;
            bool has_name = false;
            for (const auto& ref : refs) {
                if (ref.kind == binary_pack::kRefPoolMeta && ref.flags == 2 && ref.owner_index == i) {
                    has_name = true;
                    if (!text_of(ref, &declared_name)) return false;
                }
            }
            uint32_t source_ids[8] = {};
            ShadowPoolPersonnelSource personnel[8]{};
            ShadowPoolFormationSource formation[8]{};
            ShadowPoolSupportSource support[8]{};
            uint32_t template_id[8] = {};
            uint32_t tier[8] = {};
            uint32_t param1[8] = {};
            uint32_t param2[8] = {};
            bool has_template[8] = {};
            size_t deliverable = 0;
            for (const auto& ref : refs) {
                if (ref.kind != binary_pack::kRefPoolCandidate || ref.owner_index != i) continue;
                if (ref.aux0 >= 8) return fail("Pool candidate slot exceeds 7");
                if ((ref.flags & 0x100u) != 0) {
                    has_template[ref.aux0] = true;
                    template_id[ref.aux0] = ref.aux2;
                    tier[ref.aux0] = ref.reserved0;
                    param1[ref.aux0] = ref.reserved1;
                    param2[ref.aux0] = ref.target_source_key;
                    continue;
                }
                const uint32_t child = ref.flags;
                ShadowPoolCandidate& slot = pool.candidates[ref.aux0];
                if (slot.child_type != static_cast<int32_t>(child) ||
                    slot.str_id != static_cast<int32_t>(ref.reserved0))
                    return fail("Pool candidate bytes disagree with metadata");
                if (ref.reserved1 == 0 && ref.reserved0 != 0) {
                    return fail("Pool candidate source string 0 cannot carry a host string");
                }
                if (child == 4) {
                    source_ids[ref.aux0] = ref.aux1;
                    const ShadowVehicleRecord* bound =
                        table.FindVehicleBySourceIdInPack(manifest.pack_scope, ref.aux1);
                    if (bound == nullptr || !bound->has_source_vehicle_id ||
                        bound->source_vehicle_id != ref.aux1) {
                        return fail("Deliverable pool candidate has no loaded vehicle row");
                    }
                } else if (child == 5 || child == 6) {
                    if (slot.child_token != 0) return fail("Personnel pool candidate is already bound");
                    personnel[ref.aux0].child_type = child;
                    personnel[ref.aux0].source_target_id = ref.aux1;
                } else if (child == 2) {
                    if (slot.child_token != 0) return fail("Formation pool candidate is already bound");
                    formation[ref.aux0].child_type = 2;
                    formation[ref.aux0].candidate_slot = ref.aux0;
                    formation[ref.aux0].source_formation_id = ref.aux1;
                    formation[ref.aux0].source_formation_token = ref.aux2;
                } else if (child == 9) {
                    if (slot.child_token != 0) return fail("Support pool candidate is already bound");
                    support[ref.aux0].child_type = 9;
                    support[ref.aux0].candidate_slot = ref.aux0;
                    support[ref.aux0].source_support_id = ref.aux1;
                } else if (child == 3) {
                    if (slot.child_token != static_cast<int32_t>(ref.aux1))
                        return fail("Nested pool candidate disagrees with metadata");
                } else {
                    return fail("Pool candidate child type is not registered");
                }
                deliverable = (std::max)(deliverable, static_cast<size_t>(ref.aux0) + 1);
            }
            for (size_t slot = 0; slot < deliverable; ++slot) {
                if (pool.candidates[slot].child_type == 0) return fail("Pool candidate array has a gap");
                if (pool.candidates[slot].child_type == 4) {
                    if (pool.candidates[slot].child_token != static_cast<int32_t>(template_id[slot]) ||
                        pool.candidates[slot].tier != static_cast<int32_t>(tier[slot]) ||
                        pool.candidates[slot].param1 != static_cast<int32_t>(param1[slot]) ||
                        pool.candidates[slot].param2 != static_cast<int32_t>(param2[slot]))
                        return fail("Vehicle pool candidate bytes disagree with metadata");
                    if (!has_template[slot]) return fail("Vehicle pool candidate has no template binding");
                }
            }
            if (deliverable == 0) return fail("Shadow pool declares no deliverable candidate");
            if (!table.RegisterShadowPoolRecord(
                    PoolIdentityKey{manifest.pack_scope, ident.source_key}, ident.persistent_token,
                    pool, source_ids, manifest.source_title, open.pack_ordinal,
                    has_name, declared_name,
                    personnel, formation, support)) {
                return fail("Shadow pool record was refused");
            }
        }
    }
    for (const auto& ref : refs) {
        if (ref.kind != binary_pack::kRefPoolMeta || ref.flags != 1) continue;
        if (!table.RegisterHostEquivalentPool(manifest.pack_scope, ref.aux0, ref.aux1)) {
            return fail("Host-equivalent pool was refused");
        }
        DerivedTablePlanInput marker{};
        marker.table_id = 0;
        marker.layout_version = kCanonicalLayoutVersion;
        marker.record_count = 0;
        marker.pack_ordinal = open.pack_ordinal;
        marker.parent_table_id = 23;
        marker.parent_source_key = ref.aux0;
        marker.derived_kind = static_cast<uint32_t>(DerivedRowKind::kParentRecord);
        marker.flags = 1;
        marker.required = 1;
        m_derived_plan.push_back(marker);
    }

    if (open.file.Find(TableId::kPersonnelSupportSelector, &entry) && entry.count != 0) {
        if (entry.stride != SUPPORT_SELECTOR_STRIDE) return fail("Support selector stride mismatch");
        for (uint32_t i = 0; i < entry.count; ++i) {
            PersonnelSupportSelectorPrivateRow row;
            row.pack_ordinal = open.pack_ordinal;
            binary_pack::IdentityDisk ident{};
            if (!open.file.ReadRecord(entry, i, row.payload.data(), SUPPORT_SELECTOR_STRIDE, error) ||
                !open.file.ReadIdentity(entry, i, &ident, error)) return false;
            row.source_title = manifest.source_title;
            row.source_id = ident.source_key;
            row.source_payload_id = ident.persistent_token;
            row.stream_key = ident.source_index;
            if (!table.AddPersonnelSupportSelectorPrivateRow(row)) return fail("Support selector was refused");
        }
    }
    if (open.file.Find(TableId::kPersonnelSupportPayload, &entry) && entry.count != 0) {
        if (entry.stride != SUPPORT_PAYLOAD_STRIDE) return fail("Support payload stride mismatch");
        for (uint32_t i = 0; i < entry.count; ++i) {
            PersonnelSupportPayloadPrivateRow row;
            row.pack_ordinal = open.pack_ordinal;
            binary_pack::IdentityDisk ident{};
            if (!open.file.ReadRecord(entry, i, row.payload.data(), SUPPORT_PAYLOAD_STRIDE, error) ||
                !open.file.ReadIdentity(entry, i, &ident, error)) return false;
            row.source_title = manifest.source_title;
            row.pack_scope = manifest.pack_scope;
            row.source_payload_id = ident.source_key;
            row.stream_key = ident.persistent_token;
            row.source_mortar_profile_id = ident.source_index;
            if (!table.AddPersonnelSupportPayloadPrivateRow(row)) return fail("Support payload was refused");
        }
    }
    if (open.file.Find(TableId::kAirSupportAircraft, &entry) && entry.count != 0) {
        if (entry.stride != AIR_AIRCRAFT_STRIDE) return fail("Air aircraft stride mismatch");
        for (uint32_t i = 0; i < entry.count; ++i) {
            AirSupportAircraftPrivateRow row;
            row.pack_ordinal = open.pack_ordinal;
            binary_pack::IdentityDisk ident{};
            if (!open.file.ReadRecord(entry, i, row.payload.data(), AIR_AIRCRAFT_STRIDE, error) ||
                !open.file.ReadIdentity(entry, i, &ident, error)) return false;
            row.source_title = manifest.source_title;
            row.pack_scope = manifest.pack_scope;
            row.source_id = ident.source_key;
            row.stream_id = ident.persistent_token;
            row.source_window_index = ident.source_index;
            row.declared_union_row = ident.aux;
            for (const auto& ref : refs) {
                if (ref.kind != binary_pack::kRefAirWeapon || ref.owner_index != i) continue;
                if (ref.aux0 >= AIR_AIRCRAFT_ENTRY_COUNT) return fail("Air weapon slot is outside the row");
                row.entries[ref.aux0].slot_index = ref.aux0;
                row.entries[ref.aux0].source_weapon_id = ref.aux1;
                row.entries[ref.aux0].count = static_cast<int16_t>(ref.aux2);
                row.entry_count = (std::max)(row.entry_count, ref.aux0 + 1);
            }
            if (!table.AddAirSupportAircraftPrivateRow(row)) return fail("Air aircraft row was refused");
        }
    }
    if (open.file.Find(TableId::kAirSupportWindow, &entry) && entry.count != 0) {
        if (entry.stride != 0x3C) return fail("Air window stride mismatch");
        for (uint32_t i = 0; i < entry.count; ++i) {
            AirSupportWindowPrivateRow row;
            row.pack_ordinal = open.pack_ordinal;
            binary_pack::IdentityDisk ident{};
            if (!open.file.ReadRecord(entry, i, row.payload.data(), 0x3C, error) ||
                !open.file.ReadIdentity(entry, i, &ident, error)) return false;
            row.source_title = manifest.source_title;
            row.source_window_index = ident.source_key;
            row.declared_union_row = ident.persistent_token;
            if (!table.AddAirSupportWindowPrivateRow(row)) return fail("Air window row was refused");
        }
    }
    if (open.file.Find(TableId::kAirSupportWeapon, &entry) && entry.count != 0) {
        if (entry.stride != 0x50) return fail("Air weapon stride mismatch");
        for (uint32_t i = 0; i < entry.count; ++i) {
            AirSupportWeaponPrivateRow row;
            row.pack_ordinal = open.pack_ordinal;
            binary_pack::IdentityDisk ident{};
            if (!open.file.ReadRecord(entry, i, row.payload.data(), 0x50, error) ||
                !open.file.ReadIdentity(entry, i, &ident, error)) return false;
            row.source_title = manifest.source_title;
            row.source_weapon_id = ident.source_key;
            row.declared_union_row = ident.persistent_token;
            if (!table.AddAirSupportWeaponPrivateRow(row)) return fail("Air weapon row was refused");
        }
    }
    if (open.file.Find(TableId::kPersonnelAppearance, &entry) && entry.count != 0) {
        if (entry.stride != 0xFF0) return fail("Appearance stride mismatch");
        for (const auto& ref : refs) {
            if (ref.kind != binary_pack::kRefRowMeta || ref.owner_table != 37 ||
                ref.flags != 20) continue;
            if (open.appearance_private_span != 0 || ref.target_source_key == 0)
                return fail("Appearance private span is invalid or declared twice");
            open.appearance_private_span = ref.target_source_key;
        }
        if (open.appearance_private_span == 0 ||
            !table.AddPersonnelAppearancePrivateSpanInPack(
                manifest.pack_scope, manifest.pack_id, manifest.source_title,
                open.appearance_private_span)) return fail("Appearance private span was refused");
        for (uint32_t i = 0; i < entry.count; ++i) {
            PersonnelAppearancePrivateRow row;
            row.pack_ordinal = open.pack_ordinal;
            binary_pack::IdentityDisk ident{};
            if (!open.file.ReadRecord(entry, i, row.payload.data(), 0xFF0, error) ||
                !open.file.ReadIdentity(entry, i, &ident, error)) return false;
            row.source_title = manifest.source_title;
            row.pack_scope = manifest.pack_scope;
            row.source_appearance_result_id = ident.source_key;
            row.descriptor_ordinal = ident.source_index;
            for (const auto& ref : refs) {
                if (ref.kind != binary_pack::kRefConditional || ref.owner_table != 37 ||
                    ref.owner_index != i || ref.flags != 1) continue;
                PersonnelAppearancePrivateRow::ConditionBinding binding;
                binding.slot_index = ref.aux0;
                binding.position = ref.aux1;
                binding.host_persistent_key = ref.target_source_key;
                row.condition_bindings.push_back(binding);
            }
            const bool has_nation = (ident.aux & 1u) != 0;
            if (!table.AddPersonnelAppearancePrivateRowInPack(
                    manifest.pack_scope, manifest.pack_id, row, ident.persistent_token,
                    has_nation, ident.aux >> 8)) {
                return fail("Appearance row was refused");
            }
        }
    }
    if (open.file.Find(TableId::kPersonnelD40, &entry) && entry.count != 0) {
        if (entry.stride != 0x40) return fail("D40 stride mismatch");
        for (uint32_t i = 0; i < entry.count; ++i) {
            uint8_t raw[0x40] = {};
            binary_pack::IdentityDisk ident{};
            if (!open.file.ReadRecord(entry, i, raw, sizeof(raw), error) ||
                !open.file.ReadIdentity(entry, i, &ident, error)) return false;
            PersonnelD40PrivateRow row;
            row.pack_ordinal = open.pack_ordinal;
            row.source_title = manifest.source_title;
            row.pack_scope = manifest.pack_scope;
            if (ident.source_key != ident.source_index)
                return fail("D40 contextual identity does not match its declared ordinal");
            bool has_source_id = false;
            for (const auto& ref : refs) {
                if (ref.kind != binary_pack::kRefRowMeta || ref.owner_table != 32 ||
                    ref.owner_index != i || ref.flags != 10) continue;
                if (has_source_id) return fail("D40 source identity is declared twice");
                row.source_d40_id = ref.target_source_key;
                has_source_id = true;
            }
            if (!has_source_id) return fail("D40 contextual row has no source D40 identity");
            row.source_template_id = ident.persistent_token;
            row.descriptor_ordinal = ident.source_index;
            std::memcpy(row.payload.data(), raw + 4, PERSONNEL_D40_PAYLOAD_BYTES);
            if (!table.AddPersonnelD40PrivateRow(row)) return fail("D40 row was refused");
            if (row.source_d40_id != 0 &&
                !PersonnelEquipmentRegistry::Instance().StageD40SourceIdentityInPack(
                    manifest.pack_scope, manifest.source_title, row.source_d40_id, ident.source_index)) {
                return fail("D40 source identity was refused");
            }
            ++manifest.personnel_private_d40_row_count;
        }
    }
    if (open.file.Find(TableId::kPersonnelCrewDefinition, &entry) && entry.count != 0) {
        if (entry.stride != 0x18) return fail("Crew definition stride mismatch");
        for (uint32_t i = 0; i < entry.count; ++i) {
            PersonnelCrewDefinitionPrivateRow row;
            row.pack_ordinal = open.pack_ordinal;
            binary_pack::IdentityDisk ident{};
            if (!open.file.ReadRecord(entry, i, row.payload.data(), 0x18, error) ||
                !open.file.ReadIdentity(entry, i, &ident, error)) return false;
            row.source_title = manifest.source_title;
            row.source_crew_definition_row = ident.source_key;
            row.descriptor_ordinal = ident.source_index;
            if (ident.persistent_token != 0) {
                uint32_t payload_token = 0;
                std::memcpy(&payload_token,
                            row.payload.data() + PERSONNEL_CREW_DEFINITION_TOKEN_OFFSET,
                            sizeof(payload_token));
                if (ident.persistent_token != payload_token) {
                    return fail("Crew definition persistent token disagrees with its payload");
                }
            }
            const bool has_nation = (ident.aux & 1u) != 0;
            const uint32_t source_nation = ident.aux >> 8;
            if (has_nation && source_nation > 2u) {
                return fail("Crew definition source nation is outside 0..2");
            }
            bool has_selected_appearance = false;
            uint32_t selected_appearance_result_id = 0;
            for (const auto& ref : refs) {
                if (ref.kind != binary_pack::kRefRowMeta || ref.owner_table != 35 ||
                    ref.owner_index != i || ref.flags != 1) continue;
                if (has_selected_appearance && selected_appearance_result_id != ref.aux0) {
                    return fail("Crew definition declares conflicting selected appearance hints");
                }
                has_selected_appearance = true;
                selected_appearance_result_id = ref.aux0;
            }
            if (!table.AddPersonnelCrewDefinitionPrivateRowInPack(
                    manifest.pack_scope, manifest.pack_id, row,
                    has_nation, has_nation ? source_nation : 0u,
                    has_selected_appearance, selected_appearance_result_id)) {
                return fail("Crew definition row was refused");
            }
            ++manifest.personnel_private_crew_definition_row_count;
        }
    }
    for (const auto& ref : refs) {
        if (ref.kind == binary_pack::kRefRowMeta && ref.owner_table == 35 && ref.flags == 2) {
            ++manifest.personnel_private_blocked_row_count;
        }
    }
    if (open.file.Find(TableId::kPersonnelD38, &entry) && entry.count != 0) {
        if (entry.stride != 0x38) return fail("D38 stride mismatch");
        for (uint32_t i = 0; i < entry.count; ++i) {
            PersonnelD38PrivateRow row;
            row.pack_ordinal = open.pack_ordinal;
            binary_pack::IdentityDisk ident{};
            if (!open.file.ReadRecord(entry, i, row.payload.data(), 0x38, error) ||
                !open.file.ReadIdentity(entry, i, &ident, error)) return false;
            row.source_title = manifest.source_title;
            row.pack_scope = manifest.pack_scope;
            row.source_weapon_set_id = ident.source_key;
            row.descriptor_ordinal = ident.source_index;
            for (const auto& ref : refs) {
                if (ref.kind != binary_pack::kRefRowMeta || ref.owner_table != 31 ||
                    ref.owner_index != i) continue;
                if (ref.flags == 10) {
                    row.has_primary_selector_key = true;
                    row.primary_selector_key = ref.target_source_key;
                } else if (ref.flags == 11) {
                    row.has_combination_declaration = true;
                    row.combination_identity = ref.target_source_key;
                    row.combination_primary_logical_ordinal = ref.field_offset;
                    row.combination_primary_persistent_key = ref.aux0;
                    row.combination_secondary_logical_ordinal = ref.aux1;
                    row.combination_secondary_persistent_key = ref.aux2;
                } else if (ref.flags == 13) {
                    row.primary_selector_source_domain = true;
                }
            }
            if (!table.AddPersonnelD38PrivateRow(row)) return fail("D38 row was refused");
        }
    }
    for (const auto& ref : refs) {
        if (ref.kind != binary_pack::kRefRowMeta || ref.owner_table != 31 ||
            ref.flags != 12) continue;
        PersonnelD38CombinationPair pair;
        pair.pack_scope = manifest.pack_scope;
        pair.combination_selector = ref.target_source_key;
        pair.primary_logical_ordinal = ref.field_offset;
        pair.primary_persistent_key = ref.aux0;
        pair.secondary_logical_ordinal = ref.aux1;
        pair.secondary_persistent_key = ref.aux2;
        if (!table.AddPersonnelD38CombinationPair(pair))
            return fail("D38 combination identity was refused");
    }
    if (open.file.Find(TableId::kPersonnelBodyName, &entry) && entry.count != 0) {
        if (entry.stride != 0x44) return fail("Body-name stride mismatch");
        for (uint32_t i = 0; i < entry.count; ++i) {
            std::array<uint8_t, BODY_NAME_ROW_STRIDE> raw{};
            binary_pack::IdentityDisk ident{};
            if (!open.file.ReadRecord(entry, i, raw.data(), raw.size(), error) ||
                !open.file.ReadIdentity(entry, i, &ident, error)) return false;
            std::string stem;
            for (const auto& ref : refs) {
                if (ref.kind == binary_pack::kRefRowMeta && ref.owner_table == 25 &&
                    ref.owner_index == i && !text_of(ref, &stem)) return false;
            }
            if (!table.AddPersonnelBodyNamePrivateRow(
                    manifest.source_title, ident.source_key, stem,
                    raw.data() + BODY_NAME_PAYLOAD_OFFSET, BODY_NAME_PAYLOAD_BYTES,
                    open.pack_ordinal)) {
                return fail("Body-name row was refused");
            }
        }
    }
    if (open.file.Find(TableId::kPersonnelStaticDescriptor, &entry) && entry.count != 0) {
        if (entry.stride != 0x3C) return fail("Static descriptor stride mismatch");
        for (uint32_t i = 0; i < entry.count; ++i) {
            std::array<uint8_t, STATIC_DESCRIPTOR_ROW_STRIDE> raw{};
            binary_pack::IdentityDisk ident{};
            if (!open.file.ReadRecord(entry, i, raw.data(), raw.size(), error) ||
                !open.file.ReadIdentity(entry, i, &ident, error)) return false;
            if (!table.AddPersonnelStaticDescriptorPrivateRow(
                    manifest.source_title, ident.source_index, ident.persistent_token,
                    raw.data() + STATIC_DESCRIPTOR_PAYLOAD_OFFSET,
                    STATIC_DESCRIPTOR_PAYLOAD_BYTES, ident.source_key, open.pack_ordinal)) {
                return fail("Static descriptor row was refused");
            }
        }
    }

    for (const auto& ref : refs) {
        if (ref.kind != binary_pack::kRefMembership) continue;
        if (ref.flags == 1) {
            SingleVehicleMembershipRecord record;
            record.pack_scope = manifest.pack_scope;
            record.source_title = manifest.source_title;
            record.record_ordinal = ref.width;
            record.source_side = ref.aux0;
            record.source_category = ref.aux1;
            record.source_vehicle_row = ref.aux2;
            record.source_crew_row = ref.reserved0;
            m_single_vehicle_membership.push_back(record);
        } else if (ref.flags == 2) {
            SpecialistTeamMembershipRecord record;
            record.pack_scope = manifest.pack_scope;
            record.source_title = manifest.source_title;
            record.record_ordinal = ref.width;
            record.source_side = ref.aux0;
            record.source_category = ref.aux1;
            record.source_team_row = ref.aux2;
            record.source_label_name_index = ref.reserved0;
            record.host_label_name_index = ref.reserved1;
            record.initial_tier = ref.target_source_key;
            record.node_type = ref.field_offset;
            m_specialist_teams_membership.push_back(record);
        } else if ((ref.flags & 4u) != 0) {
            SingleVehicleCellRoute route;
            route.pack_scope = manifest.pack_scope;
            route.source_side = ref.aux0;
            route.source_category_row = ref.aux1;
            route.aio_nation = ref.reserved0;
            route.claimed_by_membership = (ref.flags & 16u) != 0;
            route.route_kind = (ref.flags & 8u) != 0 ? SingleVehicleRouteKind::AioCategory
                                                     : SingleVehicleRouteKind::HostRow;
            if (route.route_kind == SingleVehicleRouteKind::AioCategory) {
                route.aio_category_id = ref.target_source_key;
            } else {
                route.host_category_row = ref.aux2;
            }
            if ((ref.flags & 1u) != 0) m_single_vehicle_cell_routes.push_back(route);
            if ((ref.flags & 2u) != 0) m_specialist_teams_cell_routes.push_back(route);
        }
    }
    for (const auto& ref : refs) {
        if (ref.kind != binary_pack::kRefNation) continue;
        ShadowTable::CMBSTypicalSoftFactors factors;
        factors.lead = ref.aux1 & 0xFFu;
        factors.exp = (ref.aux1 >> 8) & 0xFFu;
        factors.mot = (ref.aux1 >> 16) & 0xFFu;
        factors.fit = ref.aux1 >> 24;
        factors.sup = ref.aux2;
        const bool ok = ref.flags == 1
            ? table.SetCMBSNationDefaultSoftFactors(static_cast<int32_t>(ref.owner_index), factors)
            : table.SetCMBSNationSoftFactors(static_cast<int32_t>(ref.owner_index), ref.aux0, factors);
        if (!ok) return fail("Nation soft factors were refused");
    }
    uint32_t fortification_count = 0;
    for (const auto& ref : refs) {
        if (ref.kind != binary_pack::kRefFortification) continue;
        if ((ref.aux0 != 7 && ref.aux0 != 11) || ref.aux1 == 0 || ref.aux2 != ref.aux1) {
            return fail("Fortification route is not an identity route");
        }
        if (ref.aux0 == 7 && ref.aux2 >= 5) return fail("Fortification tag-7 row is outside the native table");
        if (ref.aux0 == 11) {
            if (ref.aux2 >= 8) return fail("Fortification tag-11 row is outside the native table");
            const uintptr_t host_base = table.HostBase();
            if (host_base == 0) return fail("Tag-11 identity route needs the host image");
            const uintptr_t row_va = host_base + (0x00B23920 - 0x400000) +
                                     static_cast<uintptr_t>(ref.aux2) * 0x30;
            uint32_t ordinal = 0;
            std::memcpy(&ordinal, reinterpret_cast<const void*>(row_va), sizeof(ordinal));
            if (ordinal != ref.aux2) return fail("Host tag-11 ordinal disagrees with the identity route");
        }
        ++fortification_count;
    }
    manifest.fortification_minefield_route_count = fortification_count;

    std::vector<IndepBuildingCapability> capabilities;
    for (const auto& ref : refs) {
        if (ref.kind != binary_pack::kRefCapability) continue;
        IndepBuildingCapability cap;
        cap.id = static_cast<int32_t>(ref.target_source_key);
        cap.has_lod1 = (ref.flags & 1u) != 0;
        cap.has_roof_submesh = (ref.flags & 2u) != 0;
        cap.max_levels = ref.aux0;
        cap.max_wall_levels = ref.aux1;
        std::string variants;
        if (!text_of(ref, &variants)) return false;
        size_t cursor = 0;
        while (cursor < variants.size()) {
            const size_t comma = variants.find(',', cursor);
            const std::string piece = variants.substr(cursor, comma == std::string::npos
                                                                  ? std::string::npos : comma - cursor);
            cap.valid_variants.push_back(std::atoi(piece.c_str()));
            if (comma == std::string::npos) break;
            cursor = comma + 1;
        }
        if (cap.valid_variants.empty()) return fail("Capability has no variants");
        capabilities.push_back(std::move(cap));
    }
    if (!capabilities.empty()) {
        std::string caps_error;
        if (!IndepBuildingRuntime::Instance().RegisterPackCapabilities(
                manifest.pack_id, capabilities, &caps_error)) {
            if (error) *error = caps_error;
            return fail("Indep capability registration failed");
        }
        manifest.wave3_indep_capabilities_loaded = true;
        manifest.wave3_indep_capabilities_document.clear();
    } else if (!manifest.wave3_indep_capabilities_document.empty()) {
        return fail("Indep capabilities were declared but the runtime table has none");
    }

    for (const auto& ref : refs) {
        if (ref.kind != binary_pack::kRefRowMeta || ref.owner_table != 22) continue;
        if (ref.target_source_key == 0 || ref.aux0 == 0) continue;
        PendingCrewSlotIdentity pending;
        pending.manifest_index = m_loaded_manifests.size();
        pending.source_crew_template_id = ref.target_source_key;
        pending.source_slot_index = ref.flags & 0xFFu;
        pending.host_template_index = ref.aux0;
        pending.seat_value = ref.aux1;
        pending.source_crew_definition_row = ref.aux2;
        pending.equipment_declared = (ref.flags & 0x100u) != 0;
        if (!text_of(ref, &pending.role_name)) return false;
        m_pending_crew_slot_identities.push_back(std::move(pending));
    }

    uint32_t weapon_metadata = 0;
    for (const auto& ref : refs) {
        if (ref.kind != binary_pack::kRefRowMeta || ref.owner_table != 2) continue;
        if (ref.target_source_key == 0) return fail("Weapon metadata has a zero weapon_id");
        ++weapon_metadata;
    }
    if (weapon_metadata != 0) {
        AIO_LOG_WARN("[PakLoader] Pack %s: %u weapon metadata references retained; no verified "
                     "native weapon profiles imported, host templates remain in use",
                     manifest.pack_id.c_str(), weapon_metadata);
    }
    if (open.file.Find(TableId::kPersonnelProfile, &entry) && entry.count != 0) {
        if (entry.stride != PERSONNEL_PROFILE_STRIDE) return fail("Profile stride mismatch");
        for (uint32_t i = 0; i < entry.count; ++i) {
            PersonnelProfilePrivateRow row;
            row.pack_ordinal = open.pack_ordinal;
            binary_pack::IdentityDisk ident{};
            if (!open.file.ReadRecord(entry, i, row.payload.data(), PERSONNEL_PROFILE_STRIDE, error) ||
                !open.file.ReadIdentity(entry, i, &ident, error)) return false;
            row.source_title = manifest.source_title;
            row.source_profile_row_id = ident.source_key;
            row.descriptor_ordinal = ident.source_index;
            row.selector_entry_count = ident.aux;
            if (row.selector_entry_count == 0 ||
                row.selector_entry_count > PERSONNEL_PROFILE_SELECTOR_LIMIT) {
                return fail("Profile row selector count is outside the loader limit");
            }
            if (!table.AddPersonnelProfilePrivateRowInPack(
                    manifest.pack_scope, manifest.pack_id, row)) {
                return fail("Profile row was refused");
            }
            ++manifest.personnel_private_profile_row_count;
        }
    }
    for (const auto& ref : refs) {
        if (ref.kind != binary_pack::kRefRowMeta || ref.owner_table != 36) continue;
        if (ref.flags == 2) {
            ++manifest.personnel_private_blocked_row_count;
            continue;
        }
        if (ref.flags != 1 || ref.aux1 > 2) continue;
        table.AddPersonnelAppearanceNationHint(manifest.pack_scope, ref.aux0, ref.aux1);
    }

    {
        struct EquipRow {
            bool header = false;
            uint32_t source_template_id = 0;
            uint32_t host = 0;
            uint32_t source_d40 = 0;
            uint32_t smallarm = 0;
            uint32_t support = 0;
            uint32_t bits = 0;
            std::string status;
            bool slot_seen[3] = {};
            bool unmapped[3] = {};
            uint32_t packet[3] = {};
            uint32_t count[3] = {};
        };
        std::map<uint32_t, EquipRow> equipment_rows;
        auto& registry = PersonnelEquipmentRegistry::Instance();
        for (const auto& ref : refs) {
            if (ref.kind != binary_pack::kRefEquipment) continue;
            const uint32_t shape = ref.flags & 0xFu;
            if (shape == 1) {
                PersonnelAmmoRequestBinding binding;
                binding.source_title = manifest.source_title;
                binding.source_template_id = ref.target_source_key;
                binding.source_d40_id = ref.aux0;
                binding.request_slot = ref.aux1;
                binding.source_packet_id = ref.aux2;
                binding.base_count = ref.field_offset;
                binding.host_ammo_id = ref.width;
                if (!text_of(ref, &binding.status)) return false;
                if (binding.source_template_id == 0 || binding.request_slot > 2) {
                    return fail("Ammo request binding is outside the three-pair window");
                }
                if (!registry.AddAmmoRequestBinding(binding)) {
                    return fail("Ammo request binding was refused");
                }
                ++manifest.personnel_ammo_request_binding_count;
            } else if (shape == 2) {
                EquipRow& row = equipment_rows[ref.owner_index];
                if (row.header) return fail("Equipment row header is duplicated");
                row.header = true;
                row.source_template_id = ref.target_source_key;
                row.host = ref.aux0;
                row.source_d40 = ref.aux1;
                row.bits = ref.aux2;
                row.smallarm = ref.field_offset;
                row.support = ref.width;
                if (!text_of(ref, &row.status)) return false;
            } else if (shape == 3) {
                if (ref.aux0 > 2) return fail("Equipment ammo slot is outside 0..2");
                EquipRow& row = equipment_rows[ref.owner_index];
                if (row.slot_seen[ref.aux0]) return fail("Equipment ammo slot is duplicated");
                row.slot_seen[ref.aux0] = true;
                row.unmapped[ref.aux0] = (ref.flags & 0x10u) != 0;
                row.packet[ref.aux0] = ref.aux1;
                row.count[ref.aux0] = ref.aux2;
                if (row.unmapped[ref.aux0]) ++manifest.personnel_ammo_request_unmapped_count;
            } else {
                return fail("Equipment ref has an unknown shape");
            }
        }
        for (auto& item : equipment_rows) {
            EquipRow& row = item.second;
            if (!row.header || row.source_template_id == 0) {
                return fail("Equipment ammo slot has no template header");
            }
            const bool has_host = (row.bits & 1u) != 0;
            if (!has_host) {
                if (!row.status.empty() && row.status != "NO_PRIVATE_CREW_ROW") {
                    return fail("Source-only equipment row claims a host template");
                }
                ++manifest.personnel_equipment_source_only_count;
                continue;
            }
            if (row.status == "NO_PRIVATE_CREW_ROW") {
                return fail("Equipment row carries a host template and NO_PRIVATE_CREW_ROW");
            }
            PersonnelTemplateEquipment equipment;
            equipment.host_template_index = row.host;
            equipment.source_title = manifest.source_title;
            equipment.source_template_id = row.source_template_id;
            equipment.source_d40_id = row.source_d40;
            if ((row.bits & 2u) != 0) {
                equipment.has_smallarm = true;
                equipment.smallarm_id = row.smallarm;
            }
            if ((row.bits & 4u) != 0) {
                equipment.has_support_weapon = true;
                equipment.support_weapon_id = row.support;
                equipment.support_weapon_is_source_id = (row.bits & 8u) != 0;
            }
            for (uint32_t slot = 0; slot < 3; ++slot) {
                if (!row.slot_seen[slot] || row.unmapped[slot]) continue;
                equipment.ammo_request_slots[slot] = row.packet[slot];
                equipment.ammo_base_counts[slot] = row.count[slot];
                ++equipment.ammo_request_count;
                if (slot == 0) {
                    equipment.ammo_request_slot = 0;
                    equipment.ammo_packet_id = row.packet[slot];
                    equipment.ammo_base_count = row.count[slot];
                }
            }
            equipment.has_ammo_request = equipment.ammo_request_count != 0;
            if (!equipment.has_smallarm && !equipment.has_support_weapon &&
                !equipment.has_ammo_request) {
                ++manifest.personnel_equipment_empty_declaration_count;
                continue;
            }
            PendingEquipmentTemplate pending;
            pending.manifest_index = m_loaded_manifests.size();
            pending.host_template_index = equipment.host_template_index;
            pending.source_template_id = equipment.source_template_id;
            pending.source_d40_id = equipment.source_d40_id;
            pending.has_smallarm = equipment.has_smallarm;
            pending.smallarm_id = equipment.smallarm_id;
            pending.has_support_weapon = equipment.has_support_weapon;
            pending.support_weapon_id = equipment.support_weapon_id;
            pending.support_weapon_is_source_id = equipment.support_weapon_is_source_id;
            pending.ammo_request_count = equipment.ammo_request_count;
            for (uint32_t slot = 0; slot < 3; ++slot) {
                pending.ammo_packet[slot] = equipment.ammo_request_slots[slot];
                pending.ammo_count[slot] = equipment.ammo_base_counts[slot];
            }
            m_pending_equipment.push_back(pending);
        }
    }

    return true;
}

bool PakLoader::ConsumeRuntimeTables(const std::string& pack_dir, PackManifest& manifest) {
    if (!manifest.has_runtime_tables) {
        AIO_LOG_ERROR("[PakLoader] Pack '%s' has no accepted runtime_tables declaration; "
                      "a file at the fixed path is not a fallback",
                      manifest.pack_id.c_str());
        return false;
    }
    const std::filesystem::path pack_root = std::filesystem::path(pack_dir).lexically_normal();
    const std::filesystem::path declared =
        (pack_root / manifest.runtime_tables_path).lexically_normal();
    const std::string pack_prefix = pack_root.string();
    const std::string declared_text = declared.string();
    if (declared_text.size() <= pack_prefix.size() ||
        declared_text.compare(0, pack_prefix.size(), pack_prefix) != 0 ||
        (declared_text[pack_prefix.size()] != '\\' && declared_text[pack_prefix.size()] != '/')) {
        AIO_LOG_ERROR("[PakLoader] runtime_tables.path escapes the pack directory: %s",
                      manifest.runtime_tables_path.c_str());
        return false;
    }
    const std::string path = declared_text;
    OpenRuntimeTable open;
    open.pack_dir = pack_dir;
    open.pack_ordinal = static_cast<uint32_t>(m_open_runtime_tables.size());
    std::string error;
    if (!open.file.Open(path, &error)) {
        AIO_LOG_ERROR("[PakLoader] Declared runtime tables cannot be opened, JSON content is not a fallback: %s",
                      error.c_str());
        return false;
    }
    std::string title(open.file.source_title(), open.file.source_title_length());
    if (title != manifest.runtime_tables_source_title || title != manifest.source_title) {
        AIO_LOG_ERROR("[PakLoader] Runtime table title '%s' does not match declared '%s'",
                      title.c_str(), manifest.runtime_tables_source_title.c_str());
        return false;
    }
    if (open.file.host_abi() != manifest.runtime_tables_host_abi ||
        open.file.host_abi() != binary_pack::kHostAbiX86) {
        AIO_LOG_ERROR("[PakLoader] Runtime table host ABI does not match the declared x86 ABI");
        return false;
    }
    if (manifest.runtime_tables_host_profile != "CMSF2 v2.13" ||
        open.file.host_profile() != binary_pack::kHostProfileCmsf2V213) {
        AIO_LOG_ERROR("[PakLoader] Runtime table host profile does not match declared CMSF2 v2.13");
        return false;
    }
    if (manifest.runtime_tables_layout_version != kCanonicalLayoutVersion ||
        manifest.runtime_tables_format != "aio.runtime-tables.v1") {
        AIO_LOG_ERROR("[PakLoader] Runtime table format/layout declaration is not the supported v1");
        return false;
    }

    std::vector<binary_pack::ResourceRefDisk> refs;
    if (!ReadRefs(open.file, &refs, &error)) {
        AIO_LOG_ERROR("[PakLoader] %s", error.c_str());
        return false;
    }
    size_t weapon_refs = 0;
    for (const auto& ref : refs) {
        if (ref.owner_table != static_cast<uint32_t>(TableId::kWeapon) ||
            ref.kind != binary_pack::kRefRowMeta) {
            continue;
        }
        if (ref.target_source_key == 0) {
            AIO_LOG_ERROR("[PakLoader] Invalid weapon metadata at row %u: weapon_id is zero",
                          ref.owner_index);
            return false;
        }
        ++weapon_refs;
    }
    if (weapon_refs != 0) {
        AIO_LOG_WARN("[PakLoader] Pack %s: %zu weapon metadata references retained in the "
                     "runtime table; no verified native weapon profiles imported, host templates "
                     "remain in use",
                     manifest.pack_id.c_str(), weapon_refs);
    }


    // Register vehicles before ConsumeDedicatedSections (which registers pools and
    // checks FindVehicleBySourceIdInPack for child == 4), and register formations
    // and purchase entries after ConsumeDedicatedSections so HasPoolRemap sees all
    // pack pools and host-equivalent pool slots.
    binary_pack::DirectoryEntry vehicles{};
    if (open.file.Find(TableId::kVehicle, &vehicles)) {
        std::array<uint8_t, VEHICLE_RECORD_STRIDE> row{};
        for (uint32_t i = 0; i < vehicles.count; ++i) {
            binary_pack::IdentityDisk identity{};
            if (!open.file.ReadRecord(vehicles, i, row.data(), 0x24F8, &error) ||
                !open.file.ReadIdentity(vehicles, i, &identity, &error)) {
                AIO_LOG_ERROR("[PakLoader] %s", error.c_str());
                return false;
            }
            std::string name;
            uint32_t host_template = 0;
            uint32_t nation = 0;
            bool has_nation = false;
            bool has_source = (identity.aux & 1u) != 0;
            uint32_t virtual_slot = 0;
            for (const auto& ref : refs) {
                if (ref.kind == binary_pack::kRefVehicleMeta && ref.owner_index == i) {
                    host_template = ref.aux0;
                    nation = ref.aux1;
                    has_nation = (ref.flags & 2u) != 0;
                    virtual_slot = ref.field_offset;
                    if (!open.file.ReadString(ref.string_offset, ref.string_length, &name, &error)) {
                        AIO_LOG_ERROR("[PakLoader] %s", error.c_str());
                        return false;
                    }
                }
            }
            if (!ShadowTable::Instance().RegisterVehicleRuntimeRow(
                    virtual_slot, open.pack_ordinal, row.data(), row.size(),
                    identity.source_key, has_source,
                    manifest.source_title, host_template, name, manifest.pack_scope,
                    manifest.pack_id, has_nation, nation)) {
                AIO_LOG_ERROR("[PakLoader] Vehicle row %u failed to register", i);
                return false;
            }
        }
    }

    binary_pack::DirectoryEntry weather{};
    if (manifest.has_weather_climate) {
        if (!open.file.Find(TableId::kWeatherClimate, &weather) || weather.count < 4) {
            AIO_LOG_ERROR("[PakLoader] Weather domain declared but section 8 is missing");
            return false;
        }
        uint32_t masks[4] = {};
        for (uint32_t i = 0; i < 4; ++i) {
            uint8_t rec[8] = {};
            if (!open.file.ReadRecord(weather, i, rec, sizeof(rec), &error)) return false;
            std::memcpy(&masks[i], rec, 4);
        }
        std::vector<int> years;
        for (uint32_t i = 4; i < weather.count; ++i) {
            uint8_t rec[8] = {};
            int year = 0;
            if (!open.file.ReadRecord(weather, i, rec, sizeof(rec), &error)) return false;
            std::memcpy(&year, rec, 4);
            years.push_back(year);
        }
        if (!WeatherClimateUnlock::Instance().RegisterDecoded(
                manifest.pack_id, masks[0], masks[1], masks[2], masks[3],
                years.data(), years.size(), &error)) {
            AIO_LOG_ERROR("[PakLoader] Weather decode failed: %s", error.c_str());
            return false;
        }
    }

    if (manifest.has_wave1_map_assets && !open.file.Find(TableId::kWave1Terrain, nullptr)) {
        AIO_LOG_ERROR("[PakLoader] Wave 1 domain declared but section 9 is missing");
        return false;
    }
    binary_pack::DirectoryEntry wave1{};
    if (open.file.Find(TableId::kWave1Terrain, &wave1) && wave1.count != 0) {
        std::vector<Wave1TerrainUnlock::GroundRequest> grounds;
        std::vector<Wave1TerrainUnlock::FlavorRequest> flavors;
        std::vector<Wave1TerrainUnlock::DoodadGroupRequest> doodads;
        for (uint32_t i = 0; i < wave1.count; ++i) {
            binary_pack::Wave1Disk disk{};
            if (!open.file.ReadRecord(wave1, i, &disk, sizeof(disk), &error)) return false;
            if (disk.kind == binary_pack::kWave1Ground) {
                Wave1TerrainUnlock::GroundRequest request{};
                request.requested = true;
                request.key = disk.key_or_id;
                request.row_index = disk.row_index;
                grounds.push_back(request);
            } else if (disk.kind == binary_pack::kWave1Flavor) {
                Wave1TerrainUnlock::FlavorRequest request{};
                request.requested = true;
                request.flavor_id = static_cast<uint8_t>(disk.key_or_id);
                request.row_index = disk.row_index;
                flavors.push_back(request);
            } else if (disk.kind == binary_pack::kWave1Doodad) {
                Wave1TerrainUnlock::DoodadGroupRequest request{};
                request.requested = true;
                request.group_id = disk.key_or_id;
                std::memcpy(request.payload.data(), disk.payload, sizeof(disk.payload));
                doodads.push_back(request);
            } else {
                AIO_LOG_ERROR("[PakLoader] Unknown wave1 record kind %u", disk.kind);
                return false;
            }
        }
        if (!Wave1TerrainUnlock::Instance().RegisterDecoded(
                manifest.pack_id, grounds.data(), grounds.size(), flavors.data(), flavors.size(),
                doodads.data(), doodads.size(), &error)) {
            AIO_LOG_ERROR("[PakLoader] Wave 1 decode failed: %s", error.c_str());
            return false;
        }
    }

    binary_pack::DirectoryEntry species{};
    binary_pack::DirectoryEntry placements{};
    const bool has_species = open.file.Find(TableId::kFoliageSpecies, &species) && species.count != 0;
    const bool has_placements =
        open.file.Find(TableId::kFoliagePlacement, &placements) && placements.count != 0;
    if (manifest.has_wave2_foliage_assets && (!has_species || !has_placements)) {
        AIO_LOG_ERROR("[PakLoader] Foliage domain declared but sections 47/48 are missing");
        return false;
    }
    if (has_species || has_placements) {
        if (!has_species || !has_placements) {
            AIO_LOG_ERROR("[PakLoader] Foliage sections 47/48 must both be present");
            return false;
        }
        if (!FoliageTableUnion::Instance().RegisterDecoded(
                manifest.pack_id, open.file, species, placements, &error)) {
            AIO_LOG_ERROR("[PakLoader] Foliage decode failed: %s", error.c_str());
            return false;
        }
    }

    binary_pack::DirectoryEntry facade{};
    const bool has_facade = open.file.Find(TableId::kFacadeStyle, &facade) && facade.count != 0;
    if (manifest.has_wave3_building_assets && !has_facade) {
        AIO_LOG_ERROR("[PakLoader] Facade domain declared but section 49 is missing");
        return false;
    }
    if (has_facade) {
        if (!FacadeStyleTableUnion::Instance().RegisterDecoded(
                manifest.pack_id, open.file, facade, &error)) {
            AIO_LOG_ERROR("[PakLoader] Facade decode failed: %s", error.c_str());
            return false;
        }
    }
    binary_pack::DirectoryEntry roof{};
    const bool expects_roof =
        manifest.has_wave3_roof_union ||
        (manifest.has_wave3_indep_building_assets && !manifest.has_wave3_building_assets);
    const bool has_roof = open.file.Find(TableId::kRoofStyle, &roof) && roof.count != 0;
    if (expects_roof && !has_roof) {
        AIO_LOG_ERROR("[PakLoader] Roof domain declared but section 50 is missing");
        return false;
    }
    if (has_roof) {
        if (!RoofStyleTableUnion::Instance().RegisterDecoded(
                manifest.pack_id, open.file, roof, &error)) {
            AIO_LOG_ERROR("[PakLoader] Roof decode failed: %s", error.c_str());
            return false;
        }
    }

    binary_pack::DirectoryEntry assets{};
    if (open.file.Find(TableId::kSourceAssetProfile, &assets) && assets.count != 0) {
        if (!SourceAssetRegistry::Instance().StageDecoded(
                manifest.pack_scope, manifest.pack_id, manifest.source_title,
                ShadowTable::Instance().HostBase(), open.file, assets, &error)) {
            AIO_LOG_ERROR("[PakLoader] Source asset decode failed: %s", error.c_str());
            return false;
        }
    }

    auto register_identity_rows = [&](TableId id) -> bool {
        binary_pack::DirectoryEntry entry{};
        if (!open.file.Find(id, &entry) || entry.count == 0) return true;
        if (entry.stride > AMMO_RECORD_STRIDE) return false;
        for (uint32_t i = 0; i < entry.count; ++i) {
            uint8_t row[AMMO_RECORD_STRIDE]{};
            binary_pack::IdentityDisk ident{};
            if (!open.file.ReadRecord(entry, i, row, entry.stride, &error) ||
                !open.file.ReadIdentity(entry, i, &ident, &error)) {
                AIO_LOG_ERROR("[PakLoader] Section %u row %u read failed: %s",
                              static_cast<uint32_t>(id), i, error.c_str());
                return false;
            }
            const uint32_t section = static_cast<uint32_t>(id);
            bool ok = false;
            if (section == 18) {
                if (entry.stride != sizeof(AmmoNativeRecord_108B)) {
                    AIO_LOG_ERROR("[PakLoader] Ammo row stride is not 0x6C");
                    return false;
                }
                uint32_t descriptor_reference = 0;
                std::memcpy(&descriptor_reference, row + AMMO_ROW_DESCRIPTOR_INDEX_OFFSET,
                            sizeof(descriptor_reference));
                if (descriptor_reference >= PRIVATE_AMMO_DESCRIPTOR_REFERENCE_BASE &&
                    descriptor_reference < PRIVATE_AMMO_DESCRIPTOR_REFERENCE_END) {
                    PackManifest::AmmoDescriptorBinding binding{};
                    binding.host_ammo_id = ident.source_key;
                    binding.descriptor_ordinal =
                        descriptor_reference - PRIVATE_AMMO_DESCRIPTOR_REFERENCE_BASE;
                    manifest.ammo_descriptor_bindings.push_back(binding);
                } else if (descriptor_reference >= NATIVE_AMMO_DESCRIPTOR_ROW_COUNT) {
                    AIO_LOG_ERROR("[PakLoader] Ammo row %u ships descriptor value 0x%08X: neither a native descriptor index nor a tagged private reference",
                                  ident.source_key, descriptor_reference);
                    return false;
                }
                uint32_t view_reference = 0;
                std::memcpy(&view_reference, row + AMMO_ROW_MODEL_VIEW_INDEX_OFFSET,
                            sizeof(view_reference));
                if (view_reference >= PRIVATE_AMMO_MODEL_VIEW_REFERENCE_BASE &&
                    view_reference < PRIVATE_AMMO_MODEL_VIEW_REFERENCE_END) {
                    PackManifest::AmmoModelViewBinding binding{};
                    binding.host_ammo_id = ident.source_key;
                    binding.view_ordinal =
                        view_reference - PRIVATE_AMMO_MODEL_VIEW_REFERENCE_BASE;
                    manifest.ammo_model_view_bindings.push_back(binding);
                } else if (view_reference >= NATIVE_AMMO_MODEL_VIEW_ROW_COUNT) {
                    AIO_LOG_ERROR("[PakLoader] Ammo row %u ships model-view value 0x%08X: neither a native view index nor a tagged private reference",
                                  ident.source_key, view_reference);
                    return false;
                }
                uint32_t counter_reference = 0;
                std::memcpy(&counter_reference, row + AMMO_ROW_COUNTER_INDEX_OFFSET,
                            sizeof(counter_reference));
                if (counter_reference >= NATIVE_AMMO_COUNTER_ROW_COUNT &&
                    (counter_reference < PRIVATE_AMMO_COUNTER_REFERENCE_BASE ||
                     counter_reference >= PRIVATE_AMMO_COUNTER_REFERENCE_END)) {
                    AIO_LOG_ERROR("[PakLoader] Ammo row %u ships counter-category value 0x%08X: outside native and private counter bands",
                                  ident.source_key, counter_reference);
                    return false;
                }
                ok = ShadowTable::Instance().RegisterNativeAmmoRow(
                         ident.source_key, ident.persistent_token) &&
                     ShadowTable::Instance().RegisterSourceAmmoIdentity(
                         manifest.source_title, ident.source_index, ident.source_key);
                if (ok) {
                    manifest.ammo_native_row_ids.push_back(ident.source_key);
                    if (ident.source_index != 0) {
                        manifest.ammo_source_ids.emplace_back(ident.source_key, ident.source_index);
                    }
                }
            } else if (section == 19) {
                if (ident.source_index >= PRIVATE_AMMO_DESCRIPTOR_ORDINAL_LIMIT) {
                    AIO_LOG_ERROR("[PakLoader] Ammo descriptor ordinal %u exceeds tagged band limit %u",
                                  ident.source_index, PRIVATE_AMMO_DESCRIPTOR_ORDINAL_LIMIT);
                    return false;
                }
                for (const auto& existing : manifest.ammo_descriptor_ordinals) {
                    if (existing.first == ident.source_index) {
                        AIO_LOG_ERROR("[PakLoader] Ammo descriptor ordinal %u is declared twice",
                                      ident.source_index);
                        return false;
                    }
                }
                ok = ShadowTable::Instance().AddAmmoDescriptorRow(
                    manifest.source_title, ident.source_key, ident.persistent_token,
                    row, entry.stride, open.pack_ordinal);
                if (ok) {
                    manifest.ammo_descriptor_ordinals.emplace_back(
                        ident.source_index, ident.source_key);
                }
            } else if (section == 20) {
                if (ident.source_index >= PRIVATE_AMMO_MODEL_VIEW_ORDINAL_LIMIT) {
                    AIO_LOG_ERROR("[PakLoader] Ammo model-view ordinal %u exceeds tagged band limit %u",
                                  ident.source_index, PRIVATE_AMMO_MODEL_VIEW_ORDINAL_LIMIT);
                    return false;
                }
                for (const auto& existing : manifest.ammo_model_view_ordinals) {
                    if (existing.first == ident.source_index) {
                        AIO_LOG_ERROR("[PakLoader] Ammo model-view ordinal %u is declared twice",
                                      ident.source_index);
                        return false;
                    }
                }
                uint32_t kind = 0;
                memcpy(&kind, row, sizeof(kind));
                ok = ShadowTable::Instance().AddAmmoModelViewRow(
                    manifest.source_title, ident.source_key, kind, row, entry.stride,
                    open.pack_ordinal);
                if (ok) {
                    manifest.ammo_model_view_ordinals.emplace_back(
                        ident.source_index, ident.source_key);
                    ++manifest.ammo_private_model_view_row_count;
                }
            } else if (section == 21) {
                if (ident.source_index >= PRIVATE_AMMO_COUNTER_PRIVATE_ROW_LIMIT) {
                    AIO_LOG_ERROR("[PakLoader] Ammo counter ordinal %u exceeds private limit %u",
                                  ident.source_index, PRIVATE_AMMO_COUNTER_PRIVATE_ROW_LIMIT);
                    return false;
                }
                for (const auto& existing : manifest.ammo_counter_ordinals) {
                    if (existing.first == ident.source_index) {
                        AIO_LOG_ERROR("[PakLoader] Ammo counter ordinal %u is declared twice",
                                      ident.source_index);
                        return false;
                    }
                }
                ok = ShadowTable::Instance().AddAmmoCounterRow(
                    manifest.source_title, ident.source_key, ident.persistent_token,
                    row, entry.stride, open.pack_ordinal);
                if (ok) {
                    manifest.ammo_counter_ordinals.emplace_back(
                        ident.source_index, ident.source_key);
                    ++manifest.ammo_private_counter_category_row_count;
                }
            } else if (section == 22) {
                if (entry.stride != CREW_TEMPLATE_RECORD_STRIDE) {
                    AIO_LOG_ERROR("[PakLoader] Crew-template stride is not 0x54");
                    return false;
                }
                PendingCrewTemplateRow pending;
                pending.manifest_index = m_loaded_manifests.size();
                pending.source_key = ident.source_key;
                pending.persistent_token = ident.persistent_token;
                pending.pack_ordinal = open.pack_ordinal;
                m_pending_crew_templates.push_back(std::move(pending));
                ok = true;
            }
            if (!ok) {
                AIO_LOG_ERROR("[PakLoader] Section %u row %u was refused by the existing registry",
                              section, i);
                return false;
            }
        }
        return true;
    };
    if (!register_identity_rows(TableId::kAmmo) ||
        !register_identity_rows(TableId::kAmmoDescriptor) ||
        !register_identity_rows(TableId::kAmmoModelView) ||
        !register_identity_rows(TableId::kAmmoCounter) ||
        !register_identity_rows(TableId::kCrewTemplate)) {
        return false;
    }
    binary_pack::DirectoryEntry fx_entry{};
    if (open.file.Find(TableId::kVehicleFx, &fx_entry)) {
        if (fx_entry.count == 0 || fx_entry.stride != VEHICLE_FX_RECORD_STRIDE) {
            AIO_LOG_ERROR("[PakLoader] Loop-FX section has invalid private row geometry");
            return false;
        }
        uint32_t host_row_count = 0;
        bool saw_host = false;
        std::vector<VehicleFxBinding> bindings;
        for (const auto& ref : refs) {
            if (ref.owner_table != static_cast<uint32_t>(TableId::kVehicleFx)) continue;
            if (ref.kind == binary_pack::kRefVehicleMeta && (ref.flags & 1u) != 0) {
                if (saw_host) {
                    AIO_LOG_ERROR("[PakLoader] Loop-FX host_row_count is duplicated");
                    return false;
                }
                host_row_count = ref.aux0;
                saw_host = true;
            } else if (ref.kind == binary_pack::kRefRowMeta) {
                VehicleFxBinding binding;
                if (!open.file.ReadString(ref.string_offset, ref.string_length,
                                          &binding.key.source_title, &error) ||
                    binding.key.source_title.empty() || ref.target_source_key == 0) {
                    AIO_LOG_ERROR("[PakLoader] Loop-FX binding has no explicit source identity");
                    return false;
                }
                binding.key.source_vehicle_id = ref.target_source_key;
                binding.pack_scope = manifest.pack_scope;
                binding.private_index[0] = ref.aux0;
                binding.private_index[1] = ref.aux1;
                bindings.push_back(std::move(binding));
            }
        }
        if (!saw_host || host_row_count != VEHICLE_FX_HOST_ROWS) {
            AIO_LOG_ERROR("[PakLoader] Loop-FX union rows declare %u host rows; this build captures %u",
                          host_row_count, VEHICLE_FX_HOST_ROWS);
            return false;
        }
        if (!ShadowTable::Instance().RegisterVehicleFxTable(
                fx_entry.count, host_row_count, open.pack_ordinal, bindings)) {
            AIO_LOG_ERROR("[PakLoader] Loop-FX table of %u rows was refused", fx_entry.count);
            return false;
        }
        manifest.vehicle_fx_row_count = host_row_count + fx_entry.count;
        AIO_LOG_INFO("[PakLoader] Loop-FX union rows: %u rows (%u native + %u private), "
                     "%zu vehicle bindings",
                     manifest.vehicle_fx_row_count, host_row_count, fx_entry.count,
                     bindings.size());
    }
    if (!ConsumeDedicatedSections(open, manifest, refs, &error)) return false;

    binary_pack::DirectoryEntry formations{};
    if (open.file.Find(TableId::kFormation, &formations)) {
        for (uint32_t i = 0; i < formations.count; ++i) {
            uint8_t row[0x180] = {};
            binary_pack::IdentityDisk identity{};
            if (!open.file.ReadRecord(formations, i, row, sizeof(row), &error) ||
                !open.file.ReadIdentity(formations, i, &identity, &error)) {
                AIO_LOG_ERROR("[PakLoader] %s", error.c_str());
                return false;
            }
            ShadowFormation formation{};
            formation.pack_ordinal = open.pack_ordinal;
            formation.source_token = static_cast<uint16_t>(identity.source_key);
            formation.host_token = static_cast<uint16_t>(identity.persistent_token);
            std::memcpy(&formation.echelon, row + 0x08, 4);
            std::memcpy(&formation.name_prefix_host_index, row + 0x0C, 4);
            std::memcpy(&formation.name_suffix_host_index, row + 0x10, 4);
            std::memcpy(&formation.native_ratio, row + 0x20, 4);
            formation.source_title = manifest.source_title;
            formation.pack_scope = manifest.pack_scope;
            bool has_nation = false;
            for (const auto& ref : refs) {
                if (ref.owner_table != static_cast<uint32_t>(TableId::kFormation) ||
                    ref.owner_index != i) {
                    continue;
                }
                if (ref.kind == binary_pack::kRefFormationMeta) {
                    formation.nation = ref.aux0;
                    formation.branch = ref.aux1;
                    formation.category = ref.aux2;
                    formation.aio_category_id = ref.target_source_key;
                    formation.source_side = ref.aux0;
                    formation.virtual_slot_index = ref.field_offset;
                    has_nation = (ref.flags & 1u) != 0;
                    if (!open.file.ReadString(ref.string_offset, ref.string_length,
                                              &formation.debug_name, &error)) {
                        AIO_LOG_ERROR("[PakLoader] %s", error.c_str());
                        return false;
                    }
                } else if (ref.kind == binary_pack::kRefSubUnit) {
                    SubUnitSlot slot{};
                    slot.slot_index = ref.aux0;
                    slot.count = ref.aux1;
                    slot.type_tag = ref.aux2;
                    slot.target_slot = ref.target_source_key;
                    slot.param1 = ref.field_offset;
                    slot.param2 = ref.width;
                    slot.has_source_target_id = (ref.flags & 1u) != 0;
                    slot.source_target_id = static_cast<uint32_t>(ref.addend);
                    slot.has_source_param1 = (ref.flags & 2u) != 0;
                    slot.source_param1 = slot.has_source_param1 ? ref.reserved0 : 0u;
                    slot.has_shadow_vehicle_request = (ref.flags & 4u) != 0;
                    slot.requests_shadow_vehicle = slot.has_shadow_vehicle_request;
                    formation.sub_units.push_back(slot);
                } else if (ref.kind == binary_pack::kRefSlotWeapon) {
                    if (formation.sub_units.empty()) return false;
                    formation.sub_units.back().weapons.push_back(ref.aux1);
                } else if (ref.kind == binary_pack::kRefRarity) {
                    AvailabilityRecord record{};
                    record.month = ref.aux0;
                    record.year = ref.aux1;
                    record.tier = ref.aux2;
                    formation.rarity_records.push_back(record);
                }
            }
            if (formation.host_token < manifest.token_start ||
                formation.host_token > manifest.token_end) {
                AIO_LOG_ERROR("[PakLoader] Formation token %u is outside the pack range",
                              formation.host_token);
                return false;
            }
            if (!ShadowTable::Instance().RegisterFormationInPack(
                    manifest.pack_id, formation, has_nation)) {
                return false;
            }
            for (const auto& slot : formation.sub_units) {
                if (!slot.weapons.empty()) {
                    ShadowTable::Instance().RegisterUnitWeapons(
                        slot.type_tag, slot.target_slot, slot.weapons);
                    ShadowTable::Instance().RegisterSlotWeapons(
                        formation.host_token, slot.slot_index, slot.weapons);
                }
            }
        }
        manifest.formation_count = formations.count;
    }

    binary_pack::DirectoryEntry categories{};
    if (open.file.Find(TableId::kPurchaseCategory, &categories)) {
        for (uint32_t i = 0; i < categories.count; ++i) {
            binary_pack::PurchaseCategoryDisk disk{};
            if (!open.file.ReadRecord(categories, i, &disk, sizeof(disk), &error)) {
                AIO_LOG_ERROR("[PakLoader] %s", error.c_str());
                return false;
            }
            PurchaseCategoryRecord record{};
            record.source_side = disk.source_side;
            record.source_category_row = disk.source_category_row;
            record.host_name_index = disk.host_name_index;
            record.aio_category_id = disk.aio_category_id;
            if (record.aio_category_id == 0 || record.aio_category_id > 0x7FFFFFFFu) {
                AIO_LOG_ERROR("[PakLoader] Purchase category row %u has invalid aio_category_id %u",
                              i, record.aio_category_id);
                return false;
            }
            record.pack_scope = manifest.pack_scope;
            record.source_title = manifest.source_title;
            if (!open.file.ReadString(disk.title_off, disk.title_len, &record.title, &error)) {
                AIO_LOG_ERROR("[PakLoader] %s", error.c_str());
                return false;
            }
            m_purchase_categories.push_back(std::move(record));
        }
        manifest.purchase_aio_category_count = categories.count;
    }
    binary_pack::DirectoryEntry purchases{};
    if (open.file.Find(TableId::kPurchase, &purchases)) {
        binary_pack::DirectoryEntry availability{};
        const bool has_availability = open.file.Find(TableId::kAvailability, &availability);
        for (uint32_t i = 0; i < purchases.count; ++i) {
            binary_pack::PurchaseDisk disk{};
            if (!open.file.ReadRecord(purchases, i, &disk, sizeof(disk), &error)) {
                AIO_LOG_ERROR("[PakLoader] %s", error.c_str());
                return false;
            }
            const uint32_t avail_state =
                (disk.flags >> binary_pack::kPurchaseAvailabilityShift) & 0x3u;
            if (avail_state > 2u) {
                AIO_LOG_ERROR("[PakLoader] Purchase row %u has invalid availability state %u",
                              i, avail_state);
                return false;
            }
            if (disk.availability_count != 0 &&
                (!has_availability || availability.stride != sizeof(AvailabilityRecord) ||
                 disk.availability_index > availability.count ||
                 disk.availability_count > availability.count - disk.availability_index)) {
                AIO_LOG_ERROR("[PakLoader] Purchase row %u availability range [%u +%u) exceeds section 5 (%u rows)",
                              i, disk.availability_index, disk.availability_count, availability.count);
                return false;
            }
            PurchaseEntryRecord record{};
            record.source_unit_id = disk.source_unit_id;
            record.source_token = disk.source_token;
            record.has_source_token = (disk.flags & binary_pack::kPurchaseHasToken) != 0;
            record.source_side = disk.source_side;
            record.source_category_row = disk.source_category_row;
            record.host_category_row = disk.host_category_row;
            record.aio_category_id = disk.aio_category_id;
            record.membership_inherited = (disk.flags & binary_pack::kPurchaseInherited) != 0;
            record.has_rarity_records = (disk.flags & binary_pack::kPurchaseHasRarity) != 0;
            record.primary = (disk.flags & binary_pack::kPurchasePrimary) != 0;
            record.consumable = (disk.flags & binary_pack::kPurchaseConsumable) != 0;
            record.availability_state = static_cast<ListingAvailabilityState>(avail_state);
            record.pack_scope = manifest.pack_scope;
            record.source_title = manifest.source_title;
            if (!open.file.ReadString(disk.entry_id_off, disk.entry_id_len, &record.entry_id, &error) ||
                !open.file.ReadString(disk.category_name_off, disk.category_name_len,
                                      &record.source_category_name, &error) ||
                !open.file.ReadString(disk.host_kind_off, disk.host_kind_len, &record.host_kind, &error)) {
                AIO_LOG_ERROR("[PakLoader] %s", error.c_str());
                return false;
            }
            for (uint32_t r = 0; r < disk.availability_count; ++r) {
                AvailabilityRecord availability_row{};
                if (!open.file.ReadRecord(availability, disk.availability_index + r,
                                          &availability_row, sizeof(availability_row), &error)) {
                    AIO_LOG_ERROR("[PakLoader] %s", error.c_str());
                    return false;
                }
                record.availability_records.push_back(availability_row);
            }
            m_purchase_entries.push_back(std::move(record));
        }
        manifest.purchase_entry_count = purchases.count;
    }

    static const uint32_t kHandled[] = {
        1, 3, 4, 5, 6, 7, 8, 9, 10, 16, 17, 18, 19, 20, 21, 22, 23,
        24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 35, 36, 37, 38, 39, 40,
        43, 44, 45, 46, 47, 48, 49, 50,
    };
    for (uint32_t id = 1; id < kTableIdLimit; ++id) {
        binary_pack::DirectoryEntry entry{};
        if (!open.file.Find(static_cast<TableId>(id), &entry) || entry.count == 0) continue;
        bool handled = false;
        for (uint32_t known : kHandled) {
            if (known == id) handled = true;
        }
        if (!handled) {
            AIO_LOG_ERROR("[PakLoader] Runtime section %u has %u rows and no consumer registration",
                          id, entry.count);
            return false;
        }
    }

    m_open_runtime_tables.push_back(std::move(open));
    return true;
}

bool PakLoader::MaterializeRuntimeTables(uintptr_t host_base) {
    if (m_open_runtime_tables.empty()) return true;
    std::vector<PackIdentityInput> packs;
    std::vector<TableLoadInput> tables;
    std::vector<RowIdentityInput> identities;
    packs.reserve(m_open_runtime_tables.size());
    for (auto& open : m_open_runtime_tables) {
        const std::string binary_title(open.file.source_title(), open.file.source_title_length());
        const PackManifest* matched = nullptr;
        for (const PackManifest& item : m_loaded_manifests) {
            if (item.pack_scope == open.pack_dir) {
                matched = &item;
                break;
            }
        }
        if (matched == nullptr || matched->source_title.empty() || matched->pack_id.empty() ||
            matched->source_title != binary_title) {
            AIO_LOG_ERROR("[PakLoader] Runtime table title '%s' has no matching manifest pack id",
                          binary_title.c_str());
            return false;
        }
        PackIdentityInput pack{};
        pack.pack_ordinal = open.pack_ordinal;
        pack.source_title = matched->source_title.c_str();
        pack.logical_pack_id = matched->pack_id.c_str();
        pack.pack_scope = matched->pack_scope.c_str();
        packs.push_back(pack);
        std::string error;
        if (!open.file.FillPlanInputs(open.pack_ordinal, &tables, &identities, &error)) {
            AIO_LOG_ERROR("[PakLoader] %s", error.c_str());
            return false;
        }
        for (auto& input : tables) {
            if (input.pack_ordinal == open.pack_ordinal &&
                input.table_id == static_cast<uint32_t>(TableId::kPersonnelAppearance))
                input.private_span = open.appearance_private_span;
        }
    }
    std::string prefix_error;
    if (!EnsureGrenadeClassPrefixInput(&tables, &prefix_error)) {
        AIO_LOG_ERROR("[PakLoader] %s", prefix_error.c_str());
        return false;
    }
    LoadPlan plan{};
    if (!CanonicalTables::Instance().Plan(
            packs.data(), static_cast<uint32_t>(packs.size()),
            tables.empty() ? nullptr : tables.data(),
            static_cast<uint32_t>(tables.size()),
            identities.empty() ? nullptr : identities.data(),
            static_cast<uint32_t>(identities.size()),
            m_derived_plan.empty() ? nullptr : m_derived_plan.data(),
            static_cast<uint32_t>(m_derived_plan.size()), &plan)) {
        AIO_LOG_ERROR("[PakLoader] Canonical plan refused the runtime tables");
        return false;
    }
    if (!CanonicalTables::Instance().BeginMaterialize(host_base)) {
        AIO_LOG_ERROR("[PakLoader] Canonical reservation failed");
        return false;
    }
    if (!InitializeCanonicalNativePrefixes(host_base)) {
        AIO_LOG_ERROR("[PakLoader] Canonical native prefixes were not copied");
        return false;
    }
    std::string class_error;
    if (!CheckNativeEquivalentGrenadeClasses(&class_error)) {
        AIO_LOG_ERROR("[PakLoader] %s", class_error.c_str());
        return false;
    }
    std::string derived_error;
    if (!WriteDerivedSpans(&derived_error)) {
        AIO_LOG_ERROR("[PakLoader] %s", derived_error.c_str());
        return false;
    }
    for (const auto& open : m_open_runtime_tables) {
        std::vector<binary_pack::ResourceRefDisk> refs;
        std::string error;
        if (!ReadRefs(open.file, &refs, &error)) {
            AIO_LOG_ERROR("[PakLoader] %s", error.c_str());
            return false;
        }
        for (uint32_t id = 1; id < kTableIdLimit; ++id) {
            binary_pack::DirectoryEntry entry{};
            if (!open.file.Find(static_cast<TableId>(id), &entry) || entry.count == 0 ||
                entry.stride == 0 || id == static_cast<uint32_t>(TableId::kStringPool)) {
                continue;
            }
            MaterializeSpan span{};
            if (!CanonicalTables::Instance().SpanFor(static_cast<TableId>(id), &span) ||
                span.bytes == nullptr) {
                continue;
            }
            const TableSpecInfo* spec = TableSpecById(id);
            if (spec && (spec->flags & kTableFlagFixedHostIds) != 0) {
                uint8_t bytes[FoliageTableUnion::kSpeciesStride]{};
                if (entry.stride != span.stride || entry.stride > sizeof(bytes)) return false;
                for (uint32_t row = 0; row < entry.count; ++row) {
                    if (!open.file.ReadRecord(entry, row, bytes, entry.stride, &error)) return false;
                    uint32_t host_id = 0;
                    std::memcpy(&host_id, bytes, sizeof(host_id));
                    if (host_id < span.private_row0 ||
                        host_id - span.private_row0 >= span.private_rows) return false;
                    uint8_t* destination = span.bytes + static_cast<size_t>(host_id) * span.stride;
                    uint32_t present = 0;
                    std::memcpy(&present, destination, sizeof(present));
                    if (present != 0) {
                        if (present != host_id ||
                            std::memcmp(destination, bytes, entry.stride) != 0) {
                            AIO_LOG_ERROR("[PakLoader] Fixed host row conflict in section %u id %u",
                                          id, host_id);
                            return false;
                        }
                    } else std::memcpy(destination, bytes, entry.stride);
                }
                continue;
            }
            for (uint32_t row = 0; row < entry.count; ++row) {
                uint32_t dest_row = span.private_row0 + row;
                if ((entry.flags & binary_pack::kFlagIdentityTrailer) != 0) {
                    binary_pack::IdentityDisk identity{};
                    if (!open.file.ReadIdentity(entry, row, &identity, &error)) return false;
                    RowHandle handle{};
                    if (!CanonicalTables::Instance().Resolve(
                            static_cast<TableId>(id), open.pack_ordinal, identity.source_key,
                            &handle)) {
                        AIO_LOG_ERROR("[PakLoader] Resolve failed for section %u key %u",
                                      id, identity.source_key);
                        return false;
                    }
                    dest_row = handle.row;
                }
                if (dest_row >= span.rows || span.stride < entry.stride) {
                    AIO_LOG_ERROR("[PakLoader] Span cannot hold section %u row %u", id, row);
                    return false;
                }
                uint8_t* destination = span.bytes + static_cast<size_t>(dest_row) * span.stride;
                if (id == static_cast<uint32_t>(TableId::kAmmoModelView)) {
                    uint8_t consumer[AMMO_MODEL_VIEW_ROW_STRIDE]{};
                    if (entry.stride != sizeof(consumer) ||
                        !open.file.ReadRecord(entry, row, consumer, sizeof(consumer), &error))
                        return false;
                    std::memcpy(destination, &dest_row, sizeof(dest_row));
                    std::memcpy(destination + sizeof(uint32_t), consumer,
                                AMMO_MODEL_VIEW_SUCCESSOR_OFFSET);
                    continue;
                }
                if (!open.file.ReadRecord(entry, row, destination, entry.stride, &error)) {
                    AIO_LOG_ERROR("[PakLoader] %s", error.c_str());
                    return false;
                }
                if (id == static_cast<uint32_t>(TableId::kPersonnelNameView))
                    std::memcpy(destination, &dest_row, sizeof(dest_row));
            }
        }
        for (const auto& ref : refs) {
            if (ref.kind != binary_pack::kRefFixup || ref.width != 4) continue;
            RowHandle handle{};
            if (!CanonicalTables::Instance().Resolve(
                    static_cast<TableId>(ref.target_table), open.pack_ordinal,
                    ref.target_source_key, &handle)) {
                AIO_LOG_ERROR("[PakLoader] Fixup resolve failed for table %u key %u",
                              ref.target_table, ref.target_source_key);
                return false;
            }
            MaterializeSpan span{};
            if (!CanonicalTables::Instance().SpanFor(static_cast<TableId>(ref.owner_table), &span)) {
                return false;
            }
            uint32_t owner_row = span.private_row0 + ref.owner_index;
            binary_pack::DirectoryEntry owner{};
            if (open.file.Find(static_cast<TableId>(ref.owner_table), &owner) &&
                (owner.flags & binary_pack::kFlagIdentityTrailer) != 0) {
                binary_pack::IdentityDisk owner_identity{};
                if (!open.file.ReadIdentity(owner, ref.owner_index, &owner_identity, &error)) {
                    return false;
                }
                RowHandle owner_handle{};
                if (!CanonicalTables::Instance().Resolve(
                        static_cast<TableId>(ref.owner_table), open.pack_ordinal,
                        owner_identity.source_key, &owner_handle)) {
                    AIO_LOG_ERROR("[PakLoader] Fixup owner resolve failed for table %u key %u",
                                  ref.owner_table, owner_identity.source_key);
                    return false;
                }
                owner_row = owner_handle.row;
            }
            if (owner_row >= span.rows || ref.field_offset > span.stride - 4) {
                AIO_LOG_ERROR("[PakLoader] Fixup destination is outside section %u", ref.owner_table);
                return false;
            }
            const uint32_t value = handle.row + static_cast<uint32_t>(ref.addend);
            uint8_t* at = span.bytes + static_cast<size_t>(owner_row) * span.stride + ref.field_offset;
            std::memcpy(at, &value, sizeof(value));
        }
    }
    // Row bodies stay writable. aio_middleware Commits once after every installer
    // succeeds. A commit here would publish views before native prefixes are patched.
    for (auto& open : m_open_runtime_tables) open.file.Close();
    return true;
}

bool PakLoader::LoadSinglePack(const std::string& base_dir, const InstalledPackEntry& entry) {
    if (!entry.enabled) {
        AIO_LOG_INFO("[PakLoader] Pack '%s' is disabled, skipping.", entry.pack_id.c_str());
        return true;
    }

    std::string pack_dir = (std::filesystem::path(base_dir) / entry.install_path).lexically_normal().string();
    std::string manifest_path = pack_dir + "\\manifest.json";

    PackManifest manifest;
    if (!ParseManifest(manifest_path, manifest)) {
        AIO_LOG_ERROR("[PakLoader] Failed to load pack '%s': manifest missing or corrupted.", entry.pack_id.c_str());
        return false;
    }
    if (manifest.runtime_content_status == "source_references_only" ||
        manifest.vehicle_definition_status == "source_references_only") {
        AIO_LOG_ERROR("[PakLoader] Pack '%s' contains source references without host unit/equipment conversion; it cannot be loaded as runtime content",
                      entry.pack_id.c_str());
        return false;
    }
    if (!manifest.vehicle_definition_status.empty() &&
        manifest.vehicle_definition_status != "host_layout_candidates" &&
        manifest.vehicle_definition_status != "verified_host_conversion") {
        AIO_LOG_ERROR("[PakLoader] Pack '%s' has unsupported vehicle definition status '%s'",
                      entry.pack_id.c_str(), manifest.vehicle_definition_status.c_str());
        return false;
    }

    if (manifest.pack_id != entry.pack_id || manifest.token_start < entry.token_start ||
        manifest.token_end > entry.token_end || manifest.source_title.empty()) {
        AIO_LOG_ERROR("[PakLoader] Registry/manifest identity or range mismatch for '%s'", entry.pack_id.c_str());
        return false;
    }

    // The installed directory is this pack's identity for pack-local primary
    // rows. It is not the source title: two packs converted from one title must
    // keep separate declared-ordinal maps even though they share resources.
    manifest.pack_scope = pack_dir;

    // The whole purchase identity is scoped by pack_scope: a runtime formation
    // row joins its listing on (pack_scope, source_token) and a category on
    // (pack_scope, aio_category_id, source_side). Two registered entries that
    // resolve to the same installed directory would share that scope, so their
    // listings and categories could not be told apart again. That is refused
    // here rather than letting the second pack silently merge into the first.
    for (const auto& loaded : m_loaded_manifests) {
        if (loaded.pack_id == manifest.pack_id) {
            AIO_LOG_ERROR("[PakLoader] Pack '%s' duplicates already loaded logical pack_id '%s' "
                          "(existing scope '%s', new scope '%s')",
                          manifest.pack_id.c_str(), loaded.pack_id.c_str(),
                          loaded.pack_scope.c_str(), manifest.pack_scope.c_str());
            return false;
        }
        if (loaded.pack_scope != manifest.pack_scope) continue;
        AIO_LOG_ERROR("[PakLoader] Pack '%s' resolves to the installed directory already used by "
                      "pack '%s' (%s); the pack scope is the purchase identity and must be "
                      "unique", manifest.pack_id.c_str(), loaded.pack_id.c_str(),
                      manifest.pack_scope.c_str());
        return false;
    }

    // 1. Contract check: version compatibility matrix (middleware_contract.md §8)
    if (manifest.target_title != "CMSF2" || manifest.target_version_exact != "v2.13") {
        AIO_LOG_FATAL("[PakLoader] Pack '%s' incompatible with host! Target: %s %s (Required: CMSF2 v2.13)",
                      manifest.pack_id.c_str(), manifest.target_title.c_str(), manifest.target_version_exact.c_str());
        return false;
    }

    // 2. Contract check: schema version limit (<= 1.0)
    char* schema_end = nullptr;
    double schema_ver = std::strtod(manifest.db_schema_version.c_str(), &schema_end);
    if (schema_end == manifest.db_schema_version.c_str() || *schema_end != '\0' ||
        !std::isfinite(schema_ver) || schema_ver <= 0 || schema_ver > 1.05) {
        AIO_LOG_ERROR("[PakLoader] Pack '%s' has invalid or unsupported db_schema_version %s!",
                      manifest.pack_id.c_str(), manifest.db_schema_version.c_str());
        return false;
    }

    // 3. Contract check: token range validity and overlap prevention
    if (manifest.token_start < NATIVE_STACK_GUARD_LIMIT || manifest.token_end > 65535 || manifest.token_start > manifest.token_end) {
        AIO_LOG_FATAL("[PakLoader] Pack '%s' requested invalid token range [%u, %u]! Must be within [632, 65535].",
                      manifest.pack_id.c_str(), manifest.token_start, manifest.token_end);
        return false;
    }

    for (const auto& range : m_allocated_ranges) {
        if (!(manifest.token_end < range.first || manifest.token_start > range.second)) {
            AIO_LOG_FATAL("[PakLoader] Collision detected: Pack '%s' token range [%u, %u] overlaps with [%u, %u]!",
                          manifest.pack_id.c_str(), manifest.token_start, manifest.token_end, range.first, range.second);
            return false;
        }
    }

    if (!LoadPrivateSoundDefinitions(pack_dir, manifest)) return false;
    if (!ConsumeRuntimeTables(pack_dir, manifest)) return false;
    if (manifest.has_wave3_indep_building_assets) {
        std::filesystem::path indep_brz =
            (std::filesystem::path(pack_dir) / manifest.wave3_indep_building_archive).lexically_normal();
        std::error_code ec;
        if (!std::filesystem::is_regular_file(indep_brz, ec)) {
            AIO_LOG_ERROR("[PakLoader] Wave 3 independent building archive missing: %s",
                          indep_brz.string().c_str());
            return false;
        }
        if (!manifest.wave3_indep_capabilities_loaded) {
            if (!manifest.wave3_indep_capabilities_document.empty()) {
                AIO_LOG_ERROR("[PakLoader] Indep capabilities were declared in manifest without "
                              "runtime-table registration");
                return false;
            }
            std::string caps_err;
            if (!IndepBuildingRuntime::Instance().RegisterLegacyDefaultCapabilities(
                    manifest.pack_id, &caps_err)) {
                AIO_LOG_ERROR("[PakLoader] Wave 3 legacy indep capability registration failed: %s",
                              caps_err.c_str());
                return false;
            }
        }
        IndepBuildingRuntime::Instance().SetEnabled(true);
        const auto supported = IndepBuildingRuntime::Instance().GetSupportedIds();
        AIO_LOG_INFO("[PakLoader] Wave 3 independent buildings enabled (%zu ID(s)) via %s",
                     supported.size(), indep_brz.string().c_str());
    }
    ShadowTable::Instance().RegisterLoadedPackIdentity(
        manifest.pack_scope, manifest.pack_id, manifest.source_title);
    m_allocated_ranges.emplace_back(manifest.token_start, manifest.token_end);
    m_loaded_manifests.push_back(manifest);


    AIO_LOG_INFO("[PakLoader] Successfully loaded pack: %s (v%s, Range: %u..%u, Formations: %u)",
                 manifest.pack_id.c_str(), manifest.pack_version.c_str(),
                 manifest.token_start, manifest.token_end, manifest.formation_count);
    return true;
}

bool PakLoader::CommitPendingCrewTemplates() {
    for (auto& pending : m_pending_crew_templates) {
        RowHandle handle{};
        uint32_t stride = 0;
        auto& canonical = CanonicalTables::Instance();
        if (pending.manifest_index >= m_loaded_manifests.size() ||
            !canonical.Resolve(TableId::kCrewTemplate, pending.pack_ordinal,
                               pending.source_key, &handle)) {
            AIO_LOG_ERROR("[PakLoader] Pending crew-template row is not a registered pack row");
            return false;
        }
        const PackManifest& manifest = m_loaded_manifests[pending.manifest_index];
        uint8_t* row = canonical.MutableRowBytes(handle, &stride);
        if (!row || stride != CREW_TEMPLATE_RECORD_STRIDE) {
            AIO_LOG_ERROR("[PakLoader] Pending crew-template has no canonical payload");
            return false;
        }
        for (size_t slot = 0; slot < 7; ++slot) {
            uint32_t value = 0;
            std::memcpy(&value, row + 0x18 + slot * 8, sizeof(value));
            if (value < NATIVE_PERSONNEL_CREW_DEFINITION_ROWS) continue;
            uint32_t union_row = 0;
            if (value < PERSONNEL_CREW_DEFINITION_REFERENCE_BASE ||
                value - PERSONNEL_CREW_DEFINITION_REFERENCE_BASE >= PERSONNEL_PRIVATE_ORDINAL_LIMIT ||
                !ShadowTable::Instance().ResolvePersonnelCrewDefinitionUnionRowInPack(
                    manifest.pack_scope,
                    value - PERSONNEL_CREW_DEFINITION_REFERENCE_BASE, union_row)) {
                AIO_LOG_ERROR("[PakLoader] Crew-template slot %zu references crew-definition %u "
                              "which is not allocated", slot, value);
                return false;
            }
            std::memcpy(row + 0x18 + slot * 8, &union_row, sizeof(union_row));
        }
        if (!ShadowTable::Instance().AddCrewTemplateRowInPack(
                manifest.pack_scope, manifest.pack_id, manifest.source_title,
                pending.source_key, pending.persistent_token,
                row, stride, pending.pack_ordinal)) {
            AIO_LOG_ERROR("[PakLoader] Crew-template row was refused after union assignment");
            return false;
        }
    }
    m_pending_crew_templates.clear();
    return true;
}

bool PakLoader::CommitPendingCrewSlotIdentities() {
    for (const auto& pending : m_pending_crew_slot_identities) {
        if (pending.manifest_index >= m_loaded_manifests.size()) {
            AIO_LOG_ERROR("[PakLoader] Pending crew-slot identity is not a registered pack row");
            return false;
        }
        PackManifest& manifest = m_loaded_manifests[pending.manifest_index];
        uint32_t host_template_index = pending.host_template_index;
        if (host_template_index >= NATIVE_PERSONNEL_CREW_DEFINITION_ROWS) {
            uint32_t union_row = 0;
            if (host_template_index < PERSONNEL_CREW_DEFINITION_REFERENCE_BASE ||
                host_template_index - PERSONNEL_CREW_DEFINITION_REFERENCE_BASE >=
                    PERSONNEL_PRIVATE_ORDINAL_LIMIT ||
                !ShadowTable::Instance().ResolvePersonnelCrewDefinitionUnionRowInPack(
                    manifest.pack_scope,
                    host_template_index - PERSONNEL_CREW_DEFINITION_REFERENCE_BASE,
                    union_row)) {
                AIO_LOG_ERROR("[PakLoader] Crew-slot %s:%u slot %u references crew-definition %u "
                              "which is neither a native row nor an allocated private row",
                              manifest.source_title.c_str(), pending.source_crew_template_id,
                              pending.source_slot_index, host_template_index);
                return false;
            }
            host_template_index = union_row;
        }
        CrewSlotIdentity identity;
        identity.source_title = manifest.source_title;
        identity.source_crew_template_id = pending.source_crew_template_id;
        identity.source_slot_index = pending.source_slot_index;
        identity.host_template_index = host_template_index;
        identity.seat_value = pending.seat_value;
        identity.source_crew_definition_row = pending.source_crew_definition_row;
        identity.equipment_declared = pending.equipment_declared;
        identity.role_name = pending.role_name;
        if (!PersonnelEquipmentRegistry::Instance().AddCrewSlotIdentity(identity)) {
            AIO_LOG_ERROR("[PakLoader] Crew slot identity was refused");
            return false;
        }
        ++manifest.personnel_crew_slot_identity_count;
    }
    m_pending_crew_slot_identities.clear();
    return true;
}

bool PakLoader::CommitPendingEquipment() {
    for (const auto& pending : m_pending_equipment) {
        if (pending.manifest_index >= m_loaded_manifests.size()) {
            AIO_LOG_ERROR("[PakLoader] Pending equipment row is not a registered pack row");
            return false;
        }
        PackManifest& manifest = m_loaded_manifests[pending.manifest_index];
        PersonnelTemplateEquipment equipment;
        equipment.host_template_index = pending.host_template_index;
        equipment.source_title = manifest.source_title;
        equipment.source_template_id = pending.source_template_id;
        equipment.source_d40_id = pending.source_d40_id;
        equipment.has_smallarm = pending.has_smallarm;
        equipment.smallarm_id = pending.smallarm_id;
        equipment.has_support_weapon = pending.has_support_weapon;
        equipment.support_weapon_id = pending.support_weapon_id;
        equipment.support_weapon_is_source_id = pending.support_weapon_is_source_id;
        equipment.ammo_request_count = pending.ammo_request_count;
        for (uint32_t slot = 0; slot < 3; ++slot) {
            equipment.ammo_request_slots[slot] = pending.ammo_packet[slot];
            equipment.ammo_base_counts[slot] = pending.ammo_count[slot];
            if (slot == 0 && (pending.ammo_packet[slot] != 0 || pending.ammo_count[slot] != 0)) {
                equipment.ammo_request_slot = 0;
                equipment.ammo_packet_id = pending.ammo_packet[slot];
                equipment.ammo_base_count = pending.ammo_count[slot];
            }
        }
        equipment.has_ammo_request = equipment.ammo_request_count != 0;
        if (!PersonnelEquipmentRegistry::Instance().AddTemplateEquipment(equipment)) {
            AIO_LOG_ERROR("[PakLoader] Equipment template binding was refused");
            return false;
        }
        ++manifest.personnel_equipment_template_count;
        manifest.personnel_equipment_ammo_slot_count += equipment.ammo_request_count;
    }
    m_pending_equipment.clear();
    return true;
}

// Snapshot of the 120 `+0x04` tokens in the host pool table at 0x00AE0770.
// This must be a separate function: LoadAllPacks contains std::string and
// containers whose objects require stack unwinding, and placing __try in the
// same function as objects requiring destruction triggers C2712 under /EHsc.
// Only a POD array lives here, so there is neither C2712 nor leaked state.
static bool SnapshotHostPoolTokens(uintptr_t host_base, uint32_t* out, size_t count) {
    if (host_base == 0 || !out || count != NATIVE_POOL_SLOT_COUNT) return false;
    const uint8_t* table =
        reinterpret_cast<const uint8_t*>(host_base + (0x00AE0770 - 0x00400000));
    bool ok = false;
    __try {
        for (size_t i = 0; i < count; ++i) {
            out[i] = *reinterpret_cast<const uint32_t*>(table + i * 0xD0 + 0x04);
        }
        ok = true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        ok = false;
    }
    return ok;
}

bool PakLoader::LoadAllPacks(const std::string& base_dir) {
    // The three union singletons keep rows registered by the previous load, and
    // a failed Install keeps its private allocation resident because a partially
    // written operand may still point at it. Reset() only clears this module's
    // bookkeeping: it drops the pointer without freeing the block and leaves the
    // rows the native operands still reach. Cleanup() would additionally discard
    // the loaded content set that this process already published. Both are
    // therefore refused before either runs; IsInstalled() alone is not enough,
    // because a failed install leaves the tables retained with m_installed false.
    if (GrenadeTableUnion::Instance().IsInstalled() ||
        GrenadeTableUnion::Instance().HasRetainedTables() ||
        GrenadeClass5PoolUnion::Instance().IsInstalled() ||
        GrenadeClass5PoolUnion::Instance().HasRetainedTable() ||
        MortarProfileUnion::Instance().IsInstalled() ||
        MortarProfileUnion::Instance().HasRetainedTable() ||
        Wave1TerrainUnlock::Instance().IsDirty() ||
        Wave1TerrainUnlock::Instance().HadResumeFailure() ||
        WeatherClimateUnlock::Instance().IsDirty() ||
        WeatherClimateUnlock::Instance().HadResumeFailure() ||
        FoliageTableUnion::Instance().IsInstalled() ||
        FoliageTableUnion::Instance().HasRetainedTables() ||
        FoliageTableUnion::Instance().NeedsCleanup() ||
        FoliageTableUnion::Instance().HadResumeFailure() ||
        FacadeStyleTableUnion::Instance().IsInstalled() ||
        FacadeStyleTableUnion::Instance().HasRetainedTables() ||
        FacadeStyleTableUnion::Instance().NeedsCleanup() ||
        FacadeStyleTableUnion::Instance().HadResumeFailure() ||
        RoofStyleTableUnion::Instance().IsInstalled() ||
        RoofStyleTableUnion::Instance().HasRetainedTables() ||
        RoofStyleTableUnion::Instance().NeedsCleanup() ||
        RoofStyleTableUnion::Instance().HadResumeFailure()) {
        AIO_LOG_ERROR("[PakLoader] A pack load was requested after the Grenade / class-5 pool / "
                      "mortar profile union / Wave 1 terrain unlock / Wave 2 foliage union / "
                      "Wave 3 facade/roof style union installed "
                      "or retained its state; refusing reload instead of mixing two pack sets.");
        return false;
    }
    Cleanup();
    // Neither installed nor retained, so no native operand references these rows
    // and Reset() only drops registrations and partially prepared payloads.
    GrenadeTableUnion::Instance().Reset();
    GrenadeClass5PoolUnion::Instance().Reset();
    MortarProfileUnion::Instance().Reset();
    Wave1TerrainUnlock::Instance().Reset();
    WeatherClimateUnlock::Instance().Reset();
    FoliageTableUnion::Instance().Reset();
    FacadeStyleTableUnion::Instance().Reset();
    RoofStyleTableUnion::Instance().Reset();
    IndepBuildingRuntime::Instance().Reset();
    AIO_LOG_INFO("[PakLoader] Scanning installed packs from base directory: %s", base_dir.c_str());

    std::vector<InstalledPackEntry> packs;
    std::string registry_path;
    for (const auto& candidate : {std::filesystem::path(base_dir) / "mods" / "aio_packs.json",
                                 std::filesystem::path(base_dir) / "aio_packs.json"}) {
        std::error_code ec;
        const bool exists = std::filesystem::exists(candidate, ec);
        if (ec) {
            AIO_LOG_ERROR("[PakLoader] Cannot inspect registry path: %s", candidate.string().c_str());
            Cleanup();
            ShadowTable::Instance().Cleanup();
            return false;
        }
        if (exists) { registry_path = candidate.string(); break; }
    }
    if (registry_path.empty()) {
        AIO_LOG_WARN("[PakLoader] No aio_packs.json registry found in %s; no packs configured.", base_dir.c_str());
        return true;
    }
    if (!LoadRegistryFile(registry_path, packs)) {
        // The three unions were already reset above; the shadow table may still
        // hold registrations from the previous attempt, so clear it the same way
        // every later failure does.
        Cleanup();
        ShadowTable::Instance().Cleanup();
        return false;
    }

    AIO_LOG_INFO("[PakLoader] Found %zu registered pack(s) in %s", packs.size(), registry_path.c_str());

    bool all_ok = true;
    // During registration, a shadow pool's private persistent token must be
    // deduplicated against the **measured** 120 `+0x04` values in the host pool
    // table (not guessed from a range). Pass the snapshot before any pack calls
    // RegisterShadowPoolRecord; if fewer than 120 entries are read, keep it
    // "unavailable" and reject registration rather than accept a token that may
    // collide with the host.
    {
        uint32_t host_tokens[NATIVE_POOL_SLOT_COUNT] = {};
        if (SnapshotHostPoolTokens(ShadowTable::Instance().HostBase(), host_tokens,
                                   NATIVE_POOL_SLOT_COUNT)) {
            ShadowTable::Instance().SetHostPoolTokens(host_tokens, NATIVE_POOL_SLOT_COUNT);
            AIO_LOG_INFO("[PakLoader] host pool token snapshot: %zu slot(s)",
                         static_cast<size_t>(NATIVE_POOL_SLOT_COUNT));
        } else {
            AIO_LOG_ERROR("[PakLoader] host pool token snapshot unavailable; shadow pool "
                          "persistent tokens cannot be proven disjoint from host tokens");
        }
    }
    for (const auto& entry : packs) {
        if (!LoadSinglePack(base_dir, entry)) {
            all_ok = false;
            break;
        }
    }
    if (all_ok && !MaterializeRuntimeTables(ShadowTable::Instance().HostBase())) {
        all_ok = false;
    }
    if (all_ok && (!ShadowTable::Instance().PrepareCanonicalFormations() ||
                   !ShadowTable::Instance().PrepareCanonicalPoolRows() ||
                   !ShadowTable::Instance().PrepareCanonicalAmmoRows())) all_ok = false;
    if (all_ok && (!ShadowTable::Instance().PreparePrimaryRows() ||
                   !ShadowTable::Instance().PreparePersonnelBodyNameUnionRows() ||
                   !ShadowTable::Instance().PreparePersonnelStaticDescriptorUnionRows() ||
                   !ShadowTable::Instance().PreparePersonnelNameViewUnionRows() ||
                   !ShadowTable::Instance().PreparePrimaryRowNameViews() ||
                   !ShadowTable::Instance().PreparePersonnelPrivateUnionRows())) {
        AIO_LOG_ERROR("[PakLoader] Canonical personnel/primary row preparation failed");
        all_ok = false;
    }

    if (all_ok) all_ok = ValidateFormationReferences();
    if (!all_ok) {
        AIO_LOG_ERROR("[PakLoader] Pack loading failed; discarding the incomplete content set before hooks are installed.");
        Cleanup();
        ShadowTable::Instance().Cleanup();
        return false;
    }

    // Crew-template slots name private crew-definition rows. Those union rows
    // are assigned above, so the slot rewrite waits until the map exists.
    // Equipment waits until every pack has registered its crew-slot identities.
    if (!CommitPendingCrewTemplates()) {
        AIO_LOG_ERROR("[PakLoader] Crew-template rows failed to bind after personnel union assignment; discarding the incomplete content set.");
        Cleanup();
        ShadowTable::Instance().Cleanup();
        return false;
    }
    if (!CommitPendingCrewSlotIdentities()) {
        AIO_LOG_ERROR("[PakLoader] Crew-slot identities failed to bind after personnel union assignment; discarding the incomplete content set.");
        Cleanup();
        ShadowTable::Instance().Cleanup();
        return false;
    }
    if (!CommitPendingEquipment()) {
        AIO_LOG_ERROR("[PakLoader] Personnel equipment rows failed to bind after every crew identity was registered; discarding the incomplete content set.");
        Cleanup();
        ShadowTable::Instance().Cleanup();
        return false;
    }

    // Converted Ammo descriptor rows get their union rows (sorted by
    // (source_title, source_descriptor_id)) and every declared private Ammo row
    // is bound before the merged table payload is copied, so the contiguous
    // Ammo pool that InstallAmmoTableUnion reads already carries the bound
    // +0x14 value.
    // The Grenade union rows are assigned after every pack is registered and
    // before the D38 payload can install: a private D38 slot carries
    // 0x48000000|source_grenade_id and must be rewritten to the assigned union
    // row, never installed as a pack-local index.  A pack with no private
    // Grenade row leaves both calls as no-ops: PrepareUnionRows refuses an
    // empty registration set, so it only runs when a pack actually declared a
    // private row, and the D38 binder runs only for private D38 payload rows.
    {
        std::string grenade_error;
        if (GrenadeTableUnion::Instance().GetPreparedRowCount() > 0 &&
            !GrenadeTableUnion::Instance().PrepareUnionRows(&grenade_error)) {
            AIO_LOG_ERROR("[PakLoader] Grenade union preparation failed: %s",
                          grenade_error.c_str());
            Cleanup();
            ShadowTable::Instance().Cleanup();
            return false;
        }
        uint8_t* d38_payload = const_cast<uint8_t*>(
            ShadowTable::Instance().GetPersonnelD38UnionPayloadBase());
        const size_t d38_rows = ShadowTable::Instance().GetPersonnelD38UnionEntryCount();
        const size_t d38_private_rows =
            d38_rows > NATIVE_PERSONNEL_WEAPON_SET_ROWS
                ? d38_rows - NATIVE_PERSONNEL_WEAPON_SET_ROWS : 0;
        if (d38_private_rows) {
            if (d38_payload == nullptr) {
                AIO_LOG_ERROR("[PakLoader] %zu private D38 row(s) are registered but the "
                              "union payload is null", d38_private_rows);
                Cleanup();
                ShadowTable::Instance().Cleanup();
                return false;
            }
            // The Grenade tag 0x48000000|id stores no title, so each private D38
            // row must be bound with the source identity of the pack row that wrote
            // it. ShadowTable keeps the rows in the same sorted order as the payload
            // it assembled, so index i names physical row i.
            std::vector<GrenadePayloadSource> d38_row_sources(d38_private_rows);
            for (size_t i = 0; i < d38_private_rows; ++i) {
                const PersonnelD38Registration* source_row =
                    ShadowTable::Instance().GetPersonnelD38SourceRow(i);
                if (source_row == nullptr) {
                    AIO_LOG_ERROR("[PakLoader] D38 private row %zu is inside the union payload "
                                  "but has no registered source identity", i);
                    Cleanup();
                    ShadowTable::Instance().Cleanup();
                    return false;
                }
                d38_row_sources[i].source_title = source_row->source_title;
            }
            if (!GrenadeTableUnion::Instance().BindD38PrivatePayload(
                    d38_payload, d38_private_rows, d38_row_sources.data(),
                    &grenade_error)) {
                AIO_LOG_ERROR("[PakLoader] D38 Grenade slot binding failed: %s",
                              grenade_error.c_str());
                Cleanup();
                ShadowTable::Instance().Cleanup();
                return false;
            }
        }
    }
    // The class-5 pool union resolves each private pool row's Grenade tag
    // through the union prepared above, so it runs right after it.  A pack with
    // no private pool row leaves the call a no-op; a pack that declared one but
    // whose rows do not resolve refuses the load.
    {
        std::string pool_error;
        if (!GrenadeClass5PoolUnion::Instance().PreparePoolRows(&pool_error)) {
            AIO_LOG_ERROR("[PakLoader] Grenade class-5 pool preparation failed: %s",
                          pool_error.c_str());
            Cleanup();
            ShadowTable::Instance().Cleanup();
            return false;
        }
    }
    if (!ShadowTable::Instance().PrepareAmmoDescriptorUnionRows()) {
        AIO_LOG_ERROR("[PakLoader] Ammo descriptor union row assignment failed; discarding the incomplete content set before hooks are installed.");
        Cleanup();
        ShadowTable::Instance().Cleanup();
        return false;
    }
    if (!BindAmmoDescriptorRows()) {
        AIO_LOG_ERROR("[PakLoader] Ammo descriptor binding failed; discarding the incomplete content set before hooks are installed.");
        Cleanup();
        ShadowTable::Instance().Cleanup();
        return false;
    }
    // Last gate before the payload can be installed: no private Ammo row may
    // still carry the tagged pack-local reference. If one survived (for example
    // a pack declares the marker but ships no descriptor rows at all), the Ammo
    // union table would be installed with a value the native reader uses as a
    // descriptor row index.
    const size_t tagged_references =
        ShadowTable::Instance().CountTaggedAmmoDescriptorReferences();
    if (tagged_references != 0) {
        AIO_LOG_ERROR("[PakLoader] %zu private Ammo rows still carry a private descriptor reference after binding "
                      "(missing runtime table kAmmoDescriptor section 19 row, or the declared ref did not resolve); discarding the content set",
                      tagged_references);
        Cleanup();
        ShadowTable::Instance().Cleanup();
        return false;
    }

    // Converted Ammo model views are a separate native table (0x28 kind/token
    // rows at 0x00AD9854); converted counter categories are a separate private
    // 0x24 payload because the native 38-row table/aggregate cannot grow. The
    // model-view union rows are assigned after every pack is registered and each
    // private Ammo row's +0x54 is bound before InstallAmmoTableUnion copies the
    // contiguous pool. Counter ordinals are assigned after sorting by
    // (source_title, source_category); +0x58 and the converted smallarm +0x174
    // are rewritten to those ordinals before the payloads install.
    if (!ShadowTable::Instance().PrepareAmmoModelViewUnionRows()) {
        AIO_LOG_ERROR("[PakLoader] Ammo model-view union row assignment failed; discarding the "
                      "incomplete content set before hooks are installed.");
        Cleanup();
        ShadowTable::Instance().Cleanup();
        return false;
    }
    if (!BindAmmoModelViewRows()) {
        AIO_LOG_ERROR("[PakLoader] Ammo model-view binding failed; discarding the incomplete "
                      "content set before hooks are installed.");
        Cleanup();
        ShadowTable::Instance().Cleanup();
        return false;
    }
    const size_t tagged_view_references =
        ShadowTable::Instance().CountTaggedAmmoModelViewReferences();
    if (tagged_view_references != 0) {
        AIO_LOG_ERROR("[PakLoader] %zu private Ammo rows still carry a private model-view reference "
                      "after binding (missing runtime table kAmmoModelView section 20 row, or the declared "
                      "ref did not resolve); discarding the content set", tagged_view_references);
        Cleanup();
        ShadowTable::Instance().Cleanup();
        return false;
    }
    if (!ShadowTable::Instance().PrepareAmmoCounterPrivateRows()) {
        AIO_LOG_ERROR("[PakLoader] Ammo counter-category private row assignment failed; discarding "
                      "the incomplete content set before hooks are installed.");
        Cleanup();
        ShadowTable::Instance().Cleanup();
        return false;
    }
    if (!BindAmmoCounterRows()) {
        AIO_LOG_ERROR("[PakLoader] Ammo counter-category binding failed; discarding the incomplete "
                      "content set before hooks are installed.");
        Cleanup();
        ShadowTable::Instance().Cleanup();
        return false;
    }
    const size_t unbound_ammo_counter_references =
        ShadowTable::Instance().CountUnboundAmmoCounterReferences();
    if (unbound_ammo_counter_references != 0) {
        AIO_LOG_ERROR("[PakLoader] %zu private Ammo rows still carry a private counter-category "
                      "reference after binding (missing runtime table kAmmoCounter section 21 row, or the "
                      "declared ref did not resolve); discarding the content set",
                      unbound_ammo_counter_references);
        Cleanup();
        ShadowTable::Instance().Cleanup();
        return false;
    }
    const size_t unbound_smallarm_counter_references =
        ShadowTable::Instance().CountUnboundSmallarmCounterReferences();
    if (unbound_smallarm_counter_references != 0) {
        AIO_LOG_ERROR("[PakLoader] %zu converted smallarm rows still carry an unbound private "
                      "counter reference after binding; discarding the content set",
                      unbound_smallarm_counter_references);
        Cleanup();
        ShadowTable::Instance().Cleanup();
        return false;
    }

    // Assign merged-table union rows only after every pack is registered, so the
    // ordering is a pure function of (source_title, source_vehicle_id) and never
    // of pack load order. This also rewrites every tag-4 leaf and tag-3 pool
    // candidate to its union row; unresolved references keep the token the pack
    // declared instead of falling back to the source vehicle's host template.
    if (!ShadowTable::Instance().PrepareVehicleUnionRows()) {
        AIO_LOG_ERROR("[PakLoader] Vehicle union row assignment failed; discarding the incomplete content set before hooks are installed.");
        Cleanup();
        ShadowTable::Instance().Cleanup();
        return false;
    }

    if (!ShadowTable::Instance().PrepareCrewTemplateUnionRows()) {
        AIO_LOG_ERROR("[PakLoader] Crew-template union row assignment failed; discarding the incomplete content set before hooks are installed.");
        Cleanup();
        ShadowTable::Instance().Cleanup();
        return false;
    }
    for (size_t i = 0; i < m_specialist_teams_membership.size(); ++i) {
        const SpecialistTeamMembershipRecord& rec = m_specialist_teams_membership[i];
        uint32_t union_row = 0;
        const std::string eff_scope =
            !rec.pack_scope.empty() ? rec.pack_scope : rec.source_title;
        if (!ShadowTable::Instance().ResolveCrewTemplateUnionRowInPack(
                eff_scope, rec.source_team_row, union_row) ||
            !ShadowTable::Instance().IsCrewTemplateUnionRow(union_row)) {
            AIO_LOG_ERROR("[PakLoader] Specialist Teams record %zu (ordinal %u, %s:%u) failed to "
                          "resolve to an assigned crew_template union row; discarding incomplete content set",
                          i, rec.record_ordinal, rec.source_title.c_str(), rec.source_team_row);
            Cleanup();
            ShadowTable::Instance().Cleanup();
            return false;
        }
    }
    // Type-6 teams ARE the crew-template table above; type-5 squads reference
    // its union rows, so the squad union is prepared only after the crew
    // template union exists. It also resolves every tag-5 leaf.
    if (!ShadowTable::Instance().PreparePersonnelSquadUnionRows()) {
        AIO_LOG_ERROR("[PakLoader] Squad union row assignment failed; discarding the incomplete content set before hooks are installed.");
        Cleanup();
        ShadowTable::Instance().Cleanup();
        return false;
    }
    // Class-3 mortar profiles must exist before the type_tag 9 support union:
    // a private support payload row names the mortar profile it serves and the
    // support preparation resolves that id through MortarProfileUnion, so the
    // profile rows have to be assigned first. The Ammo rows this pass resolves
    // are installed earlier in the same load.
    if (!PrepareMortarProfileUnion()) {
        AIO_LOG_ERROR("[PakLoader] Mortar profile union preparation failed; discarding the "
                      "incomplete content set before hooks are installed.");
        Cleanup();
        ShadowTable::Instance().Cleanup();
        return false;
    }
    // Type_tag 9 support rows are independent of the personnel tables: payload
    // rows get 25+j, selectors 36+i (both sorted by source identity), and each
    // tag-9 formation leaf is rebound to the selector row this load assigned.
    if (!ShadowTable::Instance().PreparePersonnelSupportUnionRows()) {
        AIO_LOG_ERROR("[PakLoader] Support selector/payload union row assignment failed; "
                      "discarding the incomplete content set before hooks are installed.");
        Cleanup();
        ShadowTable::Instance().Cleanup();
        return false;
    }
    // Type_tag 10 air-support rows: aircraft 102+i, window 24+i and weapon 43+i
    // sorted by (source_title, source id). The pass rewrites every private
    // +0x00 ordinal, the aircraft's +0x04 deterministic stream id / +0x08 window
    // union row and every entry's weapon union row, checks each private stream id
    // against the native id column and each other, requires every referenced
    // private weapon row to name an Ammo row this load prepared, and rebinds
    // every type-10 formation leaf to the assigned aircraft union row. No private
    // row -> no-op.
    if (!ShadowTable::Instance().PrepareAirSupportUnionRows()) {
        AIO_LOG_ERROR("[PakLoader] Air-support union row assignment failed; discarding the "
                      "incomplete content set before hooks are installed.");
        Cleanup();
        ShadowTable::Instance().Cleanup();
        return false;
    }
    // Type-2 formation and type-9 support candidates name source identities
    // the pack table does not carry as slots: every formation is registered
    // and the type-9 selector union is prepared above, so both resolve to the
    // rows this load actually assigned. An identity with no same-run row
    // fails instead of leaving token 0 or a producer-local guess.
    if (!ShadowTable::Instance().ResolveShadowPoolFormationAndSupportCandidates()) {
        AIO_LOG_ERROR("[PakLoader] Pool formation/support candidate resolution failed; discarding the incomplete content set before hooks are installed.");
        Cleanup();
        ShadowTable::Instance().Cleanup();
        return false;
    }
    // Type-5/type-6 pool candidates name pack-local source squads/teams; both
    // union tables now exist, so their child tokens can be the rows this load
    // actually assigned. A producer-local host_target_slot is never used.
    if (!ShadowTable::Instance().ResolveShadowPoolPersonnelCandidates()) {
        AIO_LOG_ERROR("[PakLoader] Pool personnel candidate resolution failed; discarding the incomplete content set before hooks are installed.");
        Cleanup();
        ShadowTable::Instance().Cleanup();
        return false;
    }
    // Nested tag3 candidates name another pool slot; every pool of every pack is
    // registered by now, so the target must resolve to a registered shadow pool
    // or a host-equivalent slot. A nested reference that is neither fails the
    // load, never a passive native fallback.
    if (!ShadowTable::Instance().ResolveShadowPoolNestedCandidates()) {
        AIO_LOG_ERROR("[PakLoader] Pool nested tag3 candidate resolution failed; discarding "
                      "the incomplete content set before hooks are installed.");
        Cleanup();
        ShadowTable::Instance().Cleanup();
        return false;
    }
    // The equipment registry must validate against the prepared smallarm union,
    // not the 31 native rows: a declaration that names a private launcher row
    // would otherwise be rejected even though the row exists.
    PersonnelEquipmentRegistry::Instance().SetSmallarmRowLimit(
        ShadowTable::Instance().GetPersonnelSmallarmRowLimit());
    // Every conditional smallarm declaration is resolved here, after the
    // smallarm and D40 unions assigned their rows and before any station or
    // equipment binding consumes a row: a branch that does not resolve to a
    // runtime-ready prepared row, or a D40 carrier whose +0x18 column does not
    // name the default branch row, refuses the load instead of letting the
    // native selector draw an unbound row.
    if (!PersonnelEquipmentRegistry::Instance()
             .ResolveStagedConditionalSmallarmSelectors()) {
        AIO_LOG_ERROR("[PakLoader] Conditional smallarm selectors did not resolve to prepared "
                      "union rows; discarding the incomplete content set.");
        Cleanup();
        ShadowTable::Instance().Cleanup();
        return false;
    }

    // The class-3 mortar union was prepared before the support union so that a
    // private support payload can resolve its profile row; here only the
    // station payload tags are rewritten. This precedes
    // PrepareStationDescriptorUnionRows, which copies the payload the installer
    // consumes. No private profile/class-3 row makes the call a legal no-op.
    if (!BindStationMortarRows()) {
        AIO_LOG_ERROR("[PakLoader] Class-3 station descriptor binding failed; discarding the "
                      "incomplete content set before hooks are installed.");
        Cleanup();
        ShadowTable::Instance().Cleanup();
        return false;
    }

    // Class-5 station rows carry 0x4E000000|source_pool_index in their payload
    // +0x0E DWORD; the pool union prepared above resolves each tag to the
    // assigned union pool row, and the rewrite must happen before the station
    // payload is composed. No class-5 row -> no-op.
    if (!BindStationClass5PoolRows()) {
        AIO_LOG_ERROR("[PakLoader] Class-5 station descriptor binding failed; discarding the "
                      "incomplete content set before hooks are installed.");
        Cleanup();
        ShadowTable::Instance().Cleanup();
        return false;
    }
    // Station descriptors must be prepared after the vehicle union payload, so
    // the binder can rewrite the declared reference fields in the payload the
    // installer copies. No private rows -> both steps are no-ops.
    if (!ShadowTable::Instance().PrepareStationDescriptorUnionRows()) {
        AIO_LOG_ERROR("[PakLoader] Station descriptor union row assignment failed; discarding the incomplete content set before hooks are installed.");
        Cleanup();
        ShadowTable::Instance().Cleanup();
        return false;
    }
    if (!BindStationDescriptorRows()) {
        AIO_LOG_ERROR("[PakLoader] Station descriptor binding failed; discarding the incomplete content set before hooks are installed.");
        Cleanup();
        ShadowTable::Instance().Cleanup();
        return false;
    }
    // The equipment declarations are converted from the same host rows this
    // cross-check re-read; the runtime resolves every declared id against the
    // prepared union with range/alias rejection in ResolveSmallArm /
    // ResolveSupportWeapon, so the load-time equality re-check is not repeated.

    // Step 1: Prepare Pool union rows here (whenever the 120-row host snapshot
    // is available) before PropagateNationProvenance so even offline callers
    // returning from LoadAllPacks have both Pool provenance lookup tables ready,
    // then propagate graph-derived nation provenance across all prepared tables.
    if (ShadowTable::Instance().HostBase() != 0 &&
        ShadowTable::Instance().IsHostPoolTokensReady() &&
        !ShadowTable::Instance().PreparePoolUnionRows(ShadowTable::Instance().HostBase())) {
        AIO_LOG_ERROR("[PakLoader] Pool union row preparation failed; discarding the incomplete content set before hooks are installed.");
        Cleanup();
        ShadowTable::Instance().Cleanup();
        return false;
    }
    PropagateNationProvenance();

    {
        std::unordered_set<std::string> loaded_pack_ids;
        for (const auto& m : m_loaded_manifests) {
            if (!m.pack_id.empty()) loaded_pack_ids.insert(m.pack_id);
        }
        std::string asset_error;
        if (!SourceAssetRegistry::Instance().CommitStaged(loaded_pack_ids, &asset_error) ||
            !ShadowTable::Instance().ResolveAndValidateAssetProfiles(&asset_error)) {
            AIO_LOG_ERROR("[PakLoader] Source asset profile commit/validation failed (%s); "
                          "rolling back entire pack load.", asset_error.c_str());
            Cleanup();
            ShadowTable::Instance().Cleanup();
            return false;
        }
        // No voice-slot-0 startup audit: it walked the whole active Data/ tree
        // (BRZ TOCs plus every loose .wav) to decide an optional voice-slot
        // quarantine. With no verification the runtime consumer
        // (IsVoiceSlot0VerifiedSilent) stays false and resolvers take the
        // native-passthrough path, which is the safe default; the scan bought
        // no runtime safety, only the ability to silence slot 0.
    }

    AIO_LOG_INFO("[PakLoader] Finished pack loading sequence. Total active packs: %zu, Total shadow formations: %zu",
                 m_loaded_manifests.size(), ShadowTable::Instance().GetTotalCount());

    // Apply host vehicle/unit-weapon memory overlays
    ShadowTable::Instance().ApplyHostWeaponOverrides();

    // Every pack's purchase identity is now complete and validated. The editor
    // registry consumes the retained records from runtime tables kPurchase (3)
    // and kPurchaseCategory (4) through SyncAIOPurchaseCatalogFromLoader; nothing
    // re-reads a purchase document or attributes an entry to a pack by id. The
    // carrier cells stay unresolved until EditorSelector::Init supplies the
    // host mask table (the editor materialises them after HK-13 built the grid).
    EditorSelector::Instance().SyncAIOPurchaseCatalogFromLoader();

    return all_ok;
}

bool PakLoader::HasPackRequiringTow2bRepair() const {
    for (const auto& manifest : m_loaded_manifests) {
        if (manifest.requires_tow2b_class27_repair) {
            return true;
        }
        for (const auto& source_pair : manifest.ammo_source_ids) {
            if (manifest.source_title == "CMBS" && source_pair.second == 474u) {
                return true;
            }
        }
    }
    return false;
}

bool PakLoader::GetExpectedTow2bChildPersistentKey(uint32_t& out_key) const {
    for (const auto& manifest : m_loaded_manifests) {
        if ((manifest.requires_tow2b_class27_repair || manifest.source_title == "CMBS") &&
            manifest.has_tow2b_child_persistent_key_crosscheck) {
            out_key = manifest.tow2b_child_persistent_key_crosscheck;
            return true;
        }
    }
    return false;
}

void PakLoader::PropagateNationProvenance() {
    std::unordered_map<uint32_t, std::unordered_set<uint32_t>> formation_side_hints;
    std::unordered_map<PoolIdentityKey, std::unordered_set<uint32_t>, PoolIdentityKeyHash>
        vehicle_side_hints;
    std::unordered_map<PoolIdentityKey, std::unordered_set<uint32_t>, PoolIdentityKeyHash>
        crew_template_side_hints;

    const ShadowTable& table = ShadowTable::Instance();
    for (const auto& entry : m_purchase_entries) {
        if (entry.source_side > 2u || entry.pack_scope.empty() || !entry.has_source_token) continue;
        uint32_t virtual_slot = 0;
        if (table.ResolveShadowFormationVirtualSlotInPack(
                entry.pack_scope, entry.source_token, virtual_slot)) {
            formation_side_hints[virtual_slot].insert(entry.source_side);
        }
    }
    for (const auto& svm : m_single_vehicle_membership) {
        if (svm.source_side > 2u) continue;
        const std::string scope = !svm.pack_scope.empty() ? svm.pack_scope : svm.source_title;
        if (svm.source_vehicle_row != 0) {
            vehicle_side_hints[PoolIdentityKey{scope, svm.source_vehicle_row}].insert(svm.source_side);
        }
        if (svm.source_crew_row != 0) {
            crew_template_side_hints[PoolIdentityKey{scope, svm.source_crew_row}].insert(svm.source_side);
        }
    }
    ShadowTable::Instance().FinalizeCrossTableNationProvenance(
        formation_side_hints, vehicle_side_hints, crew_template_side_hints);
}

bool PakLoader::ValidateFormationReferences() const {
    // Validate after all packs are registered, so explicit references are independent of load order.
    const auto& table = ShadowTable::Instance();
    std::unordered_map<uint32_t, unsigned char> color;
    for (const auto* root : table.records()) {
        if (color[root->virtual_slot_index] == 2) continue;
        std::vector<std::pair<const ShadowFormation*, size_t>> stack{{root, 0}};
        color[root->virtual_slot_index] = 1;
        while (!stack.empty()) {
            auto& frame = stack.back();
            if (frame.second == frame.first->sub_units.size()) {
                color[frame.first->virtual_slot_index] = 2;
                stack.pop_back();
                continue;
            }
            const auto& child = frame.first->sub_units[frame.second++];
            if (child.type_tag != 2) continue;
            if (child.target_slot > 0 && child.target_slot <= NATIVE_MAX_SLOT_INDEX) continue;
            const auto* target = table.FindByVirtualSlot(child.target_slot);
            if (!target || color[child.target_slot] == 1) {
                AIO_LOG_ERROR("[PakLoader] Formation token %u has a missing or cyclic child slot %u",
                             frame.first->host_token, child.target_slot);
                return false;
            }
            if (color[child.target_slot] == 0) {
                color[child.target_slot] = 1;
                stack.emplace_back(target, 0);
            }
        }
    }
    return true;
}
bool PakLoader::LoadPacksOffline(const std::string& base_dir,
                                 OfflineLoadSummary* out_summary) {
    if (!LoadAllPacks(base_dir)) return false;
    if (!out_summary) return true;
    const auto& table = ShadowTable::Instance();
    const auto& registry = PersonnelEquipmentRegistry::Instance();
    out_summary->pack_count = m_loaded_manifests.size();
    out_summary->formation_count = table.GetTotalCount();
    out_summary->vehicle_union_rows = table.GetVehicleUnionEntryCount();
    out_summary->vehicle_fx_rows = table.GetVehicleFxEntryCount();
    out_summary->crew_template_union_rows = table.GetCrewTemplateUnionEntryCount();
    out_summary->squad_union_rows = table.GetPersonnelSquadUnionEntryCount();
    out_summary->name_view_patch_rows = table.GetPersonnelNameViewPatchCount();
    out_summary->smallarm_union_rows = table.GetPersonnelSmallarmUnionEntryCount();
    out_summary->d38_union_rows = table.GetPersonnelD38UnionEntryCount();
    out_summary->d40_union_rows = table.GetPersonnelD40UnionEntryCount();
    out_summary->crew_definition_union_rows =
        table.GetPersonnelCrewDefinitionUnionEntryCount();
    out_summary->profile_union_rows = table.GetPersonnelProfileUnionEntryCount();
    out_summary->appearance_union_rows = table.GetPersonnelAppearanceUnionEntryCount();
    out_summary->ammo_descriptor_union_rows =
        table.GetAmmoDescriptorUnionEntryCount();
    out_summary->ammo_model_view_union_rows =
        table.GetAmmoModelViewUnionEntryCount();
    out_summary->ammo_counter_private_rows =
        table.GetAmmoCounterPrivateRowCount();
    out_summary->ammo_counter_private_bindings =
        table.GetPrivateAmmoCounterBindingCount();
    out_summary->station_descriptor_union_rows =
        table.GetStationDescriptorUnionEntryCount();
    const MortarProfileStats mortar = MortarProfileUnion::Instance().Stats();
    out_summary->station_mortar_profile_rows = mortar.union_rows;
    size_t mortar_bindings = 0;
    for (size_t i = 0; i < table.GetStationDescriptorSourceRowCount(); ++i) {
        const ShadowTable::StationDescriptorSourceRow* row =
            table.GetStationDescriptorSourceRow(i);
        if (row != nullptr && row->has_mortar_profile_binding) ++mortar_bindings;
    }
    out_summary->station_mortar_descriptor_bindings = mortar_bindings;
    out_summary->equipment_template_bindings = registry.template_count();
    out_summary->equipment_crew_slots = registry.crew_slot_count();
    out_summary->air_aircraft_union_rows =
        table.GetAirSupportAircraftUnionEntryCount();
    out_summary->air_window_union_rows = table.GetAirSupportWindowUnionEntryCount();
    out_summary->air_weapon_union_rows = table.GetAirSupportWeaponUnionEntryCount();
    out_summary->source_asset_profiles = SourceAssetRegistry::Instance().GetProfileCount();
    AIO_LOG_INFO("[PakLoader] Offline load summary: %zu pack(s), %zu formation(s), "
                 "vehicle union %zu, crew-template union %zu, squad union %zu, name-view "
                 "patches %zu, smallarm union %zu, D38 union %zu, D40 union %zu, crew-def "
                 "union %zu, profile union %zu, appearance union %zu, ammo descriptor "
                 "union %zu, ammo model-view union %zu, ammo counter private %zu row(s)/%zu "
                 "binding(s), station union %zu, mortar profiles %zu row(s)/%zu descriptor "
                 "binding(s), equipment %zu template / %zu slot, air-support aircraft/window/"
                 "weapon union %zu/%zu/%zu",
                 out_summary->pack_count, out_summary->formation_count,
                 out_summary->vehicle_union_rows, out_summary->crew_template_union_rows,
                 out_summary->squad_union_rows, out_summary->name_view_patch_rows,
                 out_summary->smallarm_union_rows, out_summary->d38_union_rows,
                 out_summary->d40_union_rows, out_summary->crew_definition_union_rows,
                 out_summary->profile_union_rows, out_summary->appearance_union_rows,
                 out_summary->ammo_descriptor_union_rows,
                 out_summary->ammo_model_view_union_rows,
                 out_summary->ammo_counter_private_rows,
                 out_summary->ammo_counter_private_bindings,
                 out_summary->station_descriptor_union_rows,
                 out_summary->station_mortar_profile_rows,
                 out_summary->station_mortar_descriptor_bindings,
                 out_summary->equipment_template_bindings,
                 out_summary->equipment_crew_slots,
                 out_summary->air_aircraft_union_rows,
                 out_summary->air_window_union_rows,
                 out_summary->air_weapon_union_rows);
    return true;
}

} // namespace aio
