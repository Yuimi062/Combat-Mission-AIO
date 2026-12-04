#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <cmath>
#include <cstring>
#include <fstream>
#include <sstream>
#include "wave1_terrain_unlock.h"
#include "pak_loader.h"
#include "log.h"

static_assert(sizeof(void*) == 4, "Wave1TerrainUnlock requires CMSF2 x86");

namespace aio {
namespace {

// Hardcoded CMSF2 v2.13 RVAs (ImageBase 0x00400000).
constexpr uintptr_t kGroundTableRva      = 0x00653054; // 0x00A53054, 48 x 0x3C
constexpr size_t    kGroundRowCount      = 48;
constexpr size_t    kGroundRowStride     = 0x3C;
constexpr size_t    kGroundFlagOffset    = 0x30;       // DWORD: 0 -> 2

constexpr uintptr_t kFlavorTableRva      = 0x006DEDD4; // 0x00ADEDD4, 55 x 0x48
constexpr size_t    kFlavorRowCount      = 55;
constexpr size_t    kFlavorRowStride     = 0x48;
constexpr size_t    kFlavorActiveOffset  = 0x43;       // BYTE: 0 -> 1

constexpr uintptr_t kDoodadTableRva      = 0x007F33F0; // 0x00BF33F0, 33 x 0x48 (ends 0x00BF3D38)
constexpr size_t    kDoodadRowCount      = 33;
constexpr size_t    kDoodadRowStride     = 0x48;
constexpr size_t    kDoodadPayloadOffset = 0x04;       // +0x04..+0x47 (0x44 bytes)

// One-time initialization guard bytes in .data: all must be 0 before patching.
constexpr uintptr_t kGuardGroundTabRva   = 0x00A9D509; // DAT_00e9d509
constexpr uintptr_t kGuardFlavorScanRva  = 0x00A9D510; // DAT_00e9d510
constexpr uintptr_t kGuardDoodadCumRva   = 0x00A9D4F8; // DAT_00e9d4f8

struct GroundWhitelistEntry {
    uint32_t key;
    size_t row_index;
    uint32_t required_doodad_group; // 0 if none
};

constexpr GroundWhitelistEntry kGroundWhitelist[Wave1TerrainUnlock::kMaxGrounds] = {
    {  9, 10, 19 }, // clover
    { 10, 11, 20 }, // flowers
    { 14, 15, 22 }, // grass extra tall
    { 46, 16, 32 }, // grass extra tall yellow
    { 29, 28,  0 }, // cobblestones
};

struct FlavorWhitelistEntry {
    uint8_t flavor_id;
    size_t row_index;
};

constexpr FlavorWhitelistEntry kFlavorWhitelist[Wave1TerrainUnlock::kMaxFlavors] = {
    { 54,  3 }, // barrier
    { 43,  6 }, // cart
    { 49,  9 }, // farm
    { 52, 10 }, // farmb
    { 48, 12 }, // fountain large
    { 47, 13 }, // garden
    { 34, 14 }, // gravestone
    { 35, 15 }, // handcart
    { 36, 16 }, // haystack
    { 40, 20 }, // milestone
    { 44, 21 }, // monument
    { 45, 23 }, // plant
    { 46, 26 }, // poster
    { 37, 30 }, // roadside
    { 53, 31 }, // roadsideb
    { 38, 34 }, // shed
    { 50, 36 }, // stove
    { 41, 37 }, // streetlamp
    { 42, 40 }, // streetsign
    { 55, 45 }, // vehicle
    { 39, 47 }, // wood-pile
};

constexpr uint32_t kDoodadWhitelist[Wave1TerrainUnlock::kMaxDoodadGroups] = { 19, 20, 22, 32 };

int FindGroundWhitelistIndex(uint32_t key) {
    for (size_t i = 0; i < Wave1TerrainUnlock::kMaxGrounds; ++i) {
        if (kGroundWhitelist[i].key == key) return static_cast<int>(i);
    }
    return -1;
}

int FindFlavorWhitelistIndex(uint32_t flavor_id) {
    for (size_t i = 0; i < Wave1TerrainUnlock::kMaxFlavors; ++i) {
        if (kFlavorWhitelist[i].flavor_id == flavor_id) return static_cast<int>(i);
    }
    return -1;
}

int FindDoodadWhitelistIndex(uint32_t group_id) {
    for (size_t i = 0; i < Wave1TerrainUnlock::kMaxDoodadGroups; ++i) {
        if (kDoodadWhitelist[i] == group_id) return static_cast<int>(i);
    }
    return -1;
}

bool ReadFileText(const std::string& path, std::string& out_text) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) return false;
    std::ostringstream oss;
    oss << ifs.rdbuf();
    out_text = oss.str();
    return true;
}

// Local thread-pause helper mirroring native_table_rebase.cpp:
// zero heap allocation and zero Logger calls while threads are suspended.
struct PausedThreads {
    HANDLE handles[512]{};
    size_t count = 0;
    size_t suspended = 0;
    unsigned resume_attempts = 0;

    bool Gather() {
        HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snapshot == INVALID_HANDLE_VALUE) return false;
        THREADENTRY32 entry{};
        entry.dwSize = sizeof(entry);
        BOOL more = Thread32First(snapshot, &entry);
        bool ok = more != FALSE;
        while (more && ok) {
            if (entry.th32OwnerProcessID == GetCurrentProcessId() &&
                entry.th32ThreadID != GetCurrentThreadId()) {
                HANDLE thread = OpenThread(THREAD_SUSPEND_RESUME | THREAD_QUERY_LIMITED_INFORMATION,
                                           FALSE, entry.th32ThreadID);
                if (!thread) {
                    if (GetLastError() != ERROR_INVALID_PARAMETER) ok = false;
                } else if (count == sizeof(handles) / sizeof(handles[0])) {
                    CloseHandle(thread);
                    ok = false;
                } else {
                    handles[count++] = thread;
                }
            }
            more = Thread32Next(snapshot, &entry);
        }
        if (ok && GetLastError() != ERROR_NO_MORE_FILES) ok = false;
        CloseHandle(snapshot);
        return ok;
    }

    bool Suspend() {
        while (suspended < count) {
            if (SuspendThread(handles[suspended]) == static_cast<DWORD>(-1)) {
                DWORD exit_code = STILL_ACTIVE;
                if (GetExitCodeThread(handles[suspended], &exit_code) && exit_code != STILL_ACTIVE) {
                    CloseHandle(handles[suspended]);
                    handles[suspended] = handles[count - 1];
                    handles[count - 1] = nullptr;
                    --count;
                    continue;
                }
                return false;
            }
            ++suspended;
        }
        return true;
    }

    bool Resume() {
        if (!suspended || resume_attempts >= 2) return suspended == 0;
        ++resume_attempts;
        const size_t pending = suspended;
        suspended = 0;
        for (size_t i = 0; i < pending; ++i) {
            HANDLE thread = handles[i];
            if (ResumeThread(thread) == static_cast<DWORD>(-1)) {
                DWORD exit_code = STILL_ACTIVE;
                if (!GetExitCodeThread(thread, &exit_code) || exit_code == STILL_ACTIVE) {
                    handles[i] = handles[suspended];
                    handles[suspended++] = thread;
                }
            }
        }
        return suspended == 0;
    }

    ~PausedThreads() {
        Resume();
        for (size_t i = 0; i < count; ++i) CloseHandle(handles[i]);
    }
};

bool ReadMem(uintptr_t addr, void* out_buf, size_t size) {
    SIZE_T copied = 0;
    return ReadProcessMemory(GetCurrentProcess(), reinterpret_cast<const void*>(addr),
                             out_buf, size, &copied) && copied == size;
}

struct PodGroundSlot {
    uintptr_t flag_addr;
    uint32_t expected_key;
};

struct PodFlavorSlot {
    uintptr_t active_addr;
    uint8_t expected_id;
};

struct PodDoodadSlot {
    uintptr_t payload_addr;
    uint32_t expected_gid;
    uint8_t payload[Wave1TerrainUnlock::kDoodadPayloadBytes];
};

struct PodWritePlan {
    PodGroundSlot grounds[Wave1TerrainUnlock::kMaxGrounds];
    size_t ground_count = 0;
    PodFlavorSlot flavors[Wave1TerrainUnlock::kMaxFlavors];
    size_t flavor_count = 0;
    PodDoodadSlot doodads[Wave1TerrainUnlock::kMaxDoodadGroups];
    size_t doodad_count = 0;
};

// POD-only SEH leaf functions for suspended region.
bool ApplyPodWrites(const PodWritePlan* plan,
                    size_t* out_written_grounds,
                    size_t* out_written_flavors,
                    size_t* out_written_doodads) {
    __try {
        for (size_t i = 0; i < plan->ground_count; ++i) {
            *out_written_grounds = i + 1;
            *reinterpret_cast<volatile uint32_t*>(plan->grounds[i].flag_addr) = 2u;
        }
        for (size_t i = 0; i < plan->flavor_count; ++i) {
            *out_written_flavors = i + 1;
            *reinterpret_cast<volatile uint8_t*>(plan->flavors[i].active_addr) = 1u;
        }
        for (size_t i = 0; i < plan->doodad_count; ++i) {
            *out_written_doodads = i + 1;
            std::memcpy(reinterpret_cast<void*>(plan->doodads[i].payload_addr),
                        plan->doodads[i].payload,
                        Wave1TerrainUnlock::kDoodadPayloadBytes);
        }
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool RestorePodWrites(const PodWritePlan* plan,
                      size_t written_grounds,
                      size_t written_flavors,
                      size_t written_doodads) {
    __try {
        for (size_t i = 0; i < written_grounds; ++i) {
            *reinterpret_cast<volatile uint32_t*>(plan->grounds[i].flag_addr) = 0u;
        }
        for (size_t i = 0; i < written_flavors; ++i) {
            *reinterpret_cast<volatile uint8_t*>(plan->flavors[i].active_addr) = 0u;
        }
        for (size_t i = 0; i < written_doodads; ++i) {
            std::memset(reinterpret_cast<void*>(plan->doodads[i].payload_addr),
                        0,
                        Wave1TerrainUnlock::kDoodadPayloadBytes);
        }
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool VerifyRestoredZero(const PodWritePlan* plan,
                        size_t written_grounds,
                        size_t written_flavors,
                        size_t written_doodads) {
    for (size_t i = 0; i < written_grounds; ++i) {
        uint32_t v = 0xFFFFFFFFu;
        if (!ReadMem(plan->grounds[i].flag_addr, &v, sizeof(v)) || v != 0u) return false;
    }
    for (size_t i = 0; i < written_flavors; ++i) {
        uint8_t v = 0xFFu;
        if (!ReadMem(plan->flavors[i].active_addr, &v, sizeof(v)) || v != 0u) return false;
    }
    for (size_t i = 0; i < written_doodads; ++i) {
        uint8_t buf[Wave1TerrainUnlock::kDoodadPayloadBytes]{};
        if (!ReadMem(plan->doodads[i].payload_addr, buf, sizeof(buf))) return false;
        for (size_t b = 0; b < sizeof(buf); ++b) {
            if (buf[b] != 0) return false;
        }
    }
    return true;
}

} // namespace

Wave1TerrainUnlock& Wave1TerrainUnlock::Instance() {
    static Wave1TerrainUnlock inst;
    return inst;
}

void Wave1TerrainUnlock::Reset() {
    m_grounds = {};
    m_flavors = {};
    m_doodad_groups = {};
    m_installed = false;
    m_resume_failed = false;
    m_ground_prot_dirty = false;
    m_flavor_prot_dirty = false;
    m_installed_host_base = 0;
    m_has_orig_ground_prot = false;
    m_orig_ground_prot = 0;
    m_has_orig_flavor_prot = false;
    m_orig_flavor_prot = 0;
    m_applied_ground_count = 0;
    m_applied_flavor_count = 0;
    m_applied_doodad_count = 0;
    m_applied_grounds = {};
    m_applied_flavors = {};
    m_applied_doodads = {};
}

bool Wave1TerrainUnlock::HasRequests() const {
    for (const auto& g : m_grounds) if (g.requested) return true;
    for (const auto& f : m_flavors) if (f.requested) return true;
    for (const auto& d : m_doodad_groups) if (d.requested) return true;
    return false;
}

bool Wave1TerrainUnlock::RegisterPackDocument(const std::string& pack_id,
                                              const std::string& json_path,
                                              std::string* out_err) {
    auto fail = [&](const std::string& msg) -> bool {
        if (out_err) *out_err = msg;
        return false;
    };

    std::string raw;
    if (!ReadFileText(json_path, raw)) {
        return fail("Failed to read Wave 1 unlock document: " + json_path);
    }

    JsonValue root;
    std::string parse_err;
    if (!JsonValue::Parse(raw, root, &parse_err) || !root.is_object()) {
        return fail("Invalid Wave 1 unlock JSON in " + json_path + ": " + parse_err);
    }

    // Reject any arbitrary-address patch keys.
    for (const char* forbidden : {"address", "va", "rva", "offset", "patches", "bytes"}) {
        if (root.contains(forbidden)) {
            return fail(std::string("Wave 1 document contains forbidden address/patch key: ") + forbidden);
        }
    }

    if (!root.contains("schema") || !root["schema"].is_string() ||
        root["schema"].as_string() != "aio.wave1-map-terrain-unlock.v1") {
        return fail("Wave 1 document schema mismatch in " + json_path);
    }
    if (!root.contains("data_version") || !root["data_version"].is_number() ||
        root["data_version"].as_int() != 1) {
        return fail("Unsupported Wave 1 data_version in " + json_path);
    }
    if (!root.contains("source_title") || !root["source_title"].is_string() ||
        root["source_title"].as_string() != "CMBS") {
        return fail("Unsupported Wave 1 source_title in " + json_path);
    }

    // Parse ground_keys
    if (!root.contains("ground_keys") || !root["ground_keys"].is_array()) {
        return fail("Wave 1 document missing ground_keys array in " + json_path);
    }
    const JsonValue& grounds = root["ground_keys"];
    for (size_t i = 0; i < grounds.size(); ++i) {
        if (!grounds[i].is_number()) return fail("Non-numeric ground key in " + json_path);
        const int64_t val = grounds[i].as_int();
        if (val < 0 || val > 63 || static_cast<double>(val) != grounds[i].as_double()) {
            return fail("Invalid ground key in " + json_path);
        }
        const int idx = FindGroundWhitelistIndex(static_cast<uint32_t>(val));
        if (idx < 0) {
            return fail("Ground key not in Wave 1 whitelist (pack=" + pack_id + ")");
        }
        m_grounds[idx].requested = true;
        m_grounds[idx].key = kGroundWhitelist[idx].key;
        m_grounds[idx].row_index = kGroundWhitelist[idx].row_index;
    }

    // Parse flavor_ids
    if (!root.contains("flavor_ids") || !root["flavor_ids"].is_array()) {
        return fail("Wave 1 document missing flavor_ids array in " + json_path);
    }
    const JsonValue& flavors = root["flavor_ids"];
    for (size_t i = 0; i < flavors.size(); ++i) {
        if (!flavors[i].is_number()) return fail("Non-numeric flavor id in " + json_path);
        const int64_t val = flavors[i].as_int();
        if (val < 0 || val > 255 || static_cast<double>(val) != flavors[i].as_double()) {
            return fail("Invalid flavor id in " + json_path);
        }
        const int idx = FindFlavorWhitelistIndex(static_cast<uint32_t>(val));
        if (idx < 0) {
            return fail("Flavor ID not in Wave 1 whitelist (pack=" + pack_id + ")");
        }
        m_flavors[idx].requested = true;
        m_flavors[idx].flavor_id = kFlavorWhitelist[idx].flavor_id;
        m_flavors[idx].row_index = kFlavorWhitelist[idx].row_index;
    }

    // Parse doodad_groups
    if (!root.contains("doodad_groups") || !root["doodad_groups"].is_array()) {
        return fail("Wave 1 document missing doodad_groups array in " + json_path);
    }
    const JsonValue& dgroups = root["doodad_groups"];
    for (size_t i = 0; i < dgroups.size(); ++i) {
        const JsonValue& dg = dgroups[i];
        if (!dg.is_object() || !dg.contains("group_id") || !dg["group_id"].is_number()) {
            return fail("Invalid doodad_groups entry in " + json_path);
        }
        const int64_t gid_raw = dg["group_id"].as_int();
        if (gid_raw < 0 || gid_raw >= static_cast<int64_t>(kDoodadRowCount) ||
            static_cast<double>(gid_raw) != dg["group_id"].as_double()) {
            return fail("Out-of-range doodad group_id in " + json_path);
        }
        const uint32_t gid = static_cast<uint32_t>(gid_raw);
        const int idx = FindDoodadWhitelistIndex(gid);
        if (idx < 0) {
            return fail("Doodad group_id not in Wave 1 whitelist (pack=" + pack_id + ")");
        }
        if (!dg.contains("pairs") || !dg["pairs"].is_array() ||
            dg["pairs"].size() == 0 || dg["pairs"].size() > 7) {
            return fail("Invalid pairs count in doodad_group (expected 1..7) in " + json_path);
        }
        if (!dg.contains("rocky_slope_flag") || !dg["rocky_slope_flag"].is_number() ||
            !dg.contains("crater_cell_prop_a") || !dg["crater_cell_prop_a"].is_number() ||
            !dg.contains("crater_cell_prop_b") || !dg["crater_cell_prop_b"].is_number()) {
            return fail("Missing rocky_slope_flag or crater_cell_prop_a/b in " + json_path);
        }
        const int64_t rocky = dg["rocky_slope_flag"].as_int();
        const int64_t crater_a = dg["crater_cell_prop_a"].as_int();
        const int64_t crater_b = dg["crater_cell_prop_b"].as_int();
        if ((rocky != 0 && rocky != 1) || crater_a < 0 || crater_a > 107 || crater_b < 0 || crater_b > 107) {
            return fail("Out-of-range rocky_slope_flag or crater_cell_prop in " + json_path);
        }

        std::array<uint8_t, kDoodadPayloadBytes> payload{};
        double prob_sum = 0.0;
        const JsonValue& pairs = dg["pairs"];
        for (size_t p = 0; p < pairs.size(); ++p) {
            const JsonValue& pair = pairs[p];
            if (!pair.is_object() || !pair.contains("sprite_id") || !pair["sprite_id"].is_number() ||
                !pair.contains("delta_prob") || !pair["delta_prob"].is_number()) {
                return fail("Invalid doodad pair in " + json_path);
            }
            const int64_t sid = pair["sprite_id"].as_int();
            const double dprob = pair["delta_prob"].as_double();
            if (sid < 1 || sid > 41 || !std::isfinite(dprob) || dprob <= 0.0 || dprob > 1.0) {
                return fail("Out-of-range sprite_id or delta_prob in " + json_path);
            }
            prob_sum += dprob;
            const uint32_t sid_u32 = static_cast<uint32_t>(sid);
            const float dprob_f = static_cast<float>(dprob);
            std::memcpy(payload.data() + p * 8, &sid_u32, sizeof(sid_u32));
            std::memcpy(payload.data() + p * 8 + 4, &dprob_f, sizeof(dprob_f));
        }
        if (prob_sum > 1.0 + 1e-6) {
            return fail("Doodad delta_prob sum exceeds 1.0 in " + json_path);
        }

        const uint32_t rocky_u32 = static_cast<uint32_t>(rocky);
        const uint32_t crater_a_u32 = static_cast<uint32_t>(crater_a);
        const uint32_t crater_b_u32 = static_cast<uint32_t>(crater_b);
        std::memcpy(payload.data() + 0x38, &rocky_u32, sizeof(rocky_u32));
        std::memcpy(payload.data() + 0x3C, &crater_a_u32, sizeof(crater_a_u32));
        std::memcpy(payload.data() + 0x40, &crater_b_u32, sizeof(crater_b_u32));

        if (m_doodad_groups[idx].requested) {
            if (m_doodad_groups[idx].payload != payload) {
                return fail("Conflicting Wave 1 doodad_group payload across packs for group_id=" +
                            std::to_string(gid) + " (pack=" + pack_id + ")");
            }
        } else {
            m_doodad_groups[idx].requested = true;
            m_doodad_groups[idx].group_id = gid;
            m_doodad_groups[idx].payload = payload;
        }
    }

    // Ensure any requested doodad-bearing ground has its doodad_group declared.
    for (size_t i = 0; i < kMaxGrounds; ++i) {
        if (!m_grounds[i].requested) continue;
        const uint32_t req_gid = kGroundWhitelist[i].required_doodad_group;
        if (req_gid == 0) continue;
        const int d_idx = FindDoodadWhitelistIndex(req_gid);
        if (d_idx < 0 || !m_doodad_groups[d_idx].requested) {
            return fail("Wave 1 ground_key=" + std::to_string(m_grounds[i].key) +
                        " requires doodad_group=" + std::to_string(req_gid) +
                        " in " + json_path);
        }
    }

    return true;
}

bool Wave1TerrainUnlock::RegisterDecoded(const std::string& pack_id,
                                         const GroundRequest* grounds,
                                         size_t ground_count,
                                         const FlavorRequest* flavors,
                                         size_t flavor_count,
                                         const DoodadGroupRequest* doodads,
                                         size_t doodad_count,
                                         std::string* out_err) {
    auto fail = [&](const std::string& msg) -> bool {
        if (out_err) *out_err = msg;
        return false;
    };
    if ((ground_count != 0 && grounds == nullptr) ||
        (flavor_count != 0 && flavors == nullptr) ||
        (doodad_count != 0 && doodads == nullptr)) {
        return fail("Wave 1 decoded request pointer is null (pack=" + pack_id + ")");
    }

    for (size_t i = 0; i < ground_count; ++i) {
        const GroundRequest& request = grounds[i];
        if (!request.requested) {
            return fail("Wave 1 decoded ground is not requested (pack=" + pack_id + ")");
        }
        const int idx = FindGroundWhitelistIndex(request.key);
        if (idx < 0) {
            return fail("Ground key not in Wave 1 whitelist (pack=" + pack_id + ")");
        }
        if (request.row_index != kGroundWhitelist[idx].row_index) {
            return fail("Wave 1 decoded ground row_index does not match the whitelist (pack=" + pack_id + ")");
        }
        m_grounds[idx].requested = true;
        m_grounds[idx].key = kGroundWhitelist[idx].key;
        m_grounds[idx].row_index = kGroundWhitelist[idx].row_index;
    }

    for (size_t i = 0; i < flavor_count; ++i) {
        const FlavorRequest& request = flavors[i];
        if (!request.requested) {
            return fail("Wave 1 decoded flavor is not requested (pack=" + pack_id + ")");
        }
        const int idx = FindFlavorWhitelistIndex(request.flavor_id);
        if (idx < 0) {
            return fail("Flavor ID not in Wave 1 whitelist (pack=" + pack_id + ")");
        }
        if (request.row_index != kFlavorWhitelist[idx].row_index ||
            request.flavor_id != kFlavorWhitelist[idx].flavor_id) {
            return fail("Wave 1 decoded flavor row does not match the whitelist (pack=" + pack_id + ")");
        }
        m_flavors[idx].requested = true;
        m_flavors[idx].flavor_id = kFlavorWhitelist[idx].flavor_id;
        m_flavors[idx].row_index = kFlavorWhitelist[idx].row_index;
    }

    for (size_t i = 0; i < doodad_count; ++i) {
        const DoodadGroupRequest& request = doodads[i];
        if (!request.requested) {
            return fail("Wave 1 decoded doodad group is not requested (pack=" + pack_id + ")");
        }
        const int idx = FindDoodadWhitelistIndex(request.group_id);
        if (idx < 0) {
            return fail("Doodad group_id not in Wave 1 whitelist (pack=" + pack_id + ")");
        }
        double prob_sum = 0.0;
        size_t pairs = 0;
        bool ended = false;
        for (size_t p = 0; p < 7; ++p) {
            uint32_t sid = 0;
            float delta = 0.0f;
            std::memcpy(&sid, request.payload.data() + p * 8, sizeof(sid));
            std::memcpy(&delta, request.payload.data() + p * 8 + 4, sizeof(delta));
            if (sid == 0 && delta == 0.0f) {
                ended = true;
                continue;
            }
            if (ended || sid < 1 || sid > 41 || !std::isfinite(delta) || delta <= 0.0f || delta > 1.0f) {
                return fail("Out-of-range sprite_id or delta_prob in decoded doodad payload (pack=" +
                            pack_id + ")");
            }
            prob_sum += static_cast<double>(delta);
            ++pairs;
        }
        if (pairs == 0 || pairs > 7) {
            return fail("Invalid pairs count in doodad_group (expected 1..7) (pack=" + pack_id + ")");
        }
        if (prob_sum > 1.0 + 1e-6) {
            return fail("Doodad delta_prob sum exceeds 1.0 (pack=" + pack_id + ")");
        }
        uint32_t rocky = 0;
        uint32_t crater_a = 0;
        uint32_t crater_b = 0;
        std::memcpy(&rocky, request.payload.data() + 0x38, sizeof(rocky));
        std::memcpy(&crater_a, request.payload.data() + 0x3C, sizeof(crater_a));
        std::memcpy(&crater_b, request.payload.data() + 0x40, sizeof(crater_b));
        if ((rocky != 0 && rocky != 1) || crater_a > 107 || crater_b > 107) {
            return fail("Out-of-range rocky_slope_flag or crater_cell_prop in decoded doodad payload (pack=" +
                        pack_id + ")");
        }
        if (m_doodad_groups[idx].requested) {
            if (m_doodad_groups[idx].payload != request.payload) {
                return fail("Conflicting Wave 1 doodad_group payload across packs for group_id=" +
                            std::to_string(request.group_id) + " (pack=" + pack_id + ")");
            }
        } else {
            m_doodad_groups[idx].requested = true;
            m_doodad_groups[idx].group_id = request.group_id;
            m_doodad_groups[idx].payload = request.payload;
        }
    }

    for (size_t i = 0; i < kMaxGrounds; ++i) {
        if (!m_grounds[i].requested) continue;
        const uint32_t req_gid = kGroundWhitelist[i].required_doodad_group;
        if (req_gid == 0) continue;
        const int d_idx = FindDoodadWhitelistIndex(req_gid);
        if (d_idx < 0 || !m_doodad_groups[d_idx].requested) {
            return fail("Wave 1 ground_key=" + std::to_string(m_grounds[i].key) +
                        " requires doodad_group=" + std::to_string(req_gid) +
                        " (pack=" + pack_id + ")");
        }
    }
    return true;
}

bool Wave1TerrainUnlock::Install(uintptr_t host_base, std::string* out_err) {
    auto fail = [&](const std::string& msg) -> bool {
        if (out_err) *out_err = msg;
        return false;
    };

    if (!HasRequests()) {
        return true; // No enabled pack declared wave1_map_assets: zero writes.
    }
    if (m_installed) {
        return fail("Wave 1 terrain unlock is already installed");
    }

    // Build fixed POD write plan BEFORE suspending any threads.
    PodWritePlan plan{};
    for (size_t i = 0; i < kMaxGrounds; ++i) {
        if (!m_grounds[i].requested) continue;
        const uintptr_t row_base = host_base + kGroundTableRva + m_grounds[i].row_index * kGroundRowStride;
        plan.grounds[plan.ground_count++] = { row_base + kGroundFlagOffset, m_grounds[i].key };
    }
    for (size_t i = 0; i < kMaxFlavors; ++i) {
        if (!m_flavors[i].requested) continue;
        const uintptr_t row_base = host_base + kFlavorTableRva + m_flavors[i].row_index * kFlavorRowStride;
        plan.flavors[plan.flavor_count++] = { row_base + kFlavorActiveOffset, m_flavors[i].flavor_id };
    }
    for (size_t i = 0; i < kMaxDoodadGroups; ++i) {
        if (!m_doodad_groups[i].requested) continue;
        const uintptr_t row_base = host_base + kDoodadTableRva + m_doodad_groups[i].group_id * kDoodadRowStride;
        PodDoodadSlot& slot = plan.doodads[plan.doodad_count++];
        slot.payload_addr = row_base + kDoodadPayloadOffset;
        slot.expected_gid = m_doodad_groups[i].group_id;
        std::memcpy(slot.payload, m_doodad_groups[i].payload.data(), kDoodadPayloadBytes);
    }

    PausedThreads threads;
    if (!threads.Gather() || !threads.Suspend()) {
        return fail("Failed to pause process threads before Wave 1 table unlock");
    }

    // --- Suspended region: NO heap allocation, NO Logger calls ---
    const char* err_msg = nullptr;
    bool guard_failed = false;
    bool precheck_failed = false;
    bool write_failed = false;
    bool rollback_ok = true;

    uint8_t g0 = 0xFF, g1 = 0xFF, g2 = 0xFF;
    if (!ReadMem(host_base + kGuardGroundTabRva, &g0, 1) ||
        !ReadMem(host_base + kGuardFlavorScanRva, &g1, 1) ||
        !ReadMem(host_base + kGuardDoodadCumRva, &g2, 1) ||
        g0 != 0 || g1 != 0 || g2 != 0) {
        guard_failed = true;
        err_msg = "Host already initialized ground/flavor/doodad runtime caches before Wave 1 unlock";
    }

    if (!guard_failed) {
        for (size_t i = 0; i < plan.ground_count && !precheck_failed; ++i) {
            const uintptr_t row_base = plan.grounds[i].flag_addr - kGroundFlagOffset;
            uint32_t key = 0xFFFFFFFFu;
            uint32_t flag = 0xFFFFFFFFu;
            if (!ReadMem(row_base, &key, sizeof(key)) ||
                !ReadMem(plan.grounds[i].flag_addr, &flag, sizeof(flag)) ||
                key != plan.grounds[i].expected_key || flag != 0u) {
                precheck_failed = true;
                err_msg = "Ground table pre-check mismatch (+0x00 key or +0x30 != 0)";
            }
        }
        for (size_t i = 0; i < plan.flavor_count && !precheck_failed; ++i) {
            const uintptr_t row_base = plan.flavors[i].active_addr - kFlavorActiveOffset;
            uint8_t id = 0xFFu;
            uint8_t active = 0xFFu;
            if (!ReadMem(row_base, &id, sizeof(id)) ||
                !ReadMem(plan.flavors[i].active_addr, &active, sizeof(active)) ||
                id != plan.flavors[i].expected_id || active != 0u) {
                precheck_failed = true;
                err_msg = "Flavor table pre-check mismatch (+0x00 id or +0x43 != 0)";
            }
        }
        for (size_t i = 0; i < plan.doodad_count && !precheck_failed; ++i) {
            const uintptr_t row_base = plan.doodads[i].payload_addr - kDoodadPayloadOffset;
            uint32_t gid = 0xFFFFFFFFu;
            uint8_t existing[kDoodadPayloadBytes]{};
            if (!ReadMem(row_base, &gid, sizeof(gid)) ||
                !ReadMem(plan.doodads[i].payload_addr, existing, sizeof(existing)) ||
                gid != plan.doodads[i].expected_gid) {
                precheck_failed = true;
                err_msg = "Doodad group table pre-check mismatch (group id)";
                break;
            }
            for (size_t b = 0; b < kDoodadPayloadBytes; ++b) {
                if (existing[b] != 0) {
                    precheck_failed = true;
                    err_msg = "Doodad group payload pre-check mismatch (expected all-zero +0x04..+0x47)";
                    break;
                }
            }
        }
    }

    size_t written_grounds = 0;
    size_t written_flavors = 0;
    size_t written_doodads = 0;
    bool prot_restore_ok = true;

    if (!guard_failed && !precheck_failed) {
        DWORD old_ground_prot = 0;
        DWORD old_flavor_prot = 0;
        bool ground_prot_changed = false;
        bool flavor_prot_changed = false;

        if (plan.ground_count > 0) {
            ground_prot_changed = VirtualProtect(
                reinterpret_cast<void*>(host_base + kGroundTableRva),
                kGroundRowCount * kGroundRowStride,
                PAGE_READWRITE,
                &old_ground_prot) != FALSE;
            if (!ground_prot_changed) {
                write_failed = true;
                err_msg = "VirtualProtect(PAGE_READWRITE) failed on ground table";
            } else {
                m_installed_host_base = host_base;
                m_ground_prot_dirty = true;
                m_orig_ground_prot = static_cast<uint32_t>(old_ground_prot);
                m_has_orig_ground_prot = true;
            }
        }
        if (!write_failed && plan.flavor_count > 0) {
            flavor_prot_changed = VirtualProtect(
                reinterpret_cast<void*>(host_base + kFlavorTableRva),
                kFlavorRowCount * kFlavorRowStride,
                PAGE_READWRITE,
                &old_flavor_prot) != FALSE;
            if (!flavor_prot_changed) {
                write_failed = true;
                err_msg = "VirtualProtect(PAGE_READWRITE) failed on flavor table";
            } else {
                m_installed_host_base = host_base;
                m_flavor_prot_dirty = true;
                m_orig_flavor_prot = static_cast<uint32_t>(old_flavor_prot);
                m_has_orig_flavor_prot = true;
            }
        }

        if (!write_failed) {
            if (!ApplyPodWrites(&plan, &written_grounds, &written_flavors, &written_doodads)) {
                write_failed = true;
                err_msg = "SEH fault while writing Wave 1 table patches";
                const bool restored = RestorePodWrites(&plan, written_grounds, written_flavors, written_doodads);
                const bool verified = restored && VerifyRestoredZero(&plan, written_grounds, written_flavors, written_doodads);
                rollback_ok = verified;
            }
        }

        DWORD dummy_prot = 0;
        if (flavor_prot_changed) {
            if (VirtualProtect(reinterpret_cast<void*>(host_base + kFlavorTableRva),
                               kFlavorRowCount * kFlavorRowStride, old_flavor_prot, &dummy_prot) == FALSE) {
                prot_restore_ok = false;
            } else {
                m_flavor_prot_dirty = false;
            }
        }
        if (ground_prot_changed) {
            if (VirtualProtect(reinterpret_cast<void*>(host_base + kGroundTableRva),
                               kGroundRowCount * kGroundRowStride, old_ground_prot, &dummy_prot) == FALSE) {
                prot_restore_ok = false;
            } else {
                m_ground_prot_dirty = false;
            }
        }
    }

    const bool resumed = threads.Resume();
    // --- End suspended region ---

    auto record_applied_counts = [&](size_t g_cnt, size_t f_cnt, size_t d_cnt) {
        m_installed = (g_cnt > 0 || f_cnt > 0 || d_cnt > 0);
        m_installed_host_base = host_base;
        m_applied_ground_count = 0;
        m_applied_flavor_count = 0;
        m_applied_doodad_count = 0;
        for (const auto& g : m_grounds) {
            if (g.requested && m_applied_ground_count < g_cnt) m_applied_grounds[m_applied_ground_count++] = g;
        }
        for (const auto& f : m_flavors) {
            if (f.requested && m_applied_flavor_count < f_cnt) m_applied_flavors[m_applied_flavor_count++] = f;
        }
        for (const auto& d : m_doodad_groups) {
            if (d.requested && m_applied_doodad_count < d_cnt) m_applied_doodads[m_applied_doodad_count++] = d;
        }
    };

    if (!resumed) {
        // Suspended threads may hold CRT/Logger locks: zero Logger calls, zero heap allocations.
        m_resume_failed = true;
        if (!guard_failed && !precheck_failed && (!write_failed || !rollback_ok)) {
            record_applied_counts(written_grounds, written_flavors, written_doodads);
        }
        OutputDebugStringA("[Wave1Unlock] Failed to resume all threads; aborting without logger/heap calls\n");
        return false;
    }

    if (!prot_restore_ok) {
        AIO_LOG_ERROR("[Wave1Unlock] Failed to restore .rdata page protection after Wave 1 patch");
    }

    if (guard_failed || precheck_failed || write_failed) {
        if (write_failed && !rollback_ok) {
            record_applied_counts(written_grounds, written_flavors, written_doodads);
            return fail(std::string(err_msg) + "; partial-write rollback verification FAILED");
        }
        return fail(err_msg ? err_msg : "Wave 1 unlock failed");
    }
    if (!prot_restore_ok) {
        record_applied_counts(written_grounds, written_flavors, written_doodads);
        return fail("Wave 1 unlock failed to restore .rdata page protection");
    }

    record_applied_counts(written_grounds, written_flavors, written_doodads);

    AIO_LOG_INFO("[Wave1Unlock] Installed: %zu ground(s), %zu flavor(s), %zu doodad group(s)",
                 m_applied_ground_count, m_applied_flavor_count, m_applied_doodad_count);
    return true;
}

bool Wave1TerrainUnlock::Uninstall(std::string* out_err) {
    auto fail = [&](const std::string& msg) -> bool {
        if (out_err) *out_err = msg;
        return false;
    };

    if (!m_installed && !m_ground_prot_dirty && !m_flavor_prot_dirty) return true;
    if (m_resume_failed) {
        OutputDebugStringA("[Wave1Unlock] Prior thread resume failed; refusing uninstall without logger/heap calls\n");
        return false;
    }

    PodWritePlan plan{};
    if (m_installed) {
        for (size_t i = 0; i < m_applied_ground_count; ++i) {
            const uintptr_t row_base = m_installed_host_base + kGroundTableRva +
                                       m_applied_grounds[i].row_index * kGroundRowStride;
            plan.grounds[plan.ground_count++] = { row_base + kGroundFlagOffset, m_applied_grounds[i].key };
        }
        for (size_t i = 0; i < m_applied_flavor_count; ++i) {
            const uintptr_t row_base = m_installed_host_base + kFlavorTableRva +
                                       m_applied_flavors[i].row_index * kFlavorRowStride;
            plan.flavors[plan.flavor_count++] = { row_base + kFlavorActiveOffset, m_applied_flavors[i].flavor_id };
        }
        for (size_t i = 0; i < m_applied_doodad_count; ++i) {
            const uintptr_t row_base = m_installed_host_base + kDoodadTableRva +
                                       m_applied_doodads[i].group_id * kDoodadRowStride;
            plan.doodads[plan.doodad_count++] = { row_base + kDoodadPayloadOffset, m_applied_doodads[i].group_id, {} };
        }
    }

    PausedThreads threads;
    if (!threads.Gather() || !threads.Suspend()) {
        return fail("Failed to pause threads during Wave 1 uninstall");
    }

    DWORD old_ground_prot = 0;
    DWORD old_flavor_prot = 0;
    bool ground_prot_changed = false;
    bool flavor_prot_changed = false;
    bool prot_ok = true;

    if (plan.ground_count > 0 || m_ground_prot_dirty) {
        ground_prot_changed = VirtualProtect(
            reinterpret_cast<void*>(m_installed_host_base + kGroundTableRva),
            kGroundRowCount * kGroundRowStride,
            PAGE_READWRITE,
            &old_ground_prot) != FALSE;
        if (!ground_prot_changed) prot_ok = false;
    }
    if (prot_ok && (plan.flavor_count > 0 || m_flavor_prot_dirty)) {
        flavor_prot_changed = VirtualProtect(
            reinterpret_cast<void*>(m_installed_host_base + kFlavorTableRva),
            kFlavorRowCount * kFlavorRowStride,
            PAGE_READWRITE,
            &old_flavor_prot) != FALSE;
        if (!flavor_prot_changed) prot_ok = false;
    }

    bool restored = true;
    bool verified = true;
    if (prot_ok && m_installed) {
        restored = RestorePodWrites(&plan, plan.ground_count, plan.flavor_count, plan.doodad_count);
        verified = restored && VerifyRestoredZero(&plan, plan.ground_count, plan.flavor_count, plan.doodad_count);
    }

    DWORD dummy_prot = 0;
    bool prot_restore_ok = true;
    if (flavor_prot_changed) {
        const DWORD target_flavor_prot = m_has_orig_flavor_prot
            ? static_cast<DWORD>(m_orig_flavor_prot) : old_flavor_prot;
        if (VirtualProtect(reinterpret_cast<void*>(m_installed_host_base + kFlavorTableRva),
                           kFlavorRowCount * kFlavorRowStride, target_flavor_prot, &dummy_prot) == FALSE) {
            prot_restore_ok = false;
        } else {
            m_flavor_prot_dirty = false;
        }
    }
    if (ground_prot_changed) {
        const DWORD target_ground_prot = m_has_orig_ground_prot
            ? static_cast<DWORD>(m_orig_ground_prot) : old_ground_prot;
        if (VirtualProtect(reinterpret_cast<void*>(m_installed_host_base + kGroundTableRva),
                           kGroundRowCount * kGroundRowStride, target_ground_prot, &dummy_prot) == FALSE) {
            prot_restore_ok = false;
        } else {
            m_ground_prot_dirty = false;
        }
    }

    const bool resumed = threads.Resume();
    if (!resumed) {
        m_resume_failed = true;
        OutputDebugStringA("[Wave1Unlock] Failed to resume all threads during uninstall; aborting without logger/heap calls\n");
        return false;
    }
    if (!prot_restore_ok) {
        AIO_LOG_ERROR("[Wave1Unlock] Failed to restore .rdata page protection during Wave 1 uninstall");
    }

    if (!prot_ok || !verified || !prot_restore_ok) {
        return fail("Wave 1 uninstall failed to restore and protect all patched slots");
    }

    m_installed = false;
    m_has_orig_ground_prot = false;
    m_orig_ground_prot = 0;
    m_has_orig_flavor_prot = false;
    m_orig_flavor_prot = 0;
    m_applied_ground_count = 0;
    m_applied_flavor_count = 0;
    m_applied_doodad_count = 0;
    AIO_LOG_INFO("[Wave1Unlock] Restored all patched Wave 1 slots back to native zero state");
    return true;
}

} // namespace aio
