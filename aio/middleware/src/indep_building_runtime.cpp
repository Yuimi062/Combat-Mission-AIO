#include "indep_building_runtime.h"
#include "log.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <algorithm>
#include <atomic>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace aio {
namespace {

constexpr uintptr_t kRvaHostNew = 0x00551FB4;           // FUN_00951fb4
constexpr uintptr_t kRvaStdStringAssign = 0x00051570;   // FUN_00451570
constexpr uintptr_t kRvaStdStringDtor = 0x00051520;     // FUN_00451520
constexpr uintptr_t kRvaModelCtor = 0x00238970;         // FUN_00638970
constexpr uintptr_t kRvaModelRigidVftable = 0x00795A38; // VA 0x00B95A38
constexpr uintptr_t kRvaVector3Vftable = 0x00795B10;    // VA 0x00B95B10
constexpr uintptr_t kRvaMat4x3Identity = 0x0021F270;    // FUN_0061f270
constexpr uintptr_t kRvaLoadFromName = 0x002393E0;      // FUN_006393e0
constexpr uintptr_t kRvaFindSubMesh = 0x00239E30;       // FUN_00639e30
constexpr uintptr_t kRvaVecMatResize = 0x0023D3B0;      // FUN_0063d3b0
constexpr uintptr_t kRvaFloorVecResize = 0x001407C0;    // FUN_005407c0
constexpr uintptr_t kRvaMaterialLoadTex = 0x0020A990;   // FUN_0060a990
constexpr uintptr_t kRvaModelMulTransform = 0x00238BD0; // FUN_00638bd0
constexpr uintptr_t kRvaGraphicsContextPtr = 0x00A54A94;// DAT_00e54a94
constexpr uintptr_t kRvaMdrAssetExists = 0x0028E9D0;    // FUN_0068e9d0

constexpr size_t kModelRigidBytes = 0xD4;
constexpr size_t kMaterialBytes = 0x18;
constexpr size_t kWallHostStructStride = 0x7C;
constexpr size_t kMaxDefensiveFloors = 64u;
constexpr double kPi = 3.14159265358979323846;

struct HostStdStringStorage {
    alignas(4) uint8_t bytes[0x18]{};
};

class ScopedHostStdString {
public:
    ScopedHostStdString(uintptr_t host_base, const char* text, size_t len)
        : m_host_base(host_base) {
        std::memset(m_storage.bytes, 0, sizeof(m_storage.bytes));
        *reinterpret_cast<uint32_t*>(m_storage.bytes + 0x10) = 0;
        *reinterpret_cast<uint32_t*>(m_storage.bytes + 0x14) = 0x0Fu;
        if (m_host_base && text) {
            using FnAssign = void*(__thiscall*)(void*, const char*, size_t);
            reinterpret_cast<FnAssign>(m_host_base + kRvaStdStringAssign)(
                m_storage.bytes, text, len);
        }
    }

    explicit ScopedHostStdString(uintptr_t host_base, const std::string& text)
        : ScopedHostStdString(host_base, text.c_str(), text.size()) {}

    ~ScopedHostStdString() {
        if (m_host_base) {
            using FnDtor = void(__thiscall*)(void*);
            reinterpret_cast<FnDtor>(m_host_base + kRvaStdStringDtor)(m_storage.bytes);
        }
    }

    ScopedHostStdString(const ScopedHostStdString&) = delete;
    ScopedHostStdString& operator=(const ScopedHostStdString&) = delete;

    const void* Ptr() const { return m_storage.bytes; }

private:
    uintptr_t m_host_base = 0;
    HostStdStringStorage m_storage{};
};

std::mutex g_entries_mutex;
std::unordered_map<void*, IndepBuildingEntry> g_entries;
std::mutex g_caps_mutex;
std::unordered_map<int32_t, IndepBuildingCapability> g_capabilities;
std::vector<int32_t> g_supported_ids_sorted;
std::string g_caps_owner_pack;
std::atomic<bool> g_enabled{false};
std::atomic<bool> g_hooks_ready{false};
std::atomic<bool> g_had_detach_fault{false};
std::atomic<uintptr_t> g_host_base{0};

bool ClearFloorAndBorrowedWallPointersRangeSafe(uintptr_t floors_begin,
                                                size_t start_idx,
                                                size_t end_idx) {
    bool ok = true;
    __try {
        for (size_t i = start_idx; i < end_idx; ++i) {
            auto* floor_ptr =
                reinterpret_cast<uint8_t*>(floors_begin + i * kFloorHostStructStride);
            *reinterpret_cast<void**>(floor_ptr + 0x204) = nullptr;
            for (size_t w = 0; w < 4u; ++w) {
                auto* wall_ptr = floor_ptr + 4u + w * kWallHostStructStride;
                if (wall_ptr[0x01] != 0) {
                    *reinterpret_cast<void**>(wall_ptr + 0x38) = nullptr;
                    *reinterpret_cast<void**>(wall_ptr + 0x3C) = nullptr;
                    *reinterpret_cast<void**>(wall_ptr + 0x40) = nullptr;
                    *reinterpret_cast<void**>(wall_ptr + 0x44) = nullptr;
                    *reinterpret_cast<void**>(wall_ptr + 0x48) = nullptr;
                    *reinterpret_cast<void**>(wall_ptr + 0x4C) = nullptr;
                    *reinterpret_cast<void**>(wall_ptr + 0x50) = nullptr;
                    *reinterpret_cast<void**>(wall_ptr + 0x54) = nullptr;
                }
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        ok = false;
    }
    return ok;
}

bool DetachLiveBuildingPointersSafe(void* building, bool reset_indep_flag) {
    if (!building) return false;
    auto* b = static_cast<uint8_t*>(building);

    bool indep_ok = true;
    if (reset_indep_flag) {
        __try {
            *reinterpret_cast<int32_t*>(b + 0x94) = -1;
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            indep_ok = false;
        }
    }

    bool roof_ok = true;
    __try {
        *reinterpret_cast<void**>(b + 0x41C) = nullptr;
        *reinterpret_cast<void**>(b + 0x420) = nullptr;
        *reinterpret_cast<void**>(b + 0x424) = nullptr;
        *reinterpret_cast<void**>(b + 0x428) = nullptr;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        roof_ok = false;
    }

    bool floors_ok = true;
    __try {
        const uintptr_t floors_begin = *reinterpret_cast<const uintptr_t*>(b + 0x174);
        const uintptr_t floors_end = *reinterpret_cast<const uintptr_t*>(b + 0x178);
        if (floors_begin == 0 && floors_end == 0) {
            // Empty vector; no floors/walls to detach.
        } else if (floors_begin == 0 ||
                   floors_end < floors_begin ||
                   ((floors_end - floors_begin) % kFloorHostStructStride) != 0) {
            floors_ok = false;
        } else {
            const size_t floor_count = (floors_end - floors_begin) / kFloorHostStructStride;
            if (floor_count > kMaxDefensiveFloors) {
                floors_ok = false;
            } else {
                for (size_t i = 0; i < floor_count; ++i) {
                    auto* floor_ptr =
                        reinterpret_cast<uint8_t*>(floors_begin + i * kFloorHostStructStride);
                    *reinterpret_cast<void**>(floor_ptr + 0x204) = nullptr;
                    for (size_t w = 0; w < 4u; ++w) {
                        auto* wall_ptr = floor_ptr + 4u + w * kWallHostStructStride;
                        *reinterpret_cast<void**>(wall_ptr + 0x38) = nullptr;
                        *reinterpret_cast<void**>(wall_ptr + 0x3C) = nullptr;
                        *reinterpret_cast<void**>(wall_ptr + 0x40) = nullptr;
                        *reinterpret_cast<void**>(wall_ptr + 0x44) = nullptr;
                        *reinterpret_cast<void**>(wall_ptr + 0x48) = nullptr;
                        *reinterpret_cast<void**>(wall_ptr + 0x4C) = nullptr;
                        *reinterpret_cast<void**>(wall_ptr + 0x50) = nullptr;
                        *reinterpret_cast<void**>(wall_ptr + 0x54) = nullptr;
                    }
                }
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        floors_ok = false;
    }
    return indep_ok && roof_ok && floors_ok;
}

bool ResetWallBorrowedFlagsSafe(void* building) {
    if (!building) return false;
    bool ok = true;
    __try {
        const auto* b = static_cast<const uint8_t*>(building);
        const uintptr_t floors_begin = *reinterpret_cast<const uintptr_t*>(b + 0x174);
        const uintptr_t floors_end = *reinterpret_cast<const uintptr_t*>(b + 0x178);
        if (floors_begin == 0 && floors_end == 0) {
            return true;
        }
        if (floors_begin == 0 ||
            floors_end < floors_begin ||
            ((floors_end - floors_begin) % kFloorHostStructStride) != 0) {
            return false;
        }
        const size_t floor_count = (floors_end - floors_begin) / kFloorHostStructStride;
        if (floor_count > kMaxDefensiveFloors) {
            return false;
        }
        for (size_t i = 0; i < floor_count; ++i) {
            auto* floor_ptr =
                reinterpret_cast<uint8_t*>(floors_begin + i * kFloorHostStructStride);
            for (size_t w = 0; w < 4u; ++w) {
                auto* wall_ptr = floor_ptr + 4u + w * kWallHostStructStride;
                wall_ptr[0x01] = 0;
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        ok = false;
    }
    return ok;
}

bool ReadModularFloorSpanSafe(const void* building,
                              uintptr_t& out_floors_begin,
                              size_t& out_active_floors) {
    out_floors_begin = 0;
    out_active_floors = 0;
    if (!building) return false;
    bool ok = true;
    __try {
        const auto* b = static_cast<const uint8_t*>(building);
        const uintptr_t floors_begin = *reinterpret_cast<const uintptr_t*>(b + 0x174);
        const uintptr_t floors_end = *reinterpret_cast<const uintptr_t*>(b + 0x178);
        const int32_t num_floors = *reinterpret_cast<const int32_t*>(b + 0x150);
        if (floors_begin == 0 && floors_end == 0) {
            return true;
        }
        if (floors_begin == 0 ||
            floors_end < floors_begin ||
            ((floors_end - floors_begin) % kFloorHostStructStride) != 0) {
            return false;
        }
        const size_t vec_floors = (floors_end - floors_begin) / kFloorHostStructStride;
        if (vec_floors > kMaxDefensiveFloors) {
            return false;
        }
        size_t active = (num_floors > 0) ? static_cast<size_t>(num_floors) : 0u;
        if (active > vec_floors) active = vec_floors;
        out_floors_begin = floors_begin;
        out_active_floors = active;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        ok = false;
    }
    return ok;
}

void ReleaseHostModelRigid(void* model) {
    if (!model) return;
    void** vtable = *reinterpret_cast<void***>(model);
    if (!vtable || !vtable[0]) return;
    using FnDtor = void(__thiscall*)(void*, int);
    reinterpret_cast<FnDtor>(vtable[0])(model, 1);
}

void* CreateAndLoadHostModelRigid(uintptr_t host_base, const std::string& model_name) {
    if (!host_base || model_name.empty()) return nullptr;
    using FnHostNew = void*(__cdecl*)(size_t);
    using FnModelCtor = void*(__thiscall*)(void*);
    using FnIdentity = void(__thiscall*)(void*);
    using FnLoadFromName = void(__thiscall*)(void*, const void*, char);

    void* raw = reinterpret_cast<FnHostNew>(host_base + kRvaHostNew)(kModelRigidBytes);
    if (!raw) return nullptr;

    reinterpret_cast<FnModelCtor>(host_base + kRvaModelCtor)(raw);
    auto* bytes = static_cast<uint8_t*>(raw);
    *reinterpret_cast<uintptr_t*>(bytes + 0x00) = host_base + kRvaModelRigidVftable;
    *reinterpret_cast<uint32_t*>(bytes + 0x60) = 0;
    *reinterpret_cast<uint32_t*>(bytes + 0x64) = 0;
    *reinterpret_cast<uint32_t*>(bytes + 0x68) = 0;
    *reinterpret_cast<uint32_t*>(bytes + 0xAC) = 0;
    *reinterpret_cast<uintptr_t*>(bytes + 0xB0) = host_base + kRvaVector3Vftable;
    *reinterpret_cast<uint32_t*>(bytes + 0x9C) = 0;
    *reinterpret_cast<uint32_t*>(bytes + 0xA0) = 0;
    *reinterpret_cast<uint32_t*>(bytes + 0xA4) = 0;
    *reinterpret_cast<uint32_t*>(bytes + 0xA8) = 0;
    reinterpret_cast<FnIdentity>(host_base + kRvaMat4x3Identity)(bytes + 0x6C);
    bytes[0x5C] = 0;

    ScopedHostStdString host_name(host_base, model_name);
    reinterpret_cast<FnLoadFromName>(host_base + kRvaLoadFromName)(raw, host_name.Ptr(), 1);
    void* master_base = *reinterpret_cast<void* const*>(bytes + 0x10);
    void* master_rigid = *reinterpret_cast<void* const*>(bytes + 0x14);
    if (!master_base || !master_rigid) {
        ReleaseHostModelRigid(raw);
        return nullptr;
    }
    return raw;
}

void* FindSubMesh(uintptr_t host_base, void* model, const std::string& submesh_name) {
    if (!host_base || !model || submesh_name.empty()) return nullptr;
    using FnFindSubMesh = void*(__thiscall*)(void*, const void*);
    ScopedHostStdString host_name(host_base, submesh_name);
    return reinterpret_cast<FnFindSubMesh>(host_base + kRvaFindSubMesh)(model, host_name.Ptr());
}

bool TryReadHostStdString(const void* str_ptr, std::string& out) {
    if (!str_ptr) return false;
    const auto* s = static_cast<const uint8_t*>(str_ptr);
    const uint32_t len = *reinterpret_cast<const uint32_t*>(s + 0x10);
    const uint32_t cap = *reinterpret_cast<const uint32_t*>(s + 0x14);
    if (cap > 0x0Fu && len > cap) return false;
    if (cap <= 0x0Fu && len > 0x0Fu) return false;
    if (len == 0) {
        out.clear();
        return true;
    }
    const char* text = (cap > 0x0Fu) ? *reinterpret_cast<const char* const*>(s)
                                     : reinterpret_cast<const char*>(s);
    if (!text) return false;
    out.assign(text, len);
    return true;
}

// Mirrors CMBS FUN_005321b0: copies MasterModelRigid+0x2D0 name string and appends
// " (%02d)" using Building+0x144 when the name begins with "buildingDDD".
std::string BuildVariantStem(const void* building, const void* submesh) {
    if (!building || !submesh) return {};
    const auto* sm_bytes = static_cast<const uint8_t*>(submesh);
    const uintptr_t master_ptr = *reinterpret_cast<const uintptr_t*>(sm_bytes + 0x14);
    if (!master_ptr) return {};
    std::string stem;
    if (!TryReadHostStdString(reinterpret_cast<const void*>(master_ptr + 0x2D0), stem)) {
        return {};
    }
    if (stem.size() >= 11 &&
        stem.compare(0, 8, "building") == 0 &&
        std::isdigit(static_cast<unsigned char>(stem[8])) &&
        std::isdigit(static_cast<unsigned char>(stem[9])) &&
        std::isdigit(static_cast<unsigned char>(stem[10]))) {
        const int32_t variant =
            *reinterpret_cast<const int32_t*>(static_cast<const uint8_t*>(building) + 0x144);
        int32_t indep_id = IndepBuildingRuntime::Instance().GetBuildingId(const_cast<void*>(building));
        if (indep_id < 0) {
            indep_id = (stem[8] - '0') * 100 + (stem[9] - '0') * 10 + (stem[10] - '0');
        }
        int32_t resolved_var = 0;
        if (!IndepBuildingRuntime::Instance().ResolveBuildingVariant(
                indep_id, variant, false, &resolved_var)) {
            resolved_var = (variant >= 0 && variant <= 99) ? variant : 0;
        }
        char suffix[16]{};
        std::snprintf(suffix, sizeof(suffix), " (%02d)", resolved_var);
        stem += suffix;
    }
    return stem;
}

void LoadModelMaterialTexture(uintptr_t host_base,
                              void* model,
                              uint32_t slot_idx,
                              const std::string& tex_name,
                              uint32_t a3,
                              uint32_t a4,
                              uint32_t a5) {
    if (!host_base || !model || tex_name.empty()) return;
    auto* vec = static_cast<uint8_t*>(model) + 0x4C;
    uintptr_t begin = *reinterpret_cast<const uintptr_t*>(vec + 0x00);
    uintptr_t end = *reinterpret_cast<const uintptr_t*>(vec + 0x04);
    size_t count = (end >= begin) ? (end - begin) / kMaterialBytes : 0;
    if (count <= slot_idx) {
        using FnResize = void(__thiscall*)(void*, uint32_t);
        reinterpret_cast<FnResize>(host_base + kRvaVecMatResize)(
            vec, slot_idx + 1u);
        begin = *reinterpret_cast<const uintptr_t*>(vec + 0x00);
        end = *reinterpret_cast<const uintptr_t*>(vec + 0x04);
        count = (end >= begin) ? (end - begin) / kMaterialBytes : 0;
        if (count <= slot_idx) return;
    }
    void* material = reinterpret_cast<void*>(begin + slot_idx * kMaterialBytes);
    using FnLoadTex = void(__thiscall*)(void*, const void*, uint32_t, uint32_t, uint32_t, uint32_t, uint8_t);
    ScopedHostStdString host_tex(host_base, tex_name);
    reinterpret_cast<FnLoadTex>(host_base + kRvaMaterialLoadTex)(
        material, host_tex.Ptr(), a3, a4, a5, 0u, 0u);
}

bool ReadModelRigidChildrenSafe(const void* node,
                                void* const** out_begin,
                                void* const** out_end) {
    *out_begin = nullptr;
    *out_end = nullptr;
    if (!node) return false;
    __try {
        const auto* bytes = static_cast<const uint8_t*>(node);
        const uintptr_t begin = *reinterpret_cast<const uintptr_t*>(bytes + 0x60);
        const uintptr_t end = *reinterpret_cast<const uintptr_t*>(bytes + 0x64);
        if (begin == 0 && end == 0) {
            return true;
        }
        if (begin == 0 || end < begin || ((end - begin) % sizeof(void*)) != 0) {
            return false;
        }
        const size_t count = (end - begin) / sizeof(void*);
        if (count > 4096u) {
            return false;
        }
        *out_begin = reinterpret_cast<void* const*>(begin);
        *out_end = reinterpret_cast<void* const*>(end);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        *out_begin = nullptr;
        *out_end = nullptr;
        return false;
    }
}

void CollectModelRigidSubtree(void* root, std::vector<void*>& out_nodes) {
    out_nodes.clear();
    if (!root) return;
    std::unordered_set<void*> visited;
    std::vector<void*> stack;
    stack.push_back(root);
    visited.insert(root);

    while (!stack.empty()) {
        void* node = stack.back();
        stack.pop_back();
        out_nodes.push_back(node);

        void* const* begin = nullptr;
        void* const* end = nullptr;
        if (!ReadModelRigidChildrenSafe(node, &begin, &end) || !begin || end <= begin) {
            continue;
        }
        const size_t count = static_cast<size_t>(end - begin);
        for (size_t i = count; i > 0; --i) {
            void* child = begin[i - 1];
            if (child && visited.insert(child).second) {
                stack.push_back(child);
            }
        }
    }
}

// Mirrors CMBS FUN_00532320: initializes Slot-0 base material textures across
// root and all descendant submeshes using each node's MasterModelRigid+0x2D0 stem.
void InitializeModelSubtreeSlot0Textures(uintptr_t host_base,
                                         const void* building,
                                         void* root_model) {
    if (!host_base || !building || !root_model) return;
    std::vector<void*> nodes;
    CollectModelRigidSubtree(root_model, nodes);
    for (void* node : nodes) {
        const std::string stem = BuildVariantStem(building, node);
        if (!stem.empty()) {
            LoadModelMaterialTexture(host_base, node, 0u, stem, 1u, 0u, 0u);
        }
    }
}

// Mirrors CMBS FUN_00533030 independent-building transform branch:
// reset dirty/cached matrix flag (+0x18 = 0), multiply by Master+0x16C, rotate +45*facing
// around Z, multiply by Master+0x19C, then translate by (pos.x, pos.y, z).
enum class ModelTransformMode {
    Reset,
    Append,
};

enum class PivotMode {
    SkipAtZero,
    Always,
};

void ApplyIndepModelTransform(uintptr_t host_base,
                              void* model,
                              int32_t facing,
                              const float* vec3_pos,
                              float z,
                              ModelTransformMode mode,
                              PivotMode pivot_mode) {
    if (!host_base || !model || !vec3_pos) return;
    using FnMul = void(__thiscall*)(void*, const float*);
    const auto fn_mul = reinterpret_cast<FnMul>(host_base + kRvaModelMulTransform);

    auto* m_bytes = static_cast<uint8_t*>(model);
    const bool reset = mode == ModelTransformMode::Reset;
    if (reset) m_bytes[0x18] = 0;

    const bool apply_pivot = pivot_mode == PivotMode::Always || (facing & 7) != 0;
    if (apply_pivot) {
        const uintptr_t master = *reinterpret_cast<const uintptr_t*>(m_bytes + 0x10);
        if (master) {
            fn_mul(model, reinterpret_cast<const float*>(master + 0x16C));
        }

        const double angle = (static_cast<double>(facing) * 45.0) * (kPi / 180.0);
        const float c = static_cast<float>(std::cos(angle));
        const float s = static_cast<float>(std::sin(angle));
        const float rot[12] = {
            c,    s,    0.0f,
            -s,   c,    0.0f,
            0.0f, 0.0f, 1.0f,
            0.0f, 0.0f, 0.0f,
        };
        fn_mul(model, rot);

        if (master) {
            fn_mul(model, reinterpret_cast<const float*>(master + 0x19C));
        }
    }

    const float trans[12] = {
        1.0f, 0.0f, 0.0f,
        0.0f, 1.0f, 0.0f,
        0.0f, 0.0f, 1.0f,
        vec3_pos[1], vec3_pos[2], z,
    };
    fn_mul(model, trans);
}

// The virtual master lookup may set the matrix flag again after it is cleared.
// Preserve the native old-matrix * local-Y-translation branch in that case.
// Build the native per-slot Y translation, then append the building transform.
void ApplyWallAttachmentTransform(uintptr_t host_base,
                                  void* model,
                                  void* master_wall,
                                  int32_t profile_index,
                                  size_t slot,
                                  int32_t facing,
                                  const float* center) {
    if (!host_base || !model || !master_wall || !center) return;
    auto* bytes = static_cast<uint8_t*>(model);
    bytes[0x18] = 0;
    using FnGetMaster = void*(__thiscall*)(void*);
    void** vtable = *reinterpret_cast<void***>(master_wall);
    void* master = reinterpret_cast<FnGetMaster>(vtable[4])(master_wall);
    if (!master) return;
    const uintptr_t profiles = host_base + 0x00683A48u +
                               static_cast<uintptr_t>(profile_index) * 0x90u;
    const float profile_y = *reinterpret_cast<const float*>(
        profiles + slot * 0x0Cu);
    const auto* master_bytes = static_cast<const uint8_t*>(master);
    const float extent = *reinterpret_cast<const float*>(master_bytes + 0xF8) -
                         *reinterpret_cast<const float*>(master_bytes + 0xF4);
    const float y = static_cast<float>(static_cast<double>(extent) *
                                      (static_cast<double>(profile_y) - 0.5));
    const float local[12] = {
        1.0f, 0.0f, 0.0f,
        0.0f, 1.0f, 0.0f,
        0.0f, 0.0f, 1.0f,
        0.0f, y,    0.0f,
    };
    using FnMul = void(__thiscall*)(void*, const float*);
    reinterpret_cast<FnMul>(host_base + kRvaModelMulTransform)(model, local);
    ApplyIndepModelTransform(host_base, model, facing, center, center[3],
                             ModelTransformMode::Append, PivotMode::SkipAtZero);
}

} // namespace

IndepBuildingRuntime& IndepBuildingRuntime::Instance() {
    static IndepBuildingRuntime inst;
    return inst;
}

bool IndepBuildingRuntime::Reset() {
    g_enabled.store(false, std::memory_order_release);
    g_hooks_ready.store(false, std::memory_order_release);
    {
        std::lock_guard<std::mutex> lock(g_caps_mutex);
        g_capabilities.clear();
        g_supported_ids_sorted.clear();
        g_caps_owner_pack.clear();
    }
    return ClearEntries();
}

void IndepBuildingRuntime::SetEnabled(bool enabled) {
    if (enabled) {
        std::lock_guard<std::mutex> lock(g_entries_mutex);
        bool any_faulted = false;
        for (const auto& kv : g_entries) {
            if (kv.second.detach_faulted || kv.second.dtor_skipped) {
                any_faulted = true;
                break;
            }
        }
        if (!any_faulted) {
            g_had_detach_fault.store(false, std::memory_order_release);
        }
    }
    g_enabled.store(enabled, std::memory_order_release);
}

bool IndepBuildingRuntime::IsEnabled() const {
    return g_enabled.load(std::memory_order_acquire);
}

void IndepBuildingRuntime::SetHooksReady(bool ready) {
    g_hooks_ready.store(ready, std::memory_order_release);
}

bool IndepBuildingRuntime::AreHooksReady() const {
    return g_hooks_ready.load(std::memory_order_acquire);
}

bool IndepBuildingRuntime::HadDetachFault() const {
    return g_had_detach_fault.load(std::memory_order_acquire);
}

void IndepBuildingRuntime::SetHostBase(uintptr_t host_base) {
    g_host_base.store(host_base, std::memory_order_release);
}

uintptr_t IndepBuildingRuntime::HostBase() const {
    return g_host_base.load(std::memory_order_acquire);
}

bool IndepBuildingRuntime::RegisterPackCapabilities(const std::string& pack_id,
                                                    const std::vector<IndepBuildingCapability>& caps,
                                                    std::string* out_err) {
    auto fail = [&](const std::string& msg) -> bool {
        if (out_err) *out_err = msg;
        return false;
    };
    if (caps.empty()) {
        return fail("Empty independent building capability list");
    }

    std::unordered_map<int32_t, IndepBuildingCapability> validated;
    validated.reserve(caps.size());
    for (const auto& c : caps) {
        if (c.id < 0 || c.id > 32767) {
            return fail("Out-of-range independent building ID " + std::to_string(c.id));
        }
        if (c.max_levels == 0 || c.max_levels > kMaxDefensiveFloors) {
            return fail("Invalid max_levels=" + std::to_string(c.max_levels) +
                        " for independent building ID " + std::to_string(c.id));
        }
        if (c.max_wall_levels > c.max_levels) {
            return fail("Invalid max_wall_levels=" + std::to_string(c.max_wall_levels) +
                        " > max_levels=" + std::to_string(c.max_levels) +
                        " for independent building ID " + std::to_string(c.id));
        }
        IndepBuildingCapability normalized = c;
        std::sort(normalized.valid_variants.begin(), normalized.valid_variants.end());
        normalized.valid_variants.erase(
            std::unique(normalized.valid_variants.begin(), normalized.valid_variants.end()),
            normalized.valid_variants.end());
        auto ins = validated.emplace(c.id, std::move(normalized));
        if (!ins.second) {
            return fail("Duplicate capability entry for independent building ID " + std::to_string(c.id));
        }
    }

    std::lock_guard<std::mutex> lock(g_caps_mutex);
    for (const auto& kv : validated) {
        auto existing = g_capabilities.find(kv.first);
        if (existing != g_capabilities.end()) {
            const auto& ex = existing->second;
            const auto& nw = kv.second;
            if (ex.has_lod1 != nw.has_lod1 ||
                ex.has_roof_submesh != nw.has_roof_submesh ||
                ex.max_levels != nw.max_levels ||
                ex.max_wall_levels != nw.max_wall_levels ||
                ex.valid_variants != nw.valid_variants) {
                return fail("Conflicting capability registration for independent building ID " +
                            std::to_string(kv.first) + " between pack '" + g_caps_owner_pack +
                            "' and '" + pack_id + "'");
            }
        } else {
            g_capabilities.emplace(kv.first, kv.second);
        }
    }
    if (g_caps_owner_pack.empty()) {
        g_caps_owner_pack = pack_id;
    }
    g_supported_ids_sorted.clear();
    g_supported_ids_sorted.reserve(g_capabilities.size());
    for (const auto& kv : g_capabilities) {
        g_supported_ids_sorted.push_back(kv.first);
    }
    std::sort(g_supported_ids_sorted.begin(), g_supported_ids_sorted.end());
    return true;
}

bool IndepBuildingRuntime::RegisterLegacyDefaultCapabilities(const std::string& pack_id,
                                                             std::string* out_err) {
    std::vector<IndepBuildingCapability> legacy;
    legacy.reserve(3);
    for (int32_t id : {200, 201, 204}) {
        IndepBuildingCapability c{};
        c.id = id;
        c.has_lod1 = true;
        c.has_roof_submesh = true;
        c.max_levels = 8;
        c.max_wall_levels = 8;
        c.valid_variants = {0, 1};
        legacy.push_back(std::move(c));
    }
    return RegisterPackCapabilities(pack_id, legacy, out_err);
}

bool IndepBuildingRuntime::IsSupportedId(int32_t indep_id) const {
    if (indep_id < 0) return false;
    std::lock_guard<std::mutex> lock(g_caps_mutex);
    return g_capabilities.find(indep_id) != g_capabilities.end();
}

bool IndepBuildingRuntime::TryGetCapability(int32_t indep_id, IndepBuildingCapability& out_cap) const {
    if (indep_id < 0) return false;
    std::lock_guard<std::mutex> lock(g_caps_mutex);
    auto it = g_capabilities.find(indep_id);
    if (it == g_capabilities.end()) return false;
    out_cap = it->second;
    return true;
}

std::vector<int32_t> IndepBuildingRuntime::GetSupportedIds() const {
    std::lock_guard<std::mutex> lock(g_caps_mutex);
    return g_supported_ids_sorted;
}

bool IndepBuildingRuntime::ResolveBuildingVariant(int32_t indep_id,
                                                  int32_t raw_variant,
                                                  bool randomize_when_negative,
                                                  int32_t* out_variant) const {
    if (!out_variant) return false;
    IndepBuildingCapability cap{};
    if (!TryGetCapability(indep_id, cap)) {
        return false;
    }
    const std::vector<int32_t>& vars = cap.valid_variants;
    if (vars.empty()) {
        *out_variant = 0;
        return true;
    }
    for (int32_t v : vars) {
        if (v == raw_variant) {
            *out_variant = raw_variant;
            return true;
        }
    }
    if (raw_variant < 0 && randomize_when_negative) {
        *out_variant = vars[static_cast<size_t>(std::rand()) % vars.size()];
        return true;
    }
    if (raw_variant >= 0) {
        *out_variant = vars[static_cast<size_t>(raw_variant) % vars.size()];
        return true;
    }
    *out_variant = vars.front();
    return true;
}

bool IndepBuildingRuntime::ClearEntries() {
    std::vector<std::pair<void*, IndepBuildingEntry>> snapshot;
    {
        std::lock_guard<std::mutex> lock(g_entries_mutex);
        snapshot.reserve(g_entries.size());
        for (const auto& kv : g_entries) {
            snapshot.emplace_back(kv.first, kv.second);
        }
    }

    bool all_detached = true;
    for (const auto& item : snapshot) {
        void* building = item.first;
        if (item.second.dtor_skipped) {
            all_detached = false;
            g_had_detach_fault.store(true, std::memory_order_release);
            {
                std::lock_guard<std::mutex> lock(g_entries_mutex);
                auto it = g_entries.find(building);
                if (it != g_entries.end()) {
                    it->second.detach_faulted = true;
                    it->second.dtor_skipped = true;
                }
            }
            AIO_LOG_ERROR("[IndepBuilding] Retaining dtor_skipped faulted entry building=0x%p; skipping dereference and main_model 0x%p release",
                          building, item.second.main_model);
            continue;
        }

        const bool detach_ok = DetachLiveBuildingPointersSafe(building, true);
        if (!detach_ok) {
            all_detached = false;
            g_had_detach_fault.store(true, std::memory_order_release);
            {
                std::lock_guard<std::mutex> lock(g_entries_mutex);
                auto it = g_entries.find(building);
                if (it != g_entries.end()) {
                    it->second.detach_faulted = true;
                }
            }
            AIO_LOG_ERROR("[IndepBuilding] Live-building pointer detach failed for building=0x%p; retaining entry and skipping main_model 0x%p release",
                          building, item.second.main_model);
            continue;
        }

        void* model_to_release = nullptr;
        bool retained_due_to_dtor_skip = false;
        {
            std::lock_guard<std::mutex> lock(g_entries_mutex);
            auto it = g_entries.find(building);
            if (it != g_entries.end()) {
                if (it->second.dtor_skipped) {
                    it->second.detach_faulted = true;
                    retained_due_to_dtor_skip = true;
                } else {
                    model_to_release = it->second.main_model;
                    g_entries.erase(it);
                }
            }
        }
        if (retained_due_to_dtor_skip) {
            all_detached = false;
            g_had_detach_fault.store(true, std::memory_order_release);
            continue;
        }
        if (model_to_release) {
            ReleaseHostModelRigid(model_to_release);
        }
    }

    bool entries_empty = false;
    {
        std::lock_guard<std::mutex> lock(g_entries_mutex);
        entries_empty = g_entries.empty();
    }
    return all_detached && !g_had_detach_fault.load(std::memory_order_acquire) && entries_empty;
}

static uint8_t* ReadGraphicsContextSafe(uintptr_t host_base) {
    if (!host_base) return nullptr;
    __try {
        return *reinterpret_cast<uint8_t* const*>(host_base + kRvaGraphicsContextPtr);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return nullptr;
    }
}

bool IndepBuildingRuntime::ValidateIndepModelAvailable(int32_t indep_id,
                                                       uint32_t required_floors,
                                                       std::string* out_err) const {
    auto fail = [&](const std::string& msg) -> bool {
        if (out_err) *out_err = msg;
        return false;
    };
    if (!IsEnabled()) {
        return fail("Independent buildings disabled in runtime");
    }
    if (!AreHooksReady()) {
        return fail("Independent building hooks not fully installed");
    }
    IndepBuildingCapability cap{};
    if (!TryGetCapability(indep_id, cap)) {
        return fail("Unsupported independent building ID " + std::to_string(indep_id));
    }
    const uintptr_t host_base = HostBase();
    if (!host_base) {
        return fail("Host base unavailable for independent building validation");
    }

    uint8_t* gfx_ctx = ReadGraphicsContextSafe(host_base);
    if (!gfx_ctx) {
        return fail("GraphicsContext (DAT_00e54a94) is null");
    }

    char model_name[32]{};
    std::snprintf(model_name, sizeof(model_name), "building%03d", indep_id);

    {
        using FnMdrExists = uint8_t(__thiscall*)(void*, const void*, void*);
        ScopedHostStdString host_name(host_base, model_name);
        const uint8_t exists = reinterpret_cast<FnMdrExists>(host_base + kRvaMdrAssetExists)(
            gfx_ctx + 0x54, host_name.Ptr(), gfx_ctx);
        if (!exists) {
            return fail(std::string("Missing required MDR asset '") + model_name + ".mdr'");
        }
    }

    void* tmp_model = CreateAndLoadHostModelRigid(host_base, model_name);
    if (!tmp_model) {
        return fail(std::string("Failed to load MasterModelRigid for '") + model_name + "'");
    }

    bool ok = true;
    std::string err_msg;
    if (cap.has_roof_submesh && !FindSubMesh(host_base, tmp_model, "roof")) {
        ok = false;
        err_msg = std::string("Missing 'roof' submesh in '") + model_name + ".mdr'";
    } else {
        // Native CMBS truncation tolerates requested required_floors > model max_levels as
        // long as level 0 exists and retained floors 0..K-1 (with K >= 1) and their walls
        // are valid. Optional -lod-1.mdr is not required when omitted by the capability doc.
        const uint32_t probe_levels = (std::max<uint32_t>)(
            1u, (std::min<uint32_t>)(required_floors > 0u ? required_floors : 1u, cap.max_levels));
        uint32_t available_levels = 0;
        for (uint32_t i = 0; i < probe_levels; ++i) {
            char level_name[32]{};
            std::snprintf(level_name, sizeof(level_name), "level %u", i);
            if (!FindSubMesh(host_base, tmp_model, level_name)) {
                break;
            }
            available_levels++;
        }
        if (available_levels == 0) {
            ok = false;
            err_msg = std::string("Missing 'level 0' submesh in '") + model_name + ".mdr'";
        } else {
            static constexpr const char* kDirNames[4] = {"left", "front", "right", "rear"};
            uint32_t available_walls = 0;
            std::string first_missing_wall;
            for (uint32_t i = 0; i < available_levels; ++i) {
                bool all_dirs = true;
                for (const char* dir : kDirNames) {
                    char wall_name[64]{};
                    std::snprintf(wall_name, sizeof(wall_name), "wall-%s-level %u", dir, i);
                    if (!FindSubMesh(host_base, tmp_model, wall_name)) {
                        if (first_missing_wall.empty()) {
                            first_missing_wall = wall_name;
                        }
                        all_dirs = false;
                        break;
                    }
                }
                if (!all_dirs) {
                    break;
                }
                available_walls++;
            }
            const uint32_t min_required_walls =
                (available_levels > 1u && cap.max_wall_levels < cap.max_levels)
                    ? (available_levels - 1u)
                    : available_levels;
            if (cap.max_wall_levels > 0 && available_walls < min_required_walls) {
                ok = false;
                err_msg = std::string("Missing '") + first_missing_wall +
                          "' / insufficient wall submeshes (found " +
                          std::to_string(available_walls) + ", need " +
                          std::to_string(min_required_walls) + ") in '" + model_name + ".mdr'";
            }
        }
    }
    ReleaseHostModelRigid(tmp_model);
    if (!ok) {
        return fail(err_msg);
    }
    return true;
}

void IndepBuildingRuntime::RegisterBuildingId(void* building, int32_t indep_id) {
    if (!building) return;
    void* old_model = nullptr;
    {
        std::lock_guard<std::mutex> lock(g_entries_mutex);
        auto it = g_entries.find(building);
        if (it != g_entries.end()) {
            if (it->second.indep_id != indep_id && it->second.main_model) {
                old_model = it->second.main_model;
                it->second.main_model = nullptr;
            }
            it->second.indep_id = indep_id;
            it->second.detach_faulted = false;
            it->second.dtor_skipped = false;
        } else {
            g_entries.emplace(building, IndepBuildingEntry{indep_id, nullptr, false, false});
        }
    }
    if (old_model) {
        ReleaseHostModelRigid(old_model);
    }
}

void IndepBuildingRuntime::MarkEntryFaulted(void* building, bool dtor_skipped) {
    g_had_detach_fault.store(true, std::memory_order_release);
    if (!building) return;
    std::lock_guard<std::mutex> lock(g_entries_mutex);
    auto& entry = g_entries[building];
    entry.detach_faulted = true;
    if (dtor_skipped) {
        entry.dtor_skipped = true;
    }
}

bool IndepBuildingRuntime::TryGetEntry(void* building, IndepBuildingEntry& out_entry) const {
    if (!building) return false;
    std::lock_guard<std::mutex> lock(g_entries_mutex);
    auto it = g_entries.find(building);
    if (it == g_entries.end()) return false;
    out_entry = it->second;
    return true;
}

int32_t IndepBuildingRuntime::GetBuildingId(void* building) const {
    if (!building) return -1;
    std::lock_guard<std::mutex> lock(g_entries_mutex);
    auto it = g_entries.find(building);
    return (it != g_entries.end()) ? it->second.indep_id : -1;
}

void IndepBuildingRuntime::EraseBuilding(void* building) {
    if (!building) return;
    std::lock_guard<std::mutex> lock(g_entries_mutex);
    g_entries.erase(building);
}

bool IndepBuildingRuntime::EnsureMainModelLoaded(void* building, int32_t indep_id) {
    if (!building || !IsEnabled() || !IsSupportedIndepId(indep_id)) return false;
    const uintptr_t host_base = HostBase();
    if (!host_base) return false;
    if (!ReadGraphicsContextSafe(host_base)) {
        AIO_LOG_ERROR("[IndepBuilding] GraphicsContext (DAT_00e54a94) is null; cannot load model for building 0x%p",
                      building);
        return false;
    }

    {
        std::lock_guard<std::mutex> lock(g_entries_mutex);
        auto it = g_entries.find(building);
        if (it != g_entries.end() && it->second.indep_id == indep_id && it->second.main_model) {
            return true;
        }
    }

    char model_name[32]{};
    std::snprintf(model_name, sizeof(model_name), "building%03d", indep_id);
    void* loaded = CreateAndLoadHostModelRigid(host_base, model_name);
    if (!loaded) {
        AIO_LOG_ERROR("[IndepBuilding] Failed to load model '%s' for building 0x%p",
                      model_name, building);
        return false;
    }

    InitializeModelSubtreeSlot0Textures(host_base, building, loaded);

    void* stale_model = nullptr;
    {
        std::lock_guard<std::mutex> lock(g_entries_mutex);
        auto& entry = g_entries[building];
        if (entry.main_model && entry.main_model != loaded) {
            stale_model = entry.main_model;
        }
        entry.indep_id = indep_id;
        entry.main_model = loaded;
    }
    if (stale_model) {
        ReleaseHostModelRigid(stale_model);
    }
    return true;
}

void IndepBuildingRuntime::CleanupModularRoofsBeforeIndepAssign(void* building) {
    if (!building) return;
    auto* b = static_cast<uint8_t*>(building);
    void* roof = *reinterpret_cast<void**>(b + 0x41C);
    void* dmg_roof = *reinterpret_cast<void**>(b + 0x424);
    *reinterpret_cast<void**>(b + 0x41C) = nullptr;
    *reinterpret_cast<void**>(b + 0x420) = nullptr;
    *reinterpret_cast<void**>(b + 0x424) = nullptr;
    *reinterpret_cast<void**>(b + 0x428) = nullptr;
    if (roof) ReleaseHostModelRigid(roof);
    if (dmg_roof && dmg_roof != roof) ReleaseHostModelRigid(dmg_roof);
}

bool IndepBuildingRuntime::SetupRoofAndLevels(void* building) {
    const uintptr_t host_base = HostBase();
    if (!building || !host_base) return false;
    IndepBuildingEntry entry{};
    if (!TryGetEntry(building, entry) || !entry.main_model || !IsSupportedIndepId(entry.indep_id)) {
        return false;
    }

    IndepBuildingCapability cap{};
    TryGetCapability(entry.indep_id, cap);

    auto* b = static_cast<uint8_t*>(building);
    void* const main_model = entry.main_model;

    // 1. Validate & resolve 'roof' submesh + contiguous 'level 0..K-1' submeshes.
    // Mirrors CMBS FUN_00533210: when the building's floor vector exceeds the
    // available contiguous model levels K (K >= 1), safely detach and truncate
    // the tail floors via host FUN_005407c0 and adjust +0x150 / +0x154 rather than
    // failing the map load or faking missing levels.
    void* roof = FindSubMesh(host_base, main_model, "roof");
    if (!roof) {
        AIO_LOG_ERROR("[IndepBuilding] Missing 'roof' submesh on indep_id=%d building=0x%p",
                      entry.indep_id, building);
        ReleaseBeforeBuildingDtor(building, false);
        return false;
    }
    void* dmg_roof = FindSubMesh(host_base, roof, "damaged-roof");
    void* roof_int = FindSubMesh(host_base, roof, "roof-interior");
    void* dmg_roof_int = dmg_roof ? FindSubMesh(host_base, dmg_roof, "roof-interior") : nullptr;

    uintptr_t floors_begin = *reinterpret_cast<const uintptr_t*>(b + 0x174);
    uintptr_t floors_end = *reinterpret_cast<const uintptr_t*>(b + 0x178);
    std::vector<void*> level_subs;
    if (floors_begin && floors_end > floors_begin) {
        const size_t floor_count = (floors_end - floors_begin) / kFloorHostStructStride;
        level_subs.reserve(floor_count);
        for (size_t i = 0; i < floor_count; ++i) {
            char level_name[32]{};
            std::snprintf(level_name, sizeof(level_name), "level %zu", i);
            void* level_sub = FindSubMesh(host_base, main_model, level_name);
            if (!level_sub) {
                break;
            }
            level_subs.push_back(level_sub);
        }
        if (level_subs.empty()) {
            AIO_LOG_ERROR("[IndepBuilding] Missing 'level 0' submesh on indep_id=%d building=0x%p",
                          entry.indep_id, building);
            ReleaseBeforeBuildingDtor(building, false);
            return false;
        }
        if (level_subs.size() < floor_count) {
            const size_t keep_count = level_subs.size();
            const size_t deleted = floor_count - keep_count;
            int32_t& floors_150 = *reinterpret_cast<int32_t*>(b + 0x150);
            int32_t& floors_154 = *reinterpret_cast<int32_t*>(b + 0x154);
            const int32_t raw_150 = floors_150 - static_cast<int32_t>(deleted);
            const int32_t raw_154 = floors_154 - static_cast<int32_t>(deleted);
            int32_t next_150 = (raw_150 >= 1) ? raw_150 : 1;
            if (cap.max_wall_levels > 0 &&
                static_cast<uint32_t>(next_150) > cap.max_wall_levels) {
                next_150 = static_cast<int32_t>(cap.max_wall_levels);
            }
            const int32_t next_154 = (raw_154 >= 1) ? raw_154 : 1;
            const size_t target_vec_count =
                std::min<size_t>(static_cast<size_t>(next_154), keep_count);
            if (!ClearFloorAndBorrowedWallPointersRangeSafe(floors_begin, target_vec_count, floor_count)) {
                AIO_LOG_ERROR("[IndepBuilding] Tail floor detach faulted before shrink indep_id=%d building=0x%p",
                              entry.indep_id, building);
                ReleaseBeforeBuildingDtor(building, false);
                return false;
            }
            using FnResizeFloors = int(__thiscall*)(void*, uint32_t);
            reinterpret_cast<FnResizeFloors>(host_base + kRvaFloorVecResize)(
                b + 0x174, static_cast<uint32_t>(target_vec_count));
            floors_begin = *reinterpret_cast<const uintptr_t*>(b + 0x174);
            floors_end = *reinterpret_cast<const uintptr_t*>(b + 0x178);
            const size_t shrunk_count =
                (floors_begin && floors_end >= floors_begin)
                    ? ((floors_end - floors_begin) / kFloorHostStructStride)
                    : 0u;
            if (shrunk_count != target_vec_count) {
                AIO_LOG_ERROR("[IndepBuilding] Tail floor shrink mismatch (%zu != %zu) indep_id=%d building=0x%p",
                              shrunk_count, target_vec_count, entry.indep_id, building);
                ReleaseBeforeBuildingDtor(building, false);
                return false;
            }
            floors_150 = next_150;
            floors_154 = next_154;
            level_subs.resize(target_vec_count);
            AIO_LOG_INFO("[IndepBuilding] Truncated tail floors vec=%zu->%zu (+0x150=%d, +0x154=%d) indep_id=%d building=0x%p",
                         floor_count, target_vec_count, floors_150, floors_154, entry.indep_id, building);
        } else if (cap.max_wall_levels > 0) {
            int32_t& floors_150 = *reinterpret_cast<int32_t*>(b + 0x150);
            if (static_cast<uint32_t>(floors_150) > cap.max_wall_levels) {
                floors_150 = static_cast<int32_t>(cap.max_wall_levels);
            }
        }
    }

    *reinterpret_cast<void**>(b + 0x41C) = roof;
    *reinterpret_cast<void**>(b + 0x420) = roof_int;
    *reinterpret_cast<void**>(b + 0x424) = dmg_roof;
    *reinterpret_cast<void**>(b + 0x428) = dmg_roof_int;

    const std::string stem = BuildVariantStem(building, roof);
    if (!stem.empty()) {
        LoadModelMaterialTexture(
            host_base, roof, 1u, stem + "@building-damage-roof-alpha", 1u, 0u, 0u);
    }

    for (size_t i = 0; i < level_subs.size(); ++i) {
        auto* floor_ptr =
            reinterpret_cast<uint8_t*>(floors_begin + i * kFloorHostStructStride);
        *reinterpret_cast<void**>(floor_ptr + 0x204) = level_subs[i];
    }
    return true;
}

bool IndepBuildingRuntime::SetupWall(void* building, void* wall, int32_t floor_idx) {
    const uintptr_t host_base = HostBase();
    if (!building || !wall || !host_base) return false;
    IndepBuildingEntry entry{};
    if (!TryGetEntry(building, entry) || !entry.main_model || !IsSupportedIndepId(entry.indep_id)) {
        return false;
    }

    auto* b = static_cast<uint8_t*>(building);
    auto* w = static_cast<uint8_t*>(wall);

    // If modular wall mesh was previously owned, free it before setting borrowed flag.
    if (w[0x01] == 0) {
        void* prev_wall = *reinterpret_cast<void**>(w + 0x38);
        if (prev_wall) {
            *reinterpret_cast<void**>(w + 0x38) = nullptr;
            ReleaseHostModelRigid(prev_wall);
        }
    }

    static constexpr const char* kDirNames[4] = {"left", "front", "right", "rear"};
    const int32_t facing = *reinterpret_cast<const int32_t*>(b + 0x14C);
    const int32_t wall_side = static_cast<int32_t>(*reinterpret_cast<const int8_t*>(w + 0x00));
    const int32_t sum = (9 - facing) / 2 + wall_side;
    const int32_t dir_idx = ((sum % 4) + 4) % 4;

    char submesh_name[64]{};
    std::snprintf(submesh_name, sizeof(submesh_name), "wall-%s-level %d",
                  kDirNames[dir_idx], floor_idx);

    void* wall_sub = FindSubMesh(host_base, entry.main_model, submesh_name);
    *reinterpret_cast<void**>(w + 0x38) = wall_sub;
    w[0x01] = 1; // Borrowed submesh owned by main_model; prevents FUN_00540340 double-free.
    if (!wall_sub) {
        *reinterpret_cast<void**>(w + 0x3C) = nullptr;
        *reinterpret_cast<void**>(w + 0x40) = nullptr;
        *reinterpret_cast<void**>(w + 0x44) = nullptr;
        *reinterpret_cast<void**>(w + 0x48) = nullptr;
        *reinterpret_cast<void**>(w + 0x4C) = nullptr;
        *reinterpret_cast<void**>(w + 0x50) = nullptr;
        *reinterpret_cast<void**>(w + 0x54) = nullptr;
        return false;
    }

    const std::string stem = BuildVariantStem(building, wall_sub);
    if (!stem.empty()) {
        LoadModelMaterialTexture(host_base, wall_sub, 1u, stem + "@building-damage-a-alpha", 1u, 2u, 2u);
        LoadModelMaterialTexture(host_base, wall_sub, 2u, stem + "@building-damage-b-alpha", 1u, 2u, 2u);
        LoadModelMaterialTexture(host_base, wall_sub, 3u, stem + "@building-damage-stub-outer", 1u, 2u, 2u);
    }

    void* dmg_wall = FindSubMesh(host_base, wall_sub, "damaged-wall");
    *reinterpret_cast<void**>(w + 0x54) = dmg_wall;
    if (dmg_wall) {
        LoadModelMaterialTexture(host_base, dmg_wall, 0u, "building-damage-a", 1u, 2u, 2u);
        LoadModelMaterialTexture(host_base, dmg_wall, 1u, "building-damage-b", 1u, 2u, 2u);
        LoadModelMaterialTexture(host_base, dmg_wall, 2u, "building-damage-stub", 1u, 2u, 2u);
    }

    *reinterpret_cast<void**>(w + 0x3C) = FindSubMesh(host_base, wall_sub, "wall-interior");
    *reinterpret_cast<void**>(w + 0x40) = FindSubMesh(host_base, wall_sub, "detail");
    *reinterpret_cast<void**>(w + 0x44) = FindSubMesh(host_base, wall_sub, "door");
    *reinterpret_cast<void**>(w + 0x48) = FindSubMesh(host_base, wall_sub, "door-interior");
    *reinterpret_cast<void**>(w + 0x4C) = FindSubMesh(host_base, wall_sub, "window");
    *reinterpret_cast<void**>(w + 0x50) = FindSubMesh(host_base, wall_sub, "window-interior");
    return true;
}

bool IndepBuildingRuntime::UpdateTransforms(void* building) {
    const uintptr_t host_base = HostBase();
    if (!building || !host_base || !IsEnabled()) return false;
    IndepBuildingEntry entry{};
    if (!TryGetEntry(building, entry) || !IsSupportedIndepId(entry.indep_id)) {
        return false;
    }

    auto* b = static_cast<uint8_t*>(building);
    const int32_t facing = *reinterpret_cast<const int32_t*>(b + 0x14C);

    // Walls (CMBS FUN_00537560): center = (corner[0] + corner[2]) * 0.5f, z_off = 0.0f.
    const float* corner0 = reinterpret_cast<const float*>(b + 0x9C);
    const float* corner2 = reinterpret_cast<const float*>(b + 0xBC);
    const float wall_center[4] = {
        0.0f,
        (corner0[0] + corner2[0]) * 0.5f,
        (corner0[1] + corner2[1]) * 0.5f,
        (corner0[2] + corner2[2]) * 0.5f,
    };

    const uintptr_t floors_begin = *reinterpret_cast<const uintptr_t*>(b + 0x174);
    const uintptr_t floors_end = *reinterpret_cast<const uintptr_t*>(b + 0x178);
    if (floors_begin && floors_end >= floors_begin) {
        const size_t floor_count = (floors_end - floors_begin) / kFloorHostStructStride;
        for (size_t i = 0; i < floor_count; ++i) {
            auto* floor_ptr =
                reinterpret_cast<uint8_t*>(floors_begin + i * kFloorHostStructStride);
            for (size_t w = 0; w < 4u; ++w) {
                auto* wall_ptr = floor_ptr + 4u + w * kWallHostStructStride;
                void* wall_sub = *reinterpret_cast<void**>(wall_ptr + 0x38);
                if (wall_sub) {
                    ApplyIndepModelTransform(host_base, wall_sub, facing, wall_center,
                                             wall_center[3], ModelTransformMode::Reset,
                                             PivotMode::SkipAtZero);
                }
                void* wall_60 = *reinterpret_cast<void**>(wall_ptr + 0x60);
                if (wall_60) {
                    ApplyIndepModelTransform(host_base, wall_60, facing, wall_center,
                                             wall_center[3], ModelTransformMode::Reset,
                                             PivotMode::SkipAtZero);
                }
                void* wall_58 = *reinterpret_cast<void**>(wall_ptr + 0x58);
                if (wall_58) {
                    ApplyIndepModelTransform(host_base, wall_58, facing, wall_center,
                                             wall_center[3], ModelTransformMode::Reset,
                                             PivotMode::SkipAtZero);
                }
                const int32_t profile_index =
                    *reinterpret_cast<const int32_t*>(wall_ptr + 0x04);
                for (size_t slot = 0; slot < 6u; ++slot) {
                    void* extra = *reinterpret_cast<void**>(wall_ptr + 0x64u + slot * 4u);
                    if (extra && wall_sub) {
                        ApplyWallAttachmentTransform(host_base, extra, wall_sub,
                                                     profile_index, slot, facing, wall_center);
                    }
                }
            }
        }
    }

    // Roof & floor level meshes (CMBS FUN_00537aa0): pos = b + 0x2C, z = *(b + 0xA4).
    const float z = *reinterpret_cast<const float*>(b + 0xA4);
    const float* vec3_pos = reinterpret_cast<const float*>(b + 0x2C);
    void* roof = *reinterpret_cast<void**>(b + 0x41C);
    if (roof) {
        ApplyIndepModelTransform(host_base, roof, facing, vec3_pos, z,
                                 ModelTransformMode::Reset, PivotMode::Always);
    }
    if (floors_begin && floors_end >= floors_begin) {
        const size_t floor_count = (floors_end - floors_begin) / kFloorHostStructStride;
        for (size_t i = 0; i < floor_count; ++i) {
            auto* floor_ptr =
                reinterpret_cast<uint8_t*>(floors_begin + i * kFloorHostStructStride);
            void* level_model = *reinterpret_cast<void**>(floor_ptr + 0x204);
            if (level_model) {
                ApplyIndepModelTransform(host_base, level_model, facing, vec3_pos, z,
                                         ModelTransformMode::Reset, PivotMode::Always);
            }
        }
    }
    return true;

}

bool IndepBuildingRuntime::ResetWallsForModularFallback(void* building) {
    return ResetWallBorrowedFlagsSafe(building);
}

bool IndepBuildingRuntime::SnapshotModularRebuildWalls(
    void* building,
    void* up_to_wall,
    std::vector<std::pair<void*, int32_t>>& out_walls) const {
    out_walls.clear();
    uintptr_t floors_begin = 0;
    size_t active_floors = 0;
    if (!ReadModularFloorSpanSafe(building, floors_begin, active_floors)) {
        return false;
    }
    if (!floors_begin || active_floors == 0) {
        return true;
    }
    out_walls.reserve(active_floors * 4u);
    for (size_t fl = 0; fl < active_floors; ++fl) {
        auto* floor_ptr =
            reinterpret_cast<uint8_t*>(floors_begin + fl * kFloorHostStructStride);
        for (size_t w = 0; w < 4u; ++w) {
            void* w_ptr = floor_ptr + 4u + w * kWallHostStructStride;
            if (w_ptr == up_to_wall) {
                return true;
            }
            out_walls.emplace_back(w_ptr, static_cast<int32_t>(fl));
        }
    }
    return true;
}

bool IndepBuildingRuntime::ReleaseBeforeBuildingDtor(void* building, bool reset_indep_flag) {
    if (!building) return false;
    IndepBuildingEntry entry{};
    if (!TryGetEntry(building, entry) && !reset_indep_flag) return true;
    const bool ok = DetachLiveBuildingPointersSafe(building, reset_indep_flag);
    if (!ok) {
        g_had_detach_fault.store(true, std::memory_order_release);
        AIO_LOG_ERROR("[IndepBuilding] Live-building pointer detach failed for building=0x%p (reset_indep_flag=%d)",
                      building, reset_indep_flag ? 1 : 0);
    }
    return ok;
}

void IndepBuildingRuntime::FinishAfterBuildingDtor(void* main_model_to_delete) {
    if (main_model_to_delete) {
        ReleaseHostModelRigid(main_model_to_delete);
    }
}

} // namespace aio
