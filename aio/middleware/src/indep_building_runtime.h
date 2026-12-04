#pragma once

#ifndef AIO_INDEP_BUILDING_RUNTIME_H
#define AIO_INDEP_BUILDING_RUNTIME_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace aio {

inline constexpr size_t kBuildingHostStructBytes = 0x438;
inline constexpr size_t kFloorHostStructStride = 0x208;

struct IndepBuildingCapability {
    int32_t id = -1;
    bool has_lod1 = false;
    bool has_roof_submesh = true;
    uint32_t max_levels = 0;
    uint32_t max_wall_levels = 0;
    std::vector<int32_t> valid_variants;
};

struct IndepBuildingEntry {
    int32_t indep_id = -1;
    void* main_model = nullptr;
    bool detach_faulted = false;
    bool dtor_skipped = false;
};

// External side-table and runtime helper for Wave 3 independent buildings.
// Supported IDs and per-ID bounds (levels, walls, variants, LOD presence) are
// registered per Pack rather than hardcoded globally. Keeps CMSF2's native
// 0x438 Building layout untouched (never overwriting +0x42C or +0x430 decals).
class IndepBuildingRuntime {
public:
    static IndepBuildingRuntime& Instance();

    bool Reset();
    void SetEnabled(bool enabled);
    bool IsEnabled() const;
    void SetHooksReady(bool ready);
    bool AreHooksReady() const;
    bool HadDetachFault() const;

    bool RegisterPackCapabilities(const std::string& pack_id,
                                  const std::vector<IndepBuildingCapability>& caps,
                                  std::string* out_err = nullptr);
    bool RegisterLegacyDefaultCapabilities(const std::string& pack_id,
                                           std::string* out_err = nullptr);
    bool IsSupportedId(int32_t indep_id) const;
    bool TryGetCapability(int32_t indep_id, IndepBuildingCapability& out_cap) const;
    std::vector<int32_t> GetSupportedIds() const;
    bool ResolveBuildingVariant(int32_t indep_id,
                                int32_t raw_variant,
                                bool randomize_when_negative,
                                int32_t* out_variant) const;

    bool ClearEntries();
    void RegisterBuildingId(void* building, int32_t indep_id);
    void MarkEntryFaulted(void* building, bool dtor_skipped);
    bool TryGetEntry(void* building, IndepBuildingEntry& out_entry) const;
    int32_t GetBuildingId(void* building) const;
    void EraseBuilding(void* building);

    // Pre-load validator: checks building<NNN>.mdr via FUN_0068e9d0 and
    // inspects temporary ModelRigid for "roof" and effective truncated
    // "level 0..K-1" / directional "wall-{left,front,right,rear}-level w".
    // Optional -lod-1.mdr is never required for models shipped without LODs.
    bool ValidateIndepModelAvailable(int32_t indep_id,
                                     uint32_t required_floors,
                                     std::string* out_err) const;

    // Runtime hook workers invoked from HK-INDEP-* in hooks.cpp
    bool EnsureMainModelLoaded(void* building, int32_t indep_id);
    void CleanupModularRoofsBeforeIndepAssign(void* building);
    bool SetupRoofAndLevels(void* building);
    bool SetupWall(void* building, void* wall, int32_t floor_idx);
    bool ResetWallsForModularFallback(void* building);
    bool SnapshotModularRebuildWalls(
        void* building,
        void* up_to_wall,
        std::vector<std::pair<void*, int32_t>>& out_walls) const;
    bool UpdateTransforms(void* building);
    bool ReleaseBeforeBuildingDtor(void* building, bool reset_indep_flag = false);
    void FinishAfterBuildingDtor(void* main_model_to_delete);

    void SetHostBase(uintptr_t host_base);
    uintptr_t HostBase() const;

private:
    IndepBuildingRuntime() = default;
};

inline bool IsSupportedIndepId(int32_t indep_id) {
    return IndepBuildingRuntime::Instance().IsSupportedId(indep_id);
}

} // namespace aio

#endif // AIO_INDEP_BUILDING_RUNTIME_H
