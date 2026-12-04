#pragma once

#ifndef AIO_WALL_DAMAGE_SIDECAR_H
#define AIO_WALL_DAMAGE_SIDECAR_H

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace aio {

struct WallDamageEntry {
    uint32_t floor_idx = 0;
    uint32_t wall_idx = 0;
};

uint64_t ComputeFnv1a64(const uint8_t* data, size_t size);
std::string FormatFnv1a64Hex(uint64_t value);

// Scenario-scoped wall pre-damage sidecar (<btt_stem>.aio_wall_damage.json),
// bound fail-closed to the loaded .btt decompressed inner stream FNV-1a 64-bit
// digest and building_count.
class WallDamageSidecar {
public:
    static WallDamageSidecar& Instance();

    void Clear();
    bool HasActiveEntries() const {
        return m_has_active.load(std::memory_order_acquire);
    }

    void SetHookReady(bool ready);
    bool IsHookReady() const {
        return m_hook_ready.load(std::memory_order_acquire);
    }

    // Looks for <btt_stem>.aio_wall_damage.json next to btt_path.
    // When require_sidecar is false: missing/empty sidecar returns true with empty
    // active entries; if a sidecar exists, verifies schema, digest, and counts.
    // When require_sidecar is true: empty btt_path, missing file, validation errors,
    // or zero entries fail closed (returns false and clears state).
    bool LoadForBttPath(const std::string& btt_path,
                        uint64_t expected_inner_fnv1a64,
                        uint32_t expected_building_count,
                        bool require_sidecar,
                        std::string* out_err);

    // Non-mutating disk sidecar check for preview/pre-load paths.
    bool ValidateSidecarFileReadOnly(const std::string& btt_path,
                                     uint64_t expected_inner_fnv1a64,
                                     uint32_t expected_building_count,
                                     bool require_sidecar,
                                     std::string* out_err) const;

    // Verified sidecar cache (populated only after a real disk LoadForBttPath).
    bool HasVerifiedCache(uint64_t expected_inner_fnv1a64,
                          uint32_t expected_building_count) const;
    bool TryActivateFromVerifiedCache(uint64_t expected_inner_fnv1a64,
                                      uint32_t expected_building_count,
                                      std::string* out_err);
    void ClearVerifiedCache();

    // Copies matching (floor_idx, wall_idx) pairs for building_idx.
    void CopyEntriesForBuilding(int32_t building_idx,
                                std::vector<WallDamageEntry>& out_entries) const;

    uint64_t ActiveInnerFnv1a64() const;
    uint32_t ActiveBuildingCount() const;
    size_t TotalEntryCount() const;

private:
    WallDamageSidecar() = default;

    struct VerifiedCacheEntry {
        uint64_t inner_fnv1a64 = 0;
        uint32_t building_count = 0;
        size_t total_entries = 0;
        std::unordered_map<uint32_t, std::vector<WallDamageEntry>> by_building;
    };

    mutable std::mutex m_mutex;
    std::atomic<bool> m_hook_ready{false};
    std::atomic<bool> m_has_active{false};
    uint64_t m_inner_fnv1a64 = 0;
    uint32_t m_building_count = 0;
    size_t m_total_entries = 0;
    std::unordered_map<uint32_t, std::vector<WallDamageEntry>> m_by_building;
    std::vector<VerifiedCacheEntry> m_verified_cache;
};

} // namespace aio

#endif // AIO_WALL_DAMAGE_SIDECAR_H
