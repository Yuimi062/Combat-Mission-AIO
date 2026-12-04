#pragma once

#ifndef AIO_WAVE1_TERRAIN_UNLOCK_H
#define AIO_WAVE1_TERRAIN_UNLOCK_H

#include <stdint.h>
#include <array>
#include <cstddef>
#include <string>

namespace aio {

// Fixed-capacity POD descriptors for Wave 1 map terrain & flavor unlocking.
// Host RVAs, table row counts, strides, and write widths are hardcoded in the
// implementation; pack JSON documents only declare audited IDs and delta weights.
class Wave1TerrainUnlock {
public:
    static constexpr size_t kMaxGrounds = 5;
    static constexpr size_t kMaxFlavors = 21;
    static constexpr size_t kMaxDoodadGroups = 4;
    static constexpr size_t kDoodadPayloadBytes = 0x44; // +0x04..+0x47 (never touches +0x48 / 0x00BF3D38)

    struct GroundRequest {
        bool requested = false;
        uint32_t key = 0;
        size_t row_index = 0;
    };

    struct FlavorRequest {
        bool requested = false;
        uint8_t flavor_id = 0;
        size_t row_index = 0;
    };

    struct DoodadGroupRequest {
        bool requested = false;
        uint32_t group_id = 0;
        std::array<uint8_t, kDoodadPayloadBytes> payload{};
    };

    static Wave1TerrainUnlock& Instance();

    void Reset();
    bool RegisterPackDocument(const std::string& pack_id,
                              const std::string& json_path,
                              std::string* out_err);
    bool RegisterDecoded(const std::string& pack_id,
                         const GroundRequest* grounds,
                         size_t ground_count,
                         const FlavorRequest* flavors,
                         size_t flavor_count,
                         const DoodadGroupRequest* doodads,
                         size_t doodad_count,
                         std::string* out_err);

    bool HasRequests() const;
    bool IsInstalled() const { return m_installed; }
    bool HadResumeFailure() const { return m_resume_failed; }
    bool IsDirty() const {
        return m_installed || m_ground_prot_dirty || m_flavor_prot_dirty || m_resume_failed;
    }

    bool Install(uintptr_t host_base, std::string* out_err);
    bool Uninstall(std::string* out_err);

private:
    Wave1TerrainUnlock() = default;

    std::array<GroundRequest, kMaxGrounds> m_grounds{};
    std::array<FlavorRequest, kMaxFlavors> m_flavors{};
    std::array<DoodadGroupRequest, kMaxDoodadGroups> m_doodad_groups{};

    bool m_installed = false;
    bool m_resume_failed = false;
    bool m_ground_prot_dirty = false;
    bool m_flavor_prot_dirty = false;
    uintptr_t m_installed_host_base = 0;
    bool m_has_orig_ground_prot = false;
    uint32_t m_orig_ground_prot = 0;
    bool m_has_orig_flavor_prot = false;
    uint32_t m_orig_flavor_prot = 0;
    size_t m_applied_ground_count = 0;
    size_t m_applied_flavor_count = 0;
    size_t m_applied_doodad_count = 0;
    std::array<GroundRequest, kMaxGrounds> m_applied_grounds{};
    std::array<FlavorRequest, kMaxFlavors> m_applied_flavors{};
    std::array<DoodadGroupRequest, kMaxDoodadGroups> m_applied_doodads{};
};

} // namespace aio

#endif // AIO_WAVE1_TERRAIN_UNLOCK_H
