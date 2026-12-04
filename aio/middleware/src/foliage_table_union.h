#pragma once

#ifndef AIO_FOLIAGE_TABLE_UNION_H
#define AIO_FOLIAGE_TABLE_UNION_H

#include <cstddef>
#include <cstdint>
#include <string>

namespace aio {

namespace binary_pack {
class BinaryPack;
struct DirectoryEntry;
} // namespace binary_pack

// Collects Wave 2 foliage species & placement union declarations from enabled packs,
// validates fixed host IDs (species 9..10, foliage codes 37..44) and delegates
// canonical storage to CanonicalTables and installation/rollback to native_table_rebase.
class FoliageTableUnion {
public:
    static constexpr size_t kNativeSpeciesCount   = 9;
    static constexpr size_t kSpeciesStride        = 0x94;
    static constexpr size_t kWave2SpeciesMaxId    = 10; // fixed host IDs 9 (tree7), 10 (tree8)

    static constexpr size_t kNativePlacementCount = 37;
    static constexpr size_t kPlacementStride      = 0x14;
    static constexpr size_t kWave2PlacementMinId  = 37; // fixed host codes 37..44
    static constexpr size_t kWave2PlacementMaxId  = 44;

    static FoliageTableUnion& Instance();

    void Reset();
    bool RegisterDecoded(const std::string& pack_id,
                         const binary_pack::BinaryPack& file,
                         const binary_pack::DirectoryEntry& species_section,
                         const binary_pack::DirectoryEntry& placement_section,
                         std::string* out_err);

    bool HasRequests() const;
    bool IsInstalled() const;
    bool HasRetainedTables() const;
    bool HadResumeFailure() const;
    bool NeedsCleanup() const;

    bool PreflightInstall(uintptr_t host_base, std::string* out_err);
    bool Uninstall(std::string* out_err);

private:
    FoliageTableUnion() = default;

    bool m_species_present[2]{};   // index 0 -> host_species_id 9, index 1 -> 10
    bool m_placement_present[8]{}; // index 0..7 -> foliage_code 37..44
};

} // namespace aio

#endif // AIO_FOLIAGE_TABLE_UNION_H
