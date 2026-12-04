#include "foliage_table_union.h"
#include "binary_pack.h"
#include "native_table_rebase.h"
#include "canonical_tables.h"
#include "log.h"
#include <windows.h>
#include <cmath>
#include <cstring>

namespace aio {

FoliageTableUnion& FoliageTableUnion::Instance() {
    static FoliageTableUnion inst;
    return inst;
}

void FoliageTableUnion::Reset() {
    std::memset(m_species_present, 0, sizeof(m_species_present));
    std::memset(m_placement_present, 0, sizeof(m_placement_present));
}

bool FoliageTableUnion::HasRequests() const {
    for (bool b : m_species_present) if (b) return true;
    for (bool b : m_placement_present) if (b) return true;
    return false;
}

bool FoliageTableUnion::IsInstalled() const {
    return GetUnionTreeSpeciesTable() != nullptr || GetUnionFoliagePlacementTable() != nullptr;
}

bool FoliageTableUnion::HasRetainedTables() const {
    return HasRetainedFoliageUnionTables();
}

bool FoliageTableUnion::HadResumeFailure() const {
    return FoliageUnionHadResumeFailure();
}

bool FoliageTableUnion::NeedsCleanup() const {
    return FoliageUnionNeedsCleanup();
}


bool FoliageTableUnion::RegisterDecoded(const std::string& pack_id,
                                        const binary_pack::BinaryPack& file,
                                        const binary_pack::DirectoryEntry& species_section,
                                        const binary_pack::DirectoryEntry& placement_section,
                                        std::string* out_err) {
    auto fail = [&](const std::string& msg) -> bool {
        if (out_err) *out_err = msg;
        return false;
    };
    if (species_section.section_id != static_cast<uint32_t>(TableId::kFoliageSpecies) ||
        species_section.stride != kSpeciesStride || species_section.count != 2 ||
        placement_section.section_id != static_cast<uint32_t>(TableId::kFoliagePlacement) ||
        placement_section.stride != kPlacementStride || placement_section.count != 8) {
        return fail("Wave 2 foliage union requires host_species_id 9..10 and foliage_code 37..44 (pack=" +
                    pack_id + ")");
    }

    bool seen_species[2] = {};
    for (uint32_t i = 0; i < species_section.count; ++i) {
        uint8_t row[kSpeciesStride]{};
        std::string read_err;
        if (!file.ReadRecord(species_section, i, row, sizeof(row), &read_err)) {
            return fail("Wave 2 species read failed (pack=" + pack_id + "): " + read_err);
        }
        uint32_t sid = 0;
        std::memcpy(&sid, row, sizeof(sid));
        if (sid != 9 && sid != 10) {
            return fail("Wave 2 host_species_id outside fixed whitelist {9, 10} (pack=" + pack_id + ")");
        }
        const size_t slot = static_cast<size_t>(sid - 9);
        if (seen_species[slot]) {
            return fail("Wave 2 host_species_id is duplicated (pack=" + pack_id + ")");
        }
        size_t stem = 0;
        while (stem < 20 && row[4 + stem] != 0) ++stem;
        if (stem == 0 || stem >= 20) {
            return fail("Wave 2 model_stem length out of bounds (expected 1..19 bytes) (pack=" + pack_id + ")");
        }
        for (size_t j = stem + 1; j < 20; ++j) {
            if (row[4 + j] != 0) {
                return fail("Wave 2 model_stem is not NUL-terminated (pack=" + pack_id + ")");
            }
        }
        for (size_t f = 0; f < 6; ++f) {
            float value = 0.0f;
            std::memcpy(&value, row + 0x18 + f * 4, sizeof(value));
            if (!std::isfinite(value) || value < 0.0f || value > 100000.0f) {
                return fail("Out-of-range physics_float (pack=" + pack_id + ")");
            }
        }
        for (size_t f = 0; f < 3; ++f) {
            float value = 0.0f;
            std::memcpy(&value, row + 0x30 + f * 4, sizeof(value));
            if (!std::isfinite(value) || value < 0.0f || value > 100000.0f) {
                return fail("Out-of-range legacy_leaf_float (pack=" + pack_id + ")");
            }
        }
        uint32_t flag3c = 0;
        uint32_t cls40 = 0;
        std::memcpy(&flag3c, row + 0x3C, sizeof(flag3c));
        std::memcpy(&cls40, row + 0x40, sizeof(cls40));
        if ((flag3c != 0 && flag3c != 1) || cls40 > 2) {
            return fail("Out-of-range flag_plus3c or class_plus40 (pack=" + pack_id + ")");
        }
        for (size_t t = 0; t < 4; ++t) {
            const uint8_t* tex = row + 0x44 + t * 20;
            size_t n = 0;
            while (n < 20 && tex[n] != 0) ++n;
            if (n >= 20) {
                return fail("legacy_texture_override exceeds 19 chars (pack=" + pack_id + ")");
            }
            for (size_t j = n + 1; j < 20; ++j) {
                if (tex[j] != 0) {
                    return fail("legacy_texture_override is not NUL-terminated (pack=" + pack_id + ")");
                }
            }
        }
        seen_species[slot] = true;
    }
    if (!seen_species[0] || !seen_species[1]) {
        return fail("Wave 2 foliage union requires both host_species_id 9 and 10 (pack=" + pack_id + ")");
    }

    bool seen_placement[8] = {};
    for (uint32_t i = 0; i < placement_section.count; ++i) {
        uint8_t row[kPlacementStride]{};
        std::string read_err;
        if (!file.ReadRecord(placement_section, i, row, sizeof(row), &read_err)) {
            return fail("Wave 2 placement read failed (pack=" + pack_id + "): " + read_err);
        }
        uint32_t vals[5] = {};
        std::memcpy(vals, row, sizeof(vals));
        const uint32_t code = vals[0];
        const uint32_t density = vals[1];
        const uint32_t sid = vals[2];
        const uint32_t canopy = vals[3];
        const uint32_t center = vals[4];
        if (code < kWave2PlacementMinId || code > kWave2PlacementMaxId ||
            (sid != 9 && sid != 10) || density < 1 || density > 3 ||
            canopy != 13 || (center != 0 && center != 1)) {
            return fail("Wave 2 placement field out of fixed whitelist (pack=" + pack_id + ")");
        }
        if (!seen_species[sid - 9]) {
            return fail("Wave 2 placement references undeclared host_species_id=" + std::to_string(sid));
        }
        const size_t pslot = static_cast<size_t>(code - kWave2PlacementMinId);
        if (seen_placement[pslot]) {
            return fail("Wave 2 placement foliage_code is duplicated (pack=" + pack_id + ")");
        }
        seen_placement[pslot] = true;
    }
    for (bool present : seen_placement) {
        if (!present) {
            return fail("Wave 2 foliage union requires contiguous foliage_code 37..44");
        }
    }

    m_species_present[0] = true;
    m_species_present[1] = true;
    for (size_t i = 0; i < 8; ++i) {
        m_placement_present[i] = true;
    }
    return true;
}

bool FoliageTableUnion::PreflightInstall(uintptr_t host_base, std::string* out_err) {
    auto fail = [&](const std::string& msg) -> bool {
        if (out_err) *out_err = msg;
        return false;
    };

    if (!HasRequests()) {
        return true;
    }
    if (!m_species_present[0] || !m_species_present[1]) {
        return fail("Wave 2 foliage union requires both host_species_id 9 and 10");
    }
    for (bool present : m_placement_present) {
        if (!present) {
            return fail("Wave 2 foliage union requires contiguous foliage_code 37..44");
        }
    }

    constexpr size_t kTotalSpecies = kNativeSpeciesCount + 2;
    constexpr size_t kTotalPlacements = kNativePlacementCount + 8;

    MaterializeSpan species{}, placements{};
    if (!CanonicalTables::Instance().SpanFor(TableId::kFoliageSpecies, &species) ||
        !CanonicalTables::Instance().SpanFor(TableId::kFoliagePlacement, &placements) ||
        species.bytes == nullptr || placements.bytes == nullptr ||
        species.stride != kSpeciesStride || placements.stride != kPlacementStride ||
        species.private_row0 != kNativeSpeciesCount || species.private_rows != 2 ||
        placements.private_row0 != kNativePlacementCount || placements.private_rows != 8) {
        return fail("Foliage canonical span disagrees with the decoded requests");
    }
    for (size_t i = 0; i < 2; ++i) {
        uint32_t sid = 0;
        std::memcpy(&sid, species.bytes + (kNativeSpeciesCount + i) * kSpeciesStride, sizeof(sid));
        if (sid != static_cast<uint32_t>(kNativeSpeciesCount + i)) {
            return fail("Foliage species canonical span is missing materialized host_species_id " +
                        std::to_string(kNativeSpeciesCount + i));
        }
    }
    for (size_t i = 0; i < 8; ++i) {
        uint32_t code = 0;
        std::memcpy(&code, placements.bytes + (kNativePlacementCount + i) * kPlacementStride,
                    sizeof(code));
        if (code != static_cast<uint32_t>(kNativePlacementCount + i)) {
            return fail("Foliage placement canonical span is missing materialized foliage_code " +
                        std::to_string(kNativePlacementCount + i));
        }
    }
    if (!PrepareFoliageTableUnion(host_base, species.bytes, kTotalSpecies,
                                  placements.bytes, kTotalPlacements))
        return fail("Foliage native batch preflight failed");
    return true;
}

bool FoliageTableUnion::Uninstall(std::string* out_err) {
    if (HadResumeFailure()) {
        OutputDebugStringA("[Wave2Foliage] Uninstall skipped after thread resume failure\n");
        return false;
    }
    if (!NeedsCleanup()) return true;
    if (!UninstallFoliageTableUnion()) {
        if (HadResumeFailure()) {
            OutputDebugStringA("[Wave2Foliage] Uninstall aborted after thread resume failure\n");
            return false;
        }
        if (out_err) *out_err = "UninstallFoliageTableUnion failed";
        return false;
    }
    return true;
}

} // namespace aio
