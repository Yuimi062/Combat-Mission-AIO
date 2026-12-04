#pragma once

#ifndef AIO_ROOF_STYLE_TABLE_UNION_H
#define AIO_ROOF_STYLE_TABLE_UNION_H

#include <cstddef>
#include <cstdint>
#include <string>

namespace aio {

namespace binary_pack {
class BinaryPack;
struct DirectoryEntry;
} // namespace binary_pack

// Extends native RoofStyle table (0x00A82D20, 8 rows x 0x5C) to either:
// - 13 rows (legacy cmbs_to_cmsf2_roof_style_v1: 10->8, 12->9, 34->10, 36->11, 14->12), or
// - 52 rows (cmbs_to_cmsf2_roof_style_v2: host 0..7 preserved, CMBS 0..43 -> 8..51).
class RoofStyleTableUnion {
public:
    static constexpr size_t kNativeCount    = 8;
    static constexpr size_t kV1UnionCount   = 13;
    static constexpr size_t kV2UnionCount   = 52;
    static constexpr size_t kUnionCount     = kV1UnionCount;
    static constexpr size_t kMaxUnionCount  = kV2UnionCount;
    static constexpr size_t kMaxAppendCount = kMaxUnionCount - kNativeCount; // 44
    static constexpr size_t kRowStride      = 0x5C;

    static RoofStyleTableUnion& Instance();

    void Reset();
    bool RegisterDecoded(const std::string& pack_id,
                         const binary_pack::BinaryPack& file,
                         const binary_pack::DirectoryEntry& section,
                         std::string* out_err);

    bool HasRequests() const;
    bool IsInstalled() const;
    bool HasRetainedTables() const;
    bool HadResumeFailure() const;
    bool NeedsCleanup() const;

    const std::string& GetActiveCrosswalkId() const { return m_crosswalk_id; }
    size_t GetActiveUnionCount() const;
    bool IsV2Active() const;

    bool PreflightInstall(uintptr_t host_base, std::string* out_err);
    bool Uninstall(std::string* out_err);

private:
    RoofStyleTableUnion() = default;

    size_t m_expected_append_count = 0;
    bool m_append_present[kMaxAppendCount]{};
    std::string m_crosswalk_id;
};

} // namespace aio

#endif // AIO_ROOF_STYLE_TABLE_UNION_H
