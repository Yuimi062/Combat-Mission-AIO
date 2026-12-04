#pragma once

#ifndef AIO_FACADE_STYLE_TABLE_UNION_H
#define AIO_FACADE_STYLE_TABLE_UNION_H

#include <cstddef>
#include <cstdint>
#include <string>

namespace aio {

namespace binary_pack {
class BinaryPack;
struct DirectoryEntry;
} // namespace binary_pack

// Collects Wave 3 facade style union declarations from enabled packs,
// validates fixed host IDs (32..70, union count 71 <= 127) and payload equality
// across packs, and delegates installation/rollback to native_table_rebase.
class FacadeStyleTableUnion {
public:
    static constexpr size_t kNativeCount = 32;
    static constexpr size_t kUnionCount  = 71;
    static constexpr size_t kAppendCount = kUnionCount - kNativeCount; // 39 (host IDs 32..70)
    static constexpr size_t kRowStride   = 0x90;

    static FacadeStyleTableUnion& Instance();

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

    bool PreflightInstall(uintptr_t host_base, std::string* out_err);
    bool Uninstall(std::string* out_err);

private:
    FacadeStyleTableUnion() = default;

    bool m_append_present[kAppendCount]{};
    std::string m_crosswalk_id;
};

} // namespace aio

#endif // AIO_FACADE_STYLE_TABLE_UNION_H
