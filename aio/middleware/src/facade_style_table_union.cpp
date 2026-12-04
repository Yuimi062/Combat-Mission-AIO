#include "facade_style_table_union.h"
#include "binary_pack.h"
#include "native_table_rebase.h"
#include "canonical_tables.h"
#include "log.h"
#include <windows.h>
#include <cmath>
#include <cstring>

namespace aio {

FacadeStyleTableUnion& FacadeStyleTableUnion::Instance() {
    static FacadeStyleTableUnion inst;
    return inst;
}

void FacadeStyleTableUnion::Reset() {
    std::memset(m_append_present, 0, sizeof(m_append_present));
    m_crosswalk_id.clear();
}

bool FacadeStyleTableUnion::HasRequests() const {
    for (bool b : m_append_present) {
        if (b) return true;
    }
    return false;
}

bool FacadeStyleTableUnion::IsInstalled() const {
    return FacadeStyleUnionInstalled();
}

bool FacadeStyleTableUnion::HasRetainedTables() const {
    return HasRetainedFacadeStyleUnionTable();
}

bool FacadeStyleTableUnion::HadResumeFailure() const {
    return FacadeStyleUnionHadResumeFailure();
}

bool FacadeStyleTableUnion::NeedsCleanup() const {
    return FacadeStyleUnionNeedsCleanup();
}


bool FacadeStyleTableUnion::RegisterDecoded(const std::string& pack_id,
                                            const binary_pack::BinaryPack& file,
                                            const binary_pack::DirectoryEntry& section,
                                            std::string* out_err) {
    auto fail = [&](const std::string& msg) -> bool {
        if (out_err) *out_err = msg;
        return false;
    };
    if (section.section_id != static_cast<uint32_t>(TableId::kFacadeStyle) ||
        section.stride != kRowStride || section.count != kAppendCount) {
        return fail("Wave 3 facade style union requires contiguous host_id 32..70 (pack=" + pack_id + ")");
    }
    if (!m_crosswalk_id.empty() && m_crosswalk_id != "cmbs_to_cmsf2_facade_style_v1") {
        return fail("Wave 3 crosswalk_id conflict across packs");
    }
    for (uint32_t i = 0; i < kAppendCount; ++i) {
        uint8_t row[kRowStride]{};
        std::string read_err;
        if (!file.ReadRecord(section, i, row, sizeof(row), &read_err)) {
            return fail("Wave 3 facade style read failed (pack=" + pack_id + "): " + read_err);
        }
        int32_t host_id = 0;
        std::memcpy(&host_id, row, sizeof(host_id));
        if (host_id != static_cast<int32_t>(kNativeCount + i)) {
            return fail("Wave 3 host_id out of range 32..70 (pack=" + pack_id + ")");
        }
        size_t name_len = 0;
        while (name_len < 64 && row[4 + name_len] != 0) ++name_len;
        if (name_len > 63) {
            return fail("Wave 3 row name exceeds 63 bytes (pack=" + pack_id + ")");
        }
        for (size_t extra = name_len + 1; extra < 64; ++extra) {
            if (row[4 + extra] != 0) {
                return fail("Wave 3 row name is not NUL-terminated (pack=" + pack_id + ")");
            }
        }
        for (size_t s = 0; s < 6; ++s) {
            float x = 0.0f;
            float y = 0.0f;
            std::memcpy(&x, row + 0x44 + s * 12 + 4, sizeof(x));
            std::memcpy(&y, row + 0x44 + s * 12 + 8, sizeof(y));
            if (!std::isfinite(x) || !std::isfinite(y)) {
                return fail("Non-finite float in Wave 3 slot (pack=" + pack_id + ")");
            }
        }
    }
    m_crosswalk_id = "cmbs_to_cmsf2_facade_style_v1";
    for (size_t i = 0; i < kAppendCount; ++i) {
        m_append_present[i] = true;
    }
    return true;
}

bool FacadeStyleTableUnion::PreflightInstall(uintptr_t host_base, std::string* out_err) {
    auto fail = [&](const std::string& msg) -> bool {
        if (out_err) *out_err = msg;
        return false;
    };

    if (!HasRequests()) {
        return true;
    }
    for (size_t i = 0; i < kAppendCount; ++i) {
        if (!m_append_present[i]) {
            return fail("Facade style union requires contiguous host_id 32..70");
        }
    }

    MaterializeSpan span{};
    if (!CanonicalTables::Instance().SpanFor(TableId::kFacadeStyle, &span) ||
        span.bytes == nullptr || span.stride != kRowStride ||
        span.private_row0 != kNativeCount || span.private_rows != kAppendCount) {
        return fail("Facade canonical span disagrees with the decoded requests");
    }
    for (size_t i = 0; i < kAppendCount; ++i) {
        int32_t host_id = 0;
        std::memcpy(&host_id, span.bytes + (kNativeCount + i) * kRowStride, sizeof(host_id));
        if (host_id != static_cast<int32_t>(kNativeCount + i)) {
            return fail("Facade canonical span is missing materialized host_id " +
                        std::to_string(kNativeCount + i));
        }
    }
    if (!PrepareFacadeStyleTableUnion(host_base, span.bytes, kUnionCount))
        return fail("Facade native batch preflight failed");
    return true;
}

bool FacadeStyleTableUnion::Uninstall(std::string* out_err) {
    if (HadResumeFailure()) {
        OutputDebugStringA("[Wave3Facade] Uninstall skipped after thread resume failure\n");
        return false;
    }
    if (!NeedsCleanup()) return true;
    if (!UninstallFacadeStyleTableUnion()) {
        if (HadResumeFailure()) {
            OutputDebugStringA("[Wave3Facade] Uninstall aborted after thread resume failure\n");
            return false;
        }
        if (out_err) *out_err = "UninstallFacadeStyleTableUnion failed";
        return false;
    }
    return true;
}

} // namespace aio
