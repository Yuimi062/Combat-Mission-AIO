#include "roof_style_table_union.h"
#include "binary_pack.h"
#include "native_table_rebase.h"
#include "canonical_tables.h"
#include "log.h"
#include <windows.h>
#include <cmath>
#include <cstring>

namespace aio {

RoofStyleTableUnion& RoofStyleTableUnion::Instance() {
    static RoofStyleTableUnion inst;
    return inst;
}

void RoofStyleTableUnion::Reset() {
    m_expected_append_count = 0;
    std::memset(m_append_present, 0, sizeof(m_append_present));
    m_crosswalk_id.clear();
}

bool RoofStyleTableUnion::RegisterDecoded(const std::string& pack_id,
                                          const binary_pack::BinaryPack& file,
                                          const binary_pack::DirectoryEntry& section,
                                          std::string* out_err) {
    auto fail = [&](const std::string& msg) -> bool {
        if (out_err) *out_err = msg;
        return false;
    };
    const uint32_t count = section.count;
    if (section.section_id != static_cast<uint32_t>(TableId::kRoofStyle) ||
        section.stride != kRowStride ||
        (count != (kV1UnionCount - kNativeCount) &&
         count != (kV2UnionCount - kNativeCount))) {
        return fail("Roof style append count mismatch (pack=" + pack_id + ")");
    }
    const char* crosswalk = count == (kV1UnionCount - kNativeCount)
        ? "cmbs_to_cmsf2_roof_style_v1"
        : "cmbs_to_cmsf2_roof_style_v2";
    if (!m_crosswalk_id.empty() && m_crosswalk_id != crosswalk) {
        return fail("Roof style crosswalk_id conflict across packs: existing='" +
                    m_crosswalk_id + "' new='" + crosswalk + "' (pack=" + pack_id + ")");
    }
    if (m_expected_append_count != 0 && m_expected_append_count != count) {
        return fail("Roof style union row count conflict across packs (pack=" + pack_id + ")");
    }

    for (uint32_t i = 0; i < count; ++i) {
        uint8_t row[kRowStride]{};
        std::string read_err;
        if (!file.ReadRecord(section, i, row, sizeof(row), &read_err)) {
            return fail("Roof style record read failed (pack=" + pack_id + "): " + read_err);
        }
        uint32_t host = 0;
        std::memcpy(&host, row, sizeof(host));
        if (host != static_cast<uint32_t>(kNativeCount + i)) {
            return fail("Non-contiguous roof style host_row_id (pack=" + pack_id + ")");
        }
        float height = 0.0f;
        std::memcpy(&height, row + 0x10, sizeof(height));
        if (!std::isfinite(height)) {
            return fail("Non-finite roof style height (pack=" + pack_id + ")");
        }
        bool ended = false;
        for (size_t fp = 0; fp < 13; ++fp) {
            uint32_t value = 0;
            std::memcpy(&value, row + 0x14 + fp * 4, sizeof(value));
            if (value == 0) {
                ended = true;
                continue;
            }
            if (ended) {
                return fail("Roof style footprint list has a hole (pack=" + pack_id + ")");
            }
        }
    }

    m_crosswalk_id = crosswalk;
    m_expected_append_count = count;
    for (uint32_t i = 0; i < count; ++i) {
        m_append_present[i] = true;
    }
    return true;
}

size_t RoofStyleTableUnion::GetActiveUnionCount() const {
    if (m_expected_append_count == 0) return kNativeCount;
    return kNativeCount + m_expected_append_count;
}

bool RoofStyleTableUnion::IsV2Active() const {
    return m_crosswalk_id == "cmbs_to_cmsf2_roof_style_v2" &&
           m_expected_append_count == (kV2UnionCount - kNativeCount);
}

bool RoofStyleTableUnion::HasRequests() const {
    for (bool b : m_append_present) {
        if (b) return true;
    }
    return false;
}

bool RoofStyleTableUnion::IsInstalled() const {
    return RoofStyleUnionInstalled();
}

bool RoofStyleTableUnion::HasRetainedTables() const {
    return HasRetainedRoofStyleUnionTable();
}

bool RoofStyleTableUnion::HadResumeFailure() const {
    return RoofStyleUnionHadResumeFailure();
}

bool RoofStyleTableUnion::NeedsCleanup() const {
    return RoofStyleUnionNeedsCleanup();
}

bool RoofStyleTableUnion::PreflightInstall(uintptr_t host_base, std::string* out_err) {
    auto fail = [&](const std::string& msg) -> bool {
        if (out_err) *out_err = msg;
        return false;
    };

    if (!HasRequests() || m_expected_append_count == 0) {
        return true;
    }
    for (size_t i = 0; i < m_expected_append_count; ++i) {
        if (!m_append_present[i]) {
            return fail("Roof style union requires contiguous host_id 8.." +
                        std::to_string(kNativeCount + m_expected_append_count - 1));
        }
    }

    const size_t union_count = kNativeCount + m_expected_append_count;
    MaterializeSpan span{};
    if (!CanonicalTables::Instance().SpanFor(TableId::kRoofStyle, &span) ||
        span.bytes == nullptr || span.stride != kRowStride ||
        span.private_row0 != kNativeCount ||
        span.private_rows != m_expected_append_count) {
        return fail("Roof canonical span disagrees with the decoded requests");
    }
    for (size_t i = 0; i < m_expected_append_count; ++i) {
        uint32_t host_id = 0;
        std::memcpy(&host_id, span.bytes + (kNativeCount + i) * kRowStride, sizeof(host_id));
        if (host_id != static_cast<uint32_t>(kNativeCount + i)) {
            return fail("Roof canonical span is missing materialized host_id " +
                        std::to_string(kNativeCount + i));
        }
    }
    if (!PrepareRoofStyleTableUnion(host_base, span.bytes, union_count))
        return fail("Roof native batch preflight failed");
    return true;
}

bool RoofStyleTableUnion::Uninstall(std::string* out_err) {
    if (HadResumeFailure()) {
        OutputDebugStringA("[Wave3Roof] Uninstall skipped after thread resume failure\n");
        return false;
    }
    if (!NeedsCleanup()) return true;
    if (!UninstallRoofStyleTableUnion()) {
        if (HadResumeFailure()) {
            OutputDebugStringA("[Wave3Roof] Uninstall aborted after thread resume failure\n");
            return false;
        }
        if (out_err) *out_err = "UninstallRoofStyleTableUnion failed";
        return false;
    }
    return true;
}

} // namespace aio
