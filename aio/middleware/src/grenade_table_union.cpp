#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <algorithm>
#include <cstring>
#include <string>

#include "canonical_tables.h"
#include "grenade_table_sites.generated.h"
#include "grenade_table_union.h"
#include "log.h"

static_assert(sizeof(void*) == 4, "Grenade table operands require CMSF2 x86");

namespace aio {
namespace {

constexpr uintptr_t kRowBoundInstructionRva = 0x0026D06B;
constexpr uint8_t kRowBoundInstructionBytes[3] = {0x83, 0xF8, 0x0D};
constexpr uint8_t kRowBoundFieldOffset = 2;
constexpr uint8_t kRowBoundWidth = 1;

// physical_delta is a two's-complement offset from native row 0. Only a
// non-negative delta at or past the native table end is a scan-end operand.
// 0x298 is row0+4+15*0x2C, so it lands at valid_bytes+4 (the slack dword).
int64_t SignedUnionOffset(uint32_t physical_delta, size_t native_bytes, size_t valid_bytes) {
    const int64_t delta = static_cast<int32_t>(physical_delta);
    if (delta >= 0 && delta >= static_cast<int64_t>(native_bytes)) {
        return static_cast<int64_t>(valid_bytes) + delta - static_cast<int64_t>(native_bytes);
    }
    return delta;
}

uint32_t ReadU32(const uint8_t* base, size_t offset) {
    uint32_t value = 0;
    std::memcpy(&value, base + offset, sizeof(value));
    return value;
}

void WriteU32(uint8_t* base, size_t offset, uint32_t value) {
    std::memcpy(base + offset, &value, sizeof(value));
}

bool ReadBytes(const void* address, void* output, size_t count) {
    SIZE_T copied = 0;
    return ReadProcessMemory(GetCurrentProcess(), address, output, count, &copied) &&
           copied == count;
}

bool WriteBytesGuarded(void* destination, const void* source, size_t count) {
    __try {
        std::memcpy(destination, source, count);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool FlushSite(void* address, size_t count) {
    return FlushInstructionCache(GetCurrentProcess(), address, count) != FALSE;
}

uint32_t MixBytes(uint32_t hash, const void* data, size_t count) {
    const auto* bytes = static_cast<const uint8_t*>(data);
    for (size_t i = 0; i < count; ++i) {
        hash ^= bytes[i];
        hash *= 16777619u;
    }
    return hash;
}

uint32_t HashSourceRow(const GrenadeSourceRow& row) {
    uint32_t hash = 2166136261u;
    hash = MixBytes(hash, row.payload, sizeof(row.payload));
    hash = MixBytes(hash, row.class_row, sizeof(row.class_row));
    hash = MixBytes(hash, row.resolver_text.data(), row.resolver_text.size());
    hash = MixBytes(hash, &row.pack_ordinal, sizeof(row.pack_ordinal));
    hash = MixBytes(hash, &row.source_grenade_id, sizeof(row.source_grenade_id));
    hash = MixBytes(hash, &row.source_class_id, sizeof(row.source_class_id));
    hash = MixBytes(hash, &row.native_class_id, sizeof(row.native_class_id));
    hash = MixBytes(hash, &row.class_introducer_source_key, sizeof(row.class_introducer_source_key));
    hash = MixBytes(hash, &row.class_derived_index, sizeof(row.class_derived_index));
    const uint8_t native = row.class_native_equivalent ? 1u : 0u;
    return MixBytes(hash, &native, sizeof(native));
}

bool ImmediateMatches(const uint8_t* instruction, uint8_t field_offset, uint8_t instruction_size,
                      const uint8_t* expected_bytes, uint32_t expected_immediate) {
    if (instruction_size == 0 || instruction_size > 15 ||
        field_offset + sizeof(uint32_t) > instruction_size) {
        return false;
    }
    uint8_t live[15]{};
    if (!ReadBytes(instruction, live, instruction_size)) return false;
    uint32_t actual = 0;
    std::memcpy(&actual, live + field_offset, sizeof(actual));
    if (actual != expected_immediate) return false;
    for (uint8_t i = 0; i < instruction_size; ++i) {
        if (i >= field_offset && i < field_offset + sizeof(uint32_t)) continue;
        if (live[i] != expected_bytes[i]) return false;
    }
    return true;
}

}  // namespace

GrenadeTableUnion& GrenadeTableUnion::Instance() {
    static GrenadeTableUnion instance;
    return instance;
}

void GrenadeTableUnion::ClearInstallScratch() {
    std::memset(m_sites, 0, sizeof(m_sites));
    std::memset(m_pages, 0, sizeof(m_pages));
    m_bound = {};
    m_site_count = 0;
    m_page_count = 0;
    m_host_base = 0;
    m_page_size = 0;
    m_span_generation = 0;
    m_row_span = nullptr;
    m_name_span = nullptr;
    m_class_span = nullptr;
    m_noop = false;
}

bool GrenadeTableUnion::DebtOutstanding() const {
    if (m_bound.attempted && !m_bound.restored) return true;
    if (m_bound.flush_owed) return true;
    for (size_t i = 0; i < m_site_count; ++i) {
        if (m_sites[i].attempted && !m_sites[i].restored) return true;
        if (m_sites[i].flush_owed) return true;
    }
    for (size_t i = 0; i < m_page_count; ++i) {
        if (m_pages[i].changed && !m_pages[i].restored) return true;
    }
    return false;
}

bool GrenadeTableUnion::OpenPage(PageRecord& page) {
    DWORD previous = 0;
    if (m_page_size == 0 || page.page == 0) return false;
    if (!VirtualProtect(reinterpret_cast<void*>(page.page), m_page_size,
                        PAGE_EXECUTE_READWRITE, &previous)) {
        return false;
    }
    if (!page.original_held) {
        page.original_protect = previous;
        page.original_held = 1;
    }
    page.changed = 1;
    page.restored = 0;
    return true;
}

bool GrenadeTableUnion::OpenRange(uintptr_t address, size_t bytes) {
    if (m_page_size == 0 || bytes == 0 || address + bytes < address) return false;
    const uintptr_t mask = static_cast<uintptr_t>(m_page_size) - 1;
    const uintptr_t first = address & ~mask;
    const uintptr_t last = (address + bytes - 1) & ~mask;
    bool any = false;
    bool ok = true;
    for (size_t i = 0; i < m_page_count; ++i) {
        if (m_pages[i].page < first || m_pages[i].page > last) continue;
        any = true;
        if (!OpenPage(m_pages[i])) ok = false;
    }
    return ok && any;
}

bool GrenadeTableUnion::SettlePage(PageRecord& page) {
    if (!page.changed || page.restored) return true;
    if (!page.original_held || m_page_size == 0) return false;
    DWORD ignored = 0;
    if (!VirtualProtect(reinterpret_cast<void*>(page.page), m_page_size,
                        page.original_protect, &ignored)) {
        return false;
    }
    page.restored = 1;
    return true;
}

bool GrenadeTableUnion::HasRetainedTables() const {
    if (DebtOutstanding()) return true;
    return m_phase == Phase::kPreflight || m_phase == Phase::kApplied ||
           m_phase == Phase::kApplyFailed || m_phase == Phase::kRestoreFailed ||
           m_phase == Phase::kRestored;
}

void GrenadeTableUnion::Reset() {
    if (HasRetainedTables() || m_installed) {
        if (m_phase == Phase::kRestoreFailed) {
            CanonicalTables::Instance().RetainAfterRestoreFailure();
        }
        return;
    }
    ClearInstallScratch();
    m_phase = Phase::kIdle;
    m_fault = GrenadeInstallFault::kNone;
    m_installed = false;
    m_rows.clear();
    m_native.clear();
    m_row_entries = 0;
    m_name_entries = 0;
    m_class_entries = 0;
    m_appended_class_rows = 0;
    m_prepared = false;
}

bool GrenadeTableUnion::AddNativeBinding(const GrenadeNativeBinding& binding, std::string* error) {
    if (m_installed || DebtOutstanding()) {
        if (error) *error = "Grenade operands are still installed";
        return false;
    }
    if (binding.source_title.empty() || binding.source_grenade_id == 0) {
        if (error) *error = "native Grenade binding needs a source title and a nonzero id";
        return false;
    }
    if (binding.host_row == 0 || binding.host_row >= GRENADE_NATIVE_ROWS) {
        if (error) {
            *error = "native Grenade binding " + binding.source_title + ":" +
                     std::to_string(binding.source_grenade_id) + " names host row " +
                     std::to_string(binding.host_row) + " outside 1.." +
                     std::to_string(GRENADE_NATIVE_ROWS - 1);
        }
        return false;
    }
    for (const auto& existing : m_native) {
        if (existing.source_title == binding.source_title &&
            existing.source_grenade_id == binding.source_grenade_id) {
            if (existing.host_row == binding.host_row) return true;
            if (error) *error = "native Grenade binding is declared twice with different host rows";
            return false;
        }
        if (existing.source_title == binding.source_title && existing.host_row == binding.host_row) {
            if (error) *error = "two source Grenade rows claim the same native host row";
            return false;
        }
    }
    m_native.push_back(binding);
    return true;
}

bool GrenadeTableUnion::AddPrivateRow(const GrenadeSourceRow& row, std::string* error) {
    if (m_installed || DebtOutstanding()) {
        if (error) *error = "Grenade operands are still installed";
        return false;
    }
    if (row.source_title.empty()) {
        if (error) *error = "private Grenade row has no source title";
        return false;
    }
    if (row.pack_ordinal == kUnsetPackOrdinal) {
        if (error) *error = "private Grenade row has no pack ordinal";
        return false;
    }
    if (row.source_grenade_id == 0) {
        if (error) *error = "private Grenade row has no source id (row 0 is the sentinel)";
        return false;
    }
    if (row.class_native_equivalent) {
        if (row.native_class_id >= GRENADE_NATIVE_CLASS_ROWS ||
            row.class_introducer_source_key != 0) {
            if (error) {
                *error = "native-equivalent Grenade row must name a host class and no derived introducer";
            }
            return false;
        }
    } else if (row.class_introducer_source_key == 0) {
        if (error) *error = "private Grenade row has no class introducer";
        return false;
    }
    const uint32_t hash = HashSourceRow(row);
    for (auto& existing : m_rows) {
        if (existing.source_title != row.source_title ||
            existing.source_grenade_id != row.source_grenade_id) {
            continue;
        }
        const bool same = existing.pack_ordinal == row.pack_ordinal &&
                          existing.content_hash == hash &&
                          existing.class_native_equivalent == row.class_native_equivalent &&
                          existing.native_class_id == row.native_class_id &&
                          existing.class_introducer_source_key == row.class_introducer_source_key &&
                          existing.class_derived_index == row.class_derived_index;
        if (same) return true;
        if (error) {
            *error = "private Grenade row " + row.source_title + ":" +
                     std::to_string(row.source_grenade_id) +
                     " is registered twice with different content";
        }
        return false;
    }
    if (m_prepared) {
        if (error) *error = "private Grenade row arrived after preparation";
        return false;
    }
    RowMeta meta;
    meta.source_title = row.source_title;
    meta.pack_ordinal = row.pack_ordinal;
    meta.source_grenade_id = row.source_grenade_id;
    meta.content_hash = hash;
    meta.source_class_id = row.source_class_id;
    meta.native_class_id = row.native_class_id;
    meta.class_native_equivalent = row.class_native_equivalent;
    meta.class_introducer_source_key = row.class_introducer_source_key;
    meta.class_derived_index = row.class_derived_index;
    m_rows.push_back(std::move(meta));
    return true;
}

bool GrenadeTableUnion::ConfirmNativeClassBytes(const std::string& source_title,
                                                uint32_t source_grenade_id,
                                                const uint8_t* source_class, std::string* error) {
    if (m_prepared) {
        if (error) *error = "native Grenade class bytes arrived after preparation";
        return false;
    }
    if (source_title.empty() || source_grenade_id == 0 || source_class == nullptr) {
        if (error) *error = "native Grenade class confirm needs a source identity and 12 class bytes";
        return false;
    }
    if (!CanonicalTables::Instance().NativePrefixInitialized(TableId::kGrenadeClass)) {
        if (error) *error = "canonical Grenade class prefix is not initialized";
        return false;
    }
    MaterializeSpan class_span{};
    if (!CanonicalTables::Instance().SpanFor(TableId::kGrenadeClass, &class_span) ||
        class_span.bytes == nullptr || class_span.stride != GRENADE_CLASS_STRIDE ||
        class_span.private_row0 != GRENADE_NATIVE_CLASS_ROWS) {
        if (error) *error = "canonical Grenade class span is not ready for the native class check";
        return false;
    }
    RowMeta* found = nullptr;
    for (auto& row : m_rows) {
        if (row.source_title == source_title && row.source_grenade_id == source_grenade_id) {
            found = &row;
            break;
        }
    }
    if (found == nullptr || !found->class_native_equivalent ||
        found->native_class_id >= GRENADE_NATIVE_CLASS_ROWS) {
        if (error) *error = "native Grenade class confirm does not name a registered native-equivalent row";
        return false;
    }
    const uint8_t* prefix =
        class_span.bytes + static_cast<size_t>(found->native_class_id) * GRENADE_CLASS_STRIDE;
    if (std::memcmp(source_class, prefix, GRENADE_CLASS_STRIDE) != 0) {
        found->native_class_bytes_matched = false;
        if (error) {
            *error = "private Grenade row " + source_title + ":" + std::to_string(source_grenade_id) +
                     " source class bytes do not match the canonical native class row";
        }
        return false;
    }
    found->native_class_bytes_matched = true;
    return true;
}

bool GrenadeTableUnion::PrepareUnionRows(std::string* error) {
    if (m_prepared) return true;
    if (m_installed || DebtOutstanding()) {
        if (error) *error = "Grenade operands are still installed";
        return false;
    }
    if (m_rows.empty()) {
        if (error) *error = "no private Grenade row was registered";
        return false;
    }
    if (m_rows.size() > GRENADE_PRIVATE_ROW_LIMIT) {
        if (error) {
            *error = "private Grenade rows exceed the row-count clamp domain (" +
                     std::to_string(GRENADE_PRIVATE_ROW_LIMIT) + ")";
        }
        return false;
    }
    std::sort(m_rows.begin(), m_rows.end(), [](const RowMeta& left, const RowMeta& right) {
        if (left.source_title != right.source_title) return left.source_title < right.source_title;
        return left.source_grenade_id < right.source_grenade_id;
    });
    if (m_rows.size() - 1u > GRENADE_PRIVATE_KEY_LIMIT - GRENADE_PRIVATE_KEY_START) {
        if (error) *error = "private Grenade save-key band is exhausted";
        return false;
    }

    for (size_t i = 0; i < m_rows.size(); ++i) {
        for (size_t j = i + 1; j < m_rows.size(); ++j) {
            if (m_rows[j].pack_ordinal == m_rows[i].pack_ordinal &&
                m_rows[j].source_grenade_id == m_rows[i].source_grenade_id) {
                if (error) *error = "one pack ordinal registered two Grenade rows with the same source id";
                return false;
            }
        }
    }

    uint32_t appended = 0;
    for (size_t i = 0; i < m_rows.size(); ++i) {
        RowMeta& row = m_rows[i];
        uint32_t name_rank = 0;
        for (size_t j = 0; j < m_rows.size(); ++j) {
            if (m_rows[j].pack_ordinal == row.pack_ordinal &&
                m_rows[j].source_grenade_id < row.source_grenade_id) {
                ++name_rank;
            }
        }

        RowHandle handle{};
        if (!CanonicalTables::Instance().Resolve(TableId::kGrenadeRow, row.pack_ordinal,
                                                 row.source_grenade_id, &handle) ||
            !handle.valid() ||
            handle.table_id != static_cast<uint32_t>(TableId::kGrenadeRow) ||
            handle.generation != CanonicalTables::Instance().Generation() ||
            handle.row < GRENADE_NATIVE_ROWS) {
            if (error) {
                *error = "Grenade row " + row.source_title + ":" +
                         std::to_string(row.source_grenade_id) +
                         " has no canonical row for its pack ordinal";
            }
            return false;
        }
        row.handle = handle;
        row.union_row = handle.row;
        row.save_key = GRENADE_PRIVATE_KEY_START + static_cast<uint32_t>(i);

        RowHandle name{};
        if (!CanonicalTables::Instance().ResolveDerived(
                TableId::kGrenadeName, row.pack_ordinal,
                static_cast<uint32_t>(TableId::kGrenadeRow), row.source_grenade_id,
                static_cast<uint32_t>(DerivedRowKind::kGrenadeName), name_rank, &name) ||
            !name.valid() ||
            name.table_id != static_cast<uint32_t>(TableId::kGrenadeName) ||
            name.row < GRENADE_NATIVE_NAME_ROWS) {
            if (error) {
                *error = "Grenade row " + row.source_title + ":" +
                         std::to_string(row.source_grenade_id) +
                         " has no derived Name row";
            }
            return false;
        }
        row.name_index = name.row;

        if (row.class_native_equivalent) {
            row.class_index = row.native_class_id;
            continue;
        }
        if (row.class_introducer_source_key == 0) {
            if (error) *error = "private Grenade row has no class introducer";
            return false;
        }
        bool introducer_found = false;
        for (size_t j = 0; j < m_rows.size(); ++j) {
            const RowMeta& other = m_rows[j];
            if (other.pack_ordinal != row.pack_ordinal || other.class_native_equivalent) continue;
            if (other.source_grenade_id != row.class_introducer_source_key) continue;
            if (other.class_introducer_source_key != row.class_introducer_source_key ||
                other.class_derived_index != row.class_derived_index) {
                if (error) *error = "Grenade class introducer metadata disagrees inside one pack";
                return false;
            }
            introducer_found = true;
            break;
        }
        if (!introducer_found) {
            if (error) *error = "Grenade class introducer is not a registered row in this pack";
            return false;
        }
        uint32_t class_rank = 0;
        for (size_t j = 0; j < m_rows.size(); ++j) {
            const RowMeta& other = m_rows[j];
            if (other.pack_ordinal != row.pack_ordinal || other.class_native_equivalent) continue;
            if (other.source_grenade_id != other.class_introducer_source_key) continue;
            if (other.class_introducer_source_key < row.class_introducer_source_key) ++class_rank;
        }
        if (class_rank != row.class_derived_index) {
            if (error) *error = "Grenade class derived index is not the per-pack introducer rank";
            return false;
        }
        RowHandle cls{};
        if (!CanonicalTables::Instance().ResolveDerived(
                TableId::kGrenadeClass, row.pack_ordinal,
                static_cast<uint32_t>(TableId::kGrenadeRow), row.class_introducer_source_key,
                static_cast<uint32_t>(DerivedRowKind::kGrenadeClass), row.class_derived_index, &cls) ||
            !cls.valid() ||
            cls.table_id != static_cast<uint32_t>(TableId::kGrenadeClass) ||
            cls.row < GRENADE_NATIVE_CLASS_ROWS || cls.row > 0xFF) {
            if (error) {
                *error = "Grenade row " + row.source_title + ":" +
                         std::to_string(row.source_grenade_id) +
                         " has no derived class row";
            }
            return false;
        }
        row.class_index = cls.row;
        if (row.class_introducer_source_key == row.source_grenade_id) ++appended;
    }

    MaterializeSpan row_span{};
    MaterializeSpan name_span{};
    MaterializeSpan class_span{};
    if (!CanonicalTables::Instance().SpanFor(TableId::kGrenadeRow, &row_span) ||
        !CanonicalTables::Instance().SpanFor(TableId::kGrenadeName, &name_span) ||
        row_span.bytes == nullptr || name_span.bytes == nullptr ||
        row_span.stride != GRENADE_ROW_STRIDE || name_span.stride != GRENADE_NAME_STRIDE ||
        row_span.private_row0 != GRENADE_NATIVE_ROWS ||
        name_span.private_row0 != GRENADE_NATIVE_NAME_ROWS ||
        row_span.private_rows != m_rows.size() || name_span.private_rows != m_rows.size() ||
        !CanonicalTables::Instance().NativePrefixInitialized(TableId::kGrenadeRow) ||
        !CanonicalTables::Instance().NativePrefixInitialized(TableId::kGrenadeName)) {
        if (error) *error = "canonical Grenade row or Name span is not the prepared union";
        return false;
    }
    const bool need_class = appended != 0;
    if (need_class) {
        if (!CanonicalTables::Instance().SpanFor(TableId::kGrenadeClass, &class_span) ||
            class_span.bytes == nullptr || class_span.stride != GRENADE_CLASS_STRIDE ||
            class_span.private_row0 != GRENADE_NATIVE_CLASS_ROWS ||
            class_span.private_rows != appended ||
            !CanonicalTables::Instance().NativePrefixInitialized(TableId::kGrenadeClass)) {
            if (error) *error = "canonical Grenade class span is not the prepared union";
            return false;
        }
    } else if (CanonicalTables::Instance().SpanFor(TableId::kGrenadeClass, &class_span) &&
               class_span.private_rows != 0) {
        if (error) *error = "canonical Grenade class span has rows this registration did not derive";
        return false;
    }

    for (const auto& row : m_rows) {
        if (!row.class_native_equivalent) continue;
        if (!row.native_class_bytes_matched) {
            if (error) {
                *error = "private Grenade row " + row.source_title + ":" +
                         std::to_string(row.source_grenade_id) +
                         " native class bytes were not matched to the canonical prefix";
            }
            return false;
        }
    }

    for (auto& row : m_rows) {
        if (static_cast<size_t>(row.union_row) >=
            static_cast<size_t>(row_span.private_row0) + row_span.private_rows) {
            if (error) *error = "canonical Grenade row is outside the prepared span";
            return false;
        }
        if (row.name_index >= name_span.private_row0 + name_span.private_rows) {
            if (error) *error = "derived Grenade Name row is outside the prepared span";
            return false;
        }
        uint8_t* dst = row_span.bytes + static_cast<size_t>(row.union_row) * GRENADE_ROW_STRIDE;
        WriteU32(dst, 0, row.union_row);
        WriteU32(dst, GRENADE_ROW_SAVE_KEY_OFFSET, row.save_key);
        WriteU32(dst, GRENADE_ROW_CLASS_OFFSET, row.class_index);
        WriteU32(dst, GRENADE_ROW_NAME_INDEX_OFFSET, row.name_index);

        const uint8_t* name_dst =
            name_span.bytes + static_cast<size_t>(row.name_index) * GRENADE_NAME_STRIDE;
        bool name_present = false;
        for (size_t b = 0; b < GRENADE_NAME_TEXT_BYTES; ++b) {
            if (name_dst[b] != 0) {
                name_present = true;
                break;
            }
        }
        if (!name_present) {
            if (error) *error = "derived Grenade Name row was not materialized";
            return false;
        }
        if (!row.class_native_equivalent &&
            row.class_index >= class_span.private_row0 + class_span.private_rows) {
            if (error) *error = "derived Grenade class row is outside the prepared span";
            return false;
        }
    }
    m_row_entries = row_span.private_row0 + row_span.private_rows;
    m_name_entries = name_span.private_row0 + name_span.private_rows;
    m_class_entries = need_class ? class_span.private_row0 + class_span.private_rows
                                 : GRENADE_NATIVE_CLASS_ROWS;
    m_appended_class_rows = appended;
    m_prepared = true;
    AIO_LOG_INFO("[GrenadeUnion] %zu private row(s) prepared at canonical rows, save keys %u..%u",
                 m_rows.size(), GRENADE_PRIVATE_KEY_START,
                 GRENADE_PRIVATE_KEY_START + static_cast<uint32_t>(m_rows.size() - 1));
    return true;
}

bool GrenadeTableUnion::ResolveUnionRow(const std::string& source_title, uint32_t source_grenade_id,
                                        uint32_t& union_row) const {
    for (const auto& row : m_rows) {
        if (row.source_title == source_title && row.source_grenade_id == source_grenade_id) {
            union_row = row.union_row;
            return m_prepared;
        }
    }
    return false;
}

bool GrenadeTableUnion::ResolveNativeRow(const std::string& source_title, uint32_t source_grenade_id,
                                         uint32_t& host_row) const {
    for (const auto& binding : m_native) {
        if (binding.source_title == source_title && binding.source_grenade_id == source_grenade_id) {
            host_row = binding.host_row;
            return true;
        }
    }
    return false;
}

bool GrenadeTableUnion::ResolveInstalledRow(const std::string& source_title, uint32_t source_grenade_id,
                                            uint32_t& row) const {
    uint32_t resolved = 0;
    if (ResolveUnionRow(source_title, source_grenade_id, resolved)) {
        row = resolved;
        return true;
    }
    if (ResolveNativeRow(source_title, source_grenade_id, resolved)) {
        row = resolved;
        return true;
    }
    return false;
}

bool GrenadeTableUnion::GetPreparedRow(const std::string& source_title, uint32_t source_grenade_id,
                                       GrenadePreparedRow& row) const {
    for (const auto& entry : m_rows) {
        if (entry.source_title == source_title && entry.source_grenade_id == source_grenade_id) {
            row.source_title = entry.source_title;
            row.source_grenade_id = entry.source_grenade_id;
            row.union_row = entry.union_row;
            row.save_key = entry.save_key;
            row.name_index = entry.name_index;
            row.class_index = entry.class_index;
            row.class_is_native = entry.class_native_equivalent;
            return m_prepared;
        }
    }
    return false;
}

GrenadeTablesStats GrenadeTableUnion::Stats() const {
    GrenadeTablesStats stats;
    stats.private_rows = m_rows.size();
    stats.native_bound_rows = m_native.size();
    stats.row_union_rows = m_row_entries;
    stats.name_union_rows = m_name_entries;
    stats.class_union_rows = m_class_entries;
    stats.appended_class_rows = m_appended_class_rows;
    stats.installed = m_installed;
    return stats;
}

bool GrenadeTableUnion::BindD38GrenadeSlots(uint8_t* payload, size_t payload_bytes,
                                            const GrenadePayloadSource& source,
                                            std::string* error) const {
    if (!payload || payload_bytes < 0x18) {
        if (error) *error = "D38 payload is too short for its Grenade slots";
        return false;
    }
    if (source.source_title.empty()) {
        if (error) {
            *error = "D38 payload has no source title; the tag 0x48000000|id does not carry the "
                     "title that owns the id, so a binder cannot resolve it";
        }
        return false;
    }
    for (size_t slot = 0; slot < 2; ++slot) {
        const size_t offset = 0x08 + slot * 8;
        uint32_t value = ReadU32(payload, offset);
        if (value == 0) continue;
        if ((value & 0xFF000000u) == GRENADE_ROW_REFERENCE_BASE) {
            const uint32_t source_id = value & GRENADE_ROW_REFERENCE_MASK;
            uint32_t installed_row = 0;
            if (!ResolveInstalledRow(source.source_title, source_id, installed_row)) {
                if (error) {
                    *error = "D38 slot " + std::to_string(slot) + " carries Grenade tag " +
                             std::to_string(value) + " for source row " + source.source_title +
                             ":" + std::to_string(source_id) +
                             " registered in neither the native bindings nor the private rows";
                }
                return false;
            }
            WriteU32(payload, offset, installed_row);
            continue;
        }
        if (value >= GRENADE_NATIVE_ROWS) {
            if (error) {
                *error = "D38 slot " + std::to_string(slot) + " carries untagged value " +
                         std::to_string(value) + " outside the native Grenade rows; a pack-local "
                         "or appended row index must be tagged 0x48000000|source_id";
            }
            return false;
        }
    }
    return true;
}

bool GrenadeTableUnion::BindD38PrivatePayload(uint8_t* physical_rows_base, size_t private_rows,
                                              const GrenadePayloadSource* row_sources,
                                              std::string* error) const {
    if (!physical_rows_base) {
        if (error) *error = "D38 union payload base is null";
        return false;
    }
    if (private_rows && !row_sources) {
        if (error) {
            *error = "D38 union payload of " + std::to_string(private_rows) +
                     " private row(s) was bound without their source identities";
        }
        return false;
    }
    for (size_t i = 0; i < private_rows; ++i) {
        uint8_t* row = physical_rows_base + i * 0x38;
        std::string row_error;
        if (!BindD38GrenadeSlots(row + 4, 0x34, row_sources[i], &row_error)) {
            if (error) {
                *error = "D38 private row " + std::to_string(i) + " (" +
                         (row_sources[i].source_title.empty() ? "(no title)"
                                                              : row_sources[i].source_title) +
                         "): " + row_error;
            }
            return false;
        }
    }
    return true;
}

bool GrenadeTableUnion::PreflightInstall(uintptr_t host_base, std::string* error) {
    static_assert(sizeof(kGrenadeRowOperandSites) / sizeof(kGrenadeRowOperandSites[0]) +
                          sizeof(kGrenadeNameOperandSites) / sizeof(kGrenadeNameOperandSites[0]) +
                          sizeof(kGrenadeClassOperandSites) / sizeof(kGrenadeClassOperandSites[0]) <=
                      kSiteCapacity,
                  "grenade site record is smaller than the captured set");
    if (m_phase == Phase::kPreflight && m_host_base == host_base && !m_noop) return true;
    if (m_phase == Phase::kNoop && m_rows.empty()) return true;
    if (m_phase != Phase::kIdle) {
        m_fault = GrenadeInstallFault::kAlreadyActive;
        if (error) *error = "Grenade operand install is already active";
        return false;
    }
    if (m_rows.empty()) {
        m_noop = true;
        m_phase = Phase::kNoop;
        m_fault = GrenadeInstallFault::kNone;
        if (error) error->clear();
        return true;
    }
    if (!m_prepared) {
        if (error) *error = "Grenade union rows were not prepared";
        return false;
    }
    if (!host_base) {
        if (error) *error = "host base is null";
        return false;
    }
    if (m_row_entries < 2 || m_row_entries - 2 > 0x7F) {
        if (error) *error = "Grenade row-count clamp does not fit the sign-extended imm8";
        return false;
    }

    MaterializeSpan row_span{};
    MaterializeSpan name_span{};
    MaterializeSpan class_span{};
    if (!CanonicalTables::Instance().SpanFor(TableId::kGrenadeRow, &row_span) ||
        !CanonicalTables::Instance().SpanFor(TableId::kGrenadeName, &name_span) ||
        row_span.bytes == nullptr || name_span.bytes == nullptr ||
        row_span.generation != CanonicalTables::Instance().Generation() ||
        row_span.private_row0 + row_span.private_rows != m_row_entries ||
        name_span.private_row0 + name_span.private_rows != m_name_entries) {
        if (error) *error = "canonical Grenade span moved before operand preflight";
        return false;
    }
    const bool class_ready =
        CanonicalTables::Instance().SpanFor(TableId::kGrenadeClass, &class_span) &&
        class_span.bytes != nullptr &&
        class_span.private_row0 + class_span.private_rows == m_class_entries;
    if (m_appended_class_rows != 0 && !class_ready) {
        if (error) *error = "canonical Grenade class span is missing";
        return false;
    }

    SYSTEM_INFO info{};
    GetSystemInfo(&info);
    if (info.dwPageSize == 0 || (info.dwPageSize & (info.dwPageSize - 1)) != 0) {
        if (error) *error = "host page size is not usable";
        return false;
    }

    auto note_page = [this](uintptr_t address, size_t bytes) {
        const uintptr_t mask = static_cast<uintptr_t>(m_page_size) - 1;
        const uintptr_t first = address & ~mask;
        const uintptr_t last = (address + bytes - 1) & ~mask;
        for (uintptr_t page = first;; page += m_page_size) {
            bool found = false;
            for (size_t i = 0; i < m_page_count; ++i) {
                if (m_pages[i].page == page) {
                    found = true;
                    break;
                }
            }
            if (!found) {
                if (m_page_count >= kPageCapacity) return false;
                m_pages[m_page_count++].page = page;
            }
            if (page == last) break;
        }
        return true;
    };
    auto note_site = [&](const NativeTableOperandSite& site, uintptr_t native_rva, size_t native_bytes,
                         size_t valid_bytes, const uint8_t* table) {
        if (m_site_count >= kSiteCapacity) return false;
        if (site.instruction_size == 0 || site.instruction_size > 15 ||
            site.field_offset + sizeof(uint32_t) > site.instruction_size) {
            return false;
        }
        const int64_t mapped = SignedUnionOffset(site.physical_delta, native_bytes, valid_bytes);
        if (mapped < 0) return false;
        const size_t slack = native_rva == GRENADE_NATIVE_ROW0_RVA ? GRENADE_ROW_STRIDE : 0;
        if (static_cast<uint64_t>(mapped) + sizeof(uint32_t) > valid_bytes + slack) return false;
        SiteRecord& recorded = m_sites[m_site_count];
        recorded.instruction = reinterpret_cast<uint8_t*>(host_base + site.instruction_rva);
        recorded.field_offset = site.field_offset;
        recorded.instruction_size = site.instruction_size;
        std::memcpy(recorded.instruction_bytes, site.instruction_bytes, site.instruction_size);
        recorded.original = static_cast<uint32_t>(host_base + native_rva) + site.physical_delta;
        recorded.replacement = static_cast<uint32_t>(
            reinterpret_cast<uintptr_t>(table) + static_cast<uintptr_t>(mapped));
        if (!ImmediateMatches(recorded.instruction, recorded.field_offset, recorded.instruction_size,
                              recorded.instruction_bytes, recorded.original)) {
            return false;
        }
        if (!note_page(reinterpret_cast<uintptr_t>(recorded.instruction + recorded.field_offset),
                       sizeof(uint32_t))) {
            return false;
        }
        ++m_site_count;
        return true;
    };

    m_page_size = info.dwPageSize;
    m_host_base = host_base;
    m_span_generation = row_span.generation;
    m_row_span = row_span.bytes;
    m_name_span = name_span.bytes;
    m_class_span = class_ready ? class_span.bytes : nullptr;
    const size_t row_bytes = static_cast<size_t>(m_row_entries) * GRENADE_ROW_STRIDE;
    const size_t name_bytes = static_cast<size_t>(m_name_entries) * GRENADE_NAME_STRIDE;
    const size_t class_bytes = static_cast<size_t>(m_class_entries) * GRENADE_CLASS_STRIDE;
    bool ready = true;
    for (const auto& site : kGrenadeRowOperandSites) {
        ready = ready && note_site(site, GRENADE_NATIVE_ROW0_RVA,
                                   GRENADE_NATIVE_ROWS * GRENADE_ROW_STRIDE, row_bytes, m_row_span);
    }
    for (const auto& site : kGrenadeNameOperandSites) {
        ready = ready && note_site(site, GRENADE_NATIVE_NAME_RVA,
                                   GRENADE_NATIVE_NAME_ROWS * GRENADE_NAME_STRIDE, name_bytes,
                                   m_name_span);
    }
    if (class_ready) {
        for (const auto& site : kGrenadeClassOperandSites) {
            ready = ready && note_site(site, GRENADE_NATIVE_CLASS_RVA,
                                       GRENADE_NATIVE_CLASS_ROWS * GRENADE_CLASS_STRIDE, class_bytes,
                                       m_class_span);
        }
    }
    uint8_t* bound_instruction = reinterpret_cast<uint8_t*>(host_base + kRowBoundInstructionRva);
    uint8_t bound_bytes[3]{};
    const bool bound_ready =
        ReadBytes(bound_instruction, bound_bytes, sizeof(bound_bytes)) &&
        std::memcmp(bound_bytes, kRowBoundInstructionBytes, sizeof(bound_bytes)) == 0 &&
        note_page(reinterpret_cast<uintptr_t>(bound_instruction + kRowBoundFieldOffset), kRowBoundWidth);
    if (!ready || !bound_ready) {
        ClearInstallScratch();
        m_phase = Phase::kIdle;
        m_fault = GrenadeInstallFault::kSiteMismatch;
        if (error) *error = "native Grenade signature mismatch; no operand changed";
        AIO_LOG_ERROR("[GrenadeUnion] operand preflight mismatch");
        return false;
    }
    m_bound.instruction = bound_instruction;
    m_bound.width = kRowBoundWidth;
    m_bound.instruction_size = sizeof(kRowBoundInstructionBytes);
    std::memcpy(m_bound.instruction_bytes, kRowBoundInstructionBytes, sizeof(kRowBoundInstructionBytes));
    std::memcpy(m_bound.original, kRowBoundInstructionBytes, sizeof(kRowBoundInstructionBytes));
    m_bound.replacement[0] = kRowBoundInstructionBytes[0];
    m_bound.replacement[1] = kRowBoundInstructionBytes[1];
    m_bound.replacement[2] = static_cast<uint8_t>(m_row_entries - 2);
    m_fault = GrenadeInstallFault::kNone;
    m_phase = Phase::kPreflight;
    return true;
}

bool GrenadeTableUnion::ApplyInstallPaused() {
    if (m_phase == Phase::kNoop) return true;
    if (m_phase == Phase::kApplied) {
        m_fault = GrenadeInstallFault::kAlreadyActive;
        return false;
    }
    if (m_phase != Phase::kPreflight || m_noop) {
        m_fault = GrenadeInstallFault::kNotPreflighted;
        return false;
    }
    MaterializeSpan row_span{};
    MaterializeSpan name_span{};
    if (!CanonicalTables::Instance().SpanFor(TableId::kGrenadeRow, &row_span) ||
        !CanonicalTables::Instance().SpanFor(TableId::kGrenadeName, &name_span) ||
        row_span.bytes != m_row_span || name_span.bytes != m_name_span ||
        row_span.generation != m_span_generation) {
        m_fault = GrenadeInstallFault::kSpanMoved;
        return false;
    }
    if (m_class_span != nullptr) {
        MaterializeSpan class_span{};
        if (!CanonicalTables::Instance().SpanFor(TableId::kGrenadeClass, &class_span) ||
            class_span.bytes != m_class_span || class_span.generation != m_span_generation) {
            m_fault = GrenadeInstallFault::kSpanMoved;
            return false;
        }
    }
    auto settle_opened = [this]() {
        for (size_t n = m_page_count; n > 0; --n) SettlePage(m_pages[n - 1]);
    };
    auto fail = [&](GrenadeInstallFault fault) {
        settle_opened();
        m_installed = false;
        m_fault = fault;
        m_phase = Phase::kApplyFailed;
        return false;
    };
    for (size_t i = 0; i < m_page_count; ++i) {
        if (!OpenPage(m_pages[i])) return fail(GrenadeInstallFault::kProtectFailed);
    }
    for (size_t i = 0; i < m_site_count; ++i) {
        SiteRecord& site = m_sites[i];
        if (!ImmediateMatches(site.instruction, site.field_offset, site.instruction_size,
                              site.instruction_bytes, site.original)) {
            return fail(GrenadeInstallFault::kSiteMismatch);
        }
    }
    uint8_t bound_live[3]{};
    if (!ReadBytes(m_bound.instruction, bound_live, sizeof(bound_live)) ||
        std::memcmp(bound_live, m_bound.instruction_bytes, sizeof(bound_live)) != 0) {
        return fail(GrenadeInstallFault::kBoundMismatch);
    }
    for (size_t i = 0; i < m_site_count; ++i) {
        SiteRecord& site = m_sites[i];
        site.attempted = 1;
        site.flush_owed = 1;
        if (!WriteBytesGuarded(site.instruction + site.field_offset, &site.replacement,
                               sizeof(site.replacement))) {
            return fail(GrenadeInstallFault::kWriteFailed);
        }
        site.written = 1;
        if (!FlushSite(site.instruction, site.instruction_size)) {
            return fail(GrenadeInstallFault::kFlushFailed);
        }
        site.flush_owed = 0;
    }
    m_bound.attempted = 1;
    m_bound.flush_owed = 1;
    if (!WriteBytesGuarded(m_bound.instruction + kRowBoundFieldOffset,
                           m_bound.replacement + kRowBoundFieldOffset, kRowBoundWidth)) {
        return fail(GrenadeInstallFault::kWriteFailed);
    }
    m_bound.written = 1;
    if (!FlushSite(m_bound.instruction, m_bound.instruction_size)) {
        return fail(GrenadeInstallFault::kFlushFailed);
    }
    m_bound.flush_owed = 0;
    settle_opened();
    for (size_t i = 0; i < m_page_count; ++i) {
        if (m_pages[i].changed && !m_pages[i].restored) {
            return fail(GrenadeInstallFault::kProtectFailed);
        }
    }
    m_installed = true;
    m_fault = GrenadeInstallFault::kNone;
    m_phase = Phase::kApplied;
    return true;
}

bool GrenadeTableUnion::RestoreInstallPaused() {
    if (m_phase == Phase::kNoop || m_phase == Phase::kIdle) return true;
    if (m_phase == Phase::kRestored && !DebtOutstanding()) return true;
    if (m_phase != Phase::kPreflight && m_phase != Phase::kApplied &&
        m_phase != Phase::kApplyFailed && m_phase != Phase::kRestoreFailed &&
        m_phase != Phase::kRestored) {
        m_fault = GrenadeInstallFault::kNotPreflighted;
        return false;
    }
    m_installed = false;
    GrenadeInstallFault fault = GrenadeInstallFault::kNone;
    auto note = [&](GrenadeInstallFault next) {
        if (fault == GrenadeInstallFault::kNone) fault = next;
    };
    auto restore_code = [&](uint8_t* instruction, uint8_t field_offset, const void* original,
                            size_t width, size_t instruction_size, uint8_t attempted,
                            uint8_t& restored, uint8_t& flush_owed) {
        if (attempted && !restored) {
            flush_owed = 1;
            if (instruction == nullptr ||
                !OpenRange(reinterpret_cast<uintptr_t>(instruction + field_offset), width) ||
                !WriteBytesGuarded(instruction + field_offset, original, width)) {
                note(GrenadeInstallFault::kRestoreWriteFailed);
            } else {
                restored = 1;
            }
        }
        if (flush_owed) {
            if (instruction != nullptr && FlushSite(instruction, instruction_size)) flush_owed = 0;
            else note(GrenadeInstallFault::kRestoreFlushFailed);
        }
    };
    restore_code(m_bound.instruction, kRowBoundFieldOffset, m_bound.original + kRowBoundFieldOffset,
                 kRowBoundWidth, m_bound.instruction_size, m_bound.attempted, m_bound.restored,
                 m_bound.flush_owed);
    for (size_t n = m_site_count; n > 0; --n) {
        SiteRecord& site = m_sites[n - 1];
        restore_code(site.instruction, site.field_offset, &site.original, sizeof(site.original),
                     site.instruction_size, site.attempted, site.restored, site.flush_owed);
    }
    for (size_t n = m_page_count; n > 0; --n) {
        if (!SettlePage(m_pages[n - 1])) note(GrenadeInstallFault::kRestoreProtectFailed);
    }
    if (fault != GrenadeInstallFault::kNone || DebtOutstanding()) {
        m_fault = fault != GrenadeInstallFault::kNone ? fault
                                                      : GrenadeInstallFault::kRestoreWriteFailed;
        m_phase = Phase::kRestoreFailed;
        CanonicalTables::Instance().RetainAfterRestoreFailure();
        return false;
    }
    m_fault = GrenadeInstallFault::kNone;
    m_phase = Phase::kRestored;
    return true;
}

bool GrenadeTableUnion::FinishRestore() {
    if (m_phase == Phase::kIdle || m_phase == Phase::kNoop) {
        ClearInstallScratch();
        m_phase = Phase::kIdle;
        m_installed = false;
        m_fault = GrenadeInstallFault::kNone;
        return true;
    }
    if (m_phase != Phase::kRestored || DebtOutstanding()) {
        m_fault = GrenadeInstallFault::kFinishNotRestored;
        return false;
    }
    ClearInstallScratch();
    m_phase = Phase::kIdle;
    m_installed = false;
    m_fault = GrenadeInstallFault::kNone;
    return true;
}

const uint8_t* GrenadeTableUnion::GetInstalledRowTable() const {
    return m_installed ? m_row_span : nullptr;
}
size_t GrenadeTableUnion::GetInstalledRowCount() const { return m_installed ? m_row_entries : 0; }
const uint8_t* GrenadeTableUnion::GetInstalledNameTable() const {
    return m_installed ? m_name_span : nullptr;
}
size_t GrenadeTableUnion::GetInstalledNameCount() const { return m_installed ? m_name_entries : 0; }
const uint8_t* GrenadeTableUnion::GetInstalledClassTable() const {
    return m_installed ? m_class_span : nullptr;
}
size_t GrenadeTableUnion::GetInstalledClassCount() const {
    return m_installed ? m_class_entries : 0;
}

}  // namespace aio
