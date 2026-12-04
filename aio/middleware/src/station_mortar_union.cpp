#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include "station_mortar_union.h"

#include "log.h"
#include "shadow_table.h"
#include "station_mortar_sites.generated.h"

#include <algorithm>
#include <cstring>
#include <string>

namespace aio {
namespace {

constexpr uintptr_t kPreferredImageBase = 0x400000;
constexpr size_t kNativeImageBytes =
    static_cast<size_t>(MORTAR_PROFILE_NATIVE_ROWS) * MORTAR_PROFILE_STRIDE;

uint32_t ReadU32(const uint8_t* base, size_t offset) {
    uint32_t value = 0;
    std::memcpy(&value, base + offset, sizeof(value));
    return value;
}

void SetError(std::string* error, const std::string& text) {
    if (error) *error = text;
}

bool ReadBytes(const void* address, void* out, size_t size) {
    if (!address || !out || !size) return false;
    __try {
        std::memcpy(out, address, size);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool WriteBytes(void* address, const void* bytes, size_t size) {
    if (!address || !bytes || !size) return false;
    __try {
        std::memcpy(address, bytes, size);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool WriteU32(void* address, uint32_t value) {
    return WriteBytes(address, &value, sizeof(value));
}

bool FlushSite(void* address, size_t size) {
    if (!address || !size) return false;
    return FlushInstructionCache(GetCurrentProcess(), address, size) != 0;
}

// physical_delta is the captured offset from the native row-0 image.  Deltas
// inside that image, including the Support view at +0x11C, stay at the same
// offset in the live span.  The chart scan end at +0xE74 is four bytes past
// the 11-row image and must land four bytes into the one slack row that
// follows the live private rows.  It is not left at +0xE74 once private rows
// exist, and it is not a second copy of the prefix.
bool MapOperandDelta(uint32_t physical_delta, size_t live_bytes, size_t* mapped) {
    if (!mapped) return false;
    const auto delta = static_cast<int32_t>(physical_delta);
    if (delta < 0) return false;
    const auto udelta = static_cast<uint32_t>(delta);
    size_t result = udelta;
    if (udelta >= kNativeImageBytes) {
        result = live_bytes + (static_cast<size_t>(udelta) - kNativeImageBytes);
    }
    if (result + sizeof(uint32_t) > live_bytes + MORTAR_PROFILE_STRIDE) return false;
    *mapped = result;
    return true;
}

bool OperandStillOriginal(const MortarProfileUnion::OperandScratch& write) {
    uint8_t bytes[15]{};
    if (!write.instruction || !write.instruction_size || write.instruction_size > 15 ||
        static_cast<size_t>(write.field_offset) + sizeof(uint32_t) > write.instruction_size) {
        return false;
    }
    if (!ReadBytes(write.instruction, bytes, write.instruction_size)) return false;
    uint32_t actual = 0;
    std::memcpy(&actual, bytes + write.field_offset, sizeof(actual));
    if (actual != write.original) return false;
    for (uint8_t i = 0; i < write.instruction_size; ++i) {
        if (i >= write.field_offset &&
            i < write.field_offset + sizeof(uint32_t)) {
            continue;
        }
        if (bytes[i] != write.instruction_bytes[i]) return false;
    }
    return true;
}

size_t BoundWidthOf(const NativeTableImmediateSite& site) {
    return site.width ? static_cast<size_t>(site.width) : sizeof(uint32_t);
}

bool BoundBytesMatch(const uint8_t* observed, const NativeTableImmediateSite& site,
                     size_t width, int64_t relocation_delta) {
    const size_t size = site.instruction_size;
    if (!width || width > sizeof(uint32_t) || size > sizeof(site.instruction_bytes) ||
        static_cast<size_t>(site.field_offset) + width > size) {
        return false;
    }
    const size_t field_begin = site.field_offset;
    const size_t field_end = field_begin + width;
    bool exact = true;
    for (size_t j = 0; j < size && exact; ++j) {
        if (j >= field_begin && j < field_end) continue;
        exact = observed[j] == site.instruction_bytes[j];
    }
    if (exact) return true;
    if (relocation_delta == 0) return false;
    for (size_t window = 0; window + sizeof(uint32_t) <= size; ++window) {
        const size_t window_end = window + sizeof(uint32_t);
        if (window < field_end && field_begin < window_end) continue;
        uint32_t observed_value = 0;
        uint32_t captured_value = 0;
        std::memcpy(&observed_value, observed + window, sizeof(observed_value));
        std::memcpy(&captured_value, site.instruction_bytes + window, sizeof(captured_value));
        if (observed_value != captured_value + static_cast<uint32_t>(relocation_delta)) {
            continue;
        }
        bool rest_matches = true;
        for (size_t j = 0; j < size && rest_matches; ++j) {
            if (j >= field_begin && j < field_end) continue;
            if (j >= window && j < window_end) continue;
            rest_matches = observed[j] == site.instruction_bytes[j];
        }
        if (rest_matches) return true;
    }
    return false;
}

bool BoundStillOriginal(const MortarProfileUnion::BoundScratch& write, uintptr_t host_base) {
    uint8_t bytes[15]{};
    const size_t width = write.width ? write.width : sizeof(uint32_t);
    if (!write.instruction || !width || width > sizeof(uint32_t) ||
        !write.instruction_size || write.instruction_size > 15 ||
        static_cast<size_t>(write.field_offset) + width > write.instruction_size) {
        return false;
    }
    if (!ReadBytes(write.instruction, bytes, write.instruction_size)) return false;
    uint32_t actual = 0;
    std::memcpy(&actual, bytes + write.field_offset, width);
    if (actual != write.original) return false;
    NativeTableImmediateSite site{};
    site.field_offset = write.field_offset;
    site.instruction_size = write.instruction_size;
    site.width = write.width;
    std::memcpy(site.instruction_bytes, write.instruction_bytes, write.instruction_size);
    const int64_t relocation_delta =
        static_cast<int64_t>(host_base) - static_cast<int64_t>(kPreferredImageBase);
    return BoundBytesMatch(bytes, site, width, relocation_delta);
}

bool WriteOperandReplacements(MortarProfileUnion::OperandScratch* writes, size_t count,
                              size_t* applied) {
    if (!applied) return false;
    *applied = 0;
    __try {
        for (size_t i = 0; i < count; ++i) {
            *applied = i + 1;
            std::memcpy(writes[i].instruction + writes[i].field_offset,
                        &writes[i].replacement, sizeof(uint32_t));
        }
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool WriteBoundReplacements(MortarProfileUnion::BoundScratch* writes, size_t count,
                            size_t* applied) {
    if (!applied) return false;
    *applied = 0;
    __try {
        for (size_t i = 0; i < count; ++i) {
            const size_t width = writes[i].width ? writes[i].width : sizeof(uint32_t);
            *applied = i + 1;
            std::memcpy(writes[i].instruction + writes[i].field_offset,
                        &writes[i].replacement, width);
        }
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool RestoreOperandBytes(MortarProfileUnion::OperandScratch* writes, size_t count) {
    for (size_t i = 0; i < count; ++i) {
        if (!WriteU32(writes[i].instruction + writes[i].field_offset, writes[i].original)) {
            return false;
        }
    }
    return true;
}

bool RestoreBoundBytes(MortarProfileUnion::BoundScratch* writes, size_t count) {
    for (size_t i = 0; i < count; ++i) {
        const size_t width = writes[i].width ? writes[i].width : sizeof(uint32_t);
        if (!WriteBytes(writes[i].instruction + writes[i].field_offset,
                        &writes[i].original, width)) {
            return false;
        }
    }
    return true;
}

bool RestoreD38Bytes(MortarProfileUnion::D38Restore* items, size_t count) {
    for (size_t i = 0; i < count; ++i) {
        if (!items[i].address || !WriteU32(items[i].address, items[i].original)) return false;
    }
    return true;
}

bool ListShapeMatches(const uint8_t* row, const std::vector<MortarAmmoBinding>& bindings,
                      bool expect_resolved, std::string* error) {
    if (!row) {
        SetError(error, "private mortar span row is null");
        return false;
    }
    size_t list_count = 0;
    bool terminated = false;
    for (size_t slot = 0; slot < MORTAR_PROFILE_LIST_MAX; ++slot) {
        const uint32_t id = ReadU32(row, MORTAR_PROFILE_LIST_OFFSET +
                                             slot * MORTAR_PROFILE_LIST_STRIDE);
        if (id == 0) {
            terminated = true;
            break;
        }
        ++list_count;
    }
    if (!terminated) {
        SetError(error, "private mortar row has no zero list terminator in 24 slots");
        return false;
    }
    if (bindings.size() != list_count) {
        SetError(error, "private mortar row Ammo bindings do not cover its list");
        return false;
    }
    std::vector<uint8_t> seen(MORTAR_PROFILE_LIST_MAX, 0);
    for (const MortarAmmoBinding& binding : bindings) {
        if (binding.slot >= MORTAR_PROFILE_LIST_MAX || seen[binding.slot] ||
            binding.source_ammo_id == 0 || binding.host_ammo_id == 0) {
            SetError(error, "private mortar row Ammo binding is empty or repeated");
            return false;
        }
        seen[binding.slot] = 1;
        const uint32_t row_id = ReadU32(row, MORTAR_PROFILE_LIST_OFFSET +
                                                 binding.slot * MORTAR_PROFILE_LIST_STRIDE);
        const uint32_t expected = expect_resolved ? binding.resolved_ammo_id
                                                  : binding.host_ammo_id;
        if (!expect_resolved && binding.native_host_row == false && binding.host_ammo_id == 0) {
            SetError(error, "private mortar row Ammo binding has no preview id");
            return false;
        }
        if (row_id != expected || expected == 0) {
            SetError(error, expect_resolved
                                ? "canonical mortar list id is not the resolved Ammo row"
                                : "private mortar row list id is not the declared host Ammo id");
            return false;
        }
    }
    return true;
}

bool NameIndexMatches(const uint8_t* row, uint32_t host_name_index, std::string* error) {
    if (ReadU32(row, MORTAR_PROFILE_NAME_INDEX_OFFSET) != host_name_index) {
        SetError(error, "private mortar row +0x08 is not its declared Name index");
        return false;
    }
    return true;
}

bool StreamKeyAccepted(uint32_t key, const uint32_t* native_keys, size_t native_count,
                       const uint32_t* prior_keys, size_t prior_count, std::string* error) {
    if (key < MORTAR_PROFILE_PRIVATE_KEY_START || key > MORTAR_PROFILE_PRIVATE_KEY_LIMIT ||
        (key & 0xFFFF0000u) != 0) {
        SetError(error, "private mortar stream key is outside the signed-16 range");
        return false;
    }
    const uint32_t low = key & 0xFFFFu;
    for (size_t i = 0; i < native_count; ++i) {
        if (native_keys[i] == key || (native_keys[i] & 0xFFFFu) == low) {
            SetError(error, "private mortar stream key collides with the native prefix");
            return false;
        }
    }
    for (size_t i = 0; i < prior_count; ++i) {
        if (prior_keys[i] == key || (prior_keys[i] & 0xFFFFu) == low) {
            SetError(error, "private mortar stream key collides with another private row");
            return false;
        }
    }
    return true;
}

struct DwordSnapshot {
    uint8_t* address = nullptr;
    uint32_t original = 0;
};

bool RestoreSnapshots(const DwordSnapshot* items, size_t count, std::string* error) {
    bool ok = true;
    for (size_t i = count; i > 0; --i) {
        if (!WriteU32(items[i - 1].address, items[i - 1].original)) ok = false;
    }
    if (!ok) {
        SetError(error, "canonical mortar span rewrite failed and could not be restored");
    }
    return ok;
}

}  // namespace

MortarProfileUnion& MortarProfileUnion::Instance() {
    static MortarProfileUnion instance;
    return instance;
}

void MortarProfileUnion::ClearInstallScratch() {
    m_operand_count = 0;
    m_bound_count = 0;
    m_protected_operands = 0;
    m_protected_bounds = 0;
    m_applied_operands = 0;
    m_applied_bounds = 0;
    m_operand_protect_pending = 0;
    m_bound_protect_pending = 0;
    m_bytes_dirty = false;
    m_flush_owed = false;
    m_page_count = 0;
    m_page_size = 0;
    m_host_base = 0;
    m_span = nullptr;
    m_span_generation = 0;
    std::memset(m_operands, 0, sizeof(m_operands));
    std::memset(m_bounds, 0, sizeof(m_bounds));
    std::memset(m_pages, 0, sizeof(m_pages));
    m_d38.clear();
}

bool MortarProfileUnion::UndoD38OutsidePause() {
    if (!RestoreD38Bytes(m_d38.data(), m_d38.size())) return false;
    m_d38.clear();
    return true;
}

bool MortarProfileUnion::CapturePageSize() {
    SYSTEM_INFO info{};
    GetSystemInfo(&info);
    const DWORD size = info.dwPageSize;
    if (size < 256 || (size & (size - 1)) != 0) return false;
    m_page_size = size;
    return true;
}

bool MortarProfileUnion::NoteCodePages(const void* address, size_t size) {
    if (!address || !size || !m_page_size) return false;
    const uintptr_t start = reinterpret_cast<uintptr_t>(address);
    if (start + size < start) return false;
    uintptr_t cursor = start;
    const uintptr_t end = start + size;
    while (cursor < end) {
        const uintptr_t base = cursor - (cursor % m_page_size);
        bool found = false;
        for (size_t i = 0; i < m_page_count; ++i) {
            if (reinterpret_cast<uintptr_t>(m_pages[i].page) == base) {
                found = true;
                break;
            }
        }
        if (!found) {
            if (m_page_count >= kPageDebtCapacity) return false;
            PageDebt& page = m_pages[m_page_count++];
            page.page = reinterpret_cast<uint8_t*>(base);
            page.original = 0;
            page.original_known = 0;
            page.owed = 0;
        }
        if (base > static_cast<uintptr_t>(-1) - m_page_size) return false;
        const uintptr_t next = base + m_page_size;
        if (next <= cursor) return false;
        cursor = next;
    }
    return true;
}

bool MortarProfileUnion::OpenCodePages() {
    if (!m_page_size) return false;
    bool ok = true;
    for (size_t i = 0; i < m_page_count; ++i) {
        PageDebt& page = m_pages[i];
        if (!page.page) {
            ok = false;
            continue;
        }
        DWORD old = 0;
        if (!VirtualProtect(page.page, m_page_size, PAGE_EXECUTE_READWRITE, &old)) {
            ok = false;
            continue;
        }
        if (!page.original_known) {
            page.original = old;
            page.original_known = 1;
        }
        page.owed = 1;
    }
    return ok;
}

bool MortarProfileUnion::SettleCodePages() {
    bool ok = true;
    for (size_t i = 0; i < m_page_count; ++i) {
        PageDebt& page = m_pages[i];
        if (!page.owed) continue;
        if (!page.page || !page.original_known || !m_page_size) {
            ok = false;
            continue;
        }
        DWORD ignored = 0;
        if (!VirtualProtect(page.page, m_page_size, page.original, &ignored)) {
            ok = false;
            continue;
        }
        page.owed = 0;
    }
    return ok;
}

bool MortarProfileUnion::CodePagesOwed() const {
    for (size_t i = 0; i < m_page_count; ++i) {
        if (m_pages[i].owed) return true;
    }
    return false;
}

void MortarProfileUnion::Reset() {
    if (HasRetainedTable()) return;
    // A preflight that has not been applied has not committed.  A committed
    // no-op (phase kNoop) left D38 binds in place on purpose; dropping the
    // record must not reverse them.
    if (m_phase == Phase::kPreflight) {
        if (!UndoD38OutsidePause()) {
            m_phase = Phase::kRestoreFailed;
            m_fault = MortarInstallFault::kRestoreWriteFailed;
            return;
        }
    }
    m_rows.clear();
    m_entries = 0;
    m_prepared = false;
    m_installed = false;
    m_noop = false;
    m_ammo_resolver = nullptr;
    m_refusal.clear();
    m_fault = MortarInstallFault::kNone;
    m_phase = Phase::kIdle;
    ClearInstallScratch();
}

bool MortarProfileUnion::AddPrivateProfile(const MortarSourceProfile& profile,
                                           uint32_t pack_ordinal, std::string* error) {
    if (m_phase != Phase::kIdle || m_prepared || m_installed) {
        SetError(error, "private mortar profile was registered after prepare");
        return false;
    }
    for (const ProfileMeta& entry : m_rows) {
        if (entry.source_title == profile.source_title &&
            entry.source_profile_id == profile.source_profile_id) {
            SetError(error, "duplicate private mortar profile " +
                                std::to_string(profile.source_profile_id));
            return false;
        }
    }
    if (!NameIndexMatches(profile.row, profile.host_name_index, error) ||
        !ListShapeMatches(profile.row, profile.ammo_bindings, false, error)) {
        return false;
    }
    ProfileMeta meta;
    meta.source_title = profile.source_title;
    meta.pack_ordinal = pack_ordinal;
    meta.source_profile_id = profile.source_profile_id;
    meta.source_stream_key = profile.source_stream_key;
    meta.source_name_index = profile.source_name_index;
    meta.host_name_index = profile.host_name_index;
    meta.requires_name_resource_extension = profile.requires_name_resource_extension;
    meta.ammo_bindings = profile.ammo_bindings;
    for (MortarAmmoBinding& binding : meta.ammo_bindings) {
        binding.resolved_ammo_id = 0;
        binding.ammo_resolved = false;
    }
    m_rows.push_back(std::move(meta));
    if (error) error->clear();
    return true;
}

bool MortarProfileUnion::PrepareUnionRows(std::string* error) {
    if (m_prepared) {
        if (error) error->clear();
        return true;
    }
    if (m_phase != Phase::kIdle) {
        SetError(error, "mortar profile prepare was called during an install");
        return false;
    }
    auto& canonical = CanonicalTables::Instance();
    if (m_rows.empty()) {
        const uint32_t planned = canonical.PlannedRowCount(TableId::kStationMortar);
        if (planned > MORTAR_PROFILE_NATIVE_ROWS) {
            m_refusal = "canonical mortar plan has private rows this module did not register";
            SetError(error, m_refusal);
            return false;
        }
        m_entries = 0;
        if (error) error->clear();
        return true;
    }
    std::sort(m_rows.begin(), m_rows.end(), [](const ProfileMeta& left, const ProfileMeta& right) {
        if (left.source_title != right.source_title) return left.source_title < right.source_title;
        return left.source_profile_id < right.source_profile_id;
    });
    const uint32_t generation = canonical.Generation();
    std::vector<uint8_t> row_seen(m_rows.size(), 0);
    bool needs_resolver = false;
    for (ProfileMeta& entry : m_rows) {
        RowHandle handle{};
        if (!canonical.Resolve(TableId::kStationMortar, entry.pack_ordinal,
                               entry.source_profile_id, &handle) ||
            !handle.valid() ||
            handle.table_id != static_cast<uint32_t>(TableId::kStationMortar) ||
            handle.generation != generation) {
            m_refusal = "private mortar profile has no canonical row for its pack ordinal";
            SetError(error, m_refusal);
            return false;
        }
        if (handle.row < MORTAR_PROFILE_NATIVE_ROWS) {
            m_refusal = "canonical mortar row falls inside the native prefix";
            SetError(error, m_refusal);
            return false;
        }
        const uint32_t private_index = handle.row - MORTAR_PROFILE_NATIVE_ROWS;
        if (private_index >= m_rows.size() || row_seen[private_index]) {
            m_refusal = "canonical mortar rows are not the dense private window";
            SetError(error, m_refusal);
            return false;
        }
        row_seen[private_index] = 1;
        entry.handle = handle;
        entry.union_row = handle.row;
        for (const MortarAmmoBinding& binding : entry.ammo_bindings) {
            if (!binding.native_host_row) needs_resolver = true;
        }
    }
    if (needs_resolver && !m_ammo_resolver) {
        m_refusal = "private mortar Ammo binding has no same-run resolver";
        SetError(error, m_refusal);
        return false;
    }
    MaterializeSpan span{};
    if (!canonical.SpanFor(TableId::kStationMortar, &span) || !span.bytes ||
        span.stride != MORTAR_PROFILE_STRIDE || span.generation != generation ||
        span.private_row0 != MORTAR_PROFILE_NATIVE_ROWS) {
        m_refusal = "canonical mortar span is missing or its prefix row is not 11";
        SetError(error, m_refusal);
        return false;
    }
    const uint32_t planned = canonical.PlannedRowCount(TableId::kStationMortar);
    if (planned != MORTAR_PROFILE_NATIVE_ROWS + static_cast<uint32_t>(m_rows.size()) ||
        span.rows < planned + 1) {
        m_refusal = "canonical mortar span does not cover the private rows plus one slack row";
        SetError(error, m_refusal);
        return false;
    }
    const size_t needed = (static_cast<size_t>(planned) + 1) * MORTAR_PROFILE_STRIDE;
    uint8_t* borrowed = canonical.BorrowPartition(TableId::kStationMortar, needed);
    if (!borrowed || borrowed != span.bytes ||
        !canonical.AddressInReservation(span.bytes) ||
        !canonical.NativePrefixInitialized(TableId::kStationMortar)) {
        m_refusal = "canonical mortar prefix was not materialized by the shared pass";
        SetError(error, m_refusal);
        return false;
    }
    uint32_t native_keys[MORTAR_PROFILE_NATIVE_ROWS]{};
    for (uint32_t i = 0; i < MORTAR_PROFILE_NATIVE_ROWS; ++i) {
        native_keys[i] = ReadU32(span.bytes, static_cast<size_t>(i) * MORTAR_PROFILE_STRIDE +
                                                 MORTAR_PROFILE_STREAM_KEY_OFFSET);
    }
    std::vector<uint32_t> assigned(m_rows.size(), 0);
    for (ProfileMeta& entry : m_rows) {
        const uint32_t ordinal = entry.handle.row - MORTAR_PROFILE_NATIVE_ROWS;
        const uint32_t key = MORTAR_PROFILE_PRIVATE_KEY_START + ordinal;
        if (!StreamKeyAccepted(key, native_keys, MORTAR_PROFILE_NATIVE_ROWS, assigned.data(),
                               m_rows.size(), error)) {
            m_refusal = error ? *error : "private mortar stream key was refused";
            return false;
        }
        assigned[ordinal] = key;
        entry.stream_key = key;
        uint8_t* row = span.bytes + static_cast<size_t>(entry.handle.row) * MORTAR_PROFILE_STRIDE;
        if (!NameIndexMatches(row, entry.host_name_index, error) ||
            !ListShapeMatches(row, entry.ammo_bindings, false, error)) {
            m_refusal = error ? *error : "canonical mortar row failed identity checks";
            return false;
        }
        for (MortarAmmoBinding& binding : entry.ammo_bindings) {
            uint32_t resolved = binding.host_ammo_id;
            if (!binding.native_host_row) {
                resolved = 0;
                if (!m_ammo_resolver(entry.source_title, binding.source_ammo_id, resolved) ||
                    resolved == 0) {
                    m_refusal = "same-run Ammo resolver has no installed row for a mortar binding";
                    SetError(error, m_refusal);
                    return false;
                }
            }
            binding.resolved_ammo_id = resolved;
            binding.ammo_resolved = true;
        }
    }
    std::vector<DwordSnapshot> snapshots;
    snapshots.reserve(m_rows.size() * (2 + MORTAR_PROFILE_LIST_MAX));
    for (ProfileMeta& entry : m_rows) {
        uint8_t* row = span.bytes + static_cast<size_t>(entry.handle.row) * MORTAR_PROFILE_STRIDE;
        const uint32_t fields[] = {entry.union_row, entry.stream_key};
        const size_t offsets[] = {MORTAR_PROFILE_SELF_ID_OFFSET, MORTAR_PROFILE_STREAM_KEY_OFFSET};
        for (size_t field = 0; field < 2; ++field) {
            DwordSnapshot snap;
            snap.address = row + offsets[field];
            snap.original = ReadU32(row, offsets[field]);
            snapshots.push_back(snap);
            if (!WriteU32(snap.address, fields[field])) {
                RestoreSnapshots(snapshots.data(), snapshots.size(), error);
                m_refusal = error ? *error : "canonical mortar span rewrite failed";
                return false;
            }
        }
        for (const MortarAmmoBinding& binding : entry.ammo_bindings) {
            DwordSnapshot snap;
            snap.address = row + MORTAR_PROFILE_LIST_OFFSET +
                           binding.slot * MORTAR_PROFILE_LIST_STRIDE;
            snap.original = ReadU32(row, static_cast<size_t>(snap.address - row));
            snapshots.push_back(snap);
            if (!WriteU32(snap.address, binding.resolved_ammo_id)) {
                RestoreSnapshots(snapshots.data(), snapshots.size(), error);
                m_refusal = error ? *error : "canonical mortar span rewrite failed";
                return false;
            }
        }
    }
    m_entries = planned;
    m_prepared = true;
    m_refusal.clear();
    if (error) error->clear();
    return true;
}

bool MortarProfileUnion::ResolveUnionRow(const std::string& source_title,
                                         uint32_t source_profile_id,
                                         uint32_t& union_row) const {
    if (!m_prepared) return false;
    for (const ProfileMeta& entry : m_rows) {
        if (entry.source_title == source_title &&
            entry.source_profile_id == source_profile_id && entry.handle.valid() &&
            entry.union_row == entry.handle.row) {
            union_row = entry.union_row;
            return true;
        }
    }
    return false;
}

bool MortarProfileUnion::GetPreparedProfile(const std::string& source_title,
                                            uint32_t source_profile_id,
                                            MortarPreparedProfile& profile) const {
    for (const ProfileMeta& entry : m_rows) {
        if (entry.source_title != source_title ||
            entry.source_profile_id != source_profile_id) {
            continue;
        }
        profile.source_title = entry.source_title;
        profile.source_profile_id = entry.source_profile_id;
        profile.union_row = entry.union_row;
        profile.stream_key = entry.stream_key;
        profile.host_name_index = entry.host_name_index;
        profile.requires_name_resource_extension = entry.requires_name_resource_extension;
        return m_prepared && entry.handle.valid();
    }
    return false;
}

bool MortarProfileUnion::CanonicalHandle(const std::string& source_title,
                                         uint32_t source_profile_id,
                                         uint32_t& pack_ordinal, RowHandle& out) const {
    if (!m_prepared) return false;
    for (const ProfileMeta& entry : m_rows) {
        if (entry.source_title == source_title &&
            entry.source_profile_id == source_profile_id && entry.handle.valid()) {
            pack_ordinal = entry.pack_ordinal;
            out = entry.handle;
            return true;
        }
    }
    return false;
}

bool MortarProfileUnion::IsPreparedUnionRow(uint32_t value) const {
    if (!m_prepared || value < MORTAR_PROFILE_NATIVE_ROWS) return false;
    for (const ProfileMeta& entry : m_rows) {
        if (entry.union_row == value && entry.handle.row == value) return true;
    }
    return false;
}

bool MortarProfileUnion::ResolveSupportReference(const std::string& source_title,
                                                 uint32_t value, uint32_t& union_row,
                                                 std::string* error) const {
    if (value == 0) {
        union_row = 0;
        return true;
    }
    if (value < MORTAR_PROFILE_NATIVE_ROWS) {
        union_row = value;
        return true;
    }
    if (IsPreparedUnionRow(value)) {
        union_row = value;
        return true;
    }
    if ((value & 0xFF000000u) != (MORTAR_PROFILE_REFERENCE_BASE & 0xFF000000u)) {
        SetError(error, "support value " + std::to_string(value) +
                            " is neither a native class-3 row nor a 0x4D000000|profile tag; a "
                            "source-domain number would select an unrelated native row");
        return false;
    }
    const uint32_t source_profile_id = value & MORTAR_PROFILE_REFERENCE_MASK;
    if (!ResolveUnionRow(source_title, source_profile_id, union_row)) {
        SetError(error, "support reference names source mortar profile " +
                            std::to_string(source_profile_id) + " of title '" + source_title +
                            "', which this load registered in neither its native map nor a "
                            "prepared private row");
        return false;
    }
    return true;
}

bool MortarProfileUnion::BindStationDescriptorPayload(const std::string& source_title,
                                                      uint8_t* payload, size_t payload_bytes,
                                                      std::string* error) const {
    if (!payload || payload_bytes < MORTAR_DESCRIPTOR_PAYLOAD_REFERENCE_OFFSET + 4) {
        SetError(error, "class-3 descriptor payload is too short");
        return false;
    }
    const uint32_t value = ReadU32(payload, MORTAR_DESCRIPTOR_PAYLOAD_REFERENCE_OFFSET);
    if (value < MORTAR_PROFILE_NATIVE_ROWS) return true;
    if (IsPreparedUnionRow(value)) return true;
    if ((value & 0xFF000000u) != (MORTAR_PROFILE_REFERENCE_BASE & 0xFF000000u)) {
        SetError(error, "class-3 descriptor payload value " + std::to_string(value) +
                            " is neither a native profile row nor a 0x4D000000|profile tag");
        return false;
    }
    const uint32_t source_profile_id = value & MORTAR_PROFILE_REFERENCE_MASK;
    uint32_t union_row = 0;
    if (!ResolveUnionRow(source_title, source_profile_id, union_row)) {
        SetError(error, "class-3 descriptor names unregistered mortar profile " +
                            std::to_string(source_profile_id) + " of title " + source_title);
        return false;
    }
    return WriteU32(payload + MORTAR_DESCRIPTOR_PAYLOAD_REFERENCE_OFFSET, union_row);
}

bool MortarProfileUnion::BindD38SupportSlot(uint8_t* payload, size_t payload_bytes,
                                            const MortarPayloadSource& source,
                                            std::string* error) const {
    if (!payload || payload_bytes < MORTAR_D38_SUPPORT_OFFSET + 4) {
        SetError(error, "D38 consumer payload is too short for its support slot");
        return false;
    }
    const uint32_t value = ReadU32(payload, MORTAR_D38_SUPPORT_OFFSET);
    if (value == 0 || value < MORTAR_PROFILE_NATIVE_ROWS || IsPreparedUnionRow(value)) {
        return true;
    }
    if (source.source_title.empty()) {
        SetError(error, "D38 payload has no source title; the 0x4D000000|id tag does not "
                        "carry the title that owns the profile id, so the binder cannot "
                        "resolve it");
        return false;
    }
    uint32_t union_row = 0;
    if (!ResolveSupportReference(source.source_title, value, union_row, error)) return false;
    return WriteU32(payload + MORTAR_D38_SUPPORT_OFFSET, union_row);
}

bool MortarProfileUnion::BindD38PrivatePayload(uint8_t* physical_rows_base, size_t private_rows,
                                               const MortarPayloadSource* row_sources,
                                               std::string* error) const {
    if (private_rows && (!physical_rows_base || !row_sources)) {
        SetError(error, "D38 private payload of " + std::to_string(private_rows) +
                            " row(s) was bound without its rows or their source identities");
        return false;
    }
    for (size_t index = 0; index < private_rows; ++index) {
        uint8_t* row = physical_rows_base + index * MORTAR_D38_PHYSICAL_ROW_BYTES;
        std::string row_error;
        if (!BindD38SupportSlot(row + (MORTAR_D38_PHYSICAL_ROW_BYTES - MORTAR_D38_PAYLOAD_BYTES),
                                MORTAR_D38_PAYLOAD_BYTES, row_sources[index], &row_error)) {
            SetError(error, "D38 private row " + std::to_string(index) + ": " + row_error);
            return false;
        }
    }
    return true;
}

bool MortarProfileUnion::RecordD38SupportBinds(std::string* error) {
    const size_t marked = m_d38.size();
    auto rollback = [&]() -> bool {
        if (m_d38.size() < marked) return false;
        if (!RestoreD38Bytes(m_d38.data() + marked, m_d38.size() - marked)) return false;
        m_d38.resize(marked);
        return true;
    };
    auto& table = ShadowTable::Instance();
    const uint8_t* payload = table.GetPersonnelD38UnionPayloadBase();
    const size_t rows = table.GetPersonnelD38UnionEntryCount();
    if (rows <= NATIVE_PERSONNEL_WEAPON_SET_ROWS) {
        if (payload != nullptr) {
            SetError(error, "D38 union payload is present without private rows");
            return false;
        }
        if (table.GetPersonnelD38SourceRowCount() != 0) {
            SetError(error, "D38 private rows are registered but the union payload "
                            "was not assembled before the mortar profile install");
            return false;
        }
        return true;
    }
    if (payload == nullptr) {
        SetError(error, "D38 union payload is null for " +
                            std::to_string(rows - NATIVE_PERSONNEL_WEAPON_SET_ROWS) +
                            " private row(s)");
        return false;
    }
    const size_t private_rows = rows - NATIVE_PERSONNEL_WEAPON_SET_ROWS;
    m_d38.reserve(marked + private_rows);
    auto* mutable_payload = const_cast<uint8_t*>(payload);
    for (size_t index = 0; index < private_rows; ++index) {
        const PersonnelD38Registration* source_row = table.GetPersonnelD38SourceRow(index);
        if (source_row == nullptr) {
            SetError(error, "D38 private row " + std::to_string(index) +
                                " has no registered source identity");
            if (!rollback()) {
                SetError(error, "D38 mortar support bind failed and its undo did not land");
            }
            return false;
        }
        MortarPayloadSource source;
        source.source_title = source_row->source_title;
        uint8_t* payload_row = mutable_payload + index * MORTAR_D38_PHYSICAL_ROW_BYTES +
                               (MORTAR_D38_PHYSICAL_ROW_BYTES - MORTAR_D38_PAYLOAD_BYTES);
        const uint32_t before = ReadU32(payload_row, MORTAR_D38_SUPPORT_OFFSET);
        std::string row_error;
        if (!BindD38SupportSlot(payload_row, MORTAR_D38_PAYLOAD_BYTES, source, &row_error)) {
            SetError(error, "D38 private row " + std::to_string(index) + " (" +
                                (source.source_title.empty() ? "(no title)" : source.source_title) +
                                "): " + row_error);
            if (!rollback()) {
                SetError(error, "D38 mortar support bind failed and its undo did not land");
            }
            return false;
        }
        const uint32_t after = ReadU32(payload_row, MORTAR_D38_SUPPORT_OFFSET);
        if (after != before) {
            D38Restore restore;
            restore.address = payload_row + MORTAR_D38_SUPPORT_OFFSET;
            restore.original = before;
            m_d38.push_back(restore);
        }
    }
    return true;
}

MortarProfileStats MortarProfileUnion::Stats() const {
    MortarProfileStats stats;
    stats.private_rows = m_rows.size();
    stats.union_rows = m_entries;
    stats.installed = m_installed;
    stats.refusal = m_refusal;
    for (const ProfileMeta& entry : m_rows) {
        for (const MortarAmmoBinding& binding : entry.ammo_bindings) {
            if (binding.native_host_row) {
                ++stats.native_ammo_bindings;
            } else if (m_prepared && binding.ammo_resolved) {
                ++stats.resolved_ammo_bindings;
            } else {
                ++stats.unresolved_ammo_bindings;
            }
        }
    }
    return stats;
}

const char* MortarProfileUnion::FaultText() const {
    switch (m_fault) {
    case MortarInstallFault::kNone: return "";
    case MortarInstallFault::kNotPreflighted: return "mortar install was not preflighted";
    case MortarInstallFault::kAlreadyActive: return "mortar install is already active";
    case MortarInstallFault::kSiteMismatch: return "mortar operand or bound site no longer matches";
    case MortarInstallFault::kBoundMismatch: return "mortar row-count bound no longer matches";
    case MortarInstallFault::kSpanMoved: return "canonical mortar span moved after preflight";
    case MortarInstallFault::kProtectFailed: return "mortar code protection change failed";
    case MortarInstallFault::kWriteFailed: return "mortar code write failed";
    case MortarInstallFault::kFlushFailed: return "mortar instruction flush failed";
    case MortarInstallFault::kRestoreWriteFailed: return "mortar restore write failed";
    case MortarInstallFault::kRestoreProtectFailed: return "mortar restore protection failed";
    case MortarInstallFault::kRestoreFlushFailed: return "mortar restore flush failed";
    case MortarInstallFault::kFinishNotRestored: return "mortar finish was called before restore";
    }
    return "mortar install fault";
}

bool MortarProfileUnion::HasRetainedTable() const {
    return m_phase == Phase::kApplied || m_phase == Phase::kApplyFailed ||
           m_phase == Phase::kRestored || m_phase == Phase::kRestoreFailed;
}

const uint8_t* MortarProfileUnion::GetInstalledProfileTable() const {
    return m_installed ? m_span : nullptr;
}

size_t MortarProfileUnion::GetInstalledProfileCount() const {
    return m_installed ? m_entries : 0;
}

bool MortarProfileUnion::PreflightInstall(uintptr_t host_base, std::string* error) {
    if (m_phase == Phase::kPreflight) {
        if (!UndoD38OutsidePause()) {
            m_fault = MortarInstallFault::kRestoreWriteFailed;
            m_phase = Phase::kRestoreFailed;
            m_refusal = "mortar preflight retry could not undo its D38 binds";
            SetError(error, m_refusal);
            return false;
        }
        ClearInstallScratch();
        m_phase = Phase::kIdle;
        m_noop = false;
    }
    if (m_phase != Phase::kIdle) {
        m_fault = MortarInstallFault::kAlreadyActive;
        SetError(error, FaultText());
        return false;
    }
    ClearInstallScratch();
    auto& canonical = CanonicalTables::Instance();
    if (m_rows.empty()) {
        const uint32_t planned = canonical.PlannedRowCount(TableId::kStationMortar);
        if (planned > MORTAR_PROFILE_NATIVE_ROWS) {
            m_refusal = "canonical mortar plan has private rows this module did not register";
            SetError(error, m_refusal);
            return false;
        }
    } else if (!m_prepared) {
        m_refusal = "mortar profile union rows were not prepared";
        SetError(error, m_refusal);
        return false;
    }
    if (!m_rows.empty()) {
        if (!host_base) {
            SetError(error, "host base is null");
            return false;
        }
        constexpr size_t kMortarProfileOperandSiteCount =
            sizeof(kMortarProfileOperandSites) / sizeof(kMortarProfileOperandSites[0]);
        if (kMortarProfileOperandSiteCount == 0 ||
            kMortarProfileOperandSiteCount > kOperandScratchCapacity ||
            kMortarProfileRowBoundSiteCount == 0 ||
            kMortarProfileRowBoundSiteCount > kBoundScratchCapacity) {
            m_refusal = "mortar captured site count exceeds the fixed scratch";
            SetError(error, m_refusal);
            return false;
        }
        if (m_entries > 0x7Fu) {
            m_refusal = "mortar row count does not fit the signed chart bound";
            SetError(error, m_refusal);
            return false;
        }
        MaterializeSpan span{};
        if (!canonical.SpanFor(TableId::kStationMortar, &span) || !span.bytes ||
            span.stride != MORTAR_PROFILE_STRIDE || span.generation == 0 ||
            span.private_row0 != MORTAR_PROFILE_NATIVE_ROWS ||
            span.rows < m_entries + 1 ||
            canonical.PlannedRowCount(TableId::kStationMortar) != m_entries) {
            m_refusal = "canonical mortar span is not the prepared partition";
            SetError(error, m_refusal);
            return false;
        }
        const size_t needed = (static_cast<size_t>(m_entries) + 1) * MORTAR_PROFILE_STRIDE;
        uint8_t* borrowed = canonical.BorrowPartition(TableId::kStationMortar, needed);
        if (!borrowed || borrowed != span.bytes ||
            !canonical.AddressInReservation(span.bytes) ||
            !canonical.NativePrefixInitialized(TableId::kStationMortar)) {
            m_refusal = "canonical mortar prefix was not materialized by the shared pass";
            SetError(error, m_refusal);
            return false;
        }
        uint32_t native_keys[MORTAR_PROFILE_NATIVE_ROWS]{};
        for (uint32_t i = 0; i < MORTAR_PROFILE_NATIVE_ROWS; ++i) {
            native_keys[i] = ReadU32(span.bytes, static_cast<size_t>(i) * MORTAR_PROFILE_STRIDE +
                                                     MORTAR_PROFILE_STREAM_KEY_OFFSET);
        }
        if (m_entries != MORTAR_PROFILE_NATIVE_ROWS + static_cast<uint32_t>(m_rows.size())) {
            m_refusal = "prepared mortar entry count is not the native prefix plus private rows";
            SetError(error, m_refusal);
            return false;
        }
        std::vector<uint8_t> row_seen(m_rows.size(), 0);
        const size_t live_bytes = static_cast<size_t>(m_entries) * MORTAR_PROFILE_STRIDE;
        for (const ProfileMeta& entry : m_rows) {
            if (!entry.handle.valid() || entry.handle.generation != span.generation ||
                entry.handle.row != entry.union_row ||
                entry.handle.row < MORTAR_PROFILE_NATIVE_ROWS ||
                entry.handle.row >= m_entries) {
                m_refusal = "prepared mortar handle does not name its canonical row";
                SetError(error, m_refusal);
                return false;
            }
            const uint32_t private_index = entry.handle.row - MORTAR_PROFILE_NATIVE_ROWS;
            if (private_index >= m_rows.size() || row_seen[private_index]) {
                m_refusal = "prepared mortar rows are not the dense private window";
                SetError(error, m_refusal);
                return false;
            }
            row_seen[private_index] = 1;
            const uint8_t* row = span.bytes +
                                 static_cast<size_t>(entry.handle.row) * MORTAR_PROFILE_STRIDE;
            if (ReadU32(row, MORTAR_PROFILE_SELF_ID_OFFSET) != entry.union_row ||
                ReadU32(row, MORTAR_PROFILE_STREAM_KEY_OFFSET) != entry.stream_key ||
                !NameIndexMatches(row, entry.host_name_index, error) ||
                !ListShapeMatches(row, entry.ammo_bindings, true, error)) {
                m_refusal = error && !error->empty()
                                ? *error
                                : "canonical mortar row identity does not match prepare";
                if (error && error->empty()) *error = m_refusal;
                return false;
            }
            uint32_t prior[1] = {entry.stream_key};
            if (!StreamKeyAccepted(entry.stream_key, native_keys, MORTAR_PROFILE_NATIVE_ROWS,
                                   prior, 0, error)) {
                m_refusal = error ? *error : "private mortar stream key was refused";
                return false;
            }
        }
        for (size_t i = 0; i < kMortarProfileOperandSiteCount; ++i) {
            const NativeTableOperandSite& site = kMortarProfileOperandSites[i];
            size_t mapped = 0;
            if (!site.instruction_size || site.instruction_size > 15 ||
                static_cast<size_t>(site.field_offset) + sizeof(uint32_t) > site.instruction_size ||
                !MapOperandDelta(site.physical_delta, live_bytes, &mapped)) {
                m_refusal = "mortar operand site does not map into the canonical span";
                SetError(error, m_refusal);
                return false;
            }
            const uintptr_t instruction = host_base + site.instruction_rva;
            const uintptr_t replacement = reinterpret_cast<uintptr_t>(span.bytes) + mapped;
            if (instruction < host_base || replacement > 0xFFFFFFFFu) {
                m_refusal = "mortar operand address does not fit a 32-bit immediate";
                SetError(error, m_refusal);
                return false;
            }
            OperandScratch& write = m_operands[m_operand_count++];
            write.instruction = reinterpret_cast<uint8_t*>(instruction);
            write.original = static_cast<uint32_t>(host_base + MORTAR_PROFILE_NATIVE_ROW0_RVA +
                                                   site.physical_delta);
            write.replacement = static_cast<uint32_t>(replacement);
            write.field_offset = site.field_offset;
            write.instruction_size = site.instruction_size;
            std::memcpy(write.instruction_bytes, site.instruction_bytes, site.instruction_size);
            if (!OperandStillOriginal(write)) {
                m_operand_count = 0;
                m_refusal = "mortar operand site bytes do not match the capture";
                SetError(error, m_refusal);
                AIO_LOG_ERROR("[MortarProfile] %s", m_refusal.c_str());
                return false;
            }
        }
        const int64_t relocation_delta =
            static_cast<int64_t>(host_base) - static_cast<int64_t>(kPreferredImageBase);
        for (size_t i = 0; i < kMortarProfileRowBoundSiteCount; ++i) {
            const NativeTableImmediateSite& site = kMortarProfileRowBoundSites[i];
            const size_t width = BoundWidthOf(site);
            const uintptr_t instruction = host_base + site.instruction_rva;
            if (!width || width > sizeof(uint32_t) || !site.instruction_size ||
                site.instruction_size > 15 ||
                static_cast<size_t>(site.field_offset) + width > site.instruction_size ||
                instruction < host_base) {
                m_refusal = "mortar row-count bound site is not a writable immediate";
                SetError(error, m_refusal);
                return false;
            }
            BoundScratch& write = m_bounds[m_bound_count++];
            write.instruction = reinterpret_cast<uint8_t*>(instruction);
            write.original = site.original_value;
            write.replacement = m_entries;
            write.field_offset = site.field_offset;
            write.width = static_cast<uint8_t>(width);
            write.instruction_size = site.instruction_size;
            std::memcpy(write.instruction_bytes, site.instruction_bytes, site.instruction_size);
            uint8_t observed[15]{};
            if (!ReadBytes(write.instruction, observed, write.instruction_size) ||
                !BoundBytesMatch(observed, site, width, relocation_delta)) {
                m_bound_count = 0;
                m_refusal = "mortar row-count bound bytes do not match the capture";
                SetError(error, m_refusal);
                AIO_LOG_ERROR("[MortarProfile] %s", m_refusal.c_str());
                return false;
            }
            uint32_t actual = 0;
            std::memcpy(&actual, observed + site.field_offset, width);
            if (actual != site.original_value) {
                m_bound_count = 0;
                m_refusal = "mortar row-count bound immediate is not the captured native count";
                SetError(error, m_refusal);
                return false;
            }
            write.original = actual;
        }
        if (!CapturePageSize()) {
            m_refusal = "mortar code page size is not a usable system page";
            SetError(error, m_refusal);
            return false;
        }
        for (size_t i = 0; i < m_operand_count; ++i) {
            if (!NoteCodePages(m_operands[i].instruction + m_operands[i].field_offset,
                               sizeof(uint32_t))) {
                m_refusal = "mortar operand field does not fit the shared page table";
                SetError(error, m_refusal);
                return false;
            }
        }
        for (size_t i = 0; i < m_bound_count; ++i) {
            const size_t width = m_bounds[i].width ? m_bounds[i].width : sizeof(uint32_t);
            if (!NoteCodePages(m_bounds[i].instruction + m_bounds[i].field_offset, width)) {
                m_refusal = "mortar bound field does not fit the shared page table";
                SetError(error, m_refusal);
                return false;
            }
        }
        if (m_page_count == 0) {
            m_refusal = "mortar code sites produced no shared page";
            SetError(error, m_refusal);
            return false;
        }
        m_host_base = host_base;
        m_span = span.bytes;
        m_span_generation = span.generation;
    }
    if (!RecordD38SupportBinds(error)) {
        if (!m_d38.empty()) {
            m_fault = MortarInstallFault::kRestoreWriteFailed;
            m_phase = Phase::kRestoreFailed;
            m_refusal = error && !error->empty() ? *error
                                                 : "D38 mortar support bind could not be undone";
        } else {
            ClearInstallScratch();
            m_phase = Phase::kIdle;
        }
        return false;
    }
    m_noop = m_rows.empty();
    m_fault = MortarInstallFault::kNone;
    m_phase = Phase::kPreflight;
    m_refusal.clear();
    if (error) error->clear();
    return true;
}

bool MortarProfileUnion::ApplyInstallPaused() {
    if (m_phase != Phase::kPreflight) {
        m_fault = m_phase == Phase::kIdle ? MortarInstallFault::kNotPreflighted
                                          : MortarInstallFault::kAlreadyActive;
        return false;
    }
    if (m_noop) {
        m_installed = false;
        m_fault = MortarInstallFault::kNone;
        m_phase = Phase::kNoop;
        return true;
    }
    MaterializeSpan span{};
    if (!CanonicalTables::Instance().SpanFor(TableId::kStationMortar, &span) ||
        span.bytes != m_span || span.generation != m_span_generation || !m_span) {
        m_fault = MortarInstallFault::kSpanMoved;
        m_phase = Phase::kApplyFailed;
        return false;
    }
    for (size_t i = 0; i < m_operand_count; ++i) {
        if (!OperandStillOriginal(m_operands[i])) {
            m_fault = MortarInstallFault::kSiteMismatch;
            m_phase = Phase::kApplyFailed;
            return false;
        }
    }
    for (size_t i = 0; i < m_bound_count; ++i) {
        if (!BoundStillOriginal(m_bounds[i], m_host_base)) {
            m_fault = MortarInstallFault::kBoundMismatch;
            m_phase = Phase::kApplyFailed;
            return false;
        }
    }
    if (m_page_count == 0 || !m_page_size) {
        m_fault = MortarInstallFault::kProtectFailed;
        m_phase = Phase::kApplyFailed;
        return false;
    }
    if (!OpenCodePages()) {
        SettleCodePages();
        m_fault = MortarInstallFault::kProtectFailed;
        m_phase = Phase::kApplyFailed;
        return false;
    }
    for (size_t i = 0; i < m_operand_count; ++i) {
        if (!OperandStillOriginal(m_operands[i])) {
            SettleCodePages();
            m_fault = MortarInstallFault::kSiteMismatch;
            m_phase = Phase::kApplyFailed;
            return false;
        }
    }
    for (size_t i = 0; i < m_bound_count; ++i) {
        if (!BoundStillOriginal(m_bounds[i], m_host_base)) {
            SettleCodePages();
            m_fault = MortarInstallFault::kBoundMismatch;
            m_phase = Phase::kApplyFailed;
            return false;
        }
    }
    bool write_ok = WriteOperandReplacements(m_operands, m_operand_count, &m_applied_operands);
    if (write_ok) {
        write_ok = WriteBoundReplacements(m_bounds, m_bound_count, &m_applied_bounds);
    }
    if (!write_ok) m_fault = MortarInstallFault::kWriteFailed;
    if (m_applied_operands || m_applied_bounds) {
        m_bytes_dirty = true;
        m_flush_owed = true;
        bool flushed = true;
        for (size_t i = 0; i < m_applied_operands; ++i) {
            if (!FlushSite(m_operands[i].instruction, m_operands[i].instruction_size)) flushed = false;
        }
        for (size_t i = 0; i < m_applied_bounds; ++i) {
            if (!FlushSite(m_bounds[i].instruction, m_bounds[i].instruction_size)) flushed = false;
        }
        if (flushed) m_flush_owed = false;
        else if (m_fault == MortarInstallFault::kNone) m_fault = MortarInstallFault::kFlushFailed;
    }
    if (!SettleCodePages() && m_fault == MortarInstallFault::kNone) {
        m_fault = MortarInstallFault::kProtectFailed;
    }
    if (!write_ok || m_flush_owed || CodePagesOwed()) {
        m_installed = false;
        m_phase = Phase::kApplyFailed;
        return false;
    }
    m_installed = true;
    m_fault = MortarInstallFault::kNone;
    m_phase = Phase::kApplied;
    return true;
}

bool MortarProfileUnion::RestoreInstallPaused() {
    if (m_phase == Phase::kRestored) {
        if (CodePagesOwed() || m_flush_owed) {
            m_fault = MortarInstallFault::kRestoreProtectFailed;
            m_phase = Phase::kRestoreFailed;
            return false;
        }
        m_fault = MortarInstallFault::kNone;
        return true;
    }
    if (m_phase == Phase::kIdle) {
        m_fault = MortarInstallFault::kNotPreflighted;
        return false;
    }
    if (m_phase != Phase::kPreflight && m_phase != Phase::kNoop &&
        m_phase != Phase::kApplied && m_phase != Phase::kApplyFailed &&
        m_phase != Phase::kRestoreFailed) {
        m_fault = MortarInstallFault::kNotPreflighted;
        return false;
    }
    bool byte_ok = true;
    const bool need_bytes = m_applied_operands != 0 || m_applied_bounds != 0 || m_bytes_dirty;
    if (need_bytes) {
        if (m_page_count == 0 || !m_page_size || !OpenCodePages()) {
            byte_ok = false;
            m_fault = MortarInstallFault::kRestoreProtectFailed;
        } else {
            if (m_applied_operands || m_applied_bounds) m_flush_owed = true;
            if (m_applied_bounds && !RestoreBoundBytes(m_bounds, m_applied_bounds)) {
                byte_ok = false;
                m_fault = MortarInstallFault::kRestoreWriteFailed;
            }
            if (byte_ok && m_applied_operands &&
                !RestoreOperandBytes(m_operands, m_applied_operands)) {
                byte_ok = false;
                m_fault = MortarInstallFault::kRestoreWriteFailed;
            }
        }
    }
    if (m_flush_owed) {
        bool flushed = true;
        for (size_t i = 0; i < m_applied_operands; ++i) {
            if (!FlushSite(m_operands[i].instruction, m_operands[i].instruction_size)) {
                flushed = false;
            }
        }
        for (size_t i = 0; i < m_applied_bounds; ++i) {
            if (!FlushSite(m_bounds[i].instruction, m_bounds[i].instruction_size)) flushed = false;
        }
        if (flushed) m_flush_owed = false;
        else {
            byte_ok = false;
            m_fault = MortarInstallFault::kRestoreFlushFailed;
        }
    }
    if (!SettleCodePages()) {
        byte_ok = false;
        if (m_fault == MortarInstallFault::kNone) {
            m_fault = MortarInstallFault::kRestoreProtectFailed;
        }
    }
    if (!RestoreD38Bytes(m_d38.data(), m_d38.size())) {
        byte_ok = false;
        m_fault = MortarInstallFault::kRestoreWriteFailed;
    }
    m_installed = false;
    if (!byte_ok || m_flush_owed || CodePagesOwed()) {
        m_phase = Phase::kRestoreFailed;
        return false;
    }
    m_bytes_dirty = false;
    m_fault = MortarInstallFault::kNone;
    m_phase = Phase::kRestored;
    return true;
}

bool MortarProfileUnion::FinishRestore() {
    if (m_phase != Phase::kRestored || CodePagesOwed() || m_flush_owed) {
        m_fault = MortarInstallFault::kFinishNotRestored;
        return false;
    }
    m_installed = false;
    m_noop = false;
    m_fault = MortarInstallFault::kNone;
    ClearInstallScratch();
    m_phase = Phase::kIdle;
    return true;
}

}  // namespace aio
