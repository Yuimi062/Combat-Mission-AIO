#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <cstring>
#include <string>

#include "aio_sound_private.h"
#include "canonical_tables.h"
#include "grenade_class5_pool_sites.generated.h"
#include "grenade_class5_pool_union.h"
#include "log.h"

static_assert(sizeof(void*) == 4, "Grenade class-5 pool operands require CMSF2 x86");

namespace aio {
static_assert(GRENADE_CLASS5_SOUND_MAX_ID < kPrivateSoundIdBase,
              "the private sound id base must sit above the native host cap");
static_assert(kPrivateSoundIdLimit == kPrivateSoundIdBase + kPrivateSoundIdSpan,
              "the private sound domain limit is base + span");

namespace {

constexpr size_t kMaxConsumerRowOffset =
    static_cast<size_t>(0xFFFFFFFFu) / GRENADE_CLASS5_POOL_STRIDE;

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

uint32_t HashPoolRow(const GrenadeClass5PoolSourceRow& row) {
    uint32_t hash = 2166136261u;
    hash = MixBytes(hash, row.row, sizeof(row.row));
    hash = MixBytes(hash, &row.pack_ordinal, sizeof(row.pack_ordinal));
    hash = MixBytes(hash, &row.source_pool_index, sizeof(row.source_pool_index));
    hash = MixBytes(hash, &row.source_grenade_id, sizeof(row.source_grenade_id));
    hash = MixBytes(hash, &row.declared_union_pool_row, sizeof(row.declared_union_pool_row));
    hash = MixBytes(hash, &row.host_sound_id, sizeof(row.host_sound_id));
    hash = MixBytes(hash, &row.private_definition_id, sizeof(row.private_definition_id));
    hash = MixBytes(hash, row.sound_status.data(), row.sound_status.size());
    return MixBytes(hash, row.sound_name.data(), row.sound_name.size());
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

GrenadeClass5PoolUnion& GrenadeClass5PoolUnion::Instance() {
    static GrenadeClass5PoolUnion instance;
    return instance;
}

void GrenadeClass5PoolUnion::ClearInstallScratch() {
    std::memset(m_sites, 0, sizeof(m_sites));
    std::memset(m_pages, 0, sizeof(m_pages));
    m_site_count = 0;
    m_page_count = 0;
    m_host_base = 0;
    m_page_size = 0;
    m_span_generation = 0;
    m_span = nullptr;
    m_noop = false;
}

bool GrenadeClass5PoolUnion::DebtOutstanding() const {
    for (size_t i = 0; i < m_site_count; ++i) {
        if (m_sites[i].attempted && !m_sites[i].restored) return true;
        if (m_sites[i].flush_owed) return true;
    }
    for (size_t i = 0; i < m_page_count; ++i) {
        if (m_pages[i].changed && !m_pages[i].restored) return true;
    }
    return false;
}

bool GrenadeClass5PoolUnion::OpenPage(PageRecord& page) {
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

bool GrenadeClass5PoolUnion::OpenRange(uintptr_t address, size_t bytes) {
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

bool GrenadeClass5PoolUnion::SettlePage(PageRecord& page) {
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

bool GrenadeClass5PoolUnion::HasRetainedTable() const {
    if (DebtOutstanding()) return true;
    return m_phase == Phase::kPreflight || m_phase == Phase::kApplied ||
           m_phase == Phase::kApplyFailed || m_phase == Phase::kRestoreFailed ||
           m_phase == Phase::kRestored;
}

void GrenadeClass5PoolUnion::Reset() {
    if (HasRetainedTable() || m_installed) {
        if (m_phase == Phase::kRestoreFailed) {
            CanonicalTables::Instance().RetainAfterRestoreFailure();
        }
        return;
    }
    ClearInstallScratch();
    m_phase = Phase::kIdle;
    m_fault = GrenadeClass5InstallFault::kNone;
    m_installed = false;
    m_rows.clear();
    m_bindings.clear();
    m_entry_count = 0;
    m_prepared = false;
}

bool GrenadeClass5PoolUnion::AddPoolRow(const GrenadeClass5PoolSourceRow& row, std::string* error) {
    if (m_installed || DebtOutstanding()) {
        if (error) *error = "class-5 pool operands are still installed";
        return false;
    }
    if (row.source_title.empty()) {
        if (error) *error = "class-5 pool row has no source title";
        return false;
    }
    if (row.pack_ordinal == kUnsetPackOrdinal) {
        if (error) *error = "class-5 pool row has no pack ordinal";
        return false;
    }
    if (row.source_grenade_id == 0) {
        if (error) *error = "class-5 pool row has no Grenade identity (0 is the sentinel)";
        return false;
    }
    const uint32_t reference = GRENADE_ROW_REFERENCE_BASE | row.source_grenade_id;
    if (ReadU32(row.row, GRENADE_CLASS5_POOL_KEY_OFFSET) != reference) {
        if (error) {
            *error = "class-5 pool row " + row.source_title + ":" +
                     std::to_string(row.source_pool_index) +
                     " does not carry the 0x48000000|source_grenade_id tag at +0x00";
        }
        return false;
    }
    const uint32_t row_sound_id = ReadU32(row.row, GRENADE_CLASS5_POOL_SOUND_ID_OFFSET);
    if (row.sound_status == "resolved_sound_identity") {
        if (row.host_sound_id == 0 || row.host_sound_id > GRENADE_CLASS5_SOUND_MAX_ID ||
            row.source_sound_id == 0 || row.sound_name.empty() || row_sound_id != row.host_sound_id) {
            if (error) {
                *error = "class-5 pool row " + row.source_title + ":" +
                         std::to_string(row.source_pool_index) +
                         " does not carry its resolved host sound id at +0x28";
            }
            return false;
        }
    } else if (row.sound_status == "silent_no_sound") {
        if (row.host_sound_id != 0 || row.source_sound_id != 0 || row_sound_id != 0) {
            if (error) {
                *error = "class-5 pool row " + row.source_title + ":" +
                         std::to_string(row.source_pool_index) +
                         " claims the no-sound sentinel but does not carry zero";
            }
            return false;
        }
    } else if (row.sound_status == "resolved_private_sound_identity") {
        if (row.source_sound_id == 0 || row.sound_name.empty() || row.host_sound_id != 0 ||
            row.private_definition_id == 0 || row.private_definition_name.empty() ||
            row.source_sound_id >= kPrivateSoundIdSpan) {
            if (error) {
                *error = "class-5 pool row " + row.source_title + ":" +
                         std::to_string(row.source_pool_index) +
                         " has an incomplete private sound identity";
            }
            return false;
        }
        const uint32_t private_id = kPrivateSoundIdBase + row.source_sound_id;
        if (row.private_definition_id != private_id || row_sound_id != private_id) {
            if (error) {
                *error = "class-5 pool row " + row.source_title + ":" +
                         std::to_string(row.source_pool_index) +
                         " does not carry the derived private sound id " +
                         std::to_string(private_id);
            }
            return false;
        }
        PrivateSoundDefinition definition{};
        if (!FindPrivateSoundDefinition(private_id, &definition) || definition.name == nullptr ||
            row.private_definition_name != definition.name) {
            if (error) {
                *error = "class-5 pool row " + row.source_title + ":" +
                         std::to_string(row.source_pool_index) +
                         " names private definition " + std::to_string(private_id) +
                         " (" + row.private_definition_name +
                         ") that the sound module registry does not hold under that name";
            }
            return false;
        }
    } else {
        if (error) {
            *error = "class-5 pool row " + row.source_title + ":" +
                     std::to_string(row.source_pool_index) +
                     " has no resolved sound identity (the +0x28 source id must be mapped by "
                     "definition name, not copied)";
        }
        return false;
    }

    const uint32_t hash = HashPoolRow(row);
    for (const auto& existing : m_rows) {
        if (existing.source_title != row.source_title ||
            existing.source_pool_index != row.source_pool_index) {
            continue;
        }
        const bool same = existing.pack_ordinal == row.pack_ordinal &&
                          existing.source_grenade_id == row.source_grenade_id &&
                          existing.declared_union_pool_row == row.declared_union_pool_row &&
                          existing.content_hash == hash &&
                          existing.sound_status == row.sound_status &&
                          existing.host_sound_id == row.host_sound_id &&
                          existing.source_sound_id == row.source_sound_id &&
                          existing.private_definition_id == row.private_definition_id;
        if (same) return true;
        if (error) {
            *error = "class-5 pool row " + row.source_title + ":" +
                     std::to_string(row.source_pool_index) +
                     " is registered twice with different content";
        }
        return false;
    }
    if (m_prepared) {
        if (error) *error = "class-5 pool row arrived after preparation";
        return false;
    }
    PoolMeta meta;
    meta.source_title = row.source_title;
    meta.pack_ordinal = row.pack_ordinal;
    meta.source_pool_index = row.source_pool_index;
    meta.source_grenade_id = row.source_grenade_id;
    meta.declared_union_pool_row = row.declared_union_pool_row;
    meta.content_hash = hash;
    meta.sound_status = row.sound_status;
    meta.sound_name = row.sound_name;
    meta.source_sound_id = row.source_sound_id;
    meta.host_sound_id = row.host_sound_id;
    meta.private_definition_id = row.private_definition_id;
    meta.private_definition_name = row.private_definition_name;
    m_rows.push_back(std::move(meta));
    return true;
}

bool GrenadeClass5PoolUnion::AddDescriptorBinding(
        const GrenadeClass5PoolDescriptorBinding& binding, std::string* error) {
    if (m_installed || DebtOutstanding()) {
        if (error) *error = "class-5 pool operands are still installed";
        return false;
    }
    if (binding.source_title.empty()) {
        if (error) *error = "class-5 descriptor binding has no source title";
        return false;
    }
    if (binding.source_descriptor_id == 0) {
        if (error) *error = "class-5 descriptor binding has no source descriptor id";
        return false;
    }
    for (const auto& existing : m_bindings) {
        if (existing.source_title == binding.source_title &&
            existing.source_descriptor_id == binding.source_descriptor_id) {
            if (existing.source_pool_index == binding.source_pool_index &&
                existing.declared_union_pool_row == binding.declared_union_pool_row) {
                return true;
            }
            if (error) {
                *error = "class-5 descriptor " + binding.source_title + ":" +
                         std::to_string(binding.source_descriptor_id) +
                         " is bound twice with different pool rows";
            }
            return false;
        }
    }
    if (m_prepared) {
        if (error) *error = "class-5 descriptor binding arrived after preparation";
        return false;
    }
    m_bindings.push_back(binding);
    return true;
}

bool GrenadeClass5PoolUnion::PreparePoolRows(std::string* error) {
    if (m_prepared) return true;
    if (m_installed || DebtOutstanding()) {
        if (error) *error = "class-5 pool operands are still installed";
        return false;
    }
    if (m_rows.empty()) {
        if (!m_bindings.empty()) {
            if (error) {
                *error = std::to_string(m_bindings.size()) +
                         " class-5 descriptor binding(s) reference no registered pool row";
            }
            return false;
        }
        m_prepared = true;
        m_entry_count = 0;
        return true;
    }
    if (m_rows.size() > kMaxConsumerRowOffset - GRENADE_CLASS5_POOL_NATIVE_ROWS) {
        if (error) *error = "class-5 pool rows exceed the 32-bit consumer offset";
        return false;
    }

    MaterializeSpan span{};
    if (!CanonicalTables::Instance().SpanFor(TableId::kGrenadeClass5Pool, &span) ||
        span.bytes == nullptr || span.stride != GRENADE_CLASS5_POOL_STRIDE ||
        span.private_row0 != GRENADE_CLASS5_POOL_NATIVE_ROWS ||
        span.private_rows != m_rows.size() ||
        !CanonicalTables::Instance().NativePrefixInitialized(TableId::kGrenadeClass5Pool)) {
        if (error) *error = "canonical class-5 pool span is not the prepared union";
        return false;
    }

    for (auto& row : m_rows) {
        RowHandle handle{};
        if (!CanonicalTables::Instance().Resolve(TableId::kGrenadeClass5Pool, row.pack_ordinal,
                                                 row.source_pool_index, &handle) ||
            !handle.valid() ||
            handle.table_id != static_cast<uint32_t>(TableId::kGrenadeClass5Pool) ||
            handle.generation != CanonicalTables::Instance().Generation() ||
            handle.row < GRENADE_CLASS5_POOL_NATIVE_ROWS ||
            handle.row != row.declared_union_pool_row) {
            if (error) {
                *error = "class-5 pool row " + row.source_title + ":" +
                         std::to_string(row.source_pool_index) +
                         " declared union row " + std::to_string(row.declared_union_pool_row) +
                         " is not the canonical row for its pack ordinal";
            }
            return false;
        }
        uint32_t grenade_row = 0;
        if (!GrenadeTableUnion::Instance().ResolveInstalledRow(row.source_title, row.source_grenade_id,
                                                               grenade_row)) {
            if (error) {
                *error = "class-5 pool row " + row.source_title + ":" +
                         std::to_string(row.source_pool_index) +
                         " names Grenade " + std::to_string(row.source_grenade_id) +
                         " that the Grenade union has not prepared";
            }
            return false;
        }
        if (static_cast<size_t>(handle.row) >=
            static_cast<size_t>(span.private_row0) + span.private_rows) {
            if (error) *error = "canonical class-5 pool row is outside the prepared span";
            return false;
        }
        uint8_t* dst = span.bytes + static_cast<size_t>(handle.row) * GRENADE_CLASS5_POOL_STRIDE;
        const uint32_t at0 = ReadU32(dst, 0);
        const uint32_t at4 = ReadU32(dst, 4);
        const uint32_t pad = ReadU32(dst, GRENADE_CLASS5_POOL_ROW_BYTES);
        if (at0 == grenade_row && pad == 0) {
            // Already converted in this span. Identity is checked below.
        } else if (at0 == row.declared_union_pool_row &&
                   (at4 & 0xFF000000u) == GRENADE_ROW_REFERENCE_BASE &&
                   (at4 & GRENADE_ROW_REFERENCE_MASK) == row.source_grenade_id) {
            std::memmove(dst, dst + sizeof(uint32_t), GRENADE_CLASS5_POOL_ROW_BYTES);
            WriteU32(dst, 0, grenade_row);
            WriteU32(dst, GRENADE_CLASS5_POOL_ROW_BYTES, 0);
        } else {
            if (error) {
                *error = "class-5 pool row " + row.source_title + ":" +
                         std::to_string(row.source_pool_index) +
                         " is neither the physical file record nor the converted logical row";
            }
            return false;
        }
        uint32_t expect_sound = 0;
        if (row.sound_status == "resolved_sound_identity") expect_sound = row.host_sound_id;
        else if (row.sound_status == "resolved_private_sound_identity") {
            expect_sound = row.private_definition_id;
        }
        if (ReadU32(dst, GRENADE_CLASS5_POOL_SOUND_ID_OFFSET) != expect_sound) {
            if (error) *error = "class-5 pool span sound id does not match the registered identity";
            return false;
        }
        row.handle = handle;
        row.union_pool_row = handle.row;
        row.grenade_row = grenade_row;
    }

    for (const auto& binding : m_bindings) {
        uint32_t union_row = 0;
        bool found = false;
        for (const auto& row : m_rows) {
            if (row.source_title == binding.source_title &&
                row.source_pool_index == binding.source_pool_index) {
                union_row = row.union_pool_row;
                found = true;
                break;
            }
        }
        if (!found || binding.declared_union_pool_row != union_row) {
            if (error) {
                *error = "class-5 descriptor " + binding.source_title + ":" +
                         std::to_string(binding.source_descriptor_id) +
                         " declares pool row " + std::to_string(binding.declared_union_pool_row) +
                         " that is not the canonical row";
            }
            return false;
        }
    }

    m_entry_count = span.private_row0 + span.private_rows;
    m_prepared = true;
    AIO_LOG_INFO("[GrenadeClass5Pool] %zu private row(s) prepared in the canonical pool",
                 m_rows.size());
    return true;
}

bool GrenadeClass5PoolUnion::ResolvePoolRow(const std::string& source_title,
                                            uint32_t source_pool_index,
                                            uint32_t& union_pool_row) const {
    for (const auto& row : m_rows) {
        if (row.source_title == source_title && row.source_pool_index == source_pool_index) {
            union_pool_row = row.union_pool_row;
            return m_prepared;
        }
    }
    return false;
}

bool GrenadeClass5PoolUnion::ResolveDescriptorPoolRow(const std::string& source_title,
                                                      uint32_t source_descriptor_id,
                                                      uint32_t& union_pool_row) const {
    for (const auto& binding : m_bindings) {
        if (binding.source_title == source_title &&
            binding.source_descriptor_id == source_descriptor_id) {
            if (!m_prepared) return false;
            union_pool_row = binding.declared_union_pool_row;
            return true;
        }
    }
    return false;
}

bool GrenadeClass5PoolUnion::GetPreparedRow(const std::string& source_title,
                                            uint32_t source_pool_index,
                                            GrenadeClass5PoolPreparedRow& row) const {
    for (const auto& entry : m_rows) {
        if (entry.source_title == source_title && entry.source_pool_index == source_pool_index) {
            row.source_title = entry.source_title;
            row.source_pool_index = entry.source_pool_index;
            row.union_pool_row = entry.union_pool_row;
            row.grenade_row = entry.grenade_row;
            return m_prepared;
        }
    }
    return false;
}

bool GrenadeClass5PoolUnion::BindStationDescriptorPayload(const std::string& source_title,
                                                          uint8_t* payload, size_t payload_bytes,
                                                          std::string* error) const {
    if (!payload || payload_bytes < 0x12) {
        if (error) *error = "class-5 station payload is too short for its pool dword";
        return false;
    }
    if (source_title.empty()) {
        if (error) {
            *error = "class-5 station payload has no source title; the tag 0x4E000000|id "
                     "does not carry the title that owns the pool row";
        }
        return false;
    }
    uint32_t value = 0;
    std::memcpy(&value, payload + 0x0E, sizeof(value));
    if (value < GRENADE_CLASS5_POOL_NATIVE_ROWS) return true;
    if (m_prepared) {
        for (const auto& row : m_rows) {
            if (row.source_title == source_title && value == row.union_pool_row) return true;
        }
    }
    if ((value & ~GRENADE_CLASS5_POOL_REFERENCE_MASK) != GRENADE_CLASS5_POOL_REFERENCE_BASE) {
        if (error) {
            *error = "class-5 station payload dword " + std::to_string(value) +
                     " is neither a native pool index nor a 0x4E000000|source_pool_index tag";
        }
        return false;
    }
    const uint32_t source_pool_index = value & GRENADE_CLASS5_POOL_REFERENCE_MASK;
    uint32_t union_pool_row = 0;
    if (!ResolvePoolRow(source_title, source_pool_index, union_pool_row)) {
        if (error) {
            *error = "class-5 station payload names source pool row " +
                     std::to_string(source_pool_index) + " of " + source_title +
                     ", which this load does not install";
        }
        return false;
    }
    std::memcpy(payload + 0x0E, &union_pool_row, sizeof(union_pool_row));
    return true;
}

GrenadeClass5PoolStats GrenadeClass5PoolUnion::Stats() const {
    GrenadeClass5PoolStats stats;
    stats.private_rows = m_rows.size();
    stats.descriptor_bindings = m_bindings.size();
    stats.native_rows = GRENADE_CLASS5_POOL_NATIVE_ROWS;
    stats.union_rows = m_entry_count;
    stats.prepared = m_prepared;
    stats.installed = m_installed;
    return stats;
}

bool GrenadeClass5PoolUnion::PreflightInstall(uintptr_t host_base, std::string* error) {
    static_assert(sizeof(kGrenadeClass5PoolOperandSites) /
                          sizeof(kGrenadeClass5PoolOperandSites[0]) <=
                      kSiteCapacity,
                  "class-5 site record is smaller than the captured set");
    if (m_phase == Phase::kPreflight && m_host_base == host_base && !m_noop) return true;
    if (m_phase == Phase::kNoop && m_rows.empty()) return true;
    if (m_phase != Phase::kIdle) {
        m_fault = GrenadeClass5InstallFault::kAlreadyActive;
        if (error) *error = "class-5 pool operand install is already active";
        return false;
    }
    if (m_rows.empty()) {
        m_noop = true;
        m_phase = Phase::kNoop;
        m_fault = GrenadeClass5InstallFault::kNone;
        if (error) error->clear();
        return true;
    }
    if (!m_prepared) {
        if (error) *error = "class-5 pool rows were not prepared";
        return false;
    }
    if (!host_base) {
        if (error) *error = "host base is null";
        return false;
    }
    for (const auto& row : m_rows) {
        if (row.sound_status == "resolved_private_sound_identity") {
            PrivateSoundDefinition definition{};
            if (!FindPrivateSoundDefinition(row.private_definition_id, &definition) ||
                definition.name == nullptr || row.private_definition_name != definition.name) {
                if (error) {
                    *error = "class-5 pool row " + row.source_title + ":" +
                             std::to_string(row.source_pool_index) +
                             " names private sound definition " +
                             std::to_string(row.private_definition_id) +
                             " that is no longer registered";
                }
                return false;
            }
            continue;
        }
        if (row.host_sound_id == 0) continue;
        const uint8_t* name_address = reinterpret_cast<const uint8_t*>(
            host_base + GRENADE_CLASS5_SOUND_TABLE_RVA +
            static_cast<size_t>(row.host_sound_id) * GRENADE_CLASS5_SOUND_ENTRY_STRIDE);
        char actual_name[64]{};
        if (!ReadBytes(name_address, actual_name, sizeof(actual_name) - 1)) {
            if (error) {
                *error = "cannot read the host sound definition " +
                         std::to_string(row.host_sound_id) + " for pool row " + row.source_title +
                         ":" + std::to_string(row.source_pool_index);
            }
            return false;
        }
        if (row.sound_name.empty() || std::strlen(actual_name) != row.sound_name.size() ||
            std::memcmp(actual_name, row.sound_name.data(), row.sound_name.size()) != 0) {
            if (error) {
                *error = "host sound definition " + std::to_string(row.host_sound_id) +
                         " is not the document name for pool row " + row.source_title + ":" +
                         std::to_string(row.source_pool_index);
            }
            return false;
        }
    }

    MaterializeSpan span{};
    if (!CanonicalTables::Instance().SpanFor(TableId::kGrenadeClass5Pool, &span) ||
        span.bytes == nullptr || span.generation != CanonicalTables::Instance().Generation() ||
        span.private_row0 + span.private_rows != m_entry_count) {
        if (error) *error = "canonical class-5 pool span moved before operand preflight";
        return false;
    }
    SYSTEM_INFO info{};
    GetSystemInfo(&info);
    if (info.dwPageSize == 0 || (info.dwPageSize & (info.dwPageSize - 1)) != 0) {
        if (error) *error = "host page size is not usable";
        return false;
    }
    m_page_size = info.dwPageSize;
    m_host_base = host_base;
    m_span_generation = span.generation;
    m_span = span.bytes;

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

    const size_t valid_bytes = static_cast<size_t>(m_entry_count) * GRENADE_CLASS5_POOL_STRIDE;
    for (const auto& site : kGrenadeClass5PoolOperandSites) {
        if (m_site_count >= kSiteCapacity || site.instruction_size == 0 ||
            site.instruction_size > 15 ||
            site.field_offset + sizeof(uint32_t) > site.instruction_size ||
            site.physical_delta >= GRENADE_CLASS5_POOL_STRIDE ||
            static_cast<size_t>(site.physical_delta) + sizeof(uint32_t) > valid_bytes) {
            ClearInstallScratch();
            m_phase = Phase::kIdle;
            m_fault = GrenadeClass5InstallFault::kSiteMismatch;
            if (error) *error = "class-5 pool operand is outside one consumer row";
            return false;
        }
        SiteRecord& recorded = m_sites[m_site_count];
        recorded.instruction = reinterpret_cast<uint8_t*>(host_base + site.instruction_rva);
        recorded.field_offset = site.field_offset;
        recorded.instruction_size = site.instruction_size;
        std::memcpy(recorded.instruction_bytes, site.instruction_bytes, site.instruction_size);
        recorded.original =
            static_cast<uint32_t>(host_base + GRENADE_CLASS5_POOL_NATIVE_RVA) + site.physical_delta;
        recorded.replacement = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(m_span) +
                                                     site.physical_delta);
        if (!ImmediateMatches(recorded.instruction, recorded.field_offset, recorded.instruction_size,
                              recorded.instruction_bytes, recorded.original) ||
            !note_page(reinterpret_cast<uintptr_t>(recorded.instruction + recorded.field_offset),
                       sizeof(uint32_t))) {
            ClearInstallScratch();
            m_phase = Phase::kIdle;
            m_fault = GrenadeClass5InstallFault::kSiteMismatch;
            if (error) *error = "native class-5 pool signature mismatch; no operand changed";
            AIO_LOG_ERROR("[GrenadeClass5Pool] operand preflight mismatch at RVA 0x%08X",
                          site.instruction_rva);
            return false;
        }
        ++m_site_count;
    }
    m_fault = GrenadeClass5InstallFault::kNone;
    m_phase = Phase::kPreflight;
    return true;
}

bool GrenadeClass5PoolUnion::ApplyInstallPaused() {
    if (m_phase == Phase::kNoop) return true;
    if (m_phase == Phase::kApplied) {
        m_fault = GrenadeClass5InstallFault::kAlreadyActive;
        return false;
    }
    if (m_phase != Phase::kPreflight || m_noop) {
        m_fault = GrenadeClass5InstallFault::kNotPreflighted;
        return false;
    }
    MaterializeSpan span{};
    if (!CanonicalTables::Instance().SpanFor(TableId::kGrenadeClass5Pool, &span) ||
        span.bytes != m_span || span.generation != m_span_generation) {
        m_fault = GrenadeClass5InstallFault::kSpanMoved;
        return false;
    }
    auto settle_opened = [this]() {
        for (size_t n = m_page_count; n > 0; --n) SettlePage(m_pages[n - 1]);
    };
    auto fail = [&](GrenadeClass5InstallFault fault) {
        settle_opened();
        m_installed = false;
        m_fault = fault;
        m_phase = Phase::kApplyFailed;
        return false;
    };
    for (size_t i = 0; i < m_page_count; ++i) {
        if (!OpenPage(m_pages[i])) return fail(GrenadeClass5InstallFault::kProtectFailed);
    }
    for (size_t i = 0; i < m_site_count; ++i) {
        SiteRecord& site = m_sites[i];
        if (!ImmediateMatches(site.instruction, site.field_offset, site.instruction_size,
                              site.instruction_bytes, site.original)) {
            return fail(GrenadeClass5InstallFault::kSiteMismatch);
        }
    }
    for (size_t i = 0; i < m_site_count; ++i) {
        SiteRecord& site = m_sites[i];
        site.attempted = 1;
        site.flush_owed = 1;
        if (!WriteBytesGuarded(site.instruction + site.field_offset, &site.replacement,
                               sizeof(site.replacement))) {
            return fail(GrenadeClass5InstallFault::kWriteFailed);
        }
        site.written = 1;
        if (!FlushSite(site.instruction, site.instruction_size)) {
            return fail(GrenadeClass5InstallFault::kFlushFailed);
        }
        site.flush_owed = 0;
    }
    settle_opened();
    for (size_t i = 0; i < m_page_count; ++i) {
        if (m_pages[i].changed && !m_pages[i].restored) {
            return fail(GrenadeClass5InstallFault::kProtectFailed);
        }
    }
    m_installed = true;
    m_fault = GrenadeClass5InstallFault::kNone;
    m_phase = Phase::kApplied;
    return true;
}

bool GrenadeClass5PoolUnion::RestoreInstallPaused() {
    if (m_phase == Phase::kNoop || m_phase == Phase::kIdle) return true;
    if (m_phase == Phase::kRestored && !DebtOutstanding()) return true;
    if (m_phase != Phase::kPreflight && m_phase != Phase::kApplied &&
        m_phase != Phase::kApplyFailed && m_phase != Phase::kRestoreFailed &&
        m_phase != Phase::kRestored) {
        m_fault = GrenadeClass5InstallFault::kNotPreflighted;
        return false;
    }
    m_installed = false;
    GrenadeClass5InstallFault fault = GrenadeClass5InstallFault::kNone;
    auto note = [&](GrenadeClass5InstallFault next) {
        if (fault == GrenadeClass5InstallFault::kNone) fault = next;
    };
    for (size_t n = m_site_count; n > 0; --n) {
        SiteRecord& site = m_sites[n - 1];
        if (site.attempted && !site.restored) {
            site.flush_owed = 1;
            if (site.instruction == nullptr ||
                !OpenRange(reinterpret_cast<uintptr_t>(site.instruction + site.field_offset),
                           sizeof(site.original)) ||
                !WriteBytesGuarded(site.instruction + site.field_offset, &site.original,
                                   sizeof(site.original))) {
                note(GrenadeClass5InstallFault::kRestoreWriteFailed);
            } else {
                site.restored = 1;
            }
        }
        if (site.flush_owed) {
            if (site.instruction != nullptr && FlushSite(site.instruction, site.instruction_size)) {
                site.flush_owed = 0;
            } else {
                note(GrenadeClass5InstallFault::kRestoreFlushFailed);
            }
        }
    }
    for (size_t n = m_page_count; n > 0; --n) {
        if (!SettlePage(m_pages[n - 1])) note(GrenadeClass5InstallFault::kRestoreProtectFailed);
    }
    if (fault != GrenadeClass5InstallFault::kNone || DebtOutstanding()) {
        m_fault = fault != GrenadeClass5InstallFault::kNone
                      ? fault
                      : GrenadeClass5InstallFault::kRestoreWriteFailed;
        m_phase = Phase::kRestoreFailed;
        CanonicalTables::Instance().RetainAfterRestoreFailure();
        return false;
    }
    m_fault = GrenadeClass5InstallFault::kNone;
    m_phase = Phase::kRestored;
    return true;
}

bool GrenadeClass5PoolUnion::FinishRestore() {
    if (m_phase == Phase::kIdle || m_phase == Phase::kNoop) {
        ClearInstallScratch();
        m_phase = Phase::kIdle;
        m_installed = false;
        m_fault = GrenadeClass5InstallFault::kNone;
        return true;
    }
    if (m_phase != Phase::kRestored || DebtOutstanding()) {
        m_fault = GrenadeClass5InstallFault::kFinishNotRestored;
        return false;
    }
    ClearInstallScratch();
    m_phase = Phase::kIdle;
    m_installed = false;
    m_fault = GrenadeClass5InstallFault::kNone;
    return true;
}

const uint8_t* GrenadeClass5PoolUnion::GetInstalledPoolTable() const {
    return m_installed ? m_span : nullptr;
}
size_t GrenadeClass5PoolUnion::GetInstalledPoolRowCount() const {
    return m_installed ? m_entry_count : 0;
}

}  // namespace aio
