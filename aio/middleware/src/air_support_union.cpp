// Class-specific merged-table installer for the CMSF2 air-support family.
// See air_support_union.h for the table geometry and the pause contract.
#include "air_support_union.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstring>
#include <limits>

#include "air_support_sites.generated.h"
#include "canonical_tables.h"
#include "log.h"

namespace aio {
namespace {

constexpr uintptr_t kPreferredBase = 0x400000;
constexpr uint32_t kSignedImm8Max = 0x7F;
constexpr uint8_t kKindOperand = 1;
constexpr uint8_t kKindImmediate = 2;
constexpr size_t kWindow = 0;
constexpr size_t kWeapon = 1;
constexpr size_t kAircraft = 2;

constexpr uintptr_t kAircraftRow0Rva = 0x00B74A70 - kPreferredBase;
constexpr uintptr_t kWindowRow0Rva = 0x00B74350 - kPreferredBase;
constexpr uintptr_t kWeaponRow0Rva = 0x00E3ECE0 - kPreferredBase;
constexpr uintptr_t kWeaponChartWriterRva = 0x006EE730 - kPreferredBase;
constexpr uintptr_t kWeaponChartCounterRva = 0x00E3FFA0 - kPreferredBase;
constexpr uint32_t kWeaponRowChartOffset = 0x4C;

constexpr size_t kAircraftSites =
    sizeof(kAirSupportAircraftOperandSites) / sizeof(kAirSupportAircraftOperandSites[0]);
constexpr size_t kWindowSites =
    sizeof(kAirSupportWindowOperandSites) / sizeof(kAirSupportWindowOperandSites[0]);
constexpr size_t kWeaponSites =
    sizeof(kAirSupportWeaponOperandSites) / sizeof(kAirSupportWeaponOperandSites[0]);
constexpr size_t kBoundSites =
    sizeof(kAirSupportWeaponBoundSites) / sizeof(kAirSupportWeaponBoundSites[0]);
constexpr size_t kGuardSites =
    sizeof(kAirSupportWeaponIdGuardSites) / sizeof(kAirSupportWeaponIdGuardSites[0]);
constexpr size_t kMaxWrites = kAircraftSites + kWindowSites + kWeaponSites + kBoundSites + kGuardSites;

enum class Phase : uint8_t { Idle, Preflighted, Live, Debt, Restored };

struct PreparedWrite {
    uint8_t* field = nullptr;
    uint32_t original = 0;
    uint32_t replacement = 0;
    uint8_t width = 4;
    uint8_t kind = 0;
    uint8_t applied = 0;
    uint8_t flush_pending = 0;
    uint8_t* instruction = nullptr;
    uint8_t instruction_bytes[15]{};
    uint8_t instruction_size = 0, field_offset = 0;
    uint8_t attempted_bytes = 0, written_bytes = 0;
    uint8_t restore_attempted_bytes = 0, restored_bytes = 0;
    uint32_t before = 0;
};

struct TableSlot {
    uint8_t* bytes = nullptr;
    uint32_t rows = 0;
    uint32_t native_rows = 0;
    uint32_t stride = 0;
    uintptr_t native_row0_rva = 0;
    uint32_t runtime_slot_offset = 0;
    uint32_t write_begin = 0;
    uint32_t write_count = 0;
    bool attempted = false;
    bool complete = false;
};

struct AirPage {
    uintptr_t base = 0;
    DWORD original = 0;
    uint8_t used = 0;
    uint8_t original_known = 0;
    uint8_t owed = 0;
};

struct Family {
    Phase phase = Phase::Idle;
    uintptr_t host_base = 0;
    uint32_t generation = 0;
    TableSlot tables[3] = {};
    uint8_t attempt[3] = {};
    uint8_t attempt_count = 0;
    PreparedWrite writes[kMaxWrites] = {};
    uint32_t write_count = 0;
    const char* debt_reason = nullptr;
};

Family g_family;
AirPage g_pages[64] = {};
uint8_t g_counter_owed = 0;
uint8_t g_counter_committed = 0;
uint32_t g_counter_original = 0;
uintptr_t g_counter_address = 0;
uintptr_t g_page_size = 0;

using ChartWrite = PreparedWrite;
ChartWrite g_chart_writes[43] = {};
size_t g_chart_write_count = 0;
bool g_charts_committed = false;
PreparedWrite g_counter_write{};

bool EnsurePageSize() {
    if (g_page_size) return true;
    SYSTEM_INFO info = {};
    GetSystemInfo(&info);
    const uintptr_t size = info.dwPageSize;
    if (size < 0x1000 || size > 0x10000 || (size & (size - 1)) != 0) return false;
    g_page_size = size;
    return true;
}

AirPage* PageFor(uintptr_t base, bool create);

bool NoteSpan(uintptr_t address, size_t width) {
    if (!EnsurePageSize() || !address || !width || address + width < address) return false;
    const uintptr_t first = address & ~(g_page_size - 1);
    const uintptr_t last = (address + width - 1) & ~(g_page_size - 1);
    if (first != last) return false;
    return PageFor(first, true) != nullptr;
}

bool OpenPage(AirPage& page, DWORD temporary, DWORD* observed_out = nullptr) {
    if (!page.used || !EnsurePageSize()) return false;
    DWORD observed = 0;
    if (!VirtualProtect(reinterpret_cast<void*>(page.base), g_page_size, temporary, &observed))
        return false;
    if (!page.original_known) {
        page.original = observed;
        page.original_known = 1;
    }
    page.owed = 1;
    if (observed_out) *observed_out = observed;
    return true;
}

bool AnyApplied() {
    for (uint32_t i = 0; i < g_family.write_count; ++i) {
        if (g_family.writes[i].applied) return true;
    }
    return false;
}

bool NoteLocalDebt(const char* reason) {
    g_family.phase = Phase::Debt;
    g_family.debt_reason = reason;
    return false;
}

void MarkDebt(const char* reason) {
    NoteLocalDebt(reason);
    CanonicalTables::Instance().RetainAfterRestoreFailure();
}


AirPage* PageFor(uintptr_t base, bool create) {
    AirPage* free_slot = nullptr;
    for (AirPage& page : g_pages) {
        if (page.used && page.base == base) return &page;
        if (!page.used && free_slot == nullptr) free_slot = &page;
    }
    if (!create || free_slot == nullptr) return nullptr;
    *free_slot = AirPage{};
    free_slot->used = 1;
    free_slot->base = base;
    return free_slot;
}

bool AnyPageDebt() {
    for (const AirPage& page : g_pages) if (page.used && page.owed) return true;
    return false;
}

bool RestorePage(AirPage& page) {
    if (!page.used || !page.owed) return true;
    if (!page.original_known || !g_page_size) return false;
    DWORD ignored = 0;
    if (!VirtualProtect(reinterpret_cast<void*>(page.base), g_page_size, page.original, &ignored))
        return false;
    page.owed = 0;
    return true;
}

bool RestorePages() {
    bool ok = true;
    for (AirPage& page : g_pages) if (!RestorePage(page)) ok = false;
    return ok && !AnyPageDebt();
}

bool OpenPageForField(uint8_t* field, uint8_t width, DWORD temporary, AirPage** out) {
    if (out) *out = nullptr;
    if (!field || !width || !EnsurePageSize()) return false;
    const uintptr_t address = reinterpret_cast<uintptr_t>(field);
    if (address + width < address) return false;
    const uintptr_t base = address & ~(g_page_size - 1);
    if (((address + width - 1) & ~(g_page_size - 1)) != base) return false;
    AirPage* page = PageFor(base, false);
    if (!page || !OpenPage(*page, temporary)) return false;
    if (out) *out = page;
    return true;
}

bool ReadBytes(const void* source, void* destination, size_t size) {
    __try {
        std::memcpy(destination, source, size);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool WriteTracked(PreparedWrite& write, bool restore) {
    const uint32_t value = restore ? write.original : write.replacement;
    const auto* bytes = reinterpret_cast<const uint8_t*>(&value);
    __try {
        for (uint8_t i = 0; i < write.width; ++i) {
            write.applied = 1;
            write.flush_pending = 1;
            if (restore) {
                if (write.restore_attempted_bytes < i + 1) write.restore_attempted_bytes = i + 1;
            } else write.attempted_bytes = i + 1;
            reinterpret_cast<volatile uint8_t*>(write.field)[i] = bytes[i];
            if (restore) {
                if (write.restored_bytes < i + 1) write.restored_bytes = i + 1;
            } else write.written_bytes = i + 1;
        }
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool ReadWidth(const void* source, uint32_t* value, uint8_t width) {
    if (!value || width == 0 || width > 4) return false;
    *value = 0;
    return ReadBytes(source, value, width);
}

bool ImmediateFitsSite(const NativeTableImmediateSite& site, uint32_t value,
                       uint8_t width, const char** reason) {
    if (width == 0 || width > 4) {
        *reason = "unsupported immediate width";
        return false;
    }
    if (width == 4) return true;
    const bool sign_extended_imm8 =
        site.instruction_size > site.field_offset && site.instruction_bytes[0] == 0x83;
    if (sign_extended_imm8) {
        if (value > kSignedImm8Max) {
            *reason = "sign-extended imm8 can only hold 0x00..0x7F";
            return false;
        }
        return true;
    }
    if (width == 1 && value <= 0xFFu) return true;
    if (width == 2 && value <= 0xFFFFu) return true;
    if (width == 3 && value <= 0xFFFFFFu) return true;
    *reason = "value does not fit the captured immediate width";
    return false;
}

bool AirWriteOwned(const PreparedWrite& write) {
    uint8_t live[15]{};
    if (write.instruction_size) {
        if (!ReadBytes(write.instruction, live, write.instruction_size)) return false;
        for (uint8_t i = 0; i < write.instruction_size; ++i) {
            if ((i < write.field_offset || i >= write.field_offset + write.width) &&
                live[i] != write.instruction_bytes[i]) return false;
        }
    }
    uint32_t observed = 0;
    if (!ReadWidth(write.field, &observed, write.width)) return false;
    if (observed == write.original) return true;
    const auto* value = reinterpret_cast<const uint8_t*>(&observed);
    const auto* original = reinterpret_cast<const uint8_t*>(&write.original);
    const auto* before = reinterpret_cast<const uint8_t*>(&write.before);
    const auto* replacement = reinterpret_cast<const uint8_t*>(&write.replacement);
    for (uint8_t i = 0; i < write.width; ++i) {
        if (i < write.restored_bytes) {
            if (value[i] != original[i]) return false;
        } else if (i >= write.attempted_bytes) {
            if (value[i] != before[i]) return false;
        } else if (i < write.written_bytes && i >= write.restore_attempted_bytes) {
            if (value[i] != replacement[i]) return false;
        } else if (value[i] != original[i] && value[i] != before[i] &&
                   value[i] != replacement[i]) return false;
    }
    return true;
}

bool PatchVerified(PreparedWrite& write, bool restore, DWORD temporary) {
    if (restore && !AirWriteOwned(write)) return false;
    AirPage* page = nullptr;
    if (!OpenPageForField(write.field, write.width, temporary, &page) || !page) return false;
    const uint32_t value = restore ? write.original : write.replacement;
    const bool wrote = WriteTracked(write, restore);
    uint32_t back = 0;
    const bool verified = ReadWidth(write.field, &back, write.width) && back == value;
    if (restore && verified) write.applied = 0;
    const bool flushed = !write.flush_pending ||
        FlushInstructionCache(GetCurrentProcess(), write.field, write.width) != FALSE;
    if (flushed) write.flush_pending = 0;
    const bool settled = RestorePage(*page);
    return wrote && verified && flushed && settled;
}
bool AnyFlushDebt();
bool FailPreflight(std::string* error, const char* text) {
    if (AnyPageDebt() || AnyFlushDebt()) {
        MarkDebt("preflight failure with outstanding page or flush debt");
        if (error) *error = text ? text : "air-support preflight refused";
        return false;
    }
    for (AirPage& page : g_pages) page = AirPage{};
    g_family = Family{};
    if (error) *error = text ? text : "air-support preflight refused";
    AIO_LOG_ERROR("[AirSupportUnions] %s", error && !error->empty() ? error->c_str() : text);
    return false;
}

bool Add(uintptr_t left, uintptr_t right, uintptr_t* out) {
    if (!out || left > (std::numeric_limits<uintptr_t>::max)() - right) return false;
    *out = left + right;
    return true;
}

bool MulSize(size_t count, size_t stride, size_t* out) {
    if (!out || stride == 0 || count > (std::numeric_limits<size_t>::max)() / stride) return false;
    *out = count * stride;
    return true;
}

struct TableRequest {
    const char* label = "";
    TableId id = TableId::kNone;
    uint32_t native_rows = 0;
    size_t stride = 0;
    uintptr_t native_row0_rva = 0;
    uint32_t runtime_slot_offset = 0;
    bool row_count_immediate = false;
    const NativeTableOperandSite* operands = nullptr;
    size_t operand_count = 0;
    const NativeTableImmediateSite* bounds = nullptr;
    size_t bound_count = 0;
    const NativeTableImmediateSite* guards = nullptr;
    size_t guard_count = 0;
    const uint8_t* payload = nullptr;
    size_t entry_count = 0;
};

bool PrepareTable(Family& family, size_t index, const TableRequest& request,
                  std::string* error) {
    TableSlot& slot = family.tables[index];
    slot = TableSlot{};
    slot.native_rows = request.native_rows;
    slot.stride = static_cast<uint32_t>(request.stride);
    slot.native_row0_rva = request.native_row0_rva;
    slot.runtime_slot_offset = request.runtime_slot_offset;
    const bool expand = request.entry_count > request.native_rows;
    MaterializeSpan span = {};
    const bool have_span = CanonicalTables::Instance().SpanFor(request.id, &span);
    if (!expand) {
        if (have_span && span.private_rows != 0) {
            return FailPreflight(error, "air-support plan has private rows the inputs do not");
        }
        return true;
    }
    if (!have_span || span.bytes == nullptr || span.stride != request.stride) {
        return FailPreflight(error, "air-support canonical span is missing or has the wrong stride");
    }
    if (span.private_row0 != request.native_rows) {
        return FailPreflight(error, "air-support span prefix is not the native row count");
    }
    if (request.entry_count > 0xFFFFFFFFu ||
        static_cast<uint32_t>(request.entry_count) != span.private_row0 + span.private_rows) {
        return FailPreflight(error, "air-support input count does not match the canonical span");
    }
    PlannedTable planned = {};
    if (!CanonicalTables::Instance().Planned(request.id, &planned) ||
        planned.slack_rows != 1 || planned.prefix_rows != request.native_rows ||
        planned.stride != request.stride) {
        return FailPreflight(error, "air-support plan geometry is not prefix plus one slack row");
    }
    if (span.rows != span.private_row0 + span.private_rows + planned.slack_rows) {
        return FailPreflight(error, "air-support span row count does not include the slack row");
    }
    if (!CanonicalTables::Instance().NativePrefixInitialized(request.id)) {
        return FailPreflight(error, "air-support native prefix was not initialized");
    }
    if (!request.payload || request.operands == nullptr || request.operand_count == 0) {
        return FailPreflight(error, "air-support private rows or operand sites are missing");
    }
    if (request.row_count_immediate && request.entry_count > kSignedImm8Max) {
        return FailPreflight(error, "weapon union row count does not fit the sign-extended imm8 bound");
    }
    if (request.guard_count && (request.guards == nullptr || request.entry_count < 2)) {
        return FailPreflight(error, "weapon id guard cannot be raised for this row count");
    }

    size_t partition_bytes = 0;
    size_t native_bytes = 0;
    size_t valid_bytes = 0;
    size_t private_bytes = 0;
    if (!MulSize(span.rows, span.stride, &partition_bytes) ||
        !MulSize(request.native_rows, request.stride, &native_bytes) ||
        !MulSize(static_cast<size_t>(span.private_row0) + span.private_rows, span.stride,
                 &valid_bytes) ||
        !MulSize(span.private_rows, span.stride, &private_bytes)) {
        return FailPreflight(error, "air-support span size overflows");
    }
    uint8_t* borrowed = CanonicalTables::Instance().BorrowPartition(request.id, partition_bytes);
    if (borrowed == nullptr || borrowed != span.bytes) {
        return FailPreflight(error, "air-support borrow is not the final canonical span");
    }
    if (request.stride > 0x80) {
        return FailPreflight(error, "air-support stride exceeds the slack check");
    }
    uint8_t slack_bytes[0x80];
    if (!ReadBytes(borrowed + valid_bytes, slack_bytes, request.stride)) {
        return FailPreflight(error, "air-support slack row is not readable");
    }
    for (size_t i = 0; i < request.stride; ++i) {
        if (slack_bytes[i] != 0) {
            return FailPreflight(error, "air-support slack row is not the zero terminator");
        }
    }
    uint8_t* private_dest = borrowed + native_bytes;
    if (request.payload != private_dest) {
        return FailPreflight(error, "air-support payload is not the canonical private span");
    }

    auto push = [&](uint8_t* field, uint32_t original, uint32_t replacement, uint8_t width,
                    uint8_t kind, const uint8_t* captured, uint8_t size, uint8_t offset) -> bool {
        if (family.write_count >= kMaxWrites ||
            !captured || !size || size > 15 || offset + width > size ||
            !NoteSpan(reinterpret_cast<uintptr_t>(field), width)) return false;
        PreparedWrite& write = family.writes[family.write_count++];
        write.field = field;
        write.original = original;
        write.replacement = replacement;
        write.width = width;
        write.kind = kind;
        write.applied = 0;
        write.flush_pending = 0;
        write.instruction = field - offset;
        write.instruction_size = size;
        write.field_offset = offset;
        write.before = original;
        std::memcpy(write.instruction_bytes, captured, size);
        std::memcpy(write.instruction_bytes + offset, &original, width);
        uint8_t live[15]{};
        if (!ReadBytes(write.instruction, live, size) ||
            std::memcmp(live, write.instruction_bytes, size) != 0) return false;
        return true;
    };

    slot.write_begin = family.write_count;
    for (size_t i = 0; i < request.operand_count; ++i) {
        const NativeTableOperandSite& site = request.operands[i];
        uintptr_t field_addr = 0;
        uintptr_t row0 = 0;
        if (!Add(family.host_base, site.instruction_rva, &field_addr) ||
            !Add(field_addr, site.field_offset, &field_addr) ||
            !Add(family.host_base, request.native_row0_rva, &row0)) {
            return FailPreflight(error, "air-support operand address does not fit");
        }
        // physical_delta is a two's-complement offset from row 0.  Only a
        // non-negative delta at or past the native table end is remapped.
        const int32_t delta = static_cast<int32_t>(site.physical_delta);
        const uint32_t original32 = static_cast<uint32_t>(row0) + site.physical_delta;
        uint32_t replacement32 = 0;
        if (delta < 0) {
            replacement32 = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(borrowed)) +
                            site.physical_delta;
        } else {
            const size_t unsigned_delta = static_cast<size_t>(delta);
            size_t new_delta = unsigned_delta;
            if (unsigned_delta >= native_bytes) {
                const size_t extra = unsigned_delta - native_bytes;
                if (valid_bytes > (std::numeric_limits<size_t>::max)() - extra) {
                    return FailPreflight(error, "air-support operand rebase overflows");
                }
                new_delta = valid_bytes + extra;
            }
            if (new_delta > (std::numeric_limits<size_t>::max)() - 4 ||
                new_delta + 4 > partition_bytes) {
                return FailPreflight(error, "air-support operand rebase leaves the borrowed span");
            }
            uintptr_t replacement_addr = 0;
            if (!Add(reinterpret_cast<uintptr_t>(borrowed), new_delta, &replacement_addr) ||
                replacement_addr > 0xFFFFFFFFu) {
                return FailPreflight(error, "air-support replacement address does not fit");
            }
            replacement32 = static_cast<uint32_t>(replacement_addr);
        }
        auto* field = reinterpret_cast<uint8_t*>(field_addr);
        uint32_t live = 0;
        if (!ReadWidth(field, &live, 4) || live != original32) {
            return FailPreflight(error, "air-support operand does not hold the native address");
        }
        if (!push(field, original32, replacement32, 4, kKindOperand,
                  site.instruction_bytes, site.instruction_size, site.field_offset)) {
            return FailPreflight(error, "air-support write scratch is full");
        }
    }

    const size_t immediate_count = request.bound_count + request.guard_count;
    for (size_t i = 0; i < immediate_count; ++i) {
        const bool guard = i >= request.bound_count;
        const NativeTableImmediateSite& site =
            guard ? request.guards[i - request.bound_count] : request.bounds[i];
        const uint8_t width = site.width ? site.width : 4;
        uintptr_t field_addr = 0;
        if (!Add(family.host_base, site.instruction_rva, &field_addr) ||
            !Add(field_addr, site.field_offset, &field_addr)) {
            return FailPreflight(error, "air-support immediate address does not fit");
        }
        const uint32_t replacement =
            !request.row_count_immediate ? site.original_value
            : guard                      ? static_cast<uint32_t>(request.entry_count - 2)
                                          : static_cast<uint32_t>(request.entry_count);
        const char* reason = "";
        if (!ImmediateFitsSite(site, replacement, width, &reason)) {
            return FailPreflight(error, reason);
        }
        auto* field = reinterpret_cast<uint8_t*>(field_addr);
        uint32_t live = 0;
        if (!ReadWidth(field, &live, width) || live != site.original_value) {
            return FailPreflight(error, "air-support immediate does not hold the native value");
        }
        if (!push(field, site.original_value, replacement, width, kKindImmediate,
                  site.instruction_bytes, site.instruction_size, site.field_offset)) {
            return FailPreflight(error, "air-support write scratch is full");
        }
    }
    if (index == kWeapon) {
        uintptr_t native = 0;
        if (!Add(family.host_base, request.native_row0_rva, &native)) {
            return FailPreflight(error, "weapon chart table address overflows");
        }
        for (uint32_t row = 0; row < request.native_rows; ++row) {
            uintptr_t chart = 0;
            if (!Add(native, static_cast<uintptr_t>(row) * request.stride +
                                  request.runtime_slot_offset, &chart) ||
                !NoteSpan(chart, sizeof(uint32_t))) {
                return FailPreflight(error, "weapon chart slot page cannot be recorded");
            }
        }
        uintptr_t counter = 0;
        if (!Add(family.host_base, kWeaponChartCounterRva, &counter) ||
            !NoteSpan(counter, sizeof(uint32_t))) {
            return FailPreflight(error, "weapon chart counter page cannot be recorded");
        }
    }
    slot.bytes = borrowed;
    slot.rows = span.private_row0 + span.private_rows;
    slot.write_count = family.write_count - slot.write_begin;
    slot.attempted = true;
    if (family.attempt_count >= 3) return FailPreflight(error, "air-support attempt list overflow");
    family.attempt[family.attempt_count++] = static_cast<uint8_t>(index);
    return true;
}

bool GenerationMatches() {
    return g_family.generation != 0 &&
           CanonicalTables::Instance().Generation() == g_family.generation;
}


bool AnyFlushDebt() {
    if (g_counter_owed || g_counter_write.flush_pending) return true;
    for (const ChartWrite& write : g_chart_writes) if (write.flush_pending) return true;
    for (const PreparedWrite& write : g_family.writes) {
        if (write.flush_pending) return true;
    }
    return false;
}

bool UndoChartWrites() {
    bool ok = true;
    for (size_t n = g_chart_write_count; n > 0; --n) {
        ChartWrite& write = g_chart_writes[n - 1];
        if (!write.applied && !write.flush_pending) continue;
        if (!PatchVerified(write, true, PAGE_READWRITE)) ok = false;
    }
    if (!RestorePages()) ok = false;
    return ok && !AnyPageDebt();
}

bool PublishWeaponCharts() {
    const TableSlot& slot = g_family.tables[kWeapon];
    if (!slot.runtime_slot_offset || !slot.bytes || !g_family.host_base) return true;
    if (g_charts_committed) return true;
    bool operand_applied = false;
    for (uint32_t i = 0; i < slot.write_count; ++i) {
        const PreparedWrite& write = g_family.writes[slot.write_begin + i];
        if (write.kind == kKindOperand && write.applied) operand_applied = true;
    }
    if (!operand_applied) return true;
    uint8_t* native = reinterpret_cast<uint8_t*>(g_family.host_base + slot.native_row0_rva);
    if (g_chart_write_count && !UndoChartWrites()) return false;
    g_chart_write_count = 0;
    for (uint32_t row = 0; row < slot.native_rows; ++row) {
        const size_t offset = static_cast<size_t>(row) * slot.stride + slot.runtime_slot_offset;
        uint32_t union_value = 0;
        uint32_t native_value = 0;
        if (!ReadWidth(slot.bytes + offset, &union_value, 4) ||
            !ReadWidth(native + offset, &native_value, 4)) return false;
        if (union_value == 0 || native_value == union_value) continue;
        if (native_value != 0 || g_chart_write_count >= 43) {
            UndoChartWrites();
            return false;
        }
        ChartWrite& write = g_chart_writes[g_chart_write_count++];
        write = ChartWrite{};
        write.field = native + offset;
        write.original = native_value;
        write.before = native_value;
        write.replacement = union_value;
        write.width = 4;
        if (!PatchVerified(write, false, PAGE_READWRITE)) {
            UndoChartWrites();
            return false;
        }
    }
    if (!RestorePages() || AnyPageDebt() || AnyFlushDebt()) {
        UndoChartWrites();
        return false;
    }
    g_charts_committed = true;
    return true;
}

bool RestoreWrite(PreparedWrite& write) {
    if (!write.applied && !write.flush_pending) return true;
    return PatchVerified(write, true, PAGE_EXECUTE_READWRITE);
}

bool RestoreCounter() {
    if (!g_counter_owed || g_counter_committed) return true;
    if (!PatchVerified(g_counter_write, true, PAGE_READWRITE)) return false;
    g_counter_owed = 0;
    return true;
}


bool RestoreTable(size_t index) {
    TableSlot& slot = g_family.tables[index];
    const bool charts_ok = index != kWeapon || PublishWeaponCharts();
    bool ok = charts_ok;
    for (uint32_t n = slot.write_count; n > 0; --n) {
        PreparedWrite& write = g_family.writes[slot.write_begin + n - 1];
        if (write.kind == kKindImmediate && !RestoreWrite(write)) ok = false;
    }
    for (uint32_t n = slot.write_count; n > 0; --n) {
        PreparedWrite& write = g_family.writes[slot.write_begin + n - 1];
        if (charts_ok && write.kind == kKindOperand && !RestoreWrite(write)) ok = false;
    }
    if (ok) slot.complete = false;
    return ok;
}

bool ReadU32(uintptr_t address, uint32_t* value) {
    return ReadWidth(reinterpret_cast<const void*>(address), value, 4);
}

bool WriteU32(uintptr_t address, uint32_t value) {
    if (g_counter_address == 0) {
        uint32_t original = 0;
        if (!ReadU32(address, &original)) return false;
        g_counter_address = address;
        g_counter_original = original;
    }
    if (address != g_counter_address) return false;
    uint32_t before = 0;
    if (!ReadU32(address, &before)) return false;
    g_counter_write = PreparedWrite{};
    g_counter_write.field = reinterpret_cast<uint8_t*>(address);
    g_counter_write.original = g_counter_original;
    g_counter_write.before = before;
    g_counter_write.replacement = value;
    g_counter_write.width = 4;
    g_counter_owed = 1;
    return PatchVerified(g_counter_write, false, PAGE_READWRITE);
}


bool CallWeaponChartWriter(uintptr_t writer, char keep_going) {
    __try {
        reinterpret_cast<void(__fastcall*)(char)>(writer)(keep_going);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

struct PrivateChartScan {
    size_t total = 0;
    size_t missing = 0;
    size_t lowest_missing = 0;
};

bool ScanPrivateRowsWithChart(const TableSlot& slot, PrivateChartScan* out) {
    if (!out) return false;
    *out = PrivateChartScan{};
    if (!slot.bytes || slot.rows <= slot.native_rows) return true;
    out->total = slot.rows - slot.native_rows;
    bool have_lowest = false;
    for (uint32_t row = slot.native_rows; row < slot.rows; ++row) {
        uint32_t chart = 0;
        if (!ReadWidth(slot.bytes + static_cast<size_t>(row) * slot.stride + slot.runtime_slot_offset,
                       &chart, 4)) {
            return false;
        }
        if (chart) continue;
        ++out->missing;
        if (!have_lowest) {
            out->lowest_missing = row;
            have_lowest = true;
        }
    }
    return true;
}

size_t CountPrivateRowsWithChart(const TableSlot& slot) {
    PrivateChartScan scan;
    if (!ScanPrivateRowsWithChart(slot, &scan)) return 0;
    return scan.total - scan.missing;
}

const TableSlot* LiveTable(size_t index) {
    const TableSlot& slot = g_family.tables[index];
    if (g_family.phase != Phase::Live || !slot.complete || !slot.bytes) return nullptr;
    return &slot;
}

}  // namespace

bool PreflightAirSupportUnions(uintptr_t host_base, const AirSupportUnionInputs& inputs,
                               std::string* error) {
    if (g_family.phase != Phase::Idle || AnyPageDebt() || AnyFlushDebt()) {
        if (error) {
            *error = "air-support family is not idle; restore and finish before another preflight";
        }
        return false;
    }
    if (!host_base) return FailPreflight(error, "air-support host base is null");
    const uint32_t generation = CanonicalTables::Instance().Generation();
    if (generation == 0) return FailPreflight(error, "air-support canonical plan is not ready");

    Family family;
    family.host_base = host_base;
    family.generation = generation;
    const TableRequest requests[3] = {
        {"AirSupportWindow", TableId::kAirSupportWindow, kAirSupportWindowNativeRows,
         kAirSupportWindowStride, kWindowRow0Rva, 0, false, kAirSupportWindowOperandSites,
         kWindowSites, nullptr, 0, nullptr, 0, inputs.window_rows, inputs.window_row_count},
        {"AirSupportWeapon", TableId::kAirSupportWeapon, kAirSupportWeaponNativeRows,
         kAirSupportWeaponStride, kWeaponRow0Rva, kWeaponRowChartOffset, true,
         kAirSupportWeaponOperandSites, kWeaponSites, kAirSupportWeaponBoundSites, kBoundSites,
         kAirSupportWeaponIdGuardSites, kGuardSites, inputs.weapon_rows, inputs.weapon_row_count},
        {"AirSupportAircraft", TableId::kAirSupportAircraft, kAirSupportAircraftNativeRows,
         kAirSupportAircraftStride, kAircraftRow0Rva, 0, false, kAirSupportAircraftOperandSites,
         kAircraftSites, nullptr, 0, nullptr, 0, inputs.aircraft_rows, inputs.aircraft_row_count},
    };
    static_assert(kBoundSites == 2, "the ballistic writer has two row-count bounds");
    static_assert(kGuardSites == 1, "one consumer weapon-id guard");
    static_assert(kAirSupportAircraftNativeRows == 102, "aircraft native rows are 102");
    static_assert(kAirSupportWindowNativeRows == 24, "window native rows are 24");
    static_assert(kAirSupportWeaponNativeRows == 43, "weapon native rows are 43");
    for (size_t i = 0; i < 3; ++i) {
        if (!PrepareTable(family, i, requests[i], error)) return false;
    }
    family.phase = Phase::Preflighted;
    g_family = family;
    if (error) error->clear();
    AIO_LOG_INFO("[AirSupportUnions] preflight ready: %u write(s), %u table(s)",
                 g_family.write_count, static_cast<unsigned>(g_family.attempt_count));
    return true;
}

bool ApplyAirSupportUnionsPaused() {
    if (g_family.phase != Phase::Preflighted) return false;
    if (!GenerationMatches()) {
        if (AnyApplied() || AnyPageDebt() || AnyFlushDebt()) {
            NoteLocalDebt("canonical generation changed during apply");
        }
        return false;
    }
    for (uint32_t i = 0; i < g_family.write_count; ++i) {
        const auto& write = g_family.writes[i];
        uint8_t live[15]{};
        if (!ReadBytes(write.instruction, live, write.instruction_size) ||
            std::memcmp(live, write.instruction_bytes, write.instruction_size) != 0) return false;
    }
    for (uint8_t n = 0; n < g_family.attempt_count; ++n) {
        TableSlot& slot = g_family.tables[g_family.attempt[n]];
        for (uint32_t i = 0; i < slot.write_count; ++i) {
            PreparedWrite& write = g_family.writes[slot.write_begin + i];
            uint32_t live = 0;
            if (!ReadWidth(write.field, &live, write.width) || live != write.original) {
                if (!RestorePages()) MarkDebt("apply baseline mismatch left page debt");
                else if (AnyApplied()) NoteLocalDebt("paused baseline changed during apply");
                return false;
            }
            if (!PatchVerified(write, false, PAGE_EXECUTE_READWRITE)) {
                RestorePages();
                NoteLocalDebt("apply write failed; restore required");
                return false;
            }
        }
        slot.complete = true;
    }
    if (!RestorePages() || AnyPageDebt() || AnyFlushDebt()) {
        NoteLocalDebt("apply left page or flush debt");
        return false;
    }
    g_family.phase = Phase::Live;
    g_family.debt_reason = nullptr;
    return true;
}

bool RestoreAirSupportUnionsPaused() {
    if (g_family.phase == Phase::Idle || g_family.phase == Phase::Restored) {
        return !AnyApplied() && !AnyPageDebt() && !AnyFlushDebt();
    }
    if (g_family.phase != Phase::Preflighted && g_family.phase != Phase::Live &&
        g_family.phase != Phase::Debt) return false;

    bool ok = RestoreCounter();
    for (uint8_t n = g_family.attempt_count; n > 0; --n) {
        if (!RestoreTable(g_family.attempt[n - 1])) ok = false;
    }
    if (!RestorePages()) ok = false;
    if (!ok || AnyApplied() || AnyPageDebt() || AnyFlushDebt()) {
        MarkDebt("restore left applied writes or page/flush debt");
        return false;
    }
    g_family.phase = Phase::Restored;
    return true;
}

bool FinishAirSupportRestore() {
    if (g_family.phase == Phase::Idle) return !AnyPageDebt() && !AnyFlushDebt();
    if (g_family.phase != Phase::Restored || AnyApplied() || AnyPageDebt() ||
        AnyFlushDebt()) {
        return false;
    }
    g_family = Family{};
    for (AirPage& page : g_pages) page = AirPage{};
    g_counter_owed = 0;
    g_counter_committed = 0;
    g_counter_original = 0;
    g_chart_write_count = 0;
    g_charts_committed = false;
    g_counter_write = PreparedWrite{};
    g_counter_address = 0;
    AIO_LOG_INFO("[AirSupportUnions] restore finished; arena not released");
    return true;
}

bool ResumeAirSupportWeaponChartInitialization(uintptr_t host_base) {
    const TableSlot& weapon = g_family.tables[kWeapon];
    if (!weapon.attempted) return true;
    if (g_family.phase != Phase::Live || !weapon.complete) return false;
    if (!host_base || host_base != g_family.host_base) return false;

    const uintptr_t counter_address = host_base + kWeaponChartCounterRva;
    if (!g_counter_address) {
        uint32_t original = 0;
        if (!ReadU32(counter_address, &original) || !NoteSpan(counter_address, 4)) return false;
        g_counter_address = counter_address;
        g_counter_original = original;
    }
    uint32_t counter = 0;
    if (!ReadU32(counter_address, &counter)) {
        AIO_LOG_ERROR("[AirSupportWeapon] cannot read the chart writer counter");
        return false;
    }
    if (counter == 0) {
        AIO_LOG_ERROR("[AirSupportWeapon] chart writer counter is 0; row 0 is the "
                      "no-weapon sentinel and the shipped image starts at 1");
        return false;
    }
    PrivateChartScan scan;
    if (!ScanPrivateRowsWithChart(weapon, &scan)) {
        AIO_LOG_ERROR("[AirSupportWeapon] cannot read the private chart slots");
        return false;
    }
    if (scan.missing == 0) {
        AIO_LOG_INFO("[AirSupportWeapon] all %zu private rows already carry a chart "
                     "(writer counter=%u, union rows=%u)",
                     scan.total, counter, weapon.rows);
        return true;
    }
    if (counter < kAirSupportWeaponNativeRows) {
        AIO_LOG_INFO("[AirSupportWeapon] counter=%u (native pass not finished); the "
                     "host's own FUN_006EE730 call now covers all %u union rows",
                     counter, weapon.rows);
        return true;
    }

    // Never sweep.  The counter is one process global.  Two callers that read
    // the same index both chart that row and skip the next (measured 45->63
    // with union row 51 empty).  Aim one empty row, call CL=0, accept only a
    // non-zero slot.
    const uint32_t union_rows = weapon.rows;
    const size_t retry_budget = scan.missing * 4 + 8;
    size_t writer_calls = 0;
    for (uint32_t row = weapon.native_rows; row < union_rows; ++row) {
        for (;;) {
            uint32_t chart = 0;
            if (!ReadWidth(weapon.bytes + static_cast<size_t>(row) * weapon.stride +
                               weapon.runtime_slot_offset,
                           &chart, 4)) {
                AIO_LOG_ERROR("[AirSupportWeapon] cannot read union row %u's chart slot", row);
                return false;
            }
            if (chart) break;
            if (writer_calls >= retry_budget) {
                AIO_LOG_ERROR("[AirSupportWeapon] union row %u stays empty after %zu "
                              "single-row writer call(s)",
                              row, writer_calls);
                return false;
            }
            if (!WriteU32(host_base + kWeaponChartCounterRva, row)) {
                AIO_LOG_ERROR("[AirSupportWeapon] union row %u has no chart and the "
                              "writer counter cannot be moved to it",
                              row);
                return false;
            }
            if (!CallWeaponChartWriter(host_base + kWeaponChartWriterRva, 0)) {
                AIO_LOG_ERROR("[AirSupportWeapon] the native chart writer raised an "
                              "exception on union row %u",
                              row);
                return false;
            }
            uint32_t advanced = 0;
            if (!ReadU32(counter_address, &advanced) || advanced != row + 1) {
                AIO_LOG_ERROR("[AirSupportWeapon] native writer counter changed unexpectedly");
                return false;
            }
            g_counter_write.replacement = advanced;
            ++writer_calls;
        }
    }
    uint32_t settled = 0;
    if (!ReadU32(host_base + kWeaponChartCounterRva, &settled)) {
        AIO_LOG_ERROR("[AirSupportWeapon] cannot read the writer counter before "
                      "settling it at the union bound %u",
                      union_rows);
        return false;
    }
    if (settled < union_rows &&
        !WriteU32(host_base + kWeaponChartCounterRva, union_rows)) {
        AIO_LOG_ERROR("[AirSupportWeapon] cannot leave the writer counter at the union "
                      "bound %u after charting the appended rows",
                      union_rows);
        return false;
    }
    PrivateChartScan after_scan;
    if (!ScanPrivateRowsWithChart(weapon, &after_scan) || after_scan.missing != 0) {
        AIO_LOG_ERROR("[AirSupportWeapon] private chart slots are still empty after "
                      "the single-row walk");
        return false;
    }
    AIO_LOG_INFO("[AirSupportWeapon] native writer charted %zu private row(s) with %zu "
                 "single-row call(s) (counter %u -> %u)",
                 after_scan.total, writer_calls, counter, union_rows);
    g_counter_committed = 1;
    g_counter_owed = 0;
    return true;
}

bool QueryAirSupportWeaponChartStatus(uintptr_t host_base,
                                      AirSupportWeaponChartStatus* status) {
    if (!status) return false;
    *status = AirSupportWeaponChartStatus{};
    const TableSlot* live = LiveTable(kWeapon);
    const TableSlot& weapon = g_family.tables[kWeapon];
    status->union_installed = live != nullptr;
    status->rows = live ? live->rows : kAirSupportWeaponNativeRows;
    status->private_rows =
        status->rows > kAirSupportWeaponNativeRows ? status->rows - kAirSupportWeaponNativeRows : 0;
    if (live) status->private_rows_with_chart = CountPrivateRowsWithChart(weapon);
    if (!host_base) return false;
    uint32_t counter = 0;
    if (ReadU32(host_base + kWeaponChartCounterRva, &counter)) status->counter = counter;
    const NativeTableImmediateSite& bound_site = kAirSupportWeaponBoundSites[0];
    if (bound_site.width == 1) {
        uint32_t bound = 0;
        if (ReadWidth(reinterpret_cast<const void*>(host_base + bound_site.instruction_rva +
                                                    bound_site.field_offset),
                      &bound, 1)) {
            status->bound = bound;
        }
    }
    return true;
}

void* GetUnionAirSupportAircraftTable() {
    const TableSlot* live = LiveTable(kAircraft);
    return live ? live->bytes : nullptr;
}
size_t GetUnionAirSupportAircraftRowCount() {
    const TableSlot* live = LiveTable(kAircraft);
    return live ? live->rows : 0;
}
void* GetUnionAirSupportWindowTable() {
    const TableSlot* live = LiveTable(kWindow);
    return live ? live->bytes : nullptr;
}
size_t GetUnionAirSupportWindowRowCount() {
    const TableSlot* live = LiveTable(kWindow);
    return live ? live->rows : 0;
}
void* GetUnionAirSupportWeaponTable() {
    const TableSlot* live = LiveTable(kWeapon);
    return live ? live->bytes : nullptr;
}
size_t GetUnionAirSupportWeaponRowCount() {
    const TableSlot* live = LiveTable(kWeapon);
    return live ? live->rows : 0;
}

}  // namespace aio
