#include "gun_primary_capability.h"

#include <windows.h>

#include <cstring>

#include "log.h"
namespace aio {
namespace {

constexpr uint32_t kPreferredBase = 0x00400000;

// ---------------------------------------------------------------------------
// Owned vtable cells. The four cells this module rewrites are the only
// identity the installer still needs; the fixed host bodies they point at are
// part of the published CMSF2 image and are not re-verified at runtime.
// ---------------------------------------------------------------------------

struct OwnedCell {
    uint32_t cell_rva;
    uint32_t expected_target_rva;
    bool is_e0;
};

const OwnedCell kOwnedCells[] = {
    {kGunPrimaryHostVtableE0BaseCell, kGunPrimaryHostE0ThunkRva, true},
    {kGunPrimaryHostVtableE0DerivedCell, kGunPrimaryHostE0ThunkRva, true},
    {kGunPrimaryHostVtable158BaseCell, kGunPrimaryHost158Rva, false},
    {kGunPrimaryHostVtable158DerivedCell, kGunPrimaryHost158Rva, false},
};
constexpr size_t kOwnedCellCount = sizeof(kOwnedCells) / sizeof(kOwnedCells[0]);

using FnBool = unsigned char(__fastcall*)(const void*);
using FnFloat = double(__fastcall*)(const void*);

uintptr_t s_host_base = 0;
const uint8_t* s_table = nullptr;
size_t s_rows = 0;
bool s_installed = false;
uint32_t s_cells_written = 0;
bool s_cell_is_ours[kOwnedCellCount] = {};

uintptr_t Va(uint32_t rva) {
    return s_host_base + (rva - kPreferredBase);
}

// Returns the appended (private) row for this object, or nullptr when the
// object addresses a native row or an ordinal outside the installed union. Both
// consumers keep the native behaviour in that case.
const uint8_t* PrivateRowFor(const void* gun) {
    if (!gun || !s_table) return nullptr;
    uint32_t index = 0;
    std::memcpy(&index, static_cast<const uint8_t*>(gun) + kGunPrimaryRowIndexOffset,
                sizeof(index));
    if (index < kGunPrimaryNativeRows) return nullptr;
    if (index >= s_rows) return nullptr;
    return s_table + static_cast<size_t>(index) * kGunPrimaryNativeStride;
}

double CallNative158(const void* gun) {
    if (!s_host_base) return 0.0;
    const auto fn = reinterpret_cast<FnFloat>(Va(kGunPrimaryHost158Rva));
    return fn(gun);
}

bool ReadCell(uint32_t cell_rva, uint32_t* out) {
    if (!s_host_base || !out) return false;
    std::memcpy(out, reinterpret_cast<const void*>(Va(cell_rva)), sizeof(*out));
    return true;
}

// Outcome of one 4-byte vtable cell compare-exchange. kUnavailable means the
// exchange could not even be attempted (no host base, unaligned cell, page
// protection refused), so the cell's content is unknown and must not be
// treated as "somebody else's value".
enum class CellSwap {
    kSwapped,      // the cell now holds `value`
    kValueMismatch, // it held a different value, which was left exactly as found
    kUnavailable,  // the exchange could not be attempted
};

// Atomic compare-exchange of one 4-byte vtable cell.
//
// The cells hold HIGHLOW-relocated function addresses, so a read-then-write is
// never safe: a foreign writer (another hook, a competing install) can land
// between the read and the store, and the store would silently drop its value.
// The swap below is one locked exchange that only stores when the cell still
// holds `expected`, so a foreign value is left exactly as written and the
// caller learns the value it lost to. `out_previous` is the value the cell held
// at the exchange (i.e. `expected` when the swap landed) and is only written for
// kSwapped / kValueMismatch.
CellSwap CompareExchangeCell(uint32_t cell_rva, uint32_t expected, uint32_t value,
                             uint32_t* out_previous) {
    if (!s_host_base) return CellSwap::kUnavailable;
    void* address = reinterpret_cast<void*>(Va(cell_rva));
    if ((reinterpret_cast<uintptr_t>(address) & (sizeof(uint32_t) - 1)) != 0) {
        return CellSwap::kUnavailable;
    }
    DWORD previous_protect = 0;
    if (!VirtualProtect(address, sizeof(value), PAGE_EXECUTE_READWRITE, &previous_protect)) {
        return CellSwap::kUnavailable;
    }
    const uint32_t observed = static_cast<uint32_t>(InterlockedCompareExchange(
        reinterpret_cast<volatile LONG*>(address), static_cast<LONG>(value),
        static_cast<LONG>(expected)));
    if (observed == expected) {
        FlushInstructionCache(GetCurrentProcess(), address, sizeof(value));
    }
    DWORD ignored = 0;
    VirtualProtect(address, sizeof(value), previous_protect, &ignored);
    if (observed != expected) {
        if (out_previous) *out_previous = observed;
        return CellSwap::kValueMismatch;
    }
    if (out_previous) *out_previous = observed;
    return CellSwap::kSwapped;
}

// Writes `value` only while the cell still holds `expected`, and verifies the
// result. A cell that does not hold the expectation is never modified, so a
// refused install can never leave this module's detour behind. A false return
// with `*out_observed == value` means the swap landed but the cell no longer
// re-reads it (a foreign writer replaced it, or the cell became unreadable);
// the caller must then decide from what the cells actually hold, because this
// call may have left its own detour in place.
bool WriteCellIf(uint32_t cell_rva, uint32_t expected, uint32_t value,
                 uint32_t* out_observed) {
    uint32_t previous = 0;
    const CellSwap swap = CompareExchangeCell(cell_rva, expected, value, &previous);
    if (swap == CellSwap::kUnavailable) {
        if (out_observed) *out_observed = 0;
        return false;
    }
    if (swap == CellSwap::kValueMismatch) {
        // Lost a race with another writer. The exchange stored nothing, so the
        // foreign value survives untouched.
        if (out_observed) *out_observed = previous;
        return false;
    }
    uint32_t observed = 0;
    if (!ReadCell(cell_rva, &observed)) {
        // The swap landed but the cell can no longer be read back: let the
        // caller judge from what the cells actually hold.
        if (out_observed) *out_observed = value;
        return false;
    }
    if (out_observed) *out_observed = observed;
    return observed == value;
}

unsigned char __fastcall DetourE0(const void* gun) {
    return GunPrimaryCapabilityE0(gun) ? 1u : 0u;
}

double __fastcall Detour158(const void* gun) {
    return GunPrimaryCapability158(gun);
}

uint32_t DetourAddress(const OwnedCell& cell) {
    const void* target = cell.is_e0 ? reinterpret_cast<const void*>(&DetourE0)
                                    : reinterpret_cast<const void*>(&Detour158);
    return static_cast<uint32_t>(reinterpret_cast<uintptr_t>(target));
}

void ClearBoundTable() {
    s_table = nullptr;
    s_rows = 0;
    s_host_base = 0;
    s_cells_written = 0;
    for (size_t i = 0; i < kOwnedCellCount; ++i) s_cell_is_ours[i] = false;
}

// Returns true when the cell no longer holds this module's detour -- either it
// never did or the native target was written back and re-read. A cell that
// still holds the detour is left flagged as ours and reported false, because the
// detour is live and its consumers must keep the union binding.
bool RestoreOwnedCell(size_t index) {
    if (!s_cell_is_ours[index]) return true;
    const OwnedCell& cell = kOwnedCells[index];
    const uint32_t detour = DetourAddress(cell);
    const uint32_t native = static_cast<uint32_t>(Va(cell.expected_target_rva));
    uint32_t observed = 0;
    if (!ReadCell(cell.cell_rva, &observed)) return false;
    if (observed != detour) {
        // A foreign write replaced the detour: nothing of ours is left there, so
        // the cell is no longer ours and must not be touched.
        s_cell_is_ours[index] = false;
        return true;
    }
    uint32_t previous = 0;
    const CellSwap swap = CompareExchangeCell(cell.cell_rva, detour, native, &previous);
    if (swap == CellSwap::kUnavailable) {
        // The cell could not even be read or written: nothing is proven about
        // it, so it stays flagged and the union binding stays alive.
        return false;
    }
    if (swap == CellSwap::kValueMismatch) {
        // A foreign writer replaced the detour before this exchange. Its value
        // was left exactly as written and no detour of ours is left in the cell,
        // so the cell is no longer ours.
        s_cell_is_ours[index] = false;
        return true;
    }
    if (!ReadCell(cell.cell_rva, &observed) || observed != native) return false;
    s_cell_is_ours[index] = false;
    return true;
}

// Number of owned cells that still hold this module's detour. Anything but zero
// means the union rows are still reachable through a live detour.
size_t ResidualOwnedCells() {
    if (!s_host_base) return 0;
    size_t residual = 0;
    for (size_t i = 0; i < kOwnedCellCount; ++i) {
        uint32_t value = 0;
        if (!ReadCell(kOwnedCells[i].cell_rva, &value)) {
            // Unreadable is not proof of a restore: keep the binding alive.
            ++residual;
            continue;
        }
        if (value == DetourAddress(kOwnedCells[i])) ++residual;
    }
    return residual;
}

uint32_t CountFlaggedRows(const uint8_t* table, size_t rows) {
    if (!table) return 0;
    uint32_t flagged = 0;
    for (size_t i = kGunPrimaryNativeRows; i < rows; ++i) {
        if (table[i * kGunPrimaryNativeStride + kGunPrimaryRowFlag1C8] != 0) ++flagged;
    }
    return flagged;
}

}  // namespace

const char* GunPrimaryCapabilityStatusText(const GunPrimaryCapabilityResult& result) {
    return result.status ? result.status : "unknown";
}

bool GunPrimaryCapabilityE0(const void* gun) {
    if (!gun) return false;
    const uint8_t* row = PrivateRowFor(gun);
    // Native rows keep the shared constant-false thunk's answer (0) without
    // evaluating the gate, so host rows 109/110 stay exactly as they are.
    if (!row) return false;
    const void* const* vtable = *static_cast<void* const* const*>(gun);
    if (!vtable) return false;
    const auto gate_f8 = reinterpret_cast<FnBool>(vtable[0x0F8 / 4]);
    if (!gate_f8) return false;
    // Source FUN_005BF540 delegates its first condition to the object's own
    // +0xF8 cell. On the host that cell is FUN_005B7B10: idx=[this+0x5C] > 0 and
    // row+0x180 != 0, read through the same installed union.
    if (!gate_f8(gun)) return false;
    return row[kGunPrimaryRowFlag1C8] != 0;
}

double GunPrimaryCapability158(const void* gun) {
    if (!gun) return 0.0;
    const uint8_t* row = PrivateRowFor(gun);
    // Native rows (and ordinals outside the union) take the unmodified host
    // body: same table base, same arithmetic, no +0x1C8 read, no +0x154 call.
    if (!row) return CallNative158(gun);
    float angle = 0.0f;
    std::memcpy(&angle, row + kGunPrimaryRowAngle1B8, sizeof(angle));
    // UCOMISS + LAHF/TEST AH,0x44/JNP: only an ordered equal takes the flag
    // branch; every other value (NaN included) multiplies by the degree factor
    // in the native body, which the delegate reproduces bit-exactly.
    if (!(angle == 0.0f)) return CallNative158(gun);
    if (row[kGunPrimaryRowFlag1C8] != 0) {
        const void* const* vtable = *static_cast<void* const* const*>(gun);
        if (vtable) {
            const auto alternate = reinterpret_cast<FnFloat>(vtable[0x154 / 4]);
            if (alternate) return alternate(gun);
        }
        return CallNative158(gun);
    }
    return CallNative158(gun);
}

GunPrimaryCapabilityResult InstallGunPrimaryCapability(uintptr_t host_base,
                                                       const void* primary_rows,
                                                       size_t row_count) {
    GunPrimaryCapabilityResult result{};
    result.status = "not-installed";

    if (s_installed) {
        result.installed = true;
        result.status = "already-installed";
        result.cells_matched = static_cast<uint32_t>(kOwnedCellCount);
        result.cells_written = s_cells_written;
        result.table = s_table;
        result.rows = s_rows;
        result.native_rows = kGunPrimaryNativeRows;
        result.flagged_rows = CountFlaggedRows(s_table, s_rows);
        return result;
    }
    result.native_rows = kGunPrimaryNativeRows;
    if (!host_base) {
        result.status = "host-base-missing";
        return result;
    }
    if (!primary_rows) {
        result.status = "primary-union-missing";
        return result;
    }
    if (row_count <= kGunPrimaryNativeRows) {
        result.status = "no-private-rows";
        return result;
    }
    // The table the bodies must already address is the installed union, never
    // the native table (whose operands would match while the native readers
    // were still pointed at it) and never the ShadowTable payload copy.
    if (reinterpret_cast<uintptr_t>(primary_rows) ==
        host_base + (kGunPrimaryNativeTableRva - kPreferredBase)) {
        result.status = "primary-union-not-installed";
        return result;
    }

    ClearBoundTable();
    s_host_base = host_base;

    // 1. Owned cells must still carry the native targets this module replaces;
    //    the same expectation also gates every compare-exchange below.
    uint32_t matched = 0;
    for (const auto& owned : kOwnedCells) {
        uint32_t value = 0;
        if (!ReadCell(owned.cell_rva, &value) ||
            value != static_cast<uint32_t>(Va(owned.expected_target_rva))) {
            ClearBoundTable();
            result.status = "vtable-cell-mismatch";
            return result;
        }
        ++matched;
    }
    result.cells_matched = matched;

    s_table = static_cast<const uint8_t*>(primary_rows);
    s_rows = row_count;

    // 2. Repoint the four cells. Each write is compare-then-write and verified;
    //    the first refusal restores exactly the cells already written, and a
    //    restore that cannot be proven leaves the module installed so its
    //    detours never outlive the union binding they read.
    for (size_t i = 0; i < kOwnedCellCount; ++i) {
        const OwnedCell& cell = kOwnedCells[i];
        uint32_t observed = 0;
        if (WriteCellIf(cell.cell_rva, static_cast<uint32_t>(Va(cell.expected_target_rva)),
                        DetourAddress(cell), &observed)) {
            s_cell_is_ours[i] = true;
            continue;
        }
        AIO_LOG_ERROR("[GunCapability] cell %zu at RVA 0x%08X refused (observed 0x%08X, native 0x%08X)",
                      i, cell.cell_rva, observed,
                      static_cast<uint32_t>(Va(cell.expected_target_rva)));
        // A refused write may still have left this module's detour behind (the
        // exchange can land while the read-back is refused, or the cell can
        // become unreadable right after the store). So adopt every cell whose
        // content actually proves a live detour of ours, undo what can still be
        // undone, and then decide from what all four cells ACTUALLY hold --
        // never from this loop's bookkeeping alone.
        for (size_t j = 0; j < kOwnedCellCount; ++j) {
            uint32_t current = 0;
            if (!ReadCell(kOwnedCells[j].cell_rva, &current) ||
                current == DetourAddress(kOwnedCells[j])) {
                s_cell_is_ours[j] = true;
            }
        }
        for (size_t j = 0; j < kOwnedCellCount; ++j) {
            RestoreOwnedCell(j);
        }
        const size_t residual = ResidualOwnedCells();
        if (residual != 0) {
            // At least one detour is still live (or a cell is unreadable).
            // Keeping the union binding is the only safe state: that detour
            // resolves its row through the table this module must not drop.
            s_cells_written = static_cast<uint32_t>(residual);
            s_installed = true;
            result.installed = true;
            result.status = "cell-restore-incomplete";
            result.cells_written = s_cells_written;
            result.table = s_table;
            result.rows = s_rows;
            AIO_LOG_ERROR("[GunCapability] %zu cell(s) still detoured after the failed install; "
                          "keeping the primary union binding", residual);
            return result;
        }
        ClearBoundTable();
        result.status = "cell-write-failed";
        result.cells_written = 0;
        return result;
    }

    size_t written = 0;
    for (size_t i = 0; i < kOwnedCellCount; ++i) {
        if (s_cell_is_ours[i]) ++written;
    }

    s_cells_written = static_cast<uint32_t>(written);
    s_installed = true;
    result.installed = true;
    result.status = "installed";
    result.cells_written = written;
    result.table = s_table;
    result.rows = s_rows;
    result.flagged_rows = CountFlaggedRows(s_table, s_rows);
    return result;
}

GunPrimaryCapabilityResult InstallGunPrimaryCapabilityForPrimaryUnion(uintptr_t host_base,
                                                                     const void* union_rows,
                                                                     size_t union_row_count) {
    if (!union_rows) {
        // A pack without private primary rows never calls
        // InstallPrimaryTableRebase, so the loader holds no union. This is the
        // normal no-op path, reported without touching any cell.
        GunPrimaryCapabilityResult result{};
        result.status = "primary-union-missing";
        result.native_rows = kGunPrimaryNativeRows;
        return result;
    }
    return InstallGunPrimaryCapability(host_base, union_rows, union_row_count);
}

GunUninstallResult UninstallGunPrimaryCapability() {
    GunUninstallResult result{};
    result.rows_kept_bound = 0;
    if (!s_installed && ResidualOwnedCells() == 0) {
        result.status = "not-installed";
        return result;
    }
    // A detour that landed without the install reaching its bookkeeping (the
    // exchange succeeded but the read-back failed) is still this module's and
    // must be restored, so adopt every cell whose content actually holds one.
    for (size_t i = 0; i < kOwnedCellCount; ++i) {
        uint32_t current = 0;
        if (ReadCell(kOwnedCells[i].cell_rva, &current) &&
            current == DetourAddress(kOwnedCells[i])) {
            s_cell_is_ours[i] = true;
        }
    }
    for (size_t i = 0; i < kOwnedCellCount; ++i) {
        if (!RestoreOwnedCell(i)) AIO_LOG_ERROR("[GunCapability] cell %zu at RVA 0x%08X could not be restored",
                                                i, kOwnedCells[i].cell_rva);
    }
    const size_t residual = ResidualOwnedCells();
    if (residual != 0) {
        // A cell this module wrote still holds the detour (a failed write, a
        // foreign write that re-installed it, or an unreadable cell). Clearing
        // the table reference here would make that live detour read a freed
        // primary union, so the binding is kept and the caller is told.
        s_cells_written = static_cast<uint32_t>(residual);
        s_installed = true;
        result.rows_kept_bound = residual;
        result.status = "cells-still-detoured";
        AIO_LOG_ERROR("[GunCapability] %zu owned cell(s) still hold the detour; keeping the primary "
                      "union binding", residual);
        return result;
    }
    s_installed = false;
    ClearBoundTable();
    result.status = "uninstalled";
    return result;
}

bool GunPrimaryCapabilityInstalled() { return s_installed; }

}  // namespace aio
