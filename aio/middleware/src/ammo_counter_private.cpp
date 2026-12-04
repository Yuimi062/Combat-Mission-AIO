#include "ammo_counter_private.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <atomic>
#include <cstring>

#include "log.h"
#include "native_table_rebase.h"
#include "shadow_table.h"

namespace aio {

namespace {

// Buffer-scoped converted counts.
//
// The key is the native 0x98-byte aggregate address. All six captured callers
// of FUN_00711510 pass clear=1, and that call is the native memset, so clear=1
// is the start of a new lifetime for that stack slot; a later pass at the same
// address resets the record instead of inheriting anything.
//
// One record covers one FUN_00711510 invocation. The five callers other than
// the FUN_007311E0 display call site never read this module's side counts after
// the call (they read the native aggregate dwords directly), so HK-AC-05
// releases their record at the native RET. The display call site's record is
// consumed by HK-AC-04 and released when the native display loop ends. A
// released record is recycled through a per-thread free list instead of being
// returned to the heap, so the number of HeapAlloc blocks is bounded by the
// peak number of simultaneously live aggregation frames, not by the set of
// stack addresses ever observed. The first record is inline.
constexpr size_t kRowLimit = PRIVATE_AMMO_COUNTER_PRIVATE_ROW_LIMIT;
static_assert(kRowLimit <= 64, "the private row limit is also the icon-cache bound");
static_assert(kRowLimit > NATIVE_AMMO_COUNTER_ROW_COUNT,
              "converted rows extend past the native 38 categories");

struct BufferState {
    void* buffer = nullptr;
    int32_t counts[kRowLimit]{};
    BufferState* next = nullptr;   // active overflow list
};

thread_local BufferState g_first;
thread_local BufferState* g_overflow = nullptr;
thread_local BufferState* g_free = nullptr;

// The native display block builds an Image into the pointer it finds in the
// icon-slot local and reuses it while the slot is non-null. The private cache is
// deliberately bounded: one slot per converted ordinal (kRowLimit), no
// process-wide growth and no LRU. The slot key is the row's full 25-byte icon
// window (+0x07..+0x1F), which is the native request stem: the display block
// assembles "special equipment " + this text and the image loader appends
// ".bmp". A pack change that rewrites the stem drops the stale Image only when
// the display loop reaches that row, i.e. inside the render thread. This module
// deletes a stale Image there and nowhere else: Initialize, Shutdown, thread
// exit and DLL unload never call an engine destructor, because those paths may
// run without the render thread's GL context. A single direct xref to the
// native icon array was observed, but that does not prove the engine's complete
// teardown graph, so the bounded cache keeps its Images resident instead of
// assuming anyone else owns them. The delivered rows zero-pad the window after
// the NUL, so an unchanged stem compares equal across passes.
struct IconCacheSlot {
    void* image;       // native block reads/writes this as the slot value
    uint8_t key[25];   // private row + 0x07 .. + 0x1F (NUL-padded icon string)
};
IconCacheSlot g_icon_cache[kRowLimit]{};

// Thread-exit closure. Records are normally released by HK-AC-04/05; this
// guard frees anything left if a thread ends between the native entry and its
// RET. It only returns heap blocks and never calls an engine destructor.
void FreeAllThreadStates();
struct ThreadStateCleanup {
    ~ThreadStateCleanup() { FreeAllThreadStates(); }
};
thread_local ThreadStateCleanup g_thread_cleanup;

uintptr_t g_host_base = 0;
uint32_t g_image_size = 0;
uint32_t g_ammo_table_base = 0;

// Native UI loop row pointer range (row 1 + 0x07 through one past row 37) and
// the two branch targets. These are image RVAs: the host's base relocations
// patch the absolute immediates in the native loop the same way.
constexpr uintptr_t kUiNativeRow1Rva = 0x00ADA82F - 0x00400000;
constexpr uintptr_t kUiNativeEndRva = 0x00ADAD63 - 0x00400000;
constexpr uintptr_t kUiContinueRva = 0x00732EC0 - 0x00400000;
constexpr uintptr_t kUiEndRva = 0x00733200 - 0x00400000;

// FUN_007311E0 frame locals. The display loop keeps the row pointer, the
// current count dword and the current icon-slot pointer here. The count local
// is the aggregate pointer advanced by 4 per row, so at the native end bound
// it equals buffer + 0x98 exactly (row 1 starts at buffer + 4).
constexpr uintptr_t kUiRowLocalOffset = 0x144;
constexpr uintptr_t kUiCountLocalOffset = 0x150;
constexpr uintptr_t kUiArrayLocalOffset = 0x168;
constexpr uint32_t kUiNativeAggregateBytes = 0x98;

// The FUN_007311E0 aggregation call is the only call site whose side counts are
// consumed after FUN_00711510 returns (by the display loop in the same frame).
// Its continuation address is the RET hook's `return_address` for that call.
constexpr uintptr_t kUiAggregateCallSiteRva = 0x00732E18 - 0x00400000;

// FUN_005BBD50 material chain: smallarm row +0x34 -> 16-byte primary record ->
// first dword -> 0x24-byte secondary record -> first dword != 0. These are the
// host's own static tables; the native function applies the chain to whatever
// id its smallarm row carries and performs no bounds check.
constexpr uintptr_t kMaterialPrimaryRva = 0x00B8F8FC - 0x00400000;
constexpr uintptr_t kMaterialSecondaryRva = 0x00ADD78C - 0x00400000;

// Diagnostics are per thread: the counters run on the thread that owns the
// aggregate buffer, and the loader already refuses a pack above kRowLimit.
std::atomic<uint32_t> g_state_allocation_logged{0};
std::atomic<uint32_t> g_heap_record_blocks{0};
std::atomic<uint32_t> g_unbound_row_logged{0};
std::atomic<uint32_t> g_native_category_oob_logged{0};
std::atomic<uint32_t> g_smallarm_row_oob_logged{0};
std::atomic<uint32_t> g_material_chain_oob_logged{0};
// An Ammo id outside the live table limit reaches ReadAmmoCounterReference and
// is dropped there; the native aggregate then simply carries no increment. The
// drop is reported once with context and then counted, so a later pass says how
// many writes followed the first one instead of shrinking invisibly.
std::atomic<uint32_t> g_ammo_reference_unavailable_logged{0};
std::atomic<uint32_t> g_ammo_reference_unavailable_suppressed{0};
// clear=0 is the native accumulation path (nested Team aggregation), not an
// error: it is reported once per host binding for observability and then only
// counted, so 10k+ legitimate nested calls cannot flood the log.
std::atomic<uint32_t> g_clear_zero_observed{0};
std::atomic<uint32_t> g_clear_zero_suppressed{0};
std::atomic<uint32_t> g_ui_record_miss_logged{0};
std::atomic<uint32_t> g_ui_record_miss_suppressed{0};
// The six native icon positions are a panel capacity, not a data error. One
// line names the first pass and the totals stay countable.
std::atomic<uint32_t> g_ui_slot_limit_dropped{0};
std::atomic<uint32_t> g_ui_slot_limit_passes{0};
// One line per distinct smallarm material id whose native chain names a record
// outside the host image. The counter alone would hide which ids keep failing.
// A separate `used` flag keeps id 0 distinct from an unclaimed slot, so every
// 32-bit id is deduplicated correctly.
constexpr uint32_t kMaterialChainIdSlots = 16;
std::atomic<uint32_t> g_material_chain_ids[kMaterialChainIdSlots]{};
std::atomic<bool> g_material_chain_slots_used[kMaterialChainIdSlots]{};

bool InImage(uintptr_t address, size_t size) {
    if (!g_host_base || !g_image_size) return false;
    if (address < g_host_base) return false;
    const uintptr_t offset = address - g_host_base;
    return offset <= g_image_size && size <= g_image_size - offset;
}

uint32_t AmmoRowLimit() {
    const size_t union_rows = GetUnionAmmoRowCount();
    if (union_rows != 0) return static_cast<uint32_t>(union_rows);
    return static_cast<uint32_t>(NATIVE_MAX_AMMO_ID + 1);
}

uint32_t AmmoTableBase() {
    if (g_ammo_table_base) return g_ammo_table_base;
    if (!g_host_base) return 0;
    return static_cast<uint32_t>(g_host_base + RVA_NATIVE_AMMO_TABLE);
}

uint32_t SmallarmRowLimit() {
    const size_t union_rows = GetUnionPersonnelSmallArmRowCount();
    if (union_rows != 0) return static_cast<uint32_t>(union_rows);
    return NATIVE_PERSONNEL_SMALLARM_ROWS;
}

uint8_t* SmallarmRowBase() {
    if (void* union_base = GetUnionPersonnelSmallArmRowBase()) {
        return static_cast<uint8_t*>(union_base);
    }
    if (!g_host_base) return nullptr;
    return reinterpret_cast<uint8_t*>(g_host_base + (0x00C12370 - 0x00400000));
}

uint32_t ReadSmallarmCounterReference(uint32_t smallarm_id) {
    uint8_t* base = SmallarmRowBase();
    if (!base || smallarm_id >= SmallarmRowLimit()) {
        if (g_smallarm_row_oob_logged.fetch_add(1, std::memory_order_relaxed) == 0) {
            AIO_LOG_ERROR("[AmmoCounterPrivate] smallarm id %u is outside the %u-row table; the "
                          "counter increment is refused", smallarm_id, SmallarmRowLimit());
        }
        return UINT32_MAX;
    }
    uint32_t reference = 0;
    std::memcpy(&reference,
                base + static_cast<size_t>(smallarm_id) * PERSONNEL_SMALLARM_STRIDE +
                    PERSONNEL_SMALLARM_COUNTER_INDEX_OFFSET,
                sizeof(reference));
    return reference;
}

uint32_t ReadAmmoCounterReference(uint32_t ammo_id) {
    const uint32_t base = AmmoTableBase();
    const uint32_t limit = AmmoRowLimit();
    if (!base || ammo_id >= limit) return UINT32_MAX;
    uint32_t reference = 0;
    std::memcpy(&reference,
                reinterpret_cast<const void*>(base + static_cast<size_t>(ammo_id) *
                                                         AMMO_RECORD_STRIDE +
                                              AMMO_ROW_COUNTER_INDEX_OFFSET),
                sizeof(reference));
    return reference;
}

// Reports a dropped write whose Ammo id the live table cannot address. The
// native path would have indexed the row's +0x58; there is no row to read, so
// the increment is dropped. The first drop is named with the live table domain,
// repeats are counted, and every 256th is summarised so the log stays bounded
// while the loss stays visible. `context` distinguishes the two entry points.
void LogAmmoReferenceUnavailable(uint32_t ammo_id, const char* context) {
    const uint32_t previous =
        g_ammo_reference_unavailable_logged.fetch_add(1, std::memory_order_relaxed);
    if (previous == 0) {
        AIO_LOG_ERROR("[AmmoCounterPrivate] %sAmmo %u is outside the %u-row live Ammo table "
                      "(base 0x%08X); its counter-category increment is dropped and the native "
                      "aggregate keeps no trace of it",
                      context, ammo_id, AmmoRowLimit(), AmmoTableBase());
        return;
    }
    const uint32_t suppressed =
        g_ammo_reference_unavailable_suppressed.fetch_add(1, std::memory_order_relaxed);
    if (suppressed + 1 >= 256) {
        AIO_LOG_ERROR("[AmmoCounterPrivate] %u further Ammo counter increments were dropped for "
                      "ids outside the live table (%u in total) since the last line was printed",
                      suppressed + 1, previous);
        g_ammo_reference_unavailable_suppressed.store(0, std::memory_order_relaxed);
    }
}

// The native FUN_005BBD50 availability test, applied to a native smallarm row's
// own material id. The chain itself is unchanged; only a bounds guard against a
// corrupted row is added (the native function has none because native ids are
// always in range). A converted row's +0x34 is copied from the source-title
// row, so the chain is not applied to it here until the smallarm material
// producer supplies a verified host binding.
// Reports a native material chain that names a record outside the host image.
// The natively-derived id is a row's own +0x34, so the same id fails on every
// launcher pass; a single "first failure" line would leave the repeated drops
// invisible. The first sixteen distinct ids are each named with their stage,
// then the remainder is counted in suppressed blocks.
void LogMaterialChainFailure(uint32_t material_id, const char* stage) {
    const uint32_t total =
        g_material_chain_oob_logged.fetch_add(1, std::memory_order_relaxed);
    for (uint32_t slot = 0; slot < kMaterialChainIdSlots; ++slot) {
        if (g_material_chain_slots_used[slot].load(std::memory_order_relaxed) &&
            g_material_chain_ids[slot].load(std::memory_order_relaxed) == material_id) {
            return;
        }
    }
    for (uint32_t slot = 0; slot < kMaterialChainIdSlots; ++slot) {
        if (!g_material_chain_slots_used[slot].load(std::memory_order_relaxed)) {
            g_material_chain_ids[slot].store(material_id, std::memory_order_relaxed);
            g_material_chain_slots_used[slot].store(true, std::memory_order_relaxed);
            AIO_LOG_ERROR("[AmmoCounterPrivate] native smallarm material id %u names a %s record "
                          "outside the host image; the availability increment is refused "
                          "(%u such drop(s) so far)",
                          material_id, stage, total + 1);
            return;
        }
    }
    if ((total + 1) % 256 == 0) {
        AIO_LOG_WARN("[AmmoCounterPrivate] %u smallarm material-chain availability increments "
                     "have been refused so far; only the first %u distinct material ids were "
                     "named individually", total + 1, kMaterialChainIdSlots);
    }
}

bool MaterialAvailableNative(uint32_t material_id) {
    if (!g_host_base) return false;
    const uint64_t primary =
        static_cast<uint64_t>(g_host_base) + static_cast<uint64_t>(kMaterialPrimaryRva) +
        static_cast<uint64_t>(material_id) * 0x10;
    if (primary > 0xFFFFFFFFull || !InImage(static_cast<uintptr_t>(primary), sizeof(uint32_t))) {
        LogMaterialChainFailure(material_id, "primary");
        return false;
    }
    uint32_t secondary_index = 0;
    std::memcpy(&secondary_index, reinterpret_cast<const void*>(primary),
                sizeof(secondary_index));
    const uint64_t secondary =
        static_cast<uint64_t>(g_host_base) + static_cast<uint64_t>(kMaterialSecondaryRva) +
        static_cast<uint64_t>(secondary_index) * 0x24;
    if (secondary > 0xFFFFFFFFull ||
        !InImage(static_cast<uintptr_t>(secondary), sizeof(uint32_t))) {
        LogMaterialChainFailure(material_id, "secondary");
        return false;
    }
    uint32_t value = 0;
    std::memcpy(&value, reinterpret_cast<const void*>(secondary), sizeof(value));
    return value != 0;
}

void AddNativeCount(uint32_t buffer, uint32_t category, int32_t count) {
    if (category >= NATIVE_AMMO_COUNTER_ROW_COUNT) {
        if (g_native_category_oob_logged.fetch_add(1, std::memory_order_relaxed) == 0) {
            AIO_LOG_ERROR("[AmmoCounterPrivate] native counter category %u is outside the %u-row "
                          "aggregate; the write is refused instead of overrunning the caller's "
                          "0x98-byte buffer", category, NATIVE_AMMO_COUNTER_ROW_COUNT);
        }
        return;
    }
    reinterpret_cast<int32_t*>(buffer)[category] += count;
}

void SetLoopTarget(uintptr_t target) {
    g_ammo_counter_ui_target = static_cast<uint32_t>(target);
}

BufferState* FindState(void* buffer) {
    if (!buffer) return nullptr;
    if (g_first.buffer == buffer) return &g_first;
    for (BufferState* state = g_overflow; state; state = state->next) {
        if (state->buffer == buffer) return state;
    }
    return nullptr;
}

// Takes a record from the free list, the inline slot, or the heap. The caller
// links every non-inline record into the active list. A released record is
// reused before a new block is allocated; the heap grows only while more
// aggregation frames are simultaneously live than ever before.
BufferState* AcquireStateRecord() {
    if (g_free) {
        BufferState* state = g_free;
        g_free = state->next;
        state->next = nullptr;
        return state;
    }
    if (!g_first.buffer) return &g_first;
    BufferState* state = static_cast<BufferState*>(
        HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(BufferState)));
    if (!state) {
        if (g_state_allocation_logged.fetch_add(1, std::memory_order_relaxed) == 0) {
            AIO_LOG_ERROR("[AmmoCounterPrivate] cannot allocate a counter record; private counts "
                          "for the current aggregation are unavailable");
        }
        return nullptr;
    }
    g_heap_record_blocks.fetch_add(1, std::memory_order_relaxed);
    state->next = nullptr;
    return state;
}

// Finds or creates the record for a buffer address. Records are keyed by the
// aggregate address only for the duration of one aggregation/display pass.
BufferState* EnsureState(void* buffer) {
    if (BufferState* state = FindState(buffer)) return state;
    if (!buffer) return nullptr;
    BufferState* state = AcquireStateRecord();
    if (!state) return nullptr;
    state->buffer = buffer;
    std::memset(state->counts, 0, sizeof(state->counts));
    if (state != &g_first) {
        state->next = g_overflow;
        g_overflow = state;
    }
    return state;
}

// Returns one record to the free list. The inline record stays inline; an
// overflow record is unlinked from the active list and pushed onto the free
// list, so its heap block is reused by the next aggregation.
void ReleaseStateRecord(BufferState* state) {
    if (!state) return;
    state->buffer = nullptr;
    std::memset(state->counts, 0, sizeof(state->counts));
    if (state == &g_first) return;
    BufferState** link = &g_overflow;
    while (*link && *link != state) link = &(*link)->next;
    if (*link != state) return;   // already recycled
    *link = state->next;
    state->next = g_free;
    g_free = state;
}

void ReleaseBuffer(void* buffer) {
    BufferState* state = FindState(buffer);
    if (!state) return;
    ReleaseStateRecord(state);
}

// Releases this thread's records and heap blocks. Called by Initialize, by
// Shutdown (hook uninstall) and by the thread-exit guard. It never touches the
// icon cache: those Images live as long as the native UI icon array.
void FreeAllThreadStates() {
    BufferState* state = g_overflow;
    while (state) {
        BufferState* next = state->next;
        HeapFree(GetProcessHeap(), 0, state);
        g_heap_record_blocks.fetch_sub(1, std::memory_order_relaxed);
        state = next;
    }
    state = g_free;
    while (state) {
        BufferState* next = state->next;
        HeapFree(GetProcessHeap(), 0, state);
        g_heap_record_blocks.fetch_sub(1, std::memory_order_relaxed);
        state = next;
    }
    g_overflow = nullptr;
    g_free = nullptr;
    g_first = BufferState{};
}

BufferState* FindStateByCountPointer(uint32_t count_pointer, uint32_t& index) {
    auto matches = [&](BufferState* state) -> bool {
        if (!state || !state->buffer) return false;
        const uintptr_t begin = reinterpret_cast<uintptr_t>(&state->counts[0]);
        const uintptr_t pointer = count_pointer;
        if (pointer < begin || pointer >= begin + sizeof(state->counts)) return false;
        if ((pointer - begin) % sizeof(int32_t) != 0) return false;
        const uint32_t candidate =
            static_cast<uint32_t>((pointer - begin) / sizeof(int32_t));
        if (candidate >= kRowLimit) return false;
        index = candidate;
        return true;
    };
    if (matches(&g_first)) return &g_first;
    for (BufferState* state = g_overflow; state; state = state->next) {
        if (matches(state)) return state;
    }
    return nullptr;
}

// Matches only the one-past-the-last-count pointer the native loop tail leaves
// after the final private row: begin + row_count * 4. Used to release the
// display record exactly once.
BufferState* FindStateByEndPointer(uint32_t end_pointer, uint32_t row_count) {
    auto matches = [&](BufferState* state) -> bool {
        if (!state || !state->buffer) return false;
        const uintptr_t begin = reinterpret_cast<uintptr_t>(&state->counts[0]);
        return static_cast<uintptr_t>(end_pointer) ==
               begin + static_cast<size_t>(row_count) * sizeof(int32_t);
    };
    if (matches(&g_first)) return &g_first;
    for (BufferState* state = g_overflow; state; state = state->next) {
        if (matches(state)) return state;
    }
    return nullptr;
}

bool HasPositiveCount(const BufferState& state) {
    for (uint32_t value : state.counts) {
        if (value > 0) return true;
    }
    return false;
}

// Deletes one Image through its own deleting destructor. Only called from the
// display loop when the cached slot's icon bytes no longer match the current
// private row: at that point the render thread and its GL context are exactly
// the ones the native block uses to construct the replacement Image.
void ReleaseCachedImage(void* image) {
    if (!image) return;
    // FUN_00607C60 constructs the object; vtable 0x00BA6284 slot 0 is
    // FUN_00608140, which frees the pixel block, calls glDeleteTextures when a
    // texture name is present, and operator-deletes the 0x1c-byte object.
    void** vtable = *reinterpret_cast<void***>(image);
    if (vtable && vtable[0]) {
        using DeleteFn = void(__thiscall*)(void*, int);
        reinterpret_cast<DeleteFn>(vtable[0])(image, 1);
    }
}

// Aligns the ordinal's cached icon slot with the current private row. A row
// change (new pack/ordinal payload) releases the previous Image here, in the
// render context, and lets the native block construct the new one.
void PrepareIconSlot(uint32_t index, const uint8_t* payload) {
    if (index >= kRowLimit || !payload) return;
    const uint8_t* icon = payload + static_cast<size_t>(index) * AMMO_COUNTER_ROW_STRIDE +
                          AMMO_COUNTER_ICON_OFFSET;
    IconCacheSlot& slot = g_icon_cache[index];
    if (std::memcmp(slot.key, icon, sizeof(slot.key)) == 0) return;
    if (slot.image) {
        ReleaseCachedImage(slot.image);
        slot.image = nullptr;
    }
    std::memcpy(slot.key, icon, sizeof(slot.key));
}

// Reports a display pass that could not find the record it was about to draw
// from. The native drawing block then simply never shows the converted rows, so
// without this the categories disappear from the panel with no trace. The first
// occurrence names the stage and the two pointers; repeats are counted and
// summarised, so the log stays bounded.
void LogUiRecordMiss(const char* stage, uint32_t pointer, uint32_t index) {
    const uint32_t previous =
        g_ui_record_miss_logged.fetch_add(1, std::memory_order_relaxed);
    if (previous == 0) {
        AIO_LOG_ERROR("[AmmoCounterPrivate] converted counter row %u is not drawn: %s "
                      "(count pointer 0x%08X, live records %u)",
                      index, stage, pointer, AmmoCounterPrivateLiveStateCount());
        return;
    }
    const uint32_t suppressed =
        g_ui_record_miss_suppressed.fetch_add(1, std::memory_order_relaxed);
    if (suppressed + 1 >= 256) {
        AIO_LOG_WARN("[AmmoCounterPrivate] %u further converted counter row(s) were not drawn "
                     "(%u in total) since the last line was printed",
                     suppressed + 1, previous);
        g_ui_record_miss_suppressed.store(0, std::memory_order_relaxed);
    }
}

void FillContext(AmmoCounterUiLoopCtx* ctx, uint32_t eax, uint32_t edx, uint32_t ecx,
                 uintptr_t ebp) {
    ctx->eax = eax;
    ctx->edx = edx;
    ctx->ecx = ecx;
    ctx->row_local = *reinterpret_cast<uint32_t*>(ebp - kUiRowLocalOffset);
    ctx->buffer_local = *reinterpret_cast<uint32_t*>(ebp - kUiCountLocalOffset);
    ctx->array_local = *reinterpret_cast<uint32_t*>(ebp - kUiArrayLocalOffset);
}

void SwitchToPrivateRow(AmmoCounterUiLoopCtx* ctx, BufferState* state, uint32_t index,
                        const uint8_t* payload) {
    PrepareIconSlot(index, payload);
    const uint32_t row = static_cast<uint32_t>(
        reinterpret_cast<uintptr_t>(payload) + AMMO_COUNTER_ICON_OFFSET +
        static_cast<size_t>(index) * AMMO_COUNTER_ROW_STRIDE);
    const uint32_t counts = static_cast<uint32_t>(
        reinterpret_cast<uintptr_t>(&state->counts[index]));
    const uint32_t icon_slot = static_cast<uint32_t>(
        reinterpret_cast<uintptr_t>(&g_icon_cache[index].image));
    ctx->eax = row;
    ctx->edx = counts;
    ctx->ecx = icon_slot;
    ctx->row_local = row;
    ctx->buffer_local = counts;
    ctx->array_local = icon_slot;
    SetLoopTarget(g_host_base + kUiContinueRva);
}

} // namespace

extern "C" uint32_t g_ammo_counter_ui_target = 0;

void AmmoCounterPrivateInitialize(uintptr_t host_base) {
    FreeAllThreadStates();
    g_host_base = host_base;
    g_image_size = 0;
    g_ammo_table_base = 0;
    if (host_base) {
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(host_base);
        if (dos->e_magic == IMAGE_DOS_SIGNATURE) {
            const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(
                host_base + static_cast<uintptr_t>(dos->e_lfanew));
            if (nt->Signature == IMAGE_NT_SIGNATURE) {
                g_image_size = nt->OptionalHeader.SizeOfImage;
            }
        }
    }
    g_ammo_counter_ui_target =
        g_host_base ? static_cast<uint32_t>(g_host_base + kUiEndRva) : 0;
    // A new host binding starts a new lifetime for these one-shot diagnostics;
    // the material-id slots are cleared too so a reload names its own ids.
    g_ammo_reference_unavailable_logged.store(0, std::memory_order_relaxed);
    g_ammo_reference_unavailable_suppressed.store(0, std::memory_order_relaxed);
    g_clear_zero_observed.store(0, std::memory_order_relaxed);
    g_clear_zero_suppressed.store(0, std::memory_order_relaxed);
    g_ui_slot_limit_dropped.store(0, std::memory_order_relaxed);
    g_ui_slot_limit_passes.store(0, std::memory_order_relaxed);
    g_ui_record_miss_logged.store(0, std::memory_order_relaxed);
    g_ui_record_miss_suppressed.store(0, std::memory_order_relaxed);
    g_material_chain_oob_logged.store(0, std::memory_order_relaxed);
    for (uint32_t slot = 0; slot < kMaterialChainIdSlots; ++slot) {
        g_material_chain_ids[slot].store(0, std::memory_order_relaxed);
        g_material_chain_slots_used[slot].store(false, std::memory_order_relaxed);
    }
    AIO_LOG_INFO("[AmmoCounterPrivate] host base 0x%08X, image 0x%X bytes, per-aggregation "
                 "records recycled at the FUN_00711510 RET / display-loop end, %zu private "
                 "row(s)",
                 static_cast<unsigned>(g_host_base), g_image_size,
                 static_cast<size_t>(kRowLimit));
}

void AmmoCounterPrivateShutdown() {
    FreeAllThreadStates();
    g_host_base = 0;
    g_image_size = 0;
    g_ammo_table_base = 0;
    g_ammo_counter_ui_target = 0;
    uint32_t cached = 0;
    for (const IconCacheSlot& slot : g_icon_cache) {
        if (slot.image) ++cached;
    }
    if (cached != 0) {
        // The native icon array is process-lifetime too; calling an Image
        // deleting destructor here would run glDeleteTextures outside the
        // render thread's context and under the loader lock.
        AIO_LOG_INFO("[AmmoCounterPrivate] %u private icon Image(s) stay in the process-lifetime "
                     "UI cache; no engine destructor is called during shutdown", cached);
    }
}

uint32_t AmmoCounterPrivateLiveStateCount() {
    uint32_t count = g_first.buffer ? 1u : 0u;
    for (BufferState* state = g_overflow; state; state = state->next) ++count;
    return count;
}

uint32_t AmmoCounterPrivateFreeStateCount() {
    uint32_t count = 0;
    for (BufferState* state = g_free; state; state = state->next) ++count;
    return count;
}

uint32_t AmmoCounterPrivateCachedIconCount() {
    uint32_t count = 0;
    for (const IconCacheSlot& slot : g_icon_cache) {
        if (slot.image) ++count;
    }
    return count;
}

uint32_t AmmoCounterPrivateHeapRecordBlocks() {
    return g_heap_record_blocks.load(std::memory_order_relaxed);
}

void AmmoCounterPrivateSetAmmoTableBase(uint32_t row_base) {
    g_ammo_table_base = row_base;
    AIO_LOG_INFO("[AmmoCounterPrivate] live Ammo row base 0x%08X (%s)", row_base,
                 GetUnionAmmoTable() ? "union table" : "native table");
}

void AmmoCounterPrivateResetBuffer(void* buffer) {
    // HK-AC-00 calls this only for clear=1, which is the native memset that
    // starts a new aggregate; the side counts must start from zero at the same
    // instant. clear=0 never reaches here (the native aggregate keeps
    // accumulating). This is also the normal record-creation point: every one
    // of the six captured callers passes clear=1 before any writer runs.
    BufferState* state = EnsureState(buffer);
    if (!state) return;
    std::memset(state->counts, 0, sizeof(state->counts));
}

void AmmoCounterPrivateAdd(void* buffer, uint32_t ordinal, int32_t count) {
    if (count == 0) return;
    const uint32_t rows = ShadowTable::Instance().GetAmmoCounterPrivateRowCount();
    if (ordinal >= rows) {
        if (g_unbound_row_logged.fetch_add(1, std::memory_order_relaxed) == 0) {
            AIO_LOG_ERROR("[AmmoCounterPrivate] private counter ordinal %u is outside the %u-row "
                          "payload; the count is refused", ordinal, rows);
        }
        return;
    }
    BufferState* state = EnsureState(buffer);
    if (!state) return;
    state->counts[ordinal] += count;
}

extern "C" void HKAC00_ResetIfClear(void* buffer, uint32_t clear) {
    if (clear != 0) AmmoCounterPrivateResetBuffer(buffer);
}

extern "C" void HKAC05_ReleaseAtReturn(void* buffer, uint32_t clear,
                                       uintptr_t return_address) {
    if (!buffer) return;
    // clear=0 is the native accumulation path (the nested Team walk re-enters
    // FUN_00711510 on the same buffer). The side counts must keep accumulating
    // and no release may happen here; the enclosing clear=1 call ends the
    // lifetime, so the record belongs to that aggregation tree and is not
    // dangling across calls. This is normal traffic at nested-call rates, not
    // an error, so the first observation is logged once per host binding and
    // the rest are only counted.
    if (clear == 0) {
        if (g_clear_zero_observed.fetch_add(1, std::memory_order_relaxed) == 0) {
            AIO_LOG_INFO("[AmmoCounterPrivate] FUN_00711510 clear=0 accumulation on buffer "
                         "0x%08X; the record is kept until the enclosing clear=1 aggregation "
                         "ends", static_cast<unsigned>(reinterpret_cast<uintptr_t>(buffer)));
        } else {
            g_clear_zero_suppressed.fetch_add(1, std::memory_order_relaxed);
        }
        return;
    }
    // The display call site's record is consumed after FUN_00711510 returns by
    // the UI loop in the same frame; HK-AC-04 releases it at the loop end.
    if (g_host_base != 0 &&
        return_address == g_host_base + kUiAggregateCallSiteRva) {
        return;
    }
    // Every other caller reads only the native aggregate dwords after the
    // call, and its clear=1 memset has already ended the previous lifetime.
    ReleaseBuffer(buffer);
}

extern "C" void HKAC01_AccumulateTreeNode(uint32_t node, uint32_t buffer) {
    if (!node || !buffer) return;
    uint32_t ammo_id = 0;
    int32_t count = 0;
    std::memcpy(&ammo_id, reinterpret_cast<const void*>(node + 0x10), sizeof(ammo_id));
    std::memcpy(&count, reinterpret_cast<const void*>(node + 0x14), sizeof(count));
    uint32_t ordinal = 0;
    if (ShadowTable::Instance().GetPrivateAmmoCounterBinding(ammo_id, ordinal)) {
        AmmoCounterPrivateAdd(reinterpret_cast<void*>(buffer), ordinal, count);
        return;
    }
    const uint32_t reference = ReadAmmoCounterReference(ammo_id);
    if (reference == UINT32_MAX) {
        // The table has no row for this id, so the native increment has no
        // destination. Say so instead of letting the category vanish.
        LogAmmoReferenceUnavailable(ammo_id, "");
        return;
    }
    if (reference < NATIVE_AMMO_COUNTER_ROW_COUNT) {
        AddNativeCount(buffer, reference, count);
        return;
    }
    if (g_native_category_oob_logged.fetch_add(1, std::memory_order_relaxed) == 0) {
        AIO_LOG_ERROR("[AmmoCounterPrivate] Ammo %u carries untranslated counter reference "
                      "0x%08X in the native aggregate path; the write is refused",
                      ammo_id, reference);
    }
}

extern "C" void HKAC02_LauncherAccumulate(uint32_t launcher, uint32_t buffer) {
    if (!launcher || !buffer) return;
    uint32_t smallarm_id = 0;
    uint32_t ammo_id = 0;
    int32_t count = 0;
    uint32_t availability = 0;
    std::memcpy(&smallarm_id, reinterpret_cast<const void*>(launcher + 0x5C),
                sizeof(smallarm_id));
    std::memcpy(&ammo_id, reinterpret_cast<const void*>(launcher + 0x1C), sizeof(ammo_id));
    std::memcpy(&count, reinterpret_cast<const void*>(launcher + 0x20), sizeof(count));
    std::memcpy(&availability, reinterpret_cast<const void*>(launcher + 0x18),
                sizeof(availability));

    const uint32_t smallarm_rows = SmallarmRowLimit();
    const bool row_in_table = smallarm_id < smallarm_rows;

    // Smallarm +0x174: the native body increments the category's aggregate
    // dword unconditionally, even when the Ammo count is not positive.
    if (row_in_table) {
        const uint32_t smallarm_reference = ReadSmallarmCounterReference(smallarm_id);
        if (smallarm_reference != UINT32_MAX) {
            if (smallarm_reference >= PRIVATE_AMMO_COUNTER_REFERENCE_BASE &&
                smallarm_reference < PRIVATE_AMMO_COUNTER_REFERENCE_END) {
                AmmoCounterPrivateAdd(reinterpret_cast<void*>(buffer),
                                      smallarm_reference - PRIVATE_AMMO_COUNTER_REFERENCE_BASE, 1);
            } else if (smallarm_reference < NATIVE_AMMO_COUNTER_ROW_COUNT) {
                AddNativeCount(buffer, smallarm_reference, 1);
            } else if (g_native_category_oob_logged.fetch_add(1, std::memory_order_relaxed) == 0) {
                AIO_LOG_ERROR("[AmmoCounterPrivate] smallarm %u carries untranslated counter "
                              "reference 0x%08X; the increment is refused",
                              smallarm_id, smallarm_reference);
            }
        }
    } else if (g_smallarm_row_oob_logged.fetch_add(1, std::memory_order_relaxed) == 0) {
        AIO_LOG_ERROR("[AmmoCounterPrivate] smallarm %u is outside the %u-row table; the launcher "
                      "counter writes are refused", smallarm_id, smallarm_rows);
    }

    // Launcher +0x1C/+0x20: Ammo id and positive count.
    if (count > 0) {
        uint32_t ordinal = 0;
        if (ShadowTable::Instance().GetPrivateAmmoCounterBinding(ammo_id, ordinal)) {
            AmmoCounterPrivateAdd(reinterpret_cast<void*>(buffer), ordinal, count);
        } else {
            const uint32_t reference = ReadAmmoCounterReference(ammo_id);
            if (reference == UINT32_MAX) {
                // Not diagnosed anywhere else: the launcher path never reads
                // the smallarm row's +0x174 for this id.
                LogAmmoReferenceUnavailable(ammo_id, "launcher ");
            } else if (reference < NATIVE_AMMO_COUNTER_ROW_COUNT) {
                AddNativeCount(buffer, reference, count);
            } else if (g_native_category_oob_logged.fetch_add(1, std::memory_order_relaxed) == 0) {
                AIO_LOG_ERROR("[AmmoCounterPrivate] Ammo %u carries untranslated counter "
                              "reference 0x%08X in the launcher path; the write is refused",
                              ammo_id, reference);
            }
        }
    }

    // Availability increment (native buffer[5]). The native code runs the
    // material chain on the row's own +0x34 id. The smallarm material producer
    // now emits a host material id for every converted row it installs and
    // refuses a row whose source chain is not byte-for-byte identical to the
    // host chain at that id; the installed converted rows were re-read against
    // the host primary/secondary tables (9 true, 16 false of 25), so the same
    // native chain is reproduced for them instead of a blanket refusal. Rows
    // without that proof never reach this table.
    if (availability == 0 && row_in_table) {
        uint8_t* base = SmallarmRowBase();
        uint32_t material_id = 0;
        std::memcpy(&material_id,
                    base + static_cast<size_t>(smallarm_id) * PERSONNEL_SMALLARM_STRIDE + 0x34,
                    sizeof(material_id));
        if (MaterialAvailableNative(material_id)) {
            AddNativeCount(buffer, 5, 1);
        }
    }
}

extern "C" uint32_t HKAC03_ResolveCategory(uint32_t ammo_id) {
    const uint32_t reference = ReadAmmoCounterReference(ammo_id);
    if (reference == UINT32_MAX) {
        // No row is addressable, so the display filter cannot resolve a
        // category and returns the native "skip" flag. Say which id did that.
        LogAmmoReferenceUnavailable(ammo_id, "display filter ");
        return 0;
    }
    if (reference >= PRIVATE_AMMO_COUNTER_REFERENCE_BASE &&
        reference < PRIVATE_AMMO_COUNTER_REFERENCE_END) {
        const uint8_t* row = ShadowTable::Instance().GetAmmoCounterPrivateRow(
            reference - PRIVATE_AMMO_COUNTER_REFERENCE_BASE);
        if (!row) {
            // A tagged private reference reached the display filter without a
            // prepared row behind it. This is a load-order/stale-payload fault,
            // not a native row, so it is named once rather than returning a
            // silent "skip" flag that looks like a legitimate empty category.
            if (g_native_category_oob_logged.fetch_add(1, std::memory_order_relaxed) == 0) {
                AIO_LOG_ERROR("[AmmoCounterPrivate] Ammo %u carries private counter reference "
                              "0x%08X, but the prepared payload has no row %u; returning "
                              "flag 0",
                              ammo_id, reference,
                              reference - PRIVATE_AMMO_COUNTER_REFERENCE_BASE);
            }
            return 0;
        }
        // The native code uses the result only as a row index for the +0x06
        // flag test and returns early on zero. Native row 1's +0x06 is nonzero
        // (the install gate verifies it), so 1 reproduces "flag set"; 0 skips.
        return row[6] != 0 ? 1u : 0u;
    }
    if (reference < NATIVE_AMMO_COUNTER_ROW_COUNT) return reference;
    if (g_native_category_oob_logged.fetch_add(1, std::memory_order_relaxed) == 0) {
        AIO_LOG_ERROR("[AmmoCounterPrivate] Ammo %u carries untranslated counter reference "
                      "0x%08X in the display filter; returning flag 0", ammo_id, reference);
    }
    return 0;
}

// HK-AC-06: the vehicle branch of FUN_007311E0 aggregates into its own stack
// buffer (zero fill at 0x00732E28..0x00732E46, FUN_005142C0 call at 0x00732E55)
// and never enters Team::+0x80, so HK-AC-00 creates no record and the display
// loop would report "the native aggregate has no live record" once per vehicle
// pass. Creating it here gives the converted counts the same lifetime as the
// Team path: HK-AC-04 releases it at this frame's loop bound (0x007331F5), on
// the same buffer address the loop derives from its count local.
extern "C" void HKAC06_EnsureAggregationRecord(void* buffer) {
    if (!buffer) return;
    (void)EnsureState(buffer);
}

extern "C" void HKAC04_UiLoopControl(AmmoCounterUiLoopCtx* ctx, uint32_t eax, uint32_t edx,
                                     uint32_t ecx, uintptr_t ebp, uint32_t edi) {
    if (!ctx) return;
    FillContext(ctx, eax, edx, ecx, ebp);
    SetLoopTarget(g_host_base ? g_host_base + kUiEndRva : 0);
    if (!g_host_base) return;

    const uint32_t native_start = static_cast<uint32_t>(g_host_base + kUiNativeRow1Rva);
    const uint32_t native_end = static_cast<uint32_t>(g_host_base + kUiNativeEndRva);
    // Native rows row1..row37: the original compare/jump continues the loop.
    if (eax >= native_start && eax < native_end) {
        SetLoopTarget(g_host_base + kUiContinueRva);
        return;
    }

    const uint8_t* payload = ShadowTable::Instance().GetAmmoCounterPrivatePayloadBase();
    const uint32_t rows = ShadowTable::Instance().GetAmmoCounterPrivateRowCount();

    if (eax == native_end) {
        // Native loop finished. The count local has advanced 37 times from
        // buffer+4, so it names buffer+0x98 exactly.
        const uint32_t count_pointer =
            *reinterpret_cast<uint32_t*>(ebp - kUiCountLocalOffset);
        if (count_pointer < kUiNativeAggregateBytes) {
            LogUiRecordMiss("the native count local is below the aggregate size", count_pointer, 0);
            return;
        }
        BufferState* state = FindState(
            reinterpret_cast<void*>(static_cast<uintptr_t>(count_pointer - kUiNativeAggregateBytes)));
        if (!state) {
            LogUiRecordMiss("the native aggregate has no live record", count_pointer, 0);
            return;
        }
        if (!HasPositiveCount(*state) || !payload || rows == 0) {
            // Nothing to draw for this pass (no converted count, or the pack
            // prepared no private row); the record has been consumed.
            ReleaseStateRecord(state);
            return;
        }
        if (edi >= 6) {
            // Six native icon positions are a panel capacity, not a data
            // error: a converted category with a positive count is simply not
            // drawn this pass. Count the drops, name the first pass once, and
            // never treat it as an error or overwrite a native icon. The pass
            // ends here; the next frame's FUN_00711510 clear=1 starts a fresh
            // record and re-accumulates, so releasing is safe.
            uint32_t dropped = 0;
            uint32_t first_index = 0;
            int32_t first_count = 0;
            for (uint32_t i = 0; i < rows; ++i) {
                if (state->counts[i] > 0) {
                    if (dropped == 0) {
                        first_index = i;
                        first_count = state->counts[i];
                    }
                    ++dropped;
                }
            }
            if (dropped != 0) {
                g_ui_slot_limit_dropped.fetch_add(dropped, std::memory_order_relaxed);
                if (g_ui_slot_limit_passes.fetch_add(1, std::memory_order_relaxed) == 0) {
                    AIO_LOG_INFO("[AmmoCounterPrivate] %u converted counter categor(ies) were not "
                                 "drawn this pass because the six native icon positions are full "
                                 "(first: category %u count %d); panel capacity, not a data "
                                 "fault",
                                 dropped, first_index, first_count);
                }
            }
            ReleaseStateRecord(state);
            return;
        }
        SwitchToPrivateRow(ctx, state, 0, payload);
        return;
    }

    // Converted-row iteration: the native block advanced EAX by 0x24, so EAX is
    // the next converted row's icon pointer.
    const uintptr_t start = reinterpret_cast<uintptr_t>(payload) + AMMO_COUNTER_ICON_OFFSET;
    const uintptr_t end = start + static_cast<size_t>(rows) * AMMO_COUNTER_ROW_STRIDE;
    const uintptr_t current = eax;
    if (current < start) return;
    if (current >= end) {
        // One past the last private row: the display pass consumed the record.
        // The native tail advances the count local by 4 per row, so at this
        // point it is begin + rows*4.
        BufferState* state = FindStateByEndPointer(ctx->buffer_local, rows);
        if (state) {
            ReleaseStateRecord(state);
        } else {
            LogUiRecordMiss("no live record ends at the expected one-past pointer",
                            ctx->buffer_local, rows);
        }
        return;
    }
    if ((current - start) % AMMO_COUNTER_ROW_STRIDE != 0) return;
    const uint32_t index = static_cast<uint32_t>((current - start) / AMMO_COUNTER_ROW_STRIDE);
    if (index >= rows) return;
    uint32_t pointer_index = 0;
    BufferState* state = FindStateByCountPointer(ctx->buffer_local, pointer_index);
    if (!state) {
        LogUiRecordMiss("no live record owns the count pointer of a converted row",
                        ctx->buffer_local, index);
        return;
    }
    if (pointer_index != index) {
        LogUiRecordMiss("the converted row and its count slot disagree",
                        ctx->buffer_local, index);
        return;
    }
    SwitchToPrivateRow(ctx, state, index, payload);
}

} // namespace aio
