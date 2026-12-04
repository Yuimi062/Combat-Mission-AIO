#include "sv_slab.h"

#include "canonical_tables.h"

#include <windows.h>
#include <intrin.h>
#include <string.h>

namespace aio {
namespace {

constexpr uint32_t kNativeA = 31;
constexpr uint32_t kNativeB = 11;
constexpr size_t kMinSlabBytes = 64u * 1024u;
constexpr uint32_t kBorrowDepth = 8;

// Header plus the two frozen lanes. Management fields stay in the header;
// pointer slots still begin at chunk+1. half 0/4 is not stored here.
struct SvChunkImpl {
    SvChunkImpl* next;
    uint32_t owner;
    uint32_t extra_a;
    uint32_t extra_b;
    LONG borrows;
    uint32_t retiring;
    struct SvSlab* slab;
};

struct SvSlab {
    SvSlab* next;
    uint32_t live;
    uint32_t capacity;
    uint32_t generation;
    SvChunkImpl* free_head;
};


CRITICAL_SECTION g_lock;
bool g_lock_ready = false;
bool g_hooks_installed = false;
bool g_sized = false;
uint32_t g_generation = 0;
uint32_t g_rows[2] = {kNativeA, kNativeB};
uint32_t g_extra[2] = {0, 0};
size_t g_slot_bytes = 0;
size_t g_slab_bytes = 0;
size_t g_header_bytes = 0;
uint32_t g_capacity = 0;
SvChunkImpl* g_owners = nullptr;
SvChunkImpl* g_retiring = nullptr;
SvSlab* g_slabs = nullptr;

__declspec(thread) SvChunkImpl* t_borrow_stack[kBorrowDepth];
__declspec(thread) uint32_t t_borrow_depth = 0;
__declspec(thread) uint32_t t_release_stack[kBorrowDepth];
__declspec(thread) uint32_t t_release_depth = 0;

bool CheckedAdd(size_t a, size_t b, size_t* out) {
    if (a > static_cast<size_t>(-1) - b) return false;
    *out = a + b;
    return true;
}

bool AlignUp(size_t value, size_t align, size_t* out) {
    if (align == 0 || (align & (align - 1)) != 0) return false;
    if (value > static_cast<size_t>(-1) - (align - 1)) return false;
    *out = (value + align - 1) & ~(align - 1);
    return true;
}

void EnsureLock() {
    if (g_lock_ready) return;
    InitializeCriticalSection(&g_lock);
    g_lock_ready = true;
}

bool ComputeSlotBytes(uint32_t extra_a, uint32_t extra_b, size_t* out) {
    const uint64_t lanes = static_cast<uint64_t>(extra_a) + extra_b;
    if (lanes > 0xffffffffu) return false;
    const uint64_t pointers = lanes * 2u;
    const uint64_t raw = sizeof(SvChunkImpl) + pointers * sizeof(void*);
    if (raw > static_cast<uint64_t>(static_cast<size_t>(-1)) - 15u) return false;
    *out = static_cast<size_t>((raw + 15u) & ~15u);
    return *out >= sizeof(SvChunkImpl);
}

bool ComputeSlabBytes(size_t slot_bytes, size_t* slab_bytes, size_t* header_bytes,
                      uint32_t* capacity) {
    SYSTEM_INFO info{};
    GetSystemInfo(&info);
    const size_t gran = info.dwAllocationGranularity != 0 ? info.dwAllocationGranularity
                                                          : kMinSlabBytes;
    size_t header = 0;
    if (!AlignUp(sizeof(SvSlab), 16, &header)) return false;
    size_t body = 0;
    if (!CheckedAdd(header, slot_bytes, &body)) return false;
    const size_t want = body > kMinSlabBytes ? body : kMinSlabBytes;
    size_t slab = 0;
    if (!AlignUp(want, gran, &slab)) return false;
    if (slab < body) return false;
    const size_t slots = (slab - header) / slot_bytes;
    if (slots == 0 || slots > 0xffffffffu) return false;
    *slab_bytes = slab;
    *header_bytes = header;
    *capacity = static_cast<uint32_t>(slots);
    return true;
}

bool AnyLiveLocked() {
    if (g_owners != nullptr || g_retiring != nullptr) return true;
    for (const SvSlab* slab = g_slabs; slab != nullptr; slab = slab->next) {
        if (slab->live != 0) return true;
    }
    return false;
}

bool AnyBusyLocked() {
    if (t_borrow_depth != 0 || t_release_depth != 0) return true;
    if (AnyLiveLocked()) return true;
    for (const SvSlab* slab = g_slabs; slab != nullptr; slab = slab->next) {
        if (g_slot_bytes == 0 || g_header_bytes == 0 || slab->capacity == 0) return true;
        const auto* base = reinterpret_cast<const uint8_t*>(slab) + g_header_bytes;
        for (uint32_t i = 0; i < slab->capacity; ++i) {
            const auto* chunk = reinterpret_cast<const SvChunkImpl*>(
                base + static_cast<size_t>(i) * g_slot_bytes);
            if (chunk->borrows != 0 || chunk->retiring != 0 || chunk->owner != 0) return true;
        }
    }
    return false;
}

void FreeSlabList(SvSlab* slab) {
    while (slab != nullptr) {
        SvSlab* next = slab->next;
        VirtualFree(slab, 0, MEM_RELEASE);
        slab = next;
    }
}

SvChunkImpl* FindOwnerLocked(uint32_t owner) {
    for (SvChunkImpl* it = g_owners; it != nullptr; it = it->next) {
        if (it->owner == owner) return it;
    }
    return nullptr;
}

SvChunkImpl* FindRetiringLocked(uint32_t owner) {
    for (SvChunkImpl* it = g_retiring; it != nullptr; it = it->next) {
        if (it->owner == owner && it->retiring != 0) return it;
    }
    return nullptr;
}

bool ThisThreadReleasing(uint32_t owner) {
    for (uint32_t i = 0; i < t_release_depth; ++i) {
        if (t_release_stack[i] == owner) return true;
    }
    return false;
}

// Caller holds g_lock. A retiring owner must not be given a new slot.
bool AcquireBlockedLocked(uint32_t owner) {
    return ThisThreadReleasing(owner) || FindRetiringLocked(owner) != nullptr;
}

void PublishFreeSlots(SvSlab* slab) {
    auto* base = reinterpret_cast<uint8_t*>(slab) + g_header_bytes;
    slab->free_head = nullptr;
    slab->live = 0;
    slab->generation = g_generation;
    for (uint32_t i = 0; i < slab->capacity; ++i) {
        auto* chunk = reinterpret_cast<SvChunkImpl*>(base + static_cast<size_t>(i) * g_slot_bytes);
        memset(chunk, 0, g_slot_bytes);
        chunk->slab = slab;
        chunk->next = slab->free_head;
        slab->free_head = chunk;
    }
}

SvChunkImpl* TakeFreeLocked() {
    for (SvSlab* slab = g_slabs; slab != nullptr; slab = slab->next) {
        if (slab->free_head == nullptr) continue;
        SvChunkImpl* chunk = slab->free_head;
        slab->free_head = chunk->next;
        ++slab->live;
        return chunk;
    }
    return nullptr;
}

bool BeginBorrowLocked(SvChunkImpl* chunk) {
    if (t_borrow_depth >= kBorrowDepth) return false;
    InterlockedIncrement(&chunk->borrows);
    t_borrow_stack[t_borrow_depth++] = chunk;
    return true;
}

void InitPublished(SvChunkImpl* chunk, uint32_t owner) {
    SvSlab* slab = chunk->slab;
    memset(chunk, 0, g_slot_bytes);
    chunk->slab = slab;
    chunk->owner = owner;
    chunk->extra_a = g_extra[0];
    chunk->extra_b = g_extra[1];
    chunk->next = g_owners;
    g_owners = chunk;
}

SvSlab* UnlinkEmptyLocked(SvSlab* slab) {
    if (slab == nullptr || slab->live != 0) return nullptr;
    SvSlab** link = &g_slabs;
    while (*link != nullptr && *link != slab) link = &(*link)->next;
    if (*link != slab) return nullptr;
    *link = slab->next;
    slab->next = nullptr;
    slab->free_head = nullptr;
    return slab;
}

// Caller holds g_lock. The slot was published but this thread did not keep a
// borrow. Put it back on the free list and unlink the slab if that empties it.
SvSlab* ReturnPublishedLocked(SvChunkImpl* chunk) {
    if (chunk == nullptr) return nullptr;
    SvChunkImpl** link = &g_owners;
    while (*link != nullptr && *link != chunk) link = &(*link)->next;
    if (*link == chunk) *link = chunk->next;
    SvSlab* slab = chunk->slab;
    memset(chunk, 0, g_slot_bytes);
    chunk->slab = slab;
    chunk->owner = 0;
    chunk->retiring = 0;
    if (slab == nullptr) return nullptr;
    chunk->next = slab->free_head;
    slab->free_head = chunk;
    if (slab->live != 0) --slab->live;
    return UnlinkEmptyLocked(slab);
}

}  // namespace

SvFreezeResult SvPoolFreeze(uint32_t generation, uint32_t rows_a, uint32_t rows_b) {
    if (rows_a < kNativeA || rows_b < kNativeB) return SvFreezeResult::Failed;
    const uint32_t extra_a = rows_a - kNativeA;
    const uint32_t extra_b = rows_b - kNativeB;
    EnsureLock();
    EnterCriticalSection(&g_lock);
    if (g_sized && (g_generation != generation || g_rows[0] != rows_a || g_rows[1] != rows_b)) {
        if (AnyLiveLocked()) {
            LeaveCriticalSection(&g_lock);
            return SvFreezeResult::Failed;
        }
        SvSlab* dead = g_slabs;
        g_slabs = nullptr;
        g_owners = nullptr;
        g_retiring = nullptr;
        g_sized = false;
        LeaveCriticalSection(&g_lock);
        FreeSlabList(dead);
        EnterCriticalSection(&g_lock);
    }
    g_generation = generation;
    g_rows[0] = rows_a;
    g_rows[1] = rows_b;
    g_extra[0] = extra_a;
    g_extra[1] = extra_b;
    if (extra_a == 0 && extra_b == 0) {
        g_slot_bytes = 0;
        g_slab_bytes = 0;
        g_header_bytes = 0;
        g_capacity = 0;
        g_sized = true;
        LeaveCriticalSection(&g_lock);
        return SvFreezeResult::NoOverflow;
    }
    size_t slot_bytes = 0;
    size_t slab_bytes = 0;
    size_t header_bytes = 0;
    uint32_t capacity = 0;
    if (!ComputeSlotBytes(extra_a, extra_b, &slot_bytes) ||
        !ComputeSlabBytes(slot_bytes, &slab_bytes, &header_bytes, &capacity)) {
        LeaveCriticalSection(&g_lock);
        return SvFreezeResult::Failed;
    }
    g_slot_bytes = slot_bytes;
    g_slab_bytes = slab_bytes;
    g_header_bytes = header_bytes;
    g_capacity = capacity;
    g_sized = true;
    LeaveCriticalSection(&g_lock);
    return SvFreezeResult::Ready;
}

bool SvPoolHooksInstalled() {
    return g_hooks_installed;
}

void SvPoolNoteHooksInstalled() {
    g_hooks_installed = true;
}

bool SvPoolHasLiveReservation() {
    if (t_borrow_depth != 0 || t_release_depth != 0) return true;
    if (!g_lock_ready) return false;
    if (!TryEnterCriticalSection(&g_lock)) return true;
    const bool live = AnyBusyLocked();
    LeaveCriticalSection(&g_lock);
    return live;
}

void SvPoolNoteHooksRemoved() {
    g_hooks_installed = false;
}

uint32_t SvPoolUnionRows(uint32_t arm) {
    if (arm > 1) return 0;
    return g_rows[arm];
}

SvChunk* SvPoolAcquire(uint32_t owner) {
    if (!g_lock_ready || !g_sized || owner == 0) return nullptr;
    if (g_extra[0] == 0 && g_extra[1] == 0) return nullptr;
    if (CanonicalTables::Instance().Generation() != g_generation) return nullptr;
    if (ThisThreadReleasing(owner)) return nullptr;
    for (;;) {
        EnterCriticalSection(&g_lock);
        if (!g_sized || CanonicalTables::Instance().Generation() != g_generation) {
            LeaveCriticalSection(&g_lock);
            return nullptr;
        }
        if (t_borrow_depth >= kBorrowDepth) {
            LeaveCriticalSection(&g_lock);
            return nullptr;
        }
        if (AcquireBlockedLocked(owner)) {
            LeaveCriticalSection(&g_lock);
            return nullptr;
        }
        SvChunkImpl* existing = FindOwnerLocked(owner);
        if (existing != nullptr) {
            if (!BeginBorrowLocked(existing)) {
                LeaveCriticalSection(&g_lock);
                return nullptr;
            }
            LeaveCriticalSection(&g_lock);
            return reinterpret_cast<SvChunk*>(existing);
        }
        SvChunkImpl* slot = TakeFreeLocked();
        if (slot != nullptr) {
            InitPublished(slot, owner);
            if (!BeginBorrowLocked(slot)) {
                SvSlab* empty = ReturnPublishedLocked(slot);
                LeaveCriticalSection(&g_lock);
                if (empty != nullptr) VirtualFree(empty, 0, MEM_RELEASE);
                return nullptr;
            }
            LeaveCriticalSection(&g_lock);
            return reinterpret_cast<SvChunk*>(slot);
        }
        LeaveCriticalSection(&g_lock);

        auto* slab = static_cast<SvSlab*>(
            VirtualAlloc(nullptr, g_slab_bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
        if (slab == nullptr) return nullptr;
        EnterCriticalSection(&g_lock);
        if (!g_sized || CanonicalTables::Instance().Generation() != g_generation ||
            g_slab_bytes == 0) {
            LeaveCriticalSection(&g_lock);
            VirtualFree(slab, 0, MEM_RELEASE);
            return nullptr;
        }
        if (AcquireBlockedLocked(owner)) {
            LeaveCriticalSection(&g_lock);
            VirtualFree(slab, 0, MEM_RELEASE);
            return nullptr;
        }
        existing = FindOwnerLocked(owner);
        if (existing != nullptr) {
            LeaveCriticalSection(&g_lock);
            VirtualFree(slab, 0, MEM_RELEASE);
            continue;
        }
        if (g_capacity == 0 || g_header_bytes == 0 || g_slot_bytes == 0) {
            LeaveCriticalSection(&g_lock);
            VirtualFree(slab, 0, MEM_RELEASE);
            return nullptr;
        }
        slab->capacity = g_capacity;
        slab->next = g_slabs;
        g_slabs = slab;
        PublishFreeSlots(slab);
        slot = TakeFreeLocked();
        if (slot == nullptr) {
            SvSlab* empty = UnlinkEmptyLocked(slab);
            LeaveCriticalSection(&g_lock);
            if (empty != nullptr) VirtualFree(empty, 0, MEM_RELEASE);
            return nullptr;
        }
        InitPublished(slot, owner);
        if (!BeginBorrowLocked(slot)) {
            SvSlab* empty = ReturnPublishedLocked(slot);
            LeaveCriticalSection(&g_lock);
            if (empty != nullptr) VirtualFree(empty, 0, MEM_RELEASE);
            return nullptr;
        }
        LeaveCriticalSection(&g_lock);
        return reinterpret_cast<SvChunk*>(slot);
    }
}

void** SvPoolSlotAddr(SvChunk* chunk, uint32_t arm, uint32_t half, uint32_t extra_idx) {
    if (chunk == nullptr || arm > 1) return nullptr;
    auto* impl = reinterpret_cast<SvChunkImpl*>(chunk);
    const uint32_t lane = half == 4u ? 1u : 0u;
    if (half != 0u && half != 4u) return nullptr;
    const uint32_t width = arm == 0 ? impl->extra_a : impl->extra_b;
    if (extra_idx >= width) return nullptr;
    auto* base = reinterpret_cast<void**>(reinterpret_cast<uint8_t*>(impl) + sizeof(SvChunkImpl));
    if (arm == 0) return base + extra_idx * 2u + lane;
    return base + impl->extra_a * 2u + extra_idx * 2u + lane;
}

void SvPoolEndBorrow() {
    if (t_borrow_depth == 0) return;
    SvChunkImpl* chunk = t_borrow_stack[--t_borrow_depth];
    t_borrow_stack[t_borrow_depth] = nullptr;
    if (chunk != nullptr) InterlockedDecrement(&chunk->borrows);
}

SvChunk* SvPoolDetach(uint32_t owner) {
    if (!g_lock_ready || owner == 0) return nullptr;
    EnterCriticalSection(&g_lock);
    SvChunkImpl* found = FindOwnerLocked(owner);
    if (found == nullptr || found->retiring != 0) {
        LeaveCriticalSection(&g_lock);
        return nullptr;
    }
    SvChunkImpl** link = &g_owners;
    while (*link != nullptr && *link != found) link = &(*link)->next;
    if (*link == found) *link = found->next;
    found->retiring = 1;
    found->next = g_retiring;
    g_retiring = found;
    LeaveCriticalSection(&g_lock);
    return reinterpret_cast<SvChunk*>(found);
}

void SvPoolDestroyAndReturn(SvChunk* chunk) {
    if (chunk == nullptr || !g_lock_ready) return;
    auto* impl = reinterpret_cast<SvChunkImpl*>(chunk);
    EnterCriticalSection(&g_lock);
    if (impl->retiring != 1 || impl->owner == 0) {
        LeaveCriticalSection(&g_lock);
        return;
    }
    impl->retiring = 2;
    const uint32_t owner = impl->owner;
    const uint32_t extra_a = impl->extra_a;
    const uint32_t extra_b = impl->extra_b;
    LeaveCriticalSection(&g_lock);

    const bool pushed = t_release_depth < kBorrowDepth;
    if (pushed) t_release_stack[t_release_depth++] = owner;
    while (InterlockedCompareExchange(&impl->borrows, 0, 0) != 0) {
        YieldProcessor();
    }
    auto* slots = reinterpret_cast<void**>(reinterpret_cast<uint8_t*>(impl) + sizeof(SvChunkImpl));
    const size_t count = (static_cast<size_t>(extra_a) + extra_b) * 2u;
    for (size_t i = 0; i < count; ++i) {
        void* object = slots[i];
        if (object == nullptr) continue;
        slots[i] = nullptr;
        void** vptr = *reinterpret_cast<void***>(object);
        if (vptr == nullptr || vptr[0] == nullptr) continue;
        using DestroyFn = void(__thiscall*)(void*, int);
        reinterpret_cast<DestroyFn>(vptr[0])(object, 1);
    }

    SvSlab* empty = nullptr;
    EnterCriticalSection(&g_lock);
    SvChunkImpl** link = &g_retiring;
    while (*link != nullptr && *link != impl) link = &(*link)->next;
    if (*link == impl) {
        *link = impl->next;
        SvSlab* slab = impl->slab;
        memset(impl, 0, g_slot_bytes);
        impl->slab = slab;
        if (slab != nullptr) {
            impl->next = slab->free_head;
            slab->free_head = impl;
            if (slab->live != 0) --slab->live;
            empty = UnlinkEmptyLocked(slab);
        }
    }
    LeaveCriticalSection(&g_lock);
    if (empty != nullptr) VirtualFree(empty, 0, MEM_RELEASE);
    if (pushed && t_release_depth != 0) {
        --t_release_depth;
        t_release_stack[t_release_depth] = 0;
    }
}

}  // namespace aio

extern "C" void __cdecl HK_SV_EndBorrow() {
    aio::SvPoolEndBorrow();
}
