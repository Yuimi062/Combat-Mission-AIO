#include "primary_private_route.h"

#include <atomic>
#include <mutex>
#include <vector>

namespace aio {
namespace {

struct PrivatePrimaryEntry {
    uint32_t tag;
    uint32_t ordinal;
};

std::vector<PrivatePrimaryEntry> g_private_primary_entries;
std::atomic<bool> g_private_primary_ready{false};

// 0 = free, bit0 = resolution logged, bit1 = object store logged, bit2 = handoff
// logged, bit3 = Gun+0x60 secondary factory logged. Sized with the table; the
// runtime gates never allocate.
std::mutex g_private_primary_log_mutex;
std::vector<uint8_t> g_private_primary_log_state;

bool MarkLogged(uint32_t ordinal, uint8_t mask) {
    if (ordinal < kPrivatePrimaryFirstOrdinal) return false;
    const size_t index = static_cast<size_t>(ordinal - kPrivatePrimaryFirstOrdinal);
    std::lock_guard<std::mutex> lock(g_private_primary_log_mutex);
    if (index >= g_private_primary_log_state.size()) return false;
    uint8_t& state = g_private_primary_log_state[index];
    if ((state & mask) != 0) return false;
    state = static_cast<uint8_t>(state | mask);
    return true;
}

} // namespace

bool PreparePrivatePrimaryRoute(size_t primary_row_count) {
    std::vector<PrivatePrimaryEntry> candidate;
    const bool has_private_rows = primary_row_count > kPrivatePrimaryFirstOrdinal;
    if (has_private_rows) {
        const size_t private_rows = primary_row_count - kPrivatePrimaryFirstOrdinal;
        // The tag is the low 16 bits of the reference; 0x8000 + i must fit
        // without wrapping into a value that can no longer be recovered by the
        // mask. A pack that would exceed the domain is refused, not truncated.
        constexpr size_t kPrivatePrimaryMaxEntries = 0x8000u;
        if (private_rows > kPrivatePrimaryMaxEntries) {
            g_private_primary_ready.store(false, std::memory_order_release);
            return false;
        }
        try {
            candidate.resize(private_rows);
        } catch (...) {
            g_private_primary_ready.store(false, std::memory_order_release);
            return false;
        }
        for (size_t i = 0; i < private_rows; ++i) {
            candidate[i].tag =
                kPrivatePrimaryTagBase + static_cast<uint32_t>(i);
            candidate[i].ordinal =
                kPrivatePrimaryFirstOrdinal + static_cast<uint32_t>(i);
        }
    }
    {
        std::lock_guard<std::mutex> lock(g_private_primary_log_mutex);
        g_private_primary_log_state.assign(candidate.size(), 0);
        g_private_primary_entries.swap(candidate);
    }
    g_private_primary_ready.store(has_private_rows, std::memory_order_release);
    return true;
}

size_t GetPrivatePrimaryRouteEntryCount() {
    if (!g_private_primary_ready.load(std::memory_order_acquire)) return 0;
    return g_private_primary_entries.size();
}

bool IsPrivatePrimaryTagShape(uint32_t selector) {
    const uint32_t low = selector & 0xFFFFu;
    if (low < kPrivatePrimaryTagBase) return false;
    return selector == low || selector == (0xFFFF0000u | low);
}

uint32_t ResolvePrivatePrimaryTag(uint32_t selector) {
    if (!g_private_primary_ready.load(std::memory_order_acquire)) return 0;
    if (!IsPrivatePrimaryTagShape(selector)) return 0;
    const uint32_t index = (selector & 0xFFFFu) - kPrivatePrimaryTagBase;
    if (index >= g_private_primary_entries.size()) return 0;
    const PrivatePrimaryEntry& entry = g_private_primary_entries[index];
    // The table is built contiguously from tag 0x8000 and ordinal 118; verifying
    // the stored entry keeps the lookup exact instead of trusting arithmetic.
    if (entry.tag != (selector & 0xFFFFu)) return 0;
    if (entry.ordinal < kPrivatePrimaryFirstOrdinal ||
        entry.ordinal >= kPrivatePrimaryFirstOrdinal + g_private_primary_entries.size()) {
        return 0;
    }
    return entry.ordinal;
}

bool IsPrivatePrimaryOrdinal(uint32_t ordinal) {
    if (!g_private_primary_ready.load(std::memory_order_acquire)) return false;
    return ordinal >= kPrivatePrimaryFirstOrdinal &&
           static_cast<size_t>(ordinal - kPrivatePrimaryFirstOrdinal) <
               g_private_primary_entries.size();
}

bool StorePrivatePrimaryIdentity(void* object, size_t object_size, uint32_t ordinal,
                                 uint32_t secondary) {
    if (!object || object_size < kPrivatePrimaryIdentityBytes) return false;
    // Row 0 is a real native weapon row; writing it here would fabricate an
    // identity for a request that could not be carried. Only prepared private
    // ordinals are stored. The secondary follows the same rule, and a nonzero
    // secondary that is not a prepared row is refused instead of publishing a
    // row index no consumer can resolve.
    if (!IsPrivatePrimaryOrdinal(ordinal)) return false;
    if (secondary != 0 && !IsPrivatePrimaryOrdinal(secondary)) return false;
    uint8_t* base = reinterpret_cast<uint8_t*>(object);
    *reinterpret_cast<uint32_t*>(base + 0x5C) = ordinal;
    *reinterpret_cast<uint32_t*>(base + 0x60) = secondary;
    return true;
}

uint32_t MakePrivateWeaponLeafId(uint32_t ordinal) {
    if (!IsPrivatePrimaryOrdinal(ordinal)) return 0;
    const size_t index = static_cast<size_t>(ordinal - kPrivatePrimaryFirstOrdinal);
    // Bounded by the prepared table, which PreparePrivatePrimaryRoute already
    // refuses above 0x8000 rows; the band can therefore never wrap.
    return kPrivateWeaponLeafIdBase + static_cast<uint32_t>(index);
}

size_t GetPrivateWeaponLeafIdLimit() {
    if (!g_private_primary_ready.load(std::memory_order_acquire)) return 0;
    return static_cast<size_t>(kPrivateWeaponLeafIdBase) +
           g_private_primary_entries.size();
}

bool MarkPrivatePrimaryResolutionLogged(uint32_t ordinal) {
    return MarkLogged(ordinal, 0x01u);
}

bool MarkPrivatePrimaryStoredLogged(uint32_t ordinal) {
    return MarkLogged(ordinal, 0x02u);
}

bool MarkPrivatePrimaryHandoffLogged(uint32_t ordinal) {
    return MarkLogged(ordinal, 0x04u);
}

bool MarkPrivatePrimarySecondaryFactoryLogged(uint32_t ordinal) {
    return MarkLogged(ordinal, 0x08u);
}

void ResetPrivatePrimaryLogGates() {
    std::lock_guard<std::mutex> lock(g_private_primary_log_mutex);
    g_private_primary_log_state.assign(g_private_primary_entries.size(), 0);
}

} // namespace aio
