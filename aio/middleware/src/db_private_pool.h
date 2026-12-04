#pragma once

#ifndef AIO_DB_PRIVATE_POOL_H
#define AIO_DB_PRIVATE_POOL_H

#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "shadow_table.h"

namespace aio {

constexpr size_t    kShadowWorkRowStride  = 0x15C;
constexpr size_t    kShadowWorkRowTier    = 0x04;
constexpr size_t    kShadowWorkSlotBase   = 0x08;
constexpr size_t    kShadowWorkSlotStride = 0x14;
constexpr uint32_t  kShadowWorkSlotCount  = 17;

// Wire-format history hard limit. The authoritative mixed-expansion depth is
// aio::kMaxMixedExpansionDepth in shadow_table.h (shared with the load-time gate);
// do not define a second depth constant here.
constexpr uint32_t  kMaxPoolHistoryLen    = kMaxPoolWireHistoryLen;
constexpr uint32_t  kDbGroupArrayOffset   = 0x3570Cu;
constexpr uint32_t  kDbRosterToDbOffset   = 0x168u;
constexpr uintptr_t kRvaToeConstructor    = 0x001826E0u;

#pragma pack(push, 1)
struct NativeGroupSlot {
    uint8_t available = 0;        // +0x00
    uint8_t pad[3] = {0, 0, 0};   // +0x01
    uint32_t pool_id = 0;         // +0x04
    uint32_t vec_begin = 0;       // +0x08 -> ShadowPoolCandidate*
    uint32_t vec_end = 0;         // +0x0C -> ShadowPoolCandidate*
    uint32_t vec_cap = 0;         // +0x10 -> ShadowPoolCandidate*
};
#pragma pack(pop)

static_assert(sizeof(NativeGroupSlot) == 0x14,
              "NativeGroupSlot must match the 0x14-byte purchase DB group slot layout");
static_assert(offsetof(NativeGroupSlot, available) == 0x00, "NativeGroupSlot +0x00");
static_assert(offsetof(NativeGroupSlot, pool_id) == 0x04, "NativeGroupSlot +0x04");
static_assert(offsetof(NativeGroupSlot, vec_begin) == 0x08, "NativeGroupSlot +0x08");
static_assert(offsetof(NativeGroupSlot, vec_end) == 0x0C, "NativeGroupSlot +0x0C");
static_assert(offsetof(NativeGroupSlot, vec_cap) == 0x10, "NativeGroupSlot +0x10");

struct ToeConstructorInputs {
    uint32_t secondary_key = 0; // P4 (month)
    uint32_t primary_key = 0;   // P5 (year)
    uint32_t variant = 0;       // P6 (region)
    uint32_t flag = 0;          // P7 (ignore_rarity)
};

struct ShadowWorkSlot {
    const SubUnitSlot* sub = nullptr;
    uint32_t count = 0;
    uint32_t type_tag = 0;
    uint32_t target = 0;
    uint32_t param1 = 0;
    // Resolved crew-template union row (preserved across SelectorSafeCrewTemplateIndex
    // lowering on param1 so per-db reachability sees merged crew rows >= 749).
    uint32_t crew_union_row = 0;
};

struct ShadowWorkPlan {
    std::vector<ShadowWorkSlot> slots;
    bool blocked = false;
    uint32_t blocked_slot = 0;
    uint32_t blocked_type = 0;
    uint32_t blocked_target = 0;
    std::string blocked_reason;
};

struct PrivatePoolRuntimeSlot {
    uint32_t union_row = 0; // >= NATIVE_POOL_ROW_COUNT (120)
    // NativeGroupSlot MUST stay 4-byte aligned relative to `db + kDbGroupArrayOffset`
    // because FUN_00723FD0 accesses `[db + idx * 4 + 0x3570C + field]`.
    NativeGroupSlot native_slot{};
    std::vector<ShadowPoolCandidate> valid_candidates;
    std::string preview_text;
};

struct DbPrivatePoolState {
    void* db = nullptr;
    bool published = false;
    uint64_t generation = 0;
    std::vector<PrivatePoolRuntimeSlot> pool_slots; // index = union_row - 120
    std::unordered_map<uint32_t, ShadowWorkPlan> work_plans;
    std::vector<uint8_t> work_table;
    uint32_t work_table_slots = 0;
    ToeConstructorInputs ctor_inputs{};
    std::unordered_map<uint32_t, void*> hidden_candidate_nodes;
    std::unordered_map<uint32_t, void*> published_roots_by_slot;
    std::vector<uint32_t> empty_pool_rows;

    // Root provenance: true when published_roots_by_slot holds nodes borrowed from the
    // global purchase grid (EditorSelector::s_cmbs_purchase_tree) instead of nodes of an
    // independent QB AutoGen context this db owns.
    bool roots_borrowed = false;
    // Record-time snapshot of one registered root's subtree, captured while the tree is
    // still fully valid so later lookups/invalidations never traverse live node memory.
    struct PublishedRootRecord {
        std::vector<void*> nodes;             // root + every reachable descendant
        std::vector<uint32_t> formation_slots; // type-2 formation ids found in nodes
    };
    std::unordered_map<void*, PublishedRootRecord> published_root_nodes; // root -> record
    std::unordered_multimap<void*, void*> published_node_owners;         // node -> root
    std::unordered_map<uint32_t, void*> published_formation_nodes;       // formation id -> node
};

struct DbSlotRange {
    uint32_t begin = 0;
    uint32_t end = 0;
    bool valid = false;
};

class DbPrivatePoolRegistry {
public:
    typedef void (*FnDeleteTree)(void* root);
    typedef uint32_t (*FnResolveFormationRarity)(const ShadowFormation* sf);

    static DbPrivatePoolRegistry& Instance();

    void SetTreeDeleter(FnDeleteTree fn);

    // Two-phase invalidation (FUN_007230A0):
    // Marks published=false, increments generation, extracts unpublished trees
    // and clears state under mutex before freeing outside the lock.
    void BeginInvalidateDb(void* db);

    // Final teardown (FUN_00520F90 / FUN_0051E9A0 / FUN_00581CE0):
    // Clears, erases the db key so heap-address reuse cannot inherit old state,
    // and frees extracted trees outside the lock.
    void EraseDb(void* db);

    // Module unload teardown (must run BEFORE HK-TOE-01 is uninstalled).
    void ClearAll();

    // Per-db derivation & publication:
    //   1. Builds complete mixed {Formation, Pool} directed dependency graph
    //      (F->F, F->P, P->P, P->F), detects cycles / depth > kMaxMixedExpansionDepth /
    //      wire history > kMaxPoolWireHistoryLen BEFORE calling FUN_005CA2C0.
    //   2. Evaluates real high-row admission filtering per candidate for this db
    //      (type 4 via live vehicle_avail + FUN_00640EA0 + param2; types
    //       2/5/6/7/8/9/10/11 via native FUN_005CA2C0; type 3 deferred to fixpoint).
    //   3. Runs bidirectional P <-> F fixpoint pruning.
    //   4. Materializes this db's 0x15C work_table, pool_slots, and bounded B17
    //      direct-candidate preview_text, then marks published=true.
    bool RebuildForDb(uintptr_t host_base, void* db, const ToeConstructorInputs& inputs,
                      const void* vehicle_avail, size_t vehicle_avail_count,
                      FnResolveFormationRarity fn_rarity);

    bool IsDbPublished(void* db) const;

    // UI display / picker hooks (input: roster; db = roster + 0x168):
    // Returns nullptr for pool_id < 120 so caller replays native path.
    // For pool_id >= 120:
    //   * ResolvePickerDisplaySlot returns non-null published slot when available
    //     & non-empty, else an owned static empty NativeGroupSlot.
    //   * ResolveNameDisplaySlot returns non-null published slot when available &
    //     non-empty, else nullptr (matching native FUN_0057B940 null check).
    const NativeGroupSlot* ResolvePickerDisplaySlot(void* roster, uint32_t pool_id) const;
    const NativeGroupSlot* ResolveNameDisplaySlot(void* roster, uint32_t pool_id) const;

    // Selection & re-selection admission guards:
    // Refuses if history_len >= 255, or (pool_id >= 120 and slot is unpublished,
    // unavailable, or empty for this db).
    bool CanSelectPoolSlot(void* db, uint32_t pool_id, uint32_t history_len) const;
    bool CanReselectPoolSlot(void* db, uint32_t pool_id, uint32_t history_len) const;

    // Slot arithmetic bridge for FUN_00723FD0 (HK-POOL-SLOT) and FUN_00727450
    // (HK-POOL-RESEL-SLOT):
    bool ComputeFakeGroupIndexForSelection(void* db, uint32_t pool_id, uint32_t& out_fake_idx) const;
    DbSlotRange ResolveSlotRangeForReselect(void* db, uint32_t pool_id) const;

    // Work-plan & work-table queries for HK-13, Verify, Finalize, and HK-POOL-04:
    bool CopyWorkPlan(void* db, uint32_t virtual_slot, ShadowWorkPlan& out_plan) const;
    bool CopyFormationWorkSlots(void* db, uint32_t virtual_slot, bool& out_blocked,
                                std::vector<ShadowWorkSlot>& out_slots) const;
    bool CopyPoolValidCandidates(void* db, uint32_t pool_id,
                                 std::vector<ShadowPoolCandidate>& out_candidates) const;
    static uint32_t EvaluateNativeAvailability(uintptr_t host_base, uint32_t cand_type,
                                               uint32_t row, const ToeConstructorInputs& inputs,
                                               int* out_fault = nullptr);
    bool GetWorkTableAndInputs(void* db, const uint8_t*& out_table,
                               ToeConstructorInputs& out_inputs) const;
    uint32_t GetBlockedFormationCount(void* db) const;

    // Published-root & hidden-candidate caches isolated per db:
    void ClearPublishedRoots(void* db);
    void RecordPublishedRoot(void* db, uint32_t virtual_slot, void* root_node);
    void* FindPublishedNode(void* db, uint32_t virtual_slot) const;
    void* FindHiddenCandidateNode(void* db, uint32_t virtual_slot) const;
    void StoreHiddenCandidateNode(void* db, uint32_t virtual_slot, void* root_node);

    // Global-grid root borrowing (cross-db lifetime safety):
    // Marks whether this db's recorded roots borrow nodes owned by the global purchase
    // grid. Call after recording roots cloned from EditorSelector::s_cmbs_purchase_tree
    // (borrowed=true) or from an independent QB AutoGen context (borrowed=false).
    // Returns false when the db has no registry state yet.
    bool MarkDbRootsBorrowed(void* db, bool borrowed);
    bool AreDbRootsBorrowed(void* db) const;

    // Revokes every borrowed db's root references. Must run BEFORE the global grid
    // frees those nodes (EditorSelector::ClearCMBSPurchaseTree does so). Derived state
    // (published flag, pool_slots, work_plans, work_table, ctor_inputs) is preserved so
    // a later HK-POOL-04 rebuilds from that db's own data instead of a freed pointer.
    // Returns the number of invalidated root references.
    size_t RevokeBorrowedRoots();

    // Drops every registry reference to `node` across all db states without deleting
    // anything: root slot entries whose root is `node` or a recorded ancestor root,
    // the subtree-owner records of that root, and hidden-candidate entries pointing at
    // `node`. Called from the native TOENode deleting-destructor hook. Never takes the
    // tree deleter, so it cannot re-enter native destruction.
    // Returns the number of references removed.
    size_t ForgetPublishedNode(void* node);

    // Per-db B17 bounded preview text (or declared name if empty/no candidates).
    // If db is null or unpublished, returns declared name only (never another db's).
    std::string GetPoolPreviewTextForDb(void* db, uint32_t union_row) const;
    std::string GetPoolPreviewTextForRoster(void* roster, uint32_t union_row) const;

    static bool IsGenericLeafLabel(const char* name);

private:
    DbPrivatePoolRegistry() = default;
    ~DbPrivatePoolRegistry() = default;
    DbPrivatePoolRegistry(const DbPrivatePoolRegistry&) = delete;
    DbPrivatePoolRegistry& operator=(const DbPrivatePoolRegistry&) = delete;

    void FreeExtractedTrees(std::vector<void*>& trees) const;
    const NativeGroupSlot* ResolvePublishedSlotLocked(void* db, uint32_t pool_id) const;
    static std::string BuildBoundedPreviewText(uint32_t union_row,
                                               const std::vector<ShadowPoolCandidate>& valid_cands);

    mutable std::mutex m_mutex;
    std::unordered_map<void*, std::unique_ptr<DbPrivatePoolState>> m_states;
    FnDeleteTree m_delete_tree_fn = nullptr;
};

} // namespace aio

#endif // AIO_DB_PRIVATE_POOL_H
