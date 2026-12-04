#include "db_private_pool.h"

#include <windows.h>
#include <algorithm>
#include <cstring>
#include <unordered_set>

#include "log.h"
#include "native_table_rebase.h"

namespace aio {

namespace {

constexpr uintptr_t kRvaFnVehicleConditionGate = 0x00240EA0u; // FUN_00640EA0
constexpr uintptr_t kRvaFnAvailabilityEval     = 0x001CA2C0u; // FUN_005CA2C0
constexpr uintptr_t kRvaTag11Row0              = 0x00723920u; // 0x00B23920 - 0x00400000
constexpr size_t    kTag11Stride               = 0x30u;
constexpr uint32_t  kNativeTag7Rows            = 5u;
constexpr uint32_t  kNativeTag11Rows           = 8u;
constexpr size_t    kPreviewMaxShownNames      = 3u;
constexpr size_t    kPreviewMaxChars           = 160u;

const NativeGroupSlot kOwnedEmptyNativeSlot{};

struct RawNativeGroupSlotSnapshot {
    uint8_t available[NATIVE_POOL_ROW_COUNT];
    bool ok;
};

static bool SafeReadNativeGroupAvailability(void* db, RawNativeGroupSlotSnapshot* out) {
    if (!db || !out) return false;
    std::memset(out, 0, sizeof(*out));
    const uint8_t* base = reinterpret_cast<const uint8_t*>(db) + kDbGroupArrayOffset;
    __try {
        for (uint32_t i = 0; i < NATIVE_POOL_ROW_COUNT; ++i) {
            const uint8_t* slot = base + static_cast<size_t>(i) * sizeof(NativeGroupSlot);
            const uint8_t avail = slot[0];
            uint32_t vec_begin = 0;
            uint32_t vec_end = 0;
            std::memcpy(&vec_begin, slot + 0x08, sizeof(vec_begin));
            std::memcpy(&vec_end, slot + 0x0C, sizeof(vec_end));
            out->available[i] = (avail != 0 && vec_begin != 0 && vec_end > vec_begin) ? 1u : 0u;
        }
        out->ok = true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        out->ok = false;
    }
    return out->ok;
}

static bool SafeReadVehicleAvailTier(const void* vehicle_avail, size_t count,
                                     uint32_t vehicle_row, uint32_t* out_tier) {
    if (!vehicle_avail || !out_tier || vehicle_row >= count) return false;
    const uint8_t* entry = reinterpret_cast<const uint8_t*>(vehicle_avail) +
                           static_cast<size_t>(vehicle_row) * 8u;
    __try {
        uint32_t tier = 0;
        std::memcpy(&tier, entry + 4u, sizeof(tier));
        *out_tier = tier;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

static uint8_t CallVehicleConditionGateGuarded(uintptr_t host_base, uint32_t condition_val,
                                               int* out_fault) {
    if (out_fault) *out_fault = 0;
    if (!host_base) {
        if (out_fault) *out_fault = 1;
        return 0;
    }
    typedef unsigned char(__thiscall* FnGate)(void*);
    FnGate gate = reinterpret_cast<FnGate>(host_base + kRvaFnVehicleConditionGate);
    uint8_t ok = 0;
    __try {
        ok = gate(reinterpret_cast<void*>(static_cast<uintptr_t>(condition_val)));
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        if (out_fault) *out_fault = 1;
        ok = 0;
    }
    return ok;
}

// Calls FUN_005CA2C0:
//   EDX = type, CL = flag
//   stack (right-to-left): 0, 0, variant, primary_key, secondary_key, row
//   caller cleans 0x18 (6 dwords).
static uint32_t CallAvailabilityEvalGuarded(uintptr_t fn, uint32_t cand_type, uint32_t row,
                                            uint32_t secondary_key, uint32_t primary_key,
                                            uint32_t variant, uint32_t flag, int* out_fault) {
    if (out_fault) *out_fault = 0;
    if (!fn) {
        if (out_fault) *out_fault = 1;
        return 0;
    }
    uint32_t result = 0;
    __try {
        __asm {
            push 0
            push 0
            push variant
            push primary_key
            push secondary_key
            push row
            mov edx, cand_type
            mov ecx, flag
            call fn
            add esp, 18h
            mov result, eax
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        if (out_fault) *out_fault = 1;
        result = 0;
    }
    return result;
}

static bool EvaluateType4CandidateAdmission(uintptr_t host_base, const ShadowPoolCandidate& cand,
                                            const void* vehicle_avail, size_t vehicle_avail_count) {
    if (cand.child_token <= 0) return false;
    const uint32_t vehicle_row = static_cast<uint32_t>(cand.child_token);

    const uint8_t* row_ptr = nullptr;
    size_t row_limit = NATIVE_VEHICLE_ROW_COUNT;
    if (void* union_table = GetUnionVehicleTable()) {
        row_limit = GetUnionVehicleRowCount();
        if (vehicle_row < row_limit) {
            row_ptr = static_cast<const uint8_t*>(union_table) +
                      static_cast<size_t>(vehicle_row) * VEHICLE_RECORD_STRIDE;
        }
    } else if (host_base && vehicle_row < NATIVE_VEHICLE_ROW_COUNT) {
        row_ptr = reinterpret_cast<const uint8_t*>(
            host_base + RVA_NATIVE_VEHICLE_ROW0 +
            static_cast<size_t>(vehicle_row) * VEHICLE_RECORD_STRIDE);
    }
    if (!row_ptr) return false;

    uint32_t condition_val = 0;
    std::memcpy(&condition_val, row_ptr + 0x00F0u, sizeof(condition_val));
    int fault = 0;
    if (CallVehicleConditionGateGuarded(host_base, condition_val, &fault) == 0 || fault != 0) {
        return false;
    }

    // Exact alignment with FUN_00581FF0 (0x005821A0..0x005821B2):
    //   if (cand.param2 != 0) -> admitted
    //   else -> admitted iff vehicle_avail[vehicle_row].tier != 0
    if (cand.param2 != 0) {
        return true;
    }
    if (vehicle_avail != nullptr) {
        uint32_t tier = 0;
        if (!SafeReadVehicleAvailTier(vehicle_avail, vehicle_avail_count, vehicle_row, &tier)) {
            return false;
        }
        return tier != 0u;
    }
    uint32_t fallback_avail = 0;
    std::memcpy(&fallback_avail, row_ptr + 0x00F4u, sizeof(fallback_avail));
    return fallback_avail != 0u;
}

static bool ResolveType9LeafRowLocal(const SubUnitSlot& sub, const std::string& source_title,
                                     uint32_t& selector_row) {
    selector_row = 0;
    uint32_t resolved = 0;
    if (sub.has_source_target_id && sub.source_target_id != 0 &&
        ShadowTable::Instance().ResolvePersonnelSupportSelectorUnionRow(
            source_title, sub.source_target_id, resolved)) {
        selector_row = resolved;
    } else if (sub.target_slot < NATIVE_SUPPORT_SELECTOR_ROWS) {
        selector_row = sub.target_slot;
        return selector_row != 0;
    } else {
        selector_row = sub.target_slot;
    }
    if (selector_row < NATIVE_SUPPORT_SELECTOR_ROWS) return selector_row != 0;
    const size_t installed = ShadowTable::Instance().GetSupportSelectorUnionEntryCount();
    return installed > NATIVE_SUPPORT_SELECTOR_ROWS && selector_row < installed;
}

static bool ResolveFortificationRouteRowLocal(uintptr_t host_base, const SubUnitSlot& sub,
                                              const std::string& source_title, uint32_t& row) {
    row = sub.target_slot;
    if (sub.has_source_target_id && sub.source_target_id != 0 &&
        sub.source_target_id != row) {
        AIO_LOG_ERROR("[DbPrivatePool] type-%u leaf %s declares source %u but slot %u",
                      sub.type_tag, source_title.c_str(), sub.source_target_id, row);
        return false;
    }
    if (sub.type_tag == 7) {
        return row < kNativeTag7Rows;
    }
    if (row >= kNativeTag11Rows || !host_base) return false;
    uint32_t ordinal = 0;
    std::memcpy(&ordinal,
                reinterpret_cast<const void*>(host_base + kRvaTag11Row0 + row * kTag11Stride),
                sizeof(ordinal));
    return ordinal == row;
}

static bool ResolveAirSupportLeafRowLocal(const SubUnitSlot& sub, const std::string& source_title,
                                          uint32_t& row) {
    row = sub.target_slot;
    if (sub.has_source_target_id && sub.source_target_id != 0) {
        uint32_t union_row = 0;
        if (!ShadowTable::Instance().ResolveAirSupportAircraftUnionRow(
                source_title, sub.source_target_id, union_row)) {
            return false;
        }
        row = union_row;
        return true;
    }
    return row != 0 && row < NATIVE_AIR_AIRCRAFT_ROWS;
}

static bool ResolveWorkSlotTargetLocal(uintptr_t host_base, const ShadowFormation& sf,
                                       const SubUnitSlot& sub, uint32_t& target,
                                       uint32_t& param1, std::string& out_reason) {
    target = sub.target_slot;
    param1 = sub.param1;
    ShadowTable& table = ShadowTable::Instance();

    switch (sub.type_tag) {
        case 2: {
            if (sub.target_slot == 0 || !table.FindByVirtualSlot(sub.target_slot)) {
                out_reason = "type-2 slot targets an unregistered shadow formation";
                return false;
            }
            break;
        }
        case 3: {
            uint32_t union_row = 0;
            if (!table.ResolvePoolUnionRow(sf.pack_scope, sub.target_slot, union_row) ||
                union_row == 0) {
                out_reason = "type-3 pool slot has no host or union pool row";
                return false;
            }
            const size_t pool_rows = table.GetPoolUnionRowCount();
            const size_t limit = pool_rows > NATIVE_POOL_ROW_COUNT ? pool_rows : NATIVE_POOL_ROW_COUNT;
            if (union_row >= limit) {
                out_reason = "type-3 pool union row is outside the installed pool table";
                return false;
            }
            target = union_row;
            break;
        }
        case 4: {
            if (sub.has_source_param1 && sub.param1 != 0 &&
                !table.IsCrewTemplateUnionRow(sub.param1)) {
                out_reason = "type-4 crew template is not an assigned merged row";
                return false;
            }
            uint32_t union_row = 0;
            if (sub.has_source_target_id && sub.source_target_id != 0) {
                const std::string eff_scope = !sf.pack_scope.empty() ? sf.pack_scope : sf.source_title;
                if (!table.ResolveVehicleUnionRowInPack(eff_scope, sub.source_target_id, union_row)) {
                    out_reason = "type-4 source vehicle has no merged vehicle union row";
                    return false;
                }
                target = union_row;
            } else if (sub.target_slot == 0) {
                out_reason = "type-4 leaf declares neither source vehicle id nor host row";
                return false;
            }
            break;
        }
        case 9: {
            uint32_t selector_row = 0;
            if (!ResolveType9LeafRowLocal(sub, sf.source_title, selector_row)) {
                out_reason = "type-9 support selector could not be resolved";
                return false;
            }
            target = selector_row;
            break;
        }
        case 7:
        case 11: {
            uint32_t route_row = 0;
            if (!ResolveFortificationRouteRowLocal(host_base, sub, sf.source_title, route_row)) {
                out_reason = "type-7/11 fortification route row is out of bounds";
                return false;
            }
            target = route_row;
            break;
        }
        case 10: {
            uint32_t air_row = 0;
            if (!ResolveAirSupportLeafRowLocal(sub, sf.source_title, air_row)) {
                out_reason = "type-10 aircraft row could not be resolved";
                return false;
            }
            target = air_row;
            break;
        }
        default:
            break;
    }
    if (sub.has_resolved_crew_template_row) {
        param1 = ShadowTable::SelectorSafeCrewTemplateIndex(sub.resolved_crew_template_row);
    }
    return true;
}

// Mixed {Formation, Pool} graph node key:
//   high bit 0 -> Formation virtual_slot_index
//   high bit 1 -> Private Pool union_row (>= 120)
inline uint64_t MakeFormationGraphKey(uint32_t virtual_slot) {
    return static_cast<uint64_t>(virtual_slot);
}
inline uint64_t MakePoolGraphKey(uint32_t union_row) {
    return (1ULL << 32) | static_cast<uint64_t>(union_row);
}

struct MixedGraphCheckResult {
    std::unordered_set<uint64_t> unsafe_nodes; // cycle-reaching, depth > 64, or pool_hops > 255
};

enum class VisitColor : uint8_t { Unvisited = 0, Visiting = 1, Done = 2 };

struct NodeCheckInfo {
    VisitColor color = VisitColor::Unvisited;
    bool unsafe = false;
    uint32_t max_depth = 0;
    uint32_t max_pool_hops = 0;
};

static void InspectMixedGraphNode(
    uint64_t key,
    const std::unordered_map<uint64_t, std::vector<std::pair<uint64_t, bool>>>& edges,
    std::unordered_map<uint64_t, NodeCheckInfo>& memo) {
    auto it = memo.find(key);
    if (it != memo.end()) {
        if (it->second.color == VisitColor::Visiting) {
            it->second.unsafe = true;
        }
        return;
    }
    NodeCheckInfo& info = memo[key];
    info.color = VisitColor::Visiting;

    auto edge_it = edges.find(key);
    if (edge_it != edges.end()) {
        for (const auto& edge : edge_it->second) {
            const uint64_t dst = edge.first;
            const bool is_pool_hop = edge.second;
            auto dst_it = memo.find(dst);
            if (dst_it != memo.end() && dst_it->second.color == VisitColor::Visiting) {
                memo[key].unsafe = true;
                memo[dst].unsafe = true;
                continue;
            }
            InspectMixedGraphNode(dst, edges, memo);
            const NodeCheckInfo& child = memo[dst];
            if (child.unsafe) {
                memo[key].unsafe = true;
            }
            const uint32_t d = 1u + child.max_depth;
            const uint32_t p = (is_pool_hop ? 1u : 0u) + child.max_pool_hops;
            if (d > memo[key].max_depth) memo[key].max_depth = d;
            if (p > memo[key].max_pool_hops) memo[key].max_pool_hops = p;
        }
    }

    NodeCheckInfo& done_info = memo[key];
    if (done_info.max_depth > kMaxMixedExpansionDepth ||
        done_info.max_pool_hops > kMaxPoolHistoryLen) {
        done_info.unsafe = true;
    }
    done_info.color = VisitColor::Done;
}

static MixedGraphCheckResult CheckMixedDependencyGraph(uintptr_t host_base,
                                                       const std::vector<ShadowFormation*>& records,
                                                       size_t pool_union_rows) {
    MixedGraphCheckResult result;
    ShadowTable& table = ShadowTable::Instance();
    std::unordered_map<uint64_t, std::vector<std::pair<uint64_t, bool>>> edges;

    for (const ShadowFormation* sf : records) {
        if (!sf) continue;
        const uint64_t src_key = MakeFormationGraphKey(sf->virtual_slot_index);
        auto& out = edges[src_key];
        for (const SubUnitSlot& sub : sf->sub_units) {
            if (sub.count == 0) continue;
            if (sub.type_tag == 2) {
                if (sub.target_slot >= VIRTUAL_SLOT_BASE && table.FindByVirtualSlot(sub.target_slot)) {
                    out.emplace_back(MakeFormationGraphKey(sub.target_slot), false);
                }
            } else if (sub.type_tag == 3) {
                uint32_t union_row = 0;
                if (table.ResolvePoolUnionRow(sf->pack_scope, sub.target_slot, union_row) &&
                    union_row >= NATIVE_POOL_ROW_COUNT && union_row < pool_union_rows) {
                    out.emplace_back(MakePoolGraphKey(union_row), true);
                }
            }
        }
    }

    for (uint32_t row = NATIVE_POOL_ROW_COUNT; row < pool_union_rows; ++row) {
        const ShadowPool* pool = table.FindShadowPoolByUnionRow(row);
        if (!pool) continue;
        const uint64_t src_key = MakePoolGraphKey(row);
        auto& out = edges[src_key];
        for (size_t c = 0; c < 8; ++c) {
            const ShadowPoolCandidate& cand = pool->candidates[c];
            if (cand.child_type == 0) continue;
            if (cand.child_type == 3) {
                if (cand.child_token >= static_cast<int32_t>(NATIVE_POOL_ROW_COUNT) &&
                    static_cast<size_t>(cand.child_token) < pool_union_rows) {
                    out.emplace_back(MakePoolGraphKey(static_cast<uint32_t>(cand.child_token)), true);
                }
            } else if (cand.child_type == 2) {
                if (cand.child_token >= static_cast<int32_t>(VIRTUAL_SLOT_BASE) &&
                    table.FindByVirtualSlot(static_cast<uint32_t>(cand.child_token))) {
                    out.emplace_back(MakeFormationGraphKey(static_cast<uint32_t>(cand.child_token)), false);
                }
            }
        }
    }

    (void)host_base;
    std::unordered_map<uint64_t, NodeCheckInfo> memo;
    for (const auto& kv : edges) {
        InspectMixedGraphNode(kv.first, edges, memo);
    }
    for (const auto& kv : memo) {
        if (kv.second.unsafe) {
            result.unsafe_nodes.insert(kv.first);
        }
    }
    return result;
}

static bool EvaluateNonVehicleNonPoolCandidate(uintptr_t host_base,
                                               const ShadowPoolCandidate& cand,
                                               const ToeConstructorInputs& inputs,
                                               size_t pool_union_rows) {
    (void)pool_union_rows;
    if (cand.child_token < 0) return false;
    const uint32_t token = static_cast<uint32_t>(cand.child_token);
    if (cand.child_type == 2) {
        if (token >= VIRTUAL_SLOT_BASE && !ShadowTable::Instance().FindByVirtualSlot(token)) {
            return false;
        }
    }
    const uintptr_t fn = host_base ? (host_base + kRvaFnAvailabilityEval) : 0;
    if (!fn) return false;
    int fault = 0;
    const uint32_t avail = CallAvailabilityEvalGuarded(
        fn, static_cast<uint32_t>(cand.child_type), token,
        inputs.secondary_key, inputs.primary_key, inputs.variant, inputs.flag, &fault);
    return fault == 0 && avail != 0;
}

// Bounded record-time snapshot of a freshly built TOENode subtree. The walker is a
// plain-C function (no unwinding objects) because it guards each native read with SEH;
// TOENode child vector = +0x30 begin / +0x34 end, identity = +0x08 type / +0x0C target.
constexpr size_t kMaxTrackedSubtreeNodes = 4096u;
constexpr size_t kTrackedSubtreeInitial  = 64u;

struct ToeWalkEntry {
    void* node;
    uint32_t type;
    uint32_t target;
};

// Reused per-thread scratch so a normal (small) subtree never pays a fixed 4096-entry
// allocation. Grows on demand only when a tree is actually larger.
static std::vector<ToeWalkEntry>& ToeWalkScratch() {
    static thread_local std::vector<ToeWalkEntry> s_scratch;
    return s_scratch;
}

// Fills `out` breadth-first with the subtree rooted at `root`, up to `cap` entries.
// Returns the entry count, or 0 when a native read faults OR the subtree does not fit
// in `cap` (out_overflow set for the latter). A truncated walk is never reported as a
// successful snapshot — callers must treat 0 as "untracked", never as "complete".
static size_t CollectToeSubtreeRaw(void* root, ToeWalkEntry* out, size_t cap,
                                   bool* out_overflow) {
    if (out_overflow) *out_overflow = false;
    if (!root || !out || cap == 0) return 0;
    size_t count = 0;
    out[0].node = root;
    out[0].type = 0;
    out[0].target = 0;
    ++count;
    __try {
        for (size_t i = 0; i < count; ++i) {
            const uint8_t* n = reinterpret_cast<const uint8_t*>(out[i].node);
            out[i].type = *reinterpret_cast<const uint32_t*>(n + 0x08);
            out[i].target = *reinterpret_cast<const uint32_t*>(n + 0x0C);
            const uint32_t begin = *reinterpret_cast<const uint32_t*>(n + 0x30);
            const uint32_t end = *reinterpret_cast<const uint32_t*>(n + 0x34);
            if (!begin || !end || end <= begin) continue;
            const uint32_t* children = reinterpret_cast<const uint32_t*>(begin);
            const size_t child_count = (end - begin) / sizeof(uint32_t);
            for (size_t c = 0; c < child_count; ++c) {
                if (!children[c]) continue;
                if (count >= cap) {
                    // A real child would be dropped: report an incomplete walk.
                    if (out_overflow) *out_overflow = true;
                    continue;
                }
                out[count].node = reinterpret_cast<void*>(static_cast<uintptr_t>(children[c]));
                out[count].type = 0;
                out[count].target = 0;
                ++count;
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
    if (out_overflow && *out_overflow) return 0;
    return count;
}

// Erases one root's subtree tracking (owner records + formation index entries) but not
// the root slot entry itself. Safe to call for a root with no record.
static void DropRootTracking(DbPrivatePoolState& st, void* root) {
    auto rec_it = st.published_root_nodes.find(root);
    if (rec_it == st.published_root_nodes.end()) {
        for (auto f = st.published_formation_nodes.begin();
             f != st.published_formation_nodes.end();) {
            if (f->second == root) f = st.published_formation_nodes.erase(f);
            else ++f;
        }
        return;
    }
    for (uint32_t fid : rec_it->second.formation_slots) {
        auto f = st.published_formation_nodes.find(fid);
        if (f != st.published_formation_nodes.end()) {
            st.published_formation_nodes.erase(f);
        }
    }
    for (void* node : rec_it->second.nodes) {
        auto range = st.published_node_owners.equal_range(node);
        for (auto e = range.first; e != range.second;) {
            if (e->second == root) e = st.published_node_owners.erase(e);
            else ++e;
        }
    }
    st.published_root_nodes.erase(rec_it);
}

} // namespace

bool DbPrivatePoolRegistry::IsGenericLeafLabel(const char* name) {
    return name != nullptr &&
           (std::strcmp(name, "Vehicle") == 0 || std::strcmp(name, "Support") == 0 ||
            std::strcmp(name, "Squad") == 0 || std::strcmp(name, "HQ") == 0 ||
            std::strcmp(name, "Unit") == 0);
}

DbPrivatePoolRegistry& DbPrivatePoolRegistry::Instance() {
    static DbPrivatePoolRegistry s_instance;
    return s_instance;
}

void DbPrivatePoolRegistry::SetTreeDeleter(FnDeleteTree fn) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_delete_tree_fn = fn;
}

void DbPrivatePoolRegistry::FreeExtractedTrees(std::vector<void*>& trees) const {
    FnDeleteTree deleter = nullptr;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        deleter = m_delete_tree_fn;
    }
    if (!deleter) {
        trees.clear();
        return;
    }
    for (void* root : trees) {
        if (root) deleter(root);
    }
    trees.clear();
}

void DbPrivatePoolRegistry::BeginInvalidateDb(void* db) {
    if (!db) return;
    std::vector<void*> to_free;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_states.find(db);
        if (it == m_states.end() || !it->second) return;
        DbPrivatePoolState& st = *it->second;
        st.published = false;
        ++st.generation;
        for (const auto& kv : st.hidden_candidate_nodes) {
            if (kv.second) to_free.push_back(kv.second);
        }
        st.hidden_candidate_nodes.clear();
        st.published_roots_by_slot.clear();
        st.published_root_nodes.clear();
        st.published_node_owners.clear();
        st.published_formation_nodes.clear();
        st.roots_borrowed = false;
        st.pool_slots.clear();
        st.work_plans.clear();
        st.work_table.clear();
        st.work_table_slots = 0;
        st.empty_pool_rows.clear();
    }
    FreeExtractedTrees(to_free);
}

void DbPrivatePoolRegistry::EraseDb(void* db) {
    if (!db) return;
    std::vector<void*> to_free;
    std::unique_ptr<DbPrivatePoolState> extracted;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_states.find(db);
        if (it == m_states.end()) return;
        if (it->second) {
            it->second->published = false;
            ++it->second->generation;
            for (const auto& kv : it->second->hidden_candidate_nodes) {
                if (kv.second) to_free.push_back(kv.second);
            }
            it->second->hidden_candidate_nodes.clear();
            extracted = std::move(it->second);
        }
        m_states.erase(it);
    }
    FreeExtractedTrees(to_free);
}

void DbPrivatePoolRegistry::ClearAll() {
    std::vector<void*> to_free;
    std::unordered_map<void*, std::unique_ptr<DbPrivatePoolState>> old_states;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        old_states.swap(m_states);
        for (auto& kv : old_states) {
            if (!kv.second) continue;
            kv.second->published = false;
            ++kv.second->generation;
            for (const auto& h : kv.second->hidden_candidate_nodes) {
                if (h.second) to_free.push_back(h.second);
            }
            kv.second->hidden_candidate_nodes.clear();
        }
    }
    FreeExtractedTrees(to_free);
}

std::string DbPrivatePoolRegistry::BuildBoundedPreviewText(
    uint32_t union_row,
    const std::vector<ShadowPoolCandidate>& valid_cands) {
    ShadowTable& table = ShadowTable::Instance();
    const std::string& declared = table.GetPoolDisplayName(union_row);
    if (declared.empty()) return std::string();

    std::vector<std::string> names;
    names.reserve(valid_cands.size());
    auto add_unique = [&names](const std::string& s) {
        if (s.empty() || IsGenericLeafLabel(s.c_str())) return;
        for (const auto& existing : names) {
            if (existing == s) return;
        }
        names.push_back(s);
    };

    for (const ShadowPoolCandidate& cand : valid_cands) {
        if (cand.child_token <= 0) continue;
        const uint32_t tok = static_cast<uint32_t>(cand.child_token);
        if (cand.child_type == 4) {
            const std::string& vname = table.GetVehicleDisplayName(tok);
            if (!vname.empty() && !IsGenericLeafLabel(vname.c_str())) {
                add_unique(vname);
            } else if (const ShadowVehicleRecord* v = table.FindVehicleByUnionRow(tok)) {
                add_unique(v->display_name);
            }
        } else if (cand.child_type == 2) {
            if (const ShadowFormation* sf = table.FindByVirtualSlot(tok)) {
                add_unique(sf->debug_name);
            }
        } else if (cand.child_type == 3) {
            if (tok >= NATIVE_POOL_ROW_COUNT) {
                const std::string& pname = table.GetPoolDisplayName(tok);
                if (!pname.empty()) add_unique(pname);
            }
        }
    }

    if (names.empty()) {
        return declared;
    }

    const size_t shown = (names.size() < kPreviewMaxShownNames) ? names.size() : kPreviewMaxShownNames;
    const size_t hidden = names.size() - shown;
    std::string out = declared;
    out.append(" (candidates: ");
    for (size_t i = 0; i < shown; ++i) {
        if (i != 0) out.append(" / ");
        out.append(names[i]);
    }
    if (hidden != 0) {
        out.append(" / +");
        out.append(std::to_string(hidden));
    }
    out.push_back(')');
    if (out.size() > kPreviewMaxChars) {
        out.resize(kPreviewMaxChars - 4u);
        out.append("...)");
    }
    return out;
}

bool DbPrivatePoolRegistry::RebuildForDb(uintptr_t host_base, void* db,
                                         const ToeConstructorInputs& inputs,
                                         const void* vehicle_avail,
                                         size_t vehicle_avail_count,
                                         FnResolveFormationRarity fn_rarity) {
    if (!db) return false;

    ShadowTable& table = ShadowTable::Instance();
    const auto& records = table.records();
    const size_t raw_pool_rows = table.GetPoolUnionRowCount();
    const size_t pool_union_rows =
        (raw_pool_rows > NATIVE_POOL_ROW_COUNT) ? raw_pool_rows : NATIVE_POOL_ROW_COUNT;
    const size_t private_pool_count = pool_union_rows - NATIVE_POOL_ROW_COUNT;

    // Step 0: Snapshot native 0..119 pool availability from db+0x3570C.
    RawNativeGroupSlotSnapshot native_snap{};
    if (!SafeReadNativeGroupAvailability(db, &native_snap)) {
        AIO_LOG_WARN("[DbPrivatePool] db 0x%08X +0x3570C unavailable during rebuild; treating "
                     "native 0..119 pools as empty for derivation",
                     static_cast<uint32_t>(reinterpret_cast<uintptr_t>(db)));
    }

    // Step 1: Complete mixed {Formation, Pool} dependency graph safety check
    // BEFORE calling FUN_005CA2C0 on any node.
    const MixedGraphCheckResult graph_check =
        CheckMixedDependencyGraph(host_base, records, pool_union_rows);
    if (!graph_check.unsafe_nodes.empty()) {
        AIO_LOG_ERROR("[DbPrivatePool] db 0x%08X mixed {Formation, Pool} graph marked %zu unsafe "
                      "node(s) (cycle, depth > %u, or pool hops > %u)",
                      static_cast<uint32_t>(reinterpret_cast<uintptr_t>(db)),
                      graph_check.unsafe_nodes.size(), kMaxMixedExpansionDepth, kMaxPoolHistoryLen);
    }

    // Step 2: Evaluate initial base admission for every private pool candidate (non-type-3)
    // and build initial ShadowWorkPlans for every ShadowFormation.
    struct PoolScratch {
        const ShadowPool* pool = nullptr;
        bool unsafe = false;
        bool base_admitted[8]{};
        bool active_admitted[8]{};
        bool available = false;
    };
    std::vector<PoolScratch> pool_scratch(private_pool_count);
    for (size_t idx = 0; idx < private_pool_count; ++idx) {
        const uint32_t union_row = static_cast<uint32_t>(NATIVE_POOL_ROW_COUNT + idx);
        PoolScratch& ps = pool_scratch[idx];
        ps.pool = table.FindShadowPoolByUnionRow(union_row);
        ps.unsafe = (ps.pool == nullptr) ||
                    (graph_check.unsafe_nodes.count(MakePoolGraphKey(union_row)) != 0);
        if (ps.unsafe) continue;

        for (size_t c = 0; c < 8; ++c) {
            const ShadowPoolCandidate& cand = ps.pool->candidates[c];
            if (cand.child_type == 0) continue;
            if (cand.child_type == 3) {
                // Deferred to fixpoint.
                ps.base_admitted[c] = true;
            } else if (cand.child_type == 4) {
                ps.base_admitted[c] = EvaluateType4CandidateAdmission(
                    host_base, cand, vehicle_avail, vehicle_avail_count);
            } else if (cand.child_type == 2) {
                const uint32_t child_fid = cand.child_token >= 0
                    ? static_cast<uint32_t>(cand.child_token) : 0u;
                if (child_fid >= VIRTUAL_SLOT_BASE &&
                    graph_check.unsafe_nodes.count(MakeFormationGraphKey(child_fid)) != 0) {
                    ps.base_admitted[c] = false;
                } else {
                    ps.base_admitted[c] = EvaluateNonVehicleNonPoolCandidate(
                        host_base, cand, inputs, pool_union_rows);
                }
            } else {
                ps.base_admitted[c] = EvaluateNonVehicleNonPoolCandidate(
                    host_base, cand, inputs, pool_union_rows);
            }
            ps.active_admitted[c] = ps.base_admitted[c];
        }
    }

    std::unordered_map<uint32_t, ShadowWorkPlan> local_plans;
    uint32_t max_virtual_slot = 0;
    for (const ShadowFormation* sf : records) {
        if (!sf) continue;
        if (sf->virtual_slot_index > max_virtual_slot) {
            max_virtual_slot = sf->virtual_slot_index;
        }
        ShadowWorkPlan plan;
        if (graph_check.unsafe_nodes.count(MakeFormationGraphKey(sf->virtual_slot_index)) != 0) {
            plan.blocked = true;
            plan.blocked_type = 2;
            plan.blocked_target = sf->virtual_slot_index;
            plan.blocked_reason = "cycle or expansion bound (>64 depth / >255 history) in mixed graph";
            local_plans[sf->virtual_slot_index] = std::move(plan);
            continue;
        }

        for (const SubUnitSlot& sub : sf->sub_units) {
            if (sub.count == 0) continue;
            uint32_t target = 0;
            uint32_t param1 = 0;
            std::string reason;
            if (!ResolveWorkSlotTargetLocal(host_base, *sf, sub, target, param1, reason)) {
                if (!plan.blocked) {
                    plan.blocked = true;
                    plan.blocked_slot = sub.slot_index;
                    plan.blocked_type = sub.type_tag;
                    plan.blocked_target = sub.target_slot;
                    plan.blocked_reason = reason.empty() ? "declared slot unresolved" : reason;
                }
                continue;
            }
            if (plan.slots.size() >= kShadowWorkSlotCount) {
                if (!plan.blocked) {
                    plan.blocked = true;
                    plan.blocked_slot = sub.slot_index;
                    plan.blocked_type = sub.type_tag;
                    plan.blocked_target = sub.target_slot;
                    plan.blocked_reason = "declares more live slots than 0x15C row holds";
                }
                continue;
            }
            ShadowWorkSlot entry;
            entry.sub = &sub;
            entry.count = sub.count;
            entry.type_tag = sub.type_tag;
            entry.target = target;
            entry.param1 = param1;
            entry.crew_union_row =
                sub.has_resolved_crew_template_row ? sub.resolved_crew_template_row : param1;
            plan.slots.push_back(entry);
        }
        if (!plan.blocked && plan.slots.empty()) {
            plan.blocked = true;
            plan.blocked_type = 2;
            plan.blocked_target = sf->virtual_slot_index;
            plan.blocked_reason = "formation has zero deliverable slots for this db";
        }
        local_plans[sf->virtual_slot_index] = std::move(plan);
    }

    // Step 3: Bidirectional fixpoint pruning between private pools (P) and formations (F).
    // Seed initial pool availability conservatively from non-type-2/3 or wait: start all
    // non-unsafe pools with any base_admitted==true as tentatively available=true so cycles
    // were already blocked and monotonic pruning shrinks unavailable items cleanly!
    for (size_t idx = 0; idx < private_pool_count; ++idx) {
        PoolScratch& ps = pool_scratch[idx];
        if (ps.unsafe) {
            ps.available = false;
            continue;
        }
        bool any = false;
        for (size_t c = 0; c < 8; ++c) {
            if (ps.pool->candidates[c].child_type != 0 && ps.base_admitted[c]) {
                any = true;
                break;
            }
        }
        ps.available = any;
    }

    const size_t max_rounds = private_pool_count + records.size() + 8u;
    bool changed = true;
    for (size_t round = 0; changed && round < max_rounds; ++round) {
        changed = false;

        // 3a. Recompute private pools from current formation & pool availability.
        for (size_t idx = 0; idx < private_pool_count; ++idx) {
            PoolScratch& ps = pool_scratch[idx];
            if (ps.unsafe || !ps.pool) continue;
            bool any_valid = false;
            for (size_t c = 0; c < 8; ++c) {
                const ShadowPoolCandidate& cand = ps.pool->candidates[c];
                if (cand.child_type == 0 || !ps.base_admitted[c]) {
                    ps.active_admitted[c] = false;
                    continue;
                }
                bool ok = true;
                if (cand.child_type == 3) {
                    if (cand.child_token <= 0) {
                        ok = false;
                    } else {
                        const uint32_t tgt = static_cast<uint32_t>(cand.child_token);
                        if (tgt < NATIVE_POOL_ROW_COUNT) {
                            ok = native_snap.ok && native_snap.available[tgt] != 0;
                        } else if (tgt < pool_union_rows) {
                            ok = pool_scratch[tgt - NATIVE_POOL_ROW_COUNT].available;
                        } else {
                            ok = false;
                        }
                    }
                } else if (cand.child_type == 2) {
                    if (cand.child_token <= 0) {
                        ok = false;
                    } else {
                        const uint32_t tgt = static_cast<uint32_t>(cand.child_token);
                        if (tgt >= VIRTUAL_SLOT_BASE) {
                            auto p_it = local_plans.find(tgt);
                            ok = (p_it != local_plans.end() && !p_it->second.blocked);
                        }
                    }
                }
                if (ps.active_admitted[c] != ok) {
                    ps.active_admitted[c] = ok;
                    changed = true;
                }
                if (ok) any_valid = true;
            }
            if (ps.available != any_valid) {
                ps.available = any_valid;
                changed = true;
            }
        }

        // 3b. Propagate blocked formations and empty pools by pruning individual
        // invalidated type-2 / type-3 slots; block the formation only if all
        // slots are pruned away (matching FUN_00583640).
        for (const ShadowFormation* sf : records) {
            if (!sf) continue;
            auto p_it = local_plans.find(sf->virtual_slot_index);
            if (p_it == local_plans.end() || p_it->second.blocked) continue;
            ShadowWorkPlan& plan = p_it->second;
            std::vector<ShadowWorkSlot> kept;
            kept.reserve(plan.slots.size());
            bool removed_any = false;
            uint32_t last_removed_slot = 0;
            uint32_t last_removed_type = 0;
            uint32_t last_removed_target = 0;
            for (const ShadowWorkSlot& slot : plan.slots) {
                bool remove_slot = false;
                if (slot.type_tag == 2 && slot.target >= VIRTUAL_SLOT_BASE) {
                    auto child = local_plans.find(slot.target);
                    if (child == local_plans.end() || child->second.blocked) {
                        remove_slot = true;
                    }
                } else if (slot.type_tag == 3) {
                    bool pool_ok = false;
                    if (slot.target < NATIVE_POOL_ROW_COUNT) {
                        pool_ok = native_snap.ok && native_snap.available[slot.target] != 0;
                    } else if (slot.target < pool_union_rows) {
                        pool_ok = pool_scratch[slot.target - NATIVE_POOL_ROW_COUNT].available;
                    }
                    if (!pool_ok) {
                        remove_slot = true;
                    }
                }
                if (remove_slot) {
                    removed_any = true;
                    last_removed_slot = slot.sub ? slot.sub->slot_index : 0;
                    last_removed_type = slot.type_tag;
                    last_removed_target = slot.target;
                } else {
                    kept.push_back(slot);
                }
            }
            if (removed_any) {
                plan.slots = std::move(kept);
                if (plan.slots.empty()) {
                    plan.blocked = true;
                    plan.blocked_slot = last_removed_slot;
                    plan.blocked_type = last_removed_type;
                    plan.blocked_target = last_removed_target;
                    plan.blocked_reason =
                        (last_removed_type == 2)
                            ? "all slots pruned (type-2 child formation blocked for this db)"
                            : "all slots pruned (type-3 pool has zero valid candidates for this db)";
                    changed = true;
                }
            }
        }
    }

    // Step 4: Materialize private pool slots + bounded B17 preview + 0x15C work_table.
    std::vector<PrivatePoolRuntimeSlot> local_pool_slots(private_pool_count);
    std::vector<uint32_t> local_empty_pools;
    for (size_t idx = 0; idx < private_pool_count; ++idx) {
        const uint32_t union_row = static_cast<uint32_t>(NATIVE_POOL_ROW_COUNT + idx);
        const PoolScratch& ps = pool_scratch[idx];
        PrivatePoolRuntimeSlot& dst = local_pool_slots[idx];
        dst.union_row = union_row;
        dst.native_slot.pool_id = union_row;
        if (!ps.unsafe && ps.pool && ps.available) {
            dst.valid_candidates.reserve(8);
            for (size_t c = 0; c < 8; ++c) {
                if (ps.pool->candidates[c].child_type != 0 && ps.active_admitted[c]) {
                    dst.valid_candidates.push_back(ps.pool->candidates[c]);
                }
            }
        }
        if (!dst.valid_candidates.empty()) {
            const uintptr_t begin_va = reinterpret_cast<uintptr_t>(dst.valid_candidates.data());
            const uintptr_t end_va =
                begin_va + dst.valid_candidates.size() * sizeof(ShadowPoolCandidate);
            dst.native_slot.available = 1u;
            dst.native_slot.vec_begin = static_cast<uint32_t>(begin_va);
            dst.native_slot.vec_end = static_cast<uint32_t>(end_va);
            dst.native_slot.vec_cap = static_cast<uint32_t>(end_va);
        } else {
            dst.native_slot.available = 0u;
            dst.native_slot.vec_begin = 0u;
            dst.native_slot.vec_end = 0u;
            dst.native_slot.vec_cap = 0u;
            local_empty_pools.push_back(union_row);
        }
        dst.preview_text = BuildBoundedPreviewText(union_row, dst.valid_candidates);
    }

    std::vector<uint8_t> local_work_table;
    uint32_t local_work_slots = 0;
    uint32_t blocked_formations = 0;
    if (max_virtual_slot > NATIVE_MAX_SLOT_INDEX) {
        local_work_slots = max_virtual_slot + 1u;
        local_work_table.assign(static_cast<size_t>(local_work_slots) * kShadowWorkRowStride, 0);
        for (const ShadowFormation* sf : records) {
            if (!sf) continue;
            auto p_it = local_plans.find(sf->virtual_slot_index);
            if (p_it == local_plans.end()) continue;
            const ShadowWorkPlan& plan = p_it->second;
            if (plan.blocked) {
                ++blocked_formations;
                continue;
            }
            const size_t offset = static_cast<size_t>(sf->virtual_slot_index) * kShadowWorkRowStride;
            if (offset + kShadowWorkRowStride > local_work_table.size()) continue;
            uint8_t* row = local_work_table.data() + offset;
            *reinterpret_cast<uint32_t*>(row + 0x00) = sf->virtual_slot_index;
            *reinterpret_cast<uint32_t*>(row + kShadowWorkRowTier) =
                fn_rarity ? fn_rarity(sf) : 7u;
            size_t out_idx = 0;
            for (const ShadowWorkSlot& entry : plan.slots) {
                uint8_t* slot = row + kShadowWorkSlotBase + out_idx * kShadowWorkSlotStride;
                *reinterpret_cast<uint32_t*>(slot + 0x00) = entry.count;
                *reinterpret_cast<uint32_t*>(slot + 0x04) = entry.type_tag;
                *reinterpret_cast<uint32_t*>(slot + 0x08) = entry.target;
                *reinterpret_cast<uint32_t*>(slot + 0x0C) = entry.param1;
                *reinterpret_cast<uint32_t*>(slot + 0x10) = entry.sub ? entry.sub->param2 : 0u;
                ++out_idx;
            }
        }
    }

    // Step 5: Publish atomically under mutex. Note: valid_candidates vectors inside
    // local_pool_slots retain their heap buffers when moved into st.pool_slots!
    std::vector<void*> stale_hidden;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::unique_ptr<DbPrivatePoolState>& ptr = m_states[db];
        if (!ptr) {
            ptr = std::make_unique<DbPrivatePoolState>();
        }
        DbPrivatePoolState& st = *ptr;
        st.db = db;
        st.published = false;
        ++st.generation;
        for (const auto& kv : st.hidden_candidate_nodes) {
            if (kv.second) stale_hidden.push_back(kv.second);
        }
        st.hidden_candidate_nodes.clear();
        st.published_roots_by_slot.clear();
        st.published_root_nodes.clear();
        st.published_node_owners.clear();
        st.published_formation_nodes.clear();
        // RebuildForDb constructs this db's own context; any previously recorded
        // borrowed grid roots are stale by definition.
        st.roots_borrowed = false;
        st.pool_slots = std::move(local_pool_slots);
        st.work_plans = std::move(local_plans);
        st.work_table = std::move(local_work_table);
        st.work_table_slots = local_work_slots;
        st.ctor_inputs = inputs;
        st.empty_pool_rows = std::move(local_empty_pools);
        st.published = true;
    }
    FreeExtractedTrees(stale_hidden);

    AIO_LOG_INFO("[DbPrivatePool] db 0x%08X published: %zu private pool(s) (%zu empty), "
                 "%u blocked formation(s)",
                 static_cast<uint32_t>(reinterpret_cast<uintptr_t>(db)),
                 private_pool_count, local_empty_pools.size(), blocked_formations);
    return true;
}

bool DbPrivatePoolRegistry::IsDbPublished(void* db) const {
    if (!db) return false;
    std::lock_guard<std::mutex> lock(m_mutex);
    auto it = m_states.find(db);
    return it != m_states.end() && it->second && it->second->published;
}

const NativeGroupSlot* DbPrivatePoolRegistry::ResolvePublishedSlotLocked(void* db,
                                                                         uint32_t pool_id) const {
    if (!db || pool_id < NATIVE_POOL_ROW_COUNT) return nullptr;
    auto it = m_states.find(db);
    if (it == m_states.end() || !it->second || !it->second->published) return nullptr;
    const size_t idx = static_cast<size_t>(pool_id - NATIVE_POOL_ROW_COUNT);
    if (idx >= it->second->pool_slots.size()) return nullptr;
    const NativeGroupSlot& slot = it->second->pool_slots[idx].native_slot;
    if (slot.available == 0 || slot.vec_begin == 0 || slot.vec_end <= slot.vec_begin) {
        return nullptr;
    }
    return &slot;
}

const NativeGroupSlot* DbPrivatePoolRegistry::ResolvePickerDisplaySlot(void* roster,
                                                                       uint32_t pool_id) const {
    if (pool_id < NATIVE_POOL_ROW_COUNT) return nullptr;
    if (!roster) return &kOwnedEmptyNativeSlot;
    void* db = reinterpret_cast<uint8_t*>(roster) + kDbRosterToDbOffset;
    std::lock_guard<std::mutex> lock(m_mutex);
    const NativeGroupSlot* slot = ResolvePublishedSlotLocked(db, pool_id);
    return slot ? slot : &kOwnedEmptyNativeSlot;
}

const NativeGroupSlot* DbPrivatePoolRegistry::ResolveNameDisplaySlot(void* roster,
                                                                     uint32_t pool_id) const {
    if (!roster || pool_id < NATIVE_POOL_ROW_COUNT) return nullptr;
    void* db = reinterpret_cast<uint8_t*>(roster) + kDbRosterToDbOffset;
    std::lock_guard<std::mutex> lock(m_mutex);
    return ResolvePublishedSlotLocked(db, pool_id);
}

bool DbPrivatePoolRegistry::CanSelectPoolSlot(void* db, uint32_t pool_id,
                                              uint32_t history_len) const {
    if (history_len >= kMaxPoolHistoryLen) return false;
    if (pool_id < NATIVE_POOL_ROW_COUNT) return true;
    std::lock_guard<std::mutex> lock(m_mutex);
    return ResolvePublishedSlotLocked(db, pool_id) != nullptr;
}

bool DbPrivatePoolRegistry::CanReselectPoolSlot(void* db, uint32_t pool_id,
                                                uint32_t history_len) const {
    if (history_len > kMaxPoolHistoryLen) return false;
    if (pool_id < NATIVE_POOL_ROW_COUNT) return true;
    std::lock_guard<std::mutex> lock(m_mutex);
    return ResolvePublishedSlotLocked(db, pool_id) != nullptr;
}

bool DbPrivatePoolRegistry::ComputeFakeGroupIndexForSelection(void* db, uint32_t pool_id,
                                                              uint32_t& out_fake_idx) const {
    out_fake_idx = 0;
    if (!db || pool_id < NATIVE_POOL_ROW_COUNT) return false;
    std::lock_guard<std::mutex> lock(m_mutex);
    const NativeGroupSlot* slot = ResolvePublishedSlotLocked(db, pool_id);
    if (!slot) return false;
    const uintptr_t group0 = reinterpret_cast<uintptr_t>(db) + kDbGroupArrayOffset;
    const uintptr_t target = reinterpret_cast<uintptr_t>(slot);
    // Both group0 and slot are 4-byte aligned on 32-bit x86; unsigned wrap works for [EDI + EAX*4 + 0x3570C].
    if (((target - group0) & 3u) != 0u) return false;
    out_fake_idx = static_cast<uint32_t>((target - group0) >> 2);
    return true;
}

DbSlotRange DbPrivatePoolRegistry::ResolveSlotRangeForReselect(void* db, uint32_t pool_id) const {
    DbSlotRange range{};
    if (!db || pool_id < NATIVE_POOL_ROW_COUNT) return range;
    std::lock_guard<std::mutex> lock(m_mutex);
    const NativeGroupSlot* slot = ResolvePublishedSlotLocked(db, pool_id);
    if (!slot) return range;
    range.begin = slot->vec_begin;
    range.end = slot->vec_end;
    range.valid = true;
    return range;
}

bool DbPrivatePoolRegistry::CopyWorkPlan(void* db, uint32_t virtual_slot,
                                         ShadowWorkPlan& out_plan) const {
    if (!db) return false;
    std::lock_guard<std::mutex> lock(m_mutex);
    auto it = m_states.find(db);
    if (it == m_states.end() || !it->second) return false;
    auto p_it = it->second->work_plans.find(virtual_slot);
    if (p_it == it->second->work_plans.end()) return false;
    out_plan = p_it->second;
    return true;
}

bool DbPrivatePoolRegistry::CopyFormationWorkSlots(void* db, uint32_t virtual_slot,
                                                   bool& out_blocked,
                                                   std::vector<ShadowWorkSlot>& out_slots) const {
    out_blocked = true;
    out_slots.clear();
    if (!db || virtual_slot == 0) return false;
    std::lock_guard<std::mutex> lock(m_mutex);
    auto it = m_states.find(db);
    if (it == m_states.end() || !it->second || !it->second->published) return false;
    auto p_it = it->second->work_plans.find(virtual_slot);
    if (p_it == it->second->work_plans.end()) return false;
    out_blocked = p_it->second.blocked;
    out_slots = p_it->second.slots;
    return true;
}

namespace {
bool SafeCopyNativeGroupCandidates(void* db, uint32_t pool_id,
                                   std::vector<ShadowPoolCandidate>& out_candidates) {
    out_candidates.clear();
    if (!db || pool_id == 0 || pool_id >= NATIVE_POOL_ROW_COUNT) return false;
    const uint8_t* slot_ptr = reinterpret_cast<const uint8_t*>(db) + kDbGroupArrayOffset +
                              static_cast<size_t>(pool_id) * sizeof(NativeGroupSlot);
    __try {
        NativeGroupSlot slot{};
        std::memcpy(&slot, slot_ptr, sizeof(slot));
        if (slot.available == 0 || slot.vec_begin == 0 || slot.vec_end <= slot.vec_begin) {
            return false;
        }
        const size_t bytes = static_cast<size_t>(slot.vec_end - slot.vec_begin);
        if ((bytes % sizeof(ShadowPoolCandidate)) != 0) return false;
        const size_t count = bytes / sizeof(ShadowPoolCandidate);
        if (count == 0 || count > 256u) return false;
        out_candidates.resize(count);
        std::memcpy(out_candidates.data(),
                    reinterpret_cast<const void*>(static_cast<uintptr_t>(slot.vec_begin)),
                    bytes);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        out_candidates.clear();
        return false;
    }
}
} // namespace

bool DbPrivatePoolRegistry::CopyPoolValidCandidates(
    void* db, uint32_t pool_id, std::vector<ShadowPoolCandidate>& out_candidates) const {
    out_candidates.clear();
    if (!db || pool_id == 0) return false;
    if (pool_id < NATIVE_POOL_ROW_COUNT) {
        return SafeCopyNativeGroupCandidates(db, pool_id, out_candidates);
    }
    std::lock_guard<std::mutex> lock(m_mutex);
    auto it = m_states.find(db);
    if (it == m_states.end() || !it->second || !it->second->published) return false;
    const size_t idx = static_cast<size_t>(pool_id - NATIVE_POOL_ROW_COUNT);
    if (idx >= it->second->pool_slots.size()) return false;
    const PrivatePoolRuntimeSlot& ps = it->second->pool_slots[idx];
    if (ps.native_slot.available == 0 || ps.valid_candidates.empty()) return false;
    out_candidates = ps.valid_candidates;
    return true;
}

uint32_t DbPrivatePoolRegistry::EvaluateNativeAvailability(uintptr_t host_base,
                                                           uint32_t cand_type,
                                                           uint32_t row,
                                                           const ToeConstructorInputs& inputs,
                                                           int* out_fault) {
    if (out_fault) *out_fault = 0;
    if (!host_base) {
        if (out_fault) *out_fault = 1;
        return 0;
    }
    return CallAvailabilityEvalGuarded(host_base + kRvaFnAvailabilityEval, cand_type, row,
                                       inputs.secondary_key, inputs.primary_key,
                                       inputs.variant, inputs.flag, out_fault);
}

bool DbPrivatePoolRegistry::GetWorkTableAndInputs(void* db, const uint8_t*& out_table,
                                                  ToeConstructorInputs& out_inputs) const {
    out_table = nullptr;
    out_inputs = ToeConstructorInputs{};
    if (!db) return false;
    std::lock_guard<std::mutex> lock(m_mutex);
    auto it = m_states.find(db);
    if (it == m_states.end() || !it->second || it->second->work_table.empty()) return false;
    out_table = it->second->work_table.data();
    out_inputs = it->second->ctor_inputs;
    return true;
}

uint32_t DbPrivatePoolRegistry::GetBlockedFormationCount(void* db) const {
    if (!db) return 0;
    std::lock_guard<std::mutex> lock(m_mutex);
    auto it = m_states.find(db);
    if (it == m_states.end() || !it->second) return 0;
    uint32_t count = 0;
    for (const auto& kv : it->second->work_plans) {
        if (kv.second.blocked) ++count;
    }
    return count;
}

void DbPrivatePoolRegistry::ClearPublishedRoots(void* db) {
    if (!db) return;
    std::lock_guard<std::mutex> lock(m_mutex);
    auto it = m_states.find(db);
    if (it != m_states.end() && it->second) {
        it->second->published_roots_by_slot.clear();
        it->second->published_root_nodes.clear();
        it->second->published_node_owners.clear();
        it->second->published_formation_nodes.clear();
        // No roots remain, so nothing is borrowed until the caller registers again.
        it->second->roots_borrowed = false;
    }
}

void DbPrivatePoolRegistry::RecordPublishedRoot(void* db, uint32_t virtual_slot, void* root_node) {
    if (!db || !root_node || virtual_slot == 0) return;

    // Snapshot the subtree before taking the lock: the tree is freshly constructed and
    // still fully valid here, and the walker must never run under m_mutex (it reads
    // native memory that a destructor hook could invalidate concurrently). The scratch
    // buffer is reused across roots and only grows when a tree is actually large.
    std::vector<ToeWalkEntry>& scratch = ToeWalkScratch();
    if (scratch.size() < kTrackedSubtreeInitial) scratch.resize(kTrackedSubtreeInitial);
    size_t walked = 0;
    bool overflow = false;
    for (;;) {
        walked = CollectToeSubtreeRaw(root_node, scratch.data(), scratch.size(), &overflow);
        if (walked != 0 || !overflow) break;
        if (scratch.size() >= kMaxTrackedSubtreeNodes) break;   // hard ceiling reached
        size_t next = scratch.size() * 2u;
        if (next > kMaxTrackedSubtreeNodes) next = kMaxTrackedSubtreeNodes;
        scratch.resize(next);
    }
    if (walked == 0) {
        // Never degrade silently: the root stays registered (so its slot can still be
        // invalidated by identity) but has no subtree index for this db.
        if (overflow) {
            AIO_LOG_WARN("[DbPrivatePool] root 0x%08X subtree exceeds %zu nodes; tracking the "
                         "root only (no formation index, lookups will rebuild from the work plan)",
                         static_cast<uint32_t>(reinterpret_cast<uintptr_t>(root_node)),
                         kMaxTrackedSubtreeNodes);
        } else {
            AIO_LOG_WARN("[DbPrivatePool] root 0x%08X subtree is unreadable during registration; "
                         "tracking the root only (no formation index)",
                         static_cast<uint32_t>(reinterpret_cast<uintptr_t>(root_node)));
        }
    }

    std::lock_guard<std::mutex> lock(m_mutex);
    auto it = m_states.find(db);
    if (it == m_states.end() || !it->second) return;
    DbPrivatePoolState& st = *it->second;

    auto prev = st.published_roots_by_slot.find(virtual_slot);
    if (prev != st.published_roots_by_slot.end() && prev->second &&
        prev->second != root_node) {
        DropRootTracking(st, prev->second);
    }
    if (st.published_root_nodes.find(root_node) != st.published_root_nodes.end()) {
        DropRootTracking(st, root_node);
    }
    st.published_roots_by_slot[virtual_slot] = root_node;

    DbPrivatePoolState::PublishedRootRecord& rec = st.published_root_nodes[root_node];
    rec.nodes.clear();
    rec.formation_slots.clear();
    if (walked == 0) {
        // Unreadable/oversized subtree: track only the root pointer so the slot entry
        // can still be invalidated by identity, but expose no inner node lookups.
        rec.nodes.push_back(root_node);
        st.published_node_owners.emplace(root_node, root_node);
        return;
    }
    rec.nodes.reserve(walked);
    rec.formation_slots.reserve(8);
    for (size_t i = 0; i < walked; ++i) {
        const ToeWalkEntry& entry = scratch[i];
        rec.nodes.push_back(entry.node);
        st.published_node_owners.emplace(entry.node, root_node);
        if (entry.type == 2u && entry.target != 0) {
            // First registration wins, matching the old first-match subtree search.
            if (st.published_formation_nodes.emplace(entry.target, entry.node).second) {
                rec.formation_slots.push_back(entry.target);
            }
        }
    }
}

void* DbPrivatePoolRegistry::FindPublishedNode(void* db, uint32_t virtual_slot) const {
    if (!db || virtual_slot == 0) return nullptr;
    std::lock_guard<std::mutex> lock(m_mutex);
    auto it = m_states.find(db);
    if (it == m_states.end() || !it->second || !it->second->published) return nullptr;
    const DbPrivatePoolState& st = *it->second;
    auto direct = st.published_roots_by_slot.find(virtual_slot);
    if (direct != st.published_roots_by_slot.end() && direct->second) {
        return direct->second;
    }
    // Record-time index instead of a live subtree walk: a stale entry is dropped by
    // ForgetPublishedNode before native destruction, so this never dereferences a
    // freed node.
    auto tracked = st.published_formation_nodes.find(virtual_slot);
    if (tracked != st.published_formation_nodes.end()) {
        return tracked->second;
    }
    return nullptr;
}

bool DbPrivatePoolRegistry::MarkDbRootsBorrowed(void* db, bool borrowed) {
    if (!db) return false;
    std::lock_guard<std::mutex> lock(m_mutex);
    auto it = m_states.find(db);
    if (it == m_states.end() || !it->second) return false;
    it->second->roots_borrowed = borrowed;
    return true;
}

bool DbPrivatePoolRegistry::AreDbRootsBorrowed(void* db) const {
    if (!db) return false;
    std::lock_guard<std::mutex> lock(m_mutex);
    auto it = m_states.find(db);
    return it != m_states.end() && it->second && it->second->roots_borrowed;
}

size_t DbPrivatePoolRegistry::RevokeBorrowedRoots() {
    size_t revoked = 0;
    std::lock_guard<std::mutex> lock(m_mutex);
    for (auto& kv : m_states) {
        DbPrivatePoolState* st = kv.second.get();
        if (!st || !st->roots_borrowed) continue;
        // Count before clearing so the caller can log how many root references went away.
        size_t revoke = 0;
        for (const auto& slot : st->published_roots_by_slot) {
            if (slot.second) ++revoke;
        }
        revoked += revoke;
        st->published_roots_by_slot.clear();
        st->published_root_nodes.clear();
        st->published_node_owners.clear();
        st->published_formation_nodes.clear();
        st->roots_borrowed = false;
        // published, pool_slots, work_plans, work_table and ctor_inputs stay intact:
        // the db can rebuild from its own derived data on the next HK-POOL-04.
    }
    return revoked;
}

size_t DbPrivatePoolRegistry::ForgetPublishedNode(void* node) {
    if (!node) return 0;
    size_t removed = 0;
    std::lock_guard<std::mutex> lock(m_mutex);
    for (auto& kv : m_states) {
        DbPrivatePoolState* st = kv.second.get();
        if (!st) continue;

        // Hidden candidates are registry-built nodes too; native may destroy one, and a
        // stale entry would later be double-freed by FreeExtractedTrees.
        for (auto h = st->hidden_candidate_nodes.begin();
             h != st->hidden_candidate_nodes.end();) {
            if (h->second == node) {
                h = st->hidden_candidate_nodes.erase(h);
                ++removed;
            } else {
                ++h;
            }
        }

        // Direct root identity: unconditionally drop every slot that still points at this
        // node, independent of the subtree index/owner records. RecordPublishedRoot
        // replacing one virtual_slot only calls DropRootTracking(old root) and therefore
        // leaves that old root's other slot aliases in place, so a later destructor may
        // see a direct entry with no owner record at all.
        for (auto s = st->published_roots_by_slot.begin();
             s != st->published_roots_by_slot.end();) {
            if (s->second == node) {
                s = st->published_roots_by_slot.erase(s);
                ++removed;
            } else {
                ++s;
            }
        }

        // Every registered root whose recorded subtree contains this node. Drain the
        // equal_range one root at a time (re-queried after each removal) so this per-node
        // destructor path allocates no temporary container.
        for (;;) {
            auto range = st->published_node_owners.equal_range(node);
            if (range.first == range.second) break;
            void* root = range.first->second;
            // Erase the pair that anchors `node` first: this always makes progress even
            // when the root's record was already dropped for another reason.
            st->published_node_owners.erase(range.first);
            if (!root) continue;
            for (auto s = st->published_roots_by_slot.begin();
                 s != st->published_roots_by_slot.end();) {
                if (s->second == root) {
                    s = st->published_roots_by_slot.erase(s);
                    ++removed;
                } else {
                    ++s;
                }
            }
            DropRootTracking(*st, root);
        }

        // Safety sweep: an index entry pointing at the destroyed node must not survive
        // even if its owner record was already dropped for another reason.
        for (auto f = st->published_formation_nodes.begin();
             f != st->published_formation_nodes.end();) {
            if (f->second == node) f = st->published_formation_nodes.erase(f);
            else ++f;
        }
    }
    return removed;
}

void* DbPrivatePoolRegistry::FindHiddenCandidateNode(void* db, uint32_t virtual_slot) const {
    if (!db || virtual_slot == 0) return nullptr;
    std::lock_guard<std::mutex> lock(m_mutex);
    auto it = m_states.find(db);
    if (it == m_states.end() || !it->second || !it->second->published) return nullptr;
    auto c_it = it->second->hidden_candidate_nodes.find(virtual_slot);
    return (c_it != it->second->hidden_candidate_nodes.end()) ? c_it->second : nullptr;
}

void DbPrivatePoolRegistry::StoreHiddenCandidateNode(void* db, uint32_t virtual_slot,
                                                     void* root_node) {
    if (!db || !root_node || virtual_slot == 0) return;
    void* evicted = nullptr;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_states.find(db);
        if (it == m_states.end() || !it->second || !it->second->published) {
            evicted = root_node;
        } else {
            auto prev = it->second->hidden_candidate_nodes.find(virtual_slot);
            if (prev != it->second->hidden_candidate_nodes.end() && prev->second != root_node) {
                evicted = prev->second;
            }
            it->second->hidden_candidate_nodes[virtual_slot] = root_node;
        }
    }
    if (evicted) {
        std::vector<void*> one{evicted};
        FreeExtractedTrees(one);
    }
}

std::string DbPrivatePoolRegistry::GetPoolPreviewTextForDb(void* db, uint32_t union_row) const {
    if (union_row < NATIVE_POOL_ROW_COUNT) return std::string();
    if (db) {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_states.find(db);
        if (it != m_states.end() && it->second && it->second->published) {
            const size_t idx = static_cast<size_t>(union_row - NATIVE_POOL_ROW_COUNT);
            if (idx < it->second->pool_slots.size()) {
                return it->second->pool_slots[idx].preview_text;
            }
        }
    }
    return ShadowTable::Instance().GetPoolDisplayName(union_row);
}

std::string DbPrivatePoolRegistry::GetPoolPreviewTextForRoster(void* roster,
                                                               uint32_t union_row) const {
    void* db = roster ? (reinterpret_cast<uint8_t*>(roster) + kDbRosterToDbOffset) : nullptr;
    return GetPoolPreviewTextForDb(db, union_row);
}

} // namespace aio
