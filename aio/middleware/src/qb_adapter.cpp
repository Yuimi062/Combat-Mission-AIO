#include "qb_adapter.h"
#include "log.h"

#include <windows.h>
#include <atomic>
#include <cstdlib>
#include <cstring>
#include <vector>

namespace aio {

extern void* (*g_fn_00951fb4)(size_t size);

namespace {

constexpr uint32_t kRvaUserApplicationPtr = 0x00A58B18u;   // DAT_00e58b18
constexpr uint32_t kRvaEditorAppPtr = 0x00A58B1Cu;         // DAT_00e58b1c
constexpr uint32_t kRvaQBSetupXBase = 0x007A74B4u;         // DAT_00ba74b4 (int32_t x_base[2])
constexpr uint32_t kRvaCategoryTableBaseMinus1 = 0x0078C8C4u; // DAT_00b8c920 - 0x5C

constexpr uint32_t kRvaMyPopupMenuCtor = 0x00241AC0u;      // FUN_00641ac0 (__thiscall void*(void*, int, int, int))
constexpr uint32_t kRvaMyPopupItemCtor = 0x00241FD0u;      // FUN_00641fd0 (__thiscall void*(void*, void*, const HostStdString*, int, int, int))
constexpr uint32_t kRvaMyPopupAnchorCtor = 0x002424B0u;    // FUN_006424b0 (__thiscall void*(void*, void*, void*, int, int, int, int))

constexpr uint32_t kRvaHostDeleteSize = 0x0055234Au;       // FUN_0095234a (__cdecl void(void* ptr, size_t size))

constexpr uint32_t kMyPopupMenuBytes = 0x94u;
constexpr uint32_t kMyPopupItemBytes = 0x94u;
constexpr uint32_t kMyPopupAnchorBytes = 0x98u;

constexpr uint32_t kToeNodeBytes = 0x128u;
constexpr uint32_t kCtxArray0Offset = 0x3606Cu; // Non-owning TOENode*
constexpr uint32_t kCtxArray1Offset = 0x3666Cu; // Owning formation TOENode*
constexpr uint32_t kCtxArray2Offset = 0x36C6Cu; // Owning specialist-team TOENode*
constexpr uint32_t kCtxArray3Offset = 0x3726Cu; // Owning single-vehicle TOENode*
constexpr uint32_t kCtxExtraNodesOffset = 0x3786Cu; // Owning extra TOENode* vector (destroyed in FUN_007230a0)

typedef void*(__thiscall* FnMyPopupMenuCtor)(void* this_mem, int arg1, int width, int flag);
typedef void*(__thiscall* FnMyPopupItemCtor)(void* item_mem, void* popup_menu, const void* label_str,
                                             int msg_id, int enabled, int flag);
typedef void*(__thiscall* FnMyPopupAnchorCtor)(void* anchor_mem, void* popup_menu, void* parent_view,
                                               int x, int y, int arg5, int flag);
typedef void(__thiscall* FnViewSetVisible)(void* view, int visible);
typedef void(__cdecl* FnHostDeleteSize)(void* ptr, size_t size);

struct HostStdString {
    union {
        char buf[16];
        char* ptr;
    };
    uint32_t size;
    uint32_t cap;
};

void InitReadOnlyHostStdString(HostStdString& out, const char* text) {
    memset(&out, 0, sizeof(out));
    const char* s = text ? text : "";
    const size_t len = strlen(s);
    if (len <= 15u) {
        memcpy(out.buf, s, len + 1u);
        out.size = static_cast<uint32_t>(len);
        out.cap = 15u;
    } else {
        out.ptr = const_cast<char*>(s);
        out.size = static_cast<uint32_t>(len);
        out.cap = static_cast<uint32_t>(len);
    }
}

const char* FallbackCategoryName(int32_t cat) {
    switch (cat) {
        case 1: return "Infantry";
        case 2: return "Mech Infantry";
        case 3: return "Armoured Infantry";
        case 4: return "Stryker Infantry";
        case 5: return "Heavy Infantry";
        case 6: return "Republican Guard";
        case 7: return "Armor";
        case 8: return "Armor";
        case 9: return "Special Forces";
        case 10: return "Fighter";
        case 11: return "Combatant";
        case 12: return "Specialist";
        case 13: return "Artillery";
        case 14: return "Air";
        case 15: return "Fortification";
        default: return "Unknown";
    }
}

// Two-phase publish into a host std::vector<TOENode*>.
//
// Phase 1 (`ReserveHostToeVector`) is the only fallible step: it grows the
// buffer when needed. Phase 2 (`StoreHostToeVector`) only writes pointers and
// cannot fail. PublishStandaloneContext runs every reservation for every cell
// before the first pointer is stored, so a failure never leaves the standalone
// context owning a subset of the caller's nodes. "Destroy" is not "detach": the
// context destructor frees what it holds, so a partial publish would double-free
// the build result the caller also frees.
bool ReserveHostToeVector(uintptr_t host_base, StdVectorTOE* vec, size_t needed_bytes) {
    if (!vec) return false;
    if (needed_bytes == 0) return true;

    const size_t current_cap_bytes =
        (vec->first != 0 && vec->end >= vec->first) ? (vec->end - vec->first) : 0u;
    if (current_cap_bytes >= needed_bytes) return true;

    if (!g_fn_00951fb4) return false;
    void* new_buf = g_fn_00951fb4(needed_bytes);
    if (!new_buf) return false;

    if (vec->first != 0 && current_cap_bytes > 0 && host_base) {
        auto fn_free = reinterpret_cast<FnHostDeleteSize>(host_base + kRvaHostDeleteSize);
        fn_free(reinterpret_cast<void*>(vec->first), current_cap_bytes);
    }
    vec->first = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(new_buf));
    vec->end = vec->first + static_cast<uint32_t>(needed_bytes);
    vec->last = vec->first; // empty until the store phase
    return true;
}

void StoreHostToeVector(StdVectorTOE* vec, const std::vector<void*>& nodes) {
    if (!vec) return;
    if (nodes.empty()) {
        vec->last = vec->first;
        return;
    }
    uint32_t* dst = reinterpret_cast<uint32_t*>(vec->first);
    for (size_t i = 0; i < nodes.size(); ++i) {
        dst[i] = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(nodes[i]));
    }
    vec->last = vec->first + static_cast<uint32_t>(nodes.size() * sizeof(uint32_t));
}

void ClearOwnedToeVector(StdVectorTOE* vec) {
    if (!vec) return;
    if (vec->first == 0 || vec->last <= vec->first) {
        vec->last = vec->first;
        return;
    }
    typedef void* (__thiscall *FnDeleteToeNode)(void*, int);
    while (vec->last > vec->first) {
        vec->last -= sizeof(uint32_t);
        void* node = *reinterpret_cast<void**>(vec->last);
        if (node) {
            void** vt = *reinterpret_cast<void***>(node);
            if (vt && vt[0]) {
                reinterpret_cast<FnDeleteToeNode>(vt[0])(node, 1);
            }
        }
    }
    vec->last = vec->first;
}

} // namespace

QBAdapter::QBAdapter() {
    for (int s = 0; s < 2; ++s) {
        m_pending_raw_service[s] = -1;
        for (int b = 0; b < 3; ++b) {
            m_ext_cf_anchors[s][b] = nullptr;
            m_saved_ext_branch_sel[s][b] = -1;
        }
    }
}

bool QBAdapter::ServiceIndexToBsNation(int32_t service_sel, int32_t& out_bs_nation, int32_t& out_proxy_nation) {
    if (service_sel == 11) {
        out_bs_nation = 0;
        out_proxy_nation = 0;
        return true;
    }
    if (service_sel == 12) {
        out_bs_nation = 1;
        out_proxy_nation = 1;
        return true;
    }
    if (service_sel == 13) {
        out_bs_nation = 2;
        out_proxy_nation = 0;
        return true;
    }
    return false;
}

int32_t QBAdapter::BsNationToHostSlot(int32_t bs_nation) {
    if (bs_nation == 0) return 0;
    if (bs_nation == 1) return 1;
    if (bs_nation == 2) return 3;
    return -1;
}

bool QBAdapter::IsSupportedCMBSNation(int32_t host_nation) const {
    return host_nation == 0 || host_nation == 1 || host_nation == 3;
}

bool QBAdapter::IsSupportedQBNationOrMix(int32_t nation) const {
    return nation == 0 || nation == 1 || nation == 3 ||
           nation == 8 || nation == 9 || nation == 10;
}

QBAdapter::ScopedAutoGenGuard::ScopedAutoGenGuard(uint32_t uVar4, int32_t bs_nation,
                                               int32_t proxy_nation, bool is_bs) {
    QBAdapter& adapter = QBAdapter::Instance();
    m_prev_depth = adapter.m_auto_gen_depth;
    m_prev_uvar4 = adapter.m_auto_gen_uvar4;
    m_prev_bs_nation = adapter.m_auto_gen_bs_nation;
    m_prev_proxy_nation = adapter.m_auto_gen_proxy_nation;
    m_prev_is_bs = adapter.m_auto_gen_is_bs;
    adapter.EnterAutoGenScope(uVar4, bs_nation, proxy_nation, is_bs);
}

QBAdapter::ScopedAutoGenGuard::~ScopedAutoGenGuard() {
    QBAdapter& adapter = QBAdapter::Instance();
    adapter.m_auto_gen_depth = m_prev_depth;
    adapter.m_auto_gen_uvar4 = m_prev_uvar4;
    adapter.m_auto_gen_bs_nation = m_prev_bs_nation;
    adapter.m_auto_gen_proxy_nation = m_prev_proxy_nation;
    adapter.m_auto_gen_is_bs = m_prev_is_bs;
}

void QBAdapter::EnterAutoGenScope(uint32_t uVar4, int32_t bs_nation, int32_t proxy_nation, bool is_bs) {
    ++m_auto_gen_depth;
    m_auto_gen_uvar4 = uVar4;
    m_auto_gen_bs_nation = bs_nation;
    m_auto_gen_proxy_nation = proxy_nation;
    m_auto_gen_is_bs = is_bs;
}

bool QBAdapter::IsAutoGenBlackSeaActive(int32_t* out_bs_nation, int32_t* out_proxy_nation) const {
    if (m_auto_gen_depth <= 0 || !m_auto_gen_is_bs) return false;
    if (out_bs_nation) *out_bs_nation = m_auto_gen_bs_nation;
    if (out_proxy_nation) *out_proxy_nation = m_auto_gen_proxy_nation;
    return true;
}

bool QBAdapter::IsManualPurchaseBlackSea(int32_t* out_bs_nation, int32_t* out_proxy_nation) const {
    const uintptr_t host_base = EditorSelector::Instance().GetHostBase();
    if (!host_base) return false;
    const uintptr_t editor_app = *reinterpret_cast<const uintptr_t*>(host_base + kRvaEditorAppPtr);
    if (!editor_app) return false;
    const uint8_t is_qb_manual = *reinterpret_cast<const uint8_t*>(editor_app + 0xCD8u);
    if (is_qb_manual == 0) return false;
    const uint32_t uVar4 = *reinterpret_cast<const uint32_t*>(editor_app + 0xCE0u);
    if (uVar4 >= 2u) return false;
    const QBSideConfig& cfg = m_side_cfg[uVar4];
    if (!cfg.is_bs) return false;
    if (out_bs_nation) *out_bs_nation = cfg.bs_nation;
    if (out_proxy_nation) *out_proxy_nation = cfg.proxy_nation;
    return true;
}

bool QBAdapter::HasAnyManualPurchaseBlackSea() const {
    const uintptr_t host_base = EditorSelector::Instance().GetHostBase();
    if (!host_base) return false;
    const uintptr_t editor_app = *reinterpret_cast<const uintptr_t*>(host_base + kRvaEditorAppPtr);
    if (!editor_app) return false;
    const uint8_t is_qb_manual = *reinterpret_cast<const uint8_t*>(editor_app + 0xCD8u);
    if (is_qb_manual == 0) return false;
    return m_side_cfg[0].is_bs || m_side_cfg[1].is_bs;
}

size_t QBAdapter::CollectManualPurchaseBsSlotsForProxyNation(uint32_t proxy_nation,
                                                               int32_t out_slots[2]) const {
    size_t count = 0;
    const uintptr_t host_base = EditorSelector::Instance().GetHostBase();
    if (!host_base) return 0;
    const uintptr_t editor_app = *reinterpret_cast<const uintptr_t*>(host_base + kRvaEditorAppPtr);
    if (!editor_app) return 0;
    if (*reinterpret_cast<const uint8_t*>(editor_app + 0xCD8u) == 0) return 0;

    for (uint32_t side = 0; side < 2u; ++side) {
        const QBSideConfig& cfg = m_side_cfg[side];
        if (!cfg.is_bs || cfg.proxy_nation != static_cast<int32_t>(proxy_nation)) continue;
        const int32_t slot = BsNationToHostSlot(cfg.bs_nation);
        if (slot < 0) continue;
        bool duplicate = false;
        for (size_t i = 0; i < count; ++i) {
            if (out_slots[i] == slot) {
                duplicate = true;
                break;
            }
        }
        if (!duplicate && count < 2u) {
            out_slots[count++] = slot;
        }
    }
    return count;
}

QBSideConfig QBAdapter::GetSideConfig(uint32_t uVar4) const {
    if (uVar4 >= 2u) return QBSideConfig{};
    return m_side_cfg[uVar4];
}

void QBAdapter::SetSideConfig(uint32_t uVar4, const QBSideConfig& cfg) {
    if (uVar4 >= 2u) return;
    m_side_cfg[uVar4] = cfg;
}

void QBAdapter::ClearStandalonePurchaseNodes(uintptr_t host_base, uintptr_t context) {
    (void)host_base;
    if (!context) return;

    // Match FUN_007230a0's purchase-grid cleanup (Array 0/1/2/3 across 8x16 cells
    // plus the extra TOENode vector at +0x3786C), while leaving +0x35714 (the
    // 120 native pool candidate vectors) untouched so RebuildForDb and native pool
    // queries remain valid.
    for (size_t cell = 0; cell < 8u * 16u; ++cell) {
        const size_t offset = cell * sizeof(StdVectorTOE);
        StdVectorTOE* arr0 = reinterpret_cast<StdVectorTOE*>(context + kCtxArray0Offset + offset);
        arr0->last = arr0->first; // Array 0 is non-owning

        ClearOwnedToeVector(reinterpret_cast<StdVectorTOE*>(context + kCtxArray1Offset + offset));
        ClearOwnedToeVector(reinterpret_cast<StdVectorTOE*>(context + kCtxArray2Offset + offset));
        ClearOwnedToeVector(reinterpret_cast<StdVectorTOE*>(context + kCtxArray3Offset + offset));
    }
    ClearOwnedToeVector(reinterpret_cast<StdVectorTOE*>(context + kCtxExtraNodesOffset));
}

bool QBAdapter::PublishStandaloneContext(uintptr_t host_base, uintptr_t context,
                                         int32_t proxy_nation,
                                         const std::vector<std::vector<void*>>& formations,
                                         const std::vector<std::vector<void*>>& teams,
                                         const std::vector<std::vector<void*>>& vehicles) {
    if (!host_base || !context || !g_fn_00951fb4) return false;
    if (proxy_nation != 0 && proxy_nation != 1) return false;
    if (formations.size() != 16u || teams.size() != 16u || vehicles.size() != 16u) return false;

    const uint32_t dst_nation = static_cast<uint32_t>(proxy_nation);
    uint32_t total_formations = 0;
    uint32_t total_teams = 0;
    uint32_t total_vehicles = 0;

    // Phase 1 — every fallible allocation first, for every cell and all four
    // arrays (0/1/2/3), before a single pointer is stored. Nothing is transferred
    // yet, so returning false here leaves zero partial ownership transfer.
    for (uint32_t cat = 1u; cat < 16u; ++cat) {
        const size_t dst_cell_offset =
            (dst_nation * 16u + cat) * sizeof(StdVectorTOE);
        StdVectorTOE* arr0 =
            reinterpret_cast<StdVectorTOE*>(context + kCtxArray0Offset + dst_cell_offset);
        StdVectorTOE* arr1 =
            reinterpret_cast<StdVectorTOE*>(context + kCtxArray1Offset + dst_cell_offset);
        StdVectorTOE* arr2 =
            reinterpret_cast<StdVectorTOE*>(context + kCtxArray2Offset + dst_cell_offset);
        StdVectorTOE* arr3 =
            reinterpret_cast<StdVectorTOE*>(context + kCtxArray3Offset + dst_cell_offset);

        const std::vector<void*>& cell_formations = formations[cat];
        if (!cell_formations.empty()) {
            const size_t bytes = cell_formations.size() * sizeof(uint32_t);
            if (!ReserveHostToeVector(host_base, arr1, bytes) ||
                !ReserveHostToeVector(host_base, arr0, bytes)) {
                AIO_LOG_ERROR("[QB-CTX] could not reserve formation vectors proxy=%u cat=%u; "
                              "no partial ownership transfer occurred", dst_nation, cat);
                return false;
            }
            total_formations += static_cast<uint32_t>(cell_formations.size());
        }

        const std::vector<void*>& cell_teams = teams[cat];
        if (!cell_teams.empty()) {
            if (!ReserveHostToeVector(host_base, arr2,
                                      cell_teams.size() * sizeof(uint32_t))) {
                AIO_LOG_ERROR("[QB-CTX] could not reserve specialist-team vector proxy=%u cat=%u; "
                              "no partial ownership transfer occurred", dst_nation, cat);
                return false;
            }
            total_teams += static_cast<uint32_t>(cell_teams.size());
        }

        const std::vector<void*>& cell_vehicles = vehicles[cat];
        if (!cell_vehicles.empty()) {
            if (!ReserveHostToeVector(host_base, arr3,
                                      cell_vehicles.size() * sizeof(uint32_t))) {
                AIO_LOG_ERROR("[QB-CTX] could not reserve vehicle vector proxy=%u cat=%u; "
                              "no partial ownership transfer occurred", dst_nation, cat);
                return false;
            }
            total_vehicles += static_cast<uint32_t>(cell_vehicles.size());
        }
    }

    // Phase 2 — pointer publication only; no allocation, no failure.
    for (uint32_t cat = 1u; cat < 16u; ++cat) {
        const size_t dst_cell_offset =
            (dst_nation * 16u + cat) * sizeof(StdVectorTOE);
        StdVectorTOE* arr0 =
            reinterpret_cast<StdVectorTOE*>(context + kCtxArray0Offset + dst_cell_offset);
        StdVectorTOE* arr1 =
            reinterpret_cast<StdVectorTOE*>(context + kCtxArray1Offset + dst_cell_offset);
        StdVectorTOE* arr2 =
            reinterpret_cast<StdVectorTOE*>(context + kCtxArray2Offset + dst_cell_offset);
        StdVectorTOE* arr3 =
            reinterpret_cast<StdVectorTOE*>(context + kCtxArray3Offset + dst_cell_offset);

        // Array 1 owns the roots; Array 0 is the non-owning flat view; Array 2 owns
        // Specialist Teams leaves; Array 3 owns Single Vehicles leaves.
        StoreHostToeVector(arr1, formations[cat]);
        StoreHostToeVector(arr0, formations[cat]);
        StoreHostToeVector(arr2, teams[cat]);
        StoreHostToeVector(arr3, vehicles[cat]);
    }

    AIO_LOG_INFO("[QB-CTX] published standalone 0x37878 ctx=0x%08X proxy_nation=%u: "
                 "%u formation root(s), %u team leaf/leaves, %u vehicle leaf/leaves",
                 static_cast<uint32_t>(context), dst_nation, total_formations,
                 total_teams, total_vehicles);
    return true;
}

const char* QBAdapter::GetCategoryDisplayName(uintptr_t host_base, int32_t bs_slot, int32_t cat) const {
    if (bs_slot >= 0 && bs_slot < 8 && cat >= 1 && cat <= 15) {
        const char* source_title = EditorSelector::Instance().GetCMBSCategoryTabSourceTitle(
            static_cast<uint32_t>(bs_slot), static_cast<uint32_t>(cat));
        if (source_title && source_title[0] != '\0') {
            return source_title;
        }
    }
    if (host_base && cat >= 1 && cat <= 15) {
        const uintptr_t row = host_base + kRvaCategoryTableBaseMinus1 + static_cast<uint32_t>(cat) * 0x5Cu;
        const uint32_t ui_ordinal = *reinterpret_cast<const uint32_t*>(row + 0x1Cu);
        if (ui_ordinal != 0) {
            const char* localized = EditorSelector::Instance().LocalizedHostNameByOrdinal(ui_ordinal);
            if (localized && localized[0] != '\0') {
                return localized;
            }
        }
    }
    return FallbackCategoryName(cat);
}

void QBAdapter::OnQBSetupRebuildBegin(void* /*this_screen*/) {
    for (int s = 0; s < 2; ++s) {
        for (int b = 0; b < 3; ++b) {
            m_ext_cf_anchors[s][b] = nullptr;
            m_ext_cf_categories[s][b].clear();
        }
    }
}

void QBAdapter::AppendBSServicesToMenu(void* popup_menu, int side) {
    if (!popup_menu || (side != 0 && side != 1)) return;
    const uintptr_t host_base = EditorSelector::Instance().GetHostBase();
    if (!host_base || !g_fn_00951fb4) return;

    auto fn_item_ctor = reinterpret_cast<FnMyPopupItemCtor>(host_base + kRvaMyPopupItemCtor);
    const int msg_id = (side != 0) ? 0x158 : 0x157;

    static const char* const kBsServiceNames[3] = {
        "U.S. Army (BS)",
        "Russian Army (BS)",
        "Ukrainian Army (BS)"
    };

    for (int i = 0; i < 3; ++i) {
        void* item_mem = g_fn_00951fb4(kMyPopupItemBytes);
        if (!item_mem) continue;
        HostStdString label;
        InitReadOnlyHostStdString(label, kBsServiceNames[i]);
        fn_item_ctor(item_mem, popup_menu, &label, msg_id, 1, 1);
    }
}

void QBAdapter::OnQBSetupSideBuilt(void* this_screen, void* parent_view, int y_pos, int side) {
    if (!this_screen || !parent_view || (side != 0 && side != 1)) return;
    const uintptr_t host_base = EditorSelector::Instance().GetHostBase();
    if (!host_base || !g_fn_00951fb4) return;

    auto fn_menu_ctor = reinterpret_cast<FnMyPopupMenuCtor>(host_base + kRvaMyPopupMenuCtor);
    auto fn_item_ctor = reinterpret_cast<FnMyPopupItemCtor>(host_base + kRvaMyPopupItemCtor);
    auto fn_anchor_ctor = reinterpret_cast<FnMyPopupAnchorCtor>(host_base + kRvaMyPopupAnchorCtor);

    const int32_t x_base = *reinterpret_cast<const int32_t*>(host_base + kRvaQBSetupXBase + side * 4);
    const int x_pos = x_base + 0xFE;
    const int y_cf = y_pos - 0x28;
    const int msg_id = (side != 0) ? 0x15A : 0x159;

    for (int bs_idx = 0; bs_idx < 3; ++bs_idx) {
        const int32_t bs_slot = BsNationToHostSlot(bs_idx);
        void* menu_mem = g_fn_00951fb4(kMyPopupMenuBytes);
        if (!menu_mem) continue;
        void* popup_menu = fn_menu_ctor(menu_mem, 0, 0xDC, 1);
        if (!popup_menu) continue;

        std::vector<int32_t> cats;
        for (int32_t cat = 1; cat <= 15; ++cat) {
            const uint8_t is_primary = *reinterpret_cast<const uint8_t*>(
                host_base + kRvaCategoryTableBaseMinus1 + 1u + static_cast<uint32_t>(cat) * 0x5Cu);
            if (is_primary == 0) continue;
            if (!EditorSelector::Instance().HasCMBSFormationCategory(static_cast<uint32_t>(bs_slot),
                                                                    static_cast<uint32_t>(cat))) {
                continue;
            }
            const char* label_txt = GetCategoryDisplayName(host_base, bs_slot, cat);
            void* item_mem = g_fn_00951fb4(kMyPopupItemBytes);
            if (!item_mem) continue;
            HostStdString label;
            InitReadOnlyHostStdString(label, label_txt);
            fn_item_ctor(item_mem, popup_menu, &label, msg_id, 1, 1);
            cats.push_back(cat);
        }

        if (cats.size() > 1u) {
            if (void* mix_mem = g_fn_00951fb4(kMyPopupItemBytes)) {
                HostStdString mix_label;
                InitReadOnlyHostStdString(mix_label, "Mix");
                fn_item_ctor(mix_mem, popup_menu, &mix_label, msg_id, 1, 1);
                cats.push_back(-2);
            }
            if (void* rnd_mem = g_fn_00951fb4(kMyPopupItemBytes)) {
                HostStdString rnd_label;
                InitReadOnlyHostStdString(rnd_label, "Random");
                fn_item_ctor(rnd_mem, popup_menu, &rnd_label, msg_id, 1, 1);
                cats.push_back(-1);
            }
        }

        void* anchor_mem = g_fn_00951fb4(kMyPopupAnchorBytes);
        if (!anchor_mem) continue;
        void* anchor = fn_anchor_ctor(anchor_mem, popup_menu, parent_view, x_pos, y_cf, 0, 1);
        m_ext_cf_anchors[side][bs_idx] = anchor;
        m_ext_cf_categories[side][bs_idx] = cats;

        if (anchor && !cats.empty()) {
            int32_t saved_sel = m_saved_ext_branch_sel[side][bs_idx];
            if (saved_sel < 0 || saved_sel >= static_cast<int32_t>(cats.size())) {
                saved_sel = 0;
            }
            // As in FUN_00672780 (0x00672C40..0x00672C9A), it is not enough to rewrite +0x54/+0x58;
            // items[old]/items[new] visibility must also be toggled to refresh the button's displayed text.
            void** items_begin = *reinterpret_cast<void***>(reinterpret_cast<char*>(anchor) + 0x48);
            void** items_end = *reinterpret_cast<void***>(reinterpret_cast<char*>(anchor) + 0x4C);
            const int32_t item_count = (items_begin && items_end && items_end >= items_begin)
                ? static_cast<int32_t>(items_end - items_begin)
                : 0;
            const int32_t cur_sel = *reinterpret_cast<int32_t*>(reinterpret_cast<char*>(anchor) + 0x54);
            if (saved_sel >= 0 && saved_sel < item_count && saved_sel != cur_sel) {
                if (cur_sel >= 0 && cur_sel < item_count && items_begin[cur_sel]) {
                    void** vt_old = *reinterpret_cast<void***>(items_begin[cur_sel]);
                    if (vt_old && vt_old[0]) {
                        reinterpret_cast<FnViewSetVisible>(vt_old[0])(items_begin[cur_sel], 0);
                    }
                }
                *reinterpret_cast<int32_t*>(reinterpret_cast<char*>(anchor) + 0x58) = cur_sel;
                *reinterpret_cast<int32_t*>(reinterpret_cast<char*>(anchor) + 0x54) = saved_sel;
                if (items_begin[saved_sel]) {
                    void** vt_new = *reinterpret_cast<void***>(items_begin[saved_sel]);
                    if (vt_new && vt_new[0]) {
                        reinterpret_cast<FnViewSetVisible>(vt_new[0])(items_begin[saved_sel], 1);
                    }
                }
            }
        }
    }

    // Sync the current Service selection: hide all 3 extended Combat Force controls unless BS is selected.
    OnServiceSelectionChanged(this_screen, side);
}

void QBAdapter::OnServiceSelectionChanged(void* this_screen, int side) {
    if (!this_screen || (side != 0 && side != 1)) return;
    const uintptr_t svc_anchor = *reinterpret_cast<const uintptr_t*>(
        reinterpret_cast<const char*>(this_screen) + 0x94 + side * 4);
    if (!svc_anchor) return;
    const int32_t sel = *reinterpret_cast<const int32_t*>(svc_anchor + 0x54);

    for (int bs_idx = 0; bs_idx < 3; ++bs_idx) {
        void* cf_anchor = m_ext_cf_anchors[side][bs_idx];
        if (!cf_anchor) continue;
        void** vt = *reinterpret_cast<void***>(cf_anchor);
        if (vt && vt[0]) {
            const int show = (sel == (11 + bs_idx)) ? 1 : 0;
            reinterpret_cast<FnViewSetVisible>(vt[0])(cf_anchor, show);
        }
    }
}

void* QBAdapter::GetExtCombatForceAnchor(int side, int service_sel) {
    if ((side != 0 && side != 1) || service_sel < 11 || service_sel > 13) return nullptr;
    const int bs_idx = service_sel - 11;
    void* anchor = m_ext_cf_anchors[side][bs_idx];
    if (anchor) {
        m_saved_ext_branch_sel[side][bs_idx] =
            *reinterpret_cast<const int32_t*>(reinterpret_cast<const char*>(anchor) + 0x54);
    }
    return anchor;
}

int32_t QBAdapter::ResolveCategoryFromSelection(int side, int bs_idx) const {
    if ((side != 0 && side != 1) || bs_idx < 0 || bs_idx >= 3) return 1;
    const std::vector<int32_t>& cats = m_ext_cf_categories[side][bs_idx];
    if (cats.empty()) return 1;

    int32_t sel_idx = 0;
    void* anchor = m_ext_cf_anchors[side][bs_idx];
    if (anchor) {
        sel_idx = *reinterpret_cast<const int32_t*>(reinterpret_cast<const char*>(anchor) + 0x54);
    } else if (m_saved_ext_branch_sel[side][bs_idx] >= 0) {
        sel_idx = m_saved_ext_branch_sel[side][bs_idx];
    }

    int32_t picked = 1;
    if (sel_idx >= 0 && sel_idx < static_cast<int32_t>(cats.size())) {
        picked = cats[static_cast<size_t>(sel_idx)];
    } else {
        picked = cats[0];
    }

    if (picked == -1) {
        std::vector<int32_t> primary_only;
        for (int32_t c : cats) {
            if (c > 0) primary_only.push_back(c);
        }
        if (!primary_only.empty()) {
            static std::atomic<uint32_t> s_rng_counter{0};
            uint32_t mix = static_cast<uint32_t>(GetTickCount()) ^
                           (s_rng_counter.fetch_add(1u, std::memory_order_relaxed) * 0x9E3779B1u) ^
                           (static_cast<uint32_t>(side) * 0x85EBCA6Bu) ^
                           (static_cast<uint32_t>(bs_idx) * 0xC2B2AE35u);
            mix ^= mix >> 16;
            mix *= 0x7FEB352Du;
            mix ^= mix >> 15;
            picked = primary_only[static_cast<size_t>(mix) % primary_only.size()];
        } else {
            picked = 1;
        }
    }
    return picked;
}

void QBAdapter::OnQBSetupOKPre(void* /*this_screen*/) {
    const uintptr_t host_base = EditorSelector::Instance().GetHostBase();
    if (!host_base) return;
    const uintptr_t app = *reinterpret_cast<const uintptr_t*>(host_base + kRvaUserApplicationPtr);
    if (!app) return;

    for (int side = 0; side < 2; ++side) {
        int32_t* svc_ptr = reinterpret_cast<int32_t*>(app + 0x918u + static_cast<uint32_t>(side) * 4u);
        const int32_t raw_svc = *svc_ptr;
        m_pending_raw_service[side] = raw_svc;
        m_pending_side_cfg[side] = QBSideConfig{};

        int32_t bs_nation = -1;
        int32_t proxy_nation = -1;
        if (ServiceIndexToBsNation(raw_svc, bs_nation, proxy_nation)) {
            const int bs_idx = raw_svc - 11;
            if (void* anchor = m_ext_cf_anchors[side][bs_idx]) {
                m_saved_ext_branch_sel[side][bs_idx] =
                    *reinterpret_cast<const int32_t*>(reinterpret_cast<const char*>(anchor) + 0x54);
            }
            const int32_t bs_cat = ResolveCategoryFromSelection(side, bs_idx);
            m_pending_side_cfg[side].is_bs = true;
            m_pending_side_cfg[side].bs_nation = bs_nation;
            m_pending_side_cfg[side].proxy_nation = proxy_nation;
            m_pending_side_cfg[side].bs_category = bs_cat;
            m_pending_side_cfg[side].service_sel = raw_svc;

            // Temporarily write a valid proxy-nation index to prevent native FUN_00674760 from reading out of bounds at 11..13
            *svc_ptr = proxy_nation;
        }
    }
}

void QBAdapter::OnQBSetupOKPost(void* this_screen) {
    const uintptr_t host_base = EditorSelector::Instance().GetHostBase();
    if (!host_base) return;
    const uintptr_t app = *reinterpret_cast<const uintptr_t*>(host_base + kRvaUserApplicationPtr);
    if (!app) return;

    for (int side = 0; side < 2; ++side) {
        if (m_pending_raw_service[side] >= 0) {
            *reinterpret_cast<int32_t*>(app + 0x918u + static_cast<uint32_t>(side) * 4u) =
                m_pending_raw_service[side];
        }
    }

    int32_t att_is_blue = 1;
    if (this_screen) {
        att_is_blue = *reinterpret_cast<const int32_t*>(reinterpret_cast<const char*>(this_screen) + 0x2E0u);
    }
    const int side_for_uvar0 = (att_is_blue == 1) ? 0 : 1;
    const int side_for_uvar1 = 1 - side_for_uvar0;

    m_side_cfg[0] = m_pending_side_cfg[side_for_uvar0];
    m_side_cfg[1] = m_pending_side_cfg[side_for_uvar1];

    AIO_LOG_INFO("[QB-SETUP] OK committed (att_is_blue=%d): uVar4=0(is_bs=%d bs=%d proxy=%d cat=%d), "
                 "uVar4=1(is_bs=%d bs=%d proxy=%d cat=%d)",
                 att_is_blue,
                 m_side_cfg[0].is_bs ? 1 : 0, m_side_cfg[0].bs_nation,
                 m_side_cfg[0].proxy_nation, m_side_cfg[0].bs_category,
                 m_side_cfg[1].is_bs ? 1 : 0, m_side_cfg[1].bs_nation,
                 m_side_cfg[1].proxy_nation, m_side_cfg[1].bs_category);
}

void QBAdapter::OnQBLaunchCommitPost(void* /*this_screen*/) {
    const uintptr_t host_base = EditorSelector::Instance().GetHostBase();
    if (!host_base) return;
    const uintptr_t app = *reinterpret_cast<const uintptr_t*>(host_base + kRvaUserApplicationPtr);
    if (!app) return;

    for (uint32_t uVar4 = 0; uVar4 < 2u; ++uVar4) {
        if (m_side_cfg[uVar4].is_bs) {
            *reinterpret_cast<int32_t*>(app + 0x1374u + uVar4 * 0x30u) = m_side_cfg[uVar4].proxy_nation;
            *reinterpret_cast<int32_t*>(app + 0x1378u + uVar4 * 0x30u) = m_side_cfg[uVar4].bs_category;
            AIO_LOG_INFO("[QB-LAUNCH] uVar4=%u committed nation=%d branch=%d (bs_nation=%d)",
                         uVar4, m_side_cfg[uVar4].proxy_nation,
                         m_side_cfg[uVar4].bs_category, m_side_cfg[uVar4].bs_nation);
        }
    }
}

bool QBAdapter::HasCMBSCategoryContent(int32_t bs_nation, int32_t category, bool include_vehicles) const {
    if (category < 1 || category > 15) return false;
    const int32_t bs_slot = BsNationToHostSlot(bs_nation);
    if (bs_slot < 0) return false;
    const uint32_t slot = static_cast<uint32_t>(bs_slot);
    const uint32_t cat = static_cast<uint32_t>(category);

    const EditorSelector& es = EditorSelector::Instance();
    if (es.HasCMBSPurchaseTreeItems(slot, cat)) return true;
    if (es.HasCMBSTeamTreeItems(slot, cat)) return true;
    if (include_vehicles && es.HasCMBSVehicleTreeItems(slot, cat)) return true;
    if (include_vehicles) {
        return es.CategoryTabWantedForPack(slot, cat);
    }
    return es.HasCMBSFormationCategory(slot, cat);
}

} // namespace aio
