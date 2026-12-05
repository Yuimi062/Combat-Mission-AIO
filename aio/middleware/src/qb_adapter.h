#pragma once

#ifndef AIO_QB_ADAPTER_H
#define AIO_QB_ADAPTER_H

#include <stdint.h>
#include <vector>
#include "editor_selector.h"

namespace aio {

// ============================================================================
// Quick Battle (CMBS -> CMSF2) per-side adapter.
//
// Responsibilities:
// 1. Append the three Black Sea factions (index 11/12/13) to the QB Setup Service
//    dropdown and maintain per-side (uVar4 = 0/1) Black Sea configuration and the
//    extended Combat Force dropdown controls.
// 2. Maintain the auto-select (FUN_00520750) scope state so HK-13 and HK-QB-CF-02
//    can distinguish "Black Sea side auto-select" from "native side auto-select".
// 3. On the standalone 0x37878 context, clear host native units and write only
//    deep-cloned CMBS units into the matching proxy_nation slot, so FUN_00520f90
//    destruction has no double free and no native unit is leaked.
// 4. During QB Manual Purchase (+0xCD8 == 1), decide Black Sea activation from the
//    current purchase side (+0xCE0) and return the proxy_nation -> bs_nation map.
// ============================================================================
struct QBSideConfig {
    bool is_bs = false;
    int32_t bs_nation = -1;     // 0 = US, 1 = RUS, 2 = UKR
    int32_t proxy_nation = -1;  // 0 = Blue (US), 1 = Red (Syria)
    int32_t bs_category = -1;   // 1..15 host category slot, or -2 = Mix
    int32_t service_sel = -1;   // 11..13
};

class QBAdapter {
public:
    static QBAdapter& Instance() {
        static QBAdapter instance;
        return instance;
    }

    // Camp/nation mapping and legality checks:
    // service_sel: 11="U.S. Army (BS)" -> bs_nation=0, proxy=0
    //              12="Russian Army (BS)" -> bs_nation=1, proxy=1
    //              13="Ukrainian Army (BS)" -> bs_nation=2, proxy=0
    static bool ServiceIndexToBsNation(int32_t service_sel, int32_t& out_bs_nation, int32_t& out_proxy_nation);
    // CMBS bs_nation (0=US, 1=RUS, 2=UKR) -> host CMBS grid slot (0, 1, 3)
    static int32_t BsNationToHostSlot(int32_t bs_nation);

    // Camp/nation legality checks
    bool IsSupportedCMBSNation(int32_t host_nation) const;
    bool IsSupportedQBNationOrMix(int32_t nation) const;

    // Auto force-gen scope guard (FUN_00520750)
    struct ScopedAutoGenGuard {
        ScopedAutoGenGuard(uint32_t uVar4, int32_t bs_nation, int32_t proxy_nation, bool is_bs);
        ~ScopedAutoGenGuard();
        ScopedAutoGenGuard(const ScopedAutoGenGuard&) = delete;
        ScopedAutoGenGuard& operator=(const ScopedAutoGenGuard&) = delete;

    private:
        int32_t m_prev_depth = 0;
        uint32_t m_prev_uvar4 = 0;
        int32_t m_prev_bs_nation = -1;
        int32_t m_prev_proxy_nation = -1;
        bool m_prev_is_bs = false;
    };

    bool IsInAutoGen() const { return m_auto_gen_depth > 0; }
    bool IsAutoGenBlackSeaActive(int32_t* out_bs_nation = nullptr, int32_t* out_proxy_nation = nullptr) const;
    bool IsManualPurchaseBlackSea(int32_t* out_bs_nation = nullptr, int32_t* out_proxy_nation = nullptr) const;
    bool HasAnyManualPurchaseBlackSea() const;
    size_t CollectManualPurchaseBsSlotsForProxyNation(uint32_t proxy_nation, int32_t out_slots[2]) const;

    QBSideConfig GetSideConfig(uint32_t uVar4) const;
    void SetSideConfig(uint32_t uVar4, const QBSideConfig& cfg);

    // Clear purchase TOENode* vectors (Array 0/1/2/3 and +0x3786C) on the standalone
    // 0x37878 context BEFORE RebuildForDb, while preserving the 120 native pool
    // candidate vectors (+0x35714) that RebuildForDb and pool selection read.
    void ClearStandalonePurchaseNodes(uintptr_t host_base, uintptr_t context);

    // Write the nodes the caller built from the current db's work plan/work table
    // into the dst=proxy_nation slot (this function only moves nodes; it does not
    // clone the source tree or read/write the editor's global grid):
    //   Array 1 (+0x3666C): formation roots (owned)
    //   Array 0 (+0x3606C): non-owning pointers to the same roots as Array 1
    //   Array 2 (+0x36C6C): specialist-team leaves (owned)
    //   Array 3 (+0x3726C): single-vehicle leaves (owned)
    // formations/teams/vehicles use indices 1..15 for host category slots.
    // Phase 1 reserves capacity in all Arrays 0/1/2/3 before writing any pointers.
    // If reservation fails, no pointer is transferred into the context (all node
    // ownership remains with the caller to release; no partial ownership transfer).
    bool PublishStandaloneContext(uintptr_t host_base, uintptr_t context, int32_t proxy_nation,
                                  const std::vector<std::vector<void*>>& formations,
                                  const std::vector<std::vector<void*>>& teams,
                                  const std::vector<std::vector<void*>>& vehicles);

    // QB Setup UI (HK-QB-UI-01..06)
    void OnQBSetupRebuildBegin(void* this_screen);
    void AppendBSServicesToMenu(void* popup_menu, int side);
    void OnQBSetupSideBuilt(void* this_screen, void* parent_view, int y_pos, int side);
    void OnServiceSelectionChanged(void* this_screen, int side);
    void* GetExtCombatForceAnchor(int side, int service_sel);
    void OnQBSetupOKPre(void* this_screen);
    void OnQBSetupOKPost(void* this_screen);
    void OnQBLaunchCommitPost(void* this_screen);

    bool HasCMBSCategoryContent(int32_t bs_nation, int32_t category, bool include_vehicles) const;

private:
    QBAdapter();

    void EnterAutoGenScope(uint32_t uVar4, int32_t bs_nation, int32_t proxy_nation, bool is_bs);
    const char* GetCategoryDisplayName(uintptr_t host_base, int32_t bs_slot, int32_t cat) const;
    int32_t ResolveCategoryFromSelection(int side, int bs_idx) const;

    QBSideConfig m_side_cfg[2]{};
    void* m_ext_cf_anchors[2][3]{};
    std::vector<int32_t> m_ext_cf_categories[2][3];
    int32_t m_saved_ext_branch_sel[2][3];

    int32_t m_pending_raw_service[2];
    QBSideConfig m_pending_side_cfg[2]{};

    int32_t m_auto_gen_depth = 0;
    uint32_t m_auto_gen_uvar4 = 0;
    int32_t m_auto_gen_bs_nation = -1;
    int32_t m_auto_gen_proxy_nation = -1;
    bool m_auto_gen_is_bs = false;
};

} // namespace aio

#endif // AIO_QB_ADAPTER_H
