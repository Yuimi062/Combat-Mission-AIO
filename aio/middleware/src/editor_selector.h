#pragma once

#ifndef AIO_EDITOR_SELECTOR_H
#define AIO_EDITOR_SELECTOR_H

#include <stdint.h>
#include <stddef.h>
#include <string>
#include <vector>

// AvailabilityRecord / ListingAvailabilityState live with the shadow tables; the
// catalog entry keeps one listing's own array so the mode-2 G4 step can read it.
#include "shadow_table.h"
namespace aio {

// Defined in pak_loader.h. Forward-declared here so the Single Vehicles admission
// declarations below do not add a pak_loader.h include to every editor_selector.h
// consumer (pak_loader.cpp already includes this header).
struct SingleVehicleCellRoute;
struct SingleVehicleMembershipRecord;
struct SpecialistTeamMembershipRecord;
struct ToeConstructorInputs;

// ============================================================================
// AIO editor purchase-pack context
// ============================================================================
enum class AIOPackContext : uint32_t {
    Native = 0,    // CMSF2 native Middle-East theatre
    BlackSea = 1,  // CMBS Black Sea modern theatre
    // Future extensions such as ColdWar = 2, WWII = 3
};

// ============================================================================
// Extended editor selector action attribute entry (12 bytes / 3 DWORDs)
// Fully layout-compatible with the native DAT_00a86690 structure
// ============================================================================
struct SelectorActionEntry {
    int32_t id;       // Selector index (0..8)
    int32_t side;     // Faction ownership: 0 = Blue, 1 = Red
    int32_t sub_mode; // Sub-mode: 0 = Purchase, 1 = Reinforce, 2 = Deploy, 3 = Import
};

// ============================================================================
// MSVC 32-bit std::vector<TOENode*> binary layout (12 bytes)
// ============================================================================
struct StdVectorTOE {
    uint32_t first = 0; // begin
    uint32_t last = 0;  // end
    uint32_t end = 0;   // cap
};

// ============================================================================
// External access interface
// ============================================================================
class EditorSelector {
public:
    static EditorSelector& Instance() {
        static EditorSelector instance;
        return instance;
    }

    void Init(uintptr_t host_base);
    bool InstallRebase();
    void UninstallRebase();

    // Active pack context management
    AIOPackContext GetActivePack() const { return m_active_pack; }
    void SetActivePack(AIOPackContext pack) { m_active_pack = pack; }
    bool IsQBManualPurchaseActive() const;

    // Selector click event handling
    void OnSelectorClick(int32_t selector_index);

    // String-lookup interception (replaces the display text of buttons 7 and 8;
    // selector_mode = param_2 of FUN_00577bd0)
    bool HandleStringLookup(uint32_t string_index, uint32_t selector_mode, void* out_str_ptr);

    // Get the Black Sea-specific purchase_tree vector pointer
    // (nation: 0..7, branch: 0..15)
    uintptr_t GetCMBSPurchaseTreeVector(uint32_t nation, uint32_t branch);

    // Whether the given slot holds Black Sea units
    bool HasCMBSPurchaseTreeItems(uint32_t nation, uint32_t branch) const;

    // Independent grid for the Single Vehicles page (mode 2): the returned
    // pointer is only for putting nodes into this grid, or for SEL-05 to read
    // for native consumers in mode 2. Out-of-range returns 0.
    uintptr_t GetCMBSVehicleTreeVector(uint32_t nation, uint32_t branch);
    bool HasCMBSVehicleTreeItems(uint32_t nation, uint32_t branch) const;
    // Publish this cell's rebuild result into the grid. Returns the number of
    // nodes stored; a node that appears more than once is stored only once.
    uint32_t PublishCMBSVehiclePage(uint32_t nation, uint32_t branch,
                                    const std::vector<void*>& leaves);
    // Rebuild the whole Single Vehicles grid (independent nodes per cell, no
    // cross-cell sharing, trimmed by the current db-derived state).
    void RebuildCMBSVehicleGrid(void* db);
    // Release and clear the mode-2 grid. Called together with
    // ClearCMBSPurchaseTree (same rebuild), although the grid and its ownership
    // are fully independent.
    void ClearCMBSVehicleTree();
    // Whether this (nation, branch) cell has content on the mode-2 page (the tab
    // gate uses the same bitmap).
    bool CMBSVehiclePageCovers(uint32_t nation, uint32_t branch) const;

    // HK-13 QB AutoGen bridge: uses the **same** Single Vehicles (mode 2)
    // admission as RebuildCMBSVehicleGrid to produce the leaf nodes this cell
    // would publish, without writing s_cmbs_vehicle_tree and without clearing or
    // rebuilding any grid. The result is appended to out_leaves (the caller's
    // existing content is not cleared) and the number appended is returned;
    // 0 = this cell has no publishable leaf (including "this cell has no
    // route/listing").
    // The nodes belong to the caller: if a downstream write fails, free them with
    // the ordinary TOENode tree delete (FreeTOENodeTree). Each call is
    // independent and nothing accumulates statically.
    uint32_t BuildCMBSVehicleLeavesForCell(void* db, uint32_t nation, uint32_t host_category,
                                           std::vector<void*>& out_leaves);

    // Independent grid for the Specialist Teams page (mode 1 / QB Array 2) and
    // the single-cell construction bridge.
    uintptr_t GetCMBSTeamTreeVector(uint32_t nation, uint32_t branch);
    bool HasCMBSTeamTreeItems(uint32_t nation, uint32_t branch) const;
    uint32_t PublishCMBSTeamPage(uint32_t nation, uint32_t branch,
                                  const std::vector<void*>& leaves);
    void RebuildCMBSTeamGrid(void* db, const ToeConstructorInputs& inputs);
    void ClearCMBSTeamTree();
    bool CMBSTeamPageCovers(uint32_t nation, uint32_t branch) const;
    uint32_t BuildCMBSTeamLeavesForCell(void* db, uint32_t nation, uint32_t host_category,
                                         const ToeConstructorInputs& inputs,
                                         const std::vector<uint32_t>& qualified_roots,
                                         std::vector<void*>& out_leaves);
    // HK-TEAM-LOAD-NAME: on load, reverse-look up the host_label_name_index that
    // Specialist Teams declared (0 is legal) by
    // (union_row, host_nation, host_category).
    bool FindSpecialistTeamLabelOnLoad(uint32_t crew_union_row, uint32_t host_nation,
                                       uint32_t host_category,
                                       uint32_t& out_label_index) const;

    // Clear the Black Sea-specific purchase_tree vector
    void ClearCMBSPurchaseTree();
    bool HasAnyCMBSGridItems() const;

    // UnitEditorMode pointer setter and accessor
    void SetUnitEditor(uintptr_t unit_editor) { m_unit_editor = unit_editor; }
    uintptr_t GetUnitEditor() const;
    uintptr_t GetHostBase() const { return m_host_base; }

    // Dynamically adjust nation button captions and visibility
    // (7 = BlackSea Blue, 8 = BlackSea Red, 0..6 = Native)
    void AdjustNationButtons(int32_t selector_index);
    void OnSelectorApplyComplete(uintptr_t editor);


    // ========================================================================
    // Nation button texture replacement (the only entry point for hooks.cpp)
    // ------------------------------------------------------------------------
    // Measured draw chain (0x005448C0 must not be hooked -- it is not the nation
    // button's draw path):
    //   Control secondary-base vtable @ VA 0x00B973C4 (object +0x98),
    //   slot3 = FUN_005447A0
    //   FUN_005447A0 (LEA ECX,[ESI-0x98] => recovers the full object)
    //   -> FUN_00544280 -> FUN_00544180
    //   The animation-free path FUN_00544540 (MOV ECX,ESI forward as-is) also
    //   converges on FUN_00544180.
    // Therefore FUN_00544180's ECX is the **full object base** (the same pointer
    // as the radiogroup vector element); the object type check uses the full
    // object vtable RVA 0x00797370 (0x00B973C4 belongs to the +0x98 secondary
    // base).
    //
    // FUN_00544180 entry disassembly:
    //   0x00544180  MOV EAX, [ESP+4]   ; param_2 = int** (points at this frame's Image)
    //   0x00544188  MOV ESI, [EAX]     ; ESI = *param_2
    // Swapping *param_2 before this frame draws and restoring it afterwards is
    // therefore enough to change the picture for that frame while **touching
    // none** of the button's +0x64/+0x68/+0x6C/+0x70 fields (animation
    // overwrites those, and the control destructor owns them).
    //
    // Usage (entry/exit of the SAME FUN_00544180 call, same thread, must pair):
    //     int32_t saved = *slot;
    //     bool hit = EditorSelector::SubstituteNationDrawImage(button, slot);
    //     ... native FUN_00544180 ...
    //     if (hit) EditorSelector::RestoreNationDrawImage(slot, saved);
    //
    // Returns false and leaves *slot untouched when the button is not in the
    // first two cells of either radio group, its vptr is not GameRadioButton,
    // the active pack is not BlackSea, or that cell has no paired source image.
    static bool SubstituteNationDrawImage(void* button, int32_t* slot);
    static void RestoreNationDrawImage(int32_t* slot, int32_t saved);

    // Release every self-built Image. **Only** callable at a lifecycle point
    // where the render thread holds a GL context; never from a click, Init,
    // switch back to Native, DllMain, or an unload path: Image destruction calls
    // glDeleteTextures. No UI-destroy hook is proven yet, so there is no call
    // site and the icons live for the process lifetime (one-time, not a
    // per-frame leak; the button fields always remain the host's own pointers).
    static bool ReleaseNationIcons();

    // Access the extended action attribute table
    static SelectorActionEntry* GetActionTable() { return s_action_table; }

    // ========================================================================
    // CMBS category tab gate (native tab gate)
    // ------------------------------------------------------------------------
    // The native tab consumer gates on row[0] of the host branch-flag table
    // (0x00C61EB4, eight 0x304-byte blocks, 15 0x24-byte cells per row, cell
    // +0 = row[0] mask, +0x20 = purchase node count): in editor mode a tab is
    // created and joins the dense index only when mask == 2.
    // An imported pack landing on a legal cell with mask == 1 and count 0 gets
    // no tab from the native entry point even when s_cmbs_purchase_tree already
    // holds content. The three entry points below are called __cdecl in-process
    // by the hooks tab patch; the argument is the mask cell's absolute address
    // (not an index) and a return of 1 means this call must be treated as "tab
    // present". They only read the host table and never write back, so the
    // native mask == 2 semantics are preserved verbatim. Implementation basis:
    // the "tab gate" section of aio/analysis/category_table_mapping.md.
    // ========================================================================
    static int CMBSCategoryTabCreated(uint32_t mask_cell_va); // FUN_00584470 tab-creation gate
    static int CMBSCategoryTabPresent(uint32_t mask_cell_va, int native_mask); // encode/apply/count gate
    static int CMBSCategoryTabCreatedQB(uint32_t mask_cell_va); // QB FUN_00584470 tab-creation gate
    static int CMBSCategoryTabPresentQB(uint32_t mask_cell_va, int native_mask); // QB encode/apply/count gate
    static int CMBSCategoryTabActive(uint32_t mask_cell_va, int native_flag);  // tab-flag call site
    // Full action of the tab-flag call site: decide, then write back through
    // vtable[+4] (entry_va = mask cell + 0x20)
    static int CMBSCategoryTabApplied(uint32_t entry_va, int native_flag, void* control);

    // Make the host reapply category tab availability for all eight nations
    // (FUN_00587580). Only walks tab containers that already exist and calls
    // their vtable[+4]; builds no tree and rebuilds no list. Called by
    // OnSelectorClick after a pack really changed so this click reflects the new
    // pack visibility immediately.
    void RefreshCMBSCategoryTabs();

    // mask cell -> (nation, category); false when out of range or not on a cell boundary
    static bool DecodeCMBSMaskCell(uint32_t mask_cell_va, uint32_t& nation, uint32_t& category);

private:
    // Decide, for the current mode (QB Manual Purchase vs Scenario Editor),
    // whether this nation slot is in the Black Sea context
    static bool ResolvePackCellContext(uint32_t nation, bool& is_bs_cell, uint32_t& bs_slot);
    // Tabs created by imported content per nation in this editor instance
    // (bit = category 1..15)
    static uint32_t s_cmbs_declared_category_mask[8];
    // Host original-text baseline for tab captions: one per (nation, category
    // 1..15), process-wide.
    // Invariants: `captioned` is an address compared without dereferencing;
    // `written` is the last byte sequence this class wrote; `saved` means this
    // class still owns that cell. Text is only written back when the object is
    // the same and its current bytes still equal `written` -- a new object or a
    // host self-edit discards the baseline, so the host's own new caption is
    // never overwritten.
    struct CategoryTabNativeText {
        std::string text;
        std::string written;
        const void* captioned = nullptr;
        bool saved = false;
    };
    static CategoryTabNativeText s_category_tab_native_text[8][15];
    // Tab caption write/restore. Identity comes only from the decoded
    // (nation, category); the control's vtable only confirms the object type and
    // never participates in cell identity.
    void ApplyCategoryTabCaption(uint32_t nation, uint32_t category, void* caption_str) const;
    // Bitmap of cells this pack catalog actually declares a landing on
    // (bit = category). It only describes the source authorization and is
    // independent of whether a control exists or what the host mask is;
    // FinalizeAIOPurchaseCatalog rebuilds it after resolving landings.
    uint32_t m_catalog_covered_cells[8] = {};
    bool m_pending_purchase_refresh = false;

    EditorSelector();
    ~EditorSelector();

    // Make the host's own "did nation/category change" check return true
    // (see the basis comment inside the .cpp)
    void InvalidateNationCategoryCache();

public:
    // ========================================================================
    // Purchase catalog (data/purchase_entries.json -> editor cells)
    // ------------------------------------------------------------------------
    // One entry is one native (side, category) listing, not a formation
    // identity: the same source_unit_id may appear in several entries, and all
    // of them are parallel listings of one unit under different purchase tabs.
    // The loader registers them one by one when a pack loads (39's
    // LoadPurchaseEntries call) and, before creating tabs, the editor resolves
    // each landing to a real host cell:
    //   host_row   -> (editor nation for that side, host_category_row)
    //   aio_category -> (nation, row) -- the row is picked from the **live**
    //                   host mask table (0x00C61EB4) as the first row with
    //                   mask == 0 that no other entry of this nation occupies;
    //                   when no such row exists the entry fails and never falls
    //                   back to row 1.
    // ========================================================================
    struct AIOPurchaseEntryCell {
        uint32_t source_unit_id = 0;
        const char* source_title = nullptr;
        uint32_t nation = 0;    // Editor grid first index (host nation slot)
        uint32_t category = 0;  // 1..15
        bool consumable = false;
    };

    void ResetAIOPurchaseCatalog();
    // Register the purchase identity the loader validated and retained, row for
    // row: every category and listing carries the installed pack that declared
    // it (pack_scope) plus its own source token. The join to a runtime formation
    // row is (pack_scope, source_token); the resource title is display only,
    // because two packs converted from one title share it. No consumer re-reads
    // the pack document and no listing is attributed to a pack by id order. A
    // listing without a stable token cannot be bound to a runtime formation; the
    // loader refuses such a document, so the registry only ever sees tokens it
    // was given.
    // Return whether any record was registered.
    bool SyncAIOPurchaseCatalogFromLoader();
    bool RegisterAIOCategory(uint32_t aio_category_id, const char* pack_scope,
                             const char* pack_title,
                             uint32_t source_side,
                             uint32_t source_category_row, const char* title,
                             uint32_t host_name_index = 0);
    // host_kind: 0 = host_row, 1 = aio_category, 2 = host_blocked
    // source_token: the stable unit identity from the same production run
    // (0 = unknown; the listing is registered but never relocated).
    // pack_scope: the installed pack that declared the listing (join identity);
    // source_title: the shared resource title (display only).
    bool RegisterAIOEntry(uint32_t source_unit_id, const char* pack_scope,
                          const char* source_title,
                          uint32_t source_side, uint32_t source_category_row,
                          int host_kind, uint32_t host_category_row,
                          uint32_t aio_category_id, bool consumable,
                          uint32_t source_token, const char* source_category_name,
                          bool membership_inherited,
                          ListingAvailabilityState availability_state,
                          const std::vector<AvailabilityRecord>& availability_records);
    // Resolve every entry to (nation, category) against the live host mask table;
    // idempotent, recomputed automatically after a new registration.
    bool FinalizeAIOPurchaseCatalog();
    // Resolve an AIO category landing exactly by
    // (pack_scope, aio_category_id, source_side).
    // Without the pack dimension, or on a side mismatch, this returns false --
    // the caller must withhold and never fall back.
    bool ResolveAIOCategoryCellForPack(const char* pack_scope, uint32_t aio_category_id,
                                       uint32_t source_side, uint32_t& nation,
                                       uint32_t& category) const;
    const char* GetAIOCategoryTitle(uint32_t nation, uint32_t category) const;
    // Tab text **this pack declares** for the (nation, category) cell; it has a
    // value only for AIO-created tabs:
    //   * host_row cell: returns nullptr. The host factory computes the native
    //     tab's caption from the same caption table and already localized it, so
    //     the pack does not override it (and the pack has no host ordinal for it).
    //   * AIO-created cell: when the category declares a nonzero
    //     host_name_index, take the current-language text through the host Name
    //     getter (mode 0); when the index is 0 or the getter is unavailable or
    //     returns empty, fall back to the recorded ASCII `title` and WARN once --
    //     that fallback **does not count as successful localization**.
    // Returned pointer: localized text borrows the host Name section's
    // std::string (valid until that section is rebuilt); the title fallback
    // belongs to this class's record std::string. Neither is a temporary.
    const char* GetCMBSCategoryTabSourceTitle(uint32_t nation, uint32_t category) const;
    // Host Name getter (FUN_006DE630, mode 0). Returns a character pointer into a
    // std::string inside the host Name section; returns nullptr when the managing
    // object is not ready, the ordinal is out of range, or the text is empty (the
    // caller must fall back and report, and must not treat it as localized).
    const char* LocalizedHostNameByOrdinal(uint32_t host_name_index) const;
    // Whether this pack catalog declares a landing on (nation, category). The
    // Native context never calls it.
    bool CategoryTabWantedForPack(uint32_t nation, uint32_t category) const;
    bool HasCMBSFormationCategory(uint32_t nation, uint32_t category) const;
    uint32_t GetAIOEntryCells(uint32_t source_unit_id, const char* pack_scope,
                              AIOPurchaseEntryCell* out, uint32_t cap) const;
    // Called by HK-13 after the grid is built: redistribute root nodes to every
    // cell they really declare, following the catalog (several cells share one
    // pointer). Idempotent; ClearCMBSPurchaseTree undoes it. The editor tab gate
    // also calls it on first consumption of the grid, so the real UI path does
    // not depend on the caller's order; HK-13's trailing call is the explicit
    // entry point for that same path.
    void ReconcileAIOEntryCells();
    uint32_t GetAIOCatalogEntryCount() const;
    uint32_t GetAIOCatalogCategoryCount() const;
    uint32_t GetAIOCatalogResolvedCellCount() const;
    void LogAIOPurchaseCatalog() const;
    // source side (0=US, 1=Russia, 2=Ukraine) -> editor grid nation slot.
    // Same as the existing HK-13 injection convention (0->0, 1->1, 2->3); see
    // hooks.cpp.
    static uint32_t AIOEditorNationForSourceSide(uint32_t source_side);

private:
    uintptr_t m_host_base;
    AIOPackContext m_active_pack;
    bool m_rebase_installed;
    uintptr_t m_unit_editor;

    // Caption ownership is tracked for each native nation button.
    // Invariants match the category tabs: the host original text is saved only
    // for cells this class really wrote (the empty string is a legal original);
    // `captioned` is an address compared without dereferencing; write-back is
    // allowed only when it is the same string object and its current bytes still
    // equal this class's last write. A new object (control replacement) or a
    // host/external edit discards the baseline, and a stale caption is never
    // written over a cell someone else wrote.
    struct NationButtonText {
        std::string text;
        std::string written;
        const void* captioned = nullptr;
        bool saved = false;
    };
    // The Blue side has six host nation buttons
    // (usa/usmc/british/canadian/german/dutch) and the Red side two; the index
    // must cover Blue's 0..5, so the second dimension is 6.
    static constexpr size_t kNationTextSlots = 6;
    NationButtonText m_nation_button_text[2][kNationTextSlots];


    // Nation button texture replacement state.
    //
    // Draw chain (all measured on this image):
    //   FUN_005448C0 (GameRadioButton's draw virtual) -> FUN_00544540
    //   -> FUN_00544070 picks the Image* slot to draw for this state (it does
    //      **not reuse** the 0x64 one):
    //        +0x64 default / +0x68 pressed / +0x6C hovered / +0x70 selected
    //   -> FUN_00544180 just hands that Image* to glDrawPixels/FUN_00608480.
    // FUN_00543FC0 (button destructor helper) destroys +0x68/+0x6C/+0x70 as
    // `Image*` through vtable[0](1).
    // +0x64 has another writer: FUN_00544280 rewrites `+0x64` to the animation
    // frame pointer (an element of the `+0x80` array) when `+0x8C != -1` (an
    // animation sequence exists) and the frame advances. That function runs
    // inside draw, so **animated buttons** overwrite the +0x64 we swapped in
    // during this one draw; for them only the +0x68 substitution takes effect.
    // Buttons with no animation set (`+0x8C == -1`) do get the +0x64
    // substitution. That is host semantics rather than a defect: an animation
    // frame is meant to take priority over a static texture, and we do not fight
    // it.
    //
    // So the only way to change the picture without changing ownership is to
    // swap the selected slot to a self-built Image for **the duration of one draw
    // call** and immediately write the host value back afterwards. The self-built
    // Image is owned and destroyed by this class, and the host pointer is only
    // saved and restored, never handed over -- the draw chain only reads that
    // field and destruction happens on unload/pack switch, by which time the
    // field is already the host's own value, so there is no double free.
    //
    // Lifecycle: Image construction/destruction happens only while the render
    // thread holds a GL context, the same convention as the Image cache in
    // ammo_counter_private.cpp; the unload path only frees heap memory and never
    // calls engine destructors.
    struct NationButtonIcon {
        void* normal = nullptr;         // source "<name>.bmp"      -> writes +0x64 / +0x68 / +0x6C / +0x70 by default
        void* pressed = nullptr;        // source "<name> down.bmp" -> writes +0x68
        const char* name = nullptr;     // static literal, never freed
    };
    // Replacement images per [side(0=blue,1=red)][first two cells]; a nullptr name
    // means that cell keeps the host texture.
    NationButtonIcon m_nation_button_icon[2][kNationTextSlots];
    // Three-slot icon cache dedicated to QB manual purchase (0=US, 1=RUS,
    // 2=UKR), so USA(BS) and UKR(BS) never share (0,0) and overwrite each other
    NationButtonIcon m_qb_nation_icon[3];

    // Self-built Image construction result: 0 = not attempted, 1 = ready,
    // 2 = construction failed (permanent fallback).
    uint8_t m_nation_icon_state[2][kNationTextSlots] = {};
    uint8_t m_qb_nation_icon_state[3] = {};

    // Buttons whose vptr could not prove GameRadioButton (texture unchanged,
    // left native).
    uint32_t m_nation_icon_unproven = 0;
    // Self-built Image construction failures (this cell permanently uses the
    // host texture; nothing is faked).
    uint32_t m_nation_icon_unavailable = 0;

    // Self-built image to state-slot mapping (read straight off the FUN_00544070
    // branches, checked byte by byte against the brz TOC):
    //   +0x68 pressed       <- source "<name> down"   (exact TOC name: space + "down", no dot)
    //   +0x64/+0x6C/+0x70  <- source "<name>"        (default/hovered/selected)
    // Each host nation asset has only these two images, so using the source
    // normal for hover/selected is the mapping the source data supports.
    // The substitution point is not these fields but *param_2 of this frame's
    // FUN_00544180 (see the public API comment).

    // Locate (side, index) by button address; only the first two cells of the
    // two radio groups are recognized, and the vptr is verified.
    bool LocateNationButton(const void* button, uint32_t& side, uint32_t& index) const;

    // Build one cell's self-built Image (idempotent: one attempt per cell). A
    // failure means a permanent fallback to the host texture.
    void PrepareNationIcon(uint32_t side, uint32_t index, const char* resource_name);
    void PrepareQBNationIcon(uint32_t bs_nation, const char* resource_name);

    // Original operand backup
    struct RebaseBackup {
        uint8_t* address;
        uint32_t original_operand;
    };
    RebaseBackup m_rebase_backups[10];

    // Extended action table storage: 18 items (index 0 is a -1 guard, indices
    // 1..7 are native 0..6, 8..9 are Black Sea 7..8, the rest is filler)
    static SelectorActionEntry s_action_storage[18];
    // Convenience pointer to index 0 (lets a caller reach the guard safely
    // through s_action_table[-1])
    static SelectorActionEntry* s_action_table;

    // Black Sea-specific purchase tree vector grid
    // (8 nations x 16 branches: nation 0..7, branch 0..15)
    static StdVectorTOE s_cmbs_purchase_tree[8][16];
    // Vector grid for the Specialist Teams page (mode 1).
    static StdVectorTOE s_cmbs_team_tree[8][16];
    // Vector grid for the Single Vehicles page (the editor's purchase-kind
    // control in mode 2). Same shape as s_cmbs_purchase_tree but **different
    // semantics**: each cell holds the type-4 leaf nodes of the vehicle rows
    // authorized by that cell's (side, category) static membership table, not
    // formation roots. The two grids never fall back to each other: mode 2 reads
    // only this grid and every other mode reads only s_cmbs_purchase_tree.
    static StdVectorTOE s_cmbs_vehicle_tree[8][16];

    // ========================================================================
    // Purchase catalog storage (data/purchase_entries.json):
    // one listing = one entry
    // ========================================================================
    struct AioCategoryRecord {
        uint32_t aio_category_id = 0;
        uint32_t source_side = 0;
        uint32_t source_category_row = 0;
        // Ordinal of this category's tab text in the host Name section
        // (0 = not declared by this pack). Used only for AIO-created tabs: the
        // host factory picks a native tab's caption from the caption table
        // itself, so it needs no override and must not get one.
        uint32_t host_name_index = 0;
        // Installed pack identity that declared this category
        // (manifest.pack_scope = the resolved pack directory).
        // pack_title is only a resource title: several packs may share one title,
        // so it can never serve as pack identity.
        std::string pack_scope;
        std::string pack_title;
        std::string title;
        uint32_t nation = 0;    // Resolved editor grid nation slot
        uint32_t cell = 0;      // Resolved row number 1..15, 0 = unresolved
        bool resolved = false;
    };
    struct AioEntryRecord {
        uint32_t source_unit_id = 0;
        // Source persistent identity (ShadowFormation::source_token), taken from
        // this pack's own document record.
        // 0 = unknown; the entry then keeps only its identity and joins no
        // (pack_scope, token) connection.
        uint32_t source_token = 0;
        // Installed pack identity that declared this listing
        // (manifest.pack_scope). The join key is (pack_scope, source_token);
        // pack_title is display/diagnostic only.
        std::string pack_scope;
        std::string pack_title;
        // The source category name carried by this entry
        // (purchase_entries.json entry.source_category_name).
        // It is only for reporting **source** category text to tab consumers; it
        // is not a host category name and takes no part in landing resolution.
        std::string source_category_name;
        uint32_t source_side = 0;
        uint32_t source_category_row = 0;
        int host_kind = 2;          // 0 host_row, 1 aio_category, 2 blocked
        uint32_t host_category_row = 0;
        uint32_t aio_category_id = 0;
        bool consumable = false;
        uint32_t nation = 0;
        uint32_t cell = 0;          // 0 = unresolved/not listable
        // Whether this listing is the source purchase entry itself or an entry
        // inherited from an ancestor context. The source selector keys on the
        // evaluated formation's own row+0x00, so an inherited listing never
        // matches and takes the miss branch (7, unrestricted); its ancestor's
        // records must never stand in for it.
        bool membership_inherited = false;
        // This listing's own availability array, kept in source order. Absent
        // (null in the document) means the producer saw disagreeing blocks and
        // no decidable array exists.
        ListingAvailabilityState availability_state = ListingAvailabilityState::Absent;
        std::vector<AvailabilityRecord> availability_records;
    };

    std::vector<AioCategoryRecord> m_aio_categories;
    std::vector<AioEntryRecord> m_aio_entries;
    bool m_aio_catalog_resolved = false;
    bool m_aio_cells_reconciled = false;

    // Single Vehicles (mode 2) admission, single-sourced between the grid rebuild and
    // the QB AutoGen cell bridge.
    struct ResolvedSingleVehicleRecord {
        const SingleVehicleMembershipRecord* record = nullptr;
        uint32_t vehicle_union_row = 0;
        uint32_t crew_union_row = 0;
    };
    struct SingleVehicleAdmissionStats {
        uint32_t row_unreadable = 0;
        uint32_t g2_refused = 0;
        uint32_t g3_refused = 0;
        uint32_t g4_refused = 0;
        uint32_t listing_ambiguous = 0;
        uint32_t listing_undated_skipped = 0;
        uint32_t listing_tier_zero = 0;
        uint32_t listing_inherited_default = 0;
        uint32_t tier_refused = 0;
    };
    // Resolves every membership record's (vehicle, crew) merged union rows in record
    // order, skipping unresolvable ones. log_unresolved reproduces the grid rebuild's
    // diagnostics; the cell bridge passes false so a per-cell call stays quiet.
    std::vector<ResolvedSingleVehicleRecord>
        ResolveSingleVehicleMembershipRecords(bool log_unresolved);
    struct SpecialistTeamAdmissionStats {
        uint32_t no_route = 0;
        uint32_t not_reachable = 0;
        uint32_t native_avail_zero = 0;
        uint32_t ctor_failed = 0;
        uint32_t published_leaves = 0;
    };
    struct ResolvedSpecialistTeamRecord {
        const SpecialistTeamMembershipRecord* record = nullptr;
        uint32_t team_union_row = 0;
    };
    std::vector<ResolvedSpecialistTeamRecord>
        ResolveSpecialistTeamMembershipRecords(bool log_unresolved) const;
    uint32_t AppendCMBSTeamLeavesForRoute(
        void* db,
        const SingleVehicleCellRoute& route,
        const std::vector<ResolvedSpecialistTeamRecord>& resolved,
        const ToeConstructorInputs& inputs,
        const std::vector<uint32_t>& qualified_roots,
        bool publish_to_cell,
        SpecialistTeamAdmissionStats& stats,
        uint32_t& out_host_cell,
        std::vector<void*>& out_leaves);
    // Resolves one claimed route's editor cell from the live catalog. log=true reproduces
    // the grid rebuild's refusal diagnostics; the cell bridge resolves with log=false so
    // it can filter to its target cell before building any candidate or leaf.
    bool ResolveSingleVehicleRouteHostCell(const SingleVehicleCellRoute& route, bool log,
                                           uint32_t& out_host_cell) const;
    // Runs one claimed route's cell admission and appends the accepted leaves to
    // out_leaves, returning the count appended. publish_to_cell=true performs the
    // grid rebuild's per-leaf PublishCMBSVehiclePage: a failed append frees the leaf
    // and does not claim its row. publish_to_cell=false hands the leaves to the
    // caller and never touches s_cmbs_vehicle_tree.
    uint32_t AppendCMBSVehicleLeavesForRoute(
        void* db,
        const SingleVehicleCellRoute& route,
        const std::vector<ResolvedSingleVehicleRecord>& resolved,
        bool publish_to_cell,
        SingleVehicleAdmissionStats& stats,
        uint32_t& out_host_cell,
        std::vector<void*>& out_leaves);

    // Category identity is (pack_scope, aio_category_id, source_side). The side must
    // take part in the lookup: if the same id appears in one pack on different
    // sides, taking the first item by (scope, id) alone would hit the other side's
    // record and leave this side's entry without a landing. The loader
    // additionally refuses a repeated id declaration inside one pack.
    const AioCategoryRecord* FindAioCategory(const char* pack_scope, uint32_t aio_category_id,
                                             uint32_t source_side) const;
    AioEntryRecord* FindAioEntry(const char* pack_scope, uint32_t source_unit_id,
                                 uint32_t source_side, uint32_t source_category_row);
};

} // namespace aio

// ============================================================================
// hooks tab patch entry points (called inside the same DLL; __cdecl, the stub
// balances the stack)
// mask_cell_va: absolute address of 0x00C61EB4 + nation*0x304 + category*0x24
// ============================================================================
extern "C" {
int aio_editor_tab_created(uint32_t mask_cell_va);
int aio_editor_tab_present(uint32_t mask_cell_va, int native_mask);
int aio_qb_tab_created(uint32_t mask_cell_va);
int aio_qb_tab_present(uint32_t mask_cell_va, int native_mask);
int aio_editor_tab_active(uint32_t mask_cell_va, int native_flag);
int aio_editor_tab_apply(uint32_t entry_va, int native_flag, void* control);
}

#endif // AIO_EDITOR_SELECTOR_H
