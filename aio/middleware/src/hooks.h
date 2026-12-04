#pragma once

#ifndef AIO_HOOKS_H
#define AIO_HOOKS_H

#include <stdint.h>
#include <stddef.h>
#include <vector>
#include <string>

// AvailabilityRecord / ListingAvailabilityState: the 0xC availability record and
// its document tri-state, both defined with the shadow tables.
#include "shadow_table.h"
#include "source_asset_registry.h"

namespace aio {


enum class HookStatus {
    Uninstalled,
    Active,
    FailedSignatureMismatch,
    FailedMemoryProtect,
    FailedTrampolineAlloc,
    Disabled
};

// ---------------------------------------------------------------------------
// Identity refusal record (LTT-08, invariant I-2 "no silent substitution").
// Every hook that would otherwise substitute a native row, host template, or
// another entity's identifier when its registry lookup misses records one of
// these instead. phase is "purchase" | "deploy" | "save" | "reload" |
// "install" | "construct". "install" is content validation that aborts the
// load before publication; "construct" is a run-time weapon construction that
// was failed with 0xE0A10001 and is deliberately distinct from hook
// installation, so a construction refusal never reads as an install failure.
// attempted_identity is the
// registry key that was not resolved (formation virtual slot, vehicle virtual
// slot, primary row ordinal, or a token read back from a save). The record is
// inspectable through Hooks::GetIdentityRefusals() and never drops an entry, so
// a loader or diagnostics surface can enumerate every refusal.
// ---------------------------------------------------------------------------
struct IdentityRefusal {
    const char* phase;
    const char* hook_id;
    uint32_t attempted_identity;
    const char* reason;
    uint32_t count;
};

struct HookDescriptor {
    const char* hook_id;          // "HK-01", "HK-02", etc.
    const char* symbol_name;      // "FUN_005c93f0", etc.
    uintptr_t target_rva;         // module-relative virtual address (RVA)
    uintptr_t target_va;          // absolute virtual address computed at runtime (Base + RVA)
    size_t stolen_len;            // minimum safe instruction length overwritten (>= 5 bytes)
    // Stolen instruction bytes for documentation/audit. InstallHook no longer
    // compares byte by byte: the host is a released CMSF2 v2.13 image, so the
    // trampoline's real bytes are always read live from target_va and backed up.
    std::vector<uint8_t> expected_bytes;
    std::vector<uint8_t> original_bytes; // backed-up original machine code
    void* detour_func;            // hook stub entry
    void* trampoline_func;        // trampoline memory pointer that restores the original instructions
    HookStatus status;
    uint64_t hit_count;
    const char* description;
    const char* calibration_note; // dynamic-debug calibration note
};

class Hooks {
public:
    static Hooks& Instance() {
        static Hooks instance;
        return instance;
    }

    void Init(uintptr_t host_base);
    bool InstallAll();
    bool UninstallAll();

    bool PreflightUninstallAfterFailure();
    bool UninstallNonSoldierHooksPaused();
    bool FinishUninstallAfterResume();
    bool EnsureMapPreloadGateInstalled(uintptr_t host_base);
    void SyncEarlyMapPreloadGateAfterInit();
    bool AreIndepBuildingHooksReady() const;
    bool IsWallDamageHookReady() const;

    // Host image base (recorded at Init). Used by helper functions that
    // distinguish consumer contracts by call site, e.g. HK-PRD-05 needs to know
    // whether the caller is the consumer (0x0069E4D0) that uses the resolved
    // result directly as a physical row.
    uintptr_t HostBase() const { return m_host_base; }

    // Record a hit call for the named hook stub
    static void RecordHit(const char* hook_id);
    // Continuation segments of RecordHit's counter table. Putting all 124
    // id->counter branches in a single function body would exceed MSVC's block
    // nesting limit (C1061), so they are split into three segments in the
    // original order; the previous segment's last else calls the next segment,
    // reached only when no earlier branch matched, so the semantics match a
    // single-function chain.
    static void RecordHitChunk2(const char* hook_id);
    static void RecordHitChunk3(const char* hook_id);
    static void RecordHitChunk4(const char* hook_id);

    // ------------------------------------------------------------------
    // Private primary weapon reference resolution (HK-PRD-00..03)
    //
    // primary_native_row_bindings.json#/selector_domain/private_reference_tags
    // specifies: a private row is referenced only by the exact tag
    // 0x8000+(physical_ordinal-118), and the match must be an exact table
    // lookup; when a class-1 factory hits the tag it skips the native
    // alias/variant layer and uses the mapped physical row, while every other
    // input takes the native path with not one byte changed.
    //
    // The table content comes only from the primary rows this process actually
    // prepared (ShadowTable); with no private rows the table is empty and the
    // PRD family is not installed — it never assumes a tag range out of thin
    // air, and never installs a detour without private data. Must be called
    // after PreparePrimaryRows and before InstallAll.
    //
    // Failure states (no silent degradation):
    //   * tag-shaped but no matching private row: record an identity refusal
    //     and fail that factory/resolver call with the 0xE0A10001 diagnostic
    //     exception (neither ABI has an error return, and falling back to the
    //     native all-zero row 0 or row 118 would silently hand back a
    //     different weapon);
    //   * pending-record capacity exhausted: likewise fail that factory call
    //     with 0xE0A10001.
    //
    // The load/install boundary is handled by ValidatePrivatePrimaryContent(),
    // which must be called after PreparePrivatePrimaryReferences() and before
    // the alias table and the D38/D40 union are installed: it scans the private
    // row bytes ShadowTable is about to publish (the installer copies them byte
    // by byte), and on failure the host image still carries none of this
    // batch's private tables. Zero prepared rows do not exempt this check.
    //
    // The exact table/resolution/object write are also exposed to the offline
    // acceptance entry through primary_private_route.h, independent of whether
    // the hook is installed.
    // ------------------------------------------------------------------
    // Top-level purchase root decision (HK-13 and the offline purchase narrow
    // core share the same implementation): a listing is a publishable root only
    // if this pack's purchase document has at least one
    // consumable && !membership_inherited listing; when the pack the formation
    // belongs to declares no purchase document, fall back to the legacy rule
    // "not referenced as type 2 by another formation". Nesting is unaffected: a
    // formation referenced by a parent formation is still built as a child.
    static bool IsPublishablePurchaseRoot(const ShadowFormation& formation);

    static bool PreparePrivatePrimaryReferences();
    // Scan the D38(+0x00)/D40(+0x34) private rows ShadowTable will publish;
    // any tag-shaped value that was not prepared returns false (the middleware
    // uses this to abort the load before installation).
    static bool ValidatePrivatePrimaryContent();
    static size_t GetPrivatePrimaryReferenceCount();
    // 0 = not a tag (the caller must keep the native value); otherwise returns the physical ordinal.
    static uint32_t ResolvePrivatePrimaryReference(uint32_t reference);

    // Records that a hook could not resolve the identity it needs. Logged once
    // per distinct (phase, hook, attempted identity) and accumulated after
    // that; the full list is enumerable through GetIdentityRefusals().
    static void ReportIdentityRefusal(const char* phase, const char* hook_id,
                                      uint32_t attempted_identity, const char* reason);

    // Returns true when the five-layer Pool Union cold-start switch installed cleanly.
    static bool PoolUnionActive();

    // Read-only observables for the tag3 pool consumption bridge. Every counter
    // is cumulative since Hooks::Init and only describes decisions this module
    // made; no pool/candidate row is modified by reading them.
    //   type2_bridge_hits      HK-POOL-04 returned an AIO type-2 node for a
    //                          shadow-domain candidate target.
    //   type2_bridge_misses    shadow-domain target with no registered
    //                          formation or no matching AIO tree node (the
    //                          lookup refuses; no native substitution).
    //   type2_native_passthrough  native-domain target or no active AIO
    //                          selection frame; the native lookup replayed.
    //   nested_pool_installs   HK-POOL-03A installed a nested pool's own
    //                          candidates after a type-3 candidate selected it.
    //   nested_pool_native     a nested type-3 token that is not a shadow pool
    //                          (host-equivalent/native group) stayed native.
    //   type9_leaf_built       type-9 formation leaves built with a real
    //                          selector union row.
    //   type9_leaf_refused     type-9 leaves refused because the selector row
    //                          is not an installed union row.
    //   availability_shadow_rows  type-2 availability row reads redirected from
    //                          the native 0x180 table to the registered shadow
    //                          formation's raw record.
    //   availability_native_rows  native-domain availability row reads replayed.
    //   availability_refusals  shadow-domain rows with no registered record.
    //   availability_last_row / availability_last_record  most recent redirect.
    struct PoolConsumptionCounters {
        uint64_t type2_bridge_hits;
        uint64_t type2_bridge_misses;
        uint64_t type2_native_passthrough;
        uint64_t nested_pool_installs;
        uint64_t nested_pool_native;
        uint64_t type9_leaf_built;
        uint64_t type9_leaf_refused;
        //   route_leaf_built   a type_tag 7 minefield / 11 fortification leaf was
        //                      built on its validated native identity row.
        //   air_leaf_built     a type_tag 10 aircraft leaf was built on its
        //                      resolved aircraft union row (or a native row).
        //   route_leaf_refused a 7/10/11 slot named no valid row; no node was
        //                      created (never a slot-0 substitution).
        uint64_t route_leaf_built;
        uint64_t air_leaf_built;
        uint64_t route_leaf_refused;
        uint64_t availability_shadow_rows;
        uint64_t availability_native_rows;
        uint64_t availability_refusals;
        uint32_t availability_last_row;
        uintptr_t availability_last_record;
        uint64_t availability_pool_shadow_rows;
        uint64_t availability_pool_native_rows;
        //   availability_unknown_refusals  HK-POOL-07 refused a shadow-domain
        //                          availability row this run never registered
        //                          (type 2 formation / type 3 pool). The call is
        //                          answered with availability 0, which the native
        //                          purchase materializer reads as "not offered"
        //                          (FUN_00581FF0 appends a candidate only when
        //                          FUN_005CA2C0 returns non-zero); no record is
        //                          fabricated, no native row is borrowed.
        uint64_t availability_unknown_refusals;
        // Source-slot / host-carrier reuse (the 1..119 collision band).
        //   type3_node_identity_serves      a consumer received a number in the
        //                          shipped 1..119 band that a live AIO leaf's own
        //                          registration proved to be that leaf's pack pool
        //                          (source slot, private runtime slot or its host
        //                          purchase-group carrier). The pack record is
        //                          served instead of the same-numbered host row.
        //   type3_node_identity_refusals    the same kind of reference, but the
        //                          number matches no identity of the registered
        //                          leaf (or a registered pack pool has no usable
        //                          carrier). Answered with an owned empty
        //                          candidate row and a refusal record: a host pool
        //                          row that merely shares the number is never read.
        uint64_t type3_node_identity_serves;
        uint64_t type3_node_identity_refusals;
        //   type3_ambiguous_native_replays  a native-band type-3 number that a
        //                          pack also declares as one of its pool source
        //                          slots reached a consumer with no live node
        //                          identity. It is replayed natively because the
        //                          number's provenance (our own work row /
        //                          candidate vector, or a native tree) proves the
        //                          native band; the counter and its one-shot log
        //                          keep that proof auditable instead of silent.
        uint64_t type3_ambiguous_native_replays;
        //   private_primary_selector_rows      HK-PRD-05 resolved an exact
        //                          private tag to the prepared physical row.
        //   private_primary_selector_refusals  a tag-shaped selector with no
        //                          prepared row (PRD-05/06) or a D38 selector
        //                          gate refusal (PRD-07).
        //   private_primary_availability_rows  HK-PRD-06 answered availability
        //                          from the private primary row's own dated
        //                          record through the native direct-row block.
        //   private_primary_d38_gate_accepts   HK-PRD-07 let a registered
        //                          private tag pass the D38 +0x00 range gate.
        uint64_t private_primary_selector_rows;
        uint64_t private_primary_selector_refusals;
        uint64_t private_primary_availability_rows;
        uint64_t private_primary_d38_gate_accepts;
    };
    static PoolConsumptionCounters GetPoolConsumptionCounters();
    // Records how HK-WPN-15A/15B resolved a converted soldier's host template
    // row: the resolution name is the identity provenance (native_soldier,
    // converted_slot_no_declaration, declared_host_override, ...). Logged once
    // per distinct (hook, template row, resolution).
    static void NotePersonnelEquipmentResolution(const char* hook_id, uint32_t template_index,
                                                 const char* resolution);
    // Records one conditional smallarm selection (source class 0x1C) and one
    // closed-row-gate refusal. Logged once per distinct (D40 row, branch row)
    // so a 200-construction run does not flood the log; the registry's counters
    // remain the totals.
    static void NoteConditionalSmallarmSelection(uint32_t d40_row, uint32_t branch_row,
                                                 uint32_t uniform_bits);
    static void NoteConditionalSmallarmRowGateClosed(uint32_t d40_row, uint32_t branch_row);
    // Installs the host shared uniform generator (FUN_0074C2A0) as the registry's
    // conditional-selector draw source. Called from Init after signature check;
    // returns false (and leaves the registry without a source) when the host
    // module does not carry the verified generator.
    static bool InstallHooksUniformSource(uintptr_t host_base);

    // ---- SoldierView overflow cache protection family (HK-SV-01..07) ----
    // The native SniperView/SoldierView caches 31 A slots from +0x60 and 11 B
    // slots from +0x158 (object 0x1B4). AIO's smallarm/mortar union widens the
    // indexable domain to 57/12 rows; once a row's index falls outside the
    // native window, six access points read/write out of bounds at idx*8. This
    // family rewrites those six access points to "take the original path inside
    // the native window, the per-owner overflow slot outside it", and frees the
    // overflow slots in the destructor using the same native shape.
    //
    // All seven hooks must install together and before any expanded table is
    // published: with any access point missing the native code still goes out
    // of bounds on an extended idx, and with the dtor missing the overflow slots
    // have no release path. This family is therefore installed by a separate
    // entry, stays resident for the process lifetime, and does not enter
    // m_hooks' display-copy ownership.
    static bool InstallSoldierViewOverflowHooks(uintptr_t host_base,
                                                uint32_t smallarm_union_rows,
                                                uint32_t mortar_union_rows);
    static std::vector<IdentityRefusal> GetIdentityRefusals();
    static size_t GetIdentityRefusalCount();

    // Get the current status list of all hooks
    const std::vector<HookDescriptor>& GetHookList() const {
        return m_hooks;
    }

    // Public reference to a single hook entry (for Detour callbacks to the original Trampoline)
    static HookDescriptor s_hk01;
    static HookDescriptor s_hk02;
    static HookDescriptor s_hk03;
    // 0x00580670 + stolen_len (0x00580675): HK-03's native continuation when there is no trampoline.
    static uintptr_t s_hk03_native_continue_va;
    static HookDescriptor s_hk04;
    static HookDescriptor s_hk05;
    static HookDescriptor s_hk05b;
    static HookDescriptor s_hk06;
    static HookDescriptor s_hk07a;
    // Save-load type-2 node identity publication: 0x00728580 writes the child
    // formation slot directly into node+0x0C, and the native code does not
    // decode the token.
    static HookDescriptor s_hk_ed1b;
    // Right-panel row nation name: a registered AIO type-2 row is swapped to a
    // host-usable name id by source side.
    static HookDescriptor s_hk_ed5;
    // Nation button icons: GameRadioButton draw entry/exit swap slots in pairs (Begin/EndNationButtonDraw)
    static HookDescriptor s_hk_ed6;
    static HookDescriptor s_hk11;
    static HookDescriptor s_hk12a;
    static HookDescriptor s_hk12b;
    static HookDescriptor s_hk12c;
    static HookDescriptor s_hk12d;
    static HookDescriptor s_hk12e;
    static HookDescriptor s_hk12f;
    static HookDescriptor s_hk12g;
    static HookDescriptor s_hk12h;
    static HookDescriptor s_hk13;
    static HookDescriptor s_hk14;
    static HookDescriptor s_hk14b;
    static HookDescriptor s_hk15;
    static HookDescriptor s_hk16;
    static HookDescriptor s_hk16a;
    static HookDescriptor s_hk16b;
    static HookDescriptor s_hk16b_sub;
    static HookDescriptor s_hk16e;
    static HookDescriptor s_hk16h;
    static HookDescriptor s_hk16f;
    static HookDescriptor s_hk16c;
    static HookDescriptor s_hk16d;
    static HookDescriptor s_hk17;
    static HookDescriptor s_hk_ai01;
    static HookDescriptor s_hk_ai02;
    static HookDescriptor s_hk_ai03;
    static HookDescriptor s_hk_ai04;
    static HookDescriptor s_hk_ai05;
    static HookDescriptor s_hk_ai06;
    static HookDescriptor s_hk_ai07;
    static HookDescriptor s_hk_ai08;
    static HookDescriptor s_hk_ai09;
    static HookDescriptor s_hk_save01;

    static HookDescriptor s_hk_purch01;
    static HookDescriptor s_hk_purch02;
    static HookDescriptor s_hk_ai10;
    static HookDescriptor s_hk_ai11;
    static HookDescriptor s_hk_ui01;
    static HookDescriptor s_hk_ui02;
    // G4 cross-title weapon hooks (plan C) - batch 1: weapon table reads
    static HookDescriptor s_hk_wpn03;
    static HookDescriptor s_hk_wpn05;
    static HookDescriptor s_hk_wpn13;
    // G4 cross-title weapon hooks (plan C) - batch 2: ammo/armor
    static HookDescriptor s_hk_wpn04;
    static HookDescriptor s_hk_wpn06;
    static HookDescriptor s_hk_wpn12;
    // G4 cross-title weapon hooks (plan C) - batch 3: bounds/UI
    static HookDescriptor s_hk_wpn08;
    static HookDescriptor s_hk_wpn09;
    static HookDescriptor s_hk_wpn10;
    static HookDescriptor s_hk_wpn11;
    static HookDescriptor s_hk_wpn14;
    // HK-GUN-02: FUN_005b1560 case 2 (0x005B1712, 0x64-byte base Gun) construction observation.
    static HookDescriptor s_hk_gun02;
    // Shadow vehicle hook family: only HK-VEH-09 remains installed. Wave36: verified-profile
    // row addressing at the constructor precheck and the two FUN_00725910
    // vehicle-row consumers. Installed with InstallAll.
    static HookDescriptor s_hk_veh09;
    // HK-WPN-15 infantry weapon cascade hook family (A/B/D install with InstallAll; C becomes
    // active only when the D40 union appended rows)
    static HookDescriptor s_hk_wpn15a;
    static HookDescriptor s_hk_wpn15b;
    static HookDescriptor s_hk_wpn15c;
    static HookDescriptor s_hk_wpn15d;
    // Five-layer Pool Union lifecycle / consumption routing / failure-control-flow hook family
    static HookDescriptor s_hk_db_inval;
    static HookDescriptor s_hk_db_dtor_qb;
    static HookDescriptor s_hk_db_dtor_ctx;
    static HookDescriptor s_hk_db_dtor_roster;
    static HookDescriptor s_hk_pool_disp_pick;
    static HookDescriptor s_hk_pool_disp_name;
    static HookDescriptor s_hk_pool_sel_guard;
    static HookDescriptor s_hk_pool_slot;
    static HookDescriptor s_hk_pool_resel_guard;
    static HookDescriptor s_hk_pool_resel_slot;
    static HookDescriptor s_hk_pool_save_hist;
    static HookDescriptor s_hk_pool_load_cur;
    static HookDescriptor s_hk_team_load_cur;
    static HookDescriptor s_hk_team_load_name;
    // Step 2 miss/refusal gates across TOE purchase tree & battle save load.
    static HookDescriptor s_hk_squad_load_cur;
    static HookDescriptor s_hk_veh_load_cur;
    static HookDescriptor s_hk_crewt_load_miss;
    static HookDescriptor s_hk_btl_load_scope;
    static HookDescriptor s_hk_map_preload_facade_gate;
    static HookDescriptor s_hk_map_stream_gate;
    static HookDescriptor s_hk_map_preview_gate;
    static HookDescriptor s_hk_map_cam_gate;
    static HookDescriptor s_hk_map_bts_wall_gate;
    static HookDescriptor s_hk_map_bts_bldg_gate;
    static HookDescriptor s_hk_map_bts_bldg_pre;
    static HookDescriptor s_hk_map_bts_am_gate;
    static HookDescriptor s_hk_map_bts_flv_miss;
    static HookDescriptor s_hk_wall_damage;
    static HookDescriptor s_hk_indep_pack;
    static HookDescriptor s_hk_indep_ctor;
    static HookDescriptor s_hk_indep_ctor_set;
    static HookDescriptor s_hk_indep_ctor_var;
    static HookDescriptor s_hk_indep_load_read;
    static HookDescriptor s_hk_indep_load_set;
    static HookDescriptor s_hk_indep_setup;
    static HookDescriptor s_hk_indep_wall;
    static HookDescriptor s_hk_indep_xform;
    static HookDescriptor s_hk_indep_dtor;
    static HookDescriptor s_hk_sq_btl_miss;
    static HookDescriptor s_hk_ct_btl_miss;
    static HookDescriptor s_hk_cd_btl_miss;
    static HookDescriptor s_hk_apr_btl_miss;
    static HookDescriptor s_hk_apr_btl_clamp;
    static HookDescriptor s_hk_veh_btl_miss;
    static HookDescriptor s_hk_pool_load_histmiss;
    static HookDescriptor s_hk_pool_load_root_start;
    static HookDescriptor s_hk_pool_load_abort_root;
    static HookDescriptor s_hk_pool_load_tx_reset;
    static HookDescriptor s_hk_pool_load_child_start;
    static HookDescriptor s_hk_pool_load_abort_child;
    static HookDescriptor s_hk_pool_load_child_tx_reset;
    // Rejected-node path: history-tail candidate reverse lookup bypass
    // (0x00728866), old-archive descriptor/ID-map/global-counter bypass
    // (0x00728939), and the two "destroy before FUN_00725DF0 qualification"
    // seams after each container's node reader returns.
    static HookDescriptor s_hk_pool_load_histtail_skip;
    static HookDescriptor s_hk_pool_load_semanticskip;
    static HookDescriptor s_hk_pool_load_root_discard;
    static HookDescriptor s_hk_pool_load_child_discard;
    // HK-POOL-04: FUN_00723E50 child-formation lookup bridge (uses the current db private state and a deferred cache).
    static HookDescriptor s_hk_pool04;
    // HK-POOL-05A/05B: FUN_005CA2C0 type-2 availability row read.
    static HookDescriptor s_hk_pool05a;
    static HookDescriptor s_hk_pool05b;
    // HK-POOL-08A/08B: FUN_005826E0's two inline 0x180 formation-row reads.
    static HookDescriptor s_hk_pool08a;
    static HookDescriptor s_hk_pool08b;
    // HK-CC-01..04: conditional consumer class adapters (source class 0x1C).
    // The three non-construction consumers (inventory aggregation
    // FUN_006b5320, weapon parameters FUN_006b5680, availability
    // FUN_006338b0/FUN_00633c60) replay the live static D40 class column for
    // non-selector rows, and for a registered conditional selector use the
    // PersonnelEquipmentRegistry's exactly-one host draw + branch row without
    // drawing again. The availability pair is required for draw-count parity:
    // the source consumes the shared generator before its comparison even when
    // both branch rows fail the host's 70-degree gate.
    static HookDescriptor s_hk_cc01;
    static HookDescriptor s_hk_cc02;
    static HookDescriptor s_hk_cc03;
    static HookDescriptor s_hk_cc04;
    // HK-PCU-00: FUN_00725df0 @ 0x00725EA6 late crew-template merged-row lowering.
    // BuildLeafNode writes SelectorSafeCrewTemplateIndex(merged_row) into node+0x18,
    // and this hook feeds the registered merged row into EDX before the native
    // type-4 crew consumer reads node+0x18.
    static HookDescriptor s_hk_pcu00;
    // HK-CREW-01: FUN_007265D0 @ 0x00726AD1 late lowering of the type-4 deployment crew row.
    // Shares the same crew-template lowering registry with HK-PCU-00 and covers
    // the factory-side path FUN_007265D0 -> FUN_0074F4C0 -> FUN_00703110.
    static HookDescriptor s_hk_crew01;
    // HK-PCU-01: late node+0x18 read at FUN_00725910 @ 0x00725B1E (parent +0x88 gate 3/4).
    static HookDescriptor s_hk_pcu01;
    // HK-CREW-02: late PUSH lowering of the vehicle-crew/crew row at FUN_00725140 @ 0x00725458.
    static HookDescriptor s_hk_crew02;
    // HK-CREWT-01: save-side crew-template row lowering at FUN_00727A60 @ 0x00727D28.
    // When serializing a type-4 node it takes the token from the exactly-registered
    // merged row; with no exact registration it reproduces the native
    // (node+0x18)*0x54 byte for byte, so neither native rows nor unregistered
    // nodes are affected.
    static HookDescriptor s_hk_crewt01;
    // HK-CREWT-02: load-side crew-template token parse and row restore at FUN_00728160 @ 0x007285C3.
    // It hits only when the stream carries a token ([ESP+0x28]!=0), parsing tokens in
    // both the native (0..748) and appended (>=749) domains; an appended row is
    // exactly registered by TOENode and writes only the selector-safe 0 to
    // node+0x18, then explicitly jumps back to 0x007285E7 (CMP [ESP+0x10],0). With
    // no token it skips unchanged from 0x007285B3 JZ 0x007285E7.
    static HookDescriptor s_hk_crewt02;
    // HK-CLN-00: FUN_007231E0 @ 0x007231E0 TOENode copy-construction clone identity propagation.
    // The purchase copy (FUN_0057D720 @0x0057D78A) clones the whole source tree before
    // FUN_007238C0 initializes/selects the pool; on entering the copy constructor of
    // every cloned node (root + recursive children) this hook copies the AIO registered
    // identity and crew lowering row from src to dst.
    static HookDescriptor s_hk_cln00;
    // HK-PNM-00: FUN_0057BA90 @ 0x0057BB85 type3 purchase-panel pool name switched to the current db B17 preview/declared pool name.
    static HookDescriptor s_hk_pnm00;
    // HK-VEH-10: FUN_005832E0 @ 0x00583565 observation point after a type-4 variant option node is appended
    // (pure observation: no register change, no tree change, only a PurchaseTrace ring write).
    static HookDescriptor s_hk_veh10;
    // HK-PRD-00..04: private primary weapon reference resolution (class-1/D38 selector -> physical row).
    // PRD-00 intercepts the exact tag at the FUN_005be870 entry (a zero-extended tag
    // entering the alias loop would go out of bounds), swaps in the safe direct row
    // 118, and records the physical ordinal; PRD-01 writes that ordinal back to ESI at
    // the alias-layer exit (the row number read by the row+0x180 gate) and skips
    // alias/remap, keeping EBX at 118; PRD-04, after the base-class ctor FUN_005b6f60
    // normalizes the selector and before any +0x54 consumer, sets +0x5C to the
    // physical ordinal and zeroes +0x60; PRD-02/03 write the same identity again at
    // the ctor return points of the two construction branches.
    //
    // Why PRD-04 is required: FUN_005b6f60 calls FUN_005b6980 with ctor param_1 (the
    // factory-pushed arg1, a selector when native, placeholder 118 when private) and
    // writes the result into +0x5C; native 119..132 are then remapped again through
    // the 0x00AD8D28 alias table, and native >=133 take the 0x278-stride variant
    // chain. A private ordinal never enters these two chains (118 takes the <=0x84
    // fast path), and PRD-04 writes +0x5C directly. When the factory's arg6 == 0 the
    // ctor immediately calls FUN_005b2b30, which reads the primary weapon row +0x180
    // selected through +0x5C via vtable+0x134 (= 0x005B8B90) and writes +0x54; the
    // post-ctor writes of PRD-02/03 cannot repair this +0x54 read that happens first.
    static HookDescriptor s_hk_prd00;
    static HookDescriptor s_hk_prd01;
    static HookDescriptor s_hk_prd02;
    static HookDescriptor s_hk_prd03;
    static HookDescriptor s_hk_prd04;
    // HK-PRD-05/06/07: runtime resolution of the D38/D40 private primary weapon selector
    // (FUN_005B6980 shared resolver entry / FUN_006B5230 availability dispatcher entry /
    //  D38 +0x00 availability gate).
    static HookDescriptor s_hk_prd05;
    // HK-PRD-05U: the one FUN_005B6980 caller that keeps the physical row
    // (FUN_0069E4D0, resume 0x0069E556) hands that value on at 0x0069E698 as
    // FUN_0069E780's 7th stack argument, from where it reaches FUN_005BE870's
    // selector unchanged; the same EAX also feeds FUN_0069D470 (0x0069E58A) as a
    // physical row key. The identity is recorded in HK_PRD05_ResolveSelector's
    // direct-row success branch (exact tag input), and 05U restores the selector
    // domain at the hand-off push.
    static HookDescriptor s_hk_prd05u;


    // HK-APR-01: FUN_0069D470 @ 0x0069D49F production-side translation of the private
    // appearance profile result code -> union row number. The replaced 5 bytes are
    // MOV EBP,EAX / CMP EBP,0x3B (no relative control flow); on miss it reproduces them
    // byte for byte then returns to the native JLE at 0x0069D4A4. On hit it writes EBP
    // directly as 59 + (code - 0x140) and jumps to the epilogue at 0x0069D537. The
    // native date code 0x3B boundary is unchanged.
    static HookDescriptor s_hk_apr01;
    // HK-POOL-05R-N: FUN_00580950 @ 0x00580B91 p0 row name (per-db B17 preview / declared name).
    static HookDescriptor s_hk_pool05r_n;
    // HK-TOE-01: the native TOENode deleting destructor FUN_0056EB20. Every node
    // this module registered (s_aio_toe_nodes) or gave a crew-template lowering
    // must lose that identity when the native destructor frees it, or a recycled
    // address inherits the previous tree's identity. The hook is a single-node
    // erase at 0x0056EB2A, where EDI is still the live `this`; the shipped body
    // recurses through vtable[0] itself, so every child re-enters this same hook.
    static HookDescriptor s_hk_toe01;
    // True only while HK-TOE-01 is active: the guard every AIO-identity publisher
    // reads before it puts a node address into s_aio_toe_nodes / the crew-lowering
    // table. Keeping the one predicate here means the constructor, the clone
    // propagation and HK-13 all answer the question the same way.
    static bool ToeIdentityCleanupActive();
    // Step 3: Per-entity-class destructor cleanup gates. Each class refuses to
    // register runtime pointer provenance unless both its own destructor hook
    // (plus Actor::dtor for Team/Squad) and CombatWorld::~CombatWorld cleanup
    // are Active.
    static bool WorldTeardownCleanupActive();
    static bool FormationIdentityCleanupActive();
    static bool VehicleIdentityCleanupActive();
    static bool TeamIdentityCleanupActive();
    static bool SoldierIdentityCleanupActive();
    static bool SquadIdentityCleanupActive();
    // Drops the published view identity so a later load cannot treat a range left
    // over from a previous load as owned.
    static void ResetRenderViewOwners();
    static HookDescriptor s_hk_prd06;
    static HookDescriptor s_hk_prd07a;
    static HookDescriptor s_hk_prd07b;
    // HK-PRD-08: FUN_0069E2B0 entry — D38 +0x00 private primary selector on the
    // crew weapon-set list consumer (the one D38 reader HK-PRD-05 cannot reach,
    // because FUN_0069E330 feeds this expander directly).
    static HookDescriptor s_hk_prd08;
    // HK-PRD-09..12: the four case-entry reads of station descriptor +0x12 (native
    // class +0x0E) inside FUN_00765080 (the switch dispatches on the class dword at
    // row+0x04; site 0x007657F0 = case 1 private primary weapon reference,
    // 0x00765B35/0x00765CE5/0x00765E83 = case 2/3/5, each reading the same union
    // slot with its own class interpretation). Downstream consumers (FUN_005b9a60's
    // row*0x200 / FUN_005bc190 / FUN_005be250 / 0x00B8F458's 0x30-stride float
    // table) accept only a row number, so the tag must be swapped for the physical
    // ordinal; non-tag values are returned unchanged.
    static HookDescriptor s_hk_prd09;
    static HookDescriptor s_hk_prd10;
    static HookDescriptor s_hk_prd11;
    static HookDescriptor s_hk_prd12;
    // HK-POOL-07: FUN_005CA2C0 entry guard (unregistered shadow row -> availability 0)
    static HookDescriptor s_hk_pool07;
    // Independent selector hook family (HK-SEL-01..05)
    static HookDescriptor s_hk_sel01;
    static HookDescriptor s_hk_sel02;
    static HookDescriptor s_hk_sel04;
    static HookDescriptor s_hk_sel06;
    static HookDescriptor s_hk_sel05;
    // HK-TAB-01..06: editor category-tab mask gates and flag writers. The four
    // mask gates extend the editor path's `cmp mask,2` test through
    // aio_editor_tab_created/present; the two flag sites route the control
    // vtable[+4] write through aio_editor_tab_apply. QB-path bytes stay native.
    static HookDescriptor s_hk_tab01;
    static HookDescriptor s_hk_tab02;
    static HookDescriptor s_hk_tab03;
    static HookDescriptor s_hk_tab04;
    static HookDescriptor s_hk_tab05;
    static HookDescriptor s_hk_tab06;
    // HK-TAB-QB-01..04: Quick Battle manual-purchase category-tab mask gates
    // (parallel to HK-TAB-01..04; native QB branch checks mask >= 1).
    static HookDescriptor s_hk_tab_qb01;
    static HookDescriptor s_hk_tab_qb02;
    static HookDescriptor s_hk_tab_qb03;
    static HookDescriptor s_hk_tab_qb04;
    // HK-QB-01: Quick Battle auto force-gen (FUN_00520750)
    static HookDescriptor s_hk_qb01;
    // HK-QB-UI-01..06: Quick Battle Setup per-side BlackSea Service/Combat Force UI & commit
    static HookDescriptor s_hk_qb_ui01;
    static HookDescriptor s_hk_qb_ui02;
    static HookDescriptor s_hk_qb_ui03;
    static HookDescriptor s_hk_qb_ui04;
    static HookDescriptor s_hk_qb_ui05;
    static HookDescriptor s_hk_qb_ui06;
    // HK-QB-CF-01..02: Quick Battle manual-purchase tab & auto-gen Mix category gates
    static HookDescriptor s_hk_qb_cf01;
    static HookDescriptor s_hk_qb_cf02;
    // HK-SF-01..06 / HK-QB-SF-01: CMBS Typical soft-factor table & QB auto-gen Supply/Fitness
    static HookDescriptor s_hk_sf01;
    static HookDescriptor s_hk_sf02;
    static HookDescriptor s_hk_sf03;
    static HookDescriptor s_hk_sf04;
    static HookDescriptor s_hk_sf05;
    static HookDescriptor s_hk_sf06;
    static HookDescriptor s_hk_qb_sf01;
    // HK-AC-00..04: converted Ammo counter categories. The native 38-row table,
    // the 0x98-byte aggregate and root+0x2A0 icon array are unchanged; these
    // hooks keep the converted counts beside the native buffer, divert both
    // aggregate writers, translate the one loop-external Ammo+0x58 reader, and
    // extend the native display loop with the private rows after category 37.
    // Installed only when PrepareAmmoCounterPrivateRows registered a row.
    static HookDescriptor s_hk_ac00;
    static HookDescriptor s_hk_ac01;
    static HookDescriptor s_hk_ac02;
    static HookDescriptor s_hk_ac03;
    static HookDescriptor s_hk_ac04;
    static HookDescriptor s_hk_ac05;
    static HookDescriptor s_hk_ac06;
    static uintptr_t s_hk_ac01_tail_va;   // 0x005142F0 (after the replayed add)
    static uintptr_t s_hk_ac03_tail_va;   // 0x00732B00 (after the replayed load)
    static uintptr_t s_hk_ac06_return_va; // 0x00732E4E (after the replayed LEA)
    static uintptr_t s_hk_wc02_return_va; // 0x0056F25D
    static uintptr_t s_hk_wc04_return_va; // 0x005914B1
    static uintptr_t s_hk_wc05_js_va;     // 0x00591B7C
    static uintptr_t s_hk_wc07_return_va; // 0x00670927
    static uintptr_t s_hk_wc08_apply_va;  // 0x00671694
    static uintptr_t s_hk_wc09_return_va; // 0x0067181A
    static uintptr_t s_hk_wc10_apply_va;  // 0x006718A5
    static uintptr_t s_hk_wc11_return_va; // 0x006719E8
    static uintptr_t s_hk_wc12_return_va; // 0x00676282
    static uintptr_t s_hk_wc13_return_va; // 0x00676B0F
    static uintptr_t s_hk_wc14_done_va;   // 0x006748B3
    static uintptr_t s_hk_wc15_done_va;   // 0x00674913
    // HK-FMT-01: FUN_0057c040 @ 0x0057C21B tree-node text formatting hook
    static HookDescriptor s_hk_format_node_text;
    // HK-WC-01..16: non-snow weather/ground/discrete calendar & QB random hooks
    static HookDescriptor s_hk_wc01a;
    static HookDescriptor s_hk_wc01b;
    static HookDescriptor s_hk_wc02;
    static HookDescriptor s_hk_wc03;
    static HookDescriptor s_hk_wc04;
    static HookDescriptor s_hk_wc05;
    static HookDescriptor s_hk_wc06a;
    static HookDescriptor s_hk_wc06b;
    static HookDescriptor s_hk_wc07;
    static HookDescriptor s_hk_wc08;
    static HookDescriptor s_hk_wc09;
    static HookDescriptor s_hk_wc10;
    static HookDescriptor s_hk_wc11;
    static HookDescriptor s_hk_wc12;
    static HookDescriptor s_hk_wc13;
    static HookDescriptor s_hk_wc14;
    static HookDescriptor s_hk_wc15;
    static HookDescriptor s_hk_wc16;
    // Step 3: Battle entity lifecycle (destructors + create/load/rebind) & CombatWorld::~CombatWorld cleanup.
    static HookDescriptor s_hk_world_dtor01;
    static HookDescriptor s_hk_ent_actor_dtor;
    static HookDescriptor s_hk_ent_form_dtor;
    static HookDescriptor s_hk_ent_form_ctor;
    static HookDescriptor s_hk_ent_form_load;
    static HookDescriptor s_hk_ent_veh_dtor;
    static HookDescriptor s_hk_ent_veh_ctor;
    static HookDescriptor s_hk_ent_veh_load;
    static HookDescriptor s_hk_ent_team_dtor;
    static HookDescriptor s_hk_ent_team_ctor;
    static HookDescriptor s_hk_ent_team_load;
    static HookDescriptor s_hk_ent_sol_dtor;
    static HookDescriptor s_hk_ent_sol_ctor;
    static HookDescriptor s_hk_ent_sol_load;
    static HookDescriptor s_hk_ent_sol_load_team;
    static HookDescriptor s_hk_ent_sol_rebind;
    static HookDescriptor s_hk_ent_squad_dtor;
    static HookDescriptor s_hk_ent_squad_ctor;
    static HookDescriptor s_hk_ent_squad_load;
    // Step 4: Asset consumers (UnitView portraits/ranks/branches, Soldier names, Voices, Soldier skins).
    static HookDescriptor s_hk_unitview_dtor;
    static HookDescriptor s_hk_uv_portrait;
    static HookDescriptor s_hk_uv_rank;
    static HookDescriptor s_hk_uv_branch;
    static HookDescriptor s_hk_sol_name_nation;
    static HookDescriptor s_hk_sol_skin_prefix;
    static HookDescriptor s_hk_sol_skin_tag;
    static HookDescriptor s_hk_voice_01;
    static HookDescriptor s_hk_voice_02;
    static HookDescriptor s_hk_voice_03;
    static HookDescriptor s_hk_voice_04;
    static HookDescriptor s_hk_voice_05;
    static HookDescriptor s_hk_voice_06;
    static HookDescriptor s_hk_voice_07;
    static HookDescriptor s_hk_voice_08;
    static HookDescriptor s_hk_voice_09;
    static HookDescriptor s_hk_voice_10;
    static HookDescriptor s_hk_voice_11;
    static HookDescriptor s_hk_voice_12;
    static HookDescriptor s_hk_voice_sup_01;
    static HookDescriptor s_hk_voice_sup_02;
    static HookDescriptor s_hk_voice_sup_03;
    static HookDescriptor s_hk_voice_sup_04;
    static HookDescriptor s_hk_voice_sup_05;
    static HookDescriptor s_hk_voice_sup_06;
    static HookDescriptor s_hk_voice_sup_07;
    static uintptr_t s_hk_unitview_dtor_return_va;
    static uintptr_t s_hk_uv_portrait_native_va;
    static uintptr_t s_hk_uv_portrait_draw_va;
    static uintptr_t s_hk_uv_rank_native_va;
    static uintptr_t s_hk_uv_rank_draw_va;
    static uintptr_t s_hk_uv_branch_native_va;
    static uintptr_t s_hk_uv_branch_draw_va;
    static uintptr_t s_hk_sol_name_nation_native_va;
    static uintptr_t s_hk_sol_name_nation_aio_va;
    static uintptr_t s_hk_sol_skin_prefix_native_va;
    static uintptr_t s_hk_sol_skin_prefix_aio_va;
    static uintptr_t s_hk_sol_skin_tag_return_va;
    static uintptr_t s_hk_voice_01_native_va;
    static uintptr_t s_hk_voice_01_aio_va;
    static uintptr_t s_hk_voice_02_native_va;
    static uintptr_t s_hk_voice_02_aio_va;
    static uintptr_t s_hk_voice_03_native_va;
    static uintptr_t s_hk_voice_03_aio_va;
    static uintptr_t s_hk_voice_04_native_va;
    static uintptr_t s_hk_voice_04_aio_va;
    static uintptr_t s_hk_voice_05_native_va;
    static uintptr_t s_hk_voice_05_aio_va;
    static uintptr_t s_hk_voice_06_native_va;
    static uintptr_t s_hk_voice_06_aio_va;
    static uintptr_t s_hk_voice_07_native_va;
    static uintptr_t s_hk_voice_07_aio_va;
    static uintptr_t s_hk_voice_08_native_va;
    static uintptr_t s_hk_voice_08_aio_va;
    static uintptr_t s_hk_voice_09_native_va;
    static uintptr_t s_hk_voice_09_aio_va;
    static uintptr_t s_hk_voice_10_native_va;
    static uintptr_t s_hk_voice_10_aio_va;
    static uintptr_t s_hk_voice_11_native_va;
    static uintptr_t s_hk_voice_11_aio_va;
    static uintptr_t s_hk_voice_12_return_va;
    static uintptr_t s_hk_voice_12_aio_va;
    static uintptr_t s_hk_voice_12_omit_va; // HK-VOICE-12 voice-omission jump-back (mod.base+0x0010E0FA)
    // Auxiliary absolute return-jump addresses (for safe return from Naked stubs)
    static uintptr_t s_hk02_return_va;
    static uintptr_t s_hk04_return_va;
    static uintptr_t s_hk05b_return_va; // HK-05b native-path jump-back (target_va + stolen_len = 0x0057D7CE)
    static uintptr_t s_hk05b_tail_va;   // HK-05b shadow-path jump-back (0x0057D89D, mod.base+RVA)
    static uintptr_t s_hk06_return_va;
    static uintptr_t s_hk11_return_va; // HK-11 native-path jump-back (target_va + stolen_len = 0x00723D05)
    static uintptr_t s_hk11_tail_va;   // HK-11 shadow-path jump-back (0x00723D14, mod.base+RVA)
    static uintptr_t s_hk12a_return_va;
    static uintptr_t s_hk12a_tail_va;
    static uintptr_t s_hk12b_return_va;
    static uintptr_t s_hk12b_tail_va;
    static uintptr_t s_hk12c_return_va;
    static uintptr_t s_hk12c_tail_va;
    static uintptr_t s_hk12d_return_va;
    static uintptr_t s_hk12d_tail_va;
    static uintptr_t s_hk12e_return_va;
    static uintptr_t s_hk12e_tail_va;
    static uintptr_t s_hk12f_return_va;
    static uintptr_t s_hk12f_tail_va;
    static uintptr_t s_hk12g_return_va;
    static uintptr_t s_hk12g_tail_va;
    static uintptr_t s_hk12h_return_va;
    static uintptr_t s_hk12h_tail_va;
    static uintptr_t s_hk13_return_va;
    static uintptr_t s_hk14_return_va;
    static uintptr_t s_hk14_tail_va;
    static uintptr_t s_hk14b_return_va;
    static uintptr_t s_hk14b_tail_va;
    static uintptr_t s_hk15_return_va;
    static uintptr_t s_hk15_fail_va;
    // HK-15: bias subtracted from the shadow record pointer so that the native
    // continuation's absolute displacements (0x0058077B [ECX+0x00C15CA8] and
    // 0x00580795 [ECX+0x00C15CAC]) land on the record's +0x178/+0x17C pair.
    // It is the record ORIGIN (host + 0x00815B30), not the +0x178 displacement.
    static uintptr_t s_hk15_record_bias_va;
    static uintptr_t s_hk16_return_va;
    static uintptr_t s_hk17_return_va;
    static uintptr_t s_hk17_native_fn;
    static uintptr_t g_fn_004517c0;
    static uintptr_t s_hk16a_return_va;
    static uintptr_t s_hk16a_match_va;
    static uintptr_t s_hk16a_fail_va;
    static uintptr_t s_hk16b_return_va;
    static uintptr_t s_hk16b_tail_va;
    static uintptr_t s_hk16b_sub_return_va;
    static uintptr_t s_hk16b_sub_tail_va;
    static uintptr_t s_hk16e_return_va;
    static uintptr_t s_hk16e_slot0_fid_va;
    static uintptr_t s_hk16h_return_va;
    static uintptr_t s_hk16h_tail_va;
    static uintptr_t s_hk16f_return_va;
    static uintptr_t s_hk07a_return_va;
    static uintptr_t s_hk07a_tail_va;
    static uintptr_t s_hk_ed1b_return_va;  // save-load type-2: 0x007285AE (skip the stolen JMP)
    static uintptr_t s_hk_ed5_return_va;   // row nation name: 0x0057AC63
    static uintptr_t s_hk16c_return_va;
    static uintptr_t s_hk16c_tail_va;
    static uintptr_t s_hk16d_return_va;
    static uintptr_t s_hk16d_tail_va;
    static uintptr_t s_hk_purch01_return_va;
    static uintptr_t s_hk_purch01_tail_va;
    static uintptr_t s_hk_purch02_return_va;
    static uintptr_t s_hk_purch02_slot0_off2c_va;
    static uintptr_t s_hk_ai01_return_va;
    static uintptr_t s_hk_ai01_tail_va;
    static uintptr_t s_hk_ai02_return_va;
    static uintptr_t s_hk_ai02_tail_va;
    static uintptr_t s_hk_ai02_fail_va;
    static uintptr_t s_hk_ai03_return_va;
    static uintptr_t s_hk_ai03_tail_va;
    static uintptr_t s_hk_ai03_greater_va;
    static uintptr_t s_hk_ai04_return_va;
    static uintptr_t s_hk_ai04_tail_va;
    static uintptr_t s_hk_ai04_fail_va;
    static uintptr_t s_hk_ai05_return_va;
    static uintptr_t s_hk_ai05_tail_va;
    static uintptr_t s_hk_ai05_match_va;
    static uintptr_t s_hk_ai06_return_va;
    static uintptr_t s_hk_ai06_tail_va;
    static uintptr_t s_hk_ai07_return_va;
    static uintptr_t s_hk_ai07_tail_va;
    static uintptr_t s_hk_ai08_return_va;
    static uintptr_t s_hk_ai08_tail_va;
    static uintptr_t s_hk_ai09_return_va;
    static uintptr_t s_hk_ai09_tail_va;
    static uintptr_t s_hk_save01_return_va;
    static uintptr_t s_hk_save01_tail_va;
    static uintptr_t s_hk_ai10_return_va;
    static uintptr_t s_hk_ai10_tail_va;
    static uintptr_t s_hk_ai11_return_va;
    static uintptr_t s_hk_ai11_tail_va;
    static uintptr_t s_hk_ui01_return_va;
    static uintptr_t s_hk_ui01_tail_va;
    static uintptr_t s_hk_ui02_return_va;
    static uintptr_t s_hk_ui02_tail_va;
    // G4 weapon hook jump-back VAs (batch 1)
    static uintptr_t s_hk_wpn03_return_va;
    static uintptr_t s_hk_wpn03_push_ammo_va;
    static uintptr_t s_hk_wpn03_exit_va;
    // Live class-row bound of the installed smallarm union (0x1F when the
    // union owns no private rows), read by the HK-WPN-03 naked stub. Private
    // rows enter the same native overlap dedup; nothing bypasses it.
    static uint32_t s_hk_wpn03_row_bound;
    static uintptr_t s_hk_wpn05_return_va;
    static uintptr_t s_hk_wpn13_return_va;
    static uintptr_t s_hk_wpn13_assign_va;
    static uintptr_t s_hk_wpn03_base_va;
    static uintptr_t s_hk_wpn04_base_va;
    static uintptr_t s_hk_wpn05_table_va;
    // Live row bound of the installed station descriptor table, read by the
    // HK-WPN-05 naked stub. The native table is 109 id-first rows at 0x00B8E770
    // (stride 0x1C, row 108 is the class-9 terminator); the union appends private
    // rows at 109+i, so the valid index range is captured at install time.
    static uint32_t s_hk_wpn05_row_bound;
    // G4 weapon hook jump-back VAs (batch 2)
    static uintptr_t s_hk_wpn04_return_va;
    static uintptr_t s_hk_wpn04_skip_va;
    static uintptr_t s_hk_wpn06_jumptable_va;
    static uintptr_t s_hk_wpn12_return_va;
    // G4 weapon hook jump-back VAs (batch 3)
    static uintptr_t s_hk_wpn08_return_va;
    static uintptr_t s_hk_wpn09_return_va;
    static uintptr_t s_hk_wpn10_return_va;
    static uintptr_t s_hk_wpn11_return_va;
    static uintptr_t s_hk_wpn14_return_va;
    static uintptr_t s_hk_wpn14_pass_va;
    static uintptr_t s_hk_wpn14_fail_va;
    // Live row bound of the smallarm factory bound site (0x005BEA5F): 0x1F on the
    // native table, entry_count once InstallPersonnelSmallArmTableUnion widened
    // the imm8. The union installer patches that byte before hooks install, so the
    // detour must replay the live value, not a compiled-in 31.
    static uint32_t s_hk_wpn14_row_bound;
    // Shadow vehicle hook jump-back and target VAs
    static uintptr_t s_hk_veh09_return_va;
    // HK-WPN-15 jump-back and table target VAs
    static uintptr_t s_hk_wpn15a_return_va;
    static uintptr_t s_hk_wpn15b_return_va;
    static uintptr_t s_hk_wpn15c_return_va;
    static uintptr_t s_hk_wpn15d_return_va;
    static uintptr_t s_hk_wpn15a_table_b_va;
    static uintptr_t s_hk_wpn15b_table_a_va;
    static uintptr_t s_hk_wpn15c_table_b_va;
    static uintptr_t s_hk_wpn15d_table_a_va;
    // Pool Union lifecycle / consumption / failure-control-flow jump-back VAs
    static uintptr_t s_hk_db_inval_return_va;
    static uintptr_t s_hk_pool_disp_pick_return_va;
    static uintptr_t s_hk_pool_disp_name_return_va;
    static uintptr_t s_hk_pool_sel_guard_return_va;
    static uintptr_t s_hk_pool_sel_guard_abort_va;
    static uintptr_t s_hk_pool_slot_return_va;
    static uintptr_t s_hk_pool_resel_guard_return_va;
    static uintptr_t s_hk_pool_resel_guard_jz_va;
    static uintptr_t s_hk_pool_resel_guard_abort_va;
    static uintptr_t s_hk_pool_resel_slot_return_va;
    static uintptr_t s_hk_pool_save_hist_return_va;
    static uintptr_t s_hk_pool_load_cur_return_va;
    static uintptr_t s_hk_pool_load_cur_native_va;
    static uintptr_t s_hk_team_load_cur_return_va;
    static uintptr_t s_hk_team_load_cur_native_va;
    static uintptr_t s_hk_team_load_name_return_va;
    static uintptr_t s_hk_team_load_name_skip_va;
    static uintptr_t s_hk_squad_load_cur_return_va;
    static uintptr_t s_hk_squad_load_cur_native_va;
    static uintptr_t s_hk_veh_load_cur_return_va;
    static uintptr_t s_hk_veh_load_cur_native_va;
    static uintptr_t s_hk_crewt_load_miss_return_va;
    static uintptr_t s_hk_btl_load_scope_return_va;
    static uintptr_t s_hk_btl_load_scope_native_va;
    static uintptr_t s_hk_indep_ctor_set_return_va;
    static uintptr_t s_hk_indep_ctor_var_rand_va;
    static uintptr_t s_hk_indep_ctor_var_skip_va;
    static uintptr_t s_hk_indep_load_set_return_va;
    static uintptr_t s_hk_map_bts_bldg_pre_call_va;
    static uintptr_t s_hk_map_bts_bldg_pre_cont_va;
    static uintptr_t s_hk_map_bts_bldg_pre_abort_va;
    static uintptr_t s_hk_map_bts_flv_miss_return_va;
    static uintptr_t s_hk_sq_btl_miss_return_va;
    static uintptr_t s_hk_ct_btl_miss_return_va;
    static uintptr_t s_hk_cd_btl_miss_return_va;
    static uintptr_t s_hk_apr_btl_miss_return_va;
    static uintptr_t s_hk_apr_btl_clamp_return_va;
    static uintptr_t s_hk_veh_btl_miss_return_va;
    // Step 3 battle entity lifecycle continuation VAs
    static uintptr_t s_hk_world_dtor01_return_va;
    static uintptr_t s_hk_ent_actor_dtor_return_va;
    static uintptr_t s_hk_ent_form_dtor_return_va;
    static uintptr_t s_hk_ent_form_ctor_return_va;
    static uintptr_t s_hk_ent_form_load_return_va;
    static uintptr_t s_hk_ent_veh_dtor_return_va;
    static uintptr_t s_hk_ent_veh_ctor_return_va;
    static uintptr_t s_hk_ent_veh_load_return_va;
    static uintptr_t s_hk_ent_team_dtor_return_va;
    static uintptr_t s_hk_ent_team_ctor_return_va;
    static uintptr_t s_hk_ent_team_load_return_va;
    static uintptr_t s_hk_ent_sol_dtor_return_va;
    static uintptr_t s_hk_ent_sol_ctor_return_va;
    static uintptr_t s_hk_ent_sol_load_return_va;
    static uintptr_t s_hk_ent_sol_load_team_return_va;
    static uintptr_t s_hk_ent_sol_rebind_return_va;
    static uintptr_t s_hk_ent_squad_dtor_return_va;
    static uintptr_t s_hk_ent_squad_ctor_return_va;
    static uintptr_t s_hk_ent_squad_load_return_va;
    static uintptr_t s_hk_pool_load_histmiss_return_va;
    static uintptr_t s_hk_pool_load_histmiss_jle_va;
    static uintptr_t s_hk_pool_load_root_start_return_va;
    static uintptr_t s_hk_pool_load_abort_root_return_va;
    static uintptr_t s_hk_pool_load_abort_root_skip_va;
    static uintptr_t s_hk_pool_load_tx_reset_return_va;
    static uintptr_t s_hk_pool_load_child_start_return_va;
    static uintptr_t s_hk_pool_load_abort_child_return_va;
    static uintptr_t s_hk_pool_load_abort_child_skip_va;
    static uintptr_t s_hk_pool_load_child_tx_reset_return_va;
    static uintptr_t s_hk_pool_load_histtail_skip_return_va;   // 0x0072886C
    static uintptr_t s_hk_pool_load_histtail_skip_miss_va;     // 0x007288B7
    static uintptr_t s_hk_pool_load_semanticskip_return_va;    // 0x00728940
    static uintptr_t s_hk_pool_load_semanticskip_skip_va;      // 0x007289D3
    static uintptr_t s_hk_pool_load_root_discard_return_va;    // 0x0057DF1E
    static uintptr_t s_hk_pool_load_root_discard_skip_va;      // 0x0057E08D
    static uintptr_t s_hk_pool_load_child_discard_return_va;   // 0x00728B30
    static uintptr_t s_hk_pool_load_child_discard_skip_va;     // 0x00728C99
    static uintptr_t s_hk_pool04_return_va;
    static uintptr_t s_hk_pool05a_return_va;
    static uintptr_t s_hk_pool05b_return_va;
    static uintptr_t s_hk_pool05a_native_base_va;   // live LEA disp: host + 0x00815B30
    static uintptr_t s_hk_pool05b_native_base_va;   // live LEA disp: host + 0x00815B58
    // HK-POOL-08A/08B (FUN_005826E0 inline 0x180 row reads): native continuation after the 6-byte LEA/SHL.
    static uintptr_t s_hk_pool08a_return_va;
    static uintptr_t s_hk_pool08b_return_va;
    // HK-POOL-07 (FUN_005CA2C0 entry guard): native continuation after the 6-byte prologue.
    static uintptr_t s_hk_pool07_return_va;
    static uintptr_t s_hk_pcu00_return_va;   // 0x00725EAB: native JZ after the stolen 5B
    // HK-CREW-01 (FUN_007265D0 @0x00726AD1 type-4 crew row push) VA
    static uintptr_t s_hk_crew01_return_va;  // 0x00726AD7: native CALL after the stolen 6B
    static uintptr_t s_hk_pcu01_return_va;   // 0x00725B24: native TEST EAX,EAX after the stolen 6B
    static uintptr_t s_hk_crew02_return_va;  // 0x0072545E: native PUSH [EBX+0x10] after the stolen 6B
    // HK-CREWT-01 (FUN_00727A60 @0x00727D28 save-side token) VA
    static uintptr_t s_hk_crewt01_return_va; // 0x00727D30: native PUSH 0x2 after the stolen 8B
    // HK-CREWT-02 (FUN_00728160 @0x007285C3 stream token -> row restore) VA
    static uintptr_t s_hk_crewt02_return_va; // 0x007285E7: native token table-lookup merge point (CMP [ESP+0x10],0)
    // HK-APR-01 (FUN_0069D470 @0x0069D49F profile result -> appearance row) VAs
    static uintptr_t s_hk_apr01_epilogue_va; // 0x0069D537: native epilogue (POP EDI/RET 0x28)
    // Private row count of the appearance union table (entry_count - 59); 0 means the stub is a pure passthrough.
    static uint32_t s_hk_apr01_private_rows;
    // HK-CLN-00 (FUN_007231E0 clone identity propagation) VA
    static uintptr_t s_hk_cln00_return_va;
    // HK-PNM-00 (FUN_0057BA90 @0x0057BB85 type-3 name call) VA
    static uintptr_t s_hk_pnm00_return_va;
    static uintptr_t s_hk_pnm00_native_va;       // 0x0057B940 (ASLR host VA)
    // HK-VEH-10 (FUN_005832E0 @0x00583565 type-4 option-vector append) VA
    static uintptr_t s_hk_veh10_return_va;
    // HK-CC-01..04 continuation VAs. The stolen instruction is only the class
    // read; the native TEST/CMP range gate that follows is inside the stub, so
    // each site resumes either at the consumer's row-use body (`_use_va`, the
    // fall-through after the native `CMP reg,0x1F` gate) or at its exit
    // (`_exit_va`, the native zero/over-bound branch target).
    static uintptr_t s_hk_cc01_use_va;
    static uintptr_t s_hk_cc01_exit_va;
    static uintptr_t s_hk_cc02_use_va;
    static uintptr_t s_hk_cc02_exit_va;
    static uintptr_t s_hk_cc03_use_va;
    static uintptr_t s_hk_cc03_exit_va;
    static uintptr_t s_hk_cc04_use_va;
    static uintptr_t s_hk_cc04_exit_va;
    // HK-PRD-00..03 jump-back VAs: PRD-00 returns to 0x005BE875 after replaying the
    // function prologue; PRD-01 has two exits (the native alias cell branch / skip
    // alias), and PRD-02/03 each jump back to the native continuation after the ctor.
    static uintptr_t s_hk_prd00_return_va;   // 0x005BE875: MOV EAX,[EBP+0x8] (after the prologue)
    static uintptr_t s_hk_prd01_return_va;   // 0x005BE8CF: LEA EAX,[ESI+ESI*2] (native alias cell)
    static uintptr_t s_hk_prd01_skip_va;     // 0x005BE8D9: SHL ESI,0x9 (row gate/stride)
    static uintptr_t s_hk_prd02_return_va;   // 0x005BE91F: LEA ECX,[EBX+0x64] (HeavyGun branch)
    // PRD-03's continuation (0x005BEA21) contains a 10-byte SEH-chain restore (MOV
    // ECX,[EBP-0xC] / MOV FS:[0],ECX); InstallHook's trampoline executes the stolen
    // 10 bytes byte for byte then jumps back (trampoline end = target_va +
    // stolen_len). The stub uses s_hk_prd03.trampoline_func directly — the installer
    // assigns it before writing the target JMP, so there is no "hooked but
    // continuation is 0" window.
    // PRD-04's continuation: native path 0x005B708E (the JG after CMP EAX,0x76),
    // private path 0x005B70AB (TEST EBX,EBX, skipping the alias/variant remap).
    static uintptr_t s_hk_prd04_return_va;            // 0x005B708E
    static uintptr_t s_hk_prd04_private_continue_va;  // 0x005B70AB
    // HK-PRD-05 (FUN_005B6980 entry: D38/D40 primary selector -> physical row):
    // native continuation 0x005B6985 after the 5-byte SEH prologue.
    static uintptr_t s_hk_prd05_return_va;
    // HK-PRD-05U (FUN_0069E4D0 mid-hook at 0x0069E698): the two hand-off pushes
    // are 4 bytes each, so the hook steals 6 and resumes at 0x0069E69E.
    static uintptr_t s_hk_prd05u_return_va;
    // HK-POOL-05R-N: FUN_00580950 @ 0x00580B91 -> 0x00580B96 / 0x0057B940.
    static uintptr_t s_hk_pool05r_name_return_va;
    static uintptr_t s_hk_pool05r_name_native_va;
    // HK-TOE-01: where the shipped FUN_0056EB20 body continues after the six
    // stolen bytes (0x0056EB30 JZ, the empty-children test the stolen CMP feeds).
    static uintptr_t s_hk_toe01_resume_va;
    // HK-PRD-06 (FUN_006B5230 entry: private primary availability selector):
    // native continuation 0x006B5235 (JNZ) and the start of the native "direct row"
    // block 0x006B5241 (PUSH 0) that a private row enters directly. The latter reuses
    // the native SHL 9 / ADD 0x00BF3F0C / FUN_006335F0 body, so a private row's dated
    // record goes through the currently installed primary weapon table base.
    static uintptr_t s_hk_prd06_return_va;
    static uintptr_t s_hk_prd06_fastpath_va;
    // HK-PRD-07 (D38 +0x00 availability gate): the JA instruction address of the two
    // sites (0x0063392D / 0x00633CC1), i.e. the native comparison consumer after the
    // stolen 8 bytes.
    static uintptr_t s_hk_prd07a_return_va;
    static uintptr_t s_hk_prd07b_return_va;
    // HK-PRD-08 (FUN_0069E2B0 entry: D38 weapon-set list consumer):
    // native continuation 0x0069E2B5 (MOV EBX,EDX, after the 5-byte prologue).
    static uintptr_t s_hk_prd08_return_va;
    // Private leaf direct entry 0x0069E2BF (TEST ECX,ECX): skips the CMP ECX,0x84/JGE
    // group-table dispatch, letting a 0x100+ private alias id take the native leaf
    // append body.
    static uintptr_t s_hk_prd08_leaf_append_va;
    // HK-PRD-09..12 (station descriptor class-1 +0x12 read points): native
    // continuation after the stolen 7-byte MOV = target_va + 7, i.e.
    // 0x007657F7 / 0x00765B3C / 0x00765CEC / 0x00765E8A; the next instruction is
    // always LEA/MOVSS and does not read this MOV's flags. The runtime-relocated
    // disp32 is captured by InstallAll (see s_hk_prd09_disp..s_hk_prd12_disp in
    // hooks.cpp).
    static uintptr_t s_hk_prd09_return_va;
    static uintptr_t s_hk_prd10_return_va;
    static uintptr_t s_hk_prd11_return_va;
    static uintptr_t s_hk_prd12_return_va;
    // Independent selector hook jump-back VAs
    static uintptr_t s_hk_sel01_return_va;
    static uintptr_t s_hk_sel01_table_va;
    static uintptr_t s_hk_sel02_return_va;
    static uintptr_t s_hk_sel02_call_target_va;
    static uintptr_t s_hk_sel04_return_va;
    static uintptr_t s_hk_sel06_return_va;
    static uintptr_t s_hk_sel05_return_va;
    static uintptr_t s_hk_tab01_return_va;
    static uintptr_t s_hk_tab02_return_va;
    static uintptr_t s_hk_tab03_return_va;
    static uintptr_t s_hk_tab04_return_va;
    static uintptr_t s_hk_tab05_return_va;
    static uintptr_t s_hk_tab06_return_va;
    static uintptr_t s_hk_tab_qb01_return_va;
    static uintptr_t s_hk_tab_qb02_return_va;
    static uintptr_t s_hk_tab_qb03_return_va;
    static uintptr_t s_hk_tab_qb04_return_va;
    static uintptr_t s_hk_qb_ui02_return_va;
    static uintptr_t s_hk_qb_ui04_return_va;
    static uintptr_t s_hk_qb_cf01_enable_va;
    static uintptr_t s_hk_qb_cf01_disable_va;
    static uintptr_t s_hk_qb_cf02_return_va;
    static uintptr_t s_hk_qb_cf02_allow_va;
    static uintptr_t s_hk_qb_cf02_skip_va;
    static uintptr_t s_hk_qb_sf01_return_va;
    // HK-FMT-01 text formatting hook VA
    static uintptr_t s_hk_format_node_text_return_va;
    static uintptr_t s_hk_format_node_text_found_va;
    static uintptr_t s_hk_format_node_text_assign_va;
private:
    Hooks();
    ~Hooks();
    void RefreshHookList();
    bool InstallHook(HookDescriptor& desc);
    bool UninstallHook(HookDescriptor& desc);

    uintptr_t m_host_base;
    std::vector<HookDescriptor> m_hooks;
};

// Restore HK-SV-01..07 before any expanded union is visible. Call inside the
// existing PausedThreads window; this does not pause or release slab storage.
bool UninstallSoldierViewOverflowHooks();

// Read only after the enclosing PausedThreads resume is proved.
uint32_t SoldierViewOverflowRollbackFailure();


// HK-PNM-00 type-3 purchase-tree name call (FUN_0057BA90 @0x0057BB85).
// The helper decides ownership from the live TOENode (BuildLeafNode's address
// registration) and appends the AIO pool display name to the native std::string
// through FUN_004517C0. Unregistered/native nodes and nameless pools return 0,
// so the stub replays the native CALL 0x0057B940 unchanged.
extern "C" int __cdecl HK_PNM00_ResolveType3Name(void* dest_string, void* node);

void RegisterAioToeNode(void* node, uint32_t cmbs_slot = 0);
void UnregisterAioToeTree(void* root);
// Discriminates "registered with slot 0" from "never registered": slot 0 is a
// valid registration value (non-type-3 leaves register 0), so the bool return
// is the only registered/absent signal. The numeric overload
// LookupRegisteredCmbsSlot keeps its meaning for callers that only need a
// nonzero CMBS slot.
bool LookupAioToeNodeRegistration(const void* node, uint32_t& cmbs_slot);
// FUN_007231E0 (TOENode copy constructor) hook helper: copies this module's
// per-node identity (registration and crew-template lowering) from the source
// node onto the freshly allocated destination node, root and every recursive
// child alike (the native recursion re-enters the copy constructor per child).
// Runs before FUN_007238C0 initializes the clone, so the pool selector sees the
// source's registered CMBS slot. dst == src and an unregistered source are
// no-ops; a recycled destination address is cleared first so a stale identity
// can never survive. Returns true when the destination now carries identity.
bool PropagateAioToeIdentityOnClone(const void* dst_node, const void* src_node);

// Tier (G5) for a type-4 leaf, resolved exactly as the native constructor's
// callers do: the merged vehicle row's own availability block at row+0x24BC,
// read through whichever table the merged installer published. vehicle_row must
// already be a resolved table row (native < 180 or an assigned union row); a row
// no table covers answers the conservative native "unrestricted" 7 and says so
// in the log, it is never treated as a valid row.
//
// This is the leaf's own availability tier. It is NOT the Single Vehicles
// compatibility cap that FUN_005C92D0 derives from the host 0x00C15B30 template
// rows; that consumer is not reproduced here (see the vehicle page builder).
uint32_t ResolveVehicleRowTier(uint32_t vehicle_row);

// Availability tier of ONE purchase listing's own source records.
//
// Source selector 0x005CF6C0 returns `entry+0x8`, i.e. that listing's dated
// array, and the G4 tail (0x00588C60..0x00588CAA) scans it with the same rules
// the host uses: first record `year == 0` (or an empty area) answers 7, the scan
// stops at a year-0 sentinel or when the context is earlier than the record
// (month comparison inclusive) and the last reached tier wins. The only
// difference between the two axes is capacity: the source block holds 11 records
// (0x00588C9C CMP EDX,0xB) and the host block 2 (0x00582F70 CMP EDX,0x2), so the
// limit is a parameter here, never a constant of the scan.
//
// The month/year pair is an explicit argument: the source task takes it from its
// caller (0x00588AD1 / 0x00588C8D) and the host from its scenario context, so a
// caller that has no context must NOT pass a made-up pair -- it refuses instead.
// A list whose first record has year == 0 answers 7 without consulting the pair.
uint32_t ResolveSourceListingTier(const AvailabilityRecord* records, size_t record_count,
                                  uint32_t month, uint32_t year);

// The date pair the availability scans currently use. `available` is false when
// the host scenario context is missing, in which case the scans fall back to
// (month 0, year 1) and the caller should say so in its own log line: the
// fallback makes a `{0,1,7}` record read as 7 while a real context with
// year 0 would answer 0.
void GetPurchaseDateContext(uint32_t* month, uint32_t* year, bool* available);

// Outcome of the two stage-c gates that sit between the row bound and G4
// (0x005833B1 G2 / 0x005833C4 G3), reproduced for Single Vehicles leaves.
enum class VehicleRowGate : uint8_t {
    Ok = 0,             // both gates passed
    NoRowImage,         // row not inside the table that is currently live (G1)
    AvailabilityEmpty,  // G2: the row's +0xF4 slot is zero
    ConditionRefused,   // G3: FUN_00640EA0(row +0xF0) answered false, or the host
                        // gate function is unavailable (fail closed)
};

// Evaluate G2 and G3 for one resolved vehicle row, reading the same row image
// G5 reads (the merged union table when installed, otherwise the native
// 0x00C63610 table, bounded by that table's own row count).
//
// ABI, verified from the call site and the callee's own prologue/epilogue:
//   0x005833B7 CMP dword [ECX + 0xC63704],0     ; G2, row +0xF4, zero ⇒ skip
//   0x005833C4 MOV ECX,[ECX + 0xC63700]         ; G3, row +0xF0 becomes `this`
//   0x005833CA CALL 0x00640EA0                  ; no push, no add esp after
//   0x00640EC7 MOV ESI,ECX                      ; callee reads the value from ECX
//   0x00640F3C RET                              ; no stack arguments
// ⇒ __thiscall, single ECX argument, 1-byte AL result.
VehicleRowGate ResolveVehicleRowGate(uint32_t vehicle_row);

// Construct one Single Vehicles (mode 2) type-4 leaf exactly like the native
// stage-c builder at 0x0058343E..0x00583557: a 0x128 block from the host
// operator new, the leaf vtable, the resolved union vehicle row in +0x0C, the
// host cell keys in +0x10/+0x14, the selector-safe crew index in +0x18/+0x1C
// (with the merged row registered for the late lowering) and the tier in +0x114.
// The node is identity-registered before it is returned, so a caller may publish
// it immediately. Returns null when the host allocator, the identity hook or the
// lowering registration is unavailable; the caller then frees nothing and
// publishes nothing.
void* BuildSingleVehicleLeaf(uint32_t vehicle_union_row, uint32_t crew_union_row,
                             uint32_t host_nation, uint32_t host_category, uint32_t tier);

// Construct one Specialist Teams (mode 1) type-6 leaf on the host heap, run
// native FUN_00725DF0 + FUN_00640970 condition qualification, and register the
// TOENode identity (even when host_label_name_index == 0). Returns null if
// cleanup hook is inactive, qualification fails, or allocation fails.
void* BuildSpecialistTeamLeaf(uint32_t crew_union_row, uint32_t host_nation,
                              uint32_t host_category, uint32_t host_label_name_index,
                              uint32_t tier, uint32_t flag);

uint32_t ResolveFormationRarityForDate(const ShadowFormation* sf, uint32_t month, uint32_t year);

// Step 3: Runtime battle entity provenance registry (Formation, Vehicle, Team, Soldier, Squad).
// Registration is gated per entity class on active destructor + CombatWorld::~CombatWorld cleanup hooks.
enum class RuntimeEntityKind : uint8_t {
    Formation = 1,
    Vehicle = 2,
    Team = 3,
    Soldier = 4,
    Squad = 5,
    Support = 6,
};

struct RuntimeEntityProvenance {
    RuntimeEntityKind kind = RuntimeEntityKind::Formation;
    uint32_t table_row = 0;         // Formation virtual_slot/row; Vehicle/Team/Squad/Appearance union_row
    uint32_t secondary_row = 0;     // Soldier: crew_definition_union_row; otherwise 0
    uint32_t wire_token = 0;
    bool has_table_provenance = false;
    std::string logical_pack_id;
    std::string pack_scope;
    std::string source_title;
    uint32_t source_id = 0;
    bool has_source_nation = false;
    uint32_t source_nation = 0;
    uint32_t asset_profile_id = 0;  // 1-based committed SourceNationAssetProfile ID (0 = missing/unset)
    void* team_ptr = nullptr;       // Soldier: live Team* (+0x388) across Split/Recombine FUN_006B3B20
};

void RegisterRuntimeFormation(void* formation, uint32_t virtual_slot);
void RegisterRuntimeVehicle(void* vehicle, uint32_t vehicle_union_row);
void RegisterRuntimeTeam(void* team, uint32_t crew_template_union_row);
void RegisterRuntimeSoldier(void* soldier, uint32_t crew_definition_union_row,
                            uint32_t appearance_union_row, void* team_ptr = nullptr);
void RebindRuntimeSoldierTeam(void* soldier, void* new_team);
void RegisterRuntimeSquad(void* squad, uint32_t squad_union_row);
void UnregisterRuntimeEntity(RuntimeEntityKind kind, void* entity);
void UnregisterRuntimeActor(void* actor);
void ResetRuntimeEntityProvenance();
bool LookupRuntimeEntityProvenance(RuntimeEntityKind kind, const void* entity, RuntimeEntityProvenance& out);
// Scalar-only hot-path queries (zero std::string copies).
bool LookupRuntimeEntityAssetRoute(RuntimeEntityKind kind, const void* entity, RuntimeAssetRouteInfo& out);
bool LookupSoldierAssetRouteWithTeamFallback(const void* soldier_entity, RuntimeAssetRouteInfo& out);
size_t GetRuntimeEntityProvenanceCount(RuntimeEntityKind kind);

// Step 4: UnitView side-table texture cache, data-driven asset resolvers, and fault accounting.
void ResetUnitViewImageCache();
size_t GetUnitViewImageCacheCount();
uint64_t GetStep4MissingConfigFaultCount();
void ResetStep4MissingConfigFaultCount();
AssetRouteOutcome ResolveStep4PortraitRoute(const void* team_entity, uint32_t host_category,
                                            const std::string*& out_resource_name);
AssetRouteOutcome ResolveStep4RankRoute(const void* soldier_entity, uint32_t rank_index,
                                        const std::string*& out_resource_name);
AssetRouteOutcome ResolveStep4BranchRoute(const void* team_entity, uint32_t host_category,
                                          const std::string*& out_resource_name);
AssetRouteOutcome ResolveStep4SoldierNameLanguage(const void* soldier_entity, uint32_t& out_lang_id);
AssetRouteOutcome ResolveStep4SoldierVoiceBase(const void* soldier_entity, uint32_t& out_voice_base);
AssetRouteOutcome ResolveStep4SoldierSkinPrefix(const void* soldier_entity, const char*& out_prefix);
AssetRouteOutcome ResolveStep4SoldierSkinTagSlot(const void* soldier_entity, uint32_t& out_slot);

} // namespace aio

#endif // AIO_HOOKS_H
