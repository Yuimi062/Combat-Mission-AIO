#pragma once

// Personnel equipment / source-context registry.
//
// Consumes the pack artifacts that describe a converted soldier's equipment
// (native aliases, per-template consumer-field projections, SoldierAmmo request
// translations) and the crew-template slot identities, and exposes them to the
// native soldier weapon-construction hooks (HK-WPN-15A/15B).
//
// Identity domains (must not be mixed):
//   * host SoldierTemplate row index      -> Soldier+0x358, indexes 0x00C52D80
//     (24-byte rows; +0x10 = Table A class id, +0x14 = Table B class id)
//   * Table A / Table B class row offsets -> byte offsets into 0x00B272C4 /
//     0x00B23EC4, produced by multiplying the template's class id by 0x38/0x40
//   * smallarm id                        -> Table B row +0x18 (the 0x00B23EDC
//     operand), indexes 0x00C12390
//   * support weapon id                  -> Table A row +0x30, indexes the
//     class-3 profile rows at 0x00ADDBE0 (view 0x00ADDCC4 = row +0xE4, 11
//     native rows); converted profiles are appended by MortarProfileUnion and
//     a source id is resolved through it rather than numbered by hand
//   * Ammo request packet id             -> Table B row +0x00/+0x08/+0x10 pairs
//     (row base 0x00B23EC4, stride 0x40, 208 native rows)
//   * source crew-template id            -> source crew-template table row
// The registry never stores a weapon id in a template-index key or vice versa.
// Aliases and Ammo request bindings are scoped to a source_title: source ids
// from two titles are different domains even when the numbers coincide.

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <tuple>
#include <unordered_map>
#include <vector>

// PERSONNEL_PRIVATE_UNION_ROW_LIMIT is defined once in shadow_table.h, before
// the personnel name-view row limit that also uses it. The host-id range
// checks below consume the same private-union row domain.
#include "shadow_table.h"

namespace aio {

// Native row counts used only for range checks on declared host ids.
// Crew-definition rows: 815 native rows at 0x00C52D80, stride 0x18. Converted
// crew-definition rows are appended after them by the personnel union; a
// private union index is a member of the same consumer index domain. The
// private-union row limit itself is defined once in shadow_table.h.
constexpr uint32_t PERSONNEL_NATIVE_TEMPLATE_ROWS = 815;   // 0x00C52D80, stride 24
constexpr uint32_t PERSONNEL_TEMPLATE_ROW_LIMIT =
    PERSONNEL_NATIVE_TEMPLATE_ROWS + PERSONNEL_PRIVATE_UNION_ROW_LIMIT;
constexpr uint32_t PERSONNEL_NATIVE_SMALLARM_ROWS = 31;    // 0x00C12390, stride 0x1CC
// Registration-time bound before the smallarm union is prepared. It accepts
// the whole private union domain; runtime validation uses the prepared entry
// count (SetSmallarmRowLimit) so an id with no real row still fails.
constexpr uint32_t PERSONNEL_SMALLARM_INDEX_LIMIT =
    PERSONNEL_NATIVE_SMALLARM_ROWS + PERSONNEL_PRIVATE_UNION_ROW_LIMIT;
// Support weapon id -> D38 payload +0x30; the value indexes the class-3 profile
// row array (row base 0x00ADDBE0, stride 0x150; the 0x00ADDCC4 "support view"
// is that row's +0xE4).  The array extent is 11 rows: both native key scans end
// at 0x00ADEA54 = row0 + 4 + 11*0x150 and the next structure starts at
// 0x00ADEA50, and a decoded-instruction scan of the program finds no operand
// displacement past 0x11C inside a row.  The earlier "45-row support table"
// figure carried no table-extent evidence and names rows that are other
// structures, so an untagged host support id above 10 is refused here.
// Converted profiles are appended from row 11 by MortarProfileUnion; a pack
// targets one by declaring the SOURCE id (support_weapon_is_source_id) and the
// runtime resolves it to that union row, never by guessing a union row number.
constexpr uint32_t PERSONNEL_NATIVE_SUPPORT_ROWS = 11;     // 0x00ADDBE0, stride 0x150
// Host D40/class-B table: base 0x00B23EC4, stride 0x40, and 0x00B23EC4 +
// 208 * 0x40 = 0x00B272C4, which is exactly the weapon-set (class-A) table base.
// Converted private D40 rows are appended after 208 by the personnel union, so
// the consumer index domain is 0..207 (native) + 208..208+N-1 (private).
constexpr uint32_t PERSONNEL_NATIVE_CLASS_B_ROWS = 208;    // 0x00B23EC4..0x00B272C4
// D38 (weapon-set) table: physical base 0x00B272C0, stride 0x38, rows
// [u32 id][0x34 payload]; consumer base 0x00B272C4. The table extent is fixed
// by 0xB272C0 + 402*0x38 = 0xB2CAB0, the zero sentinel dword; the independent
// float array begins at 0xB2CAB4. Valid native indices are 0..401; private
// rows are appended from union row 402. The old 401-row figure was the
// converter's enumerated index maximum, not the table extent.
constexpr uint32_t PERSONNEL_NATIVE_CLASS_A_ROWS = 402;    // 0x00B272C0 + 402*0x38 = 0x00B2CAB0

enum class PersonnelEquipmentResolution : uint8_t {
    NativeSoldier = 0,             // no converted identity: native value replayed
    DeclaredOverride = 1,          // pack declared a host weapon id for this template+slot
    DeclaredSourceAlias = 2,       // pack declared a source id; approved alias applied
    ConvertedNoDeclaration = 3,    // converted slot seen, pack declared no equipment
    InvalidDeclaration = 4         // declaration failed validation; native value replayed
};

const char* PersonnelEquipmentResolutionName(PersonnelEquipmentResolution value);

struct PersonnelTemplateEquipment {
    uint32_t host_template_index = 0;      // Soldier+0x358 domain, < 815
    std::string source_title;              // e.g. "CMBS"
    uint32_t source_template_id = 0;       // source soldier-template identity
    uint32_t source_d40_id = 0;            // source weapon_definition_40 identity (0 = unknown)
    bool has_smallarm = false;             // Table B row +0x18 target value declared
    uint32_t smallarm_id = 0;              // host smallarm id (1..30)
    bool smallarm_is_source_id = false;    // value is a source id to resolve through the alias map
    bool has_support_weapon = false;       // Table A row +0x30 target value declared
    uint32_t support_weapon_id = 0;        // host support-weapon id (< 45)
    bool support_weapon_is_source_id = false;
    bool has_ammo_request = false;         // at least one Table B row pair declared
    // The historical single-pair view: slot 0 when the row declares it.
    uint32_t ammo_request_slot = 0;        // 0..2 (the constructor loop reads three pairs)
    uint32_t ammo_packet_id = 0;           // host Ammo table id
    uint32_t ammo_base_count = 0;
    // Every declared pair, indexed by the constructor's window slot. The
    // native class row carries three of them, so a row that declares slot 1 or 2
    // is checked and installed through this array, not through the slot-0 view.
    uint32_t ammo_request_count = 0;       // 0..3 resolved pairs
    uint32_t ammo_request_slots[3] = {0, 0, 0};   // host Ammo id per slot
    uint32_t ammo_base_counts[3] = {0, 0, 0};     // declared count per slot
    bool ammo_packet_is_source_id = false; // true when the value must pass through the Ammo alias
};

struct PersonnelAmmoRequestBinding {
    std::string source_title;
    uint32_t source_template_id = 0;
    uint32_t source_d40_id = 0;
    uint32_t source_d38_id = 0;
    uint32_t request_slot = 0;
    uint32_t source_packet_id = 0;
    uint32_t base_count = 0;
    uint32_t host_ammo_id = 0;
    uint32_t terminal_source_ammo_id = 0;
    std::string status;                    // HOST_RESOLVED / AMMO_CROSSWALK_BLOCKED / ...
};

struct CrewSlotIdentity {
    std::string source_title;
    uint32_t source_crew_template_id = 0;
    uint32_t source_slot_index = 0;
    uint32_t source_crew_definition_row = 0;   // source SoldierTemplate identity
    uint32_t host_template_index = 0;          // merged row's +0x18 slot dword0
    uint32_t seat_value = 0;                   // merged row's +0x1C slot dword1
    std::string role_name;
    bool equipment_declared = false;           // producer emitted non-empty equipment words
};

// A D40 +0x18 class value that is NOT a table row but a two-branch conditional
// selector (source class 0x1C): every source consumer draws the shared uniform
// generator and computes class = 0x0F + (uniform < threshold). The host has no
// such branch, so the pack installs both branch rows and writes the default
// branch into the static column; the runtime adapters below re-create the draw
// at each source consumption site:
//   * the per-construction factory call (D40 loader FUN_006AA820 ->
//     FUN_005C4D40, host FUN_006a2c10 -> FUN_005BEA30), which applies the
//     caller quality step;
//   * the three non-construction consumers (inventory FUN_006BD420, weapon
//     parameters FUN_006BD830, availability FUN_0063AFE0; host FUN_006b5320,
//     FUN_006b5680, FUN_006338b0/FUN_00633c60), which use the base threshold.
//
// Draw order matches the source and is not doubled: the source factory draws
// for the selector, then draws again at the availability gate for the chosen
// row (consumer gate +0x04 == 0). The host factory draws at that gate, so the
// adapter draw followed by the host factory draw reproduces the source's two
// draws in the same order.
//
// Threshold: FUN_005C4D40 receives the quality step as stack argument 3. The
// caller FUN_006AA820 passes the D40 consumer's arg2, which the caller of both
// title builds supplies from the same construction descriptor field (host
// FUN_0069E780 -> FUN_006a2c10(param_5[8], param_5[7], ...); source
// FUN_006A6070 -> FUN_006A6330 -> FUN_006AA820(param_5[8], param_5[7], ...)).
// FUN_005C4D40 uses it as: threshold = 0.25f when the value is >= 5
// (unsigned), else 0.25f + (value - 2) * 0.05f. The value is per construction,
// never a constant.
struct PersonnelConditionalSmallarmSelector {
    std::string source_title;
    uint32_t selector_class_id = 0;            // 0x1C
    std::vector<uint32_t> source_d40_ids;      // producer identity (diagnostics)
    std::vector<uint32_t> d40_union_rows;      // prepared D40 union rows carrying the selector
    uint32_t default_branch_row = 0;           // uniform >= threshold (source class 0x0F)
    uint32_t alternate_branch_row = 0;         // uniform <  threshold (source class 0x10)
    uint32_t default_branch_source_id = 0;
    uint32_t alternate_branch_source_id = 0;
    float threshold = 0.25f;                   // base threshold at quality step 2
    float threshold_step = 0.05f;
    uint32_t threshold_step_caller_bound = 5;
};

// One pack-declared selector in source identity terms. The loader fills this
// from data/smallarm_union.json#/conditional_smallarm_selectors; the registry
// resolves the source ids to the prepared union rows this load actually
// assigned, so no producer-local union row number is trusted.
struct PersonnelConditionalSelectorSource {
    std::string source_title;
    std::string pack_scope;
    uint32_t selector_class_id = 0;
    std::vector<uint32_t> source_d40_ids;
    std::vector<uint32_t> branch_source_smallarm_ids;
    uint32_t default_branch_source_smallarm_id = 0;
    uint32_t alternate_branch_source_smallarm_id = 0;
    float threshold = 0.0f;
    float threshold_step = 0.0f;
    uint32_t threshold_step_caller_bound = 0;
};

class PersonnelEquipmentRegistry {
public:
    static PersonnelEquipmentRegistry& Instance();

    void Clear();

    // Registration. Every call validates structural identity and range; a
    // rejected registration records the reason and makes the pack load fail.
    bool AddSmallArmAlias(const std::string& source_title, uint32_t source_id,
                          uint32_t host_id, const char* evidence);
    bool AddAmmoAlias(const std::string& source_title, uint32_t source_id,
                      uint32_t host_id, const char* evidence);
    bool AddCrewSlotIdentity(const CrewSlotIdentity& identity);
    bool AddTemplateEquipment(const PersonnelTemplateEquipment& equipment);
    bool AddAmmoRequestBinding(const PersonnelAmmoRequestBinding& binding);

    // Conditional D40 class selectors (source class 0x1C). Registration happens
    // at pack load; the uniform source is installed by Hooks once the host
    // module base is known. Evaluation is refused (never silently falls back to
    // the static default) when no uniform source has been installed.
    bool AddConditionalSmallarmSelector(const PersonnelConditionalSmallarmSelector& selector);

    // Load-time staging and resolution. The loader records every private D40
    // row's (source_d40_id -> pack-local descriptor ordinal) while reading
    // private_personnel_d40_crew_rows.json, stages the pack's source-domain
    // selector declarations from smallarm_union.json, and calls the resolve
    // step after SetSmallarmRowLimit / PreparePersonnel*UnionRows. Resolution
    // uses the existing D40 ordinal resolver and the smallarm source-id
    // resolver, so a producer-local union row number is never trusted.
    bool StageD40SourceIdentity(const std::string& source_title, uint32_t source_d40_id,
                                uint32_t descriptor_ordinal);
    bool StageD40SourceIdentityInPack(const std::string& pack_scope,
                                      const std::string& source_title,
                                      uint32_t source_d40_id,
                                      uint32_t descriptor_ordinal);
    bool StageConditionalSmallarmSelectorSource(
        const PersonnelConditionalSelectorSource& source);
    bool ResolveStagedConditionalSmallarmSelectors();

    // Installed by Hooks::Init: draws the host's own uniform generator
    // (FUN_0074C2A0) and returns the raw float bits in XMM0.
    void SetSmallarmUniformSource(uint32_t (__cdecl* draw)(void* context), void* context);
    bool HasSmallarmUniformSource() const { return m_uniform_draw != nullptr; }

    // True when this prepared D40 union row's column value is the selector.
    bool IsConditionalSmallarmRow(uint32_t d40_union_row) const;
    // Draws the native uniform once and resolves the branch row using the
    // source's per-construction quality parameter. Returns false (and leaves
    // out_row = 0) when the selector is unknown or the uniform source is
    // absent; the caller must then treat the construction as unselectable
    // instead of writing a static default.
    bool SelectConditionalSmallarm(uint32_t d40_union_row, uint32_t caller_quality,
                                   uint32_t& out_row, uint32_t& out_uniform_bits) const;

    // The three non-construction source consumers of the same D40 +0x18 class
    // field resolve 0x1C with the shared generator at the BASE threshold (0.25,
    // no caller quality step): FUN_006BD420 (inventory aggregation),
    // FUN_006BD830 (weapon parameters) and FUN_0063AFE0 (availability). Their
    // host counterparts read the same column but have no 0x1C branch, so a
    // consumer adapter must resolve the registered selector instead of replaying
    // the pack-time static default.
    enum class ConditionalConsumerResolution {
        NotSelector,  // not a registered selector: replay the live static column
        Resolved,     // out_row is the branch row, or 0 when the source row gate closed
    };
    // `d40_class_offset` is the consumer's D40 row byte offset (row * 0x40), the
    // value the native instruction indexes with. Exactly one generator draw is
    // consumed for a registered selector; a non-selector row consumes none and
    // must be replayed by the caller. A missing uniform source refuses with
    // out_row = 0 (never the static default), matching the construction rule.
    ConditionalConsumerResolution ResolveConditionalConsumerClass(
        uint32_t d40_class_offset, uint32_t& out_row) const;

    size_t conditional_selector_count() const { return m_conditional_selectors.size(); }
    size_t conditional_selector_row_count() const { return m_conditional_row_to_selector.size(); }
    // Hooks assert these after a run: both branches must be reachable and no
    // selection may have happened without a native uniform draw.
    uint32_t conditional_default_selections() const { return m_conditional_default_selections; }
    uint32_t conditional_alternate_selections() const { return m_conditional_alternate_selections; }
    uint32_t conditional_uniform_missing_refusals() const {
        return m_conditional_uniform_missing_refusals;
    }
    // Consumer-path counters (inventory/parameter/availability adapters).
    uint32_t conditional_consumer_draws() const { return m_conditional_consumer_draws; }
    uint32_t conditional_consumer_default_selections() const {
        return m_conditional_consumer_default_selections;
    }
    uint32_t conditional_consumer_alternate_selections() const {
        return m_conditional_consumer_alternate_selections;
    }
    uint32_t conditional_consumer_gate_closed() const {
        return m_conditional_consumer_gate_closed;
    }
    uint32_t conditional_consumer_uniform_missing_refusals() const {
        return m_conditional_consumer_uniform_missing_refusals;
    }

    // The smallarm union grows the valid host row index domain from the native
    // 1..30 to 1..limit-1. The loader sets this after preparing the union.
    void SetSmallarmRowLimit(uint32_t limit) {
        if (limit >= PERSONNEL_NATIVE_SMALLARM_ROWS) m_smallarm_row_limit = limit;
    }
    uint32_t SmallarmRowLimit() const { return m_smallarm_row_limit; }

    // Alias lookups (0 when no approved alias exists for that title).
    uint32_t MapSmallArm(const std::string& source_title, uint32_t source_id) const;
    uint32_t MapAmmo(const std::string& source_title, uint32_t source_id) const;

    // Crew-slot identity for a converted soldier's host template row. Several
    // source crew templates may legitimately merge onto the SAME host row (the
    // converted slots reuse content-equal native crew-definition rows), so this
    // returns the first registered identity and CrewSlotSharingCount() tells the
    // caller whether the row is ambiguous.
    const CrewSlotIdentity* FindCrewSlot(uint32_t host_template_index) const;
    size_t CrewSlotSharingCount(uint32_t host_template_index) const;
    // Provenance of the converted crew slots registered on one host template row.
    enum class CrewSlotSourceProvenance {
        // No converted slot registered on the row. The row may still carry a
        // declaration (the native registration path), but no source identity is
        // attested for it.
        NativeUnbound,
        // Every converted slot on the row names the declared pack and the
        // declared source soldier-template row.
        AttestedSharedRow,
        // A converted slot names another pack or another source row; the
        // declaration cannot be attributed from the row index alone.
        SourceMismatch,
    };
    // Single-pass, allocation-free attestation that this host row may carry
    // `equipment`-style declarations: every converted slot registered on the row
    // must name `source_title` and `expected_source_id` (the declaration's own
    // source soldier-template row). Sharing alone is not evidence: a row shared
    // by slots from source row 83 must not accept a declaration for row 86.
    // `sharers` always receives the real registered identity count (0 when none)
    // and is never rewritten, so a shared row keeps reporting its true sharing.
    CrewSlotSourceProvenance AttestCrewSlotSource(const std::string& source_title,
                                                  uint32_t host_template_index,
                                                  uint32_t expected_source_id,
                                                  size_t& sharers) const;
    const PersonnelTemplateEquipment* FindTemplate(uint32_t host_template_index) const;
    const PersonnelAmmoRequestBinding* FindAmmoRequest(const std::string& source_title,
                                                       uint32_t source_template_id,
                                                       uint32_t source_d40_id,
                                                       uint32_t request_slot) const;

    // Native consumer entry points, called from HK-WPN-15A/15B with the values
    // the native instruction at the hook site would have loaded.
    bool ResolveSmallArm(uint32_t host_template_index, uint32_t native_id,
                         uint32_t& out_weapon_id,
                         PersonnelEquipmentResolution& resolution) const;
    bool ResolveSupportWeapon(uint32_t host_template_index, uint32_t native_id,
                              uint32_t& out_weapon_id,
                              PersonnelEquipmentResolution& resolution) const;

    size_t smallarm_alias_count() const { return m_smallarm_aliases.size(); }
    size_t ammo_alias_count() const { return m_ammo_aliases.size(); }
    size_t crew_slot_count() const {
        size_t total = 0;
        for (const auto& entry : m_crew_slots) total += entry.second.size();
        return total;
    }
    size_t template_count() const { return m_templates.size(); }
    size_t ammo_request_count() const { return m_ammo_requests.size(); }
    size_t crew_slots_with_declared_equipment() const { return m_crew_slots_with_equipment; }

    const std::string& LastError() const { return m_last_error; }

private:
    PersonnelEquipmentRegistry() = default;

    bool Fail(const std::string& reason);

    using TitleId = std::pair<std::string, uint32_t>;
    using RequestKey = std::tuple<std::string, uint32_t, uint32_t, uint32_t>;

    std::map<TitleId, uint32_t> m_smallarm_aliases;
    std::map<TitleId, uint32_t> m_ammo_aliases;
    std::unordered_map<uint32_t, std::vector<CrewSlotIdentity>> m_crew_slots;
    std::unordered_map<uint32_t, PersonnelTemplateEquipment> m_templates;
    std::map<RequestKey, PersonnelAmmoRequestBinding> m_ammo_requests;
    std::vector<PersonnelConditionalSmallarmSelector> m_conditional_selectors;
    // Prepared D40 union row -> index into m_conditional_selectors.
    std::unordered_map<uint32_t, size_t> m_conditional_row_to_selector;
    // Pack-declared selectors awaiting resolution, and each pack's source D40
    // identity -> pack-local descriptor ordinal (the existing resolver key).
    std::vector<PersonnelConditionalSelectorSource> m_staged_conditional_sources;
    std::map<std::pair<std::string, uint32_t>, std::vector<uint32_t>>
        m_d40_ordinals_by_source;
    uint32_t (__cdecl* m_uniform_draw)(void* context) = nullptr;
    void* m_uniform_context = nullptr;
    mutable uint32_t m_conditional_default_selections = 0;
    mutable uint32_t m_conditional_alternate_selections = 0;
    mutable uint32_t m_conditional_uniform_missing_refusals = 0;
    mutable uint32_t m_conditional_consumer_draws = 0;
    mutable uint32_t m_conditional_consumer_default_selections = 0;
    mutable uint32_t m_conditional_consumer_alternate_selections = 0;
    mutable uint32_t m_conditional_consumer_gate_closed = 0;
    mutable uint32_t m_conditional_consumer_uniform_missing_refusals = 0;
    size_t m_crew_slots_with_equipment = 0;
    uint32_t m_smallarm_row_limit = PERSONNEL_NATIVE_SMALLARM_ROWS;
    std::string m_last_error;
};

} // namespace aio
