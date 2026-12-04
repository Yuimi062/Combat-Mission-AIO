#include "personnel_equipment.h"

#include "log.h"
#include "station_mortar_union.h"

#include <cstdio>
#include <cstring>

namespace aio {

const char* PersonnelEquipmentResolutionName(PersonnelEquipmentResolution value) {
    switch (value) {
        case PersonnelEquipmentResolution::NativeSoldier: return "native_soldier";
        case PersonnelEquipmentResolution::DeclaredOverride: return "declared_host_override";
        case PersonnelEquipmentResolution::DeclaredSourceAlias: return "declared_source_alias";
        case PersonnelEquipmentResolution::ConvertedNoDeclaration: return "converted_slot_no_declaration";
        case PersonnelEquipmentResolution::InvalidDeclaration: return "invalid_declaration";
    }
    return "unknown";
}

PersonnelEquipmentRegistry& PersonnelEquipmentRegistry::Instance() {
    static PersonnelEquipmentRegistry instance;
    return instance;
}

void PersonnelEquipmentRegistry::Clear() {
    m_smallarm_aliases.clear();
    m_ammo_aliases.clear();
    m_crew_slots.clear();
    m_templates.clear();
    m_ammo_requests.clear();
    m_conditional_selectors.clear();
    m_conditional_row_to_selector.clear();
    m_staged_conditional_sources.clear();
    m_d40_ordinals_by_source.clear();
    m_uniform_draw = nullptr;
    m_uniform_context = nullptr;
    m_conditional_default_selections = 0;
    m_conditional_alternate_selections = 0;
    m_conditional_uniform_missing_refusals = 0;
    m_conditional_consumer_draws = 0;
    m_conditional_consumer_default_selections = 0;
    m_conditional_consumer_alternate_selections = 0;
    m_conditional_consumer_gate_closed = 0;
    m_conditional_consumer_uniform_missing_refusals = 0;
    m_crew_slots_with_equipment = 0;
    // SetSmallarmRowLimit only ever raises this bound and it is written by the
    // loader after the smallarm union is prepared, so a clear that left it
    // alone would let the next load validate declarations against rows the
    // previous load had (see ResolveSmallArm's `value >= m_smallarm_row_limit`
    // check). Reset it together with the aliases it bounds.
    m_smallarm_row_limit = PERSONNEL_NATIVE_SMALLARM_ROWS;
    m_last_error.clear();
}

// ---------------------------------------------------------------------------
// Conditional D40 class selectors (source class 0x1C)
//
// The source resolves 0x1C by drawing the shared uniform generator and taking
// class 0x0F (uniform >= threshold) or 0x10 (uniform < threshold). The host
// factory FUN_005BEA30 has no such branch and treats any value in 1..0x1F as a
// direct table row, so raw 0x1C in a column would silently select native host
// row 28. The pack therefore installs both branch rows, and the prepared D40
// rows that carry the selector are registered here with the two prepared union
// rows; the native hook resolves them with the host's own generator.
// ---------------------------------------------------------------------------
bool PersonnelEquipmentRegistry::AddConditionalSmallarmSelector(
    const PersonnelConditionalSmallarmSelector& selector) {
    if (selector.source_title.empty()) {
        return Fail("conditional smallarm selector has no source title");
    }
    if (selector.selector_class_id != 0x1Cu) {
        return Fail("conditional smallarm selector class " +
                    std::to_string(selector.selector_class_id) +
                    " is not the verified source class 0x1C");
    }
    if (selector.d40_union_rows.empty()) {
        return Fail("conditional smallarm selector names no prepared D40 row");
    }
    if (selector.default_branch_row == 0 || selector.alternate_branch_row == 0 ||
        selector.default_branch_row == selector.alternate_branch_row) {
        return Fail("conditional smallarm selector needs two distinct nonzero branch rows");
    }
    if (selector.default_branch_row >= m_smallarm_row_limit ||
        selector.alternate_branch_row >= m_smallarm_row_limit) {
        return Fail("conditional smallarm branch row is outside the prepared smallarm union");
    }
    // Only the verified rule is supported: class = 0x0F + (uniform < threshold),
    // threshold base 0.25, step 0.05 for quality step < 5, default branch the
    // source class 0x0F and alternate the source class 0x10.
    if (selector.default_branch_source_id != 0x0Fu ||
        selector.alternate_branch_source_id != 0x10u) {
        return Fail("conditional smallarm selector branches are not the verified source "
                    "classes 0x0F/0x10");
    }
    if (selector.threshold != 0.25f || selector.threshold_step != 0.05f ||
        selector.threshold_step_caller_bound != 5) {
        return Fail("conditional smallarm selector threshold rule differs from the verified "
                    "0.25/0.05 rule with caller bound 5");
    }
    for (uint32_t row : selector.d40_union_rows) {
        if (row < PERSONNEL_NATIVE_CLASS_B_ROWS) {
            return Fail("conditional smallarm selector points at a native D40 row; the static "
                        "column of a native row is not a converted selector");
        }
        if (m_conditional_row_to_selector.find(row) != m_conditional_row_to_selector.end()) {
            return Fail("two conditional smallarm selectors claim the same D40 union row");
        }
    }
    const size_t index = m_conditional_selectors.size();
    m_conditional_selectors.push_back(selector);
    for (uint32_t row : selector.d40_union_rows) {
        m_conditional_row_to_selector.emplace(row, index);
    }
    AIO_LOG_INFO("[PersonnelEquipment] Conditional smallarm selector class %u: %zu D40 row(s), "
                 "default row %u, alternate row %u, threshold %.4f (+%.4f below caller %u)",
                 selector.selector_class_id, selector.d40_union_rows.size(),
                 selector.default_branch_row, selector.alternate_branch_row,
                 static_cast<double>(selector.threshold),
                 static_cast<double>(selector.threshold_step),
                 selector.threshold_step_caller_bound);
    return true;
}

void PersonnelEquipmentRegistry::SetSmallarmUniformSource(
    uint32_t (__cdecl* draw)(void* context), void* context) {
    m_uniform_draw = draw;
    m_uniform_context = context;
}

bool PersonnelEquipmentRegistry::IsConditionalSmallarmRow(uint32_t d40_union_row) const {
    return m_conditional_row_to_selector.find(d40_union_row) !=
           m_conditional_row_to_selector.end();
}

bool PersonnelEquipmentRegistry::SelectConditionalSmallarm(uint32_t d40_union_row,
                                                          uint32_t caller_quality,
                                                          uint32_t& out_row,
                                                          uint32_t& out_uniform_bits) const {
    out_row = 0;
    out_uniform_bits = 0;
    const auto it = m_conditional_row_to_selector.find(d40_union_row);
    if (it == m_conditional_row_to_selector.end()) return false;
    if (m_uniform_draw == nullptr) {
        // No host generator installed: refuse instead of replaying the static
        // default branch, which would report a randomised weapon as fixed.
        ++m_conditional_uniform_missing_refusals;
        AIO_LOG_ERROR("[PersonnelEquipment] Conditional D40 row %u was selected but no native "
                      "uniform source is installed", d40_union_row);
        return false;
    }
    const PersonnelConditionalSmallarmSelector& selector =
        m_conditional_selectors[it->second];
    // FUN_005C4D40: the quality step is stack argument 3. `CMP EAX,4 / JA`
    // keeps the base threshold for any unsigned value >= 5; values 0..4 add
    // (value - 2) * 0.05f. The value is read per construction from the same
    // caller frame field the source factory receives, never cached.
    float threshold = selector.threshold;
    if (caller_quality < selector.threshold_step_caller_bound) {
        const int32_t step = static_cast<int32_t>(caller_quality) - 2;
        threshold += static_cast<float>(step) * selector.threshold_step;
    }
    const uint32_t bits = m_uniform_draw(m_uniform_context);
    out_uniform_bits = bits;
    float uniform = 0.0f;
    // The native generator returns the uniform in XMM0; the thunk reports the
    // raw bit pattern so this translation unit never needs x87/SSE ABI details.
    std::memcpy(&uniform, &bits, sizeof(uniform));
    const bool alternate = uniform < threshold;
    out_row = alternate ? selector.alternate_branch_row : selector.default_branch_row;
    if (alternate) {
        ++m_conditional_alternate_selections;
    } else {
        ++m_conditional_default_selections;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Consumer-path conditional class resolution (inventory / weapon parameters /
// availability)
//
// Unlike the construction factory (FUN_005C4D40, which applies the caller's
// quality step), the other three source consumers of the same D40 +0x18 class
// field draw the shared generator at the base constant 0.00BAEA18 = 0.25f:
//   * FUN_006BD420 @0x006BD6D3..0x006BD771 (inventory aggregation)
//   * FUN_006BD830 @0x006BDAC1..0x006BDAEE (weapon parameter consumer)
//   * FUN_0063AFE0 @0x0063B112..0x0063B13F (availability/category check)
// Each then keeps the resolved class only when the smallarm row's consumer-view
// +0x04 dword and +0x15C byte are both zero (otherwise the class becomes 0 and
// the path skips). The host counterparts (FUN_006b5320, FUN_006b5680,
// FUN_006338b0/FUN_00633c60) have no 0x1C branch, so the consumer adapter calls
// this before replaying the pack-time static column. Exactly one draw is
// consumed per registered selector; non-selector rows consume none.
// ---------------------------------------------------------------------------
PersonnelEquipmentRegistry::ConditionalConsumerResolution
PersonnelEquipmentRegistry::ResolveConditionalConsumerClass(uint32_t d40_class_offset,
                                                           uint32_t& out_row) const {
    out_row = 0;
    if ((d40_class_offset % static_cast<uint32_t>(PERSONNEL_D40_STRIDE)) != 0) {
        return ConditionalConsumerResolution::NotSelector;
    }
    const uint32_t d40_row =
        d40_class_offset / static_cast<uint32_t>(PERSONNEL_D40_STRIDE);
    const auto it = m_conditional_row_to_selector.find(d40_row);
    if (it == m_conditional_row_to_selector.end()) {
        return ConditionalConsumerResolution::NotSelector;
    }
    const PersonnelConditionalSmallarmSelector& selector =
        m_conditional_selectors[it->second];
    if (m_uniform_draw == nullptr) {
        // No host generator installed: refuse instead of replaying the static
        // default branch, which would report a randomised weapon as fixed.
        ++m_conditional_consumer_uniform_missing_refusals;
        AIO_LOG_ERROR("[PersonnelEquipment] conditional consumer read D40 row %u but no native "
                      "uniform source is installed", d40_row);
        return ConditionalConsumerResolution::Resolved;
    }
    const uint32_t bits = m_uniform_draw(m_uniform_context);
    ++m_conditional_consumer_draws;
    float uniform = 0.0f;
    std::memcpy(&uniform, &bits, sizeof(uniform));
    const bool alternate = uniform < selector.threshold;
    const uint32_t branch =
        alternate ? selector.alternate_branch_row : selector.default_branch_row;
    if (alternate) {
        ++m_conditional_consumer_alternate_selections;
    } else {
        ++m_conditional_consumer_default_selections;
    }
    // Physical row base returned by ShadowTable is 0x20 bytes before the
    // consumer view the source gate reads: view +0x04 = physical +0x24 and
    // view +0x15C = physical +0x17C.
    constexpr size_t kSmallarmConsumerGateDwordOffset = 0x24;
    constexpr size_t kSmallarmConsumerGateByteOffset = 0x17C;
    const uint8_t* row = ShadowTable::Instance().GetPersonnelSmallarmRow(branch);
    uint32_t gate_dword = 0;
    if (row != nullptr) {
        std::memcpy(&gate_dword, row + kSmallarmConsumerGateDwordOffset,
                    sizeof(gate_dword));
    }
    if (row == nullptr || row[kSmallarmConsumerGateByteOffset] != 0 || gate_dword != 0) {
        // Source: a closed row gate turns the class into 0 and the consumer
        // skips the row. The caller must not substitute the static default.
        ++m_conditional_consumer_gate_closed;
        return ConditionalConsumerResolution::Resolved;
    }
    out_row = branch;
    return ConditionalConsumerResolution::Resolved;
}

bool PersonnelEquipmentRegistry::StageD40SourceIdentity(
    const std::string& source_title, uint32_t source_d40_id,
    uint32_t descriptor_ordinal) {
    return StageD40SourceIdentityInPack(source_title, source_title, source_d40_id,
                                        descriptor_ordinal);
}

bool PersonnelEquipmentRegistry::StageD40SourceIdentityInPack(
    const std::string& pack_scope, const std::string& source_title,
    uint32_t source_d40_id, uint32_t descriptor_ordinal) {
    if (source_title.empty()) return Fail("D40 staging has no source_title");
    if (source_d40_id == 0) return Fail("D40 staging has a zero source D40 id");
    const std::string eff_scope = !pack_scope.empty() ? pack_scope : source_title;
    auto& ordinals = m_d40_ordinals_by_source[TitleId{eff_scope, source_d40_id}];
    for (uint32_t ordinal : ordinals) {
        if (ordinal == descriptor_ordinal) return true;
    }
    ordinals.push_back(descriptor_ordinal);
    return true;
}

bool PersonnelEquipmentRegistry::StageConditionalSmallarmSelectorSource(
    const PersonnelConditionalSelectorSource& source) {
    if (source.source_title.empty()) {
        return Fail("conditional selector source has no source title");
    }
    if (source.selector_class_id != 0x1Cu) {
        return Fail("conditional selector source class " +
                    std::to_string(source.selector_class_id) + " is not source class 0x1C");
    }
    if (source.source_d40_ids.empty()) {
        return Fail("conditional selector source names no source D40 id");
    }
    if (source.branch_source_smallarm_ids.size() != 2 ||
        source.default_branch_source_smallarm_id != 0x0Fu ||
        source.alternate_branch_source_smallarm_id != 0x10u) {
        return Fail("conditional selector source branches are not the verified 0x0F/0x10 pair");
    }
    if (source.threshold != 0.25f || source.threshold_step != 0.05f ||
        source.threshold_step_caller_bound != 5) {
        return Fail("conditional selector source threshold rule differs from the verified "
                    "0.25/0.05 rule with caller bound 5");
    }
    m_staged_conditional_sources.push_back(source);
    return true;
}

bool PersonnelEquipmentRegistry::ResolveStagedConditionalSmallarmSelectors() {
    const auto& table = ShadowTable::Instance();
    for (const auto& source : m_staged_conditional_sources) {
        uint32_t default_row = 0;
        uint32_t alternate_row = 0;
        if (!table.ResolvePersonnelSmallarmUnionRowBySourceId(
                source.source_title, source.default_branch_source_smallarm_id, default_row) ||
            !table.ResolvePersonnelSmallarmUnionRowBySourceId(
                source.source_title, source.alternate_branch_source_smallarm_id,
                alternate_row)) {
            return Fail("conditional selector source title " + source.source_title +
                        " has no prepared branch row for source smallarm 0x0F/0x10");
        }
        // A branch row the producer did not mark complete is not consumable:
        // the source row's Ammo/step data would be incomplete. Refuse the pack
        // instead of installing a selector that can draw into a blocked row.
        for (uint32_t branch_source : {source.default_branch_source_smallarm_id,
                                       source.alternate_branch_source_smallarm_id}) {
            bool ready = false;
            if (!table.GetPersonnelSmallarmSourceRowRuntimeReady(
                    source.source_title, branch_source, ready)) {
                return Fail("conditional selector branch source smallarm " +
                            std::to_string(branch_source) +
                            " has no registered source row for " + source.source_title);
            }
            if (!ready) {
                return Fail("conditional selector branch source smallarm " +
                            std::to_string(branch_source) +
                            " is not runtime_ready; the selector stays blocked");
            }
        }
        PersonnelConditionalSmallarmSelector selector;
        selector.source_title = source.source_title;
        selector.selector_class_id = source.selector_class_id;
        selector.source_d40_ids = source.source_d40_ids;
        selector.default_branch_row = default_row;
        selector.alternate_branch_row = alternate_row;
        selector.default_branch_source_id = source.default_branch_source_smallarm_id;
        selector.alternate_branch_source_id = source.alternate_branch_source_smallarm_id;
        selector.threshold = source.threshold;
        selector.threshold_step = source.threshold_step;
        selector.threshold_step_caller_bound = source.threshold_step_caller_bound;
        const std::string eff_scope =
            !source.pack_scope.empty() ? source.pack_scope : source.source_title;
        for (uint32_t d40_source_id : source.source_d40_ids) {
            const auto ordinals =
                m_d40_ordinals_by_source.find(TitleId{eff_scope, d40_source_id});
            if (ordinals == m_d40_ordinals_by_source.end() || ordinals->second.empty()) {
                return Fail("conditional selector source D40 " +
                            std::to_string(d40_source_id) +
                            " has no staged private D40 row identity");
            }
            for (uint32_t ordinal : ordinals->second) {
                uint32_t d40_row = 0;
                if (!table.ResolvePersonnelD40UnionRowInPack(eff_scope, ordinal, d40_row)) {
                    return Fail("conditional selector source D40 " +
                                std::to_string(d40_source_id) + " ordinal " +
                                std::to_string(ordinal) +
                                " has no prepared D40 union row");
                }
                // The prepared row must carry the default branch in its
                // +0x18 column. A different value means the pack wrote a
                // producer-local union row or a non-selector target; refusing
                // here keeps the static column from silently acting as the
                // whole weapon.
                const uint8_t* payload = table.GetPersonnelD40Row(d40_row);
                if (payload == nullptr) {
                    return Fail("conditional selector D40 union row " +
                                std::to_string(d40_row) + " has no payload");
                }
                uint32_t column = 0;
                std::memcpy(&column, payload + 0x18, sizeof(column));
                if (column != default_row) {
                    return Fail("conditional selector D40 union row " +
                                std::to_string(d40_row) + " carries smallarm column " +
                                std::to_string(column) + " instead of the prepared default "
                                "branch row " + std::to_string(default_row));
                }
                bool duplicate = false;
                for (uint32_t existing : selector.d40_union_rows) {
                    if (existing == d40_row) {
                        duplicate = true;
                        break;
                    }
                }
                if (!duplicate) selector.d40_union_rows.push_back(d40_row);
            }
        }
        if (selector.d40_union_rows.empty()) {
            return Fail("conditional selector source title " + source.source_title +
                        " resolved no prepared D40 row");
        }
        if (!AddConditionalSmallarmSelector(selector)) return false;
    }
    const size_t staged = m_staged_conditional_sources.size();
    m_staged_conditional_sources.clear();
    AIO_LOG_INFO("[PersonnelEquipment] resolved %zu staged conditional smallarm selector(s) "
                 "to prepared union rows", staged);
    return true;
}

bool PersonnelEquipmentRegistry::Fail(const std::string& reason) {
    m_last_error = reason;
    AIO_LOG_ERROR("[PersonnelEquipment] %s", reason.c_str());
    return false;
}

bool PersonnelEquipmentRegistry::AddSmallArmAlias(const std::string& source_title,
                                                  uint32_t source_id, uint32_t host_id,
                                                  const char* evidence) {
    if (source_title.empty()) return Fail("smallarm alias has no source_title");
    if (source_id == 0) return Fail("smallarm alias has a zero source id");
    if (host_id == 0 || host_id >= PERSONNEL_SMALLARM_INDEX_LIMIT) {
        return Fail("smallarm alias host id " + std::to_string(host_id) +
                    " is outside the native+private smallarm index domain 1.." +
                    std::to_string(PERSONNEL_SMALLARM_INDEX_LIMIT - 1));
    }
    const TitleId key{source_title, source_id};
    const auto inserted = m_smallarm_aliases.emplace(key, host_id);
    if (!inserted.second) {
        if (inserted.first->second == host_id) return true;
        return Fail("smallarm alias for " + source_title + " source id " +
                    std::to_string(source_id) + " conflicts with an earlier host id " +
                    std::to_string(inserted.first->second));
    }
    AIO_LOG_INFO("[PersonnelEquipment] smallarm alias %s:%u -> native row %u (%s)",
                 source_title.c_str(), source_id, host_id,
                 evidence ? evidence : "no evidence string");
    return true;
}

bool PersonnelEquipmentRegistry::AddAmmoAlias(const std::string& source_title,
                                               uint32_t source_id, uint32_t host_id,
                                               const char* evidence) {
    if (source_title.empty()) return Fail("ammo alias has no source_title");
    if (source_id == 0) return Fail("ammo alias has a zero source id");
    if (host_id == 0) return Fail("ammo alias has a zero host id");
    const TitleId key{source_title, source_id};
    const auto inserted = m_ammo_aliases.emplace(key, host_id);
    if (!inserted.second) {
        if (inserted.first->second == host_id) return true;
        return Fail("ammo alias for " + source_title + " source id " +
                    std::to_string(source_id) + " conflicts with an earlier host id " +
                    std::to_string(inserted.first->second));
    }
    AIO_LOG_INFO("[PersonnelEquipment] ammo alias %s:%u -> native row %u (%s)",
                 source_title.c_str(), source_id, host_id,
                 evidence ? evidence : "no evidence string");
    return true;
}

bool PersonnelEquipmentRegistry::AddCrewSlotIdentity(const CrewSlotIdentity& identity) {
    if (identity.source_title.empty()) return Fail("crew-slot identity has no source_title");
    if (identity.source_crew_template_id == 0) {
        return Fail("crew-slot identity has no source crew-template id");
    }
    if (identity.host_template_index >= PERSONNEL_TEMPLATE_ROW_LIMIT) {
        return Fail("crew-slot host template index " +
                    std::to_string(identity.host_template_index) +
                    " is outside the 815 native + 4096 private-row template union");
    }
    // A host crew-definition row is a shared resource: several converted source
    // templates may legitimately reuse the same content-equal native row. Store
    // every identity, deduplicated by (title, source template row, source slot).
    auto& identities = m_crew_slots[identity.host_template_index];
    for (const auto& prior : identities) {
        if (prior.source_title == identity.source_title &&
            prior.source_crew_template_id == identity.source_crew_template_id &&
            prior.source_slot_index == identity.source_slot_index) {
            return true;
        }
    }
    if (identity.equipment_declared) ++m_crew_slots_with_equipment;
    identities.push_back(identity);
    AIO_LOG_INFO("[PersonnelEquipment] crew slot %s:%u slot %u -> host template row %u "
                 "(source template row %u, seat %u, role '%s', equipment %s, row now shared by %zu "
                 "converted slot(s))",
                 identity.source_title.c_str(), identity.source_crew_template_id,
                 identity.source_slot_index, identity.host_template_index,
                 identity.source_crew_definition_row, identity.seat_value,
                 identity.role_name.c_str(),
                 identity.equipment_declared ? "declared" : "declared_empty",
                 identities.size());
    return true;
}

bool PersonnelEquipmentRegistry::AddTemplateEquipment(const PersonnelTemplateEquipment& equipment) {
    if (equipment.host_template_index >= PERSONNEL_TEMPLATE_ROW_LIMIT) {
        return Fail("equipment binding host template index " +
                    std::to_string(equipment.host_template_index) +
                    " is outside the 815 native + 4096 private-row template union");
    }
    if (equipment.source_title.empty()) return Fail("equipment binding has no source_title");
    if (equipment.source_template_id == 0) return Fail("equipment binding has no source template id");
    // A host template row may be reused by several converted crew slots only
    // when every one of them came from the declared source soldier-template row
    // in the declared pack. The row's equipment is a property of that source
    // row, so the declaration then applies to the shared row without inventing a
    // per-slot override. Sharing alone is never the evidence, and the real
    // sharer count is reported unchanged.
    size_t sharers = 0;
    const CrewSlotSourceProvenance provenance = AttestCrewSlotSource(
        equipment.source_title, equipment.host_template_index,
        equipment.source_template_id, sharers);
    if (provenance == CrewSlotSourceProvenance::SourceMismatch) {
        return Fail("host template row " + std::to_string(equipment.host_template_index) +
                    " is shared by " + std::to_string(sharers) +
                    " converted crew slots that do not all name source row " +
                    std::to_string(equipment.source_template_id) + " of " +
                    equipment.source_title +
                    "; the equipment declaration cannot be attributed from the row alone");
    }
    if (equipment.has_smallarm) {
        if (equipment.smallarm_is_source_id) {
            if (MapSmallArm(equipment.source_title, equipment.smallarm_id) == 0) {
                return Fail("equipment binding declares source smallarm " +
                            std::to_string(equipment.smallarm_id) +
                            " but no approved native alias exists");
            }
        } else if (equipment.smallarm_id == 0 ||
                   equipment.smallarm_id >= PERSONNEL_SMALLARM_INDEX_LIMIT) {
            return Fail("equipment binding smallarm id " + std::to_string(equipment.smallarm_id) +
                        " is outside the native+private smallarm index domain 1.." +
                        std::to_string(PERSONNEL_SMALLARM_INDEX_LIMIT - 1));
        }
    }
    if (equipment.has_support_weapon) {
        if (equipment.support_weapon_id == 0) {
            return Fail("equipment binding declares an empty support weapon id");
        }
        if (equipment.support_weapon_is_source_id) {
            // A source support id names a class-3 profile; the mortar union
            // assigns the union row after every pack is registered, so the
            // runtime resolver is the authority. Registering at load time can
            // only check that the identity is present and well formed.
            if (equipment.support_weapon_id > MORTAR_PROFILE_REFERENCE_MASK) {
                return Fail("equipment binding source support id " +
                            std::to_string(equipment.support_weapon_id) +
                            " is outside the 24-bit class-3 profile reference band");
            }
        } else if (equipment.support_weapon_id >= PERSONNEL_NATIVE_SUPPORT_ROWS) {
            // An untagged id must already be a native class-3 row. A private
            // converted row's number is assigned at runtime and a pack that
            // guessed one would silently select a different profile.
            return Fail("equipment binding support id " +
                        std::to_string(equipment.support_weapon_id) +
                        " is outside the native " +
                        std::to_string(PERSONNEL_NATIVE_SUPPORT_ROWS) +
                        "-row class-3 profile table; a converted profile must be "
                        "declared by its source id");
        }
    }
    if (equipment.ammo_request_count != 0) {
        // Every declared pair is inside the constructor's three-pair window and
        // a source-domain id must have an approved alias; the slot-0 view alone
        // is not enough because the row can declare slot 1 or 2 only.
        for (uint32_t slot = 0; slot < 3; ++slot) {
            const uint32_t packet = equipment.ammo_request_slots[slot];
            const uint32_t count = equipment.ammo_base_counts[slot];
            if (packet == 0 && count == 0) continue;
            if (packet == 0) {
                return Fail("equipment binding declares a base_count for slot " +
                            std::to_string(slot) + " without an Ammo id");
            }
            if (equipment.ammo_packet_is_source_id && MapAmmo(equipment.source_title, packet) == 0) {
                return Fail("equipment binding declares source Ammo packet " +
                            std::to_string(packet) + " in slot " + std::to_string(slot) +
                            " but no approved Ammo alias exists");
            }
        }
    }
    const auto inserted = m_templates.emplace(equipment.host_template_index, equipment);
    if (!inserted.second) {
        return Fail("host template row " + std::to_string(equipment.host_template_index) +
                    " has two equipment bindings");
    }
    AIO_LOG_INFO("[PersonnelEquipment] equipment binding host template row %u <- %s:%u "
                 "(smallarm %s, support %s, ammo %s; %zu converted crew slot(s), %s)",
                 equipment.host_template_index, equipment.source_title.c_str(),
                 equipment.source_template_id,
                 equipment.has_smallarm ? std::to_string(equipment.smallarm_id).c_str() : "none",
                 equipment.has_support_weapon ? std::to_string(equipment.support_weapon_id).c_str() : "none",
                 equipment.has_ammo_request ? std::to_string(equipment.ammo_packet_id).c_str() : "none",
                 sharers,
                 provenance == CrewSlotSourceProvenance::AttestedSharedRow
                     ? "source-attested"
                     : "native-unbound (no converted identity claims a source)");
    return true;
}

bool PersonnelEquipmentRegistry::AddAmmoRequestBinding(const PersonnelAmmoRequestBinding& binding) {
    if (binding.source_title.empty()) return Fail("Ammo request binding has no source_title");
    if (binding.source_template_id == 0) return Fail("Ammo request binding has no source template id");
    if (binding.request_slot > 2) {
        return Fail("Ammo request binding slot " + std::to_string(binding.request_slot) +
                    " is outside the native three-pair window");
    }
    if (binding.status == "HOST_RESOLVED") {
        if (binding.host_ammo_id == 0) {
            return Fail("HOST_RESOLVED Ammo request binding has a zero host ammo id");
        }
        if (binding.source_packet_id != 0) {
            const uint32_t alias = MapAmmo(binding.source_title, binding.source_packet_id);
            if (alias != 0 && alias != binding.host_ammo_id) {
                return Fail("Ammo request binding host id " + std::to_string(binding.host_ammo_id) +
                            " disagrees with the approved alias for source packet " +
                            std::to_string(binding.source_packet_id));
            }
        }
    }
    const RequestKey key{binding.source_title, binding.source_template_id,
                         binding.source_d40_id, binding.request_slot};
    const auto inserted = m_ammo_requests.emplace(key, binding);
    if (!inserted.second) {
        return Fail("duplicate Ammo request binding key for " + binding.source_title +
                    " source template " + std::to_string(binding.source_template_id) + " D40 " +
                    std::to_string(binding.source_d40_id) + " slot " +
                    std::to_string(binding.request_slot));
    }
    return true;
}

uint32_t PersonnelEquipmentRegistry::MapSmallArm(const std::string& source_title,
                                                 uint32_t source_id) const {
    const auto it = m_smallarm_aliases.find(TitleId{source_title, source_id});
    return it == m_smallarm_aliases.end() ? 0 : it->second;
}

uint32_t PersonnelEquipmentRegistry::MapAmmo(const std::string& source_title,
                                             uint32_t source_id) const {
    const auto it = m_ammo_aliases.find(TitleId{source_title, source_id});
    return it == m_ammo_aliases.end() ? 0 : it->second;
}

const CrewSlotIdentity* PersonnelEquipmentRegistry::FindCrewSlot(
    uint32_t host_template_index) const {
    const auto it = m_crew_slots.find(host_template_index);
    if (it == m_crew_slots.end() || it->second.empty()) return nullptr;
    return &it->second.front();
}

size_t PersonnelEquipmentRegistry::CrewSlotSharingCount(uint32_t host_template_index) const {
    const auto it = m_crew_slots.find(host_template_index);
    return it == m_crew_slots.end() ? 0 : it->second.size();
}

PersonnelEquipmentRegistry::CrewSlotSourceProvenance
PersonnelEquipmentRegistry::AttestCrewSlotSource(const std::string& source_title,
                                                uint32_t host_template_index,
                                                uint32_t expected_source_id,
                                                size_t& sharers) const {
    sharers = 0;
    const auto it = m_crew_slots.find(host_template_index);
    if (it == m_crew_slots.end() || it->second.empty()) {
        return CrewSlotSourceProvenance::NativeUnbound;
    }
    sharers = it->second.size();
    if (expected_source_id == 0) return CrewSlotSourceProvenance::SourceMismatch;
    // One pass over the identities already stored for this row; no vector, no
    // copy, no allocation. A row is only attributed when every sharer came from
    // the declaration's own pack and source soldier-template row.
    for (const CrewSlotIdentity& identity : it->second) {
        if (identity.source_title != source_title ||
            identity.source_crew_definition_row != expected_source_id) {
            return CrewSlotSourceProvenance::SourceMismatch;
        }
    }
    return CrewSlotSourceProvenance::AttestedSharedRow;
}

const PersonnelTemplateEquipment* PersonnelEquipmentRegistry::FindTemplate(
    uint32_t host_template_index) const {
    const auto it = m_templates.find(host_template_index);
    return it == m_templates.end() ? nullptr : &it->second;
}

const PersonnelAmmoRequestBinding* PersonnelEquipmentRegistry::FindAmmoRequest(
    const std::string& source_title, uint32_t source_template_id, uint32_t source_d40_id,
    uint32_t request_slot) const {
    const auto it = m_ammo_requests.find(
        RequestKey{source_title, source_template_id, source_d40_id, request_slot});
    return it == m_ammo_requests.end() ? nullptr : &it->second;
}

bool PersonnelEquipmentRegistry::ResolveSmallArm(uint32_t host_template_index, uint32_t native_id,
                                                uint32_t& out_weapon_id,
                                                PersonnelEquipmentResolution& resolution) const {
    out_weapon_id = native_id;
    const PersonnelTemplateEquipment* binding = FindTemplate(host_template_index);
    if (!binding) {
        resolution = FindCrewSlot(host_template_index) != nullptr
                         ? PersonnelEquipmentResolution::ConvertedNoDeclaration
                         : PersonnelEquipmentResolution::NativeSoldier;
        return false;
    }
    if (!binding->has_smallarm) {
        resolution = PersonnelEquipmentResolution::ConvertedNoDeclaration;
        return false;
    }
    uint32_t value = binding->smallarm_id;
    if (binding->smallarm_is_source_id) {
        value = MapSmallArm(binding->source_title, binding->smallarm_id);
        if (value == 0) {
            resolution = PersonnelEquipmentResolution::InvalidDeclaration;
            return false;
        }
        resolution = PersonnelEquipmentResolution::DeclaredSourceAlias;
    } else {
        resolution = PersonnelEquipmentResolution::DeclaredOverride;
    }
    if (value == 0 || value >= m_smallarm_row_limit) {
        resolution = PersonnelEquipmentResolution::InvalidDeclaration;
        return false;
    }
    out_weapon_id = value;
    return true;
}

bool PersonnelEquipmentRegistry::ResolveSupportWeapon(uint32_t host_template_index,
                                                     uint32_t native_id,
                                                     uint32_t& out_weapon_id,
                                                     PersonnelEquipmentResolution& resolution) const {
    out_weapon_id = native_id;
    const PersonnelTemplateEquipment* binding = FindTemplate(host_template_index);
    if (!binding) {
        resolution = FindCrewSlot(host_template_index) != nullptr
                         ? PersonnelEquipmentResolution::ConvertedNoDeclaration
                         : PersonnelEquipmentResolution::NativeSoldier;
        return false;
    }
    if (!binding->has_support_weapon) {
        resolution = PersonnelEquipmentResolution::ConvertedNoDeclaration;
        return false;
    }
    const uint32_t declared = binding->support_weapon_id;
    if (binding->support_weapon_is_source_id) {
        // The pack named the SOURCE class-3 profile; the mortar union owns the
        // identity and returns the union row this load prepared. A source id it
        // does not hold stays invalid: replaying the native value would select a
        // different host profile.
        uint32_t union_row = 0;
        if (!MortarProfileUnion::Instance().ResolveUnionRow(
                binding->source_title, declared, union_row) ||
            union_row == 0) {
            resolution = PersonnelEquipmentResolution::InvalidDeclaration;
            return false;
        }
        out_weapon_id = union_row;
        resolution = PersonnelEquipmentResolution::DeclaredSourceAlias;
        return true;
    }
    if (declared == 0 ||
        (declared >= PERSONNEL_NATIVE_SUPPORT_ROWS &&
         !MortarProfileUnion::Instance().IsPreparedUnionRow(declared))) {
        // An untagged id must be a native row or one of the union rows this load
        // actually prepared; anything else would index a different structure.
        resolution = PersonnelEquipmentResolution::InvalidDeclaration;
        return false;
    }
    out_weapon_id = declared;
    resolution = PersonnelEquipmentResolution::DeclaredOverride;
    return true;
}

} // namespace aio
