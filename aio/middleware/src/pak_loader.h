#pragma once

#ifndef AIO_PAK_LOADER_H
#define AIO_PAK_LOADER_H

#include <stdint.h>
#include <string>
#include <vector>
#include <memory>
#include <utility>
// AvailabilityRecord (0xC stride, shared with the host row block) lives with the
// shadow tables; pak_loader never includes pak_loader back, so there is no cycle.
#include "shadow_table.h"
#include "binary_pack.h"

namespace aio {

// ============================================================================
// Lightweight dependency-free JSON subset parser (MiniJson).
// Designed for manifest.json and aio_packs.json; no third-party dependencies.
// ============================================================================
enum class JsonType {
    Null,
    Bool,
    Number,
    String,
    Array,
    Object
};

class JsonValue {
public:
    JsonType type;
    bool bool_val;
    double num_val;
    std::string str_val;
    std::vector<JsonValue> arr_val;
    std::vector<std::pair<std::string, JsonValue>> obj_val;

    JsonValue() : type(JsonType::Null), bool_val(false), num_val(0.0) {}
    explicit JsonValue(bool v) : type(JsonType::Bool), bool_val(v), num_val(0.0) {}
    explicit JsonValue(double v) : type(JsonType::Number), bool_val(false), num_val(v) {}
    explicit JsonValue(int v) : type(JsonType::Number), bool_val(false), num_val(static_cast<double>(v)) {}
    explicit JsonValue(const std::string& v) : type(JsonType::String), bool_val(false), num_val(0.0), str_val(v) {}
    explicit JsonValue(const char* v) : type(JsonType::String), bool_val(false), num_val(0.0), str_val(v ? v : "") {}

    bool is_null() const { return type == JsonType::Null; }
    bool is_bool() const { return type == JsonType::Bool; }
    bool is_number() const { return type == JsonType::Number; }
    bool is_string() const { return type == JsonType::String; }
    bool is_array() const { return type == JsonType::Array; }
    bool is_object() const { return type == JsonType::Object; }

    const std::string& as_string() const { return str_val; }
    int64_t as_int() const { return static_cast<int64_t>(num_val); }
    uint32_t as_uint32() const { return static_cast<uint32_t>(num_val); }
    double as_double() const { return num_val; }
    bool as_bool() const { return bool_val; }

    size_t size() const {
        if (type == JsonType::Array) return arr_val.size();
        if (type == JsonType::Object) return obj_val.size();
        return 0;
    }

    bool contains(const std::string& key) const {
        if (type != JsonType::Object) return false;
        for (const auto& kv : obj_val) {
            if (kv.first == key) return true;
        }
        return false;
    }

    const JsonValue& operator[](const std::string& key) const;
    const JsonValue& operator[](size_t index) const;

    static bool Parse(const std::string& json_text, JsonValue& out_value,
                      std::string* out_err = nullptr, bool reject_duplicate_keys = true);
};

// ============================================================================
// Content pack loader (PakLoader).
// ============================================================================

struct InstalledPackEntry {
    std::string pack_id;
    std::string pack_version;
    std::string install_path;
    std::string asset_path;
    uint32_t token_start;
    uint32_t token_end;
    bool enabled;
};

struct PackManifest {
    std::string pack_id;
    std::string pack_version;
    std::string db_schema_version;
    std::string target_title;
    std::string target_executable;
    std::string target_version_exact;
    std::string source_title;
    // Control declaration for data/runtime_tables.aio.bin. Absent means the
    // pack is refused; a file at the fixed path is not a fallback.
    bool has_runtime_tables = false;
    std::string runtime_tables_path;
    std::string runtime_tables_format;
    std::string runtime_tables_host_profile;
    std::string runtime_tables_source_title;
    uint32_t runtime_tables_layout_version = 0;
    uint32_t runtime_tables_host_abi = 0;
    // Identity of this installed pack, used as the scope of its pack-local
    // primary-row ordinals. The source title is a resource owner shared by every
    // conversion of that title, so two packs derived from one title would merge
    // their declared 118.. ordinals if the title were the identity. Assigned by
    // the loader from the resolved install directory; empty until then.
    std::string pack_scope;
    std::string runtime_content_status;
    std::string vehicle_definition_status;
    uint32_t token_start;
    uint32_t token_end;
    uint32_t pool_token_base = 0;
    bool has_pool_token_base = false;
    std::vector<std::string> capabilities;
    uint32_t formation_count;
    // Loop-FX record rows this pack contributed (0 when it ships none). The rows
    // themselves live in ShadowTable; this is the count for install diagnostics.
    size_t vehicle_fx_row_count = 0;
    // Private Ammo rows whose shipped +0x14 carries the tagged private
    // descriptor reference band (0x40000000 | descriptor_ordinal). The ordinal
    // is pack-local and resolves through ammo_descriptor_ordinals once every
    // pack is registered; the untagged value stays a native descriptor index.
    struct AmmoDescriptorBinding {
        uint32_t host_ammo_id;
        uint32_t descriptor_ordinal;
    };
    std::vector<AmmoDescriptorBinding> ammo_descriptor_bindings;
    // descriptor_ordinal -> source_descriptor_id for this pack's converted
    // Ammo descriptor rows.
    std::vector<std::pair<uint32_t, uint32_t>> ammo_descriptor_ordinals;
    // Private Ammo rows whose shipped +0x54 carries the tagged private
    // model-view reference band (0x42000000 | source_view_ordinal). The ordinal
    // is pack-local and resolves through the prepared model-view union once
    // every pack is registered; an untagged value must stay a native view index.
    struct AmmoModelViewBinding {
        uint32_t host_ammo_id;
        uint32_t view_ordinal;
    };
    std::vector<AmmoModelViewBinding> ammo_model_view_bindings;
    // ordinal -> source_view_id for this pack's converted model-view rows; the
    // Ammo row's tagged ordinal is pack-local and must resolve through this
    // table, never be used as a union row.
    std::vector<std::pair<uint32_t, uint32_t>> ammo_model_view_ordinals;
    // Private Ammo rows whose shipped +0x58 carries the tagged private
    // counter-category reference band (0x44000000 | pack-local ordinal).
    // The loader scans the Ammo rows this pack contributed and resolves each
    // tagged ordinal through ammo_counter_ordinals; a tagged ordinal the pack
    // does not declare is a load error, never a native index.
    std::vector<uint32_t> ammo_native_row_ids;
    // Declared source identity of each emitted private Ammo row
    // (host_ammo_id, source_ammo_id). The host id and the row's +0x10 token are
    // both conversion-assigned, so neither can recover the source Ammo ordinal;
    // the class-3 mortar resolver therefore binds a profile's source Ammo slot
    // through this declared pair to the row this load registered. A row that
    // declares no source id contributes no mortar binding.
    std::vector<std::pair<uint32_t, uint32_t>> ammo_source_ids;
    // ordinal -> source_category for this pack's converted counter rows.
    std::vector<std::pair<uint32_t, uint32_t>> ammo_counter_ordinals;
    // Converted smallarm rows whose shipped +0x174 carries a tagged private
    // counter reference (0x44000000 | pack-local ordinal). The pack-local
    // ordinal resolves to a source_category through ammo_counter_ordinals and
    // is rewritten to the loader-assigned ordinal after
    // PrepareAmmoCounterPrivateRows; the payload must not install with the
    // pack-local ordinal.
    struct SmallarmCounterBinding {
        uint32_t descriptor_ordinal;
        uint32_t source_category;
    };
    std::vector<SmallarmCounterBinding> smallarm_counter_bindings;
    // Personnel equipment/source-context artifacts (optional).
    uint32_t personnel_equipment_alias_count = 0;
    uint32_t personnel_equipment_template_count = 0;
    // Projection rows the document itself declares unmapped
    // (target_personnel_template_id null with target_personnel_template_status
    // NO_PRIVATE_CREW_ROW). They are retained as source evidence and register
    // nothing; this count keeps the gap visible beside the bindings above.
    uint32_t personnel_equipment_source_only_count = 0;
    // Rows whose host template id is declared but whose smallarm / support /
    // ammo-request fields are all absent. The host row then keeps its native
    // equipment; the count keeps that "declared but empty" state visible.
    uint32_t personnel_equipment_empty_declaration_count = 0;
    // Host Ammo slot declarations (one per row slot) carried by the projection
    // rows. The runtime resolves each declared id against the prepared union;
    // the value is retained as a load-time count only.
    uint32_t personnel_equipment_ammo_slot_count = 0;
    uint32_t personnel_crew_slot_identity_count = 0;
    // Top-level personnel_soldier_ammo_request_bindings entries (source identity
    // plus Ammo alias evidence). This is NOT the number of host Ammo pairs the
    // host cross-check validates; that is personnel_equipment_ammo_slot_count.
    uint32_t personnel_ammo_request_binding_count = 0;
    // Declared SoldierAmmo request slots the producer left without a host id
    // (target_packet_id null). Their slot/count shape is validated and they
    // claim no Ammo row; this count keeps them out of the binding tally.
    uint32_t personnel_ammo_request_unmapped_count = 0;
    // Converted private personnel rows actually registered for installation.
    uint32_t personnel_private_d38_row_count = 0;
    uint32_t personnel_private_smallarm_row_count = 0;
    uint32_t smallarm_material_binding_count = 0;
    uint32_t personnel_private_name_view_row_count = 0;
    uint32_t personnel_private_squad_row_count = 0;
    uint32_t personnel_private_support_selector_row_count = 0;
    uint32_t personnel_private_support_payload_row_count = 0;
    // Type_tag 10 air-support private rows registered from runtime tables
    // kAirSupportAircraft (44), kAirSupportWindow (45) and kAirSupportWeapon (46).
    uint32_t air_private_aircraft_row_count = 0;
    uint32_t air_private_window_row_count = 0;
    uint32_t air_private_weapon_row_count = 0;
    // Type_tag 7/11 identity routes validated from kRefFortification
    // (no private row is created).
    uint32_t fortification_minefield_route_count = 0;
    uint32_t personnel_private_d40_row_count = 0;
    uint32_t personnel_private_crew_definition_row_count = 0;
    uint32_t personnel_private_profile_row_count = 0;
    uint32_t personnel_private_appearance_row_count = 0;
    uint32_t personnel_private_blocked_row_count = 0;
    // Station descriptors this pack contributed, and the vehicle rows whose
    // declared reference fields were bound to their appended ids.
    uint32_t station_descriptor_row_count = 0;
    uint32_t station_reference_site_count = 0;
    // Vehicle rows whose slot station dwords were declared for the same binder.
    uint32_t vehicle_slot_station_site_count = 0;
    // Converted Ammo model-view / counter-category rows this pack contributed.
    uint32_t ammo_private_model_view_row_count = 0;
    uint32_t ammo_private_counter_category_row_count = 0;
    // Purchase identity the pack claims from runtime tables kPurchase (3) and
    // kPurchaseCategory (4). The counts are what those sections validated to;
    // the entries stay in the retained records and the editor registry.
    uint32_t purchase_entry_count = 0;
    uint32_t purchase_aio_category_count = 0;
    uint32_t purchase_purchasable_unit_count = 0;
    // Single Vehicles static membership rows the pack exported (kRefMembership
    // flag 1, table order) and the claimed source-cell routes that page uses.
    // Kept on the manifest so a validation harness can compare the runtime
    // refs against the editor page.
    uint32_t single_vehicle_membership_count = 0;
    uint32_t single_vehicle_claimed_cell_count = 0;
    // Specialist Teams (Editor mode 1 / QB Array 2) static membership rows and
    // claimed source-cell routes (kRefMembership flag 2).
    uint32_t specialist_teams_membership_count = 0;
    uint32_t specialist_teams_claimed_cell_count = 0;
    // Private sound definitions this pack registered with the sound module
    // (assets/sounds/sound_definitions.txt, aio.sound-definitions.v1). The ids
    // are the pack's own source-identity ids; a second pack that binds one id to
    // another name is refused by the module, never silently rebound.
    uint32_t sound_definition_count = 0;
    uint32_t sound_definition_file_count = 0;
    uint32_t source_asset_profile_count = 0;
    bool requires_tow2b_class27_repair = false;
    bool has_tow2b_child_persistent_key_crosscheck = false;
    uint32_t tow2b_child_persistent_key_crosscheck = 0;
    bool has_wave1_map_assets = false;
    bool has_wave2_foliage_assets = false;
    bool has_weather_climate = false;
    bool has_wave3_building_assets = false;
    bool has_wave3_roof_union = false;
    bool has_wave3_indep_building_assets = false;
    bool wave3_indep_capabilities_loaded = false;
    std::string wave3_indep_building_archive;
    std::string wave3_indep_capabilities_document;
};

// One host-less source category, as runtime table kPurchaseCategory (4) declares
// it. The carrier cell is assigned by the editor from the real mask table at
// injection time; the loader only retains the validated identity for that consumer.
struct PurchaseCategoryRecord {
    uint32_t aio_category_id = 0;
    uint32_t source_side = 0;
    uint32_t source_category_row = 0;
    // Host Name ordinal of this category's display text, or 0 when the pack did
    // not declare one. It is a HOST ordinal (the same namespace the host's own
    // tab titles use), consumed with the host Name getter; the editor resolves
    // it at caption time and never treats the ASCII `title` as localized text.
    uint32_t host_name_index = 0;
    // Identity of the installed pack that declared this category
    // (manifest.pack_scope = the resolved pack directory). `source_title` is a
    // resource owner shared by every conversion of one title, so it can never
    // be the pack identity: two packs derived from one title would otherwise
    // resolve each other's category ids.
    std::string pack_scope;
    std::string source_title;
    std::string title;
};

// One legitimate (side, category) listing of a source unit. Several records may
// name one source_unit_id; the unit identity itself is never duplicated, and a
// host_blocked record is retained as blocked so no caller can substitute a
// default cell for it.
struct PurchaseEntryRecord {
    std::string entry_id;
    uint32_t source_unit_id = 0;
    // Identity of the installed pack that declared this listing
    // (manifest.pack_scope = the resolved pack directory). The editor consumer
    // joins a runtime formation row on (pack_scope, source_token); the pack
    // directory is the identity because one source title can be shared by
    // several installed packs.
    std::string pack_scope;
    // The resource owner of this listing (manifest.source_title). Display and
    // diagnostics only; it is never used as the pack identity.
    std::string source_title;
    // The stable source unit identity the runtime formation row persists. The
    // editor consumer joins on (pack_scope, source_token); a listing without
    // one is refused by LoadPurchaseEntries so no consumer can fail it open or
    // guess an identity from the row id.
    uint32_t source_token = 0;
    bool has_source_token = false;
    uint32_t source_side = 0;
    uint32_t source_category_row = 0;
    std::string source_category_name;
    // "host_row", "aio_category" or "host_blocked".
    std::string host_kind;
    uint32_t host_category_row = 0;
    uint32_t aio_category_id = 0;
    bool membership_inherited = false;
    bool has_rarity_records = false;
    bool primary = false;
    // Availability records of **this listing**, in source order. Collapsing the
    // trio below into `has_rarity_records` is what made the Single Vehicles page
    // read another listing's array; the flag above stays for the `consumable`
    // verdict the producer documents and is not a data source.
    ListingAvailabilityState availability_state = ListingAvailabilityState::Absent;
    std::vector<AvailabilityRecord> availability_records;
    // consumable = has_rarity_records && host_kind in {host_row, aio_category}.
    // This is the producer's own verdict as the document states it; the loader
    // never upgrades a blocked entry.
    bool consumable = false;
};

// One row of the pack's Single Vehicles static membership list (kRefMembership
// flag 1). The ref stays in source coordinates: `source_side` is 0..2 with 3 as
// the single wildcard that skips BOTH the side and the category comparison, and
// `source_category` is a row of the source category table. None of these values
// is a host nation, a host category, a vehicle union row or a formation virtual
// slot; the editor consumer resolves every one of them at build time.
struct SingleVehicleMembershipRecord {
    std::string pack_scope;
    // Resource owner of the document (manifest.source_title). The two merged
    // tables are keyed on (source_title, source row), so resolution uses this and
    // never the pack directory. It is NOT the pack identity: pack_scope is.
    std::string source_title;
    uint32_t record_ordinal = 0;
    uint32_t source_side = 0;
    uint32_t source_category = 0;
    uint32_t source_vehicle_row = 0;
    uint32_t source_crew_row = 0;
};

// One claimed (source side, source category) -> host cell route, exactly as the
// document's category_routes.cells declares it. `claimed_by_membership` is the
// producer's own verdict; an unclaimed cell is never used to widen a page.
//
// A source category the host has no name for is carried by an AIO category row:
// the document then states `route = "aio_category"` with `aio_category_id` and a
// null `host_category_row`, because the editor assigns the carrier row from the
// live mask table at run time. That null is a declaration, not a missing value —
// refusing it (or substituting a host row) is exactly what the pack forbids.
enum class SingleVehicleRouteKind : uint8_t { HostRow = 0, AioCategory = 1 };

struct SingleVehicleCellRoute {
    std::string pack_scope;
    SingleVehicleRouteKind route_kind = SingleVehicleRouteKind::HostRow;
    uint32_t source_side = 0;
    uint32_t source_category_row = 0;
    uint32_t aio_nation = 0;
    uint32_t host_category_row = 0;   // 0 = no fixed host row (AIO category route)
    uint32_t aio_category_id = 0;     // non-zero only for an AIO category route
    bool claimed_by_membership = false;
};

// One row of the pack's Specialist Teams (mode 1) static membership list
// (kRefMembership flag 2). Stored in raw ref order without deduplication or
// folding source_category 10/11.
struct SpecialistTeamMembershipRecord {
    std::string pack_scope;
    std::string source_title;
    uint32_t record_ordinal = 0;
    uint32_t source_label_name_index = 0;
    uint32_t host_label_name_index = 0; // 0 is a valid host Name ordinal
    uint32_t source_side = 0;           // 0..2 or wildcard 3
    uint32_t source_category = 0;
    uint32_t initial_tier = 0;
    uint32_t node_type = 0;             // must be 6
    uint32_t source_team_row = 0;       // non-zero source crew_template id
};
using SpecialistTeamCellRoute = SingleVehicleCellRoute;

class PakLoader {
public:
    static PakLoader& Instance() {
        static PakLoader instance;
        return instance;
    }

    // Search and load the registered content packs under the given root directory
    // (defaults to the current working directory or the host directory).
    bool LoadAllPacks(const std::string& base_dir = ".");

    // The list of successfully loaded packs.
    const std::vector<PackManifest>& GetLoadedPacks() const {
        return m_loaded_manifests;
    }
    bool HasPackRequiringTow2bRepair() const;
    bool GetExpectedTow2bChildPersistentKey(uint32_t& out_key) const;

    // The purchase identity every loaded pack declared, retained row for row so
    // the editor consumer registers exactly the pack's own (side, category)
    // entries instead of re-reading or re-deriving anything. A blocked entry is
    // present here with consumable=false; dropping it would let a consumer fall
    // back to a default cell, which the pack never authorized.
    const std::vector<PurchaseCategoryRecord>& GetPurchaseCategories() const {
        return m_purchase_categories;
    }
    const std::vector<PurchaseEntryRecord>& GetPurchaseEntries() const {
        return m_purchase_entries;
    }
    // The Single Vehicles static membership list every loaded pack declared, in
    // table order, plus the claimed source-cell -> host-cell routes. Retained row
    // for row: a record the pack did not export is never re-derived from a
    // formation listing, a pool candidate or a native row.
    const std::vector<SingleVehicleMembershipRecord>& GetSingleVehicleMembership() const {
        return m_single_vehicle_membership;
    }
    const std::vector<SingleVehicleCellRoute>& GetSingleVehicleCellRoutes() const {
        return m_single_vehicle_cell_routes;
    }
    const std::vector<SpecialistTeamMembershipRecord>& GetSpecialistTeamsMembership() const {
        return m_specialist_teams_membership;
    }
    const std::vector<SpecialistTeamCellRoute>& GetSpecialistTeamsCellRoutes() const {
        return m_specialist_teams_cell_routes;
    }

    // Finite offline entry point: loads exactly the packs registered in
    // <base_dir>/mods/aio_packs.json (or <base_dir>/aio_packs.json) through the
    // same staged sequence the runtime uses, and reports what the prepared
    // unions actually contain. It never scans directories recursively, never
    // installs native memory, and never starts the game; a validation harness
    // calls it with an explicit pack root and can then read the ShadowTable
    // payload/patch getters.
    struct OfflineLoadSummary {
        size_t pack_count = 0;
        size_t formation_count = 0;
        size_t vehicle_union_rows = 0;
        size_t vehicle_fx_rows = 0;
        size_t crew_template_union_rows = 0;
        size_t squad_union_rows = 0;
        size_t name_view_patch_rows = 0;
        size_t smallarm_union_rows = 0;
        size_t d38_union_rows = 0;
        size_t d40_union_rows = 0;
        size_t crew_definition_union_rows = 0;
        size_t profile_union_rows = 0;
        size_t appearance_union_rows = 0;
        size_t ammo_descriptor_union_rows = 0;
        size_t ammo_model_view_union_rows = 0;
        size_t ammo_counter_private_rows = 0;
        size_t ammo_counter_private_bindings = 0;
        size_t station_descriptor_union_rows = 0;
        size_t station_mortar_profile_rows = 0;
        size_t station_mortar_descriptor_bindings = 0;
        size_t equipment_template_bindings = 0;
        size_t equipment_crew_slots = 0;
        size_t air_aircraft_union_rows = 0;
        size_t air_window_union_rows = 0;
        size_t air_weapon_union_rows = 0;
        size_t source_asset_profiles = 0;
    };
    bool LoadPacksOffline(const std::string& base_dir, OfflineLoadSummary* out_summary = nullptr);

    void Cleanup();

private:
    PakLoader();
    ~PakLoader() { Cleanup(); }

    bool ReadFileToString(const std::string& path, std::string& out_content);
    bool LoadRegistryFile(const std::string& registry_path, std::vector<InstalledPackEntry>& out_packs);
    bool LoadSinglePack(const std::string& base_dir, const InstalledPackEntry& entry);
    bool ConsumeRuntimeTables(const std::string& pack_dir, PackManifest& manifest);
    bool MaterializeRuntimeTables(uintptr_t host_base);
    bool ParseManifest(const std::string& manifest_path, PackManifest& out_manifest);
    // assets/sounds/sound_definitions.txt (schema aio.sound-definitions.v1): the
    // pack's private sound definitions. The loader hands the text to the sound
    // module, which owns id/name uniqueness across every pack and refuses a
    // rebind. A pack without the document registers nothing; a pack whose
    // definitions reference a missing .wav refuses rather than installing an id
    // that can never produce audio.
    bool LoadPrivateSoundDefinitions(const std::string& pack_dir,
                                     PackManifest& manifest);
    // Rewrites the declared vehicle-row reference fields to the appended station
    // ids. Runs after the vehicle union payload is prepared so it edits the
    // payload the installer copies.
    bool BindStationDescriptorRows();
    // Rewrites every registered class-3 station row's payload +0x0E DWORD from
    // the pack-local 0x4D000000|source_profile_id tag to the union profile row
    // the standalone mortar profile table assigned. Runs after
    // MortarProfileUnion::PrepareUnionRows (which resolves every converted Ammo
    // binding against this load) and before PrepareStationDescriptorUnionRows
    // copies the payload. A tag naming an unregistered profile refuses the load.
    bool BindStationMortarRows();
    // Binds the resolver to the Ammo rows this load actually registered and
    // prepares the mortar profile union. The resolver maps
    // (source_title, source_ammo_id) to the private Ammo id whose same-run
    // conversion carries that source identity; the profile document's own host
    // ids are previews and are never written. Must run after every pack
    // registered its Ammo rows and before BindStationMortarRows.
    bool PrepareMortarProfileUnion();
    // Rewrites every registered class-5 station row's payload +0x0E DWORD from
    // the pack-local 0x4E000000|source_pool_index tag to the union pool row the
    // class-5 pool union assigned. Runs after the pool union prepared its rows
    // (which needs the Grenade union) and before PrepareStationDescriptorUnionRows
    // copies the payload; a tag with no registered pool row refuses the load.
    bool BindStationClass5PoolRows();
    // Binds each private Ammo row's +0x14 to the descriptor row its pack
    // declares. Runs after every pack is registered and after
    // PrepareAmmoDescriptorUnionRows, and before the Ammo union table is
    // installed, so the contiguous payload carries the bound value.
    bool BindAmmoDescriptorRows();
    // Binds each private Ammo row's +0x54 model-view reference to the union row
    // its pack declares. Runs after the model-view prepare and before the Ammo
    // union table is installed, so the contiguous pool carries the bound value.
    // The +0x58 counter binding runs after PrepareAmmoCounterPrivateRows: a
    // tagged pack-local ordinal is resolved through (source_title,
    // source_category) and rewritten to the assigned private ordinal, and a
    // converted smallarm row's +0x174 is rewritten the same way.
    bool BindAmmoModelViewRows();
    bool BindAmmoCounterRows();
    void PropagateNationProvenance();
    bool ValidateFormationReferences() const;
    std::vector<PackManifest> m_loaded_manifests;
    // Purchase identity retained per pack for the editor consumer. Cleared with
    // the loaded set so a reload never serves stale entries.
    std::vector<PurchaseCategoryRecord> m_purchase_categories;
    std::vector<PurchaseEntryRecord> m_purchase_entries;
    // Single Vehicles static membership, retained per pack in table order. The
    // cell routes are the same document's claimed source->host mapping; nothing
    // else in the pack may widen a vehicle page.
    std::vector<SingleVehicleMembershipRecord> m_single_vehicle_membership;
    std::vector<SingleVehicleCellRoute> m_single_vehicle_cell_routes;
    std::vector<SpecialistTeamMembershipRecord> m_specialist_teams_membership;
    std::vector<SpecialistTeamCellRoute> m_specialist_teams_cell_routes;
    // Pack dirs whose crew-template rows and equipment projection are loaded in
    // the second pass, after every private personnel union row is assigned.
    // Their manifest index is stable for the duration of LoadAllPacks.
    std::vector<std::pair<std::string, size_t>> m_pending_personnel_packs;
    struct PendingCrewTemplateRow {
        size_t manifest_index = 0;
        uint32_t source_key = 0;
        uint32_t persistent_token = 0;
        uint32_t pack_ordinal = 0;
    };
    struct PendingEquipmentTemplate {
        size_t manifest_index = 0;
        uint32_t host_template_index = 0;
        uint32_t source_template_id = 0;
        uint32_t source_d40_id = 0;
        uint32_t smallarm_id = 0;
        uint32_t support_weapon_id = 0;
        uint32_t ammo_packet[3] = {};
        uint32_t ammo_count[3] = {};
        uint32_t ammo_request_count = 0;
        bool has_smallarm = false;
        bool has_support_weapon = false;
        bool support_weapon_is_source_id = false;
    };
    std::vector<PendingCrewTemplateRow> m_pending_crew_templates;
    struct PendingCrewSlotIdentity {
        size_t manifest_index = 0;
        uint32_t source_crew_template_id = 0;
        uint32_t source_slot_index = 0;
        uint32_t host_template_index = 0;
        uint32_t seat_value = 0;
        uint32_t source_crew_definition_row = 0;
        bool equipment_declared = false;
        std::string role_name;
    };
    std::vector<PendingCrewSlotIdentity> m_pending_crew_slot_identities;
    std::vector<PendingEquipmentTemplate> m_pending_equipment;
    bool CommitPendingCrewTemplates();
    bool CommitPendingCrewSlotIdentities();
    bool CommitPendingEquipment();
    std::vector<std::pair<uint32_t, uint32_t>> m_allocated_ranges;
    struct OpenRuntimeTable {
        std::string pack_dir;
        uint32_t pack_ordinal = 0;
        uint32_t appearance_private_span = 0;
        binary_pack::BinaryPack file;
    };
    std::vector<OpenRuntimeTable> m_open_runtime_tables;
    bool ConsumeDedicatedSections(OpenRuntimeTable& open, PackManifest& manifest,
                                  const std::vector<binary_pack::ResourceRefDisk>& refs,
                                  std::string* error);
    std::vector<DerivedTablePlanInput> m_derived_plan;
    struct DerivedSpanWrite {
        uint32_t table_id = 0;
        uint32_t pack_ordinal = 0;
        uint32_t parent_table_id = 0;
        uint32_t parent_source_key = 0;
        uint32_t derived_kind = 0;
        uint32_t derived_index = 0;
        std::string source_title;
        std::vector<uint8_t> bytes;
    };
    std::vector<DerivedSpanWrite> m_derived_spans;
    bool WriteDerivedSpans(std::string* error);
    // After InitializeCanonicalNativePrefixes, before PrepareUnionRows.
    // Re-reads the 12 class bytes and calls ConfirmNativeClassBytes. Does not retain them.
    bool CheckNativeEquivalentGrenadeClasses(std::string* error);
    bool EnsureGrenadeClassPrefixInput(std::vector<TableLoadInput>* tables, std::string* error);
};

} // namespace aio

#endif // AIO_PAK_LOADER_H
