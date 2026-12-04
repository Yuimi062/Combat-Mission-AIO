#pragma once
// Canonical table identity, load plan, and final-row views.
//
// Binary section_id values are these TableId numbers. Do not allocate a second
// registry or write a union row into the file. Canonical assigns the final row
// after every enabled pack is known. Sv reads published row counts only.
//
// Numeric values are stable. Do not renumber.

#include <cstddef>
#include <cstdint>

namespace aio {

enum class TableId : uint32_t {
    kNone = 0,

    // Content partitions. Not native operand relocations.
    kFormation = 1,           // FormationRecordRaw, stride 0x180
    kWeapon = 2,              // RawWeaponRecord_460B, stride 0x1CC
    kPurchase = 3,            // content-defined stride (see TableSpec)
    kPurchaseCategory = 4,    // content-defined stride
    kAvailability = 5,        // AvailabilityRecord, stride 0x0C
    kStringPool = 6,          // UTF-8 bytes, stride 1
    kResourceRef = 7,         // content-defined stride; not weather/terrain/assets
    kWeatherClimate = 8,      // content-defined; decoded masks, not a host row
    kWave1Terrain = 9,        // content-defined; ground/flavor/doodad requests
    kSourceAssetProfile = 10, // content-defined; asset profile pieces

    // Host-ABI union tables. private rows start at prefix_rows.
    kVehicle = 16,            // 180 x 0x24F8
    kVehicleFx = 17,          // 25 x 0x3C
    kAmmo = 18,               // native 593, private starts at 596, stride 0x6C
    kAmmoDescriptor = 19,     // 40 x 0x4C
    kAmmoModelView = 20,      // 32 x 0x28 physical rows, consumer base +4
    kAmmoCounter = 21,        // 38 x 0x24
    kCrewTemplate = 22,       // 749 x 0x54
    kPool = 23,               // 120 x 0xD0, one slack row
    kPrimaryWeapon = 24,      // 118 x 0x200
    kPersonnelBodyName = 25,  // 18 x 0x44
    kPersonnelStaticDescriptor = 26, // 137 x 0x3C
    kPersonnelNameView = 27,  // 328 x 0x30 physical rows, consumer base +4
    kPersonnelSquad = 28,     // 125 x 0x28
    kPersonnelSupportSelector = 29, // 36 x 0x14
    kPersonnelSupportPayload = 30,  // 25 x 0xB0
    kPersonnelD38 = 31,       // 402 x 0x38, one slack row
    kPersonnelD40 = 32,       // 208 x 0x40
    kPersonnelSmallarm = 33,  // 31 x 0x1CC; SoldierView arm A
    // 34 reserved: smallarm tags share kPersonnelNameView.
    kPersonnelCrewDefinition = 35, // 815 x 0x18
    kPersonnelProfile = 36,   // 24 x 0x3C4
    kPersonnelAppearance = 37, // 59 x 0xFF0
    kStationDescriptor = 38,  // 109 x 0x1C
    kStationMortar = 39,      // 11 x 0x150; SoldierView arm B
    kGrenadeRow = 40,         // 15 x 0x2C
    kGrenadeName = 41,        // 8 x 0x18
    kGrenadeClass = 42,       // 5 x 0x0C
    kGrenadeClass5Pool = 43,  // 20 x 0x30
    kAirSupportAircraft = 44, // 102 x 0x80
    kAirSupportWindow = 45,   // 24 x 0x3C
    kAirSupportWeapon = 46,   // 43 x 0x50
    kFoliageSpecies = 47,     // 9 x 0x94
    kFoliagePlacement = 48,   // 37 x 0x14
    kFacadeStyle = 49,        // 32 x 0x90
    kRoofStyle = 50,          // 8 x 0x5C
};

// Span of assigned ids, not a fixed installer array length.
inline constexpr uint32_t kTableIdLimit = 51;
inline constexpr uint32_t kCanonicalLayoutVersion = 1;

inline constexpr uint32_t kTableFlagNativeInstall = 1u;
inline constexpr uint32_t kTableFlagWritable = 2u;
// Environment rows keep their declared host IDs and are shared across packs.
inline constexpr uint32_t kTableFlagFixedHostIds = 4u;

struct RowHandle {
    uint32_t table_id = 0;
    uint32_t row = 0;
    uint32_t generation = 0;

    bool valid() const { return table_id != 0 && generation != 0; }
};

struct TableView {
    uint8_t* base = nullptr;
    uint32_t rows = 0;
    uint32_t stride = 0;
    uint32_t generation = 0;

    bool empty() const { return base == nullptr || rows == 0 || stride == 0; }
};

// Host-ABI facts. stride 0 means the section is content-defined: every pack
// that emits it must pass the same non-zero record_stride, and Canonical does
// not interpret the fields. native_rows is the host-image prefix Canonical
// copies; prefix_rows is the first private index (the gap is zero, not content).
struct TableSpecInfo {
    TableId id = TableId::kNone;
    uint32_t stride = 0;
    uint32_t native_rows = 0;
    uint32_t prefix_rows = 0;
    uint32_t slack_rows = 0;
    uint32_t align = 16;
    uint32_t flags = 0;
};

const TableSpecInfo* TableSpec(TableId id);
const TableSpecInfo* TableSpecById(uint32_t section_id);

// One enabled pack. Pointers need only live until Plan returns; Canonical
// keeps one shared copy of the strings for the load generation.
struct PackIdentityInput {
    uint32_t pack_ordinal = 0;
    const char* pack_scope = nullptr;
    const char* source_title = nullptr;
    const char* logical_pack_id = nullptr;
};

// Metadata only. No row bytes.
// record_count is private rows this pack contributes, not the native prefix.
// byte_size must equal record_count * record_stride when record_stride != 0.
// required != 0: a stride/layout/identity conflict refuses the whole plan.
struct TableLoadInput {
    uint32_t table_id = 0;
    uint32_t pack_ordinal = 0;
    uint32_t layout_version = 0;
    uint32_t record_count = 0;
    uint32_t record_stride = 0;
    uint32_t flags = 0;
    uint32_t required = 0;
    // Appearance only: explicit pack-local index span, including un-emitted holes.
    // record_count and byte_size still describe actual disk records.
    uint32_t private_span = 0;
    uint64_t byte_size = 0;
};

// Not a union row, not a virtual slot, not a Name index.
// source_key is the title-local persistent key. persistent_token is a separate
// domain and may be 0. source_index is the pack-local order key the existing
// preparer sorts on (body name, static descriptor, and the other
// source_title+index tables). aux is 0 unless a table comment says otherwise.
struct RowIdentityInput {
    uint32_t table_id = 0;
    uint32_t pack_ordinal = 0;
    uint32_t source_key = 0;
    uint32_t persistent_token = 0;
    uint32_t source_index = 0;
    uint32_t aux = 0;
};

enum class DerivedRowKind : uint32_t {
    kHostOnly = 1,
    kParentRecord = 2,
    kGrenadeName = 3,
    kGrenadeClass = 4,
};

// Metadata for a row derived from a real package record or host-only binding.
// It allocates one canonical row but never invents a source identity key.
struct DerivedTablePlanInput {
    uint32_t table_id = 0; // zero for metadata-only host bindings
    uint32_t layout_version = 0;
    uint32_t record_count = 0;
    uint32_t record_stride = 0;
    uint32_t pack_ordinal = 0;
    uint32_t parent_table_id = 0;
    uint32_t parent_source_key = 0;
    uint32_t derived_kind = 0;
    uint32_t derived_index = 0;
    uint32_t flags = 0;
    uint32_t required = 0;
};

struct PlannedTable {
    uint32_t table_id = 0;
    uint32_t native_rows = 0;
    uint32_t prefix_rows = 0;
    uint32_t private_rows = 0;
    uint32_t slack_rows = 0;
    uint32_t stride = 0;
    uint32_t align = 0;
    uint64_t byte_size = 0;
    uint32_t generation = 0;
    uint32_t writable = 1;
};

struct LoadPlan {
    uint32_t generation = 0;
    uint32_t pack_count = 0;
    uint32_t table_count = 0;
};

// Final partition. bytes is writable until Commit; after Commit it remains the
// published body for this generation. private rows occupy
// [private_row0, private_row0 + private_rows). Native prefix and slack are
// already filled. Do not allocate a second copy.
struct MaterializeSpan {
    uint32_t table_id = 0;
    uint8_t* bytes = nullptr;
    uint32_t rows = 0;
    uint32_t stride = 0;
    uint32_t private_row0 = 0;
    uint32_t private_rows = 0;
    uint32_t generation = 0;
};

// Single owner of final row bodies and of the data reservation.
// Installers borrow spans. They do not VirtualFree them.
class CanonicalTables {
public:
    static CanonicalTables& Instance();

    // Does not retain row bytes. identities may be null when identity_count is 0.
    // A host-ABI table with private rows requires one identity per private row.
    // On success, Resolve works and views do not.
    // Derived rows are metadata linked to real parent rows or explicit host bindings.
    bool Plan(const PackIdentityInput* packs, uint32_t pack_count,
              const TableLoadInput* inputs, uint32_t input_count,
              const RowIdentityInput* identities, uint32_t identity_count,
              const DerivedTablePlanInput* derived, uint32_t derived_count,
              LoadPlan* out);
    // Legacy plan callers must migrate to the full metadata overload above.

    bool Planned(TableId table, PlannedTable* out) const;

    // One MEM_RESERVE. Commits each partition RW. Native prefixes are copied
    // exactly once by InitializeCanonicalNativePrefixes after this returns.
    // host_base may be 0 only when every planned native_rows value is 0.
    bool BeginMaterialize(uintptr_t host_base);

    bool SpanFor(TableId table, MaterializeSpan* out);

    // Assigned at Plan, before bytes exist. generation matches LoadPlan.
    bool Resolve(TableId table, uint32_t pack_ordinal, uint32_t source_key,
                 RowHandle* out) const;
    bool ResolveDerived(TableId table, uint32_t pack_ordinal, uint32_t parent_table_id,
                        uint32_t parent_source_key, uint32_t derived_kind,
                        uint32_t derived_index, RowHandle* out) const;

    // Publish views. Ready is a separate middleware commit after every installer
    // succeeds; this only publishes the row bodies.
    bool Commit();

    TableView View(TableId table) const;
    const uint8_t* RowBytes(RowHandle handle, uint32_t* stride) const;
    // Internal preparation may mutate materialized rows before Commit; views
    // and const RowBytes remain unpublished until Commit.
    uint8_t* MutableRowBytes(RowHandle handle, uint32_t* stride);

    // Copy the host prefix into the sole final span before its installer patches
    // operands. Native bytes are materialized exactly once per table.
    bool InitializeNativePrefix(TableId table, const uint8_t* bytes, size_t byte_count);

    // True after exactly one checked native prefix copy for this planned table.
    bool NativePrefixInitialized(TableId table) const;

    // prefix + private, not slack. Available after Plan, unchanged by Commit.
    // 0 means the table was not in the plan, not "use the native window".
    uint32_t PlannedRowCount(TableId table) const;

    // Published view length. 0 before Commit. Not an input to hook sizing.
    uint32_t PublishedRowCount(TableId table) const;

    // Non-zero after Plan. Unchanged by Commit. Invalid after Release/Abandon.
    uint32_t Generation() const;

    // Frozen A/B counts for this generation. arm 0 = kPersonnelSmallarm,
    // arm 1 = kStationMortar. False until Plan has succeeded. On success *out
    // is prefix+private and is never 0 (native floors are 31 and 11). Do not
    // treat a false result, or a 0, as native / no-overflow. Hook install must
    // use this, not PublishedRowCount, and must run before any union operand
    // is visible to native consumers. Public ready stays a later whole-batch commit.
    bool SoldierViewPlannedRows(uint32_t arm, uint32_t* out) const;

    bool Materialized() const;

    // Partition base after BeginMaterialize. bytes must fit the committed
    // partition (prefix + private + slack, plus any installer tail). Null if
    // the arena is not up or the request is larger: callers fail closed.
    // The pointer is not owning. Do not VirtualFree it.
    uint8_t* BorrowPartition(TableId table, size_t bytes);

    // Host-only region in the same reservation. Not a pack section.
    // kWeaponAlias is sized from the planned primary private-row count.
    enum class HostRegion : uint32_t { kWeaponAlias = 1 };
    uint8_t* BorrowHostRegion(HostRegion region, size_t bytes);

    // True when p is inside the reservation. Uninstall must not release it.
    bool AddressInReservation(const void* pointer) const;

    // Restore failed. Keep the reservation and this flag. ReleaseAfterRestore
    // then returns false without freeing.
    void RetainAfterRestoreFailure();

    // No patch has been published. Releases the reservation.
    void AbandonUnpatched();

    // Caller has restored every consumer. False leaves the reservation and the
    // restore record in place; do not retry by freeing.
    bool ReleaseAfterRestore();
    bool RetainedAfterRestoreFailure() const;

private:
    CanonicalTables() = default;
    CanonicalTables(const CanonicalTables&) = delete;
    CanonicalTables& operator=(const CanonicalTables&) = delete;
};

}  // namespace aio
