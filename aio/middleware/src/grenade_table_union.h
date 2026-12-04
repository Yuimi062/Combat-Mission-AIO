#pragma once

#ifndef AIO_GRENADE_TABLE_UNION_H
#define AIO_GRENADE_TABLE_UNION_H

// Merged CMSF2 Grenade tables: row table (0x00ADD190, 15 x 0x2C), Name table
// (0x00ADDB1C, 0x18 stride) and class table (0x00B224D8, 5 x 0x0C).
//
// Every table ends where another native structure starts, so none can grow in
// place:
//   * the native row prefix is exactly 15 rows: 0x00ADD190 + 15*0x2C =
//     0x00ADD424, where an unrelated float table begins. The four 16-bit
//     save-key scans walk `row0 + 4` in 0x2C steps and stop at 0x00ADD428
//     (= row0 + 4 + 15*0x2C), i.e. one dword past the last native row.
//   * the native Name prefix is exactly 8 entries: 0x00ADDB1C + 8*0x18 =
//     0x00ADDBDC. Index 6 is `nr13`, index 7 is `nr17`; the neighbouring block
//     0x00ADDBE4 is a separate 0x150-stride table read by FUN_005BD3A0.
//   * the native class prefix is exactly 5 rows: 0x00B224D8 + 5*0x0C =
//     0x00B22514, where a word table begins. Class row 4's last dword overlaps
//     the word read at `[EDX*2 + 0x00B22512]` in FUN_00659E60; that operand is
//     a neighbouring-table read and is deliberately not retargeted.
//
// The canonical reservation owns the only row, Name and class bodies. This
// module borrows those spans after InitializeCanonicalNativePrefixes and
// patches identity dwords in place. It does not copy a native prefix, keep a
// second host row, or VirtualFree a partition. Operand installation retargets
// the captured sites (row, Name, class) plus the single row-count clamp
// (`CMP EAX,0xD` at 0x0066D06B, i.e. `row-1 <= 13`, rows 1..14). The clamp
// becomes `entry_count - 2`, the only value that keeps the admitted set equal
// to every valid row except 0: `entry_count - 1` would also admit the slack
// row past the valid rows. `entry_count` is prefix+private, not private*stride
// and not prefix+private+slack. A bound that does not fit the sign-extended
// imm8 is refused.
//
// Identity: a private row is keyed by (source_title, source_grenade_id).
// pack_ordinal is the loader open-runtime-table index passed to Plan; 0 is the
// first pack and 0xFFFFFFFF means the loader did not set it. The union row is
// Resolve(kGrenadeRow, pack_ordinal, source_grenade_id).row, not 15 plus a
// sorted index. Save keys stay GRENADE_PRIVATE_KEY_START plus the index in
// (source_title, source_grenade_id) order. Name and class indices are
// ResolveDerived rows. A namespaced resolver that does not fit the 20-byte
// Name field, a missing derived row, or an exhausted save-key band refuses
// registration; nothing is truncated or aliased.
//
// Requirement: pack artifacts carry the runtime tag 0x48000000|source_id in the
// D38 +0x08/+0x10 Grenade slots. BindD38GrenadeSlots rewrites those tags to the
// assigned union row after every pack is registered; a nonzero untagged value
// that is not a native row index is refused, so a pack-local value can never
// install as a row index. The tag carries only 24 id bits, not the title that
// owns the id, so every call supplies the identity of the pack row that wrote
// the payload (GrenadePayloadSource). There is deliberately no default title:
// the same numeric id under another source title is a different row and must
// resolve to that title's row.

#include "canonical_tables.h"

#include <stddef.h>
#include <stdint.h>
#include <string>
#include <vector>

namespace aio {

constexpr uintptr_t GRENADE_NATIVE_ROW0_RVA = 0x006DD190;   // 0x00ADD190
constexpr uint32_t  GRENADE_NATIVE_ROWS = 15;
constexpr size_t    GRENADE_ROW_STRIDE = 0x2C;
constexpr size_t    GRENADE_ROW_PAYLOAD_OFFSET = 0x08;
constexpr size_t    GRENADE_ROW_PAYLOAD_BYTES = 0x24;
constexpr size_t    GRENADE_ROW_SAVE_KEY_OFFSET = 0x04;
constexpr size_t    GRENADE_ROW_NAME_INDEX_OFFSET = 0x1C;   // row-relative
constexpr size_t    GRENADE_ROW_CLASS_OFFSET = 0x08;        // row-relative
constexpr size_t    GRENADE_ROW_SCAN_END_DELTA = 0x298;     // row0 + 4 + 15*0x2C

constexpr uintptr_t GRENADE_NATIVE_NAME_RVA = 0x006DDB1C;   // 0x00ADDB1C
constexpr uint32_t  GRENADE_NATIVE_NAME_ROWS = 8;           // indices 0..7
constexpr size_t    GRENADE_NAME_STRIDE = 0x18;
constexpr size_t    GRENADE_NAME_TEXT_BYTES = 20;
constexpr size_t    GRENADE_NAME_TAIL_OFFSET = 0x14;

constexpr uintptr_t GRENADE_NATIVE_CLASS_RVA = 0x007224D8;  // 0x00B224D8
constexpr uint32_t  GRENADE_NATIVE_CLASS_ROWS = 5;
constexpr size_t    GRENADE_CLASS_STRIDE = 0x0C;

// A D38 +0x08/+0x10 slot may carry this tag instead of a row index. The low 24
// bits are the source Grenade id; the loader rewrites it to the assigned union
// row before the D38 payload installs, so the tag itself is never a row index.
constexpr uint32_t GRENADE_ROW_REFERENCE_BASE = 0x48000000;
constexpr uint32_t GRENADE_ROW_REFERENCE_MASK = 0x00FFFFFF;

// Private save keys start above every native key and stay inside the signed
// 16-bit wire domain (the serializer writes the low 16 bits; the four scans
// compare a sign-extended int16).
constexpr uint32_t GRENADE_PRIVATE_KEY_START = 64;
constexpr uint32_t kUnsetPackOrdinal = 0xFFFFFFFFu;
constexpr uint32_t GRENADE_PRIVATE_KEY_LIMIT = 0x7FFF;
// The dispatcher's row-count clamp is `LEA EAX,[ECX-1]; CMP EAX,0xD`, so the
// native immediate is entry_count-2 and the CPU sign-extends the imm8. With a
// 15-row native prefix the bound is 13+N, which limits N to 0x7F-13 = 114.
constexpr uint32_t GRENADE_PRIVATE_ROW_LIMIT = 0x7F - (GRENADE_NATIVE_ROWS - 2);

struct GrenadeSourceRow {
    std::string source_title;
    uint32_t source_grenade_id = 0;
    // Loader open-runtime-table index. 0 is valid. The default is unset.
    uint32_t pack_ordinal = kUnsetPackOrdinal;
    std::string source_name;            // one-shot decode input; not retained
    std::string resolver_text;          // one-shot decode input; not retained
    uint32_t payload_bytes = 0;
    uint8_t  payload[GRENADE_ROW_PAYLOAD_BYTES]{}; // one-shot; not copied into RowMeta
    uint32_t source_class_id = 0;
    uint32_t source_class_bytes = 0;
    uint8_t  class_row[GRENADE_CLASS_STRIDE]{}; // one-shot; not copied into RowMeta
    bool class_native_equivalent = false;
    uint32_t native_class_id = 0;       // valid when class_native_equivalent
    // Exact 12-byte introducer: smallest source_grenade_id in this pack with
    // those class bytes. 0 when class_native_equivalent. Not a hash.
    uint32_t class_introducer_source_key = 0;
    // Unique non-native classes in this pack whose introducer source key is
    // strictly smaller. Ignored when class_native_equivalent.
    uint32_t class_derived_index = 0;
    uint32_t source_name_tail = 0;      // opaque tail dword of the source entry
};

struct GrenadeNativeBinding {
    std::string source_title;
    uint32_t source_grenade_id = 0;
    uint32_t host_row = 0;
};

// Identity of the pack row whose consumer payload is being bound. The consumer
// tag stores only 0x48000000|source_grenade_id; it cannot name the title that
// owns the id, so the caller passes the row's own source identity. An empty
// title is refused: a guess would install another title's same-numbered row.
struct GrenadePayloadSource {
    std::string source_title;
};

// Prepared private row, resolved from the pack declaration to the union identity.
struct GrenadePreparedRow {
    std::string source_title;
    uint32_t source_grenade_id = 0;
    uint32_t union_row = 0;
    uint32_t save_key = 0;
    uint32_t name_index = 0;
    uint32_t class_index = 0;
    bool class_is_native = false;
};

struct GrenadeTablesStats {
    size_t private_rows = 0;
    size_t native_bound_rows = 0;
    size_t row_union_rows = 0;
    size_t name_union_rows = 0;
    size_t class_union_rows = 0;
    size_t appended_class_rows = 0;
    bool installed = false;
    std::string refusal;
};

enum class GrenadeInstallFault : uint32_t {
    kNone = 0,
    kNotPreflighted,
    kAlreadyActive,
    kSiteMismatch,
    kBoundMismatch,
    kSpanMoved,
    kProtectFailed,
    kWriteFailed,
    kFlushFailed,
    kRestoreWriteFailed,
    kRestoreProtectFailed,
    kRestoreFlushFailed,
    kFinishNotRestored,
};

class GrenadeTableUnion {
public:
    static GrenadeTableUnion& Instance();
    uint32_t RowEntryCount() const { return m_row_entries; }
    uint32_t NameEntryCount() const { return m_name_entries; }
    uint32_t ClassEntryCount() const { return m_class_entries; }

    // Registration during pack loading. A duplicate (title, id) declaration,
    // an unset pack_ordinal, and any malformed row are refused.
    bool AddPrivateRow(const GrenadeSourceRow& row, std::string* error);
    bool AddNativeBinding(const GrenadeNativeBinding& binding, std::string* error);
    // After the Grenade class native prefix is initialized and before
    // PrepareUnionRows. source_class is the pack's exact 12 class bytes for an
    // already-registered native-equivalent row. Compared to that canonical
    // native class row and not copied. A declared bool or hash is not accepted
    // in its place. Prepare refuses a native-equivalent row this did not match.
    bool ConfirmNativeClassBytes(const std::string& source_title, uint32_t source_grenade_id,
                                 const uint8_t* source_class, std::string* error);

    // After every pack is registered and the canonical span exists. Resolves
    // the canonical row and derived Name/class rows, writes the identity
    // dwords into that span, and drops the registration payload. Idempotent
    // until Reset(). An empty registration is refused; the loader skips the
    // call in that case.
    bool PrepareUnionRows(std::string* error);

    bool ResolveUnionRow(const std::string& source_title, uint32_t source_grenade_id,
                         uint32_t& union_row) const;
    bool ResolveNativeRow(const std::string& source_title, uint32_t source_grenade_id,
                          uint32_t& host_row) const;
    // The row a consumer must read for this identity after preparation: the
    // static native host row when add_native_binding() registered it, otherwise
    // the canonical private row. The two domains are disjoint (allocation
    // starts at GRENADE_NATIVE_ROWS), so a caller can use the value as either
    // row index or row-store key. Returns false when the identity is registered
    // in neither domain.
    bool ResolveInstalledRow(const std::string& source_title, uint32_t source_grenade_id,
                             uint32_t& row) const;

    // Rewrite every 0x48000000|id tag in `payload`'s two Grenade slots to the
    // installed row of the identity inside `source`. The tag never carries the
    // title, so `source.source_title` is required and empty is refused. A tag
    // whose identity is registered in neither domain, or a nonzero untagged
    // value outside the native rows, is refused.
    bool BindD38GrenadeSlots(uint8_t* payload, size_t payload_bytes,
                             const GrenadePayloadSource& source, std::string* error) const;

    // Same rewrite over a prepared private-D38 payload: `physical_rows_base` is
    // ShadowTable's union payload (private rows only, physical 0x38 rows with a
    // leading union-index dword), so row i's consumer payload starts at +4.
    // `row_sources` must hold `private_rows` entries in that same order, each
    // naming the source title of the row that wrote the payload.
    bool BindD38PrivatePayload(uint8_t* physical_rows_base, size_t private_rows,
                               const GrenadePayloadSource* row_sources,
                               std::string* error) const;

    bool GetPreparedRow(const std::string& source_title, uint32_t source_grenade_id,
                        GrenadePreparedRow& row) const;
    size_t GetPreparedRowCount() const { return m_rows.size(); }
    GrenadeTablesStats Stats() const;

    // Code install. Preflight runs before the outer pause: span check, operand
    // and clamp backup, page list. It does not patch. Apply and Restore run
    // only while the caller already holds that pause. They do not pause,
    // resume, allocate, free, log, or build a string. Restore undoes every
    // operand, clamp byte, page protection and flush this module wrote,
    // including a partial Apply. A failure keeps that record.
    // FinishRestore runs only after the caller has restored every module and
    // confirmed the outer resume. It drops non-owning addresses and does not
    // release the arena.
    bool PreflightInstall(uintptr_t host_base, std::string* error);
    bool ApplyInstallPaused();
    bool RestoreInstallPaused();
    bool FinishRestore();
    GrenadeInstallFault LastFault() const { return m_fault; }

    bool IsInstalled() const { return m_installed; }

    // True while a non-noop apply is active or its operand, page or flush
    // record is still held. A borrowed span pointer alone does not set this.
    // FinishRestore clears a successful restore.
    bool HasRetainedTables() const;

    // Installed span bases, or nullptr unless Apply committed. Non-owning.
    // A restored address is not reported as active.
    const uint8_t* GetInstalledRowTable() const;
    size_t GetInstalledRowCount() const;
    const uint8_t* GetInstalledNameTable() const;
    size_t GetInstalledNameCount() const;
    const uint8_t* GetInstalledClassTable() const;
    size_t GetInstalledClassCount() const;

    void Reset();

private:
    enum class Phase : uint8_t {
        kIdle,
        kPreflight,
        kNoop,
        kApplied,
        kApplyFailed,
        kRestored,
        kRestoreFailed,
    };

    struct RowMeta {
        std::string source_title;
        uint32_t pack_ordinal = kUnsetPackOrdinal;
        uint32_t source_grenade_id = 0;
        uint32_t content_hash = 0;
        uint32_t source_class_id = 0;
        uint32_t native_class_id = 0;
        bool class_native_equivalent = false;
        bool native_class_bytes_matched = false;
        uint32_t class_introducer_source_key = 0;
        uint32_t class_derived_index = 0;
        RowHandle handle{};
        uint32_t union_row = 0;
        uint32_t save_key = 0;
        uint32_t name_index = 0;
        uint32_t class_index = 0;
    };

    struct SiteRecord {
        uint8_t* instruction = nullptr;
        uint32_t original = 0;
        uint32_t replacement = 0;
        uint8_t field_offset = 0;
        uint8_t instruction_size = 0;
        uint8_t instruction_bytes[15]{};
        uint8_t attempted = 0;
        uint8_t written = 0;
        uint8_t restored = 0;
        uint8_t flush_owed = 0;
    };

    // changed is protection debt, not proof the page is still writable.
    // original_protect is the first observed protection and is never replaced.
    struct PageRecord {
        uintptr_t page = 0;
        uint32_t original_protect = 0;
        uint8_t changed = 0;
        uint8_t restored = 0;
        uint8_t original_held = 0;
    };

    struct BoundRecord {
        uint8_t* instruction = nullptr;
        uint8_t original[4]{};
        uint8_t replacement[4]{};
        uint8_t width = 0;
        uint8_t instruction_size = 0;
        uint8_t instruction_bytes[15]{};
        uint8_t attempted = 0;
        uint8_t written = 0;
        uint8_t restored = 0;
        uint8_t flush_owed = 0;
    };

    static constexpr size_t kSiteCapacity = 80;
    static constexpr size_t kPageCapacity = 168;

    GrenadeTableUnion() = default;
    void ClearInstallScratch();
    bool DebtOutstanding() const;
    bool OpenPage(PageRecord& page);
    bool OpenRange(uintptr_t address, size_t bytes);
    bool SettlePage(PageRecord& page);

    std::vector<RowMeta> m_rows;
    std::vector<GrenadeNativeBinding> m_native;
    uint32_t m_row_entries = 0;
    uint32_t m_name_entries = 0;
    uint32_t m_class_entries = 0;
    uint32_t m_appended_class_rows = 0;
    bool m_prepared = false;
    bool m_installed = false;
    bool m_noop = false;
    Phase m_phase = Phase::kIdle;
    GrenadeInstallFault m_fault = GrenadeInstallFault::kNone;
    uintptr_t m_host_base = 0;
    uint32_t m_page_size = 0;
    uint32_t m_span_generation = 0;
    uint8_t* m_row_span = nullptr;
    uint8_t* m_name_span = nullptr;
    uint8_t* m_class_span = nullptr;
    size_t m_site_count = 0;
    size_t m_page_count = 0;
    SiteRecord m_sites[kSiteCapacity]{};
    PageRecord m_pages[kPageCapacity]{};
    BoundRecord m_bound{};
};

} // namespace aio

#endif // AIO_GRENADE_TABLE_UNION_H
