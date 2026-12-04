#pragma once

#ifndef AIO_STATION_MORTAR_UNION_H
#define AIO_STATION_MORTAR_UNION_H

// Standalone class-3 mortar profile table union for CMBS -> CMSF2.
//
// Host table: 11 native rows x 0x150 at 0x00ADDBE0 (RVA 0x006DDBE0).  The same
// physical rows are the Support weapon view at +0xE4 (0x00ADDCC4); the next
// host structure starts at 0x00ADEA50.  The native key scans
// (FUN_005bd3a0 0x005BD413 start / 0x005BD422 bound, FUN_005d0fe0
// 0x005D1400 start / 0x005D140F bound) stop at 0x00ADEA54 =
// row0 + 4 + 11*0x150, so the table cannot grow in place.  The shared
// canonical pass materializes the native prefix once into span 39.  This
// module borrows that span, rewrites private identity dwords in place, and
// retargets the captured field operands plus the two scan bounds.  It does
// not copy the prefix, keep a second host row, or free the partition.
// Support +0x11C stays a field of the same physical row.  A scan-end operand
// at or past the native 11*0x150 window moves to live_bytes + 4, which lands
// in the one slack row.
//
// Row consumption (source mirror 0x00A9D3B0 x 0x228, 7 rows):
//   +0x00 self id                  +0x04 signed-16-bit stream key (scan)
//   +0x08 Name dictionary ordinal  +0x0C type
//   +0x18 count                    +0x1C..+0xDC (Ammo id, float) list, 24 max
//   +0xDC/+0xE0/+0xE4/+0xE8/+0xEC/+0xF0
//   +0x100 byte / +0x101 embedded NUL name
//   +0x11C..+0x14F Support sub-record
// The source row's 0x150..0x227 tail has no host slot: the host row is 0x150
// and every host consumer is bounded by it.  A decoded-instruction scan of both
// programs for operand constants naming either row array finds 41 source field
// operands plus the 0x00A9E2CC scan-end compare, and the host header's 41 field
// operands plus the 0x00ADEA54 scan-end compare (7 further host matches read the
// adjacent structure).  The maximum in-row displacement is 0x11C on both.  That bounds captured direct constant-offset consumers only; row
// pointers carried across functions, extra immediate displacements and negative
// displacements are outside it, so it does not prove the source tail is
// unconsumed.  The converted row stops at 0x150 and the tail is neither copied
// nor claimed.
// The list ids are Ammo table indices.  A converted round is registered by the
// pack as a private Ammo row in [SHADOW_AMMO_BASE, SHADOW_AMMO_END_ID) and the
// captured Ammo consumers are retargeted by InstallAmmoTableUnion to the same
// private rows.  The pack document records a preview id for each list slot; the
// actual index is supplied by the loader's same-run Ammo resolver, so a profile
// prepared without one refuses instead of shipping the preview.
//
// Identity: a private profile is keyed by (source_title, source_profile_id).
// The canonical row is Resolve(kStationMortar, pack_ordinal, source_profile_id)
// after Plan.  pack_ordinal is the loader's open-runtime-table index, the same
// value FillPlanInputs uses; 0 is the first pack and is not a missing id.
// source_profile_id is the identity source_key, not a sorted ordinal.  The
// runtime assigns a unique signed-16-bit stream key starting at 0x4000.  A
// pack preview of either field is not authority.
//
// A class-3 station descriptor carries 0x4D000000|source_profile_id in its
// unaligned payload DWORD.  BindStationDescriptorPayload replaces it with the
// assigned union row after registration; an untagged value below the native
// row count is a legal native profile index and is left unchanged, and any
// other untagged value refuses.
//
// The D38 weapon-set row's +0x30 Support field is the same class-3 row index
// (FUN_006A2C10 @0x006A2CE0, FUN_006B5000 @0x006B51D3, FUN_006336A0
// @0x0063374A, FUN_00633B00 @0x00633B7A).  A converted D38 row therefore ships
// the same 0x4D000000|source_profile_id tag at payload +0x30 and
// BindD38PrivatePayload rewrites it to the assigned union row before the D38
// union is installed.  A raw source-domain number is refused: source Support 5
// is the host's row 5 ("l9a1 mortar", a different weapon), so preserving the
// number would silently substitute one.

#include "canonical_tables.h"
#include <stdint.h>
#include <stddef.h>
#include <functional>
#include <string>
#include <vector>

namespace aio {

constexpr uintptr_t MORTAR_PROFILE_NATIVE_ROW0_RVA = 0x006DDBE0;  // 0x00ADDBE0
constexpr uint32_t  MORTAR_PROFILE_NATIVE_ROWS = 11;
// Host Ammo table extent: rows 0..592 (593 native rows, row 0 absent). Private
// converted Ammo rows start at SHADOW_AMMO_BASE (596). A binding the pack marks
// `host_row_domain: "native"` names one of these existing native rows and is
// written verbatim; it must never name a private id, an old preview id or an
// arbitrary value, so AddPrivateProfile validates it against this explicit
// native-table bound (not a guessed source-domain threshold).
constexpr uint32_t  MORTAR_PROFILE_NATIVE_AMMO_ROWS = 593;
constexpr size_t    MORTAR_PROFILE_STRIDE = 0x150;
constexpr size_t    MORTAR_PROFILE_ROW_BYTES = 0x150;
constexpr size_t    MORTAR_PROFILE_SELF_ID_OFFSET = 0x00;
constexpr size_t    MORTAR_PROFILE_STREAM_KEY_OFFSET = 0x04;
constexpr size_t    MORTAR_PROFILE_NAME_INDEX_OFFSET = 0x08;
constexpr size_t    MORTAR_PROFILE_TYPE_OFFSET = 0x0C;
constexpr size_t    MORTAR_PROFILE_COUNT_OFFSET = 0x18;
constexpr size_t    MORTAR_PROFILE_LIST_OFFSET = 0x1C;
constexpr size_t    MORTAR_PROFILE_LIST_STRIDE = 0x08;
constexpr size_t    MORTAR_PROFILE_LIST_MAX = 24;
constexpr size_t    MORTAR_PROFILE_EMBEDDED_NAME_OFFSET = 0x101;
constexpr size_t    MORTAR_DESCRIPTOR_PAYLOAD_REFERENCE_OFFSET = 0x0E;

// D38 weapon-set row geometry (host physical rows 0x00B272C0, stride 0x38,
// consumer payload at +0x04).  The support slot is payload +0x30 and is read by
// FUN_006A2C10 @0x006A2CE0, FUN_006B5000 @0x006B51D3, FUN_006336A0 @0x0063374A
// and FUN_00633B00 @0x00633B7A, all of which use the value as a class-3 profile
// row index (0x00ADDCFC + id*0x150 for the +0x11C sub-record).
constexpr size_t    MORTAR_D38_PHYSICAL_ROW_BYTES = 0x38;
constexpr size_t    MORTAR_D38_PAYLOAD_BYTES = 0x34;
constexpr size_t    MORTAR_D38_SUPPORT_OFFSET = 0x30;

constexpr uint32_t MORTAR_PROFILE_REFERENCE_BASE = 0x4D000000;
constexpr uint32_t MORTAR_PROFILE_REFERENCE_MASK = 0x00FFFFFF;
constexpr uint32_t MORTAR_PROFILE_PRIVATE_KEY_START = 0x4000;
constexpr uint32_t MORTAR_PROFILE_PRIVATE_KEY_LIMIT = 0x7FFF;

struct MortarAmmoBinding {
    uint32_t slot = 0;
    uint32_t source_ammo_id = 0;
    // Declared host Ammo id.  For a private binding this is the pack's preview
    // value and is not authority: the row only receives it after a same-run
    // resolver returns the row this load installed.  For a native binding it is
    // the host-native Ammo row the profile already names.
    uint32_t host_ammo_id = 0;
    // True only when the pack document marks the binding `host_row_domain:
    // "native"`, i.e. the list id is a host-native Ammo row that needs no
    // conversion.  Every other binding is a converted private Ammo round and is
    // resolved from `source_ammo_id` at prepare time; the module never infers
    // "native" from a numeric range.
    bool native_host_row = false;
    // Registry copy only. Input leaves these zero. Not a second host image.
    uint32_t resolved_ammo_id = 0;
    bool ammo_resolved = false;
};

// One converted host profile as the pack document declares it.  `row` is a
// caller-owned temporary 0x150 image used only for registration checks.  The
// registry does not keep it.  The unique body is the canonical span, which the
// loader writes from the same record.  PrepareUnionRows overwrites +0x00 and
// +0x04 there with the resolved row and signed-16 key, and rewrites every
// converted list id from the same-run Ammo resolver.  A missing resolver or
// installed row refuses; the document host_ammo_id is only a preview.
struct MortarSourceProfile {
    std::string source_title;
    uint32_t source_profile_id = 0;
    uint32_t source_stream_key = 0;
    uint32_t source_name_index = 0;
    uint32_t host_name_index = 0;
    bool requires_name_resource_extension = false;
    // Caller-owned temporary image. Not copied into the registry.
    uint8_t row[MORTAR_PROFILE_ROW_BYTES]{};
    std::vector<MortarAmmoBinding> ammo_bindings;
};

struct MortarPreparedProfile {
    std::string source_title;
    uint32_t source_profile_id = 0;
    uint32_t union_row = 0;
    uint32_t stream_key = 0;
    uint32_t host_name_index = 0;
    bool requires_name_resource_extension = false;
};

// A pack row that wrote one private D38 weapon-set payload.  The D38 support
// slot carries 0x4D000000|source_profile_id, and that tag stores no title, so a
// binder is always given the identity of the pack row whose payload it
// rewrites.  The same numeric support id under another source title is a
// different class-3 row.
struct MortarPayloadSource {
    std::string source_title;
};

struct MortarProfileStats {
    size_t private_rows = 0;
    size_t union_rows = 0;
    bool installed = false;
    // Ammo list slots of the prepared rows: resolved through the same-run
    // resolver, declared host-native, or still unresolved because prepare has
    // not run / refused.
    size_t resolved_ammo_bindings = 0;
    size_t native_ammo_bindings = 0;
    size_t unresolved_ammo_bindings = 0;
    std::string refusal;
};

enum class MortarInstallFault : uint32_t {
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

class MortarProfileUnion {
public:
    static MortarProfileUnion& Instance();

    // Registration during pack loading.  A duplicate (title, id), a row whose
    // self key/list/name fields do not fit the 0x150 shape, or an Ammo binding
    // that does not match the row list refuses with the reason in `error`.
    // `pack_ordinal` is the loader open-runtime-table index passed to
    // FillPlanInputs.  It is not a sorted profile index and 0 is valid.
    bool AddPrivateProfile(const MortarSourceProfile& profile, uint32_t pack_ordinal,
                           std::string* error);
    // Same-run Ammo resolver.  It maps a converted (source_title,
    // source_ammo_id) pair to the Ammo union row THIS load actually installed,
    // and must return false when it has no installed row for that identity.
    // PrepareUnionRows requires it as soon as one binding is private: without
    // it the document's host_ammo_id is only a pack preview and is never
    // written.  A binding the document marks native needs no call.
    using AmmoResolver = std::function<bool(const std::string& source_title,
                                            uint32_t source_ammo_id,
                                            uint32_t& union_ammo_id)>;
    void SetAmmoResolver(AmmoResolver resolver) { m_ammo_resolver = std::move(resolver); }

    // Global assignment after every pack is registered.  Rewrites +0x00, +0x04
    // and every bound Ammo id in the canonical span.  Idempotent until Reset().
    bool PrepareUnionRows(std::string* error);

    bool ResolveUnionRow(const std::string& source_title, uint32_t source_profile_id,
                         uint32_t& union_row) const;
    bool GetPreparedProfile(const std::string& source_title, uint32_t source_profile_id,
                            MortarPreparedProfile& profile) const;

    // Rewrite one class-3 station descriptor's 24-byte consumer payload from
    // 0x4D000000|source_profile_id to the assigned union row.  A native profile
    // index below MORTAR_PROFILE_NATIVE_ROWS is left unchanged; a reference to
    // an unregistered profile, or any other value at or above the native row
    // count, refuses.  Idempotent for an already-bound union row of this module.
    bool BindStationDescriptorPayload(const std::string& source_title,
                                      uint8_t* payload, size_t payload_bytes,
                                      std::string* error) const;

    // D38 weapon-set +0x30 Support identity.  The field is the same class-3
    // row index the station descriptor's +0x0E names, so a converted profile is
    // referenced the same way: a pack ships 0x4D000000|source_profile_id and the
    // runtime rewrites it to the union row this load assigned.  A native row
    // index below MORTAR_PROFILE_NATIVE_ROWS is a legal direct value and is
    // never rewritten; a value already naming a prepared union row of this
    // module is idempotent; every other untagged value at or above the native
    // row count refuses, because it would silently select a native row the
    // source never named (e.g. source Support 5 is the host's "l9a1 mortar").
    bool ResolveSupportReference(const std::string& source_title, uint32_t value,
                                 uint32_t& union_row, std::string* error) const;
    bool IsPreparedUnionRow(uint32_t value) const;
    bool BindD38SupportSlot(uint8_t* payload, size_t payload_bytes,
                            const MortarPayloadSource& source, std::string* error) const;
    // `physical_rows_base` is the private D38 union payload (physical 0x38 rows
    // with a leading union-index dword), so row i's consumer payload starts at
    // +4.  `row_sources` must hold `private_rows` entries in that order.
    bool BindD38PrivatePayload(uint8_t* physical_rows_base, size_t private_rows,
                               const MortarPayloadSource* row_sources,
                               std::string* error) const;

    // Code install.  Preflight records one POD page per shared code page
    // (GetSystemInfo page size, no VirtualQuery) and does not patch.  Apply
    // and Restore always reopen those pages.  owed is not proof the page is
    // still writable.  The first successful open is the only original recorded.
    // Each page is settled on its own.  Applied sites owe a flush before any
    // restore write.  Restore and FinishRestore return true only when no page
    // is owed and no code flush is owed.  applied/installed are not that proof.
    // They do not pause, resume, allocate, free, or log.  FinishRestore does not release the arena.
    bool PreflightInstall(uintptr_t host_base, std::string* error);
    bool ApplyInstallPaused();
    bool RestoreInstallPaused();
    bool FinishRestore();
    MortarInstallFault LastFault() const { return m_fault; }
    const char* FaultText() const;

    bool IsInstalled() const { return m_installed; }

    // True while a non-noop apply is active or its restore record is still
    // held.  FinishRestore is what clears a successful restore.  A no-private
    // no-op does not set this.
    bool HasRetainedTable() const;

    // Installed span base (row 0), or nullptr unless Apply committed.
    // Non-owning.  A restored address is not reported as active.
    const uint8_t* GetInstalledProfileTable() const;
    size_t GetInstalledProfileCount() const;

    // Resolved canonical handle and the pack_ordinal it was planned with.
    // False before PrepareUnionRows succeeds.
    bool CanonicalHandle(const std::string& source_title, uint32_t source_profile_id,
                         uint32_t& pack_ordinal, RowHandle& out) const;

    MortarProfileStats Stats() const;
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

    struct ProfileMeta {
        std::string source_title;
        uint32_t pack_ordinal = 0;
        uint32_t source_profile_id = 0;
        uint32_t source_stream_key = 0;
        uint32_t source_name_index = 0;
        uint32_t host_name_index = 0;
        bool requires_name_resource_extension = false;
        std::vector<MortarAmmoBinding> ammo_bindings;
        RowHandle handle{};
        uint32_t union_row = 0;
        uint32_t stream_key = 0;
    };
public:

    struct OperandScratch {
        uint8_t* instruction = nullptr;
        uint32_t original = 0;
        uint32_t replacement = 0;
        uint32_t protection = 0;
        uint8_t field_offset = 0;
        uint8_t instruction_size = 0;
        uint8_t instruction_bytes[15]{};
        uint8_t writable = 0;
    };

    struct BoundScratch {
        uint8_t* instruction = nullptr;
        uint32_t original = 0;
        uint32_t replacement = 0;
        uint32_t protection = 0;
        uint8_t field_offset = 0;
        uint8_t width = 0;
        uint8_t instruction_size = 0;
        uint8_t instruction_bytes[15]{};
        uint8_t writable = 0;
    };

    struct D38Restore {
        uint8_t* address = nullptr;
        uint32_t original = 0;
    };
    struct PageDebt {
        uint8_t* page = nullptr;
        uint32_t original = 0;
        uint8_t original_known = 0;
        uint8_t owed = 0;
    };

    static constexpr size_t kPageDebtCapacity = 128;
private:

    static constexpr size_t kOperandScratchCapacity = 64;
    static constexpr size_t kBoundScratchCapacity = 4;

    std::vector<ProfileMeta> m_rows;
    std::vector<D38Restore> m_d38;
    uint32_t m_entries = 0;
    bool m_prepared = false;
    bool m_installed = false;
    bool m_noop = false;
    Phase m_phase = Phase::kIdle;
    MortarInstallFault m_fault = MortarInstallFault::kNone;
    std::string m_refusal;
    uintptr_t m_host_base = 0;
    uint8_t* m_span = nullptr;
    uint32_t m_span_generation = 0;
    size_t m_operand_count = 0;
    size_t m_bound_count = 0;
    size_t m_protected_operands = 0;
    size_t m_protected_bounds = 0;
    size_t m_applied_operands = 0;
    size_t m_applied_bounds = 0;
    size_t m_operand_protect_pending = 0;
    size_t m_bound_protect_pending = 0;
    bool m_bytes_dirty = false;
    bool m_flush_owed = false;
    OperandScratch m_operands[kOperandScratchCapacity]{};
    BoundScratch m_bounds[kBoundScratchCapacity]{};
    PageDebt m_pages[kPageDebtCapacity]{};
    size_t m_page_count = 0;
    uint32_t m_page_size = 0;
    AmmoResolver m_ammo_resolver;

    void ClearInstallScratch();
    bool UndoD38OutsidePause();
    bool RecordD38SupportBinds(std::string* error);
    bool CapturePageSize();
    bool NoteCodePages(const void* address, size_t size);
    bool OpenCodePages();
    bool SettleCodePages();
    bool CodePagesOwed() const;
};

} // namespace aio

#endif // AIO_STATION_MORTAR_UNION_H
