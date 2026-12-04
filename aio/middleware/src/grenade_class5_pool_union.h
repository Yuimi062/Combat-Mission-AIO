#pragma once

#ifndef AIO_GRENADE_CLASS5_POOL_UNION_H
#define AIO_GRENADE_CLASS5_POOL_UNION_H

// Vehicle class-5 smoke/loadout pools: the 0x30-stride ammo/loadout pool the
// class-5 station constructor and the smoke consumer index with the station
// descriptor payload.
//
// Native geometry (both titles):
//   consumer row base  CMBS 0x00B94C34 / CMSF2 0x00B8F454
//   physical base      consumer - 4 (each physical row starts with a u32 prefix)
//   stride             0x30
//   logical row        0x2C: every captured consumer reads a field at
//                      +0x00..+0x2B. The dword at consumer+0x2C is the NEXT
//                      physical row's prefix (row 1's prefix is the value 1 at
//                      0xB8F480), never a field of this row.
//   native rows        CMBS 11 [0xB94C34,0xB94E44) / CMSF2 20
//                      [0xB8F454,0xB8F814); the successor 0x14-stride table
//                      begins at 0xB8F814, so the pool cannot grow in place
//                      (the 20 native consumer windows end at 0xB8F810, the
//                      following zero dword)
//
// Consumer fields (captured operand sites in FUN_00757B80 / FUN_00765080 /
// FUN_00759A60 / FUN_00788B70 / FUN_006D0EB0 / FUN_00550A80 and their source
// mirrors):
//   +0x00  u32  Grenade row reference. The consumer multiplies by 0x2C and
//               reads the Grenade row payload at 0x00ADD198 (row + 8); for a
//               private row this module writes the installed row the Grenade
//               table union resolved for the row's (source_title, id).
//   +0x04  f32  effect scalar          +0x08  f32  rate/scalar
//   +0x0C  u32  count factor           +0x10  u32  count
//   +0x14  u32  multiplier             +0x18  u32  duration operand
//   +0x1C  u8   turret/gate flag       +0x20  f32  spread base
//   +0x24  f32  spread degrees         +0x28  u32  host sound-definition id
//
// The +0x28 field is a title-local sound-definition index in the source data.
// The pack producer resolves it by the definition name through the per-title
// 0x54-byte sound tables (CMBS 0x00D47AE4 / CMSF2 0x00E24E24) and writes the
// HOST id into the private row; it never copies the source number and never
// assumes the same number names the same sound.  Zero is the legal no-sound
// sentinel: the native packet wrapper (FUN_006CAE60 / FUN_006D31F0) returns
// before constructing anything when the id is zero.  This module therefore
// refuses a private row whose +0x28 is neither zero nor a host table id that
// carries a definition name, instead of installing a row that would play a
// different or no sound.
// The Grenade row payload +0x00 selects the 0x0C-stride class/effect table at
// 0xB224DC: a nonzero value with a nonzero class byte makes the smoke consumer
// double the effect. That read is one of the Grenade table union's captured
// class operands (0x00365F32), so a private pool row that points at an appended
// Grenade row reaches the appended class row and reproduces the source x2
// branch instead of losing it.
//
// A pack declares the source pool rows converted vehicles reference and the
// class-5 station descriptor rows that must point at the canonical pool rows.
// Before the descriptor install, every private pool row's +0x00 tag
// (0x48000000|source_grenade_id) is replaced with the Grenade row that union
// resolved for that row's own source title. A tag with no registered identity
// refuses preparation. The file record is physical [prefix u32][logical 0x2C];
// the consumer span is logical, so preparation moves the logical bytes to the
// row start when the prefix still equals the declared canonical row. Descriptor
// bindings must name that same canonical row. pack_ordinal is the loader
// open-runtime-table index; 0 is valid and 0xFFFFFFFF is unset.

#include <stdint.h>
#include <stddef.h>
#include <string>
#include <vector>

#include "grenade_table_union.h"

namespace aio {

constexpr uintptr_t GRENADE_CLASS5_POOL_NATIVE_RVA = 0x0078F454; // 0x00B8F454
constexpr uint32_t  GRENADE_CLASS5_POOL_NATIVE_ROWS = 20;
constexpr size_t    GRENADE_CLASS5_POOL_STRIDE = 0x30;
constexpr size_t    GRENADE_CLASS5_POOL_ROW_BYTES = 0x2C;
constexpr size_t    GRENADE_CLASS5_POOL_KEY_OFFSET = 0x00;
constexpr size_t    GRENADE_CLASS5_POOL_SOUND_ID_OFFSET = 0x28;

// The row +0x28 sound-definition index.  The two readers are separate titles:
// FUN_006D2BD0 is the source build's reader (0x00D47AE4 + id*0x54) and
// FUN_006CA840 is the host build's reader (0x00E24E24 + id*0x54); both return
// without playing when id > the title's own limit.  A pool row may therefore
// carry zero (the no-sound sentinel), a host id that names a host definition, or
// a private id inside the middleware's own registered domain, which the private
// sound detour on the host reader serves instead of the host table.
constexpr uintptr_t GRENADE_CLASS5_SOUND_TABLE_RVA = 0x00A24E24; // 0x00E24E24
constexpr uint32_t  GRENADE_CLASS5_SOUND_ENTRY_STRIDE = 0x54;
constexpr uint32_t  GRENADE_CLASS5_SOUND_MAX_ID = 0x4EF;

// A private class-5 station descriptor stores this tag in its 24-byte consumer
// payload's +0x0E dword (the pool index the native case-1 constructor reads).
// The loader replaces it with the union pool row assigned to
// (source_title, source_pool_index); the tag itself is never a pool index.
constexpr uint32_t GRENADE_CLASS5_POOL_REFERENCE_BASE = 0x4E000000;
constexpr uint32_t GRENADE_CLASS5_POOL_REFERENCE_MASK = 0x00FFFFFF;

struct GrenadeClass5PoolSourceRow {
    std::string source_title;
    uint32_t source_pool_index = 0;    // source descriptor payload / pool index
    uint32_t source_grenade_id = 0;    // identity of the Grenade row +0x00 names
    // Loader open-runtime-table index. 0 is valid. The default is unset.
    uint32_t pack_ordinal = kUnsetPackOrdinal;
    // The document's sound identity for +0x28.  "resolved_sound_identity" means
    // the producer resolved the source definition name to a host definition and
    // wrote the host id into the row; "silent_no_sound" means the source id is
    // zero and the row keeps zero; "resolved_private_sound_identity" means the
    // row carries a private sound-definition id derived as
    // kPrivateSoundIdBase + source_sound_id.  A raw source id is never accepted.
    std::string sound_status;
    std::string sound_name;
    uint32_t source_sound_id = 0;
    uint32_t host_sound_id = 0;
    // Declared private identity for "resolved_private_sound_identity": the id and
    // name the producer's sound export wrote.  Both are checked against the
    // derived id and against the definition the module registry holds; the
    // registry proves id/name agreement only, not which pack registered it, so
    // same-run ownership stays the builder's check.  The native host id must stay
    // unset (0) in that state.
    uint32_t private_definition_id = 0;
    std::string private_definition_name;
    // The document's canonical pool row. Preparation resolves
    // (pack_ordinal, source_pool_index) and refuses a row that is not that
    // handle.
    uint32_t declared_union_pool_row = 0;
    uint8_t row[GRENADE_CLASS5_POOL_ROW_BYTES]{};  // source logical row bytes
};

struct GrenadeClass5PoolPreparedRow {
    std::string source_title;
    uint32_t source_pool_index = 0;
    uint32_t union_pool_row = 0;       // canonical Resolve row
    uint32_t grenade_row = 0;          // installed Grenade row written at +0x00
};

struct GrenadeClass5PoolDescriptorBinding {
    std::string source_title;
    uint32_t source_descriptor_id = 0;
    uint32_t source_pool_index = 0;
    // Deterministic union assignment the pack document declared; preparation
    // refuses a stale document rather than pointing a descriptor at another
    // pack's row.
    uint32_t declared_union_pool_row = 0;
};

struct GrenadeClass5PoolStats {
    size_t private_rows = 0;
    size_t descriptor_bindings = 0;
    size_t native_rows = 0;
    size_t union_rows = 0;
    bool prepared = false;
    bool installed = false;
};

enum class GrenadeClass5InstallFault : uint32_t {
    kNone = 0,
    kNotPreflighted,
    kAlreadyActive,
    kSiteMismatch,
    kSpanMoved,
    kProtectFailed,
    kWriteFailed,
    kFlushFailed,
    kRestoreWriteFailed,
    kRestoreProtectFailed,
    kRestoreFlushFailed,
    kFinishNotRestored,
};

class GrenadeClass5PoolUnion {
public:
    static GrenadeClass5PoolUnion& Instance();
    uint32_t EntryCount() const { return m_entry_count; }

    bool AddPoolRow(const GrenadeClass5PoolSourceRow& row, std::string* error);
    bool AddDescriptorBinding(const GrenadeClass5PoolDescriptorBinding& binding,
                              std::string* error);

    // Requires GrenadeTableUnion::PrepareUnionRows to have run: every private
    // pool row's +0x00 tag resolves through that union. Resolves the canonical
    // pool row, refuses a declared row that is not that handle, rewrites the
    // physical file record into the logical consumer layout, and writes the
    // installed Grenade row at +0x00. Returns true when no row was registered
    // and no descriptor binding is waiting.
    bool PreparePoolRows(std::string* error);

    bool ResolvePoolRow(const std::string& source_title, uint32_t source_pool_index,
                        uint32_t& union_pool_row) const;
    // The union pool row a class-5 station descriptor's payload +0x0E must
    // carry. A registered descriptor whose declared row is not the canonical
    // row refuses preparation, so a successful call always matches the prepared
    // table.
    bool ResolveDescriptorPoolRow(const std::string& source_title,
                                  uint32_t source_descriptor_id,
                                  uint32_t& union_pool_row) const;

    // Rewrite one class-5 station descriptor's 24-byte consumer payload from the
    // 0x4E000000|source_pool_index tag to the union pool row. A native pool
    // index below GRENADE_CLASS5_POOL_NATIVE_ROWS is left unchanged; a tag
    // whose pool row is not registered, or any other untagged value at or above
    // the native row count, refuses. Idempotent for a value this module already
    // assigned.
    bool BindStationDescriptorPayload(const std::string& source_title,
                                      uint8_t* payload, size_t payload_bytes,
                                      std::string* error) const;

    bool GetPreparedRow(const std::string& source_title, uint32_t source_pool_index,
                        GrenadeClass5PoolPreparedRow& row) const;
    size_t GetPreparedRowCount() const { return m_rows.size(); }
    GrenadeClass5PoolStats Stats() const;

    // Code install. Preflight runs before the outer pause and checks the host
    // sound-definition name. Apply and Restore run only while the caller
    // already holds that pause. They do not pause, allocate, log, or build a
    // string. Restore undoes every operand, page protection and flush,
    // including a partial Apply. FinishRestore runs only after resume is
    // proven and does not release the arena.
    bool PreflightInstall(uintptr_t host_base, std::string* error);
    bool ApplyInstallPaused();
    bool RestoreInstallPaused();
    bool FinishRestore();
    GrenadeClass5InstallFault LastFault() const { return m_fault; }

    bool IsInstalled() const { return m_installed; }

    // True while a non-noop apply is active or its operand, page or flush
    // record is still held. A borrowed span pointer alone does not set this.
    bool HasRetainedTable() const;

    const uint8_t* GetInstalledPoolTable() const;      // consumer row 0
    size_t GetInstalledPoolRowCount() const;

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

    struct PoolMeta {
        std::string source_title;
        uint32_t pack_ordinal = kUnsetPackOrdinal;
        uint32_t source_pool_index = 0;
        uint32_t source_grenade_id = 0;
        uint32_t declared_union_pool_row = 0;
        uint32_t content_hash = 0;

        std::string sound_status;
        std::string sound_name;
        uint32_t source_sound_id = 0;
        uint32_t host_sound_id = 0;
        uint32_t private_definition_id = 0;
        std::string private_definition_name;
        RowHandle handle{};
        uint32_t union_pool_row = 0;
        uint32_t grenade_row = 0;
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

    static constexpr size_t kSiteCapacity = 32;
    static constexpr size_t kPageCapacity = 64;

    GrenadeClass5PoolUnion() = default;
    void ClearInstallScratch();
    bool DebtOutstanding() const;
    bool OpenPage(PageRecord& page);
    bool OpenRange(uintptr_t address, size_t bytes);
    bool SettlePage(PageRecord& page);

    std::vector<PoolMeta> m_rows;
    std::vector<GrenadeClass5PoolDescriptorBinding> m_bindings;
    uint32_t m_entry_count = 0;
    bool m_prepared = false;
    bool m_installed = false;
    bool m_noop = false;
    Phase m_phase = Phase::kIdle;
    GrenadeClass5InstallFault m_fault = GrenadeClass5InstallFault::kNone;
    uintptr_t m_host_base = 0;
    uint32_t m_page_size = 0;
    uint32_t m_span_generation = 0;
    uint8_t* m_span = nullptr;
    size_t m_site_count = 0;
    size_t m_page_count = 0;
    SiteRecord m_sites[kSiteCapacity]{};
    PageRecord m_pages[kPageCapacity]{};
};

} // namespace aio

#endif // AIO_GRENADE_CLASS5_POOL_UNION_H
