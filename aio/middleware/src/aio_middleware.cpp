#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <string>
#include <cstdio>
#include <cstring>
#include <vector>
#include <algorithm>
#include <filesystem>
#include <exception>
#include "aio_runtime_install.h"
#include "log.h"
#include "shadow_table.h"
#include "canonical_tables.h"
#include "pak_loader.h"
#include "grenade_table_union.h"
#include "grenade_class5_pool_union.h"
#include "station_mortar_union.h"
#include "hooks.h"
#include "native_table_rebase.h"
#include "vehicle_fx_table_union.h"
#include "personnel_native_rows.h"
#include "editor_selector.h"
#include "air_support_union.h"
#include "aio_sound_private.h"
#include "gun_primary_capability.h"
#include "tow2b_repair.h"
#include "wave1_terrain_unlock.h"
#include "weather_climate_unlock.h"
#include "foliage_table_union.h"
#include "facade_style_table_union.h"
#include "roof_style_table_union.h"
#include "indep_building_runtime.h"
#include "wall_damage_sidecar.h"
static_assert(sizeof(void*) == 4, "CMSF2 middleware requires x86");

namespace aio {

// Middleware runtime context
struct MiddlewareContext {
    HMODULE dll_module = NULL;
    uintptr_t host_base = 0;
    char host_path[MAX_PATH] = { 0 };
    bool is_cmsf2 = false;
    bool initialized = false;
    bool packs_loaded = false;
    bool hooks_installed = false;
    std::string base_dir;
    std::string initialization_error;
};

static MiddlewareContext g_ctx;
static volatile LONG g_initialize_started = 0;
static volatile LONG g_initialize_complete = 0;
static volatile LONG g_initialize_result = ERROR_IO_PENDING;
// One outer pause covers every native-table apply. Pool operands are part of
// that batch: the shadow flag is set only after ApplyCanonicalNativeTablesPaused
// returns true, and cleared only after that batch's restore is proven.
enum class PausedAttempt : uint8_t {
    CommonBatch,
    Mortar,
    Air,
    Grenade,
    Class5,
};

static constexpr uint8_t kPausedAttemptCapacity = 5;

struct OuterInstallSession {
    bool sv_installed = false;
    bool common_begun = false;
    bool common_sealed = false;
    bool air_preflighted = false;
    bool mortar_preflighted = false;
    bool grenade_preflighted = false;
    bool class5_preflighted = false;
    bool pool_registered = false;
    bool editor_installed = false;
    bool gun_bound = false;
    bool sound_installed = false;
    bool hooks_inited = false;
    bool hooks_attempted = false;
    bool hooks_preflighted = false;
    PausedAttempt attempts[kPausedAttemptCapacity]{};
    uint8_t attempt_count = 0;
    bool callable_exposed = false;
};

static bool g_install_reentry_blocked = false;
static bool g_outer_resume_proven = false;

static bool ApplyPausedAttempt(PausedAttempt kind) {
    switch (kind) {
    case PausedAttempt::CommonBatch:
        return ApplyCanonicalNativeTablesPaused();
    case PausedAttempt::Mortar:
        return MortarProfileUnion::Instance().ApplyInstallPaused();
    case PausedAttempt::Air:
        return ApplyAirSupportUnionsPaused();
    case PausedAttempt::Grenade:
        return GrenadeTableUnion::Instance().ApplyInstallPaused();
    case PausedAttempt::Class5:
        return GrenadeClass5PoolUnion::Instance().ApplyInstallPaused();
    }
    return false;
}

static bool RestorePausedAttempt(PausedAttempt kind) {
    switch (kind) {
    case PausedAttempt::CommonBatch:
        return RestoreCanonicalNativeTablesPaused();
    case PausedAttempt::Mortar:
        return MortarProfileUnion::Instance().RestoreInstallPaused();
    case PausedAttempt::Air:
        return RestoreAirSupportUnionsPaused();
    case PausedAttempt::Grenade:
        return GrenadeTableUnion::Instance().RestoreInstallPaused();
    case PausedAttempt::Class5:
        return GrenadeClass5PoolUnion::Instance().RestoreInstallPaused();
    }
    return false;
}

static bool FinishPausedAttempt(PausedAttempt kind) {
    switch (kind) {
    case PausedAttempt::CommonBatch:
        return FinishCanonicalNativeTableRestore();
    case PausedAttempt::Mortar:
        return MortarProfileUnion::Instance().FinishRestore();
    case PausedAttempt::Air:
        return FinishAirSupportRestore();
    case PausedAttempt::Grenade:
        return GrenadeTableUnion::Instance().FinishRestore();
    case PausedAttempt::Class5:
        return GrenadeClass5PoolUnion::Instance().FinishRestore();
    }
    return false;
}

static const char* PausedAttemptFailure(PausedAttempt kind) {
    switch (kind) {
    case PausedAttempt::CommonBatch:
        return "Canonical native table batch apply failed; keep DLL and directory storage resident";
    case PausedAttempt::Mortar:
        return "Mortar profile union apply failed; keep DLL and directory storage resident";
    case PausedAttempt::Air:
        return "Air-support union apply failed; keep DLL and directory storage resident";
    case PausedAttempt::Grenade:
        return "Grenade table union apply failed; keep DLL and directory storage resident";
    case PausedAttempt::Class5:
        return "Grenade class-5 pool union apply failed; keep DLL and directory storage resident";
    }
    return "Native table apply failed; keep DLL and directory storage resident";
}

static bool AttemptWasEntered(const OuterInstallSession& session, PausedAttempt kind) {
    for (uint8_t i = 0; i < session.attempt_count; ++i) {
        if (session.attempts[i] == kind) return true;
    }
    return false;
}

// Caller already holds the outer pause. No allocation, log, free, or string work.
static bool RestoreEnteredAndPreflighted(OuterInstallSession& session) {
    bool native_ok = true;
    for (uint8_t i = session.attempt_count; i > 0; --i) {
        if (!RestorePausedAttempt(session.attempts[i - 1])) native_ok = false;
    }
    if (session.class5_preflighted && !AttemptWasEntered(session, PausedAttempt::Class5)) {
        if (!RestorePausedAttempt(PausedAttempt::Class5)) native_ok = false;
    }
    if (session.grenade_preflighted && !AttemptWasEntered(session, PausedAttempt::Grenade)) {
        if (!RestorePausedAttempt(PausedAttempt::Grenade)) native_ok = false;
    }
    if (session.air_preflighted && !AttemptWasEntered(session, PausedAttempt::Air)) {
        if (!RestorePausedAttempt(PausedAttempt::Air)) native_ok = false;
    }
    if (session.mortar_preflighted && !AttemptWasEntered(session, PausedAttempt::Mortar)) {
        if (!RestorePausedAttempt(PausedAttempt::Mortar)) native_ok = false;
    }
    if (session.common_begun && !AttemptWasEntered(session, PausedAttempt::CommonBatch)) {
        if (!RestorePausedAttempt(PausedAttempt::CommonBatch)) native_ok = false;
    }
    if (native_ok && session.pool_registered) {
        ShadowTable::Instance().SetPoolUnionInstalled(false);
    }
    return native_ok;
}

static bool FinishRestoredAttempts(const OuterInstallSession& session) {
    bool ok = true;
    for (uint8_t i = 0; i < session.attempt_count; ++i) {
        if (!FinishPausedAttempt(session.attempts[i])) ok = false;
    }
    if (session.class5_preflighted && !AttemptWasEntered(session, PausedAttempt::Class5)) {
        if (!FinishPausedAttempt(PausedAttempt::Class5)) ok = false;
    }
    if (session.grenade_preflighted && !AttemptWasEntered(session, PausedAttempt::Grenade)) {
        if (!FinishPausedAttempt(PausedAttempt::Grenade)) ok = false;
    }
    if (session.air_preflighted && !AttemptWasEntered(session, PausedAttempt::Air)) {
        if (!FinishPausedAttempt(PausedAttempt::Air)) ok = false;
    }
    if (session.mortar_preflighted && !AttemptWasEntered(session, PausedAttempt::Mortar)) {
        if (!FinishPausedAttempt(PausedAttempt::Mortar)) ok = false;
    }
    if (session.common_begun && !AttemptWasEntered(session, PausedAttempt::CommonBatch)) {
        if (!FinishPausedAttempt(PausedAttempt::CommonBatch)) ok = false;
    }
    return ok;
}

static void BlockInstallReentry() {
    g_install_reentry_blocked = true;
    CanonicalTables::Instance().RetainAfterRestoreFailure();
}

// True when this thread may log. False when a pause is still held.
static bool ResumeOuterPause(NativeTablePause* pause) {
    if (pause == nullptr) return false;
    if (!ResumeNativeTablePause(pause)) {
        RetainNativeTablePause(pause);
        OutputDebugStringA("[Middleware] Outer thread resume is unproven; retaining records, "
                           "no logger call\n");
        BlockInstallReentry();
        return false;
    }
    ReleaseNativeTablePause(pause);
    g_outer_resume_proven = true;
    return true;
}

static NativeTablePause* BeginOuterPause() {
    g_outer_resume_proven = false;
    NativeTablePause* pause = PrepareNativeTablePause();
    if (pause == nullptr || !SuspendNativeTablePause(pause)) {
        if (pause != nullptr) ReleaseNativeTablePause(pause);
        OutputDebugStringA("[Middleware] Outer thread suspend failed; retaining records, "
                           "no logger call\n");
        BlockInstallReentry();
        return nullptr;
    }
    return pause;
}

// Roll back a batch that has already been preflighted. The attempt count is
// advanced before every Apply call, so a false return is included here.
static bool AbortPausedTransaction(OuterInstallSession& session,
                                   NativeTablePause* pause,
                                   bool keep_native_tables) {
    bool hooks_ok = true;
    if (session.hooks_preflighted &&
        !Hooks::Instance().UninstallNonSoldierHooksPaused()) hooks_ok = false;
    const bool native_ok = RestoreEnteredAndPreflighted(session);
    const bool sv_removed = native_ok && hooks_ok && !keep_native_tables && session.sv_installed
        ? UninstallSoldierViewOverflowHooks() : !session.sv_installed;
    const bool resumed = ResumeOuterPause(pause);
    if (!resumed) return false;
    const bool sv_ok = !session.sv_installed ||
        (sv_removed && SoldierViewOverflowRollbackFailure() == 0);
    if (session.hooks_preflighted && !session.callable_exposed &&
        !Hooks::Instance().FinishUninstallAfterResume()) hooks_ok = false;
    if (session.callable_exposed) {
        BlockInstallReentry();
        g_ctx.initialization_error = "Late abort restored native routes but callback quiescence is unproven; resident records retained";
        return false;
    }
    bool finish_ok = false;
    if (native_ok && sv_ok) finish_ok = FinishRestoredAttempts(session);
    if (!native_ok || !sv_ok || !hooks_ok || !finish_ok || keep_native_tables) {
        BlockInstallReentry();
        AIO_LOG_ERROR("[Middleware] Abort left unproven hooks or native table state; keeping all resident records");
        return false;
    }
    if (!CanonicalTables::Instance().ReleaseAfterRestore()) {
        BlockInstallReentry();
        AIO_LOG_ERROR("[Middleware] Native restore was proven but canonical arena release was refused");
        return false;
    }
    session.sv_installed = false;
    return true;
}

// Preparation failed before any native Apply. Undo every prepared record under
// the same single pause, then remove early SV only after native restoration.
static bool AbortPreflight(OuterInstallSession& session) {
    NativeTablePause* pause = BeginOuterPause();
    if (!pause) return false;
    const bool native_ok = RestoreEnteredAndPreflighted(session);
    const bool sv_removed = native_ok && session.sv_installed
        ? UninstallSoldierViewOverflowHooks() : !session.sv_installed;
    const bool resumed = ResumeOuterPause(pause);
    if (!resumed) return false;
    const bool sv_ok = !session.sv_installed ||
        (sv_removed && SoldierViewOverflowRollbackFailure() == 0);
    bool finish_ok = false;
    if (native_ok && sv_ok) finish_ok = FinishRestoredAttempts(session);
    if (!native_ok || !sv_ok || !finish_ok) {
        BlockInstallReentry();
        AIO_LOG_ERROR("[Middleware] Preflight abort could not prove native/SoldierView restoration; retaining canonical arena");
        return false;
    }
    CanonicalTables::Instance().AbandonUnpatched();
    session.sv_installed = false;
    return true;
}

static void RestoreWave1TerrainUnlockIfInstalled(const char* why);
static bool RestoreWeatherClimateUnlockIfInstalled(const char* why);

static bool RestorePostResumeModules(OuterInstallSession& session) {
    bool ok = true;
    if (WeatherClimateUnlock::Instance().IsDirty() &&
        !RestoreWeatherClimateUnlockIfInstalled("outer transaction abort")) ok = false;
    if (Wave1TerrainUnlock::Instance().IsDirty()) {
        RestoreWave1TerrainUnlockIfInstalled("outer transaction abort");
        if (Wave1TerrainUnlock::Instance().HadResumeFailure()) ok = false;
    }
    if (session.editor_installed) {
        EditorSelector::Instance().UninstallRebase();
        session.editor_installed = false;
    }
    if (session.sound_installed) {
        if (!UninstallPrivateSoundHook()) ok = false;
        session.sound_installed = false;
    }
    if (session.gun_bound) {
        const GunUninstallResult result = UninstallGunPrimaryCapability();
        if (result.rows_kept_bound != 0) ok = false;
        session.gun_bound = false;
    }
    return ok;
}

static bool AbortInstalledTransaction(OuterInstallSession& session,
                                      bool hooks_may_be_live,
                                      const char* reason) {
    const bool modules_ok = RestorePostResumeModules(session);
    bool hooks_known = true;
    if (hooks_may_be_live) {
        hooks_known = Hooks::Instance().PreflightUninstallAfterFailure();
        session.hooks_preflighted = true;
    }
    NativeTablePause* pause = BeginOuterPause();
    if (!pause) return false;
    const bool complete = AbortPausedTransaction(session, pause, !modules_ok || !hooks_known);
    if (!g_outer_resume_proven) return false;
    g_ctx.initialization_error = reason;
    if (session.hooks_inited) {
        IndepBuildingRuntime::Instance().SetHooksReady(false);
        if (complete) IndepBuildingRuntime::Instance().Reset();
        WallDamageSidecar::Instance().SetHookReady(false);
        if (complete) WallDamageSidecar::Instance().Clear();
    }
    if (complete) aio::UninstallTow2bRepair();
    if (complete) AIO_LOG_ERROR("[Middleware] %s; applied native state was restored", reason);
    return complete;
}

static void RestoreWave1TerrainUnlockIfInstalled(const char* why) {
    if (!Wave1TerrainUnlock::Instance().IsDirty()) return;
    if (Wave1TerrainUnlock::Instance().HadResumeFailure()) {
        OutputDebugStringA("[Middleware] Wave 1 thread resume failed; skipping logger/uninstall\n");
        return;
    }
    std::string err;
    if (!Wave1TerrainUnlock::Instance().Uninstall(&err)) {
        if (Wave1TerrainUnlock::Instance().HadResumeFailure()) {
            OutputDebugStringA("[Middleware] Wave 1 uninstall failed to resume threads\n");
            return;
        }
        AIO_LOG_ERROR("[Middleware] Wave 1 terrain unlock could not be restored after %s (%s)",
                      why, err.c_str());
        return;
    }
    AIO_LOG_ERROR("[Middleware] Wave 1 terrain unlock restored to native state after %s", why);
}

static bool RestoreWeatherClimateUnlockIfInstalled(const char* why) {
    if (!WeatherClimateUnlock::Instance().IsDirty()) return true;
    if (WeatherClimateUnlock::Instance().HadResumeFailure()) {
        OutputDebugStringA("[Middleware] WeatherClimate thread resume failed; skipping logger/uninstall\n");
        return false;
    }
    std::string err;
    if (!WeatherClimateUnlock::Instance().Uninstall(&err)) {
        if (WeatherClimateUnlock::Instance().HadResumeFailure()) {
            OutputDebugStringA("[Middleware] WeatherClimate thread resume failed during rollback\n");
            return false;
        }
        AIO_LOG_ERROR("[Middleware] WeatherClimate unlock could not be restored after %s (%s)",
                      why, err.c_str());
        return false;
    }
    AIO_LOG_ERROR("[Middleware] WeatherClimate unlock restored to native state after %s", why);
    return true;
}


// Global crash-diagnostics Vectored Exception Handler
static LONG WINAPI AioCrashHandler(PEXCEPTION_POINTERS pExceptionInfo) {
    if (!pExceptionInfo || !pExceptionInfo->ExceptionRecord) return EXCEPTION_CONTINUE_SEARCH;
    DWORD code = pExceptionInfo->ExceptionRecord->ExceptionCode;
    if (code == 0xC0000005 || code == 0xC0000409 || code == 0xC00000FD) {
        uintptr_t fault_ip = reinterpret_cast<uintptr_t>(pExceptionInfo->ExceptionRecord->ExceptionAddress);
        PCONTEXT ctx = pExceptionInfo->ContextRecord;
        uintptr_t access_type = 0;
        uintptr_t fault_addr = 0;
        if (code == 0xC0000005 && pExceptionInfo->ExceptionRecord->NumberParameters >= 2) {
            access_type = pExceptionInfo->ExceptionRecord->ExceptionInformation[0];
            fault_addr = pExceptionInfo->ExceptionRecord->ExceptionInformation[1];
        }
        AIO_LOG_ERROR("==================== [CRASH DETECTED] ====================");
        AIO_LOG_ERROR("ExceptionCode: 0x%08X at EIP: 0x%08X (RVA: 0x%08X)",
                      code, fault_ip, fault_ip - g_ctx.host_base);
        if (code == 0xC0000005) {
            AIO_LOG_ERROR("Access Violation: %s address 0x%08X",
                          access_type == 0 ? "READ" : (access_type == 1 ? "WRITE" : "EXECUTE"), fault_addr);
        }
        if (ctx) {
            AIO_LOG_ERROR("Registers: EAX=0x%08X, EBX=0x%08X, ECX=0x%08X, EDX=0x%08X",
                          ctx->Eax, ctx->Ebx, ctx->Ecx, ctx->Edx);
            AIO_LOG_ERROR("           ESI=0x%08X, EDI=0x%08X, EBP=0x%08X, ESP=0x%08X",
                          ctx->Esi, ctx->Edi, ctx->Ebp, ctx->Esp);
            uintptr_t* pStack = reinterpret_cast<uintptr_t*>(ctx->Esp);
            for (int i = 0; i < 12; ++i) {
                __try {
                    AIO_LOG_ERROR("  Stack[+0x%02X]: 0x%08X (RVA: 0x%08X)",
                                  i * 4, pStack[i], pStack[i] - g_ctx.host_base);
                } __except (EXCEPTION_EXECUTE_HANDLER) {
                    break;
                }
            }
        }
        AIO_LOG_ERROR("==========================================================");
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

// Detecting and calibrating the host process: only the process-side read lives here. Recognising that
// image as "CM Shock Force 2.exe" and every content step that depends on it is
// part of InstallRuntimeContent, so an offline drive over a privately mapped
// copy of the same executable runs the identical code with the same two inputs.
static bool DetectHostEnvironment() {
    g_ctx.host_base = reinterpret_cast<uintptr_t>(GetModuleHandleA(NULL));
    GetModuleFileNameA(NULL, g_ctx.host_path, sizeof(g_ctx.host_path));
    g_ctx.base_dir = std::filesystem::path(g_ctx.host_path).parent_path().string();
    return g_ctx.host_base != 0 && !g_ctx.base_dir.empty();
}

// Actual state of private-table preparation → installation.
// One line per family: native row count / total prepared rows / private appended rows /
// whether native consumers have switched to the merged table. `installed` is nonempty
// only when the installer actually attached the merged table (the getter returns the
// post-install table pointer); `prepared == native` means the pack has no private rows
// of that class, so the installer's no-op is valid.
static void LogPrivateUnionState() {
    auto& table = ShadowTable::Instance();

    const size_t primary_rows = table.GetPrimaryRowCount();
    AIO_LOG_INFO("[PrivateTables] Primary 0x00BF3D40/%u: prepared %zu row(s), private %zu, "
                 "native consumer=%s",
                 READER_OBSERVED_NATIVE_PRIMARY_ROWS, primary_rows,
                 primary_rows > READER_OBSERVED_NATIVE_PRIMARY_ROWS
                     ? primary_rows - READER_OBSERVED_NATIVE_PRIMARY_ROWS : 0u,
                 GetRebasedPrimaryTable() ? "rebased union" : "native (pack ships no private row)");

    const size_t d38_rows = table.GetPersonnelD38UnionEntryCount();
    AIO_LOG_INFO("[PrivateTables] Personnel D38 0x00B272C0/%u: prepared %zu row(s), private %zu, "
                 "native consumer=%s",
                 NATIVE_PERSONNEL_WEAPON_SET_ROWS, d38_rows,
                 d38_rows > NATIVE_PERSONNEL_WEAPON_SET_ROWS
                     ? d38_rows - NATIVE_PERSONNEL_WEAPON_SET_ROWS : 0u,
                 GetUnionPersonnelD38Table() ? "union payload" : "native (pack ships no private row)");

    const auto grenade = GrenadeTableUnion::Instance().Stats();
    AIO_LOG_INFO("[PrivateTables] Grenade 0x00ADD190/%u: %zu native bound row(s), %zu private "
                 "row(s), Name 0x00ADDB1C/%u, class 0x00B224D8/%u (%zu appended), consumer=%s",
                 GRENADE_NATIVE_ROWS, grenade.native_bound_rows, grenade.private_rows,
                 GRENADE_NATIVE_NAME_ROWS, GRENADE_NATIVE_CLASS_ROWS,
                 grenade.appended_class_rows,
                 grenade.installed ? "union tables" : "native (pack ships no private row)");

    const auto class5 = GrenadeClass5PoolUnion::Instance().Stats();
    AIO_LOG_INFO("[PrivateTables] Grenade class-5 pool 0x00B8F454/%u: %zu private pool row(s), "
                 "%zu descriptor binding(s), consumer=%s",
                 GRENADE_CLASS5_POOL_NATIVE_ROWS, class5.private_rows,
                 class5.descriptor_bindings,
                 class5.installed ? "union table" : "native (pack ships no private pool row)");

    const auto mortar = MortarProfileUnion::Instance().Stats();
    AIO_LOG_INFO("[PrivateTables] Mortar class-3 profile 0x00ADDBE0/%u: %zu private profile "
                 "row(s), %zu union row(s), %zu converted/ %zu native Ammo binding(s), "
                 "consumer=%s",
                 MORTAR_PROFILE_NATIVE_ROWS, mortar.private_rows, mortar.union_rows,
                 mortar.resolved_ammo_bindings, mortar.native_ammo_bindings,
                 mortar.installed ? "union table" : "native (pack ships no private profile row)");

    const size_t d40_rows = table.GetPersonnelD40UnionEntryCount();
    AIO_LOG_INFO("[PrivateTables] Personnel D40 0x00B23EC0/%u: prepared %zu row(s), private %zu, "
                 "native consumer=%s",
                 NATIVE_PERSONNEL_D40_ROWS, d40_rows,
                 d40_rows > NATIVE_PERSONNEL_D40_ROWS
                     ? d40_rows - NATIVE_PERSONNEL_D40_ROWS : 0u,
                 GetUnionPersonnelD40Table() ? "union payload" : "native (pack ships no private row)");

    const size_t crew_rows = table.GetPersonnelCrewDefinitionUnionEntryCount();
    AIO_LOG_INFO("[PrivateTables] Crew definition 0x00C52D80/%u: prepared %zu row(s), private %zu, "
                 "native consumer=%s",
                 NATIVE_PERSONNEL_CREW_DEFINITION_ROWS, crew_rows,
                 crew_rows > NATIVE_PERSONNEL_CREW_DEFINITION_ROWS
                     ? crew_rows - NATIVE_PERSONNEL_CREW_DEFINITION_ROWS : 0u,
                 GetUnionPersonnelCrewDefinitionTable() ? "union table" : "native (pack ships no private row)");

    const size_t profile_rows = table.GetPersonnelProfileUnionEntryCount();
    AIO_LOG_INFO("[PrivateTables] Profile 0x00B6CE50/%u: prepared %zu row(s), private %zu, "
                 "native consumer=%s",
                 NATIVE_PERSONNEL_PROFILE_ROWS, profile_rows,
                 profile_rows > NATIVE_PERSONNEL_PROFILE_ROWS
                     ? profile_rows - NATIVE_PERSONNEL_PROFILE_ROWS : 0u,
                 GetUnionPersonnelProfileTable() ? "union table" : "native (pack ships no private row)");

    const size_t appearance_rows = table.GetPersonnelAppearanceUnionEntryCount();
    AIO_LOG_INFO("[PrivateTables] Appearance 0x00B2D440/%u: prepared %zu row(s), private %zu, "
                 "native consumer=%s",
                 NATIVE_PERSONNEL_APPEARANCE_ROWS, appearance_rows,
                 appearance_rows > NATIVE_PERSONNEL_APPEARANCE_ROWS
                     ? appearance_rows - NATIVE_PERSONNEL_APPEARANCE_ROWS : 0u,
                 GetUnionPersonnelAppearanceTable() ? "union table" : "native (pack ships no private row)");

    // The shared model-name view is a sparse patch list (not a contiguous table):
    // primary +0x178/+0x17C, smallarm +0x178 tag, and ammo/launcher stems are all
    // registered in the same patch list. The installer materializes it as a 328-row
    // native view plus contiguous appended rows; report the patch count and the
    // total row count after installation.
    const size_t name_view_patches = table.GetPersonnelNameViewPatchCount();
    const size_t name_view_rows =
        GetUnionPersonnelNameViewRowCount() > NATIVE_PERSONNEL_NAME_VIEW_ROWS
            ? GetUnionPersonnelNameViewRowCount()
            : static_cast<size_t>(NATIVE_PERSONNEL_NAME_VIEW_ROWS);
    AIO_LOG_INFO("[PrivateTables] Shared name-view 0x00A86F64/%u: %zu patch(es), consumer=%s (%zu row(s))",
                 NATIVE_PERSONNEL_NAME_VIEW_ROWS, name_view_patches,
                 GetUnionPersonnelNameViewTable() ? "union view table" : "native (pack ships no private view)",
                 name_view_rows);

    const size_t smallarm_rows = table.GetPersonnelSmallarmUnionEntryCount();
    AIO_LOG_INFO("[PrivateTables] Smallarm 0x00C12370/%u: prepared %zu row(s), private %zu, "
                 "consumer=%s",
                 NATIVE_PERSONNEL_SMALLARM_ROWS, smallarm_rows,
                 smallarm_rows > NATIVE_PERSONNEL_SMALLARM_ROWS
                     ? smallarm_rows - NATIVE_PERSONNEL_SMALLARM_ROWS : static_cast<size_t>(0),
                 GetUnionPersonnelSmallArmTable() ? "union table" : "native (pack ships no private row)");

    const size_t squad_rows = table.GetPersonnelSquadUnionEntryCount();
    AIO_LOG_INFO("[PrivateTables] Squad 0x00B729D0/%u: prepared %zu row(s), private %zu, "
                 "consumer=%s",
                 NATIVE_SQUAD_ROWS, squad_rows,
                 squad_rows > NATIVE_SQUAD_ROWS ? squad_rows - NATIVE_SQUAD_ROWS : 0u,
                 GetUnionPersonnelSquadTable() ? "union table" : "native (pack ships no private row)");

    const size_t ammo_model_view_rows = table.GetAmmoModelViewUnionEntryCount();
    AIO_LOG_INFO("[PrivateTables] Ammo model-view 0x00AD9854/%u: prepared %zu row(s), private %zu, "
                 "consumer=%s",
                 NATIVE_AMMO_MODEL_VIEW_ROW_COUNT, ammo_model_view_rows,
                 ammo_model_view_rows > NATIVE_AMMO_MODEL_VIEW_ROW_COUNT
                     ? ammo_model_view_rows - NATIVE_AMMO_MODEL_VIEW_ROW_COUNT : 0u,
                 GetUnionAmmoModelViewTable() ? "union table" : "native (pack ships no private row)");

    const size_t ammo_counter_rows = table.GetAmmoCounterPrivateRowCount();
    AIO_LOG_INFO("[PrivateTables] Ammo counter 0x00ADA804/%u: prepared %zu converted row(s) in "
                 "a separate 0x24 payload, %zu bound Ammo row(s); the native table/aggregate and "
                 "root+0x2A0 array are unchanged (runtime HK-AC-00..04)",
                 NATIVE_AMMO_COUNTER_ROW_COUNT, ammo_counter_rows,
                 table.GetPrivateAmmoCounterBindingCount());
    AIO_LOG_INFO("[PrivateTables] Private primary references: %zu exact tag(s) prepared",
                 Hooks::GetPrivatePrimaryReferenceCount());

    // Type_tag 10 air-support family: three physical tables installed by
    // InstallAirSupportUnions. Each line states native rows / prepared rows /
    // whether the native consumers were retargeted. No private row -> the
    // native tables stay untouched (legal no-op).
    const size_t air_aircraft_rows = table.GetAirSupportAircraftUnionEntryCount();
    const size_t air_window_rows = table.GetAirSupportWindowUnionEntryCount();
    const size_t air_weapon_rows = table.GetAirSupportWeaponUnionEntryCount();
    AIO_LOG_INFO("[PrivateTables] Air-support aircraft 0x00B74A70/%u: prepared %zu row(s), "
                 "private %zu, consumer=%s",
                 NATIVE_AIR_AIRCRAFT_ROWS, air_aircraft_rows,
                 air_aircraft_rows > NATIVE_AIR_AIRCRAFT_ROWS
                     ? air_aircraft_rows - NATIVE_AIR_AIRCRAFT_ROWS : 0u,
                 GetUnionAirSupportAircraftTable() ? "union table"
                                                   : "native (pack ships no private row)");
    AIO_LOG_INFO("[PrivateTables] Air-support window 0x00B74350/%u: prepared %zu row(s), "
                 "private %zu, consumer=%s",
                 NATIVE_AIR_WINDOW_ROWS, air_window_rows,
                 air_window_rows > NATIVE_AIR_WINDOW_ROWS
                     ? air_window_rows - NATIVE_AIR_WINDOW_ROWS : 0u,
                 GetUnionAirSupportWindowTable() ? "union table"
                                                 : "native (pack ships no private row)");
    AIO_LOG_INFO("[PrivateTables] Air-support weapon 0x00E3ECE0/%u: prepared %zu row(s), "
                 "private %zu, consumer=%s (FUN_006EE730 row bound raised by the installer)",
                 NATIVE_AIR_WEAPON_ROWS, air_weapon_rows,
                 air_weapon_rows > NATIVE_AIR_WEAPON_ROWS
                     ? air_weapon_rows - NATIVE_AIR_WEAPON_ROWS : 0u,
                 GetUnionAirSupportWeaponTable() ? "union table"
                                                 : "native (pack ships no private row)");

    const size_t pool_rows = table.GetPoolUnionRowCount();
    AIO_LOG_INFO("[PrivateTables] Pool 0x00AE0770/%u: prepared %zu row(s), private %zu, consumer=%s",
                 NATIVE_POOL_ROW_COUNT, pool_rows,
                 pool_rows > NATIVE_POOL_ROW_COUNT
                     ? pool_rows - NATIVE_POOL_ROW_COUNT : 0u,
                 table.IsPoolUnionInstalled() ? "union table"
                                              : "native (pack ships no private pool)");
}

static void InitializeMiddleware(HMODULE hModule) {
    g_ctx.dll_module = hModule;
    if (!DetectHostEnvironment()) {
        g_ctx.initialization_error = "Cannot determine host executable directory";
        return;
    }

    // The real entry hands the shared sequence the image it just identified.
    // Locals keep both C strings alive for the call and keep the assignments
    // inside the sequence non-aliasing.
    const std::string host_path = g_ctx.host_path;
    const std::string content_root = g_ctx.base_dir;
    RuntimeHostImage host;
    host.module = hModule;
    host.base = g_ctx.host_base;
    host.image_path = host_path.c_str();
    host.content_root = content_root.c_str();
    host.log_path = nullptr;
    InstallRuntimeContent(host);
}

// The one production installation sequence (see aio_runtime_install.h). Its
// only input is the host image and content root; the module list, the order and
// every check below are shared by every caller.

void InstallRuntimeContent(const RuntimeHostImage& host) {
    if (g_install_reentry_blocked || CanonicalTables::Instance().RetainedAfterRestoreFailure()) {
        g_install_reentry_blocked = true;
        g_ctx.initialization_error = "Previous native transaction has unproven restoration; re-entry blocked";
        return;
    }
    g_ctx.dll_module = host.module;
    g_ctx.host_base = host.base;
    g_ctx.base_dir = host.content_root ? host.content_root : "";
    g_ctx.host_path[0] = '\0';
    if (host.image_path) {
        std::snprintf(g_ctx.host_path, sizeof(g_ctx.host_path), "%s", host.image_path);
    }
    if (g_ctx.base_dir.empty()) {
        g_ctx.base_dir = std::filesystem::path(g_ctx.host_path).parent_path().string();
    }

    // Check whether this is the target host "CM Shock Force 2.exe"
    std::string path_str(g_ctx.host_path);
    size_t last_slash = path_str.find_last_of("\\/");
    std::string exe_name = (last_slash != std::string::npos) ? path_str.substr(last_slash + 1) : path_str;
    g_ctx.is_cmsf2 = _stricmp(exe_name.c_str(), "CM Shock Force 2.exe") == 0;

    // 1. Initialize the logging subsystem (Ring Buffer + aio_middleware.log)
    const std::string log_path = host.log_path
                                     ? std::string(host.log_path)
                                     : (std::filesystem::path(g_ctx.base_dir) /
                                        "aio_middleware.log").string();
    Logger::Instance().Init(log_path.c_str());
    AddVectoredExceptionHandler(1, AioCrashHandler);
    AIO_LOG_INFO("================================================================================");
    AIO_LOG_INFO("CMX2 All-in-One Mod Runtime Middleware (aio_middleware.dll) Loading...");
    AIO_LOG_INFO("Build: 32-bit x86 (MSVC C++17) | Target Host: CMSF2 v2.13 (ImageBase: 0x00400000)");
    AIO_LOG_INFO("Compiled: %s %s", __DATE__, __TIME__);
    AIO_LOG_INFO("================================================================================");

    // 2. Detect the host environment and ASLR base relocation
    AIO_LOG_INFO("[Middleware] Host: '%s' (Base: 0x%08X); content root: %s",
                 g_ctx.host_path, g_ctx.host_base, g_ctx.base_dir.c_str());
    if (!g_ctx.is_cmsf2) {
        g_ctx.initialization_error = "Unsupported host executable; no content or hooks initialized";
        AIO_LOG_ERROR("[Middleware] %s", g_ctx.initialization_error.c_str());
        return;
    }

    // Detours and their data must outlive every game callback, including a
    // partially installed set. Pin early so HK-MAP-FACADE remains safe even if
    // pack loading or optional content installation aborts later.
    HMODULE pinned_module = NULL;
    if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                           reinterpret_cast<LPCSTR>(&g_ctx), &pinned_module)) {
        g_ctx.initialization_error = "Cannot retain middleware module; hooks were not installed";
        AIO_LOG_ERROR("[Middleware] %s", g_ctx.initialization_error.c_str());
        return;
    }

    // 2.5 Install HK-MAP-FACADE early so extended .btt maps are refused even when
    // packs are missing, disabled, or fail to load/install later in startup.
    bool map_gate_installed =
        (g_ctx.host_base != 0) && Hooks::Instance().EnsureMapPreloadGateInstalled(g_ctx.host_base);
    if (g_ctx.host_base != 0 && !map_gate_installed) {
        AIO_LOG_WARN("[Middleware] Early HK-MAP-FACADE installation failed; will retry during Hooks::InstallAll");
    }

    auto ensure_gate_before_early_abort = [&]() {
        if (!map_gate_installed && g_ctx.host_base != 0) {
            map_gate_installed = Hooks::Instance().EnsureMapPreloadGateInstalled(g_ctx.host_base);
        }
        if (!map_gate_installed) {
            AIO_LOG_ERROR("[Middleware] CRITICAL: HK-MAP-FACADE preload refusal gate failed on early abort; "
                          "extended map refusal protection is NOT active");
            g_ctx.initialization_error += " (CRITICAL: map preload refusal gate NOT installed)";
        } else {
            AIO_LOG_INFO("[Middleware] HK-MAP-FACADE preload refusal gate remains active in "
                         "native-capability fail-closed mode");
        }
    };

    // 3. Initialize the shadow formation table (Shadow Table)
    ShadowTable::Instance().Init(g_ctx.host_base);

    // 4. Parse and load content packs (Pak Loader)
    // Prefer the game root or mods/ directory
    g_ctx.packs_loaded = PakLoader::Instance().LoadAllPacks(g_ctx.base_dir);
    if (!g_ctx.packs_loaded) {
        g_ctx.initialization_error = "Pack loading failed; hooks were not installed";
        PakLoader::Instance().Cleanup();
        ShadowTable::Instance().Cleanup();
        AIO_LOG_ERROR("[Middleware] %s", g_ctx.initialization_error.c_str());
        ensure_gate_before_early_abort();
        return;
    }

    // pak_loader/shadow_table rewrite every pack-local primary carrier through
    // that pack's declared ordinal -> persistent key -> assigned ordinal map
    // (keyed by the installed pack, so two packs of one source title keep
    // separate maps). What each carrier then holds is the assigned identity in
    // its own physical domain: class-1 station descriptors and D38/D40
    // selectors carry the reference tag 0x8000+(assigned-118), while appearance
    // condition dwords carry the physical assigned ordinal itself. The range is
    // assigned arithmetically by ShadowTable (118+i over the prepared primary
    // table), so it is not re-derived here; the cross-document boundary that
    // can actually fail (a converted selector naming a tag with no prepared
    // row) is refused by ValidatePrivatePrimaryContent() below.


    // Install TOW-2B class38=27 runtime chain BEFORE publishing any union table
    // or hook. If a loaded pack requires TOW-2B / carries class38=27 / registers
    // (CMBS, 474) and the repair fails, discard all prepared pack tables so
    // incomplete TOW content can never reach native consumers.
    if (!aio::InstallTow2bRepair(reinterpret_cast<void*>(g_ctx.host_base))) {
        const aio::Tow2bRepairState tow2b = aio::GetTow2bRepairState();
        const bool tow2b_required =
            PakLoader::Instance().HasPackRequiringTow2bRepair() ||
            ShadowTable::Instance().HasAnyShadowAmmoWithClass38(27u) ||
            tow2b.parent_host_ammo_id != 0;
        if (!tow2b_required && tow2b.efp_identity_error != nullptr) {
            AIO_LOG_INFO("[Middleware] TOW-2B class-27 repair skipped (no TOW-2B content loaded): %s",
                         tow2b.efp_identity_error);
        } else {
            g_ctx.initialization_error =
                tow2b.efp_identity_error != nullptr
                    ? std::string("TOW-2B class-27 repair required by loaded pack but failed closed: ") +
                          tow2b.efp_identity_error
                    : "TOW-2B class-27 direct-chain repair installation failed; pack content discarded";
            PakLoader::Instance().Cleanup();
            ShadowTable::Instance().Cleanup();
            g_ctx.packs_loaded = false;
            AIO_LOG_ERROR("[Middleware] %s", g_ctx.initialization_error.c_str());
            ensure_gate_before_early_abort();
            return;
        }
    }

    // The SoldierView A/B slot-cache protection family must be installed before
    // any expanded union table becomes visible to native consumers: six access
    // points address directly by union row at [+0x60]/[+0x158], so row numbers
    // above the native 31/11 limits run past the 0x1B4 object; all seven hooks
    // are required (including dtor release). On install failure, abandon all
    // table publication for this run; the union remains within the native window
    // and the native path stays safe.
    // Capacity comes from the actual row counts PakLoader planned for all enabled
    // packs, not from the installed live-table state.
    // PakLoader consumes every enabled package and materializes the sole plan
    if (!CanonicalTables::Instance().Materialized() ||
        CanonicalTables::Instance().Generation() == 0) {
        g_ctx.initialization_error = "Canonical package plan was not materialized by PakLoader";
        AIO_LOG_ERROR("[Middleware] %s", g_ctx.initialization_error.c_str());
        ensure_gate_before_early_abort();
        return;
    }
    uint32_t sv_smallarm_rows = 0;
    uint32_t sv_mortar_rows = 0;
    if (!CanonicalTables::Instance().SoldierViewPlannedRows(0, &sv_smallarm_rows) ||
        !CanonicalTables::Instance().SoldierViewPlannedRows(1, &sv_mortar_rows)) {
        g_ctx.initialization_error = "SoldierView planned row counts are not available";
        AIO_LOG_ERROR("[Middleware] %s", g_ctx.initialization_error.c_str());
        CanonicalTables::Instance().AbandonUnpatched();
        ensure_gate_before_early_abort();
        return;
    }
    if (!Hooks::InstallSoldierViewOverflowHooks(g_ctx.host_base, sv_smallarm_rows,
                                                sv_mortar_rows)) {
        g_ctx.initialization_error =
            "SoldierView overflow cache hooks were not installed; union tables were not published";
        AIO_LOG_ERROR("[Middleware] %s (smallarm rows %u, mortar rows %u)",
                      g_ctx.initialization_error.c_str(), sv_smallarm_rows, sv_mortar_rows);
        ensure_gate_before_early_abort();
        return;
    }

    OuterInstallSession session;
    session.sv_installed = true;
    auto fail_preflight = [&](const char* error) {
        g_ctx.initialization_error = error;
        if (AbortPreflight(session)) {
            AIO_LOG_ERROR("[Middleware] %s", g_ctx.initialization_error.c_str());
            ensure_gate_before_early_abort();
        }
    };

    if (!Hooks::PreparePrivatePrimaryReferences()) {
        fail_preflight("Private primary reference table preparation failed");
        return;
    }
    if (!Hooks::ValidatePrivatePrimaryContent()) {
        fail_preflight("Published converted rows name a private primary tag with no prepared private row");
        return;
    }

    EditorSelector::Instance().Init(g_ctx.host_base);
    if (!BeginCanonicalNativeTablePreflight(g_ctx.host_base)) {
        fail_preflight("Canonical native table preflight could not begin");
        return;
    }
    session.common_begun = true;
    if (!PrepareBodyNameRebase(g_ctx.host_base,
                               ShadowTable::Instance().GetBodyNamePayloadBase(),
                               ShadowTable::Instance().GetBodyNameEntryCount()) ||
        !PrepareStaticDescriptorRebase(g_ctx.host_base,
                                       ShadowTable::Instance().GetStaticDescriptorPayloadBase(),
                                       ShadowTable::Instance().GetStaticDescriptorEntryCount())) {
        fail_preflight("Canonical body-name or static-descriptor preflight failed");
        return;
    }

    const uint8_t* primary_payload = ShadowTable::Instance().GetPrimaryPayloadBase();
    const size_t primary_rows = ShadowTable::Instance().GetPrimaryRowCount();
    void* prepared_primary = nullptr;
    if (primary_payload && primary_rows > 118 &&
        !PreparePrimaryTableRebase(g_ctx.host_base, primary_payload, primary_rows,
                                   &prepared_primary)) {
        fail_preflight("Primary weapon table preflight failed");
        return;
    }
    if (Hooks::GetPrivatePrimaryReferenceCount() != 0 &&
        !PreparePrivateWeaponAliasTable(g_ctx.host_base)) {
        fail_preflight("Private weapon-id alias table preflight failed");
        return;
    }

    const uint8_t* descriptor = ShadowTable::Instance().GetAmmoDescriptorUnionPayloadBase();
    if (descriptor && !PrepareAmmoDescriptorTableUnion(g_ctx.host_base, descriptor,
            ShadowTable::Instance().GetAmmoDescriptorUnionEntryCount())) {
        fail_preflight("Ammo descriptor table preflight failed");
        return;
    }
    const uint8_t* model_view = ShadowTable::Instance().GetAmmoModelViewUnionPayloadBase();
    const size_t model_view_rows = ShadowTable::Instance().GetAmmoModelViewUnionEntryCount();
    if (model_view && model_view_rows > NATIVE_AMMO_MODEL_VIEW_ROW_COUNT &&
        !PrepareAmmoModelViewUnion(g_ctx.host_base, model_view, model_view_rows)) {
        fail_preflight("Ammo model-view union preflight failed");
        return;
    }
    if (uint8_t* ammo = ShadowTable::Instance().GetShadowAmmoTableBase()) {
        const size_t rows = SHADOW_AMMO_BASE +
            static_cast<size_t>(ShadowTable::Instance().GetShadowAmmoRegisteredSpan());
        if (!PrepareAmmoTableUnion(g_ctx.host_base, ammo, rows)) {
            fail_preflight("Ammo union preflight failed");
            return;
        }
    }

    const uint8_t* vehicle = ShadowTable::Instance().GetVehicleUnionPayloadBase();
    const size_t vehicle_rows = ShadowTable::Instance().GetVehicleUnionEntryCount();
    if (vehicle && vehicle_rows > NATIVE_VEHICLE_ROW_COUNT &&
        !PrepareVehicleTableUnion(g_ctx.host_base, vehicle, vehicle_rows, 8)) {
        fail_preflight("Vehicle union preflight failed");
        return;
    }
    const uint8_t* vehicle_fx = ShadowTable::Instance().GetVehicleFxPayloadBase();
    const size_t vehicle_fx_rows = ShadowTable::Instance().GetVehicleFxEntryCount();
    if (vehicle_fx && vehicle_fx_rows > VEHICLE_FX_HOST_ROWS &&
        !PrepareVehicleFxTableUnion(g_ctx.host_base, vehicle_fx, vehicle_fx_rows)) {
        fail_preflight("Vehicle loop-FX union preflight failed");
        return;
    }
    const uint8_t* crew = ShadowTable::Instance().GetCrewTemplateUnionPayloadBase();
    const size_t crew_rows = ShadowTable::Instance().GetCrewTemplateUnionEntryCount();
    if (crew && crew_rows > NATIVE_CREW_TEMPLATE_ROW_COUNT &&
        !PrepareCrewTemplateTableUnion(g_ctx.host_base, crew, crew_rows)) {
        fail_preflight("Crew template union preflight failed");
        return;
    }
    const uint8_t* squad = ShadowTable::Instance().GetPersonnelSquadUnionPayloadBase();
    const size_t squad_rows = ShadowTable::Instance().GetPersonnelSquadUnionEntryCount();
    if (squad && squad_rows > NATIVE_SQUAD_ROWS &&
        !PreparePersonnelSquadTableUnion(g_ctx.host_base, squad, squad_rows)) {
        fail_preflight("Personnel squad union preflight failed");
        return;
    }
    const uint8_t* support_payload = ShadowTable::Instance().GetSupportPayloadUnionPayloadBase();
    const size_t support_payload_rows = ShadowTable::Instance().GetSupportPayloadUnionEntryCount();
    const uint8_t* support_selector = ShadowTable::Instance().GetSupportSelectorUnionPayloadBase();
    const size_t support_selector_rows = ShadowTable::Instance().GetSupportSelectorUnionEntryCount();
    if (support_payload && support_payload_rows > NATIVE_SUPPORT_PAYLOAD_ROWS &&
        !PrepareSupportPayloadTableUnion(g_ctx.host_base, support_payload, support_payload_rows)) {
        fail_preflight("Support payload union preflight failed");
        return;
    }
    if (support_selector && support_selector_rows > NATIVE_SUPPORT_SELECTOR_ROWS &&
        !PrepareSupportSelectorTableUnion(g_ctx.host_base, support_selector, support_selector_rows)) {
        fail_preflight("Support selector union preflight failed");
        return;
    }

    const uint8_t* name_view = ShadowTable::Instance().GetPersonnelNameViewUnionPayloadBase();
    const size_t name_view_rows = ShadowTable::Instance().GetPersonnelNameViewUnionEntryCount();
    if (name_view && name_view_rows > NATIVE_PERSONNEL_NAME_VIEW_ROWS &&
        !PreparePersonnelNameViewUnion(g_ctx.host_base, name_view, name_view_rows)) {
        fail_preflight("Name-view union preflight failed");
        return;
    }
    const uint8_t* smallarm = ShadowTable::Instance().GetPersonnelSmallarmUnionPayloadBase();
    const size_t smallarm_rows = ShadowTable::Instance().GetPersonnelSmallarmUnionEntryCount();
    if (smallarm && smallarm_rows > NATIVE_PERSONNEL_SMALLARM_ROWS &&
        !PreparePersonnelSmallArmTableUnion(g_ctx.host_base, smallarm, smallarm_rows)) {
        fail_preflight("Personnel smallarm union preflight failed");
        return;
    }
    const uint8_t* d38 = ShadowTable::Instance().GetPersonnelD38UnionPayloadBase();
    const size_t d38_rows = ShadowTable::Instance().GetPersonnelD38UnionEntryCount();
    if (d38 && d38_rows > NATIVE_PERSONNEL_WEAPON_SET_ROWS &&
        !PreparePersonnelD38TableUnion(g_ctx.host_base, d38, d38_rows)) {
        fail_preflight("Personnel D38 union preflight failed");
        return;
    }
    const uint8_t* d40 = ShadowTable::Instance().GetPersonnelD40UnionPayloadBase();
    const size_t d40_rows = ShadowTable::Instance().GetPersonnelD40UnionEntryCount();
    if (d40 && d40_rows > NATIVE_PERSONNEL_D40_ROWS &&
        !PreparePersonnelD40TableUnion(g_ctx.host_base, d40, d40_rows)) {
        fail_preflight("Personnel D40 union preflight failed");
        return;
    }
    const uint8_t* crew_def = ShadowTable::Instance().GetPersonnelCrewDefinitionUnionPayloadBase();
    const size_t crew_def_rows = ShadowTable::Instance().GetPersonnelCrewDefinitionUnionEntryCount();
    if (crew_def && crew_def_rows > NATIVE_PERSONNEL_CREW_DEFINITION_ROWS &&
        !PreparePersonnelCrewDefinitionTableUnion(g_ctx.host_base, crew_def, crew_def_rows)) {
        fail_preflight("Crew-definition union preflight failed");
        return;
    }
    const uint8_t* appearance = ShadowTable::Instance().GetPersonnelAppearanceUnionPayloadBase();
    const size_t appearance_rows = ShadowTable::Instance().GetPersonnelAppearanceUnionEntryCount();
    if (appearance && appearance_rows > NATIVE_PERSONNEL_APPEARANCE_ROWS &&
        !PreparePersonnelAppearanceTableUnion(g_ctx.host_base, appearance, appearance_rows)) {
        fail_preflight("Personnel appearance union preflight failed");
        return;
    }
    const uint8_t* profile = ShadowTable::Instance().GetPersonnelProfileUnionPayloadBase();
    const size_t profile_rows = ShadowTable::Instance().GetPersonnelProfileUnionEntryCount();
    if (profile && profile_rows > NATIVE_PERSONNEL_PROFILE_ROWS &&
        !PreparePersonnelProfileTableUnion(g_ctx.host_base, profile, profile_rows)) {
        fail_preflight("Personnel profile union preflight failed");
        return;
    }

    std::string module_error;
    session.mortar_preflighted = true;
    if (!MortarProfileUnion::Instance().PreflightInstall(g_ctx.host_base, &module_error)) {
        g_ctx.initialization_error = "Mortar profile union preflight failed: " + module_error;
        if (AbortPreflight(session)) { AIO_LOG_ERROR("[Middleware] %s", g_ctx.initialization_error.c_str()); ensure_gate_before_early_abort(); }
        return;
    }

    const uint8_t* station = ShadowTable::Instance().GetStationDescriptorUnionPayloadBase();
    const size_t station_rows = ShadowTable::Instance().GetStationDescriptorUnionEntryCount();
    if (station && station_rows > NATIVE_STATION_DESCRIPTOR_ROWS &&
        !PrepareStationDescriptorTableUnion(g_ctx.host_base, station, station_rows)) {
        fail_preflight("Station descriptor union preflight failed");
        return;
    }
    ShadowTable::Instance().SetPoolUnionInstalled(false);
    if (!ShadowTable::Instance().PreparePoolUnionRows(g_ctx.host_base)) {
        fail_preflight("Pool union row preparation or dependency-graph verification failed");
        return;
    }
    const uint8_t* pool = ShadowTable::Instance().GetPoolUnionBuffer();
    const size_t pool_rows = ShadowTable::Instance().GetPoolUnionRowCount();
    if (pool && pool_rows > NATIVE_POOL_ROW_COUNT) {
        if (!PreparePoolTableUnion(g_ctx.host_base, pool, pool_rows)) {
            fail_preflight("Pool table union preflight failed");
            return;
        }
        session.pool_registered = true;
    }

    AirSupportUnionInputs air_inputs{};
    const TableId air_ids[] = {TableId::kAirSupportAircraft, TableId::kAirSupportWindow,
                               TableId::kAirSupportWeapon};
    MaterializeSpan spans[3]{};
    size_t* counts[] = {&air_inputs.aircraft_row_count, &air_inputs.window_row_count,
                        &air_inputs.weapon_row_count};
    const uint8_t** rows[] = {&air_inputs.aircraft_rows, &air_inputs.window_rows,
                              &air_inputs.weapon_rows};
    for (size_t i = 0; i < 3; ++i) {
        if (!CanonicalTables::Instance().SpanFor(air_ids[i], &spans[i])) continue;
        PlannedTable planned{};
        if (!CanonicalTables::Instance().Planned(air_ids[i], &planned) ||
            planned.private_rows != spans[i].private_rows) {
            fail_preflight("Air-support canonical plan mismatch");
            return;
        }
        *counts[i] = planned.prefix_rows + planned.private_rows;
        *rows[i] = spans[i].bytes + static_cast<size_t>(planned.prefix_rows) * spans[i].stride;
    }
    module_error.clear();
    if (!PreflightAirSupportUnions(g_ctx.host_base, air_inputs, &module_error)) {
        g_ctx.initialization_error = "Air-support union preflight failed: " + module_error;
        session.air_preflighted = true;
        if (AbortPreflight(session)) { AIO_LOG_ERROR("[Middleware] %s", g_ctx.initialization_error.c_str()); ensure_gate_before_early_abort(); }
        return;
    }
    session.air_preflighted = true;
    module_error.clear();
    session.grenade_preflighted = true;
    if (!GrenadeTableUnion::Instance().PreflightInstall(g_ctx.host_base, &module_error)) {
        g_ctx.initialization_error = "Grenade table union preflight failed: " + module_error;
        if (AbortPreflight(session)) { AIO_LOG_ERROR("[Middleware] %s", g_ctx.initialization_error.c_str()); ensure_gate_before_early_abort(); }
        return;
    }
    module_error.clear();
    session.class5_preflighted = true;
    if (!GrenadeClass5PoolUnion::Instance().PreflightInstall(g_ctx.host_base, &module_error)) {
        g_ctx.initialization_error = "Grenade class-5 pool preflight failed: " + module_error;
        if (AbortPreflight(session)) { AIO_LOG_ERROR("[Middleware] %s", g_ctx.initialization_error.c_str()); ensure_gate_before_early_abort(); }
        return;
    }
    module_error.clear();
    if (!FoliageTableUnion::Instance().PreflightInstall(g_ctx.host_base, &module_error) ||
        !FacadeStyleTableUnion::Instance().PreflightInstall(g_ctx.host_base, &module_error) ||
        !RoofStyleTableUnion::Instance().PreflightInstall(g_ctx.host_base, &module_error)) {
        g_ctx.initialization_error = "Environment union preflight failed: " + module_error;
        if (AbortPreflight(session)) {
            AIO_LOG_ERROR("[Middleware] %s", g_ctx.initialization_error.c_str());
            ensure_gate_before_early_abort();
        }
        return;
    }
    if (!PreflightCanonicalNativeTables(g_ctx.host_base)) {
        fail_preflight("Canonical native table batch seal failed");
        return;
    }

    const PausedAttempt apply_order[] = {PausedAttempt::CommonBatch, PausedAttempt::Mortar,
        PausedAttempt::Air, PausedAttempt::Grenade, PausedAttempt::Class5};
    NativeTablePause* pause = BeginOuterPause();
    if (!pause) return;
    bool apply_ok = true;
    PausedAttempt failed_attempt = PausedAttempt::CommonBatch;
    for (PausedAttempt kind : apply_order) {
        session.attempts[session.attempt_count++] = kind;
        if (!ApplyPausedAttempt(kind)) {
            apply_ok = false;
            failed_attempt = kind;
            break;
        }
        if (kind == PausedAttempt::CommonBatch && session.pool_registered) {
            ShadowTable::Instance().SetPoolUnionInstalled(true);
        }
    }
    if (!apply_ok) {
        const char* reason = PausedAttemptFailure(failed_attempt);
        if (AbortPausedTransaction(session, pause, false)) {
            g_ctx.initialization_error = reason;
            AIO_LOG_ERROR("[Middleware] %s", g_ctx.initialization_error.c_str());
            ensure_gate_before_early_abort();
        }
        return;
    }
    session.callable_exposed = true;
    if (!ResumeOuterPause(pause)) return;

    if (!ResumeAirSupportWeaponChartInitialization(g_ctx.host_base)) {
        AbortInstalledTransaction(session, false, "Air-support weapon chart initialization failed; retaining resident records");
        ensure_gate_before_early_abort();
        return;
    }
    if (!EditorSelector::Instance().InstallRebase()) {
        AbortInstalledTransaction(session, false, "Editor selector rebase failed; retaining resident records");
        ensure_gate_before_early_abort();
        return;
    }
    session.editor_installed = true;
    const GunPrimaryCapabilityResult gun_result = InstallGunPrimaryCapabilityForPrimaryUnion(
        g_ctx.host_base, GetRebasedPrimaryTable(), ShadowTable::Instance().GetPrimaryRowCount());
    session.gun_bound = gun_result.installed;
    if (!gun_result.installed && std::strcmp(gun_result.status, "no-private-rows") != 0 &&
        std::strcmp(gun_result.status, "primary-union-missing") != 0) {
        AbortInstalledTransaction(session, false, "Gun primary capability installation failed; retaining resident records");
        ensure_gate_before_early_abort();
        return;
    }

    LogPrivateUnionState();
    if (PrivateSoundDefinitionCount() != 0) {
        if (!InstallPrivateSoundHook(reinterpret_cast<void*>(g_ctx.host_base))) {
            AbortInstalledTransaction(session, false, "Private sound hook installation failed; retaining resident records");
            ensure_gate_before_early_abort();
            return;
        }
        session.sound_installed = true;
    }

    if (Wave1TerrainUnlock::Instance().HasRequests()) {
        std::string error;
        if (!Wave1TerrainUnlock::Instance().Install(g_ctx.host_base, &error)) {
            if (Wave1TerrainUnlock::Instance().HadResumeFailure()) { BlockInstallReentry(); return; }
            g_ctx.initialization_error = "Wave 1 terrain unlock installation failed: " + error;
            AbortInstalledTransaction(session, false, g_ctx.initialization_error.c_str());
            ensure_gate_before_early_abort();
            return;
        }
    }
    if (WeatherClimateUnlock::Instance().HasRequests()) {
        std::string error;
        if (!WeatherClimateUnlock::Instance().Install(g_ctx.host_base, &error)) {
            if (WeatherClimateUnlock::Instance().HadResumeFailure()) { BlockInstallReentry(); return; }
            g_ctx.initialization_error = "WeatherClimate unlock installation failed: " + error;
            AbortInstalledTransaction(session, false, g_ctx.initialization_error.c_str());
            ensure_gate_before_early_abort();
            return;
        }
    }

    if (!CanonicalTables::Instance().Commit()) {
        AbortInstalledTransaction(session, false, "Canonical row bodies could not be committed after native installation");
        ensure_gate_before_early_abort();
        return;
    }
    IndepBuildingRuntime::Instance().SetHostBase(g_ctx.host_base);
    Hooks::Instance().Init(g_ctx.host_base);
    Hooks::Instance().SyncEarlyMapPreloadGateAfterInit();
    session.hooks_inited = true;
    session.hooks_attempted = true;
    g_ctx.hooks_installed = Hooks::Instance().InstallAll();
    if (!g_ctx.hooks_installed) {
        AbortInstalledTransaction(session, true, "Hook installation incomplete; restoring partial core hooks and tables");
        return;
    }
    g_ctx.initialized = true;
    AIO_LOG_INFO("[Middleware] Initialization sequence successfully completed.");
}

RuntimeInstallState QueryRuntimeInstallState() {
    RuntimeInstallState state;
    state.is_cmsf2 = g_ctx.is_cmsf2;
    state.packs_loaded = g_ctx.packs_loaded;
    state.hooks_installed = g_ctx.hooks_installed;
    state.initialized = g_ctx.initialized;
    state.error = g_ctx.initialization_error;
    return state;
}

} // namespace aio

// ============================================================================
// External diagnostics and state-export interface (C ABI Export)
// ============================================================================

extern "C" {

// ThreadProc ABI lets the injector invoke initialization after LoadLibrary has
// returned. No file IO, logging, table construction or patching runs in DllMain.
__declspec(dllexport) DWORD WINAPI AIO_Initialize(LPVOID) {
    if (InterlockedCompareExchange(&aio::g_initialize_started, 1, 0) != 0) {
        if (InterlockedCompareExchange(&aio::g_initialize_complete, 0, 0) == 0) {
            return ERROR_IO_PENDING;
        }
        return static_cast<DWORD>(InterlockedCompareExchange(&aio::g_initialize_result, 0, 0));
    }
    try {
        aio::InitializeMiddleware(aio::g_ctx.dll_module);
    } catch (const std::exception& error) {
        aio::g_ctx.initialization_error = error.what();
        OutputDebugStringA("[AIO] Initialization raised a C++ exception; DLL remains loaded.\n");
    } catch (...) {
        aio::g_ctx.initialization_error = "Unknown initialization exception";
        OutputDebugStringA("[AIO] Initialization raised an unknown exception; DLL remains loaded.\n");
    }
    const DWORD result = aio::g_ctx.initialized ? ERROR_SUCCESS : ERROR_DLL_INIT_FAILED;
    InterlockedExchange(&aio::g_initialize_result, static_cast<LONG>(result));
    InterlockedExchange(&aio::g_initialize_complete, 1);
    return result;
}

__declspec(dllexport) void __cdecl AIO_GetStatus(char* out_buf, size_t max_len) {
    if (!out_buf || max_len == 0) return;
    // Publish completed context only; do not race std::string/vector writes.
    if (InterlockedCompareExchange(&aio::g_initialize_complete, 0, 0) == 0) {
        snprintf(out_buf, max_len, "CMX2 AIO Middleware: %s\nCompiled: %s %s\n",
                 InterlockedCompareExchange(&aio::g_initialize_started, 0, 0) == 0
                     ? "DLL mapped; call AIO_Initialize after LoadLibrary returns"
                     : "Initialization in progress",
                 __DATE__, __TIME__);
        return;
    }
    snprintf(out_buf, max_len,
             "CMX2 AIO Middleware Status:\n"
             " - Initialized: %s\n"
             " - Compiled: %s %s\n"
             " - Host Base: 0x%08X\n"
             " - Content Root: %s\n"
             " - Packs Loaded: %s\n"
             " - Hooks Installed: %s\n"
             " - Shadow Formations: %zu\n"
             " - Active Packs: %zu\n"
             " - Ammo Descriptor Union Rows: %zu\n"
             " - Private Ammo Descriptor Bindings: %zu\n"
             " - Personnel D38 Union Rows: %zu\n"
             " - Personnel D40 Union Rows: %zu\n"
             " - Initialization Error: %s\n",
             aio::g_ctx.initialized ? "YES" : "NO",
             __DATE__, __TIME__,
             aio::g_ctx.host_base,
             aio::g_ctx.base_dir.c_str(),
             aio::g_ctx.packs_loaded ? "YES" : "NO",
             aio::g_ctx.hooks_installed ? "YES" : "NO",
             aio::ShadowTable::Instance().GetTotalCount(),
             aio::PakLoader::Instance().GetLoadedPacks().size(),
             aio::ShadowTable::Instance().GetAmmoDescriptorUnionEntryCount(),
             aio::ShadowTable::Instance().GetPrivateAmmoDescriptorBindingCount(),
             aio::ShadowTable::Instance().GetPersonnelD38UnionEntryCount(),
             aio::ShadowTable::Instance().GetPersonnelD40UnionEntryCount(),
             aio::g_ctx.initialization_error.empty() ? "None" : aio::g_ctx.initialization_error.c_str());
}

__declspec(dllexport) uint32_t __cdecl AIO_GetShadowFormationCount() {
    if (InterlockedCompareExchange(&aio::g_initialize_complete, 0, 0) == 0 ||
        !aio::g_ctx.initialized) return 0;
    return static_cast<uint32_t>(aio::ShadowTable::Instance().GetTotalCount());
}

} // extern "C"

// ============================================================================
// DLL entry point (DllMain)
// ============================================================================

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID /*lpvReserved*/) {
    switch (fdwReason) {
        case DLL_PROCESS_ATTACH:
            DisableThreadLibraryCalls(hinstDLL);
            aio::g_ctx.dll_module = hinstDLL;
            break;
    }
    return TRUE;
}
