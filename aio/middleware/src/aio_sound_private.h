#pragma once

#ifndef AIO_SOUND_PRIVATE_H
#define AIO_SOUND_PRIVATE_H

#include <cstddef>
#include <cstdint>
#include <string>

namespace aio {

// ---------------------------------------------------------------------------
// AIO private sound-definition identity for the CMSF2 host.
//
// The primary rows carry two sound-definition indices (+0x154 / +0x158).  The
// host table at 0x00E24E24 holds 1264 authored rows with a 0x54 stride, and the
// fallback consumer FUN_006CA840 rejects any index above 0x4EF before touching
// the table or the per-index state cache word_E5B1C0.  A ported unit therefore
// cannot reference a private definition without a runtime extension.
//
// Three real upstream callers reach FUN_006CA840, and every one of them passes
// the definition id through unchanged (verified on the shipped image):
//   * the packet wrapper FUN_006CAE60 immediately falls back to it when the
//     deferred 3D probe FUN_007CA6D0 returns 0;
//   * the deferred-queue flush FUN_007CA650 replays the queued id;
//   * the Packet_Sound consumer FUN_00654940 replays the packet id (packet+12).
// A single five-byte detour at FUN_006CA840 therefore covers the whole real
// chain.  Ids <= 0x4EF replay the stolen prologue and run the untouched engine
// body; ids inside the private domain are served by this module, which mirrors
// the engine's own bare-first / consecutive-numbered probe through the engine's
// store test FUN_0068EE90 and emits through the engine's emitter FUN_006C8B40.
//
// The host definition table, the per-id state cache and every native row are
// never written.
// ---------------------------------------------------------------------------

// Private id domain.  The base sits above the authored table (1264 rows) and
// above the consumer's hard cap (0x4EF); the limit keeps the domain clear of
// 0xFFFFFFFF-style "no sound" sentinels that some callers pass through the same
// argument.  Ids outside the domain are always handed back to the engine body.
constexpr uint32_t kPrivateSoundIdBase = 0x800u;
constexpr uint32_t kPrivateSoundIdSpan = 0x4000u;
constexpr uint32_t kPrivateSoundIdLimit = kPrivateSoundIdBase + kPrivateSoundIdSpan;

// The engine's definition name window is 60 bytes including the terminator; a
// private name must fit it so the same name is legal for a host row.
constexpr size_t kPrivateSoundNameBytes = 60;
constexpr size_t kPrivateSoundMaxDefinitions = 512;

// One private definition exactly as it is served.  params are the raw row
// dwords the engine reads: +0x3C emission parameter, +0x40 volume gate (0
// selects 1.0, a positive value selects the engine's own randomised volume),
// +0x44 and +0x48 are the emitter's implicit XMM2/XMM3 arguments.
struct PrivateSoundDefinition {
    uint32_t definition_id;
    const char* name;
    float param_3c;
    float volume_gate;
    float param_44;
    float param_48;
};

struct PrivateSoundRegistrationSummary {
    size_t definitions = 0;    // definitions held after the call
    size_t added = 0;          // newly registered by this call
    size_t already_present = 0;  // identical id/name/params already registered
};

// Detour FUN_006CA840 at its entry.  host_base is the mapping base of the
// running image (the image's own 0x00400000 base yields a zero delta).
// Idempotent for the same base; a different base while installed is refused.
bool InstallPrivateSoundHook(void* host_base);
// Restore the five stolen bytes and release the trampoline.  Definitions are
// kept: reinstalling after a transient failure must not lose the pack.
bool UninstallPrivateSoundHook();
bool IsPrivateSoundHookInstalled();

// Replace-free incremental registration.  The batch is all-or-nothing: an
// invalid, duplicated, or conflicting definition leaves the current set
// unchanged and fills *error with the first problem.  Ids are explicit; the
// module never assigns ids by call order.  A private id claimed by a different
// name or different parameters is a conflict, never a silent rebind.
bool RegisterPrivateSoundDefinitions(const PrivateSoundDefinition* definitions, size_t count,
                                     PrivateSoundRegistrationSummary* summary,
                                     std::string* error);

// Pack document parser for the loader.  Format (aio.sound-definitions.v1):
//   '#' starts a comment line;
//   each definition line is
//     <id decimal>\t<param_3c hex32>\t<volume_gate hex32>\t<param_44 hex32>
//     \t<param_48 hex32>\t<name>
//   names may contain spaces but no tab, CR, or LF.
bool LoadPrivateSoundDefinitionText(const char* text, size_t size,
                                    PrivateSoundRegistrationSummary* summary,
                                    std::string* error);

// Pack unload / reload: drop every definition and its name cache.
void ResetPrivateSoundDefinitions();
// The engine's Data index was rebuilt (pack installed or removed): every cached
// bare/numbered result is stale.
void InvalidatePrivateSoundCache();

size_t PrivateSoundDefinitionCount();
bool FindPrivateSoundDefinition(uint32_t definition_id, PrivateSoundDefinition* out);

// The exact entry the detour uses.  Returns true when the id belongs to the
// private domain (including ids that produce no sound because the definition is
// unregistered, the engine gate is closed, the store is not ready, or the
// definition has no shipped file).
bool DispatchPrivateSound(uint32_t definition_id, void* position);

// Observation points for offline acceptance runs only; production leaves them
// null.  key: every candidate the module probes, before the engine store test.
// emit: the resolved name and parameters handed to the engine emitter.
using PrivateSoundKeyObserver = void (*)(const char* candidate, bool found, void* user);
// Existence test for one candidate key, and the sink that receives the keys the
// dispatcher will really use. Both are used by ProbePrivateSoundVariants.
using PrivateSoundKeyProbe = bool (*)(const char* candidate, void* user);
using PrivateSoundKeySink = void (*)(const char* candidate, void* user);
using PrivateSoundEmitObserver = void (*)(const char* name, uint32_t definition_id,
                                          uint32_t variant_index, uint32_t position,
                                          const float params[4], void* user);
void SetPrivateSoundKeyObserver(PrivateSoundKeyObserver observer, void* user);
void SetPrivateSoundEmitObserver(PrivateSoundEmitObserver observer, void* user);

// The key rule itself, shared by the runtime dispatcher and the pack loader so
// there is exactly one definition of "which keys does this name use".
//
// probe is called for every candidate key in the order the dispatcher probes
// them -- the bare name, "<name> 0", then "<name> 1", "<name> 2", ... -- and
// returns whether that key exists in whatever store the caller is asking about
// (the engine's Data store at runtime, the pack's shipped files at load time).
// served, when non-null, receives every key the dispatcher would really use: the
// bare name, or "<name> 0" .. "<name> n-1".
//
// The return value is exactly what DispatchPrivateSound stores in its row state:
//   -1  the bare name only (it exists and "<name> 0" does not)
//   >0  that many numbered variants, 0 .. n-1
//   -2  nothing is served
// The numbered walk keeps the dispatcher's own bound: the counter is incremented
// and compared with 0x7FFF after each hit, so at most 0x8000 hits are counted.
int ProbePrivateSoundVariants(const char* name, PrivateSoundKeyProbe probe, void* probe_user,
                              PrivateSoundKeySink served, void* served_user);

}  // namespace aio

#endif  // AIO_SOUND_PRIVATE_H
