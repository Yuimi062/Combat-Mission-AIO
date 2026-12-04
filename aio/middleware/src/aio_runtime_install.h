#pragma once

#ifndef AIO_RUNTIME_INSTALL_H
#define AIO_RUNTIME_INSTALL_H

#include <windows.h>

#include <cstdint>
#include <string>

namespace aio {

// The host executable image the content is installed onto.
//
// The real game process and an offline drive over a privately mapped copy of
// the same executable both describe the image they are working on here. Every
// caller supplies the image it identified: the DLL entry passes the main
// module and path GetModuleHandleA/GetModuleFileNameA reported, an offline
// drive passes its own private mapping of "CM Shock Force 2.exe". From this
// struct down there is one installation order and one module list.
struct RuntimeHostImage {
    HMODULE module = nullptr;      // middleware module that owns the detours
    uintptr_t base = 0;            // mapped image base of the host executable
    const char* image_path = nullptr;    // path of that host executable image
    const char* content_root = nullptr;  // directory holding mods/aio_packs.json
    const char* log_path = nullptr;      // null: <content_root>/aio_middleware.log
};

// The production installation sequence: host recognition, logging, shadow-table
// initialisation, pack loading, the private pack-identity gate, the module pin,
// every table/operand installer (body name, static descriptor, editor selector,
// primary, Gun capability, private primary references, ammo descriptor, ammo
// model view, ammo counter, ammo union, mortar profile, vehicle, crew template,
// squad, support payload/selector, air support, name view, smallarm, D38, D40,
// crew definition, appearance, profile, grenade, class-5 pool, station
// descriptor), the private union summary, the private sound definition hook,
// and Hooks::Init + InstallAll.
//
// Returns nothing: the result is published in the process context and read
// back with QueryRuntimeInstallState(). The caller must have exited
// LoadLibrary/DllMain; this is what AIO_Initialize runs.
void InstallRuntimeContent(const RuntimeHostImage& host);

// Snapshot of the state InstallRuntimeContent published. `error` is empty when
// the sequence completed (initialized). Calls with a null/zero image base leave
// every field false.
struct RuntimeInstallState {
    bool is_cmsf2 = false;
    bool packs_loaded = false;
    bool hooks_installed = false;
    bool initialized = false;
    std::string error;
};
RuntimeInstallState QueryRuntimeInstallState();

}  // namespace aio

#endif  // AIO_RUNTIME_INSTALL_H