#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <filesystem>

namespace fs = std::filesystem;
static_assert(sizeof(void*) == 4, "CMSF2 injection requires an x86 injector");

static DWORD FindProcessId(const char* process_name) {
    DWORD pid = 0;
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) {
        return 0;
    }

    PROCESSENTRY32 entry;
    entry.dwSize = sizeof(PROCESSENTRY32);

    if (Process32First(snapshot, &entry)) {
        do {
            if (_stricmp(entry.szExeFile, process_name) == 0) {
                pid = entry.th32ProcessID;
                break;
            }
        } while (Process32Next(snapshot, &entry));
    }

    CloseHandle(snapshot);
    return pid;
}

enum class InjectionResult { Failed, Ready, Pending };

static uintptr_t RemoteModuleBase(DWORD pid, const char* name, const char* required_path = nullptr) {
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snapshot == INVALID_HANDLE_VALUE) {
        printf("[ERROR] Cannot enumerate target modules (%u).\n", GetLastError());
        return static_cast<uintptr_t>(-1);
    }
    MODULEENTRY32 entry = {};
    entry.dwSize = sizeof(entry);
    uintptr_t base = 0;
    if (Module32First(snapshot, &entry)) {
        do {
            if (_stricmp(entry.szModule, name) == 0) {
                if (required_path && _stricmp(entry.szExePath, required_path) != 0) {
                    printf("[ERROR] Another %s is already loaded from %s; restart the game before changing builds.\n",
                           name, entry.szExePath);
                    base = static_cast<uintptr_t>(-1);
                } else {
                    base = reinterpret_cast<uintptr_t>(entry.modBaseAddr);
                }
                break;
            }
        } while (Module32Next(snapshot, &entry));
        if (!base && GetLastError() != ERROR_NO_MORE_FILES) {
            printf("[ERROR] Target module enumeration was incomplete (%u).\n", GetLastError());
            base = static_cast<uintptr_t>(-1);
        }
    } else {
        printf("[ERROR] Cannot read target module list (%u).\n", GetLastError());
        base = static_cast<uintptr_t>(-1);
    }
    CloseHandle(snapshot);
    return base;
}

static InjectionResult InitializeRemote(HANDLE process, uintptr_t module_base, uintptr_t init_rva) {
    DWORD thread_id = 0;
    HANDLE thread = CreateRemoteThread(process, nullptr, 0,
        reinterpret_cast<LPTHREAD_START_ROUTINE>(module_base + init_rva), nullptr, 0, &thread_id);
    if (!thread) {
        printf("[ERROR] DLL is mapped, but creating its initialization thread failed (%u).\n", GetLastError());
        return InjectionResult::Failed;
    }
    printf("[Injector] Calling AIO_Initialize outside DllMain (TID: %u)...\n", thread_id);
    const DWORD wait = WaitForSingleObject(thread, 10000);
    DWORD result = ERROR_IO_PENDING;
    if (wait != WAIT_OBJECT_0) {
        printf("[PENDING] Initialization TID %u has not completed (WAIT: 0x%08X); inspect aio_middleware.log.\n", thread_id, wait);
        CloseHandle(thread);
        return InjectionResult::Pending;
    }
    const BOOL obtained_result = GetExitCodeThread(thread, &result);
    const DWORD exit_error = obtained_result ? ERROR_SUCCESS : GetLastError();
    CloseHandle(thread);
    if (!obtained_result) {
        printf("[ERROR] Could not read initialization result (%u).\n", exit_error);
        return InjectionResult::Failed;
    }
    if (result == ERROR_IO_PENDING) {
        printf("[PENDING] An earlier AIO_Initialize call is still running; inspect aio_middleware.log.\n");
        return InjectionResult::Pending;
    }
    if (result != ERROR_SUCCESS) {
        printf("[ERROR] AIO_Initialize returned %u; inspect aio_middleware.log and AIO_GetStatus.\n", result);
        return InjectionResult::Failed;
    }
    return InjectionResult::Ready;
}

static InjectionResult InjectDll(DWORD pid, const char* dll_path) {
    printf("[Injector] Target PID: %u\n", pid);
    printf("[Injector] DLL Path  : %s\n", dll_path);

    // Verify DLL exists locally before trying to inject
    DWORD attrib = GetFileAttributesA(dll_path);
    if (attrib == INVALID_FILE_ATTRIBUTES || (attrib & FILE_ATTRIBUTE_DIRECTORY)) {
        printf("[ERROR] DLL file does not exist: %s\n", dll_path);
        return InjectionResult::Failed;
    }

    // Ask the OS loader for this exact export RVA; do not parse or scan the PE.
    // DONT_RESOLVE_DLL_REFERENCES prevents running this DLL in the injector.
    HMODULE local_image = LoadLibraryExA(dll_path, nullptr, DONT_RESOLVE_DLL_REFERENCES);
    if (!local_image) {
        printf("[ERROR] Cannot map the x86 DLL for export lookup (%u).\n", GetLastError());
        return InjectionResult::Failed;
    }
    FARPROC init = GetProcAddress(local_image, "_AIO_Initialize@4");
    if (!init) init = GetProcAddress(local_image, "AIO_Initialize");
    const uintptr_t init_rva = init ? reinterpret_cast<uintptr_t>(init) - reinterpret_cast<uintptr_t>(local_image) : 0;
    FreeLibrary(local_image);
    if (!init_rva) {
        printf("[ERROR] This DLL has no AIO_Initialize export; select the matching two-stage middleware build.\n");
        return InjectionResult::Failed;
    }

    HANDLE h_proc = OpenProcess(
        PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
        PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
        FALSE, pid);
    if (!h_proc) {
        printf("[ERROR] OpenProcess failed (Error code: %u)\n", GetLastError());
        return InjectionResult::Failed;
    }

    const std::string dll_name = fs::path(dll_path).filename().string();
    const uintptr_t existing = RemoteModuleBase(pid, dll_name.c_str(), dll_path);
    if (existing == static_cast<uintptr_t>(-1)) {
        CloseHandle(h_proc);
        return InjectionResult::Failed;
    }
    if (existing) {
        // Resume a completed mapping after a debugger DLL-load event without
        // incrementing LoadLibrary's reference count or reinstalling detours.
        const InjectionResult result = InitializeRemote(h_proc, existing, init_rva);
        CloseHandle(h_proc);
        return result;
    }

    HMODULE h_k32 = GetModuleHandleA("kernel32.dll");
    FARPROC p_loadlib = GetProcAddress(h_k32, "LoadLibraryA");
    if (!p_loadlib) {
        printf("[ERROR] GetProcAddress(LoadLibraryA) failed\n");
        CloseHandle(h_proc);
        return InjectionResult::Failed;
    }
    // GetProcAddress may return a forwarder target in KernelBase. Resolve that
    // owning module in the target instead of assuming identical process bases.
    HMODULE loadlib_owner = nullptr;
    char owner_path[MAX_PATH] = {};
    if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           reinterpret_cast<LPCSTR>(p_loadlib), &loadlib_owner) ||
        !GetModuleFileNameA(loadlib_owner, owner_path, MAX_PATH)) {
        printf("[ERROR] Cannot identify LoadLibraryA's owning module.\n");
        CloseHandle(h_proc);
        return InjectionResult::Failed;
    }
    const std::string owner_name = fs::path(owner_path).filename().string();
    const uintptr_t remote_owner = RemoteModuleBase(pid, owner_name.c_str());
    if (!remote_owner || remote_owner == static_cast<uintptr_t>(-1)) {
        printf("[ERROR] Cannot locate %s in the target process.\n", owner_name.c_str());
        CloseHandle(h_proc);
        return InjectionResult::Failed;
    }
    const uintptr_t remote_loadlib = remote_owner + reinterpret_cast<uintptr_t>(p_loadlib) - reinterpret_cast<uintptr_t>(loadlib_owner);

    size_t path_len = strlen(dll_path) + 1;
    void* remote_mem = VirtualAllocEx(h_proc, nullptr, path_len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote_mem) {
        printf("[ERROR] VirtualAllocEx failed (Error code: %u)\n", GetLastError());
        CloseHandle(h_proc);
        return InjectionResult::Failed;
    }

    SIZE_T written = 0;
    if (!WriteProcessMemory(h_proc, remote_mem, dll_path, path_len, &written) || written != path_len) {
        printf("[ERROR] WriteProcessMemory failed (Error code: %u)\n", GetLastError());
        VirtualFreeEx(h_proc, remote_mem, 0, MEM_RELEASE);
        CloseHandle(h_proc);
        return InjectionResult::Failed;
    }

    DWORD thread_id = 0;
    HANDLE h_thread = CreateRemoteThread(
        h_proc, nullptr, 0,
        reinterpret_cast<LPTHREAD_START_ROUTINE>(remote_loadlib),
        remote_mem, 0, &thread_id);

    if (!h_thread) {
        printf("[ERROR] CreateRemoteThread failed (Error code: %u)\n", GetLastError());
        VirtualFreeEx(h_proc, remote_mem, 0, MEM_RELEASE);
        CloseHandle(h_proc);
        return InjectionResult::Failed;
    }

    printf("[Injector] Remote thread created (TID: %u), waiting for LoadLibraryA...\n", thread_id);
    DWORD wait_res = WaitForSingleObject(h_thread, 10000);
    DWORD wait_error = wait_res == WAIT_FAILED ? GetLastError() : ERROR_SUCCESS;
    DWORD exit_code = 0;
    InjectionResult result = InjectionResult::Failed;

    if (wait_res == WAIT_OBJECT_0) {
        if (GetExitCodeThread(h_thread, &exit_code)) {
            if (exit_code != 0) {
                printf("[INFO] LoadLibraryA returned module handle: 0x%08X\n", exit_code);
                printf("[INFO] Mapping alone does not confirm pack loading or hook initialization; inspect aio_middleware.log.\n");
                result = InitializeRemote(h_proc, exit_code, init_rva);
            } else {
                printf("[ERROR] LoadLibraryA returned NULL in remote process (DllMain failed or dependencies missing)\n");
            }
        } else {
            printf("[ERROR] GetExitCodeThread failed (Error code: %u)\n", GetLastError());
        }
    } else {
        // A debugger pause or DLL event may leave LoadLibraryA alive. Its path
        // argument must remain valid until the remote thread has terminated.
        printf("[PENDING] LoadLibraryA completion is unconfirmed (WAIT: 0x%08X, PID: %u, TID: %u).\n",
               wait_res, pid, thread_id);
        if (wait_res == WAIT_FAILED) {
            printf("[INFO] WaitForSingleObject error: %u\n", wait_error);
        }
        printf("[INFO] Retaining remote path buffer at %p; do not inject again while this load is pending.\n", remote_mem);
        printf("[INFO] If paused in x32dbg, resume manually and inspect the module list and aio_middleware.log.\n");
        printf("[INFO] After confirming LoadLibraryA has completed, rerun this injector with the same DLL to finish initialization.\n");
        result = InjectionResult::Pending;
    }

    CloseHandle(h_thread);
    if (wait_res == WAIT_OBJECT_0) {
        VirtualFreeEx(h_proc, remote_mem, 0, MEM_RELEASE);
    }
    CloseHandle(h_proc);
    return result;
}

int main(int argc, char* argv[]) {
    SetConsoleOutputCP(65001);
    printf("================================================================================\n");
    printf(" CMX2 All-in-One Mod Runtime Middleware Injector (x86)\n");
    printf("================================================================================\n");

    const char* target_exe = "CM Shock Force 2.exe";
    std::string dll_path = "";

    if (argc >= 2) {
        target_exe = argv[1];
    }

    if (argc >= 3) {
        dll_path = argv[2];
    } else {
        // Try multiple standard locations for aio_middleware.dll
        char self_exe[MAX_PATH] = { 0 };
        GetModuleFileNameA(NULL, self_exe, MAX_PATH);
        std::string self_dir = fs::path(self_exe).parent_path().string();

        std::vector<std::string> candidates = {
            self_dir + "\\aio_middleware.dll",
            self_dir + "\\..\\middleware\\aio_middleware.dll",
            "aio\\middleware\\aio_middleware.dll"
        };

        for (const auto& cand : candidates) {
            std::error_code ec;
            if (fs::exists(cand, ec)) {
                dll_path = fs::canonical(cand, ec).string();
                if (!dll_path.empty()) break;
            }
        }
        if (dll_path.empty()) {
            std::error_code ec;
            dll_path = fs::absolute("aio\\middleware\\aio_middleware.dll", ec).string();
        }
    }

    std::error_code path_error;
    const fs::path canonical_dll = fs::canonical(dll_path, path_error);
    if (path_error) {
        printf("[ERROR] Cannot resolve DLL path: %s\n", path_error.message().c_str());
        return 1;
    }
    dll_path = canonical_dll.string();

    printf("[Injector] Searching for process '%s'...\n", target_exe);
    DWORD pid = FindProcessId(target_exe);
    if (pid == 0) {
        printf("[WARN] Process '%s' not found!\n", target_exe);
        printf("[INFO] Please start '%s' first, then run this injector.\n", target_exe);
        printf("[INFO] Usage: injector.exe [process_name] [dll_path]\n");
        return 1;
    }

    printf("[INFO] Found '%s' with PID %u. Proceeding with injection...\n", target_exe, pid);
    const InjectionResult result = InjectDll(pid, dll_path.c_str());
    if (result == InjectionResult::Failed) {
        printf("[ERROR] Injection failed!\n");
        return 2;
    }

    if (result == InjectionResult::Pending) {
        return 3;
    }
    printf("[SUCCESS] AIO_Initialize completed in %s (PID %u); inspect the log for loaded content and hook details.\n", target_exe, pid);
    return 0;
}
