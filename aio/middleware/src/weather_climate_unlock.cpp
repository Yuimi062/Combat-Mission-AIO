#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <sstream>
#include <cmath>

#include "weather_climate_unlock.h"
#include "pak_loader.h"
#include "log.h"

static_assert(sizeof(void*) == 4, "WeatherClimateUnlock requires CMSF2 x86");

namespace aio {
namespace {

// Verified CMSF2 v2.13 RVAs (ImageBase 0x00400000):
constexpr uintptr_t kWeatherTableRva      = 0x00A05150; // 0x00E05150, 17 x 0x38
constexpr size_t    kWeatherStride        = 0x38;
constexpr size_t    kWeatherAvailOff      = 0x30;       // BYTE
constexpr size_t    kWeatherCondOff       = 0x34;       // DWORD

constexpr uintptr_t kGroundTableRva       = 0x00721CE8; // 0x00B21CE8, 9 x 0x44
constexpr size_t    kGroundStride         = 0x44;
constexpr size_t    kGroundAvailOff       = 0x38;       // BYTE
constexpr size_t    kGroundC1Off          = 0x3C;       // DWORD
constexpr size_t    kGroundC2Off          = 0x40;       // DWORD

constexpr uintptr_t kRegionTableRva       = 0x00852874; // 0x00C52874, 2 x 0x54
constexpr size_t    kRegionStride         = 0x54;
constexpr size_t    kRegionMinDayOff      = 0x24;
constexpr size_t    kRegionMinMonthOff    = 0x28;
constexpr size_t    kRegionMinYearOff     = 0x2C;
constexpr size_t    kRegionMaxDayOff      = 0x30;
constexpr size_t    kRegionMaxMonthOff    = 0x34;
constexpr size_t    kRegionMaxYearOff     = 0x38;
constexpr size_t    kRegionMinTempOff     = 0x44;
constexpr size_t    kRegionMaxTempOff     = 0x48;

constexpr uintptr_t kScenarioGlobalPtrRva = 0x00A58B1C; // DAT_00e58b1c
constexpr uintptr_t kDaysInMonthFnRva     = 0x0016ECB0; // FUN_0056ecb0
constexpr uintptr_t kCondCheckFnRva       = 0x00240EA0; // FUN_00640ea0
constexpr uintptr_t kGroundCheckFnRva     = 0x002375A0; // FUN_006375a0

bool ReadFileText(const std::string& path, std::string& out_text) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) return false;
    std::ostringstream oss;
    oss << ifs.rdbuf();
    out_text = oss.str();
    return true;
}

bool IsExactInteger(const JsonValue& value) {
    if (!value.is_number()) return false;
    const double number = value.as_double();
    return std::isfinite(number) && std::trunc(number) == number &&
           number >= -9223372036854775808.0 && number < 9223372036854775808.0;
}
struct PausedThreads {
    HANDLE handles[512]{};
    size_t count = 0;
    size_t suspended = 0;
    unsigned resume_attempts = 0;

    bool Gather() {
        HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snapshot == INVALID_HANDLE_VALUE) return false;
        THREADENTRY32 entry{};
        entry.dwSize = sizeof(entry);
        BOOL more = Thread32First(snapshot, &entry);
        bool ok = more != FALSE;
        while (more && ok) {
            if (entry.th32OwnerProcessID == GetCurrentProcessId() &&
                entry.th32ThreadID != GetCurrentThreadId()) {
                HANDLE thread = OpenThread(THREAD_SUSPEND_RESUME | THREAD_QUERY_LIMITED_INFORMATION,
                                           FALSE, entry.th32ThreadID);
                if (!thread) {
                    if (GetLastError() != ERROR_INVALID_PARAMETER) ok = false;
                } else if (count == sizeof(handles) / sizeof(handles[0])) {
                    CloseHandle(thread);
                    ok = false;
                } else {
                    handles[count++] = thread;
                }
            }
            more = Thread32Next(snapshot, &entry);
        }
        if (ok && GetLastError() != ERROR_NO_MORE_FILES) ok = false;
        CloseHandle(snapshot);
        return ok;
    }

    bool Suspend() {
        while (suspended < count) {
            if (SuspendThread(handles[suspended]) == static_cast<DWORD>(-1)) {
                DWORD exit_code = STILL_ACTIVE;
                if (GetExitCodeThread(handles[suspended], &exit_code) && exit_code != STILL_ACTIVE) {
                    CloseHandle(handles[suspended]);
                    handles[suspended] = handles[count - 1];
                    handles[count - 1] = nullptr;
                    --count;
                    continue;
                }
                return false;
            }
            ++suspended;
        }
        return true;
    }

    bool Resume() {
        if (!suspended || resume_attempts >= 2) return suspended == 0;
        ++resume_attempts;
        const size_t pending = suspended;
        suspended = 0;
        for (size_t i = 0; i < pending; ++i) {
            HANDLE thread = handles[i];
            if (ResumeThread(thread) == static_cast<DWORD>(-1)) {
                DWORD exit_code = STILL_ACTIVE;
                if (!GetExitCodeThread(thread, &exit_code) || exit_code == STILL_ACTIVE) {
                    handles[i] = handles[suspended];
                    handles[suspended++] = thread;
                }
            }
        }
        return suspended == 0;
    }

    ~PausedThreads() {
        Resume();
        for (size_t i = 0; i < count; ++i) CloseHandle(handles[i]);
    }
};

template <typename T>
bool ReadMemPod(uintptr_t addr, T& out_val) {
    SIZE_T copied = 0;
    return ReadProcessMemory(GetCurrentProcess(), reinterpret_cast<const void*>(addr),
                             &out_val, sizeof(T), &copied) && copied == sizeof(T);
}

// Mirrors exact native PopupItem enable + fallback selection logic in FUN_0058fba0.
void SetPopupItemEnabledAndClampSelection(void* popup_ptr, int item_idx, bool enabled) {
    if (!popup_ptr || item_idx < 0) return;
    uintptr_t popup = reinterpret_cast<uintptr_t>(popup_ptr);
    uintptr_t* begin = *reinterpret_cast<uintptr_t**>(popup + 0x48);
    uintptr_t* end = *reinterpret_cast<uintptr_t**>(popup + 0x4C);
    if (!begin || !end || end < begin) return;
    const int count = static_cast<int>(end - begin);
    if (item_idx >= count) return;

    uintptr_t item = begin[item_idx];
    if (!item) return;
    using SetEnabledFn = void(__thiscall*)(void*, int);
    uintptr_t* vtbl = *reinterpret_cast<uintptr_t**>(item);
    reinterpret_cast<SetEnabledFn>(vtbl[1])(reinterpret_cast<void*>(item), enabled ? 1 : 0);

    uintptr_t mirror_list = *reinterpret_cast<uintptr_t*>(popup + 0x5C);
    if (mirror_list) {
        uintptr_t* mbegin = *reinterpret_cast<uintptr_t**>(mirror_list + 0x48);
        uintptr_t* mend = *reinterpret_cast<uintptr_t**>(mirror_list + 0x4C);
        if (mbegin && mend && item_idx < static_cast<int>(mend - mbegin) && mbegin[item_idx]) {
            uintptr_t mitem = mbegin[item_idx];
            uintptr_t* mvtbl = *reinterpret_cast<uintptr_t**>(mitem);
            reinterpret_cast<SetEnabledFn>(mvtbl[1])(reinterpret_cast<void*>(mitem), enabled ? 1 : 0);
        }
    }

    int cur_sel = *reinterpret_cast<int*>(popup + 0x54);
    if (cur_sel >= 0 && cur_sel < count && begin[cur_sel]) {
        uint8_t cur_enabled = *reinterpret_cast<const uint8_t*>(begin[cur_sel] + 0x1F);
        if (cur_enabled == 0) {
            int fallback = count - 1;
            while (fallback >= 0) {
                if (begin[fallback] && *reinterpret_cast<const uint8_t*>(begin[fallback] + 0x1F) != 0) {
                    break;
                }
                --fallback;
            }
            if (fallback >= 0 && fallback < count && cur_sel != fallback) {
                using SelectFn = void(__thiscall*)(void*, int);
                uintptr_t cur_item = begin[cur_sel];
                reinterpret_cast<SelectFn>((*reinterpret_cast<uintptr_t**>(cur_item))[0])(
                    reinterpret_cast<void*>(cur_item), 0);
                *reinterpret_cast<int*>(popup + 0x58) = cur_sel;
                *reinterpret_cast<int*>(popup + 0x54) = fallback;
                uintptr_t fb_item = begin[fallback];
                reinterpret_cast<SelectFn>((*reinterpret_cast<uintptr_t**>(fb_item))[0])(
                    reinterpret_cast<void*>(fb_item), 1);
            }
        }
    }
}


uint32_t LowestMaskBit(uint32_t mask, uint32_t limit) {
    for (uint32_t i = 0; i < limit; ++i) {
        if (mask & (1u << i)) return i;
    }
    return 0;
}

uint32_t HighestMaskBit(uint32_t mask, uint32_t limit) {
    for (int i = static_cast<int>(limit) - 1; i >= 0; --i) {
        if (mask & (1u << static_cast<uint32_t>(i))) return static_cast<uint32_t>(i);
    }
    return 0;
}

} // namespace

WeatherClimateUnlock::WeatherClimateUnlock() {
    m_years = {kNativeYear};
}

WeatherClimateUnlock& WeatherClimateUnlock::Instance() {
    static WeatherClimateUnlock instance;
    return instance;
}

void WeatherClimateUnlock::Reset() {
    m_pack_docs.clear();
    m_weather_mask = kNativeWeatherMask;
    m_ground_mask = kNativeGroundMask;
    m_month_mask = kNativeMonthMask;
    m_temp_mask = kNativeTempMask;
    m_years = {kNativeYear};
    m_snow_supported = false;

    m_installed = false;
    m_resume_failed = false;
    m_prot_dirty = false;
    m_installed_host_base = 0;
    m_has_weather_prot = false;
    m_orig_weather_prot = 0;
    m_has_ground_prot = false;
    m_orig_ground_prot = 0;
    m_has_region_prot = false;
    m_orig_region_prot = 0;
    m_saved_weather.fill(SavedWeatherField{});
    m_saved_ground.fill(SavedGroundField{});
    m_saved_region.fill(SavedRegionField{});

    std::lock_guard<std::mutex> lock(m_popup_mutex);
    m_tracked_year_popups.clear();
}

bool WeatherClimateUnlock::RegisterPackDocument(const std::string& pack_id,
                                                const std::string& json_path,
                                                std::string* out_err) {
    auto fail = [&](const std::string& msg) {
        if (out_err) *out_err = msg;
        return false;
    };
    if (m_installed || m_prot_dirty || m_resume_failed) {
        return fail("cannot register weather_climate document while unlock state is installed or dirty");
    }

    std::string text;
    if (!ReadFileText(json_path, text)) {
        return fail("unable to open weather_climate document: " + json_path);
    }
    JsonValue doc;
    std::string parse_err;
    if (!JsonValue::Parse(text, doc, &parse_err, true)) {
        return fail("JSON parse error in " + json_path + ": " + parse_err);
    }
    if (!doc.is_object() ||
        !doc.contains("schema") || !doc["schema"].is_string() ||
        doc["schema"].as_string() != "aio.weather-climate-unlock.v1") {
        return fail("invalid schema in weather_climate document: " + json_path);
    }
    if (!doc.contains("data_version") || !IsExactInteger(doc["data_version"]) ||
        doc["data_version"].as_int() != 1) {
        return fail("unsupported data_version in " + json_path);
    }
    if (!doc.contains("snow_supported") || !doc["snow_supported"].is_bool() ||
        doc["snow_supported"].as_bool()) {
        return fail("snow_supported=true is unsupported in non-snow release: " + json_path);
    }

    PackDeclaration decl{};
    decl.pack_id = pack_id;
    decl.snow_supported = false;

    if (!doc.contains("weather_ids") || !doc["weather_ids"].is_array() ||
        !doc.contains("ground_ids") || !doc["ground_ids"].is_array() ||
        !doc.contains("years") || !doc["years"].is_array() ||
        !doc.contains("months") || !doc["months"].is_array() ||
        !doc.contains("temperatures") || !doc["temperatures"].is_array()) {
        return fail("missing required arrays in " + json_path);
    }

    for (const JsonValue& v : doc["weather_ids"].arr_val) {
        if (!IsExactInteger(v)) return fail("non-integer weather_id in " + json_path);
        const int64_t wid = v.as_int();
        if (wid < 0 || wid >= static_cast<int64_t>(kWeatherRowCount)) {
            return fail("out-of-range weather_id in " + json_path);
        }
        if (wid >= static_cast<int64_t>(kNonSnowWeatherLimit)) {
            return fail("snow weather_id (13..16) rejected in non-snow release: " + json_path);
        }
        decl.weather_mask |= (1u << static_cast<uint32_t>(wid));
    }

    for (const JsonValue& v : doc["ground_ids"].arr_val) {
        if (!IsExactInteger(v)) return fail("non-integer ground_id in " + json_path);
        const int64_t gid = v.as_int();
        if (gid < 0 || gid >= static_cast<int64_t>(kGroundRowCount)) {
            return fail("out-of-range ground_id in " + json_path);
        }
        if (gid >= static_cast<int64_t>(kNonSnowGroundLimit)) {
            return fail("snow ground_id (5..8) rejected in non-snow release: " + json_path);
        }
        decl.ground_mask |= (1u << static_cast<uint32_t>(gid));
    }

    for (const JsonValue& v : doc["years"].arr_val) {
        if (!IsExactInteger(v)) return fail("non-integer year in " + json_path);
        const int64_t y = v.as_int();
        if (y < 1900 || y > 2100) {
            return fail("out-of-range year in " + json_path);
        }
        decl.years.push_back(static_cast<int>(y));
    }

    for (const JsonValue& v : doc["months"].arr_val) {
        if (!IsExactInteger(v)) return fail("non-integer month in " + json_path);
        const int64_t m = v.as_int();
        if (m < 0 || m > 11) {
            return fail("out-of-range 0-based month (expected 0..11) in " + json_path);
        }
        decl.month_mask |= (1u << static_cast<uint32_t>(m));
    }

    for (const JsonValue& v : doc["temperatures"].arr_val) {
        if (!IsExactInteger(v)) return fail("non-integer temperature enum in " + json_path);
        const int64_t t = v.as_int();
        if (t < 0 || t > 6) {
            return fail("out-of-range temperature enum (expected 0..6) in " + json_path);
        }
        decl.temp_mask |= (1u << static_cast<uint32_t>(t));
    }

    m_pack_docs.push_back(std::move(decl));
    RecomputeEffectiveUnion();
    return true;
}

bool WeatherClimateUnlock::RegisterDecoded(const std::string& pack_id,
                                           uint32_t weather_mask,
                                           uint32_t ground_mask,
                                           uint32_t month_mask,
                                           uint32_t temp_mask,
                                           const int* years,
                                           size_t year_count,
                                           std::string* out_err) {
    auto fail = [&](const std::string& msg) {
        if (out_err) *out_err = msg;
        return false;
    };
    if (m_installed || m_prot_dirty || m_resume_failed) {
        return fail("cannot register weather_climate document while unlock state is installed or dirty");
    }
    if (years == nullptr && year_count != 0) {
        return fail("decoded weather years pointer is null");
    }
    const uint32_t weather_span = (1u << kWeatherRowCount) - 1u;
    const uint32_t weather_ok = (1u << kNonSnowWeatherLimit) - 1u;
    if ((weather_mask & ~weather_span) != 0) {
        return fail("out-of-range weather_id in decoded weather record");
    }
    if ((weather_mask & ~weather_ok) != 0) {
        return fail("snow weather_id (13..16) rejected in non-snow release");
    }
    const uint32_t ground_span = (1u << kGroundRowCount) - 1u;
    const uint32_t ground_ok = (1u << kNonSnowGroundLimit) - 1u;
    if ((ground_mask & ~ground_span) != 0) {
        return fail("out-of-range ground_id in decoded weather record");
    }
    if ((ground_mask & ~ground_ok) != 0) {
        return fail("snow ground_id (5..8) rejected in non-snow release");
    }
    if ((month_mask & ~((1u << 12) - 1u)) != 0) {
        return fail("out-of-range 0-based month (expected 0..11) in decoded weather record");
    }
    if ((temp_mask & ~((1u << 7) - 1u)) != 0) {
        return fail("out-of-range temperature enum (expected 0..6) in decoded weather record");
    }

    PackDeclaration decl{};
    decl.pack_id = pack_id;
    decl.snow_supported = false;
    decl.weather_mask = weather_mask;
    decl.ground_mask = ground_mask;
    decl.month_mask = month_mask;
    decl.temp_mask = temp_mask;
    decl.years.reserve(year_count);
    for (size_t i = 0; i < year_count; ++i) {
        const int year = years[i];
        if (year < 1900 || year > 2100) {
            return fail("out-of-range year in decoded weather record");
        }
        decl.years.push_back(year);
    }
    m_pack_docs.push_back(std::move(decl));
    RecomputeEffectiveUnion();
    return true;
}

void WeatherClimateUnlock::RecomputeEffectiveUnion() {
    uint32_t weather = kNativeWeatherMask;
    uint32_t ground = kNativeGroundMask;
    uint32_t months = kNativeMonthMask;
    uint32_t temps = kNativeTempMask;
    std::vector<int> years = {kNativeYear};
    bool snow = false;

    for (const PackDeclaration& decl : m_pack_docs) {
        weather |= decl.weather_mask;
        ground |= decl.ground_mask;
        months |= decl.month_mask;
        temps |= decl.temp_mask;
        snow = snow || decl.snow_supported;
        for (int y : decl.years) {
            years.push_back(y);
        }
    }

    years.erase(std::remove(years.begin(), years.end(), kNativeYear), years.end());
    std::sort(years.begin(), years.end());
    years.erase(std::unique(years.begin(), years.end()), years.end());
    years.insert(years.begin(), kNativeYear);

    // Strictly cap to non-snow unless snow is explicitly unlocked.
    weather &= ((1u << kNonSnowWeatherLimit) - 1u);
    ground &= ((1u << kNonSnowGroundLimit) - 1u);

    m_weather_mask = weather;
    m_ground_mask = ground;
    m_month_mask = months;
    m_temp_mask = temps;
    m_years = std::move(years);
    m_snow_supported = false;
}

bool WeatherClimateUnlock::Install(uintptr_t host_base, std::string* out_err) {
    std::lock_guard<std::mutex> lifecycle_lock(m_popup_mutex);
    auto fail = [&](const std::string& msg) {
        if (out_err) *out_err = msg;
        return false;
    };
    if (m_inflight_year_popup_creations != 0)
        return fail("YearPopup creation in flight during WeatherClimate install");
    if (m_installed) return true;
    if (m_pack_docs.empty()) return true;
    if (m_resume_failed || m_prot_dirty) {
        return fail("previous WeatherClimateUnlock state left dirty or thread-resume failure");
    }
    if (!host_base) return fail("host_base is null");
    RecomputeEffectiveUnion();

    const uintptr_t weather_va = host_base + kWeatherTableRva;
    const uintptr_t ground_va = host_base + kGroundTableRva;
    const uintptr_t region_va = host_base + kRegionTableRva;

    const size_t weather_bytes = kWeatherRowCount * kWeatherStride;
    const size_t ground_bytes = kGroundRowCount * kGroundStride;
    const size_t region_bytes = kRegionRowCount * kRegionStride;

    // Validate host table memory & snapshot exact field-level originals BEFORE pausing threads.
    for (size_t i = 0; i < kNonSnowWeatherLimit; ++i) {
        m_saved_weather[i] = SavedWeatherField{};
        if ((m_weather_mask & (1u << i)) == 0) continue;
        const uintptr_t row = weather_va + i * kWeatherStride;
        uint8_t avail = 0;
        int32_t cond = 0;
        if (!ReadMemPod(row + kWeatherAvailOff, avail) || !ReadMemPod(row + kWeatherCondOff, cond)) {
            return fail("Weather table memory unreadable");
        }
        m_saved_weather[i].patched = true;
        m_saved_weather[i].row_va = row;
        m_saved_weather[i].orig_avail = avail;
        m_saved_weather[i].orig_cond = cond;
    }

    for (size_t i = 0; i < kNonSnowGroundLimit; ++i) {
        m_saved_ground[i] = SavedGroundField{};
        if ((m_ground_mask & (1u << i)) == 0) continue;
        const uintptr_t row = ground_va + i * kGroundStride;
        uint8_t avail = 0;
        int32_t c1 = 0, c2 = 0;
        if (!ReadMemPod(row + kGroundAvailOff, avail) ||
            !ReadMemPod(row + kGroundC1Off, c1) ||
            !ReadMemPod(row + kGroundC2Off, c2)) {
            return fail("Ground table memory unreadable");
        }
        m_saved_ground[i].patched = true;
        m_saved_ground[i].row_va = row;
        m_saved_ground[i].orig_avail = avail;
        m_saved_ground[i].orig_c1 = c1;
        m_saved_ground[i].orig_c2 = c2;
    }

    for (size_t i = 0; i < kRegionRowCount; ++i) {
        const uintptr_t row = region_va + i * kRegionStride;
        SavedRegionField& sf = m_saved_region[i];
        sf = SavedRegionField{};
        if (!ReadMemPod(row + kRegionMinDayOff, sf.orig_min_day) ||
            !ReadMemPod(row + kRegionMinMonthOff, sf.orig_min_month) ||
            !ReadMemPod(row + kRegionMinYearOff, sf.orig_min_year) ||
            !ReadMemPod(row + kRegionMaxDayOff, sf.orig_max_day) ||
            !ReadMemPod(row + kRegionMaxMonthOff, sf.orig_max_month) ||
            !ReadMemPod(row + kRegionMaxYearOff, sf.orig_max_year) ||
            !ReadMemPod(row + kRegionMinTempOff, sf.orig_min_temp) ||
            !ReadMemPod(row + kRegionMaxTempOff, sf.orig_max_temp)) {
            return fail("Region calendar table memory unreadable");
        }
        sf.patched = true;
        sf.row_va = row;
    }

    const auto year_bounds = std::minmax_element(m_years.begin(), m_years.end());
    const int eff_min_year = *year_bounds.first;
    const int eff_max_year = *year_bounds.second;
    const int eff_min_month = static_cast<int>(LowestMaskBit(m_month_mask, 12));
    const int eff_max_month = static_cast<int>(HighestMaskBit(m_month_mask, 12));
    const int eff_min_temp = static_cast<int>(LowestMaskBit(m_temp_mask, 7));
    const int eff_max_temp = static_cast<int>(HighestMaskBit(m_temp_mask, 7));

    PausedThreads paused;
    if (!paused.Gather() || !paused.Suspend()) {
        if (!paused.Resume()) {
            m_resume_failed = true;
            m_prot_dirty = true;
            return fail("failed to resume threads after suspend error");
        }
        return fail("failed to pause other threads before patching climate tables");
    }

    DWORD old_w = 0, old_g = 0, old_r = 0;
    if (!VirtualProtect(reinterpret_cast<void*>(weather_va), weather_bytes, PAGE_READWRITE, &old_w)) {
        const bool res_ok = paused.Resume();
        if (!res_ok) { m_resume_failed = true; m_prot_dirty = true; }
        return fail("VirtualProtect failed for Weather table");
    }
    m_has_weather_prot = true;
    m_orig_weather_prot = old_w;

    if (!VirtualProtect(reinterpret_cast<void*>(ground_va), ground_bytes, PAGE_READWRITE, &old_g)) {
        DWORD tmp = 0;
        if (!VirtualProtect(reinterpret_cast<void*>(weather_va), weather_bytes, old_w, &tmp)) {
            m_prot_dirty = true;
        } else {
            m_has_weather_prot = false;
        }
        if (!paused.Resume()) { m_resume_failed = true; m_prot_dirty = true; }
        return fail("VirtualProtect failed for Ground table");
    }
    m_has_ground_prot = true;
    m_orig_ground_prot = old_g;

    if (!VirtualProtect(reinterpret_cast<void*>(region_va), region_bytes, PAGE_READWRITE, &old_r)) {
        DWORD tmp = 0;
        if (!VirtualProtect(reinterpret_cast<void*>(ground_va), ground_bytes, old_g, &tmp) ||
            !VirtualProtect(reinterpret_cast<void*>(weather_va), weather_bytes, old_w, &tmp)) {
            m_prot_dirty = true;
        } else {
            m_has_weather_prot = false;
            m_has_ground_prot = false;
        }
        if (!paused.Resume()) { m_resume_failed = true; m_prot_dirty = true; }
        return fail("VirtualProtect failed for Region table");
    }
    m_has_region_prot = true;
    m_orig_region_prot = old_r;

    // Surgical field writes ONLY (never overwrite Weather+0x04 visibility float).
    for (const auto& sw : m_saved_weather) {
        if (!sw.patched) continue;
        *reinterpret_cast<uint8_t*>(sw.row_va + kWeatherAvailOff) = 1u;
        *reinterpret_cast<int32_t*>(sw.row_va + kWeatherCondOff) = 0;
    }
    for (const auto& sg : m_saved_ground) {
        if (!sg.patched) continue;
        *reinterpret_cast<uint8_t*>(sg.row_va + kGroundAvailOff) = 1u;
        *reinterpret_cast<int32_t*>(sg.row_va + kGroundC1Off) = 0;
        *reinterpret_cast<int32_t*>(sg.row_va + kGroundC2Off) = 0;
    }
    for (const auto& sr : m_saved_region) {
        if (!sr.patched) continue;
        *reinterpret_cast<int32_t*>(sr.row_va + kRegionMinDayOff) = 1;
        *reinterpret_cast<int32_t*>(sr.row_va + kRegionMinMonthOff) = eff_min_month;
        *reinterpret_cast<int32_t*>(sr.row_va + kRegionMinYearOff) = eff_min_year;
        *reinterpret_cast<int32_t*>(sr.row_va + kRegionMaxDayOff) = 31;
        *reinterpret_cast<int32_t*>(sr.row_va + kRegionMaxMonthOff) = eff_max_month;
        *reinterpret_cast<int32_t*>(sr.row_va + kRegionMaxYearOff) = eff_max_year;
        *reinterpret_cast<int32_t*>(sr.row_va + kRegionMinTempOff) = eff_min_temp;
        *reinterpret_cast<int32_t*>(sr.row_va + kRegionMaxTempOff) = eff_max_temp;
    }

    DWORD dummy = 0;
    bool prot_restore_ok = true;
    if (!VirtualProtect(reinterpret_cast<void*>(region_va), region_bytes, old_r, &dummy)) prot_restore_ok = false;
    else m_has_region_prot = false;
    if (!VirtualProtect(reinterpret_cast<void*>(ground_va), ground_bytes, old_g, &dummy)) prot_restore_ok = false;
    else m_has_ground_prot = false;
    if (!VirtualProtect(reinterpret_cast<void*>(weather_va), weather_bytes, old_w, &dummy)) prot_restore_ok = false;
    else m_has_weather_prot = false;

    if (!paused.Resume()) {
        m_resume_failed = true;
        m_prot_dirty = true;
        return fail("failed to resume threads after WeatherClimateUnlock install");
    }

    m_installed_host_base = host_base;
    m_installed = true;
    if (!prot_restore_ok) {
        m_prot_dirty = true;
        AIO_LOG_ERROR("[WeatherClimate] Page protection restore failed after write");
    }

    m_installed_host_base = host_base;
    AIO_LOG_INFO("[WeatherClimate] Installed non-snow climate union: weather_mask=0x%X ground_mask=0x%X "
                 "years=%zu [%d..%d] month_mask=0x%X temp_mask=0x%X snow=%d",
                 m_weather_mask, m_ground_mask, m_years.size(), eff_min_year, eff_max_year,
                 m_month_mask, m_temp_mask, m_snow_supported ? 1 : 0);
    return true;
}

bool WeatherClimateUnlock::Uninstall(std::string* out_err) {
    auto fail = [&](const std::string& msg) {
        if (out_err) *out_err = msg;
        return false;
    };
    if (!m_installed && !m_prot_dirty) return true;
    std::unique_lock<std::mutex> popup_lock(m_popup_mutex, std::try_to_lock);
    if (!popup_lock.owns_lock()) return fail("popup lifecycle busy during WeatherClimate uninstall");
    if (m_inflight_year_popup_creations != 0) return fail("YearPopup creation in flight during WeatherClimate uninstall");
    if (m_resume_failed) return fail("cannot uninstall after prior thread resume failure");
    const uintptr_t host_base = m_installed_host_base;
    if (!host_base) { m_installed = false; m_tracked_year_popups.clear(); return true; }
    PausedThreads paused;
    if (!paused.Gather() || !paused.Suspend()) {
        if (!paused.Resume()) { m_resume_failed = true; m_prot_dirty = true; return fail("failed to resume threads during WeatherClimate uninstall"); }
        return fail("failed to suspend threads during WeatherClimate uninstall");
    }
    uintptr_t user_app = 0;
    int32_t saved_year_index = 0;
    if (!ReadMemPod(host_base + 0x00A58B18, user_app)) {
        if (!paused.Resume()) { m_resume_failed = true; m_prot_dirty = true; }
        return fail("UserApplication pointer slot unreadable during WeatherClimate uninstall");
    }
    const bool user_app_available = user_app != 0;
    if (user_app_available && !ReadMemPod(user_app + 0xA34, saved_year_index)) {
        if (!paused.Resume()) { m_resume_failed = true; m_prot_dirty = true; }
        return fail("UserApplication year index unreadable during WeatherClimate uninstall");
    }
    const uintptr_t weather_va = host_base + kWeatherTableRva;
    const uintptr_t ground_va = host_base + kGroundTableRva;
    const uintptr_t region_va = host_base + kRegionTableRva;
    const size_t weather_bytes = kWeatherRowCount * kWeatherStride;
    const size_t ground_bytes = kGroundRowCount * kGroundStride;
    const size_t region_bytes = kRegionRowCount * kRegionStride;
    DWORD cur_w = 0, cur_g = 0, cur_r = 0;
    const bool rw_w = VirtualProtect(reinterpret_cast<void*>(weather_va), weather_bytes, PAGE_READWRITE, &cur_w) != FALSE;
    const bool rw_g = VirtualProtect(reinterpret_cast<void*>(ground_va), ground_bytes, PAGE_READWRITE, &cur_g) != FALSE;
    const bool rw_r = VirtualProtect(reinterpret_cast<void*>(region_va), region_bytes, PAGE_READWRITE, &cur_r) != FALSE;
    if (!rw_w || !rw_g || !rw_r) {
        DWORD tmp = 0;
        bool rollback_ok = true;
        if (rw_r && !VirtualProtect(reinterpret_cast<void*>(region_va), region_bytes, cur_r, &tmp)) rollback_ok = false;
        if (rw_g && !VirtualProtect(reinterpret_cast<void*>(ground_va), ground_bytes, cur_g, &tmp)) rollback_ok = false;
        if (rw_w && !VirtualProtect(reinterpret_cast<void*>(weather_va), weather_bytes, cur_w, &tmp)) rollback_ok = false;
        if (!rollback_ok) m_prot_dirty = true;
        if (!paused.Resume()) { m_resume_failed = true; m_prot_dirty = true; }
        return fail("VirtualProtect failed while restoring climate tables");
    }
    for (void* popup_ptr : m_tracked_year_popups) {
        if (!popup_ptr) continue;
        const uintptr_t popup = reinterpret_cast<uintptr_t>(popup_ptr);
        uintptr_t* begin = *reinterpret_cast<uintptr_t**>(popup + 0x48);
        uintptr_t* end = *reinterpret_cast<uintptr_t**>(popup + 0x4C);
        if (!begin || !end || end < begin || end - begin <= 0 || !begin[0]) continue;
        const int count = static_cast<int>(end - begin);
        const int current_index = *reinterpret_cast<int32_t*>(popup + 0x54);
        SetPopupItemEnabledAndClampSelection(popup_ptr, 0, true);
        using SelectFn = void(__thiscall*)(void*, int);
        if (current_index >= 0 && current_index < count && begin[current_index])
            reinterpret_cast<SelectFn>((*reinterpret_cast<uintptr_t**>(begin[current_index]))[0])(
                reinterpret_cast<void*>(begin[current_index]), 0);
        *reinterpret_cast<int32_t*>(popup + 0x58) = current_index;
        *reinterpret_cast<int32_t*>(popup + 0x54) = 0;
        reinterpret_cast<SelectFn>((*reinterpret_cast<uintptr_t**>(begin[0]))[0])(
            reinterpret_cast<void*>(begin[0]), 1);
        for (int i = count - 1; i >= 1; --i) SetPopupItemEnabledAndClampSelection(popup_ptr, i, false);
    }
    if (user_app_available) *reinterpret_cast<int32_t*>(user_app + 0xA34) = 0;
    for (const auto& sw : m_saved_weather) {
        if (!sw.patched) continue;
        *reinterpret_cast<uint8_t*>(sw.row_va + kWeatherAvailOff) = sw.orig_avail;
        *reinterpret_cast<int32_t*>(sw.row_va + kWeatherCondOff) = sw.orig_cond;
    }
    for (const auto& sg : m_saved_ground) {
        if (!sg.patched) continue;
        *reinterpret_cast<uint8_t*>(sg.row_va + kGroundAvailOff) = sg.orig_avail;
        *reinterpret_cast<int32_t*>(sg.row_va + kGroundC1Off) = sg.orig_c1;
        *reinterpret_cast<int32_t*>(sg.row_va + kGroundC2Off) = sg.orig_c2;
    }
    for (const auto& sr : m_saved_region) {
        if (!sr.patched) continue;
        *reinterpret_cast<int32_t*>(sr.row_va + kRegionMinDayOff) = sr.orig_min_day;
        *reinterpret_cast<int32_t*>(sr.row_va + kRegionMinMonthOff) = sr.orig_min_month;
        *reinterpret_cast<int32_t*>(sr.row_va + kRegionMinYearOff) = sr.orig_min_year;
        *reinterpret_cast<int32_t*>(sr.row_va + kRegionMaxDayOff) = sr.orig_max_day;
        *reinterpret_cast<int32_t*>(sr.row_va + kRegionMaxMonthOff) = sr.orig_max_month;
        *reinterpret_cast<int32_t*>(sr.row_va + kRegionMaxYearOff) = sr.orig_max_year;
        *reinterpret_cast<int32_t*>(sr.row_va + kRegionMinTempOff) = sr.orig_min_temp;
        *reinterpret_cast<int32_t*>(sr.row_va + kRegionMaxTempOff) = sr.orig_max_temp;
    }
    DWORD dummy = 0;
    bool prot_ok = true;
    const DWORD restore_w = m_has_weather_prot ? m_orig_weather_prot : cur_w;
    const DWORD restore_g = m_has_ground_prot ? m_orig_ground_prot : cur_g;
    const DWORD restore_r = m_has_region_prot ? m_orig_region_prot : cur_r;
    if (!VirtualProtect(reinterpret_cast<void*>(region_va), region_bytes, restore_r, &dummy)) prot_ok = false;
    else m_has_region_prot = false;
    if (!VirtualProtect(reinterpret_cast<void*>(ground_va), ground_bytes, restore_g, &dummy)) prot_ok = false;
    else m_has_ground_prot = false;
    if (!VirtualProtect(reinterpret_cast<void*>(weather_va), weather_bytes, restore_w, &dummy)) prot_ok = false;
    else m_has_weather_prot = false;
    m_installed = false;
    m_prot_dirty = !prot_ok;
    m_tracked_year_popups.clear();
    if (!paused.Resume()) {
        m_resume_failed = true;
        m_prot_dirty = true;
        return fail("failed to resume threads after WeatherClimateUnlock uninstall");
    }
    AIO_LOG_INFO("[WeatherClimate] Surgically restored weather/ground/region fields (prot_dirty=%d)", m_prot_dirty ? 1 : 0);
    return prot_ok;
}
void WeatherClimateUnlock::UntrackYearPopup(void* popup) {
    if (!popup) return;
    std::lock_guard<std::mutex> lock(m_popup_mutex);
    m_tracked_year_popups.erase(
        std::remove(m_tracked_year_popups.begin(), m_tracked_year_popups.end(), popup),
        m_tracked_year_popups.end());
}


bool WeatherClimateUnlock::BeginYearPopupCreation() {
    std::lock_guard<std::mutex> lock(m_popup_mutex);
    if (!m_installed.load(std::memory_order_acquire)) return false;
    ++m_inflight_year_popup_creations;
    return true;
}

void WeatherClimateUnlock::EndYearPopupCreation(void* popup) {
    std::lock_guard<std::mutex> lock(m_popup_mutex);
    if (popup && std::find(m_tracked_year_popups.begin(), m_tracked_year_popups.end(), popup) ==
                     m_tracked_year_popups.end())
        m_tracked_year_popups.push_back(popup);
    if (m_inflight_year_popup_creations > 0) --m_inflight_year_popup_creations;
}

int WeatherClimateUnlock::IndexToYear(int index) const {
    if (m_years.empty()) return kNativeYear;
    if (index < 0) return m_years.front();
    if (index >= static_cast<int>(m_years.size())) return m_years.back();
    return m_years[static_cast<size_t>(index)];
}

int WeatherClimateUnlock::YearToIndex(int year) const {
    for (size_t i = 0; i < m_years.size(); ++i) {
        if (m_years[i] == year) return static_cast<int>(i);
    }
    return -1;
}

bool WeatherClimateUnlock::IsYearAllowed(int year) const {
    return YearToIndex(year) >= 0;
}

bool WeatherClimateUnlock::IsMonthAllowed(int month) const {
    if (month < 0 || month >= 12) return false;
    return (m_month_mask & (1u << static_cast<uint32_t>(month))) != 0;
}

bool WeatherClimateUnlock::IsTempAllowed(int temp) const {
    if (temp < 0 || temp > 6) return false;
    return (m_temp_mask & (1u << static_cast<uint32_t>(temp))) != 0;
}

bool WeatherClimateUnlock::IsWeatherAllowed(int weather_id) const {
    if (weather_id < 0 || weather_id >= static_cast<int>(kWeatherRowCount)) return false;
    if (!m_snow_supported && weather_id >= static_cast<int>(kNonSnowWeatherLimit)) return false;
    return (m_weather_mask & (1u << static_cast<uint32_t>(weather_id))) != 0;
}

bool WeatherClimateUnlock::IsGroundAllowed(int ground_id) const {
    if (ground_id < 0 || ground_id >= static_cast<int>(kGroundRowCount)) return false;
    if (!m_snow_supported && ground_id >= static_cast<int>(kNonSnowGroundLimit)) return false;
    return (m_ground_mask & (1u << static_cast<uint32_t>(ground_id))) != 0;
}

int WeatherClimateUnlock::PickRandomWeatherId(uintptr_t host_base, uint32_t rand30) const {
    std::vector<int> candidates;
    candidates.reserve(kNonSnowWeatherLimit);
    const uintptr_t weather_va = host_base + kWeatherTableRva;
    using CondFn = uint8_t(__thiscall*)(int);
    const auto cond_fn = reinterpret_cast<CondFn>(host_base + kCondCheckFnRva);

    for (size_t i = 0; i < kNonSnowWeatherLimit; ++i) {
        if (!IsWeatherAllowed(static_cast<int>(i))) continue;
        const uintptr_t row = weather_va + i * kWeatherStride;
        const uint8_t avail = *reinterpret_cast<const uint8_t*>(row + kWeatherAvailOff);
        if (avail == 0) continue;
        const int32_t cond = *reinterpret_cast<const int32_t*>(row + kWeatherCondOff);
        if (cond != 0 && cond_fn(cond) == 0) continue;
        candidates.push_back(static_cast<int>(i));
    }
    if (candidates.empty()) return 0;
    const uint32_t pick = rand30 % static_cast<uint32_t>(candidates.size());
    return candidates[pick];
}

int WeatherClimateUnlock::PickRandomGroundId(uintptr_t host_base, uint32_t rand30) const {
    std::vector<int> candidates;
    candidates.reserve(kNonSnowGroundLimit);
    using GroundCheckFn = uint8_t(__fastcall*)(int);
    const auto ground_fn = reinterpret_cast<GroundCheckFn>(host_base + kGroundCheckFnRva);

    for (size_t i = 0; i < kNonSnowGroundLimit; ++i) {
        if (!IsGroundAllowed(static_cast<int>(i))) continue;
        if (ground_fn(static_cast<int>(i)) == 0) continue;
        candidates.push_back(static_cast<int>(i));
    }
    if (candidates.empty()) return 1; // Dry fallback matches FUN_00677990
    const uint32_t pick = rand30 % static_cast<uint32_t>(candidates.size());
    return candidates[pick];
}

void WeatherClimateUnlock::ApplyEditorCalendarUpdate(uintptr_t host_base, void* editor_panel) {
    if (!host_base || !editor_panel) return;
    const uintptr_t scen_ptr_addr = host_base + kScenarioGlobalPtrRva;
    const uintptr_t scenario = *reinterpret_cast<const uintptr_t*>(scen_ptr_addr);
    if (!scenario) return;

    const uintptr_t panel = reinterpret_cast<uintptr_t>(editor_panel);
    void* year_popup = *reinterpret_cast<void**>(panel + 0x60);
    void* month_popup = *reinterpret_cast<void**>(panel + 0x64);
    void* day_popup = *reinterpret_cast<void**>(panel + 0x68);
    void* temp_popup = *reinterpret_cast<void**>(panel + 0x80);

    // 1. Year popup: discrete allowed years (with safe clamp inside SetPopupItemEnabledAndClampSelection)
    if (year_popup) {
        const uintptr_t y_begin = *reinterpret_cast<const uintptr_t*>(reinterpret_cast<uintptr_t>(year_popup) + 0x48);
        const uintptr_t y_end = *reinterpret_cast<const uintptr_t*>(reinterpret_cast<uintptr_t>(year_popup) + 0x4C);
        const int y_cnt = static_cast<int>(y_end - y_begin) / 4;
        for (int i = y_cnt - 1; i >= 0; --i) {
            const int y_val = IndexToYear(i);
            SetPopupItemEnabledAndClampSelection(year_popup, i, IsYearAllowed(y_val));
        }
        const int sel_y_idx = *reinterpret_cast<const int*>(reinterpret_cast<uintptr_t>(year_popup) + 0x54);
        *reinterpret_cast<int*>(scenario + 0x2C) = IndexToYear(sel_y_idx);
    }

    // 2. Month popup: discrete allowed months (0..11)
    if (month_popup) {
        const uintptr_t m_begin = *reinterpret_cast<const uintptr_t*>(reinterpret_cast<uintptr_t>(month_popup) + 0x48);
        const uintptr_t m_end = *reinterpret_cast<const uintptr_t*>(reinterpret_cast<uintptr_t>(month_popup) + 0x4C);
        const int m_cnt = static_cast<int>(m_end - m_begin) / 4;
        for (int i = m_cnt - 1; i >= 0; --i) {
            SetPopupItemEnabledAndClampSelection(month_popup, i, IsMonthAllowed(i));
        }
        *reinterpret_cast<int*>(scenario + 0x30) =
            *reinterpret_cast<const int*>(reinterpret_cast<uintptr_t>(month_popup) + 0x54);
    }

    // 3. Day popup: native FUN_0056ecb0(__fastcall(month, year)) computes month length including leap years
    if (day_popup) {
        using DaysInMonthFn = int(__fastcall*)(int month, int year);
        const auto days_fn = reinterpret_cast<DaysInMonthFn>(host_base + kDaysInMonthFnRva);
        const int cur_year = *reinterpret_cast<const int*>(scenario + 0x2C);
        const int cur_month = *reinterpret_cast<const int*>(scenario + 0x30);
        const int max_days = days_fn(cur_month, cur_year);
        const uintptr_t d_begin = *reinterpret_cast<const uintptr_t*>(reinterpret_cast<uintptr_t>(day_popup) + 0x48);
        const uintptr_t d_end = *reinterpret_cast<const uintptr_t*>(reinterpret_cast<uintptr_t>(day_popup) + 0x4C);
        const int d_cnt = static_cast<int>(d_end - d_begin) / 4;
        for (int i = d_cnt - 1; i >= 0; --i) {
            SetPopupItemEnabledAndClampSelection(day_popup, i, i < max_days);
        }
        *reinterpret_cast<int*>(scenario + 0x34) =
            *reinterpret_cast<const int*>(reinterpret_cast<uintptr_t>(day_popup) + 0x54) + 1;
    }

    // 4. Temperature popup: discrete allowed enum values (0..6)
    if (temp_popup) {
        for (int i = 0; i <= 6; ++i) {
            SetPopupItemEnabledAndClampSelection(temp_popup, i, IsTempAllowed(i));
        }
    }
}

bool WeatherClimateUnlock::TestPopupItemAccess(void* popup_ptr) {
    return popup_ptr != nullptr;
}

} // namespace aio
