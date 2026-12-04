#pragma once

#ifndef AIO_WEATHER_CLIMATE_UNLOCK_H
#define AIO_WEATHER_CLIMATE_UNLOCK_H

#include <stdint.h>
#include <array>
#include <atomic>
#include <cstddef>
#include <mutex>
#include <string>
#include <vector>

namespace aio {

// Non-snow runtime weather, ground condition, and discrete calendar/temperature
// unlock manager.
//
// Invariants enforced by this class:
//   1. Multi-pack merge computes native U pack_0 U pack_1 ... across ALL
//      enabled packs declaring content_domains.weather_climate.
//   2. Non-snow phase strictly rejects snow weather (13..16), snow ground (5..8),
//      and any document declaring snow_supported=true.
//   3. Surgical field-only patching: modifies +0x30/+0x34 on Weather (0x00E05150),
//      +0x38/+0x3C/+0x40 on Ground (0x00B21CE8), and date/temp bounds on Region
//      (0x00C52874). Never snapshots/overwrites Weather+0x04 visibility floats
//   4. Tracks live discrete YearPopup widgets and restores their native
//      selection before restoring the underlying climate tables.
class WeatherClimateUnlock {
public:
    static constexpr size_t kWeatherRowCount = 17;
    static constexpr size_t kNonSnowWeatherLimit = 13; // 0..12
    static constexpr size_t kGroundRowCount = 9;
    static constexpr size_t kNonSnowGroundLimit = 5;   // 0..4
    static constexpr size_t kRegionRowCount = 2;
    static constexpr uint32_t kNativeWeatherMask = 0x0000000Fu; // 0..3
    static constexpr uint32_t kNativeGroundMask = 0x0000000Fu;  // 0..3
    static constexpr uint32_t kNativeMonthMask = 0x00000070u;   // months 4,5,6 (May..Jul, 0-based)
    static constexpr uint32_t kNativeTempMask = 0x0000001Fu;    // 0..4
    static constexpr int kNativeYear = 2008;

    static WeatherClimateUnlock& Instance();

    void Reset();
    bool RegisterPackDocument(const std::string& pack_id,
                              const std::string& json_path,
                              std::string* out_err);
    bool RegisterDecoded(const std::string& pack_id,
                         uint32_t weather_mask,
                         uint32_t ground_mask,
                         uint32_t month_mask,
                         uint32_t temp_mask,
                         const int* years,
                         size_t year_count,
                         std::string* out_err);

    bool HasRequests() const { return !m_pack_docs.empty(); }
    bool IsInstalled() const { return m_installed; }
    bool HadResumeFailure() const { return m_resume_failed; }
    bool IsDirty() const {
        return m_installed || m_prot_dirty || m_resume_failed;
    }

    // Recomputes effective union (native U all registered packs). Must be called
    // before Install() or offline union queries.
    void RecomputeEffectiveUnion();

    bool Install(uintptr_t host_base, std::string* out_err);
    bool Uninstall(std::string* out_err);

    // Popup lifecycle and teardown helpers.
    bool BeginYearPopupCreation();
    void EndYearPopupCreation(void* popup);
    void UntrackYearPopup(void* popup);

    // Effective capability queries (thread-safe reads after startup Install).
    uint32_t AllowedWeatherMask() const { return m_weather_mask; }
    uint32_t AllowedGroundMask() const { return m_ground_mask; }
    uint32_t AllowedMonthMask() const { return m_month_mask; }
    uint32_t AllowedTempMask() const { return m_temp_mask; }
    const std::vector<int>& AllowedYears() const { return m_years; }

    int YearCount() const { return static_cast<int>(m_years.size()); }
    int IndexToYear(int index) const;
    int YearToIndex(int year) const;
    bool IsYearAllowed(int year) const;
    bool IsSnowSupported() const { return m_snow_supported; }
    bool IsMonthAllowed(int month) const;
    bool IsTempAllowed(int temp) const;
    bool IsWeatherAllowed(int weather_id) const;
    bool IsGroundAllowed(int ground_id) const;

    // Uniform candidate selection for QB Random weather/ground (never biases Clear/Dry).
    int PickRandomWeatherId(uintptr_t host_base, uint32_t rand30) const;
    int PickRandomGroundId(uintptr_t host_base, uint32_t rand30) const;

    // Discrete Editor date/temp validator replacing FUN_0058fba0.
    void ApplyEditorCalendarUpdate(uintptr_t host_base, void* editor_panel);

    static bool TestPopupItemAccess(void* popup);

private:
    struct PackDeclaration {
        std::string pack_id;
        uint32_t weather_mask = 0;
        uint32_t ground_mask = 0;
        uint32_t month_mask = 0;
        uint32_t temp_mask = 0;
        std::vector<int> years;
        bool snow_supported = false;
    };

    struct SavedWeatherField {
        bool patched = false;
        uintptr_t row_va = 0;
        uint8_t orig_avail = 0;
        int32_t orig_cond = 0;
    };

    struct SavedGroundField {
        bool patched = false;
        uintptr_t row_va = 0;
        uint8_t orig_avail = 0;
        int32_t orig_c1 = 0;
        int32_t orig_c2 = 0;
    };

    struct SavedRegionField {
        bool patched = false;
        uintptr_t row_va = 0;
        int32_t orig_min_day = 0;
        int32_t orig_min_month = 0;
        int32_t orig_min_year = 0;
        int32_t orig_max_day = 0;
        int32_t orig_max_month = 0;
        int32_t orig_max_year = 0;
        int32_t orig_min_temp = 0;
        int32_t orig_max_temp = 0;
    };

    WeatherClimateUnlock();

    std::vector<PackDeclaration> m_pack_docs;
    uint32_t m_weather_mask = kNativeWeatherMask;
    uint32_t m_ground_mask = kNativeGroundMask;
    uint32_t m_month_mask = kNativeMonthMask;
    uint32_t m_temp_mask = kNativeTempMask;
    std::vector<int> m_years;
    bool m_snow_supported = false;

    std::atomic<bool> m_installed{false};
    bool m_resume_failed = false;
    bool m_prot_dirty = false;
    uintptr_t m_installed_host_base = 0;
    bool m_has_weather_prot = false;
    uint32_t m_orig_weather_prot = 0;
    bool m_has_ground_prot = false;
    uint32_t m_orig_ground_prot = 0;
    bool m_has_region_prot = false;
    uint32_t m_orig_region_prot = 0;

    std::array<SavedWeatherField, kNonSnowWeatherLimit> m_saved_weather{};
    std::array<SavedGroundField, kNonSnowGroundLimit> m_saved_ground{};
    std::array<SavedRegionField, kRegionRowCount> m_saved_region{};

    mutable std::mutex m_popup_mutex;
    size_t m_inflight_year_popup_creations = 0;
    std::vector<void*> m_tracked_year_popups;
};

} // namespace aio

#endif // AIO_WEATHER_CLIMATE_UNLOCK_H
