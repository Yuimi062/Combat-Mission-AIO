#pragma once

#ifndef AIO_SOURCE_ASSET_REGISTRY_H
#define AIO_SOURCE_ASSET_REGISTRY_H

#include <array>
#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace aio {

namespace binary_pack {
class BinaryPack;
struct DirectoryEntry;
}

// Three-state Step 4 routing outcome.
// NativePassthrough means Step 3 found no AIO runtime provenance record for this
// entity; Step 4 intentionally replays the native host instruction path and can
// never repair a missed Step 3 provenance hook.
enum class AssetRouteOutcome : uint8_t {
    NativePassthrough = 0,
    Resolved = 1,
    MissingConfig = 2
};

enum class UnmappedCategoryPolicy : uint8_t {
    FallbackDefault = 0,
    OmitDraw = 1
};

enum class SkinTagPolicy : uint8_t {
    NativePassthrough = 0,
    ForceNeutralSlot0 = 1,
    ForceExplicitSlot = 2
};

enum class DomainProviderKind : uint8_t {
    None = 0,
    Host = 1,
    PackArchive = 2,
    SharedPack = 3
};

struct DomainProviderSpec {
    DomainProviderKind kind = DomainProviderKind::None;
    std::string archive;
    std::string provider_pack_id;
};

struct SourceNationAssetProfile {
    static constexpr uint32_t kMaxHostCategories = 16u;
    static constexpr uint32_t kMaxRankIndices = 32u;

    SourceNationAssetProfile() = default;
    SourceNationAssetProfile(const SourceNationAssetProfile&) = delete;
    SourceNationAssetProfile& operator=(const SourceNationAssetProfile&) = delete;
    SourceNationAssetProfile(SourceNationAssetProfile&&) = delete;
    SourceNationAssetProfile& operator=(SourceNationAssetProfile&&) = delete;

    uint32_t asset_profile_id = 0; // 1-based committed ID (0 = invalid/missing)
    std::string pack_scope;
    std::string logical_pack_id;
    std::string source_title;
    uint32_t source_nation = 0;
    std::string nation_code;

    // Canonical strings owned exclusively inside this heap-stable profile.
    std::array<std::string, kMaxHostCategories> portrait_storage{};
    std::array<std::string, kMaxHostCategories> branch_storage{};
    std::array<std::string, kMaxRankIndices> rank_storage{};
    std::string default_portrait_resource;
    std::string rank_prefix;
    std::string skin_prefix_str;
    std::string soldier_name_language;
    std::string voice_language;

    // Pre-bound pointers: EVERY non-null pointer points exclusively into the
    // owning fields above inside this same immutable object.
    std::array<const std::string*, kMaxHostCategories> portrait_by_host_cat{};
    std::array<const std::string*, kMaxHostCategories> branch_by_host_cat{};
    std::array<const std::string*, kMaxRankIndices> rank_key_by_index{};
    const std::string* default_portrait = nullptr;
    const std::string* skin_prefix = nullptr;

    UnmappedCategoryPolicy portrait_unmapped_policy = UnmappedCategoryPolicy::FallbackDefault;
    UnmappedCategoryPolicy branch_unmapped_policy = UnmappedCategoryPolicy::OmitDraw;
    uint32_t name_lang_slot = 0;
    uint32_t voice_base_slot = 0;
    SkinTagPolicy skin_tag_policy = SkinTagPolicy::ForceNeutralSlot0;
    uint32_t skin_tag_slot = 0;

    DomainProviderSpec portraits_provider;
    DomainProviderSpec rank_provider;
    DomainProviderSpec branch_provider;
    DomainProviderSpec soldier_name_provider;
    DomainProviderSpec voice_provider;
    DomainProviderSpec soldier_skin_provider;

    bool has_portraits = false;
    bool has_rank = false;
    bool has_branch = false;
    bool has_soldier_name = false;
    bool has_voice = false;
    bool has_soldier_skin = false;
};

// Lightweight scalar-only runtime routing snapshot returned to Step 4 hot paths
// with zero std::string construction or copy.
struct RuntimeAssetRouteInfo {
    bool is_aio_entity = false;
    bool has_source_nation = false;
    uint32_t source_nation = 0;
    uint32_t asset_profile_id = 0; // 0 = missing/unconfigured
};

class SourceAssetRegistry {
public:
    static SourceAssetRegistry& Instance() {
        static SourceAssetRegistry* instance = new SourceAssetRegistry();
        return *instance;
    }

    // Reads one validated binary record/string at a time. The file is borrowed
    // for this call; only final immutable profiles survive CommitStaged().
    bool StageDecoded(const std::string& pack_scope,
                      const std::string& logical_pack_id,
                      const std::string& source_title,
                      uintptr_t host_base,
                      const binary_pack::BinaryPack& file,
                      const binary_pack::DirectoryEntry& section,
                      std::string* out_error = nullptr);

    void DiscardStaged();

    // Commits all staged profiles as heap-stable immutable objects (IDs 1..N),
    // validating any "shared_pack" provider_pack_id references against the set of
    // loaded packs in this transaction.
    bool CommitStaged(const std::unordered_set<std::string>& loaded_pack_ids,
                      std::string* out_error = nullptr);

    bool IsVoiceSlot0VerifiedSilent() const {
        return m_voice_slot0_verified_silent.load(std::memory_order_acquire);
    }

    // Lifecycle discipline: callers MUST clear UnitView image cache and runtime
    // entity provenance maps BEFORE calling Clear().
    void Clear();

    // Hot-path scalar lookup: pointer returned remains stable until Clear().
    const SourceNationAssetProfile* GetProfileById(uint32_t asset_profile_id) const;

    // Registration / commit-time profile ID resolution (0 if absent).
    uint32_t ResolveProfileId(const std::string& pack_scope,
                              const std::string& source_title,
                              uint32_t source_nation) const;

    bool HasProfilesForPackScope(const std::string& pack_scope) const;
    size_t GetProfileCount() const;
    size_t GetStagedPackCount() const;

    // Step 4 MissingConfig runtime fault accounting & deduplicated error logging.
    void RecordMissingConfigFault(const char* domain,
                                  const std::string& detail_key,
                                  const std::string& message);
    uint64_t GetStep4MissingConfigFaultCount() const {
        return m_missing_config_faults.load(std::memory_order_relaxed);
    }
    void ResetStep4MissingConfigFaultCount();

    // Resolves a lowercase host language name against live mapped 0x00B8C6BC
    // slots 1..16 (`host_base + 0x0078C6BC + slot * 0x14`).
    static bool ResolveHostLanguageSlot(uintptr_t host_base,
                                        const std::string& language_name,
                                        uint32_t& out_slot);

private:
    SourceAssetRegistry() = default;
    ~SourceAssetRegistry() = default;

    struct StagedEntry {
        std::unique_ptr<const SourceNationAssetProfile> profile;
    };
    struct ProfileLookupKey {
        std::string pack_scope;
        std::string source_title; // normalized uppercase ASCII
        uint32_t source_nation = 0;
        bool operator==(const ProfileLookupKey& other) const {
            return source_nation == other.source_nation &&
                   pack_scope == other.pack_scope &&
                   source_title == other.source_title;
        }
    };
    struct ProfileLookupKeyHash {
        size_t operator()(const ProfileLookupKey& k) const {
            size_t h = std::hash<std::string>{}(k.pack_scope);
            const size_t ht = std::hash<std::string>{}(k.source_title);
            h ^= ht + 0x9e3779b9u + (h << 6) + (h >> 2);
            return h ^ (static_cast<size_t>(k.source_nation) + 0x9e3779b9u + (h << 6) + (h >> 2));
        }
    };
    struct ScopeTitleKey {
        std::string pack_scope;
        std::string source_title; // normalized uppercase ASCII
        bool operator==(const ScopeTitleKey& other) const {
            return pack_scope == other.pack_scope && source_title == other.source_title;
        }
    };
    struct ScopeTitleKeyHash {
        size_t operator()(const ScopeTitleKey& k) const {
            const size_t h = std::hash<std::string>{}(k.pack_scope);
            return h ^ (std::hash<std::string>{}(k.source_title) + 0x9e3779b9u + (h << 6) + (h >> 2));
        }
    };

    static std::string NormalizeTitleAscii(const std::string& source_title);

    mutable std::mutex m_mutex;
    std::vector<StagedEntry> m_staged_profiles;
    std::unordered_set<ScopeTitleKey, ScopeTitleKeyHash> m_staged_scopes;
    uint32_t m_id_base = 1u; // Monotonic base ID; never reused across Clear().
    std::vector<std::unique_ptr<const SourceNationAssetProfile>> m_profiles; // index = id - m_id_base
    std::unordered_map<ProfileLookupKey, uint32_t, ProfileLookupKeyHash> m_id_by_scope_nation;
    std::unordered_set<ScopeTitleKey, ScopeTitleKeyHash> m_committed_scopes;
    std::atomic<bool> m_voice_slot0_verified_silent{false};
    std::atomic<uint64_t> m_missing_config_faults{0};
    std::unordered_set<std::string> m_logged_fault_keys;
};

} // namespace aio

#endif // AIO_SOURCE_ASSET_REGISTRY_H
