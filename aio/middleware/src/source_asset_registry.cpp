#define WIN32_LEAN_AND_MEAN
#include "source_asset_registry.h"
#include "binary_pack.h"
#include "log.h"

#include <windows.h>
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <unordered_map>

namespace aio {
namespace {

constexpr uintptr_t kRvaHostLanguageTable = 0x0078C6BCu; // 0x00B8C6BC - 0x00400000
constexpr size_t kHostLanguageStride = 0x14u;
constexpr uint32_t kHostLanguageSlotMin = 1u;
constexpr uint32_t kHostLanguageSlotMax = 16u;

std::string ToLowerAscii(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

bool SafeReadHostLanguageEntry(uintptr_t host_base, uint32_t slot, std::string& out_name) {
    out_name.clear();
    if (host_base == 0) return false;
    const uint8_t* ptr = reinterpret_cast<const uint8_t*>(
        host_base + kRvaHostLanguageTable + static_cast<uintptr_t>(slot) * kHostLanguageStride);
    char buf[17] = {};
    bool ok = false;
    __try {
        for (size_t i = 0; i < 16; ++i) {
            buf[i] = static_cast<char>(ptr[i]);
        }
        buf[16] = '\0';
        ok = true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        ok = false;
    }
    if (!ok) return false;
    out_name = buf;
    return !out_name.empty();
}


} // namespace

std::string SourceAssetRegistry::NormalizeTitleAscii(const std::string& source_title) {
    std::string out = source_title;
    for (char& c : out) {
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    }
    return out;
}

bool SourceAssetRegistry::ResolveHostLanguageSlot(uintptr_t host_base,
                                                  const std::string& language_name,
                                                  uint32_t& out_slot) {
    out_slot = 0;
    if (host_base == 0 || language_name.empty()) return false;
    std::string entry;
    for (uint32_t slot = kHostLanguageSlotMin; slot <= kHostLanguageSlotMax; ++slot) {
        if (!SafeReadHostLanguageEntry(host_base, slot, entry)) continue;
        if (entry == language_name) {
            out_slot = slot;
            return true;
        }
    }
    return false;
}


bool SourceAssetRegistry::StageDecoded(const std::string& pack_scope,
                                       const std::string& logical_pack_id,
                                       const std::string& source_title,
                                       uintptr_t host_base,
                                       const binary_pack::BinaryPack& file,
                                       const binary_pack::DirectoryEntry& section,
                                       std::string* out_error) {
    const uint32_t count = section.count;

    auto fail = [&](const std::string& msg) -> bool {
        if (out_error) *out_error = msg;
        AIO_LOG_ERROR("[SourceAssetRegistry] %s", msg.c_str());
        return false;
    };
    auto pool_string = [&](uint32_t off, uint32_t len, std::string* out, bool required,
                           const char* what) -> bool {
        if (len == 0) {
            out->clear();
            return required ? fail(std::string(what) + " is required") : true;
        }
        std::string error;
        if (!file.ReadString(off, len, out, &error))
            return fail(std::string(what) + ": " + error);
        return (required && out->empty()) ? fail(std::string(what) + " is required") : true;
    };
    auto u32 = [](const uint8_t* rec, uint32_t off) {
        uint32_t value = 0;
        std::memcpy(&value, rec + off, sizeof(value));
        return value;
    };

    if (count == 0 || section.stride != binary_pack::kSourceAssetStride ||
        section.section_id != static_cast<uint32_t>(TableId::kSourceAssetProfile)) {
        return fail("decoded source-asset records are missing or not stride 64");
    }
    const std::string norm_title = NormalizeTitleAscii(source_title);
    if (pack_scope.empty() || norm_title.empty()) {
        return fail("StageDecoded requires non-empty pack_scope and source_title");
    }
    const ScopeTitleKey scope_key{pack_scope, norm_title};
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_staged_scopes.count(scope_key) != 0 || m_committed_scopes.count(scope_key) != 0) {
            return fail("Duplicate source_asset_profiles for (" + pack_scope + ", " + norm_title + ")");
        }
    }

    struct ProviderIn {
        bool present = false;
        uint32_t kind = 0;
        std::string archive;
        std::string pack_id;
    };
    struct ProfileIn {
        uint32_t flags = 0;
        uint32_t portrait_policy = 0;
        uint32_t rank_mask = 0;
        uint32_t skin_policy = 0;
        std::string nation_code;
        std::string portrait_default;
        std::string rank_prefix;
        std::string name_lang;
        std::string voice_lang;
        std::array<ProviderIn, 6> providers{};
        std::vector<std::pair<uint32_t, std::string>> portrait_entries;
        std::vector<std::pair<uint32_t, std::string>> branch_entries;
        std::vector<std::pair<uint32_t, std::string>> rank_overrides;
        std::string skin_prefix;
        bool has_skin = false;
    };

    std::unordered_map<uint32_t, uint32_t> host_to_source;
    std::unordered_map<uint32_t, std::string> source_names;
    std::unordered_map<uint32_t, ProfileIn> nations;
    std::vector<uint32_t> nation_order;

    for (uint32_t i = 0; i < count; ++i) {
        uint8_t rec[binary_pack::kSourceAssetStride]{};
        std::string error;
        if (!file.ReadRecord(section, i, rec, sizeof(rec), &error))
            return fail("source-asset record read failed: " + error);
        const uint32_t kind = u32(rec, 0);
        if (kind == 4) {
            const uint32_t host_cat = u32(rec, 12);
            const uint32_t source_cat = u32(rec, 16);
            if (host_cat >= SourceNationAssetProfile::kMaxHostCategories || source_cat < 1 || source_cat > 1024) {
                return fail("Invalid category_axis.host_to_source item");
            }
            std::string name;
            if (!pool_string(u32(rec, 20), u32(rec, 24), &name, true, "category_axis.source_names")) return false;
            if (!host_to_source.emplace(host_cat, source_cat).second) {
                return fail("Duplicate host_category " + std::to_string(host_cat) +
                            " in category_axis.host_to_source");
            }
            const auto named = source_names.emplace(source_cat, name);
            if (!named.second && named.first->second != name) {
                return fail("Duplicate source_category " + std::to_string(source_cat) +
                            " in category_axis.source_names");
            }
            continue;
        }
        const uint32_t nation = u32(rec, 4);
        if (nation > 255) return fail("Invalid source_nation");
        if (kind == 1) {
            if (nations.count(nation) != 0) {
                return fail("Duplicate source_nation " + std::to_string(nation));
            }
            ProfileIn in{};
            in.flags = u32(rec, 8);
            in.portrait_policy = u32(rec, 12);
            in.rank_mask = u32(rec, 16);
            in.skin_policy = u32(rec, 20);
            if (in.flags != 0x3Fu) return fail("Missing required asset domain for nation " + std::to_string(nation));
            if (in.portrait_policy > 1) return fail("Unsupported portraits.unmapped_policy");
            const uint32_t skin_kind = in.skin_policy & 0xFFu;
            const uint32_t skin_slot = (in.skin_policy >> 8) & 0xFFu;
            if ((in.skin_policy & ~0xFFFFu) != 0 || skin_kind > 2 || skin_slot > 7 ||
                (skin_kind != 2 && skin_slot != 0)) {
                return fail("Unsupported soldier_skin.tag_policy");
            }
            if (!pool_string(u32(rec, 24), u32(rec, 28), &in.nation_code, false, "nation_code") ||
                !pool_string(u32(rec, 32), u32(rec, 36), &in.portrait_default, true, "portraits.default_resource") ||
                !pool_string(u32(rec, 40), u32(rec, 44), &in.rank_prefix, true, "rank.prefix") ||
                !pool_string(u32(rec, 48), u32(rec, 52), &in.name_lang, true, "soldier_name.host_language") ||
                !pool_string(u32(rec, 56), u32(rec, 60), &in.voice_lang, true, "voice.host_language")) {
                return false;
            }
            nations.emplace(nation, std::move(in));
            nation_order.push_back(nation);
            continue;
        }
        auto found = nations.find(nation);
        if (found == nations.end()) {
            return fail("asset record precedes its nation profile");
        }
        ProfileIn& in = found->second;
        if (kind == 5) {
            if (in.has_skin) return fail("Duplicate soldier_skin prefix for nation " + std::to_string(nation));
            if (!pool_string(u32(rec, 8), u32(rec, 12), &in.skin_prefix, true, "soldier_skin.prefix")) return false;
            in.has_skin = true;
            continue;
        }
        if (kind == 2) {
            const uint32_t domain = u32(rec, 8);
            const uint32_t provider_kind = u32(rec, 12);
            if (domain > 5) return fail("asset provider domain is out of range");
            if (in.providers[domain].present) return fail("Duplicate asset provider");
            ProviderIn prov{};
            prov.present = true;
            prov.kind = provider_kind;
            if (!pool_string(u32(rec, 16), u32(rec, 20), &prov.archive, false, "archive") ||
                !pool_string(u32(rec, 24), u32(rec, 28), &prov.pack_id, false, "provider_pack_id")) {
                return false;
            }
            if (provider_kind == 1) {
                if (!prov.archive.empty() || !prov.pack_id.empty()) {
                    return fail("host provider does not take archive or provider_pack_id");
                }
            } else if (provider_kind == 2) {
                if (prov.archive.empty()) return fail("pack_archive provider requires non-empty archive");
                prov.pack_id.clear();
            } else if (provider_kind == 3) {
                if (prov.pack_id.empty()) return fail("shared_pack provider requires non-empty provider_pack_id");
            } else {
                return fail("unsupported provider");
            }
            in.providers[domain] = std::move(prov);
            continue;
        }
        if (kind != 3) return fail("unknown source-asset record kind");
        const uint32_t domain = u32(rec, 8);
        const uint32_t source_cat = u32(rec, 12);
        std::string text;
        if (!pool_string(u32(rec, 16), u32(rec, 20), &text, true, "resource_name")) return false;
        auto reject_dup = [&](const std::vector<std::pair<uint32_t, std::string>>& entries) {
            for (const auto& existing : entries) {
                if (existing.first == source_cat) return true;
            }
            return false;
        };
        if (domain == 0 || domain == 2) {
            if (source_cat < 1 || source_cat > 1024) return fail("Invalid portraits/branch entry");
            auto& entries = domain == 0 ? in.portrait_entries : in.branch_entries;
            if (reject_dup(entries)) return fail("Duplicate source_category in entries");
            entries.emplace_back(source_cat, std::move(text));
            continue;
        }
        if (domain == 6) {
            if (source_cat >= SourceNationAssetProfile::kMaxRankIndices) return fail("Invalid rank.overrides item");
            if (reject_dup(in.rank_overrides)) return fail("Duplicate rank_index in rank.overrides");
            in.rank_overrides.emplace_back(source_cat, std::move(text));
            continue;
        }
        return fail("asset string slot domain is not portraits, branch, or rank override");
    }

    if (nation_order.empty()) return fail("nations must be a non-empty array");

    std::vector<std::unique_ptr<const SourceNationAssetProfile>> local_profiles;
    local_profiles.reserve(nation_order.size());
    for (uint32_t nation : nation_order) {
        const ProfileIn& in = nations[nation];
        for (const auto& entry : in.portrait_entries) {
            if (source_names.count(entry.first) == 0) {
                return fail("portraits entry references undeclared source_category " + std::to_string(entry.first));
            }
        }
        for (const auto& entry : in.branch_entries) {
            if (source_names.count(entry.first) == 0) {
                return fail("branch entry references undeclared source_category " + std::to_string(entry.first));
            }
        }
        if (!in.has_skin) return fail("soldier_skin.prefix required for nation " + std::to_string(nation));
        for (const ProviderIn& prov : in.providers) {
            if (!prov.present) return fail("Missing provider for nation " + std::to_string(nation));
        }

        auto prof = std::make_unique<SourceNationAssetProfile>();
        prof->pack_scope = pack_scope;
        prof->logical_pack_id = logical_pack_id;
        prof->source_title = norm_title;
        prof->source_nation = nation;
        prof->nation_code = in.nation_code;
        auto apply_provider = [](const ProviderIn& src, DomainProviderSpec* dst) {
            dst->kind = src.kind == 1 ? DomainProviderKind::Host
                      : src.kind == 2 ? DomainProviderKind::PackArchive
                                      : DomainProviderKind::SharedPack;
            dst->archive = src.archive;
            dst->provider_pack_id = src.pack_id;
        };
        apply_provider(in.providers[0], &prof->portraits_provider);
        apply_provider(in.providers[1], &prof->rank_provider);
        apply_provider(in.providers[2], &prof->branch_provider);
        apply_provider(in.providers[3], &prof->soldier_name_provider);
        apply_provider(in.providers[4], &prof->voice_provider);
        apply_provider(in.providers[5], &prof->soldier_skin_provider);

        prof->default_portrait_resource = in.portrait_default;
        prof->default_portrait = &prof->default_portrait_resource;
        prof->portrait_unmapped_policy = in.portrait_policy == 0
            ? UnmappedCategoryPolicy::FallbackDefault
            : UnmappedCategoryPolicy::OmitDraw;
        std::unordered_map<uint32_t, std::string> portraits_by_source;
        for (const auto& entry : in.portrait_entries) portraits_by_source.emplace(entry.first, entry.second);
        for (uint32_t hcat = 0; hcat < SourceNationAssetProfile::kMaxHostCategories; ++hcat) {
            const auto hit = host_to_source.find(hcat);
            if (hit != host_to_source.end()) {
                const auto pit = portraits_by_source.find(hit->second);
                if (pit != portraits_by_source.end()) {
                    prof->portrait_storage[hcat] = pit->second;
                    prof->portrait_by_host_cat[hcat] = &prof->portrait_storage[hcat];
                    continue;
                }
            }
            if (prof->portrait_unmapped_policy == UnmappedCategoryPolicy::FallbackDefault) {
                prof->portrait_by_host_cat[hcat] = prof->default_portrait;
            }
        }
        prof->has_portraits = true;

        prof->rank_prefix = in.rank_prefix;
        for (uint32_t idx = 0; idx < SourceNationAssetProfile::kMaxRankIndices; ++idx) {
            if ((in.rank_mask & (1u << idx)) == 0) continue;
            char buf[128] = {};
            const int n = std::snprintf(buf, sizeof(buf), "%s rank %02u",
                                        prof->rank_prefix.c_str(), static_cast<unsigned>(idx));
            if (n <= 0 || static_cast<size_t>(n) >= sizeof(buf)) {
                return fail("Rank resource key formatting overflow");
            }
            prof->rank_storage[idx].assign(buf, static_cast<size_t>(n));
            prof->rank_key_by_index[idx] = &prof->rank_storage[idx];
        }
        for (const auto& ov : in.rank_overrides) {
            prof->rank_storage[ov.first] = ov.second;
            prof->rank_key_by_index[ov.first] = &prof->rank_storage[ov.first];
        }
        prof->has_rank = true;

        prof->branch_unmapped_policy = UnmappedCategoryPolicy::OmitDraw;
        std::unordered_map<uint32_t, std::string> branch_by_source;
        for (const auto& entry : in.branch_entries) branch_by_source.emplace(entry.first, entry.second);
        for (uint32_t hcat = 0; hcat < SourceNationAssetProfile::kMaxHostCategories; ++hcat) {
            const auto hit = host_to_source.find(hcat);
            if (hit != host_to_source.end()) {
                const auto bit = branch_by_source.find(hit->second);
                if (bit != branch_by_source.end()) {
                    prof->branch_storage[hcat] = bit->second;
                    prof->branch_by_host_cat[hcat] = &prof->branch_storage[hcat];
                }
            }
        }
        prof->has_branch = true;

        prof->soldier_name_language = in.name_lang;
        if (!ResolveHostLanguageSlot(host_base, prof->soldier_name_language, prof->name_lang_slot) ||
            prof->name_lang_slot < 1 || prof->name_lang_slot > 16) {
            return fail("Invalid soldier_name.host_language '" + prof->soldier_name_language +
                        "' for nation " + std::to_string(nation) +
                        " against live host 0x00B8C6BC (1..16)");
        }
        prof->has_soldier_name = true;
        prof->voice_language = in.voice_lang;
        if (!ResolveHostLanguageSlot(host_base, prof->voice_language, prof->voice_base_slot) ||
            prof->voice_base_slot < 1 || prof->voice_base_slot > 16) {
            return fail("Invalid voice.host_language '" + prof->voice_language +
                        "' for nation " + std::to_string(nation) +
                        " against live host 0x00B8C6BC (1..16)");
        }
        prof->has_voice = true;

        prof->skin_prefix_str = in.skin_prefix;
        prof->skin_prefix = &prof->skin_prefix_str;
        const uint32_t skin_kind = in.skin_policy & 0xFFu;
        const uint32_t skin_slot = (in.skin_policy >> 8) & 0xFFu;
        if (skin_kind == 0) {
            prof->skin_tag_policy = SkinTagPolicy::ForceNeutralSlot0;
            prof->skin_tag_slot = 0;
        } else if (skin_kind == 1) {
            prof->skin_tag_policy = SkinTagPolicy::NativePassthrough;
            prof->skin_tag_slot = 0;
        } else {
            prof->skin_tag_policy = SkinTagPolicy::ForceExplicitSlot;
            prof->skin_tag_slot = skin_slot;
        }
        prof->has_soldier_skin = true;
        local_profiles.push_back(std::unique_ptr<const SourceNationAssetProfile>(prof.release()));
    }

    std::lock_guard<std::mutex> lock(m_mutex);
    if (m_staged_scopes.count(scope_key) != 0 || m_committed_scopes.count(scope_key) != 0) {
        return fail("Duplicate source_asset_profiles for (" + pack_scope + ", " + norm_title + ")");
    }
    m_staged_scopes.insert(scope_key);
    for (auto& up : local_profiles) {
        m_staged_profiles.push_back(StagedEntry{std::move(up)});
    }
    AIO_LOG_INFO("[SourceAssetRegistry] Staged %zu decoded nation profile(s) (scope=%s, title=%s)",
                 nation_order.size(), pack_scope.c_str(), norm_title.c_str());
    return true;
}

void SourceAssetRegistry::DiscardStaged() {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_staged_profiles.clear();
    m_staged_scopes.clear();
}

bool SourceAssetRegistry::CommitStaged(const std::unordered_set<std::string>& loaded_pack_ids,
                                       std::string* out_error) {
    auto fail = [&](const std::string& msg) -> bool {
        if (out_error) *out_error = msg;
        AIO_LOG_ERROR("[SourceAssetRegistry] %s", msg.c_str());
        return false;
    };

    std::lock_guard<std::mutex> lock(m_mutex);
    // Validate cross-pack shared_pack providers before allocating any committed ID.
    for (const auto& entry : m_staged_profiles) {
        const SourceNationAssetProfile& p = *entry.profile;
        const DomainProviderSpec* specs[6] = {
            &p.portraits_provider, &p.rank_provider, &p.branch_provider,
            &p.soldier_name_provider, &p.voice_provider, &p.soldier_skin_provider
        };
        for (const DomainProviderSpec* spec : specs) {
            if (spec->kind == DomainProviderKind::SharedPack &&
                loaded_pack_ids.count(spec->provider_pack_id) == 0) {
                return fail("shared_pack provider_pack_id '" + spec->provider_pack_id +
                            "' is not loaded (nation=" + std::to_string(p.source_nation) + ")");
            }
        }
        const ProfileLookupKey key{p.pack_scope, p.source_title, p.source_nation};
        if (m_id_by_scope_nation.count(key) != 0) {
            return fail("Duplicate committed (pack_scope, source_title, source_nation) tuple: (" +
                        p.pack_scope + ", " + p.source_title + ", " +
                        std::to_string(p.source_nation) + ")");
        }
    }

    for (auto& entry : m_staged_profiles) {
        // Safe to assign the final monotonic ID once before moving immutable pointer.
        auto* mutable_prof = const_cast<SourceNationAssetProfile*>(entry.profile.get());
        const uint32_t new_id = m_id_base + static_cast<uint32_t>(m_profiles.size());
        mutable_prof->asset_profile_id = new_id;
        const ProfileLookupKey key{mutable_prof->pack_scope, mutable_prof->source_title,
                                   mutable_prof->source_nation};
        m_id_by_scope_nation[key] = new_id;
        m_committed_scopes.insert(ScopeTitleKey{mutable_prof->pack_scope, mutable_prof->source_title});
        m_profiles.push_back(std::move(entry.profile));
    }
    m_staged_profiles.clear();
    m_staged_scopes.clear();
    AIO_LOG_INFO("[SourceAssetRegistry] Committed %zu immutable nation profile(s) (id_base=%u)",
                 m_profiles.size(), m_id_base);
    return true;
}

void SourceAssetRegistry::Clear() {
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!m_profiles.empty()) {
        m_id_base += static_cast<uint32_t>(m_profiles.size());
    }
    m_staged_profiles.clear();
    m_staged_scopes.clear();
    m_profiles.clear();
    m_id_by_scope_nation.clear();
    m_committed_scopes.clear();
    m_logged_fault_keys.clear();
    m_voice_slot0_verified_silent.store(false, std::memory_order_release);
    m_missing_config_faults.store(0, std::memory_order_relaxed);
}

const SourceNationAssetProfile* SourceAssetRegistry::GetProfileById(uint32_t asset_profile_id) const {
    if (asset_profile_id == 0) return nullptr;
    std::lock_guard<std::mutex> lock(m_mutex);
    if (asset_profile_id < m_id_base) return nullptr;
    const size_t idx = static_cast<size_t>(asset_profile_id - m_id_base);
    if (idx >= m_profiles.size()) return nullptr;
    return m_profiles[idx].get();
}

uint32_t SourceAssetRegistry::ResolveProfileId(const std::string& pack_scope,
                                               const std::string& source_title,
                                               uint32_t source_nation) const {
    const std::string norm_title = NormalizeTitleAscii(source_title);
    if (pack_scope.empty() || norm_title.empty()) return 0;
    std::lock_guard<std::mutex> lock(m_mutex);
    const auto it = m_id_by_scope_nation.find(ProfileLookupKey{pack_scope, norm_title, source_nation});
    return it == m_id_by_scope_nation.end() ? 0u : it->second;
}

bool SourceAssetRegistry::HasProfilesForPackScope(const std::string& pack_scope) const {
    if (pack_scope.empty()) return false;
    std::lock_guard<std::mutex> lock(m_mutex);
    for (const auto& k : m_committed_scopes) {
        if (k.pack_scope == pack_scope) return true;
    }
    for (const auto& k : m_staged_scopes) {
        if (k.pack_scope == pack_scope) return true;
    }
    return false;
}

size_t SourceAssetRegistry::GetProfileCount() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_profiles.size();
}

size_t SourceAssetRegistry::GetStagedPackCount() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_staged_scopes.size();
}

void SourceAssetRegistry::RecordMissingConfigFault(const char* domain,
                                                   const std::string& detail_key,
                                                   const std::string& message) {
    m_missing_config_faults.fetch_add(1u, std::memory_order_relaxed);
    std::string key = domain ? std::string(domain) : std::string("unknown");
    key.push_back('|');
    key.append(detail_key);
    bool should_log = false;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        should_log = m_logged_fault_keys.insert(key).second;
    }
    if (should_log) {
        AIO_LOG_ERROR("[Step4][MissingConfig][%s] %s", domain ? domain : "unknown", message.c_str());
    }
}

void SourceAssetRegistry::ResetStep4MissingConfigFaultCount() {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_missing_config_faults.store(0, std::memory_order_relaxed);
    m_logged_fault_keys.clear();
}

} // namespace aio
