#pragma once
// Compact little-endian runtime table file. section_id is aio::TableId.
// No second registry, no union row, no pointer, no STL image.
// The identity trailer is loader-local and is not part of Plan byte_size.

#ifndef AIO_BINARY_PACK_H
#define AIO_BINARY_PACK_H

#include "canonical_tables.h"

#include <cstdint>
#include <string>
#include <vector>

namespace aio {
namespace binary_pack {

constexpr uint32_t kFormatMajor = 1;
constexpr uint32_t kFormatMinor = 0;
constexpr uint32_t kHeaderBytes = 64;
constexpr uint32_t kDirectoryBytes = 40;
constexpr uint32_t kHostAbiX86 = 1;
constexpr uint32_t kHostProfileCmsf2V213 = 0x02130001;
constexpr uint32_t kEndianMarker = 0x01020304;
constexpr uint32_t kFlagIdentityTrailer = 1u;
constexpr uint32_t kReadChunk = 64u * 1024u;
constexpr uint32_t kIdentityBytes = 16;
constexpr char kMagic[8] = {'A', 'I', 'O', 'R', 'T', 'B', 'L', '\x01'};

// Agreed strides for TableIds whose TableSpec stride is 0.
constexpr uint32_t kPurchaseStride = 80;
constexpr uint32_t kPurchaseCategoryStride = 48;
constexpr uint32_t kResourceRefStride = 64;
constexpr uint32_t kWeatherStride = 8;
constexpr uint32_t kWave1Stride = 96;
constexpr uint32_t kSourceAssetStride = 64;

// kResourceRef kinds. Not table ids.
constexpr uint32_t kRefFixup = 1;
constexpr uint32_t kRefFormationMeta = 20;
constexpr uint32_t kRefSubUnit = 21;
constexpr uint32_t kRefSlotWeapon = 22;
constexpr uint32_t kRefRarity = 23;
constexpr uint32_t kRefVehicleMeta = 30;
constexpr uint32_t kRefPoolMeta = 31;
constexpr uint32_t kRefRowMeta = 32;
constexpr uint32_t kRefAlias = 33;
constexpr uint32_t kRefNameAlias = 34;
constexpr uint32_t kRefSmallarmAlias = 35;
constexpr uint32_t kRefAmmoAlias = 36;
constexpr uint32_t kRefConditional = 37;
constexpr uint32_t kRefStationBinding = 38;
constexpr uint32_t kRefStationSite = 39;
constexpr uint32_t kRefMortarAmmo = 40;
constexpr uint32_t kRefGrenadeClass = 41;
constexpr uint32_t kRefGrenadeNative = 42;
constexpr uint32_t kRefClass5Sound = 43;
constexpr uint32_t kRefClass5Binding = 44;
constexpr uint32_t kRefAirWeapon = 45;
constexpr uint32_t kRefNation = 46;
constexpr uint32_t kRefMembership = 47;
constexpr uint32_t kRefFortification = 48;
constexpr uint32_t kRefCapability = 49;
constexpr uint32_t kRefEquipment = 50;
constexpr uint32_t kRefPoolCandidate = 51;

// kWeatherClimate records: 0..3 are the four masks, 4+ are years (i32).
// kWave1Terrain records: kind in the first u32.
constexpr uint32_t kWave1Ground = 1;
constexpr uint32_t kWave1Flavor = 2;
constexpr uint32_t kWave1Doodad = 3;

// kSourceAssetProfile records. StageDecoded receives these bytes, stride 64.
constexpr uint32_t kAssetProfile = 1;
constexpr uint32_t kAssetProvider = 2;
constexpr uint32_t kAssetStringSlot = 3;
constexpr uint32_t kAssetCategory = 4;
constexpr uint32_t kAssetSkinPrefix = 5;

#pragma pack(push, 1)
struct DirectoryEntry {
    uint32_t section_id = 0;
    uint32_t layout_version = 0;
    uint64_t offset = 0;
    uint64_t byte_size = 0;
    uint32_t count = 0;
    uint32_t stride = 0;
    uint32_t flags = 0;
    uint32_t required = 0;
};
static_assert(sizeof(DirectoryEntry) == 40, "directory entry must be 40 bytes");

struct IdentityDisk {
    uint32_t source_key = 0;
    uint32_t persistent_token = 0;
    uint32_t source_index = 0;
    uint32_t aux = 0;
};
static_assert(sizeof(IdentityDisk) == 16, "identity trailer record must be 16 bytes");

// owner_table/owner_index name the row. Strings live in kStringPool.
struct ResourceRefDisk {
    uint32_t kind = 0;
    uint32_t owner_table = 0;
    uint32_t owner_index = 0;
    uint32_t field_offset = 0;
    uint32_t width = 0;
    uint32_t flags = 0;
    uint32_t target_table = 0;
    uint32_t target_source_key = 0;
    int32_t addend = 0;
    uint32_t aux0 = 0;
    uint32_t aux1 = 0;
    uint32_t aux2 = 0;
    uint32_t string_offset = 0;
    uint32_t string_length = 0;
    uint32_t reserved0 = 0;
    uint32_t reserved1 = 0;
};
static_assert(sizeof(ResourceRefDisk) == 64, "resource ref must be 64 bytes");

struct PurchaseDisk {
    uint32_t source_unit_id = 0;
    uint32_t source_token = 0;
    uint32_t source_side = 0;
    uint32_t source_category_row = 0;
    uint32_t host_category_row = 0;
    uint32_t aio_category_id = 0;
    uint32_t flags = 0;
    uint32_t availability_index = 0;
    uint32_t availability_count = 0;
    uint32_t entry_id_off = 0;
    uint32_t entry_id_len = 0;
    uint32_t category_name_off = 0;
    uint32_t category_name_len = 0;
    uint32_t host_kind_off = 0;
    uint32_t host_kind_len = 0;
    uint32_t reserved0 = 0;
    uint32_t reserved1 = 0;
    uint32_t reserved2 = 0;
    uint32_t reserved3 = 0;
    uint32_t reserved4 = 0;
};
static_assert(sizeof(PurchaseDisk) == 80, "purchase record must be 80 bytes");

struct PurchaseCategoryDisk {
    uint32_t source_side = 0;
    uint32_t source_category_row = 0;
    uint32_t host_name_index = 0;
    uint32_t aio_category_id = 0;
    uint32_t title_off = 0;
    uint32_t title_len = 0;
    uint32_t reserved[6] = {};
};
static_assert(sizeof(PurchaseCategoryDisk) == 48, "purchase category must be 48 bytes");

struct Wave1Disk {
    uint32_t kind = 0;
    uint32_t key_or_id = 0;
    uint32_t row_index = 0;
    uint32_t flags = 0;
    uint8_t payload[0x44] = {};
    uint8_t pad[12] = {};
};
static_assert(sizeof(Wave1Disk) == 96, "wave1 record must be 96 bytes");

struct AssetDisk {
    uint32_t kind = 0;
    uint32_t source_nation = 0;
    uint32_t a = 0;
    uint32_t b = 0;
    uint32_t c = 0;
    uint32_t d = 0;
    uint32_t e = 0;
    uint32_t f = 0;
    uint32_t g = 0;
    uint32_t h = 0;
    uint32_t i = 0;
    uint32_t j = 0;
    uint32_t k = 0;
    uint32_t l = 0;
    uint32_t m = 0;
    uint32_t n = 0;
};
static_assert(sizeof(AssetDisk) == 64, "asset record must be 64 bytes");
#pragma pack(pop)

// PurchaseDisk.flags
constexpr uint32_t kPurchaseHasToken = 1u;
constexpr uint32_t kPurchaseInherited = 2u;
constexpr uint32_t kPurchaseHasRarity = 4u;
constexpr uint32_t kPurchasePrimary = 8u;
constexpr uint32_t kPurchaseConsumable = 16u;
constexpr uint32_t kPurchaseAvailabilityShift = 8u;

class BinaryPack {
public:
    BinaryPack() = default;
    BinaryPack(const BinaryPack&) = delete;
    BinaryPack& operator=(const BinaryPack&) = delete;
    BinaryPack(BinaryPack&& other) noexcept;
    BinaryPack& operator=(BinaryPack&& other) noexcept;
    ~BinaryPack();

    bool Open(const std::string& path, std::string* error);
    void Close();
    bool is_open() const { return handle_ != nullptr; }

    const std::string& path() const { return path_; }
    uint32_t host_abi() const { return host_abi_; }
    uint32_t host_profile() const { return host_profile_; }
    // Space- or NUL-padded 8-byte header field. Not a C string in the file.
    const char* source_title() const { return source_title_; }
    uint32_t source_title_length() const { return source_title_len_; }
    uint32_t section_count() const { return static_cast<uint32_t>(directory_.size()); }

    bool Find(TableId id, DirectoryEntry* out) const;
    bool Read(uint64_t offset, void* dest, uint32_t size, std::string* error) const;
    bool ReadRecord(const DirectoryEntry& entry, uint32_t index, void* dest,
                    uint32_t dest_size, std::string* error) const;
    bool ReadIdentity(const DirectoryEntry& entry, uint32_t index,
                      IdentityDisk* out, std::string* error) const;
    bool ReadString(uint32_t offset, uint32_t length, std::string* out,
                    std::string* error) const;

    // byte_size on each TableLoadInput is count * stride, not the trailer.
    bool FillPlanInputs(uint32_t pack_ordinal,
                        std::vector<TableLoadInput>* tables,
                        std::vector<RowIdentityInput>* identities,
                        std::string* error) const;

private:
    void* handle_ = nullptr;
    std::string path_;
    uint64_t file_size_ = 0;
    uint32_t host_abi_ = 0;
    uint32_t host_profile_ = 0;
    char source_title_[9] = {};
    uint8_t source_title_len_ = 0;
    std::vector<DirectoryEntry> directory_;
};

const char* RuntimeTablesRelativePath();

}  // namespace binary_pack
}  // namespace aio

#endif
