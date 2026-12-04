#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include "binary_pack.h"

#include <algorithm>
#include <cstring>
#include <limits>

namespace aio {
namespace binary_pack {
namespace {

bool Fail(std::string* error, const std::string& message) {
    if (error) *error = message;
    return false;
}

uint32_t ReadU32(const uint8_t* p) {
    uint32_t value = 0;
    std::memcpy(&value, p, sizeof(value));
    return value;
}

uint64_t ReadU64(const uint8_t* p) {
    uint64_t value = 0;
    std::memcpy(&value, p, sizeof(value));
    return value;
}

bool MulFits(uint32_t count, uint32_t stride, uint64_t* out) {
    if (stride != 0 && count > std::numeric_limits<uint64_t>::max() / stride) return false;
    *out = static_cast<uint64_t>(count) * stride;
    return true;
}
bool DecodeSourceTitle(const uint8_t* raw, const std::string& path,
                       char* out, uint8_t* out_len, std::string* error) {
    uint32_t end = 8;
    while (end > 0 && (raw[end - 1] == static_cast<uint8_t>(' ') || raw[end - 1] == 0)) {
        --end;
    }
    if (end == 0) {
        return Fail(error, "runtime table file has an empty source title: " + path);
    }
    for (uint32_t i = 0; i < end; ++i) {
        const unsigned char c = raw[i];
        if (c < 0x21 || c > 0x7E) {
            return Fail(error, "runtime table source title has no explicit length or terminator: " + path);
        }
    }
    std::memcpy(out, raw, end);
    out[end] = '\0';
    *out_len = static_cast<uint8_t>(end);
    return true;
}

bool IgnorableUnknown(const DirectoryEntry& entry) {
    const bool unknown_section = TableSpecById(entry.section_id) == nullptr;
    const bool unknown_layout = entry.layout_version != kCanonicalLayoutVersion;
    return entry.required == 0 && (unknown_section || unknown_layout);
}

bool HostAbiTable(uint32_t section_id) {
    const TableSpecInfo* spec = TableSpecById(section_id);
    if (spec == nullptr) return section_id >= 16;
    if ((spec->flags & kTableFlagFixedHostIds) != 0) return false;
    if ((spec->flags & kTableFlagNativeInstall) != 0) {
        return spec->native_rows != 0 || spec->prefix_rows != 0;
    }
    return spec->id == TableId::kFormation || spec->id == TableId::kWeapon;
}

}  // namespace


const char* RuntimeTablesRelativePath() {
    return "data/runtime_tables.aio.bin";
}

BinaryPack::BinaryPack(BinaryPack&& other) noexcept
    : handle_(other.handle_),
      path_(std::move(other.path_)),
      file_size_(other.file_size_),
      host_abi_(other.host_abi_),
      host_profile_(other.host_profile_),
      directory_(std::move(other.directory_)) {
    std::memcpy(source_title_, other.source_title_, sizeof(source_title_));
    source_title_len_ = other.source_title_len_;
    other.handle_ = nullptr;
    other.file_size_ = 0;
    other.host_abi_ = 0;
    other.host_profile_ = 0;
    std::memset(other.source_title_, 0, sizeof(other.source_title_));
    other.source_title_len_ = 0;
}

BinaryPack& BinaryPack::operator=(BinaryPack&& other) noexcept {
    if (this != &other) {
        Close();
        handle_ = other.handle_;
        path_ = std::move(other.path_);
        file_size_ = other.file_size_;
        host_abi_ = other.host_abi_;
        host_profile_ = other.host_profile_;
        std::memcpy(source_title_, other.source_title_, sizeof(source_title_));
        source_title_len_ = other.source_title_len_;
        directory_ = std::move(other.directory_);
        other.handle_ = nullptr;
        other.file_size_ = 0;
        other.host_abi_ = 0;
        other.host_profile_ = 0;
        std::memset(other.source_title_, 0, sizeof(other.source_title_));
        other.source_title_len_ = 0;
    }
    return *this;
}

BinaryPack::~BinaryPack() { Close(); }

void BinaryPack::Close() {
    if (handle_ != nullptr) {
        CloseHandle(static_cast<HANDLE>(handle_));
        handle_ = nullptr;
    }
    path_.clear();
    file_size_ = 0;
    host_abi_ = 0;
    host_profile_ = 0;
    std::memset(source_title_, 0, sizeof(source_title_));
    source_title_len_ = 0;
    directory_.clear();
}

bool BinaryPack::Open(const std::string& path, std::string* error) {
    Close();
    HANDLE handle = CreateFileA(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
                                nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        return Fail(error, "runtime table file cannot be opened: " + path);
    }
    handle_ = handle;
    path_ = path;

    LARGE_INTEGER size{};
    if (!GetFileSizeEx(handle, &size) || size.QuadPart < static_cast<LONGLONG>(kHeaderBytes)) {
        Close();
        return Fail(error, "runtime table file is shorter than its header: " + path);
    }
    file_size_ = static_cast<uint64_t>(size.QuadPart);

    uint8_t header[kHeaderBytes] = {};
    if (!Read(0, header, kHeaderBytes, error)) {
        Close();
        return false;
    }
    if (std::memcmp(header, kMagic, 8) != 0) {
        Close();
        return Fail(error, "runtime table file magic is not AIORTBL: " + path);
    }
    const uint32_t major = ReadU32(header + 8);
    const uint32_t minor = ReadU32(header + 12);
    const uint32_t header_bytes = ReadU32(header + 16);
    const uint32_t endian = ReadU32(header + 20);
    const uint64_t declared_size = ReadU64(header + 24);
    const uint32_t directory_count = ReadU32(header + 32);
    if (major != kFormatMajor || minor != kFormatMinor) {
        Close();
        return Fail(error, "runtime table format version " + std::to_string(major) + "." +
                    std::to_string(minor) + " is unsupported: " + path);
    }
    if (header_bytes != kHeaderBytes) {
        Close();
        return Fail(error, "runtime table header length " + std::to_string(header_bytes) +
                    " is incompatible: " + path);
    }
    if (endian != kEndianMarker) {
        Close();
        return Fail(error, "runtime table endian marker is not little-endian: " + path);
    }
    if (declared_size != file_size_) {
        Close();
        return Fail(error, "runtime table declared size does not match the file handle: " + path);
    }
    host_abi_ = ReadU32(header + 36);
    host_profile_ = ReadU32(header + 40);
    if (!DecodeSourceTitle(header + 44, path, source_title_, &source_title_len_, error)) {
        Close();
        return false;
    }
    if (directory_count > 256 ||
        kHeaderBytes + static_cast<uint64_t>(directory_count) * kDirectoryBytes > file_size_) {
        Close();
        return Fail(error, "runtime table directory does not fit the file: " + path);
    }
    const uint64_t directory_end =
        kHeaderBytes + static_cast<uint64_t>(directory_count) * kDirectoryBytes;

    std::vector<uint8_t> raw(static_cast<size_t>(directory_count) * kDirectoryBytes);
    if (directory_count != 0 &&
        !Read(kHeaderBytes, raw.data(), static_cast<uint32_t>(raw.size()), error)) {
        Close();
        return false;
    }
    std::vector<DirectoryEntry> parsed(directory_count);
    directory_.clear();
    for (uint32_t i = 0; i < directory_count; ++i) {
        const uint8_t* p = raw.data() + static_cast<size_t>(i) * kDirectoryBytes;
        DirectoryEntry& entry = parsed[i];
        entry.section_id = ReadU32(p);
        entry.layout_version = ReadU32(p + 4);
        entry.offset = ReadU64(p + 8);
        entry.byte_size = ReadU64(p + 16);
        entry.count = ReadU32(p + 24);
        entry.stride = ReadU32(p + 28);
        entry.flags = ReadU32(p + 32);
        entry.required = ReadU32(p + 36);
        if ((entry.offset % 8) != 0 || entry.offset < directory_end ||
            entry.byte_size > file_size_ || entry.offset > file_size_ - entry.byte_size) {
            Close();
            return Fail(error, "runtime table section overlaps the header or is outside the file: " + path);
        }
        uint64_t body = 0;
        if (!MulFits(entry.count, entry.stride, &body) || body > entry.byte_size) {
            Close();
            return Fail(error, "runtime table section count*stride overflows: " + path);
        }
        if ((entry.flags & kFlagIdentityTrailer) != 0) {
            uint64_t trailer = 0;
            if (!MulFits(entry.count, kIdentityBytes, &trailer) || trailer > entry.byte_size ||
                body > entry.byte_size - trailer) {
                Close();
                return Fail(error, "runtime table identity trailer does not fit: " + path);
            }
        }
        // required == 0 and an unknown id or layout is a bounded skip. A required
        // unknown section or layout is refused. Known layouts still match TableSpec.
        if (IgnorableUnknown(entry)) continue;
        if (entry.layout_version != kCanonicalLayoutVersion) {
            Close();
            return Fail(error, "runtime table section layout_version is incompatible: " + path);
        }
        const TableSpecInfo* spec = TableSpecById(entry.section_id);
        if (spec == nullptr) {
            Close();
            return Fail(error, "runtime table section id is required but unknown: " + path);
        }
        if (spec->stride != 0 && entry.stride != spec->stride) {
            Close();
            return Fail(error, "runtime table stride does not match TableSpec: " + path);
        }
        if (entry.section_id == static_cast<uint32_t>(TableId::kStringPool) && entry.stride != 1) {
            Close();
            return Fail(error, "string pool stride must be 1: " + path);
        }
        directory_.push_back(entry);
    }

    std::vector<DirectoryEntry> ordered = parsed;
    std::sort(ordered.begin(), ordered.end(),
              [](const DirectoryEntry& a, const DirectoryEntry& b) { return a.offset < b.offset; });
    for (size_t i = 1; i < ordered.size(); ++i) {
        const DirectoryEntry& prev = ordered[i - 1];
        if (ordered[i].offset < prev.offset + prev.byte_size) {
            Close();
            return Fail(error, "runtime table sections overlap: " + path);
        }
    }
    for (size_t i = 0; i < parsed.size(); ++i) {
        for (size_t j = i + 1; j < parsed.size(); ++j) {
            if (parsed[i].section_id == parsed[j].section_id) {
                Close();
                return Fail(error, "runtime table section id is duplicated: " + path);
            }
        }
    }
    return true;
}

bool BinaryPack::Find(TableId id, DirectoryEntry* out) const {
    const uint32_t section = static_cast<uint32_t>(id);
    for (const DirectoryEntry& entry : directory_) {
        if (entry.section_id == section) {
            if (out) *out = entry;
            return true;
        }
    }
    return false;
}

bool BinaryPack::Read(uint64_t offset, void* dest, uint32_t size, std::string* error) const {
    if (handle_ == nullptr) return Fail(error, "runtime table file is not open");
    if (size == 0) return true;
    if (dest == nullptr || offset > file_size_ || size > file_size_ - offset) {
        return Fail(error, "runtime table read is outside the file: " + path_);
    }
    uint8_t* out = static_cast<uint8_t*>(dest);
    uint32_t done = 0;
    while (done < size) {
        const uint32_t chunk = std::min(kReadChunk, size - done);
        LARGE_INTEGER pos{};
        pos.QuadPart = static_cast<LONGLONG>(offset + done);
        if (!SetFilePointerEx(static_cast<HANDLE>(handle_), pos, nullptr, FILE_BEGIN)) {
            return Fail(error, "runtime table seek failed: " + path_);
        }
        DWORD got = 0;
        if (!ReadFile(static_cast<HANDLE>(handle_), out + done, chunk, &got, nullptr) ||
            got != chunk) {
            return Fail(error, "runtime table read failed: " + path_);
        }
        done += chunk;
    }
    return true;
}

bool BinaryPack::ReadRecord(const DirectoryEntry& entry, uint32_t index, void* dest,
                            uint32_t dest_size, std::string* error) const {
    if (index >= entry.count || entry.stride == 0 || dest_size < entry.stride) {
        return Fail(error, "runtime table record index or stride is invalid: " + path_);
    }
    const uint64_t at = entry.offset + static_cast<uint64_t>(index) * entry.stride;
    return Read(at, dest, entry.stride, error);
}

bool BinaryPack::ReadIdentity(const DirectoryEntry& entry, uint32_t index, IdentityDisk* out,
                              std::string* error) const {
    if ((entry.flags & kFlagIdentityTrailer) == 0 || index >= entry.count || out == nullptr) {
        return Fail(error, "runtime table identity trailer is missing: " + path_);
    }
    uint64_t body = 0;
    if (!MulFits(entry.count, entry.stride, &body)) {
        return Fail(error, "runtime table identity offset overflows: " + path_);
    }
    const uint64_t at = entry.offset + body + static_cast<uint64_t>(index) * kIdentityBytes;
    return Read(at, out, kIdentityBytes, error);
}

bool BinaryPack::ReadString(uint32_t offset, uint32_t length, std::string* out,
                            std::string* error) const {
    if (out == nullptr) return Fail(error, "runtime table string destination is null");
    DirectoryEntry pool{};
    if (!Find(TableId::kStringPool, &pool)) {
        return Fail(error, "runtime table string pool is missing: " + path_);
    }
    if (length > pool.byte_size || offset > pool.byte_size - length) {
        return Fail(error, "runtime table string is outside the pool: " + path_);
    }
    out->assign(length, '\0');
    if (length == 0) return true;
    return Read(pool.offset + offset, out->data(), length, error);
}

bool BinaryPack::FillPlanInputs(uint32_t pack_ordinal, std::vector<TableLoadInput>* tables,
                                std::vector<RowIdentityInput>* identities,
                                std::string* error) const {
    if (tables == nullptr || identities == nullptr) {
        return Fail(error, "runtime table plan destination is null");
    }
    for (const DirectoryEntry& entry : directory_) {
        if (entry.count == 0 && entry.required == 0) continue;
        uint64_t body = 0;
        if (!MulFits(entry.count, entry.stride, &body)) {
            return Fail(error, "runtime table plan size overflows: " + path_);
        }
        TableLoadInput input{};
        input.table_id = entry.section_id;
        input.pack_ordinal = pack_ordinal;
        input.layout_version = entry.layout_version;
        input.record_count = entry.count;
        input.record_stride = entry.stride;
        input.flags = 0;
        input.required = entry.required;
        input.byte_size = body;
        tables->push_back(input);

        if (entry.count == 0) continue;
        const bool needs_identity = HostAbiTable(entry.section_id);
        if (!needs_identity && (entry.flags & kFlagIdentityTrailer) == 0) continue;
        if ((entry.flags & kFlagIdentityTrailer) == 0) {
            return Fail(error, "host-ABI section has no identity trailer: " + path_);
        }
        for (uint32_t i = 0; i < entry.count; ++i) {
            IdentityDisk disk{};
            if (!ReadIdentity(entry, i, &disk, error)) return false;
            RowIdentityInput identity{};
            identity.table_id = entry.section_id;
            identity.pack_ordinal = pack_ordinal;
            identity.source_key = disk.source_key;
            identity.persistent_token = disk.persistent_token;
            identity.source_index = disk.source_index;
            identity.aux = disk.aux;
            identities->push_back(identity);
        }
    }
    return true;
}

}  // namespace binary_pack
}  // namespace aio
