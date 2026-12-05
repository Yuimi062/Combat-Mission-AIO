#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <string.h>
#include <algorithm>
#include <cstring>
#include <string>
#include <unordered_map>
#include "editor_selector.h"
#include "log.h"
#include "hooks.h"
#include "shadow_table.h"
#include "db_private_pool.h"
#include "pak_loader.h"
#include "qb_adapter.h"

namespace aio {

// Declare the host allocator (kept consistent with hooks.cpp)
extern void* (*g_fn_00951fb4)(size_t size);

// ============================================================================
// Static data initialization
// ============================================================================
SelectorActionEntry EditorSelector::s_action_storage[18] = {
    { 2, 2, 2 }, // index -1: guard slot, must match the native { 2, 2, 2 } at 0x00A86684!
    { 0, 0, 0 }, // 0: Purchase (Blue)
    { 1, 0, 2 }, // 1: Reinforcements (Blue) [native sub_mode is 2]
    { 2, 0, 3 }, // 2: Deploy (Blue)         [native sub_mode is 3]
    { 3, 1, 0 }, // 3: Purchase (Red)
    { 4, 1, 2 }, // 4: Reinforcements (Red)  [native sub_mode is 2]
    { 5, 1, 3 }, // 5: Deploy (Red)          [native sub_mode is 3]
    { 6, 1, 0 }, // 6: Import Campaign Units [native sub_mode is 0]
    { 7, 0, 0 }, // 7: Purchase (Blue BlackSea) - added
    { 8, 1, 0 }, // 8: Purchase (Red BlackSea)  - added
    { 9, 2, 2 },
    { 10, 2, 2 },
    { 11, 2, 2 },
    { 12, 2, 2 },
    { 13, 2, 2 },
    { 14, 2, 2 },
    { 15, 2, 2 },
    { 16, 2, 2 }
};
SelectorActionEntry* EditorSelector::s_action_table = &EditorSelector::s_action_storage[1];

StdVectorTOE EditorSelector::s_cmbs_purchase_tree[8][16];
StdVectorTOE EditorSelector::s_cmbs_team_tree[8][16];
StdVectorTOE EditorSelector::s_cmbs_vehicle_tree[8][16];

// The Single Vehicles static table's own wildcard discriminator. It is the
// FIRST field of a record and it suppresses BOTH the side and the category
// comparison -- it is not a per-field wildcard. The source table uses 3; the
// host's own table at 0x00ADFF10 uses 8 for the same role, so the value is a
// per-table constant and is never translated into a nation or a category.
constexpr uint32_t kSingleVehicleWildcardSide = 3u;

static_assert(sizeof(SelectorActionEntry) == 12, "ABI mismatch: SelectorActionEntry must be 12 bytes");
static_assert(sizeof(StdVectorTOE) == 12, "ABI mismatch: StdVectorTOE must be 12 bytes");

// Forward declarations: the single-cell vehicle grid and the purchase grid share
// these two native vector/node helpers defined later in this file
// (AppendToeRootVector writes the +0/+4/+8 slots and grows capacity;
// FreeTOENodeTree frees recursively).
static void FreeTOENodeTree(void* node);
static void AppendToeRootVector(uintptr_t host_base, StdVectorTOE& vec, void* node);
static void ReleaseHostImage(uintptr_t host_base, void* image);
// ============================================================================
// Construction and destruction
// ============================================================================
EditorSelector::EditorSelector()
    : m_host_base(0),
      m_active_pack(AIOPackContext::Native),
      m_rebase_installed(false),
      m_unit_editor(0),
      m_nation_button_text{} {
    memset(m_rebase_backups, 0, sizeof(m_rebase_backups));
    memset(s_cmbs_purchase_tree, 0, sizeof(s_cmbs_purchase_tree));
    memset(s_cmbs_team_tree, 0, sizeof(s_cmbs_team_tree));
    memset(s_cmbs_vehicle_tree, 0, sizeof(s_cmbs_vehicle_tree));
}

EditorSelector::~EditorSelector() {
    UninstallRebase();
}

void EditorSelector::Init(uintptr_t host_base) {
    m_host_base = host_base;
    m_active_pack = AIOPackContext::Native;
    ClearCMBSPurchaseTree();
    ClearCMBSTeamTree();
    ClearCMBSVehicleTree();
}

// ============================================================================
// Rebase operand-patch installation (replaces references to the native
// DAT_00a86694 / DAT_00a86698)
// ============================================================================
bool EditorSelector::InstallRebase() {
    if (m_rebase_installed) {
        return true;
    }
    if (m_host_base == 0) {
        AIO_LOG_ERROR("[EditorSelector] InstallRebase failed: host_base is 0");
        return false;
    }

    uint32_t base_ptr = reinterpret_cast<uint32_t>(&s_action_table[0].id);
    uint32_t side_ptr = reinterpret_cast<uint32_t>(&s_action_table[0].side);
    uint32_t sub_mode_ptr = reinterpret_cast<uint32_t>(&s_action_table[0].sub_mode);
    uint32_t orig_base = static_cast<uint32_t>(m_host_base + 0x00686690);
    uint32_t orig_side = static_cast<uint32_t>(m_host_base + 0x00686694);
    uint32_t orig_sub_mode = static_cast<uint32_t>(m_host_base + 0x00686698);

    // Ten authoritatively verified operand patch sites (each includes an original
    // operand check so the patch only lands on an instruction layout it was
    // verified against)
    struct PatchSite {
        uintptr_t rva;            // Relative virtual address
        size_t disp_offset;       // Operand byte offset
        uint32_t expected_orig;   // Expected original operand
        uint32_t new_val;         // New absolute address
    } sites[10] = {
        // 1. FUN_00585670 @ 0x005856EB: MOV EAX, [EAX + 0x00A86698] (sub_mode)
        { 0x001856EB, 2, orig_sub_mode, sub_mode_ptr },
        // 2. FUN_00585670 @ 0x0058578D: MOV EDI, [EDI + 0x00A86694] (side)
        { 0x0018578D, 2, orig_side, side_ptr },
        // 3. FUN_00585670 @ 0x005857F1: CMP EBP, [EDI + 0x00A86694] (side)
        { 0x001857F1, 2, orig_side, side_ptr },
        // 4. FUN_00585670 @ 0x005858A6: CMP dword ptr [EBP*4 + 0x00A86698], 3 (sub_mode)
        { 0x001858A6, 3, orig_sub_mode, sub_mode_ptr },
        // 5. FUN_00585670 @ 0x005858FE: MOV ESI, [EBP*4 + 0x00A86694] (side)
        { 0x001858FE, 3, orig_side, side_ptr },
        // 6. FUN_005869E0 @ 0x00586A12: MOV EAX, [EAX*4 + 0x00A86694] (side)
        { 0x00186A12, 3, orig_side, side_ptr },
        // 7. FUN_0057D650 @ 0x0057D682: MOV EAX, [EAX*4 + 0x00A86694] (side) [corrected RVA 0x0017D682]
        { 0x0017D682, 3, orig_side, side_ptr },
        // 8. FUN_00574780 @ 0x00574E63: MOV EAX, [EAX*4 + 0x00A86694] (side)
        { 0x00174E63, 3, orig_side, side_ptr },
        // 9. FUN_007238C0 @ 0x00723A1D: MOV EAX, [EAX*4 + 0x00A86694] (side)
        { 0x00323A1D, 3, orig_side, side_ptr },
        // 10. FUN_005869a0 @ 0x005869C9: LEA EAX, [EAX*4 + 0x00A86690] (base) [previously missed site, added]
        { 0x001869C9, 3, orig_base, base_ptr }
    };

    // Up-front signature and original-operand precheck: on any mismatch, no memory
    // is modified at all
    for (size_t i = 0; i < 10; ++i) {
        uint8_t* target = reinterpret_cast<uint8_t*>(m_host_base + sites[i].rva + sites[i].disp_offset);
        uint32_t cur = *reinterpret_cast<uint32_t*>(target);
        if (cur != sites[i].expected_orig && cur != sites[i].new_val) {
            AIO_LOG_ERROR("[EditorSelector] Site %zu operand mismatch at %p (got 0x%08X, expected 0x%08X)",
                          i, target, cur, sites[i].expected_orig);
            return false;
        }
    }
    for (size_t i = 0; i < 10; ++i) {
        uint8_t* target = reinterpret_cast<uint8_t*>(m_host_base + sites[i].rva + sites[i].disp_offset);
        m_rebase_backups[i].address = target;
        m_rebase_backups[i].original_operand = *reinterpret_cast<uint32_t*>(target);

        DWORD old_protect = 0;
        if (!VirtualProtect(target, 4, PAGE_EXECUTE_READWRITE, &old_protect)) {
            AIO_LOG_ERROR("[EditorSelector] VirtualProtect failed for patch site %zu at %p", i, target);
            // Roll back the sites already written when an error occurs
            for (size_t r = 0; r < i; ++r) {
                DWORD rollback_protect = 0;
                if (VirtualProtect(m_rebase_backups[r].address, 4, PAGE_EXECUTE_READWRITE, &rollback_protect)) {
                    *reinterpret_cast<uint32_t*>(m_rebase_backups[r].address) = m_rebase_backups[r].original_operand;
                    VirtualProtect(m_rebase_backups[r].address, 4, rollback_protect, &rollback_protect);
                    FlushInstructionCache(GetCurrentProcess(), m_rebase_backups[r].address, 4);
                }
            }
            return false;
        }

        *reinterpret_cast<uint32_t*>(target) = sites[i].new_val;
        VirtualProtect(target, 4, old_protect, &old_protect);
        FlushInstructionCache(GetCurrentProcess(), target, 4);
    }

    m_rebase_installed = true;
    AIO_LOG_INFO("[EditorSelector] Successfully patched 10 operand sites to s_action_table (base: 0x%08X, side: 0x%08X, sub_mode: 0x%08X)",
                 base_ptr, side_ptr, sub_mode_ptr);
    return true;
}
void EditorSelector::UninstallRebase() {
    if (!m_rebase_installed) return;


    bool all_ok = true;
    for (size_t i = 0; i < 10; ++i) {
        if (m_rebase_backups[i].address) {
            DWORD old_protect = 0;
            if (VirtualProtect(m_rebase_backups[i].address, 4, PAGE_EXECUTE_READWRITE, &old_protect)) {
                *reinterpret_cast<uint32_t*>(m_rebase_backups[i].address) = m_rebase_backups[i].original_operand;
                VirtualProtect(m_rebase_backups[i].address, 4, old_protect, &old_protect);
                FlushInstructionCache(GetCurrentProcess(), m_rebase_backups[i].address, 4);
            } else {
                all_ok = false;
                AIO_LOG_ERROR("[EditorSelector] VirtualProtect failed to restore backup site %zu at %p",
                              i, m_rebase_backups[i].address);
            }
        }
    }

    if (all_ok) {
        m_rebase_installed = false;
        AIO_LOG_INFO("[EditorSelector] Rebase operand patches reverted successfully.");
    } else {
        AIO_LOG_ERROR("[EditorSelector] Rebase operand patches reversion incomplete.");
    }
}

// ============================================================================
// MSVC 32-bit std::string assignment helper
// ============================================================================
static bool SetStdString(void* str_ptr, const char* text) {
    if (!str_ptr || !text) return false;
    uint8_t* s = reinterpret_cast<uint8_t*>(str_ptr);
    size_t len = strlen(text);

    if (len < 16) {
        // SSO mode: write into the inline buffer
        memcpy(s, text, len + 1);
        *reinterpret_cast<uint32_t*>(s + 0x10) = static_cast<uint32_t>(len);
        *reinterpret_cast<uint32_t*>(s + 0x14) = 0xF;
        return true;
    }
    if (!g_fn_00951fb4) return false;
    // Heap mode: use the host allocator
    char* pBuf = static_cast<char*>(g_fn_00951fb4(len + 1));
    if (!pBuf) return false;
    memcpy(pBuf, text, len + 1);
    *reinterpret_cast<uint32_t*>(s) = reinterpret_cast<uint32_t>(pBuf);
    *reinterpret_cast<uint32_t*>(s + 0x10) = static_cast<uint32_t>(len);
    *reinterpret_cast<uint32_t*>(s + 0x14) = static_cast<uint32_t>(len);
    return true;
}

// ============================================================================
// **Non-owning view** of a host std::string. It takes only a pointer and a
// length and never copies: caption/tab apply reaches this every time, and any
// std::string construction would be an avoidable allocation. A legal empty
// string (len == 0) is a successful read, not a failure; the length is never
// truncated. A false return only means the object layout cannot be read, in
// which case the caller must leave the original text untouched (it must not be
// treated as an empty string).
// ============================================================================
struct HostStringView {
    const char* bytes = nullptr;
    size_t len = 0;
};

static bool ViewHostStdString(const void* str_ptr, HostStringView& out) {
    if (!str_ptr) return false;
    const uint8_t* s = reinterpret_cast<const uint8_t*>(str_ptr);
    const uint32_t len = *reinterpret_cast<const uint32_t*>(s + 0x10);
    const uint32_t cap = *reinterpret_cast<const uint32_t*>(s + 0x14);
    // MSVC std::string: cap <= 0xF uses the inline buffer (capacity is always
    // 0xF); otherwise the first dword is a heap pointer.
    if (cap > 0xF && len > cap) return false;
    if (cap <= 0xF && len > 0xF) return false;
    if (len == 0) {
        out.bytes = "";
        out.len = 0;
        return true;
    }
    const char* pText = (cap > 0xF) ? *reinterpret_cast<const char* const*>(s)
                                    : reinterpret_cast<const char*>(s);
    if (!pText) return false;
    out.bytes = pText;
    out.len = len;
    return true;
}

// Byte-by-byte comparison; different lengths are immediately unequal. Every
// length is already known at the call site, so no temporary string is built.
static bool SameBytes(const char* left, size_t left_len, const char* right, size_t right_len) {
    if (left_len != right_len) return false;
    if (left_len == 0) return true;
    return std::memcmp(left, right, left_len) == 0;
}

// ============================================================================
// Control visibility and string helpers
// ============================================================================
// Nation radio group vectors contain the embedded radio subobject B+0x98
// (vtable 0x00B973C4); its complete Image holder has vtable 0x00B97370.
// FUN_0056DAD0 must receive the radio subobject because it reads the owning
// radio group from this+0x5C. Separate captions use ViewText vtable 0x00B992B4
// and setter FUN_00792930. Both setters update View+0x1E, consumed by rendering
// and hit testing.
//
// Icons are handled by the per-frame outparam substitution in
// SubstituteNationDrawImage/RestoreNationDrawImage; this function only handles
// nation button visibility and text.
//
// Icons are not reachable from this function:
// the button texture key is baked at construction time as
// `"editor option button " + <class name>`, assembled by `FUN_00583EB0`
// (RVA 0x00183EB0) through `FUN_00471CB0` and resolved by `FUN_00578E10`
// (RVA 0x00178E10); the image has no setter that rewrites the texture key, so a
// texture only enters the button's Image slot at construction time. This
// function therefore changes only visibility and text; icons go through the
// per-frame outparam substitution of
// SubstituteNationDrawImage/RestoreNationDrawImage (see the draw-chain and
// ownership basis in the header).
static bool SetControlVisible(uintptr_t host_base, void* control, bool visible) {
    if (!control || !host_base) return false;
    const uintptr_t vptr = *reinterpret_cast<uintptr_t*>(control);
    uintptr_t setter = 0;
    // Exact instance types, verified from FUN_00578E10 and their vtables.
    if (vptr == host_base + 0x007973C4u) {
        setter = host_base + 0x0016DAD0u;
    } else if (vptr == host_base + 0x007AB240u || vptr == host_base + 0x007992B4u) {
        setter = host_base + 0x00392930u;   // View: self+0x1E
    }
    if (setter == 0) return false;
    typedef void (__thiscall *FnSetVisible)(void*, char);
    reinterpret_cast<FnSetVisible>(setter)(control, visible ? 1 : 0);
    return *reinterpret_cast<const uint8_t*>(static_cast<const uint8_t*>(control) + 0x1Eu) ==
           static_cast<uint8_t>(visible ? 1 : 0);
}

static void MarkControlDirty(uintptr_t host_base, void* control) {
    if (!control || !host_base) return;
    typedef void (__thiscall *FnMarkDirty)(void*);
    FnMarkDirty fnMarkDirty = reinterpret_cast<FnMarkDirty>(host_base + 0x003928D0);
    fnMarkDirty(control);
}

// ============================================================================
// Minimal ABI of the self-built Image
// ============================================================================
// The measured call shape of `FUN_00607C60` (bare address 0x00607C60,
// RVA 0x00207C60) comes from `FUN_00578B90` (RVA 0x00178B90), the one site that
// consumes it successfully:
//     00578C41  PUSH 0x1C                 ; 0x1C bytes allocated by FUN_00951FB4
//     00578C52  PUSH 1                    ; arg3
//     00578C54  PUSH 1                    ; arg2
//     00578C5D  PUSH &std::string name    ; arg1 (32-bit MSVC std::string)
//     00578C5E  MOV  ECX, EAX             ; This = the block just allocated
//     00578C60  CALL 0x00607C60           ; -> EAX = This
// That function then calls `FUN_00471CB0(..., &DAT_00BA61FC, 4)` to append a
// suffix; the literal is `".bmp"` (00BA61FC = 2E 62 6D 70), so the resource name
// passed in carries **no** extension.
// It also runs `memchr(name, '@', len)` and splits the name at `@` into
// "filename@pixel-arguments", so no name we build may contain `@`.
//
// The object itself is 0x1C bytes, `Image::vftable` sits at `*this`, and
// destruction goes through `vtable[0](1)` (the same convention as
// `ReleaseCachedImage` in ammo_counter_private.cpp).
// The bitmap was really read only when the +0x18 success byte is 1; the object
// still exists on failure, so this class destroys it either way.

constexpr uintptr_t kRvaImageCtor = 0x00207C60;      // FUN_00607C60
constexpr uintptr_t kRvaStdStringAssign = 0x00051570;  // FUN_00451570 (assign ptr,len)
constexpr uintptr_t kRvaStdStringDtor = 0x00051520;    // FUN_00451520
constexpr uint32_t kImageBytes = 0x1C;
// 0x00607F23 `MOV byte ptr [EBX+0x18], CL` is the only instruction that writes
// this success byte; the failure branches before it (CreateFileA failure /
// size too small) leave CL at 0.
// Image layout: +0 vptr, +4 pixel pointer, +8 width, +0xC height, +0x10 format,
// +0x14 GL texture, +0x18 success byte, +0x19..0x1B uninitialized padding,
// object size 0x1C.
// Note: read a byte, not a dword -- +0x19..0x1B are uninitialized.
constexpr uint32_t kImageReadyOffset = 0x18;

// 32-bit MSVC `std::string` is 0x18 bytes: union{buf[16], ptr} + size + capacity.
// It is only a POD carrier handed to the host constructor/destructor here; its
// fields are never interpreted locally.
struct HostStdStringStorage {
    alignas(4) uint8_t bytes[0x18];
};

// Build an Image on the host heap; returns the object pointer, or nullptr on
// failure. The caller always owns the result and destroys it with
// ReleaseHostImage.
static void* CreateHostImage(uintptr_t host_base, const char* resource_name) {
    if (!host_base || !resource_name || !g_fn_00951fb4) return nullptr;
    typedef void* (__thiscall *FnStringAssign)(void*, const void*, size_t);
    typedef void (__thiscall *FnStringDtor)(void*);
    typedef void* (__thiscall *FnImageCtor)(void*, const void*, char, char);

    // Same convention as the TOENode construction in hooks.cpp: use the host
    // operator new only, never the CRT.
    void* raw = g_fn_00951fb4(kImageBytes);
    if (!raw) return nullptr;

    // The name string is written with the host assign (0x00051570) following
    // this file's existing convention: ECX = target, (ptr,len) on the stack.
    // The initial SSO state matches SetStdString (size=0, capacity=0xF).
    HostStdStringStorage name{};
    name.bytes[0] = '\0';
    *reinterpret_cast<uint32_t*>(name.bytes + 0x14) = 0x0Fu;
    const size_t len = strlen(resource_name);
    reinterpret_cast<FnStringAssign>(host_base + kRvaStdStringAssign)(
        name.bytes, resource_name, len);

    void* image = reinterpret_cast<FnImageCtor>(host_base + kRvaImageCtor)(
        raw, name.bytes, 1, 1);

    // The name string is pure input: the constructor already copied it into the
    // object's own name field.
    reinterpret_cast<FnStringDtor>(host_base + kRvaStdStringDtor)(name.bytes);
    return image;
}

// Destroy an Image this class built. Only called on the render thread (with a
// valid GL context).
static void ReleaseHostImage(uintptr_t host_base, void* image) {
    (void)host_base;
    if (!image) return;
    // Image's vtable[0] is FUN_00608140: it frees the pixel block, calls
    // glDeleteTextures when needed, then operator-deletes this 0x1C-byte object
    // (the same call shape as ReleaseCachedImage in ammo_counter_private.cpp).
    void** vtable = *reinterpret_cast<void***>(image);
    if (!vtable || !vtable[0]) return;
    typedef void (__thiscall *FnImageDtor)(void*, int);
    reinterpret_cast<FnImageDtor>(vtable[0])(image, 1);
}

uintptr_t EditorSelector::GetUnitEditor() const {
    if (!m_host_base) return 0;
    // SEL-04 supplies a scoped pointer while the constructor has not yet
    // published Editor::UnitEditorMode at +0x10 (native store 0x005724F2).
    // Never cache a TOE context or retain an editor beyond that callback.
    __try {
        uintptr_t editor = m_unit_editor;
        if (!editor) {
            const uintptr_t owner = *reinterpret_cast<const uintptr_t*>(
                m_host_base + 0x00A58B1Cu);
            if (!owner) return 0;
            editor = *reinterpret_cast<const uintptr_t*>(owner + 0x10u);
        }
        // Native constructor 0x005723EE writes UnitEditorMode::vftable.
        return editor && *reinterpret_cast<const uintptr_t*>(editor) ==
                            m_host_base + 0x007985E8u ? editor : 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

// ============================================================================
// Icons: per-frame outparam substitution
// ============================================================================
bool EditorSelector::IsQBManualPurchaseActive() const {
    if (!m_host_base) return false;
    __try {
        const uintptr_t ui_ptr = *reinterpret_cast<const uintptr_t*>(
            m_host_base + 0x00A58B1Cu);
        return ui_ptr != 0 &&
               (*reinterpret_cast<const uint8_t*>(ui_ptr + 0xCD8u) != 0);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}
// `FUN_00544070` reads one Image* for the button according to its state and
// writes it to out_img; `FUN_00544180` then hands it to glDrawPixels. The four
// state sources are +0x64 default / +0x68 pressed / +0x6C hovered / +0x70
// selected. This class therefore never changes the button fields; it replaces
// the Image* this frame passes to `FUN_00544180` (whose param_2 points at a
// caller stack local) and restores it immediately afterwards, which involves
// neither animation overwrites nor control-destructor ownership.

// Locate which (side, index) a button belongs to inside the host unit editor, by
// **button object address**.
// Nation groups are editor+0x20/+0x28; category groups at +0x30 are unrelated.
// Drawing passes the complete image holder; group elements are holder+0x98.
bool EditorSelector::LocateNationButton(const void* button, uint32_t& side,
                                        uint32_t& index) const {
    if (!button || !m_host_base ||
        *reinterpret_cast<const uintptr_t*>(button) != m_host_base + 0x00797370u) return false;
    const uintptr_t editor = GetUnitEditor();
    if (!editor) return false;
    // FUN_00583EB0 builds two nation groups at +0x20/+0x28. Their
    // radio structures (+4) own the vector of B+0x98 button subobjects.
    for (uint32_t s = 0; s < 2u; ++s) {
        const uintptr_t group = *reinterpret_cast<const uintptr_t*>(editor + 0x24u + s * 8u);
        if (!group) continue;
        const uintptr_t* begin = *reinterpret_cast<const uintptr_t* const*>(group + 0x0C);
        const uintptr_t* end = *reinterpret_cast<const uintptr_t* const*>(group + 0x10);
        if (!begin || !end || end < begin) continue;
        for (const uintptr_t* p = begin; p != end; ++p) {
            if (*p == reinterpret_cast<uintptr_t>(button) + 0x98u) {
                side = s;
                index = static_cast<uint32_t>(p - begin);
                return index < kNationTextSlots;
            }
        }
    }
    return false;
}

// Public entry: it takes only the button pointer and "the address of that Image*
// on the caller's stack" (param_2 of FUN_00544180). It is not a button field.
// When this hits one of our nation buttons and that cell has a self-built image,
// *slot is swapped to the source image for the matching state and true is
// returned; the caller must call RestoreNationDrawImage(slot, saved) after this
// frame has been drawn. On a miss it returns false and leaves *slot completely
// untouched.
//
// Why the outparam instead of the button field: FUN_00544280 rewrites
// [this+0x64] to an animation frame when [this+0x8C] != -1, so a direct field
// write is overwritten on animated buttons; *slot is the pointer this frame
// ultimately hands to glDrawPixels, is valid only for this frame, and involves
// neither ownership nor animation.
bool EditorSelector::SubstituteNationDrawImage(void* button, int32_t* slot) {
    // button is the complete GameRadioButton (vtable 0x00B97370); slot points at the
    // stack local the caller prepared for 0x00544180, and `*slot` is the Image*
    // this frame draws.
    if (!button || !slot) return false;
    EditorSelector& self = Instance();
    const NationButtonIcon* icon_ptr = nullptr;
    if (self.IsQBManualPurchaseActive()) {
        int32_t bs_nation = -1;
        int32_t proxy_nation = -1;
        if (!QBAdapter::Instance().IsManualPurchaseBlackSea(&bs_nation, &proxy_nation)) {
            return false;
        }
        if (bs_nation < 0 || bs_nation >= 3) return false;
        uint32_t side = 0;
        uint32_t index = 0;
        const uint32_t target_side = (proxy_nation == 1) ? 1u : 0u;
        if (!self.LocateNationButton(button, side, index)) return false;
        if (side != target_side || index != 0u) return false;
        if (self.m_qb_nation_icon_state[bs_nation] == 0u) {
            static const char* const kQbIcons[3] = {
                "editor option button u.s. army",
                "editor option button russian army",
                "editor option button ukrainian army"
            };
            self.PrepareQBNationIcon(static_cast<uint32_t>(bs_nation), kQbIcons[bs_nation]);
        }
        if (self.m_qb_nation_icon_state[bs_nation] != 1u) return false;
        icon_ptr = &self.m_qb_nation_icon[bs_nation];
    } else {
        if (self.m_active_pack != AIOPackContext::BlackSea) return false;
        uint32_t side = 0;
        uint32_t index = 0;
        if (!self.LocateNationButton(button, side, index)) return false;
        if (self.m_nation_icon_state[side][index] != 1u) return false;
        icon_ptr = &self.m_nation_button_icon[side][index];
    }
    const NationButtonIcon& icon = *icon_ptr;
    if (!icon.normal || !icon.pressed) return false;

    // State is decided **by value**, not by slot address: `slot` is the stack local
    // the caller prepared for FUN_00544180, not a button field (both
    // FUN_00544540 and FUN_00544280 pass `&local`). FUN_00544070 has already
    // written the Image* this frame should draw into *slot, so:
    //   *slot == button->+0x68  -> this frame is "pressed", use source "down"
    //   anything else (came from +0x64/+0x6C/+0x70, or is already null)
    //                           -> use source normal
    // FUN_00544070 only reads these four fields with MOV ECX,[EDX+..] and never
    // writes them, so the *slot value is this frame's exact copy of the field and
    // the value comparison is exact rather than approximate.
    // Each host nation asset has only normal and down, so using source normal for
    // hover/selected is a mapping the source data supports; it is not "the wrong
    // native nation badge".
    const auto* btn_bytes = static_cast<const uint8_t*>(button);
    const int32_t host_pressed = *reinterpret_cast<const int32_t*>(btn_bytes + 0x68);
    const int32_t host_default = *reinterpret_cast<const int32_t*>(btn_bytes + 0x64);
    // Treat the pressed image as pressed only when it exists and differs from the
    // default: if the host's two fields hold the same value the comparison cannot
    // distinguish the state, and using normal is then the only choice that cannot
    // be wrong (pressed and default really are the same picture).
    const bool is_pressed = *slot != 0 && host_pressed != 0 &&
                            host_pressed != host_default && *slot == host_pressed;
    const void* wanted = is_pressed ? icon.pressed : icon.normal;
    const int32_t wanted_bits = reinterpret_cast<int32_t>(wanted);
    if (*slot == wanted_bits) return false;   // already the target image, nothing to swap
    *slot = wanted_bits;
    return true;
}

void EditorSelector::RestoreNationDrawImage(int32_t* slot, int32_t saved) {
    if (slot) *slot = saved;
}

// Prepare one cell's self-built images. The host ships the two files as a
// **pair** for every nation asset:
//   "<name>.bmp"      = normal state (also the fallback for hovered/selected)
//   "<name> down.bmp" = pressed state
// `FUN_00607C60` appends ".bmp" itself, so the name passed here carries no
// extension and the pressed name gets " down" appended.
// A cell is taken over only when both construct successfully; when one is
// missing the whole cell falls back to the host texture and is counted, never
// half-applied (a half change would expose the host's original national badge in
// one state).
static bool BuildNationIconPair(uintptr_t host_base, const char* resource_name,
                                void*& out_normal, void*& out_pressed,
                                uint32_t& unavailable_counter) {
    out_normal = nullptr;
    out_pressed = nullptr;
    if (!host_base || !resource_name) {
        ++unavailable_counter;
        return false;
    }
    void* normal = CreateHostImage(host_base, resource_name);
    char down_name[96];
    const size_t len = strlen(resource_name);
    if (len + 5u >= sizeof(down_name)) {
        ReleaseHostImage(host_base, normal);
        ++unavailable_counter;
        AIO_LOG_WARN("[EditorSelector] button icon name too long: \"%s\"", resource_name);
        return false;
    }
    memcpy(down_name, resource_name, len);
    memcpy(down_name + len, " down", 5);
    down_name[len + 5] = '\0';
    void* pressed = CreateHostImage(host_base, down_name);

    const uint8_t normal_ready = normal
        ? *reinterpret_cast<uint8_t*>(static_cast<uint8_t*>(normal) + kImageReadyOffset)
        : 0u;
    const uint8_t pressed_ready = pressed
        ? *reinterpret_cast<uint8_t*>(static_cast<uint8_t*>(pressed) + kImageReadyOffset)
        : 0u;
    if (!normal || normal_ready == 0u || !pressed || pressed_ready == 0u) {
        ReleaseHostImage(host_base, normal);
        ReleaseHostImage(host_base, pressed);
        ++unavailable_counter;
        AIO_LOG_WARN("[EditorSelector] button icon pair \"%s\"/\"%s\" incomplete "
                     "(normal ready=%u, pressed ready=%u); that nation button keeps "
                     "its host image",
                     resource_name, down_name,
                     static_cast<unsigned>(normal_ready),
                     static_cast<unsigned>(pressed_ready));
        return false;
    }
    out_normal = normal;
    out_pressed = pressed;
    return true;
}

void EditorSelector::PrepareNationIcon(uint32_t side, uint32_t index,
                                       const char* resource_name) {
    if (side >= 2u || index >= kNationTextSlots) return;
    if (m_nation_icon_state[side][index] != 0u) return;   // already settled
    void* normal = nullptr;
    void* pressed = nullptr;
    if (!BuildNationIconPair(m_host_base, resource_name, normal, pressed,
                             m_nation_icon_unavailable)) {
        m_nation_icon_state[side][index] = 2u;
        return;
    }
    m_nation_button_icon[side][index].normal = normal;
    m_nation_button_icon[side][index].pressed = pressed;
    m_nation_button_icon[side][index].name = resource_name;
    m_nation_icon_state[side][index] = 1u;
}

void EditorSelector::PrepareQBNationIcon(uint32_t bs_nation, const char* resource_name) {
    if (bs_nation >= 3u) return;
    if (m_qb_nation_icon_state[bs_nation] != 0u) return;
    void* normal = nullptr;
    void* pressed = nullptr;
    if (!BuildNationIconPair(m_host_base, resource_name, normal, pressed,
                             m_nation_icon_unavailable)) {
        m_qb_nation_icon_state[bs_nation] = 2u;
        return;
    }
    m_qb_nation_icon[bs_nation].normal = normal;
    m_qb_nation_icon[bs_nation].pressed = pressed;
    m_qb_nation_icon[bs_nation].name = resource_name;
    m_qb_nation_icon_state[bs_nation] = 1u;
}

// Release every self-built Image. **Only** callable at a lifecycle point where
// the render thread holds a GL context.
//
// There is intentionally **no** call site today: this image has no proven
// "editor UI destroyed / GL context released" hook, and Image destruction calls
// glDeleteTextures. Until that hook exists, at most these six 0x1C-byte objects
// stay resident with the process (the same policy as the icon cache in
// ammo_counter_private.cpp); they are built once per pack session, so this is not
// a per-frame leak. The button fields always remain the host's own pointers, so
// residency cannot cause a double free.
//
// Forbidden call paths: Init, OnSelectorClick, switching back to Native, DllMain,
// UninstallAll / unload. It may be called only under the single condition that
// the render thread will no longer draw these buttons and the GL context is
// still valid.
bool EditorSelector::ReleaseNationIcons() {
    EditorSelector& self = Instance();
    for (uint32_t side = 0; side < 2; ++side) {
        for (uint32_t index = 0; index < kNationTextSlots; ++index) {
            NationButtonIcon& icon = self.m_nation_button_icon[side][index];
            if (icon.pressed) ReleaseHostImage(self.m_host_base, icon.pressed);
            if (icon.normal) ReleaseHostImage(self.m_host_base, icon.normal);
            self.m_nation_button_icon[side][index] = NationButtonIcon{};
            self.m_nation_icon_state[side][index] = 0;
        }
    }
    for (uint32_t i = 0; i < 3u; ++i) {
        NationButtonIcon& icon = self.m_qb_nation_icon[i];
        if (icon.pressed) ReleaseHostImage(self.m_host_base, icon.pressed);
        if (icon.normal) ReleaseHostImage(self.m_host_base, icon.normal);
        self.m_qb_nation_icon[i] = NationButtonIcon{};
        self.m_qb_nation_icon_state[i] = 0;
    }
    return true;
}

// ============================================================================
// Dynamically adjust nation button captions and visibility
// (7 = BlackSea Blue, 8 = BlackSea Red, 0..6 = Native)
// ============================================================================
void EditorSelector::AdjustNationButtons(int32_t selector_index) {
    const uintptr_t editor = GetUnitEditor();
    static uint32_t diagnostic_calls = 0;
    const uint32_t call_number = ++diagnostic_calls;
    if (call_number <= 32u) {
        AIO_LOG_INFO("[EditorSelector] AdjustNationButtons call=%u index=%d pack=%u editor=%p",
                     call_number, selector_index,
                     static_cast<unsigned>(m_active_pack), reinterpret_cast<void*>(editor));
    }
    if (!editor) return;
    if (IsQBManualPurchaseActive()) {
        int32_t bs_nation = -1;
        int32_t proxy_nation = -1;
        const bool qb_bs = QBAdapter::Instance().IsManualPurchaseBlackSea(&bs_nation, &proxy_nation);

        auto collect_side_controls = [&](uint32_t side, uintptr_t& out_container,
                                         const uintptr_t*& out_begin, size_t& out_count,
                                         uintptr_t (&out_labels)[kNationTextSlots]) -> bool {
            out_container = *reinterpret_cast<const uintptr_t*>(editor + 0x20u + side * 8u);
            const uintptr_t group = *reinterpret_cast<const uintptr_t*>(editor + 0x24u + side * 8u);
            if (!out_container || !group) return false;
            out_begin = *reinterpret_cast<const uintptr_t* const*>(group + 0x0C);
            const uintptr_t* end = *reinterpret_cast<const uintptr_t* const*>(group + 0x10);
            const uintptr_t* children = *reinterpret_cast<const uintptr_t* const*>(out_container + 0x3C);
            const uintptr_t* children_end = *reinterpret_cast<const uintptr_t* const*>(out_container + 0x40);
            if (!out_begin || !end || end < out_begin || !children || !children_end || children_end < children) {
                return false;
            }
            out_count = static_cast<size_t>(end - out_begin);
            if (out_count > kNationTextSlots) return false;
            size_t label_count = 0;
            for (const uintptr_t* p = children; p != children_end; ++p) {
                if (*p && *reinterpret_cast<const uintptr_t*>(*p) == m_host_base + 0x007992B4u) {
                    if (label_count < kNationTextSlots) out_labels[label_count] = *p;
                    ++label_count;
                }
            }
            return label_count == out_count;
        };

        if (!qb_bs) {
            for (uint32_t side = 0; side < 2u; ++side) {
                uintptr_t container = 0;
                const uintptr_t* begin = nullptr;
                size_t count = 0;
                uintptr_t labels[kNationTextSlots] = {};
                if (!collect_side_controls(side, container, begin, count, labels)) continue;
                bool side_dirty = false;
                for (size_t i = 0; i < count; ++i) {
                    NationButtonText& state = m_nation_button_text[side][i];
                    if (!state.saved) continue;
                    void* label = reinterpret_cast<void*>(labels[i]);
                    void* caption = reinterpret_cast<void*>(labels[i] + 0x70u);
                    HostStringView current;
                    if (ViewHostStdString(caption, current) &&
                        state.captioned == caption &&
                        SameBytes(current.bytes, current.len, state.written.data(), state.written.size())) {
                        typedef void* (__thiscall *Assign)(void*, const void*, size_t);
                        reinterpret_cast<Assign>(m_host_base + kRvaStdStringAssign)(
                            caption, state.text.data(), state.text.size());
                        MarkControlDirty(m_host_base, label);
                        side_dirty = true;
                    }
                    state.saved = false;
                    state.captioned = nullptr;
                    state.text.clear();
                    state.written.clear();
                }
                if (side_dirty) {
                    MarkControlDirty(m_host_base, reinterpret_cast<void*>(container));
                }
            }
            return;
        }

        if (bs_nation < 0 || bs_nation >= 3) return;
        const uint32_t target_side = (proxy_nation == 1) ? 1u : 0u;
        uintptr_t container = 0;
        const uintptr_t* begin = nullptr;
        size_t count = 0;
        uintptr_t labels[kNationTextSlots] = {};
        if (!collect_side_controls(target_side, container, begin, count, labels) || count == 0u) {
            return;
        }
        void* button = reinterpret_cast<void*>(begin[0]);
        void* label = reinterpret_cast<void*>(labels[0]);
        if (!button || !label) return;

        static const char* const kQbTitles[3] = { "USA (BS)", "RUS (BS)", "UKR (BS)" };
        static const char* const kQbIcons[3] = {
            "editor option button u.s. army",
            "editor option button russian army",
            "editor option button ukrainian army"
        };
        const char* wanted = kQbTitles[bs_nation];
        const size_t len = strlen(wanted);
        NationButtonText& state = m_nation_button_text[target_side][0];
        void* caption = reinterpret_cast<void*>(labels[0] + 0x70u);
        HostStringView current;
        if (ViewHostStdString(caption, current) &&
            !SameBytes(current.bytes, current.len, wanted, len)) {
            if (!(state.saved && state.captioned == caption &&
                  SameBytes(current.bytes, current.len, state.written.data(), state.written.size()))) {
                state.text.assign(current.bytes, current.len);
                state.captioned = caption;
                state.saved = true;
            }
            state.written.assign(wanted, len);
            typedef void* (__thiscall *Assign)(void*, const void*, size_t);
            reinterpret_cast<Assign>(m_host_base + kRvaStdStringAssign)(caption, wanted, len);
            MarkControlDirty(m_host_base, label);
        }
        PrepareQBNationIcon(static_cast<uint32_t>(bs_nation), kQbIcons[bs_nation]);
        MarkControlDirty(m_host_base, button);
        MarkControlDirty(m_host_base, reinterpret_cast<void*>(container));
        return;
    }
    // SEL-06 receives the selected native nation index, not the top-level pack
    // selector. Use the active pack so later refreshes preserve its button state.
    const bool blacksea = m_active_pack == AIOPackContext::BlackSea;
    if (!blacksea && (selector_index < 0 || selector_index > 6)) return;
    static const char* const titles[2][2] = {
        {"USA", "UKR"}, {"RUS", nullptr}};
    static const char* const icons[2][2] = {
        {"editor option button u.s. army", "editor option button ukrainian army"},
        {"editor option button russian army", nullptr}};
    for (uint32_t side = 0; side < 2u; ++side) {
        // +0x20/+0x28 are nation containers; +0x30..+0x68 are CATEGORY
        // containers. FUN_00578E10 appends nation B+0x98 to radio+0x0C,
        // while its separate caption (vtable 0x00B992B4) is a View child.
        const uintptr_t container = *reinterpret_cast<const uintptr_t*>(editor + 0x20u + side * 8u);
        const uintptr_t group = *reinterpret_cast<const uintptr_t*>(editor + 0x24u + side * 8u);
        if (!container || !group) continue;
        const uintptr_t* begin = *reinterpret_cast<const uintptr_t* const*>(group + 0x0C);
        const uintptr_t* end = *reinterpret_cast<const uintptr_t* const*>(group + 0x10);
        const uintptr_t* children = *reinterpret_cast<const uintptr_t* const*>(container + 0x3C);
        const uintptr_t* children_end = *reinterpret_cast<const uintptr_t* const*>(container + 0x40);
        if (!begin || !end || end < begin || !children || !children_end || children_end < children) continue;
        const size_t count = static_cast<size_t>(end - begin);
        if (count > kNationTextSlots) continue;
        uintptr_t labels[kNationTextSlots] = {};
        size_t label_count = 0;
        for (const uintptr_t* p = children; p != children_end; ++p) {
            if (*p && *reinterpret_cast<const uintptr_t*>(*p) == m_host_base + 0x007992B4u) {
                if (label_count < kNationTextSlots) labels[label_count] = *p;
                ++label_count;
            }
        }
        if (call_number <= 32u) {
            AIO_LOG_INFO("[EditorSelector] nation side=%u buttons=%zu captions=%zu blacksea=%u",
                         side, count, label_count, blacksea ? 1u : 0u);
        }
        if (label_count != count) {
            AIO_LOG_WARN("[EditorSelector] nation side %u: %zu buttons but %zu captions; unchanged",
                         side, count, label_count);
            continue;
        }
        for (size_t i = 0; i < count; ++i) {
            void* button = reinterpret_cast<void*>(begin[i]);
            const uintptr_t button_vptr = button ? *reinterpret_cast<const uintptr_t*>(button) : 0;
            const bool keep = !blacksea || (side == 0u ? i < 2u : i < 1u);
            if (call_number <= 32u) {
                AIO_LOG_INFO("[EditorSelector] nation side=%u index=%zu button=%p vptr=%p expected=%p keep=%u visible_before=%u",
                             side, i, button, reinterpret_cast<void*>(button_vptr),
                             reinterpret_cast<void*>(m_host_base + 0x007973C4u), keep ? 1u : 0u,
                             button ? *reinterpret_cast<const uint8_t*>(static_cast<uint8_t*>(button) + 0x1Eu) : 0u);
            }
            if (!button) continue;
            void* label = reinterpret_cast<void*>(labels[i]);
            const bool button_vptr_matches = button_vptr == m_host_base + 0x007973C4u;
            NationButtonText& state = m_nation_button_text[side][i];
            void* caption = reinterpret_cast<void*>(labels[i] + 0x70u);
            HostStringView current;
            if (ViewHostStdString(caption, current)) {
                const char* wanted = blacksea && keep ? titles[side][i] : nullptr;
                if (wanted) {
                    const size_t len = strlen(wanted);
                    if (!SameBytes(current.bytes, current.len, wanted, len)) {
                        if (!(state.saved && state.captioned == caption &&
                              SameBytes(current.bytes, current.len, state.written.data(), state.written.size()))) {
                            state.text.assign(current.bytes, current.len);
                            state.captioned = caption;
                            state.saved = true;
                        }
                        state.written.assign(wanted, len);
                        typedef void* (__thiscall *Assign)(void*, const void*, size_t);
                        reinterpret_cast<Assign>(m_host_base + kRvaStdStringAssign)(caption, wanted, len);
                        MarkControlDirty(m_host_base, label);
                    }
                } else if (state.saved) {
                    if (state.captioned == caption &&
                        SameBytes(current.bytes, current.len, state.written.data(), state.written.size())) {
                        typedef void* (__thiscall *Assign)(void*, const void*, size_t);
                        reinterpret_cast<Assign>(m_host_base + kRvaStdStringAssign)(
                            caption, state.text.data(), state.text.size());
                        MarkControlDirty(m_host_base, label);
                    }
                    state.saved = false;
                    state.captioned = nullptr;
                    state.text.clear();
                    state.written.clear();
                }
            }
            if (blacksea && keep) PrepareNationIcon(side, static_cast<uint32_t>(i), icons[side][i]);
            const uint8_t button_visible_before =
                *reinterpret_cast<const uint8_t*>(static_cast<const uint8_t*>(button) + 0x1Eu);
            const bool button_updated = button_vptr_matches && SetControlVisible(m_host_base, button, keep);
            if (button_updated && button_visible_before != static_cast<uint8_t>(keep)) {
                MarkControlDirty(m_host_base, button);
            }
            const uint8_t label_visible_before =
                *reinterpret_cast<const uint8_t*>(static_cast<const uint8_t*>(label) + 0x1Eu);
            const uint32_t label_vptr = *reinterpret_cast<const uintptr_t*>(label);
            const bool label_updated = SetControlVisible(m_host_base, label, keep);
            if (label_updated && label_visible_before != static_cast<uint8_t>(keep)) {
                MarkControlDirty(m_host_base, label);
            }
            if (call_number <= 32u) {
                AIO_LOG_INFO("[EditorSelector] nation side=%u index=%zu button_set=%u visible=%u label=%p label_vptr=%p label_set=%u label_visible=%u",
                             side, i, button_updated ? 1u : 0u,
                             *reinterpret_cast<const uint8_t*>(static_cast<uint8_t*>(button) + 0x1Eu),
                             label, reinterpret_cast<void*>(label_vptr), label_updated ? 1u : 0u,
                             *reinterpret_cast<const uint8_t*>(static_cast<uint8_t*>(label) + 0x1Eu));
            }
        }
        MarkControlDirty(m_host_base, reinterpret_cast<void*>(container));
    }
}

// ============================================================================
// Make the host's content-refresh check return true
// ============================================================================
// Basis (static, all re-checked in aio/analysis/blacksea_purchase_refresh_20261106.md):
//   * The host constructor writes these two fields as -1 at 0x0057247A /
//     0x00572484, meaning "there is no previous state, so this change must take
//     the full refresh path".
//   * FUN_00585670 (UnitEditorMode vtable+0x0C, the unified state-apply function
//     after a click) compares [EDI+0x37A04] with nation and [EDI+0x37A08] with
//     category at 0x00585969; that result is the depth/refresh flag passed to
//     FUN_00580670, and the real values are written back at 0x005859B2.
//   * HK-SEL-04 sits at 0x005856DF and runs before those comparisons, so setting
//     both fields to -1 inside the hook makes the tail decision of that same click
//     compute flag == 1 without a new hook or a delayed dispatch.
// Side effects: only those comparisons and that write-back read these two fields,
// and no third party reads them; the function's tail overwrites them immediately.
void EditorSelector::InvalidateNationCategoryCache() {
    const uintptr_t editor = GetUnitEditor();
    if (!editor) return;
    *reinterpret_cast<int32_t*>(editor + 0x37A04) = -1; // previous nation
    *reinterpret_cast<int32_t*>(editor + 0x37A08) = -1; // previous category
}

void EditorSelector::OnSelectorApplyComplete(uintptr_t editor) {
    if (IsQBManualPurchaseActive()) {
        m_pending_purchase_refresh = false;
        return;
    }
    if (!m_pending_purchase_refresh || !editor || !m_host_base) return;
    m_pending_purchase_refresh = false;

    // Native msg 0x1FF rebuilds the purchase tree and category-tab state. Run it
    // only after FUN_00585670 has finished traversing editor rows.
    __try {
        const uintptr_t owner = *reinterpret_cast<const uintptr_t*>(
            m_host_base + 0x00A58B1Cu);
        const uintptr_t page = owner ? *reinterpret_cast<const uintptr_t*>(owner + 8u) : 0;
        if (!page) {
            AIO_LOG_ERROR("[EditorSelector] deferred purchase refresh has no mission page");
            return;
        }
        const uintptr_t* vtable = *reinterpret_cast<const uintptr_t* const*>(page);
        constexpr size_t kPageMessageSlot = 0x14u / sizeof(uintptr_t);
        if (!vtable || !vtable[kPageMessageSlot]) {
            AIO_LOG_ERROR("[EditorSelector] deferred purchase refresh has no page message handler");
            return;
        }
        typedef void (__thiscall *FnSendMessage)(void*, uint32_t);
        reinterpret_cast<FnSendMessage>(vtable[kPageMessageSlot])(
            reinterpret_cast<void*>(page), 0x1FFu);
        AIO_LOG_INFO("[EditorSelector] completed deferred purchase refresh after selector apply");
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        AIO_LOG_ERROR("[EditorSelector] deferred purchase refresh faulted");
    }
}

// ============================================================================
// Selector click event handling
// ============================================================================
void EditorSelector::OnSelectorClick(int32_t selector_index) {
    if (IsQBManualPurchaseActive()) {
        AdjustNationButtons(selector_index);
        return;
    }
    // selector -> target pack: 7/8 = BlackSea, 0..6 = Native, any other value
    // leaves the pack unchanged
    AIOPackContext target_pack = m_active_pack;
    const char* pack_name = nullptr;
    if (selector_index == 7 || selector_index == 8) {
        target_pack = AIOPackContext::BlackSea;
        pack_name = "BLACK SEA";
    } else if (selector_index >= 0 && selector_index <= 6) {
        target_pack = AIOPackContext::Native;
        pack_name = "NATIVE CMSF2";
    }

    const bool pack_changed = target_pack != m_active_pack;
    if (pack_changed) {
        // Invalidate before FUN_00585670 applies its native action. Its tail compares
        // these caches and passes the result to FUN_00580670; Blue→Red changes nation
        // naturally, but Native Blue→BlackSea Blue does not.
        InvalidateNationCategoryCache();
        m_active_pack = target_pack;
        m_pending_purchase_refresh = true;
    }
    // Reconcile on every SEL-04 selector application, not only on pack transitions:
    // the host re-applies native nation visibility on same-pack side changes too.
    AdjustNationButtons(selector_index);
    if (pack_changed) {
        // Recompute category visibility for the new pack context.
        RefreshCMBSCategoryTabs();
        AIO_LOG_INFO("[EditorSelector] Switched active pack context to %s (selector %d, side: %s), "
                     "nation/category cache invalidated for full content refresh",
                     pack_name ? pack_name : "UNKNOWN", selector_index,
                     selector_index == 7 ? "BLUE" : (selector_index == 8 ? "RED" : "NATIVE"));
    }
}

// ============================================================================
// String-lookup interception (against the internal call in FUN_00577bd0)
// Indices 40/41 are the Black Sea blue/red purchase entries in Units mode
// (param_2 == 2). The same global index in AI Plans mode (param_2 == 3, base 40)
// means the native Plan 1/Plan 2, so only Units-mode calls are accepted; the
// labels belong to resident buttons and do not depend on clicking a pack first.
// ============================================================================
bool EditorSelector::HandleStringLookup(uint32_t string_index, uint32_t selector_mode, void* out_str_ptr) {
    if (selector_mode != 2) return false;
    if (string_index == 40) {
        return SetStdString(out_str_ptr, "BlackSea (Blue)");
    }
    if (string_index == 41) {
        return SetStdString(out_str_ptr, "BlackSea (Red)");
    }
    return false;
}

// ============================================================================
// Black Sea-specific PurchaseTree vector management
// ============================================================================
uintptr_t EditorSelector::GetCMBSPurchaseTreeVector(uint32_t nation, uint32_t branch) {
    if (nation >= 8 || branch >= 16) {
        AIO_LOG_ERROR("[EditorSelector] GetCMBSPurchaseTreeVector: nation %u or branch %u out of range",
                      nation, branch);
        return 0; // out of range returns 0 to trigger the native/safe fallback
    }
    return reinterpret_cast<uintptr_t>(&s_cmbs_purchase_tree[nation][branch]);
}

bool EditorSelector::HasCMBSPurchaseTreeItems(uint32_t nation, uint32_t branch) const {
    if (nation >= 8 || branch >= 16) return false;
    uint32_t first = s_cmbs_purchase_tree[nation][branch].first;
    uint32_t last = s_cmbs_purchase_tree[nation][branch].last;
    return (first != 0 && last > first);
}

bool EditorSelector::HasAnyCMBSGridItems() const {
    for (uint32_t nation = 0; nation < 8u; ++nation) {
        for (uint32_t branch = 1u; branch < 16u; ++branch) {
            if (HasCMBSPurchaseTreeItems(nation, branch) ||
                HasCMBSTeamTreeItems(nation, branch) ||
                HasCMBSVehicleTreeItems(nation, branch)) {
                return true;
            }
        }
    }
    return false;
}

uintptr_t EditorSelector::GetCMBSTeamTreeVector(uint32_t nation, uint32_t branch) {
    if (nation >= 8u || branch >= 16u) {
        AIO_LOG_ERROR("[EditorSelector] GetCMBSTeamTreeVector: nation %u or branch %u out of range",
                      nation, branch);
        return 0;
    }
    return reinterpret_cast<uintptr_t>(&s_cmbs_team_tree[nation][branch]);
}

bool EditorSelector::HasCMBSTeamTreeItems(uint32_t nation, uint32_t branch) const {
    if (nation >= 8u || branch >= 16u) return false;
    const uint32_t first = s_cmbs_team_tree[nation][branch].first;
    const uint32_t last = s_cmbs_team_tree[nation][branch].last;
    return (first != 0 && last > first);
}

uint32_t EditorSelector::PublishCMBSTeamPage(uint32_t nation, uint32_t branch,
                                              const std::vector<void*>& leaves) {
    if (nation >= 8u || branch >= 16u) return 0;
    StdVectorTOE& vec = s_cmbs_team_tree[nation][branch];
    uint32_t appended = 0;
    for (void* leaf : leaves) {
        if (!leaf) continue;
        bool seen = false;
        const uint32_t count = (vec.last > vec.first) ? (vec.last - vec.first) / sizeof(uint32_t) : 0;
        const uint32_t* existing = reinterpret_cast<const uint32_t*>(vec.first);
        for (uint32_t i = 0; i < count; ++i) {
            if (reinterpret_cast<void*>(existing[i]) == leaf) { seen = true; break; }
        }
        if (seen) continue;
        AppendToeRootVector(m_host_base, vec, leaf);
        ++appended;
    }
    return appended;
}

void EditorSelector::ClearCMBSTeamTree() {
    for (uint32_t n = 0; n < 8u; ++n) {
        for (uint32_t b = 0; b < 16u; ++b) {
            uint32_t first = s_cmbs_team_tree[n][b].first;
            uint32_t last = s_cmbs_team_tree[n][b].last;
            if (first != 0 && last > first) {
                uint32_t* pArr = reinterpret_cast<uint32_t*>(first);
                const size_t count = (last - first) / sizeof(uint32_t);
                for (size_t i = 0; i < count; ++i) {
                    void* node = reinterpret_cast<void*>(pArr[i]);
                    if (node) FreeTOENodeTree(node);
                }
                memset(pArr, 0, count * sizeof(uint32_t));
            }
            s_cmbs_team_tree[n][b].last = s_cmbs_team_tree[n][b].first;
        }
    }
}

bool EditorSelector::CMBSTeamPageCovers(uint32_t nation, uint32_t branch) const {
    return HasCMBSTeamTreeItems(nation, branch);
}

uintptr_t EditorSelector::GetCMBSVehicleTreeVector(uint32_t nation, uint32_t branch) {
    if (nation >= 8 || branch >= 16) {
        AIO_LOG_ERROR("[EditorSelector] GetCMBSVehicleTreeVector: nation %u or branch %u out of range",
                      nation, branch);
        return 0;
    }
    return reinterpret_cast<uintptr_t>(&s_cmbs_vehicle_tree[nation][branch]);
}

bool EditorSelector::HasCMBSVehicleTreeItems(uint32_t nation, uint32_t branch) const {
    if (nation >= 8 || branch >= 16) return false;
    const uint32_t first = s_cmbs_vehicle_tree[nation][branch].first;
    const uint32_t last = s_cmbs_vehicle_tree[nation][branch].last;
    return (first != 0 && last > first);
}

uint32_t EditorSelector::PublishCMBSVehiclePage(uint32_t nation, uint32_t branch,
                                                const std::vector<void*>& leaves) {
    if (nation >= 8u || branch >= 16u) return 0;
    StdVectorTOE& vec = s_cmbs_vehicle_tree[nation][branch];
    uint32_t appended = 0;
    for (void* leaf : leaves) {
        if (!leaf) continue;
        // One identity, one listing: the native stage enumerates a record list,
        // so the same node can never appear twice in one cell.
        bool seen = false;
        const uint32_t count = (vec.last > vec.first) ? (vec.last - vec.first) / sizeof(uint32_t) : 0;
        const uint32_t* existing = reinterpret_cast<const uint32_t*>(vec.first);
        for (uint32_t i = 0; i < count; ++i) {
            if (reinterpret_cast<void*>(existing[i]) == leaf) { seen = true; break; }
        }
        if (seen) continue;
        AppendToeRootVector(m_host_base, vec, leaf);
        ++appended;
    }
    return appended;
}

void EditorSelector::ClearCMBSVehicleTree() {
    // Every cell owns its own nodes (a Single Vehicles record is listed in the
    // cells the static table names, and the memory mode2 leaf deliberately does
    // not share a pointer between cells), so no cross-cell unique set is needed.
    // The vector is emptied and the stale element area is zeroed exactly like the
    // purchase grid: the native consumer indexes by the persisted UI row without
    // a bound check, so a stale index must read null rather than a freed node.
    for (uint32_t n = 0; n < 8u; ++n) {
        for (uint32_t b = 0; b < 16u; ++b) {
            uint32_t first = s_cmbs_vehicle_tree[n][b].first;
            uint32_t last = s_cmbs_vehicle_tree[n][b].last;
            if (first != 0 && last > first) {
                uint32_t* pArr = reinterpret_cast<uint32_t*>(first);
                const size_t count = (last - first) / sizeof(uint32_t);
                for (size_t i = 0; i < count; ++i) {
                    void* node = reinterpret_cast<void*>(pArr[i]);
                    if (node) FreeTOENodeTree(node);
                }
                memset(pArr, 0, count * sizeof(uint32_t));
            }
            s_cmbs_vehicle_tree[n][b].last = s_cmbs_vehicle_tree[n][b].first;
        }
    }
}

// ============================================================================
// Per-cell evaluation for the Single Vehicles page (the editor's purchase-kind
// control in mode 2)
// ----------------------------------------------------------------------------
// The selection domain is the pack's own static membership table
// (data/vehicle_single_vehicle_membership.json): an ordered list of
// (source_side, source_category, source_vehicle_row, source_crew_row) records
// whose authority for order is record_ordinal, not formation slot order.
// The native predicate (host form at 0x0058336E..0x00583384 / pack-side
// field0 == 3) is a **single** discriminator bit: when the first field holds the
// wildcard value, the side and category comparisons are **both** skipped;
// otherwise side and category must both match. "side wildcard" and "category
// wildcard" are not two independent switches.
// Once a record matches, the landing is (source_side, source_category) ->
// host (aio_nation, host_category), and the only authority is that document's own
// category_routes.cells (claimed_by_membership).
//
// G4 (FUN_00582DA0): the native stage calls c with arg1 = 0, so the whole block
// of type-6/4/5 direct-target comparisons at 0x00582DEE..0x00582E50 is skipped
// and only three acceptance paths remain:
//   0x00582E55  slot.type == 4 && slot.target == record row   (direct member)
//   0x00582E6D  slot.type == 2 -> re-enter the same check with a child
//                                 formation row                 (formation nesting)
//   0x00582EA6  slot.type == 3 -> 0x00582C10 pool candidate array (pool candidate)
// The slot walk ends at the first count == 0 and is capped at 17 slots. This code
// applies the same shape to **our own** candidates: vehicle membership joins only
// by source_vehicle_id (the stable cross-side key), never treats a formation's
// purchase cell as the table's (side, category), and never treats a pool
// candidate's param1 as a crew member.
//
// G5: the tier at +0x114 is resolved from the vehicle row's own availability
// block (ResolveVehicleRowTier); <= 0 means it is not emitted, which means the
// same as 0x00583436 `TEST ESI,ESI / JLE`.
// ============================================================================
namespace {

struct VehicleCrewKey {
    uint32_t vehicle_union_row = 0;
    uint32_t crew_union_row = 0;
};

struct DbReachabilityTarget {
    uint32_t kind = 0; // 4 = vehicle_union_row, 6 = crew_union_row
    uint32_t row = 0;
};

inline uint64_t MakeReachabilityKey(bool is_pool, uint32_t id) {
    return (is_pool ? (1ULL << 32) : 0ULL) | static_cast<uint64_t>(id);
}

bool SquadContainsTeamRow(uint32_t squad_row, uint32_t team_union_row) {
    if (team_union_row == 0u) return false;
    const uint8_t* row_ptr = ShadowTable::Instance().GetPersonnelSquadRow(squad_row);
    if (!row_ptr) return false;
    for (uint32_t i = 0; i < SQUAD_TEAM_SLOT_COUNT; ++i) {
        uint32_t slot_team = 0;
        std::memcpy(&slot_team, row_ptr + SQUAD_TEAM_SLOT_OFFSET + i * sizeof(uint32_t),
                    sizeof(slot_team));
        if (slot_team == 0u) break; // matches FUN_006D54F0 stop-on-zero
        if (slot_team == team_union_row) return true;
    }
    return false;
}

// Per-db mixed {Formation, Pool} reachability over current db's derived work slots
// and pool candidate vectors (value-copied from DbPrivatePoolRegistry).
//   * kind == 4 (Single Vehicles): type 4 direct, type 2 formation, type 3 pool (<120 & >=120)
//   * kind == 6 (Specialist Teams): type 6 direct, type 4 crew_union_row, type 5 squad
//     (+0x1C/+0x20/+0x24), type 2 formation, type 3 pool (<120 & >=120)
// `memo` stores reachability ONLY within one (db, target) evaluation (0 = visiting,
// 1 = reachable, 2 = unreachable) and never deduplicates output records.
bool EvalReachableForDb(void* db, bool is_pool, uint32_t id, const DbReachabilityTarget& target,
                        uint32_t depth, std::unordered_map<uint64_t, uint8_t>& memo) {
    if (!db || id == 0u || target.row == 0u || depth > kMaxMixedExpansionDepth) return false;
    const uint64_t key = MakeReachabilityKey(is_pool, id);
    auto it = memo.find(key);
    if (it != memo.end()) {
        return it->second == 1u;
    }
    memo[key] = 0u; // visiting

    bool hit = false;
    if (!is_pool) {
        bool blocked = false;
        std::vector<ShadowWorkSlot> slots;
        if (DbPrivatePoolRegistry::Instance().CopyFormationWorkSlots(db, id, blocked, slots) &&
            !blocked) {
            for (const ShadowWorkSlot& slot : slots) {
                if (slot.count == 0u) break;
                if (target.kind == 4u) {
                    if (slot.type_tag == 4u && slot.target == target.row) {
                        hit = true;
                        break;
                    }
                    if (slot.type_tag == 2u &&
                        EvalReachableForDb(db, false, slot.target, target, depth + 1u, memo)) {
                        hit = true;
                        break;
                    }
                    if (slot.type_tag == 3u &&
                        EvalReachableForDb(db, true, slot.target, target, depth + 1u, memo)) {
                        hit = true;
                        break;
                    }
                } else if (target.kind == 6u) {
                    if (slot.type_tag == 6u && slot.target == target.row) {
                        hit = true;
                        break;
                    }
                    if (slot.type_tag == 4u && slot.crew_union_row == target.row) {
                        hit = true;
                        break;
                    }
                    if (slot.type_tag == 5u && SquadContainsTeamRow(slot.target, target.row)) {
                        hit = true;
                        break;
                    }
                    if (slot.type_tag == 2u &&
                        EvalReachableForDb(db, false, slot.target, target, depth + 1u, memo)) {
                        hit = true;
                        break;
                    }
                    if (slot.type_tag == 3u &&
                        EvalReachableForDb(db, true, slot.target, target, depth + 1u, memo)) {
                        hit = true;
                        break;
                    }
                }
            }
        }
    } else {
        std::vector<ShadowPoolCandidate> cands;
        if (DbPrivatePoolRegistry::Instance().CopyPoolValidCandidates(db, id, cands)) {
            for (const ShadowPoolCandidate& cand : cands) {
                if (cand.child_type == 0 || cand.child_token <= 0) continue;
                const uint32_t tok = static_cast<uint32_t>(cand.child_token);
                if (target.kind == 4u) {
                    if (cand.child_type == 4 && tok == target.row) {
                        hit = true;
                        break;
                    }
                    if (cand.child_type == 2 &&
                        EvalReachableForDb(db, false, tok, target, depth + 1u, memo)) {
                        hit = true;
                        break;
                    }
                    if (cand.child_type == 3 &&
                        EvalReachableForDb(db, true, tok, target, depth + 1u, memo)) {
                        hit = true;
                        break;
                    }
                } else if (target.kind == 6u) {
                    if (cand.child_type == 6 && tok == target.row) {
                        hit = true;
                        break;
                    }
                    if (cand.child_type == 4 && cand.param1 > 0 &&
                        static_cast<uint32_t>(cand.param1) == target.row) {
                        hit = true;
                        break;
                    }
                    if (cand.child_type == 5 && SquadContainsTeamRow(tok, target.row)) {
                        hit = true;
                        break;
                    }
                    if (cand.child_type == 2 &&
                        EvalReachableForDb(db, false, tok, target, depth + 1u, memo)) {
                        hit = true;
                        break;
                    }
                    if (cand.child_type == 3 &&
                        EvalReachableForDb(db, true, tok, target, depth + 1u, memo)) {
                        hit = true;
                        break;
                    }
                }
            }
        }
    }

    memo[key] = hit ? 1u : 2u;
    return hit;
}

bool FormationDeclaresVehicle(void* db, const ShadowFormation* sf, uint32_t union_row) {
    if (!db || !sf || union_row == 0u) return false;
    std::unordered_map<uint64_t, uint8_t> memo;
    const DbReachabilityTarget target{4u, union_row};
    return EvalReachableForDb(db, false, sf->virtual_slot_index, target, 0u, memo);
}

} // namespace

// ----------------------------------------------------------------------------
// Single Vehicles (mode 2) admission, single-sourced between the grid rebuild
// (RebuildCMBSVehicleGrid) and the HK-13 QB AutoGen cell bridge
// (BuildCMBSVehicleLeavesForCell). The admission rules below are unchanged.
// ----------------------------------------------------------------------------
bool EditorSelector::ResolveSingleVehicleRouteHostCell(const SingleVehicleCellRoute& route,
                                                       bool log, uint32_t& out_host_cell) const {
    out_host_cell = 0;
    if (!route.claimed_by_membership) return false;
    if (route.aio_nation >= 8u) {
        if (log) {
            AIO_LOG_ERROR("[SingleVehicles] claimed route (side %u, category %u) names AIO nation "
                          "%u outside 0..7; it is refused, not clamped",
                          route.source_side, route.source_category_row, route.aio_nation);
        }
        return false;
    }
    // The host cell is either declared outright (host_row route) or assigned by the
    // editor from the live mask table (aio_category route). The latter must come from the
    // resolved listing itself; substituting a host row would put the page in a cell the
    // pack never declared.
    uint32_t host_cell = route.host_category_row;
    if (route.route_kind == SingleVehicleRouteKind::AioCategory) {
        host_cell = 0;
        for (const AioEntryRecord& candidate_entry : m_aio_entries) {
            if (!candidate_entry.consumable) continue;
            if (candidate_entry.aio_category_id != route.aio_category_id) continue;
            if (candidate_entry.nation != route.aio_nation) continue;
            if (candidate_entry.pack_scope != route.pack_scope) continue;
            if (candidate_entry.source_side != route.source_side) continue;
            if (candidate_entry.source_category_row != route.source_category_row) continue;
            if (candidate_entry.cell == 0) continue;
            host_cell = candidate_entry.cell;
            break;
        }
        if (host_cell == 0) {
            if (log) {
                AIO_LOG_WARN("[SingleVehicles] AIO category route (side %u, category %u, nation %u, "
                             "aio_category_id %u) has no listing resolved to an editor cell; the "
                             "route publishes nothing this pass",
                             route.source_side, route.source_category_row, route.aio_nation,
                             route.aio_category_id);
            }
            return false;
        }
    } else if (route.host_category_row < 1u || route.host_category_row >= 16u) {
        if (log) {
            AIO_LOG_ERROR("[SingleVehicles] claimed host_row route (side %u, category %u) names host "
                          "cell %u/%u outside the editor grid; it is refused, not clamped",
                          route.source_side, route.source_category_row, route.aio_nation,
                          route.host_category_row);
        }
        return false;
    }
    out_host_cell = host_cell;
    return true;
}

uint32_t EditorSelector::AppendCMBSVehicleLeavesForRoute(
    void* db,
    const SingleVehicleCellRoute& route,
    const std::vector<ResolvedSingleVehicleRecord>& resolved,
    bool publish_to_cell,
    SingleVehicleAdmissionStats& stats,
    uint32_t& out_host_cell,
    std::vector<void*>& out_leaves) {
    out_host_cell = 0;
    if (m_host_base == 0) return 0;
    const size_t out_leaves_before = out_leaves.size();

    const auto& formations = ShadowTable::Instance().records();
    // Counter aliases write straight into the caller's aggregate so the admission
    // body below stays byte-for-byte the pre-refactor grid rebuild logic.
    uint32_t& row_unreadable = stats.row_unreadable;
    uint32_t& g2_refused = stats.g2_refused;
    uint32_t& g3_refused = stats.g3_refused;
    uint32_t& g4_refused = stats.g4_refused;
    uint32_t& listing_ambiguous = stats.listing_ambiguous;
    uint32_t& listing_undated_skipped = stats.listing_undated_skipped;
    uint32_t& listing_tier_zero = stats.listing_tier_zero;
    uint32_t& listing_inherited_default = stats.listing_inherited_default;
    uint32_t& tier_refused = stats.tier_refused;
    uint32_t date_month = 0;
    uint32_t date_year = 0;
    bool date_available = false;
    aio::GetPurchaseDateContext(&date_month, &date_year, &date_available);
    // A candidate keeps the listing that put it in this cell. Collapsing the
    // deduplicated formation slot alone would lose which (pack_scope,
    // source_side, source_category_row) listing authorized it, and the G4
    // availability step must read THAT listing's records.
    struct VehicleCandidate {
        uint32_t slot = 0;
        size_t entry_index = 0;
    };
    std::vector<VehicleCandidate> candidates;
    {
        uint32_t host_cell = 0;
        if (!ResolveSingleVehicleRouteHostCell(route, true, host_cell)) return 0;
        out_host_cell = host_cell;
        // This cell's candidate formations: listings that land on this cell in the
        // catalog and carry a stable token, in catalog order. A formation with no
        // listing (including the 19 that only have a type-4 row on the formation
        // side) is not a candidate for this cell -- it was never declared to
        // appear here.
        candidates.clear();
        for (size_t ei = 0; ei < m_aio_entries.size(); ++ei) {
            const AioEntryRecord& entry = m_aio_entries[ei];
            if (!entry.consumable || entry.cell != host_cell) continue;
            if (entry.nation != route.aio_nation) continue;
            if (route.route_kind == SingleVehicleRouteKind::AioCategory &&
                entry.aio_category_id != route.aio_category_id) {
                continue;
            }
            if (entry.source_token == 0) continue;
            // The listing must be the one this route speaks for. Two packs can
            // declare the same token, and one host cell can carry listings of
            // several source categories; either case would otherwise let a
            // listing authorize a cell it never declared.
            if (entry.pack_scope != route.pack_scope) continue;
            if (entry.source_side != route.source_side) continue;
            if (entry.source_category_row != route.source_category_row) continue;
            for (const ShadowFormation* sf : formations) {
                if (!sf) continue;
                if (sf->source_token != entry.source_token) continue;
                if (sf->pack_scope != entry.pack_scope) continue;
                bool seen = false;
                for (const VehicleCandidate& existing : candidates) {
                    if (existing.slot == sf->virtual_slot_index && existing.entry_index == ei) {
                        seen = true;
                        break;
                    }
                }
                if (!seen) candidates.push_back(VehicleCandidate{sf->virtual_slot_index, ei});
                break;
            }
        }
        if (candidates.empty()) {
            AIO_LOG_WARN("[SingleVehicles] cell %u/%u (source side %u, category %u) has no listing "
                         "of this exact (pack, side, category); the cell stays empty",
                         route.aio_nation, host_cell, route.source_side,
                         route.source_category_row);
        }
        std::vector<void*> leaves;
        // Ordered first-match: records walk in record_ordinal order, and within one
        // cell a vehicle row is claimed only by the first record that **publishes
        // successfully** (G1.5). A record refused by G4 / tier / construction does
        // not claim the seen-row, so later crew variants may still try.
        std::vector<uint32_t> claimed_rows;
        for (const ResolvedSingleVehicleRecord& entry : resolved) {
            const SingleVehicleMembershipRecord& record = *entry.record;
            // A cell's route can only serve the pack that **declared** it: two packs may
            // have the same source_title and source row numbers, so joining by
            // title would pick up the other pack's records.
            if (record.pack_scope != route.pack_scope) continue;
            // The native predicate is a single discriminator bit: when the first
            // field holds the wildcard, the side and category comparisons are both
            // skipped; otherwise side and category must both match. It is not two
            // independent wildcards.
            if (record.source_side != kSingleVehicleWildcardSide) {
                if (record.source_side != route.source_side) continue;
                if (record.source_category != route.source_category_row) continue;
            }
            bool already = false;
            for (uint32_t row : claimed_rows) {
                if (row == entry.vehicle_union_row) { already = true; break; }
            }
            if (already) continue;

            // G1 (row bound) / G2 (+0xF4 != 0) / G3 (FUN_00640EA0(+0xF0)): the native stage
            // walks these three gates in order at 0x005833B1 -> 0x005833C4 ->
            // 0x005833CF, all before G4. The row image comes from the same source
            // as G5 (the merged row when the merged table is installed, otherwise
            // native 0x00C63610); out of range is always refused rather than
            // probing memory, and an unavailable gate function is refused too
            // (fail closed).
            switch (aio::ResolveVehicleRowGate(entry.vehicle_union_row)) {
                case aio::VehicleRowGate::Ok:
                    break;
                case aio::VehicleRowGate::NoRowImage:
                    ++row_unreadable;
                    AIO_LOG_ERROR("[SingleVehicles] cell %u/%u: vehicle union row %u is outside the "
                                  "live vehicle table; the record is skipped and does not claim "
                                  "the row", route.aio_nation, host_cell,
                                  entry.vehicle_union_row);
                    continue;
                case aio::VehicleRowGate::AvailabilityEmpty:
                    ++g2_refused;
                    continue;
                case aio::VehicleRowGate::ConditionRefused:
                    ++g3_refused;
                    continue;
            }

            // G4 (FUN_00582DA0 / source 0x00588AC0) acceptance set at stage c: with
            // arg1 == 0 only three membership paths remain -- slot type == 4 with
            // target == record row (0x00582E55 / the 0x00588B26 side), type == 2
            // re-entering with a child formation (0x00582E6D), type == 3 taking a
            // pool candidate (0x00582EA6). After a membership match the native code
            // also reads that candidate's availability:
            //
            //   host  : 0x005C92D0 -> record -> from 0x00582F37 scan 2 entries by {month,year,tier}
            //   source: 0x005CF6C0 -> entry+0x8 -> from 0x00588C60 the same scan, capacity 11
            //
            // Only the **source** side is taken over here, and only with this
            // listing's own data:
            //   - direct listing: use that entry's availability_records (the source
            //     selector matched exactly this entry's array by formation row+0x00);
            //   - inherited listing: its own key is not in the block => the source
            //     selector misses => the 272-byte block is all zero => first record
            //     year == 0 => **7 (unrestricted)**. The ancestor's rarity must never
            //     stand in for it (that would over-reject), so it is admitted as 7
            //     and counted separately;
            //   - null/missing record (the producer flagged multiple inconsistent
            //     blocks): undecidable => refuse.
            //
            // Dates come from the host scenario date: the source-side month/year are
            // caller arguments (0x00588AD1 / 0x00588C8D) that this process cannot
            // obtain; that is a mapping assumption, not a proof of equivalence.
            bool member = false;
            bool availability_ok = false;
            bool undated_evaluation = false;
            bool candidate_had_records = false;
            bool candidate_inherited = false;
            uint32_t availability_zero_candidate = 0;
            for (const VehicleCandidate& candidate : candidates) {
                const ShadowFormation* sf =
                    ShadowTable::Instance().FindByVirtualSlot(candidate.slot);
                if (!sf || !FormationDeclaresVehicle(db, sf, entry.vehicle_union_row)) continue;
                member = true;
                const AioEntryRecord& listing = m_aio_entries[candidate.entry_index];
                if (listing.membership_inherited) {
                    // Source-side miss branch: independent of date, always 7.
                    candidate_inherited = true;
                    availability_ok = true;
                    break;
                }
                switch (listing.availability_state) {
                    case ListingAvailabilityState::Empty:
                        // An explicit empty array resolves to the same 7 on the source side
                        // (independent of date). The document cannot distinguish
                        // "empty record area" from "first record year 0"; both are 7,
                        // so they are not split apart.
                        availability_ok = true;
                        break;
                    case ListingAvailabilityState::Records: {
                        candidate_had_records = true;
                        const std::vector<AvailabilityRecord>& listing_records =
                            listing.availability_records;
                        // A first record with year == 0 means "unrestricted": any date answers
                        // 7 and no date is needed.
                        // Defensive branch: the current producer's reader breaks
                        // before appending, so an exported array never contains a
                        // year == 0 element and this path is unreachable on this data.
                        const bool unconditional =
                            !listing_records.empty() && listing_records[0].year == 0u;
                        if (unconditional) {
                            availability_ok = true;
                            break;
                        }
                        // A multi-date array needs real context to evaluate; the (0,1)
                        // fallback would misjudge it as a valid conclusion, so it is
                        // refused here and counted separately.
                        if (!date_available) {
                            undated_evaluation = true;
                            break;
                        }
                        const uint32_t tier = aio::ResolveSourceListingTier(
                            listing_records.data(), listing_records.size(), date_month,
                            date_year);
                        if (tier != 0u) availability_ok = true;
                        break;
                    }
                    case ListingAvailabilityState::Absent:
                        // The producer uses null for inconsistent blocks (it cannot pick the
                        // first matching block by block_index): with no decidable array
                        // there is nothing to evaluate, so fail closed.
                        break;
                }
                if (availability_ok) break;
                if (availability_zero_candidate == 0u) availability_zero_candidate = candidate.slot;
            }
            if (!member) {
                ++g4_refused;
                AIO_LOG_WARN("[SingleVehicles] cell %u/%u: vehicle union row %u is not declared by any "
                             "listing of this cell (%zu candidate listing(s)); the record is skipped "
                             "and does not claim the row", route.aio_nation,
                             host_cell, entry.vehicle_union_row, candidates.size());
                continue;
            }
            if (!availability_ok) {
                if (undated_evaluation) {
                    ++listing_undated_skipped;
                    AIO_LOG_WARN("[SingleVehicles] cell %u/%u: the listing for vehicle union row %u "
                                 "needs a real availability context, but the host scenario date is "
                                 "unavailable; the record is skipped (no (0,1) fallback is treated "
                                 "as a source result)", route.aio_nation, host_cell,
                                 entry.vehicle_union_row);
                    undated_evaluation = false;
                    continue;
                }
                if (candidate_had_records) {
                    ++listing_tier_zero;
                    AIO_LOG_WARN("[SingleVehicles] cell %u/%u: every direct listing declaring vehicle "
                                 "union row %u answers tier 0 for the current date (first: %u); the "
                                 "record is skipped and does not claim the row", route.aio_nation,
                                 host_cell, entry.vehicle_union_row,
                                 availability_zero_candidate);
                } else {
                    ++listing_ambiguous;
                    AIO_LOG_WARN("[SingleVehicles] cell %u/%u: the direct listing declaring vehicle "
                                 "union row %u carries no decidable availability array "
                                 "(rarity_records was null); the record is skipped and does not "
                                 "claim the row", route.aio_nation, host_cell,
                                 entry.vehicle_union_row);
                }
                continue;
            }
            if (candidate_inherited) ++listing_inherited_default;
            // Leaf tier: the vehicle merged row's own availability block (the same
            // lookup as the native type-4 leaf). <= 0 emits nothing (native
            // 0x00583436 `TEST ESI,ESI / JLE`).
            const uint32_t tier = aio::ResolveVehicleRowTier(entry.vehicle_union_row);
            if (tier == 0u) {
                ++tier_refused;
                continue;
            }

            void* leaf = aio::BuildSingleVehicleLeaf(entry.vehicle_union_row, entry.crew_union_row,
                                                    route.aio_nation, host_cell, tier);
            if (!leaf) {
                AIO_LOG_ERROR("[SingleVehicles] cell %u/%u: vehicle union row %u could not be built; "
                              "the record is skipped and does not claim the row",
                              route.aio_nation, host_cell, entry.vehicle_union_row);
                continue;
            }
            // The seen-row is claimed only when the leaf really entered this cell's
            // vector: on a publish failure the row may still be tried by a later
            // record (another crew variant), and the failed leaf is released this
            // frame.
            if (publish_to_cell) {
                const std::vector<void*> single{leaf};
                if (PublishCMBSVehiclePage(route.aio_nation, host_cell, single) != 1u) {
                    FreeTOENodeTree(leaf);
                    AIO_LOG_ERROR("[SingleVehicles] cell %u/%u: leaf for vehicle union row %u could not be "
                                  "appended; the record does not claim the row",
                                  route.aio_nation, host_cell, entry.vehicle_union_row);
                    continue;
                }
            }
            claimed_rows.push_back(entry.vehicle_union_row);
            leaves.push_back(leaf);
        }
        if (leaves.empty()) return 0;
        out_leaves.insert(out_leaves.end(), leaves.begin(), leaves.end());
        return static_cast<uint32_t>(out_leaves.size() - out_leaves_before);
    }
}

// ----------------------------------------------------------------------------
// Grid rebuild: resolves the membership rows once, then runs the shared per-route
// admission for every claimed route and publishes each cell exactly as before.
// ----------------------------------------------------------------------------
std::vector<EditorSelector::ResolvedSingleVehicleRecord>
EditorSelector::ResolveSingleVehicleMembershipRecords(bool log_unresolved) {
    std::vector<ResolvedSingleVehicleRecord> resolved;
    auto& loader = PakLoader::Instance();
    const auto& records = loader.GetSingleVehicleMembership();
    resolved.reserve(records.size());
    uint32_t unresolved_vehicle = 0;
    uint32_t unresolved_crew = 0;
    for (const auto& record : records) {
        ResolvedSingleVehicleRecord entry;
        entry.record = &record;
        const std::string eff_scope =
            !record.pack_scope.empty() ? record.pack_scope : record.source_title;
        if (!ShadowTable::Instance().ResolveVehicleUnionRowInPack(eff_scope,
                                                                 record.source_vehicle_row,
                                                                 entry.vehicle_union_row)) {
            ++unresolved_vehicle;
            continue;
        }
        // Crew members come only from this static table (membership is the sole
        // authority); failing to resolve is not "no crew", it is a gap -- no
        // substitute is taken from formation tag4 or a pool's param1.
        if (record.source_crew_row != 0 &&
            !ShadowTable::Instance().ResolveCrewTemplateUnionRowInPack(eff_scope,
                                                                       record.source_crew_row,
                                                                       entry.crew_union_row)) {
            ++unresolved_crew;
            continue;
        }
        resolved.push_back(entry);
    }
    if (log_unresolved && (unresolved_vehicle || unresolved_crew)) {
        AIO_LOG_ERROR("[SingleVehicles] %u record(s) name a source vehicle with no merged vehicle row "
                      "and %u name a source crew row with no merged crew-template row; those rows are "
                      "NOT published (no host-row substitution, no pool param1 fallback)",
                      unresolved_vehicle, unresolved_crew);
    }
    return resolved;
}

void EditorSelector::RebuildCMBSVehicleGrid(void* db) {
    ClearCMBSVehicleTree();
    if (m_host_base == 0 || !db) return;
    const auto& routes = PakLoader::Instance().GetSingleVehicleCellRoutes();
    if (routes.empty()) return;
    std::vector<ResolvedSingleVehicleRecord> resolved =
        ResolveSingleVehicleMembershipRecords(true);
    if (resolved.empty()) return;
    // Catalog landings must be resolved before admission (the helper reads this
    // cell's candidate formations from m_aio_entries).
    FinalizeAIOPurchaseCatalog();

    SingleVehicleAdmissionStats stats;
    uint32_t published_cells = 0;
    uint32_t published_leaves = 0;
    for (const SingleVehicleCellRoute& route : routes) {
        std::vector<void*> leaves;
        uint32_t host_cell = 0;
        AppendCMBSVehicleLeavesForRoute(db, route, resolved, true, stats, host_cell, leaves);
        if (leaves.empty()) continue;
        ++published_cells;
        published_leaves += static_cast<uint32_t>(leaves.size());
    }

    uint32_t date_month = 0;
    uint32_t date_year = 0;
    bool date_available = false;
    aio::GetPurchaseDateContext(&date_month, &date_year, &date_available);
    AIO_LOG_INFO("[SingleVehicles] mode-2 page rebuilt: %u cell(s), %u leaf/leaves. Availability "
                 "context month=%u year=%u source=%s (host scenario date reused as a mapping "
                 "assumption, not proven equal to the source caller's pair). Refused: "
                 "%u row outside the live table, %u G2 (+0xF4==0), %u G3 (FUN_00640EA0 false), "
                 "%u not declared by any listing of the cell, %u direct listing tier 0, "
                 "%u direct listing without a decidable array, %u listing skipped because no "
                 "availability context existed, %u vehicle-row tier 0. "
                 "Inherited listings passed on the source miss branch (7) %u time(s).",
                 published_cells, published_leaves, date_month, date_year,
                 date_available ? "host scenario" : "unavailable (undated listings refused)",
                 stats.row_unreadable, stats.g2_refused, stats.g3_refused, stats.g4_refused,
                 stats.listing_tier_zero, stats.listing_ambiguous,
                 stats.listing_undated_skipped, stats.tier_refused,
                 stats.listing_inherited_default);
}

uint32_t EditorSelector::BuildCMBSVehicleLeavesForCell(void* db, uint32_t nation,
                                                       uint32_t host_category,
                                                       std::vector<void*>& out_leaves) {
    const size_t out_leaves_before = out_leaves.size();
    if (m_host_base == 0 || !db) return 0;
    if (nation >= 8u || host_category == 0u || host_category >= 16u) return 0;
    auto& loader = PakLoader::Instance();
    if (loader.GetSingleVehicleMembership().empty()) return 0;
    const auto& routes = loader.GetSingleVehicleCellRoutes();
    if (routes.empty()) return 0;
    // The catalog decides the AIO-category cell of each route; resolution is idempotent.
    FinalizeAIOPurchaseCatalog();
    std::vector<ResolvedSingleVehicleRecord> resolved =
        ResolveSingleVehicleMembershipRecords(false);
    if (resolved.empty()) return 0;

    SingleVehicleAdmissionStats stats;
    for (const SingleVehicleCellRoute& route : routes) {
        if (route.aio_nation != nation) continue;
        uint32_t resolved_cell = 0;
        // Resolve the route's cell BEFORE building any candidate or leaf: a route that
        // lands in another cell must not cost a single native allocation.
        if (!ResolveSingleVehicleRouteHostCell(route, false, resolved_cell)) continue;
        if (resolved_cell != host_category) continue;
        std::vector<void*> leaves;
        uint32_t host_cell = 0;
        AppendCMBSVehicleLeavesForRoute(db, route, resolved, false, stats, host_cell, leaves);
        if (host_cell != host_category) {
            // Defensive: the helper must resolve the same cell; never hand out nodes the
            // requested cell does not own.
            for (void* leaf : leaves) FreeTOENodeTree(leaf);
            continue;
        }
        out_leaves.insert(out_leaves.end(), leaves.begin(), leaves.end());
    }
    return static_cast<uint32_t>(out_leaves.size() - out_leaves_before);
}

bool EditorSelector::CMBSVehiclePageCovers(uint32_t nation, uint32_t branch) const {
    // The tab gate only asks whether this cell has a landing on this page; today
    // a Single Vehicles landing means its cell vector is non-empty. The name stays
    // separate so the gate stays decoupled from the data source: if this page
    // later uses another carrier, only this function changes and no caller does.
    return HasCMBSVehicleTreeItems(nation, branch);
}

// ============================================================================
// Specialist Teams (mode 1 / QB Array 2) per-cell evaluation and grid build
// ============================================================================
std::vector<EditorSelector::ResolvedSpecialistTeamRecord>
EditorSelector::ResolveSpecialistTeamMembershipRecords(bool log_unresolved) const {
    std::vector<ResolvedSpecialistTeamRecord> resolved;
    const auto& records = PakLoader::Instance().GetSpecialistTeamsMembership();
    resolved.reserve(records.size());
    uint32_t unresolved = 0;
    for (const auto& record : records) {
        ResolvedSpecialistTeamRecord entry;
        entry.record = &record;
        const std::string eff_scope =
            !record.pack_scope.empty() ? record.pack_scope : record.source_title;
        if (!ShadowTable::Instance().ResolveCrewTemplateUnionRowInPack(
                eff_scope, record.source_team_row, entry.team_union_row) ||
            !ShadowTable::Instance().IsCrewTemplateUnionRow(entry.team_union_row)) {
            ++unresolved;
            continue;
        }
        resolved.push_back(entry);
    }
    if (log_unresolved && unresolved != 0u) {
        AIO_LOG_ERROR("[SpecialistTeams] %u record(s) failed crew_template union resolution; skipped",
                      unresolved);
    }
    return resolved;
}

uint32_t EditorSelector::AppendCMBSTeamLeavesForRoute(
    void* db,
    const SingleVehicleCellRoute& route,
    const std::vector<ResolvedSpecialistTeamRecord>& resolved,
    const ToeConstructorInputs& inputs,
    const std::vector<uint32_t>& qualified_roots,
    bool publish_to_cell,
    SpecialistTeamAdmissionStats& stats,
    uint32_t& out_host_cell,
    std::vector<void*>& out_leaves) {
    out_host_cell = 0;
    if (m_host_base == 0 || !db) return 0;
    uint32_t host_cell = 0;
    if (!ResolveSingleVehicleRouteHostCell(route, true, host_cell)) {
        ++stats.no_route;
        return 0;
    }
    out_host_cell = host_cell;
    const size_t before = out_leaves.size();

    // Preserve raw table order without cross-record deduplication.
    for (const ResolvedSpecialistTeamRecord& entry : resolved) {
        const SpecialistTeamMembershipRecord& rec = *entry.record;
        if (rec.pack_scope != route.pack_scope) continue;

        uint32_t tier = 0u;
        if (rec.source_side != 3u) {
            if (rec.source_side != route.source_side) continue;
            if (rec.source_category != route.source_category_row &&
                rec.source_category != 11u) {
                continue;
            }
            tier = rec.initial_tier;
        } else {
            std::unordered_map<uint64_t, uint8_t> memo;
            const DbReachabilityTarget target{6u, entry.team_union_row};
            for (uint32_t root_slot : qualified_roots) {
                const ShadowFormation* sf = ShadowTable::Instance().FindByVirtualSlot(root_slot);
                if (!sf || sf->pack_scope != route.pack_scope) continue;
                if (!EvalReachableForDb(db, false, root_slot, target, 0u, memo)) continue;
                const uint32_t f_tier = aio::ResolveFormationRarityForDate(
                    sf, inputs.secondary_key, inputs.primary_key);
                if (f_tier > tier) tier = f_tier;
            }
            if (tier == 0u) {
                ++stats.not_reachable;
                continue;
            }
        }

        int avail_fault = 0;
        const uint32_t avail = DbPrivatePoolRegistry::EvaluateNativeAvailability(
            m_host_base, 6u, entry.team_union_row, inputs, &avail_fault);
        if (avail_fault != 0 || avail == 0u) {
            ++stats.native_avail_zero;
            continue;
        }
        if (avail < tier) tier = avail;
        if (tier == 0u) {
            ++stats.native_avail_zero;
            continue;
        }

        void* leaf = aio::BuildSpecialistTeamLeaf(entry.team_union_row, route.aio_nation, host_cell,
                                                 rec.host_label_name_index, tier, inputs.flag);
        if (!leaf) {
            ++stats.ctor_failed;
            continue;
        }
        if (publish_to_cell) {
            const std::vector<void*> single{leaf};
            if (PublishCMBSTeamPage(route.aio_nation, host_cell, single) != 1u) {
                FreeTOENodeTree(leaf);
                ++stats.ctor_failed;
                continue;
            }
        }
        out_leaves.push_back(leaf);
        ++stats.published_leaves;
    }
    return static_cast<uint32_t>(out_leaves.size() - before);
}

void EditorSelector::RebuildCMBSTeamGrid(void* db, const ToeConstructorInputs& inputs) {
    ClearCMBSTeamTree();
    if (m_host_base == 0 || !db) return;
    const auto& routes = PakLoader::Instance().GetSpecialistTeamsCellRoutes();
    if (routes.empty()) return;
    std::vector<ResolvedSpecialistTeamRecord> resolved =
        ResolveSpecialistTeamMembershipRecords(true);
    if (resolved.empty()) return;
    FinalizeAIOPurchaseCatalog();

    // Collect qualified root formation slots per (nation, category) from the
    // already-reconciled global purchase tree.
    std::vector<uint32_t> cell_roots[8][16];
    for (uint32_t n = 0; n < 8u; ++n) {
        for (uint32_t c = 1u; c < 16u; ++c) {
            const uint32_t first = s_cmbs_purchase_tree[n][c].first;
            const uint32_t last = s_cmbs_purchase_tree[n][c].last;
            if (first == 0u || last <= first) continue;
            const uint32_t* arr = reinterpret_cast<const uint32_t*>(first);
            const size_t count = (last - first) / sizeof(uint32_t);
            cell_roots[n][c].reserve(count);
            for (size_t i = 0; i < count; ++i) {
                const uint8_t* node = reinterpret_cast<const uint8_t*>(arr[i]);
                if (!node) continue;
                const uint32_t fslot = *reinterpret_cast<const uint32_t*>(node + 0x0Cu);
                if (fslot != 0u) cell_roots[n][c].push_back(fslot);
            }
        }
    }

    SpecialistTeamAdmissionStats stats;
    uint32_t published_cells = 0;
    for (const SingleVehicleCellRoute& route : routes) {
        if (!route.claimed_by_membership || route.aio_nation >= 8u) continue;
        uint32_t resolved_cell = 0;
        if (!ResolveSingleVehicleRouteHostCell(route, true, resolved_cell)) {
            ++stats.no_route;
            continue;
        }
        std::vector<void*> leaves;
        uint32_t host_cell = 0;
        AppendCMBSTeamLeavesForRoute(
            db, route, resolved, inputs, cell_roots[route.aio_nation][resolved_cell],
            true, stats, host_cell, leaves);
        if (!leaves.empty()) ++published_cells;
    }
    AIO_LOG_INFO("[SpecialistTeams] mode-1 grid rebuilt: %u cell(s), %u leaf/leaves published "
                 "(not_reachable=%u, avail_zero=%u, ctor_failed=%u, no_route=%u)",
                 published_cells, stats.published_leaves, stats.not_reachable,
                 stats.native_avail_zero, stats.ctor_failed, stats.no_route);
}

uint32_t EditorSelector::BuildCMBSTeamLeavesForCell(void* db, uint32_t nation,
                                                     uint32_t host_category,
                                                     const ToeConstructorInputs& inputs,
                                                     const std::vector<uint32_t>& qualified_roots,
                                                     std::vector<void*>& out_leaves) {
    const size_t before = out_leaves.size();
    if (m_host_base == 0 || !db) return 0;
    if (nation >= 8u || host_category == 0u || host_category >= 16u) return 0;
    const auto& loader = PakLoader::Instance();
    if (loader.GetSpecialistTeamsMembership().empty()) return 0;
    const auto& routes = loader.GetSpecialistTeamsCellRoutes();
    if (routes.empty()) return 0;
    FinalizeAIOPurchaseCatalog();
    std::vector<ResolvedSpecialistTeamRecord> resolved =
        ResolveSpecialistTeamMembershipRecords(false);
    if (resolved.empty()) return 0;

    SpecialistTeamAdmissionStats stats;
    for (const SingleVehicleCellRoute& route : routes) {
        if (route.aio_nation != nation) continue;
        uint32_t resolved_cell = 0;
        if (!ResolveSingleVehicleRouteHostCell(route, false, resolved_cell)) continue;
        if (resolved_cell != host_category) continue;
        std::vector<void*> leaves;
        uint32_t host_cell = 0;
        AppendCMBSTeamLeavesForRoute(db, route, resolved, inputs, qualified_roots,
                                     false, stats, host_cell, leaves);
        if (host_cell != host_category) {
            for (void* leaf : leaves) FreeTOENodeTree(leaf);
            continue;
        }
        out_leaves.insert(out_leaves.end(), leaves.begin(), leaves.end());
    }
    return static_cast<uint32_t>(out_leaves.size() - before);
}

bool EditorSelector::FindSpecialistTeamLabelOnLoad(uint32_t crew_union_row, uint32_t host_nation,
                                                  uint32_t host_category,
                                                  uint32_t& out_label_index) const {
    out_label_index = 0;
    if (crew_union_row == 0u) return false;
    const auto& records = PakLoader::Instance().GetSpecialistTeamsMembership();
    const auto& routes = PakLoader::Instance().GetSpecialistTeamsCellRoutes();
    if (records.empty()) return false;
    if (!m_aio_catalog_resolved && m_host_base != 0) {
        const_cast<EditorSelector*>(this)->FinalizeAIOPurchaseCatalog();
    }

    auto resolve_row = [](const SpecialistTeamMembershipRecord& rec) -> uint32_t {
        uint32_t u = 0;
        const std::string eff_scope =
            !rec.pack_scope.empty() ? rec.pack_scope : rec.source_title;
        if (!ShadowTable::Instance().ResolveCrewTemplateUnionRowInPack(
                eff_scope, rec.source_team_row, u)) {
            return 0u;
        }
        return u;
    };

    // Pass 1: exact (pack, nation, host_category) via claimed route match.
    for (const auto& rec : records) {
        if (resolve_row(rec) != crew_union_row) continue;
        for (const auto& route : routes) {
            if (!route.claimed_by_membership) continue;
            if (route.pack_scope != rec.pack_scope) continue;
            if (route.aio_nation != host_nation) continue;
            uint32_t resolved_cell = 0;
            if (!ResolveSingleVehicleRouteHostCell(route, false, resolved_cell)) continue;
            if (resolved_cell != host_category) continue;
            if (rec.source_side == 3u ||
                (rec.source_side == route.source_side &&
                 (rec.source_category == route.source_category_row ||
                  rec.source_category == 10u))) {
                out_label_index = rec.host_label_name_index;
                return true;
            }
        }
    }

    // Pass 2: nation match across any claimed route of that pack.
    for (const auto& rec : records) {
        if (resolve_row(rec) != crew_union_row) continue;
        for (const auto& route : routes) {
            if (!route.claimed_by_membership) continue;
            if (route.pack_scope == rec.pack_scope && route.aio_nation == host_nation) {
                out_label_index = rec.host_label_name_index;
                return true;
            }
        }
    }

    // Pass 3: unique fallback on crew_union_row (e.g. QB proxy-remapped node).
    for (const auto& rec : records) {
        if (resolve_row(rec) == crew_union_row) {
            out_label_index = rec.host_label_name_index;
            return true;
        }
    }
    return false;
}


// ============================================================================
// CMBS category tab gate
// ============================================================================
// Authoritative bytes of the native consumer (32-bit ImageBase 0x00400000,
// re-checked 2026-11-10):
//   create tab  FUN_00584470  0x005845E9  cmp ecx,2 / sete al   (cell in [ebp-0xD8],
//                          nation 0xC61E34+0x304*n, category 0x24 stride)
//   apply       FUN_00587580  0x005875E9  cmp ecx,2 / sete al   (cell in esi-0x20)
//   count       FUN_00586B00  0x00586B5E  cmp edi,2 / sete bl   (cell in eax)
//   sync        FUN_00587C30  0x00587DF4  cmp eax,2 / sete al   (cell in esi-0x20)
// All four editor paths are entered only when the QB flag
// ([0x00E58B1C]+0xCD8) == 0; the QB paths use mask >= 1 and never run these
// comparisons, so the patch replaces only the editor paths' 6-byte compare.
// The two call sites of the tab-availability flag:
//   0x00587605  push eax / mov edx,[ecx] / call [edx+4]  (apply, cell in esi-0x20)
//   0x00587E30  mov eax,[edx] / push ecx / mov ecx,edx / call [eax+4] (sync)
// Both ultimately write [control+0x1F] (vtable 0x00B973C4[+4] = 0x0056DB30).
// ============================================================================
uint32_t EditorSelector::s_cmbs_declared_category_mask[8] = {0};
EditorSelector::CategoryTabNativeText EditorSelector::s_category_tab_native_text[8][15];

bool EditorSelector::DecodeCMBSMaskCell(uint32_t mask_cell_va, uint32_t& nation, uint32_t& category) {
    // The host branch-flag table base is the link-time absolute address 0x00C61EB4
    // (= image base 0x00400000 + RVA 0x00861EB4). The host PE carries
    // DYNAMICBASE, so as soon as it is relocated the cell addresses native code
    // writes into [ebp-0xD8]/esi-0x20/eax are host_base + RVA; comparing against
    // the link-time constant here would fail the decode and silently fall back to
    // native semantics -- an imported tab would then never appear in the real
    // editor. The base must therefore be relocated against this process's actual
    // host_base (identical to the original value when not relocated).
    const uint32_t kHostBranchFlagRva = 0x00861EB4u; // 0x00C61EB4 - 0x00400000
    const uint32_t kBranchStride = 0x304u;
    const uint32_t kCategoryStride = 0x24u;
    const uintptr_t host_base = Instance().m_host_base;
    if (host_base == 0) return false;
    const uint32_t host_branch_flag_base =
        static_cast<uint32_t>(host_base + static_cast<uintptr_t>(kHostBranchFlagRva));
    if (mask_cell_va < host_branch_flag_base) return false;
    uint32_t off = mask_cell_va - host_branch_flag_base;
    if (off >= 8u * kBranchStride) return false;
    uint32_t n = off / kBranchStride;
    uint32_t rem = off - n * kBranchStride;
    if ((rem % kCategoryStride) != 0u) return false;
    uint32_t c = rem / kCategoryStride;
    if (c < 1u || c > 15u) return false;
    nation = n;
    category = c;
    return true;
}

int EditorSelector::CMBSCategoryTabCreated(uint32_t mask_cell_va) {
    uint32_t nation = 0, category = 0;
    if (!DecodeCMBSMaskCell(mask_cell_va, nation, category)) return 0;
    EditorSelector& self = Instance();

    // Tab creation is the first time this editor instance really consumes the AIO
    // grid: the single-cell projection HK-13 built is redistributed here over
    // every cell the purchase catalog declares (idempotent). The real UI path thus
    // does not depend on the ordering of the explicit call in the constructor;
    // both paths call the same function and the second call is a no-op.
    self.ReconcileAIOEntryCells();

    // Each nation's tab-creation loop starts at category 1: clear that row's
    // snapshot first so the snapshot only describes this editor instance's grid
    // and never leaves a previous instance's tabs in the index.
    if (category == 1u) s_cmbs_declared_category_mask[nation] = 0u;

    // The native code reads only row[0]; the count at +0x20 is read here for
    // information and never gates anything -- only this class's own grid content
    // is used (HK-13 fills it inside the same constructor), so an empty vector
    // never routes to the native unit.
    // The purchase page and the Single Vehicles (mode 2) page share one tab: it is
    // created when either page has content in that cell.
    const bool has_items = self.HasCMBSPurchaseTreeItems(nation, category) ||
                           self.HasCMBSTeamTreeItems(nation, category) ||
                           self.HasCMBSVehicleTreeItems(nation, category);
    if (has_items) s_cmbs_declared_category_mask[nation] |= (1u << category);

    const uint32_t native_mask = *reinterpret_cast<volatile uint32_t*>(mask_cell_va);
    return (native_mask == 2u || has_items) ? 1 : 0;
}

int EditorSelector::CMBSCategoryTabPresent(uint32_t mask_cell_va, int native_mask) {
    uint32_t nation = 0, category = 0;
    if (!DecodeCMBSMaskCell(mask_cell_va, nation, category)) return native_mask == 2 ? 1 : 0;
    if (native_mask == 2) return 1; // native tab: keep the original semantics
    return (s_cmbs_declared_category_mask[nation] >> category) & 1u ? 1 : 0;
}

bool EditorSelector::ResolvePackCellContext(uint32_t nation, bool& is_bs_cell, uint32_t& bs_slot) {
    EditorSelector& self = Instance();
    bool is_qb_mode = false;
    if (self.m_host_base != 0) {
        const uintptr_t ui_ptr = *reinterpret_cast<const uintptr_t*>(self.m_host_base + 0x00A58B1Cu);
        if (ui_ptr != 0) {
            is_qb_mode = (*reinterpret_cast<const uint8_t*>(ui_ptr + 0xCD8u) != 0);
        }
    }
    if (is_qb_mode) {
        int32_t bs_nation = -1;
        int32_t proxy_nation = -1;
        if (QBAdapter::Instance().IsManualPurchaseBlackSea(&bs_nation, &proxy_nation) &&
            nation == static_cast<uint32_t>(proxy_nation)) {
            const int32_t slot = QBAdapter::BsNationToHostSlot(bs_nation);
            if (slot >= 0) {
                is_bs_cell = true;
                bs_slot = static_cast<uint32_t>(slot);
                return true;
            }
        }
        is_bs_cell = false;
        bs_slot = nation;
        return false;
    }
    is_bs_cell = (self.m_active_pack == AIOPackContext::BlackSea);
    bs_slot = nation;
    return is_qb_mode;
}

int EditorSelector::CMBSCategoryTabCreatedQB(uint32_t mask_cell_va) {
    uint32_t nation = 0, category = 0;
    if (!DecodeCMBSMaskCell(mask_cell_va, nation, category)) return 0;
    EditorSelector& self = Instance();
    if (category == 1u) s_cmbs_declared_category_mask[nation] = 0u;

    const uint32_t native_mask = *reinterpret_cast<volatile uint32_t*>(mask_cell_va);
    int32_t bs_slots[2] = { -1, -1 };
    const size_t bs_slot_count =
        QBAdapter::Instance().CollectManualPurchaseBsSlotsForProxyNation(nation, bs_slots);
    if (bs_slot_count == 0u) {
        return (native_mask >= 1u) ? 1 : 0;
    }

    // Union across all configured CMBS sides sharing this proxy_nation slot so
    // the dense vector of category controls created in FUN_00584470 remains
    // identical across the entire QB editor session (CreatedQB == PresentQB).
    self.ReconcileAIOEntryCells();
    bool has_items = false;
    for (size_t i = 0; i < bs_slot_count; ++i) {
        const uint32_t bs_slot = static_cast<uint32_t>(bs_slots[i]);
        if (self.HasCMBSPurchaseTreeItems(bs_slot, category) ||
            self.HasCMBSTeamTreeItems(bs_slot, category) ||
            self.HasCMBSVehicleTreeItems(bs_slot, category)) {
            has_items = true;
            break;
        }
    }
    if (has_items) s_cmbs_declared_category_mask[nation] |= (1u << category);
    return (native_mask >= 1u || has_items) ? 1 : 0;
}

int EditorSelector::CMBSCategoryTabPresentQB(uint32_t mask_cell_va, int native_mask) {
    uint32_t nation = 0, category = 0;
    if (!DecodeCMBSMaskCell(mask_cell_va, nation, category)) return native_mask >= 1 ? 1 : 0;
    if (native_mask >= 1) return 1; // QB native tab: mask >= 1
    int32_t bs_slots[2] = { -1, -1 };
    if (QBAdapter::Instance().CollectManualPurchaseBsSlotsForProxyNation(nation, bs_slots) == 0u) {
        return 0;
    }
    return (s_cmbs_declared_category_mask[nation] >> category) & 1u ? 1 : 0;
}

bool EditorSelector::HasCMBSFormationCategory(uint32_t nation, uint32_t category) const {
    if (nation >= 8u || category < 1u || category > 15u) return false;
    EditorSelector& self = const_cast<EditorSelector&>(*this);
    if (!self.m_aio_catalog_resolved) self.FinalizeAIOPurchaseCatalog();
    return ((m_catalog_covered_cells[nation] >> category) & 1u) != 0u;
}

bool EditorSelector::CategoryTabWantedForPack(uint32_t nation, uint32_t category) const {
    if (nation >= 8u || category < 1u || category > 15u) return false;
    // Finalize is a one-shot idempotent resolution: the covered bitmap is built
    // on the first consumption after a catalog load/reset.
    EditorSelector& self = const_cast<EditorSelector&>(*this);
    if (!self.m_aio_catalog_resolved) self.FinalizeAIOPurchaseCatalog();
    bool covered = ((m_catalog_covered_cells[nation] >> category) & 1u) != 0u;
    // The Single Vehicles (mode 2) page and the purchase page share this covered
    // bitmap and this tab gate: a cell needs a tab as soon as either page has
    // content in it. No second bitmap is added here.
    if (!covered) covered = CMBSVehiclePageCovers(nation, category);
    if (!covered) covered = CMBSTeamPageCovers(nation, category);
    return covered;
}

int EditorSelector::CMBSCategoryTabActive(uint32_t mask_cell_va, int native_flag) {
    uint32_t nation = 0, category = 0;
    if (!DecodeCMBSMaskCell(mask_cell_va, nation, category)) return native_flag;
    EditorSelector& self = Instance();
    const uint32_t native_mask = *reinterpret_cast<volatile uint32_t*>(mask_cell_va);
    bool is_qb_mode = false;
    uintptr_t ui_ptr = 0;
    if (self.m_host_base != 0) {
        ui_ptr = *reinterpret_cast<const uintptr_t*>(self.m_host_base + 0x00A58B1Cu);
        if (ui_ptr != 0) {
            is_qb_mode = (*reinterpret_cast<const uint8_t*>(ui_ptr + 0xCD8u) != 0);
        }
    }
    bool is_bs_cell = false;
    uint32_t bs_slot = nation;
    ResolvePackCellContext(nation, is_bs_cell, bs_slot);
    if (!is_bs_cell) {
        // The Native context keeps the current semantics byte for byte: a native tab
        // keeps the host flag; a cell not created by imported content keeps the
        // host flag too; only a tab created by imported content is hidden (0) under
        // Native.
        const bool is_native_tab = is_qb_mode ? (native_mask >= 1u) : (native_mask == 2u);
        if (is_native_tab) return native_flag;
        if (((s_cmbs_declared_category_mask[nation] >> category) & 1u) == 0u) return native_flag;
        return 0;
    }
    // In QB manual-purchase mode, honour the Combat Force main-branch restriction
    // (FUN_00587c30 @ 0x00587E18): when the selected qb_branch is > 0 and the
    // current cell is another primary combat category
    // (DAT_00b8c8c5 + category*0x5C != 0), it must stay disabled (0), so that
    // HK-TAB-05/06 never overwrite the result of HK-QB-CF-01.
    if (is_qb_mode && ui_ptr != 0 && self.m_host_base != 0) {
        const int32_t qb_branch = *reinterpret_cast<const int32_t*>(ui_ptr + 0xCE8u);
        const uint8_t is_primary = *reinterpret_cast<const uint8_t*>(
            self.m_host_base + 0x0078C8C5u + category * 0x5Cu);
        if (qb_branch > 0 && static_cast<int32_t>(category) != qb_branch && is_primary != 0) {
            return 0;
        }
    }
    if (!self.CategoryTabWantedForPack(bs_slot, category)) return 0;
    if (self.HasCMBSPurchaseTreeItems(bs_slot, category)) return 1;
    if (self.HasCMBSTeamTreeItems(bs_slot, category)) return 1;
    return self.HasCMBSVehicleTreeItems(bs_slot, category) ? 1 : 0;
}

int EditorSelector::CMBSCategoryTabApplied(uint32_t entry_va, int native_flag, void* control) {
    const uint32_t mask_cell_va = entry_va - 0x20u;
    const int value = CMBSCategoryTabActive(mask_cell_va, native_flag);
    if (control) {
        void** vt = *reinterpret_cast<void***>(control);
        if (vt && vt[1]) {
            typedef void (__thiscall *FnSetCategoryTabFlag)(void*, int);
            reinterpret_cast<FnSetCategoryTabFlag>(vt[1])(control, value);
        }
        // Visibility: control+0x1E is GameRadioButton's own visible byte (slot0 of the
        // main vftable 0x00B973C4 = 0x0056DAD0, void __thiscall (void*, char),
        // which short-circuits idempotently when the value is unchanged, and after
        // writing calls FUN_00792A00 to change z order and FUN_007928D0 to
        // invalidate). It is a different byte from the +0x1F (Active) above and the
        // two must not be merged.
        //
        // Hide only: under BlackSea, set the control's visible byte to 0 when this
        // cell has no catalog landing. The parent panel's draw FUN_007923F0 and its
        // hit test FUN_00792290 both gate on +0x1E, so what is hidden is the whole
        // subtree (ViewText labels included): it neither draws nor takes click area,
        // while tab creation/presence, the dense vectors +0x0C/+0x10, the View parent
        // vectors +0x3C/+0x40/+0x44 and FUN_00587580's add ebp,4 indexing are all
        // unaffected -- exactly the only safe narrowing point under the "do not
        // change Created/Present" constraint.
        //
        // The restore value 1 is the factory FUN_00791BE0's normal visible state
        // (the little-endian split of param_1[7] = 0x01010000: +0x1E = 1,
        // +0x1F = 1), and the three verified paths -- construction FUN_00584470,
        // this apply, and refresh FUN_00587C30 -- never write this byte. Indirect
        // callers are not exhausted, so this is "this build's verified normal
        // visible state", not a complete definition proof.
        //
        // No per-control table is kept: every apply hits the cell again, a pack
        // switch drives the host's FUN_00587580 to recompute through
        // RefreshCMBSCategoryTabs, and a control the host released/rebuilt is hit
        // again by its new instance, so no dangling pointer is ever held.
        uint32_t nation = 0, category = 0;
        if (vt && vt[0] &&
            DecodeCMBSMaskCell(mask_cell_va, nation, category)) {
            EditorSelector& self = Instance();
            // Caption: control is GameRadioButton's secondary base (COL offset 0x98, proven
            // by RTTI), so caption = the full object's base+0x04 = control-0x94. This
            // is only handled when that secondary base really points at the known
            // GameRadioButton vtable -- that is an object type check, not a cell
            // identity check (identity comes from the (nation, category) decoded
            // above).
            if (self.m_host_base != 0 &&
                reinterpret_cast<uintptr_t>(vt) ==
                    self.m_host_base + (0x00B973C4u - 0x00400000u)) {
                self.ApplyCategoryTabCaption(nation, category,
                                             static_cast<char*>(control) - 0x94);
            }
            bool is_bs_cell = false;
            uint32_t bs_slot = nation;
            ResolvePackCellContext(nation, is_bs_cell, bs_slot);
            bool hide = false;
            if (is_bs_cell) {
                hide = !self.CategoryTabWantedForPack(bs_slot, category);
            } else if (self.IsQBManualPurchaseActive()) {
                const uint32_t native_mask = *reinterpret_cast<volatile uint32_t*>(mask_cell_va);
                if (native_mask == 0u &&
                    (((s_cmbs_declared_category_mask[nation] >> category) & 1u) != 0u)) {
                    hide = true;
                }
            }
            const unsigned want = hide ? 0u : 1u;
            if (*reinterpret_cast<unsigned char*>(static_cast<char*>(control) + 0x1eu) != want) {
                typedef void (__thiscall *FnSetVisible)(void*, int);
                reinterpret_cast<FnSetVisible>(vt[0])(control, static_cast<int>(want));
            }
        }
    }
    return value;
}

void EditorSelector::ApplyCategoryTabCaption(uint32_t nation, uint32_t category,
                                             void* caption_str) const {
    if (!caption_str || nation >= 8u || category < 1u || category > 15u) return;
    if (m_host_base == 0) return;
    // Take a view of the current bytes first (no copy): the factory FUN_00584470
    // calls FUN_00587580 only after the control exists, so before this class first
    // writes a caption for a cell, what is read here is always the host original.
    HostStringView current;
    if (!ViewHostStdString(caption_str, current)) return;
    // The source caption this cell wants to write now (present only under BlackSea
    // and only when the cell declares exactly one source caption).
    const char* desired = nullptr;
    bool is_bs_cell = false;
    uint32_t bs_slot = nation;
    ResolvePackCellContext(nation, is_bs_cell, bs_slot);
    if (is_bs_cell) {
        desired = GetCMBSCategoryTabSourceTitle(bs_slot, category);
    }
    const size_t desired_len = (desired != nullptr) ? strlen(desired) : 0;
    CategoryTabNativeText& native = s_category_tab_native_text[nation][category - 1];
    // Decide ownership before any write: this class owns a cell only if it really
    // wrote the source caption there.
    //   1) a different object (caption_str changed) -> the old control's original
    //      text means nothing for the new control, so drop it;
    //   2) same object but the current text is not what this class wrote -> the host
    //      owns or rewrote it, so drop the stale baseline.
    // This is the only identity comparison that does not dereference the old
    // pointer (address only); control generations are never guessed.
    if (native.saved &&
        (native.captioned != caption_str ||
         !SameBytes(current.bytes, current.len,
                    native.written.data(), native.written.size()))) {
        native.saved = false;
        native.text.clear();
        native.written.clear();
        native.captioned = nullptr;
    }
    // Match the host's own ABI: ECX = target string, (ptr, len) on the stack,
    // RET 0x8. The host copies the bytes itself (0x004515FB..0x0045160D), so the
    // buffer passed here may go out of scope immediately.
    typedef void* (__thiscall *FnStringAssign)(void*, const void*, size_t);
    const auto assign = [this, caption_str](const char* bytes, size_t len) {
        FnStringAssign fnAssign =
            reinterpret_cast<FnStringAssign>(m_host_base + 0x00051570);
        fnAssign(caption_str, len == 0 ? "" : bytes, len);
    };
    if (desired != nullptr) {
        // Already the wanted source caption: keep the state if this class owned the
        // cell before, otherwise record no original text at all.
        if (SameBytes(current.bytes, current.len, desired, desired_len)) return;
        // An overwrite is really needed: the baseline must come from this call's
        // current bytes (before the overwrite), so a later switch back restores the
        // host's caption at this moment rather than an older cached one.
        if (!native.saved) {
            native.text.assign(current.bytes, current.len);
            native.captioned = caption_str;
            native.saved = true;
        }
        native.written.assign(desired, desired_len);
        assign(desired, desired_len);
        return;
    }
    // This cell has no source caption (host_row / not BlackSea): if it was never
    // overwritten, write nothing and cache nothing.
    if (!native.saved) return;
    // The ownership check already proved same object and same bytes, so restore the
    // host original directly; after a normal restore the state is cleared so the
    // next overwrite captures a fresh baseline.
    assign(native.text.data(), native.text.size());
    native.saved = false;
    native.text.clear();
    native.written.clear();
    native.captioned = nullptr;
}

void EditorSelector::RefreshCMBSCategoryTabs() {
    uintptr_t editor = GetUnitEditor();
    if (!editor || !m_host_base) return;
    // FUN_00587580: check availability nation by nation and, for every tab that
    // exists, call vtable[+4] to write the availability flag. It only reads this
    // class's grids, creates/deletes no control, and may be re-entered inside a
    // state-apply function.
    // It must also be called under Native: an imported tab's flag has to be written
    // back as 0 (hidden) to match the native appearance; with no imported tabs this
    // function is equivalent to the call the host itself makes at the end of
    // creation.
    typedef void (__thiscall *FnApplyCategoryTabFlags)(void*);
    FnApplyCategoryTabFlags fn = reinterpret_cast<FnApplyCategoryTabFlags>(m_host_base + 0x00187580u);
    fn(reinterpret_cast<void*>(editor));
}

// Free a TOENode tree (the host's native deleting destructor FUN_0056eb20 already
// recursively destroys every child in post-order and releases the memory)
static void FreeTOENodeTree(void* node) {
    if (!node) return;
    UnregisterAioToeTree(node);
    // Note: TOENode's native vtable destructor FUN_0056eb20 (vtable[0]) already
    // contains the full child traversal as a virtual delete:
    //   do { (**(code **)**(iVar1 - 4))(1); ... } while (begin != end);
    // and it calls vector::_Tidy to free the +0x30 buffer and the +0x128 object
    // itself. Recursively walking +0x30 again from outside is strictly forbidden,
    // because it would double-free every child node (Double Free)!
    void** vtable = *reinterpret_cast<void***>(node);
    if (vtable && vtable[0]) {
        typedef void* (__thiscall *FnDelete)(void*, char);
        FnDelete fnDel = reinterpret_cast<FnDelete>(vtable[0]);
        fnDel(node, 1);
    }
}

// ============================================================================
// Purchase catalog: the editor-side consumer of data/purchase_entries.json
//
// One entry = one native (side, category) listing; the same source_unit_id may
// appear in several entries, and they are parallel listings of one unit under
// different purchase tabs, not two identities. Landing resolution rules:
//   * host_row      -> (editor nation for that side, host_category_row)
//   * aio_category  -> (nation, row): the row is the first row with row[0] == 0 in
//                     the host's **live** branch-flag table (0x00C61EB4, branch
//                     stride 0x304, row stride 0x24), skipping rows already taken
//                     by this nation's host_row entries and rows already assigned
//                     to another AIO category; when there is no such row the entry
//                     is not resolved (never falls back to row 1).
// A row with mask == 0 gets no native tab, so this class's tab gate supplies the
// content; it never takes a native tab cell with mask == 2 and never takes a
// QB-only cell with mask == 1.
// ============================================================================
constexpr uint32_t kHostBranchFlagRva = 0x00861EB4u;
constexpr uint32_t kHostBranchStride = 0x304u;
constexpr uint32_t kHostCategoryStride = 0x24u;
constexpr uint32_t kHostCategoryRows = 15u;
constexpr uint32_t kToeNodeSize = 0x128u;
constexpr uint32_t kToeCopyCtorRva = 0x003231E0u;   // FUN_007231E0 (__thiscall dst,src,parent RET 8)
constexpr uint32_t kVecInsertRva = 0x000BB1A0u;     // std::vector<TOENode*>::insert

uint32_t EditorSelector::AIOEditorNationForSourceSide(uint32_t source_side) {
    // Consistent with the existing HK-13 injection convention: 0 = US (blue slot 0),
    // 1 = Russia (red slot 1), 2 = Ukraine (blue slot 3). This is the AIO-side
    // editor grid slot convention, not a host branch identity.
    if (source_side == 1u) return 1u;
    if (source_side == 2u) return 3u;
    return 0u;
}

static uint32_t ReadHostCategoryMask(uintptr_t host_base, uint32_t nation, uint32_t category) {
    if (!host_base || nation >= 8u || category < 1u || category > kHostCategoryRows) return 0xFFFFFFFFu;
    const uintptr_t cell = host_base + kHostBranchFlagRva +
                           static_cast<uintptr_t>(nation) * kHostBranchStride +
                           static_cast<uintptr_t>(category) * kHostCategoryStride;
    return *reinterpret_cast<volatile uint32_t*>(cell);
}

void EditorSelector::ResetAIOPurchaseCatalog() {
    m_aio_categories.clear();
    m_aio_entries.clear();
    for (uint32_t n = 0; n < 8u; ++n) m_catalog_covered_cells[n] = 0u;
    m_aio_catalog_resolved = false;
    m_aio_cells_reconciled = false;
}

const EditorSelector::AioCategoryRecord* EditorSelector::FindAioCategory(
        const char* pack_scope, uint32_t aio_category_id, uint32_t source_side) const {
    const char* scope = pack_scope ? pack_scope : "";
    // A record without pack identity can never match a runtime row: identity is
    // (pack_scope, id, side).
    if (!*scope) return nullptr;
    for (const auto& record : m_aio_categories) {
        if (record.aio_category_id == aio_category_id && record.source_side == source_side &&
            record.pack_scope == scope) {
            return &record;
        }
    }
    return nullptr;
}

EditorSelector::AioEntryRecord* EditorSelector::FindAioEntry(
        const char* pack_scope, uint32_t source_unit_id, uint32_t source_side,
        uint32_t source_category_row) {
    const char* scope = pack_scope ? pack_scope : "";
    if (!*scope) return nullptr;
    for (auto& record : m_aio_entries) {
        if (record.source_unit_id == source_unit_id &&
            record.source_side == source_side &&
            record.source_category_row == source_category_row &&
            record.pack_scope == scope) {
            return &record;
        }
    }
    return nullptr;
}

bool EditorSelector::RegisterAIOCategory(uint32_t aio_category_id, const char* pack_scope,
                                         const char* pack_title,
                                         uint32_t source_side,
                                         uint32_t source_category_row, const char* title,
                                         uint32_t host_name_index) {
    if (aio_category_id == 0 || !title || !*title) return false;
    // A category with no pack identity can never match a runtime row; registering
    // it would only produce an unresolvable record.
    if (!pack_scope || !*pack_scope) {
        AIO_LOG_ERROR("[PurchaseCatalog] AIO category %u was registered without a pack scope; "
                      "it cannot be matched to any formation and is refused", aio_category_id);
        return false;
    }
    if (source_side > 2u) {
        AIO_LOG_ERROR("[PurchaseCatalog] AIO category %u declares source side %u outside 0..2",
                      aio_category_id, source_side);
        return false;
    }
    for (auto& record : m_aio_categories) {
        if (record.aio_category_id != aio_category_id) continue;
        if (record.pack_scope != pack_scope) continue;
        // A category id inside one pack has exactly one identity: (pack_scope, id) is
        // unique, and its side and source row are part of the declaration.
        // Re-declaring the same id for another side / another row would turn the
        // resolution key (pack_scope, id, side) or the landing choice into "take the
        // first item", so both declarations are refused here.
        if (record.source_side != source_side) {
            AIO_LOG_ERROR("[PurchaseCatalog] AIO category %u of pack '%s' is declared for source "
                          "side %u and then for side %u; one pack may declare a category id "
                          "for exactly one side, so both declarations are refused",
                          aio_category_id, pack_scope, record.source_side, source_side);
            return false;
        }
        if (record.source_category_row != source_category_row) {
            AIO_LOG_ERROR("[PurchaseCatalog] AIO category %u of pack '%s' is declared at source "
                          "row %u and then at row %u; one pack may declare a category id "
                          "exactly once, so both declarations are refused",
                          aio_category_id, pack_scope, record.source_category_row,
                          source_category_row);
            return false;
        }
        record.title = title;
        record.host_name_index = host_name_index;
        record.pack_title = pack_title ? pack_title : "";
        record.nation = AIOEditorNationForSourceSide(source_side);
        m_aio_catalog_resolved = false;
        return true;
    }
    AioCategoryRecord record;
    record.aio_category_id = aio_category_id;
    record.pack_scope = pack_scope;
    record.pack_title = pack_title ? pack_title : "";
    record.source_side = source_side;
    record.source_category_row = source_category_row;
    record.host_name_index = host_name_index;
    record.title = title;
    record.nation = AIOEditorNationForSourceSide(source_side);
    m_aio_categories.push_back(record);
    m_aio_catalog_resolved = false;
    return true;
}

bool EditorSelector::RegisterAIOEntry(uint32_t source_unit_id, const char* pack_scope,
                                      const char* source_title,
                                      uint32_t source_side, uint32_t source_category_row,
                                      int host_kind, uint32_t host_category_row,
                                      uint32_t aio_category_id, bool consumable,
                                      uint32_t source_token,
                                      const char* source_category_name,
                                      bool membership_inherited,
                                      ListingAvailabilityState availability_state,
                                      const std::vector<AvailabilityRecord>& availability_records) {
    if (source_unit_id == 0) return false;
    if (host_kind < 0 || host_kind > 2) return false;
    if (!pack_scope || !*pack_scope) {
        AIO_LOG_ERROR("[PurchaseCatalog] unit %u was registered without a pack scope; it "
                      "cannot be joined to any formation row and is refused", source_unit_id);
        return false;
    }
    if (host_kind == 0 && (host_category_row < 1u || host_category_row > kHostCategoryRows)) {
        AIO_LOG_ERROR("[PurchaseCatalog] unit %u host_row declares row %u outside 1..15",
                      source_unit_id, host_category_row);
        return false;
    }
    if (host_kind == 1 && aio_category_id == 0) return false;
    AioEntryRecord* existing = FindAioEntry(pack_scope, source_unit_id, source_side,
                                            source_category_row);
    AioEntryRecord* record = existing;
    if (!record) {
        m_aio_entries.push_back(AioEntryRecord{});
        record = &m_aio_entries.back();
    }
    record->source_unit_id = source_unit_id;
    record->pack_scope = pack_scope;
    record->pack_title = source_title ? source_title : "";
    // The source category name is stored as a copy (std::string), never as a
    // pointer into the caller's buffer: the loader's strings live only for the
    // duration of the sync, while the catalog outlives it.
    record->source_category_name =
        (source_category_name && *source_category_name) ? source_category_name : "";
    record->source_side = source_side;
    record->source_category_row = source_category_row;
    record->host_kind = host_kind;
    record->host_category_row = host_category_row;
    record->aio_category_id = aio_category_id;
    record->consumable = consumable;
    record->membership_inherited = membership_inherited;
    record->availability_state = availability_state;
    record->availability_records = availability_records;
    // An unresolved entry produces no listing landing and never falls back to any
    // default cell.
    record->nation = AIOEditorNationForSourceSide(source_side);
    record->cell = 0;
    // One formation inside one pack may carry only one stable token: a conflict
    // means the producer wrote two sets of identity, so the whole group keeps no
    // token (never pick one of them) and stays unplaceable.
    if (source_token != 0) {
        for (const auto& other : m_aio_entries) {
            if (&other == record) continue;
            if (other.pack_scope != record->pack_scope ||
                other.source_unit_id != source_unit_id) continue;
            if (other.source_token != 0 && other.source_token != source_token) {
                AIO_LOG_ERROR("[PurchaseCatalog] unit %u of pack '%s' declares two source "
                              "tokens (%u, %u); the listing keeps no token instead of "
                              "picking one", source_unit_id, record->pack_scope.c_str(),
                              other.source_token, source_token);
                for (auto& each : m_aio_entries) {
                    if (each.pack_scope == record->pack_scope &&
                        each.source_unit_id == source_unit_id) {
                        each.source_token = 0;
                    }
                }
                record->source_token = 0;
                m_aio_catalog_resolved = false;
                return false;
            }
        }
    }
    record->source_token = source_token;
    m_aio_catalog_resolved = false;
    return true;
}

// ---------------------------------------------------------------------------
// Records retained by the loader -> editor catalog
//
// The loader's PurchaseEntryRecord is the complete identity written by one
// producer run: the installed pack identity `pack_scope` (= manifest.pack_scope,
// the mounted directory), the resource title `source_title` and the stable
// formation token (the source-persistent u16, e.g. 2863) are all retained with
// the record; source_unit_id is only the source row id.
// The join key is `(pack_scope, source_token)`; a title can be shared by several
// packs, so it is display/diagnostic only.
// This function only registers: it re-reads no pack's data/purchase_entries.json,
// never searches for the "first document" by id, and never falls back to the same
// row / row 1.
// The landing (nation, cell) is resolved by Finalize against the **live** host mask
// table; that step needs the host_base supplied by EditorSelector::Init, so
// registration only happens here and resolution is deferred to first real
// consumption (tab gate / Reconcile).
// ---------------------------------------------------------------------------
bool EditorSelector::SyncAIOPurchaseCatalogFromLoader() {
    ResetAIOPurchaseCatalog();
    PakLoader& loader = PakLoader::Instance();
    const auto& categories = loader.GetPurchaseCategories();
    const auto& entries = loader.GetPurchaseEntries();
    if (categories.empty() && entries.empty()) return false;

    uint32_t registered_categories = 0;
    for (const auto& category : categories) {
        if (RegisterAIOCategory(category.aio_category_id, category.pack_scope.c_str(),
                                category.source_title.c_str(),
                                category.source_side, category.source_category_row,
                                category.title.c_str(), category.host_name_index)) {
            ++registered_categories;
        }
    }

    uint32_t registered_entries = 0;
    uint32_t with_token = 0;
    uint32_t untokenized = 0;
    uint32_t blocked = 0;
    for (const auto& entry : entries) {
        int host_kind = 2;
        if (entry.host_kind == "host_row") host_kind = 0;
        else if (entry.host_kind == "aio_category") host_kind = 1;
        const uint32_t token = entry.has_source_token ? entry.source_token : 0;
        if (!RegisterAIOEntry(entry.source_unit_id, entry.pack_scope.c_str(),
                              entry.source_title.c_str(),
                              entry.source_side, entry.source_category_row, host_kind,
                              entry.host_category_row, entry.aio_category_id,
                              entry.consumable, token,
                              entry.source_category_name.c_str(),
                              entry.membership_inherited, entry.availability_state,
                              entry.availability_records)) {
            continue;
        }
        ++registered_entries;
        if (!entry.consumable) ++blocked;
        else if (token != 0) ++with_token;
        else ++untokenized;
    }
    AIO_LOG_INFO("[PurchaseCatalog] loader sync: %u categor(ies), %u listing(s) registered, "
                 "%u consumable listing(s) carry a stable source token, %u blocked listing(s); "
                 "%u consumable listing(s) have no token and stay unplaceable (never guessed)",
                 registered_categories, registered_entries, with_token, blocked, untokenized);
    if (untokenized != 0) {
        AIO_LOG_ERROR("[PurchaseCatalog] %u consumable listing(s) carry no stable source "
                      "token; the loader refuses such a document, so this set is inconsistent "
                      "and no listing is matched by id", untokenized);
    }
    LogAIOPurchaseCatalog();
    return registered_entries != 0 || registered_categories != 0;
}

bool EditorSelector::FinalizeAIOPurchaseCatalog() {
    if (m_aio_catalog_resolved) return true;
    // The carrier cell comes from the live host mask table; without a host_base the
    // resolution cannot happen, but it must also not be cached as "resolved" --
    // that would give every consumer after Init a permanently unresolved catalog.
    if (!m_host_base) return false;
    const uintptr_t host_base = m_host_base;
    // Rows already taken per nation: the host rows taken by host_row entries
    // (consumable or not, they are that nation's native/established landings), plus
    // rows already assigned to AIO categories.
    bool used[8][16] = {};
    for (const auto& entry : m_aio_entries) {
        if (entry.host_kind != 0) continue;
        if (entry.nation >= 8u || entry.host_category_row < 1u ||
            entry.host_category_row >= 16u) continue;
        used[entry.nation][entry.host_category_row] = true;
    }
    // AIO categories are assigned in a stable (nation, id) order so that loading the
    // same pack repeatedly yields identical landings.
    for (uint32_t nation = 0; nation < 8u; ++nation) {
        for (size_t i = 0; i < m_aio_categories.size(); ++i) {
            AioCategoryRecord& category = m_aio_categories[i];
            if (category.nation != nation) continue;
            category.resolved = false;
            category.cell = 0;
            for (uint32_t row = 1; row <= kHostCategoryRows; ++row) {
                if (used[nation][row]) continue;
                if (ReadHostCategoryMask(host_base, nation, row) != 0u) continue;
                used[nation][row] = true;
                category.cell = row;
                category.resolved = true;
                AIO_LOG_INFO("[PurchaseCatalog] AIO category %u '%s' (source %u:%u) -> editor "
                             "cell nation %u row %u (live row[0] mask 0, not a native tab)",
                             category.aio_category_id, category.title.c_str(),
                             category.source_side, category.source_category_row,
                             nation, row);
                break;
            }
            if (!category.resolved) {
                AIO_LOG_ERROR("[PurchaseCatalog] AIO category %u '%s' has no free editor cell "
                              "in nation %u: every row 1..15 is a native tab, a QB-only cell or "
                              "already claimed by another listing. It is not defaulted to row 1",
                              category.aio_category_id, category.title.c_str(), nation);
            }
        }
    }
    uint32_t unresolved = 0;
    for (auto& entry : m_aio_entries) {
        entry.cell = 0;
        if (!entry.consumable) continue;
        if (entry.host_kind == 0) {
            entry.cell = entry.host_category_row;
        } else if (entry.host_kind == 1) {
            // It may land only on a category this **pack** declares:
            // (pack_scope, aio_category_id, source_side) is the identity, so another
            // pack declaring the same id, or this pack declaring the same id on the
            // other side, does not let this listing use that landing.
            const AioCategoryRecord* category =
                FindAioCategory(entry.pack_scope.c_str(), entry.aio_category_id,
                                entry.source_side);
            if (category && category->resolved && category->nation == entry.nation) {
                entry.cell = category->cell;
            }
        }
        if (entry.cell == 0) ++unresolved;
    }
    // The covered bitmap takes only consumable entries with a resolved landing: it
    // answers "this pack declared content in this cell" and looks at neither the
    // host mask nor whether a control exists yet. Blocked / unplaced entries do not
    // enter the bitmap -- they have no publishable content and must not light up a
    // host category tab.
    for (uint32_t n = 0; n < 8u; ++n) m_catalog_covered_cells[n] = 0u;
    for (const auto& entry : m_aio_entries) {
        if (!entry.consumable || entry.cell == 0) continue;
        if (entry.nation >= 8u || entry.cell >= 16u) continue;
        m_catalog_covered_cells[entry.nation] |= (1u << entry.cell);
    }
    m_aio_catalog_resolved = true;
    AIO_LOG_INFO("[PurchaseCatalog] resolved %zu listing(s) over %zu unit id(s); %u listing(s) "
                 "without a cell (reported, never defaulted)",
                 m_aio_entries.size(),
                 [this]() {
                     std::vector<uint32_t> ids;
                     for (const auto& entry : m_aio_entries) {
                         bool seen = false;
                         for (uint32_t id : ids) if (id == entry.source_unit_id) { seen = true; break; }
                         if (!seen) ids.push_back(entry.source_unit_id);
                     }
                     return ids.size();
                 }(),
                 unresolved);
    return unresolved == 0;
}

bool EditorSelector::ResolveAIOCategoryCellForPack(const char* pack_scope,
                                                   uint32_t aio_category_id,
                                                   uint32_t source_side, uint32_t& nation,
                                                   uint32_t& category) const {
    EditorSelector& self = const_cast<EditorSelector&>(*this);
    const char* scope = pack_scope ? pack_scope : "";
    // No pack identity = it cannot be determined which pack's category this formation
    // should land on. Return false and the caller must withhold; never degrade to
    // "any pack with the same id" or to a host-row default cell.
    if (!*scope || aio_category_id == 0) return false;
    if (!self.m_aio_catalog_resolved) self.FinalizeAIOPurchaseCatalog();
    for (const auto& record : m_aio_categories) {
        if (record.aio_category_id != aio_category_id) continue;
        if (record.source_side != source_side) continue;
        if (record.pack_scope != scope) continue;
        if (!record.resolved) return false;
        nation = record.nation;
        category = record.cell;
        return true;
    }
    return false;
}

const char* EditorSelector::GetAIOCategoryTitle(uint32_t nation, uint32_t category) const {
    EditorSelector& self = const_cast<EditorSelector&>(*this);
    if (!self.m_aio_catalog_resolved) self.FinalizeAIOPurchaseCatalog();
    for (const auto& record : m_aio_categories) {
        if (record.resolved && record.nation == nation && record.cell == category) {
            return record.title.c_str();
        }
    }
    return nullptr;
}

// Host Name getter: FUN_006DE630. The protocol is established by read-only
// decompilation (see B13 topic §1.8):
//   ECX = *(*(host_base + 0x00A54A94) + 0x110)   // two dereferences
//   stack args (key: std::string*, ordinal: int, mode: char), pushed right to left
//   key must be a live std::string whose content is "name" (the host builds it with
//   sub_451570 itself)
//   mode 0: when the entry's +0x18 flag is set, return +0x1C (the language-tag
//           slot), otherwise return +0x00; mode != 0 always returns +0x00, and the
//           base slot is written only for untagged rows, so an all-tagged block is
//           empty.
//   return: a borrowed MSVC x86 std::string* (+0x10 size, +0x14 capacity), valid
//           until the section is rebuilt; the caller must take the text immediately
//           and must not free it.
// This implementation always uses mode 0, the only branch a native call site uses
// and the only one that yields the language-tagged text.
const char* EditorSelector::LocalizedHostNameByOrdinal(uint32_t host_name_index) const {
    if (!m_host_base || host_name_index == 0 || host_name_index > 0x7FFFFFFFu) return nullptr;
    // Nothing is guessed while the managing object is not ready: return nullptr and
    // let the caller fall back and report.
    const uintptr_t holder = *reinterpret_cast<const uintptr_t*>(m_host_base + 0x00A54A94u);
    if (!holder) return nullptr;
    const uintptr_t section = *reinterpret_cast<const uintptr_t*>(holder + 0x110u);
    if (!section) return nullptr;
    // key: a std::string shaped exactly like the host's. Initial SSO state =
    // empty string / capacity 0xF, then "name" is written with the host's own assign
    // (0x00051570, ECX = target, (ptr,len) on the stack).
    struct HostStdString {
        char buffer[16];
        uint32_t size;
        uint32_t capacity;
    };
    HostStdString key;
    key.size = 0;
    key.capacity = 0x0Fu;
    key.buffer[0] = '\0';
    typedef void* (__thiscall *FnStringAssign)(void*, const void*, size_t);
    typedef void* (__thiscall *FnNameLookup)(void*, void*, int, char);
    FnStringAssign fnAssign = reinterpret_cast<FnStringAssign>(m_host_base + 0x00051570u);
    FnNameLookup fnLookup = reinterpret_cast<FnNameLookup>(m_host_base + 0x002DE630u);
    fnAssign(&key, "name", 4);
    const void* row = fnLookup(reinterpret_cast<void*>(section), &key,
                               static_cast<int>(host_name_index), 0);
    if (!row) return nullptr;
    // Read the borrowed object immediately: the row pointer is not saved and its
    // lifetime is not extended.
    const uint32_t size = *reinterpret_cast<const uint32_t*>(
        reinterpret_cast<const char*>(row) + 0x10u);
    const uint32_t capacity = *reinterpret_cast<const uint32_t*>(
        reinterpret_cast<const char*>(row) + 0x14u);
    if (size == 0 || size > 0x1000u) return nullptr;
    const char* data = (capacity >= 0x10u)
                           ? *reinterpret_cast<const char* const*>(row)
                           : reinterpret_cast<const char*>(row);
    if (!data || data[0] == '\0') return nullptr;
    return data;
}

// Report "the fallback does not count as localization" once per (nation, cell).
// Same shape as s_category_tab_native_text: a file-level static table, so no new
// member is added and the ABI is unchanged.
static bool s_category_tab_fallback_warned[8][16] = {};

// The tab text this pack declares for that cell. Only AIO-created tabs have a value:
//   * host_row cell: returns nullptr. The host factory (FUN_00584470) computes a
//     native tab's caption from the same caption table and already localizes it per
//     language; overriding it from the pack would only display internal keys under
//     de/fr/es/it/pl, so it no longer falls back to entry.source_category_name here.
//   * AIO-created cell: when host_name_index is nonzero, take the current-language
//     text through the host Name getter (mode 0); when the ordinal is missing / the
//     managing object is not ready / the text is empty, fall back to the ASCII title
//     and WARN once. That fallback **does not count as successful localization** and
//     is exposed by both the log and the pack report.
const char* EditorSelector::GetCMBSCategoryTabSourceTitle(uint32_t nation,
                                                         uint32_t category) const {
    if (nation >= 8u || category < 1u || category > 15u) return nullptr;
    EditorSelector& self = const_cast<EditorSelector&>(*this);
    if (!self.m_aio_catalog_resolved) self.FinalizeAIOPurchaseCatalog();
    for (const auto& record : m_aio_categories) {
        if (!record.resolved || record.nation != nation || record.cell != category) continue;
        const char* localized = nullptr;
        const char* reason = nullptr;
        if (record.host_name_index == 0) {
            reason = "the pack declared no host_name_index";
        } else {
            localized = LocalizedHostNameByOrdinal(record.host_name_index);
            if (localized == nullptr) reason = "the host Name lookup returned no text";
        }
        if (localized == nullptr && reason != nullptr &&
            !s_category_tab_fallback_warned[nation][category]) {
            s_category_tab_fallback_warned[nation][category] = true;
            AIO_LOG_WARN("[PurchaseCatalog] AIO category %u at nation %u row %u shows its ASCII "
                         "title '%s' because %s; this is a reported gap, not localized text",
                         record.aio_category_id, nation, category, record.title.c_str(), reason);
        }
        return (localized != nullptr) ? localized
                                      : (record.title.empty() ? nullptr : record.title.c_str());
    }
    // host_row cell: keep the localized caption the host factory already wrote.
    return nullptr;
}

uint32_t EditorSelector::GetAIOEntryCells(uint32_t source_unit_id, const char* pack_scope,
                                          AIOPurchaseEntryCell* out, uint32_t cap) const {
    EditorSelector& self = const_cast<EditorSelector&>(*this);
    if (!self.m_aio_catalog_resolved) self.FinalizeAIOPurchaseCatalog();
    uint32_t count = 0;
    const char* scope = pack_scope ? pack_scope : "";
    // A query without pack identity returns no landing: the same unit id in
    // different packs is a different listing.
    if (!*scope) return 0;
    for (const auto& entry : m_aio_entries) {
        if (entry.source_unit_id != source_unit_id) continue;
        if (entry.pack_scope != scope) continue;
        if (!entry.consumable || entry.cell == 0) continue;
        bool duplicate = false;
        for (uint32_t i = 0; i < count; ++i) {
            if (out[i].nation == entry.nation && out[i].category == entry.cell) {
                duplicate = true;
                break;
            }
        }
        if (duplicate) continue;
        if (out && count < cap) {
            out[count].source_unit_id = entry.source_unit_id;
            // The resource title for display still travels with the record; the match key
            // is pack_scope.
            out[count].source_title = entry.pack_title.c_str();
            out[count].nation = entry.nation;
            out[count].category = entry.cell;
            out[count].consumable = entry.consumable;
        }
        ++count;
    }
    return count;
}

uint32_t EditorSelector::GetAIOCatalogEntryCount() const { return (uint32_t)m_aio_entries.size(); }
uint32_t EditorSelector::GetAIOCatalogCategoryCount() const { return (uint32_t)m_aio_categories.size(); }

uint32_t EditorSelector::GetAIOCatalogResolvedCellCount() const {
    uint32_t count = 0;
    for (const auto& entry : m_aio_entries) {
        if (entry.consumable && entry.cell != 0) ++count;
    }
    return count;
}

void EditorSelector::LogAIOPurchaseCatalog() const {
    AIO_LOG_INFO("[PurchaseCatalog] %u listing(s), %u AIO categor(ies), %u resolved cell(s), "
                 "reconciled=%d",
                 GetAIOCatalogEntryCount(), GetAIOCatalogCategoryCount(),
                 GetAIOCatalogResolvedCellCount(), (int)m_aio_cells_reconciled);
}

// ----------------------------------------------------------------------------
// HK-13 (hooks.cpp) pushes each root node into the (nation, category) that
// sf->nation maps to. That is a single-cell projection; this function
// **redistributes the grid by the purchase catalog**, so one entry becomes one
// listing cell while the unit identity still has exactly one object:
//   * the unit has real cells in the catalog -> the root node pointer appears once
//     in each cell (the same pointer, identity not copied; the native Clear already
//     frees by pointer with de-duplication);
//   * the unit has a catalog record but no listable cell (all blocked) -> remove it
//     from the grid and release it;
//   * the unit has no catalog record -> keep the HK-13 landing unchanged (old pack /
//     no purchases document).
// A non-root node (node+0x2C != 0) is never moved. Idempotent: rerun after
// ClearCMBSPurchaseTree.
// ----------------------------------------------------------------------------
static uint32_t NodeFormationId(const void* node) {
    const uint8_t* n = reinterpret_cast<const uint8_t*>(node);
    return *reinterpret_cast<const uint32_t*>(n + 0x0C);
}

static bool NodeIsRootFormation(const void* node) {
    const uint8_t* n = reinterpret_cast<const uint8_t*>(node);
    return *reinterpret_cast<const uint32_t*>(n + 0x2C) == 0u &&
           *reinterpret_cast<const uint32_t*>(n + 0x08) == 2u;
}

// Push one root node into one cell of this class's grid. The host vector's
// begin/end/cap words are layout-compatible with std::vector, and when it is full
// the host's own insert (FUN_004BB1A0) is used, the same path as HK-13.
static void AppendToeRootVector(uintptr_t host_base, StdVectorTOE& vec, void* node) {
    if (!node || !host_base) return;
    if (vec.last != vec.end) {
        *reinterpret_cast<void**>(vec.last) = node;
        vec.last += 4;
        return;
    }
    typedef void* (__thiscall *FnVecInsert)(void*, void*, void**);
    FnVecInsert insert = reinterpret_cast<FnVecInsert>(host_base + 0x000BB1A0u);
    if (!insert) return;
    void* slot = node;
    void** p_slot = &slot;
    insert(reinterpret_cast<void*>(&vec), reinterpret_cast<void*>(vec.last), p_slot);
}

void EditorSelector::ReconcileAIOEntryCells() {
    if (m_aio_cells_reconciled) return;
    if (m_aio_entries.empty()) {
        m_aio_cells_reconciled = true;
        return;
    }
    // The carrier cells are assigned from the **live** host mask table, so the layout
    // cannot happen before EditorSelector::Init supplies host_base. Until then the
    // grid stays the HK-13 single-cell projection as-is and is retried later.
    if (!m_host_base) return;
    FinalizeAIOPurchaseCatalog();

    // virtual_slot -> (pack_scope, source_token, editor nation). The grid node's +0x0C
    // is ShadowFormation::virtual_slot_index; a catalog record's source_unit_id is the
    // source row id, which lives in a different domain, so identity connects only
    // through (pack_scope, token) -- a resource title may be shared by several packs,
    // and joining by title would credit another pack's listing to this formation. The
    // nation is fetched as well so a landing must agree with the formation's own side.
    const auto& formations = ShadowTable::Instance().records();
    auto lookup_unit = [&formations](uint32_t virtual_slot, const std::string*& scope,
                                     uint32_t& token, uint32_t& nation) -> bool {
        for (const ShadowFormation* sf : formations) {
            if (!sf || sf->virtual_slot_index != virtual_slot) continue;
            scope = &sf->pack_scope;
            token = sf->source_token;
            nation = AIOEditorNationForSourceSide(sf->nation);
            return true;
        }
        return false;
    };
    auto entry_matches = [](const AioEntryRecord& entry, const std::string& scope,
                            uint32_t token, uint32_t nation) -> bool {
        return entry.source_token != 0 && entry.source_token == token && entry.nation == nation &&
               !scope.empty() && entry.pack_scope == scope;
    };
    auto unit_has_entry = [this, &entry_matches](const std::string& scope, uint32_t token,
                                                 uint32_t nation) -> bool {
        for (const auto& entry : m_aio_entries) {
            if (entry_matches(entry, scope, token, nation)) return true;
        }
        return false;
    };

    // One root node = one allocation = one ownership. It may appear once in each of
    // several cells, but the plan table records it only once; declared cells are
    // de-duplicated through an 8x16 bitmap, so neither a repeated entry nor a
    // repeated existing landing can make the same pointer appear twice in one cell.
    struct NodePlan {
        void* node = nullptr;
        const std::string* scope = nullptr;
        uint32_t token = 0;
        uint32_t nation = 0;
        uint64_t cells[2] = {0, 0};
        bool listable = false;
    };
    std::vector<NodePlan> plans;
    auto plan_for = [&plans](void* node) -> NodePlan* {
        for (auto& plan : plans) {
            if (plan.node == node) return &plan;
        }
        return nullptr;
    };
    auto add_declared_cells = [this, &entry_matches](NodePlan& plan) {
        for (const auto& entry : m_aio_entries) {
            if (!entry_matches(entry, *plan.scope, plan.token, plan.nation)) continue;
            if (!entry.consumable || entry.cell == 0) continue;
            if (entry.nation >= 8u || entry.cell >= 16u) continue;
            const uint32_t bit = entry.nation * 16u + entry.cell;
            plan.cells[bit >> 6] |= (uint64_t{1} << (bit & 63u));
        }
        plan.listable = (plan.cells[0] | plan.cells[1]) != 0;
    };

    uint32_t relaid = 0;
    uint32_t shared = 0;
    uint32_t removed = 0;
    // 1. Detach the catalog-managed root nodes from **every** cell. The original
    //    implementation moved only nodes whose current cell was not a declared cell,
    //    so a node that started in one legal cell was never added to its other legal
    //    cells; here every node is detached first and then replayed wholesale from
    //    its declarations, so "already in a legal cell" and "not in one" take the
    //    same path.
    for (uint32_t n = 0; n < 8; ++n) {
        for (uint32_t c = 0; c < 16; ++c) {
            StdVectorTOE& vec = s_cmbs_purchase_tree[n][c];
            if (!vec.first || vec.last <= vec.first) continue;
            uint32_t* roots = reinterpret_cast<uint32_t*>(vec.first);
            const size_t count = (vec.last - vec.first) / sizeof(uint32_t);
            size_t keep = 0;
            for (size_t i = 0; i < count; ++i) {
                void* node = reinterpret_cast<void*>(roots[i]);
                const std::string* scope = nullptr;
                uint32_t token = 0;
                uint32_t nation = 0;
                if (!node || !NodeIsRootFormation(node) ||
                    !lookup_unit(NodeFormationId(node), scope, token, nation) ||
                    !unit_has_entry(*scope, token, nation)) {
                    roots[keep++] = roots[i];   // non-root / no catalog record: keep the HK-13 landing
                    continue;
                }
                if (!plan_for(node)) {
                    plans.push_back(NodePlan{});
                    NodePlan& plan = plans.back();
                    plan.node = node;
                    plan.scope = scope;
                    plan.token = token;
                    plan.nation = nation;
                    add_declared_cells(plan);
                }
                // The managed node is detached from this cell; it will appear once in each of
                // its own declared cells.
            }
            vec.last = vec.first + static_cast<uint32_t>(keep * sizeof(uint32_t));
            if (keep < count) {
                memset(roots + keep, 0, (count - keep) * sizeof(uint32_t));
            }
        }
    }
    // 2. Each cell uses the node itself; the remaining declared cells share the same
    //    pointer (identity is not copied). A unit that is entirely blocked is
    //    released here exactly once: the plan table is unique per pointer, so shared
    //    landings never destroy it twice.
    for (auto& plan : plans) {
        if (!plan.listable) {
            FreeTOENodeTree(plan.node);
            ++removed;
            continue;
        }
        bool first = true;
        for (uint32_t bit = 0; bit < 128u; ++bit) {
            if ((plan.cells[bit >> 6] & (uint64_t{1} << (bit & 63u))) == 0) continue;
            if (!first) ++shared;
            first = false;
            AppendToeRootVector(m_host_base,
                                s_cmbs_purchase_tree[bit / 16u][bit % 16u], plan.node);
        }
        ++relaid;
    }
    m_aio_cells_reconciled = true;
    AIO_LOG_INFO("[PurchaseCatalog] reconciled grid: %u root(s) laid out into every declared "
                 "cell, %u additional listing(s) share one node, %u blocked unit(s) removed "
                 "once", relaid, shared, removed);
}

void EditorSelector::ClearCMBSPurchaseTree() {
    // One root node may appear once in each of several cells (the same pointer, not a
    // copy). The grid owns it only once, so the unique pointers are collected first
    // and destroyed together: freeing cell by cell would destroy a shared root
    // several times (the native deleting destructor has no double-free protection).
    std::vector<void*> roots;
    for (uint32_t n = 0; n < 8; ++n) {
        for (uint32_t b = 0; b < 16; ++b) {
            uint32_t first = s_cmbs_purchase_tree[n][b].first;
            uint32_t last = s_cmbs_purchase_tree[n][b].last;
            if (first != 0 && last > first) {
                uint32_t* pArr = reinterpret_cast<uint32_t*>(first);
                const size_t count = (last - first) / sizeof(uint32_t);
                for (size_t i = 0; i < count; ++i) {
                    void* node = reinterpret_cast<void*>(pArr[i]);
                    if (!node) continue;
                    bool seen = false;
                    for (void* existing : roots) {
                        if (existing == node) { seen = true; break; }
                    }
                    if (!seen) roots.push_back(node);
                }
                // Zero the old element area after freeing: a rebuild may produce fewer roots than
                // the previous one (it continues when is_root changed or operator new
                // failed), and native consumers index this vector directly with persisted
                // UI row indexes and no bounds check (FUN_0057CC40 reads
                // *(begin + row*4)). Zeroing turns a stale index into a null entry
                // instead of a dangling pointer to a freed TOENode.
                memset(pArr, 0, count * sizeof(uint32_t));
            }
            s_cmbs_purchase_tree[n][b].last = s_cmbs_purchase_tree[n][b].first;
        }
    }
    // The global purchase tree's roots may be registered by some db as borrowed
    // published roots. Before these nodes are freed, the per-db borrowed-root
    // registration must be revoked: only the root reference is cleared and that db's
    // derived pool / work plan state is left untouched, so a later HK-POOL-04 can
    // only rebuild from that db's own data and never returns a pointer that is about
    // to be freed.
    DbPrivatePoolRegistry::Instance().RevokeBorrowedRoots();
    for (void* node : roots) FreeTOENodeTree(node);
    // The header comment promises "Clear undoes it": the next HK-13 grid build must
    // redistribute by the catalog again, otherwise the rebuild would return early on
    // the previous round's reconciled flag and stay at the single-cell projection.
    m_aio_cells_reconciled = false;
    // The purchase tree is cleared at the same point where the thread-local render
    // view/owner is invalidated; from here on the UI path must republish this round's
    // views.
    ClearCMBSTeamTree();
    ClearCMBSVehicleTree();
    Hooks::ResetRenderViewOwners();
}
} // namespace aio


// ============================================================================
// hooks tab patch entry points (C linkage; __cdecl)
// ============================================================================
extern "C" int aio_editor_tab_created(uint32_t mask_cell_va) {
    return aio::EditorSelector::CMBSCategoryTabCreated(mask_cell_va);
}

extern "C" int aio_editor_tab_present(uint32_t mask_cell_va, int native_mask) {
    return aio::EditorSelector::CMBSCategoryTabPresent(mask_cell_va, native_mask);
}

extern "C" int aio_qb_tab_created(uint32_t mask_cell_va) {
    return aio::EditorSelector::CMBSCategoryTabCreatedQB(mask_cell_va);
}

extern "C" int aio_qb_tab_present(uint32_t mask_cell_va, int native_mask) {
    return aio::EditorSelector::CMBSCategoryTabPresentQB(mask_cell_va, native_mask);
}

extern "C" int aio_editor_tab_active(uint32_t mask_cell_va, int native_flag) {
    return aio::EditorSelector::CMBSCategoryTabActive(mask_cell_va, native_flag);
}

extern "C" int aio_editor_tab_apply(uint32_t entry_va, int native_flag, void* control) {
    return aio::EditorSelector::CMBSCategoryTabApplied(entry_va, native_flag, control);
}
