// nvsp_caphook.dll - runs inside NVIDIA's capture processes.
//
// ShadowPlay refuses to record when Windows reports that a visible window is
// excluded from capture. Two independent checks produce that refusal:
//
//   1. USER32!GetWindowDisplayAffinity - NVIDIA's capture stack enumerates
//      visible windows, sees WDA_EXCLUDEFROMCAPTURE / WDA_MONITOR and reports
//      "A protected app is preventing desktop capture". The check is not
//      limited to one module or one process: the overlay UI, the capture
//      engine and the encoder host each import it. Every import in every
//      loaded module is patched, and every module loaded later is patched
//      through the loader notification.
//
//   2. DXGI Desktop Duplication - Windows sets
//      DXGI_OUTDUPL_FRAME_INFO.ProtectedContentMaskedOut on frames that touch
//      an excluded window. A recorder that treats it as DRM aborts mid-file.
//      A struct field cannot be patched through an import, so
//      IDXGIOutputDuplication::AcquireNextFrame is patched in the interface
//      vtable and the flag is cleared before the engine reads it.
//
// Reporting WDA_NONE and clearing ProtectedContentMaskedOut does not change
// what ends up in the recording: DWM already removed the window from every
// captured surface. The flags only say "something was masked out"; saying
// "nothing to worry about" keeps the recorder running and the window stays
// invisible in the file either way.
#include <windows.h>
#include <objbase.h>
#include <dxgi.h>
#include <dxgi1_2.h>
#include <d3d11.h>
#include <winternl.h>

#pragma comment(lib, "d3d11.lib")

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <cstdio>
#include <initializer_list>

#ifndef WDA_NONE
#define WDA_NONE 0x00000000
#endif
#ifndef WDA_MONITOR
#define WDA_MONITOR 0x00000001
#endif
#ifndef WDA_EXCLUDEFROMCAPTURE
#define WDA_EXCLUDEFROMCAPTURE 0x00000011
#endif

static_assert(offsetof(DXGI_OUTDUPL_FRAME_INFO, ProtectedContentMaskedOut) == 24,
              "DXGI_OUTDUPL_FRAME_INFO layout changed");

namespace {

// IDXGIOutputDuplication: IUnknown (0-2), IDXGIObject (3-6),
// GetDesc (7), AcquireNextFrame (8), ...
constexpr int kAcquireNextFrameSlot = 8;

// Offsets inside dxgi.dll for this Windows build. Both are verified before the
// patch is applied: the vtable entry must point at the expected function and
// the function prologue must match, so a dxgi update can never turn this into
// a wild write.
constexpr uintptr_t kDxgiVtableRva = 0xD3A48;
constexpr uintptr_t kAcquireNextFrameRva = 0x1C4C0;
constexpr unsigned char kAcquireNextFrameSignature[16] = {
    0x40, 0x53, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55,
    0x41, 0x56, 0x41, 0x57, 0x48, 0x81, 0xEC, 0x00,
};

struct CfgTargetInfo {
    ULONG_PTR Offset;
    ULONG_PTR Flags;
};

constexpr ULONG_PTR kCfgTargetValid = 0x1;
constexpr ULONG kDllNotificationLoaded = 1;
constexpr ULONG kDllNotificationUnloaded = 2;
constexpr int kMaxPatches = 96;

struct NvspUnicodeString {
    USHORT Length;
    USHORT MaximumLength;
    PWCH Buffer;
};

struct NvspDllNotificationData {
    ULONG Flags;
    const NvspUnicodeString* FullDllName;
    const NvspUnicodeString* BaseDllName;
    PVOID DllBase;
    ULONG SizeOfImage;
};

using GetWindowDisplayAffinityFn = BOOL(WINAPI*)(HWND, DWORD*);
using SetProcessValidCallTargetsFn = BOOL(WINAPI*)(HANDLE, PVOID, SIZE_T, ULONG,
                                                   CfgTargetInfo*);
using AcquireNextFrameFn = HRESULT(STDMETHODCALLTYPE*)(void*, UINT,
                                                       DXGI_OUTDUPL_FRAME_INFO*,
                                                       IDXGIResource**);
using NvspStatus = LONG;
using LdrDllNotificationFn = VOID(NTAPI*)(ULONG, const NvspDllNotificationData*, PVOID);
using LdrRegisterFn = NvspStatus(NTAPI*)(ULONG, LdrDllNotificationFn, PVOID, PVOID*);
using LdrUnregisterFn = NvspStatus(NTAPI*)(PVOID);

SRWLOCK g_lock = SRWLOCK_INIT;

struct AffinityPatch {
    void** slot;
    void* original;
};

AffinityPatch g_patches[kMaxPatches] = {};
int g_patch_count = 0;
int g_modules_patched = 0;

GetWindowDisplayAffinityFn g_real = nullptr;

uintptr_t* g_dxgi_vtable = nullptr;
void* g_dxgi_original = nullptr;
bool g_dxgi_verified = false;

HANDLE g_stop = nullptr;
HANDLE g_thread = nullptr;
PVOID g_ldr_cookie = nullptr;
LdrUnregisterFn g_ldr_unregister = nullptr;

volatile LONG g_calls = 0;
volatile LONG g_masked = 0;
volatile LONG g_logged = 0;
volatile LONG g_acquire_calls = 0;
volatile LONG g_acquire_cleared = 0;

void LogLine(const char* text) {
#ifdef NVSP_SILENT
    (void)text;
#else
    wchar_t path[MAX_PATH] = {};
    const DWORD length = GetEnvironmentVariableW(L"ProgramData", path, MAX_PATH);
    if (!length || length + 20 >= MAX_PATH) return;
    wcscat_s(path, L"\\nvsp\\caphook.log");

    HANDLE file = CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return;
    DWORD written = 0;
    WriteFile(file, text, static_cast<DWORD>(std::strlen(text)), &written, nullptr);
    CloseHandle(file);
#endif
}

void LogCall(HWND window, DWORD reported) {
    if (InterlockedIncrement(&g_logged) > 32) return;

    char line[192] = {};
    std::snprintf(line, sizeof(line), "pid=%lu masked hwnd=%p was=0x%lX\n", GetCurrentProcessId(),
                  static_cast<void*>(window), static_cast<unsigned long>(reported));
    LogLine(line);
}

BOOL WINAPI HookGetWindowDisplayAffinity(HWND window, DWORD* affinity) {
    if (!g_real) return FALSE;

    InterlockedIncrement(&g_calls);
    const BOOL ok = g_real(window, affinity);

    if (ok && affinity &&
        (*affinity == WDA_EXCLUDEFROMCAPTURE || *affinity == WDA_MONITOR)) {
        const DWORD reported = *affinity;
        *affinity = WDA_NONE;
        InterlockedIncrement(&g_masked);
        LogCall(window, reported);
    }
    return ok;
}

HRESULT STDMETHODCALLTYPE HookAcquireNextFrame(void* self, UINT timeout,
                                               DXGI_OUTDUPL_FRAME_INFO* info,
                                               IDXGIResource** resource) {
    InterlockedIncrement(&g_acquire_calls);

    if (!g_dxgi_original) return E_FAIL;
    auto real = reinterpret_cast<AcquireNextFrameFn>(g_dxgi_original);
    const HRESULT hr = real(self, timeout, info, resource);

    if (SUCCEEDED(hr) && info && info->ProtectedContentMaskedOut) {
        info->ProtectedContentMaskedOut = FALSE;
        InterlockedIncrement(&g_acquire_cleared);
    }
    return hr;
}

bool IsCfgEnabled() {
    // Resolved at runtime on purpose. Importing GetProcessMitigationPolicy adds a
    // forwarder to an api-set DLL, and the manual mapper cannot resolve that in
    // the target process. No function-local statics either: their thread-safe
    // initialisation pulls in api-set synchronisation imports.
    using GetPolicyFn = BOOL(WINAPI*)(HANDLE, PROCESS_MITIGATION_POLICY, PVOID, SIZE_T);

    GetPolicyFn get_policy = nullptr;
    const wchar_t* modules[] = {L"kernelbase.dll", L"kernel32.dll"};
    for (const wchar_t* name : modules) {
        HMODULE module = GetModuleHandleW(name);
        if (!module) continue;
        get_policy = reinterpret_cast<GetPolicyFn>(
            GetProcAddress(module, "GetProcessMitigationPolicy"));
        if (get_policy) break;
    }
    if (!get_policy) return false;

    PROCESS_MITIGATION_CONTROL_FLOW_GUARD_POLICY policy{};
    if (!get_policy(GetCurrentProcess(), ProcessControlFlowGuardPolicy, &policy,
                    sizeof(policy))) {
        return false;
    }
    return policy.EnableControlFlowGuard != 0;
}

bool MakeCfgValid(void* address) {
    HMODULE kernel_base = GetModuleHandleW(L"kernelbase.dll");
    auto set_targets = reinterpret_cast<SetProcessValidCallTargetsFn>(
        GetProcAddress(kernel_base, "SetProcessValidCallTargets"));
    if (!set_targets) {
        HMODULE kernel = GetModuleHandleW(L"kernel32.dll");
        set_targets = reinterpret_cast<SetProcessValidCallTargetsFn>(
            GetProcAddress(kernel, "SetProcessValidCallTargets"));
    }
    if (!set_targets) {
        LogLine("cfg api=missing\n");
        return false;
    }

    SYSTEM_INFO info{};
    GetSystemInfo(&info);
    const uintptr_t page =
        reinterpret_cast<uintptr_t>(address) & ~(static_cast<uintptr_t>(info.dwPageSize) - 1);

    CfgTargetInfo target{};
    target.Offset = reinterpret_cast<uintptr_t>(address) - page;
    target.Flags = kCfgTargetValid;
    if (!set_targets(GetCurrentProcess(), reinterpret_cast<PVOID>(page), info.dwPageSize, 1,
                     &target)) {
        static volatile LONG reported = 0;
        if (InterlockedIncrement(&reported) <= 4) {
            char line[160] = {};
            std::snprintf(line, sizeof(line), "cfg fail err=%lu addr=%p\n", GetLastError(),
                          address);
            LogLine(line);
        }
        return false;
    }
    return true;
}

// --- user32!GetWindowDisplayAffinity, every import in the process -----------

// --- discovery: which capture functions does the engine resolve? --------------

using GetProcAddressFn = FARPROC(WINAPI*)(HMODULE, LPCSTR);
using LdrGetProcedureAddressFn = LONG(NTAPI*)(HMODULE, PVOID, ULONG, PVOID*);
using NvFbcCreateExFn = int (*)(void*);

GetProcAddressFn g_real_getprocaddress = nullptr;
LdrGetProcedureAddressFn g_real_ldrgetprocaddress = nullptr;
NvFbcCreateExFn g_real_nvfbc_create = nullptr;

using NvEncodeAPICreateInstanceFn = int (*)(void*);
NvEncodeAPICreateInstanceFn g_real_nv_encode_create = nullptr;
int HookNvEncodeAPICreateInstance(void* function_list);

volatile LONG g_inside_resolve = 0;
volatile LONG g_nvfbc_creates = 0;

bool IsWatchedName(const char* name) {
    if (!name || reinterpret_cast<uintptr_t>(name) < 0x10000) return false;

    static const char* const prefixes[] = {"NvFBC",   "NvEncode", "nvEnc",
                                           "NvIFR",   "NvCapture", "NvVideo"};
    for (const char* prefix : prefixes) {
        const size_t length = std::strlen(prefix);
        if (_strnicmp(name, prefix, length) == 0) return true;
    }
    return false;
}

void LogResolved(const char* source, HMODULE module, const char* name) {
    if (!IsWatchedName(name)) return;
    if (InterlockedExchange(&g_inside_resolve, 1) != 0) return;

    char line[320] = {};
    std::snprintf(line, sizeof(line), "%s pid=%lu module=%p name=%s\n", source,
                  GetCurrentProcessId(), static_cast<void*>(module), name);
    LogLine(line);

    InterlockedExchange(&g_inside_resolve, 0);
}

int HookNvFbcCreateEx(void* params) {
    InterlockedIncrement(&g_nvfbc_creates);
    const int status = g_real_nvfbc_create ? g_real_nvfbc_create(params) : -1;

    if (InterlockedCompareExchange(&g_nvfbc_creates, 0, 0) <= 8) {
        char line[512] = {};
        int offset = std::snprintf(line, sizeof(line), "createex pid=%lu status=%d params=%p ",
                                   GetCurrentProcessId(), status, params);
        if (params) {
            const auto* bytes = static_cast<const unsigned char*>(params);
            for (int i = 0; i < 72 && offset + 3 < static_cast<int>(sizeof(line)); ++i) {
                offset += std::snprintf(line + offset, sizeof(line) - offset, "%02X",
                                        bytes[i]);
            }
        }
        std::snprintf(line + offset, sizeof(line) - offset, "\n");
        LogLine(line);
    }
    return status;
}

FARPROC WINAPI HookGetProcAddress(HMODULE module, LPCSTR name) {
    if (!g_real_getprocaddress) return nullptr;
    const FARPROC result = g_real_getprocaddress(module, name);

    if (result && name && _stricmp(name, "NvFBC_CreateEx") == 0) {
        g_real_nvfbc_create = reinterpret_cast<NvFbcCreateExFn>(result);
    }

    if (result && name && _stricmp(name, "NvEncodeAPICreateInstance") == 0) {
        g_real_nv_encode_create = reinterpret_cast<NvEncodeAPICreateInstanceFn>(result);
        LogResolved("gpa", module, name);
        return reinterpret_cast<FARPROC>(&HookNvEncodeAPICreateInstance);
    }

    LogResolved("gpa", module, name);
    return result;
}

LONG NTAPI HookLdrGetProcedureAddress(HMODULE module, PVOID name, ULONG ordinal,
                                      PVOID* address) {
    if (!g_real_ldrgetprocaddress) return -1;
    const LONG status = g_real_ldrgetprocaddress(module, name, ordinal, address);

    if (status >= 0 && name && address && *address) {
        struct AnsiName {
            USHORT Length;
            USHORT MaximumLength;
            char* Buffer;
        };
        auto* ansi = static_cast<AnsiName*>(name);
        if (ansi->Buffer) {
            char buffer[256] = {};
            const int length = (ansi->Length < 255) ? ansi->Length : 255;
            std::memcpy(buffer, ansi->Buffer, static_cast<size_t>(length));
            LogResolved("ldr", module, buffer);
        }
    }
    return status;
}

// --- import table patching ---------------------------------------------------

bool PatchIatEntry(HMODULE module, const char* library_name, const char* function_name,
                   void* hook) {
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(module);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;

    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(
        reinterpret_cast<uint8_t*>(module) + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;

    const auto& directory = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!directory.VirtualAddress || !directory.Size) return false;

    auto* descriptor = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(
        reinterpret_cast<uint8_t*>(module) + directory.VirtualAddress);

    const uintptr_t hook_value = reinterpret_cast<uintptr_t>(hook);
    bool patched = false;

    for (DWORD i = 0; descriptor->Name && i < 4096; ++i, ++descriptor) {
        const char* library = reinterpret_cast<const char*>(
            reinterpret_cast<uint8_t*>(module) + descriptor->Name);
        if (_stricmp(library, library_name) != 0) continue;
        if (!descriptor->OriginalFirstThunk || !descriptor->FirstThunk) continue;

        auto* original = reinterpret_cast<IMAGE_THUNK_DATA*>(
            reinterpret_cast<uint8_t*>(module) + descriptor->OriginalFirstThunk);
        auto* iat = reinterpret_cast<IMAGE_THUNK_DATA*>(
            reinterpret_cast<uint8_t*>(module) + descriptor->FirstThunk);

        for (; original->u1.AddressOfData; ++original, ++iat) {
            if (IMAGE_SNAP_BY_ORDINAL(original->u1.Ordinal)) continue;

            auto* name = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(
                reinterpret_cast<uint8_t*>(module) + original->u1.AddressOfData);
            if (std::strcmp(reinterpret_cast<const char*>(name->Name), function_name) != 0) {
                continue;
            }
            if (iat->u1.Function == hook_value) continue;
            if (g_patch_count >= kMaxPatches) return patched;

            DWORD old = 0;
            if (!VirtualProtect(&iat->u1.Function, sizeof(void*), PAGE_READWRITE, &old)) {
                continue;
            }

            g_patches[g_patch_count].original = reinterpret_cast<void*>(iat->u1.Function);
            g_patches[g_patch_count].slot = reinterpret_cast<void**>(&iat->u1.Function);
            ++g_patch_count;

            iat->u1.Function = hook_value;
            VirtualProtect(&iat->u1.Function, sizeof(void*), old, &old);
            patched = true;
        }
    }

    return patched;
}

bool IsCaptureModule(HMODULE module) {
    wchar_t path[MAX_PATH] = {};
    if (!GetModuleFileNameW(module, path, MAX_PATH)) return false;

    const wchar_t* base = wcsrchr(path, L'\\');
    base = base ? base + 1 : path;

    static const wchar_t* const names[] = {
        L"_nvspcaps64.dll", L"capcore64.dll",    L"nvspapi64.dll",
        L"nvspscreenshot64.dll", L"NvFBC64.dll", L"nvEncodeAPI64.dll",
        L"nvsphelper64.exe",
    };
    for (const wchar_t* name : names) {
        if (_wcsicmp(base, name) == 0) return true;
    }
    return false;
}

bool PatchModule(HMODULE module) {
    if (!module) return false;

    bool patched = false;
    patched |= PatchIatEntry(module, "user32.dll", "GetWindowDisplayAffinity",
                             reinterpret_cast<void*>(&HookGetWindowDisplayAffinity));

    // Capture-side name resolution is only watched inside the modules that do
    // the capturing. Patching GetProcAddress everywhere would touch unrelated
    // code paths in processes we do not own.
    if (IsCaptureModule(module)) {
        patched |= PatchIatEntry(module, "kernel32.dll", "GetProcAddress",
                                 reinterpret_cast<void*>(&HookGetProcAddress));
        patched |= PatchIatEntry(module, "ntdll.dll", "LdrGetProcedureAddress",
                                 reinterpret_cast<void*>(&HookLdrGetProcedureAddress));
    }

    if (patched) ++g_modules_patched;
    return patched;
}

void PatchEveryModule() {
    auto* peb = reinterpret_cast<PEB*>(NtCurrentTeb()->ProcessEnvironmentBlock);
    if (!peb || !peb->Ldr) return;

    auto* head = &peb->Ldr->InMemoryOrderModuleList;
    for (auto* entry = head->Flink; entry && entry != head; entry = entry->Flink) {
        auto* data = CONTAINING_RECORD(entry, LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks);
        PatchModule(reinterpret_cast<HMODULE>(data->DllBase));
    }
}

// --- dxgi: clear ProtectedContentMaskedOut -----------------------------------

bool PatchDxgiDuplication() {
    HMODULE dxgi = GetModuleHandleW(L"dxgi.dll");
    if (!dxgi) return false;

    const uintptr_t base = reinterpret_cast<uintptr_t>(dxgi);
    auto* vtable = reinterpret_cast<uintptr_t*>(base + kDxgiVtableRva);
    const uintptr_t acquire = base + kAcquireNextFrameRva;
    const uintptr_t hook = reinterpret_cast<uintptr_t>(&HookAcquireNextFrame);

    MEMORY_BASIC_INFORMATION region{};
    if (!VirtualQuery(vtable, &region, sizeof(region))) return false;
    if (region.State != MEM_COMMIT || region.Protect == PAGE_NOACCESS) return false;

    if (vtable[kAcquireNextFrameSlot] != acquire &&
        vtable[kAcquireNextFrameSlot] != hook) {
        return false;
    }

    if (std::memcmp(reinterpret_cast<const void*>(acquire), kAcquireNextFrameSignature,
                    sizeof(kAcquireNextFrameSignature)) != 0) {
        return false;
    }
    g_dxgi_verified = true;

    if (vtable[kAcquireNextFrameSlot] == hook) {
        g_dxgi_vtable = vtable;
        if (!g_dxgi_original) g_dxgi_original = reinterpret_cast<void*>(acquire);
        return true;
    }

    DWORD old = 0;
    if (!VirtualProtect(vtable, sizeof(uintptr_t), PAGE_READWRITE, &old)) return false;
    g_dxgi_original = reinterpret_cast<void*>(vtable[kAcquireNextFrameSlot]);
    g_dxgi_vtable = vtable;
    vtable[kAcquireNextFrameSlot] = hook;
    VirtualProtect(vtable, sizeof(uintptr_t), old, &old);
    return true;
}

void UnpatchDxgiDuplication() {
    if (!g_dxgi_vtable || !g_dxgi_original) return;

    auto* hook = reinterpret_cast<uintptr_t*>(reinterpret_cast<uintptr_t>(&HookAcquireNextFrame));
    if (g_dxgi_vtable[kAcquireNextFrameSlot] == reinterpret_cast<uintptr_t>(hook)) {
        DWORD old = 0;
        if (VirtualProtect(g_dxgi_vtable, sizeof(uintptr_t), PAGE_READWRITE, &old)) {
            g_dxgi_vtable[kAcquireNextFrameSlot] = reinterpret_cast<uintptr_t>(g_dxgi_original);
            VirtualProtect(g_dxgi_vtable, sizeof(uintptr_t), old, &old);
        }
    }
    g_dxgi_vtable = nullptr;
    g_dxgi_original = nullptr;
}

void UnpatchAllAffinity() {
    for (int i = 0; i < g_patch_count; ++i) {
        DWORD old = 0;
        if (VirtualProtect(g_patches[i].slot, sizeof(void*), PAGE_READWRITE, &old)) {
            *g_patches[i].slot = g_patches[i].original;
            VirtualProtect(g_patches[i].slot, sizeof(void*), old, &old);
        }
    }
    g_patch_count = 0;
    g_modules_patched = 0;
}

// --- d3d11: observe the frame upload path ------------------------------------

using MapFn = HRESULT(STDMETHODCALLTYPE*)(ID3D11DeviceContext*, ID3D11Resource*, UINT,
                                          D3D11_MAP, UINT, D3D11_MAPPED_SUBRESOURCE*);
using UnmapFn = void(STDMETHODCALLTYPE*)(ID3D11DeviceContext*, ID3D11Resource*, UINT);
using UpdateSubresourceFn = void(STDMETHODCALLTYPE*)(ID3D11DeviceContext*, ID3D11Resource*,
                                                     UINT, const D3D11_BOX*, const void*, UINT,
                                                     UINT);
using CopyResourceFn = void(STDMETHODCALLTYPE*)(ID3D11DeviceContext*, ID3D11Resource*,
                                                ID3D11Resource*);
using CopySubresourceRegionFn = void(STDMETHODCALLTYPE*)(ID3D11DeviceContext*, ID3D11Resource*,
                                                         UINT, UINT, UINT, UINT,
                                                         ID3D11Resource*, UINT,
                                                         const D3D11_BOX*);
using CreateTexture2DFn = HRESULT(STDMETHODCALLTYPE*)(ID3D11Device*,
                                                      const D3D11_TEXTURE2D_DESC*,
                                                      const D3D11_SUBRESOURCE_DATA*,
                                                      ID3D11Texture2D**);
using CreateRenderTargetViewFn = HRESULT(STDMETHODCALLTYPE*)(ID3D11Device*, ID3D11Resource*,
                                                             const D3D11_RENDER_TARGET_VIEW_DESC*,
                                                             ID3D11RenderTargetView**);
using OpenSharedResourceFn = HRESULT(STDMETHODCALLTYPE*)(ID3D11Device*, HANDLE, REFIID, void**);

MapFn g_real_map = nullptr;
UnmapFn g_real_unmap = nullptr;
UpdateSubresourceFn g_real_update = nullptr;
CopyResourceFn g_real_copy = nullptr;
CopySubresourceRegionFn g_real_copy_region = nullptr;
CreateTexture2DFn g_real_create_tex2d = nullptr;
CreateRenderTargetViewFn g_real_create_rtv = nullptr;
OpenSharedResourceFn g_real_open_shared = nullptr;

void** g_d3d11_vtable = nullptr;
void** g_d3d11_device_vtable = nullptr;
bool g_d3d11_patched = false;

volatile LONG g_tex_created = 0;
volatile LONG g_rtv_created = 0;
volatile LONG g_shared_opened = 0;
volatile LONG g_region_copies = 0;

struct MappedResource {
    ID3D11Resource* resource;
    void* data;
    UINT row_pitch;
    UINT depth_pitch;
};

thread_local MappedResource g_mapped = {};

volatile LONG g_frame_maps = 0;
volatile LONG g_frame_unmaps = 0;
volatile LONG g_frame_updates = 0;
volatile LONG g_frame_copies = 0;

void DescribeResource(ID3D11Resource* resource, char* out, size_t size) {
    out[0] = '\0';
    if (!resource) {
        std::snprintf(out, size, "null");
        return;
    }

    D3D11_RESOURCE_DIMENSION dimension{};
    resource->GetType(&dimension);
    if (dimension != D3D11_RESOURCE_DIMENSION_TEXTURE2D) {
        std::snprintf(out, size, "dim=%d", static_cast<int>(dimension));
        return;
    }

    ID3D11Texture2D* texture = nullptr;
    if (FAILED(resource->QueryInterface(__uuidof(ID3D11Texture2D),
                                        reinterpret_cast<void**>(&texture))) ||
        !texture) {
        std::snprintf(out, size, "no-tex2d");
        return;
    }

    D3D11_TEXTURE2D_DESC desc{};
    texture->GetDesc(&desc);
    texture->Release();

    std::snprintf(out, size, "tex %ux%u fmt=%u mips=%u arr=%u usage=%u bind=0x%X misc=0x%X",
                  desc.Width, desc.Height, static_cast<unsigned>(desc.Format),
                  desc.MipLevels, desc.ArraySize, static_cast<unsigned>(desc.Usage),
                  desc.BindFlags, desc.MiscFlags);
}

bool LooksLikeFrame(const char* description) {
    return std::strstr(description, "1920x1080") || std::strstr(description, "1280x720") ||
           std::strstr(description, "2560x1440") || std::strstr(description, "3840x2160");
}

void LogFrameEvent(const char* kind, const char* description, const void* data,
                   UINT row_pitch) {
    char line[320] = {};
    std::snprintf(line, sizeof(line), "%s pid=%lu %s data=%p row=%u\n", kind,
                  GetCurrentProcessId(), description, data, row_pitch);
    LogLine(line);
}

HRESULT STDMETHODCALLTYPE HookMap(ID3D11DeviceContext* context, ID3D11Resource* resource,
                                  UINT subresource, D3D11_MAP map_type, UINT flags,
                                  D3D11_MAPPED_SUBRESOURCE* mapped) {
    if (!g_real_map) return E_FAIL;
    const HRESULT hr = g_real_map(context, resource, subresource, map_type, flags, mapped);

    if (SUCCEEDED(hr) && mapped) {
        g_mapped.resource = resource;
        g_mapped.data = mapped->pData;
        g_mapped.row_pitch = mapped->RowPitch;
        g_mapped.depth_pitch = mapped->DepthPitch;

        char description[192] = {};
        DescribeResource(resource, description, sizeof(description));
        if (LooksLikeFrame(description) &&
            InterlockedIncrement(&g_frame_maps) <= 12) {
            LogFrameEvent("map", description, mapped->pData, mapped->RowPitch);
        }
    }
    return hr;
}

void STDMETHODCALLTYPE HookUnmap(ID3D11DeviceContext* context, ID3D11Resource* resource,
                                 UINT subresource) {
    if (!g_real_unmap) return;

    if (g_mapped.resource == resource && g_mapped.data) {
        char description[192] = {};
        DescribeResource(resource, description, sizeof(description));
        if (LooksLikeFrame(description) &&
            InterlockedIncrement(&g_frame_unmaps) <= 12) {
            LogFrameEvent("unmap", description, g_mapped.data, g_mapped.row_pitch);
        }
    }
    g_mapped.resource = nullptr;
    g_mapped.data = nullptr;
    g_real_unmap(context, resource, subresource);
}

void STDMETHODCALLTYPE HookUpdateSubresource(ID3D11DeviceContext* context,
                                             ID3D11Resource* destination, UINT subresource,
                                             const D3D11_BOX* box, const void* source,
                                             UINT source_row_pitch, UINT source_depth_pitch) {
    if (!g_real_update) return;

    char description[192] = {};
    DescribeResource(destination, description, sizeof(description));
    if (LooksLikeFrame(description) && InterlockedIncrement(&g_frame_updates) <= 12) {
        LogFrameEvent("update", description, source, source_row_pitch);
    }
    g_real_update(context, destination, subresource, box, source, source_row_pitch,
                  source_depth_pitch);
}

void STDMETHODCALLTYPE HookCopyResource(ID3D11DeviceContext* context,
                                        ID3D11Resource* destination,
                                        ID3D11Resource* source) {
    if (!g_real_copy) return;

    char destination_description[192] = {};
    char source_description[192] = {};
    DescribeResource(destination, destination_description, sizeof(destination_description));
    DescribeResource(source, source_description, sizeof(source_description));
    if ((LooksLikeFrame(destination_description) || LooksLikeFrame(source_description)) &&
        InterlockedIncrement(&g_frame_copies) <= 12) {
        char line[420] = {};
        std::snprintf(line, sizeof(line), "copy pid=%lu dst[%s] src[%s]\n",
                      GetCurrentProcessId(), destination_description, source_description);
        LogLine(line);
    }
    g_real_copy(context, destination, source);
}

void STDMETHODCALLTYPE HookCopySubresourceRegion(ID3D11DeviceContext* context,
                                                 ID3D11Resource* destination,
                                                 UINT destination_subresource,
                                                 UINT destination_x, UINT destination_y,
                                                 UINT destination_z, ID3D11Resource* source,
                                                 UINT source_subresource,
                                                 const D3D11_BOX* source_box) {
    if (!g_real_copy_region) return;

    char destination_description[192] = {};
    char source_description[192] = {};
    DescribeResource(destination, destination_description, sizeof(destination_description));
    DescribeResource(source, source_description, sizeof(source_description));
    if ((LooksLikeFrame(destination_description) || LooksLikeFrame(source_description)) &&
        InterlockedIncrement(&g_region_copies) <= 12) {
        char line[420] = {};
        std::snprintf(line, sizeof(line), "region pid=%lu dst[%s] src[%s] at=%u,%u\n",
                      GetCurrentProcessId(), destination_description, source_description,
                      destination_x, destination_y);
        LogLine(line);
    }
    g_real_copy_region(context, destination, destination_subresource, destination_x,
                       destination_y, destination_z, source, source_subresource, source_box);
}

HRESULT STDMETHODCALLTYPE HookCreateTexture2D(ID3D11Device* device,
                                              const D3D11_TEXTURE2D_DESC* description,
                                              const D3D11_SUBRESOURCE_DATA* initial_data,
                                              ID3D11Texture2D** texture) {
    if (!g_real_create_tex2d) return E_FAIL;
    const HRESULT hr = g_real_create_tex2d(device, description, initial_data, texture);

    if (SUCCEEDED(hr) && description && description->Width >= 1280 &&
        description->Height >= 720 && InterlockedIncrement(&g_tex_created) <= 24) {
        char line[320] = {};
        std::snprintf(line, sizeof(line),
                      "tex2d pid=%lu %ux%u fmt=%u usage=%u bind=0x%X misc=0x%X mips=%u "
                      "arr=%u cpu=0x%X tex=%p\n",
                      GetCurrentProcessId(), description->Width, description->Height,
                      static_cast<unsigned>(description->Format),
                      static_cast<unsigned>(description->Usage), description->BindFlags,
                      description->MiscFlags, description->MipLevels,
                      description->ArraySize, description->CPUAccessFlags,
                      texture ? static_cast<void*>(*texture) : nullptr);
        LogLine(line);
    }
    return hr;
}

HRESULT STDMETHODCALLTYPE HookCreateRenderTargetView(
    ID3D11Device* device, ID3D11Resource* resource,
    const D3D11_RENDER_TARGET_VIEW_DESC* description, ID3D11RenderTargetView** view) {
    if (!g_real_create_rtv) return E_FAIL;
    const HRESULT hr = g_real_create_rtv(device, resource, description, view);

    if (SUCCEEDED(hr)) {
        char resource_description[192] = {};
        DescribeResource(resource, resource_description, sizeof(resource_description));
        if (LooksLikeFrame(resource_description) &&
            InterlockedIncrement(&g_rtv_created) <= 12) {
            char line[320] = {};
            std::snprintf(line, sizeof(line), "rtv pid=%lu %s fmt=%u view=%p\n",
                          GetCurrentProcessId(), resource_description,
                          description ? static_cast<unsigned>(description->Format) : 0,
                          view ? static_cast<void*>(*view) : nullptr);
            LogLine(line);
        }
    }
    return hr;
}

HRESULT STDMETHODCALLTYPE HookOpenSharedResource(ID3D11Device* device, HANDLE handle,
                                                 REFIID iid, void** resource) {
    if (!g_real_open_shared) return E_FAIL;
    const HRESULT hr = g_real_open_shared(device, handle, iid, resource);

    if (SUCCEEDED(hr) && resource && *resource) {
        auto* as_resource = static_cast<ID3D11Resource*>(*resource);
        char description[192] = {};
        DescribeResource(as_resource, description, sizeof(description));
        if (InterlockedIncrement(&g_shared_opened) <= 16) {
            char line[320] = {};
            std::snprintf(line, sizeof(line), "shared pid=%lu handle=%p %s\n",
                          GetCurrentProcessId(), handle, description);
            LogLine(line);
        }
    }
    return hr;
}

bool VtableBelongsToD3D11(void** vtable) {
    HMODULE d3d11 = GetModuleHandleW(L"d3d11.dll");
    if (!d3d11) return false;

    HMODULE owner = nullptr;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            reinterpret_cast<LPCWSTR>(vtable[14]), &owner)) {
        return false;
    }
    return owner == d3d11;
}

bool InstallD3D11Watch() {
    if (g_d3d11_patched) return true;
    if (!GetModuleHandleW(L"d3d11.dll")) return false;

    ID3D11Device* device = nullptr;
    ID3D11DeviceContext* context = nullptr;
    D3D_FEATURE_LEVEL level = D3D_FEATURE_LEVEL_11_0;
    const HRESULT hr = D3D11CreateDevice(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0, nullptr,
                                         0, D3D11_SDK_VERSION, &device, &level, &context);
    if (FAILED(hr) || !context) return false;

    void** vtable = *reinterpret_cast<void***>(context);
    if (!VtableBelongsToD3D11(vtable)) {
        context->Release();
        if (device) device->Release();
        return false;
    }

    MakeCfgValid(reinterpret_cast<void*>(&HookMap));
    MakeCfgValid(reinterpret_cast<void*>(&HookUnmap));
    MakeCfgValid(reinterpret_cast<void*>(&HookUpdateSubresource));
    MakeCfgValid(reinterpret_cast<void*>(&HookCopyResource));
    MakeCfgValid(reinterpret_cast<void*>(&HookCopySubresourceRegion));
    MakeCfgValid(reinterpret_cast<void*>(&HookCreateTexture2D));
    MakeCfgValid(reinterpret_cast<void*>(&HookCreateRenderTargetView));
    MakeCfgValid(reinterpret_cast<void*>(&HookOpenSharedResource));

    DWORD old = 0;
    if (!VirtualProtect(&vtable[14], 2 * sizeof(void*), PAGE_READWRITE, &old)) {
        context->Release();
        if (device) device->Release();
        return false;
    }
    g_real_map = reinterpret_cast<MapFn>(vtable[14]);
    g_real_unmap = reinterpret_cast<UnmapFn>(vtable[15]);
    vtable[14] = reinterpret_cast<void*>(&HookMap);
    vtable[15] = reinterpret_cast<void*>(&HookUnmap);
    VirtualProtect(&vtable[14], 2 * sizeof(void*), old, &old);

    if (VirtualProtect(&vtable[46], 3 * sizeof(void*), PAGE_READWRITE, &old)) {
        g_real_copy_region = reinterpret_cast<CopySubresourceRegionFn>(vtable[46]);
        g_real_copy = reinterpret_cast<CopyResourceFn>(vtable[47]);
        g_real_update = reinterpret_cast<UpdateSubresourceFn>(vtable[48]);
        vtable[46] = reinterpret_cast<void*>(&HookCopySubresourceRegion);
        vtable[47] = reinterpret_cast<void*>(&HookCopyResource);
        vtable[48] = reinterpret_cast<void*>(&HookUpdateSubresource);
        VirtualProtect(&vtable[46], 3 * sizeof(void*), old, &old);
    }

    void** device_vtable = *reinterpret_cast<void***>(device);
    if (device_vtable) {
        HMODULE owner = nullptr;
        if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                   GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                               reinterpret_cast<LPCWSTR>(device_vtable[5]), &owner) &&
            owner == GetModuleHandleW(L"d3d11.dll")) {
            if (VirtualProtect(&device_vtable[5], sizeof(void*), PAGE_READWRITE, &old)) {
                g_real_create_tex2d = reinterpret_cast<CreateTexture2DFn>(device_vtable[5]);
                device_vtable[5] = reinterpret_cast<void*>(&HookCreateTexture2D);
                VirtualProtect(&device_vtable[5], sizeof(void*), old, &old);
            }
            if (VirtualProtect(&device_vtable[9], sizeof(void*), PAGE_READWRITE, &old)) {
                g_real_create_rtv = reinterpret_cast<CreateRenderTargetViewFn>(device_vtable[9]);
                device_vtable[9] = reinterpret_cast<void*>(&HookCreateRenderTargetView);
                VirtualProtect(&device_vtable[9], sizeof(void*), old, &old);
            }
            if (VirtualProtect(&device_vtable[28], sizeof(void*), PAGE_READWRITE, &old)) {
                g_real_open_shared = reinterpret_cast<OpenSharedResourceFn>(device_vtable[28]);
                device_vtable[28] = reinterpret_cast<void*>(&HookOpenSharedResource);
                VirtualProtect(&device_vtable[28], sizeof(void*), old, &old);
            }
            g_d3d11_device_vtable = device_vtable;
        }
    }

    context->Release();
    if (device) device->Release();
    g_d3d11_vtable = vtable;
    g_d3d11_patched = true;

    char line[160] = {};
    std::snprintf(line, sizeof(line), "d3d11 pid=%lu vt=%p map=%p unmap=%p\n",
                  GetCurrentProcessId(), static_cast<void*>(vtable),
                  reinterpret_cast<void*>(g_real_map),
                  reinterpret_cast<void*>(g_real_unmap));
    LogLine(line);
    return true;
}

void UnpatchD3D11Watch() {
    if (!g_d3d11_patched || !g_d3d11_vtable) return;

    DWORD old = 0;
    if (VirtualProtect(&g_d3d11_vtable[14], 2 * sizeof(void*), PAGE_READWRITE, &old)) {
        if (g_real_map) g_d3d11_vtable[14] = reinterpret_cast<void*>(g_real_map);
        if (g_real_unmap) g_d3d11_vtable[15] = reinterpret_cast<void*>(g_real_unmap);
        VirtualProtect(&g_d3d11_vtable[14], 2 * sizeof(void*), old, &old);
    }
    if (VirtualProtect(&g_d3d11_vtable[46], 3 * sizeof(void*), PAGE_READWRITE, &old)) {
        if (g_real_copy_region) g_d3d11_vtable[46] = reinterpret_cast<void*>(g_real_copy_region);
        if (g_real_copy) g_d3d11_vtable[47] = reinterpret_cast<void*>(g_real_copy);
        if (g_real_update) g_d3d11_vtable[48] = reinterpret_cast<void*>(g_real_update);
        VirtualProtect(&g_d3d11_vtable[46], 3 * sizeof(void*), old, &old);
    }

    if (g_d3d11_device_vtable) {
        if (VirtualProtect(&g_d3d11_device_vtable[5], sizeof(void*), PAGE_READWRITE, &old)) {
            if (g_real_create_tex2d)
                g_d3d11_device_vtable[5] = reinterpret_cast<void*>(g_real_create_tex2d);
            VirtualProtect(&g_d3d11_device_vtable[5], sizeof(void*), old, &old);
        }
        if (VirtualProtect(&g_d3d11_device_vtable[9], sizeof(void*), PAGE_READWRITE, &old)) {
            if (g_real_create_rtv)
                g_d3d11_device_vtable[9] = reinterpret_cast<void*>(g_real_create_rtv);
            VirtualProtect(&g_d3d11_device_vtable[9], sizeof(void*), old, &old);
        }
        if (VirtualProtect(&g_d3d11_device_vtable[28], sizeof(void*), PAGE_READWRITE, &old)) {
            if (g_real_open_shared)
                g_d3d11_device_vtable[28] = reinterpret_cast<void*>(g_real_open_shared);
            VirtualProtect(&g_d3d11_device_vtable[28], sizeof(void*), old, &old);
        }
        g_d3d11_device_vtable = nullptr;
    }

    g_d3d11_vtable = nullptr;
    g_d3d11_patched = false;
}

// --- nvenc: hook the encoder entry points ------------------------------------
//
// NvEncodeAPICreateInstance fills NV_ENCODE_API_FUNCTION_LIST. Replacing those
// entries with generated stubs is what killed nvcontainer earlier, so the table
// is left untouched and the real functions are patched at their entry instead.
// Every table entry keeps pointing at the original address, which means the
// guarded indirect call the encoder client performs stays valid, and the branch
// added at the entry is a plain jump that no guard inspects.
//
// The offsets come from NvEncodeAPICreateInstance itself: it is a straight run
// of lea/mov pairs that stores each entry at a fixed struct offset.
//   +0x90   nvEncEncodePicture
//   +0x100  nvEncRegisterResource

constexpr size_t kNvencEncodeOffset = 0x90;
constexpr size_t kNvencRegisterOffset = 0x100;

// Both functions share this prologue:
//   mov [rsp+8], rbx / mov [rsp+0x10], rsi / push rdi / sub rsp, 0x20
// Fifteen bytes, no RIP-relative operand, so the copy needs no relocation.
constexpr size_t kNvencPrologueSize = 15;
const uint8_t kNvencPrologue[kNvencPrologueSize] = {
    0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24, 0x10,
    0x57, 0x48, 0x83, 0xEC, 0x20,
};

struct InlineHook {
    uint8_t* target = nullptr;
    uint8_t* trampoline = nullptr;
    uint8_t saved[32] = {};
    size_t size = 0;
    bool installed = false;
};

InlineHook g_encode_hook;
InlineHook g_register_hook;
bool g_nvenc_installed = false;
volatile LONG g_encode_frames = 0;
volatile LONG g_register_logged = 0;

void LogPointerCandidates(const char* tag, const uint8_t* params, int size);

using NvencCallFn = int64_t (*)(void*, void*);

int64_t CallTrampoline(InlineHook& hook, void* a, void* b) {
    if (!hook.trampoline) return -1;
    return reinterpret_cast<NvencCallFn>(hook.trampoline)(a, b);
}

bool InstallInlineHook(InlineHook& hook, uint8_t* target, const uint8_t* expected, size_t size,
                       const void* replacement) {
    if (!target || !expected || !replacement) return false;
    if (size < 14 || size > sizeof(hook.saved)) return false;
    if (std::memcmp(target, expected, size) != 0) return false;

    auto* memory = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, 64, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    if (!memory) return false;

    // original prologue, then mov rax, target+size / jmp rax
    std::memcpy(memory, target, size);
    memory[size] = 0x48;
    memory[size + 1] = 0xB8;
    const uint64_t resume = reinterpret_cast<uint64_t>(target + size);
    std::memcpy(memory + size + 2, &resume, sizeof(resume));
    memory[size + 10] = 0xFF;
    memory[size + 11] = 0xE0;

    DWORD old = 0;
    if (!VirtualProtect(memory, 64, PAGE_EXECUTE_READ, &old)) {
        VirtualFree(memory, 0, MEM_RELEASE);
        return false;
    }
    FlushInstructionCache(GetCurrentProcess(), memory, 64);

    std::memcpy(hook.saved, target, size);

    // jmp qword ptr [rip+0] followed by the absolute destination
    uint8_t patch[sizeof(hook.saved)] = {};
    patch[0] = 0xFF;
    patch[1] = 0x25;
    const uint64_t destination = reinterpret_cast<uint64_t>(replacement);
    std::memcpy(patch + 6, &destination, sizeof(destination));
    for (size_t i = 14; i < size; ++i) patch[i] = 0x90;

    if (!VirtualProtect(target, size, PAGE_EXECUTE_READWRITE, &old)) {
        VirtualFree(memory, 0, MEM_RELEASE);
        return false;
    }
    std::memcpy(target, patch, size);
    FlushInstructionCache(GetCurrentProcess(), target, size);
    VirtualProtect(target, size, old, &old);

    hook.target = target;
    hook.trampoline = memory;
    hook.size = size;
    hook.installed = true;
    return true;
}

int64_t HookNvencRegisterResource(void* encoder, void* params) {
    const LONG call = InterlockedIncrement(&g_register_logged);
    if (params && call <= 3) {
        const auto* bytes = static_cast<const uint8_t*>(params);
        char hex[3 * 96 + 1] = {};
        for (int i = 0; i < 96; ++i) {
            std::snprintf(hex + i * 3, 4, "%02X ", bytes[i]);
        }
        char line[384] = {};
        std::snprintf(line, sizeof(line), "nvenc reg call=%ld params=%p\nnvenc reg hex %s\n",
                      call, params, hex);
        LogLine(line);
        LogPointerCandidates("reg", bytes, 96);
    }
    return CallTrampoline(g_register_hook, encoder, params);
}

int64_t HookNvencEncodePicture(void* encoder, void* params) {
    const LONG frame = InterlockedIncrement(&g_encode_frames);
    if (params && (frame <= 3 || (frame % 600) == 0)) {
        const auto* bytes = static_cast<const uint8_t*>(params);
        char hex[3 * 160 + 1] = {};
        for (int i = 0; i < 160; ++i) {
            std::snprintf(hex + i * 3, 4, "%02X ", bytes[i]);
        }
        char line[560] = {};
        std::snprintf(line, sizeof(line),
                      "nvenc frame=%ld params=%p\nnvenc frame hex %s\n", frame, params,
                      hex);
        LogLine(line);
        if (frame <= 3) LogPointerCandidates("frame", bytes, 160);
    }
    return CallTrampoline(g_encode_hook, encoder, params);
}

// RVAs inside nvEncodeAPI64.dll, recovered from NvEncodeAPICreateInstance
// (0x4E2B0): the two entries it writes are the only functions worth patching.
constexpr size_t kNvencEncodeRva = 0x70780;
constexpr size_t kNvencRegisterRva = 0x71080;

bool IsCommittedCode(const void* address) {
    MEMORY_BASIC_INFORMATION info{};
    if (VirtualQuery(address, &info, sizeof(info)) == 0) return false;
    const DWORD executable = PAGE_EXECUTE | PAGE_EXECUTE_READ |
                             PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
    return info.State == MEM_COMMIT && (info.Protect & executable) != 0;
}

void ForgetInlineHook(InlineHook& hook) {
    if (hook.trampoline) {
        VirtualFree(hook.trampoline, 0, MEM_RELEASE);
        hook.trampoline = nullptr;
    }
    hook.target = nullptr;
    hook.installed = false;
    std::memset(hook.saved, 0, sizeof(hook.saved));
}

void ForgetNvencHooks() {
    ForgetInlineHook(g_encode_hook);
    ForgetInlineHook(g_register_hook);
    g_nvenc_installed = false;
}

// Appends one line per qword inside the parameter block that points at
// committed memory. NVENC structs carry both CPU and device pointers, and the
// protection tells them apart without knowing the exact revision of the header.
void LogPointerCandidates(const char* tag, const uint8_t* params, int size) {
    if (!params) return;
    int logged = 0;
    for (int offset = 0; offset + 8 <= size && logged < 8; offset += 8) {
        uint64_t value = 0;
        std::memcpy(&value, params + offset, sizeof(value));
        if (value < 0x10000 || value > 0x00007FFFFFFFFFFFULL || (value & 7) != 0) continue;

        MEMORY_BASIC_INFORMATION info{};
        if (VirtualQuery(reinterpret_cast<void*>(value), &info, sizeof(info)) == 0) continue;
        if (info.State != MEM_COMMIT) continue;

        const char* kind = "other";
        if (info.Type == MEM_MAPPED) kind = "mapped";
        else if (info.Type == MEM_PRIVATE) kind = "private";
        else if (info.Type == MEM_IMAGE) kind = "image";

        char line[224] = {};
        std::snprintf(line, sizeof(line),
                      "nvenc %s ptr+0x%02X=%p %s prot=0x%lX size=0x%llX\n", tag, offset,
                      reinterpret_cast<void*>(value), kind,
                      static_cast<unsigned long>(info.Protect),
                      static_cast<unsigned long long>(info.RegionSize));
        LogLine(line);
        ++logged;
    }
}

void UninstallNvencHooks();

bool InstallNvencHooksAt(uint8_t* encode, uint8_t* register_resource, const char* source) {
    if (!encode || !register_resource) return false;

    if (g_nvenc_installed && g_encode_hook.target == encode &&
        g_register_hook.target == register_resource) {
        return true;
    }
    if (g_nvenc_installed) {
        // A different module instance means the previous pages may already be
        // gone; only restore bytes that are still executable.
        if (IsCommittedCode(g_encode_hook.target) &&
            IsCommittedCode(g_register_hook.target)) {
            UninstallNvencHooks();
        } else {
            ForgetNvencHooks();
        }
    }

    const bool encode_ok = InstallInlineHook(
        g_encode_hook, encode, kNvencPrologue, kNvencPrologueSize,
        reinterpret_cast<const void*>(&HookNvencEncodePicture));
    const bool register_ok = InstallInlineHook(
        g_register_hook, register_resource, kNvencPrologue, kNvencPrologueSize,
        reinterpret_cast<const void*>(&HookNvencRegisterResource));

    char line[256] = {};
    std::snprintf(line, sizeof(line),
                  "nvenc hooks pid=%lu via=%s encode=%p/%d register=%p/%d\n",
                  GetCurrentProcessId(), source, reinterpret_cast<void*>(encode),
                  encode_ok ? 1 : 0, reinterpret_cast<void*>(register_resource),
                  register_ok ? 1 : 0);
    LogLine(line);

    g_nvenc_installed = encode_ok || register_ok;
    return g_nvenc_installed;
}

bool InstallNvencHooksFromTable(void* function_list) {
    if (!function_list) return false;
    auto** entries = reinterpret_cast<void**>(static_cast<uint8_t*>(function_list) + 8);
    auto* encode = reinterpret_cast<uint8_t*>(entries[kNvencEncodeOffset / 8 - 1]);
    auto* register_resource = reinterpret_cast<uint8_t*>(entries[kNvencRegisterOffset / 8 - 1]);
    return InstallNvencHooksAt(encode, register_resource, "table");
}

// Covers sessions created before the hook was injected, and reloads of the
// module: the watch thread calls this once per second.
bool InstallNvencHooksFromModule() {
    HMODULE module = GetModuleHandleW(L"nvEncodeAPI64.dll");
    if (!module) return false;
    auto* base = reinterpret_cast<uint8_t*>(module);
    return InstallNvencHooksAt(base + kNvencEncodeRva, base + kNvencRegisterRva, "module");
}

void UninstallNvencHooks() {
    InlineHook* hooks[] = {&g_encode_hook, &g_register_hook};
    for (InlineHook* hook : hooks) {
        if (!hook->installed || !hook->target) continue;
        if (IsCommittedCode(hook->target)) {
            const size_t size = hook->size ? hook->size : kNvencPrologueSize;
            DWORD old = 0;
            if (VirtualProtect(hook->target, size, PAGE_EXECUTE_READWRITE, &old)) {
                std::memcpy(hook->target, hook->saved, size);
                FlushInstructionCache(GetCurrentProcess(), hook->target, size);
                VirtualProtect(hook->target, size, old, &old);
            }
        }
        hook->installed = false;
    }
    ForgetNvencHooks();
}

// --- capture provider: pick a frame source that honours window affinity -----
//
// capcore64!CVideoCapture::CreateVideoCaptureInstance(provider, ...) picks the
// frame source:
//   1 = NvFBC   driver capture, blinds to WDA_EXCLUDEFROMCAPTURE
//   2 = DDA     DXGI desktop duplication, blacks excluded windows out
//   3 = WGC     Windows Graphics Capture, omits excluded windows
// ShadowPlay asks for NvFBC, which is exactly why the overlay lands in the file
// while DWM hides it from every Windows capture API. Rewriting the provider to
// WGC makes the recorder use a source that never sees the window.

constexpr size_t kCaptureCreateRva = 0x384C0;
constexpr size_t kCapturePrologueSize = 16;
const uint8_t kCapturePrologue[kCapturePrologueSize] = {
    0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20,
    0x49, 0x8B, 0xD8, 0x48, 0x8B, 0xFA,
};

InlineHook g_capture_hook;
bool g_capture_installed = false;
volatile LONG g_capture_creates = 0;
volatile LONG g_capture_forced = 2;  // 2 = DDA, 3 = WGC

using CaptureCreateFn = void* (*)(int, void*, void*);

void* HookCreateVideoCaptureInstance(int provider, void* a, void* b) {
    const LONG call = InterlockedIncrement(&g_capture_creates);
    const int forced = static_cast<int>(g_capture_forced);
    if (call <= 8) {
        char line[160] = {};
        std::snprintf(line, sizeof(line), "capture provider=%d chosen=%d call=%ld\n",
                      provider, forced, call);
        LogLine(line);
    }
    if (!g_capture_hook.trampoline) return nullptr;
    return reinterpret_cast<CaptureCreateFn>(g_capture_hook.trampoline)(forced, a, b);
}

void UninstallCaptureProviderHook() {
    if (g_capture_hook.installed && g_capture_hook.target &&
        IsCommittedCode(g_capture_hook.target)) {
        const size_t size = g_capture_hook.size ? g_capture_hook.size : kCapturePrologueSize;
        DWORD old = 0;
        if (VirtualProtect(g_capture_hook.target, size, PAGE_EXECUTE_READWRITE, &old)) {
            std::memcpy(g_capture_hook.target, g_capture_hook.saved, size);
            FlushInstructionCache(GetCurrentProcess(), g_capture_hook.target, size);
            VirtualProtect(g_capture_hook.target, size, old, &old);
        }
    }
    ForgetInlineHook(g_capture_hook);
    g_capture_installed = false;
}

bool InstallCaptureProviderHookAt(uint8_t* module_base, const char* source) {
    if (!module_base) return false;
    uint8_t* target = module_base + kCaptureCreateRva;
    if (g_capture_installed && g_capture_hook.target == target) return true;
    if (g_capture_installed) UninstallCaptureProviderHook();

    const bool ok = InstallInlineHook(g_capture_hook, target, kCapturePrologue,
                                      kCapturePrologueSize,
                                      reinterpret_cast<const void*>(
                                          &HookCreateVideoCaptureInstance));
    char line[224] = {};
    std::snprintf(line, sizeof(line), "capture hook pid=%lu via=%s target=%p ok=%d\n",
                  GetCurrentProcessId(), source, reinterpret_cast<void*>(target),
                  ok ? 1 : 0);
    LogLine(line);
    g_capture_installed = ok;
    return ok;
}

bool InstallCaptureProviderHookFromModule() {
    HMODULE module = GetModuleHandleW(L"capcore64.dll");
    if (!module) return false;
    return InstallCaptureProviderHookAt(reinterpret_cast<uint8_t*>(module), "module");
}

int HookNvEncodeAPICreateInstance(void* function_list) {
    const int status =
        g_real_nv_encode_create ? g_real_nv_encode_create(function_list) : -1;

    char line[192] = {};
    std::snprintf(line, sizeof(line), "nvenc create pid=%lu list=%p status=%d\n",
                  GetCurrentProcessId(), function_list, status);
    LogLine(line);

    if (status == 0 && function_list) InstallNvencHooksFromTable(function_list);
    return status;
}

// --- install / uninstall -----------------------------------------------------

VOID NTAPI OnDllNotification(ULONG reason, const NvspDllNotificationData* data, PVOID) {
    if (!data) return;

    if (reason == kDllNotificationUnloaded) {
        // The trampolines point into the departing image; drop them without
        // writing anything back.
        if (data->DllBase) {
            auto* base = reinterpret_cast<uint8_t*>(data->DllBase);
            if (g_nvenc_installed && base + kNvencEncodeRva == g_encode_hook.target) {
                ForgetNvencHooks();
            }
            if (g_capture_installed && base + kCaptureCreateRva == g_capture_hook.target) {
                ForgetInlineHook(g_capture_hook);
                g_capture_installed = false;
            }
        }
        return;
    }
    if (reason != kDllNotificationLoaded) return;

    AcquireSRWLockExclusive(&g_lock);
    if (data->DllBase) PatchModule(reinterpret_cast<HMODULE>(data->DllBase));
    if (data->BaseDllName && data->BaseDllName->Buffer &&
        _wcsicmp(data->BaseDllName->Buffer, L"dxgi.dll") == 0) {
        PatchDxgiDuplication();
    }
    if (data->DllBase && data->BaseDllName && data->BaseDllName->Buffer &&
        _wcsicmp(data->BaseDllName->Buffer, L"nvEncodeAPI64.dll") == 0) {
        // The encoder module can be loaded and unloaded between two ticks of
        // the watch thread, so the patch is applied straight from the
        // notification, before the loader returns to the caller.
        auto* base = reinterpret_cast<uint8_t*>(data->DllBase);
        char line[160] = {};
        std::snprintf(line, sizeof(line), "nvenc load pid=%lu base=%p\n",
                      GetCurrentProcessId(), data->DllBase);
        LogLine(line);
        InstallNvencHooksAt(base + kNvencEncodeRva, base + kNvencRegisterRva, "load");
    }
    if (data->DllBase && data->BaseDllName && data->BaseDllName->Buffer &&
        _wcsicmp(data->BaseDllName->Buffer, L"capcore64.dll") == 0) {
        InstallCaptureProviderHookAt(reinterpret_cast<uint8_t*>(data->DllBase), "load");
    }
    ReleaseSRWLockExclusive(&g_lock);
}

DWORD WINAPI WatchThread(LPVOID) {
    for (;;) {
        if (WaitForSingleObject(g_stop, 1000) != WAIT_TIMEOUT) break;

        AcquireSRWLockExclusive(&g_lock);
        PatchEveryModule();
        if (!g_dxgi_vtable) PatchDxgiDuplication();
        ReleaseSRWLockExclusive(&g_lock);

        // Covers encoder instances opened before the hook was loaded and any
        // reload of nvEncodeAPI64.dll; a no-op once the entries are patched.
        InstallNvencHooksFromModule();
        InstallCaptureProviderHookFromModule();

        // Creating a device must not happen under the loader lock, so it is
        // done here rather than from the DLL notification callback.
        if (!g_d3d11_patched &&
            (GetModuleHandleW(L"capcore64.dll") || GetModuleHandleW(L"_nvspcaps64.dll"))) {
            InstallD3D11Watch();
        }
    }
    return 0;
}

int InstallHooks() {
    if (!g_real) {
        HMODULE user32 = GetModuleHandleW(L"user32.dll");
        g_real = reinterpret_cast<GetWindowDisplayAffinityFn>(
            GetProcAddress(user32, "GetWindowDisplayAffinity"));
        if (!g_real) return -1;
    }

    // Resolved before anything gets patched: the GetProcAddress hook must be
    // able to forward or every dynamic import in the capture modules fails.
    if (!g_real_getprocaddress) {
        HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
        g_real_getprocaddress = reinterpret_cast<GetProcAddressFn>(
            GetProcAddress(kernel32, "GetProcAddress"));
    }
    if (!g_real_ldrgetprocaddress) {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        g_real_ldrgetprocaddress = reinterpret_cast<LdrGetProcedureAddressFn>(
            GetProcAddress(ntdll, "LdrGetProcedureAddress"));
    }

    MakeCfgValid(reinterpret_cast<void*>(&HookGetWindowDisplayAffinity));
    MakeCfgValid(reinterpret_cast<void*>(&HookAcquireNextFrame));

    AcquireSRWLockExclusive(&g_lock);
    PatchEveryModule();
    const bool dxgi = PatchDxgiDuplication();
    const bool patched = g_patch_count > 0 || dxgi;
    ReleaseSRWLockExclusive(&g_lock);

    InstallNvencHooksFromModule();
    InstallCaptureProviderHookFromModule();

    if (!g_ldr_cookie) {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        auto register_fn =
            reinterpret_cast<LdrRegisterFn>(GetProcAddress(ntdll, "LdrRegisterDllNotification"));
        g_ldr_unregister =
            reinterpret_cast<LdrUnregisterFn>(GetProcAddress(ntdll, "LdrUnregisterDllNotification"));
        if (register_fn) register_fn(0, OnDllNotification, nullptr, &g_ldr_cookie);
    }

    if (!g_stop) g_stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (g_stop && !g_thread) {
        g_thread = CreateThread(nullptr, 0, WatchThread, nullptr, 0, nullptr);
    }

    return patched ? 1 : 0;
}

void UninstallHooks() {
    if (g_stop) SetEvent(g_stop);
    if (g_thread) {
        WaitForSingleObject(g_thread, INFINITE);
        CloseHandle(g_thread);
        g_thread = nullptr;
    }
    if (g_stop) {
        CloseHandle(g_stop);
        g_stop = nullptr;
    }

    if (g_ldr_cookie && g_ldr_unregister) {
        g_ldr_unregister(g_ldr_cookie);
        g_ldr_cookie = nullptr;
    }

    AcquireSRWLockExclusive(&g_lock);
    UnpatchDxgiDuplication();
    UnpatchD3D11Watch();
    UnpatchAllAffinity();
    ReleaseSRWLockExclusive(&g_lock);

    UninstallNvencHooks();
    UninstallCaptureProviderHook();
}

}  // namespace

#ifndef NVSP_NO_DLLMAIN
BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID) {
    switch (reason) {
    case DLL_PROCESS_ATTACH:
        DisableThreadLibraryCalls(module);
        InstallHooks();
        break;
    case DLL_PROCESS_DETACH:
        UninstallHooks();
        break;
    default:
        break;
    }
    return TRUE;
}
#endif

extern "C" __declspec(dllexport) int NvspHookStatus() {
    int status = 0;
    if (GetModuleHandleW(L"_nvspcaps64.dll")) status |= 1;
    if (g_patch_count) status |= 2;
    if (g_stop) status |= 4;
    if (g_thread) status |= 8;
    if (g_ldr_cookie) status |= 16;
    if (g_dxgi_vtable) status |= 32;
    if (g_dxgi_verified) status |= 64;
    return status;
}

extern "C" __declspec(dllexport) unsigned long long NvspHookCalls() {
    return static_cast<unsigned long long>(InterlockedCompareExchange(&g_calls, 0, 0));
}

extern "C" __declspec(dllexport) unsigned long long NvspHookMasked() {
    return static_cast<unsigned long long>(InterlockedCompareExchange(&g_masked, 0, 0));
}

extern "C" __declspec(dllexport) unsigned long long NvspHookAcquireCalls() {
    return static_cast<unsigned long long>(InterlockedCompareExchange(&g_acquire_calls, 0, 0));
}

extern "C" __declspec(dllexport) unsigned long long NvspHookAcquireCleared() {
    return static_cast<unsigned long long>(InterlockedCompareExchange(&g_acquire_cleared, 0, 0));
}

extern "C" __declspec(dllexport) int NvspHookPatches() {
    return g_patch_count;
}

extern "C" __declspec(dllexport) unsigned long long NvspHookNvFbcCreates() {
    return static_cast<unsigned long long>(InterlockedCompareExchange(&g_nvfbc_creates, 0, 0));
}


extern "C" __declspec(dllexport) int NvspHookModules() {
    return g_modules_patched;
}

extern "C" __declspec(dllexport) int NvspHookInstall() {
    return InstallHooks();
}

extern "C" __declspec(dllexport) int NvspHookUninstall() {
    UninstallHooks();
    return 0;
}
