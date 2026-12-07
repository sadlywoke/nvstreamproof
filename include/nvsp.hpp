// ============================================================================
// NVSP - streamproof overlay support for x64 Windows.
// ============================================================================
//
// The whole feature is one file:
//
//     nvsp.hpp   this header (embedded image + mapper + API)
//
// Drop it in your project and call Start() from code. The DLL that does the
// work is embedded in the header as base64-encoded bytes, decoded and mapped from
// memory at runtime, so there is nothing to ship next to the exe. No ini, no
// loader, no tray, no loose DLL - the process is picked right here:
//
//     #include "nvsp.hpp"
//
//     nvsp::Start();                 // this process
//     nvsp::Start(L"overlay.exe");   // another process or Config::pid
//
//     nvsp::Toggle();                // hotkey / menu on/off
//     nvsp::Stop();                  // restore everything
//
// What Start() does:
//   * marks every visible top-level window of the target (calling process by
//     default) with WDA_EXCLUDEFROMCAPTURE, so DWM removes it from every
//     desktop capture surface;
//   * maps the embedded image into NVIDIA's capture processes, where it pins
//     the capture session to DXGI Desktop Duplication and clears
//     ProtectedContentMaskedOut, so ShadowPlay keeps recording instead of
//     aborting with "a protected app is preventing capture";
//   * keeps both halves in sync from a background thread: new windows get the
//     affinity, restarted NVIDIA processes get the hook again.
//
// Requirements: x64, Windows 10 2004+, C++17, administrator rights when
// Config::capture_hook is on (the hook runs inside NVIDIA's SYSTEM
// processes). Call Stop() before unloading the module that includes this
// header.
//
// The manual mapper below is a frozen copy of include/nvsp/manual_map.hpp,
// nested in nvsp::mm so it can never collide with another copy in the same
// project.
// ============================================================================
#pragma once

#if !defined(_M_X64) && !defined(__x86_64__)
#error "nvsp.hpp is x64 only"
#endif

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <tlhelp32.h>

#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <iterator>
#include <string>
#include <vector>

#ifndef WDA_NONE
#define WDA_NONE 0x00000000
#endif
#ifndef WDA_MONITOR
#define WDA_MONITOR 0x00000001
#endif
#ifndef WDA_EXCLUDEFROMCAPTURE
#define WDA_EXCLUDEFROMCAPTURE 0x00000011
#endif

#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif

// ============================================================================
// Manual mapper (frozen copy of include/nvsp/manual_map.hpp)
// ============================================================================

namespace nvsp {
namespace mm {

enum class Stage : int {
    None = 0,
    Validate,
    Allocate,
    CopySections,
    Relocate,
    Imports,
    Protect,
    ExceptionTable,
    Tls,
    EntryPoint,
    Done,
};

inline const char* StageName(Stage stage) {
    switch (stage) {
    case Stage::None: return "none";
    case Stage::Validate: return "validate";
    case Stage::Allocate: return "allocate";
    case Stage::CopySections: return "copy-sections";
    case Stage::Relocate: return "relocate";
    case Stage::Imports: return "imports";
    case Stage::Protect: return "protect";
    case Stage::ExceptionTable: return "exception-table";
    case Stage::Tls: return "tls";
    case Stage::EntryPoint: return "entry-point";
    case Stage::Done: return "done";
    default: return "unknown";
    }
}

struct Module {
    uintptr_t base = 0;
    uint32_t entry_rva = 0;
    uint32_t exception_rva = 0;
    uint32_t exception_size = 0;
    bool exception_registered = false;
};

struct Status {
    bool ok = false;
    DWORD error = 0;
    Stage stage = Stage::None;
    Module module{};
};

struct Options {
    bool run_tls_callbacks = true;
    bool register_exception_table = true;
    bool resolve_delay_imports = true;
    bool wipe_headers = false;
    DWORD entry_timeout_ms = 30000;
    DWORD call_timeout_ms = 15000;
};

namespace detail {

inline Status Fail(Stage stage, DWORD error) {
    Status status;
    status.ok = false;
    status.error = error;
    status.stage = stage;
    return status;
}

inline bool Read(HANDLE process, uintptr_t address, void* buffer, size_t size) {
    SIZE_T done = 0;
    return ReadProcessMemory(process, reinterpret_cast<LPCVOID>(address), buffer, size, &done) &&
           done == size;
}

inline bool Write(HANDLE process, uintptr_t address, const void* buffer, size_t size) {
    SIZE_T done = 0;
    return WriteProcessMemory(process, reinterpret_cast<LPVOID>(address), buffer, size, &done) &&
           done == size;
}

inline bool ReadCString(HANDLE process, uintptr_t address, std::string& out, size_t cap = 512) {
    out.clear();
    char chunk[64];
    for (size_t offset = 0; offset < cap; offset += sizeof(chunk)) {
        const size_t left = cap - offset;
        const size_t want = left < sizeof(chunk) ? left : sizeof(chunk);
        if (!Read(process, address + offset, chunk, want)) return false;
        for (size_t i = 0; i < want; ++i) {
            if (chunk[i] == '\0') return true;
            out.push_back(chunk[i]);
        }
    }
    return true;
}

inline std::wstring Widen(const char* text) {
    if (!text || !*text) return std::wstring();
    const int needed = MultiByteToWideChar(CP_ACP, 0, text, -1, nullptr, 0);
    if (needed <= 0) return std::wstring();
    std::wstring wide(static_cast<size_t>(needed - 1), L'\0');
    MultiByteToWideChar(CP_ACP, 0, text, -1, &wide[0], needed);
    return wide;
}

inline bool ModuleBase(HANDLE process, const wchar_t* name, uintptr_t* base) {
    const DWORD pid = GetProcessId(process);
    if (!pid) return false;

    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snapshot == INVALID_HANDLE_VALUE) return false;

    MODULEENTRY32W entry{};
    entry.dwSize = sizeof(entry);

    bool found = false;
    for (BOOL ok = Module32FirstW(snapshot, &entry); ok; ok = Module32NextW(snapshot, &entry)) {
        if (_wcsicmp(entry.szModule, name) == 0) {
            *base = reinterpret_cast<uintptr_t>(entry.modBaseAddr);
            found = true;
            break;
        }
    }

    CloseHandle(snapshot);
    return found;
}

inline bool ResolveExport(HANDLE process, uintptr_t module, const char* name, uint32_t ordinal,
                          uint64_t* address, int depth = 0);

// Calls fn(a0, a1, a2) on a fresh thread inside the target and stores RAX in
// `result`. The stub keeps the result pointer above the shadow space so the
// callee cannot clobber it.
inline bool CallStub(HANDLE process, uint64_t fn, uint64_t a0, uint64_t a1, uint64_t a2,
                     uint64_t* result, DWORD timeout_ms, bool* timed_out = nullptr) {
    if (timed_out) *timed_out = false;

    uint8_t stub[80] = {
        0x48, 0x83, 0xEC, 0x38,                          // sub rsp, 0x38
        0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0,              // mov rax, resultPtr
        0x48, 0x89, 0x44, 0x24, 0x28,                    // mov [rsp+0x28], rax
        0x48, 0xB9, 0, 0, 0, 0, 0, 0, 0, 0,              // mov rcx, a0
        0x48, 0xBA, 0, 0, 0, 0, 0, 0, 0, 0,              // mov rdx, a1
        0x49, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0,              // mov r8,  a2
        0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0,              // mov rax, fn
        0xFF, 0xD0,                                      // call rax
        0x48, 0x8B, 0x4C, 0x24, 0x28,                    // mov rcx, [rsp+0x28]
        0x48, 0x89, 0x01,                                // mov [rcx], rax
        0x48, 0x83, 0xC4, 0x38,                          // add rsp, 0x38
        0xC3,                                            // ret
    };

    void* remote_result = VirtualAllocEx(process, nullptr, sizeof(uint64_t),
                                         MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote_result) return false;
    uint64_t zero = 0;
    Write(process, reinterpret_cast<uintptr_t>(remote_result), &zero, sizeof(zero));

    void* remote_stub = VirtualAllocEx(process, nullptr, sizeof(stub),
                                       MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote_stub) {
        VirtualFreeEx(process, remote_result, 0, MEM_RELEASE);
        return false;
    }

    const uint64_t result_ptr = reinterpret_cast<uint64_t>(remote_result);
    std::memcpy(stub + 6, &result_ptr, sizeof(result_ptr));
    std::memcpy(stub + 21, &a0, sizeof(a0));
    std::memcpy(stub + 31, &a1, sizeof(a1));
    std::memcpy(stub + 41, &a2, sizeof(a2));
    std::memcpy(stub + 51, &fn, sizeof(fn));

    bool ok = Write(process, reinterpret_cast<uintptr_t>(remote_stub), stub, sizeof(stub));
    DWORD old = 0;
    if (ok) {
        ok = VirtualProtectEx(process, remote_stub, sizeof(stub), PAGE_EXECUTE_READ, &old) != FALSE;
    }

    HANDLE thread = nullptr;
    if (ok) {
        thread = CreateRemoteThread(process, nullptr, 0,
                                    reinterpret_cast<LPTHREAD_START_ROUTINE>(remote_stub),
                                    nullptr, 0, nullptr);
        ok = thread != nullptr;
    }

    if (ok) {
        const DWORD wait = WaitForSingleObject(thread, timeout_ms);
        if (wait != WAIT_OBJECT_0) {
            if (timed_out && wait == WAIT_TIMEOUT) *timed_out = true;
            ok = false;
        } else if (result) {
            ok = Read(process, result_ptr, result, sizeof(*result));
        }
        CloseHandle(thread);
    }

    VirtualFreeEx(process, remote_stub, 0, MEM_RELEASE);
    VirtualFreeEx(process, remote_result, 0, MEM_RELEASE);
    return ok;
}

inline bool LoadLibraryRemote(HANDLE process, const wchar_t* path, uintptr_t* out) {
    uintptr_t kernel32 = 0;
    if (!ModuleBase(process, L"kernel32.dll", &kernel32)) return false;

    uint64_t load_library = 0;
    if (!ResolveExport(process, kernel32, "LoadLibraryW", 0, &load_library)) return false;

    const size_t bytes = (wcslen(path) + 1) * sizeof(wchar_t);
    void* remote_name = VirtualAllocEx(process, nullptr, bytes,
                                       MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote_name) return false;

    const bool written = Write(process, reinterpret_cast<uintptr_t>(remote_name), path, bytes);
    uint64_t result = 0;
    const bool called = written && CallStub(process, load_library,
                                             reinterpret_cast<uint64_t>(remote_name), 0, 0,
                                             &result, 15000);
    VirtualFreeEx(process, remote_name, 0, MEM_RELEASE);

    if (!called || !result) return false;
    *out = static_cast<uintptr_t>(result);
    return true;
}

inline bool ResolveExport(HANDLE process, uintptr_t module, const char* name, uint32_t ordinal,
                          uint64_t* address, int depth) {
    if (!module || depth > 8) return false;

    IMAGE_DOS_HEADER dos{};
    if (!Read(process, module, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE) return false;

    IMAGE_NT_HEADERS64 nt{};
    if (!Read(process, module + dos.e_lfanew, &nt, sizeof(nt))) return false;
    if (nt.Signature != IMAGE_NT_SIGNATURE ||
        nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return false;
    }

    const auto& directory = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!directory.VirtualAddress || directory.Size < sizeof(IMAGE_EXPORT_DIRECTORY)) return false;

    IMAGE_EXPORT_DIRECTORY exports{};
    if (!Read(process, module + directory.VirtualAddress, &exports, sizeof(exports))) return false;
    if (!exports.NumberOfFunctions || !exports.AddressOfFunctions) return false;

    DWORD index = 0xFFFFFFFFu;
    if (name) {
        const DWORD limit = exports.NumberOfNames < 65536 ? exports.NumberOfNames : 65536;
        for (DWORD i = 0; i < limit; ++i) {
            DWORD name_rva = 0;
            if (!Read(process, module + exports.AddressOfNames + i * 4, &name_rva, 4) || !name_rva) {
                continue;
            }
            std::string candidate;
            if (!ReadCString(process, module + name_rva, candidate, 256)) continue;
            if (candidate != name) continue;

            WORD ordinal_index = 0;
            if (!Read(process, module + exports.AddressOfNameOrdinals + i * 2,
                      &ordinal_index, 2)) {
                return false;
            }
            index = ordinal_index;
            break;
        }
        if (index == 0xFFFFFFFFu) return false;
    } else {
        if (ordinal < exports.Base) return false;
        index = ordinal - exports.Base;
    }

    if (index >= exports.NumberOfFunctions) return false;

    DWORD function_rva = 0;
    if (!Read(process, module + exports.AddressOfFunctions + index * 4, &function_rva, 4) ||
        !function_rva) {
        return false;
    }

    const DWORD directory_end = directory.VirtualAddress + directory.Size;
    if (function_rva >= directory.VirtualAddress && function_rva < directory_end) {
        // Forwarded export: "MODULE.Function" or "MODULE.#123".
        std::string forwarder;
        if (!ReadCString(process, module + function_rva, forwarder, 256)) return false;

        const size_t dot = forwarder.find('.');
        if (dot == std::string::npos || dot + 1 >= forwarder.size()) return false;

        std::string module_name = forwarder.substr(0, dot);
        std::string target = forwarder.substr(dot + 1);

        std::wstring wide = Widen(module_name.c_str());
        if (wide.size() < 4 || _wcsicmp(wide.c_str() + wide.size() - 4, L".dll") != 0) {
            wide += L".dll";
        }

        uintptr_t forwarded_module = 0;
        if (!ModuleBase(process, wide.c_str(), &forwarded_module)) return false;

        if (!target.empty() && target[0] == '#') {
            const unsigned long forwarded_ordinal = std::strtoul(target.c_str() + 1, nullptr, 10);
            return ResolveExport(process, forwarded_module, nullptr,
                                 static_cast<uint32_t>(forwarded_ordinal), address, depth + 1);
        }
        return ResolveExport(process, forwarded_module, target.c_str(), 0, address, depth + 1);
    }

    *address = module + function_rva;
    return true;
}

inline bool Relocate(uint8_t* image, uintptr_t remote_base, const IMAGE_NT_HEADERS64* nt) {
    const auto delta = static_cast<intptr_t>(remote_base - nt->OptionalHeader.ImageBase);
    if (delta == 0) return true;

    const auto& directory = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (!directory.VirtualAddress || directory.Size < sizeof(IMAGE_BASE_RELOCATION)) {
        return false;
    }

    uint8_t* cursor = image + directory.VirtualAddress;
    uint8_t* end = cursor + directory.Size;

    while (cursor + sizeof(IMAGE_BASE_RELOCATION) <= end) {
        auto* block = reinterpret_cast<IMAGE_BASE_RELOCATION*>(cursor);
        if (!block->SizeOfBlock || cursor + block->SizeOfBlock > end) break;

        const DWORD count = (block->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
        auto* entries = reinterpret_cast<WORD*>(block + 1);

        for (DWORD i = 0; i < count; ++i) {
            const WORD type = entries[i] >> 12;
            const WORD offset = entries[i] & 0x0FFF;
            uint8_t* patch = image + block->VirtualAddress + offset;

            switch (type) {
            case IMAGE_REL_BASED_ABSOLUTE:
                break;
            case IMAGE_REL_BASED_DIR64:
                *reinterpret_cast<uint64_t*>(patch) += static_cast<uint64_t>(delta);
                break;
            case IMAGE_REL_BASED_HIGHLOW:
                *reinterpret_cast<uint32_t*>(patch) += static_cast<uint32_t>(delta);
                break;
            case IMAGE_REL_BASED_HIGH:
                *reinterpret_cast<uint16_t*>(patch) +=
                    static_cast<uint16_t>(static_cast<uint64_t>(delta) >> 16);
                break;
            case IMAGE_REL_BASED_LOW:
                *reinterpret_cast<uint16_t*>(patch) += static_cast<uint16_t>(delta);
                break;
            default:
                return false;
            }
        }

        cursor += block->SizeOfBlock;
    }

    return true;
}

inline bool ResolveImports(HANDLE process, uint8_t* image, IMAGE_NT_HEADERS64* nt) {
    const auto& directory = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!directory.VirtualAddress || !directory.Size) return true;

    auto* descriptor = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(image + directory.VirtualAddress);

    for (DWORD i = 0; descriptor->Name && i < 4096; ++i, ++descriptor) {
        const char* module_name = reinterpret_cast<const char*>(image + descriptor->Name);
        const std::wstring wide = Widen(module_name);
        if (wide.empty()) return false;

        uintptr_t remote_module = 0;
        if (!ModuleBase(process, wide.c_str(), &remote_module) &&
            !LoadLibraryRemote(process, wide.c_str(), &remote_module)) {
            return false;
        }

        auto* thunk = reinterpret_cast<IMAGE_THUNK_DATA64*>(
            image + (descriptor->OriginalFirstThunk ? descriptor->OriginalFirstThunk
                                                    : descriptor->FirstThunk));
        auto* iat = reinterpret_cast<IMAGE_THUNK_DATA64*>(image + descriptor->FirstThunk);

        for (; thunk->u1.AddressOfData; ++thunk, ++iat) {
            uint64_t address = 0;
            if (IMAGE_SNAP_BY_ORDINAL64(thunk->u1.Ordinal)) {
                const auto ordinal = static_cast<uint32_t>(IMAGE_ORDINAL64(thunk->u1.Ordinal));
                if (!ResolveExport(process, remote_module, nullptr, ordinal, &address)) return false;
            } else {
                auto* import = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(
                    image + thunk->u1.AddressOfData);
                if (!ResolveExport(process, remote_module,
                                   reinterpret_cast<const char*>(import->Name), 0, &address)) {
                    return false;
                }
            }
            iat->u1.Function = address;
        }
    }

    return true;
}

// Delay import descriptors are read as raw DWORDs so the code does not depend
// on the field names of the SDK's IMAGE_DELAYLOAD_DESCRIPTOR.
struct DelayDescriptor {
    DWORD attributes;
    DWORD dll_name;
    DWORD module_handle;
    DWORD iat;
    DWORD int_table;
    DWORD bound_iat;
    DWORD unload_iat;
    DWORD timestamp;
};

inline bool ResolveDelayImports(HANDLE process, uint8_t* image, IMAGE_NT_HEADERS64* nt) {
    auto& directory = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT];
    if (!directory.VirtualAddress || !directory.Size) return true;

    auto* descriptor = reinterpret_cast<DelayDescriptor*>(image + directory.VirtualAddress);
    const uintptr_t image_base = nt->OptionalHeader.ImageBase;

    for (DWORD i = 0; descriptor->dll_name && i < 4096; ++i, ++descriptor) {
        const bool rva_based = (descriptor->attributes & 1) != 0;
        const auto adjust = [&](DWORD value) -> uintptr_t {
            return rva_based ? value : static_cast<uintptr_t>(value - image_base);
        };

        const char* module_name = reinterpret_cast<const char*>(image + adjust(descriptor->dll_name));
        const std::wstring wide = Widen(module_name);
        if (wide.empty()) return false;

        uintptr_t remote_module = 0;
        if (!ModuleBase(process, wide.c_str(), &remote_module) &&
            !LoadLibraryRemote(process, wide.c_str(), &remote_module)) {
            return false;
        }

        auto* thunk = reinterpret_cast<IMAGE_THUNK_DATA64*>(
            image + adjust(descriptor->int_table ? descriptor->int_table : descriptor->iat));
        auto* iat = reinterpret_cast<IMAGE_THUNK_DATA64*>(image + adjust(descriptor->iat));

        for (; thunk->u1.AddressOfData; ++thunk, ++iat) {
            uint64_t address = 0;
            if (IMAGE_SNAP_BY_ORDINAL64(thunk->u1.Ordinal)) {
                const auto ordinal = static_cast<uint32_t>(IMAGE_ORDINAL64(thunk->u1.Ordinal));
                if (!ResolveExport(process, remote_module, nullptr, ordinal, &address)) return false;
            } else {
                auto* import = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(
                    image + thunk->u1.AddressOfData);
                if (!ResolveExport(process, remote_module,
                                   reinterpret_cast<const char*>(import->Name), 0, &address)) {
                    return false;
                }
            }
            iat->u1.Function = address;
        }
    }

    // Everything is bound eagerly; stop the CRT delay-load helper from
    // resolving the same table again.
    directory.VirtualAddress = 0;
    directory.Size = 0;
    return true;
}

inline bool ProtectImage(HANDLE process, uintptr_t base, const IMAGE_NT_HEADERS64* nt) {
    DWORD old = 0;
    if (!VirtualProtectEx(process, reinterpret_cast<void*>(base),
                          nt->OptionalHeader.SizeOfHeaders, PAGE_READONLY, &old)) {
        return false;
    }

    const auto* section = IMAGE_FIRST_SECTION(nt);
    for (UINT i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++section) {
        if (!section->Misc.VirtualSize) continue;

        DWORD protection = PAGE_READONLY;
        if (section->Characteristics & IMAGE_SCN_MEM_EXECUTE) {
            protection = (section->Characteristics & IMAGE_SCN_MEM_WRITE)
                             ? PAGE_EXECUTE_READWRITE
                             : PAGE_EXECUTE_READ;
        } else if (section->Characteristics & IMAGE_SCN_MEM_WRITE) {
            protection = PAGE_READWRITE;
        }

        DWORD previous = 0;
        if (!VirtualProtectEx(process, reinterpret_cast<void*>(base + section->VirtualAddress),
                              section->Misc.VirtualSize, protection, &previous)) {
            return false;
        }
    }

    return true;
}

inline uintptr_t RemoteRoutine(HANDLE process, const wchar_t* module_name, const char* export_name) {
    uintptr_t module = 0;
    if (!ModuleBase(process, module_name, &module)) return 0;

    uint64_t routine = 0;
    if (!ResolveExport(process, module, export_name, 0, &routine)) return 0;
    return static_cast<uintptr_t>(routine);
}

}  // namespace detail

// Maps a PE image that is already in memory. The image is never written to disk.
inline Status MapImage(HANDLE process, const void* pe, size_t pe_size, const Options& options = {}) {
    using namespace detail;
    using Stage_ = Stage;

    if (!process || !pe || pe_size < sizeof(IMAGE_DOS_HEADER)) {
        return Fail(Stage_::Validate, ERROR_INVALID_PARAMETER);
    }

    const auto* dos = static_cast<const IMAGE_DOS_HEADER*>(pe);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return Fail(Stage_::Validate, ERROR_BAD_FORMAT);

    const size_t nt_offset = static_cast<size_t>(dos->e_lfanew);
    if (nt_offset + sizeof(IMAGE_NT_HEADERS64) > pe_size) {
        return Fail(Stage_::Validate, ERROR_BAD_FORMAT);
    }

    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(
        static_cast<const uint8_t*>(pe) + nt_offset);

    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return Fail(Stage_::Validate, ERROR_BAD_EXE_FORMAT);
    }

    if (nt->FileHeader.NumberOfSections > 96) return Fail(Stage_::Validate, ERROR_BAD_EXE_FORMAT);
    if (nt->OptionalHeader.SizeOfImage < nt->OptionalHeader.SizeOfHeaders ||
        nt->OptionalHeader.SizeOfImage > 512u * 1024u * 1024u) {
        return Fail(Stage_::Validate, ERROR_BAD_EXE_FORMAT);
    }
    if (nt->OptionalHeader.SizeOfHeaders > pe_size) return Fail(Stage_::Validate, ERROR_BAD_EXE_FORMAT);
    if (nt->OptionalHeader.AddressOfEntryPoint >= nt->OptionalHeader.SizeOfImage) {
        return Fail(Stage_::Validate, ERROR_BAD_EXE_FORMAT);
    }

    const SIZE_T image_size = nt->OptionalHeader.SizeOfImage;

    // Prefer the preferred base so images without relocations still map.
    void* remote_image = VirtualAllocEx(process,
                                        reinterpret_cast<void*>(nt->OptionalHeader.ImageBase),
                                        image_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote_image) {
        remote_image = VirtualAllocEx(process, nullptr, image_size,
                                      MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    }
    if (!remote_image) return Fail(Stage_::Allocate, GetLastError());

    const auto remote_base = reinterpret_cast<uintptr_t>(remote_image);

    std::vector<uint8_t> image(image_size, 0);
    std::memcpy(image.data(), pe, nt->OptionalHeader.SizeOfHeaders);

    const auto* section = IMAGE_FIRST_SECTION(nt);
    for (UINT i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++section) {
        if (!section->SizeOfRawData) continue;

        const uint64_t raw_end = static_cast<uint64_t>(section->PointerToRawData) +
                                 section->SizeOfRawData;
        const uint64_t virtual_end = static_cast<uint64_t>(section->VirtualAddress) +
                                     section->SizeOfRawData;
        if (raw_end > pe_size || virtual_end > image_size) {
            VirtualFreeEx(process, remote_image, 0, MEM_RELEASE);
            return Fail(Stage_::CopySections, ERROR_BAD_EXE_FORMAT);
        }

        std::memcpy(image.data() + section->VirtualAddress,
                    static_cast<const uint8_t*>(pe) + section->PointerToRawData,
                    section->SizeOfRawData);
    }

    auto* local_nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(image.data() + nt_offset);

    if (!Relocate(image.data(), remote_base, local_nt)) {
        VirtualFreeEx(process, remote_image, 0, MEM_RELEASE);
        return Fail(Stage_::Relocate, ERROR_BAD_EXE_FORMAT);
    }

    if (!ResolveImports(process, image.data(), local_nt)) {
        VirtualFreeEx(process, remote_image, 0, MEM_RELEASE);
        return Fail(Stage_::Imports, GetLastError());
    }

    if (options.resolve_delay_imports && !ResolveDelayImports(process, image.data(), local_nt)) {
        VirtualFreeEx(process, remote_image, 0, MEM_RELEASE);
        return Fail(Stage_::Imports, GetLastError());
    }

    if (!Write(process, remote_base, image.data(), image_size)) {
        VirtualFreeEx(process, remote_image, 0, MEM_RELEASE);
        return Fail(Stage_::Imports, GetLastError());
    }

    FlushInstructionCache(process, remote_image, image_size);

    if (!ProtectImage(process, remote_base, local_nt)) {
        VirtualFreeEx(process, remote_image, 0, MEM_RELEASE);
        return Fail(Stage_::Protect, GetLastError());
    }

    Module module;
    module.base = remote_base;
    module.entry_rva = local_nt->OptionalHeader.AddressOfEntryPoint;

    const auto& exception_directory =
        local_nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    module.exception_rva = exception_directory.VirtualAddress;
    module.exception_size = exception_directory.Size;

    if (options.register_exception_table && exception_directory.VirtualAddress &&
        exception_directory.Size >= sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY)) {
        const uintptr_t add_table = RemoteRoutine(process, L"ntdll.dll", "RtlAddFunctionTable");
        if (add_table) {
            uint64_t added = 0;
            const DWORD count = exception_directory.Size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY);
            if (CallStub(process, add_table, remote_base + exception_directory.VirtualAddress,
                         count, remote_base, &added, options.call_timeout_ms) &&
                added != 0) {
                module.exception_registered = true;
            }
        }
    }

    if (options.run_tls_callbacks) {
        const auto& tls_directory =
            local_nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
        if (tls_directory.VirtualAddress && tls_directory.Size >= sizeof(IMAGE_TLS_DIRECTORY64)) {
            auto* tls = reinterpret_cast<IMAGE_TLS_DIRECTORY64*>(
                image.data() + tls_directory.VirtualAddress);
            if (tls->AddressOfCallBacks) {
                const uintptr_t callbacks_offset = tls->AddressOfCallBacks - remote_base;
                if (callbacks_offset + sizeof(uint64_t) <= image_size) {
                    auto* callbacks = reinterpret_cast<uint64_t*>(image.data() + callbacks_offset);
                    for (int i = 0; i < 64 && callbacks[i]; ++i) {
                        CallStub(process, callbacks[i], remote_base, DLL_PROCESS_ATTACH, 0,
                                 nullptr, options.call_timeout_ms);
                    }
                }
            }
        }
    }

    uint64_t entry_result = 0;
    bool timed_out = false;
    const bool called = CallStub(
        process, remote_base + module.entry_rva, remote_base, DLL_PROCESS_ATTACH, 0,
        &entry_result, options.entry_timeout_ms, &timed_out);

    if (!called) {
        Status status;
        status.ok = false;
        status.error = timed_out ? ERROR_TIMEOUT : GetLastError();
        status.stage = Stage_::EntryPoint;
        status.module = module;
        // A timed out entry point may still be running; never free it here.
        if (!timed_out) VirtualFreeEx(process, remote_image, 0, MEM_RELEASE);
        return status;
    }

    if (entry_result == 0) {
        VirtualFreeEx(process, remote_image, 0, MEM_RELEASE);
        return Fail(Stage_::EntryPoint, ERROR_DLL_INIT_FAILED);
    }

    if (options.wipe_headers) {
        std::vector<uint8_t> zeros(nt->OptionalHeader.SizeOfHeaders, 0);
        DWORD old = 0;
        if (VirtualProtectEx(process, remote_image, nt->OptionalHeader.SizeOfHeaders,
                             PAGE_READWRITE, &old)) {
            Write(process, remote_base, zeros.data(), zeros.size());
            VirtualProtectEx(process, remote_image, nt->OptionalHeader.SizeOfHeaders,
                             PAGE_READONLY, &old);
        }
    }

    Status status;
    status.ok = true;
    status.error = 0;
    status.stage = Stage_::Done;
    status.module = module;
    return status;
}

inline Status MapFile(HANDLE process, const wchar_t* path, const Options& options = {}) {
    using namespace detail;

    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return Fail(Stage::Validate, GetLastError());

    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file, &size) || size.QuadPart <= 0 || size.QuadPart > 256ll * 1024 * 1024) {
        const DWORD error = GetLastError();
        CloseHandle(file);
        return Fail(Stage::Validate, error ? error : ERROR_FILE_INVALID);
    }

    std::vector<uint8_t> bytes(static_cast<size_t>(size.QuadPart));
    DWORD read = 0;
    const bool ok = ReadFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &read, nullptr) &&
                    read == bytes.size();
    const DWORD error = GetLastError();
    CloseHandle(file);

    if (!ok) return Fail(Stage::Validate, error);

    return MapImage(process, bytes.data(), bytes.size(), options);
}

inline bool CallExport(HANDLE process, uintptr_t module_base, const char* export_name,
                       uint64_t a0 = 0, uint64_t a1 = 0, uint64_t a2 = 0,
                       uint64_t* result = nullptr, DWORD timeout_ms = 15000) {
    uint64_t address = 0;
    if (!detail::ResolveExport(process, module_base, export_name, 0, &address)) return false;
    return detail::CallStub(process, address, a0, a1, a2, result, timeout_ms);
}

inline bool Unmap(HANDLE process, const Module& module, DWORD timeout_ms = 5000) {
    if (!process || !module.base) return false;

    detail::CallStub(process, module.base + module.entry_rva, module.base, DLL_PROCESS_DETACH, 0,
                     nullptr, timeout_ms);

    if (module.exception_registered) {
        const uintptr_t remove_table =
            detail::RemoteRoutine(process, L"ntdll.dll", "RtlDeleteFunctionTable");
        if (remove_table) {
            detail::CallStub(process, remove_table, module.base + module.exception_rva, 0, 0,
                             nullptr, timeout_ms);
        }
    }

    return VirtualFreeEx(process, reinterpret_cast<void*>(module.base), 0, MEM_RELEASE) != FALSE;
}

}  // namespace mm
}  // namespace nvsp

// ============================================================================
// Public API
// ============================================================================

namespace nvsp {

struct Config {
    // Process whose visible top-level windows are hidden from capture.
    // nullptr or empty = the calling process. A pid wins over a name.
    const wchar_t* target = nullptr;
    DWORD pid = 0;

    // 0 = off, 1 = WDA_MONITOR, 2 = WDA_EXCLUDEFROMCAPTURE.
    int mode = 2;

    // Patch NVIDIA's capture processes so ShadowPlay keeps recording while
    // the window is excluded. The session is pinned to DXGI Desktop
    // Duplication; WGC is not touched. Needs administrator rights. Turn it off
    // if you only record with OBS, which honors the affinity by itself.
    bool capture_hook = true;

    // How often the background thread re-applies everything, in milliseconds.
    DWORD sync_interval_ms = 2000;
};

struct Info {
    bool running = false;
    bool enabled = false;
    int capture_processes = 0;  // NVIDIA processes currently running the hook
    int capture_hooked = 0;     // ... of those, patched at install time
    int target_processes = 0;   // processes currently running the payload half
    int windows = 0;            // windows this process marked itself
};

namespace detail {

constexpr const wchar_t* kCaptureProcesses[] = {
    L"nvcontainer.exe",
    L"nvidia overlay.exe",
    L"nvsphelper64.exe",
};

struct Session {
    DWORD pid = 0;
    uintptr_t base = 0;
    uint32_t entry_rva = 0;
    uint32_t exception_rva = 0;
    uint32_t exception_size = 0;
    bool exception_registered = false;
    bool capture = false;
    bool active = true;  // false = mapped, standing down, not applying anything
    uint64_t status = 0;
};

struct State {
    State() { InitializeCriticalSection(&lock); }
    ~State() {
        // A host that exits without Stop() must not leave the worker touching
        // a half-destroyed state.
        if (stop_event) SetEvent(stop_event);
        if (worker) {
            WaitForSingleObject(worker, 5000);
            CloseHandle(worker);
            worker = nullptr;
        }
        DeleteCriticalSection(&lock);
    }

    CRITICAL_SECTION lock;
    bool running = false;
    bool starting = false;
    LONG enabled = 1;
    LONG ejected = 0;
    bool self = true;
    bool capture_hook = true;
    int mode = 2;
    DWORD interval = 2000;
    DWORD target_pid = 0;
    std::wstring target_image;
    std::wstring error;
    std::vector<uint8_t> image;
    std::vector<Session> sessions;
    std::vector<HWND> windows;
    HANDLE stop_event = nullptr;
    HANDLE wake_event = nullptr;
    HANDLE worker = nullptr;
};

inline State& GetState() {
    static State state;
    return state;
}

struct Guard {
    CRITICAL_SECTION& section;
    explicit Guard(CRITICAL_SECTION& value) : section(value) { EnterCriticalSection(&section); }
    ~Guard() { LeaveCriticalSection(&section); }
    Guard(const Guard&) = delete;
    Guard& operator=(const Guard&) = delete;
};

inline void SetError(const wchar_t* format, ...) {
    wchar_t buffer[512] = {};
    va_list args;
    va_start(args, format);
    _vsnwprintf_s(buffer, std::size(buffer), _TRUNCATE, format, args);
    va_end(args);

    State& state = GetState();
    Guard guard(state.lock);
    state.error = buffer;
}

inline std::wstring OwnImageName() {
    wchar_t path[MAX_PATH * 2] = {};
    const DWORD length = GetModuleFileNameW(nullptr, path, static_cast<DWORD>(std::size(path)));
    if (!length || length >= std::size(path)) return std::wstring();

    std::wstring value(path, length);
    const size_t slash = value.find_last_of(L"\\/");
    return slash == std::wstring::npos ? value : value.substr(slash + 1);
}

// ---------------------------------------------------------------------------
// Embedded image
// ---------------------------------------------------------------------------
// The DLL image, base64 encoded by src/generator after the image is built. It
// is decoded once in Start() and mapped straight from memory: no file on disk,
// nothing next to the exe.
inline const char kImageBase64[] =
"TVqQAAMAAAAEAAAA//8AALgAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAEAAA4fug4AtAnNIbgBTM0hVGhpcyBwcm9ncmFtIGNhbm5vdCBiZSBydW4gaW4gRE9TIG1vZGUuDQ0KJAAAAAAAAAB09m+MMJcB3zCXAd8wlwHfe+8C3jeXAd977wTet5cB33vvBd46lwHftx4C3jmXAd+3HgXeIJcB37ceBN4VlwHfe+8A3jeXAd8wlwDfQJcB364eCN4zlwHfrh4B3jGXAd+uHv7fMZcB364eA94xlwHfUmljaDCXAd8AAAAAAAAAAAAAAAAAAAAAUEUAAGSGBgBcmbl1AAAAAAAAAADwACIgCwIOLACmAQAAEgEAAAAAAGRXAAAAEAAAAAAAgAEAAAAAEAAAAAIAAAYAAAAAAAAABgAAAAAAAAAAAAMAAAQAAAAAAAACAGABAAAQAAAAAAAAEAAAAAAAAAAAEAAAAAAAABAAAAAAAAAAAAAAEAAAAGB6AgBQAQAAsHsCAFAAAAAA4AIA4AEAAADAAgAoGgAAAAAAAAAAAAAA8AIAzAYAAEBSAgA4AAAAAAAAAAAAAAAAAAAAAAAAAABUAgAoAAAAAFECAEABAAAAAAAAAAAAAADAAQD4AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAALnRleHQAAABgpQEAABAAAACmAQAABAAAAAAAAAAAAAAAAAAAIAAAYC5yZGF0YQAA1MUAAADAAQAAxgAAAKoBAAAAAAAAAAAAAAAAAEAAAEAuZGF0YQAAAKAkAAAAkAIAAAwAAABwAgAAAAAAAAAAAAAAAABAAADALnBkYXRhAAAoGgAAAMACAAAcAAAAfAIAAAAAAAAAAAAAAAAAQAAAQC5yc3JjAAAA4AEAAADgAgAAAgAAAJgCAAAAAAAAAAAAAAAAAEAAAEAucmVsb2MAAMwGAAAA8AIAAAgAAACaAgAAAAAAAAAAAAAAAABAAABCAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEiNBbmcAgDDzMzMzMzMzMxMiUQkGEyJTCQgU1VWV0iD7DhJi/BIjWwkeEiL+kiL2ejL////SIlsJChMi85Mi8dIx0QkIAAAAABIi9NIiwhIg8kC6BTCAACFwLn/////D0jBSIPEOF9eXVvDzMzMzMxAU0iD7CBJi9jw/wXkoAIASIsFwaACAEiFwHULuAVAAIBIg8QgW8P/0IXAeBlIhdt0FIN7GAB0DsdDGAAAAADw/wU2nAIASIPEIFvDzMzMzEBVVkFWSIHsIAEAAEiLBS1/AgBIM8RIiYQkEAEAAEyL8UiNDdg2AgD/FZqvAQBIi8hIjRUINwIA/xV6rwEASIvoSIXAdSlIjQ3TNgIA/xV1rwEASIvISI0V4zYCAP8VVa8BAEiL6EiFwA+ExwAAAA9XwEiJnCRIAQAASI1MJEBIibwkUAEAAA8RRCRADxFEJFAPEUQkYP8VDK8BAItcJERJi8a+AQAAAEiJdCQ4SI17/0j310kj/kgrx0iJRCQw/xWLrgEARIvORIvDSIvISIvXSI1EJDBIiUQkIP/VSIu8JFABAABIi5wkSAEAAIXAdUnwD8E1D5sCAP/Gg/4EfzYz0kiNTCRwQbigAAAA6A6SAQD/FWiuAQBMjQVBNgIATIl0JCBEi8hIjUwkcLqgAAAA6Br+//8ywOsEQA+2xkiLjCQQAQAASDPM6LJBAABIgcQgAQAAQV5eXcPMzMzMzMxJgfgAAAEAD4L0AAAATIvcVVZXSIHsoAEAAEiLBb99AgBIM8RIiYQkgAEAAEmJW+BJi/hNiXPYSI0d8jsCAEyNNRs8AgBIi+pIi/EPH0QAAEiLE0nHwP////9mDx9EAABJ/8BCgDwCAHX2SIvP6KKhAACFwHQLSIPDCEk73nXR61a4AQAAAIcFDJ8CAIXAdUcz0kiNTCRAQbhAAQAA6B6RAQD/FbitAQBIiXwkMEyNBaw1AgBIiWwkKEiNTCRATIvOiUQkILpAAQAA6CH9//8zwIcFwZ4CAEiLnCSYAQAATIu0JJABAABIi4wkgAEAAEgzzOipQAAASIHEoAEAAF9eXcPMzMzMzMzMzMzMzMzMzEiJXCQQV0iD7CBIiwVvngIASIvaSIv5SIXAdQtIi1wkOEiDxCBfw0iJdCQw/9BIi/BIhcB0V0iF23RSSI0VLjUCAEiLy+iCwQAASI0VLzUCAEiLy+hzwQAAhcB1MEyLw0iJNWmeAgBIi9dIjQ0rNQIA6Hr+//9Ii3QkMEiNBV4pAABIi1wkOEiDxCBfw0yLw0iNDQU1AgBIi9foUf7//0iLXCQ4SIvGSIt0JDBIg8QgX8PMzMzMzMzMzMzMzMzMzEBTVVdIgexAAQAASIsF/nsCAEgzxEiJhCQgAQAASIsF/J0CAEmL+UiL2kiL6UiFwHUHuP/////reEiJtCQ4AQAA/9CL8IXAeF5Ihdt0WUiF/3RUSIM/AHROSIt7CEiF/3RFM9JIjUwkIEG4AAEAAOh8jwEAD7cDQbj/AAAAZkE7wHMDRIvASIvXSI1MJCDoHZMBAEyNRCQgSIvVSI0NPjQCAOiJ/f//i8ZIi7QkOAEAAEiLjCQgAQAASDPM6A8/AABIgcRAAQAAX11bw8zMzMxMi9xVQVRBVkiD7GBIiwUtewIASDPESIlEJDC4TVoAAEiJVCQgTYvxTYvgSIvpZjkBD4WsAQAASGNBPIE8CFBFAAAPhZsBAACLjAiQAAAAhckPhIwBAACDvCiUAAAAAA+EfgEAAEmJe9hIjTwpTYlr0EUy7U2Je8hFM/9JiVsYSYlz4EQ5fwwPhB8BAAAPHwBBgf8AEAAAD4MPAQAAi08MSAPN6JS/AACFwA+F5QAAAIsHhcAPhNsAAACLTxCFyQ+E0AAAAEiNNChIiwQoSI0cKUiFwA+EuwAAAEgr80iFwA+InQAAAEiDwAJNi8RIA8VMK8APthBCD7YMACvRdQdI/8CFyXXthdJ1eUw5M3R0gz2amwIAQA+NkAAAAIlUJChMjUwkKLoIAAAAQbgEAAAASIvL/xUHqgEAhcB0RkhjFWybAgBMjQU1lwIASIsDTI1MJChIi8r/wkgDyYkVT5sCALoIAAAASYlEyAhJiRzISIvLRItEJChMiTP/FcCpAQBBtQFIi0QeCEiDwwhIhcAPhUv///9Ig8cUQf/Hg38MAHQKSItUJCDp5P7//0iLdCRYQQ+2xUyLbCRISIucJJAAAABIi3wkUEyLfCRASItMJDBIM8zoJz0AAEiDxGBBXkFcXcMywOvlzMzMzMzMzMzMQFZIgexQAgAASIsFQHkCAEgzxEiJhCQwAgAASIvxSIXJdQcywOkPAQAASImsJHACAABIjUwkIDPSQbgIAgAAQDLt6OmMAQBBuAQBAABIjVQkIEiLzv8VHakBAIXAD4TKAAAASImcJGgCAABIjUwkIEiJvCRIAgAAulwAAABMibQkQAIAAOjOTgAASIv4SIXAdAZIg8cC6wVIjXwkIEiNHWw3AgBMjTWdNwIADx9EAABIixNIi8/oAZsAAIXAdAtIg8MISTvedejrS0yNDa/7//9Ii85MjQVFMgIASI0VTjICAOgp/f//TI0NUvz//0iLzkyNBUgyAgAPtthIjRVWMgIA6An9//8PtuhACut0Bv8F95kCAEiLvCRIAgAASIucJGgCAABMi7QkQAIAAEAPtsVIi6wkcAIAAEiLjCQwAgAASDPM6Mc7AABIgcRQAgAAXsPMzMzMzMzMzMzMzMzMzEiJXCQISIl0JBBXSIPsYEiLBdp3AgBIM8RIiUQkWEiNDeMxAgD/FU2oAQBIhcAPhAsBAAAPV8BIjZhIOg0ASIvLSI1UJChBuDAAAABIjbjAxAEADxFEJCgPEUQkOA8RRCRI/xUgqAEASIXAD4TOAAAAgXwkSAAQAAAPhcAAAACDfCRMAQ+EtQAAAEiLS0BIjTXL9///SDvPdAlIO84PhZwAAABIiwdIOwXTNQIAD4WMAAAASItHCEg7Bco1AgB1f8YF/5MCAAFIO851HEiDPWSYAgAASIkdjZgCAHUHSIk9VJgCALAB61lMjUwkIMdEJCAAAAAAuggAAABBuAQAAABIi8v/FeemAQCFwHQySItDQEyNTCQgSIlzQLoIAAAARItEJCBIi8tIiQUKmAIASIkdM5gCAP8VtaYBALAB6wIywEiLTCRYSDPM6GI6AABIi1wkcEiLdCR4SIPEYF/DzMxIiVwkGFdIgeywAAAASIsFfHYCAEgzxEiJhCSgAAAAxgIASIv6SIvZSIXJdQxMjQWIMAIA6QcBAABIiwFIjVQkaMdEJGgAAAAA/1A4RItMJGhBg/kDdBlMjQVmMAIAusAAAABIi8/oNfb//+ndAAAASIsDTI1EJGBIjRWRNAIASMdEJGAAAAAASIvL/xCFwA+IpAAAAEiLTCRgSIXJD4SWAAAAM8BIjVQkcA9XwEiJhCSQAAAADxFEJHCJhCSYAAAADxGEJIAAAABIiwH/UFBIi0wkYEiLAf9QEIuEJJgAAABMjQX4LwIARItMJHC6wAAAAIlEJFBIi8+LhCSQAAAAiUQkSIuEJIwAAACJRCRAi0QkfIlEJDiLRCR4iUQkMIuEJIAAAACJRCQoi0QkdIlEJCDoafX//+sUTI0FkC8CALrAAAAASIvP6FP1//9Ii4wkoAAAAEgzzOjzOAAASIucJNAAAABIgcSwAAAAX8PMzEBTV0iB7FgCAABIiwUPdQIASDPESImEJEACAABMixUtlwIASIvaSIu8JJgCAABNhdJ1CrgFQACA6VABAACLhCSQAgAASIl8JCiJRCQgSIm0JFACAABB/9KL8IXAD4ghAQAASIX/D4QYAQAAi0cIixU8mQIAZUiLDCVYAAAAQbgIAAAASIsM0UiLF0qJHAFKiVQBCDPSQolEARCLRwxCiUQBFEG4wAAAAEiNTCRA6E6IAQBIjVQkQEiLy+jR/f//SI0V6i4CAEiNTCRA6GRIAABIhcB1QkiNFeQuAgBIjUwkQOhOSAAASIXAdSxIjRXeLgIASI1MJEDoOEgAAEiFwHUWSI0V2C4CAEiNTCRA6CJIAABIhcB0bLgBAAAA8A/BBWiVAgD/wIP4DH9Yi18ISI2MJAABAABIiz8z0kG4QAEAAOi6hwEA/xVUpAEAiVwkOEiNTCRASIl8JDBMjQ2vLgIASIlMJChMjQWDLgIASI2MJAABAACJRCQgukABAADorfP//4vGSIu0JFACAABIi4wkQAIAAEgzzOhDNwAASIHEWAIAAF9bw8zMzMzMzMzMzEBVQVZBV0iB7GACAABIiwVccwIASDPESImEJEACAABIgz1RlQIAAEWL+EiL6kyL8Q+EXwEAAIsNxJcCAGVIiwQlWAAAAEiJtCRYAgAAuggAAABIizTISAPySDkuD4UTAQAASIN+CAAPhAgBAAAz0kiNTCRAQbjAAAAA6NGGAQBIjVQkQEiLzehU/P//SI0VbS0CAEiNTCRA6OdGAABIhcB1RkiNFWctAgBIjUwkQOjRRgAASIXAdTBIjRVhLQIASI1MJEDou0YAAEiFwHUaSI0VWy0CAEiNTCRA6KVGAABIhcAPhI0AAAC4AQAAAPAPwQXbkwIA/8CD+Ax/eUiJnCSYAgAASI2MJAABAACLXhAz0kiJvCRQAgAAQbhAAQAASIt+COgohgEA/xXCogEAiVwkOEiNTCRASIl8JDBMjQ0hLQIASIlMJChMjQXxLAIASI2MJAABAACJRCQgukABAADoG/L//0iLvCRQAgAASIucJJgCAAAzwEWLx0iJBkiL1UmLzkiJRgj/FeuTAgBIi7QkWAIAAEiLjCRAAgAASDPM6Is1AABIgcRgAgAAQV9BXl3DzMzMzMzMzMzMzMzMzMxAU1VXQVZBV0iB7GACAABIiwWacQIASDPESImEJEACAABIgz3HkgIAAE2L+UiLvCSwAgAARYvwSIvaSIvpD4QaAQAAM9JIibQkWAIAAEG4wAAAAEiNTCRA6DOFAQBIjVQkQEiLy+i2+v//SI0VzysCAEiNTCRA6ElFAACLtCS4AgAASIXAdUJIjRXCKwIASI1MJEDoLEUAAEiFwHUsSI0VvCsCAEiNTCRA6BZFAABIhcB1FkiNFbYrAgBIjUwkQOgARQAASIXAdGa4AQAAAPAPwQUWjgIA/8CD+Ax/UjPSSI2MJAABAABBuEABAADonoQBAP8VOKEBAIl0JDhIjUwkQEiJfCQwTI0NnysCAEiJTCQoTI0FZysCAEiNjCQAAQAAiUQkILpAAQAA6JHw//+LhCTAAgAATYvPiUQkMEWLxol0JChIi9NIi81IiXwkIP8Vm5ECAEiLtCRYAgAASIuMJEACAABIM8zoAzQAAEiBxGACAABBX0FeX11bw8zMzMxAU1ZXSIHscAMAAEiLBR5wAgBIM8RIiYQkYAMAAEiDPWORAgAASYv4SIvaSIvxD4R5AQAAM9JIjYwk8AAAAEG4wAAAAOjHgwEAM9JIjUwkMEG4wAAAAOi1gwEASI2UJPAAAABIi8voNfn//0iNVCQwSIvP6Cj5//9IjRVBKgIASI2MJPAAAADouEMAAEiFwA+FpwAAAEiNFTQqAgBIjYwk8AAAAOibQwAASIXAD4WKAAAASI0VJyoCAEiNjCTwAAAA6H5DAABIhcB1cUiNFR4qAgBIjYwk8AAAAOhlQwAASIXAdVhIjRXVKQIASI1MJDDoT0MAAEiFwHVCSI0VzykCAEiNTCQw6DlDAABIhcB1LEiNFckpAgBIjUwkMOgjQwAASIXAdRZIjRXDKQIASI1MJDDoDUMAAEiFwHRiuAEAAADwD8EFN5ACAP/Ag/gMf04z0kiNjCSwAQAAQbikAQAA6KuCAQD/FUWfAQBMjQXGKQIAuqQBAABEi8hIjYwksAEAAEiNRCQwSIlEJChIjYQk8AAAAEiJRCQg6KLu//9Mi8dIi9NIi87/FduPAgBIi4wkYAMAAEgzzOgzMgAASIHEcAMAAF9eW8PMzMzMzMzMzEBTVldBVEFWQVdIgeyYAwAASIsFSG4CAEgzxEiJhCSAAwAASIM9tY8CAABBi9lIi7QkAAQAAEWL+EyLpCQQBAAASIv6TIvxD4S/AQAAM9JIiawkkAMAAEG4wAAAAEiNjCQQAQAA6NaBAQAz0kiNTCRQQbjAAAAA6MSBAQBIjZQkEAEAAEiLz+hE9///SI1UJFBIi87oN/f//0iNFVAoAgBIjYwkEAEAAOjHQQAAi6wk8AMAAEiFwA+FpwAAAEiNFTwoAgBIjYwkEAEAAOijQQAASIXAD4WKAAAASI0VLygCAEiNjCQQAQAA6IZBAABIhcB1cUiNFSYoAgBIjYwkEAEAAOhtQQAASIXAdVhIjRXdJwIASI1MJFDoV0EAAEiFwHVCSI0V1ycCAEiNTCRQ6EFBAABIhcB1LEiNFdEnAgBIjUwkUOgrQQAASIXAdRZIjRXLJwIASI1MJFDoFUEAAEiFwHRquAEAAADwD8EFQ44CAP/Ag/gMf1Yz0kiNjCTQAQAAQbikAQAA6LOAAQD/FU2dAQCJbCQ4TI0F6icCAESLyIlcJDBIjUQkULqkAQAASIlEJChIjYwk0AEAAEiNhCQQAQAASIlEJCDoouz//4uEJAgEAABEi8tMiWQkQEWLx4lEJDhIi9eLhCT4AwAASYvOSIl0JDCJRCQoiWwkIP8V3I0CAEiLrCSQAwAASIuMJIADAABIM8zoBDAAAEiBxJgDAABBX0FeQVxfXlvDzMzMQFNBVUiB7BgCAABIiwUebAIASDPESImEJNABAABIiwW0jQIASYvZSIlUJHBMi+pIhcB1CrgFQACA6WwBAAD/0IlEJHiLyIXAD4haAQAATYXtD4RRAQAAQYF9AAAFAAAPgkMBAABBgX0E0AIAAA+CNQEAALgBAAAA8A/BBZiIAgD/wIP4GA+PHQEAAEiJrCQQAgAASI2MJJAAAABIibQkCAIAADPSSIm8JAACAABBuEABAABMiaQk+AEAAEyJtCTwAQAATIm8JOgBAADoQH8BAEiF23QNSIsDSImEJIAAAADrDEjHhCSAAAAAAAAAAEiLRCRwQYtdJEGLfQxBi3UIiwBBi20oRYt1IEWLfRxFi2UQRYttBIlEJHD/FZGbAQBIi4wkgAAAAEyNBWImAgBIiUwkaESLyItMJHC6QAEAAIlcJGCJfCRYiXQkUIlsJEhEiXQkQESJfCQ4RIlkJDBEiWwkKIlMJCBIjYwkkAAAAOjM6v//i0wkeEyLvCToAQAATIu0JPABAABMi6Qk+AEAAEiLvCQAAgAASIu0JAgCAABIi6wkEAIAAIvBSIuMJNABAABIM8zoNi4AAEiBxBgCAABBXVvDzMzMzMzMzMzMzMxAU1ZXSIHsYAIAAEiLBU5qAgBIM8RIiYQkQAIAAEiLBdSLAgBJi/lJi/BIi9pIhcB1CrgFQACA6QkBAABIiawkWAIAAP/Qi+iFwA+I6wAAADPSSI1MJEBBuMAAAADo3n0BAEiNVCRASIvL6GHz//9IjRV6JAIASI1MJEDo9D0AAEiFwHVCSI0VdCQCAEiNTCRA6N49AABIhcB1LEiNFW4kAgBIjUwkQOjIPQAASIXAdRZIjRVoJAIASI1MJEDosj0AAEiFwHR0uAEAAADwD8EFxIYCAP/Ag/gMf2Az0kiNjCQAAQAAQbhAAQAA6FB9AQAz20iF/3QFSIs/6wNIi/tIhfZ0Aose/xXUmQEASIl8JDBMjQUAJQIARIvIiVwkKEiNRCRAukABAABIjYwkAAEAAEiJRCQg6DXp//+LxUiLrCRYAgAASIuMJEACAABIM8zoyywAAEiBxGACAABfXlvDQFNWSIHsSAIAAEiLBe9oAgBIM8RIiYQkMAIAAEiLBX2KAgBJi9lIi/JIhcB1CrgFQACA6agAAABIibwkQAIAAP/Qi/iFwA+IigAAAEiF2w+EgQAAAEiLG0iF23R5M9JIjUwkMEG4wAAAAOhxfAEASI1UJDBIi8vo9PH//7gBAAAA8A/BBVuFAgD/wIP4EH9GM9JIjYwk8AAAAEG4QAEAAOg7fAEA/xXVmAEATI0FJiQCALpAAQAARIvISI2MJPAAAABIjUQkMEiJRCQoSIl0JCDoOuj//4vHSIu8JEACAABIi4wkMAIAAEgzzOjQKwAASIHESAIAAF5bw8zMzMzMzEBVSI1sJMBIgexAAQAASIsF62cCAEgzxEiJRRCAPbGEAgAAdAewAellBAAASImcJFABAABIjQ29IwIASIm0JFgBAABIibwkYAEAAEyJpCQ4AQAATImsJDABAABMibQkKAEAAEyJvCQgAQAA/xUXmAEASIXAD4TdAwAARTP2x0QkbACwAABIjUQkUEyJdCRYSIlEJEhFM8lIjUQkbEyJdCRQSIlEJEBFM8BIjUQkWLoBAAAASIlEJDgzycdEJDAHAAAARIl0JChMiXQkIP8VFpoBAIXAD4h9AwAASIt0JFBIhfYPhG8DAABIizZIjQ0GIwIA/xWQlwEASIvYSIXAD4Q4AwAASItWcEyNRCRguQYAAABMiXQkYP8V+5YBAIXAD4QXAwAASDlcJGAPhQwDAABIjR2p8f//SIvL6IHn//9IjQ1K8///6HXn//9IjQ3+9P//6Gnn//9MjS1y9v//SYvN6Frn//9MjSUz+P//SYvM6Evn//9MjT1U+v//SYvP6Dzn//9IjQ0V/P//6DDn//9IjQ1p/f//6CTn//9MjUwkaESJdCRouhAAAABIjU5wQbgEAAAA/xVFlgEAhcAPhHkCAABIi0ZwTI1MJGhIiQVdiAIASI1OcEiLRni6EAAAAEiJBSGIAgBIjQWi8v//SIlGeEiJXnBEi0QkaP8V/5UBAEyNTCRouhgAAABBuAQAAABIjY5wAQAA/xXilQEAhcB0YkiLhnABAABMjUwkaEiJBUuHAgBIjY5wAQAASIuGeAEAALoYAAAASIkFCYcCAEiLhoABAABIiQXjhgIASI0F7PP//0iJhoABAABMiaZwAQAATImueAEAAESLRCRo/xV8lQEASItEJFhIixhIhdsPhCwBAABIi1MoTI1EJGC5BgAAAEyJdCRg/xVqlQEAhcAPhAsBAABIjQ07IQIA/xXFlQEASDlEJGAPhfMAAABMjUwkaLoIAAAAQbgEAAAASI1LKP8VGJUBAIXAdChIi0MoTI1MJGhMiXsoSI1LKESLRCRouggAAABIiQWahgIA/xXslAEATI1MJGi6CAAAAEG4BAAAAEiNS0j/FdKUAQCFwHQvSItDSEyNTCRoSIkFVoYCAEiNS0hIjQVT+v//uggAAABIiUNIRItEJGj/FZ+UAQBMjUwkaLoIAAAAQbgEAAAASI2L4AAAAP8VgpQBAIXAdDhIi4PgAAAATI1MJGhIiQULhgIASI2L4AAAAEiNBV37//+6CAAAAEiJg+AAAABEi0QkaP8VRpQBAEiJHVeGAgBIi0wkUEiLAf9QEEiLTCRYSIXJdAZIiwH/UBAz0kiJNTuGAgBBuKAAAADGBeKAAgABSI1MJHDo5HcBAEiLHQWGAgBIiz0mhgIA/xVwlAEASIlcJDBMjQX0HwIARIvISIl8JCi6oAAAAEiJdCQgSI1MJHDo2OP//7AB6x1Ii0wkUEiLAf9QEEiLTCRYSIXJdAZIiwH/UBAywEyLtCQoAQAATIusJDABAABMi6QkOAEAAEiLvCRgAQAASIu0JFgBAABIi5wkUAEAAEyLvCQgAQAASItNEEgzzOgjJwAASIHEQAEAAF3DzMzMzMzMzMzMzEiD7DhIiwVFYwIASDPESIlEJCiAPQqAAgAAD4QoAgAASIsNSYUCAEiFyQ+EGAIAAEiDwXDHRCQgAAAAAEyNTCQguhAAAABBuAQAAAD/Ff6SAQCFwHRASIsFI4UCAEiLDQyFAgBIhcB0BEiJQXBIiwXkhAIASIXAdARIiUF4RItEJCBMjUwkIEiDwXC6EAAAAP8VupIBAEiLDdOEAgBMjUwkIEiBwXABAAC6GAAAAEG4BAAAAP8VlpIBAIXAdFxIiwULhAIASIsNpIQCAEiFwHQHSImBcAEAAEiLBcmDAgBIhcB0B0iJgXgBAABIiwWegwIASIXAdAdIiYGAAQAARItEJCBMjUwkIEiBwXABAAC6GAAAAP8VNpIBAEiLDUeEAgBIhckPhAwBAABIg8EoTI1MJCC6CAAAAEG4BAAAAP8VDJIBAIXAdDBIiwWpgwIASIsNEoQCAEiFwHQESIlBKESLRCQgTI1MJCBIg8EouggAAAD/FdiRAQBIiw3pgwIATI1MJCBIg8FIuggAAABBuAQAAAD/FbeRAQCFwHQwSIsFRIMCAEiLDb2DAgBIhcB0BEiJQUhEi0QkIEyNTCQgSIPBSLoIAAAA/xWDkQEASIsNlIMCAEyNTCQgSIHB4AAAALoIAAAAQbgEAAAA/xVfkQEAhcB0NkiLBfSCAgBIiw1lgwIASIXAdAdIiYHgAAAARItEJCBMjUwkIEiBweAAAAC6CAAAAP8VJZEBAEjHBTKDAgAAAAAASMcFL4MCAAAAAADGBdx9AgAASItMJChIM8zouyQAAEiDxDjDzMzMzMzMQFNVVldBVkiD7FBIiwXeYAIASDPESIlE"
"JEhIi6wkoAAAAEmL2UmLwEiL+kyL8UiF0g+EaAEAAEiFwA+EXwEAAEiF7Q+EVgEAAEyLw0iL0EiLz+i5fgEAhcAPhUABAAC6QAAAADPJRIvKQbgAMAAA/xWbkAEASIvwSIXAD4QeAQAATIvDSIvXSIvI6AF4AQBmxwQzSLhIjQw7SIlMMwJMjUwkIGbHRDMK/+BIi866QAAAAMdEJCAAAAAAQbggAAAA/xUqkAEAhcAPhMAAAAD/FSyQAQBBuEAAAABIi9ZIi8j/FZqQAQBJjU4QTIvDSIvX6Jt3AQAPV8APEUQkKGbHRCQo/yVIiWwkLg8RRCQ4SIP7DnYQTI1D8rKQSI1MJDborHMBAEyNTCQgQbhAAAAASIvTSIvP/xW1jwEAhcB0T0yLw0iNVCQoSIvP6EF3AQD/FauPAQBMi8NIi9dIi8j/FRyQAQBEi0QkIEyNTCQgSIvTSIvP/xV2jwEAsAFJiT5JiXYISYleMEHGRjgB6xMz0kG4AIAAAEiLzv8VWY8BADLASItMJEhIM8zoAiMAAEiDxFBBXl9eXVvDzMzMzMzMzEyL3EFWQVdIgewIAwAASIsFG18CAEgzxEiJhCTgAgAASYlz4EyL8r4BAAAATIv58A/BNW2AAgD/xkiF0g+E0QAAAIP+Aw+PyAAAAEmJWxhIjUwkMEmJa+gz0kG4IQEAAEmJe9jop3IBAEmL3kiNfCQwvWAAAABmZg8fhAAAAAAARA+2C0yNBd0aAgC6BAAAAEiLz+io3v//SIPHA0iNWwFIg+0BddpIi7wk8AIAAEiNjCRgAQAASIusJAADAAAz0kiLnCQwAwAAQbiAAQAA6D1yAQBIjUQkMESLzkiJRCQoTI0FiRoCALqAAQAATIl0JCBIjYwkYAEAAOhC3v//QbhgAAAASI0NlRoCAEmL1ujtAgAASIsFXoACAEiLtCT4AgAASIXAdQlIx8D/////6whJi9ZJi8//0EiLjCTgAgAASDPM6KghAABIgcQIAwAAQV9BXsPMzMzMzMzMzMzMzMxAVUFXSIHseAQAAEiLBb5dAgBIM8RIiYQkUAQAAEiJnCSgBAAASIvquwEAAABMi/nwD8EdeHoCAP/DSIXSD4T1AAAAg/sDfh+4tYFOG/frwfoGi8LB6B8D0GnKWAIAADvZD4XRAAAASIm0JHAEAABIjUwkMEiJvCRoBAAAM9JBuOEBAABMibQkYAQAAOgfcQEASIv9SI10JDBBvqAAAACQRA+2D0yNBV0ZAgC6BAAAAEiLzugo3f//SIPGA0iNfwFJg+4BddpMi7QkYAQAAEiNjCQgAgAASIu8JGgEAAAz0kiLtCRwBAAAQbgwAgAA6L1wAQBIjUQkMESLy0iJRCQoTI0FQRkCALowAgAASIlsJCBIjYwkIAIAAOjC3P//g/sDfxVBuKAAAABIjQ1IGQIASIvV6GgBAABIiwWJeQIASIucJKAEAABIhcB1CUjHwP/////rCEiL1UmLz//QSIuMJFAEAABIM8zoIyAAAEiBxHgEAABBX13DzMzMzMzMzMxIg+xoSIsFRVwCAEgzxEiJRCRQD1fASI1UJCBBuDAAAAAPEUQkIA8RRCQwDxFEJED/FbKMAQBIhcB0JYF8JEAAEAAAdRv2RCRE8HQUsAFIi0wkUEgzzOi1HwAASIPEaMMywEiLTCRQSDPM6KEfAABIg8Row8zMzMzMzMzMzMzMzEBTSIPsIEiLDbt4AgAz20iFyXQVM9JBuACAAAD/FbaLAQBIiR2feAIASIsN6H0CAA9XwEiJHYZ4AgCIHbh4AgAPEQWJeAIADxEFkngCAEiFyXQVM9JBuACAAAD/FXeLAQBIiR2wfQIAD1fASIkdnn0CAA8RBad9AgCIHcl9AgAPEQWqfQIAiB0ZeAIASIPEIFvDzMzMzMzMzMzMzMzMzMxIhdIPhKABAABMi9xBVEFWQVdIgeyQAQAASIsFEFsCAEgzxEiJhCRgAQAASYlr4EWL+DPtSYlz2EyL8kyL4Yv1QYP4CA+MMgEAAE2Ja8hJvf///v//fwAASYlbGEmJe9CD/QgPjfsAAABJiz5IjYcAAP//STvFD4fVAAAAQPbHBw+FywAAAA9XwEiNVCRQQbgwAAAASIvPDxFEJFAPEUQkYA8RRCRw/xUciwEASIXAD4ScAAAAgXwkcAAQAAAPhY4AAACLRCR4PQAABAB1CUiNHRMXAgDrJz0AAAIAdQlIjR0LFwIA6xc9AAAAAUiNHQUXAgBIjQXmFgIASA9F2DPSSI2MJIAAAABBuOAAAADo/W0BAEiLRCRoTI0F4RYCAEiJRCRASI2MJIAAAACLRCR0TYvMiUQkOLrgAAAASIlcJDBIiXwkKIl0JCDo8dn////Fg8YISYPGCI1GCEE7xw+O/P7//0iLvCR4AQAASIucJMABAABMi6wkcAEAAEiLrCSIAQAASIu0JIABAABIi4wkYAEAAEgzzOhUHQAASIHEkAEAAEFfQV5BXMPMzMzMzMxAVUFUQVZIgeyAAQAASIsFbFkCAEgzxEiJhCRQAQAATYvgSIvqTIvxSIXJD4RZAQAASIXSD4RQAQAAgD0UdgIAAHRBSIsNJnYCAEk7znUQSDkVansCAHUHsAHpLQEAAOjM/P//hMB0F0iLDVF7AgDovPz//4TAdAfoMwEAAOsF6Cz9//9IiZwkeAEAAEiNBR37//9IibQkcAEAAEyNBX4XAgBIibwkaAEAAEiNDb91AgBBuQ8AAABMibwkYAEAAEmL1kiJRCQg6MT3//8PtvBMjQVKFwIASI0Fc/n//0G5DwAAAEiL1UiJRCQgSI0NznoCAOiZ9///M9JED7b4QbgAAQAASI1MJFDoU2wBAP8V7YgBAESJfCRATI0FaRUCAEiJbCQ4SI1MJFCJdCQwRIvITIl0JCi6AAEAAEyJZCQg6EzY//9Ii7wkaAEAAECE9kiLtCRwAQAASIucJHgBAAB1F0WE/3USTIu8JGABAAAywIgF33QCAOsUTIu8JGABAACwAYgFzXQCAOsCMsBIi4wkUAEAAEgzzOikGwAASIHEgAEAAEFeQVxdw8zMzMzMzMxMi9xBVkiD7HBIiwXAVwIASDPESIlEJGhJiVsISI0FnXQCAEmJcxhFM/ZJiUPgSY1z4EiNBdd5AgBJiWsQSYlD6EmJeyBmZmYPH4QAAAAAAEiLHkQ4czgPhLYAAABIiwtIhckPhKoAAAAPV8BIjVQkKEG4MAAAAA8RRCQoDxFEJDgPEUQkSP8V3IcBAEiFwHR+gXwkSAAQAAB1dPZEJEzwdG1Ii0MwTI1MJCBIiwtIhcC9DwAAAESJdCQgSA9F6EG4QAAAAEiL1f8VAocBAIXAdD1IiwtIjVMQTIvF6I9uAQBIizv/FfaGAQBMi8VIi9dIi8j/FWeHAQBEi0QkIEyNTCQgSIsLSIvV/xXBhgEARIhzOEiDxghIjUQkaEg78A+FK////0iLDZxzAgBIi7wkmAAAAEiLtCSQAAAASIusJIgAAABIi5wkgAAAAEiFyXQVM9JBuACAAAD/FXmGAQBMiTVicwIASIsNq3gCAA9XwEyJNUlzAgBEiDV6cwIADxEFS3MCAA8RBVRzAgBIhcl0FTPSQbgAgAAA/xU5hgEATIk1cngCAA9XwEyJNWB4AgAPEQVpeAIARIg1ingCAA8RBWt4AgBEiDXZcgIASItMJGhIM8zotxkAAEiDxHBBXsNAU1VWV0FWSIHs4AAAAEiLBdtVAgBIM8RIiYQk0AAAAEmL6EiL8kSL8bsBAAAA8A/BHSJ3AgCLPfRfAgD/w4P7CH8zM9JIjUwkMEG4oAAAAOh7aQEARYvOiVwkKEyNBd0SAgCJfCQguqAAAABIjUwkMOiK1f//SIsFO3cCAEiFwHQKTIvFSIvWi8//0EiLjCTQAAAASDPM6BQZAABIgcTgAAAAQV5fXl1bw8zMzMzMzEiD7DhIiwU1VQIASDPESIlEJCiAPR53AgAAD4S3AAAASIsN2XYCAEiFyQ+EpwAAAOi7+P//hMAPhJoAAABIiwXsdgIATI1MJCBIiw2wdgIASIXASIl8JDBBuEAAAAC/EAAAAMdEJCAAAAAASA9F+EiL1/8VyIQBAIXAdFZIiw19dgIASI0VhnYCAEyLx0iJXCRA6ElsAQBIix1idgIA/xWshAEATIvHSIvTSIvI/xUdhQEARItEJCBMjUwkIEiLDTx2AgBIi9f/FXOEAQBIi1wkQEiLfCQwSIsNKnYCAEiFyXQZM9JBuACAAAD/FVeEAQBIxwUMdgIAAAAAAA9XwEjHBfZ1AgAAAAAADxEF/3UCAMYFIHYCAAAPEQUBdgIAxgXxcAIAAEiLTCQoSDPM6M0XAABIg8Q4w8zMzMzMzMzMQFVIgexAAQAASIsF8FMCAEgzxEiJhCQgAQAASIvqSIXJdQcywOnKAAAAgD2mcAIAAEiJtCQ4AQAASI2xwIQDAHQVSDk1d3UCAHUHsAHpmgAAAOhp/v//SI0Fsv3//0iJnCRgAQAAQbkQAAAASIlEJCBMjQU4EgIASIm8JDABAABIi9ZIjQ02dQIA6IHy//8z0g+2+EG44AAAAEiNTCRA6DxnAQD/FdaDAQCJfCQwTI0FwxACAESLyEiJdCQouuAAAABIiWwkIEiNTCRA6D/T//9Ii5wkYAEAAEAPtsdAiD3zbwIASIu8JDABAABIi7QkOAEAAEiLjCQgAQAASDPM6LwWAABIgcRAAQAAXcPMzMxIiVwkEFdIgewAAQAASIsF3FICAEgzxEiJhCTwAAAASIsFynQCAEiL+UiFwHQG/9CL2OsFu/////8z0kiNTCQwQbjAAAAA6IVmAQD/FR+DAQCJXCQoTI0FPBACAESLyEiJfCQgusAAAABIjUwkMOiN0v//hdt1H0iF/3QaSIuXAAEAAEyNBaYPAgBIi4+QAAAA6Nr4//+Lw0iLjCTwAAAASDPM6AgWAABIi5wkGAEAAEiBxAABAABfw8zMzMzMzMxIhdIPhPgBAABXSIHs4AAAAEiLBRhSAgBIM8RIiYQk0AAAAEiJnCTwAAAASIv6g/kCD4WYAAAASItaGEiF2w+EnQEAAIA9um4CAAB0FUiNg4AHBwBIOwXFbgIAdQXo/vX//4A9nm4CAAAPhHIBAABIjYPAhAMASDsFc3MCAA+FXgEAAEiLDW5zAgAz20iFyXQVM9JBuACAAAD/FZmBAQBIiR1ScwIAD1fASIkdQHMCAA8RBUlzAgCIHWtzAgAPEQVMcwIAiB09bgIA6RIBAACD+QEPhQkBAABIjQ3ZcgIA/xWjgQEASItPGEiFyXQF6O3X//9Ii0cQSIXAdB5Ii0gISIXJdBVIjRU8CwIA6ItzAACFwHUF6CbZ//9Ig38YAA+ErwAAAEiLRxBIhcB0bUiLSAhIhcl0ZEiNFXIKAgDoWXMAAIXAdVRIi18YSI1MJDAz0kG4oAAAAOizZAEA/xVNgQEATI0Flg4CAEiJXCQgRIvISI1MJDC6oAAAAOi/0P//SI2TgBAHAEiNi4AHBwBMjQWGDgIA6BX3//9Ig38YAHQySItHEEiFwHQpSItICEiFyXQgSI0VbQkCAOjccgAAhcB1EEiLTxhIjRVNDgIA6Fz8//9IjQ3dcQIA/xWXgAEASIucJPAAAABIi4wk0AAAAEgzzOj3EwAASIHE4AAAAF/DzMzMzMzMzMzMzMzMzMxIg+woSIsN7WwCALroAwAA/xU6gAEAPQIBAAAPhRwBAABIiVwkMEiJfCQgDx9EAABIjQ1xcQIA/xU7gAEAZUiLBCUwAAAASIt4YEiF/3QsSIt/GEiF/3QjSItfIEiDxyBIhdt0Fkg733QRSItLIOhd1v//SIsbSIXbdepIgz0VcQIAAHUF6KbX//9IjQ0XcQIA/xXRfwEASI0NAgkCAP8VBIABAEiFwHQaSI2QgBAHAEiNiIAHBwBMjQWqDAIA6N31//9IjQ1OCAIA/xXYfwEASIXAdA9IjRWMDAIASIvI6Dz7//+APQlsAgAAdSlIjQ0kCAIA/xWufwEASIXAdRJIjQ3yBwIA/xWcfwEASIXAdAXoCuf//0iLDdtrAgC66AMAAP8VKH8BAD0CAQAAD4T9/v//SIt8JCBIi1wkMDPASIPEKMPMzMzMzMzMzMzMzMxAU0iD7DBIgz1ycAIAAEiJfCRIdSRIjQ2UBgIA/xU2fwEASIvISI0VdAgCAP8VFn8BAEiJBUdwAgBIgz2fcAIAAHUkSI0NfgwCAP8VCH8BAEiLyEiNFWYIAgD/Feh+AQBIiQV5cAIASI0N0s7//+gdz///SI0NhtH//+gRz///SI0NOtL//+gFz///SI0Nxm8CAP8VkH4BAGVIiwQlMAAAAEiLeGBIhf90LEiLfxhIhf90I0iLXyBIg8cgSIXbdBZIO990EUiLSyDostT//0iLG0iF23Xq6AXW//+DPapvAgAAfwmEwHUFQDL/6wNAtwFIjQ1hbwIA/xUbfgEASI0NTAcCAP8VTn4BAEiFwHQaSI2QgBAHAEiNiIAHBwBMjQX0CgIA6Cf0//9IjQ2YBgIA/xUifgEASIXAdA9IjRXWCgIASIvI6Ib5//9Igz2uagIAAHVeSI0NbQsCAEiJdCRA/xXyfQEASIvISI0VcAsCAEiL2P8Vz30BAEiNFYALAgBIi8tIi/D/Fbx9AQBIiQVlbwIASIX2dBVMjQ1hagIARTPASI0V9/r//zPJ/9ZIi3QkQDPbSDkd7WkCAHUoRTPJRTPAugEAAAAzyf8VOH0BAEiJBdFpAgBIhcB1CUiLBX1uAgDrMEiLBXRuAgBIhcB1JEiJXCQoTI0Fs/z//0UzyYlcJCAz0jPJ/xUyfQEASIkFS24CAECE/0iLfCRIdRg4HYJpAgB1EEg5HdJpAgB1B0iFwIvDdAW4AQAAAEiDxDBbw8zMzMzMzMzMzMzMzMzMSIl0JBBXSIPsMEiLBW9MAgBIM8RIiUQkKEiLDThpAgBIhcl0Df8VpXwBAEiLDSZpAgBIiwXXbQIAM/ZIhcB0Kbr/////SIvI/xVifAEASIsNu20CAP8VhXwBAEiLDfZoAgBIiTWnbQIASIXJdA3/FWx8AQBIiTXdaAIASIsNLmkCAEiFyXQVSIsFGm4CAEiFwHQJ/9BIiTUUaQIASI0NZW0CAP8VL3wBAEiLDUhtAgBIhcl0aUg5NQxtAgB0YEiNBSvM//9IOUFAdUVMjUwkIIl0JCC6CAAAAEG4BAAAAP8Vm3sBAIXAdCdIiw0IbQIATI1MJCBIiwXMbAIAuggAAABIiUFARItEJCD/FXB7AQBIiTXhbAIASIk1qmwCAOgN6P//OTXHbAIAi/5+aUiJXCRASI0dh2gCAA8fgAAAAABIiwtMjUwkILoIAAAAiXQkIEG4BAAAAP8VI3sBAIXAdCJIiwtMjUwkIEiLQwi6CAAAAEiJAUSLRCQgSIsL/xX9egEA/8dIg8MQOz1hbAIAfK9Ii1wkQEiNDWtsAgCJNU1sAgCJNZNsAgD/FRl7AQDo/PL//+iH9f//SItMJChIM8zoeg4AAEiLdCRISIPEMF/DzMzMzMzMzMzMzMzMzMzMSIPsKEiNDW0DAgD/FRd7AQAzyUiFwA+VwYA9V2cCAAB0A4PJAkiDPUtnAgAAdAODyQRIgz32awIAAHQDg8kISIM9iWcCAAB0A4PJEEiDPcRrAgAAdAODySCAPRZnAgAAdAODyUCLwUiDxCjDzMzMzDPJM8DwD7ENiGsCAEiYw8wzyTPA8A+xDQBnAgBImMPMM8kzwPAPsQ3UZgIASJjDzOkr+///zMzMzMzMzMzMzMxIg+wohcl0CUiDxCjpD/v//+ha/f//M8BIg8Qow8zMzEiD7CjoR/3//zPASIPEKMNAU0iD7CBIi9lIi8JIjQ2NfQEAD1fASI1TCEiJC0iNSAgPEQLoXy0AAEiLw0iDxCBbw8zMzMzMzMzMzMzMzMzMSItRCEiNBW0IAgBIhdJID0XCw8zMzMzMzMzMzMzMzMxIiVwkCFdIg+wgSI0FL30BAEiL+UiJAYvaSIPBCOiGLQAA9sMBdA26GAAAAEiLz+hIDQAASItcJDBIi8dIg8QgX8PMzMzMzMzMzMzMzMzMzEiNBel8AQBIiQFIg8EI6UUtAADMzMzMzMzMzMzMzMzMSI0F+QcCAEjHQRAAAAAASIlBCEiNBfZ8AQBIiQFIi8HDzMzMzMzMzMzMzMzMzMzMSIPsSEiNTCQg6ML///9IjRXjMgIASI1MJCDoaTAAAMxAU0iD7CBIi9lIi8JIjQ1tfAEAD1fASI1TCEiJC0iNSAgPEQLoPywAAEiNBZB8AQBIiQNIi8NIg8QgW8PMzMzMQFNIg+wgSIvZSIvCSI0NLXwBAA9XwEiNUwhIiQtIjUgIDxEC6P8rAABIjQUofAEASIkDSIvDSIPEIFvDzMzMzEiD7ChIjQ09BwIA6AAcAADMzMzMzMzMzMzMzMzMzMzMSIlUJBBMiUQkGEyJTCQgw0iJXCQISIl0JBBIiXwkGEFWSIHsMAIAAEiLBdFHAgBIM8RIiYQkIAIAADPSSI1MJCBBuAACAADolFsBAEiNDS1qAgD/Ff93AQBIYzXYaQIATI01KWoCADPbi/uF9n4fg/4CchpMi8ZIjUwkIEnB4ANJi9boGF8BAP/HO/58+khjx0g7xn0cTIvGSI1MJCBMK8BJjRTGScHgA0iNDMHo7l4BAEiNDcdpAgCJHXlpAgD/FYN3AQCF9n4cDx+AAAAAAEiLTNwgM9L/Fet5AQBI/8NIO95860iLjCQgAgAASDPM6MsKAABMjZwkMAIAAEmLWxBJi3MYSYt7IEmL40Few8xIiVwkGFVWV0FUQVVBVkFXSI2sJFD6//9IgeywBgAASIsFykYCAEgzxEiJhaAFAABMi/pMi+FFM+1EiWwkcEiNVCRw/xVfeQEAQYsHOUQkcA+FtgMAAEmLzP8VUXkBAIXAD4SlAwAAM9JBuAACAABIjU2g6FhaAQAz0kG4AAQAAEiNjaABAADoRFoBAEG4AAEAAEiNVaBJi8z/FSl5AQBBuAACAABIjZWgAQAASYvM/xXreAEAD1fADxFEJDAPV8nzD39MJEBIjUWgSMfD/////0yLw0n/wGZGOSxAdfZIjVWgSI1MJDDoNAYAAJBMjQVkBQIASI1UJDBIjUwkUOjNBAAASIv4SI2FoAEAAEiL00j/wmaDPFAAdfZIi08QTItHGEmLwEgrwUg70HcvTI00CkyJdxBIi/dJg/gHdgNIizdMjQQSSI0MTkiNlaABAADoO10BAGZGiSx26xdIiVQkIEyNjaABAABIi8/o8AYAAEiL+A9XwA8RRCR4D1fJ8w9/TYgPEAcPEUQkeA8QTxAPEU2ITIlvEEjHRxgHAAAAZkSJL0iLVCRoSIP6B3Y3SI0UVQIAAABIi0wkUEiLwUiB+gAQAAByGUiDwidIi0n4SCvBSIPoCEiD+B8Ph3ACAADoJwkAAGYPbwXzBQIA8w9/RCRgZkSJbCRQSItUJEhIg/oHdjdIjRRVAgAAAEiLTCQwSIvBSIH6ABAAAHIZSIPCJ0iLSfhIK8FIg+gISIP4Hw+HLwIAAOjRCAAATYt3EE2F9nRgZkGDPgB0WQ8fRAAASP/DZkGDPF4AdfVIO12ID4dqAQAASIv7SYv1Dx9EAABIjUwkeEiDfZAHSA9HTCR4SAPOTIvDSYvW6GaOAACFwHQSSIPGAkj/x0g7fYh20ekrAQAAQYtXCEmLzP8VB3cBAIXAD4SxAAAASI0NsGYCAP8VgnQBAEGL1UyNDbBmAgBMYwVRZgIARYXAfhRJi8GQTDkgdB//wkiDwAhBO9B88EGD+EB9Dk+JJMFB/8BEiQUkZgIASI0NZWYCAP8VJ3QBAEH/RxhBi08Ehcl0JYPpAXQXg/kBdAlMjQUiAwIA6xlMjQUBAwIA6xBMjQXwAgIA6wdMjQXfAgIASI2FoAEAAEiJRCQgTI1NoEmL1EiNDf0CAgDoiPv//+tlQf9HHP8VvHMBAEGLVwSF0nQlg+oBdBeD+gF0CUyNBcMCAgDrGUyNBaICAgDrEEyNBZECAgDrB0yNBYACAgBIjY2gAQAASIlMJChIjU2gSIlMJCBEi8hJi9RIjQ0GAwIA6CH7//9Ii1WQSIP6B3YzSI0UVQIAAABIi0wkeEiLwUiB+gAQAAByFUiDwidIi0n4SCvBSIPoCEiD+B93NOgABwAAuAEAAABIi42gBQAASDPM6JAGAABIi5wkAAcAAEiBxLAGAABBX0FeQV1BXF9eXcNMiWwkIEUzyUUzwDPSM8noEYwAAJBMiWwkIEUzyUUzwDPSM8no/IsAAJBMiWwkIEUzyUUzwDPSM8no54sAAMzMzMzMzMxIiVwkIFVIi+xIg+xgSIsFXEICAEgzxEiJRfCL2YP5Ag+H/AAAAIXJdQzoUfr//zPA6fEAAABIiXQkeEiNNY4CAgBIibwkgAAAADP/SIl90Il92EiJfehIiXXg/xWPcgEAiV3Ui8uJRdBIjVXQSIl14IXbdGSD6QF0QoP5AUiNDfz6//90IIl92P8VsXQBAIXbdFaD6wF0OIP7AXQWTI0FLAECAOtKx0XYEQAAAP8VjXQBAEyNBf4AAgDrNEiNDb36///HRdgBAAAA/xVwdAEATI0F2QACAOsXSI0NoPr//4l92P8VV3QBAEyNBbgAAgCLRexIjQ3mAQIAi1XQTIvOiUQkKItF6IlEJCDoYPn//4tF6EiLvCSAAAAASIt0JHjrBbj/////SItN8EgzzOj9BAAASIucJIgAAABIg8RgXcPMzMzMzMzMzMzMzMzMzMxIiVwkGEiJfCQgQVZIg+xASIvaTYvISMfC/////0iL+UUz9kj/wmZFOTRQdfZMi0MYSItLEEmLwEgrwUg70Hc/SIlsJFBIjSwKSIl0JFhIi/NIiWsQSYP4B3YDSIszTI0EEkmL0UiNDE7oUlgBAGZEiTRuSIt0JFhIi2wkUOsQSIvLSIlUJCDoBAIAAEiL2A9XwEiLxw8RB0yJdxBMiXcYDxADDxEHDxBLEA8RTxBIi3wkaEyJcxBIx0MYBwAAAGZEiTNIi1wkYEiDxEBBXsPMQFNIg+wwSItRGEiL2UiD+gd2MUiLCUiNFFUCAAAASIH6ABAAAHIYSItB+EiDwidIK8hIg+kISIP5H3cfSIvI6CgEAAAzwEjHQxgHAAAASIlDEGaJA0iDxDBbwzPARTPJRTPASIlEJCAz0jPJ6E+JAADMzMzMzMzMzMzMzMzMzMxAU1ZBVkFXSIPsOEm+/v///////39Ji9hMi/pIi/FNO8YPhw4BAABIiWwkeEiD+wd3LUiJWRBIA9tMi8NIx0EYBwAAAOgnVwEAM+1miSwzSItsJHhIg8Q4QV9BXl5bw0iLw0iJfCQwSIPIBzPtSTvGdj9IuP////////9/SI0MAEiB+QAQAAByVEiNQSdIO8EPhpkAAABIi8joEgMAAEiFwHR3SI14J0iD5+BIiUf46zS5CgAAAEyL8Eg7wUi4/////////39MD0LxSY1OAUg7yHdcSAPJdahIi/3rCOjOAgAASIv4SIleEEmL10gD20iJPkyLw0yJdhhIi8/ob1YBAGaJLDtIi3wkMEiLbCR4SIPEOEFfQV5eW8NFM8lIiWwkIEUzwDPSM8noEogAAMzo3PX//8zodvb//8zMzMzMzEyL3FNWQVVBV0iD7EhMi3kQSLv+////////f0iLw02L6Ukrx0iL8Ug7wg+CkQEAAEmJaxhFM8BKjSw6SYl72EiL1U2JY9BIg8oHTYlzyEyLcRhIO9N3QEmLzkiLw0jR6UgrwUw78HcvSY0EDkiL2kg70EgPQthIuP////////9/SI1LAUg7yA+HLgEAAEgDyXUTQYv460tIuP////////9/SI0MAEiB+QAQAAByLEiNQSdIO8EPhgABAABIi8jorQEAAEiFwA+E2AAAAEiNeCdIg+fgSIlH+OsI6JEBAABI"
"i/hIi4QkkAAAAE+NBD9IiW4QTY0kOEiJXhhIi89IjSwASQPHTI08R0mD/gd2UkiLHkiL0+gXVQEATIvFSYvVSYvM6AlVAQAzyUqNFHUCAAAAZkGJD0iB+gAQAAByGEiLQ/hIg8InSCvYSIPrCEiD+x93U0iL2EiLy+hOAQAA6xxIi9boyFQBAEyLxUmL1UmLzOi6VAEAM8lmQYkPSIk+SIvGTItkJDhIi3wkQEiLrCSAAAAATIt0JDBIg8RIQV9BXV5bwzPJSIlMJCBFM8kzyUUzwDPS6EaGAADM6BD0///M6Kr0///MzMzMzMzMzMzMSIPsKIXSdBWD+gF1IP8VTW0BALgBAAAASIPEKMPoHvD//+ip9P///xUTbQEAuAEAAABIg8Qow8zMzMzMzMzMzLhQU1ZOw8zMzMzMzMzMzMy4AAACAMPMzMzMzMzMzMzM6ev5///MzMzMzMzMzMzMzMzMzMzMzGZmDx+EAAAAAABIOw05PAIAdRBIwcEQZvfB//91AcNIwckQ6foDAADMzEBTSIPsIEiL2esPSIvL6LWHAACFwHQTSIvL6CGIAABIhcB050iDxCBbw0iD+/90BuhTBgAAzOgl8///zOlnBgAAzMzMQFNIg+wgSI0Fh28BAEiL2UiJAfbCAXQKuhgAAADo1v///0iLw0iDxCBbw8xIg+wohdJ0OYPqAXQog+oBdBaD+gF0CrgBAAAASIPEKMPougcAAOsF6IsHAAAPtsBIg8Qow0mL0EiDxCjpDwAAAE2FwA+VwUiDxCjpGAEAAEiJXCQISIl0JBBIiXwkIEFWSIPsIEiL8kyL8TPJ6CoIAACEwA+EyAAAAOixBgAAitiIRCRAQLcBgz0ZTAIAAA+FxQAAAMcFCUwCAAEAAADo/AYAAITAdE/o/woAAOg+BgAA6F0GAABIjRVSbgEASI0NK24BAOhShwAAhcB1KeiZBgAAhMB0IEiNFQpuAQBIjQ37bQEA6O6GAADHBbRLAgACAAAAQDL/isvo/ggAAECE/3U/6EQJAABIi9hIgzgAdCRIi8joSwgAAITAdBhMi8a6AgAAAEmLzkiLA0yLDYZtAQBB/9H/BdVFAgC4AQAAAOsCM8BIi1wkMEiLdCQ4SIt8JEhIg8QgQV7DuQcAAADo/AgAAJDMzMxIiVwkCFdIg+wwQIr5iwWVRQIAhcB/DTPASItcJEBIg8QwX8P/yIkFfEUCAOiXBQAAitiIRCQggz0CSwIAAnU26KsGAADoTgUAAOgxCgAAxwXnSgIAAAAAAIrL6DQIAAAz0kCKz+hOCAAAD7bY6K4GAACLw+ujuQcAAADoeAgAAJCQzMxIi8RIiVggTIlAGIlQEEiJSAhWV0FWSIPsQEmL8Iv6TIvxhdJ1DzkV+EQCAH8HM8Dp5QAAAI1C/4P4AXdASIsFQG0BAEiFwHUFjVgB6wj/FXhsAQCL2IlcJDCF2w+ErgAAAEyLxovXSYvO6KX9//+L2IlEJDCFwA+EkwAAAEyLxovXSYvO6Hr8//+L2IlEJDCD/wF1NoXAdTJMi8Yz0kmLzuhe/P//SIX2D5XB6Mv+//9IiwXMbAEASIXAdA5Mi8Yz0kmLzv8VAWwBAIX/dAWD/wN1PEyLxovXSYvO6DP9//+L2IlEJDCFwHQlSIsFkmwBAEiFwHUFjVgB6xBMi8aL10mLzv8VwmsBAIvYiVwkMOsGM9uJXCQwi8NIi1wkeEiDxEBBXl9ew0iJXCQISIl0JBBXSIPsIEmL+IvaSIvxg/oBdQXoCwMAAEyLx4vTSIvOSItcJDBIi3QkOEiDxCBf6Zv+///MzMxAU0iD7CBIi9kzyf8VS2kBAEiLy/8VOmkBAP8VTGgBAEiLyLoJBADASIPEIFtI/yUwaQEASIlMJAhIg+w4uRcAAAD/FSRpAQCFwHQHuQIAAADNKUiNDRJEAgDozQEAAEiLRCQ4SIkF+UQCAEiNRCQ4SIPACEiJBYlEAgBIiwXiRAIASIkFU0MCAEiLRCRASIkFV0QCAMcFLUMCAAkEAMDHBSdDAgABAAAAxwUxQwIAAQAAALgIAAAASGvAAEiNDSlDAgBIxwQBAgAAALgIAAAASGvAAEiLDYE3AgBIiUwEILgIAAAASGvAAUiLDaw3AgBIiUwEIEiNDShrAQDo//7//5BIg8Q4w8xIg+wouQgAAADoBgAAAJBIg8Qow4lMJAhIg+wouRcAAAD/FT1oAQCFwHQIi0QkMIvIzSlIjQ0qQwIA6HUAAABIi0QkKEiJBRFEAgBIjUQkKEiDwAhIiQWhQwIASIsF+kMCAEiJBWtCAgDHBVFCAgAJBADAxwVLQgIAAQAAAMcFVUICAAEAAAC4CAAAAEhrwABIjQ1NQgIAi1QkMEiJFAFIjQ12agEA6E3+//+QSIPEKMPMzMxIiVwkIFdIg+xASIvZ/xVtZwEASIu7+AAAAEiNVCRQSIvPRTPA/xVdZwEASIXAdDVIi1QkUEiNTCRYSMdEJDgAAAAATIvISIlMJDBMi8dIjUwkYEiJTCQoM8lIiVwkIP8VK2cBAEiLXCRoSIPEQF/DQFNWV0iD7EBIi9n/Ff9mAQBIi7P4AAAAM/9FM8BIjVQkYEiLzv8V7WYBAEiFwHQ8SItUJGBIjUwkaEjHRCQ4AAAAAEyLyEiJTCQwTIvGSI1MJHBIiUwkKDPJSIlcJCD/FbtmAQD/x4P/AnyuSIPEQF9eW8NIjQW9aQEASMdBEAAAAABIiUEISI0FmmkBAEiJAUiLwcPMzMxIg+xISI1MJCDozv///0iNFfsdAgBIjUwkIOhBHQAAzOknggAAzMzMSIlcJBhVSIvsSIPsMEiLBVw1AgBIuzKi3y2ZKwAASDvDdXdIjU0QSMdFEAAAAAD/FWNmAQBIi0UQSIlF8P8VTWYBAIvASDFF8P8VoWUBAIvASI1NGEgxRfD/FSlmAQCLRRhIjU3wSMHgIEgzRRhIM0XwSDPBSLn///////8AAEgjwUi5M6LfLZkrAABIO8NID0TBSIkF1jQCAEiLXCRQSPfQSIkFBzUCAEiDxDBdw8xIjQ2ZRQIASP8l4mUBAMzMSI0NiUUCAOksHQAASI0FjUUCAMNIg+wo6JO0//9Igwgk6Ob///9IgwgCSIPEKMPMSIPsKOiPBwAAhcB0IWVIiwQlMAAAAEiLSAjrBUg7yHQUM8DwSA+xDVRFAgB17jLASIPEKMOwAev3zMzMSIPsKOhTBwAAhcB0B+iqBAAA6xnoOwcAAIvI6GyHAACFwHQEMsDrB+griwAAsAFIg8Qow0iD7CgzyegtAQAAhMAPlcBIg8Qow8zMzEiD7CjoyxwAAITAdQQywOsS6AqOAACEwHUH6MkcAADr7LABSIPEKMNIg+wo6AOOAADoshwAALABSIPEKMPMzMxIiVwkCEiJbCQQSIl0JBhXSIPsIEmL+UmL8IvaSIvp6KwGAACFwHUWg/sBdRFMi8Yz0kiLzUiLx/8VgmYBAEiLVCRYi0wkUEiLXCQwSItsJDhIi3QkQEiDxCBf6SCAAABIg+wo6GcGAACFwHQQSI0NVEQCAEiDxCjps4sAAOhOhAAAhcB1BegphAAASIPEKMNIg+woM8nooY0AAEiDxCjpMBwAAEiD7CiFyXUHxgUNRAIAAeh4AwAA6K8bAACEwHUEMsDrFOgCjQAAhMB1CTPJ6OMbAADr6rABSIPEKMPMzEBTSIPsIIA91EMCAACL2XVng/kBd2ro1QUAAIXAdCiF23UkSI0NvkMCAOhliwAAhcB1EEiNDcZDAgDoVYsAAIXAdC4ywOszZg9vBblmAQBIg8j/8w9/BY1DAgBIiQWWQwIA8w9/BZZDAgBIiQWfQwIAxgVpQwIAAbABSIPEIFvDuQUAAADo/gAAAMzMSIPsGEyLwbhNWgAAZjkFOaL//3V4SGMNbKL//0iNFSmi//9IA8qBOVBFAAB1X7gLAgAAZjlBGHVUTCvCD7dRFEiDwhhIA9EPt0EGSI0MgEyNDMpIiRQkSTvRdBiLSgxMO8FyCotCCAPBTDvAcghIg8Io698z0kiF0nUEMsDrFIN6JAB9BDLA6wqwAesGMsDrAjLASIPEGMNAU0iD7CCK2ei/BAAAM9KFwHQLhNt1B0iHFZZCAgBIg8QgW8NAU0iD7CCAPYtCAgAAitl0BITSdQzowosAAIrL6G8aAACwAUiDxCBbw8zMzEiNBfVVAgDDxwWSQgIAAAAAAMPMSIlcJAhVSI2sJED7//9IgezABQAAi9m5FwAAAP8VPmIBAIXAdASLy80puQMAAADowP///zPSSI1N8EG40AQAAOjrRAEASI1N8P8V4WEBAEiLnegAAABIjZXYBAAASIvLRTPA/xXPYQEASIXAdD9Ii5XYBAAASI2N4AQAAEjHRCQ4AAAAAEyLyEiJTCQwTIvDSI2N6AQAAEiJTCQoSI1N8EiJTCQgM8n/FZNhAQBIi4XIBAAASI1MJFBIiYXoAAAAM9JIjYXIBAAAQbiYAAAASIPACEiJhYgAAADoUUQBAEiLhcgEAABIiUQkYMdEJFAVAABAx0QkVAEAAAD/FYdhAQCL2DPJSI1EJFBIiUQkQEiNRfBIiUQkSP8VMmEBAEiNTCRA/xUfYQEAhcB1DYP7AXQIjUgD6Lr+//9Ii5wk0AUAAEiBxMAFAABdw8xIiVwkCFdIg+wgSI0d0/wBAEiNPcz8AQDrEkiLA0iFwHQG/xXkYgEASIPDCEg733LpSItcJDBIg8QgX8NIiVwkCFdIg+wgSI0dp/wBAEiNPaD8AQDrEkiLA0iFwHQG/xWoYgEASIPDCEg733LpSItcJDBIg8QgX8PCAADMSIlcJBBIiWwkGEiJdCQgV0iD7BAzwDPJD6KB8W50ZWyB8mluZUkL0YvouAEAAACB80dlbnUL041I/w+ii/l1XiXwP/8PSMcFmC8CAACAAABIxwWVLwIA/////z3ABgEAdCg9YAYCAHQhPXAGAgB0GgWw+fz/g/ggdyRIuQEAAQABAAAASA+jwXMURIsFP0ACAEGDyAFEiQU0QAIA6wdEiwUrQAIARTPJQYvxRYvRRYvZg/0HfEBBjUEHM8kPoovyRIvLD7rjCXMLQYPIAkSJBfw/AgCD+AF8DbgHAAAAjUj6D6JEi9K4JAAAADvofAczyQ+iRIvbSIsF2y4CAEiD4P7HBdUuAgABAAAAxwXPLgIAAgAAAEiJBbwuAgAPuucUcx9Ig+DvxwWwLgIAAgAAAEiJBaEuAgDHBaMuAgAGAAAAD7rnGw+DMwEAADPJDwHQSMHiIEgL0EiJVCQgD7rnHA+D/AAAAEiLRCQgJAY8Bg+F7QAAAIsFaS4CALLgg8gIxwVWLgIAAwAAAIkFVC4CAEH2wSB0YoPIIMcFPS4CAAUAAACJBTsuAgC5AAAD0EiLBSMuAgBEI8lIg+D9SIkFFS4CAEQ7yXU3SItEJCAiwjrCdSVIiwX+LQIAgw0DLgIAQEiD4NvHBfEtAgAGAAAASIkF4i0CAOsHSIsF2S0CAA+65hdzDEgPuvAYSIkFxy0CAEEPuuITc0pIi0QkICLCOsJ1P0GLy0GLw0jB6RAl/wAEAIPhBokFkT4CAEiBySkAAAFI99FIIw2MLQIASIkNhS0CADwBdgtIg+G/SIkNdi0CAEEPuuIVcxVIi0QkIEgPuuATcwlID7o1Wi0CAAdIi1wkKDPASItsJDBIi3QkOEiDxBBfw8zMzLgBAAAAw8zMM8A5BXRRAgAPlcDDzMzMzMzMzMzMzMzMQFNIg+wgSIvZSIvCSI0NnWABAA9XwEiJC0iNUwhIjUgIDxEC6G8QAABIjQUAYQEASIkDSIvDSIPEIFvDQFNIg+wwSIvZxkQkKAFIi8JIjQ1cYAEAD1fASIlEJCBIiQtIjVMISI1MJCAPEQLoKBAAAEiNBblgAQBIiQNIi8NIg8QwW8PMQFNIg+wgSIvZSIvCSI0NGWABAA9XwEiJC0iNUwhIjUgIDxEC6OsPAABIjQVkYAEASIkDSIvDSIPEIFvDSIPsSEiL0UiNTCQg6Gv///9IjRXQFAIASI1MJCDothMAAMzMSIlcJAhIiXwkEA+2GkiL+kyLwYTbdQhIi8HpyQEAAIM9HiwCAAJBuv8PAABFjVrxD43QAAAAi8sPV9vB4QgLy2YPbsHyD3DIAGYPcOEASYvASSPCSTvDdyjzQQ9vAGYPb8hmD3TEZg90yw9WyGYP18GFwHUGSYPAEOvTD7zATAPAQYA4AA+EWwEAAEE6GHVmSYvQTIvPSYvBSSPCSTvDd0JIi8JJI8JJO8N3N/NBD28J8w9vAmYPb9FmD3TLZg900GYPdNMPVtFmD9fChcB1CkiDwhBJg8EQ67wPvMhIA9FMA8lBigGEwHQUOAJ1CEj/wkn/weugSf/A6VD///9Ji8Dp4gAAAEiLx0kjwkk7w3cG8w9vAus4D1fASIvPuhAAAAAPvsNEistmD3PYAWYPOiDAD0iNQQGE23QCihhFhMlID0TBSIvISIPqAXXVih9Ji8BJI8JJO8N3I/NBD28IZg86Y8EMdgZJg8AQ6+Jzd2YPOmPBDEhjwUwDwOsLQYA4AHRjQTgYdVZJi9BMi89Ii8JJI8JJO8N3KUmLwUkjwkk7w3ce8w9vCvNBD28RZg86Y9EMcSkPiEP///+4EAAAAOsUQYoBhMAPhDH///84AnUNuAEAAABIA9BMA8jrsEn/wOlp////M8BIi1wkCEiLfCQQw8xMi8FED7fKM8mDPUAqAgACfS9Ji9BBD7cASYPAAmaFwHXzSYPoAkw7wnQKZkU5CHXxSYvAw2ZFOQhJD0TISIvBw0iL0esSZkU5CEkPRNBmQTkIdFdJg8ACQY1AAagOdeZmQTvJdSS4AQD//2YPbsjrBEmDwBDzQQ9vAGYPOmPIFXXvSGPBSY0EQMNmQQ9uyfNBD28AZg86Y8hBcwdIY8FJjRRAdAZJg8AQ6+RIi8LDzEiLxEyJSCBMiUAYSIlQEEiJSAhTSIPsYEiL2cdA2AAAAABIiUjoTIlA8OixEgAASI1UJFCLC0iLQBD/FRBcAQDHRCRAAAAAAOsAi0QkQEiDxGBbw0iLxEyJSCBMiUAYSIlQEEiJSAhTSIPsYEiL2cdA2AAAAABIiUjoTIlA8OhdEgAASI1UJFCLC0iLQBD/FbxbAQDHRCRAAAAAAOsAi0QkQEiDxGBbw0iJXCQISIlsJBBIiXQkGFdIg+wgi3kMi/JIi+mF/3QrjV//i/voDhIAAEiNFJtIi0BgSI0MkEhjRRBIA8E7cAR+BTtwCH4Ghdt11TPASItcJDBIi2wkOEiLdCRASIPEIF/DzMxIi8RIiVgISIloEEiJcBhIiXggihlMjVEBiBpBi/FIjS0XmP//TYvITIvaSIv59sMEdCNBD7YKg+EPSA++hClwxAEAiowpgMQBAEwr0EGLQvzT6IlCBPbDCHQKQYsCSYPCBIlCCPbDEHQKQYsCSYPCBIlCDDPSTY1CBDhUJCh1YfbDAnRcQYlTEEE5EnRKSWMCTAPIQQ+2CYPhD0gPvoQpcMQBAIqMKYDEAQBMK8hFi1H8QdPqRYXSdC5BiwFBi0kETY1JCDvGdAn/wkE70nLq6xZBiUsQ6xC5BwAAAM0p6wdBiwJBiUMQ9sMBdCRBD7YIg+EPSA++lClwxAEAiowpgMQBAEwrwkGLUPzT6kGJUxRIi1wkCEwrx0iLbCQQSYvASIt0JBhIi3wkIMNAU0iD7CBIi9pIi9FIi8voiBIAAIvQSIvL6FL+//9IhcAPlcBIg8QgW8PMzIoCJAHDzMzMSIlcJAhIiXQkEFdIg+wgTI1MJEhJi9hIi/roeQAAAEiL10iLy0iL8Og7EgAAi9BIi8voBf7//0iFwHUGQYPJ/+sERItIBEyLw0iL10iLzugAOgAASItcJDBIi3QkOEiDxCBfw0iD7ChB9gABSIsJSIlMJDB0DUGLQBRIiwwISIlMJDBBg8n/SI1MJDDoTzsAAEiDxCjDzMxIiVwkEEiJbCQYSIl0JCBXQVRBVUFWQVdIg+wgQYtoDEyL6UmLyEmL8U2L+EyL4uicEQAATYtVAESL8EyJFutrSWNHEI1N/0mLfCQIi+lIjQyJSI0ciEQ7dDsEfk5EO3Q7CH9HSYsMJEiNVCRQRTPA/xW2VgEATGNEOxAzyUwDRCRQRItMOwxEixBFhcl0F0mNUAxIYwJJO8J0Fv/BSIPCFEE7yXLtQTvJcgaF7XWR6xRJi0UASI0MiUljTIgQSIsMAUiJDkiLXCRYSIvGSIt0JGhIi2wkYEiDxCBBX0FeQV1BXF/DzMzMSIsBSIvRSYkBQfYAAXQOQYtIFEiLAkiLDAFJiQlJi8HDzMzMSIlcJAhIiWwkEEiJdCQYV0FUQVVBVkFXSIPsQEiLnCSQAAAATIv6SIvxSYvRSIvLSYv5RYvwi2sM6IYQAABFM9JEi8iF7Q+E5AAAAEiLfwhBg8z/TGNbEEWLxEWL7IvVjUL/SI0MgI0ai9BIjQSPRjtMGAR+C0Y7TBgID46cAAAAhdJ1202LykGL0kqNDB9Nhcl0EUGLQQQ5AX4eQYtBCDlBBH8VRDsxfBBEO3EEfwpFO8REi+pED0TC/8JIg8EUO9Vyy0GLwkyJfCQgTI1cJEBMiXwkMEmLWzBFO8RJi2s4QQ9FwIlEJChBjUUBDxBEJCBED0XQSIvGRIlUJDgPEEwkMPMPfwbzD39OEEmLc0BJi+NBX0FeQV1BXF/DjUP/SI0EgEyNDIdNA8vpWP///+jDfgAAzMzMSIvESIlYCEiJaBBIiXAYSIl4IEFUQVZBV0iD7GBIiVQkIEiL2g8pcNhIi+lIiVQkMDP/iXwkKEiNUMgPKHQkIEiLy2YPf3DIRYvwM/boUgMAAESLO0Uz0kWF/w+E0AAAAEyLWwhMjSWUk///SItDGEQ78HwfSMHoIEQ78H8Whf9Bi8JBi/IPRMeJRCQoi/gPKHQkIEEPtgtJi9OD4Q9B/8JOD76MIXDEAQBCiowhgMQBAEkr0YtC/EiJUwjT6IlDGA+2CkmL04PhD04PvoQhcMQBAEKKjCGAxAEASSvQSSvRi0L80+hIiVMIiUMcD7YKg+EPSg++hCFwxAEAQoqMIYDEAQBMK9hNK9hNK9lBi0P80+hMiVsIiUMgQYsDSYPDBEyJWwiJQyRFO9cPhTv/////xmYPf3QkQEiNVCRAiXQkOEiLy+haAgAADxBEJDBMjVwkYEiLxUmLWyBJi3MwSYt7OPMPf3UADyh0JFDzD39FEEmLayhJi+NBX0FeQVzDQFVIjWwk4UiB7OAAAABIiwVrIgIASDPESIlFD0yLVXdIjQWJVwEADxAATIvZSI1MJDAPEEgQDxEBDxBAIA8RSRAPEEgwDxFBIA8QQEAPEUkwDxBIUA8RQUAPEEBgDxFJUA8QiIAAAAAPEUFgDxBAcEiLgJAAAAAPEUFwDxGJgAAAAEiJgZAAAABIjQXsLgAASYsLSIlFj0iLRU9IiUWfSGNFX0iJRadIi0VXSIlFtw+2RX9IiUXHSYtCQEiJRCQoSYtCKEyJTZdFM8lMiUWvTI1EJDBIiVW/SYsSSIlEJCBIx0XPIAWTGf8V2lIBAEiLTQ9IM8zoRuX//0iBxOAAAABdw8xAVUiNbCThSIHs4AAAAEiLBWchAgBIM8RIiUUPTItVd0iNBeVVAQAPEABMi9lIjUwkMA8QSBAPEQEPEEAgDxFJEA8QSDAPEUEgDxBAQA8RSTAPEEhQDxFBQA8QQGAPEUlQDxCIgAAAAA8RQWAPEEBwSIuAkAAAAA8RQXAPEYmAAAAASImBkAAAAEiNBdQvAABIiUWPSItFT0iJRZ9IY0VfTIlFr0yLRW9IiUWnD7ZFf0iJRcdJi0gYTYtAIEkDSghNA0IISGNFZ0iJRedJi0JASIlEJChJi0IoTIlNl0UzyUiJTbdJiwtIiVW/SYsSTIlF10yNRCQwSIlEJCBIx0XPIAWTGf8VulEBAEiLTQ9IM8zoJuT//0iBxOAAAABdw8xIiVwkCEiJfCQQTItBEEiNPUeQ//9MiUEITIvZQQ+2CIPhD0gPvoQ5cMQBAIqMOYDEAQBMK8BBi0D80+hBiUMYTYlDCEEPtgiD4Q9ID76EOXDEAQCKjDmAxAEATCvAQYtA/E2JQwjT6EGJQxxBD7YIg+EPSA++hDlwxAEAiow5gMQBAEwrwEGLQPxNjVAETYlDCNPog3oIAEGJQyBBiwBNiVMIQYlDJA+EMQEAAItaCEEPtgpJi9KD4Q9MD76MOXDEAQCKjDmAxAEASSvRi0L8SYlTCNPoQYlDGA+2CkmL0oPhD0wPvoQ5cMQBAIqMOYDEAQBJK9BJK9GLQvxJiVMI0+hBiUMcD7YKg+EPSA++hDlwxAEAiow5gMQBAEwr0E0r0E0r0UGLQvxNiVMI0+hBiUMgQYsCSYPCBE2JUwhJi9JBiUMkQQ+2CoPhD0wPvow5cMQBAIqMOYDEAQBJK9GLQvxJiVMI0+hBiUMYD7YKSYvSg+EPTA++hDlwxAEAiow5gMQBAEkr0Ekr0YtC/NPoSYlTCEGJQxwPtgqD4Q9ID76EOXDEAQCKjDmAxAEATCvQTSvQTSvRQYtC/NPoTYlTCEGJQyBBiwJJg8IETYlTCEGJQyRIg+sBD4XS/v//SItcJAhIi3wkEMPMzMxAU0iD7CBIi9lIiRHo9wcAAEg7WFhzC+jsBwAASItIWOsCM8lIiUsI6NsHAABIiVhYSIvDSIPEIFvDzMxIiVwkCFdIg+wgSIv56LoHAABIO3hYdTXorwcAAEiLUFhIhdJ0J0iLWghIO/p0CkiL00iF23QW6+3ojgcAAEiJWFhIi1wkMEiDxCBfw+iieAAAzMxIg+wo6G8HAABIi0BgSIPEKMPMzEiD7CjoWwcAAEiLQGhIg8Qow8zMQFNIg+wgSIvZ6EIHAABIiVhgSIPEIFvDQFNIg+wgSIvZ6CoHAABIiVhoSIPEIFvDSIvESIlYEEiJaBhIiXAgV0iD7EBJi1kISYv5SYvwSIlQCEiL6ej2BgAASIlYYEiLXTjo6QYAAEiJWGjo4AYAAEiLVzhMi89Mi8aLCkiNVCRQSANIYDPAiEQkOEiJRCQwiUQkKEiJTCQgSIvN6PcnAABIi1wkWEiLbCRgSIt0JGhIg8RAX8PMzEiLxEiJWBBIiWgYSIlwIFdIg+xgSYtZCEmL+UmL8MZA2ABIi+lIx0DcAAAAAEjHQOQAAAAAx0DsAAAAAEiJUAjoUwYAAEiJWGBIi1046EYGAABIiVho6D0GAABIi084SI1UJEBMi08QTItHCMZEJCAAiwlIA0hgRYsJ6EX0///GRCQ4AEiNRCRASMdEJDAAAAAASI1UJHDHRCQoAAAAAEyLz0yLxkiJRCQgSIvN6DYnAABMjVwkYEmLWxhJi2sgSYtzKEmL41/DSIlcJAhIiWwkEEiJdCQYV0iD7CCAeQgASIv6SIvZdD9IiwlIhcl0N+ibdwAASI1oAUiLzegfaAAASIvwSIvISIXAdBRMiwNIi9XoAXcAADPJSIk3xkcIAeiPaAAA6wpIiwNIiQLGQggASItcJDBIi2wkOEiLdCRASIPEIF/DzMxAU0iD7CCAeQgASIvZdAhIiwnoVWgAAMZDCABIxwMAAAAASIPEIFvDSIXJdG6IVCQQSIPsSIE5Y3Nt4HVag3kYBHVUi0EgPSAFkxl0CgXf+mzmg/gBd0BIi0EwSIXAdDdIY1AEhdJ0EUgDUThIi0ko6CcAAADrIOse9gAQdBlIi0EoSIsISIXJdA1IiwFIi0AQ/xUpTgEASIPESMNI/+LMQFNIg+wgSIvZ6KIEAABIi1BY6wlIORp0EkiLUghIhdJ18o1CAUiDxCBbwzPA6/bMSGMCSAPBg3oEAHwWTGNKBEhjUghJiwwJTGMECk0DwUkDwMPMSIlcJAhXSIPsIEiLOUiL2YE/UkND4HQSgT9NT0PgdAqBP2NzbeB0IusT6C0EAACDeDAAfgjoIgQAAP9I"
"MEiLXCQwM8BIg8QgX8PoDQQAAEiJeCBIi1sI6AAEAABIiVgo6PN0AADMzMxIg+wo6Od0AADMzMxIiVwkCEiJbCQQSIl0JBhXQVRBVUFWQVdIg+xASIvxTYv5SYvISYvoTIvq6OQ2AABNi2cITYs3SYtfOE0r9PZGBGZBi39ID4XxAAAASIl0JDBIiWwkOOnOAAAAi89IA8mL74tEywRMO/APgrgAAACLRMsITDvwD4OrAAAAg3zLEAAPhKAAAACDfMsMAXQbi0TLDEmL1UkDxEiNTCQw/9CFwA+IjwAAAH5+gT5jc23gdShIgz1fTwEAAHQeSI0NVk8BAOgJKQEAhcB0DroBAAAASIvO/xU/TwEASI1FAUG4AQAAAEgDwEmL1YsMw0kDzOjsNQAARIsOSI1FAUgDwEyLxkmLzYsUw0mLR0BJA9RIiUQkKEmLRyhIiUQkIP8VdkoBAOjpNQAA/8c7Ow+CKv///+m+AAAAM8DpvAAAAEmLbyBJK+zpnwAAAESLz00DyUKLRMsETDvwD4KJAAAAQotEywhMO/Bzf/ZGBCB0PzPSRYXAdDSLykgDyYtEywRIO+hyH4tEywhIO+hzFkKLRMsQOUTLEHULQotEyww5RMsMdAf/wkE70HLMOxN1SIvHSP/Ai89IA8BIA8mDPMMAdBCLBMNIO+h1H/ZGBCB1J+sXjUcBSYvVQYlHSESLRMsMsQFNA8RB/9D/x0SLA0E7+A+CVf///7gBAAAATI1cJEBJi1swSYtrOEmLc0BJi+NBX0FeQV1BXF/DzEiJXCQYSIl0JCBXSIPsUEiL2kiL8b8gBZMZSIXSdB32AhB0GEiLCUiDwfhIiwFIi1gwSItAQP8VBEsBADPASIlEJCBIhdt0IkiNVCQgSIvL/xUySQEASIlEJCD2Awh1BUiFwHUFvwBAmQG6AQAAAEiJfCQoTI1MJChIiXQkMLljc23gSIlcJDhIiUQkQESNQgP/FflIAQBIi1wkcEiLdCR4SIPEUF/DzEg7ynUDM8DDSIPCCUiDwQnpy3MAAMzMzEBTSIPsIP8VzEgBAEiFwHQTSIsYSIvI6BBkAABIi8NIhdt17UiDxCBbw8zMSIPsKOg/NAAAhMB1BDLA6xLotgEAAITAdQfocTQAAOvssAFIg8Qow0iD7CjozwAAAEiFwA+VwEiDxCjDSIPsKOhXAAAAsAFIg8Qow0iD7CiEyXUK6LsBAADoMjQAALABSIPEKMPMzMxIg+wo6KMBAACwAUiDxCjDzMzMzEiD7ChIhcl0EUiNBSAoAgBIO8h0BehqYwAASIPEKMPMQFNIg+wgiw0UFwIAg/n/dC7o9jUAAIsNBBcCADPSSIvY6C42AABIhdt0FEiNBd4nAgBIO9h0CEiLy+glYwAASIPEIFvDzMzMSIPsKOgTAAAASIXAdAVIg8Qow+gQcQAAzMzMzEiJXCQISIlsJBBIiXQkGFdIg+wggz2hFgIA/3UHM8DpkAAAAP8VYkYBAIsNjBYCAIv46HE1AABIg8r/M/ZIO8J0Z0iFwHQFSIvw612LDWoWAgDomTUAAIXAdE66gAAAAI1KgeiccgAAiw1OFgIASIvoSIvYSIXAdCFIi9DobzUAAIXAdA/HQ3j+////SIveSIv16w2LDSIWAgAz0uhPNQAASIvL6FdiAACLz/8VA0cBAEiLxkiLXCQwSItsJDhIi3QkQEiDxCBfw8zMzEiD7ChIjQ2l/v//6Dw0AACJBdoVAgCD+P90JUiNFb4mAgCLyOj7NAAAhcB0DscFIScCAP7///+wAesH6AgAAAAywEiDxCjDzEiD7CiLDZ4VAgCD+f90D+g4NAAAxwWKFQIA/////7ABSIPEKMPMzMxIg+woTWNIHE2L0EiLAUGLBAGD+P51C0yLAkmLyuiKAAAASIPEKMPMQFNIg+wgTI1MJEBJi9joke7//0iLCEhjQxxIiUwkQItECARIg8QgW8PMzMxIY1IcSIsBRIkEAsNIiVwkCFdIg+wgQYv5SYvYTI1MJEDoUu7//0iLCEhjQxxIiUwkQDt8CAR+BIl8CARIi1wkMEiDxCBfw8xMiwLpCAAAAEyLAuloAAAAQFNIg+wgSYvYSIXJdFJMY1kYTItSCEuNBBpIhcB0QUSLQRRFM8lFhcB0MEuNDMtKYxQRSQPSSDvacghB/8FFO8hy6EWFyXQTQY1J/0mNBMpCi0QYBEiDxCBbw4PI/+v16L9uAADMzMxIi8RIiVgISIloEEiJcBhIiXggQVaDzf9Ji9iDeRAATIvSD4SsAAAATGNJEEyNNcmD//9Ii3IIM/9MA85FM8CL1UEPtgmD4Q9KD76EMXDEAQBCiowxgMQBAEwryEWLWfxB0+tFhdt0bEmLQhBEixBBD7YJg+EPSg++hDFwxAEAQoqMMYDEAQBMK8hBi0H80+gD+IvHSQPCSAPGSDvYcitBD7YJQf/Ag+EPSg++hDFwxAEAQoqMMYDEAQBMK8hBi1H80+r/ykU7w3KlRYXAD0TVi8LrAovFSItcJBBIi2wkGEiLdCQgSIt8JChBXsPMzMxIiVwkCEiJdCQQSIl8JBhBVUFWQVdIg+wwTYvxSYvYSIvyTIvpM/9NY3gERYX/dAvo9/T//0mNFAfrA0iL10iF0g+EbwEAAExjewRFhf90C+jX9P//SY0MB+sDSIvPQDh5EA+ETgEAADl7CHUIOTsPjUEBAAA5O3wKSGNDCEgDBkiL8PYDgHQyQfYGEHQsSIsFxyMCAEiFwHQg/xV0RQEASIXAD4QpAQAASIX2D4QgAQAASIkGSIvI61/2Awh0G0mLTShIhckPhAsBAABIhfYPhAIBAABIiQ7rP0H2BgF0SkmLVShIhdIPhO8AAABIhfYPhOYAAABNY0YUSIvO6KopAQBBg34UCA+FpQAAAEg5Pg+EnAAAAEiLDkmNVgjoAvf//0iJBumIAAAASWNeGIXbdAvoCfT//0iNDAPrA0iLz0iFyXU0STl9KA+EkgAAAEiF9g+EiQAAAEljXhRJjVYISYtNKOi79v//SIvQTIvDSIvO6DUpAQDrOUk5fSh0Z0iF9nRiSWNeGIXbdAvor/P//0iNDAPrA0iLz0iFyXRHQYoGJAT22BvJ99n/wYv5iUwkIIvH6wIzwEiLXCRQSIt0JFhIi3wkYEiDxDBBX0FeQV3D6PVrAADo8GsAAOjrawAA6OZrAADo4WsAAJDo22sAAJDMzEiJXCQISIl0JBBIiXwkGEFVQVZBV0iD7DBNi/FJi9hIi/JMi+kz/01jeAhFhf90C+gD8///SY0UB+sDSIvXSIXSD4RyAQAATGN7CEWF/3QL6OPy//9JjQwH6wNIi89AOHkQD4RRAQAAOXsMdQk5ewQPjUMBAAA5ewR8CYtDDEgDBkiL8PZDBIB0MkH2BhB0LEiLBdEhAgBIhcB0IP8VfkMBAEiFwA+EKgEAAEiF9g+EIQEAAEiJBkiLyOtg9kMECHQbSYtNKEiFyQ+ECwEAAEiF9g+EAgEAAEiJDus/QfYGAXRKSYtVKEiF0g+E7wAAAEiF9g+E5gAAAE1jRhRIi87osycBAEGDfhQID4WlAAAASDk+D4ScAAAASIsOSY1WCOgL9f//SIkG6YgAAABJY14Yhdt0C+gS8v//SI0MA+sDSIvPSIXJdTRJOX0oD4SSAAAASIX2D4SJAAAASWNeFEmNVghJi00o6MT0//9Ii9BMi8NIi87oPicBAOs5STl9KHRnSIX2dGJJY14Yhdt0C+i48f//SI0MA+sDSIvPSIXJdEdBigYkBPbYG8n32f/Bi/mJTCQgi8frAjPASItcJFBIi3QkWEiLfCRgSIPEMEFfQV5BXcPo/mkAAOj5aQAA6PRpAADo72kAAOjqaQAAkOjkaQAAkMzMzEiJXCQISIl0JBBIiXwkGEFWSIPsIEmL8UyL8TPbQTkYfQVIi/rrB0ljeAhIAzro4fv//4PoAXQ8g/gBdWdIjVYISYtOKOju8///TIvwSGN2GIX2dAno+vD//0iNHDBBuQEAAABNi8ZIi9NIi8/ocikAAOswSI1WCEmLTijot/P//0yL8EhjdhiF9nQJ6MPw//9IjRwwTYvGSIvTSIvP6DUpAACQSItcJDBIi3QkOEiLfCRASIPEIEFew+ghaQAAkEiJXCQISIl0JBBIiXwkGEFWSIPsIEmL8UyL8TPbQTlYBH0FSIv66wdBi3gMSAM66BT9//+D6AF0PIP4AXVnSI1WCEmLTijoLfP//0yL8EhjdhiF9nQJ6Dnw//9IjRwwQbkBAAAATYvGSIvTSIvP6LEoAADrMEiNVghJi04o6Pby//9Mi/BIY3YYhfZ0CegC8P//SI0cME2LxkiL00iLz+h0KAAAkEiLXCQwSIt0JDhIi3wkQEiDxCBBXsPoYGgAAJDMzMxIi8RIiVgITIlAGFVWV0FUQVVBVkFXSIPsYEyLhCTAAAAATYvhTIvqTI1IEEyL8UmL1EmLzege5///TIuMJNAAAABMi/hIi6wkyAAAAE2FyXQOTIvFSIvQSYvO6Bz+//9Ii4wk2AAAAEhjXQyLeQiLMehG7///iowk+AAAAEgDw0yLhCSwAAAATYvPiEwkUEmL1kiLjCTAAAAATIlkJEhIiWwkQIl8JDiJdCQwSIlMJChJi81IiUQkIOhe6v//SIucJKAAAABIg8RgQV9BXkFdQVxfXl3DzMxIi8RIiVgITIlAGFVWV0FUQVVBVkFXSIPsYEyLhCTAAAAATYvhTIvqTI1IEEyL8UmL1EmLzegu5///TIuMJNAAAABMi/hIi6wkyAAAAE2FyXQOTIvFSIvQSYvO6AT+//9Ii4wk2AAAAEhjXRCLeQiLMehu7v//iowk+AAAAEgDw0yLhCSwAAAATYvPiEwkUEmL1kiLjCTAAAAATIlkJEhIiWwkQIl8JDiJdCQwSIlMJChJi81IiUQkIOiK6v//SIucJKAAAABIg8RgQV9BXkFdQVxfXl3DzMxAVVNWV0FUQVVBVkFXSI1sJNhIgewoAQAASIsFzAsCAEgzxEiJRRBIi7WQAAAATIviTIutqAAAAE2L+EyJRCRoSIv5SIlUJHhMi8ZJi8xMiW2ISYvRxkQkYABNi/HomiMAAIlEJGSL2IP4/w+MeAQAADtGBA+NbwQAAIE/Y3Nt4A+F4gAAAIN/GAQPhdgAAACLRyA9IAWTGXQOBd/6bOaD+AEPh8AAAABIg38wAA+FtQAAAOjM9P//SIN4IAAPhL8DAADovPT//0iLeCDos/T//0iLTzjGRCRgAUyLeChMiXwkaOhk7f//SIX/D4T4AwAAgT9jc23gdSWDfxgEdR+LRyA9IAWTGXQKBd/6bOaD+AF3C0iDfzAAD4TLAwAA6GH0//9Ig3g4AHQ+6FX0//9Ii1g46Ez0//9Ii9NIi89Ix0A4AAAAAOhJIwAAhMB1FUiLy+glJAAAhMAPhGcDAADpPgMAAItcJGRJi0YISIlFwEiJdbiBP2NzbeAPhboCAACDfxgED4WwAgAAi0cgPSAFkxl0DgXf+mzmg/gBD4eYAgAAg34MAA+GxgEAAIuFoAAAAEiNVbiJRCQoSI1N2E2LzkiJdCQgRIvD6Obk//8PEE3YZg9vwWYPc9gIZg9+wPMPf03IO0XwD4OFAQAARIt90GZJD37JTIlNgEiLRchIiwBIY1AQQYvHSI0MgEmLQQhMjQSKQQ8QBABJY0wAEIlNsGYPfsAPEUWgO8MPjzQBAABmSA9+wEjB6CA72A+PIwEAAEkDTghFM+RmD3PYCGZID37ASIlNmEjB6CBIiUWQhcAPhPkAAABLjQSkDxAEgQ8RRfiLRIEQiUUISItHMEhjWAzomev//0iNSARIi0cwSAPLSIlMJHBIY1gM6IDr//9EiywYRYXtfjpIi0QkcEhjGOhq6///TItHMEiNTfhIA9hIi9PoywwAAIXAdShIi0QkcEH/zUiDwARIiUQkcEWF7X/LQf/ERDtlkHRsSItNmOly////ioWYAAAATYvOTItkJHhIi89Mi0QkaEmL1IhEJFiKRCRgiEQkUEiLRYhIiUQkSIuFoAAAAIlEJEBIjUWgSIlEJDhIjUX4SIlcJDBIiUQkKEiJdCQg6AL7//9Mi02Ai1wkZOsNi1wkZEyLTYBMi2QkeEH/x0Q7ffAPgoj+//+LBiX///8fPSEFkxkPgvIAAABIY14ghdt0Cuh76v//SAPDdR32RiQED4TWAAAASIvWSYvO6DHh//+EwA+FwwAAAPZGJAQPhQ8BAABIY14ghdt0C+hC6v//SI0UA+sCM9JIi8/ouiAAAITAD4WUAAAATI1NiEyLxkmL1kmLzOi04f//io2YAAAATIvITItEJGhIi9eITCRQg8n/TIl0JEhIx0QkQAAAAACJTCQ4iUwkMEmLzEiJdCQoSMdEJCAAAAAA6DTl///rPIN+DAB2NoC9mAAAAAAPhZwAAACLhaAAAABNi85MiWwkOE2Lx4lEJDBJi9SJXCQoSIvPSIl0JCDosgUAAOgJ8f//SIN4OAB1Z0iLTRBIM8zoHsv//0iBxCgBAABBX0FeQV1BXF9eW13DsgFIi8/osOv//0iNTaDoDxQAAEiNFXDwAQBIjU2g6O/u///M6LVhAADM6LPw//9IiXgg6Krw//9Ii0wkaEiJSCjomGEAAMzovmEAAMzMQFVTVldBVEFVQVZBV0iNrCR4////SIHsiAEAAEiLBdkGAgBIM8RIiUVwTIu98AAAAEmL2EyLrQgBAABMi+JIiVWoSIv5SYvPSIlcJHBJi9FMiW2gTYvxxkQkYADoL/L//0GDfkgAi/B0GOgl8P//g3h4/g+FuAQAAEGLdkiD7gLrH+gN8P//g3h4/nQU6ALw//+LcHjo+u///8dAeP7///+D/v8PjIcEAABBg38IAEyNBUZ2//90LEljTwhJi1YISAPRD7YKg+EPSg++hAFwxAEAQoqMAYDEAQBIK9CLQvzT6OsCM8A78A+NQwQAAIE/Y3Nt4A+F4wAAAIN/GAQPhdkAAACLRyA9IAWTGXQOBd/6bOaD+AEPh8EAAABIg38wAA+FtgAAAOho7///SIN4IAAPhJMDAADoWO///0iLeCDoT+///0iLTzjGRCRgAUiLWChIiVwkcOgA6P//SIX/D4TMAwAAgT9jc23gdSWDfxgEdR+LRyA9IAWTGXQKBd/6bOaD+AF3C0iDfzAAD4SfAwAA6P3u//9Ig3g4AHQ/6PHu//9Ii1g46Oju//9Ii9NIi89Ix0A4AAAAAOjlHQAAhMB1FUiLy+jBHgAAhMAPhDsDAADpEgMAAEiLXCRwTYtGCEiNTfhJi9foxxAAAIE/Y3Nt4A+FiQIAAIN/GAQPhX8CAACLRyA9IAWTGXQOBd/6bOaD+AEPh2cCAACDffgAD4ZCAgAAi4UAAQAASI1V+IlEJChIjU2wTYvOTIl8JCBEi8boteD//w8QTbBmD2/BZg9z2AhmD37A8w9/TYg7RcgPgwECAABEi2WQTI0di3T//2ZID37LRIlkJGRIiV2ADxBDGGZID37ADxFFiDvGD48sAQAASMHoIDvwD48gAQAATYtOEEiNVYhNi0YISI1NIEWLCeh4DwAAi0Ugx0QkaAAAAACJRCR4hcAPhOoAAAAPEEU4SItHMA8QTUgPEUXQ8g8QRVjyDxFF8A8RTeBMY2gM6Drm//9Ig8AETAPoSItHMEhjWAzoJub//0SLJBjrJ0ljXQDoF+b//0yLRzBIjU3QSAPYSIvT6JgIAACFwHUrQf/MSYPFBEWF5H/USI1NIOjfFAAAi0QkaP/AiUQkaDtEJHgPhXb////rVYqF+AAAAE2LzkyLRCRwSIvPSItVqIhEJFiKRCRgiEQkUEiLRaBIiUQkSIuFAAEAAIlEJEBIjUWISIlEJDhIjUXQSIlcJDBIiUQkKEyJfCQg6Ij2//9Ei2QkZEiLXYBMjR08c///TItTCEH/xEmL0kSJZCRkQQ+2CoPhD04PvowZcMQBAEKKjBmAxAEASSvRi0L8SIlTCNPoiUMYD7YKSYvSg+EPTg++hBlwxAEAQoqMGYDEAQBJK9BJK9GLQvzT6IlDHEiJUwgPtgqD4Q9KD76EGXDEAQBCiowZgMQBAEwr0E0r0E0r0UGLQvzT6IlDIEmNQgRMiVMIQYsKSIlDCIlLJEQ7ZcgPghj+//9B9gdAdFFJi9dJi87ooNv//4TAD4SUAAAA6zyDffgAdjaAvfgAAAAAD4WcAAAAi4UAAQAATYvOTIlsJDhMi8OJRCQwSYvUiXQkKEiLz0yJfCQg6N4CAADo0ev//0iDeDgAdWdIi01wSDPM6ObF//9IgcSIAQAAQV9BXkFdQVxfXltdw7IBSIvP6Hjm//9IjU2I6NcOAABIjRU46wEASI1NiOi36f//zOh9XAAAzOh76///SIl4IOhy6///SItMJHBIiUgo6GBcAADM6IZcAADMzEiJXCQgTIlEJBhIiVQkEFVWV0FUQVVBVkFXSIHswAAAAIE5AwAAgEmL6U2L+EyL4kiL8Q+EBwIAAOge6///RIusJDABAABEi7QkKAEAAEiLvCQgAQAASIN4EAB0WzPJ/xXPMgEASIvY6O/q//9IOVgQdEWBPk1PQ+B0PYE+UkND4HQ1SIuEJDgBAABMi81EiXQkOE2Lx0iJRCQwSYvURIlsJChIi85IiXwkIOjM1///hcAPhYgBAABIi0UISIlEJGhIiXwkYIN/DAAPhosBAABEiWwkKEiNVCRgTIvNSIl8JCBFi8ZIjYwkmAAAAOia2///DxCMJJgAAABmD2/BZg9z2AhmD37A8w9/TCRwO4QksAAAAA+DJgEAAItcJHhmSQ9+yUyJjCQAAQAASItEJHBIiwBIY1AQi8NIjQyASYtBCEyNBIpBDxAEAEljVAAQiZQkkAAAAGYPfsAPEYQkgAAAAEE7xg+PvgAAAGZID37ASMHoIEQ78A+PrAAAAEyLfQhJg8fsZg9z2AhmSA9+wEjB6CBIjQyASI0UikwD+k1jZwRFheR0Jeg44v//SQPEdBtNY2cERYXkdAroJeL//0kDxOsCM8CAeBAAdV1B9gdAdVdIi4QkOAEAAEyLzUyLhCQQAQAASIvOSIuUJAgBAADGRCRYAMZEJFABSIlEJEhIjYQkgAAAAESJbCRASIlEJDhIx0QkMAAAAABMiXwkKEiJfCQg6P/x//9Mi4wkAAEAAP/DO5wksAAAAA+C6/7//0iLnCQYAQAASIHEwAAAAEFfQV5BXUFcX15dw+gkWgAAzMzMzEBVU1ZXQVRBVUFWQVdIjWwkyEiB7DgBAABIiwVA/wEASDPESIlFKIE5AwAAgEmL+UiLhbgAAABMi+pMi72gAAAASIvxSIlEJGhMiUQkcEiJVYgPhIgCAADom+j//0SLpbAAAABEi7WoAAAASIN4EAB0WjPJ/xVWMAEASIvY6Hbo//9IOVgQdESBPk1PQ+B0PIE+UkND4HQ0SItEJGhMi89Mi0QkcEmL1USJdCQ4SIvOSIlEJDBEiWQkKEyJfCQg6KjV//+FwA+FFAIAAEyLRwhIjU0ASYvX6DwKAACDfQAAD4YaAgAARIlkJChIjVUATIvPTIl8JCBFi8ZIjU2Q6F3a//8PEE2QZg9vwWYPc9gIZg9+wPMPf0wkeDtFqA+DvQEAAItFgEyNHTNu//+JRCRgZkkPfs1BDxBFGGZID37ADxFEJHhBO8YPj+YAAABIweggRDvwD4/ZAAAATItPEEiNVCR4TItHCEiNTbBFiwnoIAkAAEiLRcBIjU2wSIlFuOgDDwAASItFwEiNTbCLXbBIiUW46O8OAACD6wF0D0iNTbDo4Q4AAEiD6wF18UhjXdCF23Qk6Mbf//9IA8N0GkhjXdCF23QK6LTf//9IA8PrAjPAgHgQAHVU9kXMQHVOSItEJGhMi89Mi0QkcEiLzkiLVYjGRCRYAMZEJFABSIlEJEhIjUQkeESJZCRASIlEJDhIjUXISMdEJDAAAAAASIlEJChMiXwkIOhv8P//TI0dLG3//02LVQhJi9JBD7YKg+EPTg++jBlwxAEAQoqMGYDEAQBJK9GLQvzT6EmJVQhBiUUYD7YKSYvSg+EPTg++hBlwxAEAQoqMGYDEAQBJK9BJK9GLQvzT6EGJRRxJiVUID7YKg+EPSg++hBlwxAEAQoqMGYDEAQBMK9BNK9BNK9FBi0L80+hBiUUgSY1CBE2JVQhBiwpBiU0ki0wkYP/BSYlFCIlMJGA7TagPglb+//9Ii00oSDPM6DTA//9IgcQ4AQAAQV9BXkFdQVxfXltdw+gbVwAAzMzMSIlcJAhIiWwkEEiJdCQYV0FWQVdIg+wgSGNZBDP/TYv4TIvySIvxhdsPhNIAAADoRN7//0yLyEwDyw+EwQAAAEhjXgSF23QL6Cve//9IjQwD6wNIi89AOHkQD4ShAAAA9gaAdApB9gYQD4WSAAAASGNuBIXtdAvo/N3//0iNHCjrA0iL3+gC3v//SWNOBEgDyEg72XQ3SGNeBIXbdAvo1d3//0iNLAPrA0iL70ljXgTo193//0iNUxBIA9BIjU0Q6ONXAACFwHQEM8DrObACQYQGdAX2Bgh0JEH2BwF0BfYGAXQZQfYHBHQF9gYEdA5BhAd0BIQGdAW/AQAAAIvH6wW4AQAAAEiLXCRASItsJEhIi3QkUEiDxCBBX0FeX8PMSIvESIlYCEiJaBBIiXAYSIl4IEFUQVZBV0iD7CBIY1kIM/9Ni+BMi/pIi/GF2w+E5wAAAOgf3f//TIvITAPLD4TWAAAASGNeCIXbdAvoBt3//0iNDAPrA0iLz0A4eRAPhLYAAABIjV4E9gOAdApB9gcQD4WjAAAATGN2CEWF9nQL6NLc//9JjSwG6wNIi+/o2Nz//0ljTwRIA8hIO+l0O0hjXgiF23QL6Kvc//9IjSwD6wNIi+9JY18E6K3c//9IjVMQSAPQSI1NEOi5VgAAhcB0BDPA60lIjV4EsAJBhAd0C/YDCHQwSIPGBOsDSIvzQfYEJAF0BfYDAXQbQfYEJAR0BfYDBHQPQYQEJHQEhAZ0Bb8BAAAAi8frBbgBAAAASItcJEBIi2wkSEiLdCRQSIt8JFhIg8QgQV9BXkFcw8xIiVwkCEiJbCQQSIl0JBhXQVZBV0iD7FBIi/lJi/FJi8hNi/hMi/LokBYAAOhf4///SIucJJAAAAC6KQAAgLn///8fQbgmAACAg3hAAHU2gT9jc23gdC45F3UQg38YD3UPSIF/YCAFkxnrA0Q5B3QViwMjwT0iBZMZcgr2QyQBD4WDAQAA9kcEZg+EjwAAAIN7BAAPhG8BAACDvCSYAAAAAA+FYQEAAPZHBCB0XkQ5B3U3TItGIEiL1kiLy+jT5P//g/j/D4xdAQAAO0MED41UAQAARIvISYvOSIvWTIvD6IwMAADpHwEAADkXdR5Ei084QYP5/w+MLAEAAEQ7SwQPjSIBAABIi08o685Mi8NIi9ZJi87oA9L//+nqAAAAg3sMAHU7iwMjwT0hBZMZchdIY2sghe10D+jc2v//SAPFdR65////H4sDI8E9IgWTGQ+CswAAAPZDJAQPhKkAAACBP2NzbeB1aIN/GANyYoF/ICIFkxl2WUiLRzBIY2gIhe10Teil2v//TIvQTAPVdEAPtowkqAAAAEyLzolMJDhNi8dIi4wkoAAAAEmL1kiJTCQwSYvCi4wkmAAAAIlMJChIi89IiVwkIP8VMysBAOs+SIuEJKAAAABMi85IiUQkOE2Lx4uEJJgAAABJi9aJRCQwSIvPioQkqAAAAIhEJChIiVwkIOgE7P//uAEAAABMjVwkUEmLWyBJi2soSYtzMEmL40FfQV5fw+iMUgAAzMzMzEiLxEiJWAhIiWgQSIlwGEiJeCBBVEFWQVdIgeyAAAAASIvZSYvxSYvITYvgTIv66FgUAADoJ+H//0iLvCTAAAAAM+1BvmNzbeBBuCkAAIBBuSYAAIA5aEB1KEQ5M3QjRDkDdRCDexgP"
"dQ9IgXtgIAWTGXQORDkLdAn2ByAPhfYBAAD2QwRmD4QlAQAAOW8ID4TjAQAASGNPCEyNNShn//9Ii1YISAPRD7YKg+EPSg++hDFwxAEAQoqMMYDEAQBIK9CLQvzT6IXAD4SqAQAAOawkyAAAAA+FnQEAAPZDBCAPhLkAAABEOQt1aEyLRiBIi9ZIi8/o0+L//0SLyIP4/w+MmgEAADlvCHQsSGNXCEyLRghMA8JBD7YIg+EPSg++hDFwxAEAQoqMMYDEAQBMK8BBi2j80+1EO80PjWABAABJi89Ii9ZMi8fofwsAAOkmAQAARDkDdUdEi0s4QYP5/w+MOgEAAEhjTwhIi1YISAPRD7YKg+EPSg++hDFwxAEAQoqMMYDEAQBIK9CLQvzT6EQ7yA+NBwEAAEiLSyjrpEyLx0iL1kmLz+ikz///6ccAAABMi0YISI1MJFBIi9fovgEAADlsJFB1CfYHQA+EpwAAAEQ5M3Vpg3sYA3JjgXsgIgWTGXZaSItDMExjcAhFhfZ0TegF2P//TIvQTQPWdEAPtowk2AAAAEyLzolMJDhNi8RIi4wk0AAAAEmL10iJTCQwSYvCi4wkyAAAAIlMJChIi8tIiXwkIP8VkygBAOs+SIuEJNAAAABMi85IiUQkOE2LxIuEJMgAAABJi9eJRCQwSIvLioQk2AAAAIhEJChIiXwkIOhU7v//uAEAAABMjZwkgAAAAEmLWyBJi2soSYtzMEmLezhJi+NBX0FeQVzD6ORPAADMzMzM6SP7///MzMxAU0iD7ECKhCSIAAAAiEQkOEiLhCSAAAAASIlEJDCLRCR4iUQkKEiLRCRwSIlEJCDoG/3//4vY6HTe///HQHj+////i8NIg8RAW8PMQFNIg+wgM8APV8BIiUEISIvZSIlBEIhBGEiJQRxIiUEkDxFBMEyJQUBEiUlIOUIMdEVIY1IMSQPQTI0FjGT//0iJUQgPtgqD4Q9KD76EAXDEAQBCiowBgMQBAEgr0ItC/NPoSIvLiQNIiVMISIlTEOh/BQAA6wKJAUiLw0iDxCBbw8zMM8APV8BIiUEITIvJSIlBEA8RQRg5QgwPhMEAAABIY1IMSQPQTI0FHWT//0iJUQgPtgqD4Q9KD76EAXDEAQBCiowBgMQBAEgr0ItC/NPoSYlRCEGJAUmJURAPtgqD4Q9KD76EAXDEAQBCiowBgMQBAEgr0ItC/NPoSYlRCEGJQRgPtgqD4Q9KD76EAXDEAQBCiowBgMQBAEgr0ItC/NPoSYlRCEGJQRwPtgqD4Q9KD76EAXDEAQBCiowBgMQBAEgr0ItC/NPoQYlBIEiNQgRJiVEIiwpJiUEIQYlJJOsCiQFJi8HDQFNIg+wgSIvZSIvCSI0NMScBAA9XwEiJC0iNUwhIjUgIDxEC6APX//9IjQUMKQEASIkDSIvDSIPEIFvDSI0FCSkBAEjHQRAAAAAASIlBCEiNBeYoAQBIiQFIi8HDzMzMQFNWV0FUQVVBVkFXSIPscEiL+UUz/0SJfCQgRIm8JLAAAABMiXwkKEyJvCTIAAAA6Gfc//9Mi2goTIlsJEDoWdz//0iLQCBIiYQkwAAAAEiLd1BIiXQkWEiJtCS4AAAASItHSEiJRCQwSItfQEiLRzBIiUQkSEyLdyhMiXQkUEiLy+hBDwAA6BDc//9IiXAg6Afc//9IiVgo6P7b//9Ii1AgSItSKEiNTCRg6OTT//9Mi+BIiUQkOEw5f1h0HMeEJLAAAAABAAAA6M7b//9Ii0hwSImMJMgAAABBuAABAABJi9ZIi0wkSOi3EgAASIvYSIlEJChIi7wkwAAAAOtux0QkIAEAAADokNv//8dAQAAAAABIi4wkuAAAAIO8JLAAAAAAdA+yAehI1v//SIuMJMgAAABMjUkgRItBGItRBIsJ/xUVIwEARIt8JCBIi1wkKEyLbCRASIu8JMAAAABMi3QkUEyLZCQ4SIt0JFhJi8zoW9P//0WF/3U5gT5jc23gdTGDfhgEdSuLRiA9IAWTGXQKBd/6bOaD+AF3F0iLTijoR9b//4XAdAqyAUiLzujB1f//6OTa//9IiXgg6Nva//9MiWgoSItEJDBIY0gcSYsGSMcEAf7///9Ii8NIg8RwQV9BXkFdQVxfXlvDQFNWV0FUQVVBVkFXSIHsgAAAAEiL+UUz/0SJfCQgRIm8JNAAAABMiXwkKEyJfCQ46Hva//9Mi2goTIlsJEjobdr//0iLQCBIiUQkMEiLd1BIiXQkWEiJtCTYAAAASItfQEiLRzBIiUQkUEyLdyhIi0dISIlEJGBIi0doSIlEJGiLR3iJhCTIAAAAi0c4iYQkwAAAAEiLy+hADQAA6A/a//9IiXAg6Aba//9IiVgo6P3Z//9Ii1AgSItSKEiNTCRw6OPR//9Mi+BIiUQkQEw5f1h0GceEJNAAAAABAAAA6M3Z//9Ii0hwSIlMJDhBuAABAABJi9ZIi0wkUOj5EAAASIvYSIlEJChIg/gCfRNIi1zEYEiF2w+EHAEAAEiJXCQoSYvWSIvL6P0QAABIi3wkMESLtCTAAAAA63rHRCQgAQAAAOhp2f//x0BAAAAAAOhd2f//i4wkyAAAAIlIeEiLjCTYAAAAg7wk0AAAAAB0DLIB6BLU//9Ii0wkOEyNSSBEi0EYi1EEiwn/FeIgAQBEi3wkIEiLXCQoTItsJEhIi3wkMESLtCTAAAAATItkJEBIi3QkWEmLzOgo0f//RYX/dTmBPmNzbeB1MYN+GAR1K4tGID0gBZMZdAoF3/ps5oP4AXcXSItOKOgU1P//hcB0CrIBSIvO6I7T///osdj//0iJeCDoqNj//0yJaCjon9j//0SJcHjoltj//8dAeP7///9Ii8NIgcSAAAAAQV9BXkFdQVxfXlvD6JxJAACQzMzMM8BMjR3PXv//iEEYD1fASIlBHEyLwUiJQSQPEUEwSItBCESKEEiNUAFEiFEYSIlRCEH2wgF0Jw+2CoPhD0oPvoQZcMQBAEKKjBmAxAEASCvQi0L80+hBiUAcSYlQCEH2wgJ0DosCSIPCBEmJUAhBiUAgQfbCBHQnD7YKg+EPSg++hBlwxAEAQoqMGYDEAQBIK9CLQvzT6EGJQCRJiVAIiwJMjUoEQYlAKEGKwiQwTYlICEH2wgh0OzwQdRBJYwlJjUEESYlACEmJSDDDPCAPhbMAAABJYwFJjVEESYlQCEmJQDBIjUIESGMKSYlACOmQAAAAPBB1MEEPtgmD4Q9KD76EGXDEAQBCiowZgMQBAEwryEGLQEhBi1H80+oDwk2JSAhJiUAwwzwgdVxBD7YJQYtQSIPhD0oPvoQZcMQBAEKKjBmAxAEATCvIQYtB/NPoTYlICI0MAkmJSDBBD7YJg+EPSg++hBlwxAEAQoqMGYDEAQBMK8hBi0H80+hNiUgIjQwCSYlIOMNAU0iD7CBMiwlJi9i5Y3Nt4EHHAAAAAABBOQl1cEGDeRgEQbggBZMZdSNBi0EgQTvAdAoF3/ps5oP4AXcQSItCKEk5QSh1BscDAQAAAEE5CXU7QYN5GAR1NEGLSSBBO8h0C4HB3/ps5oP5AXcgSYN5MAB1Gehv1v//x0BAAQAAALgBAAAAxwMBAAAA6wIzwEiDxCBbw8zMzEiJXCQIV0iD7CBBi/hNi8HoU////4vYhcB1COgw1v//iXh4i8NIi1wkMEiDxCBfw0SJTCQgTIlEJBhIiUwkCFNWV0FUQVVBVkFXSIPsMEWL4UmL8EiL2kyL+eh5zv//TIvoSIlEJChMi8ZIi9NJi8/oM9f//4v46NTV////QDCD//8PhOoAAABBO/wPjuEAAACD//8PjhMBAAA7fgQPjQoBAADoMM7//0xj90nB5gNIY04ISQPOizwBiXwkIEhjXgjoEs7//0kDxoN8GAQAdBtIY14I6P/N//9JA8ZIY1wYBOjyzf//SAPD6wIzwEiFwHRXRIvHSIvWSYvP6PzW//9IY14I6M/N//9JA8aDfBgEAHQbSGNeCOi8zf//SQPGSGNcGATor83//0gDw+sCM8BBuAMBAABJi9dIi8joFwwAAEmLzei3zf//6x5Ei6QkiAAAAEiLtCSAAAAATIt8JHBMi2wkKIt8JCCJfCQk6Q3////o2dT//4N4MAB+COjO1P///0gwg///dAVBO/x/JESLx0iL1kmLz+hf1v//SIPEMEFfQV5BXUFcX15bw+jGRQAAkOjARQAAkMzMzEiLxFNWV0FUQVVBVkFXSIHsAAEAAA8pcLhIiwXc6gEASDPESImEJOAAAABFi+lJi9hIi/JMi+FIiUwkeEiJTCRgRIlMJEjo0cz//0iJRCRoSIvWSIvL6DXW//+L+EyNdkhMiXQkcEGDPgB0F+gj1P//g3h4/g+FiwIAAEGLPoPvAusf6AzU//+DeHj+dBToAdT//4t4eOj50///x0B4/v///+jt0////0AwSIPGCEiJtCSAAAAASIsOM9JIiZQkyAAAAA9XwA8RhCTQAAAAOVMIdD5IY1MISAPRD7YKg+EPTI0FFVr//0oPvoQBcMQBAEgr0EKKjAGAxAEAi0L80+iJhCTAAAAASImUJMgAAADrB4mUJMAAAABIjYQkwAAAAEiJRCQwSIlUJDhIjYQkwAAAAEiJRCRQSIlUJFhIjUQkUEiJRCQgTI1MJDBFi8WL10iNjCTAAAAA6HMEAACQSI2EJMAAAABIiYQkiAAAAEiLhCTIAAAASImEJJAAAABMi3wkOEw7+A+CPAEAAEw7fCRYD4YxAQAASI1UJDhIi0wkMOhuAwAATIl8JDhIi1wkMA8QcxAPEbQksAAAAA8oRCQwZg9/hCSgAAAASI1UJDhIi8voPQMAAItDEEwr+EyJfCQ4SI1EJDBIiUQkIESLz0yNhCSgAAAAQYvVSI1MJFDonAQAAIv4iUQkRMdEJEAAAAAARTPJZg9vxmYPc9gIZg9+wGYPb85mD3PZBGYPfsmFyUQPRchEiUwkQEWFyQ+EgAAAAI1HAkGJBo1B/4P4AXYWSWPJSAMOQbgDAQAASYvU6DcJAADrNUiLRCRgSIsQZg9z3gyD+QJ1CmYPfvBMiwQQ6whmQQ9+8EwDwkljyUgDDkG5AwEAAOigCQAASItMJGjonsr//+sbi3wkREyLdCRwTItkJHhEi2wkSEiLtCSAAAAA6Zb+///ox9H//4N4MAB+COi80f///0gwSIuMJOAAAABIM8zo0av//w8otCTwAAAASIHEAAEAAEFfQV5BXUFcX15bw+ixQgAAkEiJXCQISIlsJBBIiXQkGFdIg+wgSIvpSYv4SYvISIvy6FfT//9MjUwkSEyLx0iL1kiLzYvY6HLB//9Mi8dIi9ZIi83owNL//zvYfiNEi8NIjUwkSEiL1+jY0v//RIvLTIvHSIvWSIvN6NPS///rEEyLx0iL1kiLzeiL0v//i9hIi2wkOIvDSItcJDBIi3QkQEiDxCBfw8zMSIlcJBhIiUwkCFVWV0FUQVVBVkFXSIPsIEyL8kiL8UiF0g+EuQAAAEUy5DPtOSoPjpQAAABIi0YwSGN4DOhKyf//SIPABEgD+EiLRjBIiXwkaEhjWAzoMcn//0SLPBhFhf9+WkhjxUyNLIBIYzfoGcn//0ljXgRIA/BIi0QkYEiLeDDo8Mj//0yLx0iL1kqNDKhIA8voZur//4XAdRhIi3wkaEH/z0iDxwRIiXwkaEWF/3+36wNBtAFIi3QkYP/FQTsuD4xs////SItcJHBBisRIg8QgQV9BXkFdQVxfXl3D6DJBAADMzEiJXCQISIlsJBBIiXQkGFdIg+wgM+1Ii/k5KX5QM/ZIY18E6GjI//9IA8aDfBgEAHQbSGNfBOhVyP//SAPGSGNcGAToSMj//0gDw+sCM8BIjUgISI0VtvABAOiBzv//hcB0If/FSIPGFDsvfLIywEiLXCQwSItsJDhIi3QkQEiDxCBfw7AB6+dMiwJMjR3eVf//TIvRTIvKQQ+2CIPhD0oPvoQZcMQBAEKKjBmAxAEATCvAQYtA/NPoi8hMiQKD4QPB6AJBiUoUQYlCEIP5AXQbg/kCdBaD+QN1SkiLAosISIPABEiJAkGJShjDSIsCiwhIg8AESIkCQYlKGEiLEg+2CoPhD0oPvoQZcMQBAEKKjBmAxAEASCvQi0L80+hJiRFBiUIcw8zMSIvCSYvQSP/gzMzMSYvATIvSSIvQRYvBSf/izEyL3EmJWxhNiUsgiVQkEFVWV0FUQVVBVkFXSIPsIEiLQQhAMu1FMvZJiUMIM/9Ni+FFi+hIi9lIjXD/TIv+OTl+Q0WLYxBBO/x1BkiL8EC1AUE7/XUGTIv4QbYBQITtdAVFhPZ1GkiNVCRgSIvL6NH+////xzs7fQdIi0QkYOvGTItkJHhJiwQkSYl0JAgPEAMPEQAPEEsQDxFIEEiLhCSAAAAASIsITIl4CA8QAw8RAQ8QSxBIi1wkcA8RSRBIg8QgQV9BXkFdQVxfXl3DzMxIiVwkCEiJdCQQV0iD7DBIi3wkYIvaSYvwTIvRSItXCEk7UAh3d0g5UQh3cUmLSAhIi8JJK0IISCvKSDvBfS1BDxACDxFEJCBJO1IIdktIi0wkIEiNVCQo6Bf+//9Ii0QkKP/DSDlHCHfk6y1Bi9kPEAcPEUQkIEk5UAh2HEiLTCQgSI1UJCjo6P3//0iLTCQo/8tIOU4Id+SLw+sDg8j/SItcJEBIi3QkSEiDxDBfw8zMzMzMzMzMzMzMzMzMzMzMzGZmDx+EAAAAAADMzMzMzMxmZg8fhAAAAAAAzMzMzMzMZmYPH4QAAAAAAEiJTCQISIlUJBhEiUQkEEnHwSAFkxnpBQAAAMzMzMzMw8zMzMzMzMzMzMzMzMzMzMPMzMxIiwUtFgEASI0VorP//0g7wnQjZUiLBCUwAAAASIuJmAAAAEg7SBByBkg7SAh2B7kNAAAAzSnDzEBTSIPsIDPbSI0V1fQBAEUzwEiNDJtIjQzKuqAPAADo2AIAAIXAdBH/Bd70AQD/w4P7AXLTsAHrB+gKAAAAMsBIg8QgW8PMzEBTSIPsIIsduPQBAOsdSI0Fh/QBAP/LSI0Mm0iNDMj/FR8UAQD/DZn0AQCF23XfsAFIg8QgW8PMSIlcJAhIiWwkEEiJdCQYV0FUQVVBVkFXSIPsIIv5TI09X1L//0mDzv9Ni+FJi+hMi+pJi4T/KKICAJBJO8YPhK4AAABIhcAPhacAAABNO8EPhJQAAACLdQBJi5z3EKICAJBIhdt0C0k73g+FwQAAAOtrTYu899jTAQAz0kmLz0G4AAgAAP8VuRMBAEiL2EiFwHV+/xUrEgEAg/hXdS1EjUMHSYvPSI0VYCYBAOgjPwAAhcB0FkUzwDPSSYvP/xWBEwEASIvYSIXAdUZJi8ZMjT2vUf//SYeE9xCiAgBIg8UESTvsD4Vs////TYe0/yiiAgAzwEiLXCRQSItsJFhIi3QkYEiDxCBBX0FeQV1BXF/DSIvDTI09aVH//0mHhPcQogIASIXAdAlIi8v/FQsTAQBJi9VIi8v/Fb8RAQBIhcB0qEiLyEmHjP8oogIA66XMQFNIg+wgSIvZTI0NxCUBADPJTI0FsyUBAEiNFbQlAQDoi/7//0iFwHQPSIvLSIPEIFtI/yUDFAEASIPEIFtI/yWHEgEAzMzMQFNIg+wgi9lMjQ2VJQEAuQEAAABMjQWBJQEASI0VgiUBAOhB/v//i8tIhcB0DEiDxCBbSP8luhMBAEiDxCBbSP8lVhIBAMzMQFNIg+wgi9lMjQ1dJQEAuQIAAABMjQVJJQEASI0VSiUBAOj5/f//i8tIhcB0DEiDxCBbSP8lchMBAEiDxCBbSP8l/hEBAMzMSIlcJAhXSIPsIEiL2kyNDSglAQCL+UiNFR8lAQC5AwAAAEyNBQslAQDoqv3//0iL04vPSIXAdAj/FSYTAQDrBv8VvhEBAEiLXCQwSIPEIF/DzMzMSIlcJAhIiXQkEFdIg+wgQYvwTI0N5yQBAIvaTI0F1iQBAEiL+UiNFdQkAQC5BAAAAOhO/f//i9NIi89IhcB0C0SLxv8VxxIBAOsG/xVHEQEASItcJDBIi3QkOEiDxCBfw8zMzMzMzMzMzMzMzMxmZg8fhAAAAAAAzMzMzMzMZmYPH4QAAAAAAMzMzMzMzGZmDx+EAAAAAADMzMzMzMxmZg8fhAAAAAAASIPsKEiJTCQwSIlUJDhEiUQkQEiLEkiLwejS+////9Do+/v//0iLyEiLVCQ4SIsSQbgCAAAA6LX7//9Ig8Qow0iD7ChIiUwkMEiJVCQ4RIlEJEBIixJIi8Hokvv////Q6Lv7//9Ig8Qow8zMzMzMzEiD7ChIiUwkMEiJVCQ4SItUJDhIixJBuAIAAADoX/v//0iDxCjDzMzMzMzMzMzMzEiD7ChIiUwkMEiJVCQ4TIlEJEBEiUwkSEWLwUiLwegt+///SItMJED/0OhR+///SIvISItUJDhBuAIAAADoDvv//0iDxCjDzMzMzMzMzMzMSIlcJAhIiXQkEFdIg+wgxkEYAEiL+UiNcQhIhdJ0BQ8QAusQgz0d8gEAAHUNDxAFNOABAPMPfwbrTuhRQQAASIkHSIvWSIuIkAAAAEiJDkiLiIgAAABIiU8QSIvI6I5EAABIiw9IjVcQ6O5EAABIiw+LgagDAACoAnUNg8gCiYGoAwAAxkcYAUiLXCQwSIvHSIt0JDhIg8QgX8PMTIvaTIvRRQ+3Ak2NUgJBD7cTTY1bAkGNQL+D+BlFjUggjUK/RQ9HyI1KIIP4GUGLwQ9HyivBdQVFhcl1ycPMzEiD7CiDPWHxAQAAdS1Ihcl1GujBPAAAxwAWAAAA6MImAAC4////f0iDxCjDSIXSdOFIg8Qo6Yb///9FM8BIg8Qo6QIAAADMzEiJXCQISIlsJBBIiXQkGFdBVkFXSIPsQEiL+kiL2UiFyXUa6Gg8AADHABYAAADoaSYAALj///9/6dsAAABIhf904UmL0EiNTCQg6I3+//9Ii0wkKEiDuTgBAAAAdRJIi9dIi8voD////4vw6ZMAAABBvgABAABMjT2fMwEAD7cDSI1bAmZBO8ZzGg+20EH2RFcCAXQKSIuBEAEAAIoUAg+2wusSSI1UJCgPt8joFzoAAEiLTCQoD7foD7cHi/VIg8cCZkE7xnMaD7bQQfZEVwIBdApIi4EQAQAAihQCD7bC6xJIjVQkKA+3yOjZOQAASItMJCgPt8Ar8HUIhe0PhXr///+AfCQ4AHQMSItEJCCDoKgDAAD9i8ZIi1wkYEiLbCRoSIt0JHBIg8RAQV9BXl/DzMzMTIvaTIvRTYXAdQMzwMNBD7YKSf/CQQ+2E41Bv4P4GUSNSSCNQr9ED0fJSf/Dg/gZjUogQYvBD0fKK8F1C0WFyXQGSYPoAXXGw8zMzEiD7CiDPZnvAQAAdTZIhcl1Guj5OgAAxwAWAAAA6PokAAC4////f0iDxCjDSIXSdOFJgfj///9/d9hIg8Qo6XH///9FM8lIg8Qo6QEAAADMSIlcJAhIiXQkEFdIg+xASYvYSIv6SIvxSIXJdRfonjoAAMcAFgAAAOifJAAAuP///3/raUiF0nTkSIH7////f3fbSIXbdQQzwOtSSYvRSI1MJCDotPz//0iLRCQoTIuAEAEAAA+2Bkj/xkIPthQAD7YHSP/HQg+2DACLwivBdQqF0nQGSIPrAXXagHwkOAB0DEiLTCQgg6GoAwAA/UiLXCRQSIt0JFhIg8RAX8PMzMxIiVwkCEiJbCQQSIl0JBhXSIPsIEi4/////////39Ii+lIO9B2EUHGQDABMsBBx0AsDAAAAOtcM/9IjTQSSDm5CAQAAHUJSIH+AAQAAHYJSDuxAAQAAHcEsAHrN0iLzuioQgAASIvYSIXAdB1Ii40IBAAA6FhCAABIiZ0IBAAAQLcBSIm1AAQAADPJ6EBCAABAisdIi1wkMEiLbCQ4SIt0JEBIg8QgX8NIiVwkCEiJbCQQSIl0JBhXQVRBVUFWQVdIg+wwTIsiQYvoSIvaTIvpTYXkdRLoNjkAAMcAFgAAAOg3IwAA6zKF7XRGQY1A/oP4InY9xkEwAUUzycdBLBYAAABFM8BMiWwkKDPJSINkJCAAM9LoNyIAAEiLSwhIhckPhH4BAABIiwNIiQHpcwEAAEGKNCRJjUwkAUUz9kEPtsGL+EiJCkWNfgJBC/9AgP4tD0X4dAZAgP4rdQlAijFI/8FIiQr3xe////8PhYgAAACNRtA8CXcJQA++xoPA0OsejUafPBl3CUAPvsaDwKnrDo1GvzwZd1VAD77Gg8DJhcB1SooRTI1BAUyJA41CqKjfdCmF7UiJC7gIAAAAD0XFi+iE0nQzOBF0L+hBOAAAxwAWAAAA6EIiAADrHUGKMEmNQAFIiQO4EAAAAOsFuAoAAACF7Q9FxYvoTIsDM9KDyP/39USLyI1O0ID5CXcJQA++zoPB0OsjjUafPBl3CUAPvs6DwanrE41GvzwZdwlAD77Og8HJ6wODyf87zXMwQYowQYvGD6/FjRQIM8k70A+SwTPARTvxRIvyD5fAC8jB4QKDyQgL+Un/wEyJA+uYSY1A/0iJA0CE9nQVQDgwdBDojDcAAMcAFgAAAOiNIQAAQPbHCHUWSItDCEyJI0iFwHQDTIkgM8DpkwAAAEG4AAAAgEWNSP9A9scEdAm4AQAAAIvP6x5A9scBdFpBhP90B0U78HZV6wVFO/F2UbkBAAAAi8dBI/9BxkUwAUHHRSwiAAAAhch1BkGDzv/rMEiLUwiF/3QQSIXSdAZIiwtIiQpBi8DrKkiF0nQGSIsLSIkKQYvB6xpBhP90A0H33kiLQwhIhcB0BkiLC0iJCEGLxkiLXCRgSItsJGhIi3QkcEiDxDBBX0FeQV1BXF/DzEiLxEiJWAhIiWgQSIlwGEiJeCBBVkiD7DBEi0E0QIrqSIvZQb4IAAAAQYP4BQ+PyQAAAHQtRYXAD4QVAQAAQYPoAQ+EiwAAAEGD6AF0XUGD6AEPhPsAAABBg/gBD4W9AAAAi1EoSYv+SItJGIvCwegEqAFIjUEISIlDGEiLMYvCwegEqAF0DkiF9nkJSPfeg8pAiVMog3swAA+N4AAAAMdDMAEAAADp6wAAAItRKL8CAAAASItJGIvCwegEqAFIjUEISIlDGHQGSA+/MeuwD7cx66uLUSi/AQAAAEiLSRiLwsHoBECEx0iNQQhIiUMYdAZID74x64cPtjHrgkGD6AYPhFz///9Bg+gBD4RS////QYPoAg+ESP///+kv////SItBCEUzyUUzwDPSxkAwAcdALBYAAABIi0EIM8lIiUQkKEiDZCQgAOioHgAAMsDplQAAAItRKL8EAAAASItJGIvCwegEqAFIjUEISIlDGHQISGMx6Qb///+LMen//v//TItDCEiNS1CD4veJUyhIY1Mw6A77//9IhfZ1BINjKN/GQ0wARIrFSIvLSTv+dQpIi9bo9gUAAOsHi9boTQQAAItDKMHoB6gBdB2De0gAdAlIi0NAgDgwdA5I/0tASItLQMYBMP9DSLABSItcJEBIi2wkSEiLdCRQSIt8JFhIg8QwQV7DzEiLxEiJWAhIiWgQSIlwGEiJeCBBVkiD7DBEi0E0QIrqSIvZQb4IAAAAQYP4BQ+PyQAAAHQtRYXAD4QVAQAAQYPoAQ+EiwAAAEGD6AF0XUGD6AEPhPsAAABBg/gBD4W9AAAAi1EoSYv+SItJGIvCwegEqAFIjUEISIlDGEiLMYvCwegEqAF0DkiF9nkJSPfeg8pAiVMog3swAA+N4AAAAMdDMAEAAADp6wAAAItRKL8CAAAASItJGIvCwegEqAFIjUEISIlDGHQGSA+/MeuwD7cx66uLUSi/AQAAAEiLSRiLwsHoBECEx0iNQQhIiUMYdAZID74x64cPtjHrgkGD6AYPhFz///9Bg+gBD4RS////QYPoAg+ESP///+kv////SItBCEUzyUUzwDPSxkAwAcdALBYA"
"AABIi0EIM8lIiUQkKEiDZCQgAOikHAAAMsDplQAAAItRKL8EAAAASItJGIvCwegEqAFIjUEISIlDGHQISGMx6Qb///+LMen//v//TItDCEiNS1CD4veJUyhIY1Mw6Ar5//9IhfZ1BINjKN/GQ0wARIrFSIvLSTv+dQpIi9boYgQAAOsHi9bouQIAAItDKMHoB6gBdB2De0gAdAlIi0NAgDgwdA5I/0tASItLQMYBMP9DSLABSItcJEBIi2wkSEiLdCRQSIt8JFhIg8QwQV7DzEiLxEiJWAhIiWgQSIlwGEiJeCBBVkiD7DBEi0E0QIrqSIvZQb4IAAAAQYP4BQ+PyQAAAHQtRYXAD4QVAQAAQYPoAQ+EiwAAAEGD6AF0XUGD6AEPhPsAAABBg/gBD4W9AAAAi1EoSYv+SItJGIvCwegEqAFIjUEISIlDGEiLMYvCwegEqAF0DkiF9nkJSPfeg8pAiVMog3swAA+N4AAAAMdDMAEAAADp6wAAAItRKL8CAAAASItJGIvCwegEqAFIjUEISIlDGHQGSA+/MeuwD7cx66uLUSi/AQAAAEiLSRiLwsHoBECEx0iNQQhIiUMYdAZID74x64cPtjHrgkGD6AYPhFz///9Bg+gBD4RS////QYPoAg+ESP///+kv////SItBCEUzyUUzwDPSxkAwAcdALBYAAABIi0EIM8lIiUQkKEiDZCQgAOigGgAAMsDplQAAAItRKL8EAAAASItJGIvCwegEqAFIjUEISIlDGHQISGMx6Qb///+LMen//v//TItDCEiNS1CD4veJUyhIY1Mw6Ab3//9IhfZ1BINjKN/GQ0wARIrFSIvLSTv+dQpIi9boDgMAAOsHi9boYQEAAItDKMHoB6gBdB2De0gAdAlIi0NAgDgwdA5I/0tASItLQMYBMP9DSLABSItcJEBIi2wkSEiLdCRQSIt8JFhIg8QwQV7DzEyNQVBEi8pJi4AIBAAASIXAdQe4AAIAAOsNTIvASIuBUAQAAEjR6EmNUP9IA9BIiVFATIvCi0EwhcB/BUWFyXQd/8iJQTBBisEkB0HB6QMEMEGIAEj/SUBMi0FA69crUUBJjUABiVFISIlBQMPMzMxIiVwkCEiLgVgEAABMi8lIg8FQQYrYRIvaSIXAdQe4AAIAAOsNSIvISYuBUAQAAEjR6EyNQf9MA8BNiUFATYvQQYtBMIXAfwVFhdt0R//IQYlBMLjNzMzMQffjweoDisLA4AKNDBACyUQq2UGAwzBBisNBistEi9o8OX4LisM0AcDgBQQHAsFBiAJJ/0lATYtRQOusRStBQEmNQgFIi1wkCEWJQUhJiUFAw8zMTI1JUEWK2EmLgQgEAABEi9JIhcB1B7gAAgAA6w1Mi8hIi4FQBAAASNHoSY1R/0gD0EiJUUBMi8KLQTCFwH8FRYXSdDH/yIlBMEGKwiQPQcHqBAQwRIrIPDl2DUGKwzQBwOAFBAdBAsFBiABI/0lATItBQOvDK1FASY1AAYlRSEiJQUDDTI1BUEyLykmLgAgEAABIhcB1B7gAAgAA6w1Mi8BIi4FQBAAASNHoSY1Q/0gD0EiJUUBMi8KLQTCFwH8FTYXJdB3/yIlBMEGKwSQHScHpAwQwQYgASP9JQEyLQUDr1ytRQEmNQAGJUUhIiUFAw8zMzEiJXCQISIuBWAQAAEyLyUiDwVBBithMi9pIhcB1B7gAAgAA6w1Ii8hJi4FQBAAASNHoTI1B/0wDwE2JQUBNi9BBi0EwhcB/BU2F23RN/8hBiUEwSLjNzMzMzMzMzEn340jB6gOKwsDgAo0MEALJRCrZQYDDMEGKw0GKy0yL2jw5fguKwzQBwOAFBAcCwUGIAkn/SUBNi1FA66ZFK0FASY1CAUiLXCQIRYlBSEmJQUDDTI1JUEWK2EmLgQgEAABMi9JIhcB1B7gAAgAA6w1Mi8hIi4FQBAAASNHoSY1R/0gD0EiJUUBMi8KLQTCFwH8FTYXSdDH/yIlBMEGKwiQPScHqBAQwRIrIPDl2DUGKwzQBwOAFBAdBAsFBiABI/0lATItBQOvDK1FASY1AAYlRSEiJQUDDSIsCSIuQ+AAAAEiLAkSKCIoBhMB0FIrQisJBOtF0C0j/wYoBitCEwHXuSP/BhMB0OOsJLEWo33QJSP/BigGEwHXxTIvBSP/JigE8MHT3QTrBSI1R/0gPRdFMK8JBigQQSP/CiAKEwHXzw8zMzMzMzEBXSIPsIEiDOQBIi/l1SUiJXCQ4/xXW/QAAgH8QAIlEJDB1DDPSxkcQAUiJVwjrBEiLVwhIjUwkMOjSMgAAi0wkMEiL2EiJB/8Vyv4AAEiF20iLXCQ4dAlIiwdIg8QgX8PoCigAAMzMTIvcSYlbEEmJaxhJiXMgV0iD7DBIi2kISIvxSItBEEiL+kmNSwhI/8hJiUvwSY1T6EiLXSxBsQFBuAoAAABJiUMISIvNSYlD6OjW8v//iQczyUiLRgg4SDB0BoN4LCJ0EUiLRCRASDtGEHIGSIlGELEBSIt0JFiKwUiJXSxIi1wkSEiLbCRQSIPEMF/DzMzMSIvESIlYCEiJaBBIiXAYSIl4IEFWSIPsMEiLQQiDzv8z7UiL2Ug5qWAEAAB1EMZAMAHHQCwWAAAA6SUDAABIi0kQSIXJdS7GQDABRTPJx0AsFgAAAEUzwEiLQwgz0kiJRCQoSIlsJCDozxQAAIPI/+mUAgAAi4NoBAAA/8CJg2gEAACD+AIPhHoCAABMjTVFEQEAiWtIQIhrJESKAUj/wek9AgAAOWsgD4xFAgAAQY1A4DxadxJJD77ASIPoIIPgf0GKTEYB6wNAis0PtkMkD7bJSI0UyIPif0EPtgRWiEMkPAgPg2cCAACLyITAD4QYAQAAg+kBD4T4AAAAg+kBD4SgAAAAg+kBdGKD6QF0VYPpAXQig+kBdBOD+QEPhVoCAABIi8vo3gMAAOtsSIvL6EwCAADrYkGA+Cp0DkiNUzBIi8voKP7//+tOSItLGEiNQQhIiUMYiwGFwIvID0jOiUsw6zKJazDpawEAAEGA+Cp0BkiNUyzryEiLSxhIjUEISIlDGIsBiUMshcB5CYNLKAT32IlDLLABhMAPhNwBAADpMgEAAEGA+CB0QEGA+CN0MUGA+Ct0IkGA+C10E0GA+DAPhRABAACDSygI6QcBAACDSygE6f4AAACDSygB6fUAAACDSygg6ewAAACDSygC6eMAAABIiWsoQIhrOIlzMIlrNECIa0zpzAAAAEiLewhAiGtMQDhvKHUISIvP6OcLAABMD75DOUQ7xnxtSItHGEiLCLgAgAAAZkKFBEF0WkiLi2AEAABIi0EISDlBEHUQQDhpGHQF/0Mg6yOJcyDrHv9DIEj/QRBIi4NgBAAASIsIRIgBSIuDYAQAAEj/AEiLQxBEigBI/8BIiUMQRIhDOUWEwA+EjAAAAEiLi2AEAABIi0EISDlBEHUQQDhpGHQF/0Mg6yOJcyDrHv9DIEj/QRBIi4NgBAAASIsIRIgBSIuDYAQAAEj/AEiLQxBEigBIjUgBSIlLEESIQzlFhMAPhbL9////g2gEAACDu2gEAAACD4WN/f//i0MgSItcJEBIi2wkSEiLdCRQSIt8JFhIg8QwQV7DSItDCEUzyUUzwDPSM8nGQDABx0AsFgAAAEiLQwhIiUQkKEiJbCQg6OwRAABIi0MIxkAwAcdALBYAAABIi0MISIlEJChFM8lFM8BIiWwkIDPSM8nowBEAAIvG64lIg+w4ikE5PEZ1FvYBCA+FbAEAAMZBJAdIg8Q46WcBAAA8TnVB9gEID4VSAQAAxkEkCEiLQQhFM8lFM8Az0sZAMAHHQCwWAAAASItBCDPJSIlEJChIg2QkIADoXREAADLA6RwBAACDeTQAdcY8SQ+EsAAAADxMD4SfAAAAPFQPhI4AAAA8aHRsPGp0XDxsdDQ8dHQkPHd0FDx6D4XgAAAAx0E0BgAAAOnUAAAAx0E0DAAAAOnIAAAAx0E0BwAAAOm8AAAASItBEIA4bHUOSP/ASIlBELgEAAAA6wW4AwAAAIlBNOmYAAAAx0E0BQAAAOmMAAAASItBEIA4aHUOSP/ASIlBELgBAAAA69W4AgAAAOvOx0E0DQAAAOtlx0E0CAAAAOtcTItBEEGKADwzdRhBgHgBMnURSY1AAsdBNAoAAABIiUEQ6zk8NnUYQYB4ATR1LkmNQALHQTQLAAAASIlBEOsdLFg8IHcXSLoBEIIgAQAAAEgPo8JzB8dBNAkAAACwAUiDxDjDzEiJXCQQSIl0JBhIiXwkIFVBVEFVQVZBV0iL7EiD7FBIiwWKxwEASDPESIlF8L94AAAASIvZD75JOUSNb4mD+WR/cw+ElwAAAIP5U38wD4TTAAAAg+lBdBiD6QJ0PIPpAnQOQSvNdAlBO80Phd0AAABIi8voCAQAAOnMAAAAg/lYD4S4AAAAg/ladB2D+WF04IP5Yw+FtAAAADPSSIvL6DEGAADpoQAAAEiLy+hUAwAA6ZQAAACD+W9/VXQzg+lldK9BK810qkErzXSlg+kCdA+D+QV1eEiLy+jLBgAA62qDSygQM9JIi8voV/H//+tai0soi8HB6AVBhMV0Bw+66QeJSygz0kiLy+gz7///6zqD+XB0HIP5c3QNg/l1dMU7z3UrM9LrG0iLy+gyBwAA6xnHQzAQAAAAx0M0CwAAAEGK1UiLy+j/8v//hMB1BzLA6YMCAACAezgAD4V2AgAAi0soM8BmiUXgM9KIReKLwcHoBEGExXQri8HB6AZBhMV0BsZF4C3rGEGEzXQGxkXgK+sNi8HR6EGExXQHxkXgIEmL1USKQzlBjUCoqN91D4vBwegFQYTFdAVFis3rA0UyyUGNQL+o3w+UwEWEyXUEhMB0HcZEFeAwQYD4WHQGQYD4QXUDQLdYQIh8FeFIg8ICi3MsK/Irc0j2wQx1ZUUzyYX2fl5Ei0MgSIuLYAQAAEiLQQhIOUEQdRWAeRgAdAVB/8DrBEGDyP9EiUMg6yJBjUABiUMgTAFpEEiLg2AEAABIiwjGASBIi4NgBAAATAEoRItDIEGD+P90CEUDzUQ7znymSItDCEiNeyBEi8JIiUQkIEyNs2AEAABMi89Ji85IjVXg6PIGAACLSyiLwcHoA0GExXRWwekCQYTNdU5FM8CF9n5HixdJiw5Ii0EISDlBEHURgHkYAHQE/8LrA4PK/4kX6xiNQgGJB0wBaRBJiwZIiwjGATBJiwZMASiLF4P6/3QIRQPFRDvGfLuAe0wAdGyDe0gAfmZMi2NARTP/SItDCEiNVeRFD7cMJEiNTeCDZeAATY1kJAJBuAYAAABIiUQkIOhOPgAAhcB1LESLReBFhcB0I0iLQwhIjVXkTIvPSIlEJCBJi87oLQYAAEUD/UQ7e0h1qOshgw//6xxIi0MITIvPRItDSEmLzkiLU0BIiUQkIOgBBgAAiw+FyXhXi0MowegCQYTFdExFM8CF9n5FSYsWSItCCEg5QhB1EYB6GAB0BP/B6wODyf+JD+sYjUEBiQdMAWoQSYsGSIsIxgEgSYsGTAEoiw+D+f90CEUDxUQ7xny7QYrFSItN8EgzzOiNh///TI1cJFBJi1s4SYtzQEmLe0hJi+NBX0FeQV1BXF3DzMzMSItRGEiNQghIiUEYTIsKTYXJdE5Ni1EITYXSdEWLUTREikE5g+oCdCGD6gF0GIP6CXQTg3k0DXQRQYDoY0H2wO8PlcDrBrAB6wIywEyJUUCEwEEPtxGLwnQYxkFMAdHo6xRIjRVzCQEAuAYAAABIiVFAxkFMAIlBSLABw0iJXCQQSIlsJBhIiXQkIFdIg+xQg0koEEiL2YtBMIXAeRaKQTksQSTf9tgbwIPg+YPADYlBMOsadRiAeTlndAaAeTlHdQzHQTABAAAAuAEAAABMi0EISI15UAVdAQAASIvPSGPQ6Prn//9BuAACAACEwHUkSIO7WAQAAAB1BUGLwOsKSIuDUAQAAEjR6I2Qo/7//4lTMOsDi1MwSIuHCAQAAEiFwEgPRMdIiUNAM8BIi0sYSIlEJGBIjUEISIlDGEyLk1gEAADyDxABTItbCEiLMw++aznyDxFEJGBNhdJ1DEyNjwACAABJi8jrJEyLjwAEAABJi/pIi4tQBAAATIuDUAQAAEnR6U0DykjR6UnR6EyJXCRIx0QkQAEAAABIiXQkOIlUJDBIi9eJbCQoSIlMJCBIjUwkYOjPOAAAi0MowegFqAF0fIN7MAB1dkiLewiAfygAdQhIi8/oIQMAAEiLS0BMi08YRA+2AUmLkRABAABBgDwQZXQRSYsBSP/BRA+2AUL2BEAEdfJBD7bAgDwQeHUERIpBAkmLgfgAAABIjVECSA9F0UiLCIoBiAJI/8KKAkGKyESIAkj/wkSKwITJde6KQzksR6jfdSmLQyjB6AWoAXUfSIt7CIB/KAB1CEiLz+iYAgAASItLQEiNVxjoG/P//0iLS0CKATwtdQ2DSyhASP/BSIlLQIoBLEk8JXcYSLohAAAAIQAAAEgPo8JzCINjKPfGQzlzSIPK/0j/woA8EQB190iLbCRwsAFIi3QkeIlTSEiLXCRoSIPEUF/DzMzMSIlcJAhXSIPsMIpROUiL2YtJNIPpAnRyg+kBdBiD+Ql0E4N7NA10YoDqY/bC7w+VwITAdFVIi0sYSI1BCEiJQxhIi5NYBAAASItDCEQPtwlIhdJ1D0iNU1BBuAACAABIi/rrDkyLg1AEAABIjXtQSdHoSI1LSEiJRCQg6CA6AACFwHQvxkM4AespSItLGEiNe1BIi5cIBAAASIXSSI1BCEgPRNdIiUMYigGIAsdDSAEAAABIi48IBAAAsAFIhclID0TPSIlLQEiLXCRASIPEMF/DzMxIiVwkCFdIg+wwSItRGEiL2UiNQghIiUEYSIs66I8+AACFwHUxSItDCEUzyUUzwDPSM8nGQDABx0AsFgAAAEiLQwhIiUQkKEiDZCQgAOg6CAAAMsDrTotLNIP5BX8gdDeFyXRLg+kBdA6D6QF1Hw+3QyBmiQfrJ4pDIIgH6yCD6QZ0FIPpAXQPg+kCdAqD6QF0HYP5AXWOSGNDIEiJB8ZDOAGwAUiLXCRASIPEMF/Di0MgiQfr6MzMQFNIg+wgSItRGEiL2UiNQghIiUEYuP///39IiwpEi0MwQYP4/4tTNESKSzlED0TASIlLQIPqAnQ9g+oBdBqD+gl0FYN7NA10LUGA6WNB9sHvD5XAhMB0HkiFyXULSI0NDAUBAEiJS0BJY9DGQ0wB6MwoAADrGEiFyXULSI0N/gQBAEiJS0BJY9DoYicAAIlDSLABSIPEIFvDzMzMzMzMzEiJXCQISIl0JBBXSIPsIEiL+ejp8P//SI1XGEiLyEiL8EyLgJAAAABMiQJMi4CIAAAATIlHIEyLRwjoJSUAAEyLRwhIjVcgSIvO6IElAACLhqgDAACoAnUNg8gCiYaoAwAAxkcoAkiLXCQwSIt0JDhIg8QgX8PMzEWFwA+EmQAAAEiLxEiJWAhIiWgQSIlwGEiJeCBBVkiD7CBMi/FJY/hIiwlJi9lIi0EISDlBEHURgHkYAHQFQQE560VBgwn/6z9IK0EQSIv3SIsJSDvHSA9C8EyLxuh21QAASYsGSAEwSYsGSAFwEEmLBoB4GAB0BAE76wxIO/d0BYML/+sCATNIi1wkMEiLbCQ4SIt0JEBIi3wkSEiDxCBBXsPMQFVTVldBVEFWQVdIjawk8Pv//0iB7BAFAABIiwVzvQEASDPESImFAAQAAEiLhXAEAABFM+RMiWQkUEmL2ESIZCRgSIvyRIhkJHhMi/lEiGWARIhliEiFwHQFDxAA6xBEOSUG0QEAdRIPEAUdvwEAxkQkeAHzD39EJGhNhcl1MkiNRCRQxkWAAUiJRCQoRTPJRTPATIlkJCAz0sdEJHwWAAAAM8nobwUAAIPP/+k9AQAASIXbdAVIhfZ0xE2L90SJZCRJZkSJZCRNRIhkJE9IiXQkMEiJXCQ4TIlkJEBBg+YCdQpEiGQkSEiF9nUFxkQkSAFIjUQkUESJZbBIiUWYSI1NkEiNRCQwRIhltEiJhfADAAAPV8BIi4V4BAAASIlFqEyJZbhEiWXAZkSJZchEiWXYRIhl3GYPf4XgAwAATIl9kEyJTaBEiaX4AwAA6Irv//9IY/hIhfYPhIQAAABB9scBdC9Ihdt1FYXAdBFIi43oAwAA6B8kAADpK////0iLRCRASDvDdVaF/3hWSDv7dlHr2k2F9nQfSIXbdEWFwHkFRIgm6zxIi0QkQEg7w3UuRIhkM//rK0iF23SxSItEJEBIO8N1GEiLjegDAABEiGQz/+jBIwAAv/7////rEESIJDBIi43oAwAA6KojAACAfCR4AnUMSItEJFCDoKgDAAD9RDhlgHQRi1wkfEiNTCRQ6M/t//+JWCBEOGWIdBCLXYRIjUwkUOi57f//iVgki8dIi40ABAAASDPM6BV///9IgcQQBQAAQV9BXkFcX15bXcPMzMxMi9pMi9FFD7YCSf/CQQ+2E0GNQL+D+BlFjUggjUK/RQ9HyI1KIEn/w4P4GUGLwQ9HyivBdQVFhcl1y8NIg+wogz3RzgEAAHUtSIXJdRroMRoAAMcAFgAAAOgyBAAAuP///39Ig8Qow0iF0nThSIPEKOmK////RTPASIPEKOkCAAAAzMxIiVwkCFdIg+xASIvaSIv5SIXJdRfo5hkAAMcAFgAAAOjnAwAAuP///3/rUUiF0nTkSYvQSI1MJCDoDtz//0iLRCQoTIuAEAEAAA+2B0j/x0IPthQAD7YDSP/DQg+2DACLwivBdQSF0nXggHwkOAB0DEiLTCQgg6GoAwAA/UiLXCRQSIPEQF/DSIlcJBBIiXQkGFdIg+wgSIsxM/9Ii9lIhfZ1O/8VUuoAAIlEJDBAOHsQdQpIiXsIxkMQAesESIt7CEiL10iNTCQw6E0fAACLTCQwSIvwSIkD/xVF6wAASItcJDhIi8ZIi3QkQEiDxCBfw8zMSIlcJAhIiXQkEFdIg+wgM9tIi/pIi/E4WhB1GP8V5ukAAIvISIlfCMZHEAH/Ff7qAADrBEiLWghIjQTeSItcJDBIi3QkOEiDxCBfw0iJXCQQSIl0JBhVV0FWSI2sJBD7//9IgezwBQAASIsFWLkBAEgzxEiJheAEAABBi/iL8ovZg/n/dAXo4Yf//zPSSI1MJHBBuJgAAADoC80AADPSSI1NEEG40AQAAOj6zAAASI1EJHBIiUQkSEiNTRBIjUUQSIlEJFD/Fd3pAABMi7UIAQAASI1UJEBJi85FM8D/Fc3pAABIhcB0NkiDZCQ4AEiNTCRYSItUJEBMi8hIiUwkME2LxkiNTCRgSIlMJChIjU0QSIlMJCAzyf8VmukAAEiLhQgFAABIiYUIAQAASI2FCAUAAEiDwAiJdCRwSImFqAAAAEiLhQgFAABIiUWAiXwkdP8VqekAADPJi/j/FWfpAABIjUwkSP8VVOkAAIXAdRCF/3UMg/v/dAeLy+jshv//SIuN4AQAAEgzzOj5e///TI2cJPAFAABJi1soSYtzMEmL40FeX13DzEiJDXHKAQDDSIlcJAhVSIvsSIPscEiDZcAAgz3XywEAAMZF0ADGRegAxkXwAMZF+AB1EA8QBd65AQDGRegB8w9/RdhIjUXASIlEJChIi0UwSIlEJCDoSgAAAIB96AJ1C0iLRcCDoKgDAAD9gH3wAHQPi13sSI1NwOjz6f//iVgggH34AHQPi130SI1NwOje6f//iVgkSIucJIAAAABIg8RwXcPMSIlcJAhIiWwkEEiJdCQYV0iD7DBIi+lBi9lIi0wkaEmL+EiL8uge/f//SIXAdEdIi4C4AwAASIXAdDtJunAqVzRIH7zWSItMJGBIi9ZIiUwkIEyLx0iLzUSLy/8VK+oAAEiLXCRASItsJEhIi3QkUEiDxDBfw0iLVCRoSI0NUskBAOgt/f//TIsYSIsF67YBAEwz2IvIg+E/SdPLTYXbdA9JunAqVzRIH7zWSYvD65VIi0QkYESLy0yLx0iJRCQgSIvWSIvN6CEAAADMSIPsOEiDZCQgAEUzyUUzwDPSM8nof/7//0iDxDjDzMxIg+wouRcAAAD/FZHnAACFwHQHuQUAAADNKUG4AQAAALoXBADAQY1IAejm/P///xVs5gAASIvIuhcEAMBIg8QoSP8lUecAAMxMi9pMi9FNhcB1AzPAw0EPtwpNjVICQQ+3E02NWwKNQb+D+BlEjUkgjUK/RA9HyYP4GY1KIEGLwQ9HyivBdQtFhcl0BkmD6AF1xMPMSIPsKIM9yckBAAB1LUiFyXUa6CkVAADHABYAAADoKv///7j///9/SIPEKMNIhdJ04UiDxCjpev///0UzyUiDxCjpAgAAAMzMSIvESIlYCEiJaBBIiXAYSIl4IEFUQVZBV0iD7EBJi+hIi/JIi9lIhcl1GujIFAAAxwAWAAAA6Mn+//+4////f+ntAAAASIX2dOFIhe11BzPA6dwAAABJi9FIjUwkIOjh1v//SItUJChIg7o4AQAAAHUVTIvFSIvWSIvL6Oz+//+L+OmWAAAAQb8AAQAATI0l8AsBAA+3C0iNWwJmQTvPcxoPtslB9kRMAgF0CkiLghABAACKDAEPtsHrD0iNVCQo6GsSAABIi1QkKA+3DkiDxgJED7fwQYv+ZkE7z3MaD7bJQfZETAIBdApIi4IQAQAAigwBD7bB6w9IjVQkKOguEgAASItUJCgPt8Ar+HUPRYX2dApIg+0BD4V3////gHwkOAB0DEiLRCQgg6CoAwAA/YvHSItcJGBIi2wkaEiLdCRwSIt8JHhIg8RAQV9BXkFcw8zMzEiJDbnGAQDDSIlcJAhXSIPsIEiL+eguAAAAM9tIhcB0Gkm6cCDTHN8P7dFIi8//FTznAACFwA+Vw4vDSItcJDBIg8QgX8PMzEBTSIPsIDPJ6Ic1AACQSIsFA7QBAIvIg+E/SIsdV8YBAEgz2EjTyzPJ6Lo1AABIi8NIg8QgW8PM6RscAADMzMxIO8p0O0iJXCQIV0iD7CBIi/pIi9lIiwNIhcB0EEm6cEjaVpY+8YX/FbvmAABIg8MISDvfdd9Ii1wkMEiDxCBfw8zMzEiJXCQIV0iD7CBIi/pIi9lIO8p0JUiLA0iFwHQUSbpwMFJeRycF0/8Vd+YAAIXAdQtIg8MISDvf69kzwEiLXCQwSIPEIF/DzMdEJBAAAAAAi0QkEOk/GwAAzMzMuGNzbeA7yHQDM8DDi8jpAQAAAMxIiVwkCEiJbCQQSIl0JBhXSIPsIEiL8ov56J4XAABFM8lIi9hIhcB0H0iLCEiLwUyNgcAAAABJO8h0DTk4dCBIg8AQSTvAdfMzwEiLXCQwSItsJDhIi3QkQEiDxCBfw0iFwHTkTItACE2FwHTbSYP4BXUKTIlICEGNQPzrzUmD+AF1BYPI/+vCSItrCEiJcwiDeAQID4XEAAAASIPBMEiNkZAAAADrCEyJSQhIg8EQSDvKdfOBOI0AAMCLexB0eoE4jgAAwHRrgTiPAADAdFyBOJAAAMB0TYE4kQAAwHQ+gTiSAADAdC+BOJMAAMB0IIE4tAIAwHQRgTi1AgDAi9d1QLqNAAAA6za6jgAAAOsvuoUAAADrKLqKAAAA6yG6hAAAAOsauoEAAADrE7qGAAAA6wy6gwAAAOsFuoIAAACJUxBJunAz0zBPH5yLuQgAAABJi8D/FdvkAACJexDrGkyJSAhJunBz11BJhsHGi0gESYvA/xW85AAASIlrCOkC////zMzMSIlcJAhMiUwkIFdIg+wgSYvZSYv4iwroADMAAJBIi8/oEwAAAJCLC+hDMwAASItcJDBIg8QgX8NAU0iD7DBIi9mAPdDDAQAAD4WpAAAAuAEAAACHBa/DAQBIiwGLCIXJdT5IiwU3sQEASIsVoMMBAEg70HQii8iD4T9IM8JI08hJunAo2XhFLgGZRTPAM9Iz"
"yf8VGeQAAEiNDarEAQDrDIP5AXUNSI0NtMQBAOhnCQAAkEiLA4M4AHUTSI0Vd+QAAEiNDVDkAADo+/z//0iNFXTkAABIjQ1l5AAA6Oj8//9Ii0MIgzgAdQ7GBSjDAQABSItDEMYAAUiDxDBbw+gyCwAAkMxEiUQkGIlUJBBVSIvsSIPsUEjHReD+////SIlcJGCL2UWFwHVKM8n/FffgAABIhcB0PblNWgAAZjkIdTNIY0g8SAPIgTlQRQAAdSS4CwIAAGY5QRh1GYO5hAAAAA52EIO5+AAAAAB0B4vL6LEAAADGRSgASI1FGEiJRehIjUUgSIlF8EiNRShIiUX4uAIAAACJRdSJRdhMjU3UTI1F6EiNVdhIjU3Q6FH+//+Qg30gAHQLSItcJGBIg8RQXcOLy+gEAAAAzMzMzEBTSIPsIIvZ6CcAAACEwHQR/xXN3wAASIvIi9P/FbrgAACLy+gvAAAAi8v/FWvhAADMzMxIg+wo6LcxAACD+AF0DOh5MQAAhMAPlMDrAjLASIPEKMPMzMxAU0iD7DBIx0QkIP7///+L2UiDZCRIAEyNRCRISI0VwfYAADPJ/xVp3wAASItMJEiFwHQpSI0VwfYAAP8Vs98AAEiFwHQSSbpwe1pem4cBoovL/xU04gAASItMJEhIhcl0B/8VzOAAAJBIg8QwW8PMSIkNdcEBAMMz0jPJRI1CAelb/v//zMzMRTPAQY1QAulM/v//iwVKwQEAkMNIiVwkCEiJbCQQSIl0JBhXQVRBVUFWQVdIg+wgTItkJHBNi+lJi9hMi/JIi/lJgyQkAEnHAQEAAABIhdJ0B0iJGkmDxghAMu2APyJMi/91D0CE7UC2IkAPlMVI/8frOkn/BCRIhdt0B4oHiANI/8MPvjdI/8eLzuhQSQAAhcB0FEn/BCRIhdt0B4oHiANI/8NJjX8CQIT2dBxAhO11qkCA/iB0BkCA/gl1nkiF23QJxkP/AOsDSP/PQDL2igeEwA+E1gAAADwgdAQ8CXUHSP/Higfr8YTAD4S/AAAATYX2dAdJiR5Jg8YISf9FALoBAAAAM8DrBUj/x//Aig+A+Vx09ID5InUxhMJ1GECE9nQKOE8BdQVI/8frCTPSQIT2QA+UxtHo6xH/yEiF23QGxgNcSP/DSf8EJIXAdeuKB4TAdEZAhPZ1CDwgdD08CXQ5hdJ0LUiF23QFiANI/8MPvg/oaEgAAIXAdBNJ/wQkSP/HSIXbdAeKB4gDSP/DSf8EJEj/x+ll////SIXbdAbGAwBI/8NJ/wQk6SD///9NhfZ0BEmDJgBJ/0UASItcJFBIi2wkWEiLdCRgSIPEIEFfQV5BXUFcX8PMzMxAU0iD7CBIuP////////8fTIvKSDvIcz0z0kiDyP9J9/BMO8hzL0jB4QNND6/ISIvBSPfQSTvBdhxJA8m6AQAAAOgiLwAAM8lIi9jozBQAAEiLw+sCM8BIg8QgW8PMzMxIiVwkCFVWV0FWQVdIi+xIg+wwM/9Ei/GFyQ+EUwEAAI1B/4P4AXYW6M8LAACNXxaJGOjR9f//i/vpNQEAAOixQwAASI0d7r4BAEG4BAEAAEiL0zPJ6H46AABIizX/xgEASIkd2MYBAEiF9nQFQDg+dQNIi/NIjUVISIl9QEyNTUBIiUQkIEUzwEiJfUgz0kiLzuhB/f//TIt9QEG4AQAAAEiLVUhJi8/o8/7//0iL2EiFwHUY6EILAAC7DAAAADPJiRjo9BMAAOlq////To0E+EiL00iNRUhIi85MjU1ASIlEJCDo7/z//0GD/gF1FotFQP/ISIkdVcYBAIkFR8YBADPJ62lIjVU4SIl9OEiLy+ifOAAAi/CFwHQZSItNOOiYEwAASIvLSIl9OOiMEwAAi/7rP0iLVThIi89Ii8JIOTp0DEiNQAhI/8FIOTh19IkN88UBADPJSIl9OEiJFe7FAQDoVRMAAEiLy0iJfTjoSRMAAEiLXCRgi8dIg8QwQV9BXl9eXcPMzEiJXCQIV0iD7CAz/0g5PaW+AQB0BDPA60/oTkIAAOilRwAASIvYSIXAdQwzyegCEwAAg8j/6zFIi8voNQAAAEiFwHUFg8//6w5IiQWAvgEASIkFYb4BADPJ6NYSAABIi8vozhIAAIvHSItcJDBIg8QgX8PMSIvESIlYCEiJaBBIiXAYSIl4IEFWSIPsMEiL8TPJTIvGihbrJYD6PUiNQQFID0TBSIvISIPI/0j/wEGAPAAAdfZJ/8BMA8BBihCE0nXXSP/BuggAAADosSwAAEiL2EiFwHULM8noVhIAADPA63JMi/OKBoTAdF9Ig83/SP/FgDwuAHX3SP/FPD10NboBAAAASIvN6HQsAABIi/hIhcB0JUyLxkiL1UiLyOgmBQAAM8mFwHVHSYk+SYPGCOgAEgAASAP166xIi8voQwAAADPJ6OwRAADrjTPJ6OMRAABIi8NIi1wkQEiLbCRISIt0JFBIi3wkWEiDxDBBXsNIg2QkIABFM8lFM8Az0uge8///zMxIhcl0O0iJXCQIV0iD7CBIiwFIi9lIi/nrD0iLyOiOEQAASI1/CEiLB0iFwHXsSIvL6HoRAABIi1wkMEiDxCBfw8zMzEiD7ChIiwlIOw36vAEAdAXop////0iDxCjDzMxIg+woSIsJSDsN1rwBAHQF6Iv///9Ig8Qow8zMSIPsOEjHRCQg/v///0iNDaS8AQDor////5BIjQ2fvAEA6L7///+QSIsNorwBAOhR////SIsNjrwBAEiDxDjpQf///8zpt/3//8zMzEiJXCQITIlMJCBXSIPsIEmL2UmL+IsK6EQqAACQSIvP6BcAAACL+IsL6IYqAACLx0iLXCQwSIPEIF/DzEiJXCQISIlsJBBIiXQkGFdBVkFXSIPsIEiLAUiL8UiLEEiF0nUIg8j/6dkAAABMiwVzqAEAQYvISYv4SDM6g+E/SNPPSYvYSDNaCEjTy0iNR/9Ig/j9D4epAAAAQYvITYvwg+E/TIv/SIvrSIPrCEg733JfSIsDSTvGdO9JM8BMiTNI08hJunBI2laWPvGF/xUj2wAATIsFDKgBAEiLBkGLyIPhP02LyEiLEEmLwEwzCkgzQghJ08lI08hNO891BUg7xXSmTYv5SYv5SIvoSIvY65hIg///dA9Ii8/oyw8AAEyLBcCnAQBIiwZIiwhMiQFIiwZIiwhMiUEISIsGSIsITIlBEDPASItcJEBIi2wkSEiLdCRQSIPEIEFfQV5fw0yL3EmJSwhIg+w4ScdD8P7///9JjUMISYlD6LgCAAAAiUQkUIlEJFhNjUsYTY1D6EmNUyBJjUsQ6Gf+//+QSIPEOMPMSIXJdQSDyP/DSItBEEg5AXUSSIsFK6cBAEiJAUiJQQhIiUEQM8DDzEiNBbWnAQBIiQXuugEAsAHDzMzMSIPsKEiNDaW6AQDotP///0iNDbG6AQDoqP///7ABSIPEKMPMsAHDzEiD7Cjop/3//7ABSIPEKMNAU0iD7CBIix3DpgEASIvL6Jvu//9Ii8voU/L//0iLy+gDSwAASIvL6LdNAABIi8voj/f//7ABSIPEIFvDzMzMM8npiY///8xAU0iD7CBIiw3zwAEAg8j/8A/BAYP4AXUfSIsN4MABAEiNHYGpAQBIO8t0DOhbDgAASIkdyMABALABSIPEIFvDSIPsKEiLDUW6AQDoPA4AAEiLDUG6AQBIgyUxugEAAOgoDgAASIsNtcABAEiDJSW6AQAA6BQOAABIiw2pwAEASIMlmcABAADoAA4AAEiDJZTAAQAAsAFIg8Qow8xIjRXF7gAASI0Nvu0AAOndSAAAzEiD7CjoZwoAAEiFwA+VwEiDxCjDSIPsKOiXCAAAsAFIg8Qow0iD7CiEyXQWSIM9nLkBAAB0Beg1UAAAsAFIg8Qow0iNFW/uAABIjQ1o7QAASIPEKOkXSQAAzMzMSIPsKOjPCwAAsAFIg8Qow0iD7CjogwgAAEiLQBhIhcB0Ekm6cEjaVpY+8YX/FVrYAADrAOgDAAAAkMzMSIPsKOhfSQAASIXAdAq5FgAAAOigSQAA9gWhpQEAAnQquRcAAAD/FSTWAACFwHQHuQcAAADNKUG4AQAAALoVAABAQY1IAuh56///uQMAAADo9/X//8zMzEBTSIPsIDPbSIXJdAxIhdJ0B02FwHUbiBnoDgQAALsWAAAAiRjoDu7//4vDSIPEIFvDTIvJTCvBQ4oECEGIAUn/wYTAdORIg+oBdexIhdJ12YgZ6NQDAAC7IgAAAOvEzMzMzMzMzMzMzMzMzMzMZmYPH4QAAAAAAEiLwUj32UipBwAAAHQPZpCKEEj/wITSdF+oB3XzSbj//v7+/v7+fkm7AAEBAQEBAYFIixBNi8hIg8AITAPKSPfSSTPRSSPTdOhIi1D4hNJ0UYT2dEdIweoQhNJ0OYT2dC9IweoQhNJ0IYT2dBfB6hCE0nQKhPZ1uUiNRAj/w0iNRAj+w0iNRAj9w0iNRAj8w0iNRAj7w0iNRAj6w0iNRAj5w0iNRAj4w8zMzMzMzMzMzMzMzMzMZmYPH4QAAAAAAEgr0fbBB3QUD7YBOgQKdU9I/8GEwHRF9sEHdexJu4CAgICAgICASbr//v7+/v7+/meNBAol/w8AAD34DwAAd8hIiwFIOwQKdb9OjQwQSPfQSIPBCEkjwUmFw3TUM8DDSBvASIPIAcPM6ZMlAADMzMzMzMzMzMxmZg8fhAAAAAAASCvRTYXAdGr3wQcAAAB0HQ+2AToECnVdSP/BSf/IdFKEwHROSPfBBwAAAHXjSbuAgICAgICAgEm6//7+/v7+/v6NBAol/w8AAD34DwAAd8BIiwFIOwQKdbdIg8EISYPoCHYPTY0MAkj30EkjwUmFw3TPM8DDSBvASIPIAcPMzMxNhcB1GDPAww+3AWaFwHQTZjsCdQ5Ig8ECSIPCAkmD6AF15Q+3AQ+3CivBw2aJTCQISIPsWLj//wAAZjvID4TVAAAASI1MJDDo88P//0yLVCQ4QbsAAQAAQYF6DOn9AAB1Kg+3TCRgQY1DgGY7yHNYD7bBTI0FBvkAAEH2REACAXQFD7bJ6yUPttHrdg+3VCRgZkE703MnD7bCTI0F3/gAAEH2REACAXQQD7bKSYuCEAEAAA+2FAjrSQ+20utESYO6OAEAAAB0OkmLijgBAABIjUQkcMdEJCgBAAAATI1EJGBBuQEAAABIiUQkIEGL0+hcTAAAD7dUJGCFwHQFD7dUJHCAfCRIAHQMSItMJDCDoagDAAD9D7fCSIPEWMPMzMwzwEyNDWfqAABJi9FEjUAIOwp0K//ASQPQg/gtcvKNQe2D+BF3BrgNAAAAw4HBRP///7gWAAAAg/kOQQ9GwMNBi0TBBMPMzMxAU0iD7CCL2ejTBQAASIXAdQlIjQXDoQEA6wRIg8Aki8uJGOiQ////i9josQUAAEiNDaKhAQBIhcB0BEiNSCCJGUiDxCBbw8xAU0iD7CBIi9rGQjgBiUo06Fv///+JQyzGQzABSIPEIFvDzMxIg+wo6GsFAABIhcB1CUiNBVuhAQDrBEiDwCRIg8Qow0iD7CjoSwUAAEiFwHUJSI0FN6EBAOsESIPAIEiDxCjDSIlcJAhMiUwkIFdIg+wgSYvZSYv4iwro/CEAAJBIiwdIiwhIi4GIAAAA8P8AiwvoOCIAAEiLXCQwSIPEIF/DzEiJXCQITIlMJCBXSIPsIEmL2UmL+IsK6LwhAACQSIsPM9JIiwnopgIAAJCLC+j6IQAASItcJDBIg8QgX8PMzMxIiVwkCEyJTCQgV0iD7CBJi9lJi/iLCuh8IQAAkEiLRwhIixBIiw9IixJIiwnoXgIAAJCLC+iyIQAASItcJDBIg8QgX8PMzMxIiVwkCEyJTCQgV0iD7CBJi9lJi/iLCug0IQAAkEiLB0iLCEiLiYgAAABIhcl0HoPI//APwQGD+AF1EkiNBbKiAQBIO8h0BuiMBwAAkIsL6FAhAABIi1wkMEiDxCBfw8xAVUiL7EiD7FBIiU3YSI1F2EiJRehMjU0gugEAAABMjUXouAUAAACJRSCJRShIjUXYSIlF8EiNReBIiUX4uAQAAACJRdCJRdRIjQUFswEASIlF4IlRKEiNDVflAABIi0XYSIkISI0NKaIBAEiLRdiJkKgDAABIi0XYSImIiAAAAI1KQkiLRdhIjVUoZomIvAAAAEiLRdhmiYjCAQAASI1NGEiLRdhIg6CgAwAAAOgm/v//TI1N0EyNRfBIjVXUSI1NGOiR/v//SIPEUF3DzMzMSIXJdBpTSIPsIEiL2egOAAAASIvL6I4GAABIg8QgW8NAVUiL7EiD7EBIjUXoSIlN6EiJRfBIjRWo5AAAuAUAAACJRSCJRShIjUXoSIlF+LgEAAAAiUXgiUXkSIsBSDvCdAxIi8joPgYAAEiLTehIi0lw6DEGAABIi03oSItJWOgkBgAASItN6EiLSWDoFwYAAEiLTehIi0lo6AoGAABIi03oSItJSOj9BQAASItN6EiLSVDo8AUAAEiLTehIi0l46OMFAABIi03oSIuJgAAAAOjTBQAASItN6EiLicADAADowwUAAEyNTSBMjUXwSI1VKEiNTRjo1v3//0yNTeBMjUX4SI1V5EiNTRjoOf3//0iDxEBdw8zMzEiJXCQIV0iD7CBIi/lIi9pIi4mQAAAASIXJdCzoH0sAAEiLj5AAAABIOw09sQEAdBdIjQX0nQEASDvIdAuDeRAAdQXo+EgAAEiJn5AAAABIhdt0CEiLy+hYSAAASItcJDBIg8QgX8PMQFNIg+wgiw2wnQEAg/n/dCrotj0AAEiL2EiFwHQdiw2YnQEAM9LoqT0AAEiLy+ht/v//SIvL6O0EAABIg8QgW8PMzMxIiVwkCEiJdCQQV0iD7CD/FQvNAACLDV2dAQAz9ovYg/n/dB3oXz0AAEiL+EiFwHQKSIP4/0gPRP7rcosNN50BAEiDyv/oRj0AAIXAdQVIi/7rWrrIAwAAuQEAAADozh4AAIsNEJ0BAEiL+EiFwHUQM9LoGT0AADPJ6GYEAADrzkiL1+gIPQAAhcB1EosN5pwBADPS6Pc8AABIi8/r20iLz+jG/P//M8noNwQAAIvL/xWTzQAASIX/dBNIi1wkMEiLx0iLdCQ4SIPEIF/D6M72///MzEBTSIPsIIsNmJwBAIP5/3Qb6J48AABIi9hIhcB0CEiD+P90eOttiw14nAEASIPK/+iHPAAAhcB0Y7rIAwAAuQEAAADoFB4AAIsNVpwBAEiL2EiFwHUQM9LoXzwAADPJ6KwDAADrNkiL0+hOPAAAhcB1EosNLJwBADPS6D08AABIi8vr20iLy+gM/P//M8nofQMAAEiLw0iDxCBbw+gr9v//zMzMSIlcJAhIiXQkEFdIg+wg/xWTywAAiw3lmwEAM/aL2IP5/3Qd6Oc7AABIi/hIhcB0CkiD+P9ID0T+63KLDb+bAQBIg8r/6M47AACFwHUFSIv+61q6yAMAALkBAAAA6FYdAACLDZibAQBIi/hIhcB1EDPS6KE7AAAzyejuAgAA685Ii9fokDsAAIXAdRKLDW6bAQAz0uh/OwAASIvP69tIi8/oTvv//zPJ6L8CAACLy/8VG8wAAEiLXCQwSIvHSIt0JDhIg8QgX8NIiVwkCEiJdCQQV0iD7CCLDSObAQAz20iL8oP5/3Qb6CQ7AABIi/hIhcB0CEiD+P90eettiw3+mgEASIPK/+gNOwAAhcB0ZLrIAwAAuQEAAADomhwAAIsN3JoBAEiL+EiFwHUQM9Lo5ToAADPJ6DICAADrN0iL1+jUOgAAhcB1EosNspoBADPS6MM6AABIi8/r20iLz+iS+v//M8noAwIAAEhp3sgDAABIA99Ii3QkOEiLw0iLXCQwSIPEIF/DzMxIg+woSI0NMfv//+hoOgAAiQVimgEAg/j/dQQywOsV6FT+//9IhcB1CTPJ6AwAAADr6bABSIPEKMPMzMxIg+woiw0ymgEAg/n/dAzoMDoAAIMNIZoBAP+wAUiDxCjDzMxAU0iD7CBIiwVTrQEASIvaSDkCdBaLgagDAACFBb+hAQB1COi0RwAASIkDSIPEIFvDzMzMQFNIg+wgSI0FH60BAEiL2kqLBMBIOQJ0FouBqAMAAIUFh6EBAHUI6HxHAABIiQNIg8QgW8PMzMxAU0iD7CBIiwV/swEASIvaSDkCdBaLgagDAACFBVOhAQB1COiIMAAASIkDSIPEIFvDzMzMQFNIg+wgSI0FS7MBAEiL2kqLBMBIOQJ0FouBqAMAAIUFG6EBAHUI6FAwAABIiQNIg8QgW8PMzMxIiVwkCEiJdCQQTIlMJCBXSIPsMEmL+YsK6AYaAACQSI0dYqwBAEiNNRuZAQBIiVwkIEiNBVesAQBIO9h0GUg5M3QOSIvWSIvL6CZHAABIiQNIg8MI69aLD+gaGgAASItcJEBIi3QkSEiDxDBfw8zMuAEAAACHBQWsAQDDTIvcSIPsKLgEAAAATY1LEE2NQwiJRCQ4SY1TGIlEJEBJjUsI6Fv///9Ig8Qow8zMSIXJdDZTSIPsIEyLwTPSSIsNTrQBAP8VsMkAAIXAdRb/FRbIAACLyOg/9v//i9joDPf//4kYSIPEIFvDQFNIg+wgSIvZSIP54Hc8SIXJuAEAAABID0TY6xXoFksAAIXAdCVIi8voOuP//4XAdBlIiw3vswEATIvDM9L/FVTJAABIhcB01OsN6LT2///HAAwAAAAzwEiDxCBbw8zMiwWylwEATIvJg/gFD4yTAAAATIvBuCAAAABBg+AfSSvASffYTRvSTCPQSYvBSTvSTA9C0kkDykw7yXQNgDgAdAhI/8BIO8F180iLyEkryUk7yg+F9AAAAEyLwkiLyE0rwkmD4OBMA8BJO8B0HMXx78nF9XQJxf3XwYXAxfh3dQlIg8EgSTvIdeRJjQQR6wyAOQAPhLEAAABI/8FIO8h17+mkAAAAg/gBD4yFAAAAg+EPuBAAAABIK8FI99lNG9JMI9BJi8FJO9JMD0LSS40MCkw7yXQNgDgAdAhI/8BIO8F180iLyEkryUk7ynVfTIvCSIvITSvCD1fJSYPg8EwDwEk7wHQZZg9vwWYPdAFmD9fAhcB1CUiDwRBJO8h150mNBBHrCIA5AHQgSP/BSDvIdfPrFkiNBBFMO8h0DYA5AHQISP/BSDvIdfNJK8lIi8HDiwVilgEATIvSTIvBg/gFD4zMAAAAQfbAAXQpSI0EUUiL0Ug7yA+EoQEAADPJZjkKD4SWAQAASIPCAkg70HXu6YgBAACD4R+4IAAAAEgrwUmL0Ej32U0b20wj2EnR6007000PQtozyUuNBFhMO8B0DmY5CnQJSIPCAkg70HXySSvQSNH6STvTD4VFAQAATY0MUEmLwkkrw0iD4OBIA8JJjRRATDvKdB3F8e/JxMF1dQnF/dfBhcDF+Hd1CUmDwSBMO8p140uNBFDrCmZBOQl0CUmDwQJMO8h18UmL0enrAAAAg/gBD4zGAAAAQfbAAXQpSI0EUUmL0Ew7wA+EzAAAADPJZjkKD4TBAAAASIPCAkg70HXu6bMAAACD4Q+4EAAAAEgrwUmL0Ej32U0b20wj2EnR6007000PQtozyUuNBFhMO8B0DmY5CnQJSIPCAkg70HXySSvQSNH6STvTdXRJi8JNjQxQSSvDD1fJSIPg8EgDwkmNFEDrFWYPb8FmQQ91AWYP18CFwHUJSYPBEEw7ynXmS40EUOsOZkE5CQ+EN////0mDwQJMO8h17ekp////SI0EUUmL0Ew7wHQQM8lmOQp0CUiDwgJIO9B18kkr0EjR+kiLwsPMzEiJXCQISIlsJBhIiXQkIFdBVEFVQVZBV0iD7FCLhCSoAAAARTPbhcBEiBpBi/tNi9EPSfhIi9pMi/GNRwtMY8hNO8F3M0iLjCTIAAAAQY1bIkiJTCQoRTPJRTPATIlcJCAz0sZBMAGJWSwzyehL3P//i8PpAQMAAEiLAbn/BwAASMHoNEgjwUg7wQ+FgQAAAEiLhCTIAAAATYvKSIlEJEhJi86LhCTAAAAAiUQkQIuEJLgAAACJRCQ4SIuEJKAAAABEiFwkMIl8JChIiUQkIOjEAgAAhcB0CMYDAOmZAgAAumUAAABIi8voC6UAAEiFwA+EgQIAAIqMJLAAAACA8QHA4QWAwVCICMZAAwDpZgIAALgtAAAATTkefQWIAkj/w4qEJLAAAABMjWMBNAFBv/8DAABED7boQbgwAAAAQYvtSLgAAAAAAADwf8HlBUm5////////DwCDxQdJhQZ1GESIA0mLBkkjwUj32E0b/0GB5/4DAADrA8YDMUmNdCQBhf91BUGKw+s3SIucJMgAAABEOFsodRlIi8vo6tP//0Uz20m5////////DwBFjUMwSItDGEiLiPgAAABIiwGKAEGIBCRNhQ4PhooAAABBD7fQSboAAAAAAAAPAA+3yoX/fixJiwZJI8JJI8FI0+hmQQPAZoP4OXYDZgPFiAb/z0j/xknB6gRmg8L8ec/rSUSLjCTAAAAARA+3wUmLzkmL0ujYBwAARTPbhMB0TEiNTv+KEY1CuqjfdQjGATBI/8nr70k7zHQOgPo5dQNAAtX+wogR6wP+Qf+F/34dRIvHSIvOi9+/MAAAAECK1+ippQAASAPzRTPb6wW/MAAAAEU4HCRJD0T0QcDlBUGAxVBEiC5MjU4CSYsGSMHoNCX/BwAAi8hJK89Ii9F5BkmLz0gryEiF0rgrAAAATYvBjVACD0jCiEYBQYg5SIH56AMAAHw0SLjP91PjpZvEIE2NQQFI9+lIwfoHSIvCSMHoP0gD0I0EF0GIAUhpwhj8//9IA8hNO8F1BkiD+WR8M0i4C9ejcD0K16NI9+lIA9FIwfoGSIvCSMHoP0gD0I0EF0GIAEn/wEhrwpxIA8hNO8F1BkiD+Qp8K0i4Z2ZmZmZmZmZI9+lIwfoCSIvCSMHoP0gD0I0EF0GIAEn/wEhrwvZIA8hAAs9BiAhFiFgBM8BMjVwkUEmLWzBJi2tASYtzSEmL40FfQV5BXUFcX8PMTIvcSYlbCEmJaxBJiXMYSYl7IEFWSIPsUEiLhCSAAAAASYvwi6wkiAAAAEiL+kiLCUG4AQAAAEmJQ9BNiUvITY1L6I1VAehRSgAATIu0JKgAAABEjUUBRTPJTIl0JDCDfCRALUSL0IuEJKAAAABIi9ZBD5TBiUQkKDPJRIlUJCCF7Q+fwUgr0Ukr0UiD/v9ID0TWSQPJSAPPTI1MJEDoTUQAAIXAdAXGBwDrNUSKjCSQAAAASI1EJEBMiXQkOESLxcZEJDAASIvWSIlEJChIi8+LhCSYAAAAiUQkIOgbAAAASItcJGBIi2wkaEiLdCRwSIt8JHhIg8RQQV7DTIvcSYlbCEmJaxBJiXMYSYl7IEFVQVZBV0iD7DAzwElj6EWFwEWK6UyL+kiL+Q9PxYPACUiYSDvQd01Ii4wkiAAAALsiAAAASYlL4EUzyUmDY9gARTPAM9LGQTABiVksM8nowdf//4vDSItcJFBIi2wkWEiLdCRgSIt8JGhIg8QwQV9BXkFdw4C8JIAAAAAASIt0JHh0KjPSgz4tD5TCSAPXRYXAfhpJg8j/Sf/AQoA8AgB19kn/wEiNSgHog6YAAIM+LUiL33UHxgctSI1fAYXtfjGKQwFMi7QkiAAAAIgDSP/DQYB+KAB1CEmLzugB0P//SYtGGEiLiPgAAABIiwGKCIgLD7aMJIAAAABMjQU86AAASIPxAUgD3UgD2Ugr+0iLy0mD//9JjRQ/SQ9E1+iH6f//hcAPhY4AAABIjUsCRYTtdAPGA0VIi0YIgDgwdFdEi0YEQYPoAXkHQffYxkMBLUGD+GR8G7gfhetRQffowfoFi8LB6B8D0ABTAmvCnEQDwEGD+Ap8G7hnZmZmQffowfoCi8LB6B8D0ABTA2vC9kQDwEQAQwSDfCRwAnUUgDkwdQ9IjVEBQbgD"
"AAAA6IClAAAzwOme/v//SINkJCAARTPJRTPAM9Izyeg01///zMzMzEyL3EmJWwhJiWsQSYlzGFdIg+xQSIuEJIAAAABJi/iLtCSIAAAASIvaSIsJD1fASYlD0EUzwE2JS8iL1k2NS+gPEUQkQOhyRwAARItEJERFM8mDfCRALUSL0IuEJJAAAABIi9dIi6wkmAAAAEEPlMFJK9FIiWwkMEQDxolEJChIg///RIlUJCBJjQwZSA9E10yNTCRA6HZBAACFwHQFxgMA6x1IiWwkKEyNTCRARIvGxkQkIABIi9dIi8voGAAAAEiLXCRgSItsJGhIi3QkcEiDxFBfw8zMzEiJXCQISIlsJBBIiXQkGFdBVkFXSIPsIIB8JGAASIvZSWNJBE2L8UGL6HQbjUH/QTvAdRMzwEGDOS0PlMBIA8Nmx0QB/zAAQYM5LXUGxgMtSP/DSWNBBEiDz/+FwH9JdQ1Ji0EIgDgwdQSwAesCMsCAfCRgAHQKhMB0BkiNcwHrH0iNcwFMi8dJ/8BCgDwDAHX2Sf/ASIvTSIvO6OijAADGAzBIi97rA0gD2IXtD46IAAAASI1zAUyLx0n/wEKAPAMAdfZJ/8BIi9NIi87otqMAAEyLfCRoQYB/KAB1CEmLz+hSzf//SYtHGEiLiPgAAABIiwGKCIgLQYtGBIXAeTv32IB8JGAAdQQ7xX0Ci+hIY91I/8eAPD4AdfdMjUcBSIvWSI0MM+hdowAATIvDujAAAABIi87ojZ8AAEiLXCRAM8BIi2wkSEiLdCRQSIPEIEFfQV5fw8zMTIvcSYlbCEmJaxBJiXsYTYlzIEFXSIPsUEiLhCSAAAAASYvoSIsJSIv6i5QkiAAAAA9XwEmJQ9BFM8BNiUvITY1L6A8RRCRA6D9FAABEi3wkREUzwIN8JEAtRIvIi4QkoAAAAEiL1UyLtCSoAAAAQQ+UwEkr0EyJdCQwiUQkKEH/z0SJTCQgSIP9/0mNHDhEi4QkiAAAAEgPRNVMjUwkQEiLy+g4PwAAhcB0CMYHAOmDAAAAi0QkRP/Ig/j8fD47hCSIAAAAfTVEO/h9DIoDSP/DhMB194hD/kSLhCSIAAAATI1MJEBMiXQkKEiL1UiLz8ZEJCAB6K39///rOkSKjCSQAAAASI1EJEBEi4QkiAAAAEiL1UyJdCQ4SIvPxkQkMAFIiUQkKIuEJJgAAACJRCQg6LX6//9Ii1wkYEiLbCRoSIt8JHBMi3QkeEiDxFBBX8PMzEiLxEiJWAhIiWgQSIlwGEiJeCBBVEFWQVdIg+wgSIsZSbz///////8PAEgj2kUPv/BJI9xIi/lBi85FM/9I0+tIi+pFhcl1DGaD+wgPk8DpowAAAOj3VgAAhcB1ckyLB0GLzkmLwEgjxUkjxEjT6GaD+Ah2B7oBAAAA609zBUGK1+tIugEAAACLwkjT4EgrwkkjwEmFxHUzQYP+MHQZScHoBEi4////////AABMI8VMI8BJ0+jrEUi4AAAAAAAA8H9MhcBBD5XAQSLQisLrKD0AAgAAdQxmhdt0o0w5P3ye65M9AAEAAHUMZoXbdJBMOT99i+uAMsBIi1wkQEiLbCRISIt0JFBIi3wkWEiDxCBBX0FeQVzDzMxIiVwkCEiJdCQQV0iD7FBNi9hMi9JIi/lIhdJ1M0iLjCSoAAAAjVoWSIlMJCjGQTABiVksSINkJCAARTPJRTPAM9Izyehf0f//i8PpbwIAAE2F23UbSIuEJKgAAAC7FgAAAEiJRCQoxkAwAYlYLOvETYXJdOBMi4QkgAAAAE2FwHTTi4wkiAAAAIP5QXQNjUG7g/gCdgVAMvbrA0C2AUiLnCSYAAAA9sMID4XmAAAASIsXSIvCSMHoNCX/BwAASD3/BwAAD4XLAAAASLn///////8PAEiLwkG4DAAAAEgjwXUEM8nrLUi5AAAAAAAACABIhdJ5Ckg7wXUFSYvI6xRIi8JII8FI99hIG8lIg+H8SIPBCEjB6j9IjUIETDvYcwZBxgIA62dJg8j/hNJ0E0HGAi1J/8JBxgIATTvYdANJ/8tAD7bWSI0duOAAAIPyAQPSi8JIA8FMiwzDSf/AQ4A8AQB19jPATTvYD5bARI0EAkmL00wDwUmLyk6LBMPouuL//4XAD4VFAQAARTPAQYvA6SoBAABIi9OA4yBIweoEg+IBg8oC9tsb2yOcJKAAAACD6UEPhM4AAACD6QQPhIsAAACD6QF0VYPpAXQTg+kaD4SyAAAAg+kEdHOD+QF0PUiLhCSoAAAASIvPSIlEJEiLhCSQAAAAiVwkQIlUJDhJi9JAiHQkMIlEJChMiUQkIE2Lw+h9+///6aMAAABIi4QkqAAAAEmL0kiJRCQ4SIvPi4QkkAAAAIlcJDCJRCQoTIlEJCBNi8PoGfn//+tySIuEJKgAAABIi89IiUQkSIuEJJAAAACJXCRAiVQkOEmL0kCIdCQwiUQkKEyJRCQgTYvD6P/1///rOEiLhCSoAAAASIvPSIlEJEiLhCSQAAAAiVwkQIlUJDhJi9JAiHQkMIlEJChMiUQkIE2Lw+gt8v//SItcJGBIi3QkaEiDxFBfw0iDZCQgAEUzyUUzwDPSM8nosM///8zMzMxIiVwkCEiJbCQYZkSJTCQgVldBVkiD7EAz20mL6EyL8kiL8UiF0nUVTYXAdBBIhckPhCQBAACJGekdAQAASIX2dAODCf9Ii7wkgAAAAEiB/f///392Cr4WAAAA6SkBAAA4Xyh1DkiLz+gfx///RA+3TCR4SItHGItIDIH56f0AAHU1QQ+30UyNRCRoTIvPSIlcJGhJi87oyVIAAEiF9nQCiQaD+AQPjq8AAAA4XzB0A4tfLIvD6zdIOZg4AQAAdVu4/wAAAGZEO8h2Nk2F9nQSSIXtdA1Mi8Uz0kmLzug6mQAAuCoAAACJRyzGRzABSItcJGBIi2wkcEiDxEBBXl9ew02F9nQISIXtdHlFiA5IhfZ0R8cGAQAAAOs/SI1EJGiJXCRoSIlEJDhMjUQkeEiJXCQwQbkBAAAAiWwkKDPSTIl0JCDoqyAAAIXAdBE5XCRodY9IhfZ0AokGM8DrkP8VGLUAAIP4eg+Fdf///02F9nQSSIXtdA1Mi8Uz0kmLzuiYmAAAviIAAACJdyxFM8lIiXwkKEUzwDPSxkcwATPJSIlcJCDoF83//4vG6T7///9Ii8RIiVgISIloEEiJcBhIiXggQVZIg+wwRTP2SYvZSYvoSIvySIv5SIXSD4QjAQAATYXAD4QaAQAARDgydRJIhckPhBMBAABmRIkx6QoBAABFOHEodQhIi8vofcX//0iLUxhEi1IMQYH66f0AAHUnTI0N/ZcBAEiJXCQgTIvFSIvWSIvP6M5RAACDyf+FwA9IwenGAAAATDmyOAEAAHUUSIX/D4SkAAAAD7YGZokH6ZkAAAAPtg5IiwJmRDk0SH1hRItKCEGD+QF+K0E76XwmQYvGSIX/TIvGugkAAAAPlcBBi8qJRCQoSIl8JCDowh4AAIXAdRNIi0MYSGNICEg76XIPRDh2AXQJSItDGItACOtLxkMwAYPI/8dDLCoAAADrO0GLxkG5AQAAAEiF/0yLxkGLyg+VwIlEJChBjVEISIl8JCDoax4AAIXAdMW4AQAAAOsJTIk1GZcBADPASItcJEBIi2wkSEiLdCRQSIt8JFhIg8QwQV7DSIPsKEiFyXUV6Eri///HABYAAADoS8z//4PI/+sEi0EYkEiDxCjDzEiLxEiJWAhIiWgQSIlwGEiJeCBBVkiD7CCLBb2WAQAz278DAAAAhcB1B7gAAgAA6wU7xw9Mx0hjyLoIAAAAiQWYlgEA6PMEAAAzyUiJBZKWAQDomer//0g5HYaWAQB1L7oIAAAAiT1xlgEASIvP6MkEAAAzyUiJBWiWAQDob+r//0g5HVyWAQB1BYPI/+t1SIvrSI01e4QBAEyNNVyEAQBJjU4wRTPAuqAPAADo8yIAAEiLBSyWAQBMjQVNlgEASIvVSMH6BkyJNANIi8WD4D9IjQzASYsE0EiLTMgoSIPBAkiD+QJ3BscG/v///0j/xUmDxlhIg8MISIPGWEiD7wF1njPASItcJDBIi2wkOEiLdCRASIt8JEhIg8QgQV7DzEBTSIPsIOhZLAAA6HBRAAAz20iLDauVAQBIiwwL6BJSAABIiwWblQEASIsMA0iDwTD/FR2zAABIg8MISIP7GHXRSIsNfJUBAOiD6f//SIMlb5UBAABIg8QgW8PMSIPBMEj/Jd2yAADMSIPBMEj/JdmyAADMSIsNUYEBADPASIPJAUg5DUSVAQAPlMDDSIvESIlYCEiJaBBIiXAYSIl4IEFWSIHskAAAAEiNSIj/FVqyAABFM/ZmRDl0JGIPhJoAAABIi0QkaEiFwA+EjAAAAEhjGEiNcAS/ACAAAEgD3jk4D0w4i8/o5lIAADs9/JgBAA9PPfWYAQCF/3RgQYvuSIM7/3RHSIM7/nRB9gYBdDz2Bgh1DUiLC/8Vl7IAAIXAdCpIi8VMjQXBlAEASIvNSMH5BoPgP0mLDMhIjRTASIsDSIlE0SiKBohE0ThI/8VI/8ZIg8MISIPvAXWjTI2cJJAAAABJi1sQSYtrGEmLcyBJi3soSYvjQV7DzMzMSIvESIlYCEiJaBBIiXAYSIl4IEFWSIPsIDP2RTP2SGPOSI09SJQBAEiLwYPhP0jB+AZIjRzJSIs8x0iLRN8oSIPAAkiD+AF2CoBM3ziA6YsAAADGRN84gYvOhfZ0FoPpAXQKg/kBufT////rDLn1////6wW59v////8VsbEAAEiL6EiNSAFIg/kBdi1Ii8j/FaOxAACFwHQgD7bASIls3yiD+AJ1B4BM3zhA6zGD+AN1LIBM3zgI6yWATN84QEjHRN8o/v///0iLBXqTAQBIhcB0C0mLBAbHQBj+/////8ZJg8YIg/4DD4Ux////SItcJDBIi2wkOEiLdCRASIt8JEhIg8QgQV7DQFNIg+wguQcAAADotAAAADPbM8noM1EAAIXAdQzo5v3//+jR/v//swG5BwAAAOjlAAAAisNIg8QgW8PMSIlcJAhXSIPsIDPbSI09GZMBAEiLDDtIhcl0CuifUAAASIMkOwBIg8MISIH7AAQAAHLZSItcJDCwAUiDxCBfw0BTSIPsIDPbSI0V7ZYBAEUzwEiNDJtIjQzKuqAPAADoYB8AAIXAdBH/Bf6YAQD/w4P7DnLTsAHrCTPJ6CQAAAAywEiDxCBbw0hjwUiNDIBIjQWmlgEASI0MyEj/JeOvAADMzMxAU0iD7CCLHbyYAQDrHUiNBYOWAQD/y0iNDJtIjQzI/xXLrwAA/w2dmAEAhdt137ABSIPEIFvDzEhjwUiNDIBIjQVSlgEASI0MyEj/JZevAADMzMxlSIsEJTAAAABIi0hgi4G8AAAAwegIJAHDzMzMZUiLBCUwAAAASItIYEiLQSCLQAjB6B/DQFNIg+wgM9uJXCQw6Nf///+EwHUKSI1MJDDovR0AAIN8JDABD5XDi8NIg8QgW8PMQFNIg+wgTIvCSIvZSIXJdA4z0kiNQuBI9/NJO8ByQ0kPr9i4AQAAAEiF20gPRNjrFejyMAAAhcB0KEiLy+gWyf//hcB0HEiLDcuZAQBMi8O6CAAAAP8VLa8AAEiFwHTR6w3ojdz//8cADAAAADPASIPEIFvDzMzMSDvKcwSDyP/DM8BIO8oPl8DDzMxIi8RIiVgISIloEEiJcBhIiXggQVZIg+wwRTP2QYvpSIvaSIv5SIXJdSREOHIodA1Ii0oQ6O/k//9EiHMoTIlzEEyJcxhMiXMg6Q4BAABEODF1VUw5chh1RUQ4cih0DUiLShDowOT//0SIcyi5AgAAAOju5P//SIlDEEmL1kj32BvA99CD4AwPlMKFwA+UwYhLKEiJUxiFwA+FwAAAAEiLQxBmRIkw651Bg8n/RIl0JChMi8dMiXQkIIvNQY1RCuiIFwAASGPwhcB1Fv8Vk6wAAIvI6ATb///oi9v//4sA631Ii1MYSDvydkFEOHModA1Ii0sQ6C/k//9EiHMoSI0MNuhe5P//SIlDEEmL1kj32BvA99CD4AxID0TWhcAPlMGISyhIiVMYhcB1M0iLQxBBg8n/iVQkKEyLx4vNSIlEJCBBjVEK6AIXAABImEiFwA+Edv///0j/yEiJQyAzwEiLXCRASItsJEhIi3QkUEiLfCRYSIPEMEFew8zMzEiLxEiJWAhIiWgQSIlwGEiJeCBBVkiD7EBFM/ZBi+lIi9pIi/lIhcl1JEQ4cih0DUiLShDoc+P//0SIcyhMiXMQTIlzGEyJcyDpIAEAAGZEOTF1VEw5chh1RUQ4cih0DUiLShDoQ+P//0SIcyi5AQAAAOhx4///SIlDEEmL1kj32BvA99CD4AwPlMKFwA+UwYhLKEiJUxiFwA+F0QAAAEiLQxBEiDDrnUyJdCQ4QYPJ/0yJdCQwTIvHRIl0JCgz0ovNTIl0JCDolBYAAEhj8IXAdRn/FQ+rAACLyOiA2f//6Afa//+LAOmEAAAASItTGEg78nZARDhzKHQNSItLEOio4v//RIhzKEiLzujY4v//SIlDEEmL1kj32BvA99CD4AxID0TWhcAPlMGISyhIiVMYhcB1O0iLQxBBg8n/TIl0JDhMi8dMiXQkMIvNiVQkKDPSSIlEJCDoBBYAAEiYSIXAD4Rs////SP/ISIlDIDPASItcJFBIi2wkWEiLdCRgSIt8JGhIg8RAQV7DzEiJXCQIVVZXQVRBVUFWQVdIi+xIg+xQRTP/TIvqSIvZSIXSdRfoNtn//0GNXRaJGOg3w///i8Pp1wEAAA9XwEyJOkiLAfMPf0XgTIl98EiFwA+EnQAAAEiNVUhmx0VIKj9Ii8hEiH1K6H9TAABIiwtIhcB1PEyNTeBFM8Az0ujBAQAAi/CFwHQ6SIt94EiL30g7fegPhN0AAABIiwvofuH//0iDwwhIO13ode7pxgAAAEyNReBIi9DoCwMAAIvwhcB1CUiDwwhIiwPrgkiLfeBIi99IO33oD4SaAAAASIsL6Dvh//9Ig8MISDtd6HXu6YMAAABIi33gSYPM/0iLdehJi9dMi/ZIiVVQTCv3SIvHScH+A0n/xkg7/nQiTIsASYvMSP/BRTg8CHX3SP/CSIPACEgD0Ug7xnXiSIlVUEG4AQAAAEmLzui4y///SIvYSIXAdTIzyejF4P//SIvfSDv+dBFIiwvoteD//0iDwwhIO95170GL9EiLz+ih4P//i8bpjQAAAEqNDPBMi/dIiU1YTIvhSDv+dExIK8dIiUVITYsGSYPP/0n/x0OAPDgAdfZIi9FJ/8dJK9RNi89IA1VQSYvM6JNQAACFwHVeSItFSEiLTVhOiSQwTQPnSYPGCEw79nW7M8lJiV0A6DDg//9Ii99IO/50EUiLC+gg4P//SIPDCEg73nXvSIvP6A/g//8zwEiLnCSQAAAASIPEUEFfQV5BXUFcX15dw0iDZCQgAEUzyUUzwDPSM8noTMH//8zMzMxIiVwkCEiJbCQQSIl0JBhXQVRBVUFWQVdIg+wwSIPN/0mL8TP/TYvwTIvqTIvhSP/FQDg8KXX3ugEAAABJi8ZIA+pI99BIO+h2II1CC0iLXCRgSItsJGhIi3QkcEiDxDBBX0FeQV1BXF/DTY14AUwD/UmLz+iv+f//SIvYTYX2dBlNi85Ni8VJi9dIi8johk8AAIXAD4XVAAAATSv+So0MM0mL10yLzU2LxOhpTwAAhcAPhbgAAABMi3YQRI14CEw5dggPhY0AAABIOT51K0GL141IBOhP+f//M8lIiQbo+d7//0iLBkiFwHRCSIlGCEiDwCBIiUYQ611MKzZIuP////////9/ScH+A0w78HceSIsOS40sNkiL1U2Lx+hfFAAASIXAdRYzyeiv3v//SIvLvwwAAADoot7//+slSo0M8EiJBkiJTghIjQzoSIlOEDPJ6Ibe//9Ii04ISIkZTAF+CDPJ6HTe//+Lx+ne/v//RTPJSIl8JCBFM8Az0jPJ6MW////MQFVTVldBVEFVQVZIjawkwP3//0iB7EADAABIiwUzdgEASDPESImFMAIAAE2L4EiL+Ui7AQgAAAAgAABIO9F0IooCLC88LXcKSA++wEgPo8NyEEiLz+iSUwAASIvQSDvHdd5EigJBgPg6dR5IjUcBSDvQdBVNi8xFM8Az0kiLz+j4/f//6aMCAABBgOgvRTP2QYD4LXcMSQ++wEgPo8OwAXIDQYrGSCvXTIl0JEBI/8JMiXQkSPbYTIl0JFBIjUwkcEyJdCRYTRvtTIl0JGBMI+pEiHQkaDPSTIlsJDjoApf//0iLRCR4uen9AAA5SAx1F0Q4dYh0DEiLRCRwg6CoAwAA/USLyes46JsVAACFwHUaRDh1iHQMSItEJHCDoKgDAAD9QbkBAAAA6xVEOHWIdAxIi0QkcIOgqAMAAP1Fi85MjUQkMEiLz0iNVCRA6N73//9Ii0wkUEyNReCFwESJdCQoTIl0JCBJD0XORTPJM9L/FdamAABIi9hIg/j/dSpNi8xFM8Az0kiLz+jt/P//i9hEOHQkaHQKSItMJFDottz//4vD6YMBAABJi3QkCEkrNCRIwf4DM9JMiXWwSI1NkEyJdbhMiXXATIl1yEyJddBEiHXY6AuW//9Ii0WYuen9AAA5SAx1FkQ4dah0C0iLRZCDoKgDAAD9RIvJ6zbophQAAIXAdRlEOHWodAtIi0WQg6CoAwAA/UG5AQAAAOsURDh1qHQLSItFkIOgqAMAAP1Fi85MjUQkMEiNVbBIjU0M6Gf4//9Mi3XAM9KFwEmLzkgPRcqAOS51H4pBAYTAdQ84Vdh0OkmLzujr2///6zA8LnUFOFECdOhNi8xNi8VIi9fo9vv//0SL6IXAdXQ4Rdh0CEmLzui+2///TItsJDhIjVXgSIvL/xWopQAARTP2hcAPhf/+//9JiwQkSYtUJAhIK9BIwfoDSDvydBdIK9ZIjQzwTI0NQvb//0WNRgjooUcAAEiLy/8VWKUAAEQ4dCRodApIi0wkUOhb2///M8DrK4B92AB0CEmLzuhJ2///SIvL/xUspQAAgHwkaAB0CkiLTCRQ6C/b//9Bi8VIi40wAgAASDPM6Nk2//9IgcRAAwAAQV5BXUFcX15bXcPMzMzp4/j//8zMzEiJXCQISIlsJBBIiXQkGFdIg+xAM+1Bi/FIi9pIi/lIhcl1G0A4aih0BECIaihIiWoQSIlqGEiJaiDpwwAAAGY5KXU0SDlqGHUlQDhqKHQEQIhqKOjn0f//uSIAAACJCIvBQIhrKEiJaxjplQAAAEiLQhBAiCjrvkiJbCQ4QYPJ/0iJbCQwTIvHiWwkKDPSi85IiWwkIOgZDgAASGPQhcB1Fv8VlKIAAIvI6AXR///ojNH//4sA60xIi0sYSDvRdgxAOGsodI1AiGso64dIi0MQQYPJ/0iJbCQ4TIvHSIlsJDAz0olMJCiLzkiJRCQg6MANAABImEiFwHSnSP/ISIlDIDPASItcJFBIi2wkWEiLdCRgSIPEQF/DzMzMSIlcJBBIiXwkGFVIjawkYP7//0iB7KACAABIiwW/cQEASDPESImFkAEAAEGL+EiL2kG4BQEAAEiNVYD/FcehAACFwHUU/xXVoQAAi8joRtD//zPA6aQAAABIg2QkaABIjUwkKEiLx0iJXCRIM9JIiUQkUEiJRCRgSIlcJFjGRCRwAOjpkv//SItEJDBBuen9AABEOUgMdRWAfCRAAHRHSItEJCiDoKgDAAD96znoghEAAIXAdRo4RCRAdAxIi0QkKIOgqAMAAP1BuQEAAADrFoB8JEAAdAxIi0QkKIOgqAMAAP1FM8lMjUQkIEiNVCRISI1NgOjr/f//i0QkaEiLjZABAABIM8zolDT//0yNnCSgAgAASYtbGEmLeyBJi+Ndw8zMzEiJXCQITIlMJCBXSIPsQEmL+UmL2IsK6Bzy//+QSIsDSIsISIuBiAAAAEiDwBhIiUQkWEiLDeqKAQBIiUwkIEiFyXRvSIXAdF1BuAIAAABFi8hBjVB+DxAADxEBDxBIEA8RSRAPEEAgDxFBIA8QSDAPEUkwDxBAQA8RQUAPEEhQDxFJUA8QQGAPEUFgSAPKDxBIcA8RSfBIA8JJg+kBdbaKAIgB6ycz0kG4AQEAAOjpgwAA6EjP///HABYAAADoSbn//0G4AgAAAEGNUH5IiwNIiwhIi4GIAAAASAUZAQAASIlEJChIiw1AigEASIlMJDBIhcl0XkiFwHRMDxAADxEBDxBIEA8RSRAPEEAgDxFBIA8QSDAPEUkwDxBAQA8RQUAPEEhQDxFJUA8QQGAPEUFgSAPKDxBIcA8RSfBIA8JJg+gBdbbrHTPSQbgAAQAA6EiDAADop87//8cAFgAAAOiouP//SItDCEiLCEiLEYPI//APwQKD+AF1G0iLQwhIiwhIjQVUcgEASDkBdAhIiwnoK9f//0iLA0iLEEiLQwhIiwhIi4KIAAAASIkBSIsDSIsISIuBiAAAAPD/AIsP6Mnw//9Ii1wkUEiDxEBfw8zMQFNIg+xAi9kz0kiNTCQg6GiQ//+DJVGJAQAAg/v+dRLHBUKJAQABAAAA/xXUoAAA6xWD+/11FMcFK4kBAAEAAAD/FbWgAACL2OsXg/v8dRJIi0QkKMcFDYkBAAEAAACLWAyAfCQ4AHQMSItMJCCDoagDAAD9i8NIg8RAW8PMzMxIiVwkCFdIg+wgSIvZM9JIg8EYQbgBAQAA6C6CAAAz0kiNewwPt8JMjQ1ecQEASIlTBEyLw0iJkyACAACNSgZm86tIjQVbcQEAi/pMK8BKjQwPSP/HikEYQYhECDBIgf8BAQAAfOhIjQU4cgEASCvYSo0MCkj/woqBGQEAAIiECzICAABIgfoAAQAAfONIi1wkMEiDxCBfw0iJXCQQSIl8JBhVSI2sJID5//9IgeyABwAASIsFs20BAEgzxEiJhXAGAABIi/mLSQSB+en9AAAPhEcBAABIjVQkUP8VrJ8AAIXAD4Q0AQAAM8BIjUwkcLsAAQAAiAH/wEj/wTvDcvWKRCRWSI1UJFbGRCRwIOsgRA+2QgEPtsjrCzvLcwzGRAxwIP/BQTvIdvBIg8ICigKEwHXci0cETI1EJHCDZCQwAESLy4lEJCi6AQAAAEiNhXACAAAzyUiJRCQg6PUeAACDZCRAAEyNTCRwi0cERIvDSIuXIAIAADPJiUQkOEiNRXCJXCQwSIlEJCiJXCQg6EJOAACDZCRAAEyNTCRwi0cEQbgAAgAASIuXIAIAADPJiUQkOEiNhXABAACJXCQwSIlEJCiJXCQg6AlOAABMjUVwTCvHTI2NcAEAAEwrz0iNlXACAABIjUcZ9gIBdAqACBBBikwA5+sR9gICdAqACCBBikwB5+sCMsmIiAABAABIg8ICSP/ASIPrAXXN6z8z0kiNTxm7AAEAAESNQp9BjUAgg/gZdwiACRCNQiDrEEGD+Bl3CIAJII1C4OsCMsCIgQABAAD/wkj/wTvTcsxIi41wBgAASDPM6MIv//9MjZwkgAcAAEmLWxhJi3sgSYvjXcPMSIvESIlYCEiJcBBMiUggTIlAGFVXQVZIjah4/v//SIHscAIAAESK8ovZSYvRSYvI6DsCAACLy+jE/P//SIuNoAEAAIv4TIuBiAAAAEE7QAR1BzPA6f4BAAC5KAIAAOjJ0///SIvYSIXAdQ8zyeh+0///g8j/6d0BAABIi4WgAQAASI1MJEC6BAAAAESLwkiLgIgAAABEjUp8DxAADxBIEA8RAQ8QQCAPEUkQDxBIMA8RQSAPEEBADxFJMA8QSFAPEUFADxBAYA8RSVAPEEhwSQPBDxFBYEkDyQ8RSfBJg+gBdbYPEAAPEEgQSItAIA8RAQ8RSRBIiUEgSIvLSI1EJEAPEAAPEEgQDxEBDxBAIA8RSRAPEEgwDxFBIA8QQEAPEUkwDxBIUA8RQUAP"
"EEBgDxFJUA8QSHBJA8EPEUFgSQPJDxFJ8EiD6gF1tg8QAA8QSBBIi0AgDxEBDxFJEEiJQSCLzyETSIvT6DcCAACDz/+L8DvHdRrotcn//0iLy8cAFgAAAOhn0v//i8fpxwAAAEWE9nUF6BrS//9Ii4WgAQAASIuIiAAAAIvH8A/BAQPHdR9Ii4WgAQAASIuIiAAAAEiNBUVtAQBIO8h0Begf0v//xwMBAAAASIuFoAEAAEiJmIgAAABIi4WgAQAAi4ioAwAAhQ1UcgEAdVRIjYWgAQAASIlEJDBMjUwkJEiNhagBAABIiUQkOEyNRCQwuAUAAABIjVQkKEiNTCQgiUQkJIlEJCjo+Pj//0WE9nQRSIuFqAEAAEiLCEiJDZ5rAQAzyeib0f//i8ZMjZwkcAIAAEmLWyBJi3MoSYvjQV5fXcPMSIlcJBBIiXQkGFdIg+wgSIvySIv5iwXBcQEAhYGoAwAAdBNIg7mQAAAAAHQJSIuZiAAAAOtkuQUAAADouOr//5BIi5+IAAAASIlcJDBIOx50PkiF23Qig8j/8A/BA4P4AXUWSI0FMmwBAEiLTCQwSDvIdAXoB9H//0iLBkiJh4gAAABIiUQkMPD/AEiLXCQwuQUAAADosur//0iF23QTSIvDSItcJDhIi3QkQEiDxCBfw+iFw///kEiD7CiAPT2DAQAAdUxIjQ0QbwEASIkNGYMBAEiNBcJrAQBIjQ3rbQEASIkFDIMBAEiJDfWCAQDofMz//0yNDfmCAQBMi8CyAbn9////6Ib8///GBe+CAQABsAFIg8Qow0iD7Cjoe8v//0iNFcyCAQBIi8hIg8Qo6cz+//9IiVwkGEiJbCQgVldBVEFWQVdIg+xASIsFK2gBAEgzxEiJRCQ4SIvy6C/5//8z24v4hcAPhFQCAABMjSV4bwEARIvzSYvEjWsBOTgPhEYBAABEA/VIg8AwQYP+BXLrgf/o/QAAD4QlAQAAD7fP/xXdmQAAhcAPhBQBAAC46f0AADv4dSZIiUYESImeIAIAAIleGGaJXhxIjX4MD7fDuQYAAABm86vp2QEAAEiNVCQgi8//FbGZAACFwA+ExAAAAEiNThgz0kG4AQEAAOhYewAAg3wkIAKJfgRIiZ4gAgAAD4WUAAAASI1MJCY4XCQmdCw4WQF0Jw+2QQEPthE70HcUK8KNegGNFCiATDcYBAP9SCvVdfRIg8ECOBl11EiNRhq5/gAAAIAICEgDxUgrzXX1i04EgemkAwAAdC6D6QR0IIPpDXQSO810BUiLw+siSIsFw8AAAOsZSIsFssAAAOsQSIsFocAAAOsHSIsFkMAAAEiJhiACAADrAovriW4I6RP///85HT+BAQAPhf4AAACDyP/pAAEAAEiNThgz0kG4AQEAAOiAegAAQYvGTY1MJBBMjR3xbQEAQb4EAAAATI08QEnB5wRNA89Ji9FBOBl0PjhaAXQ5RA+2Ag+2QgFEO8B3JEWNUAFBgfoBAQAAcxdBigNEA8VBCEQyGEQD1Q+2QgFEO8B24EiDwgI4GnXCSYPBCEwD3Uwr9XWuiX4EiW4Ige+kAwAAdCmD7wR0G4PvDXQNO/11IkiLHdu/AADrGUiLHcq/AADrEEiLHbm/AADrB0iLHai/AABJjXwkBEiJniACAABJA/9IjVYMuQYAAAAPtwdIjX8CZokCSI1SAkgrzXXtSIvO6On3///rCEiLzuhH9///M8BIi0wkOEgzzOhkKf//TI1cJEBJi1tASYtrSEmL40FfQV5BXF9ew8zMzEiJXCQISIl0JBBXSIPsQIvaQYv5SIvRQYvwSI1MJCDo9Ib//0iLRCQwD7bTQIR8Ahl1GIX2dBBIi0QkKEiLCA+3BFGFxnUEM8DrBbgBAAAAgHwkOAB0DEiLTCQgg6GoAwAA/UiLXCRQSIt0JFhIg8RAX8PMi9FBuQQAAAAzyUUzwOl6////zMxIg+wo/xUelwAASIkFl38BAP8VGZcAAEiJBZJ/AQCwAUiDxCjDzMzMuKzeAAA7yHdPdES4M8QAADvIdx90OYvBg+gqdDItAsQAAHQrg+gBdCaD6AF0IYP4A+sai8EtNcQAAHQTLWMSAAB0SC0SCAAAdAWD+AF1AjPSSP8luJYAAIvBLa3eAAB07oPoAXTpg+gBdOSD6AF034PoAXTag+gBdNWD6AF00C01HwAAdMmD+AF1xoPiCOvBSIlcJAhXjYEYAv//RYvZg/gBSYvYuKzeAABBD5bCM/87yHdBdHi4M8QAADvIdx90bYvBg+gqdGYtAsQAAHRfg+gBdFqD6AF0VYP4A+tIi8EtNcQAAHRHLWMSAAB0QC0SCAAA6yyLwS2t3gAAdDCD6AF0K4PoAXQmg+gBdCGD6AF0HIPoAXQXg+gBdBItNR8AAHQLg/gBdAYPuvIH6wKL10iLRCRIRYTSTItMJEBMi8BMD0XHTA9Fz3QHSIXAdAKJOEyJRCRITIvDTIlMJEBFi8tIi1wkEF9I/yWqlQAAzMxIi8RIiVgISIloEEiJcBhIiXggQVZIg+xA/xWRlQAAM/ZIi9hIhcB1BzPA6cMAAABIi+tmOTB0HUiDyP9I/8BmOXRFAHX2SI1sRQBIg8UCZjl1AHXjSIl0JDhIK+tIiXQkMEiDxQJI0f1Mi8NEi82JdCQoM9JIiXQkIDPJ6J/+//9MY/CFwHULSIvL/xUnlQAA65ZJi87oDcv//0iL+EiFwHUJM8nowsr//+vcSIl0JDhEi81IiXQkMEyLw0SJdCQoM9IzyUiJfCQg6FH+//+FwHUKSIvP6JHK///rCjPJ6IjK//9Ii/dIi8v/FciUAABIi8ZIi1wkUEiLbCRYSIt0JGBIi3wkaEiDxEBBXsPMzEiJXCQISIlsJBBIiXQkGFdIg+wgSYvoSIvaSIvxSIXSdB0z0kiNQuBI9/NJO8BzD+hnwf//xwAMAAAAM8DrQUiF9nQK6CdEAABIi/jrAjP/SA+v3UiLzkiL0+hNRAAASIvwSIXAdBZIO/tzEUgr30iNDDhMi8Mz0ui7dQAASIvGSItcJDBIi2wkOEiLdCRASIPEIF/DzMzMSIlcJAhIiWwkEEiJdCQYV0FUQVVBVkFXSIPsIESL+UyNNZrR/v9Ig8//TYvhSYvoTIvqT4uU/nCrAgCQTIsdfWEBAE0z00GLy4PhP0nTykw71w+E6wAAAE2F0nQISYvC6eAAAABNO8QPhLoAAACLdQBJi5z2wKoCAJBIhdt0Dkg73w+F+gAAAOmHAAAATYu09iDqAQAz0kmLzkG4AAgAAP8V2pIAAEiL2EiFwA+FsAAAAP8VSJEAAIP4V3VFjViwSYvORIvDSI0Ve6UAAOg+vv//hcB0LESLw0iNFUjAAABJi87oKL7//4XAdBZFM8Az0kmLzv8VhpIAAEiL2EiFwHVgSIvHTI01tND+/0mHhPbAqgIASIPFBEk77A+FTf///0yLHZhgAQBBi8O5QAAAAIPgPyvISNPPSTP7S4e8/nCrAgAzwEiLXCRQSItsJFhIi3QkYEiDxCBBX0FeQV1BXF/DSIvDTI01VND+/0mHhPbAqgIASIXAdAlIi8v/FfaRAABJi9VIi8v/FaqQAABIhcB0jkyLBSZgAQC6QAAAAEGLyIPhPyvRispIi9BI08pJM9BLh5T+cKsCAOuJQFNIg+wgSIvZTI0NxL8AALkZAAAATI0FtL8AAEiNFbG/AADoHP7//0iFwHQgSbpwwNE02hfAvUiL00jHwfr///9Ig8QgW0j/JceSAAC4JQIAwEiDxCBbw0iD7ChMjQ0dvwAAM8lMjQUQvwAASI0VEb8AAOjM/f//SIXAdBVJunAwUl5HJwXTSIPEKEj/JYKSAAC4AQAAAEiDxCjDSP8luZEAAMxI/yXJkQAAzEj/JbGRAADMSP8lsZEAAMxIiVwkCEiJdCQQV0iD7CBBi/BMjQ3HvgAAi9pMjQW2vgAASIv5SI0VFKQAALkPAAAA6FL9//9IhcB0Gkm6cNrSMlA+oIJEi8aL00iLz/8VBZIAAOsLi9NIi8//FXiQAABIi1wkMEiLdCQ4SIPEIF/DSIlcJAhIiWwkEEiJdCQYV0iD7FBBi9lJi/iL8kyNDVW+AABIi+lMjQVDvgAASI0VRL4AALkRAAAA6Nr8//9Mi9hIhcB0X0m6cOJXUGIfoeNIi5QkoAAAAESLy0iLjCSYAAAATIvHSIuEJIAAAABIiVQkQIvWSIlMJDhIi4wkkAAAAEiJTCQwi4wkiAAAAIlMJChIi81IiUQkIEmLw/8VRZEAAOsyM9JIi83oPQAAAIvIRIvLi4QkiAAAAEyLx4lEJCiL1kiLhCSAAAAASIlEJCD/FXmQAABIi1wkYEiLbCRoSIt0JHBIg8RQX8NIiVwkCFdIg+wgi/pMjQ2RvQAASIvZSI0Vh70AALkTAAAATI0Fc70AAOj++///SIXAdBdJunAy2FQjBt3qi9dIi8v/FbSQAADrCEiLy+hqQAAASItcJDBIg8QgX8PMzMxIiXwkCEiLBYBdAQBIjT3peAEAuR8AAADzSKtIi3wkCLABw8xAU0iD7CCEyXUvSI0dF3gBAEiLC0iFyXQQSIP5/3QG/xX7jgAASIMjAEiDwwhIjQWceAEASDvYddiwAUiDxCBbw8zMzEiD7Cj/FZqPAABIhcBIiQV4eQEAD5XASIPEKMNIgyVoeQEAALABw8xIiVwkCEiJdCQQV0iD7CBIi/JIi/lIO8p0aEiL2UiLA0iFwHQUSbpwolxcxJ6U3/8V148AAITAdAlIg8MQSDveddtIO950O0g733QySIPD+EiDe/gAdBpIiwNIhcB0Ekm6cDtZPnWmmZczyf8Vm48AAEiD6xBIjUMISDvHddIywOsCsAFIi1wkMEiLdCQ4SIPEIF/DSIlcJAhXSIPsIEiL2kiL+Ug7ynQkSItD+EiFwHQSSbpwO1k+daaZlzPJ/xVIjwAASIPrEEg733XcSItcJDCwAUiDxCBfw8zMSIlcJAhMiUwkIFdIg+wgSYv5iwrog93//5BIiwX/WwEAi8iD4T9Iix1zeAEASDPYSNPLiw/ott3//0iLw0iLXCQwSIPEIF/DTIvcSIPsKLgDAAAATY1LEE2NQwiJRCQ4SY1TGIlEJEBJjUsI6I////9Ig8Qow8zMSIkNEXgBAEiJDRJ4AQBIiQ0TeAEASIkNFHgBAMPMzMxIiVwkGEiJdCQgV0FUQVVBVkFXSIPsQIvZRTP/RCF8JHhBtgFEiHQkcIvRg+oCdCeD6gJ0UoPqAnQdg+oCdEiD6gN0Q4PqBHQOg+oGdAmD+gEPhYIAAACD6QIPhLQAAACD6QQPhJAAAACD6QkPhJkAAACD6QYPhIcAAACD+QF0eTP/6ZQAAADolL///0yL+EiFwHUdg8j/TI1cJEBJi1tASYtzSEmL40FfQV5BXUFcX8NIiwBIiw3NoQAASMHhBEgDyOsJOVgEdAtIg8AQSDvBdfIzwEiFwHUS6O65///HABYAAADo76P//+upSI14CEUy9kSIdCRw6yJIjT0IdwEA6xlIjT33dgEA6xBIjT3+dgEA6wdIjT3ddgEARTPtRYT2dApBjU0D6Njb//+QSIs3RYT2dBJIiwVMWgEAi8iD4T9IM/BI085Ig/4BD4SLAAAASIX2D4QGAQAAQbwQCQAAg/sLdzVBD6Pccy9Ni28ITIlsJDBJg2cIAIP7CHVS6CW9//+LQBCJRCR4iUQkIOgVvf//x0AQjAAAAIP7CHUxSIsF6qAAAEjB4ARJAwdIiw3koAAASMHhBEgDyEiJRCQoSDvBdB1Ig2AIAEiDwBDr60iLBbFZAQBIiQfrBkG8EAkAAEWE9nQKuQMAAADoZ9v//0iD/gF1BzPA6Zn+//+D+wh1I+igvP//SbpwM9MwTx+ci4tQEIvLSIvGTIsFd4wAAEH/0OsYSbpwc9dQSYbBxovLSIvGSIsVXIwAAP/Sg/sLd7RBD6Pcc65NiW8Ig/sIdaXoUbz//4tMJHiJSBDrl0WE9nQIjU4D6Ova//+5AwAAAOgdqv//kMzMzMxIiwUFWQEASIsVjnUBAIvISDPQg+E/SNPKSIXSD5XAw0iJDXV1AQDDSIsF3VgBAEyLwUiLFWN1AQCLyIPhP0gz0EjTykiF0nUDM8DDSbpwcVRY5geI2EmLyEiLwkj/JbmLAADMSIlcJAhMiUwkIFdIg+wgSYv5SYvYSIsK6BvX//+QSItTCEiLA0iLCEiFyXRci0kUkIvBwegNJAF0T4vBJAM8AnUF9sHAdQoPuuELcgT/Aus4SItDEIA4AHUQSIsDSIsIi0EUkNHoJAF0H0iLC0iLCej3AQAAg/j/dAhIi0MI/wDrB0iLQxiDCP9Iiw/os9b//0iLXCQwSIPEIF/DSIlcJAhMiUwkIFZXQVZIg+xgSYv5SYvwiwroadn//5BIix3dawEASGMFzmsBAEyNNMNIiVwkOEk73g+EiQAAAEiLA0iJRCQgSIsWSIXAdCKLSBSQi8HB6A0kAXQVi8EkAzwCdQX2wcB1Dg+64QtyCP8CSIPDCOu6SItWEEiLTghIiwZMjUQkIEyJRCRASIlEJEhIiUwkUEiJVCRYSItEJCBIiUQkKEiJRCQwTI1MJChMjUQkQEiNVCQwSI2MJIgAAADonf7//+upiw/oDNn//0iLnCSAAAAASIPEYEFeX17DzMzMiEwkCFVIi+xIg+xAg2UoAEiNRSiDZSAATI1N4EiJRehMjUXoSI1FEEiJRfBIjVXkSI1FIEiJRfhIjU0YuAgAAACJReCJReTo0P7//4B9EACLRSAPRUUoSIPEQF3DzMzMSIlcJAhIiWwkEEiJdCQYV0iD7CBIi9lIi+qLSRSLwSQDkDwCdU/2wcB0Sos7K3sIg2MQAEiLcwhIiTOF/342SIvL6G3T//9Mi81Ei8dIi9aLyOgNQwAAO/h0CvCDSxQQg8j/6xKLQxSQwegCqAF0BfCDYxT9M8BIi1wkMEiLbCQ4SIt0JEBIg8QgX8NIiVwkCEiJfCQQVUiL7EiD7GBIg2XAAEiL2YM982kBAADGRdAAxkXoAMZF8ADGRfgAdRAPEAX6VwEAxkXoAfMPf0XYSIXbdQszyejF/v//i/jrMkiNVcDoGP///4XAdAWDz//rIItDFJDB6AuoAXQTSIvL6LDS//+LyOi9OQAAhcB13TP/gH3oAnULSItFwIOgqAMAAP2AffAAdA+LXexIjU3A6OSH//+JWCCAffgAdA+LXfRIjU3A6M+H//+JWCRIi1wkcIvHSIt8JHhIg8RgXcPMzLEB6Tn+///MSIlcJAhIiWwkEEiJdCQYV0iD7FBJY9lJi/iL8kiL6UWFyX4USIvTSYvI6CG///87w41YAXwCi9hIg2QkQABEi8tIg2QkOABMi8dIg2QkMACL1ouEJIgAAABIi82JRCQoSIuEJIAAAABIiUQkIOgW9v//SItcJGBIi2wkaEiLdCRwSIPEUF/DzPD/QRBIi4HgAAAASIXAdAPw/wBIi4HwAAAASIXAdAPw/wBIi4HoAAAASIXAdAPw/wBIi4EAAQAASIXAdAPw/wBIjUE4QbgGAAAASI0Vj1YBAEg5UPB0C0iLEEiF0nQD8P8CSIN46AB0DEiLUPhIhdJ0A/D/AkiDwCBJg+gBdctIi4kgAQAA6XkBAADMSIlcJAhIiWwkEEiJdCQYV0iD7CBIi4H4AAAASIvZSIXAdHlIjQ2SXAEASDvBdG1Ii4PgAAAASIXAdGGDOAB1XEiLi/AAAABIhcl0FoM5AHUR6Pq7//9Ii4v4AAAA6B4DAABIi4voAAAASIXJdBaDOQB1EejYu///SIuL+AAAAOgIBAAASIuL4AAAAOjAu///SIuL+AAAAOi0u///SIuDAAEAAEiFwHRHgzgAdUJIi4sIAQAASIHp/gAAAOiQu///SIuLEAEAAL+AAAAASCvP6Hy7//9Ii4sYAQAASCvP6G27//9Ii4sAAQAA6GG7//9Ii4sgAQAA6KUAAABIjbMoAQAAvQYAAABIjXs4SI0FQlUBAEg5R/B0GkiLD0iFyXQSgzkAdQ3oJrv//0iLDugeu///SIN/6AB0E0iLT/hIhcl0CoM5AHUF6AS7//9Ig8YISIPHIEiD7QF1sUiLy0iLXCQwSItsJDhIi3QkQEiDxCBf6dq6///MzEiFyXQcSI0FGJ0AAEg7yHQQuAEAAADwD8GBXAEAAP/Aw7j///9/w8xIhcl0MVNIg+wgSI0F65wAAEiL2Ug7yHQYi4FcAQAAkIXAdQ3oYwMAAEiLy+h/uv//SIPEIFvDzEiFyXQaSI0FuJwAAEg7yHQOg8j/8A/BgVwBAAD/yMO4////f8PMzMxIg+woSIXJD4SWAAAAQYPJ//BEAUkQSIuB4AAAAEiFwHQE8EQBCEiLgfAAAABIhcB0BPBEAQhIi4HoAAAASIXAdATwRAEISIuBAAEAAEiFwHQE8EQBCEiNQThBuAYAAABIjRXtUwEASDlQ8HQMSIsQSIXSdATwRAEKSIN46AB0DUiLUPhIhdJ0BPBEAQpIg8AgSYPoAXXJSIuJIAEAAOg1////SIPEKMNIiVwkCFdIg+wg6LW0//9IjbiQAAAAi4ioAwAAiwXiWQEAhch0CEiLH0iF23UsuQQAAADo6NL//5BIixVEZQEASIvP6CgAAABIi9i5BAAAAOgf0///SIXbdA5Ii8NIi1wkMEiDxCBfw+j3q///kMzMSIlcJAhXSIPsIEiL+kiF0nRGSIXJdEFIixlIO9p1BUiLx+s2SIk5SIvP6C38//9Ihdt060iLy+is/v//g3sQAHXdSI0Fi1EBAEg72HTRSIvL6JL8///rxzPASItcJDBIg8QgX8PMzMxIhckPhAABAABTSIPsIEiL2UiLSRhIOw04WQEAdAXorbj//0iLSyBIOw0uWQEAdAXom7j//0iLSyhIOw0kWQEAdAXoibj//0iLSzBIOw0aWQEAdAXod7j//0iLSzhIOw0QWQEAdAXoZbj//0iLS0BIOw0GWQEAdAXoU7j//0iLS0hIOw38WAEAdAXoQbj//0iLS2hIOw0KWQEAdAXoL7j//0iLS3BIOw0AWQEAdAXoHbj//0iLS3hIOw32WAEAdAXoC7j//0iLi4AAAABIOw3pWAEAdAXo9rf//0iLi4gAAABIOw3cWAEAdAXo4bf//0iLi5AAAABIOw3PWAEAdAXozLf//0iDxCBbw8zMSIXJdGZTSIPsIEiL2UiLCUg7DRlYAQB0Beimt///SItLCEg7DQ9YAQB0BeiUt///SItLEEg7DQVYAQB0BeiCt///SItLWEg7DTtYAQB0Behwt///SItLYEg7DTFYAQB0Behet///SIPEIFvDSIlcJAhXSIPsIEiNPNFIi9lIO890EUiLC+g6t///SIPDCEg733XvSItcJDBIg8QgX8PMzEiFyQ+E/gAAAEiJXCQISIlsJBBWSIPsIL0HAAAASIvZi9Xopf///0iNSziL1eia////jXUFi9ZIjUtw6Iz///9IjYvQAAAAi9bofv///0iNizABAACNVfvob////0iLi0ABAADou7b//0iLi0gBAADor7b//0iLi1ABAADoo7b//0iNi2ABAACL1eg9////SI2LmAEAAIvV6C////9IjYvQAQAAi9boIf///0iNizACAACL1ugT////SI2LkAIAAI1V++gE////SIuLoAIAAOhQtv//SIuLqAIAAOhEtv//SIuLsAIAAOg4tv//SIuLuAIAAOgstv//SItcJDBIi2wkOEiDxCBew0BVQVRBVUFWQVdIg+xgSI1sJDBIiV1gSIl1aEiJfXBIiwXyTQEASDPFSIlFKESL6kWL+UiL0U2L4EiNTQjoZm///4u9iAAAAIX/dQdIi0UQi3gM952QAAAARYvPTYvEi88b0oNkJCgASINkJCAAg+II/8LoyOj//0xj8IXAdQcz/+nQAAAASYv2SAP2SI1GEEg78EgbyUgjyA+EnQAAAEiB+QAEAAB3MUiNQQ9IO8F3Cki48P///////w9Ig+Dw6PRdAABIK+BIjVwkMEiF23RtxwPMzAAA6xPoerX//0iL2EiFwHQKxwDd3QAASIPDEEiF23RJTIvGM9JIi8vo9mAAAEWLz0SJdCQoTYvESIlcJCC6AQAAAIvP6CLo//+FwHQcTIuNgAAAAESLwEiL00GLzf8VaH8AAIv46wkz2zP/SIXbdBFIjUvwgTnd3QAAdQXoxrT//4B9IAB0C0iLRQiDoKgDAAD9i8dIi00oSDPN6GMQ//9Ii11gSIt1aEiLfXBIjWUwQV9BXkFdQVxdw8yLBSJpAQCQw0iJXCQISIlsJBBIiXQkGFdIg+wgg3wkUABBi/lBi/BIi9pIi+l1C4A6NQ+dwOmJAAAA6F0ZAACFwHUwgDs1jUgBfwp8dEiNQwGF/3UHisHrakgDwYoQgPowdPaE0nXuSDvddFWKQ/8iwetQPQACAAB1IbkBAAAAhf90D+sDSAPZigM8MHT3hMB0BYP+LXW+Msnruj0AAQAAdR+5AQAAAIX/dA/rA0gD2YoDPDB094TAdN2D/i10luvWMsBIi1wkMEiLbCQ4SIt0JEBIg8QgX8NIiVwkCEiJbCQQSIl0JBhXSIPsMEmL+UiL8UiFyXUyuxYAAABIi0QkcEUzyUiJRCQoRTPASINkJCAAM9IzyYlYLMZAMAHo6pP//4vD6aoAAABIhdJ0yTPAxgEARYXAQQ9PwP/ASJhIO9B3B7siAAAA67JIhf90qEmLSQhIjV4BSIvRxgYw6xWKAoTAdAVI/8LrArAwiANI/8NB/8hFhcB/5sYDAHgri0QkaESLTCRgRIsHiUQkIOh1/v//hMB0EusDxgMwSP/LigM8OXT0/sCIA4A+MXUF/0cE6x5Jg8j/Sf/AQYB8MAEAdfVJ/8BIjVYBSIvO6FdiAAAzwEiLXCRASItsJEhIi3QkUEiDxDBfw0iJVCQQU1VWV0FUQVZBV0iB7CACAABEixFMi/pIi/FFhdIPhGAEAACLOoX/D4RWBAAAQf/KjW//he0PhfsAAABEi2IEM+1Bg/wBdSaLWQRMjUQkREiDwQSJLkUzyYlsJEC6zAEAAOjBFgAAi8PpGAQAAEWF0nU9i3kETI1EJESJKUUzyUiDwQSJbCRAuswBAADolhYAADPSi8dB9/SLx4XSiVYEQA+VxTPSQff0iS7p1gMAAEG//////0yL9UiL/UU713Q7TYvMDx+EAAAAAABGi0SWBDPSSMHnIEUD10wLx0nB5iBJi8BJ9/Ez0ovISYvASffxTAPxSIv6RTvXddBFM8mJbCRATI1EJESJLrrMAQAASI1OBOgQFgAASIvPiX4ESMHpIEmLxoXJiU4IQA+Vxf/FiS7pTwMAAEE76g+HRAMAAEWLwklj0kQrxUWLyklj2Eg703xJSIPBBEiNBJ0AAAAATYvfTCvYTCveSI0MkYsBQTkEC3URQf/JSP/KSIPpBEg7033p6xdBi8FBK8BIY9BJY8GLTIYEQTlMlwRzA0H/wEWFwA+E2wIAAEWLTK8EjUf+RYtchwQz7UEPvcFEiZwkcAIAAHQeux8AAABBviAAAAAr2EQr80SJtCRgAgAAhdt0TusPuyAAAACJrCRgAgAARIv1QYvBQYvTQYvO0+qLy9PgRIvKQdPjRAvIRImcJHACAACD/wJ2GI1H/UGLzkGLRIcE0+hEC9hEiZwkcAIAAEWNYP9IiWwkMEyL3UWF5A+IAAIAAEGLxkG//////0iJRCQ4QYvBTImsJBgCAABFjSw8SIlEJCgPH0QAAEU76ncHQotUrgTrAovViZQkeAIAAEGNRf+LTIYEQY1F/kSLXIYESIlMJCCJVCQkhdt0M0iLTCQ4RYvDSItEJCBJ0+iLy0jT4EwLwEHT40GD/QNyF0GNRf1Bi86LRIYE0+hEC9jrBUyLRCQgSItMJCgz0kmLwEj38TPSTIvISYvASPfxRIvCTTvPdhdIuAEAAAD/////SQPB"
"TYvPSA+vwUwDwE07x3c+i5QkcAIAAEyL8YvCSQ+vwWYPH4QAAAAAAEmLyEjB4SBJC8tIO8F2Dkn/yUgrwk0Dxk07x3bjRIu0JGACAABNhckPhMIAAABMi9VEi92F/3RkTIu0JGgCAABEi7wkYAIAAEmDxgQPH0AAQYsGTY12BEkPr8FMA9BDjQQjRYvCi8hJweogi0SGBEmL0kn/wkE7wEwPQ9JBK8BB/8OJRI4ERDvfcsVFi/dEibwkYAIAAEG//////0yLnCRoAgAAi4QkeAIAAEmDwwRJO8JzOESL1YX/dC5Mi8VmkEONBCJB/8KLTIYESI0UhkGLA02NWwRMA8BMA8FEiUIEScHoIEQ713LXSf/JRY1V/0yLXCQwQf/NScHjIEGLwUwD2EGD7AFMiVwkMA+JL/7//0yLrCQYAgAAQf/CQYvKRDsWcwyLwf/BiWyGBDsOcvREiRZFhdJ0Gw8fhAAAAAAAQY1S/0SL0jlslgR1BokWhdJ17UmLw+sCM8BIgcQgAgAAQV9BXkFcX15dW8NAVVNWV0FUQVZBV0iNrCQQ+f//SIHs8AcAAEiLBeNFAQBIM8RIiYXgBgAATIu1UAcAAE2L4UiJTCRQi/JIjUwkcEyJdYhMiU2YRIlEJGTo2TYAAItEJHBBvwEAAACD4B88H3UHxkQkeADrD0iNTCRw6C83AABEiHwkeEiLXCRQvyAAAACLx02JdCQISIXbjU8ND0jBRTPAM9JBiQQkSI1NgOgiNgAASIvDuv8HAABIweg0SLn///////8PAEgjwnUhSIXZdA33RYAAAAABD4TDAAAAQYNkJAQATI0F8K4AAOtgSDvCD4WrAAAASIvDSCPBdQVBi8frKkiF23kWSLkAAAAAAAAIAEg7wXUHuAQAAADrD0iLw0jB6DP30EEjx4PIAkWJfCQEQSvHdERBK8d0NkErx3QoQTvHdVtMjQWqrgAASIuVWAcAAEmLzujLn///hcAPhR8RAADp5RAAAEyNBX+uAADr20yNBW6uAADr0kiLlVgHAABMjQVWrgAASYvO6Jaf//+FwA+F6hAAAEUz/+mtEAAASLj/////////f0iNTCRoSCPYRTPASIlcJFAz0rsfAAgAiVwkbOgINQAARItEJGxIjUwkQIvT6Pc0AADyDxBEJFD/xkG5/wcAAPIPEUQkWEiLVCRYTIvCiXQkYEnB6DS+AgAAAEmLyEkjyUiLwUj32Ei4AAAAAAAAEABIG9tII9hIuP///////w8ASCPQSAPaSPfZG8BFI8FEjSQGRQPg6Io2AADotTUAAPIPLMiJXaSNgQEAAICD4P732BvASMHrICPBiV2oiUQkMIvD99gb0vfaQQPXiVWgQYH8NAQAAA+CGgIAADPAx4VIAwAAAAAQAImFRAMAAIm1QAMAAIXbD4QMAQAARTPAQotEhaRCOYSFRAMAAA+F9gAAAEUDx0Q7xnXlg2QkQABFjZwkzvv//0WLw41C/0GD4x9BwegFi/dJi99BK/OLzkjT40Er3w+9RIWkRIvjQffUdAT/wOsCM8Ar+EKNBAKD+HMPh4EAAABFM/ZEO99BD5fGRAPyRQPwQYP+c3drQY14/0WNVv9EO9d0SEGLwkErwI1I/zvCcwdEi0yFpOsDRTPJO8pzBotUjaTrAjPSQSPUi87T6kQjy0GLy0HT4UEL0UKJVJWkQf/KRDvXdAWLVaDruDPJRYXAdBKDZI2kAEEDz0E7yHXz6wNFM/ZEiXWgRYvnRIm9cAEAAMeFdAEAAAQAAADpHwMAAINkJEAARY2cJM37//9Fi8ONQv9Bg+MfQcHoBYv3SYvfQSvzi85I0+NBK98PvUSFpESL40H31HQE/8DrAjPAK/hCjQQCg/hzD4eBAAAARTP2RDvfQQ+XxkQD8kUD8EGD/nN3a0GNeP9FjVb/RDvXdEhBi8JBK8CNSP87wnMHRItMhaTrA0UzyTvKcwaLVI2k6wIz0kEj1IvO0+pEI8tBi8tB0+FBC9FCiVSVpEH/ykQ713QFi1Wg67gzyUWFwHQSg2SNpABBA89BO8h18+sDRTP2RIl1oEWL50SJvXABAADHhXQBAAACAAAA6TECAABBg/w2D4REAQAAM8DHhUgDAAAAABAAiYVEAwAAibVAAwAAhdsPhCQBAABFM8BCi0SFpEI5hIVEAwAAD4UOAQAARQPHRDvGdeWDZCRAAA+9w3QE/8DrAjPARTP2K/g7/kEPksZBg8v/RAPyQYP+cw+GhwAAAEUz9r42BAAARIl1oEEr9EiNjUQDAACL/jPSwe8FSI0cvQAAAABMi8PorlQAAIPmH0GLx0CKztPgiYQdRAMAAESNZwFFi8RJweACRImlQAMAAESJpXABAABNhcAPhFwBAAC7zAEAAEiNjXQBAABMO8MPhyYBAABIjZVEAwAA6BlYAADpLwEAAEGNRv9BO8MPhG////9Ei9BEjUD/O8JzB0aLTJWk6wNFM8lEO8JzB0KLTIWk6wIzycHpHkKNBI0AAAAAC8hBi8BCiUyVpEU7ww+ELv///4tVoOu699tIG8CDZCRAAIPgBA+9RAWkdAT/wOsCM8BFM/Yr+EE7/0EPksZBg8v/RAPyQYP+c3ZERTP2vjUEAABEiXWgQSv0SI2NRAMAAIv+M9LB7wVIjRy9AAAAAEyLw+ihUwAAg+YfQYvHQIrO0+CJhB1EAwAA6e7+//9BjUb/QTvDdLZEi9BEjUD/O8JzB0aLTJWk6wNFM8lEO8JzB0KLTIWk6wIzycHpH0ONBAkLyEGLwEKJTJWkRTvDD4R5////i1Wg675Mi8Mz0ug1UwAA6JSe///HACIAAADolYj//0SLpXABAACLTCQwuM3MzMyFyQ+I6AQAAPfhi8JIjRUir/7/wegDiUQkUIvIiUQkOIXAD4QmBAAAQbgmAAAAQTvIi8FBD0fAiUQkSP/Ii/gPtoyCEvkBAA+2tIIT+QEAM9JIjRyNAAAAAI0EDkyLw0iNjUQDAACJhUADAADopFIAAEiNDb2u/v9IweYCD7eEuRD5AQBIjZEA8AEASI2NRAMAAEyLxkgDy0iNFILoNFYAAESLjUADAABFO893W4uFRAMAAIXAdQhFM+TpGAEAAEE7xw+ELQEAAEWF5A+EJAEAAEUzwEyL0EUzyUKLjI10AQAAQYvASQ+vykgDyEyLwUKJjI10AQAAScHoIEUDz0U7zHXX6akAAABFO+cPh1QBAACLnXQBAABNi8FJweACRYvhRImNcAEAAE2FwHRAuMwBAABIjY10AQAATDvAdw5IjZVEAwAA6ItVAADrGkyLwDPS6L9RAADoHp3//8cAIgAAAOgfh///RIulcAEAAIXbD4RC////QTvfdHtFheR0dkUzwEyL00UzyUKLjI10AQAAQYvASQ+vykgDyEyLwUKJjI10AQAAScHoIEUDz0U7zHXXRYXAdDiDvXABAABzcyGLhXABAABEiYSFdAEAAESLpXABAABFA+dEiaVwAQAA6xVFM+QywESJpXABAADrCkSLpXABAABBiseEwA+FKwIAAEUz5ESJpXABAABIi3WISIveRYX2D4RCBwAARTPARTPJQotEjaRIjQyAQYvATI0ESEaJRI2kRQPPScHoIEU7znXfRYXAD4QSBwAAg32gcw+D5QYAAItFoESJRIWkRAF9oOn3BgAARTvMSI2VdAEAAEGL3EiNjUQDAABID0PKTI2FRAMAAEEPQtlIiUwkWA+SwIlcJDRIjZV0AQAASQ9D0ITASIlUJEBFD0XMRTPkRTPSRImlEAUAAIXbD4QZAQAAQos0kYX2dSFFO9QPhfwAAABCIbSVFAUAAEWNYgFEiaUQBQAA6eQAAABFM9tFi8JFhckPhMEAAABBi9r320GD+HN0YEGL+IvLRTvEdRKDpL0UBQAAAEGNQAGJhRAFAABBi8BFA8cDwYsUgkGLw0gPr9ZIA9CLhL0UBQAASAPQQY0EGEyL2omUvRQFAABEi6UQBQAAScHrIEE7wXQHSItUJEDrmkWF23RNQYP4cw+Ej/7//0GNQAFBi9BFO8REi8B1DoOklRQFAAAAiYUQBQAAi4SVFAUAAEGLy0gDyImMlRQFAABEi6UQBQAASMHpIESL2YXJdbOLXCQ0QYP4cw+EPv7//0iLTCRYSItUJEBFA9dEO9MPhef+//9Fi8RJweACRImlcAEAAE2FwHRAuMwBAABIjY10AQAATDvAdw5IjZUUBQAA6M1SAADrGkyLwDPS6AFPAADoYJr//8cAIgAAAOhhhP//RIulcAEAAItMJDhIjRX/qv7/K0wkSEG4JgAAAIlMJDgPheT7//+LRCRQi0wkMI0EgAPAK8gPhKv9//+NQf+LhIKo+QEAhcAPhI/9//9BO8cPhJD9//9FheQPhIf9//9FM8BEi9BFM8lCi4yNdAEAAEGLwEkPr8pIA8hMi8FCiYyNdAEAAEnB6CBFA89FO8x110WFwHQqg71wAQAAcw+DOf3//4uFcAEAAESJhIV0AQAARIulcAEAAEUD5+kf/f//RIulcAEAAOka/f//99lMjQU8qv7/9+GJTCRIi8LB6AOJRCRAi9CJRCQ0hcAPhJUDAAC5JgAAADvRi8IPR8Ez0olEJFD/yIv4QQ+2jIAS+QEAQQ+2tIAT+QEASI0cjQAAAACNBA5Mi8NIjY1EAwAAiYVAAwAA6LdNAABIjQ3Qqf7/SMHmAg+3hLkQ+QEASI2RAPABAEiNjUQDAABMi8ZIA8tIjRSC6EdRAABEi41AAwAARTvPd1WLhUQDAACFwHUIRTP26fQAAABBO8cPhAABAABFhfYPhPcAAABFM8BMi9BFM8lCi0yNpEGLwEkPr8pIA8hMi8FCiUyNpEnB6CBFA89FO8513emXAAAARTv3D4fYAAAAi12kTYvBScHgAkWL8USJTaBNhcB0OrjMAQAASI1NpEw7wHcOSI2VRAMAAOitUAAA6xpMi8Az0ujhTAAA6ECY///HACIAAADoQYL//0SLdaCF2w+EVP///0E733RgRYX2dFtFM8BMi9NFM8lCi0yNpEGLwEkPr8pIA8hMi8FCiUyNpEnB6CBFA89FO8513UWFwHQmg32gc3MVi0WgRIlEhaREi3WgRQP3RIl1oOsPRTP2MsBEiXWg6wdEi3WgQYrHhMAPhcUBAABIi3WIg2WgAEiL3umMAgAARTvOSI1VpEWL3kiNjUQDAABID0PKTI2FRAMAAEUPQtlIiU2QD5LARIlcJDhIjVWkSQ9D0ITASIlUJFhFD0XORTP2RTPSRIm1EAUAAEWF2w+EFgEAAEKLNJGF9nUhRTvWD4X5AAAAQiG0lRQFAABFjXIBRIm1EAUAAOnhAAAAM9tFi8JFhckPhMAAAABFi9pB99tBg/hzdGBBi/hBi8tFO8Z1EoOkvRQFAAAAQY1AAYmFEAUAAEGLwEUDxwPBixSCi4S9FAUAAEgPr9ZIA9CLw0gD0EONBANIi9qJlL0UBQAARIu1EAUAAEjB6yBBO8F0B0iLVCRY65qF23RLQYP4cw+E6v7//0GNQAFBi9BFO8ZEi8B1DoOklRQFAAAAiYUQBQAAi4yVFAUAAIvDSAPIiYyVFAUAAESLtRAFAABIwekgi9mFyXW1RItcJDhBg/hzD4Sa/v//SItNkEiLVCRYRQPXRTvTD4Xq/v//RYvGScHgAkSJdaBNhcB0OrjMAQAASI1NpEw7wHcOSI2VFAUAAOhwTgAA6xpMi8Az0uikSgAA6AOW///HACIAAADoBID//0SLdaCLVCQ0TI0Fpab+/ytUJFC5JgAAAIlUJDQPhXj8//+LTCRIi0QkQI0EgAPAK8gPhFL5//+NQf9Bi4SAqPkBAIXAD4T1/f//QTvHD4Q2+f//RYX2D4Qt+f//RTPARIvQRTPJQotMjaRBi8BJD6/KSAPITIvBQolMjaRJweggRQPPRTvOdd1FhcB0IoN9oHMPg6j9//+LRaBEiUSFpESLdaBFA/dEiXWg6dr4//9Ei3Wg6dH4//+DpUADAAAATI2FRAMAAINloABIjU2kRTPJuswBAADoZQIAAEiNlXABAABIjU2g6Cnr//+LfCQwg/gKD4WQAAAAQQP/xgYxSI1eAUWF5A+EjgAAAEUzwEUzyUKLhI10AQAASI0MgEGLwEyNBEhGiYSNdAEAAEUDz0nB6CBFO8x12UWFwHRcg71wAQAAc3MXi4VwAQAARImEhXQBAABEAb1wAQAA6zyDpUADAAAATI2FRAMAAIOlcAEAAABIjY10AQAARTPJuswBAADougEAAOsRhcB1BUEr/+sIBDBIjV4BiAZIi0WYiXgEi0QkYIX/eBA9////f3cJg3wkZAB1AgPHi/hIi4VYBwAASP/ISDvHSA9C+EgD/kAy9kg73w+E8gAAAEG+CQAAAESLTaBFhckPhOMAAABFM8BFM9JCi0SVpEhpyADKmjtBi8BIA8hMi8FCiUyVpEnB6CBFA9dFO9F12kWFwHQ3g32gc3MOi0WgRIlEhaREAX2g6yODpUADAAAATI2FRAMAAINloABIjU2kRTPJuswBAADo6wAAAEiNlXABAABIjU2g6K/p//9Ei9dMi8BEK9NBuQgAAAC4zczMzEH34MHqA4rKwOECjQQRAsBEKsBBjUgwRIvCRTvRdwqA+TB0C0GK9+sGQYvBiAwYg8j/RAPIRDvIdcFIi8dIK8NJO8ZJD0/GSAPYSDvfD4UU////RItNoMYDAEWFyXUFQIT2dANFM/9Ei0QkbEiNTCRki1QkaOiFJAAAgHwkeAB0CkiNTCRw6PgkAABBi8dIi43gBgAASDPM6F73/v9IgcTwBwAAQV9BXkFcX15bXcNIg2QkIABFM8lFM8Az0jPJ6Od8///MzMxIiVwkCEiJdCQQV0iD7CBJi9lJi/BIi/pNhcl1BDPA61ZIhcl1FeiNkv//uxYAAACJGOiNfP//i8PrPEiF9nQSSDv7cg1Mi8NIi9boxEoAAOvLTIvHM9Lo+EYAAEiF9nTFSDv7cwzoTZL//7siAAAA6764FgAAAEiLXCQwSIt0JDhIg8QgX8PMSIPsKOhbKwAAi8hIg8Qo6UQrAAAzwEyL0UiFyXUJSYkAuAEAAADDhdJ1BIgB6+/3woD///91BIgR6+b3wgD4//91CrkBAAAAQbHA6zf3wgAA//91F42CACj//z3/BwAAdkm5AgAAAEGx4OsY98IAAOD/dTeB+v//EAB3L7kDAAAAQbHwTIvZisLB6gYkPwyAQ4gEE0mD6wF17UEK0UGIEkj/wUmL0OmhLQAASYvRSYvI6Z4tAADMzEBTSIPsQEiLRCRwSIvZSI1MJDBIiUQkIOiTLQAASIP4BHcai1QkMLn9/wAAgfr//wAAD0fRSIXbdANmiRNIg8RAW8PMSIlcJBBIiWwkGFdBVEFVQVZBV0iD7DBIizozwE2L4UmL6EyL+kyL8UiFyQ+E5wAAAEiL2U2FwA+EsAAAAEyLrCSAAAAAOAd1CEG4AQAAAOscOEcBdQhBuAIAAADrD4pHAvbYTRvASffYSYPAA02LzEyJbCQgSIvXSI1MJGDo6iwAAEiL0EiD+P90ezPASIXSdGyLTCRggfn//wAAdjtIg/0BdkmBwQAA//9BuADYAACLwYlMJGDB6ApI/81mQQvAZokDuP8DAABmI8hIg8MCuADcAABmC8gzwGaJC0gD+kiDwwJIg+0BD4VY////SSveSYk/SNH7SIvD6YwAAABIi/hmiQPr50mJP0HGRTABQcdFLCoAAADrbkiLrCSAAAAASIvYOAd1CEG4AQAAAOscOEcBdQhBuAIAAADrD4pHAvbYTRvASffYSYPAA02LzEiJbCQgSIvXM8noDywAAEiD+P90GEiFwHSOSIP4BHUDSP/DSAP4SP/DM8DrqMZFMAHHRSwqAAAASIPI/0iLXCRoSItsJHBIg8QwQV9BXkFdQVxfw8zMSIlcJBBXSIPsMINkJCAAuQgAAADor7H//5C7AwAAAIlcJCQ7HRNEAQB0bkhj+0iLBQ9EAQBIiwz4SIXJdQLrVYtBFJDB6A0kAXQZSIsN8kMBAEiLDPnobS4AAIP4/3QE/0QkIEiLBdlDAQBIiwz4SIPBMP8VW2EAAEiLDcRDAQBIiwz56MeX//9IiwW0QwEASIMk+AD/w+uGuQgAAADoebH//4tEJCBIi1wkSEiDxDBfw8zMQFNIg+wgi0EUSIvZwegNkKgBdCiLQRSQwegGqAF0HUiLSQjodJf///CBYxS//v//M8BIiUMISIkDiUMQSIPEIFvDzMxIg+wog/n+dQ3oio7//8cACQAAAOtChcl4LjsNVEcBAHMmSGPJSI0VSEMBAEiLwYPhP0jB6AZIjQzJSIsEwg+2RMg4g+BA6xLoS47//8cACQAAAOhMeP//M8BIg8Qow8xIiVwkCEiJbCQQSIl0JBhXSIPsILpIAAAAjUr46COx//8z9kiL2EiFwHRbSI2oABIAAEg7xXRMSI14MEiNT9BFM8C6oA8AAOhgz///SINP+P9IjU8OgGcN+IvGSIk3x0cIAAAKCsZHDApAiDH/wEj/wYP4BXLzSIPHSEiNR9BIO8V1uEiL8zPJ6GuW//9Ii1wkMEiLxkiLdCRASItsJDhIg8QgX8PMzMxIhcl0SkiJXCQISIl0JBBXSIPsIEiNsQASAABIi9lIi/lIO850EkiLz/8VpV8AAEiDx0hIO/517kiLy+gQlv//SItcJDBIi3QkOEiDxCBfw0iJXCQISIl0JBBIiXwkGEFXSIPsMIvxgfkAIAAAcinoHI3//7sJAAAAiRjoHHf//4vDSItcJEBIi3QkSEiLfCRQSIPEMEFfwzP/jU8H6Cav//+Qi9+LBcFFAQBIiVwkIDvwfDZMjT2xQQEASTk833QC6yLokP7//0mJBN9IhcB1BY14DOsUiwWQRQEAg8BAiQWHRQEASP/D68G5BwAAAOgor///i8frikhj0UyNBWpBAQBIi8KD4j9IwfgGSI0M0kmLBMBIjQzISP8lpV4AAMxIY9FMjQVCQQEASIvCg+I/SMH4BkiNDNJJiwTASI0MyEj/JYVeAADMSIlcJAhIiXQkEEiJfCQYQVZIg+wgSGPZhcl4cjsdAkUBAHNqSIvDTI019kABAIPgP0iL80jB7gZIjTzASYsE9vZE+DgBdEdIg3z4KP90P+h4LAAAg/gBdSeF23QWK9h0CzvYdRu59P///+sMufX////rBbn2////M9L/FRxfAABJiwT2SINM+Cj/M8DrFui1i///xwAJAAAA6IqL//+DIACDyP9Ii1wkMEiLdCQ4SIt8JEBIg8QgQV7DzMxIg+wog/n+dRXoXov//4MgAOh2i///xwAJAAAA606FyXgyOw1ARAEAcypIY8lMjQU0QAEASIvBg+E/SMHoBkiNFMlJiwTA9kTQOAF0B0iLRNAo6xzoE4v//4MgAOgri///xwAJAAAA6Cx1//9Ig8j/SIPEKMPMzMxBVEFVQVZIgexQBAAASIsFvCsBAEgzxEiJhCQQBAAATYvhTYvwTIvpSIXJdRpIhdJ0Fejdiv//xwAWAAAA6N50///pqQMAAE2F9nTmTYXkdOFIg/oCD4KVAwAASImcJEgEAABIiawkQAQAAEiJtCQ4BAAASIm8JDAEAABMibwkKAQAAEyNev9ND6/+TAP5M8lIiUwkIGZmZg8fhAAAAAAAM9JJi8dJK8VJ9/ZIjVgBSIP7CA+HmwAAAE07/XZ1S400LkmL3UiL/kk793cqDx8ASbpwid5elbd1k0iL00iLz0mLxP8V910AAIXASA9P30kD/kk7/3bZTYvGSYvXSTvfdCRJK99mZmYPH4QAAAAAAA+2Ag+2DBOIBBOICkiNUgFJg+gBdepNK/5NO/13lEiLTCQgSIPpAUiJTCQgD4iGAgAATItszDBMi7zMIAIAAOlM////SNHrSQ+v3kqNNCtJunCJ3l6Vt3WTSIvWSYvNSYvE/xVoXQAAhcB+L02LzkyLxkw77nQkZg8fhAAAAAAAQQ+2AEmL0Egr0w+2CogCQYgISf/ASYPpAXXlSbpwid5elbd1k0mL10mLzUmLxP8VHF0AAIXAfjBNi8ZJi9dNO+90JU2LzU0rzw8fgAAAAAAPtgJBD7YMEUGIBBGICkiNUgFJg+gBdehJunCJ3l6Vt3WTSYvXSIvOSYvE/xXPXAAAhcB+M02LxkmL10k793QoTIvOTSvPZmYPH4QAAAAAAA+2AkEPtgwRQYgEEYgKSI1SAUmD6AF16EmL3UmL/2aQSDvzditJA95IO95zI0m6cIneXpW3dZNIi9ZIi8tJi8T/FWpcAACFwH7b6ykPH0AASQPeSTvfdx1JunCJ3l6Vt3WTSIvWSIvLSYvE/xU/XAAAhcB+20iL70kr/kg7/nYdSbpwid5elbd1k0iL1kiLz0mLxP8VF1wAAIXAf9hIO/tyOE2LxkiL13QeTIvLTCvPD7YCQQ+2DBFBiAQRiApIjVIBSYPoAXXoSDv3SIvDSA9FxkiL8OlG////SDv1cyiQSSvuSDvudh9JunCJ3l6Vt3WTSIvWSIvNSYvE/xWvWwAAhcB02+slSSvuSTvtdh1JunCJ3l6Vt3WTSIvWSIvNSYvE/xWIWwAAhcB020mLz0iLxUgry0krxUg7wUiLTCQgfCtMO+1zFUyJbMwwSImszCACAABI/8FIiUwkIEk73w+Dnv3//0yL6+kD/f//STvfcxVIiVzMMEyJvMwgAgAASP/BSIlMJCBMO+0Pg3P9//9Mi/3p2Pz//0iLvCQwBAAASIu0JDgEAABIi6wkQAQAAEiLnCRIBAAATIu8JCgEAABIi4wkEAQAAEgzzOiQ6/7/SIHEUAQAAEFeQV1BXMPMzEiJXCQISIl0JBBXSIPsIEUz0kmL2EyL2k2FyXUxSIXJdTFIhdJ0FOjYhv//uxYAAACJGOjYcP//RIvTSItcJDBBi8JIi3QkOEiDxCBfw0iFyXTUTYXbdM9Nhcl1BUSIEevZSIXbdQVEiBHru0gr2UiL0U2Lw0mL+UmD+f91FIoEE4gCSP/ChMB0sUmD6AF17usuigQTSIv3iAJI/8KEwHSaSYPoAXQGSIPvAXXlTYXASI1G/0gPRMZIhcB1A0SIEk2FwA+Fcv///0mD+f91DkaIVBn/RY1QUOle////RIgR6B+G//+7IgAAAOlC////zEiD7FhIiwXFJgEASDPESIlEJEAzwEyLykiD+CBMi8Fzd8ZEBCAASP/ASIP4IHzwigLrHw+20EjB6gMPtsCD4AcPtkwUIA+rwUn/wYhMFCBBigGEwHXd6x9BD7bBugEAAABBD7bJg+EHSMHoA9PihFQEIHUfSf/ARYoIRYTJddkzwEiLTCRASDPM6ALq/v9Ig8RYw0mLwOvp6N/u/v/MzMxIiVwkCEiJdCQQV0yL0kiNNRuW/v9Bg+IPSIv6SSv6SIvaTIvBD1fbSY1C//MPbw9Ig/gOd3OLhIbcbAEASAPG/+BmD3PZAetgZg9z2QLrWWYPc9kD61JmD3PZBOtLZg9z2QXrRGYPc9kG6z1mD3PZB+s2Zg9z2QjrL2YPc9kJ6yhmD3PZCushZg9z2QvrGmYPc9kM6xNmD3PZDesMZg9z2Q7rBWYPc9kPD1fAQbkPAAAAZg90wWYP18CFwA+EMwEAAA+80E2F0nUGRY1Z8usURTPbi8K5EAAAAEkrykg7wUEPksNBi8ErwkE7wQ+HzwAAAIuMhhhtAQBIA87/4WYPc/kBZg9z2QHptAAAAGYPc/kCZg9z2QLppQAAAGYPc/kDZg9z2QPplgAAAGYPc/kEZg9z2QTphwAAAGYPc/kFZg9z2QXre2YPc/kGZg9z2Qbrb2YPc/kHZg9z2QfrY2YPc/kIZg9z2QjrV2YPc/kJZg9z2QnrS2YPc/kKZg9z2QrrP2YPc/kLZg9z2QvrM2YPc/kMZg9z2QzrJ2YPc/kNZg9z2Q3rG2YPc/kOZg9z2Q7rD2YPc/kPZg9z2Q/rAw9X"
"yUWF2w+F4gAAAPMPb1cQZg9vwmYPdMNmD9fAhcB1NUiL00mLyEiLXCQQSIt0JBhf6Wv9//9NhdJ10EQ4VwEPhKgAAABIi1wkEEiLdCQYX+lM/f//D7zIi8FJK8JIg8AQSIP4EHe5RCvJQYP5D3d5QouMjlhtAQBIA87/4WYPc/oB62VmD3P6AuteZg9z+gPrV2YPc/oE61BmD3P6BetJZg9z+gbrQmYPc/oH6ztmD3P6COs0Zg9z+gnrLWYPc/oK6yZmD3P6C+sfZg9z+gzrGGYPc/oN6xFmD3P6DusKZg9z+g/rAw9X0mYP68pBD7YAhMB0OA8fQAAPH4QAAAAAAA++wGYPbsBmD2DAZg9gwGYPcMAAZg90wWYP18CFwHUaQQ+2QAFJ/8CEwHXUM8BIi1wkEEiLdCQYX8NIi1wkEEmLwEiLdCQYX8MPHwASagEAGWoBACBqAQAnagEALmoBADVqAQA8agEAQ2oBAEpqAQBRagEAWGoBAF9qAQBmagEAbWoBAHRqAQDOagEA3WoBAOxqAQD7agEACmsBABZrAQAiawEALmsBADprAQBGawEAUmsBAF5rAQBqawEAdmsBAIJrAQCOawEADGwBABNsAQAabAEAIWwBAChsAQAvbAEANmwBAD1sAQBEbAEAS2wBAFJsAQBZbAEAYGwBAGdsAQBubAEAdWwBAEUzwOkAAAAASIlcJAhXSIPsQEiL2kiL+UiFyXUU6IqB///HABYAAADoi2v//zPA62BIhdt050g7+3PySYvQSI1MJCDosEP//0iLTCQwSI1T/4N5CAB0JEj/ykg7+ncKD7YC9kQIGQR17kiLy0grykiL04PhAUgr0Uj/yoB8JDgAdAxIi0wkIIOhqAMAAP1Ii8JIi1wkUEiDxEBfw0BVQVRBVUFWQVdIg+xgSI1sJFBIiV1ASIl1SEiJfVBIiwWmIQEASDPFSIlFCEhjfWBJi/FFi+BMi+pIi9mF/34USIvXSYvJ6FAhAAA7x414AXwCi/hEi3V4RYX2dQdIiwNEi3AM952AAAAARIvPTIvGQYvOG9KDZCQoAEiDZCQgAIPiCP/C6Gm8//8z0kxj+IXAD4RzAgAASYvHSAPASI1IEEg7wUgbwEgjwQ+EPQIAAEm48P///////w9IPQAEAAB3MUiNSA9IO8h3A0mLyEiD4fBIi8HokTEAAEgr4UiNXCRQSIXbD4QFAgAAxwPMzAAA6xhIi8joEIn//zPSSIvYSIXAdArHAN3dAABIg8MQSIXbD4TYAQAARIl8JChEi89Mi8ZIiVwkILoBAAAAQYvO6L67//8z0oXAD4SxAQAASIlUJEBFi89IiVQkOEyLw0iJVCQwSYvNiVQkKEiJVCQgQYvU6IvB//8z0khj8IXAD4R7AQAAQbgABAAARYXgdFGLRXCFwA+EbAEAADvwD49dAQAASIlUJEBFi89IiVQkOEyLw0iJVCQwSYvNiUQkKEGL1EiLRWhIiUQkIOgzwf//M9KL8IXAD4UrAQAA6R8BAABIi85IA8lIjUEQSDvISBvJSCPID4TmAAAASTvIdzVIjUEPSDvBdwpIuPD///////8PSIPg8OhgMAAASCvgSI18JFBIhf8PhM0AAADHB8zMAADrFejih///M9JIi/hIhcB0CscA3d0AAEiDxxBIhf8PhKMAAABIiVQkQEWLz0iJVCQ4TIvDSIlUJDBJi82JdCQoQYvUSIl8JCDohMD//zPShcB0XotFcESLzkiJVCQ4TIvHSIlUJDBBi86FwHUWiVQkKEiJVCQg6Oa6//+L8IXAdRrrLolEJChIi0VoSIlEJCDozLr//4vwhcB0G0iNT/CBOd3dAAB1LugBh///6ydIi/pIhf90EUiNT/CBOd3dAAB1Bejmhv//M/brCkiL2ovySIXbdBFIjUvwgTnd3QAAdQXox4b//4vGSItNCEgzzeh14v7/SItdQEiLdUhIi31QSI1lEEFfQV5BXUFcXcPMzMxIiVwkCEiJdCQQV0iD7HBIi/JJi9lIi9FBi/hIjUwkUOgDQP//i4QkwAAAAEiNTCRYiUQkQEyLy4uEJLgAAABEi8eJRCQ4SIvWi4QksAAAAIlEJDBIi4QkqAAAAEiJRCQoi4QkoAAAAIlEJCDoW/z//4B8JGgAdAxIi0wkUIOhqAMAAP1MjVwkcEmLWxBJi3MYSYvjX8PMzEiD7CjoM7X//zPJhMAPlMGLwUiDxCjDzEiD7ChIhcl1Gegeff//xwAWAAAA6B9n//9Ig8j/SIPEKMNMi8Ez0kiLDSI6AQBIg8QoSP8lT1AAAMzMzEiJXCQIV0iD7CBIi9pIi/lIhcl1CkiLyujPhf//6x9Ihdt1B+iHhf//6xFIg/vgdi3ounz//8cADAAAADPASItcJDBIg8QgX8Po1tD//4XAdN9Ii8vo+mj//4XAdNNIiw2vOQEATIvLTIvHM9L/FRFOAABIhcB00evEzMxIiVwkCEiJbCQQSIl0JBhXQVZBV0iD7CBIi+lIhcl0RzPbTI09B43+/7/jAAAAjQQfQbhVAAAAmUiLzSvC0fhIY/BMi/ZNA/ZLi5T3QBQCAOiTZv//hcB0KXkFjX7/6wONXgE7337HM8BIi1wkQEiLbCRISIt0JFBIg8QgQV9BXl/DS2OE90gUAgCFwHjZSD3kAAAAc9FIA8BBi4TH8PkBAOvGzEiJXCQITIlMJCBXSIPsIEmL+UmL2IsK6Bzv//+QSIsDSGMISIvRSIvBSMH4BkyNBXgwAQCD4j9IjRTSSYsEwPZE0DgBdCPo+e///0iLyP8VCE0AADPbhcB1Hf8VbEwAAIvY6El7//+JGOhie///xwAJAAAAg8v/iw/o4u7//4vDSItcJDBIg8QgX8PMiUwkCEiD7DhIY9GD+v51Degve///xwAJAAAA62yFyXhYOxX5MwEAc1BIi8pMjQXtLwEAg+E/SIvCSMH4BkiNDMlJiwTA9kTIOAF0LUiNRCRAiVQkUIlUJFhMjUwkUEiNVCRYSIlEJCBMjUQkIEiNTCRI6P3+///rE+jGev//xwAJAAAA6Mdk//+DyP9Ig8Q4w8zMzEiLxFVWV0FUQVVBVkFXSI1oqUiB7NAAAABIx0X3/v///0iJWAhIiwVAGwEASDPESIlFF0mL8EyJRb9MY/JIi9lIi0V/SIlFp0mLxk2L7knB/QZMiW3HSI0ND4v+/4PgP0yNPMBKi4TpIKQCAEqLRPgoSIlF50WL4U0D4EyJZZ//FadLAACJRbcz/0yLVadBOHoodQxJi8roIFz//0yLVadJi0oYi0kMiU27M8BIiQOJQwhMOWW/D4OPAwAATYvOScH5BkyJTe+L14oGiEWPiX2TQbwBAAAATI0djor+/4H56f0AAA+FewEAAIvXTIv3So0M/T4AAABLA4zLIKQCAEA4OXQO/8JJ/8ZI/8FJg/4FfO1NhfYPjuAAAABLi4TrIKQCAEIPtkz4PkYPvqQZEJkCAEH/xEGLxCvCiUWvSItVn0gr1kxjwEw7wg+PeAIAAEiLz0qNFP0+AAAASwOUyyCkAgCKAohEDf9I/8FI/8JJO858702FwH4aSI1N/0kDzkiL1uiEMQAATItVp0yNHdmJ/v9Ii9dLi4zrIKQCAEgDykKIfPk+SP/CSTvWfOhIiX3PSI1F/0iJRdeLx0GD/AQPlMD/wESL4ESLwEyJVCQgTI1Nz0iNVddIjU2T6Jvn//9Ig/j/D4RgAgAAi0Wv/8hIY8hIA/Hp+wAAAA+2Bk4PvqwYEJkCAEGNTQFMi0WfTCvGSGPBSTvAD4/YAQAASIl9r0iJdd+Lx4P5BA+UwP/ARIvwRIvATIlUJCBMjU2vSI1V30iNTZPoMOf//0iD+P8PhPUBAABJA/VFi+ZMi23H6ZEAAABPi4TrIKQCAEOKTPg99sEEdCFDikT4PohFB4oGiEUIgOH7Q4hM+D1BuAIAAABIjVUH60lED7YOSYtCGEiLCGZCOTxJfTFMjXYBTDt1nw+DcAEAAE2LykG4AgAAAEiL1kiNTZPoE5T//4P4/w+EdQEAAEmL9usbTYvESIvWTYvKSI1Nk+jzk///g/j/D4RVAQAASP/GSIl8JDhIiXwkMMdEJCgFAAAASI1FD0iJRCQgRYvMTI1FkzPSi0236P+z//9Ei/CFwA+EGwEAAEiJfCQgTI1Nl0SLwEiNVQ9Mi2XnSYvM/xXnSAAAhcAPhO4AAACL1itVvwNTCIlTBEQ5dZcPguEAAACAfY8KdT64DQAAAGaJRY9IiXwkIEyNTZdEjUD0SI1Vj0mLzP8VoUgAAIXAD4SoAAAAg32XAQ+CpgAAAP9DCP9DBItTBEg7dZ8Pg5MAAABMi1WnTItN74tNu+kB/f//SIXSfiRJK/ZLi4zrIKQCAEkDzkKKBDZCiET5Pv/HSf/GSGPHSDvCfN8BUwTrVU2FwH4nSIvXTItNx0uLjMsgpAIASAPKigQyQohE+T7/x0j/wkhjx0k7wHzgRAFDBOsjR4hM+D5Li4TrIKQCAEKATPg9BI1CAYlDBOsI/xVjRwAAiQNIi8NIi00XSDPM6NLa/v9Ii5wkEAEAAEiBxNAAAABBX0FeQV1BXF9eXcPMzMxIiVwkCEiJbCQYVldBVrhQFAAA6HwnAABIK+BIiwXSFgEASDPESImEJEAUAABMY9JIi/lJi8JBi+lIwfgGSI0N0CoBAEGD4j9JA+hJi/BIiwTBS40U0kyLdNAoM8BIiQeJRwhMO8Vzb0iNXCRASDv1cySKBkj/xjwKdQn/RwjGAw1I/8OIA0j/w0iNhCQ/FAAASDvYctdIg2QkIABIjUQkQCvYTI1MJDBEi8NIjVQkQEmLzv8VA0cAAIXAdBKLRCQwAUcEO8NyD0g79XKb6wj/FV9GAACJB0iLx0iLjCRAFAAASDPM6MrZ/v9MjZwkUBQAAEmLWyBJi2swSYvjQV5fXsPMzEiJXCQISIlsJBhWV0FWuFAUAADoeCYAAEgr4EiLBc4VAQBIM8RIiYQkQBQAAExj0kiL+UmLwkGL6UjB+AZIjQ3MKQEAQYPiP0kD6EmL8EiLBMFLjRTSTIt00CgzwEiJB4lHCEw7xQ+DggAAAEiNXCRASDv1czEPtwZIg8YCZoP4CnUQg0cIArkNAAAAZokLSIPDAmaJA0iDwwJIjYQkPhQAAEg72HLKSINkJCAASI1EJEBIK9hMjUwkMEjR+0iNVCRAA9tJi85Ei8P/FehFAACFwHQSi0QkMAFHBDvDcg9IO/VyiOsI/xVERQAAiQdIi8dIi4wkQBQAAEgzzOiv2P7/TI2cJFAUAABJi1sgSYtrMEmL40FeX17DzMzMSIlcJAhIiWwkGFZXQVRBVkFXuHAUAADoWCUAAEgr4EiLBa4UAQBIM8RIiYQkYBQAAExj0kiL2UmLwkWL8UjB+AZIjQ2sKAEAQYPiP00D8E2L+EmL+EiLBMFLjRTSTItk0CgzwEiJA007xolDCA+DzgAAAEiNRCRQSTv+cy0Ptw9Ig8cCZoP5CnUMug0AAABmiRBIg8ACZokISIPAAkiNjCT4BgAASDvBcs5Ig2QkOABIjUwkUEiDZCQwAEyNRCRQSCvBx0QkKFUNAABIjYwkAAcAAEjR+EiJTCQgRIvIuen9AAAz0uiir///i+iFwHRJM/aFwHQzSINkJCAASI2UJAAHAACLzkyNTCRARIvFSAPRSYvMRCvG/xV/RAAAhcB0GAN0JEA79XLNi8dBK8eJQwRJO/7pNP////8V1UMAAIkDSIvDSIuMJGAUAABIM8zoQNf+/0yNnCRwFAAASYtbMEmLa0BJi+NBX0FeQVxfXsNIiVwkGEiJVCQQiUwkCFZBVEFVQVZBV0iD7DBJi9lFi+hIY/GD/v51LUHGQTgBQYNhNABBxkEwAUHHQSwJAAAAg8j/SItcJHBIg8QwQV9BXkFdQVxew4XJeA87NSQrAQBzB7gBAAAA6wIzwIXAdTNBxkE4AUGDYTQAQcZBMAFBx0EsCQAAAEiJXCQoSINkJCAARTPJRTPAM9IzyehIW///655Ii8ZMi/5Jwf8GSI0N0SYBAIPgP0yNJMBKiwT5QvZE4DgBdKmLzuhD5f//QYPO/0iNBawmAQBKiwT4QvZE4DgBdRXGQzABx0MsCQAAAMZDOAGDYzQA6xVMi8tFi8VIi1QkaIvO6BUAAABEi/CLzugj5f//QYvG6Sb////MzMxAVVNWV0FUQVVBVkFXSIvsSIPseDP/RYvwTGP5SYvZSIvyRYXAD4TIAgAASIXSdTdBxkE4AUUzwEGJeTQz0kHGQTABM8lBx0EsFgAAAEUzyUiJXCQoSIl8JCDoaVr//4PI/+mOAgAASYvHSI0N8yUBAIPgP02L50nB/AZMiWXoTI0swEqLDOFCikTpOYhFuP7IPAF3CUGLxvfQqAF0kkL2ROk4IHQOM9JBi89EjUIC6FARAABBi89IiX3Q6DDi//9IjRWdJQEAhcAPhBQBAABKiwTiQjh86DgPjQUBAABAOHsodQ9Ii8voqFL//0iNFXElAQBIi0MYSDm4OAEAAHUPSosE4kI4fOg5D4TUAAAASosM4kiNVeBKi0zpKP8V2kEAAIXAD4SyAAAAD75NuIXJD4SDAAAAg+kBdAmD+QEPhTkBAABOjSQ2SIl9wEyL/kk79HNcRIt1xEEPtwcPt8hmiUW46MQQAAAPt024ZjvBdTZBg8YCRIl1xGaD+Qp1HbkNAAAA6KMQAAC5DQAAAGY7wXUUQf/GRIl1xP/HSYPHAk07/HML67H/FddAAACJRcBMi2Xo6boAAABFi85IiVwkIEyLxkiNTcBBi9foCPX///IPEACLeAjpnAAAAEiNFYEkAQBKiwziQjh86Th9Ug++TbiFyXQ2g+kBdB2D+QEPhYAAAABFi85IjU3ATIvGQYvX6D76///ruEWLzkiNTcBMi8ZBi9foRvv//+ukRYvOSI1NwEyLxkGL1+gS+f//65BKi0zpKEyNTcQzwEWLxkghRCQgSIvWSIlFwIlFyP8VqUAAAIXAdQn/FRdAAACJRcCLfcjyDxBFwPIPEUXQSI0V4CMBAEiLRdBIwegghcB1XItF0IXAdCyD+AV1F8ZDMAHHQywJAAAAxkM4AYlDNOms/f//i03QSIvT6IZu///pnP3//0qLBOJC9kToOEB0BYA+GnQfg2M0AMZDMAHHQywcAAAAxkM4Aelz/f//i0XUK8frAjPASIPEeEFfQV5BXUFcX15bXcPMzEBTSIPsIEEPuvATi8JBI8BEi8pIi9mp4Pzw/HQlSIXJdAsz0jPJ6KEPAACJA+hObv//uxYAAACJGOhOWP//i8PrG0GL0EGLyUiF23QJ6HoPAACJA+sF6HEPAAAzwEiDxCBbw8xAU0iD7CBIi9noQgcAAIkD6B8IAACJQwQzwEiDxCBbw0iJXCQQV0iD7CBIi9mLCehYCAAAi0sE6IgJAAAz/0iNTCQwSIl8JDDos////4XAdReLTCQwOQt1D4tMJDQ5SwRAD5XHi8frBbgBAAAASItcJDhIg8QgX8NAU0iD7CCDZCQ4AEiL2YNkJDwASI1MJDjoa////4XAdSRIi0QkOEiNTCQ4g0wkOB9IiQPocP///4XAdQnoQw4AADPA6wW4AQAAAEiDxCBbw0UzwPIPEUQkCEiLVCQISLn/////////f0iLwkgjwUi5AAAAAAAAQENIO9BBD5XASDvBchdIuQAAAAAAAPB/SDvBdn5Ii8rpRRMAAEi5AAAAAAAA8D9IO8FzK0iFwHRiTYXAdBdIuAAAAAAAAACASIlEJAjyDxBEJAjrRvIPEAWNqgAA6zxIi8K5MwAAAEjB6DQqyLgBAAAASNPgSP/ISPfQSCPCSIlEJAjyDxBEJAhNhcB1DUg7wnQI8g9YBU+qAADDzMzMzMzMzMzMzMzMzMxIg+xYZg9/dCQggz3nKQEAAA+F6QIAAGYPKNhmDyjgZg9z0zRmSA9+wGYP+x1fqgAAZg8o6GYPVC0jqgAAZg8vLRuqAAAPhIUCAABmDyjQ8w/m82YPV+1mDy/FD4YvAgAAZg/bFUeqAADyD1wlz6oAAGYPLzVXqwAAD4TYAQAAZg9UJamrAABMi8hIIwUvqgAATCMNOKoAAEnR4UkDwWZID27IZg8vJUWrAAAPgt8AAABIwegsZg/rFZOqAABmD+sNi6oAAEyNDfS7AADyD1zK8kEPWQzBZg8o0WYPKMFMjQ27qwAA8g8QHdOqAADyDxANm6oAAPIPWdryD1nK8g9ZwmYPKODyD1gdo6oAAPIPWA1rqgAA8g9Z4PIPWdryD1nI8g9YHXeqAADyD1jK8g9Z3PIPWMvyDxAt46kAAPIPWQ2bqQAA8g9Z7vIPXOnyQQ8QBMFIjRVWswAA8g8QFMLyDxAlqakAAPIPWebyD1jE8g9Y1fIPWMJmD290JCBIg8RYw2ZmZmZmZg8fhAAAAAAA8g8QFZipAADyD1wFoKkAAPIPWNBmDyjI8g9eyvIPECWcqgAA8g8QLbSqAABmDyjw8g9Z8fIPWMlmDyjR8g9Z0fIPWeLyD1nq8g9YJWCqAADyD1gteKoAAPIPWdHyD1ni8g9Z0vIPWdHyD1nq8g8QFfyoAADyD1jl8g9c5vIPEDXcqAAAZg8o2GYP2x1gqgAA8g9cw/IPWOBmDyjDZg8ozPIPWeLyD1nC8g9ZzvIPWd7yD1jE8g9YwfIPWMNmD290JCBIg8RYw2YP6xXhqAAA8g9cFdmoAADyDxDqZg/bFT2oAABmSA9+0GYPc9U0Zg/6LVupAADzD+b16fH9//9mkHUe8g8QDbanAABEiwXvqQAA6KoQAADrSA8fhAAAAAAA8g8QDbinAABEiwXVqQAA6IwQAADrKmZmDx+EAAAAAABIOwWJpwAAdBdIOwVwpwAAdM5ICwWXpwAAZkgPbsBmkGYPb3QkIEiDxFjDDx9EAABIM8DF4XPQNMTh+X7AxeH7HXunAADF+ubzxfnbLT+nAADF+S8tN6cAAA+EQQIAAMXR7+3F+S/FD4bjAQAAxfnbFWunAADF+1wl86cAAMX5LzV7qAAAD4SOAQAAxfnbDV2nAADF+dsdZacAAMXhc/MBxeHUycTh+X7IxdnbJa+oAADF+S8lZ6gAAA+CsQAAAEjB6CzF6esVtacAAMXx6w2tpwAATI0NFrkAAMXzXMrEwXNZDMFMjQ3lqAAAxfNZwcX7EB35pwAAxfsQLcGnAADE4vGpHdinAADE4vGpLW+nAADyDxDgxOLxqR2ypwAAxftZ4MTi0bnIxOLhuczF81kN3KYAAMX7EC0UpwAAxOLJq+nyQQ8QBMFIjRWSsAAA8g8QFMLF61jVxOLJuQXgpgAAxftYwsX5b3QkIEiDxFjDkMX7EBXopgAAxftcBfCmAADF61jQxfteysX7ECXwpwAAxfsQLQioAADF+1nxxfNYycXzWdHE4umpJcOnAADE4umpLdqnAADF61nRxdtZ4sXrWdLF61nRxdNZ6sXbWOXF21zmxfnbHdanAADF+1zDxdtY4MXbWQ02pgAAxdtZJT6mAADF41kFNqYAAMXjWR0epgAAxftYxMX7WMHF+1jDxflvdCQgSIPEWMPF6esVT6YAAMXrXBVHpgAAxdFz0jTF6dsVqqUAAMX5KMLF0fotzqYAAMX65vXpQP7//w8fRAAAdS7F+xANJqUAAESLBV+nAADoGg4AAMX5b3QkIEiDxFjDZmZmZmZmZg8fhAAAAAAAxfsQDRilAABEiwU1pwAA6OwNAADF+W90JCBIg8RYw5BIOwXppAAAdCdIOwXQpAAAdM5ICwX3pAAAZkgPbshEiwUDpwAA6LYNAADrBA8fQADF+W90JCBIg8RYw8yB4QADAACLwcPMzMxIiXwkEEG6QIAAADPSD65cJAhEi0wkCL8ABAAAQQ+3wWZBI8JBjUrAZjvBdQhBuAAMAADrGWaD+EB1CEG4AAgAAOsLZkE7wkSLwkQPRMdBi8FBugBgAABBuwACAABBI8J0Jz0AIAAAdBk9AEAAAHQNQTvCuQADAAAPRcrrDkGLy+sJuQABAADrAovKQYvRQYvBweoCJQAIAAAj1wvQQYvBI8fB6gJIi3wkEAvQweoCQYvBQSPDQYHhgAEAAAvQweoDQQvRweoDQQvQC9GLwiUA////jQyVAAAAAAvBweAWC8LDzMwPrlwkCItUJAiD4j9Ei8KLwoPgEEHB6AJBg+AIi8pEC8CD4QJBwegCi8KD4AjB4QNEC8CLwoPgBEHR6AvIg+IBA8nB4gREC8FEC8JBi8DB4BhBC8DDzMzMSIlcJBBIiXQkGEiJfCQgi8GL0cHoFkG4AAMAAMHqGEEjwIPiPzP2C9C/AAQAALgADAAAQbsACAAAI8g7z3QfQTvLdBI7yHQGRA+3zusWQbkAgAAA6w5BuUAAAADrBkG5QIAAAIvCuwABAABBugACAABBI8B0JjvDdBpBO8J0DUE7wHUYQbgAYAAA6xRBuABAAADrDEG4ACAAAOsERA+3xg+64gBzB7kAEAAA6wMPt84PuuIBcgRED7feZkELyw+64gJyAw+3/mYLzw+64gNyBEQPt9ZmQQvKD7riBHMHuIAAAADrAw+3xmYLyA+64gVyAw+33kiLdCQYZgvLSItcJBBmRAvBSIt8JCC4wP8AAA+uXCQIZkULwWZEI8CLRCQIJT8A//9BD7fIC8GJRCQID65UJAjDzMzMi9HB6hiD4j+LwoPgAffYi8IbyYPgAoPhIPfYD65cJAgbwIPgEAvIi8KD4AT32BvAg+AIC8iLwoPgCPfYG8CD4AQLyLgAAAAAD7riBA+SwIPiIAvI99obwIPgAgvIi0QkCIPgwIPhPwvBiUQkCA+uVCQIw8xIgyIASIvBw0iDIQBIg8j/xkIwAcdCLCoAAADDQFNVVldBVEFWQVdIg+xASIsFbgQBAEgzxEiJRCQwSIu0JKAAAABMjRX/IAEARTPbSI09P0IAAE2FyUiLwkyL4k0PRdFIhdJBjWsBSA9F+kSL/U0PRfhI99hNG/ZMI/FNhf91DEjHwP7////pTQEAAGZFOVoGdWhED7YPSP/HRYTJeBdNhfZ0A0WJDkWEyUEPlcNJi8PpIwEAAEGKwSTgPMB1BUGwAuseQYrBJPA84HUFQbAD6xBBisEk+DzwD4XvAAAAQbAEQQ+2wLkHAAAAK8iL1dPiQYrYK9VBI9HrKUWKQgRBixJBiloGQY1A/jwCD4e8AAAAQDrdD4KzAAAAQTrYD4OqAAAAD7brSTvvRIvNTQ9Dz+seD7YPSP/HisEkwDyAD4WJAAAAi8KD4T/B4AaL0QvQSIvHSSvESTvBctdMO81zHEEPtsBBKtlmQYlCBA+2w2ZBiUIGQYkS6QP///+NggAo//89/wcAAHZEgfoAABEAczxBD7bAx0QkIIAAAADHRCQkAAgAAMdEJCgAAAEAO1SEGHIaTYX2dANBiRb32kmL0kgbyUgjzeg0/v//6wtIi9ZJi8roL/7//0iLTCQwSDPM6HrG/v9Ig8RAQV9BXkFcX15dW8PMzMxIi8RIiVgQSIlICFdIg+wwSIv6SIvZSIXJdS7GQjABx0IsFgAAAEiJUPBIIUjoRTPJRTPAM9Lo8Ur//4PI/0iLXCRISIPEMF/Di0EUkMHoDCQBdAfoIwsAAOvg6NiA//+QSIvXSIvL6BAAAACL+EiLy+jOgP//i8frxMzMSIvESIlYCEiJcBBXSIPsMEiL+kiL2UiFyXUlSIlQ8EUzyUghSOhFM8DGQjABx0IsFgAAADPS6HVK//+DyP/rVYtBFIPO/8HoDZCoAXQ96BGr//9Ii8uL8Og30v//SIvL6LN+//+LyEiL1+j9CAAAhcB5BYPO/+sTSItLKEiFyXQK6Kpp//9Ig2MoAEiLy+htCgAAi8ZIi1wkQEiLdCRISIPEMF/DzMzMSIlcJAhIiXwkEFVIi+xIg+xgSINlwACDPT4VAQAAxkXQAMZF6ADGRfAAxkX4AHUQDxAFRQMBAMZF6AHz"
"D39F2EiNVcDok/7//4B96AKL+HULSItNwIOhqAMAAP2AffAAdA+LXexIjU3A6GYz//+JWCCAffgAdA+LXfRIjU3A6FEz//+JWCRIi1wkcIvHSIt8JHhIg8RgXcNIiVwkCEiJbCQQSIl0JBhXSIPsMEhj+UmL2YvPQYvwSIvq6H3U//9Ig/j/dRHGQzABx0MsCQAAAEiDyP/rVkSLzkyNRCQgSIvVSIvI/xUqMwAAhcB1Ev8V0DAAAIvISIvT6IZf///r0EiLRCQgSIP4/3TFSIvXTI0FjxQBAIPiP0iLz0jB+QZIjRTSSYsMyIBk0Tj9SItcJEBIi2wkSEiLdCRQSIPEMF/DzMzM6U/////MzMyLBeIcAQDDzDPAOAF0Dkg7wnQJSP/AgDwIAHXyw8zMzGaJTCQISIPsKOj6CAAAhcB0H0yNRCQ4ugEAAABIjUwkMOhSCQAAhcB0Bw+3RCQw6wW4//8AAEiDxCjDzEBTSIPsIOgBCgAAi9joFAoAAEUzyfbDP3RGi9OD4gHB4gREi8JBg8gI9sMERA9EwkGLyIPJBPbDCEEPRMiL0YPKAvbDEA9E0USLykGDyQH2wyBED0TK9sMCdAVBD7rpE0GLwUiDxCBbw8zMzOkDAAAAzMzMSIlcJBBIiXQkGEFUQVZBV0iD7CBEi+KL2UGB5B8DCAPocwkAAESL0ESLyEHB6QNBg+EQQb4AAgAAQYvRg8oIQYXGQQ9E0YvKg8kED7rgCg9DykG5AAgAAIvRg8oCQYXBD0TRQbsAEAAAi8qDyQFBhcMPRMq+AAEAAIvRD7rqE4XGD0TRQb8AYAAAQSPHdCI9ACAAAHQZPQBAAAB0DUE7x3UPgcoAAwAA6wdBC9brAgvWQYHiQIAAAEGD6kB0HUGB6sB/AAB0DEGD+kB1Eg+66hjrDIHKAAAAA+sED7rqGUWLxEH30EQjwkEj3EQLw0Q7wg+EjAEAAEGLyIPhEMHhA4vRQQvWQfbACA9E0YvKD7rpCkH2wAQPRMqL0UEL0UH2wAIPRNGLykELy0H2wAEPRMqL2QveQQ+64BMPQ9lBi8AlAAMAAHQjO8Z0G0E7xnQQiVwkQD0AAwAAdRNBC9/rCg+66w7rBA+66w2JXCRAQYHgAAAAA0GB+AAAAAF0HUGB+AAAAAJ0D0GB+AAAAAN1FQ+66w/rC4PLQOsGgctAgAAAiVwkQIA9zAcBAAB0NvbDQHQxi8vo7gcAAOsyxgW1BwEAAItcJECD47+Ly+jXBwAAvgABAABBvgACAABBvwBgAADrCoPjv4vL6LoHAACLy8HpA4PhEIvRg8oIQYXeD0TRi8qDyQQPuuMKD0PKi9GDygIPuuMLD0PRi8qDyQEPuuMMD0PKi9EPuuoThd4PRNGLw0Ejx3QiPQAgAAB0GT0AQAAAdA1BO8d1D4HKAAMAAOsHQQvW6wIL1oHjQIAAAIPrQHQbgevAfwAAdAuD+0B1Eg+66hjrDIHKAAAAA+sED7rqGYvCSItcJEhIi3QkUEiDxCBBX0FeQVzDzMxIi8RTSIPsUPIPEIQkgAAAAIvZ8g8QjCSIAAAAusD/AACJSMhIi4wkkAAAAPIPEUDg8g8RSOjyDxFY2EyJQNDoiAoAAEiNTCQg6Jqj//+FwHUHi8voIwoAAPIPEEQkQEiDxFBbw8zMzEiJXCQISIl0JBBXSIPsIIvZSIvyg+Mfi/n2wQh0FECE9nkPuQEAAADoswoAAIPj9+tXuQQAAABAhPl0EUgPuuYJcwromAoAAIPj++s8QPbHAXQWSA+65gpzD7kIAAAA6HwKAACD4/7rIED2xwJ0GkgPuuYLcxNA9scQdAq5EAAAAOhaCgAAg+P9QPbHEHQUSA+65gxzDbkgAAAA6EAKAACD4+9Ii3QkODPAhdtIi1wkMA+UwEiDxCBfw8zMSIvEVVNWV0FWSI1oyUiB7OAAAAAPKXDISIsFifsAAEgzxEiJRe+L8kyL8brA/wAAuYAfAABBi/lJi9joaAkAAItNX0iJRCRISIlcJEDyDxBEJEBIi1QkSPIPEUQkQOjh/v//8g8QdXeFwHVAg31/AnURi0W/g+Dj8g8Rda+DyAOJRb9Ei0VfSI1EJEBIiUQkKEiNVCRISI1Fb0SLzkiNTCRQSIlEJCDofAUAAOjrof//hMB0NIX/dDBIi0QkSE2LxvIPEEQkQIvP8g8QXW+LVWdIiUQkMPIPEUQkKPIPEXQkIOj1/f//6xyLz+hoCAAASItMJEi6wP8AAOipCAAA8g8QRCRASItN70gzzOhXvv7/Dyi0JNAAAABIgcTgAAAAQV5fXltdw8xIuAAAAAAAAAgASAvISIlMJAjyDxBEJAjDzMzMzMzMzEBTSIPsEEUzwDPJRIkFAhcBAEWNSAFBi8EPookEJLgAEAAYiUwkCCPIiVwkBIlUJAw7yHUsM8kPAdBIweIgSAvQSIlUJCBIi0QkIESLBcIWAQAkBjwGRQ9EwUSJBbMWAQBEiQWwFgEAM8BIg8QQW8NIg+w4SI0FdbEAAEG5GwAAAEiJRCQg6AUAAABIg8Q4w0iLxEiD7GgPKXDoDyjxQYvRDyjYQYPoAXQqQYP4AXVpRIlA2A9X0vIPEVDQRYvI8g8RQMjHQMAhAAAAx0C4CAAAAOstx0QkQAEAAAAPV8DyDxFEJDhBuQIAAADyDxFcJDDHRCQoIgAAAMdEJCAEAAAASIuMJJAAAADyDxF0JHhMi0QkeOif/f//DyjGDyh0JFBIg8Row8zMSIlcJAhMiUwkIFdIg+wgSYv5SYvYiwroyMv//5BIiwNIYwhMi9FIi1MISIvBSMH4BkyNDSANAQBBg+I/T40E0kmLBMFC9kTAOAF0CejrAAAAi9jrDsZCMAHHQiwJAAAAg8v/iw/oosv//4vDSItcJDBIg8QgX8PMiUwkCEiD7FhMY8FFM8lBg/j+dRjGQjgBRIlKNMZCMAHHQiwJAAAA6Y0AAACFyXhgRDsFqRABAHNXSYvITI0VnQwBAIPhP0mLwEjB+AZIjQzJSYsEwvZEyDgBdDRIjUQkYEiJVCRARIlEJHhIjVQkMESJRCQwTI1MJHhMjUQkOEiJRCQ4SI1MJHDo+v7//+ssxkI4AUUzwESJSjQzycZCMAFIiVQkKMdCLAkAAAAz0kyJTCQg6ItA//+DyP9Ig8RYw8zMzEiJXCQISIl0JBBXSIPsIEhj+UiL8ovP6JjL//9Ig/j/dQQz2+taSIsF7wsBALkCAAAAg/8BdQlAhLjIAAAAdQ07+XUg9oCAAAAAAXQX6GLL//+5AQAAAEiL2OhVy///SDvDdL6Lz+hJy///SIvI/xXoJwAAhcB1qv8VvicAAIvYi8/occr//0iL10yNBYsLAQCD4j9Ii89IwfkGSI0U0kmLDMjGRNE4AIXbdA9Ii9aLy+hGVv//g8j/6wIzwEiLXCQwSIt0JDhIg8QgX8PMzMyDSRj/M8BIiQFIiUEIiUEQSIlBHEiJQSiHQRTDQFNIg+xASIsFIwEBADPbSIP4/nUuSIlcJDBEjUMDiVwkKEiNDX+uAABFM8lEiUQkILoAAABA/xWEJwAASIkF7QABAEiD+P8PlcOLw0iDxEBbw8zMSIPsKEiLDdEAAQBIg/n9dwb/FQUnAABIg8Qow0iLxEiJWAhIiWgQSIlwGFdIg+xASINg2ABJi/hNi8iL8kSLwkiL6UiL0UiLDY8AAQD/FREnAACL2IXAdWr/FZ0mAACD+AZ1X0iLDXEAAQBIg/n9dwb/FaUmAABIg2QkMABIjQ3QrQAAg2QkKABBuAMAAABFM8lEiUQkILoAAABA/xXKJgAASINkJCAATIvPSIvISIkFJwABAESLxkiL1f8VoyYAAIvYSItsJFiLw0iLXCRQSIt0JGBIg8RAX8PMzMzMzMzMzGZmDx+EAAAAAABIg+wID64cJIsEJEiDxAjDiUwkCA+uVCQIww+uXCQIucD///8hTCQID65UJAjDZg8uBUqtAABzFGYPLgVIrQAAdgrySA8tyPJIDyrBw8zMzEiD7EiDZCQwAEiLRCR4SIlEJChIi0QkcEiJRCQg6AYAAABIg8RIw8xIi8RIiVgQSIlwGEiJeCBIiUgIVUiL7EiD7CBIi9pBi/Ez0r8NAADAiVEESItFEIlQCEiLRRCJUAxB9sAQdA1Ii0UQv48AAMCDSAQBQfbAAnQNSItFEL+TAADAg0gEAkH2wAF0DUiLRRC/kQAAwINIBARB9sAEdA1Ii0UQv44AAMCDSAQIQfbACHQNSItFEL+QAADAg0gEEEiLTRBIiwNIwegHweAE99AzQQiD4BAxQQhIi00QSIsDSMHoCcHgA/fQM0EIg+AIMUEISItNEEiLA0jB6ArB4AL30DNBCIPgBDFBCEiLTRBIiwNIwegLA8D30DNBCIPgAjFBCIsDSItNEEjB6Az30DNBCIPgATFBCOjfAgAASIvQqAF0CEiLTRCDSQwQ9sIEdAhIi00Qg0kMCPbCCHQISItFEINIDAT2whB0CEiLRRCDSAwC9sIgdAhIi0UQg0gMAYsDuQBgAABII8F0Pkg9ACAAAHQmSD0AQAAAdA5IO8F1MEiLRRCDCAPrJ0iLRRCDIP5Ii0UQgwgC6xdIi0UQgyD9SItFEIMIAesHSItFEIMg/EiLRRCB5v8PAADB5gWBIB8A/v9Ii0UQCTBIi0UQSIt1OINIIAGDfUAAdDNIi0UQuuH///8hUCBIi0UwiwhIi0UQiUgQSItFEINIYAFIi0UQIVBgSItFEIsOiUhQ60hIi00QQbjj////i0EgQSPAg8gCiUEgSItFMEiLCEiLRRBIiUgQSItFEINIYAFIi1UQi0JgQSPAg8gCiUJgSItFEEiLFkiJUFDo5AAAADPSTI1NEIvPRI1CAf8VSiQAAEiLTRD2QQgQdAVID7ozB/ZBCAh0BUgPujMJ9kEIBHQFSA+6Mwr2QQgCdAVID7ozC/ZBCAF0BUgPujMMiwGD4AN0MIPoAXQfg+gBdA6D+AF1KEiBCwBgAADrH0gPujMNSA+6Kw7rE0gPujMOSA+6Kw3rB0iBI/+f//+DfUAAdAeLQVCJBusHSItBUEiJBkiLXCQ4SIt0JEBIi3wkSEiDxCBdw0iD7CiD6QF0F4PpAXQFg/kBdRjofFH//8cAIgAAAOsL6G9R///HACEAAABIg8Qow0BTSIPsIOhF/P//i9iD4z/oVfz//4vDSIPEIFvDzMzMSIlcJBhIiXQkIFdIg+wgSIvaSIv56Bb8//+L8IlEJDiLy/fRgcl/gP//I8gj+wvPiUwkMIA99fsAAAB0JfbBQHQg6Pn7///rIcYF4PsAAACLTCQwg+G/6OT7//+LdCQ46wiD4b/o1vv//4vGSItcJEBIi3QkSEiDxCBfw0BTSIPsIEiL2eim+///g+M/C8OLyEiDxCBb6aX7///MSIPsKOiL+///g+A/SIPEKMPMzMxIg+woTYtBOEiLykmL0egNAAAAuAEAAABIg8Qow8zMzEBTRYsYSIvaQYPj+EyLyUH2AARMi9F0E0GLQAhNY1AE99hMA9FIY8hMI9FJY8NKixQQSItDEItICEiLQwj2RAEDD3QQD7ZEAQO58P///0gjwUwDyEwzykmLyVvpkLT+/0xjQTxFM8lMA8FMi9JBD7dAFEUPt1gGSIPAGEkDwEWF23Qei1AMTDvScgqLSAgDykw70XIOQf/BSIPAKEU7y3LiM8DDzMzMzMzMzMzMzMzMSIlcJAhXSIPsIEiL2UiNPWxg/v9Ii8/oNAAAAIXAdB9IK99Ii9NIi8/ogv///0iFwHQMi0Ak99DB6B/rAjPASItcJDBIg8QgX8PMzMzMzMy4TVoAAGY5AXUeSGNRPEgD0YE6UEUAAHUPM8C5CwIAAGY5ShgPlMDDM8DDzEiLxEiJWAhIiWgQSIlwGEiJeCBBVkiD7CBNi1E4SIvyTYvwSIvpSYvRSIvOSYv5QYsaSMHjBEkD2kyNQwTokv7//4tFBCRm9ti4AQAAABvS99oD0IVTBHQRTIvPTYvGSIvWSIvN6ErV/v9Ii1wkMEiLbCQ4SIt0JEBIi3wkSEiDxCBBXsPMzMzMzMzMzMzMzMzMzMzMzMzMzMxmZg8fhAAAAAAASIPsEEyJFCRMiVwkCE0z20yNVCQYTCvQTQ9C02VMixwlEAAAAE0703MWZkGB4gDwTY2bAPD//0HGAwBNO9N18EyLFCRMi1wkCEiDxBDDzMxIi8RIiVgISIloEEiJcBhIiXggQVZIg+wgSYtZOEiL8k2L8EiL6UmL0UiLzkmL+UyNQwToqP3//4tFBCRm9ti4AQAAAEUbyUH32UQDyESFSwR0EUyLz02LxkiL1kiLzegk0f7/SItcJDBIi2wkOEiLdCRASIt8JEhIg8QgQV7DzEiJXCQIV0iD7CBJi/hIi9noK9T+//ZDBGZ1DYE7Y3Nt4HUFg/gBdAtIi1wkMEiDxCBfw+jw1/7/SIlYIOjn1/7/SIl4KOjaSP//zMzMzMzMRTPJTIvBhNJ1P0GD4A9Ii9FIg+LwQYvIQYPI/w9XwEHT4GYPdAJmD9fAQSPAdRNIg8IQD1fAZg90AmYP18CFwHTtD7zASAPCw4M9SO4AAAIPja0AAABNi9APtsJBg+APi8jB4QhJg+LwC8gPV9vzQQ9vEmYPbsFBi8jyD3DIAEGDyP9mD2/CQdPgZg9w4QBmD3TDZg901GYP18BmRA/X2kUj2EEjwHUwQQ+9y0kDykWF20wPRclJg8IQ80EPbwpmD2/BZg90y2YP18FmD3TEZkQP19iFwHTQi9D32iPQ/8pBI9MPvcpJA8qF0kwPRclJi8HDQTgQTQ9EyEGAOAB070n/wEH2wA916g+2wmYPbsBmQQ86YwBAcw1MY8lNA8hmQQ86YwBAdMdJg8AQ6+LMzEiLxEiJWAhIiWgQSIlwGEiJeCBBVkiD7CBJi1k4SIvyTYvwSIvpSYvRSIvOSYv5TI1DBOio+///i0UEJGb22LgBAAAARRvJQffZRAPIRIVLBHQRTIvPTYvGSIvWSIvN6KzP/v9Ii1wkMEiLbCQ4SIt0JEBIi3wkSEiDxCBBXsPMzMzMzMzMZmYPH4QAAAAAAP/gzMzMzMzMzMzMzMzMzMzMzMzMzMxmZg8fhAAAAAAA/yViHwAAzMzMzMzMzMzMzMzMzMzMzGZmDx+EAAAAAADMzMzMzMxmZg8fhAAAAAAAV4vCSIv5SYvI86pJi8Ffw0iLwUyLyUyNFRNc/v8PttJJuwEBAQEBAQEBTA+v2mZJD27DSYP4Dw+HgwAAAA8fAEkDyEeLjIKAUgIATQPKQf/hTIlZ8USJWflmRIlZ/USIWf/DTIlZ8kSJWfpmRIlZ/sNmZmZmZmZmDx+EAAAAAABMiVnzRIlZ+0SIWf/DDx8ATIlZ9ESJWfzDTIlZ9WZEiVn9RIhZ/8NMiVn3RIhZ/8NMiVn2ZkSJWf7DTIlZ+MOQZg9swEmD+CB3DPMPfwHzQg9/RAHww4M9q+sAAAMPgt0BAABMOwWm6wAAdhZMOwWl6wAAdw32BXz8AAACD4X+/v//xON9GMABTIvJSYPhH0mD6SBJK8lJK9FNA8FJgfgAAQAAdmVMOwVs6wAAD4fOAAAAZmZmZmZmDx+EAAAAAADF/X8Bxf1/QSDF/X9BQMX9f0Fgxf1/gYAAAADF/X+BoAAAAMX9f4HAAAAAxf1/geAAAABIgcEAAQAASYHoAAEAAEmB+AABAABztk2NSB9Jg+HgTYvZScHrBUeLnJrAUgIATQPaQf/jxKF+f4QJAP///8Shfn+ECSD////EoX5/hAlA////xKF+f4QJYP///8Shfn9ECYDEoX5/RAmgxKF+f0QJwMShfn9EAeDF/n8Axfh3w2ZmZmZmDx+EAAAAAADF/ecBxf3nQSDF/edBQMX950Fgxf3ngYAAAADF/eeBoAAAAMX954HAAAAAxf3ngeAAAABIgcEAAQAASYHoAAEAAEmB+AABAABztk2NSB9Jg+HgTYvZScHrBUeLnJrkUgIATQPaQf/jxKF954QJAP///8ShfeeECSD////EoX3nhAlA////xKF954QJYP///8ShfedECYDEoX3nRAmgxKF950QJwMShfn9EAeDF/n8AD674xfh3w2ZmDx+EAAAAAABMOwXJ6QAAdg32Baj6AAACD4Uq/f//TIvJSYPhD0mD6RBJK8lJK9FNA8FJgfiAAAAAdktmZmZmZg8fhAAAAAAAZg9/AWYPf0EQZg9/QSBmD39BMGYPf0FAZg9/QVBmD39BYGYPf0FwSIHBgAAAAEmB6IAAAABJgfiAAAAAc8JNjUgPSYPh8E2L2UnB6wRHi5yaCFMCAE0D2kH/4/NCD39ECYDzQg9/RAmQ80IPf0QJoPNCD39ECbDzQg9/RAnA80IPf0QJ0PNCD39ECeDzQg9/RAHw8w9/AMPMzMzMzMzMzMzMzMzMzGZmDx+EAAAAAADMzMzMzMxmZg8fhAAAAAAAV1ZIi/lIi/JJi8jzpF5fw0iLwUyNFVZY/v9Jg/gPD4cMAQAAZmZmZg8fhAAAAAAAR4uMgjBTAgBNA8pB/+HDkEyLAotKCEQPt0oMRA+2Ug5MiQCJSAhmRIlIDESIUA7DTIsCD7dKCEQPtkoKTIkAZolICESISArDD7cKZokIw5CLCkQPt0IERA+2SgaJCGZEiUAERIhIBsNMiwKLSghED7dKDEyJAIlICGZEiUgMww+3CkQPtkICZokIRIhAAsOQTIsCi0oIRA+2SgxMiQCJSAhEiEgMw0yLAg+3SghMiQBmiUgIw0yLAg+2SghMiQCISAjDTIsCi0oITIkAiUgIw4sKRA+3QgSJCGZEiUAEw4sKRA+2QgSJCESIQATDSIsKSIkIww+2CogIw4sKiQjDkEmD+CB3F/MPbwrzQg9vVALw8w9/CfNCD39UAfDDTo0MAkg7ykwPRslJO8kPgj8EAACDPWDnAAADD4LiAgAASYH4ACAAAHYWSYH4AAAYAHcN9gUx+AAAAg+Fc/7//8X+bwLEoX5vbALgSYH4AAEAAA+GwwAAAEyLyUmD4R9Jg+kgSSvJSSvRTQPBSYH4AAEAAA+GogAAAEmB+AAAGAAPhz0BAABmZmZmZg8fhAAAAAAAxf5vCsX+b1Igxf5vWkDF/m9iYMX9fwnF/X9RIMX9f1lAxf1/YWDF/m+KgAAAAMX+b5KgAAAAxf5vmsAAAADF/m+i4AAAAMX9f4mAAAAAxf1/kaAAAADF/X+ZwAAAAMX9f6HgAAAASIHBAAEAAEiBwgABAABJgegAAQAASYH4AAEAAA+DeP///02NSB9Jg+HgTYvZScHrBUeLnJpwUwIATQPaQf/jxKF+b4wKAP///8Shfn+MCQD////EoX5vjAog////xKF+f4wJIP///8Shfm+MCkD////EoX5/jAlA////xKF+b4wKYP///8Shfn+MCWD////EoX5vTAqAxKF+f0wJgMShfm9MCqDEoX5/TAmgxKF+b0wKwMShfn9MCcDEoX5/bAHgxf5/AMX4d8NmkMX+bwrF/m9SIMX+b1pAxf5vYmDF/ecJxf3nUSDF/edZQMX952Fgxf5vioAAAADF/m+SoAAAAMX+b5rAAAAAxf5vouAAAADF/eeJgAAAAMX955GgAAAAxf3nmcAAAADF/eeh4AAAAEiBwQABAABIgcIAAQAASYHoAAEAAEmB+AABAAAPg3j///9NjUgfSYPh4E2L2UnB6wVHi5yalFMCAE0D2kH/48Shfm+MCgD////EoX3njAkA////xKF+b4wKIP///8ShfeeMCSD////EoX5vjApA////xKF954wJQP///8Shfm+MCmD////EoX3njAlg////xKF+b0wKgMShfedMCYDEoX5vTAqgxKF950wJoMShfm9MCsDEoX3nTAnAxKF+f2wB4MX+fwAPrvjF+HfDZmZmZmZmZg8fhAAAAAAASYH4AAgAAHYN9gVY9QAAAg+Fmvv///MPbwLzQg9vbALwSYH4gAAAAA+GjgAAAEyLyUmD4Q9Jg+kQSSvJSSvRTQPBSYH4gAAAAHZxDx9EAADzD28K8w9vUhDzD29aIPMPb2IwZg9/CWYPf1EQZg9/WSBmD39hMPMPb0pA8w9vUlDzD29aYPMPb2JwZg9/SUBmD39RUGYPf1lgZg9/YXBIgcGAAAAASIHCgAAAAEmB6IAAAABJgfiAAAAAc5RNjUgPSYPh8E2L2UnB6wRHi5yauFMCAE0D2kH/4/NCD29MCoDzQg9/TAmA80IPb0wKkPNCD39MCZDzQg9vTAqg80IPf0wJoPNCD29MCrDzQg9/TAmw80IPb0wKwPNCD39MCcDzQg9vTArQ80IPf0wJ0PNCD29MCuDzQg9/TAng80IPf2wB8PMPfwDDZg8fhAAAAAAADxASSCvRSQPIDxBEEfBIg+kQSYPoEPbBD3QYTIvJSIPh8A8QyA8QBBFBDxEJTIvBTCvATYvIScHpB3RxDykB6xZmZmZmZmZmDx+EAAAAAAAPKUEQDykJDxBEEfAPEEwR4EiB6YAAAAAPKUFwDylJYA8QRBFQDxBMEUBJ/8kPKUFQDylJQA8QRBEwDxBMESAPKUEwDylJIA8QRBEQDxAMEXWuDylBEEmD4H8PKMFNi8hJwekEdBpmZg8fhAAAAAAADxEBSIPpEA8QBBFJ/8l18EmD4A90Aw8REA8RAcPMzMzMzMzMzMxmZg8fhAAAAAAASCvRSYP4CHIi9sEHdBRmkIoBOgQRdSxI/8FJ/8j2wQd17k2LyEnB6QN1H02FwHQPigE6BBF1DEj/wUn/yHXxSDPAwxvAg9j/w5BJwekCdDdIiwFIOwQRdVtIi0EISDtEEQh1TEiLQRBIO0QREHU9SItBGEg7RBEYdS5Ig8EgSf/Jdc1Jg+AfTYvIScHpA3SbSIsBSDsEEXUbSIPBCEn/yXXuSYPgB+uDSIPBCEiDwQhIg8EISIsMCkgPyEgPyUg7wRvAg9j/w8zMzMzMzMzMzEiNijAAAADptKD+/8zMzMxIjYpQAAAA6aSg/v9AVUiD7CBIi+qKTUBIg8QgXekqr/7/zEBVSIPsIEiL6opNIOgYr/7/kEiDxCBdw8xAVUiD7CBIi+pIg8QgXemJrf7/zEBVSIPsMEiL6kiLAYsQSIlMJCiJVCQgTI0N4qT+/0yLRXCLVWhIi01g6Mqs/v+QSIPEMF3DzEBVSIvqSIsBM8mBOAUAAMAPlMGLwV3DzEBTVVdIg+xASIvqSIlNSOjmyf7/SItNcEiJSHBIi72IAAAASItfCOjOyf7/SIlYYEiLRUhIiwhIi1k46LrJ/v9IiVhoSItNSMZEJDgBSMdEJDAAAAAAx0QkKAAAAABIi4WQAAAASIlEJCBMi89Mi4WAAAAASItVeEiLCejC6v7/6HXJ/v9Ix0BwAAAAAMdFQAEAAADHRUQBAAAAi0VESIPEQF9dW8PMQFNVV0iD7EBIi+pIiU1I6D/J/v9Ii01wSIlIcEiLvYgAAABIi18I6CfJ/v9IiVhgSItFSEiLCEiLWTjoE8n+/0iJWGjoCsn+/4uNqAAAAIlIeEiLTUjGRCQ4AUjHRCQwAAAAAMdEJCgAAAAASIuFkAAAAEiJRCQgTIvPTIuFgAAAAEiLVXhIiwnoFer+/+jAyP7/SMdAcAAAAADHRUABAAAAx0VEAQAAAItFREiDxEBfXVvDzEBTVUiD7ChIi+pIiU0wgH1YAHRsSItFMEiLCEiJTShIi0UogThjc23gdVVIi0Uog3gYBHVLSItFKIF4ICAFkxl0GkiLRSiBeCAhBZMZdA1Ii0UogXggIgWTGXUk6D3I/v9Ii00oSIlIIEiLRTBIi1gI6CjI/v9IiVgo6Bs5//+Qx0UgAAAAAItFIEiDxChdW8PMQFVIg+xASIvq6P7H/v/HQHj+////SIPEQF3DzEBVSIPsIEiL6kyNRSBIi5W4AAAA6O/w/v+QSIPEIF3DzEBTVUiD7ChIi+pIi0046PC//v+DfSAA"
"dUhIi524AAAAgTtjc23gdTmDexgEdTOBeyAgBZMZdBKBeyAhBZMZdAmBeyAiBZMZdRhIi0so6M3C/v+FwHQLsgFIi8voR8L+/5Doacf+/0iLjcAAAABIiUgg6FnH/v9Ii01ASIlIKEiDxChdW8PMQFVIg+wgSIvqTI1NIESLhcgAAABIi5XYAAAA6Nnw/v+QSIPEIF3DzEBTVUiD7ChIi+pIi01A6EK//v+DfSAAdUhIi53YAAAAgTtjc23gdTmDexgEdTOBeyAgBZMZdBKBeyAhBZMZdAmBeyAiBZMZdRhIi0so6B/C/v+FwHQLsgFIi8vomcH+/5Dou8b+/0iLTTBIiUgg6K7G/v9Ii01ISIlIKOihxv7/i43AAAAAiUh4SIPEKF1bw8xAVUiD7CBIi+roJsL+/5BIg8QgXcPMQFVIg+wgSIvq6GzG/v+DeDAAfgjoYcb+//9IMEiDxCBdw8xAVUiD7DBIi+ro7cH+/5BIg8QwXcPMQFVIg+wwSIvq6DPG/v+DeDAAfgjoKMb+//9IMEiDxDBdw8xAVUiD7CBIi+ozyUiDxCBd6UFe///MQFVIg+wgSIvqSItFSIsISIPEIF3pJ17//8xAVUiD7CBIi+pIiU0oSIsBiwiJTSQzwIH5Y3Nt4A+UwIlFIItFIEiDxCBdw8xAVUiD7CBIi+pIi0VYiwhIg8QgXengXf//zEBVSIPsIEiL6rkHAAAASIPEIF3px13//8xAVUiD7CBIi+pIi0VoiwhIg8QgXemtXf//zEBVSIPsIEiL6rkFAAAASIPEIF3plF3//8xAVUiD7CBIi+qAfXAAdAu5AwAAAOh6Xf//kEiDxCBdw8xAVUiD7CBIi+pIi01ISIsJSIPEIF3pJFr//8xAVUiD7CBIi+pIi4WYAAAAiwhIg8QgXek7Xf//zEBVSIPsIEiL6rkEAAAASIPEIF3pIl3//8xAVUiD7CBIi+q5CAAAAEiDxCBd6Qld///MQFVIg+wgSIvqSItFSIsISIPEIF3p863//8xAVUiD7DBIi+qLTWBIg8QwXencrf//zEBVSIPsMEiL6kiLTUBIg8QwXemMWf//zEBVSIPsIEiL6kiLAYE4BQAAwHQMgTgdAADAdAQzwOsFuAEAAABIg8QgXcPMzMzMQFVIg+wgSIvqSIsBM8mBOAUAAMAPlMGLwUiDxCBdw8wAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA+H4CAAAAAAAKfwIAAAAAABh/AgAAAAAALH8CAAAAAABCfwIAAAAAAFJ/AgAAAAAAaH8CAAAAAAB+fwIAAAAAAI5/AgAAAAAAnn8CAAAAAAC4fwIAAAAAAMR/AgAAAAAA3n8CAAAAAADsfwIAAAAAAPx/AgAAAAAADIACAAAAAAAegAIAAAAAADSAAgAAAAAASIACAAAAAABggAIAAAAAAHCAAgAAAAAAxIUCAAAAAAC2hQIAAAAAAKSFAgAAAAAAjoUCAAAAAACChQIAAAAAAG6FAgAAAAAAYIUCAAAAAAA+gQIAAAAAAFKBAgAAAAAAbIECAAAAAACAgQIAAAAAAJyBAgAAAAAAuoECAAAAAADOgQIAAAAAAOqBAgAAAAAABIICAAAAAAAaggIAAAAAADSCAgAAAAAASoICAAAAAABeggIAAAAAAHCCAgAAAAAAfoICAAAAAACSggIAAAAAAKSCAgAAAAAAvIICAAAAAADMggIAAAAAANyCAgAAAAAA9IICAAAAAAAMgwIAAAAAACSDAgAAAAAATIMCAAAAAABYgwIAAAAAAGaDAgAAAAAAdIMCAAAAAAB+gwIAAAAAAIyDAgAAAAAAnoMCAAAAAACsgwIAAAAAALiDAgAAAAAAxIMCAAAAAADUgwIAAAAAAOKDAgAAAAAA7oMCAAAAAAAChAIAAAAAABKEAgAAAAAAJIQCAAAAAAAuhAIAAAAAADqEAgAAAAAARoQCAAAAAABYhAIAAAAAAGqEAgAAAAAAgIQCAAAAAACWhAIAAAAAALCEAgAAAAAAyoQCAAAAAADWhAIAAAAAAOSEAgAAAAAA8oQCAAAAAAD8hAIAAAAAAAyFAgAAAAAAHoUCAAAAAAAwhQIAAAAAAESFAgAAAAAAVIUCAAAAAAAAAAAAAAAAAJqAAgAAAAAA+IACAAAAAADmgAIAAAAAAMqAAgAAAAAAvIACAAAAAACsgAIAAAAAAAAAAAAAAAAAIIECAAAAAAAAAAAAAAAAAHRgAIABAAAAdGAAgAEAAACAowGAAQAAAKCjAYABAAAAoKMBgAEAAAAAAAAAAAAAAKCnAYABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAFA0BgAEAAAAAcgGAAQAAAKCVAYABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADU9wCAAQAAAESZAYABAAAANA4BgAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAoVAKAAQAAACRUAIABAAAAAAAAAAAAAABwmwKAAQAAABCcAoABAAAAKFYCgAEAAACgRgCAAQAAAIBGAIABAAAAAFcCgAEAAACgRgCAAQAAAIBGAIABAAAAYmFkIGFsbG9jYXRpb24AAFhXAoABAAAAoEYAgAEAAACARgCAAQAAAP////////////////////+gVAKAAQAAAKBGAIABAAAAgEYAgAEAAAAgVQKAAQAAAKBGAIABAAAAgEYAgAEAAAD//v/9//7//P/+//3//v/7GRIZCxkSGQQZEhkLGRIZACkAAIABAAAAAAAAAAAAAAAAAAAAAAAAAA8AAAAAAAAAIAWTGQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAApAACAAQAAAAAAAAAAAAAAAAAAAAAAAAAPAAAAAAAAACAFkxkAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAHB0AIABAAAAqFUCgAEAAACgRgCAAQAAAIBGAIABAAAAYmFkIGV4Y2VwdGlvbgAAAAAAAAAAAAAAEM0BgAEAAAAIAAAAAAAAACDNAYABAAAABwAAAAAAAAAozQGAAQAAAAkAAAAAAAAAOM0BgAEAAAAKAAAAAAAAAEjNAYABAAAACgAAAAAAAABYzQGAAQAAAAwAAAAAAAAAaM0BgAEAAAAPAAAAAAAAAHjNAYABAAAACQAAAAAAAACEzQGAAQAAAAYAAAAAAAAAkM0BgAEAAAAJAAAAAAAAAKDNAYABAAAACQAAAAAAAACwzQGAAQAAAAkAAAAAAAAAwM0BgAEAAAAHAAAAAAAAAMjNAYABAAAACgAAAAAAAADYzQGAAQAAAAsAAAAAAAAA6M0BgAEAAAAJAAAAAAAAAPLNAYABAAAAAAAAAAAAAAD0zQGAAQAAAAQAAAAAAAAAAM4BgAEAAAAHAAAAAAAAAAjOAYABAAAAAQAAAAAAAAAMzgGAAQAAAAIAAAAAAAAAEM4BgAEAAAACAAAAAAAAABTOAYABAAAAAQAAAAAAAAAYzgGAAQAAAAIAAAAAAAAAHM4BgAEAAAACAAAAAAAAACDOAYABAAAAAgAAAAAAAAAozgGAAQAAAAgAAAAAAAAANM4BgAEAAAACAAAAAAAAADjOAYABAAAAAQAAAAAAAAA8zgGAAQAAAAIAAAAAAAAAQM4BgAEAAAACAAAAAAAAAETOAYABAAAAAQAAAAAAAABIzgGAAQAAAAEAAAAAAAAATM4BgAEAAAABAAAAAAAAAFDOAYABAAAAAwAAAAAAAABUzgGAAQAAAAEAAAAAAAAAWM4BgAEAAAABAAAAAAAAAFzOAYABAAAAAQAAAAAAAABgzgGAAQAAAAIAAAAAAAAAZM4BgAEAAAABAAAAAAAAAGjOAYABAAAAAgAAAAAAAABszgGAAQAAAAEAAAAAAAAAcM4BgAEAAAACAAAAAAAAAHTOAYABAAAAAQAAAAAAAAB4zgGAAQAAAAEAAAAAAAAAfM4BgAEAAAABAAAAAAAAAIDOAYABAAAAAgAAAAAAAACEzgGAAQAAAAIAAAAAAAAAiM4BgAEAAAACAAAAAAAAAIzOAYABAAAAAgAAAAAAAACQzgGAAQAAAAIAAAAAAAAAlM4BgAEAAAACAAAAAAAAAJjOAYABAAAAAgAAAAAAAACczgGAAQAAAAMAAAAAAAAAoM4BgAEAAAADAAAAAAAAAKTOAYABAAAAAgAAAAAAAACozgGAAQAAAAIAAAAAAAAArM4BgAEAAAACAAAAAAAAALDOAYABAAAACQAAAAAAAADAzgGAAQAAAAkAAAAAAAAA0M4BgAEAAAAHAAAAAAAAANjOAYABAAAACAAAAAAAAADozgGAAQAAABQAAAAAAAAAAM8BgAEAAAAIAAAAAAAAABDPAYABAAAAEgAAAAAAAAAozwGAAQAAABwAAAAAAAAASM8BgAEAAAAdAAAAAAAAAGjPAYABAAAAHAAAAAAAAACIzwGAAQAAAB0AAAAAAAAAqM8BgAEAAAAcAAAAAAAAAMjPAYABAAAAIwAAAAAAAADwzwGAAQAAABoAAAAAAAAAENABgAEAAAAgAAAAAAAAADjQAYABAAAAHwAAAAAAAABY0AGAAQAAACYAAAAAAAAAgNABgAEAAAAaAAAAAAAAAKDQAYABAAAADwAAAAAAAACw0AGAAQAAAAMAAAAAAAAAtNABgAEAAAAFAAAAAAAAAMDQAYABAAAADwAAAAAAAADQ0AGAAQAAACMAAAAAAAAA9NABgAEAAAAGAAAAAAAAAADRAYABAAAACQAAAAAAAAAQ0QGAAQAAAA4AAAAAAAAAINEBgAEAAAAaAAAAAAAAAEDRAYABAAAAHAAAAAAAAABg0QGAAQAAACUAAAAAAAAAiNEBgAEAAAAkAAAAAAAAALDRAYABAAAAJQAAAAAAAADY0QGAAQAAACsAAAAAAAAACNIBgAEAAAAaAAAAAAAAACjSAYABAAAAIAAAAAAAAABQ0gGAAQAAACIAAAAAAAAAeNIBgAEAAAAoAAAAAAAAAKjSAYABAAAAKgAAAAAAAADY0gGAAQAAABsAAAAAAAAA+NIBgAEAAAAMAAAAAAAAAAjTAYABAAAAEQAAAAAAAAAg0wGAAQAAAAsAAAAAAAAA8s0BgAEAAAAAAAAAAAAAADDTAYABAAAAEQAAAAAAAABI0wGAAQAAABsAAAAAAAAAaNMBgAEAAAASAAAAAAAAAIDTAYABAAAAHAAAAAAAAACg0wGAAQAAABkAAAAAAAAA8s0BgAEAAAAAAAAAAAAAADjOAYABAAAAAQAAAAAAAABMzgGAAQAAAAEAAAAAAAAAgM4BgAEAAAACAAAAAAAAAHjOAYABAAAAAQAAAAAAAABYzgGAAQAAAAEAAAAAAAAAAM8BgAEAAAAIAAAAAAAAAMDTAYABAAAAFQAAAAAAAABfX2Jhc2VkKAAAAAAAAAAAX19jZGVjbABfX3N0ZGNhbGwAAAAAAAAAX190aGlzY2FsbAAAAAAAAF9fZmFzdGNhbGwAAAAAAABfX3ZlY3RvcmNhbGwAAAAAX19wcmVzZXJ2ZV9ub25lAF9fY2xyY2FsbAAAAF9fZWFiaQAAAAAAAF9fc3dpZnRfMQAAAAAAAABfX3N3aWZ0XzIAAAAAAAAAX19zd2lmdF8zAAAAAAAAAF9fcHRyNjQAX19yZXN0cmljdAAAAAAAAF9fdW5hbGlnbmVkAAAAAAByZXN0cmljdCgAAAAgbmV3AAAAAAAAAAAgZGVsZXRlAD0AAAA+PgAAPDwAACEAAAA9PQAAIT0AAFtdAAAAAAAAb3BlcmF0b3IAAAAALT4AACoAAAArKwAALS0AAC0AAAArAAAAJgAAAC0+KgAvAAAAJQAAADwAAAA8PQAAPgAAAD49AAAsAAAAKCkAAH4AAABeAAAAfAAAACYmAAB8fAAAKj0AACs9AAAtPQAALz0AACU9AAA+Pj0APDw9ACY9AAB8PQAAXj0AAGB2ZnRhYmxlJwAAAAAAAABgdmJ0YWJsZScAAAAAAAAAYHZjYWxsJwBgdHlwZW9mJwAAAAAAAAAAYGxvY2FsIHN0YXRpYyBndWFyZCcAAAAAYHN0cmluZycAAAAAAAAAAGB2YmFzZSBkZXN0cnVjdG9yJwAAAAAAAGB2ZWN0b3IgZGVsZXRpbmcgZGVzdHJ1Y3RvcicAAAAAYGRlZmF1bHQgY29uc3RydWN0b3IgY2xvc3VyZScAAABgc2NhbGFyIGRlbGV0aW5nIGRlc3RydWN0b3InAAAAAGB2ZWN0b3IgY29uc3RydWN0b3IgaXRlcmF0b3InAAAAYHZlY3RvciBkZXN0cnVjdG9yIGl0ZXJhdG9yJwAAAABgdmVjdG9yIHZiYXNlIGNvbnN0cnVjdG9yIGl0ZXJhdG9yJwAAAAAAYHZpcnR1YWwgZGlzcGxhY2VtZW50IG1hcCcAAAAAAABgZWggdmVjdG9yIGNvbnN0cnVjdG9yIGl0ZXJhdG9yJwAAAAAAAAAAYGVoIHZlY3RvciBkZXN0cnVjdG9yIGl0ZXJhdG9yJwBgZWggdmVjdG9yIHZiYXNlIGNvbnN0cnVjdG9yIGl0ZXJhdG9yJwAAYGNvcHkgY29uc3RydWN0b3IgY2xvc3VyZScAAAAAAABgdWR0IHJldHVybmluZycAYEVIAGBSVFRJAAAAAAAAAGBsb2NhbCB2ZnRhYmxlJwBgbG9jYWwgdmZ0YWJsZSBjb25zdHJ1Y3RvciBjbG9zdXJlJwAgbmV3W10AAAAAAAAgZGVsZXRlW10AAAAAAAAAYG9tbmkgY2FsbHNpZycAAGBwbGFjZW1lbnQgZGVsZXRlIGNsb3N1cmUnAAAAAAAAYHBsYWNlbWVudCBkZWxldGVbXSBjbG9zdXJlJwAAAABgbWFuYWdlZCB2ZWN0b3IgY29uc3RydWN0b3IgaXRlcmF0b3InAAAAYG1hbmFnZWQgdmVjdG9yIGRlc3RydWN0b3IgaXRlcmF0b3InAAAAAGBlaCB2ZWN0b3IgY29weSBjb25zdHJ1Y3RvciBpdGVyYXRvcicAAABgZWggdmVjdG9yIHZiYXNlIGNvcHkgY29uc3RydWN0b3IgaXRlcmF0b3InAAAAAABgZHluYW1pYyBpbml0aWFsaXplciBmb3IgJwAAAAAAAGBkeW5hbWljIGF0ZXhpdCBkZXN0cnVjdG9yIGZvciAnAAAAAAAAAABgdmVjdG9yIGNvcHkgY29uc3RydWN0b3IgaXRlcmF0b3InAAAAAAAAYHZlY3RvciB2YmFzZSBjb3B5IGNvbnN0cnVjdG9yIGl0ZXJhdG9yJwAAAAAAAAAAYG1hbmFnZWQgdmVjdG9yIGNvcHkgY29uc3RydWN0b3IgaXRlcmF0b3InAAAAAAAAYGxvY2FsIHN0YXRpYyB0aHJlYWQgZ3VhcmQnAAAAAABvcGVyYXRvciAiIiAAAAAAb3BlcmF0b3IgY29fYXdhaXQAAAAAAAAAb3BlcmF0b3I8PT4AAAAAACBUeXBlIERlc2NyaXB0b3InAAAAAAAAACBCYXNlIENsYXNzIERlc2NyaXB0b3IgYXQgKAAAAAAAIEJhc2UgQ2xhc3MgQXJyYXknAAAAAAAAIENsYXNzIEhpZXJhcmNoeSBEZXNjcmlwdG9yJwAAAAAgQ29tcGxldGUgT2JqZWN0IExvY2F0b3InAAAAAAAAAGBhbm9ueW1vdXMgbmFtZXNwYWNlJwAAAPDTAYABAAAAMNQBgAEAAABw1AGAAQAAAGEAcABpAC0AbQBzAC0AdwBpAG4ALQBjAG8AcgBlAC0AZgBpAGIAZQByAHMALQBsADEALQAxAC0AMQAAAAAAAABhAHAAaQAtAG0AcwAtAHcAaQBuAC0AYwBvAHIAZQAtAHMAeQBuAGMAaAAtAGwAMQAtADIALQAwAAAAAAAAAAAAawBlAHIAbgBlAGwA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dW1XaW5kb3dzAHsDU2V0V2luZG93RGlzcGxheUFmZmluaXR5AABOAklzV2luZG93VmlzaWJsZQD6AUdldFdpbmRvd1RocmVhZFByb2Nlc3NJZAAAVVNFUjMyLmRsbAAABgBEM0QxMUNyZWF0ZURldmljZQBkM2QxMS5kbGwA9QRSdGxDYXB0dXJlQ29udGV4dAD9BFJ0bExvb2t1cEZ1bmN0aW9uRW50cnkAAAQFUnRsVmlydHVhbFVud2luZAAA5gVVbmhhbmRsZWRFeGNlcHRpb25GaWx0ZXIAAKQFU2V0VW5oYW5kbGVkRXhjZXB0aW9uRmlsdGVyAMQFVGVybWluYXRlUHJvY2VzcwAAqANJc1Byb2Nlc3NvckZlYXR1cmVQcmVzZW50AHAEUXVlcnlQZXJmb3JtYW5jZUNvdW50ZXIANwJHZXRDdXJyZW50VGhyZWFkSWQAAAoDR2V0U3lzdGVtVGltZUFzRmlsZVRpbWUAigNJbml0aWFsaXplU0xpc3RIZWFkAKADSXNEZWJ1Z2dlclByZXNlbnQA8QJHZXRTdGFydHVwSW5mb1cAAwVSdGxVbndpbmRFeAD/BFJ0bFBjVG9GaWxlSGVhZGVyAIcEUmFpc2VFeGNlcHRpb24AAI4DSW50ZXJsb2NrZWRGbHVzaFNMaXN0AGQFU2V0TGFzdEVycm9yAABFAUVuY29kZVBvaW50ZXIASQFFbnRlckNyaXRpY2FsU2VjdGlvbgAA4ANMZWF2ZUNyaXRpY2FsU2VjdGlvbgAAIwFEZWxldGVDcml0aWNhbFNlY3Rpb24AhgNJbml0aWFsaXplQ3JpdGljYWxTZWN0aW9uQW5kU3BpbkNvdW50ANYFVGxzQWxsb2MAANgFVGxzR2V0VmFsdWUA2QVUbHNTZXRWYWx1ZQDXBVRsc0ZyZWUAxQFGcmVlTGlicmFyeQDmA0xvYWRMaWJyYXJ5RXhXAAB4AUV4aXRQcm9jZXNzAHADSGVhcEZyZWUAAGwDSGVhcEFsbG9jAPMCR2V0U3RkSGFuZGxlAABqAkdldEZpbGVUeXBlAI8BRmluZENsb3NlAJUBRmluZEZpcnN0RmlsZUV4VwAApgFGaW5kTmV4dEZpbGVXAK4DSXNWYWxpZENvZGVQYWdlAMwBR2V0QUNQAAC2AkdldE9FTUNQAADbAUdldENQSW5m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"
"eKyArIiskKyYrKCsqKywrLiswKzIrNCs2KzgrOis8Kz4rACtCK0AAADgAQBcAAAA4KjoqPCo+KgAqQipEKkYqSCpKKkwqTipQKlIqVCpWKm4qcCpyKnQqSCqKKowqjiqQKpIqlCqWKpgqmiqcKp4qoCqiKqQqpiqoKqoqrCquKrAqgAAAPABAMwAAAD4qQiqGKooqjiqSKpYqmiqeKqIqpiqqKq4qsiq2KroqviqCKsYqyirOKtIq1iraKt4q4irmKuoq7iryKvYq+ir+KsIrBisKKw4rEisWKxorHisiKyYrKisuKzIrNis6Kz4rAitGK0orTitSK1YrWiteK2IrZitqK24rcit2K3orfitCK4YriiuOK5IrliuaK54roiumK6orriuyK7Yruiu+K4IrxivKK84r0ivWK9or3iviK+Yr6ivuK/Ir9iv6K/4rwAAAAACABABAAAIoBigKKA4oEigWKBooHigiKCYoKiguKDIoNig6KD4oAihGKEooTihSKFYoWiheKGIoZihqKG4ocih2KHoofihCKIYoiiiOKJIoliiaKJ4ooiimKKooriiyKLYouii+KIIoxijKKM4o0ijWKNoo3ijiKOYo6ijuKPIo9ij6KP4owikGKQopDikSKRYpGikeKSIpJikqKS4pMik2KTopPikCKUYpSilOKVIpVilaKV4pYilmKWopbilyKXYpeil+KUIphimKKY4pkimWKZopnimiKaYpqimuKbIptim6Kb4pginGKcopzinSKdYp2ineKeIp5inqKe4p8in2Kfop/inCKgYqCioAAAAEAIAgAEAAECkUKRgpHCkgKSQpKCksKTApNCk4KTwpAClEKUgpTClQKVQpWClcKWApZCloKWwpcCl0KXgpfClAKYQpiCmMKZAplCmYKZwpoCmkKagprCmwKbQpuCm8KYApxCnIKcwp0CnUKdgp3CngKeQp6CnsKfAp9Cn4KfwpwCoEKggqDCoQKhQqGCocKiAqJCooKiwqMCo0KjgqPCoAKkQqSCpMKlAqVCpYKlwqYCpkKmgqbCpwKnQqeCp8KkAqhCqIKowqkCqUKpgqnCqgKqQqqCqsKrAqtCq4KrwqgCrEKsgqzCrQKtQq2CrcKuAq5CroKuwq8Cr0Kvgq/CrAKwQrCCsMKxArFCsYKxwrICskKygrLCswKzQrOCs8KwArRCtIK0wrUCtUK1grXCtgK2QraCtsK3ArdCt4K3wrQCuEK4grjCuQK5QrmCucK6ArpCuoK6wrsCu0K7grvCuAK8QryCvMK9Ar1CvYK9wr4CvkK+gr7CvwK/Qr+Cv8K8AIAIAWAAAAACgEKAgoDCgQKBQoGCgcKCAoJCgoKCwoMCg0KDgoPCgAKEQoSChMKFAoVChYKFwoYChkKGgobChwKHQoeCh8KEAohCiIKIwokCiUKJgonCiAEACACQAAABQrliuYK5ornCueK7Arsiu0K7YruCu6K7wrgAAAFACACQAAABYoXCheKEAohiiIKIoojCiOKIApAikEKQYpAAAAJACAFQAAACgoOigCKEooUihaKGYobChuKHAofihAKJwqHiogKiIqJComKigqKiosKi4qMio0KjYqOCo6KjwqPioAKlIqnCqmKrAquiqEKtAqwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
;

inline int Base64Value(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

inline bool DecodeImage(std::vector<uint8_t>& image) {
    image.clear();
    if constexpr (std::size(kImageBase64) <= 1) return false;
    image.reserve(std::size(kImageBase64) * 3 / 4);

    uint32_t accumulator = 0;
    int bits = 0;
    for (const char* cursor = kImageBase64; *cursor; ++cursor) {
        if (*cursor == '=') break;
        const int value = Base64Value(*cursor);
        if (value < 0) continue;
        accumulator = (accumulator << 6) | static_cast<uint32_t>(value);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            image.push_back(static_cast<uint8_t>((accumulator >> bits) & 0xFF));
        }
    }
    return !image.empty();
}

inline bool IsElevated() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;

    TOKEN_ELEVATION elevation{};
    DWORD returned = 0;
    const bool ok = GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation),
                                        &returned) != FALSE;
    CloseHandle(token);
    return ok && elevation.TokenIsElevated != 0;
}

inline void EnableDebugPrivilege() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
        return;
    }

    LUID luid{};
    if (LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege", &luid)) {
        TOKEN_PRIVILEGES privileges{};
        privileges.PrivilegeCount = 1;
        privileges.Privileges[0].Luid = luid;
        privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(token, FALSE, &privileges, sizeof(privileges), nullptr, nullptr);
    }

    CloseHandle(token);
}

struct ProcessEntry {
    DWORD pid = 0;
    std::wstring name;
};

inline std::vector<ProcessEntry> ListProcesses() {
    std::vector<ProcessEntry> result;

    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return result;

    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    for (BOOL ok = Process32FirstW(snapshot, &entry); ok; ok = Process32NextW(snapshot, &entry)) {
        result.push_back({entry.th32ProcessID, entry.szExeFile});
    }

    CloseHandle(snapshot);
    return result;
}

inline std::vector<DWORD> FindImage(const wchar_t* image) {
    std::vector<DWORD> result;
    if (!image || !*image) return result;

    for (const auto& entry : ListProcesses()) {
        if (_wcsicmp(entry.name.c_str(), image) == 0) result.push_back(entry.pid);
    }

    return result;
}

inline bool AnyCaptureProcessRunning() {
    for (const wchar_t* image : kCaptureProcesses) {
        if (!FindImage(image).empty()) return true;
    }
    return false;
}

inline bool Alive(DWORD pid) {
    if (!pid) return false;

    HANDLE process = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!process) return false;

    const DWORD wait = WaitForSingleObject(process, 0);
    CloseHandle(process);
    return wait == WAIT_TIMEOUT;
}

inline DWORD OpenAccess() {
    return PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION |
           PROCESS_VM_WRITE | PROCESS_VM_READ;
}

inline bool HasSession(DWORD pid) {
    State& state = GetState();
    Guard guard(state.lock);
    for (const auto& session : state.sessions) {
        if (session.pid == pid) return true;
    }
    return false;
}

inline bool GetSession(DWORD pid, Session& out) {
    State& state = GetState();
    Guard guard(state.lock);
    for (const auto& session : state.sessions) {
        if (session.pid == pid) {
            out = session;
            return true;
        }
    }
    return false;
}

inline void AddSession(const Session& session) {
    State& state = GetState();
    Guard guard(state.lock);
    state.sessions.push_back(session);
}

inline void MarkSession(DWORD pid, bool active) {
    State& state = GetState();
    Guard guard(state.lock);
    for (auto& session : state.sessions) {
        if (session.pid == pid) {
            session.active = active;
            return;
        }
    }
}

// Turns one already-mapped session on or off. The image stays where it is, so
// a toggle costs two exports instead of a full map per process.
inline bool SetSessionActive(DWORD pid, bool active) {
    Session session;
    if (!GetSession(pid, session)) return false;
    if (session.active == active) return true;

    State& state = GetState();
    HANDLE process = OpenProcess(OpenAccess(), FALSE, pid);
    if (!process) return false;

    uint64_t result = 0;
    const bool ok =
        session.capture
            ? mm::CallExport(process, session.base, "NvspHookSetEnabled",
                             active ? 1 : 0, 0, 0, &result)
            : mm::CallExport(process, session.base, "NvspApply",
                             active ? static_cast<uint64_t>(state.mode) : 0, 0, 0, &result);
    CloseHandle(process);

    if (ok) MarkSession(pid, active);
    return ok;
}

inline void PruneSessions() {
    State& state = GetState();
    Guard guard(state.lock);
    for (size_t i = 0; i < state.sessions.size();) {
        if (Alive(state.sessions[i].pid)) {
            ++i;
        } else {
            state.sessions.erase(state.sessions.begin() + static_cast<ptrdiff_t>(i));
        }
    }
}

// --- window affinity -------------------------------------------------------

inline void TrackWindow(HWND window) {
    State& state = GetState();
    Guard guard(state.lock);
    for (HWND existing : state.windows) {
        if (existing == window) return;
    }
    state.windows.push_back(window);
}

inline void RestoreWindows() {
    std::vector<HWND> windows;
    {
        State& state = GetState();
        Guard guard(state.lock);
        windows.swap(state.windows);
    }

    for (HWND window : windows) {
        if (IsWindow(window)) SetWindowDisplayAffinity(window, WDA_NONE);
    }
}

struct SelfApply {
    DWORD pid = 0;
    DWORD affinity = WDA_NONE;
    int applied = 0;
};

inline BOOL CALLBACK ApplyWindow(HWND window, LPARAM parameter) {
    auto* context = reinterpret_cast<SelfApply*>(parameter);

    DWORD pid = 0;
    GetWindowThreadProcessId(window, &pid);
    if (pid != context->pid || !IsWindowVisible(window)) return TRUE;

    if (SetWindowDisplayAffinity(window, context->affinity)) {
        TrackWindow(window);
        ++context->applied;
    }
    return TRUE;
}

inline int ApplySelf(int mode) {
    if (mode == 0) {
        RestoreWindows();
        return 0;
    }

    SelfApply context;
    context.pid = GetCurrentProcessId();
    context.affinity = mode == 1 ? WDA_MONITOR : WDA_EXCLUDEFROMCAPTURE;
    EnumWindows(ApplyWindow, reinterpret_cast<LPARAM>(&context));
    return context.applied;
}

// --- injection -------------------------------------------------------------

inline bool Inject(DWORD pid, bool capture, int mode) {
    State& state = GetState();

    HANDLE process = OpenProcess(OpenAccess(), FALSE, pid);
    if (!process) {
        SetError(L"OpenProcess(%lu) failed (%lu)", pid, GetLastError());
        return false;
    }

    const mm::Status mapped = mm::MapImage(process, state.image.data(), state.image.size());
    if (!mapped.ok) {
        SetError(L"map into %lu failed at %hs (error %lu)", pid, mm::StageName(mapped.stage),
                 mapped.error);
        CloseHandle(process);
        return false;
    }

    uint64_t result = 0;
    const char* name = capture ? "NvspHookInstall" : "NvspApply";
    const uint64_t argument = capture ? 0 : static_cast<uint64_t>(mode);
    const bool called = mm::CallExport(process, mapped.module.base, name, argument, 0, 0, &result);
    if (!called) {
        SetError(L"%hs in %lu failed (%lu)", name, pid, GetLastError());
        mm::Unmap(process, mapped.module);
        CloseHandle(process);
        return false;
    }

    Session session;
    session.pid = pid;
    session.base = mapped.module.base;
    session.entry_rva = mapped.module.entry_rva;
    session.exception_rva = mapped.module.exception_rva;
    session.exception_size = mapped.module.exception_size;
    session.exception_registered = mapped.module.exception_registered;
    session.capture = capture;
    session.status = capture ? result : 0;
    AddSession(session);

    CloseHandle(process);
    return true;
}

inline void Eject(const Session& session) {
    HANDLE process = OpenProcess(OpenAccess(), FALSE, session.pid);
    if (!process) return;

    if (!session.capture) {
        uint64_t ignored = 0;
        mm::CallExport(process, session.base, "NvspApply", 0, 0, 0, &ignored);
    }

    mm::Module module;
    module.base = session.base;
    module.entry_rva = session.entry_rva;
    module.exception_rva = session.exception_rva;
    module.exception_size = session.exception_size;
    module.exception_registered = session.exception_registered;
    mm::Unmap(process, module);

    CloseHandle(process);
}

inline void EjectAll() {
    RestoreWindows();

    std::vector<Session> sessions;
    {
        State& state = GetState();
        Guard guard(state.lock);
        sessions.swap(state.sessions);
    }

    for (const Session& session : sessions) Eject(session);
}

// Toggle-off path. The sessions stay mapped and the processes keep the image;
// only the patches and the affinity are lifted, so toggling back on is two
// exports, not a fresh injection into every NVIDIA process.
inline void StandDownAll() {
    RestoreWindows();

    std::vector<Session> sessions;
    {
        State& state = GetState();
        Guard guard(state.lock);
        sessions = state.sessions;
    }

    for (const Session& session : sessions) {
        if (session.active) SetSessionActive(session.pid, false);
    }
}

// Applies the window half synchronously so a hotkey toggle never waits for the
// worker to finish a sync pass. The capture half is toggled by the worker.
inline bool ApplyPayloadNow(bool active) {
    State& state = GetState();

    if (state.self) {
        ApplySelf(active ? state.mode : 0);
        return true;
    }

    std::vector<DWORD> pids;
    if (state.target_pid) {
        pids.push_back(state.target_pid);
    } else if (!state.target_image.empty()) {
        pids = FindImage(state.target_image.c_str());
    }

    for (DWORD pid : pids) SetSessionActive(pid, active);
    return true;
}

inline void Sync() {
    State& state = GetState();
    if (!InterlockedCompareExchange(&state.enabled, 0, 0)) return;

    PruneSessions();

    if (state.self) {
        ApplySelf(state.mode);
    } else {
        std::vector<DWORD> pids;
        if (state.target_pid) {
            pids.push_back(state.target_pid);
        } else if (!state.target_image.empty()) {
            pids = FindImage(state.target_image.c_str());
        }

        for (DWORD pid : pids) {
            Session session;
            if (!GetSession(pid, session)) {
                Inject(pid, false, state.mode);
                continue;
            }

            // Windows created after the last tick need the affinity again.
            // A zero result only means the target has no top-level window yet;
            // it is not an error. A failed call is.
            HANDLE process = OpenProcess(OpenAccess(), FALSE, pid);
            if (!process) continue;
            uint64_t result = 0;
            if (!mm::CallExport(process, session.base, "NvspApply",
                                static_cast<uint64_t>(state.mode), 0, 0, &result)) {
                SetError(L"NvspApply in %lu failed (%lu)", pid, GetLastError());
            }
            CloseHandle(process);
        }
    }

    if (state.capture_hook) {
        for (const wchar_t* image : kCaptureProcesses) {
            for (DWORD pid : FindImage(image)) {
                if (pid == GetCurrentProcessId()) continue;

                Session session;
                if (GetSession(pid, session)) {
                    // Mapped while the feature was off: turn it back on in
                    // place instead of mapping the image a second time.
                    if (!session.active) SetSessionActive(pid, true);
                    continue;
                }
                Inject(pid, true, 0);
            }
        }
    }
}

inline DWORD WINAPI Worker(LPVOID) {
    State& state = GetState();
    const HANDLE events[2] = {state.stop_event, state.wake_event};

    for (;;) {
        if (WaitForSingleObject(state.stop_event, 0) == WAIT_OBJECT_0) break;

        if (InterlockedCompareExchange(&state.enabled, 0, 0)) {
            InterlockedExchange(&state.ejected, 0);
            Sync();
        } else if (!InterlockedCompareExchange(&state.ejected, 1, 0)) {
            StandDownAll();
        }

        WaitForMultipleObjects(2, events, FALSE, state.interval);
        if (WaitForSingleObject(state.stop_event, 0) == WAIT_OBJECT_0) break;
    }

    EjectAll();
    return 0;
}

}  // namespace detail

inline bool Start(const Config& config);

inline bool Start(const wchar_t* target = nullptr) {
    Config config;
    config.target = target;
    return Start(config);
}

inline bool Start(const Config& config) {
    using namespace detail;

    State& state = GetState();
    Guard guard(state.lock);
    if (state.running || state.starting) return true;
    state.starting = true;

    std::vector<uint8_t> image;
    if (!DecodeImage(image)) {
        state.starting = false;
        SetError(L"embedded image is empty or corrupt");
        return false;
    }

    if (config.capture_hook && !IsElevated() && AnyCaptureProcessRunning()) {
        state.starting = false;
        SetError(L"administrator rights are required to patch NVIDIA's capture processes");
        return false;
    }

    EnableDebugPrivilege();

    const std::wstring own = OwnImageName();
    const bool self = (config.pid == 0 && (!config.target || !config.target[0])) ||
                      (config.pid != 0 && config.pid == GetCurrentProcessId()) ||
                      (config.pid == 0 && config.target && _wcsicmp(config.target, own.c_str()) == 0);

    state.image.swap(image);
    state.mode = (config.mode == 0 || config.mode == 1) ? config.mode : 2;
    state.capture_hook = config.capture_hook;
    state.self = self;
    state.target_image = self ? std::wstring() : std::wstring(config.target ? config.target : L"");
    state.target_pid = (config.pid != 0 && config.pid != GetCurrentProcessId()) ? config.pid : 0;
    state.interval = config.sync_interval_ms ? config.sync_interval_ms : 2000;
    state.error.clear();
    state.sessions.clear();
    state.windows.clear();
    InterlockedExchange(&state.enabled, 1);
    InterlockedExchange(&state.ejected, 0);

    state.stop_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    state.wake_event = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    state.worker = CreateThread(nullptr, 0, &Worker, nullptr, 0, nullptr);

    if (!state.stop_event || !state.wake_event || !state.worker) {
        SetError(L"CreateThread/CreateEvent failed (%lu)", GetLastError());
        if (state.worker) CloseHandle(state.worker);
        if (state.stop_event) CloseHandle(state.stop_event);
        if (state.wake_event) CloseHandle(state.wake_event);
        state.worker = nullptr;
        state.stop_event = nullptr;
        state.wake_event = nullptr;
        state.starting = false;
        return false;
    }

    state.starting = false;
    state.running = true;
    return true;
}

inline void Stop() {
    using namespace detail;

    State& state = GetState();
    if (!state.running) return;

    if (state.stop_event) SetEvent(state.stop_event);
    if (state.wake_event) SetEvent(state.wake_event);

    if (state.worker) {
        WaitForSingleObject(state.worker, 20000);
        CloseHandle(state.worker);
        state.worker = nullptr;
    }

    if (state.stop_event) {
        CloseHandle(state.stop_event);
        state.stop_event = nullptr;
    }
    if (state.wake_event) {
        CloseHandle(state.wake_event);
        state.wake_event = nullptr;
    }

    Guard guard(state.lock);
    state.running = false;
    InterlockedExchange(&state.enabled, 0);
    state.sessions.clear();
    state.windows.clear();
    std::vector<uint8_t>().swap(state.image);
}

inline bool SetEnabled(bool enabled) {
    using namespace detail;

    State& state = GetState();
    if (!state.running) return false;

    const bool on = enabled != 0;
    InterlockedExchange(&state.enabled, on ? 1 : 0);
    ApplyPayloadNow(on);
    if (state.wake_event) SetEvent(state.wake_event);
    return true;
}

inline bool Toggle() {
    using namespace detail;

    State& state = GetState();
    if (!state.running) return false;

    const LONG next = InterlockedCompareExchange(&state.enabled, 0, 0) ? 0 : 1;
    InterlockedExchange(&state.enabled, next);
    if (state.wake_event) SetEvent(state.wake_event);
    return next != 0;
}

inline bool IsEnabled() {
    using namespace detail;

    State& state = GetState();
    return state.running && InterlockedCompareExchange(&state.enabled, 0, 0) != 0;
}

inline Info GetInfo() {
    using namespace detail;

    State& state = GetState();
    Info info;

    Guard guard(state.lock);
    info.running = state.running;
    info.enabled = InterlockedCompareExchange(&state.enabled, 0, 0) != 0;
    info.windows = static_cast<int>(state.windows.size());
    for (const auto& session : state.sessions) {
        if (session.capture) {
            ++info.capture_processes;
            if (session.status != 0 && session.status != static_cast<uint64_t>(-1)) {
                ++info.capture_hooked;
            }
        } else {
            ++info.target_processes;
        }
    }
    return info;
}

inline const wchar_t* LastError() {
    using namespace detail;

    State& state = GetState();
    static thread_local std::wstring copy;
    {
        Guard guard(state.lock);
        copy = state.error;
    }
    return copy.c_str();
}

}  // namespace nvsp
