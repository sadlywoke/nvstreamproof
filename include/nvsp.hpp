// ============================================================================
// nvsp - streamproof overlay support for x64 Windows.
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
"TVqQAAMAAAAEAAAA//8AALgAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAEAAA4fug4AtAnNIbgBTM0hVGhpcyBwcm9ncmFtIGNhbm5vdCBiZSBydW4gaW4gRE9TIG1vZGUuDQ0KJAAAAAAAAAB39m+MM5cB3zOXAd8zlwHfeO8C3jSXAd947wTetJcB33jvBd45lwHftB4C3jqXAd+0HgXeI5cB37QeBN4WlwHfeO8A3jSXAd8zlwDfQZcB360eCN4wlwHfrR4B3jKXAd+tHv7fMpcB360eA94ylwHfUmljaDOXAd8AAAAAAAAAAAAAAAAAAAAAUEUAAGSGBgCUXEICAAAAAAAAAADwACIgCwIOLADYAQAAGAEAAAAAACRkAAAAEAAAAAAAgAEAAAAAEAAAAAIAAAYAAAAAAAAABgAAAAAAAAAAMAMAAAQAAAAAAAACAGABAAAQAAAAAAAAEAAAAAAAAAAAEAAAAAAAABAAAAAAAAAAAAAAEAAAANCuAgBsAQAAPLACAFAAAAAAEAMA4AEAAADwAgCoGwAAAAAAAAAAAAAAIAMAyAYAAOCEAgA4AAAAAAAAAAAAAAAAAAAAAAAAAICGAgAoAAAAoIMCAEABAAAAAAAAAAAAAADwAQAQAwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAALnRleHQAAADg1gEAABAAAADYAQAABAAAAAAAAAAAAAAAAAAAIAAAYC5yZGF0YQAAusoAAADwAQAAzAAAANwBAAAAAAAAAAAAAAAAAEAAAEAuZGF0YQAAAKAkAAAAwAIAAAwAAACoAgAAAAAAAAAAAAAAAABAAADALnBkYXRhAACoGwAAAPACAAAcAAAAtAIAAAAAAAAAAAAAAAAAQAAAQC5yc3JjAAAA4AEAAAAQAwAAAgAAANACAAAAAAAAAAAAAAAAAEAAAEAucmVsb2MAAMgGAAAAIAMAAAgAAADSAgAAAAAAAAAAAAAAAABAAABCAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEiNBbnMAgDDzMzMzMzMzMxMiUQkGEyJTCQgU1VWV0iD7DhJi/BIjWwkeEiL+kiL2ejL////SIlsJChMi85Mi8dIx0QkIAAAAABIi9NIiwhIg8kC6EzyAACFwLn/////D0jBSIPEOF9eXVvDzMzMzMxAU0iB7HACAABIiwWArwIASDPESImEJGACAABIi9kz0kiNTCRQQbgIAgAA6JDEAQBBuAQBAABIjVQkUEiNDS5oAgD/FYDfAQCFwA+EqwAAAIPAFD0EAQAAD4OdAAAATI0FI2gCAEiJvCSIAgAAugQBAABIjUwkUOi8rwAASMdEJDAAAAAASI1MJFDHRCQogAAAAEUzyboEAAAAx0QkIAQAAABBuAMAAAD/FSrfAQBIi/hIg/j/dDzHRCRAAAAAAEnHwP////9J/8BCgDwDAHX2TI1MJEBIx0QkIAAAAABIi9NIi8//Fb7eAQBIi8//FRXfAQBIi7wkiAIAAEiLjCRgAgAASDPM6AVPAABIgcRwAgAAW8PMzMzMzMzMzMzMzMxAU0iD7CBJi9jw/wXEzwIASIsFoc8CAEiFwHULuAVAAIBIg8QgW8P/0IXAeBlIhdt0FIN7GAB0DsdDGAAAAADw/wUWywIASIPEIFvDzMzMzEBVQVZIgewoAQAASIsFDq4CAEgzxEiJhCQQAQAATIvxSI0NGWcCAP8Vk94BAEiLyEiNFUlnAgD/FXPeAQBIi+hIhcB1OEiNDRRnAgD/FW7eAQBIi8hIjRUkZwIA/xVO3gEASIvoSIXAdRNIjQ0vZwIA6Br+//8ywOnpAAAAD1fASImcJEgBAABIibQkUAEAAEiNTCRASIm8JCABAAAPEUQkQA8RRCRQDxFEJGD/Fe7dAQCLXCRESYvGvgEAAABIiXQkOEiNe/9I99dJI/5IK8dIiUQkMP8VVd0BAESLzkSLw0iLyEiL10iNRCQwSIlEJCD/1UiLvCQgAQAASIucJEgBAACFwHVT8A/BNdnJAgD/xoP+BH9AM9JIjUwkcEG4oAAAAOgowgEA/xVK3QEATI0Fg2YCAEyJdCQgRIvISI1MJHC6oAAAAOjk/P//SI1MJHDoOv3//zLA6wRAD7bGSIu0JFABAABIi4wkEAEAAEgzzOgqTQAASIHEKAEAAEFeXcPMzMzMzMzMzMzMzMzMzMxJgfgAAAEAD4L+AAAATIvcVVZXSIHsoAEAAEiLBW+sAgBIM8RIiYQkgAEAAEmJW+BJi/hNiXPYSI0dEmwCAEyNNTtsAgBIi+pIi/EPH0QAAEiLE0nHwP////9mDx9EAABJ/8BCgDwCAHX2SIvP6IqtAACFwHQLSIPDCEk73nXR62C4AQAAAIcFvM0CAIXAdVEz0kiNTCRAQbhAAQAA6B7BAQD/FYDcAQBIiXwkMEyNBdRlAgBIiWwkKEiNTCRATIvOiUQkILpAAQAA6NH7//9IjUwkQOgn/P//M8CHBWfNAgBIi5wkmAEAAEyLtCSQAQAASIuMJIABAABIM8zoD0wAAEiBxKABAABfXl3DzMzMzEiJXCQQV0iD7CBIiwUfzQIASIvaSIv5SIXAdQtIi1wkOEiDxCBfw0iJdCQw/9BIi/BIhcB0V0iF23RSSI0VVmUCAEiLy+h+8QAASI0VV2UCAEiLy+hv8QAAhcB1MEyLw0iJNRnNAgBIi9dIjQ1TZQIA6Hr+//9Ii3QkMEiNBU4qAABIi1wkOEiDxCBfw0yLw0iNDS1lAgBIi9foUf7//0iLXCQ4SIvGSIt0JDBIg8QgX8PMzMzMzMzMzMzMzMzMzEBTVVdIgexAAQAASIsFrqoCAEgzxEiJhCQgAQAASIsFrMwCAEmL+UiL2kiL6UiFwHUHuP/////reEiJtCQ4AQAA/9CL8IXAeF5Ihdt0WUiF/3RUSIM/AHROSIt7CEiF/3RFM9JIjUwkIEG4AAEAAOh8vwEAD7cDQbj/AAAAZkE7wHMDRIvASIvXSI1MJCDoHcMBAEyNRCQgSIvVSI0NZmQCAOiJ/f//i8ZIi7QkOAEAAEiLjCQgAQAASDPM6H9KAABIgcRAAQAAX11bw8zMzMxMi9xVQVRBVkiD7GBIiwXdqQIASDPESIlEJDC4TVoAAEiJVCQgTYvxTYvgSIvpZjkBD4WsAQAASGNBPIE8CFBFAAAPhZsBAACLjAiQAAAAhckPhIwBAACDvCiUAAAAAA+EfgEAAEmJe9hIjTwpTYlr0EUy7U2Je8hFM/9JiVsYSYlz4EQ5fwwPhB8BAAAPHwBBgf8AEAAAD4MPAQAAi08MSAPN6JDvAACFwA+F5QAAAIsHhcAPhNsAAACLTxCFyQ+E0AAAAEiNNChIiwQoSI0cKUiFwA+EuwAAAEgr80iFwA+InQAAAEiDwAJNi8RIA8VMK8APthBCD7YMACvRdQdI/8CFyXXthdJ1eUw5M3R0gz1KygIAQA+NkAAAAIlUJChMjUwkKLoIAAAAQbgEAAAASIvL/xW32AEAhcB0RkhjFRzKAgBMjQXlxQIASIsDTI1MJChIi8r/wkgDyYkV/8kCALoIAAAASYlEyAhJiRzISIvLRItEJChMiTP/FXDYAQBBtQFIi0QeCEiDwwhIhcAPhUv///9Ig8cUQf/Hg38MAHQKSItUJCDp5P7//0iLdCRYQQ+2xUyLbCRISIucJJAAAABIi3wkUEyLfCRASItMJDBIM8zol0gAAEiDxGBBXkFcXcMywOvlzMzMzMzMzMzMQFZIgexQAgAASIsF8KcCAEgzxEiJhCQwAgAASIvxSIXJdQcywOkPAQAASImsJHACAABIjUwkIDPSQbgIAgAAQDLt6Om8AQBBuAQBAABIjVQkIEiLzv8V1dcBAIXAD4TKAAAASImcJGgCAABIjUwkIEiJvCRIAgAAulwAAABMibQkQAIAAOiOaAAASIv4SIXAdAZIg8cC6wVIjXwkIEiNHYxnAgBMjTW9ZwIADx9EAABIixNIi8/ocaYAAIXAdAtIg8MISTvedejrS0yNDa/7//9Ii85MjQVtYgIASI0VdmICAOgp/f//TI0NUvz//0iLzkyNBXBiAgAPtthIjRV+YgIA6An9//8PtuhACut0Bv8Fp8gCAEiLvCRIAgAASIucJGgCAABMi7QkQAIAAEAPtsVIi6wkcAIAAEiLjCQwAgAASDPM6DdHAABIgcRQAgAAXsPMzMzMzMzMzMzMzMzMzEiJXCQISIl0JBBXSIPsYEiLBYqmAgBIM8RIiUQkWEiNDQtiAgD/FRXXAQBIhcAPhAsBAAAPV8BIjZhIOg0ASIvLSI1UJChBuDAAAABIjbjAxAEADxFEJCgPEUQkOA8RRCRI/xXo1gEASIXAD4TOAAAAgXwkSAAQAAAPhcAAAACDfCRMAQ+EtQAAAEiLS0BIjTWb9///SDvPdAlIO84PhZwAAABIiwdIOwXzZQIAD4WMAAAASItHCEg7BeplAgB1f8YFr8ICAAFIO851HEiDPRTHAgAASIkdPccCAHUHSIk9BMcCALAB61lMjUwkIMdEJCAAAAAAuggAAABBuAQAAABIi8v/FZfVAQCFwHQySItDQEyNTCQgSIlzQLoIAAAARItEJCBIi8tIiQW6xgIASIkd48YCAP8VZdUBALAB6wIywEiLTCRYSDPM6NJFAABIi1wkcEiLdCR4SIPEYF/DzMxIiVwkGFdIgeywAAAASIsFLKUCAEgzxEiJhCSgAAAAxgIASIv6SIvZSIXJdQxMjQWwYAIA6QcBAABIiwFIjVQkaMdEJGgAAAAA/1A4RItMJGhBg/kDdBlMjQWOYAIAusAAAABIi8/o5fT//+ndAAAASIsDTI1EJGBIjRWxZAIASMdEJGAAAAAASIvL/xCFwA+IpAAAAEiLTCRgSIXJD4SWAAAAM8BIjVQkcA9XwEiJhCSQAAAADxFEJHCJhCSYAAAADxGEJIAAAABIiwH/UFBIi0wkYEiLAf9QEIuEJJgAAABMjQUgYAIARItMJHC6wAAAAIlEJFBIi8+LhCSQAAAAiUQkSIuEJIwAAACJRCRAi0QkfIlEJDiLRCR4iUQkMIuEJIAAAACJRCQoi0QkdIlEJCDoGfT//+sUTI0FuF8CALrAAAAASIvP6AP0//9Ii4wkoAAAAEgzzOhjRAAASIucJNAAAABIgcSwAAAAX8PMzEBTV0iB7FgCAABIiwW/owIASDPESImEJEACAABMixXdxQIASIvaSIu8JJgCAABNhdJ1CrgFQACA6V0BAACLhCSQAgAASIl8JCiJRCQgSIm0JFACAABB/9KL8IXAD4guAQAASIX/D4QlAQAAi0cIixXsxwIAZUiLDCVYAAAAQbgIAAAASIsM0UiLF0qJHAFKiVQBCDPSQolEARCLRwxCiUQBFEG4wAAAAEiNTCRA6E64AQBIjVQkQEiLy+jR/f//SI0VEl8CAEiNTCRA6CRiAABIhcB1QkiNFQxfAgBIjUwkQOgOYgAASIXAdSxIjRUGXwIASI1MJEDo+GEAAEiFwHUWSI0VAF8CAEiNTCRA6OJhAABIhcB0ebgBAAAA8A/BBRjEAgD/wIP4DH9li18ISI2MJAABAABIiz8z0kG4QAEAAOi6twEA/xUc0wEAiVwkOEiNTCRASIl8JDBMjQ3XXgIASIlMJChMjQWrXgIASI2MJAABAACJRCQgukABAADoXfL//0iNjCQAAQAA6LDy//+LxkiLtCRQAgAASIuMJEACAABIM8zopkIAAEiBxFgCAABfW8PMzMzMzMzMzMzMzMxAVUFWQVdIgexgAgAASIsF/KECAEgzxEiJhCRAAgAASIM98cMCAABFi/hIi+pMi/EPhHABAACLDWTGAgBlSIsEJVgAAABIibQkWAIAALoIAAAASIs0yEgD8kg5Lg+FJAEAAEiDfggAD4QZAQAAM9JIjUwkQEG4wAAAAOjBtgEASI1UJEBIi83oRPz//0iNFYVdAgBIjUwkQOiXYAAASIXAdUZIjRV/XQIASI1MJEDogWAAAEiFwHUwSI0VeV0CAEiNTCRA6GtgAABIhcB1GkiNFXNdAgBIjUwkQOhVYAAASIXAD4SeAAAAuAEAAADwD8EFe8ICAP/Ag/gMD4+GAAAASImcJJgCAABIjYwkAAEAAIteEDPSSIm8JFACAABBuEABAABIi34I6BS2AQD/FXbRAQCJXCQ4SI1MJEBIiXwkMEyNDTVdAgBIiUwkKEyNBQVdAgBIjYwkAAEAAIlEJCC6QAEAAOi38P//SI2MJAABAADoCvH//0iLvCRQAgAASIucJJgCAAAzwEWLx0iJBkiL1UmLzkiJRgj/FXrCAgBIi7QkWAIAAEiLjCRAAgAASDPM6NpAAABIgcRgAgAAQV9BXl3DzMzMzMzMzMzMzMzMzEBTVVdBVkFXSIHsYAIAAEiLBSqgAgBIM8RIiYQkQAIAAEiDPVfBAgAATYv5SIu8JLACAABFi/BIi9pIi+kPhCcBAAAz0kiJtCRYAgAAQbjAAAAASI1MJEDoE7UBAEiNVCRASIvL6Jb6//9IjRXXWwIASI1MJEDo6V4AAIu0JLgCAABIhcB1QkiNFcpbAgBIjUwkQOjMXgAASIXAdSxIjRXEWwIASI1MJEDotl4AAEiFwHUWSI0VvlsCAEiNTCRA6KBeAABIhcB0c7gBAAAA8A/BBaa8AgD/wIP4DH9fM9JIjYwkAAEAAEG4QAEAAOh+tAEA/xXgzwEAiXQkOEiNTCRASIl8JDBMjQ2nWwIASIlMJChMjQVvWwIASI2MJAABAACJRCQgukABAADoIe///0iNjCQAAQAA6HTv//+LhCTAAgAATYvPiUQkMEWLxol0JChIi9NIi81IiXwkIP8VHsACAEiLtCRYAgAASIuMJEACAABIM8zoRj8AAEiBxGACAABBX0FeX11bw8zMzMzMzMxAU1ZXSIHscAMAAEiLBZ6eAgBIM8RIiYQkYAMAAEiDPeO/AgAASYv4SIvaSIvxD4SGAQAAM9JIjYwk8AAAAEG4wAAAAOiXswEAM9JIjUwkMEG4wAAAAOiFswEASI2UJPAAAABIi8voBfn//0iNVCQwSIvP6Pj4//9IjRU5WgIASI2MJPAAAADoSF0AAEiFwA+FpwAAAEiNFSxaAgBIjYwk8AAAAOgrXQAASIXAD4WKAAAASI0VH1oCAEiNjCTwAAAA6A5dAABIhcB1cUiNFRZaAgBIjYwk8AAAAOj1XAAASIXAdVhIjRXNWQIASI1MJDDo31wAAEiFwHVCSI0Vx1kCAEiNTCQw6MlcAABIhcB1LEiNFcFZAgBIjUwkMOizXAAASIXAdRZIjRW7WQIASI1MJDDonVwAAEiFwHRvuAEAAADwD8EFt74CAP/Ag/gMf1sz0kiNjCSwAQAAQbikAQAA6HuyAQD/Fd3NAQBMjQW+WQIAuqQBAABEi8hIjYwksAEAAEiNRCQwSIlEJChIjYQk8AAAAEiJRCQg6CLt//9IjYwksAEAAOh17f//TIvHSIvTSIvO/xVOvgIASIuMJGADAABIM8zoZj0AAEiBxHADAABfXlvDzMzMzMzMzMzMzMxAU1ZXQVRBVkFXSIHsmAMAAEiLBbicAgBIM8RIiYQkgAMAAEiDPSW+AgAAQYvZSIu0JAAEAABFi/hMi6QkEAQAAEiL+kyL8Q+EzAEAADPSSImsJJADAABBuMAAAABIjYwkEAEAAOiWsQEAM9JIjUwkUEG4wAAAAOiEsQEASI2UJBABAABIi8/oBPf//0iNVCRQSIvO6Pf2//9IjRU4WAIASI2MJBABAADoR1sAAIusJPADAABIhcAPhacAAABIjRUkWAIASI2MJBABAADoI1sAAEiFwA+FigAAAEiNFRdYAgBIjYwkEAEAAOgGWwAASIXAdXFIjRUOWAIASI2MJBABAADo7VoAAEiFwHVYSI0VxVcCAEiNTCRQ6NdaAABIhcB1QkiNFb9XAgBIjUwkUOjBWgAASIXAdSxIjRW5VwIASI1MJFDoq1oAAEiFwHUWSI0Vs1cCAEiNTCRQ6JVaAABIhcB0d7gBAAAA8A/BBbO8AgD/wIP4DH9jM9JIjYwk0AEAAEG4pAEAAOhzsAEA/xXVywEAiWwkOEyNBdJXAgBEi8iJXCQwSI1EJFC6pAEAAEiJRCQoSI2MJNABAABIjYQkEAEAAEiJRCQg6BLr//9IjYwk0AEAAOhl6///i4QkCAQAAESLy0yJZCRARYvHiUQkOEiL14uEJPgDAABJi85IiXQkMIlEJCiJbCQg/xU/vAIASIusJJADAABIi4wkgAMAAEgzzOgnOwAASIHEmAMAAEFfQV5BXF9eW8PMzMzMzMxAU0FVSIHsGAIAAEiLBX6aAgBIM8RIiYQk0AEAAEiLBRS8AgBJi9lIiVQkcEyL6kiFwHUKuAVAAIDpeQEAAP/QiUQkeIvIhcAPiGcBAABNhe0PhF4BAABBgX0AAAUAAA+CUAEAAEGBfQTQAgAAD4JCAQAAuAEAAADwD8EF+LYCAP/Ag/gYD48qAQAASImsJBACAABIjYwkkAAAAEiJtCQIAgAAM9JIibwkAAIAAEG4QAEAAEyJpCT4AQAATIm0JPABAABMibwk6AEAAOjwrgEASIXbdA1IiwNIiYQkgAAAAOsMSMeEJIAAAAAAAAAASItEJHBBi10kQYt9DEGLdQiLAEGLbShFi3UgRYt9HEWLZRBFi20EiUQkcP8VCcoBAEiLjCSAAAAATI0FMlYCAEiJTCRoRIvIi0wkcLpAAQAAiVwkYIl8JFiJdCRQiWwkSESJdCRARIl8JDhEiWQkMESJbCQoiUwkIEiNjCSQAAAA6Czp//9IjYwkkAAAAOh/6f//i0wkeEyLvCToAQAATIu0JPABAABMi6Qk+AEAAEiLvCQAAgAASIu0JAgCAABIi6wkEAIAAIvBSIuMJNABAABIM8zoSTkAAEiBxBgCAABBXVvDzMzMzMzMzMzMzMzMzMxAU1ZXSIHsYAIAAEiLBZ6YAgBIM8RIiYQkQAIAAEiLBSS6AgBJi/lJi/BIi9pIhcB1CrgFQACA6RoBAABIiawkWAIAAP/Qi+iFwA+I/AAAADPSSI1MJEBBuMAAAADofq0BAEiNVCRASIvL6AHz//9IjRVCVAIASI1MJEDoVFcAAEiFwHVGSI0VPFQCAEiNTCRA6D5XAABIhcB1MEiNFTZUAgBIjUwkQOgoVwAASIXAdRpIjRUwVAIASI1MJEDoElcAAEiFwA+EgQAAALgBAAAA8A/BBRC1AgD/wIP4DH9tM9JIjYwkAAEAAEG4QAEAAOjsrAEAM9tIhf90BUiLP+sDSIv7SIX2dAKLHv8VOMgBAEiJfCQwTI0FvFQCAESLyIlcJChIjUQkQLpAAQAASI2MJAABAABIiUQkIOiB5///SI2MJAABAADo1Of//4vFSIusJFgCAABIi4wkQAIAAEgzzOjKNwAASIHEYAIAAF9eW8PMzMzMzMzMzMzMzMzMzMxAU1ZIgexIAgAASIsFH5cCAEgzxEiJhCQwAgAASIsFrbgCAEmL2UiL8kiFwHUKuAVAAIDpuQAAAEiJvCRAAgAA/9CL+IXAD4ibAAAASIXbD4SSAAAASIsbSIXbD4SGAAAAM9JIjUwkMEG4wAAAAOjtqwEASI1UJDBIi8vocPH//7gBAAAA8A/BBYezAgD/wIP4EH9TM9JIjYwk8AAAAEG4QAEAAOi3qwEA/xUZxwEATI0FwlMCALpAAQAARIvISI2MJPAAAABIjUQkMEiJRCQoSIl0JCDoZub//0iNjCTwAAAA6Lnm//+Lx0iLvCRAAgAASIuMJDACAABIM8zorzYAAEiBxEgCAABeW8PMzMzMzEBVSI1sJMBIgexAAQAASIsFC5YCAEgzxEiJRRCAPdGyAgAAdAewAelvBAAASImcJFABAABIjQ1NUwIASIm0JFgBAABIibwkYAEAAEyJpCQ4AQAATImsJDABAABMibQkKAEAAEyJvCQgAQAA/xVPxgEASIXAD4TnAwAARTP2x0QkbACwAABIjUQkUEyJdCRYSIlEJEhFM8lIjUQkbEyJdCRQSIlEJEBFM8BIjUQkWLoBAAAASIlEJDgzycdEJDAHAAAARIl0JChMiXQkIP8VTsgBAIXAD4iHAwAASIt0JFBIhfYPhHkDAABIizZIjQ2WUgIA/xXIxQEASIvYSIXAD4RCAwAASItWcEyNRCRguQYAAABMiXQkYP8VI8UBAIXAD4QhAwAASDlcJGAPhRYDAABIjR0Z8f//SIvL6MHm//9IjQ3K8v//6LXm//9IjQ2O9P//6Knm//9MjS0S9v//SYvN6Jrm//9MjSXj9///SYvM6Ivm//9MjT0U+v//SYvP6Hzm//9IjQ3l+///6HDm//9IjQ1Z/f//6GTm//9MjUwkaESJdCRouhAAAABIjU5wQbgEAAAA/xVlxAEAhcAPhIMCAABIi0ZwTI1MJGhIiQV9tgIASI1OcEiLRni6EAAAAEiJBUG2AgBIjQUi8v//SIlGeEiJXnBEi0QkaP8VH8QBAEyNTCRouhgAAABBuAQAAABIjY5wAQAA/xUCxAEAhcB0YkiLhnABAABMjUwkaEiJBWu1AgBIjY5wAQAASIuGeAEAALoYAAAASIkFKbUCAEiLhoABAABIiQUDtQIASI0FfPP//0iJhoABAABMiaZwAQAATImueAEAAESLRCRo/xWcwwEASItEJFhIixhIhdsPhCwBAABIi1MoTI1EJGC5BgAAAEyJdCRg/xWSwwEAhcAPhAsBAABIjQ3LUAIA/xX9wwEASDlEJGAPhfMAAABMjUwkaLoIAAAAQbgEAAAASI1LKP8VOMMBAIXAdChIi0MoTI1MJGhMiXsoSI1LKESLRCRouggAAABIiQW6tAIA/xUMwwEATI1MJGi6CAAAAEG4BAAAAEiNS0j/FfLCAQCFwHQvSItDSEyNTCRoSIkFdrQCAEiNS0hIjQUj+v//uggAAABIiUNIRItEJGj/Fb/CAQBMjUwkaLoIAAAAQbgEAAAASI2L4AAAAP8VosIBAIXAdDhIi4PgAAAATI1MJGhIiQUrtAIASI2L4AAAAEiNBU37//+6CAAAAEiJg+AAAABEi0QkaP8VZsIBAEiJHXe0AgBIi0wkUEiLAf9QEEiLTCRYSIXJdAZIiwH/UBAz0kiJNVu0AgBBuKAAAADGBQKvAgABSI1MJHDoVKcBAEiLHSW0AgBIiz1GtAIA/xWowgEASIlcJDBMjQWETwIARIvISIl8JCi6oAAAAEiJdCQgSI1MJHDo+OH//0iNTCRw6E7i//+wAesdSItMJFBIiwH/UBBIi0wkWEiFyXQGSIsB/1AQMsBMi7QkKAEAAEyLrCQwAQAATIukJDgBAABIi7wkYAEAAEiLtCRYAQAASIucJFABAABMi7wkIAEAAEiLTRBIM8zo+TEAAEiBxEABAABdw0iD7DhIiwVlkQIASDPESIlEJCiAPSquAgAAD4QoAgAASIsNabMCAEiFyQ+EGAIAAEiDwXDHRCQgAAAAAEyNTCQguhAAAABBuAQAAAD/FR7BAQCFwHRASIsFQ7MCAEiLDSyzAgBIhcB0BEiJQXBIiwUEswIASIXAdARIiUF4RItEJCBMjUwkIEiDwXC6EAAAAP8V2sABAEiL"
"DfOyAgBMjUwkIEiBwXABAAC6GAAAAEG4BAAAAP8VtsABAIXAdFxIiwUrsgIASIsNxLICAEiFwHQHSImBcAEAAEiLBemxAgBIhcB0B0iJgXgBAABIiwW+sQIASIXAdAdIiYGAAQAARItEJCBMjUwkIEiBwXABAAC6GAAAAP8VVsABAEiLDWeyAgBIhckPhAwBAABIg8EoTI1MJCC6CAAAAEG4BAAAAP8VLMABAIXAdDBIiwXJsQIASIsNMrICAEiFwHQESIlBKESLRCQgTI1MJCBIg8EouggAAAD/Ffi/AQBIiw0JsgIATI1MJCBIg8FIuggAAABBuAQAAAD/Fde/AQCFwHQwSIsFZLECAEiLDd2xAgBIhcB0BEiJQUhEi0QkIEyNTCQgSIPBSLoIAAAA/xWjvwEASIsNtLECAEyNTCQgSIHB4AAAALoIAAAAQbgEAAAA/xV/vwEAhcB0NkiLBRSxAgBIiw2FsQIASIXAdAdIiYHgAAAARItEJCBMjUwkIEiBweAAAAC6CAAAAP8VRb8BAEjHBVKxAgAAAAAASMcFT7ECAAAAAADGBfyrAgAASItMJChIM8zomy8AAEiDxDjDzMzMzMzMQFNVVldBVkiD7FBIiwX+jgIASDPESIlEJEhIi6wkoAAAAEmL2UmLwEiL+kyL8UiF0g+EaAEAAEiFwA+EXwEAAEiF7Q+EVgEAAEyLw0iL0EiLz+gprgEAhcAPhUABAAC6QAAAADPJRIvKQbgAMAAA/xXDvgEASIvwSIXAD4QeAQAATIvDSIvXSIvI6HGnAQBmxwQzSLhIjQw7SIlMMwJMjUwkIGbHRDMK/+BIi866QAAAAMdEJCAAAAAAQbggAAAA/xVKvgEAhcAPhMAAAAD/FUy+AQBBuEAAAABIi9ZIi8j/FdK+AQBJjU4QTIvDSIvX6AunAQAPV8APEUQkKGbHRCQo/yVIiWwkLg8RRCQ4SIP7DnYQTI1D8rKQSI1MJDboHKMBAEyNTCQgQbhAAAAASIvTSIvP/xXVvQEAhcB0T0yLw0iNVCQoSIvP6LGmAQD/Fcu9AQBMi8NIi9dIi8j/FVS+AQBEi0QkIEyNTCQgSIvTSIvP/xWWvQEAsAFJiT5JiXYISYleMEHGRjgB6xMz0kG4AIAAAEiLzv8Veb0BADLASItMJEhIM8zo4i0AAEiDxFBBXl9eXVvDzMzMzMzMzEyL3EFWQVdIgewIAwAASIsFO40CAEgzxEiJhCTgAgAASYlz4EyL8r4BAAAATIv58A/BNY2uAgD/xkiF0g+E3gAAAIP+Aw+P1QAAAEmJWxhIjUwkMEmJa+gz0kG4IQEAAEmJe9joF6IBAEmL3kiNfCQwvWAAAABmZg8fhAAAAAAARA+2C0yNBW1KAgC6BAAAAEiLz+jI3P//SIPHA0iNWwFIg+0BddpIi7wk8AIAAEiNjCRgAQAASIusJAADAAAz0kiLnCQwAwAAQbiAAQAA6K2hAQBIjUQkMESLzkiJRCQoTI0FGUoCALqAAQAATIl0JCBIjYwkYAEAAOhi3P//SI2MJGABAADotdz//0G4YAAAAEiNDRhKAgBJi9boAAMAAEiLBXGuAgBIi7Qk+AIAAEiFwHUJSMfA/////+sISYvWSYvP/9BIi4wk4AIAAEgzzOh7LAAASIHECAMAAEFfQV7DzMzMzMzMzMzMzMzMzMzMQVZBV0iB7HgEAABIiwXOiwIASDPESImEJFAEAABIiZwkoAQAAEyL8rsBAAAATIv58A/BHYioAgD/w0iF0g+EAgEAAIP7A34fuLWBThv368H6BovCwegfA9BpylgCAAA72Q+F3gAAAEiJrCRwBAAASI1MJDBIibQkaAQAADPSQbjhAQAASIm8JGAEAADof6ABAEmL/kiNdCQwvaAAAABmkEQPtg9MjQXdSAIAugQAAABIi87oONv//0iDxgNIjX8BSIPtAXXaSIu8JGAEAABIjYwkIAIAAEiLtCRoBAAAM9JIi6wkcAQAAEG4MAIAAOgdoAEASI1EJDBEi8tIiUQkKEyNBcFIAgC6MAIAAEyJdCQgSI2MJCACAADo0tr//0iNjCQgAgAA6CXb//+D+wN/FUG4oAAAAEiNDbtIAgBJi9boawEAAEiLBYynAgBIi5wkoAQAAEiFwHUJSMfA/////+sISYvWSYvP/9BIi4wkUAQAAEgzzOjmKgAASIHEeAQAAEFfQV7DzMzMzMzMzMzMzEiD7GhIiwVFigIASDPESIlEJFAPV8BIjVQkIEG4MAAAAA8RRCQgDxFEJDAPEUQkQP8VyroBAEiFwHQlgXwkQAAQAAB1G/ZEJETwdBSwAUiLTCRQSDPM6HUqAABIg8RowzLASItMJFBIM8zoYSoAAEiDxGjDzMzMzMzMzMzMzMzMQFNIg+wgSIsNu6YCADPbSIXJdBUz0kG4AIAAAP8VtrkBAEiJHZ+mAgBIiw3oqwIAD1fASIkdhqYCAIgduKYCAA8RBYmmAgAPEQWSpgIASIXJdBUz0kG4AIAAAP8Vd7kBAEiJHbCrAgAPV8BIiR2eqwIADxEFp6sCAIgdyasCAA8RBaqrAgCIHRmmAgBIg8QgW8PMzMzMzMzMzMzMzMzMzEiF0g+ErQEAAEyL3EFUQVZBV0iB7JABAABIiwUQiQIASDPESImEJGABAABJiWvgRYv4M+1JiXPYTIvyTIvhi/VBg/gID4w/AQAATYlryEm9///+//9/AABJiVsYSYl70IP9CA+NCAEAAEmLPkiNhwAA//9JO8UPh+IAAABA9scHD4XYAAAAD1fASI1UJFBBuDAAAABIi88PEUQkUA8RRCRgDxFEJHD/FTS5AQBIhcAPhKkAAACBfCRwABAAAA+FmwAAAItEJHg9AAAEAHUJSI0dg0YCAOsnPQAAAgB1CUiNHXtGAgDrFz0AAAABSI0ddUYCAEiNBVZGAgBID0XYM9JIjYwkgAAAAEG44AAAAOhNnQEASItEJGhMjQVRRgIASIlEJEBIjYwkgAAAAItEJHRNi8yJRCQ4uuAAAABIiVwkMEiJfCQoiXQkIOjx1///SI2MJIAAAADoRNj////Fg8YISYPGCI1GCEE7xw+O7/7//0iLvCR4AQAASIucJMABAABMi6wkcAEAAEiLrCSIAQAASIu0JIABAABIi4wkYAEAAEgzzOgHKAAASIHEkAEAAEFfQV5BXMPMzMzMzMzMzMxAVUFUQVZIgeyAAQAASIsFXIcCAEgzxEiJhCRQAQAATYvgSIvqTIvxSIXJD4RjAQAASIXSD4RaAQAAgD0EpAIAAHRBSIsNFqQCAEk7znUQSDkVWqkCAHUHsAHpNwEAAOi8/P//hMB0F0iLDUGpAgDorPz//4TAdAfoQwEAAOsF6Bz9//9IiZwkeAEAAEiNBf36//9IibQkcAEAAEyNBd5GAgBIibwkaAEAAEiNDa+jAgBBuQ8AAABMibwkYAEAAEmL1kiJRCQg6JT3//8PtvBMjQWqRgIASI0FQ/n//0G5DwAAAEiL1UiJRCQgSI0NvqgCAOhp9///M9JED7b4QbgAAQAASI1MJFDok5sBAP8V9bYBAESJfCRATI0FyUQCAEiJbCQ4SI1MJFCJdCQwRIvITIl0JCi6AAEAAEyJZCQg6DzW//9IjUwkUOiS1v//SIu8JGgBAABAhPZIi7QkcAEAAEiLnCR4AQAAdRdFhP91EkyLvCRgAQAAMsCIBcWiAgDrFEyLvCRgAQAAsAGIBbOiAgDrAjLASIuMJFABAABIM8zoSiYAAEiBxIABAABBXkFcXcPMzMzMzMzMzMzMzMzMTIvcQVZIg+xwSIsFoIUCAEgzxEiJRCRoSYlbCEiNBX2iAgBJiXMYRTP2SYlD4EmNc+BIjQW3pwIASYlrEEmJQ+hJiXsgZmZmDx+EAAAAAABIix5EOHM4D4S2AAAASIsLSIXJD4SqAAAAD1fASI1UJChBuDAAAAAPEUQkKA8RRCQ4DxFEJEj/FdS1AQBIhcB0foF8JEgAEAAAdXT2RCRM8HRtSItDMEyNTCQgSIsLSIXAvQ8AAABEiXQkIEgPRehBuEAAAABIi9X/FeK0AQCFwHQ9SIsLSI1TEEyLxei/nQEASIs7/xXWtAEATIvFSIvXSIvI/xVftQEARItEJCBMjUwkIEiLC0iL1f8VobQBAESIczhIg8YISI1EJGhIO/APhSv///9Iiw18oQIASIu8JJgAAABIi7QkkAAAAEiLrCSIAAAASIucJIAAAABIhcl0FTPSQbgAgAAA/xVZtAEATIk1QqECAEiLDYumAgAPV8BMiTUpoQIARIg1WqECAA8RBSuhAgAPEQU0oQIASIXJdBUz0kG4AIAAAP8VGbQBAEyJNVKmAgAPV8BMiTVApgIADxEFSaYCAESINWqmAgAPEQVLpgIARIg1uaACAEiLTCRoSDPM6FckAABIg8RwQV7DQFNVVldBVkiB7OAAAABIiwW7gwIASDPESImEJNAAAABJi+hIi/JEi/G7AQAAAPAPwR0CpQIAiz3UjQIA/8OD+wh/PTPSSI1MJDBBuKAAAADoq5gBAEWLzolcJChMjQUtQgIAiXwkILqgAAAASI1MJDDoatP//0iNTCQw6MDT//9IiwURpQIASIXAdApMi8VIi9aLz//QSIuMJNAAAABIM8zoqiMAAEiBxOAAAABBXl9eXVvDzMzMzMzMzMzMzMzMSIPsOEiLBQWDAgBIM8RIiUQkKIA97qQCAAAPhLcAAABIiw2ppAIASIXJD4SnAAAA6Iv4//+EwA+EmgAAAEiLBbykAgBMjUwkIEiLDYCkAgBIhcBIiXwkMEG4QAAAAL8QAAAAx0QkIAAAAABID0X4SIvX/xWYsgEAhcB0VkiLDU2kAgBIjRVWpAIATIvHSIlcJEDoaZsBAEiLHTKkAgD/FXyyAQBMi8dIi9NIi8j/FQWzAQBEi0QkIEyNTCQgSIsNDKQCAEiL1/8VQ7IBAEiLXCRASIt8JDBIiw36owIASIXJdBkz0kG4AIAAAP8VJ7IBAEjHBdyjAgAAAAAAD1fASMcFxqMCAAAAAAAPEQXPowIAxgXwowIAAA8RBdGjAgDGBcGeAgAASItMJChIM8zoXSIAAEiDxDjDzMzMzMzMzMxAVUiB7EABAABIiwXAgQIASDPESImEJCABAABIi+pIhcl1BzLA6dQAAACAPXaeAgAASIm0JDgBAABIjbHAhAMAdBVIOTVHowIAdQewAemkAAAA6Gn+//9IjQWi/f//SImcJGABAABBuRAAAABIiUQkIEyNBXhBAgBIibwkMAEAAEiL1kiNDQajAgDoMfL//zPSD7b4QbjgAAAASI1MJEDoXJYBAP8VvrEBAIl8JDBMjQUDQAIARIvISIl0JCi64AAAAEiJbCQgSI1MJEDoD9H//0iNTCRA6GXR//9Ii5wkYAEAAEAPtsdAiD25nQIASIu8JDABAABIi7QkOAEAAEiLjCQgAQAASDPM6EIhAABIgcRAAQAAXcPMzMzMzMzMzMxIiVwkEFdIgewAAQAASIsFnIACAEgzxEiJhCTwAAAASIsFiqICAEiL+UiFwHQG/9CL2OsFu/////8z0kiNTCQwQbjAAAAA6JWVAQD/FfewAQCJXCQoTI0FbD8CAESLyEiJfCQgusAAAABIjUwkMOhN0P//SI1MJDDoo9D//4XbdR9Ihf90GkiLlwABAABMjQXMPgIASIuPkAAAAOig+P//i8NIi4wk8AAAAEgzzOh+IAAASIucJBgBAABIgcQAAQAAX8PMzMzMzMzMzMzMzMzMSIXSD4QCAgAAV0iB7OAAAABIiwXIfwIASDPESImEJNAAAABIiZwk8AAAAEiL+oP5Ag+FmAAAAEiLWhhIhdsPhKcBAACAPWqcAgAAdBVIjYOABwcASDsFdZwCAHUF6K71//+APU6cAgAAD4R8AQAASI2DwIQDAEg7BSOhAgAPhWgBAABIiw0eoQIAM9tIhcl0FTPSQbgAgAAA/xVJrwEASIkdAqECAA9XwEiJHfCgAgAPEQX5oAIAiB0boQIADxEF/KACAIgd7ZsCAOkcAQAAg/kBD4UTAQAASI0NiaACAP8Va68BAEiLTxhIhcl0Bejt1v//SItHEEiFwHQeSItICEiFyXQVSI0VZDoCAOj7fQAAhcB1Begm2P//SIN/GAAPhLkAAABIi0cQSIXAdHdIi0gISIXJdG5IjRWaOQIA6Ml9AACFwHVeSItfGEiNTCQwM9JBuKAAAADos5MBAP8VFa8BAEyNBbY9AgBIiVwkIESLyEiNTCQwuqAAAADob87//0iNTCQw6MXO//9IjZOAEAcASI2LgAcHAEyNBZw9AgDoy/b//0iDfxgAdDJIi0cQSIXAdClIi0gISIXJdCBIjRWLOAIA6EJ9AACFwHUQSItPGEiNFWM9AgDoMvz//0iNDYOfAgD/FVWuAQBIi5wk8AAAAEiLjCTQAAAASDPM6F0eAABIgcTgAAAAX8PMzMzMSIPsKEiLDZ2aAgC66AMAAP8V+q0BAD0CAQAAD4UcAQAASIlcJDBIiXwkIA8fRAAASI0NIZ8CAP8VA64BAGVIiwQlMAAAAEiLeGBIhf90LEiLfxhIhf90I0iLXyBIg8cgSIXbdBZIO990EUiLSyDoXdX//0iLG0iF23XqSIM9xZ4CAAB1Beim1v//SI0Nx54CAP8Vma0BAEiNDSo4AgD/FcytAQBIhcB0GkiNkIAQBwBIjYiABwcATI0FyjsCAOid9f//SI0NdjcCAP8VoK0BAEiFwHQPSI0VrDsCAEiLyOgc+///gD25mQIAAHUpSI0NTDcCAP8Vdq0BAEiFwHUSSI0NGjcCAP8VZK0BAEiFwHQF6Jrm//9Iiw2LmQIAuugDAAD/FeisAQA9AgEAAA+E/f7//0iLfCQgSItcJDAzwEiDxCjDzMzMzMzMzMzMzMzMQFNIg+wwSIM9Ip4CAABIiXwkSHUkSI0NpDUCAP8V/qwBAEiLyEiNFZw3AgD/Fd6sAQBIiQX3nQIASIM9T54CAAB1JEiNDZ47AgD/FdCsAQBIi8hIjRWONwIA/xWwrAEASIkFKZ4CAEiNDaLN///o7c3//0iNDYbQ///o4c3//0iNDTrR///o1c3//0iNDXadAgD/FVisAQBlSIsEJTAAAABIi3hgSIX/dCxIi38YSIX/dCNIi18gSIPHIEiF23QWSDvfdBFIi0sg6LLT//9IixtIhdt16ugF1f//gz1anQIAAH8JhMB1BUAy/+sDQLcBSI0NEZ0CAP8V46sBAEiNDXQ2AgD/FRasAQBIhcB0GkiNkIAQBwBIjYiABwcATI0FFDoCAOjn8///SI0NwDUCAP8V6qsBAEiFwHQPSI0V9jkCAEiLyOhm+f//SIM9XpgCAAB1XkiNDY06AgBIiXQkQP8VuqsBAEiLyEiNFZA6AgBIi9j/FZerAQBIjRWgOgIASIvLSIvw/xWEqwEASIkFFZ0CAEiF9nQVTI0NEZgCAEUzwEiNFff6//8zyf/WSIt0JEAz20g5HZ2XAgB1KEUzyUUzwLoBAAAAM8n/FQCrAQBIiQWBlwIASIXAdQlIiwUtnAIA6zBIiwUknAIASIXAdSRIiVwkKEyNBbP8//9FM8mJXCQgM9Izyf8V+qoBAEiJBfubAgBAhP9Ii3wkSHUYOB0ylwIAdRBIOR2ClwIAdQdIhcCLw3QFuAEAAABIg8QwW8PMzMzMzMzMzMzMzMzMzEiJdCQQV0iD7DBIiwUfegIASDPESIlEJChIiw3olgIASIXJdA3/FW2qAQBIiw3WlgIASIsFh5sCADP2SIXAdCm6/////0iLyP8VIqoBAEiLDWubAgD/FU2qAQBIiw2mlgIASIk1V5sCAEiFyXQN/xU0qgEASIk1jZYCAEiLDd6WAgBIhcl0FUiLBcqbAgBIhcB0Cf/QSIk1xJYCAEiNDRWbAgD/FfepAQBIiw34mgIASIXJdGlIOTW8mgIAdGBIjQX7yv//SDlBQHVFTI1MJCCJdCQguggAAABBuAQAAAD/FUupAQCFwHQnSIsNuJoCAEyNTCQgSIsFfJoCALoIAAAASIlBQESLRCQg/xUgqQEASIk1kZoCAEiJNVqaAgDonef//zk1d5oCAIv+fmlIiVwkQEiNHTeWAgAPH4AAAAAASIsLTI1MJCC6CAAAAIl0JCBBuAQAAAD/FdOoAQCFwHQiSIsLTI1MJCBIi0MIuggAAABIiQFEi0QkIEiLC/8VragBAP/HSIPDEDs9EZoCAHyvSItcJEBIjQ0bmgIAiTX9mQIAiTVDmgIA/xXhqAEA6Mzy///oZ/X//0iLTCQoSDPM6OoYAABIi3QkSEiDxDBfw8zMzMzMzMzMzMzMzMzMzEiD7ChIjQ2VMgIA/xXfqAEAM8lIhcAPlcGAPQeVAgAAdAODyQJIgz37lAIAAHQDg8kESIM9ppkCAAB0A4PJCEiDPTmVAgAAdAODyRBIgz10mQIAAHQDg8kggD3GlAIAAHQDg8lAi8FIg8Qow8zMzMwzyTPA8A+xDTiZAgBImMPMM8kzwPAPsQ2wlAIASJjDzDPJM8DwD7ENhJQCAEiYw8wzwMPMzMzMzMzMzMzMzMzM6Rv7///MzMzMzMzMzMzMzEiD7CiFyXQJSIPEKOn/+v//6Er9//8zwEiDxCjDzMzMSIPsKOg3/f//M8BIg8Qow0BTSIPsIEiL2UiLwkiNDU2rAQAPV8BIjVMISIkLSI1ICA8RAuj/OAAASIvDSIPEIFvDzMzMzMzMzMzMzMzMzMxIi1EISI0FfTcCAEiF0kgPRcLDzMzMzMzMzMzMzMzMzEiJXCQIV0iD7CBIjQXvqgEASIv5SIkBi9pIg8EI6CY5AAD2wwF0DboYAAAASIvP6KgXAABIi1wkMEiLx0iDxCBfw8zMzMzMzMzMzMzMzMzMSI0FqaoBAEiJAUiDwQjp5TgAAMzMzMzMzMzMzMzMzMxIjQUJNwIASMdBEAAAAABIiUEISI0FtqoBAEiJAUiLwcPMzMzMzMzMzMzMzMzMzMxIg+xISI1MJCDowv///0iNFftkAgBIjUwkIOjJOgAAzEBTSIPsIEiL2UiLwkiNDS2qAQAPV8BIjVMISIkLSI1ICA8RAujfNwAASI0FUKoBAEiJA0iLw0iDxCBbw8zMzMxAU0iD7CBIi9lIi8JIjQ3tqQEAD1fASI1TCEiJC0iNSAgPEQLonzcAAEiNBeipAQBIiQNIi8NIg8QgW8PMzMzMSIPsKEiNDU02AgDoYCYAAMzMzMzMzMzMzMzMzMzMzMxIiVwkCEiJdCQQSIl8JBhVSI2sJGD+//9IgeygAgAASIsFenUCAEgzxEiJhZABAAAz9jPSQbgIAgAASI1NgOiNigEAQbgEAQAASI1VgEiNDSwuAgD/FX6lAQCNSP8PV8APV8kPEUQkMPMPf0wkQIH5AgEAAEiNTCQwdwlEi8BIjVWA6w1BuA4AAABIjRW3NQIA6EoQAACQSIt8JEBIi0wkSEiLwUgrx0iD+AVyOkiNRwVIiUQkQEiNXCQwSIP5B0gPR1wkMEiNDHtBuAoAAABIjRW6NQIA6LWNAQBmiXR7CkiNRCQw6x9Ix0QkIAUAAABMjQ2ZNQIAugUAAABIjUwkMOi6EgAAD1fADxFEJFgPV8nzD39MJGgPEAAPEUQkWA8QSBAPEUwkaEiJcBBIx0AYBwAAAGaJMEiLVCRISIP6B3Y3SI0UVQIAAABIi0wkMEiLwUiB+gAQAAByGUiDwidIi0n4SCvBSIPoCEiD+B8Ph6MAAADoAxUAAEiNTCRYSIN8JHAHSA9HTCRYM9L/FcakAQCFwHUG/xVcpAEASItUJHBIg/oHdjNIjRRVAgAAAEiLTCRYSIvBSIH6ABAAAHIVSIPCJ0iLSfhIK8FIg+gISIP4H3ct6KIUAABIi42QAQAASDPM6DcUAABMjZwkoAIAAEmLWxBJi3MYSYt7IEmL413DSIl0JCBFM8lFM8Az0jPJ6Ea+AADMSIl0JCBFM8lFM8Az0jPJ6DG+AADMzMzMzEiJTCQISIlUJBBMiUQkGEyJTCQgVVNWV0FWQVdIjawkGPb//0iB7OgKAABIiwU+cwIASDPESImF0AkAAEUz/+iM/f//M9JBuAAIAABIjY3QAQAA6EiIAQAPV8APEUWoSI1NqP8Vx6MBAA+3RbQPt02yD7dVsEQPt1WuRA+3TapED7dFqIlEJDiJTCQwiVQkKESJVCQgSI0V1DMCAEiNjdABAADoqAwAAIXAD4hwBAAASI21KAoAALkABAAAK8hIY/lImEiNndABAABIjRxD6J3C//9IiXQkKEyJfCQgTIuNIAoAAEyLx0iL00iLCOh2twAATI0FuzMCALoABAAASI2N0AEAAOgOcwAATIl8JDhMiXwkMESJfCQoTIl8JCBBuf////9MjYXQAQAAM9K56f0AAP8VAKMBAExj8EGD/gEPjtsDAAAPV8APEUWATIl9kEyJfZhJi95Iv/////////9/TDv3D4fwAwAASIP7D3ckSIldkEjHRZgPAAAATIvDM9JIjU2A6BaHAQBGiHw1gOmTAAAASIvDSIPID0g7x3YtSLgAAAAAAAAAgEiDwCdIi8joWhIAAEiFwA+EgAMAAEiNcCdIg+bgSIlG+Os9SIv4uRYAAABIO8FID0L5SI1PAUiFyXUFSYv36yBIgfkAEAAAcg9IjUEnSDvBD4ZUAwAA66zoCRIAAEiL8EiJdYBIiV2QSIl9mEyLwzPSSIvO6H2GAQBGiDw2SI1FgEiDfZgPSA9HRYBMiXwkOEyJfCQwRIl0JChIiUQkIEG5/////0yNhdABAAAz0rnp/QAA/xXVoQEASP/LSItNkEg72XcYSIldkEiNRYBIg32YD0gPR0WAxgQDAOtLSIv7SCv5SItVmEiLwkgrwUg7+HcnSIldkEiNXYBIg/oPSA9HXYBIA9lMi8cz0kiLy+jjhQEAxgQfAOsPTIvPSIvXSI1NgOgeDQAAM9JBuAgCAABIjU3A6L2FAQBBuAQBAABIjVXASI0NXCkCAP8VrqABAI1I/w9XwA9XyQ8RRCRA8w9/TCRQgfkCAQAASI1MJEB3CUSLwEiNVcDrDUG4DgAAAEiNFecwAgDoegsAAJBIi3wkUEiLTCRYSIvBSCvHSIP4EXI7SI1HEUiJRCRQSI1cJEBIg/kHSA9HXCRASI0Me0G4IgAAAEiNFcIwAgDo5YgBAGZEiXx7IkiNRCRA6x9Ix0QkIBEAAABMjQ2gMAIAuhEAAABIjUwkQOjpDQAAD1fADxFEJGAPV8nzD39MJHAPEAAPEUQkYA8QSBAPEUwkcEyJeBBIx0AYBwAAAGZEiThIi1QkWEiD+gd2N0iNFFUCAAAASItMJEBIi8FIgfoAEAAAchlIg8InSItJ+EgrwUiD6AhIg/gfD4dKAQAA6DEQAABIjUwkYEiDfCR4B0gPR0wkYEyJfCQwx0QkKIAAAADHRCQgBAAAAEUzyboEAAAAQbgDAAAA/xVjnwEASIvYSItUJHhIg/oHdjpIjRRVAgAAAEyLRCRgSYvISIH6ABAAAHIZSIPCJ02LQPhJK8hIg+kISIP5Hw+H4AAAAEmLyOivDwAAZg9vBVsyAgDzD39EJHBmRIl8JGBIg/v/dDJEiX2gSI1VgEiDfZgPSA9HVYBMiXwkIEyNTaBEi0WQSIvL/xWpngEASIvL/xUAnwEAkEiLVZhIg/oPdi1I/8JIi02ASIvBSIH6ABAAAHIVSIPCJ0iLSfhIK8FIg+gISIP4H3ck6CwPAABIi43QCQAASDPM6MEOAABIgcToCgAAQV9BXl9eW13DTIl8JCBFM8lFM8Az0jPJ6Nm4AADM6Lf3///M6FH4//+QTIl8JCBFM8lFM8Az0jPJ6Li4AADMTIl8JCBFM8lFM8Az0jPJ6KO4AADMzMzMzMzMSIlcJAhIiXQkEEiJfCQYQVZIgewwAgAASIsFwW0CAEgzxEiJhCQgAgAAM9JIjUwk"
"IEG4AAIAAOjUggEASI0NHZACAP8VB54BAEhjNciPAgBMjTUZkAIAM9uL+4X2fh+D/gJyGkyLxkiNTCQgScHgA0mL1uhYhgEA/8c7/nz6SGPHSDvGfRxMi8ZIjUwkIEwrwEmNFMZJweADSI0MweguhgEASI0Nt48CAIkdaY8CAP8Vi50BAIX2fhwPH4AAAAAASItM3CAz0v8V858BAEj/w0g73nzrSIuMJCACAABIM8zoew0AAEyNnCQwAgAASYtbEEmLcxhJi3sgSYvjQV7DzEiJXCQYVVZXQVRBVUFWQVdIjawkUPr//0iB7LAGAABIiwW6bAIASDPESImFoAUAAEyL+kyL4UUz7USJbCRwSI1UJHD/FWefAQBBiwc5RCRwD4XHAwAASYvM/xVZnwEAhcAPhLYDAAAz0kG4AAIAAEiNTaDomIEBADPSQbgABAAASI2NoAEAAOiEgQEAQbgAAQAASI1VoEmLzP8VMZ8BAEG4AAIAAEiNlaABAABJi8z/FfOeAQAPV8APEUQkMA9XyfMPf0wkQEiNRaBIx8P/////TIvDSf/AZkY5LEB19kiNVaBIjUwkMOg0BwAAkEyNBWwtAgBIjVQkMEiNTCRQ6O0EAABIi/hIjYWgAQAASIvTSP/CZoM8UAB19kiLTxBMi0cYSYvASCvBSDvQdy9MjTQKTIl3EEiL90mD+Ad2A0iLN0yNBBJIjQxOSI2VoAEAAOh7hAEAZkaJLHbrF0iJVCQgTI2NoAEAAEiLz+iQCQAASIv4D1fADxFEJHgPV8nzD39NiA8QBw8RRCR4DxBPEA8RTYhMiW8QSMdHGAcAAABmRIkvSItUJGhIg/oHdjdIjRRVAgAAAEiLTCRQSIvBSIH6ABAAAHIZSIPCJ0iLSfhIK8FIg+gISIP4Hw+HgQIAAOjXCwAAZg9vBYMuAgDzD39EJGBmRIlsJFBIi1QkSEiD+gd2P0iNFFUCAAAASItMJDBIi8FIgfoAEAAAchlIg8InSItJ+EgrwUiD6AhIg/gfD4dAAgAA6IELAABmD28FLS4CAPMPf0QkQGZEiWwkME2LdxBNhfZ0XGZBgz4AdFWQSP/DZkGDPF4AdfVIO12ID4drAQAASIv7SYv1Dx9EAABIjUwkeEiDfZAHSA9HTCR4SAPOTIvDSYvW6JK1AACFwHQSSIPGAkj/x0g7fYh20eksAQAAQYtXCEmLzP8V/5wBAIXAD4SxAAAASI0NkIwCAP8VepoBAEGL1UyNDZCMAgBMYwUxjAIARYXAfhRJi8GQTDkgdB//wkiDwAhBO9B88EGD+EB9Dk+JJMFB/8BEiQUEjAIASI0NRYwCAP8VH5oBAEH/RxhBi08Ehcl0JYPpAXQXg/kBdAlMjQUaKwIA6xlMjQX5KgIA6xBMjQXoKgIA6wdMjQXTKgIASI2FoAEAAEiJRCQgTI1NoEmL1EiNDf0qAgDo+PX//+tmQf9HHP8VtJkBAEGLVwSF0nQlg+oBdBeD+gF0CUyNBbsqAgDrGUyNBZoqAgDrEEyNBYkqAgDrB0yNBXQqAgBIjY2gAQAASIlMJChIjU2gSIlMJCBEi8hJi9RIjQ0GKwIA6JH1//+QSItVkEiD+gd2M0iNFFUCAAAASItMJHhIi8FIgfoAEAAAchVIg8InSItJ+EgrwUiD6AhIg/gfdzTonwkAALgBAAAASIuNoAUAAEgzzOgvCQAASIucJAAHAABIgcSwBgAAQV9BXkFdQVxfXl3DTIlsJCBFM8lFM8Az0jPJ6DyzAACQTIlsJCBFM8lFM8Az0jPJ6CezAACQTIlsJCBFM8lFM8Az0jPJ6BKzAADMzMzMzMxIiVwkIFVIi+xIg+xgSIsFPGgCAEgzxEiJRfCL2YP5Ag+HCAEAAIXJdRjoQfr//0iNDdIqAgDopfT//zPA6f8AAABIiXQkeEiNNd4qAgBIibwkgAAAADP/SIl90Il92EiJfehIiXXg/xV7mAEAiV3Ui8uJRdBIjVXQSIl14IXbdGSD6QF0QoP5AUiNDeD6//90IIl92P8VnZoBAIXbdFaD6wF0OIP7AXQWTI0FGCkCAOtKx0XYEQAAAP8VeZoBAEyNBeooAgDrNEiNDaH6///HRdgBAAAA/xVcmgEATI0FxSgCAOsXSI0NhPr//4l92P8VQ5oBAEyNBaAoAgCLRexIjQ0qKgIAi1XQTIvOiUQkKItF6IlEJCDoxPP//4tF6EiLvCSAAAAASIt0JHjrE4vTSI0NmSkCAOik8///uP////9Ii03wSDPM6IMHAABIi5wkiAAAAEiDxGBdw8zMzMzMSIlcJBhIiXwkIEFWSIPsQEiL2k2LyEjHwv////9Ii/lFM/ZI/8JmRTk0UHX2TItDGEiLSxBJi8BIK8FIO9B3P0iJbCRQSI0sCkiJdCRYSIvzSIlrEEmD+Ad2A0iLM0yNBBJJi9FIjQxO6HJ/AQBmRIk0bkiLdCRYSItsJFDrEEiLy0iJVCQg6IQEAABIi9gPV8BIi8cPEQdMiXcQTIl3GA8QAw8RBw8QSxAPEU8QSIt8JGhMiXMQSMdDGAcAAABmRIkzSItcJGBIg8RAQV7DzEiJVCQQTIlEJBhMiUwkIFNWV0iD7DBIi/pIjXQkYEiL2ej6tf//SIl0JChMi89BuAAEAABIx0QkIAAAAABIi9NIiwjo0KoAAIXAuf////8PSMFIg8QwX15bw8zMzMzMzEBTSIPsMEiLURhIi9lIg/oHdjFIiwlIjRRVAgAAAEiB+gAQAAByGEiLQfhIg8InSCvISIPpCEiD+R93H0iLyOhYBgAAM8BIx0MYBwAAAEiJQxBmiQNIg8QwW8MzwEUzyUUzwEiJRCQgM9IzyegLsAAAzMzMzMzMzMzMzMzMzMzMQFNIg+wwSItRGEiL2UiD+g92LEiLCUj/wkiB+gAQAAByGEiLQfhIg8InSCvISIPpCEiD+R93IUiLyOjdBQAASMdDEAAAAABIx0MYDwAAAMYDAEiDxDBbw0UzyUjHRCQgAAAAAEUzwDPSM8nojK8AAMzMzMzMzMzMzMzMzMzMzMxAU1ZBVkFXSIPsOEm+/v///////39Ji9hMi/pIi/FNO8YPhw4BAABIiWwkeEiD+wd3LUiJWRBIA9tMi8NIx0EYBwAAAOhnfQEAM+1miSwzSItsJHhIg8Q4QV9BXl5bw0iLw0iJfCQwSIPIBzPtSTvGdj9IuP////////9/SI0MAEiB+QAQAAByVEiNQSdIO8EPhpkAAABIi8jowgQAAEiFwHR3SI14J0iD5+BIiUf46zS5CgAAAEyL8Eg7wUi4/////////39MD0LxSY1OAUg7yHdcSAPJdahIi/3rCOh+BAAASIv4SIleEEmL10gD20iJPkyLw0yJdhhIi8/or3wBAGaJLDtIi3wkMEiLbCR4SIPEOEFfQV5eW8NFM8lIiWwkIEUzwDPSM8noTq4AAMzoLO3//8zoxu3//8zMzMzMzEyL3FNVVkFVSIPsSEiLaRBIu/////////9/SIvDTYvpSCvFSIvxSDvCD4JmAQAASYl7GE2JY9hMi2EYTYlz0EyNNCpJi9ZNiXvISIPKD0g703dESYvMSIvDSNHpSCvBTDvgdzNJjQQMSIvaSDvQSA9C2EiNSwFIhcl1BDP/601IgfkAEAAAcjxIjUEnSDvBD4b6AAAA6w5IuAAAAAAAAACASIPAJ0iLyOhzAwAASIXAD4TAAAAASI14J0iD5+BIiUf46wjoVwMAAEiL+EyJdhBMjTQvSIleGE6NPC9Mi8VIi89Jg/wPdk1Iix5Ii9PofXsBAE2LxTPSSYvO6LB3AQBJjVQkAUHGBC8ASIH6ABAAAHIYSItD+EiDwidIK9hIg+sISIP7H3dOSIvYSIvL6CkDAADrGkiL1ugzewEATYvFM9JJi87oZncBAEHGBC8ASIk+SIvGTIt0JDhMi2QkQEiLvCSAAAAATIt8JDBIg8RIQV1eXVvDRTPJSMdEJCAAAAAARTPAM9IzyeiurAAAzOiM6///zOgm7P//zMzMzMzMTIvcU1ZBVUFXSIPsSEyLeRBIu/7///////9/SIvDTYvpSSvHSIvxSDvCD4KRAQAASYlrGEUzwEqNLDpJiXvYSIvVTYlj0EiDygdNiXPITItxGEg703dASYvOSIvDSNHpSCvBTDvwdy9JjQQOSIvaSDvQSA9C2Ei4/////////39IjUsBSDvID4cuAQAASAPJdRNBi/jrS0i4/////////39IjQwASIH5ABAAAHIsSI1BJ0g7wQ+GAAEAAEiLyOi9AQAASIXAD4TYAAAASI14J0iD5+BIiUf46wjooQEAAEiL+EiLhCSQAAAAT40EP0iJbhBNjSQ4SIleGEiLz0iNLABJA8dMjTxHSYP+B3ZSSIseSIvT6Ld5AQBMi8VJi9VJi8zoqXkBADPJSo0UdQIAAABmQYkPSIH6ABAAAHIYSItD+EiDwidIK9hIg+sISIP7H3dTSIvYSIvL6F4BAADrHEiL1uhoeQEATIvFSYvVSYvM6Fp5AQAzyWZBiQ9IiT5Ii8ZMi2QkOEiLfCRASIusJIAAAABMi3QkMEiDxEhBX0FdXlvDM8lIiUwkIEUzyTPJRTPAM9Lo4qoAAMzowOn//8zoWur//8zMzMzMzMzMzMxIg+wohdJ0FYP6AXUu/xXNkAEAuAEAAABIg8Qow+i+5f//6Any////FXuQAQCL0EiNDTIjAgDoZez//7gBAAAASIPEKMPMzMzMzMzMzMzMzLhQU1ZOw8zMzMzMzMzMzMy4AAACAMPMzMzMzMzMzMzM6Uv3///MzMzMzMzMzMzMzMzMzMzMzGZmDx+EAAAAAABIOw15XwIAdRBIwcEQZvfB//91AcNIwckQ6foDAADMzEBTSIPsIEiL2esPSIvL6EGsAACFwHQTSIvL6K2sAABIhcB050iDxCBbw0iD+/90BuhTBgAAzOjF6P//zOlnBgAAzMzMQFNIg+wgSI0F55IBAEiL2UiJAfbCAXQKuhgAAADo1v///0iLw0iDxCBbw8xIg+wohdJ0OYPqAXQog+oBdBaD+gF0CrgBAAAASIPEKMPougcAAOsF6IsHAAAPtsBIg8Qow0mL0EiDxCjpDwAAAE2FwA+VwUiDxCjpGAEAAEiJXCQISIl0JBBIiXwkIEFWSIPsIEiL8kyL8TPJ6CoIAACEwA+EyAAAAOixBgAAitiIRCRAQLcBgz1ZbwIAAA+FxQAAAMcFSW8CAAEAAADo/AYAAITAdE/o/woAAOg+BgAA6F0GAABIjRWqkQEASI0Ng5EBAOjeqwAAhcB1KeiZBgAAhMB0IEiNFWKRAQBIjQ1TkQEA6HqrAADHBfRuAgACAAAAQDL/isvo/ggAAECE/3U/6EQJAABIi9hIgzgAdCRIi8joSwgAAITAdBhMi8a6AgAAAEmLzkiLA0yLDd6QAQBB/9H/BRVpAgC4AQAAAOsCM8BIi1wkMEiLdCQ4SIt8JEhIg8QgQV7DuQcAAADo/AgAAJDMzMxIiVwkCFdIg+wwQIr5iwXVaAIAhcB/DTPASItcJEBIg8QwX8P/yIkFvGgCAOiXBQAAitiIRCQggz1CbgIAAnU26KsGAADoTgUAAOgxCgAAxwUnbgIAAAAAAIrL6DQIAAAz0kCKz+hOCAAAD7bY6K4GAACLw+ujuQcAAADoeAgAAJCQzMxIi8RIiVggTIlAGIlQEEiJSAhWV0FWSIPsQEmL8Iv6TIvxhdJ1DzkVOGgCAH8HM8Dp5QAAAI1C/4P4AXdASIsFoJABAEiFwHUFjVgB6wj/FdCPAQCL2IlcJDCF2w+ErgAAAEyLxovXSYvO6KX9//+L2IlEJDCFwA+EkwAAAEyLxovXSYvO6Gr8//+L2IlEJDCD/wF1NoXAdTJMi8Yz0kmLzuhO/P//SIX2D5XB6Mv+//9IiwUskAEASIXAdA5Mi8Yz0kmLzv8VWY8BAIX/dAWD/wN1PEyLxovXSYvO6DP9//+L2IlEJDCFwHQlSIsF8o8BAEiFwHUFjVgB6xBMi8aL10mLzv8VGo8BAIvYiVwkMOsGM9uJXCQwi8NIi1wkeEiDxEBBXl9ew0iJXCQISIl0JBBXSIPsIEmL+IvaSIvxg/oBdQXoCwMAAEyLx4vTSIvOSItcJDBIi3QkOEiDxCBf6Zv+///MzMxAU0iD7CBIi9kzyf8Vu4wBAEiLy/8VqowBAP8VjIsBAEiLyLoJBADASIPEIFtI/yWgjAEASIlMJAhIg+w4uRcAAAD/FZSMAQCFwHQHuQIAAADNKUiNDVJnAgDozQEAAEiLRCQ4SIkFOWgCAEiNRCQ4SIPACEiJBclnAgBIiwUiaAIASIkFk2YCAEiLRCRASIkFl2cCAMcFbWYCAAkEAMDHBWdmAgABAAAAxwVxZgIAAQAAALgIAAAASGvAAEiNDWlmAgBIxwQBAgAAALgIAAAASGvAAEiLDcFaAgBIiUwEILgIAAAASGvAAUiLDexaAgBIiUwEIEiNDYiOAQDo//7//5BIg8Q4w8xIg+wouQgAAADoBgAAAJBIg8Qow4lMJAhIg+wouRcAAAD/Fa2LAQCFwHQIi0QkMIvIzSlIjQ1qZgIA6HUAAABIi0QkKEiJBVFnAgBIjUQkKEiDwAhIiQXhZgIASIsFOmcCAEiJBatlAgDHBZFlAgAJBADAxwWLZQIAAQAAAMcFlWUCAAEAAAC4CAAAAEhrwABIjQ2NZQIAi1QkMEiJFAFIjQ3WjQEA6E3+//+QSIPEKMPMzMxIiVwkIFdIg+xASIvZ/xXdigEASIu7+AAAAEiNVCRQSIvPRTPA/xXNigEASIXAdDVIi1QkUEiNTCRYSMdEJDgAAAAATIvISIlMJDBMi8dIjUwkYEiJTCQoM8lIiVwkIP8Vm4oBAEiLXCRoSIPEQF/DQFNWV0iD7EBIi9n/FW+KAQBIi7P4AAAAM/9FM8BIjVQkYEiLzv8VXYoBAEiFwHQ8SItUJGBIjUwkaEjHRCQ4AAAAAEyLyEiJTCQwTIvGSI1MJHBIiUwkKDPJSIlcJCD/FSuKAQD/x4P/AnyuSIPEQF9eW8NIjQUdjQEASMdBEAAAAABIiUEISI0F+owBAEiJAUiLwcPMzMxIg+xISI1MJCDozv///0iNFbNFAgBIjUwkIOhBHQAAzOmzpgAAzMzMSIlcJBhVSIvsSIPsMEiLBZxYAgBIuzKi3y2ZKwAASDvDdXdIjU0QSMdFEAAAAAD/FdOJAQBIi0UQSIlF8P8VvYkBAIvASDFF8P8V+YgBAIvASI1NGEgxRfD/FZmJAQCLRRhIjU3wSMHgIEgzRRhIM0XwSDPBSLn///////8AAEgjwUi5M6LfLZkrAABIO8NID0TBSIkFFlgCAEiLXCRQSPfQSIkFR1gCAEiDxDBdw8xIjQ3ZaAIASP8lUokBAMzMSI0NyWgCAOksHQAASI0FzWgCAMNIg+wo6NOn//9Igwgk6Ob///9IgwgCSIPEKMPMSIPsKOiPBwAAhcB0IWVIiwQlMAAAAEiLSAjrBUg7yHQUM8DwSA+xDZRoAgB17jLASIPEKMOwAev3zMzMSIPsKOhTBwAAhcB0B+iqBAAA6xnoOwcAAIvI6PirAACFwHQEMsDrB+i3rwAAsAFIg8Qow0iD7CgzyegtAQAAhMAPlcBIg8Qow8zMzEiD7CjoyxwAAITAdQQywOsS6JayAACEwHUH6MkcAADr7LABSIPEKMNIg+wo6I+yAADoshwAALABSIPEKMPMzMxIiVwkCEiJbCQQSIl0JBhXSIPsIEmL+UmL8IvaSIvp6KwGAACFwHUWg/sBdRFMi8Yz0kiLzUiLx/8V2okBAEiLVCRYi0wkUEiLXCQwSItsJDhIi3QkQEiDxCBf6aykAABIg+wo6GcGAACFwHQQSI0NlGcCAEiDxCjpP7AAAOjaqAAAhcB1Bei1qAAASIPEKMNIg+woM8noLbIAAEiDxCjpMBwAAEiD7CiFyXUHxgVNZwIAAeh4AwAA6K8bAACEwHUEMsDrFOiOsQAAhMB1CTPJ6OMbAADr6rABSIPEKMPMzEBTSIPsIIA9FGcCAACL2XVng/kBd2ro1QUAAIXAdCiF23UkSI0N/mYCAOjxrwAAhcB1EEiNDQZnAgDo4a8AAIXAdC4ywOszZg9vBRmKAQBIg8j/8w9/Bc1mAgBIiQXWZgIA8w9/BdZmAgBIiQXfZgIAxgWpZgIAAbABSIPEIFvDuQUAAADo/gAAAMzMSIPsGEyLwbhNWgAAZjkFeZX//3V4SGMNrJX//0iNFWmV//9IA8qBOVBFAAB1X7gLAgAAZjlBGHVUTCvCD7dRFEiDwhhIA9EPt0EGSI0MgEyNDMpIiRQkSTvRdBiLSgxMO8FyCotCCAPBTDvAcghIg8Io698z0kiF0nUEMsDrFIN6JAB9BDLA6wqwAesGMsDrAjLASIPEGMNAU0iD7CCK2ei/BAAAM9KFwHQLhNt1B0iHFdZlAgBIg8QgW8NAU0iD7CCAPctlAgAAitl0BITSdQzoTrAAAIrL6G8aAACwAUiDxCBbw8zMzEiNBTV5AgDDxwXSZQIAAAAAAMPMSIlcJAhVSI2sJED7//9IgezABQAAi9m5FwAAAP8VroUBAIXAdASLy80puQMAAADowP///zPSSI1N8EG40AQAAOh7aQEASI1N8P8VUYUBAEiLnegAAABIjZXYBAAASIvLRTPA/xU/hQEASIXAdD9Ii5XYBAAASI2N4AQAAEjHRCQ4AAAAAEyLyEiJTCQwTIvDSI2N6AQAAEiJTCQoSI1N8EiJTCQgM8n/FQOFAQBIi4XIBAAASI1MJFBIiYXoAAAAM9JIjYXIBAAAQbiYAAAASIPACEiJhYgAAADo4WgBAEiLhcgEAABIiUQkYMdEJFAVAABAx0QkVAEAAAD/FfeEAQCL2DPJSI1EJFBIiUQkQEiNRfBIiUQkSP8VooQBAEiNTCRA/xWPhAEAhcB1DYP7AXQIjUgD6Lr+//9Ii5wk0AUAAEiBxMAFAABdw8xIiVwkCFdIg+wgSI0dkyICAEiNPYwiAgDrEkiLA0iFwHQG/xU8hgEASIPDCEg733LpSItcJDBIg8QgX8NIiVwkCFdIg+wgSI0dZyICAEiNPWAiAgDrEkiLA0iFwHQG/xUAhgEASIPDCEg733LpSItcJDBIg8QgX8PCAADMSIlcJBBIiWwkGEiJdCQgV0iD7BAzwDPJD6KB8W50ZWyB8mluZUkL0YvouAEAAACB80dlbnUL041I/w+ii/l1XiXwP/8PSMcF2FICAACAAABIxwXVUgIA/////z3ABgEAdCg9YAYCAHQhPXAGAgB0GgWw+fz/g/ggdyRIuQEAAQABAAAASA+jwXMURIsFf2MCAEGDyAFEiQV0YwIA6wdEiwVrYwIARTPJQYvxRYvRRYvZg/0HfEBBjUEHM8kPoovyRIvLD7rjCXMLQYPIAkSJBTxjAgCD+AF8DbgHAAAAjUj6D6JEi9K4JAAAADvofAczyQ+iRIvbSIsFG1ICAEiD4P7HBRVSAgABAAAAxwUPUgIAAgAAAEiJBfxRAgAPuucUcx9Ig+DvxwXwUQIAAgAAAEiJBeFRAgDHBeNRAgAGAAAAD7rnGw+DMwEAADPJDwHQSMHiIEgL0EiJVCQgD7rnHA+D/AAAAEiLRCQgJAY8Bg+F7QAAAIsFqVECALLgg8gIxwWWUQIAAwAAAIkFlFECAEH2wSB0YoPIIMcFfVECAAUAAACJBXtRAgC5AAAD0EiLBWNRAgBEI8lIg+D9SIkFVVECAEQ7yXU3SItEJCAiwjrCdSVIiwU+UQIAgw1DUQIAQEiD4NvHBTFRAgAGAAAASIkFIlECAOsHSIsFGVECAA+65hdzDEgPuvAYSIkFB1ECAEEPuuITc0pIi0QkICLCOsJ1P0GLy0GLw0jB6RAl/wAEAIPhBokF0WECAEiBySkAAAFI99FIIw3MUAIASIkNxVACADwBdgtIg+G/SIkNtlACAEEPuuIVcxVIi0QkIEgPuuATcwlID7o1mlACAAdIi1wkKDPASItsJDBIi3QkOEiDxBBfw8zMzLgBAAAAw8zMM8A5BbR0AgAPlcDDzMzMzMzMzMzMzMzMQFNIg+wgSIvZSIvCSI0N/YMBAA9XwEiJC0iNUwhIjUgIDxEC6K8RAABIjQVghAEASIkDSIvDSIPEIFvDQFNIg+wwSIvZxkQkKAFIi8JIjQ28gwEAD1fASIlEJCBIiQtIjVMISI1MJCAPEQLoaBEAAEiNBRmEAQBIiQNIi8NIg8QwW8PMQFNIg+wgSIvZSIvCSI0NeYMBAA9XwEiJC0iNUwhIjUgIDxEC6CsRAABIjQXEgwEASIkDSIvDSIPEIFvDSIPsSEiL0UiNTCQg6Gv///9IjRWIPAIASI1MJCDothMAAMzMSIvETIlIIEyJQBhIiVAQSIlICFNIg+xgSIvZx0DYAAAAAEiJSOhMiUDw6FUVAABIjVQkUIsLSItAEP8VDIIBAMdEJEAAAAAA6wCLRCRASIPEYFvDSIvETIlIIEyJQBhIiVAQSIlICFNIg+xgSIvZx0DYAAAAAEiJSOhMiUDw6AEVAABIjVQkUIsLSItAEP8VuIEBAMdEJEAAAAAA6wCLRCRASIPEYFvDSIlcJAhIiWwkEEiJdCQYV0iD7CCLeQyL8kiL6YX/dCuNX/+L++iyFAAASI0Um0iLQGBIjQyQSGNFEEgDwTtwBH4FO3AIfgaF23XVM8BIi1wkMEiLbCQ4SIt0JEBIg8QgX8PMzEiLxEiJWAhIiWgQSIlwGEiJeCCKGUyNUQGIGkGL8UiNLfuN//9Ni8hMi9pIi/n2wwR0I0EPtgqD4Q9ID76EKZD0AQCKjCmg9AEATCvQQYtC/NPoiUIE9sMIdApBiwJJg8IEiUII9sMQdApBiwJJg8IEiUIMM9JNjUIEOFQkKHVh9sMCdFxBiVMQQTkSdEpJYwJMA8hBD7YJg+EPSA++hCmQ9AEAiowpoPQBAEwryEWLUfxB0+pFhdJ0LkGLAUGLSQRNjUkIO8Z0Cf/CQTvScurrFkGJSxDrELkHAAAAzSnrB0GLAkGJQxD2wwF0JEEPtgiD4Q9ID76UKZD0AQCKjCmg9AEATCvCQYtQ/NPqQYlTFEiLXCQITCvHSItsJBBJi8BIi3QkGEiLfCQgw0BTSIPsIEiL2kiL0UiLy+gsFQAAi9BIi8voUv7//0iFwA+VwEiDxCBbw8zMigIkAcPMzMxIiVwkCEiJdCQQV0iD7CBMjUwkSEmL2EiL+uh5AAAASIvXSIvLSIvw6N8UAACL0EiLy+gF/v//SIXAdQZBg8n/6wREi0gETIvDSIvXSIvO6KQ8AABIi1wkMEiLdCQ4SIPEIF/DSIPsKEH2AAFIiwlIiUwkMHQNQYtAFEiLDAhIiUwkMEGDyf9IjUwkMOjzPQAASIPEKMPMzEiJXCQQSIlsJBhIiXQkIFdBVEFVQVZBV0iD7CBBi2gMTIvpSYvISYvxTYv4TIvi6EAUAABNi1UARIvwTIkW62tJY0cQjU3/SYt8JAiL6UiNDIlIjRyIRDt0OwR+TkQ7dDsIf0dJiwwkSI1UJFBFM8D/Fcp8AQBMY0Q7EDPJTANEJFBEi0w7DESLEEWFyXQXSY1QDEhjAkk7wnQW/8FIg8IUQTvJcu1BO8lyBoXtdZHrFEmLRQBIjQyJSWNMiBBIiwwBSIkOSItcJFhIi8ZIi3QkaEiLbCRgSIPEIEFfQV5BXUFcX8PMzMxIiwFIi9FJiQFB9gABdA5Bi0gUSIsCSIsMAUmJCUmLwcPMzMxIiVwkCEiJbCQQSIl0JBhXQVRBVUFWQVdIg+xASIucJJAAAABMi/pIi/FJi9FIi8tJi/lFi/CLawzoKhMAAEUz0kSLyIXtD4TkAAAASIt/CEGDzP9MY1sQRYvERYvsi9WNQv9IjQyAjRqL0EiNBI9GO0wYBH4LRjtMGAgPjpwAAACF0nXbTYvKQYvSSo0MH02FyXQR"
"QYtBBDkBfh5Bi0EIOUEEfxVEOzF8EEQ7cQR/CkU7xESL6kQPRML/wkiDwRQ71XLLQYvCTIl8JCBMjVwkQEyJfCQwSYtbMEU7xEmLazhBD0XAiUQkKEGNRQEPEEQkIEQPRdBIi8ZEiVQkOA8QTCQw8w9/BvMPf04QSYtzQEmL40FfQV5BXUFcX8ONQ/9IjQSATI0Mh00Dy+lY////6POlAADMzMxIi8RIiVgISIloEEiJcBhIiXggQVRBVkFXSIPsYEiJVCQgSIvaDylw2EiL6UiJVCQwM/+JfCQoSI1QyA8odCQgSIvLZg9/cMhFi/Az9uhSAwAARIs7RTPSRYX/D4TQAAAATItbCEyNJXiJ//9Ii0MYRDvwfB9IweggRDvwfxaF/0GLwkGL8g9Ex4lEJCiL+A8odCQgQQ+2C0mL04PhD0H/wk4PvowhkPQBAEKKjCGg9AEASSvRi0L8SIlTCNPoiUMYD7YKSYvTg+EPTg++hCGQ9AEAQoqMIaD0AQBJK9BJK9GLQvzT6EiJUwiJQxwPtgqD4Q9KD76EIZD0AQBCiowhoPQBAEwr2E0r2E0r2UGLQ/zT6EyJWwiJQyBBiwNJg8METIlbCIlDJEU71w+FO//////GZg9/dCRASI1UJECJdCQ4SIvL6FoCAAAPEEQkMEyNXCRgSIvFSYtbIEmLczBJi3s48w9/dQAPKHQkUPMPf0UQSYtrKEmL40FfQV5BXMNAVUiNbCThSIHs4AAAAEiLBU9IAgBIM8RIiUUPTItVd0iNBY19AQAPEABMi9lIjUwkMA8QSBAPEQEPEEAgDxFJEA8QSDAPEUEgDxBAQA8RSTAPEEhQDxFBQA8QQGAPEUlQDxCIgAAAAA8RQWAPEEBwSIuAkAAAAA8RQXAPEYmAAAAASImBkAAAAEiNBZAxAABJiwtIiUWPSItFT0iJRZ9IY0VfSIlFp0iLRVdIiUW3D7ZFf0iJRcdJi0JASIlEJChJi0IoTIlNl0UzyUyJRa9MjUQkMEiJVb9JixJIiUQkIEjHRc8gBZMZ/xXueAEASItND0gzzOjq5///SIHE4AAAAF3DzEBVSI1sJOFIgezgAAAASIsFS0cCAEgzxEiJRQ9Mi1V3SI0F6XsBAA8QAEyL2UiNTCQwDxBIEA8RAQ8QQCAPEUkQDxBIMA8RQSAPEEBADxFJMA8QSFAPEUFADxBAYA8RSVAPEIiAAAAADxFBYA8QQHBIi4CQAAAADxFBcA8RiYAAAABIiYGQAAAASI0FeDIAAEiJRY9Ii0VPSIlFn0hjRV9MiUWvTItFb0iJRacPtkV/SIlFx0mLSBhNi0AgSQNKCE0DQghIY0VnSIlF50mLQkBIiUQkKEmLQihMiU2XRTPJSIlNt0mLC0iJVb9JixJMiUXXTI1EJDBIiUQkIEjHRc8gBZMZ/xXOdwEASItND0gzzOjK5v//SIHE4AAAAF3DzEiJXCQISIl8JBBMi0EQSI09K4b//0yJQQhMi9lBD7YIg+EPSA++hDmQ9AEAiow5oPQBAEwrwEGLQPzT6EGJQxhNiUMIQQ+2CIPhD0gPvoQ5kPQBAIqMOaD0AQBMK8BBi0D8TYlDCNPoQYlDHEEPtgiD4Q9ID76EOZD0AQCKjDmg9AEATCvAQYtA/E2NUARNiUMI0+iDeggAQYlDIEGLAE2JUwhBiUMkD4QxAQAAi1oIQQ+2CkmL0oPhD0wPvow5kPQBAIqMOaD0AQBJK9GLQvxJiVMI0+hBiUMYD7YKSYvSg+EPTA++hDmQ9AEAiow5oPQBAEkr0Ekr0YtC/EmJUwjT6EGJQxwPtgqD4Q9ID76EOZD0AQCKjDmg9AEATCvQTSvQTSvRQYtC/E2JUwjT6EGJQyBBiwJJg8IETYlTCEmL0kGJQyRBD7YKg+EPTA++jDmQ9AEAiow5oPQBAEkr0YtC/EmJUwjT6EGJQxgPtgpJi9KD4Q9MD76EOZD0AQCKjDmg9AEASSvQSSvRi0L80+hJiVMIQYlDHA+2CoPhD0gPvoQ5kPQBAIqMOaD0AQBMK9BNK9BNK9FBi0L80+hNiVMIQYlDIEGLAkmDwgRNiVMIQYlDJEiD6wEPhdL+//9Ii1wkCEiLfCQQw8zMzEBTSIPsIEiL2UiJEeibCgAASDtYWHML6JAKAABIi0hY6wIzyUiJSwjofwoAAEiJWFhIi8NIg8QgW8PMzEiJXCQIV0iD7CBIi/noXgoAAEg7eFh1NehTCgAASItQWEiF0nQnSItaCEg7+nQKSIvTSIXbdBbr7egyCgAASIlYWEiLXCQwSIPEIF/D6NKfAADMzEiD7CjoEwoAAEiLQGBIg8Qow8zMSIPsKOj/CQAASItAaEiDxCjDzMxAU0iD7CBIi9no5gkAAEiJWGBIg8QgW8NAU0iD7CBIi9nozgkAAEiJWGhIg8QgW8NIi8RIiVgQSIloGEiJcCBXSIPsQEmLWQhJi/lJi/BIiVAISIvp6JoJAABIiVhgSItdOOiNCQAASIlYaOiECQAASItXOEyLz0yLxosKSI1UJFBIA0hgM8CIRCQ4SIlEJDCJRCQoSIlMJCBIi83omyoAAEiLXCRYSItsJGBIi3QkaEiDxEBfw8zMSIvESIlYEEiJaBhIiXAgV0iD7GBJi1kISYv5SYvwxkDYAEiL6UjHQNwAAAAASMdA5AAAAADHQOwAAAAASIlQCOj3CAAASIlYYEiLXTjo6ggAAEiJWGjo4QgAAEiLTzhIjVQkQEyLTxBMi0cIxkQkIACLCUgDSGBFiwnoRfT//8ZEJDgASI1EJEBIx0QkMAAAAABIjVQkcMdEJCgAAAAATIvPTIvGSIlEJCBIi83o2ikAAEyNXCRgSYtbGEmLayBJi3MoSYvjX8NIhcl0bohUJBBIg+xIgTljc23gdVqDeRgEdVSLQSA9IAWTGXQKBd/6bOaD+AF3QEiLQTBIhcB0N0hjUASF0nQRSANROEiLSSjoJwAAAOsg6x72ABB0GUiLQShIiwhIhcl0DUiLAUiLQBD/Fc10AQBIg8RIw0j/4sxAU0iD7CBIi9no7gcAAEiLUFjrCUg5GnQSSItSCEiF0nXyjUIBSIPEIFvDM8Dr9sxIYwJIA8GDegQAfBZMY0oESGNSCEmLDAlMYwQKTQPBSQPAw8xIiVwkCFdIg+wgSIs5SIvZgT9SQ0PgdBKBP01PQ+B0CoE/Y3Nt4HQi6xPoeQcAAIN4MAB+COhuBwAA/0gwSItcJDAzwEiDxCBfw+hZBwAASIl4IEiLWwjoTAcAAEiJWCjoy5wAAMzMzEiD7Cjov5wAAMzMzEiJXCQISIl8JBAPthpIi/pMi8GE23UISIvB6ckBAACDPQ5BAgACQbr/DwAARY1a8Q+N0AAAAIvLD1fbweEIC8tmD27B8g9wyABmD3DhAEmLwEkjwkk7w3co80EPbwBmD2/IZg90xGYPdMsPVshmD9fBhcB1BkmDwBDr0w+8wEwDwEGAOAAPhFsBAABBOhh1ZkmL0EyLz0mLwUkjwkk7w3dCSIvCSSPCSTvDdzfzQQ9vCfMPbwJmD2/RZg90y2YPdNBmD3TTD1bRZg/XwoXAdQpIg8IQSYPBEOu8D7zISAPRTAPJQYoBhMB0FDgCdQhI/8JJ/8HroEn/wOlQ////SYvA6eIAAABIi8dJI8JJO8N3BvMPbwLrOA9XwEiLz7oQAAAAD77DRIrLZg9z2AFmDzogwA9IjUEBhNt0AooYRYTJSA9EwUiLyEiD6gF11YofSYvASSPCSTvDdyPzQQ9vCGYPOmPBDHYGSYPAEOvic3dmDzpjwQxIY8FMA8DrC0GAOAB0Y0E4GHVWSYvQTIvPSIvCSSPCSTvDdylJi8FJI8JJO8N3HvMPbwrzQQ9vEWYPOmPRDHEpD4hD////uBAAAADrFEGKAYTAD4Qx////OAJ1DbgBAAAASAPQTAPI67BJ/8Dpaf///zPASItcJAhIi3wkEMPMTIvBRA+3yjPJgz0wPwIAAn0vSYvQQQ+3AEmDwAJmhcB180mD6AJMO8J0CmZFOQh18UmLwMNmRTkISQ9EyEiLwcNIi9HrEmZFOQhJD0TQZkE5CHRXSYPAAkGNQAGoDnXmZkE7yXUkuAEA//9mD27I6wRJg8AQ80EPbwBmDzpjyBV170hjwUmNBEDDZkEPbsnzQQ9vAGYPOmPIQXMHSGPBSY0UQHQGSYPAEOvkSIvCw8xIiVwkCEiJbCQQSIl0JBhXSIPsIIB5CABIi/pIi9l0P0iLCUiFyXQ36GubAABIjWgBSIvN6GuLAABIi/BIi8hIhcB0FEyLA0iL1ejRmgAAM8lIiTfGRwgB6NuLAADrCkiLA0iJAsZCCABIi1wkMEiLbCQ4SIt0JEBIg8QgX8PMzEBTSIPsIIB5CABIi9l0CEiLCeihiwAAxkMIAEjHAwAAAABIg8QgW8NIiVwkCEiJbCQQSIl0JBhXQVRBVUFWQVdIg+xASIvxTYv5SYvISYvoTIvq6OQ2AABNi2cITYs3SYtfOE0r9PZGBGZBi39ID4XxAAAASIl0JDBIiWwkOOnOAAAAi89IA8mL74tEywRMO/APgrgAAACLRMsITDvwD4OrAAAAg3zLEAAPhKAAAACDfMsMAXQbi0TLDEmL1UkDxEiNTCQw/9CFwA+IjwAAAH5+gT5jc23gdShIgz2/cgEAAHQeSI0NtnIBAOiZTQEAhcB0DroBAAAASIvO/xWfcgEASI1FAUG4AQAAAEgDwEmL1YsMw0kDzOjsNQAARIsOSI1FAUgDwEyLxkmLzYsUw0mLR0BJA9RIiUQkKEmLRyhIiUQkIP8V5m0BAOjpNQAA/8c7Ow+CKv///+m+AAAAM8DpvAAAAEmLbyBJK+zpnwAAAESLz00DyUKLRMsETDvwD4KJAAAAQotEywhMO/Bzf/ZGBCB0PzPSRYXAdDSLykgDyYtEywRIO+hyH4tEywhIO+hzFkKLRMsQOUTLEHULQotEyww5RMsMdAf/wkE70HLMOxN1SIvHSP/Ai89IA8BIA8mDPMMAdBCLBMNIO+h1H/ZGBCB1J+sXjUcBSYvVQYlHSESLRMsMsQFNA8RB/9D/x0SLA0E7+A+CVf///7gBAAAATI1cJEBJi1swSYtrOEmLc0BJi+NBX0FeQV1BXF/DzEiJXCQYSIl0JCBXSIPsUEiL2kiL8b8gBZMZSIXSdB32AhB0GEiLCUiDwfhIiwFIi1gwSItAQP8VXG4BADPASIlEJCBIhdt0IkiNVCQgSIvL/xWibAEASIlEJCD2Awh1BUiFwHUFvwBAmQG6AQAAAEiJfCQoTI1MJChIiXQkMLljc23gSIlcJDhIiUQkQESNQgP/FWlsAQBIi1wkcEiLdCR4SIPEUF/DzEg7ynUDM8DDSIPCCUiDwQnpO5cAAMzMzEBTSIPsIP8VPGwBAEiFwHQTSIsYSIvI6JyIAABIi8NIhdt17UiDxCBbw8zMSIPsKOg/NAAAhMB1BDLA6xLotgEAAITAdQfocTQAAOvssAFIg8Qow0iD7CjozwAAAEiFwA+VwEiDxCjDSIPsKOhXAAAAsAFIg8Qow0iD7CiEyXUK6LsBAADoMjQAALABSIPEKMPMzMxIg+wo6KMBAACwAUiDxCjDzMzMzEiD7ChIhcl0EUiNBWBLAgBIO8h0Bej2hwAASIPEKMPMQFNIg+wgiw1UOgIAg/n/dC7o9jUAAIsNRDoCADPSSIvY6C42AABIhdt0FEiNBR5LAgBIO9h0CEiLy+ixhwAASIPEIFvDzMzMSIPsKOgTAAAASIXAdAVIg8Qow+iclQAAzMzMzEiJXCQISIlsJBBIiXQkGFdIg+wggz3hOQIA/3UHM8DpkAAAAP8VumkBAIsNzDkCAIv46HE1AABIg8r/M/ZIO8J0Z0iFwHQFSIvw612LDao5AgDomTUAAIXAdE66gAAAAI1KgegslwAAiw2OOQIASIvoSIvYSIXAdCFIi9DobzUAAIXAdA/HQ3j+////SIveSIv16w2LDWI5AgAz0uhPNQAASIvL6OOGAACLz/8Vc2oBAEiLxkiLXCQwSItsJDhIi3QkQEiDxCBfw8zMzEiD7ChIjQ2l/v//6Dw0AACJBRo5AgCD+P90JUiNFf5JAgCLyOj7NAAAhcB0DscFYUoCAP7///+wAesH6AgAAAAywEiDxCjDzEiD7CiLDd44AgCD+f90D+g4NAAAxwXKOAIA/////7ABSIPEKMPMzMxIg+woTWNIHE2L0EiLAUGLBAGD+P51C0yLAkmLyuiKAAAASIPEKMPMQFNIg+wgTI1MJEBJi9jo7ev//0iLCEhjQxxIiUwkQItECARIg8QgW8PMzMxIY1IcSIsBRIkEAsNIiVwkCFdIg+wgQYv5SYvYTI1MJEDoruv//0iLCEhjQxxIiUwkQDt8CAR+BIl8CARIi1wkMEiDxCBfw8xMiwLpCAAAAEyLAuloAAAAQFNIg+wgSYvYSIXJdFJMY1kYTItSCEuNBBpIhcB0QUSLQRRFM8lFhcB0MEuNDMtKYxQRSQPSSDvacghB/8FFO8hy6EWFyXQTQY1J/0mNBMpCi0QYBEiDxCBbw4PI/+v16EuTAADMzMxIi8RIiVgISIloEEiJcBhIiXggQVaDzf9Ji9iDeRAATIvSD4SsAAAATGNJEEyNNQl3//9Ii3IIM/9MA85FM8CL1UEPtgmD4Q9KD76EMZD0AQBCiowxoPQBAEwryEWLWfxB0+tFhdt0bEmLQhBEixBBD7YJg+EPSg++hDGQ9AEAQoqMMaD0AQBMK8hBi0H80+gD+IvHSQPCSAPGSDvYcitBD7YJQf/Ag+EPSg++hDGQ9AEAQoqMMaD0AQBMK8hBi1H80+r/ykU7w3KlRYXAD0TVi8LrAovFSItcJBBIi2wkGEiLdCQgSIt8JChBXsPMzMxIiVwkCEiJdCQQSIl8JBhBVUFWQVdIg+wwTYvxSYvYSIvyTIvpM/9NY3gERYX/dAvoU/L//0mNFAfrA0iL10iF0g+EbwEAAExjewRFhf90C+gz8v//SY0MB+sDSIvPQDh5EA+ETgEAADl7CHUIOTsPjUEBAAA5O3wKSGNDCEgDBkiL8PYDgHQyQfYGEHQsSIsFB0cCAEiFwHQg/xXMaAEASIXAD4QpAQAASIX2D4QgAQAASIkGSIvI61/2Awh0G0mLTShIhckPhAsBAABIhfYPhAIBAABIiQ7rP0H2BgF0SkmLVShIhdIPhO8AAABIhfYPhOYAAABNY0YUSIvO6DpOAQBBg34UCA+FpQAAAEg5Pg+EnAAAAEiLDkmNVgjotvP//0iJBumIAAAASWNeGIXbdAvoZfH//0iNDAPrA0iLz0iFyXU0STl9KA+EkgAAAEiF9g+EiQAAAEljXhRJjVYISYtNKOhv8///SIvQTIvDSIvO6MVNAQDrOUk5fSh0Z0iF9nRiSWNeGIXbdAvoC/H//0iNDAPrA0iLz0iFyXRHQYoGJAT22BvJ99n/wYv5iUwkIIvH6wIzwEiLXCRQSIt0JFhIi3wkYEiDxDBBX0FeQV3D6IGQAADofJAAAOh3kAAA6HKQAADobZAAAJDoZ5AAAJDMzEiJXCQISIl0JBBIiXwkGEFVQVZBV0iD7DBNi/FJi9hIi/JMi+kz/01jeAhFhf90C+hf8P//SY0UB+sDSIvXSIXSD4RyAQAATGN7CEWF/3QL6D/w//9JjQwH6wNIi89AOHkQD4RRAQAAOXsMdQk5ewQPjUMBAAA5ewR8CYtDDEgDBkiL8PZDBIB0MkH2BhB0LEiLBRFFAgBIhcB0IP8V1mYBAEiFwA+EKgEAAEiF9g+EIQEAAEiJBkiLyOtg9kMECHQbSYtNKEiFyQ+ECwEAAEiF9g+EAgEAAEiJDus/QfYGAXRKSYtVKEiF0g+E7wAAAEiF9g+E5gAAAE1jRhRIi87oQ0wBAEGDfhQID4WlAAAASDk+D4ScAAAASIsOSY1WCOi/8f//SIkG6YgAAABJY14Yhdt0C+hu7///SI0MA+sDSIvPSIXJdTRJOX0oD4SSAAAASIX2D4SJAAAASWNeFEmNVghJi00o6Hjx//9Ii9BMi8NIi87ozksBAOs5STl9KHRnSIX2dGJJY14Yhdt0C+gU7///SI0MA+sDSIvPSIXJdEdBigYkBPbYG8n32f/Bi/mJTCQgi8frAjPASItcJFBIi3QkWEiLfCRgSIPEMEFfQV5BXcPoio4AAOiFjgAA6ICOAADoe44AAOh2jgAAkOhwjgAAkMzMzEiJXCQISIl0JBBIiXwkGEFWSIPsIEmL8UyL8TPbQTkYfQVIi/rrB0ljeAhIAzro4fv//4PoAXQ8g/gBdWdIjVYISYtOKOii8P//TIvwSGN2GIX2dAnoVu7//0iNHDBBuQEAAABNi8ZIi9NIi8/ocikAAOswSI1WCEmLTijoa/D//0yL8EhjdhiF9nQJ6B/u//9IjRwwTYvGSIvTSIvP6DUpAACQSItcJDBIi3QkOEiLfCRASIPEIEFew+itjQAAkEiJXCQISIl0JBBIiXwkGEFWSIPsIEmL8UyL8TPbQTlYBH0FSIv66wdBi3gMSAM66BT9//+D6AF0PIP4AXVnSI1WCEmLTijo4e///0yL8EhjdhiF9nQJ6JXt//9IjRwwQbkBAAAATYvGSIvTSIvP6LEoAADrMEiNVghJi04o6Krv//9Mi/BIY3YYhfZ0Cehe7f//SI0cME2LxkiL00iLz+h0KAAAkEiLXCQwSIt0JDhIi3wkQEiDxCBBXsPo7IwAAJDMzMxIi8RIiVgITIlAGFVWV0FUQVVBVkFXSIPsYEyLhCTAAAAATYvhTIvqTI1IEEyL8UmL1EmLzeh65P//TIuMJNAAAABMi/hIi6wkyAAAAE2FyXQOTIvFSIvQSYvO6Bz+//9Ii4wk2AAAAEhjXQyLeQiLMeii7P//iowk+AAAAEgDw0yLhCSwAAAATYvPiEwkUEmL1kiLjCTAAAAATIlkJEhIiWwkQIl8JDiJdCQwSIlMJChJi81IiUQkIOi65///SIucJKAAAABIg8RgQV9BXkFdQVxfXl3DzMxIi8RIiVgITIlAGFVWV0FUQVVBVkFXSIPsYEyLhCTAAAAATYvhTIvqTI1IEEyL8UmL1EmLzeiK5P//TIuMJNAAAABMi/hIi6wkyAAAAE2FyXQOTIvFSIvQSYvO6AT+//9Ii4wk2AAAAEhjXRCLeQiLMejK6///iowk+AAAAEgDw0yLhCSwAAAATYvPiEwkUEmL1kiLjCTAAAAATIlkJEhIiWwkQIl8JDiJdCQwSIlMJChJi81IiUQkIOjm5///SIucJKAAAABIg8RgQV9BXkFdQVxfXl3DzMxAVVNWV0FUQVVBVkFXSI1sJNhIgewoAQAASIsFDC8CAEgzxEiJRRBIi7WQAAAATIviTIutqAAAAE2L+EyJRCRoSIv5SIlUJHhMi8ZJi8xMiW2ISYvRxkQkYABNi/HomiMAAIlEJGSL2IP4/w+MeAQAADtGBA+NbwQAAIE/Y3Nt4A+F4gAAAIN/GAQPhdgAAACLRyA9IAWTGXQOBd/6bOaD+AEPh8AAAABIg38wAA+FtQAAAOjM9P//SIN4IAAPhL8DAADovPT//0iLeCDos/T//0iLTzjGRCRgAUyLeChMiXwkaOjA6v//SIX/D4T4AwAAgT9jc23gdSWDfxgEdR+LRyA9IAWTGXQKBd/6bOaD+AF3C0iDfzAAD4TLAwAA6GH0//9Ig3g4AHQ+6FX0//9Ii1g46Ez0//9Ii9NIi89Ix0A4AAAAAOhJIwAAhMB1FUiLy+glJAAAhMAPhGcDAADpPgMAAItcJGRJi0YISIlFwEiJdbiBP2NzbeAPhboCAACDfxgED4WwAgAAi0cgPSAFkxl0DgXf+mzmg/gBD4eYAgAAg34MAA+GxgEAAIuFoAAAAEiNVbiJRCQoSI1N2E2LzkiJdCQgRIvD6ELi//8PEE3YZg9vwWYPc9gIZg9+wPMPf03IO0XwD4OFAQAARIt90GZJD37JTIlNgEiLRchIiwBIY1AQQYvHSI0MgEmLQQhMjQSKQQ8QBABJY0wAEIlNsGYPfsAPEUWgO8MPjzQBAABmSA9+wEjB6CA72A+PIwEAAEkDTghFM+RmD3PYCGZID37ASIlNmEjB6CBIiUWQhcAPhPkAAABLjQSkDxAEgQ8RRfiLRIEQiUUISItHMEhjWAzo9ej//0iNSARIi0cwSAPLSIlMJHBIY1gM6Nzo//9EiywYRYXtfjpIi0QkcEhjGOjG6P//TItHMEiNTfhIA9hIi9PoywwAAIXAdShIi0QkcEH/zUiDwARIiUQkcEWF7X/LQf/ERDtlkHRsSItNmOly////ioWYAAAATYvOTItkJHhIi89Mi0QkaEmL1IhEJFiKRCRgiEQkUEiLRYhIiUQkSIuFoAAAAIlEJEBIjUWgSIlEJDhIjUX4SIlcJDBIiUQkKEiJdCQg6AL7//9Mi02Ai1wkZOsNi1wkZEyLTYBMi2QkeEH/x0Q7ffAPgoj+//+LBiX///8fPSEFkxkPgvIAAABIY14ghdt0CujX5///SAPDdR32RiQED4TWAAAASIvWSYvO6I3e//+EwA+FwwAAAPZGJAQPhQ8BAABIY14ghdt0C+ie5///SI0UA+sCM9JIi8/ouiAAAITAD4WUAAAATI1NiEyLxkmL1kmLzOgQ3///io2YAAAATIvITItEJGhIi9eITCRQg8n/TIl0JEhIx0QkQAAAAACJTCQ4iUwkMEmLzEiJdCQoSMdEJCAAAAAA6JDi///rPIN+DAB2NoC9mAAAAAAPhZwAAACLhaAAAABNi85MiWwkOE2Lx4lEJDBJi9SJXCQoSIvPSIl0JCDosgUAAOgJ8f//SIN4OAB1Z0iLTRBIM8zoHsv//0iBxCgBAABBX0FeQV1BXF9eW13DsgFIi8/oZOj//0iNTaDoDxQAAEiNFSgYAgBIjU2g6O/u///M6EGGAADM6LPw//9IiXgg6Krw//9Ii0wkaEiJSCjoJIYAAMzoSoYAAMzMQFVTVldBVEFVQVZBV0iNrCR4////SIHsiAEAAEiLBRkqAgBIM8RIiUVwTIu98AAAAEmL2EyLrQgBAABMi+JIiVWoSIv5SYvPSIlcJHBJi9FMiW2gTYvxxkQkYADoL/L//0GDfkgAi/B0GOgl8P//g3h4/g+FuAQAAEGLdkiD7gLrH+gN8P//g3h4/nQU6ALw//+LcHjo+u///8dAeP7///+D/v8PjIcEAABBg38IAEyNBYZp//90LEljTwhJi1YISAPRD7YKg+EPSg++hAGQ9AEAQoqMAaD0AQBIK9CLQvzT6OsCM8A78A+NQwQAAIE/Y3Nt4A+F4wAAAIN/GAQPhdkAAACLRyA9IAWTGXQOBd/6bOaD+AEPh8EAAABIg38wAA+FtgAAAOho7///SIN4IAAPhJMDAADoWO///0iLeCDoT+///0iLTzjGRCRgAUiLWChIiVwkcOhc5f//SIX/D4TMAwAAgT9jc23gdSWDfxgEdR+LRyA9IAWTGXQKBd/6bOaD+AF3C0iDfzAAD4SfAwAA6P3u//9Ig3g4AHQ/6PHu//9Ii1g46Oju//9Ii9NIi89Ix0A4AAAAAOjlHQAAhMB1FUiLy+jBHgAAhMAPhDsDAADpEgMAAEiLXCRwTYtGCEiNTfhJi9foxxAAAIE/Y3Nt4A+FiQIAAIN/GAQPhX8CAACLRyA9IAWTGXQOBd/6bOaD+AEPh2cCAACDffgAD4ZCAgAAi4UAAQAASI1V+IlEJChIjU2wTYvOTIl8JCBEi8boEd7//w8QTbBmD2/BZg9z2AhmD37A8w9/TYg7RcgPgwECAABEi2WQTI0dy2f//2ZID37LRIlkJGRIiV2ADxBDGGZID37ADxFFiDvGD48sAQAASMHoIDvwD48gAQAATYtOEEiNVYhNi0YISI1NIEWLCeh4DwAAi0Ugx0QkaAAAAACJRCR4hcAPhOoAAAAPEEU4SItHMA8QTUgP"
"EUXQ8g8QRVjyDxFF8A8RTeBMY2gM6Jbj//9Ig8AETAPoSItHMEhjWAzoguP//0SLJBjrJ0ljXQDoc+P//0yLRzBIjU3QSAPYSIvT6JgIAACFwHUrQf/MSYPFBEWF5H/USI1NIOjfFAAAi0QkaP/AiUQkaDtEJHgPhXb////rVYqF+AAAAE2LzkyLRCRwSIvPSItVqIhEJFiKRCRgiEQkUEiLRaBIiUQkSIuFAAEAAIlEJEBIjUWISIlEJDhIjUXQSIlcJDBIiUQkKEyJfCQg6Ij2//9Ei2QkZEiLXYBMjR18Zv//TItTCEH/xEmL0kSJZCRkQQ+2CoPhD04PvowZkPQBAEKKjBmg9AEASSvRi0L8SIlTCNPoiUMYD7YKSYvSg+EPTg++hBmQ9AEAQoqMGaD0AQBJK9BJK9GLQvzT6IlDHEiJUwgPtgqD4Q9KD76EGZD0AQBCiowZoPQBAEwr0E0r0E0r0UGLQvzT6IlDIEmNQgRMiVMIQYsKSIlDCIlLJEQ7ZcgPghj+//9B9gdAdFFJi9dJi87o/Nj//4TAD4SUAAAA6zyDffgAdjaAvfgAAAAAD4WcAAAAi4UAAQAATYvOTIlsJDhMi8OJRCQwSYvUiXQkKEiLz0yJfCQg6N4CAADo0ev//0iDeDgAdWdIi01wSDPM6ObF//9IgcSIAQAAQV9BXkFdQVxfXltdw7IBSIvP6Czj//9IjU2I6NcOAABIjRXwEgIASI1NiOi36f//zOgJgQAAzOh76///SIl4IOhy6///SItMJHBIiUgo6OyAAADM6BKBAADMzEiJXCQgTIlEJBhIiVQkEFVWV0FUQVVBVkFXSIHswAAAAIE5AwAAgEmL6U2L+EyL4kiL8Q+EBwIAAOge6///RIusJDABAABEi7QkKAEAAEiLvCQgAQAASIN4EAB0WzPJ/xU/VgEASIvY6O/q//9IOVgQdEWBPk1PQ+B0PYE+UkND4HQ1SIuEJDgBAABMi81EiXQkOE2Lx0iJRCQwSYvURIlsJChIi85IiXwkIOgo1f//hcAPhYgBAABIi0UISIlEJGhIiXwkYIN/DAAPhosBAABEiWwkKEiNVCRgTIvNSIl8JCBFi8ZIjYwkmAAAAOj22P//DxCMJJgAAABmD2/BZg9z2AhmD37A8w9/TCRwO4QksAAAAA+DJgEAAItcJHhmSQ9+yUyJjCQAAQAASItEJHBIiwBIY1AQi8NIjQyASYtBCEyNBIpBDxAEAEljVAAQiZQkkAAAAGYPfsAPEYQkgAAAAEE7xg+PvgAAAGZID37ASMHoIEQ78A+PrAAAAEyLfQhJg8fsZg9z2AhmSA9+wEjB6CBIjQyASI0UikwD+k1jZwRFheR0JeiU3///SQPEdBtNY2cERYXkdArogd///0kDxOsCM8CAeBAAdV1B9gdAdVdIi4QkOAEAAEyLzUyLhCQQAQAASIvOSIuUJAgBAADGRCRYAMZEJFABSIlEJEhIjYQkgAAAAESJbCRASIlEJDhIx0QkMAAAAABMiXwkKEiJfCQg6P/x//9Mi4wkAAEAAP/DO5wksAAAAA+C6/7//0iLnCQYAQAASIHEwAAAAEFfQV5BXUFcX15dw+iwfgAAzMzMzEBVU1ZXQVRBVUFWQVdIjWwkyEiB7DgBAABIiwWAIgIASDPESIlFKIE5AwAAgEmL+UiLhbgAAABMi+pMi72gAAAASIvxSIlEJGhMiUQkcEiJVYgPhIgCAADom+j//0SLpbAAAABEi7WoAAAASIN4EAB0WjPJ/xXGUwEASIvY6Hbo//9IOVgQdESBPk1PQ+B0PIE+UkND4HQ0SItEJGhMi89Mi0QkcEmL1USJdCQ4SIvOSIlEJDBEiWQkKEyJfCQg6ATT//+FwA+FFAIAAEyLRwhIjU0ASYvX6DwKAACDfQAAD4YaAgAARIlkJChIjVUATIvPTIl8JCBFi8ZIjU2Q6LnX//8PEE2QZg9vwWYPc9gIZg9+wPMPf0wkeDtFqA+DvQEAAItFgEyNHXNh//+JRCRgZkkPfs1BDxBFGGZID37ADxFEJHhBO8YPj+YAAABIweggRDvwD4/ZAAAATItPEEiNVCR4TItHCEiNTbBFiwnoIAkAAEiLRcBIjU2wSIlFuOgDDwAASItFwEiNTbCLXbBIiUW46O8OAACD6wF0D0iNTbDo4Q4AAEiD6wF18UhjXdCF23Qk6CLd//9IA8N0GkhjXdCF23QK6BDd//9IA8PrAjPAgHgQAHVU9kXMQHVOSItEJGhMi89Mi0QkcEiLzkiLVYjGRCRYAMZEJFABSIlEJEhIjUQkeESJZCRASIlEJDhIjUXISMdEJDAAAAAASIlEJChMiXwkIOhv8P//TI0dbGD//02LVQhJi9JBD7YKg+EPTg++jBmQ9AEAQoqMGaD0AQBJK9GLQvzT6EmJVQhBiUUYD7YKSYvSg+EPTg++hBmQ9AEAQoqMGaD0AQBJK9BJK9GLQvzT6EGJRRxJiVUID7YKg+EPSg++hBmQ9AEAQoqMGaD0AQBMK9BNK9BNK9FBi0L80+hBiUUgSY1CBE2JVQhBiwpBiU0ki0wkYP/BSYlFCIlMJGA7TagPglb+//9Ii00oSDPM6DTA//9IgcQ4AQAAQV9BXkFdQVxfXltdw+inewAAzMzMSIlcJAhIiWwkEEiJdCQYV0FWQVdIg+wgSGNZBDP/TYv4TIvySIvxhdsPhNIAAADooNv//0yLyEwDyw+EwQAAAEhjXgSF23QL6Ifb//9IjQwD6wNIi89AOHkQD4ShAAAA9gaAdApB9gYQD4WSAAAASGNuBIXtdAvoWNv//0iNHCjrA0iL3+he2///SWNOBEgDyEg72XQ3SGNeBIXbdAvoMdv//0iNLAPrA0iL70ljXgToM9v//0iNUxBIA9BIjU0Q6FN7AACFwHQEM8DrObACQYQGdAX2Bgh0JEH2BwF0BfYGAXQZQfYHBHQF9gYEdA5BhAd0BIQGdAW/AQAAAIvH6wW4AQAAAEiLXCRASItsJEhIi3QkUEiDxCBBX0FeX8PMSIvESIlYCEiJaBBIiXAYSIl4IEFUQVZBV0iD7CBIY1kIM/9Ni+BMi/pIi/GF2w+E5wAAAOh72v//TIvITAPLD4TWAAAASGNeCIXbdAvoYtr//0iNDAPrA0iLz0A4eRAPhLYAAABIjV4E9gOAdApB9gcQD4WjAAAATGN2CEWF9nQL6C7a//9JjSwG6wNIi+/oNNr//0ljTwRIA8hIO+l0O0hjXgiF23QL6Afa//9IjSwD6wNIi+9JY18E6Ana//9IjVMQSAPQSI1NEOgpegAAhcB0BDPA60lIjV4EsAJBhAd0C/YDCHQwSIPGBOsDSIvzQfYEJAF0BfYDAXQbQfYEJAR0BfYDBHQPQYQEJHQEhAZ0Bb8BAAAAi8frBbgBAAAASItcJEBIi2wkSEiLdCRQSIt8JFhIg8QgQV9BXkFcw8xIiVwkCEiJbCQQSIl0JBhXQVZBV0iD7FBIi/lJi/FJi8hNi/hMi/LokBYAAOhf4///SIucJJAAAAC6KQAAgLn///8fQbgmAACAg3hAAHU2gT9jc23gdC45F3UQg38YD3UPSIF/YCAFkxnrA0Q5B3QViwMjwT0iBZMZcgr2QyQBD4WDAQAA9kcEZg+EjwAAAIN7BAAPhG8BAACDvCSYAAAAAA+FYQEAAPZHBCB0XkQ5B3U3TItGIEiL1kiLy+jT5P//g/j/D4xdAQAAO0MED41UAQAARIvISYvOSIvWTIvD6IwMAADpHwEAADkXdR5Ei084QYP5/w+MLAEAAEQ7SwQPjSIBAABIi08o685Mi8NIi9ZJi87oX8///+nqAAAAg3sMAHU7iwMjwT0hBZMZchdIY2sghe10D+g42P//SAPFdR65////H4sDI8E9IgWTGQ+CswAAAPZDJAQPhKkAAACBP2NzbeB1aIN/GANyYoF/ICIFkxl2WUiLRzBIY2gIhe10TegB2P//TIvQTAPVdEAPtowkqAAAAEyLzolMJDhNi8dIi4wkoAAAAEmL1kiJTCQwSYvCi4wkmAAAAIlMJChIi89IiVwkIP8Vi04BAOs+SIuEJKAAAABMi85IiUQkOE2Lx4uEJJgAAABJi9aJRCQwSIvPioQkqAAAAIhEJChIiVwkIOgE7P//uAEAAABMjVwkUEmLWyBJi2soSYtzMEmL40FfQV5fw+gYdwAAzMzMzEiLxEiJWAhIiWgQSIlwGEiJeCBBVEFWQVdIgeyAAAAASIvZSYvxSYvITYvgTIv66FgUAADoJ+H//0iLvCTAAAAAM+1BvmNzbeBBuCkAAIBBuSYAAIA5aEB1KEQ5M3QjRDkDdRCDexgPdQ9IgXtgIAWTGXQORDkLdAn2ByAPhfYBAAD2QwRmD4QlAQAAOW8ID4TjAQAASGNPCEyNNWha//9Ii1YISAPRD7YKg+EPSg++hDGQ9AEAQoqMMaD0AQBIK9CLQvzT6IXAD4SqAQAAOawkyAAAAA+FnQEAAPZDBCAPhLkAAABEOQt1aEyLRiBIi9ZIi8/o0+L//0SLyIP4/w+MmgEAADlvCHQsSGNXCEyLRghMA8JBD7YIg+EPSg++hDGQ9AEAQoqMMaD0AQBMK8BBi2j80+1EO80PjWABAABJi89Ii9ZMi8fofwsAAOkmAQAARDkDdUdEi0s4QYP5/w+MOgEAAEhjTwhIi1YISAPRD7YKg+EPSg++hDGQ9AEAQoqMMaD0AQBIK9CLQvzT6EQ7yA+NBwEAAEiLSyjrpEyLx0iL1kmLz+gAzf//6ccAAABMi0YISI1MJFBIi9fovgEAADlsJFB1CfYHQA+EpwAAAEQ5M3Vpg3sYA3JjgXsgIgWTGXZaSItDMExjcAhFhfZ0Tehh1f//TIvQTQPWdEAPtowk2AAAAEyLzolMJDhNi8RIi4wk0AAAAEmL10iJTCQwSYvCi4wkyAAAAIlMJChIi8tIiXwkIP8V60sBAOs+SIuEJNAAAABMi85IiUQkOE2LxIuEJMgAAABJi9eJRCQwSIvLioQk2AAAAIhEJChIiXwkIOhU7v//uAEAAABMjZwkgAAAAEmLWyBJi2soSYtzMEmLezhJi+NBX0FeQVzD6HB0AADMzMzM6SP7///MzMxAU0iD7ECKhCSIAAAAiEQkOEiLhCSAAAAASIlEJDCLRCR4iUQkKEiLRCRwSIlEJCDoG/3//4vY6HTe///HQHj+////i8NIg8RAW8PMQFNIg+wgM8APV8BIiUEISIvZSIlBEIhBGEiJQRxIiUEkDxFBMEyJQUBEiUlIOUIMdEVIY1IMSQPQTI0FzFf//0iJUQgPtgqD4Q9KD76EAZD0AQBCiowBoPQBAEgr0ItC/NPoSIvLiQNIiVMISIlTEOh/BQAA6wKJAUiLw0iDxCBbw8zMM8APV8BIiUEITIvJSIlBEA8RQRg5QgwPhMEAAABIY1IMSQPQTI0FXVf//0iJUQgPtgqD4Q9KD76EAZD0AQBCiowBoPQBAEgr0ItC/NPoSYlRCEGJAUmJURAPtgqD4Q9KD76EAZD0AQBCiowBoPQBAEgr0ItC/NPoSYlRCEGJQRgPtgqD4Q9KD76EAZD0AQBCiowBoPQBAEgr0ItC/NPoSYlRCEGJQRwPtgqD4Q9KD76EAZD0AQBCiowBoPQBAEgr0ItC/NPoQYlBIEiNQgRJiVEIiwpJiUEIQYlJJOsCiQFJi8HDQFNIg+wgSIvZSIvCSI0NkUoBAA9XwEiJC0iNUwhIjUgIDxEC6EPY//9IjQVsTAEASIkDSIvDSIPEIFvDSI0FaUwBAEjHQRAAAAAASIlBCEiNBUZMAQBIiQFIi8HDzMzMQFNWV0FUQVVBVkFXSIPscEiL+UUz/0SJfCQgRIm8JLAAAABMiXwkKEyJvCTIAAAA6Gfc//9Mi2goTIlsJEDoWdz//0iLQCBIiYQkwAAAAEiLd1BIiXQkWEiJtCS4AAAASItHSEiJRCQwSItfQEiLRzBIiUQkSEyLdyhMiXQkUEiLy+hBDwAA6BDc//9IiXAg6Afc//9IiVgo6P7b//9Ii1AgSItSKEiNTCRg6EDR//9Mi+BIiUQkOEw5f1h0HMeEJLAAAAABAAAA6M7b//9Ii0hwSImMJMgAAABBuAABAABJi9ZIi0wkSOi3EgAASIvYSIlEJChIi7wkwAAAAOtux0QkIAEAAADokNv//8dAQAAAAABIi4wkuAAAAIO8JLAAAAAAdA+yAej80v//SIuMJMgAAABMjUkgRItBGItRBIsJ/xWFRgEARIt8JCBIi1wkKEyLbCRASIu8JMAAAABMi3QkUEyLZCQ4SIt0JFhJi8zot9D//0WF/3U5gT5jc23gdTGDfhgEdSuLRiA9IAWTGXQKBd/6bOaD+AF3F0iLTijo+9L//4XAdAqyAUiLzuh10v//6OTa//9IiXgg6Nva//9MiWgoSItEJDBIY0gcSYsGSMcEAf7///9Ii8NIg8RwQV9BXkFdQVxfXlvDQFNWV0FUQVVBVkFXSIHsgAAAAEiL+UUz/0SJfCQgRIm8JNAAAABMiXwkKEyJfCQ46Hva//9Mi2goTIlsJEjobdr//0iLQCBIiUQkMEiLd1BIiXQkWEiJtCTYAAAASItfQEiLRzBIiUQkUEyLdyhIi0dISIlEJGBIi0doSIlEJGiLR3iJhCTIAAAAi0c4iYQkwAAAAEiLy+hADQAA6A/a//9IiXAg6Aba//9IiVgo6P3Z//9Ii1AgSItSKEiNTCRw6D/P//9Mi+BIiUQkQEw5f1h0GceEJNAAAAABAAAA6M3Z//9Ii0hwSIlMJDhBuAABAABJi9ZIi0wkUOj5EAAASIvYSIlEJChIg/gCfRNIi1zEYEiF2w+EHAEAAEiJXCQoSYvWSIvL6P0QAABIi3wkMESLtCTAAAAA63rHRCQgAQAAAOhp2f//x0BAAAAAAOhd2f//i4wkyAAAAIlIeEiLjCTYAAAAg7wk0AAAAAB0DLIB6MbQ//9Ii0wkOEyNSSBEi0EYi1EEiwn/FVJEAQBEi3wkIEiLXCQoTItsJEhIi3wkMESLtCTAAAAATItkJEBIi3QkWEmLzOiEzv//RYX/dTmBPmNzbeB1MYN+GAR1K4tGID0gBZMZdAoF3/ps5oP4AXcXSItOKOjI0P//hcB0CrIBSIvO6ELQ///osdj//0iJeCDoqNj//0yJaCjon9j//0SJcHjoltj//8dAeP7///9Ii8NIgcSAAAAAQV9BXkFdQVxfXlvD6ChuAACQzMzMM8BMjR0PUv//iEEYD1fASIlBHEyLwUiJQSQPEUEwSItBCESKEEiNUAFEiFEYSIlRCEH2wgF0Jw+2CoPhD0oPvoQZkPQBAEKKjBmg9AEASCvQi0L80+hBiUAcSYlQCEH2wgJ0DosCSIPCBEmJUAhBiUAgQfbCBHQnD7YKg+EPSg++hBmQ9AEAQoqMGaD0AQBIK9CLQvzT6EGJQCRJiVAIiwJMjUoEQYlAKEGKwiQwTYlICEH2wgh0OzwQdRBJYwlJjUEESYlACEmJSDDDPCAPhbMAAABJYwFJjVEESYlQCEmJQDBIjUIESGMKSYlACOmQAAAAPBB1MEEPtgmD4Q9KD76EGZD0AQBCiowZoPQBAEwryEGLQEhBi1H80+oDwk2JSAhJiUAwwzwgdVxBD7YJQYtQSIPhD0oPvoQZkPQBAEKKjBmg9AEATCvIQYtB/NPoTYlICI0MAkmJSDBBD7YJg+EPSg++hBmQ9AEAQoqMGaD0AQBMK8hBi0H80+hNiUgIjQwCSYlIOMNAU0iD7CBMiwlJi9i5Y3Nt4EHHAAAAAABBOQl1cEGDeRgEQbggBZMZdSNBi0EgQTvAdAoF3/ps5oP4AXcQSItCKEk5QSh1BscDAQAAAEE5CXU7QYN5GAR1NEGLSSBBO8h0C4HB3/ps5oP5AXcgSYN5MAB1Gehv1v//x0BAAQAAALgBAAAAxwMBAAAA6wIzwEiDxCBbw8zMzEiJXCQIV0iD7CBBi/hNi8HoU////4vYhcB1COgw1v//iXh4i8NIi1wkMEiDxCBfw0SJTCQgTIlEJBhIiUwkCFNWV0FUQVVBVkFXSIPsMEWL4UmL8EiL2kyL+ejVy///TIvoSIlEJChMi8ZIi9NJi8/oM9f//4v46NTV////QDCD//8PhOoAAABBO/wPjuEAAACD//8PjhMBAAA7fgQPjQoBAADojMv//0xj90nB5gNIY04ISQPOizwBiXwkIEhjXgjobsv//0kDxoN8GAQAdBtIY14I6FvL//9JA8ZIY1wYBOhOy///SAPD6wIzwEiFwHRXRIvHSIvWSYvP6PzW//9IY14I6CvL//9JA8aDfBgEAHQbSGNeCOgYy///SQPGSGNcGAToC8v//0gDw+sCM8BBuAMBAABJi9dIi8joFwwAAEmLzegTy///6x5Ei6QkiAAAAEiLtCSAAAAATIt8JHBMi2wkKIt8JCCJfCQk6Q3////o2dT//4N4MAB+COjO1P///0gwg///dAVBO/x/JESLx0iL1kmLz+hf1v//SIPEMEFfQV5BXUFcX15bw+hSagAAkOhMagAAkMzMzEiLxFNWV0FUQVVBVkFXSIHsAAEAAA8pcLhIiwUcDgIASDPESImEJOAAAABFi+lJi9hIi/JMi+FIiUwkeEiJTCRgRIlMJEjoLcr//0iJRCRoSIvWSIvL6DXW//+L+EyNdkhMiXQkcEGDPgB0F+gj1P//g3h4/g+FiwIAAEGLPoPvAusf6AzU//+DeHj+dBToAdT//4t4eOj50///x0B4/v///+jt0////0AwSIPGCEiJtCSAAAAASIsOM9JIiZQkyAAAAA9XwA8RhCTQAAAAOVMIdD5IY1MISAPRD7YKg+EPTI0FVU3//0oPvoQBkPQBAEgr0EKKjAGg9AEAi0L80+iJhCTAAAAASImUJMgAAADrB4mUJMAAAABIjYQkwAAAAEiJRCQwSIlUJDhIjYQkwAAAAEiJRCRQSIlUJFhIjUQkUEiJRCQgTI1MJDBFi8WL10iNjCTAAAAA6HMEAACQSI2EJMAAAABIiYQkiAAAAEiLhCTIAAAASImEJJAAAABMi3wkOEw7+A+CPAEAAEw7fCRYD4YxAQAASI1UJDhIi0wkMOhuAwAATIl8JDhIi1wkMA8QcxAPEbQksAAAAA8oRCQwZg9/hCSgAAAASI1UJDhIi8voPQMAAItDEEwr+EyJfCQ4SI1EJDBIiUQkIESLz0yNhCSgAAAAQYvVSI1MJFDonAQAAIv4iUQkRMdEJEAAAAAARTPJZg9vxmYPc9gIZg9+wGYPb85mD3PZBGYPfsmFyUQPRchEiUwkQEWFyQ+EgAAAAI1HAkGJBo1B/4P4AXYWSWPJSAMOQbgDAQAASYvU6DcJAADrNUiLRCRgSIsQZg9z3gyD+QJ1CmYPfvBMiwQQ6whmQQ9+8EwDwkljyUgDDkG5AwEAAOigCQAASItMJGjo+sf//+sbi3wkREyLdCRwTItkJHhEi2wkSEiLtCSAAAAA6Zb+///ox9H//4N4MAB+COi80f///0gwSIuMJOAAAABIM8zo0av//w8otCTwAAAASIHEAAEAAEFfQV5BXUFcX15bw+g9ZwAAkEiJXCQISIlsJBBIiXQkGFdIg+wgSIvpSYv4SYvISIvy6FfT//9MjUwkSEyLx0iL1kiLzYvY6M6+//9Mi8dIi9ZIi83owNL//zvYfiNEi8NIjUwkSEiL1+jY0v//RIvLTIvHSIvWSIvN6NPS///rEEyLx0iL1kiLzeiL0v//i9hIi2wkOIvDSItcJDBIi3QkQEiDxCBfw8zMSIlcJBhIiUwkCFVWV0FUQVVBVkFXSIPsIEyL8kiL8UiF0g+EuQAAAEUy5DPtOSoPjpQAAABIi0YwSGN4DOimxv//SIPABEgD+EiLRjBIiXwkaEhjWAzojcb//0SLPBhFhf9+WkhjxUyNLIBIYzfodcb//0ljXgRIA/BIi0QkYEiLeDDoTMb//0yLx0iL1kqNDKhIA8voZur//4XAdRhIi3wkaEH/z0iDxwRIiXwkaEWF/3+36wNBtAFIi3QkYP/FQTsuD4xs////SItcJHBBisRIg8QgQV9BXkFdQVxfXl3D6L5lAADMzEiJXCQISIlsJBBIiXQkGFdIg+wgM+1Ii/k5KX5QM/ZIY18E6MTF//9IA8aDfBgEAHQbSGNfBOixxf//SAPGSGNcGATopMX//0gDw+sCM8BIjUgISI0V9hMCAOiBzv//hcB0If/FSIPGFDsvfLIywEiLXCQwSItsJDhIi3QkQEiDxCBfw7AB6+dMiwJMjR0eSf//TIvRTIvKQQ+2CIPhD0oPvoQZkPQBAEKKjBmg9AEATCvAQYtA/NPoi8hMiQKD4QPB6AJBiUoUQYlCEIP5AXQbg/kCdBaD+QN1SkiLAosISIPABEiJAkGJShjDSIsCiwhIg8AESIkCQYlKGEiLEg+2CoPhD0oPvoQZkPQBAEKKjBmg9AEASCvQi0L80+hJiRFBiUIcw8zMSIvCSYvQSP/gzMzMSYvATIvSSIvQRYvBSf/izEyL3EmJWxhNiUsgiVQkEFVWV0FUQVVBVkFXSIPsIEiLQQhAMu1FMvZJiUMIM/9Ni+FFi+hIi9lIjXD/TIv+OTl+Q0WLYxBBO/x1BkiL8EC1AUE7/XUGTIv4QbYBQITtdAVFhPZ1GkiNVCRgSIvL6NH+////xzs7fQdIi0QkYOvGTItkJHhJiwQkSYl0JAgPEAMPEQAPEEsQDxFIEEiLhCSAAAAASIsITIl4CA8QAw8RAQ8QSxBIi1wkcA8RSRBIg8QgQV9BXkFdQVxfXl3DzMxIiVwkCEiJdCQQV0iD7DBIi3wkYIvaSYvwTIvRSItXCEk7UAh3d0g5UQh3cUmLSAhIi8JJK0IISCvKSDvBfS1BDxACDxFEJCBJO1IIdktIi0wkIEiNVCQo6Bf+//9Ii0QkKP/DSDlHCHfk6y1Bi9kPEAcPEUQkIEk5UAh2HEiLTCQgSI1UJCjo6P3//0iLTCQo/8tIOU4Id+SLw+sDg8j/SItcJEBIi3QkSEiDxDBfw8zMzMzMzMzMzMzMzMzMzMzMzGZmDx+EAAAAAADMzMzMzMxmZg8fhAAAAAAAzMzMzMzMZmYPH4QAAAAAAEiJTCQISIlUJBhEiUQkEEnHwSAFkxnpBQAAAMzMzMzMw8zMzMzMzMzMzMzMzMzMzMPMzMxIiwWFOQEASI0VorP//0g7wnQjZUiLBCUwAAAASIuJmAAAAEg7SBByBkg7SAh2B7kNAAAAzSnDzEBTSIPsIDPbSI0VFRgCAEUzwEiNDJtIjQzKuqAPAADo2AIAAIXAdBH/BR4YAgD/w4P7AXLTsAHrB+gKAAAAMsBIg8QgW8PMzEBTSIPsIIsd+BcCAOsdSI0FxxcCAP/LSI0Mm0iNDMj/FY83AQD/DdkXAgCF23XfsAFIg8QgW8PMSIlcJAhIiWwkEEiJdCQYV0FUQVVBVkFXSIPsIIv5TI09n0X//0mDzv9Ni+FJi+hMi+pJi4T/KNICAJBJO8YPhK4AAABIhcAPhacAAABNO8EPhJQAAACLdQBJi5z3ENICAJBIhdt0C0k73g+FwQAAAOtrTYu89/gDAgAz0kmLz0G4AAgAAP8VKTcBAEiL2EiFwHV+/xWDNQEAg/hXdS1EjUMHSYvPSI0VwEkBAOizYwAAhcB0FkUzwDPSSYvP/xXxNgEASIvYSIXAdUZJi8ZMjT3vRP//SYeE9xDSAgBIg8UESTvsD4Vs////TYe0/yjSAgAzwEiLXCRQSItsJFhIi3QkYEiDxCBBX0FeQV1BXF/DSIvDTI09qUT//0mHhPcQ0gIASIXAdAlIi8v/FXs2AQBJi9VIi8v/FRc1AQBIhcB0qEiLyEmHjP8o0gIA66XMQFNIg+wgSIvZTI0NJEkBADPJTI0FE0kBAEiNFRRJAQDoi/7//0iFwHQPSIvLSIPEIFtI/yVbNwEASIPE"
"IFtI/yX3NQEAzMzMQFNIg+wgi9lMjQ31SAEAuQEAAABMjQXhSAEASI0V4kgBAOhB/v//i8tIhcB0DEiDxCBbSP8lEjcBAEiDxCBbSP8lxjUBAMzMQFNIg+wgi9lMjQ29SAEAuQIAAABMjQWpSAEASI0VqkgBAOj5/f//i8tIhcB0DEiDxCBbSP8lyjYBAEiDxCBbSP8lbjUBAMzMSIlcJAhXSIPsIEiL2kyNDYhIAQCL+UiNFX9IAQC5AwAAAEyNBWtIAQDoqv3//0iL04vPSIXAdAj/FX42AQDrBv8VLjUBAEiLXCQwSIPEIF/DzMzMSIlcJAhIiXQkEFdIg+wgQYvwTI0NR0gBAIvaTI0FNkgBAEiL+UiNFTRIAQC5BAAAAOhO/f//i9NIi89IhcB0C0SLxv8VHzYBAOsG/xW3NAEASItcJDBIi3QkOEiDxCBfw8zMzMzMzMzMzMzMzMxmZg8fhAAAAAAAzMzMzMzMZmYPH4QAAAAAAMzMzMzMzGZmDx+EAAAAAADMzMzMzMxmZg8fhAAAAAAASIPsKEiJTCQwSIlUJDhEiUQkQEiLEkiLwejS+////9Do+/v//0iLyEiLVCQ4SIsSQbgCAAAA6LX7//9Ig8Qow0iD7ChIiUwkMEiJVCQ4RIlEJEBIixJIi8Hokvv////Q6Lv7//9Ig8Qow8zMzMzMzEiD7ChIiUwkMEiJVCQ4SItUJDhIixJBuAIAAADoX/v//0iDxCjDzMzMzMzMzMzMzEiD7ChIiUwkMEiJVCQ4TIlEJEBEiUwkSEWLwUiLwegt+///SItMJED/0OhR+///SIvISItUJDhBuAIAAADoDvv//0iDxCjDzMzMzMzMzMzMSIlcJAhIiXQkEFdIg+wgxkEYAEiL+UiNcQhIhdJ0BQ8QAusQgz1dFQIAAHUNDxAFdAMCAPMPfwbrTujhZQAASIkHSIvWSIuIkAAAAEiJDkiLiIgAAABIiU8QSIvI6B5pAABIiw9IjVcQ6H5pAABIiw+LgagDAACoAnUNg8gCiYGoAwAAxkcYAUiLXCQwSIvHSIt0JDhIg8QgX8PMTIvaTIvRRQ+3Ak2NUgJBD7cTTY1bAkGNQL+D+BlFjUggjUK/RQ9HyI1KIIP4GUGLwQ9HyivBdQVFhcl1ycPMzEiD7CiDPaEUAgAAdS1Ihcl1GuhRYQAAxwAWAAAA6E5LAAC4////f0iDxCjDSIXSdOFIg8Qo6Yb///9FM8BIg8Qo6QIAAADMzEiJXCQISIlsJBBIiXQkGFdBVkFXSIPsQEiL+kiL2UiFyXUa6PhgAADHABYAAADo9UoAALj///9/6dsAAABIhf904UmL0EiNTCQg6I3+//9Ii0wkKEiDuTgBAAAAdRJIi9dIi8voD////4vw6ZMAAABBvgABAABMjT3/VwEAD7cDSI1bAmZBO8ZzGg+20EH2RFcCAXQKSIuBEAEAAIoUAg+2wusSSI1UJCgPt8jop14AAEiLTCQoD7foD7cHi/VIg8cCZkE7xnMaD7bQQfZEVwIBdApIi4EQAQAAihQCD7bC6xJIjVQkKA+3yOhpXgAASItMJCgPt8Ar8HUIhe0PhXr///+AfCQ4AHQMSItEJCCDoKgDAAD9i8ZIi1wkYEiLbCRoSIt0JHBIg8RAQV9BXl/DzMzMQFNIg+wgM9tMi8lIhcl0DUiF0nQITYXAdRxmiRnoyl8AALsWAAAAiRjoxkkAAIvDSIPEIFvDZjkZdBBIg8ECSIPqAXXxZkGJGevSTCvBQQ+3BAhmiQFIjUkCZoXAdM9Ig+oBdelmQYkZ6H5fAAC7IgAAAOuyzMzMTIvaTIvRTYXAdQMzwMNBD7YKSf/CQQ+2E41Bv4P4GUSNSSCNQr9ED0fJSf/Dg/gZjUogQYvBD0fKK8F1C0WFyXQGSYPoAXXGw8zMzEiD7CiDPWESAgAAdTZIhcl1GugRXwAAxwAWAAAA6A5JAAC4////f0iDxCjDSIXSdOFJgfj///9/d9hIg8Qo6XH///9FM8lIg8Qo6QEAAADMSIlcJAhIiXQkEFdIg+xASYvYSIv6SIvxSIXJdRfotl4AAMcAFgAAAOizSAAAuP///3/raUiF0nTkSIH7////f3fbSIXbdQQzwOtSSYvRSI1MJCDoPPz//0iLRCQoTIuAEAEAAA+2Bkj/xkIPthQAD7YHSP/HQg+2DACLwivBdQqF0nQGSIPrAXXagHwkOAB0DEiLTCQgg6GoAwAA/UiLXCRQSIt0JFhIg8RAX8PMzMxAVVNWV0FUQVZBV0iNrCQw/P//SIHs0AQAAEiLBXP9AQBIM8RIiYXAAwAASIuFMAQAAEUz5EmL+EiL8kyL+U2FyXUsxkAwAUUzyUiJRCQoRTPAM9LHQCwWAAAAM8lMiWQkIOj9RgAAg8j/6QoBAABIhf90BUiF9nTKTYv3RIlkJElmRIlkJE1EiGQkT0iJdCQwSIl8JDhMiWQkQEGD5gJ1CkSIZCRISIX2dQXGRCRIAUiJRCRYSI1MJFBIjUQkMESJZCRwSImFsAMAAA9XwEiLhTgEAABIiUQkaESIZCR0TIlkJHhEiWWARIhliGZEiWWKRIllmESIZZxmD3+FoAMAAEyJfCRQTIlMJGBEiaW4AwAA6CUlAABIY9hIhfZ0TEH2xwF0I0iF/3UJhcB0BYPL/+s4SItEJEBIO8d1KYXbeCpIO992JevmTYX2dE1Ihf90GYXAeQZmRIkm6w9Ii0QkQEg7x3RIZkSJJEZIi42oAwAA6HFlAACLw0iLjcADAABIM8zojJz//0iBxNAEAABBX0FeQVxfXltdw0iF/3SPSItEJEBIO8d1vbv+////ZkSJZH7+67XMzEiJXCQISIlsJBBIiXQkGFdIg+wgSLj/////////f0iL6Ug70HYRQcZAMAEywEHHQCwMAAAA61wz/0iNNBJIObkIBAAAdQlIgf4ABAAAdglIO7EABAAAdwSwAes3SIvO6AhlAABIi9hIhcB0HUiLjQgEAADouGQAAEiJnQgEAABAtwFIibUABAAAM8nooGQAAECKx0iLXCQwSItsJDhIi3QkQEiDxCBfw0iJXCQISIlsJBBIiXQkGFdIg+wgSLj/////////P0iL6Ug70HYRQcZAMAEywEHHQCwMAAAA62Az/0iNNJUAAAAASDm5CAQAAHUJSIH+AAQAAHYJSDuxAAQAAHcEsAHrN0iLzuhcZAAASIvYSIXAdB1Ii40IBAAA6AxkAABIiZ0IBAAAQLcBSIm1AAQAADPJ6PRjAABAisdIi1wkMEiLbCQ4SIt0JEBIg8QgX8NFi8hBg+kCdDJBg+kBdClBg/kJdCNBg/gNdB2D4QRBuO//AAAPlcBmg+pjZkGF0HQMSIXJD5TAw7ABwzLAw8zMSIlcJAhIiWwkEEiJdCQYV0FUQVVBVkFXSIPsMEyLIkGL6EiL2kyL6U2F5HUS6KpaAADHABYAAADop0QAAOsyhe10RkGNQP6D+CJ2PcZBMAFFM8nHQSwWAAAARTPATIlsJCgzyUiDZCQgADPS6KdDAABIi0sISIXJD4R+AQAASIsDSIkB6XMBAABBijQkSY1MJAFFM/ZBD7bBi/hIiQpFjX4CQQv/QID+LQ9F+HQGQID+K3UJQIoxSP/BSIkK98Xv////D4WIAAAAjUbQPAl3CUAPvsaDwNDrHo1GnzwZdwlAD77Gg8Cp6w6NRr88GXdVQA++xoPAyYXAdUqKEUyNQQFMiQONQqio33Qphe1IiQu4CAAAAA9FxYvohNJ0MzgRdC/otVkAAMcAFgAAAOiyQwAA6x1BijBJjUABSIkDuBAAAADrBbgKAAAAhe0PRcWL6EyLAzPSg8j/9/VEi8iNTtCA+Ql3CUAPvs6DwdDrI41GnzwZdwlAD77Og8Gp6xONRr88GXcJQA++zoPByesDg8n/O81zMEGKMEGLxg+vxY0UCDPJO9APksEzwEU78USL8g+XwAvIweECg8kIC/lJ/8BMiQPrmEmNQP9IiQNAhPZ0FUA4MHQQ6ABZAADHABYAAADo/UIAAED2xwh1FkiLQwhMiSNIhcB0A0yJIDPA6ZMAAABBuAAAAIBFjUj/QPbHBHQJuAEAAACLz+seQPbHAXRaQYT/dAdFO/B2VesFRTvxdlG5AQAAAIvHQSP/QcZFMAFBx0UsIgAAAIXIdQZBg87/6zBIi1MIhf90EEiF0nQGSIsLSIkKQYvA6ypIhdJ0BkiLC0iJCkGLwesaQYT/dANB995Ii0MISIXAdAZIiwtIiQhBi8ZIi1wkYEiLbCRoSIt0JHBIg8QwQV9BXkFdQVxfw8xIiVwkGEiJTCQIVVZXQVRBVUFWQVdIgeygAAAATIsiRTPSTImkJJgAAABFi/hIi/pNheR1EujuVwAAxwAWAAAA6OtBAADrMkWF/3RFQY1A/oP4InY8SIlMJChFM8nGQTABRTPAx0EsFgAAADPSM8lMiVQkIOjrQAAASItPCEiFyQ+EOwYAAEiLB0iJAekwBgAAQQ+3HCRJjUwkAkEPtsFFi/KL8EiJCoPOArr9/wAAZoP7LQ9F8I1D1WaFwnUKD7cZSI1BAkiJB8eEJOgAAADwCQAAuOYJAADHRCQwZgoAALkwAAAAx0QkNHAKAAC6EP8AAMdEJDjmCgAAQbhgBgAAx0QkPPAKAABEjViAx0QkQGYLAABBufAGAADHRCREcAsAAMdEJEhmDAAAx0QkTHAMAADHRCRQ5gwAAMdEJFTwDAAAx0QkWGYNAADHRCRccA0AAMdEJGBQDgAAx0QkZFoOAADHRCRo0A4AAMdEJGzaDgAAx0QkcCAPAADHRCR0Kg8AAMdEJHhAEAAAx0QkfEoQAADHhCSAAAAA4BcAAMeEJIQAAADqFwAAx4QkiAAAABAYAADHhCSMAAAAGv8AAMeEJJAAAAAZAAAAQffH7////w+FXQIAAGY72Q+CwAEAAGaD+zpzCg+3wyvB6asBAABmO9oPg5MBAABmQTvYD4KdAQAAuWoGAABmO9lzCw+3w0ErwOmDAQAAZkE72Q+CfgEAALn6BgAAZjvZcwsPt8NBK8HpZAEAAGZBO9sPgl8BAAC5cAkAAGY72XMLD7fDQSvD6UUBAABmO9gPgkEBAABmO5wk6AAAAHMND7fDLeYJAADpJQEAAItMJDBmO9kPgh0BAABmO1wkNA+CWP///4tMJDhmO9kPggUBAABmO1wkPA+CQP///4tMJEBmO9kPgu0AAABmO1wkRA+CKP///4tMJEhmO9kPgtUAAABmO1wkTA+CEP///4tMJFBmO9kPgr0AAABmO1wkVA+C+P7//4tMJFhmO9kPgqUAAABmO1wkXA+C4P7//4tMJGBmO9kPgo0AAABmO1wkZA+CyP7//4tMJGhmO9lyeWY7XCRsD4K0/v//i0wkcGY72XJlZjtcJHQPgqD+//+LTCR4ZjvZclFmO1wkfA+CjP7//4uMJIAAAABmO9lyOmY7nCSEAAAAD4Jy/v//i4wkiAAAAA+3w2YrwWaD+Al3Gela/v//ZjucJIwAAABzCg+3wyvCg/j/dSKLlCSQAAAAD7fLjUG/O8KNQZ92BDvCd207wncDg8HgjUHJhcB1X0iLD0G53/8AAA+3EUyNQQJMiQeNQqhmQYXBdDFFhf9IiQ+4CAAAAEEPRcdEi/hmhdJ0O2Y5EXQ26CZUAADHABYAAADoIz4AAEUz0ushQQ+3GEmNQAJIiQe4EAAAAOsFuAoAAABFhf9BD0XHRIv4M9KDyP9B9/dBu2EAAAC9YAYAAESLyEG8EP8AAEWNa89mQTvdD4KlAQAAZoP7OnMLD7fLQSvN6Y8BAABmQTvcD4N1AQAAZjvdD4KBAQAAuGoGAABmO9hzCg+3yyvN6WgBAAC48AYAAGY72A+CXwEAAI1ICmY72XMKD7fLK8jpSAEAALhmCQAAZjvYD4I/AQAAjUgKZjvZcuCNQXZmO9gPgisBAABmO5wk6AAAAHLKi0QkMGY72A+CFAEAAGY7XCQ0craLRCQ4ZjvYD4IAAQAAZjtcJDxyootEJEBmO9gPguwAAABmO1wkRHKOi0QkSGY72A+C2AAAAGY7XCRMD4J2////i0QkUGY72A+CwAAAAGY7XCRUD4Je////i0QkWGY72A+CqAAAAGY7XCRcD4JG////i0QkYGY72A+CkAAAAGY7XCRkD4Iu////i0QkaGY72HJ8ZjtcJGwPghr///+LRCRwZjvYcmhmO1wkdA+CBv///4tEJHhmO9hyVGY7XCR8D4Ly/v//i4QkgAAAAGY72HI9ZjucJIQAAAAPgtj+//+LlCSIAAAAD7fDZivCZoP4CXccD7fLK8rrEGY7nCSMAAAAcwsPt8tBK8yD+f91NA+3y4P5QXIFg/ladgtBO8tyH2aD+3p3GQ+3w2ZBK8NmO4QkkAAAAHcDg8Hgg8HJ6wODyf9MiwdBO89zOEEPtxhBi8ZBD6/HjRQIQYvKO9BBi8IPksFFO/FEi/IPl8ALyEmNQALB4QKDyQhIiQcL8end/f//TIukJJgAAABJjUD+TIusJOAAAAC9AgAAAEiJB2aF23QVZjkYdBDoh1EAAMcAFgAAAOiEOwAAQPbGCHUWSItHCEyJJ0iFwHQDTIkgM8DpkgAAAEG4AAAAgEWNSP9A9sYEdAm4AQAAAIvO6x5A9sYBdFlAhPV0B0U78HZU6wVFO/F2ULkBAAAAi8Yj7kHGRTABQcdFLCIAAACFyHUGQYPO/+swSItXCIXtdBBIhdJ0BkiLD0iJCkGLwOsqSIXSdAZIiw9IiQpBi8HrGkCE9XQDQffeSItXCEiF0nQGSIsPSIkKQYvGSIucJPAAAABIgcSgAAAAQV9BXkFdQVxfXl3DzMzMSIvESIlYCEiJaBBIiXAYSIl4IEFWSIPsMESLQTRAiupIi9lBvggAAABBg/gFD4/JAAAAdC1FhcAPhBUBAABBg+gBD4SLAAAAQYPoAXRdQYPoAQ+E+wAAAEGD+AEPhb0AAACLUShJi/5Ii0kYi8LB6ASoAUiNQQhIiUMYSIsxi8LB6ASoAXQOSIX2eQlI996DykCJUyiDezAAD43gAAAAx0MwAQAAAOnrAAAAi1EovwIAAABIi0kYi8LB6ASoAUiNQQhIiUMYdAZID78x67APtzHrq4tRKL8BAAAASItJGIvCwegEQITHSI1BCEiJQxh0BkgPvjHrhw+2MeuCQYPoBg+EXP///0GD6AEPhFL///9Bg+gCD4RI////6S////9Ii0EIRTPJRTPAM9LGQDABx0AsFgAAAEiLQQgzyUiJRCQoSINkJCAA6KA4AAAywOmVAAAAi1EovwQAAABIi0kYi8LB6ASoAUiNQQhIiUMYdAhIYzHpBv///4sx6f/+//9Mi0MISI1LUIPi94lTKEhjUzDoqvL//0iF9nUEg2Mo38ZDTABEisVIi8tJO/51CkiL1uj+DQAA6weL1uhxCgAAi0MowegHqAF0HYN7SAB0CUiLQ0CAODB0Dkj/S0BIi0tAxgEw/0NIsAFIi1wkQEiLbCRISIt0JFBIi3wkWEiDxDBBXsPMSIvESIlYCEiJaBBIiXAYSIl4IEFWSIPsMESLQTRAiupIi9lBvggAAABBg/gFD4/JAAAAdC1FhcAPhBUBAABBg+gBD4SLAAAAQYPoAXRdQYPoAQ+E+wAAAEGD+AEPhb0AAACLUShJi/5Ii0kYi8LB6ASoAUiNQQhIiUMYSIsxi8LB6ASoAXQOSIX2eQlI996DykCJUyiDezAAD43gAAAAx0MwAQAAAOnrAAAAi1EovwIAAABIi0kYi8LB6ASoAUiNQQhIiUMYdAZID78x67APtzHrq4tRKL8BAAAASItJGIvCwegEQITHSI1BCEiJQxh0BkgPvjHrhw+2MeuCQYPoBg+EXP///0GD6AEPhFL///9Bg+gCD4RI////6S////9Ii0EIRTPJRTPAM9LGQDABx0AsFgAAAEiLQQgzyUiJRCQoSINkJCAA6Jw2AAAywOmbAAAAi1EovwQAAABIi0kYi8LB6ASoAUiNQQhIiUMYdAhIYzHpBv///4sx6f/+//9Mi0MISI1LUIPi94lTKEhjUzDoTvH//0iF9nUEg2Mo38ZDTAFEisVIi8tJO/51CkiL1uhqDAAA6weL1ujdCAAAi0MowegHqAF0I4N7SAC6MAAAAHQJSItDQGY5EHQPSINDQP5Ii0tAZokR/0NIsAFIi1wkQEiLbCRISIt0JFBIi3wkWEiDxDBBXsPMzMxIi8RIiVgISIloEEiJcBhIiXggQVZIg+wwRItBNECK6kiL2UG+CAAAAEGD+AUPj8kAAAB0LUWFwA+EFQEAAEGD6AEPhIsAAABBg+gBdF1Bg+gBD4T7AAAAQYP4AQ+FvQAAAItRKEmL/kiLSRiLwsHoBKgBSI1BCEiJQxhIizGLwsHoBKgBdA5IhfZ5CUj33oPKQIlTKIN7MAAPjeAAAADHQzABAAAA6esAAACLUSi/AgAAAEiLSRiLwsHoBKgBSI1BCEiJQxh0BkgPvzHrsA+3Meuri1EovwEAAABIi0kYi8LB6ARAhMdIjUEISIlDGHQGSA++MeuHD7Yx64JBg+gGD4Rc////QYPoAQ+EUv///0GD6AIPhEj////pL////0iLQQhFM8lFM8Az0sZAMAHHQCwWAAAASItBCDPJSIlEJChIg2QkIADokDQAADLA6ZUAAACLUSi/BAAAAEiLSRiLwsHoBKgBSI1BCEiJQxh0CEhjMekG////izHp//7//0yLQwhIjUtQg+L3iVMoSGNTMOia7v//SIX2dQSDYyjfxkNMAESKxUiLy0k7/nUKSIvW6OYKAADrB4vW6FUHAACLQyjB6AeoAXQdg3tIAHQJSItDQIA4MHQOSP9LQEiLS0DGATD/Q0iwAUiLXCRASItsJEhIi3QkUEiLfCRYSIPEMEFew8xIi8RIiVgISIloEEiJcBhIiXggQVZIg+wwRItBNECK6kiL2UG+CAAAAEGD+AUPj8kAAAB0LUWFwA+EFQEAAEGD6AEPhIsAAABBg+gBdF1Bg+gBD4T7AAAAQYP4AQ+FvQAAAItRKEmL/kiLSRiLwsHoBKgBSI1BCEiJQxhIizGLwsHoBKgBdA5IhfZ5CUj33oPKQIlTKIN7MAAPjeAAAADHQzABAAAA6esAAACLUSi/AgAAAEiLSRiLwsHoBKgBSI1BCEiJQxh0BkgPvzHrsA+3Meuri1EovwEAAABIi0kYi8LB6ARAhMdIjUEISIlDGHQGSA++MeuHD7Yx64JBg+gGD4Rc////QYPoAQ+EUv///0GD6AIPhEj////pL////0iLQQhFM8lFM8Az0sZAMAHHQCwWAAAASItBCDPJSIlEJChIg2QkIADojDIAADLA6ZsAAACLUSi/BAAAAEiLSRiLwsHoBKgBSI1BCEiJQxh0CEhjMekG////izHp//7//0yLQwhIjUtQg+L3iVMoSGNTMOg+7f//SIX2dQSDYyjfxkNMAUSKxUiLy0k7/nUKSIvW6JIJAADrB4vW6P0FAACLQyjB6AeoAXQjg3tIALowAAAAdAlIi0NAZjkQdA9Ig0NA/kiLS0BmiRH/Q0iwAUiLXCRASItsJEhIi3QkUEiLfCRYSIPEMEFew8zMzEiLxEiJWAhIiWgQSIlwGEiJeCBBVkiD7DBEi0E0QIrqSIvZQb4IAAAAQYP4BQ+PyQAAAHQtRYXAD4QVAQAAQYPoAQ+EiwAAAEGD6AF0XUGD6AEPhPsAAABBg/gBD4W9AAAAi1EoSYv+SItJGIvCwegEqAFIjUEISIlDGEiLMYvCwegEqAF0DkiF9nkJSPfeg8pAiVMog3swAA+N4AAAAMdDMAEAAADp6wAAAItRKL8CAAAASItJGIvCwegEqAFIjUEISIlDGHQGSA+/MeuwD7cx66uLUSi/AQAAAEiLSRiLwsHoBECEx0iNQQhIiUMYdAZID74x64cPtjHrgkGD6AYPhFz///9Bg+gBD4RS////QYPoAg+ESP///+kv////SItBCEUzyUUzwDPSxkAwAcdALBYAAABIi0EIM8lIiUQkKEiDZCQgAOiAMAAAMsDplQAAAItRKL8EAAAASItJGIvCwegEqAFIjUEISIlDGHQISGMx6Qb///+LMen//v//TItDCEiNS1CD4veJUyhIY1Mw6Irq//9IhfZ1BINjKN/GQ0wARIrFSIvLSTv+dQpIi9boSggAAOsHi9bosQQAAItDKMHoB6gBdB2De0gAdAlIi0NAgDgwdA5I/0tASItLQMYBMP9DSLABSItcJEBIi2wkSEiLdCRQSIt8JFhIg8QwQV7DzEiLxEiJWAhIiWgQSIlwGEiJeCBBVkiD7DBEi0E0QIrqSIvZQb4IAAAAQYP4BQ+PyQAAAHQtRYXAD4QVAQAAQYPoAQ+EiwAAAEGD6AF0XUGD6AEPhPsAAABBg/gBD4W9AAAAi1EoSYv+SItJGIvCwegEqAFIjUEISIlDGEiLMYvCwegEqAF0DkiF9nkJSPfeg8pAiVMog3swAA+N4AAAAMdDMAEAAADp6wAAAItRKL8CAAAASItJGIvCwegEqAFIjUEISIlDGHQGSA+/MeuwD7cx66uLUSi/AQAAAEiLSRiLwsHoBECEx0iNQQhIiUMYdAZID74x64cPtjHrgkGD6AYPhFz///9Bg+gBD4RS////QYPoAg+ESP///+kv////SItBCEUzyUUzwDPSxkAwAcdALBYAAABIi0EIM8lIiUQkKEiDZCQgAOh8LgAAMsDpmwAAAItRKL8EAAAASItJGIvCwegEqAFIjUEISIlDGHQISGMx6Qb///+LMen//v//TItDCEiNS1CD4veJUyhIY1Mw6C7p//9IhfZ1BINjKN/GQ0wBRIrFSIvLSTv+dQpIi9boygYAAOsHi9boMQMAAItDKMHoB6gBdCODe0gAujAAAAB0CUiLQ0BmORB0D0iDQ0D+SItLQGaJEf9DSLABSItcJEBIi2wkSEiLdCRQSIt8JFhIg8QwQV7DzMzMTI1BUESLykmLgAgEAABIhcB1B7gAAgAA6w1Mi8BIi4FQBAAASNHoSY1Q/0gD0EiJUUBMi8KLQTCFwH8FRYXJdB3/yIlBMEGKwSQHQcHpAwQwQYgASP9JQEyLQUDr1ytRQEmNQAGJUUhIiUFAw8zMzEiLgVgEAABMi8FIg8FQSIXAdQe4AAEAAOsOSIvISYuAUAQAAEjB6AJIjQxBSIPB/kmJSEBIi8FMi9lFi1AwRIvKRYXSfwSF0nQnZkGD4QfB6gNBjUL/ZkGDwTBBiUAwZkWJC0mDQED+SYtAQEyL2OvJSCvISIPAAkjR+UGJSEhJiUBAw0iJXCQISIuBWAQAAEyLyUiDwVBBithEi9pIhcB1B7gAAgAA6w1Ii8hJi4FQBAAASNHoTI1B/0wDwE2JQUBNi9BBi0EwhcB/BUWF23RH/8hBiUEwuM3MzMxB9+PB6gOKwsDgAo0MEALJRCrZQYDDMEGKw0GKy0SL2jw5fguKwzQBwOAFBAcCwUGIAkn/SUBNi1FA66xFK0FASY1CAUiLXCQIRYlBSEmJQUDDzMxIiVwkCEiLgVgEAABMi8lIg8FQQYrYRIvSSIXAdQe4AAEAAOsOSIvISYuBUAQAAEjB6AJIjUD/TI0EQU2JQUBJi8BNi9hBi0kwhcl/BUWF0nRTjUH/QYlBMLjNzMzMQffiweoDD7fCZsHgAo0MEGYDyWZEK9FBjUowRIvSZoP5OXYOisM0AcDgBQQHAsEPvsgPvsFmQYkDSYNBQP5Ji0FATIvY66BIi1wkCEwrwEnR+EiDwAJFiUFISYlBQMPMzMxMjUlQRYrYSYuBCAQAAESL0kiFwHUHuAACAADrDUyLyEiLgVAEAABI0ehJjVH/SAPQSIlRQEyLwotBMIXAfwVFhdJ0Mf/IiUEwQYrCJA9BweoEBDBEisg8OXYNQYrDNAHA4AUEB0ECwUGIAEj/SUBMi0FA68MrUUBJjUAB"
"iVFISIlBQMNMjUlQRYrYSYuBCAQAAESL0kiFwHUHuAABAADrDkyLyEiLgVAEAABIwegCSI1A/0mNFEFIiVFASIvCTIvKRItBMEWFwH8FRYXSdENBjUD/RQ+3wmZBg+APQcHqBGZBg8AwiUEwZkGD+Dl2EUGKwzQBwOAFBAdBAsBED7bAZkWJAUiDQUD+SItBQEyLyOuvSCvQSIPAAkjR+olRSEiJQUDDTI1BUEyLykmLgAgEAABIhcB1B7gAAgAA6w1Mi8BIi4FQBAAASNHoSY1Q/0gD0EiJUUBMi8KLQTCFwH8FTYXJdB3/yIlBMEGKwSQHScHpAwQwQYgASP9JQEyLQUDr1ytRQEmNQAGJUUhIiUFAw8zMzEiLgVgEAABMi8FIg8FQSIXAdQe4AAEAAOsOSIvISYuAUAQAAEjB6AJIjQxBSIPB/kmJSEBIi8FMi9lFi1AwTIvKRYXSfwVIhdJ0KGZBg+EHSMHqA0GNQv9mQYPBMEGJQDBmRYkLSYNAQP5Ji0BATIvY68dIK8hIg8ACSNH5QYlISEmJQEDDzMxIiVwkCEiLgVgEAABMi8lIg8FQQYrYTIvaSIXAdQe4AAIAAOsNSIvISYuBUAQAAEjR6EyNQf9MA8BNiUFATYvQQYtBMIXAfwVNhdt0Tf/IQYlBMEi4zczMzMzMzMxJ9+NIweoDisLA4AKNDBACyUQq2UGAwzBBisNBistMi9o8OX4LisM0AcDgBQQHAsFBiAJJ/0lATYtRQOumRStBQEmNQgFIi1wkCEWJQUhJiUFAw0iJXCQISIuBWAQAAEyLyUiDwVBBithMi9JIhcB1B7gAAQAA6w5Ii8hJi4FQBAAASMHoAkiNQP9MjQRBTYlBQEmLwE2L2EGLSTCFyX8FTYXSdFmNQf9BiUEwSLjNzMzMzMzMzEn34kjB6gMPt8JmweACjQwQZgPJZkQr0UGNSjBMi9Jmg/k5dg6KwzQBwOAFBAcCwQ++yA++wWZBiQNJg0FA/kmLQUBMi9jrmkiLXCQITCvASdH4SIPAAkWJQUhJiUFAw8xMjUlQRYrYSYuBCAQAAEyL0kiFwHUHuAACAADrDUyLyEiLgVAEAABI0ehJjVH/SAPQSIlRQEyLwotBMIXAfwVNhdJ0Mf/IiUEwQYrCJA9JweoEBDBEisg8OXYNQYrDNAHA4AUEB0ECwUGIAEj/SUBMi0FA68MrUUBJjUABiVFISIlBQMNMjUlQRYrYSYuBCAQAAEyL0kiFwHUHuAABAADrDkyLyEiLgVAEAABIwegCSI1A/0mNFEFIiVFASIvCTIvKRItBMEWFwH8FTYXSdENBjUD/RQ+3wmZBg+APScHqBGZBg8AwiUEwZkGD+Dl2EUGKwzQBwOAFBAdBAsBED7bAZkWJAUiDQUD+SItBQEyLyOuvSCvQSIPAAkjR+olRSEiJQUDDSIsCSIuQ+AAAAEiLAkSKCIoBhMB0FIrQisJBOtF0C0j/wYoBitCEwHXuSP/BhMB0OOsJLEWo33QJSP/BigGEwHXxTIvBSP/JigE8MHT3QTrBSI1R/0gPRdFMK8JBigQQSP/CiAKEwHXzw8zMzMzMzMzMzMzMzMzMQFdIg+wgSIM5AEiL+XVJSIlcJDj/FZ4MAQCAfxAAiUQkMHUMM9LGRxABSIlXCOsESItXCEiNTCQw6NJCAACLTCQwSIvYSIkH/xWqDQEASIXbSItcJDh0CUiLB0iDxCBfw+gGOAAAzMxMi9xJiVsQSYlrGEmJcyBXSIPsMEiLaQhIi/FIi0EQSIv6SY1LCEj/yEmJS/BJjVPoSItdLEGxAUG4CgAAAEmJQwhIi81JiUPo6GLh//+JBzPJSItGCDhIMHQGg3gsInQRSItEJEBIO0YQcgZIiUYQsQFIi3QkWIrBSIldLEiLXCRISItsJFBIg8QwX8PMzMxMi9xJiVsQSYlrGEmJcyBXSIPsMEiLaQhIi/FIi0EQSIv6SY1LCEiDwP5JiUvwSY1T6EiLXSxBsQFBuAoAAABJiUMISIvNSYlD6OiF4///iQczyUiLRgg4SDB0BoN4LCJ0EUiLRCRASDtGEHIGSIlGELEBSIt0JFiKwUiJXSxIi1wkSEiLbCRQSIPEMF/DzMxIi8RIiVgISIloEEiJcBhIiXggQVZIg+wwSItBCIPO/zPtSIvZSDmpYAQAAHUQxkAwAcdALBYAAADpJQMAAEiLSRBIhcl1LsZAMAFFM8nHQCwWAAAARTPASItDCDPSSIlEJChIiWwkIOg7JAAAg8j/6ZQCAACLg2gEAAD/wImDaAQAAIP4Ag+EegIAAEyNNYUfAQCJa0hAiGskRIoBSP/B6T0CAAA5ayAPjEUCAABBjUDgPFp3EkkPvsBIg+ggg+B/QYpMRgHrA0CKzQ+2QyQPtslIjRTIg+J/QQ+2BFaIQyQ8CA+DZwIAAIvIhMAPhBgBAACD6QEPhPgAAACD6QEPhKAAAACD6QF0YoPpAXRVg+kBdCKD6QF0E4P5AQ+FWgIAAEiLy+hmCAAA62xIi8voJAUAAOtiQYD4KnQOSI1TMEiLy+iY/f//605Ii0sYSI1BCEiJQxiLAYXAi8gPSM6JSzDrMolrMOlrAQAAQYD4KnQGSI1TLOvISItLGEiNQQhIiUMYiwGJQyyFwHkJg0soBPfYiUMssAGEwA+E3AEAAOkyAQAAQYD4IHRAQYD4I3QxQYD4K3QiQYD4LXQTQYD4MA+FEAEAAINLKAjpBwEAAINLKATp/gAAAINLKAHp9QAAAINLKCDp7AAAAINLKALp4wAAAEiJayhAiGs4iXMwiWs0QIhrTOnMAAAASIt7CECIa0xAOG8odQhIi8/olxkAAEwPvkM5RDvGfG1Ii0cYSIsIuACAAABmQoUEQXRaSIuLYAQAAEiLQQhIOUEQdRBAOGkYdAX/QyDrI4lzIOse/0MgSP9BEEiLg2AEAABIiwhEiAFIi4NgBAAASP8ASItDEESKAEj/wEiJQxBEiEM5RYTAD4SMAAAASIuLYAQAAEiLQQhIOUEQdRBAOGkYdAX/QyDrI4lzIOse/0MgSP9BEEiLg2AEAABIiwhEiAFIi4NgBAAASP8ASItDEESKAEiNSAFIiUsQRIhDOUWEwA+Fsv3///+DaAQAAIO7aAQAAAIPhY39//+LQyBIi1wkQEiLbCRISIt0JFBIi3wkWEiDxDBBXsNIi0MIRTPJRTPAM9IzycZAMAHHQCwWAAAASItDCEiJRCQoSIlsJCDoWCEAAEiLQwjGQDABx0AsFgAAAEiLQwhIiUQkKEUzyUUzwEiJbCQgM9IzyegsIQAAi8briUiLxEiJWAhIiWgQSIlwGEiJeCBBVkiD7DBIi0EIg8//M/ZIi9lIObFgBAAAdRDGQDABx0AsFgAAAOl7AgAASItJEEiFyXUuxkAwAUUzycdALBYAAABFM8BIi0MIM9JIiUQkKEiJdCQg6LsgAACDyP/pFgIAAIuDaAQAAP/AiYNoBAAAg/gCD4T8AQAAvSAAAABMjTUAHQEAiXNIQIhzJA+3EUiDwQLprgEAAESLQyBFhcAPiLIBAAAPt8JmK8Vmg/hadxAPt8JIK8WD4H9BikxGAesDQIrOD7bBSI0MwA+2QyRIA8iD4X9BD7YETohDJDwID4OuAQAAi8iEwA+EAAEAAIPpAQ+E4wAAAIPpAQ+EoAAAAIPpAXRig+kBdFWD6QF0IoPpAXQTg/kBD4WhAQAASIvL6NsIAADrbEiLy+gdAwAA62Jmg/oqdA5IjVMwSIvL6Jn6///rTkiLSxhIjUEISIlDGIsBhcCLyA9Iz4lLMOsyiXMw6dMAAABmg/oqdAZIjVMs68hIi0sYSI1BCEiJQxiLAYlDLIXAeQmDSygE99iJQyywAYTAD4QjAQAA6ZoAAABmO9V0L2aD+iN0JGaD+it0GGaD+i10DGaD+jB1fYNLKAjrd4NLKATrcYNLKAHrawlrKOtmg0soAutgSIlzKECIcziJezCJczRAiHNM60zGQ0wBSIuLYAQAAEiLQQhIOUEQdRRAOHEYdAlBjUABiUMg6yiJeyDrI0GNQAGJQyBI/0EQSIuDYAQAAEiLCGaJEUiLg2AEAABIgwACSItDEA+3EEiNSAJIiUsQZolTOmaF0g+FQf7//4pDJITAdAQ8B3Ux/4NoBAAAg7toBAAAAg+FEP7//4tDIEiLXCRASItsJEhIi3QkUEiLfCRYSIPEMEFew0iLQwjGQDABx0AsFgAAAEiLQwhIiUQkKEUzyUUzwEiJdCQgM9IzyehWHgAAi8frtczMSIPsOIpBOTxGdRb2AQgPhWwBAADGQSQHSIPEOOkXAwAAPE51QfYBCA+FUgEAAMZBJAhIi0EIRTPJRTPAM9LGQDABx0AsFgAAAEiLQQgzyUiJRCQoSINkJCAA6PEdAAAywOkcAQAAg3k0AHXGPEkPhLAAAAA8TA+EnwAAADxUD4SOAAAAPGh0bDxqdFw8bHQ0PHR0JDx3dBQ8eg+F4AAAAMdBNAYAAADp1AAAAMdBNAwAAADpyAAAAMdBNAcAAADpvAAAAEiLQRCAOGx1Dkj/wEiJQRC4BAAAAOsFuAMAAACJQTTpmAAAAMdBNAUAAADpjAAAAEiLQRCAOGh1Dkj/wEiJQRC4AQAAAOvVuAIAAADrzsdBNA0AAADrZcdBNAgAAADrXEyLQRBBigA8M3UYQYB4ATJ1EUmNQALHQTQKAAAASIlBEOs5PDZ1GEGAeAE0dS5JjUACx0E0CwAAAEiJQRDrHSxYPCB3F0i6ARCCIAEAAABID6PCcwfHQTQJAAAAsAFIg8Q4w8xIg+w4D7dBOmaD+EZ1FvYBCA+FjwEAAMZBJAdIg8Q46ZAFAABmg/hOdUH2AQgPhXMBAADGQSQISItBCEUzyUUzwDPSxkAwAcdALBYAAABIi0EIM8lIiUQkKEiDZCQgAOhkHAAAMsDpPQEAAIN5NAB1xmaD+EkPhMQAAABmg/hMD4SxAAAAZoP4VA+EngAAAGaD+Gh0eGaD+Gp0ZmaD+Gx0OmaD+HR0KGaD+Hd0FmaD+HoPhe8AAADHQTQGAAAA6eMAAADHQTQMAAAA6dcAAADHQTQHAAAA6csAAABIi0EQZoM4bHUPSIPAAkiJQRC4BAAAAOsFuAMAAACJQTTppQAAAMdBNAUAAADpmQAAAEiLQRBmgzhodQ9Ig8ACSIlBELgBAAAA69O4AgAAAOvMx0E0DQAAAOtwx0E0CAAAAOtnTItBEEEPtwBmg/gzdRlmQYN4AjJ1EUmNQATHQTQKAAAASIlBEOtAZoP4NnUZZkGDeAI0dTJJjUAEx0E0CwAAAEiJQRDrIWaD6Fhmg/ggdxdIugEQgiABAAAASA+jwnMHx0E0CQAAALABSIPEOMPMzMxIiVwkEEiJdCQYSIl8JCBVQVRBVUFWQVdIi+xIg+xQSIsFItEBAEgzxEiJRfC/eAAAAEiL2Q++STlEjW+Jg/lkf3MPhJcAAACD+VN/MA+E0wAAAIPpQXQYg+kCdDyD6QJ0DkErzXQJQTvND4XdAAAASIvL6OwIAADpzAAAAIP5WA+EuAAAAIP5WnQdg/lhdOCD+WMPhbQAAAAz0kiLy+h9DQAA6aEAAABIi8vouAcAAOmUAAAAg/lvf1V0M4PpZXSvQSvNdKpBK810pYPpAnQPg/kFdXhIi8vo2w4AAOtqg0soEDPSSIvL6E/k///rWotLKIvBwegFQYTFdAcPuukHiUsoM9JIi8voH+D//+s6g/lwdByD+XN0DYP5dXTFO891KzPS6xtIi8voQg8AAOsZx0MwEAAAAMdDNAsAAABBitVIi8voA+j//4TAdQcywOmDAgAAgHs4AA+FdgIAAItLKDPAZolF4DPSiEXii8HB6ARBhMV0K4vBwegGQYTFdAbGReAt6xhBhM10BsZF4CvrDYvB0ehBhMV0B8ZF4CBJi9VEikM5QY1AqKjfdQ+LwcHoBUGExXQFRYrN6wNFMslBjUC/qN8PlMBFhMl1BITAdB3GRBXgMEGA+Fh0BkGA+EF1A0C3WECIfBXhSIPCAotzLCvyK3NI9sEMdWVFM8mF9n5eRItDIEiLi2AEAABIi0EISDlBEHUVgHkYAHQFQf/A6wRBg8j/RIlDIOsiQY1AAYlDIEwBaRBIi4NgBAAASIsIxgEgSIuDYAQAAEwBKESLQyBBg/j/dAhFA81EO858pkiLQwhIjXsgRIvCSIlEJCBMjbNgBAAATIvPSYvOSI1V4OgaEAAAi0soi8HB6ANBhMV0VsHpAkGEzXVORTPAhfZ+R4sXSYsOSItBCEg5QRB1EYB5GAB0BP/C6wODyv+JF+sYjUIBiQdMAWkQSYsGSIsIxgEwSYsGTAEoixeD+v90CEUDxUQ7xny7gHtMAHRsg3tIAH5mTItjQEUz/0iLQwhIjVXkRQ+3DCRIjU3gg2XgAE2NZCQCQbgGAAAASIlEJCDoNkkAAIXAdSxEi0XgRYXAdCNIi0MISI1V5EyLz0iJRCQgSYvO6FUPAABFA/1EO3tIdajrIYMP/+scSItDCEyLz0SLQ0hJi85Ii1NASIlEJCDoKQ8AAIsPhcl4V4tDKMHoAkGExXRMRTPAhfZ+RUmLFkiLQghIOUIQdRGAehgAdAT/wesDg8n/iQ/rGI1BAYkHTAFqEEmLBkiLCMYBIEmLBkwBKIsPg/n/dAhFA8VEO8Z8u0GKxUiLTfBIM8zo5W3//0yNXCRQSYtbOEmLc0BJi3tISYvjQV9BXkFdQVxdw8zMzEiJXCQQSIlsJBhIiXQkIFdBVEFVQVZBV0iD7FBIiwUhzQEASDPESIlEJEC/eAAAAEiL2Q+3STqNb8mNd+CD+WR3cQ+ElQAAAIP5U3cvD4TQAAAAK810GIPpAnQ7g+kCdA6D6QF0CYP5AQ+F3QAAAEiLy+g9BwAA6ckAAAA7zg+EtwAAAIP5WnQdg/lhdOGD+WMPhbUAAAAz0kiLy+hPCgAA6Z8AAABIi8voMgQAAOmSAAAAg/lvd1R0M4PpZXSwg+kBdKuD6QF0poPpAnQPg/kFdXlIi8vo2QoAAOtog0soEDPSSIvL6FHi///rWItLKIvBwegFqAF0Bw+66QeJSygz0kiLy+gi3v//6zmD+XB0HIP5c3QNg/l1dMY7z3UtM9LrGkiLy+jdCwAA6xjHQzAQAAAAx0M0CwAAALIBSIvL6Afm//9FM+2EwHUHMsDp5gIAAEQ4azgPhdoCAACLSygzwIlEJDRJi9VmiUQkOEG8IAAAAIvBwegEqAF0NIvBwegGqAF0DEGNRCQNZolEJDTrGvbBAXQHuCsAAADr7YvB0eioAXQLZkSJZCQ0ugEAAABED7dDOkG63/8AAEEPt8BmK8ZmQYXCdQyLwUGxAcHoBagBdQNFis1BD7fAQb8wAAAAZivFZkGFwg+UwEWEyXUEhMB0HmZEiXxUNGZEO8Z0BmZEO8V1Aw+3/maJfFQ2SIPCAotzLCvyK3NI9sEMdWdFi82F9n5gRItDIEiLi2AEAABIi0EISDlBEHUVRDhpGHQFQf/A6wRBg8j/RIlDIOskQY1AAYlDIEj/QRBIi4NgBAAASIsIZkSJIUiLg2AEAABIgwACRItDIEGD+P90CEH/wUQ7znykSItDCEiNeyBEi8JIiUQkIEyNs2AEAABMi89Ji85IjVQkNOiSDAAAi0soi8HB6AOoAXRYwekC9sEBdVBFi8WF9n5JixdJiw5Ii0EISDlBEHURRDhpGHQE/8LrA4PK/4kX6xqNQgGJB0j/QRBJiwZIiwhmRIk5SYsGSIMAAosXg/r/dAhB/8BEO8Z8uUQ4a0wPhc0AAABEOWtID47DAAAASItrCEQ4bSh1CEiLzejsCgAARYv9TItjQEQ5a0h0a0iLRRhIjUwkMEyLSwhJi9RmRIlsJDBMY0AI6KRGAABIY9CFwH55SYsORA+3RCQwSItBCEg5QRB1D0Q4aRh0BP8H6xyDD//rF/8HSP9BEEmLBkiLCGZEiQFJiwZIgwACTAPiQf/HRDt7SHWVQbwgAAAAiw+FyXh7i0MowegCqAF0cUWLxYX2fmpJixZIi0IISDlCEHU0RDhqGHQn/8HrJoMP/+vHSItDCEyLz0SLQ0hJi85Ii1NASIlEJCDoOwsAAOuvg8n/iQ/rGo1BAYkHSP9CEEmLBkiLCGZEiSFJiwZIgwACiw+D+f90CEH/wEQ7xnyWsAFIi0wkQEgzzOh+af//TI1cJFBJi1s4SYtrQEmLc0hJi+NBX0FeQV1BXF/DSItRGEiNQghIiUEYTIsKTYXJdE5Ni1EITYXSdEWLUTREikE5g+oCdCGD6gF0GIP6CXQTg3k0DXQRQYDoY0H2wO8PlcDrBrAB6wIywEyJUUCEwEEPtxGLwnQYxkFMAdHo6xRIjRXHDwEAuAYAAABIiVFAxkFMAIlBSLABw0iJXCQISIl0JBBXSIPsIEiLURhIi9lIjUIISIlBGEiLOkiF/3QuSIt3CEiF9nQlRItBNA+3UTpIiwnonc3//0iJc0CEwA+3D4vBdBjGQ0wB0ejrFEiNDVkPAQC4BgAAAEiJS0DGQ0wAiUNIsAFIi1wkMEiLdCQ4SIPEIF/DzMzMSIlcJBBIiWwkGEiJdCQgV0iD7FCDSSgQSIvZi0EwhcB5FopBOSxBJN/22BvAg+D5g8ANiUEw6xp1GIB5OWd0BoB5OUd1DMdBMAEAAAC4AQAAAEyLQQhIjXlQBV0BAABIi89IY9Donsv//0G4AAIAAITAdSRIg7tYBAAAAHUFQYvA6wpIi4NQBAAASNHojZCj/v//iVMw6wOLUzBIi4cIBAAASIXASA9Ex0iJQ0AzwEiLSxhIiUQkYEiNQQhIiUMYTIuTWAQAAPIPEAFMi1sISIszD75rOfIPEUQkYE2F0nUMTI2PAAIAAEmLyOskTIuPAAQAAEmL+kiLi1AEAABMi4NQBAAASdHpTQPKSNHpSdHoTIlcJEjHRCRAAQAAAEiJdCQ4iVQkMEiL14lsJChIiUwkIEiNTCRg6NM+AACLQyjB6AWoAXR8g3swAHV2SIt7CIB/KAB1CEiLz+hlBwAASItLQEyLTxhED7YBSYuREAEAAEGAPBBldBFJiwFI/8FED7YBQvYEQAR18kEPtsCAPBB4dQREikECSYuB+AAAAEiNUQJID0XRSIsIigGIAkj/wooCQYrIRIgCSP/CRIrAhMl17opDOSxHqN91KYtDKMHoBagBdR9Ii3sIgH8oAHUISIvP6NwGAABIi0tASI1XGOgX6f//SItLQIoBPC11DYNLKEBI/8FIiUtAigEsSTwldxhIuiEAAAAhAAAASA+jwnMIg2Mo98ZDOXNIg8r/SP/CgDwRAHX3SItsJHCwAUiLdCR4iVNISItcJGhIg8RQX8PMzMxIiVwkEEiJbCQYVldBVEiD7FCDSSgQSIvZi0EwQbzf/wAAhcB5HA+3QTpmg+hBZkEjxGb32BvAg+D5g8ANiUEw6xx1GmaDeTpndAdmg3k6R3UMx0EwAQAAALgBAAAATItBCEiNeVAFXQEAAEiLz0hj0Og+yf//QbgAAgAAhMB1JEiDu1gEAAAAdQVBi8DrCkiLg1AEAABI0eiNkKP+//+JUzDrA4tTMEiLhwgEAABIhcBID0THSIlDQDPASItLGEiJRCRwSI1BCEiJQxhMi5NYBAAA8g8QAUyLWwhIizMPvms68g8RRCRwTYXSdQxMjY8AAgAASYvI6yRMi48ABAAASYv6SIuLUAQAAEyLg1AEAABJ0elNA8pI0elJ0ehMiVwkSMdEJEABAAAASIl0JDiJVCQwSIvXiWwkKEiJTCQgSI1MJHDoczwAAItDKMHoBagBdHyDezAAdXZIi3sIgH8oAHUISIvP6AUFAABIi0tATItPGEQPtgFJi5EQAQAAQYA8EGV0EUmLAUj/wUQPtgFC9gRABHXyQQ+2wIA8EHh1BESKQQJJi4H4AAAASI1RAkgPRdFIiwiKAYgCSP/CigJBishEiAJI/8JEisCEyXXuD7dDOmaD6EdmQYXEdSmLQyjB6AWoAXUfSIt7CIB/KAB1CEiLz+h3BAAASItLQEiNVxjosub//0iLS0CKATwtdQ2DSyhASP/BSIlLQIoBLEk8JXcdSLohAAAAIQAAAEgPo8JzDYNjKPe4cwAAAGaJQzpIg8r/SP/CgDwRAHX3TI1cJFCJU0hJi1sosAFJi2swSYvjQVxfXsPMSIlcJAhXSIPsMIpROUiL2YtJNIPpAnRyg+kBdBiD+Ql0E4N7NA10YoDqY/bC7w+VwITAdFVIi0sYSI1BCEiJQxhIi5NYBAAASItDCEQPtwlIhdJ1D0iNU1BBuAACAABIi/rrDkyLg1AEAABIjXtQSdHoSI1LSEiJRCQg6Lw9AACFwHQvxkM4AespSItLGEiNe1BIi5cIBAAASIXSSI1BCEgPRNdIiUMYigGIAsdDSAEAAABIi48IBAAAsAFIhclID0TPSIlLQEiLXCRASIPEMF/DzMxIiVwkEEiJdCQYV0iD7CDGQUwBSIvZSItRGEiNQghIiUEYD7cyD7dROkSLQTRIiwnol8f//4TAdUtAiHQkMEiLcwiIRCQxOEYodQhIi87o4QIAAEiLRhhIjXtQSIuPCAQAAEiNVCQwSIXJTIvOTGNACEgPRM/onj4AAIXAeRvGQzgB6xVIjXtQSIuPCAQAAEiFyUgPRM9miTFIi48IBAAAsAFIi3QkQEiFycdDSAEAAABID0TPSIlLQEiLXCQ4SIPEIF/DSIlcJAhXSIPsMEiLURhIi9lIjUIISIlBGEiLOuhnQQAAhcB1MUiLQwhFM8lFM8Az0jPJxkAwAcdALBYAAABIi0MISIlEJChIg2QkIADoDgsAADLA606LSzSD+QV/IHQ3hcl0S4PpAXQOg+kBdR8Pt0MgZokH6yeKQyCIB+sgg+kGdBSD6QF0D4PpAnQKg+kBdB2D+QF1jkhjQyBIiQfGQzgBsAFIi1wkQEiDxDBfw4tDIIkH6+jMzEBTSIPsIEiLURhIi9lIjUIISIlBGLj///9/SIsKRItDMEGD+P+LUzREiks5RA9EwEiJS0CD6gJ0PYPqAXQag/oJdBWDezQNdC1BgOljQfbB7w+VwITAdB5Ihcl1C0iNDbQHAQBIiUtASWPQxkNMAeikKwAA6xhIhcl1C0iNDaYHAQBIiUtASWPQ6DoqAACJQ0iwAUiDxCBbw8zMzEiJXCQISIl0JBBXSIPsIEiLURhIi9lIjUIISIlBGLj///9/i3Ewg/7/SIs6RItBNA9E8A+3UTpIiXlASIsJ6HHF//+EwHQhSIX/dQtIjT0pBwEASIl7QEhj1kiLz8ZDTAHoFisAAOsfSIX/SI0NGgcBAIvWSA9Fz0UzwEiJS0BIi8voFQAAAIlDSLABSItcJDBIi3QkOEiDxCBfw0iJXCQISIl0JBBXSIPsIEiLWQiL8kiL+YB7KAB1CEiLy+haAAAATItPQEUz0oX2fi9BgDkAdClBD7YRSItDGEiLCEQPtwRRSY1JAUEPuuAPSQ9DyUH/wkyNSQFEO9Z80UiLXCQwQYvCSIt0JDhIg8QgX8PMzMzMzMzMzMzMzMzMSIlcJAhIiXQkEFdIg+wgSIv56Kni//9IjVcYSIvISIvwTIuAkAAAAEyJAkyLgIgAAABMiUcgTItHCOjlJgAATItHCEiNVyBIi87oQScAAIuGqAMAAKgCdQ2DyAKJhqgDAADGRygCSItcJDBIi3QkOEiDxCBfw8zMRYXAD4SZAAAASIvESIlYCEiJaBBIiXAYSIl4IEFWSIPsIEyL8Ulj+EiLCUmL2UiLQQhIOUEQdRGAeRgAdAVBATnrRUGDCf/rP0grQRBIi/dIiwlIO8dID0LwTIvG6DbXAABJiwZIATBJiwZIAXAQSYsGgHgYAHQEATvrDEg793QFgwv/6wIBM0iLXCQwSItsJDhIi3QkQEiLfCRISIPEIEFew8xFhcAPhJsAAABIiVwkCEiJbCQQSIl0JBhXQVZB"
"V0iD7CBMi/lJY/BIiwlJi/lIi0EISDlBEHURgHkYAHQFQQEx60pBgwn/60RIK0EQTIv2SIsJSDvGTA9C8EuNHDZMi8Poj9YAAEmLB0gBGEmLB0wBcBBJiweAeBgAdAQBN+sNTDv2dAWDD//rA0QBN0iLXCRASItsJEhIi3QkUEiDxCBBX0FeX8PMzMxAVVNWV0FUQVZBV0iNrCTw+///SIHsEAUAAEiLBTu9AQBIM8RIiYUABAAASIuFcAQAAEUz5EyJZCRQSYvYRIhkJGBIi/JEiGQkeEyL+USIZYBEiGWISIXAdAUPEADrEEQ5Jc7QAQB1Eg8QBeW+AQDGRCR4AfMPf0QkaE2FyXUySI1EJFDGRYABSIlEJChFM8lFM8BMiWQkIDPSx0QkfBYAAAAzyeiDBgAAg8//6T0BAABIhdt0BUiF9nTETYv3RIlkJElmRIlkJE1EiGQkT0iJdCQwSIlcJDhMiWQkQEGD5gJ1CkSIZCRISIX2dQXGRCRIAUiNRCRQRIllsEiJRZhIjU2QSI1EJDBEiGW0SImF8AMAAA9XwEiLhXgEAABIiUWoTIlluESJZcBmRIllyESJZdhEiGXcZg9/heADAABMiX2QTIlNoESJpfgDAADoMuH//0hj+EiF9g+EhAAAAEH2xwF0L0iF23UVhcB0EUiLjegDAADoNyUAAOkr////SItEJEBIO8N1VoX/eFZIO/t2UevaTYX2dB9Ihdt0RYXAeQVEiCbrPEiLRCRASDvDdS5EiGQz/+srSIXbdLFIi0QkQEg7w3UYSIuN6AMAAESIZDP/6NkkAAC//v///+sQRIgkMEiLjegDAADowiQAAIB8JHgCdQxIi0QkUIOgqAMAAP1EOGWAdBGLXCR8SI1MJFDo597//4lYIEQ4ZYh0EItdhEiNTCRQ6NHe//+JWCSLx0iLjQAEAABIM8zonVv//0iBxBAFAABBX0FeQVxfXltdw8zMzEiJXCQISIl0JBBIiXwkGFVIi+xIg+xwSItFMDP2SIl1wEiL2kCIddBAiHXoQIh18ECIdfhIhcB0BQ8QAOsPOTWczgEAdRAPEAWzvAEAxkXoAfMPf0XYTYXJdDhIhdt0M02FwHQuSItFOEiJRCQoSI1FwEiJRCQg6Pi8//+L+IXAeQNmiTOD+P51NMdF7CIAAADrB8dF7BYAAABIjUXAxkXwAUiJRCQoRTPJRTPASIl0JCAz0jPJ6B0EAACDz/+AfegCdQtIi0XAg6CoAwAA/UA4dfB0D4td7EiNTcDox93//4lYIEA4dfh0D4td9EiNTcDost3//4lYJEyNXCRwi8dJi1sQSYtzGEmLeyBJi+Ndw8zMzEyL2kyL0UUPtgJJ/8JBD7YTQY1Av4P4GUWNSCCNQr9FD0fIjUogSf/Dg/gZQYvBD0fKK8F1BUWFyXXLw0iD7CiDPYXNAQAAdS1Ihcl1Gug1GgAAxwAWAAAA6DIEAAC4////f0iDxCjDSIXSdOFIg8Qo6Yr///9FM8BIg8Qo6QIAAADMzEiJXCQIV0iD7EBIi9pIi/lIhcl1F+jqGQAAxwAWAAAA6OcDAAC4////f+tRSIXSdORJi9BIjUwkIOiCt///SItEJChMi4AQAQAAD7YHSP/HQg+2FAAPtgNI/8NCD7YMAIvCK8F1BIXSdeCAfCQ4AHQMSItMJCCDoagDAAD9SItcJFBIg8RAX8NIiVwkEEiJdCQYV0iD7CBIizEz/0iL2UiF9nU7/xUe6QAAiUQkMEA4exB1CkiJewjGQxAB6wRIi3sISIvXSI1MJDDoUR8AAItMJDBIi/BIiQP/FSnqAABIi1wkOEiLxkiLdCRASIPEIF/DzMxIiVwkCEiJdCQQV0iD7CAz20iL+kiL8ThaEHUY/xWy6AAAi8hIiV8IxkcQAf8V4ukAAOsESItaCEiNBN5Ii1wkMEiLdCQ4SIPEIF/DSIlcJBBIiXQkGFVXQVZIjawkEPv//0iB7PAFAABIiwUMuAEASDPESImF4AQAAEGL+Ivyi9mD+f90BehVY///M9JIjUwkcEG4mAAAAOgPzQAAM9JIjU0QQbjQBAAA6P7MAABIjUQkcEiJRCRISI1NEEiNRRBIiUQkUP8VwegAAEyLtQgBAABIjVQkQEmLzkUzwP8VsegAAEiFwHQ2SINkJDgASI1MJFhIi1QkQEyLyEiJTCQwTYvGSI1MJGBIiUwkKEiNTRBIiUwkIDPJ/xV+6AAASIuFCAUAAEiJhQgBAABIjYUIBQAASIPACIl0JHBIiYWoAAAASIuFCAUAAEiJRYCJfCR0/xWN6AAAM8mL+P8VS+gAAEiNTCRI/xU46AAAhcB1EIX/dQyD+/90B4vL6GBi//9Ii43gBAAASDPM6G1X//9MjZwk8AUAAEmLWyhJi3MwSYvjQV5fXcPMSIkNJckBAMNIiVwkCFVIi+xIg+xwSINlwACDPYvKAQAAxkXQAMZF6ADGRfAAxkX4AHUQDxAFkrgBAMZF6AHzD39F2EiNRcBIiUQkKEiLRTBIiUQkIOhKAAAAgH3oAnULSItFwIOgqAMAAP2AffAAdA+LXexIjU3A6PfZ//+JWCCAffgAdA+LXfRIjU3A6OLZ//+JWCRIi5wkgAAAAEiDxHBdw8xIiVwkCEiJbCQQSIl0JBhXSIPsMEiL6UGL2UiLTCRoSYv4SIvy6B79//9IhcB0R0iLgLgDAABIhcB0O0m6cCpXNEgfvNZIi0wkYEiL1kiJTCQgTIvHSIvNRIvL/xX36AAASItcJEBIi2wkSEiLdCRQSIPEMF/DSItUJGhIjQ0GyAEA6C39//9MixhIiwWftQEATDPYi8iD4T9J08tNhdt0D0m6cCpXNEgfvNZJi8PrlUiLRCRgRIvLTIvHSIlEJCBIi9ZIi83oIQAAAMxIg+w4SINkJCAARTPJRTPAM9Izyeh//v//SIPEOMPMzEiD7Ci5FwAAAP8VdeYAAIXAdAe5BQAAAM0pQbgBAAAAuhcEAMBBjUgB6Ob8////FSDlAABIi8i6FwQAwEiDxChI/yU15gAAzEyL2kyL0U2FwHUDM8DDQQ+3Ck2NUgJBD7cTTY1bAo1Bv4P4GUSNSSCNQr9ED0fJg/gZjUogQYvBD0fKK8F1C0WFyXQGSYPoAXXEw8xIg+wogz19yAEAAHUtSIXJdRroLRUAAMcAFgAAAOgq////uP///39Ig8Qow0iF0nThSIPEKOl6////RTPJSIPEKOkCAAAAzMxIi8RIiVgISIloEEiJcBhIiXggQVRBVkFXSIPsQEmL6EiL8kiL2UiFyXUa6MwUAADHABYAAADoyf7//7j///9/6e0AAABIhfZ04UiF7XUHM8Dp3AAAAEmL0UiNTCQg6FWy//9Ii1QkKEiDujgBAAAAdRVMi8VIi9ZIi8vo7P7//4v46ZYAAABBvwABAABMjSXECwEAD7cLSI1bAmZBO89zGg+2yUH2REwCAXQKSIuCEAEAAIoMAQ+2wesPSI1UJCjobxIAAEiLVCQoD7cOSIPGAkQPt/BBi/5mQTvPcxoPtslB9kRMAgF0CkiLghABAACKDAEPtsHrD0iNVCQo6DISAABIi1QkKA+3wCv4dQ9FhfZ0CkiD7QEPhXf///+AfCQ4AHQMSItEJCCDoKgDAAD9i8dIi1wkYEiLbCRoSIt0JHBIi3wkeEiDxEBBX0FeQVzDzMzMSIkNbcUBAMNIiVwkCFdIg+wgSIv56C4AAAAz20iFwHQaSbpwINMc3w/t0UiLz/8VCOYAAIXAD5XDi8NIi1wkMEiDxCBfw8zMQFNIg+wgM8noizUAAJBIiwW3sgEAi8iD4T9Iix0LxQEASDPYSNPLM8novjUAAEiLw0iDxCBbw8zpHxwAAMzMzEg7ynQ7SIlcJAhXSIPsIEiL+kiL2UiLA0iFwHQQSbpwSNpWlj7xhf8Vh+UAAEiDwwhIO99130iLXCQwSIPEIF/DzMzMSIlcJAhXSIPsIEiL+kiL2Ug7ynQlSIsDSIXAdBRJunAwUl5HJwXT/xVD5QAAhcB1C0iDwwhIO9/r2TPASItcJDBIg8QgX8PMx0QkEAAAAACLRCQQ6UMbAADMzMy4Y3Nt4DvIdAMzwMOLyOkBAAAAzEiJXCQISIlsJBBIiXQkGFdIg+wgSIvyi/noohcAAEUzyUiL2EiFwHQfSIsISIvBTI2BwAAAAEk7yHQNOTh0IEiDwBBJO8B18zPASItcJDBIi2wkOEiLdCRASIPEIF/DSIXAdORMi0AITYXAdNtJg/gFdQpMiUgIQY1A/OvNSYP4AXUFg8j/68JIi2sISIlzCIN4BAgPhcQAAABIg8EwSI2RkAAAAOsITIlJCEiDwRBIO8p184E4jQAAwIt7EHR6gTiOAADAdGuBOI8AAMB0XIE4kAAAwHRNgTiRAADAdD6BOJIAAMB0L4E4kwAAwHQggTi0AgDAdBGBOLUCAMCL13VAuo0AAADrNrqOAAAA6y+6hQAAAOsouooAAADrIbqEAAAA6xq6gQAAAOsTuoYAAADrDLqDAAAA6wW6ggAAAIlTEEm6cDPTME8fnIu5CAAAAEmLwP8Vp+MAAIl7EOsaTIlICEm6cHPXUEmGwcaLSARJi8D/FYjjAABIiWsI6QL////MzMxIiVwkCEyJTCQgV0iD7CBJi9lJi/iLCugEMwAAkEiLz+gTAAAAkIsL6EczAABIi1wkMEiDxCBfw0BTSIPsMEiL2YA9hMIBAAAPhakAAAC4AQAAAIcFY8IBAEiLAYsIhcl1PkiLBeuvAQBIixVUwgEASDvQdCKLyIPhP0gzwkjTyEm6cCjZeEUuAZlFM8Az0jPJ/xXl4gAASI0NXsMBAOsMg/kBdQ1IjQ1owwEA6GcJAACQSIsDgzgAdRNIjRVD4wAASI0NHOMAAOj7/P//SI0VQOMAAEiNDTHjAADo6Pz//0iLQwiDOAB1DsYF3MEBAAFIi0MQxgABSIPEMFvD6DILAACQzESJRCQYiVQkEFVIi+xIg+xQSMdF4P7///9IiVwkYIvZRYXAdUozyf8Vw98AAEiFwHQ9uU1aAABmOQh1M0hjSDxIA8iBOVBFAAB1JLgLAgAAZjlBGHUZg7mEAAAADnYQg7n4AAAAAHQHi8vosQAAAMZFKABIjUUYSIlF6EiNRSBIiUXwSI1FKEiJRfi4AgAAAIlF1IlF2EyNTdRMjUXoSI1V2EiNTdDoUf7//5CDfSAAdAtIi1wkYEiDxFBdw4vL6AQAAADMzMzMQFNIg+wgi9noJwAAAITAdBH/FYHeAABIi8iL0/8Vnt8AAIvL6C8AAACLy/8VT+AAAMzMzEiD7CjouzEAAIP4AXQM6H0xAACEwA+UwOsCMsBIg8Qow8zMzEBTSIPsMEjHRCQg/v///4vZSINkJEgATI1EJEhIjRWV9gAAM8n/FSXeAABIi0wkSIXAdClIjRWV9gAA/xV/3gAASIXAdBJJunB7Wl6bhwGii8v/FQDhAABIi0wkSEiFyXQH/xWw3wAAkEiDxDBbw8xIiQ0pwAEAwzPSM8lEjUIB6Vv+///MzMxFM8BBjVAC6Uz+//+LBf6/AQCQw0iJXCQISIlsJBBIiXQkGFdBVEFVQVZBV0iD7CBMi2QkcE2L6UmL2EyL8kiL+UmDJCQASccBAQAAAEiF0nQHSIkaSYPGCEAy7YA/IkyL/3UPQITtQLYiQA+UxUj/x+s6Sf8EJEiF23QHigeIA0j/ww++N0j/x4vO6FRJAACFwHQUSf8EJEiF23QHigeIA0j/w0mNfwJAhPZ0HECE7XWqQID+IHQGQID+CXWeSIXbdAnGQ/8A6wNI/89AMvaKB4TAD4TWAAAAPCB0BDwJdQdI/8eKB+vxhMAPhL8AAABNhfZ0B0mJHkmDxghJ/0UAugEAAAAzwOsFSP/H/8CKD4D5XHT0gPkidTGEwnUYQIT2dAo4TwF1BUj/x+sJM9JAhPZAD5TG0ejrEf/ISIXbdAbGA1xI/8NJ/wQkhcB164oHhMB0RkCE9nUIPCB0PTwJdDmF0nQtSIXbdAWIA0j/ww++D+hsSAAAhcB0E0n/BCRI/8dIhdt0B4oHiANI/8NJ/wQkSP/H6WX///9Ihdt0BsYDAEj/w0n/BCTpIP///02F9nQESYMmAEn/RQBIi1wkUEiLbCRYSIt0JGBIg8QgQV9BXkFdQVxfw8zMzEBTSIPsIEi4/////////x9Mi8pIO8hzPTPSSIPI/0n38Ew7yHMvSMHhA00Pr8hIi8FI99BJO8F2HEkDyboBAAAA6CYvAAAzyUiL2OjQFAAASIvD6wIzwEiDxCBbw8zMzEiJXCQIVVZXQVZBV0iL7EiD7DAz/0SL8YXJD4RTAQAAjUH/g/gBdhbo0wsAAI1fFokY6NH1//+L++k1AQAA6LVDAABIjR2ivQEAQbgEAQAASIvTM8nogjoAAEiLNbPFAQBIiR2MxQEASIX2dAVAOD51A0iL80iNRUhIiX1ATI1NQEiJRCQgRTPASIl9SDPSSIvO6EH9//9Mi31AQbgBAAAASItVSEmLz+jz/v//SIvYSIXAdRjoRgsAALsMAAAAM8mJGOj4EwAA6Wr///9OjQT4SIvTSI1FSEiLzkyNTUBIiUQkIOjv/P//QYP+AXUWi0VA/8hIiR0JxQEAiQX7xAEAM8nraUiNVThIiX04SIvL6KM4AACL8IXAdBlIi0046JwTAABIi8tIiX046JATAACL/us/SItVOEiLz0iLwkg5OnQMSI1ACEj/wUg5OHX0iQ2nxAEAM8lIiX04SIkVosQBAOhZEwAASIvLSIl9OOhNEwAASItcJGCLx0iDxDBBX0FeX15dw8zMSIlcJAhXSIPsIDP/SDk9Wb0BAHQEM8DrT+hSQgAA6KlHAABIi9hIhcB1DDPJ6AYTAACDyP/rMUiLy+g1AAAASIXAdQWDz//rDkiJBTS9AQBIiQUVvQEAM8no2hIAAEiLy+jSEgAAi8dIi1wkMEiDxCBfw8xIi8RIiVgISIloEEiJcBhIiXggQVZIg+wwSIvxM8lMi8aKFuslgPo9SI1BAUgPRMFIi8hIg8j/SP/AQYA8AAB19kn/wEwDwEGKEITSdddI/8G6CAAAAOi1LAAASIvYSIXAdQszyehaEgAAM8DrckyL84oGhMB0X0iDzf9I/8WAPC4AdfdI/8U8PXQ1ugEAAABIi83oeCwAAEiL+EiFwHQlTIvGSIvVSIvI6KoFAAAzyYXAdUdJiT5Jg8YI6AQSAABIA/XrrEiLy+hDAAAAM8no8BEAAOuNM8no5xEAAEiLw0iLXCRASItsJEhIi3QkUEiLfCRYSIPEMEFew0iDZCQgAEUzyUUzwDPS6B7z///MzEiFyXQ7SIlcJAhXSIPsIEiLAUiL2UiL+esPSIvI6JIRAABIjX8ISIsHSIXAdexIi8vofhEAAEiLXCQwSIPEIF/DzMzMSIPsKEiLCUg7Da67AQB0Bein////SIPEKMPMzEiD7ChIiwlIOw2KuwEAdAXoi////0iDxCjDzMxIg+w4SMdEJCD+////SI0NWLsBAOiv////kEiNDVO7AQDovv///5BIiw1WuwEA6FH///9Iiw1CuwEASIPEOOlB////zOm3/f//zMzMSIlcJAhMiUwkIFdIg+wgSYvZSYv4iwroSCoAAJBIi8/oFwAAAIv4iwvoiioAAIvHSItcJDBIg8QgX8PMSIlcJAhIiWwkEEiJdCQYV0FWQVdIg+wgSIsBSIvxSIsQSIXSdQiDyP/p2QAAAEyLBSenAQBBi8hJi/hIMzqD4T9I089Ji9hIM1oISNPLSI1H/0iD+P0Ph6kAAABBi8hNi/CD4T9Mi/9Ii+tIg+sISDvfcl9IiwNJO8Z070kzwEyJM0jTyEm6cEjaVpY+8YX/Fe/ZAABMiwXApgEASIsGQYvIg+E/TYvISIsQSYvATDMKSDNCCEnTyUjTyE07z3UFSDvFdKZNi/lJi/lIi+hIi9jrmEiD//90D0iLz+jPDwAATIsFdKYBAEiLBkiLCEyJAUiLBkiLCEyJQQhIiwZIiwhMiUEQM8BIi1wkQEiLbCRISIt0JFBIg8QgQV9BXl/DTIvcSYlLCEiD7DhJx0Pw/v///0mNQwhJiUPouAIAAACJRCRQiUQkWE2NSxhNjUPoSY1TIEmNSxDoZ/7//5BIg8Q4w8xIhcl1BIPI/8NIi0EQSDkBdRJIiwXfpQEASIkBSIlBCEiJQRAzwMPMSI0FaaYBAEiJBaK5AQCwAcPMzMxIg+woSI0NWbkBAOi0////SI0NZbkBAOio////sAFIg8Qow8ywAcPMSIPsKOin/f//sAFIg8Qow0BTSIPsIEiLHXelAQBIi8vom+7//0iLy+hT8v//SIvL6AdLAABIi8vou00AAEiLy+iP9///sAFIg8QgW8PMzMwzyen9av//zEBTSIPsIEiLDae/AQCDyP/wD8EBg/gBdR9Iiw2UvwEASI0dNagBAEg7y3QM6F8OAABIiR18vwEAsAFIg8QgW8NIg+woSIsN+bgBAOhADgAASIsN9bgBAEiDJeW4AQAA6CwOAABIiw1pvwEASIMl2bgBAADoGA4AAEiLDV2/AQBIgyVNvwEAAOgEDgAASIMlSL8BAACwAUiDxCjDzEiNFZnuAABIjQ2S7QAA6eFIAADMSIPsKOhrCgAASIXAD5XASIPEKMNIg+wo6JsIAACwAUiDxCjDSIPsKITJdBZIgz1QuAEAAHQF6DlQAACwAUiDxCjDSI0VQ+4AAEiNDTztAABIg8Qo6RtJAADMzMxIg+wo6NMLAACwAUiDxCjDSIPsKOiHCAAASItAGEiFwHQSSbpwSNpWlj7xhf8VJtcAAOsA6AMAAACQzMxIg+wo6GNJAABIhcB0CrkWAAAA6KRJAAD2BVWkAQACdCq5FwAAAP8VCNUAAIXAdAe5BwAAAM0pQbgBAAAAuhUAAEBBjUgC6Hnr//+5AwAAAOj39f//zMzMzMzMzMzMzMzMzMzMzMzMzMzMZmYPH4QAAAAAAEgr0fbBB3QUD7YBOgQKdU9I/8GEwHRF9sEHdexJu4CAgICAgICASbr//v7+/v7+/meNBAol/w8AAD34DwAAd8hIiwFIOwQKdb9OjQwQSPfQSIPBCEkjwUmFw3TUM8DDSBvASIPIAcPMQFNIg+wgM9tIhcl0DEiF0nQHTYXAdRuIGeiOAwAAuxYAAACJGOiK7f//i8NIg8QgW8NMi8lMK8FDigQIQYgBSf/BhMB05EiD6gF17EiF0nXZiBnoVAMAALsiAAAA68TMzMzMzMzMzMzMzMzMzMxmZg8fhAAAAAAASIvBSPfZSKkHAAAAdA9mkIoQSP/AhNJ0X6gHdfNJuP/+/v7+/v5+SbsAAQEBAQEBgUiLEE2LyEiDwAhMA8pI99JJM9FJI9N06EiLUPiE0nRRhPZ0R0jB6hCE0nQ5hPZ0L0jB6hCE0nQhhPZ0F8HqEITSdAqE9nW5SI1ECP/DSI1ECP7DSI1ECP3DSI1ECPzDSI1ECPvDSI1ECPrDSI1ECPnDSI1ECPjD6ZMlAADMzMzMzMzMzMxmZg8fhAAAAAAASCvRTYXAdGr3wQcAAAB0HQ+2AToECnVdSP/BSf/IdFKEwHROSPfBBwAAAHXjSbuAgICAgICAgEm6//7+/v7+/v6NBAol/w8AAD34DwAAd8BIiwFIOwQKdbdIg8EISYPoCHYPTY0MAkj30EkjwUmFw3TPM8DDSBvASIPIAcPMzMxNhcB1GDPAww+3AWaFwHQTZjsCdQ5Ig8ECSIPCAkmD6AF15Q+3AQ+3CivBw2aJTCQISIPsWLj//wAAZjvID4TVAAAASI1MJDDoY5///0yLVCQ4QbsAAQAAQYF6DOn9AAB1Kg+3TCRgQY1DgGY7yHNYD7bBTI0F1vgAAEH2REACAXQFD7bJ6yUPttHrdg+3VCRgZkE703MnD7bCTI0Fr/gAAEH2REACAXQQD7bKSYuCEAEAAA+2FAjrSQ+20utESYO6OAEAAAB0OkmLijgBAABIjUQkcMdEJCgBAAAATI1EJGBBuQEAAABIiUQkIEGL0+hcTAAAD7dUJGCFwHQFD7dUJHCAfCRIAHQMSItMJDCDoagDAAD9D7fCSIPEWMPMzMwzwEyNDTfqAABJi9FEjUAIOwp0K//ASQPQg/gtcvKNQe2D+BF3BrgNAAAAw4HBRP///7gWAAAAg/kOQQ9GwMNBi0TBBMPMzMxAU0iD7CCL2ejTBQAASIXAdQlIjQVzoAEA6wRIg8Aki8uJGOiQ////i9josQUAAEiNDVKgAQBIhcB0BEiNSCCJGUiDxCBbw8xAU0iD7CBIi9rGQjgBiUo06Fv///+JQyzGQzABSIPEIFvDzMxIg+wo6GsFAABIhcB1CUiNBQugAQDrBEiDwCRIg8Qow0iD7CjoSwUAAEiFwHUJSI0F558BAOsESIPAIEiDxCjDSIlcJAhMiUwkIFdIg+wgSYvZSYv4iwro/CEAAJBIiwdIiwhIi4GIAAAA8P8AiwvoOCIAAEiLXCQwSIPEIF/DzEiJXCQITIlMJCBXSIPsIEmL2UmL+IsK6LwhAACQSIsPM9JIiwnopgIAAJCLC+j6IQAASItcJDBIg8QgX8PMzMxIiVwkCEyJTCQgV0iD7CBJi9lJi/iLCuh8IQAAkEiLRwhIixBIiw9IixJIiwnoXgIAAJCLC+iyIQAASItcJDBIg8QgX8PMzMxIiVwkCEyJTCQgV0iD7CBJi9lJi/iLCug0IQAAkEiLB0iLCEiLiYgAAABIhcl0HoPI//APwQGD+AF1EkiNBWKhAQBIO8h0BuiMBwAAkIsL6FAhAABIi1wkMEiDxCBfw8xAVUiL7EiD7FBIiU3YSI1F2EiJRehMjU0gugEAAABMjUXouAUAAACJRSCJRShIjUXYSIlF8EiNReBIiUX4uAQAAACJRdCJRdRIjQW1sQEASIlF4IlRKEiNDSflAABIi0XYSIkISI0N2aABAEiLRdiJkKgDAABIi0XYSImIiAAAAI1KQkiLRdhIjVUoZomIvAAAAEiLRdhmiYjCAQAASI1NGEiLRdhIg6CgAwAAAOgm/v//TI1N0EyNRfBIjVXUSI1NGOiR/v//SIPEUF3DzMzMSIXJdBpTSIPsIEiL2egOAAAASIvL6I4GAABIg8QgW8NAVUiL7EiD7EBIjUXoSIlN6EiJRfBIjRV45AAAuAUAAACJRSCJRShIjUXoSIlF+LgEAAAAiUXgiUXkSIsBSDvCdAxIi8joPgYAAEiLTehIi0lw6DEGAABIi03oSItJWOgkBgAASItN6EiLSWDoFwYAAEiLTehIi0lo6AoGAABIi03oSItJSOj9BQAASItN6EiLSVDo8AUAAEiLTehIi0l46OMFAABIi03oSIuJgAAAAOjTBQAASItN6EiLicADAADowwUAAEyNTSBMjUXwSI1VKEiNTRjo1v3//0yNTeBMjUX4SI1V5EiNTRjoOf3//0iDxEBdw8zMzEiJXCQIV0iD7CBIi/lIi9pIi4mQAAAASIXJdCzoH0sAAEiLj5AAAABIOw3trwEAdBdIjQWknAEASDvIdAuDeRAAdQXo+EgAAEiJn5AAAABIhdt0CEiLy+hYSAAASItcJDBIg8QgX8PMQFNIg+wgiw1gnAEAg/n/dCrotj0AAEiL2EiFwHQdiw1InAEAM9LoqT0AAEiLy+ht/v//SIvL6O0EAABIg8QgW8PMzMxIiVwkCEiJdCQQV0iD7CD/FdPLAACLDQ2cAQAz9ovYg/n/dB3oXz0AAEiL+EiFwHQKSIP4/0gPRP7rcosN55sBAEiDyv/oRj0AAIXAdQVIi/7rWrrIAwAAuQEAAADozh4AAIsNwJsBAEiL+EiFwHUQM9LoGT0AADPJ6GYEAADrzkiL1+gIPQAAhcB1EosNlpsBADPS6Pc8AABIi8/r20iLz+jG/P//M8noNwQAAIvL/xVzzAAASIX/dBNIi1wkMEiLx0iLdCQ4SIPEIF/D6Mr2"
"///MzEBTSIPsIIsNSJsBAIP5/3Qb6J48AABIi9hIhcB0CEiD+P90eOttiw0omwEASIPK/+iHPAAAhcB0Y7rIAwAAuQEAAADoFB4AAIsNBpsBAEiL2EiFwHUQM9LoXzwAADPJ6KwDAADrNkiL0+hOPAAAhcB1EosN3JoBADPS6D08AABIi8vr20iLy+gM/P//M8nofQMAAEiLw0iDxCBbw+gn9v//zMzMSIlcJAhIiXQkEFdIg+wg/xVbygAAiw2VmgEAM/aL2IP5/3Qd6Oc7AABIi/hIhcB0CkiD+P9ID0T+63KLDW+aAQBIg8r/6M47AACFwHUFSIv+61q6yAMAALkBAAAA6FYdAACLDUiaAQBIi/hIhcB1EDPS6KE7AAAzyejuAgAA685Ii9fokDsAAIXAdRKLDR6aAQAz0uh/OwAASIvP69tIi8/oTvv//zPJ6L8CAACLy/8V+8oAAEiLXCQwSIvHSIt0JDhIg8QgX8NIiVwkCEiJdCQQV0iD7CCLDdOZAQAz20iL8oP5/3Qb6CQ7AABIi/hIhcB0CEiD+P90eettiw2umQEASIPK/+gNOwAAhcB0ZLrIAwAAuQEAAADomhwAAIsNjJkBAEiL+EiFwHUQM9Lo5ToAADPJ6DICAADrN0iL1+jUOgAAhcB1EosNYpkBADPS6MM6AABIi8/r20iLz+iS+v//M8noAwIAAEhp3sgDAABIA99Ii3QkOEiLw0iLXCQwSIPEIF/DzMxIg+woSI0NMfv//+hoOgAAiQUSmQEAg/j/dQQywOsV6FT+//9IhcB1CTPJ6AwAAADr6bABSIPEKMPMzMxIg+woiw3imAEAg/n/dAzoMDoAAIMN0ZgBAP+wAUiDxCjDzMxAU0iD7CBIiwUDrAEASIvaSDkCdBaLgagDAACFBW+gAQB1COi0RwAASIkDSIPEIFvDzMzMQFNIg+wgSI0Fz6sBAEiL2kqLBMBIOQJ0FouBqAMAAIUFN6ABAHUI6HxHAABIiQNIg8QgW8PMzMxAU0iD7CBIiwUvsgEASIvaSDkCdBaLgagDAACFBQOgAQB1COiIMAAASIkDSIPEIFvDzMzMQFNIg+wgSI0F+7EBAEiL2kqLBMBIOQJ0FouBqAMAAIUFy58BAHUI6FAwAABIiQNIg8QgW8PMzMxIiVwkCEiJdCQQTIlMJCBXSIPsMEmL+YsK6AYaAACQSI0dEqsBAEiNNcuXAQBIiVwkIEiNBQerAQBIO9h0GUg5M3QOSIvWSIvL6CZHAABIiQNIg8MI69aLD+gaGgAASItcJEBIi3QkSEiDxDBfw8zMuAEAAACHBbWqAQDDTIvcSIPsKLgEAAAATY1LEE2NQwiJRCQ4SY1TGIlEJEBJjUsI6Fv///9Ig8Qow8zMSIXJdDZTSIPsIEyLwTPSSIsN/rIBAP8VkMgAAIXAdRb/Fd7GAACLyOg/9v//i9joDPf//4kYSIPEIFvDQFNIg+wgSIvZSIP54Hc8SIXJuAEAAABID0TY6xXoFksAAIXAdCVIi8voNuP//4XAdBlIiw2fsgEATIvDM9L/FTTIAABIhcB01OsN6LT2///HAAwAAAAzwEiDxCBbw8zMiwVilgEATIvJg/gFD4yTAAAATIvBuCAAAABBg+AfSSvASffYTRvSTCPQSYvBSTvSTA9C0kkDykw7yXQNgDgAdAhI/8BIO8F180iLyEkryUk7yg+F9AAAAEyLwkiLyE0rwkmD4OBMA8BJO8B0HMXx78nF9XQJxf3XwYXAxfh3dQlIg8EgSTvIdeRJjQQR6wyAOQAPhLEAAABI/8FIO8h17+mkAAAAg/gBD4yFAAAAg+EPuBAAAABIK8FI99lNG9JMI9BJi8FJO9JMD0LSS40MCkw7yXQNgDgAdAhI/8BIO8F180iLyEkryUk7ynVfTIvCSIvITSvCD1fJSYPg8EwDwEk7wHQZZg9vwWYPdAFmD9fAhcB1CUiDwRBJO8h150mNBBHrCIA5AHQgSP/BSDvIdfPrFkiNBBFMO8h0DYA5AHQISP/BSDvIdfNJK8lIi8HDiwUSlQEATIvSTIvBg/gFD4zMAAAAQfbAAXQpSI0EUUiL0Ug7yA+EoQEAADPJZjkKD4SWAQAASIPCAkg70HXu6YgBAACD4R+4IAAAAEgrwUmL0Ej32U0b20wj2EnR6007000PQtozyUuNBFhMO8B0DmY5CnQJSIPCAkg70HXySSvQSNH6STvTD4VFAQAATY0MUEmLwkkrw0iD4OBIA8JJjRRATDvKdB3F8e/JxMF1dQnF/dfBhcDF+Hd1CUmDwSBMO8p140uNBFDrCmZBOQl0CUmDwQJMO8h18UmL0enrAAAAg/gBD4zGAAAAQfbAAXQpSI0EUUmL0Ew7wA+EzAAAADPJZjkKD4TBAAAASIPCAkg70HXu6bMAAACD4Q+4EAAAAEgrwUmL0Ej32U0b20wj2EnR6007000PQtozyUuNBFhMO8B0DmY5CnQJSIPCAkg70HXySSvQSNH6STvTdXRJi8JNjQxQSSvDD1fJSIPg8EgDwkmNFEDrFWYPb8FmQQ91AWYP18CFwHUJSYPBEEw7ynXmS40EUOsOZkE5CQ+EN////0mDwQJMO8h17ekp////SI0EUUmL0Ew7wHQQM8lmOQp0CUiDwgJIO9B18kkr0EjR+kiLwsPMzEiJXCQISIlsJBhIiXQkIFdBVEFVQVZBV0iD7FCLhCSoAAAARTPbhcBEiBpBi/tNi9EPSfhIi9pMi/GNRwtMY8hNO8F3M0iLjCTIAAAAQY1bIkiJTCQoRTPJRTPATIlcJCAz0sZBMAGJWSwzyehH3P//i8PpAQMAAEiLAbn/BwAASMHoNEgjwUg7wQ+FgQAAAEiLhCTIAAAATYvKSIlEJEhJi86LhCTAAAAAiUQkQIuEJLgAAACJRCQ4SIuEJKAAAABEiFwkMIl8JChIiUQkIOjEAgAAhcB0CMYDAOmZAgAAumUAAABIi8voC6UAAEiFwA+EgQIAAIqMJLAAAACA8QHA4QWAwVCICMZAAwDpZgIAALgtAAAATTkefQWIAkj/w4qEJLAAAABMjWMBNAFBv/8DAABED7boQbgwAAAAQYvtSLgAAAAAAADwf8HlBUm5////////DwCDxQdJhQZ1GESIA0mLBkkjwUj32E0b/0GB5/4DAADrA8YDMUmNdCQBhf91BUGKw+s3SIucJMgAAABEOFsodRlIi8voKtL//0Uz20m5////////DwBFjUMwSItDGEiLiPgAAABIiwGKAEGIBCRNhQ4PhooAAABBD7fQSboAAAAAAAAPAA+3yoX/fixJiwZJI8JJI8FI0+hmQQPAZoP4OXYDZgPFiAb/z0j/xknB6gRmg8L8ec/rSUSLjCTAAAAARA+3wUmLzkmL0ujYBwAARTPbhMB0TEiNTv+KEY1CuqjfdQjGATBI/8nr70k7zHQOgPo5dQNAAtX+wogR6wP+Qf+F/34dRIvHSIvOi9+/MAAAAECK1+ippQAASAPzRTPb6wW/MAAAAEU4HCRJD0T0QcDlBUGAxVBEiC5MjU4CSYsGSMHoNCX/BwAAi8hJK89Ii9F5BkmLz0gryEiF0rgrAAAATYvBjVACD0jCiEYBQYg5SIH56AMAAHw0SLjP91PjpZvEIE2NQQFI9+lIwfoHSIvCSMHoP0gD0I0EF0GIAUhpwhj8//9IA8hNO8F1BkiD+WR8M0i4C9ejcD0K16NI9+lIA9FIwfoGSIvCSMHoP0gD0I0EF0GIAEn/wEhrwpxIA8hNO8F1BkiD+Qp8K0i4Z2ZmZmZmZmZI9+lIwfoCSIvCSMHoP0gD0I0EF0GIAEn/wEhrwvZIA8hAAs9BiAhFiFgBM8BMjVwkUEmLWzBJi2tASYtzSEmL40FfQV5BXUFcX8PMTIvcSYlbCEmJaxBJiXMYSYl7IEFWSIPsUEiLhCSAAAAASYvwi6wkiAAAAEiL+kiLCUG4AQAAAEmJQ9BNiUvITY1L6I1VAehRSgAATIu0JKgAAABEjUUBRTPJTIl0JDCDfCRALUSL0IuEJKAAAABIi9ZBD5TBiUQkKDPJRIlUJCCF7Q+fwUgr0Ukr0UiD/v9ID0TWSQPJSAPPTI1MJEDoTUQAAIXAdAXGBwDrNUSKjCSQAAAASI1EJEBMiXQkOESLxcZEJDAASIvWSIlEJChIi8+LhCSYAAAAiUQkIOgbAAAASItcJGBIi2wkaEiLdCRwSIt8JHhIg8RQQV7DTIvcSYlbCEmJaxBJiXMYSYl7IEFVQVZBV0iD7DAzwElj6EWFwEWK6UyL+kiL+Q9PxYPACUiYSDvQd01Ii4wkiAAAALsiAAAASYlL4EUzyUmDY9gARTPAM9LGQTABiVksM8novdf//4vDSItcJFBIi2wkWEiLdCRgSIt8JGhIg8QwQV9BXkFdw4C8JIAAAAAASIt0JHh0KjPSgz4tD5TCSAPXRYXAfhpJg8j/Sf/AQoA8AgB19kn/wEiNSgHog6YAAIM+LUiL33UHxgctSI1fAYXtfjGKQwFMi7QkiAAAAIgDSP/DQYB+KAB1CEmLzuhBzv//SYtGGEiLiPgAAABIiwGKCIgLD7aMJIAAAABMjQUM6AAASIPxAUgD3UgD2Ugr+0iLy0mD//9JjRQ/SQ9E1+gH6v//hcAPhY4AAABIjUsCRYTtdAPGA0VIi0YIgDgwdFdEi0YEQYPoAXkHQffYxkMBLUGD+GR8G7gfhetRQffowfoFi8LB6B8D0ABTAmvCnEQDwEGD+Ap8G7hnZmZmQffowfoCi8LB6B8D0ABTA2vC9kQDwEQAQwSDfCRwAnUUgDkwdQ9IjVEBQbgDAAAA6IClAAAzwOme/v//SINkJCAARTPJRTPAM9Izyegw1///zMzMzEyL3EmJWwhJiWsQSYlzGFdIg+xQSIuEJIAAAABJi/iLtCSIAAAASIvaSIsJD1fASYlD0EUzwE2JS8iL1k2NS+gPEUQkQOhyRwAARItEJERFM8mDfCRALUSL0IuEJJAAAABIi9dIi6wkmAAAAEEPlMFJK9FIiWwkMEQDxolEJChIg///RIlUJCBJjQwZSA9E10yNTCRA6HZBAACFwHQFxgMA6x1IiWwkKEyNTCRARIvGxkQkIABIi9dIi8voGAAAAEiLXCRgSItsJGhIi3QkcEiDxFBfw8zMzEiJXCQISIlsJBBIiXQkGFdBVkFXSIPsIIB8JGAASIvZSWNJBE2L8UGL6HQbjUH/QTvAdRMzwEGDOS0PlMBIA8Nmx0QB/zAAQYM5LXUGxgMtSP/DSWNBBEiDz/+FwH9JdQ1Ji0EIgDgwdQSwAesCMsCAfCRgAHQKhMB0BkiNcwHrH0iNcwFMi8dJ/8BCgDwDAHX2Sf/ASIvTSIvO6OijAADGAzBIi97rA0gD2IXtD46IAAAASI1zAUyLx0n/wEKAPAMAdfZJ/8BIi9NIi87otqMAAEyLfCRoQYB/KAB1CEmLz+iSy///SYtHGEiLiPgAAABIiwGKCIgLQYtGBIXAeTv32IB8JGAAdQQ7xX0Ci+hIY91I/8eAPD4AdfdMjUcBSIvWSI0MM+hdowAATIvDujAAAABIi87ojZ8AAEiLXCRAM8BIi2wkSEiLdCRQSIPEIEFfQV5fw8zMTIvcSYlbCEmJaxBJiXsYTYlzIEFXSIPsUEiLhCSAAAAASYvoSIsJSIv6i5QkiAAAAA9XwEmJQ9BFM8BNiUvITY1L6A8RRCRA6D9FAABEi3wkREUzwIN8JEAtRIvIi4QkoAAAAEiL1UyLtCSoAAAAQQ+UwEkr0EyJdCQwiUQkKEH/z0SJTCQgSIP9/0mNHDhEi4QkiAAAAEgPRNVMjUwkQEiLy+g4PwAAhcB0CMYHAOmDAAAAi0QkRP/Ig/j8fD47hCSIAAAAfTVEO/h9DIoDSP/DhMB194hD/kSLhCSIAAAATI1MJEBMiXQkKEiL1UiLz8ZEJCAB6K39///rOkSKjCSQAAAASI1EJEBEi4QkiAAAAEiL1UyJdCQ4SIvPxkQkMAFIiUQkKIuEJJgAAACJRCQg6LX6//9Ii1wkYEiLbCRoSIt8JHBMi3QkeEiDxFBBX8PMzEiLxEiJWAhIiWgQSIlwGEiJeCBBVEFWQVdIg+wgSIsZSbz///////8PAEgj2kUPv/BJI9xIi/lBi85FM/9I0+tIi+pFhcl1DGaD+wgPk8DpowAAAOj3VgAAhcB1ckyLB0GLzkmLwEgjxUkjxEjT6GaD+Ah2B7oBAAAA609zBUGK1+tIugEAAACLwkjT4EgrwkkjwEmFxHUzQYP+MHQZScHoBEi4////////AABMI8VMI8BJ0+jrEUi4AAAAAAAA8H9MhcBBD5XAQSLQisLrKD0AAgAAdQxmhdt0o0w5P3ye65M9AAEAAHUMZoXbdJBMOT99i+uAMsBIi1wkQEiLbCRISIt0JFBIi3wkWEiDxCBBX0FeQVzDzMxIiVwkCEiJdCQQV0iD7FBNi9hMi9JIi/lIhdJ1M0iLjCSoAAAAjVoWSIlMJCjGQTABiVksSINkJCAARTPJRTPAM9Izyehb0f//i8PpbwIAAE2F23UbSIuEJKgAAAC7FgAAAEiJRCQoxkAwAYlYLOvETYXJdOBMi4QkgAAAAE2FwHTTi4wkiAAAAIP5QXQNjUG7g/gCdgVAMvbrA0C2AUiLnCSYAAAA9sMID4XmAAAASIsXSIvCSMHoNCX/BwAASD3/BwAAD4XLAAAASLn///////8PAEiLwkG4DAAAAEgjwXUEM8nrLUi5AAAAAAAACABIhdJ5Ckg7wXUFSYvI6xRIi8JII8FI99hIG8lIg+H8SIPBCEjB6j9IjUIETDvYcwZBxgIA62dJg8j/hNJ0E0HGAi1J/8JBxgIATTvYdANJ/8tAD7bWSI0diOAAAIPyAQPSi8JIA8FMiwzDSf/AQ4A8AQB19jPATTvYD5bARI0EAkmL00wDwUmLyk6LBMPoOuP//4XAD4VFAQAARTPAQYvA6SoBAABIi9OA4yBIweoEg+IBg8oC9tsb2yOcJKAAAACD6UEPhM4AAACD6QQPhIsAAACD6QF0VYPpAXQTg+kaD4SyAAAAg+kEdHOD+QF0PUiLhCSoAAAASIvPSIlEJEiLhCSQAAAAiVwkQIlUJDhJi9JAiHQkMIlEJChMiUQkIE2Lw+h9+///6aMAAABIi4QkqAAAAEmL0kiJRCQ4SIvPi4QkkAAAAIlcJDCJRCQoTIlEJCBNi8PoGfn//+tySIuEJKgAAABIi89IiUQkSIuEJJAAAACJXCRAiVQkOEmL0kCIdCQwiUQkKEyJRCQgTYvD6P/1///rOEiLhCSoAAAASIvPSIlEJEiLhCSQAAAAiVwkQIlUJDhJi9JAiHQkMIlEJChMiUQkIE2Lw+gt8v//SItcJGBIi3QkaEiDxFBfw0iDZCQgAEUzyUUzwDPSM8norM///8zMzMxIiVwkCEiJbCQYZkSJTCQgVldBVkiD7EAz20mL6EyL8kiL8UiF0nUVTYXAdBBIhckPhCQBAACJGekdAQAASIX2dAODCf9Ii7wkgAAAAEiB/f///392Cr4WAAAA6SkBAAA4Xyh1DkiLz+hfxf//RA+3TCR4SItHGItIDIH56f0AAHU1QQ+30UyNRCRoTIvPSIlcJGhJi87oyVIAAEiF9nQCiQaD+AQPjq8AAAA4XzB0A4tfLIvD6zdIOZg4AQAAdVu4/wAAAGZEO8h2Nk2F9nQSSIXtdA1Mi8Uz0kmLzug6mQAAuCoAAACJRyzGRzABSItcJGBIi2wkcEiDxEBBXl9ew02F9nQISIXtdHlFiA5IhfZ0R8cGAQAAAOs/SI1EJGiJXCRoSIlEJDhMjUQkeEiJXCQwQbkBAAAAiWwkKDPSTIl0JCDoqyAAAIXAdBE5XCRodY9IhfZ0AokGM8DrkP8V4LMAAIP4eg+Fdf///02F9nQSSIXtdA1Mi8Uz0kmLzuiYmAAAviIAAACJdyxFM8lIiXwkKEUzwDPSxkcwATPJSIlcJCDoE83//4vG6T7///9Ii8RIiVgISIloEEiJcBhIiXggQVZIg+wwRTP2SYvZSYvoSIvySIv5SIXSD4QjAQAATYXAD4QaAQAARDgydRJIhckPhBMBAABmRIkx6QoBAABFOHEodQhIi8vovcP//0iLUxhEi1IMQYH66f0AAHUnTI0NrZYBAEiJXCQgTIvFSIvWSIvP6M5RAACDyf+FwA9IwenGAAAATDmyOAEAAHUUSIX/D4SkAAAAD7YGZokH6ZkAAAAPtg5IiwJmRDk0SH1hRItKCEGD+QF+K0E76XwmQYvGSIX/TIvGugkAAAAPlcBBi8qJRCQoSIl8JCDowh4AAIXAdRNIi0MYSGNICEg76XIPRDh2AXQJSItDGItACOtLxkMwAYPI/8dDLCoAAADrO0GLxkG5AQAAAEiF/0yLxkGLyg+VwIlEJChBjVEISIl8JCDoax4AAIXAdMW4AQAAAOsJTIk1yZUBADPASItcJEBIi2wkSEiLdCRQSIt8JFhIg8QwQV7DSIPsKEiFyXUV6Eri///HABYAAADoR8z//4PI/+sEi0EYkEiDxCjDzEiLxEiJWAhIiWgQSIlwGEiJeCBBVkiD7CCLBW2VAQAz278DAAAAhcB1B7gAAgAA6wU7xw9Mx0hjyLoIAAAAiQVIlQEA6PMEAAAzyUiJBUKVAQDomer//0g5HTaVAQB1L7oIAAAAiT0hlQEASIvP6MkEAAAzyUiJBRiVAQDob+r//0g5HQyVAQB1BYPI/+t1SIvrSI01K4MBAEyNNQyDAQBJjU4wRTPAuqAPAADo8yIAAEiLBdyUAQBMjQX9lAEASIvVSMH6BkyJNANIi8WD4D9IjQzASYsE0EiLTMgoSIPBAkiD+QJ3BscG/v///0j/xUmDxlhIg8MISIPGWEiD7wF1njPASItcJDBIi2wkOEiLdCRASIt8JEhIg8QgQV7DzEBTSIPsIOhZLAAA6HBRAAAz20iLDVuUAQBIiwwL6BJSAABIiwVLlAEASIsMA0iDwTD/Ff2xAABIg8MISIP7GHXRSIsNLJQBAOiD6f//SIMlH5QBAABIg8QgW8PMSIPBMEj/Jb2xAADMSIPBMEj/JbmxAADMSIsNAYABADPASIPJAUg5DfSTAQAPlMDDSIvESIlYCEiJaBBIiXAYSIl4IEFWSIHskAAAAEiNSIj/FTqxAABFM/ZmRDl0JGIPhJoAAABIi0QkaEiFwA+EjAAAAEhjGEiNcAS/ACAAAEgD3jk4D0w4i8/o5lIAADs9rJcBAA9PPaWXAQCF/3RgQYvuSIM7/3RHSIM7/nRB9gYBdDz2Bgh1DUiLC/8Vd7EAAIXAdCpIi8VMjQVxkwEASIvNSMH5BoPgP0mLDMhIjRTASIsDSIlE0SiKBohE0ThI/8VI/8ZIg8MISIPvAXWjTI2cJJAAAABJi1sQSYtrGEmLcyBJi3soSYvjQV7DzMzMSIvESIlYCEiJaBBIiXAYSIl4IEFWSIPsIDP2RTP2SGPOSI09+JIBAEiLwYPhP0jB+AZIjRzJSIs8x0iLRN8oSIPAAkiD+AF2CoBM3ziA6YsAAADGRN84gYvOhfZ0FoPpAXQKg/kBufT////rDLn1////6wW59v////8VkbAAAEiL6EiNSAFIg/kBdi1Ii8j/FYOwAACFwHQgD7bASIls3yiD+AJ1B4BM3zhA6zGD+AN1LIBM3zgI6yWATN84QEjHRN8o/v///0iLBSqSAQBIhcB0C0mLBAbHQBj+/////8ZJg8YIg/4DD4Ux////SItcJDBIi2wkOEiLdCRASIt8JEhIg8QgQV7DQFNIg+wguQcAAADotAAAADPbM8noM1EAAIXAdQzo5v3//+jR/v//swG5BwAAAOjlAAAAisNIg8QgW8PMSIlcJAhXSIPsIDPbSI09yZEBAEiLDDtIhcl0CuifUAAASIMkOwBIg8MISIH7AAQAAHLZSItcJDCwAUiDxCBfw0BTSIPsIDPbSI0VnZUBAEUzwEiNDJtIjQzKuqAPAADoYB8AAIXAdBH/Ba6XAQD/w4P7DnLTsAHrCTPJ6CQAAAAywEiDxCBbw0hjwUiNDIBIjQVWlQEASI0MyEj/JcOuAADMzMxAU0iD7CCLHWyXAQDrHUiNBTOVAQD/y0iNDJtIjQzI/xWrrgAA/w1NlwEAhdt137ABSIPEIFvDzEhjwUiNDIBIjQUClQEASI0MyEj/JXeuAADMzMxlSIsEJTAAAABIi0hgi4G8AAAAwegIJAHDzMzMZUiLBCUwAAAASItIYEiLQSCLQAjB6B/DQFNIg+wgM9uJXCQw6Nf///+EwHUKSI1MJDDovR0AAIN8JDABD5XDi8NIg8QgW8PMQFNIg+wgTIvCSIvZSIXJdA4z0kiNQuBI9/NJO8ByQ0kPr9i4AQAAAEiF20gPRNjrFejyMAAAhcB0KEiLy+gSyf//hcB0HEiLDXuYAQBMi8O6CAAAAP8VDa4AAEiFwHTR6w3ojdz//8cADAAAADPASIPEIFvDzMzMSDvKcwSDyP/DM8BIO8oPl8DDzMxIi8RIiVgISIloEEiJcBhIiXggQVZIg+wwRTP2QYvpSIvaSIv5SIXJdSREOHIodA1Ii0oQ6O/k//9EiHMoTIlzEEyJcxhMiXMg6Q4BAABEODF1VUw5chh1RUQ4cih0DUiLShDowOT//0SIcyi5AgAAAOju5P//SIlDEEmL1kj32BvA99CD4AwPlMKFwA+UwYhLKEiJUxiFwA+FwAAAAEiLQxBmRIkw651Bg8n/RIl0JChMi8dMiXQkIIvNQY1RCuiIFwAASGPwhcB1Fv8VW6sAAIvI6ATb///oi9v//4sA631Ii1MYSDvydkFEOHModA1Ii0sQ6C/k//9EiHMoSI0MNuhe5P//SIlDEEmL1kj32BvA99CD4AxID0TWhcAPlMGISyhIiVMYhcB1M0iLQxBBg8n/iVQkKEyLx4vNSIlEJCBBjVEK6AIXAABImEiFwA+Edv///0j/yEiJQyAzwEiLXCRASItsJEhIi3QkUEiLfCRYSIPEMEFew8zMzEiLxEiJWAhIiWgQSIlwGEiJeCBBVkiD7EBFM/ZBi+lIi9pIi/lIhcl1JEQ4cih0DUiLShDoc+P//0SIcyhMiXMQTIlzGEyJcyDpIAEAAGZEOTF1VEw5chh1RUQ4cih0DUiLShDoQ+P//0SIcyi5AQAAAOhx4///SIlDEEmL1kj32BvA99CD4AwPlMKFwA+UwYhLKEiJUxiFwA+F0QAAAEiLQxBEiDDrnUyJdCQ4QYPJ/0yJdCQwTIvHRIl0JCgz0ovNTIl0JCDolBYAAEhj8IXAdRn/FdepAACLyOiA2f//6Afa//+LAOmEAAAASItTGEg78nZARDhzKHQNSItLEOio4v//RIhzKEiLzujY4v//SIlDEEmL1kj32BvA99CD4AxID0TWhcAPlMGISyhIiVMYhcB1O0iLQxBBg8n/TIl0JDhMi8dMiXQkMIvNiVQkKDPSSIlEJCDoBBYAAEiYSIXAD4Rs////SP/ISIlDIDPASItcJFBIi2wkWEiLdCRgSIt8JGhIg8RAQV7DzEiJXCQIVVZXQVRBVUFWQVdIi+xIg+xQRTP/TIvqSIvZSIXSdRfoNtn//0GNXRaJGOgzw///i8Pp1wEAAA9XwEyJOkiLAfMPf0XgTIl98EiFwA+EnQAAAEiNVUhmx0VIKj9Ii8hEiH1K6H9TAABIiwtIhcB1PEyNTeBFM8Az0ujBAQAAi/CFwHQ6SIt94EiL30g7fegPhN0AAABIiwvofuH//0iDwwhIO13ode7pxgAAAEyNReBIi9DoCwMAAIvwhcB1CUiDwwhIiwPrgkiLfeBIi99IO33oD4SaAAAASIsL6Dvh//9Ig8MISDtd6HXu6YMAAABIi33gSYPM/0iLdehJi9dMi/ZIiVVQTCv3SIvHScH+A0n/xkg7/nQiTIsASYvMSP/BRTg8CHX3SP/CSIPACEgD"
"0Ug7xnXiSIlVUEG4AQAAAEmLzui0y///SIvYSIXAdTIzyejF4P//SIvfSDv+dBFIiwvoteD//0iDwwhIO95170GL9EiLz+ih4P//i8bpjQAAAEqNDPBMi/dIiU1YTIvhSDv+dExIK8dIiUVITYsGSYPP/0n/x0OAPDgAdfZIi9FJ/8dJK9RNi89IA1VQSYvM6JNQAACFwHVeSItFSEiLTVhOiSQwTQPnSYPGCEw79nW7M8lJiV0A6DDg//9Ii99IO/50EUiLC+gg4P//SIPDCEg73nXvSIvP6A/g//8zwEiLnCSQAAAASIPEUEFfQV5BXUFcX15dw0iDZCQgAEUzyUUzwDPSM8noSMH//8zMzMxIiVwkCEiJbCQQSIl0JBhXQVRBVUFWQVdIg+wwSIPN/0mL8TP/TYvwTIvqTIvhSP/FQDg8KXX3ugEAAABJi8ZIA+pI99BIO+h2II1CC0iLXCRgSItsJGhIi3QkcEiDxDBBX0FeQV1BXF/DTY14AUwD/UmLz+iv+f//SIvYTYX2dBlNi85Ni8VJi9dIi8johk8AAIXAD4XVAAAATSv+So0MM0mL10yLzU2LxOhpTwAAhcAPhbgAAABMi3YQRI14CEw5dggPhY0AAABIOT51K0GL141IBOhP+f//M8lIiQbo+d7//0iLBkiFwHRCSIlGCEiDwCBIiUYQ611MKzZIuP////////9/ScH+A0w78HceSIsOS40sNkiL1U2Lx+hfFAAASIXAdRYzyeiv3v//SIvLvwwAAADoot7//+slSo0M8EiJBkiJTghIjQzoSIlOEDPJ6Ibe//9Ii04ISIkZTAF+CDPJ6HTe//+Lx+ne/v//RTPJSIl8JCBFM8Az0jPJ6MG////MQFVTVldBVEFVQVZIjawkwP3//0iB7EADAABIiwXjdAEASDPESImFMAIAAE2L4EiL+Ui7AQgAAAAgAABIO9F0IooCLC88LXcKSA++wEgPo8NyEEiLz+iSUwAASIvQSDvHdd5EigJBgPg6dR5IjUcBSDvQdBVNi8xFM8Az0kiLz+j4/f//6aMCAABBgOgvRTP2QYD4LXcMSQ++wEgPo8OwAXIDQYrGSCvXTIl0JEBI/8JMiXQkSPbYTIl0JFBIjUwkcEyJdCRYTRvtTIl0JGBMI+pEiHQkaDPSTIlsJDjocnL//0iLRCR4uen9AAA5SAx1F0Q4dYh0DEiLRCRwg6CoAwAA/USLyes46JsVAACFwHUaRDh1iHQMSItEJHCDoKgDAAD9QbkBAAAA6xVEOHWIdAxIi0QkcIOgqAMAAP1Fi85MjUQkMEiLz0iNVCRA6N73//9Ii0wkUEyNReCFwESJdCQoTIl0JCBJD0XORTPJM9L/FbalAABIi9hIg/j/dSpNi8xFM8Az0kiLz+jt/P//i9hEOHQkaHQKSItMJFDottz//4vD6YMBAABJi3QkCEkrNCRIwf4DM9JMiXWwSI1NkEyJdbhMiXXATIl1yEyJddBEiHXY6Htx//9Ii0WYuen9AAA5SAx1FkQ4dah0C0iLRZCDoKgDAAD9RIvJ6zbophQAAIXAdRlEOHWodAtIi0WQg6CoAwAA/UG5AQAAAOsURDh1qHQLSItFkIOgqAMAAP1Fi85MjUQkMEiNVbBIjU0M6Gf4//9Mi3XAM9KFwEmLzkgPRcqAOS51H4pBAYTAdQ84Vdh0OkmLzujr2///6zA8LnUFOFECdOhNi8xNi8VIi9fo9vv//0SL6IXAdXQ4Rdh0CEmLzui+2///TItsJDhIjVXgSIvL/xWIpAAARTP2hcAPhf/+//9JiwQkSYtUJAhIK9BIwfoDSDvydBdIK9ZIjQzwTI0NQvb//0WNRgjooUcAAEiLy/8VOKQAAEQ4dCRodApIi0wkUOhb2///M8DrK4B92AB0CEmLzuhJ2///SIvL/xUMpAAAgHwkaAB0CkiLTCRQ6C/b//9Bi8VIi40wAgAASDPM6EkS//9IgcRAAwAAQV5BXUFcX15bXcPMzMzp4/j//8zMzEiJXCQISIlsJBBIiXQkGFdIg+xAM+1Bi/FIi9pIi/lIhcl1G0A4aih0BECIaihIiWoQSIlqGEiJaiDpwwAAAGY5KXU0SDlqGHUlQDhqKHQEQIhqKOjn0f//uSIAAACJCIvBQIhrKEiJaxjplQAAAEiLQhBAiCjrvkiJbCQ4QYPJ/0iJbCQwTIvHiWwkKDPSi85IiWwkIOgZDgAASGPQhcB1Fv8VXKEAAIvI6AXR///ojNH//4sA60xIi0sYSDvRdgxAOGsodI1AiGso64dIi0MQQYPJ/0iJbCQ4TIvHSIlsJDAz0olMJCiLzkiJRCQg6MANAABImEiFwHSnSP/ISIlDIDPASItcJFBIi2wkWEiLdCRgSIPEQF/DzMzMSIlcJBBIiXwkGFVIjawkYP7//0iB7KACAABIiwVvcAEASDPESImFkAEAAEGL+EiL2kG4BQEAAEiNVYD/FX+gAACFwHUU/xWdoAAAi8joRtD//zPA6aQAAABIg2QkaABIjUwkKEiLx0iJXCRIM9JIiUQkUEiJRCRgSIlcJFjGRCRwAOhZbv//SItEJDBBuen9AABEOUgMdRWAfCRAAHRHSItEJCiDoKgDAAD96znoghEAAIXAdRo4RCRAdAxIi0QkKIOgqAMAAP1BuQEAAADrFoB8JEAAdAxIi0QkKIOgqAMAAP1FM8lMjUQkIEiNVCRISI1NgOjr/f//i0QkaEiLjZABAABIM8zoBBD//0yNnCSgAgAASYtbGEmLeyBJi+Ndw8zMzEiJXCQITIlMJCBXSIPsQEmL+UmL2IsK6Bzy//+QSIsDSIsISIuBiAAAAEiDwBhIiUQkWEiLDZqJAQBIiUwkIEiFyXRvSIXAdF1BuAIAAABFi8hBjVB+DxAADxEBDxBIEA8RSRAPEEAgDxFBIA8QSDAPEUkwDxBAQA8RQUAPEEhQDxFJUA8QQGAPEUFgSAPKDxBIcA8RSfBIA8JJg+kBdbaKAIgB6ycz0kG4AQEAAOjpgwAA6EjP///HABYAAADoRbn//0G4AgAAAEGNUH5IiwNIiwhIi4GIAAAASAUZAQAASIlEJChIiw3wiAEASIlMJDBIhcl0XkiFwHRMDxAADxEBDxBIEA8RSRAPEEAgDxFBIA8QSDAPEUkwDxBAQA8RQUAPEEhQDxFJUA8QQGAPEUFgSAPKDxBIcA8RSfBIA8JJg+gBdbbrHTPSQbgAAQAA6EiDAADop87//8cAFgAAAOikuP//SItDCEiLCEiLEYPI//APwQKD+AF1G0iLQwhIiwhIjQUEcQEASDkBdAhIiwnoK9f//0iLA0iLEEiLQwhIiwhIi4KIAAAASIkBSIsDSIsISIuBiAAAAPD/AIsP6Mnw//9Ii1wkUEiDxEBfw8zMQFNIg+xAi9kz0kiNTCQg6Nhr//+DJQGIAQAAg/v+dRLHBfKHAQABAAAA/xW0nwAA6xWD+/11FMcF24cBAAEAAAD/FZWfAACL2OsXg/v8dRJIi0QkKMcFvYcBAAEAAACLWAyAfCQ4AHQMSItMJCCDoagDAAD9i8NIg8RAW8PMzMxIiVwkCFdIg+wgSIvZM9JIg8EYQbgBAQAA6C6CAAAz0kiNewwPt8JMjQ0OcAEASIlTBEyLw0iJkyACAACNSgZm86tIjQULcAEAi/pMK8BKjQwPSP/HikEYQYhECDBIgf8BAQAAfOhIjQXocAEASCvYSo0MCkj/woqBGQEAAIiECzICAABIgfoAAQAAfONIi1wkMEiDxCBfw0iJXCQQSIl8JBhVSI2sJID5//9IgeyABwAASIsFY2wBAEgzxEiJhXAGAABIi/mLSQSB+en9AAAPhEcBAABIjVQkUP8VjJ4AAIXAD4Q0AQAAM8BIjUwkcLsAAQAAiAH/wEj/wTvDcvWKRCRWSI1UJFbGRCRwIOsgRA+2QgEPtsjrCzvLcwzGRAxwIP/BQTvIdvBIg8ICigKEwHXci0cETI1EJHCDZCQwAESLy4lEJCi6AQAAAEiNhXACAAAzyUiJRCQg6PUeAACDZCRAAEyNTCRwi0cERIvDSIuXIAIAADPJiUQkOEiNRXCJXCQwSIlEJCiJXCQg6EJOAACDZCRAAEyNTCRwi0cEQbgAAgAASIuXIAIAADPJiUQkOEiNhXABAACJXCQwSIlEJCiJXCQg6AlOAABMjUVwTCvHTI2NcAEAAEwrz0iNlXACAABIjUcZ9gIBdAqACBBBikwA5+sR9gICdAqACCBBikwB5+sCMsmIiAABAABIg8ICSP/ASIPrAXXN6z8z0kiNTxm7AAEAAESNQp9BjUAgg/gZdwiACRCNQiDrEEGD+Bl3CIAJII1C4OsCMsCIgQABAAD/wkj/wTvTcsxIi41wBgAASDPM6DIL//9MjZwkgAcAAEmLWxhJi3sgSYvjXcPMSIvESIlYCEiJcBBMiUggTIlAGFVXQVZIjah4/v//SIHscAIAAESK8ovZSYvRSYvI6DsCAACLy+jE/P//SIuNoAEAAIv4TIuBiAAAAEE7QAR1BzPA6f4BAAC5KAIAAOjJ0///SIvYSIXAdQ8zyeh+0///g8j/6d0BAABIi4WgAQAASI1MJEC6BAAAAESLwkiLgIgAAABEjUp8DxAADxBIEA8RAQ8QQCAPEUkQDxBIMA8RQSAPEEBADxFJMA8QSFAPEUFADxBAYA8RSVAPEEhwSQPBDxFBYEkDyQ8RSfBJg+gBdbYPEAAPEEgQSItAIA8RAQ8RSRBIiUEgSIvLSI1EJEAPEAAPEEgQDxEBDxBAIA8RSRAPEEgwDxFBIA8QQEAPEUkwDxBIUA8RQUAPEEBgDxFJUA8QSHBJA8EPEUFgSQPJDxFJ8EiD6gF1tg8QAA8QSBBIi0AgDxEBDxFJEEiJQSCLzyETSIvT6DcCAACDz/+L8DvHdRrotcn//0iLy8cAFgAAAOhn0v//i8fpxwAAAEWE9nUF6BrS//9Ii4WgAQAASIuIiAAAAIvH8A/BAQPHdR9Ii4WgAQAASIuIiAAAAEiNBfVrAQBIO8h0Begf0v//xwMBAAAASIuFoAEAAEiJmIgAAABIi4WgAQAAi4ioAwAAhQ0EcQEAdVRIjYWgAQAASIlEJDBMjUwkJEiNhagBAABIiUQkOEyNRCQwuAUAAABIjVQkKEiNTCQgiUQkJIlEJCjo+Pj//0WE9nQRSIuFqAEAAEiLCEiJDU5qAQAzyeib0f//i8ZMjZwkcAIAAEmLWyBJi3MoSYvjQV5fXcPMSIlcJBBIiXQkGFdIg+wgSIvySIv5iwVxcAEAhYGoAwAAdBNIg7mQAAAAAHQJSIuZiAAAAOtkuQUAAADouOr//5BIi5+IAAAASIlcJDBIOx50PkiF23Qig8j/8A/BA4P4AXUWSI0F4moBAEiLTCQwSDvIdAXoB9H//0iLBkiJh4gAAABIiUQkMPD/AEiLXCQwuQUAAADosur//0iF23QTSIvDSItcJDhIi3QkQEiDxCBfw+iBw///kEiD7CiAPe2BAQAAdUxIjQ3AbQEASIkNyYEBAEiNBXJqAQBIjQ2bbAEASIkFvIEBAEiJDaWBAQDofMz//0yNDamBAQBMi8CyAbn9////6Ib8///GBZ+BAQABsAFIg8Qow0iD7Cjoe8v//0iNFXyBAQBIi8hIg8Qo6cz+//9IiVwkGEiJbCQgVldBVEFWQVdIg+xASIsF22YBAEgzxEiJRCQ4SIvy6C/5//8z24v4hcAPhFQCAABMjSUobgEARIvzSYvEjWsBOTgPhEYBAABEA/VIg8AwQYP+BXLrgf/o/QAAD4QlAQAAD7fP/xW9mAAAhcAPhBQBAAC46f0AADv4dSZIiUYESImeIAIAAIleGGaJXhxIjX4MD7fDuQYAAABm86vp2QEAAEiNVCQgi8//FZGYAACFwA+ExAAAAEiNThgz0kG4AQEAAOhYewAAg3wkIAKJfgRIiZ4gAgAAD4WUAAAASI1MJCY4XCQmdCw4WQF0Jw+2QQEPthE70HcUK8KNegGNFCiATDcYBAP9SCvVdfRIg8ECOBl11EiNRhq5/gAAAIAICEgDxUgrzXX1i04EgemkAwAAdC6D6QR0IIPpDXQSO810BUiLw+siSIsFk8AAAOsZSIsFgsAAAOsQSIsFccAAAOsHSIsFYMAAAEiJhiACAADrAovriW4I6RP///85He9/AQAPhf4AAACDyP/pAAEAAEiNThgz0kG4AQEAAOiAegAAQYvGTY1MJBBMjR2hbAEAQb4EAAAATI08QEnB5wRNA89Ji9FBOBl0PjhaAXQ5RA+2Ag+2QgFEO8B3JEWNUAFBgfoBAQAAcxdBigNEA8VBCEQyGEQD1Q+2QgFEO8B24EiDwgI4GnXCSYPBCEwD3Uwr9XWuiX4EiW4Ige+kAwAAdCmD7wR0G4PvDXQNO/11IkiLHau/AADrGUiLHZq/AADrEEiLHYm/AADrB0iLHXi/AABJjXwkBEiJniACAABJA/9IjVYMuQYAAAAPtwdIjX8CZokCSI1SAkgrzXXtSIvO6On3///rCEiLzuhH9///M8BIi0wkOEgzzOjUBP//TI1cJEBJi1tASYtrSEmL40FfQV5BXF9ew8zMzEiJXCQISIl0JBBXSIPsQIvaQYv5SIvRQYvwSI1MJCDoZGL//0iLRCQwD7bTQIR8Ahl1GIX2dBBIi0QkKEiLCA+3BFGFxnUEM8DrBbgBAAAAgHwkOAB0DEiLTCQgg6GoAwAA/UiLXCRQSIt0JFhIg8RAX8PMi9FBuQQAAAAzyUUzwOl6////zMxIg+wo/xX+lQAASIkFR34BAP8V+ZUAAEiJBUJ+AQCwAUiDxCjDzMzMuKzeAAA7yHdPdES4M8QAADvIdx90OYvBg+gqdDItAsQAAHQrg+gBdCaD6AF0IYP4A+sai8EtNcQAAHQTLWMSAAB0SC0SCAAAdAWD+AF1AjPSSP8lmJUAAIvBLa3eAAB07oPoAXTpg+gBdOSD6AF034PoAXTag+gBdNWD6AF00C01HwAAdMmD+AF1xoPiCOvBSIlcJAhXjYEYAv//RYvZg/gBSYvYuKzeAABBD5bCM/87yHdBdHi4M8QAADvIdx90bYvBg+gqdGYtAsQAAHRfg+gBdFqD6AF0VYP4A+tIi8EtNcQAAHRHLWMSAAB0QC0SCAAA6yyLwS2t3gAAdDCD6AF0K4PoAXQmg+gBdCGD6AF0HIPoAXQXg+gBdBItNR8AAHQLg/gBdAYPuvIH6wKL10iLRCRIRYTSTItMJEBMi8BMD0XHTA9Fz3QHSIXAdAKJOEyJRCRITIvDTIlMJEBFi8tIi1wkEF9I/yXikgAAzMxIi8RIiVgISIloEEiJcBhIiXggQVZIg+xA/xVplAAAM/ZIi9hIhcB1BzPA6cMAAABIi+tmOTB0HUiDyP9I/8BmOXRFAHX2SI1sRQBIg8UCZjl1AHXjSIl0JDhIK+tIiXQkMEiDxQJI0f1Mi8NEi82JdCQoM9JIiXQkIDPJ6J/+//9MY/CFwHULSIvL/xX/kwAA65ZJi87oDcv//0iL+EiFwHUJM8nowsr//+vcSIl0JDhEi81IiXQkMEyLw0SJdCQoM9IzyUiJfCQg6FH+//+FwHUKSIvP6JHK///rCjPJ6IjK//9Ii/dIi8v/FaCTAABIi8ZIi1wkUEiLbCRYSIt0JGBIi3wkaEiDxEBBXsPMzEiJXCQISIlsJBBIiXQkGFdIg+wgSYvoSIvaSIvxSIXSdB0z0kiNQuBI9/NJO8BzD+hnwf//xwAMAAAAM8DrQUiF9nQK6CdEAABIi/jrAjP/SA+v3UiLzkiL0+hNRAAASIvwSIXAdBZIO/tzEUgr30iNDDhMi8Mz0ui7dQAASIvGSItcJDBIi2wkOEiLdCRASIPEIF/DzMzMSIlcJAhIiWwkEEiJdCQYV0FUQVVBVkFXSIPsIESL+UyNNUqg/v9Ig8//TYvhSYvoTIvqT4uU/nDbAgCQTIsdLWABAE0z00GLy4PhP0nTykw71w+E6wAAAE2F0nQISYvC6eAAAABNO8QPhLoAAACLdQBJi5z2wNoCAJBIhdt0Dkg73w+F+gAAAOmHAAAATYu09kAbAgAz0kmLzkG4AAgAAP8VupEAAEiL2EiFwA+FsAAAAP8VEJAAAIP4V3VFjViwSYvORIvDSI0VS6QAAOg+vv//hcB0LESLw0iNFRjAAABJi87oKL7//4XAdBZFM8Az0kmLzv8VZpEAAEiL2EiFwHVgSIvHTI01ZJ/+/0mHhPbA2gIASIPFBEk77A+FTf///0yLHUhfAQBBi8O5QAAAAIPgPyvISNPPSTP7S4e8/nDbAgAzwEiLXCRQSItsJFhIi3QkYEiDxCBBX0FeQV1BXF/DSIvDTI01BJ/+/0mHhPbA2gIASIXAdAlIi8v/FdaQAABJi9VIi8v/FXKPAABIhcB0jkyLBdZeAQC6QAAAAEGLyIPhPyvRispIi9BI08pJM9BLh5T+cNsCAOuJQFNIg+wgSIvZTI0NlL8AALkZAAAATI0FhL8AAEiNFYG/AADoHP7//0iFwHQgSbpwwNE02hfAvUiL00jHwfr///9Ig8QgW0j/JY+RAAC4JQIAwEiDxCBbw0iD7ChMjQ3tvgAAM8lMjQXgvgAASI0V4b4AAOjM/f//SIXAdBVJunAwUl5HJwXTSIPEKEj/JUqRAAC4AQAAAEiDxCjDSP8lkZAAAMxI/yWhkAAAzEj/JYmQAADMSP8liZAAAMxIiVwkCEiJdCQQV0iD7CBBi/BMjQ2XvgAAi9pMjQWGvgAASIv5SI0V5KIAALkPAAAA6FL9//9IhcB0Gkm6cNrSMlA+oIJEi8aL00iLz/8VzZAAAOsLi9NIi8//FViPAABIi1wkMEiLdCQ4SIPEIF/DSIlcJAhIiWwkEEiJdCQYV0iD7FBBi9lJi/iL8kyNDSW+AABIi+lMjQUTvgAASI0VFL4AALkRAAAA6Nr8//9Mi9hIhcB0X0m6cOJXUGIfoeNIi5QkoAAAAESLy0iLjCSYAAAATIvHSIuEJIAAAABIiVQkQIvWSIlMJDhIi4wkkAAAAEiJTCQwi4wkiAAAAIlMJChIi81IiUQkIEmLw/8VDZAAAOsyM9JIi83oPQAAAIvIRIvLi4QkiAAAAEyLx4lEJCiL1kiLhCSAAAAASIlEJCD/FVGPAABIi1wkYEiLbCRoSIt0JHBIg8RQX8NIiVwkCFdIg+wgi/pMjQ1hvQAASIvZSI0VV70AALkTAAAATI0FQ70AAOj++///SIXAdBdJunAy2FQjBt3qi9dIi8v/FXyPAADrCEiLy+hqQAAASItcJDBIg8QgX8PMzMxIiXwkCEiLBTBcAQBIjT2ZdwEAuR8AAADzSKtIi3wkCLABw8xAU0iD7CCEyXUvSI0dx3YBAEiLC0iFyXQQSIP5/3QG/xXbjQAASIMjAEiDwwhIjQVMdwEASDvYddiwAUiDxCBbw8zMzEiD7Cj/FXKOAABIhcBIiQUoeAEAD5XASIPEKMNIgyUYeAEAALABw8xIiVwkCEiJdCQQV0iD7CBIi/JIi/lIO8p0aEiL2UiLA0iFwHQUSbpwolxcxJ6U3/8Vn44AAITAdAlIg8MQSDveddtIO950O0g733QySIPD+EiDe/gAdBpIiwNIhcB0Ekm6cDtZPnWmmZczyf8VY44AAEiD6xBIjUMISDvHddIywOsCsAFIi1wkMEiLdCQ4SIPEIF/DSIlcJAhXSIPsIEiL2kiL+Ug7ynQkSItD+EiFwHQSSbpwO1k+daaZlzPJ/xUQjgAASIPrEEg733XcSItcJDCwAUiDxCBfw8zMSIlcJAhMiUwkIFdIg+wgSYv5iwrog93//5BIiwWvWgEAi8iD4T9Iix0jdwEASDPYSNPLiw/ott3//0iLw0iLXCQwSIPEIF/DTIvcSIPsKLgDAAAATY1LEE2NQwiJRCQ4SY1TGIlEJEBJjUsI6I////9Ig8Qow8zMSIkNwXYBAEiJDcJ2AQBIiQ3DdgEASIkNxHYBAMPMzMxIiVwkGEiJdCQgV0FUQVVBVkFXSIPsQIvZRTP/RCF8JHhBtgFEiHQkcIvRg+oCdCeD6gJ0UoPqAnQdg+oCdEiD6gN0Q4PqBHQOg+oGdAmD+gEPhYIAAACD6QIPhLQAAACD6QQPhJAAAACD6QkPhJkAAACD6QYPhIcAAACD+QF0eTP/6ZQAAADolL///0yL+EiFwHUdg8j/TI1cJEBJi1tASYtzSEmL40FfQV5BXUFcX8NIiwBIiw2doQAASMHhBEgDyOsJOVgEdAtIg8AQSDvBdfIzwEiFwHUS6O65///HABYAAADo66P//+upSI14CEUy9kSIdCRw6yJIjT24dQEA6xlIjT2ndQEA6xBIjT2udQEA6wdIjT2NdQEARTPtRYT2dApBjU0D6Njb//+QSIs3RYT2dBJIiwX8WAEAi8iD4T9IM/BI085Ig/4BD4SLAAAASIX2D4QGAQAAQbwQCQAAg/sLdzVBD6Pccy9Ni28ITIlsJDBJg2cIAIP7CHVS6CW9//+LQBCJRCR4iUQkIOgVvf//x0AQjAAAAIP7CHUxSIsFuqAAAEjB4ARJAwdIiw20oAAASMHhBEgDyEiJRCQoSDvBdB1Ig2AIAEiDwBDr60iLBWFYAQBIiQfrBkG8EAkAAEWE9nQKuQMAAADoZ9v//0iD/gF1BzPA6Zn+//+D+wh1I+igvP//SbpwM9MwTx+ci4tQEIvLSIvGTIsFP4sAAEH/0OsYSbpwc9dQSYbBxovLSIvGSIsVJIsAAP/Sg/sLd7RBD6Pcc65NiW8Ig/sIdaXoUbz//4tMJHiJSBDrl0WE9nQIjU4D6Ova//+5AwAAAOgZqv//kMzMzMxIiwW1VwEASIsVPnQBAIvISDPQg+E/SNPKSIXSD5XAw0iJDSV0AQDDSIsFjVcBAEyLwUiLFRN0AQCLyIPhP0gz0EjTykiF0nUDM8DDSbpwcVRY5geI2EmLyEiLwkj/JYGKAADMSIlcJAhMiUwkIFdIg+wgSYv5SYvYSIsK6BvX//+QSItTCEiLA0iLCEiFyXRci0kUkIvBwegNJAF0T4vBJAM8AnUF9sHAdQoPuuELcgT/Aus4SItDEIA4AHUQSIsDSIsIi0EUkNHoJAF0H0iLC0iLCej3AQAAg/j/dAhIi0MI/wDrB0iLQxiDCP9Iiw/os9b//0iLXCQwSIPEIF/DSIlcJAhMiUwkIFZXQVZIg+xgSYv5SYvwiwroadn//5BIix2NagEASGMFfmoBAEyNNMNIiVwkOEk73g+EiQAAAEiLA0iJRCQgSIsWSIXAdCKLSBSQi8HB6A0kAXQVi8EkAzwCdQX2wcB1Dg+64QtyCP8CSIPDCOu6SItWEEiLTghIiwZMjUQkIEyJRCRASIlEJEhIiUwkUEiJVCRYSItEJCBIiUQkKEiJRCQwTI1MJChMjUQkQEiNVCQwSI2MJIgAAADonf7//+upiw/oDNn//0iLnCSAAAAASIPEYEFeX17DzMzMiEwkCFVIi+xIg+xAg2UoAEiNRSiDZSAATI1N4EiJRehMjUXoSI1FEEiJRfBIjVXkSI1FIEiJRfhIjU0YuAgAAACJReCJReTo0P7//4B9EACLRSAPRUUoSIPEQF3DzMzMSIlcJAhIiWwkEEiJdCQYV0iD7CBIi9lIi+qLSRSLwSQDkDwCdU/2wcB0Sos7K3sIg2MQAEiLcwhIiTOF/342SIvL6G3T//9Mi81Ei8dIi9aLyOgNQwAAO/h0CvCDSxQQg8j/6xKLQxSQwegCqAF0BfCDYxT9M8BIi1wkMEiLbCQ4SIt0JEBIg8QgX8NIiVwkCEiJfCQQVUiL7EiD7GBIg2XAAEiL2YM9o2gBAADGRdAAxkXoAMZF8ADGRfgAdRAPEAWqVgEAxkXoAfMPf0XYSIXbdQszyejF/v//i/jrMkiNVcDoGP///4XAdAWDz//rIItDFJDB6AuoAXQTSIvL6LDS//+LyOi9"
"OQAAhcB13TP/gH3oAnULSItFwIOgqAMAAP2AffAAdA+LXexIjU3A6OR3//+JWCCAffgAdA+LXfRIjU3A6M93//+JWCRIi1wkcIvHSIt8JHhIg8RgXcPMzLEB6Tn+///MSIlcJAhIiWwkEEiJdCQYV0iD7FBJY9lJi/iL8kiL6UWFyX4USIvTSYvI6CG///87w41YAXwCi9hIg2QkQABEi8tIg2QkOABMi8dIg2QkMACL1ouEJIgAAABIi82JRCQoSIuEJIAAAABIiUQkIOgW9v//SItcJGBIi2wkaEiLdCRwSIPEUF/DzPD/QRBIi4HgAAAASIXAdAPw/wBIi4HwAAAASIXAdAPw/wBIi4HoAAAASIXAdAPw/wBIi4EAAQAASIXAdAPw/wBIjUE4QbgGAAAASI0VP1UBAEg5UPB0C0iLEEiF0nQD8P8CSIN46AB0DEiLUPhIhdJ0A/D/AkiDwCBJg+gBdctIi4kgAQAA6XkBAADMSIlcJAhIiWwkEEiJdCQYV0iD7CBIi4H4AAAASIvZSIXAdHlIjQ1CWwEASDvBdG1Ii4PgAAAASIXAdGGDOAB1XEiLi/AAAABIhcl0FoM5AHUR6Pq7//9Ii4v4AAAA6B4DAABIi4voAAAASIXJdBaDOQB1EejYu///SIuL+AAAAOgIBAAASIuL4AAAAOjAu///SIuL+AAAAOi0u///SIuDAAEAAEiFwHRHgzgAdUJIi4sIAQAASIHp/gAAAOiQu///SIuLEAEAAL+AAAAASCvP6Hy7//9Ii4sYAQAASCvP6G27//9Ii4sAAQAA6GG7//9Ii4sgAQAA6KUAAABIjbMoAQAAvQYAAABIjXs4SI0F8lMBAEg5R/B0GkiLD0iFyXQSgzkAdQ3oJrv//0iLDugeu///SIN/6AB0E0iLT/hIhcl0CoM5AHUF6AS7//9Ig8YISIPHIEiD7QF1sUiLy0iLXCQwSItsJDhIi3QkQEiDxCBf6dq6///MzEiFyXQcSI0F6JwAAEg7yHQQuAEAAADwD8GBXAEAAP/Aw7j///9/w8xIhcl0MVNIg+wgSI0Fu5wAAEiL2Ug7yHQYi4FcAQAAkIXAdQ3oYwMAAEiLy+h/uv//SIPEIFvDzEiFyXQaSI0FiJwAAEg7yHQOg8j/8A/BgVwBAAD/yMO4////f8PMzMxIg+woSIXJD4SWAAAAQYPJ//BEAUkQSIuB4AAAAEiFwHQE8EQBCEiLgfAAAABIhcB0BPBEAQhIi4HoAAAASIXAdATwRAEISIuBAAEAAEiFwHQE8EQBCEiNQThBuAYAAABIjRWdUgEASDlQ8HQMSIsQSIXSdATwRAEKSIN46AB0DUiLUPhIhdJ0BPBEAQpIg8AgSYPoAXXJSIuJIAEAAOg1////SIPEKMNIiVwkCFdIg+wg6LW0//9IjbiQAAAAi4ioAwAAiwWSWAEAhch0CEiLH0iF23UsuQQAAADo6NL//5BIixX0YwEASIvP6CgAAABIi9i5BAAAAOgf0///SIXbdA5Ii8NIi1wkMEiDxCBfw+jzq///kMzMSIlcJAhXSIPsIEiL+kiF0nRGSIXJdEFIixlIO9p1BUiLx+s2SIk5SIvP6C38//9Ihdt060iLy+is/v//g3sQAHXdSI0FO1ABAEg72HTRSIvL6JL8///rxzPASItcJDBIg8QgX8PMzMxIhckPhAABAABTSIPsIEiL2UiLSRhIOw3oVwEAdAXorbj//0iLSyBIOw3eVwEAdAXom7j//0iLSyhIOw3UVwEAdAXoibj//0iLSzBIOw3KVwEAdAXod7j//0iLSzhIOw3AVwEAdAXoZbj//0iLS0BIOw22VwEAdAXoU7j//0iLS0hIOw2sVwEAdAXoQbj//0iLS2hIOw26VwEAdAXoL7j//0iLS3BIOw2wVwEAdAXoHbj//0iLS3hIOw2mVwEAdAXoC7j//0iLi4AAAABIOw2ZVwEAdAXo9rf//0iLi4gAAABIOw2MVwEAdAXo4bf//0iLi5AAAABIOw1/VwEAdAXozLf//0iDxCBbw8zMSIXJdGZTSIPsIEiL2UiLCUg7DclWAQB0Beimt///SItLCEg7Db9WAQB0BeiUt///SItLEEg7DbVWAQB0BeiCt///SItLWEg7DetWAQB0Behwt///SItLYEg7DeFWAQB0Behet///SIPEIFvDSIlcJAhXSIPsIEiNPNFIi9lIO890EUiLC+g6t///SIPDCEg733XvSItcJDBIg8QgX8PMzEiFyQ+E/gAAAEiJXCQISIlsJBBWSIPsIL0HAAAASIvZi9Xopf///0iNSziL1eia////jXUFi9ZIjUtw6Iz///9IjYvQAAAAi9bofv///0iNizABAACNVfvob////0iLi0ABAADou7b//0iLi0gBAADor7b//0iLi1ABAADoo7b//0iNi2ABAACL1eg9////SI2LmAEAAIvV6C////9IjYvQAQAAi9boIf///0iNizACAACL1ugT////SI2LkAIAAI1V++gE////SIuLoAIAAOhQtv//SIuLqAIAAOhEtv//SIuLsAIAAOg4tv//SIuLuAIAAOgstv//SItcJDBIi2wkOEiDxCBew0BVQVRBVUFWQVdIg+xgSI1sJDBIiV1gSIl1aEiJfXBIiwWiTAEASDPFSIlFKESL6kWL+UiL0U2L4EiNTQjo1kr//4u9iAAAAIX/dQdIi0UQi3gM952QAAAARYvPTYvEi88b0oNkJCgASINkJCAAg+II/8LoyOj//0xj8IXAdQcz/+nQAAAASYv2SAP2SI1GEEg78EgbyUgjyA+EnQAAAEiB+QAEAAB3MUiNQQ9IO8F3Cki48P///////w9Ig+Dw6PRdAABIK+BIjVwkMEiF23RtxwPMzAAA6xPoerX//0iL2EiFwHQKxwDd3QAASIPDEEiF23RJTIvGM9JIi8vo9mAAAEWLz0SJdCQoTYvESIlcJCC6AQAAAIvP6CLo//+FwHQcTIuNgAAAAESLwEiL00GLzf8VQH4AAIv46wkz2zP/SIXbdBFIjUvwgTnd3QAAdQXoxrT//4B9IAB0C0iLRQiDoKgDAAD9i8dIi00oSDPN6NPr/v9Ii11gSIt1aEiLfXBIjWUwQV9BXkFdQVxdw8yLBdJnAQCQw0iJXCQISIlsJBBIiXQkGFdIg+wgg3wkUABBi/lBi/BIi9pIi+l1C4A6NQ+dwOmJAAAA6F0ZAACFwHUwgDs1jUgBfwp8dEiNQwGF/3UHisHrakgDwYoQgPowdPaE0nXuSDvddFWKQ/8iwetQPQACAAB1IbkBAAAAhf90D+sDSAPZigM8MHT3hMB0BYP+LXW+Msnruj0AAQAAdR+5AQAAAIX/dA/rA0gD2YoDPDB094TAdN2D/i10luvWMsBIi1wkMEiLbCQ4SIt0JEBIg8QgX8NIiVwkCEiJbCQQSIl0JBhXSIPsMEmL+UiL8UiFyXUyuxYAAABIi0QkcEUzyUiJRCQoRTPASINkJCAAM9IzyYlYLMZAMAHo5pP//4vD6aoAAABIhdJ0yTPAxgEARYXAQQ9PwP/ASJhIO9B3B7siAAAA67JIhf90qEmLSQhIjV4BSIvRxgYw6xWKAoTAdAVI/8LrArAwiANI/8NB/8hFhcB/5sYDAHgri0QkaESLTCRgRIsHiUQkIOh1/v//hMB0EusDxgMwSP/LigM8OXT0/sCIA4A+MXUF/0cE6x5Jg8j/Sf/AQYB8MAEAdfVJ/8BIjVYBSIvO6FdiAAAzwEiLXCRASItsJEhIi3QkUEiDxDBfw0iJVCQQU1VWV0FUQVZBV0iB7CACAABEixFMi/pIi/FFhdIPhGAEAACLOoX/D4RWBAAAQf/KjW//he0PhfsAAABEi2IEM+1Bg/wBdSaLWQRMjUQkREiDwQSJLkUzyYlsJEC6zAEAAOjBFgAAi8PpGAQAAEWF0nU9i3kETI1EJESJKUUzyUiDwQSJbCRAuswBAADolhYAADPSi8dB9/SLx4XSiVYEQA+VxTPSQff0iS7p1gMAAEG//////0yL9UiL/UU713Q7TYvMDx+EAAAAAABGi0SWBDPSSMHnIEUD10wLx0nB5iBJi8BJ9/Ez0ovISYvASffxTAPxSIv6RTvXddBFM8mJbCRATI1EJESJLrrMAQAASI1OBOgQFgAASIvPiX4ESMHpIEmLxoXJiU4IQA+Vxf/FiS7pTwMAAEE76g+HRAMAAEWLwklj0kQrxUWLyklj2Eg703xJSIPBBEiNBJ0AAAAATYvfTCvYTCveSI0MkYsBQTkEC3URQf/JSP/KSIPpBEg7033p6xdBi8FBK8BIY9BJY8GLTIYEQTlMlwRzA0H/wEWFwA+E2wIAAEWLTK8EjUf+RYtchwQz7UEPvcFEiZwkcAIAAHQeux8AAABBviAAAAAr2EQr80SJtCRgAgAAhdt0TusPuyAAAACJrCRgAgAARIv1QYvBQYvTQYvO0+qLy9PgRIvKQdPjRAvIRImcJHACAACD/wJ2GI1H/UGLzkGLRIcE0+hEC9hEiZwkcAIAAEWNYP9IiWwkMEyL3UWF5A+IAAIAAEGLxkG//////0iJRCQ4QYvBTImsJBgCAABFjSw8SIlEJCgPH0QAAEU76ncHQotUrgTrAovViZQkeAIAAEGNRf+LTIYEQY1F/kSLXIYESIlMJCCJVCQkhdt0M0iLTCQ4RYvDSItEJCBJ0+iLy0jT4EwLwEHT40GD/QNyF0GNRf1Bi86LRIYE0+hEC9jrBUyLRCQgSItMJCgz0kmLwEj38TPSTIvISYvASPfxRIvCTTvPdhdIuAEAAAD/////SQPBTYvPSA+vwUwDwE07x3c+i5QkcAIAAEyL8YvCSQ+vwWYPH4QAAAAAAEmLyEjB4SBJC8tIO8F2Dkn/yUgrwk0Dxk07x3bjRIu0JGACAABNhckPhMIAAABMi9VEi92F/3RkTIu0JGgCAABEi7wkYAIAAEmDxgQPH0AAQYsGTY12BEkPr8FMA9BDjQQjRYvCi8hJweogi0SGBEmL0kn/wkE7wEwPQ9JBK8BB/8OJRI4ERDvfcsVFi/dEibwkYAIAAEG//////0yLnCRoAgAAi4QkeAIAAEmDwwRJO8JzOESL1YX/dC5Mi8VmkEONBCJB/8KLTIYESI0UhkGLA02NWwRMA8BMA8FEiUIEScHoIEQ713LXSf/JRY1V/0yLXCQwQf/NScHjIEGLwUwD2EGD7AFMiVwkMA+JL/7//0yLrCQYAgAAQf/CQYvKRDsWcwyLwf/BiWyGBDsOcvREiRZFhdJ0Gw8fhAAAAAAAQY1S/0SL0jlslgR1BokWhdJ17UmLw+sCM8BIgcQgAgAAQV9BXkFcX15dW8NAVVNWV0FUQVZBV0iNrCQQ+f//SIHs8AcAAEiLBZNEAQBIM8RIiYXgBgAATIu1UAcAAE2L4UiJTCRQi/JIjUwkcEyJdYhMiU2YRIlEJGTo2TYAAItEJHBBvwEAAACD4B88H3UHxkQkeADrD0iNTCRw6C83AABEiHwkeEiLXCRQvyAAAACLx02JdCQISIXbjU8ND0jBRTPAM9JBiQQkSI1NgOgiNgAASIvDuv8HAABIweg0SLn///////8PAEgjwnUhSIXZdA33RYAAAAABD4TDAAAAQYNkJAQATI0FwK4AAOtgSDvCD4WrAAAASIvDSCPBdQVBi8frKkiF23kWSLkAAAAAAAAIAEg7wXUHuAQAAADrD0iLw0jB6DP30EEjx4PIAkWJfCQEQSvHdERBK8d0NkErx3QoQTvHdVtMjQV6rgAASIuVWAcAAEmLzuhLoP//hcAPhR8RAADp5RAAAEyNBU+uAADr20yNBT6uAADr0kiLlVgHAABMjQUmrgAASYvO6Bag//+FwA+F6hAAAEUz/+mtEAAASLj/////////f0iNTCRoSCPYRTPASIlcJFAz0rsfAAgAiVwkbOgINQAARItEJGxIjUwkQIvT6Pc0AADyDxBEJFD/xkG5/wcAAPIPEUQkWEiLVCRYTIvCiXQkYEnB6DS+AgAAAEmLyEkjyUiLwUj32Ei4AAAAAAAAEABIG9tII9hIuP///////w8ASCPQSAPaSPfZG8BFI8FEjSQGRQPg6Io2AADotTUAAPIPLMiJXaSNgQEAAICD4P732BvASMHrICPBiV2oiUQkMIvD99gb0vfaQQPXiVWgQYH8NAQAAA+CGgIAADPAx4VIAwAAAAAQAImFRAMAAIm1QAMAAIXbD4QMAQAARTPAQotEhaRCOYSFRAMAAA+F9gAAAEUDx0Q7xnXlg2QkQABFjZwkzvv//0WLw41C/0GD4x9BwegFi/dJi99BK/OLzkjT40Er3w+9RIWkRIvjQffUdAT/wOsCM8Ar+EKNBAKD+HMPh4EAAABFM/ZEO99BD5fGRAPyRQPwQYP+c3drQY14/0WNVv9EO9d0SEGLwkErwI1I/zvCcwdEi0yFpOsDRTPJO8pzBotUjaTrAjPSQSPUi87T6kQjy0GLy0HT4UEL0UKJVJWkQf/KRDvXdAWLVaDruDPJRYXAdBKDZI2kAEEDz0E7yHXz6wNFM/ZEiXWgRYvnRIm9cAEAAMeFdAEAAAQAAADpHwMAAINkJEAARY2cJM37//9Fi8ONQv9Bg+MfQcHoBYv3SYvfQSvzi85I0+NBK98PvUSFpESL40H31HQE/8DrAjPAK/hCjQQCg/hzD4eBAAAARTP2RDvfQQ+XxkQD8kUD8EGD/nN3a0GNeP9FjVb/RDvXdEhBi8JBK8CNSP87wnMHRItMhaTrA0UzyTvKcwaLVI2k6wIz0kEj1IvO0+pEI8tBi8tB0+FBC9FCiVSVpEH/ykQ713QFi1Wg67gzyUWFwHQSg2SNpABBA89BO8h18+sDRTP2RIl1oEWL50SJvXABAADHhXQBAAACAAAA6TECAABBg/w2D4REAQAAM8DHhUgDAAAAABAAiYVEAwAAibVAAwAAhdsPhCQBAABFM8BCi0SFpEI5hIVEAwAAD4UOAQAARQPHRDvGdeWDZCRAAA+9w3QE/8DrAjPARTP2K/g7/kEPksZBg8v/RAPyQYP+cw+GhwAAAEUz9r42BAAARIl1oEEr9EiNjUQDAACL/jPSwe8FSI0cvQAAAABMi8PorlQAAIPmH0GLx0CKztPgiYQdRAMAAESNZwFFi8RJweACRImlQAMAAESJpXABAABNhcAPhFwBAAC7zAEAAEiNjXQBAABMO8MPhyYBAABIjZVEAwAA6BlYAADpLwEAAEGNRv9BO8MPhG////9Ei9BEjUD/O8JzB0aLTJWk6wNFM8lEO8JzB0KLTIWk6wIzycHpHkKNBI0AAAAAC8hBi8BCiUyVpEU7ww+ELv///4tVoOu699tIG8CDZCRAAIPgBA+9RAWkdAT/wOsCM8BFM/Yr+EE7/0EPksZBg8v/RAPyQYP+c3ZERTP2vjUEAABEiXWgQSv0SI2NRAMAAIv+M9LB7wVIjRy9AAAAAEyLw+ihUwAAg+YfQYvHQIrO0+CJhB1EAwAA6e7+//9BjUb/QTvDdLZEi9BEjUD/O8JzB0aLTJWk6wNFM8lEO8JzB0KLTIWk6wIzycHpH0ONBAkLyEGLwEKJTJWkRTvDD4R5////i1Wg675Mi8Mz0ug1UwAA6JSe///HACIAAADokYj//0SLpXABAACLTCQwuM3MzMyFyQ+I6AQAAPfhi8JIjRXSff7/wegDiUQkUIvIiUQkOIXAD4QmBAAAQbgmAAAAQTvIi8FBD0fAiUQkSP/Ii/gPtoyCMioCAA+2tIIzKgIAM9JIjRyNAAAAAI0EDkyLw0iNjUQDAACJhUADAADopFIAAEiNDW19/v9IweYCD7eEuTAqAgBIjZEgIQIASI2NRAMAAEyLxkgDy0iNFILoNFYAAESLjUADAABFO893W4uFRAMAAIXAdQhFM+TpGAEAAEE7xw+ELQEAAEWF5A+EJAEAAEUzwEyL0EUzyUKLjI10AQAAQYvASQ+vykgDyEyLwUKJjI10AQAAScHoIEUDz0U7zHXX6akAAABFO+cPh1QBAACLnXQBAABNi8FJweACRYvhRImNcAEAAE2FwHRAuMwBAABIjY10AQAATDvAdw5IjZVEAwAA6ItVAADrGkyLwDPS6L9RAADoHp3//8cAIgAAAOgbh///RIulcAEAAIXbD4RC////QTvfdHtFheR0dkUzwEyL00UzyUKLjI10AQAAQYvASQ+vykgDyEyLwUKJjI10AQAAScHoIEUDz0U7zHXXRYXAdDiDvXABAABzcyGLhXABAABEiYSFdAEAAESLpXABAABFA+dEiaVwAQAA6xVFM+QywESJpXABAADrCkSLpXABAABBiseEwA+FKwIAAEUz5ESJpXABAABIi3WISIveRYX2D4RCBwAARTPARTPJQotEjaRIjQyAQYvATI0ESEaJRI2kRQPPScHoIEU7znXfRYXAD4QSBwAAg32gcw+D5QYAAItFoESJRIWkRAF9oOn3BgAARTvMSI2VdAEAAEGL3EiNjUQDAABID0PKTI2FRAMAAEEPQtlIiUwkWA+SwIlcJDRIjZV0AQAASQ9D0ITASIlUJEBFD0XMRTPkRTPSRImlEAUAAIXbD4QZAQAAQos0kYX2dSFFO9QPhfwAAABCIbSVFAUAAEWNYgFEiaUQBQAA6eQAAABFM9tFi8JFhckPhMEAAABBi9r320GD+HN0YEGL+IvLRTvEdRKDpL0UBQAAAEGNQAGJhRAFAABBi8BFA8cDwYsUgkGLw0gPr9ZIA9CLhL0UBQAASAPQQY0EGEyL2omUvRQFAABEi6UQBQAAScHrIEE7wXQHSItUJEDrmkWF23RNQYP4cw+Ej/7//0GNQAFBi9BFO8REi8B1DoOklRQFAAAAiYUQBQAAi4SVFAUAAEGLy0gDyImMlRQFAABEi6UQBQAASMHpIESL2YXJdbOLXCQ0QYP4cw+EPv7//0iLTCRYSItUJEBFA9dEO9MPhef+//9Fi8RJweACRImlcAEAAE2FwHRAuMwBAABIjY10AQAATDvAdw5IjZUUBQAA6M1SAADrGkyLwDPS6AFPAADoYJr//8cAIgAAAOhdhP//RIulcAEAAItMJDhIjRWvef7/K0wkSEG4JgAAAIlMJDgPheT7//+LRCRQi0wkMI0EgAPAK8gPhKv9//+NQf+LhILIKgIAhcAPhI/9//9BO8cPhJD9//9FheQPhIf9//9FM8BEi9BFM8lCi4yNdAEAAEGLwEkPr8pIA8hMi8FCiYyNdAEAAEnB6CBFA89FO8x110WFwHQqg71wAQAAcw+DOf3//4uFcAEAAESJhIV0AQAARIulcAEAAEUD5+kf/f//RIulcAEAAOka/f//99lMjQXseP7/9+GJTCRIi8LB6AOJRCRAi9CJRCQ0hcAPhJUDAAC5JgAAADvRi8IPR8Ez0olEJFD/yIv4QQ+2jIAyKgIAQQ+2tIAzKgIASI0cjQAAAACNBA5Mi8NIjY1EAwAAiYVAAwAA6LdNAABIjQ2AeP7/SMHmAg+3hLkwKgIASI2RICECAEiNjUQDAABMi8ZIA8tIjRSC6EdRAABEi41AAwAARTvPd1WLhUQDAACFwHUIRTP26fQAAABBO8cPhAABAABFhfYPhPcAAABFM8BMi9BFM8lCi0yNpEGLwEkPr8pIA8hMi8FCiUyNpEnB6CBFA89FO8513emXAAAARTv3D4fYAAAAi12kTYvBScHgAkWL8USJTaBNhcB0OrjMAQAASI1NpEw7wHcOSI2VRAMAAOitUAAA6xpMi8Az0ujhTAAA6ECY///HACIAAADoPYL//0SLdaCF2w+EVP///0E733RgRYX2dFtFM8BMi9NFM8lCi0yNpEGLwEkPr8pIA8hMi8FCiUyNpEnB6CBFA89FO8513UWFwHQmg32gc3MVi0WgRIlEhaREi3WgRQP3RIl1oOsPRTP2MsBEiXWg6wdEi3WgQYrHhMAPhcUBAABIi3WIg2WgAEiL3umMAgAARTvOSI1VpEWL3kiNjUQDAABID0PKTI2FRAMAAEUPQtlIiU2QD5LARIlcJDhIjVWkSQ9D0ITASIlUJFhFD0XORTP2RTPSRIm1EAUAAEWF2w+EFgEAAEKLNJGF9nUhRTvWD4X5AAAAQiG0lRQFAABFjXIBRIm1EAUAAOnhAAAAM9tFi8JFhckPhMAAAABFi9pB99tBg/hzdGBBi/hBi8tFO8Z1EoOkvRQFAAAAQY1AAYmFEAUAAEGLwEUDxwPBixSCi4S9FAUAAEgPr9ZIA9CLw0gD0EONBANIi9qJlL0UBQAARIu1EAUAAEjB6yBBO8F0B0iLVCRY65qF23RLQYP4cw+E6v7//0GNQAFBi9BFO8ZEi8B1DoOklRQFAAAAiYUQBQAAi4yVFAUAAIvDSAPIiYyVFAUAAESLtRAFAABIwekgi9mFyXW1RItcJDhBg/hzD4Sa/v//SItNkEiLVCRYRQPXRTvTD4Xq/v//RYvGScHgAkSJdaBNhcB0OrjMAQAASI1NpEw7wHcOSI2VFAUAAOhwTgAA6xpMi8Az0uikSgAA6AOW///HACIAAADoAID//0SLdaCLVCQ0TI0FVXX+/ytUJFC5JgAAAIlUJDQPhXj8//+LTCRIi0QkQI0EgAPAK8gPhFL5//+NQf9Bi4SAyCoCAIXAD4T1/f//QTvHD4Q2+f//RYX2D4Qt+f//RTPARIvQRTPJQotMjaRBi8BJD6/KSAPITIvBQolMjaRJweggRQPPRTvOdd1FhcB0IoN9oHMPg6j9//+LRaBEiUSFpESLdaBFA/dEiXWg6dr4//9Ei3Wg6dH4//+DpUADAAAATI2FRAMAAINloABIjU2kRTPJuswBAADoZQIAAEiNlXABAABIjU2g6Cnr//+LfCQwg/gKD4WQAAAAQQP/xgYxSI1eAUWF5A+EjgAAAEUzwEUzyUKLhI10AQAASI0MgEGLwEyNBEhGiYSNdAEAAEUDz0nB6CBFO8x12UWFwHRcg71wAQAAc3MXi4VwAQAARImEhXQBAABEAb1wAQAA6zyDpUADAAAATI2FRAMAAIOlcAEAAABIjY10AQAARTPJuswBAADougEAAOsRhcB1BUEr/+sIBDBIjV4BiAZIi0WYiXgEi0QkYIX/eBA9////f3cJg3wkZAB1AgPHi/hIi4VYBwAASP/ISDvHSA9C+EgD/kAy9kg73w+E8gAAAEG+CQAAAESLTaBFhckPhOMAAABFM8BFM9JCi0SVpEhpyADKmjtBi8BIA8hMi8FCiUyVpEnB6CBFA9dFO9F12kWFwHQ3g32gc3MOi0WgRIlEhaREAX2g6yODpUADAAAATI2FRAMAAINloABIjU2kRTPJuswBAADo6wAAAEiNlXABAABIjU2g6K/p//9Ei9dMi8BEK9NBuQgAAAC4zczMzEH34MHqA4rKwOECjQQRAsBEKsBBjUgwRIvCRTvRdwqA+TB0C0GK9+sGQYvBiAwYg8j/RAPIRDvIdcFIi8dIK8NJO8ZJD0/GSAPYSDvfD4UU////RItNoMYDAEWFyXUFQIT2dANFM/9Ei0QkbEiNTCRki1QkaOiFJAAAgHwkeAB0CkiNTCRw6PgkAABBi8dIi43gBgAASDPM6M7S/v9IgcTwBwAAQV9BXkFcX15bXcNIg2QkIABFM8lFM8Az0jPJ6ON8///MzMxIiVwkCEiJdCQQV0iD7CBJi9lJi/BIi/pNhcl1BDPA61ZIhcl1FeiNkv//uxYAAACJGOiJfP//i8PrPEiF9nQSSDv7cg1Mi8NIi9boxEoAAOvLTIvHM9Lo+EYAAEiF9nTFSDv7cwzoTZL//7siAAAA6764FgAAAEiLXCQwSIt0JDhIg8QgX8PMSIPsKOhbKwAAi8hIg8Qo6UQrAAAzwEyL0UiFyXUJSYkAuAEAAADDhdJ1BIgB6+/3woD///91BIgR6+b3wgD4//91CrkBAAAAQbHA6zf3wgAA//91"
"F42CACj//z3/BwAAdkm5AgAAAEGx4OsY98IAAOD/dTeB+v//EAB3L7kDAAAAQbHwTIvZisLB6gYkPwyAQ4gEE0mD6wF17UEK0UGIEkj/wUmL0OmhLQAASYvRSYvI6Z4tAADMzEBTSIPsQEiLRCRwSIvZSI1MJDBIiUQkIOiTLQAASIP4BHcai1QkMLn9/wAAgfr//wAAD0fRSIXbdANmiRNIg8RAW8PMSIlcJBBIiWwkGFdBVEFVQVZBV0iD7DBIizozwE2L4UmL6EyL+kyL8UiFyQ+E5wAAAEiL2U2FwA+EsAAAAEyLrCSAAAAAOAd1CEG4AQAAAOscOEcBdQhBuAIAAADrD4pHAvbYTRvASffYSYPAA02LzEyJbCQgSIvXSI1MJGDo6iwAAEiL0EiD+P90ezPASIXSdGyLTCRggfn//wAAdjtIg/0BdkmBwQAA//9BuADYAACLwYlMJGDB6ApI/81mQQvAZokDuP8DAABmI8hIg8MCuADcAABmC8gzwGaJC0gD+kiDwwJIg+0BD4VY////SSveSYk/SNH7SIvD6YwAAABIi/hmiQPr50mJP0HGRTABQcdFLCoAAADrbkiLrCSAAAAASIvYOAd1CEG4AQAAAOscOEcBdQhBuAIAAADrD4pHAvbYTRvASffYSYPAA02LzEiJbCQgSIvXM8noDywAAEiD+P90GEiFwHSOSIP4BHUDSP/DSAP4SP/DM8DrqMZFMAHHRSwqAAAASIPI/0iLXCRoSItsJHBIg8QwQV9BXkFdQVxfw8zMSIlcJBBXSIPsMINkJCAAuQgAAADor7H//5C7AwAAAIlcJCQ7HcNCAQB0bkhj+0iLBb9CAQBIiwz4SIXJdQLrVYtBFJDB6A0kAXQZSIsNokIBAEiLDPnobS4AAIP4/3QE/0QkIEiLBYlCAQBIiwz4SIPBMP8VO2AAAEiLDXRCAQBIiwz56MeX//9IiwVkQgEASIMk+AD/w+uGuQgAAADoebH//4tEJCBIi1wkSEiDxDBfw8zMQFNIg+wgi0EUSIvZwegNkKgBdCiLQRSQwegGqAF0HUiLSQjodJf///CBYxS//v//M8BIiUMISIkDiUMQSIPEIFvDzMxIg+wog/n+dQ3oio7//8cACQAAAOtChcl4LjsNBEYBAHMmSGPJSI0V+EEBAEiLwYPhP0jB6AZIjQzJSIsEwg+2RMg4g+BA6xLoS47//8cACQAAAOhIeP//M8BIg8Qow8xIiVwkCEiJbCQQSIl0JBhXSIPsILpIAAAAjUr46COx//8z9kiL2EiFwHRbSI2oABIAAEg7xXRMSI14MEiNT9BFM8C6oA8AAOhgz///SINP+P9IjU8OgGcN+IvGSIk3x0cIAAAKCsZHDApAiDH/wEj/wYP4BXLzSIPHSEiNR9BIO8V1uEiL8zPJ6GuW//9Ii1wkMEiLxkiLdCRASItsJDhIg8QgX8PMzMxIhcl0SkiJXCQISIl0JBBXSIPsIEiNsQASAABIi9lIi/lIO850EkiLz/8VhV4AAEiDx0hIO/517kiLy+gQlv//SItcJDBIi3QkOEiDxCBfw0iJXCQISIl0JBBIiXwkGEFXSIPsMIvxgfkAIAAAcinoHI3//7sJAAAAiRjoGHf//4vDSItcJEBIi3QkSEiLfCRQSIPEMEFfwzP/jU8H6Cav//+Qi9+LBXFEAQBIiVwkIDvwfDZMjT1hQAEASTk833QC6yLokP7//0mJBN9IhcB1BY14DOsUiwVARAEAg8BAiQU3RAEASP/D68G5BwAAAOgor///i8frikhj0UyNBRpAAQBIi8KD4j9IwfgGSI0M0kmLBMBIjQzISP8lhV0AAMxIY9FMjQXyPwEASIvCg+I/SMH4BkiNDNJJiwTASI0MyEj/JWVdAADMSIlcJAhIiXQkEEiJfCQYQVZIg+wgSGPZhcl4cjsdskMBAHNqSIvDTI01pj8BAIPgP0iL80jB7gZIjTzASYsE9vZE+DgBdEdIg3z4KP90P+h4LAAAg/gBdSeF23QWK9h0CzvYdRu59P///+sMufX////rBbn2////M9L/FTxcAABJiwT2SINM+Cj/M8DrFui1i///xwAJAAAA6IqL//+DIACDyP9Ii1wkMEiLdCQ4SIt8JEBIg8QgQV7DzMxIg+wog/n+dRXoXov//4MgAOh2i///xwAJAAAA606FyXgyOw3wQgEAcypIY8lMjQXkPgEASIvBg+E/SMHoBkiNFMlJiwTA9kTQOAF0B0iLRNAo6xzoE4v//4MgAOgri///xwAJAAAA6Ch1//9Ig8j/SIPEKMPMzMxBVEFVQVZIgexQBAAASIsFbCoBAEgzxEiJhCQQBAAATYvhTYvwTIvpSIXJdRpIhdJ0Fejdiv//xwAWAAAA6Np0///pqQMAAE2F9nTmTYXkdOFIg/oCD4KVAwAASImcJEgEAABIiawkQAQAAEiJtCQ4BAAASIm8JDAEAABMibwkKAQAAEyNev9ND6/+TAP5M8lIiUwkIGZmZg8fhAAAAAAAM9JJi8dJK8VJ9/ZIjVgBSIP7CA+HmwAAAE07/XZ1S400LkmL3UiL/kk793cqDx8ASbpwid5elbd1k0iL00iLz0mLxP8Vv1wAAIXASA9P30kD/kk7/3bZTYvGSYvXSTvfdCRJK99mZmYPH4QAAAAAAA+2Ag+2DBOIBBOICkiNUgFJg+gBdepNK/5NO/13lEiLTCQgSIPpAUiJTCQgD4iGAgAATItszDBMi7zMIAIAAOlM////SNHrSQ+v3kqNNCtJunCJ3l6Vt3WTSIvWSYvNSYvE/xUwXAAAhcB+L02LzkyLxkw77nQkZg8fhAAAAAAAQQ+2AEmL0Egr0w+2CogCQYgISf/ASYPpAXXlSbpwid5elbd1k0mL10mLzUmLxP8V5FsAAIXAfjBNi8ZJi9dNO+90JU2LzU0rzw8fgAAAAAAPtgJBD7YMEUGIBBGICkiNUgFJg+gBdehJunCJ3l6Vt3WTSYvXSIvOSYvE/xWXWwAAhcB+M02LxkmL10k793QoTIvOTSvPZmYPH4QAAAAAAA+2AkEPtgwRQYgEEYgKSI1SAUmD6AF16EmL3UmL/2aQSDvzditJA95IO95zI0m6cIneXpW3dZNIi9ZIi8tJi8T/FTJbAACFwH7b6ykPH0AASQPeSTvfdx1JunCJ3l6Vt3WTSIvWSIvLSYvE/xUHWwAAhcB+20iL70kr/kg7/nYdSbpwid5elbd1k0iL1kiLz0mLxP8V31oAAIXAf9hIO/tyOE2LxkiL13QeTIvLTCvPD7YCQQ+2DBFBiAQRiApIjVIBSYPoAXXoSDv3SIvDSA9FxkiL8OlG////SDv1cyiQSSvuSDvudh9JunCJ3l6Vt3WTSIvWSIvNSYvE/xV3WgAAhcB02+slSSvuSTvtdh1JunCJ3l6Vt3WTSIvWSIvNSYvE/xVQWgAAhcB020mLz0iLxUgry0krxUg7wUiLTCQgfCtMO+1zFUyJbMwwSImszCACAABI/8FIiUwkIEk73w+Dnv3//0yL6+kD/f//STvfcxVIiVzMMEyJvMwgAgAASP/BSIlMJCBMO+0Pg3P9//9Mi/3p2Pz//0iLvCQwBAAASIu0JDgEAABIi6wkQAQAAEiLnCRIBAAATIu8JCgEAABIi4wkEAQAAEgzzOgAx/7/SIHEUAQAAEFeQV1BXMPMzEiJXCQISIl0JBBXSIPsIEUz0kmL2EyL2k2FyXUxSIXJdTFIhdJ0FOjYhv//uxYAAACJGOjUcP//RIvTSItcJDBBi8JIi3QkOEiDxCBfw0iFyXTUTYXbdM9Nhcl1BUSIEevZSIXbdQVEiBHru0gr2UiL0U2Lw0mL+UmD+f91FIoEE4gCSP/ChMB0sUmD6AF17usuigQTSIv3iAJI/8KEwHSaSYPoAXQGSIPvAXXlTYXASI1G/0gPRMZIhcB1A0SIEk2FwA+Fcv///0mD+f91DkaIVBn/RY1QUOle////RIgR6B+G//+7IgAAAOlC////zEiD7FhIiwV1JQEASDPESIlEJEAzwEyLykiD+CBMi8Fzd8ZEBCAASP/ASIP4IHzwigLrHw+20EjB6gMPtsCD4AcPtkwUIA+rwUn/wYhMFCBBigGEwHXd6x9BD7bBugEAAABBD7bJg+EHSMHoA9PihFQEIHUfSf/ARYoIRYTJddkzwEiLTCRASDPM6HLF/v9Ig8RYw0mLwOvp6E/K/v/MzMxIiVwkCEiJdCQQV0yL0kiNNctk/v9Bg+IPSIv6SSv6SIvaTIvBD1fbSY1C//MPbw9Ig/gOd3OLhIYsngEASAPG/+BmD3PZAetgZg9z2QLrWWYPc9kD61JmD3PZBOtLZg9z2QXrRGYPc9kG6z1mD3PZB+s2Zg9z2QjrL2YPc9kJ6yhmD3PZCushZg9z2QvrGmYPc9kM6xNmD3PZDesMZg9z2Q7rBWYPc9kPD1fAQbkPAAAAZg90wWYP18CFwA+EMwEAAA+80E2F0nUGRY1Z8usURTPbi8K5EAAAAEkrykg7wUEPksNBi8ErwkE7wQ+HzwAAAIuMhmieAQBIA87/4WYPc/kBZg9z2QHptAAAAGYPc/kCZg9z2QLppQAAAGYPc/kDZg9z2QPplgAAAGYPc/kEZg9z2QTphwAAAGYPc/kFZg9z2QXre2YPc/kGZg9z2Qbrb2YPc/kHZg9z2QfrY2YPc/kIZg9z2QjrV2YPc/kJZg9z2QnrS2YPc/kKZg9z2QrrP2YPc/kLZg9z2QvrM2YPc/kMZg9z2QzrJ2YPc/kNZg9z2Q3rG2YPc/kOZg9z2Q7rD2YPc/kPZg9z2Q/rAw9XyUWF2w+F4gAAAPMPb1cQZg9vwmYPdMNmD9fAhcB1NUiL00mLyEiLXCQQSIt0JBhf6Wv9//9NhdJ10EQ4VwEPhKgAAABIi1wkEEiLdCQYX+lM/f//D7zIi8FJK8JIg8AQSIP4EHe5RCvJQYP5D3d5QouMjqieAQBIA87/4WYPc/oB62VmD3P6AuteZg9z+gPrV2YPc/oE61BmD3P6BetJZg9z+gbrQmYPc/oH6ztmD3P6COs0Zg9z+gnrLWYPc/oK6yZmD3P6C+sfZg9z+gzrGGYPc/oN6xFmD3P6DusKZg9z+g/rAw9X0mYP68pBD7YAhMB0OA8fQAAPH4QAAAAAAA++wGYPbsBmD2DAZg9gwGYPcMAAZg90wWYP18CFwHUaQQ+2QAFJ/8CEwHXUM8BIi1wkEEiLdCQYX8NIi1wkEEmLwEiLdCQYX8MPHwBimwEAaZsBAHCbAQB3mwEAfpsBAIWbAQCMmwEAk5sBAJqbAQChmwEAqJsBAK+bAQC2mwEAvZsBAMSbAQAenAEALZwBADycAQBLnAEAWpwBAGacAQBynAEAfpwBAIqcAQCWnAEAopwBAK6cAQC6nAEAxpwBANKcAQDenAEAXJ0BAGOdAQBqnQEAcZ0BAHidAQB/nQEAhp0BAI2dAQCUnQEAm50BAKKdAQCpnQEAsJ0BALedAQC+nQEAxZ0BAEUzwOkAAAAASIlcJAhXSIPsQEiL2kiL+UiFyXUU6IqB///HABYAAADoh2v//zPA62BIhdt050g7+3PySYvQSI1MJCDoIB///0iLTCQwSI1T/4N5CAB0JEj/ykg7+ncKD7YC9kQIGQR17kiLy0grykiL04PhAUgr0Uj/yoB8JDgAdAxIi0wkIIOhqAMAAP1Ii8JIi1wkUEiDxEBfw0BVQVRBVUFWQVdIg+xgSI1sJFBIiV1ASIl1SEiJfVBIiwVWIAEASDPFSIlFCEhjfWBJi/FFi+BMi+pIi9mF/34USIvXSYvJ6FAhAAA7x414AXwCi/hEi3V4RYX2dQdIiwNEi3AM952AAAAARIvPTIvGQYvOG9KDZCQoAEiDZCQgAIPiCP/C6Gm8//8z0kxj+IXAD4RzAgAASYvHSAPASI1IEEg7wUgbwEgjwQ+EPQIAAEm48P///////w9IPQAEAAB3MUiNSA9IO8h3A0mLyEiD4fBIi8HokTEAAEgr4UiNXCRQSIXbD4QFAgAAxwPMzAAA6xhIi8joEIn//zPSSIvYSIXAdArHAN3dAABIg8MQSIXbD4TYAQAARIl8JChEi89Mi8ZIiVwkILoBAAAAQYvO6L67//8z0oXAD4SxAQAASIlUJEBFi89IiVQkOEyLw0iJVCQwSYvNiVQkKEiJVCQgQYvU6IvB//8z0khj8IXAD4R7AQAAQbgABAAARYXgdFGLRXCFwA+EbAEAADvwD49dAQAASIlUJEBFi89IiVQkOEyLw0iJVCQwSYvNiUQkKEGL1EiLRWhIiUQkIOgzwf//M9KL8IXAD4UrAQAA6R8BAABIi85IA8lIjUEQSDvISBvJSCPID4TmAAAASTvIdzVIjUEPSDvBdwpIuPD///////8PSIPg8OhgMAAASCvgSI18JFBIhf8PhM0AAADHB8zMAADrFejih///M9JIi/hIhcB0CscA3d0AAEiDxxBIhf8PhKMAAABIiVQkQEWLz0iJVCQ4TIvDSIlUJDBJi82JdCQoQYvUSIl8JCDohMD//zPShcB0XotFcESLzkiJVCQ4TIvHSIlUJDBBi86FwHUWiVQkKEiJVCQg6Oa6//+L8IXAdRrrLolEJChIi0VoSIlEJCDozLr//4vwhcB0G0iNT/CBOd3dAAB1LugBh///6ydIi/pIhf90EUiNT/CBOd3dAAB1Bejmhv//M/brCkiL2ovySIXbdBFIjUvwgTnd3QAAdQXox4b//4vGSItNCEgzzejlvf7/SItdQEiLdUhIi31QSI1lEEFfQV5BXUFcXcPMzMxIiVwkCEiJdCQQV0iD7HBIi/JJi9lIi9FBi/hIjUwkUOhzG///i4QkwAAAAEiNTCRYiUQkQEyLy4uEJLgAAABEi8eJRCQ4SIvWi4QksAAAAIlEJDBIi4QkqAAAAEiJRCQoi4QkoAAAAIlEJCDoW/z//4B8JGgAdAxIi0wkUIOhqAMAAP1MjVwkcEmLWxBJi3MYSYvjX8PMzEiD7CjoM7X//zPJhMAPlMGLwUiDxCjDzEiD7ChIhcl1Gegeff//xwAWAAAA6Btn//9Ig8j/SIPEKMNMi8Ez0kiLDdI4AQBIg8QoSP8lX00AAMzMzEiJXCQIV0iD7CBIi9pIi/lIhcl1CkiLyujPhf//6x9Ihdt1B+iHhf//6xFIg/vgdi3ounz//8cADAAAADPASItcJDBIg8QgX8Po1tD//4XAdN9Ii8vo9mj//4XAdNNIiw1fOAEATIvLTIvHM9L/FeFMAABIhcB00evEzMxIiVwkCEiJbCQQSIl0JBhXQVZBV0iD7CBIi+lIhcl0RzPbTI09t1v+/7/jAAAAjQQfQbhVAAAAmUiLzSvC0fhIY/BMi/ZNA/ZLi5T3YEUCAOiPZv//hcB0KXkFjX7/6wONXgE7337HM8BIi1wkQEiLbCRISIt0JFBIg8QgQV9BXl/DS2OE92hFAgCFwHjZSD3kAAAAc9FIA8BBi4THECsCAOvGzEiJXCQITIlMJCBXSIPsIEmL+UmL2IsK6Bzv//+QSIsDSGMISIvRSIvBSMH4BkyNBSgvAQCD4j9IjRTSSYsEwPZE0DgBdCPo+e///0iLyP8V2EsAADPbhcB1Hf8VNEsAAIvY6El7//+JGOhie///xwAJAAAAg8v/iw/o4u7//4vDSItcJDBIg8QgX8PMiUwkCEiD7DhIY9GD+v51Degve///xwAJAAAA62yFyXhYOxWpMgEAc1BIi8pMjQWdLgEAg+E/SIvCSMH4BkiNDMlJiwTA9kTIOAF0LUiNRCRAiVQkUIlUJFhMjUwkUEiNVCRYSIlEJCBMjUQkIEiNTCRI6P3+///rE+jGev//xwAJAAAA6MNk//+DyP9Ig8Q4w8zMzEiLxFVWV0FUQVVBVkFXSI1oqUiB7NAAAABIx0X3/v///0iJWAhIiwXwGQEASDPESIlFF0mL8EyJRb9MY/JIi9lIi0V/SIlFp0mLxk2L7knB/QZMiW3HSI0Nv1n+/4PgP0yNPMBKi4TpINQCAEqLRPgoSIlF50WL4U0D4EyJZZ//FX9KAACJRbcz/0yLVadBOHoodQxJi8roYFr//0yLVadJi0oYi0kMiU27M8BIiQOJQwhMOWW/D4OPAwAATYvOScH5BkyJTe+L14oGiEWPiX2TQbwBAAAATI0dPln+/4H56f0AAA+FewEAAIvXTIv3So0M/T4AAABLA4zLINQCAEA4OXQO/8JJ/8ZI/8FJg/4FfO1NhfYPjuAAAABLi4TrINQCAEIPtkz4PkYPvqQZEMkCAEH/xEGLxCvCiUWvSItVn0gr1kxjwEw7wg+PeAIAAEiLz0qNFP0+AAAASwOUyyDUAgCKAohEDf9I/8FI/8JJO858702FwH4aSI1N/0kDzkiL1uiEMQAATItVp0yNHYlY/v9Ii9dLi4zrINQCAEgDykKIfPk+SP/CSTvWfOhIiX3PSI1F/0iJRdeLx0GD/AQPlMD/wESL4ESLwEyJVCQgTI1Nz0iNVddIjU2T6Jvn//9Ig/j/D4RgAgAAi0Wv/8hIY8hIA/Hp+wAAAA+2Bk4PvqwYEMkCAEGNTQFMi0WfTCvGSGPBSTvAD4/YAQAASIl9r0iJdd+Lx4P5BA+UwP/ARIvwRIvATIlUJCBMjU2vSI1V30iNTZPoMOf//0iD+P8PhPUBAABJA/VFi+ZMi23H6ZEAAABPi4TrINQCAEOKTPg99sEEdCFDikT4PohFB4oGiEUIgOH7Q4hM+D1BuAIAAABIjVUH60lED7YOSYtCGEiLCGZCOTxJfTFMjXYBTDt1nw+DcAEAAE2LykG4AgAAAEiL1kiNTZPoE5T//4P4/w+EdQEAAEmL9usbTYvESIvWTYvKSI1Nk+jzk///g/j/D4RVAQAASP/GSIl8JDhIiXwkMMdEJCgFAAAASI1FD0iJRCQgRYvMTI1FkzPSi0236P+z//9Ei/CFwA+EGwEAAEiJfCQgTI1Nl0SLwEiNVQ9Mi2XnSYvM/xXnRgAAhcAPhO4AAACL1itVvwNTCIlTBEQ5dZcPguEAAACAfY8KdT64DQAAAGaJRY9IiXwkIEyNTZdEjUD0SI1Vj0mLzP8VoUYAAIXAD4SoAAAAg32XAQ+CpgAAAP9DCP9DBItTBEg7dZ8Pg5MAAABMi1WnTItN74tNu+kB/f//SIXSfiRJK/ZLi4zrINQCAEkDzkKKBDZCiET5Pv/HSf/GSGPHSDvCfN8BUwTrVU2FwH4nSIvXTItNx0uLjMsg1AIASAPKigQyQohE+T7/x0j/wkhjx0k7wHzgRAFDBOsjR4hM+D5Li4TrINQCAEKATPg9BI1CAYlDBOsI/xUrRgAAiQNIi8NIi00XSDPM6EK2/v9Ii5wkEAEAAEiBxNAAAABBX0FeQV1BXF9eXcPMzMxIiVwkCEiJbCQYVldBVrhQFAAA6HwnAABIK+BIiwWCFQEASDPESImEJEAUAABMY9JIi/lJi8JBi+lIwfgGSI0NgCkBAEGD4j9JA+hJi/BIiwTBS40U0kyLdNAoM8BIiQeJRwhMO8Vzb0iNXCRASDv1cySKBkj/xjwKdQn/RwjGAw1I/8OIA0j/w0iNhCQ/FAAASDvYctdIg2QkIABIjUQkQCvYTI1MJDBEi8NIjVQkQEmLzv8VA0UAAIXAdBKLRCQwAUcEO8NyD0g79XKb6wj/FSdFAACJB0iLx0iLjCRAFAAASDPM6Dq1/v9MjZwkUBQAAEmLWyBJi2swSYvjQV5fXsPMzEiJXCQISIlsJBhWV0FWuFAUAADoeCYAAEgr4EiLBX4UAQBIM8RIiYQkQBQAAExj0kiL+UmLwkGL6UjB+AZIjQ18KAEAQYPiP0kD6EmL8EiLBMFLjRTSTIt00CgzwEiJB4lHCEw7xQ+DggAAAEiNXCRASDv1czEPtwZIg8YCZoP4CnUQg0cIArkNAAAAZokLSIPDAmaJA0iDwwJIjYQkPhQAAEg72HLKSINkJCAASI1EJEBIK9hMjUwkMEjR+0iNVCRAA9tJi85Ei8P/FehDAACFwHQSi0QkMAFHBDvDcg9IO/VyiOsI/xUMRAAAiQdIi8dIi4wkQBQAAEgzzOgftP7/TI2cJFAUAABJi1sgSYtrMEmL40FeX17DzMzMSIlcJAhIiWwkGFZXQVRBVkFXuHAUAADoWCUAAEgr4EiLBV4TAQBIM8RIiYQkYBQAAExj0kiL2UmLwkWL8UjB+AZIjQ1cJwEAQYPiP00D8E2L+EmL+EiLBMFLjRTSTItk0CgzwEiJA007xolDCA+DzgAAAEiNRCRQSTv+cy0Ptw9Ig8cCZoP5CnUMug0AAABmiRBIg8ACZokISIPAAkiNjCT4BgAASDvBcs5Ig2QkOABIjUwkUEiDZCQwAEyNRCRQSCvBx0QkKFUNAABIjYwkAAcAAEjR+EiJTCQgRIvIuen9AAAz0uiir///i+iFwHRJM/aFwHQzSINkJCAASI2UJAAHAACLzkyNTCRARIvFSAPRSYvMRCvG/xV/QgAAhcB0GAN0JEA79XLNi8dBK8eJQwRJO/7pNP////8VnUIAAIkDSIvDSIuMJGAUAABIM8zosLL+/0yNnCRwFAAASYtbMEmLa0BJi+NBX0FeQVxfXsNIiVwkGEiJVCQQiUwkCFZBVEFVQVZBV0iD7DBJi9lFi+hIY/GD/v51LUHGQTgBQYNhNABBxkEwAUHHQSwJAAAAg8j/SItcJHBIg8QwQV9BXkFdQVxew4XJeA87NdQpAQBzB7gBAAAA6wIzwIXAdTNBxkE4AUGDYTQAQcZBMAFBx0EsCQAAAEiJXCQoSINkJCAARTPJRTPAM9IzyehEW///655Ii8ZMi/5Jwf8GSI0NgSUBAIPgP0yNJMBKiwT5QvZE4DgBdKmLzuhD5f//QYPO/0iNBVwlAQBKiwT4QvZE4DgBdRXGQzABx0MsCQAAAMZDOAGDYzQA6xVMi8tFi8VIi1QkaIvO6BUAAABEi/CLzugj5f//QYvG6Sb////MzMxAVVNWV0FUQVVBVkFXSIvsSIPseDP/RYvwTGP5SYvZSIvyRYXAD4TIAgAASIXSdTdBxkE4AUUzwEGJeTQz0kHGQTABM8lBx0EsFgAAAEUzyUiJXCQoSIl8JCDoZVr//4PI/+mOAgAASYvHSI0NoyQBAIPgP02L50nB/AZMiWXoTI0swEqLDOFCikTpOYhFuP7IPAF3CUGLxvfQqAF0kkL2ROk4IHQOM9JBi89EjUIC6FARAABBi89IiX3Q6DDi//9IjRVNJAEAhcAPhBQBAABKiwTiQjh86DgPjQUBAABAOHsodQ9Ii8vo6FD//0iNFSEkAQBIi0MYSDm4OAEAAHUPSosE4kI4fOg5D4TUAAAASosM4kiNVeBKi0zpKP8VskAAAIXAD4SyAAAAD75NuIXJD4SDAAAAg+kBdAmD+QEPhTkBAABOjSQ2SIl9wEyL/kk79HNcRIt1xEEPtwcPt8hmiUW46MQQAAAPt024ZjvBdTZBg8YCRIl1xGaD+Qp1HbkNAAAA6KMQAAC5DQAAAGY7wXUUQf/GRIl1xP/HSYPHAk07/HML67H/FZ8/AACJRcBMi2Xo6boAAABFi85IiVwkIEyLxkiNTcBBi9foCPX///IPEACLeAjpnAAAAEiNFTEjAQBKiwziQjh86Th9Ug++TbiFyXQ2g+kBdB2D+QEPhYAAAABFi85IjU3ATIvGQYvX6D76///ruEWLzkiNTcBMi8ZBi9foRvv//+ukRYvOSI1NwEyLxkGL1+gS+f//65BKi0zpKEyNTcQzwEWLxkghRCQgSIvWSIlFwIlFyP8VqT4AAIXAdQn/Fd8+AACJRcCLfcjyDxBFwPIPEUXQSI0VkCIBAEiLRdBIwegghcB1XItF0IXAdCyD+AV1F8ZDMAHHQywJAAAAxkM4AYlDNOms/f//i03QSIvT6IZu///pnP3//0qLBOJC9kToOEB0BYA+GnQf"
"g2M0AMZDMAHHQywcAAAAxkM4Aelz/f//i0XUK8frAjPASIPEeEFfQV5BXUFcX15bXcPMzEBTSIPsIEEPuvATi8JBI8BEi8pIi9mp4Pzw/HQlSIXJdAsz0jPJ6KEPAACJA+hObv//uxYAAACJGOhKWP//i8PrG0GL0EGLyUiF23QJ6HoPAACJA+sF6HEPAAAzwEiDxCBbw8xAU0iD7CBIi9noQgcAAIkD6B8IAACJQwQzwEiDxCBbw0iJXCQQV0iD7CBIi9mLCehYCAAAi0sE6IgJAAAz/0iNTCQwSIl8JDDos////4XAdReLTCQwOQt1D4tMJDQ5SwRAD5XHi8frBbgBAAAASItcJDhIg8QgX8NAU0iD7CCDZCQ4AEiL2YNkJDwASI1MJDjoa////4XAdSRIi0QkOEiNTCQ4g0wkOB9IiQPocP///4XAdQnoQw4AADPA6wW4AQAAAEiDxCBbw0UzwPIPEUQkCEiLVCQISLn/////////f0iLwkgjwUi5AAAAAAAAQENIO9BBD5XASDvBchdIuQAAAAAAAPB/SDvBdn5Ii8rpRRMAAEi5AAAAAAAA8D9IO8FzK0iFwHRiTYXAdBdIuAAAAAAAAACASIlEJAjyDxBEJAjrRvIPEAVdqgAA6zxIi8K5MwAAAEjB6DQqyLgBAAAASNPgSP/ISPfQSCPCSIlEJAjyDxBEJAhNhcB1DUg7wnQI8g9YBR+qAADDzMzMzMzMzMzMzMzMzMxIg+xYZg9/dCQggz2XKAEAAA+F6QIAAGYPKNhmDyjgZg9z0zRmSA9+wGYP+x0vqgAAZg8o6GYPVC3zqQAAZg8vLeupAAAPhIUCAABmDyjQ8w/m82YPV+1mDy/FD4YvAgAAZg/bFReqAADyD1wln6oAAGYPLzUnqwAAD4TYAQAAZg9UJXmrAABMi8hIIwX/qQAATCMNCKoAAEnR4UkDwWZID27IZg8vJRWrAAAPgt8AAABIwegsZg/rFWOqAABmD+sNW6oAAEyNDcS7AADyD1zK8kEPWQzBZg8o0WYPKMFMjQ2LqwAA8g8QHaOqAADyDxANa6oAAPIPWdryD1nK8g9ZwmYPKODyD1gdc6oAAPIPWA07qgAA8g9Z4PIPWdryD1nI8g9YHUeqAADyD1jK8g9Z3PIPWMvyDxAts6kAAPIPWQ1rqQAA8g9Z7vIPXOnyQQ8QBMFIjRUmswAA8g8QFMLyDxAleakAAPIPWebyD1jE8g9Y1fIPWMJmD290JCBIg8RYw2ZmZmZmZg8fhAAAAAAA8g8QFWipAADyD1wFcKkAAPIPWNBmDyjI8g9eyvIPECVsqgAA8g8QLYSqAABmDyjw8g9Z8fIPWMlmDyjR8g9Z0fIPWeLyD1nq8g9YJTCqAADyD1gtSKoAAPIPWdHyD1ni8g9Z0vIPWdHyD1nq8g8QFcyoAADyD1jl8g9c5vIPEDWsqAAAZg8o2GYP2x0wqgAA8g9cw/IPWOBmDyjDZg8ozPIPWeLyD1nC8g9ZzvIPWd7yD1jE8g9YwfIPWMNmD290JCBIg8RYw2YP6xWxqAAA8g9cFamoAADyDxDqZg/bFQ2oAABmSA9+0GYPc9U0Zg/6LSupAADzD+b16fH9//9mkHUe8g8QDYanAABEiwW/qQAA6KoQAADrSA8fhAAAAAAA8g8QDYinAABEiwWlqQAA6IwQAADrKmZmDx+EAAAAAABIOwVZpwAAdBdIOwVApwAAdM5ICwVnpwAAZkgPbsBmkGYPb3QkIEiDxFjDDx9EAABIM8DF4XPQNMTh+X7AxeH7HUunAADF+ubzxfnbLQ+nAADF+S8tB6cAAA+EQQIAAMXR7+3F+S/FD4bjAQAAxfnbFTunAADF+1wlw6cAAMX5LzVLqAAAD4SOAQAAxfnbDS2nAADF+dsdNacAAMXhc/MBxeHUycTh+X7IxdnbJX+oAADF+S8lN6gAAA+CsQAAAEjB6CzF6esVhacAAMXx6w19pwAATI0N5rgAAMXzXMrEwXNZDMFMjQ21qAAAxfNZwcX7EB3JpwAAxfsQLZGnAADE4vGpHainAADE4vGpLT+nAADyDxDgxOLxqR2CpwAAxftZ4MTi0bnIxOLhuczF81kNrKYAAMX7EC3kpgAAxOLJq+nyQQ8QBMFIjRVisAAA8g8QFMLF61jVxOLJuQWwpgAAxftYwsX5b3QkIEiDxFjDkMX7EBW4pgAAxftcBcCmAADF61jQxfteysX7ECXApwAAxfsQLdinAADF+1nxxfNYycXzWdHE4umpJZOnAADE4umpLaqnAADF61nRxdtZ4sXrWdLF61nRxdNZ6sXbWOXF21zmxfnbHaanAADF+1zDxdtY4MXbWQ0GpgAAxdtZJQ6mAADF41kFBqYAAMXjWR3upQAAxftYxMX7WMHF+1jDxflvdCQgSIPEWMPF6esVH6YAAMXrXBUXpgAAxdFz0jTF6dsVeqUAAMX5KMLF0fotnqYAAMX65vXpQP7//w8fRAAAdS7F+xAN9qQAAESLBS+nAADoGg4AAMX5b3QkIEiDxFjDZmZmZmZmZg8fhAAAAAAAxfsQDeikAABEiwUFpwAA6OwNAADF+W90JCBIg8RYw5BIOwW5pAAAdCdIOwWgpAAAdM5ICwXHpAAAZkgPbshEiwXTpgAA6LYNAADrBA8fQADF+W90JCBIg8RYw8yB4QADAACLwcPMzMxIiXwkEEG6QIAAADPSD65cJAhEi0wkCL8ABAAAQQ+3wWZBI8JBjUrAZjvBdQhBuAAMAADrGWaD+EB1CEG4AAgAAOsLZkE7wkSLwkQPRMdBi8FBugBgAABBuwACAABBI8J0Jz0AIAAAdBk9AEAAAHQNQTvCuQADAAAPRcrrDkGLy+sJuQABAADrAovKQYvRQYvBweoCJQAIAAAj1wvQQYvBI8fB6gJIi3wkEAvQweoCQYvBQSPDQYHhgAEAAAvQweoDQQvRweoDQQvQC9GLwiUA////jQyVAAAAAAvBweAWC8LDzMwPrlwkCItUJAiD4j9Ei8KLwoPgEEHB6AJBg+AIi8pEC8CD4QJBwegCi8KD4AjB4QNEC8CLwoPgBEHR6AvIg+IBA8nB4gREC8FEC8JBi8DB4BhBC8DDzMzMSIlcJBBIiXQkGEiJfCQgi8GL0cHoFkG4AAMAAMHqGEEjwIPiPzP2C9C/AAQAALgADAAAQbsACAAAI8g7z3QfQTvLdBI7yHQGRA+3zusWQbkAgAAA6w5BuUAAAADrBkG5QIAAAIvCuwABAABBugACAABBI8B0JjvDdBpBO8J0DUE7wHUYQbgAYAAA6xRBuABAAADrDEG4ACAAAOsERA+3xg+64gBzB7kAEAAA6wMPt84PuuIBcgRED7feZkELyw+64gJyAw+3/mYLzw+64gNyBEQPt9ZmQQvKD7riBHMHuIAAAADrAw+3xmYLyA+64gVyAw+33kiLdCQYZgvLSItcJBBmRAvBSIt8JCC4wP8AAA+uXCQIZkULwWZEI8CLRCQIJT8A//9BD7fIC8GJRCQID65UJAjDzMzMi9HB6hiD4j+LwoPgAffYi8IbyYPgAoPhIPfYD65cJAgbwIPgEAvIi8KD4AT32BvAg+AIC8iLwoPgCPfYG8CD4AQLyLgAAAAAD7riBA+SwIPiIAvI99obwIPgAgvIi0QkCIPgwIPhPwvBiUQkCA+uVCQIw8xIgyIASIvBw0iDIQBIg8j/xkIwAcdCLCoAAADDQFNVVldBVEFWQVdIg+xASIsFHgMBAEgzxEiJRCQwSIu0JKAAAABMjRWvHwEARTPbSI09D0EAAE2FyUiLwkyL4k0PRdFIhdJBjWsBSA9F+kSL/U0PRfhI99hNG/ZMI/FNhf91DEjHwP7////pTQEAAGZFOVoGdWhED7YPSP/HRYTJeBdNhfZ0A0WJDkWEyUEPlcNJi8PpIwEAAEGKwSTgPMB1BUGwAuseQYrBJPA84HUFQbAD6xBBisEk+DzwD4XvAAAAQbAEQQ+2wLkHAAAAK8iL1dPiQYrYK9VBI9HrKUWKQgRBixJBiloGQY1A/jwCD4e8AAAAQDrdD4KzAAAAQTrYD4OqAAAAD7brSTvvRIvNTQ9Dz+seD7YPSP/HisEkwDyAD4WJAAAAi8KD4T/B4AaL0QvQSIvHSSvESTvBctdMO81zHEEPtsBBKtlmQYlCBA+2w2ZBiUIGQYkS6QP///+NggAo//89/wcAAHZEgfoAABEAczxBD7bAx0QkIIAAAADHRCQkAAgAAMdEJCgAAAEAO1SEGHIaTYX2dANBiRb32kmL0kgbyUgjzeg0/v//6wtIi9ZJi8roL/7//0iLTCQwSDPM6Oqh/v9Ig8RAQV9BXkFcX15dW8PMzMxIi8RIiVgQSIlICFdIg+wwSIv6SIvZSIXJdS7GQjABx0IsFgAAAEiJUPBIIUjoRTPJRTPAM9Lo7Ur//4PI/0iLXCRISIPEMF/Di0EUkMHoDCQBdAfoIwsAAOvg6NiA//+QSIvXSIvL6BAAAACL+EiLy+jOgP//i8frxMzMSIvESIlYCEiJcBBXSIPsMEiL+kiL2UiFyXUlSIlQ8EUzyUghSOhFM8DGQjABx0IsFgAAADPS6HFK//+DyP/rVYtBFIPO/8HoDZCoAXQ96BGr//9Ii8uL8Og30v//SIvL6LN+//+LyEiL1+j9CAAAhcB5BYPO/+sTSItLKEiFyXQK6Kpp//9Ig2MoAEiLy+htCgAAi8ZIi1wkQEiLdCRISIPEMF/DzMzMSIlcJAhIiXwkEFVIi+xIg+xgSINlwACDPe4TAQAAxkXQAMZF6ADGRfAAxkX4AHUQDxAF9QEBAMZF6AHzD39F2EiNVcDok/7//4B96AKL+HULSItNwIOhqAMAAP2AffAAdA+LXexIjU3A6GYj//+JWCCAffgAdA+LXfRIjU3A6FEj//+JWCRIi1wkcIvHSIt8JHhIg8RgXcNIiVwkCEiJbCQQSIl0JBhXSIPsMEhj+UmL2YvPQYvwSIvq6H3U//9Ig/j/dRHGQzABx0MsCQAAAEiDyP/rVkSLzkyNRCQgSIvVSIvI/xUCMgAAhcB1Ev8VmC8AAIvISIvT6IZf///r0EiLRCQgSIP4/3TFSIvXTI0FPxMBAIPiP0iLz0jB+QZIjRTSSYsMyIBk0Tj9SItcJEBIi2wkSEiLdCRQSIPEMF/DzMzM6U/////MzMyLBZIbAQDDzDPAOAF0Dkg7wnQJSP/AgDwIAHXyw8zMzGaJTCQISIPsKOj6CAAAhcB0H0yNRCQ4ugEAAABIjUwkMOhSCQAAhcB0Bw+3RCQw6wW4//8AAEiDxCjDzEBTSIPsIOgBCgAAi9joFAoAAEUzyfbDP3RGi9OD4gHB4gREi8JBg8gI9sMERA9EwkGLyIPJBPbDCEEPRMiL0YPKAvbDEA9E0USLykGDyQH2wyBED0TK9sMCdAVBD7rpE0GLwUiDxCBbw8zMzOkDAAAAzMzMSIlcJBBIiXQkGEFUQVZBV0iD7CBEi+KL2UGB5B8DCAPocwkAAESL0ESLyEHB6QNBg+EQQb4AAgAAQYvRg8oIQYXGQQ9E0YvKg8kED7rgCg9DykG5AAgAAIvRg8oCQYXBD0TRQbsAEAAAi8qDyQFBhcMPRMq+AAEAAIvRD7rqE4XGD0TRQb8AYAAAQSPHdCI9ACAAAHQZPQBAAAB0DUE7x3UPgcoAAwAA6wdBC9brAgvWQYHiQIAAAEGD6kB0HUGB6sB/AAB0DEGD+kB1Eg+66hjrDIHKAAAAA+sED7rqGUWLxEH30EQjwkEj3EQLw0Q7wg+EjAEAAEGLyIPhEMHhA4vRQQvWQfbACA9E0YvKD7rpCkH2wAQPRMqL0UEL0UH2wAIPRNGLykELy0H2wAEPRMqL2QveQQ+64BMPQ9lBi8AlAAMAAHQjO8Z0G0E7xnQQiVwkQD0AAwAAdRNBC9/rCg+66w7rBA+66w2JXCRAQYHgAAAAA0GB+AAAAAF0HUGB+AAAAAJ0D0GB+AAAAAN1FQ+66w/rC4PLQOsGgctAgAAAiVwkQIA9fAYBAAB0NvbDQHQxi8vo7gcAAOsyxgVlBgEAAItcJECD47+Ly+jXBwAAvgABAABBvgACAABBvwBgAADrCoPjv4vL6LoHAACLy8HpA4PhEIvRg8oIQYXeD0TRi8qDyQQPuuMKD0PKi9GDygIPuuMLD0PRi8qDyQEPuuMMD0PKi9EPuuoThd4PRNGLw0Ejx3QiPQAgAAB0GT0AQAAAdA1BO8d1D4HKAAMAAOsHQQvW6wIL1oHjQIAAAIPrQHQbgevAfwAAdAuD+0B1Eg+66hjrDIHKAAAAA+sED7rqGYvCSItcJEhIi3QkUEiDxCBBX0FeQVzDzMxIi8RTSIPsUPIPEIQkgAAAAIvZ8g8QjCSIAAAAusD/AACJSMhIi4wkkAAAAPIPEUDg8g8RSOjyDxFY2EyJQNDoiAoAAEiNTCQg6Jqj//+FwHUHi8voIwoAAPIPEEQkQEiDxFBbw8zMzEiJXCQISIl0JBBXSIPsIIvZSIvyg+Mfi/n2wQh0FECE9nkPuQEAAADoswoAAIPj9+tXuQQAAABAhPl0EUgPuuYJcwromAoAAIPj++s8QPbHAXQWSA+65gpzD7kIAAAA6HwKAACD4/7rIED2xwJ0GkgPuuYLcxNA9scQdAq5EAAAAOhaCgAAg+P9QPbHEHQUSA+65gxzDbkgAAAA6EAKAACD4+9Ii3QkODPAhdtIi1wkMA+UwEiDxCBfw8zMSIvEVVNWV0FWSI1oyUiB7OAAAAAPKXDISIsFOfoAAEgzxEiJRe+L8kyL8brA/wAAuYAfAABBi/lJi9joaAkAAItNX0iJRCRISIlcJEDyDxBEJEBIi1QkSPIPEUQkQOjh/v//8g8QdXeFwHVAg31/AnURi0W/g+Dj8g8Rda+DyAOJRb9Ei0VfSI1EJEBIiUQkKEiNVCRISI1Fb0SLzkiNTCRQSIlEJCDofAUAAOjrof//hMB0NIX/dDBIi0QkSE2LxvIPEEQkQIvP8g8QXW+LVWdIiUQkMPIPEUQkKPIPEXQkIOj1/f//6xyLz+hoCAAASItMJEi6wP8AAOipCAAA8g8QRCRASItN70gzzOjHmf7/Dyi0JNAAAABIgcTgAAAAQV5fXltdw8xIuAAAAAAAAAgASAvISIlMJAjyDxBEJAjDzMzMzMzMzEBTSIPsEEUzwDPJRIkFshUBAEWNSAFBi8EPookEJLgAEAAYiUwkCCPIiVwkBIlUJAw7yHUsM8kPAdBIweIgSAvQSIlUJCBIi0QkIESLBXIVAQAkBjwGRQ9EwUSJBWMVAQBEiQVgFQEAM8BIg8QQW8NIg+w4SI0FRbEAAEG5GwAAAEiJRCQg6AUAAABIg8Q4w0iLxEiD7GgPKXDoDyjxQYvRDyjYQYPoAXQqQYP4AXVpRIlA2A9X0vIPEVDQRYvI8g8RQMjHQMAhAAAAx0C4CAAAAOstx0QkQAEAAAAPV8DyDxFEJDhBuQIAAADyDxFcJDDHRCQoIgAAAMdEJCAEAAAASIuMJJAAAADyDxF0JHhMi0QkeOif/f//DyjGDyh0JFBIg8Row8zMSIlcJAhMiUwkIFdIg+wgSYv5SYvYiwroyMv//5BIiwNIYwhMi9FIi1MISIvBSMH4BkyNDdALAQBBg+I/T40E0kmLBMFC9kTAOAF0CejrAAAAi9jrDsZCMAHHQiwJAAAAg8v/iw/oosv//4vDSItcJDBIg8QgX8PMiUwkCEiD7FhMY8FFM8lBg/j+dRjGQjgBRIlKNMZCMAHHQiwJAAAA6Y0AAACFyXhgRDsFWQ8BAHNXSYvITI0VTQsBAIPhP0mLwEjB+AZIjQzJSYsEwvZEyDgBdDRIjUQkYEiJVCRARIlEJHhIjVQkMESJRCQwTI1MJHhMjUQkOEiJRCQ4SI1MJHDo+v7//+ssxkI4AUUzwESJSjQzycZCMAFIiVQkKMdCLAkAAAAz0kyJTCQg6IdA//+DyP9Ig8RYw8zMzEiJXCQISIl0JBBXSIPsIEhj+UiL8ovP6JjL//9Ig/j/dQQz2+taSIsFnwoBALkCAAAAg/8BdQlAhLjIAAAAdQ07+XUg9oCAAAAAAXQX6GLL//+5AQAAAEiL2OhVy///SDvDdL6Lz+hJy///SIvI/xWwJgAAhcB1qv8VhiYAAIvYi8/occr//0iL10yNBTsKAQCD4j9Ii89IwfkGSI0U0kmLDMjGRNE4AIXbdA9Ii9aLy+hGVv//g8j/6wIzwEiLXCQwSIt0JDhIg8QgX8PMzMyDSRj/M8BIiQFIiUEIiUEQSIlBHEiJQSiHQRTDQFNIg+xASIsF0/8AADPbSIP4/nUuSIlcJDBEjUMDiVwkKEiNDU+uAABFM8lEiUQkILoAAABA/xXMJQAASIkFnf8AAEiD+P8PlcOLw0iDxEBbw8zMSIPsKEiLDYH/AABIg/n9dwb/Fc0lAABIg8Qow0iLxEiJWAhIiWgQSIlwGFdIg+xASINg2ABJi/hNi8iL8kSLwkiL6UiL0UiLDT//AAD/FfElAACL2IXAdWr/FWUlAACD+AZ1X0iLDSH/AABIg/n9dwb/FW0lAABIg2QkMABIjQ2grQAAg2QkKABBuAMAAABFM8lEiUQkILoAAABA/xUSJQAASINkJCAATIvPSIvISIkF1/4AAESLxkiL1f8VgyUAAIvYSItsJFiLw0iLXCRQSIt0JGBIg8RAX8PMzMzMzMzMzGZmDx+EAAAAAABIg+wID64cJIsEJEiDxAjDiUwkCA+uVCQIww+uXCQIucD///8hTCQID65UJAjDZg8uBRqtAABzFGYPLgUYrQAAdgrySA8tyPJIDyrBw8zMzEiD7EiDZCQwAEiLRCR4SIlEJChIi0QkcEiJRCQg6AYAAABIg8RIw8xIi8RIiVgQSIlwGEiJeCBIiUgIVUiL7EiD7CBIi9pBi/Ez0r8NAADAiVEESItFEIlQCEiLRRCJUAxB9sAQdA1Ii0UQv48AAMCDSAQBQfbAAnQNSItFEL+TAADAg0gEAkH2wAF0DUiLRRC/kQAAwINIBARB9sAEdA1Ii0UQv44AAMCDSAQIQfbACHQNSItFEL+QAADAg0gEEEiLTRBIiwNIwegHweAE99AzQQiD4BAxQQhIi00QSIsDSMHoCcHgA/fQM0EIg+AIMUEISItNEEiLA0jB6ArB4AL30DNBCIPgBDFBCEiLTRBIiwNIwegLA8D30DNBCIPgAjFBCIsDSItNEEjB6Az30DNBCIPgATFBCOjfAgAASIvQqAF0CEiLTRCDSQwQ9sIEdAhIi00Qg0kMCPbCCHQISItFEINIDAT2whB0CEiLRRCDSAwC9sIgdAhIi0UQg0gMAYsDuQBgAABII8F0Pkg9ACAAAHQmSD0AQAAAdA5IO8F1MEiLRRCDCAPrJ0iLRRCDIP5Ii0UQgwgC6xdIi0UQgyD9SItFEIMIAesHSItFEIMg/EiLRRCB5v8PAADB5gWBIB8A/v9Ii0UQCTBIi0UQSIt1OINIIAGDfUAAdDNIi0UQuuH///8hUCBIi0UwiwhIi0UQiUgQSItFEINIYAFIi0UQIVBgSItFEIsOiUhQ60hIi00QQbjj////i0EgQSPAg8gCiUEgSItFMEiLCEiLRRBIiUgQSItFEINIYAFIi1UQi0JgQSPAg8gCiUJgSItFEEiLFkiJUFDo5AAAADPSTI1NEIvPRI1CAf8VKiMAAEiLTRD2QQgQdAVID7ozB/ZBCAh0BUgPujMJ9kEIBHQFSA+6Mwr2QQgCdAVID7ozC/ZBCAF0BUgPujMMiwGD4AN0MIPoAXQfg+gBdA6D+AF1KEiBCwBgAADrH0gPujMNSA+6Kw7rE0gPujMOSA+6Kw3rB0iBI/+f//+DfUAAdAeLQVCJBusHSItBUEiJBkiLXCQ4SIt0JEBIi3wkSEiDxCBdw0iD7CiD6QF0F4PpAXQFg/kBdRjofFH//8cAIgAAAOsL6G9R///HACEAAABIg8Qow0BTSIPsIOhF/P//i9iD4z/oVfz//4vDSIPEIFvDzMzMSIlcJBhIiXQkIFdIg+wgSIvaSIv56Bb8//+L8IlEJDiLy/fRgcl/gP//I8gj+wvPiUwkMIA9pfoAAAB0JfbBQHQg6Pn7///rIcYFkPoAAACLTCQwg+G/6OT7//+LdCQ46wiD4b/o1vv//4vGSItcJEBIi3QkSEiDxCBfw0BTSIPsIEiL2eim+///g+M/C8OLyEiDxCBb6aX7///MSIPsKOiL+///g+A/SIPEKMPMzMxIg+woTYtBOEiLykmL0egNAAAAuAEAAABIg8Qow8zMzEBTRYsYSIvaQYPj+EyLyUH2AARMi9F0E0GLQAhNY1AE99hMA9FIY8hMI9FJY8NKixQQSItDEItICEiLQwj2RAEDD3QQD7ZEAQO58P///0gjwUwDyEwzykmLyVvpAJD+/0xjQTxFM8lMA8FMi9JBD7dAFEUPt1gGSIPAGEkDwEWF23Qei1AMTDvScgqLSAgDykw70XIOQf/BSIPAKEU7y3LiM8DDzMzMzMzMzMzMzMzMSIlcJAhXSIPsIEiL2UiNPRwv/v9Ii8/oNAAAAIXAdB9IK99Ii9NIi8/ogv///0iFwHQMi0Ak99DB6B/rAjPASItcJDBIg8QgX8PMzMzMzMy4TVoAAGY5AXUeSGNRPEgD0YE6UEUAAHUPM8C5CwIAAGY5ShgPlMDDM8DDzEiLxEiJWAhIiWgQSIlwGEiJeCBBVkiD7CBNi1E4SIvyTYvwSIvpSYvRSIvOSYv5QYsaSMHjBEkD2kyNQwTokv7//4tFBCRm9ti4AQAAABvS99oD0IVTBHQRTIvPTYvGSIvWSIvN6Lqw/v9Ii1wkMEiLbCQ4SIt0JEBIi3wkSEiDxCBBXsPMzMzMzMzMzMzMzMzMzMzMzMzMzMxmZg8fhAAAAAAASIPsEEyJFCRMiVwkCE0z20yNVCQYTCvQTQ9C02VMixwlEAAAAE0703MWZkGB4gDwTY2bAPD//0HGAwBNO9N18EyLFCRMi1wkCEiDxBDDzMxIi8RIiVgISIloEEiJcBhIiXggQVZIg+wgSYtZOEiL8k2L8EiL6UmL0UiLzkmL+UyNQwToqP3//4tFBCRm9ti4AQAAAEUbyUH32UQDyESFSwR0EUyLz02LxkiL1kiLzejwqf7/SItcJDBIi2wkOEiLdCRASIt8JEhIg8QgQV7DzEiJXCQIV0iD7CBJi/hIi9nom6/+//ZDBGZ1DYE7Y3Nt4HUFg/gBdAtIi1wkMEiDxCBfw+hgs/7/SIlYIOhXs/7/SIl4KOjWSP//zMzMzMzMRTPJTIvBhNJ1P0GD4A9Ii9FIg+LwQYvIQYPI/w9XwEHT4GYPdAJmD9fAQSPAdRNIg8IQD1fAZg90AmYP18CFwHTtD7zASAPCw4M9+OwAAAIPja0AAABNi9APtsJBg+APi8jB4QhJg+LwC8gPV9vzQQ9vEmYPbsFBi8jyD3DIAEGDyP9mD2/CQdPgZg9w4QBmD3TDZg901GYP18BmRA/X2kUj2EEjwHUwQQ+9y0kDykWF20wPRclJg8IQ80EPbwpmD2/BZg90y2YP18FmD3TEZkQP19iFwHTQi9D32iPQ/8pBI9MPvcpJA8qF0kwPRclJi8HDQTgQTQ9EyEGAOAB070n/wEH2wA916g+2wmYPbsBmQQ86YwBAcw1MY8lNA8hmQQ86YwBAdMdJg8AQ6+LMzEiLxEiJWAhIiWgQSIlwGEiJeCBBVkiD7CBJi1k4SIvyTYvwSIvpSYvRSIvOSYv5TI1DBOio+///i0UEJGb22LgBAAAARRvJQffZRAPIRIVLBHQRTIvPTYvGSIvWSIvN6Hio/v9Ii1wkMEiLbCQ4SIt0JEBIi3wkSEiDxCBBXsPMzMzMzMzMZmYPH4QAAAAAAP/gzMzMzMzMzMzMzMzMzMzMzMzMzMxmZg8fhAAAAAAA/yUqHgAAzMzMzMzMzMzMzMzMzMzMzGZm"
"Dx+EAAAAAADMzMzMzMxmZg8fhAAAAAAAV4vCSIv5SYvI86pJi8Ffw0iLwUyLyUyNFcMq/v8PttJJuwEBAQEBAQEBTA+v2mZJD27DSYP4Dw+HgwAAAA8fAEkDyEeLjIIghQIATQPKQf/hTIlZ8USJWflmRIlZ/USIWf/DTIlZ8kSJWfpmRIlZ/sNmZmZmZmZmDx+EAAAAAABMiVnzRIlZ+0SIWf/DDx8ATIlZ9ESJWfzDTIlZ9WZEiVn9RIhZ/8NMiVn3RIhZ/8NMiVn2ZkSJWf7DTIlZ+MOQZg9swEmD+CB3DPMPfwHzQg9/RAHww4M9W+oAAAMPgt0BAABMOwVW6gAAdhZMOwVV6gAAdw32BSz7AAACD4X+/v//xON9GMABTIvJSYPhH0mD6SBJK8lJK9FNA8FJgfgAAQAAdmVMOwUc6gAAD4fOAAAAZmZmZmZmDx+EAAAAAADF/X8Bxf1/QSDF/X9BQMX9f0Fgxf1/gYAAAADF/X+BoAAAAMX9f4HAAAAAxf1/geAAAABIgcEAAQAASYHoAAEAAEmB+AABAABztk2NSB9Jg+HgTYvZScHrBUeLnJpghQIATQPaQf/jxKF+f4QJAP///8Shfn+ECSD////EoX5/hAlA////xKF+f4QJYP///8Shfn9ECYDEoX5/RAmgxKF+f0QJwMShfn9EAeDF/n8Axfh3w2ZmZmZmDx+EAAAAAADF/ecBxf3nQSDF/edBQMX950Fgxf3ngYAAAADF/eeBoAAAAMX954HAAAAAxf3ngeAAAABIgcEAAQAASYHoAAEAAEmB+AABAABztk2NSB9Jg+HgTYvZScHrBUeLnJqEhQIATQPaQf/jxKF954QJAP///8ShfeeECSD////EoX3nhAlA////xKF954QJYP///8ShfedECYDEoX3nRAmgxKF950QJwMShfn9EAeDF/n8AD674xfh3w2ZmDx+EAAAAAABMOwV56AAAdg32BVj5AAACD4Uq/f//TIvJSYPhD0mD6RBJK8lJK9FNA8FJgfiAAAAAdktmZmZmZg8fhAAAAAAAZg9/AWYPf0EQZg9/QSBmD39BMGYPf0FAZg9/QVBmD39BYGYPf0FwSIHBgAAAAEmB6IAAAABJgfiAAAAAc8JNjUgPSYPh8E2L2UnB6wRHi5yaqIUCAE0D2kH/4/NCD39ECYDzQg9/RAmQ80IPf0QJoPNCD39ECbDzQg9/RAnA80IPf0QJ0PNCD39ECeDzQg9/RAHw8w9/AMPMzMzMzMzMzMzMzMzMzGZmDx+EAAAAAADMzMzMzMxmZg8fhAAAAAAAV1ZIi/lIi/JJi8jzpF5fw0iLwUyNFQYn/v9Jg/gPD4cMAQAAZmZmZg8fhAAAAAAAR4uMgtCFAgBNA8pB/+HDkEyLAotKCEQPt0oMRA+2Ug5MiQCJSAhmRIlIDESIUA7DTIsCD7dKCEQPtkoKTIkAZolICESISArDD7cKZokIw5CLCkQPt0IERA+2SgaJCGZEiUAERIhIBsNMiwKLSghED7dKDEyJAIlICGZEiUgMww+3CkQPtkICZokIRIhAAsOQTIsCi0oIRA+2SgxMiQCJSAhEiEgMw0yLAg+3SghMiQBmiUgIw0yLAg+2SghMiQCISAjDTIsCi0oITIkAiUgIw4sKRA+3QgSJCGZEiUAEw4sKRA+2QgSJCESIQATDSIsKSIkIww+2CogIw4sKiQjDkEmD+CB3F/MPbwrzQg9vVALw8w9/CfNCD39UAfDDTo0MAkg7ykwPRslJO8kPgj8EAACDPRDmAAADD4LiAgAASYH4ACAAAHYWSYH4AAAYAHcN9gXh9gAAAg+Fc/7//8X+bwLEoX5vbALgSYH4AAEAAA+GwwAAAEyLyUmD4R9Jg+kgSSvJSSvRTQPBSYH4AAEAAA+GogAAAEmB+AAAGAAPhz0BAABmZmZmZg8fhAAAAAAAxf5vCsX+b1Igxf5vWkDF/m9iYMX9fwnF/X9RIMX9f1lAxf1/YWDF/m+KgAAAAMX+b5KgAAAAxf5vmsAAAADF/m+i4AAAAMX9f4mAAAAAxf1/kaAAAADF/X+ZwAAAAMX9f6HgAAAASIHBAAEAAEiBwgABAABJgegAAQAASYH4AAEAAA+DeP///02NSB9Jg+HgTYvZScHrBUeLnJoQhgIATQPaQf/jxKF+b4wKAP///8Shfn+MCQD////EoX5vjAog////xKF+f4wJIP///8Shfm+MCkD////EoX5/jAlA////xKF+b4wKYP///8Shfn+MCWD////EoX5vTAqAxKF+f0wJgMShfm9MCqDEoX5/TAmgxKF+b0wKwMShfn9MCcDEoX5/bAHgxf5/AMX4d8NmkMX+bwrF/m9SIMX+b1pAxf5vYmDF/ecJxf3nUSDF/edZQMX952Fgxf5vioAAAADF/m+SoAAAAMX+b5rAAAAAxf5vouAAAADF/eeJgAAAAMX955GgAAAAxf3nmcAAAADF/eeh4AAAAEiBwQABAABIgcIAAQAASYHoAAEAAEmB+AABAAAPg3j///9NjUgfSYPh4E2L2UnB6wVHi5yaNIYCAE0D2kH/48Shfm+MCgD////EoX3njAkA////xKF+b4wKIP///8ShfeeMCSD////EoX5vjApA////xKF954wJQP///8Shfm+MCmD////EoX3njAlg////xKF+b0wKgMShfedMCYDEoX5vTAqgxKF950wJoMShfm9MCsDEoX3nTAnAxKF+f2wB4MX+fwAPrvjF+HfDZmZmZmZmZg8fhAAAAAAASYH4AAgAAHYN9gUI9AAAAg+Fmvv///MPbwLzQg9vbALwSYH4gAAAAA+GjgAAAEyLyUmD4Q9Jg+kQSSvJSSvRTQPBSYH4gAAAAHZxDx9EAADzD28K8w9vUhDzD29aIPMPb2IwZg9/CWYPf1EQZg9/WSBmD39hMPMPb0pA8w9vUlDzD29aYPMPb2JwZg9/SUBmD39RUGYPf1lgZg9/YXBIgcGAAAAASIHCgAAAAEmB6IAAAABJgfiAAAAAc5RNjUgPSYPh8E2L2UnB6wRHi5yaWIYCAE0D2kH/4/NCD29MCoDzQg9/TAmA80IPb0wKkPNCD39MCZDzQg9vTAqg80IPf0wJoPNCD29MCrDzQg9/TAmw80IPb0wKwPNCD39MCcDzQg9vTArQ80IPf0wJ0PNCD29MCuDzQg9/TAng80IPf2wB8PMPfwDDZg8fhAAAAAAADxASSCvRSQPIDxBEEfBIg+kQSYPoEPbBD3QYTIvJSIPh8A8QyA8QBBFBDxEJTIvBTCvATYvIScHpB3RxDykB6xZmZmZmZmZmDx+EAAAAAAAPKUEQDykJDxBEEfAPEEwR4EiB6YAAAAAPKUFwDylJYA8QRBFQDxBMEUBJ/8kPKUFQDylJQA8QRBEwDxBMESAPKUEwDylJIA8QRBEQDxAMEXWuDylBEEmD4H8PKMFNi8hJwekEdBpmZg8fhAAAAAAADxEBSIPpEA8QBBFJ/8l18EmD4A90Aw8REA8RAcPMzMzMzMzMzMxmZg8fhAAAAAAASCvRSYP4CHIi9sEHdBRmkIoBOgQRdSxI/8FJ/8j2wQd17k2LyEnB6QN1H02FwHQPigE6BBF1DEj/wUn/yHXxSDPAwxvAg9j/w5BJwekCdDdIiwFIOwQRdVtIi0EISDtEEQh1TEiLQRBIO0QREHU9SItBGEg7RBEYdS5Ig8EgSf/Jdc1Jg+AfTYvIScHpA3SbSIsBSDsEEXUbSIPBCEn/yXXuSYPgB+uDSIPBCEiDwQhIg8EISIsMCkgPyEgPyUg7wRvAg9j/w8zMzMzMzMzMzEiNijAAAADp9Hn+/8zMzMxIjYqAAAAA6WR6/v/MzMzMSI2KQAAAAOnUef7/zMzMzEiNilAAAADpxHn+/8zMzMxIjYp4AAAA6bR5/v9AVUiD7CBIi+qKTUBIg8QgXelqiv7/zEBVSIPsIEiL6opNIOhYiv7/kEiDxCBdw8xAVUiD7CBIi+pIg8QgXenJiP7/zEBVSIPsMEiL6kiLAYsQSIlMJCiJVCQgTI0NIoD+/0yLRXCLVWhIi01g6AqI/v+QSIPEMF3DzEBVSIvqSIsBM8mBOAUAAMAPlMGLwV3DzEBTVVdIg+xASIvqSIlNSOgmpf7/SItNcEiJSHBIi72IAAAASItfCOgOpf7/SIlYYEiLRUhIiwhIi1k46Pqk/v9IiVhoSItNSMZEJDgBSMdEJDAAAAAAx0QkKAAAAABIi4WQAAAASIlEJCBMi89Mi4WAAAAASItVeEiLCegCxv7/6LWk/v9Ix0BwAAAAAMdFQAEAAADHRUQBAAAAi0VESIPEQF9dW8PMQFNVV0iD7EBIi+pIiU1I6H+k/v9Ii01wSIlIcEiLvYgAAABIi18I6Gek/v9IiVhgSItFSEiLCEiLWTjoU6T+/0iJWGjoSqT+/4uNqAAAAIlIeEiLTUjGRCQ4AUjHRCQwAAAAAMdEJCgAAAAASIuFkAAAAEiJRCQgTIvPTIuFgAAAAEiLVXhIiwnoVcX+/+gApP7/SMdAcAAAAADHRUABAAAAx0VEAQAAAItFREiDxEBfXVvDzEBTVUiD7ChIi+pIiU0wgH1YAHRsSItFMEiLCEiJTShIi0UogThjc23gdVVIi0Uog3gYBHVLSItFKIF4ICAFkxl0GkiLRSiBeCAhBZMZdA1Ii0UogXggIgWTGXUk6H2j/v9Ii00oSIlIIEiLRTBIi1gI6Gij/v9IiVgo6Oc4//+Qx0UgAAAAAItFIEiDxChdW8PMQFVIg+xASIvq6D6j/v/HQHj+////SIPEQF3DzEBVSIPsIEiL6kyNRSBIi5W4AAAA6C/M/v+QSIPEIF3DzEBTVUiD7ChIi+pIi0046IyY/v+DfSAAdUhIi524AAAAgTtjc23gdTmDexgEdTOBeyAgBZMZdBKBeyAhBZMZdAmBeyAiBZMZdRhIi0so6MGa/v+FwHQLsgFIi8voO5r+/5DoqaL+/0iLjcAAAABIiUgg6Jmi/v9Ii01ASIlIKEiDxChdW8PMQFVIg+wgSIvqTI1NIESLhcgAAABIi5XYAAAA6BnM/v+QSIPEIF3DzEBTVUiD7ChIi+pIi01A6N6X/v+DfSAAdUhIi53YAAAAgTtjc23gdTmDexgEdTOBeyAgBZMZdBKBeyAhBZMZdAmBeyAiBZMZdRhIi0so6BOa/v+FwHQLsgFIi8vojZn+/5Do+6H+/0iLTTBIiUgg6O6h/v9Ii01ISIlIKOjhof7/i43AAAAAiUh4SIPEKF1bw8xAVUiD7CBIi+roGpr+/5BIg8QgXcPMQFVIg+wgSIvq6Kyh/v+DeDAAfgjooaH+//9IMEiDxCBdw8xAVUiD7DBIi+ro4Zn+/5BIg8QwXcPMQFVIg+wwSIvq6HOh/v+DeDAAfgjoaKH+//9IMEiDxDBdw8xAVUiD7CBIi+ozyUiDxCBd6RFe///MQFVIg+wgSIvqSItFSIsISIPEIF3p913//8xAVUiD7CBIi+pIiU0oSIsBiwiJTSQzwIH5Y3Nt4A+UwIlFIItFIEiDxCBdw8xAVUiD7CBIi+pIi0VYiwhIg8QgXemwXf//zEBVSIPsIEiL6rkHAAAASIPEIF3pl13//8xAVUiD7CBIi+pIi0VoiwhIg8QgXel9Xf//zEBVSIPsIEiL6rkFAAAASIPEIF3pZF3//8xAVUiD7CBIi+qAfXAAdAu5AwAAAOhKXf//kEiDxCBdw8xAVUiD7CBIi+pIi01ISIsJSIPEIF3p9Fn//8xAVUiD7CBIi+pIi4WYAAAAiwhIg8QgXekLXf//zEBVSIPsIEiL6rkEAAAASIPEIF3p8lz//8xAVUiD7CBIi+q5CAAAAEiDxCBd6dlc///MQFVIg+wgSIvqSItFSIsISIPEIF3pw63//8xAVUiD7DBIi+qLTWBIg8QwXemsrf//zEBVSIPsMEiL6kiLTUBIg8QwXelcWf//zEBVSIPsIEiL6kiLAYE4BQAAwHQMgTgdAADAdAQzwOsFuAEAAABIg8QgXcPMzMzMQFVIg+wgSIvqSIsBM8mBOAUAAMAPlMGLwUiDxCBdw8wAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACgswIAAAAAALKzAgAAAAAAwLMCAAAAAADUswIAAAAAAOCzAgAAAAAA9rMCAAAAAAAGtAIAAAAAABy0AgAAAAAANrQCAAAAAABMtAIAAAAAAFq0AgAAAAAAarQCAAAAAAB6tAIAAAAAAJS0AgAAAAAAoLQCAAAAAAC6tAIAAAAAAMi0AgAAAAAA2LQCAAAAAADotAIAAAAAAPq0AgAAAAAAELUCAAAAAAAktQIAAAAAADy1AgAAAAAATLUCAAAAAABgtQIAAAAAAHC1AgAAAAAAhrUCAAAAAACqugIAAAAAAJi6AgAAAAAAgroCAAAAAABuugIAAAAAAGC6AgAAAAAAVLoCAAAAAABEugIAAAAAAFS2AgAAAAAAaLYCAAAAAACCtgIAAAAAAJa2AgAAAAAAsrYCAAAAAADQtgIAAAAAAOS2AgAAAAAAALcCAAAAAAAatwIAAAAAADC3AgAAAAAASrcCAAAAAABgtwIAAAAAAHS3AgAAAAAAhrcCAAAAAACUtwIAAAAAAKi3AgAAAAAAurcCAAAAAADStwIAAAAAAOK3AgAAAAAA8rcCAAAAAAAKuAIAAAAAACK4AgAAAAAAOrgCAAAAAABiuAIAAAAAAG64AgAAAAAAfLgCAAAAAACKuAIAAAAAAJS4AgAAAAAAorgCAAAAAAC0uAIAAAAAAMK4AgAAAAAAzrgCAAAAAADauAIAAAAAAOq4AgAAAAAA+LgCAAAAAAAEuQIAAAAAABi5AgAAAAAAKLkCAAAAAAA6uQIAAAAAAES5AgAAAAAAULkCAAAAAABcuQIAAAAAAG65AgAAAAAAgLkCAAAAAACWuQIAAAAAALC5AgAAAAAAyrkCAAAAAADWuQIAAAAAAOS5AgAAAAAA8rkCAAAAAAD8uQIAAAAAAAy6AgAAAAAAHroCAAAAAAAwugIAAAAAAAAAAAAAAAAAsLUCAAAAAAAOtgIAAAAAAPy1AgAAAAAA4LUCAAAAAADStQIAAAAAAMK1AgAAAAAAAAAAAAAAAAA2tgIAAAAAAAAAAAAAAAAANG0AgAEAAAA0bQCAAQAAANDUAYABAAAA8NQBgAEAAADw1AGAAQAAAAAAAAAAAAAA8NgBgAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABkPgGAAQAAAFCjAYABAAAA8MYBgAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACQpAYABAAAAlMoBgAEAAACEPwGAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAqIYCgAEAAADkYACAAQAAAAAAAAAAAAAAcMsCgAEAAAAQzAKAAQAAAKiIAoABAAAAAEkAgAEAAADgSACAAQAAAICJAoABAAAAAEkAgAEAAADgSACAAQAAAGJhZCBhbGxvY2F0aW9uAADYiQKAAQAAAABJAIABAAAA4EgAgAEAAAD/////////////////////IIcCgAEAAAAASQCAAQAAAOBIAIABAAAAoIcCgAEAAAAASQCAAQAAAOBIAIABAAAA//7//f/+//z//v/9//7/+xkSGQsZEhkEGRIZCxkSGQApAACAAQAAAAAAAAAAAAAAAAAAAAAAAAAPAAAAAAAAACAFkxkAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAKQAAgAEAAAAAAAAAAAAAAAAAAAAAAAAADwAAAAAAAAAgBZMZAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADkfQCAAQAAACiIAoABAAAAAEkAgAEAAADgSACAAQAAAGJhZCBleGNlcHRpb24AAAAAAAAAAAAAADD9AYABAAAACAAAAAAAAABA/QGAAQAAAAcAAAAAAAAASP0BgAEAAAAJAAAAAAAAAFj9AYABAAAACgAAAAAAAABo/QGAAQAAAAoAAAAAAAAAeP0BgAEAAAAMAAAAAAAAAIj9AYABAAAADwAAAAAAAACY/QGAAQAAAAkAAAAAAAAApP0BgAEAAAAGAAAAAAAAALD9AYABAAAACQAAAAAAAADA/QGAAQAAAAkAAAAAAAAA0P0BgAEAAAAJAAAAAAAAAOD9AYABAAAABwAAAAAAAADo/QGAAQAAAAoAAAAAAAAA+P0BgAEAAAALAAAAAAAAAAj+AYABAAAACQAAAAAAAAAS/gGAAQAAAAAAAAAAAAAAFP4BgAEAAAAEAAAAAAAAACD+AYABAAAABwAAAAAAAAAo/gGAAQAAAAEAAAAAAAAALP4BgAEAAAACAAAAAAAAADD+AYABAAAAAgAAAAAAAAA0/gGAAQAAAAEAAAAAAAAAOP4BgAEAAAACAAAAAAAAADz+AYABAAAAAgAAAAAAAABA/gGAAQAAAAIAAAAAAAAASP4BgAEAAAAIAAAAAAAAAFT+AYABAAAAAgAAAAAAAABY/gGAAQAAAAEAAAAAAAAAXP4BgAEAAAACAAAAAAAAAGD+AYABAAAAAgAAAAAAAABk/gGAAQAAAAEAAAAAAAAAaP4BgAEAAAABAAAAAAAAAGz+AYABAAAAAQAAAAAAAABw/gGAAQAAAAMAAAAAAAAAdP4BgAEAAAABAAAAAAAAAHj+AYABAAAAAQAAAAAAAAB8/gGAAQAAAAEAAAAAAAAAgP4BgAEAAAACAAAAAAAAAIT+AYABAAAAAQAAAAAAAACI/gGAAQAAAAIAAAAAAAAAjP4BgAEAAAABAAAAAAAAAJD+AYABAAAAAgAAAAAAAACU/gGAAQAAAAEAAAAAAAAAmP4BgAEAAAABAAAAAAAAAJz+AYABAAAAAQAAAAAAAACg/gGAAQAAAAIAAAAAAAAApP4BgAEAAAACAAAAAAAAAKj+AYABAAAAAgAAAAAAAACs/gGAAQAAAAIAAAAAAAAAsP4BgAEAAAACAAAAAAAAALT+AYABAAAAAgAAAAAAAAC4/gGAAQAAAAIAAAAAAAAAvP4BgAEAAAADAAAAAAAAAMD+AYABAAAAAwAAAAAAAADE/gGAAQAAAAIAAAAAAAAAyP4BgAEAAAACAAAAAAAAAMz+AYABAAAAAgAAAAAAAADQ/gGAAQAAAAkAAAAAAAAA4P4BgAEAAAAJAAAAAAAAAPD+AYABAAAABwAAAAAAAAD4/gGAAQAAAAgAAAAAAAAACP8BgAEAAAAUAAAAAAAAACD/AYABAAAACAAAAAAAAAAw/wGAAQAAABIAAAAAAAAASP8BgAEAAAAcAAAAAAAAAGj/AYABAAAAHQAAAAAAAACI/wGAAQAAABwAAAAAAAAAqP8BgAEAAAAdAAAAAAAAAMj/AYABAAAAHAAAAAAAAADo/wGAAQAAACMAAAAAAAAAEAACgAEAAAAaAAAAAAAAADAAAoABAAAAIAAAAAAAAABYAAKAAQAAAB8AAAAAAAAAeAACgAEAAAAmAAAAAAAAAKAAAoABAAAAGgAAAAAAAADAAAKAAQAAAA8AAAAAAAAA0AACgAEAAAADAAAAAAAAANQAAoABAAAABQAAAAAAAADgAAKAAQAAAA8AAAAAAAAA8AACgAEAAAAjAAAAAAAAABQBAoABAAAABgAAAAAAAAAgAQKAAQAAAAkAAAAAAAAAMAECgAEAAAAOAAAAAAAAAEABAoABAAAAGgAAAAAAAABgAQKAAQAAABwAAAAAAAAAgAECgAEAAAAlAAAAAAAAAKgBAoABAAAAJAAAAAAAAADQAQKAAQAAACUAAAAAAAAA+AECgAEAAAArAAAAAAAAACgCAoABAAAAGgAAAAAAAABIAgKAAQAAACAAAAAAAAAAcAICgAEAAAAiAAAAAAAAAJgCAoABAAAAKAAAAAAAAADIAgKAAQAAACoAAAAAAAAA+AICgAEAAAAbAAAAAAAAABgDAoABAAAADAAAAAAAAAAoAwKAAQAAABEAAAAAAAAAQAMCgAEAAAALAAAAAAAAABL+AYABAAAAAAAAAAAAAABQAwKAAQAAABEAAAAAAAAAaAMCgAEAAAAbAAAAAAAAAIgDAoABAAAAEgAAAAAAAACgAwKAAQAAABwAAAAAAAAAwAMCgAEAAAAZAAAAAAAAABL+AYABAAAAAAAAAAAAAABY/gGAAQAAAAEAAAAAAAAAbP4BgAEAAAABAAAAAAAAAKD+AYABAAAAAgAAAAAAAACY/gGAAQAAAAEAAAAAAAAAeP4BgAEAAAABAAAAAAAAACD/AYABAAAACAAAAAAAAADgAwKAAQAAABUAAAAAAAAAX19iYXNlZCgAAAAAAAAAAF9fY2RlY2wAX19zdGRjYWxsAAAAAAAAAF9fdGhpc2NhbGwAAAAAAABfX2Zhc3RjYWxsAAAAAAAAX192ZWN0b3JjYWxsAAAAAF9fcHJlc2VydmVfbm9uZQBfX2NscmNhbGwAAABfX2VhYmkAAAAAAABfX3N3aWZ0XzEAAAAAAAAAX19zd2lmdF8yAAAAAAAAAF9fc3dpZnRfMwAAAAAAAABfX3B0cjY0AF9fcmVzdHJpY3QAAAAAAABfX3VuYWxpZ25lZAAAAAAAcmVzdHJpY3QoAAAAIG5ldwAAAAAAAAAAIGRlbGV0ZQA9AAAAPj4AADw8AAAhAAAAPT0AACE9AABbXQAAAAAAAG9wZXJhdG9yAAAAAC0+AAAqAAAAKysAAC0tAAAtAAAAKwAAACYAAAAtPioALwAAACUAAAA8AAAAPD0AAD4AAAA+PQAALAAAACgpAAB+AAAAXgAAAHwAAAAmJgAAfHwAACo9AAArPQAALT0AAC89AAAlPQAAPj49ADw8PQAmPQAAfD0AAF49AABgdmZ0YWJsZScAAAAAAAAAYHZidGFibGUnAAAAAAAAAGB2Y2FsbCcAYHR5cGVvZicAAAAAAAAAAGBsb2NhbCBzdGF0aWMgZ3VhcmQnAAAAAGBzdHJpbmcnAAAAAAAAAABgdmJhc2UgZGVzdHJ1Y3RvcicAAAAAAABgdmVjdG9yIGRlbGV0aW5nIGRlc3RydWN0b3InAAAAAGBkZWZhdWx0IGNvbnN0cnVjdG9yIGNsb3N1cmUnAAAAYHNjYWxhciBkZWxldGluZyBkZXN0cnVjdG9yJwAAAABgdmVjdG9yIGNvbnN0cnVjdG9yIGl0ZXJhdG9yJwAAAGB2ZWN0b3IgZGVzdHJ1Y3RvciBpdGVyYXRvcicAAAAAYHZlY3RvciB2YmFzZSBjb25zdHJ1Y3RvciBpdGVyYXRvcicAAAAAAGB2aXJ0dWFsIGRpc3BsYWNlbWVudCBtYXAnAAAAAAAA"
"YGVoIHZlY3RvciBjb25zdHJ1Y3RvciBpdGVyYXRvcicAAAAAAAAAAGBlaCB2ZWN0b3IgZGVzdHJ1Y3RvciBpdGVyYXRvcicAYGVoIHZlY3RvciB2YmFzZSBjb25zdHJ1Y3RvciBpdGVyYXRvcicAAGBjb3B5IGNvbnN0cnVjdG9yIGNsb3N1cmUnAAAAAAAAYHVkdCByZXR1cm5pbmcnAGBFSABgUlRUSQAAAAAAAABgbG9jYWwgdmZ0YWJsZScAYGxvY2FsIHZmdGFibGUgY29uc3RydWN0b3IgY2xvc3VyZScAIG5ld1tdAAAAAAAAIGRlbGV0ZVtdAAAAAAAAAGBvbW5pIGNhbGxzaWcnAABgcGxhY2VtZW50IGRlbGV0ZSBjbG9zdXJlJwAAAAAAAGBwbGFjZW1lbnQgZGVsZXRlW10gY2xvc3VyZScAAAAAYG1hbmFnZWQgdmVjdG9yIGNvbnN0cnVjdG9yIGl0ZXJhdG9yJwAAAGBtYW5hZ2VkIHZlY3RvciBkZXN0cnVjdG9yIGl0ZXJhdG9yJwAAAABgZWggdmVjdG9yIGNvcHkgY29uc3RydWN0b3IgaXRlcmF0b3InAAAAYGVoIHZlY3RvciB2YmFzZSBjb3B5IGNvbnN0cnVjdG9yIGl0ZXJhdG9yJwAAAAAAYGR5bmFtaWMgaW5pdGlhbGl6ZXIgZm9yICcAAAAAAABgZHluYW1pYyBhdGV4aXQgZGVzdHJ1Y3RvciBmb3IgJwAAAAAAAAAAYHZlY3RvciBjb3B5IGNvbnN0cnVjdG9yIGl0ZXJhdG9yJwAAAAAAAGB2ZWN0b3IgdmJhc2UgY29weSBjb25zdHJ1Y3RvciBpdGVyYXRvcicAAAAAAAAAAGBtYW5hZ2VkIHZlY3RvciBjb3B5IGNvbnN0cnVjdG9yIGl0ZXJhdG9yJwAAAAAAAGBsb2NhbCBzdGF0aWMgdGhyZWFkIGd1YXJkJwAAAAAAb3BlcmF0b3IgIiIgAAAAAG9wZXJhdG9yIGNvX2F3YWl0AAAAAAAAAG9wZXJhdG9yPD0+AAAAAAAgVHlwZSBEZXNjcmlwdG9yJwAAAAAAAAAgQmFzZSBDbGFzcyBEZXNjcmlwdG9yIGF0ICgAAAAAACBCYXNlIENsYXNzIEFycmF5JwAAAAAAACBDbGFzcyBIaWVyYXJjaHkgRGVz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ZgBpAGwAZQAtAGwAMQAtADIALQA0AAAAYQBwAGkALQBtAHMALQB3AGkAbgAtAGMAbwByAGUALQBmAGkAbABlAC0AbAAxAC0AMgAtADIAAABhAHAAaQAtAG0AcwAtAHcAaQBuAC0AYwBvAHIAZQAtAGwAbwBjAGEAbABpAHoAYQB0AGkAbwBuAC0AbAAxAC0AMgAtADEAAAAAAAAAAAAAAGEAcABpAC0AbQBzAC0AdwBpAG4ALQBjAG8AcgBlAC0AbABvAGMAYQBsAGkAegBhAHQAaQBvAG4ALQBvAGIAcwBvAGwAZQB0AGUALQBsADEALQAyAC0AMAAAAAAAAAAAAGEAcABpAC0AbQBzAC0AdwBpAG4ALQBjAG8AcgBlAC0AcAByAG8AYwBlAHMAcwB0AGgAcgBlAGEAZABzAC0AbAAxAC0AMQAtADIAAAAAAAAAYQBwAGkALQBtAHMALQB3AGkAbgAtAGMAbwByAGUALQBzAHQAcgBpAG4AZwAtAGwAMQAtADEALQAwAAAAAAAAAGEAcABpAC0AbQBzAC0AdwBpAG4ALQBjAG8AcgBlAC0AcwB5AHMAaQBuAGYAbwAtAGwAMQAtADIALQAxAAAAAABhAHAAaQAtAG0AcwAtAHcAaQBuAC0AYwBvAHIAZQAtAHcAaQBuAHIAdAAtAGwAMQAtADEALQAwAAAAAAAAAAAAYQBwAGkALQBtAHMALQB3AGkAbgAtAGMAbwByAGUALQB4AHMAdABhAHQAZQAtAGwAMgAtADEALQAwAAAAAAAAAGEAcABpAC0AbQBzAC0AdwBpAG4ALQByAHQAYwBvAHIAZQAtAG4AdAB1AHMAZQByAC0AdwBpAG4AZABvAHcALQBsADEALQAxAC0AMAAAAAAAYQBwAGkALQBtAHMALQB3AGkAbgAtAHMAZQBjAHUAcgBpAHQAeQAtAHMAeQBzAHQAZQBtAGYAdQBuAGMAdABpAG8AbgBzAC0AbAAxAC0AMQAtADAAAAAAAAAAAAAAAAAAZQB4AHQALQBtAHMALQB3AGkAbgAtAG4AdAB1AHMAZQByAC0AZABpAGEAbABvAGcAYgBvAHgALQBsADEALQAxAC0AMAAAAAAAAAAAAAAAAABlAHgAdAAtAG0AcwAtAHcAaQBuAC0AbgB0AHUAcwBlAHIALQB3AGkAbgBkAG8AdwBzAHQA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AQAAAEMIAAAAAAAA4EACgAEAAABrCAAAAAAAAPhAAoABAAAAAQwAAAAAAAAIQQKAAQAAAAQMAAAAAAAAGEECgAEAAAAHDAAAAAAAAChBAoABAAAACQwAAAAAAAA4QQKAAQAAAAoMAAAAAAAASEECgAEAAAAMDAAAAAAAAFhBAoABAAAAGgwAAAAAAABoQQKAAQAAADsMAAAAAAAAgEECgAEAAABrDAAAAAAAAJBBAoABAAAAARAAAAAAAACgQQKAAQAAAAQQAAAAAAAAsEECgAEAAAAHEAAAAAAAAMBBAoABAAAACRAAAAAAAADQQQKAAQAAAAoQAAAAAAAA4EECgAEAAAAMEAAAAAAAAPBBAoABAAAAGhAAAAAAAAAAQgKAAQAAADsQAAAAAAAAEEICgAEAAAABFAAAAAAAACBCAoABAAAABBQAAAAAAAAwQgKAAQAAAAcUAAAAAAAAQEICgAEAAAAJFAAAAAAAAFBCAoABAAAAChQAAAAAAABgQgKAAQAAAAwUAAAAAAAAcEICgAEAAAAaFAAAAAAAAIBCAoABAAAAOxQAAAAAAACYQgKAAQAAAAEYAAAAAAAAqEICgAEAAAAJGAAAAAAAALhCAoABAAAAChgAAAAAAADIQgKAAQAAAAwYAAAAAAAA2EICgAEAAAAaGAAAAAAAAOhCAoABAAAAOxgAAAAAAAAAQwKAAQAAAAEcAAAAAAAAEEMCgAEAAAAJHAAAAAAAACBDAoABAAAAChwAAAAAAAAwQwKAAQAAABocAAAAAAAAQEMCgAEAAAA7HAAAAAAAAFhDAoABAAAAASAAAAAAAABoQwKAAQAAAAkgAAAAAAAAeEMCgAEAAAAKIAAAAAAAAIhDAoABAAAAOyAAAAAAAACYQwKAAQAAAAEkAAAAAAAAqEMCgAEAAAAJJAAAAAAAALhDAoABAAAACiQAAAAAAADIQwKAAQAAADskAAAAAAAA2EMCgAEAAAABKAAAAAAAAOhDAoABAAAACSgAAAAAAAD4QwKAAQAAAAooAAAAAAAACEQCgAEAAAABLAAAAAAAABhEAoABAAAACSwAAAAAAAAoRAKAAQAAAAosAAAAAAAAOEQCgAEAAAABMAAAAAAAAEhEAoABAAAACTAAAAAAAABYRAKAAQAAAAowAAAAAAAAaEQCgAEAAAABNAAAAAAAAHhEAoABAAAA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AAAAAMK1AgAAAAAAAAAAAAAAAAA2tgIAAAAAAAAAAAAAAAAABQZWaXJ0dWFsUHJvdGVjdAAAAgZWaXJ0dWFsRnJlZQAyAkdldEN1cnJlbnRQcm9jZXNzAEsGV3JpdGVGaWxlAJQCR2V0TW9kdWxlSGFuZGxlRXhXAAD/BVZpcnR1YWxBbGxvYwAAkQJHZXRNb2R1bGVGaWxlTmFtZVcAAFUCR2V0RW52aXJvbm1lbnRWYXJpYWJsZVcAEAZXYWl0Rm9yU2luZ2xlT2JqZWN0ANoAQ3JlYXRlRmlsZVcAzgBDcmVhdGVFdmVudFcAAH0CR2V0TGFzdEVycm9yAADYBFJlbGVhc2VTUldMb2NrRXhjbHVzaXZlAEgFU2V0RXZlbnQAAAAAQWNxdWlyZVNSV0xvY2tFeGNsdXNpdmUAlABDbG9zZUhhbmRsZQAEA0dldFN5c3RlbUluZm8AAwFDcmVhdGVUaHJlYWQAAM0CR2V0UHJvY0FkZHJlc3MAADMCR2V0Q3VycmVudFByb2Nlc3NJZACVAkdldE1vZHVsZUhhbmRsZVcAALoBRmx1c2hJbnN0cnVjdGlvbkNhY2hlAAcGVmlydHVhbFF1ZXJ5AADJAENyZWF0ZURpcmVjdG9yeVcAAH4CR2V0TG9jYWxUaW1lAAA3BldpZGVDaGFyVG9NdWx0aUJ5dGUANAFEaXNhYmxlVGhyZWFkTGlicmFyeUNhbGxzAEtFUk5FTDMyLmRsbAAA+QFHZXRXaW5kb3dUZXh0VwAAMQFHZXRDbGFzc05hbWVXAAoBRW51bVdpbmRvd3MAewNTZXRXaW5kb3dEaXNwbGF5QWZmaW5pdHkAAE4CSXNXaW5kb3dWaXNpYmxlAPoBR2V0V2luZG93VGhyZWFkUHJvY2Vzc0lkAABVU0VSMzIuZGxsAAAGAEQzRDExQ3JlYXRlRGV2aWNlAGQzZDExLmRsbAD1BFJ0bENhcHR1cmVDb250ZXh0AP0EUnRsTG9va3VwRnVuY3Rpb25FbnRyeQAABAVSdGxWaXJ0dWFsVW53aW5kAADmBVVuaGFuZGxlZEV4Y2VwdGlvbkZpbHRlcgAApAVTZXRVbmhhbmRsZWRFeGNlcHRpb25GaWx0ZXIAxAVUZXJtaW5hdGVQcm9jZXNzAACoA0lzUHJvY2Vzc29yRmVhdHVyZVByZXNlbnQAcARRdWVyeVBlcmZvcm1hbmNlQ291bnRlcgA3AkdldEN1cnJlbnRUaHJlYWRJZAAACgNHZXRTeXN0ZW1UaW1lQXNGaWxlVGltZQCKA0luaXRpYWxpemVTTGlzdEhlYWQAoANJc0RlYnVnZ2VyUHJlc2VudADxAkdldFN0YXJ0dXBJbmZvVwADBVJ0bFVud2luZEV4AP8EUnRsUGNUb0ZpbGVIZWFkZXIAhwRSYWlzZUV4Y2VwdGlvbgAAjgNJbnRlcmxvY2tlZEZsdXNoU0xpc3QAZAVTZXRMYXN0RXJyb3IAAEUBRW5jb2RlUG9pbnRlcgBJAUVudGVyQ3JpdGljYWxTZWN0aW9uAADgA0xlYXZlQ3JpdGljYWxTZWN0aW9uAAAjAURlbGV0ZUNyaXRpY2FsU2VjdGlvbgCGA0luaXRpYWxpemVDcml0aWNhbFNlY3Rpb25BbmRTcGluQ291bnQA1gVUbHNBbGxvYwAA2AVUbHNHZXRWYWx1ZQDZBVRsc1NldFZhbHVlANcFVGxzRnJlZQDFAUZyZWVMaWJyYXJ5AOYDTG9hZExpYnJhcnlFeFcAAHgBRXhpdFByb2Nlc3MAcANIZWFwRnJlZQAAbANIZWFwQWxsb2MA8wJHZXRTdGRIYW5kbGUAAGoCR2V0RmlsZVR5cGUAjwFGaW5kQ2xvc2UAlQFGaW5kRmlyc3RGaWxlRXhXAACmAUZpbmROZXh0RmlsZVcArgNJc1ZhbGlkQ29kZVBhZ2UAzAFHZXRBQ1AAALYCR2V0T0VNQ1AAANsBR2V0Q1BJbmZvAPABR2V0Q29tbWFuZExpbmVBAPEBR2V0Q29tbWFuZExpbmVXABIETXVsdGlCeXRlVG9XaWRlQ2hhcgBTAkdldEVudmlyb25tZW50U3RyaW5nc1cAAMQBRnJlZUVudmlyb25tZW50U3RyaW5nc1cAtAFGbHNBbGxvYwAAtgFGbHNHZXRWYWx1ZQC3AUZsc1NldFZhbHVlALUBRmxzRnJlZQDUA0xDTWFwU3RyaW5nVwAA1AJHZXRQcm9jZXNzSGVhcAAA+AJHZXRTdHJpbmdUeXBlVwAAVQVTZXRGaWxlUG9pbnRlckV4AAB/BVNldFN0ZEhhbmRsZQAAdQNIZWFwU2l6ZQAAcwNIZWFwUmVBbGxvYwC5AUZsdXNoRmlsZUJ1ZmZlcnMAABoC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QKpIqlCqWKpgqmiqcKp4qtiq4KroqvCqQKtIq1CrWKtgq2ircKt4q4CriKuQq5iroKuoq7CruKvAq8ir0KvYq+CrAAAAIAIAqAAAABirKKs4q0irWKtoq3iriKuYq6iruKvIq9ir6Kv4qwisGKworDisSKxYrGiseKyIrJisqKy4rMis2KzorPisCK0YrSitOK1IrVitaK14rYitmK2orbityK3Yreit+K0IrhiuKK44rkiuWK5orniuiK6YrqiuuK7Irtiu6K74rgivGK8orzivSK9Yr2iveK+Ir5ivqK+4r8iv2K/or/ivAAAAMAIANAEAAAigGKAooDigSKBYoGigeKCIoJigqKC4oMig2KDooPigCKEYoSihOKFIoVihaKF4oYihmKGoobihyKHYoeih+KEIohiiKKI4okiiWKJooniiiKKYoqiiuKLIotii6KL4ogijGKMoozijSKNYo2ijeKOIo5ijqKO4o8ij2KPoo/ijCKQYpCikOKRIpFikaKR4pIikmKSopLikyKTYpOik+KQIpRilKKU4pUilWKVopXiliKWYpailuKXIpdil6KX4pQimGKYopjimSKZYpmimeKaIppimqKa4psim2KbopvimCKcYpyinOKdIp1inaKd4p4inmKeop7inyKfYp+in+KcIqBioKKg4qEioWKhoqHioiKiYqKiouKjIqNio6Kj4qAipGKkoqTipSKkAAABAAgBcAQAAYKVwpYClkKWgpbClwKXQpeCl8KUAphCmIKYwpkCmUKZgpnCmgKaQpqCmsKbAptCm4KbwpgCnEKcgpzCnQKdQp2CncKeAp5CnoKewp8Cn0Kfgp/CnAKgQqCCoMKhAqFCoYKhwqICokKigqLCowKjQqOCo8KgAqRCpIKkwqUCpUKlgqXCpgKmQqaCpsKnAqdCp4KnwqQCqEKogqjCqQKpQqmCqcKqAqpCqoKqwqsCq0KrgqvCqAKsQqyCrMKtAq1CrYKtwq4CrkKugq7CrwKvQq+Cr8KsArBCsIKwwrECsUKxgrHCsgKyQrKCssKzArNCs4KzwrACtEK0grTCtQK1QrWCtcK2ArZCtoK2wrcCt0K3grfCtAK4QriCuMK5ArlCuYK5wroCukK6grrCuwK7QruCu8K4ArxCvIK8wr0CvUK9gr3CvgK+Qr6CvsK/Ar9Cv4K/wrwBQAgB8AAAAAKAQoCCgMKBAoFCgYKBwoICgkKCgoLCgwKDQoOCg8KAAoRChIKEwoUChUKFgoXChgKGQoaChsKHAodCh4KHwoQCiEKIgojCiQKJQomCicKKAopCioKKwosCi0KLgovCiAKMQoyCjMKNAo1CjYKNwo4CjkKMAcAIAFAAAAMCvyK/Qr9iv4K/orwCAAgAwAAAAMKA4oECgSKBQoFigYKD4oxCkGKSgpLikwKTIpNCk2KSApoimkKaYpgDAAgBUAAAAoKDooAihKKFIoWihmKGwobihwKH4oQCicKh4qICoiKiQqJiooKioqLCouKjIqNCo2KjgqOio8Kj4qACpSKpwqpiqwKroqhCrQKsAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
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
