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
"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uA4CgAEAAAABAAAAAAAAALwOAoABAAAAAgAAAAAAAADADgKAAQAAAAIAAAAAAAAAxA4CgAEAAAABAAAAAAAAAMgOAoABAAAAAQAAAAAAAADMDgKAAQAAAAEAAAAAAAAA0A4CgAEAAAADAAAAAAAAANQOAoABAAAAAQAAAAAAAADYDgKAAQAAAAEAAAAAAAAA3A4CgAEAAAABAAAAAAAAAOAOAoABAAAAAgAAAAAAAADkDgKAAQAAAAEAAAAAAAAA6A4CgAEAAAACAAAAAAAAAOwOAoABAAAAAQAAAAAAAADwDgKAAQAAAAIAAAAAAAAA9A4CgAEAAAABAAAAAAAAAPgOAoABAAAAAQAAAAAAAAD8DgKAAQAAAAEAAAAAAAAAAA8CgAEAAAACAAAAAAAAAAQPAoABAAAAAgAAAAAAAAAIDwKAAQAAAAIAAAAAAAAADA8CgAEAAAACAAAAAAAAABAPAoABAAAAAgAAAAAAAAAUDwKAAQAAAAIAAAAAAAAAGA8CgAEAAAACAAAAAAAAABwPAoABAAAAAwAAAAAAAAAgDwKAAQAAAAMAAAAAAAAAJA8CgAEAAAACAAAAAAAAACgPAoABAAAAAgAAAAAAAAAsDwKAAQAAAAIAAAAAAAAAMA8CgAEAAAAJAAAAAAAAAEAPAoABAAAACQAAAAAAAABQDwKAAQAAAAcAAAAAAAAAWA8CgAEAAAAIAAAAAAAAAGgPAoABAAAAFAAAAAAAAACADwKAAQAAAAgAAAAAAAAAkA8CgAEAAAASAAAAAAAAAKgPAoABAAAAHAAAAAAAAADIDwKAAQAAAB0AAAAAAAAA6A8CgAEAAAAcAAAAAAAAAAgQAoABAAAAHQAAAAAAAAAoEAKAAQAAABwAAAAAAAAASBACgAEAAAAjAAAAAAAAAHAQAoABAAAAGgAAAAAAAACQEAKAAQAAACAAAAAAAAAAuBACgAEAAAAfAAAAAAAAANgQAoABAAAAJgAAAAAAAAAAEQKAAQAAABoAAAAAAAAAIBECgAEAAAAPAAAAAAAAADARAoABAAAAAwAAAAAAAAA0EQKAAQAAAAUAAAAAAAAAQBECgAEAAAAPAAAAAAAAAFARAoABAAAAIwAAAAAAAAB0EQKAAQAAAAYAAAAAAAAAgBECgAEAAAAJAAAAAAAAAJARAoABAAAADgAAAAAAAACgEQKAAQAAABoAAAAAAAAAwBECgAEAAAAcAAAAAAAAAOARAoABAAAAJQAAAAAAAAAIEgKAAQAAACQAAAAAAAAAMBICgAEAAAAlAAAAAAAAAFgSAoABAAAAKwAAAAAAAACIEgKAAQAAABoAAAAAAAAAqBICgAEAAAAgAAAAAAAAANASAoABAAAAIgAAAAAAAAD4EgKAAQAAACgAAAAAAAAAKBMCgAEAAAAqAAAAAAAAAFgTAoABAAAAGwAAAAAAAAB4EwKAAQAAAAwAAAAAAAAAiBMCgAEAAAARAAAAAAAAAKATAoABAAAACwAAAAAAAAByDgKAAQAAAAAAAAAAAAAAsBMCgAEAAAARAAAAAAAAAMgTAoABAAAAGwAAAAAAAADoEwKAAQAAABIAAAAAAAAAABQCgAEAAAAcAAAAAAAAACAUAoABAAAAGQAAAAAAAAByDgKAAQAAAAAAAAAAAAAAuA4CgAEAAAABAAAAAAAAAMwOAoABAAAAAQAAAAAAAAAADwKAAQAAAAIAAAAAAAAA+A4CgAEAAAABAAAAAAAAANgOAoABAAAAAQAAAAAAAACADwKAAQAAAAgAAAAAAAAAQBQCgAEAAAAVAAAAAAAAAF9fYmFzZWQoAAAAAAAAAABfX2NkZWNsAF9fc3RkY2FsbAAAAAAAAABfX3RoaXNjYWxsAAAAAAAAX19mYXN0Y2FsbAAAAAAAAF9fdmVjdG9yY2FsbAAAAABfX3ByZXNlcnZlX25vbmUAX19jbHJjYWxsAAAAX19lYWJpAAAAAAAAX19zd2lmdF8xAAAAAAAAAF9fc3dpZnRfMgAAAAAAAABfX3N3aWZ0XzMAAAAAAAAAX19wdHI2NABfX3Jlc3RyaWN0AAAAAAAAX191bmFsaWduZWQAAAAAAHJlc3RyaWN0KAAAACBuZXcAAAAAAAAAACBkZWxldGUAPQAAAD4+AAA8PAAAIQAAAD09AAAhPQAAW10AAAAAAABvcGVyYXRvcgAAAAAtPgAAKgAAACsrAAAtLQAALQAAACsAAAAmAAAALT4qAC8AAAAlAAAAPAAAADw9AAA+AAAAPj0AACwAAAAoKQAAfgAAAF4AAAB8AAAAJiYAAHx8AAAqPQAAKz0AAC09AAAvPQAAJT0AAD4+PQA8PD0AJj0AAHw9AABePQAAYHZmdGFibGUnAAAAAAAAAGB2YnRhYmxlJwAAAAAAAABgdmNhbGwnAGB0eXBlb2YnAAAAAAAAAABgbG9jYWwgc3RhdGljIGd1YXJkJwAAAABgc3RyaW5nJwAAAAAAAAAAYHZiYXNlIGRlc3RydWN0b3InAAAAAAAAYHZlY3RvciBkZWxldGluZyBkZXN0cnVjdG9yJwAAAABgZGVmYXVsdCBjb25zdHJ1Y3RvciBjbG9zdXJlJwAAAGBzY2FsYXIgZGVsZXRpbmcgZGVzdHJ1Y3RvcicAAAAAYHZlY3RvciBjb25zdHJ1Y3RvciBpdGVyYXRvcicAAABgdmVjdG9yIGRlc3RydWN0b3IgaXRlcmF0b3InAAAAAGB2ZWN0b3IgdmJhc2UgY29uc3RydWN0b3IgaXRlcmF0b3InAAAAAABgdmlydHVhbCBkaXNwbGFjZW1lbnQgbWFwJwAAAAAAAGBlaCB2ZWN0b3IgY29uc3RydWN0b3IgaXRlcmF0b3InAAAAAAAAAABgZWggdmVjdG9yIGRlc3RydWN0b3IgaXRlcmF0b3InAGBlaCB2ZWN0b3IgdmJhc2UgY29uc3RydWN0b3IgaXRlcmF0b3InAABgY29weSBjb25zdHJ1Y3RvciBjbG9zdXJlJwAAAAAAAGB1ZHQgcmV0dXJuaW5nJwBgRUgAYFJUVEkAAAAAAAAAYGxvY2FsIHZmdGFibGUnAGBsb2NhbCB2ZnRhYmxlIGNvbnN0cnVjdG9yIGNsb3N1cmUnACBuZXdbXQAAAAAAACBkZWxldGVbXQAAAAAAAABgb21uaSBjYWxsc2lnJwAAYHBsYWNlbWVudCBkZWxldGUgY2xvc3VyZScAAAAAAABgcGxhY2VtZW50IGRlbGV0ZVtdIGNsb3N1cmUnAAAAAGBtYW5hZ2VkIHZlY3RvciBjb25zdHJ1Y3RvciBpdGVyYXRvcicAAABgbWFuYWdlZCB2ZWN0b3IgZGVzdHJ1Y3RvciBpdGVyYXRvcicAAAAAYGVoIHZlY3RvciBjb3B5IGNvbnN0cnVjdG9yIGl0ZXJhdG9yJwAAAGBlaCB2ZWN0b3IgdmJhc2UgY29weSBjb25zdHJ1Y3RvciBpdGVyYXRvcicAAAAAAGBkeW5hbWljIGluaXRpYWxpemVyIGZvciAnAAAAAAAAYGR5bmFtaWMgYXRleGl0IGRlc3RydWN0b3IgZm9yICcAAAAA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AAAAAPBPAoABAAAAWgQAAAAAAAAAUAKAAQAAAGUEAAAAAAAAEFACgAEAAABrBAAAAAAAACBQAoABAAAAbAQAAAAAAAAwUAKAAQAAAIEEAAAAAAAAQFACgAEAAAABCAAAAAAAAFBQAoABAAAABAgAAAAAAABoKwKAAQAAAAcIAAAAAAAAYFACgAEAAAAJCAAAAAAAAHBQAoABAAAACggAAAAAAACAUAKAAQAAAAwIAAAAAAAAkFACgAEAAAAQCAAAAAAAAKBQAoABAAAAEwgAAAAAAACwUAKAAQAAABQIAAAAAAAAwFACgAEAAAAWCAAAAAAAANBQAoABAAAAGggAAAAAAADgUAKAAQAAAB0IAAAAAAAA+FACgAEAAAAsCAAAAAAAAAhRAoABAAAAOwgAAAAAAAAgUQKAAQAAAD4IAAAAAAAAMFECgAEAAABDCAAAAAAAAEBRAoABAAAAawgAAAAAAABYUQKAAQAAAAEMAAAAAAAAaFECgAEAAAAEDAAAAAAAAHhRAoABAAAABwwAAAAAAACIUQKAAQAAAAkMAAAAAAAAmFECgAEAAAAKDAAAAAAAAKhRAoABAAAADAwAAAAAAAC4UQKAAQAAABoMAAAAAAAAyFECgAEAAAA7DAAAAAAAAOBRAoABAAAAawwAAAAAAADwUQKAAQAAAAEQAAAAAAAAAFICgAEAAAAEEAAAAAAAABBSAoABAAAABxAAAAAAAAAgUgKAAQAAAAkQAAAAAAAAMFICgAEAAAAKEAAAAAAAAEBSAoABAAAADBAAAAAAAABQUgKAAQAAABoQAAAAAAAAYFICgAEAAAA7EAAAAAAAAHBSAoABAAAAARQAAAAAAACAUgKAAQAAAAQUAAAAAAAAkFICgAEAAAAHFAAAAAAAAKBSAoABAAAACRQAAAAAAACwUgKAAQAAAAoUAAAAAAAAwFICgAEAAAAMFAAAAAAAANBSAoABAAAAGhQAAAAAAADgUgKAAQAAADsUAAAAAAAA+FICgAEAAAABGAAAAAAAAAhTAoABAAAACRgAAAAAAAAYUwKAAQAAAAoYAAAAAAAAKFMCgAEAAAAMGAAAAAAAADhTAoABAAAAGhgAAAAAAABIUwKAAQAAADsYAAAAAAAAYFMCgAEAAAABHAAAAAAAAHBTAoABAAAACRwAAAAAAACAUwKAAQAAAAocAAAAAAAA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cmVzcwAAMwJHZXRDdXJyZW50UHJvY2Vzc0lkAJUCR2V0TW9kdWxlSGFuZGxlVwAAugFGbHVzaEluc3RydWN0aW9uQ2FjaGUALANHZXRUaWNrQ291bnQAAAcGVmlydHVhbFF1ZXJ5AADJAENyZWF0ZURpcmVjdG9yeVcAAH4CR2V0TG9jYWxUaW1lAAA3BldpZGVDaGFyVG9NdWx0aUJ5dGUANAFEaXNhYmxlVGhyZWFkTGlicmFyeUNhbGxzAEtFUk5FTDMyLmRsbAAAQgFHZXRDdXJzb3JQb3MAAP8CUmVsZWFzZURDAEEBR2V0Q3Vyc29ySW5mbwBgAUdldEljb25JbmZvAEMBR2V0REMA+QFHZXRXaW5kb3dUZXh0VwAAMQFHZXRDbGFzc05hbWVXAAoBRW51bVdpbmRvd3MAewNTZXRXaW5kb3dEaXNwbGF5QWZmaW5pdHkAAE4CSXNXaW5kb3dWaXNpYmxlAPoBR2V0V2luZG93VGhyZWFkUHJvY2Vzc0lkAABVU0VSMzIuZGxsAACPAURlbGV0ZU9iamVjdAAAvQJHZXRPYmplY3RXAACMAURlbGV0ZURDAACKAkdldERJQml0cwAxAENyZWF0ZUNvbXBhdGlibGVEQwAAdANTZWxlY3RPYmplY3QAAEdESTMyLmRsbAAGAEQzRDExQ3JlYXRlRGV2aWNlAGQzZDExLmRsbAD1BFJ0bENhcHR1cmVDb250ZXh0AP0EUnRsTG9va3VwRnVuY3Rpb25FbnRyeQAABAVSdGxWaXJ0dWFsVW53aW5kAADmBVVuaGFuZGxlZEV4Y2VwdGlvbkZpbHRlcgAApAVTZXRVbmhhbmRsZWRFeGNlcHRpb25GaWx0ZXIAxAVUZXJtaW5hdGVQcm9jZXNzAACoA0lzUHJvY2Vzc29yRmVhdHVyZVByZXNlbnQAcARRdWVyeVBlcmZvcm1hbmNlQ291bnRlcgA3AkdldEN1cnJlbnRUaHJlYWRJZAAACgNHZXRTeXN0ZW1UaW1lQXNGaWxlVGltZQCKA0luaXRpYWxpemVTTGlzdEhlYWQAoANJc0RlYnVnZ2VyUHJlc2VudADxAkdldFN0YXJ0dXBJbmZvVwADBVJ0bFVud2luZEV4AP8EUnRsUGNUb0ZpbGVIZWFkZXIAhwRSYWlzZUV4Y2VwdGlvbgAAjgNJbnRl"
"cmxvY2tlZEZsdXNoU0xpc3QAZAVTZXRMYXN0RXJyb3IAAEUBRW5jb2RlUG9pbnRlcgBJAUVudGVyQ3JpdGljYWxTZWN0aW9uAADgA0xlYXZlQ3JpdGljYWxTZWN0aW9uAAAjAURlbGV0ZUNyaXRpY2FsU2VjdGlvbgCGA0luaXRpYWxpemVDcml0aWNhbFNlY3Rpb25BbmRTcGluQ291bnQA1gVUbHNBbGxvYwAA2AVUbHNHZXRWYWx1ZQDZBVRsc1NldFZhbHVlANcFVGxzRnJlZQDFAUZyZWVMaWJyYXJ5AOYDTG9hZExpYnJhcnlFeFcAAHgBRXhpdFByb2Nlc3MAcANIZWFwRnJlZQAAbANIZWFwQWxsb2MA8wJHZXRTdGRIYW5kbGUAAGoCR2V0RmlsZVR5cGUAjwFGaW5kQ2xvc2UAlQFGaW5kRmlyc3RGaWxlRXhXAACmAUZpbmROZXh0RmlsZVcArgNJc1ZhbGlkQ29kZVBhZ2UAzAFHZXRBQ1AAALYCR2V0T0VNQ1AAANsBR2V0Q1BJbmZvAPABR2V0Q29tbWFuZExpbmVBAPEBR2V0Q29tbWFuZExpbmVXABIETXVsdGlCeXRlVG9XaWRlQ2hhcgBTAkdldEVudmlyb25tZW50U3RyaW5nc1cAAMQBRnJlZUVudmlyb25tZW50U3RyaW5nc1cAtAFGbHNBbGxvYwAAtgFGbHNHZXRWYWx1ZQC3AUZsc1NldFZhbHVlALUBRmxzRnJlZQDUA0xDTWFwU3RyaW5nVwAA1AJHZXRQcm9jZXNzSGVhcAAA+AJHZXRTdHJpbmdUeXBlVwAAVQVTZXRGaWxlUG9pbnRlckV4AAB/BVNldFN0ZEhhbmRsZQAAdQNIZWFwU2l6ZQAAcwNIZWFwUmVBbGxvYwC5AUZsdXNoRmlsZUJ1ZmZlcnMAABoCR2V0Q29uc29sZU91dHB1dENQAAAWAkdldENvbnNvbGVNb2RlAABKBldyaXRlQ29uc29sZVcAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAMqLfLZkrAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM1dINJm1P///////wAAAAD//////////wEAAAACAAAAAAAIAAAAAAAAAAACAAAAAP////8AAAAAAAAAAAAAAAACAAAAAAAAAAAAAAAAAAAADAAAAAgAAAD/////AAAAAFAjAoABAAAAAQAAAAAAAAABAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAjiAoABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACOICgAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAI4gKAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAjiAoABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACOICgAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAcOgCgAEAAAAAAAAAAAAAAAAAAAAAAAAA0CUCgAEAAABQJwKAAQAAANAbAoABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAoOACgAEAAAAg4wKAAQAAAEMAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABIAAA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MBcAAMYXAABwogIAxhcAANkXAACAogIA2RcAAPcXAABwogIAABgAAHAYAACcogIAcBgAAJ4ZAACwogIAnhkAACcaAADcogIAJxoAAPwaAAD8ogIA/BoAABcbAAAoowIAIBsAAHgbAAA4owIAeBsAAMMbAABQowIAwxsAAEscAABsowIASxwAAD8dAACAowIAPx0AAK8dAACUowIArx0AAMcdAACkowIAxx0AAOMdAAC0owIA8B0AADceAADEowIANx4AABonAADcowIAGicAADYnAAD8owIAQCcAANUnAAAMpAIA4CcAAGAoAAAgpAIAYCgAAOcoAAA0pAIA5ygAAEYpAABQpAIARikAAGEpAABkpAIAcCkAAJwpAAB0pAIAnCkAAHsqAACMpAIAeyoAAHwqAACkpAIAgCoAAKcqAAC0pAIApyoAAA0rAADApAIADSsAADIrAADUpAIAQCsAAHkrAADopAIAeSsAAPErAAAApQIA8SsAAAwsAAAUpQIAECwAAHUsAAAkpQIAdSwAANwtAAA4pQIA3C0AAPctAABcpQIAAC4AACouAABspQIAKi4AAGMuAACApQIAYy4AAC0vAACUpQIALS8AADkvAACwpQIAOS8AAFIvAADApQIAYC8AAL4wAADQpQIAwDAAAC4yAADopQIAMDIAAH0yAAAApgIAfTIAAMozAAAUpgIAyjMAAOQzAAAopgIA8DMAADU0AAA4pgIANTQAAPA0AABQpgIA8DQAAHY1AABkpgIAdjUAAJY1AAB8pgIAljUAALM1AACMpgIAwDUAAAU2AACcpgIABTYAACo3AAC4pgIAKjcAAEk3AADMpgIAUDcAACU5AADcpgIAMDkAAH85AAD0pgIAfzkAAEk7AAAQpwIASTsAAGo7AAAkpwIAcDsAAPs7AAA0pwIA+zsAACU9AABIpwIAJT0AAEI9AABwpwIAUD0AAIw9AACApwIAjD0AAKY+AACYpwIApj4AAME+AACspwIA0D4AAAg/AAC8pwIACD8AAME/AADQpwIAwT8AANs/AADkpwIA4D8AAAxAAAD0pwIADEAAAHtEAAAIqAIAe0QAAJBEAAA0qAIAkEQAAOpGAABEqAIA8EYAAKlIAABUqAIAsEgAANBIAABsqAIA0EgAAPtIAACAqAIA+0gAAMtJAACUqAIAy0kAAORJAACwqAIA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0KbgpvCmAKcQpyCnMKdAp1CnYKdwp4CnkKegp7CnwKfQp+Cn8KcAqBCoIKgwqECoUKhgqHCogKiQqKCosKjAqNCo4KjwqACpEKkgqTCpQKlQqWCpcKmAqZCpoKmwqcCp0KngqfCpAKoQqiCqMKpAqlCqYKpwqoCqkKqgqrCqwKrQquCq8KoAqxCrIKswq0CrUKtgq3CrgKuQq6CrsKvAq9Cr4KvwqwCsEKwgrDCsQKxQrGCscKyArJCsoKywrMCs0KzgrPCsAK0QrSCtMK1ArVCtYK1wrYCtABACAPAAAABYpGCkaKRgqXCpgKmIqZCpmKmgqaipsKm4qcip0KnYqeCp6KnwqfipAKoYqiiqOKpAqkiqUKpYqtCr2Kvgq+ir8Kv4qwCsCKwQrBisIKworDCsOKxArEisUKxYrGCsaKxwrHisgKyIrJCsmKygrKissKy4rMCsyKzQrNis4KzorPCs+KwArQitEK0YrSCtMK04rUCtSK1QrVitYK1orXCteK2ArYitkK2YraCtqK2wrbitwK3IrdCt2K3greit8K34rQCuCK4QrhiuIK4orjCuOK5ArkiuUK5YrmCuaK5wrniugK6IrgAAACACAFwAAABgqmiqcKp4qoCqiKqQqpiqoKqoqrCquKrAqsiq0KrYqjirQKtIq1CroKuoq7CruKvAq8ir0KvYq+Cr6Kvwq/irAKwIrBCsGKwgrCisMKw4rECsAAAAMAIAnAAAAHiriKuYq6iruKvIq9ir6Kv4qwisGKworDisSKxYrGiseKyIrJisqKy4rMis2KzorPisCK0YrSitOK1IrVitaK14rYitmK2orbityK3Yreit+K0IrhiuKK44rkiuWK5orniuiK6YrqiuuK7Irtiu6K74rgivGK8orzivSK9Yr2iveK+Ir5ivqK+4r8iv2K/or/ivAAAAQAIAQAEAAAigGKAooDigSKBYoGigeKCIoJigqKC4oMig2KDooPigCKEYoSihOKFIoVihaKF4oYihmKGoobihyKHYoeih+KEIohiiKKI4okiiWKJooniiiKKYoqiiuKLIotii6KL4ogijGKMoozijSKNYo2ijeKOIo5ijqKO4o8ij2KPoo/ijCKQYpCikOKRIpFikaKR4pIikmKSopLikyKTYpOik+KQIpRilKKU4pUilWKVopXiliKWYpailuKXIpdil6KX4pQimGKYopjimSKZYpmimeKaIppimqKa4psim2KbopvimCKcYpyinOKdIp1inaKd4p4inmKeop7inyKfYp+in+KcIqBioKKg4qEioWKhoqHioiKiYqKiouKjIqNio6Kj4qAipGKkoqTipSKlYqWipeKmIqZipqKkAAABQAgBQAQAAwKXQpeCl8KUAphCmIKYwpkCmUKZgpnCmgKaQpqCmsKbAptCm4KbwpgCnEKcgpzCnQKdQp2CncKeAp5CnoKewp8Cn0Kfgp/CnAKgQqCCoMKhAqFCoYKhwqICokKigqLCowKjQqOCo8KgAqRCpIKkwqUCpUKlgqXCpgKmQqaCpsKnAqdCp4KnwqQCqEKogqjCqQKpQqmCqcKqAqpCqoKqwqsCq0KrgqvCqAKsQqyCrMKtAq1CrYKtwq4CrkKugq7CrwKvQq+Cr8KsArBCsIKwwrECsUKxgrHCsgKyQrKCssKzArNCs4KzwrACtEK0grTCtQK1QrWCtcK2ArZCtoK2wrcCt0K3grfCtAK4QriCuMK5ArlCuYK5wroCukK6grrCuwK7QruCu8K4ArxCvIK8wr0CvUK9gr3CvgK+Qr6CvsK/Ar9Cv4K/wrwBgAgCIAAAAAKAQoCCgMKBAoFCgYKBwoICgkKCgoLCgwKDQoOCg8KAAoRChIKEwoUChUKFgoXChgKGQoaChsKHAodCh4KHwoQCiEKIgojCiQKJQomCicKKAopCioKKwosCi0KLgovCiAKMQoyCjMKNAo1CjYKNwo4CjkKOgo7CjwKPQo+Cj8KMAkAIAPAAAAOCg6KDwoPigAKEIoVChWKFgoWihcKF4oYChSKVgpWil8KUIphCmGKYgpiimAKgIqBCoGKgA4AIAVAAAAKCg6KAIoSihSKFooZihsKG4ocCh+KEAonCoeKiAqIiokKiYqKCoqKiwqLioyKjQqNio4KjoqPCo+KgAqUiqcKqYqsCq6KoQq0CrAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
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
