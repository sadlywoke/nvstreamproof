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
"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ZGVzdHJ1Y3RvciBpdGVyYXRvcicAAAAAYHZlY3RvciB2YmFzZSBjb25zdHJ1Y3RvciBpdGVyYXRvcicAAAAAAGB2aXJ0dWFsIGRpc3BsYWNlbWVudCBtYXAnAAAAAAAAYGVoIHZlY3RvciBjb25zdHJ1Y3RvciBpdGVyYXRvcicAAAAAAAAAAGBlaCB2ZWN0b3IgZGVzdHJ1Y3RvciBpdGVyYXRvcicAYGVoIHZlY3RvciB2YmFzZSBjb25zdHJ1Y3RvciBpdGVyYXRvcicAAGBjb3B5IGNvbnN0cnVjdG9yIGNsb3N1cmUnAAAAAAAAYHVkdCByZXR1cm5pbmcnAGBFSABgUlRUSQAAAAAAAABgbG9jYWwgdmZ0YWJsZScAYGxvY2FsIHZmdGFibGUgY29uc3RydWN0b3IgY2xvc3VyZScAIG5ld1tdAAAAAAAAIGRlbGV0ZVtdAAAAAAAAAGBvbW5pIGNhbGxzaWcnAABgcGxhY2VtZW50IGRlbGV0ZSBjbG9zdXJlJwAAAAAAAGBwbGFjZW1lbnQgZGVsZXRlW10gY2xvc3VyZScAAAAAYG1hbmFnZWQgdmVjdG9yIGNvbnN0cnVjdG9yIGl0ZXJhdG9yJwAAAGBtYW5hZ2VkIHZlY3RvciBkZXN0cnVjdG9yIGl0ZXJhdG9yJwAAAABgZWggdmVjdG9yIGNvcHkgY29uc3RydWN0b3IgaXRlcmF0b3InAAAAYGVoIHZlY3RvciB2YmFzZSBjb3B5IGNvbnN0cnVjdG9yIGl0ZXJhdG9yJwAAAAAAYGR5bmFtaWMgaW5pdGlhbGl6ZXIgZm9yICcAAAAAAABgZHluYW1pYyBhdGV4aXQgZGVzdHJ1Y3RvciBmb3IgJwAAAAAAAAAAYHZlY3RvciBjb3B5IGNvbnN0cnVjdG9yIGl0ZXJhdG9yJwAAAAAAAGB2ZWN0b3IgdmJhc2UgY29weSBjb25zdHJ1Y3RvciBpdGVyYXRvcicAAAAAAAAAAGBtYW5hZ2VkIHZlY3RvciBjb3B5IGNvbnN0cnVjdG9yIGl0ZXJhdG9yJwAAAAAAAGBsb2NhbCBzdGF0aWMgdGhyZWFkIGd1YXJkJwAAAAAAb3BlcmF0b3IgIiIgAAAAAG9wZXJhdG9yIGNvX2F3YWl0AAAAAAAAAG9wZXJhdG9yPD0+AAAAAAAgVHlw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"
"YQBwAGkALQBtAHMALQB3AGkAbgAtAGMAbwByAGUALQBsAG8AYwBhAGwAaQB6AGEAdABpAG8AbgAtAG8AYgBzAG8AbABlAHQAZQAtAGwAMQAtADIALQAwAAAAAAAAAAAAYQBwAGkALQBtAHMALQB3AGkAbgAtAGMAbwByAGUALQBwAHIAbwBjAGUAcwBzAHQAaAByAGUAYQBkAHMALQBsADEALQAxAC0AMgAAAAAAAABhAHAAaQAtAG0AcwAtAHcAaQBuAC0AYwBvAHIAZQAtAHMAdAByAGkAbgBnAC0AbAAxAC0AMQAtADAAAAAAAAAAYQBwAGkALQBtAHMALQB3AGkAbgAtAGMAbwByAGUALQBzAHkAcwBpAG4AZgBvAC0AbAAxAC0AMgAtADEAAAAAAGEAcABpAC0AbQBzAC0AdwBpAG4ALQBjAG8AcgBlAC0AdwBpAG4AcgB0AC0AbAAxAC0AMQAtADAAAAAAAAAAAABhAHAAaQAtAG0AcwAtAHcAaQBuAC0AYwBvAHIAZQAtAHgAcwB0AGEAdABlAC0AbAAyAC0AMQAtADAAAAAAAAAAYQBwAGkALQBtAHMALQB3AGkAbgAtAHIAdABjAG8AcgBlAC0AbgB0AHUAcwBlAHIALQB3AGkAbgBkAG8AdwAtAGwAMQAtADEALQAwAAAAAABhAHAAaQAtAG0AcwAtAHcAaQBuAC0AcwBlAGMAdQByAGkAdAB5AC0AcwB5AHMAdABlAG0AZgB1AG4AYwB0AGkAbwBuAHMALQBsADEALQAxAC0AMAAAAAAAAAAAAAAAAABlAHgAdAAtAG0AcwAtAHcAaQBuAC0AbgB0AHUAcwBlAHIALQBkAGkAYQBsAG8AZwBiAG8AeAAtAGwAMQAtADEALQAwAAAAAAAAAAAAAAAAAGUAeAB0AC0AbQBzAC0AdwBpAG4ALQBuAHQAdQBzAGUAcgAtAHcAaQBuAGQAbwB3AHMAdABhAHQAaQBvAG4ALQBsADEALQAxAC0AMAAAAAAAYQBkAHYAYQBwAGkAMwAyAAAAAAAAAAAAawBlAHIAbgBlAGwAYgBhAHMAZQAAAAAAbgB0AGQAbABsAAAAAAAAAGEAcABpAC0AbQBzAC0AdwBpAG4ALQBhAHAAcABtAG8AZABlAGwALQByAHUAbgB0AGkAbQBlAC0AbAAxAC0AMQAtADIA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AAC0BVNsZWVwAH0CR2V0TGFzdEVycm9yAADYBFJlbGVhc2VTUldMb2NrRXhjbHVzaXZlAEgFU2V0RXZlbnQAAAAAQWNxdWlyZVNSV0xvY2tFeGNsdXNpdmUAlABDbG9zZUhhbmRsZQAEA0dldFN5c3RlbUluZm8AAwFDcmVhdGVUaHJlYWQAAM0CR2V0UHJvY0FkZHJlc3MAADMCR2V0Q3VycmVudFByb2Nlc3NJZACVAkdldE1vZHVsZUhhbmRsZVcAALoBRmx1c2hJbnN0cnVjdGlvbkNhY2hlACwDR2V0VGlja0NvdW50AAAHBlZpcnR1YWxRdWVyeQAANAFEaXNhYmxlVGhyZWFkTGlicmFyeUNhbGxzAEtFUk5FTDMyLmRsbAAAQgFHZXRDdXJzb3JQb3MAAP8CUmVsZWFzZURDAEEBR2V0Q3Vyc29ySW5mbwBgAUdldEljb25JbmZvAEMBR2V0REMA+QFHZXRXaW5kb3dUZXh0VwAAMQFHZXRDbGFzc05hbWVXAAoBRW51bVdpbmRvd3MAewNTZXRXaW5kb3dEaXNwbGF5QWZmaW5pdHkAAE4CSXNXaW5kb3dWaXNpYmxlAPoBR2V0V2luZG93VGhyZWFkUHJvY2Vzc0lkAABVU0VSMzIuZGxsAACPAURlbGV0ZU9iamVjdAAAvQJHZXRPYmplY3RXAACMAURlbGV0ZURDAACKAkdldERJQml0cwAxAENyZWF0ZUNvbXBhdGlibGVEQwAAdANTZWxlY3RPYmplY3QAAEdESTMyLmRsbAAGAEQzRDExQ3JlYXRlRGV2aWNlAGQzZDExLmRsbAD1BFJ0bENhcHR1cmVDb250ZXh0AP0EUnRsTG9va3VwRnVuY3Rpb25FbnRyeQAABAVSdGxWaXJ0dWFsVW53aW5kAADmBVVuaGFuZGxlZEV4Y2VwdGlvbkZpbHRlcgAApAVTZXRVbmhhbmRsZWRFeGNlcHRpb25GaWx0ZXIAxAVUZXJtaW5hdGVQcm9jZXNzAACoA0lzUHJvY2Vzc29yRmVhdHVyZVByZXNlbnQAcARRdWVyeVBlcmZvcm1hbmNlQ291bnRlcgA3AkdldEN1cnJlbnRUaHJlYWRJZAAACgNHZXRTeXN0ZW1UaW1lQXNGaWxlVGltZQCKA0luaXRpYWxpemVTTGlzdEhlYWQAoANJc0RlYnVnZ2VyUHJlc2VudADxAkdldFN0YXJ0dXBJbmZvVwADBVJ0bFVud2luZEV4AP8EUnRsUGNUb0ZpbGVIZWFkZXIAhwRSYWlzZUV4Y2VwdGlvbgAAjgNJbnRlcmxvY2tlZEZsdXNoU0xpc3QAZAVTZXRMYXN0RXJyb3IAAEUBRW5jb2RlUG9pbnRlcgBJAUVudGVyQ3JpdGljYWxTZWN0aW9uAADgA0xlYXZlQ3JpdGljYWxTZWN0aW9uAAAjAURlbGV0ZUNyaXRpY2FsU2VjdGlvbgCGA0luaXRpYWxpemVDcml0aWNhbFNlY3Rpb25BbmRTcGluQ291bnQA1gVUbHNBbGxvYwAA2AVUbHNHZXRWYWx1ZQDZBVRsc1NldFZhbHVlANcFVGxzRnJlZQDFAUZyZWVMaWJyYXJ5AOYDTG9hZExpYnJhcnlFeFcAAHgBRXhpdFByb2Nlc3MAcANIZWFwRnJlZQAAbANIZWFwQWxsb2MA8wJHZXRTdGRIYW5kbGUAAGoCR2V0RmlsZVR5cGUAjwFGaW5kQ2xvc2UAlQFGaW5kRmlyc3RGaWxlRXhXAACmAUZpbmROZXh0RmlsZVcArgNJc1ZhbGlkQ29kZVBhZ2UAzAFHZXRBQ1AAALYCR2V0T0VNQ1AAANsBR2V0Q1BJbmZvAPABR2V0Q29tbWFuZExpbmVBAPEBR2V0Q29tbWFuZExpbmVXABIETXVsdGlCeXRlVG9XaWRlQ2hhcgA3BldpZGVDaGFyVG9NdWx0aUJ5dGUAUwJHZXRFbnZpcm9ubWVudFN0cmluZ3NXAADEAUZyZWVFbnZpcm9ubWVudFN0cmluZ3NXALQBRmxzQWxsb2MAALYBRmxzR2V0VmFsdWUAtwFGbHNTZXRWYWx1ZQC1AUZsc0ZyZWUA1ANMQ01hcFN0cmluZ1cAANQCR2V0UHJvY2Vzc0hlYXAAAPgCR2V0U3RyaW5nVHlwZVcAAFUFU2V0RmlsZVBvaW50ZXJFeAAAfwVTZXRTdGRIYW5kbGUAAHUDSGVhcFNpemUAAHMDSGVhcFJlQWxsb2MAuQFGbHVzaEZpbGVCdWZmZXJzAABLBldyaXRlRmlsZQAaAkdldENvbnNvbGVPdXRwdXRDUAAAFgJHZXRDb25zb2xlTW9kZQAA2gBDcmVhdGVGaWxlVwBKBldyaXRlQ29uc29sZVcAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADKi3y2ZKwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADNXSDSZtT///////8AAAAA//////////8BAAAAAgAAAAAACAAAAAAAAAAAAgAAAAD/////AAAAAAAAAAAAAAAAAgAAAAAAAAAAAAAAAAAAAAwAAAAIAAAA/////wAAAAAw8gGAAQAAAAEAAAAAAAAAAQAAAAAAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAIogKAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAiiAoABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACKICgAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAIogKAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAiiAoABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAHCoAoABAAAAAAAAAAAAAAAAAAAAAAAAALD0AYABAAAAMPYBgAEAAACw6gGAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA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+G4CAPEUAADpFQAADG8CAOkVAAAQFgAAHG8CABAWAACdFgAAMG8CAJ0WAACwFgAAQG8CALAWAADOFgAAMG8CANAWAAAqFwAAXG8CACoXAAAmGQAAZG8CACYZAAAuGQAAkG8CADAZAACIGQAAoG8CAIgZAADTGQAAuG8CANMZAABbGgAA1G8CAFsaAABPGwAA6G8CAE8bAAC/GwAA/G8CAL8bAADXGwAADHACANcbAADzGwAAHHACAAAcAABHHAAALHACAEccAAAHJQAARHACAAclAAAjJQAAZHACADAlAADFJQAAdHACANAlAABCJgAAiHACAEImAADBJgAAoHACAMEmAAAqJwAAuHACADAnAABcJwAAyHACAFwnAAAxKAAA4HACADEoAAAyKAAA+HACAEAoAABnKAAACHECAGcoAADNKAAAFHECAM0oAADyKAAAKHECAAApAAA5KQAAPHECADkpAACxKQAAVHECALEpAADMKQAAaHECANApAAA1KgAAeHECADUqAACcKwAAjHECAJwrAAC3KwAAsHECAMArAADqKwAAwHECAOorAAAjLAAA1HECACMsAADtLAAA6HECAO0sAAD5LAAABHICAPksAAASLQAAFHICACAtAAB+LgAAJHICAIAuAADuLwAAPHICAPAvAAA9MAAAVHICAD0wAAB9MQAAaHICAH0xAACXMQAAfHICAKAxAADlMQAAjHICAOUxAACcMgAApHICAJwyAAAVMwAAuHICABUzAAA1MwAA0HICADUzAABSMwAA4HICAGAzAAClMwAA8HICAKUzAAC9NAAADHMCAL00AADcNAAAIHMCAOA0AACoNgAAMHMCALA2AAD/NgAASHMCAP82AAC8OAAAZHMCALw4AADdOAAAeHMCAOA4AABrOQAAiHMCAGs5AACIOgAAnHMCAIg6AAClOgAAxHMCALA6AADsOgAA1HMCAOw6AAD1OwAA7HMCAPU7AAAQPAAAAHQCABA8AABIPAAAEHQCAEg8AADwPAAAJHQCAPA8AAAKPQAAOHQCABA9AAA8PQAASHQCADw9AAChQQAAXHQCAKFBAAC2QQAAiHQCAMBBAAAaRAAAmHQCACBEAADZRQAAqHQCAOBFAAAARgAAwHQCAABGAAArRgAA1HQCACtGAADuRgAA6HQCAO5GAAAHRwAABHUCAAdHAAA0RwAA"
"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SHsCADCQAAB3kAAAwHcCAHiQAACdkAAAwHcCAKCQAADHkAAAwHcCAMiQAADxkAAAmHUCAACRAAA7kQAAWHgCAEyRAACykQAAmHUCALSRAAChkgAA3HwCAKSSAACWlAAAvH4CAJiUAACNlgAA/H4CAJCWAABQlwAAPH8CAFCXAAARmAAAaH8CABSYAADqmAAACIACAOyYAADCmQAACIACAMSZAACzngAAyH8CALSeAADrowAA6H8CAOyjAABNpgAAIIACAFCmAABWqQAAPIACAFipAAB3qgAAiH4CAHiqAAC3qwAAoH4CALirAADlrQAAlH8CAOitAACNsAAArH8CAJiwAADjsAAAYH4CAOSwAABmsQAAmHUCAEyyAACIsgAAmHUCAKyyAACYtAAAaH0CAJi0AADWtgAA7H0CAGC4AAD1uAAAmHUCAPi4AAAouQAAWHgCACi5AACxugAAHH0CALS6AADAvQAApH0CAMC9AABWvgAASHsCAFi+AAA/vwAASH4CAEC/AADIvwAASHsCAITAAABSwQAA9HwCAFTBAAAEwgAADH0CAEDCAABbwgAA2HwCAGDCAABhwgAA2HwCAHDCAABxwgAA2HwCAKzCAADywgAAmHUCAPTCAAArwwAAmHUCACzDAAB7xAAAYIACAHzEAADBxAAAmHUCAMTEAAAKxQAAmHUCAAzFAABSxQAAmHUCAFTFAAClxQAAWHgCAKjFAAAJxgAA3HoCAFDGAACQxgAAwHcCAJDGAAC6xgAAwHcCAMDGAADmxgAAwHcCAPDGAAA3xwAAwHcCAEDHAADbxwAA3HoCABzIAABiyAAAwHcCAGTIAACVyQAAjIACAOTJAAAzygAAwHcCADTKAADhygAApIACAOTKAACMywAASHsCAIzLAAA/zgAAkIECAEDOAABD0AAAGIECAETQAABH0gAAGIECAEjSAABL1AAAGIECALzUAABm1QAArIECAFzWAAAM1wAArIECAADYAAAP2AAA1IACAA/YAABY2AAA3IACAFjYAABn2AAA8IACAGjYAAD12AAAMIECAPjYAAB43AAAGIECAHjcAAD/3QAARIECAADeAAAB4gAATIECAIDiAADR5AAAfIECANTkAACm5QAAcIECAKjlAABe5gAAcIECAGDmAAD55gAAmHUCAADnAAB25wAA3HoCAHjnAAAb6AAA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WK1grWitAAAA8AEAXAAAAECpSKlQqVipYKloqXCpeKmAqYipkKmYqaCpqKmwqbipGKogqiiqMKqAqoiqkKqYqqCqqKqwqriqwKrIqtCq2Krgquiq8Kr4qgCrCKsQqxirIKsAAAAAAgDAAAAAWKpoqniqiKqYqqiquKrIqtiq6Kr4qgirGKsoqzirSKtYq2ireKuIq5irqKu4q8ir2Kvoq/irCKwYrCisOKxIrFisaKx4rIismKyorLisyKzYrOis+KwIrRitKK04rUitWK1orXitiK2YraituK3Irdit6K34rQiuGK4orjiuSK5YrmiueK6IrpiuqK64rsiu2K7orviuCK8YryivOK9Ir1ivaK94r4ivmK+or7ivyK/Yr+iv+K8AAAAQAgAcAQAACKAYoCigOKBIoFigaKB4oIigmKCooLigyKDYoOig+KAIoRihKKE4oUihWKFooXihiKGYoaihuKHIodih6KH4oQiiGKIoojiiSKJYomiieKKIopiiqKK4osii2KLooviiCKMYoyijOKNIo1ijaKN4o4ijmKOoo7ijyKPYo+ij+KMIpBikKKQ4pEikWKRopHikiKSYpKikuKTIpNik6KT4pAilGKUopTilSKVYpWileKWIpZilqKW4pcil2KXopfilCKYYpiimOKZIplimaKZ4poimmKaoprimyKbYpuim+KYIpxinKKc4p0inWKdop3iniKeYp6inuKfIp9in6Kf4pwioGKgoqDioSKhYqGioeKiIqAAAACACAHQBAACgpLCkwKTQpOCk8KQApRClIKUwpUClUKVgpXClgKWQpaClsKXApdCl4KXwpQCmEKYgpjCmQKZQpmCmcKaAppCmoKawpsCm0KbgpvCmAKcQpyCnMKdAp1CnYKdwp4CnkKegp7CnwKfQp+Cn8KcAqBCoIKgwqECoUKhgqHCogKiQqKCosKjAqNCo4KjwqACpEKkgqTCpQKlQqWCpcKmAqZCpoKmwqcCp0KngqfCpAKoQqiCqMKpAqlCqYKpwqoCqkKqgqrCqwKrQquCq8KoAqxCrIKswq0CrUKtgq3CrgKuQq6CrsKvAq9Cr4KvwqwCsEKwgrDCsQKxQrGCscKyArJCsoKywrMCs0KzgrPCsAK0QrSCtMK1ArVCtYK1wrYCtkK2grbCtwK3QreCt8K0ArhCuIK4wrkCuUK5grnCugK6QrqCusK7ArtCu4K7wrgCvEK8grzCvQK9Qr2CvcK+Ar5CvoK+wr8Cv0K/gr/CvADACAGQAAAAAoBCgIKAwoECgUKBgoHCggKCQoKCgsKDAoNCg4KDwoAChEKEgoTChQKFQoWChcKGAoZChoKGwocCh0KHgofChAKIQoiCiMKJAolCiYKJwooCikKKgorCiwKLQogBQAgAkAAAAIK8orzCvOK9Ar0ivkK+Yr6CvqK+wr7ivwK8AAABgAgAkAAAAWKJwoniiAKMYoyCjKKMwozijAKUIpRClGKUAAACgAgBUAAAAoKDooAihKKFIoWihmKGwobihwKH4oQCicKh4qICoiKiQqJiooKioqLCouKjIqNCo2KjgqOio8Kj4qACpSKpwqpiqwKroqhCrQKsAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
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
