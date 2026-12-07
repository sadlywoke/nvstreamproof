// nvsp::mm - minimal, dependency-free PE manual mapper for x64 Windows.
//
// Drop this header into any project that already has a HANDLE with
// PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | PROCESS_VM_WRITE |
// PROCESS_VM_READ | PROCESS_QUERY_INFORMATION.
//
// What it does that a plain CreateRemoteThread(LoadLibrary) does not:
//   * no module is registered in the target's PEB module list
//   * no file is read from disk by the target
//   * imports and delay imports are resolved eagerly by RVA
//   * base relocations, section protections, TLS callbacks and the x64
//     exception table are handled
//
// Limitations (documented, not hidden):
//   * x64 only
//   * the mapped image may not use __declspec(thread) locals, because the
//     loader never assigns a TLS slot for a module it does not know about
//   * a forwarded export is resolved only if the forwarder target module is
//     already loaded in the target process; System32 forwarders always are
#pragma once

#include <windows.h>
#include <tlhelp32.h>

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <string>
#include <vector>

#ifndef NVSP_MM_VERSION
#define NVSP_MM_VERSION 0x00010000u
#endif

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
