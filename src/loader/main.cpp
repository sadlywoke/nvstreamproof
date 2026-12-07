// nvsp-loader - inject, drive and eject nvsp_payload.dll without touching the
// target's import table or module list.
#include <windows.h>

#include <nvsp/manual_map.hpp>
#include <nvsp/nvidia.hpp>
#include <nvsp/process.hpp>

#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cwchar>
#include <iterator>
#include <string>
#include <vector>

namespace {

constexpr DWORD kWdaNone = 0;
constexpr DWORD kWdaMonitor = 1;
constexpr DWORD kWdaExclude = 0x00000011;

std::string WideToNarrow(const std::wstring& text) {
    if (text.empty()) return std::string();
    const int needed = WideCharToMultiByte(CP_UTF8, 0, text.c_str(), -1, nullptr, 0, nullptr,
                                           nullptr);
    if (needed <= 0) return std::string();
    std::string narrow(static_cast<size_t>(needed - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.c_str(), -1, &narrow[0], needed, nullptr, nullptr);
    return narrow;
}

void Print(const char* format, ...) {
    va_list args;
    va_start(args, format);
    std::vprintf(format, args);
    va_end(args);
}

std::wstring ExeDirectory() {
    wchar_t path[MAX_PATH * 2] = {};
    const DWORD length = GetModuleFileNameW(nullptr, path, static_cast<DWORD>(std::size(path)));
    if (!length || length >= std::size(path)) return L".";

    std::wstring value(path, length);
    const size_t slash = value.find_last_of(L"\\/");
    return slash == std::wstring::npos ? L"." : value.substr(0, slash);
}

std::wstring ProgramDataDirectory() {
    wchar_t path[MAX_PATH] = {};
    const DWORD length = GetEnvironmentVariableW(L"ProgramData", path, MAX_PATH);
    if (!length || length >= MAX_PATH) return L"C:\\ProgramData";
    return std::wstring(path, length);
}

std::wstring SessionPath(DWORD pid) {
    wchar_t name[64] = {};
    swprintf_s(name, L"%lu.ini", pid);
    return ProgramDataDirectory() + L"\\nvsp\\sessions\\" + name;
}

bool EnsureDirectory(const std::wstring& path) {
    return CreateDirectoryW(path.c_str(), nullptr) != FALSE ||
           GetLastError() == ERROR_ALREADY_EXISTS;
}

std::wstring HexValue(uint64_t value) {
    wchar_t buffer[32] = {};
    swprintf_s(buffer, L"%016llX", static_cast<unsigned long long>(value));
    return buffer;
}

uint64_t ParseHex(const std::wstring& text) {
    return wcstoull(text.c_str(), nullptr, 16);
}

bool SaveSession(DWORD pid, const nvsp::mm::Module& module, const std::wstring& dll) {
    if (!EnsureDirectory(ProgramDataDirectory() + L"\\nvsp")) return false;
    if (!EnsureDirectory(ProgramDataDirectory() + L"\\nvsp\\sessions")) return false;

    const std::wstring path = SessionPath(pid);
    WritePrivateProfileStringW(L"module", L"base", HexValue(module.base).c_str(), path.c_str());
    WritePrivateProfileStringW(L"module", L"entry", HexValue(module.entry_rva).c_str(),
                               path.c_str());
    WritePrivateProfileStringW(L"module", L"exception",
                               HexValue(module.exception_rva).c_str(), path.c_str());
    WritePrivateProfileStringW(L"module", L"exception_size",
                               HexValue(module.exception_size).c_str(), path.c_str());
    WritePrivateProfileStringW(L"module", L"exception_registered",
                               module.exception_registered ? L"1" : L"0", path.c_str());
    WritePrivateProfileStringW(L"module", L"dll", dll.c_str(), path.c_str());
    return true;
}

bool LoadSession(DWORD pid, nvsp::mm::Module& module) {
    const std::wstring path = SessionPath(pid);
    if (GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES) return false;

    wchar_t buffer[64] = {};
    GetPrivateProfileStringW(L"module", L"base", L"0", buffer, 64, path.c_str());
    module.base = static_cast<uintptr_t>(ParseHex(buffer));
    if (!module.base) return false;

    GetPrivateProfileStringW(L"module", L"entry", L"0", buffer, 64, path.c_str());
    module.entry_rva = static_cast<uint32_t>(ParseHex(buffer));

    GetPrivateProfileStringW(L"module", L"exception", L"0", buffer, 64, path.c_str());
    module.exception_rva = static_cast<uint32_t>(ParseHex(buffer));

    GetPrivateProfileStringW(L"module", L"exception_size", L"0", buffer, 64, path.c_str());
    module.exception_size = static_cast<uint32_t>(ParseHex(buffer));

    GetPrivateProfileStringW(L"module", L"exception_registered", L"0", buffer, 64, path.c_str());
    module.exception_registered = wcscmp(buffer, L"1") == 0;

    return true;
}

std::wstring ArgumentValue(int argc, wchar_t** argv, const wchar_t* name) {
    for (int i = 2; i + 1 < argc; ++i) {
        if (_wcsicmp(argv[i], name) == 0) return argv[i + 1];
    }
    return std::wstring();
}

bool HasFlag(int argc, wchar_t** argv, const wchar_t* name) {
    for (int i = 2; i < argc; ++i) {
        if (_wcsicmp(argv[i], name) == 0) return true;
    }
    return false;
}

std::string ErrorText(DWORD error) {
    if (!error) return "ok";

    LPSTR buffer = nullptr;
    const DWORD length = FormatMessageA(
        FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr, error, 0, reinterpret_cast<LPSTR>(&buffer), 0, nullptr);

    std::string text = length && buffer ? std::string(buffer, length) : std::string();
    if (buffer) LocalFree(buffer);

    while (!text.empty() && (text.back() == '\r' || text.back() == '\n' || text.back() == ' ')) {
        text.pop_back();
    }

    char code[32] = {};
    std::snprintf(code, sizeof(code), " (0x%08lX)", static_cast<unsigned long>(error));
    text += code;
    return text;
}

struct WindowRow {
    HWND window = nullptr;
    std::wstring class_name;
    std::wstring title;
};

struct WindowContext {
    DWORD pid = 0;
    std::vector<WindowRow>* rows = nullptr;
};

BOOL CALLBACK CollectWindowsForPid(HWND window, LPARAM parameter) {
    auto* context = reinterpret_cast<WindowContext*>(parameter);

    DWORD pid = 0;
    GetWindowThreadProcessId(window, &pid);
    if (pid != context->pid) return TRUE;

    WindowRow row;
    row.window = window;

    wchar_t buffer[512] = {};
    GetClassNameW(window, buffer, static_cast<int>(std::size(buffer)));
    row.class_name = buffer;

    buffer[0] = L'\0';
    GetWindowTextW(window, buffer, static_cast<int>(std::size(buffer)));
    row.title = buffer;

    context->rows->push_back(row);
    return TRUE;
}

std::vector<WindowRow> WindowsOf(DWORD pid) {
    std::vector<WindowRow> rows;
    WindowContext context{pid, &rows};
    EnumWindows(CollectWindowsForPid, reinterpret_cast<LPARAM>(&context));
    return rows;
}

const char* AffinityName(DWORD affinity) {
    switch (affinity) {
    case kWdaNone: return "none";
    case kWdaMonitor: return "monitor";
    case kWdaExclude: return "exclude-from-capture";
    default: return "unknown";
    }
}

DWORD AffinityOf(HWND window) {
    DWORD affinity = 0xFFFFFFFFu;
    if (!GetWindowDisplayAffinity(window, &affinity)) return 0xFFFFFFFFu;
    return affinity;
}

int CommandList() {
    const auto processes = nvsp::proc::List();
    Print("pid     name\n");
    for (const auto& entry : processes) {
        bool is_nvidia = false;
        for (const wchar_t* name : nvsp::nvidia::kProcesses) {
            if (_wcsicmp(entry.name.c_str(), name) == 0) {
                is_nvidia = true;
                break;
            }
        }
        Print("%-7lu %s%s\n", entry.pid, WideToNarrow(entry.name).c_str(),
              is_nvidia ? "  [nvidia]" : "");
    }
    Print("\n%d process(es)\n", static_cast<int>(processes.size()));
    return 0;
}

int CommandInject(int argc, wchar_t** argv) {
    nvsp::proc::EnableDebugPrivilege();

    DWORD pid = 0;
    const std::wstring pid_argument = ArgumentValue(argc, argv, L"--pid");
    const std::wstring name_argument = ArgumentValue(argc, argv, L"--name");

    if (!pid_argument.empty()) {
        pid = static_cast<DWORD>(wcstoul(pid_argument.c_str(), nullptr, 10));
    } else if (!name_argument.empty()) {
        const auto matches = nvsp::proc::Find(name_argument.c_str());
        if (matches.empty()) {
            Print("error: no process named '%s'\n", WideToNarrow(name_argument).c_str());
            return 1;
        }
        pid = matches.front().pid;
    } else {
        Print("usage: nvsp-loader inject (--pid N | --name EXE) [--dll PATH]\n");
        return 1;
    }

    if (!pid) {
        Print("error: invalid pid\n");
        return 1;
    }

    std::wstring dll = ArgumentValue(argc, argv, L"--dll");
    if (dll.empty()) dll = ExeDirectory() + L"\\nvsp_payload.dll";

    if (GetFileAttributesW(dll.c_str()) == INVALID_FILE_ATTRIBUTES) {
        Print("error: payload not found: %s\n", WideToNarrow(dll).c_str());
        return 1;
    }

    HANDLE process = nvsp::proc::Open(pid);
    if (!process) {
        Print("error: OpenProcess(%lu) failed: %s\n", pid, ErrorText(GetLastError()).c_str());
        return 1;
    }

    if (nvsp::proc::IsWow64(process)) {
        Print("error: target is a 32-bit process\n");
        CloseHandle(process);
        return 1;
    }

    const std::wstring image = nvsp::proc::ImagePath(process);
    Print("target  %lu %s\n", pid, WideToNarrow(image).c_str());
    Print("payload %s\n", WideToNarrow(dll).c_str());

    const auto status = nvsp::mm::MapFile(process, dll.c_str());

    Print("stage   %s\n", nvsp::mm::StageName(status.stage));
    if (status.ok) {
        Print("module  0x%llX entry=0x%X\n",
              static_cast<unsigned long long>(status.module.base), status.module.entry_rva);
        SaveSession(pid, status.module, dll);
        Print("result  ok\n");
    } else {
        Print("result  failed: %s\n", ErrorText(status.error).c_str());
    }

    CloseHandle(process);
    return status.ok ? 0 : 1;
}

int CommandCall(int argc, wchar_t** argv) {
    nvsp::proc::EnableDebugPrivilege();

    const std::wstring pid_argument = ArgumentValue(argc, argv, L"--pid");
    const std::wstring export_argument = ArgumentValue(argc, argv, L"--export");
    const std::wstring arg_argument = ArgumentValue(argc, argv, L"--arg");

    if (pid_argument.empty() || export_argument.empty()) {
        Print("usage: nvsp-loader call --pid N --export NAME [--arg N]\n");
        return 1;
    }

    const DWORD pid = static_cast<DWORD>(wcstoul(pid_argument.c_str(), nullptr, 10));
    const std::string export_name = WideToNarrow(export_argument);
    const uint64_t argument = arg_argument.empty()
                                  ? 0
                                  : static_cast<uint64_t>(wcstoll(arg_argument.c_str(), nullptr, 10));

    nvsp::mm::Module module;
    if (!LoadSession(pid, module)) {
        Print("error: no session for pid %lu (inject first)\n", pid);
        return 1;
    }

    HANDLE process = nvsp::proc::Open(pid);
    if (!process) {
        Print("error: OpenProcess(%lu) failed: %s\n", pid, ErrorText(GetLastError()).c_str());
        return 1;
    }

    uint64_t result = 0;
    const bool ok = nvsp::mm::CallExport(process, module.base, export_name.c_str(), argument,
                                         0, 0, &result);
    Print("call    %s(0x%llX) -> %s 0x%llX\n", export_name.c_str(),
          static_cast<unsigned long long>(argument), ok ? "ok" : "failed",
          static_cast<unsigned long long>(result));

    CloseHandle(process);
    return ok ? 0 : 1;
}

int CommandEject(int argc, wchar_t** argv) {
    nvsp::proc::EnableDebugPrivilege();

    const std::wstring pid_argument = ArgumentValue(argc, argv, L"--pid");
    if (pid_argument.empty()) {
        Print("usage: nvsp-loader eject --pid N\n");
        return 1;
    }

    const DWORD pid = static_cast<DWORD>(wcstoul(pid_argument.c_str(), nullptr, 10));

    nvsp::mm::Module module;
    if (!LoadSession(pid, module)) {
        Print("error: no session for pid %lu\n", pid);
        return 1;
    }

    HANDLE process = nvsp::proc::Open(pid);
    if (!process) {
        Print("error: OpenProcess(%lu) failed: %s\n", pid, ErrorText(GetLastError()).c_str());
        return 1;
    }

    const bool ok = nvsp::mm::Unmap(process, module);
    CloseHandle(process);

    if (ok) {
        DeleteFileW(SessionPath(pid).c_str());
        Print("eject   ok\n");
        return 0;
    }

    Print("eject   failed: %s\n", ErrorText(GetLastError()).c_str());
    return 1;
}

int CommandCheck(int argc, wchar_t** argv) {
    const std::wstring pid_argument = ArgumentValue(argc, argv, L"--pid");
    if (pid_argument.empty()) {
        Print("usage: nvsp-loader check --pid N\n");
        return 1;
    }

    const DWORD pid = static_cast<DWORD>(wcstoul(pid_argument.c_str(), nullptr, 10));
    const auto rows = WindowsOf(pid);

    Print("hwnd        affinity               class / title\n");
    for (const auto& row : rows) {
        const DWORD affinity = AffinityOf(row.window);
        Print("%-11p %-22s %s | %s\n", static_cast<void*>(row.window), AffinityName(affinity),
              WideToNarrow(row.class_name).c_str(), WideToNarrow(row.title).c_str());
    }

    Print("\n%d window(s)\n", static_cast<int>(rows.size()));
    return 0;
}

int CommandDemo() {
    nvsp::proc::EnableDebugPrivilege();

    const std::wstring directory = ExeDirectory();
    const std::wstring host = directory + L"\\host_app.exe";
    const std::wstring payload = directory + L"\\nvsp_payload.dll";

    if (GetFileAttributesW(host.c_str()) == INVALID_FILE_ATTRIBUTES ||
        GetFileAttributesW(payload.c_str()) == INVALID_FILE_ATTRIBUTES) {
        Print("error: host_app.exe and nvsp_payload.dll must sit next to nvsp-loader.exe\n");
        return 1;
    }

    std::wstring command = L"\"" + host + L"\" --seconds 60";
    std::vector<wchar_t> mutable_command(command.begin(), command.end());
    mutable_command.push_back(L'\0');

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process_info{};

    if (!CreateProcessW(nullptr, mutable_command.data(), nullptr, nullptr, FALSE, 0, nullptr,
                        directory.c_str(), &startup, &process_info)) {
        Print("error: CreateProcess failed: %s\n", ErrorText(GetLastError()).c_str());
        return 1;
    }

    Print("demo    host pid=%lu\n", process_info.dwProcessId);

    HWND window = nullptr;
    for (int attempt = 0; attempt < 50 && !window; ++attempt) {
        Sleep(100);
        for (const auto& row : WindowsOf(process_info.dwProcessId)) {
            if (_wcsicmp(row.class_name.c_str(), L"NvspTestHost") == 0 &&
                IsWindowVisible(row.window)) {
                window = row.window;
                break;
            }
        }
    }

    if (!window) {
        Print("error: host window did not appear\n");
        TerminateProcess(process_info.hProcess, 1);
        CloseHandle(process_info.hThread);
        CloseHandle(process_info.hProcess);
        return 1;
    }

    Print("demo    window=%p\n", static_cast<void*>(window));

    HANDLE process = nvsp::proc::Open(process_info.dwProcessId);
    if (!process) {
        Print("error: OpenProcess failed: %s\n", ErrorText(GetLastError()).c_str());
        TerminateProcess(process_info.hProcess, 1);
        CloseHandle(process_info.hThread);
        CloseHandle(process_info.hProcess);
        return 1;
    }

    const auto status = nvsp::mm::MapFile(process, payload.c_str());
    Print("demo    map stage=%s ok=%d base=0x%llX\n", nvsp::mm::StageName(status.stage),
          status.ok ? 1 : 0, static_cast<unsigned long long>(status.module.base));

    if (!status.ok) {
        Print("error: map failed: %s\n", ErrorText(status.error).c_str());
        CloseHandle(process);
        TerminateProcess(process_info.hProcess, 1);
        CloseHandle(process_info.hThread);
        CloseHandle(process_info.hProcess);
        return 1;
    }

    Sleep(800);

    uint64_t applied = 0;
    nvsp::mm::CallExport(process, status.module.base, "NvspApply", 2, 0, 0, &applied);
    Sleep(400);

    const DWORD affinity = AffinityOf(window);
    Print("demo    affinity=%s (0x%lX) windows=%llu\n", AffinityName(affinity), affinity,
          static_cast<unsigned long long>(applied));

    const bool passed = affinity == kWdaExclude;

    nvsp::mm::CallExport(process, status.module.base, "NvspApply", 0, 0, 0, nullptr);
    nvsp::mm::Unmap(process, status.module);

    TerminateProcess(process_info.hProcess, 0);
    WaitForSingleObject(process_info.hProcess, 2000);
    CloseHandle(process_info.hThread);
    CloseHandle(process_info.hProcess);
    CloseHandle(process);

    DeleteFileW(SessionPath(process_info.dwProcessId).c_str());

    Print("demo    %s\n", passed ? "PASS" : "FAIL");
    Print("demo    payload log: %s\n",
          WideToNarrow(ProgramDataDirectory() + L"\\nvsp\\payload.log").c_str());
    return passed ? 0 : 1;
}

void PrintUsage() {
    Print("nvsp-loader - manual-map loader for nvsp_payload.dll\n\n");
    Print("  list                                  list processes (NVIDIA marked)\n");
    Print("  inject --pid N --dll PATH             map a payload into a process\n");
    Print("  inject --name EXE --dll PATH          same, by image name\n");
    Print("  call --pid N --export NAME [--arg N]  call an export of the mapped payload\n");
    Print("  eject --pid N                         call DllMain(DETACH) and free\n");
    Print("  check --pid N                         show window capture affinity\n");
    Print("  demo                                  end-to-end test with host_app.exe\n");
}

int Run(int argc, wchar_t** argv) {
    SetConsoleOutputCP(CP_UTF8);

    if (argc < 2) {
        PrintUsage();
        return 1;
    }

    const std::wstring command = argv[1];

    if (_wcsicmp(command.c_str(), L"list") == 0) return CommandList();
    if (_wcsicmp(command.c_str(), L"inject") == 0) return CommandInject(argc, argv);
    if (_wcsicmp(command.c_str(), L"call") == 0) return CommandCall(argc, argv);
    if (_wcsicmp(command.c_str(), L"eject") == 0) return CommandEject(argc, argv);
    if (_wcsicmp(command.c_str(), L"check") == 0) return CommandCheck(argc, argv);
    if (_wcsicmp(command.c_str(), L"demo") == 0) return CommandDemo();
    if (_wcsicmp(command.c_str(), L"help") == 0 || _wcsicmp(command.c_str(), L"--help") == 0) {
        PrintUsage();
        return 0;
    }

    Print("unknown command: %s\n\n", WideToNarrow(command).c_str());
    PrintUsage();
    return 1;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    return Run(argc, argv);
}
