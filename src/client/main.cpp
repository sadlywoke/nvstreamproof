// nvsp.exe - the single-file nvsp client.
//
// One binary carries everything: the capture hook and the payload. It extracts
// the hook module, injects it into every NVIDIA capture process, injects the
// payload into the configured targets and keeps the streamproof state in sync.
// It runs headless: no window, no tray icon, no hotkey. nvsp.ini next to the
// exe is read once at startup.
//
// Requires elevation: the hook has to reach nvcontainer/nvsphelper64, which run
// as SYSTEM.

#include <windows.h>
#include <shellapi.h>

#include <nvsp/manual_map.hpp>
#include <nvsp/process.hpp>

#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <iterator>
#include <string>
#include <vector>

namespace {

constexpr int kResourceCaphook = 101;
constexpr int kResourcePayload = 102;
constexpr int kMaxTrackedSessions = 256;

const wchar_t* const kHookTargets[] = {
    L"nvcontainer.exe",
    L"NVIDIA Overlay.exe",
    L"nvsphelper64.exe",
};

HANDLE g_worker = nullptr;
HANDLE g_stop = nullptr;
std::vector<std::wstring> g_targets;
std::vector<uint8_t> g_caphook_image;
std::vector<uint8_t> g_payload_image;
std::wstring g_caphook_id;
std::wstring g_payload_id;
std::wstring g_config_path;
wchar_t g_exe_directory[MAX_PATH] = {};
volatile LONG g_mode = 2;  // 2 = exclude from capture, 0 = off

// --- small utilities ---------------------------------------------------------

std::wstring ProgramDataDirectory() {
    wchar_t buffer[MAX_PATH] = {};
    const DWORD length = GetEnvironmentVariableW(L"ProgramData", buffer, MAX_PATH);
    if (!length || length >= MAX_PATH) return L"C:\\ProgramData";
    return std::wstring(buffer, length);
}

std::wstring DataDirectory() {
    return ProgramDataDirectory() + L"\\nvsp";
}

std::wstring SessionDirectory() {
    return DataDirectory() + L"\\sessions";
}

std::wstring LogPath() {
    return DataDirectory() + L"\\nvsp.log";
}

std::wstring ExeDirectory() {
    wchar_t path[MAX_PATH * 2] = {};
    const DWORD length = GetModuleFileNameW(nullptr, path, static_cast<DWORD>(std::size(path)));
    if (!length || length >= std::size(path)) return L".";
    std::wstring value(path, length);
    const size_t slash = value.find_last_of(L"\\/");
    return slash == std::wstring::npos ? L"." : value.substr(0, slash);
}

bool EnsureDirectory(const std::wstring& path) {
    return CreateDirectoryW(path.c_str(), nullptr) != FALSE ||
           GetLastError() == ERROR_ALREADY_EXISTS;
}

std::string Narrow(const std::wstring& text) {
    if (text.empty()) return std::string();
    const int needed = WideCharToMultiByte(CP_UTF8, 0, text.c_str(), -1, nullptr, 0, nullptr,
                                           nullptr);
    if (needed <= 1) return std::string();
    std::string narrow(static_cast<size_t>(needed - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.c_str(), -1, &narrow[0], needed, nullptr, nullptr);
    return narrow;
}

void Log(const char* format, ...) {
    EnsureDirectory(DataDirectory());

    char line[1024] = {};
    SYSTEMTIME now{};
    GetLocalTime(&now);
    int offset = std::snprintf(line, sizeof(line), "[%04u-%02u-%02u %02u:%02u:%02u] ",
                               now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute,
                               now.wSecond);
    if (offset < 0) return;

    va_list args;
    va_start(args, format);
    std::vsnprintf(line + offset, sizeof(line) - static_cast<size_t>(offset), format, args);
    va_end(args);

    const size_t used = std::strlen(line);
    if (used + 1 < sizeof(line)) {
        line[used] = '\n';
        line[used + 1] = '\0';
    }

    HANDLE file = CreateFileW(LogPath().c_str(), FILE_APPEND_DATA,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return;
    DWORD written = 0;
    WriteFile(file, line, static_cast<DWORD>(std::strlen(line)), &written, nullptr);
    CloseHandle(file);
}

bool IsElevated() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION elevation{};
    DWORD size = sizeof(elevation);
    const bool ok = GetTokenInformation(token, TokenElevation, &elevation, size, &size) != FALSE &&
                    elevation.TokenIsElevated != 0;
    CloseHandle(token);
    return ok;
}

// --- embedded resources ------------------------------------------------------

bool ReadResource(int id, std::vector<uint8_t>& bytes) {
    HRSRC resource = FindResourceW(nullptr, MAKEINTRESOURCEW(id), RT_RCDATA);
    if (!resource) return false;
    const DWORD size = SizeofResource(nullptr, resource);
    HGLOBAL loaded = LoadResource(nullptr, resource);
    if (!size || !loaded) return false;
    const void* data = LockResource(loaded);
    if (!data) return false;
    bytes.assign(static_cast<const uint8_t*>(data), static_cast<const uint8_t*>(data) + size);
    return true;
}

uint64_t HashBytes(const std::vector<uint8_t>& bytes) {
    uint64_t hash = 1469598103934665603ull;
    for (uint8_t value : bytes) {
        hash ^= value;
        hash *= 1099511628211ull;
    }
    return hash;
}

std::wstring Materialize(int resource_id, std::vector<uint8_t>& bytes, const wchar_t* prefix) {
    bytes.clear();
    if (!ReadResource(resource_id, bytes)) {
        Log("resource %d missing", resource_id);
        return std::wstring();
    }

    wchar_t name[96] = {};
    std::swprintf(name, std::size(name), L"%s_%016llX", prefix,
                  static_cast<unsigned long long>(HashBytes(bytes)));
    return name;
}

// --- sessions ----------------------------------------------------------------

std::wstring SessionPath(DWORD pid) {
    wchar_t name[64] = {};
    std::swprintf(name, std::size(name), L"%lu.ini", pid);
    return SessionDirectory() + L"\\" + name;
}

std::wstring HexValue(uint64_t value) {
    wchar_t buffer[32] = {};
    std::swprintf(buffer, std::size(buffer), L"%016llX", static_cast<unsigned long long>(value));
    return buffer;
}

uint64_t ParseHex(const std::wstring& text) {
    return wcstoull(text.c_str(), nullptr, 16);
}

bool ProcessAlive(DWORD pid) {
    HANDLE process = nvsp::proc::Open(pid, SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION);
    if (process) {
        CloseHandle(process);
        return true;
    }
    // A process we cannot query but cannot disprove (SYSTEM with a hardened
    // DACL) is treated as alive: deleting its session would re-inject forever.
    return GetLastError() == ERROR_ACCESS_DENIED;
}

bool WriteSession(DWORD pid, const nvsp::mm::Module& module, const std::wstring& dll) {
    if (!EnsureDirectory(DataDirectory()) || !EnsureDirectory(SessionDirectory())) return false;
    const std::wstring path = SessionPath(pid);
    WritePrivateProfileStringW(L"module", L"base", HexValue(module.base).c_str(), path.c_str());
    WritePrivateProfileStringW(L"module", L"entry", HexValue(module.entry_rva).c_str(),
                               path.c_str());
    WritePrivateProfileStringW(L"module", L"exception", HexValue(module.exception_rva).c_str(),
                               path.c_str());
    WritePrivateProfileStringW(L"module", L"exception_size",
                               HexValue(module.exception_size).c_str(), path.c_str());
    WritePrivateProfileStringW(L"module", L"exception_registered",
                               module.exception_registered ? L"1" : L"0", path.c_str());
    WritePrivateProfileStringW(L"module", L"dll", dll.c_str(), path.c_str());
    return true;
}

struct SessionInfo {
    uintptr_t base = 0;
    uint32_t entry_rva = 0;
    uint32_t exception_rva = 0;
    uint32_t exception_size = 0;
    bool exception_registered = false;
    std::wstring dll;
};

bool ReadSession(DWORD pid, SessionInfo& info) {
    const std::wstring path = SessionPath(pid);
    if (GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES) return false;

    wchar_t buffer[64] = {};
    GetPrivateProfileStringW(L"module", L"base", L"0", buffer, 64, path.c_str());
    info.base = static_cast<uintptr_t>(ParseHex(buffer));
    if (!info.base) return false;

    GetPrivateProfileStringW(L"module", L"entry", L"0", buffer, 64, path.c_str());
    info.entry_rva = static_cast<uint32_t>(ParseHex(buffer));
    GetPrivateProfileStringW(L"module", L"exception", L"0", buffer, 64, path.c_str());
    info.exception_rva = static_cast<uint32_t>(ParseHex(buffer));
    GetPrivateProfileStringW(L"module", L"exception_size", L"0", buffer, 64, path.c_str());
    info.exception_size = static_cast<uint32_t>(ParseHex(buffer));
    GetPrivateProfileStringW(L"module", L"exception_registered", L"0", buffer, 64, path.c_str());
    info.exception_registered = ParseHex(buffer) != 0;

    wchar_t dll[MAX_PATH] = {};
    GetPrivateProfileStringW(L"module", L"dll", L"", dll, MAX_PATH, path.c_str());
    info.dll = dll;
    return true;
}

void DeleteSession(DWORD pid) {
    DeleteFileW(SessionPath(pid).c_str());
}

std::vector<DWORD> SessionPids() {
    std::vector<DWORD> pids;
    WIN32_FIND_DATAW data{};
    HANDLE find = FindFirstFileW((SessionDirectory() + L"\\*.ini").c_str(), &data);
    if (find == INVALID_HANDLE_VALUE) return pids;
    do {
        DWORD pid = static_cast<DWORD>(wcstoul(data.cFileName, nullptr, 10));
        if (pid) pids.push_back(pid);
    } while (FindNextFileW(find, &data));
    FindClose(find);
    return pids;
}

void PruneSessions() {
    const DWORD self = GetCurrentProcessId();
    for (DWORD pid : SessionPids()) {
        if (pid == self || ProcessAlive(pid)) continue;
        Log("session %lu: process gone, dropped", pid);
        DeleteSession(pid);
    }
}

// --- injection ---------------------------------------------------------------

bool InjectInto(DWORD pid, const std::vector<uint8_t>& image, const std::wstring& id) {
    HANDLE process = nvsp::proc::Open(pid);
    if (!process) {
        Log("inject %lu: OpenProcess failed %lu", pid, GetLastError());
        return false;
    }

    const auto status = nvsp::mm::MapImage(process, image.data(), image.size(), {});
    CloseHandle(process);

    if (!status.ok) {
        Log("inject %lu: map failed stage=%d error=%lu", pid, static_cast<int>(status.stage),
            status.error);
        return false;
    }

    WriteSession(pid, status.module, id);
    Log("inject %lu: ok base=%p", pid, reinterpret_cast<void*>(status.module.base));
    return true;
}

bool EjectFrom(DWORD pid) {
    SessionInfo info;
    if (!ReadSession(pid, info)) return true;

    HANDLE process = nvsp::proc::Open(pid);
    if (!process) return false;

    nvsp::mm::Module module{};
    module.base = info.base;
    module.entry_rva = info.entry_rva;
    module.exception_rva = info.exception_rva;
    module.exception_size = info.exception_size;
    module.exception_registered = info.exception_registered;
    const bool ok = nvsp::mm::Unmap(process, module);
    CloseHandle(process);
    if (ok) DeleteSession(pid);
    return ok;
}

bool ApplyMode(DWORD pid, uintptr_t base, int mode) {
    HANDLE process = nvsp::proc::Open(pid);
    if (!process) return false;

    uint64_t result = 0;
    const bool ok = nvsp::mm::CallExport(process, base, "NvspApply", static_cast<uint64_t>(mode),
                                         0, 0, &result);
    CloseHandle(process);
    return ok;
}

// --- configuration -----------------------------------------------------------

void SplitTargets(const std::wstring& text, std::vector<std::wstring>& out) {
    std::wstring current;
    for (wchar_t character : text) {
        if (character == L';' || character == L',' || character == L' ') {
            if (!current.empty()) {
                out.push_back(current);
                current.clear();
            }
        } else {
            current.push_back(character);
        }
    }
    if (!current.empty()) out.push_back(current);
}

void EnsureConfig() {
    if (GetFileAttributesW(g_config_path.c_str()) != INVALID_FILE_ATTRIBUTES) return;

    // Written as raw UTF-16 (with BOM, so the profile API keeps it Unicode) so
    // the file explains itself the first time a user opens it. Names are
    // separated by ';', ',' or spaces; an empty list still patches NVIDIA's
    // capture stack, it just has no payload target.
    const std::wstring text =
        L"\uFEFF"
        L"; nvsp - nvsp.ini\n"
        L";\n"
        L"; targets  exe names whose windows must stay out of recordings\n"
        L";          separate with ';' or spaces, e.g. overlay.exe;second.exe\n"
        L"; mode     2 = window excluded from capture, 1 = black box, 0 = off\n"
        L"\n"
        L"[nvsp]\n"
        L"targets=\n"
        L"mode=2\n";

    HANDLE file = CreateFileW(g_config_path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return;

    DWORD written = 0;
    WriteFile(file, text.data(), static_cast<DWORD>(text.size() * sizeof(wchar_t)), &written, nullptr);
    CloseHandle(file);
}

void LoadConfig() {
    EnsureConfig();

    wchar_t targets[512] = {};
    GetPrivateProfileStringW(L"nvsp", L"targets", L"", targets,
                             static_cast<DWORD>(std::size(targets)), g_config_path.c_str());
    SplitTargets(targets, g_targets);
}

// --- worker ------------------------------------------------------------------

bool IsOurDll(const std::wstring& dll, const wchar_t* needle) {
    return dll.find(needle) != std::wstring::npos;
}

void SyncOnce() {
    PruneSessions();

    // OFF: the capture hook must not be installed, otherwise forcing DDA would
    // keep hiding windows while the user asked for normal recording. Mode 1
    // (black box) still needs the hook, so only mode 0 turns it off.
    if (g_mode == 0) {
        for (const wchar_t* name : kHookTargets) {
            for (const auto& entry : nvsp::proc::Find(name)) {
                SessionInfo info;
                if (ReadSession(entry.pid, info) && IsOurDll(info.dll, L"caphook")) {
                    EjectFrom(entry.pid);
                    Log("capture hook %lu: ejected (streamproof off)", entry.pid);
                }
            }
        }
        for (DWORD pid : SessionPids()) {
            SessionInfo info;
            if (ReadSession(pid, info) && IsOurDll(info.dll, L"payload")) {
                ApplyMode(pid, info.base, 0);
            }
        }
        return;
    }

    // Hook every NVIDIA capture process. A session pointing at a different
    // caphook build means an update: eject and mount the current one.
    for (const wchar_t* name : kHookTargets) {
        for (const auto& entry : nvsp::proc::Find(name)) {
            SessionInfo info;
            if (ReadSession(entry.pid, info)) {
                if (IsOurDll(info.dll, L"caphook") && info.dll != g_caphook_id) {
                    Log("capture hook %lu: replacing %ls", entry.pid, info.dll.c_str());
                    EjectFrom(entry.pid);
                    InjectInto(entry.pid, g_caphook_image, g_caphook_id);
                }
                continue;
            }
            InjectInto(entry.pid, g_caphook_image, g_caphook_id);
        }
    }

    // Payload into every configured target.
    for (const auto& target : g_targets) {
        for (const auto& entry : nvsp::proc::Find(target.c_str())) {
            SessionInfo info;
            if (!ReadSession(entry.pid, info)) {
                if (!InjectInto(entry.pid, g_payload_image, g_payload_id)) continue;
                if (!ReadSession(entry.pid, info)) continue;
            }
            if (!IsOurDll(info.dll, L"payload")) continue;
            ApplyMode(entry.pid, info.base, g_mode);
        }
    }

    // Re-apply to every payload session, so windows created after the last
    // toggle are covered too.
    for (DWORD pid : SessionPids()) {
        SessionInfo info;
        if (!ReadSession(pid, info)) {
            DeleteSession(pid);
            continue;
        }
        if (!IsOurDll(info.dll, L"payload")) continue;
        ApplyMode(pid, info.base, g_mode);
    }
}

DWORD WINAPI WorkerMain(LPVOID) {
    for (;;) {
        SyncOnce();
        if (WaitForSingleObject(g_stop, 2000) == WAIT_OBJECT_0) break;
    }
    return 0;
}

}  // namespace

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR command_line, int) {
    UNREFERENCED_PARAMETER(command_line);

    g_exe_directory[0] = L'\0';
    wcscpy_s(g_exe_directory, ExeDirectory().c_str());

    if (!IsElevated()) {
        MessageBoxW(nullptr, L"nvsp needs administrator rights to hook NVIDIA's system processes.",
                    L"nvsp", MB_OK | MB_ICONERROR);
        return 1;
    }

    HANDLE mutex = CreateMutexW(nullptr, TRUE, L"Global\\NVSP.Singleton");
    if (!mutex || GetLastError() == ERROR_ALREADY_EXISTS) {
        Log("already running");
        return 0;
    }

    EnsureDirectory(DataDirectory());
    EnsureDirectory(SessionDirectory());
    g_config_path = std::wstring(g_exe_directory) + L"\\nvsp.ini";
    LoadConfig();

    nvsp::proc::EnableDebugPrivilege();

    g_caphook_id = Materialize(kResourceCaphook, g_caphook_image, L"caphook");
    g_payload_id = Materialize(kResourcePayload, g_payload_image, L"payload");
    if (g_caphook_id.empty() || g_payload_id.empty()) {
        MessageBoxW(nullptr, L"Embedded modules are missing from this build.", L"nvsp",
                    MB_OK | MB_ICONERROR);
        return 1;
    }

    // Command line targets add to (and override) the config list.
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (argv) {
        for (int i = 1; i + 1 < argc; ++i) {
            if (_wcsicmp(argv[i], L"--target") == 0) {
                g_targets.push_back(argv[i + 1]);
                ++i;
            }
        }
        LocalFree(argv);
    }

    const int configured = GetPrivateProfileIntW(L"nvsp", L"mode", 2, g_config_path.c_str());
    InterlockedExchange(&g_mode, (configured == 0 || configured == 1) ? configured : 2);

    g_stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    g_worker = CreateThread(nullptr, 0, WorkerMain, nullptr, 0, nullptr);

    Log("started pid=%lu hooks=%ls payload=%ls targets=%zu mode=%ld", GetCurrentProcessId(),
        g_caphook_id.c_str(), g_payload_id.c_str(), g_targets.size(), g_mode);

    // Nothing to toggle and nothing to close: the worker owns the process for
    // as long as it runs. Ending nvsp.exe from Task Manager or a reboot stops
    // it; the next run replaces whatever is still mapped in NVIDIA's processes.
    WaitForSingleObject(g_stop, INFINITE);

    if (g_worker) {
        WaitForSingleObject(g_worker, 5000);
        CloseHandle(g_worker);
        g_worker = nullptr;
    }
    if (g_stop) CloseHandle(g_stop);
    if (mutex) CloseHandle(mutex);
    return 0;
}
