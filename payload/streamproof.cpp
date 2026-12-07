#include "streamproof.hpp"

#include <windows.h>

#include <cstdarg>
#include <cstdio>
#include <cwchar>
#include <iterator>
#include <string>

#ifndef WDA_EXCLUDEFROMCAPTURE
#define WDA_EXCLUDEFROMCAPTURE 0x00000011
#endif

namespace {

constexpr int kMaxTracked = 64;

HWND g_tracked[kMaxTracked] = {};
int g_tracked_count = 0;
SRWLOCK g_lock = SRWLOCK_INIT;

std::wstring ProgramDataPath() {
    wchar_t buffer[MAX_PATH] = {};
    const DWORD length = GetEnvironmentVariableW(L"ProgramData", buffer, MAX_PATH);
    if (!length || length >= MAX_PATH) return L"C:\\ProgramData";
    return std::wstring(buffer, length);
}

std::wstring ConfigPath() {
    return ProgramDataPath() + L"\\nvsp\\config.ini";
}

std::wstring LogPath() {
    return ProgramDataPath() + L"\\nvsp\\payload.log";
}

void EnsureDirectory() {
    const std::wstring directory = ProgramDataPath() + L"\\nvsp";
    if (!CreateDirectoryW(directory.c_str(), nullptr) &&
        GetLastError() != ERROR_ALREADY_EXISTS) {
        return;
    }
}

void Log(const wchar_t* format, ...) {
#ifdef NVSP_SILENT
    (void)format;
    return;
#else
    EnsureDirectory();

    wchar_t line[1024] = {};
    SYSTEMTIME now{};
    GetLocalTime(&now);

    int offset = swprintf_s(line, L"[%04u-%02u-%02u %02u:%02u:%02u] ", now.wYear, now.wMonth,
                            now.wDay, now.wHour, now.wMinute, now.wSecond);
    if (offset < 0) return;

    va_list args;
    va_start(args, format);
    vswprintf_s(line + offset, 1024 - offset, format, args);
    va_end(args);

    wcscat_s(line, L"\r\n");

    const int needed = WideCharToMultiByte(CP_UTF8, 0, line, -1, nullptr, 0, nullptr, nullptr);
    if (needed <= 1) return;

    std::string utf8(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, line, -1, &utf8[0], needed, nullptr, nullptr);
    utf8.resize(static_cast<size_t>(needed - 1));

    HANDLE file = CreateFileW(LogPath().c_str(), FILE_APPEND_DATA,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return;

    DWORD written = 0;
    WriteFile(file, utf8.data(), static_cast<DWORD>(utf8.size()), &written, nullptr);
    CloseHandle(file);
#endif
}

const char* ModeName(int mode) {
    switch (mode) {
    case 0: return "none";
    case 1: return "monitor";
    case 2: return "exclude-from-capture";
    default: return "unknown";
    }
}

DWORD ToDisplayAffinity(int mode) {
    switch (mode) {
    case 0: return WDA_NONE;
    case 1: return WDA_MONITOR;
    case 2: return WDA_EXCLUDEFROMCAPTURE;
    default: return WDA_NONE;
    }
}

struct ApplyContext {
    DWORD pid = 0;
    int mode = 0;
    DWORD wda = WDA_NONE;
    const wchar_t* filter = L"";
    int applied = 0;
    int failed = 0;
};

bool ContainsNoCase(const std::wstring& haystack, const wchar_t* needle) {
    if (!needle || !*needle) return true;
    const size_t length = wcslen(needle);
    if (length > haystack.size()) return false;

    for (size_t i = 0; i + length <= haystack.size(); ++i) {
        if (_wcsnicmp(haystack.c_str() + i, needle, length) == 0) return true;
    }
    return false;
}

bool MatchesFilter(const std::wstring& text, const wchar_t* filter) {
    return ContainsNoCase(text, filter);
}

bool Track(HWND window) {
    bool added = false;
    AcquireSRWLockExclusive(&g_lock);
    for (int i = 0; i < g_tracked_count; ++i) {
        if (g_tracked[i] == window) {
            ReleaseSRWLockExclusive(&g_lock);
            return false;
        }
    }
    if (g_tracked_count < kMaxTracked) {
        g_tracked[g_tracked_count++] = window;
        added = true;
    }
    ReleaseSRWLockExclusive(&g_lock);
    return added;
}

void ClearTracked() {
    HWND local[kMaxTracked] = {};
    int count = 0;

    AcquireSRWLockExclusive(&g_lock);
    count = g_tracked_count;
    for (int i = 0; i < count; ++i) local[i] = g_tracked[i];
    g_tracked_count = 0;
    ReleaseSRWLockExclusive(&g_lock);

    for (int i = 0; i < count; ++i) {
        SetWindowDisplayAffinity(local[i], WDA_NONE);
    }
}

BOOL CALLBACK EnumWindowsProc(HWND window, LPARAM parameter) {
    auto* context = reinterpret_cast<ApplyContext*>(parameter);

    DWORD pid = 0;
    GetWindowThreadProcessId(window, &pid);
    if (pid != context->pid) return TRUE;
    if (!IsWindowVisible(window)) return TRUE;

    wchar_t class_name[256] = {};
    wchar_t title[512] = {};
    GetClassNameW(window, class_name, static_cast<int>(std::size(class_name)));
    GetWindowTextW(window, title, static_cast<int>(std::size(title)));

    const std::wstring identity = std::wstring(class_name) + L" | " + title;
    if (!MatchesFilter(identity, context->filter)) return TRUE;

    if (SetWindowDisplayAffinity(window, context->wda)) {
        Track(window);
        ++context->applied;
        Log(L"affinity ok hwnd=%p mode=%hs class=%ls title=%ls", window,
            ModeName(context->mode), class_name, title);
    } else {
        ++context->failed;
        Log(L"affinity failed hwnd=%p mode=%hs error=%lu class=%ls title=%ls", window,
            ModeName(context->mode), GetLastError(), class_name, title);
    }

    return TRUE;
}

int ApplyWithFilter(int mode, const wchar_t* filter) {
    if (mode < 0 || mode > 2) {
        Log(L"rejected invalid mode %d", mode);
        return -1;
    }

    if (mode == 0) {
        ClearTracked();
        Log(L"restored WDA_NONE");
        return 0;
    }

    ApplyContext context{};
    context.pid = GetCurrentProcessId();
    context.mode = mode;
    context.wda = ToDisplayAffinity(mode);
    context.filter = filter;

    EnumWindows(EnumWindowsProc, reinterpret_cast<LPARAM>(&context));

    Log(L"apply done pid=%lu mode=%hs filter='%ls' ok=%d failed=%d", context.pid,
        ModeName(mode), filter ? filter : L"", context.applied, context.failed);

    return context.applied;
}

}  // namespace

namespace streamproof {

int Apply(int mode) {
    return ApplyWithFilter(mode, L"");
}

void StartFromConfig() {
    const std::wstring config = ConfigPath();

    const int mode = GetPrivateProfileIntW(L"streamproof", L"mode", 2, config.c_str());

    wchar_t filter[256] = {};
    GetPrivateProfileStringW(L"streamproof", L"filter", L"", filter,
                             static_cast<DWORD>(std::size(filter)), config.c_str());

    Log(L"payload attached pid=%lu host=%p config=%ls", GetCurrentProcessId(),
        GetModuleHandleW(nullptr), config.c_str());
    Log(L"config mode=%d filter='%ls'", mode, filter);

    ApplyWithFilter(mode, filter);
}

void Stop() {
    ClearTracked();
    Log(L"payload detach pid=%lu", GetCurrentProcessId());
}

}  // namespace streamproof
