// Small process helpers used by the loader and by any host that wants to
// reuse the manual mapper.
#pragma once

#include <windows.h>
#include <tlhelp32.h>

#include <cwchar>
#include <string>
#include <vector>

namespace nvsp {
namespace proc {

struct Entry {
    DWORD pid = 0;
    std::wstring name;
};

inline std::vector<Entry> List() {
    std::vector<Entry> result;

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

inline std::vector<Entry> Find(const wchar_t* name) {
    std::vector<Entry> result;
    if (!name || !*name) return result;

    for (const auto& entry : List()) {
        if (_wcsicmp(entry.name.c_str(), name) == 0) result.push_back(entry);
    }

    return result;
}

inline HANDLE Open(DWORD pid, DWORD access = PROCESS_ALL_ACCESS) {
    return OpenProcess(access, FALSE, pid);
}

inline bool EnableDebugPrivilege() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
        return false;
    }

    LUID luid{};
    const bool looked_up =
        LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &luid) != FALSE;

    bool enabled = false;
    if (looked_up) {
        TOKEN_PRIVILEGES privileges{};
        privileges.PrivilegeCount = 1;
        privileges.Privileges[0].Luid = luid;
        privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

        SetLastError(ERROR_SUCCESS);
        enabled = AdjustTokenPrivileges(token, FALSE, &privileges, sizeof(privileges), nullptr,
                                        nullptr) != FALSE;
        if (GetLastError() != ERROR_SUCCESS) enabled = false;
    }

    CloseHandle(token);
    return enabled;
}

inline bool IsWow64(HANDLE process) {
    BOOL wow64 = FALSE;
    if (!IsWow64Process(process, &wow64)) return false;
    return wow64 != FALSE;
}

inline std::wstring ImagePath(HANDLE process) {
    wchar_t buffer[MAX_PATH * 4] = {};
    DWORD size = static_cast<DWORD>(std::size(buffer));
    if (!QueryFullProcessImageNameW(process, 0, buffer, &size)) return std::wstring();
    return std::wstring(buffer, size);
}

inline bool HasModule(DWORD pid, const wchar_t* name) {
    if (!name || !*name) return false;

    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snapshot == INVALID_HANDLE_VALUE) return false;

    MODULEENTRY32W entry{};
    entry.dwSize = sizeof(entry);

    bool found = false;
    for (BOOL ok = Module32FirstW(snapshot, &entry); ok; ok = Module32NextW(snapshot, &entry)) {
        if (_wcsicmp(entry.szModule, name) == 0) {
            found = true;
            break;
        }
    }

    CloseHandle(snapshot);
    return found;
}

}  // namespace proc
}  // namespace nvsp
