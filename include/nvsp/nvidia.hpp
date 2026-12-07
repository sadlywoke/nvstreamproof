// Known NVIDIA capture/overlay processes and a couple of helpers that keep the
// NVIDIA-specific naming in one place.
#pragma once

#include "nvsp/process.hpp"

#include <windows.h>

#include <vector>

namespace nvsp {
namespace nvidia {

inline const wchar_t* const kOverlayProcess = L"NVIDIA Overlay.exe";
inline const wchar_t* const kShareProcess = L"NVIDIA Share.exe";
inline const wchar_t* const kContainerProcess = L"NVContainer.exe";

inline const wchar_t* const kProcesses[] = {
    kOverlayProcess,
    kShareProcess,
    kContainerProcess,
};

inline std::vector<proc::Entry> Find() {
    std::vector<proc::Entry> result;

    for (const wchar_t* name : kProcesses) {
        for (const auto& entry : proc::Find(name)) {
            bool duplicate = false;
            for (const auto& existing : result) {
                if (existing.pid == entry.pid) {
                    duplicate = true;
                    break;
                }
            }
            if (!duplicate) result.push_back(entry);
        }
    }

    return result;
}

inline bool IsRunning() {
    return !Find().empty();
}

}  // namespace nvidia
}  // namespace nvsp
