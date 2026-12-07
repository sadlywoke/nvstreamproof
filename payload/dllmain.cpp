// nvsp_payload.dll - the payload image mapped into the target process.
//
// The payload does not need to know how it was loaded. DllMain applies the
// configured capture affinity to the host's top-level windows and restores it
// on detach. Exports exist so the mapper can drive it remotely.
#include <windows.h>

#include "streamproof.hpp"

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID) {
    switch (reason) {
    case DLL_PROCESS_ATTACH:
        DisableThreadLibraryCalls(module);
        streamproof::StartFromConfig();
        break;
    case DLL_PROCESS_DETACH:
        streamproof::Stop();
        break;
    default:
        break;
    }
    return TRUE;
}

extern "C" __declspec(dllexport) int NvspPing() {
    return 0x4E565350;  // "NVSP"
}

extern "C" __declspec(dllexport) int NvspVersion() {
    return 0x00010000;
}

extern "C" __declspec(dllexport) int NvspApply(int mode) {
    return streamproof::Apply(mode);
}
