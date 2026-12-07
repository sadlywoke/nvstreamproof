// nvsp.dll - the one image the library embeds.
//
// The same image has two roles, selected by the caller after mapping:
//
//   capture role  NvspHookInstall()   patched into NVIDIA's capture processes
//   payload role  NvspApply(mode)     mapped into a process whose windows must
//                                     disappear from the recording
//
// DllMain stays passive: nothing is installed on attach, so mapping the image
// into an arbitrary process never surprises the host. On detach everything is
// undone before the mapper frees the image.
#include <windows.h>

#include "streamproof.hpp"

extern "C" int NvspHookInstall();
extern "C" int NvspHookUninstall();
extern "C" int NvspHookStatus();

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID) {
    switch (reason) {
    case DLL_PROCESS_ATTACH:
        DisableThreadLibraryCalls(module);
        break;
    case DLL_PROCESS_DETACH:
        NvspHookUninstall();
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
    return 0x00020000;
}

// Payload role: mark this process's windows with WDA_EXCLUDEFROMCAPTURE.
extern "C" __declspec(dllexport) int NvspApply(int mode) {
    return streamproof::Apply(mode);
}

// Combined status: capture hook bits for the capture role. The payload role
// reports through NvspApply's return value instead.
extern "C" __declspec(dllexport) int NvspStatus() {
    return NvspHookStatus();
}
