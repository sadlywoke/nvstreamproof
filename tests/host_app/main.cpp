// host_app - disposable target used by `nvsp-loader demo`.
// It creates one window and exits after --seconds (default 60).
#include <windows.h>

#include <cstdio>
#include <cstdlib>
#include <cwchar>

namespace {

constexpr wchar_t kClassName[] = L"NvspTestHost";

LRESULT CALLBACK WindowProc(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
    switch (message) {
    case WM_TIMER:
        PostQuitMessage(0);
        return 0;
    case WM_CLOSE:
        DestroyWindow(window);
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    default:
        break;
    }
    return DefWindowProcW(window, message, wparam, lparam);
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    int seconds = 60;
    for (int i = 1; i + 1 < argc; ++i) {
        if (_wcsicmp(argv[i], L"--seconds") == 0) {
            seconds = _wtoi(argv[i + 1]);
        }
    }

    WNDCLASSEXW window_class{};
    window_class.cbSize = sizeof(window_class);
    window_class.lpfnWndProc = WindowProc;
    window_class.hInstance = GetModuleHandleW(nullptr);
    window_class.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    window_class.lpszClassName = kClassName;

    if (!RegisterClassExW(&window_class)) return 1;

    HWND window = CreateWindowExW(0, kClassName, L"NVSP Test Host", WS_OVERLAPPEDWINDOW,
                                  CW_USEDEFAULT, CW_USEDEFAULT, 640, 360, nullptr, nullptr,
                                  window_class.hInstance, nullptr);
    if (!window) return 1;

    ShowWindow(window, SW_SHOW);
    UpdateWindow(window);

    std::wprintf(L"PID=%lu\nHWND=0x%p\n", GetCurrentProcessId(), window);
    std::fflush(stdout);

    if (seconds > 0) {
        SetTimer(window, 1, static_cast<UINT>(seconds) * 1000u, nullptr);
    }

    MSG message{};
    while (GetMessageW(&message, nullptr, 0, 0) > 0) {
        TranslateMessage(&message);
        DispatchMessageW(&message);
    }

    return 0;
}
