// dxgi_probe - measures what DXGI Desktop Duplication reports while a window is
// hidden from screen capture, and what those frames actually contain.
//
// The probe owns the window, so it can set any affinity on it and duplicate the
// desktop at the same time. No other process, no injection, no recorder needed.
//
// The field that matters to recorders like ShadowPlay is
// DXGI_OUTDUPL_FRAME_INFO.ProtectedContentMaskedOut: "the desktop image had
// protected content and I blacked it out". Recorders abort when they see it.
//
// Usage: dxgi_probe [--seconds N] [--set HEXAFFINITY]
//        --set 0   WDA_NONE              (control: window must be captured)
//        --set 1   WDA_MONITOR
//        --set 11  WDA_EXCLUDEFROMCAPTURE
#include <windows.h>

#include <d3d11.h>
#include <dxgi1_2.h>

#include <cstdio>
#include <cstring>

#pragma comment(lib, "d3d11.lib")
#pragma comment(lib, "dxgi.lib")

namespace {

constexpr wchar_t kWindowClass[] = L"nvsp_dxgi_probe";
constexpr int kWidth = 400;
constexpr int kHeight = 300;
constexpr int kOriginX = 200;
constexpr int kOriginY = 200;

LRESULT CALLBACK WindowProc(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
    if (message == WM_PAINT) {
        PAINTSTRUCT paint{};
        HDC dc = BeginPaint(window, &paint);
        HBRUSH brush = CreateSolidBrush(RGB(0, 255, 0));
        FillRect(dc, &paint.rcPaint, brush);
        DeleteObject(brush);
        EndPaint(window, &paint);
        return 0;
    }
    if (message == WM_ERASEBKGND) return 1;
    return DefWindowProcW(window, message, wparam, lparam);
}

HWND CreateProbeWindow() {
    WNDCLASSEXW cls{};
    cls.cbSize = sizeof(cls);
    cls.lpfnWndProc = WindowProc;
    cls.hInstance = GetModuleHandleW(nullptr);
    cls.hbrBackground = CreateSolidBrush(RGB(0, 255, 0));
    cls.lpszClassName = kWindowClass;
    RegisterClassExW(&cls);

    HWND window = CreateWindowExW(WS_EX_TOPMOST, kWindowClass, L"nvsp dxgi probe",
                                  WS_POPUP | WS_VISIBLE, kOriginX, kOriginY, kWidth, kHeight,
                                  nullptr, nullptr, GetModuleHandleW(nullptr), nullptr);
    return window;
}

bool ReadPixel(ID3D11Device* device, ID3D11DeviceContext* context, ID3D11Texture2D* texture,
               UINT x, UINT y, BYTE out[4]) {
    D3D11_TEXTURE2D_DESC desc{};
    texture->GetDesc(&desc);

    D3D11_TEXTURE2D_DESC staging_desc = desc;
    staging_desc.Usage = D3D11_USAGE_STAGING;
    staging_desc.BindFlags = 0;
    staging_desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
    staging_desc.MiscFlags = 0;

    ID3D11Texture2D* staging = nullptr;
    if (FAILED(device->CreateTexture2D(&staging_desc, nullptr, &staging))) return false;

    context->CopyResource(staging, texture);

    D3D11_MAPPED_SUBRESOURCE mapped{};
    if (FAILED(context->Map(staging, 0, D3D11_MAP_READ, 0, &mapped))) {
        staging->Release();
        return false;
    }

    auto* row = static_cast<const BYTE*>(mapped.pData) + static_cast<size_t>(y) * mapped.RowPitch +
                static_cast<size_t>(x) * 4;
    std::memcpy(out, row, 4);

    context->Unmap(staging, 0);
    staging->Release();
    return true;
}

void PumpMessages() {
    MSG message{};
    while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) {
        TranslateMessage(&message);
        DispatchMessageW(&message);
    }
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    UINT seconds = 3;
    DWORD affinity = 0;
    bool set_affinity = false;
    bool info = false;
    bool check_only = false;

    for (int i = 1; i < argc; ++i) {
        if (_wcsicmp(argv[i], L"--seconds") == 0 && i + 1 < argc) {
            seconds = static_cast<UINT>(_wtoi(argv[++i]));
        } else if (_wcsicmp(argv[i], L"--set") == 0 && i + 1 < argc) {
            affinity = wcstoul(argv[++i], nullptr, 16);
            set_affinity = true;
        } else if (_wcsicmp(argv[i], L"--info") == 0) {
            info = true;
        } else if (_wcsicmp(argv[i], L"--check") == 0) {
            check_only = true;
        }
    }

    if (check_only) {
        ID3D11Device* probe_device = nullptr;
        ID3D11DeviceContext* probe_context = nullptr;
        D3D_FEATURE_LEVEL probe_level = D3D_FEATURE_LEVEL_11_0;
        if (FAILED(D3D11CreateDevice(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0, nullptr, 0,
                                     D3D11_SDK_VERSION, &probe_device, &probe_level,
                                     &probe_context))) {
            std::printf("NO-DEVICE\n");
            return 2;
        }

        IDXGIDevice* probe_dxgi = nullptr;
        probe_device->QueryInterface(__uuidof(IDXGIDevice), reinterpret_cast<void**>(&probe_dxgi));
        IDXGIAdapter* probe_adapter = nullptr;
        probe_dxgi->GetAdapter(&probe_adapter);
        IDXGIOutput* probe_output = nullptr;
        if (FAILED(probe_adapter->EnumOutputs(0, &probe_output))) {
            std::printf("NO-OUTPUT\n");
            return 2;
        }
        IDXGIOutput1* probe_output1 = nullptr;
        probe_output->QueryInterface(__uuidof(IDXGIOutput1),
                                     reinterpret_cast<void**>(&probe_output1));

        IDXGIOutputDuplication* probe_dup = nullptr;
        const HRESULT dup_hr = probe_output1->DuplicateOutput(probe_device, &probe_dup);
        if (SUCCEEDED(dup_hr)) {
            std::printf("FREE\n");
            probe_dup->Release();
        } else if (dup_hr == E_ACCESSDENIED) {
            std::printf("HELD\n");
        } else {
            std::printf("ERROR 0x%08lX\n", static_cast<unsigned long>(dup_hr));
        }

        probe_output1->Release();
        probe_output->Release();
        probe_adapter->Release();
        probe_dxgi->Release();
        probe_context->Release();
        probe_device->Release();
        return 0;
    }

    HWND window = CreateProbeWindow();
    if (!window) {
        std::printf("CreateWindow failed: %lu\n", GetLastError());
        return 1;
    }

    PumpMessages();
    Sleep(200);

    if (set_affinity) {
        if (!SetWindowDisplayAffinity(window, affinity)) {
            std::printf("SetWindowDisplayAffinity(0x%lX) failed: %lu\n",
                        static_cast<unsigned long>(affinity), GetLastError());
            return 1;
        }
        Sleep(400);
    }

    DWORD effective = 0;
    GetWindowDisplayAffinity(window, &effective);
    std::printf("probe window affinity=0x%lX (requested 0x%lX)\n",
                static_cast<unsigned long>(effective),
                static_cast<unsigned long>(set_affinity ? affinity : 0));

    ID3D11Device* device = nullptr;
    ID3D11DeviceContext* context = nullptr;
    D3D_FEATURE_LEVEL level = D3D_FEATURE_LEVEL_11_0;

    HRESULT hr = D3D11CreateDevice(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0, nullptr, 0,
                                   D3D11_SDK_VERSION, &device, &level, &context);
    if (FAILED(hr)) {
        std::printf("D3D11CreateDevice failed: 0x%08lX\n", static_cast<unsigned long>(hr));
        return 1;
    }

    IDXGIDevice* dxgi_device = nullptr;
    device->QueryInterface(__uuidof(IDXGIDevice), reinterpret_cast<void**>(&dxgi_device));

    IDXGIAdapter* adapter = nullptr;
    dxgi_device->GetAdapter(&adapter);

    IDXGIOutput* output = nullptr;
    hr = adapter->EnumOutputs(0, &output);
    if (FAILED(hr)) {
        std::printf("EnumOutputs failed: 0x%08lX\n", static_cast<unsigned long>(hr));
        return 1;
    }

    DXGI_OUTPUT_DESC output_desc{};
    output->GetDesc(&output_desc);

    IDXGIOutput1* output1 = nullptr;
    output->QueryInterface(__uuidof(IDXGIOutput1), reinterpret_cast<void**>(&output1));

    IDXGIOutputDuplication* duplication = nullptr;
    hr = output1->DuplicateOutput(device, &duplication);
    if (FAILED(hr)) {
        std::printf("DuplicateOutput failed: 0x%08lX\n", static_cast<unsigned long>(hr));
        if (hr == E_ACCESSDENIED) {
            std::printf("  -> another process holds desktop duplication (a recorder is running)\n");
        }
        return 1;
    }

    // Re-assert the window on top; DuplicateOutput can force a mode change.
    SetWindowPos(window, HWND_TOPMOST, kOriginX, kOriginY, kWidth, kHeight,
                 SWP_SHOWWINDOW | SWP_NOACTIVATE);
    PumpMessages();
    Sleep(300);

    if (info) {
        HMODULE dxgi = GetModuleHandleW(L"dxgi.dll");
        const uintptr_t base = reinterpret_cast<uintptr_t>(dxgi);
        auto* vtable = *reinterpret_cast<uintptr_t**>(duplication);
        const uintptr_t acquire = vtable[8];
        const auto rva = [base](uintptr_t value) {
            return static_cast<unsigned long long>(value - base);
        };

        std::printf("dxgi.dll            %p\n", static_cast<void*>(dxgi));
        std::printf("duplication object  %p\n", static_cast<void*>(duplication));
        std::printf("vtable              %p  (rva 0x%llX)\n", static_cast<void*>(vtable),
                    rva(reinterpret_cast<uintptr_t>(vtable)));
        std::printf("AcquireNextFrame    %p  (rva 0x%llX)\n",
                    reinterpret_cast<void*>(acquire), rva(acquire));
        std::printf("vtable slots 0..12:\n");
        for (int slot = 0; slot <= 12; ++slot) {
            std::printf("  [%2d] %p  (rva 0x%llX)\n", slot,
                        reinterpret_cast<void*>(vtable[slot]), rva(vtable[slot]));
        }
        std::printf("AcquireNextFrame bytes:");
        const auto* bytes = reinterpret_cast<const unsigned char*>(acquire);
        for (int i = 0; i < 16; ++i) std::printf(" %02X", bytes[i]);
        std::printf("\n");
    }

    const UINT local_x = static_cast<UINT>(kOriginX + kWidth / 2 -
                                           output_desc.DesktopCoordinates.left);
    const UINT local_y = static_cast<UINT>(kOriginY + kHeight / 2 -
                                           output_desc.DesktopCoordinates.top);

    int masked_frames = 0;
    int clean_frames = 0;
    BYTE last_pixel[4] = {};
    bool have_pixel = false;

    const ULONGLONG deadline = GetTickCount64() + seconds * 1000ULL;

    while (GetTickCount64() < deadline) {
        PumpMessages();

        DXGI_OUTDUPL_FRAME_INFO info{};
        IDXGIResource* resource = nullptr;

        hr = duplication->AcquireNextFrame(200, &info, &resource);
        if (hr == DXGI_ERROR_WAIT_TIMEOUT) {
            // Nothing changed on screen; nudge the desktop and try again.
            InvalidateRect(window, nullptr, TRUE);
            UpdateWindow(window);
            continue;
        }

        if (FAILED(hr)) {
            std::printf("AcquireNextFrame failed: 0x%08lX\n", static_cast<unsigned long>(hr));
            break;
        }

        if (info.ProtectedContentMaskedOut) {
            ++masked_frames;
        } else {
            ++clean_frames;
        }

        if (resource) {
            ID3D11Texture2D* texture = nullptr;
            if (SUCCEEDED(resource->QueryInterface(__uuidof(ID3D11Texture2D),
                                                   reinterpret_cast<void**>(&texture)))) {
                D3D11_TEXTURE2D_DESC desc{};
                texture->GetDesc(&desc);
                if (local_x < desc.Width && local_y < desc.Height) {
                    have_pixel = ReadPixel(device, context, texture, local_x, local_y, last_pixel);
                }
                texture->Release();
            }
            resource->Release();
        }

        duplication->ReleaseFrame();
    }

    std::printf("\n");
    std::printf("frames: masked_out=%d  clean=%d\n", masked_frames, clean_frames);

    const char* verdict;
    if (masked_frames && !clean_frames) {
        verdict = "ProtectedContentMaskedOut=TRUE on every frame -> recorder aborts";
    } else if (clean_frames && !masked_frames) {
        verdict = "ProtectedContentMaskedOut stayed FALSE -> recorder keeps recording";
    } else if (masked_frames) {
        verdict = "ProtectedContentMaskedOut flickers between TRUE and FALSE";
    } else {
        verdict = "no frames captured";
    }
    std::printf("verdict: %s\n", verdict);

    if (have_pixel) {
        const bool green = last_pixel[1] > 200 && last_pixel[0] < 40 && last_pixel[2] < 40;
        std::printf("window pixel: #%02X%02X%02X%02X -> window %s in the captured frame\n",
                    last_pixel[0], last_pixel[1], last_pixel[2], last_pixel[3],
                    green ? "VISIBLE" : "HIDDEN");
    }

    duplication->Release();
    output1->Release();
    output->Release();
    adapter->Release();
    dxgi_device->Release();
    context->Release();
    device->Release();
    DestroyWindow(window);
    return 0;
}
