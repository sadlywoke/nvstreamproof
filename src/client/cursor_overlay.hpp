// Cursor companion embedded in nvsp.exe.
//
// ShadowPlay's DDA capture path records the composed desktop but never draws
// the pointer: the real cursor lives in a hardware plane that desktop
// duplication does not include. This keeps a layered, click-through window on
// top of the pointer, drawing the same bitmap at the same hotspot, so the
// recorder sees a cursor while the desktop looks unchanged.

#pragma once

#include <windows.h>

#include <cstdint>
#include <cstring>
#include <vector>

namespace nvsp {

class CursorOverlay {
public:
    void Start(HINSTANCE instance) {
        if (thread_) return;
        instance_ = instance;
        stop_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        thread_ = CreateThread(nullptr, 0, &CursorOverlay::ThreadMain, this, 0, nullptr);
    }

    void Stop() {
        if (!thread_) return;
        if (stop_) SetEvent(stop_);
        WaitForSingleObject(thread_, 3000);
        CloseHandle(thread_);
        thread_ = nullptr;
        if (stop_) {
            CloseHandle(stop_);
            stop_ = nullptr;
        }
    }

private:
    static DWORD WINAPI ThreadMain(LPVOID parameter) {
        static_cast<CursorOverlay*>(parameter)->Run();
        return 0;
    }

    static LRESULT CALLBACK WindowProc(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
        if (message == WM_NCHITTEST) return HTTRANSPARENT;
        if (message == WM_MOUSEACTIVATE) return MA_NOACTIVATE;
        if (message == WM_ERASEBKGND) return 1;
        return DefWindowProcW(window, message, wparam, lparam);
    }

    void Run() {
        WNDCLASSEXW cls{};
        cls.cbSize = sizeof(cls);
        cls.lpfnWndProc = &CursorOverlay::WindowProc;
        cls.hInstance = instance_;
        cls.lpszClassName = L"NvspCursorWindow";
        if (!RegisterClassExW(&cls) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return;

        window_ = CreateWindowExW(WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW |
                                      WS_EX_NOACTIVATE | WS_EX_TOPMOST,
                                  L"NvspCursorWindow", L"", WS_POPUP, 0, 0, 128, 128,
                                  nullptr, nullptr, instance_, nullptr);
        if (!window_) return;

        screen_ = GetDC(nullptr);
        if (!screen_) return;

        MSG message{};
        while (WaitForSingleObject(stop_, 0) != WAIT_OBJECT_0) {
            while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) {
                TranslateMessage(&message);
                DispatchMessageW(&message);
            }
            Update();
            Sleep(2);
        }

        if (window_) DestroyWindow(window_);
        ReleaseDC(nullptr, screen_);
    }

    bool BuildImage(HCURSOR cursor) {
        ICONINFO info{};
        if (!GetIconInfo(cursor, &info)) return false;

        // A cursor either has a colour bitmap or is a monochrome icon whose
        // mask holds two stacked halves (AND then XOR). The system arrow on
        // Windows 11 is monochrome, so requiring hbmColor hid the overlay.
        BITMAP color{};
        BITMAP mask{};
        int width = 0;
        int height = 0;
        if (info.hbmColor && GetObjectW(info.hbmColor, sizeof(color), &color)) {
            width = color.bmWidth;
            height = color.bmHeight;
        } else if (info.hbmMask && GetObjectW(info.hbmMask, sizeof(mask), &mask)) {
            width = mask.bmWidth;
            height = mask.bmHeight / 2;
        }

        const int hot_x = static_cast<int>(info.xHotspot);
        const int hot_y = static_cast<int>(info.yHotspot);
        if (info.hbmColor) DeleteObject(info.hbmColor);
        if (info.hbmMask) DeleteObject(info.hbmMask);

        if (width <= 0 || height <= 0 || width > 256 || height > 256) return false;

        BITMAPINFO bmi{};
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = width;
        bmi.bmiHeader.biHeight = -height;
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;

        void* dark_bits = nullptr;
        void* light_bits = nullptr;
        HDC dark_dc = CreateCompatibleDC(screen_);
        HDC light_dc = CreateCompatibleDC(screen_);
        HBITMAP dark_bmp = CreateDIBSection(screen_, &bmi, DIB_RGB_COLORS, &dark_bits, nullptr, 0);
        HBITMAP light_bmp =
            CreateDIBSection(screen_, &bmi, DIB_RGB_COLORS, &light_bits, nullptr, 0);
        if (!dark_dc || !light_dc || !dark_bmp || !light_bmp) {
            if (dark_bmp) DeleteObject(dark_bmp);
            if (light_bmp) DeleteObject(light_bmp);
            if (dark_dc) DeleteDC(dark_dc);
            if (light_dc) DeleteDC(light_dc);
            return false;
        }

        const size_t count = static_cast<size_t>(width) * height;
        std::memset(dark_bits, 0x00, count * 4);
        std::memset(light_bits, 0xFF, count * 4);

        HGDIOBJ old_dark = SelectObject(dark_dc, dark_bmp);
        HGDIOBJ old_light = SelectObject(light_dc, light_bmp);
        DrawIconEx(dark_dc, 0, 0, cursor, width, height, 0, nullptr, DI_NORMAL);
        DrawIconEx(light_dc, 0, 0, cursor, width, height, 0, nullptr, DI_NORMAL);
        SelectObject(dark_dc, old_dark);
        SelectObject(light_dc, old_light);

        pixels_.resize(count);
        const auto* dark = static_cast<const uint8_t*>(dark_bits);
        const auto* light = static_cast<const uint8_t*>(light_bits);
        for (size_t i = 0; i < count; ++i) {
            const uint8_t b = dark[i * 4 + 0];
            const uint8_t g = dark[i * 4 + 1];
            const uint8_t r = dark[i * 4 + 2];
            const int alpha = 255 - (static_cast<int>(light[i * 4 + 0]) - static_cast<int>(b));
            const int clamped = alpha < 0 ? 0 : (alpha > 255 ? 255 : alpha);
            pixels_[i] = (static_cast<uint32_t>(clamped) << 24) |
                         (static_cast<uint32_t>(r) << 16) | (static_cast<uint32_t>(g) << 8) |
                         static_cast<uint32_t>(b);
        }

        DeleteObject(dark_bmp);
        DeleteObject(light_bmp);
        DeleteDC(dark_dc);
        DeleteDC(light_dc);

        handle_ = cursor;
        width_ = width;
        height_ = height;
        hot_x_ = hot_x;
        hot_y_ = hot_y;
        return true;
    }

    void Hide() {
        if (!visible_) return;
        ShowWindow(window_, SW_HIDE);
        visible_ = false;
    }

    void Update() {
        CURSORINFO info{};
        info.cbSize = sizeof(info);
        if (!GetCursorInfo(&info) || !(info.flags & CURSOR_SHOWING) || !info.hCursor) {
            Hide();
            return;
        }

        if (info.hCursor != handle_) {
            if (!BuildImage(info.hCursor)) {
                Hide();
                return;
            }
        }

        POINT position{};
        if (!GetCursorPos(&position)) {
            Hide();
            return;
        }

        HDC memory = CreateCompatibleDC(screen_);
        if (!memory) return;

        BITMAPINFO bmi{};
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = width_;
        bmi.bmiHeader.biHeight = -height_;
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;

        void* bits = nullptr;
        HBITMAP bitmap = CreateDIBSection(screen_, &bmi, DIB_RGB_COLORS, &bits, nullptr, 0);
        if (!bitmap) {
            DeleteDC(memory);
            return;
        }
        std::memcpy(bits, pixels_.data(), pixels_.size() * sizeof(uint32_t));

        HGDIOBJ old = SelectObject(memory, bitmap);

        POINT destination{position.x - hot_x_, position.y - hot_y_};
        SIZE size{width_, height_};
        POINT source{0, 0};
        BLENDFUNCTION blend{};
        blend.BlendOp = AC_SRC_OVER;
        blend.SourceConstantAlpha = 255;
        blend.AlphaFormat = AC_SRC_ALPHA;

        UpdateLayeredWindow(window_, screen_, &destination, &size, memory, &source, 0, &blend,
                            ULW_ALPHA);

        SelectObject(memory, old);
        DeleteObject(bitmap);
        DeleteDC(memory);

        if (!visible_) {
            ShowWindow(window_, SW_SHOWNOACTIVATE);
            SetWindowPos(window_, HWND_TOPMOST, 0, 0, 0, 0,
                         SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW);
            visible_ = true;
        }

        // A host that runs the payload in its own process marks every visible
        // top-level window, this one included. The companion exists to stay in
        // the recording, so it keeps its own affinity clear.
        SetWindowDisplayAffinity(window_, WDA_NONE);
    }

    HINSTANCE instance_ = nullptr;
    HANDLE thread_ = nullptr;
    HANDLE stop_ = nullptr;
    HWND window_ = nullptr;
    HDC screen_ = nullptr;
    HCURSOR handle_ = nullptr;
    int width_ = 0;
    int height_ = 0;
    int hot_x_ = 0;
    int hot_y_ = 0;
    bool visible_ = false;
    std::vector<uint32_t> pixels_;
};

}  // namespace nvsp
