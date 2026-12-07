// nvsp_caphook.dll - runs inside NVIDIA's capture processes.
//
// ShadowPlay refuses to record when Windows reports that a visible window is
// excluded from capture. The hook neutralizes exactly one capture route, the
// DXGI Desktop Duplication one, and leaves every other route (Windows Graphics
// Capture included) untouched:
//
//   1. Frame source. capcore64 picks the provider for the capture session.
//      NvFBC (1, driver capture) and WGC (3, Windows Graphics Capture) are
//      rewritten to DDA (2, DXGI Desktop Duplication), so the session runs on
//      the DXGI route that this module can adjust.
//
//   2. DXGI protected flag. Windows sets
//      DXGI_OUTDUPL_FRAME_INFO.ProtectedContentMaskedOut on frames that touch
//      an excluded window. A recorder that treats it as DRM aborts mid-file.
//      IDXGIOutputDuplication::AcquireNextFrame is patched in the interface
//      vtable and the flag is cleared before the engine reads it.
//
// Nothing here changes what ends up in the recording: DWM already removed the
// window from every captured surface. The flag only says "something was masked
// out"; saying "nothing to worry about" keeps the DXGI recorder running and
// the window stays invisible in the file either way. WGC is not touched, so a
// WGC capture keeps whatever Windows tells it.
#include <windows.h>
#include <objbase.h>
#include <dxgi.h>
#include <dxgi1_2.h>
#include <d3d11.h>
#include <winternl.h>

#pragma comment(lib, "d3d11.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <cstdio>
#include <initializer_list>

#ifndef WDA_EXCLUDEFROMCAPTURE
#define WDA_EXCLUDEFROMCAPTURE 0x00000011
#endif

static_assert(offsetof(DXGI_OUTDUPL_FRAME_INFO, ProtectedContentMaskedOut) == 24,
              "DXGI_OUTDUPL_FRAME_INFO layout changed");

namespace {

// IDXGIOutputDuplication: IUnknown (0-2), IDXGIObject (3-6),
// GetDesc (7), AcquireNextFrame (8), ...
constexpr int kAcquireNextFrameSlot = 8;

// Offsets inside dxgi.dll for this Windows build. Both are verified before the
// patch is applied: the vtable entry must point at the expected function and
// the function prologue must match, so a dxgi update can never turn this into
// a wild write.
constexpr uintptr_t kDxgiVtableRva = 0xD3A48;
constexpr uintptr_t kAcquireNextFrameRva = 0x1C4C0;
constexpr unsigned char kAcquireNextFrameSignature[16] = {
    0x40, 0x53, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55,
    0x41, 0x56, 0x41, 0x57, 0x48, 0x81, 0xEC, 0x00,
};

struct CfgTargetInfo {
    ULONG_PTR Offset;
    ULONG_PTR Flags;
};

constexpr ULONG_PTR kCfgTargetValid = 0x1;
constexpr ULONG kDllNotificationLoaded = 1;
constexpr ULONG kDllNotificationUnloaded = 2;

struct NvspUnicodeString {
    USHORT Length;
    USHORT MaximumLength;
    PWCH Buffer;
};

struct NvspDllNotificationData {
    ULONG Flags;
    const NvspUnicodeString* FullDllName;
    const NvspUnicodeString* BaseDllName;
    PVOID DllBase;
    ULONG SizeOfImage;
};

using SetProcessValidCallTargetsFn = BOOL(WINAPI*)(HANDLE, PVOID, SIZE_T, ULONG,
                                                   CfgTargetInfo*);
using AcquireNextFrameFn = HRESULT(STDMETHODCALLTYPE*)(void*, UINT,
                                                       DXGI_OUTDUPL_FRAME_INFO*,
                                                       IDXGIResource**);
using NvspStatus = LONG;
using LdrDllNotificationFn = VOID(NTAPI*)(ULONG, const NvspDllNotificationData*, PVOID);
using LdrRegisterFn = NvspStatus(NTAPI*)(ULONG, LdrDllNotificationFn, PVOID, PVOID*);
using LdrUnregisterFn = NvspStatus(NTAPI*)(PVOID);

SRWLOCK g_lock = SRWLOCK_INIT;

// Only the two resolution imports are patched (inside capture modules); the
// slots are remembered so unloading restores them exactly.
constexpr int kMaxPatches = 64;

struct IatPatch {
    void** slot;
    void* original;
};

IatPatch g_patches[kMaxPatches] = {};
int g_patch_count = 0;
int g_modules_patched = 0;

uintptr_t* g_dxgi_vtable = nullptr;
void* g_dxgi_original = nullptr;
bool g_dxgi_verified = false;

HANDLE g_stop = nullptr;
HANDLE g_thread = nullptr;
PVOID g_ldr_cookie = nullptr;
LdrUnregisterFn g_ldr_unregister = nullptr;

volatile LONG g_acquire_calls = 0;
volatile LONG g_acquire_cleared = 0;

void LogLine(const char* text) {
#ifdef NVSP_SILENT
    (void)text;
#else
    wchar_t path[MAX_PATH] = {};
    const DWORD length = GetEnvironmentVariableW(L"ProgramData", path, MAX_PATH);
    if (!length || length + 20 >= MAX_PATH) return;
    wcscat_s(path, L"\\nvsp\\caphook.log");

    HANDLE file = CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return;
    DWORD written = 0;
    WriteFile(file, text, static_cast<DWORD>(std::strlen(text)), &written, nullptr);
    CloseHandle(file);
#endif
}

// --- cursor: blend the pointer into the duplicated frame ---------------------
//
// Desktop Duplication never carries the hardware cursor. DWM keeps the pointer
// in its own plane and the duplicated surface is the composed desktop only, so
// a recorder built on the DXGI route writes files with no pointer at all.
//
// The fix lives in the capture path, not on the desktop: right after
// AcquireNextFrame succeeds and before the engine touches the resource, the
// cursor bitmap is blended into the frame texture at the position DXGI reports
// for it. Nothing is drawn on screen, so there is no layered window to lag
// behind the pointer.
//
// The duplicated surface is persistent: DWM only updates the regions that
// changed, so a cursor painted into it would stay there frame after frame and
// leave a trail. Every composite therefore restores the pixels under the
// previous cursor before drawing the new one. The restore is per pixel and
// conditional: a pixel is put back only while it still holds the exact value
// the previous blend wrote, so content DWM repainted meanwhile is never
// overwritten with stale data.

constexpr int kCursorMaxSize = 256;

struct CursorImage {
    HCURSOR handle = nullptr;
    int width = 0;
    int height = 0;
    int hot_x = 0;
    int hot_y = 0;
    DWORD built_at = 0;
    uint32_t pixels[kCursorMaxSize * kCursorMaxSize];
};

struct CursorDraw {
    bool valid = false;
    ID3D11Texture2D* texture = nullptr;
    int left = 0;
    int top = 0;
    int width = 0;
    int height = 0;
    uint32_t original[kCursorMaxSize * kCursorMaxSize];
    uint32_t written[kCursorMaxSize * kCursorMaxSize];
};

CursorImage g_cursor = {};
CursorDraw g_last_draw = {};
uint32_t g_cursor_scratch[kCursorMaxSize * kCursorMaxSize] = {};
volatile LONG g_cursor_lock = 0;
volatile LONG g_cursor_builds = 0;
volatile LONG g_cursor_composites = 0;
volatile LONG g_shape_builds = 0;
volatile LONG g_icon_fallbacks = 0;

int g_pointer_x = 0;
int g_pointer_y = 0;
bool g_pointer_valid = false;
bool g_pointer_visible = false;

// DXGI hands out the pointer itself: the shape buffer is exactly what DWM would
// draw on this output, animation frames, DPI scaling and custom themes included.
// GetCursorInfo stays as a fallback only, because a capture process is not the
// interactive desktop and can see a different cursor there.
uint8_t g_shape_bytes[kCursorMaxSize * kCursorMaxSize * 4] = {};
DXGI_OUTDUPL_POINTER_SHAPE_INFO g_shape = {};
bool g_shape_valid = false;

ID3D11Texture2D* g_cursor_staging = nullptr;
ID3D11Device* g_cursor_staging_device = nullptr;

bool LockCursor() {
    for (int spin = 0; spin < 4000; ++spin) {
        if (InterlockedCompareExchange(&g_cursor_lock, 1, 0) == 0) return true;
        if ((spin & 63) == 0) Sleep(0);
    }
    return false;
}

void UnlockCursor() { InterlockedExchange(&g_cursor_lock, 0); }

bool ReadBitmap32(HBITMAP bitmap, int width, int height, uint32_t* out) {
    BITMAPINFO bmi{};
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = width;
    bmi.bmiHeader.biHeight = -height;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    HDC screen = GetDC(nullptr);
    if (!screen) return false;
    HDC memory = CreateCompatibleDC(screen);
    if (!memory) {
        ReleaseDC(nullptr, screen);
        return false;
    }
    HGDIOBJ old = SelectObject(memory, bitmap);
    const int lines =
        GetDIBits(memory, bitmap, 0, static_cast<UINT>(height), out, &bmi, DIB_RGB_COLORS);
    SelectObject(memory, old);
    DeleteDC(memory);
    ReleaseDC(nullptr, screen);
    return lines == height;
}

void PremultiplyPixels(uint32_t* pixels, size_t count) {
    for (size_t i = 0; i < count; ++i) {
        const uint32_t pixel = pixels[i];
        const uint32_t alpha = pixel >> 24;
        if (alpha == 255) continue;
        if (!alpha) {
            pixels[i] = 0;
            continue;
        }
        const uint32_t b = ((pixel & 0xFF) * alpha + 127) / 255;
        const uint32_t g = (((pixel >> 8) & 0xFF) * alpha + 127) / 255;
        const uint32_t r = (((pixel >> 16) & 0xFF) * alpha + 127) / 255;
        pixels[i] = (alpha << 24) | (r << 16) | (g << 8) | b;
    }
}

bool BuildCursorImage(HCURSOR cursor) {
    ICONINFO info{};
    if (!GetIconInfo(cursor, &info)) return false;

    BITMAP color{};
    BITMAP mask{};
    const bool has_color = info.hbmColor && GetObjectW(info.hbmColor, sizeof(color), &color);
    const bool has_mask = info.hbmMask && GetObjectW(info.hbmMask, sizeof(mask), &mask);

    int width = has_color ? color.bmWidth : (has_mask ? mask.bmWidth : 0);
    int height = has_color ? color.bmHeight : (has_mask ? mask.bmHeight / 2 : 0);
    const int hot_x = static_cast<int>(info.xHotspot);
    const int hot_y = static_cast<int>(info.yHotspot);

    bool built = false;
    if (width > 0 && height > 0 && width <= kCursorMaxSize && height <= kCursorMaxSize) {
        const size_t count = static_cast<size_t>(width) * height;
        if (has_color && ReadBitmap32(info.hbmColor, width, height, g_cursor.pixels)) {
            bool has_alpha = false;
            for (size_t i = 0; i < count; ++i) {
                if (g_cursor.pixels[i] >> 24) {
                    has_alpha = true;
                    break;
                }
            }
            if (!has_alpha && has_mask &&
                ReadBitmap32(info.hbmMask, width, height, g_cursor_scratch)) {
                // Old-style colour cursors carry no alpha; the AND mask says
                // which pixels are transparent (white in a 1bpp DIB).
                for (size_t i = 0; i < count; ++i) {
                    const uint32_t alpha = (g_cursor_scratch[i] & 0xFF) ? 0 : 255;
                    g_cursor.pixels[i] =
                        (g_cursor.pixels[i] & 0x00FFFFFF) | (alpha << 24);
                }
            }
            PremultiplyPixels(g_cursor.pixels, count);
            built = true;
        } else if (!has_color && has_mask &&
                   ReadBitmap32(info.hbmMask, width, height * 2, g_cursor_scratch)) {
            // Monochrome cursor: the mask holds the AND half followed by the
            // XOR half. AND=1,XOR=0 is transparent; AND=0 is an opaque pixel
            // whose colour comes from XOR (0 black, 1 white), and AND=1,XOR=1
            // inverts the desktop (drawn white here, the usual appearance).
            for (int y = 0; y < height; ++y) {
                for (int x = 0; x < width; ++x) {
                    const bool and_on =
                        (g_cursor_scratch[static_cast<size_t>(y) * width + x] & 0xFF) != 0;
                    const bool xor_on =
                        (g_cursor_scratch[static_cast<size_t>(y + height) * width + x] &
                         0xFF) != 0;
                    uint32_t pixel = 0;
                    if (and_on && !xor_on) {
                        pixel = 0;
                    } else if (xor_on) {
                        pixel = 0xFFFFFFFF;
                    } else {
                        pixel = 0xFF000000;
                    }
                    g_cursor.pixels[static_cast<size_t>(y) * width + x] = pixel;
                }
            }
            built = true;
        }
    }

    if (info.hbmColor) DeleteObject(info.hbmColor);
    if (info.hbmMask) DeleteObject(info.hbmMask);

    if (!built) return false;

    g_cursor.handle = cursor;
    g_cursor.width = width;
    g_cursor.height = height;
    g_cursor.hot_x = hot_x;
    g_cursor.hot_y = hot_y;
    g_cursor.built_at = GetTickCount();

    const LONG build = InterlockedIncrement(&g_cursor_builds);
    if (build <= 4) {
        char line[160] = {};
        std::snprintf(line,
                      sizeof(line),
                      "cursor shape via=icon pid=%lu %dx%d hot=%d,%d\n",
                      GetCurrentProcessId(), width, height, hot_x,
                      hot_y);
        LogLine(line);
    }
    return true;
}

// Rebuild g_cursor.pixels from the DXGI pointer shape, packed at the shape
// width. Colour shapes are premultiplied by the driver only sometimes, so the
// buffer is inspected instead of assumed.
bool BuildCursorFromShape(const DXGI_OUTDUPL_POINTER_SHAPE_INFO& shape, const uint8_t* data) {
    int width = static_cast<int>(shape.Width);
    int height = static_cast<int>(shape.Height);
    if (shape.Type == DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MONOCHROME) height /= 2;
    if (width <= 0 || height <= 0 || width > kCursorMaxSize || height > kCursorMaxSize)
        return false;
    if (!data) return false;

    if (shape.Type == DXGI_OUTDUPL_POINTER_SHAPE_TYPE_COLOR ||
        shape.Type == DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MASKED_COLOR) {
        bool premultiplied = true;
        for (int y = 0; y < height && premultiplied; ++y) {
            const uint32_t* row =
                reinterpret_cast<const uint32_t*>(data + static_cast<size_t>(y) * shape.Pitch);
            for (int x = 0; x < width; ++x) {
                const uint32_t pixel = row[x];
                const uint32_t alpha = pixel >> 24;
                if (alpha && alpha < 255 &&
                    ((pixel & 0xFFu) > alpha || ((pixel >> 8) & 0xFFu) > alpha ||
                     ((pixel >> 16) & 0xFFu) > alpha)) {
                    premultiplied = false;
                    break;
                }
            }
        }
        for (int y = 0; y < height; ++y) {
            const uint32_t* row =
                reinterpret_cast<const uint32_t*>(data + static_cast<size_t>(y) * shape.Pitch);
            std::memcpy(g_cursor.pixels + static_cast<size_t>(y) * width, row,
                        static_cast<size_t>(width) * 4);
        }
        if (!premultiplied)
            PremultiplyPixels(g_cursor.pixels, static_cast<size_t>(width) * height);
    } else {
        // Monochrome: the AND mask comes first, the XOR mask after it. AND=1,
        // XOR=0 is transparent; AND=0 with XOR=0 is black; XOR=1 is white.
        for (int y = 0; y < height; ++y) {
            const uint8_t* and_row = data + static_cast<size_t>(y) * shape.Pitch;
            const uint8_t* xor_row = data + static_cast<size_t>(y + height) * shape.Pitch;
            for (int x = 0; x < width; ++x) {
                const uint8_t bit = static_cast<uint8_t>(0x80u >> (x & 7));
                const bool and_on = (and_row[x >> 3] & bit) != 0;
                const bool xor_on = (xor_row[x >> 3] & bit) != 0;
                uint32_t pixel = 0xFF000000u;
                if (and_on && !xor_on) {
                    pixel = 0;
                } else if (xor_on) {
                    pixel = 0xFFFFFFFFu;
                }
                g_cursor.pixels[static_cast<size_t>(y) * width + x] = pixel;
            }
        }
    }

    g_cursor.width = width;
    g_cursor.height = height;
    g_cursor.hot_x = static_cast<int>(shape.HotSpot.x);
    g_cursor.hot_y = static_cast<int>(shape.HotSpot.y);
    g_cursor.built_at = GetTickCount();

    if (InterlockedIncrement(&g_shape_builds) <= 3) {
        char line[160] = {};
        std::snprintf(line, sizeof(line), "cursor shape via=dxgi pid=%lu %dx%d type=%lu hot=%d,%d\n",
                      GetCurrentProcessId(), width, height, static_cast<unsigned long>(shape.Type),
                      g_cursor.hot_x, g_cursor.hot_y);
        LogLine(line);
    }
    return true;
}

ID3D11Texture2D* CursorStaging(ID3D11Device* device, DXGI_FORMAT format) {
    if (g_cursor_staging && g_cursor_staging_device == device) return g_cursor_staging;

    if (g_cursor_staging) {
        g_cursor_staging->Release();
        g_cursor_staging = nullptr;
    }
    if (g_cursor_staging_device) {
        g_cursor_staging_device->Release();
        g_cursor_staging_device = nullptr;
    }

    D3D11_TEXTURE2D_DESC description{};
    description.Width = kCursorMaxSize;
    description.Height = kCursorMaxSize;
    description.MipLevels = 1;
    description.ArraySize = 1;
    description.Format = format;
    description.SampleDesc.Count = 1;
    description.Usage = D3D11_USAGE_STAGING;
    description.CPUAccessFlags = D3D11_CPU_ACCESS_READ | D3D11_CPU_ACCESS_WRITE;

    ID3D11Texture2D* staging = nullptr;
    if (FAILED(device->CreateTexture2D(&description, nullptr, &staging)) || !staging) {
        return nullptr;
    }
    g_cursor_staging = staging;
    device->AddRef();
    g_cursor_staging_device = device;
    return staging;
}

uint8_t BlendChannel(uint8_t destination, uint32_t source, uint32_t inverse) {
    // The cursor pixels are premultiplied (drawn on black), so the blend is
    // source + destination*(1-alpha), not a straight-alpha mix.
    const uint32_t value =
        source + (static_cast<uint32_t>(destination) * inverse + 127) / 255;
    return static_cast<uint8_t>(value > 255 ? 255 : value);
}

bool InsideDirty(const RECT* rects, int count, int x, int y) {
    for (int i = 0; i < count; ++i) {
        if (x >= rects[i].left && x < rects[i].right && y >= rects[i].top &&
            y < rects[i].bottom)
            return true;
    }
    return false;
}

void RestoreLastCursor(ID3D11Texture2D* texture, ID3D11DeviceContext* context,
                       ID3D11Texture2D* staging, const RECT* dirty, int dirty_count,
                       bool dirty_known) {
    if (!g_last_draw.valid || g_last_draw.texture != texture) return;

    const int left = g_last_draw.left;
    const int top = g_last_draw.top;
    const int width = g_last_draw.width;
    const int height = g_last_draw.height;
    if (width <= 0 || height <= 0) return;

    D3D11_BOX source_box{};
    source_box.left = static_cast<UINT>(left);
    source_box.top = static_cast<UINT>(top);
    source_box.right = static_cast<UINT>(left + width);
    source_box.bottom = static_cast<UINT>(top + height);
    source_box.back = 1;
    context->CopySubresourceRegion(staging, 0, 0, 0, 0, texture, 0, &source_box);

    D3D11_MAPPED_SUBRESOURCE mapped{};
    if (FAILED(context->Map(staging, 0, D3D11_MAP_READ_WRITE, 0, &mapped))) return;

    int restored = 0;
    for (int y = 0; y < height; ++y) {
        auto* row = static_cast<uint8_t*>(mapped.pData) +
                    static_cast<size_t>(y) * mapped.RowPitch;
        uint32_t* pixels = reinterpret_cast<uint32_t*>(row);
        const uint32_t* written = g_last_draw.written + static_cast<size_t>(y) * width;
        const uint32_t* original = g_last_draw.original + static_cast<size_t>(y) * width;
        for (int x = 0; x < width; ++x) {
            // A pixel DWM repainted belongs to DWM: the desktop moved on and
            // the old cursor value is gone. Only untouched pixels are ours to
            // put back, and only while they still hold what the blend wrote.
            if (dirty_known && InsideDirty(dirty, dirty_count, left + x, top + y)) continue;
            if (pixels[x] == written[x]) {
                pixels[x] = original[x];
                ++restored;
            }
        }
    }
    context->Unmap(staging, 0);

    if (!restored) return;

    D3D11_BOX destination_box{};
    destination_box.right = static_cast<UINT>(width);
    destination_box.bottom = static_cast<UINT>(height);
    destination_box.back = 1;
    context->CopySubresourceRegion(texture, 0, static_cast<UINT>(left),
                                   static_cast<UINT>(top), 0, staging, 0,
                                   &destination_box);
}

void CompositeCursor(IDXGIOutputDuplication* duplication, IDXGIResource* resource,
                     const DXGI_OUTDUPL_FRAME_INFO* info) {
    if (!resource || !info) return;

    // DXGI reports where the top-left corner of the pointer image goes, in
    // output space, which is the same coordinate space as the frame. The shape
    // hotspot is informational only and must not be subtracted here.
    if (info->LastMouseUpdateTime.QuadPart != 0) {
        g_pointer_x = static_cast<int>(info->PointerPosition.Position.x);
        g_pointer_y = static_cast<int>(info->PointerPosition.Position.y);
        g_pointer_visible = info->PointerPosition.Visible != 0;
        g_pointer_valid = true;
    }
    int origin_x = g_pointer_x;
    int origin_y = g_pointer_y;
    bool have_origin = g_pointer_valid;

    // Pull the pointer shape straight from DXGI whenever the frame carries one.
    // This is the bitmap the output actually shows, so the recording can never
    // disagree with the screen about which cursor is in use. A frame only
    // carries the shape when it changed, and the consumer may have taken that
    // frame already, so when the size is zero the shape is asked for again with
    // our own buffer: the override is what makes the shape available at all in
    // a process that only sees a slice of the capture loop.
    if (duplication) {
        UINT wanted = info->PointerShapeBufferSize;
        if (!wanted) wanted = static_cast<UINT>(sizeof(g_shape_bytes));
        if (wanted && wanted <= sizeof(g_shape_bytes)) {
            UINT needed = 0;
            DXGI_OUTDUPL_POINTER_SHAPE_INFO shape{};
            if (SUCCEEDED(duplication->GetFramePointerShape(wanted, g_shape_bytes, &needed,
                                                            &shape))) {
                g_shape = shape;
                g_shape_valid = true;
            }
        }
    }

    // DWM's own map of what it repainted on this frame. A pixel inside one of
    // these rectangles is fresh desktop content and must never be handed back
    // the saved background; only untouched pixels still hold the cursor.
    RECT dirty[128] = {};
    int dirty_count = 0;
    bool dirty_known = duplication != nullptr;
    if (duplication) {
        if (!info->TotalMetadataBufferSize) {
            // No dirty and no moved rectangles: the desktop did not change, so
            // every pixel under the old cursor is still the blend's.
            dirty_count = 0;
        } else {
            DXGI_OUTDUPL_MOVE_RECT moves[2] = {};
            UINT move_needed = 0;
            if (!SUCCEEDED(duplication->GetFrameMoveRects(sizeof(moves), moves, &move_needed)) ||
                move_needed) {
                // Moved regions carry new content too; treat the frame as
                // fully repainted rather than reason about the sources.
                dirty_known = false;
            } else {
                UINT needed = 0;
                if (FAILED(duplication->GetFrameDirtyRects(sizeof(dirty), dirty, &needed))) {
                    dirty_known = false;
                } else {
                    dirty_count = static_cast<int>(needed / sizeof(RECT));
                }
            }
        }
    }

    if (!LockCursor()) return;

    ID3D11Texture2D* texture = nullptr;
    if (FAILED(resource->QueryInterface(__uuidof(ID3D11Texture2D),
                                        reinterpret_cast<void**>(&texture))) ||
        !texture) {
        UnlockCursor();
        return;
    }

    D3D11_TEXTURE2D_DESC frame{};
    texture->GetDesc(&frame);

    ID3D11Device* device = nullptr;
    texture->GetDevice(&device);
    ID3D11Texture2D* staging = nullptr;
    if (device && frame.Format == DXGI_FORMAT_B8G8R8A8_UNORM &&
        frame.Usage == D3D11_USAGE_DEFAULT) {
        staging = CursorStaging(device, frame.Format);
    }
    if (staging) staging->AddRef();
    if (device) device->Release();

    if (!staging) {
        texture->Release();
        UnlockCursor();
        return;
    }

    ID3D11DeviceContext* context = nullptr;
    staging->GetDevice(&device);
    if (device) device->GetImmediateContext(&context);

    // Undo the previous cursor first, even if the pointer is hidden now: a
    // cursor left in the persistent DDA surface would otherwise stay there.
    if (context) RestoreLastCursor(texture, context, staging, dirty, dirty_count, dirty_known);
    g_last_draw.valid = false;

    CURSORINFO cursor_info{};
    cursor_info.cbSize = sizeof(cursor_info);
    const bool icon_visible =
        GetCursorInfo(&cursor_info) && (cursor_info.flags & CURSOR_SHOWING) &&
        cursor_info.hCursor;
    const bool cursor_visible = g_pointer_valid ? g_pointer_visible : icon_visible;

    if (context && cursor_visible) {
        bool built = false;
        if (g_shape_valid) {
            built = BuildCursorFromShape(g_shape, g_shape_bytes);
        } else if (icon_visible && InterlockedIncrement(&g_icon_fallbacks) > 120) {
            // No DXGI shape after about two seconds of frames. Only then trust
            // the cursor this process can query: inside a capture process that
            // cursor is not necessarily the one the desktop shows, and drawing
            // the wrong bitmap is worse than drawing nothing for a moment.
            const bool stale = !g_cursor.handle || (GetTickCount() - g_cursor.built_at) > 50;
            if (cursor_info.hCursor == g_cursor.handle && !stale && g_cursor.width > 0) {
                built = true;
            } else {
                built = BuildCursorImage(cursor_info.hCursor);
            }
        }

        if (built && !have_origin) {
            // Before DXGI has sent its first pointer update (a still mouse at
            // the moment the duplication starts), fall back to the screen
            // cursor. GetCursorPos returns the hotspot, so the image origin is
            // the hotspot minus the shape offset. Exact on a single output and
            // corrected by the first DXGI update everywhere else.
            POINT position{};
            if (GetCursorPos(&position)) {
                origin_x = position.x - g_cursor.hot_x;
                origin_y = position.y - g_cursor.hot_y;
                have_origin = true;
            }
        }

        if (built && have_origin) {
            const int width = static_cast<int>(frame.Width);
            const int height = static_cast<int>(frame.Height);
            int left = origin_x;
            int top = origin_y;
            int right = left + g_cursor.width;
            int bottom = top + g_cursor.height;
            if (right > width) right = width;
            if (bottom > height) bottom = height;
            if (left < 0) left = 0;
            if (top < 0) top = 0;

            const int draw_width = right - left;
            const int draw_height = bottom - top;
            if (draw_width > 0 && draw_height > 0) {
                const int source_x = left - origin_x;
                const int source_y = top - origin_y;

                const LONG draw = InterlockedIncrement(&g_cursor_composites);
                if (draw <= 6) {
                    char line[192] = {};
                    std::snprintf(line, sizeof(line),
                                  "cursor blend pid=%lu at=%d,%d size=%dx%d hot=%d,%d "
                                  "cursor=%dx%d\n",
                                  GetCurrentProcessId(), left, top, draw_width, draw_height,
                                  g_cursor.hot_x, g_cursor.hot_y, g_cursor.width,
                                  g_cursor.height);
                    LogLine(line);
                }

                D3D11_BOX source_box{};
                source_box.left = static_cast<UINT>(left);
                source_box.top = static_cast<UINT>(top);
                source_box.right = static_cast<UINT>(left + draw_width);
                source_box.bottom = static_cast<UINT>(top + draw_height);
                source_box.back = 1;
                context->CopySubresourceRegion(staging, 0, 0, 0, 0, texture, 0,
                                               &source_box);

                D3D11_MAPPED_SUBRESOURCE mapped{};
                if (SUCCEEDED(context->Map(staging, 0, D3D11_MAP_READ_WRITE, 0,
                                           &mapped))) {
                    for (int y = 0; y < draw_height; ++y) {
                        auto* row = static_cast<uint8_t*>(mapped.pData) +
                                    static_cast<size_t>(y) * mapped.RowPitch;
                        const size_t offset = static_cast<size_t>(y) * draw_width;
                        std::memcpy(g_last_draw.original + offset, row,
                                    static_cast<size_t>(draw_width) * 4);
                        const uint32_t* source =
                            g_cursor.pixels +
                            static_cast<size_t>(source_y + y) * g_cursor.width + source_x;
                        for (int x = 0; x < draw_width; ++x) {
                            const uint32_t pixel = source[x];
                            const uint32_t alpha = pixel >> 24;
                            if (!alpha) continue;
                            uint8_t* target = row + x * 4;
                            if (alpha == 255) {
                                target[0] = static_cast<uint8_t>(pixel);
                                target[1] = static_cast<uint8_t>(pixel >> 8);
                                target[2] = static_cast<uint8_t>(pixel >> 16);
                            } else {
                                const uint32_t inverse = 255 - alpha;
                                target[0] =
                                    BlendChannel(target[0], pixel & 0xFF, inverse);
                                target[1] =
                                    BlendChannel(target[1], (pixel >> 8) & 0xFF, inverse);
                                target[2] =
                                    BlendChannel(target[2], (pixel >> 16) & 0xFF, inverse);
                            }
                        }
                        std::memcpy(g_last_draw.written + offset, row,
                                    static_cast<size_t>(draw_width) * 4);
                    }
                    context->Unmap(staging, 0);

                    D3D11_BOX destination_box{};
                    destination_box.right = static_cast<UINT>(draw_width);
                    destination_box.bottom = static_cast<UINT>(draw_height);
                    destination_box.back = 1;
                    context->CopySubresourceRegion(texture, 0, static_cast<UINT>(left),
                                                   static_cast<UINT>(top), 0, staging, 0,
                                                   &destination_box);

                    g_last_draw.texture = texture;
                    g_last_draw.left = left;
                    g_last_draw.top = top;
                    g_last_draw.width = draw_width;
                    g_last_draw.height = draw_height;
                    g_last_draw.valid = true;
                }
            }
        }
    }

    if (context) context->Release();
    if (device) device->Release();
    staging->Release();
    texture->Release();
    UnlockCursor();
}

void ReleaseCursorCache() {
    if (!LockCursor()) return;
    if (g_cursor_staging) {
        g_cursor_staging->Release();
        g_cursor_staging = nullptr;
    }
    if (g_cursor_staging_device) {
        g_cursor_staging_device->Release();
        g_cursor_staging_device = nullptr;
    }
    g_cursor.handle = nullptr;
    g_cursor.width = 0;
    g_cursor.height = 0;
    g_cursor.built_at = 0;
    g_pointer_valid = false;
    g_pointer_visible = false;
    g_shape_valid = false;
    g_last_draw.valid = false;
    g_last_draw.texture = nullptr;
    UnlockCursor();
}

HRESULT STDMETHODCALLTYPE HookAcquireNextFrame(void* self, UINT timeout,
                                               DXGI_OUTDUPL_FRAME_INFO* info,
                                               IDXGIResource** resource) {
    InterlockedIncrement(&g_acquire_calls);

    if (!g_dxgi_original) return E_FAIL;
    auto real = reinterpret_cast<AcquireNextFrameFn>(g_dxgi_original);
    const HRESULT hr = real(self, timeout, info, resource);

    if (SUCCEEDED(hr) && info && info->ProtectedContentMaskedOut) {
        info->ProtectedContentMaskedOut = FALSE;
        InterlockedIncrement(&g_acquire_cleared);
    }
    if (SUCCEEDED(hr) && resource && *resource) {
        CompositeCursor(reinterpret_cast<IDXGIOutputDuplication*>(self), *resource, info);
    }
    return hr;
}

bool IsCfgEnabled() {
    // Resolved at runtime on purpose. Importing GetProcessMitigationPolicy adds a
    // forwarder to an api-set DLL, and the manual mapper cannot resolve that in
    // the target process. No function-local statics either: their thread-safe
    // initialisation pulls in api-set synchronisation imports.
    using GetPolicyFn = BOOL(WINAPI*)(HANDLE, PROCESS_MITIGATION_POLICY, PVOID, SIZE_T);

    GetPolicyFn get_policy = nullptr;
    const wchar_t* modules[] = {L"kernelbase.dll", L"kernel32.dll"};
    for (const wchar_t* name : modules) {
        HMODULE module = GetModuleHandleW(name);
        if (!module) continue;
        get_policy = reinterpret_cast<GetPolicyFn>(
            GetProcAddress(module, "GetProcessMitigationPolicy"));
        if (get_policy) break;
    }
    if (!get_policy) return false;

    PROCESS_MITIGATION_CONTROL_FLOW_GUARD_POLICY policy{};
    if (!get_policy(GetCurrentProcess(), ProcessControlFlowGuardPolicy, &policy,
                    sizeof(policy))) {
        return false;
    }
    return policy.EnableControlFlowGuard != 0;
}

bool MakeCfgValid(void* address) {
    HMODULE kernel_base = GetModuleHandleW(L"kernelbase.dll");
    auto set_targets = reinterpret_cast<SetProcessValidCallTargetsFn>(
        GetProcAddress(kernel_base, "SetProcessValidCallTargets"));
    if (!set_targets) {
        HMODULE kernel = GetModuleHandleW(L"kernel32.dll");
        set_targets = reinterpret_cast<SetProcessValidCallTargetsFn>(
            GetProcAddress(kernel, "SetProcessValidCallTargets"));
    }
    if (!set_targets) {
        LogLine("cfg api=missing\n");
        return false;
    }

    SYSTEM_INFO info{};
    GetSystemInfo(&info);
    const uintptr_t page =
        reinterpret_cast<uintptr_t>(address) & ~(static_cast<uintptr_t>(info.dwPageSize) - 1);

    CfgTargetInfo target{};
    target.Offset = reinterpret_cast<uintptr_t>(address) - page;
    target.Flags = kCfgTargetValid;
    if (!set_targets(GetCurrentProcess(), reinterpret_cast<PVOID>(page), info.dwPageSize, 1,
                     &target)) {
        static volatile LONG reported = 0;
        if (InterlockedIncrement(&reported) <= 4) {
            char line[160] = {};
            std::snprintf(line, sizeof(line), "cfg fail err=%lu addr=%p\n", GetLastError(),
                          address);
            LogLine(line);
        }
        return false;
    }
    return true;
}

// --- discovery: which capture functions does the engine resolve? --------------

using GetProcAddressFn = FARPROC(WINAPI*)(HMODULE, LPCSTR);
using LdrGetProcedureAddressFn = LONG(NTAPI*)(HMODULE, PVOID, ULONG, PVOID*);
using NvFbcCreateExFn = int (*)(void*);

GetProcAddressFn g_real_getprocaddress = nullptr;
LdrGetProcedureAddressFn g_real_ldrgetprocaddress = nullptr;
NvFbcCreateExFn g_real_nvfbc_create = nullptr;

using NvEncodeAPICreateInstanceFn = int (*)(void*);
NvEncodeAPICreateInstanceFn g_real_nv_encode_create = nullptr;
int HookNvEncodeAPICreateInstance(void* function_list);

volatile LONG g_inside_resolve = 0;
volatile LONG g_nvfbc_creates = 0;

bool IsWatchedName(const char* name) {
    if (!name || reinterpret_cast<uintptr_t>(name) < 0x10000) return false;

    static const char* const prefixes[] = {"NvFBC",   "NvEncode", "nvEnc",
                                           "NvIFR",   "NvCapture", "NvVideo"};
    for (const char* prefix : prefixes) {
        const size_t length = std::strlen(prefix);
        if (_strnicmp(name, prefix, length) == 0) return true;
    }
    return false;
}

void LogResolved(const char* source, HMODULE module, const char* name) {
    if (!IsWatchedName(name)) return;
    if (InterlockedExchange(&g_inside_resolve, 1) != 0) return;

    char line[320] = {};
    std::snprintf(line, sizeof(line), "%s pid=%lu module=%p name=%s\n", source,
                  GetCurrentProcessId(), static_cast<void*>(module), name);
    LogLine(line);

    InterlockedExchange(&g_inside_resolve, 0);
}

int HookNvFbcCreateEx(void* params) {
    InterlockedIncrement(&g_nvfbc_creates);
    const int status = g_real_nvfbc_create ? g_real_nvfbc_create(params) : -1;

    if (InterlockedCompareExchange(&g_nvfbc_creates, 0, 0) <= 8) {
        char line[512] = {};
        int offset = std::snprintf(line, sizeof(line), "createex pid=%lu status=%d params=%p ",
                                   GetCurrentProcessId(), status, params);
        if (params) {
            const auto* bytes = static_cast<const unsigned char*>(params);
            for (int i = 0; i < 72 && offset + 3 < static_cast<int>(sizeof(line)); ++i) {
                offset += std::snprintf(line + offset, sizeof(line) - offset, "%02X",
                                        bytes[i]);
            }
        }
        std::snprintf(line + offset, sizeof(line) - offset, "\n");
        LogLine(line);
    }
    return status;
}

FARPROC WINAPI HookGetProcAddress(HMODULE module, LPCSTR name) {
    if (!g_real_getprocaddress) return nullptr;
    const FARPROC result = g_real_getprocaddress(module, name);

    if (result && name && _stricmp(name, "NvFBC_CreateEx") == 0) {
        g_real_nvfbc_create = reinterpret_cast<NvFbcCreateExFn>(result);
    }

    if (result && name && _stricmp(name, "NvEncodeAPICreateInstance") == 0) {
        g_real_nv_encode_create = reinterpret_cast<NvEncodeAPICreateInstanceFn>(result);
        LogResolved("gpa", module, name);
        return reinterpret_cast<FARPROC>(&HookNvEncodeAPICreateInstance);
    }

    LogResolved("gpa", module, name);
    return result;
}

LONG NTAPI HookLdrGetProcedureAddress(HMODULE module, PVOID name, ULONG ordinal,
                                      PVOID* address) {
    if (!g_real_ldrgetprocaddress) return -1;
    const LONG status = g_real_ldrgetprocaddress(module, name, ordinal, address);

    if (status >= 0 && name && address && *address) {
        struct AnsiName {
            USHORT Length;
            USHORT MaximumLength;
            char* Buffer;
        };
        auto* ansi = static_cast<AnsiName*>(name);
        if (ansi->Buffer) {
            char buffer[256] = {};
            const int length = (ansi->Length < 255) ? ansi->Length : 255;
            std::memcpy(buffer, ansi->Buffer, static_cast<size_t>(length));
            LogResolved("ldr", module, buffer);
        }
    }
    return status;
}

// --- import table patching ---------------------------------------------------

bool PatchIatEntry(HMODULE module, const char* library_name, const char* function_name,
                   void* hook) {
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(module);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;

    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(
        reinterpret_cast<uint8_t*>(module) + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;

    const auto& directory = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!directory.VirtualAddress || !directory.Size) return false;

    auto* descriptor = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(
        reinterpret_cast<uint8_t*>(module) + directory.VirtualAddress);

    const uintptr_t hook_value = reinterpret_cast<uintptr_t>(hook);
    bool patched = false;

    for (DWORD i = 0; descriptor->Name && i < 4096; ++i, ++descriptor) {
        const char* library = reinterpret_cast<const char*>(
            reinterpret_cast<uint8_t*>(module) + descriptor->Name);
        if (_stricmp(library, library_name) != 0) continue;
        if (!descriptor->OriginalFirstThunk || !descriptor->FirstThunk) continue;

        auto* original = reinterpret_cast<IMAGE_THUNK_DATA*>(
            reinterpret_cast<uint8_t*>(module) + descriptor->OriginalFirstThunk);
        auto* iat = reinterpret_cast<IMAGE_THUNK_DATA*>(
            reinterpret_cast<uint8_t*>(module) + descriptor->FirstThunk);

        for (; original->u1.AddressOfData; ++original, ++iat) {
            if (IMAGE_SNAP_BY_ORDINAL(original->u1.Ordinal)) continue;

            auto* name = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(
                reinterpret_cast<uint8_t*>(module) + original->u1.AddressOfData);
            if (std::strcmp(reinterpret_cast<const char*>(name->Name), function_name) != 0) {
                continue;
            }
            if (iat->u1.Function == hook_value) continue;
            if (g_patch_count >= kMaxPatches) return patched;

            DWORD old = 0;
            if (!VirtualProtect(&iat->u1.Function, sizeof(void*), PAGE_READWRITE, &old)) {
                continue;
            }

            g_patches[g_patch_count].original = reinterpret_cast<void*>(iat->u1.Function);
            g_patches[g_patch_count].slot = reinterpret_cast<void**>(&iat->u1.Function);
            ++g_patch_count;

            iat->u1.Function = hook_value;
            VirtualProtect(&iat->u1.Function, sizeof(void*), old, &old);
            patched = true;
        }
    }

    return patched;
}

bool IsCaptureModule(HMODULE module) {
    wchar_t path[MAX_PATH] = {};
    if (!GetModuleFileNameW(module, path, MAX_PATH)) return false;

    const wchar_t* base = wcsrchr(path, L'\\');
    base = base ? base + 1 : path;

    static const wchar_t* const names[] = {
        L"_nvspcaps64.dll", L"capcore64.dll",    L"nvspapi64.dll",
        L"nvspscreenshot64.dll", L"NvFBC64.dll", L"nvEncodeAPI64.dll",
        L"nvsphelper64.exe",
    };
    for (const wchar_t* name : names) {
        if (_wcsicmp(base, name) == 0) return true;
    }
    return false;
}

bool PatchModule(HMODULE module) {
    if (!module) return false;

    bool patched = false;

    // Capture-side name resolution is only watched inside the modules that do
    // the capturing. The engine resolves NvEncodeAPICreateInstance dynamically,
    // so the table it fills can be observed without patching any header.
    if (IsCaptureModule(module)) {
        patched |= PatchIatEntry(module, "kernel32.dll", "GetProcAddress",
                                 reinterpret_cast<void*>(&HookGetProcAddress));
        patched |= PatchIatEntry(module, "ntdll.dll", "LdrGetProcedureAddress",
                                 reinterpret_cast<void*>(&HookLdrGetProcedureAddress));
    }

    if (patched) ++g_modules_patched;
    return patched;
}

void PatchEveryModule() {
    auto* peb = reinterpret_cast<PEB*>(NtCurrentTeb()->ProcessEnvironmentBlock);
    if (!peb || !peb->Ldr) return;

    auto* head = &peb->Ldr->InMemoryOrderModuleList;
    for (auto* entry = head->Flink; entry && entry != head; entry = entry->Flink) {
        auto* data = CONTAINING_RECORD(entry, LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks);
        PatchModule(reinterpret_cast<HMODULE>(data->DllBase));
    }
}

// --- dxgi: clear ProtectedContentMaskedOut -----------------------------------

bool PatchDxgiDuplication() {
    HMODULE dxgi = GetModuleHandleW(L"dxgi.dll");
    if (!dxgi) return false;

    const uintptr_t base = reinterpret_cast<uintptr_t>(dxgi);
    auto* vtable = reinterpret_cast<uintptr_t*>(base + kDxgiVtableRva);
    const uintptr_t acquire = base + kAcquireNextFrameRva;
    const uintptr_t hook = reinterpret_cast<uintptr_t>(&HookAcquireNextFrame);

    MEMORY_BASIC_INFORMATION region{};
    if (!VirtualQuery(vtable, &region, sizeof(region))) return false;
    if (region.State != MEM_COMMIT || region.Protect == PAGE_NOACCESS) return false;

    if (vtable[kAcquireNextFrameSlot] != acquire &&
        vtable[kAcquireNextFrameSlot] != hook) {
        return false;
    }

    if (std::memcmp(reinterpret_cast<const void*>(acquire), kAcquireNextFrameSignature,
                    sizeof(kAcquireNextFrameSignature)) != 0) {
        return false;
    }
    g_dxgi_verified = true;

    if (vtable[kAcquireNextFrameSlot] == hook) {
        g_dxgi_vtable = vtable;
        if (!g_dxgi_original) g_dxgi_original = reinterpret_cast<void*>(acquire);
        return true;
    }

    DWORD old = 0;
    if (!VirtualProtect(vtable, sizeof(uintptr_t), PAGE_READWRITE, &old)) return false;
    g_dxgi_original = reinterpret_cast<void*>(vtable[kAcquireNextFrameSlot]);
    g_dxgi_vtable = vtable;
    vtable[kAcquireNextFrameSlot] = hook;
    VirtualProtect(vtable, sizeof(uintptr_t), old, &old);
    return true;
}

void UnpatchAllIat() {
    for (int i = 0; i < g_patch_count; ++i) {
        DWORD old = 0;
        if (VirtualProtect(g_patches[i].slot, sizeof(void*), PAGE_READWRITE, &old)) {
            *g_patches[i].slot = g_patches[i].original;
            VirtualProtect(g_patches[i].slot, sizeof(void*), old, &old);
        }
    }
    g_patch_count = 0;
    g_modules_patched = 0;
}

void UnpatchDxgiDuplication() {
    if (!g_dxgi_vtable || !g_dxgi_original) return;

    auto* hook = reinterpret_cast<uintptr_t*>(reinterpret_cast<uintptr_t>(&HookAcquireNextFrame));
    if (g_dxgi_vtable[kAcquireNextFrameSlot] == reinterpret_cast<uintptr_t>(hook)) {
        DWORD old = 0;
        if (VirtualProtect(g_dxgi_vtable, sizeof(uintptr_t), PAGE_READWRITE, &old)) {
            g_dxgi_vtable[kAcquireNextFrameSlot] = reinterpret_cast<uintptr_t>(g_dxgi_original);
            VirtualProtect(g_dxgi_vtable, sizeof(uintptr_t), old, &old);
        }
    }
    g_dxgi_vtable = nullptr;
    g_dxgi_original = nullptr;
}

// --- d3d11: observe the frame upload path ------------------------------------

using MapFn = HRESULT(STDMETHODCALLTYPE*)(ID3D11DeviceContext*, ID3D11Resource*, UINT,
                                          D3D11_MAP, UINT, D3D11_MAPPED_SUBRESOURCE*);
using UnmapFn = void(STDMETHODCALLTYPE*)(ID3D11DeviceContext*, ID3D11Resource*, UINT);
using UpdateSubresourceFn = void(STDMETHODCALLTYPE*)(ID3D11DeviceContext*, ID3D11Resource*,
                                                     UINT, const D3D11_BOX*, const void*, UINT,
                                                     UINT);
using CopyResourceFn = void(STDMETHODCALLTYPE*)(ID3D11DeviceContext*, ID3D11Resource*,
                                                ID3D11Resource*);
using CopySubresourceRegionFn = void(STDMETHODCALLTYPE*)(ID3D11DeviceContext*, ID3D11Resource*,
                                                         UINT, UINT, UINT, UINT,
                                                         ID3D11Resource*, UINT,
                                                         const D3D11_BOX*);
using CreateTexture2DFn = HRESULT(STDMETHODCALLTYPE*)(ID3D11Device*,
                                                      const D3D11_TEXTURE2D_DESC*,
                                                      const D3D11_SUBRESOURCE_DATA*,
                                                      ID3D11Texture2D**);
using CreateRenderTargetViewFn = HRESULT(STDMETHODCALLTYPE*)(ID3D11Device*, ID3D11Resource*,
                                                             const D3D11_RENDER_TARGET_VIEW_DESC*,
                                                             ID3D11RenderTargetView**);
using OpenSharedResourceFn = HRESULT(STDMETHODCALLTYPE*)(ID3D11Device*, HANDLE, REFIID, void**);

MapFn g_real_map = nullptr;
UnmapFn g_real_unmap = nullptr;
UpdateSubresourceFn g_real_update = nullptr;
CopyResourceFn g_real_copy = nullptr;
CopySubresourceRegionFn g_real_copy_region = nullptr;
CreateTexture2DFn g_real_create_tex2d = nullptr;
CreateRenderTargetViewFn g_real_create_rtv = nullptr;
OpenSharedResourceFn g_real_open_shared = nullptr;

void** g_d3d11_vtable = nullptr;
void** g_d3d11_device_vtable = nullptr;
bool g_d3d11_patched = false;

volatile LONG g_tex_created = 0;
volatile LONG g_rtv_created = 0;
volatile LONG g_shared_opened = 0;
volatile LONG g_region_copies = 0;

struct MappedResource {
    ID3D11Resource* resource;
    void* data;
    UINT row_pitch;
    UINT depth_pitch;
};

thread_local MappedResource g_mapped = {};

volatile LONG g_frame_maps = 0;
volatile LONG g_frame_unmaps = 0;
volatile LONG g_frame_updates = 0;
volatile LONG g_frame_copies = 0;

void DescribeResource(ID3D11Resource* resource, char* out, size_t size) {
    out[0] = '\0';
    if (!resource) {
        std::snprintf(out, size, "null");
        return;
    }

    D3D11_RESOURCE_DIMENSION dimension{};
    resource->GetType(&dimension);
    if (dimension != D3D11_RESOURCE_DIMENSION_TEXTURE2D) {
        std::snprintf(out, size, "dim=%d", static_cast<int>(dimension));
        return;
    }

    ID3D11Texture2D* texture = nullptr;
    if (FAILED(resource->QueryInterface(__uuidof(ID3D11Texture2D),
                                        reinterpret_cast<void**>(&texture))) ||
        !texture) {
        std::snprintf(out, size, "no-tex2d");
        return;
    }

    D3D11_TEXTURE2D_DESC desc{};
    texture->GetDesc(&desc);
    texture->Release();

    std::snprintf(out, size, "tex %ux%u fmt=%u mips=%u arr=%u usage=%u bind=0x%X misc=0x%X",
                  desc.Width, desc.Height, static_cast<unsigned>(desc.Format),
                  desc.MipLevels, desc.ArraySize, static_cast<unsigned>(desc.Usage),
                  desc.BindFlags, desc.MiscFlags);
}

bool LooksLikeFrame(const char* description) {
    return std::strstr(description, "1920x1080") || std::strstr(description, "1280x720") ||
           std::strstr(description, "2560x1440") || std::strstr(description, "3840x2160");
}

void LogFrameEvent(const char* kind, const char* description, const void* data,
                   UINT row_pitch) {
    char line[320] = {};
    std::snprintf(line, sizeof(line), "%s pid=%lu %s data=%p row=%u\n", kind,
                  GetCurrentProcessId(), description, data, row_pitch);
    LogLine(line);
}

HRESULT STDMETHODCALLTYPE HookMap(ID3D11DeviceContext* context, ID3D11Resource* resource,
                                  UINT subresource, D3D11_MAP map_type, UINT flags,
                                  D3D11_MAPPED_SUBRESOURCE* mapped) {
    if (!g_real_map) return E_FAIL;
    const HRESULT hr = g_real_map(context, resource, subresource, map_type, flags, mapped);

    if (SUCCEEDED(hr) && mapped) {
        g_mapped.resource = resource;
        g_mapped.data = mapped->pData;
        g_mapped.row_pitch = mapped->RowPitch;
        g_mapped.depth_pitch = mapped->DepthPitch;

        char description[192] = {};
        DescribeResource(resource, description, sizeof(description));
        if (LooksLikeFrame(description) &&
            InterlockedIncrement(&g_frame_maps) <= 12) {
            LogFrameEvent("map", description, mapped->pData, mapped->RowPitch);
        }
    }
    return hr;
}

void STDMETHODCALLTYPE HookUnmap(ID3D11DeviceContext* context, ID3D11Resource* resource,
                                 UINT subresource) {
    if (!g_real_unmap) return;

    if (g_mapped.resource == resource && g_mapped.data) {
        char description[192] = {};
        DescribeResource(resource, description, sizeof(description));
        if (LooksLikeFrame(description) &&
            InterlockedIncrement(&g_frame_unmaps) <= 12) {
            LogFrameEvent("unmap", description, g_mapped.data, g_mapped.row_pitch);
        }
    }
    g_mapped.resource = nullptr;
    g_mapped.data = nullptr;
    g_real_unmap(context, resource, subresource);
}

void STDMETHODCALLTYPE HookUpdateSubresource(ID3D11DeviceContext* context,
                                             ID3D11Resource* destination, UINT subresource,
                                             const D3D11_BOX* box, const void* source,
                                             UINT source_row_pitch, UINT source_depth_pitch) {
    if (!g_real_update) return;

    char description[192] = {};
    DescribeResource(destination, description, sizeof(description));
    if (LooksLikeFrame(description) && InterlockedIncrement(&g_frame_updates) <= 12) {
        LogFrameEvent("update", description, source, source_row_pitch);
    }
    g_real_update(context, destination, subresource, box, source, source_row_pitch,
                  source_depth_pitch);
}

void STDMETHODCALLTYPE HookCopyResource(ID3D11DeviceContext* context,
                                        ID3D11Resource* destination,
                                        ID3D11Resource* source) {
    if (!g_real_copy) return;

    char destination_description[192] = {};
    char source_description[192] = {};
    DescribeResource(destination, destination_description, sizeof(destination_description));
    DescribeResource(source, source_description, sizeof(source_description));
    if ((LooksLikeFrame(destination_description) || LooksLikeFrame(source_description)) &&
        InterlockedIncrement(&g_frame_copies) <= 12) {
        char line[420] = {};
        std::snprintf(line, sizeof(line), "copy pid=%lu dst[%s] src[%s]\n",
                      GetCurrentProcessId(), destination_description, source_description);
        LogLine(line);
    }
    g_real_copy(context, destination, source);
}

void STDMETHODCALLTYPE HookCopySubresourceRegion(ID3D11DeviceContext* context,
                                                 ID3D11Resource* destination,
                                                 UINT destination_subresource,
                                                 UINT destination_x, UINT destination_y,
                                                 UINT destination_z, ID3D11Resource* source,
                                                 UINT source_subresource,
                                                 const D3D11_BOX* source_box) {
    if (!g_real_copy_region) return;

    char destination_description[192] = {};
    char source_description[192] = {};
    DescribeResource(destination, destination_description, sizeof(destination_description));
    DescribeResource(source, source_description, sizeof(source_description));
    if ((LooksLikeFrame(destination_description) || LooksLikeFrame(source_description)) &&
        InterlockedIncrement(&g_region_copies) <= 12) {
        char line[420] = {};
        std::snprintf(line, sizeof(line), "region pid=%lu dst[%s] src[%s] at=%u,%u\n",
                      GetCurrentProcessId(), destination_description, source_description,
                      destination_x, destination_y);
        LogLine(line);
    }
    g_real_copy_region(context, destination, destination_subresource, destination_x,
                       destination_y, destination_z, source, source_subresource, source_box);
}

HRESULT STDMETHODCALLTYPE HookCreateTexture2D(ID3D11Device* device,
                                              const D3D11_TEXTURE2D_DESC* description,
                                              const D3D11_SUBRESOURCE_DATA* initial_data,
                                              ID3D11Texture2D** texture) {
    if (!g_real_create_tex2d) return E_FAIL;
    const HRESULT hr = g_real_create_tex2d(device, description, initial_data, texture);

    if (SUCCEEDED(hr) && description && description->Width >= 1280 &&
        description->Height >= 720 && InterlockedIncrement(&g_tex_created) <= 24) {
        char line[320] = {};
        std::snprintf(line, sizeof(line),
                      "tex2d pid=%lu %ux%u fmt=%u usage=%u bind=0x%X misc=0x%X mips=%u "
                      "arr=%u cpu=0x%X tex=%p\n",
                      GetCurrentProcessId(), description->Width, description->Height,
                      static_cast<unsigned>(description->Format),
                      static_cast<unsigned>(description->Usage), description->BindFlags,
                      description->MiscFlags, description->MipLevels,
                      description->ArraySize, description->CPUAccessFlags,
                      texture ? static_cast<void*>(*texture) : nullptr);
        LogLine(line);
    }
    return hr;
}

HRESULT STDMETHODCALLTYPE HookCreateRenderTargetView(
    ID3D11Device* device, ID3D11Resource* resource,
    const D3D11_RENDER_TARGET_VIEW_DESC* description, ID3D11RenderTargetView** view) {
    if (!g_real_create_rtv) return E_FAIL;
    const HRESULT hr = g_real_create_rtv(device, resource, description, view);

    if (SUCCEEDED(hr)) {
        char resource_description[192] = {};
        DescribeResource(resource, resource_description, sizeof(resource_description));
        if (LooksLikeFrame(resource_description) &&
            InterlockedIncrement(&g_rtv_created) <= 12) {
            char line[320] = {};
            std::snprintf(line, sizeof(line), "rtv pid=%lu %s fmt=%u view=%p\n",
                          GetCurrentProcessId(), resource_description,
                          description ? static_cast<unsigned>(description->Format) : 0,
                          view ? static_cast<void*>(*view) : nullptr);
            LogLine(line);
        }
    }
    return hr;
}

HRESULT STDMETHODCALLTYPE HookOpenSharedResource(ID3D11Device* device, HANDLE handle,
                                                 REFIID iid, void** resource) {
    if (!g_real_open_shared) return E_FAIL;
    const HRESULT hr = g_real_open_shared(device, handle, iid, resource);

    if (SUCCEEDED(hr) && resource && *resource) {
        auto* as_resource = static_cast<ID3D11Resource*>(*resource);
        char description[192] = {};
        DescribeResource(as_resource, description, sizeof(description));
        if (InterlockedIncrement(&g_shared_opened) <= 16) {
            char line[320] = {};
            std::snprintf(line, sizeof(line), "shared pid=%lu handle=%p %s\n",
                          GetCurrentProcessId(), handle, description);
            LogLine(line);
        }
    }
    return hr;
}

bool VtableBelongsToD3D11(void** vtable) {
    HMODULE d3d11 = GetModuleHandleW(L"d3d11.dll");
    if (!d3d11) return false;

    HMODULE owner = nullptr;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            reinterpret_cast<LPCWSTR>(vtable[14]), &owner)) {
        return false;
    }
    return owner == d3d11;
}

bool InstallD3D11Watch() {
    if (g_d3d11_patched) return true;
    if (!GetModuleHandleW(L"d3d11.dll")) return false;

    ID3D11Device* device = nullptr;
    ID3D11DeviceContext* context = nullptr;
    D3D_FEATURE_LEVEL level = D3D_FEATURE_LEVEL_11_0;
    const HRESULT hr = D3D11CreateDevice(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0, nullptr,
                                         0, D3D11_SDK_VERSION, &device, &level, &context);
    if (FAILED(hr) || !context) return false;

    void** vtable = *reinterpret_cast<void***>(context);
    if (!VtableBelongsToD3D11(vtable)) {
        context->Release();
        if (device) device->Release();
        return false;
    }

    MakeCfgValid(reinterpret_cast<void*>(&HookMap));
    MakeCfgValid(reinterpret_cast<void*>(&HookUnmap));
    MakeCfgValid(reinterpret_cast<void*>(&HookUpdateSubresource));
    MakeCfgValid(reinterpret_cast<void*>(&HookCopyResource));
    MakeCfgValid(reinterpret_cast<void*>(&HookCopySubresourceRegion));
    MakeCfgValid(reinterpret_cast<void*>(&HookCreateTexture2D));
    MakeCfgValid(reinterpret_cast<void*>(&HookCreateRenderTargetView));
    MakeCfgValid(reinterpret_cast<void*>(&HookOpenSharedResource));

    DWORD old = 0;
    if (!VirtualProtect(&vtable[14], 2 * sizeof(void*), PAGE_READWRITE, &old)) {
        context->Release();
        if (device) device->Release();
        return false;
    }
    g_real_map = reinterpret_cast<MapFn>(vtable[14]);
    g_real_unmap = reinterpret_cast<UnmapFn>(vtable[15]);
    vtable[14] = reinterpret_cast<void*>(&HookMap);
    vtable[15] = reinterpret_cast<void*>(&HookUnmap);
    VirtualProtect(&vtable[14], 2 * sizeof(void*), old, &old);

    if (VirtualProtect(&vtable[46], 3 * sizeof(void*), PAGE_READWRITE, &old)) {
        g_real_copy_region = reinterpret_cast<CopySubresourceRegionFn>(vtable[46]);
        g_real_copy = reinterpret_cast<CopyResourceFn>(vtable[47]);
        g_real_update = reinterpret_cast<UpdateSubresourceFn>(vtable[48]);
        vtable[46] = reinterpret_cast<void*>(&HookCopySubresourceRegion);
        vtable[47] = reinterpret_cast<void*>(&HookCopyResource);
        vtable[48] = reinterpret_cast<void*>(&HookUpdateSubresource);
        VirtualProtect(&vtable[46], 3 * sizeof(void*), old, &old);
    }

    void** device_vtable = *reinterpret_cast<void***>(device);
    if (device_vtable) {
        HMODULE owner = nullptr;
        if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                   GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                               reinterpret_cast<LPCWSTR>(device_vtable[5]), &owner) &&
            owner == GetModuleHandleW(L"d3d11.dll")) {
            if (VirtualProtect(&device_vtable[5], sizeof(void*), PAGE_READWRITE, &old)) {
                g_real_create_tex2d = reinterpret_cast<CreateTexture2DFn>(device_vtable[5]);
                device_vtable[5] = reinterpret_cast<void*>(&HookCreateTexture2D);
                VirtualProtect(&device_vtable[5], sizeof(void*), old, &old);
            }
            if (VirtualProtect(&device_vtable[9], sizeof(void*), PAGE_READWRITE, &old)) {
                g_real_create_rtv = reinterpret_cast<CreateRenderTargetViewFn>(device_vtable[9]);
                device_vtable[9] = reinterpret_cast<void*>(&HookCreateRenderTargetView);
                VirtualProtect(&device_vtable[9], sizeof(void*), old, &old);
            }
            if (VirtualProtect(&device_vtable[28], sizeof(void*), PAGE_READWRITE, &old)) {
                g_real_open_shared = reinterpret_cast<OpenSharedResourceFn>(device_vtable[28]);
                device_vtable[28] = reinterpret_cast<void*>(&HookOpenSharedResource);
                VirtualProtect(&device_vtable[28], sizeof(void*), old, &old);
            }
            g_d3d11_device_vtable = device_vtable;
        }
    }

    context->Release();
    if (device) device->Release();
    g_d3d11_vtable = vtable;
    g_d3d11_patched = true;

    char line[160] = {};
    std::snprintf(line, sizeof(line), "d3d11 pid=%lu vt=%p map=%p unmap=%p\n",
                  GetCurrentProcessId(), static_cast<void*>(vtable),
                  reinterpret_cast<void*>(g_real_map),
                  reinterpret_cast<void*>(g_real_unmap));
    LogLine(line);
    return true;
}

void UnpatchD3D11Watch() {
    if (!g_d3d11_patched || !g_d3d11_vtable) return;

    DWORD old = 0;
    if (VirtualProtect(&g_d3d11_vtable[14], 2 * sizeof(void*), PAGE_READWRITE, &old)) {
        if (g_real_map) g_d3d11_vtable[14] = reinterpret_cast<void*>(g_real_map);
        if (g_real_unmap) g_d3d11_vtable[15] = reinterpret_cast<void*>(g_real_unmap);
        VirtualProtect(&g_d3d11_vtable[14], 2 * sizeof(void*), old, &old);
    }
    if (VirtualProtect(&g_d3d11_vtable[46], 3 * sizeof(void*), PAGE_READWRITE, &old)) {
        if (g_real_copy_region) g_d3d11_vtable[46] = reinterpret_cast<void*>(g_real_copy_region);
        if (g_real_copy) g_d3d11_vtable[47] = reinterpret_cast<void*>(g_real_copy);
        if (g_real_update) g_d3d11_vtable[48] = reinterpret_cast<void*>(g_real_update);
        VirtualProtect(&g_d3d11_vtable[46], 3 * sizeof(void*), old, &old);
    }

    if (g_d3d11_device_vtable) {
        if (VirtualProtect(&g_d3d11_device_vtable[5], sizeof(void*), PAGE_READWRITE, &old)) {
            if (g_real_create_tex2d)
                g_d3d11_device_vtable[5] = reinterpret_cast<void*>(g_real_create_tex2d);
            VirtualProtect(&g_d3d11_device_vtable[5], sizeof(void*), old, &old);
        }
        if (VirtualProtect(&g_d3d11_device_vtable[9], sizeof(void*), PAGE_READWRITE, &old)) {
            if (g_real_create_rtv)
                g_d3d11_device_vtable[9] = reinterpret_cast<void*>(g_real_create_rtv);
            VirtualProtect(&g_d3d11_device_vtable[9], sizeof(void*), old, &old);
        }
        if (VirtualProtect(&g_d3d11_device_vtable[28], sizeof(void*), PAGE_READWRITE, &old)) {
            if (g_real_open_shared)
                g_d3d11_device_vtable[28] = reinterpret_cast<void*>(g_real_open_shared);
            VirtualProtect(&g_d3d11_device_vtable[28], sizeof(void*), old, &old);
        }
        g_d3d11_device_vtable = nullptr;
    }

    g_d3d11_vtable = nullptr;
    g_d3d11_patched = false;
}

// --- nvenc: hook the encoder entry points ------------------------------------
//
// NvEncodeAPICreateInstance fills NV_ENCODE_API_FUNCTION_LIST. Replacing those
// entries with generated stubs is what killed nvcontainer earlier, so the table
// is left untouched and the real functions are patched at their entry instead.
// Every table entry keeps pointing at the original address, which means the
// guarded indirect call the encoder client performs stays valid, and the branch
// added at the entry is a plain jump that no guard inspects.
//
// The offsets come from NvEncodeAPICreateInstance itself: it is a straight run
// of lea/mov pairs that stores each entry at a fixed struct offset.
//   +0x90   nvEncEncodePicture
//   +0x100  nvEncRegisterResource

constexpr size_t kNvencEncodeOffset = 0x90;
constexpr size_t kNvencRegisterOffset = 0x100;

// Both functions share this prologue:
//   mov [rsp+8], rbx / mov [rsp+0x10], rsi / push rdi / sub rsp, 0x20
// Fifteen bytes, no RIP-relative operand, so the copy needs no relocation.
constexpr size_t kNvencPrologueSize = 15;
const uint8_t kNvencPrologue[kNvencPrologueSize] = {
    0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24, 0x10,
    0x57, 0x48, 0x83, 0xEC, 0x20,
};

struct InlineHook {
    uint8_t* target = nullptr;
    uint8_t* trampoline = nullptr;
    uint8_t saved[32] = {};
    size_t size = 0;
    bool installed = false;
};

InlineHook g_encode_hook;
InlineHook g_register_hook;
bool g_nvenc_installed = false;
volatile LONG g_encode_frames = 0;
volatile LONG g_register_logged = 0;

void LogPointerCandidates(const char* tag, const uint8_t* params, int size);

using NvencCallFn = int64_t (*)(void*, void*);

int64_t CallTrampoline(InlineHook& hook, void* a, void* b) {
    if (!hook.trampoline) return -1;
    return reinterpret_cast<NvencCallFn>(hook.trampoline)(a, b);
}

bool InstallInlineHook(InlineHook& hook, uint8_t* target, const uint8_t* expected, size_t size,
                       const void* replacement) {
    if (!target || !expected || !replacement) return false;
    if (size < 14 || size > sizeof(hook.saved)) return false;
    if (std::memcmp(target, expected, size) != 0) return false;

    auto* memory = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, 64, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    if (!memory) return false;

    // original prologue, then mov rax, target+size / jmp rax
    std::memcpy(memory, target, size);
    memory[size] = 0x48;
    memory[size + 1] = 0xB8;
    const uint64_t resume = reinterpret_cast<uint64_t>(target + size);
    std::memcpy(memory + size + 2, &resume, sizeof(resume));
    memory[size + 10] = 0xFF;
    memory[size + 11] = 0xE0;

    DWORD old = 0;
    if (!VirtualProtect(memory, 64, PAGE_EXECUTE_READ, &old)) {
        VirtualFree(memory, 0, MEM_RELEASE);
        return false;
    }
    FlushInstructionCache(GetCurrentProcess(), memory, 64);

    std::memcpy(hook.saved, target, size);

    // jmp qword ptr [rip+0] followed by the absolute destination
    uint8_t patch[sizeof(hook.saved)] = {};
    patch[0] = 0xFF;
    patch[1] = 0x25;
    const uint64_t destination = reinterpret_cast<uint64_t>(replacement);
    std::memcpy(patch + 6, &destination, sizeof(destination));
    for (size_t i = 14; i < size; ++i) patch[i] = 0x90;

    if (!VirtualProtect(target, size, PAGE_EXECUTE_READWRITE, &old)) {
        VirtualFree(memory, 0, MEM_RELEASE);
        return false;
    }
    std::memcpy(target, patch, size);
    FlushInstructionCache(GetCurrentProcess(), target, size);
    VirtualProtect(target, size, old, &old);

    hook.target = target;
    hook.trampoline = memory;
    hook.size = size;
    hook.installed = true;
    return true;
}

int64_t HookNvencRegisterResource(void* encoder, void* params) {
    const LONG call = InterlockedIncrement(&g_register_logged);
    if (params && call <= 3) {
        const auto* bytes = static_cast<const uint8_t*>(params);
        char hex[3 * 96 + 1] = {};
        for (int i = 0; i < 96; ++i) {
            std::snprintf(hex + i * 3, 4, "%02X ", bytes[i]);
        }
        char line[384] = {};
        std::snprintf(line, sizeof(line), "nvenc reg call=%ld params=%p\nnvenc reg hex %s\n",
                      call, params, hex);
        LogLine(line);
        LogPointerCandidates("reg", bytes, 96);
    }
    return CallTrampoline(g_register_hook, encoder, params);
}

int64_t HookNvencEncodePicture(void* encoder, void* params) {
    const LONG frame = InterlockedIncrement(&g_encode_frames);
    if (params && (frame <= 3 || (frame % 600) == 0)) {
        const auto* bytes = static_cast<const uint8_t*>(params);
        char hex[3 * 160 + 1] = {};
        for (int i = 0; i < 160; ++i) {
            std::snprintf(hex + i * 3, 4, "%02X ", bytes[i]);
        }
        char line[560] = {};
        std::snprintf(line, sizeof(line),
                      "nvenc frame=%ld params=%p\nnvenc frame hex %s\n", frame, params,
                      hex);
        LogLine(line);
        if (frame <= 3) LogPointerCandidates("frame", bytes, 160);
    }
    return CallTrampoline(g_encode_hook, encoder, params);
}

// RVAs inside nvEncodeAPI64.dll, recovered from NvEncodeAPICreateInstance
// (0x4E2B0): the two entries it writes are the only functions worth patching.
constexpr size_t kNvencEncodeRva = 0x70780;
constexpr size_t kNvencRegisterRva = 0x71080;

bool IsCommittedCode(const void* address) {
    MEMORY_BASIC_INFORMATION info{};
    if (VirtualQuery(address, &info, sizeof(info)) == 0) return false;
    const DWORD executable = PAGE_EXECUTE | PAGE_EXECUTE_READ |
                             PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
    return info.State == MEM_COMMIT && (info.Protect & executable) != 0;
}

void ForgetInlineHook(InlineHook& hook) {
    if (hook.trampoline) {
        VirtualFree(hook.trampoline, 0, MEM_RELEASE);
        hook.trampoline = nullptr;
    }
    hook.target = nullptr;
    hook.installed = false;
    std::memset(hook.saved, 0, sizeof(hook.saved));
}

void ForgetNvencHooks() {
    ForgetInlineHook(g_encode_hook);
    ForgetInlineHook(g_register_hook);
    g_nvenc_installed = false;
}

// Appends one line per qword inside the parameter block that points at
// committed memory. NVENC structs carry both CPU and device pointers, and the
// protection tells them apart without knowing the exact revision of the header.
void LogPointerCandidates(const char* tag, const uint8_t* params, int size) {
    if (!params) return;
    int logged = 0;
    for (int offset = 0; offset + 8 <= size && logged < 8; offset += 8) {
        uint64_t value = 0;
        std::memcpy(&value, params + offset, sizeof(value));
        if (value < 0x10000 || value > 0x00007FFFFFFFFFFFULL || (value & 7) != 0) continue;

        MEMORY_BASIC_INFORMATION info{};
        if (VirtualQuery(reinterpret_cast<void*>(value), &info, sizeof(info)) == 0) continue;
        if (info.State != MEM_COMMIT) continue;

        const char* kind = "other";
        if (info.Type == MEM_MAPPED) kind = "mapped";
        else if (info.Type == MEM_PRIVATE) kind = "private";
        else if (info.Type == MEM_IMAGE) kind = "image";

        char line[224] = {};
        std::snprintf(line, sizeof(line),
                      "nvenc %s ptr+0x%02X=%p %s prot=0x%lX size=0x%llX\n", tag, offset,
                      reinterpret_cast<void*>(value), kind,
                      static_cast<unsigned long>(info.Protect),
                      static_cast<unsigned long long>(info.RegionSize));
        LogLine(line);
        ++logged;
    }
}

void UninstallNvencHooks();

bool InstallNvencHooksAt(uint8_t* encode, uint8_t* register_resource, const char* source) {
    if (!encode || !register_resource) return false;

    if (g_nvenc_installed && g_encode_hook.target == encode &&
        g_register_hook.target == register_resource) {
        return true;
    }
    if (g_nvenc_installed) {
        // A different module instance means the previous pages may already be
        // gone; only restore bytes that are still executable.
        if (IsCommittedCode(g_encode_hook.target) &&
            IsCommittedCode(g_register_hook.target)) {
            UninstallNvencHooks();
        } else {
            ForgetNvencHooks();
        }
    }

    const bool encode_ok = InstallInlineHook(
        g_encode_hook, encode, kNvencPrologue, kNvencPrologueSize,
        reinterpret_cast<const void*>(&HookNvencEncodePicture));
    const bool register_ok = InstallInlineHook(
        g_register_hook, register_resource, kNvencPrologue, kNvencPrologueSize,
        reinterpret_cast<const void*>(&HookNvencRegisterResource));

    char line[256] = {};
    std::snprintf(line, sizeof(line),
                  "nvenc hooks pid=%lu via=%s encode=%p/%d register=%p/%d\n",
                  GetCurrentProcessId(), source, reinterpret_cast<void*>(encode),
                  encode_ok ? 1 : 0, reinterpret_cast<void*>(register_resource),
                  register_ok ? 1 : 0);
    LogLine(line);

    g_nvenc_installed = encode_ok || register_ok;
    return g_nvenc_installed;
}

bool InstallNvencHooksFromTable(void* function_list) {
    if (!function_list) return false;
    auto** entries = reinterpret_cast<void**>(static_cast<uint8_t*>(function_list) + 8);
    auto* encode = reinterpret_cast<uint8_t*>(entries[kNvencEncodeOffset / 8 - 1]);
    auto* register_resource = reinterpret_cast<uint8_t*>(entries[kNvencRegisterOffset / 8 - 1]);
    return InstallNvencHooksAt(encode, register_resource, "table");
}

// Covers sessions created before the hook was injected, and reloads of the
// module: the watch thread calls this once per second.
bool InstallNvencHooksFromModule() {
    HMODULE module = GetModuleHandleW(L"nvEncodeAPI64.dll");
    if (!module) return false;
    auto* base = reinterpret_cast<uint8_t*>(module);
    return InstallNvencHooksAt(base + kNvencEncodeRva, base + kNvencRegisterRva, "module");
}

void UninstallNvencHooks() {
    InlineHook* hooks[] = {&g_encode_hook, &g_register_hook};
    for (InlineHook* hook : hooks) {
        if (!hook->installed || !hook->target) continue;
        if (IsCommittedCode(hook->target)) {
            const size_t size = hook->size ? hook->size : kNvencPrologueSize;
            DWORD old = 0;
            if (VirtualProtect(hook->target, size, PAGE_EXECUTE_READWRITE, &old)) {
                std::memcpy(hook->target, hook->saved, size);
                FlushInstructionCache(GetCurrentProcess(), hook->target, size);
                VirtualProtect(hook->target, size, old, &old);
            }
        }
        hook->installed = false;
    }
    ForgetNvencHooks();
}

// --- capture provider: pin every session to DXGI Desktop Duplication ---------
//
// capcore64!CVideoCapture::CreateVideoCaptureInstance(provider, ...) picks the
// frame source:
//   1 = NvFBC   driver capture, blinds to WDA_EXCLUDEFROMCAPTURE
//   2 = DDA     DXGI desktop duplication, blacks excluded windows out
//   3 = WGC     Windows Graphics Capture, omits excluded windows
// The capture half only adjusts the DXGI route, so the provider is pinned to
// DDA (2). NvFBC and WGC requests are rewritten to DDA rather than left to run
// on a route this module does not touch.

constexpr size_t kCaptureCreateRva = 0x384C0;
constexpr size_t kCapturePrologueSize = 16;
const uint8_t kCapturePrologue[kCapturePrologueSize] = {
    0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20,
    0x49, 0x8B, 0xD8, 0x48, 0x8B, 0xFA,
};

InlineHook g_capture_hook;
bool g_capture_installed = false;
volatile LONG g_capture_creates = 0;
volatile LONG g_capture_forced = 2;  // 2 = DDA, 3 = WGC

using CaptureCreateFn = void* (*)(int, void*, void*);

void* HookCreateVideoCaptureInstance(int provider, void* a, void* b) {
    const LONG call = InterlockedIncrement(&g_capture_creates);
    const int forced = static_cast<int>(g_capture_forced);
    if (call <= 8) {
        char line[160] = {};
        std::snprintf(line, sizeof(line), "capture provider=%d chosen=%d call=%ld\n",
                      provider, forced, call);
        LogLine(line);
    }
    if (!g_capture_hook.trampoline) return nullptr;
    return reinterpret_cast<CaptureCreateFn>(g_capture_hook.trampoline)(forced, a, b);
}

void UninstallCaptureProviderHook() {
    if (g_capture_hook.installed && g_capture_hook.target &&
        IsCommittedCode(g_capture_hook.target)) {
        const size_t size = g_capture_hook.size ? g_capture_hook.size : kCapturePrologueSize;
        DWORD old = 0;
        if (VirtualProtect(g_capture_hook.target, size, PAGE_EXECUTE_READWRITE, &old)) {
            std::memcpy(g_capture_hook.target, g_capture_hook.saved, size);
            FlushInstructionCache(GetCurrentProcess(), g_capture_hook.target, size);
            VirtualProtect(g_capture_hook.target, size, old, &old);
        }
    }
    ForgetInlineHook(g_capture_hook);
    g_capture_installed = false;
}

bool InstallCaptureProviderHookAt(uint8_t* module_base, const char* source) {
    if (!module_base) return false;
    uint8_t* target = module_base + kCaptureCreateRva;
    if (g_capture_installed && g_capture_hook.target == target) return true;
    if (g_capture_installed) UninstallCaptureProviderHook();

    const bool ok = InstallInlineHook(g_capture_hook, target, kCapturePrologue,
                                      kCapturePrologueSize,
                                      reinterpret_cast<const void*>(
                                          &HookCreateVideoCaptureInstance));
    char line[224] = {};
    std::snprintf(line, sizeof(line), "capture hook pid=%lu via=%s target=%p ok=%d\n",
                  GetCurrentProcessId(), source, reinterpret_cast<void*>(target),
                  ok ? 1 : 0);
    LogLine(line);
    g_capture_installed = ok;
    return ok;
}

bool InstallCaptureProviderHookFromModule() {
    HMODULE module = GetModuleHandleW(L"capcore64.dll");
    if (!module) return false;
    return InstallCaptureProviderHookAt(reinterpret_cast<uint8_t*>(module), "module");
}

int HookNvEncodeAPICreateInstance(void* function_list) {
    const int status =
        g_real_nv_encode_create ? g_real_nv_encode_create(function_list) : -1;

    char line[192] = {};
    std::snprintf(line, sizeof(line), "nvenc create pid=%lu list=%p status=%d\n",
                  GetCurrentProcessId(), function_list, status);
    LogLine(line);

    if (status == 0 && function_list) InstallNvencHooksFromTable(function_list);
    return status;
}

// --- install / uninstall -----------------------------------------------------

VOID NTAPI OnDllNotification(ULONG reason, const NvspDllNotificationData* data, PVOID) {
    if (!data) return;

    if (reason == kDllNotificationUnloaded) {
        // The trampolines point into the departing image; drop them without
        // writing anything back.
        if (data->DllBase) {
            auto* base = reinterpret_cast<uint8_t*>(data->DllBase);
            if (g_nvenc_installed && base + kNvencEncodeRva == g_encode_hook.target) {
                ForgetNvencHooks();
            }
            if (g_capture_installed && base + kCaptureCreateRva == g_capture_hook.target) {
                ForgetInlineHook(g_capture_hook);
                g_capture_installed = false;
            }
        }
        return;
    }
    if (reason != kDllNotificationLoaded) return;

    AcquireSRWLockExclusive(&g_lock);
    if (data->DllBase) PatchModule(reinterpret_cast<HMODULE>(data->DllBase));
    if (data->BaseDllName && data->BaseDllName->Buffer &&
        _wcsicmp(data->BaseDllName->Buffer, L"dxgi.dll") == 0) {
        PatchDxgiDuplication();
    }
    if (data->DllBase && data->BaseDllName && data->BaseDllName->Buffer &&
        _wcsicmp(data->BaseDllName->Buffer, L"nvEncodeAPI64.dll") == 0) {
        // The encoder module can be loaded and unloaded between two ticks of
        // the watch thread, so the patch is applied straight from the
        // notification, before the loader returns to the caller.
        auto* base = reinterpret_cast<uint8_t*>(data->DllBase);
        char line[160] = {};
        std::snprintf(line, sizeof(line), "nvenc load pid=%lu base=%p\n",
                      GetCurrentProcessId(), data->DllBase);
        LogLine(line);
        InstallNvencHooksAt(base + kNvencEncodeRva, base + kNvencRegisterRva, "load");
    }
    if (data->DllBase && data->BaseDllName && data->BaseDllName->Buffer &&
        _wcsicmp(data->BaseDllName->Buffer, L"capcore64.dll") == 0) {
        InstallCaptureProviderHookAt(reinterpret_cast<uint8_t*>(data->DllBase), "load");
    }
    ReleaseSRWLockExclusive(&g_lock);
}

DWORD WINAPI WatchThread(LPVOID) {
    for (;;) {
        if (WaitForSingleObject(g_stop, 1000) != WAIT_TIMEOUT) break;

        AcquireSRWLockExclusive(&g_lock);
        PatchEveryModule();
        if (!g_dxgi_vtable) PatchDxgiDuplication();
        ReleaseSRWLockExclusive(&g_lock);

        // Covers encoder instances opened before the hook was loaded and any
        // reload of nvEncodeAPI64.dll; a no-op once the entries are patched.
        InstallNvencHooksFromModule();
        InstallCaptureProviderHookFromModule();

        // Creating a device must not happen under the loader lock, so it is
        // done here rather than from the DLL notification callback.
        if (!g_d3d11_patched &&
            (GetModuleHandleW(L"capcore64.dll") || GetModuleHandleW(L"_nvspcaps64.dll"))) {
            InstallD3D11Watch();
        }
    }
    return 0;
}

int InstallHooks() {
    // Resolved before anything gets patched: the GetProcAddress hook must be
    // able to forward or every dynamic import in the capture modules fails.
    if (!g_real_getprocaddress) {
        HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
        g_real_getprocaddress = reinterpret_cast<GetProcAddressFn>(
            GetProcAddress(kernel32, "GetProcAddress"));
    }
    if (!g_real_ldrgetprocaddress) {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        g_real_ldrgetprocaddress = reinterpret_cast<LdrGetProcedureAddressFn>(
            GetProcAddress(ntdll, "LdrGetProcedureAddress"));
    }

    MakeCfgValid(reinterpret_cast<void*>(&HookAcquireNextFrame));
    MakeCfgValid(reinterpret_cast<void*>(&HookGetProcAddress));
    MakeCfgValid(reinterpret_cast<void*>(&HookLdrGetProcedureAddress));

    AcquireSRWLockExclusive(&g_lock);
    PatchEveryModule();
    const bool dxgi = PatchDxgiDuplication();
    const bool patched = g_modules_patched > 0 || dxgi;
    ReleaseSRWLockExclusive(&g_lock);

    InstallNvencHooksFromModule();
    InstallCaptureProviderHookFromModule();

    if (!g_ldr_cookie) {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        auto register_fn =
            reinterpret_cast<LdrRegisterFn>(GetProcAddress(ntdll, "LdrRegisterDllNotification"));
        g_ldr_unregister =
            reinterpret_cast<LdrUnregisterFn>(GetProcAddress(ntdll, "LdrUnregisterDllNotification"));
        if (register_fn) register_fn(0, OnDllNotification, nullptr, &g_ldr_cookie);
    }

    if (!g_stop) g_stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (g_stop && !g_thread) {
        g_thread = CreateThread(nullptr, 0, WatchThread, nullptr, 0, nullptr);
    }

    // The DXGI vtable may not exist yet (dxgi.dll loads later); the loader
    // notification and the watch thread patch it as soon as it appears.
    const bool active = patched || g_capture_installed || g_ldr_cookie || g_thread;
    return active ? 1 : 0;
}

void UninstallHooks() {
    if (g_stop) SetEvent(g_stop);
    if (g_thread) {
        WaitForSingleObject(g_thread, INFINITE);
        CloseHandle(g_thread);
        g_thread = nullptr;
    }
    if (g_stop) {
        CloseHandle(g_stop);
        g_stop = nullptr;
    }

    if (g_ldr_cookie && g_ldr_unregister) {
        g_ldr_unregister(g_ldr_cookie);
        g_ldr_cookie = nullptr;
    }

    AcquireSRWLockExclusive(&g_lock);
    UnpatchDxgiDuplication();
    UnpatchD3D11Watch();
    UnpatchAllIat();
    ReleaseSRWLockExclusive(&g_lock);

    UninstallNvencHooks();
    UninstallCaptureProviderHook();
    ReleaseCursorCache();
}

}  // namespace

#ifndef NVSP_NO_DLLMAIN
BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID) {
    switch (reason) {
    case DLL_PROCESS_ATTACH:
        DisableThreadLibraryCalls(module);
        InstallHooks();
        break;
    case DLL_PROCESS_DETACH:
        // Detach runs with the loader lock held, and the watch thread itself
        // calls loader APIs (GetModuleHandleW), so joining it here can
        // deadlock the unload. Only wake it; the supported path is manual
        // mapping, where NvspHookUninstall runs on a normal thread and does
        // the full teardown before Unmap.
        if (g_stop) SetEvent(g_stop);
        break;
    default:
        break;
    }
    return TRUE;
}
#endif

extern "C" __declspec(dllexport) int NvspHookStatus() {
    int status = 0;
    if (GetModuleHandleW(L"_nvspcaps64.dll")) status |= 1;
    if (g_capture_installed) status |= 2;
    if (g_stop) status |= 4;
    if (g_thread) status |= 8;
    if (g_ldr_cookie) status |= 16;
    if (g_dxgi_vtable) status |= 32;
    if (g_dxgi_verified) status |= 64;
    return status;
}

extern "C" __declspec(dllexport) unsigned long long NvspHookAcquireCalls() {
    return static_cast<unsigned long long>(InterlockedCompareExchange(&g_acquire_calls, 0, 0));
}

extern "C" __declspec(dllexport) unsigned long long NvspHookAcquireCleared() {
    return static_cast<unsigned long long>(InterlockedCompareExchange(&g_acquire_cleared, 0, 0));
}

extern "C" __declspec(dllexport) unsigned long long NvspHookNvFbcCreates() {
    return static_cast<unsigned long long>(InterlockedCompareExchange(&g_nvfbc_creates, 0, 0));
}

extern "C" __declspec(dllexport) unsigned long long NvspHookCursorDraws() {
    return static_cast<unsigned long long>(InterlockedCompareExchange(&g_cursor_composites, 0, 0));
}

extern "C" __declspec(dllexport) int NvspHookInstall() {
    return InstallHooks();
}

// Toggle without unmapping: the library keeps the image resident and flips the
// hook in place, so on/off costs milliseconds instead of a fresh map.
extern "C" __declspec(dllexport) int NvspHookSetEnabled(int enabled) {
    if (enabled) return InstallHooks();
    UninstallHooks();
    return 0;
}

extern "C" __declspec(dllexport) int NvspHookUninstall() {
    UninstallHooks();
    return 0;
}
