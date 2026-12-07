// frame_grab - writes one frame of a video file as a BMP.
// Usage: frame_grab <input.mp4> <output.bmp> [seconds]
#include <windows.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <mferror.h>
#include <wrl/client.h>

#include <cstdio>
#include <cstdlib>
#include <cwchar>

#pragma comment(lib, "mfplat.lib")
#pragma comment(lib, "mfreadwrite.lib")
#pragma comment(lib, "mfuuid.lib")
#pragma comment(lib, "ole32.lib")

using Microsoft::WRL::ComPtr;

namespace {

bool SaveBmp(const wchar_t* path, const BYTE* pixels, LONG width, LONG height, LONG stride) {
    const DWORD image_size = static_cast<DWORD>(stride) * static_cast<DWORD>(height);
    BITMAPFILEHEADER file_header{};
    BITMAPINFOHEADER info_header{};

    info_header.biSize = sizeof(info_header);
    info_header.biWidth = width;
    info_header.biHeight = height;
    info_header.biPlanes = 1;
    info_header.biBitCount = 32;
    info_header.biCompression = BI_RGB;
    info_header.biSizeImage = image_size;

    file_header.bfType = 0x4D42;
    file_header.bfOffBits = sizeof(file_header) + sizeof(info_header);
    file_header.bfSize = file_header.bfOffBits + image_size;

    HANDLE file = CreateFileW(path, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;

    DWORD written = 0;
    WriteFile(file, &file_header, sizeof(file_header), &written, nullptr);
    WriteFile(file, &info_header, sizeof(info_header), &written, nullptr);
    // BMP rows are stored bottom-up; the media buffer is top-down.
    for (LONG row = height - 1; row >= 0; --row) {
        WriteFile(file, pixels + static_cast<size_t>(row) * stride, stride, &written, nullptr);
    }
    CloseHandle(file);
    return true;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    setvbuf(stdout, nullptr, _IONBF, 0);

    if (argc < 3) {
        std::printf("usage: frame_grab <input.mp4> <output.bmp> [seconds]\n");
        return 1;
    }

    const double at_seconds = (argc > 3) ? _wtof(argv[3]) : 2.0;

    HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    std::printf("CoInitializeEx 0x%08lX\n", static_cast<unsigned long>(hr));
    hr = MFStartup(MF_VERSION);
    std::printf("MFStartup 0x%08lX\n", static_cast<unsigned long>(hr));
    if (FAILED(hr)) return 1;

    ComPtr<IMFSourceReader> reader;
    ComPtr<IMFAttributes> attributes;
    MFCreateAttributes(&attributes, 2);
    attributes->SetUINT32(MF_SOURCE_READER_ENABLE_VIDEO_PROCESSING, TRUE);
    hr = MFCreateSourceReaderFromURL(argv[1], attributes.Get(), &reader);
    std::printf("MFCreateSourceReaderFromURL 0x%08lX\n", static_cast<unsigned long>(hr));
    if (FAILED(hr)) return 1;

    ComPtr<IMFMediaType> type;
    MFCreateMediaType(&type);
    type->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
    type->SetGUID(MF_MT_SUBTYPE, MFVideoFormat_RGB32);
    hr = reader->SetCurrentMediaType(MF_SOURCE_READER_FIRST_VIDEO_STREAM, nullptr, type.Get());
    if (FAILED(hr)) {
        std::printf("SetCurrentMediaType failed: 0x%08lX\n", static_cast<unsigned long>(hr));
        return 1;
    }

    const LONGLONG target = static_cast<LONGLONG>(at_seconds * 10000000.0);

    ComPtr<IMFSample> sample;
    for (;;) {
        DWORD flags = 0;
        LONGLONG timestamp = 0;
        sample.Reset();

        hr = reader->ReadSample(MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, nullptr, &flags,
                                &timestamp, &sample);
        if (FAILED(hr)) {
            std::printf("ReadSample failed: 0x%08lX\n", static_cast<unsigned long>(hr));
            return 1;
        }
        if (flags & MF_SOURCE_READERF_ENDOFSTREAM) {
            std::printf("end of stream before %g s\n", at_seconds);
            return 1;
        }
        if (!sample) continue;
        if (timestamp + 2000000LL >= target) break;
    }

    ComPtr<IMFMediaBuffer> buffer;
    if (FAILED(sample->ConvertToContiguousBuffer(&buffer))) {
        std::printf("ConvertToContiguousBuffer failed\n");
        return 1;
    }

    BYTE* data = nullptr;
    DWORD length = 0;
    if (FAILED(buffer->Lock(&data, nullptr, &length))) {
        std::printf("Lock failed\n");
        return 1;
    }

    ComPtr<IMFMediaType> current;
    hr = reader->GetCurrentMediaType(MF_SOURCE_READER_FIRST_VIDEO_STREAM, &current);
    if (FAILED(hr) || !current) {
        std::printf("GetCurrentMediaType failed: 0x%08lX\n", static_cast<unsigned long>(hr));
        buffer->Unlock();
        return 1;
    }

    UINT32 width = 0;
    UINT32 height = 0;
    hr = MFGetAttributeSize(current.Get(), MF_MT_FRAME_SIZE, &width, &height);
    if (FAILED(hr) || !width || !height) {
        std::printf("frame size unknown: 0x%08lX\n", static_cast<unsigned long>(hr));
        buffer->Unlock();
        return 1;
    }

    LONG stride = static_cast<LONG>(width) * 4;
    UINT32 declared = 0;
    if (SUCCEEDED(current->GetUINT32(MF_MT_DEFAULT_STRIDE, &declared))) {
        stride = static_cast<LONG>(declared);
    }
    if (stride < 0) stride = -stride;

    std::printf("frame %ux%u stride %ld bytes %lu\n", width, height, stride,
                static_cast<unsigned long>(length));

    if (SaveBmp(argv[2], data, static_cast<LONG>(width), static_cast<LONG>(height), stride)) {
        std::printf("wrote %ws (%ux%u)\n", argv[2], width, height);
    } else {
        std::printf("SaveBmp failed\n");
    }

    buffer->Unlock();
    MFShutdown();
    CoUninitialize();
    return 0;
}
