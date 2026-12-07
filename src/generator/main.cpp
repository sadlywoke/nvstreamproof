// nvsp-embed - regenerates include/nvsp.hpp.
//
// Inputs (relative to the repo root passed on the command line, or the
// current directory):
//
//   include/nvsp/manual_map.hpp          the PE mapper, frozen into the header
//   src/library/header_body.hpp          readable API + implementation body
//   bin/x64/<config>/nvsp.dll  the image that gets embedded
//
// Output:
//
//   include/nvsp.hpp           the single-file library
//   dist/lib/nvsp.hpp          the same file for release drops
//
// The generated header is committed; run this after changing the DLL sources.

#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace {

std::string ReadText(const std::string& path, bool* ok) {
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        *ok = false;
        return {};
    }
    std::string text((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
    *ok = true;

    // Normalise to LF so the output does not depend on how the inputs were
    // checked out.
    std::string normalised;
    normalised.reserve(text.size());
    for (size_t i = 0; i < text.size(); ++i) {
        if (text[i] == '\r' && i + 1 < text.size() && text[i + 1] == '\n') continue;
        normalised.push_back(text[i]);
    }
    return normalised;
}

std::vector<uint8_t> ReadBinary(const std::string& path, bool* ok) {
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        *ok = false;
        return {};
    }
    std::vector<uint8_t> data((std::istreambuf_iterator<char>(file)),
                              std::istreambuf_iterator<char>());
    *ok = !data.empty();
    return data;
}

bool WriteText(const std::string& path, const std::string& text) {
    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    if (!file) return false;
    file.write(text.data(), static_cast<std::streamsize>(text.size()));
    return file.good();
}

std::string Base64(const std::vector<uint8_t>& data) {
    static const char kTable[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    std::string out;
    out.reserve(((data.size() + 2) / 3) * 4);

    size_t i = 0;
    while (i + 2 < data.size()) {
        const uint32_t block = (static_cast<uint32_t>(data[i]) << 16) |
                               (static_cast<uint32_t>(data[i + 1]) << 8) |
                               static_cast<uint32_t>(data[i + 2]);
        out.push_back(kTable[(block >> 18) & 0x3F]);
        out.push_back(kTable[(block >> 12) & 0x3F]);
        out.push_back(kTable[(block >> 6) & 0x3F]);
        out.push_back(kTable[block & 0x3F]);
        i += 3;
    }

    if (i + 1 == data.size()) {
        const uint32_t block = static_cast<uint32_t>(data[i]) << 16;
        out.push_back(kTable[(block >> 18) & 0x3F]);
        out.push_back(kTable[(block >> 12) & 0x3F]);
        out.push_back('=');
        out.push_back('=');
    } else if (i + 2 == data.size()) {
        const uint32_t block = (static_cast<uint32_t>(data[i]) << 16) |
                               (static_cast<uint32_t>(data[i + 1]) << 8);
        out.push_back(kTable[(block >> 18) & 0x3F]);
        out.push_back(kTable[(block >> 12) & 0x3F]);
        out.push_back(kTable[(block >> 6) & 0x3F]);
        out.push_back('=');
    }

    return out;
}

std::string StripIncludes(const std::string& text) {
    std::string out;
    size_t start = 0;
    while (start <= text.size()) {
        const size_t end = text.find('\n', start);
        const std::string line = text.substr(start, end == std::string::npos ? std::string::npos
                                                                           : end - start);
        size_t first = line.find_first_not_of(" \t");
        if (first == std::string::npos || line.compare(first, 8, "#include") != 0) {
            out += line;
            out += '\n';
        }
        if (end == std::string::npos) break;
        start = end + 1;
    }
    return out;
}

bool ReplaceAll(std::string& text, const std::string& from, const std::string& to) {
    if (from.empty()) return false;
    const size_t position = text.find(from);
    if (position == std::string::npos) return false;
    text.replace(position, from.size(), to);
    return true;
}

std::string TrimTrailingNewlines(std::string text) {
    while (!text.empty() && (text.back() == '\n' || text.back() == '\r')) text.pop_back();
    return text;
}

bool Readable(const std::string& path) {
    std::ifstream file(path, std::ios::binary);
    return file.good();
}

}  // namespace

int main(int argc, char** argv) {
    std::string root = ".";
    if (argc > 1) root = argv[1];
    if (!root.empty() && (root.back() == '\\' || root.back() == '/')) root.pop_back();

    const std::string mapper_path = root + "/include/nvsp/manual_map.hpp";
    const std::string body_path = root + "/src/library/header_body.hpp";
    const std::string out_path = root + "/include/nvsp.hpp";
    const std::string dist_path = root + "/dist/lib/nvsp.hpp";

    std::string dll_path = root + "/bin/x64/Release/nvsp.dll";
    if (!Readable(dll_path)) dll_path = root + "/bin/x64/Debug/nvsp.dll";

    bool ok = false;
    std::string mapper = ReadText(mapper_path, &ok);
    if (!ok) {
        std::fprintf(stderr, "missing %s - build the library project first\n", mapper_path.c_str());
        return 1;
    }

    const size_t namespace_start = mapper.find("namespace nvsp {");
    if (namespace_start == std::string::npos) {
        std::fprintf(stderr, "mapper namespace opener not found\n");
        return 1;
    }
    mapper = mapper.substr(namespace_start);

    // The mapper already uses namespace nvsp, which is also the public
    // namespace, so no rewriting is needed - only the shape is checked.
    if (mapper.find("namespace nvsp {\nnamespace mm {") == std::string::npos ||
        mapper.find("}  // namespace mm\n}  // namespace nvsp") == std::string::npos) {
        std::fprintf(stderr, "mapper namespace shape is not the expected one\n");
        return 1;
    }
    mapper = TrimTrailingNewlines(StripIncludes(mapper));

    const std::vector<uint8_t> image = ReadBinary(dll_path, &ok);
    if (!ok) {
        std::fprintf(stderr, "missing or empty %s - build the library project first\n",
                     dll_path.c_str());
        return 1;
    }

    const std::string encoded = Base64(image);
    std::string image_block;
    constexpr size_t kChunk = 12000;
    for (size_t offset = 0; offset < encoded.size(); offset += kChunk) {
        image_block += '"';
        image_block += encoded.substr(offset, kChunk);
        image_block += "\"\n";
    }
    if (!image_block.empty() && image_block.back() == '\n') image_block.pop_back();

    std::string body = ReadText(body_path, &ok);
    if (!ok) {
        std::fprintf(stderr, "missing %s\n", body_path.c_str());
        return 1;
    }

    if (body.find("//__NVSP_MAPPER__") == std::string::npos) {
        std::fprintf(stderr, "header_body.hpp has no //__NVSP_MAPPER__ placeholder\n");
        return 1;
    }
    body.replace(body.find("//__NVSP_MAPPER__"), 17, mapper);

    if (body.find("//__NVSP_IMAGE__") == std::string::npos) {
        std::fprintf(stderr, "header_body.hpp has no //__NVSP_IMAGE__ placeholder\n");
        return 1;
    }
    body.replace(body.find("//__NVSP_IMAGE__"), 16, image_block);

    if (!WriteText(out_path, body)) {
        std::fprintf(stderr, "cannot write %s\n", out_path.c_str());
        return 1;
    }

    // The release drop is the same file; dist/lib is the folder users copy.
    std::error_code ec;
    std::filesystem::create_directories(std::filesystem::path(dist_path).parent_path(), ec);
    if (!WriteText(dist_path, body)) {
        std::fprintf(stderr, "cannot write %s\n", dist_path.c_str());
        return 1;
    }

    std::printf("embedded %zu bytes (%zu base64 chars)\n", image.size(), encoded.size());
    std::printf("wrote %s\n", out_path.c_str());
    std::printf("wrote %s\n", dist_path.c_str());
    return 0;
}
