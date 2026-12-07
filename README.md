# NullFrame

**Repo:** `nvidia-streamproof` · **Loader:** `nvsp-loader` · **Payload:** `nvsp_payload.dll`

Manual-map loader and capture-exclusion payload for Windows x64. It maps a DLL
into a running process without `LoadLibrary`, without a file on disk in the
target, and without an entry in the target's module list. The bundled payload
applies `WDA_EXCLUDEFROMCAPTURE` to the host's visible top-level windows, which
removes them from Windows desktop capture (Windows Graphics Capture, DXGI
Desktop Duplication, and anything built on them, including NVIDIA Share).

Everything is one header and one call if you only want the mapper.

## Demo

```text
> nvsp-loader.exe demo
demo    host pid=5336
demo    window=0000000000190B0E
demo    map stage=done ok=1 base=0x180000000
demo    affinity=exclude-from-capture (0x11) windows=1
demo    PASS
```

Manual cycle against a live process:

```text
> nvsp-loader.exe inject --pid 19000
target  19000 E:\...\host_app.exe
payload E:\...\nvsp_payload.dll
stage   done
module  0x180000000 entry=0x2F14
result  ok

> nvsp-loader.exe call --pid 19000 --export NvspPing
call    NvspPing(0x0) -> ok 0x4E565350

> nvsp-loader.exe check --pid 19000
hwnd        affinity               class / title
00000000000E0B76 exclude-from-capture   NvspTestHost | NVSP Test Host
0000000000340986 none                   IME | Default IME

> nvsp-loader.exe eject --pid 19000
eject   ok
```

After eject the affinity is back to `none` and the target is still alive. The
payload writes `%ProgramData%\nvsp\payload.log` with every window it touched.

`demo` spawns `host_app.exe`, maps the payload, applies mode 2, checks the
window affinity from the outside with `GetWindowDisplayAffinity`, restores it,
unmaps and exits with code 0 on PASS.

## Quick start

Requirements: Windows 10 2004 or newer, x64, Visual Studio 2022.

```powershell
build.cmd Release
cd bin\x64\Release
.\nvsp-loader.exe demo
```

Against NVIDIA Share / Overlay:

```powershell
.\nvsp-loader.exe list
.\nvsp-loader.exe inject --name "NVIDIA Overlay.exe"
.\nvsp-loader.exe check --pid <pid>
.\nvsp-loader.exe eject --pid <pid>
```

If the target runs elevated, start `nvsp-loader.exe` elevated as well.

## Use it in your own project

Copy `include/nvsp/` into your tree and add the include directory. The mapper is
header-only, has no CRT or third-party dependency, and needs no build step.

```cpp
#include <nvsp/manual_map.hpp>
#include <nvsp/process.hpp>

HANDLE process = nvsp::proc::Open(pid);
if (!process) return;

auto status = nvsp::mm::MapFile(process, L"payload.dll");
if (!status.ok) {
    // status.stage tells you where it stopped: validate, imports, entry-point...
    return;
}

uint64_t result = 0;
nvsp::mm::CallExport(process, status.module.base, "NvspPing", 0, 0, 0, &result);

nvsp::mm::Unmap(process, status.module);
CloseHandle(process);
```

Mapping bytes you already have instead of a file:

```cpp
auto status = nvsp::mm::MapImage(process, bytes.data(), bytes.size());
```

## API

| Symbol | Purpose |
| --- | --- |
| `nvsp::mm::MapFile(process, path, options)` | Read a DLL from disk and map it |
| `nvsp::mm::MapImage(process, bytes, size, options)` | Map a PE image already in memory |
| `nvsp::mm::CallExport(process, base, name, a0, a1, a2, &result)` | Call an export of the mapped module |
| `nvsp::mm::Unmap(process, module)` | `DllMain(DETACH)`, remove the function table, free |
| `nvsp::mm::Status` | `ok`, `error`, `stage`, `module` |
| `nvsp::mm::Options` | TLS callbacks, exception table, delay imports, timeouts, header wipe |
| `nvsp::proc::Open / Find / List / ImagePath / EnableDebugPrivilege` | Process helpers |
| `nvsp::nvidia::Find / IsRunning` | Known NVIDIA capture processes |

`Status::stage` is the useful part when something fails:

```text
validate -> allocate -> copy-sections -> relocate -> imports -> protect
         -> exception-table -> tls -> entry-point -> done
```

`entry-point` with `ERROR_DLL_INIT_FAILED` means the payload's `DllMain` returned
FALSE. `ERROR_TIMEOUT` means it is still running and the image was intentionally
not freed.

## Payload

`nvsp_payload.dll` exports:

| Export | Returns |
| --- | --- |
| `NvspPing()` | `0x4E565350` |
| `NvspVersion()` | `0x00010000` |
| `NvspApply(int mode)` | number of windows changed, or -1 |

Modes: `0` = `WDA_NONE`, `1` = `WDA_MONITOR`, `2` = `WDA_EXCLUDEFROMCAPTURE`.

Configuration is read at attach time from `%ProgramData%\nvsp\config.ini`:

```ini
[streamproof]
mode=2
filter=
```

`filter` is a case-insensitive substring matched against `class | title`; empty
means every visible top-level window of the host process.

## How the mapper works

1. Validates DOS/NT headers, machine, image size, section bounds.
2. Allocates at the preferred image base when possible, otherwise anywhere.
3. Copies headers and sections into a local buffer, applies base relocations.
4. Resolves imports by parsing the **remote** module's export table by RVA, so
   ASLR and different module layouts do not matter. Delay imports are bound
   eagerly and the delay directory is cleared.
5. Writes the image, flushes the instruction cache, then applies per-section
   protections instead of leaving the whole image RWX.
6. Registers the x64 exception table with `RtlAddFunctionTable` and runs TLS
   callbacks with `DLL_PROCESS_ATTACH`.
7. Calls the entry point (`DllMainCRTStartup`) on a fresh remote thread and
   captures its BOOL.

Known limits, on purpose:

- x64 only.
- `__declspec(thread)` inside the payload is not supported: a manually mapped
  module never gets a TLS slot from the loader.
- A forwarded export resolves only if the forwarder target module is already
  loaded in the target. System32 forwarders always are.
- The payload must be built with the static CRT (`/MT`), which the project does.

## Layout

```text
include/nvsp/manual_map.hpp   header-only mapper
include/nvsp/process.hpp      process helpers
include/nvsp/nvidia.hpp       NVIDIA process names
src/loader/main.cpp           nvsp-loader CLI
payload/dllmain.cpp           payload entry point + exports
payload/streamproof.cpp       capture-affinity logic
tests/host_app/main.cpp       disposable target for demo
nvsp.props                    shared MSVC settings
nvidia-streamproof.sln        VS2022 solution (x64 Debug/Release)
```

## Build

Open `nvidia-streamproof.sln`, select `x64`, build `Release`. Binaries land in
`bin\x64\Release\`. `build.cmd [Debug|Release]` does the same from a shell.

## Roadmap

- NVIDIA-specific capture filtering (`nvspcap64` / NVFBC path) behind a
  version check, instead of relying on desktop-capture affinity alone
- Per-window include/exclude rules and a live config reload
- Signature-verified offsets with a fail-safe that refuses unknown builds
- Watchdog that re-applies after the capture process restarts
- Signed release binaries

## License

MIT. See `LICENSE`.
