# NVSP

**Streamproof capture exclusion for Windows x64 — one header, zero runtime files.**

NVSP makes a window invisible to desktop capture while it stays fully
visible on the physical screen. It works with OBS, Xbox Game Bar, Windows
Graphics Capture, DXGI Desktop Duplication and the NVIDIA stack (ShadowPlay /
Instant Replay / Overlay), including the case where NVIDIA refuses to record
because a protected window is on screen.

The library is a single file: `include/nvsp.hpp`. The DLL that does
the work is embedded in the header as base64 and mapped straight from memory,
so your build produces one exe and nothing else. No ini, no loader, no tray, no
loose DLL.

```text
include/nvsp.hpp   embedded image + manual mapper + public API + sync thread
```

---

## Table of contents

- [Why two halves](#why-two-halves)
- [Quick start](#quick-start)
- [API](#api)
  - [Config](#config)
  - [Info](#info)
  - [Functions](#functions)
- [Examples](#examples)
  - [Self](#self)
  - [Another process by name](#another-process-by-name)
  - [Explicit pid](#explicit-pid)
  - [OBS-only, no admin](#obs-only-no-admin)
  - [Hotkey toggle](#hotkey-toggle)
  - [Shipping a single exe](#shipping-a-single-exe)
- [How it works](#how-it-works)
- [Standalone client](#standalone-client)
- [Requirements](#requirements)
- [Troubleshooting](#troubleshooting)
- [Build from source](#build-from-source)
- [Regenerating the header](#regenerating-the-header)
- [Repository layout](#repository-layout)
- [Limitations](#limitations)
- [Name](#name)
- [License](#license)

---

## Why two halves

There are two independent walls between a window and a clean recording.

**1. The window itself.** Since Windows 10 2004 a process can mark its own
window with `WDA_EXCLUDEFROMCAPTURE` (`0x11`). DWM then removes that window from
every desktop-capture surface. OBS and Game Bar honor this by themselves, no
extra software needed.

**2. The capturer.** NVIDIA's stack does not simply skip the window: it calls
`GetWindowDisplayAffinity`, sees a non-zero value, and aborts the whole capture
with *"a protected app is preventing capture"*. That check runs inside NVIDIA's
processes (`nvcontainer.exe`, `NVIDIA Overlay.exe`, `nvsphelper64.exe`), which
run as SYSTEM, so the window cannot fix it from the outside.

NVSP covers both halves from the same embedded image: the payload half
marks windows, the capture half makes NVIDIA's check report `WDA_NONE` and
clears the DXGI "protected content" flag.

```text
  your process                        NVIDIA processes
  ────────────                        ────────────────
  nvsp.hpp                            embedded image
    Start()             map              NvspHookInstall()
      payload half  ──────────────►      affinity check → WDA_NONE
      capture half  ──────────────►      DXGI protected flag → 0
```

The header embeds a manual mapper too, so the image never needs `LoadLibrary`,
a file on disk in the target, or an entry in the target's module list.

---

## Quick start

Copy `include/nvsp.hpp` into your project, add the include path, then:

```cpp
#include "nvsp.hpp"

nvsp::Start();   // this process
// ...
nvsp::Stop();
```

That is the whole integration. Compile, and your exe is self-contained.

---

## API

Everything lives in `namespace nvsp`.

### Config

```cpp
struct Config {
    const wchar_t* target = nullptr;  // image name, e.g. L"cs2.exe"
    DWORD pid = 0;                    // explicit pid; wins over target
    int mode = 2;                     // 0 off / 1 WDA_MONITOR / 2 exclude
    bool capture_hook = true;         // patch NVIDIA's capture processes
    DWORD sync_interval_ms = 2000;    // background re-apply interval
};
```

| field | meaning |
| --- | --- |
| `target` | Process whose visible top-level windows are excluded. `nullptr` or `L""` means the calling process. Matched against the image name, case-insensitively, every tick — a process started later is picked up. |
| `pid` | Exact process id. Takes priority over `target`. Use it when you already hold the handle. |
| `mode` | `0` = `WDA_NONE` (off), `1` = `WDA_MONITOR` (black box in capture, content still protected), `2` = `WDA_EXCLUDEFROMCAPTURE` (fully invisible). Default `2`. |
| `capture_hook` | Map the embedded image into NVIDIA's capture processes and neutralize their affinity check. Requires administrator rights. Set to `false` when only OBS records. |
| `sync_interval_ms` | How often the worker thread re-applies the affinity, injects into newly started targets and re-injects the hook into restarted NVIDIA processes. `2000` is a good default. |

`Start()` is idempotent and thread-safe: calling it twice, or from two threads
at once, creates exactly one worker.

### Info

```cpp
struct Info {
    bool running;            // Start() succeeded and Stop() was not called
    bool enabled;            // SetEnabled(true) state
    int capture_processes;   // NVIDIA processes currently running the hook
    int capture_hooked;      // ... of those, patched successfully
    int target_processes;    // processes currently running the payload half
    int windows;             // windows this process marked itself
};
```

`GetInfo()` is a snapshot taken under the library lock; call it from a timer or
a debug overlay, not in a tight loop.

### Functions

| function | returns | notes |
| --- | --- | --- |
| `Start(const wchar_t* target = nullptr)` | `bool` | Convenience overload: image name, or nothing for self. |
| `Start(const Config&)` | `bool` | Full control. |
| `Stop()` | `void` | Restores every touched window, unmaps every injected image, joins the worker, releases the decoded image. Safe to call twice. |
| `SetEnabled(bool)` | `bool` | Runtime on/off. `false` restores `WDA_NONE` everywhere; `true` re-applies on the next tick. |
| `Toggle()` | `bool` | Flips `SetEnabled` and returns the new state. |
| `IsEnabled()` | `bool` | Current state. |
| `GetInfo()` | `Info` | Snapshot, see above. |
| `LastError()` | `const wchar_t*` | Human-readable reason for the last failure, empty when everything is fine. |

`Start()` fails only for real reasons: the target pid is gone, the caller is
not elevated while `capture_hook` is on, or the target is protected. `LastError()`
says which.

The worker thread survives target restarts. If `target` is a name, it keeps
matching every tick: close the game, reopen it, and the new pid gets the payload
without another `Start()` call. If `target` is a pid and the process dies, the
session is pruned and nothing is re-injected — call `Start()` again after you
have the new pid.

---

## Examples

### Self

The normal cheat/overlay case: the module that owns the window calls `Start()`.

```cpp
#include "nvsp.hpp"

int WINAPI wWinMain(...) {
    // create your overlay window first
    if (!nvsp::Start()) {
        OutputDebugStringW(nvsp::LastError());
    }

    // message loop...
    nvsp::Stop();
    return 0;
}
```

### Another process by name

```cpp
if (!nvsp::Start(L"overlay.exe")) {
    // LastError(): "process not found", ...
}
```

The name is matched case-insensitively against `szExeFile`. Any number of
matching processes can exist; all of them get the payload.

### Explicit pid

```cpp
nvsp::Config config;
config.pid = 4242;
config.mode = 2;
if (!nvsp::Start(config)) { /* ... */ }
```

### OBS-only, no admin

```cpp
nvsp::Config config;
config.capture_hook = false;  // no NVIDIA injection, no admin needed
nvsp::Start(config);
```

OBS, Game Bar and every Windows Graphics Capture app honor
`WDA_EXCLUDEFROMCAPTURE` on their own. The NVIDIA hook exists only because
NVIDIA aborts the recording instead of skipping the window.

### Hotkey toggle

```cpp
case WM_HOTKEY:
    if (wparam == 1) nvsp::Toggle();
    break;
```

`Toggle()` returns the new state, so the same call can update a menu checkmark
or a tray icon.

### Shipping a single exe

Nothing else to do. The header carries the image; your linker drops unused
code and keeps the rest. The result is one exe:

```text
your-cheat.exe     ← includes nvsp.hpp, nothing else
```

The header decodes ~174 KB from base64 on the first `Start()` and maps it from
memory into the targets that need it. There is no temp file, no drop, no
side-by-side DLL.

---

## How it works

### The payload half

For every visible top-level window that belongs to the target process, the
library calls:

```cpp
SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE);  // 0x11
```

It remembers every `HWND` it changed, so `Stop()` and `SetEnabled(false)` put
back exactly `WDA_NONE` and nothing else. Windows created after `Start()` are
caught by the next worker tick.

`WDA_EXCLUDEFROMCAPTURE` removes the window from the DWM capture surface but
leaves it visible on the monitor — which is exactly the streamproof property:
you see it, the recording does not.

### The capture half

Mapping the embedded image into an NVIDIA capture process and calling
`NvspHookInstall()` does two things:

1. **Import patch.** Every loaded module that imports
   `USER32!GetWindowDisplayAffinity` gets its IAT entry redirected to a stub
   that returns `WDA_NONE`. NVIDIA's check passes and the recording continues.
2. **DXGI patch.** The `IDXGIOutputDuplication::AcquireNextFrame` vtable slot
   is wrapped so `DXGI_OUTDUPL_FRAME_INFO::ProtectedContentMaskedOut` is
   cleared. Some paths mark the whole frame protected even after the affinity
   check passes; this keeps the frame clean.

Both patches are verified against the actual instruction bytes before writing;
an unknown DXGI build is left untouched instead of being corrupted. The
original protection values are saved and restored on `DllMain(DETACH)`, so
unmapping the image returns the process to its exact previous state.

### The worker thread

One thread per process, created by `Start()`. Every `sync_interval_ms` it:

- re-applies the affinity to new windows of the target;
- re-injects the payload into a restarted target (by name);
- re-injects the hook into restarted NVIDIA processes;
- prunes dead sessions.

It wakes on a stop event, so `Stop()` does not wait a full interval. When the
library is toggled off, it ejects every session exactly once instead of
re-scanning on every tick.

### The embedded image

`include/nvsp.hpp` contains the DLL as one base64 string. `Start()`
decodes it once into a `std::vector<uint8_t>` and every injection maps those
bytes with the embedded PE mapper:

```text
base64 string → DecodeImage() → MapImage(process, bytes) → CallExport(...)
```

No disk read at runtime. The mapper validates the PE, allocates at the preferred
base when possible, copies headers and sections, applies relocations, resolves
imports against the remote module's export table, sets per-section protections,
registers the exception table, runs TLS callbacks and calls the entry point on a
remote thread.

---

## Standalone client

`dist\nvsp\nvsp.exe` is the same feature as a one-file tool
for people who do not want to compile anything:

```text
1. Copy dist\nvsp\ anywhere on the machine that records.
2. Run nvsp.exe — it relaunches itself elevated (it must reach
   NVIDIA's SYSTEM processes).
3. Edit nvsp.ini next to the exe:

       [nvsp]
       targets=overlay.exe;another_overlay.exe
       mode=2

   One name per target, separated by `;`, `,` or spaces.
4. Press F2 to toggle. ON = windows excluded and NVIDIA patched. OFF =
   everything restored. The tray tooltip shows the state.
```

Tray: double-click toggles, right-click gives Re-sync now / Open config / Exit.
Config is portable and lives next to the exe; F2 persists `mode` there. The
internal modules are embedded in the exe as resources, so the client is one file
too.

Logs (client only, not the library): `%ProgramData%\nvsp\nvsp.log`,
`caphook.log`, `payload.log`.

---

## Requirements

| | |
| --- | --- |
| OS | Windows 10 2004 (build 19041) or newer, Windows 11 |
| Architecture | x64 only |
| Compiler | MSVC 2022 / v143, C++17 (`/std:c++17`) |
| CRT | any — the header has no CRT link requirement of its own |
| Privileges | administrator while `capture_hook` is on; none for OBS-only use |
| Runtime files | none — the image is inside the header |

Windows 10 2004 is the floor because `WDA_EXCLUDEFROMCAPTURE` was introduced
there. On older builds the call fails and `LastError()` reports it.

Note: the header is ~280 KB of source, mostly the base64 image. That is the
price of shipping one file; compile time grows by roughly a second, nothing
more.

---

## Troubleshooting

| symptom | cause | fix |
| --- | --- | --- |
| `Start()` returns false, "process not found" | target image is not running and `pid` was used | start the target first, or use `target` (name) so it binds when the process appears |
| `Start()` returns false, "administrator rights" | `capture_hook = true` and the caller is not elevated | run the caller elevated, or set `capture_hook = false` |
| `capture_processes > 0`, `capture_hooked == 0` | not elevated, or NVIDIA runs at a higher integrity | run the caller elevated |
| window still visible in OBS | wrong window/process — `GetInfo().windows` is `0` | the target has no visible top-level window yet; wait one tick or create the window before `Start()` |
| NVIDIA still aborts the recording | `capture_hook = false`, or NVIDIA restarted after `Start()` and the worker has not re-injected yet | keep `capture_hook = true`, raise the process as admin, wait up to `sync_interval_ms` |
| recording is black instead of missing | `mode = 1` (`WDA_MONITOR`) | use `mode = 2` |
| affinity did not restore after crash | process died while the payload was active | DWM clears affinity when the owning process exits; nothing to clean |

`GetInfo()` is the first thing to print when something looks wrong: it tells
you which half is live, in how many processes, and how many windows are
currently marked.

---

## Build from source

Requirements: Visual Studio 2022 with the "Desktop development with C++"
workload and the Windows 10/11 SDK. No other tooling.

```powershell
build.cmd Release
```

or, from a Developer Command Prompt:

```powershell
msbuild nvsp.sln /p:Configuration=Release /p:Platform=x64 /m
```

Artifacts:

```text
bin\x64\Release\nvsp.dll          the image (build input, not shipped)
bin\x64\Release\nvsp-embed.exe    the header generator
bin\x64\Release\nvsp.exe          standalone client
include\nvsp.hpp                  the library — one file, nothing else
dist\lib\nvsp.hpp                 the same header, drop folder for releases
dist\nvsp\nvsp.exe                standalone release
```

`build.cmd` compiles the solution, then runs the generator, so the header always
matches the DLL that was just built. Rebuilding on the same machine with
unchanged sources produces the same header; a different toolchain or checkout
path can produce a different image, and the header follows it. The generated
header is committed; rebuild and commit it whenever the DLL sources change.

---

## Regenerating the header

`include/nvsp.hpp` is generated from three inputs:

| input | what it is |
| --- | --- |
| `include/nvsp/manual_map.hpp` | the header-only PE mapper |
| `src/library/header_body.hpp` | readable API + implementation body, with placeholders |
| `bin\x64\Release\nvsp.dll` | the image that gets embedded |

`build.cmd` runs this automatically, but it can be invoked by hand:

```powershell
bin\x64\Release\nvsp-embed.exe .
```

The generator splices the mapper and the base64 image into the body, writes
`include\nvsp.hpp`, then creates `dist\lib\` and writes the same file there.
Edit `header_body.hpp`, never the generated header.

---

## Repository layout

```text
Directory.Build.props              shared MSVC settings (imported automatically)
nvsp.sln                           VS2022 solution (x64 Debug/Release)
build.cmd                          build entry point (solution + header)

include\nvsp.hpp                   the single-file library (generated, committed)
include\nvsp\manual_map.hpp        header-only PE mapper
include\nvsp\process.hpp           process helpers
include\nvsp\nvidia.hpp            NVIDIA process names

src\library\header_body.hpp        readable source of the generated header
src\library\nvsp_lib.cpp           DLL entry point + NVSP exports
src\library\nvsp.vcxproj           image project → nvsp.dll

src\generator\main.cpp             header generator (mapper + image → header)
src\generator\nvsp-embed.vcxproj

src\client\main.cpp                standalone client (tray, F2, sync)
src\client\cursor_overlay.hpp      cursor companion for recordings
src\loader\main.cpp                nvsp-loader CLI (debug tool)

hook\caphook.cpp                   capture hook (affinity IAT + DXGI patch)
payload\streamproof.cpp            window-affinity logic
payload\dllmain.cpp                payload entry point

tests\host_app\main.cpp            disposable target for tests
tests\dxgi_probe, tests\frame_grab capture probes
```

The internal module names `nvsp_caphook.dll` and `nvsp_payload.dll` are kept
because the standalone client builds from the same sources; the public surface
is entirely `nvsp`.

---

## Limitations

- x64 only.
- Windows 10 2004+.
- The capture half patches system processes; it needs administrator rights and
  re-injects if NVIDIA restarts its containers (the worker handles that).
- 32-bit targets are not supported by the mapper.
- Protected Process Light targets cannot be opened, mapped or patched.
- `__declspec(thread)` inside the mapped DLL is not supported: a manually
  mapped module never receives a TLS slot from the loader.
- Not a kernel driver. Anything that captures at the kernel/GPU level (some
  anti-cheat screenshot paths, DXGI Desktop Duplication done by a driver) is
  outside what user-mode affinity can influence.

---

## Name

**NVSP** — NVIDIA stream proof. The name is the product: the window is excluded
from the capture surface, and NVIDIA's capture stack is told the window was
never protected, so the recording keeps running instead of aborting.

The public surface is entirely `nvsp`: `namespace nvsp`, `nvsp.hpp`,
`nvsp.exe`, `nvsp.ini`.

---

## License

MIT. See `LICENSE`.
