# nvsp documentation

Everything about the library, the standalone client and the build.

## contents

- [overview](#overview)
- [requirements](#requirements)
- [quick start](#quick-start)
- [api](#api)
  - [config](#config)
  - [info](#info)
  - [functions](#functions)
- [examples](#examples)
- [how it works](#how-it-works)
- [standalone client](#standalone-client)
- [build from source](#build-from-source)
- [regenerating the header](#regenerating-the-header)
- [repository layout](#repository-layout)
- [troubleshooting](#troubleshooting)
- [limitations](#limitations)
- [license](#license)

---

## overview

There are two independent walls between a window and a clean recording.

**1. The window itself.** Since Windows 10 2004 a process can mark its own
window with `WDA_EXCLUDEFROMCAPTURE` (`0x11`). DWM then removes that window from
every desktop-capture surface. OBS and Game Bar honor this by themselves, no
extra software needed.

**2. The capturer.** NVIDIA's stack does not simply skip the window: it picks a
frame source and refuses to start when Windows reports an excluded window. The
DXGI Desktop Duplication source additionally marks frames with
`ProtectedContentMaskedOut`, which the recorder treats as DRM. Both run inside
NVIDIA's processes (`nvcontainer.exe`, `NVIDIA Overlay.exe`,
`nvsphelper64.exe`), which run as SYSTEM, so the window cannot fix it from the
outside.

nvsp covers both halves from the same embedded image: the payload half marks
windows, the capture half pins the capture session to DXGI Desktop Duplication
and clears the "protected content" flag. Windows Graphics Capture is not
touched.

```text
  your process                        NVIDIA processes
  ────────────                        ────────────────
  nvsp.hpp                            embedded image
    Start()             map              NvspHookInstall()
      payload half  ──────────────►      provider → DXGI DDA
      capture half  ──────────────►      DXGI protected flag → 0
```

The header embeds a manual mapper too, so the image never needs `LoadLibrary`,
a file on disk in the target, or an entry in the target's module list.

---

## requirements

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

The header is ~280 KB of source, mostly the base64 image. That is the price of
shipping one file; compile time grows by roughly a second, nothing more.

---

## quick start

Copy `include/nvsp.hpp` into your project, add the include path, then:

```cpp
#include "nvsp.hpp"

nvsp::Start();   // this process
// ...
nvsp::Stop();
```

Compile, and your exe is self-contained.

---

## api

Everything lives in `namespace nvsp`.

### config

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
| `capture_hook` | Map the embedded image into NVIDIA's capture processes, pin them to DXGI Desktop Duplication and clear the protected-frame flag. Requires administrator rights. Set to `false` when only OBS records. |
| `sync_interval_ms` | How often the worker thread re-applies the affinity, injects into newly started targets and re-injects the hook into restarted NVIDIA processes. `2000` is a good default. |

`Start()` is idempotent and thread-safe: calling it twice, or from two threads
at once, creates exactly one worker.

### info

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

### functions

| function | returns | notes |
| --- | --- | --- |
| `Start(const wchar_t* target = nullptr)` | `bool` | Convenience overload: image name, or nothing for self. |
| `Start(const Config&)` | `bool` | Full control. |
| `Stop()` | `void` | Restores every touched window, unmaps every injected image, joins the worker, releases the decoded image. Safe to call twice. |
| `SetEnabled(bool)` | `bool` | Runtime on/off, applied synchronously to the window half: the window is restored or excluded before the call returns. The injected sessions stay mapped and are switched in place, so toggling costs one frame, not a re-injection. |
| `Toggle()` | `bool` | Flips `SetEnabled` and returns the new state. |
| `IsEnabled()` | `bool` | Current state. |
| `GetInfo()` | `Info` | Snapshot, see above. |
| `LastError()` | `const wchar_t*` | Human-readable reason for the last failure, empty when everything is fine. |

`Start()` fails only for real reasons: the target pid is gone, the caller is
not elevated while `capture_hook` is on, or the target is protected.
`LastError()` says which.

The worker thread survives target restarts. If `target` is a name, it keeps
matching every tick: close the game, reopen it, and the new pid gets the payload
without another `Start()` call. If `target` is a pid and the process dies, the
session is pruned and nothing is re-injected — call `Start()` again after you
have the new pid.

---

## examples

### self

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

### another process by name

```cpp
if (!nvsp::Start(L"overlay.exe")) {
    // LastError(): "process not found", ...
}
```

The name is matched case-insensitively against `szExeFile`. Any number of
matching processes can exist; all of them get the payload.

### explicit pid

```cpp
nvsp::Config config;
config.pid = 4242;
config.mode = 2;
if (!nvsp::Start(config)) { /* ... */ }
```

### obs-only, no admin

```cpp
nvsp::Config config;
config.capture_hook = false;  // no NVIDIA injection, no admin needed
nvsp::Start(config);
```

OBS, Game Bar and the Windows capture APIs honor `WDA_EXCLUDEFROMCAPTURE` on
their own. The NVIDIA hook exists only because NVIDIA aborts the recording
instead of skipping the window.

### hotkey toggle

```cpp
case WM_HOTKEY:
    if (wparam == 1) nvsp::Toggle();
    break;
```

`Toggle()` returns the new state, so the same call can update a menu checkmark
or a tray icon.

### shipping a single exe

Nothing else to do. The header carries the image; your linker drops unused
code and keeps the rest:

```text
your-cheat.exe     ← includes nvsp.hpp, nothing else
```

The header decodes ~170 KB from base64 on the first `Start()` and maps it from
memory into the targets that need it. There is no temp file, no drop, no
side-by-side DLL.

---

## how it works

### the payload half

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

### the capture half

Mapping the embedded image into an NVIDIA capture process and calling
`NvspHookInstall()` keeps the session on the DXGI route and makes that route
tolerate an excluded window:

1. **Provider pin.** `capcore64!CVideoCapture::CreateVideoCaptureInstance` is
   wrapped and always receives `2` (DXGI Desktop Duplication). NvFBC and WGC
   requests are rewritten, so the recorder never runs on a source this module
   does not adjust.
2. **DXGI patch.** The `IDXGIOutputDuplication::AcquireNextFrame` vtable slot
   is wrapped so `DXGI_OUTDUPL_FRAME_INFO::ProtectedContentMaskedOut` is
   cleared before the engine reads it.

The DXGI patch is verified against the actual instruction bytes before writing;
an unknown DXGI build is left untouched instead of being corrupted. The
original vtable entry is restored on `DllMain(DETACH)`, so unmapping the image
returns the process to its exact previous state. Windows Graphics Capture is
left alone: a WGC capture keeps whatever Windows tells it.

### the worker thread

One thread per process, created by `Start()`. Every `sync_interval_ms` it:

- re-applies the affinity to new windows of the target;
- re-injects the payload into a restarted target (by name);
- re-injects the hook into restarted NVIDIA processes;
- prunes dead sessions.

It wakes on a stop event, so `Stop()` does not wait a full interval. A toggle
is handled without unmapping anything: `SetEnabled(false)` restores the windows
on the calling thread and tells every mapped session to stand down in place;
`SetEnabled(true)` switches them back on. Enabling and disabling therefore cost
one frame, not a re-injection.

### the embedded image

`include/nvsp.hpp` contains the DLL as one base64 string. `Start()` decodes it
once into a `std::vector<uint8_t>` and every injection maps those bytes with the
embedded PE mapper:

```text
base64 string → DecodeImage() → MapImage(process, bytes) → CallExport(...)
```

No disk read at runtime. The mapper validates the PE, allocates at the preferred
base when possible, copies headers and sections, applies relocations, resolves
imports against the remote module's export table, sets per-section protections,
registers the exception table, runs TLS callbacks and calls the entry point on a
remote thread.

---

## standalone client

`dist\nvsp\nvsp.exe` is the same feature as a one-file tool for people who do
not want to compile anything:

```text
1. Copy dist\nvsp\ anywhere on the machine that records.
2. Run nvsp.exe — the manifest asks for administrator rights (it must reach
   NVIDIA's SYSTEM processes). It has no window, no tray icon and no hotkey.
3. Edit nvsp.ini next to the exe:

       [nvsp]
       targets=overlay.exe;another_overlay.exe
       mode=2

   One name per target, separated by ';', ',' or spaces. An empty list still
   patches NVIDIA's capture stack, it just has no payload target.
4. Restart nvsp.exe after editing. It keeps syncing in the background until
   the process ends (Task Manager) or the machine restarts.
```

Config is portable and lives next to the exe; `mode` is 0 = off, 1 = black box,
2 = fully invisible. The internal modules are embedded in the exe as resources,
so the client is one file too. Cursor: desktop duplication never records the
hardware cursor, so the capture hook blends the current pointer bitmap straight
into the duplicated frame before the encoder reads it. Nothing is drawn on
screen — no companion window, no trail, no flicker — and the pointer stays
visible whether the target window is focused or not.

Logs (client only, not the library): `%ProgramData%\nvsp\nvsp.log`,
`caphook.log`, `payload.log`.

---

## build from source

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
matches the DLL that was just built. Because the image is embedded byte for
byte, a build on a different checkout path can produce a different header; the
generated file is committed, and committing it after a build is expected.
Rebuild and commit it whenever the DLL sources change.

---

## regenerating the header

`include/nvsp.hpp` is generated from three inputs:

| input | what it is |
| --- | --- |
| `include\nvsp\manual_map.hpp` | the header-only PE mapper |
| `src\library\header_body.hpp` | readable API + implementation body, with placeholders |
| `bin\x64\Release\nvsp.dll` | the image that gets embedded |

`build.cmd` runs this automatically, but it can be invoked by hand:

```powershell
bin\x64\Release\nvsp-embed.exe .
```

The generator splices the mapper and the base64 image into the body, writes
`include\nvsp.hpp`, then creates `dist\lib\` and writes the same file there.
Edit `header_body.hpp`, never the generated header.

---

## repository layout

```text
Directory.Build.props              shared MSVC settings (imported automatically)
Directory.Build.targets            release link settings
nvsp.sln                           VS2022 solution (x64 Debug/Release)
build.cmd                          build entry point (solution + header)

include\nvsp.hpp                   the single-file library (generated, committed)
include\nvsp\manual_map.hpp        header-only PE mapper
include\nvsp\process.hpp           process helpers
include\nvsp\nvidia.hpp            NVIDIA process names

src\library\header_body.hpp        readable source of the generated header
src\library\nvsp_lib.cpp           DLL entry point + nvsp exports
src\library\nvsp.vcxproj           image project → nvsp.dll

src\generator\main.cpp             header generator (mapper + image → header)
src\generator\nvsp-embed.vcxproj

src\client\main.cpp                standalone client (headless sync)

hook\caphook.cpp                   capture hook (DXGI provider, frame flag,
                                   cursor compositing)
payload\streamproof.cpp            window-affinity logic
payload\dllmain.cpp                payload entry point
```

The internal module names `nvsp_caphook.dll` and `nvsp_payload.dll` are kept
because the standalone client builds from the same sources; the public surface
is entirely `nvsp`.

---

## troubleshooting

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

## limitations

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

## license

MIT. See `LICENSE`.
