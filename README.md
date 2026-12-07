# nvsp

**Streamproof capture exclusion for Windows x64. One header, zero runtime files.**

nvsp makes a window invisible to desktop capture while it stays fully visible on
the physical screen. It works with OBS, Xbox Game Bar, DXGI Desktop Duplication
and NVIDIA's stack (ShadowPlay / Instant Replay / Overlay), including the case
where NVIDIA refuses to record because a protected window is on screen. The
NVIDIA hook stays on the DXGI route; Windows Graphics Capture is not touched.

The library is a single file: `include/nvsp.hpp`. The DLL that does the work is
embedded in the header as base64 and mapped straight from memory, so your build
produces one exe and nothing else. No ini, no loader, no tray, no loose DLL.

## quick start

Copy `include/nvsp.hpp` into your project, add the include path, then:

```cpp
#include "nvsp.hpp"

nvsp::Start();   // this process
// ...
nvsp::Stop();
```

That is the whole integration. Compile, and your exe is self-contained.

## documentation

API, examples, how it works, the standalone client and the build:

**[DOCUMENTATION.md](DOCUMENTATION.md)**

## license

MIT. See `LICENSE`.
