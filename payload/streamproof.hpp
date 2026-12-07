#pragma once

namespace streamproof {

// 0 = WDA_NONE, 1 = WDA_MONITOR, 2 = WDA_EXCLUDEFROMCAPTURE
int Apply(int mode);

// Re-applies the mode stored in %ProgramData%\nvsp\config.ini. Default is 2.
void StartFromConfig();

// Restores WDA_NONE on every window this module changed.
void Stop();

}  // namespace streamproof
