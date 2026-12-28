#pragma once

namespace krysoboy {

// Interactive network capture and analysis. Without the Npcap SDK,
// the function reports that live capture support is unavailable.
void runNetworkAnalysis();

// Synthetic offline benchmark; generated frames are never transmitted.
void runNetworkBenchmark();

} // namespace krysoboy
