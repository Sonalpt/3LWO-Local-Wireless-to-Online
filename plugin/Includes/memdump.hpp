// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sonalpt - 3LWO (Local Wireless to Online)

#pragma once
#include <3ds.h>

namespace LWO {
namespace MemDump {

// Walk the game process' address space over [start, end) with svcQueryMemory and
// write every mapped, readable region to the SD card. Always writes a small map
// file listing what was found (base/size/perm/state), even for regions skipped
// because of the size caps.
//
// Intended use: capture the netplay CRO (loaded around 0x07000000) while the game
// sits in the local-wireless lobby, so its scan-result consumer — and the host-path
// crash site at 0x07025038 — can be disassembled on the PC.
//
// Returns the number of regions successfully written; sets *outErr to the last
// error encountered (0 on success).
u32 DumpRange(u32 start, u32 end, const char *tag, u32 *outErr);

// Convenience: dump the CRO area (0x07000000 - 0x08000000).
u32 DumpCROs(u32 *outErr);

// Diagnostics for the OSD.
extern volatile u32 g_dumpRuns;     // times a dump has been triggered
extern volatile u32 g_dumpRegions;  // regions written by the last run
extern volatile u32 g_dumpBytes;    // bytes written by the last run (KB)
extern volatile u32 g_dumpErr;      // last error (0 = ok)

} // namespace MemDump
} // namespace LWO
