// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sonalpt - 3LWO (Local Wireless to Online)

#pragma once
#include <3ds.h>

// Plugin-side transport to the "3lwo:bridge" sysmodule service.
//
// The in-game plugin has no soc:U, so it cannot open sockets itself. Instead it
// drives the sysmodule (which DOES have soc:U) as a byte-pipe to the relay server,
// over a custom IPC service. All LDS3 protocol framing stays in relay_client; this
// layer only moves raw bytes.
//
// IPC commands mirror sysmodule/source/main.c:
//   CONNECT / SEND / RECV / DISCONNECT / STATUS.

namespace LWO {
namespace Bridge {
extern volatile u32 g_connectFlags;   // extra BR_CONNECT flags (bit1 = low-latency mode)

// Acquire the "3lwo:bridge" service handle (idempotent). Returns false if the
// sysmodule isn't registered (service not found).
bool Open();
void Close();
bool IsOpen();

// Open the sysmodule's persistent socket to the relay server. host is a dotted
// IPv4 string. Returns 0 on success, negative on failure.
// useTls wraps the socket in TLS inside the sysmodule (ssl:C, pinning sd:/3lwo_ca.der).
// outTlsOn/outTlsErr report what actually happened: a failed handshake returns an error
// rather than silently continuing in plaintext.
Result Connect(const char *host, u16 port, bool useTls = false,
               bool *outTlsOn = nullptr, u32 *outTlsErr = nullptr);

// Push up to len bytes to the relay socket. Returns bytes accepted (>0), 0 if the
// pipe is momentarily full, or <0 on error. Caller loops for full delivery.
int Send(const void *buf, int len);

// Non-blocking read of up to maxlen bytes from the relay socket. Returns bytes
// read (0 if none ready), or <0 on socket error / peer close.
int Recv(void *buf, int maxlen);

// Close the sysmodule's relay socket (keeps the bridge service handle open).
void Disconnect();

// 1 if the sysmodule reports an open relay socket, 0 if not, <0 on IPC error.
int Status();

// Loopback self-test: send an 8-byte known pattern via BR_TEST (echoed by the
// sysmodule with no socket involved) and return the two round-tripped words in
// *outLo/*outHi. Returns true if they match the sent pattern — i.e. the inline
// IPC byte transfer is clean. Pinpoints whether corruption is in IPC or sockets.
bool SelfTest(u32 *outLo, u32 *outHi);

// Max inline payload per Send/Recv IPC (matches BR_CHUNK in the sysmodule).
static const int CHUNK = 240;

// DIAG: data words the sysmodule echoed back for the last 8-byte (header) BR_SEND.
extern u32 g_dbgHdrW2;
extern u32 g_dbgHdrW3;

} // namespace Bridge
} // namespace LWO
