// 3DS-LWO sysmodule launcher.
// 1. Asks which relay server to use (Europe / North America), last choice
//    preselected, and writes it into sd:/3lwo_relay.txt - the plugins read that
//    file when the game starts, so the choice applies to the next game launched.
// 2. Steals pm:app and asks PM to launch our interception sysmodule by title ID.
// Run from the Homebrew Launcher, after every reboot.

#include <3ds.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "csvc.h"
#include "launch.h"

#define TITLE_ID 0x0004013000334C02ULL

#ifndef RELAY_FILE /* a PC test points it elsewhere */
#define RELAY_FILE   "sdmc:/3lwo_relay.txt"
#endif
#define DEFAULT_PORT 27200

typedef struct {
    const char* name;
    const char* host;
} Server;

static const Server SERVERS[] = {
    { "Europe (Paris)",          "199.247.12.221" },
    { "North America (Dallas)",  "107.191.45.162" },
};
#define N_SERVERS (int)(sizeof(SERVERS) / sizeof(SERVERS[0]))

// The relay file, as lines. The address is the first line that is neither blank
// nor a '#' comment ("host" or "host:port"); everything else is kept as it is.
#define MAX_LINES 64
#define LINE_LEN  160
static char s_lines[MAX_LINES][LINE_LEN];
static int  s_nLines, s_addrLine = -1;
static char s_host[64];
static int  s_port = DEFAULT_PORT;

static void readRelayFile(void)
{
    FILE* f = fopen(RELAY_FILE, "r");
    if (!f) return;
    while (s_nLines < MAX_LINES && fgets(s_lines[s_nLines], LINE_LEN, f)) {
        char* l = s_lines[s_nLines];
        l[strcspn(l, "\r\n")] = 0;
        if (s_addrLine < 0) {
            const char* p = l;
            while (*p == ' ' || *p == '\t') p++;
            if (*p && *p != '#' && strncmp(p, "tls=", 4) != 0) {
                s_addrLine = s_nLines;
                snprintf(s_host, sizeof(s_host), "%s", p);
                char* colon = strchr(s_host, ':');
                if (colon) {
                    *colon = 0;
                    s_port = atoi(colon + 1);
                    if (s_port <= 0 || s_port > 65535) s_port = DEFAULT_PORT;
                }
                char* sp = strpbrk(s_host, " \t");
                if (sp) *sp = 0;
            }
        }
        s_nLines++;
    }
    fclose(f);
}

// Rewrites the file with `host` (keeping the port, tls= and every other line).
static int writeRelayFile(const char* host)
{
    char addr[LINE_LEN];
    snprintf(addr, sizeof(addr), "%s:%d", host, s_port);
    FILE* f = fopen(RELAY_FILE, "w");
    if (!f) return -1;
    if (s_addrLine < 0) {
        // No file (or no address in it): a complete default file.
        fprintf(f, "%s\ntls=0\n\n", addr);
        fprintf(f, "# 3DS-LWO relay endpoint, written by 3lwo_launcher (server menu).\n");
        fprintf(f, "# Keep the address and tls= on the FIRST two lines.\n");
        for (int i = 0; i < s_nLines; i++) fprintf(f, "%s\n", s_lines[i]);
    } else {
        for (int i = 0; i < s_nLines; i++) fprintf(f, "%s\n", i == s_addrLine ? addr : s_lines[i]);
    }
    fclose(f);
    return 0;
}

// Up/Down + A. Returns the chosen host, or NULL to keep the file as it is.
static const char* chooseServer(void)
{
    int custom = s_host[0] != 0;
    int sel = 0;
    for (int i = 0; i < N_SERVERS; i++)
        if (!strcmp(s_host, SERVERS[i].host)) { sel = i; custom = 0; }
    if (custom) sel = N_SERVERS; // a custom address stays selected by default
    const int n = N_SERVERS + custom;

    for (int redraw = 1;;) {
        if (redraw) {
            consoleClear();
            printf("=== 3DS-LWO launcher ===\n\n");
            printf("Which online server?\n\n");
            for (int i = 0; i < N_SERVERS; i++)
                printf("  %s %s\n", i == sel ? ">" : " ", SERVERS[i].name);
            if (custom) printf("  %s Custom: %s\n", sel == N_SERVERS ? ">" : " ", s_host);
            printf("\nPick the one closest to you.\n");
            printf("Players only see the lobbies of\n");
            printf("the server they are on.\n\n");
            printf("Up/Down: choose   A: confirm\n");
            redraw = 0;
        }
        if (!aptMainLoop()) return NULL;
        hidScanInput();
        u32 k = hidKeysDown();
        if (k & KEY_DUP) { sel = (sel + n - 1) % n; redraw = 1; }
        if (k & KEY_DDOWN) { sel = (sel + 1) % n; redraw = 1; }
        if (k & KEY_A) return sel < N_SERVERS ? SERVERS[sel].host : NULL;
        gspWaitForVBlank();
    }
}

static const char* serverName(const char* host)
{
    for (int i = 0; i < N_SERVERS; i++)
        if (!strcmp(host, SERVERS[i].host)) return SERVERS[i].name;
    return host;
}

int main(void) {
    gfxInitDefault();
    consoleInit(GFX_TOP, NULL);

    readRelayFile();
    const char* host = chooseServer();
    consoleClear();
    printf("=== 3DS-LWO launcher ===\n\n");
    if (host) {
        if (writeRelayFile(host) == 0) {
            snprintf(s_host, sizeof(s_host), "%s", host);
        } else {
            printf("Could not write 3lwo_relay.txt!\n");
        }
    }
    printf("Server: %s\n\n", s_host[0] ? serverName(s_host) : "(none set)");

    Handle pmHandle = 0;
    Result rc = svcControlService(SERVICEOP_STEAL_CLIENT_SESSION, &pmHandle, "pm:app");
    printf("steal pm:app   : 0x%08lX\n", rc);

    if (R_SUCCEEDED(rc)) {
        FS_ProgramInfo programInfo = {
            .programId = TITLE_ID,
            .mediaType = MEDIATYPE_NAND,
        };
        rc = _PMAPP_LaunchTitle(pmHandle, &programInfo, PMLAUNCHFLAG_LOAD_DEPENDENCIES);
        printf("LaunchTitle    : 0x%08lX\n", rc);
        printf("  titleId 0x%016llX\n\n", (unsigned long long)TITLE_ID);

        if (R_SUCCEEDED(rc)) {
            printf("Sysmodule launched!\n");
            printf("You can start the game now.\n");
        } else {
            printf("Launch FAILED. Check:\n");
            printf(" - %016llX.cxi in\n   sd:/luma/sysmodules/\n",
                   (unsigned long long)TITLE_ID);
            printf(" - Luma: 'Enable loading external\n   FIRMs and modules' = ON\n");
            printf(" - rebooted after enabling\n");
        }
    }

    printf("\nPress START to exit.\n");
    while (aptMainLoop()) {
        hidScanInput();
        if (hidKeysDown() & KEY_START) break;
        gspWaitForVBlank();
        gfxSwapBuffers();
    }

    if (pmHandle) svcCloseHandle(pmHandle);
    gfxExit();
    return 0;
}
