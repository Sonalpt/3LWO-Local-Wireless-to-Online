# 3LWO (Local Wireless to Online) - Homebrew & Plugin

3LWO lets Nintendo 3DS games that only have **local wireless** multiplayer be played
**over the internet**. The game still believes it is talking to consoles next to it: the
local-wireless calls it makes are answered by 3LWO, and the traffic goes through an online
relay instead of the radio.

Supported games (EUR versions):

- **Mario Party: Star Rush**: 2 to 4 players.
- **New Super Mario Bros. 2**: 2 players, and up to 4 with 3LWO's 4-player mod (two new
  characters, Pink and Yellow Mario).

This repository holds the **client-side code that runs on the 3DS**:

| Folder | What it is |
|---|---|
| `plugin/` | The Luma3DS game plugin (`.3gx`, built with CTRPluginFramework). It hooks the game's local-wireless (UDS) calls and emulates a local session: hosting and scanning become creating and listing online rooms. It also holds the per-game work, such as the NSMB2 4-player patches. |
| `launcher/` | The `3lwo_launcher` homebrew (`.3dsx`). It asks which server to use (Europe or North America), writes it to `sd:/3lwo_relay.txt`, and starts 3LWO's network module. |

Not in this repository: the relay server, the network sysmodule, and anything from the
games. You need your own copy of a supported game to play.

## Playing

You don't need to build anything to play: downloads, setup tutorials and the community
are on **[dingplay.net](https://dingplay.net)** and in the Dingplay app (iOS and Android).
Questions and bug reports: the Dingplay worldwide chat, or *remsB* on Dingplay.

You need a 3DS with Luma3DS custom firmware and its plugin loader enabled.

## Building

Both parts build with [devkitPro](https://devkitpro.org/wiki/Getting_Started) (`3ds-dev`).

**Plugin.** The simplest way is the CTRPluginFramework build image:

```sh
cd plugin
docker run --rm -v "$PWD":/work -w /work pablomk7/libctrpf:0.7.4 make
```

You can also run `make` directly if libctrpf is installed in `$DEVKITPRO/libctrpf`.
This gives `plugin/3lwo.3gx`. Built from this repository, it is byte-for-byte identical
to the NSMB2 plugin in the 2.2 / 2.3 release (SHA-1 `00ea85e4…`). The Star Rush plugin in
the release is an earlier build of the same plugin.

**Launcher:**

```sh
cd launcher
make
```

This gives `launcher/3lwo_launcher.3dsx`.

devkitPro's `make` does not handle spaces in the folder path, so clone this repository
somewhere without spaces.

## License

[MIT](LICENSE.txt), Copyright (c) 2026 Sonalpt.

Third-party files keep their own licenses:

- `plugin/Includes/csvc.h`, `launcher/include/csvc.h` and `launcher/source/csvc.s` come from
  [Luma3DS](https://github.com/LumaTeam/Luma3DS) (via [PKSM](https://github.com/FlagBrew/PKSM)),
  under the zlib-style license in their headers.
- `launcher/source/launch.c` is based on [libctru](https://github.com/devkitPro/libctru) (zlib).
- The plugin links against [CTRPluginFramework](https://gitlab.com/thepixellizeross/ctrpluginframework)
  (libctrpf) and [libctru](https://github.com/devkitPro/libctru), each under its own license.

The relay server and the network sysmodule are not part of this repository.
