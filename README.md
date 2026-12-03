# Splinter Cell: Pandora Tomorrow (PC) online revival server- GROK and Claude helped with this

Work in progress: a community GS (Ubisoft Game Service) server for the PC online
multiplayer of **Splinter Cell: Pandora Tomorrow** (game id `PANDORAPC2`), aimed at the
[Enhanced SCPT Versus](https://github.com/Joshhhuaaa/EnhancedSCPTVersus) mod (v1.4).

## Status

Working on a single PC over LAN: login, CD key check, lobby list, creating and joining a
room, starting a match, playing a map and returning to the lobby.

Not done yet:
- Testing with a second player
- Ladder and stats (ladder requests currently answer "failed")
- Internet play (room info carries the LAN address; the UDP relay isn't used for PT yet)
- `DISCONNECTFRIENDS` is unhandled (harmless warning on quit)

## What is different from ubi-gs-go

This is a fork of ubi-gs-go with Pandora Tomorrow changes. The full list is in
[`docs/PT-CHANGES-vs-ubi-gs-go.diff`](docs/PT-CHANGES-vs-ubi-gs-go.diff). In short:
- Replies to the MOTD request (type 222) with the two-string list the PC game requires.
  Without it the game never sends its CD key request and hangs on "Checking CD Key".
- Pushes the lobby list (`GROUP_INFO`) right after the lobby login reply.
- Treats Pandora Tomorrow room info as opaque data (it isn't Heroes V's format) and maps
  room id 0, which PT uses after the match starts, to the player's current room.
- Key exchange step 2 sends no reply unless `UBIGS_KE2_REPLY=1`.

## Patch your game (needed)

The game gives the ubi.com connection only 10 seconds from opening the login screen, so the
first login fails with "Could not access Ubi.com service" before you finish typing. The script
in `game-patches` raises that to 120 seconds (a 3-byte change, nothing else is touched):

1. Install [Python](https://www.python.org/downloads/).
2. Drag `System\shadowstrike_static_retail.exe` from your Enhanced SCPT Versus 1.4 folder onto
   `game-patches\patch_game.bat`. It saves the untouched exe as `shadowstrike_static_retail.exe.orig`.
3. `restore_original.bat` (drag the exe onto it) puts the original back.

`python patch_game.py <exe> --motd` also applies an optional MOTD patch, only needed with older
servers that answer the MOTD request without text.

## Build and run (Windows)

1. Install [Go](https://go.dev/dl/) (1.25 or newer). Run `build.bat`.
2. Edit `start-pt.bat` and set your LAN IP, then run it (administrator, port 80 is needed).
3. On the game PC, point `gsconnect.ubisoft.com` and `gconnect.ubi.com` at the server IP
   in the hosts file.
4. Start the game, use the ubi.com online login. Any username and password works; the first
   login creates the account.

`tools/cdkey_ping` is a standalone UDP CD key tester. It uses `blowfish.py`, `data.py` and
`utils.py` from the original [ubi-gs](https://github.com/michal-kapala/ubi-gs).

## Logs

Each run writes two files into a `logs` folder next to the exe: `<date>_<time>-full.log` has every
message the game and server exchange (passwords and key data left out), whatever the console
shows, and `<date>_<time>-events.log` has just connections, logins and lobby events. Change the
folder with `--log-dir` (or `UBIGS_LOG_DIR`), or use `--log-dir off`. When you report a problem,
send the `-full.log`.

## Credits

This project stands on other people's work:

- **[Josh (Joshhhuaaa)](https://github.com/Joshhhuaaa)**: the
  [Enhanced SCPT Versus](https://github.com/Joshhhuaaa/EnhancedSCPTVersus) mod that makes
  the PC game playable again. This repository contains none of the mod or game files.
- **[Mimak (michal-kapala)](https://github.com/michal-kapala/ubi-gs)**: the original
  `ubi-gs` Ubisoft GS emulator and the protocol research behind everything here.
- **[DigitalCyberSoft](https://github.com/DigitalCyberSoft/ubi-gs-go)**: the Go rewrite
  (`ubi-gs-go`) this fork is based on.

Licensed under the MIT license (see `LICENSE`); the original copyright notices are kept.
Splinter Cell and Pandora Tomorrow are trademarks of Ubisoft. This project is not affiliated
with or endorsed by Ubisoft. You need your own copy of the game.
