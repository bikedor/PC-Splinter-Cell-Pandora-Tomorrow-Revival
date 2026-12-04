# Splinter Cell: Pandora Tomorrow (PC) — online revival server

A community Ubisoft GS (Game Service) server for the PC online multiplayer of
**Splinter Cell: Pandora Tomorrow** (game id `PANDORAPC2`), built for the
[Enhanced SCPT Versus](https://github.com/Joshhhuaaa/EnhancedSCPTVersus) mod (v1.4).

> **This is a fork of [ubi-gs-go](https://github.com/DigitalCyberSoft/ubi-gs-go)** with Pandora Tomorrow–specific changes.
> The full diff is in [`docs/PT-CHANGES-vs-ubi-gs-go.diff`](docs/PT-CHANGES-vs-ubi-gs-go.diff).

---

## What this is

One executable replaces every Ubisoft online service the game needs:

| Service | Protocol | What it does |
|---|---|---|
| `gsconnect.ubisoft.com` | HTTP | Serves `gsinit.php` — the game's first request; returns `servers.ini` with every service address pointing at this server. This is the master server entry point. |
| GS login / lobby | TCP | Login, CD key check, lobby list, create/join rooms, matchmaking, ranking screens. |
| CD key / NAT ping | UDP | Answered by the same process. |

Players only need to add one line to their hosts file. The game discovers every other address (router, CD key, NAT, proxy) from the `servers.ini` this server returns.

**There is no exe hash, version check, or integrity validation.** The handshake is:
1. HTTP `GET /gsinit.php?dp=PANDORAPC2` — the `dp` game id is all the server checks.
2. TCP GS login with username + hashed password + CD key. Any credentials are accepted; the first login creates the account.
3. Optional Blowfish key exchange (PT does not need the step-2 reply; it is off by default).
4. MOTD request (type 222) — PT requires a two-string response or it hangs on "Checking CD Key".

---

## Status

**Working over LAN** (two PCs, same network): login, CD key check, lobby list, create/join a room, start a match, play a map, return to lobby.

**Internet play** — the relay mode (`--relay`) rewrites the host and player addresses in PT's room and player info blobs to relay addresses, so players behind NAT can reach each other. No internet match has been played yet; LAN only is confirmed working.

**Ladder** — the ranking and "my stats" screens are answered, but match results are not recorded yet. Every player shows level 1 and 0 points.

**Kick, ban, and other lobby requests** no game has been seen sending are logged and not answered yet.

---

## What changed from ubi-gs-go

- **MOTD fix** — replies to request type 222 with the two-string list PT requires. Without this the game hangs on "Checking CD Key" and never sends its CD key request.
- **Lobby push** — pushes the lobby list (`GROUP_INFO`) right after the lobby login reply, the way PT expects it.
- **PT room info** (`internal/pt`) — reads PT's 160-byte room info blob, which is different from Heroes V's format:
  - Offset 96: private (LAN) address — 16-byte IP string, big-endian IP u32, big-endian port u16, 2 pad bytes.
  - Offset 120: public (WAN) address — same 24-byte layout.
  - PT's connect code uses the public address unless the public IP equals the client's own and the private IP is on a local subnet; both entries are rewritten together when relaying, so a player on a 192.168.x.x network isn't sent to someone else's LAN host.
- **PT player info** (`internal/pt`) — reads PT's 116-byte player info blob (lobby message 42, `SET_PLAYER_INFO`):
  - Three 24-byte address entries at offsets 44, 68 and 92 — the player's local sockets.
  - With `--relay`, addresses become relay addresses. Without it, room-mates see the real addresses and players outside the room get them cleared.
  - PT re-sends message 42 after `JOIN_ROOM` and before `GAME_CONNECTED`; the server updates accordingly.
- **Room id 0 mapping** — PT sends room id 0 after the match starts; the server maps it to the player's current room.
- **Ladder queries** — answers PT's column-based ladder queries (the reply format matches the Chaos Theory revival server).
- **Key exchange** — step 2 sends no reply unless `UBIGS_KE2_REPLY=1`.
- **Bad sender/receiver frames** — a GS frame whose only fault is an unknown sender or receiver byte is logged (with passwords and key data redacted) and skipped instead of dropping the player.
- **CRLF safety** — `servers.ini` parsing uses CRLF-safe regexes (safe on Windows checkouts).

---

## Modding / other games

The server is not tied to PT's exact binary. The `dp=` game id in the initial HTTP request is the only routing key:
- Any game id that matches `[A-Za-z0-9_]{1,64}` gets a `servers.ini` with all service addresses filled in.
- The GS login protocol is the same regardless of which game is connected.
- The PT-specific room/player info parsing (`internal/pt`) only runs for the 160-byte and 116-byte blob sizes PT sends. A different mod that changes those sizes would need updated parsers, but the login and lobby flows would work as-is.

---

## Patch your game (required)

The vanilla game gives the ubi.com connection only 10 seconds from opening the login screen, so the first login always fails with "Could not access Ubi.com service" before you finish typing. The script in `game-patches` raises that to 120 seconds (a 3-byte change, nothing else is touched).

1. Install [Python](https://www.python.org/downloads/).
2. Drag `System\shadowstrike_static_retail.exe` from your Enhanced SCPT Versus 1.4 folder onto `game-patches\patch_game.bat`. It saves the untouched exe as `shadowstrike_static_retail.exe.orig`.
3. `restore_original.bat` (drag the exe onto it) puts the original file back.

`python patch_game.py <exe> --motd` applies an optional MOTD patch, only needed with older servers that answer the MOTD request without text.

---

## Build and run (Windows)

**Requirements:** [Go](https://go.dev/dl/) 1.25 or newer.

```bat
build.bat
```

Then edit `start-pt.bat`, set `SERVER_IP` to the LAN IP of the server PC (find it with `ipconfig`), and run it as Administrator (port 80 requires it).

```bat
rem start-pt.bat
set SERVER_IP=192.168.1.100
ubi-gs-pt.exe --host %SERVER_IP% --verbose --no-firewall-check
```

**On every player PC**, add one line to `C:\Windows\System32\drivers\etc\hosts`:

```
192.168.1.100  gsconnect.ubisoft.com
```

Replace `192.168.1.100` with your server's IP. That is the only change players need. The game fetches every other service address from the `servers.ini` this server returns.

**No hosts file (recommended for public servers):** instead of the hosts entry, players copy `dinput8.dll` and `server.ini` from `game-patches/server-redirect` into the game's `System` folder and put the server's IP or domain in `server.ini`. No admin rights needed. See `game-patches/server-redirect/README.md`.

**For a server on the internet**, set `--host` to its public IP address instead of a LAN IP.

---

## Running tests

```bat
go test ./... -race
```

The test suite covers the room info and player info parsers, the lobby relay logic, the ladder column queries, and the GS frame handling. All tests pass with the race detector on.

---

## Utility tools

- **`tools/cdkey_ping`** — standalone UDP CD key tester. Uses `blowfish.py`, `data.py` and `utils.py` from the original [ubi-gs](https://github.com/michal-kapala/ubi-gs).

---

## Logs

Each run writes two files to a `logs` folder next to the exe:

| File | Contents |
|---|---|
| `<date>_<time>-full.log` | Every message exchanged between game and server (passwords and key data redacted), plus everything the console shows. |
| `<date>_<time>-events.log` | Connections, logins and lobby events only. |

Change the folder with `--log-dir <path>` (or `UBIGS_LOG_DIR`), or disable logging with `--log-dir off`.

**When reporting a problem, attach the `-full.log`.**

---

## Credits

This project stands on other people's work:

- **[Josh (Joshhhuaaa)](https://github.com/Joshhhuaaa)** — the [Enhanced SCPT Versus](https://github.com/Joshhhuaaa/EnhancedSCPTVersus) mod that makes the PC game playable again. This repository contains none of the mod or game files.
- **[Mimak (michal-kapala)](https://github.com/michal-kapala/ubi-gs)** — the original `ubi-gs` Ubisoft GS emulator and the protocol research behind everything here.
- **[DigitalCyberSoft](https://github.com/DigitalCyberSoft/ubi-gs-go)** — the Go rewrite (`ubi-gs-go`) this fork is based on.

Licensed under the MIT license (see `LICENSE`); the original copyright notices are kept.
Splinter Cell and Pandora Tomorrow are trademarks of Ubisoft. This project is not affiliated with or endorsed by Ubisoft. You need your own copy of the game.
