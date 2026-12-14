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

Players don't need to edit their hosts file. The game finds the online service by looking up `gsconnect.ubisoft.com`; copying two files (`dinput8.dll` and `server.ini`, from [`game-patches/server-redirect`](game-patches/server-redirect)) into the game's `System` folder points that lookup at this server. The game then gets every other address (router, CD key, NAT, proxy) from the `servers.ini` this server returns. A hosts file entry still works if you prefer it. See [Connect players to the server](#connect-players-to-the-server).

**There is no exe hash, version check, or integrity validation.** The handshake is:
1. HTTP `GET /gsinit.php?dp=PANDORAPC2` — the `dp` game id is all the server checks.
2. TCP GS login with username + hashed password + CD key. Any credentials are accepted; the first login creates the account.
3. Optional Blowfish key exchange (PT does not need the step-2 reply; it is off by default).
4. MOTD request (type 222) — PT requires a two-string response or it hangs on "Checking CD Key".

---

## Status

**Working over LAN** (two PCs, same network): login, CD key check, lobby list, create/join a room, start a match, play a map, return to lobby.

**Working over the internet** (tested December 2026 on a Windows VPS): two players in different places, one of them on a VPN, played 25+ matches through the relay with either player hosting. Joining (under a second), team swaps, Revenge rounds, returning to the room and returning to the lobby all work. Nobody needs port forwarding. See [Internet play](#internet-play).

Not tested yet: 3–4 player matches, and two players behind the same router (one household) in a match with an outside player.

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
- **Relay for internet play** (`internal/relay`, on by default) — every player's game traffic goes through the server's UDP ports, so nobody needs port forwarding. Details in [Internet play](#internet-play).
- **NAT service steering** (`internal/nat`) — the server tells a host's game which relay port to ping next, which opens the host's router for that port. The NAT connection is kept alive while a player is idle, and SRP segment numbers wrap at 20 like the game expects.
- **Fast joins** (`internal/nat`, `internal/srp`) — a joining game asks the NAT service for the addresses of its three sockets at once, packed into one SRP segment, and only joins when it has all three. The server used to answer only the first, so every join waited out a 15-second timeout. Every request is now answered, and joining takes under a second.
- **Relay diagnostics** — log-only lines that explain each relayed connection and match start (see [Reading the log](#reading-the-log)), and `tools/ptlog.py` to summarise a log.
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

**Optional, for hosts without a port forward:** drag the exe onto `game-patches\patch_game_host.bat` instead. It also makes the game ping the server every 5 seconds instead of every 25 (`--ping5`, a 1-byte change), so players joining a host behind a strict router or a VPN get in within a few seconds instead of sometimes needing several tries. Only the host needs it, players who only join don't, and neither does a host with UDP port 8888 forwarded. `python patch_game.py <exe> --ping25` undoes it. The server times each host by its own pings, so patched and unpatched hosts can mix.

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

### Connect players to the server

Each player does one of these, on top of the game patch above.

**Option 1 — server redirect DLL (recommended, no hosts file, no admin rights).** Copy these two files from [`game-patches/server-redirect`](game-patches/server-redirect) into the game's `System` folder, next to `shadowstrike_static_retail.exe`:

- `dinput8.dll`
- `server.ini`, with the server's IP or domain:

```ini
[Server]
Host=192.168.1.100
```

The DLL answers the game's lookup of `gsconnect.ubisoft.com` with `Host` and leaves every other lookup alone; keyboard and mouse input is passed through to Windows' own `dinput8.dll`. Each start writes `ptredirect.log` in the same folder, which helps when someone can't connect. To undo it, delete the two files. Players who used the hosts file before can remove that entry. Details in [`game-patches/server-redirect/README.md`](game-patches/server-redirect/README.md).

**Option 2 — hosts file (needs admin rights).** Add one line to `C:\Windows\System32\drivers\etc\hosts`:

```
192.168.1.100  gsconnect.ubisoft.com
```

Either way, replace `192.168.1.100` with your server's IP or domain. The game fetches every other service address from the `servers.ini` this server returns.

**For a server on the internet**, set `--host` to its public IP address instead of a LAN IP, and see [Internet play](#internet-play).

---

## Internet play

The relay is on by default (`--relay=false` turns it off). The server rewrites the addresses in PT's room and player info so every player sees the others at the server's address, and forwards their game traffic between UDP ports 9000-9999 (`--relay-ports`). Nobody needs port forwarding, and no player sees another player's IP address.

**Server ports** — open these on the server's firewall (and on the VPS provider's firewall, if it has one):

| Protocol | Ports |
|---|---|
| TCP | 80, 7777, 7779, 7782-7785 |
| UDP | 7780, 7781, 9000-9999 |

**How a host is reached** — a home router or VPN only lets in UDP from addresses the PC has sent to recently. The host's game pings the server's NAT port every 25 seconds, and the server uses those pings:
- A player's first connection to a host goes out from the NAT port, which the host has just pinged.
- Once someone has joined, the server asks the host's game to ping a spare relay port with every ping, so the next connection (match start, Revenge, back to the room, another player joining) finds it open and gets in at once.
- PT opens each new connection from a different socket, so each one gets its own relay port and the host never mistakes it for an earlier one.
- A joining game sends from three sockets and the host answers one of them until a round needs the others. While another player is still getting in, the host's pings go to that player's ports first, and the spare sockets of players already in the room wait.

**Player setup**
- **Allow the game through Windows Firewall on both Private and Public networks.** Windows usually treats a VPN connection as Public. With Public blocked, a host on a VPN only answers a new connection after its next ping (up to 25 seconds), and the joiner gets "The game session is no longer available". Fix: Windows Security → Firewall & network protection → Allow an app through firewall → tick Private and Public for the game.
- **Hosting tip (optional):** forwarding UDP port 8888 to the host's PC on its router lets every relay connection in at once, instead of relying on the host's pings. Not needed, but it makes hosting more reliable on strict routers. Where a forward isn't possible (a VPN), the 5-second ping patch above does much the same.
- **Restart the game after the server restarts.** The game keeps its old NAT connection, which the restarted server doesn't know, and creating a room fails with "NAT resolution failed".

### Dedicated servers

**Headless dedicated rooms** (off by default: `--dedicated-rooms` / `UBIGS_DEDICATED_ROOMS=1`). A headless PT server is listed as a permanent room from `dedicated.json` (`--dedicated-file` / `UBIGS_DEDICATED_FILE`, see `dedicated.example.json`): room id 100-999, name up to 32 characters, master up to 15. The server asks it for its status (`PTSTATUS` on its probe port, every 10 s) and lists the map, mode, player count and joinable state it reports; it is delisted after 3 unanswered probes and listed again when it answers. The list shows J while the server is in its lobby and I during a match. Between maps (a reply with `mode=Unknown`, or `state=T`) the listing keeps its previous map and state, and the reply still counts as an answer. Players connect straight to its game port: dedicated rooms never use the relay. A bad file or entry is logged and skipped, never fatal.

**Direct hosts** (`--direct-hosts` / `UBIGS_DIRECT_HOSTS`, comma-separated IPs, empty by default). Rooms hosted from a listed IP skip the relay: players are given the host's own address and game port, and the host sees the players' own addresses. Use it for a trusted machine with a public address, such as a windowed in-game "Dedicated server" room on the VPS; every other room stays relayed, and no player sees another player's IP. A game on the server's own machine (connecting as `127.0.0.1` or a local address) counts as the `--host` address when that is listed, and is always shown at that address. The startup log shows `direct hosts (never relayed): ...`, and match starts in such a room log `host ... is a direct host (no relay)`. The game port (UDP 8888) must be open on that machine's firewalls.

To check a room's game traffic really is direct, capture UDP 8888 on the host with `pktmon` during a match: players' home IPs on the other side means direct; `127.0.0.1` or the server's IP on ports 9000-9999 means relayed.

### Reading the log

Each connection through the relay logs `connection A -> B starts (...)`, then `answered after ...` when the other side replies. A `has had no answer for Ns` warning means the host isn't getting or answering it. These diagnostic lines (all log only, on by default) sum things up:

| Line | Meaning |
|---|---|
| `CONN:` | One line per relayed connection: who joined whom, which relay port, whether the host's router had it open (warm/cold), and the outcome. |
| `JOIN COLLISION:` | Two players started connecting to the same host within 3 s of each other. |
| `JOIN:` | A player left a room within a minute of joining it: whether the host ever answered it (got in) or never did (the join failed). |
| `STEER` | A host didn't ping a relay port it was asked to ping, plus a summary every 10 minutes. |
| `SILENCE:` | One side of a relayed game stopped sending while the other still sends. |
| `NATMAP:` | Whether a host's router keeps one public port for all relay ports (good) or gives each its own. |
| `START:` | At each match start, whether every player's connection to the host is READY. |

Turn any of them off with `UBIGS_RELAY_CONN_LOG=0`, `UBIGS_RELAY_STEER_LOG=0`, `UBIGS_RELAY_SILENCE_LOG=0` or `UBIGS_RELAY_NATMAP_LOG=0`.

To summarise a log (needs Python): `py tools\ptlog.py logs\<date>_<time>-full.log` (add `--summary` for the short version). The server doesn't need to be stopped.

---

## Accounts

An unknown name is a new account on its first login (or with the game's "Create Ubi.com Account"); an existing name only logs in with its own password. Passwords are stored salted and hashed, never as plain text. Players change their own password with the game's "Modify Ubi.com Password" (log: `<name> changed their password`).

**Resetting a forgotten password.** The old password can't be looked up, only replaced. Run `Reset player password.bat` in the server's folder (or `ubi-gs-pt.exe reset-password [name]`, `--db` for another database): it asks for the username, shows when the account was created and last reached the lobby, asks for the new password twice (hidden) and confirms before writing. It backs the database up first (`ubigs.db.bak-<date-time>`), notes the reset in `password-resets.log` (who and when, never the password), and changes nothing else about the account. It never creates an account, and it is safe while the server runs.

---

## Running tests

```bat
go test ./... -race
```

The test suite covers the room info and player info parsers, the lobby relay logic, the ladder column queries, and the GS frame handling. All tests pass with the race detector on.

---

## Utility tools

- **`tools/ptlog.py`** — summarises a `-full.log`: connections, join collisions, steering, silences, failed joins and match starts, with problems flagged `!!`.
- **`Reset player password.bat`** — sets a new password for a player who forgot theirs (see [Accounts](#accounts)).
- **`tools/cdkey_ping`** — standalone UDP CD key tester. Uses `blowfish.py`, `data.py` and `utils.py` from the original [ubi-gs](https://github.com/michal-kapala/ubi-gs).

---

## Logs

Each run writes two files to a `logs` folder next to the exe:

| File | Contents |
|---|---|
| `<date>_<time>-full.log` | Every message exchanged between game and server (passwords and key data redacted), plus everything the console shows. |
| `<date>_<time>-events.log` | Connections, logins and lobby events only. |

Change the folder with `--log-dir <path>` (or `UBIGS_LOG_DIR`), or disable logging with `--log-dir off`.

**When reporting a problem, attach the `-full.log`.** For a connection problem in an internet match, a packet capture from the host's PC (Wireshark) also helps.

---

## Credits

This project stands on other people's work:

- **[Josh (Joshhhuaaa)](https://github.com/Joshhhuaaa)** — the [Enhanced SCPT Versus](https://github.com/Joshhhuaaa/EnhancedSCPTVersus) mod that makes the PC game playable again. This repository contains none of the mod or game files.
- **[Mimak (michal-kapala)](https://github.com/michal-kapala/ubi-gs)** — the original `ubi-gs` Ubisoft GS emulator and the protocol research behind everything here.
- **[DigitalCyberSoft](https://github.com/DigitalCyberSoft/ubi-gs-go)** — the Go rewrite (`ubi-gs-go`) this fork is based on.

Licensed under the MIT license (see `LICENSE`); the original copyright notices are kept.
Splinter Cell and Pandora Tomorrow are trademarks of Ubisoft. This project is not affiliated with or endorsed by Ubisoft. You need your own copy of the game.
