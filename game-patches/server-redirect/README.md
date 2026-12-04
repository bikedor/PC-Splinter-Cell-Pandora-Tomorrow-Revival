# Server redirect (no hosts file)

The game finds the online service by looking up `gsconnect.ubisoft.com`. Instead of every player
editing the Windows hosts file (which needs admin rights), copy these two files into the game's
`System` folder, next to `shadowstrike_static_retail.exe`:

- `dinput8.dll`
- `server.ini`, with the server's IP or domain:

```ini
[Server]
Host=38.49.215.69
```

That's all. The DLL answers the game's lookup of `gsconnect.ubisoft.com` with `Host`; every other
lookup is unchanged, and DirectInput (keyboard and mouse) is passed to Windows' own `dinput8.dll`.
To undo it, delete the two files. Without a `Host` the game behaves as if the DLL were not there.

Each start writes `ptredirect.log` in the same folder (the Host it read, and each redirect), which
helps when someone can't connect.

The game exe still needs the login timeout patch (`../patch_game.bat`). Players who already have a
hosts file entry for `gsconnect.ubisoft.com` can remove it.

## Building

`build.sh` builds `dinput8.dll` with clang and lld (`clang`, `lld-link`, `llvm-dlltool`); no Windows
SDK or C runtime is used. The 32-bit DLL is about 3.5 KB and imports only from kernel32.
