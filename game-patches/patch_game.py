#!/usr/bin/env python3
"""Patches for Splinter Cell: Pandora Tomorrow PC (Enhanced SCPT Versus 1.4,
System\\shadowstrike_static_retail.exe) so online play works with this server.

  login   (needed)   The game gives the ubi.com connection 10 seconds from opening the login
                     screen. Typing a name and password takes longer, so the first login fails
                     with "Could not access Ubi.com service". The compare at 10A671E5 is pointed
                     at an existing 120.0 constant (10BA02B0) instead of 10.0 (10BBC258).
  motd    (optional) Older servers answered the MOTD request without text, which left the game
                     stuck on "Checking CD Key". This server sends the text, so it isn't needed;
                     it only makes the game tolerate such a reply.

  ping5   (optional, for hosts) The game pings the server every 25 seconds, and on a router or VPN
                     that only lets in what the PC has sent to, a joining player can only get in
                     after such a ping. The game gives up on a join after 15 seconds, so a second or
                     third player can need several tries. --ping5 makes the game ping every 5
                     seconds (one byte, the 25 in the compare at 10B67CC2). Only the host needs it,
                     and not at all with UDP port 8888 forwarded. --ping25 puts 25 back.

Usage:  python patch_game.py <path to shadowstrike_static_retail.exe> [--ping5 | --ping25] [--motd]
The first run saves the untouched exe as shadowstrike_static_retail.exe.orig next to it.
Running it again is safe: patches already in place are skipped.
"""
import os, shutil, struct, sys


def va2off(d, va):
    pe = struct.unpack_from('<I', d, 0x3c)[0]
    n = struct.unpack_from('<H', d, pe + 6)[0]
    opt = struct.unpack_from('<H', d, pe + 20)[0]
    base = struct.unpack_from('<I', d, pe + 24 + 28)[0]
    sec = pe + 24 + opt
    for i in range(n):
        vs, sva, rs, ro = struct.unpack_from('<IIII', d, sec + 40 * i + 8)
        if base + sva <= va < base + sva + max(vs, rs):
            return va - base - sva + ro
    raise ValueError(hex(va))


def patch_login(d):
    o = va2off(d, 0x10A671E5)
    old, new = bytes.fromhex('dc1d58c2bb10'), bytes.fromhex('dc1db002ba10')
    cur = bytes(d[o:o + 6])
    if cur == new:
        return 'login timeout: already patched'
    if cur != old:
        sys.exit('login timeout: unexpected bytes at 10A671E5 (%s); is this Enhanced SCPT Versus 1.4?' % cur.hex())
    if struct.unpack_from('<d', d, va2off(d, 0x10BA02B0))[0] != 120.0:
        sys.exit('login timeout: no 120.0 constant at 10BA02B0; is this Enhanced SCPT Versus 1.4?')
    d[o:o + 6] = new
    return 'login timeout: 10 s -> 120 s'


def patch_motd(d):
    at, success = 0x10B4D431, 0x10B4D4F0
    o = va2off(d, at)
    code = bytearray(bytes.fromhex('8b44243c' 'c60000' '8b442440' 'c60000'))  # blank both MOTD buffers
    code += b'\xe9' + struct.pack('<i', success - (at + len(code) + 5))        # jmp success exit
    cur = bytes(d[o:o + len(code)])
    if cur == bytes(code):
        return 'motd: already patched'
    if cur[:8] != bytes.fromhex('895c2410897c241c') or d[va2off(d, 0x10B4D42F):va2off(d, 0x10B4D42F) + 2] != b'\x75\x2f':
        sys.exit('motd: unexpected bytes at 10B4D431 (%s); is this Enhanced SCPT Versus 1.4?' % cur[:8].hex())
    d[o:o + len(code)] = code
    return 'motd: empty MOTD replies accepted'


def patch_ping(d, secs):
    o = va2off(d, 0x10B67CC2)
    cur = bytes(d[o - 2:o + 4])   # sub eax,edx / cmp eax,<secs> / jb
    if cur[:4] != bytes.fromhex('2bc283f8') or cur[5] != 0x72 or cur[4] not in (25, 5):
        sys.exit('ping: unexpected bytes at 10B67CC0 (%s); is this Enhanced SCPT Versus 1.4?' % cur.hex())
    if cur[4] == secs:
        return 'ping: already every %d s' % secs
    d[o + 2] = secs
    return 'ping: every %d s -> every %d s' % (cur[4], secs)


def main():
    args = [a for a in sys.argv[1:] if not a.startswith('--')]
    if len(args) != 1:
        sys.exit(__doc__)
    exe = args[0]
    d = bytearray(open(exe, 'rb').read())
    done = [patch_login(d)]
    if '--ping5' in sys.argv:
        done.append(patch_ping(d, 5))
    elif '--ping25' in sys.argv:
        done.append(patch_ping(d, 25))
    if '--motd' in sys.argv:
        done.append(patch_motd(d))
    backup = exe + '.orig'
    if not os.path.exists(backup):
        shutil.copyfile(exe, backup)
        done.append('original saved as ' + os.path.basename(backup))
    open(exe, 'wb').write(d)
    print('\n'.join(done))


if __name__ == '__main__':
    main()
