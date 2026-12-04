#!/bin/sh
# Builds dinput8.dll (32-bit) with clang and lld; no Windows SDK or C runtime needed.
set -e
cd "$(dirname "$0")"
llvm-dlltool -m i386 -k -d k32.def -l k32.lib
clang --target=i686-pc-windows-msvc -O2 -c -fno-builtin -fno-stack-protector -ffreestanding -Wall ptredirect.c -o ptredirect.obj
lld-link /dll /nodefaultlib /entry:DllMain@12 /machine:x86 /subsystem:windows /safeseh:no \
  /out:dinput8.dll ptredirect.obj k32.lib /export:DirectInput8Create=_DirectInput8Create@20
rm -f k32.lib ptredirect.obj dinput8.exp dinput8.lib
