#!/bin/bash
#  build.sh: compile inflate.c to wasm and write it into the desk as
#  desk/lib/inflate-wasm.hoon
here=$(cd "$(dirname "$0")" && pwd)
"$here/../zig-dl/zig-x86_64-linux-0.15.2/zig" cc -target wasm32-freestanding -mcpu=mvp -O2 \
  -nostdlib -fno-builtin -Wl,--no-entry -Wl,--export=__heap_base -Wl,--strip-all \
  -o "$here/inflate.wasm" "$here/inflate.c" || exit 1
python3 -I - "$here/inflate.wasm" "$here/../../desk/lib/inflate-wasm.hoon" <<'PY'
import sys
b = open(sys.argv[1], 'rb').read()
h = '%x' % int.from_bytes(b, 'little')
g = []
while h:
    g.insert(0, h[-4:]); h = h[:-4]
g[0] = g[0].lstrip('0') or '0'
n = '{:,}'.format(len(b)).replace(',', '.')
open(sys.argv[2], 'w').write(
    '::  inflate-wasm: tools/wasm/inflate.c compiled for urwasm; see\n'
    '::  tools/wasm/build.sh. do not edit\n::\n'
    '^-  octs\n:-  %s\n0x%s\n' % (n, '.'.join(g)))
PY
