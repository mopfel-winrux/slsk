#!/bin/bash
#  hashes.sh: size and sha-256 of every file the dev ship has downloaded
"$(dirname "$0")/dojo.sh" '.^(* %gx /=slsk=/hashes/noun)' | python3 -I -c "
import sys,re
t=sys.stdin.read()
for m in re.finditer(r'\] ([\d.]+) ([\d.]+)\]', t):
    print(m.group(1).replace('.',''), '%064x'%int(m.group(2).replace('.','')))"
