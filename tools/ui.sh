#!/bin/bash
#  ui.sh: drive the agent through the web page's own endpoints
#    ui.sh state            print the state json
#    ui.sh cmd '<json>'     send a command
S=${SLSK_TMP:-${TMPDIR:-/tmp}}
here=$(dirname "$0")
if ! curl -s -o /dev/null -w "%{http_code}" -b $S/jar${PORT:-} http://localhost:${PORT:-8765}/slsk/state | grep -q 200; then
  code=$("$here/dojo.sh" '+code' | tr -d '\n ')
  curl -s -o /dev/null -c $S/jar${PORT:-} -d "password=$code" http://localhost:${PORT:-8765}/~/login
fi
case "$1" in
  state) curl -s -b $S/jar${PORT:-} http://localhost:${PORT:-8765}/slsk/state ;;
  cmd)   curl -s -o /dev/null -w "%{http_code}\n" -b $S/jar${PORT:-} -d "$2" http://localhost:${PORT:-8765}/slsk/cmd ;;
esac
