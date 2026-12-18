#!/bin/bash
#  dojo.sh: run a dojo command on the dev ship through %lens
#    dojo.sh '<expr>'          print the result
#    dojo.sh -a <app> '<cmd>'  send a generator's output to an app
port=$(grep loopback "$(dirname "$0")/../piers/${PIER:-dev}/.http.ports" | awk '{print $1}')
if [ "$1" = "-a" ]; then
  sink="{\"app\":\"$2\"}"; src="$3"
else
  sink='{"stdout":null}'; src="$1"
fi
#  a crashed command leaves lens holding its job; clear it first
curl -s -m 5 --data '{"source":{"cancel":null},"sink":{"stdout":null}}' "http://localhost:$port" > /dev/null
python3 -I - "$port" "$sink" "$src" <<'PY'
import sys, json, urllib.request
port, sink, src = sys.argv[1:4]
body = json.dumps({"source": {"dojo": src}, "sink": json.loads(sink)}).encode()
try:
    out = urllib.request.urlopen(f"http://localhost:{port}", body, timeout=120).read().decode()
    try:
        print(json.loads(out))
    except Exception:
        print(out)
except Exception as e:
    print("lens error:", e)
PY
