#!/bin/bash
#  sync.sh: copy desk/ into the dev ship's mounted %slsk desk, commit,
#  and report whether clay took it (the desk revision should go up)
here=$(dirname "$0")
rev() { "$here/dojo.sh" 'ud:.^(cass:clay %cw /=slsk=)' | tr -d '\n'; }
before=$(rev)
cp -r "$here/../desk/." "$here/../piers/${PIER:-dev}/slsk/"
"$here/dojo.sh" -a hood '+hood/commit %slsk' > /dev/null
sleep "${1:-4}"
after=$(rev)
echo "desk revision $before -> $after"
