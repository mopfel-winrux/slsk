#!/bin/bash
#  build.sh <path>: compile one file on the dev ship's %slsk desk and
#  print the compiler's complaint, if any
here=$(dirname "$0")
before=$(wc -l < "$here/../piers/${PIER:-dev}.log")
"$here/dojo.sh" "-build-file /=slsk=$1" | cut -c1-300
sleep 1
tail -n +$((before+1)) "$here/../piers/${PIER:-dev}.log" | grep -v "sys/vane/clay\|app/dojo\|/lib/strandio\|/ted/build\|/app/spider" | cut -c1-400
