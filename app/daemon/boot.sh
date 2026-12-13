#!/bin/sh
# Starts the Traffic Monitor daemon. /var/lib/webosbrew/init.d/95-trafficmon is a
# symlink to this file, so the Homebrew Channel runs it at every boot and the
# link stops working when the app is removed.
#   boot.sh        start in the background, two minutes from now (a boot is busy enough)
#   boot.sh now    start at once
#   boot.sh stop   stop the daemon
# It returns at once in every case: a boot script that blocks trips the
# Homebrew Channel's failsafe mode.
D=$(dirname "$(readlink -f "$0")")
PY=/usr/bin/python
DATA=/var/lib/trafficmon
# the whole command line from its start, so the pattern cannot match the shell that runs this
running() { pgrep -f "^$PY $D/trafficmon.py" >/dev/null 2>&1; }

case "$1" in
  stop)
    # any copy, also one from before the daemon came with the app
    pkill -f "^$PY [^ ]*/trafficmon\.py" 2>/dev/null
    exit 0 ;;
  now) delay=0 ;;
  *) delay=120 ;;
esac

[ -f "$D/trafficmon.py" ] && [ -x "$PY" ] || exit 0
running && exit 0
mkdir -p "$DATA" || exit 0
(
  sleep "$delay"
  running && exit 0
  exec "$PY" "$D/trafficmon.py" -d "$DATA" --http 8899 >"$DATA/trafficmon.log" 2>&1
) </dev/null >/dev/null 2>&1 &
exit 0
