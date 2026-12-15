#!/bin/sh
# Starts the Traffic Monitor daemon. /var/lib/webosbrew/init.d/95-trafficmon is a
# symlink to this file (the app's service makes it), so the Homebrew Channel runs
# it at every boot.
#   boot.sh           start in the background, two minutes from now (a boot is busy enough)
#   boot.sh now       start at once
#   boot.sh restart   stop the one that runs, then start at once
#   boot.sh stop      stop the daemon
# It returns at once in every case: a boot script that blocks trips the
# Homebrew Channel's failsafe mode.
D=$(dirname "$(readlink -f "$0")")
PY=/usr/bin/python
DATA=/var/lib/trafficmon
SOCK=/var/run/trafficmon.sock
# the whole command line from its start, so the pattern cannot match the shell that runs this
running() { pgrep -f "^$PY $D/trafficmon.py" >/dev/null 2>&1; }
# any copy, also one of an earlier version that ran from another folder
any_running() { pgrep -f "^$PY [^ ]*/trafficmon\.py" >/dev/null 2>&1; }
stop() { pkill -f "^$PY [^ ]*/trafficmon\.py" 2>/dev/null; }

case "$1" in
  stop)
    stop
    exit 0 ;;
  now|restart) delay=0 ;;
  *) delay=120 ;;
esac

[ -f "$D/trafficmon.py" ] && [ -x "$PY" ] || exit 0
[ "$1" = restart ] || ! running || exit 0
mkdir -p "$DATA" || exit 0
# Off unless the owner asks for it: with this file the daemon also answers on
# TCP port 8899, without a password, to every device on the home network.
LAN=""
[ -e "$DATA/lan-access" ] && LAN="--http 8899"
(
  # whatever started this may hang up (a terminal that closes); the daemon stays
  trap '' HUP
  if [ "$1" = restart ]; then
    stop
    for i in 1 2 3 4 5 6 7 8 9 10; do any_running || break; sleep 1; done
  fi
  sleep "$delay"
  running && exit 0
  exec "$PY" "$D/trafficmon.py" -d "$DATA" --socket "$SOCK" $LAN >"$DATA/trafficmon.log" 2>&1
) </dev/null >/dev/null 2>&1 &
exit 0
