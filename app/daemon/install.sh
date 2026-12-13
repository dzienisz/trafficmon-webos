#!/bin/sh
# Sets the Traffic Monitor daemon up, as root: the app runs this through the
# Homebrew Channel's exec service, or run it over SSH.
#   install.sh          (re)start the daemon and have it start at every boot
#   install.sh remove   stop it and remove the boot link; the collected data stays
# The last line is "ok" or "error: ...".
D=$(dirname "$(readlink -f "$0")")
INIT=/var/lib/webosbrew/init.d
HOOK=$INIT/95-trafficmon

[ "$(id -u)" = 0 ] || { echo "error: not running as root"; exit 1; }

sh "$D/boot.sh" stop
for i in 1 2 3 4 5 6 7 8 9 10; do
  pgrep -f "^/usr/bin/python [^ ]*/trafficmon\.py" >/dev/null 2>&1 || break
  sleep 1
done
rm -f "$HOOK"

if [ "$1" = remove ]; then
  echo ok
  exit 0
fi

[ -x /usr/bin/python ] || { echo "error: this TV has no /usr/bin/python"; exit 1; }
[ -d "$INIT" ] || { echo "error: $INIT is missing; is the Homebrew Channel installed and rooted?"; exit 1; }
chmod 755 "$D/boot.sh" "$D/install.sh" 2>/dev/null
ln -s "$D/boot.sh" "$HOOK" || { echo "error: could not create $HOOK"; exit 1; }
sh "$D/boot.sh" now
echo ok
