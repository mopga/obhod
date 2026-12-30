#!/bin/sh
# Detached rollback. A successful confirmation wins by atomically taking armed.
set -eu
umask 077
p=/tmp/obhod-pending
cd "$p"
if [ "$1" = wait ]; then
 echo $$ > pid
 i=0
 while [ "$i" -lt 240 ]; do
  sleep 2
  [ -f armed ] || exit 0
  i=$((i+1))
 done
fi
mv armed reverting 2>/dev/null || exit 1
logger -t obhod 'Restoring pre-install snapshot'
if [ -x /etc/init.d/obhod ]; then
 /etc/init.d/obhod stop || :
 /etc/init.d/obhod disable || :
fi
uci revert podkop 2>/dev/null || :
rm -f /usr/bin/obhod /etc/init.d/obhod /etc/obhod/augment /etc/obhod/rollback
rm -f /usr/bin/obhod.new /etc/init.d/obhod.new /etc/obhod/augment.new /etc/obhod/rollback.new /usr/bin/podkop.new
tar -xzf prior.tgz -C /
/etc/init.d/podkop reload >reload.log 2>&1
sleep 6
podkop clash_api set_group_proxy main-out "$(cat selected)" >/dev/null 2>&1 || :
if [ -e enabled ]; then /etc/init.d/obhod enable; fi
if [ -e running ]; then /etc/init.d/obhod start; fi
logger -t obhod 'Restored pre-install snapshot'
cd /
rm -rf "$p"
