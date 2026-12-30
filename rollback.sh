#!/bin/sh
set -eu
cd /etc/obhod
test -s original/podkop
if [ -x /etc/init.d/obhod ]; then
 /etc/init.d/obhod stop || :
 /etc/init.d/obhod disable || :
fi
nft delete table inet obtest 2>/dev/null || :
cp -p original/podkop /usr/bin/podkop.restore
mv /usr/bin/podkop.restore /usr/bin/podkop
cp -p original/uci /etc/config/podkop.restore
mv /etc/config/podkop.restore /etc/config/podkop
uci revert podkop || :
cp -p original/config.json /etc/sing-box/config.json
/etc/init.d/podkop reload
sleep 5
selected=main-1-out
if [ -f original/selected ]; then selected=$(cat original/selected); fi
podkop clash_api set_group_proxy main-out "$selected" >/dev/null 2>&1 || :
rm -f /etc/init.d/obhod /usr/bin/obhod /etc/obhod/augment /etc/obhod/routes.json
rm -f /tmp/obhod.guard /tmp/oblab /tmp/obtest.json
rm -f /tmp/obhod/1.json /tmp/obhod/2.json /tmp/obhod/routes.json /tmp/obhod/events /tmp/obhod/check.srs /tmp/obhod/lock
echo restored
