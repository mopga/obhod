#!/bin/sh
# Runs from the verified release payload. Never print UCI or generated JSON.
set -eu
umask 077
d=$(dirname "$0")
p=/tmp/obhod-pending
root=/etc/obhod
orig=$root/original
cfg=/etc/sing-box/config.json
expected=5d245acb092884a40ed97699e7760b031be7399af8734fa63547b5f31c0d980d
die() { echo "Obhod: $*" >&2; exit 1; }
filehash() { sha256sum "$1" | cut -d' ' -f1; }
selected() { podkop clash_api get_proxies | jq -er '.proxies["main-out"].now'; }
lan() {
 client=$(printf '%s' "${SSH_CONNECTION:-}" | cut -d' ' -f1)
 [ -n "$client" ] && ip route get "$client" | grep -q 'dev br-lan ' || die 'Use SSH from a client on br-lan.'
}
network() {
 nslookup www.gstatic.com 127.0.0.1 >/dev/null 2>&1 &&
 [ "$(curl -sS -m 12 -o /dev/null -w '%{http_code}' https://www.gstatic.com/generate_204)" = 204 ] ||
 die 'DNS or HTTPS check failed.'
}
health() {
 network
 test "$(selected)" = main-urltest-out || die 'Dashboard is not in automatic mode.'
 pidof obhod >/dev/null && /etc/init.d/obhod enabled || die 'Learner is not running or not enabled.'
 sing-box check -c "$cfg" >/dev/null 2>&1 || die 'Invalid sing-box configuration.'
 obhod status > "$d/status"
 grep -q 'hook true.*control true' "$d/status" || die 'Hook or direct probe failed.'
 test "$(grep -c 'exit-hash [0-9a-f]\{12\}$' "$d/status")" = 3 || die 'One or more HTTPS egress checks failed.'
 echo 'DNS, HTTPS, URLTest, learner and three egress checks OK.'
}
check_pending() {
 [ -d "$p" ] && [ ! -L "$p" ] && ls -nd "$p" | awk '$1=="drwx------" && $3==0 {ok=1} END{exit !ok}' &&
 [ -f "$p/armed" ] && kill -0 "$(cat "$p/pid")" 2>/dev/null || die 'No active rollback timer.'
}
[ "$(id -u)" = 0 ] || die 'Run as root on OpenWrt.'
[ -f /etc/openwrt_release ] && [ "$(uname -m)" = aarch64 ] || die 'Requires ARM64 OpenWrt.'
case "$1" in
 confirm)
  check_pending
  lan
  [ -f "$p/ready" ] || die 'Installation incomplete. Let the timer restore the snapshot.'
  health
  mv "$p/armed" "$p/confirmed" || die 'Rollback already started.'
  rm -rf "$p"
  echo 'Installation confirmed. Rollback timer cancelled.'
  exit 0 ;;
 rollback)
  lan
  if [ -e "$p" ]; then
   check_pending
   sh "$p/guard.sh" restore
  else
   [ -x "$root/rollback" ] && [ -x /usr/bin/obhod ] || die 'No active installation.'
   [ "$(filehash "$orig/podkop")" = "$expected" ] || die 'Original Podkop could not be verified.'
   "$root/rollback"
  fi
  network
  echo 'Rollback finished.'
  exit 0 ;;
 check|install) ;;
 *) die 'Invalid action.' ;;
esac
[ ! -e "$p" ] && [ ! -e /tmp/obhod.guard ] || die 'Another operation is pending. Use confirm or rollback.'
for tool in jq curl uci apk nft setsid sing-box podkop nslookup sha256sum cmp; do
 command -v "$tool" >/dev/null || die "Missing $tool"
done
apk list -I podkop | grep -q '^podkop-0\.7\.24-r1 ' || die 'Requires Podkop 0.7.24-r1.'
sing-box version | grep -q '^sing-box version 1\.13\.21$' || die 'Requires sing-box 1.13.21.'
[ -z "$(uci changes)" ] || die 'Save or discard pending UCI changes first.'
[ ! -L "$root" ] && [ ! -L "$orig" ] && [ ! -L /tmp/obhod ] || die 'Unexpected symbolic link.'
[ "$(uci -q get podkop.settings.source_network_interfaces)" = br-lan ] &&
[ "$(uci -q get podkop.settings.config_path)" = "$cfg" ] &&
[ "$(uci -q get podkop.settings.dns_type)" = doh ] &&
[ "$(uci -q get podkop.settings.dns_server)" = 9.9.9.9 ] &&
[ -s /tmp/sing-box/rulesets/main-user-domains-ruleset.json ] &&
nft list set inet PodkopTable podkop_subnets >/dev/null 2>&1 &&
nft list chain inet PodkopTable mangle_output | grep -q '0x00200000.*return' ||
 die 'Requires br-lan, main user domains, Quad9 DoH and standard PodkopTable.'
[ "$(df -k /overlay | awk 'END{print $4}')" -ge 16384 ] &&
[ "$(df -k /tmp | awk 'END{print $4}')" -ge 24576 ] || die 'Need 16 MiB overlay and 24 MiB temporary space.'
mode=$(uci -q get podkop.main.proxy_config_type)
kind=fresh
base=/usr/bin/podkop
if [ -e /usr/bin/obhod ]; then
 kind=update
 base=$orig/podkop
 [ "$mode" = urltest ] && [ -s "$orig/uci" ] && [ -s "$orig/config.json" ] &&
 [ -x /etc/init.d/obhod ] && [ -x "$root/rollback" ] && [ -x "$root/augment" ] ||
 die 'Incomplete previous installation.'
else
 [ "$mode" = selector ] && [ ! -e /etc/init.d/obhod ] && [ ! -e "$root/augment" ] &&
 [ -z "$(uci -q get podkop.main.urltest_proxy_links || :)" ] ||
 die 'First installation requires main in Selector mode with no URLTest links.'
 [ "$(uci get podkop.main.selector_proxy_links | wc -w)" -eq 2 ] || die 'Exactly two links required.'
 if [ -e "$orig" ]; then
  cmp "$orig/podkop" "$base" && cmp "$orig/uci" /etc/config/podkop && cmp "$orig/config.json" "$cfg" ||
  die 'An older backup exists and differs. It will not be overwritten.'
 fi
fi
[ "$(filehash "$base")" = "$expected" ] || die 'Unrecognized Podkop generator. Refusing to patch.'
sed '/^    sing_box_config_check "\$temp_file_path"$/i\
    if [ -x /etc/obhod/augment ]; then\
        /etc/obhod/augment "$temp_file_path" || log "obhod inactive, using base config" "warn"\
    fi' "$base" > "$d/patched"
grep -q '/etc/obhod/augment' "$d/patched" && sh -n "$d/patched" || die 'Hook could not be prepared.'
if [ "$kind" = update ]; then
 cmp "$d/patched" /usr/bin/podkop || die 'Installed generator differs from this release.'
fi
jq -e --arg kind "$kind" '
 (.dns.strategy=="ipv4_only") and (.route.final=="direct-out") and
 ([.outbounds[]|select(.type=="vless")|.tag]==["main-1-out","main-2-out"]) and
 ([.outbounds[].tag]==(if $kind=="fresh" then ["direct-out","main-1-out","main-2-out","main-out"]
 else ["direct-out","main-1-out","main-2-out","main-urltest-out","main-out"] end)) and
 (all(.route.rule_set[]; ((.tag|startswith("main-")) and (.tag|endswith("-community-ruleset"))) or
  (.type=="local" and (.tag|endswith("-user-domains-ruleset"))) or
  ($kind=="update" and (.tag=="learn-1" or .tag=="learn-2")))) and
 (if $kind=="fresh" then
  (.route.rules[-2].outbound=="main-out" and (.route.rules[-2].rule_set|type)=="array"
  and all(.route.rules[4:-2][]; (.action=="reject" or .outbound=="direct-out") and .rule_set!=null)
  and all(.inbounds[]; .listen_port!=14531 and .listen_port!=14532))
 else true end)' "$cfg" >/dev/null || die 'Unsupported routing layout.'
current=$(selected)
case "$current" in main-1-out|main-2-out|main-urltest-out) ;; *) die 'Cannot read selector.';; esac
network
echo "Compatible ARM64 router. Mode: $kind. Existing VPS links stay on the router."
same=0
if [ "$kind" = update ] && cmp -s /usr/bin/obhod "$d/obhod" &&
 cmp -s "$root/augment" "$d/augment" && cmp -s /etc/init.d/obhod "$d/obhod.init" &&
 cmp -s "$root/rollback" "$d/rollback.sh"; then
 same=1
 echo 'This version is already installed.'
fi
if [ "$1" = check ]; then
 if [ "$kind" = update ]; then health; fi
 exit 0
fi
lan
if [ "$same" = 1 ]; then health; exit 0; fi
# Snapshot the current version before touching network services. Do not overwrite
# the first installation backup when upgrading.
mkdir -m 700 "$p" || die 'Installer lock exists.'
trap 'if [ ! -e "$p/armed" ] && [ ! -e "$p/reverting" ]; then rm -rf "$p"; fi' EXIT
cd /
set -- etc/config/podkop usr/bin/podkop etc/sing-box/config.json
if [ "$kind" = update ]; then
 set -- "$@" usr/bin/obhod etc/init.d/obhod etc/obhod/augment etc/obhod/rollback
 /etc/init.d/obhod enabled && touch "$p/enabled"
 pidof obhod >/dev/null && touch "$p/running"
fi
tar -czf "$p/prior.tgz" "$@"
tar -tzf "$p/prior.tgz" >/dev/null
echo "$current" > "$p/selected"
if [ ! -d "$orig" ]; then
 mkdir -p "$root"
 tmp=$(mktemp -d "$root/backup.XXXXXX")
 cp -p /usr/bin/podkop "$tmp/podkop"
 cp -p /etc/config/podkop "$tmp/uci"
 cp -p "$cfg" "$tmp/config.json"
 echo "$current" > "$tmp/selected"
 mv "$tmp" "$orig"
fi
cp "$d/guard.sh" "$p/"
touch "$p/armed"
setsid sh "$p/guard.sh" wait </dev/null >"$p/guard.log" 2>&1 &
sleep 1
check_pending
echo 'Rollback timer armed for 8 minutes. Keep router powered on.'
if [ "$kind" = update ]; then
 /etc/init.d/obhod stop
else
 set -f
 # UCI links are space-separated. Globbing is disabled above.
 # shellcheck disable=SC2046
 set -- $(uci get podkop.main.selector_proxy_links)
 [ "$#" = 2 ] || die 'Selector changed.'
 for link in "$@"; do uci add_list "podkop.main.urltest_proxy_links=$link"; done
 uci delete podkop.main.selector_proxy_links
 uci set podkop.main.proxy_config_type=urltest
 uci set podkop.main.urltest_check_interval=30s
 uci set podkop.main.urltest_tolerance=100
 uci set podkop.main.urltest_testing_url=https://www.gstatic.com/generate_204
 uci commit podkop
fi
copy_file() {
 cp "$1" "$2.new" && chmod "$3" "$2.new" && mv "$2.new" "$2"
}
copy_file "$d/obhod" /usr/bin/obhod 700
copy_file "$d/obhod.init" /etc/init.d/obhod 700
copy_file "$d/augment" "$root/augment" 700
copy_file "$d/rollback.sh" "$root/rollback" 700
copy_file "$d/patched" /usr/bin/podkop 755
/etc/init.d/podkop reload >"$p/reload.log" 2>&1
sleep 6
grep -q '"learn-1"' "$cfg" || die 'Hook inactive. Rollback pending.'
podkop clash_api set_group_proxy main-out main-urltest-out >/dev/null
/etc/init.d/obhod enable
/etc/init.d/obhod start
sleep 2
health
touch "$p/ready"
echo 'From a LAN device verify DNS and HTTPS, then reconnect by SSH and run the same installer with confirm.'
echo 'If not confirmed, the previous installation will be restored automatically.'
