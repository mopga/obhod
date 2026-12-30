#!/bin/sh
# Obhod v1.0.0. Download to a file before running. Requires BusyBox ash.
set -eu
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
case ${1:-check} in
  -h|--help|help)
    echo 'Obhod 1.0.0 | OpenWrt ARM64'
    echo 'sh install.sh [check | install | confirm | rollback | verify]'
    echo 'check is read-only. After install verify LAN, then run confirm within 8 minutes.'
    exit 0 ;;
  version) echo '1.0.0'; exit 0 ;;
  verify|check|install|confirm|rollback) ;;
  *) echo 'Unknown action. Use --help.' >&2; exit 2 ;;
esac
test -f "$0" || { echo 'Save the script to a file first.' >&2; exit 1; }
d=$(mktemp -d /tmp/obhod-unpack.XXXXXX)
trap 'rm -rf "$d"' EXIT
sed '1,/^__OBHOD_DATA__$/d' "$0" | base64 -d > "$d/archive.tgz"
echo "@ARCHIVE_HASH@  $d/archive.tgz" | sha256sum -c - >/dev/null || {
 echo 'Payload checksum mismatch' >&2
 exit 1
}
tar -xzf "$d/archive.tgz" -C "$d"
if [ "${1:-check}" = verify ]; then
 echo 'Obhod 1.0.0 ARM64 payload OK'
else
 sh "$d/setup.sh" "${1:-check}"
fi
exit 0
__OBHOD_DATA__
