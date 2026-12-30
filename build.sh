#!/bin/sh
# Linux / WSL, GNU tar, Go. Assemble only explicitly named payload files.
set -eu
cd "$(dirname "$0")"
umask 077
mkdir -p .private dist
go test ./...
go mod verify
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -buildvcs=false -trimpath -ldflags="-s -w" -o .private/obhod .
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp .private/obhod augment obhod.init rollback.sh openwrt/setup.sh openwrt/guard.sh "$tmp/"
chmod 700 "$tmp"/*
tar --sort=name --format=ustar --mtime=@0 --owner=0 --group=0 -C "$tmp" -cf "$tmp/package.tar" obhod augment obhod.init rollback.sh setup.sh guard.sh
gzip -n -9 "$tmp/package.tar"
hash=$(sha256sum "$tmp/package.tar.gz" | cut -d' ' -f1)
sed "s/@ARCHIVE_HASH@/$hash/" openwrt/loader.sh > "$tmp/install.sh"
base64 "$tmp/package.tar.gz" >> "$tmp/install.sh"
cp "$tmp/install.sh" dist/install.sh
chmod 755 dist/install.sh
(cd dist && sha256sum install.sh > SHA256SUMS)
sh dist/install.sh verify
