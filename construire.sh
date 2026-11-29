#!/bin/sh
# Fabrique dist/nginx-panel-VERSION.run : un seul fichier qui installe tout.
set -eu
cd "$(dirname "$0")"
VERSION=$(cat VERSION)
SORTIE="dist/nginx-panel-$VERSION.run"
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
mkdir -p dist
# Archive reproductible : mêmes sources, même fichier.
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime='UTC 2026-01-01' --mode='u+rwX,go+rX,go-w' \
  --exclude=__pycache__ -cf - VERSION LICENSE app systemd installer | gzip -9n > "$TMP/archive.tar.gz"
SOMME=$(sha256sum "$TMP/archive.tar.gz" | cut -d' ' -f1)
sed "s/@VERSION@/$VERSION/g; s/@SOMME@/$SOMME/g" installer/entete.sh > "$SORTIE"
cat "$TMP/archive.tar.gz" >> "$SORTIE"
chmod 755 "$SORTIE"
( cd dist && sha256sum "nginx-panel-$VERSION.run" > SHA256SUMS.txt )
ls -l dist
