#!/bin/sh
# Panneau Nginx @VERSION@ : installateur en un seul fichier.
#   sudo sh nginx-panel-@VERSION@.run [--port N] [--nom NOM]
#   sh nginx-panel-@VERSION@.run --extraire DOSSIER     (voir le contenu sans rien installer)
set -eu
extraire() {
  debut=$(awk '/^__ARCHIVE__$/ { print NR + 1; exit }' "$0")
  tail -n +"$debut" "$0" > "$1/.archive.tar.gz"
  echo "@SOMME@  $1/.archive.tar.gz" | sha256sum -c - >/dev/null 2>&1 \
    || { echo "Fichier abîmé ou incomplet : téléchargez-le de nouveau." >&2; exit 1; }
  tar -xzf "$1/.archive.tar.gz" -C "$1" --no-same-owner
  rm "$1/.archive.tar.gz"
}
case "${1:-}" in
  --version) echo "@VERSION@"; exit 0 ;;
  --extraire) mkdir -p "${2:?--extraire attend un dossier}"; extraire "$2"; echo "Contenu extrait dans $2"; exit 0 ;;
esac
[ "$(id -u)" -eq 0 ] || { echo "Lancez l'installation avec sudo : sudo sh $0" >&2; exit 1; }
DOSSIER=$(mktemp -d); trap 'rm -rf "$DOSSIER"' EXIT
extraire "$DOSSIER"
sh "$DOSSIER/installer/installer.sh" "$@"
exit 0
__ARCHIVE__
