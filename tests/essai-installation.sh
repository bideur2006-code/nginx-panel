#!/bin/sh
# Parcours complet sur une machine JETABLE (il installe, modifie Nginx puis désinstalle) :
#   sudo sh tests/essai-installation.sh dist/nginx-panel-X.Y.Z.run --machine-jetable
set -u
[ "${2:-}" = "--machine-jetable" ] || { echo "Réservé à une machine jetable : ajoutez --machine-jetable"; exit 1; }
RUN=$1; ICI=$(cd "$(dirname "$0")" && pwd); ECHECS=0
verifier() { if eval "$2" >/dev/null 2>&1; then echo "  ok  $1"; else echo "  ÉCHEC  $1"; ECHECS=$((ECHECS+1)); fi; }
page() { curl -s -m 10 -H "Host: $1" http://127.0.0.1/ ; }

# Un site déjà en place avant l'installation (dans conf.d, présent partout).
mkdir -p /etc/nginx/conf.d /srv/existant; echo "SITE EXISTANT" > /srv/existant/index.html; chmod 755 /srv/existant
printf 'server {\n    listen 80;\n    server_name existant.test;\n    root /srv/existant;\n}\n' > /tmp/existant.conf

echo "== installation"
# Nginx est installé d'abord pour pouvoir poser le site « existant ».
if command -v apt-get >/dev/null; then apt-get update -q >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -q nginx >/dev/null
elif command -v dnf >/dev/null; then dnf install -y -q nginx >/dev/null
elif command -v pacman >/dev/null; then pacman -S --needed --noconfirm nginx >/dev/null
else zypper --non-interactive install nginx >/dev/null; fi
cp /tmp/existant.conf /etc/nginx/conf.d/existant.conf
if ! grep -qE 'include[[:space:]]+(/etc/nginx/)?conf\.d/' /etc/nginx/nginx.conf; then mv /etc/nginx/conf.d/existant.conf /root/plus-tard.conf; fi
sh "$RUN" < /dev/null > /root/installation.log 2>&1; CODE=$?
[ $CODE -eq 0 ] || { tail -40 /root/installation.log; echo "ÉCHEC installation"; exit 1; }
grep -E '^    !' /root/installation.log
if [ -f /root/plus-tard.conf ]; then mv /root/plus-tard.conf /etc/nginx/conf.d/existant.conf; systemctl reload nginx; sleep 1; fi
MDP=$(sed -n 's/.*Mot de passe : \([^ ]*\) .*/\1/p' /root/installation.log)
verifier "version affichée" "grep -q \"Panneau Nginx $(cat "$ICI/../VERSION") installé\" /root/installation.log"
verifier "identifiants créés" "[ -n '$MDP' ]"
verifier "panneau actif" "systemctl is-active rp-panel"
verifier "nginx valide" "nginx -t"
verifier "site existant intact" "page existant.test | grep -q 'SITE EXISTANT'"
verifier "sites existants non modifiés à l'installation" "! grep -q rp-protection /etc/nginx/conf.d/existant.conf"

echo "== utilisation (par l'interface web)"
python3 -u "$ICI/essai_api.py" "$MDP" || ECHECS=$((ECHECS+1))
echo "== protection (blocage, essai de visite, Fail2ban)"
python3 -u "$ICI/essai_protection.py" "$MDP" || ECHECS=$((ECHECS+1))
verifier "site existant toujours là" "page existant.test | grep -q 'SITE EXISTANT'"

echo "== mise à jour (relancer le même fichier)"
sh "$RUN" < /dev/null > /root/maj.log 2>&1 || tail -30 /root/maj.log
verifier "mise à jour réussie" "grep -q 'installé' /root/maj.log"
verifier "mot de passe conservé" "! grep -q 'Mot de passe :' /root/maj.log"
python3 "$ICI/essai_api.py" "$MDP" --connexion-seule || ECHECS=$((ECHECS+1))

echo "== désinstallation"
nginx-panel desinstaller --tout > /root/retrait.log 2>&1 || cat /root/retrait.log
verifier "panneau retiré" "! systemctl is-active rp-panel && [ ! -e /opt/rp-panel ] && [ ! -e /usr/sbin/nginx-panel ]"
verifier "nginx toujours valide" "nginx -t"
verifier "plus aucune trace du blocage" "! grep -rq 'rp-protection\|panneau_json' /etc/nginx"
verifier "site existant intact après retrait" "page existant.test | grep -q 'SITE EXISTANT'"
echo "ÉCHECS : $ECHECS"
