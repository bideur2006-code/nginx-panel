#!/bin/sh
# Installe ou met à jour le panneau. Lancé par le fichier .run (ou depuis les sources).
set -eu

ICI=$(cd "$(dirname "$0")/.." && pwd)
VERSION=$(cat "$ICI/VERSION")
APP=/opt/rp-panel
CONF=/etc/rp-panel
DONNEES=/var/lib/rp-panel
GEOIP=/var/lib/rp-geoip
NGINX=/etc/nginx
PORT=""
NOMS=""

while [ $# -gt 0 ]; do
  case "$1" in
    --port) PORT="${2:?--port attend un numéro}"; shift 2 ;;
    --nom) NOMS="$NOMS,${2:?--nom attend un nom}"; shift 2 ;;
    -h|--help)
      echo "Options : --port N (défaut 8765)   --nom NOM (nom d'hôte accepté, répétable)"; exit 0 ;;
    *) echo "Option inconnue : $1" >&2; exit 1 ;;
  esac
done

etape() { printf '\n==> %s\n' "$*"; }
avis() { printf '    ! %s\n' "$*"; }
echec() { printf '\nErreur : %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || echec "à lancer en root (sudo)."
[ -d /run/systemd/system ] || echec "ce panneau a besoin de systemd."

# ---------- paquets ----------
if command -v apt-get >/dev/null; then
  FAMILLE=apt
  BASE="nginx python3 openssl"; CERTBOT="certbot python3-certbot-nginx"
  LECTEUR="python3-maxminddb"; MODULE="libnginx-mod-http-geoip2"; FAIL2BAN="fail2ban python3-systemd"
  installer() { DEBIAN_FRONTEND=noninteractive apt-get install -y -q "$@"; }
  actualiser() { apt-get update -q; }
elif command -v dnf >/dev/null; then
  FAMILLE=dnf
  BASE="nginx python3 openssl"; CERTBOT="certbot python3-certbot-nginx"
  LECTEUR="python3-maxminddb"; MODULE="nginx-mod-http-geoip2"; FAIL2BAN="fail2ban-server python3-systemd"
  installer() { dnf install -y -q "$@"; }
  actualiser() {
    # Dans un sous-shell : os-release définit aussi une variable VERSION.
    ( . /etc/os-release
      case "$ID" in rhel|almalinux|rocky|centos) dnf install -y -q epel-release || avis "dépôt EPEL non ajouté" ;; esac )
  }
elif command -v pacman >/dev/null; then
  FAMILLE=pacman
  BASE="nginx python openssl"; CERTBOT="certbot certbot-nginx"
  LECTEUR="python-maxminddb"; MODULE="nginx-mod-geoip2"; FAIL2BAN="fail2ban python-systemd"
  installer() { pacman -S --needed --noconfirm "$@"; }
  actualiser() { :; }
elif command -v zypper >/dev/null; then
  FAMILLE=zypper
  BASE="nginx python3 openssl"; CERTBOT="certbot python3-certbot-nginx"
  LECTEUR="python3-maxminddb"; MODULE="nginx-module-geoip2"; FAIL2BAN="fail2ban python3-systemd"
  installer() { zypper --non-interactive install "$@"; }
  actualiser() { zypper --non-interactive refresh; }
else
  echec "distribution non prise en charge (il faut apt, dnf, pacman ou zypper)."
fi

etape "Panneau Nginx $VERSION : installation des paquets nécessaires ($FAMILLE)"
actualiser || avis "actualisation des dépôts impossible, on continue"
# shellcheck disable=SC2086
installer $BASE || echec "impossible d'installer : $BASE"
# shellcheck disable=SC2086
installer $CERTBOT || avis "Certbot indisponible : les certificats Let's Encrypt ne fonctionneront pas."
installer "$LECTEUR" || avis "lecteur de localisation indisponible : pas de pays dans le journal."
installer "$MODULE" || avis "module geoip2 indisponible : pas de blocage par pays."
# shellcheck disable=SC2086
installer $FAIL2BAN || avis "Fail2ban indisponible : pas de bannissement automatique."
python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' || echec "Python 3.9 ou plus récent est requis."

# ---------- vérifications avant de toucher à quoi que ce soit ----------
etape "Vérification de Nginx"
nginx -t || echec "la configuration actuelle de Nginx est invalide. Corrigez-la puis relancez : rien n'a été modifié."
systemctl enable --now nginx >/dev/null 2>&1 || true
systemctl is-active --quiet nginx || echec "Nginx ne démarre pas (journalctl -u nginx)."

[ -n "$PORT" ] || PORT=$(sed -n 's/^RP_PORT=//p' "$CONF/panel.env" 2>/dev/null || true)
PORT=${PORT:-8765}
case "$PORT" in *[!0-9]*) echec "port invalide : $PORT" ;; esac
systemctl stop rp-panel 2>/dev/null || true
python3 - "$PORT" <<'PY' || echec "le port $PORT est déjà utilisé : choisissez-en un autre avec --port."
import socket, sys
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('0.0.0.0', int(sys.argv[1])))
PY

etape "Sauvegarde de $NGINX"
install -d -m 700 "$CONF" "$DONNEES"
SAUVEGARDE="$DONNEES/sauvegarde-$(date +%Y%m%d-%H%M%S).tar.gz"
tar -czf "$SAUVEGARDE" -C / etc/nginx
chmod 600 "$SAUVEGARDE"
echo "    $SAUVEGARDE"

etape "Dossiers des sites"
mkdir -p "$NGINX/conf.d" "$NGINX/sites-available" "$NGINX/sites-enabled" "$NGINX/snippets"
cp -p "$NGINX/nginx.conf" "$CONF/nginx.conf.avant"
python3 -B "$ICI/installer/preparer-nginx.py" "$ICI/app" "$NGINX"
if ! nginx -t; then
  cp -p "$CONF/nginx.conf.avant" "$NGINX/nginx.conf"
  echec "nginx.conf n'a pas pu être complété : il a été remis comme avant."
fi
rm -f "$CONF/nginx.conf.avant"
# Certaines distributions (openSUSE…) installent le module geoip2 sans le charger.
# (seules les lignes actives comptent : openSUSE liste ses modules en commentaires).
if ! nginx -T 2>/dev/null | grep -qE '^[[:space:]]*load_module[[:space:]].*ngx_http_geoip2_module'; then
  for m in /usr/lib64/nginx/modules/ngx_http_geoip2_module.so /usr/lib/nginx/modules/ngx_http_geoip2_module.so; do
    [ -f "$m" ] || continue
    cp -p "$NGINX/nginx.conf" "$CONF/nginx.conf.avant"
    sed -i "1i load_module $m;" "$NGINX/nginx.conf"
    if nginx -t 2>/dev/null; then echo "    Module geoip2 chargé dans nginx.conf"
    else cp -p "$CONF/nginx.conf.avant" "$NGINX/nginx.conf"; fi
    rm -f "$CONF/nginx.conf.avant"
    break
  done
fi
# Un module ajouté n'est pris en compte de façon sûre qu'après un redémarrage.
systemctl restart nginx

# ---------- le panneau ----------
etape "Copie du panneau"
rm -rf "$APP/static"
install -d -m 755 "$APP" "$APP/static"
install -m 644 "$ICI"/app/*.py "$ICI/app/panneau-journal.conf" "$ICI/VERSION" "$APP/"
install -m 644 "$ICI"/app/static/* "$APP/static/"
install -m 755 "$ICI/installer/nginx-panel" /usr/sbin/nginx-panel

# Filtres Fail2ban : ils lisent le journal détaillé du panneau. Aucune surveillance n'est
# activée ici : c'est l'écran « Protection » qui écrit jail.d/nginx-panel.local.
if [ -d /etc/fail2ban/filter.d ]; then
  install -m 644 "$ICI"/installer/fail2ban/nginx-panel-*.conf /etc/fail2ban/filter.d/
fi

CERTBOT_BIN=$(command -v certbot || echo /usr/bin/certbot)
install -m 644 "$ICI"/systemd/rp-panel.service "$ICI"/systemd/rp-geoip.service "$ICI"/systemd/rp-geoip.timer \
  "$ICI"/systemd/certbot-renouvellement.timer /etc/systemd/system/
sed "s#@CERTBOT@#$CERTBOT_BIN#" "$ICI/systemd/certbot-renouvellement.service" > /etc/systemd/system/certbot-renouvellement.service

# Dossier de la page par défaut : il dépend de la distribution.
WEBROOT=""
for d in /var/www/html /usr/share/nginx/html /srv/www/htdocs; do
  if [ -d "$d" ]; then WEBROOT=$d; break; fi
done
WEBROOT=${WEBROOT:-/var/www/html}
mkdir -p "$WEBROOT"

NOM_MACHINE=$(uname -n)
if [ ! -f "$CONF/panel.env" ]; then
  cat > "$CONF/panel.env" <<ENV
# Réglages du panneau. Après modification : sudo systemctl restart rp-panel
RP_PORT=$PORT
# Noms acceptés dans la barre d'adresse (les adresses IP privées le sont toujours).
RP_HOSTS=localhost,$NOM_MACHINE,$NOM_MACHINE.local,$NOM_MACHINE.lan$NOMS
RP_WEBROOT=$WEBROOT
ENV
else
  sed -i "s/^RP_PORT=.*/RP_PORT=$PORT/" "$CONF/panel.env"
  [ -z "$NOMS" ] || sed -i "s/^RP_HOSTS=.*/&$NOMS/" "$CONF/panel.env"
fi
chmod 600 "$CONF/panel.env"

# Le panneau n'a le droit de joindre que le réseau local et les serveurs DNS.
DNS=$(cat /run/systemd/resolve/resolv.conf /etc/resolv.conf 2>/dev/null | awk '$1=="nameserver"{print $2}' | grep -E '^[0-9a-fA-F.:]+$' | sort -u | tr '\n' ' ' || true)
mkdir -p /etc/systemd/system/rp-panel.service.d
printf '[Service]\nIPAddressAllow=%s\n' "${DNS:-127.0.0.53}" > /etc/systemd/system/rp-panel.service.d/dns.conf

if [ ! -f "$CONF/panneau.crt" ]; then
  etape "Certificat HTTPS du panneau"
  SAN="DNS:localhost,DNS:$NOM_MACHINE,IP:127.0.0.1"
  for ip in $(hostname -I 2>/dev/null || ip -4 -o addr show scope global | awk '{sub(/\/.*/,"",$4); print $4}'); do
    case "$ip" in *.*) SAN="$SAN,IP:$ip" ;; esac
  done
  openssl req -x509 -newkey rsa:2048 -nodes -days 825 -subj "/CN=$NOM_MACHINE" -addext "subjectAltName=$SAN" \
    -keyout "$CONF/panneau.key" -out "$CONF/panneau.crt" 2>/dev/null || echec "création du certificat impossible."
  chmod 600 "$CONF/panneau.key"
fi

# SELinux (Fedora, RHEL…) : Nginx doit pouvoir joindre les services et lire la base de localisation.
mkdir -p "$GEOIP"; chmod 755 "$GEOIP"
if command -v getenforce >/dev/null && [ "$(getenforce)" != "Disabled" ]; then
  etape "Réglages SELinux"
  setsebool -P httpd_can_network_connect 1 || avis "réglage impossible : le reverse proxy pourrait être refusé."
  if command -v semanage >/dev/null; then
    semanage fcontext -a -t httpd_sys_content_t "$GEOIP(/.*)?" 2>/dev/null || true
    restorecon -R "$GEOIP" || true
  else
    chcon -R -t httpd_sys_content_t "$GEOIP" || avis "contexte SELinux non appliqué à $GEOIP."
  fi
fi

systemctl daemon-reload

etape "Base de localisation (DB-IP Lite, une à trois minutes)"
rm -f "$CONF/geo-disponible"
if python3 -c 'import maxminddb' 2>/dev/null; then
  systemctl enable --now rp-geoip.timer >/dev/null 2>&1 || true
  if [ ! -f "$GEOIP/city.mmdb" ] || [ ! -f "$GEOIP/regions.json" ]; then
    systemctl start rp-geoip.service || avis "téléchargement impossible : réessayez avec « sudo nginx-panel localisation »."
  fi
  [ ! -f "$GEOIP/city.mmdb" ] || touch "$CONF/geo-disponible"
fi

etape "Règles de blocage (tout est désactivé à la première installation)"
regles() { ( set -a; . "$CONF/panel.env"; set +a; python3 -B "$APP/serveur.py" protection-init ); }
REGLES_OK=oui
if SORTIE=$(regles 2>&1); then
  echo "$SORTIE"
else
  # Module geoip2 absent ou non chargé : on recommence sans blocage géographique.
  rm -f "$CONF/geo-disponible"
  avis "blocage par pays indisponible sur cette machine ; le reste est installé."
  if ! regles; then REGLES_OK=non; echo "Premier essai : $SORTIE"; fi
fi
if [ "$REGLES_OK" = oui ]; then
  # Journal détaillé du panneau (il utilise une variable définie par les règles).
  if [ ! -f "$NGINX/conf.d/panneau-journal.conf" ]; then
    install -m 644 "$APP/panneau-journal.conf" "$NGINX/conf.d/"
    if nginx -t 2>/dev/null; then
      systemctl reload nginx
    else
      rm -f "$NGINX/conf.d/panneau-journal.conf"; avis "journal détaillé non installé."
    fi
  fi
  if [ -f /var/log/nginx/panneau-acces.log ] && [ -f /var/log/nginx/access.log ]; then
    chown --reference=/var/log/nginx/access.log /var/log/nginx/panneau-acces.log
    chmod 640 /var/log/nginx/panneau-acces.log
  fi
else
  avis "règles de blocage non installées : voir le message ci-dessus."
fi

# ---------- identifiants ----------
IDENTIFIANTS=""
if [ ! -f "$CONF/auth.json" ]; then
  etape "Identifiant et mot de passe du panneau (8 caractères minimum)"
  if [ -t 0 ]; then
    until python3 -B "$APP/serveur.py" mot-de-passe; do echo "    Recommencez."; done
  else
    MDP=$(python3 -c 'import secrets; print(secrets.token_urlsafe(12))')
    printf 'admin\n%s\n' "$MDP" | python3 -B "$APP/serveur.py" mot-de-passe >/dev/null
    IDENTIFIANTS="Identifiant : admin    Mot de passe : $MDP    (à changer : sudo nginx-panel mot-de-passe)"
  fi
fi

etape "Démarrage"
systemctl enable rp-panel >/dev/null 2>&1
systemctl restart rp-panel
sleep 2
systemctl is-active --quiet rp-panel || { journalctl -u rp-panel -n 20 --no-pager; echec "le panneau n'a pas démarré."; }

printf '\nPanneau Nginx %s installé.\n\n' "$VERSION"
for ip in $(hostname -I 2>/dev/null || ip -4 -o addr show scope global | awk '{sub(/\/.*/,"",$4); print $4}'); do
  case "$ip" in 10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*) echo "  https://$ip:$PORT" ;; esac
done
echo "  (le navigateur signale le certificat auto-signé : c'est normal, il est créé sur ce serveur)"
[ -z "$IDENTIFIANTS" ] || printf '\n  %s\n' "$IDENTIFIANTS"
if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
  printf '\nPare-feu actif. Pour ouvrir le panneau à votre réseau local (adaptez le réseau) :\n'
  printf "  sudo firewall-cmd --permanent --add-rich-rule='rule family=ipv4 source address=192.168.0.0/16 port port=%s protocol=tcp accept' && sudo firewall-cmd --reload\n" "$PORT"
elif command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q 'Status: active'; then
  printf '\nPare-feu actif. Pour ouvrir le panneau à votre réseau local (adaptez le réseau) :\n  sudo ufw allow from 192.168.0.0/16 to any port %s proto tcp\n' "$PORT"
fi
printf '\nAide : nginx-panel --help\n'
