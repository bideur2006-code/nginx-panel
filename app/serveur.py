#!/usr/bin/env python3
"""Panneau de gestion du reverse proxy Nginx (bibliothèque standard uniquement)."""
import base64, datetime, getpass, hashlib, hmac, ipaddress, json, os, re, secrets
import shlex, shutil, ssl, subprocess, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, urlparse

import acces
import bannissement
import protection
import certificats as gestion_certs
import integration
import oidc
import taches
from analyseur import ErreurConfig, analyser, appliquer_operations, parcourir

ICI = Path(__file__).resolve().parent
env = os.environ.get
NGINX = Path(env('RP_NGINX_DIR', '/etc/nginx'))
DONNEES = Path(env('RP_DATA_DIR', '/var/lib/rp-panel'))
AUTH = Path(env('RP_AUTH', '/etc/rp-panel/auth.json'))
TLS_CERT = env('RP_CERT', '/etc/rp-panel/panneau.crt')
TLS_CLE = env('RP_KEY', '/etc/rp-panel/panneau.key')
LETSENCRYPT = Path(env('RP_LE_DIR', '/etc/letsencrypt/live'))
JOURNAL_ERREURS = Path(env('RP_ERROR_LOG', '/var/log/nginx/error.log'))
ADRESSE = env('RP_BIND', '0.0.0.0')
PORT = int(env('RP_PORT', '8765'))
# Noms acceptés en plus des adresses IP privées (réglage RP_HOSTS de /etc/rp-panel/panel.env).
HOTES = {h.strip().lower() for h in env('RP_HOSTS', 'localhost').split(',') if h.strip()}
# Page servie par un nouveau site sans machine interne : le dossier dépend de la distribution.
WEBROOT = env('RP_WEBROOT', '/var/www/html')
NGINX_BIN = shutil.which('nginx') or '/usr/sbin/nginx'
CMD_TEST = shlex.split(env('RP_CMD_TEST', f'{NGINX_BIN} -t'))
CMD_RECHARGE = shlex.split(env('RP_CMD_RELOAD', '/usr/bin/systemctl reload nginx'))
CMD_ACTIF = shlex.split(env('RP_CMD_ACTIVE', '/usr/bin/systemctl is-active nginx'))
CMD_DUMP = shlex.split(env('RP_CMD_DUMP', f'{NGINX_BIN} -T'))

RESEAUX = [ipaddress.ip_network(r) for r in
           ('127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')]
# Dossiers dont le contenu est modifiable, plus les fichiers racine ci-dessous.
DOSSIERS = ('conf.d', 'sites-enabled', 'sites-available', 'snippets', 'streams-enabled', 'stream.d')
RACINE = ('nginx.conf', 'proxy_params')
DUREE_SESSION = 3600
ITERATIONS = 600_000

sessions, echecs = {}, {}
verrou = threading.Lock()
verrou_auth = threading.Lock()


class Refus(Exception):
    def __init__(self, message, code=400, detail=''):
        super().__init__(message)
        self.code, self.detail = code, detail


def lancer(cmd, delai=60):
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=delai)
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, str(e)
    return p.returncode == 0, (p.stdout + p.stderr).decode('utf-8', 'replace').strip()


# ---------- fichiers ----------

def chemin_sur(rel):
    if not isinstance(rel, str) or not re.fullmatch(r'[A-Za-z0-9._/-]+', rel):
        raise Refus('Chemin invalide')
    parts = rel.split('/')
    ok = (len(parts) == 1 and rel in RACINE) or (
        len(parts) == 2 and parts[0] in DOSSIERS and not parts[1].startswith('.')
        and not parts[1].endswith(('.key', '.pem')))
    p = NGINX / rel
    if not ok or not p.resolve().is_relative_to(NGINX.resolve()):
        raise Refus('Fichier non autorisé', 403)
    return p


def decoder(octets):
    try:
        return octets.decode('utf-8'), 'utf-8'
    except UnicodeDecodeError:
        return octets.decode('latin-1'), 'latin-1'


def empreinte(octets):
    return hashlib.sha256(octets).hexdigest()


def lire(rel, attendu=None):
    p = chemin_sur(rel)
    if not p.is_file():
        raise Refus('Fichier introuvable', 404)
    octets = p.read_bytes()
    if attendu is not None and attendu != empreinte(octets):
        raise Refus('Le fichier a été modifié entre-temps (Certbot ? SSH ?). Rechargez-le.', 409)
    return p, octets


def ecrire_atomique(p, octets):
    p = p.resolve()                       # préserve les liens symboliques
    mode = p.stat().st_mode & 0o777 if p.exists() else 0o644
    p.parent.mkdir(parents=True, exist_ok=True)
    # Temporaire à la racine : jamais capté par un « include dossier/* ».
    fd, tmp = tempfile.mkstemp(prefix='.rp-', dir=NGINX)
    with os.fdopen(fd, 'wb') as f:
        f.write(octets)
    os.chmod(tmp, mode)
    os.replace(tmp, p)


class Lien(str):
    """Dans une transaction : « créer un lien symbolique vers ce chemin »."""


# ---------- sites : le fichier dans sites-available, un lien dans sites-enabled quand il est actif ----------

def liens_de(p):
    """Liens de sites-enabled qui activent le fichier « p » de sites-available."""
    cible = os.path.realpath(p)
    return [l.relative_to(NGINX).as_posix() for l in sorted((NGINX / 'sites-enabled').glob('*'))
            if l.is_symlink() and os.path.realpath(l) == cible]


def est_inactif(rel):
    return rel.startswith('sites-available/') and not liens_de(NGINX / rel)


def lien_vers(nom):
    return Lien(str(NGINX / 'sites-available' / nom))


def basculer(rel, activer):
    """Active ou désactive un site. Son fichier reste toujours dans sites-available."""
    nom = rel.split('/', 1)[1]
    p = NGINX / rel
    if rel.startswith('sites-available/'):
        liens = liens_de(p)
        if activer:
            if liens:
                raise Refus('Ce site est déjà activé.', 409)
            lien = NGINX / 'sites-enabled' / nom
            if lien.exists() or lien.is_symlink():
                raise Refus(f'sites-enabled/{nom} existe déjà et désigne autre chose.', 409)
            return transaction({f'sites-enabled/{nom}': lien_vers(nom)}, f'Activation de {nom}')
        if not liens:
            raise Refus('Ce site est déjà désactivé.', 409)
        return transaction(dict.fromkeys(liens), f'Désactivation de {nom}')
    # Fichier posé directement dans sites-enabled : on le range d'abord dans sites-available.
    if activer or p.is_symlink():
        raise Refus('Ce fichier ne suit pas le rangement sites-available / sites-enabled.', 409)
    rangement = NGINX / 'sites-available' / nom
    if rangement.exists() and rangement.read_bytes() != p.read_bytes():
        raise Refus(f'sites-available/{nom} existe déjà avec un autre contenu.', 409)
    return transaction({f'sites-available/{nom}': p.read_bytes(), rel: None}, f'Désactivation de {nom}')


def etat_fichier(p):
    if p.is_symlink():
        return {'lien': os.readlink(p)}
    if p.exists():
        return {'contenu': base64.b64encode(p.read_bytes()).decode()}
    return None


def remettre(p, etat):
    if etat is None:
        p.unlink(missing_ok=True)
    elif 'lien' in etat:
        p.unlink(missing_ok=True)
        p.symlink_to(etat['lien'])
    else:
        if p.is_symlink():                # ne pas écrire à travers un lien
            p.unlink()
        ecrire_atomique(p, base64.b64decode(etat['contenu']))


def verifier_port_reserve(octets):
    texte, _ = decoder(octets)
    try:
        noeuds = list(parcourir(analyser(texte)))
    except ErreurConfig:
        return                              # nginx -t donnera l'erreur précise
    for n in noeuds:
        if n['nom'] == 'listen' and n['args']:
            if re.search(rf'(^|:){PORT}$', n['args'].split()[0]):
                raise Refus(f'Le port {PORT} est réservé à ce panneau.')


def lire_depuis(position):
    try:
        with JOURNAL_ERREURS.open('rb') as f:
            f.seek(position)
            return f.read().decode('utf-8', 'replace')
    except OSError:
        return ''


def sauver_historique(motif, avant):
    dossier = DONNEES / 'historique'
    dossier.mkdir(parents=True, exist_ok=True, mode=0o700)
    trace = dossier / f"{datetime.datetime.now():%Y%m%d-%H%M%S-%f}.json"
    trace.write_text(json.dumps({'motif': motif, 'fichiers': avant}))
    for vieux in sorted(dossier.glob('*.json'))[:-200]:
        vieux.unlink()
    return trace


def transaction(changements, motif):
    """changements : {chemin relatif: octets | None (suppression)}.
    Sauvegarde, écrit, teste, recharge ; annule tout au moindre échec."""
    for rel, v in changements.items():
        if isinstance(v, bytes):
            verifier_port_reserve(v)
    avant = {rel: etat_fichier(NGINX / rel) for rel in changements}
    trace = sauver_historique(motif, avant)

    def annuler():
        for rel, e in avant.items():
            remettre(NGINX / rel, e)
        trace.unlink(missing_ok=True)

    try:
        # Ordre : retirer les liens, écrire les fichiers, supprimer les fichiers, créer les liens.
        def rang(element):
            rel, v = element
            if v is None:
                return 0 if (NGINX / rel).is_symlink() else 2
            return 3 if isinstance(v, Lien) else 1
        for rel, v in sorted(changements.items(), key=rang):
            if v is None:
                (NGINX / rel).unlink()
            elif isinstance(v, Lien):
                (NGINX / rel).unlink(missing_ok=True)
                (NGINX / rel).symlink_to(v)
            else:
                ecrire_atomique(NGINX / rel, v)
        ok, sortie = lancer(CMD_TEST)
        if not ok:
            annuler()
            raise Refus('Nginx refuse cette configuration. Rien n’a été modifié.', 422, sortie)
        taille = JOURNAL_ERREURS.stat().st_size if JOURNAL_ERREURS.exists() else 0
        ok, sortie_r = lancer(CMD_RECHARGE)
        # « nginx -t » ne voit pas un port déjà occupé : on surveille le journal.
        time.sleep(float(env('RP_ATTENTE', '3')))
        graves = [l for l in lire_depuis(taille).splitlines() if '[emerg]' in l]
        actif, _ = lancer(CMD_ACTIF)
        if not ok or graves or not actif:
            annuler()
            lancer(CMD_RECHARGE)
            raise Refus('Le rechargement a échoué. L’ancienne configuration a été remise.',
                        422, '\n'.join([sortie_r] + graves))
    except Refus:
        raise
    except Exception:
        annuler()
        raise
    return {'message': 'Appliqué : configuration testée et Nginx rechargé.', 'detail': sortie}


def fichiers_charges():
    ok, sortie = lancer(CMD_DUMP)
    if not ok:
        return None
    trouves = re.findall(r'^# configuration file (.+):$', sortie, re.M)
    return {os.path.realpath(f) for f in trouves}


def liste_fichiers():
    charges = fichiers_charges()
    res = []
    candidats = [NGINX / r for r in RACINE]
    for d in DOSSIERS:
        candidats += sorted((NGINX / d).glob('*'))
    for p in candidats:
        if not p.is_file():
            continue
        rel = p.relative_to(NGINX).as_posix()
        try:
            chemin_sur(rel)
        except Refus:
            continue
        domaines = []
        try:
            for n in parcourir(analyser(decoder(p.read_bytes())[0])):
                if n['nom'] == 'server_name':
                    domaines += [x for x in n['args'].split() if x not in domaines and x != '_']
        except ErreurConfig:
            pass
        dossier = rel.split('/')[0]
        # Un lien vers sites-available est représenté par le site lui-même.
        if dossier == 'sites-enabled' and p.is_symlink() and \
                p.resolve().parent == (NGINX / 'sites-available').resolve():
            continue
        site = dossier in ('sites-available', 'sites-enabled')
        actif = None
        if site:
            actif = bool(liens_de(p)) if dossier == 'sites-available' else True
        res.append({'chemin': rel, 'domaines': domaines, 'site': site, 'actif': actif,
                    'charge': None if charges is None else os.path.realpath(p) in charges})
    desactives = DONNEES / 'desactives'
    off = [x.name.replace('__', '/') for x in sorted(desactives.glob('*.off'))]
    return res, [o[:-4] for o in off]


def certificats():
    return gestion_certs.lister(sys.modules[__name__])


# ---------- assistant de nouveau site ----------

def generer_site(c, certificat=None, statique=False):
    def champ(nom, motif, message, defaut=''):
        v = str(c.get(nom) or defaut).strip()
        if not re.fullmatch(motif, v):
            raise Refus(message)
        return v

    domaines = champ('domaines', r'[A-Za-z0-9*._-]+( +[A-Za-z0-9*._-]+)*', 'Nom de domaine invalide.')
    # Un fichier par domaine, à son nom (le premier de la liste).
    nom = domaines.split()[0].lower().removeprefix('*.')
    if not re.fullmatch(r'[a-z0-9][a-z0-9.-]{0,200}', nom) or nom == 'default':
        raise Refus('Le premier nom doit être un vrai nom de domaine : il donne son nom au fichier.')
    cible = '' if statique else champ('cible', r'https?://[A-Za-z0-9._\[\]:-]+(/[A-Za-z0-9._~%/-]*)?',
                  'Cible invalide. Exemple : http://192.168.1.50:3000')
    taille = champ('taille', r'\d+[kKmMgG]?', 'Taille invalide (ex. 20M).', '20M')
    delai = champ('delai', r'\d{1,6}', 'Délai invalide (en secondes).', '60')
    port = champ('port', r'\d{1,5}', 'Port invalide.', '443' if c.get('https') else '80')
    if not 0 < int(port) < 65536:
        raise Refus('Port invalide.')
    L = ['# Site créé avec le panneau reverse proxy']
    cert = None
    if c.get('https'):
        cert = certificat or next((x for x in certificats() if x['nom'] == c.get('certificat')), None)
        if not cert:
            raise Refus('Choisissez un certificat pour activer le HTTPS.')
        if c.get('redirection') and port != '80':
            suffixe = '' if port == '443' else f':{port}'
            L += ['server {', '    listen 80;', '    listen [::]:80;', f'    server_name {domaines};',
                  f'    return 301 https://$host{suffixe}$request_uri;', '}', '']
    ssl_ = ' ssl' if cert else ''
    L += ['server {', f'    listen {port}{ssl_};', f'    listen [::]:{port}{ssl_};', f'    server_name {domaines};', '']
    if cert:
        L += [f'    ssl_certificate     {cert["cert"]};', f'    ssl_certificate_key {cert["cle"]};',
              '    ssl_protocols       TLSv1.2 TLSv1.3;', '']
    if c.get('local'):
        L += ['    # Accès réservé au réseau local']
        L += [f'    allow {r};' for r in RESEAUX] + ['    deny all;', '']
    if statique:
        # Aucune machine interne : page par défaut du serveur, comme le fait Certbot.
        L += [f'    root {WEBROOT};', '    index index.html index.htm index.nginx-debian.html;', '',
              '    location / {', '        try_files $uri $uri/ =404;', '    }', '}', '']
    else:
        L += [f'    client_max_body_size {taille};', '', '    location / {', f'        proxy_pass {cible};',
              '        proxy_http_version 1.1;',
              '        proxy_set_header Host              $host;',
              '        proxy_set_header X-Real-IP         $remote_addr;',
              '        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;',
              '        proxy_set_header X-Forwarded-Proto $scheme;']
        if c.get('websocket'):
            L += ['        proxy_set_header Upgrade           $http_upgrade;',
                  '        proxy_set_header Connection        "upgrade";']
        if c.get('sans_tampon'):
            L += ['        proxy_buffering off;']
        L += [f'        proxy_read_timeout {delai}s;', f'        proxy_send_timeout {delai}s;', '    }', '}', '']
    texte = '\n'.join(L)
    if (NGINX / protection.REFUS).is_file():
        texte = protection.inserer_inclusion(texte)
    return f'sites-available/{nom}', texte


def ports_de(texte):
    """Ports des blocs qui servent un contenu (les simples redirections ne comptent pas)."""
    return {integration.port_de(n)
            for srv in gestion_certs.serveurs(analyser(texte)) if not gestion_certs.est_redirection(srv)
            for n in srv['enfants'] if n['nom'] == 'listen'}


def changements_nouveau_site(rel, texte):
    """Nouveau domaine : son fichier dans sites-available et le lien qui l'active.
    Domaine qui a déjà son fichier (autre port, par exemple) : le bloc y est ajouté."""
    nom = rel.split('/', 1)[1]
    p = NGINX / rel
    if p.is_file():
        octets = p.read_bytes()
        ancien = decoder(octets)[0].replace('\r\n', '\n')
        communs = ports_de(ancien) & ports_de(texte)
        if communs:
            raise Refus(f'{nom} a déjà un site sur le port {", ".join(map(str, sorted(communs)))} : '
                        f'modifiez le fichier {rel}.', 409)
        return {rel: convertir_texte(ancien.rstrip('\n') + '\n\n' + texte, octets)}
    if os.path.lexists(NGINX / 'sites-enabled' / nom):
        raise Refus(f'sites-enabled/{nom} existe déjà : désactivez-le d’abord pour le ranger dans sites-available.', 409)
    return {rel: texte.encode(), f'sites-enabled/{nom}': lien_vers(nom)}


# ---------- API ----------

def api_get(route, q):
    if route == 'etat':
        fichiers, off = liste_fichiers()
        actif, _ = lancer(CMD_ACTIF)
        ok, sortie = lancer(CMD_TEST)
        return {'fichiers': fichiers, 'desactives': off, 'actif': actif, 'valide': ok, 'test': sortie}
    if route == 'fichier':
        rel = q.get('p', [''])[0]
        _, octets = lire(rel)
        texte, enc = decoder(octets)
        texte = texte.replace('\r\n', '\n')
        try:
            arbre, erreur = analyser(texte), ''
        except ErreurConfig as e:
            arbre, erreur = [], str(e)
        return {'contenu': texte, 'empreinte': empreinte(octets), 'encodage': enc,
                'arbre': arbre, 'erreur': erreur}
    if route == 'tache':
        depuis = q.get('depuis', ['0'])[0]
        t = taches.lire(q.get('id', [''])[0], int(depuis) if depuis.isdigit() else 0)
        if t is None:
            raise Refus('Opération introuvable (le panneau a peut-être redémarré).', 404)
        return t
    if route == 'certificats':
        if taches.en_cours():                 # ne pas attendre la fin pour répondre
            return {'tache': taches.en_cours()}
        with verrou:
            return gestion_certs.vue(sys.modules[__name__])
    if route == 'acces':
        return acces.consulter(q)
    if route == 'journal':
        try:
            taille = JOURNAL_ERREURS.stat().st_size
        except OSError:
            taille = 0
        return {'texte': '\n'.join(lire_depuis(max(0, taille - 60_000)).splitlines()[-200:])}
    if route == 'protection':
        return protection.vue(sys.modules[__name__])
    if route == 'bannissement':
        return bannissement.vue()
    if route == 'oidc':
        return oidc.vue()
    if route == 'historique':
        res = []
        for t in sorted((DONNEES / 'historique').glob('*.json'), reverse=True)[:100]:
            d = json.loads(t.read_text())
            res.append({'id': t.stem, 'motif': d['motif'], 'fichiers': list(d['fichiers'])})
        return {'entrees': res}
    raise Refus('Inconnu', 404)


def encoder(texte, enc):
    try:
        return texte.encode(enc)
    except UnicodeEncodeError:
        raise Refus(f'Ce fichier est en {enc} : un caractère saisi n’existe pas dans cet encodage.')


def convertir_texte(texte, original):
    _, enc = decoder(original)
    texte = texte.replace('\r\n', '\n')
    if b'\r\n' in original:
        texte = texte.replace('\n', '\r\n')
    return encoder(texte, enc)


def api_post(route, c):
    if route == 'tester':
        ok, sortie = lancer(CMD_TEST)
        return {'message': 'Configuration valide.' if ok else 'Configuration INVALIDE.', 'detail': sortie, 'ok': ok}
    if route == 'apercu-site':
        rel, texte = generer_site(c)
        return {'chemin': rel, 'contenu': texte}
    if route in gestion_certs.SUIVIES:
        def travail():
            with verrou:
                return gestion_certs.ACTIONS[route](sys.modules[__name__], c)
        return {'tache': taches.demarrer(gestion_certs.SUIVIES[route], travail, Refus)}
    if route == 'oidc-tester':             # appel réseau : hors du verrou
        return oidc.tester(Refus)
    if taches.en_cours() and route != 'deconnexion':
        raise Refus('Un certificat est en cours de traitement : attendez la fin.', 409)
    with verrou:
        if route in gestion_certs.ACTIONS:
            return gestion_certs.ACTIONS[route](sys.modules[__name__], c)
        if route == 'protection-appliquer':
            ici = sys.modules[__name__]
            avant = protection.lire_reglages(ici)['ips_autorisees']
            res = protection.appliquer(ici, c)
            if protection.lire_reglages(ici)['ips_autorisees'] != avant:
                bannissement.suivre_autorisations(ici)
            return res
        if route == 'protection-tester':
            return protection.tester(sys.modules[__name__], c)
        if route == 'bannissement-appliquer':
            return bannissement.appliquer(sys.modules[__name__], c)
        if route == 'bannissement-debannir':
            return bannissement.debannir(sys.modules[__name__], c)
        if route == 'oidc-enregistrer':
            return oidc.enregistrer(c, Refus)
        if route == 'bloquer-ip':
            return protection.bloquer_ip(sys.modules[__name__], c)
        if route == 'enregistrer':
            rel = c.get('p')
            _, octets = lire(rel, c.get('empreinte', ''))
            return transaction({rel: convertir_texte(c['contenu'], octets)}, f'Édition de {rel}')
        if route == 'champs':
            rel = c.get('p')
            _, octets = lire(rel, c.get('empreinte', ''))
            texte = decoder(octets)[0].replace('\r\n', '\n')
            nouveau = appliquer_operations(texte, c.get('operations', []))
            return transaction({rel: convertir_texte(nouveau, octets)}, f'Champs de {rel}')
        if route == 'creer-site':
            rel, texte = generer_site(c)
            chemin_sur(rel)
            existait = (NGINX / rel).is_file()
            res = transaction(changements_nouveau_site(rel, texte), f'Création dans {rel}')
            if existait and est_inactif(rel):
                res['message'] += ' Ce fichier est désactivé : activez-le avec son interrupteur.'
            return res | {'chemin': rel}
        if route in ('desactiver', 'supprimer'):
            rel = c.get('p')
            p, _ = lire(rel, c.get('empreinte', ''))
            if rel == 'nginx.conf':
                raise Refus('nginx.conf est indispensable.')
            if route == 'supprimer':
                liens = liens_de(p) if rel.startswith('sites-available/') else []
                return transaction(dict.fromkeys(liens + [rel]), f'Suppression de {rel}')
            if rel.startswith(('sites-available/', 'sites-enabled/')):
                return basculer(rel, False)
            garde = DONNEES / 'desactives' / (rel.replace('/', '__') + '.off')
            if garde.exists():
                raise Refus('Une version désactivée de ce fichier existe déjà.', 409)
            garde.parent.mkdir(parents=True, exist_ok=True)
            garde.write_text(json.dumps(etat_fichier(p)))
            try:
                return transaction({rel: None}, f'Désactivation de {rel}')
            except Exception:
                garde.unlink()
                raise
        if route == 'activer':
            rel = c.get('p')
            p = chemin_sur(rel)
            garde = DONNEES / 'desactives' / (rel.replace('/', '__') + '.off')
            if rel.startswith('sites-available/') and p.is_file():
                return basculer(rel, True)
            if not garde.is_file() or p.exists():
                raise Refus('Réactivation impossible (fichier absent ou déjà présent).', 409)
            etat = json.loads(garde.read_text())
            if 'lien' in etat:
                p.symlink_to(etat['lien'])
                try:
                    res = transaction({rel: p.read_bytes()}, f'Réactivation de {rel}')
                except Exception:
                    p.unlink(missing_ok=True)
                    raise
            else:
                res = transaction({rel: base64.b64decode(etat['contenu'])}, f'Réactivation de {rel}')
            garde.unlink()
            return res
        if route == 'restaurer':
            ident = c.get('id', '')
            if not re.fullmatch(r'[0-9-]+', ident):
                raise Refus('Identifiant invalide')
            t = DONNEES / 'historique' / f'{ident}.json'
            if not t.is_file():
                raise Refus('Sauvegarde introuvable', 404)
            changements = {}
            for rel, e in json.loads(t.read_text())['fichiers'].items():
                p = chemin_sur(rel)
                if e is None:
                    if os.path.lexists(p):
                        changements[rel] = None
                elif 'lien' in e:
                    if not (p.is_symlink() and os.readlink(p) == e['lien']):
                        changements[rel] = Lien(e['lien'])
                else:
                    changements[rel] = base64.b64decode(e['contenu'])
            return transaction(changements, f'Restauration ({ident})')
    raise Refus('Inconnu', 404)


# ---------- authentification ----------

def hacher(mdp, sel):
    return hashlib.pbkdf2_hmac('sha256', mdp.encode(), sel, ITERATIONS)


def definir_mot_de_passe():
    if sys.stdin.isatty():
        utilisateur = input('Utilisateur : ').strip()
        mdp = getpass.getpass('Mot de passe : ')
        if mdp != getpass.getpass('Confirmation : '):
            sys.exit('Les mots de passe diffèrent.')
    else:
        utilisateur, mdp = sys.stdin.readline().strip(), sys.stdin.readline().rstrip('\n')
    if not utilisateur or len(mdp) < 8:
        sys.exit('Utilisateur vide ou mot de passe de moins de 8 caractères.')
    sel = secrets.token_bytes(16)
    AUTH.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(AUTH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump({'utilisateur': utilisateur, 'sel': sel.hex(), 'hache': hacher(mdp, sel).hex()}, f)
    print('Identifiants enregistrés.')


def hote_autorise(hote):
    """Protège du « DNS rebinding » : cette attaque passe par un nom de domaine, jamais par
    une adresse IP. Une adresse privée est donc acceptée, un nom doit être déclaré."""
    if hote in HOTES:
        return True
    try:
        a = ipaddress.ip_address(hote.strip('[]'))
    except ValueError:
        return False
    return any(a in r for r in RESEAUX)


def connexion(ip, c):
    with verrou_auth:
        recents = [t for t in echecs.get(ip, []) if time.time() - t < 300]
        if len(recents) >= 5:
            raise Refus('Trop d’essais. Réessayez dans 5 minutes.', 429)
        a = json.loads(AUTH.read_text())
        bon = hmac.compare_digest(hacher(str(c.get('mdp', '')), bytes.fromhex(a['sel'])).hex(), a['hache'])
        bon &= hmac.compare_digest(str(c.get('utilisateur', '')).encode(), a['utilisateur'].encode())
        if not bon:
            echecs[ip] = recents + [time.time()]
            raise Refus('Identifiants incorrects.', 401)
        echecs.pop(ip, None)
    return ouvrir_session()


def ouvrir_session():
    jeton, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    sessions[jeton] = {'csrf': csrf, 'vu': time.time()}
    return jeton, csrf


# ---------- HTTP ----------

def adresses_transmises(entetes):
    """Adresses des visiteurs annoncées par un reverse proxy (X-Forwarded-For, X-Real-IP, Forwarded)."""
    vues = []
    for nom in ('X-Forwarded-For', 'X-Real-IP'):
        for valeur in entetes.get_all(nom) or []:
            vues += [v.strip() for v in valeur.split(',') if v.strip()]
    for valeur in entetes.get_all('Forwarded') or []:
        for m in re.finditer(r'for=("?)\[?([^\]";,]+)', valeur, re.I):
            vues.append(m.group(2))
    propres = []
    for v in vues:
        v = v.strip('"')
        if v.startswith('[') and ']' in v:          # [IPv6]:port
            v = v[1:v.index(']')]
        elif v.count(':') == 1:                     # IPv4:port
            v = v.split(':')[0]
        if v.lower().startswith('::ffff:'):
            v = v[7:]
        propres.append(v)
    return propres


STATIQUES = {'/': ('index.html', 'text/html'), '/app.js': ('app.js', 'text/javascript'),
             '/aide.js': ('aide.js', 'text/javascript'), '/blocage.js': ('blocage.js', 'text/javascript'), '/acces.js': ('acces.js', 'text/javascript'), '/parametres.js': ('parametres.js', 'text/javascript'), '/style.css': ('style.css', 'text/css'),
             '/logo.svg': ('logo.svg', 'image/svg+xml')}


class Gestionnaire(BaseHTTPRequestHandler):
    server_version = 'PanneauProxy'
    sys_version = ''
    timeout = 30

    def envoyer(self, code, corps, type_='application/json', cookie=None):
        if not isinstance(corps, bytes):
            corps = json.dumps(corps).encode()
        self.send_response(code)
        for k, v in (('Content-Type', type_ + '; charset=utf-8'), ('Content-Length', str(len(corps))),
                     ('Cache-Control', 'no-store'), ('X-Frame-Options', 'DENY'),
                     ('X-Content-Type-Options', 'nosniff'), ('Referrer-Policy', 'no-referrer'),
                     ('Content-Security-Policy', "default-src 'self'; frame-ancestors 'none'")):
            self.send_header(k, v)
        if cookie:
            self.send_header('Set-Cookie', cookie)
        self.end_headers()
        self.wfile.write(corps)

    def rediriger(self, url, *cookies):
        self.send_response(302)
        for k, v in (('Location', url), ('Content-Length', '0'), ('Cache-Control', 'no-store'),
                     ('Referrer-Policy', 'no-referrer')):
            self.send_header(k, v)
        for c in cookies:
            self.send_header('Set-Cookie', c)
        self.end_headers()

    def oidc(self, route, q):
        """Connexion par OpenID Connect : routes accessibles sans session."""
        if route == 'info':
            return self.envoyer(200, oidc.info())
        lien = f'{oidc.COOKIE}=; Path=/api/oidc/; Max-Age=0; Secure; HttpOnly; SameSite=Lax'
        try:
            if route == 'debut':
                retour = f"https://{self.headers.get('Host')}{oidc.CHEMIN_RETOUR}"
                url, valeur = oidc.commencer(retour)
                return self.rediriger(url, f'{oidc.COOKIE}={valeur}; Path=/api/oidc/; Max-Age={oidc.DELAI}; '
                                           'Secure; HttpOnly; SameSite=Lax')
            if route == 'retour':
                m = re.search(rf'(?:^|;\s*){oidc.COOKIE}=([\w-]+)', self.headers.get('Cookie') or '')
                nom = oidc.terminer({k: v[0] for k, v in q.items()}, m.group(1) if m else '')
                jeton, _ = ouvrir_session()
                self.log_message('connexion OpenID Connect de %s', nom)
                return self.rediriger('/', lien, f'__Host-rp={jeton}; Path=/; Secure; HttpOnly; SameSite=Strict')
        except oidc.ErreurOidc as e:
            self.log_message('connexion OpenID Connect refusée : %s', e)
            return self.rediriger('/?erreur_oidc=' + quote(str(e)[:400]), lien)
        raise Refus('Inconnu', 404)

    def controler_origine(self):
        ip = ipaddress.ip_address(self.client_address[0])
        if not any(ip in r for r in RESEAUX):
            raise Refus('Accès réservé au réseau local.', 403)
        # Derrière un reverse proxy, l'adresse vue est celle du proxy : on vérifie aussi
        # celles qu'il transmet, sinon un visiteur d'Internet passerait pour un voisin.
        for adresse in adresses_transmises(self.headers):
            try:
                a = ipaddress.ip_address(adresse)
            except ValueError:
                raise Refus('Accès réservé au réseau local.', 403)
            if not any(a in r for r in RESEAUX):
                raise Refus('Accès réservé au réseau local.', 403)
        hote = (self.headers.get('Host') or '').rsplit(':', 1)[0].lower()
        if not hote_autorise(hote):
            raise Refus('Nom d’hôte non autorisé.', 403)

    def session(self):
        m = re.search(r'(?:^|;\s*)__Host-rp=([\w-]+)', self.headers.get('Cookie') or '')
        s = sessions.get(m.group(1)) if m else None
        if not s or time.time() - s['vu'] > DUREE_SESSION:
            raise Refus('Connexion requise.', 401)
        s['vu'] = time.time()
        return m.group(1), s

    def traiter(self, fonction):
        try:
            self.controler_origine()
            fonction()
        except Refus as e:
            self.envoyer(e.code, {'erreur': str(e), 'detail': e.detail})
        except ErreurConfig as e:
            self.envoyer(422, {'erreur': str(e)})
        except Exception as e:
            self.log_error('%r', e)
            self.envoyer(500, {'erreur': f'Erreur interne : {e}'})

    def do_GET(self):
        def f():
            url = urlparse(self.path)
            if url.path in STATIQUES:
                nom, type_ = STATIQUES[url.path]
                return self.envoyer(200, (ICI / 'static' / nom).read_bytes(), type_)
            if not url.path.startswith('/api/'):
                raise Refus('Inconnu', 404)
            if url.path.startswith('/api/oidc/'):
                return self.oidc(url.path[10:], parse_qs(url.query))
            _, s = self.session()
            route = url.path[5:]
            if route == 'session':
                return self.envoyer(200, {'csrf': s['csrf']})
            self.envoyer(200, api_get(route, parse_qs(url.query)))
        self.traiter(f)

    def do_POST(self):
        def f():
            n = int(self.headers.get('Content-Length') or 0)
            if not 0 <= n <= 1_000_000:
                raise Refus('Requête trop grande', 413)
            if self.headers.get_content_type() != 'application/json':
                raise Refus('JSON attendu', 415)
            c = json.loads(self.rfile.read(n) or b'{}')
            attributs = 'Path=/; Secure; HttpOnly; SameSite=Strict'
            if self.path == '/api/connexion':
                jeton, csrf = connexion(self.client_address[0], c)
                return self.envoyer(200, {'csrf': csrf}, cookie=f'__Host-rp={jeton}; {attributs}')
            jeton, s = self.session()
            if not hmac.compare_digest((self.headers.get('X-CSRF') or '').encode(), s['csrf'].encode()):
                raise Refus('Jeton de sécurité invalide.', 403)
            if self.path == '/api/deconnexion':
                sessions.pop(jeton, None)
                return self.envoyer(200, {}, cookie=f'__Host-rp=; Max-Age=0; {attributs}')
            if not self.path.startswith('/api/'):
                raise Refus('Inconnu', 404)
            self.envoyer(200, api_post(self.path[5:], c))
        self.traiter(f)


class Serveur(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, *a):
        super().__init__(*a)
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_2
        self.tls.load_cert_chain(TLS_CERT, TLS_CLE)

    def get_request(self):
        s, a = self.socket.accept()
        s.settimeout(30)
        # La poignée de main se fait dans le fil du client, sans bloquer les autres.
        return self.tls.wrap_socket(s, server_side=True, do_handshake_on_connect=False), a


if __name__ == '__main__':
    if sys.argv[1:] == ['protection-init']:
        # À l'installation : écrit (ou réécrit) les règles de blocage et les inclut dans les sites.
        ici = sys.modules[__name__]
        try:
            # Les sites ne sont modifiés que s'ils étaient déjà protégés (mise à jour du panneau).
            print(protection.appliquer(ici, protection.lire_reglages(ici), 'Mise en place du blocage',
                                       inclure=protection.deja_inclus(ici))['message'])
        except Refus as e:
            sys.exit(f'{e}\n{e.detail}')
    elif sys.argv[1:] == ['protection-retirer']:
        # À la désinstallation : enlève des sites tout ce que le panneau y a ajouté.
        ici = sys.modules[__name__]
        try:
            print(protection.retirer(ici)['message'])
        except Refus as e:
            sys.exit(f'{e}\n{e.detail}')
    elif sys.argv[1:] == ['mot-de-passe']:
        definir_mot_de_passe()
    else:
        Serveur((ADRESSE, PORT), Gestionnaire).serve_forever()
