"""Certificats : liste, création, renouvellement et suppression (avec la config associée).

Chaque fonction reçoit « s », le module serveur (chemins, transaction, erreurs).
"""
import base64, datetime, hashlib, ipaddress, json, os, re, shlex, shutil, ssl, time
from pathlib import Path

import integration
import taches
from analyseur import ErreurConfig, analyser, appliquer_operations, parcourir

SUFFIXE_LOCAL = ' (local)'
DOMAINE = r'(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}'
NOM_LOCAL = r'[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?|[0-9a-f:]+'
MINUTERIE = 'certbot-renouvellement.timer'
DIRECTIVES_REDIRECTION = {'listen', 'server_name', 'return', 'if', 'root', 'index'}


def certbot_cmd():
    return shlex.split(os.environ.get(
        'RP_CMD_CERTBOT',
        # Unité séparée : certbot a besoin d'Internet, pas le panneau.
        # PYTHONUNBUFFERED : les lignes arrivent au fil de l'eau dans la console.
        '/usr/bin/systemd-run --quiet --wait --pipe --collect -p RuntimeMaxSec=280 '
        '--setenv=PYTHONUNBUFFERED=1 ' + (shutil.which('certbot') or '/usr/bin/certbot')))


def systemctl_cmd():
    return shlex.split(os.environ.get('RP_CMD_SYSTEMCTL', '/usr/bin/systemctl'))


def dossier_le(s):
    return s.LETSENCRYPT.parent


# ---------- liste ----------

def paires(s):
    res = []
    if s.LETSENCRYPT.is_dir():
        for d in sorted(s.LETSENCRYPT.iterdir()):
            if (d / 'fullchain.pem').exists():
                res.append((d.name, 'letsencrypt', d / 'fullchain.pem', d / 'privkey.pem'))
    for c in sorted((s.NGINX / 'certs').glob('*.crt')):
        if c.with_suffix('.key').exists():
            res.append((c.stem + SUFFIXE_LOCAL, 'local', c, c.with_suffix('.key')))
    return res


def infos_x509(s, cert):
    ok, sortie = s.lancer(['openssl', 'x509', '-noout', '-enddate', '-subject', '-ext', 'subjectAltName',
                           '-nameopt', 'RFC2253', '-in', str(cert)])
    jours, fin, noms = None, '', []
    m = re.search(r'^notAfter=(.+)$', sortie, re.M)
    if m:
        t = ssl.cert_time_to_seconds(m.group(1))
        jours = int((t - time.time()) // 86400)
        fin = datetime.date.fromtimestamp(t).strftime('%d/%m/%Y')
    noms = re.findall(r'(?:DNS|IP Address):([^,\s]+)', sortie)
    if not noms:
        noms = re.findall(r'^subject=.*?CN=([^,\n]+)', sortie, re.M)
    return jours, fin, noms


def lister(s):
    res = []
    for nom, genre, cert, cle in paires(s):
        jours, fin, noms = infos_x509(s, cert)
        res.append({'nom': nom, 'type': genre, 'cert': str(cert), 'cle': str(cle),
                    'jours': jours, 'expire': fin, 'domaines': noms})
    return res


def trouver(s, nom):
    for n, genre, cert, cle in paires(s):
        if n == nom:
            return {'nom': n, 'type': genre, 'cert': cert, 'cle': cle,
                    'base': n.removesuffix(SUFFIXE_LOCAL)}
    raise s.Refus('Certificat introuvable', 404)


def auto_actif(s):
    ok, sortie = s.lancer(systemctl_cmd() + ['is-enabled', MINUTERIE])
    return ok and sortie.startswith('enabled')


def compte_existant(s):
    d = dossier_le(s) / 'accounts' / 'acme-v02.api.letsencrypt.org'
    return d.is_dir() and any(p.is_file() for p in d.rglob('regr.json'))


def vue(s):
    certs = lister(s)
    for c in certs:
        c['utilise_par'] = [x['fichier'] for x in plan_suppression(s, trouver(s, c['nom']))['fichiers']]
    return {'certificats': certs, 'auto': auto_actif(s), 'compte': compte_existant(s)}


# ---------- recherche des usages et suppression ----------

def references(s, info):
    """Renvoie une fonction : cette directive pointe-t-elle vers ce certificat ?"""
    if info['type'] == 'letsencrypt':
        racines = [str(s.LETSENCRYPT / info['base']), str(dossier_le(s) / 'archive' / info['base'])]
        test = lambda p: any(p.startswith(r + '/') for r in racines)
    else:
        exacts = {os.path.normpath(info['cert']), os.path.normpath(info['cle'])}
        test = lambda p: p in exacts

    def utilise(n):
        for a in n['args'].split():
            a = a.strip('"\'')
            if '/' not in a and not a.endswith(('.pem', '.crt', '.key')):
                continue
            if test(os.path.normpath(os.path.join(s.NGINX, a))):
                return True
        return False
    return utilise


def noms_de(serveur):
    return {x for n in serveur['enfants'] if n['nom'] == 'server_name' for x in n['args'].split() if x != '_'}


def a_du_ssl(serveur):
    return any(n['nom'] == 'listen' and 'ssl' in n['args'].split() for n in serveur['enfants'])


def est_redirection(serveur):
    """Bloc qui ne fait que renvoyer vers HTTPS (ou le bloc « return 404 » de Certbot)."""
    # La ligne du blocage, présente partout, ne change pas la nature du bloc.
    tous = [n for n in parcourir(serveur['enfants'])
            if not (n['nom'] == 'include' and n['args'].endswith('rp-protection.conf'))]
    if any(n['nom'] not in DIRECTIVES_REDIRECTION for n in tous):
        return False
    return any(n['nom'] == 'return' and re.match(r'30[1278]\s+https://', n['args']) for n in tous)


def serveurs(noeuds):
    for n in parcourir(noeuds):
        if n['nom'] == 'server' and n['bloc']:
            yield n


def titre(serveur):
    ecoute = ' | '.join(n['args'] for n in serveur['enfants'] if n['nom'] == 'listen') or '80'
    return f"{' '.join(sorted(noms_de(serveur))) or '(sans nom)'} — écoute {ecoute}"


def sources(s):
    """(étiquette, chemin réel, texte, désactivé) de chaque fichier de configuration."""
    vus = set()
    candidats = [s.NGINX / r for r in s.RACINE]
    for d in s.DOSSIERS:
        candidats += sorted((s.NGINX / d).glob('*'))
    # Les fichiers réels d'abord : un lien et sa cible ne sont traités qu'une fois.
    for p in sorted(candidats, key=lambda p: p.is_symlink()):
        if not p.is_file() or p.name.endswith(('.key', '.pem')):
            continue
        reel = p.resolve()
        if reel in vus:
            continue
        vus.add(reel)
        yield p.relative_to(s.NGINX).as_posix(), p, s.decoder(p.read_bytes())[0], False
    for g in sorted((s.DONNEES / 'desactives').glob('*.off')):
        etat = json.loads(g.read_text())
        if 'contenu' in etat:
            texte = s.decoder(base64.b64decode(etat['contenu']))[0]
            yield g.name[:-4].replace('__', '/'), g, texte, True


def plan_suppression(s, info):
    utilise = references(s, info)
    analyses, morts, couverts = [], set(), set()
    for etiquette, chemin, texte, desactive in sources(s):
        texte = texte.replace('\r\n', '\n')
        try:
            arbre = analyser(texte)
        except ErreurConfig:
            if info['base'] in texte:
                raise s.Refus(f'{etiquette} est illisible et mentionne ce certificat : corrigez-le d’abord.')
            continue
        retires = {}
        for srv in serveurs(arbre):
            if any(utilise(n) for n in parcourir(srv['enfants'])):
                retires[srv['id']] = srv
                morts |= noms_de(srv)
        dedans = {n['id'] for r in retires.values() for n in parcourir(r['enfants'])}
        isoles = [n for n in parcourir(arbre) if utilise(n) and n['id'] not in dedans and n['id'] not in retires]
        analyses.append((etiquette, chemin, texte, desactive, arbre, retires, isoles))
    # Un domaine encore servi en HTTPS avec un autre certificat garde sa redirection.
    for a in analyses:
        for srv in serveurs(a[4]):
            if srv['id'] not in a[5] and a_du_ssl(srv) and not a[3] and not s.est_inactif(a[0]):
                couverts |= noms_de(srv)
    fichiers = []
    for etiquette, chemin, texte, desactive, arbre, retires, isoles in analyses:
        for srv in serveurs(arbre):
            noms = noms_de(srv)
            if srv['id'] not in retires and noms and noms <= morts - couverts and est_redirection(srv):
                retires[srv['id']] = srv
        if not retires and not isoles:
            continue
        ops = [{'op': 'supprimer', 'id': i} for i in retires] + [{'op': 'supprimer', 'id': n['id']} for n in isoles]
        nouveau = appliquer_operations(texte, ops)
        vide = not analyser(nouveau) and etiquette not in s.RACINE
        fichiers.append({'fichier': etiquette, 'chemin': chemin, 'desactive': desactive,
                         'blocs': [titre(r) for r in retires.values()],
                         'directives': [f"{n['nom']} {n['args']}" for n in isoles],
                         'fichier_supprime': vide, 'avant': texte, 'apres': nouveau})
    signature = json.dumps([str(info['cert'])] + [[f['fichier'], f['desactive'], f['avant'], f['apres']] for f in fichiers])
    return {'fichiers': fichiers, 'empreinte': hashlib.sha256(signature.encode()).hexdigest()}


def apercu_suppression(s, c):
    info = trouver(s, c.get('nom'))
    plan = plan_suppression(s, info)
    cles = ('fichier', 'desactive', 'blocs', 'directives', 'fichier_supprime')
    return {'nom': info['nom'], 'type': info['type'], 'empreinte': plan['empreinte'],
            'fichiers': [{k: f[k] for k in cles} for f in plan['fichiers']]}


def supprimer(s, c):
    info = trouver(s, c.get('nom'))
    if c.get('confirmation') != info['base']:
        raise s.Refus('Confirmation incorrecte : recopiez exactement le nom du certificat.')
    plan = plan_suppression(s, info)
    if c.get('empreinte') != plan['empreinte']:
        raise s.Refus('La configuration a changé depuis l’aperçu. Relancez la suppression.', 409)

    changements = {}
    for f in plan['fichiers']:
        if f['desactive']:
            continue
        original = f['chemin'].read_bytes()
        changements[f['fichier']] = None if f['fichier_supprime'] else s.convertir_texte(f['apres'], original)
        if f['fichier_supprime']:
            # Retire aussi les liens qui pointaient vers le fichier supprimé.
            for d in s.DOSSIERS:
                for lien in (s.NGINX / d).glob('*'):
                    if lien.is_symlink() and lien.resolve() == f['chemin'].resolve():
                        changements = {lien.relative_to(s.NGINX).as_posix(): None} | changements
    if changements:
        s.transaction(changements, f'Retrait de la config du certificat {info["base"]}')

    # Avant de détruire le certificat : plus rien de chargé ne doit s'en servir.
    ok, dump = s.lancer(s.CMD_DUMP)
    utilise = references(s, info)
    actives = [l for l in dump.splitlines() if re.match(r'\s*\w*ssl\w*certificate\w*\s', l)
               and utilise({'args': l.strip().rstrip(';').split(None, 1)[-1]})]
    if not ok or actives:
        raise s.Refus('Le certificat est encore utilisé ailleurs : il n’a pas été supprimé.', 409, '\n'.join(actives or [dump]))

    if info['type'] == 'letsencrypt':
        ok, sortie = s.lancer(certbot_cmd() + ['delete', '--cert-name', info['base'], '--non-interactive'], 300)
        if not ok:
            raise s.Refus('La configuration a été retirée, mais Certbot n’a pas pu supprimer le certificat. '
                          'Vous pouvez relancer la suppression.', 500, sortie)
    else:
        info['cert'].unlink()
        info['cle'].unlink()
        sortie = ''

    for f in plan['fichiers']:
        if f['desactive']:
            if f['fichier_supprime']:
                f['chemin'].unlink()
            else:
                octets = base64.b64decode(json.loads(f['chemin'].read_text())['contenu'])
                nouveau = s.convertir_texte(f['apres'], octets)
                f['chemin'].write_text(json.dumps({'contenu': base64.b64encode(nouveau).decode()}))
    return {'message': f'Certificat {info["base"]} supprimé, ainsi que la configuration qui l’utilisait.', 'detail': sortie}


# ---------- Certbot : préservation de la config ----------

def photographier(s):
    return {p.relative_to(s.NGINX).as_posix(): s.etat_fichier(p)
            for e, p, _, off in sources(s) if not off}


def avec_filet(s, args, motif):
    """Lance Certbot (qui peut réécrire la config), garde un retour arrière, vérifie Nginx."""
    avant = photographier(s)
    # -v : Certbot détaille chaque étape dans la console.
    commande = args + ['-v']
    taches.etape('Lancement : certbot ' + ' '.join(commande))
    ok, sortie = taches.executer_en_direct(certbot_cmd() + commande, 300)
    taches.etape('Certbot a terminé ' + ('sans erreur' if ok else 'avec une erreur') + '. Vérification de la configuration Nginx…')
    modifies = {r: e for r, e in avant.items() if s.etat_fichier(s.NGINX / r) != e}
    valide, test = s.lancer(s.CMD_TEST)
    taches.noter(test + '\n')
    if not valide:
        for r, e in modifies.items():
            s.remettre(s.NGINX / r, e)
        s.lancer(s.CMD_RECHARGE)
        raise s.Refus('Certbot a produit une configuration invalide : elle a été annulée.', 422, sortie + '\n' + test)
    if modifies:
        s.sauver_historique(motif, modifies)
    return ok, sortie, list(modifies)


def recharger(s, sortie):
    taches.etape('Rechargement de Nginx')
    ok, r = s.lancer(s.CMD_RECHARGE)
    if not ok:
        raise s.Refus('Le certificat est à jour mais Nginx n’a pas pu être rechargé.', 500, sortie + '\n' + r)


# ---------- renouvellement ----------

def renouveler(s, c):
    mode = c.get('mode', 'normal')
    if mode not in ('normal', 'test', 'forcer'):
        raise s.Refus('Mode inconnu')
    tous = c.get('nom') is None
    info = None if tous else trouver(s, c['nom'])
    if info and info['type'] == 'local':
        if mode == 'test':
            raise s.Refus('Pas de simulation pour un certificat local.')
        return regenerer_local(s, info)
    args = ['renew', '--non-interactive', '--no-random-sleep-on-renew']
    if info:
        args += ['--cert-name', info['base']]
    if mode == 'test':
        args += ['--dry-run']
    if mode == 'forcer':
        if tous:
            raise s.Refus('Le renouvellement forcé se fait un certificat à la fois.')
        args += ['--force-renewal']
    ok, sortie, _ = avec_filet(s, args, 'Renouvellement Certbot')
    if not ok:
        raise s.Refus('Certbot a signalé un échec (détail ci-dessous).', 502, sortie)
    if mode == 'test':
        return {'message': 'Simulation réussie : le renouvellement fonctionnera. Rien n’a été remplacé.', 'detail': sortie}
    recharger(s, sortie)
    return {'message': 'Certbot a terminé et Nginx est rechargé. Les certificats pas encore à échéance ne sont pas remplacés.',
            'detail': sortie}


# ---------- création ----------

def liste_domaines(s, valeur, motif):
    noms = list(dict.fromkeys(str(valeur or '').lower().split()))
    if not noms or len(noms) > 50:
        raise s.Refus('Indiquez au moins un nom de domaine.')
    for n in noms:
        if not re.fullmatch(motif, n):
            raise s.Refus(f'Nom de domaine invalide : « {n} »')
    return noms


def creer_letsencrypt(s, c):
    domaines = liste_domaines(s, c.get('domaines'), DOMAINE)
    if any(d.endswith(('.lan', '.local', '.home', '.internal')) for d in domaines):
        raise s.Refus('Let’s Encrypt ne délivre rien pour un domaine local : créez un certificat local.')
    nom = domaines[0]
    if (s.LETSENCRYPT / nom).exists():
        raise s.Refus('Un certificat de ce nom existe déjà : utilisez « Renouveler », ou supprimez-le.', 409)
    test = bool(c.get('test'))
    if not c.get('conditions'):
        raise s.Refus('Vous devez accepter les conditions d’utilisation de Let’s Encrypt.')
    cert, cle = s.LETSENCRYPT / nom / 'fullchain.pem', s.LETSENCRYPT / nom / 'privkey.pem'
    prevu = []
    if c.get('ajouter'):
        # Vérifié AVANT de demander le certificat, pour ne pas consommer les quotas pour rien.
        _, prevu = integration.planifier(s, domaines, domaines, c, cert, cle)
        taches.etape('Ce qui sera ajouté à la configuration')
        taches.noter('\n'.join(prevu) + '\n')
    # Certbot obtient seulement le certificat : c'est le panneau qui écrit la configuration.
    args = ['certonly', '--nginx']
    args += ['--non-interactive', '--agree-tos', '--cert-name', nom]
    for d in domaines:
        args += ['-d', d]
    email = str(c.get('email') or '').strip()
    if email:
        if not re.fullmatch(r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}', email):
            raise s.Refus('Adresse e-mail invalide.')
        if not compte_existant(s):
            args += ['--email', email, '--no-eff-email']
    elif not compte_existant(s):
        raise s.Refus('Une adresse e-mail est nécessaire pour créer le compte Let’s Encrypt.')
    if test:
        args += ['--dry-run']
    ok, sortie, modifies = avec_filet(s, args, f'Nouveau certificat {nom}')
    if not ok:
        raise s.Refus('Certbot n’a pas obtenu le certificat. Vérifiez que le domaine pointe vers votre box '
                      'et que le port 80 est redirigé vers le proxy.', 502, sortie)
    if test:
        return {'message': 'Simulation réussie. AUCUN certificat créé et configuration inchangée : '
                           'décochez « Simulation » et relancez.', 'detail': sortie}
    recharger(s, sortie)
    return {'message': f'Certificat {nom} obtenu' + ajouter_a_la_config(s, c, domaines, domaines, cert, cle), 'detail': sortie}


def ajouter_a_la_config(s, c, domaines, noms_certificat, cert, cle):
    if not c.get('ajouter'):
        return '. Il n’a pas été ajouté à la configuration.'
    try:
        resume = integration.appliquer(s, domaines, noms_certificat, c, cert, cle)
    except s.Refus as e:
        raise s.Refus(f'Le certificat est créé, mais son ajout à la configuration a échoué : {e} '
                      'Corrigez puis utilisez « Ajouter à la config » sur sa ligne.', e.code, e.detail)
    return ' et ajouté à la configuration.' if resume else '. La configuration était déjà à jour.'


def ajouter_existant(s, c):
    info = trouver(s, c.get('nom'))
    _, _, noms = infos_x509(s, info['cert'])
    if str(c.get('domaines') or '').strip():
        domaines = liste_domaines(s, c.get('domaines'), NOM_LOCAL)
        if not all(integration.couvre(noms, d) for d in domaines):
            raise s.Refus('Ce certificat ne couvre pas : ' + ', '.join(d for d in domaines if not integration.couvre(noms, d)))
    else:
        domaines = [n for n in noms if re.search('[a-z]', n) and ':' not in n]
    if not domaines:
        raise s.Refus('Ce certificat ne contient aucun nom de domaine.')
    fin = ajouter_a_la_config(s, c | {'ajouter': True}, domaines, noms, info['cert'], info['cle'])
    return {'message': f'Certificat {info["base"]}' + fin.replace(' et ajouté', ' ajouté')}


def generer_paire(s, noms, jours, cert, cle):
    alt = []
    for n in noms:
        try:
            alt.append(f'IP:{ipaddress.ip_address(n)}')
        except ValueError:
            alt.append(f'DNS:{n}')
    ok, sortie = s.lancer(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', str(jours),
                           '-subj', f'/CN={noms[0][:64]}', '-addext', 'subjectAltName=' + ','.join(alt),
                           '-keyout', str(cle), '-out', str(cert)])
    if not ok:
        raise s.Refus('OpenSSL a échoué.', 500, sortie)
    os.chmod(cle, 0o600)
    os.chmod(cert, 0o644)


def creer_local(s, c):
    nom = str(c.get('nom') or '').strip()
    if not re.fullmatch(r'[a-z0-9][a-z0-9.-]{0,60}', nom):
        raise s.Refus('Nom : minuscules, chiffres, points et tirets.')
    noms = liste_domaines(s, c.get('domaines'), NOM_LOCAL)
    jours = str(c.get('jours') or '825')
    if not jours.isdigit() or not 1 <= int(jours) <= 3650:
        raise s.Refus('Durée : entre 1 et 3650 jours.')
    dossier = s.NGINX / 'certs'
    dossier.mkdir(mode=0o755, exist_ok=True)
    cert, cle = dossier / f'{nom}.crt', dossier / f'{nom}.key'
    if cert.exists() or cle.exists():
        raise s.Refus('Un certificat local porte déjà ce nom.', 409)
    domaines = []
    if c.get('ajouter'):
        # Les adresses IP restent dans le certificat mais ne créent pas de site.
        domaines = [n for n in noms if re.search('[a-z]', n) and ':' not in n]
        if not domaines:
            raise s.Refus('Pour l’ajout automatique, indiquez au moins un nom de domaine (ex. nas.lan).')
        integration.planifier(s, domaines, noms, c, cert, cle)
    generer_paire(s, noms, int(jours), cert, cle)
    taches.noter(f'{cert}\n{cle}\n')
    return {'message': f'Certificat local {nom} créé' + ajouter_a_la_config(s, c, domaines, noms, cert, cle),
            'detail': f'{cert}\n{cle}'}


def regenerer_local(s, info):
    _, _, noms = infos_x509(s, info['cert'])
    if not noms:
        raise s.Refus('Impossible de lire les noms de ce certificat.')
    avant = info['cert'].read_bytes(), info['cle'].read_bytes()

    def annuler():
        info['cert'].write_bytes(avant[0])
        info['cle'].write_bytes(avant[1])
    try:
        generer_paire(s, noms, 825, info['cert'], info['cle'])
        ok, test = s.lancer(s.CMD_TEST)
        if not ok:
            raise s.Refus('Nginx refuse le nouveau certificat : l’ancien a été remis.', 422, test)
        recharger(s, test)
    except Exception:
        annuler()
        s.lancer(s.CMD_RECHARGE)
        raise
    return {'message': f'Certificat local {info["base"]} régénéré pour 825 jours. Les appareils devront '
                       'de nouveau l’accepter.', 'detail': ', '.join(noms)}


def automatique(s, c):
    action = 'enable' if c.get('actif') else 'disable'
    ok, sortie = s.lancer(systemctl_cmd() + [action, '--now', MINUTERIE])
    if not ok:
        raise s.Refus('Impossible de modifier le renouvellement automatique.', 500, sortie)
    return {'message': 'Renouvellement automatique ' + ('activé : vérification deux fois par jour.' if c.get('actif') else 'désactivé.'),
            'detail': sortie}


# Opérations suivies en direct dans la console.
SUIVIES = {'cert-letsencrypt': 'Demande de certificat Let’s Encrypt', 'cert-renouveler': 'Renouvellement de certificat',
           'cert-local': 'Création d’un certificat local', 'cert-ajouter': 'Ajout d’un certificat à la configuration'}

ACTIONS = {'cert-apercu-suppression': apercu_suppression, 'cert-supprimer': supprimer,
           'cert-renouveler': renouveler, 'cert-letsencrypt': creer_letsencrypt,
           'cert-local': creer_local, 'cert-ajouter': ajouter_existant, 'cert-auto': automatique}
