"""Fail2ban : bannit au pare-feu les adresses qui insistent.

Le panneau écrit un seul fichier, /etc/fail2ban/jail.d/nginx-panel.local (ses réglages sont
recopiés en tête, comme pour le blocage). Les filtres, posés par l'installateur, lisent le
journal détaillé du panneau (/var/log/nginx/panneau-acces.log) :
- nginx-panel-refus : pages pièges et robots refusés par le blocage ;
- nginx-panel-erreurs : rafales d'erreurs (404, 401, 403…), typiques des scanners ;
- nginx-panel-debit : dépassements répétés de la limite de requêtes (429).
Le réseau local et les adresses « Toujours autoriser » ne sont jamais bannis.
Seuls les ports web sont fermés à une adresse bannie, sauf pour la prison SSH.
"""
import ipaddress, json, os, re, shutil, subprocess
from pathlib import Path

import acces

DOSSIER = Path(os.environ.get('RP_FAIL2BAN_DIR', '/etc/fail2ban'))
PRISONS = DOSSIER / 'jail.d' / 'nginx-panel.local'
JOURNAL = os.environ.get('RP_PANEL_LOG', '/var/log/nginx/panneau-acces.log')
MARQUE = '# reglages: '
CLIENT = shutil.which('fail2ban-client') or '/usr/bin/fail2ban-client'
RESEAUX_SURS = '127.0.0.0/8 ::1 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 fc00::/7 fe80::/10'

# Prisons du panneau : (nom, réglages par défaut, explication).
PRISONS_WEB = {
    'refus': ('nginx-panel-refus', {'actif': False, 'essais': 2, 'periode': 10, 'duree': 24},
              'Pages pièges et robots d’attaque déjà refusés par le blocage.'),
    'erreurs': ('nginx-panel-erreurs', {'actif': False, 'essais': 30, 'periode': 10, 'duree': 1},
                'Rafales d’erreurs (pages introuvables, connexions refusées) : typique des scanners.'),
    'debit': ('nginx-panel-debit', {'actif': False, 'essais': 20, 'periode': 10, 'duree': 1},
              'Dépassements répétés de la limite de requêtes.'),
}
DEFAUTS = {k: v[1] for k, v in PRISONS_WEB.items()} | {
    'ssh': {'actif': False, 'essais': 5, 'periode': 10, 'duree': 1},
    'recidive': {'actif': False, 'essais': 3, 'periode': 1440, 'duree': 168},
}
# Préréglages proposés à l'écran.
NIVEAUX = {
    'doux': {'refus': (3, 10, 1), 'erreurs': (60, 10, 1), 'debit': (40, 10, 1)},
    'normal': {'refus': (2, 10, 24), 'erreurs': (30, 10, 1), 'debit': (20, 10, 1)},
    'strict': {'refus': (1, 60, 168), 'erreurs': (15, 10, 24), 'debit': (10, 10, 24)},
}


class Erreur(Exception):
    pass


def client(*args, delai=20):
    try:
        p = subprocess.run([CLIENT, *args], capture_output=True, timeout=delai)
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, str(e)
    return p.returncode == 0, (p.stdout + p.stderr).decode('utf-8', 'replace').strip()


def installe():
    return Path(CLIENT).is_file() and (DOSSIER / 'filter.d' / 'nginx-panel-refus.conf').is_file()


def actif():
    ok, _ = client('ping', delai=5)
    return ok


# ---------- réglages ----------

def lire():
    r = json.loads(json.dumps(DEFAUTS))
    try:
        for ligne in PRISONS.read_text('utf-8').splitlines():
            if ligne.startswith(MARQUE):
                lu = json.loads(ligne[len(MARQUE):])
                for k in r:
                    if isinstance(lu.get(k), dict):
                        r[k] |= {c: lu[k][c] for c in r[k] if c in lu[k]}
                break
    except (OSError, ValueError):
        pass
    return r


def valider(c, Refus):
    r = lire()
    for k in r:
        v = c.get(k)
        if not isinstance(v, dict):
            continue
        r[k]['actif'] = bool(v.get('actif'))
        for champ, mini, maxi, nom in (('essais', 1, 1000, 'Nombre d’essais'), ('periode', 1, 10080, 'Période'),
                                       ('duree', 1, 8760, 'Durée du bannissement')):
            try:
                n = int(v.get(champ, r[k][champ]))
            except (TypeError, ValueError):
                raise Refus(f'{nom} : un nombre entier est attendu.')
            if not mini <= n <= maxi:
                raise Refus(f'{nom} hors limites ({mini} à {maxi}).')
            r[k][champ] = n
    return r


def action_pare_feu():
    """Action de bannissement selon le pare-feu présent."""
    if shutil.which('nft'):
        return 'nftables'
    if shutil.which('iptables'):
        return 'iptables-multiport'
    return None


def generer(r, autorisees):
    ignore = ' '.join([RESEAUX_SURS, *autorisees])
    action = action_pare_feu()
    L = ['# Fichier écrit par le panneau Nginx (écran « Blocage », onglet Fail2ban) :',
         '# les modifications manuelles seront perdues.',
         MARQUE + json.dumps(r, sort_keys=True), '']
    for cle, (nom, _, _) in PRISONS_WEB.items():
        p = r[cle]
        L += [f'[{nom}]', f'enabled = {"true" if p["actif"] else "false"}', f'filter = {nom}',
              f'logpath = {JOURNAL}', 'backend = auto', 'port = http,https',
              f'maxretry = {p["essais"]}', f'findtime = {p["periode"]}m', f'bantime = {p["duree"]}h',
              f'ignoreip = {ignore}']
        if action:
            L.append(f'banaction = {action}')
        L.append('')
    p = r['ssh']
    L += ['[sshd]', f'enabled = {"true" if p["actif"] else "false"}',
          f'maxretry = {p["essais"]}', f'findtime = {p["periode"]}m', f'bantime = {p["duree"]}h',
          f'ignoreip = {ignore}']
    if Path('/run/systemd/system').is_dir():
        L.append('backend = systemd')               # pas de /var/log/auth.log sur les systèmes récents
    L.append('')
    p = r['recidive']
    L += ['[recidive]', f'enabled = {"true" if p["actif"] else "false"}', 'port = http,https',
          f'maxretry = {p["essais"]}', f'findtime = {p["periode"]}m', f'bantime = {p["duree"]}h',
          f'ignoreip = {ignore}']
    if action:
        L.append(f'banaction = {action}')
    L.append('')
    return '\n'.join(L)


def appliquer(s, c):
    if not installe():
        raise s.Refus('Fail2ban n’est pas installé : relancez l’installateur du panneau (il l’installe).')
    import protection
    r = valider(c, s.Refus)
    autorisees = protection.lire_reglages(s)['ips_autorisees']
    avant = PRISONS.read_bytes() if PRISONS.is_file() else None
    PRISONS.parent.mkdir(parents=True, exist_ok=True)
    PRISONS.write_text(generer(r, autorisees), 'utf-8')
    ok, sortie = client('-t')
    if ok:
        if actif():
            ok, sortie = client('reload', delai=60)
        else:
            ok, sortie = s.lancer(['/usr/bin/systemctl', 'enable', '--now', 'fail2ban'], 60)
            if ok:
                for _ in range(20):                 # le démarrage prend quelques secondes
                    if actif():
                        break
                    __import__('time').sleep(0.5)
                ok = actif()
    if not ok:
        if avant is None:
            PRISONS.unlink(missing_ok=True)
        else:
            PRISONS.write_bytes(avant)
        client('reload', delai=60)
        raise s.Refus('Fail2ban refuse ces réglages : rien n’a été changé.', 422, sortie)
    n = sum(1 for k in r if r[k]['actif'])
    return {'message': f'Fail2ban mis à jour : {n} surveillance(s) active(s).' if n
            else 'Fail2ban mis à jour : aucune surveillance active.'}


def suivre_autorisations(s):
    """Après un changement de « Toujours autoriser » : reporte la liste dans Fail2ban."""
    if PRISONS.is_file() and installe():
        try:
            appliquer(s, lire())
        except s.Refus:
            pass


# ---------- état ----------

def etat_prison(nom):
    ok, sortie = client('status', nom)
    if not ok:
        return None
    def valeur(cle):
        m = re.search(rf'{cle}:\s*(.*)', sortie)
        return m.group(1).strip() if m else ''
    ips = valeur('Banned IP list').split()
    return {'en_cours': int(valeur('Currently banned') or 0), 'total': int(valeur('Total banned') or 0),
            'echecs': int(valeur('Currently failed') or 0), 'ips': ips}


def vue():
    r = lire()
    res = {'installe': installe(), 'actif': False, 'reglages': r, 'niveaux': NIVEAUX,
           'explications': {k: v[2] for k, v in PRISONS_WEB.items()}, 'prisons': {}, 'bannis': [],
           'pare_feu': action_pare_feu()}
    if not res['installe'] or not actif():
        return res
    res['actif'] = True
    noms = {k: v[0] for k, v in PRISONS_WEB.items()} | {'ssh': 'sshd', 'recidive': 'recidive'}
    for cle, nom in noms.items():
        e = etat_prison(nom)
        if e is None:
            continue
        res['prisons'][cle] = {k: v for k, v in e.items() if k != 'ips'}
        for ip in e['ips']:
            geo = acces.localiser(ip)
            res['bannis'].append({'ip': ip, 'prison': nom, 'cle': cle, 'pays': geo['pays'], 'code': geo['code'],
                                  'organisation': geo['organisation']})
    return res


def bannie_par(ip):
    """Surveillances qui bannissent cette adresse en ce moment (liste vide sinon)."""
    if not installe():
        return []
    ok, sortie = client('banned', ip, delai=5)
    if not ok:
        return []
    try:
        res = __import__('ast').literal_eval(sortie.strip())
    except (ValueError, SyntaxError):
        return []
    return [str(x) for x in (res[0] if res and isinstance(res[0], list) else res)]


def debannir(s, c):
    ip, prison = str(c.get('ip', '')).strip(), str(c.get('prison', ''))
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise s.Refus('Adresse invalide.')
    connues = {v[0] for v in PRISONS_WEB.values()} | {'sshd', 'recidive'}
    if prison not in connues:
        raise s.Refus('Surveillance inconnue.')
    ok, sortie = client('set', prison, 'unbanip', ip)
    if not ok:
        raise s.Refus(f'Impossible de débannir {ip}.', 422, sortie)
    return {'message': f'{ip} est débannie.'}
