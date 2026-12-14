"""Blocage par pays, région du monde ou région, et filtre anti-spam.

Le panneau écrit deux fichiers :
- conf.d/rp-protection.conf : les règles, communes à tous les sites (les réglages
  sont recopiés en tête du fichier, qui fait donc foi, y compris après un retour arrière) ;
- snippets/rp-protection.conf : le refus, inclus au début de chaque bloc « server ».

Jamais bloqués : le réseau local, les adresses de confiance, les sites exclus et la
validation Let's Encrypt (/.well-known/acme-challenge/), sans quoi les certificats
ne se renouvelleraient plus.
« s » est le module serveur.
"""
import http.client, ipaddress, json, os, re, socket, ssl, time
from collections import Counter
from pathlib import Path

import acces
import certificats as gc
from analyseur import ErreurConfig, analyser, appliquer_operations, parcourir

REGLES = 'conf.d/rp-protection.conf'
REFUS = 'snippets/rp-protection.conf'
INCLUSION = 'include snippets/rp-protection.conf;'
MARQUE = '# reglages: '
BASE_VILLES = Path(os.environ.get('RP_GEOIP_DIR', '/var/lib/rp-geoip')) / 'city.mmdb'
FICHIER_REGIONS = BASE_VILLES.parent / 'regions.json'
# Créé par l'installateur quand Nginx dispose du module de géolocalisation (geoip2).
MARQUE_GEO = Path(os.environ.get('RP_GEO_MARQUE', '/etc/rp-panel/geo-disponible'))


def geo_possible():
    return MARQUE_GEO.is_file() and BASE_VILLES.is_file()

CONTINENTS = ('AF', 'AN', 'AS', 'EU', 'NA', 'OC', 'SA')
RESEAUX_SURS = ('127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16',
                '::1/128', 'fc00::/7', 'fe80::/10')
DEFAUTS = {
    'geo': False, 'mode': 'bloquer', 'continents': [], 'pays': [], 'regions': [], 'apercus': True,
    'ips_bloquees': [], 'ips_autorisees': [], 'sites_exclus': [],
    'attaques': False, 'chemins': False, 'robots_ia': False, 'robots_seo': False, 'scripts': False,
    'sans_agent': False, 'limite': False, 'debit': 30, 'rafale': 200, 'reponse': '403',
}
LISTES_ROBOTS = {
    'attaques': r'zgrab|masscan|nmap|sqlmap|nikto|nuclei|dirbuster|gobuster|ffuf|wpscan|censysinspect|expanse|'
                r'l9explore|l9tcpid|leakix|internet-?measurement|zmeu|hydra|acunetix|netsparker|nessus|openvas',
    'robots_ia': r'gptbot|chatgpt-user|oai-searchbot|claudebot|anthropic-ai|ccbot|bytespider|perplexitybot|'
                 r'amazonbot|meta-externalagent|cohere-ai|diffbot',
    'robots_seo': r'ahrefsbot|semrushbot|mj12bot|dotbot|petalbot|blexbot|dataforseobot|serpstatbot|seekportbot',
    'scripts': r'^curl/|^wget/|python-requests|python-urllib|aiohttp|go-http-client|libwww-perl|scrapy|^java/',
}
APERCUS = (r'discordbot|twitterbot|facebookexternalhit|whatsapp|telegrambot|slackbot|linkedinbot|'
           r'googlebot|bingbot')
CHEMINS = (r'/\.(env|git|aws|ssh|svn|htpasswd|ds_store)([^a-z0-9]|$)',
           r'/(wp-login|wp-admin|wp-content|wp-includes|wp-config|xmlrpc\.php|phpmyadmin|adminer|cgi-bin|'
           r'boaform|hnap1|eval-stdin)',
           r'/vendor/phpunit/', r'(\.\.|%2e%2e)(/|%2f)', r'/etc/passwd', r'jndi:')


# ---------- réglages ----------

def lire_reglages(s):
    try:
        texte = (s.NGINX / REGLES).read_text('utf-8')
    except OSError:
        return dict(DEFAUTS)
    for ligne in texte.splitlines():
        if ligne.startswith(MARQUE):
            try:
                return DEFAUTS | json.loads(ligne[len(MARQUE):])
            except ValueError:
                break
    return dict(DEFAUTS)


def regions_connues():
    try:
        return json.loads(FICHIER_REGIONS.read_text('utf-8'))
    except (OSError, ValueError):
        return {}


def valider(s, c):
    r = {}
    for cle, defaut in DEFAUTS.items():
        v = c.get(cle, defaut)
        if isinstance(defaut, bool):
            r[cle] = bool(v)
        elif isinstance(defaut, list):
            if not isinstance(v, list) or len(v) > 5000:
                raise s.Refus(f'Liste invalide : {cle}')
            r[cle] = sorted({str(x).strip() for x in v if str(x).strip()})
        else:
            r[cle] = v
    if r['mode'] not in ('bloquer', 'autoriser'):
        raise s.Refus('Mode inconnu.')
    if r['reponse'] not in ('403', '444'):
        raise s.Refus('Réponse inconnue.')
    for cle, mini, maxi in (('debit', 1, 10000), ('rafale', 1, 100000)):
        try:
            r[cle] = int(r[cle])
        except (TypeError, ValueError):
            raise s.Refus('Le débit et la rafale sont des nombres entiers.')
        if not mini <= r[cle] <= maxi:
            raise s.Refus(f'Valeur hors limites pour « {cle} » ({mini} à {maxi}).')
    if any(x not in CONTINENTS for x in r['continents']):
        raise s.Refus('Région du monde inconnue.')
    r['pays'] = sorted({x.upper() for x in r['pays']})
    if any(not re.fullmatch(r'[A-Z]{2}', x) for x in r['pays']):
        raise s.Refus('Un pays se désigne par son code à deux lettres.')
    connues = regions_connues()
    for x in r['regions']:
        pays, _, region = x.partition('|')
        if not re.fullmatch(r'[A-Z]{2}', pays) or not region or re.search(r'["\\${};\x00-\x1f]', region):
            raise s.Refus(f'Région invalide : {x}')
        if connues and region not in connues.get(pays, []):
            raise s.Refus(f'Région inconnue de la base de localisation : {region}')
    for cle in ('ips_bloquees', 'ips_autorisees'):
        reseaux = []
        for x in r[cle]:
            try:
                reseau = ipaddress.ip_network(x, strict=False)
            except ValueError:
                raise s.Refus(f'Adresse invalide : {x}  (exemples : 203.0.113.7 ou 203.0.113.0/24)')
            if reseau.prefixlen == 0:
                raise s.Refus(f'{x} désigne tout Internet.')
            reseaux.append(str(reseau.network_address) if reseau.num_addresses == 1 else str(reseau))
        r[cle] = sorted(set(reseaux))
    for x in r['ips_bloquees']:
        reseau = ipaddress.ip_network(x)
        if any(reseau.version == o.version and reseau.overlaps(o)
               for o in map(ipaddress.ip_network, RESEAUX_SURS)):
            raise s.Refus(f'{x} fait partie du réseau local, qui n’est jamais bloqué.')
    if any(not re.fullmatch(r'[A-Za-z0-9._*-]+', x) for x in r['sites_exclus']):
        raise s.Refus('Nom de site invalide.')
    if r['geo'] and not geo_possible():
        raise s.Refus('Le blocage géographique n’est pas disponible sur ce serveur : le module « geoip2 » '
                      'de Nginx ou la base de localisation manque.')
    if r['geo'] and r['mode'] == 'autoriser' and not (r['continents'] or r['pays'] or r['regions']):
        raise s.Refus('« Autoriser seulement » avec une liste vide bloquerait tout Internet : '
                      'choisissez au moins un pays ou une région.')
    return r


# ---------- écriture des règles ----------

def echapper(texte):
    return re.sub(r'([.^$*+?()\[\]|])', r'\\\1', texte)


def generer(r):
    L = ['# Fichier écrit par le panneau (écran « Blocage ») : les modifications manuelles seront perdues.',
         MARQUE + json.dumps(r, ensure_ascii=False, sort_keys=True), '']

    def bloc(entete, lignes):
        L.extend([entete + ' {'] + ['    ' + x for x in lignes] + ['}', ''])

    # Adresse examinée : celle du visiteur. Seule une requête de la machine elle-même (l'écran
    # « Tester une visite ») peut en emprunter une autre : elle est déjà sûre, rien n'est contourné.
    bloc('map "$remote_addr|$http_x_rp_essai" $rp_ip',
         ['default $remote_addr;', r'"~^(127\.0\.0\.1|::1)\|(?<essai>[0-9a-fA-F.:]+)$" $essai;'])
    if geo_possible():
        bloc(f'geoip2 {BASE_VILLES}', [
            'auto_reload 60m;',
            '$rp_geo_continent source=$rp_ip continent code;',
            '$rp_geo_pays source=$rp_ip country iso_code;',
            '$rp_geo_region source=$rp_ip subdivisions 0 names en;'])
    else:
        for variable in ('$rp_geo_continent', '$rp_geo_pays', '$rp_geo_region'):
            bloc(f'map $host {variable}', ['default "";'])
    bloc('geo $rp_ip $rp_sur', ['default 0;'] + [f'{x} 1;' for x in sorted(set(RESEAUX_SURS) | set(r['ips_autorisees']))])
    bloc('geo $rp_ip $rp_ip_bannie', ['default 0;'] + [f'{x} 1;' for x in r['ips_bloquees']])
    bloc('map $server_name $rp_exempt', ['default 0;'] + [f'"{x}" 1;' for x in r['sites_exclus']])
    bloc('map $uri $rp_acme', ['default 0;', r'"~^/\.well-known/acme-challenge/" 1;'])

    liste = [f'"~^{x}:" 1;' for x in r['continents']]
    liste += [f'"~^[^:]*:{x}:" 1;' for x in r['pays']]
    for x in r['regions']:
        pays, region = x.split('|', 1)
        liste.append(f'"~^[^:]*:{pays}:{echapper(region)}$" 1;')
    bloc('map "$rp_geo_continent:$rp_geo_pays:$rp_geo_region" $rp_dans_liste', ['default 0;'] + liste)
    if not r['geo']:
        zone = ['default 0;']
    elif r['mode'] == 'bloquer':
        zone = ['default 0;', '1 1;']
    else:
        zone = ['default 1;', '1 0;']
    bloc('map $rp_dans_liste $rp_zone', zone)
    bloc('map $http_user_agent $rp_apercu', ['default 0;'] + ([f'"~*({APERCUS})" 1;'] if r['apercus'] else []))

    robots = ['default 0;']
    if r['sans_agent']:
        robots.append('"" 1;')
    robots += [f'"~*({motif})" 1;' for cle, motif in LISTES_ROBOTS.items() if r[cle]]
    bloc('map $http_user_agent $rp_robot', robots)
    bloc('map $request_uri $rp_chemin',
         ['default 0;'] + ([f'"~*{motif}" 1;' for motif in CHEMINS] if r['chemins'] else []))

    # Ordre des champs : sûr, site exclu, Let's Encrypt, IP bannie, robot, chemin, aperçu, zone.
    bloc('map "$rp_sur$rp_exempt$rp_acme$rp_ip_bannie$rp_robot$rp_chemin$rp_apercu$rp_zone" $rp_motif', [
        'default "";',
        '"~^000(1)" ip;',
        '"~^0000(1)" robot;',
        '"~^00000(1)" chemin;',
        '"~^000000(01)" zone;'])

    if r['limite']:
        # Clé vide : pas de limite (réseau local, adresses de confiance, sites exclus, Let's Encrypt).
        bloc('map "$rp_sur$rp_exempt$rp_acme" $rp_cle_limite', ['default "";', '000 $binary_remote_addr;'])
        L += [f'limit_req_zone $rp_cle_limite zone=rp_limite:10m rate={r["debit"]}r/s;',
              f'limit_req zone=rp_limite burst={r["rafale"]} nodelay;',
              'limit_req_status 429;', '']

    refus = ('# Écrit par le panneau (écran « Blocage »). Inclus au début de chaque bloc « server ».\n'
             f'if ($rp_motif) {{ return {r["reponse"]}; }}\n')
    return '\n'.join(L), refus


def inserer_inclusion(texte):
    """Ajoute le refus au début de chaque bloc « server » qui ne l'a pas encore."""
    positions = []
    for srv in gc.serveurs(analyser(texte)):
        if any(n['nom'] == 'include' and n['args'].endswith('rp-protection.conf') for n in srv['enfants']):
            continue
        ouverture = texte.index('{', srv['fin_nom'])
        debut_ligne = texte.rfind('\n', 0, srv['id']) + 1
        retrait = re.match(r'[ \t]*', texte[debut_ligne:]).group()
        suite = srv['enfants'][0]['id'] if srv['enfants'] else None
        marge = retrait + '    '
        if suite is not None:
            avant = texte[texte.rfind('\n', 0, suite) + 1:suite]
            if avant and not avant.strip():
                marge = avant
        positions.append((ouverture + 1, f'\n{marge}{INCLUSION}'))
    for position, ajout in sorted(positions, reverse=True):
        texte = texte[:position] + ajout + texte[position:]
    analyser(texte)
    return texte


def fichiers_de_sites(s):
    """(étiquette, chemin) des fichiers pouvant contenir des sites, activés ou non."""
    for etiquette, chemin, _, desactive in gc.sources(s):
        if not desactive and not etiquette.startswith('snippets/') and etiquette not in (REGLES, REFUS):
            yield etiquette, chemin


def deja_inclus(s):
    return any('rp-protection.conf' in chemin.read_bytes().decode('latin-1') for _, chemin in fichiers_de_sites(s))


def sans_inclusion(texte):
    ops = [{'op': 'supprimer', 'id': n['id']} for n in parcourir(analyser(texte))
           if n['nom'] == 'include' and n['args'].endswith('rp-protection.conf')]
    return appliquer_operations(texte, ops)


def retirer(s):
    """Désinstallation : enlève les règles et la ligne ajoutée dans chaque site."""
    changements = {rel: None for rel in (REGLES, REFUS, 'conf.d/panneau-journal.conf') if (s.NGINX / rel).is_file()}
    for etiquette, chemin in fichiers_de_sites(s):
        if etiquette == 'conf.d/panneau-journal.conf':
            continue
        octets = chemin.read_bytes()
        texte = s.decoder(octets)[0].replace('\r\n', '\n')
        if 'rp-protection.conf' in texte:
            changements[etiquette] = s.convertir_texte(sans_inclusion(texte), octets)
    if not changements:
        return {'message': 'Rien à retirer de la configuration de Nginx.'}
    s.transaction(changements, 'Retrait du panneau')
    return {'message': 'Les ajouts du panneau ont été retirés de la configuration de Nginx.'}


def changements_pour(s, reglages, inclure=True):
    regles, refus = generer(reglages)
    changements = {REGLES: regles.encode(), REFUS: refus.encode()}
    for etiquette, chemin in fichiers_de_sites(s) if inclure else ():
        octets = chemin.read_bytes()
        texte = s.decoder(octets)[0].replace('\r\n', '\n')
        try:
            nouveau = inserer_inclusion(texte)
        except ErreurConfig:
            raise s.Refus(f'{etiquette} est illisible : corrigez-le d’abord.')
        if nouveau != texte:
            changements[etiquette] = s.convertir_texte(nouveau, octets)
    return changements


def appliquer(s, c, motif='Réglages de blocage', inclure=True):
    reglages = valider(s, c)
    (s.NGINX / 'snippets').mkdir(exist_ok=True)
    res = s.transaction(changements_pour(s, reglages, inclure), motif)
    res['message'] = 'Blocage appliqué : configuration testée et Nginx rechargé.'
    return res


def bloquer_ip(s, c):
    """Raccourci du journal d'accès."""
    reglages = lire_reglages(s)
    ip = str(c.get('ip', '')).strip()
    reglages['ips_bloquees'] = reglages['ips_bloquees'] + [ip]
    res = appliquer(s, reglages, f'Blocage de l’adresse {ip}')
    res['message'] = f'L’adresse {ip} est maintenant bloquée.'
    return res


# ---------- écran ----------

def sites(s):
    """Nom principal de chaque site et protection de ses blocs."""
    res = {}
    for etiquette, chemin in fichiers_de_sites(s):
        try:
            arbre = analyser(s.decoder(chemin.read_bytes())[0])
        except ErreurConfig:
            continue
        for srv in gc.serveurs(arbre):
            noms = [x for n in srv['enfants'] if n['nom'] == 'server_name' for x in n['args'].split()]
            if not noms or noms[0] == '_':
                continue
            protege = any(n['nom'] == 'include' and n['args'].endswith('rp-protection.conf') for n in srv['enfants'])
            e = res.setdefault(noms[0], {'nom': noms[0], 'fichier': etiquette, 'protege': True,
                                         'actif': not s.est_inactif(etiquette)})
            e['protege'] &= protege
    return sorted(res.values(), key=lambda e: e['nom'])


ESSAIS = ('127.0.0.1', '::1')        # requêtes de l'écran « Tester une visite »


def motif_de(r):
    return r.get('blocage') or ('debit' if r['code'] == 429 else '')


def bilan(requetes):
    """Requêtes refusées ces dernières 24 heures, d'après le journal du panneau."""
    motifs, pays = Counter(), Counter()
    for r in requetes:
        motif = motif_de(r)
        if motif and not prive(r['ip']):
            motifs[motif] += 1
            geo = acces.localiser(r['ip'])
            pays[(geo['code'], geo['pays'] or 'Inconnu')] += 1
    return {'motifs': dict(motifs), 'total': sum(motifs.values()),
            'pays': [{'code': c, 'nom': n, 'requetes': k} for (c, n), k in pays.most_common(8)]}


def recents(requetes, nombre=25):
    """Adresses refusées ces dernières 24 heures, une ligne par adresse, les plus récentes d'abord."""
    par_ip = {}
    for r in requetes:                      # les plus récentes d'abord
        motif = motif_de(r)
        if not motif or prive(r['ip']):
            continue
        e = par_ip.get(r['ip'])
        if e is None:
            if len(par_ip) >= nombre:
                continue
            geo = acces.localiser(r['ip'])
            e = par_ip[r['ip']] = {'t': r['t'], 'ip': r['ip'], 'nombre': 0, 'motifs': [], 'pages': [], 'sites': [],
                                   'agent': r.get('agent', ''), 'pays': geo['pays'], 'code_pays': geo['code'],
                                   'ville': geo.get('ville', ''), 'organisation': geo.get('organisation', '')}
        e['nombre'] += 1
        for cle, v, maxi in (('motifs', motif, 5), ('pages', r.get('page', ''), 3), ('sites', r.get('site', ''), 3)):
            if v and v not in e[cle] and len(e[cle]) < maxi:
                e[cle].append(v)
    return list(par_ip.values())


def prive(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a.version == r.version and a in r for r in map(ipaddress.ip_network, RESEAUX_SURS))


def visibilite(requetes):
    """Nginx voit-il les vraies adresses des visiteurs ? Derrière une box qui « masque » les
    adresses (NAT, autre proxy), tout le monde arrive avec la même adresse locale :
    le blocage et Fail2ban ne peuvent alors rien faire."""
    publiques, locales = Counter(), Counter()
    for r in requetes:
        if r['ip'] in ESSAIS:
            continue
        (locales if prive(r['ip']) else publiques)[r['ip']] += 1
    total = sum(publiques.values()) + sum(locales.values())
    etat = 'ok'
    if total >= 30 and not publiques:
        etat = 'masque'
    elif total >= 30 and locales and locales.most_common(1)[0][1] > 0.8 * total:
        etat = 'douteux'
    return {'etat': etat, 'total': total, 'publiques': len(publiques),
            'locale_principale': locales.most_common(1)[0][0] if locales else '',
            'part_locale': round(100 * sum(locales.values()) / total) if total else 0}


def vue(s):
    requetes = acces.lire_requetes(time.time() - 86400)
    return {'reglages': lire_reglages(s), 'installe': (s.NGINX / REGLES).is_file(), 'geo_possible': geo_possible(),
            'regions': regions_connues(), 'sites': sites(s), 'bilan': bilan(requetes),
            'recents': recents(requetes), 'visibilite': visibilite(requetes), 'recommande': RECOMMANDE}


# Réglages proposés par le bouton « Protection recommandée ».
RECOMMANDE = {'attaques': True, 'chemins': True, 'robots_seo': True, 'limite': True, 'debit': 30, 'rafale': 200,
              'apercus': True, 'reponse': '444'}


# ---------- « Tester une visite » ----------

def expliquer(s, r, ip, agent, chemin, site):
    """Ce que les règles enregistrées décident pour cette visite, étape par étape, comme Nginx."""
    geo = dict(acces.localiser(ip))
    # Comme Nginx : code du continent, et nom anglais de la région (celui des réglages).
    v = acces.base('city').get(ip) if acces.base('city') else None
    geo['continent'] = ((v or {}).get('continent') or {}).get('code', '')
    geo['region_en'] = (((v or {}).get('subdivisions') or [{}])[0].get('names') or {}).get('en', '')
    etapes = []

    def etape(regle, decision, texte):
        etapes.append({'regle': regle, 'decision': decision, 'texte': texte})

    a = ipaddress.ip_address(ip)
    autorisees = [ipaddress.ip_network(x) for x in r['ips_autorisees']]
    if prive(ip):
        etape('Réseau local', 'autorise', f'{ip} est une adresse locale : elle n’est jamais bloquée.')
        return geo, etapes, 'autorise'
    if any(a.version == n.version and a in n for n in autorisees):
        etape('Toujours autoriser', 'autorise', f'{ip} est dans la liste « Toujours autoriser ».')
        return geo, etapes, 'autorise'
    if site in r['sites_exclus']:
        etape('Sites exclus', 'autorise', f'{site} est exclu de tout blocage.')
        return geo, etapes, 'autorise'
    if chemin.startswith('/.well-known/acme-challenge/'):
        etape('Let’s Encrypt', 'autorise', 'La validation des certificats n’est jamais bloquée.')
        return geo, etapes, 'autorise'
    bannies = [ipaddress.ip_network(x) for x in r['ips_bloquees']]
    if any(a.version == n.version and a in n for n in bannies):
        etape('Toujours bloquer', 'bloque', f'{ip} est dans la liste « Toujours bloquer ».')
        return geo, etapes, 'bloque'
    etape('Adresses IP', 'passe', 'Adresse dans aucune liste.')
    noms = {'attaques': 'outils d’attaque', 'robots_ia': 'robots d’IA', 'robots_seo': 'robots de référencement',
            'scripts': 'scripts automatiques'}
    for cle, motif in LISTES_ROBOTS.items():
        if r[cle] and re.search(motif, agent, re.I):
            etape('Robots', 'bloque', f'Le logiciel « {agent[:80]} » fait partie des {noms[cle]}, bloqués.')
            return geo, etapes, 'bloque'
    if r['sans_agent'] and not agent:
        etape('Robots', 'bloque', 'Aucun logiciel indiqué (User-Agent vide) : bloqué.')
        return geo, etapes, 'bloque'
    etape('Robots', 'passe', 'Logiciel non bloqué.' if agent else 'Aucun logiciel indiqué (autorisé).')
    if r['chemins'] and any(re.search(m, chemin, re.I) for m in CHEMINS):
        etape('Pages pièges', 'bloque', f'{chemin} est une page piège : seuls les robots malveillants la demandent.')
        return geo, etapes, 'bloque'
    etape('Pages pièges', 'passe', f'{chemin} n’est pas une page piège.' if r['chemins'] else 'Filtre désactivé.')
    lieu = ' / '.join(x for x in (geo['pays'], geo.get('region', '')) if x) or 'lieu inconnu'
    if not r['geo']:
        etape('Pays et régions', 'passe', f'Blocage géographique désactivé ({lieu}).')
        return geo, etapes, 'autorise'
    if r['apercus'] and re.search(APERCUS, agent, re.I):
        etape('Pays et régions', 'passe', 'Aperçu de lien (Discord, Google…) : toujours autorisé.')
        return geo, etapes, 'autorise'
    dans = (geo.get('continent') in r['continents'] or geo['code'] in r['pays']
            or f"{geo['code']}|{geo['region_en']}" in r['regions'])
    bloque = dans if r['mode'] == 'bloquer' else not dans
    if bloque:
        etape('Pays et régions', 'bloque', f'Visite depuis {lieu} : '
              + ('dans la sélection bloquée.' if r['mode'] == 'bloquer' else 'hors de la sélection autorisée.'))
        return geo, etapes, 'bloque'
    etape('Pays et régions', 'passe', f'Visite depuis {lieu} : autorisée.')
    return geo, etapes, 'autorise'


def port_du_site(s, site):
    """(port, https) d'un bloc « server » du site, en préférant le HTTPS."""
    choix = None
    for _, chemin in fichiers_de_sites(s):
        try:
            arbre = analyser(s.decoder(chemin.read_bytes())[0])
        except ErreurConfig:
            continue
        for srv in gc.serveurs(arbre):
            noms = [x for n in srv['enfants'] if n['nom'] == 'server_name' for x in n['args'].split()]
            if site not in noms:
                continue
            for n in srv['enfants']:
                if n['nom'] == 'listen' and n['args']:
                    m = re.search(r'(?:^|:)(\d+)$', n['args'].split()[0])
                    port = int(m.group(1)) if m else 80
                    https = ' ssl' in f" {n['args']} " or 'quic' in n['args']
                    if https or choix is None:
                        choix = (port, https)
    return choix or (80, False)


class HttpsSni(http.client.HTTPSConnection):
    """Connexion à 127.0.0.1 en annonçant le nom du site (SNI), comme un vrai visiteur."""
    def __init__(self, nom, *a, **k):
        super().__init__(*a, **k)
        self.nom = nom

    def connect(self):
        http.client.HTTPConnection.connect(self)
        self.sock = self._context.wrap_socket(self.sock, server_hostname=self.nom)


def essayer(s, ip, agent, chemin, site):
    """Envoie la visite à Nginx, depuis la machine elle-même, avec l'adresse choisie."""
    port, https = port_du_site(s, site)
    if https:
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        c = HttpsSni(site, '127.0.0.1', port, timeout=8, context=ctx)
    else:
        c = http.client.HTTPConnection('127.0.0.1', port, timeout=8)
    entetes = {'Host': site, 'X-RP-Essai': ip}
    if agent:
        entetes['User-Agent'] = agent
    try:
        c.putrequest('GET', chemin, skip_host=True, skip_accept_encoding=True)
        for k, v in entetes.items():
            c.putheader(k, v)
        c.endheaders()
        rep = c.getresponse()
        code = rep.status
        return {'code': code, 'bloque': code in (403, 429) and rep.getheader('Server', '').startswith('nginx'),
                'texte': f'Nginx a répondu {code} {rep.reason}.'}
    except (http.client.RemoteDisconnected, ConnectionResetError):
        return {'code': 444, 'bloque': True, 'texte': 'Nginx a coupé la connexion sans répondre (444).'}
    except (OSError, http.client.HTTPException) as e:
        return {'code': None, 'bloque': None, 'texte': f'Essai impossible sur le port {port} : {e}'}
    finally:
        c.close()


def tester(s, c):
    ip = str(c.get('ip', '')).strip()
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise s.Refus('Adresse IP invalide (exemple : 8.8.8.8).')
    agent = str(c.get('agent', ''))[:400]
    chemin = str(c.get('chemin', '/')).strip() or '/'
    if not chemin.startswith('/') or re.search(r'[\s\x00-\x1f]', chemin):
        raise s.Refus('La page doit commencer par « / », sans espace.')
    site = str(c.get('site', '')).strip()
    if not re.fullmatch(r'[A-Za-z0-9.-]{1,253}', site):
        raise s.Refus('Choisissez un site.')
    r = lire_reglages(s)
    geo, etapes, prevu = expliquer(s, r, ip, agent, chemin, site)
    reel = essayer(s, ip, agent, chemin, site) if (s.NGINX / REGLES).is_file() else \
        {'code': None, 'bloque': None, 'texte': 'Règles pas encore appliquées.'}
    accord = reel['bloque'] is None or reel['bloque'] == (prevu == 'bloque')
    import bannissement
    prisons = bannissement.bannie_par(ip)
    if prisons:
        # Le pare-feu agit avant Nginx : l'essai, parti de la machine elle-même, ne le traverse pas.
        etapes.insert(0, {'regle': 'Fail2ban', 'decision': 'bloque',
                          'texte': f'{ip} est bannie en ce moment ({", ".join(prisons)}) : le pare-feu la refuse avant même Nginx.'})
        prevu = 'bloque'
        reel = reel | {'bloque': True, 'texte': 'Bannie par Fail2ban : le pare-feu refuse la connexion.'}
    return {'geo': geo, 'etapes': etapes, 'prevu': prevu, 'reel': reel, 'accord': accord}
