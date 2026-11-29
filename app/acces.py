"""Journal d'accès lisible : visiteurs regroupés, localisation et propriétaire des adresses IP.

La localisation est faite sur le serveur avec les bases DB-IP Lite : aucune adresse
de visiteur n'est envoyée à un service extérieur.
"""
import datetime, gzip, ipaddress, json, os, re, threading, time
from collections import Counter
from pathlib import Path

try:
    import maxminddb
except ImportError:                       # le journal reste utilisable sans localisation
    maxminddb = None

JOURNAUX = Path(os.environ.get('RP_LOG_DIR', '/var/log/nginx'))
GEOIP = Path(os.environ.get('RP_GEOIP_DIR', '/var/lib/rp-geoip'))
PERIODES = {'1h': 3600, '24h': 86400, '7j': 7 * 86400, '14j': 15 * 86400}
MAX_LIGNES = 200_000
PAR_PAGE = 100

COMBINE = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "((?:[^"\\]|\\.)*)" (\d{3}) (\d+|-) '
                     r'"((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)"')
SUSPECT = re.compile(
    r'(/\.(env|git|aws|ssh|svn|DS_Store|htpasswd)|wp-(login|admin|content|includes|config)|xmlrpc\.php'
    r'|/(wordpress|wp|phpmyadmin|pma|adminer|cgi-bin|boaform|HNAP1|solr|actuator|vendor/phpunit|owa|ecp|autodiscover)(/|$|\?)'
    r'|\.(php|asp|aspx|jsp|cgi)($|\?)|\.\./|%2e%2e|/etc/passwd|\$\{jndi|eval-stdin|/shell|/config\.json$)', re.I)
ROBOTS = (
    ('Discordbot', 'Discord (aperçu de lien)'), ('Twitterbot', 'X / Twitter'), ('facebookexternalhit', 'Facebook'),
    ('WhatsApp', 'WhatsApp'), ('TelegramBot', 'Telegram'), ('Googlebot', 'Google'), ('bingbot', 'Bing'),
    ('YandexBot', 'Yandex'), ('Baiduspider', 'Baidu'), ('DuckDuckBot', 'DuckDuckGo'), ('Applebot', 'Apple'),
    ('GPTBot', 'OpenAI'), ('ClaudeBot', 'Anthropic'), ('AhrefsBot', 'Ahrefs'), ('SemrushBot', 'Semrush'),
    ('CensysInspect', 'Censys (scan)'), ('Expanse', 'Palo Alto Expanse (scan)'), ("Let's Encrypt", 'Let’s Encrypt'),
    ('zgrab', 'zgrab (scan)'), ('masscan', 'masscan (scan)'), ('Nmap', 'Nmap (scan)'), ('curl/', 'curl'),
    ('Wget', 'wget'), ('python', 'Script Python'), ('Go-http-client', 'Programme en Go'),
)


def client(agent):
    """(libellé, est_un_robot) à partir du User-Agent."""
    if not agent or agent == '-':
        return 'Inconnu (aucune identification)', True
    for motif, nom in ROBOTS:
        if motif.lower() in agent.lower():
            return nom, True
    if re.search(r'bot|crawl|spider|scan|http-?client|fetch|monitor', agent, re.I):
        return 'Autre robot', True
    navigateur = next((n for m, n in (('Edg', 'Edge'), ('OPR', 'Opera'), ('SamsungBrowser', 'Samsung Internet'),
                                      ('Firefox', 'Firefox'), ('Chrome', 'Chrome'), ('CriOS', 'Chrome'),
                                      ('Safari', 'Safari')) if m in agent), None)
    systeme = next((n for m, n in (('Android', 'Android'), ('iPhone', 'iPhone'), ('iPad', 'iPad'),
                                   ('Windows', 'Windows'), ('Mac OS X', 'macOS'), ('Linux', 'Linux')) if m in agent), '')
    if navigateur:
        return f'{navigateur} · {systeme}' if systeme else navigateur, False
    return 'Application', False


# ---------- géolocalisation ----------

_bases, _cache, _verrou = {}, {}, threading.Lock()


def base(nom):
    if maxminddb is None:
        return None
    chemin = GEOIP / f'{nom}.mmdb'
    try:
        date = chemin.stat().st_mtime
    except OSError:
        return None
    with _verrou:
        if _bases.get(nom, (None,))[0] != date:    # base mise à jour : on la rouvre
            try:
                _bases[nom] = (date, maxminddb.open_database(str(chemin)))
            except Exception:
                return None
            _cache.clear()
        return _bases[nom][1]


def localiser(ip):
    ville_db, asn_db = base('city'), base('asn')
    if ip in _cache:
        return _cache[ip]
    res = {'local': False, 'code': '', 'pays': '', 'ville': '', 'region': '', 'organisation': '', 'asn': ''}
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return res
    if a.is_private or a.is_loopback or a.is_link_local:
        res.update(local=True, pays='Réseau local',
                   organisation='Le proxy lui-même' if a.is_loopback else 'Votre réseau')
    else:
        def nom(d):
            n = (d or {}).get('names', {})
            return n.get('fr') or n.get('en') or ''
        v = ville_db.get(ip) if ville_db else None
        if v:
            res.update(code=v.get('country', {}).get('iso_code', ''), pays=nom(v.get('country')),
                       ville=nom(v.get('city')), region=nom((v.get('subdivisions') or [{}])[0]))
        o = asn_db.get(ip) if asn_db else None
        if o:
            res.update(organisation=o.get('autonomous_system_organization', ''),
                       asn=f"AS{o['autonomous_system_number']}" if o.get('autonomous_system_number') else '')
    if len(_cache) > 50_000:
        _cache.clear()
    _cache[ip] = res
    return res


# ---------- lecture des journaux ----------

def lignes_de(prefixe, depuis):
    """Lignes des fichiers « prefixe », « .1 », « .N.gz » encore susceptibles de concerner la période."""
    fichiers = [p for p in JOURNAUX.glob(prefixe + '*') if re.fullmatch(re.escape(prefixe) + r'(\.\d+(\.gz)?)?', p.name)]
    for p in sorted(fichiers, key=lambda p: p.stat().st_mtime, reverse=True):
        if p.stat().st_mtime < depuis:
            continue
        ouvrir = gzip.open if p.suffix == '.gz' else open
        try:
            with ouvrir(p, 'rt', encoding='utf-8', errors='replace') as f:
                yield from reversed(f.read().splitlines())
        except OSError:
            continue


def lire_requetes(depuis):
    res, debut_detaille = [], None
    # Journal détaillé du panneau (avec le nom du site).
    for ligne in lignes_de('panneau-acces.log', depuis):
        try:
            d = json.loads(ligne)
            t = float(d['t'])
        except (ValueError, KeyError, TypeError):
            continue
        debut_detaille = t if debut_detaille is None else min(debut_detaille, t)
        if t >= depuis:
            res.append({'t': t, 'ip': d.get('ip', ''), 'site': d.get('site', ''), 'methode': d.get('methode', ''),
                        'page': d.get('page', ''), 'code': int(d.get('code') or 0),
                        'octets': int(d.get('octets') or 0), 'agent': d.get('agent', ''), 'origine': d.get('origine', ''),
                        'blocage': d.get('blocage', '')})
        if len(res) >= MAX_LIGNES:
            return res
    # Journal standard pour la période antérieure.
    for ligne in lignes_de('access.log', depuis):
        m = COMBINE.match(ligne)
        if not m:
            continue
        try:
            t = datetime.datetime.strptime(m[2], '%d/%b/%Y:%H:%M:%S %z').timestamp()
        except ValueError:
            continue
        # Marge d'une seconde : le journal détaillé horodate au millième.
        if t < depuis or (debut_detaille is not None and t >= int(debut_detaille)):
            continue
        parties = m[3].split(' ')
        correcte = len(parties) == 3
        res.append({'t': t, 'ip': m[1], 'site': '', 'methode': parties[0] if correcte else '',
                    'page': parties[1] if correcte else m[3], 'code': int(m[4]),
                    'octets': 0 if m[5] == '-' else int(m[5]), 'agent': m[7], 'origine': m[6]})
        if len(res) >= MAX_LIGNES:
            break
    return res


def est_suspect(r):
    # Une requête qui n'est pas du HTTP valide est typique des scanners.
    return bool(SUSPECT.search(r['page'])) or not r['methode']


# Sociétés dont le métier est de scanner Internet : elles imitent souvent un navigateur.
SCANNERS = re.compile(r'onyphe|censys|shodan|shadowserver|internet measurement|driftnet|binaryedge|'
                      r'stretchoid|internet-census|leakix|rapid7|modat', re.I)


_memo = {}


def requetes_enrichies(periode):
    depuis = time.time() - PERIODES[periode]
    cle = (periode, int(time.time() // 10))    # évite de tout relire à chaque frappe
    if cle not in _memo:
        liste = lire_requetes(depuis)
        for r in liste:
            r['client'], r['robot'] = client(r['agent'])
            r['suspect'] = est_suspect(r)
            organisation = localiser(r['ip'])['organisation']
            if SCANNERS.search(organisation):
                r['client'], r['robot'] = f'Scanner d’Internet (se présente comme {r["client"]})', True
        liste.sort(key=lambda r: r['t'], reverse=True)
        _memo.clear()
        _memo[cle] = liste
    return _memo[cle]


def consulter(q):
    def p(nom, defaut=''):
        return q.get(nom, [defaut])[0]

    periode = p('periode', '24h') if p('periode', '24h') in PERIODES else '24h'
    vue = 'requetes' if p('vue') == 'requetes' else 'visiteurs'
    recherche, site, ip = p('q').strip().lower()[:100], p('site'), p('ip')
    page = int(p('page', '0')) if p('page', '0').isdigit() else 0
    toutes = requetes_enrichies(periode)
    sites = sorted({r['site'] for r in toutes if r['site']})
    # Une IP est suspecte dès qu'une de ses requêtes l'est.
    ips_suspectes = {r['ip'] for r in toutes if r['suspect']}

    retenues = []
    for r in toutes:
        geo = localiser(r['ip'])
        if (ip and r['ip'] != ip) or (site and r['site'] != site):
            continue
        if p('masquer_local') == '1' and geo['local']:
            continue
        if p('masquer_robots') == '1' and r['robot']:
            continue
        if p('suspects') == '1' and r['ip'] not in ips_suspectes:
            continue
        if recherche and recherche not in ' '.join(
                (r['ip'], r['site'], r['page'], r['client'], str(r['code']),
                 geo['pays'], geo['ville'], geo['organisation'], geo['asn'])).lower():
            continue
        retenues.append(r)

    pays = Counter((localiser(r['ip'])['code'], localiser(r['ip'])['pays'] or 'Inconnu') for r in retenues
                   if not localiser(r['ip'])['local'])
    resume = {'requetes': len(retenues), 'visiteurs': len({r['ip'] for r in retenues}),
              'suspects': len({r['ip'] for r in retenues} & ips_suspectes),
              'erreurs': sum(r['code'] >= 400 for r in retenues),
              'pays': [{'code': c, 'nom': n, 'requetes': k} for (c, n), k in pays.most_common(6)]}

    if vue == 'requetes':
        elements = [r | {'geo': localiser(r['ip']), 'ip_suspecte': r['ip'] in ips_suspectes} for r in retenues]
    else:
        groupes = {}
        for r in retenues:                      # déjà triées de la plus récente à la plus ancienne
            g = groupes.get(r['ip'])
            if g is None:
                g = groupes[r['ip']] = {'ip': r['ip'], 'geo': localiser(r['ip']), 'dernier': r['t'], 'premier': r['t'],
                                        'requetes': 0, 'erreurs': 0, 'sites': Counter(), 'clients': Counter(),
                                        'suspect': r['ip'] in ips_suspectes, 'robot': True}
            g['requetes'] += 1
            g['premier'] = r['t']
            g['erreurs'] += r['code'] >= 400
            g['robot'] &= r['robot']
            g['clients'][r['client']] += 1
            if r['site']:
                g['sites'][r['site']] += 1
        elements = list(groupes.values())

    total = len(elements)
    page = min(page, max(0, (total - 1) // PAR_PAGE))
    morceau = elements[page * PAR_PAGE:(page + 1) * PAR_PAGE]
    if vue == 'visiteurs':
        morceau = [g | {'sites': [s for s, _ in g['sites'].most_common(4)],
                        'clients': [c for c, _ in g['clients'].most_common(3)]} for g in morceau]
    date_base = None
    try:
        date_base = datetime.date.fromtimestamp((GEOIP / 'city.mmdb').stat().st_mtime).strftime('%d/%m/%Y')
    except OSError:
        pass
    return {'vue': vue, 'periode': periode, 'resume': resume, 'sites': sites, 'elements': morceau,
            'total': total, 'page': page, 'pages': max(1, (total + PAR_PAGE - 1) // PAR_PAGE),
            'geo': bool(base('city') and base('asn')), 'date_base': date_base, 'tronque': len(toutes) >= MAX_LIGNES}
