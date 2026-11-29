"""Utilise le panneau comme le ferait le navigateur (appelé par essai-installation.sh)."""
import http.cookiejar, json, os, ssl, subprocess, sys, time, urllib.error, urllib.request

BASE = 'https://127.0.0.1:8765/api/'
ouvreur = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ssl._create_unverified_context()),
                                      urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
csrf, echecs = '', 0


def demander(route, corps=None):
    q = urllib.request.Request(BASE + route, None if corps is None else json.dumps(corps).encode(),
                               {'Content-Type': 'application/json', 'X-CSRF': csrf})
    try:
        with ouvreur.open(q, timeout=90) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


def verifier(nom, condition, detail=''):
    global echecs
    echecs += not condition
    print('  ok ' if condition else '  ÉCHEC ', nom, '' if condition else detail)


def code(chemin='/', hote='appli.test', agent='Mozilla/5.0', ip=None):
    a = ['curl', '-s', '-m', '10', '-o', '/dev/null', '-w', '%{http_code}', '-A', agent, '-H', f'Host: {hote}',
         f'http://127.0.0.1{chemin}']
    return subprocess.run(a + (['-H', f'X-Essai-Ip: {ip}'] if ip else []), capture_output=True, text=True).stdout


def tache(route, corps):
    s, r = demander(route, corps)
    if s != 200:
        return {'ok': False, 'message': r}
    while True:
        t = demander('tache?id=' + r['tache'])[1]
        if t['fini']:
            return t
        time.sleep(0.5)


s, r = demander('connexion', {'utilisateur': 'admin', 'mdp': sys.argv[1]})
verifier('connexion', s == 200, r)
csrf = r.get('csrf', '')
if '--connexion-seule' in sys.argv:
    sys.exit(bool(echecs))

s, e = demander('etat')
verifier('état : Nginx actif et valide', s == 200 and e['actif'] and e['valide'], e)

s, r = demander('creer-site', {'domaines': 'appli.test', 'cible': 'http://127.0.0.1:9'})
verifier('nouveau site', s == 200 and r.get('chemin') == 'sites-available/appli.test', r)
time.sleep(1)
verifier('le nouveau site répond (service absent : 502)', code() == '502', code())


def basculer(route):
    f = demander('fichier?p=sites-available/appli.test')[1]
    return demander(route, {'p': 'sites-available/appli.test', 'empreinte': f['empreinte']})


s, r = basculer('desactiver')
verifier('désactivation', s == 200 and not os.path.lexists('/etc/nginx/sites-enabled/appli.test')
         and os.path.isfile('/etc/nginx/sites-available/appli.test'), r)
s, r = basculer('activer')
verifier('activation', s == 200 and os.path.islink('/etc/nginx/sites-enabled/appli.test'), r)

t = tache('cert-local', {'nom': 'essai', 'domaines': 'appli.test', 'jours': '30', 'ajouter': True, 'redirection': False})
verifier('certificat local ajouté au site', t.get('ok') and 'ssl_certificate' in open('/etc/nginx/sites-available/appli.test').read(), t)

s, v = demander('protection')
verifier('écran Blocage, tout désactivé', s == 200 and not any(v['reglages'][k] for k in ('geo', 'attaques', 'chemins', 'limite')), v)
print('      blocage géographique disponible :', v.get('geo_possible'), '| régions :', len(v.get('regions', {})))
reglages = v['reglages'] | {'chemins': True, 'attaques': True}
s, r = demander('protection-appliquer', reglages)
verifier('filtres anti-spam appliqués', s == 200, r)
time.sleep(1)
# L'essai vient de la machine elle-même (jamais bloquée) : on simule un visiteur d'Internet.
open('/etc/nginx/conf.d/zz-essai.conf', 'w').write('set_real_ip_from 127.0.0.1;\nreal_ip_header X-Essai-Ip;\n')
subprocess.run('nginx -t && systemctl reload nginx', shell=True, capture_output=True)
time.sleep(1)
verifier('page piège refusée à un visiteur d’Internet', code('/.env', ip='8.8.8.8') == '403', code('/.env', ip='8.8.8.8'))
verifier('page normale permise', code('/', ip='8.8.8.8') in ('502', '200', '301'), code('/', ip='8.8.8.8'))
if v.get('geo_possible'):
    s, r = demander('protection-appliquer', reglages | {'geo': True, 'pays': ['US']})
    verifier('blocage d’un pays appliqué', s == 200, r)
    time.sleep(1)
    verifier('pays bloqué', code('/', ip='8.8.8.8') == '403', code('/', ip='8.8.8.8'))
    verifier('autre pays permis', code('/', ip='114.114.114.114') != '403')
    s, a = demander('acces?periode=1h&vue=requetes&masquer_local=0')
    verifier('journal d’accès avec pays et motif', s == 200 and any(x.get('blocage') == 'zone' and x['geo']['code'] == 'US' for x in a['elements']),
             a.get('elements', a)[:2])
else:
    s, r = demander('protection-appliquer', reglages | {'geo': True, 'pays': ['US']})
    verifier('sans geoip2, le blocage par pays est refusé proprement', s != 200, r)
os.unlink('/etc/nginx/conf.d/zz-essai.conf')
subprocess.run(['systemctl', 'reload', 'nginx'])
for route in ('certificats', 'historique', 'journal', 'acces?periode=24h'):
    s, r = demander(route)
    verifier('écran ' + route.split('?')[0], s == 200, r)
sys.exit(bool(echecs))
