"""Écran « Protection » de bout en bout, sur une machine JETABLE où le panneau est installé :
règles de blocage vérifiées par de vraies requêtes, « Tester une visite », et Fail2ban.
    sudo python3 tests/essai_protection.py MOT_DE_PASSE
(appelé aussi par essai-installation.sh)"""
import http.cookiejar, json, ssl, subprocess, sys, time, urllib.error, urllib.request

BASE = 'https://127.0.0.1:8765/api/'
ouvreur = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ssl._create_unverified_context()),
                                      urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
csrf, echecs = '', 0
JOURNAL = '/var/log/nginx/panneau-acces.log'


def demander(route, corps=None):
    q = urllib.request.Request(BASE + route, None if corps is None else json.dumps(corps).encode(),
                               {'Content-Type': 'application/json', 'X-CSRF': csrf})
    try:
        with ouvreur.open(q, timeout=120) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


def verifier(nom, condition, detail=''):
    global echecs
    echecs += not condition
    print('  ok ' if condition else '  ÉCHEC ', nom, '' if condition else detail)


s, r = demander('connexion', {'utilisateur': 'admin', 'mdp': sys.argv[1]})
verifier('connexion', s == 200, r)
csrf = r.get('csrf', '')

s, r = demander('creer-site', {'domaines': 'protege.test', 'cible': 'http://127.0.0.1:9'})
verifier('site de test', s == 200 or 'déjà' in str(r), r)

s, d = demander('protection')
verifier('vue : diagnostic et visites refusées', s == 200 and 'visibilite' in d and 'recents' in d and 'recommande' in d, d)
geo = d['geo_possible']
reglages = d['reglages'] | d['recommande'] | {'geo': geo, 'mode': 'bloquer', 'continents': ['NA'] if geo else [],
                                             'reponse': '403'}
s, r = demander('protection-appliquer', reglages)
verifier('règles appliquées', s == 200, r)
time.sleep(1)


def essai(ip, agent, chemin, attendu, nom):
    s, t = demander('protection-tester', {'ip': ip, 'site': 'protege.test', 'agent': agent, 'chemin': chemin})
    ok = s == 200 and t['prevu'] == attendu and t['accord'] and t['reel']['bloque'] == (attendu == 'bloque')
    verifier(f'essai : {nom}', ok, json.dumps(t, ensure_ascii=False)[:600])


NAVIGATEUR = 'Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0'
essai('80.67.169.12', NAVIGATEUR, '/', 'autorise', 'visiteur normal autorisé')
essai('80.67.169.12', NAVIGATEUR, '/.env', 'bloque', 'page piège bloquée')
essai('80.67.169.12', 'sqlmap/1.8', '/', 'bloque', 'outil d’attaque bloqué')
essai('80.67.169.12', 'Mozilla/5.0 (compatible; AhrefsBot/7.0)', '/', 'bloque', 'robot de référencement bloqué')
essai('192.168.1.20', 'sqlmap/1.8', '/.env', 'autorise', 'réseau local jamais bloqué')
essai('80.67.169.12', NAVIGATEUR, '/.well-known/acme-challenge/x', 'autorise', 'Let’s Encrypt jamais bloqué')
if geo:
    essai('8.8.8.8', NAVIGATEUR, '/', 'bloque', 'pays bloqué (États-Unis, Amérique du Nord)')
    essai('8.8.8.8', 'Mozilla/5.0 (compatible; Googlebot/2.1)', '/', 'autorise', 'aperçu de lien autorisé malgré le pays')
else:
    print('  (blocage par pays indisponible ici : essais géographiques sautés)')
s, r = demander('protection-appliquer', reglages | {'ips_bloquees': ['203.0.113.50']})
essai('203.0.113.50', NAVIGATEUR, '/', 'bloque', 'adresse toujours bloquée')

# Un visiteur d'Internet ne peut pas emprunter une adresse avec l'en-tête d'essai.
regles = open('/etc/nginx/conf.d/rp-protection.conf').read()
verifier('en-tête d’essai réservé à la machine elle-même', '"~^(127\\.0\\.0\\.1|::1)\\|' in regles)

print('Fail2ban')
s, f = demander('bannissement')
verifier('Fail2ban installé', s == 200 and f['installe'], f)
s, r = demander('bannissement-appliquer', f['reglages'] | {'refus': {'actif': True, 'essais': 2, 'periode': 10, 'duree': 1},
                                                           'erreurs': {'actif': True, 'essais': 30, 'periode': 10, 'duree': 1}})
verifier('surveillances appliquées', s == 200, r)
s, f = demander('bannissement')
verifier('Fail2ban actif avec les prisons du panneau', f['actif'] and 'refus' in f['prisons'] and 'erreurs' in f['prisons'], f)
s, r = demander('bannissement-appliquer', f['reglages'] | {'refus': {'actif': True, 'essais': 0, 'periode': 10, 'duree': 1}})
verifier('valeur absurde refusée', s == 400, r)

# Des lignes de journal comme en écrit Nginx : un robot d'Internet, et une tentative d'imitation.
maintenant = time.time()
def ligne(ip, page, code, blocage, agent='x'):
    return json.dumps({'t': f'{maintenant:.3f}', 'ip': ip, 'site': 'protege.test', 'methode': 'GET', 'page': page,
                       'code': code, 'octets': '0', 'agent': agent, 'origine': '', 'blocage': blocage},
                      separators=(',', ':'), ensure_ascii=False) + '\n'
with open(JOURNAL, 'a') as j:
    for _ in range(3):
        j.write(ligne('198.51.100.7', '/.env', '444', 'chemin'))
        j.write(ligne('198.51.100.8', '/', '200', '', agent='"blocage":"chemin"}'))   # imitation
        j.write(ligne('192.168.1.30', '/.env', '444', 'chemin'))                        # réseau local
bannis = []
for _ in range(30):
    time.sleep(1)
    bannis = [b['ip'] for b in demander('bannissement')[1]['bannis']]
    if '198.51.100.7' in bannis:
        break
verifier('robot banni après 2 pages pièges', '198.51.100.7' in bannis, bannis)
verifier('imitation dans le User-Agent ignorée', '198.51.100.8' not in bannis, bannis)
verifier('réseau local jamais banni', '192.168.1.30' not in bannis, bannis)
nft = subprocess.run(['nft', 'list', 'ruleset'], capture_output=True, text=True).stdout
verifier('adresse fermée au pare-feu', '198.51.100.7' in nft, nft[-800:])
s, r = demander('bannissement-debannir', {'ip': '198.51.100.7', 'prison': 'nginx-panel-refus'})
verifier('débannir', s == 200 and '198.51.100.7' not in [b['ip'] for b in demander('bannissement')[1]['bannis']], r)

s, d = demander('protection')
verifier('vue : visites refusées listées', s == 200, d)
s, r = demander('bannissement-appliquer', f['reglages'] | {k: {'actif': False} for k in ('refus', 'erreurs')})
verifier('surveillances désactivées', s == 200, r)
s, r = demander('protection-appliquer', d['reglages'] | {k: False for k in ('geo', 'attaques', 'chemins', 'robots_seo', 'limite')} | {'ips_bloquees': []})
verifier('règles remises à zéro', s == 200, r)

print('RÉUSSI' if not echecs else f'{echecs} ÉCHEC(S)')
sys.exit(bool(echecs))
