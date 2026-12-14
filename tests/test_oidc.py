"""Connexion OpenID Connect de bout en bout, sans réseau ni root :
un faux fournisseur (comme Authelia) et le panneau tournent sur 127.0.0.1.
    python3 tests/test_oidc.py
Il faut openssl (pour fabriquer les clés et signer les jetons)."""
import base64, http.server, json, os, re, socket, ssl, subprocess, sys, tempfile, threading, time
import urllib.error, urllib.parse, urllib.request
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent
TMP = Path(tempfile.mkdtemp(prefix='oidc-'))
echecs = 0


def verifier(nom, condition, detail=''):
    global echecs
    echecs += not condition
    print('  ok ' if condition else '  ÉCHEC ', nom, '' if condition else detail)


def port_libre():
    s = socket.socket(); s.bind(('127.0.0.1', 0)); p = s.getsockname()[1]; s.close(); return p


def b64(o):
    return base64.urlsafe_b64encode(o).rstrip(b'=').decode()


def ssl_(*a):
    subprocess.run(['openssl', *a], check=True, capture_output=True)


# Certificat TLS commun (fournisseur et panneau) et clé de signature des jetons.
ssl_('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=127.0.0.1',
     '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', str(TMP / 'tls.key'), '-out', str(TMP / 'tls.crt'))
ssl_('genrsa', '-out', str(TMP / 'sig.key'), '2048')
texte = subprocess.run(['openssl', 'rsa', '-in', str(TMP / 'sig.key'), '-noout', '-modulus'],
                       capture_output=True, text=True, check=True).stdout
N = bytes.fromhex(texte.strip().split('=')[1])
JWKS = {'keys': [{'kty': 'RSA', 'use': 'sig', 'alg': 'RS256', 'kid': 'k1', 'n': b64(N), 'e': b64(b'\x01\x00\x01')}]}

P_FOURNISSEUR, P_PANNEAU = port_libre(), port_libre()
EMETTEUR = f'https://127.0.0.1:{P_FOURNISSEUR}'
CLIENT, SECRET = 'nginx-panel', 'secret-de-test'
utilisateur = {'nom': 'alice', 'groupes': ['admins'], 'nonce_force': None}
codes = {}


def signer(contenu):
    corps = b64(json.dumps({'alg': 'RS256', 'kid': 'k1', 'typ': 'JWT'}).encode()) + '.' + b64(json.dumps(contenu).encode())
    sig = subprocess.run(['openssl', 'dgst', '-sha256', '-sign', str(TMP / 'sig.key')], input=corps.encode(),
                         capture_output=True, check=True).stdout
    return corps + '.' + b64(sig)


class Fournisseur(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def json(self, code, o):
        c = json.dumps(o).encode()
        self.send_response(code); self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(c))); self.end_headers(); self.wfile.write(c)

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
        if u.path == '/.well-known/openid-configuration':
            return self.json(200, {'issuer': EMETTEUR, 'authorization_endpoint': EMETTEUR + '/authorize',
                                   'token_endpoint': EMETTEUR + '/token', 'userinfo_endpoint': EMETTEUR + '/userinfo',
                                   'jwks_uri': EMETTEUR + '/jwks'})
        if u.path == '/jwks':
            return self.json(200, JWKS)
        if u.path == '/authorize':           # l'utilisateur s'est authentifié (2FA comprise)
            code = os.urandom(8).hex()
            codes[code] = q
            self.send_response(302)
            self.send_header('Location', q['redirect_uri'] + '?' + urllib.parse.urlencode({'code': code, 'state': q['state']}))
            self.end_headers(); return
        if u.path == '/userinfo':
            ok = self.headers.get('Authorization') == 'Bearer acces-' + utilisateur['nom']
            return self.json(200 if ok else 401, {'sub': 'id-' + utilisateur['nom'], 'preferred_username': utilisateur['nom'],
                                                  'groups': utilisateur['groupes']})
        self.json(404, {})

    def do_POST(self):
        corps = {k: v[0] for k, v in urllib.parse.parse_qs(self.rfile.read(int(self.headers['Content-Length'])).decode()).items()}
        attendu = 'Basic ' + base64.b64encode(f'{CLIENT}:{SECRET}'.encode()).decode()
        q = codes.pop(corps.get('code'), None)
        if self.headers.get('Authorization') != attendu or not q:
            return self.json(401, {'error': 'invalid_client'})
        import hashlib
        defi = b64(hashlib.sha256(corps['code_verifier'].encode()).digest())
        if defi != q['code_challenge'] or corps['redirect_uri'] != q['redirect_uri']:
            return self.json(400, {'error': 'invalid_grant'})
        idt = {'iss': EMETTEUR, 'aud': [CLIENT], 'sub': 'id-' + utilisateur['nom'], 'exp': time.time() + 300,
               'iat': time.time(), 'nonce': utilisateur['nonce_force'] or q['nonce']}
        self.json(200, {'access_token': 'acces-' + utilisateur['nom'], 'token_type': 'Bearer', 'id_token': signer(idt)})


f = http.server.ThreadingHTTPServer(('127.0.0.1', P_FOURNISSEUR), Fournisseur)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(TMP / 'tls.crt', TMP / 'tls.key')
f.socket = ctx.wrap_socket(f.socket, server_side=True)
threading.Thread(target=f.serve_forever, daemon=True).start()

# Le panneau, dans un dossier temporaire.
(TMP / 'nginx').mkdir()
(TMP / 'nginx' / 'nginx.conf').write_text('events {}\nhttp {}\n')
env = os.environ | {'RP_NGINX_DIR': str(TMP / 'nginx'), 'RP_DATA_DIR': str(TMP / 'donnees'), 'RP_AUTH': str(TMP / 'auth.json'),
                    'RP_CERT': str(TMP / 'tls.crt'), 'RP_KEY': str(TMP / 'tls.key'), 'RP_PORT': str(P_PANNEAU),
                    'RP_BIND': '127.0.0.1', 'RP_OIDC': str(TMP / 'donnees' / 'oidc.json'), 'RP_ERROR_LOG': str(TMP / 'err.log'),
                    'RP_CMD_TEST': 'true', 'RP_CMD_RELOAD': 'true', 'RP_CMD_ACTIVE': 'true', 'RP_CMD_DUMP': 'true'}
subprocess.run([sys.executable, '-B', str(RACINE / 'app' / 'serveur.py'), 'mot-de-passe'], env=env,
               input='admin\nmotdepasse-local\n', text=True, check=True, capture_output=True)
panneau = subprocess.Popen([sys.executable, '-B', str(RACINE / 'app' / 'serveur.py')], env=env,
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
BASE = f'https://127.0.0.1:{P_PANNEAU}'
for _ in range(50):
    try:
        socket.create_connection(('127.0.0.1', P_PANNEAU), 0.2).close(); break
    except OSError:
        time.sleep(0.1)


class Navigateur:
    """Suit les redirections à la main et garde les cookies, comme un navigateur."""
    def __init__(self):
        self.cookies, self.csrf = {}, ''
        self.ctx = ssl.create_default_context(cafile=TMP / 'tls.crt')

    def requete(self, url, corps=None):
        entetes = {'Cookie': '; '.join(f'{k}={v}' for k, v in self.cookies.items()), 'X-CSRF': self.csrf}
        if corps is not None:
            entetes['Content-Type'] = 'application/json'
        q = urllib.request.Request(url, None if corps is None else json.dumps(corps).encode(), entetes)
        ouvreur = urllib.request.build_opener(urllib.request.HTTPSHandler(context=self.ctx), SansRedirection)
        try:
            r = ouvreur.open(q, timeout=20)
        except urllib.error.HTTPError as e:
            r = e
        for c in r.headers.get_all('Set-Cookie') or []:
            k, v = c.split(';')[0].split('=', 1)
            if 'Max-Age=0' in c:
                self.cookies.pop(k, None)
            else:
                self.cookies[k] = v
        return r.status, r.headers, r.read()

    def suivre(self, url):
        for _ in range(10):
            s, h, c = self.requete(url)
            if s != 302:
                return url, s, c
            url = urllib.parse.urljoin(url, h['Location'])
        raise RuntimeError('trop de redirections')

    def api(self, route, corps=None):
        s, _, c = self.requete(BASE + '/api/' + route, corps)
        return s, json.loads(c or b'{}')


class SansRedirection(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        return None


try:
    print('Panneau sans OIDC')
    n = Navigateur()
    verifier('info : désactivé', n.api('oidc/info') == (200, {'actif': False, 'nom': ''}))
    url, s, _ = n.suivre(BASE + '/api/oidc/debut')
    verifier('début refusé tant que rien n’est réglé', 'erreur_oidc=' in url, url)

    print('Réglages')
    s, r = n.api('connexion', {'utilisateur': 'admin', 'mdp': 'motdepasse-local'})
    verifier('connexion par mot de passe', s == 200, r)
    n.csrf = r['csrf']
    reglages = {'actif': True, 'nom': 'Authelia', 'emetteur': EMETTEUR + '/', 'client_id': CLIENT, 'secret': SECRET,
                'utilisateurs': '', 'groupes': '', 'ca': (TMP / 'tls.crt').read_text()}
    s, r = n.api('oidc-enregistrer', reglages)
    verifier('refus sans utilisateur ni groupe', s == 400, r)
    s, r = n.api('oidc-enregistrer', reglages | {'emetteur': 'http://x'})
    verifier('refus d’un fournisseur en http', s == 400, r)
    s, r = n.api('oidc-enregistrer', reglages | {'groupes': 'admins, ops'})
    verifier('enregistrement', s == 200, r)
    s, r = n.api('oidc')
    verifier('le secret n’est jamais renvoyé', s == 200 and 'secret' not in r and r['secret_defini'] and r['groupes'] == ['admins', 'ops']
             and r['emetteur'] == EMETTEUR, r)
    verifier('fichier de réglages en 0600', (TMP / 'donnees' / 'oidc.json').stat().st_mode & 0o777 == 0o600)
    s, r = n.api('oidc-tester', {})
    verifier('test du fournisseur', s == 200 and 'Clés RSA publiées : 1' in r['detail'], r)
    s, r = n.api('oidc-enregistrer', reglages | {'groupes': 'admins, ops', 'secret': ''})
    verifier('secret vide = secret gardé', s == 200 and json.loads((TMP / 'donnees' / 'oidc.json').read_text())['secret'] == SECRET)

    print('Connexion par le fournisseur')
    b = Navigateur()
    verifier('info : activé', b.api('oidc/info') == (200, {'actif': True, 'nom': 'Authelia'}))
    verifier('pas de session au départ', b.api('session')[0] == 401)
    url, s, _ = b.suivre(BASE + '/api/oidc/debut')
    verifier('retour sur le panneau', url == BASE + '/', url)
    s, r = b.api('session')
    verifier('session ouverte (membre du groupe admins)', s == 200 and r.get('csrf'), r)
    verifier('cookie temporaire effacé', 'rp-oidc' not in b.cookies, b.cookies)
    b.csrf = r['csrf']
    verifier('API utilisable', b.api('etat')[0] == 200)

    utilisateur.update(nom='bob', groupes=['famille'])
    c = Navigateur()
    url, s, _ = c.suivre(BASE + '/api/oidc/debut')
    verifier('compte non autorisé refusé', 'erreur_oidc=' in url and 'bob' in urllib.parse.unquote(url) and c.api('session')[0] == 401, url)

    utilisateur.update(nom='bob', groupes=[], nonce_force='autre')
    n.api('oidc-enregistrer', reglages | {'utilisateurs': 'bob', 'secret': ''})
    c = Navigateur()
    url, s, _ = c.suivre(BASE + '/api/oidc/debut')
    verifier('nonce faux refusé', 'nonce' in urllib.parse.unquote(url) and c.api('session')[0] == 401, url)
    utilisateur['nonce_force'] = None
    c = Navigateur()
    c.suivre(BASE + '/api/oidc/debut')
    verifier('utilisateur autorisé par son nom', c.api('session')[0] == 200)

    print('Attaques')
    d = Navigateur()
    s, h, _ = d.requete(BASE + '/api/oidc/debut')
    autorisation = h['Location']
    s, h, _ = d.requete(autorisation)              # le fournisseur renvoie le code
    retour = h['Location']
    pirate = Navigateur()
    url, s, _ = pirate.suivre(retour)
    verifier('code volé utilisé dans un autre navigateur : refusé', 'erreur_oidc=' in url and pirate.api('session')[0] == 401, url)
    url, s, _ = d.suivre(retour)
    verifier('state à usage unique', 'erreur_oidc=' in url and d.api('session')[0] == 401, url)
    url, s, _ = Navigateur().suivre(BASE + '/api/oidc/retour?code=x&state=y')
    verifier('state inventé refusé', 'erreur_oidc=' in url, url)
    JWKS['keys'][0]['n'] = b64(bytes([N[0] ^ 1]) + N[1:])
    import importlib; sys.path.insert(0, str(RACINE / 'app'))
    oidc = importlib.import_module('oidc')
    try:
        oidc.verifier_signature(signer({'a': 1}), JWKS['keys']); ok = False
    except oidc.ErreurOidc:
        ok = True
    verifier('signature avec une autre clé refusée', ok)
    JWKS['keys'][0]['n'] = b64(N)
    jeton = signer({'a': 1})
    verifier('signature valide acceptée', oidc.verifier_signature(jeton, JWKS['keys']) == {'a': 1})
    h_, p_, s_ = jeton.split('.')
    try:
        oidc.verifier_signature('.'.join([h_, b64(b'{"a":2}'), s_]), JWKS['keys']); ok = False
    except oidc.ErreurOidc:
        ok = True
    verifier('contenu modifié refusé', ok)
    try:
        oidc.verifier_signature('.'.join([b64(b'{"alg":"none"}'), p_, '']), JWKS['keys']); ok = False
    except oidc.ErreurOidc:
        ok = True
    verifier('alg « none » refusé', ok)
finally:
    panneau.terminate()
    erreurs = panneau.communicate(timeout=5)[1].decode()
    if 'Traceback' in erreurs:
        print(erreurs)
        echecs += 1
    f.shutdown()

print('RÉUSSI' if not echecs else f'{echecs} ÉCHEC(S)')
sys.exit(bool(echecs))
