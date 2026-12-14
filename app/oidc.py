"""Connexion au panneau par OpenID Connect (Authelia, Authentik, Keycloak…).

Flux « authorization code » avec PKCE, client confidentiel. Bibliothèque standard uniquement :
la signature RS256 du jeton d'identité est vérifiée ici même, avec les clés publiées par le
fournisseur. Le mot de passe local reste toujours utilisable, en secours.
"""
import base64, hashlib, hmac, json, os, re, secrets, ssl, threading, time
import urllib.error, urllib.parse, urllib.request
from pathlib import Path

REGLAGES = Path(os.environ.get('RP_OIDC', '/var/lib/rp-panel/oidc.json'))
CHEMIN_RETOUR = '/api/oidc/retour'
COOKIE = 'rp-oidc'
DELAI = 600                      # secondes pour revenir du fournisseur
PORTEES = 'openid profile email groups'
# DigestInfo de SHA-256 (PKCS#1 v1.5).
PREFIXE_SHA256 = bytes.fromhex('3031300d060960864801650304020105000420')

en_attente = {}                  # state -> données de la connexion commencée
verrou = threading.Lock()
cache = {}                       # émetteur -> (date, découverte, clés)


class ErreurOidc(Exception):
    pass


# ---------- réglages ----------

def lire():
    try:
        r = json.loads(REGLAGES.read_text())
    except (OSError, ValueError):
        r = {}
    return {'actif': False, 'emetteur': '', 'client_id': '', 'secret': '', 'nom': 'Authelia',
            'utilisateurs': [], 'groupes': [], 'ca': ''} | r


def vue():
    r = lire()
    return {k: v for k, v in r.items() if k != 'secret'} | {'secret_defini': bool(r['secret'])}


def _liste(v):
    if isinstance(v, str):
        v = re.split(r'[\s,]+', v)
    return sorted({str(x).strip() for x in v or [] if str(x).strip()})


def enregistrer(c, Refus):
    r = lire()
    emetteur = str(c.get('emetteur', '')).strip().rstrip('/')
    if emetteur and not re.fullmatch(r'https://[A-Za-z0-9._\[\]:-]+(/[A-Za-z0-9._~%/-]*)?', emetteur):
        raise Refus('Adresse du fournisseur invalide : elle doit commencer par https://')
    client_id = str(c.get('client_id', '')).strip()
    if client_id and not re.fullmatch(r'[A-Za-z0-9._~-]{1,100}', client_id):
        raise Refus('Identifiant client invalide (lettres, chiffres, . _ ~ -).')
    nom = str(c.get('nom', '')).strip()[:40] or 'Authelia'
    ca = str(c.get('ca', '')).strip()
    if ca:
        if '-----BEGIN CERTIFICATE-----' not in ca:
            raise Refus('Le certificat de l’autorité doit être au format PEM (-----BEGIN CERTIFICATE-----).')
        try:
            ssl.create_default_context(cadata=ca)
        except (ssl.SSLError, ValueError) as e:
            raise Refus(f'Certificat de l’autorité illisible : {e}')
    nouveau = r | {'actif': bool(c.get('actif')), 'emetteur': emetteur, 'client_id': client_id, 'nom': nom,
                   'utilisateurs': _liste(c.get('utilisateurs')), 'groupes': _liste(c.get('groupes')), 'ca': ca}
    if c.get('secret'):                      # vide = garder le secret enregistré
        nouveau['secret'] = str(c['secret'])
    if nouveau['actif']:
        if not (emetteur and client_id and nouveau['secret']):
            raise Refus('Pour activer : adresse du fournisseur, identifiant client et secret sont obligatoires.')
        if not (nouveau['utilisateurs'] or nouveau['groupes']):
            raise Refus('Indiquez au moins un utilisateur ou un groupe autorisé : sinon, tous les comptes '
                        'du fournisseur pourraient administrer Nginx.')
    REGLAGES.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(REGLAGES, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(nouveau, f)
    cache.clear()
    etat = 'activée' if nouveau['actif'] else 'désactivée'
    return {'message': f'Réglages enregistrés. Connexion {nouveau["nom"]} {etat}.'}


# ---------- échanges avec le fournisseur ----------

def _contexte(r):
    return ssl.create_default_context(cadata=r['ca'] or None)


def _requete(r, url, donnees=None, entetes=None):
    q = urllib.request.Request(url, donnees, {'Accept': 'application/json', 'User-Agent': 'nginx-panel'} | (entetes or {}))
    try:
        with urllib.request.urlopen(q, timeout=10, context=_contexte(r)) as rep:
            return json.loads(rep.read(1_000_000))
    except urllib.error.HTTPError as e:
        corps = e.read(2000).decode('utf-8', 'replace')
        raise ErreurOidc(f'{url} a répondu {e.code} : {corps}')
    except urllib.error.URLError as e:
        raison = e.reason
        if isinstance(raison, ssl.SSLCertVerificationError):
            raise ErreurOidc(f'Certificat de {url} refusé ({raison.verify_message}). '
                             'Certificat local : collez celui de l’autorité dans les réglages.')
        raise ErreurOidc(f'Impossible de joindre {url} : {raison}. Le panneau ne peut joindre que le '
                         'réseau local : si ce nom pointe vers une adresse publique, ajoutez-le dans '
                         '/etc/hosts avec une adresse locale (127.0.0.1 si ce Nginx publie le fournisseur).')
    except ValueError:
        raise ErreurOidc(f'{url} n’a pas renvoyé de JSON.')


def decouvrir(r):
    emetteur = r['emetteur']
    vieux = cache.get(emetteur)
    if vieux and time.time() - vieux[0] < 3600:
        return vieux[1], vieux[2]
    d = _requete(r, emetteur + '/.well-known/openid-configuration')
    for cle in ('authorization_endpoint', 'token_endpoint', 'jwks_uri', 'issuer'):
        if not isinstance(d.get(cle), str):
            raise ErreurOidc(f'Découverte incomplète : « {cle} » manque.')
    if d['issuer'].rstrip('/') != emetteur:
        raise ErreurOidc(f'Le fournisseur se présente comme {d["issuer"]} et non {emetteur}.')
    for cle in ('authorization_endpoint', 'token_endpoint', 'jwks_uri', 'userinfo_endpoint'):
        if d.get(cle) and not d[cle].startswith('https://'):
            raise ErreurOidc(f'« {cle} » n’est pas en https.')
    cles = _requete(r, d['jwks_uri']).get('keys', [])
    cache[emetteur] = (time.time(), d, cles)
    return d, cles


def tester(Refus):
    r = lire()
    if not (r['emetteur']):
        raise Refus('Enregistrez d’abord l’adresse du fournisseur.')
    try:
        cache.pop(r['emetteur'], None)
        d, cles = decouvrir(r)
    except ErreurOidc as e:
        raise Refus('Fournisseur injoignable ou mal configuré.', 502, str(e))
    rsa = sum(1 for k in cles if k.get('kty') == 'RSA')
    return {'message': f'Fournisseur joint : {d["issuer"]}.',
            'detail': f'Connexion : {d["authorization_endpoint"]}\nJetons : {d["token_endpoint"]}\n'
                      f'Clés RSA publiées : {rsa}' + ('' if rsa else '\nAUCUNE clé RSA : la connexion échouera.')}


# ---------- jetons ----------

def _b64(s):
    return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))


def verifier_signature(jeton, cles):
    """Vérifie un JWT signé en RS256 et renvoie son contenu."""
    try:
        h, p, s = jeton.split('.')
        entete, contenu, signature = json.loads(_b64(h)), json.loads(_b64(p)), _b64(s)
    except ValueError:
        raise ErreurOidc('Jeton d’identité illisible.')
    if entete.get('alg') != 'RS256':
        raise ErreurOidc(f'Algorithme de signature {entete.get("alg")} non pris en charge (RS256 attendu).')
    candidates = [k for k in cles if k.get('kty') == 'RSA' and k.get('use', 'sig') == 'sig'
                  and (not entete.get('kid') or k.get('kid') == entete['kid'])]
    condense = hashlib.sha256(f'{h}.{p}'.encode()).digest()
    for k in candidates:
        n, e = int.from_bytes(_b64(k['n']), 'big'), int.from_bytes(_b64(k['e']), 'big')
        taille = (n.bit_length() + 7) // 8
        if taille < 256 or len(signature) != taille:
            continue
        attendu = b'\x00\x01' + b'\xff' * (taille - 3 - len(PREFIXE_SHA256) - 32) + b'\x00' + PREFIXE_SHA256 + condense
        obtenu = pow(int.from_bytes(signature, 'big'), e, n).to_bytes(taille, 'big')
        if hmac.compare_digest(obtenu, attendu):
            return contenu
    raise ErreurOidc('Signature du jeton d’identité invalide.')


# ---------- parcours de connexion ----------

def actif():
    r = lire()
    return r if r['actif'] and r['emetteur'] and r['client_id'] and r['secret'] else None


def info():
    r = actif()
    return {'actif': bool(r), 'nom': r['nom'] if r else ''}


def commencer(adresse_retour):
    """Renvoie (adresse du fournisseur, valeur du cookie qui lie la connexion à ce navigateur)."""
    r = actif()
    if not r:
        raise ErreurOidc('La connexion OpenID Connect n’est pas activée.')
    d, _ = decouvrir(r)
    etat, nonce, lien = secrets.token_urlsafe(24), secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    verificateur = secrets.token_urlsafe(48)
    defi = base64.urlsafe_b64encode(hashlib.sha256(verificateur.encode()).digest()).rstrip(b'=').decode()
    with verrou:
        maintenant = time.time()
        for k in [k for k, v in en_attente.items() if maintenant - v['t'] > DELAI]:
            del en_attente[k]
        if len(en_attente) > 50:
            raise ErreurOidc('Trop de connexions en cours : réessayez dans quelques minutes.')
        en_attente[etat] = {'t': maintenant, 'nonce': nonce, 'verificateur': verificateur,
                            'lien': lien, 'retour': adresse_retour}
    params = {'response_type': 'code', 'client_id': r['client_id'], 'redirect_uri': adresse_retour,
              'scope': PORTEES, 'state': etat, 'nonce': nonce,
              'code_challenge': defi, 'code_challenge_method': 'S256'}
    sep = '&' if '?' in d['authorization_endpoint'] else '?'
    return d['authorization_endpoint'] + sep + urllib.parse.urlencode(params), lien


def terminer(q, lien):
    """Retour du fournisseur : renvoie le nom de l'utilisateur autorisé."""
    if q.get('error'):
        raise ErreurOidc(f'Le fournisseur a refusé : {q.get("error_description") or q["error"]}')
    with verrou:
        attente = en_attente.pop(q.get('state', ''), None)
    if not attente or time.time() - attente['t'] > DELAI:
        raise ErreurOidc('Connexion expirée ou inconnue : recommencez.')
    if not lien or not hmac.compare_digest(lien, attente['lien']):
        raise ErreurOidc('Cette connexion n’a pas été commencée dans ce navigateur.')
    r = actif()
    if not r:
        raise ErreurOidc('La connexion OpenID Connect n’est pas activée.')
    d, cles = decouvrir(r)
    identifiants = base64.b64encode(f'{urllib.parse.quote(r["client_id"], safe="")}:'
                                    f'{urllib.parse.quote(r["secret"], safe="")}'.encode()).decode()
    jetons = _requete(r, d['token_endpoint'], urllib.parse.urlencode({
        'grant_type': 'authorization_code', 'code': q.get('code', ''), 'redirect_uri': attente['retour'],
        'code_verifier': attente['verificateur']}).encode(),
        {'Authorization': 'Basic ' + identifiants, 'Content-Type': 'application/x-www-form-urlencoded'})
    if not jetons.get('id_token'):
        raise ErreurOidc('Le fournisseur n’a pas renvoyé de jeton d’identité.')
    try:
        idt = verifier_signature(jetons['id_token'], cles)
    except ErreurOidc:
        cache.pop(r['emetteur'], None)           # clés peut-être renouvelées : on réessaie une fois
        d, cles = decouvrir(r)
        idt = verifier_signature(jetons['id_token'], cles)
    aud = idt.get('aud')
    aud = aud if isinstance(aud, list) else [aud]
    maintenant = time.time()
    if str(idt.get('iss', '')).rstrip('/') != r['emetteur']:
        raise ErreurOidc('Jeton émis par un autre fournisseur.')
    if r['client_id'] not in aud:
        raise ErreurOidc('Jeton destiné à une autre application.')
    if not isinstance(idt.get('exp'), (int, float)) or idt['exp'] < maintenant - 60:
        raise ErreurOidc('Jeton expiré.')
    if not hmac.compare_digest(str(idt.get('nonce', '')), attente['nonce']):
        raise ErreurOidc('Jeton rejoué ou falsifié (nonce).')
    infos = dict(idt)
    # Authelia met le nom et les groupes dans « userinfo » plutôt que dans le jeton.
    if d.get('userinfo_endpoint') and jetons.get('access_token'):
        u = _requete(r, d['userinfo_endpoint'], None, {'Authorization': 'Bearer ' + jetons['access_token']})
        if u.get('sub') != idt.get('sub'):
            raise ErreurOidc('Réponse « userinfo » incohérente.')
        infos |= u
    nom = str(infos.get('preferred_username') or infos.get('sub') or '')
    groupes = infos.get('groups') or []
    groupes = {str(g) for g in (groupes if isinstance(groupes, list) else [groupes])}
    if nom not in r['utilisateurs'] and not groupes & set(r['groupes']):
        raise ErreurOidc(f'Le compte « {nom} » n’est pas autorisé à administrer ce panneau.')
    return nom
