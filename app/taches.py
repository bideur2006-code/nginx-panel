"""Tâches longues (Certbot) exécutées en arrière-plan avec un journal consultable en direct."""
import secrets, subprocess, threading, time

local = threading.local()
taches = {}
_verrou = threading.Lock()
LIMITE = 400_000


def noter(texte):
    """Ajoute du texte au journal de la tâche du fil courant (sans effet hors tâche)."""
    t = getattr(local, 'tache', None)
    if t is not None and len(t['journal']) < LIMITE:
        t['journal'] += texte


def etape(texte):
    noter(f'\n[{time.strftime("%H:%M:%S")}] ▶ {texte}\n')


def en_cours():
    return next((i for i, t in list(taches.items()) if not t['fini']), None)


def demarrer(titre, fonction, erreurs):
    """Lance fonction() dans un fil. « erreurs » : l'exception métier portant .detail."""
    with _verrou:
        if en_cours():
            raise erreurs('Une opération sur les certificats est déjà en cours.', 409)
        for vieux in list(taches)[:-9]:
            del taches[vieux]
        ident = secrets.token_urlsafe(12)
        t = taches[ident] = {'titre': titre, 'journal': '', 'fini': False, 'ok': False,
                             'message': '', 'debut': time.time(), 'fin': None}

    def executer():
        local.tache = t
        etape(titre)
        try:
            res = fonction()
            t['ok'], t['message'] = res.get('ok', True), res.get('message', 'Terminé.')
        except erreurs as e:
            t['message'] = str(e)
            # La sortie de Certbot est déjà affichée : on n'ajoute que le nouveau.
            if e.detail and e.detail.strip() not in t['journal']:
                noter('\n' + e.detail + '\n')
        except Exception as e:
            t['message'] = f'Erreur : {e}'
        finally:
            etape(('✔ ' if t['ok'] else '✖ ') + t['message'])
            t['fin'] = time.time()
            t['fini'] = True

    threading.Thread(target=executer, daemon=True).start()
    return ident


def lire(ident, depuis):
    t = taches.get(ident)
    if t is None:
        return None
    fini = t['fini']                  # lu avant le journal : rien ne se perd à la fin
    journal = t['journal']
    return {'titre': t['titre'], 'texte': journal[depuis:], 'position': len(journal), 'fini': fini,
            'ok': t['ok'], 'message': t['message'], 'duree': int((t['fin'] or time.time()) - t['debut'])}


def executer_en_direct(cmd, delai):
    """Comme subprocess.run, mais chaque ligne rejoint le journal dès qu'elle arrive."""
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    except OSError as e:
        noter(str(e) + '\n')
        return False, str(e)
    minuteur = threading.Timer(delai, p.kill)
    minuteur.start()
    sortie = []
    try:
        for brut in p.stdout:
            ligne = brut.decode('utf-8', 'replace')
            sortie.append(ligne)
            noter(ligne)
        p.wait()
    finally:
        minuteur.cancel()
        p.stdout.close()
    return p.returncode == 0, ''.join(sortie).strip()
