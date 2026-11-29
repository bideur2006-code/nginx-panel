"""Ajoute automatiquement un certificat à la configuration Nginx.

Domaine déjà servi par un bloc « server » : le HTTPS et le certificat y sont ajoutés.
Sinon : un site est créé dans sites-available/ et activé, vers la machine interne si elle est indiquée,
sinon avec la page par défaut.
« s » est le module serveur.
"""
import os

import certificats as gc
import protection
import taches
from analyseur import ErreurConfig, analyser, appliquer_operations, parcourir


def couvre(noms_certificat, domaine):
    domaine = domaine.lower()
    parent = domaine.split('.', 1)[-1]
    return any(n.lower() in (domaine, f'*.{parent}') for n in noms_certificat)


def port_de(listen):
    adresse = listen['args'].split()[0] if listen['args'] else ''
    if adresse.startswith('unix:'):
        return None
    if adresse.isdigit():
        return int(adresse)
    fin = adresse.rsplit(':', 1)[-1]
    return int(fin) if fin.isdigit() else 80


def fichiers_actifs(s):
    charges = s.fichiers_charges()
    for etiquette, chemin, _, desactive in gc.sources(s):
        if desactive:
            continue
        if charges:
            if os.path.realpath(chemin) not in charges:
                continue
        elif etiquette.startswith('snippets/') or s.est_inactif(etiquette):
            continue
        yield etiquette, chemin


def planifier(s, domaines, noms_certificat, options, cert, cle):
    """Renvoie (changements, résumé). Lève une erreur avant toute écriture si c'est impossible."""
    voulus = {d.lower() for d in domaines}
    fichiers, couverts, redirections = [], set(), set()
    for etiquette, chemin in fichiers_actifs(s):
        octets = chemin.read_bytes()
        texte = s.decoder(octets)[0].replace('\r\n', '\n')
        try:
            arbre = analyser(texte)
        except ErreurConfig:
            raise s.Refus(f'{etiquette} est illisible : corrigez-le d’abord.')
        cibles = []
        for srv in gc.serveurs(arbre):
            noms = {n.lower() for n in gc.noms_de(srv)}
            if not noms & voulus:
                continue
            if gc.est_redirection(srv):
                redirections |= noms
            else:
                cibles.append(srv)
        if cibles:
            fichiers.append((etiquette, octets, texte, cibles))

    changements, resume, deja_https = {}, [], set()
    # Les blocs déjà en HTTPS passent en premier : eux seuls recevront le certificat.
    for _, _, _, cibles in fichiers:
        for srv in cibles:
            if gc.a_du_ssl(srv):
                deja_https |= {n.lower() for n in gc.noms_de(srv)}

    for etiquette, octets, texte, cibles in fichiers:
        operations, ajouts_fin = [], []
        for srv in cibles:
            noms = sorted(gc.noms_de(srv))
            ssl_present = gc.a_du_ssl(srv)
            if not ssl_present and {n.lower() for n in noms} & deja_https:
                continue                  # la version HTTP d'un site déjà en HTTPS
            manquants = [n for n in noms if not couvre(noms_certificat, n)]
            if manquants:
                raise s.Refus(f'Un site de {etiquette} sert aussi {", ".join(manquants)} : '
                              'ajoutez ces noms au certificat.')
            directs = {k: [n for n in srv['enfants'] if n['nom'] == k]
                       for k in ('listen', 'ssl_certificate', 'ssl_certificate_key')}
            couverts |= {n.lower() for n in noms}

            def regler(nom, valeur):
                if directs[nom]:
                    operations.extend({'op': 'modifier', 'id': n['id'], 'args': str(valeur)} for n in directs[nom])
                else:
                    operations.append({'op': 'ajouter', 'parent': srv['id'], 'nom': nom, 'args': str(valeur)})

            def ajouter(nom, args):
                operations.append({'op': 'ajouter', 'parent': srv['id'], 'nom': nom, 'args': args})

            if ssl_present:
                regler('ssl_certificate', cert)
                regler('ssl_certificate_key', cle)
                resume.append(f'{etiquette} : certificat remplacé pour {", ".join(noms)}')
                continue

            en_clair = [n for n in directs['listen'] if port_de(n) == 80]
            defaut = any('default_server' in n['args'].split() for n in en_clair)
            a_redirection = bool({n.lower() for n in noms} & redirections)
            rediriger = bool(options.get('redirection')) and not defaut
            ajouter('listen', '443 ssl')
            ajouter('listen', '[::]:443 ssl')
            regler('ssl_certificate', cert)
            regler('ssl_certificate_key', cle)
            if not any(n['nom'] == 'ssl_protocols' for n in srv['enfants']) and \
                    not any(n['nom'] == 'include' and 'options-ssl' in n['args'] for n in srv['enfants']):
                ajouter('ssl_protocols', 'TLSv1.2 TLSv1.3')
            note = ''
            if rediriger:
                operations.extend({'op': 'supprimer', 'id': n['id']} for n in en_clair)
                if not a_redirection:
                    ajouts_fin.append('server {\n    listen 80;\n    listen [::]:80;\n'
                                      f'    server_name {" ".join(noms)};\n'
                                      '    return 301 https://$host$request_uri;\n}\n')
                note = ', HTTP redirigé vers HTTPS'
            elif not directs['listen'] and not a_redirection:
                ajouter('listen', '80')   # sans « listen », le port 80 était implicite
            resume.append(f'{etiquette} : HTTPS ajouté à {", ".join(noms)}{note}')
        if operations:
            nouveau = appliquer_operations(texte, operations)
            if ajouts_fin:
                nouveau = nouveau.rstrip('\n') + '\n\n' + '\n'.join(ajouts_fin)
            if (s.NGINX / protection.REFUS).is_file():
                nouveau = protection.inserer_inclusion(nouveau)
            changements[etiquette] = s.convertir_texte(nouveau, octets)

    restants = [d for d in domaines if d.lower() not in couverts]
    if restants:
        liste = ' '.join(restants)
        cible = str(options.get('cible') or '').strip()
        rel, contenu = s.generer_site(
            {'domaines': liste, 'cible': cible, 'https': True,
             'certificat': 'nouveau', 'redirection': options.get('redirection'),
             'websocket': options.get('websocket')},
            certificat={'cert': cert, 'cle': cle}, statique=not cible)
        s.chemin_sur(rel)
        if rel in changements:            # le fichier du domaine est déjà modifié ci-dessus
            changements[rel] = changements[rel].rstrip() + b'\n\n' + contenu.encode()
        else:
            changements.update(s.changements_nouveau_site(rel, contenu))
        resume.append(f'{rel} : nouveau site HTTPS {liste} → {cible or "page par défaut (" + s.WEBROOT + ")"}')
    return changements, resume


def appliquer(s, domaines, noms_certificat, options, cert, cle):
    taches.etape('Ajout du certificat à la configuration Nginx')
    changements, resume = planifier(s, domaines, noms_certificat, options, cert, cle)
    for ligne in resume:
        taches.noter(ligne + '\n')
    if changements:
        r = s.transaction(changements, f'Ajout du certificat de {domaines[0]} à la configuration')
        taches.noter(r.get('detail', '') + '\n')
    return resume
