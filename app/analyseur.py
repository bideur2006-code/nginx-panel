"""Analyse et modification chirurgicale d'une configuration Nginx.

Seules les zones modifiées changent : commentaires et mise en forme sont conservés.
"""
import re


class ErreurConfig(ValueError):
    pass


def jetons(texte):
    """Renvoie (type, début, fin) ; type = mot, ';', '{', '}' ou commentaire."""
    i, n = 0, len(texte)
    while i < n:
        c = texte[i]
        if c.isspace():
            i += 1
        elif c == '#':
            j = texte.find('\n', i)
            j = n if j < 0 else j
            yield 'commentaire', i, j
            i = j
        elif c in ';{}':
            yield c, i, i + 1
            i += 1
        elif c in '"\'':
            j = i + 1
            while j < n and texte[j] != c:
                j += 2 if texte[j] == '\\' else 1
            if j >= n:
                raise ErreurConfig('Guillemet non fermé')
            yield 'mot', i, j + 1
            i = j + 1
        else:
            j = i
            while j < n and not texte[j].isspace() and texte[j] not in ';{}':
                if texte[j] == '\\':
                    j += 2
                elif texte.startswith('${', j):
                    k = texte.find('}', j)
                    if k < 0:
                        raise ErreurConfig('Variable ${...} non fermée')
                    j = k + 1
                else:
                    j += 1
            yield 'mot', i, min(j, n)
            i = j


def analyser(texte):
    racine = []
    pile = []          # blocs ouverts
    mots = []
    for type_, d, f in jetons(texte):
        if type_ == 'commentaire':
            continue
        if type_ == 'mot':
            mots.append((d, f))
            continue
        if type_ == '}':
            if mots or not pile:
                raise ErreurConfig('Accolade « } » inattendue ou « ; » manquant')
            bloc = pile.pop()
            bloc['fermeture'] = d
            bloc['fin'] = f
            continue
        if not mots:
            raise ErreurConfig(f'« {type_} » sans directive')
        debut, fin_nom = mots[0]
        a_debut = mots[1][0] if len(mots) > 1 else None
        a_fin = mots[-1][1] if len(mots) > 1 else None
        noeud = {
            'id': debut, 'nom': texte[debut:fin_nom], 'fin_nom': fin_nom,
            'args_debut': a_debut, 'args_fin': a_fin,
            'args': texte[a_debut:a_fin] if a_debut is not None else '',
            'bloc': type_ == '{', 'fin': f, 'enfants': [],
        }
        reste = texte[f:texte.find('\n', f) if '\n' in texte[f:] else len(texte)].strip()
        noeud['commentaire'] = reste if reste.startswith('#') else ''
        (pile[-1]['enfants'] if pile else racine).append(noeud)
        if type_ == '{':
            pile.append(noeud)
        mots = []
    if pile or mots:
        raise ErreurConfig('Fin de fichier inattendue : accolade ou « ; » manquant')
    return racine


def parcourir(noeuds):
    for n in noeuds:
        yield n
        yield from parcourir(n['enfants'])


def verifier_arguments(args):
    """Empêche qu'un champ injecte d'autres directives."""
    for type_, _, _ in jetons(args):
        if type_ != 'mot':
            raise ErreurConfig(
                f'Valeur refusée « {args} » : les caractères ; {{ }} # doivent être entre guillemets')


def appliquer_operations(texte, operations):
    index = {n['id']: n for n in parcourir(analyser(texte))}
    zones = []      # (début, fin, remplacement)
    ajouts = {}     # position -> [texte]
    for op in operations:
        genre = op.get('op')
        if genre == 'ajouter':
            nom, args = op.get('nom', ''), op.get('args', '').strip()
            if not re.fullmatch(r'[a-z_][a-z0-9_]*', nom):
                raise ErreurConfig(f'Nom de directive invalide : « {nom} »')
            verifier_arguments(args)
            parent = None
            if op.get('parent') is not None:
                parent = index.get(op['parent'])
                if not parent or not parent['bloc']:
                    raise ErreurConfig('Bloc parent introuvable')
            ligne = f'{nom} {args}'.rstrip()
            if parent is None:
                pos = len(texte)
                indent = ''
                prefixe = '' if not texte or texte.endswith('\n') else '\n'
            else:
                debut_ligne = texte.rfind('\n', 0, parent['id']) + 1
                base = re.match(r'[ \t]*', texte[debut_ligne:]).group()
                indent = base + '    '
                if parent['enfants']:
                    d = parent['enfants'][-1]['id']
                    avant = texte[texte.rfind('\n', 0, d) + 1:d]
                    if not avant.strip():
                        indent = avant
                dl = texte.rfind('\n', 0, parent['fermeture']) + 1
                if not texte[dl:parent['fermeture']].strip():
                    pos, prefixe = dl, ''
                else:
                    pos, prefixe = parent['fermeture'], '\n'
            if op.get('bloc'):
                corps = f'{indent}{ligne} {{\n{indent}}}\n'
            else:
                corps = f'{indent}{ligne};\n'
            if pos not in ajouts:
                corps = prefixe + corps
            ajouts.setdefault(pos, []).append(corps)
            continue
        noeud = index.get(op.get('id'))
        if not noeud:
            raise ErreurConfig('Directive introuvable (le fichier a changé ?)')
        if genre == 'modifier':
            args = op.get('args', '').strip()
            verifier_arguments(args)
            if noeud['args_debut'] is not None:
                if args:
                    zones.append((noeud['args_debut'], noeud['args_fin'], args))
                else:
                    zones.append((noeud['fin_nom'], noeud['args_fin'], ''))
            elif args:
                zones.append((noeud['fin_nom'], noeud['fin_nom'], ' ' + args))
        elif genre == 'supprimer':
            d, f = noeud['id'], noeud['fin']
            dl = texte.rfind('\n', 0, d) + 1
            fl = texte.find('\n', f)
            fl = len(texte) if fl < 0 else fl
            reste = texte[f:fl].strip()
            if not texte[dl:d].strip() and (not reste or reste.startswith('#')):
                d, f = dl, min(fl + 1, len(texte))
            zones.append((d, f, ''))
        else:
            raise ErreurConfig('Opération inconnue')
    zones += [(p, p, ''.join(t)) for p, t in ajouts.items()]
    zones.sort(key=lambda z: (z[0], z[1]), reverse=True)
    limite = len(texte) + 1
    for d, f, r in zones:
        if f > limite:
            raise ErreurConfig('Modifications qui se chevauchent (bloc supprimé et modifié à la fois)')
        texte = texte[:d] + r + texte[f:]
        limite = d
    analyser(texte)
    return texte
