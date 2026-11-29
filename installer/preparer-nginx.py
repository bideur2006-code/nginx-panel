#!/usr/bin/env python3
"""Fait charger conf.d/ et sites-enabled/ par nginx.conf s'il ne le fait pas déjà.

Usage : preparer-nginx.py DOSSIER_DE_L_APPLICATION DOSSIER_NGINX
"""
import sys
from pathlib import Path

sys.path.insert(0, sys.argv[1])
from analyseur import analyser, appliquer_operations

nginx = Path(sys.argv[2])
fichier = nginx / 'nginx.conf'
texte = fichier.read_bytes().decode('latin-1')
http = next((n for n in analyser(texte) if n['nom'] == 'http' and n['bloc']), None)
if http is None:
    sys.exit('nginx.conf ne contient pas de bloc « http » : configuration trop inhabituelle.')
presents = [n['args'].strip('"\'') for n in http['enfants'] if n['nom'] == 'include']


def charge(dossier):
    return any(a.startswith((f'{dossier}/', f'{nginx}/{dossier}/')) for a in presents)


manquants = [(d, motif) for d, motif in (('conf.d', '*.conf'), ('sites-enabled', '*')) if not charge(d)]
if manquants:
    operations = [{'op': 'ajouter', 'parent': http['id'], 'nom': 'include', 'args': f'{nginx}/{d}/{motif}'}
                  for d, motif in manquants]
    fichier.write_bytes(appliquer_operations(texte, operations).encode('latin-1'))
    print('Ajouté à nginx.conf :', ', '.join(f'include {nginx}/{d}/{m};' for d, m in manquants))
