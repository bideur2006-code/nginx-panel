"""Tests de l'analyseur : python3 tests/test_analyseur.py [dossier de configuration]"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'app'))
from pathlib import Path
from analyseur import ErreurConfig, analyser, appliquer_operations as appliquer, parcourir

T = 'server {\n    listen 80;  # c\n    server_name a.lan;\n    location / {\n        proxy_pass http://x;\n    }\n}\n'
n = {x['nom']: x['id'] for x in parcourir(analyser(T))}
assert appliquer(T, []) == T
assert appliquer(T, [{'op': 'modifier', 'id': n['listen'], 'args': '81'}]) == T.replace('listen 80', 'listen 81')
assert appliquer(T, [{'op': 'supprimer', 'id': n['listen']}]) == T.replace('    listen 80;  # c\n', '')
r = appliquer(T, [{'op': 'ajouter', 'parent': n['location'], 'nom': 'proxy_buffering', 'args': 'off'},
                  {'op': 'ajouter', 'parent': n['location'], 'nom': 'deny', 'args': 'all'}])
assert r == T.replace('http://x;\n', 'http://x;\n        proxy_buffering off;\n        deny all;\n'), r
r = appliquer('a 1;\nserver { }', [{'op': 'ajouter', 'parent': 5, 'nom': 'listen', 'args': '80'}])
assert [x['nom'] for x in parcourir(analyser(r))] == ['a', 'server', 'listen']
analyser('set $a "x;{}"; if ($host = a) { return 301 https://${host}$request_uri; }')
for mauvais in ('80; root /', '80 { }', '"ouvert', '80 # x'):
    try:
        appliquer(T, [{'op': 'modifier', 'id': n['listen'], 'args': mauvais}]); raise AssertionError(mauvais)
    except ErreurConfig:
        pass
try:
    appliquer(T, [{'op': 'supprimer', 'id': n['location']}, {'op': 'modifier', 'id': n['proxy_pass'], 'args': 'http://y'}]); raise AssertionError
except ErreurConfig:
    pass
for d in sys.argv[1:]:
    for f in Path(d).rglob('*'):
        if f.is_file() and f.parent.name in ('conf.d', 'sites-enabled', 'sites-available', 'snippets') or f.name == 'nginx.conf':
            t = f.read_bytes().decode('latin-1')
            noeuds = list(parcourir(analyser(t)))
            # réécrire chaque valeur à l'identique ne doit rien changer
            assert appliquer(t, [{'op': 'modifier', 'id': x['id'], 'args': x['args']} for x in noeuds if '#' not in x['args']]) == t, f
            print('ok', f.name, len(noeuds), 'directives')
print('TOUS LES TESTS PASSENT')
