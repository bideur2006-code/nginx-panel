#!/usr/bin/env python3
"""Télécharge les bases de localisation DB-IP Lite (CC BY 4.0, db-ip.com)."""
import datetime, gzip, json, os, shutil, sys, tempfile, urllib.request
from pathlib import Path

import maxminddb

DOSSIER = Path('/var/lib/rp-geoip')
DOSSIER.mkdir(mode=0o755, exist_ok=True)
aujourdhui = datetime.date.today()
mois = [aujourdhui, aujourdhui.replace(day=1) - datetime.timedelta(days=1)]
echec = False
for nom in ('city', 'asn'):
    for date in mois:                      # le mois courant n'est pas toujours déjà publié
        url = f'https://download.db-ip.com/free/dbip-{nom}-lite-{date:%Y-%m}.mmdb.gz'
        fd, tmp = tempfile.mkstemp(dir=DOSSIER)
        try:
            demande = urllib.request.Request(url, headers={'User-Agent': 'rp-panel-geoip/1.0'})
            with urllib.request.urlopen(demande, timeout=120) as r, gzip.open(r) as z, os.fdopen(fd, 'wb') as f:
                shutil.copyfileobj(z, f)
            with maxminddb.open_database(tmp) as db:      # refuse un fichier abîmé
                assert db.get('8.8.8.8')
            os.chmod(tmp, 0o644)
            os.replace(tmp, DOSSIER / f'{nom}.mmdb')
            print(f'{nom} : base {date:%Y-%m} installée')
            break
        except Exception as e:
            Path(tmp).unlink(missing_ok=True)
            print(f'{url} : {e}', file=sys.stderr)
    else:
        echec = True
# Liste des régions de chaque pays, pour l'écran « Blocage » (parcours d'une à deux minutes).
try:
    regions = {}
    with maxminddb.open_database(str(DOSSIER / 'city.mmdb')) as db:
        for _, fiche in db:
            pays = (fiche.get('country') or {}).get('iso_code')
            nom = ((fiche.get('subdivisions') or [{}])[0].get('names') or {}).get('en')
            if pays and nom:
                regions.setdefault(pays, set()).add(nom)
    fd, tmp = tempfile.mkstemp(dir=DOSSIER)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        json.dump({p: sorted(n) for p, n in sorted(regions.items())}, f, ensure_ascii=False)
    os.chmod(tmp, 0o644)
    os.replace(tmp, DOSSIER / 'regions.json')
    print(f'régions : {sum(map(len, regions.values()))} dans {len(regions)} pays')
except Exception as e:
    print(f'liste des régions : {e}', file=sys.stderr)
    echec = True
sys.exit(echec)
