## Nginx Panel 1.3.0

**Écran Protection refait, et Fail2ban intégré.**

- **Vue d'ensemble** : diagnostic en clair (règles absentes, sites non protégés, Nginx qui ne voit
  pas les vraies adresses des visiteurs…), ce que fait la protection en phrases simples, et les
  adresses refusées regroupées, avec « Toujours autoriser » / « Toujours bloquer ».
- **Règles de blocage** : une carte par règle avec son interrupteur et son explication.
- **Fail2ban** : bannissement automatique au pare-feu des adresses qui insistent (pages pièges et
  robots, rafales d'erreurs, trop de requêtes, SSH, récidivistes), préréglages Doux / Normal /
  Strict, liste des bannis et « Débannir ».
- **Tester une visite** : le panneau envoie une vraie requête à Nginx en se faisant passer pour une
  adresse, un logiciel et une page, puis explique la décision étape par étape.

Testé dans Debian 13 neuf, et en mise à jour depuis une ancienne installation (réglages conservés).

Mise à jour : `sudo sh nginx-panel-1.3.0.run` ; le mot de passe et les réglages sont conservés.
L'installateur ajoute Fail2ban ; aucune surveillance du panneau n'est activée d'office.
