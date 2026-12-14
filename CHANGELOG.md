# Journal des versions

## 1.3.0

- Écran **Protection** (ancien « Blocage ») refait, en quatre onglets :
  - **Vue d'ensemble** : état en un coup d'œil, diagnostic en clair (règles absentes, sites non
    protégés, Nginx qui ne voit pas les vraies adresses des visiteurs…), ce que fait la protection
    en phrases simples, adresses refusées regroupées avec « Toujours autoriser » / « Toujours bloquer » ;
  - **Règles de blocage** : une carte par règle avec son interrupteur, préréglages de débit,
    bouton « Protection recommandée » ;
  - **Fail2ban** : bannissement automatique au pare-feu (pages pièges et robots, rafales
    d'erreurs, dépassements de débit, SSH, récidivistes), préréglages Doux / Normal / Strict,
    liste des adresses bannies avec « Débannir » ;
  - **Tester une visite** : envoie une vraie requête à Nginx en se faisant passer pour une adresse
    (pays), un logiciel et une page, puis explique la décision étape par étape.
- L'installateur installe Fail2ban et ses filtres (aucune surveillance n'est activée d'office).
- Le blocage examine une variable `$rp_ip` : l'adresse du visiteur, ou celle d'un essai venant
  de la machine elle-même (jamais d'Internet).

## 1.2.0

- Nouvel écran **Paramètres** : connexion au panneau par **OpenID Connect** (Authelia, Authentik,
  Keycloak…), donc avec la double authentification du fournisseur. Accès limité à des utilisateurs
  ou des groupes choisis ; le mot de passe local reste utilisable en secours.
- L'écran donne l'adresse de retour et un exemple de configuration pour Authelia.

## 1.1.0

- Nouvelle identité visuelle : logo, couleurs (bleu cobalt et encre), interface du panneau assortie, thème sombre automatique.
- Sécurité : derrière un nom de domaine, l'adresse réelle du visiteur transmise par le proxy est vérifiée ; un visiteur d'Internet est refusé.
- Site du projet : https://nginx-panel.bideur.fr (sources dans `site/`).

## 1.0.0

Première version publique.

- Gestion des sites (`sites-available` / `sites-enabled`) avec champs expliqués, test et retour arrière.
- Certificats Let's Encrypt et locaux.
- Blocage par pays, région, adresse IP, filtre anti-spam et limite de débit (désactivés par défaut).
- Journal d'accès avec localisation faite sur le serveur.
- Installateur en un seul fichier, mise à jour et désinstallation.
