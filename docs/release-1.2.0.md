## Nginx Panel 1.2.0

**Connexion par OpenID Connect** : le panneau peut confier la connexion à Authelia (ou Authentik,
Keycloak…) et profiter de sa double authentification.

- Nouvel écran **Paramètres** : adresse du fournisseur, identifiant et secret client, utilisateurs
  et groupes autorisés, certificat d'autorité facultatif, bouton « Tester le fournisseur ».
- Adresse de retour et exemple de configuration Authelia affichés dans l'écran.
- Le mot de passe local reste utilisable en secours.

Mise à jour : lancez `sudo sh nginx-panel-1.2.0.run` ; le mot de passe et les réglages sont conservés.
