# Journal des versions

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
