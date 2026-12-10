**Nginx Panel 1.1.0** : nouvelle identité visuelle et meilleure protection derrière un nom de domaine.

🌐 Site du projet : https://nginx-panel.bideur.fr

### Nouveautés
- **Logo et charte graphique** propres au projet, appliqués à l'interface du panneau (thème clair et sombre).
- **Sécurité** : si le panneau est publié derrière un nom de domaine par Nginx, il vérifie l'adresse réelle du visiteur transmise par le proxy et refuse les visiteurs venant d'Internet.

⚠️ Projet **vibe codé avec Claude Code** par une personne qui n'est pas développeur. Code non relu, sans garantie. Le panneau tourne en root et modifie la configuration de Nginx.

### Installer ou mettre à jour
```bash
sha256sum -c SHA256SUMS.txt
sudo sh nginx-panel-1.1.0.run
```
Une mise à jour garde le mot de passe et les réglages.
