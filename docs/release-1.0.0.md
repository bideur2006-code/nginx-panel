**Nginx Panel 1.0.0** : une interface web locale pour gérer un reverse proxy Nginx.

⚠️ Projet **vibe codé avec Claude Code** par une personne qui n'est pas développeur. Code non relu, sans garantie. Le panneau tourne en root et modifie la configuration de Nginx.

### Installer
```bash
sha256sum -c SHA256SUMS.txt
sudo sh nginx-panel-1.0.0.run
```

Essayé dans des conteneurs : Debian 13, Ubuntu 24.04, Arch Linux, openSUSE Tumbleweed et Fedora 44 (sans blocage par pays). Pas encore essayé : SELinux actif, pare-feu actif, RHEL / Alma / Rocky, vrai certificat Let's Encrypt sur ces distributions.
