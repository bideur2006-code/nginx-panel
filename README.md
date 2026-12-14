<p align="center"><img src="site/logo.svg" alt="Logo de Nginx Panel" width="110"></p>

<h1 align="center">Nginx Panel</h1>

<p align="center"><b><a href="https://nginx-panel.bideur.fr">nginx-panel.bideur.fr</a></b> · <a href="https://github.com/bideur2006-code/nginx-panel/releases/latest">Télécharger</a></p>

Une interface web, **accessible seulement depuis le réseau local**, pour gérer un reverse proxy
Nginx : sites, certificats HTTPS, blocage des indésirables et journal des visites.
**Un seul fichier installe tout.**

*A LAN-only web panel to manage an Nginx reverse proxy on Linux. The interface is in French.*

> ## ⚠️ Projet « vibe codé »
>
> **Je ne suis pas développeur.** Ce projet a été entièrement réalisé en *vibe coding* avec
> **[Claude Code](https://claude.com/claude-code)** (l'IA d'Anthropic) : j'ai décrit ce que je
> voulais et essayé le résultat, et **c'est Claude Code qui a écrit le code**, les tests et
> cette documentation.
>
> - Le code n'a **pas été relu par un développeur** et n'a **pas été audité** côté sécurité.
> - Le panneau tourne en **root** et **modifie la configuration de Nginx** : faites une sauvegarde
>   de votre serveur, et essayez-le d'abord sur une machine qui n'est pas critique.
> - Il est fourni **tel quel, sans aucune garantie** (voir la [licence](LICENSE)).
> - Je ne pourrai pas forcément répondre aux questions techniques ni corriger les bugs.

![Configuration d'un site avec des champs expliqués](docs/configuration.png)

## Fonctions

- **Sites** : un fichier par domaine dans `sites-available`, activé ou désactivé d'un
  interrupteur (lien dans `sites-enabled`).
- **Modification guidée** : chaque réglage Nginx est expliqué ; l'édition du fichier brut reste
  possible.
- **Filet de sécurité** : chaque changement est sauvegardé, testé par `nginx -t`, puis appliqué.
  En cas d'échec, l'ancienne configuration est remise. Un historique permet de revenir en arrière.
- **Certificats** : Let's Encrypt (avec console en direct) ou certificats locaux, ajout
  automatique à la configuration, renouvellement, suppression complète.
- **Protection** : blocage par continents, pays, régions, adresses IP, robots, pages pièges et
  limite de débit, avec un diagnostic en clair et un bouton **« Tester une visite »** qui vérifie
  la décision de Nginx. Le réseau local et la validation Let's Encrypt ne sont jamais bloqués.
- **Fail2ban** intégré : les adresses qui insistent (pages pièges, scanners, rafales) sont bannies
  au pare-feu pour une durée choisie ; liste des bannis et « Débannir ».
  **Tout est désactivé à l'installation.**
- **Connexion par OpenID Connect** (facultative) : Authelia, Authentik, Keycloak… avec leur
  double authentification. Accès limité à des utilisateurs ou des groupes ; le mot de passe local
  reste utilisable en secours. Réglages dans « Paramètres ».
- **Journal d'accès** lisible : visiteurs, pays et ville, propriétaire de l'adresse, tentatives
  suspectes. La localisation est faite **sur le serveur** : les adresses des visiteurs ne sont
  envoyées à personne.

| Nouveau site | Protection |
|---|---|
| ![Publier un nouveau service](docs/nouveau-site.png) | ![Écran Protection : vue d’ensemble](docs/blocage.png) |

## Distributions

Il faut **systemd**, **Python 3.9 ou plus récent**, et une distribution utilisant `apt`, `dnf`,
`pacman` ou `zypper`.

Le parcours complet (installation sur un Nginx ayant déjà un site, utilisation, mise à jour,
désinstallation) a été rejoué dans des **conteneurs neufs** en processeur x86_64 :

| Distribution | Installation | Blocage par pays |
|---|---|---|
| Debian 13 | ✅ | ✅ |
| Ubuntu 24.04 | ✅ | ✅ |
| Arch Linux | ✅ | ✅ |
| openSUSE Tumbleweed | ✅ | ✅ |
| Fedora 44 | ✅ | ❌ Fedora ne fournit pas le module `geoip2` de Nginx |

**Pas encore essayé :**

- RHEL, AlmaLinux, Rocky Linux et les versions plus anciennes des distributions ci-dessus ;
- **SELinux actif** (Fedora, RHEL) : l'installateur fait les réglages prévus, mais les
  conteneurs de test n'avaient pas SELinux ;
- un pare-feu actif ;
- la demande d'un vrai certificat Let's Encrypt sur ces distributions (les tests utilisent un
  certificat local).

Les distributions **sans systemd** (Alpine, par exemple) ne sont pas prises en charge.

## Installer

Téléchargez `nginx-panel-X.Y.Z.run` et `SHA256SUMS.txt` depuis les **Releases**, puis, sur le
serveur :

```bash
sha256sum -c SHA256SUMS.txt
sudo sh nginx-panel-*.run
```

L'installateur demande un identifiant et un mot de passe, puis affiche l'adresse du panneau :
`https://ADRESSE_DU_SERVEUR:8765`. Le navigateur signale le certificat : il est **auto-signé**,
créé sur votre serveur.

| Option | Rôle |
|---|---|
| `--port 9000` | autre port que 8765 |
| `--nom proxy.maison` | nom accepté dans la barre d'adresse (les adresses IP privées le sont toujours) |

Pour regarder le contenu du fichier avant de l'exécuter :
`sh nginx-panel-*.run --extraire dossier/`

### Ce que l'installateur fait sur le serveur

1. Installe les paquets : Nginx, Python, OpenSSL, et si possible Certbot, le lecteur de
   localisation, le module `geoip2` et Fail2ban (avec ses filtres `nginx-panel-*`, sans
   surveillance activée ; sur Debian, Fail2ban protège aussi SSH par défaut).
2. Vérifie que la configuration actuelle de Nginx est valide (sinon, il s'arrête sans la
   modifier).
3. Sauvegarde `/etc/nginx` dans `/var/lib/rp-panel/`.
4. Crée `sites-available`, `sites-enabled` et `snippets` ; ajoute à `nginx.conf`, si besoin,
   le chargement de `conf.d/` et `sites-enabled/` et celui du module `geoip2`. **Redémarre Nginx.**
5. Ajoute un journal détaillé et les règles de blocage (désactivées) dans `conf.d/`. **Vos sites
   ne sont pas modifiés** tant que vous n'appliquez pas de blocage.
6. Installe le service `rp-panel` et la commande `nginx-panel`.
7. Télécharge la base de localisation (DB-IP Lite, environ 130 Mo sur le disque, mise à jour
   chaque mois).
8. Avec SELinux : autorise Nginx à joindre vos services (`httpd_can_network_connect`).

Il **n'ouvre aucun port** dans le pare-feu : il affiche la commande à lancer.

**Vos sites existants** placés dans `conf.d/` continuent de fonctionner et restent modifiables
dans le panneau (rubrique « Réglages généraux »). L'interrupteur concerne les sites de
`sites-available`, où le panneau crée les nouveaux.

## Mettre à jour

Lancez le fichier `.run` de la nouvelle version : le mot de passe et les réglages sont conservés.

## Administrer

```bash
sudo nginx-panel etat
sudo nginx-panel mot-de-passe
sudo nginx-panel journal
sudo nginx-panel localisation        # mettre à jour la base de localisation
sudo nginx-panel desinstaller        # --tout pour effacer aussi réglages et sauvegardes
```

La désinstallation retire les ajouts du panneau dans la configuration de Nginx. Vos sites et vos
certificats restent. Les paquets installés, les lignes `include` et `load_module` de
`nginx.conf` restent aussi.

## Connexion par Authelia (OpenID Connect)

Dans **Paramètres**, renseignez l'adresse d'Authelia (`https://auth.exemple.fr`), un identifiant
client, un secret et les utilisateurs ou groupes autorisés. L'écran affiche l'**adresse de retour**
à déclarer dans Authelia et un exemple de bloc `identity_providers.oidc.clients`.

- Le panneau ne joint que le réseau local : si le nom d'Authelia pointe vers votre adresse publique,
  ajoutez-le à `/etc/hosts` du serveur (`127.0.0.1 auth.exemple.fr` si ce Nginx publie Authelia).
- Certificat local ou auto-signé : collez le certificat de l'autorité dans les réglages.
- Jetons signés en RS256 (le réglage par défaut d'Authelia). Pour LDAP, branchez l'annuaire sur
  Authelia.

## Sécurité

- **N'exposez jamais le panneau à Internet** (pas de redirection de port vers 8765).
- Seules les adresses privées IPv4 sont acceptées, avec un filtrage supplémentaire par systemd.
- **Derrière un nom de domaine** (le panneau publié par Nginx lui-même) : le panneau vérifie aussi
  l'adresse réelle du visiteur transmise par le proxy (`X-Forwarded-For`, `X-Real-IP`, `Forwarded`)
  et refuse tout visiteur venant d'Internet. Le nom doit être ajouté avec `--nom` à l'installation.
  Le modèle « Nouveau site » transmet ces en-têtes ; si vous écrivez le bloc vous-même, gardez-les.
- HTTPS, mot de passe haché (PBKDF2), blocage après cinq essais ratés, session d'une heure,
  protection contre les requêtes forgées et le *DNS rebinding*.
- Le service tourne en root (nécessaire pour Nginx et les certificats), avec un système de
  fichiers en lecture seule en dehors des dossiers utiles.

**Fail2ban** ne ferme que les ports web (80 et 443) à une adresse bannie, sauf la surveillance SSH.
Il ne bannit jamais le réseau local ni les adresses « Toujours autoriser ». Il a besoin que Nginx
voie la **vraie adresse** des visiteurs : si la box ou un pare-feu la remplace (NAT sortant,
autre proxy), la vue d'ensemble le signale.

**Limites du blocage :** la localisation d'une adresse IP est approximative (surtout la région),
un VPN la contourne, et les robots peuvent mentir sur leur identité. Le filtre « pages pièges »
bloque notamment WordPress et phpMyAdmin : ne l'activez pas si vous les hébergez.

## Pour modifier le projet

```bash
./construire.sh                  # fabrique dist/nginx-panel-VERSION.run et sa somme de contrôle
python3 tests/test_analyseur.py  # tests de l'analyseur de configuration
python3 tests/test_oidc.py       # connexion OpenID Connect, avec un faux fournisseur
# (essai-installation.sh lance aussi tests/essai_protection.py : blocage, essais de visite, Fail2ban)
# Parcours complet, sur une machine JETABLE uniquement :
sudo sh tests/essai-installation.sh dist/nginx-panel-*.run --machine-jetable
```

`construire.sh` n'a besoin que de `tar` et `gzip`. Le fichier `.run` n'est pas un programme
compilé : c'est un script suivi d'une archive des sources, écrites en Python et JavaScript sans
bibliothèque externe (hormis le lecteur de localisation de la distribution).

| Dossier | Contenu |
|---|---|
| `app/` | serveur du panneau et interface (`static/`) |
| `systemd/` | service et minuteries |
| `installer/` | installateur, en-tête du `.run`, commande `nginx-panel` |
| `tests/` | tests |
| `docs/` | captures d'écran et notes de version |
| `site/` | page web de présentation du projet (HTML statique) |

## Crédits et licence

[MIT](LICENSE). Localisation : [IP to City Lite et IP to ASN Lite de DB-IP](https://db-ip.com),
licence [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), téléchargées par chaque
installation (elles ne sont pas incluses ici).

Ce projet n'est ni affilié ni approuvé par les éditeurs de Nginx.
