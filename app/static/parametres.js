'use strict';
// Paramètres : connexion au panneau par OpenID Connect (Authelia, Authentik, Keycloak…).

async function vueParametres() {
  const r = await api('oidc');
  const retour = location.origin + '/api/oidc/retour';
  const entrees = {};
  const champ = (id, titre, aide, e) => {
    entrees[id] = e;
    return el('label', { className: 'champ' }, el('b', { textContent: titre }), e, el('small', { textContent: aide }));
  };
  const texte = (v, placeholder, extra = {}) => el('input', { value: v, placeholder, spellcheck: false, ...extra });
  const yaml = el('pre');
  const majYaml = () => {
    yaml.textContent = [
      '# configuration.yml d’Authelia, dans identity_providers.oidc.clients :',
      `- client_id: '${entrees.client_id.value || 'nginx-panel'}'`,
      "  client_name: 'Nginx Panel'",
      "  client_secret: '$pbkdf2-sha512$…'   # condensé du secret, voir ci-dessous",
      '  public: false',
      "  authorization_policy: 'two_factor'",
      '  require_pkce: true',
      "  pkce_challenge_method: 'S256'",
      '  redirect_uris:',
      `    - '${retour}'`,
      "  scopes: ['openid', 'profile', 'email', 'groups']",
      "  response_types: ['code']",
      "  grant_types: ['authorization_code']",
      "  token_endpoint_auth_method: 'client_secret_basic'",
      "  id_token_signed_response_alg: 'RS256'",
      '',
      '# Condensé du secret, à coller dans client_secret :',
      "#   authelia crypto hash generate pbkdf2 --variant sha512 --password 'LE_SECRET'",
    ].join('\n');
  };
  const secret = texte('', r.secret_defini ? 'enregistré (laisser vide pour le garder)' : 'secret partagé avec le fournisseur',
    { type: 'password', autocomplete: 'new-password' });
  const generer = el('button', { textContent: 'Générer un secret', onclick: () => {
    const octets = crypto.getRandomValues(new Uint8Array(32));
    secret.type = 'text';
    secret.value = btoa(String.fromCharCode(...octets)).replace(/[+/=]/g, c => ({ '+': '-', '/': '_', '=': '' })[c]);
    message('Secret généré : copiez-le pour Authelia avant d’enregistrer (il ne sera plus affiché ensuite).', true);
  } });
  const lignes = [
    champ('actif', 'Activer la connexion OpenID Connect', 'Ajoute un bouton « Se connecter avec … » sur la page de connexion. Le mot de passe local reste utilisable en secours.',
      el('input', { type: 'checkbox', checked: r.actif })),
    champ('nom', 'Nom affiché', 'Texte du bouton de connexion.', texte(r.nom, 'Authelia')),
    champ('emetteur', 'Adresse du fournisseur (issuer)', 'Adresse publique d’Authelia, sans chemin, ex. https://auth.exemple.fr. Le panneau ne peut joindre que le réseau local : si ce nom pointe vers votre adresse publique, ajoutez-le à /etc/hosts de ce serveur (127.0.0.1 si ce Nginx publie Authelia).',
      texte(r.emetteur, 'https://auth.exemple.fr')),
    champ('client_id', 'Identifiant client (client_id)', 'Le même que dans la configuration d’Authelia.',
      texte(r.client_id, 'nginx-panel', { oninput: majYaml })),
    el('label', { className: 'champ' }, el('b', { textContent: 'Secret client' }), el('div', { className: 'barre' }, secret, generer),
      el('small', { textContent: 'Gardé sur le serveur (/var/lib/rp-panel/oidc.json, lisible par root seulement). Authelia attend, lui, son condensé.' })),
    champ('utilisateurs', 'Utilisateurs autorisés', 'Noms d’utilisateur Authelia, séparés par des espaces ou des virgules.',
      texte(r.utilisateurs.join(' '), 'admin')),
    champ('groupes', 'Groupes autorisés', 'Tout membre d’un de ces groupes peut se connecter. Au moins un utilisateur ou un groupe est obligatoire.',
      texte(r.groupes.join(' '), 'admins')),
    champ('ca', 'Certificat de l’autorité (facultatif)', 'Seulement si Authelia utilise un certificat local ou auto-signé : collez le certificat PEM de son autorité.',
      el('textarea', { value: r.ca, rows: 3, spellcheck: false, placeholder: '-----BEGIN CERTIFICATE-----' })),
  ];
  entrees.secret = secret;
  majYaml();
  const valeurs = () => Object.fromEntries(Object.entries(entrees).map(([k, e]) => [k, e.type === 'checkbox' ? e.checked : e.value]));
  vue(el('h2', { textContent: 'Paramètres' }),
    el('h3', { textContent: 'Connexion par OpenID Connect (Authelia)' }),
    el('p', { className: 'note', textContent: 'Le panneau délègue la connexion à votre fournisseur d’identité : avec Authelia, vous profitez de sa double authentification (TOTP, clé de sécurité…). Le fournisseur doit être joignable par ce serveur, et le navigateur doit pouvoir y aller et en revenir.' }),
    el('label', { className: 'champ' }, el('b', { textContent: 'Adresse de retour (redirect_uri)' }), el('code', { textContent: retour }),
      el('small', { textContent: 'À déclarer dans Authelia. Elle dépend de l’adresse utilisée pour ouvrir ce panneau : ouvrez-le toujours par la même.' })),
    ...lignes,
    el('div', { className: 'barre' },
      el('button', { textContent: 'Tester le fournisseur', title: 'Enregistrez d’abord : le test utilise les réglages enregistrés', onclick: () => action('oidc-tester', {}) }),
      el('button', { className: 'principal', textContent: 'Enregistrer', onclick: async () => {
        if (await action('oidc-enregistrer', valeurs())) { secret.value = ''; secret.type = 'password'; vueParametres().catch(signaler); }
      } })),
    el('details', { className: 'bloc' }, el('summary', { textContent: 'Exemple de configuration pour Authelia' }), yaml),
    el('p', { className: 'note', textContent: 'LDAP : branchez votre annuaire sur Authelia (authentication_backend.ldap) ; le panneau en profite à travers OpenID Connect.' }));
}

// Page de connexion : bouton du fournisseur, et erreur éventuelle au retour.
async function preparerConnexionOidc() {
  const params = new URLSearchParams(location.search);
  if (params.has('erreur_oidc')) {
    $('#erreur-connexion').textContent = params.get('erreur_oidc');
    history.replaceState(null, '', '/');
  }
  try {
    const i = await (await fetch('/api/oidc/info')).json();
    const b = $('#connexion-oidc');
    b.hidden = !i.actif;
    b.textContent = 'Se connecter avec ' + i.nom;
    $('#separateur-oidc').hidden = !i.actif;
  } catch (e) { /* bouton masqué */ }
}
