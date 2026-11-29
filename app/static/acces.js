'use strict';
// Écran « Journal d'accès ». Les données viennent des visiteurs : affichage en texte uniquement.
const filtresAcces = { vue: 'visiteurs', periode: '24h', q: '', site: '', ip: '', masquer_local: true,
  masquer_robots: false, suspects: false, page: 0 };

const drapeau = code => /^[A-Z]{2}$/.test(code) ? String.fromCodePoint(...[...code].map(c => 127397 + c.charCodeAt(0))) : '';
const nombre = n => n.toLocaleString('fr-FR');

function quand(t) {
  const d = new Date(t * 1000), ecart = Date.now() / 1000 - t;
  const relatif = ecart < 60 ? 'à l’instant' : ecart < 3600 ? `il y a ${Math.floor(ecart / 60)} min`
    : ecart < 86400 ? `il y a ${Math.floor(ecart / 3600)} h` : `il y a ${Math.floor(ecart / 86400)} j`;
  return el('div', {}, el('div', { textContent: relatif }),
    el('small', { textContent: d.toLocaleString('fr-FR', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' }) }));
}

function lieu(g) {
  if (g.local) return el('div', {}, el('div', { textContent: '🏠 Réseau local' }));
  return el('div', {}, el('div', { textContent: `${drapeau(g.code) || '🌐'} ${g.pays || 'Pays inconnu'}` }),
    el('small', { textContent: [g.ville, g.region].filter((v, i, t) => v && t.indexOf(v) === i).join(', ') }));
}
const proprietaire = g => el('div', {}, el('div', { textContent: g.organisation || 'Inconnu' }), el('small', { textContent: g.asn }));
const etiquette = (texte, genre) => el('span', { className: 'etiquette ' + genre, textContent: texte });

function codeHttp(c) {
  const sens = { 200: 'OK', 204: 'OK, sans contenu', 301: 'Redirection', 302: 'Redirection', 304: 'Non modifié', 400: 'Requête invalide',
    401: 'Non autorisé', 403: 'Interdit', 404: 'Introuvable', 405: 'Méthode refusée', 499: 'Abandonnée', 500: 'Erreur serveur',
    502: 'Service injoignable', 504: 'Service trop lent' }[c] || '';
  const s = etiquette(String(c), c < 300 ? 'vert' : c < 400 ? 'bleu' : c < 500 ? 'orange' : 'rouge-e');
  s.title = sens;
  return el('div', {}, s, el('small', { textContent: ' ' + sens }));
}

async function vueAcces() {
  const f = filtresAcces;
  const resultats = el('div', { className: 'resultats' });
  let numero = 0, minuterie;

  async function charger() {
    const moi = ++numero;
    resultats.classList.add('chargement');
    const params = new URLSearchParams(Object.entries(f).map(([k, v]) => [k, v === true ? '1' : v === false ? '0' : v]));
    let d;
    try { d = await api('acces?' + params); } catch (e) { return signaler(e); }
    finally { resultats.classList.remove('chargement'); }
    if (moi !== numero) return;          // une réponse plus récente est attendue
    afficher(d);
  }
  const changer = (cle, valeur) => { f[cle] = valeur; if (cle !== 'page') f.page = 0; charger(); };

  const choix = (cle, options) => {
    const s = el('select', { onchange: e => changer(cle, e.target.value) }, ...options.map(([v, t]) => el('option', { value: v, textContent: t })));
    s.value = f[cle];
    return s;
  };
  const caseA = (cle, texte) => el('label', { className: 'case' },
    el('input', { type: 'checkbox', checked: f[cle], onchange: e => changer(cle, e.target.checked) }), texte);
  const recherche = el('input', { type: 'search', value: f.q, placeholder: 'Rechercher : IP, pays, ville, propriétaire, page, code…',
    className: 'recherche', oninput: e => { clearTimeout(minuterie); f.q = e.target.value; f.page = 0; minuterie = setTimeout(charger, 350); } });
  const choixSite = el('select', { onchange: e => changer('site', e.target.value) });

  function carte(valeur, libelle, genre = '', onclick) {
    return el(onclick ? 'button' : 'div', { className: 'carte ' + genre, ...(onclick ? { onclick } : {}) },
      el('strong', { textContent: valeur }), el('span', { textContent: libelle }));
  }

  function tableau(titres, lignes) {
    return el('div', { className: 'defile' }, el('table', { className: 'journal' },
      el('thead', {}, el('tr', {}, ...titres.map(t => el('th', { textContent: t })))), el('tbody', {}, ...lignes)));
  }
  const cellule = (titre, ...contenu) => { const td = el('td', {}, ...contenu); td.setAttribute('data-titre', titre); return td; };
  const adresse = ip => el('button', { className: 'lien', textContent: ip, title: 'Voir toutes les requêtes de cette adresse',
    onclick: () => { f.ip = ip; f.vue = 'requetes'; f.masquer_local = false; f.masquer_robots = false; f.suspects = false; f.q = ''; f.page = 0; vueAcces(); } });

  function visiteurs(liste) {
    return tableau(['Visiteur', 'Localisation', 'Appartient à', 'Sites visités', 'Activité', 'Dernier passage'], liste.map(v =>
      el('tr', { className: v.suspect ? 'ligne-suspecte' : '' },
        cellule('Visiteur', adresse(v.ip), el('div', {},
          v.suspect ? etiquette('⚠ Suspect', 'rouge-e') : v.geo.local ? etiquette('Local', 'bleu') : v.robot ? etiquette('Robot', 'orange') : etiquette('Navigateur', 'vert')),
          el('small', { textContent: v.clients.join(', ') })),
        cellule('Localisation', lieu(v.geo)),
        cellule('Appartient à', proprietaire(v.geo)),
        cellule('Sites visités', ...(v.sites.length ? v.sites.map(s => el('div', { textContent: s })) : [el('small', { textContent: 'non enregistré' })])),
        cellule('Activité', el('div', { textContent: `${nombre(v.requetes)} requête${v.requetes > 1 ? 's' : ''}` }),
          v.erreurs ? el('small', { textContent: `dont ${nombre(v.erreurs)} en erreur` }) : ''),
        cellule('Dernier passage', quand(v.dernier)))));
  }

  function requetes(liste) {
    return tableau(['Heure', 'Visiteur', 'Localisation', 'Appartient à', 'Page demandée', 'Réponse'], liste.map(r =>
      el('tr', { className: r.suspect ? 'ligne-suspecte' : '' },
        cellule('Heure', quand(r.t)),
        cellule('Visiteur', adresse(r.ip), el('small', { textContent: r.client, title: r.agent })),
        cellule('Localisation', lieu(r.geo)),
        cellule('Appartient à', proprietaire(r.geo)),
        cellule('Page demandée', el('div', { className: 'page' }, el('b', { textContent: r.methode ? r.methode + ' ' : '' }),
          el('span', { textContent: (r.page || '(vide)').slice(0, 120) + (r.page.length > 120 ? '…' : ''), title: r.page.slice(0, 1000) })),
          el('small', { textContent: r.site || 'site non enregistré' }), r.suspect ? etiquette('⚠ tentative suspecte', 'rouge-e') : ''),
        cellule('Réponse', codeHttp(r.code), r.blocage || r.code === 429
          ? el('div', {}, etiquette('Bloqué : ' + (MOTIFS[r.blocage || 'debit'] || r.blocage), 'rouge-e')) : ''))));
  }

  function afficher(d) {
    choixSite.replaceChildren(el('option', { value: '', textContent: 'Tous les sites' }),
      ...d.sites.map(s => el('option', { value: s, textContent: s })));
    choixSite.value = f.site;
    const r = d.resume;
    resultats.replaceChildren(
      el('div', { className: 'cartes' },
        carte(nombre(r.visiteurs), 'adresses différentes'),
        carte(nombre(r.requetes), 'requêtes'),
        carte(nombre(r.suspects), 'adresses suspectes', r.suspects ? 'alerte-c' : '', () => { f.suspects = !f.suspects; f.page = 0; vueAcces(); }),
        carte(nombre(r.erreurs), 'réponses en erreur')),
      r.pays.length ? el('div', { className: 'pays' }, el('small', { textContent: 'Principaux pays :' }),
        ...r.pays.map(p => el('span', { className: 'etiquette', textContent: `${drapeau(p.code) || '🌐'} ${p.nom} · ${nombre(p.requetes)}` }))) : '',
      f.ip ? el('p', {}, el('b', { textContent: 'Filtré sur l’adresse ' + f.ip + ' ' }),
        el('button', { textContent: '⛔ Bloquer cette adresse', className: 'danger', onclick: async () => {
          if (confirm(`Bloquer l’adresse ${f.ip} sur tous les sites ? (annulable dans l’écran Blocage)`)) await action('bloquer-ip', { ip: f.ip });
        } }), ' ',
        el('button', { textContent: '✕ Retirer le filtre', onclick: () => { f.ip = ''; f.vue = 'visiteurs'; f.masquer_local = true; f.page = 0; vueAcces(); } })) : '',
      d.geo ? '' : el('p', { className: 'rouge', textContent: 'Base de localisation absente : lancez « sudo systemctl start rp-geoip ».' }),
      d.tronque ? el('p', { className: 'note', textContent: 'Journal très volumineux : seules les requêtes les plus récentes sont prises en compte.' }) : '',
      d.total ? (d.vue === 'visiteurs' ? visiteurs(d.elements) : requetes(d.elements))
        : el('p', { className: 'note', textContent: 'Aucune visite ne correspond à ces filtres.' }),
      d.pages > 1 ? el('div', { className: 'pagination' },
        el('button', { textContent: '← Plus récent', disabled: d.page === 0, onclick: () => changer('page', d.page - 1) }),
        el('span', { textContent: `Page ${d.page + 1} sur ${d.pages}` }),
        el('button', { textContent: 'Plus ancien →', disabled: d.page + 1 >= d.pages, onclick: () => changer('page', d.page + 1) })) : '',
      el('p', { className: 'note' }, 'La localisation est approximative (surtout la ville, et fausse avec un VPN ou en 4G). « Appartient à » désigne le fournisseur ou l’hébergeur de l’adresse, pas une personne. « Navigateur » signifie seulement que le client se présente comme tel : chez un hébergeur, c’est souvent un programme. Données de ',
        el('a', { href: 'https://db-ip.com', target: '_blank', rel: 'noopener noreferrer', textContent: 'DB-IP' }),
        d.date_base ? `, base du ${d.date_base}.` : '.'));
  }

  const onglet = (id, texte) => el('button', { textContent: texte, className: f.vue === id ? 'choisi' : '',
    onclick: () => { f.vue = id; f.page = 0; vueAcces(); } });
  vue(el('h2', { textContent: 'Journal d’accès' }),
    el('div', { className: 'onglets' }, onglet('visiteurs', 'Par visiteur'), onglet('requetes', 'Toutes les requêtes'),
      el('span', { className: 'ressort' }), el('button', { textContent: '↻ Actualiser', onclick: charger })),
    el('div', { className: 'filtres' }, recherche,
      choix('periode', [['1h', 'Dernière heure'], ['24h', '24 dernières heures'], ['7j', '7 derniers jours'], ['14j', '14 derniers jours']]),
      choixSite, caseA('masquer_local', 'Masquer le réseau local'), caseA('masquer_robots', 'Masquer les robots'), caseA('suspects', 'Suspects seulement')),
    resultats);
  await charger();
}
