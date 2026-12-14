'use strict';
let csrf = '', courant = null, mode = 'champs', modifie = () => false;
const $ = s => document.querySelector(s);

// Construction du DOM sans innerHTML : aucun contenu de fichier n'est interprété.
function el(tag, attrs = {}, ...enfants) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (k in e && k !== 'list') e[k] = v;
    else e.setAttribute(k, v);
  }
  e.append(...enfants.filter(x => x !== null && x !== false && x !== undefined));
  return e;
}

async function api(route, corps) {
  const r = await fetch('/api/' + route, corps === undefined ? {} : {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRF': csrf }, body: JSON.stringify(corps) });
  const j = await r.json();
  if (!r.ok) {
    if (r.status === 401 && route !== 'connexion') afficherConnexion();
    const e = new Error(j.erreur); e.detail = j.detail; throw e;
  }
  return j;
}

function message(texte, ok, detail) {
  const m = $('#message');
  m.hidden = false;
  m.className = ok ? 'ok' : 'ko';
  m.replaceChildren(el('button', { textContent: '×', title: 'Fermer', onclick: () => m.hidden = true }),
    el('b', { textContent: texte }), detail ? el('pre', { textContent: detail }) : '');
}
const signaler = e => message(e.message, false, e.detail);

let occupe = false;
async function action(route, corps) {
  if (occupe) return null;
  occupe = true; document.body.classList.add('attente');
  try { const r = await api(route, corps); if (!r.tache) message(r.message, r.ok !== false, r.detail); return r; }
  catch (e) { signaler(e); return null; }
  finally { occupe = false; document.body.classList.remove('attente'); }
}

function afficherConnexion() { $('#appli').hidden = true; $('#connexion').hidden = false; preparerConnexionOidc(); }
async function demarrer() {
  $('#connexion').hidden = true; $('#appli').hidden = false;
  await rafraichir();
  accueil();
}
const quitterSansPerte = () => !modifie() || confirm('Abandonner les modifications non enregistrées ?');

async function rafraichir() {
  const e = await api('etat');
  const p = $('#pastille');
  p.textContent = !e.actif ? 'Nginx arrêté' : e.valide ? 'Nginx actif, config valide' : 'Config invalide';
  p.className = 'pastille ' + (e.actif && e.valide ? 'ok' : 'ko');
  p.title = e.test;
  const entree = f => el('button', {
    className: 'fichier' + (f.actif === false || (!f.site && f.charge === false) ? ' inactif' : '') + (courant && courant.chemin === f.chemin ? ' choisi' : ''),
    onclick: () => quitterSansPerte() && ouvrir(f.chemin) },
    el('span', { textContent: f.site ? f.chemin.split('/')[1] : f.chemin }),
    el('small', { textContent: (!f.site && f.charge === false ? 'NON UTILISÉ par Nginx ' : '') + f.domaines.join(', ') }));
  // Un site : son nom, et un interrupteur qui crée ou retire son lien dans sites-enabled.
  const site = f => {
    const inter = el('input', { type: 'checkbox', checked: f.actif, role: 'switch', 'aria-label': 'Activer ' + f.chemin,
      onchange: async () => {
        const activer = inter.checked;
        if (!activer && !confirm(`Désactiver « ${f.chemin.split('/')[1]} » ? Ses sites ne répondront plus. Le fichier reste dans sites-available.`)) { inter.checked = true; return; }
        const r = await action(activer ? 'activer' : 'desactiver', { p: f.chemin, empreinte: await empreinteDe(f.chemin) });
        if (!r) { inter.checked = !activer; return; }
        await rafraichir();
        if (courant && courant.chemin === f.chemin) {
          // Un fichier posé dans sites-enabled est déplacé vers sites-available.
          const nouveau = f.chemin.replace(/^sites-enabled\//, 'sites-available/');
          if (!modifie()) ouvrir(nouveau);
        }
      } });
    return el('div', { className: 'site' }, entree(f),
      el('label', { className: 'interrupteur', title: f.actif ? 'Activé (cliquer pour désactiver)' : 'Désactivé (cliquer pour activer)' },
        inter, el('span'), el('small', { textContent: f.actif ? 'activé' : 'désactivé' })));
  };
  const sites = e.fichiers.filter(f => f.site).sort((a, b) => a.chemin.split('/')[1].localeCompare(b.chemin.split('/')[1]));
  $('#liste').replaceChildren(el('h3', { textContent: 'Sites' }), ...sites.map(site),
    el('h3', { textContent: 'Réglages généraux' }), ...e.fichiers.filter(f => !f.site).map(entree),
    e.desactives.length ? el('h3', { textContent: 'Désactivés' }) : '',
    ...e.desactives.map(c => el('div', { className: 'desactive' }, el('span', { textContent: c }),
      el('button', { textContent: 'Réactiver', onclick: async () => { if (await action('activer', { p: c })) rafraichir(); } }))));
}
const empreinteDe = async chemin => (await api('fichier?p=' + encodeURIComponent(chemin))).empreinte;

function vue(...contenu) { $('#vue').replaceChildren(...contenu); }
function accueil() {
  courant = null; modifie = () => false;
  vue(el('h2', { textContent: 'Bienvenue' }),
    el('p', { textContent: 'Choisissez un fichier à gauche pour modifier ses réglages, ou « Nouveau site » pour publier un service.' }),
    el('p', { textContent: 'À chaque enregistrement : sauvegarde automatique, test par Nginx, puis rechargement. En cas d’erreur, rien ne change.' }));
}

async function ouvrir(chemin) {
  try {
    const f = await api('fichier?p=' + encodeURIComponent(chemin));
    courant = { chemin, ...f };
    afficherFichier();
    rafraichir();
  } catch (e) { signaler(e); }
}

function afficherFichier() {
  const f = courant;
  const onglet = (id, nom) => el('button', { textContent: nom, className: mode === id ? 'choisi' : '',
    onclick: () => { if (mode !== id && quitterSansPerte()) { mode = id; afficherFichier(); } } });
  const retirer = (route, question) => async () => {
    if (confirm(question) && await action(route, { p: f.chemin, empreinte: f.empreinte })) { accueil(); rafraichir(); }
  };
  const zone = el('div');
  const barre = el('div', { className: 'barre' });
  vue(el('h2', { textContent: f.chemin }),
    el('div', { className: 'onglets' }, onglet('champs', 'Champs guidés'), onglet('texte', 'Fichier brut'),
      el('span', { className: 'ressort' }),
      // Les sites s'activent et se désactivent avec l'interrupteur de la liste.
      f.chemin === 'nginx.conf' || f.chemin.startsWith('sites-') ? '' : el('button', { textContent: 'Désactiver', onclick: retirer('desactiver', `Désactiver ${f.chemin} ? Les sites qu’il contient ne répondront plus (réactivable).`) }),
      f.chemin === 'nginx.conf' ? '' : el('button', { textContent: 'Supprimer', className: 'danger', onclick: retirer('supprimer', `Supprimer ${f.chemin} ? (récupérable dans l’historique)`) })),
    f.encodage !== 'utf-8' ? el('p', { className: 'note', textContent: `Encodage du fichier : ${f.encodage} (conservé à l’enregistrement).` }) : '',
    zone, barre);
  if (f.chemin.startsWith('sites-available/')) {
    api('etat').then(e => {
      if (courant === f && e.fichiers.some(x => x.chemin === f.chemin && x.actif === false))
        zone.before(el('p', { className: 'note', textContent: 'Ce site est désactivé : Nginx ne testera sa configuration qu’au moment de l’activer.' }));
    }).catch(() => {});
  }
  if (mode === 'champs' && !f.erreur) vueChamps(zone, barre);
  else vueTexte(zone, barre);
}

function vueTexte(zone, barre) {
  const t = el('textarea', { value: courant.contenu, spellcheck: false });
  modifie = () => t.value !== courant.contenu;
  zone.append(courant.erreur ? el('p', { className: 'rouge', textContent: 'Analyse impossible : ' + courant.erreur }) : '', t);
  barre.append(el('button', { className: 'principal', textContent: 'Tester et appliquer', onclick: async () => {
    if (await action('enregistrer', { p: courant.chemin, empreinte: courant.empreinte, contenu: t.value })) {
      modifie = () => false; ouvrir(courant.chemin);
    } } }));
}

function aideDe(nom, args) {
  const base = (AIDE[nom] || ['Directive sans fiche : voir la documentation sur nginx.org.'])[0];
  if (nom === 'proxy_set_header' || nom === 'add_header' || nom === 'proxy_hide_header') {
    const h = args.trim().split(/\s+/)[0];
    if (AIDE_ENTETES[h]) return `${h} : ${AIDE_ENTETES[h]} — ${base}`;
  }
  return base;
}

function vueChamps(zone, barre) {
  const modifs = new Map(), suppr = new Set(), ajouts = [];
  modifie = () => modifs.size > 0 || suppr.size > 0 || ajouts.length > 0;
  const compteur = el('span', { textContent: 'Aucune modification' });
  const maj = () => {
    const n = modifs.size + suppr.size + ajouts.length;
    compteur.textContent = n ? n + ' modification(s) en attente' : 'Aucune modification';
  };

  function formulaireAjout(parent, contexte) {
    const noms = Object.keys(AIDE).filter(k => !['http', 'events'].includes(k)).sort();
    const choix = el('select', {}, el('option', { value: '', textContent: '+ Ajouter un réglage…' }),
      ...noms.map(n => el('option', { value: n, textContent: n })),
      el('option', { value: '*', textContent: 'Autre (saisir le nom)' }));
    const attente = el('div');
    choix.onchange = () => {
      let nom = choix.value; choix.value = '';
      if (nom === '*') nom = (prompt('Nom de la directive :') || '').trim();
      if (!nom) return;
      const bloc = ['server', 'location', 'if', 'upstream'].includes(nom);
      const op = { op: 'ajouter', parent, nom, args: '', bloc };
      ajouts.push(op);
      const aide = el('small', { textContent: aideDe(nom, '') + (bloc ? ' (bloc créé vide : enregistrez, puis remplissez-le)' : '') });
      const ligne = el('div', { className: 'ligne nouvelle' }, el('code', { textContent: nom }),
        el('input', { placeholder: AIDE[nom] ? 'ex. : ' + AIDE[nom][1] : 'valeur', oninput: ev => { op.args = ev.target.value; aide.textContent = aideDe(nom, op.args); } }),
        el('button', { textContent: '✕', title: 'Annuler cet ajout', onclick: () => { ajouts.splice(ajouts.indexOf(op), 1); ligne.remove(); maj(); } }),
        aide);
      attente.append(ligne); maj();
    };
    return el('div', { className: 'ajout' }, attente, choix);
  }

  function champ(n, aide) {
    const attrs = { value: n.args, spellcheck: false, 'aria-label': n.nom, oninput: ev => {
      ev.target.value === n.args ? modifs.delete(n.id) : modifs.set(n.id, ev.target.value);
      ev.target.classList.toggle('change', modifs.has(n.id));
      if (aide) aide.textContent = aideDe(n.nom, ev.target.value); maj(); } };
    return n.args.includes('\n') ? el('textarea', { ...attrs, rows: n.args.split('\n').length }) : el('input', attrs);
  }
  const certbot = n => n.commentaire.includes('managed by Certbot')
    ? el('em', { className: 'certbot', textContent: 'géré par Certbot', title: 'Ligne écrite par Certbot : ne la modifiez que si vous savez pourquoi.' }) : '';

  function boutonSuppr(n, boite) {
    return el('button', { textContent: '🗑', title: 'Supprimer / annuler la suppression', onclick: () => {
      suppr.has(n.id) ? suppr.delete(n.id) : suppr.add(n.id);
      boite.classList.toggle('supprime', suppr.has(n.id)); maj(); } });
  }

  function noeud(n) {
    const aide = el('small', { textContent: aideDe(n.nom, n.args) });
    if (!n.bloc) {
      const l = el('div', { className: 'ligne' });
      l.append(el('code', { textContent: n.nom }), champ(n, aide), boutonSuppr(n, l), el('div', { className: 'info' }, aide, certbot(n)));
      return l;
    }
    let titre = `${n.nom} ${n.args}`;
    if (n.nom === 'server') {
      const val = k => n.enfants.filter(x => x.nom === k).map(x => x.args);
      titre = 'Site : ' + (val('server_name').join(' ') || '(sans nom)') + '  —  écoute ' + (val('listen').join(' | ') || '80');
    }
    const d = el('details', { className: 'bloc', open: n.nom !== 'server' });
    d.append(el('summary', { textContent: titre }), el('div', { className: 'info' }, aide),
      n.args || ['location', 'if', 'upstream'].includes(n.nom) ? el('div', { className: 'ligne' }, el('code', { textContent: n.nom }), champ(n, null), el('span')) : '',
      ...n.enfants.map(noeud), formulaireAjout(n.id, n.nom),
      el('div', { className: 'pied' }, el('span', { textContent: 'Supprimer tout ce bloc :' }), boutonSuppr(n, d)));
    return d;
  }

  const cartes = courant.arbre.map(noeud);
  if (cartes.length === 1) cartes[0].open = true;
  zone.append(...cartes, formulaireAjout(null, ''));
  barre.append(compteur,
    el('button', { textContent: 'Annuler', onclick: afficherFichier }),
    el('button', { className: 'principal', textContent: 'Tester et appliquer', onclick: async () => {
      if (!modifie()) return message('Aucune modification à appliquer.', true);
      // Les changements situés dans un bloc supprimé sont ignorés.
      const exclus = new Set();
      const marquer = (liste, dedans) => liste.forEach(n => {
        if (dedans) exclus.add(n.id);
        marquer(n.enfants, dedans || suppr.has(n.id));
      });
      marquer(courant.arbre, false);
      const operations = [
        ...[...modifs].filter(([id]) => !exclus.has(id) && !suppr.has(id)).map(([id, args]) => ({ op: 'modifier', id, args })),
        ...[...suppr].filter(id => !exclus.has(id)).map(id => ({ op: 'supprimer', id })),
        ...ajouts.filter(a => !suppr.has(a.parent) && !exclus.has(a.parent))];
      if (await action('champs', { p: courant.chemin, empreinte: courant.empreinte, operations })) {
        modifie = () => false; ouvrir(courant.chemin);
      } } }));
}

async function vueNouveau() {
  const { certificats } = await api('certificats');
  const entrees = {};
  const lignes = CHAMPS_SITE.map(([id, titre, aide, type, defaut]) => {
    let e;
    if (type === 'cert') e = el('select', {}, el('option', { value: '', textContent: '— aucun —' }),
      ...certificats.map(c => el('option', { value: c.nom, textContent: `${c.nom} (expire le ${c.expire})` })));
    else if (type === 'checkbox') e = el('input', { type, checked: defaut });
    else e = el('input', { type, placeholder: defaut });
    entrees[id] = e;
    return el('label', { className: 'champ' }, el('b', { textContent: titre }), e, el('small', { textContent: aide }));
  });
  const valeurs = () => Object.fromEntries(Object.entries(entrees).map(([k, e]) => [k, e.type === 'checkbox' ? e.checked : e.value]));
  const apercu = el('pre', { hidden: true });
  modifie = () => !!(entrees.domaines.value || entrees.cible.value);
  vue(el('h2', { textContent: 'Publier un nouveau service' }),
    el('p', { className: 'note', textContent: 'Chaque domaine a son fichier dans sites-available, à son nom, activé par un lien dans sites-enabled.' }), ...lignes,
    el('div', { className: 'barre' },
      el('button', { textContent: 'Aperçu', onclick: async () => {
        try { const r = await api('apercu-site', valeurs()); apercu.hidden = false; apercu.textContent = `# ${r.chemin}\n${r.contenu}`; $('#message').hidden = true; }
        catch (e) { signaler(e); } } }),
      el('button', { className: 'principal', textContent: 'Créer le site', onclick: async () => {
        const r = await action('creer-site', valeurs());
        if (r) { modifie = () => false; ouvrir(r.chemin); } } })),
    apercu);
}

// Fenêtre qui affiche en direct ce que fait le serveur.
function ouvrirConsole(ident, aLaFin) {
  const sortie = el('pre', { className: 'sortie', tabIndex: 0 });
  const etat = el('span', { className: 'etat', textContent: 'En cours…' });
  const fermer = el('button', { textContent: 'Fermer', disabled: true });
  const boite = el('dialog', { className: 'console' },
    el('div', { className: 'console-tete' }, el('b', { textContent: 'Console' }), etat),
    sortie,
    el('div', { className: 'console-pied' },
      el('button', { textContent: 'Copier les logs', onclick: () => {
        navigator.clipboard.writeText(sortie.textContent).catch(() => getSelection().selectAllChildren(sortie)); } }),
      fermer));
  let fini = false, position = 0, ratés = 0;
  boite.addEventListener('cancel', ev => { if (!fini) ev.preventDefault(); });
  fermer.onclick = () => { boite.close(); boite.remove(); aLaFin(); };
  document.body.append(boite);
  boite.showModal();

  async function suivre() {
    try {
      const t = await api(`tache?id=${encodeURIComponent(ident)}&depuis=${position}`);
      ratés = 0;
      // On ne force le défilement que si l'utilisateur est resté en bas.
      const enBas = sortie.scrollHeight - sortie.scrollTop - sortie.clientHeight < 40;
      sortie.append(t.texte);
      position = t.position;
      if (enBas) sortie.scrollTop = sortie.scrollHeight;
      if (!t.fini) { etat.textContent = `En cours… ${t.duree} s`; return setTimeout(suivre, 700); }
      etat.textContent = `${t.ok ? '✔' : '✖'} ${t.message} (${t.duree} s)`;
      boite.classList.add(t.ok ? 'reussi' : 'echec');
    } catch (e) {
      // Certbot recharge Nginx : une coupure brève ne doit pas arrêter le suivi.
      if (++ratés < 15) return setTimeout(suivre, 2000);
      etat.textContent = 'Suivi interrompu : ' + e.message;
      boite.classList.add('echec');
    }
    fini = true; fermer.disabled = false;
  }
  suivre();
}

async function vueCertificats() {
  const donnees = await api('certificats');
  if (donnees.tache) {          // une opération tourne déjà (page rechargée, autre onglet)
    vue(el('h2', { textContent: 'Certificats HTTPS' }), el('p', { textContent: 'Une opération est en cours.' }));
    return ouvrirConsole(donnees.tache, () => vueCertificats().then(rafraichir).catch(signaler));
  }
  const { certificats, auto, compte } = donnees;
  const zone = el('div');       // aperçu de suppression
  const lancer = async (route, corps, attente) => {
    if (occupe) return;
    if (attente) message(attente, true);
    const r = await action(route, corps);
    if (!r) return;
    if (r.tache) {
      $('#message').hidden = true;
      // La page est actualisée à la fermeture ; les saisies restent en cas d'échec.
      return ouvrirConsole(r.tache, async () => {
        const t = await api(`tache?id=${r.tache}&depuis=0`).catch(() => null);
        if (!t || t.ok && !corps.test) await vueCertificats().catch(signaler);
        rafraichir().catch(signaler);
      });
    }
    await vueCertificats(); rafraichir();
  };
  const patience = 'Démarrage de Certbot…';
  const bouton = (texte, onclick, extra = {}) => el('button', { textContent: texte, onclick, ...extra });

  async function preparerSuppression(c) {
    let p;
    try { p = await api('cert-apercu-suppression', { nom: c.nom }); } catch (e) { return signaler(e); }
    const base = c.nom.replace(/ \(local\)$/, '');
    const saisie = el('input', { placeholder: base });
    const valider = bouton('Supprimer définitivement', () =>
      lancer('cert-supprimer', { nom: c.nom, confirmation: saisie.value, empreinte: p.empreinte }), { className: 'danger', disabled: true });
    saisie.oninput = () => valider.disabled = saisie.value !== base;
    zone.replaceChildren(el('div', { className: 'alerte' },
      el('h3', { textContent: 'Supprimer le certificat ' + base + ' ?' }),
      el('p', { textContent: p.fichiers.length ? 'Voici TOUT ce qui sera retiré. Les sites listés ne répondront plus ; leurs visiteurs pourront tomber sur le site par défaut.'
        : 'Aucune configuration n’utilise ce certificat : seul le certificat sera supprimé.' }),
      el('ul', {}, ...p.fichiers.map(f => el('li', {},
        el('b', { textContent: f.fichier + (f.desactive ? ' (désactivé)' : '') + (f.fichier_supprime ? ' — FICHIER ENTIER SUPPRIMÉ' : ' — le reste du fichier est conservé') }),
        el('ul', {}, ...f.blocs.map(b => el('li', { textContent: 'Site : ' + b })),
          ...f.directives.map(d => el('li', { textContent: 'Ligne : ' + d })))))),
      el('p', { textContent: 'Le certificat et sa clé privée sont irrécupérables. La configuration reste dans l’historique, mais ne pourra être restaurée que si un certificat existe de nouveau au même emplacement.' }),
      el('p', { textContent: `Pour confirmer, recopiez : ${base}` }),
      el('div', { className: 'barre' }, saisie, valider, bouton('Annuler', () => zone.replaceChildren()))));
    zone.scrollIntoView({ behavior: 'smooth' });
  }

  function preparerAjout(c) {
    const f = formulaire('Ajouter ' + c.nom + ' à la configuration', [
      ['domaines', 'Domaine(s)', 'Vide = tous les domaines du certificat : ' + c.domaines.join(', '), 'text', ''],
      ...CHAMPS_AJOUT.slice(1),
    ], 'cert-ajouter', 'Ajouter à la configuration', 'Ajout en cours…', { nom: c.nom });
    f.open = true;
    zone.replaceChildren(f);
    zone.scrollIntoView({ behavior: 'smooth' });
  }

  function actions(c) {
    const le = c.type === 'letsencrypt';
    const renouveler = (mode, question) => () => (!question || confirm(question)) &&
      lancer('cert-renouveler', { nom: c.nom, mode }, le ? patience : '');
    return el('div', { className: 'actions' },
      bouton(le ? 'Renouveler' : 'Régénérer', renouveler('normal', le ? '' : 'Créer une nouvelle clé et un nouveau certificat ? Les appareils devront l’accepter à nouveau.'),
        { title: le ? 'Renouvelle seulement si l’échéance approche' : 'Nouveau certificat avec les mêmes noms' }),
      le ? bouton('Simuler', renouveler('test'), { title: 'Teste le renouvellement sans rien remplacer' }) : '',
      le ? bouton('Forcer', renouveler('forcer', 'Forcer le remplacement maintenant ? Let’s Encrypt limite à environ 5 certificats identiques par semaine.')) : '',
      bouton('Ajouter à la config', () => preparerAjout(c), { title: 'Active ce certificat sur un site' }),
      bouton('Supprimer', () => preparerSuppression(c), { className: 'danger' }));
  }

  function formulaire(titre, champs, route, texte, attente, fixes = {}) {
    const entrees = {};
    const lignes = champs.map(([id, nom, aide, type, defaut]) => {
      let e;
      if (type === 'checkbox') e = el('input', { type, checked: defaut });
      else e = el('input', { type, placeholder: defaut });
      entrees[id] = e;
      return el('label', { className: 'champ' }, el('b', { textContent: nom }), e, el('small', { textContent: aide }));
    });
    return el('details', { className: 'bloc' }, el('summary', { textContent: titre }), ...lignes,
      el('div', { className: 'pied' }, bouton(texte, () => lancer(route,
        { ...fixes, ...Object.fromEntries(Object.entries(entrees).map(([k, e]) => [k, e.type === 'checkbox' ? e.checked : e.value])) }, attente), { className: 'principal' })));
  }

  vue(el('h2', { textContent: 'Certificats HTTPS' }),
    el('div', { className: 'barre-haut' },
      el('span', { className: 'pastille ' + (auto ? 'ok' : 'ko'), textContent: 'Renouvellement automatique : ' + (auto ? 'activé' : 'désactivé') }),
      bouton(auto ? 'Désactiver' : 'Activer', () => lancer('cert-auto', { actif: !auto })),
      bouton('Renouveler tout ce qui arrive à échéance', () => lancer('cert-renouveler', { nom: null, mode: 'normal' }, patience))),
    el('p', { className: 'note', textContent: 'Le renouvellement automatique ne concerne que Let’s Encrypt. Les certificats locaux se régénèrent à la main.' }),
    zone,
    el('div', { className: 'defile' }, el('table', {}, el('tr', {}, ...['Certificat', 'Échéance', 'Utilisé dans', 'Actions'].map(t => el('th', { textContent: t }))),
      ...certificats.map(c => el('tr', {},
        el('td', {}, el('b', { textContent: c.nom }), el('br'), el('small', { textContent: (c.type === 'local' ? 'local : ' : 'Let’s Encrypt : ') + c.domaines.join(', ') })),
        el('td', { className: c.jours !== null && c.jours < 30 ? 'rouge' : '', textContent: `${c.expire} (${c.jours ?? '?'} j)` }),
        el('td', { textContent: c.utilise_par.join(', ') || 'nulle part' }),
        el('td', {}, actions(c)))))),
    el('h3', { textContent: 'Ajouter un certificat' }),
    formulaire('Nouveau certificat Let’s Encrypt (domaine public, gratuit, reconnu par les navigateurs)', [
      ['domaines', 'Nom(s) de domaine', 'Séparés par des espaces. Chacun doit pointer vers votre box, avec le port 80 redirigé vers le proxy. Pas de « * ». Le premier donne son nom au certificat.', 'text', 'cloud.exemple.fr'],
      ...CHAMPS_AJOUT,
      ['email', 'Adresse e-mail', compte ? 'Facultative : un compte Let’s Encrypt existe déjà sur ce serveur.' : 'Obligatoire pour créer le compte Let’s Encrypt.', 'email', ''],
      ['test', 'Simulation', 'Cochée : un simple essai, AUCUN certificat n’est créé et la configuration ne change pas. Décochez pour le créer réellement.', 'checkbox', false],
      ['conditions', 'J’accepte les conditions', 'Conditions d’utilisation de Let’s Encrypt (letsencrypt.org/repository).', 'checkbox', false],
    ], 'cert-letsencrypt', 'Demander le certificat', patience),
    formulaire('Nouveau certificat local (auto-signé, pour les domaines en .lan ou les IP)', [
      ['nom', 'Nom', 'Nom des fichiers créés dans /etc/nginx/certs.', 'text', 'nas'],
      ['domaines', 'Noms et adresses IP', 'Tout ce que vous taperez pour joindre le service, séparé par des espaces. Les navigateurs afficheront une alerte tant que le certificat n’est pas approuvé.', 'text', 'nas.lan 192.168.1.10'],
      ...CHAMPS_AJOUT,
      ['jours', 'Durée (jours)', 'De 1 à 3650. Certains navigateurs refusent plus de 825 jours.', 'text', '825'],
    ], 'cert-local', 'Créer le certificat', 'Création du certificat…'));
}

const CHAMPS_AJOUT = [
  ['ajouter', 'Ajouter à la configuration', 'Si un site existe pour ce domaine, le HTTPS lui est ajouté. Sinon, le site est créé.', 'checkbox', true],
  ['cible', 'Adresse de la machine interne (facultatif)', 'Utile seulement si aucun site n’existe encore : les visiteurs y seront renvoyés. Vide = le nouveau site affiche la page par défaut du serveur. Un site existant n’est pas redirigé.', 'text', 'facultatif, ex. http://192.168.1.50:3000'],
  ['redirection', 'Rediriger HTTP vers HTTPS', 'Les visiteurs en http:// sont renvoyés vers https://.', 'checkbox', true],
  ['websocket', 'WebSocket (nouveau site)', 'Pour les applications temps réel. Sans effet sur un site existant.', 'checkbox', true],
];

async function vueHistorique() {
  const { entrees } = await api('historique');
  vue(el('h2', { textContent: 'Historique' }),
    el('p', { textContent: '« Revenir avant » remet les fichiers concernés dans l’état où ils étaient juste avant ce changement.' }),
    entrees.length ? el('table', {}, ...entrees.map(h => el('tr', {},
      el('td', { textContent: h.id.replace(/^(\d{4})(\d\d)(\d\d)-(\d\d)(\d\d)(\d\d).*/, '$3/$2/$1 $4:$5:$6') }),
      el('td', { textContent: h.motif }),
      el('td', {}, el('button', { textContent: 'Revenir avant', onclick: async () => {
        if (confirm('Restaurer l’état précédent ce changement : ' + h.motif + ' ?') && await action('restaurer', { id: h.id })) { await rafraichir(); vueHistorique(); } } })))))
      : el('p', { textContent: 'Aucune modification pour l’instant.' }));
}

async function vueJournal() {
  const { texte } = await api('journal');
  vue(el('h2', { textContent: 'Dernières erreurs Nginx' }),
    el('button', { textContent: 'Actualiser', onclick: vueJournal }),
    el('pre', { textContent: texte || 'Journal vide.' }));
}

const VUES = { sites: async () => accueil(), nouveau: vueNouveau, certificats: vueCertificats, historique: vueHistorique, journal: vueJournal, acces: vueAcces, blocage: vueBlocage, parametres: vueParametres };
document.querySelectorAll('nav button').forEach(b => b.onclick = () => {
  if (!quitterSansPerte()) return;
  courant = null; modifie = () => false; $('#message').hidden = true;
  VUES[b.dataset.vue]().then(rafraichir).catch(signaler);
});
$('#tester').onclick = () => action('tester', {});
$('#quitter').onclick = async () => { await api('deconnexion', {}).catch(() => {}); location.reload(); };
$('#connexion').onsubmit = async ev => {
  ev.preventDefault();
  try {
    csrf = (await api('connexion', Object.fromEntries(new FormData(ev.target)))).csrf;
    ev.target.reset(); $('#erreur-connexion').textContent = '';
    await demarrer();
  } catch (e) { $('#erreur-connexion').textContent = e.message; }
};
window.addEventListener('beforeunload', ev => { if (modifie()) ev.preventDefault(); });
api('session').then(r => { csrf = r.csrf; return demarrer(); }).catch(afficherConnexion);
