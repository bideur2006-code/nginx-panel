'use strict';
// Écran « Blocage » : pays, régions du monde, régions, anti-spam et adresses.
const CONTINENTS = { EU: 'Europe', AF: 'Afrique', AS: 'Asie', NA: 'Amérique du Nord', SA: 'Amérique du Sud', OC: 'Océanie', AN: 'Antarctique' };
const CODES_PAYS = ('AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS XK YE YT ZA ZM ZW').split(' ');
const MOTIFS = { zone: 'pays ou région', ip: 'adresse bloquée', robot: 'robot', chemin: 'page piège', debit: 'trop de requêtes' };

let nomsPays;
function nomPays(code) {
  nomsPays ||= new Intl.DisplayNames(['fr'], { type: 'region' });
  try { return nomsPays.of(code); } catch { return code; }
}

async function vueBlocage() {
  const d = await api('protection');
  const r = structuredClone(d.reglages);
  const initial = JSON.stringify(r);
  const champs = {};
  const lire = () => {
    for (const k of ['ips_bloquees', 'ips_autorisees']) r[k] = champs[k].value.split(/[\s,;]+/).filter(Boolean);
    return r;
  };
  modifie = () => JSON.stringify(lire()) !== initial;

  const section = (titre, ...contenu) => el('section', { className: 'bloc' }, el('h3', { textContent: titre }), ...contenu);
  const note = texte => el('p', { className: 'note', textContent: texte });
  const caseB = (cle, titre, aide) => el('label', { className: 'champ' }, el('b', { textContent: titre }),
    el('input', { type: 'checkbox', checked: r[cle], onchange: e => r[cle] = e.target.checked }), el('small', { textContent: aide }));
  const saisie = (cle, titre, aide, e) => {
    e.value = r[cle];
    e.addEventListener('input', () => r[cle] = e.value);
    return el('label', { className: 'champ' }, el('b', { textContent: titre }), e, el('small', { textContent: aide }));
  };
  const retirer = (liste, valeur) => { const i = liste.indexOf(valeur); if (i >= 0) liste.splice(i, 1); };
  const basculerDans = (liste, valeur, oui) => { retirer(liste, valeur); if (oui) liste.push(valeur); };

  // Listes sous forme de pastilles que l'on retire d'un clic.
  function puces(zone, cle, libelle) {
    zone.replaceChildren(...(r[cle].length ? r[cle].map(v => el('button', { textContent: libelle(v) + '  ✕', title: 'Retirer',
      onclick: () => { retirer(r[cle], v); puces(zone, cle, libelle); } })) : [el('small', { textContent: 'Aucun' })]));
  }
  const pucesPays = el('div', { className: 'puces' }), pucesRegions = el('div', { className: 'puces' });
  const libellePays = c => `${drapeau(c)} ${nomPays(c)}`;
  const libelleRegion = v => { const [c, n] = v.split('|'); return `${drapeau(c)} ${n} (${nomPays(c)})`; };
  const tries = CODES_PAYS.map(c => [c, nomPays(c)]).sort((a, b) => a[1].localeCompare(b[1], 'fr'));
  const optionsPays = (liste, titre) => [el('option', { value: '', textContent: titre }),
    ...liste.map(([c, n]) => el('option', { value: c, textContent: `${drapeau(c)} ${n}` }))];

  const ajoutPays = el('select', { 'aria-label': 'Ajouter un pays', onchange: () => {
    if (ajoutPays.value) basculerDans(r.pays, ajoutPays.value, true);
    ajoutPays.value = ''; puces(pucesPays, 'pays', libellePays);
  } }, ...optionsPays(tries, '+ Ajouter un pays…'));

  const choixRegion = el('select', { 'aria-label': 'Ajouter une région', disabled: true, onchange: () => {
    if (choixRegion.value) basculerDans(r.regions, `${paysRegion.value}|${choixRegion.value}`, true);
    choixRegion.value = ''; puces(pucesRegions, 'regions', libelleRegion);
  } }, el('option', { value: '', textContent: '2. Puis la région…' }));
  const paysRegion = el('select', { 'aria-label': 'Pays de la région', onchange: () => {
    const noms = d.regions[paysRegion.value] || [];
    choixRegion.disabled = !noms.length;
    choixRegion.replaceChildren(el('option', { value: '', textContent: noms.length ? '2. Puis la région…' : 'Aucune région connue' }),
      ...noms.map(n => el('option', { value: n, textContent: n })));
  } }, ...optionsPays(tries.filter(([c]) => d.regions[c]), '1. Choisir le pays…'));

  const mode = (valeur, titre) => el('label', { className: 'case' },
    el('input', { type: 'radio', name: 'mode', checked: r.mode === valeur, onchange: () => r.mode = valeur }), titre);

  champs.ips_bloquees = el('textarea', { value: r.ips_bloquees.join('\n'), spellcheck: false, placeholder: '203.0.113.7\n198.51.100.0/24' });
  champs.ips_autorisees = el('textarea', { value: r.ips_autorisees.join('\n'), spellcheck: false, placeholder: 'Ex. : l’adresse de votre travail' });

  const b = d.bilan;
  const bilan = section('Bloqué ces dernières 24 heures',
    el('div', { className: 'cartes' }, ...[['total', 'requêtes refusées', b.total],
      ...Object.entries(MOTIFS).map(([k, t]) => [k, t, b.motifs[k] || 0])].map(([, t, n]) =>
      el('div', { className: 'carte' }, el('strong', { textContent: nombre(n) }), el('span', { textContent: t })))),
    b.pays.length ? el('div', { className: 'pays' }, ...b.pays.map(p => etiquette(`${drapeau(p.code) || '🌐'} ${p.nom} · ${nombre(p.requetes)}`, ''))) : '');

  const nonProteges = d.sites.filter(s => !s.protege);
  const sites = d.sites.map(s => el('label', { className: 'case' },
    el('input', { type: 'checkbox', checked: r.sites_exclus.includes(s.nom), onchange: e => basculerDans(r.sites_exclus, s.nom, e.target.checked) }),
    s.nom + (s.actif ? '' : ' (désactivé)')));

  vue(el('h2', { textContent: 'Blocage' }),
    note('Le réseau local et la validation Let’s Encrypt ne sont jamais bloqués. Les réglages s’appliquent à tous les sites, sauf ceux que vous excluez en bas de page.'),
    d.geo_possible ? '' : el('p', { className: 'rouge', textContent: 'Blocage géographique indisponible sur ce serveur (module « geoip2 » de Nginx ou base de localisation absente). Le reste fonctionne.' }),
    d.installe ? '' : el('p', { className: 'rouge', textContent: 'Les règles ne sont pas encore en place : cliquez sur « Tester et appliquer ».' }),
    nonProteges.length && d.installe ? el('p', { className: 'rouge', textContent: 'Pas encore protégés : ' + nonProteges.map(s => s.nom).join(', ') + '. Cliquez sur « Tester et appliquer ».' }) : '',
    bilan,
    section('Par pays ou par région',
      caseB('geo', 'Activer le blocage géographique', 'La localisation d’une adresse IP est approximative, surtout au niveau de la région, et un VPN permet de la contourner.'),
      el('div', { className: 'choix' }, mode('bloquer', 'Bloquer la sélection (tout le reste passe)'),
        mode('autoriser', 'Autoriser seulement la sélection (tout le reste est bloqué)')),
      el('h4', { textContent: 'Régions du monde' }),
      el('div', { className: 'choix' }, ...Object.entries(CONTINENTS).map(([c, n]) => el('label', { className: 'case' },
        el('input', { type: 'checkbox', checked: r.continents.includes(c), onchange: e => basculerDans(r.continents, c, e.target.checked) }), n))),
      el('h4', { textContent: 'Pays' }), ajoutPays, pucesPays,
      el('h4', { textContent: 'Régions d’un pays' }),
      Object.keys(d.regions).length ? el('div', { className: 'ajout-ligne' }, paysRegion, choixRegion)
        : note('La liste des régions n’est pas encore prête (elle est créée à la mise à jour de la base de localisation).'),
      pucesRegions,
      note('Les noms de régions sont ceux de la base de localisation (souvent en anglais).'),
      caseB('apercus', 'Laisser passer les aperçus de liens', 'Discord, WhatsApp, Telegram, Google, Bing… même s’ils viennent d’un pays bloqué. Sans cela, l’aperçu de vos liens disparaît. Un programme peut se faire passer pour eux.')),
    section('Filtre anti-spam et anti-robots',
      caseB('attaques', 'Outils d’attaque et scanners', 'Programmes connus qui cherchent des failles (zgrab, sqlmap, nikto, Censys…).'),
      caseB('chemins', 'Pages pièges', 'Demandes de fichiers secrets ou de failles connues (.env, .git, wp-login, phpMyAdmin…). À décocher si vous hébergez WordPress ou phpMyAdmin.'),
      caseB('robots_ia', 'Robots d’intelligence artificielle', 'GPTBot, ClaudeBot, CCBot, Bytespider, PerplexityBot…'),
      caseB('robots_seo', 'Robots de référencement', 'Ahrefs, Semrush, MJ12bot, DotBot, PetalBot…'),
      caseB('scripts', 'Scripts automatiques', 'curl, wget, Python, Go… Attention : cela peut bloquer vos propres scripts ou applications venant d’Internet.'),
      caseB('sans_agent', 'Visiteurs sans identification', 'Requêtes qui n’indiquent aucun logiciel (User-Agent vide).'),
      caseB('limite', 'Limiter les rafales', 'Au-delà de la limite, la réponse est « 429, trop de requêtes ». Certaines applications chargent beaucoup d’images à la fois : gardez des valeurs larges.'),
      saisie('debit', 'Requêtes par seconde', 'Par adresse IP, en moyenne.', el('input', { type: 'number', min: 1 })),
      saisie('rafale', 'Rafale tolérée', 'Nombre de requêtes acceptées d’un coup au-dessus de la moyenne.', el('input', { type: 'number', min: 1 }))),
    section('Adresses IP',
      el('b', { textContent: 'Toujours bloquer' }), champs.ips_bloquees,
      note('Une adresse ou une plage par ligne. Le bouton « Bloquer cette adresse » du journal d’accès les ajoute ici.'),
      el('b', { textContent: 'Toujours autoriser' }), champs.ips_autorisees,
      note('Ces adresses échappent à tous les filtres.')),
    section('Réponse et exceptions',
      saisie('reponse', 'Réponse aux bloqués', 'Pour les pays, adresses, robots et pages pièges.', el('select', {},
        el('option', { value: '403', textContent: '403 : « accès interdit »' }),
        el('option', { value: '444', textContent: '444 : coupe la connexion sans répondre' }))),
      el('p', {}, el('b', { textContent: 'Sites exclus de tout blocage :' })),
      el('div', { className: 'choix' }, ...(sites.length ? sites : [note('Aucun site nommé.')]))),
    el('div', { className: 'barre' },
      el('button', { textContent: 'Annuler', onclick: () => { modifie = () => false; vueBlocage().catch(signaler); } }),
      el('button', { className: 'principal', textContent: 'Tester et appliquer', onclick: async () => {
        if (await action('protection-appliquer', lire())) { modifie = () => false; await vueBlocage().catch(signaler); rafraichir(); }
      } })));
  puces(pucesPays, 'pays', libellePays);
  puces(pucesRegions, 'regions', libelleRegion);
}
