'use strict';
// Écran « Protection » : vue d'ensemble, règles de blocage, Fail2ban et essai d'une visite.
const CONTINENTS = { EU: 'Europe', AF: 'Afrique', AS: 'Asie', NA: 'Amérique du Nord', SA: 'Amérique du Sud', OC: 'Océanie', AN: 'Antarctique' };
const CODES_PAYS = ('AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS XK YE YT ZA ZM ZW').split(' ');
const MOTIFS = { zone: 'pays ou région bloqué', ip: 'adresse bloquée', robot: 'robot ou outil d’attaque', chemin: 'page piège', debit: 'trop de requêtes' };
const PRISONS = {
  refus: 'Pages pièges et robots d’attaque', erreurs: 'Rafales d’erreurs (scanners)', debit: 'Trop de requêtes',
  ssh: 'Connexions SSH ratées', recidive: 'Récidivistes',
};
const VISITEURS = [
  ['Navigateur (Firefox)', 'Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0'],
  ['Outil d’attaque (sqlmap)', 'sqlmap/1.8#stable (https://sqlmap.org)'],
  ['Scanner (zgrab)', 'Mozilla/5.0 zgrab/0.x'],
  ['Robot d’IA (GPTBot)', 'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)'],
  ['Robot de référencement (Ahrefs)', 'Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)'],
  ['Google (aperçu, référencement)', 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'],
  ['Script (curl)', 'curl/8.11.1'],
  ['Aucun (User-Agent vide)', ''],
];
const ADRESSES_ESSAI = [['8.8.8.8', 'États-Unis'], ['80.67.169.12', 'France'], ['77.88.8.8', 'Russie'],
  ['114.114.114.114', 'Chine'], ['196.200.160.1', 'Maroc']];

let ongletBlocage = 'apercu';
let nomsPays;
function nomPays(code) {
  nomsPays ||= new Intl.DisplayNames(['fr'], { type: 'region' });
  try { return nomsPays.of(code); } catch { return code; }
}
const heureBlocage = t => new Date(t * 1000).toLocaleString('fr-FR', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });

// Interrupteur réutilisable : <label class="interrupteur"><input><span></label>.
function interrupteur(coche, onchange, titre, dansTitre = false) {
  const i = el('input', { type: 'checkbox', checked: coche, role: 'switch', 'aria-label': titre, onchange: e => onchange(e.target.checked) });
  // Dans le titre d'un bloc repliable, le clic ne doit basculer que l'interrupteur.
  const clic = dansTitre ? { onclick: e => { if (e.target === i) return; e.preventDefault(); i.checked = !i.checked; i.dispatchEvent(new Event('change')); } } : {};
  if (dansTitre) i.addEventListener('click', e => e.stopPropagation());
  return el('label', { className: 'interrupteur', title: titre, ...clic }, i, el('span'));
}

async function vueBlocage(onglet) {
  if (typeof onglet === 'string') ongletBlocage = onglet;
  const [d, f] = await Promise.all([api('protection'), api('bannissement')]);
  const r = structuredClone(d.reglages);
  const initial = JSON.stringify(r);
  const champs = {};
  const lire = () => {
    for (const k of ['ips_bloquees', 'ips_autorisees']) if (champs[k]) r[k] = champs[k].value.split(/[\s,;]+/).filter(Boolean);
    return r;
  };
  modifie = () => ongletBlocage === 'regles' && JSON.stringify(lire()) !== initial;
  const appliquer = async (reglages, apres) => {
    if (await action('protection-appliquer', reglages)) { modifie = () => false; await vueBlocage(apres).catch(signaler); rafraichir(); }
  };

  const onglets = el('div', { className: 'sous-onglets', role: 'tablist' }, ...[
    ['apercu', 'Vue d’ensemble'], ['regles', 'Règles de blocage'], ['fail2ban', 'Fail2ban'], ['tester', 'Tester une visite'],
  ].map(([id, nom]) => el('button', { textContent: nom, role: 'tab', 'aria-selected': String(ongletBlocage === id),
    className: ongletBlocage === id ? 'choisi' : '',
    onclick: () => { if (ongletBlocage !== id && quitterSansPerte()) { modifie = () => false; vueBlocage(id).catch(signaler); } } })));

  const contenu = { apercu: apercu, regles: regles, fail2ban: fail2ban, tester: tester }[ongletBlocage]();
  vue(el('h2', { textContent: 'Protection' }),
    el('p', { className: 'note', textContent: 'Deux protections se complètent : les règles de blocage refusent les visiteurs indésirables dans Nginx ; Fail2ban bannit au pare-feu les adresses qui insistent. Le réseau local n’est jamais bloqué.' }),
    onglets, contenu);

  // ---------- vue d'ensemble ----------
  function apercu() {
    const actives = ['geo', 'attaques', 'chemins', 'robots_ia', 'robots_seo', 'scripts', 'sans_agent', 'limite'].filter(k => r[k]);
    const nonProteges = d.sites.filter(s => !s.protege);
    const bannis = f.bannis.length;
    const prisonsActives = Object.values(f.reglages).filter(p => p.actif).length;
    const carte = (titre, valeur, detail, etat, onglet) => el('button', { className: 'carte etat-' + etat, onclick: () => onglet && vueBlocage(onglet).catch(signaler) },
      el('span', { textContent: titre }), el('strong', { textContent: valeur }), el('small', { textContent: detail }));

    const problemes = [];
    const probleme = (niveau, titre, texte, ...boutons) => problemes.push(el('div', { className: 'diag ' + niveau },
      el('b', { textContent: titre }), el('p', { textContent: texte }), boutons.length ? el('div', { className: 'barre-haut' }, ...boutons) : ''));
    const v = d.visibilite;
    if (v.etat === 'masque') probleme('grave', 'Nginx ne voit pas les vraies adresses des visiteurs',
      `Sur ${nombre(v.total)} visites d’Internet en 24 h, aucune n’a une adresse publique : elles arrivent toutes avec l’adresse locale ${v.locale_principale}. ` +
      'Le blocage par pays, par adresse et Fail2ban ne peuvent rien faire. Cause habituelle : la box, le pare-feu (OPNsense, pfSense…) ou un autre proxy remplace l’adresse du visiteur. ' +
      'Corrigez-le en redirigeant les ports 80 et 443 sans « masquerading » (NAT sortant), ou faites transmettre l’adresse réelle (PROXY protocol, X-Forwarded-For).');
    else if (v.etat === 'douteux') probleme('attention', 'Beaucoup de visites viennent d’une seule adresse locale',
      `${v.part_locale} % des visites arrivent avec l’adresse ${v.locale_principale}. Si ce ne sont pas vos propres appareils, votre box ou un proxy masque peut-être les vraies adresses : vérifiez avec « Tester une visite » et le journal d’accès.`);
    if (!d.installe) probleme('grave', 'Les règles de blocage ne sont pas en place', 'Nginx n’applique encore aucune règle du panneau.',
      el('button', { className: 'principal', textContent: 'Mettre les règles en place', onclick: () => appliquer(lire(), 'apercu') }));
    else if (nonProteges.length) probleme('attention', `${nonProteges.length} site(s) sans protection`,
      `${nonProteges.map(s => s.nom).join(', ')} : ajoutés à la main, ils n’incluent pas encore les règles.`,
      el('button', { className: 'principal', textContent: 'Protéger ces sites', onclick: () => appliquer(lire(), 'apercu') }));
    if (!actives.length) probleme('attention', 'Aucune règle de blocage n’est activée', 'Tout le monde peut atteindre vos sites, y compris les robots qui cherchent des failles.',
      el('button', { className: 'principal', textContent: 'Activer la protection recommandée', onclick: () => {
        if (confirm('Activer : outils d’attaque, pages pièges, robots de référencement et limite de débit (30 requêtes/s, rafale de 200) ? Les visiteurs bloqués verront la connexion coupée.'))
          appliquer({ ...lire(), ...d.recommande }, 'apercu');
      } }));
    if (r.geo && !d.geo_possible) probleme('attention', 'Blocage par pays indisponible', 'Le module « geoip2 » de Nginx ou la base de localisation manque sur ce serveur.');
    if (!f.installe) probleme('info', 'Fail2ban n’est pas installé', 'Relancez l’installateur du panneau : il installe Fail2ban et ses filtres.');
    else if (!prisonsActives) probleme('info', 'Fail2ban ne surveille rien', 'Il peut bannir automatiquement les adresses qui reviennent à la charge.',
      el('button', { textContent: 'Régler Fail2ban', onclick: () => vueBlocage('fail2ban').catch(signaler) }));
    if (!problemes.length) probleme('ok', 'Tout fonctionne', 'Les règles sont en place sur tous les sites et Nginx voit les vraies adresses des visiteurs.');

    // Ce que fait la protection, en phrases.
    const phrase = (oui, texte) => el('li', { className: oui ? 'oui' : 'non', textContent: texte });
    const zones = [...r.continents.map(c => CONTINENTS[c]), ...r.pays.map(nomPays), ...r.regions.map(x => x.split('|')[1])];
    const resume = el('ul', { className: 'resume' },
      phrase(r.geo && zones.length, !r.geo || !zones.length ? 'Tous les pays peuvent visiter vos sites.'
        : (r.mode === 'bloquer' ? 'Bloqués : ' : 'Seuls autorisés : ') + zones.join(', ') + '.'),
      phrase(r.attaques, r.attaques ? 'Les outils d’attaque et scanners connus sont bloqués.' : 'Les outils d’attaque connus passent.'),
      phrase(r.chemins, r.chemins ? 'Les pages pièges (.env, wp-login…) sont bloquées.' : 'Les pages pièges ne sont pas filtrées.'),
      phrase(r.robots_ia, r.robots_ia ? 'Les robots d’intelligence artificielle sont bloqués.' : 'Les robots d’intelligence artificielle passent.'),
      phrase(r.robots_seo, r.robots_seo ? 'Les robots de référencement sont bloqués.' : 'Les robots de référencement passent.'),
      phrase(r.limite, r.limite ? `Au-delà de ${r.debit} requêtes par seconde (rafale de ${r.rafale}), une adresse est freinée.` : 'Pas de limite de requêtes.'),
      phrase(r.ips_bloquees.length, `${r.ips_bloquees.length} adresse(s) toujours bloquée(s), ${r.ips_autorisees.length} toujours autorisée(s).`),
      phrase(prisonsActives, prisonsActives ? `Fail2ban : ${prisonsActives} surveillance(s), ${bannis} adresse(s) bannie(s) en ce moment.` : 'Fail2ban ne bannit personne.'));

    const ajouterA = (cle, ip, question) => { if (confirm(question)) { const n = lire(); n[cle] = [...new Set([...n[cle], ip])]; appliquer(n, 'apercu'); } };
    const derniers = d.recents.length ? el('div', { className: 'defile' }, el('table', { className: 'journal' },
      el('thead', {}, el('tr', {}, ...['Dernière fois', 'Visiteur', 'Refusé', 'Ce qu’il cherchait', ''].map(t => el('th', { textContent: t })))),
      el('tbody', {}, ...d.recents.map(x => el('tr', {},
        el('td', { 'data-titre': 'Dernière fois', textContent: heureBlocage(x.t) }),
        el('td', { 'data-titre': 'Visiteur' }, el('b', { textContent: x.ip }),
          el('small', { textContent: `${drapeau(x.code_pays)} ${x.pays || 'Inconnu'}${x.ville ? ', ' + x.ville : ''}` }),
          x.organisation ? el('small', { textContent: x.organisation }) : ''),
        el('td', { 'data-titre': 'Refusé' }, el('b', { textContent: `${nombre(x.nombre)} fois` }),
          el('div', { className: 'pays' }, ...x.motifs.map(m => etiquette(MOTIFS[m] || m, 'rouge-e')))),
        el('td', { 'data-titre': 'Ce qu’il cherchait' }, el('small', { textContent: x.sites.join(', ') }),
          el('small', { className: 'page', textContent: x.pages.join('  ') }), el('small', { textContent: x.agent.slice(0, 60) })),
        el('td', {}, el('div', { className: 'actions' },
          el('button', { textContent: 'Toujours autoriser', title: 'Cette adresse ne sera plus jamais bloquée',
            onclick: () => ajouterA('ips_autorisees', x.ip, `Autoriser toujours ${x.ip} ? Elle échappera à tous les filtres et à Fail2ban.`) }),
          el('button', { textContent: 'Toujours bloquer', className: 'danger',
            onclick: () => ajouterA('ips_bloquees', x.ip, `Bloquer définitivement ${x.ip} sur tous les sites ?`) }))))))))
      : el('p', { className: 'note', textContent: 'Aucune visite refusée ces dernières 24 heures.' });

    return el('div', {},
      el('div', { className: 'cartes' },
        carte('Règles de blocage', d.installe ? (actives.length ? `${actives.length} active(s)` : 'Aucune') : 'Pas en place',
          actives.length ? 'cliquer pour les régler' : 'rien n’est filtré', d.installe && actives.length ? 'ok' : 'ko', 'regles'),
        carte('Sites protégés', `${d.sites.length - nonProteges.length} / ${d.sites.length}`, nonProteges.length ? 'certains sites échappent aux règles' : 'tous les sites', nonProteges.length ? 'ko' : 'ok', ''),
        carte('Fail2ban', !f.installe ? 'Absent' : !f.actif ? 'Arrêté' : `${bannis} banni(s)`,
          f.actif ? `${prisonsActives} surveillance(s)` : 'cliquer pour le régler', f.actif && prisonsActives ? 'ok' : 'neutre', 'fail2ban'),
        carte('Refusé en 24 h', nombre(d.bilan.total), Object.entries(d.bilan.motifs).map(([k, n]) => `${nombre(n)} ${MOTIFS[k] || k}`).join(' · ') || 'aucune visite refusée', 'neutre', '')),
      el('section', { className: 'bloc' }, el('h3', { textContent: 'Diagnostic' }), ...problemes),
      el('section', { className: 'bloc' }, el('h3', { textContent: 'Ce que fait la protection en ce moment' }), resume,
        el('div', { className: 'barre-haut' }, el('button', { textContent: 'Modifier les règles', onclick: () => vueBlocage('regles').catch(signaler) }),
          el('button', { textContent: 'Vérifier avec une visite d’essai', onclick: () => vueBlocage('tester').catch(signaler) }))),
      d.bilan.pays.length ? el('section', { className: 'bloc' }, el('h3', { textContent: 'D’où viennent les visites refusées (24 h)' }),
        el('div', { className: 'pays' }, ...d.bilan.pays.map(p => etiquette(`${drapeau(p.code) || '🌐'} ${p.nom} · ${nombre(p.requetes)}`, '')))) : '',
      el('section', { className: 'bloc' }, el('h3', { textContent: 'Adresses refusées ces dernières 24 heures' }), derniers));
  }

  // ---------- règles ----------
  function regles() {
    const compteur = el('span', { className: 'compteur' });
    const maj = () => { compteur.textContent = modifie() ? 'Modifications non appliquées' : 'Aucune modification'; compteur.classList.toggle('change', modifie()); };
    const note = texte => el('p', { className: 'note', textContent: texte });
    const option = (cle, titre, aide) => el('label', { className: 'option' },
      interrupteur(r[cle], v => { r[cle] = v; maj(); }, titre), el('span', {}, el('b', { textContent: titre }), el('small', { textContent: aide })));
    const regle = (titre, cle, resume, ...corps) => {
      const d_ = el('details', { className: 'regle', open: cle ? r[cle] : true },
        el('summary', {}, el('span', { className: 'titre-regle' }, el('b', { textContent: titre }), el('small', { textContent: resume })),
          cle ? interrupteur(r[cle], v => { r[cle] = v; d_.open = v || d_.open; maj(); }, 'Activer : ' + titre, true) : ''),
        el('div', { className: 'corps-regle' }, ...corps));
      return d_;
    };
    const retirer = (liste, valeur) => { const i = liste.indexOf(valeur); if (i >= 0) liste.splice(i, 1); };
    const basculerDans = (liste, valeur, oui) => { retirer(liste, valeur); if (oui) liste.push(valeur); maj(); };
    function puces(zone, cle, libelle) {
      zone.replaceChildren(...(r[cle].length ? r[cle].map(v => el('button', { textContent: libelle(v) + '  ✕', title: 'Retirer',
        onclick: () => { retirer(r[cle], v); puces(zone, cle, libelle); maj(); } })) : [el('small', { textContent: 'Aucun' })]));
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
    const mode = (valeur, titre, aide) => el('label', { className: 'mode' + (r.mode === valeur ? ' choisi' : '') },
      el('input', { type: 'radio', name: 'mode', checked: r.mode === valeur, onchange: e => {
        r.mode = valeur; e.target.closest('.modes').querySelectorAll('.mode').forEach(m => m.classList.toggle('choisi', m.contains(e.target))); maj();
      } }), el('b', { textContent: titre }), el('small', { textContent: aide }));
    const nombreChamp = (cle, titre, aide) => el('label', { className: 'champ' }, el('b', { textContent: titre }),
      el('input', { type: 'number', min: 1, value: r[cle], oninput: e => { r[cle] = Number(e.target.value); maj(); } }), el('small', { textContent: aide }));
    const debits = [['Large', 50, 400, 'sites avec beaucoup d’images (galeries, Nextcloud, Jellyfin)'], ['Normal', 30, 200, 'conseillé'], ['Strict', 10, 50, 'petits sites simples']];

    champs.ips_bloquees = el('textarea', { value: r.ips_bloquees.join('\n'), spellcheck: false, placeholder: '203.0.113.7\n198.51.100.0/24', oninput: maj });
    champs.ips_autorisees = el('textarea', { value: r.ips_autorisees.join('\n'), spellcheck: false, placeholder: 'Ex. : l’adresse de votre travail', oninput: maj });
    const sitesExclus = d.sites.map(s => el('label', { className: 'case' },
      el('input', { type: 'checkbox', checked: r.sites_exclus.includes(s.nom), onchange: e => basculerDans(r.sites_exclus, s.nom, e.target.checked) }),
      s.nom + (s.actif ? '' : ' (désactivé)')));

    const bloc = el('div', {},
      d.geo_possible ? '' : el('p', { className: 'rouge', textContent: 'Blocage par pays indisponible sur ce serveur (module « geoip2 » de Nginx ou base de localisation absente). Le reste fonctionne.' }),
      regle('Pays et régions', 'geo', 'Refuser ou n’accepter que certains pays, d’après l’adresse du visiteur.',
        el('div', { className: 'modes' },
          mode('bloquer', 'Bloquer la sélection', 'Tout le monde passe, sauf les pays choisis.'),
          mode('autoriser', 'N’autoriser que la sélection', 'Personne ne passe, sauf les pays choisis.')),
        el('h4', { textContent: 'Régions du monde' }),
        el('div', { className: 'choix' }, ...Object.entries(CONTINENTS).map(([c, n]) => el('label', { className: 'case' },
          el('input', { type: 'checkbox', checked: r.continents.includes(c), onchange: e => basculerDans(r.continents, c, e.target.checked) }), n))),
        el('h4', { textContent: 'Pays' }), ajoutPays, pucesPays,
        el('h4', { textContent: 'Régions d’un pays' }),
        Object.keys(d.regions).length ? el('div', { className: 'ajout-ligne' }, paysRegion, choixRegion)
          : note('La liste des régions n’est pas encore prête (elle est créée à la mise à jour de la base de localisation).'),
        pucesRegions,
        option('apercus', 'Laisser passer les aperçus de liens', 'Discord, WhatsApp, Telegram, Google, Bing… même depuis un pays bloqué, pour que vos liens gardent leur aperçu.'),
        note('La localisation d’une adresse est approximative (surtout la région) et un VPN la contourne.')),
      regle('Robots et outils d’attaque', '', 'Refuser des logiciels d’après leur nom (User-Agent).',
        option('attaques', 'Outils d’attaque et scanners', 'zgrab, sqlmap, nikto, nuclei, Censys… Conseillé.'),
        option('robots_seo', 'Robots de référencement', 'Ahrefs, Semrush, MJ12bot, DotBot… Ils chargent le serveur sans rien vous apporter.'),
        option('robots_ia', 'Robots d’intelligence artificielle', 'GPTBot, ClaudeBot, CCBot, Bytespider… Ils copient vos pages pour entraîner des IA.'),
        option('scripts', 'Scripts automatiques', 'curl, wget, Python, Go… Attention : peut bloquer vos propres applications qui passent par Internet.'),
        option('sans_agent', 'Visiteurs sans identification', 'Requêtes qui n’indiquent aucun logiciel.'),
        note('Un robot peut mentir sur son nom : ce filtre arrête surtout les robots honnêtes ou peu soignés.')),
      regle('Pages pièges', 'chemins', 'Refuser les demandes de fichiers secrets ou de failles connues.',
        note('Exemples refusés : /.env, /.git/config, /wp-login.php, /phpmyadmin, /cgi-bin/, ../../etc/passwd, ${jndi:…}. Un visiteur normal ne les demande jamais.'),
        el('p', { className: 'rouge', textContent: 'À désactiver si vous hébergez WordPress ou phpMyAdmin (ou excluez ces sites en bas de page).' })),
      regle('Limite de requêtes', 'limite', 'Freiner une adresse qui envoie trop de requêtes (réponse 429).',
        el('div', { className: 'barre-haut' }, ...debits.map(([nom, debit, rafale, aide]) => el('button', { textContent: `${nom} (${debit}/s)`, title: aide,
          onclick: () => { r.debit = debit; r.rafale = rafale; vueBlocageRegles(); } }))),
        nombreChamp('debit', 'Requêtes par seconde', 'Moyenne tolérée, par adresse.'),
        nombreChamp('rafale', 'Rafale tolérée', 'Requêtes acceptées d’un coup au-dessus de la moyenne (une page avec beaucoup d’images en envoie des dizaines).')),
      regle('Adresses IP', '', 'Listes manuelles, prioritaires sur tout le reste.',
        el('label', { className: 'champ' }, el('b', { textContent: 'Toujours bloquer' }), champs.ips_bloquees, el('small', { textContent: 'Une adresse ou une plage par ligne (203.0.113.7 ou 198.51.100.0/24).' })),
        el('label', { className: 'champ' }, el('b', { textContent: 'Toujours autoriser' }), champs.ips_autorisees, el('small', { textContent: 'Ces adresses échappent à toutes les règles et à Fail2ban.' }))),
      regle('Réponse et exceptions', '', 'Ce que voit un visiteur bloqué, et les sites jamais filtrés.',
        el('label', { className: 'champ' }, el('b', { textContent: 'Réponse aux bloqués' }), el('select', { value: r.reponse, onchange: e => { r.reponse = e.target.value; maj(); } },
          el('option', { value: '444', textContent: 'Couper la connexion sans répondre (444) : conseillé' }),
          el('option', { value: '403', textContent: 'Page « accès interdit » (403)' })), el('small', { textContent: 'Couper la connexion fait perdre leur temps aux robots et ne révèle rien.' })),
        el('h4', { textContent: 'Sites exclus de tout blocage' }),
        el('div', { className: 'choix' }, ...(sitesExclus.length ? sitesExclus : [note('Aucun site nommé.')])),
        note('Le réseau local et la validation Let’s Encrypt ne sont jamais bloqués, quoi qu’il arrive.')),
      el('div', { className: 'barre' }, compteur,
        el('button', { textContent: 'Annuler', onclick: () => { modifie = () => false; vueBlocage('regles').catch(signaler); } }),
        el('button', { className: 'principal', textContent: 'Tester et appliquer', onclick: () => appliquer(lire(), 'regles') })));
    // Réaffiche les champs après un préréglage, sans perdre les autres changements.
    function vueBlocageRegles() { bloc.querySelectorAll('input[type=number]').forEach((e, i) => e.value = i ? r.rafale : r.debit); maj(); }
    puces(pucesPays, 'pays', libellePays);
    puces(pucesRegions, 'regions', libelleRegion);
    maj();
    return bloc;
  }

  // ---------- Fail2ban ----------
  function fail2ban() {
    if (!f.installe) return el('section', { className: 'bloc' }, el('h3', { textContent: 'Fail2ban n’est pas installé' }),
      el('p', { textContent: 'Relancez l’installateur du panneau (sudo sh nginx-panel-X.Y.Z.run) : il installe Fail2ban et les filtres qui lisent le journal du panneau.' }));
    const g = structuredClone(f.reglages);
    const initialF = JSON.stringify(g);
    const compteur = el('span', { className: 'compteur' });
    const maj = () => { const m = JSON.stringify(g) !== initialF; compteur.textContent = m ? 'Modifications non appliquées' : 'Aucune modification'; compteur.classList.toggle('change', m); };
    modifie = () => JSON.stringify(g) !== initialF;
    const nombreEn = (p, cle, max) => el('input', { type: 'number', min: 1, max, value: p[cle], className: 'petit',
      oninput: e => { p[cle] = Number(e.target.value); maj(); } });
    const prison = (cle, explication) => {
      const p = g[cle], e = f.prisons[cle];
      return el('div', { className: 'prison' + (p.actif ? ' active' : '') },
        el('div', { className: 'tete-prison' }, interrupteur(p.actif, v => { p.actif = v; maj(); }, 'Activer : ' + PRISONS[cle]),
          el('b', { textContent: PRISONS[cle] }),
          e ? etiquette(`${e.en_cours} banni(s) · ${e.total} au total`, e.en_cours ? 'rouge-e' : '') : ''),
        el('p', { className: 'note', textContent: explication }),
        el('p', { className: 'phrase' }, 'Bannir pendant ', nombreEn(p, 'duree', 8760), ' heure(s) une adresse qui fait ',
          nombreEn(p, 'essais', 1000), cle === 'recidive' ? ' bannissements en ' : ' tentative(s) en ', nombreEn(p, 'periode', 10080), ' minute(s).'));
    };
    const niveau = nom => el('button', { textContent: { doux: 'Doux', normal: 'Normal (conseillé)', strict: 'Strict' }[nom], onclick: () => {
      for (const [cle, [essais, periode, duree]] of Object.entries(f.niveaux[nom])) Object.assign(g[cle], { actif: true, essais, periode, duree });
      contenuF.replaceChildren(...corpsF()); maj();
    } });
    const corpsF = () => [
      prison('refus', f.explications.refus), prison('erreurs', f.explications.erreurs), prison('debit', f.explications.debit),
      prison('ssh', 'Mots de passe SSH ratés sur ce serveur. Ferme tous les ports à l’adresse fautive (pas seulement le web).'),
      prison('recidive', 'Une adresse bannie plusieurs fois dans la journée est bannie beaucoup plus longtemps.')];
    const contenuF = el('div', {}, ...corpsF());
    const bannis = f.bannis.length ? el('div', { className: 'defile' }, el('table', { className: 'journal' },
      el('thead', {}, el('tr', {}, ...['Adresse', 'Origine', 'Raison', ''].map(t => el('th', { textContent: t })))),
      el('tbody', {}, ...f.bannis.map(b => el('tr', {},
        el('td', { 'data-titre': 'Adresse' }, el('b', { textContent: b.ip })),
        el('td', { 'data-titre': 'Origine' }, el('span', { textContent: `${drapeau(b.code)} ${b.pays || 'Inconnu'}` }), el('small', { textContent: b.organisation })),
        el('td', { 'data-titre': 'Raison', textContent: PRISONS[b.cle] || b.prison }),
        el('td', {}, el('button', { textContent: 'Débannir', onclick: async () => {
          if (confirm(`Débannir ${b.ip} ? Elle pourra de nouveau joindre vos sites (et sera rebannie si elle recommence).`) && await action('bannissement-debannir', { ip: b.ip, prison: b.prison }))
            vueBlocage('fail2ban').catch(signaler);
        } })))))))
      : el('p', { className: 'note', textContent: f.actif ? 'Aucune adresse bannie en ce moment.' : 'Fail2ban est arrêté : il démarrera en appliquant des réglages.' });
    return el('div', {},
      el('section', { className: 'bloc' }, el('h3', { textContent: 'Comment ça marche' }),
        el('p', { textContent: 'Fail2ban lit le journal de Nginx. Quand une adresse dépasse un seuil (par exemple deux pages pièges en dix minutes), elle est bannie au pare-feu : elle ne peut plus du tout joindre vos sites pendant la durée choisie, puis elle est libérée automatiquement.' }),
        el('p', { className: 'note', textContent: `Pare-feu utilisé : ${f.pare_feu || 'aucun trouvé (nft ou iptables)'} · état : ${f.actif ? 'Fail2ban actif' : 'Fail2ban arrêté'}. Le réseau local et les adresses « Toujours autoriser » ne sont jamais bannis.` }),
        el('div', { className: 'barre-haut' }, el('span', { textContent: 'Préréglages :' }), niveau('doux'), niveau('normal'), niveau('strict'))),
      contenuF,
      el('div', { className: 'barre' }, compteur,
        el('button', { textContent: 'Annuler', onclick: () => { modifie = () => false; vueBlocage('fail2ban').catch(signaler); } }),
        el('button', { className: 'principal', textContent: 'Appliquer', onclick: async () => {
          if (await action('bannissement-appliquer', g)) { modifie = () => false; vueBlocage('fail2ban').catch(signaler); }
        } })),
      el('section', { className: 'bloc' }, el('h3', { textContent: `Adresses bannies en ce moment (${f.bannis.length})` }), bannis));
  }

  // ---------- tester une visite ----------
  function tester() {
    const ip = el('input', { value: '8.8.8.8', spellcheck: false, 'aria-label': 'Adresse du visiteur' });
    const site = el('select', { 'aria-label': 'Site visité' }, ...d.sites.map(s => el('option', { value: s.nom, textContent: s.nom })));
    const agent = el('select', { 'aria-label': 'Logiciel du visiteur' }, ...VISITEURS.map(([n, a], i) => el('option', { value: i, textContent: n })));
    const chemin = el('input', { value: '/', spellcheck: false, 'aria-label': 'Page demandée' });
    const resultat = el('div');
    const lancer = async () => {
      resultat.replaceChildren(el('p', { className: 'note', textContent: 'Essai en cours…' }));
      let t;
      try { t = await api('protection-tester', { ip: ip.value.trim(), site: site.value, agent: VISITEURS[agent.value][1], chemin: chemin.value }); }
      catch (e) { resultat.replaceChildren(); return signaler(e); }
      const bloque = t.reel.bloque ?? (t.prevu === 'bloque');
      const lieu = [t.geo.pays, t.geo.region, t.geo.ville].filter(Boolean).join(' · ') || 'lieu inconnu';
      resultat.replaceChildren(el('div', { className: 'verdict ' + (bloque ? 'bloque' : 'autorise') },
        el('strong', { textContent: bloque ? '⛔ Visite bloquée' : '✅ Visite autorisée' }),
        el('span', { textContent: t.reel.texte }),
        el('small', { textContent: `${ip.value} : ${drapeau(t.geo.code)} ${lieu}${t.geo.organisation ? ' · ' + t.geo.organisation : ''}` })),
        t.accord ? '' : el('p', { className: 'diag attention', textContent: `Attention : d’après les réglages, cette visite devrait être ${t.prevu === 'bloque' ? 'bloquée' : 'autorisée'}, mais Nginx a fait l’inverse. Appliquez de nouveau les règles (onglet « Règles de blocage ») ; si cela persiste, un site n’inclut peut-être pas les règles.` }),
        el('h4', { textContent: 'Pourquoi' }),
        el('ol', { className: 'etapes' }, ...t.etapes.map(e => el('li', { className: e.decision },
          el('b', { textContent: e.regle + ' : ' }), e.texte))));
    };
    return el('section', { className: 'bloc' },
      el('p', { textContent: 'Simulez la visite de quelqu’un d’Internet : le panneau envoie une vraie requête à Nginx en se faisant passer pour cette adresse, puis explique la décision. Rien n’est enregistré et personne n’est banni.' }),
      el('label', { className: 'champ' }, el('b', { textContent: 'Adresse du visiteur' }), ip,
        el('small', {}, 'Exemples : ', ...ADRESSES_ESSAI.flatMap(([a, p]) => [el('button', { className: 'lien', textContent: `${a} (${p})`, onclick: () => { ip.value = a; } }), ' ']))),
      el('label', { className: 'champ' }, el('b', { textContent: 'Site visité' }), site, el('small', { textContent: 'L’essai passe par le port de ce site (HTTPS si possible).' })),
      el('label', { className: 'champ' }, el('b', { textContent: 'Logiciel du visiteur' }), agent, el('small', { textContent: 'Ce qu’il annonce dans son User-Agent.' })),
      el('label', { className: 'champ' }, el('b', { textContent: 'Page demandée' }), chemin,
        el('small', {}, 'Exemples : ', ...['/', '/.env', '/wp-login.php'].flatMap(c => [el('button', { className: 'lien', textContent: c, onclick: () => { chemin.value = c; } }), ' ']))),
      el('div', { className: 'barre-haut' }, el('button', { className: 'principal', textContent: 'Lancer l’essai', disabled: !d.sites.length, onclick: lancer }),
        d.sites.length ? '' : el('span', { className: 'note', textContent: 'Aucun site nommé à tester.' })),
      resultat);
  }
}
