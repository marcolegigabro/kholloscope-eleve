"use strict";
/* Version élève : tout se passe dans le navigateur, sans serveur. Les contenus sont chiffrés ; CLE vient de cle.js. */
const $ = id => document.getElementById(id);
const simple = s => s.normalize("NFKD").replace(/[\u0300-\u036f]/g, "").replace(/[’'‐-]/g, " ").toLowerCase();

let exercices = [], fiches = [];
const ouverts = new Set();   // corrigés dévoilés ; jamais mémorisés
const indices = new Map();   // indices dévoilés, par exercice : [nombre par question]
const PAR_PAGE = 30;
let limite = PAR_PAGE;
let ouvert = null;   // fiche choisie : { c, tout, avant }
const filtres = ["niveau", "filiere", "chapitre", "notion", "difficulte"];

function el(nom, props = {}, ...enfants) {
  const e = Object.assign(document.createElement(nom), props);
  e.append(...enfants.filter(x => x != null));
  return e;
}

/* Coffre : même format que scripts/coffre.py. Rien n'est lisible sans le mot de passe. */
let cles = null;   // { aes, mac }
const octets = b64 => Uint8Array.from(atob(b64), c => c.charCodeAt(0));
const normaliser = mot => mot.normalize("NFKD").replace(/[\u0300-\u036f]/g, "").toLowerCase().replace(/[\s-]+/g, " ").trim();
async function deriver(mot) {
  const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(normaliser(mot)), "PBKDF2", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: octets(CLE.sel), iterations: CLE.tours }, base, 512));
}
async function preparerCles(brut) {
  return { aes: await crypto.subtle.importKey("raw", brut.slice(0, 32), "AES-CBC", false, ["decrypt"]),
    mac: await crypto.subtle.importKey("raw", brut.slice(32), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]) };
}
/* Renvoie le contenu en clair, ou null si le mot de passe n'est pas le bon */
async function dechiffrer(nom, k = cles) {
  const r = await fetch(`coffre/${nom}.bin`);
  if (!r.ok) throw new Error("Fichier introuvable.");
  const tout = new Uint8Array(await r.arrayBuffer()), corps = tout.subarray(32), debut = new TextEncoder().encode(`fichier\0${nom}\0`);
  const signe = new Uint8Array(debut.length + corps.length);
  signe.set(debut); signe.set(corps, debut.length);
  if (!await crypto.subtle.verify("HMAC", k.mac, tout.subarray(0, 32), signe)) return null;
  const compresse = await crypto.subtle.decrypt({ name: "AES-CBC", iv: corps.subarray(0, 16) }, k.aes, corps.subarray(16));
  return new Response(new Blob([compresse]).stream().pipeThrough(new DecompressionStream("gzip"))).arrayBuffer();
}

/* Formules : déchiffrées quand elles approchent de l'écran, puis gardées en mémoire */
const images = new Map();   // nom -> { url, format }
const guetteur = new IntersectionObserver(vues => vues.forEach(v => { if (v.isIntersecting) { guetteur.unobserve(v.target); charger(v.target); } }), { rootMargin: "600px" });
function montrer(img, { url, format }) { img.classList.remove("attend"); img.style.aspectRatio = format; img.src = url; }
async function charger(img) {
  const nom = img.dataset.nom;
  try {
    if (!images.has(nom)) {
      const contenu = await dechiffrer(nom);
      const [, l, h] = new TextDecoder().decode(contenu.slice(0, 600)).match(/viewBox="[\d.-]+ [\d.-]+ ([\d.]+) ([\d.]+)"/) || [, 0, 0];
      images.set(nom, { url: URL.createObjectURL(new Blob([contenu], { type: "image/svg+xml" })), format: +l ? `${l} / ${h}` : "auto" });
    }
    montrer(img, images.get(nom));
  } catch { img.classList.remove("attend"); img.alt = "Affichage impossible : vérifie ta connexion, puis recharge la page."; }
}
function image(nom, alt, classe = "") {
  const img = el("img", { alt, className: classe });
  if (images.has(nom)) montrer(img, images.get(nom));
  else { img.dataset.nom = nom; img.classList.add("attend"); guetteur.observe(img); }
  return img;
}
async function ouvrirFiche(ev, c) {
  ev.preventDefault();
  // l'onglet s'ouvre tout de suite : après l'attente, le navigateur le bloquerait
  const onglet = open("", "_blank");
  if (onglet) onglet.document.title = c.titre;
  try {
    c.pdf ||= URL.createObjectURL(new Blob([await dechiffrer(c.url)], { type: "application/pdf" }));
    (onglet || window).location.href = c.pdf;
  } catch { if (onglet) onglet.close(); alert("Fiche impossible à ouvrir : vérifie ta connexion."); }
}

/* options : [valeur, texte, groupe facultatif] */
const option = ([value, textContent]) => el("option", { value, textContent });
function remplir(id, premier, options) {
  const garde = $(id).value;
  $(id).replaceChildren(el("option", { value: "", textContent: premier }),
    ...options.filter(o => !o[2]).map(option),
    ...[...new Set(options.map(o => o[2]).filter(Boolean))].map(g => el("optgroup", { label: g }, ...options.filter(o => o[2] === g).map(option))));
  $(id).value = options.some(o => o[0] === garde) ? garde : "";
}

function remplirFiltres() {
  const niveau = $("f-niveau").value;
  const deuxAnnees = FILIERES.sup.filter(f => FILIERES.spe.includes(f));
  remplir("f-filiere", "Toutes les filières", [...(niveau ? FILIERES[niveau].map(f => [f, f])
    : [...FILIERES.sup.filter(f => !deuxAnnees.includes(f)).map(f => [f, f, "Sup"]), ...FILIERES.spe.filter(f => !deuxAnnees.includes(f)).map(f => [f, f, "Spé"]),
       ...deuxAnnees.map(f => [f, f, "Sup et spé"])]), ["aucune", "Hors programme" + (niveau === "sup" ? " de sup" : ""), niveau ? undefined : "Autres"]]);
  const chapitres = new Map(exercices.filter(e => !niveau || e.niveau === niveau)
    .map(e => [e.niveau + "-" + e.chapitre_numero, [`${e.chapitre_numero}. ${e.chapitre}`, niveau ? undefined : NIVEAUX[e.niveau]]]));
  remplir("f-chapitre", "Tous les chapitres", [...chapitres].map(([cle, [nom, groupe]]) => [cle, nom, groupe]));
  // seulement les notions du niveau et du chapitre choisis, sinon la liste est trop longue
  const chapitre = $("f-chapitre").value;
  const notions = [...new Set(exercices.filter(e => (!niveau || e.niveau === niveau) &&
    (!chapitre || e.niveau + "-" + e.chapitre_numero === chapitre) && (!ouvert || lieAuCours(e, ouvert.c, ouvert.tout)) && dansFiliere(e, $("f-filiere").value)).flatMap(e => e.notions))].sort((a, b) => a.localeCompare(b, "fr"));
  remplir("f-notion", "Toutes les notions", notions.map(n => [n, n]));
}

const dansFiliere = (e, f) => !f || (f === "aucune" ? !e.filieres.length : e.filieres.includes(f));

/* Présentation : noms courts et couleur par grand thème */
const NIVEAUX = { sup: "Sup", spe: "Spé" };
const FILIERES = { sup: ["MPSI", "MP2I", "PCSI", "PTSI", "TSI", "BCPST"], spe: ["MP", "MPI", "PC", "PSI", "PT", "TSI", "BCPST"] };
const COURTS = { sup: { 1: "Raisonnement", 2: "Calcul algébrique", 3: "Complexes", 4: "Calcul intégral et différentiel", 5: "Suites", 6: "Fonctions",
  7: "Arithmétique", 8: "Structures", 9: "Matrices", 10: "Polynômes", 11: "Asymptotique", 12: "Espaces vectoriels", 13: "Intégration",
  14: "Dénombrement", 15: "Probabilités", 16: "Séries", 17: "Déterminants", 18: "Préhilbertiens" },
  spe: { 1: "Structures", 2: "Réduction", 3: "Espaces euclidiens", 4: "Topologie", 5: "Séries numériques", 6: "Suites et séries de fonctions",
  7: "Fonctions vectorielles", 8: "Intégration", 9: "Probabilités", 10: "Équations différentielles", 11: "Calcul différentiel" } };
const theme = (niveau, n) => niveau === "spe" ? (n === 9 ? "proba" : n <= 3 ? "algebre" : "analyse") : [14, 15].includes(n) ? "proba" : [4, 5, 6, 11, 13, 16].includes(n) ? "analyse" : "algebre";
const themeCours = c => c.niveau === "spe" ? theme("spe", parseInt(c.numero)) : c.numero === 34 ? "analyse" : theme("sup", c.chapitres_exos[0]);
const nomFilieres = e => !e.filieres.length ? "hors programme de " + NIVEAUX[e.niveau].toLowerCase() : e.filieres.length === FILIERES[e.niveau].length ? "toutes filières" : e.filieres.join(", ");
let vientDouvrir = "";   // ce qui vient d'être dévoilé : seul lui s'anime
const anime = cle => cle === vientDouvrir ? " apparait" : "";

function blocIndications(e, vus = indices.get(e.id), redessiner = afficher) {
  return el("div", { className: "indications" }, ...e.indications.map((q, i) => el("div", {},
    q.question_svg ? image(q.question_svg, "Question") : null,
    ...q.indices.slice(0, vus[i]).map((s, n) => image(s, "Indice " + (n + 1), anime(`${e.id} indice ${i} ${n + 1}`).trim())),
    vus[i] < q.indices.length
      ? el("button", { type: "button", textContent: `Indice ${vus[i] + 1} sur ${q.indices.length}`, onclick: () => { vus[i]++; vientDouvrir = `${e.id} indice ${i} ${vus[i]}`; redessiner(); } })
      : null)));
}

function carteExercice(e) {
  const visible = ouverts.has(e.id);
  return el("article", { className: "exo " + theme(e.niveau, e.chapitre_numero) },
    el("div", { className: "tete" }, el("h3", { textContent: e.titre || "Exercice " + e.numero }),
      el("span", { className: "difficulte", title: `Difficulté ${e.difficulte} sur 3`, role: "img", ariaLabel: `Difficulté ${e.difficulte} sur 3` },
        ...[1, 2, 3].map(n => el("span", { textContent: "●", className: n <= e.difficulte ? "plein" : "" })))),
    el("div", { className: "lieu", title: [e.chapitre, e.sous_chapitre].filter(Boolean).join(" · "),
      textContent: `${e.niveau === "spe" ? "Spé · " : ""}${COURTS[e.niveau][e.chapitre_numero]} · ex. ${e.numero} · ${nomFilieres(e)}` }),
    e.verif ? el("p", { className: "alerte", textContent: "Énoncé ou corrigé en cours de vérification" }) : null,
    image(e.enonce_svg, "Énoncé"),
    el("div", { className: "pied" },
      ...e.notions.map(n => el("button", { type: "button", className: "notion", textContent: n, title: "Filtrer sur cette notion",
        onclick: () => { $("f-notion").value = n; changer(); scrollTo(0, 0); } })),
      el("div", { className: "actions" },
        e.indications.length ? el("button", { type: "button", textContent: indices.has(e.id) ? "Masquer les indications" : "Indications",
          onclick: () => { indices.has(e.id) ? indices.delete(e.id) : indices.set(e.id, e.indications.map(() => 0)); afficher(); } }) : null,
        e.corrige_svg ? el("button", { type: "button", textContent: visible ? "Masquer le corrigé" : "Voir le corrigé",
          onclick: () => { visible ? ouverts.delete(e.id) : (ouverts.add(e.id), vientDouvrir = e.id + " corrige"); afficher(); } })
          : el("span", { className: "sans", textContent: "Sans corrigé" }))),
    indices.has(e.id) ? blocIndications(e) : null,
    visible ? el("div", { className: "corrige" + anime(e.id + " corrige") }, image(e.corrige_svg, "Corrigé")) : null);
}

/* Fiche choisie : ses exercices liés, avec les mêmes règles que dans l'app */
function lieAuCours(e, c, tout) {
  if (e.niveau !== c.niveau || !c.chapitres_exos.includes(e.chapitre_numero)) return false;
  if (e.cours) return tout || e.cours.includes(c.numero);
  const precis = exercices.some(x => x.niveau === e.niveau && x.chapitre_numero === e.chapitre_numero && c.sous_chapitres.includes(x.sous_chapitre));
  return tout || !precis || c.sous_chapitres.includes(e.sous_chapitre);
}
function choisir(c) {
  // la recherche et le chapitre choisis sont mis de côté, et rendus à la fermeture
  const avant = ouvert ? ouvert.avant : { recherche: $("recherche").value, chapitre: $("f-chapitre").value };
  ouvert = { c, tout: false, avant };
  $("recherche").value = ""; $("f-chapitre").value = "";
  if (innerWidth <= 900) $("fiches").open = false;
  changer(); scrollTo(0, 0);
}
function fermer() {
  const { avant } = ouvert;
  ouvert = null;
  $("recherche").value = avant.recherche;
  remplirFiltres(); $("f-chapitre").value = avant.chapitre;
  changer();
}
function enteteFiche() {
  if (!ouvert) return [];
  const { c, tout } = ouvert, nombre = t => exercices.filter(e => lieAuCours(e, c, t)).length;
  const precis = nombre(false), complet = nombre(true);
  return [el("h2", { textContent: complet ? `Exercices liés à « ${c.titre} »` : `Pas encore d'exercice pour « ${c.titre} »` }),
    el("div", { className: "liens-fiche" }, el("button", { type: "button", textContent: "← Tous les exercices", onclick: fermer }),
      el("a", { href: "#", onclick: ev => ouvrirFiche(ev, c), textContent: "Ouvrir la fiche" }),
      precis < complet ? el("button", { type: "button", className: "lien", onclick: () => { ouvert.tout = !tout; changer(); },
        textContent: tout ? `Seulement ce thème (${precis})` : `Tout le chapitre (${complet})` }) : null)];
}

function afficher() {
  const mots = simple($("recherche").value).split(/\s+/).filter(Boolean);
  const f = Object.fromEntries(filtres.map(n => [n, $("f-" + n).value]));
  const contient = texte => mots.every(m => texte.includes(m));
  // ce qui correspond par le titre ou la notion passe avant ce qui correspond par le texte
  const parTitre = (a, b) => mots.length ? contient(b.tete) - contient(a.tete) : 0;

  const trouves = exercices.filter(e => (!ouvert || lieAuCours(e, ouvert.c, ouvert.tout)) && (!f.niveau || e.niveau === f.niveau) && dansFiliere(e, f.filiere) &&
    (!f.chapitre || e.niveau + "-" + e.chapitre_numero === f.chapitre) && (!f.notion || e.notions.includes(f.notion)) &&
    (!f.difficulte || e.difficulte === +f.difficulte) && contient(e.tout)).sort(parTitre);
  $("exercices").replaceChildren(...enteteFiche(),
    el("p", { className: "compte", textContent: trouves.length ? `${trouves.length} exercice${trouves.length > 1 ? "s" : ""}` : "Aucun exercice ne correspond." }),
    ...trouves.slice(0, limite).map(carteExercice));
  if (trouves.length > limite) $("exercices").append(el("button", { type: "button",
    textContent: `Afficher la suite (${trouves.length - limite} de plus)`, onclick: () => { limite += PAR_PAGE; afficher(); } }));

  const visibles = fiches.filter(c => (!f.niveau || c.niveau === f.niveau) &&
    (!f.chapitre || c.chapitres_exos.some(n => c.niveau + "-" + n === f.chapitre)) && contient(c.tout));
  $("liste-fiches").replaceChildren(...Object.keys(NIVEAUX).flatMap(niveau => {
    const liste = visibles.filter(c => c.niveau === niveau).sort(parTitre);
    return liste.length ? [el("h2", { textContent: NIVEAUX[niveau] }), ...liste.map(c =>
      el("div", { className: "cours-ligne " + themeCours(c) + (ouvert && ouvert.c === c ? " choisie" : "") },
        el("button", { type: "button", className: "cours-titre", title: "Voir les exercices liés", onclick: () => choisir(c) }, el("span", { className: "numero", textContent: c.numero }), c.titre),
        el("a", { className: "etiquette", href: "#", onclick: ev => ouvrirFiche(ev, c), title: "Fiche de révision (PDF)", textContent: "Fiche" })))] : [];
  }));
  if (!visibles.length) $("liste-fiches").append(el("p", { className: "lieu", textContent: "Aucune fiche ne correspond." }));
  for (const n of filtres) $("f-" + n).classList.toggle("actif", !!$("f-" + n).value);
  $("effacer").hidden = !mots.length && filtres.every(n => !$("f-" + n).value);
  vientDouvrir = "";
}

// la colonne de droite commence juste sous l'en-tête, dont la hauteur dépend de la fenêtre
new ResizeObserver(() => document.documentElement.style.setProperty("--entete", document.querySelector("header").offsetHeight + "px"))
  .observe(document.querySelector("header"));

// version nuit : la classe est posée dès l'en-tête de la page, pour éviter un éclair blanc
function boutonNuit() {
  const nuit = document.documentElement.classList.contains("nuit");
  $("nuit").textContent = nuit ? "Jour" : "Nuit";
  $("nuit").title = nuit ? "Revenir à la version claire" : "Passer en version nuit";
}
$("nuit").onclick = () => {
  localStorage.setItem("nuit", document.documentElement.classList.toggle("nuit") ? "1" : "");
  boutonNuit();
};
boutonNuit();

// « À propos » : ouvert à la première visite, puis comme on l'a laissé
$("apropos").open = localStorage.getItem("apropos") !== "ferme";
$("apropos").ontoggle = () => localStorage.setItem("apropos", $("apropos").open ? "ouvert" : "ferme");

document.addEventListener("keydown", ev => {
  if (!cles) return;
  if (ev.key === "Escape" && ouvert && !/INPUT|SELECT/.test(document.activeElement.tagName)) return fermer();
  if (ev.key === "/" && !/INPUT|SELECT/.test(document.activeElement.tagName)) { ev.preventDefault(); $("recherche").select(); }
});
function changer() { limite = PAR_PAGE; remplirFiltres(); afficher(); }
$("recherche").oninput = changer;
for (const n of filtres) $("f-" + n).onchange = changer;
$("effacer").onclick = () => { $("recherche").value = ""; for (const n of filtres) $("f-" + n).value = ""; changer(); };

$("fiches").open = innerWidth > 900;   // repliées sur téléphone, au-dessus des exercices
// une adresse peut contenir une recherche, à envoyer à un élève : ?q=cesaro
$("recherche").value = new URLSearchParams(location.search).get("q") || "";

/* Entrée : l'appareil retient la clé calculée, pas le mot de passe lui-même */
async function entrer(brut) {
  const k = await preparerCles(brut), contenu = await dechiffrer(CLE.donnees, k);
  if (!contenu) return false;
  cles = k;
  let apropos;
  ({ exercices, fiches, apropos } = JSON.parse(new TextDecoder().decode(contenu)));
  $("apropos").append(...apropos.map(textContent => el("p", { textContent })));
  for (const e of exercices) {
    e.tete = simple([e.titre, ...e.notions].join(" "));
    e.tout = e.tete + " " + simple([e.chapitre, e.sous_chapitre, "exercice " + e.numero, e.texte].join(" "));
  }
  for (const f of fiches) { f.tete = simple(f.titre); f.tout = f.tete + " " + simple(f.texte); }
  $("porte").hidden = true;
  for (const e of [$("recherche"), $("filtres"), $("verrouiller"), $("apropos"), document.querySelector("main")]) e.hidden = false;
  changer();
  return true;
}
$("voir").onchange = () => { $("mot").type = $("voir").checked ? "text" : "password"; };
$("verrouiller").onclick = () => { localStorage.removeItem("cle"); location.reload(); };
$("porte").onsubmit = async ev => {
  ev.preventDefault();
  const bouton = $("porte").querySelector("button");
  bouton.disabled = true; $("porte-message").textContent = "Vérification…";
  try {
    const brut = await deriver($("mot").value);
    if (await entrer(brut)) { localStorage.setItem("cle", btoa(String.fromCharCode(...brut))); $("mot").value = ""; }
    else $("porte-message").textContent = "Mot de passe incorrect.";
  } catch { $("porte-message").textContent = "Chargement impossible. Vérifie ta connexion et utilise un navigateur à jour."; }
  bouton.disabled = false;
};
(async () => {
  const cle = localStorage.getItem("cle");
  // clé périmée (mot de passe changé) : on la retire et on redemande
  if (cle) try { if (await entrer(octets(cle))) return; localStorage.removeItem("cle"); } catch { $("porte-message").textContent = "Chargement impossible. Vérifie ta connexion."; }
  $("mot").focus();
})();
