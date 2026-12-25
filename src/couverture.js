// Ce que l'analyse de vulnérabilités a réellement contrôlé. Zéro constat ne veut rien dire
// si la base est vide, ancienne ou muette sur les composants du produit : dans ces cas
// l'état est « non contrôlé » ou « contrôle partiel », jamais « aucune vulnérabilité ».
import crypto from 'node:crypto';
import { ECOSYSTEME_OSV } from './purl.js';
import { t, langue } from './i18n.js';

export const AGE_MAX_BASE_JOURS = 30;
export const AGE_MAX_ANALYSE_JOURS = 30;
// Les archives officielles comptent des milliers de fiches par écosystème : en dessous de ce
// seuil et sans manifeste, on ne sait pas ce que la base ignore.
export const FICHES_MIN = 100;

const JOUR = 86400e3;
const jour = (iso) => (!iso ? t('couv.dateInconnue') : langue() === 'en' ? iso.slice(0, 10) : iso.slice(0, 10).split('-').reverse().join('/'));
const versionConnue = (v) => /\d/.test(v || '');

export const empreinteSbom = (bom) => crypto.createHash('sha256').update((bom?.components || []).map((c) => c.purl).sort().join('\n')).digest('hex');

// Mesure faite au moment de l'analyse et gardée avec elle. `base` vient de chargerBaseHorsLigne,
// absent pour une analyse en ligne.
export function mesurerCouverture(composants, { base = null, maintenant }) {
  const nonControles = [];
  const utilises = new Set();
  let controles = 0;
  for (const c of composants) {
    const eco = ECOSYSTEME_OSV[c.type];
    let raison = null;
    if (!eco) raison = t('couv.horsOsv', { type: c.type });
    else if (!versionConnue(c.version)) raison = t('couv.sansVersion');
    else if (base) {
      utilises.add(eco);
      const e = base.ecosystemes[eco];
      if (!e) raison = t('couv.aucuneFiche', { eco });
      else if (e.paquets && !e.paquets.has(base.cle(eco, c.nom))) raison = t('couv.ajoute');
      else if (!e.paquets && e.fiches < FICHES_MIN) raison = t('couv.petite', { eco, n: e.fiches });
    }
    if (raison) nonControles.push({ purl: c.purl, nom: c.nom, version: c.version || '', raison });
    else controles++;
  }
  const bases = base
    ? [...utilises].sort().map((eco) => ({ ecosysteme: eco, fiches: base.ecosystemes[eco]?.fiches ?? 0, derniereFiche: base.ecosystemes[eco]?.derniereFiche ?? null, fichier: base.ecosystemes[eco]?.fichier ?? null }))
    : [];
  return { mode: base ? 'hors-ligne' : 'en-ligne', date: maintenant.toISOString(), controles, total: composants.length, nonControles, bases };
}

function agesDesBases(couverture, maintenant) {
  const anciennes = [];
  const douteuses = [];
  for (const b of couverture.bases) {
    if (!b.fiches) continue;
    const age = (iso) => (maintenant - new Date(iso)) / JOUR;
    // La base est au moins aussi récente que sa dernière fiche, et au plus aussi récente que son fichier.
    if (b.derniereFiche && age(b.derniereFiche) <= AGE_MAX_BASE_JOURS) continue;
    if (!b.derniereFiche || !b.fichier || age(b.fichier) > AGE_MAX_BASE_JOURS) anciennes.push(b);
    else douteuses.push(b);
  }
  return { anciennes, douteuses };
}

// État du contrôle à la date du document. `raisons` se lit tel quel par le client.
export function etatControle(scan, bom, maintenant = new Date()) {
  const rendre = (etat, raisons, dateBase = null) => ({
    etat,
    raisons,
    dateBase,
    texte: t('couv.texte', { libelle: t(`couv.${etat}`), date: dateBase ? jour(dateBase) : '', raisons: raisons.join(langue() === 'en' ? '; ' : ' ; ') }),
  });
  if (!scan) return rendre('non_controle', [t('couv.aucuneAnalyse')]);
  const c = scan.couverture;
  if (!c) return rendre('non_controle', [t('couv.ancienneVersion', { date: jour(scan.date) })]);
  const dates = c.bases.filter((b) => b.fiches).map((b) => b.derniereFiche).filter(Boolean).sort();
  const dateBase = c.mode === 'en-ligne' ? scan.date : dates[0] || null;
  const raisons = [];
  if (!c.total) return rendre('non_controle', [t('couv.vide')], dateBase);
  if (bom && c.empreinte !== empreinteSbom(bom)) return rendre('non_controle', [t('couv.modifie')], dateBase);
  const age = (maintenant - new Date(scan.date)) / JOUR;
  if (age > AGE_MAX_ANALYSE_JOURS) return rendre('non_controle', [t('couv.analyseAgee', { date: jour(scan.date), n: Math.floor(age) })], dateBase);
  if (c.nonControles.length) {
    const parRaison = new Map();
    for (const n of c.nonControles) parRaison.set(n.raison, (parRaison.get(n.raison) || 0) + 1);
    raisons.push(t('couv.composants', { n: c.nonControles.length, total: c.total, detail: [...parRaison].map(([r, n]) => `${n} : ${r}`).join(', ') }));
  }
  if (!c.controles) return rendre('non_controle', raisons, dateBase);
  const { anciennes, douteuses } = agesDesBases(c, maintenant);
  const nommer = (b) => t('couv.base', { eco: b.ecosysteme, date: jour(b.derniereFiche) });
  if (anciennes.length) raisons.push(t('couv.baseAgee', { n: AGE_MAX_BASE_JOURS, bases: anciennes.map(nommer).join(', ') }));
  if (douteuses.length) raisons.push(t('couv.baseDouteuse', { bases: douteuses.map(nommer).join(', ') }));
  const actives = c.bases.filter((b) => b.fiches);
  if (anciennes.length && anciennes.length === actives.length) return rendre('non_controle', raisons, dateBase);
  return rendre(raisons.length ? 'partiel' : 'controle', raisons, dateBase);
}

// Catalogue KEV : sans lui, « 0 exploitée » serait faux.
export function etatKev(scan, maintenant = new Date()) {
  const k = scan?.kev;
  if (!k || k.entrees === 0) return { ok: false, texte: t('couv.kevAbsent') };
  if (!k.date) return { ok: false, texte: t('couv.kevSansDate') };
  if ((maintenant - new Date(k.date)) / JOUR > AGE_MAX_BASE_JOURS) return { ok: false, texte: t('couv.kevAge', { date: jour(k.date) }) };
  return { ok: true, texte: null };
}
