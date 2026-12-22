// CLI de l'édition libre (MIT) : SBOM, vulnérabilités, triage, VEX et garde-fou CI.
// Les signalements de l'article 14, les exigences, le dossier technique, le tableau de bord
// et les gabarits font partie de l'édition complète.
import path from 'node:path';
import { NOM_CONFIG, modeleConfig, chargerConfig, ecrireJson, lireJson, ErreurConfig } from './config.js';
import { analyserArgs, texte, Sortie, sbom, scan, triage, vex, fichiers } from './base.js';
import { enrichir, registreVide } from './triage.js';
import { verifier, formater } from './verifier.js';
import { VERSION_OUTIL } from './version-outil.js';
import fs from 'node:fs';
import { MSG, t, choisirLangue, detecterLangue, ALIAS_COMMANDES, ALIAS_OPTIONS, ALIAS_STATUTS, ALIAS_GRAVITES, ALIAS_FORMATS } from './i18n.js';

export const AIDE = MSG.fr.aide;

export async function executer(argv, deps = {}) {
  const d = { cwd: process.cwd(), fetch: globalThis.fetch, maintenant: new Date(), ...deps };
  const out = deps.sortie || new Sortie();
  const { pos, opt } = analyserArgs(argv);
  const precedente = choisirLangue('fr');
  try {
    choisirLangue(detecterLangue(opt));
  } catch (e) {
    out.erreur(e.message);
    return 2;
  }
  try {
    return await dispatcher(pos, normaliser(opt), d, out);
  } finally {
    choisirLangue(precedente);
  }
}

// Alias anglais : options, valeurs de statut, de gravité et de format.
function normaliser(opt) {
  const o = { ...opt };
  for (const [en, fr] of Object.entries(ALIAS_OPTIONS)) if (o[en] !== undefined && o[fr] === undefined) o[fr] = o[en];
  const v = (cle, table) => { const x = texte(o[cle]); if (x && table[x]) o[cle] = table[x]; };
  v('statut', ALIAS_STATUTS);
  v('seuil', ALIAS_GRAVITES);
  v('format', ALIAS_FORMATS);
  return o;
}

async function dispatcher(pos, opt, d, out) {
  const commande = ALIAS_COMMANDES[pos[0]] || pos[0];
  const reste = pos.slice(1);
  try {
    if (!commande || commande === 'aide' || opt.aide || opt.help) { out.ecrire(t('aide')); return 0; }
    if (commande === 'version' || opt.version) { out.ecrire(VERSION_OUTIL); return 0; }
    if (commande === 'init') {
      const chemin = path.resolve(d.cwd, texte(opt.config) || NOM_CONFIG);
      if (fs.existsSync(chemin)) out.ecrire(t('init.existe', { fichier: path.basename(chemin) }));
      else { ecrireJson(chemin, modeleConfig(texte(opt.nom) || path.basename(path.dirname(chemin)))); out.ecrire(t('init.cree', { fichier: path.basename(chemin) })); }
      return 0;
    }
    const cfg = chargerConfig(path.resolve(d.cwd, texte(opt.config) || NOM_CONFIG));
    switch (commande) {
      case 'sbom': sbom(cfg, out, d.maintenant); return 0;
      case 'scan': await scan(cfg, opt, out, d); return 0;
      case 'triage': triage(cfg, reste, opt, out, d.maintenant); return 0;
      case 'vex': vex(cfg, out, d.maintenant); return 0;
      case 'verifier': {
        const f = fichiers(cfg);
        const scanRes = lireJson(f.scan, null);
        const etat = { cfg, maintenant: d.maintenant, incidents: [], bom: lireJson(f.sbom, null), scan: scanRes, constats: scanRes ? enrichir(scanRes.constats, lireJson(f.triage, registreVide())) : [] };
        const r = verifier(etat, { seuil: texte(opt.seuil) || 'haute' });
        out.ecrire(formater(r, texte(opt.format) || 'texte'));
        return r.ok ? 0 : 1;
      }
      default:
        out.erreur(['incident', 'exigence', 'exigences', 'dossier', 'tableau', 'gabarits', 'tout'].includes(commande)
          ? t('cmd.complete', { cmd: commande })
          : t('cmd.inconnue', { cmd: commande }));
        return 2;
    }
  } catch (e) {
    out.erreur(e instanceof ErreurConfig ? e.message : t('erreur', { msg: e.message }));
    return 2;
  }
}
