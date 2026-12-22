// Fichier de configuration du produit (cra.config.json) et dossier de données (cra/).
import fs from 'node:fs';
import path from 'node:path';
import { t } from './i18n.js';

export const NOM_CONFIG = 'cra.config.json';
export const CATEGORIES = ['defaut', 'classe-I', 'classe-II', 'critique'];

export function modeleConfig(nomProduit = t('tpl.produit')) {
  const dans5ans = new Date();
  dans5ans.setFullYear(dans5ans.getFullYear() + 5);
  return {
    produit: {
      nom: nomProduit,
      version: '1.0.0',
      type: 'logiciel',
      description: t('tpl.description'),
      usagePrevu: t('tpl.usage'),
      categorie: 'defaut',
      categorieMotif: t('tpl.motifCategorie'),
      finSupport: dans5ans.toISOString().slice(0, 10),
      finSupportMotif: t('tpl.motifFin'),
      etatsMembres: ['FR'],
      url: '',
    },
    fabricant: {
      nom: t('tpl.aCompleter'),
      adresse: t('tpl.aCompleter'),
      email: 'securite@exemple.fr',
      site: 'https://exemple.fr',
      contactVulnerabilites: 'securite@exemple.fr',
      politiqueDivulgation: 'https://exemple.fr/securite',
    },
    sources: { racine: '.', exclure: [], sbomImportees: [], inclureDev: false },
    normes: [],
    sortie: 'cra-sortie',
  };
}

export class ErreurConfig extends Error {}

export function chargerConfig(fichier) {
  const chemin = path.resolve(fichier || NOM_CONFIG);
  if (!fs.existsSync(chemin)) throw new ErreurConfig(t('cfg.introuvable', { chemin }));
  let cfg;
  try { cfg = JSON.parse(fs.readFileSync(chemin, 'utf8')); } catch (e) {
    throw new ErreurConfig(t('cfg.json', { fichier: path.basename(chemin), msg: e.message }));
  }
  const erreurs = validerConfig(cfg);
  if (erreurs.length) throw new ErreurConfig(t('cfg.invalide', { liste: erreurs.join('\n- ') }));
  const base = path.dirname(chemin);
  return {
    ...cfg,
    chemin,
    base,
    racine: path.resolve(base, cfg.sources?.racine || '.'),
    dossierDonnees: path.join(base, 'cra'),
    dossierSortie: path.resolve(base, cfg.sortie || 'cra-sortie'),
  };
}

export function validerConfig(cfg) {
  const e = [];
  if (!cfg || typeof cfg !== 'object') return [t('cfg.racine')];
  const p = cfg.produit || {};
  if (!p.nom) e.push(t('cfg.nom'));
  if (!p.version) e.push(t('cfg.version'));
  if (p.categorie && !CATEGORIES.includes(p.categorie)) e.push(t('cfg.categorie', { valeurs: CATEGORIES.join(', ') }));
  if (p.finSupport && !/^\d{4}-\d{2}-\d{2}$/.test(p.finSupport)) e.push(t('cfg.finSupport'));
  if (p.etatsMembres && !Array.isArray(p.etatsMembres)) e.push(t('cfg.etats'));
  if (!cfg.fabricant?.nom) e.push(t('cfg.fabricant'));
  if (cfg.sources?.sbomImportees && !Array.isArray(cfg.sources.sbomImportees)) e.push(t('cfg.sbomImp'));
  if (cfg.sources?.exclure && !Array.isArray(cfg.sources.exclure)) e.push(t('cfg.exclure'));
  return e;
}

export function lireJson(chemin, defaut) {
  if (!fs.existsSync(chemin)) return defaut;
  return JSON.parse(fs.readFileSync(chemin, 'utf8'));
}

export function ecrireJson(chemin, valeur) {
  fs.mkdirSync(path.dirname(chemin), { recursive: true });
  fs.writeFileSync(chemin, JSON.stringify(valeur, null, 2) + '\n');
}
