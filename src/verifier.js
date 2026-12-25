// Garde-fou d'intégration continue : liste les points bloquants et fixe le code de sortie.
import { ORDRE_GRAVITE } from './cvss.js';
import { verifierSbom } from './sbom.js';
import { etatControle, etatKev } from './couverture.js';
import { t, libelleGravite } from './i18n.js';

const dateCourte = (iso) => `${iso.slice(0, 16).replace('T', ' ')} UTC`;

export function verifier(etat, { seuil = 'haute', maxAgeHeures = 24 * 7 } = {}) {
  const bloquants = [];
  const avertissements = [];
  const { bom, scan, constats, incidents, maintenant } = etat;
  const rang = ORDRE_GRAVITE.indexOf(seuil);
  if (rang < 0) throw new Error(t('ver.seuil', { v: seuil }));

  if (!bom) bloquants.push({ code: 'sbom-absente', message: t('ver.sbomAbsente') });
  else {
    for (const e of verifierSbom(bom)) bloquants.push({ code: 'sbom-invalide', message: e });
    if (!(bom.components || []).length) bloquants.push({ code: 'sbom-vide', message: t('ver.sbomVide') });
  }

  if (!scan) bloquants.push({ code: 'scan-absent', message: t('ver.scanAbsent') });
  else {
    const age = (maintenant - new Date(scan.date)) / 3600e3;
    if (age > maxAgeHeures) avertissements.push({ code: 'scan-ancien', message: t('ver.scanAncien', { age, max: maxAgeHeures }) });
    const kev = etatKev(scan, maintenant);
    if (!kev.ok) avertissements.push({ code: 'kev-absent', message: t('ver.kevAbsent', { texte: kev.texte }) });
    const controle = etatControle(scan, bom, maintenant);
    if (controle.etat === 'non_controle') bloquants.push({ code: 'vulnerabilites-non-controlees', message: t('ver.controle', { texte: controle.texte }) });
    else if (controle.etat === 'partiel') avertissements.push({ code: 'controle-partiel', message: t('ver.controle', { texte: controle.texte }) });
  }

  for (const c of constats) {
    const ouverte = c.statut === 'non_trie' || c.statut === 'en_analyse' || c.statut === 'affecte';
    if (!ouverte) continue;
    const ref = t('ver.ref', { id: c.id, composant: c.composant, version: c.version });
    if (c.exploitee) {
      const suite = c.statut === 'affecte'
        ? t('ver.suiteAffecte')
        : t('ver.suiteAutre');
      bloquants.push({ code: 'exploitee', message: t('ver.exploitee', { ref, date: c.kev.dateAjout, suite }), id: c.id, purl: c.purl });
    } else if (c.statut === 'non_trie' && ORDRE_GRAVITE.indexOf(c.gravite) <= rang && c.gravite !== 'inconnue') {
      bloquants.push({ code: 'non-triee', message: t('ver.nonTriee', { ref, gravite: libelleGravite(c.gravite) }), id: c.id, purl: c.purl });
    } else if (c.statut === 'non_trie') {
      avertissements.push({ code: 'non-triee', message: t('ver.nonTriee', { ref, gravite: libelleGravite(c.gravite) }), id: c.id, purl: c.purl });
    }
  }

  for (const i of incidents) {
    for (const e of i.echeances) {
      if (e.etat === 'en_retard') bloquants.push({ code: 'echeance-depassee', message: t('ver.echeanceDepassee', { id: i.id, libelle: e.libelle, limite: dateCourte(e.limite) }) });
      else if (e.etat === 'imminent') avertissements.push({ code: 'echeance-proche', message: t('ver.echeanceProche', { id: i.id, libelle: e.libelle, limite: dateCourte(e.limite), reste: e.resteHeures }) });
    }
  }

  const fin = etat.cfg.produit.finSupport ? new Date(etat.cfg.produit.finSupport) : null;
  if (fin && fin < maintenant) avertissements.push({ code: 'fin-support', message: t('ver.finSupport', { date: etat.cfg.produit.finSupport }) });

  return { ok: bloquants.length === 0, bloquants, avertissements };
}

export function formater(resultat, format = 'texte') {
  if (format === 'json') return JSON.stringify(resultat, null, 2);
  if (format === 'github') {
    return [
      ...resultat.bloquants.map((b) => `::error title=CRA ${b.code}::${b.message}`),
      ...resultat.avertissements.map((a) => `::warning title=CRA ${a.code}::${a.message}`),
    ].join('\n');
  }
  const l = [];
  for (const b of resultat.bloquants) l.push(`${t('ver.bloquant')}${b.message}`);
  const nonTriees = resultat.avertissements.filter((a) => a.code === 'non-triee');
  for (const a of resultat.avertissements) if (a.code !== 'non-triee' || nonTriees.length <= 5) l.push(`${t('ver.attention')}${a.message}`);
  if (nonTriees.length > 5) l.push(`${t('ver.attention')}${t('ver.autres', { n: nonTriees.length })}`);
  l.push(resultat.ok ? t('ver.ok', { incomplet: resultat.avertissements.some((a) => a.code === 'controle-partiel' || a.code === 'kev-absent') }) : t('ver.ko', { n: resultat.bloquants.length }));
  return l.join('\n');
}
