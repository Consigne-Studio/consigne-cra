// Langue de l'interface en ligne de commande : français (défaut) ou anglais.
// Choix : option --lang fr|en, sinon variable CRA_LANG, sinon français.
// Seuls les messages, l'aide et les textes générés (VEX) sont traduits ; les clés de
// cra.config.json et les valeurs de statut (affecte, non_affecte…) restent des identifiants stables.
import { VERSION_OUTIL } from './version-outil.js';

export const LANGUES = ['fr', 'en'];
let courante = 'fr';

export function choisirLangue(valeur) {
  const v = String(valeur || '').toLowerCase().slice(0, 2);
  courante = LANGUES.includes(v) ? v : 'fr';
  return courante;
}
export const langue = () => courante;

export function detecterLangue(opt = {}, env = process.env) {
  const brut = [].concat(opt.lang ?? opt.langue ?? env.CRA_LANG ?? 'fr').pop();
  const v = String(brut === true ? '' : brut).toLowerCase().slice(0, 2);
  if (v && !LANGUES.includes(v)) throw new Error(`--lang: ${LANGUES.join(' | ')}`);
  return v || 'fr';
}

const AIDE_FR = `consigne-cra ${VERSION_OUTIL} (édition libre, MIT) — inventaire et vulnérabilités pour le Cyber Resilience Act

Usage : cra <commande> [options]

  init [--nom <produit>]          Crée cra.config.json
  sbom                            SBOM CycloneDX 1.6 (cra-sortie/sbom.cdx.json)
  scan [--hors-ligne <chemin>]... [--kev <fichier>] [--sans-kev]
                                  Vulnérabilités OSV (en ligne ou hors ligne) et exploitation active (CISA KEV)
  triage [<ID> --statut <s> ...]  Décisions d'analyse (VEX)
  vex                             Export CycloneDX, OpenVEX, CSAF 2.0
  verifier [--seuil <gravité>] [--format texte|json|github]   Garde-fou CI

Langue : --lang fr|en ou variable CRA_LANG (français par défaut).

Édition complète : échéances et brouillons de signalement (art. 14), exigences de l'annexe I,
dossier technique de l'annexe VII, tableau de bord, gabarits (procédure, politique, security.txt).`;

const AIDE_EN = `consigne-cra ${VERSION_OUTIL} (free edition, MIT) — inventory and vulnerabilities for the Cyber Resilience Act

Usage: cra <command> [options]

  init [--name <product>]         Creates cra.config.json
  sbom                            CycloneDX 1.6 SBOM (cra-sortie/sbom.cdx.json)
  scan [--offline <path>]... [--kev <file>] [--no-kev]
                                  OSV vulnerabilities (online or offline) and active exploitation (CISA KEV)
  triage [<ID> --status <s> ...]  Analysis decisions (VEX)
  vex                             CycloneDX, OpenVEX and CSAF 2.0 export
  check [--threshold <severity>] [--format text|json|github]   CI gate

Language: --lang fr|en or the CRA_LANG variable (French by default).
Also accepted in English: --component, --justification, --detail, --response, --author, --config.
Status values: in_triage, affected, not_affected, false_positive, fixed.
Severity values: critical, high, medium, low.
The keys of cra.config.json and the folder names (cra/, cra-sortie/) stay as documented in README.en.md.

Complete edition (French only): reporting deadlines and drafts (art. 14), Annex I requirements,
Annex VII technical file, dashboard, templates (procedure, policy, security.txt).`;

export const MSG = {
  fr: {
    aide: AIDE_FR,
    'init.existe': (p) => `${p.fichier} existe déjà : conservé.`,
    'init.cree': (p) => `Créé : ${p.fichier}`,
    'cmd.complete': (p) => `« ${p.cmd} » fait partie de l'édition complète de consigne-cra.`,
    'cmd.inconnue': (p) => `Commande inconnue : ${p.cmd}. « cra aide » pour la liste.`,
    'erreur': (p) => `Erreur : ${p.msg}`,
    'cfg.introuvable': (p) => `Configuration introuvable : ${p.chemin}. Lancez « cra init ».`,
    'cfg.json': (p) => `${p.fichier} n'est pas un JSON valide : ${p.msg}`,
    'cfg.invalide': (p) => `Configuration invalide :\n- ${p.liste}`,
    'cfg.racine': 'racine : objet attendu',
    'cfg.nom': 'produit.nom est obligatoire',
    'cfg.version': 'produit.version est obligatoire',
    'cfg.categorie': (p) => `produit.categorie doit valoir ${p.valeurs}`,
    'cfg.finSupport': 'produit.finSupport doit être une date AAAA-MM-JJ',
    'cfg.etats': 'produit.etatsMembres doit être une liste de codes pays',
    'cfg.fabricant': 'fabricant.nom est obligatoire',
    'cfg.sbomImp': 'sources.sbomImportees doit être une liste',
    'cfg.exclure': 'sources.exclure doit être une liste',
    'tpl.produit': 'Mon produit',
    'tpl.aCompleter': 'À compléter',
    'tpl.description': 'À compléter : ce que fait le produit, en deux phrases.',
    'tpl.usage': 'À compléter : destination prévue et environnement d\'utilisation (art. 3, point 21).',
    'tpl.motifCategorie': 'À compléter : pourquoi le produit ne figure pas aux annexes III et IV.',
    'tpl.motifFin': 'À compléter : durée d\'utilisation attendue par vos clients et ce qui la justifie (art. 13, § 8 : au moins cinq ans, sauf durée d\'utilisation plus courte).',
    'sbom.resume': (p) => `SBOM : ${p.n} composants depuis ${p.verrous} verrou(s)${p.importees ? ` et ${p.importees} SBOM importée(s)` : ''} → ${p.fichier}`,
    'sbom.sansVerrou': (p) => `Attention : aucun fichier de verrouillage trouvé sous ${p.racine}`,
    'sbom.invalide': (p) => `SBOM invalide :\n- ${p.liste}`,
    'sbom.format': (p) => `${p.source} : format SBOM non reconnu (CycloneDX JSON ou SPDX JSON attendu).`,
    'sbom.v.format': 'bomFormat doit valoir CycloneDX',
    'sbom.v.spec': 'specVersion 1.6 attendue',
    'sbom.v.serial': 'serialNumber doit être un urn:uuid',
    'sbom.v.nom': 'metadata.component.name manquant',
    'sbom.v.fabricant': 'metadata.manufacturer.name manquant (fabricant)',
    'sbom.v.compNomVersion': (p) => `composant sans nom ou version : ${p.c}`,
    'sbom.v.compPurl': (p) => `composant sans purl : ${p.nom}`,
    'sbom.v.refDouble': (p) => `bom-ref en double : ${p.ref}`,
    'sbom.v.depAbsente': (p) => `dépendance vers un bom-ref absent : ${p.ref}`,
    'scan.baseHorsLigne': (p) => `OSV hors ligne (${p.lus} fiche(s) valide(s) lue(s)${p.illisibles ? `, ${p.illisibles} fichier(s) illisible(s)` : ''})`,
    'scan.baseEnLigne': (p) => `OSV en ligne (${p.api})`,
    'scan.horsLigneSansKev': 'Attention : mode hors ligne sans --kev, l\'exploitation active (art. 14) ne sera pas détectée.',
    'scan.resume': (p) => `Analyse : ${p.composants} composants, ${p.ids} vulnérabilité(s), ${p.constats} constat(s), ${p.kev || `dont ${p.exploitees} exploité(s) activement`} ; ${p.sansDecision} sans décision.`,
    'kev.formatInattendu': 'format inattendu',
    'kev.copieLocale': (p) => `KEV indisponible (${p.msg}) : copie locale du ${p.date} utilisée.`,
    'kev.indisponible': (p) => `Attention : catalogue KEV indisponible (${p.msg}). Utilisez --kev <fichier> ; l'exploitation active ne sera pas détectée.`,
    'osv.groupe': (p) => `OSV a répondu ${p.statut} à la requête groupée.`,
    'osv.id': (p) => `OSV a répondu ${p.statut} pour ${p.id}.`,
    'zip.fin': 'Archive ZIP invalide : fin de répertoire central introuvable.',
    'zip.entree': 'Archive ZIP invalide : entrée du répertoire central attendue.',
    'triage.aucuneAnalyse': 'Aucune analyse : lancez « cra scan ».',
    'triage.tousDecides': 'Tous les constats ont une décision.',
    'triage.liste': (p) => `\n${p.n} constat(s) sans décision. Statuts : ${p.statuts}. Justifications : ${p.justifs}. Réponses : ${p.reponses}.`,
    'triage.aucunConstat': (p) => `Aucun constat ${p.id} pour le composant « ${p.comp} » dans la dernière analyse.`,
    'triage.absent': (p) => `Attention : ${p.id} n'apparaît pas dans la dernière analyse ; décision enregistrée quand même.`,
    'triage.enregistre': (p) => `Décision enregistrée : ${p.id}${p.purls ? ' / ' + p.purls : ''} → ${p.statut}`,
    'triage.e.statut': (p) => `statut inconnu « ${p.v} » (valeurs : ${p.valeurs})`,
    'triage.e.nonAffecte': 'un statut non_affecte exige --justification ou --detail (preuve attendue par un auditeur)',
    'triage.e.justif': (p) => `justification inconnue « ${p.v} » (valeurs : ${p.valeurs})`,
    'triage.e.reponse': (p) => `réponse inconnue « ${p.v} » (valeurs : ${p.valeurs})`,
    'triage.e.affecte': 'un statut affecte exige --reponse ou --detail (action prévue)',
    'vex.resume': (p) => `VEX : ${p.n} déclaration(s) → vex.cdx.json, vex.openvex.json, vex.csaf.json`,
    'vex.pasAnalysee': 'Pas encore analysée.',
    'vex.fauxPositif': 'Faux positif de la détection automatique.',
    'vex.nonAffecte': 'Non affecté.',
    'vex.reponsePrevue': (p) => `Réponse prévue : ${p.reponse}`,
    'vex.version': 'Version générée par consigne-cra.',
    'vex.fauxPositifCourt': 'Faux positif.',
    'vex.maj': (p) => `Mettre à jour vers ${p.versions || 'une version corrigée'}.`,
    'vex.ou': ' ou ',
    'osv.incomplet': (p) => `OSV a répondu pour ${p.n} composant(s) sur ${p.total} : analyse incomplète, relancez.`,
    'scan.nonControle': (p) => `Attention : ${p.texte}.${p.vide ? ' L\'absence de constat ne prouve rien.' : ''}`,
    'scan.composantNonControle': (p) => `  non contrôlé : ${p.nom}${p.version ? `@${p.version}` : ''} (${p.raison})`,
    'scan.autresNonControles': (p) => `  … et ${p.n} autre(s), liste dans ${p.fichier}`,
    'vex.nonControle': (p) => `Attention : ${p.texte}. Un VEX sans déclaration ne veut pas dire « aucune vulnérabilité ».`,
    'ver.controle': (p) => `Vulnérabilités : ${p.texte}.`,
    'couv.controle': 'Contrôlé',
    'couv.partiel': 'Contrôle partiel',
    'couv.non_controle': 'Non contrôlé',
    'couv.texte': (p) => `${p.libelle}${p.date ? ` (base du ${p.date})` : ''}${p.raisons ? ` : ${p.raisons}` : ''}`,
    'couv.dateInconnue': 'date inconnue',
    'couv.horsOsv': (p) => `écosystème « ${p.type} » absent d'OSV`,
    'couv.sansVersion': 'version inconnue',
    'couv.aucuneFiche': (p) => `aucune fiche ${p.eco} dans la base`,
    'couv.ajoute': 'composant ajouté après la préparation de la base allégée',
    'couv.petite': (p) => `base ${p.eco} trop petite pour conclure (${p.n} fiche(s), archive incomplète ou allégée sans manifeste)`,
    'couv.aucuneAnalyse': 'aucune analyse, lancez « cra scan »',
    'couv.ancienneVersion': (p) => `analyse du ${p.date} faite avec une version qui ne mesurait pas la couverture, relancez « cra scan »`,
    'couv.vide': 'aucun composant dans l\'inventaire',
    'couv.modifie': 'inventaire modifié depuis l\'analyse, relancez « cra scan »',
    'couv.analyseAgee': (p) => `analyse du ${p.date}, vieille de ${p.n} jours`,
    'couv.composants': (p) => `${p.n} composant(s) sur ${p.total} non contrôlé(s) (${p.detail})`,
    'couv.base': (p) => `${p.eco} (dernière fiche du ${p.date})`,
    'couv.baseAgee': (p) => `base de plus de ${p.n} jours : ${p.bases}`,
    'couv.baseDouteuse': (p) => `date de la base à vérifier, le fichier est récent mais pas son contenu : ${p.bases}`,
    'couv.kevAbsent': 'exploitation active non contrôlée (catalogue KEV non consulté)',
    'couv.kevSansDate': 'exploitation active à vérifier (catalogue KEV sans date)',
    'couv.kevAge': (p) => `exploitation active à vérifier (catalogue KEV du ${p.date})`,
    'ver.seuil': (p) => `seuil inconnu « ${p.v} » (valeurs : critique, haute, moyenne, faible)`,
    'ver.sbomAbsente': 'Aucune SBOM : lancez « cra sbom ».',
    'ver.sbomVide': 'La SBOM ne contient aucun composant : vérifiez sources.racine, les fichiers de verrouillage et sources.sbomImportees.',
    'ver.scanAbsent': 'Aucune analyse de vulnérabilités : lancez « cra scan ».',
    'ver.scanAncien': (p) => `Dernière analyse il y a ${p.age >= 48 ? `${Math.round(p.age / 24)} jours` : `${Math.round(p.age)} h`} (plus de ${p.max} h).`,
    'ver.kevAbsent': (p) => `Vulnérabilités exploitées : ${p.texte}.`,
    'ver.ref': (p) => `${p.id} dans ${p.composant} ${p.version}`,
    'ver.suiteAffecte': 'produit affecté, correctif à livrer (statut « corrige » une fois diffusé) et signalement art. 14 à suivre',
    'ver.suiteAutre': 'triage immédiat, et signalement art. 14 si le produit est affecté',
    'ver.exploitee': (p) => `${p.ref} est activement exploitée (KEV ${p.date}) : ${p.suite}.`,
    'ver.nonTriee': (p) => `${p.ref} (${p.gravite}) n'a pas de décision.`,
    'ver.echeanceDepassee': (p) => `${p.id} : échéance « ${p.libelle} » dépassée depuis le ${p.limite}.`,
    'ver.echeanceProche': (p) => `${p.id} : échéance « ${p.libelle} » avant le ${p.limite} (reste ${p.reste} h).`,
    'ver.finSupport': (p) => `Période d'assistance terminée depuis le ${p.date}.`,
    'ver.bloquant': 'BLOQUANT  ',
    'ver.attention': 'ATTENTION ',
    'ver.autres': (p) => `${p.n} autres constats sous le seuil sont sans décision (« cra triage » pour la liste).`,
    'ver.ok': (p) => `Garde-fou CRA : aucun point bloquant${p.incomplet ? ', mais contrôle incomplet (voir ATTENTION)' : ''}.`,
    'ver.ko': (p) => `Garde-fou CRA : ${p.n} point(s) bloquant(s).`,
  },
  en: {
    aide: AIDE_EN,
    'init.existe': (p) => `${p.fichier} already exists: kept.`,
    'init.cree': (p) => `Created: ${p.fichier}`,
    'cmd.complete': (p) => `"${p.cmd}" is part of the complete edition of consigne-cra (French only).`,
    'cmd.inconnue': (p) => `Unknown command: ${p.cmd}. Run "cra help" for the list.`,
    'erreur': (p) => `Error: ${p.msg}`,
    'cfg.introuvable': (p) => `Configuration not found: ${p.chemin}. Run "cra init".`,
    'cfg.json': (p) => `${p.fichier} is not valid JSON: ${p.msg}`,
    'cfg.invalide': (p) => `Invalid configuration:\n- ${p.liste}`,
    'cfg.racine': 'root: object expected',
    'cfg.nom': 'produit.nom is required',
    'cfg.version': 'produit.version is required',
    'cfg.categorie': (p) => `produit.categorie must be one of ${p.valeurs}`,
    'cfg.finSupport': 'produit.finSupport must be a date in YYYY-MM-DD format',
    'cfg.etats': 'produit.etatsMembres must be a list of country codes',
    'cfg.fabricant': 'fabricant.nom is required',
    'cfg.sbomImp': 'sources.sbomImportees must be a list',
    'cfg.exclure': 'sources.exclure must be a list',
    'tpl.produit': 'My product',
    'tpl.aCompleter': 'To complete',
    'tpl.description': 'To complete: what the product does, in two sentences.',
    'tpl.usage': 'To complete: intended purpose and environment of use (art. 3, point 21).',
    'tpl.motifCategorie': 'To complete: why the product is not listed in Annex III or IV.',
    'tpl.motifFin': 'To complete: how long your customers are expected to use the product and why (art. 13(8): at least five years, unless the expected use time is shorter).',
    'sbom.resume': (p) => `SBOM: ${p.n} components from ${p.verrous} lockfile(s)${p.importees ? ` and ${p.importees} imported SBOM(s)` : ''} → ${p.fichier}`,
    'sbom.sansVerrou': (p) => `Warning: no lockfile found under ${p.racine}`,
    'sbom.invalide': (p) => `Invalid SBOM:\n- ${p.liste}`,
    'sbom.format': (p) => `${p.source}: unrecognised SBOM format (CycloneDX JSON or SPDX JSON expected).`,
    'sbom.v.format': 'bomFormat must be CycloneDX',
    'sbom.v.spec': 'specVersion 1.6 expected',
    'sbom.v.serial': 'serialNumber must be a urn:uuid',
    'sbom.v.nom': 'metadata.component.name is missing',
    'sbom.v.fabricant': 'metadata.manufacturer.name is missing (manufacturer)',
    'sbom.v.compNomVersion': (p) => `component without name or version: ${p.c}`,
    'sbom.v.compPurl': (p) => `component without purl: ${p.nom}`,
    'sbom.v.refDouble': (p) => `duplicate bom-ref: ${p.ref}`,
    'sbom.v.depAbsente': (p) => `dependency on a missing bom-ref: ${p.ref}`,
    'scan.baseHorsLigne': (p) => `OSV offline (${p.lus} valid record(s) read${p.illisibles ? `, ${p.illisibles} unreadable file(s)` : ''})`,
    'scan.baseEnLigne': (p) => `OSV online (${p.api})`,
    'scan.horsLigneSansKev': 'Warning: offline mode without --kev, active exploitation (art. 14) will not be detected.',
    'scan.resume': (p) => `Scan: ${p.composants} components, ${p.ids} vulnerabilities, ${p.constats} finding(s), ${p.kev || `of which ${p.exploitees} actively exploited`}; ${p.sansDecision} without a decision.`,
    'kev.formatInattendu': 'unexpected format',
    'kev.copieLocale': (p) => `KEV unavailable (${p.msg}): using the local copy from ${p.date}.`,
    'kev.indisponible': (p) => `Warning: KEV catalogue unavailable (${p.msg}). Use --kev <file>; active exploitation will not be detected.`,
    'osv.groupe': (p) => `OSV returned status ${p.statut} for the batch query.`,
    'osv.id': (p) => `OSV returned status ${p.statut} for ${p.id}.`,
    'zip.fin': 'Invalid ZIP archive: end of central directory not found.',
    'zip.entree': 'Invalid ZIP archive: central directory entry expected.',
    'triage.aucuneAnalyse': 'No scan yet: run "cra scan".',
    'triage.tousDecides': 'All findings have a decision.',
    'triage.liste': (p) => `\n${p.n} finding(s) without a decision. Statuses: ${p.statuts}. Justifications: ${p.justifs}. Responses: ${p.reponses}.`,
    'triage.aucunConstat': (p) => `No finding ${p.id} for component "${p.comp}" in the latest scan.`,
    'triage.absent': (p) => `Warning: ${p.id} does not appear in the latest scan; decision recorded anyway.`,
    'triage.enregistre': (p) => `Decision recorded: ${p.id}${p.purls ? ' / ' + p.purls : ''} → ${p.statut}`,
    'triage.e.statut': (p) => `unknown status "${p.v}" (values: ${p.valeurs})`,
    'triage.e.nonAffecte': 'a not_affected status requires --justification or --detail (evidence an auditor expects)',
    'triage.e.justif': (p) => `unknown justification "${p.v}" (values: ${p.valeurs})`,
    'triage.e.reponse': (p) => `unknown response "${p.v}" (values: ${p.valeurs})`,
    'triage.e.affecte': 'an affected status requires --response or --detail (planned action)',
    'vex.resume': (p) => `VEX: ${p.n} statement(s) → vex.cdx.json, vex.openvex.json, vex.csaf.json`,
    'vex.pasAnalysee': 'Not analysed yet.',
    'vex.fauxPositif': 'False positive from automatic detection.',
    'vex.nonAffecte': 'Not affected.',
    'vex.reponsePrevue': (p) => `Planned response: ${p.reponse}`,
    'vex.version': 'Version generated by consigne-cra.',
    'vex.fauxPositifCourt': 'False positive.',
    'vex.maj': (p) => `Update to ${p.versions || 'a fixed version'}.`,
    'vex.ou': ' or ',
    'osv.incomplet': (p) => `OSV answered for ${p.n} of ${p.total} component(s): incomplete scan, run it again.`,
    'scan.nonControle': (p) => `Warning: ${p.texte}.${p.vide ? ' No finding proves nothing here.' : ''}`,
    'scan.composantNonControle': (p) => `  not checked: ${p.nom}${p.version ? `@${p.version}` : ''} (${p.raison})`,
    'scan.autresNonControles': (p) => `  … and ${p.n} more, listed in ${p.fichier}`,
    'vex.nonControle': (p) => `Warning: ${p.texte}. A VEX without statements does not mean "no vulnerability".`,
    'ver.controle': (p) => `Vulnerabilities: ${p.texte}.`,
    'couv.controle': 'Checked',
    'couv.partiel': 'Partly checked',
    'couv.non_controle': 'Not checked',
    'couv.texte': (p) => `${p.libelle}${p.date ? ` (database of ${p.date})` : ''}${p.raisons ? `: ${p.raisons}` : ''}`,
    'couv.dateInconnue': 'unknown date',
    'couv.horsOsv': (p) => `ecosystem "${p.type}" not covered by OSV`,
    'couv.sansVersion': 'unknown version',
    'couv.aucuneFiche': (p) => `no ${p.eco} record in the database`,
    'couv.ajoute': 'component added after the reduced database was prepared',
    'couv.petite': (p) => `${p.eco} database too small to conclude (${p.n} record(s), incomplete archive or reduced one without a manifest)`,
    'couv.aucuneAnalyse': 'no scan, run "cra scan"',
    'couv.ancienneVersion': (p) => `scan of ${p.date} made with a version that did not measure coverage, run "cra scan" again`,
    'couv.vide': 'no component in the inventory',
    'couv.modifie': 'inventory changed since the scan, run "cra scan" again',
    'couv.analyseAgee': (p) => `scan of ${p.date}, ${p.n} days old`,
    'couv.composants': (p) => `${p.n} of ${p.total} component(s) not checked (${p.detail})`,
    'couv.base': (p) => `${p.eco} (latest record of ${p.date})`,
    'couv.baseAgee': (p) => `database older than ${p.n} days: ${p.bases}`,
    'couv.baseDouteuse': (p) => `database date to be verified, the file is recent but its content is not: ${p.bases}`,
    'couv.kevAbsent': 'active exploitation not checked (KEV catalogue not consulted)',
    'couv.kevSansDate': 'active exploitation to be verified (KEV catalogue without a date)',
    'couv.kevAge': (p) => `active exploitation to be verified (KEV catalogue of ${p.date})`,
    'ver.seuil': (p) => `unknown threshold "${p.v}" (values: critical, high, medium, low)`,
    'ver.sbomAbsente': 'No SBOM: run "cra sbom".',
    'ver.sbomVide': 'The SBOM contains no components: check sources.racine, the lockfiles and sources.sbomImportees.',
    'ver.scanAbsent': 'No vulnerability scan: run "cra scan".',
    'ver.scanAncien': (p) => `Last scan ${p.age >= 48 ? `${Math.round(p.age / 24)} days` : `${Math.round(p.age)} h`} ago (more than ${p.max} h).`,
    'ver.kevAbsent': (p) => `Exploited vulnerabilities: ${p.texte}.`,
    'ver.ref': (p) => `${p.id} in ${p.composant} ${p.version}`,
    'ver.suiteAffecte': 'product affected: ship a fix (status "fixed" once released) and follow up on art. 14 reporting',
    'ver.suiteAutre': 'triage now, and art. 14 reporting if the product is affected',
    'ver.exploitee': (p) => `${p.ref} is actively exploited (KEV ${p.date}): ${p.suite}.`,
    'ver.nonTriee': (p) => `${p.ref} (${p.gravite}) has no decision.`,
    'ver.echeanceDepassee': (p) => `${p.id}: deadline "${p.libelle}" overdue since ${p.limite}.`,
    'ver.echeanceProche': (p) => `${p.id}: deadline "${p.libelle}" due before ${p.limite} (${p.reste} h left).`,
    'ver.finSupport': (p) => `Support period ended on ${p.date}.`,
    'ver.bloquant': 'BLOCKING  ',
    'ver.attention': 'WARNING   ',
    'ver.autres': (p) => `${p.n} more findings below the threshold have no decision ("cra triage" lists them).`,
    'ver.ok': (p) => `CRA gate: no blocking issue${p.incomplet ? ', but the check is incomplete (see WARNING)' : ''}.`,
    'ver.ko': (p) => `CRA gate: ${p.n} blocking issue(s).`,
  },
};

// t('cle', { paramètres }) dans la langue courante ; repli sur le français.
export function t(cle, params = {}) {
  const v = MSG[courante][cle] ?? MSG.fr[cle];
  return typeof v === 'function' ? v(params) : v;
}

// Alias anglais acceptés pour les commandes, options, statuts, gravités et justifications.
export const ALIAS_COMMANDES = { help: 'aide', check: 'verifier' };
export const ALIAS_OPTIONS = {
  offline: 'hors-ligne', 'no-kev': 'sans-kev', component: 'composant', status: 'statut',
  response: 'reponse', author: 'auteur', threshold: 'seuil', name: 'nom',
};
export const ALIAS_STATUTS = { in_triage: 'en_analyse', affected: 'affecte', not_affected: 'non_affecte', false_positive: 'faux_positif', fixed: 'corrige' };
export const ALIAS_GRAVITES = { critical: 'critique', high: 'haute', medium: 'moyenne', low: 'faible' };
// Noms de statut proposés à l'utilisateur dans la langue courante (les alias anglais sont acceptés).
export const nomsStatuts = (cles) => (courante === 'en' ? cles.map((k) => Object.keys(ALIAS_STATUTS).find((e) => ALIAS_STATUTS[e] === k) || k) : cles);
export const ALIAS_FORMATS = { text: 'texte' };

const GRAVITES_EN = { critique: 'critical', haute: 'high', moyenne: 'medium', faible: 'low', aucune: 'none', inconnue: 'unknown' };
// Libellé de gravité dans la langue courante (les valeurs stockées restent en français).
export const libelleGravite = (g) => (courante === 'en' ? GRAVITES_EN[g] || g : g);
