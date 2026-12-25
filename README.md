# consigne-cra — édition libre

Outil en ligne de commande **local** (votre code source n'est jamais envoyé ; par défaut, les noms et versions des paquets sont interrogés auprès des bases publiques OSV et CISA KEV ; il peut aussi fonctionner **entièrement hors ligne** avec des fichiers OSV et KEV locaux), qui prépare les preuves techniques du Cyber Resilience Act (règlement (UE) 2024/2847) : SBOM CycloneDX 1.6, croisement avec OSV et le catalogue CISA KEV, triage et export VEX (CycloneDX, OpenVEX, CSAF), garde-fou d'intégration continue. Licence MIT, aucune dépendance d'exécution, Node.js 20 ou plus récent.

**English:** [README.en.md](README.en.md) — the free edition's interface speaks English with `--lang en`; the paid edition is French only.

Édité par Consigne, qui vend aussi une édition complète (payante) : https://consignestudio.fr/produits/suivi-cra/

## Ce que fait l'édition libre

- `cra sbom` : SBOM CycloneDX 1.6 depuis npm (package-lock.json, npm-shrinkwrap.json, yarn.lock, pnpm-lock.yaml), NuGet (packages.lock.json), PyPI (requirements.txt, poetry.lock), Cargo (Cargo.lock), Go (go.mod), Composer (composer.lock) ; import de SBOM CycloneDX ou SPDX JSON (micrologiciel, composants hors gestionnaire de paquets).
- `cra scan` : vulnérabilités OSV, avec fusion des alias et CVSS 3.x ; exploitation active d'après le catalogue CISA KEV ; mode `--hors-ligne` avec un export OSV `all.zip` et un fichier KEV local.
- `cra triage` et `cra vex` : décision par vulnérabilité, avec historique ; exports `vex.cdx.json`, `vex.openvex.json`, `vex.csaf.json`.
- `cra verifier` : code de sortie 1 s'il reste un point bloquant : SBOM ou analyse absente, vulnérabilités non contrôlées (base hors ligne vide ou de plus de 30 jours, inventaire modifié depuis l'analyse), SBOM vide ou invalide, vulnérabilité activement exploitée (KEV) restée sans décision, en analyse ou « affectée » sans correctif noté, ou vulnérabilité sans décision au-dessus du seuil de gravité (`haute` par défaut, option `--seuil`). Formats texte, JSON, annotations GitHub.

## Ce qu'elle ne fait pas

- Pas de conseil juridique, pas d'évaluation de conformité, aucune garantie de conformité au règlement.
- Elle ne dépose aucun signalement auprès de l'ENISA ou d'un CSIRT.
- Les données de vulnérabilités viennent d'OSV et de la CISA et peuvent être incomplètes ou en retard.
- Pas de registre des signalements de l'article 14, pas de dossier technique de l'annexe VII, pas de déclaration UE de conformité, pas de documents Word ou Excel : ces fonctions sont dans l'édition complète, payante (conditions sur la page produit).
- La check-list [`CHECKLIST-CRA.md`](CHECKLIST-CRA.md) est une aide d'organisation : ses renvois au règlement ont été relus sur EUR-Lex le 22 décembre 2026 (voir sa note de vérification) ; seul le texte officiel fait foi.

## Langue

Français par défaut. Anglais : `--lang en` ou `CRA_LANG=en` ; `npm test` lance les tests dans les deux langues.

## Installation

```sh
git clone https://github.com/Consigne-Studio/consigne-cra.git
npm install -g ./consigne-cra
cra version
```

## Utilisation

```sh
cd mon-produit
cra init --nom "Mon produit"      # puis complétez cra.config.json
cra sbom                          # cra-sortie/sbom.cdx.json
cra scan                          # OSV + KEV
cra triage                        # liste les constats sans décision
cra triage GHSA-xxxx --statut non_affecte --justification code_not_reachable --detail "..."
cra vex
cra verifier --format github
```

Démonstration hors ligne (données OSV et KEV réelles, produit fictif) :

```sh
cd demo/passerelle-atelier
cra sbom && cra scan --hors-ligne ../base-osv --kev ../kev-extrait.json && cra verifier
```

Le garde-fou signale ici des points bloquants : c'est voulu, le produit de démonstration embarque des versions vulnérables. La base fournie date du 23 octobre 2026 : passé 30 jours, l'analyse affiche aussi « Non contrôlé », comme elle le ferait avec votre propre base trop ancienne.

## Ce qui sort de votre poste

En ligne : les purl (nom et version des paquets tiers) et les identifiants de vulnérabilités vers api.osv.dev, et le téléchargement du catalogue KEV (cisa.gov, avec repli sur le dépôt GitHub cisagov/kev-data). Avec `--hors-ligne` et `--kev <fichier>`, l'outil n'émet aucune requête réseau. Le code source n'est jamais envoyé.

## Aussi dans ce dépôt

- [`CHECKLIST-CRA.en.md`](CHECKLIST-CRA.en.md) : English version of the checklist.
- [`CHECKLIST-CRA.md`](CHECKLIST-CRA.md) : check-list libre des obligations d'un fabricant, avec renvois aux articles et annexes du règlement.
- [`CHANGELOG.md`](CHANGELOG.md), [`SECURITY.md`](SECURITY.md).

## Licence

MIT, voir [`LICENSE`](LICENSE). L'édition complète est distribuée sous une licence distincte.
