# Journal des versions

## 1.2.0 — 2026-12-22

Interface en anglais : `--lang en` ou variable `CRA_LANG=en` (français par défaut, sortie française inchangée). Commandes et options acceptées en anglais (`check`, `help`, `--offline`, `--status`, `--threshold`…), messages, exports VEX et modèle `cra.config.json` dans la langue choisie. Ajout de `README.en.md` et `CHECKLIST-CRA.en.md` (termes de la version anglaise officielle du règlement sur EUR-Lex), et de tests (`npm test`) dans les deux langues. Les identifiants stockés (statuts, clés de configuration, dossiers) restent ceux de la documentation. L'édition complète (payante) reste en français.


## 1.0.0 — 2026-10-23

Première version publique : SBOM CycloneDX 1.6 (10 formats de verrouillage, import CycloneDX et SPDX), analyse OSV en ligne ou hors ligne avec fusion des alias et CVSS 3.x, catalogue CISA KEV, triage avec historique, exports CycloneDX VEX, OpenVEX et CSAF 2.0, garde-fou CI (texte, JSON, annotations GitHub).
