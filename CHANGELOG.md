# Journal des versions

## 1.2.1 — 2026-12-25

« Aucune vulnérabilité » n'est plus affiché quand rien n'a été contrôlé. L'analyse dit maintenant ce qu'elle a couvert : « Contrôlé », « Contrôle partiel » ou « Non contrôlé », avec la date de la base et la liste des composants hors de portée (base vide, ancienne, illisible ou sans l'écosystème concerné, version inconnue). `cra verifier` bloque si rien n'a été contrôlé : une intégration continue qui passait au vert avec une base vide ou de plus de 30 jours échouera, relancez l'analyse avec une base récente. Sans catalogue KEV récent, « 0 exploitée » devient « exploitation active non contrôlée ». En ligne, les réponses OSV découpées en plusieurs pages sont lues jusqu'au bout.

*English: a scan now states what it covered (checked, partly checked, not checked), and `cra check` fails when nothing was checked, for instance with an empty or outdated offline database.*

## 1.2.0 — 2026-12-22

Interface en anglais : `--lang en` ou variable `CRA_LANG=en` (français par défaut, sortie française inchangée). Commandes et options acceptées en anglais (`check`, `help`, `--offline`, `--status`, `--threshold`…), messages, exports VEX et modèle `cra.config.json` dans la langue choisie. Ajout de `README.en.md` et `CHECKLIST-CRA.en.md` (termes de la version anglaise officielle du règlement sur EUR-Lex), et de tests (`npm test`) dans les deux langues. Les identifiants stockés (statuts, clés de configuration, dossiers) restent ceux de la documentation. L'édition complète (payante) reste en français.


## 1.0.0 — 2026-10-23

Première version publique : SBOM CycloneDX 1.6 (10 formats de verrouillage, import CycloneDX et SPDX), analyse OSV en ligne ou hors ligne avec fusion des alias et CVSS 3.x, catalogue CISA KEV, triage avec historique, exports CycloneDX VEX, OpenVEX et CSAF 2.0, garde-fou CI (texte, JSON, annotations GitHub).
