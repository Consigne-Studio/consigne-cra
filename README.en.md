# consigne-cra — free edition (English)

*English version of [README.md](README.md). **The command-line interface and documentation are available in English and French (French by default). The paid complete edition stays in French only.***

A **local** command-line tool (your source code is never sent; by default package names and versions are queried against the public OSV and CISA KEV databases; it can also run **entirely offline** with local OSV and KEV files) that prepares the technical evidence for the Cyber Resilience Act (Regulation (EU) 2024/2847): CycloneDX 1.6 SBOM, cross-check with OSV and the CISA KEV catalogue, triage and VEX export (CycloneDX, OpenVEX, CSAF), continuous-integration gate. MIT licence, no runtime dependency, Node.js 20 or later.

Published by Consigne, which also sells a complete (paid) edition, available in French only: https://consignestudio.fr/produits/suivi-cra/

## Language

French is the default. For English use `--lang en` or the environment variable `CRA_LANG=en`. English command and option names are accepted as aliases (`check` for `verifier`, `help` for `aide`, `--offline`, `--no-kev`, `--status`, `--response`, `--threshold`, `--name`, `--component`, `--author`). Messages, generated VEX texts and the `cra.config.json` template follow the chosen language. Stored identifiers stay as documented: the keys of `cra.config.json` (`produit`, `fabricant`…), the folder names (`cra/`, `cra-sortie/`) and the stored status values (for example `faux_positif`); the English status names (`in_triage`, `affected`, `not_affected`, `false_positive`, `fixed`) are accepted on input.

## What the free edition does

- `cra sbom`: CycloneDX 1.6 SBOM from npm (package-lock.json, npm-shrinkwrap.json, yarn.lock, pnpm-lock.yaml), NuGet (packages.lock.json), PyPI (requirements.txt, poetry.lock), Cargo (Cargo.lock), Go (go.mod), Composer (composer.lock); import of CycloneDX or SPDX JSON SBOMs (firmware, components outside a package manager).
- `cra scan`: OSV vulnerabilities, with alias merging and CVSS 3.x; active exploitation according to the CISA KEV catalogue; `--offline` mode with an OSV `all.zip` export and a local KEV file.
- `cra triage` and `cra vex`: one decision per vulnerability, with history; exports `vex.cdx.json`, `vex.openvex.json`, `vex.csaf.json`.
- `cra check` (`verifier` in French): exit code 1 while a blocking issue remains: SBOM or scan missing, vulnerabilities not checked (offline database empty or older than 30 days, inventory changed since the scan), empty or invalid SBOM, actively exploited vulnerability (KEV) left without a decision, in triage or "affected" without a noted fix, or a vulnerability without a decision above the severity threshold (`high` by default, option `--threshold`). Output formats: text, JSON, GitHub annotations.

## What it does not do

- No legal advice, no conformity assessment, no guarantee of compliance with the Regulation.
- It does not file any report with ENISA or a CSIRT.
- Vulnerability data comes from OSV and CISA and may be incomplete or late.
- No Article 14 reporting register, no Annex VII technical file, no EU declaration of conformity, no Word or Excel documents: these are in the complete, paid edition (French only; terms on the product page).
- The checklist [`CHECKLIST-CRA.en.md`](CHECKLIST-CRA.en.md) is an organisational aid: its references to the Regulation were checked against EUR-Lex on 22 December 2026 (see the verification note in the checklist), but only the official text is authoritative.

## Installation

```sh
git clone https://github.com/Consigne-Studio/consigne-cra.git
npm install -g ./consigne-cra
cra version
```

## Usage

```sh
cd my-product
cra init --name "My product" --lang en     # then fill in cra.config.json
cra sbom                                    # cra-sortie/sbom.cdx.json
cra scan                                    # OSV + KEV
cra triage                                  # lists findings without a decision
cra triage GHSA-xxxx --status not_affected --justification code_not_reachable --detail "..."
cra vex
cra check --format github
```

`npm test` runs the tests in both languages. Set `CRA_LANG=en` once (for example in your CI) instead of adding `--lang en` to every command.

Offline demonstration (real OSV and KEV data, fictional product):

```sh
cd demo/passerelle-atelier
export CRA_LANG=en
cra sbom && cra scan --offline ../base-osv --kev ../kev-extrait.json && cra check
```

The gate reports blocking issues here: this is intended, the demonstration product ships vulnerable versions. The supplied database dates from 23 October 2026: after 30 days the scan also shows "Not checked", as it would with an outdated database of your own.

## What leaves your machine

Online: the purls (name and version of third-party packages) and vulnerability identifiers to api.osv.dev, and the download of the KEV catalogue (cisa.gov, falling back to the cisagov/kev-data GitHub repository). With `--offline` and `--kev <file>`, the tool makes no network request. The source code is never sent.

## Also in this repository

- [`CHECKLIST-CRA.en.md`](CHECKLIST-CRA.en.md) (French original: [`CHECKLIST-CRA.md`](CHECKLIST-CRA.md)): free checklist of a manufacturer's obligations, with references to the articles and annexes of the Regulation.
- [`CHANGELOG.md`](CHANGELOG.md) (in French), [`SECURITY.md`](SECURITY.md).
