# Manufacturer's CRA checklist (Regulation (EU) 2024/2847)

*English translation of [CHECKLIST-CRA.md](CHECKLIST-CRA.md) (French original). If the two differ, the French file and above all the official text of the Regulation prevail.*

An organisational checklist, free to use (MIT), published by Consigne, which is also the publisher of the `consigne-cra` tool described at the end of this document. **It is neither legal advice nor a conformity assessment.** It summarises public obligations in simplified form; only the text of the Regulation is authoritative: https://eur-lex.europa.eu/eli/reg/2024/2847/oj . If you are unsure about the scope or category of your product, consult your national authority (in France ANSSI or the DGE) or a lawyer.

**Verification status (review of 22 December 2026).** The references (Articles 2, 13, 14, 16, 18, 19, 20, 28, 32, 69 and 71, and Annexes I to VIII) were checked against the official text on EUR-Lex, in French (https://eur-lex.europa.eu/legal-content/FR/TXT/HTML/?uri=OJ:L_202402847), and the terms and deadlines used here against the official English version (https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=OJ:L_202402847). Points still marked "to be verified" were not re-read in detail (for example the content of Annex VII). Only the official text is authoritative.

## 0. Timeline

- [ ] The Regulation enters into force on the twentieth day following its publication in the Official Journal and applies from 11 December 2027 (Article 71).
- [ ] Exceptions (Article 71): Article 14 (reporting) applies **from 11 September 2026**; Chapter IV (Articles 35 to 51, conformity assessment bodies) from 11 June 2026.
- [ ] The obligations of Article 14 also apply to products placed on the market before 11 December 2027 (Article 69(3)).
- [ ] The other requirements (essential cybersecurity requirements, conformity assessment, EU declaration of conformity, CE marking) apply from 11 December 2027; a product placed on the market before that date is subject to them only if it undergoes a substantial modification from that date (Article 69(2)).

## 1. Am I in scope?

- [ ] My product is a product with digital elements made available on the market, whose intended purpose or reasonably foreseeable use includes a direct or indirect logical or physical data connection to a device or network (Article 2(1)).
- [ ] I have checked the exclusions and limits of Article 2 (for example medical devices, vehicles, aviation, marine equipment, identical spare parts, national security and defence, products covered by other sectoral rules), the definitions of Article 3 and the recitals on remote data processing and free and open-source software. As I read it, Article 2 contains no general exclusion for free and open-source software: whether the activity is commercial is decisive (to be verified).
- [ ] I have identified my role: manufacturer (Article 13), authorised representative (Article 18), importer (Article 19) or distributor (Article 20).
- [ ] I have determined the category: default, important (Class I or II, Annex III) or critical (Annex IV), because it determines the conformity assessment procedure (Article 32).

## 2. Essential cybersecurity requirements (Annex I)

Part I, properties of products with digital elements:
- [ ] An appropriate level of cybersecurity based on the risks, drawing on a cybersecurity risk assessment.
- [ ] Made available without known exploitable vulnerabilities, with a secure by default configuration (including the possibility to reset the product to its original state).
- [ ] Security updates, automatic where applicable, with a clear and easy-to-use opt-out mechanism.
- [ ] Access control, protection of the confidentiality and integrity of data, data minimisation.
- [ ] Protection of the availability of essential functions, limitation of the attack surface, reduction of the impact of incidents.
- [ ] Recording and monitoring of relevant security-related activity (with an opt-out possibility), and the ability for users to securely and easily remove data and settings permanently.

Part II, vulnerability handling:
- [ ] Identify and document vulnerabilities and components, including a software bill of materials (SBOM) in a commonly used and machine-readable format covering at least the top-level dependencies of the product.
- [ ] Address and remediate vulnerabilities without delay; apply effective and regular tests and reviews of the security of the product.
- [ ] Once a security update is available, publicly disclose fixed vulnerabilities (disclosure may be delayed in duly justified cases).
- [ ] Put in place and enforce a coordinated vulnerability disclosure policy and provide a contact address for reporting vulnerabilities (for example a security.txt file).
- [ ] Provide for the secure distribution of updates; security patches are disseminated without delay and free of charge, accompanied by advisory messages to users.

## 3. Reporting (Article 14, single reporting platform of Article 16)

Reports are submitted simultaneously to the CSIRT designated as coordinator and to ENISA, via the single reporting platform that ENISA establishes (Article 16).

| Step | Actively exploited vulnerability | Severe incident having an impact on the security of the product |
|---|---|---|
| Early warning | within 24 hours of becoming aware | within 24 hours of becoming aware |
| Notification | within 72 hours | within 72 hours |
| Final report | no later than 14 days after a corrective or mitigating measure is available | within one month after the submission of the incident notification |

- [ ] A designated person knows how to use the single reporting platform.
- [ ] An internal procedure says who decides that a vulnerability is "actively exploited" (or that an incident is "severe", a notion defined in Article 14) and how the time of becoming aware is recorded.
- [ ] Impacted users (and, where appropriate, all users) can be informed of actively exploited vulnerabilities, severe incidents and risk mitigation measures (Article 14(8)).

## 4. Technical documentation and conformity

- [ ] Technical documentation drawn up (Annex VII: description of the product, design and development, cybersecurity risk assessment, evidence of conformity, test reports; detailed content to be verified).
- [ ] Information and instructions to the user (Annex II).
- [ ] Conformity assessment procedure chosen according to the category (Article 32; modules of Annex VIII).
- [ ] EU declaration of conformity (Article 28, Annex V; simplified version in Annex VI) and CE marking.
- [ ] Support period defined and justified: at least five years in general (Article 13(8)); where the product is expected to be in use for less than five years, the support period corresponds to the expected use time (Article 13(8)).
- [ ] Technical documentation and EU declaration of conformity kept at the disposal of the market surveillance authorities for at least 10 years after the product has been placed on the market, or for the support period, whichever is longer (Article 13(13)).

## 5. Third-party components (Article 13)

- [ ] Due diligence when integrating components sourced from third parties, including free and open-source components (Article 13(5)).
- [ ] A vulnerability identified in a component is reported to the person or entity manufacturing or maintaining the component (Article 13(6)); where you have developed a security patch for that component, you share the relevant code or documentation with that person or entity (Article 13(6)).

## Tooling

Consigne, the publisher of the tool, offers a free edition (MIT) of `consigne-cra`. It produces the SBOM, cross-checks it with OSV and the CISA KEV catalogue, records triage decisions with VEX export, and provides a continuous-integration gate: it helps with some of the points of section 2, Part II. It does not replace legal reasoning or the rest of this list (reporting procedure, technical documentation, conformity assessment), which you carry out yourself or with legal advice. The command-line interface is available in French (default) and English; the paid edition's documentation is in French only.

Source: Regulation (EU) 2024/2847, https://eur-lex.europa.eu/eli/reg/2024/2847/oj (consulted on 22 December 2026).
