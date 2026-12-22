# Check-list CRA du fabricant (règlement (UE) 2024/2847)

Check-list d'organisation, libre de droits (MIT), publiée par Consigne, qui est aussi l'éditeur de l'outil `consigne-cra` décrit en fin de document. **Ce n'est ni un avis juridique ni une évaluation de conformité.** Elle résume de façon simplifiée des obligations publiques ; seul le texte du règlement fait foi : https://eur-lex.europa.eu/eli/reg/2024/2847/oj . En cas de doute sur le périmètre ou la catégorie de votre produit, consultez l'ANSSI, la DGE ou un juriste.

**État de la vérification (relecture du 22 décembre 2026).** Les renvois (articles 2, 13, 14, 16, 18, 19, 20, 28, 32, 69, 71 et annexes I à VIII) ont été relus sur le texte officiel en français sur EUR-Lex (https://eur-lex.europa.eu/legal-content/FR/TXT/HTML/?uri=OJ:L_202402847). Les points qui restent « à vérifier » n'ont pas été relus dans le détail (contenu de l'annexe VII, par exemple). Seul le texte officiel fait foi.

## 0. Calendrier à retenir

- [ ] Le règlement entre en vigueur le vingtième jour suivant sa publication au Journal officiel et s'applique en principe à partir du 11 décembre 2027 (art. 71).
- [ ] Exceptions (art. 71) : l'article 14 (signalement) s'applique **depuis le 11 septembre 2026** ; le chapitre IV (articles 35 à 51, organismes d'évaluation de la conformité) depuis le 11 juin 2026.
- [ ] Les obligations de l'article 14 valent aussi pour les produits mis sur le marché avant le 11 décembre 2027 (art. 69, paragraphe 3).
- [ ] Les autres exigences (exigences essentielles, évaluation de conformité, déclaration UE, marquage CE) s'appliquent à partir du 11 décembre 2027 ; un produit mis sur le marché avant cette date n'y est soumis qu'en cas de modification substantielle ultérieure (art. 69, paragraphe 2).

## 1. Suis-je concerné ?

- [ ] Mon produit est un produit comportant des éléments numériques mis à disposition sur le marché de l'Union, avec une connexion de données directe ou indirecte à un appareil ou un réseau (art. 2, paragraphe 1).
- [ ] J'ai vérifié les exclusions et limitations de l'article 2 (dispositifs médicaux, véhicules, aviation, équipements marins, pièces de rechange identiques, sécurité nationale et défense, produits couverts par d'autres règles sectorielles) ainsi que les définitions de l'article 3 et les considérants sur les services en ligne et le logiciel libre. À ma lecture, l'article 2 ne contient pas d'exclusion générale du logiciel libre : le caractère commercial de l'activité est déterminant (à vérifier).
- [ ] J'ai identifié mon rôle : fabricant (art. 13), mandataire (art. 18), importateur (art. 19), distributeur (art. 20).
- [ ] J'ai déterminé la catégorie : défaut, important (classe I ou II, annexe III) ou critique (annexe IV), car elle conditionne la procédure d'évaluation de conformité (art. 32).

## 2. Exigences essentielles (annexe I)

Partie I, propriétés du produit :
- [ ] Niveau de cybersécurité approprié aux risques, fondé sur une analyse de risques de cybersécurité.
- [ ] Mise à disposition sans vulnérabilité exploitable connue, configuration sécurisée par défaut (avec possibilité de revenir à l'état d'origine).
- [ ] Mises à jour de sécurité, automatiques le cas échéant, avec mécanisme de désactivation clair et simple.
- [ ] Contrôle d'accès, protection de la confidentialité et de l'intégrité des données, minimisation des données.
- [ ] Protection de la disponibilité des fonctions essentielles, limitation de la surface d'attaque, réduction de l'impact des incidents.
- [ ] Journalisation et surveillance de l'activité utile à la sécurité (avec possibilité de la désactiver), suppression sûre et définitive des données et réglages par l'utilisateur.

Partie II, gestion des vulnérabilités :
- [ ] Identification et documentation des vulnérabilités et des composants, dont une nomenclature logicielle (SBOM) dans un format courant et lisible par machine couvrant au moins les dépendances de premier niveau.
- [ ] Traitement et correction des vulnérabilités sans délai ; tests et revues réguliers de la sécurité du produit.
- [ ] Une fois un correctif disponible, divulgation publique des vulnérabilités corrigées (avec possibilité de la différer dans des cas dûment justifiés).
- [ ] Politique de divulgation coordonnée des vulnérabilités et moyen de signalement avec une adresse de contact (par exemple un fichier security.txt).
- [ ] Distribution sécurisée des mises à jour ; correctifs diffusés sans délai et gratuitement, avec messages d'information aux utilisateurs.

## 3. Signalement (article 14, plateforme unique de l'article 16)

Le signalement s'adresse en même temps au CSIRT désigné comme coordinateur et à l'ENISA, par la plateforme unique de signalement que l'ENISA met en place (art. 16).

| Étape | Vulnérabilité activement exploitée | Incident grave ayant une incidence sur la sécurité du produit |
|---|---|---|
| Alerte précoce | 24 h après la prise de connaissance | 24 h après la prise de connaissance |
| Notification | 72 h | 72 h |
| Rapport final | 14 jours après la mise à disposition d'une mesure corrective ou d'atténuation | 1 mois après la notification d'incident |

- [ ] Une personne désignée sait comment utiliser la plateforme unique de signalement.
- [ ] Une procédure interne dit qui décide qu'une vulnérabilité est « activement exploitée » (ou qu'un incident est « grave », notion définie à l'article 14) et comment on note l'heure de prise de connaissance.
- [ ] Les utilisateurs peuvent être informés des vulnérabilités exploitées, des incidents graves et des mesures d'atténuation (article 14, paragraphe 8).

## 4. Documentation technique et conformité

- [ ] Dossier technique constitué (annexe VII : description du produit, conception et développement, évaluation des risques, preuves de conformité, rapports d'essais ; contenu détaillé à vérifier).
- [ ] Informations et instructions à l'utilisateur (annexe II).
- [ ] Procédure d'évaluation de conformité choisie selon la catégorie (art. 32 ; modules de l'annexe VIII).
- [ ] Déclaration UE de conformité (art. 28, annexe V ; version simplifiée à l'annexe VI) et marquage CE.
- [ ] Période d'assistance définie et justifiée : au moins 5 ans en règle générale (art. 13, paragraphe 8) ; si le produit est censé être utilisé moins de cinq ans, la période d'assistance correspond à la durée d'utilisation prévue (art. 13, paragraphe 8).
- [ ] Dossier technique et déclaration UE conservés au moins 10 ans après la mise sur le marché, ou pendant la période d'assistance si elle est plus longue (art. 13, paragraphe 13).

## 5. Composants tiers (article 13)

- [ ] Diligence raisonnable sur les composants tiers, y compris libres (art. 13, paragraphe 5).
- [ ] Vulnérabilité trouvée dans un composant : signalée à la personne ou à l'entité qui le fabrique ou le maintient (art. 13, paragraphe 6) ; si vous avez mis au point une modification qui corrige la vulnérabilité, vous partagez le code ou la documentation correspondants avec la personne ou l'entité qui fabrique ou maintient le composant (art. 13, paragraphe 6).

## Outillage

Consigne, éditeur de l'outil, propose une édition libre (MIT) de `consigne-cra`. Elle produit la SBOM, la croise avec OSV et le catalogue CISA KEV, enregistre le triage avec export VEX et fournit un garde-fou d'intégration continue : elle aide pour une partie des points de la section 2, partie II. Elle ne remplace ni un raisonnement juridique ni le reste de cette liste (procédure de signalement, dossier technique, évaluation de conformité), que vous menez vous-même ou avec un conseil.

Source : règlement (UE) 2024/2847, https://eur-lex.europa.eu/eli/reg/2024/2847/oj (consultée le 22 décembre 2026).
