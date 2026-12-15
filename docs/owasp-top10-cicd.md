# Sécurisation de la chaîne : OWASP Top 10 CI/CD Security Risks

Ce tableau montre, pour chacun des 10 risques identifiés par l'OWASP pour les chaînes CI/CD,
la ou les mesures mises en place dans ce projet et où en trouver la preuve.

| Risque OWASP | Description courte | Mesures appliquées | Preuve |
|---|---|---|---|
| **CICD-SEC-1** Insufficient Flow Control | Du code peut arriver en production sans contrôle | Ruleset `protection-main` : PR obligatoire, checks requis, branche à jour, aucun contournement (bypass vide) ; déploiement uniquement par Argo CD depuis `main` | Push direct refusé (`GH013`), page du ruleset |
| **CICD-SEC-2** Inadequate Identity and Access Management | Comptes trop puissants ou non protégés | 2FA sur le compte GitHub, application Claude limitée à un seul dépôt, `CODEOWNERS`, aucun jeton personnel stocké | Paramètres du compte, `.github/CODEOWNERS` |
| **CICD-SEC-3** Dependency Chain Abuse | Dépendance malveillante ou compromise | Dépendances figées **avec empreintes** (`pip install --require-hashes`), Trivy SCA bloquant, Dependabot (alertes, mises à jour, alertes malware) | `requirements.txt`, job SCA, onglet Dependabot |
| **CICD-SEC-4** Poisoned Pipeline Execution | Modification du pipeline pour exécuter du code malveillant | Le pipeline ne reçoit aucun secret sur les PR ; `CODEOWNERS` sur `.github/` ; publication et signature uniquement sur `push` vers `main` | `ci.yml` (conditions `github.event_name == 'push'`) |
| **CICD-SEC-5** Insufficient PBAC (Pipeline-Based Access Controls) | Le pipeline a plus de droits que nécessaire | `permissions: contents: read` par défaut ; droits ajoutés job par job (`packages: write`, `id-token: write`, `security-events: write`) ; `persist-credentials: false` | `ci.yml` |
| **CICD-SEC-6** Insufficient Credential Hygiene | Secrets exposés ou de longue durée | Gitleaks (pre-commit + CI, historique complet), Secret Protection + Push protection GitHub ; signature **sans clé** (OIDC, jeton de quelques minutes) ; secrets Kubernetes générés par Terraform et montés en fichiers ; `.env` et état Terraform exclus de Git | Job Secrets, test du faux jeton, `.gitignore` |
| **CICD-SEC-7** Insecure System Configuration | Outils CI/CD mal configurés | Runners GitHub hébergés et éphémères (une VM neuve par job) ; OpenSSF Scorecard hebdomadaire | Workflow `scorecard.yml`, onglet Security |
| **CICD-SEC-8** Ungoverned Usage of 3rd Party Services | Actions ou services tiers non maîtrisés | Toutes les actions **épinglées par SHA de commit** ; binaires téléchargés vérifiés par **somme SHA-256** ; Dependabot surveille les actions | `ci.yml`, `.github/scripts/telecharger.sh` |
| **CICD-SEC-9** Improper Artifact Integrity Validation | Artefact modifié entre le build et le déploiement | Image signée par **Cosign** (keyless, journal Rekor), SBOM attaché en attestation, vérification par **Kyverno** à l'admission (digest imposé) | Étape « Vérifier la signature », politique `verifier-signature-image` |
| **CICD-SEC-10** Insufficient Logging and Visibility | Attaques non détectées | Journaux des workflows conservés, résultats SARIF centralisés (onglet Security puis DefectDojo), notifications d'échec, métriques hebdomadaires | Onglet Security, workflow `metriques.yml` |

## Limites connues

- Le projet est mené par une seule personne : la **revue par un pair** (approbation d'une PR par
  quelqu'un d'autre que l'auteur) ne peut pas être exigée. En équipe, le ruleset imposerait au moins
  une approbation et la revue des `CODEOWNERS`.
- Les runners sont hébergés par GitHub : le durcissement d'un runner auto-hébergé (isolation réseau,
  exécution éphémère) est décrit dans le rapport mais n'est pas mis en œuvre.
