# Politique de sécurité du pipeline CI/CD

Ce document fixe les règles appliquées par le pipeline `.github/workflows/ci.yml` :
quels contrôles tournent, à partir de quel niveau ils bloquent une livraison,
et comment traiter une exception ou un faux positif.

## 1. Principes

1. **Shift left** : chaque contrôle tourne le plus tôt possible (poste du développeur, puis pull request).
2. **Progressivité** : un nouvel outil démarre en **mode audit** (il signale sans bloquer), puis passe en **mode bloquant** sur les sévérités critiques et hautes une fois la dette initiale traitée.
3. **Aucune exception silencieuse** : toute exception est écrite dans un fichier versionné, justifiée, signée par un commit et datée.
4. **Rapidité** : le pipeline doit rester sous 10 minutes, sinon les développeurs chercheront à le contourner.

## 2. Contrôles et seuils

| Étape | Outil | Ce qui est analysé | Mode actuel | Seuil bloquant |
|---|---|---|---|---|
| Poste développeur | pre-commit + Gitleaks | Fichiers du commit | Bloquant | Tout secret détecté |
| Secrets | Gitleaks | Historique Git complet | Bloquant | Tout secret détecté |
| SAST | Semgrep (`p/python`, `p/flask`) | Code source | Bloquant | Règles de sévérité `ERROR` |
| SAST | Bandit | Code Python | Bloquant | Sévérité haute, confiance moyenne ou plus |
| SCA | Trivy `fs` | `requirements.txt` | Bloquant | CVE `CRITICAL` ou `HIGH` avec correctif disponible |
| Licences | Trivy `license` | Dépendances | Information | Aucun (revue manuelle) |
| Dockerfile | Hadolint | `Dockerfile` | Bloquant | Tout avertissement |
| Image | Trivy `image` | Image construite (OS + Python) | Bloquant | CVE `CRITICAL` ou `HIGH` avec correctif disponible |
| SBOM | Syft | Image construite | Information | Aucun (inventaire CycloneDX et SPDX archivé) |
| IaC | Helm lint, kubeconform, Terraform validate, Checkov | `deploy/` | Bloquant | Toute erreur de schéma ou tout contrôle Checkov en échec non justifié |
| DAST | OWASP ZAP (scan complet authentifié) | Préproduction éphémère (Docker Compose) | Bloquant | Toute règle classée `FAIL` dans `.zap/rules.tsv` (injections, XSS, en-têtes, cookies, CSRF) |
| Admission Kubernetes | Pod Security Standards `restricted` + Kyverno | Cluster k3d | Bloquant | Pod privilégié, image non signée, tag `latest`, registre non autorisé, absence de limites |
| Signature | Cosign (keyless, Sigstore) | Image publiée sur GHCR | Bloquant au déploiement | Image non signée par le workflow `ci.yml` de `main` refusée par Kyverno |
| Tests | pytest + ruff | Code source | Bloquant | Un test en échec, une erreur de lint |

Le statut « mode actuel » est mis à jour à chaque phase du projet.

## 3. Règles sur la branche `main`

Appliquées par le ruleset GitHub `protection-main` :

- passage obligatoire par une pull request ;
- les checks requis doivent être verts et la branche à jour avec `main` ;
- commits signés obligatoires ;
- suppression de la branche et `force push` interdits ;
- aucune personne dans la liste de contournement (bypass), administrateur compris.

## 4. Gestion des vulnérabilités

| Sévérité | Délai de correction cible | Action |
|---|---|---|
| Critique | 24 h | Blocage immédiat de la livraison |
| Haute | 7 jours | Blocage de la livraison |
| Moyenne | 30 jours | Ticket (issue GitHub) ouvert |
| Basse / info | Au fil de l'eau | Revue lors du triage mensuel |

Pour les dépendances, la priorité tient aussi compte du score **EPSS** (probabilité
d'exploitation) et de la présence de la CVE dans le catalogue **CISA KEV** : une
CVE moyenne mais activement exploitée est traitée comme une haute.

## 5. Exceptions et faux positifs

Une alerte peut être écartée uniquement dans l'un de ces cas :

- **faux positif** : le code signalé n'est pas exploitable (exemple : chaîne qui ressemble à un secret mais n'en est pas un) ;
- **risque accepté** : pas de correctif disponible et une mesure compensatoire existe ;
- **hors périmètre** : code de test ou outil de développement jamais déployé.

Procédure :

1. Ajouter l'exception dans le fichier de l'outil concerné :
   - Gitleaks : `.gitleaksignore` (empreinte de la détection) ;
   - Semgrep : commentaire `# nosemgrep: <id-de-la-regle>` sur la ligne ;
   - Bandit : commentaire `# nosec <code>` sur la ligne ;
   - Trivy : `.trivyignore` (identifiant CVE) ;
   - Checkov : annotation `checkov.io/skipN: <ID>=<raison>` sur la ressource ;
   - ZAP : ligne `IGNORE` avec la raison dans `.zap/rules.tsv`.
2. Écrire en commentaire, à côté de l'exception : la raison, la date et une date de réexamen (90 jours maximum).
3. Faire valider l'exception dans une pull request dédiée.

Une exception sans justification ou dont la date de réexamen est dépassée est supprimée.

## 6. Métriques suivies

- nombre de vulnérabilités ouvertes, par sévérité et par outil ;
- temps moyen de correction (MTTR) par sévérité ;
- durée du pipeline (référence avant DevSecOps : 56 s) ;
- taux de faux positifs (alertes écartées comme faux positifs / alertes totales).
