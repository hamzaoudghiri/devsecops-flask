# SecuNotes : chaîne CI/CD sécurisée (DevSecOps)

Projet de fin d'année (PFA, 5e année CIR, EMSI) : conception et mise en œuvre d'une chaîne CI/CD
qui **détecte automatiquement les vulnérabilités**, **bloque les livraisons non conformes** et
**se protège elle-même**, appliquée à une application web de démonstration.

## Architecture de la chaîne

```mermaid
flowchart LR
  A[Commit signe] --> B[pre-commit<br/>Gitleaks, ruff]
  B --> C[Pull request]
  C --> D[Lint + tests]
  C --> E[Secrets<br/>Gitleaks]
  C --> F[SAST<br/>Semgrep, Bandit]
  C --> G[SCA<br/>Trivy]
  C --> H[IaC<br/>Checkov, kubeconform]
  C --> I[DAST<br/>ZAP sur preproduction]
  D & E & F & G & H & I --> J[Image : build, scan Trivy, SBOM Syft]
  J --> K{Porte qualite}
  K -- KO --> L[PR bloquee + notification]
  K -- OK --> M[Fusion dans main]
  M --> N[Publication GHCR + signature Cosign]
  N --> O[Argo CD synchronise le cluster]
  O --> P[Kyverno verifie la signature]
  P --> Q[Production k3d]
```

| Couche | Outils |
|---|---|
| Code et CI/CD | GitHub, GitHub Actions, ruleset de branche, commits signés |
| Application | Flask, PostgreSQL, gunicorn, Docker |
| Secrets | Gitleaks, Secret Protection GitHub, secrets Kubernetes générés par Terraform |
| SAST / SCA | Semgrep, Bandit, Trivy, Dependabot |
| Conteneurs | Hadolint, Trivy image, Syft (SBOM), Cosign (signature keyless) |
| IaC et déploiement | Helm, Terraform, Checkov, kubeconform, k3d, Argo CD (GitOps) |
| Politiques | Pod Security Standards `restricted`, Kyverno |
| DAST | OWASP ZAP (scan complet authentifié) |
| Pilotage | Onglet Security, DefectDojo, métriques hebdomadaires, OpenSSF Scorecard |

## Organisation du dépôt

```
app/                    application Flask (web + API)
tests/                  tests fonctionnels et tests de non-régression sécurité
Dockerfile              image multi-stage, non root, épinglée par digest
docker-compose.yml      développement local et préproduction éphémère du DAST
deploy/helm/secunotes   chart Helm durcie de l'application
deploy/policies         politiques Kyverno (signature, registres, latest, limites)
deploy/terraform        plateforme : namespace, secrets, Kyverno, Argo CD
.github/workflows       pipeline CI (ci.yml), Scorecard, métriques
.zap/rules.tsv          règles bloquantes du DAST et exceptions justifiées
scripts/                installation des outils, cluster, DefectDojo, démo, métriques
docs/                   politique de sécurité, catalogue des failles, OWASP Top 10 CI/CD
```

## Démarrage rapide (développement)

Prérequis : Ubuntu (WSL2), Docker, Python 3.12.

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install --require-hashes -r requirements.txt && pip install pytest ruff pre-commit
pre-commit install                    # Gitleaks et ruff avant chaque commit

cp .env.example .env                  # puis remplir les valeurs (jamais commité)
docker compose up --build -d          # http://localhost:8000

ruff check . && pytest -v             # les mêmes contrôles que le pipeline
```

## Guide du développeur

1. **Ne jamais travailler sur `main`.** Créer une branche : `git checkout -b feat/ma-fonction`.
2. **Commits signés obligatoires** (clé SSH configurée dans Git et sur GitHub).
3. **Ouvrir une pull request** vers `main`. Tous les checks doivent être verts :
   tests, secrets, SAST, SCA, IaC, DAST, image.
4. **Si un contrôle bloque :**
   - lire le résumé sur la page de l'exécution (onglet *Summary*) ou l'onglet **Security** ;
   - corriger le code et pousser un nouveau commit sur la même branche ;
   - s'il s'agit d'un faux positif, suivre la procédure d'exception de
     [`docs/politique-securite.md`](docs/politique-securite.md) (raison écrite, date de réexamen).
5. **Fusionner avec « Squash and merge ».** Argo CD déploie ensuite automatiquement l'image signée.
6. **Ne jamais mettre de secret dans le dépôt**, même pour un test : il resterait dans l'historique.

## Déploiement Kubernetes local (k3d + Argo CD)

```bash
bash scripts/installer-outils.sh      # kubectl, k3d, helm, terraform (une seule fois)
bash scripts/cluster.sh creer         # cluster k3d + Kyverno + Argo CD + application
kubectl -n secunotes get pods         # les pods doivent etre Running
kubectl -n secunotes port-forward svc/secunotes-app 8080:8000   # http://localhost:8080
bash scripts/cluster.sh supprimer     # pour liberer la memoire
```

L'image doit être **publique** sur GHCR (paramètres du paquet) pour que le cluster puisse la télécharger.

## Centralisation et métriques

- **Onglet Security → Code scanning** : résultats de tous les outils, sur `main` et sur chaque PR.
- **DefectDojo** : `bash scripts/defectdojo.sh demarrer`, puis
  `python3 scripts/import_defectdojo.py ./rapports --mot-de-passe '...'` avec les artefacts d'une exécution.
- **Métriques** (durée du pipeline, vulnérabilités par sévérité, MTTR, faux positifs) :
  workflow *Metriques DevSecOps* (chaque lundi ou à la demande depuis l'onglet Actions).
- **Notifications** : ajouter les secrets `TELEGRAM_BOT_TOKEN` et `TELEGRAM_CHAT_ID` au dépôt.

## Démonstration

```bash
bash scripts/demo-faille.sh injecter  # pousse une injection SQL -> PR bloquee
bash scripts/demo-faille.sh corriger  # annule la faille -> PR verte
bash scripts/demo-faille.sh nettoyer
```

## Documentation

- [Politique de sécurité du pipeline](docs/politique-securite.md) : seuils, exceptions, délais
- [Catalogue des failles plantées](docs/VULNS.md) : mesure avant / après
- [OWASP Top 10 CI/CD](docs/owasp-top10-cicd.md) : risques et mesures
- [Signaler une vulnérabilité](SECURITY.md)
