# Catalogue des vulnérabilités plantées volontairement

Ces failles servent de base de comparaison avant / après DevSecOps.
Elles ont été introduites dans la phase 1, mesurées en mode audit (PR #2), puis corrigées (PR #4).

## Mesure « avant » (pipeline en mode audit, 15/12/2026)

| ID | Faille | OWASP Top 10 | Détectée par | Non détectée par | Correctif |
|---|---|---|---|---|---|
| VULN-01 | Injection SQL dans `/search` | A03 Injection | Semgrep (`avoid-sqlalchemy-text`, ERROR), Bandit (B608), ZAP (40018) | – | Requête paramétrée (`contains(..., autoescape=True)`) |
| VULN-02 | XSS stockée (`\| safe`) | A03 Injection | Test de non-régression, ZAP (40014 XSS persistante, 40012 XSS réfléchie) | Semgrep, Bandit (les templates ne sont pas analysés) | Échappement automatique Jinja2 + CSP stricte |
| VULN-03 | Mots de passe hachés en MD5 | A02 Cryptographic Failures | Semgrep (2 règles), Bandit (B324, haute) | – | scrypt (`werkzeug.security`) |
| VULN-04 | Debug + écoute sur 0.0.0.0 | A05 Security Misconfiguration | Semgrep (`avoid_app_run_with_bad_host`), Bandit (B104) | Le mode `debug=True` lui-même | Debug désactivé par défaut, écoute sur 127.0.0.1 |
| VULN-05 | SSRF dans `/api/preview` | A10 SSRF | Semgrep (2 règles, ERROR) | Bandit | HTTPS + liste blanche + pas de redirection + authentification |
| VULN-06 | Dépendances vulnérables | A06 Vulnerable Components | Trivy : 18 CVE (3 hautes, 14 moyennes, 1 basse) | – | Mise à jour, dépendances figées avec empreintes |
| VULN-07 | Clé secrète par défaut | A07 Auth Failures | Test de non-régression | Semgrep, Bandit (valeur par défaut d'un `os.environ.get`) | `SECRET_KEY` obligatoire, lue depuis un fichier en Kubernetes |
| VULN-08 | En-têtes de sécurité absents | A05 Security Misconfiguration | ZAP (10020, 10021, 10038) | Tous les outils statiques | CSP, X-Frame-Options, nosniff, Referrer-Policy, etc. |

**Bilan avant :** SAST + SCA détectent **5 failles sur 8** (62 %). Les 3 autres (XSS dans un
template, clé par défaut, en-têtes absents) ne sont visibles que par le DAST ou par des tests de
sécurité écrits à la main : les outils sont **complémentaires**.

## DAST sur la version vulnérable (19/12/2026)

Le scan ZAP complet et authentifié a été exécuté sur le code de la phase 1 (PR #17, temporaire) :
**7 règles bloquantes en échec**, 8 avertissements, 128 règles réussies.

| Règle ZAP | Résultat | Faille |
|---|---|---|
| 40018 SQL Injection | FAIL | VULN-01 |
| 40014 Cross Site Scripting (Persistent) | FAIL | VULN-02 |
| 40012 Cross Site Scripting (Reflected) | FAIL | VULN-02 |
| 10038 Content Security Policy absente | FAIL | VULN-08 |
| 10020 Anti-clickjacking absent | FAIL | VULN-08 |
| 10021 X-Content-Type-Options absent | FAIL | VULN-08 |
| 10202 Absence de jetons anti-CSRF | FAIL | (pas de protection CSRF) |
| 30001 / 30002 Buffer Overflow, Format String (erreurs 500) | WARN | Saisies trop longues non validées |

Sur la version corrigée : **0 échec**, 139 règles réussies, 4 avertissements analysés.

## Mesure « après »

| Contrôle | Avant | Après |
|---|---|---|
| Semgrep | 6 alertes (3 ERROR) | 0 |
| Bandit | 3 alertes (1 haute) | 0 |
| Trivy (dépendances) | 18 CVE (3 hautes) | 0 |
| Gitleaks | 0 secret | 0 secret |
| Tests de non-régression sécurité | 0 | 8 |
| OWASP ZAP (règles bloquantes) | 7 en échec | 0 |
| Pipeline | Vert mais non bloquant | Bloquant sur critique / haute |
