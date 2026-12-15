# Catalogue des vulnérabilités plantées volontairement

Ces failles servent de base de comparaison avant / après DevSecOps.
Elles ne doivent jamais être déployées en production.

| ID | Faille | Emplacement | OWASP Top 10 | Outil attendu | Détectée | Corrigée |
|---|---|---|---|---|---|---|
| VULN-01 | Injection SQL (requête concaténée) | `app/__init__.py`, route `/search` | A03 Injection | Semgrep, Bandit, ZAP | ☐ | ☐ |
| VULN-02 | XSS stockée (filtre `\| safe`) | `app/templates/index.html` | A03 Injection | Semgrep, ZAP | ☐ | ☐ |
| VULN-03 | Hachage MD5 des mots de passe | `app/__init__.py`, `hash_password` | A02 Cryptographic Failures | Bandit, Semgrep | ☐ | ☐ |
| VULN-04 | Mode debug + écoute sur 0.0.0.0 | `run.py` | A05 Security Misconfiguration | Bandit | ☐ | ☐ |
| VULN-05 | SSRF (URL utilisateur non contrôlée) | `app/__init__.py`, route `/api/preview` | A10 SSRF | Semgrep | ☐ | ☐ |
| VULN-06 | Dépendances avec CVE connues | `requirements.txt` | A06 Vulnerable Components | Trivy, Dependency-Check | ☐ | ☐ |
| VULN-07 | Clé secrète par défaut codée en dur | `app/__init__.py`, `create_app` | A07 Auth Failures | Bandit, Semgrep | ☐ | ☐ |
| VULN-08 | En-têtes de sécurité absents (CSP, X-Frame-Options) | Réponses HTTP | A05 Security Misconfiguration | ZAP | ☐ | ☐ |
