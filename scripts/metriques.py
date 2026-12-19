"""Calcule les metriques DevSecOps du depot a partir de l'API GitHub.

Metriques produites :
  - pipeline : duree moyenne, mediane et taux de reussite des executions du workflow CI
  - vulnerabilites ouvertes par severite et par outil (onglet Code scanning)
  - temps moyen de correction (MTTR) par severite, pour les alertes corrigees
  - taux de faux positifs (alertes ecartees comme faux positifs / alertes traitees)

Usage :
  GITHUB_TOKEN=... GITHUB_REPOSITORY=proprietaire/depot python3 scripts/metriques.py
Le resultat est ecrit en Markdown sur la sortie standard et en JSON dans metriques.json.
"""

import json
import os
import statistics
import sys
import urllib.error
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime

API = os.environ.get("GITHUB_API_URL", "https://api.github.com")
DEPOT = os.environ["GITHUB_REPOSITORY"]
JETON = os.environ["GITHUB_TOKEN"]
SEVERITES = ("critical", "high", "medium", "low", "warning", "note", "error")


def appel(chemin):
    """Requete GET paginee sur l'API GitHub, renvoie la liste complete des elements."""
    elements, page = [], 1
    while True:
        sep = "&" if "?" in chemin else "?"
        req = urllib.request.Request(
            f"{API}/repos/{DEPOT}/{chemin}{sep}per_page=100&page={page}",
            headers={
                "Authorization": f"Bearer {JETON}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        with urllib.request.urlopen(req, timeout=30) as resp:  # nosec B310 - URL fixe de l'API GitHub
            donnees = json.load(resp)
        lot = donnees.get("workflow_runs", donnees) if isinstance(donnees, dict) else donnees
        elements.extend(lot)
        if len(lot) < 100 or page >= 10:
            return elements
        page += 1


def date(texte):
    return datetime.fromisoformat(texte)


def metriques_pipeline():
    executions = [
        r
        for r in appel("actions/workflows/ci.yml/runs?status=completed")
        if r["conclusion"] in ("success", "failure")
    ][:50]
    durees = [
        (date(r["updated_at"]) - date(r["run_started_at"])).total_seconds()
        for r in executions
    ]
    reussites = sum(r["conclusion"] == "success" for r in executions)
    return {
        "executions_analysees": len(executions),
        "duree_moyenne_s": round(statistics.mean(durees)) if durees else None,
        "duree_mediane_s": round(statistics.median(durees)) if durees else None,
        "taux_reussite_pct": round(100 * reussites / len(executions)) if executions else None,
    }


def severite(alerte):
    regle = alerte["rule"]
    return regle.get("security_severity_level") or regle.get("severity") or "inconnue"


def metriques_alertes():
    try:
        alertes = appel("code-scanning/alerts")
    except urllib.error.HTTPError as err:
        return {"erreur": f"API code scanning indisponible ({err.code})"}

    ouvertes = [a for a in alertes if a["state"] == "open"]
    corrigees = [a for a in alertes if a["state"] == "fixed" and a.get("fixed_at")]
    ecartees = [a for a in alertes if a["state"] == "dismissed"]

    delais = defaultdict(list)
    for a in corrigees:
        heures = (date(a["fixed_at"]) - date(a["created_at"])).total_seconds() / 3600
        delais[severite(a)].append(heures)

    faux_positifs = sum(a.get("dismissed_reason") == "false positive" for a in ecartees)
    traitees = len(corrigees) + len(ecartees)
    return {
        "total": len(alertes),
        "ouvertes_par_severite": dict(Counter(severite(a) for a in ouvertes)),
        "ouvertes_par_outil": dict(Counter(a["tool"]["name"] for a in ouvertes)),
        "corrigees": len(corrigees),
        "ecartees": len(ecartees),
        "mttr_heures_par_severite": {
            s: round(statistics.mean(v), 1) for s, v in sorted(delais.items())
        },
        "taux_faux_positifs_pct": round(100 * faux_positifs / traitees) if traitees else 0,
    }


def afficher(m):
    p, a = m["pipeline"], m["vulnerabilites"]
    print("## Metriques DevSecOps\n")
    print(f"_Calculees le {m['date']} pour {DEPOT}_\n")
    print("### Pipeline\n")
    print("| Indicateur | Valeur |\n|---|---|")
    print(f"| Executions analysees | {p['executions_analysees']} |")
    print(f"| Duree moyenne | {p['duree_moyenne_s']} s |")
    print(f"| Duree mediane | {p['duree_mediane_s']} s |")
    print(f"| Taux de reussite | {p['taux_reussite_pct']} % |")
    print("| Duree de reference (avant DevSecOps) | 56 s |\n")
    print("### Vulnerabilites\n")
    if "erreur" in a:
        print(a["erreur"])
        return
    print(f"- Alertes au total : **{a['total']}**, corrigees : **{a['corrigees']}**, "
          f"ecartees : **{a['ecartees']}**")
    print(f"- Taux de faux positifs : **{a['taux_faux_positifs_pct']} %**\n")
    print("| Severite | Ouvertes | MTTR (heures) |\n|---|---|---|")
    sevs = set(a["ouvertes_par_severite"]) | set(a["mttr_heures_par_severite"])
    for s in [x for x in SEVERITES if x in sevs] + sorted(sevs - set(SEVERITES)):
        print(f"| {s} | {a['ouvertes_par_severite'].get(s, 0)} "
              f"| {a['mttr_heures_par_severite'].get(s, '-')} |")
    if a["ouvertes_par_outil"]:
        print("\n| Outil | Alertes ouvertes |\n|---|---|")
        for outil, n in sorted(a["ouvertes_par_outil"].items()):
            print(f"| {outil} | {n} |")


def main():
    m = {
        "date": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "pipeline": metriques_pipeline(),
        "vulnerabilites": metriques_alertes(),
    }
    with open("metriques.json", "w", encoding="utf-8") as f:
        json.dump(m, f, ensure_ascii=False, indent=2)
    afficher(m)
    return 0


if __name__ == "__main__":
    sys.exit(main())
