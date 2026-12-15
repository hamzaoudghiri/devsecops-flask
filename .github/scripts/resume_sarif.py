"""Affiche un resume Markdown d'un ou plusieurs rapports SARIF.

Utilise dans le pipeline pour ecrire le resume visible sur la page de l'execution
(GITHUB_STEP_SUMMARY) et pour compter les vulnerabilites (metriques DevSecOps).
"""

import json
import sys
from collections import Counter


def niveau(result, rules):
    """Renvoie la severite d'un resultat (CVSS si disponible, sinon niveau SARIF)."""
    rule = rules.get(result.get("ruleId"), {})
    props = rule.get("properties", {})
    score = props.get("security-severity")
    if score is not None:
        score = float(score)
        if score >= 9:
            return "critique"
        if score >= 7:
            return "haute"
        if score >= 4:
            return "moyenne"
        return "basse"
    return {"error": "haute", "warning": "moyenne", "note": "basse"}.get(
        result.get("level", "warning"), "moyenne"
    )


def main(paths):
    for path in paths:
        with open(path, encoding="utf-8") as f:
            sarif = json.load(f)
        for run in sarif.get("runs", []):
            outil = run["tool"]["driver"]["name"]
            rules = {r["id"]: r for r in run["tool"]["driver"].get("rules", [])}
            results = run.get("results", [])
            compte = Counter(niveau(r, rules) for r in results)
            print(f"### {outil} : {len(results)} resultat(s)\n")
            print("| Severite | Nombre |\n|---|---|")
            for sev in ("critique", "haute", "moyenne", "basse"):
                print(f"| {sev} | {compte.get(sev, 0)} |")
            print()
            if results:
                print("| Regle | Fichier | Ligne | Severite |\n|---|---|---|---|")
                for r in results[:50]:
                    loc = r["locations"][0]["physicalLocation"]
                    print(
                        f"| `{r['ruleId'].split('.')[-1]}` "
                        f"| {loc['artifactLocation']['uri']} "
                        f"| {loc.get('region', {}).get('startLine', '-')} "
                        f"| {niveau(r, rules)} |"
                    )
                print()


if __name__ == "__main__":
    main(sys.argv[1:])
