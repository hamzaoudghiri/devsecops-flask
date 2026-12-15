#!/usr/bin/env bash
# Scenario de demonstration pour la soutenance :
#   1. « injecter »  : cree une branche qui reintroduit une injection SQL et la pousse
#                     -> ouvrir la PR : le pipeline est BLOQUE (SAST + tests de non-regression)
#   2. « corriger »  : annule la faille sur la meme branche et pousse
#                     -> le pipeline repasse au VERT, la PR peut etre fusionnee
#   3. « nettoyer »  : supprime la branche de demonstration
set -euo pipefail
cd "$(dirname "$0")/.."
BRANCHE="demo/faille-injection-sql"

case "${1:-}" in
  injecter)
    git checkout main && git pull --ff-only
    git checkout -b "$BRANCHE"
    python3 - <<'PY'
import pathlib
p = pathlib.Path("app/__init__.py")
s = p.read_text()
debut = s.index("        # Correctif VULN-01")
fin = s.index("        return render_template(\"index.html\", notes=rows, query=q)")
faille = '''        # DEMO : requete construite par concatenation (injection SQL)
        sql = (
            "SELECT id, user_id, title, content FROM notes "
            f"WHERE user_id = {uid} AND title LIKE '%{q}%'"
        )
        with engine.connect() as conn:
            rows = conn.execute(text(sql)).all()
'''
s = s[:debut] + faille + s[fin:]
s = s.replace("    select,\n)", "    select,\n    text,\n)")
p.write_text(s)
PY
    git commit -am "feat: recherche plus rapide (DEMO : contient une injection SQL)"
    git push -u origin "$BRANCHE"
    echo
    echo "Ouvrez la PR : https://github.com/hamzaoudghiri/devsecops-flask/compare/main...${BRANCHE}"
    ;;
  corriger)
    git checkout "$BRANCHE"
    git revert --no-edit HEAD
    git push
    echo "Correction poussee : le pipeline de la PR doit repasser au vert."
    ;;
  nettoyer)
    git checkout main
    git branch -D "$BRANCHE" 2>/dev/null || true
    git push origin --delete "$BRANCHE" 2>/dev/null || true
    ;;
  *)
    echo "Usage : $0 injecter|corriger|nettoyer" >&2
    exit 1
    ;;
esac
