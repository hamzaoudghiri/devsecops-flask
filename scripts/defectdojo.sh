#!/usr/bin/env bash
# Installe et demarre DefectDojo en local (Docker Compose officiel du projet).
# Usage : bash scripts/defectdojo.sh demarrer | arreter | mot-de-passe
# Attention : DefectDojo utilise environ 3 Go de RAM. Arretez le cluster k3d avant si besoin.
set -euo pipefail
DOSSIER="${HOME}/defectdojo"
VERSION="${DEFECTDOJO_VERSION:-master}"

case "${1:-demarrer}" in
  demarrer)
    if [ ! -d "$DOSSIER" ]; then
      git clone --depth 1 --branch "$VERSION" https://github.com/DefectDojo/django-DefectDojo "$DOSSIER"
    fi
    cd "$DOSSIER"
    docker compose up -d
    echo "DefectDojo demarre. Premiere installation : 3 a 5 minutes."
    echo "Interface : http://localhost:8080  (utilisateur : admin)"
    echo "Mot de passe : bash scripts/defectdojo.sh mot-de-passe"
    ;;
  mot-de-passe)
    cd "$DOSSIER"
    docker compose logs initializer 2>/dev/null | grep -i "Admin password" | tail -n 1
    ;;
  arreter)
    cd "$DOSSIER" && docker compose down
    ;;
  *)
    echo "Usage : $0 demarrer|arreter|mot-de-passe" >&2
    exit 1
    ;;
esac
