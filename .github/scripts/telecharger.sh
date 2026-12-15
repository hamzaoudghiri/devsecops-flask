#!/usr/bin/env bash
# Telecharge un binaire publie sur GitHub et verifie son empreinte SHA-256
# avec le fichier de sommes de controle publie par le projet (chaine d'approvisionnement).
# Usage : telecharger.sh <url_de_base> <fichier> <fichier_de_sommes>
set -euo pipefail
base="$1"; fichier="$2"; sommes="$3"
curl -sSfL -o "$fichier" "$base/$fichier"
curl -sSfL -o "$sommes" "$base/$sommes"
grep -E "[[:space:]]\*?${fichier}\$" "$sommes" | sed 's/\*//' | sha256sum -c -
