#!/usr/bin/env bash
# Prepare un scan DAST authentifie : cree un compte de test, se connecte, ajoute une note,
# puis exporte le cookie de session pour que ZAP puisse explorer les pages protegees.
set -euo pipefail
BASE="${BASE:-http://127.0.0.1:8000}"
JAR="$(mktemp)"
MOT_DE_PASSE="$(openssl rand -hex 12)"

jeton() {
  curl -s -c "$JAR" -b "$JAR" "$BASE$1" \
    | sed -n 's/.*name="csrf_token" value="\([^"]*\)".*/\1/p' | head -n 1
}

curl -s -o /dev/null -c "$JAR" -b "$JAR" \
  --data-urlencode "csrf_token=$(jeton /register)" -d "username=zap" \
  --data-urlencode "password=$MOT_DE_PASSE" "$BASE/register"
curl -s -o /dev/null -c "$JAR" -b "$JAR" \
  --data-urlencode "csrf_token=$(jeton /login)" -d "username=zap" \
  --data-urlencode "password=$MOT_DE_PASSE" "$BASE/login"
curl -s -o /dev/null -c "$JAR" -b "$JAR" \
  --data-urlencode "csrf_token=$(jeton /)" -d "title=Note de test" \
  -d "content=Contenu de test" "$BASE/notes"

SESSION="$(awk '$6 == "session" { print $7 }' "$JAR" | tail -n 1)"
curl -sf -b "session=$SESSION" "$BASE/api/notes" | grep -q "Note de test"
echo "Session de test prete."
echo "::add-mask::$SESSION"
echo "ZAP_SESSION=$SESSION" >> "$GITHUB_ENV"
