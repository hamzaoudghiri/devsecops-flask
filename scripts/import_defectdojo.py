"""Importe les rapports du pipeline dans DefectDojo (centralisation des vulnerabilites).

1. Telechargez les artefacts d'une execution du pipeline (page de l'execution GitHub Actions,
   section « Artifacts ») et decompressez-les dans un dossier, par exemple ./rapports
2. Lancez :
     python3 scripts/import_defectdojo.py ./rapports --utilisateur admin --mot-de-passe '...'

Chaque rapport cree un « test » dans l'engagement du jour du produit SecuNotes.
DefectDojo deduplique les vulnerabilites d'un import a l'autre.
"""

import argparse
import json
import mimetypes
import pathlib
import sys
import urllib.request
import uuid
from datetime import date

# (motif de fichier, type de scan DefectDojo)
RAPPORTS = [
    ("gitleaks.sarif", "SARIF"),
    ("semgrep.sarif", "SARIF"),
    ("bandit.sarif", "SARIF"),
    ("trivy-fs.sarif", "SARIF"),
    ("trivy-image.sarif", "SARIF"),
    ("results_sarif.sarif", "SARIF"),  # Checkov
    ("zap-rapport.xml", "ZAP Scan"),
]


def requete(url, donnees=None, jeton=None, fichier=None, champs=None):
    entetes = {"Accept": "application/json"}
    if jeton:
        entetes["Authorization"] = f"Token {jeton}"
    corps = None
    if fichier is not None:
        limite = uuid.uuid4().hex
        entetes["Content-Type"] = f"multipart/form-data; boundary={limite}"
        parties = []
        for cle, valeur in champs.items():
            parties.append(
                f'--{limite}\r\nContent-Disposition: form-data; name="{cle}"\r\n\r\n{valeur}\r\n'.encode()
            )
        type_mime = mimetypes.guess_type(fichier.name)[0] or "application/octet-stream"
        parties.append(
            (
                f'--{limite}\r\nContent-Disposition: form-data; name="file"; '
                f'filename="{fichier.name}"\r\nContent-Type: {type_mime}\r\n\r\n'
            ).encode()
            + fichier.read_bytes()
            + b"\r\n"
        )
        parties.append(f"--{limite}--\r\n".encode())
        corps = b"".join(parties)
    elif donnees is not None:
        entetes["Content-Type"] = "application/json"
        corps = json.dumps(donnees).encode()
    req = urllib.request.Request(url, data=corps, headers=entetes, method="POST")
    with urllib.request.urlopen(req, timeout=120) as resp:  # nosec B310 - URL fournie par l'utilisateur (DefectDojo local)
        return json.load(resp)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("dossier", type=pathlib.Path)
    parser.add_argument("--url", default="http://localhost:8080")
    parser.add_argument("--utilisateur", default="admin")
    parser.add_argument("--mot-de-passe", required=True)
    parser.add_argument("--produit", default="SecuNotes")
    args = parser.parse_args()

    jeton = requete(
        f"{args.url}/api/v2/api-token-auth/",
        {"username": args.utilisateur, "password": args.mot_de_passe},
    )["token"]

    importes = 0
    for motif, type_scan in RAPPORTS:
        for fichier in sorted(args.dossier.rglob(motif)):
            champs = {
                "scan_type": type_scan,
                "product_type_name": "PFA DevSecOps",
                "product_name": args.produit,
                "engagement_name": f"Pipeline CI/CD {date.today().isoformat()}",
                "test_title": fichier.stem,
                "auto_create_context": "true",
                "active": "true",
                "verified": "false",
                "close_old_findings": "false",
                "minimum_severity": "Info",
            }
            resultat = requete(
                f"{args.url}/api/v2/import-scan/", jeton=jeton, fichier=fichier, champs=champs
            )
            nb = resultat.get("statistics", {}).get("after", {}).get("total", {}).get("total", "?")
            print(f"Importe : {fichier} ({type_scan}) -> {nb} vulnerabilite(s) actives")
            importes += 1

    if not importes:
        print(f"Aucun rapport trouve dans {args.dossier}", file=sys.stderr)
        return 1
    print(f"\n{importes} rapport(s) importe(s). Tableau de bord : {args.url}/dashboard")
    return 0


if __name__ == "__main__":
    sys.exit(main())
