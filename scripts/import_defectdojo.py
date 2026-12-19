"""Importe les rapports du pipeline dans DefectDojo (centralisation des vulnerabilites).

1. Telechargez les artefacts d'une execution du pipeline (page de l'execution GitHub Actions,
   section « Artifacts ») et decompressez-les dans un dossier, par exemple ./rapports
2. Lancez :
     python3 scripts/import_defectdojo.py ./rapports --engagement "Avant corrections"
   Le mot de passe est demande sans affichage (ou lu dans la variable DD_MOT_DE_PASSE) :
   il n'apparait ni dans l'historique du shell ni dans la liste des processus.

Chaque rapport cree un « test » dans l'engagement indique (par defaut, celui du jour).
DefectDojo deduplique les vulnerabilites d'un import a l'autre.
"""

import argparse
import getpass
import json
import mimetypes
import os
import pathlib
import sys
import urllib.request
import uuid
import xml.etree.ElementTree as ET  # nosec B405 - ecriture seulement, aucun XML lu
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


def zap_json_vers_xml(dossier):
    """Cree zap-rapport.xml a partir de zap-rapport.json s'il manque (anciennes executions).

    Le rapport JSON « traditionnel » de ZAP a la meme structure que le rapport XML
    attendu par l'analyseur « ZAP Scan » de DefectDojo.
    """
    for source in sorted(dossier.rglob("zap-rapport.json")):
        cible = source.with_suffix(".xml")
        if cible.exists():
            continue
        donnees = json.loads(source.read_text(encoding="utf-8"))
        racine = ET.Element(
            "OWASPZAPReport",
            programName="ZAP",
            version=str(donnees.get("@version", "")),
            generated=str(donnees.get("@generated", "")),
        )
        for site in donnees.get("site", []):
            noeud_site = ET.SubElement(
                racine,
                "site",
                {cle[1:]: str(val) for cle, val in site.items() if cle.startswith("@")},
            )
            alertes = ET.SubElement(noeud_site, "alerts")
            for alerte in site.get("alerts", []):
                item = ET.SubElement(alertes, "alertitem")
                for cle, val in alerte.items():
                    if cle == "instances":
                        instances = ET.SubElement(item, "instances")
                        for inst in val:
                            noeud = ET.SubElement(instances, "instance")
                            for k, v in inst.items():
                                ET.SubElement(noeud, k).text = str(v)
                    else:
                        ET.SubElement(item, cle).text = str(val)
        ET.ElementTree(racine).write(cible, encoding="utf-8", xml_declaration=True)
        print(f"Converti : {source} -> {cible}")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("dossier", type=pathlib.Path)
    parser.add_argument("--url", default="http://localhost:8080")
    parser.add_argument("--utilisateur", default="admin")
    parser.add_argument("--produit", default="SecuNotes")
    parser.add_argument(
        "--engagement",
        default=f"Pipeline CI/CD {date.today().isoformat()}",
        help="nom de l'engagement (ex. « Avant corrections », « Apres corrections »)",
    )
    args = parser.parse_args()

    mot_de_passe = os.environ.get("DD_MOT_DE_PASSE") or getpass.getpass(
        f"Mot de passe DefectDojo de {args.utilisateur} : "
    )
    jeton = requete(
        f"{args.url}/api/v2/api-token-auth/",
        {"username": args.utilisateur, "password": mot_de_passe},
    )["token"]

    zap_json_vers_xml(args.dossier)
    importes = 0
    for motif, type_scan in RAPPORTS:
        for fichier in sorted(args.dossier.rglob(motif)):
            champs = {
                "scan_type": type_scan,
                "product_type_name": "PFA DevSecOps",
                "product_name": args.produit,
                "engagement_name": args.engagement,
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
