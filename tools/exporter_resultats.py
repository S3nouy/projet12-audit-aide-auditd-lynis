#!/usr/bin/env python3
"""
Exporte le rapport et les preuves vers un hébergement TEMPORAIRE, pour les
récupérer sur une autre machine (ex. Kali) quand la VM auditée n'est plus
joignable (SSH durci, pare-feu actif).

    python3 tools/exporter_resultats.py

1. crée une archive rapport/ + evidence/ (+ docs/captures/ si présent) ;
2. l'envoie sur litterbox.catbox.moe (supprimée automatiquement après 24 h),
   ou sur tmpfiles.org en secours ;
3. affiche un lien COURT à recopier, l'empreinte SHA-256 et les commandes à
   taper sur l'autre machine.

Aucun compte ni mot de passe. Le lien est public pendant 24 h : ne rien
exporter d'autre que les livrables (qui seront de toute façon publiés sur GitHub).
"""
import hashlib
import json
import sys
import tarfile
import time
import urllib.request
import uuid
from pathlib import Path


def project_root():
    for d in [Path(__file__).resolve().parent, *Path(__file__).resolve().parents, Path.cwd()]:
        if (d / "projet12.sh").exists():
            return d
    sys.exit("✖ Projet introuvable : lancez ce script depuis le dossier du projet.")


def multipart(fields, file_field, path):
    boundary = uuid.uuid4().hex
    parts = []
    for k, v in fields.items():
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode())
    parts.append((f'--{boundary}\r\nContent-Disposition: form-data; name="{file_field}"; '
                  f'filename="{path.name}"\r\nContent-Type: application/gzip\r\n\r\n').encode())
    parts.append(path.read_bytes())
    parts.append(f"\r\n--{boundary}--\r\n".encode())
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


def post(url, fields, file_field, path):
    body, ctype = multipart(fields, file_field, path)
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Content-Type": ctype, "User-Agent": "projet12-export"})
    with urllib.request.urlopen(req, timeout=180) as r:
        return r.read().decode().strip()


def upload_litterbox(path):
    url = post("https://litterbox.catbox.moe/resources/internals/api.php",
               {"reqtype": "fileupload", "time": "24h"}, "fileToUpload", path)
    if not url.startswith("https://"):
        raise RuntimeError(url[:200])
    return url


def upload_tmpfiles(path):
    data = json.loads(post("https://tmpfiles.org/api/v1/upload", {}, "file", path))
    url = data["data"]["url"]                       # page de présentation
    return url.replace("tmpfiles.org/", "tmpfiles.org/dl/", 1)   # lien de téléchargement direct


def main():
    root = project_root()
    items = [p for p in ("rapport", "evidence", "docs/captures") if (root / p).exists()]
    if not (root / "rapport" / "RAPPORT_RESULTATS.md").exists():
        sys.exit("✖ Pas de rapport : lancez d'abord « sudo ./projet12.sh all ».")

    archive = Path("/tmp") / f"p12-{time.strftime('%m%d-%H%M')}.tar.gz"
    print(f"• Archive de : {', '.join(items)}")
    try:
        with tarfile.open(archive, "w:gz") as tar:
            for it in items:
                tar.add(root / it, arcname=it)
    except PermissionError as e:
        sys.exit(f"✖ Fichier illisible ({e.filename}) : lancez « sudo chown -R $USER: . » puis relancez.")
    size = archive.stat().st_size
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    print(f"✔ {archive.name} — {size / 1024:.0f} Ko")

    url = None
    for name, fn in (("litterbox.catbox.moe", upload_litterbox), ("tmpfiles.org", upload_tmpfiles)):
        try:
            print(f"• Envoi vers {name}…")
            url = fn(archive)
            break
        except Exception as e:  # noqa: BLE001 — on tente l'hébergeur suivant
            print(f"  ▲ échec : {e}")
    if not url:
        sys.exit("✖ Aucun hébergeur joignable (accès Internet sortant ?).")

    line = "═" * (len(url) + 4)
    print(f"\n  {line}\n  ║ {url} ║\n  {line}")
    print(f"\n  SHA-256 : {digest}")
    print("  Valable 24 h.\n")
    print("  Sur l'autre machine, dans le dossier du projet :")
    print(f"    wget -O p12.tar.gz {url}")
    print("    sha256sum p12.tar.gz            # doit afficher l'empreinte ci-dessus")
    print("    tar xzf p12.tar.gz")
    print('    python3 tools/publier_github.py "Résultats de la mission d\'audit"')


if __name__ == "__main__":
    main()
