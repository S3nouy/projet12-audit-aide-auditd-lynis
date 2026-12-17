#!/usr/bin/env python3
"""
Récupère rapport/ et evidence/ depuis la VM auditée, servis par
« python3 -m http.server », puis vérifie l'intégrité des preuves.

    python3 tools/recuperer_resultats.py [http://IP:PORT]

À lancer dans le dossier du projet sur la machine de destination (Kali).
Par défaut : http://192.168.1.21:8080
"""
import hashlib
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://192.168.1.21:8080").rstrip("/") + "/"
FOLDERS = ["rapport/", "evidence/", "docs/captures/"]
DEST = Path.cwd()
HREF = re.compile(r'href="([^"]+)"')


def get(url):
    with urllib.request.urlopen(url, timeout=30) as r:
        return r.read()


def crawl(rel, stats):
    """Télécharge récursivement le dossier « rel » (chemin relatif, finit par /)."""
    try:
        page = get(BASE + rel).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return False
        raise
    for href in HREF.findall(page):
        if href.startswith(("?", "/", "http", "../")) or href in ("./",):
            continue
        name = urllib.parse.unquote(href)
        if href.endswith("/"):
            crawl(rel + href, stats)
        else:
            local = DEST / urllib.parse.unquote(rel) / name
            local.parent.mkdir(parents=True, exist_ok=True)
            local.write_bytes(get(BASE + rel + href))
            stats["files"] += 1
            stats["bytes"] += local.stat().st_size
            print(f"  ↓ {local.relative_to(DEST)}")
    return True


def verify_evidence():
    ok_all = True
    for manifest in sorted((DEST / "evidence").glob("*/MANIFEST.sha256")):
        run = manifest.parent
        bad = []
        for line in manifest.read_text().splitlines():
            if not line.strip():
                continue
            digest, path = line.split(maxsplit=1)
            path = path[1:] if path.startswith("*") else path
            f = run / (path[2:] if path.startswith("./") else path)
            if not f.exists() or hashlib.sha256(f.read_bytes()).hexdigest() != digest:
                bad.append(path)
        if bad:
            ok_all = False
            print(f"  ✖ {run.name} : {len(bad)} fichier(s) non conformes au manifeste (ex. {bad[0]})")
        else:
            n = len(manifest.read_text().splitlines())
            print(f"  ✔ {run.name} : {n} preuves conformes au manifeste SHA-256")
    return ok_all


def main():
    if not (DEST / "projet12.sh").exists():
        print("▲ Ce dossier ne contient pas projet12.sh : les fichiers seront téléchargés ici quand même.")
    print(f"Source : {BASE}\nDestination : {DEST}\n")
    try:
        get(BASE)
    except Exception as e:  # noqa: BLE001
        sys.exit(f"✖ VM injoignable ({e}). Vérifiez l'IP, le port, « sudo ufw disable » et le serveur http.")

    stats = {"files": 0, "bytes": 0}
    for folder in FOLDERS:
        print(f"• {folder}")
        if not crawl(folder, stats):
            print("  (absent sur la VM)")
    print(f"\n✔ {stats['files']} fichier(s), {stats['bytes'] / 1024:.0f} Ko téléchargés\n")

    print("Vérification de l'intégrité des preuves :")
    ok = verify_evidence()
    if not (DEST / "rapport" / "RAPPORT_RESULTATS.md").exists():
        print("✖ rapport/RAPPORT_RESULTATS.md manquant")
        ok = False
    print("\nÉtape suivante :" if ok else "\n▲ Corrigez les erreurs ci-dessus avant de publier.")
    if ok:
        print('  python3 tools/publier_github.py "Résultats de la mission d\'audit (v1.2)"')
        print("  (puis, dans la VM : Ctrl+C sur le serveur http, et « sudo ufw enable » si souhaité)")


if __name__ == "__main__":
    main()
