#!/usr/bin/env python3
"""
Publie le projet sur GitHub en une commande.

    python3 tools/publier_github.py ["message de commit"]

Le script demande :
  - votre nom d'utilisateur GitHub
  - un jeton d'accès personnel (Personal Access Token)
Avec la 2FA activée, GitHub REFUSE le mot de passe du compte pour git :
le jeton le remplace. Il n'est ni affiché, ni enregistré sur le disque.

Ce que fait le script :
  1. crée le dépôt sur GitHub (public par défaut) s'il n'existe pas ;
  2. initialise git, fait un commit de tout le projet ;
  3. pousse sur la branche main ;
  4. configure « origin » SANS le jeton (le rapport y lit le lien GitHub).
Relancer le script plus tard pousse simplement les nouveaux fichiers
(rapport/, evidence/, captures…).
"""
import base64
import getpass
import json
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

REPO_NAME = "projet12-audit-aide-auditd-lynis"
DESCRIPTION = "Projet 12 - Audit d'integrite et de tracabilite Linux avec AIDE, auditd et Lynis"
PRIVATE = False  # mettre True pour un dépôt privé (l'enseignant devra alors être invité)

def _project_root():
    for d in [Path(__file__).resolve().parent, *Path(__file__).resolve().parents]:
        if (d / "projet12.sh").exists():
            return d
    return Path.cwd()


ROOT = _project_root()
API = "https://api.github.com"


def api(method, path, token, payload=None):
    req = urllib.request.Request(
        API + path,
        method=method,
        data=json.dumps(payload).encode() if payload is not None else None,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "projet12-publier",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        body = e.read().decode(errors="replace")
        try:
            return e.code, json.loads(body)
        except json.JSONDecodeError:
            return e.code, {"message": body}


def git(*args, check=True, quiet=False, extra_config=()):
    cmd = ["git"]
    for c in extra_config:
        cmd += ["-c", c]
    cmd += list(args)
    res = subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True)
    if check and res.returncode != 0:
        # Ne jamais afficher la ligne de commande : elle peut contenir le jeton
        print(f"\n✖ git {args[0]} a échoué :\n{res.stderr.strip()}")
        sys.exit(1)
    if not quiet and res.stdout.strip():
        print(res.stdout.strip())
    return res


def main():
    if shutil.which("git") is None:
        sys.exit("✖ git n'est pas installé : sudo apt install -y git")
    if not (ROOT / "projet12.sh").exists():
        sys.exit("✖ Projet introuvable : lancez ce script depuis le dossier du projet.")

    print("=== Publication du Projet 12 sur GitHub ===\n")
    user = input("Nom d'utilisateur GitHub : ").strip()
    token = getpass.getpass("Jeton d'accès (ghp_… — la saisie est masquée) : ").strip()
    if not user or not token:
        sys.exit("✖ Nom d'utilisateur et jeton requis.")

    # 1) Vérifier le jeton
    status, me = api("GET", "/user", token)
    if status == 401:
        sys.exit("✖ Jeton refusé. Avec la 2FA, le mot de passe ne fonctionne pas : créez un jeton "
                 "(voir l'en-tête de ce script).")
    if status != 200:
        sys.exit(f"✖ Erreur GitHub {status} : {me.get('message')}")
    if me["login"].lower() != user.lower():
        print(f"▲ Le jeton appartient à « {me['login'] } » : ce compte sera utilisé.")
        user = me["login"]
    print(f"✔ Connecté en tant que {user}")

    # 2) Créer le dépôt (ou réutiliser l'existant)
    status, repo = api("POST", "/user/repos", token, {
        "name": REPO_NAME, "description": DESCRIPTION, "private": PRIVATE, "has_wiki": False,
    })
    if status == 201:
        print(f"✔ Dépôt créé : {repo['html_url']}")
    elif status == 422:
        status, repo = api("GET", f"/repos/{user}/{REPO_NAME}", token)
        if status != 200:
            sys.exit(f"✖ Le dépôt existe mais est inaccessible ({status}).")
        print(f"✔ Dépôt existant réutilisé : {repo['html_url']}")
    elif status == 403:
        sys.exit("✖ Le jeton n'a pas le droit de créer un dépôt : cochez la permission « repo ».")
    else:
        sys.exit(f"✖ Création impossible ({status}) : {repo.get('message')}")
    clean_url = f"https://github.com/{user}/{REPO_NAME}.git"

    # 3) Dépôt local
    if not (ROOT / ".git").exists():
        git("init", "-q")
    git("checkout", "-q", "-B", "main")
    if not git("config", "user.name", check=False, quiet=True).stdout.strip():
        git("config", "user.name", me.get("name") or user)
    if not git("config", "user.email", check=False, quiet=True).stdout.strip():
        git("config", "user.email", f"{me['id']}+{user}@users.noreply.github.com")
    git("remote", "remove", "origin", check=False, quiet=True)
    git("remote", "add", "origin", clean_url)

    # Fichiers produits en root par « sudo ./projet12.sh » : git doit pouvoir les lire
    unreadable = [p for p in ROOT.rglob("*") if p.is_file() and ".git" not in p.parts
                  and not p.stat().st_mode & 0o444]
    if unreadable:
        print(f"▲ {len(unreadable)} fichier(s) illisibles : lancez « sudo chown -R $USER: . » puis relancez.")

    message = sys.argv[1] if len(sys.argv) > 1 else "Projet 12 : mission d'audit AIDE, auditd, Lynis"
    git("add", "-A")
    if git("diff", "--cached", "--quiet", check=False, quiet=True).returncode != 0:
        git("commit", "-q", "-m", message)
        print("✔ Commit créé")
    else:
        print("• Aucune modification à valider")

    # 4) Récupérer les commits faits ailleurs (site GitHub, autre machine), puis
    #    pousser. Le jeton passe par un en-tête HTTP éphémère, jamais dans .git/config.
    basic = base64.b64encode(f"{user}:{token}".encode()).decode()
    auth = [f"http.https://github.com/.extraheader=AUTHORIZATION: basic {basic}", "credential.helper="]
    pull = git("pull", "--rebase", "--autostash", "origin", "main", check=False, quiet=True, extra_config=auth)
    if pull.returncode != 0 and "couldn't find remote ref" not in pull.stderr:
        git("rebase", "--abort", check=False, quiet=True)
        print("✖ Vos modifications locales sont en conflit avec celles du dépôt GitHub :\n" + pull.stderr.strip())
        sys.exit(1)
    git("push", "-u", "origin", "main", extra_config=auth, quiet=True)
    print(f"\n✔ Projet publié : https://github.com/{user}/{REPO_NAME}")
    print("  Lien à mettre dans le rapport : ce même lien (« sudo ./projet12.sh report » le reprend "
          "automatiquement depuis origin).")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("\nAnnulé.")
