# Guide d'exécution pas à pas

Ce guide part d'un ordinateur sans rien d'installé et aboutit à un dépôt GitHub contenant le code, les preuves et
le rapport. Durée totale : environ 45 minutes, dont 15 minutes d'exécution automatique.

---

## 1. Préparer le poste

| Poste | À installer |
|---|---|
| **Windows 10/11** | [Git for Windows](https://git-scm.com/download/win), [VirtualBox](https://www.virtualbox.org/wiki/Downloads), [Vagrant](https://developer.hashicorp.com/vagrant/install) |
| **macOS Intel** | Git (`xcode-select --install`), VirtualBox, Vagrant |
| **macOS Apple Silicon (M1–M4)** | Git, [VMware Fusion](https://www.vmware.com/products/desktop-hypervisor) (gratuit) + `vagrant plugin install vagrant-vmware-desktop`, ou Parallels |
| **Linux** | `git`, `virtualbox` ou `libvirt` (+ `vagrant plugin install vagrant-libvirt`, et `P12_BOX=generic/ubuntu2404`) |

> **Sans Vagrant** : créez une VM Ubuntu Server 24.04 (2 Go de RAM, 20 Go de disque) avec n'importe quel
> hyperviseur, installez `git`, clonez le dépôt et lancez `sudo ./projet12.sh all`.

## 2. Créer votre dépôt GitHub

1. Créez un compte sur <https://github.com> si nécessaire.
2. Créez un dépôt **public** vide (sans README) : par exemple `projet12-audit-aide-auditd-lynis`.
3. Sur votre poste, placez-vous dans le dossier du projet puis :

```bash
git init -b main
git add .
git commit -m "Projet 12 : mission d'audit AIDE, auditd, Lynis"
git remote add origin https://github.com/<votre-compte>/projet12-audit-aide-auditd-lynis.git
git push -u origin main
```

L'adresse `origin` est lue automatiquement par le générateur : la rubrique « Lien du dépôt GitHub du projet » du
rapport sera remplie sans intervention.

## 3. Lancer la mission

Renseignez d'abord votre nom dans `config/projet12.conf` (il apparaît dans la fiche du rapport) :

```bash
: "${AUDIT_AUTHOR:=Prénom NOM}"
```

Puis :

```bash
vagrant up
```

Vagrant télécharge l'image Ubuntu (≈ 1 Go la première fois), démarre la VM et exécute `./projet12.sh all`.
La progression s'affiche en direct : chaque point de contrôle est marqué ✔ (conforme), ▲ (attention) ou ✖ (non conforme).

Pour relancer plus tard :

```bash
vagrant ssh -c "cd /vagrant && sudo ./projet12.sh all"
```

Pour repartir d'un système **vierge** (recommandé avant le run définitif, afin que la mesure Lynis initiale
reflète un système qui n'a jamais été durci) :

```bash
vagrant destroy -f && vagrant up
```

## 4. Captures d'écran à intégrer au rapport

Le rapport généré contient déjà toutes les preuves textuelles. Les captures servent à montrer l'exécution réelle.
Toutes se font depuis `vagrant ssh` :

| # | Commande | Ce que la capture démontre |
|---|---|---|
| 1 | `sudo ./projet12.sh all` (fin de l'exécution) | Synthèse PASS / FAIL / WARN |
| 2 | `sudo aide --config /etc/aide/aide.conf --check` après `echo x \| sudo tee -a /opt/projet12/surveille/application.conf` | Test 34 en direct |
| 3 | `sudo ausearch -k identity -ts today -i \| tail -30` | Test 35 : événement avec `auid=vagrant` |
| 4 | `sudo aureport -k --summary -ts today` | Répartition des événements par clé |
| 5 | `sudo auditctl -l \| head -40` | Règles chargées |
| 6 | `sudo cat /var/log/audit/audit.log` en tant que `p12_auditeur` : `sudo runuser -u p12_auditeur -- cat /var/log/audit/audit.log` | C5 : accès refusé |
| 7 | `systemctl list-timers projet12-aide-check.timer` | Fréquence du contrôle |
| 8 | `sudo lsattr /var/lib/aide/projet12/` | Base immuable |
| 9 | `sudo ./projet12.sh verify-seal` | Intégrité des preuves |
| 10 | Rapport HTML ouvert dans le navigateur (section « Test 36 ») | Avant / après Lynis |

Rangez-les dans `docs/captures/` (par exemple `01-synthese.png`) et ajoutez-les au dépôt.

## 5. Publier les résultats

Depuis la VM, dans le dossier du projet :

```bash
sudo chown -R $USER: .                       # fichiers produits en root
python3 tools/publier_github.py "Résultats de la mission d'audit"
```

Le script demande votre nom d'utilisateur GitHub et un jeton d'accès (classic, permissions **`repo`** et
**`workflow`**) : avec la double authentification, le mot de passe du compte est refusé par git.
Il récupère d'abord les commits faits ailleurs (site GitHub, autre machine), puis pousse.

Vérifiez dans un navigateur que `rapport/RAPPORT_RESULTATS.md` s'affiche bien sur GitHub. Le fichier `.html`
s'ouvre en local ; pour le PDF : ouvrir le HTML → Imprimer → Enregistrer au format PDF.

## 6. Rédiger le rapport final

Le rapport généré est un **socle complet et chiffré**. Pour le rapport remis à l'enseignant :

1. Partez de `rapport/RAPPORT_RESULTATS.md` (ou du HTML imprimé en PDF).
2. Ajoutez votre nom, la date et vos captures d'écran.
3. Relisez la section « Vulnérabilités » : les constats marqués **À ANALYSER** attendent **votre** jugement.
4. Commentez les résultats avec vos mots : pourquoi l'indice a progressé, ce que montre la corrélation, quelles
   limites subsistent. C'est ce regard critique qui distingue un rapport d'audit d'une sortie d'outil.
5. Vérifiez la dernière rubrique : **« Lien du dépôt GitHub du projet »**.

---

## Dépannage

| Symptôme | Cause probable | Solution |
|---|---|---|
| `VT-x is disabled in the BIOS` | Virtualisation désactivée | Activer Intel VT-x / AMD-V dans le BIOS |
| Vagrant bloqué sur `Waiting for machine to boot` (Windows) | Hyper-V actif | `bcdedit /set hypervisorlaunchtype off` puis redémarrer |
| `/usr/bin/env: 'bash\r': No such file or directory` | Fins de ligne Windows | Déjà corrigé par le Vagrantfile ; sinon `git config --global core.autocrlf input` puis re-cloner |
| `Le run … est scellé (lecture seule)` | Une étape relancée sur un run terminé | `sudo ./projet12.sh all` démarre un nouveau run |
| `T35-IMP` en ▲ (auid non défini) | Lancement hors session SSH (CI, cron) | Lancer depuis `vagrant ssh` |
| `V3.6` horloge non synchronisée | Pas d'accès NTP | `sudo timedatectl set-ntp true` |
| `augenrules a signalé des erreurs` | Appel système absent (ARM) | Normal sur arm64 : les règles concernées sont ignorées (`-i`), les autres sont chargées |
| Règles auditd immuables, impossible de relancer | `AUDIT_IMMUTABLE=1` utilisé | Redémarrer la VM (`vagrant reload`) |
| Annuler toutes les modifications | — | `sudo ./projet12.sh rollback` |
