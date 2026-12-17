# Projet 12 — Audit d'intégrité et de traçabilité Linux avec AIDE, auditd et Lynis

> **Module : Audit de sécurité** — Évaluer la capacité d'un système Linux à **détecter les modifications non
> autorisées**, à **tracer les événements sensibles** et à **révéler les faiblesses de configuration**.

Ce dépôt n'est pas une suite de commandes à recopier : c'est une **mission d'audit exécutable de bout en bout**.
Une seule commande déploie AIDE et auditd, exécute les tests d'audit 34, 35 et 36, simule un incident,
applique des remédiations, vérifie les 5 contrôles du sujet, **scelle les preuves** et **génère le rapport**.

```bash
sudo ./projet12.sh all        # ≈ 10 à 15 min sur une VM Ubuntu 24.04
```

---

## Résultats de la mission

Run de référence `20261217-174343-ssh01` — Ubuntu 26.04.1 LTS (noyau 7.0, VMware) — **68 PASS · 0 FAIL · 1 WARN**.

| Test / contrôle | Résultat |
|---|---|
| **Test 34** — détection AIDE | 6/6 modifications détectées en 2 s, dont la modification furtive ; falsification de la base AIDE détectée (S7) |
| **Test 35** — traçabilité auditd | 7/7 actions tracées ; actions root imputées à l'utilisateur d'origine `ser` à travers `sudo` |
| **Corrélation** AIDE ↔ auditd | 6/6 fichiers critiques de l'incident simulé détectés **et** attribués |
| **Test 36** — Lynis | indice de durcissement **59 → 77 (+18)**, 13 remédiations, 0 échec |
| **C5** — preuves | 10/10 tentatives d'altération refusées, 17 tracées ; 91 preuves scellées (SHA-256 + immuabilité) |
| Seul point d'attention | `audit=1` absent de la ligne de commande du noyau (recommandation du rapport) |

📄 Rapport : [`rapport/RAPPORT_RESULTATS.md`](rapport/RAPPORT_RESULTATS.md) · 🔒 Preuves : [`evidence/20261217-174343-ssh01/`](evidence/20261217-174343-ssh01/) · 🖼️ Captures : [`docs/captures/`](docs/captures/)

---

## Sommaire

- [Ce que démontre le projet](#ce-que-démontre-le-projet)
- [Démarrage rapide](#démarrage-rapide)
- [Déroulé de la mission](#déroulé-de-la-mission)
- [Correspondance avec le sujet](#correspondance-avec-le-sujet)
- [Livrables produits](#livrables-produits)
- [Structure du dépôt](#structure-du-dépôt)
- [Sécurité et réversibilité](#sécurité-et-réversibilité)
- [Documentation](#documentation)

---

## Ce que démontre le projet

| Capacité | Démonstration | Test |
|---|---|---|
| **Détecter** une altération | 6 modifications contrôlées, dont une **modification furtive** (taille et date de modification identiques) détectée uniquement par l'empreinte SHA-512 et le ctime | 34 |
| **Protéger la référence** | La base AIDE est scellée (SHA-512) ; un attaquant qui la falsifie pour masquer ses traces **déclenche une alerte** au lieu d'un faux « tout va bien » | 34-S7 |
| **Tracer** les actions sensibles | 7 actions administratives contrôlées retrouvées par **clé de recherche** auditd | 35 |
| **Imputer** une action | `auid` conservé à travers `sudo` : l'action « root » est attribuée à l'utilisateur réel | 35 |
| **Corréler** | Incident simulé (compte dérobé + sudo + cron) : **AIDE dit quoi, auditd dit qui et comment** ; les angles morts de la traçabilité sont mesurés | transverse |
| **Mesurer le gain** | Lynis avant / après remédiation, **sans désactiver un seul test** ; chaque constat résiduel est trié (applicable / contextuel) et justifié | 36 |
| **Préserver les preuves** | 10 tentatives d'altération par un compte ordinaire, toutes refusées **et tracées** ; manifeste SHA-256 et attribut immuable | C5 |

---

## Démarrage rapide

### Option A — VM automatique avec Vagrant (recommandé)

Pré-requis : [VirtualBox](https://www.virtualbox.org/) (ou VMware / Parallels) et [Vagrant](https://developer.hashicorp.com/vagrant/install).

```bash
git clone https://github.com/S3nouy/projet12-audit-aide-auditd-lynis.git
cd projet12-audit-aide-auditd-lynis
vagrant up            # crée une VM Ubuntu 24.04 et exécute toute la mission
```

À la fin, `rapport/RAPPORT_RESULTATS.html` et `evidence/<run>/` apparaissent **dans votre dossier local**.

### Option B — Sur une VM Ubuntu / Debian existante

| Système | Statut |
|---|---|
| Ubuntu 26.04 LTS, 24.04 LTS, 22.04 LTS | ✅ pris en charge |
| Debian 12, Debian 13 | ✅ pris en charge |
| Conteneur (Docker, WSL) | ⚠️ fonctionne partiellement : utiliser une VM |

```bash
git clone https://github.com/S3nouy/projet12-audit-aide-auditd-lynis.git
cd projet12-audit-aide-auditd-lynis
sudo ./projet12.sh all
```

> ⚠️ **Utiliser une VM de laboratoire.** La mission modifie la configuration du système (sysctl, SSH, pare-feu,
> PAM…). Tout est sauvegardé et réversible (`sudo ./projet12.sh rollback`), mais ce n'est pas un outil à lancer
> sur un poste personnel ou un serveur de production.

### Option C — Sur GitHub Actions (sans rien installer)

Onglet **Actions** → **CI** → **Run workflow**. La mission complète s'exécute sur une VM Ubuntu 24.04 de GitHub ;
le rapport et les preuves sont téléchargeables dans l'artefact `rapport-et-preuves`.

---

## Déroulé de la mission

```mermaid
flowchart LR
  A[0 · Inventaire] --> B[1 · Lynis<br>référence]
  B --> C[2 · auditd]
  C --> D[3 · AIDE<br>base scellée]
  D --> E[4 · Test 34]
  E --> F[5 · Test 35]
  F --> G[6 · Incident<br>simulé]
  G --> H[7 · Remédiation]
  H --> I[8 · Gestion du<br>changement]
  I --> J[9 · Lynis<br>final]
  J --> K[10-11 · Contrôles<br>C1 à C5]
  K --> L[12 · Scellement]
  L --> M[13-14 · Rapport<br>+ export]
```

Chaque étape peut aussi être lancée seule : `sudo ./projet12.sh help`.

| # | Commande | Ce qui se passe |
|---|---|---|
| 0 | `preflight` | Vérifie l'OS, le noyau, l'heure ; inventorie comptes, ports, binaires SUID/SGID, paquets |
| 1 | `lynis-before` | Mesure de référence **avant toute modification** |
| 2 | `auditd` | Règles inspirées du CIS (identités, sudo, accès refusés, modules, heure, anti-altération), règles **générées** pour chaque binaire SUID, auditd.conf durci, journald persistant |
| 3 | `aide` | Périmètre ciblé (`/etc`, `/boot`, binaires, **modules PAM**, `/root`, cron), SHA-512 + ACL + xattrs, base **scellée**, contrôle quotidien par **timer systemd** |
| 4 | `test-aide` | **Test 34** — S1 contenu · S2 bit SUID · S3 fichier caché · S4 suppression · S5 persistance cron · S6 modification furtive · S7 falsification de la base |
| 5 | `test-auditd` | **Test 35** — comptes, politique sudo, accès refusé, tentative d'élévation, fichier surveillé, permissions, outils d'audit + **imputabilité** |
| 6 | `correlation` | Incident simulé, matrice de corrélation AIDE ↔ auditd, chronologie, angles morts, neutralisation |
| 7 | `harden` | **Test 36** — 13 remédiations ciblées, chacune liée à ses identifiants Lynis |
| 8 | `aide-change` | AIDE détecte les fichiers modifiés par la remédiation → validation tracée → nouvelle référence |
| 9 | `lynis-after` | Audit final, comparaison, constats résolus / nouveaux |
| 10 | `verify` | Contrôles C1 à C4 (protection de la base, couverture des règles, rotation, horodatage, triage…) |
| 11 | `protect` | **C5** — 10 tentatives d'altération par le compte non privilégié `p12_auditeur` |
| 12 | `seal` | Manifeste SHA-256 de toutes les preuves, attribut immuable (`chattr +i`) |
| 13 | `report` | Rapport Markdown + HTML structuré selon les consignes du module |
| 14 | `export` | Copie des preuves dans `evidence/` pour le dépôt GitHub |

---

## Correspondance avec le sujet

### Contrôles à effectuer

| Contrôle du sujet | Mise en œuvre | Points vérifiés |
|---|---|---|
| **C1** Qualité et protection de la base AIDE, fréquence des contrôles | base 0600 root dans un répertoire 0700, empreinte SHA-512 vérifiée **avant chaque contrôle**, `chattr +i`, journal des mises à jour justifiées, timer systemd | `V1.1`–`V1.6`, `T34-S7` |
| **C2** Règles auditd : fichiers sensibles, privilèges, événements pertinents | 5 fichiers de règles + 3 générés (SUID, laboratoire, finalisation), 19 catégories, `--loginuid-immutable` | `A0`, `V2.1`–`V2.6`, `T35` |
| **C3** Conservation, rotation, horodatage, accès aux journaux | `ROTATE` 10 × 50 Mo, `SUSPEND` si disque plein, `ENRICHED` + `HOSTNAME`, journald persistant, NTP | `V3.1`–`V3.7` |
| **C4** Recommandations Lynis applicables vs contextuelles | `config/lynis/triage.csv` : décision + justification pour **chaque** identifiant | `L1`, `L2`, `V4.1` |
| **C5** Preuves protégées contre les comptes ordinaires | magasin root 0700, tentatives refusées **et tracées**, manifeste SHA-256, immuabilité | `P1`–`P10`, `P-TRACE` |

### Tests d'audit proposés

| Test du sujet | Commande | Critère de réussite |
|---|---|---|
| **34.** Modifier un fichier de test surveillé et vérifier la détection AIDE | `test-aide` | les 6 modifications apparaissent dans la bonne section du rapport AIDE (ajout / suppression / modification) |
| **35.** Action administrative contrôlée → événement auditd pertinent | `test-auditd` | chaque action est retrouvée par sa clé (`ausearch -k`) |
| **36.** Exécuter Lynis, traiter des écarts, comparer | `lynis-before` → `harden` → `lynis-after` | indice en hausse et avertissements en baisse |

---

## Livrables produits

```
rapport/
├── RAPPORT_RESULTATS.html   ← rapport autonome (graphiques, badges), imprimable en PDF
├── RAPPORT_RESULTATS.md     ← même contenu, lisible directement sur GitHub
└── resultats.json           ← résultats consolidés (exploitables par un script)
evidence/<run>/
├── 00-systeme/ … 11-verification/   ← preuves brutes, horodatées, par étape
├── results.jsonl                     ← chaque point de contrôle : statut, détail, preuve
├── MANIFEST.sha256                   ← empreinte de chaque preuve
└── SCELLEMENT.json                   ← empreinte du manifeste, état d'immuabilité
```

Le rapport suit la structure demandée : contexte, objectifs, architecture, méthodologie, outils, tests,
vulnérabilités, résultats, recommandations et mesures correctives, et la rubrique
**« Lien du dépôt GitHub du projet »** (renseignée automatiquement depuis `git remote`).

Vérifier qu'une preuve exportée n'a pas été modifiée :

```bash
cd evidence/<run> && sha256sum -c MANIFEST.sha256
```

---

## Structure du dépôt

```
.
├── projet12.sh                  Point d'entrée unique (orchestration)
├── Vagrantfile                  Laboratoire reproductible (VM Ubuntu 24.04)
├── Makefile                     Raccourcis (make all, make test, make vm…)
├── config/
│   ├── projet12.conf            Paramètres de la mission (surcharge par variable d'environnement)
│   ├── aide/                    Configuration AIDE, script du contrôle planifié
│   ├── auditd/                  Règles (rules.d/) et paramètres d'auditd.conf
│   ├── hardening/               Fichiers des remédiations (sysctl, SSH, modprobe, bannière…)
│   ├── journald/                Journaux persistants
│   ├── lynis/                   Profil Lynis et triage des constats
│   └── systemd/                 Service + timer du contrôle d'intégrité
├── lib/
│   ├── common.sh                Journalisation, capture des preuves, sauvegardes, résultats
│   └── steps/                   Une étape de la mission par fichier
├── tools/report.py              Générateur du rapport (Python, bibliothèque standard)
├── tests/                       Tests unitaires + jeu de données d'exemple
├── docs/                        Méthodologie, guide d'exécution, préparation à la soutenance
├── rapport/                     Rapport généré (versionné)
└── evidence/                    Preuves exportées (versionnées)
```

---

## Sécurité et réversibilité

- **Sauvegarde systématique** : chaque fichier système est copié avant sa première modification.
  `sudo ./projet12.sh rollback` restaure l'état d'origine (configuration, permissions, pare-feu).
- **Anti-blocage SSH** : la configuration est validée par `sshd -t` et annulée si elle est rejetée ;
  l'authentification par mot de passe n'est pas désactivée ; le pare-feu autorise le port SSH réellement utilisé.
- **Tests inoffensifs** : les tentatives d'altération ouvrent les fichiers sans rien y écrire ; la « porte dérobée »
  est un script `echo test` ; le compte dérobé n'a pas de mot de passe et est supprimé à la fin du scénario.
- **Aucun test Lynis désactivé** : l'indice de durcissement n'est pas « gonflé » par des exclusions.
- **Règles d'audit modifiables par défaut** (`AUDIT_IMMUTABLE=0`) pour permettre les relances ;
  `AUDIT_IMMUTABLE=1` active `-e 2` (recommandé en production, redémarrage requis pour modifier les règles).

---

## Documentation

| Document | Contenu |
|---|---|
| [`docs/GUIDE_EXECUTION.md`](docs/GUIDE_EXECUTION.md) | Installation pas à pas (Windows, macOS, Linux), captures d'écran à réaliser, publication sur GitHub, dépannage |
| [`docs/METHODOLOGIE.md`](docs/METHODOLOGIE.md) | Choix techniques justifiés : périmètre AIDE, attributs, catégories de règles auditd, critères de triage Lynis, référentiels |
| [`docs/SOUTENANCE.md`](docs/SOUTENANCE.md) | Questions probables du jury et éléments de réponse |

---

## Lien du dépôt GitHub du projet

https://github.com/S3nouy/projet12-audit-aide-auditd-lynis
