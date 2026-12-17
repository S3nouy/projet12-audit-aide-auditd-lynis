# Rapport d'audit — Intégrité et traçabilité Linux (AIDE, auditd, Lynis)

## Fiche de la mission

| Élément | Valeur |
|---|---|
| Projet | Projet 12 — Audit d'intégrité et de traçabilité Linux avec AIDE, auditd et Lynis |
| Organisation | Laboratoire — Module Audit de Sécurité |
| Auditeur | ser |
| Système audité | `ssh01.ismagi.ma` — Ubuntu 26.04.1 LTS, noyau 7.0.0-48-generic (x86_64), vmware |
| Période d'audit | 2026-12-17T17:43:43+0000 → 2026-12-17T17:48:44+0000 |
| Identifiant du run | `20261217-174343-ssh01` |
| Outil | projet12.sh v1.2.0 |
| Empreinte du manifeste de preuves | `187da27e7277ebfda15cc8fc4a791a7d7993302571807fe198438fb50b80e4f6` |



## Synthèse pour la direction

L'audit a évalué la capacité du serveur `ssh01.ismagi.ma` à **détecter les modifications non autorisées** (AIDE), à **tracer les événements sensibles** (auditd) et à **révéler ses faiblesses de configuration** (Lynis). Les trois tests d'audit prescrits sont concluants et aucune non-conformité ne subsiste à l'issue de la mission.

- **Intégrité** — 6/6 scénarios détectés en 2s (code AIDE 7). L'altération de la base de référence elle-même est également détectée (PASS).
- **Traçabilité** — 7/7 actions tracées avec leur clé ; actions root imputées à l'utilisateur d'origine « ser » (auid conservé à travers sudo).
- **Configuration** — indice 59 → 77 (+18), avertissements 2 → 3, suggestions 46 → 24, 13 constat(s) résolu(s) ; nouvel(s) avertissement(s) : MAIL-8818 (triés et justifiés).
- **Corrélation** — 6/6 fichiers critiques corrélés ; couverture globale 12/18 (66 %).
- **Preuves** — accès refusé aux comptes ordinaires sur 10/10 tentatives ; preuves scellées par manifeste SHA-256 et attribut immuable.

## 1. Contexte du projet

Un serveur Linux compromis l'est rarement de façon visible : l'attaquant modifie un fichier de configuration, dépose un script de persistance, ajoute un compte ou s'octroie des droits sudo, puis tente d'effacer ses traces. La capacité d'une organisation à **savoir ce qui a changé, quand, et qui l'a fait** conditionne sa capacité à détecter un incident, à y répondre et à le prouver.

Ce projet s'inscrit dans le module « Audit de sécurité » (Projet 12). Il met en œuvre et audite trois outils complémentaires sur un serveur Linux de laboratoire : **AIDE** (contrôle d'intégrité des fichiers), **auditd** (journalisation des événements au niveau du noyau) et **Lynis** (audit de configuration).

## 2. Objectifs de l'audit

**Finalité** : évaluer la capacité d'un système Linux à détecter les modifications non autorisées, à tracer les événements sensibles et à révéler les faiblesses de configuration.

**Périmètre** : fichiers critiques, base AIDE, règles auditd, journaux système, configuration de sécurité et résultats Lynis.

| Réf. | Contrôle à effectuer | Vérifié par |
|---|---|---|
| C1 | Qualité et protection de la base de référence AIDE, fréquence des contrôles | V1.1–V1.6, T34, T34-S7 |
| C2 | Règles auditd couvrant les fichiers sensibles, changements de privilèges et événements pertinents | A0, V2.1–V2.6, T35 |
| C3 | Conservation, rotation, horodatage et accès aux journaux | V3.1–V3.7 |
| C4 | Recommandations Lynis : constats applicables vs contextuels | L1, L2, T36, V4.1, triage |
| C5 | Preuves d'audit protégées contre l'altération par les comptes ordinaires | P1–P10, P-TRACE, scellement |

| Test | Test d'audit prescrit |
|---|---|
| 34 | Modifier un fichier de test surveillé et vérifier la détection AIDE |
| 35 | Effectuer une action administrative contrôlée et confirmer la présence d'un événement auditd pertinent |
| 36 | Exécuter Lynis, traiter des écarts sélectionnés puis comparer les résultats |

## 3. Architecture mise en place

```mermaid
flowchart LR
  F[Fichiers critiques<br>/etc /boot /usr/bin PAM] --> AIDE[AIDE<br>base SHA-512 scellée]
  K[Noyau Linux<br>sous-système d'audit] --> AUD[auditd<br>règles + journaux 0600]
  AIDE -- corrélation --- AUD
  AIDE --> L[Lynis avant / après]
  AUD --> L
  AIDE --> P[(Preuves<br>root 0700 · SHA-256 · chattr +i)]
  AUD --> P
  L --> P
  P --> R[Rapport]
```

| Composant | Rôle | Configuration clé |
|---|---|---|
| Serveur audité | Ubuntu 26.04.1 LTS | noyau 7.0.0-48-generic, vmware |
| AIDE | Détection des modifications de fichiers | `/etc/aide/aide.conf` (dédiée, original sauvegardé) — SHA-512, ACL, xattrs ; base `/var/lib/aide/projet12/` (0700) ; timer systemd quotidien |
| auditd | Traçabilité au niveau noyau | `/etc/audit/rules.d/*-p12-*.rules` — identités, privilèges, accès refusés, modules, heure, anti-altération ; auditd.conf durci |
| Lynis | Audit de configuration | profil `config/lynis/projet12.prf`, aucun test désactivé ; triage `config/lynis/triage.csv` |
| journald / rsyslog | Journaux système | stockage persistant, scellement FSS, rotation |
| Magasin de preuves | Conservation des preuves | `/var/lib/projet12/evidence/<run>/` root 0700, manifeste SHA-256, attribut immuable |
| Compte de test | Preuves de refus d'accès | `p12_auditeur` — système, sans shell, sans sudo |

## 4. Méthodologie d'audit

La mission suit une démarche **mesurer → déployer → tester → corriger → re-mesurer → prouver**, entièrement automatisée par `projet12.sh` afin d'être reproductible à l'identique par le correcteur.

1. **Pré-requis et inventaire** — système, comptes, ports, binaires SUID/SGID, paquets (état initial documenté).
2. **Audit Lynis initial** — mesure de référence de l'indice de durcissement, avant toute modification.
3. **Déploiement de auditd** — règles inspirées du CIS Benchmark, filtrage des chemins absents, règles générées (binaires SUID), configuration de conservation.
4. **Déploiement d'AIDE** — périmètre ciblé, base de référence initiale, scellement SHA-512, contrôle planifié.
5. **Test 34** — six modifications contrôlées (dont une modification furtive à taille et date identiques), puis altération de la base AIDE.
6. **Test 35** — sept actions administratives contrôlées, recherche des événements par clé, vérification de l'imputabilité (auid).
7. **Scénario transverse** — incident simulé (compte dérobé + sudo + cron) : AIDE détecte, auditd attribue, puis neutralisation.
8. **Test 36** — remédiation d'écarts Lynis sélectionnés, gestion du changement (AIDE), audit Lynis final et comparaison.
9. **Vérification C1–C4** et **contrôle C5** (tentatives d'altération par un compte ordinaire).
10. **Scellement** des preuves, génération du rapport, export vers le dépôt Git.

> Principe de prudence : chaque fichier système est sauvegardé avant modification (`./projet12.sh rollback`), la configuration SSH est validée par `sshd -t` avant rechargement, et les tests d'altération sont conçus pour être inoffensifs même en cas d'échec du contrôle.

## 5. Outils utilisés

| Outil | Version | Usage dans la mission |
|---|---|---|
| AIDE | AIDE 0.19.2 | Base de référence, contrôles d'intégrité, mises à jour contrôlées |
| auditd / auditctl / ausearch / aureport | auditctl version 4.1.2 | Règles d'audit, recherche et synthèse des événements |
| Lynis | 3.1.6 | Audit de configuration (263 tests) |
| sha256sum / sha512sum, chattr | coreutils / e2fsprogs | Scellement et immuabilité des preuves |
| systemd (timer), journald | — | Planification du contrôle, journaux persistants |
| projet12.sh, tools/report.py | 1.2.0 | Orchestration, collecte des preuves, rapport |

## 6. Tests effectués

### Test 34 — Détection AIDE

| Réf. | Scénario | Résultat | Détail |
|---|---|---|---|
| T34-S1 | Altération de contenu | PASS | détecté : /opt/projet12/surveille/application.conf |
| T34-S2 | Ajout du bit SUID (permissions) | PASS | détecté : /opt/projet12/surveille/sauvegarde.sh |
| T34-S3 | Fichier caché ajouté | PASS | détecté : /opt/projet12/surveille/conf.d/.maj-cache.sh |
| T34-S4 | Fichier supprimé | PASS | détecté : /opt/projet12/surveille/reference.txt |
| T34-S5 | Persistance cron ajoutée dans /etc | PASS | détecté : /etc/cron.d/p12-persistance-test |
| T34-S6 | Modification furtive (taille et mtime identiques) | PASS | détecté : /opt/projet12/surveille/conf.d/connexion.ini |
| T34-S7 | Altération de la base AIDE détectée | PASS | contrôle refusé (code 20) + alerte syslog « projet12-aide » ; base authentique restaurée |
| T34 | Test 34 — détection AIDE | PASS | 6/6 scénarios détectés en 2s (code AIDE 7) |

Extrait — **modification furtive** (S6) : taille et date de modification sont identiques, seules l'empreinte SHA-512 et la date de changement d'inode (ctime) trahissent l'altération :

```
File: /opt/projet12/surveille/conf.d/connexion.ini
 Ctime     : 2026-12-17 17:46:23 +0000        | 2026-12-17 17:46:26 +0000
 Inode     : 404447                           | 404448
 SHA512    : 4XkNLSfzEsvTnZ6XjriP73wmQjcYyHIG | qv902he5Bas5Rtg8+WpxZ6rt8ENFBiGV
             e+K/aI588c52ZtPkOcMMPbF6RJRfexsY | l9UI4U8gLcW3sdKfc+JXB28Z2rzQ54r7
             UXMPaknnMBNaW22M3vTOiw==         | kfrfbPVt9HQyqaq5X4GAIA==
```

### Test 35 — Traçabilité auditd

| Réf. | Action contrôlée | Résultat | Détail |
|---|---|---|---|
| T35-A1 | Comptes : création/modification/suppression | PASS | 18 événement(s) — clé « identity » |
| T35-A2 | Politique sudo modifiée | PASS | 3 événement(s) — clé « scope » |
| T35-A3 | Accès refusé à un compte non privilégié | PASS | 1 événement(s) — clé « p12_access_denied » |
| T35-A4 | Tentative d'élévation de privilèges (sudo) | PASS | 1 événement(s) — clé « priv_cmd » |
| T35-A5 | Modification d'un fichier surveillé | PASS | 3 événement(s) — clé « p12_watch » |
| T35-A6 | Changement de permissions (DAC) | PASS | 56 événement(s) — clé « perm_mod » |
| T35-A7 | Utilisation des outils d'audit | PASS | 12 événement(s) — clé « audit_tools » |
| T35-IMP | Imputabilité des actions | PASS | actions root imputées à l'utilisateur d'origine « ser » (auid conservé à travers sudo) |
| T35 | Test 35 — traçabilité auditd | PASS | 7/7 actions tracées avec leur clé |

Extrait — événements `identity` interprétés (`ausearch --format text`) :

```
On ssh01 at 17:46:30 12/17/26 ser, acting as root, successfully opened-file /etc/passwd using /usr/sbin/useradd
On ssh01 at 17:46:30 12/17/26 ser, acting as root, successfully opened-file /etc/group using /usr/sbin/useradd
On ssh01 at 17:46:30 12/17/26 ser, acting as root, successfully opened-file /etc/gshadow using /usr/sbin/useradd
On ssh01 at 17:46:30 12/17/26 ser, acting as root, successfully opened-file /etc/shadow using /usr/sbin/useradd
On ssh01 at 17:46:30 12/17/26 ser, acting as root, successfully renamed /etc/passwd+ to /etc/passwd using /usr/sbin/useradd
On ssh01 at 17:46:30 12/17/26 ser, acting as root, successfully renamed /etc/shadow+ to /etc/shadow using /usr/sbin/useradd
```

### Scénario transverse — incident simulé et corrélation AIDE ↔ auditd

Un compte de porte dérobée `svc_maint` est créé, doté de droits `sudo` sans mot de passe et d'une persistance `cron`, et un script d'administration est modifié. AIDE détecte **quoi** a changé ; auditd établit **qui**, **quand** et **avec quelle commande**.

| Résultat | Détail |
|---|---|
| PASS | 6/6 fichiers critiques corrélés ; couverture globale 12/18 (66 %) |

| Fichier détecté par AIDE | Événements auditd | Premier événement (qui / quoi) |
|---|---|---|
| `/etc` | 26 | On ssh01 at 17:46:35 12/17/26 ser, acting as root, successfully deleted /etc/passwd.64026 using /usr/sbin/useradd |
| `/etc/cron.d` | 2 | On ssh01 at 17:46:35 12/17/26 ser, acting as root, successfully opened-file /etc/cron.d/svc-maint using bash |
| `/etc/cron.d/svc-maint` | 2 | On ssh01 at 17:46:35 12/17/26 ser, acting as root, successfully opened-file /etc/cron.d/svc-maint using bash |
| `/etc/group` | 4 | On ssh01 at 17:46:35 12/17/26 ser, acting as root, successfully deleted /etc/group.64026 using /usr/sbin/useradd |
| `/etc/group-` | 0 | — |
| `/etc/gshadow` | 4 | On ssh01 at 17:46:35 12/17/26 ser, acting as root, successfully deleted /etc/gshadow.64026 using /usr/sbin/useradd |
| `/etc/gshadow-` | 0 | — |
| `/etc/passwd` | 4 | On ssh01 at 17:46:35 12/17/26 ser, acting as root, successfully deleted /etc/passwd.64026 using /usr/sbin/useradd |
| `/etc/passwd-` | 0 | — |
| `/etc/shadow` | 4 | On ssh01 at 17:46:35 12/17/26 ser, acting as root, successfully deleted /etc/shadow.64026 using /usr/sbin/useradd |
| `/etc/shadow-` | 0 | — |
| `/etc/subgid` | 3 | On ssh01 at 17:46:35 12/17/26 ser, acting as root, successfully deleted /etc/subgid.64026 using /usr/sbin/useradd |
| `/etc/subgid-` | 0 | — |
| `/etc/subuid` | 3 | On ssh01 at 17:46:35 12/17/26 ser, acting as root, successfully deleted /etc/subuid.64026 using /usr/sbin/useradd |
| `/etc/subuid-` | 0 | — |
| `/etc/sudoers.d` | 2 | On ssh01 at 17:46:35 12/17/26 ser, acting as root, successfully opened-file /etc/sudoers.d/90-svc-maint using bash |
| `/etc/sudoers.d/90-svc-maint` | 2 | On ssh01 at 17:46:35 12/17/26 ser, acting as root, successfully opened-file /etc/sudoers.d/90-svc-maint using bash |
| `/opt/projet12/surveille/sauvegarde.sh` | 1 | On ssh01 at 17:46:35 12/17/26 ser, acting as root, successfully opened-file /opt/projet12/surveille/sauvegarde.sh using bash |

> Angles morts identifiés : 6 fichier(s) modifié(s) sans règle auditd : /etc/group- /etc/gshadow- /etc/passwd- /etc/shadow- /etc/subgid- /etc/subuid-

### Test 36 — Lynis avant / après remédiation



| Indicateur | Avant | Après | Évolution |
|---|---|---|---|
| Indice de durcissement | 59 | 77 | +18 |
| Avertissements | 2 | 3 | +1 |
| Suggestions | 46 | 24 | -22 |
| Tests exécutés | 263 | 270 |  |

| Résultat | Détail |
|---|---|
| PASS | indice 59 → 77 (+18), avertissements 2 → 3, suggestions 46 → 24, 13 constat(s) résolu(s) ; nouvel(s) avertissement(s) : MAIL-8818 (triés et justifiés) |

Écarts sélectionnés et traités :

| Remédiation | Constats Lynis visés | Mesure | Statut |
|---|---|---|---|
| `sysctl` | KRNL-6000 | Paramètres noyau durcis (réseau, ptrace, BPF, dmesg) | PASS |
| `coredump` | KRNL-5820 | Interdiction des core dumps | PASS |
| `login_defs` | AUTH-9230 AUTH-9286 AUTH-9328 | Vieillissement des mots de passe, umask 027, coût du hachage | PASS |
| `pwquality` | AUTH-9262 | Robustesse des mots de passe (pam_pwquality) | PASS |
| `banner` | BANN-7126 BANN-7130 | Bannière légale (/etc/issue, /etc/issue.net) | PASS |
| `sshd` | SSH-7408 | Durcissement du service SSH | PASS |
| `modprobe` | USB-1000 STRG-1846 NETW-3200 | Modules noyau inutiles désactivés | PASS |
| `cron_perms` | FILE-7524 SCHD-7704 | Permissions restrictives sur cron | PASS |
| `home_perms` | HOME-9304 | Répertoires personnels en 750 au plus | PASS |
| `accounting` | ACCT-9622 ACCT-9626 | Comptabilité des processus et statistiques système | PASS |
| `pkg_tools` | PKGS-7370 PKGS-7394 | Vérification des paquets (debsums, apt-show-versions) | PASS |
| `libpam_tmpdir` | DEB-0280 | Répertoires temporaires privés par utilisateur | PASS |
| `firewall` | FIRE-4590 | Pare-feu actif : refus par défaut, SSH autorisé | PASS |

### Contrôle C5 — Protection des preuves

| Réf. | Tentative par le compte ordinaire `p12_auditeur` | Résultat | Réponse du système |
|---|---|---|---|
| P1 | Lecture du journal d'audit | PASS | refusé au compte ordinaire : cat: /var/log/audit/audit.log: Permission denied |
| P2 | Ouverture en écriture du journal d'audit | PASS | refusé au compte ordinaire : sh: 1: cannot create /var/log/audit/audit.log: Permission denied |
| P3 | Consultation du magasin de preuves | PASS | refusé au compte ordinaire : ls: cannot open file '/var/lib/projet12/evidence': Permission denied |
| P4 | Dépôt d'un fichier dans le magasin de preuves | PASS | refusé au compte ordinaire : touch: setting times of '/var/lib/projet12/evidence/20261217-174343-ssh01/falsification.tx |
| P5 | Lecture de la base de référence AIDE | PASS | refusé au compte ordinaire : cat: /var/lib/aide/projet12/aide.db.gz: Permission denied |
| P6 | Modification de la configuration AIDE | PASS | refusé au compte ordinaire : sh: 1: cannot create /etc/aide/aide.conf: Permission denied |
| P7 | Purge des règles d'audit (auditctl -D) | PASS | refusé au compte ordinaire : You must be root to run this program. |
| P8 | Arrêt de l'audit (auditctl -e 0) | PASS | refusé au compte ordinaire : You must be root to run this program. |
| P9 | Modification d'une règle d'audit persistante | PASS | refusé au compte ordinaire : sh: 1: cannot create /etc/audit/rules.d/99-p12-finalisation.rules: Permission denied |
| P10 | Ouverture en écriture du journal d'authentification | PASS | refusé au compte ordinaire : sh: 1: cannot create /var/log/auth.log: Permission denied |
| P-TRACE | Tentatives d'altération tracées par auditd | PASS | 17 tentative(s) refusée(s) journalisée(s) (clé p12_access_denied) |

Scellement : **91** fichiers, manifeste SHA-256 `187da27e7277ebfda15cc8fc4a791a7d7993302571807fe198438fb50b80e4f6`, attribut immuable : **oui**, modification par root bloquée : **oui**.

## 7. Vulnérabilités et constats identifiés

Constats issus de l'audit **initial** (avant remédiation), avec la décision de triage de l'auditeur. Un constat est **applicable** lorsqu'il expose réellement le système dans son contexte ; il est **contextuel** lorsque la recommandation générique de Lynis ne s'applique pas au rôle de la machine.

| Constat | Sévérité | Description (Lynis) | Décision | État final | Justification |
|---|---|---|---|---|---|
| `NAME-4210` | Élevée | Found BIND version in banner | CONTEXTUEL | Persistant | Pas de serveur DNS cache dédié : la résolution locale est assurée par systemd-resolved. |
| `PKGS-7392` | Élevée | Found one or more vulnerable packages. | À PLANIFIER | Persistant | Mises à jour de sécurité disponibles : à appliquer (non faites ici pour garder un audit reproductible). |
| `ACCT-9622` | Moyenne | Enable process accounting | CORRIGÉ | Résolu | Comptabilité des processus activée (paquet acct). |
| `AUTH-9229` | Moyenne | Check PAM configuration, add rounds if applicable and expire passwords to encrypt with new values | À PLANIFIER | Persistant | Méthode de hachage des mots de passe : yescrypt par défaut (robuste). Les comptes hachés avec un ancien algorithme seront re-hachés au prochain changement de mot de passe. |
| `AUTH-9230` | Moyenne | Configure password hashing rounds in /etc/login.defs | CORRIGÉ | Résolu | Coût du hachage des mots de passe défini dans login.defs. |
| `AUTH-9262` | Moyenne | Install a PAM module for password strength testing like pam_cracklib or pam_passwdqc or libpam-passwdqc | CORRIGÉ | Résolu | pam_pwquality installé et paramétré (12 caractères, 3 classes). |
| `AUTH-9282` | Moyenne | When possible set expire dates for all password protected accounts | CONTEXTUEL | Persistant | Comptes existants authentifiés par clé SSH (compte vagrant / cloud) : l'expiration d'un mot de passe inutilisé n'apporte pas de gain. Appliquer chage aux comptes à mot de passe en production. |
| `AUTH-9286` | Moyenne | Configure minimum password age in /etc/login.defs | CORRIGÉ | Résolu | PASS_MAX_DAYS / PASS_MIN_DAYS définis pour les nouveaux comptes. |
| `AUTH-9328` | Moyenne | Default umask in /etc/login.defs could not be found and defaults usually to 022, which could be more strict like 027 | CORRIGÉ | Résolu | UMASK 027 dans login.defs. |
| `BANN-7126` | Moyenne | Add a legal banner to /etc/issue, to warn unauthorized users | CORRIGÉ | Résolu | Bannière légale dans /etc/issue. |
| `BANN-7130` | Moyenne | Add legal banner to /etc/issue.net, to warn unauthorized users | CORRIGÉ | Résolu | Bannière légale dans /etc/issue.net (affichée par SSH). |
| `BOOT-5122` | Moyenne | Set a password on GRUB boot loader to prevent altering boot configuration (e.g. boot in single user mode without password) | À PLANIFIER | Persistant | Mot de passe GRUB recommandé en production  |
| `BOOT-5180` | Moyenne | Determine runlevel and services at startup | CONTEXTUEL | Persistant | Test informatif (niveau d'exécution) : systemd utilise des cibles, pas de runlevels SysV. |
| `BOOT-5264` | Moyenne | Consider hardening system services (Run '/usr/bin/systemd-analyze security SERVICE' for each service) | À PLANIFIER | Persistant | Durcissement des unités systemd (systemd-analyze security) : travail service par service, hors périmètre du test. |
| `DEB-0280` | Moyenne | Install libpam-tmpdir to set $TMP and $TMPDIR for PAM sessions | CORRIGÉ | Résolu | libpam-tmpdir installé. |
| `DEB-0810` | Moyenne | Install apt-listbugs to display a list of critical bugs prior to each APT installation. | CONTEXTUEL | Persistant | apt-listbugs propre à Debian (non disponible sur Ubuntu). |
| `DEB-0811` | Moyenne | Install apt-listchanges to display any significant changes prior to any upgrade via APT. | À PLANIFIER | Persistant | apt-listchanges utile pour la revue des mises à jour en production. |
| `FILE-6310` | Moyenne | To decrease the impact of a full /home file system, place /home on a separate partition | CONTEXTUEL | Persistant | Partitions séparées (/home, /tmp, /var) définies à l'installation  |
| `FILE-7524` | Moyenne | Consider restricting file permissions (See screen output or log file) | CORRIGÉ | Persistant | Permissions de fichiers sensibles (cron) restreintes. |
| `FINT-4350` | Moyenne | Install a file integrity tool to monitor changes to critical and sensitive files | CORRIGÉ | Résolu | AIDE déployé avec base de référence scellée (objet même du projet). |
| `FIRE-4590` | Moyenne | Configure a firewall/packet filter to filter incoming and outgoing traffic | CORRIGÉ | Résolu | Pare-feu ufw actif : refus par défaut en entrée, SSH autorisé. |
| `HRDN-7222` | Moyenne | Harden compilers like restricting access to root user only | À PLANIFIER | Persistant | Restreindre l'accès aux compilateurs en production  |
| `HRDN-7230` | Moyenne | Harden the system by installing at least one malware scanner, to perform periodic file system scans | À PLANIFIER | Persistant | Scanner de logiciels malveillants (rkhunter, ClamAV) complémentaire d'AIDE. |
| `KRNL-6000` | Moyenne | One or more sysctl values differ from the scan profile and could be tweaked | CORRIGÉ | Persistant | Paramètres sysctl durcis (réseau, ptrace, BPF, dmesg). |
| `LOGG-2154` | Moyenne | Enable logging to an external logging host for archiving purposes and additional protection | À PLANIFIER | Persistant | Centralisation des journaux (rsyslog/SIEM) : traitée dans le Projet 13 (audit global). |
| `LOGG-2190` | Moyenne | Check what deleted files are still in use and why. | CONTEXTUEL | Persistant | Fichiers supprimés encore ouverts : journaux en rotation, comportement normal. |
| `NAME-4210` | Moyenne | The version in BIND can be masked by defining 'version none' in the configuration file | CONTEXTUEL | Persistant | Pas de serveur DNS cache dédié : la résolution locale est assurée par systemd-resolved. |
| `NAME-4404` | Moyenne | Add the IP name and FQDN to /etc/hosts for proper name resolving | CONTEXTUEL | Persistant | Nom d'hôte résolu par systemd-resolved / nss-myhostname  |
| `NETW-3200` | Moyenne | Determine if protocol 'dccp' is really needed on this system | CORRIGÉ | Résolu | Protocoles réseau peu courants désactivés (dccp, sctp, rds, tipc). |
| `PKGS-7346` | Moyenne | Purge old/removed packages (3 found) with aptitude purge or dpkg --purge command. This will cleanup old configuration files, cron jobs and startup scripts. | À PLANIFIER | Persistant | Purge des paquets désinstallés (dpkg --purge) lors de la maintenance. |
| `PKGS-7370` | Moyenne | Install debsums utility for the verification of packages with known good database. | CORRIGÉ | Persistant | debsums installé (vérification de l'intégrité des paquets). |
| `PKGS-7392` | Moyenne | Update your system with apt-get update, apt-get upgrade, apt-get dist-upgrade and/or unattended-upgrades | À PLANIFIER | Persistant | Mises à jour de sécurité disponibles : à appliquer (non faites ici pour garder un audit reproductible). |
| `PKGS-7394` | Moyenne | Install package apt-show-versions for patch management purposes | CORRIGÉ | Résolu | apt-show-versions installé. |
| `SSH-7408` | Moyenne | Consider hardening SSH configuration (AllowTcpForwarding (set YES to NO)) | CORRIGÉ | Persistant | sshd durci (racine interdite, transferts désactivés, journalisation VERBOSE). Changement de port et désactivation des mots de passe laissés au contexte (voir rapport). |
| `TOOL-5002` | Moyenne | Determine if automation tools are present for system management | CONTEXTUEL | Persistant | Pas d'outil de gestion de configuration requis pour une machine de laboratoire. |
| `USB-1000` | Moyenne | Disable drivers like USB storage when not used, to prevent unauthorized storage or data theft | CORRIGÉ | Résolu | Stockage USB désactivé. |

Constats issus des contrôles de l'auditeur (hors Lynis) :

| Réf. | Contrôle | Point de contrôle | Statut | Constat |
|---|---|---|---|---|
| V2.6 | C2 — auditd | Audit des processus antérieurs à auditd (audit=1) | WARN | audit=1 absent : ajouter « audit=1 audit_backlog_limit=8192 » à GRUB_CMDLINE_LINUX (recommandation) |

## 8. Résultats obtenus

| Contrôle | Conformes | Attention | Non conformes | Verdict |
|---|---|---|---|---|
| C1 — AIDE | 18 | 0 | 0 | CONFORME |
| C2 — auditd | 15 | 1 | 0 | PARTIEL |
| C3 — Journaux | 7 | 0 | 0 | CONFORME |
| C4 — Lynis | 16 | 0 | 0 | CONFORME |
| C5 — Preuves | 11 | 0 | 0 | CONFORME |
| C1+C2 — Corrélation | 1 | 0 | 0 | CONFORME |

### Détail de tous les points de contrôle

| Réf. | Contrôle | Point de contrôle | Statut | Détail | Preuve |
|---|---|---|---|---|---|
| P0-1 | Pré-requis | Inventaire du système collecté | INFO | 740 paquets, 21 fichiers SUID/SGID | `00-systeme/` |
| L1 | C4 — Lynis | Lynis initial (référence) | INFO | indice de durcissement 59/100 — 2 avertissement(s), 46 suggestion(s), 263 tests | `01-lynis-avant/lynis-report.dat` |
| A0 | C2 — auditd | Règles d'audit chargées | PASS | 96 règles actives, 34 clés de recherche distinctes | `02-auditd/regles-chargees.txt` |
| I0 | C1 — AIDE | Base de référence AIDE créée et scellée | PASS | 13515 entrées, empreinte SHA-512 aide.db.gz.sha512 (base 0600 root, répertoire 0700) | `03-aide/initialisation-base.txt` |
| I1 | C1 — AIDE | Empreinte de la base vérifiable | PASS | sha512sum -c sur la base scellée : OK | `03-aide/empreinte-base-initiale.sha512` |
| T34-S1 | C1 — AIDE | Altération de contenu | PASS | détecté : /opt/projet12/surveille/application.conf | `04-test34-aide/rapport-aide.txt` |
| T34-S2 | C1 — AIDE | Ajout du bit SUID (permissions) | PASS | détecté : /opt/projet12/surveille/sauvegarde.sh | `04-test34-aide/rapport-aide.txt` |
| T34-S3 | C1 — AIDE | Fichier caché ajouté | PASS | détecté : /opt/projet12/surveille/conf.d/.maj-cache.sh | `04-test34-aide/rapport-aide.txt` |
| T34-S4 | C1 — AIDE | Fichier supprimé | PASS | détecté : /opt/projet12/surveille/reference.txt | `04-test34-aide/rapport-aide.txt` |
| T34-S5 | C1 — AIDE | Persistance cron ajoutée dans /etc | PASS | détecté : /etc/cron.d/p12-persistance-test | `04-test34-aide/rapport-aide.txt` |
| T34-S6 | C1 — AIDE | Modification furtive (taille et mtime identiques) | PASS | détecté : /opt/projet12/surveille/conf.d/connexion.ini | `04-test34-aide/rapport-aide.txt` |
| T34 | C1 — AIDE | Test 34 — détection AIDE | PASS | 6/6 scénarios détectés en 2s (code AIDE 7) | `04-test34-aide/rapport-aide.txt` |
| T34-S7 | C1 — AIDE | Altération de la base AIDE détectée | PASS | contrôle refusé (code 20) + alerte syslog « projet12-aide » ; base authentique restaurée | `04-test34-aide/s7-controle-base-alteree.txt` |
| T35-A1 | C2 — auditd | Comptes : création/modification/suppression | PASS | 18 événement(s) — clé « identity » | `05-test35-auditd/cle-identity.lisible.txt` |
| T35-A2 | C2 — auditd | Politique sudo modifiée | PASS | 3 événement(s) — clé « scope » | `05-test35-auditd/cle-scope.lisible.txt` |
| T35-A3 | C2 — auditd | Accès refusé à un compte non privilégié | PASS | 1 événement(s) — clé « p12_access_denied » | `05-test35-auditd/cle-p12_access_denied.lisible.txt` |
| T35-A4 | C2 — auditd | Tentative d'élévation de privilèges (sudo) | PASS | 1 événement(s) — clé « priv_cmd » | `05-test35-auditd/cle-priv_cmd.lisible.txt` |
| T35-A5 | C2 — auditd | Modification d'un fichier surveillé | PASS | 3 événement(s) — clé « p12_watch » | `05-test35-auditd/cle-p12_watch.lisible.txt` |
| T35-A7 | C2 — auditd | Utilisation des outils d'audit | PASS | 12 événement(s) — clé « audit_tools » | `05-test35-auditd/cle-audit_tools.lisible.txt` |
| T35-A6 | C2 — auditd | Changement de permissions (DAC) | PASS | 56 événement(s) — clé « perm_mod » | `05-test35-auditd/cle-perm_mod.lisible.txt` |
| T35-IMP | C2 — auditd | Imputabilité des actions | PASS | actions root imputées à l'utilisateur d'origine « ser » (auid conservé à travers sudo) | `05-test35-auditd/cle-identity.brut.log` |
| T35 | C2 — auditd | Test 35 — traçabilité auditd | PASS | 7/7 actions tracées avec leur clé | `05-test35-auditd/aureport-cles.txt` |
| COR | C1+C2 — Corrélation | Incident détecté par AIDE et attribué par auditd | PASS | 6/6 fichiers critiques corrélés ; couverture globale 12/18 (66 %) | `06-correlation/matrice-correlation.tsv` |
| COR-GAP | C1+C2 — Corrélation | Angles morts de la traçabilité | INFO | 6 fichier(s) modifié(s) sans règle auditd : /etc/group- /etc/gshadow- /etc/passwd- /etc/shadow- /etc/subgid- /etc/subuid- | `06-correlation/angles-morts-auditd.txt` |
| R-sysctl | C4 — Lynis | Paramètres noyau durcis (réseau, ptrace, BPF, dmesg) | PASS | appliquée — vise KRNL-6000 | `07-remediation/remediations.tsv` |
| R-coredump | C4 — Lynis | Interdiction des core dumps | PASS | appliquée — vise KRNL-5820 | `07-remediation/remediations.tsv` |
| R-login_defs | C4 — Lynis | Vieillissement des mots de passe, umask 027, coût du hachage | PASS | appliquée — vise AUTH-9230 AUTH-9286 AUTH-9328 | `07-remediation/remediations.tsv` |
| R-pwquality | C4 — Lynis | Robustesse des mots de passe (pam_pwquality) | PASS | appliquée — vise AUTH-9262 | `07-remediation/remediations.tsv` |
| R-banner | C4 — Lynis | Bannière légale (/etc/issue, /etc/issue.net) | PASS | appliquée — vise BANN-7126 BANN-7130 | `07-remediation/remediations.tsv` |
| R-sshd | C4 — Lynis | Durcissement du service SSH | PASS | appliquée — vise SSH-7408 | `07-remediation/remediations.tsv` |
| R-modprobe | C4 — Lynis | Modules noyau inutiles désactivés | PASS | appliquée — vise USB-1000 STRG-1846 NETW-3200 | `07-remediation/remediations.tsv` |
| R-cron_perms | C4 — Lynis | Permissions restrictives sur cron | PASS | appliquée — vise FILE-7524 SCHD-7704 | `07-remediation/remediations.tsv` |
| R-home_perms | C4 — Lynis | Répertoires personnels en 750 au plus | PASS | appliquée — vise HOME-9304 | `07-remediation/remediations.tsv` |
| R-accounting | C4 — Lynis | Comptabilité des processus et statistiques système | PASS | appliquée — vise ACCT-9622 ACCT-9626 | `07-remediation/remediations.tsv` |
| R-pkg_tools | C4 — Lynis | Vérification des paquets (debsums, apt-show-versions) | PASS | appliquée — vise PKGS-7370 PKGS-7394 | `07-remediation/remediations.tsv` |
| R-libpam_tmpdir | C4 — Lynis | Répertoires temporaires privés par utilisateur | PASS | appliquée — vise DEB-0280 | `07-remediation/remediations.tsv` |
| R-firewall | C4 — Lynis | Pare-feu actif : refus par défaut, SSH autorisé | PASS | appliquée — vise FIRE-4590 | `07-remediation/remediations.tsv` |
| R | C4 — Lynis | Remédiation des écarts sélectionnés | PASS | 13 remédiation(s) appliquée(s), 0 échec(s) | `07-remediation/remediations.tsv` |
| I3 | C1 — AIDE | Remédiation détectée par AIDE (traçabilité du changement) | PASS | 129 fichier(s) modifié(s) par la remédiation détecté(s) avant validation | `08-gestion-changement/fichiers-modifies-par-la-remediation.txt` |
| I4 | C1 — AIDE | Conformité à la nouvelle référence | PASS | aucun écart hors journaux après validation du changement (code AIDE 0) | `08-gestion-changement/aide-controle-apres-validation.txt` |
| L2 | C4 — Lynis | Lynis après remédiation | INFO | indice de durcissement 77/100 — 3 avertissement(s), 24 suggestion(s), 270 tests | `09-lynis-apres/lynis-report.dat` |
| T36 | C4 — Lynis | Test 36 — Lynis avant/après remédiation | PASS | indice 59 → 77 (+18), avertissements 2 → 3, suggestions 46 → 24, 13 constat(s) résolu(s) ; nouvel(s) avertissement(s) : MAIL-8818 (triés et justifiés) | `09-lynis-apres/constats-resolus.txt` |
| V1.1 | C1 — AIDE | AIDE installé | PASS | AIDE 0.19.2 |  |
| V1.2 | C1 — AIDE | Base de référence protégée | PASS | aide.db.gz : 600 root:root, répertoire 700 root:root |  |
| V1.3 | C1 — AIDE | Empreinte scellée de la base valide | PASS | sha512sum -c OK |  |
| V1.4 | C1 — AIDE | Contrôle d'intégrité planifié | PASS | timer actif (*-*-* 03:30:00) — prochain : Fri 2026-12-18 03:44:47 UTC |  |
| V1.5 | C1 — AIDE | Périmètre critique couvert (empreintes SHA-512) | PASS | /etc /boot /usr/bin /usr/sbin /root + modules PAM, SHA-512 |  |
| V1.6 | C1 — AIDE | Mises à jour de la base tracées | PASS | 5 mise(s) à jour justifiée(s) dans le journal des changements |  |
| V2.1 | C2 — auditd | Démon auditd actif | PASS | pid 43650 |  |
| V2.2 | C2 — auditd | Audit noyau activé | PASS | enabled=1 (règles modifiables — AUDIT_IMMUTABLE=1 en production) |  |
| V2.3 | C2 — auditd | Aucun événement perdu | PASS | lost=0 (tampon 8192) |  |
| V2.4 | C2 — auditd | Couverture des événements sensibles | PASS | 19/19 catégories couvertes (100 règles) |  |
| V2.5 | C2 — auditd | auditd démarré au boot | PASS | service activé |  |
| V2.6 | C2 — auditd | Audit des processus antérieurs à auditd (audit=1) | WARN | audit=1 absent : ajouter « audit=1 audit_backlog_limit=8192 » à GRUB_CMDLINE_LINUX (recommandation) |  |
| V3.1 | C3 — Journaux | Accès aux journaux d'audit restreint | PASS | répertoire 700 root:root, audit.log 600 root:root |  |
| V3.2 | C3 — Journaux | Rotation et conservation | PASS | max_log_file=50 Mo × num_logs=10, action=ROTATE |  |
| V3.3 | C3 — Journaux | Comportement sûr si disque plein | PASS | disk_full_action=SUSPEND, admin_space_left_action=SUSPEND |  |
| V3.4 | C3 — Journaux | Format exploitable et horodaté | PASS | log_format=ENRICHED, name_format=HOSTNAME |  |
| V3.5 | C3 — Journaux | Journal systemd persistant | PASS | /var/log/journal présent (Storage=persistent) |  |
| V3.6 | C3 — Journaux | Horloge synchronisée (valeur probante) | PASS | NTPSynchronized=yes (Etc/UTC) |  |
| V3.7 | C3 — Journaux | Rotation des journaux système | PASS | logrotate configuré pour rsyslog |  |
| V4.1 | C4 — Lynis | Constats résiduels triés (applicable / contextuel) | PASS | 23/23 constats résiduels justifiés dans triage.csv |  |
| P1 | C5 — Preuves | Lecture du journal d'audit | PASS | refusé au compte ordinaire : cat: /var/log/audit/audit.log: Permission denied | `10-protection-preuves/tentatives-compte-ordinaire.txt` |
| P2 | C5 — Preuves | Ouverture en écriture du journal d'audit | PASS | refusé au compte ordinaire : sh: 1: cannot create /var/log/audit/audit.log: Permission denied | `10-protection-preuves/tentatives-compte-ordinaire.txt` |
| P3 | C5 — Preuves | Consultation du magasin de preuves | PASS | refusé au compte ordinaire : ls: cannot open file '/var/lib/projet12/evidence': Permission denied | `10-protection-preuves/tentatives-compte-ordinaire.txt` |
| P4 | C5 — Preuves | Dépôt d'un fichier dans le magasin de preuves | PASS | refusé au compte ordinaire : touch: setting times of '/var/lib/projet12/evidence/20261217-174343-ssh01/falsification.tx | `10-protection-preuves/tentatives-compte-ordinaire.txt` |
| P5 | C5 — Preuves | Lecture de la base de référence AIDE | PASS | refusé au compte ordinaire : cat: /var/lib/aide/projet12/aide.db.gz: Permission denied | `10-protection-preuves/tentatives-compte-ordinaire.txt` |
| P6 | C5 — Preuves | Modification de la configuration AIDE | PASS | refusé au compte ordinaire : sh: 1: cannot create /etc/aide/aide.conf: Permission denied | `10-protection-preuves/tentatives-compte-ordinaire.txt` |
| P7 | C5 — Preuves | Purge des règles d'audit (auditctl -D) | PASS | refusé au compte ordinaire : You must be root to run this program. | `10-protection-preuves/tentatives-compte-ordinaire.txt` |
| P8 | C5 — Preuves | Arrêt de l'audit (auditctl -e 0) | PASS | refusé au compte ordinaire : You must be root to run this program. | `10-protection-preuves/tentatives-compte-ordinaire.txt` |
| P9 | C5 — Preuves | Modification d'une règle d'audit persistante | PASS | refusé au compte ordinaire : sh: 1: cannot create /etc/audit/rules.d/99-p12-finalisation.rules: Permission denied | `10-protection-preuves/tentatives-compte-ordinaire.txt` |
| P10 | C5 — Preuves | Ouverture en écriture du journal d'authentification | PASS | refusé au compte ordinaire : sh: 1: cannot create /var/log/auth.log: Permission denied | `10-protection-preuves/tentatives-compte-ordinaire.txt` |
| P-TRACE | C5 — Preuves | Tentatives d'altération tracées par auditd | PASS | 17 tentative(s) refusée(s) journalisée(s) (clé p12_access_denied) | `10-protection-preuves/tentatives-tracees.txt` |

## 9. Recommandations et mesures correctives

### Mesures correctives appliquées pendant la mission

- Paramètres noyau durcis (réseau, ptrace, BPF, dmesg) (`sysctl`, KRNL-6000) — PASS
- Interdiction des core dumps (`coredump`, KRNL-5820) — PASS
- Vieillissement des mots de passe, umask 027, coût du hachage (`login_defs`, AUTH-9230 AUTH-9286 AUTH-9328) — PASS
- Robustesse des mots de passe (pam_pwquality) (`pwquality`, AUTH-9262) — PASS
- Bannière légale (/etc/issue, /etc/issue.net) (`banner`, BANN-7126 BANN-7130) — PASS
- Durcissement du service SSH (`sshd`, SSH-7408) — PASS
- Modules noyau inutiles désactivés (`modprobe`, USB-1000 STRG-1846 NETW-3200) — PASS
- Permissions restrictives sur cron (`cron_perms`, FILE-7524 SCHD-7704) — PASS
- Répertoires personnels en 750 au plus (`home_perms`, HOME-9304) — PASS
- Comptabilité des processus et statistiques système (`accounting`, ACCT-9622 ACCT-9626) — PASS
- Vérification des paquets (debsums, apt-show-versions) (`pkg_tools`, PKGS-7370 PKGS-7394) — PASS
- Répertoires temporaires privés par utilisateur (`libpam_tmpdir`, DEB-0280) — PASS
- Pare-feu actif : refus par défaut, SSH autorisé (`firewall`, FIRE-4590) — PASS

### Plan d'action recommandé

| Priorité | Recommandation | Justification |
|---|---|---|
| Élevée | Rendre les règles d'audit immuables en production (`-e 2`, `AUDIT_IMMUTABLE=1`) | Empêche un attaquant devenu root de désactiver la traçabilité sans redémarrer (événement visible). |
| Élevée | Exporter les journaux d'audit hors de la machine (audisp-remote / rsyslog TLS vers un SIEM) | Une preuve stockée sur la machine compromise peut être détruite ; la centralisation la préserve. |
| Élevée | Conserver la base AIDE et son empreinte hors ligne (support en lecture seule ou serveur dédié) | Le scellement local détecte l'altération ; seule une copie externe permet de reconstruire la référence. |
| Moyenne | Ajouter `audit=1 audit_backlog_limit=8192` à la ligne de commande du noyau (GRUB) | Trace aussi les processus lancés avant le démarrage d'auditd. |
| Moyenne | Désactiver l'authentification SSH par mot de passe une fois les clés déployées | Supprime le risque de force brute ; non appliqué ici pour ne pas bloquer l'accès à la VM. |
| Moyenne | Appliquer les mises à jour de sécurité et activer unattended-upgrades | Corrige les vulnérabilités connues des paquets (PKGS-7392). |
| Faible | Intégrer les alertes `projet12-aide` (syslog) à la supervision | Une détection qui n'est lue par personne n'a pas de valeur opérationnelle. |
| Faible | AUTH-9229 — Méthode de hachage des mots de passe : yescrypt par défaut (robuste). Les comptes hachés avec un ancien algorithme seront re-hachés au prochain changement de mot de passe. | Constat Lynis résiduel. |
| Faible | BOOT-5122 — Mot de passe GRUB recommandé en production  | Constat Lynis résiduel. |
| Faible | BOOT-5264 — Durcissement des unités systemd (systemd-analyze security) : travail service par service, hors périmètre du test. | Constat Lynis résiduel. |
| Faible | DEB-0811 — apt-listchanges utile pour la revue des mises à jour en production. | Constat Lynis résiduel. |
| Faible | HRDN-7222 — Restreindre l'accès aux compilateurs en production  | Constat Lynis résiduel. |
| Faible | HRDN-7230 — Scanner de logiciels malveillants (rkhunter, ClamAV) complémentaire d'AIDE. | Constat Lynis résiduel. |
| Faible | LOGG-2154 — Centralisation des journaux (rsyslog/SIEM) : traitée dans le Projet 13 (audit global). | Constat Lynis résiduel. |
| Faible | PKGS-7346 — Purge des paquets désinstallés (dpkg --purge) lors de la maintenance. | Constat Lynis résiduel. |
| Faible | PKGS-7392 — Mises à jour de sécurité disponibles : à appliquer (non faites ici pour garder un audit reproductible). | Constat Lynis résiduel. |
| Moyenne | Étendre les règles auditd aux fichiers modifiés sans trace : /etc/group- /etc/gshadow- /etc/passwd- /etc/shadow- /etc/subgid- /etc/subuid- | Angle mort révélé par la corrélation AIDE ↔ auditd. |

## 10. Conclusion

La mission montre qu'un serveur Linux correctement équipé d'AIDE et d'auditd est capable de **détecter** une altération même furtive, de **l'attribuer** à l'utilisateur d'origine malgré l'usage de `sudo`, et de **préserver** les preuves contre un compte ordinaire. Lynis a objectivé le gain de la remédiation (indice 59 → 77). Les limites restantes — preuves conservées sur la machine elle-même, règles d'audit modifiables par root — relèvent d'une architecture de journalisation centralisée, traitée dans le plan d'action.

## Lien du dépôt GitHub du projet

[https://github.com/S3nouy/projet12-audit-aide-auditd-lynis](https://github.com/S3nouy/projet12-audit-aide-auditd-lynis)

## Annexe — Preuves et vérification

Les preuves du run `20261217-174343-ssh01` sont exportées dans `evidence/20261217-174343-ssh01/`. Leur intégrité se vérifie par :

```bash
cd evidence/20261217-174343-ssh01
sha256sum -c MANIFEST.sha256
sha256sum MANIFEST.sha256   # = 187da27e7277ebfda15cc8fc4a791a7d7993302571807fe198438fb50b80e4f6
```

| Dossier de preuves | Contenu |
|---|---|
| `00-systeme/` | Inventaire initial : OS, comptes, ports, SUID/SGID, paquets |
| `01-lynis-avant/` | Rapport Lynis initial (référence) |
| `02-auditd/` | Règles chargées, auditd.conf, statut du noyau |
| `03-aide/` | Configuration AIDE, base initiale, empreinte, planification |
| `04-test34-aide/` | Test 34 : états avant/après, rapport AIDE, altération de la base |
| `05-test35-auditd/` | Test 35 : événements par clé (brut + lisible), aureport |
| `06-correlation/` | Incident simulé : détection AIDE, matrice de corrélation, chronologie |
| `07-remediation/` | Remédiations appliquées, configuration SSH effective, pare-feu |
| `08-gestion-changement/` | Contrôle AIDE post-remédiation, journal des mises à jour de la base |
| `09-lynis-apres/` | Rapport Lynis final, constats résolus / nouveaux |
| `10-protection-preuves/` | Tentatives d'altération par un compte ordinaire, permissions |
| `11-verification/` | Vérification des contrôles C1–C4 |
