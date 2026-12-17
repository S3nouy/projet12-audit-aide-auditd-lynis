# Méthodologie et choix techniques

Ce document justifie chaque choix de la mission. Il sert de base aux sections « Méthodologie » et
« Architecture » du rapport, et à la soutenance.

---

## 1. Démarche générale

| Phase | Objectif | Pourquoi dans cet ordre |
|---|---|---|
| Mesurer | Inventaire + Lynis initial | La référence doit précéder toute modification, sinon le gain mesuré est faux |
| Déployer | auditd puis AIDE | auditd d'abord : la création de la base AIDE est elle-même tracée (clé `aide_db`) |
| Tester | Tests 34, 35, scénario transverse | Démontrer chaque capacité isolément, puis leur complémentarité |
| Corriger | Remédiations ciblées | Chaque mesure est reliée à un identifiant Lynis précis |
| Gérer le changement | Contrôle AIDE puis mise à jour justifiée | Une remédiation est une modification : elle doit être détectée, puis validée |
| Re-mesurer | Lynis final, contrôles C1–C5 | Objectiver le résultat |
| Prouver | Scellement, rapport, export | Des preuves non scellées n'ont pas de valeur probante |

---

## 2. AIDE — contrôle d'intégrité

### Périmètre

| Chemin | Groupe | Justification |
|---|---|---|
| `/etc` | `P12_CRITIQUE` | Toute la configuration du système (comptes, sudo, PAM, SSH, cron) |
| `/boot` | `P12_CRITIQUE` | Noyau et initramfs : cible des bootkits |
| `/usr/bin`, `/usr/sbin`, `/usr/local` | `P12_CRITIQUE` | Binaires remplaçables par des versions piégées (ex. `ls`, `ps`, `sshd`) |
| Modules PAM (`…/security`) | `P12_CRITIQUE` | Un `pam_unix.so` modifié accepte un mot de passe universel : porte dérobée classique |
| `/usr/lib/systemd` | `P12_CRITIQUE` | Unités et générateurs : persistance au démarrage |
| `/usr/lib/modules` | `P12_PERMS` | Volume important, mis à jour par paquets signés : attributs seulement |
| `/root`, `/var/spool/cron` | `P12_CRITIQUE` | Clés SSH de root, tâches planifiées |
| `/var/log/auth.log` | `P12_JOURNAL` | Seule la **croissance** est normale ; une réduction trahit un effacement |

Exclusions : fichiers volatils légitimes (`/etc/mtab`, `/etc/adjtime`, `ld.so.cache`, historiques du shell),
pour qu'une alerte AIDE reste **significative**. Un outil qui alerte tous les jours n'est plus lu.

La configuration est installée à l'emplacement standard `/etc/aide/aide.conf` (l'original est sauvegardé) :
c'est là que la lisent les outils tiers, Lynis compris (FINT-4310, FINT-4316, FINT-4402).

### Attributs contrôlés (`P12_CRITIQUE`)

| Attribut | Détecte |
|---|---|
| `p` permissions | ajout d'un bit SUID, fichier rendu inscriptible par tous |
| `u`, `g` propriétaire, groupe | changement de propriété (prise de contrôle d'un fichier) |
| `i` inode, `n` liens | remplacement d'un fichier par un autre (même nom, objet différent) |
| `s` taille, `m` mtime | modification classique |
| `c` ctime | **modification furtive** : le ctime ne peut pas être remis à une date antérieure par `touch` |
| `sha512` | modification de contenu même à taille et date identiques |
| `acl`, `xattrs` | droits accordés par ACL POSIX ou attributs étendus, invisibles avec `ls -l` |

Le scénario **S6** du Test 34 le démontre : contenu modifié à taille égale, `mtime` restauré avec `touch -r`.
Seuls `sha512` et `ctime` révèlent l'altération.

### Cycle de vie de la base de référence

```mermaid
stateDiagram-v2
  [*] --> Création : aide --init
  Création --> Scellée : sha512sum + chattr +i
  Scellée --> Contrôle : timer quotidien / test
  Contrôle --> Scellée : empreinte OK, aucun écart
  Contrôle --> Alerte : écart détecté
  Contrôle --> Refus : empreinte de la base invalide (S7)
  Alerte --> Analyse
  Analyse --> MiseAJour : changement légitime et justifié
  Analyse --> Incident : changement non autorisé
  MiseAJour --> Scellée : aide --update + journal + rescellement
```

Chaque mise à jour est inscrite dans `journal-des-mises-a-jour.log` (date, auditeur, motif, empreintes avant/après).
**Limite assumée** : la base et son empreinte sont sur la machine auditée. Un attaquant root peut lever
`chattr +i`, remplacer la base et recalculer l'empreinte. La parade est une copie hors ligne de la base
(recommandation n° 3 du rapport).

---

## 3. auditd — traçabilité

### Catalogue des clés de recherche

| Clé | Événements | Question à laquelle elle répond |
|---|---|---|
| `identity` | `/etc/passwd`, `shadow`, `group`, `gshadow`, `opasswd`, `nsswitch.conf` | Qui a créé, modifié ou supprimé un compte ? |
| `pam_config`, `login_config` | `/etc/pam.d/`, `/etc/security/`, `login.defs` | L'authentification a-t-elle été affaiblie ? |
| `logins`, `session` | `lastlog`, `faillock`, `utmp`, `wtmp`, `btmp` | Les traces de connexion ont-elles été falsifiées ? |
| `sshd_config` | configuration SSH | L'accès distant a-t-il été ouvert ? |
| `scope` | `/etc/sudoers`, `/etc/sudoers.d/` | Qui s'est octroyé des droits d'administration ? |
| `priv_cmd` | exécution de `sudo`, `su`, `pkexec` | Qui a tenté de devenir root ? |
| `user_emulation` | `execve` avec `euid ≠ uid` | Quelle commande a été exécutée sous une autre identité ? |
| `privileged` | chaque binaire SUID/SGID (règles **générées**) | Quel programme privilégié a été lancé, par qui ? |
| `perm_mod` | `chmod`, `chown`, `setxattr`… | Qui a modifié des droits d'accès ? |
| `access` | ouvertures refusées (`EACCES`, `EPERM`) | Qui a tenté d'accéder à ce qui lui est interdit ? |
| `delete` | `unlink`, `rename` | Qui a supprimé ou renommé des fichiers ? |
| `mounts` | `mount`, `umount2` | Un support a-t-il été monté (exfiltration) ? |
| `modules` | `init_module`, `finit_module`, `delete_module`, `kmod` | Un module noyau (rootkit) a-t-il été chargé ? |
| `time-change` | `adjtimex`, `settimeofday`, `clock_settime`, `/etc/localtime` | L'horodatage des preuves a-t-il été faussé ? |
| `system-locale` | nom d'hôte, `/etc/hosts`, bannières, netplan | L'identité réseau a-t-elle été modifiée ? |
| `MAC-policy` | AppArmor | Le contrôle d'accès obligatoire a-t-il été affaibli ? |
| `cron`, `systemd_units` | tâches planifiées, unités | Une persistance a-t-elle été installée ? |
| `sysctl` | paramètres noyau | Le durcissement a-t-il été annulé ? |
| `audit_config`, `audit_tools`, `audit_log_tamper` | configuration, outils et journaux d'audit | **Quelqu'un a-t-il tenté d'aveugler l'audit ?** |
| `aide_config`, `aide_db`, `aide_exec` | configuration, base et binaire AIDE | **Quelqu'un a-t-il tenté de falsifier la référence ?** |
| `p12_watch`, `p12_access_denied`, `p12_evidence` | règles propres au laboratoire | Scénarios de test et magasin de preuves |

### Choix de conception

- **`--loginuid-immutable`** : l'`auid` (utilisateur d'origine) ne peut plus être modifié après la connexion.
  Une action faite via `sudo` reste attribuée à la personne, pas à « root ».
- **Filtre `auid>=1000 auid!=unset`** sur les règles volumineuses : on trace les **personnes**, pas les
  démons système, ce qui garde les journaux exploitables.
- **Chemins absents filtrés** à l'installation : chaque règle chargée correspond à un objet réel ;
  les exclusions sont documentées dans le fichier de règles (`## [ignoré : chemin absent]`).
- **Option `-i`** : une règle invalide sur une architecture (ex. `open` n'existe pas en arm64) n'empêche pas le
  chargement des autres.
- **`-e 1` par défaut, `-e 2` en option** : `-e 2` rend les règles immuables jusqu'au redémarrage. Indispensable en
  production, mais il empêcherait de relancer la mission ; le compromis est documenté et vérifié (`V2.2`).

### auditd.conf

| Paramètre | Valeur | Raison |
|---|---|---|
| `log_format` | `ENRICHED` | UID et appels système traduits : preuves lisibles hors de la machine |
| `name_format` | `HOSTNAME` | Corrélation possible entre plusieurs serveurs |
| `log_group` | `root` | Seul root lit les journaux (C5) |
| `max_log_file` × `num_logs` | 50 Mo × 10 | 500 Mo d'historique, rotation automatique |
| `max_log_file_action` | `ROTATE` | Pas d'écrasement silencieux |
| `space_left_action` | `SYSLOG` | Alerte avant saturation |
| `admin_space_left_action`, `disk_full_action` | `SUSPEND` | Ne jamais écrire de journaux tronqués ; l'arrêt de l'écriture est lui-même visible |

---

## 4. Lynis — triage des constats

Lynis applique des recommandations **génériques**. L'auditeur doit qualifier chaque constat dans le contexte de
la machine. Les décisions sont versionnées dans `config/lynis/triage.csv` :

| Décision | Critère | Exemple |
|---|---|---|
| **CORRIGÉ** | Constat applicable, traité pendant la mission | `KRNL-6000` : paramètres sysctl durcis |
| **CONTEXTUEL** | La recommandation ne s'applique pas au rôle ou à l'environnement | `USB-3000` : USBGuard sur une VM sans port USB |
| **À PLANIFIER** | Applicable, mais hors du périmètre ou du temps de la mission | `PKGS-7392` : mises à jour, volontairement non appliquées pour garder un audit reproductible |
| **À ANALYSER** | Nécessite un examen humain des données de la machine | `AUTH-9284` : comptes verrouillés |
| **RISQUE ACCEPTÉ** | Applicable, consciemment non traité | — |

**Aucun test n'est désactivé** (`skip-test`) : désactiver des tests ferait monter l'indice sans améliorer la
sécurité. L'indice publié est donc honnête, et l'écart restant est expliqué ligne par ligne.

---

## 5. Chaîne de conservation des preuves

1. **Collecte** : chaque preuve est produite par `ev_cmd`, qui enregistre la commande exacte, l'horodatage,
   l'hôte, la sortie complète et le code retour.
2. **Stockage** : `/var/lib/projet12/evidence/<run>/`, répertoire racine en 0700 ; toute écriture est tracée
   (clé `p12_evidence`).
3. **Scellement** : manifeste SHA-256 de chaque fichier, empreinte du manifeste inscrite dans un registre
   séparé, puis `chattr +i` (même root doit lever l'attribut pour modifier, ce qui est tracé).
4. **Export** : copie dans le dépôt Git ; le correcteur vérifie avec `sha256sum -c MANIFEST.sha256`.
5. **Historique** : les commits Git ajoutent une couche d'horodatage externe.

---

## 6. Référentiels

- CIS Ubuntu Linux 24.04 LTS Benchmark — sections *Configure System Accounting (auditd)* et *Filesystem Integrity Checking*
- ANSSI — *Recommandations de sécurité relatives à un système GNU/Linux* (ANSSI-BP-028)
- Pages de manuel : `aide.conf(5)`, `auditctl(8)`, `audit.rules(7)`, `auditd.conf(5)`, `ausearch(8)`, `lynis(8)`
- Règles d'exemple du projet audit (`/usr/share/doc/auditd/examples/rules/`)

---

## 7. Limites et pistes d'amélioration

| Limite | Conséquence | Piste |
|---|---|---|
| Base AIDE et journaux stockés localement | Un root malveillant peut les détruire | Export vers un SIEM (`audisp-remote`), copie hors ligne de la base |
| Règles d'audit modifiables (`-e 1`) | Un root peut désactiver l'audit (événement tracé, mais après coup) | `AUDIT_IMMUTABLE=1` en production |
| `audit=1` absent du noyau | Processus antérieurs à auditd non tracés | Paramètre GRUB |
| AIDE périodique, pas temps réel | Fenêtre entre deux contrôles | auditd couvre le temps réel ; fréquence ajustable (`AIDE_TIMER_ONCALENDAR`) |
| Fichiers de sauvegarde `/etc/*-` et `subuid`/`subgid` non tracés par auditd | Angles morts révélés par la corrélation | Règles complémentaires (recommandation du rapport) |
