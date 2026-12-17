# Préparation à la soutenance

Questions qu'un jury pose fréquemment sur ce sujet, avec les éléments de réponse et la preuve à montrer.
Reformulez avec vos propres mots : le jury évalue votre compréhension, pas votre mémoire.

---

## Les outils

**1. Quelle est la différence entre AIDE et auditd ? Pourquoi les deux ?**
AIDE compare périodiquement l'état des fichiers à une référence : il répond à « **qu'est-ce qui a changé** ? ».
auditd enregistre en temps réel les événements au niveau du noyau : il répond à « **qui a fait quoi, quand, avec
quelle commande** ? ». AIDE seul détecte sans attribuer ; auditd seul trace, mais sans vue d'ensemble de l'état.
→ *Preuve* : `evidence/<run>/06-correlation/matrice-correlation.tsv`.

**2. Pourquoi Lynis en plus ?**
AIDE et auditd détectent et tracent ; Lynis évalue la **configuration** (surface d'attaque). C'est la mesure
objective, avant / après, de l'effet des remédiations (Test 36).

**3. Que signifie l'indice de durcissement Lynis ? Est-ce un score de sécurité ?**
C'est un indicateur de conformité à des bonnes pratiques génériques, pondéré par test. Il ne mesure pas le
risque réel : un constat « contextuel » le fait baisser sans représenter de danger. D'où le triage.

## AIDE

**4. Que se passe-t-il si un attaquant modifie la base AIDE pour cacher ses traces ?**
C'est le scénario S7. La base est scellée par une empreinte SHA-512 vérifiée **avant chaque contrôle** : une
base falsifiée provoque le **refus du contrôle et une alerte syslog** (code 20), et non un faux « aucun changement ».
Limite : un root peut aussi recalculer l'empreinte. D'où la recommandation d'une copie hors ligne.

**5. Comment AIDE détecte-t-il une modification si l'attaquant remet la date de modification d'origine ?**
Scénario S6. `touch` peut restaurer le `mtime`, mais pas le `ctime` (géré par le noyau), et l'empreinte SHA-512
change dès qu'un octet change, même à taille égale.
→ *Preuve* : `04-test34-aide/detail-modification-furtive.txt`.

**6. Pourquoi ne pas surveiller tout le disque ?**
Trop de faux positifs (journaux, caches, fichiers temporaires) : les alertes ne seraient plus lues. Le périmètre
cible ce qu'un attaquant modifie pour persister ou élever ses privilèges (`/etc`, binaires, PAM, `/boot`, cron).

**7. Comment intégrer une mise à jour légitime sans perdre la valeur de la base ?**
Gestion du changement (étape 8) : contrôle → analyse des écarts → `aide --update` → vérification de l'empreinte
avant mise à jour → rescellement → motif inscrit dans le journal des mises à jour.

## auditd

**8. Qu'est-ce que l'`auid` et pourquoi est-il important ?**
L'*audit user ID* est l'identifiant de l'utilisateur qui s'est connecté. Il est conservé à travers `sudo` et `su`
(et rendu immuable par `--loginuid-immutable`). Une action faite « en root » reste attribuée à la personne réelle.
→ *Preuve* : `T35-IMP` et `05-test35-auditd/cle-identity.lisible.txt`.

**9. Différence entre une règle `-w` et une règle `-a always,exit` ?**
`-w` surveille un chemin (fichier ou répertoire) ; `-a` filtre des appels système selon des critères (`arch`,
`auid`, code de retour…). Exemple : les accès refusés (`exit=-EACCES`) ne sont exprimables qu'avec `-a`.

**10. Pourquoi deux règles, `arch=b64` et `arch=b32` ?**
Un programme 32 bits sur un noyau 64 bits utilise une autre table d'appels système. Sans la règle `b32`, un
attaquant pourrait contourner l'audit avec un binaire 32 bits.

**11. Un administrateur peut-il désactiver auditd ?**
Oui avec `-e 1` (par défaut ici), mais l'action est tracée (clés `audit_tools`, `audit_config`). Avec `-e 2`
(`AUDIT_IMMUTABLE=1`), les règles sont figées jusqu'au redémarrage, et un redémarrage est visible.

**12. Que se passe-t-il si le disque est plein ?**
`disk_full_action = SUSPEND` : auditd cesse d'écrire plutôt que de produire des journaux incomplets ; l'alerte
`space_left_action = SYSLOG` prévient avant. `-f 1` signale toute perte d'événement au noyau.

## Lynis et remédiation

**13. Pourquoi tous les constats Lynis ne sont-ils pas corrigés ?**
Un audit ne consiste pas à suivre aveuglément un outil. Chaque constat est trié : corrigé, contextuel, à planifier
ou à analyser, **avec une justification**. Exemple : un mot de passe GRUB est pertinent en production mais risqué
en laboratoire.
→ *Preuve* : `config/lynis/triage.csv`, section 7 du rapport.

**14. Avez-vous désactivé des tests pour améliorer le score ?**
Non : aucun `skip-test`. L'indice n'est pas gonflé ; l'écart restant est expliqué.

**15. Pourquoi ne pas avoir désactivé l'authentification SSH par mot de passe ?**
Risque de blocage de l'accès à la VM. C'est une recommandation documentée, à appliquer après déploiement des
clés. Même logique pour le pare-feu : le port SSH réel est autorisé avant l'activation.

## Preuves

**16. Comment prouvez-vous que vos preuves n'ont pas été modifiées après coup ?**
Manifeste SHA-256 de chaque fichier, empreinte du manifeste inscrite dans un registre séparé, attribut immuable,
historique Git. Démonstration en direct : `sudo ./projet12.sh verify-seal`.

**17. Un utilisateur ordinaire peut-il effacer ses traces ?**
Non : 10 tentatives refusées (lecture et écriture des journaux, de la base AIDE, des règles, arrêt de l'audit),
et **chaque tentative est elle-même journalisée** (`P-TRACE`).

## Limites (le jury apprécie qu'on les connaisse)

**18. Quelles sont les limites de votre dispositif ?**
Preuves stockées sur la machine auditée ; règles modifiables par root par défaut ; AIDE non temps réel ;
`audit=1` absent du noyau ; angles morts révélés par la corrélation (`/etc/subuid`, fichiers `/etc/*-`).
Chacune fait l'objet d'une recommandation chiffrée en priorité dans le rapport.

---

## Démonstration en direct (3 minutes)

```bash
vagrant ssh
cd /vagrant
# 1. Une modification non autorisée…
echo "debug = true" | sudo tee -a /opt/projet12/surveille/application.conf
# 2. …est détectée par AIDE
sudo aide --config /etc/aide/aide.conf --check | grep -A6 'Changed entries'
# 3. …et attribuée par auditd
sudo ausearch -k p12_watch -ts recent --format text | tail -3
# 4. Les preuves sont intactes
sudo ./projet12.sh verify-seal
```
