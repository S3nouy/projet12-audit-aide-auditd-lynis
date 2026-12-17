#!/usr/bin/env bash
# =============================================================================
#  Étapes 4 à 6 — Tests d'audit
#    Test 34 : modifier des fichiers surveillés → détection AIDE
#    Test 35 : actions administratives contrôlées → événements auditd
#    Scénario transverse : incident simulé, AIDE détecte / auditd attribue
# =============================================================================

# Recherche ausearch depuis la marque AUDIT_TS (toujours lire les journaux,
# même quand l'entrée standard n'est pas un terminal : CI, systemd…)
ausearch_since() { ausearch --input-logs -ts "${AUDIT_TS[@]}" "$@" 2>/dev/null || true; }

# audit_collect <clé> <préfixe de preuve> → affiche le nombre d'événements
audit_collect() {
  local key="$1" rel="$2"
  mkdir -p "$(dirname "$EV/$rel")"
  ausearch_since -k "$key" -i            > "$EV/$rel.brut.log"
  ausearch_since -k "$key" --format text > "$EV/$rel.lisible.txt"
  grep -c '^----' "$EV/$rel.brut.log" || true
}

# =============================================================================
#  TEST 34 — Détection AIDE
# =============================================================================
step_test_aide() {
  log_step "Test 34 — modifications contrôlées et détection par AIDE"
  [[ -f "$AIDE_DB" ]] || die "Base AIDE absente : lancer d'abord « ./projet12.sh aide »"
  local d="04-test34-aide" W="$P12_WATCH_DIR"
  mkdir -p "$EV/$d"

  # État avant modification (preuve)
  ev_cmd "$d/etat-avant.txt" bash -c "ls -la --time-style=full-iso '$W' '$W/conf.d'; sha256sum '$W'/*.* '$W'/conf.d/*" || true

  # --- Scénarios de modification -------------------------------------------------
  log_info "S1 — altération du contenu d'une configuration critique"
  sed -i 's/^admin_users .*/admin_users    = admin,attaquant/; s/^debug .*/debug          = true/' "$W/application.conf"

  log_info "S2 — ajout du bit SUID sur un script d'administration (élévation de privilèges)"
  chmod 4755 "$W/sauvegarde.sh"

  log_info "S3 — dépôt d'un fichier caché (porte dérobée simulée, inoffensive)"
  printf '#!/bin/sh\n# Fichier de test Projet 12 — simule un implant\necho test\n' > "$W/conf.d/.maj-cache.sh"
  chmod 0755 "$W/conf.d/.maj-cache.sh"

  log_info "S4 — suppression d'un fichier de référence"
  rm -f "$W/reference.txt"

  log_info "S5 — persistance dans /etc/cron.d (fichier système réel)"
  printf '# Fichier de test Projet 12 — persistance simulée\n*/30 * * * * root /bin/true\n' > /etc/cron.d/p12-persistance-test
  chmod 0644 /etc/cron.d/p12-persistance-test

  log_info "S6 — modification furtive : même taille, date de modification restaurée"
  local f="$W/conf.d/connexion.ini" ref
  ref="$(mktemp)"; touch -r "$f" "$ref"
  sed -i 's/prod/test/' "$f"          # même longueur → taille identique
  touch -r "$ref" "$f"; rm -f "$ref"  # mtime d'origine restaurée (anti-forensique)

  ev_cmd "$d/etat-apres-modifications.txt" bash -c "ls -la --time-style=full-iso '$W' '$W/conf.d' /etc/cron.d/p12-persistance-test" || true

  # --- Contrôle d'intégrité ---------------------------------------------------------
  local t0=$SECONDS rc=0
  aide_check "$d/rapport-aide.txt" || rc=$?
  local dur=$((SECONDS - t0)) R="$EV/$d/rapport-aide.txt"
  log_info "Contrôle AIDE terminé en ${dur}s — code de sortie $rc (1=ajout, 2=suppression, 4=modification)"

  local added removed changed
  added="$(aide_section "$R" Added)"; removed="$(aide_section "$R" Removed)"; changed="$(aide_section "$R" Changed)"
  local ok=0 total=6
  _t34() { # id titre liste chemin
    if grep -qxF -- "$4" <<< "$3"; then
      record_result "$1" "C1 — AIDE" "PASS" "$2" "détecté : $4" "$d/rapport-aide.txt"; ok=$((ok+1))
    else
      record_result "$1" "C1 — AIDE" "FAIL" "$2" "NON détecté : $4" "$d/rapport-aide.txt"
    fi
  }
  _t34 "T34-S1" "Altération de contenu"                    "$changed" "$W/application.conf"
  _t34 "T34-S2" "Ajout du bit SUID (permissions)"           "$changed" "$W/sauvegarde.sh"
  _t34 "T34-S3" "Fichier caché ajouté"                      "$added"   "$W/conf.d/.maj-cache.sh"
  _t34 "T34-S4" "Fichier supprimé"                          "$removed" "$W/reference.txt"
  _t34 "T34-S5" "Persistance cron ajoutée dans /etc"        "$added"   "/etc/cron.d/p12-persistance-test"
  _t34 "T34-S6" "Modification furtive (taille et mtime identiques)" "$changed" "$W/conf.d/connexion.ini"

  # Détail : pour S6, prouver que seule l'empreinte/ctime trahit la modification
  awk '/^File: .*connexion\.ini$/{f=1} f{print} f&&/^$/{exit}' "$R" > "$EV/$d/detail-modification-furtive.txt" || true

  local st="FAIL"; (( ok == total && rc >= 1 && rc <= 7 )) && st="PASS"
  record_result "T34" "C1 — AIDE" "$st" "Test 34 — détection AIDE" \
    "$ok/$total scénarios détectés en ${dur}s (code AIDE $rc)" "$d/rapport-aide.txt"

  # --- S7 : altération de la base de référence elle-même ----------------------------
  test_aide_db_tampering "$d"

  # --- Retour à l'état nominal ---------------------------------------------------------
  log_info "Retour à l'état nominal et mise à jour contrôlée de la base"
  rm -f /etc/cron.d/p12-persistance-test "$W/conf.d/.maj-cache.sh"
  prepare_watch_dir
  aide_update "Fin du Test 34 — fichiers de test restaurés" "$d/aide-mise-a-jour-apres-test.txt"
}

# S7 — Un attaquant remplace/modifie la base AIDE pour masquer ses traces.
# Le contrôle planifié doit refuser de s'exécuter et lever une alerte.
test_aide_db_tampering() {
  local d="$1" bak rc=0
  log_info "S7 — altération de la base de référence AIDE (masquage de traces)"
  bak="$(mktemp -p "$AIDE_DB_DIR" .sauvegarde-XXXX)"
  aide_unseal
  cp -a "$AIDE_DB" "$bak"
  printf 'altération' >> "$AIDE_DB"
  ev_cmd "$d/s7-controle-base-alteree.txt" /usr/local/sbin/projet12-aide-check || rc=$?
  # Restauration de la base authentique, puis rescellement
  mv -f "$bak" "$AIDE_DB"
  aide_seal
  if (( rc == 20 )) && aide_db_intact; then
    record_result "T34-S7" "C1 — AIDE" "PASS" "Altération de la base AIDE détectée" \
      "contrôle refusé (code 20) + alerte syslog « projet12-aide » ; base authentique restaurée" \
      "$d/s7-controle-base-alteree.txt"
  else
    record_result "T34-S7" "C1 — AIDE" "FAIL" "Altération de la base AIDE détectée" \
      "code $rc (20 attendu)" "$d/s7-controle-base-alteree.txt"
  fi
  { journalctl -t projet12-aide --no-pager -n 5 2>/dev/null || grep projet12-aide /var/log/syslog 2>/dev/null | tail -5; } \
    > "$EV/$d/s7-alerte-syslog.txt" || true
}

# =============================================================================
#  TEST 35 — Traçabilité auditd
# =============================================================================
step_test_auditd() {
  log_step "Test 35 — actions administratives contrôlées et traçabilité auditd"
  pgrep -x auditd >/dev/null || die "auditd n'est pas actif : lancer « ./projet12.sh auditd »"
  ensure_test_user
  local d="05-test35-auditd" W="$P12_WATCH_DIR"
  mkdir -p "$EV/$d"
  audit_mark
  printf 'Début des actions : %s %s\nloginuid de la session : %s\n' \
    "${AUDIT_TS[0]}" "${AUDIT_TS[1]}" "$(cat /proc/self/loginuid)" > "$EV/$d/contexte.txt"

  log_info "A1 — création, modification puis suppression d'un compte"
  useradd -M -s /usr/sbin/nologin -c "Projet12 compte temporaire" p12_temporaire
  usermod -c "Projet12 compte temporaire (modifie)" p12_temporaire
  userdel p12_temporaire

  log_info "A2 — modification de la politique sudo (ajout puis retrait d'une règle)"
  printf '# Projet12 - regle de test temporaire\n' > /etc/sudoers.d/p12-test
  chmod 0440 /etc/sudoers.d/p12-test
  visudo -cf /etc/sudoers.d/p12-test >/dev/null
  rm -f /etc/sudoers.d/p12-test

  log_info "A3 — compte non privilégié : lecture de /etc/shadow (doit être refusée)"
  as_test_user cat /etc/shadow >/dev/null 2>&1 && log_warn "Lecture de /etc/shadow AUTORISÉE : anomalie !"

  log_info "A4 — compte non privilégié : tentative d'élévation via sudo"
  as_test_user sudo -n true >/dev/null 2>&1 || true

  log_info "A5 — modification d'un fichier surveillé par root"
  echo "# Action administrative contrôlée — Test 35 — $(date '+%F %T')" >> "$W/application.conf"

  log_info "A6 — changement de permissions"
  chmod 0600 "$W/reference.txt"; chmod 0644 "$W/reference.txt"

  log_info "A7 — utilisation d'un outil d'administration de l'audit"
  auditctl -l >/dev/null
  sleep 2

  # --- Collecte et vérification ------------------------------------------------------
  local loginuid; loginuid="$(cat /proc/self/loginuid)"
  local ok=0 req=0
  _t35() { # id clé titre obligatoire(1/0)
    local n; n="$(audit_collect "$2" "$d/cle-$2")"
    if (( n > 0 )); then
      record_result "$1" "C2 — auditd" "PASS" "$3" "$n événement(s) — clé « $2 »" "$d/cle-$2.lisible.txt"
      (( $4 == 1 )) && ok=$((ok+1))
    elif (( $4 == 1 )); then
      record_result "$1" "C2 — auditd" "FAIL" "$3" "aucun événement — clé « $2 »" "$d/cle-$2.brut.log"
    else
      record_result "$1" "C2 — auditd" "INFO" "$3" \
        "aucun événement — clé « $2 » (règle filtrée sur auid ≥ 1000 ; session sans loginuid)" "$d/cle-$2.brut.log"
    fi
    (( $4 == 1 )) && req=$((req+1))
    return 0
  }
  # A3 / A4 : la clé dépend de l'ordre des règles et de l'implémentation de
  # sudo (sudo-rs, lien symbolique…). On confirme par une recherche par clé,
  # puis, à défaut, par l'identité du compte de test (preuve équivalente).
  local tuid; tuid="$(id -u "$P12_TEST_USER")"
  _t35_uid() { # id clé titre recherche-de-secours…
    local id="$1" key="$2" title="$3" base="$2"; shift 3
    local n; n="$(audit_collect "$key" "$d/cle-$base")"
    if (( n == 0 )); then
      ausearch_since "$@" -ui "$tuid" -i            > "$EV/$d/cle-$base.brut.log"
      ausearch_since "$@" -ui "$tuid" --format text > "$EV/$d/cle-$base.lisible.txt"
      n="$(grep -c '^----' "$EV/$d/cle-$base.brut.log" || true)"
      key="$key, confirmé par uid $tuid ($*)"
    fi
    req=$((req+1))
    if (( n > 0 )); then
      record_result "$id" "C2 — auditd" "PASS" "$title" "$n événement(s) — clé « $key »" "$d/cle-$base.lisible.txt"
      ok=$((ok+1))
    else
      record_result "$id" "C2 — auditd" "FAIL" "$title" "aucun événement pour le compte $P12_TEST_USER" "$d/cle-$base.brut.log"
    fi
  }
  _t35 "T35-A1" identity          "Comptes : création/modification/suppression" 1
  _t35 "T35-A2" scope             "Politique sudo modifiée"                       1
  _t35_uid "T35-A3" p12_access_denied "Accès refusé à un compte non privilégié"    --success no
  _t35_uid "T35-A4" priv_cmd          "Tentative d'élévation de privilèges (sudo)" -k user_emulation
  _t35 "T35-A5" p12_watch         "Modification d'un fichier surveillé"           1
  _t35 "T35-A7" audit_tools       "Utilisation des outils d'audit"                1
  if [[ "$loginuid" =~ ^[0-9]+$ && "$loginuid" -lt 4294967295 && "$loginuid" -ge 1000 ]]; then
    _t35 "T35-A6" perm_mod        "Changement de permissions (DAC)"               1
  else
    _t35 "T35-A6" perm_mod        "Changement de permissions (DAC)"               0
  fi

  # Imputabilité : qui a réellement agi derrière « sudo » ?
  local who
  who="$(ausearch_since -k identity -i | { grep -oE ' auid=[^ ]+' || true; } | sort | uniq -c | sort -rn | head -1 | awk '{print $2}' | cut -d= -f2)"
  if [[ -n "$who" && "$who" != "unset" ]]; then
    record_result "T35-IMP" "C2 — auditd" "PASS" "Imputabilité des actions" \
      "actions root imputées à l'utilisateur d'origine « $who » (auid conservé à travers sudo)" \
      "$d/cle-identity.brut.log"
  else
    record_result "T35-IMP" "C2 — auditd" "WARN" "Imputabilité des actions" \
      "auid non défini : exécution hors session de connexion (CI, cron). Lancer depuis une session SSH pour démontrer l'imputabilité." \
      "$d/contexte.txt"
  fi

  ev_cmd "$d/aureport-synthese.txt" aureport --input-logs -ts "${AUDIT_TS[@]}" --summary || true
  ev_cmd "$d/aureport-cles.txt"     aureport --input-logs -ts "${AUDIT_TS[@]}" -k --summary || true
  ev_cmd "$d/aureport-echecs.txt"   aureport --input-logs -ts "${AUDIT_TS[@]}" --failed --summary -i || true
  ev_cmd "$d/aureport-comptes.txt"  aureport --input-logs -ts "${AUDIT_TS[@]}" -m -i || true

  local st="FAIL"; (( ok == req )) && st="PASS"
  record_result "T35" "C2 — auditd" "$st" "Test 35 — traçabilité auditd" \
    "$ok/$req actions tracées avec leur clé" "$d/aureport-cles.txt"
}

# =============================================================================
#  SCÉNARIO TRANSVERSE — incident simulé : AIDE détecte, auditd attribue
# =============================================================================
step_correlation() {
  log_step "Scénario transverse — incident simulé, corrélation AIDE ↔ auditd"
  local d="06-correlation" W="$P12_WATCH_DIR"
  mkdir -p "$EV/$d"

  # Point de départ propre : les actions légitimes du Test 35 sont validées
  aide_update "Validation des actions administratives du Test 35" "$d/aide-validation-test35.txt"
  audit_mark

  log_info "Incident simulé : compte de porte dérobée + droits sudo + persistance cron"
  useradd -M -s /bin/bash -c "Service maintenance" svc_maint
  printf 'svc_maint ALL=(ALL) NOPASSWD:ALL\n' > /etc/sudoers.d/90-svc-maint
  chmod 0440 /etc/sudoers.d/90-svc-maint
  printf '# Persistance simulée (Projet 12)\n*/5 * * * * root %s/sauvegarde.sh\n' "$W" > /etc/cron.d/svc-maint
  chmod 0644 /etc/cron.d/svc-maint
  printf '# Ligne ajoutée lors de l incident simulé (commentaire inoffensif)\n' >> "$W/sauvegarde.sh"
  sleep 2

  # 1) Détection par AIDE
  local rc=0 R="$EV/$d/aide-detection-incident.txt"
  aide_check "$d/aide-detection-incident.txt" || rc=$?
  local detected
  detected="$( { aide_section "$R" Added; aide_section "$R" Removed; aide_section "$R" Changed; } | { grep -v '^/var/log/' || true; } | sort -u)"

  # 2) Attribution par auditd, fichier par fichier
  local tsv="$EV/$d/matrice-correlation.tsv" p n first covered=0 total=0
  printf 'fichier\tdetecte_par_aide\tevenements_auditd\tpremier_evenement\n' > "$tsv"
  while IFS= read -r p; do
    [[ -z "$p" ]] && continue
    total=$((total+1))
    n="$(ausearch_since -f "$p" --format csv | tail -n +2 | grep -c . || true)"
    first="$(ausearch_since -f "$p" --format text | head -1)"
    (( n > 0 )) && covered=$((covered+1))
    printf '%s\toui\t%s\t%s\n' "$p" "$n" "${first:-—}" >> "$tsv"
  done <<< "$detected"

  # 3) Chronologie de l'incident (hors activité des outils de la mission)
  ausearch_since --format text | { grep -vE 'aide|ausearch|aureport|auditctl|projet12' || true; } \
    > "$EV/$d/chronologie-incident.txt"
  { ausearch_since -k identity -i; ausearch_since -k scope -i; ausearch_since -k cron -i; } \
    > "$EV/$d/evenements-identite-sudo-cron.log"

  # 4) Verdict : les fichiers critiques doivent être détectés ET attribués
  local crit miss=() c
  crit=(/etc/passwd /etc/shadow /etc/group /etc/sudoers.d/90-svc-maint /etc/cron.d/svc-maint "$W/sauvegarde.sh")
  for c in "${crit[@]}"; do
    if ! grep -qxF -- "$c" <<< "$detected"; then
      miss+=("$c (non détecté par AIDE)")
    elif ! awk -F'\t' -v f="$c" '$1==f && $3>0 {ok=1} END{exit !ok}' "$tsv"; then
      miss+=("$c (sans événement auditd)")
    fi
  done
  local pct=0; (( total > 0 )) && pct=$(( 100 * covered / total ))
  if (( ${#miss[@]} == 0 )); then
    record_result "COR" "C1+C2 — Corrélation" "PASS" "Incident détecté par AIDE et attribué par auditd" \
      "${#crit[@]}/${#crit[@]} fichiers critiques corrélés ; couverture globale $covered/$total ($pct %)" \
      "$d/matrice-correlation.tsv"
  else
    record_result "COR" "C1+C2 — Corrélation" "FAIL" "Incident détecté par AIDE et attribué par auditd" \
      "lacunes : ${miss[*]}" "$d/matrice-correlation.tsv"
  fi
  # Fichiers détectés par AIDE mais sans règle auditd : constats d'amélioration
  awk -F'\t' 'NR>1 && $3==0 {print $1}' "$tsv" > "$EV/$d/angles-morts-auditd.txt"
  if [[ -s "$EV/$d/angles-morts-auditd.txt" ]]; then
    record_result "COR-GAP" "C1+C2 — Corrélation" "INFO" "Angles morts de la traçabilité" \
      "$(wc -l < "$EV/$d/angles-morts-auditd.txt") fichier(s) modifié(s) sans règle auditd : $(paste -sd' ' "$EV/$d/angles-morts-auditd.txt")" \
      "$d/angles-morts-auditd.txt"
  fi

  # 5) Réponse à incident : neutralisation et retour à la référence
  log_info "Neutralisation de l'incident simulé"
  userdel svc_maint
  rm -f /etc/sudoers.d/90-svc-maint /etc/cron.d/svc-maint
  prepare_watch_dir
  aide_update "Incident simulé neutralisé — compte, sudo et cron retirés" "$d/aide-apres-neutralisation.txt"
}
