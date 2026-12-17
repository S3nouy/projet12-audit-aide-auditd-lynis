#!/usr/bin/env bash
# =============================================================================
#  Étape 3 — Intégrité : AIDE, base de référence scellée, contrôle planifié
#  Étape 8 — Gestion du changement : contrôle post-remédiation + mise à jour
# =============================================================================

AIDE_DB="${AIDE_DB_DIR}/aide.db.gz"
AIDE_SEAL="${AIDE_DB_DIR}/aide.db.gz.sha512"
AIDE_CHANGELOG="${AIDE_DB_DIR}/journal-des-mises-a-jour.log"

# --- Rendu des gabarits ----------------------------------------------------------
render() {
  local src="$1" pam_dir
  pam_dir="$(dirname "$(find /usr/lib /lib -name pam_unix.so -print -quit 2>/dev/null)")"
  [[ "$pam_dir" == "." || -z "$pam_dir" ]] && pam_dir="/usr/lib/x86_64-linux-gnu/security"
  sed -e "s|@AIDE_DB_DIR@|$AIDE_DB_DIR|g" -e "s|@AIDE_CONF@|$AIDE_CONF|g" \
      -e "s|@AIDE_LOG_DIR@|$AIDE_LOG_DIR|g" -e "s|@PAM_DIR@|$pam_dir|g" \
      -e "s|@ONCALENDAR@|$AIDE_TIMER_ONCALENDAR|g" "$src"
}

# --- Scellement de la base de référence ---------------------------------------------
aide_seal() {
  chown root:root "$AIDE_DB"; chmod 0600 "$AIDE_DB"
  sha512sum "$AIDE_DB" > "$AIDE_SEAL"
  chmod 0600 "$AIDE_SEAL"
  if [[ "$EVIDENCE_IMMUTABLE" == "1" ]]; then
    chattr +i "$AIDE_DB" "$AIDE_SEAL" 2>/dev/null || log_warn "chattr +i non supporté sur ce système de fichiers"
  fi
}
aide_unseal() { chattr -i "$AIDE_DB" "$AIDE_SEAL" 2>/dev/null || true; }

# Vérifie que la base n'a pas été remplacée depuis son scellement
aide_db_intact() { [[ -f "$AIDE_SEAL" ]] && sha512sum --status -c "$AIDE_SEAL"; }

# aide_check <fichier de preuve relatif> — renvoie le code de sortie d'AIDE
#   0 = aucun écart ; bits 1/2/4 = ajout/suppression/modification ; ≥14 = erreur
aide_check() {
  local rel="$1" rc=0
  if ! aide_db_intact; then
    record_result "I-DB" "C1 — AIDE" "FAIL" "Intégrité de la base AIDE" \
      "la base ne correspond plus à son empreinte scellée — contrôle refusé" "$rel"
    return 99
  fi
  ev_cmd "$rel" aide --config "$AIDE_CONF" --check || rc=$?
  return "$rc"
}

# aide_update <justification> — mise à jour CONTRÔLÉE de la base de référence
# (vérification préalable de l'empreinte, journal des changements, rescellement)
aide_update() {
  local why="$1" rel="$2" rc=0 old_hash new_hash
  aide_db_intact || die "Mise à jour refusée : base AIDE altérée (empreinte invalide)"
  old_hash="$(cut -d' ' -f1 "$AIDE_SEAL")"
  ev_cmd "$rel" aide --config "$AIDE_CONF" --update || rc=$?
  (( rc < 14 )) || die "aide --update a échoué (code $rc) — voir $EV/$rel"
  aide_unseal
  mv -f "${AIDE_DB_DIR}/aide.db.new.gz" "$AIDE_DB"
  aide_seal
  new_hash="$(cut -d' ' -f1 "$AIDE_SEAL")"
  printf '%s | auditeur=%s | motif=%s | ancienne=%s… | nouvelle=%s…\n' \
    "$(_ts)" "${SUDO_USER:-root}" "$why" "${old_hash:0:16}" "${new_hash:0:16}" >> "$AIDE_CHANGELOG"
  chmod 0600 "$AIDE_CHANGELOG"
  log_ok "Base de référence mise à jour et rescellée (motif : $why)"
}

# Liste les chemins signalés dans une section du rapport AIDE
# aide_section <fichier> <Added|Removed|Changed>
aide_section() {
  awk -v s="$2 entries:" '
    $0 ~ "^"s {f=1; next}
    f && /^(Added|Removed|Changed) entries:|^Detailed information|^The attributes/ {f=0}
    f && /: \// {sub(/^[^:]*: /,""); print}
  ' "$1"
}

step_aide() {
  log_step "AIDE — déploiement du contrôle d'intégrité"
  apt_install aide
  mkdir -p "$AIDE_DB_DIR" "$AIDE_LOG_DIR" "$EV/03-aide"
  chmod 0700 "$AIDE_DB_DIR" "$AIDE_LOG_DIR"

  # Le contrôle quotidien générique de la distribution est remplacé par le
  # contrôle ciblé du projet (évite deux analyses concurrentes).
  if has_systemd && systemctl list-unit-files dailyaidecheck.timer >/dev/null 2>&1; then
    systemctl disable --now dailyaidecheck.timer >/dev/null 2>&1 || true
  fi

  ev_cmd 03-aide/version.txt aide --version || true
  mkdir -p /etc/aide /var/lib/aide
  # Surveillances auditd de la configuration, de la base et du binaire AIDE
  auditd_reload_rules
  ev_cmd 03-aide/regles-auditd-aide.txt bash -c "auditctl -l | grep -E 'aide'" || true

  # 1) Configuration dédiée
  backup_file "$AIDE_CONF"
  render "$P12_ROOT/config/aide/projet12-aide.conf.in" > "$AIDE_CONF"
  chmod 0600 "$AIDE_CONF"
  ev_copy "$AIDE_CONF" 03-aide/projet12-aide.conf
  if ev_cmd 03-aide/verification-configuration.txt aide --config "$AIDE_CONF" --config-check; then
    log_ok "Configuration AIDE valide"
  else
    die "Configuration AIDE invalide — voir $EV/03-aide/verification-configuration.txt"
  fi

  # 2) Répertoire de test : fichiers représentatifs d'un serveur
  prepare_watch_dir

  # 3) Base de référence initiale
  log_info "Création de la base de référence (1 à 4 minutes)…"
  aide_unseal
  local rc=0
  ev_cmd 03-aide/initialisation-base.txt aide --config "$AIDE_CONF" --init || rc=$?
  (( rc == 0 )) || die "aide --init a échoué (code $rc)"
  mv -f "${AIDE_DB_DIR}/aide.db.new.gz" "$AIDE_DB"
  aide_seal
  printf '%s | auditeur=%s | motif=%s\n' "$(_ts)" "${SUDO_USER:-root}" \
    "Création initiale de la base de référence" >> "$AIDE_CHANGELOG"
  cp "$AIDE_SEAL" "$EV/03-aide/empreinte-base-initiale.sha512"

  local entries
  entries=$(grep -iE 'number of entries' "$EV/03-aide/initialisation-base.txt" | grep -oE '[0-9]+' | head -1 || true)
  record_result "I0" "C1 — AIDE" "PASS" "Base de référence AIDE créée et scellée" \
    "${entries:-?} entrées, empreinte SHA-512 ${AIDE_SEAL##*/} (base 0600 root, répertoire 0700)" \
    "03-aide/initialisation-base.txt"

  # 4) Contrôle planifié (fréquence) : service + timer systemd
  render "$P12_ROOT/config/aide/projet12-aide-check.sh.in" > /tmp/p12-aide-check
  install_file /tmp/p12-aide-check /usr/local/sbin/projet12-aide-check 0750
  rm -f /tmp/p12-aide-check
  install_file "$P12_ROOT/config/systemd/projet12-aide-check.service" \
               /etc/systemd/system/projet12-aide-check.service 0644
  render "$P12_ROOT/config/systemd/projet12-aide-check.timer.in" > /tmp/p12-aide.timer
  install_file /tmp/p12-aide.timer /etc/systemd/system/projet12-aide-check.timer 0644
  rm -f /tmp/p12-aide.timer
  if has_systemd; then
    systemctl daemon-reload
    systemctl enable --now projet12-aide-check.timer >/dev/null 2>&1 || true
    ev_cmd 03-aide/planification.txt systemctl list-timers projet12-aide-check.timer --no-pager || true
  else
    log_warn "systemd absent : planification non activée (timer installé)"
  fi

  # Base de référence de nouveau intacte et donc contrôlable
  if aide_db_intact; then
    record_result "I1" "C1 — AIDE" "PASS" "Empreinte de la base vérifiable" \
      "sha512sum -c sur la base scellée : OK" "03-aide/empreinte-base-initiale.sha512"
  fi
}

prepare_watch_dir() {
  mkdir -p "$P12_WATCH_DIR/conf.d"
  cat > "$P12_WATCH_DIR/application.conf" <<'EOF'
# Configuration critique d'une application métier (fichier de test Projet 12)
listen_address = 127.0.0.1
listen_port    = 8443
admin_users    = admin
debug          = false
EOF
  cat > "$P12_WATCH_DIR/sauvegarde.sh" <<'EOF'
#!/bin/sh
# Script d'administration exécuté par cron (fichier de test Projet 12)
tar -czf /var/backups/app-$(date +%F).tar.gz /opt/projet12/surveille/conf.d
EOF
  echo "base_de_donnees=prod ; utilisateur=app" > "$P12_WATCH_DIR/conf.d/connexion.ini"
  echo "Données de référence — ne pas modifier" > "$P12_WATCH_DIR/reference.txt"
  chown -R root:root "$P12_WATCH_DIR"
  chmod 0755 "$P12_WATCH_DIR" "$P12_WATCH_DIR/conf.d"
  chmod 0644 "$P12_WATCH_DIR/application.conf" "$P12_WATCH_DIR/reference.txt"
  chmod 0750 "$P12_WATCH_DIR/sauvegarde.sh"
  chmod 0640 "$P12_WATCH_DIR/conf.d/connexion.ini"
}

step_aide_change() {
  log_step "AIDE — gestion du changement après remédiation"
  local rc=0 rel="08-gestion-changement/aide-controle-post-remediation.txt"
  aide_check "$rel" || rc=$?
  if (( rc >= 14 )); then
    record_result "I3" "C1 — AIDE" "FAIL" "Contrôle post-remédiation" "erreur AIDE (code $rc)" "$rel"
    return 0
  fi
  local n
  n=$( { aide_section "$EV/$rel" Added; aide_section "$EV/$rel" Removed; aide_section "$EV/$rel" Changed; } | sort -u | wc -l)
  { aide_section "$EV/$rel" Added   | sed 's/^/AJOUT        /'
    aide_section "$EV/$rel" Removed | sed 's/^/SUPPRESSION  /'
    aide_section "$EV/$rel" Changed | sed 's/^/MODIFICATION /'
  } > "$EV/08-gestion-changement/fichiers-modifies-par-la-remediation.txt"
  if (( n > 0 )); then
    record_result "I3" "C1 — AIDE" "PASS" "Remédiation détectée par AIDE (traçabilité du changement)" \
      "$n fichier(s) modifié(s) par la remédiation détecté(s) avant validation" \
      "08-gestion-changement/fichiers-modifies-par-la-remediation.txt"
  else
    record_result "I3" "C1 — AIDE" "INFO" "Contrôle post-remédiation" \
      "aucun écart (remédiation désactivée ?)" "$rel"
  fi
  aide_update "Validation des changements de la remédiation (Test 36)" \
              08-gestion-changement/aide-mise-a-jour-base.txt

  # Après validation, le système doit être conforme à la nouvelle référence
  rc=0
  aide_check 08-gestion-changement/aide-controle-apres-validation.txt || rc=$?
  local residual
  residual=$( { aide_section "$EV/08-gestion-changement/aide-controle-apres-validation.txt" Added
                aide_section "$EV/08-gestion-changement/aide-controle-apres-validation.txt" Removed
                aide_section "$EV/08-gestion-changement/aide-controle-apres-validation.txt" Changed
              } | { grep -vE '^/var/log/' || true; } | sort -u | wc -l)
  if (( residual == 0 )); then
    record_result "I4" "C1 — AIDE" "PASS" "Conformité à la nouvelle référence" \
      "aucun écart hors journaux après validation du changement (code AIDE $rc)" \
      "08-gestion-changement/aide-controle-apres-validation.txt"
  else
    record_result "I4" "C1 — AIDE" "WARN" "Conformité à la nouvelle référence" \
      "$residual écart(s) résiduel(s) — activité système concurrente ?" \
      "08-gestion-changement/aide-controle-apres-validation.txt"
  fi
  cp "$AIDE_CHANGELOG" "$EV/08-gestion-changement/journal-des-mises-a-jour.log"
}
