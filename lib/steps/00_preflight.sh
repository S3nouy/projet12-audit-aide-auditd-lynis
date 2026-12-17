#!/usr/bin/env bash
# =============================================================================
#  Étape 0 — Pré-requis et inventaire du système audité
# =============================================================================

step_preflight() {
  log_step "Étape 0 — Pré-requis et inventaire du système"
  log_info "Système : $OS_NAME — noyau $(uname -r) — $(systemd-detect-virt 2>/dev/null || echo 'virt inconnue')"

  case "$OS_ID:$OS_VERSION" in
    ubuntu:22.04|ubuntu:24.04|ubuntu:26.04|debian:12|debian:13) log_ok "Distribution validée" ;;
    *) log_warn "Version non testée ($OS_NAME) — l'exécution continue" ;;
  esac

  # Espace disque : AIDE + journaux + preuves
  local free_mb
  free_mb=$(df -Pm /var | awk 'NR==2{print $4}')
  if (( free_mb < 1500 )); then
    log_warn "Espace libre sur /var faible : ${free_mb} Mo (1,5 Go recommandés)"
  else
    log_ok "Espace libre sur /var : ${free_mb} Mo"
  fi

  apt_install python3 acl e2fsprogs coreutils findutils procps iproute2

  # Le noyau doit exposer le sous-système d'audit
  if [[ -r /proc/self/loginuid ]]; then
    log_ok "Sous-système d'audit du noyau disponible"
  else
    log_warn "/proc/self/loginuid absent : noyau sans CONFIG_AUDIT ? (conteneur ?)"
  fi
  if systemd-detect-virt --container --quiet 2>/dev/null; then
    log_warn "Exécution dans un conteneur : auditd peut être limité. Utiliser une VM (voir Vagrantfile)."
  fi

  # Synchronisation horaire : indispensable à la valeur probante des journaux
  local ntp
  ntp=$(timedatectl show -p NTPSynchronized --value 2>/dev/null || echo "inconnu")
  if [[ "$ntp" == "yes" ]]; then
    log_ok "Horloge synchronisée (NTP)"
  else
    log_warn "Horloge non synchronisée (NTPSynchronized=$ntp) — l'horodatage des preuves est moins fiable"
  fi

  log_info "Inventaire du système → $EV/00-systeme/"
  ev_cmd 00-systeme/os-release.txt        cat /etc/os-release || true
  ev_cmd 00-systeme/uname.txt             uname -a || true
  ev_cmd 00-systeme/heure.txt             timedatectl || true
  ev_cmd 00-systeme/disques.txt           df -hT -x tmpfs -x devtmpfs || true
  ev_cmd 00-systeme/reseau.txt            ip -brief address || true
  ev_cmd 00-systeme/ports-ecoute.txt      ss -tulpn || true
  ev_cmd 00-systeme/services-actifs.txt   systemctl list-units --type=service --state=running --no-pager --no-legend || true
  ev_cmd 00-systeme/comptes-shell.txt     awk -F: '$7 !~ /(nologin|false)$/ {print $1":"$3":"$6":"$7}' /etc/passwd || true
  ev_cmd 00-systeme/groupes-privilegies.txt getent group sudo adm root wheel || true
  ev_cmd 00-systeme/fichiers-suid-sgid.txt find / -xdev -type f -perm /6000 -printf '%M %u:%g %p\n' || true
  ev_cmd 00-systeme/paquets.txt           dpkg-query -W -f='${Package}\t${Version}\n' || true
  record_result "P0-1" "Pré-requis" "INFO" "Inventaire du système collecté" \
    "$(wc -l < "$EV/00-systeme/paquets.txt") paquets, $(grep -c '^-' "$EV/00-systeme/fichiers-suid-sgid.txt" || true) fichiers SUID/SGID" \
    "00-systeme/"
}

step_status() {
  log_step "État — run $RUN_ID"
  log_info "Preuves : $EV"
  local s
  for s in auditd projet12-aide-check.timer; do
    printf '  %-28s %s\n' "$s" "$(systemctl is-active "$s" 2>/dev/null || true)"
  done
  if have auditctl; then
    printf '  %-28s %s\n' "Règles auditd chargées" "$(auditctl -l 2>/dev/null | grep -vc '^No rules' || true)"
  fi
  [[ -f "$EV/results.jsonl" ]] && summary
}

step_rollback() {
  log_step "Retour arrière — restauration des fichiers d'origine"
  local idx="$P12_BACKUP_DIR/index.tsv" f state n=0
  [[ -s "$idx" ]] || { log_info "Aucune modification enregistrée."; return 0; }
  while IFS=$'\t' read -r f state; do
    if [[ "$state" == "PRESENT" ]]; then
      cp -a "$P12_BACKUP_DIR/files$f" "$f" && n=$((n+1))
    else
      rm -f -- "$f" && n=$((n+1))
    fi
  done < "$idx"
  mv "$idx" "$idx.restored-$(date +%s)"
  # Permissions d'origine (cron) et pare-feu
  if [[ -f "$P12_BACKUP_DIR/permissions-origine.tsv" ]]; then
    local mode
    while IFS=$'\t' read -r f mode; do
      if [[ -e "$f" ]]; then chmod "$mode" "$f"; fi
    done < "$P12_BACKUP_DIR/permissions-origine.tsv"
    mv "$P12_BACKUP_DIR/permissions-origine.tsv" "$P12_BACKUP_DIR/permissions-origine.tsv.restored-$(date +%s)"
  fi
  have ufw && ufw --force disable >/dev/null 2>&1 || true
  sysctl --system >/dev/null 2>&1 || true
  if have sshd && sshd -t 2>/dev/null; then
    systemctl try-reload-or-restart ssh 2>/dev/null || true
  fi
  if have augenrules; then augenrules --load >/dev/null 2>&1 || true; fi
  log_ok "$n fichier(s) restauré(s). AIDE, auditd et Lynis restent installés."
  log_info "Les preuves scellées sont conservées dans $P12_EVIDENCE_ROOT"
}
