#!/usr/bin/env bash
# =============================================================================
#  Étape 7 — Test 36 : traitement des écarts Lynis SÉLECTIONNÉS
#  Chaque remédiation : identifiants Lynis visés, sauvegarde préalable,
#  application idempotente, vérification, preuve. Annulable par « rollback ».
#  Les écarts NON traités sont justifiés dans config/lynis/triage.csv.
# =============================================================================

HD="$P12_ROOT/config/hardening"

# Format « CLE<tab>valeur » (login.defs)
set_kv_space() { _set_conf "$1" "$2" "$2"$'\t'"$3" '[[:space:]]'; }

rem_sysctl() {
  install_file "$HD/60-projet12-sysctl.conf" /etc/sysctl.d/60-projet12-hardening.conf 0644
  sysctl --system > "$EV/07-remediation/sysctl-application.txt" 2>&1 || true
  # Vérification : valeurs effectives
  local k v bad=0
  while IFS='=' read -r k v; do
    k="$(trim "$k")"; v="$(trim "$v")"
    [[ -z "$k" || "$k" == \#* ]] && continue
    [[ "$(sysctl -n "$k" 2>/dev/null)" == "$v" ]] || bad=$((bad+1))
  done < "$HD/60-projet12-sysctl.conf"
  (( bad == 0 )) || REM_NOTE="$bad paramètre(s) non modifiable(s) dans cet environnement (conteneur ?)"
}

rem_coredump() {
  install_file "$HD/60-projet12-limits.conf"   /etc/security/limits.d/60-projet12.conf 0644
  install_file "$HD/60-projet12-coredump.conf" /etc/systemd/coredump.conf.d/60-projet12.conf 0644
}

rem_login_defs() {
  backup_file /etc/login.defs
  local k v
  while read -r k v; do
    [[ -z "$k" || "$k" == \#* ]] && continue
    set_kv_space /etc/login.defs "$k" "$v"
  done < "$HD/login.defs.settings"
}

rem_pwquality() {
  apt_install libpam-pwquality
  backup_file /etc/security/pwquality.conf
  local line k v
  while IFS= read -r line; do
    [[ -z "$line" || "$line" == \#* ]] && continue
    if [[ "$line" == *=* ]]; then
      k="$(trim "${line%%=*}")"; v="$(trim "${line#*=}")"
      set_kv /etc/security/pwquality.conf "$k" "$v"
    else
      grep -qxF "$line" /etc/security/pwquality.conf || echo "$line" >> /etc/security/pwquality.conf
    fi
  done < "$HD/pwquality.settings"
  grep -q pam_pwquality /etc/pam.d/common-password || REM_NOTE="pam_pwquality absent de common-password"
}

rem_banner() {
  install_file "$HD/issue"     /etc/issue 0644
  install_file "$HD/issue.net" /etc/issue.net 0644
}

rem_sshd() {
  if ! have sshd; then REM_SKIP="openssh-server non installé"; return 0; fi
  install_file "$HD/01-projet12-sshd.conf" /etc/ssh/sshd_config.d/01-projet12.conf 0644
  grep -qE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/' /etc/ssh/sshd_config || {
    backup_file /etc/ssh/sshd_config
    sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config
  }
  mkdir -p /run/sshd
  if ! sshd -t 2> "$EV/07-remediation/sshd-test.txt"; then
    # Configuration invalide : retour immédiat à l'état antérieur (anti-blocage)
    rm -f /etc/ssh/sshd_config.d/01-projet12.conf
    REM_FAIL="configuration SSH rejetée par « sshd -t » — annulée"
    return 0
  fi
  sshd -T > "$EV/07-remediation/sshd-configuration-effective.txt" 2>/dev/null || true
  if has_systemd; then systemctl try-reload-or-restart ssh 2>/dev/null || systemctl try-reload-or-restart sshd 2>/dev/null || true; fi
}

rem_modprobe() {
  install_file "$HD/60-projet12-modprobe.conf" /etc/modprobe.d/60-projet12.conf 0644
}

rem_cron_perms() {
  local p
  for p in /etc/crontab /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
    [[ -e "$p" ]] || continue
    # Mode d'origine mémorisé une seule fois (relances idempotentes)
    grep -q "^${p}"$'\t' "$P12_BACKUP_DIR/permissions-origine.tsv" 2>/dev/null || \
      printf '%s\t%s\n' "$p" "$(stat -c '%a' "$p")" >> "$P12_BACKUP_DIR/permissions-origine.tsv"
    if [[ -d "$p" ]]; then chmod 0700 "$p"; else chmod 0600 "$p"; fi
  done
}

rem_accounting() {
  apt_install acct sysstat
  backup_file /etc/default/sysstat
  [[ -f /etc/default/sysstat ]] && sed -i 's/^ENABLED=.*/ENABLED="true"/' /etc/default/sysstat
  if has_systemd; then
    systemctl enable --now sysstat >/dev/null 2>&1 || true
    systemctl enable --now acct >/dev/null 2>&1 || systemctl enable --now psacct >/dev/null 2>&1 || true
  fi
}

rem_home_perms() {
  local uid home
  while IFS=: read -r _ _ uid _ _ home _; do
    (( uid >= 1000 && uid < 60000 )) || continue
    [[ -d "$home" && "$home" == /home/* ]] || continue
    grep -q "^${home}"$'\t' "$P12_BACKUP_DIR/permissions-origine.tsv" 2>/dev/null || \
      printf '%s\t%s\n' "$home" "$(stat -c '%a' "$home")" >> "$P12_BACKUP_DIR/permissions-origine.tsv"
    chmod g-w,o-rwx "$home"
  done < /etc/passwd
}

rem_pkg_tools()     { apt_install debsums apt-show-versions; }
rem_libpam_tmpdir() { apt_install libpam-tmpdir; }

rem_firewall() {
  apt_install ufw
  local port
  port="$(sshd -T 2>/dev/null | awk '$1=="port"{print $2; exit}')"
  port="${port:-22}"
  ufw default deny incoming  >/dev/null
  ufw default allow outgoing >/dev/null
  ufw allow "${port}/tcp" comment 'SSH administration' >/dev/null
  ufw logging low >/dev/null || true
  if ufw --force enable > "$EV/07-remediation/ufw-activation.txt" 2>&1; then
    ufw status verbose > "$EV/07-remediation/ufw-statut.txt" 2>&1 || true
  else
    REM_FAIL="activation du pare-feu impossible dans cet environnement"
  fi
}

# id | identifiants Lynis visés | description
REMEDIATIONS=(
  "sysctl|KRNL-6000|Paramètres noyau durcis (réseau, ptrace, BPF, dmesg)"
  "coredump|KRNL-5820|Interdiction des core dumps"
  "login_defs|AUTH-9230 AUTH-9286 AUTH-9328|Vieillissement des mots de passe, umask 027, coût du hachage"
  "pwquality|AUTH-9262|Robustesse des mots de passe (pam_pwquality)"
  "banner|BANN-7126 BANN-7130|Bannière légale (/etc/issue, /etc/issue.net)"
  "sshd|SSH-7408|Durcissement du service SSH"
  "modprobe|USB-1000 STRG-1846 NETW-3200|Modules noyau inutiles désactivés"
  "cron_perms|FILE-7524 SCHD-7704|Permissions restrictives sur cron"
  "home_perms|HOME-9304|Répertoires personnels en 750 au plus"
  "accounting|ACCT-9622 ACCT-9626|Comptabilité des processus et statistiques système"
  "pkg_tools|PKGS-7370 PKGS-7394|Vérification des paquets (debsums, apt-show-versions)"
  "libpam_tmpdir|DEB-0280|Répertoires temporaires privés par utilisateur"
  "firewall|FIRE-4590|Pare-feu actif : refus par défaut, SSH autorisé"
)

step_harden() {
  log_step "Test 36 — traitement des écarts Lynis sélectionnés"
  mkdir -p "$EV/07-remediation"
  local tsv="$EV/07-remediation/remediations.tsv"
  printf 'remediation\tlynis\tdescription\tstatut\tnote\n' > "$tsv"

  if [[ "$RUN_HARDENING" != "1" ]]; then
    log_warn "RUN_HARDENING=0 : aucune remédiation appliquée"
    record_result "R" "C4 — Lynis" "INFO" "Remédiation" "désactivée (RUN_HARDENING=0)" ""
    return 0
  fi

  local entry name ids desc applied=0 failed=0
  for entry in "${REMEDIATIONS[@]}"; do
    IFS='|' read -r name ids desc <<< "$entry"
    [[ " $HARDENING_SET " == *" $name "* ]] || continue
    REM_NOTE=""; REM_SKIP=""; REM_FAIL=""
    log_info "$desc  ${C_D}[$ids]${C_RST}"
    # Exécution dans le shell courant (les variables REM_* sont conservées) ;
    # un échec n'interrompt pas la mission, il est consigné.
    if ! "rem_$name" 2> "$EV/07-remediation/erreurs-$name.txt"; then
      [[ -n "$REM_FAIL" ]] || REM_FAIL="erreur à l'application (voir erreurs-$name.txt)"
    fi
    [[ -s "$EV/07-remediation/erreurs-$name.txt" ]] || rm -f "$EV/07-remediation/erreurs-$name.txt"

    local st="PASS" detail="appliquée"
    if [[ -n "$REM_FAIL" ]]; then st="FAIL"; detail="$REM_FAIL"; failed=$((failed+1))
    elif [[ -n "$REM_SKIP" ]]; then st="INFO"; detail="non applicable : $REM_SKIP"
    else applied=$((applied+1)); [[ -n "$REM_NOTE" ]] && { st="WARN"; detail="appliquée — $REM_NOTE"; }
    fi
    printf '%s\t%s\t%s\t%s\t%s\n' "$name" "$ids" "$desc" "$st" "$detail" >> "$tsv"
    record_result "R-$name" "C4 — Lynis" "$st" "$desc" "$detail — vise $ids" "07-remediation/remediations.tsv"
  done

  ev_cp_index
  record_result "R" "C4 — Lynis" "$([[ $failed -eq 0 ]] && echo PASS || echo WARN)" \
    "Remédiation des écarts sélectionnés" "$applied remédiation(s) appliquée(s), $failed échec(s)" \
    "07-remediation/remediations.tsv"
}

# Liste des fichiers système modifiés (preuve du périmètre du changement)
ev_cp_index() {
  [[ -f "$P12_BACKUP_DIR/index.tsv" ]] && \
    cp "$P12_BACKUP_DIR/index.tsv" "$EV/07-remediation/fichiers-modifies.tsv" || true
}
