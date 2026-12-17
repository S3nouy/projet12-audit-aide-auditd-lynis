#!/usr/bin/env bash
# =============================================================================
#  Étape 10 — Vérification des contrôles C1 à C4 (état de configuration)
#    C1 : qualité et protection de la base AIDE, fréquence des contrôles
#    C2 : couverture des règles auditd
#    C3 : conservation, rotation, horodatage et accès aux journaux
#    C4 : analyse Lynis et triage des constats
# =============================================================================

_chk() { # id contrôle titre condition(0=vrai) détail_ok détail_ko [WARN]
  local id="$1" c="$2" t="$3" cond="$4" ok="$5" ko="$6" sev="${7:-FAIL}"
  if [[ "$cond" == "0" ]]; then record_result "$id" "$c" PASS "$t" "$ok"
  else record_result "$id" "$c" "$sev" "$t" "$ko"; fi
}
_t() { "$@" >/dev/null 2>&1 && echo 0 || echo 1; }
_perm() { stat -c '%a %U:%G' "$1" 2>/dev/null || echo "absent"; }

step_verify() {
  log_step "Vérification des contrôles C1 à C4"
  local d="$EV/11-verification"; mkdir -p "$d"

  # ---------------------------------------------------------------- C1 AIDE
  local C="C1 — AIDE" p
  _chk V1.1 "$C" "AIDE installé" "$(_t have aide)" "$(aide --version 2>&1 | head -1)" "aide introuvable"
  p="$(_perm "$AIDE_DB")"
  _chk V1.2 "$C" "Base de référence protégée" "$([[ "$p" == "600 root:root" ]] && echo 0 || echo 1)" \
       "aide.db.gz : $p, répertoire $(_perm "$AIDE_DB_DIR")" "aide.db.gz : $p (600 root:root attendu)"
  _chk V1.3 "$C" "Empreinte scellée de la base valide" "$(_t aide_db_intact)" \
       "sha512sum -c OK" "empreinte invalide ou absente"
  if has_systemd; then
    local next; next="$(systemctl show projet12-aide-check.timer -p NextElapseUSecRealtime --value 2>/dev/null)"
    _chk V1.4 "$C" "Contrôle d'intégrité planifié" "$(_t systemctl is-enabled projet12-aide-check.timer)" \
         "timer actif ($AIDE_TIMER_ONCALENDAR) — prochain : ${next:-n/a}" "timer non activé"
  else
    record_result V1.4 "$C" WARN "Contrôle d'intégrité planifié" "systemd absent : timer non vérifiable"
  fi
  local missing=() path
  for path in /etc /boot /usr/bin /usr/sbin /root; do
    grep -qE "^${path}[[:space:]]" "$AIDE_CONF" || missing+=("$path")
  done
  _chk V1.5 "$C" "Périmètre critique couvert (empreintes SHA-512)" \
       "$([[ ${#missing[@]} -eq 0 ]] && grep -q sha512 "$AIDE_CONF" && echo 0 || echo 1)" \
       "/etc /boot /usr/bin /usr/sbin /root + modules PAM, SHA-512" "manquant : ${missing[*]:-sha512}"
  local nupd=0; [[ -f "$AIDE_CHANGELOG" ]] && nupd=$(grep -c . "$AIDE_CHANGELOG" || true)
  _chk V1.6 "$C" "Mises à jour de la base tracées" "$([[ $nupd -ge 1 ]] && echo 0 || echo 1)" \
       "$nupd mise(s) à jour justifiée(s) dans le journal des changements" "journal des changements absent"

  # ------------------------------------------------------------- C2 auditd
  C="C2 — auditd"
  _chk V2.1 "$C" "Démon auditd actif" "$(_t pgrep -x auditd)" "pid $(pgrep -x auditd | head -1)" "auditd arrêté"
  local st enabled lost
  st="$(auditctl -s 2>/dev/null)"; echo "$st" > "$d/auditctl-statut.txt"
  enabled="$(awk '/^enabled/{print $2}' <<< "$st")"; lost="$(awk '/^lost/{print $2}' <<< "$st")"
  _chk V2.2 "$C" "Audit noyau activé" "$([[ "$enabled" == 1 || "$enabled" == 2 ]] && echo 0 || echo 1)" \
       "enabled=$enabled $([[ "$enabled" == 2 ]] && echo '(règles immuables)' || echo '(règles modifiables — AUDIT_IMMUTABLE=1 en production)')" \
       "enabled=$enabled"
  _chk V2.3 "$C" "Aucun événement perdu" "$([[ "${lost:-0}" == 0 ]] && echo 0 || echo 1)" \
       "lost=0 (tampon $(awk '/^backlog_limit/{print $2}' <<< "$st"))" "lost=$lost : augmenter -b" WARN
  local rules keys=(identity scope priv_cmd privileged user_emulation perm_mod access delete modules \
                    time-change system-locale MAC-policy cron sysctl audit_config audit_tools aide_db logins session)
  rules="$(auditctl -l 2>/dev/null)"; echo "$rules" > "$d/regles.txt"
  local k miss=()
  for k in "${keys[@]}"; do grep -qE "(-k|key=)[[:space:]]*${k}([[:space:]]|$)" <<< "$rules" || miss+=("$k"); done
  _chk V2.4 "$C" "Couverture des événements sensibles" "$([[ ${#miss[@]} -eq 0 ]] && echo 0 || echo 1)" \
       "${#keys[@]}/${#keys[@]} catégories couvertes ($(grep -vc '^No rules' <<< "$rules") règles)" \
       "catégories absentes : ${miss[*]}"
  if has_systemd; then
    _chk V2.5 "$C" "auditd démarré au boot" "$(_t systemctl is-enabled auditd)" "service activé" "service non activé"
  fi
  _chk V2.6 "$C" "Audit des processus antérieurs à auditd (audit=1)" \
       "$(grep -qw 'audit=1' /proc/cmdline && echo 0 || echo 1)" "audit=1 présent sur la ligne de commande du noyau" \
       "audit=1 absent : ajouter « audit=1 audit_backlog_limit=8192 » à GRUB_CMDLINE_LINUX (recommandation)" WARN

  # ------------------------------------------------------------ C3 journaux
  C="C3 — Journaux"
  local pd pf
  pd="$(_perm /var/log/audit)"; pf="$(_perm /var/log/audit/audit.log)"
  _chk V3.1 "$C" "Accès aux journaux d'audit restreint" \
       "$([[ "$pd" == "700 root:root" && "$pf" =~ ^(600|400)\ root ]] && echo 0 || echo 1)" \
       "répertoire $pd, audit.log $pf" "répertoire $pd, audit.log $pf (700/600 root attendus)"
  local ac=/etc/audit/auditd.conf
  _get() { awk -F= -v k="$1" '{gsub(/[ \t]/,"",$1)} $1==k {gsub(/^[ \t]+|[ \t]+$/,"",$2); print $2}' "$ac"; }
  _chk V3.2 "$C" "Rotation et conservation" \
       "$([[ "$(_get max_log_file_action)" =~ ^(ROTATE|KEEP_LOGS|rotate|keep_logs)$ ]] && echo 0 || echo 1)" \
       "max_log_file=$(_get max_log_file) Mo × num_logs=$(_get num_logs), action=$(_get max_log_file_action)" \
       "max_log_file_action=$(_get max_log_file_action)"
  _chk V3.3 "$C" "Comportement sûr si disque plein" \
       "$([[ "$(_get disk_full_action)" =~ ^(SUSPEND|HALT|SINGLE)$ ]] && echo 0 || echo 1)" \
       "disk_full_action=$(_get disk_full_action), admin_space_left_action=$(_get admin_space_left_action)" \
       "disk_full_action=$(_get disk_full_action) (perte silencieuse possible)"
  _chk V3.4 "$C" "Format exploitable et horodaté" \
       "$([[ "$(_get log_format)" == ENRICHED && "$(_get name_format)" == HOSTNAME ]] && echo 0 || echo 1)" \
       "log_format=ENRICHED, name_format=HOSTNAME" "log_format=$(_get log_format), name_format=$(_get name_format)" WARN
  _chk V3.5 "$C" "Journal systemd persistant" "$([[ -d /var/log/journal ]] && echo 0 || echo 1)" \
       "/var/log/journal présent (Storage=persistent)" "journal volatil (perdu au redémarrage)" WARN
  local ntp; ntp="$(timedatectl show -p NTPSynchronized --value 2>/dev/null || echo inconnu)"
  _chk V3.6 "$C" "Horloge synchronisée (valeur probante)" "$([[ "$ntp" == yes ]] && echo 0 || echo 1)" \
       "NTPSynchronized=yes ($(timedatectl show -p Timezone --value 2>/dev/null))" "NTPSynchronized=$ntp" WARN
  _chk V3.7 "$C" "Rotation des journaux système" "$([[ -f /etc/logrotate.d/rsyslog ]] && echo 0 || echo 1)" \
       "logrotate configuré pour rsyslog" "pas de rotation rsyslog" WARN
  ev_cmd 11-verification/auditd-conf-effectif.txt grep -vE '^\s*(#|$)' "$ac" || true

  # --------------------------------------------------------------- C4 Lynis
  C="C4 — Lynis"
  local after="$EV/09-lynis-apres/lynis-report.dat"
  if [[ -f "$after" ]]; then
    local ids untriaged=() id
    ids="$( { grep -E '^(warning|suggestion)\[\]=' "$after" || true; } | cut -d= -f2- | cut -d'|' -f1 | sort -u)"
    while IFS= read -r id; do
      [[ -z "$id" ]] && continue
      # Les identifiants composés (MAIL-8820:disable_vrfy_command) sont triés par leur test parent
      grep -q "^${id%%:*};" "$P12_ROOT/config/lynis/triage.csv" || untriaged+=("$id")
    done <<< "$ids"
    local total; total=$(grep -c . <<< "$ids" || true)
    _chk V4.1 "$C" "Constats résiduels triés (applicable / contextuel)" \
         "$([[ ${#untriaged[@]} -eq 0 ]] && echo 0 || echo 1)" \
         "$total/$total constats résiduels justifiés dans triage.csv" \
         "$(( total - ${#untriaged[@]} ))/$total triés — à analyser : ${untriaged[*]}" WARN
  else
    record_result V4.1 "$C" WARN "Constats résiduels triés" "rapport Lynis « après » absent"
  fi
}
