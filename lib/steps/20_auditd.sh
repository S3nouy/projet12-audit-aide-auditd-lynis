#!/usr/bin/env bash
# =============================================================================
#  Étape 2 — Traçabilité : auditd, règles, conservation des journaux
# =============================================================================

# Gestion de service tolérante (systemd absent : conteneur, CI minimale)
has_systemd() { [[ -d /run/systemd/system ]]; }

auditd_restart() {
  if has_systemd; then
    systemctl enable auditd >/dev/null 2>&1 || true
    # auditd refuse parfois l'arrêt manuel via systemctl : « service » est le
    # chemin documenté par le projet audit.
    systemctl restart auditd 2>/dev/null || service auditd restart >/dev/null 2>&1 || true
  else
    pkill -x auditd 2>/dev/null || true
    sleep 1
    auditd
  fi
  local _
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    pgrep -x auditd >/dev/null && return 0
    sleep 1
  done
  return 1
}

# Remplace (ou ajoute) « clé = valeur » dans un fichier de configuration.
# Seules les lignes ACTIVES sont modifiées (les commentaires d'exemple restent
# intacts) ; les éventuels doublons actifs sont supprimés.
set_kv() { _set_conf "$1" "$2" "$2 = $3" '[[:space:]]*='; }

# _set_conf <fichier> <clé> <ligne complète> <séparateur (regex)>
_set_conf() {
  local file="$1" key="$2" line="$3" sep="$4" tmp
  tmp="$(mktemp)"
  awk -v k="$key" -v l="$line" -v sep="$sep" '
    BEGIN { re = "^[[:space:]]*" k sep; done = 0 }
    $0 ~ re { if (!done) { print l; done = 1 } ; next }
    { print }
    END { if (!done) print l }
  ' "$file" > "$tmp"
  cat "$tmp" > "$file"; rm -f "$tmp"
}

# Installe un fichier de règles en retirant les surveillances (-w) de chemins
# absents sur ce système : chargement propre, sans erreur, et traçable.
install_rules_filtered() {
  local src="$1" dst="$2" line path skipped=0
  backup_file "$dst"
  : > "$dst"
  while IFS= read -r line || [[ -n "$line" ]]; do
    if [[ "$line" =~ ^-w[[:space:]]+([^[:space:]]+) ]]; then
      path="${BASH_REMATCH[1]}"
      if [[ ! -e "$path" ]]; then
        printf '## [ignoré : chemin absent] %s\n' "$line" >> "$dst"
        skipped=$((skipped+1))
        continue
      fi
      # Un lien symbolique (ex. /usr/bin/sudo → sudo-rs sur Ubuntu ≥ 25.10) :
      # surveiller le lien ne voit pas l'exécution de la cible → on surveille la cible.
      if [[ -L "$path" ]]; then
        local target; target="$(readlink -f "$path")"
        printf '## [lien symbolique %s → %s : cible surveillée]\n' "$path" "$target" >> "$dst"
        line="${line/"$path"/"$target"}"
      fi
    fi
    printf '%s\n' "$line" >> "$dst"
  done < "$src"
  chmod 0640 "$dst"
  (( skipped == 0 )) || log_info "$(basename "$dst") : $skipped surveillance(s) ignorée(s) (chemins absents)"
}

generate_privileged_rules() {
  local dst="/etc/audit/rules.d/35-p12-privilegies.rules" f n=0
  backup_file "$dst"
  {
    echo "## ============================================================================="
    echo "##  GÉNÉRÉ par projet12.sh le $(date '+%F %T') — ne pas modifier à la main"
    echo "##  Exécution de chaque binaire SUID/SGID par un utilisateur authentifié"
    echo "## ============================================================================="
    while IFS= read -r f; do
      echo "-a always,exit -F path=$f -F perm=x -F auid>=1000 -F auid!=unset -k privileged"
      n=$((n+1))
    done < <(find /usr /opt -xdev -type f -perm /6000 2>/dev/null | sort)
  } > "$dst"
  chmod 0640 "$dst"
  log_info "$n binaire(s) SUID/SGID placés sous surveillance (clé « privileged »)"
}

generate_lab_rules() {
  # Préfixe 15 : le noyau attribue à un événement la clé de la PREMIÈRE règle
  # qui lui correspond. Les règles du laboratoire doivent donc précéder les
  # règles génériques (« access », « user_emulation »), sinon un accès refusé
  # par le compte de test dans une session SSH (auid défini) prendrait la clé
  # « access » au lieu de « p12_access_denied ».
  local dst="/etc/audit/rules.d/15-p12-laboratoire.rules" uid old="/etc/audit/rules.d/60-p12-laboratoire.rules"
  uid="$(id -u "$P12_TEST_USER")"
  if [[ -f "$old" ]]; then backup_file "$old"; rm -f "$old"; fi   # emplacement des versions < 1.1
  backup_file "$dst"
  cat > "$dst" <<EOF
## =============================================================================
##  GÉNÉRÉ par projet12.sh — règles propres aux scénarios de test du laboratoire
## =============================================================================
## Répertoire de test surveillé (Test 34 / Test 35 / corrélation)
-w $P12_WATCH_DIR -p wa -k p12_watch

## Toute tentative d'accès refusée au compte de test non privilégié
## ($P12_TEST_USER, uid $uid), quel que soit l'auid de la session
-a always,exit -F arch=b64 -S openat,truncate,ftruncate -F exit=-EACCES -F uid=$uid -k p12_access_denied
-a always,exit -F arch=b64 -S openat,truncate,ftruncate -F exit=-EPERM  -F uid=$uid -k p12_access_denied
-a always,exit -F arch=b64 -S open,creat -F exit=-EACCES -F uid=$uid -k p12_access_denied

## Magasin de preuves de la mission : toute modification est tracée
-w $P12_STATE_DIR -p wa -k p12_evidence
EOF
  chmod 0640 "$dst"
}

generate_finalize_rules() {
  local dst="/etc/audit/rules.d/99-p12-finalisation.rules"
  backup_file "$dst"
  if [[ "$AUDIT_IMMUTABLE" == "1" ]]; then
    printf '## Règles IMMUABLES : toute modification exige un redémarrage\n-e 2\n' > "$dst"
  else
    printf '## Audit activé (mettre AUDIT_IMMUTABLE=1 pour verrouiller : -e 2)\n-e 1\n' > "$dst"
  fi
  chmod 0640 "$dst"
}

# Réinstalle les règles statiques et les recharge. Appelé aussi après
# l'installation d'AIDE : sur une VM vierge, /etc/aide, /var/lib/aide et
# /usr/bin/aide n'existent pas encore lors de l'étape auditd, et leurs
# surveillances auraient été écartées (« chemin absent »).
auditd_reload_rules() {
  local enabled f
  enabled=$(auditctl -s 2>/dev/null | awk '/^enabled/{print $2}')
  [[ "$enabled" == "2" ]] && { log_warn "Règles immuables : rechargement impossible avant redémarrage"; return 0; }
  for f in "$P12_ROOT"/config/auditd/rules.d/*.rules; do
    install_rules_filtered "$f" "/etc/audit/rules.d/$(basename "$f")"
  done
  augenrules --load >/dev/null 2>&1 || true
}

step_auditd() {
  log_step "auditd — déploiement de la traçabilité"
  apt_install auditd
  ensure_test_user
  mkdir -p "$P12_WATCH_DIR"

  local enabled
  enabled=$(auditctl -s 2>/dev/null | awk '/^enabled/{print $2}')
  if [[ "$enabled" == "2" ]]; then
    log_warn "Règles auditd déjà immuables (enabled=2) : redémarrer la machine pour les modifier."
    log_warn "Les règles actuellement chargées sont conservées."
  else
    # 1) Règles : remplacement du fichier par défaut, règles du projet
    local f
    if [[ -f /etc/audit/rules.d/audit.rules ]]; then
      backup_file /etc/audit/rules.d/audit.rules
      rm -f /etc/audit/rules.d/audit.rules
    fi
    for f in "$P12_ROOT"/config/auditd/rules.d/*.rules; do
      install_rules_filtered "$f" "/etc/audit/rules.d/$(basename "$f")"
    done
    generate_privileged_rules
    generate_lab_rules
    generate_finalize_rules
  fi

  # 2) Configuration du démon : conservation, rotation, protection
  backup_file /etc/audit/auditd.conf
  local k v
  while IFS='=' read -r k v; do
    k="$(trim "$k")"; v="$(trim "$v")"
    [[ -z "$k" || "$k" == \#* ]] && continue
    v="${v//@MAX_LOG_FILE@/$AUDIT_MAX_LOG_FILE_MB}"; v="${v//@NUM_LOGS@/$AUDIT_NUM_LOGS}"
    set_kv /etc/audit/auditd.conf "$k" "$v"
  done < "$P12_ROOT/config/auditd/auditd.conf.settings"
  chmod 0640 /etc/audit/auditd.conf

  # 3) Journaux : répertoire et fichiers réservés à root
  mkdir -p /var/log/audit
  chown root:root /var/log/audit
  chmod 0700 /var/log/audit
  find /var/log/audit -type f -exec chmod 0600 {} + 2>/dev/null || true

  # 4) journald persistant (conservation au-delà du redémarrage)
  install_file "$P12_ROOT/config/journald/60-projet12.conf" /etc/systemd/journald.conf.d/60-projet12.conf 0644
  mkdir -p /var/log/journal
  if has_systemd; then
    systemd-tmpfiles --create --prefix /var/log/journal >/dev/null 2>&1 || true
    systemctl restart systemd-journald 2>/dev/null || true
  fi

  # 5) Démarrage du démon puis chargement des règles
  auditd_restart || die "Le démon auditd n'a pas démarré — voir journalctl -u auditd"
  if [[ "$enabled" != "2" ]]; then
    ev_cmd 02-auditd/chargement-regles.txt augenrules --load || \
      log_warn "augenrules a signalé des erreurs (voir 02-auditd/chargement-regles.txt)"
  fi
  sleep 1

  # 6) Preuves de configuration
  ev_cmd 02-auditd/version.txt auditctl -v || true
  ev_cmd 02-auditd/auditctl-statut.txt auditctl -s || true
  ev_cmd 02-auditd/regles-chargees.txt auditctl -l || true
  ev_copy /etc/audit/auditd.conf 02-auditd/auditd.conf
  ev_copy /etc/audit/audit.rules 02-auditd/audit.rules.genere
  ev_cmd 02-auditd/permissions-journaux.txt ls -la /var/log/audit/ || true

  local nrules nkeys
  nrules=$(auditctl -l 2>/dev/null | grep -vc '^No rules' || true)
  nkeys=$(auditctl -l 2>/dev/null | { grep -oE '(-k|key=)[[:space:]]*[A-Za-z0-9_-]+' || true; } | awk '{print $NF}' | sed 's/key=//' | sort -u | wc -l)
  if (( nrules >= 40 )); then
    record_result "A0" "C2 — auditd" "PASS" "Règles d'audit chargées" \
      "$nrules règles actives, $nkeys clés de recherche distinctes" "02-auditd/regles-chargees.txt"
  else
    record_result "A0" "C2 — auditd" "FAIL" "Règles d'audit chargées" \
      "seulement $nrules règles actives (≥ 40 attendues)" "02-auditd/regles-chargees.txt"
  fi
}
