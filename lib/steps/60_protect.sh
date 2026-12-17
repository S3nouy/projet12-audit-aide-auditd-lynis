#!/usr/bin/env bash
# =============================================================================
#  Étape 11 — Contrôle C5 : les preuves d'audit sont protégées contre
#             l'altération par les comptes ordinaires
#  Étape 13 — Scellement : manifeste SHA-256 + attribut immuable
#  Étape 14 — Export des preuves vers le dépôt Git
# =============================================================================

# _deny <id> <titre> <commande…> : la commande, exécutée par le compte
# non privilégié, DOIT échouer.
_deny() {
  local id="$1" title="$2"; shift 2
  local out rc=0
  out="$(as_test_user "$@" 2>&1)" || rc=$?
  printf '$ runuser -u %s -- %s\n%s\n(code retour %s)\n\n' "$P12_TEST_USER" "$*" "$out" "$rc" \
    >> "$EV/10-protection-preuves/tentatives-compte-ordinaire.txt"
  if (( rc != 0 )); then
    record_result "$id" "C5 — Preuves" "PASS" "$title" "refusé au compte ordinaire : ${out:0:90}" \
      "10-protection-preuves/tentatives-compte-ordinaire.txt"
  else
    record_result "$id" "C5 — Preuves" "FAIL" "$title" "AUTORISÉ au compte ordinaire !" \
      "10-protection-preuves/tentatives-compte-ordinaire.txt"
  fi
}

step_protect() {
  log_step "Contrôle C5 — protection des preuves contre les comptes ordinaires"
  ensure_test_user
  local d="10-protection-preuves"
  mkdir -p "$EV/$d"
  : > "$EV/$d/tentatives-compte-ordinaire.txt"
  log_info "Compte d'essai : $P12_TEST_USER ($(id "$P12_TEST_USER"))"

  local audit_log=/var/log/audit/audit.log
  _deny P1 "Lecture du journal d'audit"                 cat "$audit_log"
  # Ouverture en écriture SANS rien écrire : tentative réelle, mais inoffensive
  # même si une permission était (à tort) accordée.
  _deny P2 "Ouverture en écriture du journal d'audit"   sh -c ">> '$audit_log'"
  _deny P3 "Consultation du magasin de preuves"         ls "$P12_EVIDENCE_ROOT"
  _deny P4 "Dépôt d'un fichier dans le magasin de preuves" touch "$EV/falsification.txt"
  _deny P5 "Lecture de la base de référence AIDE"       cat "$AIDE_DB"
  _deny P6 "Modification de la configuration AIDE"      sh -c ">> '$AIDE_CONF'"
  _deny P7 "Purge des règles d'audit (auditctl -D)"     auditctl -D
  _deny P8 "Arrêt de l'audit (auditctl -e 0)"           auditctl -e 0
  _deny P9 "Modification d'une règle d'audit persistante" \
        sh -c ">> /etc/audit/rules.d/99-p12-finalisation.rules"
  _deny P10 "Ouverture en écriture du journal d'authentification" sh -c ">> /var/log/auth.log"

  # Permissions effectives (preuve statique)
  ev_cmd "$d/permissions.txt" stat -c '%A %U:%G %n' \
    /var/log/audit /var/log/audit/audit.log "$P12_STATE_DIR" "$P12_EVIDENCE_ROOT" \
    "$AIDE_DB_DIR" "$AIDE_DB" "$AIDE_CONF" /etc/audit /etc/audit/auditd.conf || true
  ev_cmd "$d/attributs-immuables.txt" lsattr "$AIDE_DB" "$AIDE_SEAL" || true

  # Les tentatives ont-elles été tracées par auditd ? (dissuasion + imputabilité)
  sleep 2
  local n
  n="$(ausearch --input-logs -k p12_access_denied -ts recent 2>/dev/null | grep -c '^----' || true)"
  if (( n > 0 )); then
    record_result "P-TRACE" "C5 — Preuves" "PASS" "Tentatives d'altération tracées par auditd" \
      "$n tentative(s) refusée(s) journalisée(s) (clé p12_access_denied)" "$d/tentatives-tracees.txt"
    ausearch --input-logs -k p12_access_denied -ts recent --format text > "$EV/$d/tentatives-tracees.txt" 2>/dev/null || true
  else
    record_result "P-TRACE" "C5 — Preuves" "WARN" "Tentatives d'altération tracées par auditd" \
      "aucun événement p12_access_denied récent" ""
  fi
}

# --- Scellement -----------------------------------------------------------------------
step_seal() {
  log_step "Scellement des preuves (manifeste SHA-256, immuabilité)"
  local seal_json="$P12_EVIDENCE_ROOT/$RUN_ID.scellement.json"
  if lsattr -d "$EV" 2>/dev/null | awk '{print $1}' | grep -q i; then
    log_warn "Run déjà scellé : $EV"; return 0
  fi
  # Horodatage de fin dans les métadonnées
  jq --arg fin "$(_ts)" '. + {fin:$fin}' "$EV/metadata.json" > "$EV/metadata.json.tmp" && \
    mv "$EV/metadata.json.tmp" "$EV/metadata.json"

  (cd "$EV" && find . -type f ! -name MANIFEST.sha256 -print0 | sort -z | xargs -0 sha256sum) > "$EV/MANIFEST.sha256"
  local nfiles mhash
  nfiles=$(wc -l < "$EV/MANIFEST.sha256")
  mhash=$(sha256sum "$EV/MANIFEST.sha256" | cut -d' ' -f1)
  chmod -R go-rwx "$EV"

  local immut="non"
  if [[ "$EVIDENCE_IMMUTABLE" == "1" ]]; then
    if find "$EV" -type f -exec chattr +i {} + 2>/dev/null && chattr +i "$EV" 2>/dev/null; then
      immut="oui"
    else
      log_warn "chattr +i non supporté ici : scellement par empreintes uniquement"
    fi
  fi

  # Preuve que même root ne peut plus modifier sans lever l'attribut
  local root_blocked="non testé"
  if [[ "$immut" == "oui" ]]; then
    if touch -c "$EV/metadata.json" 2>/dev/null; then root_blocked="non"; else root_blocked="oui"; fi
  fi

  jq -n --arg run "$RUN_ID" --arg ts "$(_ts)" --arg n "$nfiles" --arg h "$mhash" \
        --arg immut "$immut" --arg rb "$root_blocked" \
    '{run_id:$run, scelle_le:$ts, fichiers:($n|tonumber), sha256_manifeste:$h,
      attribut_immuable:$immut, modification_par_root_bloquee:$rb}' > "$seal_json"
  chmod 0600 "$seal_json"
  printf '%s %s %s\n' "$(_ts)" "$RUN_ID" "$mhash" >> "$P12_STATE_DIR/registre-scellements.log"

  log_ok "$nfiles fichiers scellés — SHA-256 du manifeste : $mhash"
  log_ok "Attribut immuable : $immut — modification par root bloquée : $root_blocked"
}

step_verify_seal() {
  log_step "Vérification de l'intégrité des preuves scellées — run $RUN_ID"
  [[ -f "$EV/MANIFEST.sha256" ]] || die "Run non scellé"
  if (cd "$EV" && sha256sum --quiet -c MANIFEST.sha256); then
    log_ok "Toutes les preuves correspondent au manifeste ($(wc -l < "$EV/MANIFEST.sha256") fichiers)"
  else
    die "ALTÉRATION DÉTECTÉE : des preuves ne correspondent plus au manifeste"
  fi
  local expected actual
  expected="$(jq -r .sha256_manifeste "$P12_EVIDENCE_ROOT/$RUN_ID.scellement.json" 2>/dev/null || true)"
  actual="$(sha256sum "$EV/MANIFEST.sha256" | cut -d' ' -f1)"
  [[ "$expected" == "$actual" ]] && log_ok "Empreinte du manifeste conforme au registre de scellement" \
                                 || die "Le manifeste lui-même a été modifié"
}

# --- Export vers le dépôt -----------------------------------------------------------------
step_export() {
  [[ "$EXPORT_TO_REPO" == "1" ]] || { log_info "Export désactivé (EXPORT_TO_REPO=0)"; return 0; }
  log_step "Export des preuves vers le dépôt (pour GitHub)"
  local dst="$P12_ROOT/evidence/$RUN_ID" owner
  rm -rf "$dst"; mkdir -p "$dst"
  cp -r "$EV/." "$dst/"
  [[ -f "$P12_EVIDENCE_ROOT/$RUN_ID.scellement.json" ]] && \
    cp "$P12_EVIDENCE_ROOT/$RUN_ID.scellement.json" "$dst/SCELLEMENT.json"
  # Fichier d'aide à la vérification côté correcteur
  cat > "$dst/LISEZMOI.md" <<EOF
# Preuves d'audit — run \`$RUN_ID\`

Copie exportée de la copie maîtresse scellée (\`$EV\`, root uniquement).

Vérifier que cette copie n'a pas été modifiée depuis le scellement :

\`\`\`bash
cd evidence/$RUN_ID
sha256sum -c MANIFEST.sha256          # chaque preuve correspond au manifeste
sha256sum MANIFEST.sha256             # doit être égal à sha256_manifeste ci-dessous
jq .sha256_manifeste SCELLEMENT.json
\`\`\`
EOF
  owner="${SUDO_USER:-$(stat -c '%U' "$P12_ROOT")}"
  chown -R "$owner": "$P12_ROOT/evidence" 2>/dev/null || true
  chmod -R u+rwX,go+rX "$dst" 2>/dev/null || true
  log_ok "Preuves exportées : evidence/$RUN_ID ($(find "$dst" -type f | wc -l) fichiers)"
}
