#!/usr/bin/env bash
# =============================================================================
#  Étape 13 — Rapport d'audit (Markdown + HTML) généré depuis les preuves
# =============================================================================

repo_url() {
  if [[ -n "$GITHUB_URL" ]]; then echo "$GITHUB_URL"; return; fi
  local u
  u="$(git -C "$P12_ROOT" -c safe.directory='*' remote get-url origin 2>/dev/null || true)"
  # git@github.com:compte/depot.git → https://github.com/compte/depot
  u="$(sed -E 's#^git@([^:]+):#https://\1/#; s#\.git$##; s#^https://[^@/]+@#https://#' <<< "$u")"
  echo "$u"
}

step_report() {
  log_step "Génération du rapport d'audit"
  local out="$P12_ROOT/rapport" url
  url="$(repo_url)"
  python3 "$P12_ROOT/tools/report.py" \
    --evidence "$EV" --out "$out" \
    --triage "$P12_ROOT/config/lynis/triage.csv" \
    --seal "$P12_EVIDENCE_ROOT/$RUN_ID.scellement.json" \
    --repo-url "$url" >/dev/null
  local owner="${SUDO_USER:-$(stat -c '%U' "$P12_ROOT")}"
  chown -R "$owner": "$out" 2>/dev/null || true
  log_ok "Rapport : rapport/RAPPORT_RESULTATS.html (et .md)"
  [[ -n "$url" ]] && log_info "Lien GitHub inséré : $url" || \
    log_warn "Lien GitHub inconnu : définir GITHUB_URL ou « git remote add origin … », puis relancer « report »"
}
