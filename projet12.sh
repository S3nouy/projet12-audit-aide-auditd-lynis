#!/usr/bin/env bash
# =============================================================================
#  Projet 12 — Audit d'intégrité et de traçabilité Linux (AIDE, auditd, Lynis)
#  Point d'entrée unique de la mission d'audit.
#
#  Usage : sudo ./projet12.sh <commande>
#          sudo ./projet12.sh all          # mission complète, de bout en bout
#          sudo ./projet12.sh help
# =============================================================================
set -o errexit -o nounset -o pipefail

P12_VERSION="1.2.0"
P12_ROOT="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
export P12_ROOT P12_VERSION

# shellcheck source=config/projet12.conf
. "$P12_ROOT/config/projet12.conf"
# shellcheck source=lib/common.sh
. "$P12_ROOT/lib/common.sh"
for _m in "$P12_ROOT"/lib/steps/*.sh; do
  # shellcheck disable=SC1090
  . "$_m"
done

# Ordre de la mission complète (« all »)
PIPELINE=(
  preflight      # 0. Pré-requis, inventaire du système
  lynis-before   # 1. Audit de configuration initial (état de référence)
  auditd         # 2. Déploiement de la traçabilité (règles, journaux)
  aide           # 3. Déploiement du contrôle d'intégrité (base de référence)
  test-aide      # 4. Test 34 — détection AIDE
  test-auditd    # 5. Test 35 — traçabilité auditd
  correlation    # 6. Scénario transverse AIDE ↔ auditd
  harden         # 7. Test 36 — traitement des écarts Lynis sélectionnés
  aide-change    # 8. Gestion du changement : contrôle + mise à jour de la base
  lynis-after    # 9. Test 36 — audit Lynis après remédiation
  verify         # 10. Vérification des contrôles C1 à C4
  protect        # 11. Contrôle C5 — protection des preuves
  seal           # 12. Scellement des preuves (empreintes SHA-256, immuabilité)
  report         # 13. Génération du rapport (lit les preuves scellées)
  export         # 14. Export des preuves vers le dépôt (pour GitHub)
)

usage() {
  cat <<EOF
${C_B}Projet 12 — Audit d'intégrité et de traçabilité Linux${C_RST}  (v$P12_VERSION)

${C_B}Usage${C_RST} : sudo ./projet12.sh <commande>

${C_B}Mission complète${C_RST}
  all            Exécute toutes les étapes ci-dessous dans l'ordre (nouveau run)

${C_B}Étapes${C_RST}
  preflight      Vérifie les pré-requis et inventorie le système
  lynis-before   Audit Lynis initial (référence)
  auditd         Installe et configure auditd + journalisation
  aide           Installe AIDE, crée et scelle la base de référence, planifie le contrôle
  test-aide      Test 34 : modifications contrôlées → détection AIDE
  test-auditd    Test 35 : actions administratives → événements auditd
  correlation    Scénario transverse : AIDE détecte, auditd attribue
  harden         Test 36 : applique les remédiations sélectionnées
  aide-change    Contrôle AIDE post-remédiation et mise à jour contrôlée de la base
  lynis-after    Audit Lynis après remédiation
  verify         Vérifie les contrôles C1 à C4
  protect        Contrôle C5 : un compte ordinaire ne peut pas altérer les preuves
  seal           Calcule le manifeste SHA-256 et rend les preuves immuables
  report         Génère le rapport (Markdown + HTML) dans ./rapport/
  export         Copie les preuves non sensibles dans ./evidence/ (dépôt GitHub)

${C_B}Utilitaires${C_RST}
  status         Affiche l'état du run courant et des services
  verify-seal    Revérifie l'intégrité des preuves scellées (manifeste SHA-256)
  rollback       Restaure les fichiers système d'origine (annule la remédiation)
  help           Affiche cette aide

${C_B}Variables utiles${C_RST} (voir config/projet12.conf)
  RUN_HARDENING=0     Ne pas appliquer les remédiations
  AUDIT_IMMUTABLE=1   Règles auditd immuables (-e 2) — redémarrage requis pour les changer
  HARDENING_SET="…"   Sous-ensemble des remédiations à appliquer
EOF
}

run_step() {
  local step="$1"
  case "$step" in
    preflight)    step_preflight ;;
    lynis-before) step_lynis before ;;
    lynis-after)  step_lynis after ;;
    auditd)       step_auditd ;;
    aide)         step_aide ;;
    test-aide)    step_test_aide ;;
    test-auditd)  step_test_auditd ;;
    correlation)  step_correlation ;;
    harden)       step_harden ;;
    aide-change)  step_aide_change ;;
    verify)       step_verify ;;
    protect)      step_protect ;;
    report)       step_report ;;
    seal)         step_seal ;;
    export)       step_export ;;
    *) usage; die "Commande inconnue : $step" ;;
  esac
}

main() {
  local cmd="${1:-help}"
  case "$cmd" in
    help|-h|--help) usage; exit 0 ;;
  esac

  require_root
  detect_os
  mkdir -p "$P12_STATE_DIR"; chmod 0700 "$P12_STATE_DIR"
  apt_install jq   # requis pour l'écriture des métadonnées et résultats

  case "$cmd" in
    all)
      run_init new
      log_step "Mission d'audit — run $RUN_ID"
      log_info "Preuves (copie maîtresse, root uniquement) : $EV"
      P12_T0="$(date +%s)"; export P12_T0
      local s
      for s in "${PIPELINE[@]}"; do
        run_step "$s"
        if [[ "$s" == "auditd" ]]; then
          # Le noyau n'audite que les processus créés APRÈS l'activation de
          # l'audit : ce processus, lancé avant, est invisible pour auditd.
          # La suite de la mission s'exécute donc dans un NOUVEAU processus,
          # pour que chacune de ses actions soit tracée.
          log_info "Poursuite dans un nouveau processus (désormais audité par le noyau)"
          exec_rest "auditd"   # ne revient pas (exit avec le code de la suite)
        fi
      done
      finish
      ;;
    __suite)   # usage interne : suite de « all » après une étape donnée
      run_init
      local after="${2:-}" started=0 s
      for s in "${PIPELINE[@]}"; do
        if (( started )); then run_step "$s"; fi
        [[ "$s" == "$after" ]] && started=1
      done
      finish
      ;;
    status)      run_init; step_status ;;
    verify-seal) run_init; step_verify_seal ;;
    rollback)    run_init; step_rollback ;;
    report|export) run_init; run_step "$cmd" ;;
    *)
      run_init
      if lsattr -d "$EV" 2>/dev/null | awk '{print $1}' | grep -q i || [[ -f "$EV/MANIFEST.sha256" ]]; then
        die "Le run $RUN_ID est scellé (lecture seule). Lancer « sudo ./projet12.sh all » pour un nouveau run."
      fi
      run_step "$cmd" ;;
  esac
}

# Lance la suite du pipeline dans un processus enfant (même run, même loginuid)
exec_rest() {
  local rc=0
  "$P12_ROOT/projet12.sh" __suite "$1" || rc=$?
  exit "$rc"
}

finish() {
  local d=$(( $(date +%s) - ${P12_T0:-$(date +%s)} ))
  log_step "Mission terminée en $(( d / 60 )) min $(( d % 60 )) s"
  summary
}

summary() {
  local f="$EV/results.jsonl"
  [[ -f "$f" ]] || return 0
  local pass fail warn
  pass=$(jq -s '[group_by(.id)[] | last | select(.statut=="PASS")] | length' "$f")
  fail=$(jq -s '[group_by(.id)[] | last | select(.statut=="FAIL")] | length' "$f")
  warn=$(jq -s '[group_by(.id)[] | last | select(.statut=="WARN")] | length' "$f")
  printf '\n  %sRésultats%s : %s%s PASS%s · %s%s FAIL%s · %s%s WARN%s\n' \
    "$C_B" "$C_RST" "$C_G" "$pass" "$C_RST" "$C_R" "$fail" "$C_RST" "$C_Y" "$warn" "$C_RST"
  [[ -f "$P12_ROOT/rapport/RAPPORT_RESULTATS.md" ]] && \
    printf '  Rapport   : %s\n' "$P12_ROOT/rapport/RAPPORT_RESULTATS.html"
  [[ "$EXPORT_TO_REPO" == "1" ]] && printf '  Preuves   : %s\n' "$P12_ROOT/evidence/$RUN_ID"
  printf '\n'
}

main "$@"
