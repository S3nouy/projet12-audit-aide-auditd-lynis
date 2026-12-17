#!/usr/bin/env bash
# =============================================================================
#  Étapes 1 et 9 — Audit de configuration Lynis (avant / après remédiation)
# =============================================================================

lynis_dir() { [[ "$1" == "before" ]] && echo "01-lynis-avant" || echo "09-lynis-apres"; }

# Extrait une valeur scalaire d'un rapport Lynis (format clé=valeur)
lynis_value() { grep -m1 "^$2=" "$1" 2>/dev/null | cut -d= -f2- || true; }

step_lynis() {
  local phase="$1" d label
  d="$(lynis_dir "$phase")"
  label=$([[ "$phase" == "before" ]] && echo "initial (référence)" || echo "après remédiation")
  log_step "Lynis — audit de configuration $label"
  apt_install lynis
  mkdir -p "$EV/$d"
  if [[ "$phase" == "before" && -f /etc/sysctl.d/60-projet12-hardening.conf ]]; then
    touch "$EV/$d/.systeme-deja-durci"
    record_result "L0" "C4 — Lynis" "WARN" "État de référence Lynis" \
      "système DÉJÀ durci par un run précédent : la mesure « avant » n'est pas un état vierge. Pour le Test 36, repartir d'une VM vierge (snapshot/clone) ou lancer « rollback » d'abord." \
      "$d/"
  fi

  log_info "Exécution de Lynis $(lynis --version 2>/dev/null) (2 à 5 minutes)…"
  local rc=0
  lynis audit system --quick --no-colors \
        --profile "$P12_ROOT/config/lynis/projet12.prf" \
        --report-file "$EV/$d/lynis-report.dat" \
        --log-file "$EV/$d/lynis.log" \
        > "$EV/$d/lynis-sortie.txt" 2>&1 || rc=$?
  [[ -s "$EV/$d/lynis-report.dat" ]] || die "Lynis n'a pas produit de rapport (code $rc) — voir $EV/$d/lynis-sortie.txt"

  local idx nw ns nt
  idx=$(lynis_value "$EV/$d/lynis-report.dat" hardening_index)
  nt=$(lynis_value "$EV/$d/lynis-report.dat" lynis_tests_done)
  nw=$(grep -c '^warning\[\]=' "$EV/$d/lynis-report.dat" || true)
  ns=$(grep -c '^suggestion\[\]=' "$EV/$d/lynis-report.dat" || true)

  # Extraction lisible des constats (identifiant | description)
  { echo "# Avertissements"; { grep '^warning\[\]=' "$EV/$d/lynis-report.dat" || true; } | cut -d= -f2- | cut -d'|' -f1,2
    echo; echo "# Suggestions";  { grep '^suggestion\[\]=' "$EV/$d/lynis-report.dat" || true; } | cut -d= -f2- | cut -d'|' -f1,2
  } > "$EV/$d/constats.txt"

  local id; id=$([[ "$phase" == "before" ]] && echo "L1" || echo "L2")
  record_result "$id" "C4 — Lynis" "INFO" "Lynis $label" \
    "indice de durcissement $idx/100 — $nw avertissement(s), $ns suggestion(s), $nt tests" \
    "$d/lynis-report.dat"

  [[ "$phase" == "after" ]] && lynis_compare
  return 0
}

lynis_compare() {
  local a="$EV/01-lynis-avant/lynis-report.dat" b="$EV/09-lynis-apres/lynis-report.dat"
  [[ -f "$a" && -f "$b" ]] || { log_warn "Comparaison impossible : rapport initial absent"; return 0; }
  local i1 i2 w1 w2 s1 s2
  i1=$(lynis_value "$a" hardening_index); i2=$(lynis_value "$b" hardening_index)
  w1=$(grep -c '^warning\[\]=' "$a" || true);    w2=$(grep -c '^warning\[\]=' "$b" || true)
  s1=$(grep -c '^suggestion\[\]=' "$a" || true); s2=$(grep -c '^suggestion\[\]=' "$b" || true)

  # Constats résolus / apparus (par identifiant de test)
  local ids_a ids_b
  ids_a=$( { grep -E '^(warning|suggestion)\[\]=' "$a" || true; } | cut -d= -f2- | cut -d'|' -f1 | sort -u)
  ids_b=$( { grep -E '^(warning|suggestion)\[\]=' "$b" || true; } | cut -d= -f2- | cut -d'|' -f1 | sort -u)
  comm -23 <(echo "$ids_a") <(echo "$ids_b") > "$EV/09-lynis-apres/constats-resolus.txt"
  comm -13 <(echo "$ids_a") <(echo "$ids_b") > "$EV/09-lynis-apres/constats-nouveaux.txt"
  local nres; nres=$(grep -c . "$EV/09-lynis-apres/constats-resolus.txt" || true)

  # Avertissements apparus après remédiation : la remédiation elle-même peut en
  # provoquer (ex. KRNL-5830 « redémarrage requis » après installation de
  # paquets). Ils sont acceptables s'ils sont triés et justifiés.
  local new_w untriaged=() id note=""
  new_w="$(comm -13 <( { grep '^warning\[\]=' "$a" || true; } | cut -d= -f2- | cut -d'|' -f1 | sort -u) \
                   <( { grep '^warning\[\]=' "$b" || true; } | cut -d= -f2- | cut -d'|' -f1 | sort -u))"
  while IFS= read -r id; do
    [[ -z "$id" ]] && continue
    grep -q "^${id%%:*};" "$P12_ROOT/config/lynis/triage.csv" || untriaged+=("$id")
  done <<< "$new_w"
  [[ -n "$new_w" ]] && note=" ; nouvel(s) avertissement(s) : $(paste -sd' ' <<< "$new_w") ($([[ ${#untriaged[@]} -eq 0 ]] && echo 'triés et justifiés' || echo "NON triés : ${untriaged[*]}"))"
  printf '%s\n' "$new_w" > "$EV/09-lynis-apres/avertissements-nouveaux.txt"

  local st="FAIL"
  if (( i2 > i1 )) && (( ${#untriaged[@]} == 0 )); then st="PASS"
  elif [[ -f "$EV/01-lynis-avant/.systeme-deja-durci" ]]; then st="WARN"; fi
  record_result "T36" "C4 — Lynis" "$st" "Test 36 — Lynis avant/après remédiation" \
    "indice $i1 → $i2 (+$((i2 - i1))), avertissements $w1 → $w2, suggestions $s1 → $s2, $nres constat(s) résolu(s)$note" \
    "09-lynis-apres/constats-resolus.txt"
}
