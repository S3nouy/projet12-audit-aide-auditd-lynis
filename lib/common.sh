#!/usr/bin/env bash
# =============================================================================
#  lib/common.sh — Fonctions partagées : journalisation, preuves, sauvegardes,
#  enregistrement des résultats de tests (format JSON Lines).
# =============================================================================
# shellcheck disable=SC2034  # variables utilisées par les modules sourcés

set -o errexit -o nounset -o pipefail
export LC_ALL=C.UTF-8 LANG=C.UTF-8
# umask standard : la confidentialité des preuves est assurée par les
# répertoires racine en 0700 (voir run_init).
umask 022

# --- Couleurs (désactivées si la sortie n'est pas un terminal) ----------------
if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
  C_RST=$'\e[0m'; C_B=$'\e[1m'; C_R=$'\e[31m'; C_G=$'\e[32m'
  C_Y=$'\e[33m'; C_C=$'\e[36m'; C_D=$'\e[2m'
else
  C_RST=; C_B=; C_R=; C_G=; C_Y=; C_C=; C_D=
fi

_ts()   { date '+%Y-%m-%dT%H:%M:%S%z'; }
_log()  {
  local lvl="$1"; shift
  if [[ -n "${EV:-}" && -d "${EV:-/nonexistent}" ]]; then
    # Groupe { } : l'erreur de redirection (preuves scellées) est aussi masquée
    { printf '%s [%s] %s\n' "$(_ts)" "$lvl" "$*" >> "$EV/run.log"; } 2>/dev/null || true
  fi
}
log_step() { printf '\n%s━━ %s ━━%s\n' "$C_B$C_C" "$*" "$C_RST"; _log STEP "$*"; }
log_info() { printf '  %s•%s %s\n' "$C_C" "$C_RST" "$*"; _log INFO "$*"; }
log_ok()   { printf '  %s✔%s %s\n' "$C_G" "$C_RST" "$*"; _log OK "$*"; }
log_warn() { printf '  %s▲%s %s\n' "$C_Y" "$C_RST" "$*" >&2; _log WARN "$*"; }
log_err()  { printf '  %s✖%s %s\n' "$C_R" "$C_RST" "$*" >&2; _log ERROR "$*"; }
die()      { log_err "$*"; exit 1; }

# --- Pré-requis ---------------------------------------------------------------
require_root() {
  [[ $EUID -eq 0 ]] || die "Ce script doit être exécuté en root (sudo ./projet12.sh …)."
}

have() { command -v "$1" >/dev/null 2>&1; }

# Supprime les espaces en début et fin de chaîne (sans xargs : apostrophes sûres)
trim() {
  local s="$*"
  s="${s#"${s%%[![:space:]]*}"}"
  s="${s%"${s##*[![:space:]]}"}"
  printf '%s' "$s"
}

detect_os() {
  # shellcheck disable=SC1091
  . /etc/os-release
  OS_ID="${ID:-unknown}"; OS_VERSION="${VERSION_ID:-0}"; OS_NAME="${PRETTY_NAME:-$OS_ID}"
  case "$OS_ID" in
    ubuntu|debian) ;;
    *)
      # Dérivées Debian (Kali, Parrot…) : mêmes paquets et chemins, non validées
      if [[ " ${ID_LIKE:-} " == *" debian "* || " ${ID_LIKE:-} " == *" ubuntu "* ]]; then
        printf '  %s▲%s %s\n' "$C_Y" "$C_RST" "Dérivée Debian détectée ($OS_NAME) : prise en charge en mode compatibilité." >&2
      else
        die "Distribution non prise en charge : $OS_NAME (Ubuntu 22.04/24.04 ou Debian 12/13 requis)."
      fi ;;
  esac
}

apt_install() {
  local missing=() p
  for p in "$@"; do
    dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q "install ok installed" || missing+=("$p")
  done
  [[ ${#missing[@]} -eq 0 ]] && return 0
  log_info "Installation : ${missing[*]}"
  if [[ ! -f "$P12_STATE_DIR/.apt-updated" ]] || \
     [[ -n "$(find "$P12_STATE_DIR/.apt-updated" -mmin +360 2>/dev/null)" ]]; then
    DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null
    touch "$P12_STATE_DIR/.apt-updated"
  fi
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold \
    "${missing[@]}" >/dev/null
}

# --- Gestion du « run » (une exécution d'audit = un dossier de preuves) -------
# Le RUN_ID courant est mémorisé pour que les étapes puissent être lancées
# séparément (./projet12.sh test-aide, puis ./projet12.sh report…).
run_init() {
  mkdir -p "$P12_EVIDENCE_ROOT" "$P12_BACKUP_DIR"
  chmod 0700 "$P12_STATE_DIR" "$P12_EVIDENCE_ROOT" "$P12_BACKUP_DIR"
  local cur="$P12_STATE_DIR/current_run"
  if [[ "${1:-}" == "new" || ! -s "$cur" ]]; then
    RUN_ID="$(date '+%Y%m%d-%H%M%S')-$(hostname -s)"
    echo "$RUN_ID" > "$cur"
  else
    RUN_ID="$(cat "$cur")"
  fi
  EV="$P12_EVIDENCE_ROOT/$RUN_ID"
  if [[ ! -d "$EV" ]]; then
    mkdir -p "$EV"
    write_metadata
  fi
  export RUN_ID EV
}

write_metadata() {
  local author="${AUDIT_AUTHOR:-${SUDO_USER:-$(id -un)}}"
  jq -n \
    --arg run_id "$RUN_ID" --arg host "$(hostname -f 2>/dev/null || hostname)" \
    --arg os "$OS_NAME" --arg kernel "$(uname -r)" --arg arch "$(uname -m)" \
    --arg author "$author" --arg org "$AUDIT_ORG" --arg started "$(_ts)" \
    --arg version "$P12_VERSION" --arg virt "$(systemd-detect-virt 2>/dev/null || echo inconnu)" \
    '{run_id:$run_id, host:$host, os:$os, kernel:$kernel, arch:$arch,
      virtualisation:$virt, auditeur:$author, organisation:$org,
      debut:$started, version_outil:$version}' > "$EV/metadata.json"
}

# --- Capture de preuves -------------------------------------------------------
# ev_cmd <fichier relatif> <commande…>
# Exécute la commande, enregistre un en-tête (commande, date, code retour) et
# la sortie complète. Ne fait jamais échouer le script : renvoie le code retour.
ev_cmd() {
  local rel="$1"; shift
  local out="$EV/$rel" rc=0
  mkdir -p "$(dirname "$out")"
  {
    printf '# Commande  : %s\n' "$*"
    printf '# Horodatage: %s\n' "$(_ts)"
    printf '# Hôte      : %s\n' "$(hostname)"
    printf '# ---------------------------------------------------------------\n'
  } > "$out"
  "$@" >> "$out" 2>&1 || rc=$?
  printf '# --- code retour : %s ---\n' "$rc" >> "$out"
  return "$rc"
}

# ev_copy <source> <fichier relatif>  — copie un fichier de configuration
ev_copy() {
  local src="$1" rel="$2"
  [[ -e "$src" ]] || return 0
  mkdir -p "$(dirname "$EV/$rel")"
  cp -a --no-preserve=ownership "$src" "$EV/$rel" 2>/dev/null || cp "$src" "$EV/$rel"
}

# --- Résultats de tests (JSON Lines) -----------------------------------------
# record_result <id> <controle> <PASS|FAIL|WARN|INFO> <titre> <detail> [preuve]
record_result() {
  local id="$1" ctrl="$2" status="$3" title="$4" detail="$5" proof="${6:-}"
  jq -nc --arg id "$id" --arg ctrl "$ctrl" --arg status "$status" \
         --arg title "$title" --arg detail "$detail" --arg proof "$proof" \
         --arg ts "$(_ts)" \
    '{id:$id, controle:$ctrl, statut:$status, titre:$title, detail:$detail,
      preuve:$proof, horodatage:$ts}' >> "$EV/results.jsonl"
  case "$status" in
    PASS) log_ok   "[$id] $title — $detail" ;;
    FAIL) log_err  "[$id] $title — $detail" ;;
    WARN) log_warn "[$id] $title — $detail" ;;
    *)    log_info "[$id] $title — $detail" ;;
  esac
}

# --- Sauvegarde / restauration des fichiers modifiés --------------------------
# Chaque fichier touché est sauvegardé UNE fois (état d'origine) pour permettre
# un retour arrière complet avec « ./projet12.sh rollback ».
backup_file() {
  local f="$1" idx="$P12_BACKUP_DIR/index.tsv"
  touch "$idx"
  grep -qxF -- "$f"$'\t'"PRESENT" "$idx" 2>/dev/null && return 0
  grep -qxF -- "$f"$'\t'"ABSENT"  "$idx" 2>/dev/null && return 0
  if [[ -e "$f" ]]; then
    mkdir -p "$P12_BACKUP_DIR/files$(dirname "$f")"
    cp -a "$f" "$P12_BACKUP_DIR/files$f"
    printf '%s\tPRESENT\n' "$f" >> "$idx"
  else
    printf '%s\tABSENT\n' "$f" >> "$idx"
  fi
}

# install_file <source du dépôt> <destination> [mode]
install_file() {
  local src="$1" dst="$2" mode="${3:-0644}"
  backup_file "$dst"
  install -D -m "$mode" -o root -g root "$src" "$dst"
}

# --- Divers --------------------------------------------------------------------
# Point de départ d'une recherche ausearch -ts. ausearch interprète la date
# selon la locale courante (%x) : on la produit donc avec la même locale.
# Usage : audit_mark ; ausearch -ts "${AUDIT_TS[@]}" …
audit_mark() { AUDIT_TS=( "$(date '+%x')" "$(date '+%X')" ); sleep 1; }

ensure_test_user() {
  if ! id "$P12_TEST_USER" >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin \
            --comment "Projet12 - compte de test non privilegie" "$P12_TEST_USER"
    log_info "Compte de test non privilégié créé : $P12_TEST_USER"
  fi
}

# Exécute une commande en tant que compte non privilégié
as_test_user() { runuser -u "$P12_TEST_USER" -- "$@"; }
