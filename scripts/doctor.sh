#!/usr/bin/env bash
# Seatbelt doctor: detect installed scanners and report status as JSON
set -euo pipefail

# PYTHONPATH often names the repo itself, whose files must not be importable here
unset PYTHONPATH PYTHONHOME

# ── Helper: JSON-escape a string via python3 ────────────────────────
json_str() {
    local val="$1"
    if [ -z "$val" ]; then
        printf 'null'
    elif command -v python3 &>/dev/null; then
        python3 -I -c "import json,sys; print(json.dumps(sys.argv[1]))" "$val" | tr -d '\n'
    else
        # Fallback: escape quotes and backslashes
        local escaped
        escaped=$(printf '%s' "$val" | sed 's/\\/\\\\/g; s/"/\\"/g' | tr '\n' ' ')
        printf '"%s"' "$escaped"
    fi
}

# ── Helper: get version for a known tool ─────────────────────────────
get_version() {
    local name="$1"
    case "$name" in
        gitleaks) gitleaks version 2>/dev/null | head -1 ;;
        checkov)  checkov --version 2>/dev/null | head -1 ;;
        trivy)    trivy --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 ;;
        zizmor)   zizmor --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 ;;
        semgrep)    semgrep --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 ;;
        shellcheck) shellcheck --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 ;;
    esac
}

# ── Helper: check if trivy DB is cached ──────────────────────────────
check_trivy_db() {
    local db_dir=""

    if [ -n "${TRIVY_CACHE_DIR:-}" ]; then
        db_dir="${TRIVY_CACHE_DIR}/db"
    elif [ "$(uname -s)" = "Darwin" ]; then
        db_dir="${HOME}/Library/Caches/trivy/db"
    else
        db_dir="${HOME}/.cache/trivy/db"
    fi

    if [ -d "$db_dir" ] && [ -n "$(ls -A "$db_dir" 2>/dev/null)" ]; then
        echo "true"
    else
        echo "false"
    fi
}

# ── Helper: get recommended install command ───────────────────────────
get_install_cmd() {
    local name="$1"
    local has_brew="false"
    local has_pip3="false"
    local has_cargo="false"
    local has_go="false"

    if grep -qw "brew" <<< "$PMS_RAW";    then has_brew="true";  fi
    if grep -qw "pip3" <<< "$PMS_RAW";    then has_pip3="true";  fi
    if grep -qw "cargo" <<< "$PMS_RAW";   then has_cargo="true"; fi
    if grep -qw "go" <<< "$PMS_RAW";      then has_go="true";    fi

    case "$name" in
        gitleaks)
            if [ "$has_brew" = "true" ]; then
                echo "brew install gitleaks"
            elif [ "$has_go" = "true" ]; then
                echo "go install github.com/gitleaks/gitleaks/v8@latest"
            else
                echo "https://github.com/gitleaks/gitleaks/releases"
            fi
            ;;
        checkov)
            if [ "$has_pip3" = "true" ]; then
                echo "pip3 install checkov"
            elif [ "$has_brew" = "true" ]; then
                echo "brew install checkov"
            else
                echo "https://www.checkov.io/2.Basics/Installing%20Checkov.html"
            fi
            ;;
        trivy)
            if [ "$has_brew" = "true" ]; then
                echo "brew install trivy"
            else
                echo "https://aquasecurity.github.io/trivy/latest/getting-started/installation/"
            fi
            ;;
        zizmor)
            if [ "$has_brew" = "true" ]; then
                echo "brew install zizmor"
            elif [ "$has_pip3" = "true" ]; then
                echo "pip3 install zizmor"
            elif [ "$has_cargo" = "true" ]; then
                echo "cargo install zizmor"
            else
                echo "https://woodruffw.github.io/zizmor/installation/"
            fi
            ;;
        semgrep)
            if [ "$has_brew" = "true" ]; then
                echo "brew install semgrep"
            elif [ "$has_pip3" = "true" ]; then
                echo "pip3 install semgrep"
            else
                echo "https://semgrep.dev/docs/getting-started/"
            fi
            ;;
        shellcheck)
            if [ "$has_brew" = "true" ]; then
                echo "brew install shellcheck"
            elif grep -qw "apt-get" <<< "$PMS_RAW"; then
                echo "sudo apt-get install -y shellcheck"
            else
                echo "https://www.shellcheck.net/"
            fi
            ;;
    esac
}

# ── Helper: check tool and get version ──────────────────────────────
check_tool() {
    local name="$1"
    local path=""
    local version=""
    local installed=false

    path=$(command -v "$name" 2>/dev/null || true)
    if [ -n "$path" ]; then
        installed=true
        version=$(get_version "$name" || true)
    fi

    # checkov fallback: python3 -m checkov
    if [ "$installed" = "false" ] && [ "$name" = "checkov" ]; then
        # Run from / so a checkov/ folder in the repo is not mistaken for the package
        if (cd / && python3 -c "import checkov") &>/dev/null; then
            installed=true
            path="python3 -m checkov.main"
            version=$(cd / && python3 -m checkov.main --version 2>/dev/null | head -1 || true)
        fi
    fi

    # Compute install_cmd (null when installed, command string when missing)
    local install_cmd="null"
    if [ "$installed" = "false" ]; then
        install_cmd="$(json_str "$(get_install_cmd "$name")")"
    fi

    # Trivy gets an extra db_cached field (only meaningful when installed)
    if [ "$name" = "trivy" ]; then
        local db_cached="false"
        if [ "$installed" = "true" ]; then
            db_cached=$(check_trivy_db)
        fi
        printf '{"installed":%s,"version":%s,"path":%s,"db_cached":%s,"install_cmd":%s}' \
            "$installed" \
            "$(json_str "$version")" \
            "$(json_str "$path")" \
            "$db_cached" \
            "$install_cmd"
    else
        printf '{"installed":%s,"version":%s,"path":%s,"install_cmd":%s}' \
            "$installed" \
            "$(json_str "$version")" \
            "$(json_str "$path")" \
            "$install_cmd"
    fi
}

# ── Detect platform ────────────────────────────────────────────────
PLATFORM="$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m)"

# ── Detect package managers (raw list for get_install_cmd) ───────────
PMS_RAW=""
for pm in brew pip3 cargo apt-get go; do
    if command -v "$pm" &>/dev/null; then
        PMS_RAW="$PMS_RAW $pm"
    fi
done

# ── Build package managers JSON array ────────────────────────────────
PMS=""
for pm in brew pip3 cargo apt-get go; do
    if command -v "$pm" &>/dev/null; then
        [ -n "$PMS" ] && PMS="${PMS},"
        PMS="${PMS}\"${pm}\""
    fi
done

# ── Check each scanner ─────────────────────────────────────────────
GITLEAKS=$(check_tool "gitleaks")
CHECKOV=$(check_tool "checkov")
TRIVY=$(check_tool "trivy")
ZIZMOR=$(check_tool "zizmor")
SEMGREP=$(check_tool "semgrep")
SHELLCHECK=$(check_tool "shellcheck")

# ── Compute health score ─────────────────────────────────────────────
# Trivy is "active" only when installed AND db_cached is true.
# All other scanners are active when installed.
# Prefer python3 (field-order independent); fall back to glob patterns.
if command -v python3 &>/dev/null; then
    ACTIVE_COUNT=$(python3 -I -c "
import sys, json
scanners = json.loads(sys.argv[1])
active = 0
for name in ['gitleaks', 'checkov', 'zizmor', 'semgrep', 'shellcheck']:
    if scanners[name].get('installed', False):
        active += 1
trivy = scanners['trivy']
if trivy.get('installed', False) and trivy.get('db_cached', False):
    active += 1
print(active)
" "{\"gitleaks\":${GITLEAKS},\"checkov\":${CHECKOV},\"trivy\":${TRIVY},\"zizmor\":${ZIZMOR},\"semgrep\":${SEMGREP},\"shellcheck\":${SHELLCHECK}}" 2>/dev/null || echo "0")
else
    # Fallback: glob patterns (order-dependent but works without python3)
    ACTIVE_COUNT=0
    for check_var in "$GITLEAKS" "$CHECKOV" "$ZIZMOR" "$SEMGREP" "$SHELLCHECK"; do
        case "$check_var" in
            *'"installed":true'*) ACTIVE_COUNT=$((ACTIVE_COUNT + 1)) ;;
        esac
    done
    case "$TRIVY" in
        *'"installed":true'*'"db_cached":true'*) ACTIVE_COUNT=$((ACTIVE_COUNT + 1)) ;;
    esac
fi
HEALTH="{\"active\":${ACTIVE_COUNT},\"total\":6,\"score\":\"${ACTIVE_COUNT}/6\"}"

# ── Advisory checks (not part of health score) ──────────────────
# Git config booleans can be true/yes/on/1 — normalize to true/false
_gpgsign_raw=$(git config --get commit.gpgsign 2>/dev/null || true)
case "$_gpgsign_raw" in
    true|yes|on|1) GPGSIGN_CONFIGURED="true" ;;
    *)             GPGSIGN_CONFIGURED="false" ;;
esac
unset _gpgsign_raw

# Honor .seatbelt.yml config for advisory scanners
# shellcheck disable=SC1091
source "$(cd "$(dirname "$0")/../hooks/scripts/lib" 2>/dev/null && pwd)/config.sh" 2>/dev/null || true
# Match hook behavior: only "false" disables, everything else is enabled
_cl_raw="${SEATBELT_COMMITLINT_ENABLED:-true}"
_sg_raw="${SEATBELT_SIGNING_ENABLED:-true}"
[ "$_cl_raw" = "false" ] && COMMITLINT_ADV_ENABLED="false" || COMMITLINT_ADV_ENABLED="true"
[ "$_sg_raw" = "false" ] && SIGNING_ADV_ENABLED="false" || SIGNING_ADV_ENABLED="true"
unset _cl_raw _sg_raw

# ── v6 config values ────────────────────────────────────────────────
# Normalize strict to JSON boolean (match block-emit.sh: only "false" disables)
_strict_raw="${SEATBELT_STRICT:-true}"
[ "$_strict_raw" = "false" ] && _strict_val="false" || _strict_val="true"
unset _strict_raw
_trivy_sev="${SEATBELT_TRIVY_SEVERITY:-}"
_semgrep_sev="${SEATBELT_SEMGREP_SEVERITY:-}"
_zizmor_sev="${SEATBELT_ZIZMOR_SEVERITY:-}"
_semgrep_ruleset="${SEATBELT_SEMGREP_RULESET:-p/security-audit}"
# Format severity as JSON (null if empty, quoted string otherwise)
_trivy_sev_json="null"; [ -n "$_trivy_sev" ] && _trivy_sev_json="$(json_str "$_trivy_sev")"
_semgrep_sev_json="null"; [ -n "$_semgrep_sev" ] && _semgrep_sev_json="$(json_str "$_semgrep_sev")"
_zizmor_sev_json="null"; [ -n "$_zizmor_sev" ] && _zizmor_sev_json="$(json_str "$_zizmor_sev")"

# ── Output JSON ─────────────────────────────────────────────────────
cat <<EOF
{"health":${HEALTH},"strict":${_strict_val},"gitleaks":${GITLEAKS},"checkov":${CHECKOV},"trivy":${TRIVY},"zizmor":${ZIZMOR},"semgrep":${SEMGREP},"shellcheck":${SHELLCHECK},"advisory":{"commitlint":{"enabled":${COMMITLINT_ADV_ENABLED}},"signing":{"enabled":${SIGNING_ADV_ENABLED},"gpgsign_configured":${GPGSIGN_CONFIGURED}}},"config":{"trivy_severity":${_trivy_sev_json},"semgrep_severity":${_semgrep_sev_json},"zizmor_severity":${_zizmor_sev_json},"semgrep_ruleset":$(json_str "$_semgrep_ruleset")},"platform":"${PLATFORM}","package_managers":[${PMS}]}
EOF
