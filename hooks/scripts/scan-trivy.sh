#!/usr/bin/env bash
# Seatbelt: scan staged lock files for dependency CVEs before git commit
# Scanner: trivy | Fail mode: warn only (blocks when severity threshold configured)
# Skip: SKIP_TRIVY=1 or SKIP_SEATBELT=1

set -euo pipefail
trap 'exit 0' ERR  # fail-open on script errors

# ── Skip overrides ──────────────────────────────────────────────────
# shellcheck disable=SC1091
source "$(cd "$(dirname "$0")" && pwd)/lib/skip-audit.sh" || true
[ "${SKIP_SEATBELT:-0}" = "1" ] && { seatbelt_log_skip "trivy" "SKIP_SEATBELT"; exit 0; }
[ "${SKIP_TRIVY:-0}" = "1" ] && { seatbelt_log_skip "trivy" "SKIP_TRIVY"; exit 0; }

# ── Detect git commit via shared library ─────────────────────────
# shellcheck disable=SC2034  # HOOK_DATA is consumed by sourced detect-commit.sh
HOOK_DATA=$(cat 2>/dev/null || true)
LIB_DIR="$(cd "$(dirname "$0")" && pwd)/lib"
# shellcheck disable=SC1091
if ! source "$LIB_DIR/detect-commit.sh"; then
    echo "SEATBELT DEGRADED: trivy commit detection unavailable — trivy scan skipped" >&2
    exit 0
fi
[ "$IS_GIT_COMMIT" != "yes" ] && exit 0
git rev-parse --is-inside-work-tree &>/dev/null || exit 0

# ── Clean stale results from a previous blocked commit ───────────
# PreToolUse scanners write results, but if a blocking scanner prevents the
# commit, the PostToolUse summary hook never fires and stale files persist.
# Clean unconditionally on every commit attempt, before any early exits.
# shellcheck disable=SC1091
source "$LIB_DIR/result-dir.sh"
# Clear our own stale result before any early exit, so a now-disabled
# scanner doesn't leave a prior run's findings for the summary to count.
rm -f "$SEATBELT_RESULT_DIR/trivy"

# ── Config file override ─────────────────────────────────────────
# shellcheck disable=SC1091
source "$LIB_DIR/config.sh"
[ "$SEATBELT_TRIVY_ENABLED" = "false" ] && exit 0
# shellcheck disable=SC1091
source "$LIB_DIR/block-emit.sh"
# Validate severity threshold if configured
if [ -n "${SEATBELT_TRIVY_SEVERITY:-}" ]; then
    _seatbelt_validate_severity "trivy" "$SEATBELT_TRIVY_SEVERITY" "HIGH,CRITICAL" || SEATBELT_TRIVY_SEVERITY=""
fi

# ── trivy availability ──────────────────────────────────────────────
if ! command -v trivy &>/dev/null; then
    echo "SEATBELT DEGRADED: trivy not installed — dependency CVE scanning DISABLED (brew install trivy | /seatbelt:setup)" >&2
    exit 0
fi

# ── Early exit: no lock files staged ──────────────────────────────
HAS_LOCKFILES=0
while IFS= read -r -d '' path; do
    case "$path" in
        *package-lock.json|*yarn.lock|*pnpm-lock.yaml|*Cargo.lock|*requirements.txt|*poetry.lock|*uv.lock|*Pipfile.lock|*go.sum|*Gemfile.lock|*composer.lock)
            HAS_LOCKFILES=1; break ;;
    esac
done < <(git diff -z --cached --name-only --diff-filter=ACMR 2>/dev/null || true)
[ "$HAS_LOCKFILES" -eq 0 ] && exit 0

# ── Extract staged lock files to temp dir ─────────────────────────
SCAN_DIR=$(mktemp -d)
trap 'rm -rf "$SCAN_DIR"' EXIT

# ── Check trivy DB cache ───────────────────────────────────────────
TRIVY_CACHE="${TRIVY_CACHE_DIR:-}"
if [ -z "$TRIVY_CACHE" ]; then
    if [ "$(uname)" = "Darwin" ]; then
        TRIVY_CACHE="${HOME}/Library/Caches/trivy/db"
    else
        TRIVY_CACHE="${HOME}/.cache/trivy/db"
    fi
else
    TRIVY_CACHE="${TRIVY_CACHE}/db"
fi

if [ ! -d "$TRIVY_CACHE" ] || [ -z "$(ls -A "$TRIVY_CACHE" 2>/dev/null)" ]; then
    echo "SEATBELT: trivy: no vulnerability DB cached — run 'trivy image --download-db-only' to enable dep scanning" >&2
    exit 0
fi

# ── Portable timeout (config-driven) ─────────────────────────────
TIMEOUT_CMD=""
if [ -n "${SEATBELT_TRIVY_TIMEOUT:-}" ]; then
    if command -v timeout &>/dev/null; then
        TIMEOUT_CMD="timeout $SEATBELT_TRIVY_TIMEOUT"
    elif command -v gtimeout &>/dev/null; then
        TIMEOUT_CMD="gtimeout $SEATBELT_TRIVY_TIMEOUT"
    fi
fi

EXTRACTED=0
EXPECTED=0
_TRIVY_BLOCK_REASONS=""
while IFS= read -r -d '' lf; do
    [ -z "$lf" ] && continue

    case "$lf" in
        *package-lock.json|*yarn.lock|*pnpm-lock.yaml) ;;
        *Cargo.lock|*requirements.txt|*poetry.lock)     ;;
        *uv.lock|*Pipfile.lock|*go.sum)                 ;;
        *Gemfile.lock|*composer.lock)                    ;;
        *)                                              continue ;;
    esac

    local_mode=$(git ls-files -s -- "$lf" 2>/dev/null | cut -d' ' -f1)
    if [ "$local_mode" = "120000" ] || [ "$local_mode" = "160000" ]; then continue; fi

    EXPECTED=$((EXPECTED + 1))
    mkdir -p "$SCAN_DIR/$(dirname "$lf")" 2>/dev/null || continue
    git show ":$lf" > "$SCAN_DIR/$lf" 2>/dev/null || continue
    EXTRACTED=$((EXTRACTED + 1))

    trivy_stderr="$SCAN_DIR/.trivy_stderr_$(basename "$lf")"
    if [ -n "$TIMEOUT_CMD" ]; then
        SCAN_OUTPUT=$($TIMEOUT_CMD trivy fs --scanners vuln --severity HIGH,CRITICAL --skip-db-update --no-progress --format json "$SCAN_DIR/$lf" 2>"$trivy_stderr") || true
    else
        SCAN_OUTPUT=$(trivy fs --scanners vuln --severity HIGH,CRITICAL --skip-db-update --no-progress --format json "$SCAN_DIR/$lf" 2>"$trivy_stderr") || true
    fi

    # Parse JSON for findings
    FINDING_INFO=$(printf '%s' "$SCAN_OUTPUT" | python3 -I -c "
import sys, json
try:
    data = json.load(sys.stdin)
    results = data.get('Results', []) or []
    total = 0
    summary_lines = []
    for result in results:
        vulns = result.get('Vulnerabilities') or []
        total += len(vulns)
        for v in vulns[:3]:
            vid = v.get('VulnerabilityID', '')
            sev = v.get('Severity', '')
            pkg = v.get('PkgName', '')
            ver = v.get('InstalledVersion', '')
            summary_lines.append(f'  {vid} [{sev}] {pkg} {ver}')
    summary = '; '.join(summary_lines[:5])
    print(f'{total}|{summary}')
except Exception:
    print('-1|')
" 2>/dev/null || echo "-1|")

    FINDING_COUNT="${FINDING_INFO%%|*}"
    FINDING_SUMMARY="${FINDING_INFO#*|}"

    # Handle parse result
    if [ "$FINDING_COUNT" = "-1" ]; then
        # JSON parse failed (truncated output, unexpected format, etc.)
        # Fail-open with a degraded warning rather than silently skipping.
        trivy_err=$(head -3 < "$trivy_stderr" 2>/dev/null || true)
        if [ -n "$trivy_err" ]; then
            echo "SEATBELT: trivy: could not parse scan output for $(basename "$lf") — ${trivy_err}" >&2
        else
            echo "SEATBELT: trivy: could not parse scan output for $(basename "$lf") — scan result unknown" >&2
        fi
    else
        if [ "$FINDING_COUNT" -gt 0 ] 2>/dev/null; then
            echo "SEATBELT: trivy found ${FINDING_COUNT} vulnerabilit$([ "$FINDING_COUNT" -eq 1 ] && echo 'y' || echo 'ies') in $(basename "$lf"):" >&2
            if [ -n "$FINDING_SUMMARY" ]; then
                printf '%s\n' "$FINDING_SUMMARY" >&2
            fi
            # Write result for summary aggregation (append: multiple lockfiles may have findings)
            mkdir -p "$SEATBELT_RESULT_DIR"
            echo "${FINDING_COUNT} vulnerabilit$([ "$FINDING_COUNT" -eq 1 ] && echo 'y' || echo 'ies') in $(basename "$lf")" >> "$SEATBELT_RESULT_DIR/trivy"

            # Severity gating: if threshold configured, check if any finding meets it
            if [ -n "${SEATBELT_TRIVY_SEVERITY:-}" ]; then
                _trivy_has_blocking=$(printf '%s' "$SCAN_OUTPUT" | SEATBELT_TRIVY_SEVERITY="$SEATBELT_TRIVY_SEVERITY" python3 -I -c "
import sys, json, os
try:
    data = json.load(sys.stdin)
    threshold = os.environ.get('SEATBELT_TRIVY_SEVERITY', '').upper()
    scale = ['HIGH', 'CRITICAL']
    if threshold not in scale:
        sys.exit(0)
    ti = scale.index(threshold)
    for result in data.get('Results', []) or []:
        for v in result.get('Vulnerabilities') or []:
            sev = v.get('Severity', '').upper()
            if sev in scale and scale.index(sev) >= ti:
                print('yes')
                sys.exit(0)
except Exception:
    print('error')
" 2>/dev/null || true)
                if [ "$_trivy_has_blocking" = "error" ]; then
                    echo "SEATBELT: trivy: severity gating could not parse scan output — treating as blocking" >&2
                    _trivy_has_blocking="yes"
                fi
                if [ "$_trivy_has_blocking" = "yes" ]; then
                    _TRIVY_BLOCK_REASONS="${_TRIVY_BLOCK_REASONS}${FINDING_COUNT} finding(s) in $(basename "$lf"); "
                fi
                unset _trivy_has_blocking
            fi
        fi
    fi
done < <(git diff -z --cached --name-only --diff-filter=ACMR 2>/dev/null)

[ "$EXPECTED" -eq 0 ] && exit 0

if [ "$EXTRACTED" -lt "$EXPECTED" ]; then
    echo "SEATBELT: trivy: extracted $EXTRACTED/$EXPECTED staged files (some skipped)" >&2
fi

# Emit a single block decision after scanning all files (hook protocol expects one JSON)
if [ -n "$_TRIVY_BLOCK_REASONS" ]; then
    block_emit "trivy" "Vulnerability findings at or above ${SEATBELT_TRIVY_SEVERITY} severity — ${_TRIVY_BLOCK_REASONS%%; }"
fi

exit 0
