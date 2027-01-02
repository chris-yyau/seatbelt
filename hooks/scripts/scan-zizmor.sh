#!/usr/bin/env bash
# Seatbelt: scan staged GitHub Actions workflows for security issues before git commit
# Scanner: zizmor | Fail mode: warn only (blocks when severity threshold configured)
# Skip: SKIP_ZIZMOR=1 or SKIP_SEATBELT=1

set -euo pipefail
trap 'exit 0' ERR  # fail-open on script errors

# ── Skip overrides ──────────────────────────────────────────────────
# shellcheck disable=SC1091
source "$(cd "$(dirname "$0")" && pwd)/lib/skip-audit.sh" || true
[ "${SKIP_SEATBELT:-0}" = "1" ] && { seatbelt_log_skip "zizmor" "SKIP_SEATBELT"; exit 0; }
[ "${SKIP_ZIZMOR:-0}" = "1" ] && { seatbelt_log_skip "zizmor" "SKIP_ZIZMOR"; exit 0; }

# ── Detect git commit via shared library ─────────────────────────
# shellcheck disable=SC2034  # HOOK_DATA is consumed by sourced detect-commit.sh
HOOK_DATA=$(cat 2>/dev/null || true)
LIB_DIR="$(cd "$(dirname "$0")" && pwd)/lib"
# shellcheck disable=SC1091
if ! source "$LIB_DIR/detect-commit.sh"; then
    echo "SEATBELT DEGRADED: zizmor commit detection unavailable — zizmor scan skipped" >&2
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
rm -f "$SEATBELT_RESULT_DIR/zizmor"

# ── Config file override ─────────────────────────────────────────
# shellcheck disable=SC1091
source "$LIB_DIR/config.sh"
[ "$SEATBELT_ZIZMOR_ENABLED" = "false" ] && exit 0
# shellcheck disable=SC1091
source "$LIB_DIR/block-emit.sh"
# Validate severity threshold if configured
if [ -n "${SEATBELT_ZIZMOR_SEVERITY:-}" ]; then
    _seatbelt_validate_severity "zizmor" "$SEATBELT_ZIZMOR_SEVERITY" "low,medium,high" || SEATBELT_ZIZMOR_SEVERITY=""
fi

# ── zizmor availability ─────────────────────────────────────────────
if ! command -v zizmor &>/dev/null; then
    echo "SEATBELT DEGRADED: zizmor not installed — GitHub Actions scanning DISABLED (brew install zizmor | /seatbelt:setup)" >&2
    exit 0
fi

# ── Extract staged workflow files to temp dir ─────────────────────
SCAN_DIR=$(mktemp -d)
trap 'rm -rf "$SCAN_DIR"' EXIT

# ── Portable timeout for zizmor (scan-wide, not per-file) ────────
TIMEOUT_CMD=""
if [ -n "${SEATBELT_ZIZMOR_TIMEOUT:-}" ]; then
    if command -v timeout &>/dev/null; then
        TIMEOUT_CMD="timeout $SEATBELT_ZIZMOR_TIMEOUT"
    elif command -v gtimeout &>/dev/null; then
        TIMEOUT_CMD="gtimeout $SEATBELT_ZIZMOR_TIMEOUT"
    fi
fi

EXTRACTED=0
EXPECTED=0
_ZIZMOR_BLOCK_REASONS=""
while IFS= read -r -d '' wf; do
    [ -z "$wf" ] && continue

    case "$wf" in
        .github/workflows/*.yml|.github/workflows/*.yaml) ;;
        *)                                                 continue ;;
    esac

    local_mode=$(git ls-files -s -- "$wf" 2>/dev/null | cut -d' ' -f1)
    if [ "$local_mode" = "120000" ] || [ "$local_mode" = "160000" ]; then continue; fi

    EXPECTED=$((EXPECTED + 1))
    mkdir -p "$SCAN_DIR/$(dirname "$wf")" 2>/dev/null || continue
    git show ":$wf" > "$SCAN_DIR/$wf" 2>/dev/null || continue
    EXTRACTED=$((EXTRACTED + 1))

    # zizmor logs to stderr even on success — keep it out of the JSON
    zizmor_stderr="$SCAN_DIR/.zizmor_stderr"
    _ZIZMOR_EXIT=0
    if [ -n "$TIMEOUT_CMD" ]; then
        # shellcheck disable=SC2086
        SCAN_OUTPUT=$($TIMEOUT_CMD zizmor --no-progress --format json "$SCAN_DIR/$wf" 2>"$zizmor_stderr") || _ZIZMOR_EXIT=$?
    else
        SCAN_OUTPUT=$(zizmor --no-progress --format json "$SCAN_DIR/$wf" 2>"$zizmor_stderr") || _ZIZMOR_EXIT=$?
    fi

    # Detect timeout
    if [ "$_ZIZMOR_EXIT" -eq 124 ] || [ "$_ZIZMOR_EXIT" -eq 137 ]; then
        echo "SEATBELT DEGRADED: zizmor timed out after ${SEATBELT_ZIZMOR_TIMEOUT}s on $(basename "$wf")" >&2
        continue
    fi

    # Exit 0 is clean and 10-14 report findings; anything else is a failed run
    case "$_ZIZMOR_EXIT" in
        0|1[0-4]) ;;
        *)
            echo "SEATBELT: zizmor: scan of $(basename "$wf") failed (exit $_ZIZMOR_EXIT) — results may be incomplete" >&2
            grep -m3 -E '^(fatal|error)' "$zizmor_stderr" >&2 || true ;;
    esac

    # Parse JSON for findings
    # zizmor v1 JSON schema: top-level array with ident, determinations.severity,
    # and locations[].symbolic.key.Local.given_path
    FINDING_INFO=$(printf '%s' "$SCAN_OUTPUT" | python3 -I -c "
import sys, json
try:
    data = json.load(sys.stdin)
    # zizmor outputs a top-level array of findings
    if not isinstance(data, list):
        print('-1|')
        sys.exit(0)
    count = len(data)
    summary_lines = []
    for f in data[:5]:
        ident = f.get('ident', f.get('rule', ''))
        det = f.get('determinations', {})
        severity = det.get('severity', f.get('severity', '')) if isinstance(det, dict) else ''
        file_path = ''
        locs = f.get('locations', [])
        if locs:
            sym = locs[0].get('symbolic', {})
            key = sym.get('key', {})
            local = key.get('Local', {}) if isinstance(key, dict) else {}
            file_path = local.get('given_path', '') if isinstance(local, dict) else ''
        summary_lines.append(f'  {ident} [{severity}] {file_path}')
    summary = '; '.join(summary_lines)
    print(f'{count}|{summary}')
except Exception:
    print('-1|')
" 2>/dev/null || echo "-1|")

    FINDING_COUNT="${FINDING_INFO%%|*}"
    FINDING_SUMMARY="${FINDING_INFO#*|}"

    # Fallback to grep if JSON parse failed (handles older zizmor that ignores --format json)
    if [ "$FINDING_COUNT" = "-1" ]; then
        if grep -qE '(warning|error)\[' <<< "$SCAN_OUTPUT"; then
            HITS=$(echo "$SCAN_OUTPUT" | grep -cE '(warning|error)\[' 2>/dev/null || echo "0")
            echo "SEATBELT: zizmor found ${HITS} issue(s) in $(basename "$wf"):" >&2
            grep -m3 -E '(warning|error)\[' <<< "$SCAN_OUTPUT" >&2
            # Write result for summary aggregation (append: multiple workflows may have findings)
            mkdir -p "$SEATBELT_RESULT_DIR"
            echo "${HITS} issue(s) in $(basename "$wf")" >> "$SEATBELT_RESULT_DIR/zizmor"

            # Severity gating on text fallback: text output lacks per-finding
            # severity, so low/medium both conservatively block on any finding
            # (over-block is the safe default); only 'high' narrows to error[.
            # Reachable only when JSON parsing fails (ancient zizmor).
            if [ -n "${SEATBELT_ZIZMOR_SEVERITY:-}" ]; then
                _sev_lower=$(printf '%s' "$SEATBELT_ZIZMOR_SEVERITY" | tr '[:upper:]' '[:lower:]')
                _has_blocking_text=""
                case "$_sev_lower" in
                    low)    grep -qE '(warning|error)\[' <<< "$SCAN_OUTPUT" && _has_blocking_text="yes" ;;
                    medium) grep -qE '(warning|error)\[' <<< "$SCAN_OUTPUT" && _has_blocking_text="yes" ;;
                    high)   grep -qE 'error\[' <<< "$SCAN_OUTPUT" && _has_blocking_text="yes" ;;
                esac
                if [ "$_has_blocking_text" = "yes" ]; then
                    _ZIZMOR_BLOCK_REASONS="${_ZIZMOR_BLOCK_REASONS}${HITS} issue(s) in $(basename "$wf"); "
                fi
                unset _sev_lower _has_blocking_text
            fi
        else
            # Neither JSON nor text findings (a clean scan prints []) — likely a CLI error
            # (e.g. --format json unsupported). Emit a degraded warning rather than silently skip.
            echo "SEATBELT: zizmor: could not parse scan output for $(basename "$wf") — scan result unknown" >&2
        fi
    else
        if [ "$FINDING_COUNT" -gt 0 ] 2>/dev/null; then
            echo "SEATBELT: zizmor found ${FINDING_COUNT} issue(s) in $(basename "$wf"):" >&2
            if [ -n "$FINDING_SUMMARY" ]; then
                printf '%s\n' "$FINDING_SUMMARY" >&2
            fi
            # Write result for summary aggregation (append: multiple workflows may have findings)
            mkdir -p "$SEATBELT_RESULT_DIR"
            echo "${FINDING_COUNT} issue(s) in $(basename "$wf")" >> "$SEATBELT_RESULT_DIR/zizmor"

            # Severity gating: if threshold configured, check if any finding meets it
            if [ -n "${SEATBELT_ZIZMOR_SEVERITY:-}" ]; then
                _zizmor_has_blocking=$(printf '%s' "$SCAN_OUTPUT" | SEATBELT_ZIZMOR_SEVERITY="$SEATBELT_ZIZMOR_SEVERITY" python3 -I -c "
import sys, json, os
try:
    data = json.load(sys.stdin)
    if not isinstance(data, list):
        sys.exit(0)
    threshold = os.environ.get('SEATBELT_ZIZMOR_SEVERITY', '').lower()
    scale = ['low', 'medium', 'high']
    if threshold not in scale:
        sys.exit(0)
    ti = scale.index(threshold)
    for f in data:
        det = f.get('determinations', {})
        sev = (det.get('severity', '') if isinstance(det, dict) else '').lower()
        if not sev:
            sev = f.get('severity', '').lower()
        if sev in scale and scale.index(sev) >= ti:
            print('yes')
            sys.exit(0)
except Exception:
    print('error')
" 2>/dev/null || true)
                if [ "$_zizmor_has_blocking" = "error" ]; then
                    echo "SEATBELT: zizmor: severity gating could not parse scan output — treating as blocking" >&2
                    _zizmor_has_blocking="yes"
                fi
                if [ "$_zizmor_has_blocking" = "yes" ]; then
                    _ZIZMOR_BLOCK_REASONS="${_ZIZMOR_BLOCK_REASONS}${FINDING_COUNT} issue(s) in $(basename "$wf"); "
                fi
                unset _zizmor_has_blocking
            fi
        fi
    fi
done < <(git diff -z --cached --name-only --diff-filter=ACMR 2>/dev/null)

[ "$EXPECTED" -eq 0 ] && exit 0

if [ "$EXTRACTED" -lt "$EXPECTED" ]; then
    echo "SEATBELT: zizmor: extracted $EXTRACTED/$EXPECTED staged files (some skipped)" >&2
fi

# Emit a single block decision after scanning all files (hook protocol expects one JSON)
if [ -n "$_ZIZMOR_BLOCK_REASONS" ]; then
    block_emit "zizmor" "Issues at or above ${SEATBELT_ZIZMOR_SEVERITY} severity — ${_ZIZMOR_BLOCK_REASONS%%; }"
fi

exit 0
