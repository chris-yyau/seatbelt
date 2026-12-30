#!/usr/bin/env bash
# The two workflow duplicate checks must find the workflow's own earlier posts (#46).
# Each runs the workflow's own --jq filter on data in the shape `gh` returns:
# "github-actions" for PR comments, "app/github-actions" for issues.

# check_dedup <name> <workflow> <sed pattern for the filter> <JSON>
check_dedup() {
    local filter got
    filter=$(sed -n "s/.*--jq '\($3.*select(.author.login.*\)' 2>.*/\1/p" "$PROJECT_ROOT/.github/workflows/$2")
    got=$(printf '%s' "$4" | jq -r "${filter:-error(\"no filter in $2\")}" 2>&1) || true
    if [[ "$got" == "own" ]]; then
        pass "$1"
    else
        # shellcheck disable=SC2034 # fail() in run-tests.sh prints it
        ERRORS="\n  Expected only 'own', got: $got"
        fail "$1"
    fi
}

check_dedup "dependabot-auto-merge: finds its own PR comment" dependabot-auto-merge.yml '\.comments' \
    '{"comments":[{"author":{"login":"github-actions"},"body":"own"},{"author":{"login":"someone"},"body":"other"}]}'
check_dedup "bypass-audit: finds its own audit issue" bypass-audit.yml '\.\[\]' \
    '[{"author":{"login":"app/github-actions"},"title":"own"},{"author":{"login":"someone"},"title":"other"}]'

# The audit skips a commit for an earlier issue, but never a confirmed bypass for
# an issue that only reports a failed lookup. Runs the
# workflow's own title check: <name> <existing title> <want> [kind of the new issue].
check_audit_title() {
    # shellcheck disable=SC2034 # the evaluated workflow lines read these
    local check got EXISTING_TITLES="$2" kind="${4:-Admin Bypass}" sha=0123456789abcdef short=0123456789ab
    check=$(sed -n '/legacy_short=\$(/,/; then$/p' "$PROJECT_ROOT/.github/workflows/bypass-audit.yml")
    got=$(eval "$check echo skip; else echo file; fi" 2>&1) || true
    if [[ "$got" == "$3" ]]; then
        pass "$1"
    else
        # shellcheck disable=SC2034 # fail() in run-tests.sh prints it
        ERRORS="\n  Expected '$3', got: $got"
        fail "$1"
    fi
}

check_audit_title "bypass-audit: same kind and commit is skipped" "Admin Bypass: 0123456789ab by @a" skip
check_audit_title "bypass-audit: a second failed lookup is skipped" "Audit Verification Failed: 0123456789ab by @a" skip "Audit Verification Failed"
check_audit_title "bypass-audit: an earlier failed lookup does not hide a bypass" "Audit Verification Failed: 0123456789ab by @a" file
check_audit_title "bypass-audit: a confirmed bypass covers a later failed lookup" "Admin Bypass: 0123456789ab by @a" skip "Audit Verification Failed"
check_audit_title "bypass-audit: another commit is filed" "Admin Bypass: ba9876543210 by @a" file
