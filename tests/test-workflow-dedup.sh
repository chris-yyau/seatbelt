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
