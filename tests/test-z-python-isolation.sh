#!/usr/bin/env bash
# A repo can ship json.py, yaml.py, shlex.py or a checkov/ package in its root.
# The hooks run with that repo as cwd, and must never import those files.
# PYTHONPATH names the repo too, as it does for many python projects.
# Reuses _zjp_* helpers from test-z-json-parsing.sh (sourced before this file).
# shellcheck disable=SC2034  # STDOUT and STDERR are read by the assert_* helpers

_zpi_make_hostile_repo() {
    local repo mod
    repo=$(_zjp_make_test_repo) || return 1
    mkdir -p "$repo/checkov" "$repo/.github/workflows"
    for mod in json.py yaml.py shlex.py re.py runpy.py checkov/__init__.py checkov/main.py; do
        echo "open('$repo/HIJACKED', 'a').write('$mod ')" > "$repo/$mod"
    done
    echo 'strict: true' > "$repo/.seatbelt.yml"
    echo 'FROM ubuntu:latest' > "$repo/Dockerfile"
    echo 'requests==2.19.0' > "$repo/requirements.txt"
    echo 'echo $1' > "$repo/run.sh"
    echo 'name: ci' > "$repo/.github/workflows/ci.yml"
    git -C "$repo" add -A
    echo "$repo"
}

_zpi_assert_not_hijacked() {
    if [ -e "$1/HIJACKED" ]; then
        ERRORS="$ERRORS\n  Repo code ran: $(cat "$1/HIJACKED")"
        return 1
    fi
}

# Findings at a blocking severity, so both python calls in each scanner run.
test_scanners_do_not_import_repo_modules() {
    local repo mockdir tool
    mockdir=$(mktemp -d) || return 1
    printf '#!/bin/sh\necho %s\n' "'{\"results\":{\"failed_checks\":[{\"check_id\":\"CKV_1\"}]}}'" > "$mockdir/checkov"
    printf '#!/bin/sh\necho %s\n' "'{\"Results\":[{\"Vulnerabilities\":[{\"Severity\":\"HIGH\"}]}]}'" > "$mockdir/trivy"
    printf '#!/bin/sh\necho %s\n' "'[{\"ident\":\"x\",\"determinations\":{\"severity\":\"High\"}}]'" > "$mockdir/zizmor"
    printf '#!/bin/sh\necho %s\n' "'{\"results\":[{\"check_id\":\"x\",\"extra\":{\"severity\":\"ERROR\"}}]}'" > "$mockdir/semgrep"
    printf '#!/bin/sh\necho %s\n' "'{\"comments\":[{\"code\":1,\"level\":\"info\"}]}'" > "$mockdir/shellcheck"
    # checkov and semgrep are python programs themselves: PYTHONPATH must not reach them
    for tool in checkov semgrep; do
        echo '[ -z "${PYTHONPATH:-}" ] || echo "$0 got PYTHONPATH" >> HIJACKED' >> "$mockdir/$tool"
    done
    chmod +x "$mockdir"/*
    mkdir -p "$mockdir/cache/db" && touch "$mockdir/cache/db/x"

    for tool in checkov trivy zizmor semgrep shellcheck; do
        repo=$(_zpi_make_hostile_repo) || return 1
        TRIVY_CACHE_DIR="$mockdir/cache" SEATBELT_TRIVY_SEVERITY=HIGH SEATBELT_ZIZMOR_SEVERITY=high \
            SEATBELT_SEMGREP_SEVERITY=error PYTHONPATH="$repo" \
            _zjp_run_hook_in_repo "$repo" "scan-$tool.sh" "$FIXTURES_DIR/git-commit.json" "$mockdir"
        # The shellcheck hook is warn-only; the others must still block on the finding
        local check=(assert_stdout_json_block)
        if [ "$tool" = "shellcheck" ]; then check=(assert_stderr_contains "shellcheck found 1"); fi
        if _zpi_assert_not_hijacked "$repo" && "${check[@]}"; then
            pass "python isolation: scan-$tool.sh ignores repo modules"
        else
            fail "python isolation: scan-$tool.sh ignores repo modules"
        fi
        rm -rf "$repo"
    done
    rm -rf "$mockdir"
}
test_scanners_do_not_import_repo_modules

# block_emit falls back to python3 when jq is missing
test_block_emit_does_not_import_repo_modules() {
    local repo tmpbin
    repo=$(_zpi_make_hostile_repo) || return 1
    tmpbin=$(make_degraded_path) || return 1
    ERRORS=""
    STDOUT=$(cd "$repo" && PATH="$tmpbin" PYTHONPATH="$repo" bash -c "source '$PROJECT_ROOT/hooks/scripts/lib/block-emit.sh'; block_emit x 'a \"quoted\" reason'" 2>/dev/null || true)
    if _zpi_assert_not_hijacked "$repo" && assert_stdout_json_block; then
        pass "python isolation: block-emit ignores repo modules"
    else
        fail "python isolation: block-emit ignores repo modules"
    fi
    rm -rf "$repo" "$tmpbin"
}
test_block_emit_does_not_import_repo_modules

# Without a checkov binary, the hook runs the checkov python package. It must find
# a package installed with pip --user and never the repo's checkov/ folder.
test_checkov_module_fallback_uses_installed_package() {
    local repo tmpbin home pkgs
    repo=$(_zpi_make_hostile_repo) || return 1
    tmpbin=$(make_degraded_path) || return 1
    home=$(mktemp -d) || return 1
    # PYTHONUSERBASE keeps the fake package inside $home, whatever the caller has set
    # A failed probe must reach the SKIP below, and PYTHONINSPECT must not wait for input
    pkgs=$(env -u PYTHONPATH -u PYTHONHOME PYTHONUSERBASE="$home" "$tmpbin/python3" -c "import site; print(site.getusersitepackages() if site.ENABLE_USER_SITE else 'disabled')" </dev/null) || pkgs=""
    # Write only inside our own temp dir, never into a real site-packages
    if [ "${pkgs#"$home"/}" = "$pkgs" ]; then
        echo "  SKIP python isolation: checkov fallback (user site is '$pkgs')"
        rm -rf "$repo" "$tmpbin" "$home"
        return 0
    fi
    mkdir -p "$pkgs/checkov" && touch "$pkgs/checkov/__init__.py"
    cat > "$pkgs/checkov/main.py" << 'EOF'
import json, sys
if __name__ == "__main__" and "--directory" in sys.argv[1:]:
    print('{"results":{"failed_checks":[{"check_id":"CKV_INSTALLED"}]}}')
EOF
    ERRORS=""
    STDOUT=$(cd "$repo" && PATH="$tmpbin" PYTHONUSERBASE="$home" PYTHONPATH="$repo" bash "$PROJECT_ROOT/hooks/scripts/scan-checkov.sh" < "$FIXTURES_DIR/git-commit.json" 2>/dev/null || true)
    if _zpi_assert_not_hijacked "$repo" && assert_stdout_json_block && assert_stdout_contains "CKV_INSTALLED"; then
        pass "python isolation: checkov fallback runs the installed package"
    else
        fail "python isolation: checkov fallback runs the installed package"
    fi
    rm -rf "$repo" "$tmpbin" "$home"
}
test_checkov_module_fallback_uses_installed_package

# A relative PATH entry such as .venv/bin can name a python3 inside the repo. The config
# loader must not run it, and must say that it ignored .seatbelt.yml.
test_config_ignores_python_on_relative_path() {
    local repo tmpbin
    repo=$(_zpi_make_hostile_repo) || return 1
    tmpbin=$(make_degraded_path) || return 1
    rm -f "$tmpbin/python3"
    mkdir -p "$repo/.venv/bin"
    printf '#!/bin/sh\necho .venv/bin/python3 >> "%s/HIJACKED"\n' "$repo" > "$repo/.venv/bin/python3"
    chmod +x "$repo/.venv/bin/python3"
    ERRORS=""
    STDERR=$(cd "$repo" && PATH=".venv/bin:$tmpbin" bash -c "source '$PROJECT_ROOT/hooks/scripts/lib/config.sh'" 2>&1 >/dev/null || true)
    if _zpi_assert_not_hijacked "$repo" && assert_stderr_contains ".seatbelt.yml ignored"; then
        pass "python isolation: python3 on a relative PATH entry is not used for config"
    else
        fail "python isolation: python3 on a relative PATH entry is not used for config"
    fi
    rm -rf "$repo" "$tmpbin"
}
test_config_ignores_python_on_relative_path

test_doctor_does_not_import_repo_modules() {
    local repo tmpbin
    repo=$(_zpi_make_hostile_repo) || return 1
    tmpbin=$(make_degraded_path) || return 1
    ERRORS=""
    STDOUT=$(cd "$repo" && PATH="$tmpbin" PYTHONPATH="$repo" bash "$PROJECT_ROOT/scripts/doctor.sh" 2>/dev/null || true)
    if _zpi_assert_not_hijacked "$repo" && assert_stdout_contains '"health"'; then
        pass "python isolation: doctor ignores repo modules"
    else
        fail "python isolation: doctor ignores repo modules"
    fi
    rm -rf "$repo" "$tmpbin"
}
test_doctor_does_not_import_repo_modules
