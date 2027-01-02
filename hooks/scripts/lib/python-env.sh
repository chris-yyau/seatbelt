#!/usr/bin/env bash
# Keep the scanned repo off python's import path when it got there through the
# environment. Usage: source this file before running python or a python-based scanner.

unset PYTHONPATH PYTHONHOME
# A relative PYTHONUSERBASE means a different folder after each cd
case "${PYTHONUSERBASE:-}" in /*) ;; *) unset PYTHONUSERBASE ;; esac

# PYTHONUSERBASE or HOME can place the user's site-packages inside the repo. Only then
# turn it off: otherwise a checkov or semgrep installed with pip --user would break.
# python3 -I computes the path without loading anything from it.
if ! python3 -I -c '
import os, site, sys
repo, user_site = map(os.path.realpath, (sys.argv[1], site.getusersitepackages()))
sys.exit(os.path.commonpath([repo, user_site]) == repo)
' "$(git rev-parse --show-toplevel 2>/dev/null || pwd -P)" 2>/dev/null; then
    export PYTHONNOUSERSITE=1
fi
