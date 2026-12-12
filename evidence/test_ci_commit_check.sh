#!/bin/bash
# Host test for evidence/ci_commit_check.sh on this repository's own history: no
# QNX or guest. Each case is one throwaway commit on top of this checkout, in a
# scratch clone, and the checker from this tree runs on it. Needs the run of
# record's pins ("record": true) and F in the history. Run on Linux (WSL):
#   bash evidence/test_ci_commit_check.sh
# Each check prints expected, got and PASS or FAIL; exits non-zero on a failure.
set -uo pipefail
SRC=$(cd "$(dirname "$0")/.." && pwd)
CHECK=$SRC/evidence/ci_commit_check.sh
BASE=$(git -C "$SRC" rev-parse HEAD)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
fails=0

check() { # $1 label, $2 expected, $3 got
    if [ "$2" = "$3" ]; then r=PASS; else r=FAIL; fails=$((fails+1)); fi
    printf '%-66s | expected %s | got %s | %s\n' "$1" "$2" "$3" "$r"
}
tgit() { git -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false "$@"; }

git clone -q "$SRC" "$T/r"
cd "$T/r" || exit 1
tgit checkout -q --detach "$BASE"
F=$(python3 -c 'import json; print(json.load(open("evidence/fleet-pins.json"))["commit"])')

case_() { # $1 label, $2 expected exit; the change is made by the commands after
    label=$1; want=$2; shift 2
    tgit checkout -q --detach "$BASE"
    "$@"
    tgit add -A && tgit commit -q -m "$label"
    OUT=$(bash "$CHECK" 2>&1); RC=$?
    check "$label" "$want" "$RC"
}
edit() { echo "a later line" >> "$1"; }
add() { mkdir -p "$(dirname "$1")" && echo "new" > "$1"; }

echo "== ci_commit_check.sh: what may change after the run of record's commit F"
OUT=$(bash "$CHECK" 2>&1); RC=$?
check "this checkout passes" 0 "$RC"
check "  and says the code is unchanged since F" 1 "$(echo "$OUT" | grep -c "code unchanged since $F")"
check "  F is an ancestor of this checkout" 0 "$(git merge-base --is-ancestor "$F" HEAD; echo $?)"

case_ "a change to README.md passes" 0 edit README.md
case_ "a change to docs/BUILD.md passes" 0 edit docs/BUILD.md
case_ "a new docs/NOTES.md passes" 0 add docs/NOTES.md
case_ "a change to evidence/README.md passes" 0 edit evidence/README.md
case_ "a change to src/ fails" 1 edit src/reprieved.c
check "  and names the file" 1 "$(echo "$OUT" | grep -c 'src/reprieved.c')"
case_ "a change to evidence/verify.py fails" 1 edit evidence/verify.py
case_ "a change to evidence/requirements.txt fails" 1 edit evidence/requirements.txt
case_ "a change to the workflow fails" 1 edit .github/workflows/verify.yml
case_ "a change to build/host_tests.sh passes" 0 edit build/host_tests.sh
case_ "a change to any other build/ file fails" 1 edit build/build.sh
case_ "a change to build/test_run_campaign.sh fails" 1 edit build/test_run_campaign.sh
case_ "a new build/host_tests.sh.d/x.sh fails" 1 add build/host_tests.sh.d/x.sh
case_ "a new non-doc file fails" 1 add tools/new_tool.py
case_ "a new workflow fails" 1 add .github/workflows/other.yml
case_ "a new .md outside the documentation paths fails" 1 add src/notes.md
case_ "a new .py named like a doc path fails" 1 add docs/BUILD.md.py
case_ "a file under a directory named README.md fails" 1 eval 'git rm -q README.md; add README.md/run.sh'
case_ "a file under a directory named evidence/README.md fails" 1 \
    eval 'git rm -q evidence/README.md; add evidence/README.md/x.py'
case_ "a deleted file fails" 1 git rm -q victim/radio_rm.c
case_ "a doc change with a code change fails" 1 eval 'edit README.md; edit src/reprieved.c'

echo "== ci_commit_check.sh test: $fails failed"
[ "$fails" -eq 0 ]
