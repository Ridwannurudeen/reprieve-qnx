#!/bin/bash
# CI step: for the run of record only, the code commit F the pins name must be in
# this history, and every file that ran or verifies must be unchanged since F.
# The only paths that may differ from F are the evidence the run wrote (the
# packs, the pins and the pins' digest, guarded by the published digest and the
# verifier, not by this step), the documentation (README.md, docs/**/*.md and
# evidence/README.md), this step and its test. Every other path is compared,
# so a file added or deleted anywhere else fails too, the workflow included.
# Run in the repository, after a checkout with its full history
# (actions/checkout, fetch-depth: 0). When the pins say "record": false, the
# commit is not checked and this step passes.
set -eu
cd "$(git rev-parse --show-toplevel)"
PINS=$(python3 -c 'import json, sys; p = json.load(open("evidence/fleet-pins.json")); type(p["record"]) is bool or sys.exit("fleet-pins.json: record is not a boolean"); print(str(p["record"]).lower(), p["commit"])')
read -r REC COMMIT <<< "$PINS"
[[ "$REC" =~ ^(true|false)$ && "$COMMIT" =~ ^[0-9a-f]{40}([0-9a-f]{24})?$ ]] ||
    { echo "fleet-pins.json: no record mark or commit id" >&2; exit 1; }
if [ "$REC" != true ]; then
    echo "not the run of record: commit $COMMIT not checked"
    exit 0
fi
git cat-file -e "$COMMIT^{commit}"
git merge-base --is-ancestor "$COMMIT" HEAD
MAY_DIFFER=(':(exclude)evidence/packs' ':(exclude)evidence/fleet-pins.json' ':(exclude)evidence/fleet-pins.sha256'
    ':(exclude)README.md' ':(exclude,glob)docs/**/*.md' ':(exclude)evidence/README.md'
    ':(exclude)evidence/ci_commit_check.sh' ':(exclude)evidence/test_ci_commit_check.sh')
if ! git diff --quiet "$COMMIT" HEAD -- . "${MAY_DIFFER[@]}"; then
    echo "the code differs from the run of record's commit $COMMIT:" >&2
    git diff --name-status "$COMMIT" HEAD -- . "${MAY_DIFFER[@]}" >&2
    exit 1
fi
echo "run of record: code unchanged since $COMMIT"
