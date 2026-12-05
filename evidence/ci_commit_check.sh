#!/bin/bash
# CI step: for the run of record only, the code commit the pins name must be in
# this history, and nothing may have changed since it except the evidence: the
# packs, the pins, the pins' digest and evidence/README.md. Nothing else differs,
# the workflow and every other file included. Run in the repository, after a
# checkout with its full history (actions/checkout, fetch-depth: 0). When the
# pins say "record": false, the commit is not checked and this step passes.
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
git diff --quiet "$COMMIT" HEAD -- . ':(exclude)evidence/packs' ':(exclude)evidence/fleet-pins.json' \
    ':(exclude)evidence/fleet-pins.sha256' ':(exclude)evidence/README.md' ||
    { echo "the code differs from the run of record's commit $COMMIT" >&2; exit 1; }
echo "run of record: code unchanged since $COMMIT"
