#!/usr/bin/env bash
# Exercise the updater without a network, repository mutations or a Docker daemon.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
for workflow in ci docs release heroku-deploy oracle-image; do
    triggers=$(awk '/^on:/{inside=1;next} /^[^ #]/{inside=0} inside && /^  [a-z]/{print $1}' ".github/workflows/$workflow.yml")
    [[ "$triggers" == 'workflow_dispatch:' ]] || { echo "$workflow must be manual"; exit 1; }
done
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/deploy" "$tmp/.git"
git() {
    case "$*" in
        'fetch -q origin main') ;;
        'merge -q --ff-only new') head="$merged" ;;
        'status --porcelain') echo "$dirty" ;;
        'rev-parse HEAD') echo "$head" ;;
        'rev-parse origin/main') echo new ;;
        'remote get-url origin') echo https://github.com/example/repo.git ;;
        'reset -q --hard old') echo rollback >> "$tmp/events" ;;
        *) return 1 ;;
    esac
}
curl() {
    case "$*" in
        *ci.yml/runs*head_sha=new*event=workflow_dispatch*branch=main*status=success*) ;;
        *) echo "Missing manual main SHA filter" >&2; return 1 ;;
    esac
    echo "{\"total_count\": $approved}"
}
docker() {
    echo "$*" >> "$tmp/events"
    if [[ "$*" == 'compose build mediaflow' && "$fail_build" == yes ]]; then return 1; fi
}
flock() { :; }
approved=0 fail_build=no head=old merged=new dirty=''
export tmp approved fail_build head merged dirty
run_update() {
    # Put the fakes in a disposable script; the updater resolves its root from $0.
    {
        declare -f git curl docker flock
        cat "$root/deploy/update.sh"
    } > "$tmp/deploy/update.sh"
    bash "$tmp/deploy/update.sh"
}
run_update
[[ ! -e "$tmp/events" ]]
approved=1
echo old > "$tmp/.git/auto-update-deployed"
# A successful --ff-only can mean "already up to date" with local commits.
head=ahead merged=ahead
if run_update; then echo 'accepted unapproved HEAD'; exit 1; fi
grep -qx old "$tmp/.git/auto-update-deployed"
if grep -q 'compose build' "$tmp/events" 2>/dev/null; then exit 1; fi
head=old merged=new dirty=' M src/main.rs'
if run_update; then echo 'accepted dirty checkout'; exit 1; fi
if grep -q 'compose build' "$tmp/events" 2>/dev/null; then exit 1; fi
dirty='' fail_build=yes
if run_update; then exit 1; fi
grep -qx rollback "$tmp/events"
grep -qx 'compose up -d --no-build' "$tmp/events"
rm "$tmp/.git/auto-update-failed"
fail_build=no
run_update
grep -qx new "$tmp/.git/auto-update-deployed"
