#!/usr/bin/env bash
# Deploys main only after a successful manual approval for its exact SHA, and goes back to the
# previous version if the new one does not start. mediaflow-update.timer runs
# this every hour; see deploy/setup.sh.
set -euo pipefail

CHECK_DELAY=${CHECK_DELAY:-5}

healthy() {
    for _ in $(seq 30); do
        docker compose exec -T caddy wget -T 5 -qO- http://mediaflow:8888/health > /dev/null 2>&1 && return 0
        sleep "$CHECK_DELAY"
    done
    return 1
}

# Writes $1 to file $2 in one step, so that a power cut cannot leave it empty.
record() {
    echo "$1" > "$2.tmp"
    mv "$2.tmp" "$2"
}

# A function, because the update replaces this file while it runs.
main() {
    cd "$(dirname "$0")/.."
    exec 9> .git/auto-update.lock
    flock -n 9 || exit 0

    local old new repo runs image failed=.git/auto-update-failed deployed=.git/auto-update-deployed
    git fetch -q origin main
    # The recorded commit, not HEAD: a reboot during an update leaves HEAD ahead.
    if [ -s "$deployed" ]; then
        old=$(cat "$deployed")
    else
        old=$(git rev-parse HEAD)
    fi
    new=$(git rev-parse origin/main)
    [ "$old" != "$new" ] || exit 0

    # Try a commit that failed again only after a day.
    if [ -n "$(find "$failed" -mmin -1440 2> /dev/null)" ] && [ "$(cat "$failed")" = "$new" ]; then
        exit 0
    fi

    repo=$(git remote get-url origin)
    repo=${repo#https://github.com/}
    repo=${repo%.git}
    runs=$(curl -fsS "https://api.github.com/repos/$repo/actions/workflows/ci.yml/runs?head_sha=$new&event=workflow_dispatch&branch=main&status=success&per_page=1")
    if ! grep -Eq '"total_count": *[1-9]' <<< "$runs"; then
        echo "No successful manual deployment approval for $new"
        exit 0
    fi

    # Do not merge or roll back over operator changes. .env is gitignored.
    local changes
    changes=$(git status --porcelain)
    if [ -n "$changes" ]; then
        echo "Refusing deployment: checkout has local changes" >&2
        exit 1
    fi
    image=$(basename "$PWD")-mediaflow
    record "$old" "$deployed"
    # After an interrupted update the image may already be the new one; keep the
    # copy that was saved then.
    if [ "$(git rev-parse HEAD)" = "$old" ]; then
        docker tag "$image" "$image:previous"
    fi
    git merge -q --ff-only "$new"
    # A local descendant of the approved commit also satisfies --ff-only.
    changes=$(git status --porcelain)
    if [ "$(git rev-parse HEAD)" != "$new" ] || [ -n "$changes" ]; then
        echo "Refusing deployment: checkout does not match approved commit $new" >&2
        exit 1
    fi

    # A failed build leaves the running version alone.
    if docker compose build mediaflow && docker compose up -d && healthy; then
        record "$new" "$deployed"
        docker image prune -f
        docker builder prune -f --filter until=168h
        echo "Updated to $new"
        exit 0
    fi

    echo "$new did not build or start; going back to $old" >&2
    # The image first: once HEAD is back at $old, the image counts as the old one.
    docker tag "$image:previous" "$image"
    git reset -q --hard "$old"
    docker compose up -d --no-build
    record "$new" "$failed"
    healthy || echo "The previous version does not answer either" >&2
    exit 1
}

main
