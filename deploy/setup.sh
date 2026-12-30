#!/usr/bin/env bash
# Installs the proxy with HTTPS, WARP and manually approved updates on a fresh Ubuntu
# server. Run as root, or paste into the server's cloud-init script:
#
#   #!/bin/bash
#   curl -fsSL https://raw.githubusercontent.com/vskrch/mediaflow-proxy-light/main/deploy/setup.sh | DOMAIN=proxy.example.com bash
#
# Safe to run again: an existing .env is kept.
set -euo pipefail

DIR=/opt/mediaflow-proxy-light
REPO=${REPO:-https://github.com/vskrch/mediaflow-proxy-light.git}

# A new server may still be installing its own updates, which locks apt.
retry() {
    for _ in $(seq 30); do
        "$@" && return 0
        sleep 10
    done
    return 1
}

install_docker() {
    curl -fsSL https://get.docker.com | sh
}

# A function, so that a partly downloaded script does nothing.
main() {
    [[ ${DOMAIN:-} =~ ^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]] || {
        echo "Set DOMAIN to your own domain, for example proxy.example.com" >&2
        exit 1
    }
    [ "$(id -u)" = 0 ] || { echo "Run this as root" >&2; exit 1; }

    retry apt-get update
    retry apt-get install -y git curl openssl
    docker compose version > /dev/null 2>&1 || retry install_docker

    [ -d "$DIR/.git" ] || git clone --branch main "$REPO" "$DIR"
    cd "$DIR"
    if [ ! -f .env ]; then
        local password
        password=$(openssl rand -hex 24)
        (umask 077 && cat > .env <<END
API_PASSWORD=$password
DOMAIN=$DOMAIN
COMPOSE_FILE=docker-compose.yml:docker-compose.https.yml
END
        )
    fi

    docker compose up -d --build

    cat > /etc/systemd/system/mediaflow-update.service <<END
[Unit]
Description=Update MediaFlow Proxy Light from GitHub
Wants=network-online.target
After=network-online.target docker.service

[Service]
Type=oneshot
ExecStart=/bin/bash $DIR/deploy/update.sh
END
    cat > /etc/systemd/system/mediaflow-update.timer <<END
[Unit]
Description=Check for MediaFlow Proxy Light updates every hour

[Timer]
OnCalendar=hourly
RandomizedDelaySec=10min

[Install]
WantedBy=timers.target
END
    systemctl daemon-reload
    systemctl enable --now mediaflow-update.timer
    echo "Done. The API password is in $DIR/.env"
}

main
