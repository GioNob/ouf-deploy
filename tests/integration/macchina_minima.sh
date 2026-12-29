#!/bin/bash
# Solo nel guest usa e getta. La preparazione precede l'isolamento.
set -euo pipefail
umask 077
if [[ $1 == prepara ]]; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get -o Acquire::Retries=3 update
    packages=(docker.io openssl ca-certificates)
    if apt-cache show docker-cli >/dev/null 2>&1; then packages+=(docker-cli); fi
    apt-get install -y --no-install-recommends "${packages[@]}"
    systemctl enable --now docker
    docker pull postgres:17-alpine
    docker pull nginx:alpine
    exit 0
fi

mkdir -p /var/lib/prova977
cd /var/lib/prova977
if ! test -s server.pem; then
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=vm.test \
        -addext subjectAltName=DNS:vm.test -keyout server.key -out server.tmp
    mv server.tmp server.pem
fi
cat >nginx.conf <<'EOF'
events {}
http {
    server {
        listen 443 ssl;
        ssl_certificate /lab/server.pem;
        ssl_certificate_key /lab/server.key;
        location = / { return 200 "pagina"; }
        location = /api { return 200 '{"pronto":true}'; }
    }
}
EOF
if ! docker inspect banco-db >/dev/null 2>&1; then
    if ! test -s pg; then openssl rand -hex 32 >pg; fi
    docker create --pull=never --name banco-db --network none \
        -v banco-pg:/var/lib/postgresql/data -v "$PWD/pg:/pg:ro" \
        -e POSTGRES_PASSWORD_FILE=/pg -e POSTGRES_INITDB_ARGS=--auth-local=peer postgres:17-alpine
fi
sync
if [[ $1 == deposito ]]; then
    touch /run/prova977-deposito
    sleep 60
fi
if ! docker inspect banco-web >/dev/null 2>&1; then
    docker create --pull=never --name banco-web -p 127.0.0.1:9443:443 \
        -v "$PWD/server.pem:/lab/server.pem:ro" -v "$PWD/server.key:/lab/server.key:ro" \
        -v "$PWD/nginx.conf:/etc/nginx/nginx.conf:ro" nginx:alpine
fi
cat >/etc/systemd/system/banco.service <<'EOF'
[Unit]
After=docker.service
Requires=docker.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/docker start banco-db
# Il server temporaneo di initdb accetta già connessioni sul socket locale.
# Attendere il server definitivo, che ascolta anche su loopback.
ExecStart=/bin/sh -ec 'until docker exec -u postgres banco-db pg_isready -h 127.0.0.1 -U postgres; do sleep 1; done'
ExecStart=/usr/bin/docker start banco-web
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now banco.service
