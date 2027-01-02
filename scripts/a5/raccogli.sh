# Invoked in a disposable Debian 13 container. Keep stdin for the API client only.
export DEBIAN_FRONTEND=noninteractive
exec 3<&0 </dev/null
apt-get -o Acquire::Retries=3 -o Acquire::GzipIndexes=false update --error-on=any -qq
apt-get -qq --no-install-recommends install -y git ca-certificates curl openssl iproute2 iptables \
    python3 python3-yaml python3-jsonschema python3-requests postgresql-client-17 openjdk-21-jdk-headless maven \
    xz-utils procps kmod e2fsprogs >/dev/null
umask 077
if [ "$1" = debian ]; then
    mkdir /lab
    cd /deploy
    exec python3 -B -m scripts.a5.raccolta debian
fi
mkdir /lab /deploy
cd /deploy
git init -q
git fetch -q --no-tags /export/codice.bundle HEAD
test "$(git rev-parse FETCH_HEAD)" = "$1"
git checkout -q --detach "$1"
mount --bind /usr/lib/postgresql/17/bin/psql "$(readlink -f /usr/bin/psql)"
trap 'chown -R "$3" /export' EXIT
if [ "$#" -eq 5 ]; then
    python3 -B -m scripts.a5.raccolta "$1" "$2" "$4" "$5" <&3 3<&-
else
    python3 -B -m scripts.a5.raccolta "$1" "$2" "$4" <&3 3<&-
fi
