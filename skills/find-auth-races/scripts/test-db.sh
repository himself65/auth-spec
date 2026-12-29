#!/usr/bin/env bash
# A throwaway PostgreSQL for the tests, for machines without Docker, and for root, as which PostgreSQL refuses to run.
#   bash test-db.sh start 54329     prints DATABASE_URL and the folder; the database is called race_test
#   bash test-db.sh stop  <folder>  stops it and deletes the folder
# It listens on this machine only and asks for no password, so put nothing real in it.
set -euo pipefail
bin=$(ls -d /usr/lib/postgresql/*/bin /opt/homebrew/opt/postgresql*/bin /usr/local/opt/postgresql*/bin /usr/pgsql-*/bin 2>/dev/null | sort -V | tail -1 || true)
[ -n "$bin" ] || bin=$(dirname "$(command -v initdb)") || { echo "initdb not found: install the PostgreSQL server" >&2; exit 1; }

# As root, everything runs as this user. Its folder is in /tmp, because it cannot enter a private one.
user=$(id -un)
[ "$(id -u)" -ne 0 ] || user=$(id -un postgres 2>/dev/null || echo nobody)
as() { if [ "$(id -u)" -eq 0 ]; then (cd / && setpriv --reuid "$user" --regid "$(id -g "$user")" --clear-groups env HOME=/tmp "$@"); else "$@"; fi; }

case "${1:-}" in
  start)
    port=${2:?a free port}
    dir=$(as mktemp -d /tmp/race-db.XXXXXX)
    failed() { cat "$dir"/*log >&2; rm -rf "$dir"; exit 1; }
    as "$bin/initdb" -D "$dir/data" -U postgres -A trust -E UTF8 >"$dir/setup.log" 2>&1 || failed
    as "$bin/pg_ctl" -D "$dir/data" -w -l "$dir/log" -o "-p $port -k $dir -c listen_addresses=127.0.0.1 -c fsync=off" start >"$dir/setup.log" 2>&1 || failed
    as "$bin/createdb" -h 127.0.0.1 -p "$port" -U postgres race_test
    echo "DATABASE_URL=postgres://postgres@127.0.0.1:$port/race_test"
    echo "folder: $dir" ;;
  stop)
    dir=${2:?the folder that start printed}
    [[ $dir == /tmp/race-db.* && -d $dir/data ]] || { echo "not a folder made by this script: $dir" >&2; exit 1; }
    as "$bin/pg_ctl" -D "$dir/data" -m immediate -w stop >/dev/null
    rm -rf "$dir" ;;
  *) echo "usage: test-db.sh start <port> | stop <folder>" >&2; exit 2 ;;
esac
