#!/usr/bin/env bash
# DroidLens: start, stop or check the whole local stack.
#
#   ./run.sh            start everything (same as ./run.sh up)
#   ./run.sh down       stop the app services (database and Redis keep running)
#   ./run.sh stop-all   stop the app services, Redis and the database
#   ./run.sh restart    restart the app services
#   ./run.sh status     show what is running
#
# The sandbox broker is a separate system service (aegis-android-sandbox) and starts with
# the computer; this script only checks it.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"

PY=.venv/bin/python
PG_CTL=/usr/lib/postgresql/18/bin/pg_ctl
PG_PORT=55432
REDIS_PORT=56379
mkdir -p var/log var/run

start_database() {
  if pg_isready -h 127.0.0.1 -p "$PG_PORT" >/dev/null 2>&1; then
    echo "database   already running"
  else
    # pg_ctl detects a stale postmaster.pid after a reboot by itself; never delete it here.
    "$PG_CTL" -D var/postgres -l var/log/postgres.log -o "-h 127.0.0.1 -p $PG_PORT -k /tmp" start >/dev/null
    for _ in $(seq 1 20); do pg_isready -h 127.0.0.1 -p "$PG_PORT" >/dev/null 2>&1 && break; sleep 1; done
    echo "database   started"
  fi
}

start_redis() {
  if redis-cli -p "$REDIS_PORT" ping >/dev/null 2>&1; then
    echo "redis      already running"
  else
    redis-server --bind 127.0.0.1 --port "$REDIS_PORT" --dir "$PWD/var" --appendonly yes \
      --daemonize yes --logfile "$PWD/var/log/redis.log" >/dev/null
    echo "redis      started"
  fi
}

clear_stale_pids() {
  # After a reboot the old pid files point to processes that no longer exist.
  for f in var/run/*.pid; do
    [ -e "$f" ] || continue
    kill -0 "$(cat "$f")" 2>/dev/null || rm -f "$f"
  done
}

status() {
  pg_isready -h 127.0.0.1 -p "$PG_PORT" >/dev/null 2>&1 && echo "database   running" || echo "database   stopped"
  redis-cli -p "$REDIS_PORT" ping >/dev/null 2>&1 && echo "redis      running" || echo "redis      stopped"
  for name in api web worker beat bot ollama; do
    if [ -e "var/run/$name.pid" ] && kill -0 "$(cat "var/run/$name.pid")" 2>/dev/null; then
      printf "%-10s running\n" "$name"
    else
      printf "%-10s stopped\n" "$name"
    fi
  done
  printf "%-10s %s\n" sandbox "$(systemctl is-active aegis-android-sandbox 2>/dev/null || echo unknown)"
}

case "${1:-up}" in
  up|start)
    start_database
    start_redis
    clear_stale_pids
    "$PY" -m scripts.runtime up
    echo
    echo "Open http://127.0.0.1:3000"
    ;;
  down|stop)
    "$PY" -m scripts.runtime down
    ;;
  stop-all)
    "$PY" -m scripts.runtime down || true
    redis-cli -p "$REDIS_PORT" shutdown >/dev/null 2>&1 && echo "redis      stopped" || true
    "$PG_CTL" -D var/postgres stop -m fast >/dev/null 2>&1 && echo "database   stopped" || true
    ;;
  restart)
    start_database
    start_redis
    clear_stale_pids
    "$PY" -m scripts.runtime restart
    ;;
  status)
    status
    ;;
  *)
    echo "Usage: ./run.sh [up|down|stop-all|restart|status]"
    exit 1
    ;;
esac
