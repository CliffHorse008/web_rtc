#!/bin/sh
set -eu

ROOT=${1:-build/coturn-root}
if [ "$#" -gt 0 ]; then
    shift
fi
PORT=${COTURN_PORT:-3478}
TEST_USER=${COTURN_USER:-rtc-test}
PASSWORD=${COTURN_PASSWORD:-rtc-test-password}
mkdir -p "$ROOT/run" "$ROOT/log"
LD_LIBRARY_PATH="$ROOT/usr/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
  exec "$ROOT/usr/bin/turnserver" -n --relay-threads=1 --no-tcp \
  --no-cli --no-tls --no-dtls --allow-loopback-peers --cli-password=rtc-cli-test \
  --listening-ip=127.0.0.1 --relay-ip=127.0.0.1 \
  --listening-port="$PORT" --min-port=49160 --max-port=49200 \
  --lt-cred-mech --user="$TEST_USER:$PASSWORD" \
  --realm=rtc.test --log-file="$ROOT/log/turnserver.log" \
  --pidfile="$ROOT/run/turnserver.pid" "$@"
