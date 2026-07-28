#!/bin/sh
set -eu

cd "$(dirname "$0")"

if [ ! -f server.pid ]; then
  echo "Not running"
  exit 0
fi

pid="$(cat server.pid)"
if kill -0 "$pid" 2>/dev/null; then
  kill "$pid"
fi
rm -f server.pid
echo "Stopped SSO gateway: $pid"
