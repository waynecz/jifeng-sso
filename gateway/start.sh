#!/bin/sh
set -eu

cd "$(dirname "$0")"

if [ -f server.pid ] && kill -0 "$(cat server.pid)" 2>/dev/null; then
  echo "Already running: $(cat server.pid)"
  exit 0
fi

nohup python3 server.py > server.log 2>&1 &
echo "$!" > server.pid
echo "Started SSO gateway: $(cat server.pid)"
