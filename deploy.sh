#!/bin/sh
# Build and (re)start the stack with the version of the checked-out code baked in.
#   ./deploy.sh                      # everything
#   ./deploy.sh web-ui agent-ucet1   # just these services
set -eu
cd "$(dirname "$0")"
APP_VERSION=$(./version.sh)
export APP_VERSION
echo "Deploying version $APP_VERSION"
exec docker compose up -d --build "$@"
