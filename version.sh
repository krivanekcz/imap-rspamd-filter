#!/bin/sh
# Print the version of the checked-out code (GitVersion, see GitVersion.yml):
#   main: 1.0.0 (tag v1.0.0)   develop: 1.1.0-alpha.N   feature/x: 1.1.0-alpha.x.N
#   release/*, hotfix/*: 1.1.0-beta.N
# Runs GitVersion in Docker as the current user, so nothing root-owned lands in .git.
set -eu
cd "$(dirname "$0")"
GITVERSION_IMAGE=${GITVERSION_IMAGE:-gittools/gitversion:6.5.1}
version=$(docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -v "$PWD:/repo" \
    "$GITVERSION_IMAGE" /repo /nocache /showvariable SemVer 2>/dev/null | tail -n 1) || version=
case "$version" in
    [0-9]*.[0-9]*.[0-9]*) echo "$version" ;;
    *) echo "GitVersion failed; falling back to git describe" >&2
       git describe --tags --always --dirty 2>/dev/null | sed 's/^v//' || echo dev ;;
esac
