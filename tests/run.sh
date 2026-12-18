#!/usr/bin/env bash
# Run the test suite in Docker (Python 3.12, as in the images).
#
#   tests/run.sh                  unit and API tests
#   tests/run.sh --integration    also the IMAP tests against a throwaway GreenMail
#   tests/run.sh -k threshold     extra arguments go to pytest
set -euo pipefail
cd "$(dirname "$0")/.."

IMAGE=imap-rspamd-filter-tests
docker build -q -f tests/Dockerfile -t "$IMAGE" . >/dev/null

args=() integration=0
for a in "$@"; do
  if [[ $a == --integration ]]; then integration=1; else args+=("$a"); fi
done

run=(docker run --rm -v "$PWD:/src:ro,z" -e PYTHONPYCACHEPREFIX=/tmp/pycache)
if (( integration )); then
  id=$RANDOM
  net=mailfilter-test-$id gm=mailfilter-test-greenmail-$id
  trap 'docker rm -f "$gm" >/dev/null 2>&1; docker network rm "$net" >/dev/null 2>&1' EXIT
  docker network create "$net" >/dev/null
  docker run -d --name "$gm" --network "$net" \
    -e GREENMAIL_OPTS='-Dgreenmail.setup.test.all -Dgreenmail.hostname=0.0.0.0 -Dgreenmail.users=user:pass@test.local -Dgreenmail.verbose=false' \
    greenmail/standalone:2.1.0 >/dev/null
  run+=(--network "$net" -e GREENMAIL_HOST="$gm" -e GREENMAIL_PORT=3993)
  # Wait for IMAPS to answer.
  "${run[@]}" "$IMAGE" python -c "
import imaplib, time, os
for _ in range(60):
    try: imaplib.IMAP4_SSL(os.environ['GREENMAIL_HOST'], 3993).logout(); break
    except OSError: time.sleep(1)
else: raise SystemExit('GreenMail did not start')"
fi

"${run[@]}" "$IMAGE" python -m pytest -p no:cacheprovider "${args[@]}"
