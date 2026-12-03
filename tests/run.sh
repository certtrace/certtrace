#!/bin/sh
# Runs the checker against the samples in examples/. Needs php 8.1+ with ext-sodium; no network.
set -u
cd "$(dirname "$0")/.." || exit 2
CHECK="php checker/check-proof.php"
CERT=examples/example-certificate.txt
KEYS=examples/test-keys.json
V2=examples/0da310d024c2.v0.2.certtrace.json
V1=examples/0da310d024c2.v0.1.certtrace.json
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
fails=0

expect() { # expect ok|fail NAME COMMAND...
  want=$1; name=$2; shift 2
  "$@" >"$T/out" 2>&1; rc=$?
  if { [ "$want" = ok ] && [ $rc -eq 0 ]; } || { [ "$want" = fail ] && [ $rc -eq 1 ]; }; then
    echo "PASS: $name (exit $rc)"
  else
    echo "FAIL: $name (exit $rc, wanted $want)"; sed 's/^/    /' "$T/out"; fails=$((fails+1))
  fi
}

# edited copies
sed 's/EX-0001/EX-0002/' $V2 > "$T/edited-proof.json"
printf 'EXAMPLE CERTIFICATE 0002\n' > "$T/edited-cert.txt"

expect ok   "signed v0.2 sample checks"                  $CHECK $CERT $V2 --key-file=$KEYS --signed-only
expect ok   "unsigned v0.1 sample checks"                $CHECK $CERT $V1
expect fail "edited proof (certificate number) fails"    $CHECK $CERT "$T/edited-proof.json" --key-file=$KEYS
expect fail "edited certificate file fails"              $CHECK "$T/edited-cert.txt" $V2 --key-file=$KEYS
expect fail "unsigned proof fails with --signed-only"    $CHECK $CERT $V1 --signed-only

[ $fails -eq 0 ] && echo "All tests passed." || { echo "$fails test(s) failed."; exit 1; }
