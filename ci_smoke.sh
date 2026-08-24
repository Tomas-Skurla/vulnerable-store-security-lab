#!/usr/bin/env bash
# Regression smoke test for the lab: every exploit must still fire (print "[+]").
# This is what catches a toolchain drift — if the base image or compiler changes
# and the memory-corruption offsets (%23$s / %22$n / the stack-overflow byte
# count) stop landing, the corresponding scripts stop printing "[+]" and CI goes
# red. Meant to run INSIDE the pinned lab image:
#
#     docker build -t ict1-store-lab .
#     docker run --rm ict1-store-lab bash ci_smoke.sh
#
set -u
cd "$(dirname "$0")"

# The image compiles the binary at build time; rebuild defensively just in case.
[ -x ./store_v2 ] || bash build.sh

fail=0
assert_fires() {           # assert_fires <script>  -> pass if output has "[+]"
  local f="$1"
  if timeout 60 python3 "$f" 2>/dev/null | grep -q '\[+\]'; then
    printf 'PASS  %s\n' "$f"
  else
    printf 'FAIL  %s\n' "$f"
    fail=1
  fi
}

# Every exploit except the reverse shell asserts cleanly on its own.
for f in exploit_*.py; do
  [ "$f" = "exploit_cmd_injection_revshell.py" ] && continue
  assert_fires "$f"
done

# The reverse shell needs something listening or it blocks waiting to connect.
# Background a short-lived listener, then assert the payload is delivered. (The
# RCE primitive itself is already proven by exploit_cmd_injection.py running a
# real `id`; here we just confirm the revshell script still drives the target.)
rs_out="$(mktemp)"
setsid nc -lvnp 4444 >"$rs_out" 2>&1 0</dev/null &
disown 2>/dev/null || true
sleep 1
assert_fires exploit_cmd_injection_revshell.py
# The listener is reaped when the container exits; no cleanup needed.

echo
if [ "$fail" -eq 0 ]; then
  echo "All exploits fired — lab is intact."
else
  echo "Some exploits did NOT fire — the build/toolchain may have drifted."
fi
exit "$fail"
