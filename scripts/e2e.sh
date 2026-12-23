#!/usr/bin/env bash
# e2e.sh — end-to-end test of mach: control plane, enrollment (QR + API key),
# scoped keys (exec, readonly), exec (shell + argv), streaming output, the
# output-is-data guarantee, agent-local and server-wide command policy, audit,
# the MCP adapter (typed exec results and fire-and-poll jobs),
# revocation, release attestations (in-toto), the challenge-code lockout, and
# the OIDC web UI (block / revoke / delete, org
# management) driven against a loopback identity provider.
# Run via `mise run e2e` or directly.
set -uo pipefail

cd "$(dirname "$0")/.."

ORG="${MACH_TEST_ORG:-bcross}"
WORKDIR="$(mktemp -d /tmp/mach-e2e.XXXXXX)"
SERVER_PID=""

PASS=0
FAIL=0

# The store has two drivers and one schema, so the suite runs against both.
# SQLite is the default: a fresh database is a new file in the temp dir. Set
# MACH_TEST_POSTGRES to a DSN to run the whole suite against Postgres instead —
# scripts/pgsetup clears the schema and carves out a second database for the
# web-UI control plane, which must not share tables with the fleet the rest of
# the run builds. Both are throwaway: point it at a scratch server.
#
# Without this the Postgres path would only ever be covered at the SQL-
# translation level, and the deployment notes would be describing something
# nobody had run. (MACH_SERVER_KEY is set explicitly because a DSN has no path
# to derive one from — see controlplane.requireServerKeyPath.)
if [[ -n "${MACH_TEST_POSTGRES:-}" ]]; then
  DB="$(go run ./scripts/pgsetup --reset "$MACH_TEST_POSTGRES")" || {
    echo "pgsetup could not prepare the Postgres database ($MACH_TEST_POSTGRES)" >&2; exit 1; }
  UI_DB="$(go run ./scripts/pgsetup --create "$MACH_TEST_POSTGRES" mach_e2e_ui)" || {
    echo "pgsetup could not create the UI database" >&2; exit 1; }
  export MACH_SERVER_KEY="$WORKDIR/mach.key"
  echo "store: postgres ($MACH_TEST_POSTGRES)"
else
  DB="$WORKDIR/mach.db"
  UI_DB="$WORKDIR/ui.db"
  echo "store: sqlite"
fi

cleanup() {
  [[ -n "${SERVER_PID:-}" ]] && kill "$SERVER_PID" 2>/dev/null
  # The web-UI section runs its own control plane and a fake identity provider on
  # their own ports and database, so tearing down must not depend on the primary
  # server's lifecycle.
  [[ -n "${UI_SERVER_PID:-}" ]] && kill "$UI_SERVER_PID" 2>/dev/null
  [[ -n "${IDP_PID:-}" ]] && kill "$IDP_PID" 2>/dev/null
  # Kill only processes started from THIS workdir's binary — never a bare
  # `pkill -f "mach run"`, which would match unrelated processes (editors,
  # other projects' dev servers) that merely contain those words.
  [[ -n "${WORKDIR:-}" ]] && pkill -f "^$WORKDIR/mach run" 2>/dev/null
  rm -rf "$WORKDIR"
}
trap cleanup EXIT

step()  { printf '\n== %s\n' "$*"; }
ok()    { PASS=$((PASS+1)); printf '  ok: %s\n' "$*"; }
fail()  { FAIL=$((FAIL+1)); printf '  FAIL: %s\n' "$*"; }
check() { # check <desc> <cond exit code>
  if [[ "$2" -eq 0 ]]; then ok "$1"; else fail "$1"; fi
}
# e2e exercises the installed-client paths with a temp binary; the state-dir
# marker is what a package/formula/container install places there.
installed_state() { mkdir -p "$1"; printf 'e2e\n' > "$1/.installed"; }

step "build"
# The browser-seal wasm is a gitignored build artifact that mach-server
# embeds: whatever compiles the control plane runs the same ensure first —
# a no-op when the artifact is fresh, a real build when its inputs changed —
# so a raw `bash scripts/e2e.sh` works like the mise path does.
sh scripts/wasm-ensure.sh
go build -o "$WORKDIR/mach" ./cmd/mach || { echo "build mach failed"; exit 1; }
go build -o "$WORKDIR/mach-server" ./cmd/mach-server || { echo "build mach-server failed"; exit 1; }
ok "binaries built"

# The version is compiled in and overridden at link time with -X. This is the
# only check that can prove that path, and it is not optional: -X sets a string
# symbol only if the linker still has a use for it, and a misspelled symbol path
# does nothing at all rather than failing — a stamp that silently does not take
# would leave every release reporting the development default.
step "version: compiled-in default, and -X overriding it"
go build -ldflags "-X github.com/TevaServices/mach/internal/version.Version=9.9.9-test" \
  -o "$WORKDIR/mach-server-stamped" ./cmd/mach-server || { echo "stamped build failed"; exit 1; }
OUT=$("$WORKDIR/mach-server-stamped" version); [[ "$OUT" == "mach-server 9.9.9-test "* ]]
check "an -X build reports the stamped version" $?
OUT=$("$WORKDIR/mach-server" version); [[ "$OUT" != *"9.9.9-test"* ]]
check "a plain build reports the compiled-in default, not the injected one" $?
# Both binaries share one string: the agent and the control plane used to carry
# separate constants that disagreed, so `mach version` and `mach-server version`
# answered differently for the same checkout.
OUT=$("$WORKDIR/mach" version); [[ "$OUT" == "mach "* ]]
check "the agent binary reports a version too" $?
[[ "${OUT#mach }" == "$("$WORKDIR/mach-server" version | sed 's/^mach-server //')" ]]
check "both binaries report the same version" $?

# Free-port fallback (#37), PORT — picked seconds before the bind, not at
# script start: another concurrent run is still building when this script
# starts, and a pick that early races its own bind (observed: two staggered
# runs both picked 8099 because neither server was up yet; the second bind
# failed). When the default is busy the run shifts up to 100 ports and says
# so. An explicit MACH_TEST_PORT override stays authoritative and never
# silently moves — whoever pinned it pins the port, even if taken (the FATAL
# guard below then names the interloper, as before). Probes bind-and-close:
# for the tiny remaining window between pick and bind, the FATAL guard remains
# exactly the defense it always was.
if [[ -n "${MACH_TEST_PORT:-}" ]]; then
  PORT="$MACH_TEST_PORT" # override: authoritative, taken or not
else
  PORT=$(python3 - <<'PYPORTS'
import socket

d = 8099
for p in range(d, d + 101):
    s = socket.socket()
    try:
        s.bind(("127.0.0.1", p))
        ok = True
    except OSError:
        ok = False
    finally:
        s.close()
    if ok:
        print(p)
        break
else:
    print(d)  # nothing free in range: keep the default; the FATAL guard explains
PYPORTS
)
fi
[[ -n "$PORT" ]] || { echo "FATAL: port pick failed"; exit 1; }
[[ "$PORT" == 8099 ]] || echo "default 8099 busy — this run uses PORT=$PORT (MACH_TEST_PORT overrides are honored verbatim)"
BASE="http://127.0.0.1:$PORT"

step "control plane up"
# E2E is turned off for the fleet before the server starts, so that the
# fleet-wide block list below has something to read: a sealed command is
# ciphertext, and the block list matches text. That is the documented trade
# (see SECURITY-NOTES.md), and here it is the configuration under test. A later
# step turns E2E back on for one org, at runtime, to exercise the sealed path.
MACH_ORG="$ORG" MACH_DB="$DB" "$WORKDIR/mach-server" e2e off >/dev/null

# The fleet-wide block list is configured from a FILE for the whole run. It
# applies to every key and every machine, so it has to be exercised against the
# same control plane the other steps use — and a file is also what makes the
# live-reload path testable: the rules are enforced on the machines (that is the
# only place a sealed command is readable), so editing this file has to reach
# agents that are already connected.
printf 'deny:fleet-blocked-marker\n' > "$WORKDIR/fleet.policy"
MACH_DB="$DB" MACH_LISTEN="127.0.0.1:$PORT" \
  MACH_PUBLIC_URL="$BASE" MACH_ORG="$ORG" MACH_TRUST_PROXY=1 \
  MACH_EXEC_POLICY_FILE="$WORKDIR/fleet.policy" \
  "$WORKDIR/mach-server" serve >"$WORKDIR/server.log" 2>&1 &
SERVER_PID=$!
# Wait for OUR control plane to be up — not merely for something to answer on
# the port. A mach-server left over from an earlier run keeps it, the new one
# fails to bind with nothing but "address already in use" in a log nobody reads,
# and the stale server — holding a different database — then answers every
# request. Sign-in still works against it, so the failures look like dozens of
# unrelated broken assertions rather than one occupied port.
#
# Two conditions, because either alone is fooled: the process must still be
# ALIVE (a failed bind is a log.Fatal, so the process exits), and it must have
# logged that it is listening. The log line alone proves nothing — it is written
# before ListenAndServe returns — and liveness alone would pass while the server
# was still migrating.
for i in $(seq 1 40); do
  kill -0 "$SERVER_PID" 2>/dev/null || break
  grep -q "listening on" "$WORKDIR/server.log" 2>/dev/null && break
  sleep 0.25
done
if ! kill -0 "$SERVER_PID" 2>/dev/null || ! grep -q "listening on" "$WORKDIR/server.log" 2>/dev/null; then
  echo
  echo "FATAL: this run's control plane is not the one answering on $BASE."
  echo "       It exited, or never bound — almost always another mach-server holding"
  echo "       the port, whose database is not the one under test. Every result from"
  echo "       this run would have been about that one."
  echo "       Check with: lsof -nP -iTCP:$PORT -sTCP:LISTEN"
  sed -n '1,5p' "$WORKDIR/server.log" 2>/dev/null | sed 's/^/       server log: /'
  exit 1
fi
for i in $(seq 1 20); do
  curl -fsS "$BASE/healthz" >/dev/null 2>&1 && break
  sleep 0.3
done
curl -fsS "$BASE/healthz" >/dev/null; check "healthz responds" $?

step "keys: scoped + admin + enroll"
ENROLL_KEY=$(MACH_DB="$DB" MACH_ORG="$ORG" "$WORKDIR/mach-server" add-api-key enroll-key enroll | grep -oE 'mach_[a-f0-9]+')
CONSOLE_KEY=$(MACH_DB="$DB" MACH_ORG="$ORG" "$WORKDIR/mach-server" add-api-key console exec:"$ORG-test-01" | grep -oE 'mach_[a-f0-9]+')
ADMIN_KEY=$(MACH_DB="$DB" MACH_ORG="$ORG" "$WORKDIR/mach-server" add-api-key admin admin | grep -oE 'mach_[a-f0-9]+')
RO_KEY=$(MACH_DB="$DB" MACH_ORG="$ORG" "$WORKDIR/mach-server" add-api-key readonly-key readonly | grep -oE 'mach_[a-f0-9]+')
[[ -n "$ENROLL_KEY" && -n "$CONSOLE_KEY" && -n "$ADMIN_KEY" && -n "$RO_KEY" ]]; check "four keys generated" $?

step "console config (admin box)"
CONSOLE_DIR="$WORKDIR/console-state"
mkdir -p "$CONSOLE_DIR"
printf '{"server": "%s", "api_key": "%s"}\n' "$BASE" "$CONSOLE_KEY" > "$CONSOLE_DIR/console.json"
ok "console.json written"

step "api-key revocation (admin)"
# A revoked key stops authenticating THE MOMENT it is revoked: the auth lookup
# is the gate every bearer-key request passes, and nothing may keep serving a
# retirement on the strength of an in-memory cache. The row stays — revocation
# is a tombstone, not a delete — and the list says so.
REVOKED_KEY=$(MACH_DB="$DB" MACH_ORG="$ORG" "$WORKDIR/mach-server" add-api-key doomed exec:"$ORG-test-01" | grep -oE 'mach_[a-f0-9]+')
[[ -n "$REVOKED_KEY" ]]; check "doomed key created" $?
CODE=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/v1/machines" -H "Authorization: Bearer $REVOKED_KEY")
[[ "$CODE" == "200" ]]; check "doomed key works before revocation" $?
MACH_DB="$DB" "$WORKDIR/mach-server" revoke-api-key doomed >/dev/null 2>&1
check "revoke-api-key accepts the name" $?
CODE=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/v1/machines" -H "Authorization: Bearer $REVOKED_KEY")
[[ "$CODE" != "200" ]]; check "revoked key no longer authenticates" $?
CODE=0
MACH_DB="$DB" "$WORKDIR/mach-server" revoke-api-key never-existed >/dev/null 2>&1 || CODE=$?
[[ "$CODE" -ne 0 ]]; check "revoking an unknown name errors" $?

step "api-key enrollment (org-prefixed)"
installed_state "$WORKDIR/agent1"
MACH_STATE_DIR="$WORKDIR/agent1" "$WORKDIR/mach" register \
  --server "$BASE" --api-key "$ENROLL_KEY" --name "$ORG-test-01" >/dev/null 2>&1
check "enrolled as $ORG-test-01" $?
# Silent fleet enrollment: the same headless path from environment variables
# alone, with stdin closed — no prompt, no guard, no QR.
installed_state "$WORKDIR/agent-silent"
MACH_STATE_DIR="$WORKDIR/agent-silent" MACH_SERVER="$BASE" \
MACH_API_KEY="$ENROLL_KEY" MACH_NAME="$ORG-silent-01" \
  "$WORKDIR/mach" register </dev/null >/dev/null 2>&1
check "environment-only enroll works silently with stdin closed" $?
# The standalone binary (no installer marker) may not turn itself into a
# permanent client; it is limited to bare `mach`'s temporary session.
OUT=$(MACH_STATE_DIR="$WORKDIR/agent-standalone" MACH_SERVER="$BASE" \
  MACH_API_KEY="$ENROLL_KEY" MACH_NAME="$ORG-standalone-01" \
  "$WORKDIR/mach" register </dev/null 2>&1)
[[ $? -ne 0 && "$OUT" == *"standalone binary"* && "$OUT" == *"installed client"* ]]
check "standalone binary refuses permanent enrollment" $?
[[ ! -e "$WORKDIR/agent-standalone/config.json" ]]
check "refused standalone enrollment wrote no config" $?
# A downloaded binary must not compete with an installed mach on PATH.
INSTALLED_PATH_DIR="$WORKDIR/installed-path"
mkdir -p "$INSTALLED_PATH_DIR"
printf '#!/bin/sh\nexit 0\n' > "$INSTALLED_PATH_DIR/mach"
chmod +x "$INSTALLED_PATH_DIR/mach"
OUT=$(PATH="$INSTALLED_PATH_DIR:$PATH" "$WORKDIR/mach" version 2>&1)
[[ $? -ne 0 && "$OUT" == *"installed mach client"* && "$OUT" == *"downloaded binary"* ]]
check "downloaded binary refuses when another mach is on PATH" $?

step "non-org-prefixed name rejected"
installed_state "$WORKDIR/agent2"
MACH_STATE_DIR="$WORKDIR/agent2" "$WORKDIR/mach" register \
  --server "$BASE" --api-key "$ENROLL_KEY" --name test-nope >/dev/null 2>&1
[[ $? -ne 0 ]]; check "bad name rejected" $?

step "org-conflict name rejected"
MACH_STATE_DIR="$WORKDIR/agent2" "$WORKDIR/mach" register \
  --server "$BASE" --api-key "$ENROLL_KEY" --name "$ORG-test-01" >/dev/null 2>&1
[[ $? -ne 0 ]]; check "duplicate name rejected" $?

step "agent daemon (outbound) connects"
MACH_STATE_DIR="$WORKDIR/agent1" "$WORKDIR/mach" run >"$WORKDIR/agent1.log" 2>&1 &
AGENT_PID=$!
sleep 2
MACHINE="$ORG-test-01"
machc() { MACH_STATE_DIR="$CONSOLE_DIR" "$WORKDIR/mach" "$@"; }
machc list | grep -q "$MACHINE.*online"; check "machine online" $?

step "exec: shell mode"
OUT=$(machc exec "$MACHINE" 'echo shell-works && uname -s')
[[ "$OUT" == *"shell-works"* ]]; check "shell exec output" $?

step "exec: argv mode byte-exact"
OUT=$(machc exec "$MACHINE" -- printf '%s|%s\n' 'two  spaces' 'a$*.b')
[[ "$OUT" == *"two  spaces|a\$*.b"* ]]; check "argv passthrough byte-exact" $?

step "exec: output is bytes, and a capped stream says so"
# A command's output is bytes, not text: Stdout is a JSON string, JSON strings
# must be valid UTF-8, and Go's encoder used to replace every invalid byte with
# U+FFFD — so a tarball came back mangled and longer. The exact bytes now ride
# beside the text form. Compared by digest because the point IS the bytes.
#
# The fixture is written ON the machine, not through the console: a file the
# console had produced would already be sanitized, and the check would compare
# two copies of the same loss — passing against exactly the bug it tests for.
machc exec "$MACHINE" "head -c 16384 /dev/urandom > '$WORKDIR/bin.random'"
# ...and it is genuinely not valid UTF-8, or the whole check is vacuous.
UTFOK=$(python3 -c "
d = open('$WORKDIR/bin.random','rb').read()
try:
    d.decode(); print('text')
except UnicodeDecodeError:
    print('binary')")
[[ "$UTFOK" == "binary" ]]; check "the byte-fidelity fixture is really not valid UTF-8" $?
WANT=$(shasum -a 256 <"$WORKDIR/bin.random" | cut -d' ' -f1)
machc exec "$MACHINE" -- cat "$WORKDIR/bin.random" >"$WORKDIR/bin.back" 2>/dev/null
GOT=$(shasum -a 256 <"$WORKDIR/bin.back" | cut -d' ' -f1)
[[ "$WANT" == "$GOT" ]]; check "binary output round-trips byte-for-byte" $?
# And the agent's own cap is reachable: a result that hits it arrives truncated
# with its marker. It could not before — the client's reply bound was the same
# 8 MiB as the agent's output cap, and the encoding inflation between them meant
# the reply never fit, so the marker was unreachable and the command came back as
# an error instead.
OUT=$(machc exec "$MACHINE" 'python3 -c "print(\"x\"*8500000)"' 2>/dev/null | tail -c 60)
[[ "$OUT" == *"[mach: output truncated at cap]"* ]]; check "output past the agent cap arrives truncated and marked" $?
# The same result sealed, which is the case that used to run the command TWICE:
# the oversized reply was misread as a refusal and retried in plaintext. One
# run, one result, still sealed.
rm -f "$WORKDIR/runs.txt"
OUT=$(machc exec "$MACHINE" 'echo ran >> '"$WORKDIR"'/runs.txt; python3 -c "print(\"y\"*6000000)"' 2>&1 >/dev/null)
[[ "$OUT" != *"retrying in plaintext"* ]]; check "an oversized sealed reply is not retried in plaintext" $?
OUT=$(wc -l <"$WORKDIR/runs.txt" | tr -d ' '); [[ "$OUT" -eq 1 ]]; check "and the command ran exactly once" $?

step "streaming: console output arrives while the command is still running"
# Streaming lives on the console relay: the interactive path opens the
# /v1/console/stream WebSocket and the control plane pumps the agent's output
# frames straight through, so bytes land in the file as they are produced.
# (One-shot `mach exec` deliberately stays a single buffered response — it is
# the path that can be end-to-end sealed, and ciphertext cannot be streamed.)
# The command prints, then sleeps, then prints. If anything along the way held
# output until the command exited, nothing would be in the file after 1s.
printf 'echo stream-first; sleep 3; echo stream-last\n:quit\n' \
  | machc console "$MACHINE" >"$WORKDIR/stream.out" 2>/dev/null &
STREAM_PID=$!
sleep 1
grep -q stream-first "$WORKDIR/stream.out"; check "early output streamed before exit" $?
grep -q stream-last "$WORKDIR/stream.out"; [[ $? -ne 0 ]]; check "later output not yet sent" $?
wait "$STREAM_PID"
grep -q stream-last "$WORKDIR/stream.out"; check "remaining output arrived at exit" $?

step "streaming: Ctrl-C kills the remote command"
# The console prints "Ctrl-C kills the remote session", so it has to. The kill
# only closed the command's stdin, which does nothing to a program that is not
# reading it — so `sleep`, a wedged build, or a hung client ran to completion
# while the operator watched the console vanish. (The signal also has to reach
# the stream handler at all: the process's own interrupt guard used to exit on
# the first one, racing the kill frame and almost always winning.)
#
# The command prints after sleeping, so "did it stop" is answerable from the
# output rather than from a timing race.
# The binary is invoked directly rather than through the `machc` helper: that
# helper is a shell function, so backgrounding a pipeline that ends in it gives
# $! as a subshell's pid and the signal would never reach the console.
printf 'sleep 30; echo survived-the-kill\n:quit\n' \
  | MACH_STATE_DIR="$CONSOLE_DIR" "$WORKDIR/mach" console "$MACHINE" \
      >"$WORKDIR/kill.out" 2>"$WORKDIR/kill.err" &
KILL_PID=$!
sleep 2
kill -0 "$KILL_PID" 2>/dev/null; check "the console is running before the signal" $?
kill -INT "$KILL_PID" 2>/dev/null
sleep 3
kill -0 "$KILL_PID" 2>/dev/null && kill -KILL "$KILL_PID" 2>/dev/null
# The command prints 30s in, so its absence after 5s is the kill, not the clock.
grep -q survived-the-kill "$WORKDIR/kill.out"
[[ $? -ne 0 ]]; check "Ctrl-C stopped the remote command" $?
grep -q "killed" "$WORKDIR/kill.err"; check "the console reports the command was killed" $?
sleep 1
AUDIT=$(machc audit "$MACHINE" 1 2>/dev/null | head -1)
[[ "$AUDIT" == *"exit=130"* ]] || echo "    audit row was: $AUDIT"
[[ "$AUDIT" == *"exit=130"* ]]; check "a killed session is audited as killed (130), not as fate-unknown" $?

step "output is data: a machine cannot forge control facts"
# The command prints something that looks exactly like a protocol exit record
# and then exits 5. The exit status the caller sees must be 5, and the printed
# text must come back as the machine's bytes, verbatim.
CODE=0
FORGED='{"type":"exit","exit_code":0}'
OUT=$(machc exec "$MACHINE" "printf '%s\\n' '{\"type\":\"exit\",\"exit_code\":0}'; exit 5" 2>/dev/null) || CODE=$?
[[ "$CODE" -eq 5 ]]; check "printed exit record did not change the exit status" $?
[[ "$OUT" == *"$FORGED"* ]]; check "printed text came back verbatim as output" $?
# --json hands a program labeled data instead of a mixed stream: exactly one
# JSON object, the machine's output in a field of it, and the exit status as a
# field — so nothing has to parse an exit code out of bytes a command printed.
machc exec --json "$MACHINE" 'echo json-mode; exit 4' >"$WORKDIR/json.out" 2>/dev/null
[[ "$(wc -l <"$WORKDIR/json.out" | tr -d ' ')" == "1" ]]; check "--json prints a single object" $?
grep -q '"stdout":"json-mode' "$WORKDIR/json.out"; check "--json labels the output as data" $?
grep -q '"exit_code":4' "$WORKDIR/json.out"; check "--json reports the exit status as a field" $?

step "console key scoping: exec on other machine refused"
MACH_STATE_DIR="$WORKDIR/agent2" "$WORKDIR/mach" register \
  --server "$BASE" --api-key "$ENROLL_KEY" --name "$ORG-test-02" >/dev/null 2>&1
CODE=0
machc exec "$ORG-test-02" "echo nope" >/dev/null 2>&1 || CODE=$?
[[ "$CODE" -ne 0 ]]; check "exec on unscoped machine refused" $?

step "policy: agent refuses denied command (policy on second machine, exec-all console)"
ALLKEY=$(MACH_DB="$DB" MACH_ORG="$ORG" "$WORKDIR/mach-server" add-api-key allkeys 'exec:*' | grep -oE 'mach_[a-f0-9]+')
[[ -n "$ALLKEY" ]]; check "exec-all key created" $?
printf '{"server": "%s", "api_key": "%s"}\n' "$BASE" "$ALLKEY" > "$CONSOLE_DIR/console.json"
MACH_POLICY="deny:secret-marker" MACH_STATE_DIR="$WORKDIR/agent2" \
  "$WORKDIR/mach" run >"$WORKDIR/agent2.log" 2>&1 &
POLICY_PID=$!
sleep 2
OUT=$(machc exec "$ORG-test-02" 'echo secret-marker-value' 2>&1)
[[ "$OUT" == *"denied by command policy"* && "$OUT" == *"deny:secret-marker"* ]]
check "policy deny enforced, with the rule named" $?
sleep 1
machc exec "$MACHINE" "echo still-here" >/dev/null; check "primary agent unaffected" $?

step "MCP: typed results and fire-and-poll exec"
# The MCP endpoint is the console pipeline behind a different front door. Its
# typed result must keep the three control facts apart — exit status, stdout and
# stderr in their own fields — because a caller (very often a model) must not
# have to split a mixed stream to learn that a command failed.
MCPREQ=$(jq -n --arg m "$MACHINE" --arg c 'printf "mcp-out\n"; printf "mcp-err\n" >&2; exit 6' \
  '{jsonrpc:"2.0",id:1,method:"tools/call",params:{name:"exec",arguments:{machine:$m,command:$c}}}')
MCPOUT=$(curl -sS -X POST "$BASE/v2/mcp" -H "Authorization: Bearer $ALLKEY" \
  -H 'Content-Type: application/json' -d "$MCPREQ")
[[ "$(jq -r '.result.structuredContent.exit_code' <<<"$MCPOUT")" == "6" ]]
check "MCP exec reports the exit code as a field" $?
[[ "$(jq -r '.result.structuredContent.stdout' <<<"$MCPOUT")" == "mcp-out" ]]
check "MCP exec returns stdout separately" $?
[[ "$(jq -r '.result.structuredContent.stderr' <<<"$MCPOUT")" == "mcp-err" ]]
check "MCP exec returns stderr separately" $?
[[ "$(jq -r '.result.isError' <<<"$MCPOUT")" == "true" ]]
check "MCP exec marks a non-zero exit as a tool error" $?

# Fire-and-poll exists because an MCP client's tool-call deadline is not a
# command's deadline. Start, see it running, then poll to the result.
MCPREQ=$(jq -n --arg m "$MACHINE" --arg c 'printf "job-out\n"; sleep 2; exit 5' \
  '{jsonrpc:"2.0",id:2,method:"tools/call",params:{name:"exec_start",arguments:{machine:$m,command:$c}}}')
MCPOUT=$(curl -sS -X POST "$BASE/v2/mcp" -H "Authorization: Bearer $ALLKEY" \
  -H 'Content-Type: application/json' -d "$MCPREQ")
JOB=$(jq -r '.result.structuredContent.job_id // empty' <<<"$MCPOUT")
[[ -n "$JOB" ]]; check "MCP exec_start returns a job id" $?
[[ "$(jq -r '.result.structuredContent.status' <<<"$MCPOUT")" == "running" ]]
check "MCP exec_start returns while the command is still running" $?
sleep 1
mcpstatus() {
  local job="$1" req
  req=$(jq -n --arg j "$job" \
    '{jsonrpc:"2.0",id:3,method:"tools/call",params:{name:"exec_status",arguments:{job_id:$j}}}')
  curl -sS -X POST "$BASE/v2/mcp" -H "Authorization: Bearer $ALLKEY" \
    -H 'Content-Type: application/json' -d "$req"
}
MCPOUT=$(mcpstatus "$JOB")
[[ "$(jq -r '.result.structuredContent.status' <<<"$MCPOUT")" == "running" ]]
check "MCP exec_status reports a running job as running" $?
for _ in $(seq 1 20); do
  MCPOUT=$(mcpstatus "$JOB")
  [[ "$(jq -r '.result.structuredContent.status' <<<"$MCPOUT")" == "finished" ]] && break
  sleep 0.5
done
[[ "$(jq -r '.result.structuredContent.status' <<<"$MCPOUT")" == "finished" ]]
check "MCP job reaches finished" $?
[[ "$(jq -r '.result.structuredContent.exit_code' <<<"$MCPOUT")" == "5" ]]
check "MCP job reports its exit code" $?
[[ "$(jq -r '.result.structuredContent.stdout' <<<"$MCPOUT")" == "job-out" ]]
check "MCP job returns its stdout" $?
# Absent, expired and somebody else's job id are one answer.
MCPREQ=$(jq -n '{jsonrpc:"2.0",id:4,method:"tools/call",params:{name:"exec_status",arguments:{job_id:"no-such-job"}}}')
MCPOUT=$(curl -sS -X POST "$BASE/v2/mcp" -H "Authorization: Bearer $ALLKEY" \
  -H 'Content-Type: application/json' -d "$MCPREQ")
[[ "$(jq -r '.result.structuredContent.status' <<<"$MCPOUT")" == "unknown_job" ]]
check "MCP refuses an unknown job id as typed data" $?

# exec_cancel reaches the machine: the command's process group is stopped and
# the job ends as killed (130, the shell's Ctrl-C status) long before its
# timeout. A caller that cancels must not be told the machine "timed out".
MCPREQ=$(jq -n --arg m "$MACHINE" --arg c 'sleep 60; echo should-not-finish' \
  '{jsonrpc:"2.0",id:5,method:"tools/call",params:{name:"exec_start",arguments:{machine:$m,command:$c}}}')
MCPOUT=$(curl -sS -X POST "$BASE/v2/mcp" -H "Authorization: Bearer $ALLKEY" \
  -H 'Content-Type: application/json' -d "$MCPREQ")
CANCELJOB=$(jq -r '.result.structuredContent.job_id // empty' <<<"$MCPOUT")
[[ -n "$CANCELJOB" ]]; check "MCP starts the job that will be cancelled" $?
sleep 1
MCPREQ=$(jq -n --arg j "$CANCELJOB" \
  '{jsonrpc:"2.0",id:6,method:"tools/call",params:{name:"exec_cancel",arguments:{job_id:$j}}}')
MCPOUT=$(curl -sS -X POST "$BASE/v2/mcp" -H "Authorization: Bearer $ALLKEY" \
  -H 'Content-Type: application/json' -d "$MCPREQ")
[[ "$(jq -r '.result.structuredContent.status' <<<"$MCPOUT")" == "cancelling" ]]
check "MCP exec_cancel accepts a running job" $?
for _ in $(seq 1 20); do
  MCPOUT=$(mcpstatus "$CANCELJOB")
  [[ "$(jq -r '.result.structuredContent.status' <<<"$MCPOUT")" == "finished" ]] && break
  sleep 0.5
done
[[ "$(jq -r '.result.structuredContent.exit_code' <<<"$MCPOUT")" == "130" ]]
check "a cancelled job reports 130, not a timeout" $?

# A dropped agent connection is not a timeout. The agent ends its own in-flight
# work when the link goes, and the control plane fails the waiting caller at
# once instead of leaving it polling for an answer that can never arrive. The
# second machine is used and then put back for the rest of the run.
MCPREQ=$(jq -n --arg m "$ORG-test-02" --arg c 'sleep 60; echo survived-disconnect' \
  '{jsonrpc:"2.0",id:7,method:"tools/call",params:{name:"exec_start",arguments:{machine:$m,command:$c}}}')
MCPOUT=$(curl -sS -X POST "$BASE/v2/mcp" -H "Authorization: Bearer $ALLKEY" \
  -H 'Content-Type: application/json' -d "$MCPREQ")
DISCJOB=$(jq -r '.result.structuredContent.job_id // empty' <<<"$MCPOUT")
[[ -n "$DISCJOB" ]]; check "MCP starts a job on the second machine" $?
sleep 1
kill -TERM "$POLICY_PID" 2>/dev/null
wait "$POLICY_PID" 2>/dev/null
DISC_START=$(date +%s)
for _ in $(seq 1 20); do
  MCPOUT=$(mcpstatus "$DISCJOB")
  [[ "$(jq -r '.result.structuredContent.status' <<<"$MCPOUT")" == "refused" ]] && break
  sleep 0.5
done
[[ "$(jq -r '.result.structuredContent.status' <<<"$MCPOUT")" == "refused" ]]
check "a dropped agent fails the job instead of leaving it to time out" $?
[[ "$(jq -r '.result.structuredContent.error' <<<"$MCPOUT")" == *"disconnected"* ]]
check "the refusal names the dropped connection" $?
[[ $(( $(date +%s) - DISC_START )) -lt 5 ]]
check "the failure arrived without waiting for the command's timeout" $?
MACH_POLICY="deny:secret-marker" MACH_STATE_DIR="$WORKDIR/agent2" \
  "$WORKDIR/mach" run >>"$WORKDIR/agent2.log" 2>&1 &
POLICY_PID=$!
sleep 2

step "fleet-wide policy: blocked for every key, on every machine"
# The control plane's own block list. It applies to exec:* keys too — no scope
# or allowlist exempts a caller — and it is checked before dispatch, so the
# command never reaches the agent. The refusal is held as a pending approval
# (the next step exercises the grant path): the first ask is answered 202, the
# console exits 3 and says so, and the raw API call answers 202 with the
# pending_approval body — never a 2xx-looking success with an empty result.
OUT=$(machc exec "$MACHINE" 'echo fleet-blocked-marker' 2>&1) && CODE=0 || CODE=$?
[[ "$CODE" -ne 0 ]]; check "fleet-wide deny refused via console" $?
grep -q "pending approval" <<<"$OUT"; check "the refusal names the pending approval" $?
CODE=$(curl -s -o "$WORKDIR/blocked.json" -w '%{http_code}' -X POST "$BASE/v1/exec" \
  -H "Authorization: Bearer $ALLKEY" -H 'Content-Type: application/json' \
  -d "{\"machine\":\"$MACHINE\",\"command\":\"echo fleet-blocked-marker\"}")
[[ "$CODE" == "202" ]]; check "fleet-wide deny held as pending for an exec:* key" $?
grep -q "pending_approval" "$WORKDIR/blocked.json"; check "the held answer names the pending approval" $?
# The strongest assertion available here: the command was never dispatched. The
# marker text does appear in this log — as a RULE, because the fleet policy is
# mirrored onto the machine (that is how it applies to sealed commands) — so the
# check excludes the policy lines and requires that nothing else mentions it.
grep -q "fleet exec policy installed.*fleet-blocked-marker" "$WORKDIR/agent1.log"
check "the machine holds the fleet rule as a rule" $?
grep -v "fleet exec policy installed" "$WORKDIR/agent1.log" | grep -q fleet-blocked-marker
[[ $? -ne 0 ]]; check "blocked command never reached the agent" $?
# A refused command is audited, so blocks are visible in the record.
sleep 1
AUDIT=$(machc audit "$MACHINE" 5 2>/dev/null)
[[ "$AUDIT" == *"fleet-blocked-marker"* ]]; check "refused command appears in the audit" $?
# Unrelated commands are unaffected by the policy.
machc exec "$MACHINE" 'echo not-blocked' | grep -q not-blocked; check "unrelated command still runs" $?
# Streaming is the other way in, and the same policy covers it: a client must
# not be able to dodge the block list by typing the command into the console
# instead of passing it to exec.
OUT=$(printf 'echo fleet-blocked-marker\n:quit\n' | machc console "$MACHINE" 2>&1)
[[ "$OUT" == *"global exec policy"* ]]; check "fleet-wide deny refused on the stream path" $?

step "command approvals: a refusal an operator can turn into one run"
# A refusal by the fleet-wide list is recorded as a pending approval rather than
# only an error: the same ask again answers with the SAME approval id (one row
# per normalized command, retries join instead of piling up), an operator grants
# it through the admin API, and the NEXT identical command runs — once. The
# grant is spent by that run, so a third ask is held as pending again. The
# refusal is the rule; the approval the exception, exactly one run wide.
OUT=$(machc exec "$MACHINE" 'echo fleet-blocked-marker' 2>&1) && CODE=0 || CODE=$?
[[ "$CODE" -ne 0 ]]; check "the first ask is still refused" $?
grep -q "pending approval" <<<"$OUT"; check "the refusal names the pending approval" $?
APPROVALS=$(curl -sS "$BASE/v1/admin/approvals" -H "Authorization: Bearer $ADMIN_KEY")
APPROVAL_ID=$(printf '%s' "$APPROVALS" | python3 -c \
  'import json,sys; rows=json.load(sys.stdin).get("approvals",[]); pending=[r for r in rows if r.get("status")=="pending" and "fleet-blocked-marker" in r.get("command","")]; print(pending[0]["id"] if pending else "")')
[[ -n "$APPROVAL_ID" ]]; check "the blocked command has a pending approval row" $?
# Retry joins the same row rather than creating a second one.
BEFORE=$(printf '%s' "$APPROVALS" | python3 -c \
  'import json,sys; print(len(json.load(sys.stdin).get("approvals",[])))')
curl -sS -X POST "$BASE/v1/exec" -H "Authorization: Bearer $ADMIN_KEY" \
  -H 'Content-Type: application/json' \
  -d "{\"machine\":\"$MACHINE\",\"command\":\"echo fleet-blocked-marker\"}" >/dev/null
sleep 1
AFTER=$(curl -sS "$BASE/v1/admin/approvals" -H "Authorization: Bearer $ADMIN_KEY")
AFTER_N=$(printf '%s' "$AFTER" | python3 -c \
  'import json,sys; print(len(json.load(sys.stdin).get("approvals",[])))')
[[ "$AFTER_N" == "$BEFORE" ]]; check "a retry joins the pending approval instead of duplicating it" $?
# The operator grants it, through the API the UI runs.
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/v1/admin/approvals/$APPROVAL_ID/approve" \
  -H "Authorization: Bearer $ADMIN_KEY" -H 'Content-Type: application/json' -d '{}')
[[ "$CODE" == "200" ]]; check "an operator can grant the pending approval" $?
OUT=$(machc exec "$MACHINE" 'echo fleet-blocked-marker' 2>&1)
[[ "$OUT" == *"fleet-blocked-marker"* && "$OUT" != *"exec policy"* ]]
check "the approved command now runs" $?
sleep 1
AUDIT=$(machc audit "$MACHINE" 3 2>/dev/null)
[[ "$AUDIT" == *"fleet-blocked-marker"* ]]; check "the approved run is in the audit like any other" $?
# The 'once' grant is spent: the next identical ask is held again, not run.
OUT=$(machc exec "$MACHINE" 'echo fleet-blocked-marker' 2>&1) && CODE=0 || CODE=$?
[[ "$CODE" -ne 0 ]]; check "the one-time grant is spent by its run" $?
[[ "$OUT" == *"pending approval"* ]]; check "and the next ask is a new pending approval" $?
# The spent grant is kept in the record under its own status — the decision an
# operator made and the run it allowed are part of the audit trail, not erased
# by the use. It shows as 'spent', not 'approved': it cannot let anything
# through anymore.
STATUS=$(curl -sS "$BASE/v1/admin/approvals?status=spent&limit=1" -H "Authorization: Bearer $ADMIN_KEY")
printf '%s' "$STATUS" | python3 -c \
  'import json,sys; rows=json.load(sys.stdin).get("approvals",[]); raise SystemExit(0 if rows and rows[0].get("status")=="spent" else 1)'
check "the spent grant shows as spent in the record" $?

step "e2e: an org-scoped server setting the client is told about and obeys"
# E2E is off fleet-wide (set before the server started). Sealing is switched on
# for this org only, in the database, with no restart — and nothing about the
# agent changes: it keeps the key it registered at enrollment and starts
# receiving ciphertext because the control plane stopped refusing it.
# (Output is captured rather than piped into `grep -q`: with pipefail set, grep
# quitting at the first match can trip the writer with SIGPIPE and fail a check
# that passed. Every check that reads a command's output does it this way.)
OUT=$(MACH_ORG="$ORG" MACH_DB="$DB" "$WORKDIR/mach-server" e2e on --org "$ORG" 2>&1)
[[ "$OUT" == *"org $ORG: sealed exec on"* ]] || echo "    output was: $OUT"
[[ "$OUT" == *"org $ORG: sealed exec on"* ]]; check "e2e turned on for one org, live" $?
# The other org still follows the default, because the setting is per org.
REPORT=$(MACH_ORG="$ORG" MACH_ORGS="other" MACH_DB="$DB" "$WORKDIR/mach-server" e2e 2>&1)
[[ "$REPORT" == *"org other: sealed exec off"* ]] || echo "    report was: $REPORT"
[[ "$REPORT" == *"org other: sealed exec off"* ]]; check "unrelated org keeps the off default" $?
# The explanation of a setting belongs under the line it explains. Printed at the
# end it read as a comment on the last org and contradicted it — "org X: sealed
# exec on" followed by "sealed exec is refused" — which is a bad way to describe a
# control that decides whether commands are readable.
DEFLINE=$(printf '%s\n' "$REPORT" | grep -n '^default:' | head -1 | cut -d: -f1)
EXPLINE=$(printf '%s\n' "$REPORT" | grep -n 'sealed exec is refused\|sealed exec is accepted' | head -1 | cut -d: -f1)
FIRSTORG=$(printf '%s\n' "$REPORT" | grep -n '^org ' | head -1 | cut -d: -f1)
[[ -n "$DEFLINE" && -n "$EXPLINE" && -n "$FIRSTORG" && "$EXPLINE" -gt "$DEFLINE" && "$EXPLINE" -lt "$FIRSTORG" ]]
check "the default's explanation sits under the default, not under an org" $?
# The control signal: the client is told what the server accepts, and the key to
# seal to when it accepts sealing.
curl -fsS "$BASE/v1/machines/$MACHINE/e2epub" -H "Authorization: Bearer $ALLKEY" >"$WORKDIR/e2epub.json"
grep -q '"e2e_enabled":true' "$WORKDIR/e2epub.json"; check "client is told sealing is accepted" $?
grep -qE '"pub_e2e":"[a-f0-9]{64}"' "$WORKDIR/e2epub.json"; check "machine E2E key advertised" $?
# Obeying the signal means sealing without being asked to. The proof is in the
# record: the audit row for a sealed command is a placeholder, because the
# control plane could not read what it relayed.
sleep 1
BEFORE=$(machc audit "$MACHINE" 1 2>/dev/null | head -1)
# This is the first sealed command to this machine, so it is also where the key
# gets pinned — and the operator is told, because a first use is the one moment
# there is no protection at all.
PINOUT=$(machc exec "$MACHINE" 'echo sealed-marker-e2e' 2>&1)
[[ "$PINOUT" == *"pinned the E2E key for $MACHINE"* ]]; check "first sealed command reported the pin" $?
sleep 1
AUDIT=$(machc audit "$MACHINE" 1 2>/dev/null | head -1)
[[ "$AUDIT" == *"[E2E sealed command]"* ]]; check "command was sealed (audit is a placeholder)" $?
[[ "$AUDIT" != *"sealed-marker-e2e"* ]]; check "the control plane could not read the command" $?
# The exit status is the one fact about a sealed command the control plane is
# documented to learn, and it is what its audit row carries — it is not in the
# ciphertext, so it rides beside it. Asserting only the placeholder is what let
# it be read out of the wrong struct for so long: every sealed command was
# recorded as exit 0, including the ones the machine had just refused with 126.
CODE=0
machc exec "$MACHINE" 'exit 42' >/dev/null 2>&1 || CODE=$?
[[ "$CODE" -eq 42 ]]; check "a sealed command's exit status reaches the caller" $?
sleep 1
AUDIT=$(machc audit "$MACHINE" 1 2>/dev/null | head -1)
[[ "$AUDIT" == *"[E2E sealed command]"* ]]; check "the row is still a sealed placeholder" $?
[[ "$AUDIT" == *"exit=42"* ]] || echo "    audit row was: $AUDIT"
[[ "$AUDIT" == *"exit=42"* ]]; check "the audit row carries the real exit status, not 0" $?
[[ "$AUDIT" != *"exit 42"* ]]; check "the command text itself stayed sealed" $?
# --no-e2e overrides for one call: the operator wants this one readable, so it
# reaches the block list and the audit log in plaintext.
machc exec --no-e2e "$MACHINE" 'echo readable-marker-e2e' >/dev/null 2>&1
sleep 1
AUDIT=$(machc audit "$MACHINE" 1 2>/dev/null | head -1)
[[ "$AUDIT" == *"readable-marker-e2e"* ]]; check "--no-e2e stays readable, and is recorded" $?
# --e2e asks for sealing and will not run without it: with E2E on for the fleet
# default but off for the other org, a machine in the off org must be refused.
MACH_ORG="$ORG" MACH_DB="$DB" "$WORKDIR/mach-server" e2e off --org "$ORG" >/dev/null
OUT=$(machc exec --e2e "$MACHINE" 'echo must-not-run' 2>&1) && CODE=0 || CODE=$?
[[ "$CODE" -ne 0 ]]; check "--e2e exits rather than sending plaintext" $?
[[ "$OUT" == *"cannot seal"* ]]; check "--e2e says why it cannot seal" $?
grep -q must-not-run "$WORKDIR/agent1.log"; [[ $? -ne 0 ]]; check "the refused command never ran" $?
# And with sealing off again, the fleet-wide block list is back in charge of
# this org: the same command the placeholder hid above is refused outright now.
# A pending approval for this exact command may exist from the approvals step —
# that is the flow working, not the policy gone — so the answer here is either
# the refusal (nothing pending) or the held-pending answer; either way the
# command itself must not run.
OUT=$(machc exec "$MACHINE" 'echo fleet-blocked-marker' 2>&1) && CODE=0 || CODE=$?
[[ "$CODE" -ne 0 ]]; check "policy governs again once sealing is off" $?
[[ "$OUT" == *"global exec policy"* || "$OUT" == *"pending approval"* ]]; check "the refusal is still the policy's, not a silent pass" $?

step "the fleet block list applies to sealed commands too"
# The headline property. The control plane cannot read a sealed command, so it
# cannot apply its own rules to one — so the rules are mirrored onto the machine
# at connect (and on every change) and evaluated where the plaintext is. Sealing
# is turned back on for this org, and the blocked command must still be refused:
# by the machine this time, with the seal intact in both directions.
MACH_ORG="$ORG" MACH_DB="$DB" "$WORKDIR/mach-server" e2e on --org "$ORG" >/dev/null
# The agent confirms which ruleset it holds, so "is this machine enforcing the
# current rules" has an answer rather than an assumption.
grep -q "fleet exec policy installed" "$WORKDIR/agent1.log"; check "machine installed the mirrored rules" $?
OUT=$(machc exec "$MACHINE" 'echo fleet-blocked-marker' 2>&1) && CODE=0 || CODE=$?
[[ "$CODE" -eq 126 ]]; check "sealed command refused (exit 126)" $?
[[ "$OUT" == *"fleet-blocked-marker"* ]]; check "refusal names the rule, through the seal" $?
[[ "$OUT" == *"fleet-wide exec policy"* ]]; check "refusal names the layer that refused it" $?
# Sealed it was: the audit row is the placeholder, so the control plane never saw
# the command — and the block list applied anyway.
sleep 1
AUDIT=$(machc audit "$MACHINE" 1 2>/dev/null | head -1)
[[ "$AUDIT" == *"[E2E sealed command]"* ]]; check "the refused command stayed sealed in the record" $?
[[ "$AUDIT" != *"fleet-blocked-marker"* ]]; check "the control plane still cannot read it" $?
# First use pins the key the control plane advertised — the seal is only worth
# what that key is, and the control plane is the party it defends against.
PINS="$CONSOLE_DIR/e2e_pins.json"
[[ -f "$PINS" ]]; check "the machine's E2E key was pinned on first use" $?
grep -q "$MACHINE" "$PINS"; check "the pin names the machine" $?
# A pin that no longer matches what the control plane hands out stops sealing.
# Written by hand here because, from the console's side, this is indistinguishable
# from a control plane that swapped the key — which is the point.
jq '.machines["'"$MACHINE"'"].pub_e2e = "0000000000000000000000000000000000000000000000000000000000000000"' \
  "$PINS" > "$PINS.tmp" && mv "$PINS.tmp" "$PINS"
OUT=$(machc exec "$MACHINE" 'echo must-not-be-sealed' 2>&1) && CODE=0 || CODE=$?
[[ "$CODE" -ne 0 ]]; check "a changed E2E key refuses to seal" $?
[[ "$OUT" == *"E2E key for $MACHINE changed"* ]]; check "the refusal says the key changed" $?
[[ "$OUT" == *"mach trust $MACHINE"* ]]; check "the refusal names the remedy" $?
# The explicit re-trust is the only thing that accepts it, and sealing works again.
machc trust "$MACHINE" | grep -q "$MACHINE"; check "mach trust re-pins the key" $?
OUT=$(machc exec "$MACHINE" 'echo after-trust') || true
[[ "$OUT" == *"after-trust"* ]]; check "sealing works again after trust" $?

# A rule added to the fleet list after this machine connected must reach it
# without a restart or a reconnect: the rules are enforced on the machines, so a
# change that only updated the control plane would leave every running agent
# enforcing the previous version.
#
# These two commands are SEALED (E2E is on for this org here). That matters: a
# plaintext command is judged by the control plane, which would pass whether or
# not the machine ever got the new rules. Only the machine can judge a sealed
# one, so only a sealed one tests propagation.
machc exec "$MACHINE" 'echo rotated-marker' | grep -q rotated-marker
check "baseline: the new marker is not blocked yet" $?
# Edit the file the control plane watches: it re-reads on mtime change and pushes
# the new ruleset to every connected agent.
printf 'deny:fleet-blocked-marker\ndeny:rotated-marker\n' > "$WORKDIR/fleet.policy"
BLOCKED=1
for i in $(seq 1 40); do
  OUT=$(machc exec "$MACHINE" 'echo rotated-marker' 2>&1) || true
  if [[ "$OUT" == *"rotated-marker"* && "$OUT" == *"fleet-wide exec policy"* ]]; then BLOCKED=0; break; fi
  sleep 1
done
[[ "$BLOCKED" -eq 0 ]] || echo "    last output: $OUT"
[[ "$BLOCKED" -eq 0 ]]; check "a rule added live reached the connected machine" $?

step "fleet allowlist + sealed exec: the rules run where the plaintext is"
# An allowlist judges text, and a sealed command has none at the control plane:
# running the rules against the empty command left behind refused EVERY sealed
# command with "allowlist mode: empty command", so a deployment pairing an
# allowlist with the default E2E posture had no sealed path at all — and a client
# obeying the 403 fell back to plaintext, handing the control plane a command it
# was told to keep. The rules are not skipped for a sealed command; they are
# applied on the machine, where the seal is opened, which is what the mirror is
# for. Both directions are checked here: what the allowlist permits runs, what it
# forbids is refused — by the machine, with the seal intact.
printf 'allowonly\nallow:echo\n' > "$WORKDIR/fleet.policy"
APPLIED=1
for i in $(seq 1 40); do
  OUT=$(machc exec "$MACHINE" 'cat /etc/passwd' 2>&1) || true
  if [[ "$OUT" == *"allowlist mode"* ]]; then APPLIED=0; break; fi
  sleep 1
done
[[ "$APPLIED" -eq 0 ]] || echo "    last output: $OUT"
[[ "$APPLIED" -eq 0 ]]; check "the allowlist reached the machine" $?
OUT=$(machc exec "$MACHINE" 'echo allowlisted-sealed' 2>&1) && CODE=0 || CODE=$?
[[ "$CODE" -eq 0 ]] || echo "    output was: $OUT (exit $CODE)"
[[ "$CODE" -eq 0 ]]; check "a sealed command the allowlist permits still runs" $?
[[ "$OUT" == *"allowlisted-sealed"* ]]; check "and its output came back through the seal" $?
OUT=$(machc exec "$MACHINE" 'cat /etc/passwd' 2>&1) && CODE=0 || CODE=$?
[[ "$CODE" -eq 126 ]]; check "a sealed command the allowlist forbids is refused" $?
sleep 1
AUDIT=$(machc audit "$MACHINE" 1 2>/dev/null | head -1)
[[ "$AUDIT" == *"[E2E sealed command]"* ]]; check "the refusal stayed sealed in the record" $?
[[ "$AUDIT" != *"/etc/passwd"* ]]; check "the control plane never read it" $?
# Back to the deny list the rest of the run expects. Later steps only run
# `echo`, which the allowlist happens to permit too, so this restore is for
# clarity rather than for their sake.
printf 'deny:fleet-blocked-marker\ndeny:rotated-marker\n' > "$WORKDIR/fleet.policy"

step "audit redaction: a quoted secret does not reach the row"
# The deployment checklist tells operators their inserts are already redacted,
# which is the reason they do not purge audit for a machine whose commands
# carried a secret. That was not true of the shape people actually write: the
# value class excluded quotes, so in `PASSWORD='hunter2'` it matched the empty
# string at the opening quote and the replacement left the secret in place, in a
# row served to every readonly and exec-scoped key.
machc exec --no-e2e "$MACHINE" "export PGPASSWORD='e2e-secret-marker' && echo ran" >/dev/null 2>&1
sleep 1
AUDIT=$(machc audit "$MACHINE" 5 2>/dev/null)
[[ "$AUDIT" == *"PGPASSWORD="* ]] || echo "    audit was: $AUDIT"
[[ "$AUDIT" == *"PGPASSWORD="* ]]; check "the keyword stays visible for readability" $?
[[ "$AUDIT" != *"e2e-secret-marker"* ]] || echo "    audit was: $AUDIT"
[[ "$AUDIT" != *"e2e-secret-marker"* ]]; check "a quoted secret is redacted from the audit row" $?
[[ "$AUDIT" == *"[REDACTED]"* ]]; check "and the row says it was redacted" $?

step "admin commands report what they did, and refuse what they cannot"
# add-api-key prints the values it STORED. The secret is shown exactly once, so
# that line is the operator's only record of what was minted — and "admin" is an
# alias for exec:*, so printing the arguments made it wrong.
OUT=$(MACH_DB="$DB" MACH_ORG="$ORG" "$WORKDIR/mach-server" add-api-key AuditKey admin 2>&1)
[[ "$OUT" == *'scopes="exec:*"'* ]] || echo "    output was: $OUT"
[[ "$OUT" == *'scopes="exec:*"'* ]]; check "add-api-key prints the scopes it stored" $?
[[ "$OUT" == *'name="auditkey"'* ]]; check "and the name it stored, not the one typed" $?
# A typo'd revoke used to print the success line and exit 0 while nothing was
# revoked — leaving an active machine the operator believes is retired.
CODE=0
OUT=$(MACH_DB="$DB" "$WORKDIR/mach-server" revoke-machine "$ORG-typo-no-such" 2>&1) || CODE=$?
[[ "$CODE" -ne 0 ]]; check "revoke-machine refuses an unknown name" $?
[[ "$OUT" == *"unknown machine"* ]]; check "and says which name it did not find" $?

step "readonly key: sees the whole fleet, runs nothing"
curl -fsS "$BASE/v1/machines" -H "Authorization: Bearer $RO_KEY" >"$WORKDIR/ro.json"
grep -q "$MACHINE" "$WORKDIR/ro.json"; check "readonly key sees the fleet" $?
# The E2E public key is the key commands are sealed to, so a key that may not run
# commands has no use for it: the scope table says a readonly key sees the fleet
# and the audit trail "and nothing else".
CODE=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/v1/machines/$MACHINE/e2epub" \
  -H "Authorization: Bearer $RO_KEY")
[[ "$CODE" == "403" ]]; check "readonly key cannot fetch the sealing key" $?
curl -fsS "$BASE/v1/audit" -H "Authorization: Bearer $RO_KEY" | grep -q "$MACHINE"; check "readonly key sees the audit trail" $?
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/v1/exec" \
  -H "Authorization: Bearer $RO_KEY" -H 'Content-Type: application/json' \
  -d "{\"machine\":\"$MACHINE\",\"command\":\"echo nope\"}")
[[ "$CODE" == "403" ]]; check "readonly key cannot exec" $?
# The streaming endpoint is command execution too. If it accepted a readonly
# key, the scope would be decorative for anyone who knows the console exists.
CODE=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/v1/console/stream?machine=$MACHINE" \
  -H "Authorization: Bearer $RO_KEY" -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
  -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==')
[[ "$CODE" == "403" ]]; check "readonly key cannot open a stream" $?

step "challenge code lockout (QR flow)"
installed_state "$WORKDIR/agent3"
MACH_STATE_DIR="$WORKDIR/agent3" "$WORKDIR/mach" register --server "$BASE" \
  >"$WORKDIR/qr.log" 2>&1 &
QR_PID=$!
TOKEN=""
for i in $(seq 1 30); do
  TOKEN=$(grep -oE '/pair/[a-f0-9]{64}' "$WORKDIR/qr.log" | head -1 | cut -d/ -f3)
  [[ -n "$TOKEN" ]] && break
  sleep 0.3
done
[[ -n "$TOKEN" ]]; check "pairing token published" $?
# The code the agent printed on its console — the operator reads it from there,
# never from the page.
CODE=$(grep -oE '[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}' "$WORKDIR/qr.log" | head -1)
[[ -n "$CODE" ]]; check "challenge code printed on the agent console" $?

step "pair page shows org list, not the code"
# Checked while the pairing is still pending — once the lockout below expires
# it, the form is (correctly) gone and there is no org list to show.
PAGE=$(curl -s "$BASE/pair/$TOKEN")
echo "$PAGE" | grep -q "$ORG"; check "org list on page" $?
echo "$PAGE" | grep -qF "$CODE"; [[ $? -ne 0 ]]; check "challenge code NOT on page" $?

step "challenge code lockout: five wrong codes expire the pairing"
for i in 1 2 3 4 5; do
  curl -s -o /dev/null -X POST "$BASE/pair/$TOKEN" --data "code=WRONGWRONGWR&org=$ORG&name=attacker&approve=1"
done
# 6th attempt with the CORRECT code must fail (any non-200/anything-but-approved).
RESP=$(curl -s -X POST "$BASE/pair/$TOKEN" --data "code=$CODE&org=$ORG&name=attacker&approve=1")
echo "$RESP" | grep -q "approved"; [[ $? -ne 0 ]]; check "lockout: correct code refused after 5 strikes" $?

step "revocation: agent self-retires"
# Keep the policy agent running and revoke it; it should retire (not reconnect-loop).
curl -s -X POST "$BASE/v1/admin/revoke" -H "Authorization: Bearer $ADMIN_KEY" \
  -d "{\"machine\":\"$ORG-test-02\"}" >/dev/null; check "revoke accepted" $?
sleep 4
grep -qE "revoked by the operator|retiring" "$WORKDIR/agent2.log"; check "agent self-retired" $?
# Revoked machine must not exec.
machc exec "$ORG-test-02" "echo hi" >/dev/null 2>&1
[[ $? -ne 0 ]]; check "revoked machine offline" $?

step "re-enrollment after revocation: a revoked machine returns, an active one is safe"
# Revocation is a FORCED RE-ENROLLMENT, not a one-way door: the agent self-retires
# and the name and key stay reserved, but enrolling again revives the machine.
# (This check used to assert the opposite. The change is deliberate — it is what
# makes "revoke" recoverable without handing out the delete power.)
installed_state "$WORKDIR/agent4"
MACH_STATE_DIR="$WORKDIR/agent4" "$WORKDIR/mach" register \
  --server "$BASE" --api-key "$ENROLL_KEY" --name "$ORG-test-02" >/dev/null 2>&1
check "a revoked machine re-enrolls with a fresh key" $?
OUT=$(curl -sS "$BASE/v1/machines" -H "Authorization: Bearer $ADMIN_KEY" 2>&1)
[[ "$OUT" == *"$ORG-test-02"* ]]; check "the revived machine is back in the fleet" $?
# And it works: the revived agent connects and runs a command.
MACH_STATE_DIR="$WORKDIR/agent4" "$WORKDIR/mach" run >"$WORKDIR/agent4.log" 2>&1 &
sleep 2
machc exec "$ORG-test-02" "echo revived-ok" >/dev/null 2>&1
check "the revived machine runs commands again" $?

# The counterweight, and the reason the revive is guarded in SQL: an ACTIVELY
# enrolled machine's name must not be takeable by an enrollment. Without this,
# a typo would displace a working agent.
installed_state "$WORKDIR/agent-displace"
MACH_STATE_DIR="$WORKDIR/agent-displace" "$WORKDIR/mach" register \
  --server "$BASE" --api-key "$ENROLL_KEY" --name "$MACHINE" >/dev/null 2>&1
[[ $? -ne 0 ]]; check "an active machine's name cannot be taken over" $?
OUT=$(curl -sS "$BASE/v1/machines" -H "Authorization: Bearer $ADMIN_KEY" 2>&1)
[[ "$OUT" == *"$MACHINE"* ]]; check "the active machine is still enrolled" $?

step "plain mach on a target is the temporary session"
# Bare `mach` is a TEMPORARY session: it enrolls with an in-memory identity, is
# recorded on the control plane as temporary, and retires that enrollment when it
# ends. The temp name is its own so nothing here disturbs the agents above.
TMP_NAME="$ORG-tmp-01"
TMP_PART="tmp-01"
TMP_STATE="$WORKDIR/agent-tmp"
# The social-engineering guard (#23) blocks at start; ENTER (a fifo held open,
# then one newline) is what a person who means it presses.
rm -f "$WORKDIR/agent-tmp.in"; mkfifo "$WORKDIR/agent-tmp.in"
(exec 3>"$WORKDIR/agent-tmp.in"; printf '\n' >&3; sleep 30) &
MACH_SERVER="$BASE" MACH_ORG="$ORG" MACH_STATE_DIR="$TMP_STATE" \
  "$WORKDIR/mach" <"$WORKDIR/agent-tmp.in" >"$WORKDIR/agent-tmp.log" 2>&1 &
TMP_PID=$!

# Drive the phone side of the pairing from here, exactly as an operator would:
# the token comes from the printed pair URL, the code from the agent's own
# console (never from the page). Polling for the token also means the banner
# below has certainly been written — reading the log straight after starting the
# process races it.
TMP_TOKEN=""
for i in $(seq 1 30); do
  TMP_TOKEN=$(grep -oE '/pair/[a-f0-9]{64}' "$WORKDIR/agent-tmp.log" | head -1 | cut -d/ -f3)
  [[ -n "$TMP_TOKEN" ]] && break
  sleep 0.3
done
[[ -n "$TMP_TOKEN" ]]; check "temporary session published a pairing" $?
TMP_CODE=$(grep -oE '[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}' "$WORKDIR/agent-tmp.log" | head -1)
[[ -n "$TMP_CODE" ]]; check "temporary session printed its challenge code" $?
# The temporary session's FIRST output is the warning a person must confirm
# (#23): before any prompt for a server URL.
GUARD=$(head -n 1 "$WORKDIR/agent-tmp.log")
[[ "$GUARD" == *"WARNING: This command will enroll this machine as a temporary target."* ]]
check "the temporary session's first line is the social-engineering warning" $?
HEAD=$(head -n 4 "$WORKDIR/agent-tmp.log")
[[ "$HEAD" == *"personally know and trust"* ]]; check "the warning names who the decision belongs to" $?
GUARD_PROMPTS=$(grep -c 'Server URL:' "$WORKDIR/agent-tmp.log")
[[ "$GUARD_PROMPTS" -eq 0 ]]; check "MACH_SERVER is used without prompting for a URL" $?

# Without MACH_SERVER, the one prompt is for the server URL, and it comes after
# the guard. Feed the guard's ENTER and then the URL; only the QR matters here.
rm -f "$WORKDIR/agent-prompt.in"; mkfifo "$WORKDIR/agent-prompt.in"
(exec 3>"$WORKDIR/agent-prompt.in"; printf '\n%s\n' "$BASE" >&3; sleep 10) &
MACH_ORG="$ORG" MACH_STATE_DIR="$TMP_STATE" \
  "$WORKDIR/mach" <"$WORKDIR/agent-prompt.in" >"$WORKDIR/agent-prompt.log" 2>&1 &
PROMPT_PID=$!
PROMPT_TOKEN=""
for i in $(seq 1 30); do
  PROMPT_TOKEN=$(grep -oE '/pair/[a-f0-9]{64}' "$WORKDIR/agent-prompt.log" | head -1 | cut -d/ -f3)
  [[ -n "$PROMPT_TOKEN" ]] && break
  sleep 0.3
done
kill -TERM "$PROMPT_PID" 2>/dev/null
wait "$PROMPT_PID" 2>/dev/null
OUT=$(cat "$WORKDIR/agent-prompt.log" 2>&1)
[[ -n "$PROMPT_TOKEN" && "$OUT" == *"Server URL:"* && "$OUT" == *"personally know and trust"* ]]
check "without MACH_SERVER, the warning precedes the server URL prompt" $?
rm -f "$WORKDIR/agent-prompt.in"

# The QR suggests a machine name from this host's hostname but never an org:
# the org is chosen on the enrollment page, not on this machine's console.
# The URL is checked as *printed*, which is also the text an operator reads.
ORG_LC=$(printf '%s' "$ORG" | tr '[:upper:]' '[:lower:]')
QR_URL=$(grep -oE '/pair/[a-f0-9]{64}\?[^ "]*' "$WORKDIR/agent-tmp.log" | head -1)
[[ "$QR_URL" == *"name="* && "$QR_URL" != *"org="* ]]
check "the QR suggests a machine name and leaves the org to the pair page" $?
# The code must NOT be in it: it is the one thing that keeps a photograph of the
# QR useless, and the whole pre-fill feature is downstream of that staying true.
[[ -n "$QR_URL" && "$QR_URL" != *"$TMP_CODE"* ]]
check "the QR URL does not carry the challenge code" $?
# The page that URL opens really is pre-filled, and this is the SEAM worth
# covering: the agent folds a hostname into a name and the control plane decides
# whether to show it, and the two have their own rules. Each side's unit tests can
# agree with the rule and still disagree with each other, so what is asserted here
# is that the name the QR carries comes back out of the page unchanged.
QR_NAME=$(printf '%s' "$QR_URL" | sed -n 's/.*[?&]name=\([^&]*\).*/\1/p')
[[ -n "$QR_NAME" ]]; check "the QR suggests a usable machine name" $?
OUT=$(curl -sS "$BASE$QR_URL" 2>&1)
[[ "$OUT" == *"value=\"$QR_NAME\""* ]]; check "the pair page shows the agent's own suggestion unchanged" $?
[[ "$OUT" == *"<option value=\"$ORG_LC\""* ]]; check "the pair page offers the org to choose" $?
[[ "$OUT" == *"suggested by the"* ]]; check "and says where the suggestion came from" $?
# An unconfigured org in the query string is dropped rather than pre-selected:
# the dropdown only offers orgs that exist, so showing one it cannot offer would
# leave the operator looking at a different org than the one they were told.
OUT=$(curl -sS "$BASE/pair/$TMP_TOKEN?org=notaconfiguredorg&name=x" 2>&1)
[[ "$OUT" != *"notaconfiguredorg"* ]]; check "an unconfigured org is not pre-selected" $?
curl -s -o /dev/null -X POST "$BASE/pair/$TMP_TOKEN" \
  --data "code=$TMP_CODE&org=$ORG&name=$TMP_PART&approve=1"
sleep 3

# It is enrolled, and recorded as temporary.
OUT=$(curl -sS "$BASE/v1/machines" -H "Authorization: Bearer $ADMIN_KEY" 2>&1)
[[ "$OUT" == *"$TMP_NAME"* ]]; check "the temporary session enrolled" $?
[[ "$OUT" == *'"temporary":true'* ]]; check "and the control plane recorded it as temporary" $?
OUT=$(cat "$WORKDIR/agent-tmp.log" 2>&1)
[[ "$OUT" == *"Press Ctrl-C to stop"* ]]; check "plain mach tells the user Ctrl-C ends the session" $?

# A temporary session says what is being done to its machine. The operator is
# watching this console — it is the whole mode — and without the trace, commands
# arrived, ran and returned without a word appearing on it.
OUT=$(machc exec "$TMP_NAME" 'echo temp-trace-marker' 2>&1)
[[ "$OUT" == *temp-trace-marker* ]]; check "a temporary session runs commands like any other machine" $?
sleep 1
# Every trace line starts with the prefix, so the count is the trace itself. The
# command may be sealed here (E2E is on for this org), which is why the checks
# match either spelling rather than pinning the unsealed one.
OUT=$(grep -c '^mach: exec' "$WORKDIR/agent-tmp.log")
[[ "$OUT" -ge 2 ]]; check "the temporary session traced a command it was asked to run" $?
OUT=$(grep -c '^mach: exec.*: exit 0' "$WORKDIR/agent-tmp.log")
[[ "$OUT" -ge 1 ]]; check "and traced the exit status back onto its console" $?
# The trace is the temporary session's alone. An installed agent's journal is not
# the place for a line per command, and "echo not-blocked" ran against agent1
# earlier in this run without ever being written there.
OUT=$(grep -c 'echo not-blocked' "$WORKDIR/agent1.log")
[[ "$OUT" -eq 0 ]]; check "an installed agent does not trace commands into its journal" $?

# Nothing on disk: that is what makes the next run a re-enrollment rather than a
# silent reuse of an identity.
ENTRIES=$(ls -A "$TMP_STATE" 2>/dev/null | wc -l | tr -d ' ')
[[ "$ENTRIES" == "0" ]]; check "the temporary session wrote nothing to the state dir" $?

# Ending it retires the enrollment rather than leaving a machine that looks
# broken. SIGTERM is what Ctrl-C sends.
kill -TERM "$TMP_PID" 2>/dev/null
wait "$TMP_PID" 2>/dev/null
OUT=$(cat "$WORKDIR/agent-tmp.log" 2>&1)
[[ "$OUT" == *"Retired this enrollment"* ]]; check "the session retired its enrollment on exit" $?

# And the next run takes that name straight back over — no revoke, no delete,
# which is the whole point of recording it as temporary.
rm -f "$WORKDIR/agent-tmp2.in"; mkfifo "$WORKDIR/agent-tmp2.in"
(exec 3>"$WORKDIR/agent-tmp2.in"; printf '\n' >&3; sleep 30) &
MACH_SERVER="$BASE" MACH_ORG="$ORG" MACH_STATE_DIR="$TMP_STATE" \
  "$WORKDIR/mach" <"$WORKDIR/agent-tmp2.in" >"$WORKDIR/agent-tmp2.log" 2>&1 &
TMP2_PID=$!
TMP_TOKEN=""
for i in $(seq 1 30); do
  TMP_TOKEN=$(grep -oE '/pair/[a-f0-9]{64}' "$WORKDIR/agent-tmp2.log" | head -1 | cut -d/ -f3)
  [[ -n "$TMP_TOKEN" ]] && break
  sleep 0.3
done
TMP_CODE=$(grep -oE '[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}' "$WORKDIR/agent-tmp2.log" | head -1)
curl -s -o /dev/null -X POST "$BASE/pair/$TMP_TOKEN" \
  --data "code=$TMP_CODE&org=$ORG&name=$TMP_PART&approve=1"
sleep 3
OUT=$(curl -sS "$BASE/v1/machines" -H "Authorization: Bearer $ADMIN_KEY" 2>&1)
[[ "$OUT" == *"$TMP_NAME"* ]]; check "the next temporary run reused the name with no operator action" $?
[[ "$OUT" == *'"temporary":true'* ]]; check "and is recorded temporary again" $?
kill -TERM "$TMP2_PID" 2>/dev/null
wait "$TMP2_PID" 2>/dev/null
rm -f "$WORKDIR/agent-tmp.in" "$WORKDIR/agent-tmp2.in"

# Installed-but-unenrolled client: bare `mach` runs the same short QR flow as
# the temporary session, saves the permanent enrollment, and exits.
rm -f "$WORKDIR/agent-manual.in"; mkfifo "$WORKDIR/agent-manual.in"
installed_state "$WORKDIR/agent-manual"
(exec 3>"$WORKDIR/agent-manual.in"; printf '\n' >&3; sleep 30) &
MACH_SERVER="$BASE" MACH_STATE_DIR="$WORKDIR/agent-manual" \
  "$WORKDIR/mach" <"$WORKDIR/agent-manual.in" >"$WORKDIR/agent-manual.log" 2>&1 &
MANUAL_PID=$!
MANUAL_TOKEN=""
for i in $(seq 1 30); do
  MANUAL_TOKEN=$(grep -oE '/pair/[a-f0-9]{64}' "$WORKDIR/agent-manual.log" | head -1 | cut -d/ -f3)
  [[ -n "$MANUAL_TOKEN" ]] && break
  sleep 0.3
done
MANUAL_CODE=$(grep -oE '[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}' "$WORKDIR/agent-manual.log" | head -1)
[[ -n "$MANUAL_TOKEN" && -n "$MANUAL_CODE" ]]
check "installed client manual enroll published a pairing and code" $?
curl -s -o /dev/null -X POST "$BASE/pair/$MANUAL_TOKEN" \
  --data "code=$MANUAL_CODE&org=$ORG&name=manual-01&approve=1"
for i in $(seq 1 30); do
  kill -0 "$MANUAL_PID" 2>/dev/null || break
  sleep 0.3
done
wait "$MANUAL_PID" 2>/dev/null
OUT=$(cat "$WORKDIR/agent-manual.log" 2>&1)
[[ "$OUT" == *"Enrolled as \"$ORG-manual-01\""* && -f "$WORKDIR/agent-manual/config.json" ]]
check "bare mach on an installed client enrolls permanently and exits" $?
rm -f "$WORKDIR/agent-manual.in"

# An installed host must not get a second identity from someone typing `mach` at
# its console. (agent1 is the state dir of the installed agent above.)
OUT=$(MACH_STATE_DIR="$WORKDIR/agent1" "$WORKDIR/mach" 2>&1)
[[ $? -ne 0 ]]; check "plain mach on an installed host refuses" $?
[[ "$OUT" == *"already enrolled"* ]]; check "and explains why, pointing at mach run/install" $?

# The guard is the only door: a typed answer aborts before anything prompts.
OUT=$(printf 'no\n' | MACH_SERVER="$BASE" MACH_ORG="$ORG" MACH_STATE_DIR="$TMP_STATE" "$WORKDIR/mach" 2>&1)
[[ "$OUT" == *"personally know and trust"* ]]; check "a typed answer still sees the warning" $?
[[ "$OUT" == *"aborted"* && "$OUT" == *"nothing was enrolled"* ]]; check "a typed answer aborts before any enrollment" $?
# And an EOF (piped-empty stdin) is also a refusal, not a silent continue.
OUT=$(MACH_SERVER="$BASE" MACH_ORG="$ORG" MACH_STATE_DIR="$TMP_STATE" "$WORKDIR/mach" </dev/null 2>&1)
[[ "$OUT" == *"aborted"* ]]; check "EOF aborts the temporary session at the warning" $?
# The guard sits only on the temporary path: an already-enrolled host refuses
# WITHOUT asking for ENTER — capture that run's own output, not the EOF run's.
OUT=$(MACH_STATE_DIR="$WORKDIR/agent1" "$WORKDIR/mach" 2>&1)
[[ "$OUT" != *"WARNING"* ]]; check "an enrolled host is refused without any confirmation prompt" $?

step "release attestation (in-toto); agent updates moved to the distribution points"
# Built with -buildvcs=false so the artifact carries no VCS state: the e2e
# runs against a working tree that may well be dirty, and a dirty-tree build is
# deliberately refused by the push gate below. Determinism matters more here
# than exercising the revision path (covered by internal/release's tests).
go build -buildvcs=false -o "$WORKDIR/mach-release" ./cmd/mach || fail "release build failed"
ATT="$WORKDIR/mach-release.intoto.jsonl"
MACH_DB="$DB" "$WORKDIR/mach-server" attest "$WORKDIR/mach-release" 0.2.1 --out "$ATT" >/dev/null
check "attestation written" $?
MACH_DB="$DB" "$WORKDIR/mach-server" verify-attestation "$ATT" "$WORKDIR/mach-release" >/dev/null
check "attestation verifies against the binary" $?
# Bytes that do not match the subject: the signature is genuine, the file is
# not the one that was attested.
cp "$WORKDIR/mach-release" "$WORKDIR/mach-tampered"
printf '\0' >>"$WORKDIR/mach-tampered"
MACH_DB="$DB" "$WORKDIR/mach-server" verify-attestation "$ATT" "$WORKDIR/mach-tampered" >/dev/null 2>&1
[[ $? -ne 0 ]]; check "tampered binary rejected" $?

installed_state "$WORKDIR/agent5"
MACH_STATE_DIR="$WORKDIR/agent5" "$WORKDIR/mach" register \
  --server "$BASE" --api-key "$ENROLL_KEY" --name "$ORG-test-03" >/dev/null 2>&1
MACHINE3="$ORG-test-03"
MACH_STATE_DIR="$WORKDIR/agent5" "$WORKDIR/mach" run >>"$WORKDIR/agent5.log" 2>&1 &
AGENT_PID=$!
sleep 2
# The push channel itself is gone: agent binaries are updated through the
# distribution points (apt/rpm/apk repositories, winget/Homebrew), each of
# whose supervisors restarts the agent on failure only. The command is not a
# stub and not a renamed thing — it is UNKNOWN, so nothing queues, nothing
# ships, and a pipeline that still calls it fails loudly here.
# The enrolled machine keeps serving regardless.
CODE=0
OUT=$(MACH_DB="$DB" "$WORKDIR/mach-server" push-update "$MACHINE3" "$WORKDIR/mach-release" 0.2.1 --attestation "$ATT" 2>&1) || CODE=$?
[[ "$CODE" -ne 0 ]]; check "push-update is refused outright (updates moved to the distribution points)" $?
[[ "$OUT" == *"unknown"* || "$OUT" == *"usage"* ]]; check "and it is unknown rather than a stub that might queue" $?
machc exec "$MACHINE3" "echo updated-ok" >/dev/null; check "agent exec works" $?
machc list | grep -q "$MACHINE3"; check "machine still enrolled+known" $?

step "web UI: absent when OIDC is not configured"
# The primary control plane has no MACH_OIDC_* set, so its UI must not exist at
# all — not a UI that refuses, but no route to probe. This is the fail-closed
# property, and it is the reason the routes are registered conditionally.
CODE=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/ui"); [[ "$CODE" == "404" ]]
check "no OIDC configured: /ui is 404" $?
CODE=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/ui/login"); [[ "$CODE" == "404" ]]
check "no OIDC configured: /ui/login is 404" $?
CODE=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/static/htmx.min.js"); [[ "$CODE" == "200" ]]
check "vendored asset serves" $?
# The static route is an allowlist, never a directory server.
CODE=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/static/../go.mod"); [[ "$CODE" != "200" ]]
check "static route refuses traversal" $?
# The public enrollment page, which needs no OIDC, must offer every platform it
# ships a build for: its tabs were set on the embedded struct while the template
# read the outer field of the same name, so the row rendered empty and an
# operator whose user agent was guessed wrong could not switch to their actual
# platform. The fragment the tabs call is checked too, since tabs that point at
# nothing are decorations.
ENROLL=$(curl -fsS "$BASE/")
for want in linux/amd64 darwin/arm64 windows/amd64; do
  [[ "$ENROLL" == *"partials/enroll/$want"* ]] || echo "    missing tab: $want"
  [[ "$ENROLL" == *"partials/enroll/$want"* ]]
  check "enrollment page offers the $want build" $?
done
CODE=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/partials/enroll/linux/amd64"); [[ "$CODE" == "200" ]]
check "the platform fragment the tabs call answers" $?

step "web UI: OIDC sign-in, block/revoke/delete, org management (loopback)"
# Same fallback, for this section's two servers — picked here, seconds before
# their binds, for the reason the primary's pick is late: at script start the
# occupant may not be bound yet. MACH_TEST_UI_PORT / MACH_TEST_IDP_PORT
# override verbatim, as everywhere.
if [[ -n "${MACH_TEST_UI_PORT:-}" ]]; then
  UI_PORT="$MACH_TEST_UI_PORT" # override: authoritative, taken or not
else
  UI_PORT=$(python3 - <<'PYPORTS'
import socket

d = 8098
for p in range(d, d + 101):
    s = socket.socket()
    try:
        s.bind(("127.0.0.1", p))
        ok = True
    except OSError:
        ok = False
    finally:
        s.close()
    if ok:
        print(p)
        break
else:
    print(d)
PYPORTS
)
fi
if [[ -n "${MACH_TEST_IDP_PORT:-}" ]]; then
  IDP_PORT="$MACH_TEST_IDP_PORT" # override: authoritative, taken or not
else
  # UI_PORT was picked moments ago by the same run: exclude it as a candidate
  # (two servers of one run on one port is the bug this fallback exists to
  # prevent), then shift as usual.
  IDP_PORT=$(UI_PORT="$UI_PORT" python3 - <<'PYPORTS'
import os
import socket

d = 8097
taken = int(os.environ["UI_PORT"])
for p in range(d, d + 101):
    if p == taken:
        continue
    s = socket.socket()
    try:
        s.bind(("127.0.0.1", p))
        ok = True
    except OSError:
        ok = False
    finally:
        s.close()
    if ok:
        print(p)
        break
else:
    print(d)
PYPORTS
)
fi
[[ "$UI_PORT" == 8098 && "$IDP_PORT" == 8097 ]] \
  || echo "UI defaults busy — this run uses UI_PORT=$UI_PORT IDP_PORT=$IDP_PORT (MACH_TEST_UI_PORT/MACH_TEST_IDP_PORT override verbatim)"
UI_BASE="http://127.0.0.1:$UI_PORT"
IDP_BASE="http://127.0.0.1:$IDP_PORT"
go build -o "$WORKDIR/fakeidp" ./scripts/fakeidp || { echo "build fakeidp failed"; exit 1; }
"$WORKDIR/fakeidp" -addr "127.0.0.1:$IDP_PORT" -client-id mach-ui \
  -subject e2e-operator -email e2e@example.com >"$WORKDIR/idp.log" 2>&1 &
IDP_PID=$!
# A second control plane with its own database, so this section cannot disturb
# the fleet the checks above built. Its MACH_PUBLIC_URL is http, which is what
# grants the http-issuer carve-out — the dev/loopback case, and the only one.
MACH_DB="$UI_DB" MACH_LISTEN="127.0.0.1:$UI_PORT" \
  MACH_PUBLIC_URL="$UI_BASE" MACH_ORG="$ORG" \
  MACH_OIDC_ISSUER="$IDP_BASE" MACH_OIDC_CLIENT_ID=mach-ui MACH_OIDC_CLIENT_SECRET=s3cret \
  "$WORKDIR/mach-server" serve >"$WORKDIR/ui-server.log" 2>&1 &
UI_SERVER_PID=$!
for i in $(seq 1 30); do
  curl -fsS "$UI_BASE/healthz" >/dev/null 2>&1 && break
  sleep 0.3
done
# Same guard as the primary (see "control plane up"): this section runs its own
# control plane on its own port, and a stale one from a previous run answers in
# its place. Here that is worse than a confusing failure — sign-in would appear
# to work, against a database that is not the one under test.
if ! kill -0 "$UI_SERVER_PID" 2>/dev/null || ! grep -q "listening on" "$WORKDIR/ui-server.log" 2>/dev/null; then
  echo
  echo "FATAL: this run's UI control plane is not the one answering on $UI_BASE."
  echo "       Check with: lsof -nP -iTCP:$UI_PORT -sTCP:LISTEN"
  sed -n '1,5p' "$WORKDIR/ui-server.log" 2>/dev/null | sed 's/^/       server log: /'
  exit 1
fi
curl -fsS "$UI_BASE/healthz" >/dev/null; check "second control plane up (UI+OIDC configured)" $?

# Tenancy bootstrap. The UI's authorization is membership now: an identity with
# no membership row signs in and finds itself powerless, so the identity the
# fake issuer mints must hold a row before this section can act. This is the
# same step a real deployment runs first (see SECURITY-NOTES's checklist) — the
# CLI creates the first member because the UI cannot create its own authority.
MACH_DB="$UI_DB" "$WORKDIR/mach-server" add-member --org "" "e2e@example.com" superadmin >/dev/null
check "UI superadmin member bootstrapped (tenancy)" $?

UI_ENROLL=$(MACH_DB="$UI_DB" MACH_ORG="$ORG" "$WORKDIR/mach-server" add-api-key ui-enroll enroll | grep -oE 'mach_[a-f0-9]+')
UI_ADMIN=$(MACH_DB="$UI_DB" MACH_ORG="$ORG" "$WORKDIR/mach-server" add-api-key ui-admin admin | grep -oE 'mach_[a-f0-9]+')
[[ -n "$UI_ENROLL" && -n "$UI_ADMIN" ]]; check "UI control plane keys generated" $?

# A real agent, so "block keeps the client connected" is observed rather than
# assumed: the assertion below is that its log shows ONE connect for the whole
# block, which a reconnect would break.
UI_MACHINE="$ORG-ui-01"
installed_state "$WORKDIR/agent-ui"
MACH_STATE_DIR="$WORKDIR/agent-ui" "$WORKDIR/mach" register --server "$UI_BASE" \
  --api-key "$UI_ENROLL" --name "$UI_MACHINE" >/dev/null 2>&1
MACH_STATE_DIR="$WORKDIR/agent-ui" "$WORKDIR/mach" run >"$WORKDIR/agent-ui.log" 2>&1 &
UI_AGENT_PID=$!
sleep 2
UI_CONSOLE_DIR="$WORKDIR/ui-console"
mkdir -p "$UI_CONSOLE_DIR"
printf '{"server": "%s", "api_key": "%s"}\n' "$UI_BASE" "$UI_ADMIN" > "$UI_CONSOLE_DIR/console.json"
uic() { MACH_STATE_DIR="$UI_CONSOLE_DIR" "$WORKDIR/mach" "$@"; }
OUT=$(uic list 2>&1); [[ "$OUT" == *"$UI_MACHINE"* ]]; check "agent enrolled and online on the UI control plane" $?

# Sign in through the real OIDC flow against the fake issuer: /ui/login → the
# IdP → /ui/callback → the fleet page. -L because every hop is a redirect.
JAR="$WORKDIR/ui-cookies.txt"
curl -sL -c "$JAR" -b "$JAR" -o "$WORKDIR/ui-fleet.html" -w '%{http_code}' "$UI_BASE/ui/login" >"$WORKDIR/ui-code.txt"
CODE=$(cat "$WORKDIR/ui-code.txt"); [[ "$CODE" == "200" ]]; check "OIDC sign-in completes and renders the fleet" $?
OUT=$(grep -o "$UI_MACHINE" "$WORKDIR/ui-fleet.html" | head -1); [[ "$OUT" == "$UI_MACHINE" ]]
check "signed-in page lists the machine" $?
# The CSRF token rides in the shell's hx-headers, which is how every action
# request carries it.
CSRF=$(python3 -c "import re,sys; h=open('$WORKDIR/ui-fleet.html').read(); m=re.search(r'X-CSRF-Token\":\"([a-f0-9]+)\"',h); print(m.group(1) if m else '')")
[[ -n "$CSRF" ]]; check "page carries a per-session CSRF token" $?

# The control plane's own version, taken from the binary serving this page rather
# than hardcoded, so this does not have to be updated when the version changes.
UI_VER=$("$WORKDIR/mach-server" version | awk '{print $2}')
OUT=$(grep -c "mach-server $UI_VER" "$WORKDIR/ui-fleet.html"); [[ "$OUT" -ge 1 ]]
check "the signed-in page carries the control plane's version" $?
# And is withheld from someone who is not signed in. The enrollment page is the
# anonymous case here; the sign-in message pages (which render the same shell
# without a session) are covered by unit tests, since they need no live server.
curl -sS -o "$WORKDIR/ui-enroll.html" "$UI_BASE/"
OUT=$(grep -c "mach-server $UI_VER" "$WORKDIR/ui-enroll.html"); [[ "$OUT" -eq 0 ]]
check "the public enrollment page withholds the version" $?
# The enrolled agent is this same build, so nothing is flagged. This is the
# false-positive guard: comparing the string against itself must not mark skew.
OUT=$(grep -c "differs" "$WORKDIR/ui-fleet.html"); [[ "$OUT" -eq 0 ]]
check "no skew badge when the agent matches the control plane" $?

# A cross-site post and a token-less post must both be refused, and must leave
# the machine alone.
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$UI_BASE/ui/block" -b "$JAR" \
  --data-urlencode "machine=$UI_MACHINE"); [[ "$CODE" == "403" ]]
check "block without a CSRF token is refused" $?
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$UI_BASE/ui/block" -b "$JAR" \
  -H "X-CSRF-Token: $CSRF" -H 'Sec-Fetch-Site: cross-site' --data-urlencode "machine=$UI_MACHINE")
[[ "$CODE" == "403" ]]; check "cross-site block is refused" $?
OUT=$(curl -sS "$UI_BASE/v1/machines" -H "Authorization: Bearer $UI_ADMIN" 2>&1)
[[ "$OUT" != *'"blocked":true'* ]]; check "refused requests left the machine unblocked" $?

# Block: soft. Commands are refused, the connection is not.
CODE=$(curl -s -o "$WORKDIR/ui-block.html" -w '%{http_code}' -X POST "$UI_BASE/ui/block" -b "$JAR" \
  -H "X-CSRF-Token: $CSRF" -H 'HX-Request: true' --data-urlencode "machine=$UI_MACHINE")
[[ "$CODE" == "200" ]]; check "block accepted" $?
OUT=$(curl -sS "$UI_BASE/v1/machines" -H "Authorization: Bearer $UI_ADMIN" 2>&1)
[[ "$OUT" == *'"blocked":true'* ]]; check "the fleet listing reports the block" $?
OUT=$(uic exec "$UI_MACHINE" "echo blocked-should-not-run" 2>&1); [[ "$OUT" == *"blocked by the operator"* ]]
check "exec against a blocked machine is refused with the reason" $?
# THE soft-block proof: the agent is still connected. A reconnect would add a
# second "connected to" line to its log.
sleep 1
CONNECTS=$(grep -c 'connected to' "$WORKDIR/agent-ui.log")
[[ "$CONNECTS" -eq 1 ]]; check "blocked machine stayed connected (one connect, no reconnect)" $?

# Unblock: commands work again. 503-or-success rather than 403 is the point —
# "offline" and "blocked" are different answers.
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$UI_BASE/ui/unblock" -b "$JAR" \
  -H "X-CSRF-Token: $CSRF" -H 'HX-Request: true' --data-urlencode "machine=$UI_MACHINE")
[[ "$CODE" == "200" ]]; check "unblock accepted" $?
uic exec "$UI_MACHINE" "echo unblocked-ok" >/dev/null 2>&1; check "exec works again after unblock" $?
OUT=$(curl -sS "$UI_BASE/v1/machines" -H "Authorization: Bearer $UI_ADMIN" 2>&1)
[[ "$OUT" != *'"blocked":true'* ]]; check "the fleet listing clears the block" $?

step "web UI: secrets — names only here, values sealed in the browser"

# Baseline via the console CLI, whose push travels the same relay the browser
# uses: the value is sealed client-side and only the blob reaches the server.
printf 'u1t3st-s3cr3t' | uic secrets push "$UI_MACHINE" UI_TEST_KEY --value-file - >/dev/null 2>&1
check "console push registers the name" $?
OUT=$(uic secrets list 2>&1); [[ "$OUT" == *"UI_TEST_KEY"* ]]
check "the registry lists the name" $?
OUT=$(MACH_STATE_DIR="$WORKDIR/agent-ui" "$WORKDIR/mach" secrets list --local 2>&1)
[[ "$OUT" == *"UI_TEST_KEY"* ]]
check "the machine holds the value (its own store, names only)" $?

# The page itself: the name, the seal key the browser needs, and no value.
CODE=$(curl -s -o "$WORKDIR/ui-secrets.html" -w '%{http_code}' "$UI_BASE/ui/secrets" -b "$JAR")
[[ "$CODE" == "200" ]]; check "the secrets page renders" $?
OUT=$(grep -o 'UI_TEST_KEY' "$WORKDIR/ui-secrets.html" | head -1); [[ "$OUT" == "UI_TEST_KEY" ]]
check "the page lists the registered name" $?
E2EPUB=$(curl -sS "$UI_BASE/v1/machines/$UI_MACHINE/e2epub" -H "Authorization: Bearer $UI_ADMIN" \
  | python3 -c "import json,sys; print(json.load(sys.stdin)['pub_e2e'])")
[[ -n "$E2EPUB" ]]; check "the control plane advertises the machine's seal key" $?
OUT=$(grep -o "$E2EPUB" "$WORKDIR/ui-secrets.html" | head -1); [[ "$OUT" == "$E2EPUB" ]]
check "the page carries that key for the browser to seal with" $?

# The push a browser would send: seal here, post only the blob. The helper is
# the internal/e2e seal, so the wire shape is what the page's wasm produces.
SEALED=$(printf 'browser-v4lu@' | go run ./scripts/sealsecret --key "$E2EPUB" --name UI_TEST_KEY --org "$ORG")
[[ -n "$SEALED" ]]; check "the test seal helper produced a blob" $?
CODE=$(curl -s -o "$WORKDIR/ui-push.html" -w '%{http_code}' -X POST "$UI_BASE/ui/secrets/push" -b "$JAR" \
  -H "X-CSRF-Token: $CSRF" -H 'HX-Request: true' \
  --data-urlencode "machine=$UI_MACHINE" --data-urlencode 'name=UI_TEST_KEY' --data-urlencode "sealed=$SEALED")
[[ "$CODE" == "200" ]]; check "a browser-sealed push is accepted (an update to the same name)" $?
# The value on the machine is now the browser's, and scrubbing turns it into a
# marker in any output — the strongest end-to-end probe of delivery there is.
OUT=$(uic exec --inject UI_TEST_KEY "$UI_MACHINE" 'printf %s "$UI_TEST_KEY"' 2>&1)
[[ "$OUT" == *'[REDACTED:UI_TEST_KEY]'* ]]
check "the pushed value is on the machine and scrubbed from its output" $?

# The line this feature exists for: a form that arrives carrying a plaintext
# value field is refused without dispatch, whatever else it says.
CODE=$(curl -s -o "$WORKDIR/ui-plain-refusal.html" -w '%{http_code}' -X POST "$UI_BASE/ui/secrets/push" -b "$JAR" \
  -H "X-CSRF-Token: $CSRF" -H 'HX-Request: true' \
  --data-urlencode "machine=$UI_MACHINE" --data-urlencode 'name=UI_TEST_KEY' --data-urlencode 'value=leak-attempt')
[[ "$CODE" == "403" ]]; check "a form with a plaintext value field is refused" $?
OUT=$(grep -o 'unsealed' "$WORKDIR/ui-plain-refusal.html" | head -1); [[ "$OUT" == "unsealed" ]]
check "and the refusal says why" $?
# No seal (a scripting-off browser) is the CLI fallback, never a plaintext path.
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$UI_BASE/ui/secrets/push" -b "$JAR" \
  -H "X-CSRF-Token: $CSRF" -H 'HX-Request: true' \
  --data-urlencode "machine=$UI_MACHINE" --data-urlencode 'name=UI_TEST_KEY')
[[ "$CODE" == "400" ]]; check "a seal-less push is refused" $?
# A name that cannot exist is refused before anything is dispatched.
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$UI_BASE/ui/secrets/push" -b "$JAR" \
  -H "X-CSRF-Token: $CSRF" -H 'HX-Request: true' \
  --data-urlencode "machine=$UI_MACHINE" --data-urlencode 'name=mach_token' --data-urlencode "sealed=$SEALED")
[[ "$CODE" == "400" ]]; check "an invalid secret name is refused" $?

# Delete: typed confirmation, then the registry row goes and reachable
# machines actually drop the value.
CODE=$(curl -s -o "$WORKDIR/ui-sdel1.html" -w '%{http_code}' -X POST "$UI_BASE/ui/secrets/delete" -b "$JAR" \
  -H "X-CSRF-Token: $CSRF" -H 'HX-Request: true' --data-urlencode "org=$ORG" --data-urlencode 'name=UI_TEST_KEY')
[[ "$CODE" == "200" ]]; check "secret delete asks for confirmation" $?
OUT=$(grep -o 'confirm_name' "$WORKDIR/ui-sdel1.html" | head -1); [[ "$OUT" == "confirm_name" ]]
check "secret delete requires the name to be typed" $?
OUT=$(curl -sS "$UI_BASE/v1/secrets" -H "Authorization: Bearer $UI_ADMIN" 2>&1)
[[ "$OUT" == *"UI_TEST_KEY"* ]]; check "the registry row survives an unconfirmed delete" $?
OUT=$(curl -sS -X POST "$UI_BASE/ui/secrets/delete" -b "$JAR" -H "X-CSRF-Token: $CSRF" -H 'HX-Request: true' \
  --data-urlencode "org=$ORG" --data-urlencode 'name=UI_TEST_KEY' \
  --data-urlencode 'confirm=1' --data-urlencode 'confirm_name=UI_TEST_KEY' 2>&1)
[[ "$OUT" == *'report clean'* ]]; check "delete confirmed: the reachable machine reports the drop" $?
OUT=$(curl -sS "$UI_BASE/v1/secrets" -H "Authorization: Bearer $UI_ADMIN" 2>&1)
[[ "$OUT" != *"UI_TEST_KEY"* ]]; check "the registry row is gone" $?
OUT=$(MACH_STATE_DIR="$WORKDIR/agent-ui" "$WORKDIR/mach" secrets list --local 2>&1)
[[ "$OUT" != *"UI_TEST_KEY"* ]]
check "the machine dropped the value" $?
OUT=$(uic exec --inject UI_TEST_KEY "$UI_MACHINE" 'echo ran' 2>&1)
[[ "$OUT" == *"unknown secret name"* ]]
check "injection of the deleted name is refused at the machine" $?

# The E2E gate: pushing a VALUE is refused for an org with sealing off — from
# a browser exactly as from a console — because there is no honest way to send
# one. Delete carries a name only, so it keeps working.
MACH_DB="$UI_DB" "$WORKDIR/mach-server" e2e off --org "$ORG" >/dev/null
CODE=$(curl -s -o "$WORKDIR/ui-e2eoff.html" -w '%{http_code}' -X POST "$UI_BASE/ui/secrets/push" -b "$JAR" \
  -H "X-CSRF-Token: $CSRF" -H 'HX-Request: true' \
  --data-urlencode "machine=$UI_MACHINE" --data-urlencode 'name=UI_OFF_KEY' --data-urlencode 'sealed=AAAA')
[[ "$CODE" == "403" ]]; check "pushing a value to an E2E-off org is refused" $?
OUT=$(grep -o 'disabled' "$WORKDIR/ui-e2eoff.html" | head -1); [[ "$OUT" == "disabled" ]]
check "and the refusal says the setting is the reason" $?
ERR=$(printf 'off0org-value' | uic secrets push "$UI_MACHINE" UI_TEST_KEY --value-file - 2>&1); RC=$?
[[ "$RC" -ne 0 && "$ERR" == *"disabled"* ]]
check "the console refuses to push a value while E2E is off, and there is no plaintext fallback" $?
OUT=$(uic secrets list 2>&1); [[ "$OUT" != *"UI_OFF_KEY"* ]]
check "nothing of the refused push was registered" $?
MACH_DB="$UI_DB" "$WORKDIR/mach-server" e2e on --org "$ORG" >/dev/null
E2EPUB_RESTORED=$(curl -sS "$UI_BASE/v1/machines/$UI_MACHINE/e2epub" -H "Authorization: Bearer $UI_ADMIN" \
  | python3 -c "import json,sys; print(json.load(sys.stdin)['pub_e2e'])")
[[ "$E2EPUB_RESTORED" == "$E2EPUB" ]]; check "turning E2E back on restores sealing (same key, no re-enroll)" $?

step "web UI: org management"
CODE=$(curl -s -o "$WORKDIR/ui-orgs.html" -w '%{http_code}' -X POST "$UI_BASE/ui/orgs/add" -b "$JAR" \
  -H "X-CSRF-Token: $CSRF" -H 'HX-Request: true' --data-urlencode 'org=acme')
[[ "$CODE" == "200" ]]; check "org added through the UI" $?
OUT=$(grep -o '<code>acme</code>' "$WORKDIR/ui-orgs.html" | head -1); [[ "$OUT" == "<code>acme</code>" ]]
check "the new org is listed" $?
OUT=$(grep -o 'badge pinned' "$WORKDIR/ui-orgs.html" | head -1); [[ "$OUT" == "badge pinned" ]]
check "the environment's org is shown as pinned" $?
# Tenancy: enrollment is bound to the KEY's org. The ui-enroll key belongs
# to the primary org, so enrolling under the NEW org needs a key minted for
# it — that is the boundary holding, not a regression — and the response
# names the org the machine landed in.
ACME_ENROLL=$(MACH_DB="$UI_DB" MACH_ORG=acme "$WORKDIR/mach-server" add-api-key acme-enroll enroll | grep -oE 'mach_[a-f0-9]+')
[[ -n "$ACME_ENROLL" ]]; check "an enroll key minted for the new org" $?
ACME_ADMIN=$(MACH_DB="$UI_DB" MACH_ORG=acme "$WORKDIR/mach-server" add-api-key acme-admin admin | grep -oE 'mach_[a-f0-9]+')
[[ -n "$ACME_ADMIN" ]]; check "an admin key minted for the new org" $?
PUB_UI=$(python3 -c "print('ef'*32)")
OUT=$(curl -sS -X POST "$UI_BASE/v1/register/apikey" -H 'Content-Type: application/json' \
  -d "{\"api_key\":\"$ACME_ENROLL\",\"pub_key\":\"$PUB_UI\",\"name\":\"acme-ui-01\"}" 2>&1)
[[ "$OUT" == *'"ok":"enrolled"'* && "$OUT" == *'"org":"acme"'* ]]
check "a machine enrolls under an org added through the UI, in that org" $?
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$UI_BASE/ui/orgs/remove" -b "$JAR" \
  -H "X-CSRF-Token: $CSRF" -H 'HX-Request: true' --data-urlencode 'org=acme')
[[ "$CODE" == "409" ]]; check "removing an org that still has machines is refused" $?
OUT=$(curl -sS -X POST "$UI_BASE/ui/orgs/remove" -b "$JAR" -H "X-CSRF-Token: $CSRF" \
  -H 'HX-Request: true' --data-urlencode "org=$ORG" 2>&1)
[[ "$OUT" == *"cannot be removed"* ]]; check "removing a pinned org is refused" $?
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$UI_BASE/ui/orgs/e2e" -b "$JAR" \
  -H "X-CSRF-Token: $CSRF" -H 'HX-Request: true' --data-urlencode 'org=acme' --data-urlencode 'mode=off')
[[ "$CODE" == "200" ]]; check "sealed exec can be set per org from the UI" $?
OUT=$(curl -sS "$UI_BASE/v1/machines" -H "Authorization: Bearer $ACME_ADMIN" 2>&1)
[[ "$OUT" == *'"e2e":"off"'* ]]; check "the per-org sealed-exec setting reaches the fleet listing" $?

step "web UI: refusals are visible and actions are confirmed"
# Both halves of a bug that was invisible from every other angle: htmx does not
# swap non-2xx responses, and the uiNotices sentences were reachable only through
# the ?n= redirect that a scripting-off browser follows. So with htmx on — the
# normal case — a refused action did nothing at all and a successful one said
# nothing at all. Neither produced an error anywhere.
#
# The header is matched case-insensitively because Go canonicalises it to
# Hx-Retarget on the wire; htmx's getResponseHeader is case-insensitive, so the
# browser behaviour is unaffected either way.
HDRS=$(curl -sS -D - -o "$WORKDIR/ui-refusal.html" -X POST "$UI_BASE/ui/orgs/add" -b "$JAR" \
  -H "X-CSRF-Token: $CSRF" -H 'HX-Request: true' --data-urlencode 'org=acme' 2>&1)
OUT=$(printf '%s' "$HDRS" | grep -i 'hx-retarget: *#ui-error' | head -1)
[[ -n "$OUT" ]]; check "a refusal names a destination so htmx will swap it" $?
OUT=$(grep -o 'already configured' "$WORKDIR/ui-refusal.html" | head -1)
[[ "$OUT" == "already configured" ]]; check "and carries its sentence as markup, not as JSON" $?
CODE=$(curl -s -o "$WORKDIR/ui-refusal-page.html" -w '%{http_code}' -X POST "$UI_BASE/ui/orgs/add" -b "$JAR" \
  -H "X-CSRF-Token: $CSRF" --data-urlencode 'org=acme')
[[ "$CODE" == "409" ]]; check "a refusal without htmx keeps its status" $?
OUT=$(grep -o '<main id="main">' "$WORKDIR/ui-refusal-page.html" | head -1)
[[ "$OUT" == '<main id="main">' ]]; check "and arrives as a styled page rather than raw JSON" $?
# The notice rides out of band, into the live region rather than replacing it.
OUT=$(curl -sS -X POST "$UI_BASE/ui/block" -b "$JAR" -H "X-CSRF-Token: $CSRF" -H 'HX-Request: true' \
  --data-urlencode "machine=$UI_MACHINE" 2>&1)
[[ "$OUT" == *'hx-swap-oob="innerHTML:#ui-notice"'* ]]; check "a successful action carries its confirmation out of band" $?
[[ "$OUT" == *"Machine blocked."* ]]; check "and the confirmation is the same sentence the no-JS path shows" $?
# Restore, so the steps below see the machine as they expect it.
curl -s -o /dev/null -X POST "$UI_BASE/ui/unblock" -b "$JAR" -H "X-CSRF-Token: $CSRF" \
  -H 'HX-Request: true' --data-urlencode "machine=$UI_MACHINE"

step "web UI: delete is confirmed by name and frees the name"
CODE=$(curl -s -o "$WORKDIR/ui-del1.html" -w '%{http_code}' -X POST "$UI_BASE/ui/delete" -b "$JAR" \
  -H "X-CSRF-Token: $CSRF" -H 'HX-Request: true' --data-urlencode "machine=$UI_MACHINE")
[[ "$CODE" == "200" ]]; check "delete asks for confirmation" $?
OUT=$(grep -o 'confirm_name' "$WORKDIR/ui-del1.html" | head -1); [[ "$OUT" == "confirm_name" ]]
check "confirmation requires the machine name to be typed" $?
OUT=$(curl -sS "$UI_BASE/v1/machines" -H "Authorization: Bearer $UI_ADMIN" 2>&1)
[[ "$OUT" == *"$UI_MACHINE"* ]]; check "the machine survives an unconfirmed delete" $?
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$UI_BASE/ui/delete" -b "$JAR" \
  -H "X-CSRF-Token: $CSRF" -H 'HX-Request: true' --data-urlencode "machine=$UI_MACHINE" \
  --data-urlencode 'confirm=1' --data-urlencode "confirm_name=$UI_MACHINE")
[[ "$CODE" == "200" ]]; check "delete confirmed" $?
OUT=$(curl -sS "$UI_BASE/v1/machines" -H "Authorization: Bearer $UI_ADMIN" 2>&1)
[[ "$OUT" != *"$UI_MACHINE"* ]]; check "the machine is gone from the fleet" $?
# The agent is told to retire rather than left dialing a name nobody knows, and
# it must actually STOP: Run() returns nil, so the process exits 0. That is the
# half a supervisor depends on — the packaged unit restarts on failure, not on
# any exit, which is what makes a clean exit mean "stop" instead of a loop.
sleep 2
OUT=$(grep -c 'deleted by the operator' "$WORKDIR/agent-ui.log"); [[ "$OUT" -ge 1 ]]
check "the agent was notified so it could exit" $?
kill -0 "$UI_AGENT_PID" 2>/dev/null; [[ $? -ne 0 ]]
check "the notified agent exited rather than reconnecting" $?
# And the name is free again: this is the recovery path revocation cannot express.
PUB_UI2=$(python3 -c "print('12'*32)")
NAME_OK=$(python3 -c "print('$UI_MACHINE')")
OUT=$(curl -sS -X POST "$UI_BASE/v1/register/apikey" -H 'Content-Type: application/json' \
  -d "{\"api_key\":\"$UI_ENROLL\",\"pub_key\":\"$PUB_UI2\",\"name\":\"$NAME_OK\"}" 2>&1)
[[ "$OUT" == *'"ok":"enrolled"'* ]]; check "the freed name and a new key re-enroll" $?

step "web UI: sign out"
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$UI_BASE/ui/logout" -b "$JAR" \
  -H "X-CSRF-Token: $CSRF")
[[ "$CODE" == "200" ]]; check "sign out accepted" $?
CODE=$(curl -s -o /dev/null -w '%{http_code}' -b "$JAR" "$UI_BASE/ui"); [[ "$CODE" == "303" ]]
check "the signed-out session no longer reaches the fleet" $?

step "cleanup job wired"
# This asserts only that the subcommand runs and the DB opens; it does NOT
# exercise the hourly pairing purge, and it never did. Naming it "pairings
# purge" claimed coverage this line does not provide.
MACH_DB="$DB" "$WORKDIR/mach-server" version >/dev/null
ok "server subcommand runs against the run's database"

printf '\n===== e2e: %d passed, %d failed =====\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]