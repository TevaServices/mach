# AGENTS.md — guidance for AI agents (Hermes etc.) working in this repo

This is `mach`: remote CLI access to registered machines, outbound-only
(no inbound firewall holes/port forwards on targets). Two binaries:

- `mach` (cmd/mach) — agent + console. On a fresh target, bare `mach`
  prompts for the control-plane URL, enrolls via QR, then holds the live
  connection — as a **temporary session**, keeping every secret in memory, so
  Ctrl-C ends it and running it again enrolls from scratch (#23).
  A connection survives reboots only through the OS packages (removed, #40 —
  the binary does not self-install; the packages register systemd/launchd,
  and on Windows a real SCM service — `mach service`). On an admin box, bare
  `mach` prints the fleet table. On a target that is already installed, bare
  `mach` refuses rather than starting a second identity.
- `mach-server` (cmd/mach-server) — the control plane; the ONLY publicly
  reachable component. Ships as a Docker container. Also serves admin
  commands: `add-api-key`, `revoke-machine`, `delete-machine`, `e2e`,
  `attest`, `verify-attestation`, `version`. (Push-update was removed: agent
  binaries are updated through the distribution points — apt/rpm/apk,
  winget/MSI, brew — not by the control plane.)

## Ground rules

- **Do not modify** `internal/server/*`, `internal/agent/run.go`,
  `internal/agent/ephemeral.go`, `internal/store/*`, `internal/console/*`,
  `internal/policy/*`, `internal/oidcauth/*`, or `internal/release/*` without running
  `go test ./...` AND `scripts/e2e.sh`.
  These files implement the security properties listed below; a change that
  breaks a test is a regression.
- **Never weaken a security control to make a test pass.** If a test fails
  because a control rejects something, fix the caller or update the test's
  intent — not the control. The full control list and threat model:
  see `SECURITY-NOTES.md` section below.
- Keep `internal/` packages import-clean: `protocol` must stay dependency
  light (stdlib + gorilla/websocket only); it is the wire contract.
- All commands cross the wire as JSON envelopes (`internal/protocol`).
  Adding a frame type: protocol → server pump → agent loop, plus a unit
  test for the payload struct.
- `internal/policy` is shared by the agent and the control plane: one grammar,
  two enforcement points. Change it once and both sides change together —
  never fork the matching rules.
- **One version string.** `internal/version.Version` is the only software
  version in the tree. Builds stamp it with
  `-ldflags "-X github.com/TevaServices/mach/internal/version.Version=…"`, and an
  unset version means **no** `-X` rather than an empty one — an empty stamp
  makes every binary report nothing and every agent look skewed. Do not add a
  per-package version constant, and do not conflate it with
  `agent.fleetPolicy.Version` / `server.execPolicy.Version` (ruleset
  fingerprints) or `e2e.sealedVersion` (a message-format version): those answer
  "do these two agree on the wire", never "what was this built as". It must stay
  genuinely **read** by all four binaries — `-X` silently does nothing to an
  unreachable symbol, and silently nothing if the symbol path is misspelled, so
  `scripts/e2e.sh` asserts a stamp actually took.

- **Every commit carries a DCO `Signed-off-by:` trailer** matching its
  author or committer — one flag, `git commit -s`. CI's `dco` job rejects
  each commit that lacks the trailer, independently of lint/test/e2e, and
  it is the one gate a local `mise run` never exercises, so a green suite
  is not evidence of it. The full contract, and how to fix commits that
  were already made: `CONTRIBUTING.md → Sign your work (DCO)`. Read that
  section before your first commit, not after a red check.

## Security invariants (do not regress)

1. Agents are **outbound-only**: never add an inbound listener to the agent.
2. **Hello is challenge-bound**: the agent signs `name|challenge` where the
   challenge is per-connection (`ReqID` of the server's hello frame).
   It is also the point at which the machine name is resolved, and that ordering
   is a control: `/v1/agent/ws` upgrades, sends the same challenge, and verifies
   the hello *before* it looks the name up, so an unauthenticated caller gets one
   answer — a challenge, then silence — whatever name it tries. Resolving the
   name first made the endpoint an enumeration oracle (a known name got a
   challenge, an unknown one got silence, a revoked one got a frame). A revoked
   machine still learns it is revoked, as a `hello_result` carrying the error
   string, because it can only get there by proving it holds the machine's key.
   Failed dials are counted per source; successful ones are not.
3. **Server key pinning**: agents store `server_key` at enrollment and
   verify attestation envelopes against it; there is no update-push channel
   to protect anymore (updates go through the distribution points).
4. **Challenge codes** are 12 chars (Crockford-ish alphabet, ~60 bits) and
   are printed ONLY on the agent console; the pair page never displays them
   and users type them blind. 5 wrong attempts expire the pairing.
   **They are also never in the QR or in the pair URL.** The QR now carries the
   org and a suggested machine name (invariant 5), and adding the code to that
   list would be the end of the property the code exists for: a photograph of
   the QR would grant any name in any org for the life of the pairing. The code
   stays on the machine's own screen, read by a person standing at it, and it
   gates **every** action on the pair page — deny as well as approve — because a
   token holder who cannot read the console must not be able to stop an
   enrollment either. The machine then completes the pairing by **signing the
   pairing token with the key it is enrolling** (`protocol.ClaimMessage`), so the
   claim is a statement by the machine and not by whoever holds the token. What a token holder can still do (read the machine's
   self-reported details, and burn the pairing by exhausting its attempts) is
   documented in SECURITY-NOTES.md rather than claimed away.
5. **Names are org-prefixed** (`<org>-<machine>`, validated by
   `store.ValidOrgName`); taken names error and require a new name. The pair
   page may **pre-fill** the org and a machine name from the QR — a
   `/pair/<token>` link carrying `org` and `name` parameters — but those are
   only defaults in editable fields.
   The name is agent-reported (the hostname), so it is shown under a line saying
   so, and whatever is submitted is validated by `store.ValidOrgName` and the
   enrollment policy exactly as before. What must never happen is a name being
   *used* because the agent suggested it: no pre-selected, non-editable or
   auto-submitted value, and nothing server-side may treat a suggestion as
   anything but untrusted input. The page asks `store.ValidMachinePart` — the
   store's own rule — whether to show one, rather than growing a second rule
   that could disagree with the one that decides.
6. **API keys are server-generated** 192-bit secrets, shown once, stored
   as stretched salted hashes. Scopes: `enroll`, `readonly`, `exec:*`,
   `exec:m1|m2`. Enrollment endpoints require the `enroll` scope; exec
   requires the per-machine allowlist match.
7. **Output is data, never input.** Nothing in the agent may read a command's
   output back to decide anything, and nothing in the console may parse a
   control fact out of text: control facts live in typed fields (`exit_code`,
   `type`) and output travels base64-framed inside a typed chunk. A command
   that prints a protocol frame, a `mach:` line or a fake prompt must change
   nothing. See `client_test.go TestOutputCannotForgeControlFacts`.
8. **Streaming is plaintext, and it is not one-directional.** `mach console`
   relays over a dedicated WebSocket (`/v1/console/stream`) and carries
   `stream_stdin` and `stream_kill` alongside `stream_out`. Two things follow,
   both deliberate: the text-matching policy judges the command the console
   asked for, not the bytes later typed into it (there is no honest way to match
   a stream against a block list), and because the relay *can* read the command
   it is the one path where the fleet-wide policy is enforced server-side.
   Stdin reaches a machine only through a command an operator already started.

   **`stream_kill` stops the command, and it is what Ctrl-C sends.** Closing the
   command's stdin was the whole of it, which does nothing to a program that is
   not reading it — `sleep`, a wedged build, a hung client — while the console
   says "Ctrl-C kills the remote session". It closes stdin *and* signals the
   process group, reports "killed" with exit 130 (not "timed out": the two share
   a cancelled context and the operator should not be told the machine decided),
   and is idempotent — a second frame for one session used to panic the agent,
   which nothing recovers. Stdin is written by the session's own goroutine, never
   on the frame loop, because a write to a full pipe blocks and that loop
   dispatches every other frame too. One session carries one command: the agent
   tags output and the terminal record with the session id, so a second
   `exec_stream` before the first ends is refused rather than allowed to
   overwrite the audit row's identity. And on the console side, SIGINT is the
   operator asking to kill the remote command while SIGTERM is somebody stopping
   *this process* — the interrupt guard stands down only for the first.
9. **Output caps are per path, and there are TWO of them on the one-shot path**
   — different numbers, on purpose. `protocol.MaxOutputBytes` (8 MiB) bounds what
   the *agent* carries back per stream, truncated with a visible marker;
   `protocol.MaxExecReplyBytes` (16 × that) bounds the *encoded reply* a client
   reads. They must not be equal: a reply is bigger than the result it carries
   (JSON escaping, the exact-bytes form at 4/3×, two streams, and the sealed
   envelope's base64 twice more at 16/9×), so an equal cap makes the agent's
   truncation marker unreachable — the result arrives as an error instead. A
   streamed session is uncapped and the relay drops frames rather than stalling
   an agent whose console has stopped reading. Audit snippets are redacted
   (`RedactScrubs`).

   Related, and the reason the bytes have to be carried exactly:
   `protocol.ExecResult.Stdout/Stderr` are JSON strings, and a JSON string must
   be valid UTF-8, so Go's encoder replaces every invalid byte with U+FFFD. The
   exact bytes travel in `StdoutB64`/`StderrB64` whenever the text form would be
   lossy, and only then. Use `SetOutput`/`Output`; do not read the text fields on
   a path that is meant to be byte-exact.
10. **Revocation is a forced re-enrollment, and its door is narrow.** A revoked
    machine self-retires, its name and key stay reserved, and it comes back only
    by enrolling again — which needs an enroll key or a phone approval, so it is
    still operator-gated. A **TEMPORARY** enrollment may also be taken over (see
    #23), and nothing else may: the guard is the WHERE clause in `store.reenroll`
    (`revoked=1 OR temporary=1`) rather than a caller's check, because the
    counterweight is what matters most here — an ACTIVELY enrolled, PERMANENT
    machine is never displaced, not its name and not its key. That is what stops
    a typo, or a hostile enrollee, taking over a working agent. A takeover clears
    `revoked`, sets `temporary` from the *new* enrollment (so a permanent
    enrollment makes the record permanent), and leaves `blocked` alone (#19).
11. `X-Forwarded-For` is honored ONLY when `MACH_TRUST_PROXY=1`.
12. **Two command policies, both enforced on every path**: the agent's own
    (`MACH_POLICY`/`policy.txt`, which no upstream can override) and the
    control plane's fleet-wide one (`MACH_EXEC_POLICY`/`_FILE`, checked after
    authorization and before dispatch — including on `exec_stream`, so typing a
    blocked command into the console is refused exactly like passing it to
    `exec`).
    **The fleet rules are also mirrored onto every machine** (`protocol.PolicyUpdate`,
    pushed at connect and on every change, acknowledged with the version held)
    and evaluated at the same point as the local guardrail. That is what makes
    the block list apply to a *sealed* command: the control plane cannot read one,
    so the text-matching rule has to run where the plaintext is. Both layers are
    evaluated and a refusal from either stands — the mirror can never loosen the
    machine's own rules, and an empty ruleset is an instruction to stop, not a
    licence. Change the rules in one place (`execPolicy.Replace`,
    `reloadFile`) and the broadcast is what makes them current everywhere;
    neither is a sandbox — keep `SECURITY-NOTES.md` honest about that rather
    than overselling it.

    The machine's own file is read **at startup, before the privilege drop** —
    a root install must read a root-owned `policy.txt` as root, or the drop turns
    it into an empty ruleset with nothing said — and an unreadable file that
    *exists* is an error that refuses every command. A line the grammar cannot
    use is reported rather than dropped. Do not make either of those lazy again.

    **The control plane's own check is skipped for a sealed request, and that is
    the same rule rather than an exception to it.** There is no text to match, and
    running the grammar against the empty command left behind is not a stricter
    check but a wrong one: under `allowonly` an empty command fails closed, so
    every sealed command was refused and a console obeying the 403 fell back to
    plaintext with a command it had been told to keep sealed. The rules reach the
    machine through the mirror, which is the only place the plaintext exists.
    Related, in `internal/policy`: an allow rule matches a prefix, and a prefix
    stops describing what will run once the shell can start a second command
    inside it — so `allowonly` refuses command substitution (`$(...)`, backticks,
    process substitution) instead of authorizing it by accident. argv mode is
    unaffected: nothing re-parses an argument vector, so a literal `$(date)` is
    its own text. An allowlist also splits on newlines **before** normalization
    (a collapsed separator was invisible to it), and a deny rule is matched
    against a small set of renderings — the text as written, each `${…}` rendered
    empty and as a space, brace groups as the words they expand to, ANSI-C
    quoting decoded — because the text as written is always one of them, so a
    rendering can only add a refusal. A **glob** is deliberately not seen through;
    see the package comment. And a machine name in an exec allowlist is matched *exactly*:
    the store, the lookups and the dispatch path are all case-sensitive, so
    folding case here would let a key scoped to `web` reach `Web`.
13. **Release attestations**: `mach-server attest` signs an in-toto statement
    with the identity key agents pin; `verify-attestation` checks it against
    the key AND the binary's digest before anything ships to a release, and
    refuses a modified-tree build. Signature verification always precedes
    parsing the payload. (They are provenance/audit records: agents do not
    receive or check them — there is no pushed-update path to protect;
    distribution points carry updates and their own package signatures.)
14. **E2E is a server-side setting, per org, and the client obeys it.** Stored
    in the database (`e2e`, `e2e:<org>`), overridden by `MACH_E2E` for every
    org. With it off, sealed exec is refused before dispatch (403, audited, with
    the reason in the response) and `/e2epub` advertises no key, so an obeying
    console never seals. Consoles read the signal (`/e2epub`, the per-machine
    field in the fleet listing) and either seal, or — when the operator passed
    `--e2e` and sealing is unavailable — exit with a message. Nothing on the
    agent changes either way: it keeps its key, so turning the setting back on
    restores sealing with no re-enrollment. Do not reintroduce a "refuse sealed
    while a policy is configured" rule: the flag is the single decision point,
    and a sealed command is exactly what an operator chose when they left it on.
15. **The console pins each machine's E2E key on first use** (`console/pins.go`,
    `<state dir>/e2e_pins.json`, 0600), because the key comes from the control
    plane and the control plane is what the seal defends against. A changed key
    refuses to seal in every mode, naming both fingerprints and `mach trust`;
    `mach trust <machine>` is the only thing that accepts one, and
    `--forget` is the only way to turn the protection off. Do not add a silent
    fallback from a pin mismatch to plaintext, and do not make a corrupt pin file
    read as "no pins" — both turn the control off exactly when it matters.
16. **Every dispatched command is audited, streamed ones included.** The relay
    writes a row when the agent reports the exit status — command, source, exit
    code, head of the output — and a `-1` row if the stream ends without one
    (the command's fate on the machine is unknown, so the row says so). A
    refusal is audited as `126` with the rule that refused it, on both paths.
17. **`readonly` cannot stream.** `/v1/console/stream` is command execution; a
    key that can only watch must not reach it, or the scope is decorative.
18. **The web UI is off unless it is fully configured, and never served without
    OIDC.** With no `MACH_OIDC_*` the `/ui` routes are not registered at all —
    not a UI that refuses, no surface to probe. A *partial* configuration is a
    startup failure naming the missing variable. The UI is not a second
    authorization system: any identity the issuer verifies may act, so **that
    issuer's own registration policy is the entire authorization model** unless
    `MACH_OIDC_ALLOWED_DOMAINS` is set. Do not add a UI route outside that gate.
19. **Block is soft, and it is not containment.** A blocked machine stays
    connected and keeps answering keepalives; the control plane sends it no
    commands. Every server→agent *command* path must go through
    `dispatchRefusal` — exec, and the streaming relay's `exec_stream` **and**
    `stream_stdin`/`stream_kill`, since refusing only the first leaves a session
    that can still feed or kill a running command. The policy mirror is
    deliberately **not** gated: it is configuration, and a blocked machine that
    missed a rule change would enforce stale rules against sealed commands the
    moment it was unblocked. Blocking ends live console sessions; it does not
    cancel the command already running on the machine.
20. **Revoke and delete are different, and delete does not reserve the name.**
    Revoke is the sticky tombstone (#10): the row stays, so the name and key stay
    reserved. Delete removes the row and the key, frees the name, and tells a
    connected agent to retire. Delete is the recovery path for a re-imaged box —
    exactly what revocation cannot express — so it is the sharper tool and needs
    the stronger confirmation. Neither writes the other's field.
21. **Enrollment resolves any configured org, not just the primary one.** Orgs
    live in the database (`orgs` table) as well as the environment; `MACH_ORG`
    and `MACH_ORGS` are a pin the UI cannot remove, and an org with machines
    cannot be removed at all. The naming invariant is unchanged
    (`<org>-<machine>` for a *configured* org), but an `enroll`-scoped key can
    now register under any of them.
22. **The agent exits 0 to mean stop.** The installed services restart on
    failure (`Restart=on-failure`, launchd `SuccessfulExit=false`, the Windows
    service's SCM failure actions), so a clean exit is how a retirement —
    revoked or deleted — actually takes effect. Never change those to restart
    unconditionally: it turns a deliberate retirement into a restart loop.
    An unenrolled Windows service waits for enrollment instead of exiting
    (a restarted one would fail its own MSI's start) — see service_windows.go.
23. **Plain `mach` on a target is a TEMPORARY session** (`agent/ephemeral.go`).
    It enrolls and holds the live connection with every secret in memory — no
    identity key, no E2E key, no config on disk — so Ctrl-C is a real shutdown
    and running it again enrolls from scratch. It must never read, write or
    delete the persistent state: an installed host's enrollment is what its
    service runs on, so bare `mach` there refuses rather than starting a second
    identity that would compete for the same console. `registerQRCore` and
    `registerAPIKeyCore` stay free of persistence — that split (load identity
    and keys → core → save) is the only thing keeping the temporary path
    incapable of writing, so do not "simplify" it back.

    Two halves, and both are needed. The enrollment is **recorded as temporary**
    on the control plane (a field on the claim/register request), and the session
    **retires itself on exit** (a `retire` frame on its authenticated
    connection). The retirement is the tidy path; the marking is the one that
    always works — a session killed outright, or cut off before it can say
    anything, leaves a temporary record whose name the next run takes over with
    no operator action. A permanent enrollment clears the marking.

    `retire` is accepted from a temporary machine **only**: a permanent agent
    must not be able to retire a machine the operator expects to stay. The frame
    carries no name — the handler uses the connection's own — so an agent can
    retire itself and nothing else. Say what happened on the way out from the
    goroutine that returns from `RunEphemeral`, never from the signal handler:
    the handler's print raced the exit, and lost.

    A standalone downloaded binary must never turn itself into a permanent
    client: `mach register` and `mach run` require the installers'
    `<state dir>/.installed` marker (packages' postinstall scripts, the
    Homebrew formula, the Windows service on start, the agent image's
    entrypoint). Bare `mach` stays the temporary session. Do not add a flag
    or env var that lets a standalone binary bypass this gate. A downloaded
    copy also refuses to run at all when another `mach` is found on PATH or in
    a package install location, so it cannot compete with the installed client.

    A temporary session also **traces every command it is asked to run**
    (`(*sessionCtl).announce`, called from `handleExec`/`handleSealedExec`/
    `handleStream`). It is the gate *and* the reason: this mode is watched at a
    terminal, so "what is being done to this box" belongs on that terminal, while
    an installed agent's journal is not the place for a line per command — so
    `ctl` is nil there and the trace is silent. The text is `%q`-quoted because it
    arrives from the control plane and must not be able to forge a console line;
    it is a trace, and nothing reads it back (invariant 7).

24. **The org is the tenant boundary, and every principal carries it.**
    Machines, API keys, audit rows, command approvals and pairings store the
    org they belong to (migration `0004_tenancy`), written at enrollment or
    approval time — never re-derived from the name's prefix against a mutable
    org list. An API key is bound to one org: its scopes resolve inside it,
    enrollment through it lands in it, and another org's machine is an
    unknown machine to it (the same answer an absent name gets, so the
    boundary cannot be probed). A tenant key addresses machines by local
    name, composed with its own org (`canonicalMachineName`) — two orgs may
    each own a machine called `web-1`, and neither ever sees the other.
    Machine names stay globally unique canonical `<org>-<name>` strings: the
    reenroll-takeover guard (invariant 10) and every dispatch path key on
    them unchanged.
25. **UI authorization is membership, layered on the issuer gate.** A
    signed-in identity's powers come from `ui_members` rows resolved at
    sign-in (superadmin / admin / operator / viewer); no rows means a
    powerless sign-in. Org pages, machine actions and approval decisions are
    gated on the session's own memberships, and org add/remove is
    superadmin-only. The CLI remains the unauthenticated host-shell
    bootstrap (`add-org`, `add-member`) because the UI cannot create its own
    authority. Enrollment pages are behind a session when the UI exists —
    the machine's org is assigned from the approver's memberships, and the
    challenge code still gates approve and deny on top — while a deployment
    with no OIDC keeps the legacy pair page (no sessions exist to demand;
    the host is the authority that minted its orgs).
26. **Secret names travel; values never do.** A secret's value lives only in
    the target machine's own store (`<state>/secrets.json`, 0600); the
    control plane holds a names-only registry (no value column to leak) and
    relays pushes as opaque sealed blobs — refused outright when the org's
    E2E is off, because that path is the one place a value crosses the wire.
    Injection is names-only on the wire, resolved by the machine at exec
    time, fail-closed on an unknown name (126-class, never an empty env),
    and judged at the machine for sealed commands — the same
    server-cannot-read-it split as the fleet policy. The agent scrubs the
    union of all locally stored values from every outgoing byte; that
    scrubbing is best-effort and documented as such, and an unreadable
    secrets store refuses commands rather than shipping unscrubbed output.

    The web UI's add/update rides the same rule by sealing in the browser:
    the page's wasm (`cmd/_uiseal`, internal/e2e compiled for js/wasm) seals
    the value to the machine's advertised key and its handler accepts only
    the sealed blob — a form that arrives with a plaintext value field is
    refused outright, so the UI cannot become a plaintext entry point however
    it is driven, and its push shares `relaySealedSecretPush` with the
    console path rather than restating the guards. The browser pins the
    machine's key the way the console does (localStorage, per machine) per
    SECURITY-NOTES. The wire-format note below — exactly one seal
    implementation — is why the wasm is a build of internal/e2e rather than
    a hand-written JS copy.
27. **The MCP endpoint is an adapter, never a second implementation.**
    `/v2/mcp` (Streamable HTTP, bearer keys only in this cut) runs its six
    tools (`machines_list`, `secrets_list`, `exec`, `exec_start`,
    `exec_status`, `exec_cancel`) by invoking the real console-API handlers
    in-process through a response recorder, so every check a console request
    meets — org boundary, scope, per-org E2E, both policy layers, the approval
    gate, audit — is met identically, by construction.
    `exec_start`/`exec_status`/`exec_cancel` are `exec` in a goroutine plus an
    in-memory result registry (`internal/server/mcpjobs.go`): the job carries
    the pipeline's own answer, never a re-rendering of it, and adds no
    authorization. Adding a check to `handleExec` must never require adding it
    to MCP. Exec results are typed (`structuredContent`: `exit_code`,
    `stdout`, `stderr`, plus the exact-bytes forms when a stream is not valid
    UTF-8) rather than only text, so a caller never parses output for a
    control fact.

    **Cancellation is two halves and both are load-bearing.** `exec_cancel`
    sends `protocol.ExecCancel`, routed by the exec's own ReqID, and the agent
    stops that command's process group and reports 130 (Ctrl-C), not a
    timeout. The sender is installed only *after* the exec frame is written: a
    cancel for an id the agent has not seen would be ignored, and the caller
    would believe a command was stopping while it ran to completion. When an
    agent's connection ends — drop, control-plane restart, revocation — the
    agent cancels every one-shot command on it (`internal/agent/execcancel.go`;
    their output has nowhere to go), and the control plane fails the waiting
    callers at that same event (`failPendingFor`) instead of holding them to
    the command's timeout. The caller is told the fate is unknown, because the
    control plane cannot observe the machine's kill. Cancellation is
    best-effort: an agent older than the frame ignores it, so the timeout
    remains the bound.

## Environment variables (control plane)

| Var | Purpose |
|---|---|
| `MACH_DB` | SQLite path (default `/data/mach.db`) **or** a Postgres DSN (`postgres://…`) |
| `MACH_LISTEN` | listen addr (default `:8080`; compose binds loopback) |
| `MACH_PUBLIC_URL` | public base URL (required to serve): the OIDC redirect it defaults from, the `Secure` cookie decision, and the http-issuer carve-out. **Not** the QR's host — that is built client-side from the server URL the enrolling agent was handed (`internal/agent/register.go`) |
| `MACH_ORG` | primary org prefix (default `mach`) |
| `MACH_ORGS` | extra org prefixes (comma-separated): the pair-page dropdown, and what resolves a machine's org for per-org settings (E2E) |
| `MACH_TRUST_PROXY` | `1` = honor X-Forwarded-For (only behind your TLS proxy) |
| `MACH_SERVER_KEY` | control-plane identity key path (default `<MACH_DB>.key`) |
| `MACH_E2E` | `on`/`off`: overrides the stored E2E setting for **every** org (validated at startup; an unusable value is fatal) |
| `MACH_OIDC_ISSUER`, `MACH_OIDC_CLIENT_ID`, `MACH_OIDC_CLIENT_SECRET` | enable the browser UI; **all three or none** (a partial set is fatal). Issuer must be https unless `MACH_PUBLIC_URL` is http |
| `MACH_OIDC_REDIRECT_URL` | default `MACH_PUBLIC_URL + /ui/callback`; required if the public URL has a path prefix |
| `MACH_OIDC_SCOPES` | default `openid,email,profile` |
| `MACH_OIDC_ALLOWED_DOMAINS` | comma-separated email domains; **empty means any identity the issuer verifies may act**. The UI logs this at startup when it is unset |

| `MACH_EXEC_POLICY` | fleet-wide block list, inline (`deny:`/`allowonly`/`allow:`) |
| `MACH_EXEC_POLICY_FILE` | fleet-wide block list from a file, re-read on mtime change every 15s; unreadable at startup is fatal |

Agent side: `MACH_SERVER`, `MACH_ORG`, `MACH_STATE_DIR`, `MACH_POLICY`,
`MACH_USER`, `MACH_KEEP_PRIVILEGES` (`MACH_USER`/drop are `mach run`-time, not
service-creation time — the packaged units set User=/RunAs themselves).

`MACH_VERSION` is **not** a runtime variable and is deliberately absent from the
table above: no process reads a version from the environment, because a version
an env var could change is one no bug report and no attestation can pin. It is a
**build-time** knob only — `MACH_VERSION=0.3.0 mise run build|build-all|attest`,
the Dockerfile's `MACH_VERSION` build arg (which the compose file and the release
workflow both pass), and the tag the release workflow derives. A plain build
reports `devel`.

`MACH_TEST_POSTGRES` (test-only): a Postgres DSN. It switches `internal/store`'s
Postgres tests on (the end-to-end one and the concurrency set) and switches
`scripts/e2e.sh` to run its whole suite against Postgres instead of SQLite.
Without it everything Postgres skips, so that path is otherwise only covered at
the SQL-translation level — see the working note at the end of this file for how
to run it, and for why the driver difference matters.

## Testing

- `mise run test` — unit tests (`-race -cover`). Store (both drivers, SQL
  translation, the soft block, org CRUD, single-delivery update pop, the
  database file's mode, the challenge code's uniform mapping), server (scopes,
  orgs, normalizeCode, pair page — including that a wrong code tells a caller
  nothing about the fleet and cannot deny a pairing — fleet-wide policy, the
  streaming relay and its per-key session bound, the per-org E2E flag and its
  control signal, the fleet-rules mirror and its propagation, the block and
  revocation gates on both dispatch paths, scope refusals in the audit trail,
  the web UI's fail-closed routing and CSRF layers, that the agent socket
  answers an unauthenticated caller identically for every name), agent (policy —
  including fleet rules binding a sealed command, and the local file's load
  ordering and fail-closed read — shells, streaming writers, confinement, the
  supervisor directives, that no key file is replaced over one that exists),
  console (output-is-data, lost-stream, an unreadable exit record, obeying the
  E2E signal, key pinning and trust, terminal-escape filtering, that no request
  can be replayed by the transport), policy, protocol, oidcauth (a fake issuer,
  one broken check per test), release and in-toto all have coverage; keep it
  that way for touched code.
- `mise run lint` — the browser-seal artifact gate (`wasm:ensure` — the wasm
  is a gitignored build artifact that every Go-compiling task ensures exists,
  rebuilt only when its inputs' hash changes, so a lint never pays for a
  rebuild its files did not cause), the gofmt check (`mise run fmt-check`,
  read-only) and `go vet`; `mise run fmt`
  writes the formatting.
- `mise run local:up` / `local:down` / `local:status` / `local:logs` — a real
  control plane and this host enrolled as its agent, both under `data/local/`
  (`scripts/localdev.sh`; `mise run dev` is the same server in the foreground).
  Use it when the thing you are changing is easiest to judge by driving it:
  `mise run local:mach -- exec <machine> 'uname -a'`, or source
  `data/local/env.sh` and use `bin/mach` directly. It is isolated on purpose —
  its own state dirs on both sides, so it never touches `~/.mach`, and it
  registers no OS service. Anything the server reads from the environment
  (`MACH_EXEC_POLICY`, `MACH_E2E`) can be prefixed onto `local:up` to exercise
  it; the playground pins none of those. It does pin one set of variables, the
  `MACH_OIDC_*` block, so the UI is on — see the bullet below.
- `mise run local:server` / `local:enroll` / `local:temp` / `local:reset` — the
  same playground
  split into pieces, for testing enrollment itself. `local:server` starts the
  control plane and stops there: no keys minted, nothing enrolled, so the pair
  page is the only way in. `local:enroll` runs the QR and challenge-code flow in
  the foreground. `local:temp` runs a **temporary** session the same way — bare
  `mach` against the playground, identity in memory, pairing over the same QR +
  challenge-code page, retiring the enrollment on exit — into its own state dir
  (`data/local/temp-agent`), so it never collides with an enrollment from
  `local:up`. **One variable decides the host — `MACH_LOCAL_HOST`** (default
  `auto`: the IPv4 of the default-route interface), and `LISTEN` and
  `MACH_PUBLIC_URL` are derived from it in one place so they cannot disagree.
  This is one knob rather than two because the QR's URL is built by the
  **client** from the server URL it was given, not by the control plane from
  `MACH_PUBLIC_URL` — so whichever invocation runs `mach register` decides what
  the phone is told. `local:server` and `local:enroll` are separate processes,
  so the resolved host is recorded in `data/local/host` and reused: `local:enroll`
  with no environment at all uses the address the running control plane was
  started with, and asking for a different one is an error naming `local:down`
  rather than a second, disagreeing bind. Set it on the command that *starts*
  the server; `MACH_LOCAL_HOST=127.0.0.1` is the lock-down. `local:reset` stops
  everything and deletes `data/local/` for a fresh install — it refuses any path
  that is not the playground, both by canonical containment and by a
  `.playground` marker, because `MACH_LOCAL_DIR` is caller-controlled and the
  next step is `rm -rf`.

  The playground binds **all interfaces by default**, and that is worth stating
  as a security fact rather than an ergonomic one: the pair page is reachable
  from the LAN, gated on the challenge code (which is what the QR token alone
  does not give you: it gates approve *and* deny),
  and `local:enroll` is a foreground flow a person watches. Use
  `MACH_LOCAL_HOST=127.0.0.1` on an untrusted network, or when the point of the
  run is not the phone.

- **The playground's web UI is enabled by real OIDC configuration, not a bypassed
  gate.** `scripts/localdev.sh` starts `scripts/fakeidp` on loopback and sets all
  three `MACH_OIDC_*` variables, so `loadUIConfig` is *fully* configured and
  invariant 18's partial-config error does not apply — a production control plane
  with none of them still serves no `/ui` route. The provider is bound to loopback
  deliberately: it authenticates nobody, so widening it to the network would let
  anyone who can reach the port sign in and manage the fleet. That loopback bind
  is also what makes the LAN-reachable UI safe, and the reason is worth keeping
  rather than re-deriving: a remote browser's `/ui/login` redirect goes to
  `http://127.0.0.1:8190`, which for that browser is *its own* machine, and
  `/ui/callback` exchanges against **this** control plane's configured issuer,
  which only mints for a code its own `/authorize` issued. A code obtained from
  some other machine's provider is `invalid_grant`. So the UI answers on the LAN,
  but only a browser on this host can complete a sign-in.
- `mise run e2e` — full end-to-end (builds binaries, spins up the control
  plane on 127.0.0.1:8099 with a fleet-wide policy installed, enrolls via API
  key + QR, exercises exec in both modes, the console relay, output-is-data,
  both policy layers on both paths, sealed-exec refusal, key scoping, lockout,
  revocation, and an attested update push). It also flips the E2E setting for
  one org at runtime and checks the sealed path end to end (the audit row
  becomes a placeholder because the control plane cannot read what it relayed),
  which is the live proof of the per-org control signal. It also proves the
  fleet block list applies to SEALED commands (the rules reach the machine and
  refuse them there) and that a rule added to the policy file on disk reaches a
  machine that is already connected. Pinning is covered too: the first sealed
  command reports the pin, a pin that no longer matches what the control plane
  advertises refuses to seal, and `mach trust` is the only thing that accepts it.
  It also stands up a **second** control plane with OIDC enabled plus
  `scripts/fakeidp` (a stdlib-only loopback identity provider), signs in through
  the real browser flow with a cookie jar, and drives block / unblock / the
  orgs / the typed-name delete / sign-out from the UI. It also revives a revoked
  machine by re-enrolling it and checks that an active one cannot be taken over,
  and drives the temporary session's whole lifecycle: bare `mach` enrolling over
  the real pair page, being recorded temporary, retiring itself on SIGTERM, and
  the next run taking that name back over with no operator action.
  It also kills a streamed command with Ctrl-C and checks the machine stopped it
  (exit 130 in the audit row, not "fate unknown"), runs the fleet block list in
  `allowonly` mode against sealed commands (the rules judge a sealed command on
  the machine, so an allow-list must not refuse every one of them for having no
  text at the control plane), and checks that a quoted secret in a command is
  redacted out of the audit row. It exercises the command-approval flow end to
  end: a fleet-refused command is held as a pending approval (retries join the
  same row), an operator grants it through the admin API, the approved command
  runs once (the mirror on the machine stands down for exactly that dispatch,
  never for the machine's own rules), and the spent grant stays in the record.
  It also drives the secrets page in the web UI: a console push as the
  baseline, the push a browser's wasm would produce (sealed by the
  `scripts/sealsecret` helper against the machine's advertised key) landing
  on the machine with the value scrubbed out of an injected exec's output,
  the plaintext-value and seal-less refusals, the typed-name delete fanning
  out to the machine (the value actually leaves the box) with injection of
  the deleted name refusing afterwards, and the E2E-off org refusing every
  push — from the console API and the browser surface alike — while the
  names-only delete keeps working.
  It also drives the MCP adapter over HTTP: a typed exec result (exit code,
  stdout and stderr in separate fields, and a non-zero exit flagged as a tool
  error) and a fire-and-poll job that reads as running in exec_start and
  exec_status and then reaches finished with the command's exit code and
  output, plus an unknown job id refused as typed data. It cancels a running
  job through exec_cancel and watches it end as 130 (Ctrl-C), not a timeout,
  then kills the second machine's agent mid-job and checks that the caller is
  told the connection dropped within seconds instead of waiting out the
  command.
  Green = 265 checks.
- **The service-registration properties live in the shipped packaging
  artifacts** (`cmd/mach/packaging_test.go`), not in agent code: since the
  packages took over service registration (#44 removed `mach install`), the
  assertions the old `internal/agent/install_test.go` carried on the
  *generated* unit pin the *shipped* files — `machd.service`'s
  `Restart=on-failure` (invariant 22: exit 0 means stop), the OpenRC
  script's no-unconditional-respawn, the brew template's
  `keep_alive successful_exit: false`, enable-never-start in the deb/rpm/apk
  maintainer scripts, the attest hook's WARNING refusal, and the mach.wxs
  service pins (auto-start, restart-on-failure-only, service removed on
  uninstall, and NO task-scheduler authoring left — the exact classes three
  burned tags died on, #54). A packaging change that silently changes
  supervision semantics turns these red.
  `mise run pack` runs goreleaser check + a snapshot build locally (no
  attest without a release key; the release pipeline enforces it).
- Timing-sensitive e2e checks (streaming) use a real sleep and a real
  background process; if one flakes, make the sleep longer rather than
  weakening the assertion.
- Tests must not require network beyond loopback or root privileges.

## Deployment notes

- Control plane runs in Docker (`docker compose up -d --build`); the image
  also carries prebuilt agent binaries for all six OS/arch targets under
  `/opt/mach-agents/` — copy one to a target machine; it never needs Go.
  The image builds the browser-seal wasm itself in its build stage (the
  artifact is not committed; `scripts/wasm-ensure.sh` runs there too).
  A machine that *itself* runs as a container can run `Dockerfile.agent`
  instead (`ghcr.io/<owner>/mach-agent` on releases): headless enrollment
  from `MACH_SERVER`/`MACH_API_KEY`/`MACH_NAME`, state in a `/data` volume,
  and updated only by pulling a new image (the control plane does not push
  agent binaries — no push path exists; see SECURITY-NOTES "Updates").
- Put Caddy/nginx in front for TLS (agents speak wss://) and set
  `MACH_TRUST_PROXY=1` on the server. Nothing else exposes ports; targets
  dial out only.
- The control plane is the single high-value target: it brokers every command
  and holds the audit log. One-shot `mach exec` can be end-to-end sealed, so on
  that path the command and its output are opaque to it (metadata — machine,
  timing, size, exit status — never is). The streaming relay cannot be sealed
  and is plaintext by design, which is also what lets it enforce the block list
  server-side. Harden it accordingly; see SECURITY-NOTES.md.

## Wire-format gotchas (learned the hard way — don't rediscover)

- **Two transports, one protocol.** `mach exec` is one-shot and buffered — a
  single `ExecResult` object carrying exit code and output, which is the only
  shape that can be end-to-end sealed. `mach console` streams over
  `/v1/console/stream` as many small frames. Don't "unify" them: sealing needs
  the whole result (and the whole command) at once, and streaming needs the
  opposite.
- **Both policy layers (`deny:`/`allowonly`) match text** on the command as
  asked: foot-guards, not sandboxes. Do not describe them as confinement. On
  the streaming path they judge the command, never the bytes later typed into
  its stdin — there is no way to match a stream against a block list, and
  pretending otherwise would be worse than saying so.
- **No PTY**: `mach console` has stdin and Ctrl-C (kill) but no echo/line
  discipline, so interactive and TUI programs still do not work. `mach exec`
  remains output-only. This is tracked as future work, not a design claim.
- **Output caps are per path, and the one-shot path has two of them.** See
  invariant 9: `protocol.MaxOutputBytes` bounds the agent's output per stream and
  `protocol.MaxExecReplyBytes` bounds the reply a client will read, and they must
  stay different numbers — equal caps are what made the truncation marker
  unreachable. Neither truncation nor a dropped frame is recoverable.
- **`mach exec --json` prints one JSON object**, not a frame stream — the
  machine's output in a field, the exit status in a field. It is for programs
  that would otherwise have to parse an exit status out of bytes a command
  could print.
- **SQLite = single writer; sized for a household fleet.** Postgres is
  supported (`MACH_DB=postgres://…`): one schema, translated at the driver
  layer, so keep new SQL in the `{{ID}}`/`?` style the store's wrappers expect
  rather than hand-writing a dialect.
- **SealedB64 is base64 of the SealedMessage JSON**
  (`{"v":2,"eph":...,"body":...}`). There is exactly one implementation of that
  format — `internal/e2e`, used by the agent, the console, the tests, and the
  web UI's browser seal (built FOR js/wasm from the same package, `cmd/_uiseal`
  → `internal/server/static/mach-seal.wasm`). Do not
  reintroduce a copy of it in the console, and do not hand-write a JavaScript
  version for the browser: a second implementation is how a
  field goes missing on one side and sealing fails on a machine that is
  otherwise healthy, and there is no dependency edge to avoid (internal/e2e
  imports only the standard library and x/crypto).

  The wasm is NOT committed source — it is a gitignored build artifact,
  produced wherever the control plane is compiled, and
  `scripts/wasm-ensure.sh` is the one home for its recipe: the hash input
  list (`cmd/_uiseal`, `internal/e2e`, `internal/protocol`, `go.mod`,
  `go.sum`, the script itself), the flags, and the GOTOOLCHAIN pin — which
  is the version the vendored `static/wasm_exec.js` came FROM, so the two
  move together in one commit or the pair can fail at the browser. Every
  mise task that compiles Go (`build`, `lint`, `test`, `e2e`) depends on
  `wasm:ensure` and rebuilds only when the hash changes; CI stores the
  artifact in a cache keyed by that same hash (`scripts/wasm-ensure.sh
  --hash` prints it — one list, nowhere duplicated); the Docker image runs
  the same script in its build stage, and so does every other place that
  compiles the control plane: the goreleaser attest hook (its tool build),
  e2e.sh, and the release workflow's attest-tool and brew-smoke scratch
  builds. Consequences worth knowing: a cold
  clone's first raw `go build ./cmd/mach-server` or `go test ./...` fails
  with the embed error naming the wasm — run any of those mise tasks (or
  `mise run wasm` to force) first; and a toolchain bump is bump-the-pin +
  revendor-wasm_exec.js in one commit, after which the next ensure rebuilds
  once.
- **The AEAD key is derived, not the raw DH output.** `deriveKey` runs HKDF over
  the X25519 shared secret with the recipient's public key and the version bound
  into the info string, so a ciphertext cannot be re-pointed at another
  recipient. The nonce stays random per message, which is safe because the
  sender's key is fresh per message.
- **The format version is checked on the way in, and only one version is
  accepted.** An upgrade that has reached one end and not the other therefore
  fails with "unsupported sealed message version N (this build speaks 2)" rather
  than an AEAD error that reads like a wrong key. Bumping the derivation means
  bumping `sealedVersion`; the machine's own key is unaffected by that.
- **Nonce size**: chacha20poly1305.NonceSize (12 bytes), NOT
  NonceSizeX — mixing them panics on Open.
- **AAD is the sender's ephemeral pubkey** — both Seal and Open must
  pass it; dropping it breaks tamper detection.
- **`mach exec` E2E mode ignores `command`/`argv`**: when `sealed` is
  set the server requires `e2e_pub` and ignores plaintext fields (and
  vice versa). What the console does about E2E is *obey the server*: `/e2epub`
  says whether this control plane accepts sealed commands and gives the key,
  and the console seals when both are available. It falls back to plaintext
  only for a machine with no `pub_e2e` (pre-E2E enrollment) or a **403** from
  the control plane — the status that means the request was refused *before
  anything was dispatched* (E2E off for the org, the fleet policy, the key's
  scope, a blocked machine). Nothing else qualifies, and that is load bearing: a
  504 means the command was dispatched and the agent did not answer in time, and
  a reply too large to read means it ran and answered. Both used to be read as
  refusals, and the plaintext retry that followed ran the command a *second*
  time — unsealed — under output that looked correct. **One command is one
  execution**: a lost reply is reported, never resent. Do not make a downgrade
  silent, and do not widen this to "retry on error".
- **The pair claim is signed, and the message lives in `protocol`.** The agent
  signs the pairing token with its identity key to complete a pairing
  (`protocol.ClaimMessage`), which is what makes the claim a statement by the
  machine rather than by whoever holds the token: a token holder also needs the
  machine's *public* key, which is not a secret, so without the signature they
  could claim first and choose the row's `pub_e2e` and `temporary` while the
  real agent's claim quietly took the idempotent "already enrolled" path. The
  message is a function in `protocol` rather than a string written twice,
  because the hello's equivalent (`name|challenge`) *is* written twice — once in
  `server/agent.go` and once in `agent/run.go` — and that is the shape that
  drifts. If you ever unify those, this is the pattern to follow.

- **Audit in E2E mode** writes a `[E2E sealed command]` placeholder with
  exit code only. Needing command content in audit is a deliberate
  policy change to propose — not silently implement.
- **Secrets frames are names-only by construction.** `secret_push` carries a
  sealed blob (the value is inside `internal/e2e`'s envelope, opened with the
  same path a sealed command takes); `secret_list_result` and
  `secrets_announce` have no value FIELD. The registry table has no value
  column. An audit label must not read as `keyword: value` — `secrets: push X`
  redacted ITSELF via RedactScrubs; the label is `secret push X`.
- **MCP tool results are the console API's answers.** `/v2/mcp` tools call
  the real handlers through a recorder; a tool result that says "not run"
  carries the handler's own status and sentence. Do not add tool-specific
  authorization.
- **Agent update re-exec** runs `self run` detached (Setsid on unix);
  if you touch update logic, verify the new process survives the old
  one exiting (e2e checks "post-update exec works" twice).
- **Rate limiters are per-IP** with port-stripped keys; behind a proxy
  they need `MACH_TRUST_PROXY=1` or every client shares the proxy IP.
- **Time-based tests**: pairing TTL/expiry tests sleep tiny amounts;
  keep tolerances loose or they flake on loaded machines.
- **A control with two entry points needs one home, or one of them loses it.**
  Three of the audit's findings were the same shape: the pair page's deny button
  was not gated on the challenge code the approve button was; the pair page
  checked "name already taken" before the code, while the API-key path did not;
  and the register endpoint checked an API key without the auth-failure limiter
  every other bearer surface used. Each was two copies of one rule that had
  drifted. When you add a second caller of a check, route it through the same
  function (`requirePairingCode`, `dispatchRefusal`, `enrollmentRefusal`) rather
  than restating it — and test the seam, not each half.
- **A policy change has to be broadcast, not just applied.** The fleet rules
  are enforced on the machines, so `SetExecPolicy` and a `MACH_EXEC_POLICY_FILE`
  reload both call `broadcastFleetPolicy()`. Forget that and the control plane
  holds the new list while every connected machine keeps enforcing the old one
  until it reconnects — regression-tested by
  `TestPolicyFileReloadReachesConnectedAgents`. A push is sent at every connect
  even when the ruleset is empty: "stop enforcing what you were sent" cannot be
  said by staying silent.
- **E2E is per org and the server is the authority** (`mach-server e2e
  [on|off|inherit] --org X`; `MACH_E2E` pins every org). A client never decides
  on its own: it reads the signal and either obeys or exits with a message.
  Never make a client silently downgrade from sealed to plaintext — an operator
  who believes a command was encrypted when it was not is the failure mode this
  exists to prevent.

## Working notes (traps that cost time here)

Not opinions — each of these is something that went wrong in this repo, with the
rule that would have prevented it.

- **Schema changes are migrations, not edits.** The store's DDL lives in
  `internal/store/migrations/*.sql` (embedded, applied by `migrate()` at
  every open). Adding a column or table = write ONE new numbered migration
  file (`NNNN_name.sql`, 4-digit sequence + lowercase name, `{{ID}}`-style
  but parameter-free DDL — it must contain no `?` at all, so it rebind-safes
  for both drivers by construction) and extend `verifySchema` + its tests.
  Never edit an applied migration: its sha256 is stamped into
  `schema_migrations` and re-verified on every open, so an edit refuses
  startup by design. There are no down-migrations; startup auto-applies
  pending ones. A pre-migration database is adopted at the baseline when
  `verifySchema` accepts it and refused with verifySchema's own message
  otherwise — so a stale-schema refusal keeps its exact wording.

- **A rule written in two places drifts, and the tests can each be happy.** Two
  real bugs here were the same shape, and both survived a green suite:
  (1) the challenge code was hashed in its dashed display form but compared in
  its normalized form, so **no correct code could ever be approved** — the store
  tests approved with the raw code and the server tests exercised `normalizeCode`
  alone, so nothing covered the join; and (2) the pair page had its own copy of
  the "name is taken" rule with a simpler condition, which disagreed with the
  store about revoked and temporary rows. Both are fixed by giving the rule one
  home (`store.NormalizeCode`, `Server.enrollmentRefusal`) and testing the SEAM —
  drive the whole HTTP flow, not each half. When you add a condition to an
  enrollment or pairing rule, grep for a second copy of it.
- **A stale control plane holding a port makes the whole e2e UI section lie.**
  The web-UI checks run a second control plane on `MACH_TEST_UI_PORT` (8098) and
  a fake IdP on `MACH_TEST_IDP_PORT` (8097). A `mach-server` left over from
  manual testing keeps the port, the second one fails to bind with only
  `listen tcp ...: address already in use` in its log, and the *stale* server
  answers every request — with a different database. Sign-in still works, so the
  failures look like 21 unrelated broken assertions rather than one occupied
  port. Check the ports before believing a wholesale UI failure.

  The suite no longer leaves this to the reader: both servers are checked after
  startup, and a run whose own control plane did not bind stops with a FATAL
  naming the port instead of reporting failures about somebody else's database.
  And the collision itself is avoided first: when a DEFAULT port (8099/8098/8097)
  is already bound, the run shifts to the next free port — one probe picks all
  three, so the run's own servers never collide — and prints the triple it is
  using (`MACH_TEST_{PORT,UI_PORT,IDP_PORT}` overrides remain verbatim). The
  probes bind-and-close, so a process landing on a picked port first is still
  exactly what the FATAL guards are for.
  Reproduced deliberately to be sure of the diagnosis — with a stale server on
  8099 the suite reported 77 failures, every one of them about the other database.
  The check is two conditions because either alone is fooled: the process must
  still be alive (a failed bind is a `log.Fatal`) *and* its own log must say it is
  listening. The log line alone proves nothing, because it is written before
  `ListenAndServe` returns — it is present even in the bind-failure log.
- **A scripted edit can silently not apply.** Agents edit by string substitution
  across many files, and a replacement that does not match the file's actual text
  fails without saying so. One did, in this repo: the policy-file
  reload updated the control plane and pushed nothing to the agents, which is a
  hole in a security control, and it looked like success. So: after a scripted
  edit, `grep` for the call or marker you inserted in that file, and for anything
  behavioural, write the test, then **revert the change and watch the test fail**
  before trusting it. (`TestPolicyFileReloadReachesConnectedAgents` is the
  example: with `broadcastFleetPolicy()` removed it fails, which is the only
  reason to believe it is testing anything.)
- **`cmd | grep -q pat` can fail spuriously in `scripts/e2e.sh`.** The script sets
  `set -o pipefail`, so when grep exits at its first match the writer takes
  SIGPIPE and the pipeline status is non-zero — a check reports FAIL while the
  output was correct. Capture and compare instead, the way the rest of the script
  does: `OUT=$(cmd 2>&1); [[ "$OUT" == *pat* ]]; check "..." $?`. Remember `check`
  asserts the status you hand it, so whatever produces that status is the test.
- **Update "Green = N checks" in the Testing section** when you add or remove a
  check. The number is the only thing telling the next agent whether the suite
  they ran is the suite this file describes. The printed total counts more
  than the literal `check` lines (a few assertions go through `ok` inside
  loops), so run the suite and quote the summary line rather than counting.
  CI's e2e job asserts the declared number against the suite's own result, so
  a stale count is a red job at handoff rather than a reviewer finding —
  observed twice (a one-line fix round each, and a CONFLICTING merge when two
  in-flight PRs both bumped the line). That conflict resolves as MAIN's count
  plus your delta: main already holds the other PR's bump, and re-deriving the
  total from your own branch's history double-counts it.
- **`internal/console` tests touch the state dir.** Anything that execs resolves
  `MACH_STATE_DIR`, else `$HOME/.mach`. A client test that seals without
  `t.Setenv("MACH_STATE_DIR", t.TempDir())` writes real pin files into the
  developer's home directory — which is how that was noticed. Use `pinState(t)`
  or an equivalent temp state dir.
- **`Server` owns background work, so a test that builds one must close it.**
  `New` starts the housekeeping goroutine (pairing cleanup, the exec-policy file
  poll). `(*Server).Close()` stops it and *waits* for it, so "Close returned"
  means nothing of the server's is still running; without that call the goroutine
  outlives the test and reads whatever the next one mutates. Test helpers do
  `t.Cleanup(s.Close)` (`newTestServer`, `newAuthTestServer`); a new one should
  too. Anything you add to the background work goes in the WaitGroup and is
  stopped by `Close`, or the leak comes back in a form nobody is looking for.
  Two related habits from before `Close` existed and still worth keeping: a
  package-level `var` read by a live goroutine is a data race (a policy poll
  interval used to be one), and a tick's body is better as a function a test can
  call (`pollPolicyOnce`) than as a timer a test has to wait out.
- **What the server writes into an agent's log becomes greppable test data.** The
  fleet rules are mirrored onto agents and logged there, so the e2e check "the
  blocked marker never appears in the agent's log" started matching the *rule*
  text rather than a dispatched command. Assert on the dispatch path, not on a
  string appearing anywhere in a file.
- **`json.Unmarshal` into a reused struct keeps fields the new JSON omits.** With
  `omitempty` fields (most protocol structs), decoding a second frame into the
  same variable can leave the previous frame's `error` in place. Decode into a
  fresh value.
- **The e2e flips the E2E setting per org mid-run**, so a new step has to know
  which mode is in force — and only a *sealed* command proves anything about what
  reached the machine, because a plaintext one is judged by the control plane.
  That distinction is the whole reason the mirroring tests look the way they do.
- **Formatting is a task, not a habit.** `mise run lint` runs the gofmt check
  (`mise run fmt-check`, read-only) before `go vet`, so a commit that skips it
  fails there; `mise run fmt` writes the fixes. `mise run all` includes it. Files
  merged in from another branch have arrived unformatted before now, and the diff
  noise from cleaning that up later is avoidable.
- **Read the merge commit's message before "fixing" something that looks
  redundant.** Two independent implementations of the same four limitations were
  reconciled in `c620a16`; the decisions that look odd in isolation (one-shot exec
  buffered while the console streams, E2E per org and refusable, the block list
  running on the machine) are recorded there with their reasoning.
- **A websocket read deadline is refreshed by data frames only.** Control
  frames (pings, pongs) are consumed inside the read and never surface — in
  gorilla or in coder/websocket alike. So a deadline reset only when a frame
  returns is a deadline nothing keeps alive, and this repo shipped exactly
  that: the agent's pump refreshed on pongs from its own pinger, but the
  control plane only refreshed when the agent sent *data*, so every idle
  agent connection was cut at exactly 90s and the fleet reconnected forever
  (seen as close 1006 on a fixed period). The rule now: every connection has
  a designated pinger, and every deadline is refreshed by a pong (or a data
  frame) — the agent path in `internal/server/keepalive.go` mirrors the
  console stream's. If you add a websocket that a peer may leave idle, it
  needs the pair, on both ends. When changing this, `keepalive_test.go`'s
  positive and negative controls are the floor; the negative control exists
  because the bug survived a green suite without one.

- **The Postgres path is not exercised by default — and saying so is the point.**
  With no `MACH_TEST_POSTGRES`, `TestPostgresStoreEndToEnd` and the
  `postgres_concurrency_test.go` set skip, and the Postgres path is covered only
  at the SQL-translation level. Do not describe it as verified when that is what
  ran.

  It CAN be run, and should be when you touch the store: the two drivers are not
  the same concurrency model (SQLite opens with `MaxOpenConns(1)`, Postgres with
  25), so a statement that is correct only because nothing interleaves is correct
  on one driver and not the other. One variable runs everything:

  ```
  docker run -d --name mach-pg -e POSTGRES_PASSWORD=… -e POSTGRES_USER=mach \
      -e POSTGRES_DB=mach -p 55432:5432 postgres:17-alpine
  export MACH_TEST_POSTGRES='postgres://mach:…@127.0.0.1:55432/mach?sslmode=disable'
  mise run test          # includes the Postgres-only store tests
  mise run e2e           # the WHOLE suite, against Postgres
  ```

  `scripts/e2e.sh` switches drivers on that variable: `scripts/pgsetup` clears the
  schema and creates a second database for the web-UI control plane (two control
  planes must not share tables), and `MACH_SERVER_KEY` is set for it because a DSN
  has no path to derive an identity key from. Both are destructive — point them at
  a throwaway server.
