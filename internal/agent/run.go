// Package agent implements the mach agent: enrollment (QR or API key), the
// outbound-only daemon connection, streaming command execution with output
// caps, and update push from the control plane.
package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	mrand "math/rand"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/TevaServices/mach/internal/protocol"
	"github.com/TevaServices/mach/internal/version"
	"github.com/gorilla/websocket"
)

// Exec limits: no single command may produce more than this much output, per
// stream, before it is truncated and marked. The constant lives in protocol
// because the *client* has to reason about it too — the reply that carries a
// result is larger than the result, and a client cap equal to this one is what
// made the truncation marker unreachable.
const maxOutputBytes = protocol.MaxOutputBytes

// cappedBuffer enforces a hard cap; the process keeps running but further
// output is discarded (and the tail is marked). Prevents OOM from
// `cat /dev/urandom` style commands.
type cappedBuffer struct {
	buf     bytes.Buffer
	max     int
	dropped bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if c.buf.Len()+len(p) > c.max {
		room := c.max - c.buf.Len()
		if room > 0 {
			c.buf.Write(p[:room])
		}
		c.dropped = true
		return len(p), nil // pretend success; runner adds the truncation marker
	}
	return c.buf.Write(p)
}

func (c *cappedBuffer) String() string {
	s := c.buf.String()
	if c.dropped {
		s += "\n[mach: output truncated at cap]"
	}
	return s
}

// Bytes is String's exact-bytes twin, and has to stay one: the marker is part of
// the output a reader sees, so it must be present in both forms or the text and
// the bytes we hand the wire would disagree about where the stream ended.
func (c *cappedBuffer) Bytes() []byte {
	out := append([]byte(nil), c.buf.Bytes()...)
	if c.dropped {
		out = append(out, "\n[mach: output truncated at cap]"...)
	}
	return out
}

// Run is the daemon main loop: dial the control plane over an outbound
// connection, sign in (challenge-bound), execute commands, reconnect with
// exponential backoff on any failure. Nothing listens inbound.
//
// Privilege drop happens AFTER the state files are read: a root-installed
// service (no User= in the unit) would otherwise drop to an unprivileged
// user that cannot read its own config and crash-loop forever.
func Run(stateDir string) error {
	return runDaemon(stateDir, nil)
}

// runDaemon is Run with the shutdown control exposed: a nil ctl is the console
// case (`mach run`, stopped only by a terminal frame), a live one belongs to a
// supervisor's stop request — the Windows service's control handler (see
// service_windows.go) — whose stop() ends the loop without retiring the
// enrollment, because a permanent machine must stay enrolled.
func runDaemon(stateDir string, ctl *sessionCtl) error {
	cfg, err := LoadConfig(stateDir)
	if err != nil {
		return err
	}
	id, err := LoadOrCreate(stateDir)
	if err != nil {
		return err
	}
	e2eKey, err := LoadOrCreateE2EKey(stateDir)
	if err != nil {
		return err
	}
	// The machine's own guardrail is read here, with the identity and E2E keys
	// and for the same reason: a root-installed service reads a root-owned
	// policy.txt as root, so the drop below cannot turn it into an unreadable
	// file and an empty ruleset (see LoadLocalPolicy). It is also the point at
	// which an unreadable one is still a startup failure rather than a machine
	// that quietly enforces nothing.
	if err := LoadLocalPolicy(); err != nil {
		return err
	}
	// The secrets store is a path + the org from config, not the values
	// themselves: they are re-read from secrets.json on every exec, so a
	// second process adding a secret is picked up without a restart. A
	// machine enrolled before this feature has no org in its config, and
	// every secrets feature then refuses rather than guessing.
	installSecrets(newFileSecretStore(stateDir, cfg.Org))
	DropPrivileges()
	return serveLoop(cfg, id, e2eKey, ctl)
}

// serveLoop is the reconnect loop, shared by the installed agent and the
// temporary session. The two differ only in where their secrets come from —
// files under the state directory, or nothing but this process's memory — so
// everything below is common, including what a terminal frame means.
//
// ctl is non-nil only for a temporary session, and lets an interrupt end the
// loop and retire the enrollment instead of reconnecting. A temporary session
// must not leave its record looking like a machine that stopped working.
func serveLoop(cfg *Config, id *Identity, e2eKey *E2EKeyPair, ctl *sessionCtl) error {
	backoff := 2 * time.Second
	for {
		if ctl.stopped() {
			return nil
		}
		iterStart := time.Now()
		err := dialAndServe(cfg, id, e2eKey, ctl)
		if errors.Is(err, errShutdown) {
			return nil
		}
		if errors.Is(err, errRevoked) {
			// Control plane says this machine was revoked: retire quietly,
			// leaving a breadcrumb the operator can find in logs.
			log.Printf("agent: machine %q was revoked by the operator — retiring (state files kept for forensics)", cfg.Name)
			return nil
		}
		if errors.Is(err, errDeleted) {
			// The control plane removed this machine — and its key — from the
			// database. There is nothing here to reconnect to: the name is no
			// longer enrolled, so dialing it again is indistinguishable from a
			// typo and would retry forever. Retire, and keep the state files so
			// an operator can re-enroll this host with them.
			log.Printf("agent: machine %q was deleted by the operator — retiring (state files kept; re-enroll to use this host again)", cfg.Name)
			return nil
		}
		// %q: the error can embed text the control plane supplied, and a newline in
		// it must not be able to forge an agent log line.
		log.Printf("agent: disconnected: %q — reconnecting in %s", err.Error(), backoff)
		// Reset the backoff only after a genuinely long-lived session; a
		// fast-failing error (bad frame, rejected hello) must not hard-reset
		// the loop to 2s forever.
		if time.Since(iterStart) > 2*time.Minute {
			backoff = 2 * time.Second
		}
		// Jitter ±25% so a fleet restart doesn't reconnect in lockstep.
		jittered := backoff - backoff/4 + time.Duration(mrand.Int63n(int64(backoff/2)+1))
		// A temporary session waits interruptibly: a Ctrl-C during a backoff of
		// up to two minutes must not have to wait it out before the process can
		// say it ended.
		if ctl.wait(jittered) {
			return nil
		}
		backoff *= 2
		if backoff > 2*time.Minute {
			backoff = 2 * time.Minute
		}
	}
}

var (
	errShutdown = errors.New("shutdown")
	errRevoked  = errors.New("machine revoked")
	errDeleted  = errors.New("machine deleted")
)

// terminalFrame maps a control-plane frame to the sentinel that stops the
// reconnect loop, or nil for frames that are not terminal.
//
// Both terminal frames mean "this connection must not be re-established", for
// different reasons: revoked leaves a tombstone that refuses the agent, deleted
// removes the row the name was enrolled under. Keeping the mapping in one place
// is what stops a frame from being handled in the loop but missed in the
// pre-hello path, or vice versa.
func terminalFrame(frameType string) error {
	switch frameType {
	case "revoked":
		return errRevoked
	case "deleted":
		return errDeleted
	}
	return nil
}

func dialAndServe(cfg *Config, id *Identity, e2eKey *E2EKeyPair, ctl *sessionCtl) error {
	url := wsURL(cfg.Server) + "/v1/agent/ws?name=" + urlQueryEscape(cfg.Name)
	ws, resp, err := websocket.DefaultDialer.Dial(url, nil)
	if err != nil {
		if resp != nil {
			resp.Body.Close() // gorilla hands back the response on non-101
			return fmt.Errorf("dial %s: %s", url, resp.Status)
		}
		return fmt.Errorf("dial %s: %w", url, err)
	}
	defer ws.Close()
	conn := protocol.NewWSConn(ws)

	// Bound one inbound frame. gorilla's default is no limit at all, and
	// ReadEnvelope buffers a whole frame before decoding it, so without this a
	// peer could make this process allocate without bound — and the peer that
	// matters is the control plane the agent trusts, which is exactly the party
	// a compromised or replaced one would be. MaxAgentFrameBytes is sized above
	// the largest legitimate frame (a command re-marshaled out of a 1 MiB
	// request, worst-case HTML-escaped) so no real command is cut off.
	conn.SetReadLimit(protocol.MaxAgentFrameBytes)

	// Keepalive: the pinger sends pings; the pong handler (and any data
	// frame) refreshes the read deadline. A dead server fails the read
	// within pongWait; a server that stops answering pongs is detected the
	// same way. Every write carries its own deadline (protocol.WSConn).
	const pongWait = 90 * time.Second
	conn.SetPongHandler(func(string) error {
		_ = ws.SetReadDeadline(time.Now().Add(pongWait))
		return nil
	})

	// Server initiates hello with a per-connection challenge (ReqID).
	env, err := conn.ReadEnvelope()
	if err != nil || env.Type != "hello" {
		if err == nil {
			if term := terminalFrame(env.Type); term != nil {
				return term
			}
		}
		return fmt.Errorf("expected hello, got %v/%v", env.Type, err)
	}
	challenge := env.ReqID
	if challenge == "" {
		return errors.New("server sent empty hello challenge")
	}
	sig := ed25519.Sign(id.Priv, []byte(helloMessage(cfg.Name, challenge)))
	hello := protocol.HelloRequest{
		Auth:     "v1 " + base64.StdEncoding.EncodeToString(sig),
		PubKey:   id.PubHex,
		Name:     cfg.Name,
		AgentVer: version.Version,
		Hostname: hostname(),
		OS:       runtime.GOOS,
		Arch:     runtime.GOARCH,
	}
	payload, _ := json.Marshal(hello)
	if err := conn.WriteEnvelope(protocol.Envelope{Type: "hello", Payload: payload}); err != nil {
		return err
	}
	env, err = conn.ReadEnvelope()
	if err != nil {
		return err
	}
	var hr protocol.HelloResponse
	if err := json.Unmarshal(env.Payload, &hr); err != nil || !hr.OK {
		msg := "rejected"
		if err == nil {
			msg = hr.Error
		}
		if msg == "revoked" {
			return errRevoked
		}
		return fmt.Errorf("server rejected hello: %s", msg)
	}
	// Mutual authentication: the server signs the challenge with the key
	// this machine pinned at enrollment. TLS alone does not prove server
	// identity — the pin does.
	if cfg.ServerKey == "" {
		log.Printf("agent: WARNING: no server key pinned — skipping control-plane identity verification (re-enroll to pin it)")
	} else {
		pub, ok := parsePubKey(cfg.ServerKey)
		if !ok {
			return errors.New("corrupt server_key in config — refusing to connect without a valid pin; re-enroll")
		}
		serverSig, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(hr.ServerAuth, "v1 "))
		if err != nil || !ed25519.Verify(pub, []byte("server|"+challenge), serverSig) {
			return fmt.Errorf("control plane identity verification FAILED (missing or bad server signature) — refusing connection")
		}
	}
	log.Printf("agent: connected to %s as %q (control plane identity verified)", cfg.Server, cfg.Name)

	// Announce the secret NAMES this machine holds, so the control plane
	// knows what it can inject here without a round trip. Names only, ever;
	// silent for a machine with no org (it refuses every secrets feature).
	announceSecrets(conn, activeSecrets())

	// A temporary session publishes this connection so an interrupt can retire
	// the enrollment on it. Registered after the handshake, because the retire
	// frame is only meaningful — and only accepted — on an authenticated
	// connection, and detached on the way out so a reconnect does not leave a
	// stale pointer behind.
	if ctl != nil {
		ctl.attach(conn)
		defer ctl.detach()
	}

	// Keepalive pinger: sends pings; pong (or any data frame) refreshes the
	// read deadline, so a black-holed connection tears down within pongWait.
	pingCtx, cancelPings := context.WithCancel(context.Background())
	defer cancelPings()
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-pingCtx.Done():
				return
			case <-t.C:
				_ = conn.Ping()
			}
		}
	}()

	// Concurrency cap on command execution: a buggy or hijacked control
	// plane must not be able to spawn unbounded processes on this machine.
	execSem := make(chan struct{}, maxConcurrentExec)
	// The one-shot commands this connection is running, so a cancel frame can
	// stop one and a dropped connection stops them all — their results have
	// nowhere to go, and this machine should not keep working for a caller that
	// can no longer hear it.
	execReg := newExecRegistry()
	defer execReg.cancelAll("control plane connection closed")

	// Command loop.
	for {
		_ = ws.SetReadDeadline(time.Now().Add(pongWait))
		env, err := conn.ReadEnvelope()
		if err != nil {
			// A shutdown closes this socket to unblock the read, so the failure
			// here is the interrupt arriving, not a fault — reporting it as
			// errShutdown keeps the loop from treating it as a disconnect and
			// reconnecting.
			if ctl.stopped() {
				return errShutdown
			}
			return err // deadline, clean disconnect, or protocol error
		}
		// A terminal frame ends the reconnect loop rather than this connection
		// alone: "revoked" and "deleted" both mean this name must not dial again.
		if term := terminalFrame(env.Type); term != nil {
			return term
		}
		switch env.Type {
		case "exec":
			go handleExecFrame(conn, env, execSem, execReg, e2eKey, ctl)
		case "exec_cancel":
			// A caller asking one command to stop. The ReqID is the routing key;
			// an unknown id means the command already finished, which is the
			// state cancellation wanted. Off the frame loop is unnecessary:
			// this only signals a process group.
			var cancel protocol.ExecCancel
			_ = json.Unmarshal(env.Payload, &cancel)
			ctl.announce("exec cancel: %q", cancel.Reason)
			execReg.cancel(env.ReqID, cancel.Reason)
		case "exec_stream":
			go handleStream(conn, env, execSem, ctl)
		case "stream_stdin", "stream_kill":
			// Routed to a live session via the stream registry (server
			// relays by session ID). Sessions not found are ignored —
			// the console WS already closed.
			handleStreamInput(env)
		case "policy":
			// The control plane's fleet-wide rules, mirrored onto the machine.
			// This is how a block list applies to a sealed command: the server
			// cannot read one, so the rules are evaluated where the plaintext
			// is. The machine's own guardrail is untouched by this — both are
			// evaluated, and a refusal from either stands.
			if err := handlePolicyFrame(conn, env); err != nil {
				log.Printf("agent: installing fleet policy failed: %v", err)
			}
		case "secret_push":
			// A secret VALUE, sealed to this machine's E2E key. Opened,
			// validated and stored here; the reply carries name and status
			// only. Off the frame loop: it writes a file.
			go handleSecretPush(conn, env, e2eKey, activeSecrets())
		case "secret_list":
			// Names only, ever — that is the whole contract.
			handleSecretList(conn, env, activeSecrets())
		case "secret_delete":
			// Remove one NAME from this machine's store. Carries a name only,
			// so no seal and no E2E gate; off the frame loop like the push,
			// because the same handler writes the same file.
			go handleSecretDelete(conn, env, activeSecrets())
		case "secrets_announce_ack":
			handleSecretsAnnounceAck(env)
		case "pong":
			// keepalive ack; the pong handler already refreshed deadlines
		default:
			log.Printf("agent: ignoring frame %q", env.Type)
		}
	}
}

// maxConcurrentExec bounds simultaneously running remote commands.
const maxConcurrentExec = 8

// runCommandResult executes the ExecCommand JSON payload and returns the
// result without replying (callers reply or seal as appropriate). ctrl is the
// command's cancellation handle; nil is safe and means "cannot be cancelled".
func runCommandResult(cmdPayload []byte, sem chan struct{}, ctrl *execCancel) protocol.ExecResult {
	var cmd protocol.ExecCommand
	if err := json.Unmarshal(cmdPayload, &cmd); err != nil {
		return protocol.ExecResult{Error: "bad exec payload"}
	}
	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
	case <-time.After(10 * time.Second):
		return protocol.ExecResult{Error: "too many concurrent commands on this machine", ExitCode: 126}
	}
	// A cancel can land while this command waits for a slot. Honour it before
	// any policy work or process creation: a command whose caller has already
	// given up should not run at all.
	if cancelled, reason := ctrl.state(); cancelled {
		return cancelledResult(reason)
	}
	if reason := checkCommand(cmd); reason != "" {
		return protocol.ExecResult{Error: reason, ExitCode: 126}
	}
	// Secrets: build the output scrubber and resolve the requested injection
	// BEFORE anything runs — both fail closed with the policy refusals' shape
	// (exit 126, audited as a refusal). The scrubber covers every stored
	// value, not just the injected ones: a command that cats the store file
	// is exactly the output that needs scrubbing. The store is read on
	// demand, so an entry added by a second process is picked up here.
	store := activeSecrets()
	scrub, scrRefusal := commandScrubber(store)
	if scrRefusal != "" {
		return protocol.ExecResult{Error: scrRefusal, ExitCode: 126}
	}
	envPairs, injRefusal := resolveInjection(store, cmd.InjectEnv)
	if injRefusal != "" {
		return protocol.ExecResult{Error: injRefusal, ExitCode: 126}
	}
	timeout := time.Duration(cmd.Timeout) * time.Second
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	var c *exec.Cmd
	switch {
	case len(cmd.Argv) > 0:
		// No-shell mode: execve exactly these arguments; nothing parses,
		// splits, or re-quotes anything. Go's os/exec handles Windows
		// escaping per Win32 rules.
		c = exec.CommandContext(ctx, cmd.Argv[0], cmd.Argv[1:]...)
	default:
		// Shell mode: one parse by the OS-appropriate default shell.
		sh, err := resolveShell()
		if err != nil {
			return protocol.ExecResult{Error: err.Error(), ExitCode: 126}
		}
		c = exec.CommandContext(ctx, sh.path, sh.args(cmd.Command)...)
	}
	// What the command prints is data and stays data: it is buffered, sent to
	// the control plane, and nowhere else. Nothing in this function — and
	// nothing in the agent — reads output back to decide what to run next. The
	// only things the agent acts on are frames from the control plane, and a
	// frame is only accepted after the pinned-key check in the read loop
	// above. A command whose output mimics a protocol frame, a mach message or
	// a new command is a command that printed text.
	var stdout, stderr cappedBuffer
	stdout.max = maxOutputBytes
	stderr.max = maxOutputBytes
	c.Stdout = &stdout
	c.Stderr = &stderr
	// Stdout/stderr are buffers (not files), so os/exec copies through a
	// pipe: if a command backgrounds a grandchild that inherits the pipe,
	// the copy goroutine outlives the direct child. WaitDelay bounds that
	// wait — without it, `sleep 3600 &` style commands hang Wait() forever
	// past the timeout, leaking the goroutine and losing the result.
	c.WaitDelay = 10 * time.Second
	applyConfinement(c)
	// Do not leak the agent's own environment (MACH_USER, MACH_POLICY, ...)
	// into every command the control plane runs; injected secret values are
	// appended after, and win over anything already in the environment.
	c.Env = appendEnvValues(filteredEnv(), envPairs)
	// Start, then arm the stopper — not the other way round. exec.Cmd is not safe
	// for concurrent access, and a kill closure that reads c.Process before Start
	// has set it is a data race: it can miss a process that started between the
	// check and the signal, or race Start's write. A cancel that lands after the
	// start but before install is re-reported by install and stopped here.
	if cancelled, reason := ctrl.state(); cancelled {
		return cancelledResult(reason)
	}
	if err := c.Start(); err != nil {
		return protocol.ExecResult{Error: scrub.ScrubText(err.Error()), ExitCode: 127}
	}
	if cancelled, _ := ctrl.install(func() {
		killProcessTree(c)
		cancel()
	}); cancelled {
		killProcessTree(c)
		cancel()
	}
	runErr := c.Wait()

	// Scrub BEFORE SetOutput, on the raw bytes: SetOutput encodes, and the
	// base64 exact-bytes forms must carry the scrubbed bytes too, not hide
	// the value in a field the scrubber never saw.
	var res protocol.ExecResult
	res.SetOutput(scrub.Scrub(stdout.Bytes()), scrub.Scrub(stderr.Bytes()))
	switch {
	case runErr == nil:
		res.ExitCode = 0
	default:
		if cancelled, reason := ctrl.state(); cancelled {
			// Deliberately cancelled rather than timed out: the two produce the
			// same runErr (the context was cancelled), and reporting a caller's
			// cancel as "timed out" would be a lie about who ended the command.
			// 130 is the status a shell reports for Ctrl-C.
			res.ExitCode = 130
			res.Error = cancelledText(reason)
			// The leader is gone; the group may not be (a shell that exited
			// while a grandchild still runs). Same sweep the timeout does.
			killProcessTree(c)
		} else if ctx.Err() != nil {
			res.Error = fmt.Sprintf("timed out after %s", timeout)
			res.ExitCode = -1
			// Confinement: kill the whole process group so detached
			// grandchildren don't outlive the command (unix).
			killProcessTree(c)
		} else {
			var ee *exec.ExitError
			if errors.As(runErr, &ee) {
				res.ExitCode = ee.ExitCode()
			} else {
				res.Error = runErr.Error()
				res.ExitCode = 127
			}
		}
	}
	// Belt and braces: a Go error string can quote argv (not env values, but
	// the scrubber is cheap and the error text leaves the machine).
	res.Error = scrub.ScrubText(res.Error)
	return res
}

// cancelledResult is what a command that was stopped reports. 130 is the shell's
// Ctrl-C status, and the error says who ended it; nothing here invents a
// command's own exit code.
func cancelledResult(reason string) protocol.ExecResult {
	return protocol.ExecResult{ExitCode: 130, Error: cancelledText(reason)}
}

func cancelledText(reason string) string {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return "cancelled"
	}
	return reason
}

func handleExec(conn *protocol.WSConn, env protocol.Envelope, sem chan struct{}, reg *execRegistry, ctl *sessionCtl) {
	// Registered before the command starts (and before it waits for a slot), so
	// an "exec_cancel" frame or a dropped connection can still prevent it.
	ctrl := &execCancel{}
	reg.add(env.ReqID, ctrl)
	defer reg.remove(env.ReqID)

	ctl.announce("exec: %q", scrubTrace(activeSecrets(), describePayloadCommand(env.Payload)))
	res := runCommandResult(env.Payload, sem, ctrl)
	// A refused-because-missing secret re-announces: the store may have
	// changed since the last announce, and the control plane's name list
	// should catch up before the next attempt.
	if isSecretsRefusal(res) {
		announceSecrets(conn, activeSecrets())
	}
	ctl.announce("exec: exit %d", res.ExitCode)
	replyExec(conn, env.ReqID, res)
}

// describeCommandText renders a command for the temporary session's console.
// Display only — the caller quotes it, and nothing in the agent reads it back:
// what runs is decided by the payload and the two policy layers, not by this.
func describeCommandText(command string, argv []string) string {
	if len(argv) > 0 {
		return strings.Join(argv, " ")
	}
	return command
}

// describePayloadCommand is a lenient parse purely for the console trace. A
// payload that will not parse is named as such here and refused by
// runCommandResult, so the two cannot appear to disagree about what happened.
func describePayloadCommand(payload []byte) string {
	var cmd protocol.ExecCommand
	if err := json.Unmarshal(payload, &cmd); err != nil {
		return "(unparseable exec payload)"
	}
	return describeCommandText(cmd.Command, cmd.Argv)
}

// handleUpdate was removed: the control plane no longer pushes agent
// binaries. Updates are the distribution points' job (apt/rpm/apk for the
// Linux packages, winget/MSI for Windows, brew for macOS) — a supervisor
// (systemd unit, OpenRC script, Windows service) restarts the upgraded
// binary the same way it supervises the old one, on "failure" only, so
// exit 0 still means stop. Removing the push also removes what it could
// do: a signed manifest was wire-integrity only, and a hostile control
// plane or database could push any correctly signed binary anyway, while
// a captured manifest replayed forever (the anti-rollback gap).

// parsePubKey hex-decodes an ed25519 public key, rejecting wrong-length
// input (ed25519.Verify panics on anything that is not 32 bytes).
func parsePubKey(hexKey string) (ed25519.PublicKey, bool) {
	b, err := hex.DecodeString(hexKey)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, false
	}
	return ed25519.PublicKey(b), true
}

// filteredEnv strips this agent's own MACH_* control variables from the
// environment every executed command inherits.
func filteredEnv() []string {
	out := make([]string, 0, len(os.Environ()))
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "MACH_") {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func urlQueryEscape(s string) string {
	return url.QueryEscape(s)
}

func helloMessage(name, nonce string) string { return name + "|" + nonce }

func wsURL(server string) string {
	s := server
	if len(s) > 7 && s[:7] == "http://" {
		return "ws://" + s[7:]
	}
	if len(s) > 8 && s[:8] == "https://" {
		return "wss://" + s[8:]
	}
	return "wss://" + s
}

func replyExec(conn *protocol.WSConn, reqID string, res protocol.ExecResult) {
	// protocol.MarshalResult, not json.Marshal: the same encoding has to be used
	// where the result is sealed (handleSealedExec), and encoding/json's HTML
	// escaping would inflate the output on both paths.
	payload, err := protocol.MarshalResult(res)
	if err != nil {
		log.Printf("agent: failed to encode exec_result: %v", err)
		return
	}
	if err := conn.WriteEnvelope(protocol.Envelope{Type: "exec_result", ReqID: reqID, Payload: payload}); err != nil {
		log.Printf("agent: failed to send exec_result: %v", err)
	}
}
