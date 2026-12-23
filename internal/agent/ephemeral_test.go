package agent

// Tests for the temporary session.
//
// The property under test is "nothing is written to disk", because that is what
// makes the mode temporary in the way that matters: Ctrl-C is a shutdown and
// running `mach` again enrolls from scratch. If a key or a config were written,
// the next run would silently reuse it and the session would be permanent in all
// but name.
//
// The other half of the property, tested by construction here and by the caller
// in cmd/mach, is that the temporary path never touches the *installed* agent's
// state: it cannot read, re-key or delete an enrollment the packaged service
// (the distribution packages own service registration since #40) runs on.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/TevaServices/mach/internal/protocol"
)

// fakePlane approves a pairing immediately, so the QR flow completes without a
// phone. It records the pubkeys the agent presented, so the test can prove the
// in-memory identity is the one that was enrolled.
func fakePlane(t *testing.T) (*httptest.Server, *struct {
	pub, pubE2E, name string
	claimSigned       bool
}) {
	t.Helper()
	got := &struct {
		pub, pubE2E, name string
		claimSigned       bool
	}{}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/pair/start", func(w http.ResponseWriter, r *http.Request) {
		var req protocol.PairStartReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		got.pub, got.pubE2E = req.PubKey, req.PubE2E
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(protocol.PairStartResponse{
			PairID: "p1", Token: "tok", Code: "CODE", Expires: "2030-01-01T00:00:00Z",
		})
	})
	mux.HandleFunc("/v1/pair/status", func(w http.ResponseWriter, r *http.Request) {
		// Approved on the first poll: no waiting, no phone.
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(protocol.PairStatusResponse{State: "approved", Machine: "bcross-web"})
	})
	mux.HandleFunc("/v1/pair/claim", func(w http.ResponseWriter, r *http.Request) {
		var req protocol.PairClaimRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		got.name = req.Name
		// Verify the claim's signature the way the control plane does, against
		// the key the agent presented at pair/start and with the shared message.
		// This is the seam that matters: the agent half of the signature is only
		// exercised end to end here and in scripts/e2e.sh, so a change to either
		// side has to fail in one of them.
		got.claimSigned = claimSignatureVerifies(got.pub, req)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"ok": "enrolled", "machine": "bcross-web", "server_key": "deadbeef",
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, got
}

// A successful temporary enrollment writes nothing at all — not the identity key,
// not the E2E key, not the config. That is the whole difference from
// `mach register`, and the reason a second run re-enrolls.
func TestTemporaryEnrollmentKeepsEverythingInMemory(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MACH_STATE_DIR", dir)
	srv, got := fakePlane(t)

	id, err := NewIdentity()
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	e2eKey, err := NewE2EKeyPair()
	if err != nil {
		t.Fatalf("e2e key: %v", err)
	}
	cfg, err := registerQRCore(srv.URL, "bcross", id, e2eKey, true)
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	// The enrollment is real: the control plane saw this process's in-memory keys.
	if cfg.Name != "bcross-web" || cfg.Server != srv.URL || cfg.ServerKey != "deadbeef" {
		t.Fatalf("config wrong: %+v", cfg)
	}
	if got.pub != id.PubHex {
		t.Fatalf("enrolled key %q is not the in-memory identity %q", got.pub, id.PubHex)
	}
	if got.pubE2E != e2eKey.PublicKeyHex() {
		t.Fatalf("registered an E2E key that is not the in-memory one")
	}
	// And the claim proved possession of that identity: the same in-memory
	// private key the control plane will later authenticate this machine's
	// connection with. Without it the control plane refuses the claim, so a
	// temporary session that could not sign would never enroll at all.
	if !got.claimSigned {
		t.Fatal("the temporary session completed a pairing without proving it holds the key")
	}

	// And the state directory is untouched — the point of the whole mode.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read state dir: %v", err)
	}
	if len(entries) != 0 {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("the temporary session wrote to the state dir: %v", names)
	}
}

// The persistent path still writes, so the test above is about the ephemeral
// path and not about enrollment having stopped persisting altogether.
func TestPersistentRegistrationStillWrites(t *testing.T) {
	dir := t.TempDir()
	srv, _ := fakePlane(t)

	if _, err := RegisterQR(srv.URL, "bcross", dir); err != nil {
		t.Fatalf("register: %v", err)
	}
	for _, f := range []string{"agent.key", "e2e.key", "config.json"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Fatalf("persistent registration did not write %s: %v", f, err)
		}
	}
}

// A temporary session must not disturb an installed agent: it neither reads nor
// writes that state, so the installed agent's packaged service survives
// someone typing `mach` on the same host.
func TestTemporarySessionLeavesAnInstalledEnrollmentAlone(t *testing.T) {
	dir := t.TempDir()
	srv, _ := fakePlane(t)

	// Install this host.
	if _, err := RegisterQR(srv.URL, "bcross", dir); err != nil {
		t.Fatalf("register: %v", err)
	}
	before, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	keyBefore, err := os.ReadFile(filepath.Join(dir, "agent.key"))
	if err != nil {
		t.Fatalf("read key: %v", err)
	}

	// Now run a temporary enrollment against the same state dir. It uses its own
	// in-memory keys and never consults the directory.
	id, _ := NewIdentity()
	e2eKey, _ := NewE2EKeyPair()
	if _, err := registerQRCore(srv.URL, "bcross", id, e2eKey, true); err != nil {
		t.Fatalf("temporary register: %v", err)
	}

	after, _ := os.ReadFile(filepath.Join(dir, "config.json"))
	keyAfter, _ := os.ReadFile(filepath.Join(dir, "agent.key"))
	if string(before) != string(after) {
		t.Fatal("a temporary session changed an installed agent's config")
	}
	if string(keyBefore) != string(keyAfter) {
		t.Fatal("a temporary session changed an installed agent's key")
	}
}

// The console trace, driven through the real command path: a temporary session
// prints one quoted line when a command arrives and one when it finishes.
//
// Quoting is the security-relevant half. The command text comes from the control
// plane, and a command carrying a newline must not be able to print a second
// line of this machine's console that reads like mach's own — so the test runs a
// command with a newline in it and counts the lines that came out.
func TestTemporarySessionTracesTheCommandsItRuns(t *testing.T) {
	globalPolicy.install("")
	conn, peer := streamPipe(t)

	// dash/sh interprets \n in an echo argument, so the command carries a
	// literal newline the shell turns into a second line. PowerShell (the
	// Windows shell) has no backslash escapes in an echo argument — use its
	// statement separator, which yields the same two lines and the same one
	// quoted trace line. The timeout is generous on purpose: powershell.exe
	// cold-starts slowly on CI runners, and the point is the trace, not the
	// timer.
	cmd := "echo traced\necho forged"
	if runtime.GOOS == "windows" {
		cmd = "echo traced; echo forged"
	}
	timeout := 5
	if runtime.GOOS == "windows" {
		timeout = 60
	}
	payload, _ := json.Marshal(protocol.ExecCommand{Command: cmd, Timeout: timeout})
	got := captureStdout(t, func() {
		handleExec(conn, protocol.Envelope{Type: "exec", ReqID: "trace-1", Payload: payload},
			make(chan struct{}, 1), nil, newSessionCtl())
	})

	// The command still ran and still answered: tracing is a side channel, not a
	// replacement for the protocol.
	env := readEnvelope(t, peer)
	if env.Type != "exec_result" {
		t.Fatalf("reply frame = %q, want exec_result", env.Type)
	}
	var res protocol.ExecResult
	if err := json.Unmarshal(env.Payload, &res); err != nil {
		t.Fatalf("exec_result payload: %v", err)
	}
	if !strings.Contains(res.Stdout, "traced") || !strings.Contains(res.Stdout, "forged") {
		t.Errorf("stdout = %q, want both echoed lines", res.Stdout)
	}

	if !strings.Contains(got, fmt.Sprintf("mach: exec: %q", cmd)) {
		t.Errorf("trace = %q, want the command quoted on one line", got)
	}
	if !strings.Contains(got, "mach: exec: exit 0") {
		t.Errorf("trace = %q, want the exit status reported", got)
	}
	// Exactly two lines: the command's own newline was escaped, not printed.
	if n := strings.Count(got, "\n"); n != 2 {
		t.Errorf("trace has %d lines, want 2 — a command forged an extra console line:\n%s", n, got)
	}
}

// Only a temporary session traces: the permanent agent passes a nil *sessionCtl,
// a session that is already shutting down has said its farewell already, and the
// service's non-tracing ctl (service_windows.go) has nowhere to print to.
func TestAnnounceIsSilentWithoutALiveTemporarySession(t *testing.T) {
	got := captureStdout(t, func() {
		var noSession *sessionCtl // the installed agent's case
		noSession.announce("exec: %q", "echo hi")

		stopped := newSessionCtl()
		stopped.shutDown()
		stopped.announce("exec: %q", "echo hi")

		quiet := &sessionCtl{done: make(chan struct{})} // the service's ctl
		quiet.announce("exec: %q", "echo hi")
	})
	if got != "" {
		t.Errorf("something with no console to trace to printed %q", got)
	}
}

// The temporary console drops routine agent-journal lines but keeps warnings
// and errors, so a policy that could not be read is never silently hidden.
func TestEphemeralLogFilter(t *testing.T) {
	var out bytes.Buffer
	f := ephemeralLogFilter{&out}
	for _, line := range []string{
		"agent: connected to https://s as \"x\" (control plane identity verified)\n",
		"agent: local exec policy: none configured (x absent)\n",
		"agent: fleet exec policy cleared\n",
		"agent: control plane acknowledged 0 secret name(s)\n",
	} {
		if _, err := f.Write([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	if out.Len() != 0 {
		t.Fatalf("routine info lines were not filtered: %q", out.String())
	}
	for _, line := range []string{
		"agent: local exec policy from x: ignored 1 rule line(s)\n",
		"agent: local exec policy: cannot read x\n",
		"agent: installing fleet policy failed: bad\n",
	} {
		if _, err := f.Write([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range []string{"ignored", "cannot read", "installing fleet policy failed"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("filter dropped a warning/error (%q): %q", want, out.String())
		}
	}
}

// The service's stop (sessionCtl.stop, service_windows.go) is the permanent
// agent's shutdown: it ends the session like an interrupt does, WITHOUT the
// retire frame (a stopped service is not a retired enrollment), and it must be
// idempotent — the SCM can deliver a stop and a shutdown to the same handler.
func TestSessionCtlStopEndsSessionWithoutRetiring(t *testing.T) {
	c := &sessionCtl{done: make(chan struct{})} // the service's non-tracing ctl
	c.stop()
	if !c.stopped() {
		t.Fatal("stop did not signal shutdown")
	}
	c.stop() // a second stop must not re-close the channel (would panic)
	if c.retiredEnrollment() {
		t.Fatal("a service stop retired the enrollment")
	}
}

// captureStdout runs fn with os.Stdout redirected to a pipe and returns what it
// wrote. The agent writes its console trace with fmt.Fprintf rather than through
// the logger, so there is no seam to inject — this is the seam.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	old := os.Stdout
	os.Stdout = w
	defer func() { os.Stdout = old }()

	fn()

	os.Stdout = old
	_ = w.Close()
	defer r.Close()
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	return buf.String()
}

// claimSignatureVerifies is the control plane's half of the claim check,
// written out here so the agent's half is tested against the same rule rather
// than against its own idea of it.
func claimSignatureVerifies(pubHex string, req protocol.PairClaimRequest) bool {
	pub, err := hex.DecodeString(pubHex)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(req.Auth, "v1 "))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pub), []byte(protocol.ClaimMessage(req.Token)), sig)
}
