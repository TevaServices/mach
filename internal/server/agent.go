package server

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/TevaServices/mach/internal/broker"
	"github.com/TevaServices/mach/internal/protocol"
	"github.com/TevaServices/mach/internal/store"
)

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func readJSON(r *http.Request, v any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	return dec.Decode(v)
}

// ---- POST /v1/pair/start  (agent, unauthenticated but ungranted) ----

func (s *Server) handlePairStart(w http.ResponseWriter, r *http.Request) {
	if s.pairStarts.record(s.clientIP(r)) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many pairing attempts; try later"})
		return
	}
	var req protocol.PairStartReq
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad json"})
		return
	}
	if err := validPubKey(req.PubKey); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if existing, _ := s.st.MachineByPubKey(req.PubKey); existing != nil && !existing.Revoked {
		// A revoked machine is NOT refused here: re-enrolling is how it comes
		// back, and the pairing is the operator-gated path for that. An actively
		// enrolled key is still refused.
		//
		// The machine name is deliberately not echoed back: this endpoint is
		// unauthenticated, so anyone holding a public key (an agent's key is
		// not a secret once it has been used anywhere) could otherwise confirm
		// which machine it belongs to. The agent already knows its own name.
		writeJSON(w, http.StatusConflict, map[string]string{"error": "this agent key is already enrolled; delete the existing machine to re-enroll it"})
		return
	}
	id, token, code, err := s.st.CreatePairing(req.PubKey, req.Hostname, req.OS, req.Arch, req.AgentVer, s.pairingTTL)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "store error"})
		return
	}
	s.logf("pair start: id=%q host=%q", id, req.Hostname)
	// code goes ONLY to the agent console (never into the QR); the phone
	// must type it blind — that's the anti-QR-theft property.
	writeJSON(w, http.StatusOK, protocol.PairStartResponse{
		PairID:  id,
		Token:   token,
		Code:    code,
		Expires: time.Now().UTC().Add(s.pairingTTL).Format(time.RFC3339),
	})
}

func validPubKey(pk string) error {
	if len(pk) != 64 {
		return errors.New("pub_key must be 64 hex chars (ed25519)")
	}
	_, err := hex.DecodeString(pk)
	return err
}

// validX25519Key checks an E2E public key (64 hex chars; also rejects the
// all-zero key, which has no DH strength).
func validX25519Key(pk string) error {
	if len(pk) != 64 {
		return errors.New("must be 64 hex chars (x25519)")
	}
	b, err := hex.DecodeString(pk)
	if err != nil {
		return err
	}
	var allZero = true
	for _, c := range b {
		if c != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return errors.New("all-zero key rejected")
	}
	return nil
}

// ---- POST /v1/pair/status  (agent polls while waiting for approval) ----

func (s *Server) handlePairStatus(w http.ResponseWriter, r *http.Request) {
	// Token lookups hash candidates per request; keep the per-IP rate
	// bounded (generous: real agents poll every ~2s).
	if s.pairLookups.record(s.clientIP(r)) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many requests"})
		return
	}
	var req protocol.PairStatusReq
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad json"})
		return
	}
	p, err := s.st.PairingByToken(req.Token)
	if err != nil || p == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown pairing"})
		return
	}
	resp := protocol.PairStatusResponse{State: s.st.PairingState(p)}
	if resp.State == "approved" && p.Name != "" {
		resp.Machine = p.Name
	}
	writeJSON(w, http.StatusOK, resp)
}

// ---- POST /v1/register/apikey  (headless enrollment; requires an enroll-scoped key) ----

func (s *Server) handleRegisterAPIKey(w http.ResponseWriter, r *http.Request) {
	// Every other bearer surface counts failed attempts against the source
	// (see authConsole); this one did not, so the documented "auth-failure rate
	// limit" control simply did not cover it. The keys are 192-bit and guessing
	// one is not a real attack, but a limit that a caller cannot rely on being
	// everywhere is one an operator has to remember the exceptions to.
	ip := s.clientIP(r)
	if s.authFails.blocked(ip) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many failed auth attempts"})
		return
	}
	var req protocol.RegisterAPIKeyReq
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad json"})
		return
	}
	ok, _, scopes, keyOrg, err := s.st.APIKeyExists(strings.TrimSpace(req.APIKey))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "store error"})
		return
	}
	if !ok || !hasScope(scopes, "enroll") {
		s.authFails.record(ip)
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "invalid api key"})
		return
	}
	if err := validPubKey(req.PubKey); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	// Optional E2E key: 64 hex chars when present.
	pubE2E := strings.TrimSpace(req.PubE2E)
	if pubE2E != "" {
		if err := validX25519Key(pubE2E); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "pub_e2e: " + err.Error()})
			return
		}
	}
	name := strings.TrimSpace(req.Name)
	// Tenancy: an enroll key is bound to ONE org, and the machine it enrolls
	// belongs to that org — the name must carry the key's own prefix. This is
	// the redefinition of the old "any configured org" rule: before, the org
	// was whatever the caller typed; now it is a property of the credential,
	// which is what makes enrollment tenant-scoped rather than org-suggested.
	// A key minted before bindings (org "") keeps the old rule, with the org
	// taken from the name for the row.
	org := keyOrg
	if org == "" {
		resolved, ok := s.resolveOrgForName(name)
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name must be org-prefixed (<org>-<machine>, letters/digits/hyphen, machine part 1-48 chars) for a configured org"})
			return
		}
		org = resolved
	} else if !store.ValidOrgName(org, name) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "this enrollment key is bound to org \"" + org + "\" — the machine name must be " + org + "-<machine> (letters/digits/hyphen, machine part 1-48 chars)"})
		return
	}
	if status, msg := s.enrollmentRefusal(name, req.PubKey); status != 0 {
		writeJSON(w, status, map[string]string{"error": msg})
		return
	}
	// Create, or take over a revoked or temporary row that is enrolling again.
	// The flag travels with the enrollment, so a permanent enrollment clears a
	// temporary row's flag: that is what "recorded as permanent" means here.
	// A takeover keeps the row's stored org (the canonical name is unchanged,
	// so its org is too); only a fresh insert writes the binding.
	took, err := s.st.ReenrollMachine(name, req.PubKey, req.Hostname, req.OS, req.Arch, req.AgentVer, pubE2E, req.Temporary)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "store error"})
		return
	}
	if !took {
		if err := s.st.CreateMachine(name, req.PubKey, req.Hostname, req.OS, req.Arch, req.AgentVer, pubE2E, req.Temporary, org); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "store error"})
			return
		}
		s.logf("api-key enrollment: machine=%s host=%q temporary=%v org=%q", name, req.Hostname, req.Temporary, org)
	} else {
		s.logf("api-key re-enrollment: took over machine=%s host=%q temporary=%v", name, req.Hostname, req.Temporary)
	}
	writeJSON(w, http.StatusOK, map[string]string{"ok": "enrolled", "machine": name, "org": org, "server_key": s.serverKeyHex})
}

// enrollmentRefusal is why an enrollment must be refused, or (0, "") to proceed.
//
// Two rules, and together they are the whole policy:
//
//   - An ACTIVELY enrolled, PERMANENT machine is never displaced. Not its name,
//     not its key. This keeps the name-conflict rejection that stops an
//     operator's typo (or a hostile enrollee) from taking over a working agent.
//   - A REVOKED machine may be revived by enrolling again. That is what makes
//     revocation a forced re-enrollment rather than a permanent ban: the agent
//     self-retires, the name and key stay reserved, and the machine comes back
//     only through a fresh enrollment — which needs an enroll key or a phone
//     approval, so it is still operator-gated.
//   - A TEMPORARY machine may be taken over too. Its record belongs to a session
//     rather than to a machine, so the next run of that session reuses the name
//     without the operator revoking or deleting anything first — which matters
//     because a session revokes itself on the way out but may not get the chance.
//
// The takeover is guarded in SQL too (store.reenroll matches only revoked or
// temporary rows), so this check is about the message a caller gets, not about
// the property holding.
func (s *Server) enrollmentRefusal(name, pubkey string) (int, string) {
	byKey, err := s.st.MachineByPubKey(pubkey)
	if err != nil {
		return http.StatusInternalServerError, "store error"
	}
	if byKey != nil && !byKey.Revoked {
		return http.StatusConflict, "already enrolled as " + byKey.Name
	}
	// The presented key belongs to a revoked machine, and it may only come back
	// under that machine's own name: reviving a *different* row with it would
	// violate the unique key constraint, and there is no honest resolution to
	// offer — so name the machine the key belongs to instead of surfacing a
	// driver error.
	if byKey != nil && byKey.Name != name {
		return http.StatusConflict, "this key belongs to revoked machine " + byKey.Name +
			" — enroll under that name, or delete that machine first"
	}
	byName, err := s.st.MachineByName(name)
	if err != nil {
		return http.StatusInternalServerError, "store error"
	}
	if byName == nil {
		return 0, ""
	}
	// Revoked or temporary rows may be taken over (see store.reenroll); anything
	// else is a live machine whose name is its own.
	if !byName.Revoked && !byName.Temporary {
		return http.StatusConflict, "machine name already taken — pick a new name (e.g. " + name + "-2)"
	}
	return 0, ""
}

// ---- GET /v1/agent/ws  (agent main connection; identity via ed25519) ----

// handleAgentWS is the agent's main connection. It authenticates the machine
// with an ed25519 signature over a per-connection challenge, and it says nothing
// that depends on which machine was asked for until that signature has verified.
//
// That ordering IS the control. The name arrives in the query string from an
// unauthenticated caller, so the lookup used to answer a different question than
// the one it was meant to: a known name was sent a challenge, an unknown one got
// silence, and a revoked one got an explicit frame — all before any
// authentication. A trivial WebSocket client could therefore enumerate a fleet's
// org-prefixed hostnames, which is exactly the reconnaissance a targeted
// attacker wants, and the route had no rate limit. The comment here said this
// must not be "an oracle for distinguishing known machine from unknown" while
// the code did precisely that.
//
// So the socket is upgraded, the same challenge goes out, and the client's hello
// is read and verified before the name is resolved. An unauthenticated caller
// gets one answer — a challenge, then silence — whatever name it tries, which is
// nothing it did not already know. A revoked machine still learns it is revoked,
// because retiring is what revocation means and it is the only way the agent
// stops; it learns it by proving it holds the machine's key, so the disclosure
// reaches exactly the party that already had the answer.
func (s *Server) handleAgentWS(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")

	// Failed dials are counted against their source; a dial that authenticates
	// is not. The silence below removes the oracle but not the cost of asking,
	// and an enumerator is by definition a client that never authenticates — so
	// the budget is spent by exactly the traffic with no other reason to be here.
	// A real fleet behind one address is unaffected: its agents succeed and are
	// never counted. The one honest failure is a machine deleted from the fleet,
	// whose agent retries on a backoff capped at two minutes — a few dials an
	// hour, against a limit an order of magnitude above that.
	ip := s.clientIP(r)
	if s.agentDials.blocked(ip) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{
			"error": "too many failed agent connections from this address; try again later"})
		return
	}
	// fail records one unauthenticated dial. Every path that ends without a
	// verified hello calls it, so "which answers cost the caller" has one home.
	fail := func() { s.agentDials.record(ip) }

	ws, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	conn := protocol.NewWSConn(ws)
	defer conn.Close()

	// Pre-auth window: bounded frames and a hard deadline to finish hello,
	// so an unauthenticated client can neither buffer an unbounded frame
	// nor hold a connection open indefinitely.
	ws.SetReadLimit(64 << 10)
	_ = ws.SetReadDeadline(time.Now().Add(15 * time.Second))

	// Replay-proof hello: server sends a random challenge; the agent signs
	// name|challenge. Captured hellos are worthless on other connections — and
	// this frame is byte-identical for every name in the query string, which is
	// what makes the lookup below unobservable.
	nonce := store.RandToken(32)
	if err := conn.WriteEnvelope(protocol.Envelope{Type: "hello", ReqID: nonce}); err != nil {
		return
	}
	env, err := conn.ReadEnvelope()
	if err != nil || env.Type != "hello" {
		fail()
		return
	}
	var hr protocol.HelloRequest
	if err := json.Unmarshal(env.Payload, &hr); err != nil {
		fail()
		return
	}

	// Resolve the name only now, after the caller has committed to an identity.
	// Every failure from here is the same silence and the same budget, so no
	// answer can be read off the response until the signature has verified.
	machine, err := s.st.MachineByName(name)
	if err != nil || machine == nil {
		fail()
		return
	}
	if hr.PubKey != machine.PubKey || hr.Name != machine.Name || verifyAgentHello(machine.PubKey, hr, nonce) != nil {
		fail()
		return
	}
	if machine.Revoked {
		// The signature verified against the revoked row's own key, so this says
		// nothing to anyone who does not already hold it — and the machine's
		// agent has to hear it, because retiring is what revocation means. Sent
		// as a hello_result rather than the bare frame the live path uses: this
		// is the reply to a hello, and the agent maps this error string back to
		// errRevoked (which is what makes it exit 0 instead of reconnecting).
		_ = conn.WriteEnvelope(protocol.Envelope{Type: "hello_result",
			Payload: mustJSON(protocol.HelloResponse{OK: false, Error: "revoked"})})
		return
	}

	// Mutual authentication: sign the challenge with this control plane's
	// identity key. The agent verifies against the key it pinned at
	// enrollment, so a hijacked TLS layer cannot impersonate the server.
	resp := protocol.HelloResponse{OK: true, ServerAuth: "v1 " + base64.StdEncoding.EncodeToString(ed25519.Sign(s.serverPriv, []byte("server|"+nonce)))}
	if err := conn.WriteEnvelope(protocol.Envelope{Type: "hello_result", Payload: mustJSON(resp)}); err != nil {
		return
	}

	// Authenticated: exec_result frames carry up to 2×8 MiB of output plus
	// JSON overhead; raise the frame cap accordingly.
	ws.SetReadLimit(40 << 20)

	ac := &broker.AgentConn{Name: machine.Name, Org: machine.Org, Conn: conn, LastSeen: time.Now(), Hostname: hr.Hostname, OS: hr.OS, Arch: hr.Arch, AgentVer: hr.AgentVer}
	s.br.Add(ac)
	defer func() {
		// Order matters: stop new dispatches first, then tell the ones already
		// waiting that their answer can no longer arrive. The agent cancels its
		// own in-flight work on the same event (internal/agent/execcancel.go),
		// but this side cannot see that, so the waiting callers are told the
		// fate is unknown rather than kept until the command's timeout.
		s.br.Remove(ac)
		s.failPendingFor(ac.Name, "agent disconnected before the command reported a result")
	}()

	_ = s.st.UpdateMachineMeta(machine.ID, hr.Hostname, hr.OS, hr.Arch, hr.AgentVer)

	// Mirror the fleet-wide exec rules onto the machine, unconditionally and
	// including when there are none. A sealed command is only readable on the
	// machine, so that is where the fleet block list has to run; and an empty
	// ruleset is a real instruction ("stop enforcing what you were sent
	// before"), which is why this is not skipped when the policy is empty.
	//
	// Note this is NOT gated on the operator's soft block, deliberately. A policy
	// frame is control-plane configuration, not a command: a blocked machine must
	// still hold current rules, or the moment it is unblocked it would enforce a
	// stale list against sealed commands it decrypts. Block gates commands, not
	// configuration.
	s.pushFleetPolicy(ac)

	// Keepalive, server side. The agent pings every 30s and gorilla answers
	// silently — but those pings are control frames this read loop never sees,
	// so the read deadline the pump sets below was refreshed only by data
	// frames, which an idle fleet never sends. Every idle agent connection was
	// therefore cut at exactly 90s and reconnected forever (seen in production
	// as close 1006 on a fixed period, both flapping machines alike). Mirror of
	// the console stream's keepalive, with the same intervals: this pinger
	// provokes pongs, and the pong (or any data frame) refreshes the deadline —
	// so a healthy idle agent never trips it, and a dead or black-holed one is
	// still detected within agentIdleTimeout.
	pingDone := make(chan struct{})
	defer close(pingDone)
	ws.SetPongHandler(func(string) error {
		return ws.SetReadDeadline(time.Now().Add(agentIdleTimeout))
	})
	go startPings(conn.Ping, agentPingInterval, pingDone)

	// Pump: read envelopes from the agent until it disconnects.
	for {
		_ = ws.SetReadDeadline(time.Now().Add(agentIdleTimeout))
		env, err := conn.ReadEnvelope()
		if err != nil {
			return
		}
		switch env.Type {
		case "exec_result":
			s.completeExec(env, machine.Name)
		case "policy_ack":
			s.recordPolicyAck(machine.Name, env)
		case "stream_out", "stream_end":
			// A streaming console session's output, tagged with the session ID
			// the console's handler put on the frame. Routed only when the
			// session is bound to *this* machine: the session ID is random, but
			// a machine must not be able to write output into a session it does
			// not own.
			if t := s.br.StreamTarget(env.ReqID); t != nil && t.Name == machine.Name {
				s.br.SendToStream(env.ReqID, env)
			} else {
				s.logf("agent %q sent a stream frame for an unbound session", machine.Name)
			}
		case "secrets_announce":
			// The machine's own names list: registry input, org-stamped from
			// the row (internal/server/secrets.go).
			s.handleSecretsAnnounce(machine.Name, env, conn)
		case "secret_push_result":
			var res protocol.SecretPushResult
			if json.Unmarshal(env.Payload, &res) == nil {
				s.completePushWaiter(env.ReqID, machine.Name, &res, nil, nil)
			}
		case "secret_list_result":
			var res protocol.SecretListResult
			if json.Unmarshal(env.Payload, &res) == nil {
				s.completePushWaiter(env.ReqID, machine.Name, nil, &res, nil)
			}
		case "secret_delete_result":
			var res protocol.SecretDeleteResult
			if json.Unmarshal(env.Payload, &res) == nil {
				s.completePushWaiter(env.ReqID, machine.Name, nil, nil, &res)
			}
		case "retire":
			s.handleSelfRetire(machine.Name)
		case "ping":
			_ = conn.WriteEnvelope(protocol.Envelope{Type: "pong"})
		default:
			s.logf("agent %s sent unknown frame %q", machine.Name, env.Type)
		}
	}
}

// handleSelfRetire retires a machine at its own request, for a temporary session
// cleaning up on the way out.
//
// Only a TEMPORARY enrollment may do this. Its record belongs to a session
// rather than to a machine, so retiring is the session removing itself; a
// permanent agent must not be able to retire a machine the operator expects to
// stay, and that case is refused and logged rather than obeyed. The capability is
// also scoped by construction — the name is the connection's own, taken from the
// authenticated handshake, so an agent can retire itself and nothing else.
//
// It re-reads the row rather than trusting the flag seen at connect: the question
// is what this enrollment is *now*, and a session that was re-enrolled
// permanently mid-connection must not still be able to retire itself.
func (s *Server) handleSelfRetire(name string) {
	m, err := s.st.MachineByName(name)
	if err != nil || m == nil {
		return
	}
	if !m.Temporary {
		s.logf("agent %q asked to retire itself but is a permanent enrollment — refusing", name)
		return
	}
	// revokeMachine writes the flag, sends the terminal frame and closes the
	// socket, which is exactly what a retirement is; the agent is exiting anyway.
	if err := s.revokeMachine(name, false); err != nil {
		s.logf("agent %q self-retire failed: %v", name, err)
		return
	}
	s.clearSessionApprovals(name)
	s.logf("machine %q retired itself (temporary session ended)", name)
}

// pushQueuedUpdate was removed with the update push channel: agent binaries
// are updated through the distribution points (apt/rpm/apk, winget/MSI, brew),
// not through the control plane.

// verifyAgentHello checks the ed25519 signature over (name|nonce). The
// nonce is unique per connection, so captured hellos can't be replayed.
func verifyAgentHello(pubHex string, hr protocol.HelloRequest, nonce string) error {
	pub, err := hex.DecodeString(pubHex)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("bad key")
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(hr.Auth, "v1 "))
	if err != nil {
		return err
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), []byte(helloMessage(hr.Name, nonce)), sig) {
		return errors.New("signature mismatch")
	}
	return nil
}

func helloMessage(name, nonce string) string { return name + "|" + nonce }

// verifyClaimAuth reports whether a claim is signed by the key it presents.
//
// The signature is checked against the key *in the request*, not against the
// pairing's — that is what makes it a proof of possession rather than a
// comparison of public strings. The caller then requires the two to be the same
// key, which is the separate question of whether this signer is the one the
// pairing was opened for.
func verifyClaimAuth(req protocol.PairClaimRequest) bool {
	pub, err := hex.DecodeString(req.PubKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(req.Auth, "v1 "))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pub), []byte(protocol.ClaimMessage(req.Token)), sig)
}

func mustJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

// ---- POST /v1/pair/claim  (agent completes enrollment after phone approval) ----

func (s *Server) handlePairClaim(w http.ResponseWriter, r *http.Request) {
	var req protocol.PairClaimRequest
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad json"})
		return
	}
	p, err := s.st.PairingByToken(req.Token)
	if err != nil || p == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown pairing"})
		return
	}
	// Proof of possession, before anything that could act on the pairing.
	//
	// The claim used to be a statement by whoever held the token: the machine's
	// *public* key is not a secret once it has been used anywhere, so an
	// attacker holding the token and that public key could claim the pairing
	// first and choose the row's `pub_e2e` and `temporary`. The real agent's
	// claim then still succeeded (it takes the idempotent "already enrolled"
	// path), so the damage was quiet rather than loud: sealed commands sealed to
	// a key the machine cannot open, every console pinning that key, and a row
	// marked temporary that the next enrollment may take over. Requiring a
	// signature over the pairing token makes the claim a statement by the
	// machine, and nothing a token holder can forge.
	//
	// Before the pubkey match below, because possession is the stronger fact:
	// a caller who signs correctly and still does not match the row is a real
	// conflict, while a caller who cannot sign has nothing to say about it.
	if !verifyClaimAuth(req) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "claim is not signed by the key it claims"})
		return
	}
	if p.PubKey != req.PubKey {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "key does not match pairing"})
		return
	}
	pubE2E := strings.TrimSpace(req.PubE2E)
	if pubE2E != "" {
		if err := validX25519Key(pubE2E); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "pub_e2e: " + err.Error()})
			return
		}
	}
	state := s.st.PairingState(p)
	if state != "approved" {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "pairing not approved (state: " + state + ")"})
		return
	}
	if existing, _ := s.st.MachineByPubKey(p.PubKey); existing != nil && !existing.Revoked {
		// Idempotent re-claim: this key is already enrolled. Reporting success
		// rather than a conflict keeps a lost response from looking like a
		// failure to an agent that is retrying.
		writeJSON(w, http.StatusOK, map[string]string{"ok": "enrolled", "machine": existing.Name, "org": existing.Org, "server_key": s.serverKeyHex})
		return
	}
	// A revoked machine may come back through a fresh enrollment — but only under
	// its own name, so the pairing's name is checked here rather than left to the
	// unique constraint inside ConsumePairing.
	if status, msg := s.enrollmentRefusal(p.Name, p.PubKey); status != 0 {
		writeJSON(w, status, map[string]string{"error": msg})
		return
	}
	ok, err := s.st.ConsumePairing(p, pubE2E, req.Temporary)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "store error"})
		return
	}
	if !ok {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "pairing already claimed"})
		return
	}
	s.logf("pair claimed: machine=%q org=%q", p.Name, p.Org)
	writeJSON(w, http.StatusOK, map[string]string{"ok": "enrolled", "machine": p.Name, "org": p.Org, "server_key": s.serverKeyHex})
}

// ---- exec completion (called from the agent pump above) ----

type pendingExec struct {
	ch      chan execReply
	org     string // the machine's tenant, carried so the audit row records it
	machine string
	command string
	source  string
}

func (s *Server) completeExec(env protocol.Envelope, fromMachine string) {
	var res protocol.ExecResult
	var sealed string
	// The exit status the agent reported in the clear beside a sealed blob. It
	// stays nil when the agent did not report one (an agent older than the
	// field), so the audit row records no status rather than a fabricated 0.
	var sealedExit *int
	// Sealed reply (E2E): {"sealed_b64": "...", "exit_code": N} — plaintext
	// otherwise.
	var sealedMsg protocol.SealedExecResult
	if json.Unmarshal(env.Payload, &sealedMsg) == nil && sealedMsg.SealedB64 != "" {
		sealed = sealedMsg.SealedB64
		sealedExit = sealedMsg.ExitCode
	} else if err := json.Unmarshal(env.Payload, &res); err != nil {
		res = protocol.ExecResult{Error: "bad exec_result payload"}
	}
	s.pendMu.Lock()
	pe, ok := s.pending[env.ReqID]
	if ok && pe.machine != fromMachine {
		// Only the machine the exec was dispatched to may complete it.
		ok = false
	}
	if ok {
		delete(s.pending, env.ReqID)
	}
	s.pendMu.Unlock()
	if ok {
		select {
		case pe.ch <- execReply{Result: res, Sealed: sealed, SealedExit: sealedExit}:
		default:
		}
	}
}

// failPendingFor wakes every one-shot exec waiting on a machine whose agent
// connection just ended. The reply was tied to that connection, so it can never
// arrive: without this the caller waits out the command's full timeout (up to
// execJobTimeoutMax for a fire-and-poll job) for an answer that is already
// impossible. The agent cancels its own work on the same event, but the control
// plane cannot observe that, so the answer says the fate is unknown rather than
// claiming the command was stopped.
func (s *Server) failPendingFor(machine, reason string) {
	s.pendMu.Lock()
	var failed []*pendingExec
	for id, pe := range s.pending {
		if pe.machine != machine {
			continue
		}
		delete(s.pending, id)
		failed = append(failed, pe)
	}
	s.pendMu.Unlock()
	for _, pe := range failed {
		select {
		case pe.ch <- execReply{Failure: reason}:
		default:
		}
	}
}
