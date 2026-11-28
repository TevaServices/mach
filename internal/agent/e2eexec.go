package agent

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"

	"github.com/TevaServices/mach/internal/e2e"
	"github.com/TevaServices/mach/internal/protocol"
)

// handleExecFrame dispatches an exec envelope: sealed (E2E) or plaintext.
// In sealed mode the envelope payload is protocol.SealedExecCommand; the
// agent opens it with its X25519 key, executes, and seals the ExecResult
// back to the console's ephemeral reply key. The control plane relays
// ciphertext only.
func handleExecFrame(conn *protocol.WSConn, env protocol.Envelope, sem chan struct{}, reg *execRegistry, e2eKey *E2EKeyPair, ctl *sessionCtl) {
	var sealed protocol.SealedExecCommand
	if err := json.Unmarshal(env.Payload, &sealed); err == nil && sealed.SealedB64 != "" {
		handleSealedExec(conn, env, sealed, e2eKey, sem, reg, ctl)
		return
	}
	handleExec(conn, env, sem, reg, ctl)
}

func handleSealedExec(conn *protocol.WSConn, env protocol.Envelope, sealed protocol.SealedExecCommand, e2eKey *E2EKeyPair, sem chan struct{}, reg *execRegistry, ctl *sessionCtl) {
	// Cancellable from the moment it is known to be a one-shot command. The
	// frame is registered before the seal is opened so a cancel that arrives
	// during that work is not lost; nothing has run yet, and the cancel is
	// honoured before the command starts.
	ctrl := &execCancel{}
	reg.add(env.ReqID, ctrl)
	defer reg.remove(env.ReqID)
	inner, err := openSealedCommand(e2eKey, sealed)
	if err != nil {
		// Cannot read the command; tell the console in the clear only that
		// decryption failed (no content, since we have none) — but say why, since
		// the reason is about the envelope and not the command. "wrong machine"
		// and "the other end speaks a different format version" are the two that
		// happen in practice, and they have different fixes.
		replyExec(conn, env.ReqID, protocol.ExecResult{
			Error:    "e2e: sealed command failed to open: " + err.Error(),
			ExitCode: 126,
		})
		return
	}
	replyKey, err := hex.DecodeString(sealed.ReplyPub)
	if err != nil || len(replyKey) != 32 {
		replyExec(conn, env.ReqID, protocol.ExecResult{Error: "e2e: bad reply key", ExitCode: 126})
		return
	}
	// Run the opened command through the same policy/exec path. The inner
	// ExecCommand is re-marshaled into an envelope that handleExec parses;
	// reqID preserved so the result routes correctly.
	var cmd protocol.ExecCommand
	if err := json.Unmarshal(inner, &cmd); err != nil {
		replyExec(conn, env.ReqID, protocol.ExecResult{Error: "e2e: sealed payload not an ExecCommand", ExitCode: 126})
		return
	}
	cmdPayload, _ := json.Marshal(cmd)

	// Announced after opening, never before: the console trace is the *point* of
	// the temporary session, and a sealed command's text exists here and nowhere
	// else on this machine — the control plane relayed ciphertext it could not
	// read. So the operator watching their own box sees what was run on it.
	// The text is scrubbed against the locally stored secrets like every other
	// byte this agent sends out.
	store := activeSecrets()
	ctl.announce("exec (sealed): %q", scrubTrace(store, describeCommandText(cmd.Command, cmd.Argv)))

	// Execute with the standard path but capture the result for sealing.
	res := runCommandResult(cmdPayload, sem, ctrl)
	// A refused-because-missing secret re-announces: the store may have
	// changed since the last announce.
	if isSecretsRefusal(res) {
		announceSecrets(conn, store)
	}
	ctl.announce("exec (sealed): exit %d", res.ExitCode)

	// The same encoding the plaintext path uses, so a sealed result and an
	// unsealed one describe the output identically.
	resPayload, err := protocol.MarshalResult(res)
	if err != nil {
		replyExec(conn, env.ReqID, protocol.ExecResult{Error: "e2e: failed to encode result", ExitCode: 126})
		return
	}
	sealedRes, err := e2e.Seal(replyKey, resPayload)
	if err != nil {
		log.Printf("agent: e2e seal failed: %v", err)
		// Cannot seal — send a plaintext failure notice (no command output;
		// none was exposed) so the console doesn't hang.
		replyExec(conn, env.ReqID, protocol.ExecResult{Error: "e2e: failed to seal result", ExitCode: 126})
		return
	}
	// SealedB64 is base64 of the SealedMessage JSON (console OpenB64 decodes).
	// The exit status goes in the clear beside it — it is the one fact the relay
	// is meant to learn about a sealed command, and what its audit row records.
	// The error string deliberately does NOT: a policy refusal quotes the command
	// it refused, which is the text sealing exists to keep off the control plane.
	//
	// Take the address of a copy rather than of res.ExitCode: res is a local, but
	// sharing it with the struct being marshalled invites a later edit to mutate
	// one through the other.
	exitCode := res.ExitCode
	payload, _ := json.Marshal(protocol.SealedExecResult{SealedB64: stdBase64(sealedRes), ExitCode: &exitCode})
	_ = conn.WriteEnvelope(protocol.Envelope{Type: "exec_result", ReqID: env.ReqID, Payload: payload})
}

// openSealedCommand opens sealed_b64 with the agent's E2E private key and
// returns the inner ExecCommand JSON.
//
// It takes the keypair rather than a state directory: the key is all it needs,
// and passing it means a temporary session — which holds its key only in memory —
// can run a sealed command without ever writing one to disk.
func openSealedCommand(e2eKey *E2EKeyPair, sealed protocol.SealedExecCommand) ([]byte, error) {
	if e2eKey == nil {
		return nil, errors.New("this agent has no E2E key loaded — refusing a sealed command")
	}
	body, err := base64.StdEncoding.DecodeString(sealed.SealedB64)
	if err != nil {
		return nil, err
	}
	return e2e.Open(&e2eKey.Private, body)
}
