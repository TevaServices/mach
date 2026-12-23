//go:build js && wasm

// Package main is the browser-side seal, compiled to WebAssembly for the
// control plane's web UI. It is the ONE seal implementation — internal/e2e —
// compiled for js/wasm, not a second implementation of the format: a page
// adding a secret from the admin UI runs the same bytes the agent runs, so a
// version field cannot quietly go missing on one side. Build it with
// `mise run wasm` (script: scripts/wasm-ensure.sh) — the artifact is a
// gitignored build output the server embeds at compile time, never
// committed. (The
// underscore in cmd/_uiseal keeps ./... from vetting or testing a main
// package that only exists for js/wasm; see doc.go on the non-wasm side.)
//
// It exposes two functions the page's secrets.js calls, and nothing else —
// and nothing here ever logs or otherwise exposes a value:
//
//	machSeal(recipientPubHex, name, org, value)
//	  → {sealed: "<base64>", error: ""}
//	machFingerprint(pubHex)
//	  → {fingerprint: "sha256:<16 hex>", error: ""}
//	machSealExec(recipientPubHex, requestJSON)
//	  → {sealed: "<base64>", e2e_pub: "<hex>", handle: "...", error: ""}
//	machOpenExec(handle, sealedB64)
//	  → {result: "<ExecResult JSON>", error: ""}
//
// The recipient key is the target machine's PUBLIC X25519 key. The value
// exists only inside this invocation's memory and inside the returned
// ciphertext: nothing in this program, the page, or the control plane reads
// it back — the same "output is data, never input" stance the fleet runs on.
package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"sync"
	"syscall/js"

	"github.com/TevaServices/mach/internal/e2e"
	"github.com/TevaServices/mach/internal/protocol"
)

// sealFn implements machSeal. The value is validated against the same rules
// the agent enforces at storage time (protocol.ValidSecretName /
// protocol.ValidSecretValue — one home, so the browser and the machine cannot
// disagree), then sealed to the machine's key exactly as a console does. The
// reply object carries an error STRING and never a value, for the same reason
// every refusal in the fleet is value-free by construction.
func sealFn(_ js.Value, args []js.Value) any {
	if len(args) != 4 {
		return errResult("machSeal expects (recipientPubHex, name, org, value)")
	}
	pub, err := hex.DecodeString(args[0].String())
	if err != nil {
		return errResult("the machine's E2E key is not valid hex")
	}
	name := args[1].String()
	org := args[2].String()
	value := args[3].String()
	if err := protocol.ValidSecretName(name); err != nil {
		return errResult(err.Error())
	}
	if org == "" {
		return errResult("the machine's org is required in the payload")
	}
	if err := protocol.ValidSecretValue(value); err != nil {
		return errResult(err.Error())
	}
	payload, err := json.Marshal(protocol.SecretPayload{
		Name:  name,
		Org:   org,
		Value: value,
	})
	if err != nil {
		return errResult("could not encode the payload: " + err.Error())
	}
	sealed, err := e2e.Seal(pub, payload)
	if err != nil {
		return errResult("sealing failed: " + err.Error())
	}
	return map[string]any{
		"sealed": base64.StdEncoding.EncodeToString(sealed),
		"error":  "",
	}
}

// fingerprintFn implements machFingerprint: the same short hash rendering the
// console's trust-on-first-use pin file shows (console/pins.go
// KeyFingerprint — sha256 of the key bytes, 16 hex chars, "sha256:" prefix).
// It is a display hash of a PUBLIC key, and the browser pins are compared
// within the page to each other, so the format here must match that function
// only for the operator reading both; the pin decision never crosses a wire.
func fingerprintFn(_ js.Value, args []js.Value) any {
	if len(args) != 1 {
		return errResult("machFingerprint expects (pubHex)")
	}
	raw, err := hex.DecodeString(args[0].String())
	if err != nil {
		return errResult("the E2E key is not valid hex")
	}
	sum := sha256.Sum256(raw)
	return map[string]any{
		"fingerprint": "sha256:" + hex.EncodeToString(sum[:8]),
		"error":       "",
	}
}

// execSessions holds the ephemeral reply keypairs for sealed exec requests.
// A handle is minted on seal and consumed exactly once by machOpenExec, so the
// private half never outlives the one command it was generated for.
var (
	execMu       sync.Mutex
	execSessions = map[string]*e2e.KeyPair{}
	execSeq      uint64
)

// sealExecFn implements machSealExec: builds the inner ExecCommand JSON,
// seals it to the machine's public X25519 key, and returns the base64 blob plus
// the ephemeral reply public key the agent will seal its result to. The
// private reply key stays in this wasm instance under an opaque handle and is
// handed back only for machOpenExec to decrypt that one reply.
func sealExecFn(_ js.Value, args []js.Value) any {
	if len(args) != 2 {
		return map[string]any{"sealed": "", "e2e_pub": "", "handle": "", "error": "machSealExec expects (recipientPubHex, requestJSON)"}
	}
	pub, err := hex.DecodeString(args[0].String())
	if err != nil {
		return map[string]any{"sealed": "", "e2e_pub": "", "handle": "", "error": "the machine's E2E key is not valid hex"}
	}
	var req struct {
		Command   string   `json:"command"`
		Timeout   int      `json:"timeout"`
		InjectEnv []string `json:"inject_env,omitempty"`
	}
	if err := json.Unmarshal([]byte(args[1].String()), &req); err != nil {
		return map[string]any{"sealed": "", "e2e_pub": "", "handle": "", "error": "invalid exec request: " + err.Error()}
	}
	if strings.TrimSpace(req.Command) == "" {
		return map[string]any{"sealed": "", "e2e_pub": "", "handle": "", "error": "a command is required"}
	}
	for _, n := range req.InjectEnv {
		if err := protocol.ValidSecretName(n); err != nil {
			return map[string]any{"sealed": "", "e2e_pub": "", "handle": "", "error": err.Error()}
		}
	}
	inner := map[string]any{"command": req.Command}
	if req.Timeout > 0 {
		inner["timeout"] = req.Timeout
	}
	if len(req.InjectEnv) > 0 {
		inner["inject_env"] = req.InjectEnv
	}
	plaintext, err := json.Marshal(inner)
	if err != nil {
		return map[string]any{"sealed": "", "e2e_pub": "", "handle": "", "error": "could not encode the exec request: " + err.Error()}
	}
	kp, err := e2e.GenerateKeyPair()
	if err != nil {
		return map[string]any{"sealed": "", "e2e_pub": "", "handle": "", "error": "could not create a reply key: " + err.Error()}
	}
	sealed, err := e2e.Seal(pub, plaintext)
	if err != nil {
		return map[string]any{"sealed": "", "e2e_pub": "", "handle": "", "error": "sealing failed: " + err.Error()}
	}
	execMu.Lock()
	if len(execSessions) >= 64 {
		execSessions = map[string]*e2e.KeyPair{}
	}
	execSeq++
	handle := "exec-" + strconv.FormatUint(execSeq, 10)
	execSessions[handle] = kp
	execMu.Unlock()
	return map[string]any{
		"sealed":  base64.StdEncoding.EncodeToString(sealed),
		"e2e_pub": kp.PublicKeyHex(),
		"handle":  handle,
		"error":   "",
	}
}

// openExecFn implements machOpenExec: opens one sealed ExecResult with the
// ephemeral keypair created for that request, then discards the handle. The
// returned result is the inner ExecResult JSON string, decrypted entirely
// inside the browser/wasm; the control plane never sees it.
func openExecFn(_ js.Value, args []js.Value) any {
	if len(args) != 2 {
		return map[string]any{"result": "", "error": "machOpenExec expects (handle, sealedB64)"}
	}
	execMu.Lock()
	kp := execSessions[args[0].String()]
	delete(execSessions, args[0].String())
	execMu.Unlock()
	if kp == nil {
		return map[string]any{"result": "", "error": "unknown or already-opened exec reply handle"}
	}
	raw, err := base64.StdEncoding.DecodeString(args[1].String())
	if err != nil {
		return map[string]any{"result": "", "error": "the sealed reply is not valid base64"}
	}
	opened, err := e2e.Open(&kp.Private, raw)
	if err != nil {
		return map[string]any{"result": "", "error": "could not open the sealed result: " + err.Error()}
	}
	return map[string]any{"result": string(opened), "error": ""}
}

// errResult is the shape every caller gets back on a failure: an error field
// a human can read and nothing else — no value, no key, no payload.
func errResult(msg string) map[string]any {
	return map[string]any{"sealed": "", "error": msg}
}

// main registers the two functions on the global object and parks. The wasm
// instance lives as long as its page; there is nothing else to run.
func main() {
	g := js.Global()
	g.Set("machSeal", js.FuncOf(sealFn))
	g.Set("machFingerprint", js.FuncOf(fingerprintFn))
	g.Set("machSealExec", js.FuncOf(sealExecFn))
	g.Set("machOpenExec", js.FuncOf(openExecFn))
	select {}
}
