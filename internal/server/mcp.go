package server

// MCP v2: a Model Context Protocol endpoint on the control plane, so MCP
// clients (agent runtimes, editors) can drive the fleet through the same
// machinery the CLI uses.
//
// The design rule that matters: every tool is a THIN ADAPTER over the
// existing console-API handlers, invoked in-process with a response
// recorder. Not reimplemented, not delegated partially — the handler IS the
// API, so every authorization check, org boundary, policy layer, approval
// gate, audit row and E2E decision a console request would meet is met here
// too, by construction. There is no second copy of any of those rules to
// drift (the repo's oldest lesson). exec_start/exec_status (mcpjobs.go) are
// the same adapter in a goroutine: they run handleExec, remember the answer
// it produced, and replay it on poll. They add no authorization of their own.
//
// Results are typed as well as textual: exec and exec_status return
// `structuredContent` carrying exit_code, stdout and stderr as separate
// fields (plus the exact-bytes forms when a stream is not valid UTF-8), so a
// caller never has to parse a stream for a control fact (invariant 7). The
// text block stays for clients that only read content.
//
// Auth, first cut: bearer API keys only, the same `authConsole` path —
// which means the same per-IP failure limiter, the same key→org binding,
// and the same scope checks. MCP clients are programs holding a key; UI
// sessions can be added later without changing the tool layer (the adapter
// boundary is the handler, and a session principal can be threaded through
// the same recorder call once its org mapping is settled).
//
// Transport: Streamable HTTP (POST returns one JSON-RPC response;
// server-initiated SSE is not needed for request/response tools, so GET is
// a 405 and DELETE ends nothing). Stateless: no Mcp-Session-Id, because
// there is no server-side tool state to key one on — a fire-and-poll job is
// addressed by its own unguessable id, not by a transport session.
//
// Output is data, never input: an exec tool result carries the machine's
// bytes as text content and the exit status as a typed field — nothing
// here parses machine output for a control fact.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"time"

	"github.com/TevaServices/mach/internal/protocol"
	"github.com/TevaServices/mach/internal/version"
)

// mcpProtocolVersion is the MCP revision this endpoint speaks.
const mcpProtocolVersion = "2025-06-18"

// jsonRPCError codes used here (standard JSON-RPC 2.0 + MCP practice).
const (
	errParse     = -32700
	errInvalidRe = -32600
	errMethod    = -32601
	errInvalidPa = -32602
	errInternal  = -32603
)

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *jsonRPCError   `json:"error,omitempty"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// toolResult is the MCP tool-call result shape: text content blocks plus a
// flag for "the tool reports failure". Exec failures (non-zero exit) are
// data, not protocol errors — the machine ran something and said so.
type toolResult struct {
	Content []toolContent `json:"content"`
	// StructuredContent is the typed answer, for clients that read fields
	// rather than text. Output is data, and this is the form that keeps it
	// data: exit_code, stdout and stderr never share a string.
	StructuredContent any  `json:"structuredContent,omitempty"`
	IsError           bool `json:"isError,omitempty"`
}

type toolContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

func textResult(text string, isError bool) toolResult {
	return toolResult{Content: []toolContent{{Type: "text", Text: text}}, IsError: isError}
}

func structuredText(text string, structured any, isError bool) toolResult {
	return toolResult{
		Content:           []toolContent{{Type: "text", Text: text}},
		StructuredContent: structured,
		IsError:           isError,
	}
}

// handleMCP is the endpoint. Auth mirrors authConsole exactly (bearer key,
// failure limiter); everything after auth is JSON-RPC dispatch.
func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		// Streamable HTTP would open server-initiated SSE on GET; this
		// server has nothing to push, so the honest answer is the status
		// code that says the method has nothing to do here.
		w.Header().Set("Allow", "POST")
		http.Error(w, "MCP endpoint accepts POST only", http.StatusMethodNotAllowed)
		return
	}
	// Bearer auth, spelled like authConsole so the limiter and the refusal
	// shapes match the console API byte for byte.
	auth := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(auth) <= len(prefix) || auth[:len(prefix)] != prefix {
		s.authFailJSONRPC(w)
		return
	}
	ip := s.clientIP(r)
	if s.authFails.blocked(ip) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many failed auth attempts"})
		return
	}
	ok, keyName, scopes, keyOrg, err := s.st.APIKeyExists(auth[len(prefix):])
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "store error"})
		return
	}
	if !ok {
		s.authFails.record(ip)
		s.authFailJSONRPC(w)
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "body too large"})
		return
	}
	var req jsonRPCRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSONRPC(w, http.StatusOK, jsonRPCResponse{JSONRPC: "2.0", ID: req.ID,
			Error: &jsonRPCError{Code: errParse, Message: "parse error"}})
		return
	}
	// A notification carries no id and expects no response: accept it and
	// answer 202 Accepted with no body, per the transport spec.
	if len(req.ID) == 0 || string(req.ID) == "null" {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	var result any
	var rpcErr *jsonRPCError
	switch req.Method {
	case "initialize":
		result = map[string]any{
			"protocolVersion": mcpProtocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "mach", "version": versionString()},
		}
	case "notifications/initialized", "initialized":
		w.WriteHeader(http.StatusAccepted)
		return
	case "ping":
		result = map[string]any{}
	case "tools/list":
		result = map[string]any{"tools": mcpTools()}
	case "tools/call":
		result, rpcErr = s.mcpToolCall(req.Params, keyName, scopes, keyOrg)
	default:
		rpcErr = &jsonRPCError{Code: errMethod, Message: "method not found: " + req.Method}
	}
	resp := jsonRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: result, Error: rpcErr}
	writeJSONRPC(w, http.StatusOK, resp)
}

func (s *Server) authFailJSONRPC(w http.ResponseWriter) {
	writeJSONRPC(w, http.StatusForbidden, jsonRPCResponse{JSONRPC: "2.0", ID: nil,
		Error: &jsonRPCError{Code: errInvalidRe, Message: "invalid api key"}})
}

func writeJSONRPC(w http.ResponseWriter, status int, resp jsonRPCResponse) {
	writeJSON(w, status, resp)
}

// versionString is the one software version, read the only way it may be.
func versionString() string { return version.Version }

// mcpToolCall dispatches tools/call. Each tool delegates to the console-API
// handler through a recorder, then translates the HTTP answer into a tool
// result — the handler's status and body ARE the tool's semantics.
func (s *Server) mcpToolCall(params json.RawMessage, keyName, scopes, keyOrg string) (any, *jsonRPCError) {
	var call struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(params, &call); err != nil {
		return nil, &jsonRPCError{Code: errInvalidPa, Message: "bad params"}
	}
	switch call.Name {
	case "machines_list":
		return s.mcpMachinesList(keyName, scopes, keyOrg)
	case "secrets_list":
		return s.mcpSecretsList(call.Arguments, keyName, scopes, keyOrg)
	case "exec":
		return s.mcpExec(call.Arguments, keyName, scopes, keyOrg)
	case "exec_start":
		return s.mcpExecStart(call.Arguments, keyName, scopes, keyOrg)
	case "exec_status":
		return s.mcpExecStatus(call.Arguments, keyName, scopes, keyOrg)
	case "exec_cancel":
		return s.mcpExecCancel(call.Arguments, keyName, scopes, keyOrg)
	default:
		return nil, &jsonRPCError{Code: errInvalidPa, Message: "unknown tool: " + call.Name}
	}
}

// callConsoleHandler runs one console-API handler against a synthesized
// request and returns (status, decoded body). The handler is the real one —
// nothing about the request is special except that it never touched a
// socket.
func (s *Server) callConsoleHandler(handler func(http.ResponseWriter, *http.Request, string, string, string), keyName, scopes, keyOrg string, body any) (int, []byte) {
	var payload io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		payload = strings.NewReader(string(raw))
	}
	r := httptest.NewRequest(http.MethodPost, "/v2/mcp-adapter", payload)
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	handler(rec, r, keyName, scopes, keyOrg)
	return rec.Code, rec.Body.Bytes()
}

func (s *Server) mcpMachinesList(keyName, scopes, keyOrg string) (any, *jsonRPCError) {
	// GET semantics on a POST-only transport: call the handler with a GET
	// request so route/method assumptions inside it hold.
	r := httptest.NewRequest(http.MethodGet, "/v2/mcp-adapter/machines", nil)
	rec := httptest.NewRecorder()
	s.handleMachines(rec, r, keyName, scopes, keyOrg)
	var resp protocol.MachinesResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		// Not a listing — a refusal. Surface the handler's own sentence.
		return textResult(rec.Body.String(), true), nil
	}
	var b strings.Builder
	for _, m := range resp.Machines {
		// The canonical name: the identifier every other surface (audit
		// rows, exec targets) uses, unambiguous when two orgs own the same
		// local name. The org column beside it says whose it is.
		status := "offline"
		if m.Online {
			status = "online"
		}
		if m.Blocked {
			status += ", blocked"
		}
		if m.Temporary {
			status += ", temporary"
		}
		b.WriteString(m.Name + "\t" + m.OS + "/" + m.Arch + "\t" + status)
		if m.Org != "" {
			b.WriteString("\torg " + m.Org)
		}
		b.WriteString("\n")
	}
	if b.Len() == 0 {
		return textResult("no machines visible to this key", false), nil
	}
	return textResult(strings.TrimRight(b.String(), "\n"), false), nil
}

func (s *Server) mcpSecretsList(args json.RawMessage, keyName, scopes, keyOrg string) (any, *jsonRPCError) {
	var a struct {
		Machine string `json:"machine"`
	}
	_ = json.Unmarshal(args, &a) // machine is optional; absence is the registry
	r := httptest.NewRequest(http.MethodGet, "/v2/mcp-adapter/secrets", nil)
	if a.Machine != "" {
		q := r.URL.Query()
		q.Set("machine", a.Machine)
		r.URL.RawQuery = q.Encode()
	}
	rec := httptest.NewRecorder()
	s.handleSecretsList(rec, r, keyName, scopes, keyOrg)
	if rec.Code != http.StatusOK {
		return textResult(rec.Body.String(), true), nil
	}
	// Re-emit the handler's own JSON as text: it is names and provenance
	// only, and re-typing it into tool fields would be a second shape to
	// keep in step.
	return textResult(rec.Body.String(), false), nil
}

// execArgs is the argument shape shared by exec and exec_start. Keeping one
// struct means the two tools cannot disagree about what a request is.
type execArgs struct {
	Machine string   `json:"machine"`
	Command string   `json:"command"`
	Argv    []string `json:"argv"`
	Inject  []string `json:"inject"`
	Timeout int      `json:"timeout"`
}

func (a execArgs) valid() bool {
	return a.Machine != "" && (a.Command != "" || len(a.Argv) > 0)
}

func (a execArgs) request() protocol.ExecRequest {
	return protocol.ExecRequest{
		Machine:   a.Machine,
		Command:   a.Command,
		Argv:      a.Argv,
		Timeout:   a.Timeout,
		InjectEnv: a.Inject,
	}
}

func (s *Server) mcpExec(args json.RawMessage, keyName, scopes, keyOrg string) (any, *jsonRPCError) {
	var a execArgs
	if err := json.Unmarshal(args, &a); err != nil || !a.valid() {
		return nil, &jsonRPCError{Code: errInvalidPa, Message: "exec needs machine and (command or argv)"}
	}
	// The recorder carries the synthesized request; the handler runs its
	// full pipeline — scope, org boundary, per-org E2E, both policy layers,
	// the approval gate, dispatch, audit — and the tool result is whatever
	// the console API would have answered.
	status, bodyBytes := s.callConsoleHandler(s.handleExec, keyName, scopes, keyOrg, a.request())
	return execToolResult("", status, bodyBytes), nil
}

func (s *Server) mcpExecStart(args json.RawMessage, keyName, scopes, keyOrg string) (any, *jsonRPCError) {
	var a execArgs
	if err := json.Unmarshal(args, &a); err != nil || !a.valid() {
		return nil, &jsonRPCError{Code: errInvalidPa, Message: "exec_start needs machine and (command or argv)"}
	}
	j, err := s.jobs.start(keyName, keyOrg, a.Machine)
	if err != nil {
		// A cap is a refusal like any other: say it in the tool's own words
		// and carry it as typed data, so a client can back off rather than
		// parse a sentence.
		return structuredText("exec not started: "+err.Error(),
			execStructured{Status: "refused", Machine: a.Machine, Error: err.Error()}, true), nil
	}
	// Same handler, same pipeline, different waiting place. Nothing was
	// authorized here that handleExec does not authorize for exec.
	s.runExecJob(j, a.request(), keyName, scopes, keyOrg)
	return structuredText(
		"started exec job "+j.id+" on "+a.Machine+"; poll exec_status with this job_id",
		execStructured{Status: "running", JobID: j.id, Machine: a.Machine, PollAfterMS: jobPollAfterMS},
		false), nil
}

func (s *Server) mcpExecStatus(args json.RawMessage, keyName, scopes, keyOrg string) (any, *jsonRPCError) {
	var a struct {
		JobID string `json:"job_id"`
	}
	if err := json.Unmarshal(args, &a); err != nil || a.JobID == "" {
		return nil, &jsonRPCError{Code: errInvalidPa, Message: "exec_status needs job_id"}
	}
	snap, ok := s.jobs.snapshot(a.JobID, keyName, keyOrg)
	if !ok {
		return unknownJobResult(a.JobID), nil
	}
	if snap.running {
		elapsed := time.Since(snap.created).Milliseconds()
		return structuredText(
			fmt.Sprintf("exec job %s is still running on %s (%d ms elapsed)", snap.id, snap.machine, elapsed),
			execStructured{Status: "running", JobID: snap.id, Machine: snap.machine,
				ElapsedMS: elapsed, PollAfterMS: jobPollAfterMS},
			false), nil
	}
	// Terminal: replay, verbatim, the answer the exec pipeline produced. This
	// is why the job layer holds a status and a body rather than its own
	// rendering — a polled refusal must read exactly like a direct one.
	return execToolResult(snap.id, snap.httpStatus, snap.body), nil
}

func (s *Server) mcpExecCancel(args json.RawMessage, keyName, scopes, keyOrg string) (any, *jsonRPCError) {
	var a struct {
		JobID string `json:"job_id"`
	}
	if err := json.Unmarshal(args, &a); err != nil || a.JobID == "" {
		return nil, &jsonRPCError{Code: errInvalidPa, Message: "exec_cancel needs job_id"}
	}
	snap, ok := s.jobs.snapshot(a.JobID, keyName, keyOrg)
	if !ok {
		return unknownJobResult(a.JobID), nil
	}
	if !snap.running {
		// Cancellation is idempotent: the job already ended, and its terminal
		// answer is more useful than a bare "too late". A cancelled job reads
		// here as finished/130.
		return execToolResult(snap.id, snap.httpStatus, snap.body), nil
	}
	if snap.ctrl != nil {
		if _, err := snap.ctrl.cancel("cancelled by caller"); err != nil {
			msg := "cancel could not be delivered to the machine: " + err.Error() +
				"; the command may still be running"
			return structuredText(msg, execStructured{
				Status: "cancel_failed", JobID: snap.id, Machine: snap.machine,
				Error: msg, PollAfterMS: jobPollAfterMS,
			}, true), nil
		}
	}
	return structuredText(
		"cancel requested for exec job "+snap.id+"; poll exec_status until it is terminal",
		execStructured{Status: "cancelling", JobID: snap.id, Machine: snap.machine, PollAfterMS: jobPollAfterMS},
		false), nil
}

// unknownJobResult is the one answer for an id that never existed, expired, or
// belongs to another key — shared by exec_status and exec_cancel so neither can
// become an oracle for the other tenant's job ids.
func unknownJobResult(id string) toolResult {
	const msg = "unknown or expired exec job"
	return structuredText(msg+": "+id+" (finished results are kept for "+jobResultTTL.String()+")",
		execStructured{Status: "unknown_job", JobID: id, Error: msg}, true)
}

// execStructured is the typed result of an exec (direct or polled). stdout and
// stderr are always present and separate; stdout_b64/stderr_b64 are present
// only when the text form would be lossy, mirroring protocol.ExecResult.
// Status says what the other fields mean:
//
//	finished         — the pipeline ran the command; exit_code and streams are set
//	pending_approval — refused by the fleet policy, held for an operator
//	refused          — refused before dispatch (scope, block, offline, policy, ...)
//	running          — exec_status only: no result yet
//	cancelling       — exec_cancel only: the stop was requested, outcome unknown
//	cancel_failed    — exec_cancel only: the request could not reach the machine
//	unknown_job      — absent, expired, or not this key's
type execStructured struct {
	Status      string `json:"status"`
	JobID       string `json:"job_id,omitempty"`
	Machine     string `json:"machine,omitempty"`
	ExitCode    *int   `json:"exit_code,omitempty"`
	Stdout      string `json:"stdout"`
	Stderr      string `json:"stderr"`
	StdoutB64   string `json:"stdout_b64,omitempty"`
	StderrB64   string `json:"stderr_b64,omitempty"`
	Error       string `json:"error,omitempty"`
	HTTPStatus  int    `json:"http_status,omitempty"`
	ApprovalID  int64  `json:"approval_id,omitempty"`
	PollAfterMS int    `json:"poll_after_ms,omitempty"`
	ElapsedMS   int64  `json:"elapsed_ms,omitempty"`
}

// execToolResult translates one console-API answer into the MCP result shape.
// jobID is empty for a direct exec and set when replaying a job, so a polled
// answer is the direct answer plus its identity.
func execToolResult(jobID string, status int, body []byte) toolResult {
	switch {
	case status == http.StatusOK:
		var res protocol.ExecResult
		if err := json.Unmarshal(body, &res); err != nil {
			return structuredText("unreadable exec reply",
				execStructured{Status: "refused", JobID: jobID, HTTPStatus: status, Error: "unreadable exec reply"}, true)
		}
		code := res.ExitCode
		return structuredText(execText(res), execStructured{
			Status:     "finished",
			JobID:      jobID,
			ExitCode:   &code,
			Stdout:     res.Stdout,
			Stderr:     res.Stderr,
			StdoutB64:  res.StdoutB64,
			StderrB64:  res.StderrB64,
			Error:      res.Error,
			HTTPStatus: status,
		}, res.ExitCode != 0 || res.Error != "")

	case status == http.StatusAccepted:
		var ap approvalPendingResponse
		_ = json.Unmarshal(body, &ap)
		return structuredText(
			"exec not run (HTTP "+strconv.Itoa(status)+"): "+strings.TrimRight(string(body), "\n")+approvalHint(status),
			execStructured{
				Status:     "pending_approval",
				JobID:      jobID,
				Machine:    ap.Machine,
				Error:      ap.Reason,
				HTTPStatus: status,
				ApprovalID: ap.ApprovalID,
			}, true)

	default:
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(body, &e)
		errText := e.Error
		if errText == "" {
			errText = strings.TrimRight(string(body), "\n")
		}
		return structuredText(
			"exec not run (HTTP "+strconv.Itoa(status)+"): "+strings.TrimRight(string(body), "\n")+approvalHint(status),
			execStructured{
				Status:     "refused",
				JobID:      jobID,
				Error:      errText,
				HTTPStatus: status,
			}, true)
	}
}

// execText is the human-readable rendering kept for clients that read only
// content blocks. It is not the contract: execStructured is. The `[exit N]`
// footer is a convenience for a text-only reader, and nothing parses it.
func execText(res protocol.ExecResult) string {
	stdout, stderr := res.Output()
	var b strings.Builder
	if len(stdout) > 0 {
		b.Write(stdout)
	}
	if len(stderr) > 0 {
		if b.Len() > 0 {
			b.WriteString("\n[stderr] ")
		}
		b.Write(stderr)
	}
	if res.Error != "" {
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		b.WriteString("[mach] " + res.Error)
	}
	if res.ExitCode != 0 {
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		b.WriteString("[exit " + strconv.Itoa(res.ExitCode) + "]")
	}
	return strings.TrimRight(b.String(), "\n")
}

// approvalHint tells an MCP client what a 202 means — the same sentence the
// console prints, in the tool result's own words.
func approvalHint(status int) string {
	if status == http.StatusAccepted {
		return " — a pending command approval was recorded; an operator must approve it before this command runs"
	}
	return ""
}

// mergeProps builds a tool schema's properties without mutating the shared
// exec argument set, so exec and exec_start cannot drift apart in what they
// accept while still differing in what they document.
func mergeProps(base, extra map[string]any) map[string]any {
	out := make(map[string]any, len(base)+len(extra))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

// mcpTools is the tools/list answer. Descriptions state the credential
// model in one line, because an LLM reading them is part of the threat
// model: names only, values live on targets, output is scrubbed there.
func mcpTools() []map[string]any {
	execProps := map[string]any{
		"machine": map[string]any{"type": "string", "description": "machine name exactly as machines_list shows it (the Name column) — never an invented variant; an unknown or offline name is refused with the enrolled list"},
		"command": map[string]any{"type": "string", "description": "shell mode (plaintext, audited)"},
		"argv":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "no-shell mode: execve'd directly, nothing parses it (plaintext, audited)"},
		"inject":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "secret env-var NAMES to resolve on the machine; values never cross the control plane"},
	}
	return []map[string]any{
		{
			"name":        "machines_list",
			"description": "List the machines this API key can see (its org's fleet), with platform, online/blocked state and org.",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			"name":        "secrets_list",
			"description": "List secret NAMES (never values — values live on target machines and are scrubbed from all output). Without a machine: the registry for this key's org. With machine: the names that machine reports live.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"machine": map[string]any{"type": "string", "description": "optional machine name (local name within the key's org, or its full name)"},
				},
			},
		},
		{
			"name": "exec",
			"description": "Run a command on a machine through the full console pipeline (org boundary, fleet policy, approvals, audit) and wait for it. " +
				"Returns structuredContent with exit_code, stdout and stderr as separate fields (stdout_b64/stderr_b64 when a stream is not valid UTF-8); read those, not the text block. " +
				"This is the PLAINTEXT path: command/argv are recorded in the audit log and there is no sealed mode — a caller that needs E2E uses the mach CLI (`--e2e`). " +
				"For work that may outlive a request, use exec_start and poll exec_status.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": mergeProps(execProps, map[string]any{
					"timeout": map[string]any{"type": "integer", "description": "seconds (default 30, max 600)"},
				}),
				"required": []string{"machine"},
			},
		},
		{
			"name": "exec_start",
			"description": "Start a command as a background job and return immediately with a job_id. Same pipeline and same audit row as exec; only the waiting is different, so this is still the plaintext path (command/argv are recorded). " +
				"Poll exec_status with the job_id; a finished job returns exit_code, stdout and stderr as separate fields. Jobs are in-memory and do not survive a control-plane restart; finished results are kept for 10 minutes. " +
				"A pending_approval result means nothing ran: an operator must approve it, then start the command again. " +
				"Use exec_cancel to stop a running job (best effort). A command whose agent disconnects is failed immediately, not left to its timeout. " +
				"Jobs cannot be cancelled once finished and are bounded by timeout (default 30, max 86400 seconds).",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": mergeProps(execProps, map[string]any{
					"timeout": map[string]any{"type": "integer", "description": "seconds (default 30, max 86400)"},
				}),
				"required": []string{"machine"},
			},
		},
		{
			"name": "exec_status",
			"description": "Poll a job started by exec_start. status is running, finished, pending_approval, refused or unknown_job. " +
				"A finished job's structuredContent is exactly what exec would have returned, plus job_id. A cancelled job finishes with exit_code 130 (the Ctrl-C status). " +
				"Results are kept for 10 minutes; the audit trail is the durable record.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"job_id": map[string]any{"type": "string", "description": "the job_id exec_start returned"},
				},
				"required": []string{"job_id"},
			},
		},
		{
			"name": "exec_cancel",
			"description": "Ask a running exec_start job to stop. Best effort: the command's process group is terminated at the machine, and the job then finishes with exit_code 130 (the Ctrl-C status), so poll exec_status to see the result. " +
				"Idempotent: cancelling an already-finished job returns its terminal result, and an unknown or expired id is refused. " +
				"An agent too old to understand cancellation ignores the request, so the timeout remains the bound. Cancel does not work on the synchronous exec tool; that call ends when its connection closes.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"job_id": map[string]any{"type": "string", "description": "the job_id exec_start returned"},
				},
				"required": []string{"job_id"},
			},
		},
	}
}
