package server

// MCP endpoint tests. The tools are adapters over the console API handlers,
// so what these tests pin is the adapter seam: auth parity with the console
// API, tenant scoping of the listing, and that exec rides the same pipeline
// (a refusal here is the pipeline's refusal, with its status).

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/TevaServices/mach/internal/broker"
	"github.com/TevaServices/mach/internal/protocol"
	"github.com/TevaServices/mach/internal/store"
	"github.com/gorilla/websocket"
)

// mcpCall posts one JSON-RPC request with a bearer key and decodes the
// response envelope.
func mcpCall(t *testing.T, h http.Handler, key, method, params string) (int, jsonRPCResponse) {
	t.Helper()
	body := `{"jsonrpc":"2.0","id":1,"method":"` + method + `"` + params + `}`
	req := httptest.NewRequest(http.MethodPost, "/v2/mcp", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+key)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var resp jsonRPCResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	return rec.Code, resp
}

func TestMCPRejectsAnonymousAndBadKeys(t *testing.T) {
	s := newTestServer(t)
	testServerStore(t, s)
	h := s.Routes()

	req := httptest.NewRequest(http.MethodPost, "/v2/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("anonymous MCP call = %d, want 403", rec.Code)
	}

	code, resp := mcpCall(t, h, "mach_wrong", "ping", "")
	if code != http.StatusForbidden || resp.Error == nil {
		t.Fatalf("bad key = %d err=%v, want 403 with an error", code, resp.Error)
	}

	// GET has nothing to do here: the transport is POST-only.
	g := httptest.NewRequest(http.MethodGet, "/v2/mcp", nil)
	grec := httptest.NewRecorder()
	h.ServeHTTP(grec, g)
	if grec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /v2/mcp = %d, want 405", grec.Code)
	}
}

func TestMCPInitializeToolsListAndPing(t *testing.T) {
	s := newTestServer(t)
	st := testServerStore(t, s)
	_ = st.CreateAPIKey("ops", "mach_mcp", "exec:*", "bcross")
	h := s.Routes()

	_, resp := mcpCall(t, h, "mach_mcp", "initialize", `,"params":{}`)
	if resp.Error != nil {
		t.Fatalf("initialize errored: %v", resp.Error)
	}
	if res, ok := resp.Result.(map[string]any); !ok || res["protocolVersion"] != mcpProtocolVersion {
		t.Fatalf("initialize result = %#v", resp.Result)
	}

	_, resp = mcpCall(t, h, "mach_mcp", "tools/list", "")
	tools, ok := resp.Result.(map[string]any)["tools"].([]any)
	if !ok || len(tools) != 6 {
		t.Fatalf("tools/list = %#v, want 6 tools", resp.Result)
	}
	names := map[string]bool{}
	for _, tl := range tools {
		names[tl.(map[string]any)["name"].(string)] = true
	}
	for _, want := range []string{"machines_list", "secrets_list", "exec", "exec_start", "exec_status", "exec_cancel"} {
		if !names[want] {
			t.Fatalf("tools/list missing %q", want)
		}
	}

	_, resp = mcpCall(t, h, "mach_mcp", "ping", "")
	if resp.Error != nil {
		t.Fatalf("ping errored: %v", resp.Error)
	}
}

// The listing is the tenant's: an org-bound key sees its own org's machines
// and nothing from another org, through the same handler the CLI reads.
func TestMCPMachinesListIsOrgScoped(t *testing.T) {
	s := newTestServer(t)
	st := testServerStore(t, s)
	if err := st.CreateMachine("bcross-web", "pub-a", "h", "linux", "amd64", "v", "", false, "bcross"); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if err := st.CreateMachine("xy-web", "pub-b", "h", "linux", "amd64", "v", "", false, "xy"); err != nil {
		t.Fatalf("seed: %v", err)
	}
	_ = st.CreateAPIKey("ops", "mach_mcp", "exec:*", "bcross")
	h := s.Routes()

	_, resp := mcpCall(t, h, "mach_mcp", "tools/call", `,"params":{"name":"machines_list","arguments":{}}`)
	if resp.Error != nil {
		t.Fatalf("machines_list errored: %v", resp.Error)
	}
	result := resp.Result.(map[string]any)
	content := result["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(content, "bcross-web") {
		t.Fatalf("listing does not show the org's machine: %q", content)
	}
	if strings.Contains(content, "xy-web") {
		t.Fatalf("listing leaked another org's machine: %q", content)
	}
}

// An unknown machine name in the key's OWN org comes back with the enrolled
// list appended, so a caller that guessed a name (observed 2026-10-09: an
// invented org-qualified variant) can self-correct from the refusal alone —
// and a cross-org guess names nothing outside the key's org.
func TestMCPExecUnknownMachineNamesTheEnrolled(t *testing.T) {
	s := newTestServer(t)
	st := testServerStore(t, s)
	if err := st.CreateMachine("real-web", "pub-a", "h", "linux", "amd64", "v", "", false, "bcross"); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if err := st.CreateMachine("xy-web", "pub-b", "h", "linux", "amd64", "v", "", false, "xy"); err != nil {
		t.Fatalf("seed: %v", err)
	}
	_ = st.CreateAPIKey("ops", "mach_mcp", "exec:*", "bcross")
	h := s.Routes()

	_, resp := mcpCall(t, h, "mach_mcp", "tools/call",
		`,"params":{"name":"exec","arguments":{"machine":"guess-web","command":"echo hi"}}`)
	if resp.Error != nil {
		t.Fatalf("exec call errored at the protocol level: %v", resp.Error)
	}
	content := resp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(content, "offline or unknown: guess-web") {
		t.Fatalf("unknown-machine exec answered %q, want the plain refusal", content)
	}
	if !strings.Contains(content, "real-web") {
		t.Fatalf("refusal does not name the enrolled machine: %q", content)
	}
	if strings.Contains(content, "xy-web") {
		t.Fatalf("refusal leaked another org's machine: %q", content)
	}
}

// exec through MCP is exec through the console API: a cross-org machine is
// an unknown machine, and the pipeline's refusals come back as tool results
// rather than as new refusal machinery.
func TestMCPExecRidesTheConsolePipeline(t *testing.T) {
	s := newTestServer(t)
	st := testServerStore(t, s)
	if err := st.CreateMachine("xy-web", "pub-b", "h", "linux", "amd64", "v", "", false, "xy"); err != nil {
		t.Fatalf("seed: %v", err)
	}
	_ = st.CreateAPIKey("ops", "mach_mcp", "exec:*", "bcross")
	h := s.Routes()

	_, resp := mcpCall(t, h, "mach_mcp", "tools/call",
		`,"params":{"name":"exec","arguments":{"machine":"xy-web","command":"echo hi"}}`)
	if resp.Error != nil {
		t.Fatalf("exec call errored at the protocol level: %v", resp.Error)
	}
	result := resp.Result.(map[string]any)
	content := result["content"].([]any)[0].(map[string]any)["text"].(string)
	// The machine does not exist for this org; the pipeline's own answer is
	// "offline or unknown", not a cross-org confirmation.
	if !strings.Contains(content, "not run") || !strings.Contains(content, "offline or unknown") {
		t.Fatalf("cross-org exec answered %q, want the pipeline's unknown-machine refusal", content)
	}
	// And the refusal is typed data too: the status the pipeline answered with
	// is a field, not something a caller recovers by parsing the sentence.
	sc := structuredOf(t, resp)
	if sc["status"] != "refused" || sc["http_status"].(float64) != http.StatusServiceUnavailable {
		t.Fatalf("refusal structuredContent = %#v, want refused/503", sc)
	}
}

// A fleet-policy refusal held for approval is typed too: nothing ran, and the
// approval id is a field a caller can hand to an operator instead of scraping
// it out of the sentence.
func TestMCPExecPendingApprovalIsStructured(t *testing.T) {
	s := newTestServer(t)
	st := testServerStore(t, s)
	seedMCPMachine(t, st, "bcross-web", "bcross")
	_ = st.CreateAPIKey("ops", "mach_mcp", "exec:*", "bcross")
	s.SetExecPolicy("allowonly")
	h := s.Routes()

	_, resp := mcpCall(t, h, "mach_mcp", "tools/call",
		`,"params":{"name":"exec","arguments":{"machine":"bcross-web","command":"echo hi"}}`)
	sc := structuredOf(t, resp)
	if sc["status"] != "pending_approval" || sc["http_status"].(float64) != http.StatusAccepted {
		t.Fatalf("pending approval = %#v, want pending_approval/202", sc)
	}
	if id, _ := sc["approval_id"].(float64); id <= 0 {
		t.Fatalf("pending approval carries no approval_id: %#v", sc)
	}
}

// fakeAgent registers a live agent connection with the server's broker and
// returns the test's side of the socket, so exec frames are exercised on the
// wire rather than mocked.
func fakeAgent(t *testing.T, s *Server, machine, org string) *websocket.Conn {
	t.Helper()
	serverSide := make(chan *websocket.Conn, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		serverSide <- c
	}))
	t.Cleanup(srv.Close)

	peer, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatalf("dial fake agent: %v", err)
	}
	t.Cleanup(func() { peer.Close() })

	var server *websocket.Conn
	select {
	case server = <-serverSide:
	case <-time.After(5 * time.Second):
		t.Fatal("fake agent never connected")
	}
	serverWS := protocol.NewWSConn(server)
	s.br.Add(&broker.AgentConn{Name: machine, Org: org, Conn: serverWS, LastSeen: time.Now()})

	// The real server reads exec_result frames in handleAgentWS. A connection
	// handed straight to the broker has nobody doing that, so the test does it
	// — the same call the pump makes, with the same machine identity check.
	// This side of the socket is only for agent→server frames; the frames the
	// server sends are read from `peer` by the test itself.
	go func() {
		for {
			env, err := serverWS.ReadEnvelope()
			if err != nil {
				return
			}
			if env.Type == "exec_result" {
				s.completeExec(env, machine)
			}
		}
	}()
	return peer
}

// readAgentEnvelope reads one server→agent frame. Called from the test
// goroutine only (a t.Fatal in a helper is not safe elsewhere).
func readAgentEnvelope(t *testing.T, peer *websocket.Conn) protocol.Envelope {
	t.Helper()
	_ = peer.SetReadDeadline(time.Now().Add(10 * time.Second))
	var env protocol.Envelope
	if err := peer.ReadJSON(&env); err != nil {
		t.Fatalf("read agent frame: %v", err)
	}
	return env
}

func replyAgent(t *testing.T, peer *websocket.Conn, reqID string, res protocol.ExecResult) {
	t.Helper()
	if err := peer.WriteJSON(protocol.Envelope{Type: "exec_result", ReqID: reqID, Payload: mustJSON(res)}); err != nil {
		t.Fatalf("write exec_result: %v", err)
	}
}

// structuredOf pulls the typed tool result out of a JSON-RPC response.
func structuredOf(t *testing.T, resp jsonRPCResponse) map[string]any {
	t.Helper()
	result, ok := resp.Result.(map[string]any)
	if !ok {
		t.Fatalf("tool result = %#v", resp.Result)
	}
	sc, ok := result["structuredContent"].(map[string]any)
	if !ok {
		t.Fatalf("tool result has no structuredContent: %#v", result)
	}
	return sc
}

func seedMCPMachine(t *testing.T, st *store.Store, name, org string) {
	t.Helper()
	if err := st.CreateMachine(name, "pub-a", "h", "linux", "amd64", "v", "", false, org); err != nil {
		t.Fatalf("seed machine: %v", err)
	}
}

// exec's typed answer keeps the three control facts apart: the exit status in
// a field, stdout and stderr in their own fields. A caller must not have to
// split a mixed stream, and an LLM reading a text block must not be the only
// way to learn that a command failed.
func TestMCPExecReturnsExitCodeAndSeparateStreams(t *testing.T) {
	s := newTestServer(t)
	st := testServerStore(t, s)
	seedMCPMachine(t, st, "bcross-web", "bcross")
	_ = st.CreateAPIKey("ops", "mach_mcp", "exec:*", "bcross")
	peer := fakeAgent(t, s, "bcross-web", "bcross")
	h := s.Routes()

	type callOut struct {
		code int
		resp jsonRPCResponse
	}
	done := make(chan callOut, 1)
	go func() {
		code, resp := mcpCall(t, h, "mach_mcp", "tools/call",
			`,"params":{"name":"exec","arguments":{"machine":"bcross-web","command":"sh -c 'echo out; echo err >&2; exit 7'"}}`)
		done <- callOut{code, resp}
	}()

	env := readAgentEnvelope(t, peer)
	if env.Type != "exec" {
		t.Fatalf("dispatched frame type = %q, want exec", env.Type)
	}
	replyAgent(t, peer, env.ReqID, protocol.ExecResult{ExitCode: 7, Stdout: "out-line\n", Stderr: "err-line\n"})

	got := <-done
	if got.code != http.StatusOK || got.resp.Error != nil {
		t.Fatalf("MCP call = %d, rpc error %v", got.code, got.resp.Error)
	}
	result := got.resp.Result.(map[string]any)
	sc := structuredOf(t, got.resp)
	if sc["status"] != "finished" {
		t.Fatalf("status = %v, want finished", sc["status"])
	}
	if sc["exit_code"].(float64) != 7 {
		t.Fatalf("exit_code = %v, want 7", sc["exit_code"])
	}
	if sc["stdout"] != "out-line\n" || sc["stderr"] != "err-line\n" {
		t.Fatalf("streams = %#v / %#v, want them separate and unmodified", sc["stdout"], sc["stderr"])
	}
	if result["isError"] != true {
		t.Fatalf("a non-zero exit is a tool error, got isError=%v", result["isError"])
	}
	text := result["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(text, "out-line") || !strings.Contains(text, "err-line") || !strings.Contains(text, "[exit 7]") {
		t.Fatalf("text rendering lost a stream or the exit status: %q", text)
	}
}

// exec_start returns before the command finishes, exec_status reports it still
// running, and the terminal poll is the same answer exec would have produced.
func TestMCPExecStartAndPoll(t *testing.T) {
	s := newTestServer(t)
	st := testServerStore(t, s)
	seedMCPMachine(t, st, "bcross-web", "bcross")
	_ = st.CreateAPIKey("ops", "mach_mcp", "exec:*", "bcross")
	peer := fakeAgent(t, s, "bcross-web", "bcross")
	h := s.Routes()

	_, resp := mcpCall(t, h, "mach_mcp", "tools/call",
		`,"params":{"name":"exec_start","arguments":{"machine":"bcross-web","command":"sleep 1; echo done"}}`)
	sc := structuredOf(t, resp)
	jobID, _ := sc["job_id"].(string)
	if jobID == "" || sc["status"] != "running" {
		t.Fatalf("exec_start = %#v, want a running job with an id", sc)
	}

	env := readAgentEnvelope(t, peer)

	// Not answered yet: the job must say so rather than invent a result.
	_, resp = mcpCall(t, h, "mach_mcp", "tools/call",
		`,"params":{"name":"exec_status","arguments":{"job_id":"`+jobID+`"}}`)
	sc = structuredOf(t, resp)
	if sc["status"] != "running" {
		t.Fatalf("poll before the reply = %#v, want running", sc)
	}

	replyAgent(t, peer, env.ReqID, protocol.ExecResult{ExitCode: 3, Stdout: "done\n"})

	deadline := time.Now().Add(5 * time.Second)
	for {
		_, resp = mcpCall(t, h, "mach_mcp", "tools/call",
			`,"params":{"name":"exec_status","arguments":{"job_id":"`+jobID+`"}}`)
		sc = structuredOf(t, resp)
		if sc["status"] == "finished" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("job never finished; last status %#v", sc)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if sc["job_id"] != jobID || sc["exit_code"].(float64) != 3 || sc["stdout"] != "done\n" || sc["stderr"] != "" {
		t.Fatalf("finished job = %#v", sc)
	}

	// An id nobody started is refused as one answer, whether it never existed
	// or belonged to someone else.
	_, resp = mcpCall(t, h, "mach_mcp", "tools/call",
		`,"params":{"name":"exec_status","arguments":{"job_id":"no-such-job"}}`)
	if structuredOf(t, resp)["status"] != "unknown_job" {
		t.Fatalf("unknown job = %#v", resp.Result)
	}
}

// A job belongs to the key that started it (and its org), not to the endpoint.
// Another key in the same org must not be able to read or claim it — the same
// answer a nonexistent id gets, so job ids cannot be probed.
func TestMCPExecStatusIsScopedToItsKey(t *testing.T) {
	s := newTestServer(t)
	st := testServerStore(t, s)
	seedMCPMachine(t, st, "bcross-web", "bcross")
	_ = st.CreateAPIKey("ops", "mach_mcp", "exec:*", "bcross")
	_ = st.CreateAPIKey("other", "mach_other", "exec:*", "bcross")
	peer := fakeAgent(t, s, "bcross-web", "bcross")
	h := s.Routes()

	_, resp := mcpCall(t, h, "mach_mcp", "tools/call",
		`,"params":{"name":"exec_start","arguments":{"machine":"bcross-web","command":"true"}}`)
	jobID := structuredOf(t, resp)["job_id"].(string)
	env := readAgentEnvelope(t, peer)

	_, resp = mcpCall(t, h, "mach_other", "tools/call",
		`,"params":{"name":"exec_status","arguments":{"job_id":"`+jobID+`"}}`)
	if structuredOf(t, resp)["status"] != "unknown_job" {
		t.Fatalf("another key read a job it did not start: %#v", resp.Result)
	}
	_, resp = mcpCall(t, h, "mach_other", "tools/call",
		`,"params":{"name":"exec_cancel","arguments":{"job_id":"`+jobID+`"}}`)
	if structuredOf(t, resp)["status"] != "unknown_job" {
		t.Fatalf("another key could cancel a job it did not start: %#v", resp.Result)
	}
	_, resp = mcpCall(t, h, "mach_mcp", "tools/call",
		`,"params":{"name":"exec_status","arguments":{"job_id":"`+jobID+`"}}`)
	if structuredOf(t, resp)["status"] != "running" {
		t.Fatalf("the owner could not poll its own job: %#v", resp.Result)
	}

	// Finish it, then stop the server explicitly: a running job's goroutine
	// must be gone before the test's store closes underneath it.
	replyAgent(t, peer, env.ReqID, protocol.ExecResult{ExitCode: 0})
	waitForJobDone(t, h, "mach_mcp", jobID)
	s.Close()
}

// The two paths have different ceilings on purpose: a synchronous exec is
// holding an HTTP request open, while a job is not. Both still clamp, because
// the timeout reaches the agent.
func TestMCPTimeoutCeilingsPerPath(t *testing.T) {
	s := newTestServer(t)
	st := testServerStore(t, s)
	seedMCPMachine(t, st, "bcross-web", "bcross")
	_ = st.CreateAPIKey("ops", "mach_mcp", "exec:*", "bcross")
	peer := fakeAgent(t, s, "bcross-web", "bcross")
	h := s.Routes()

	_, resp := mcpCall(t, h, "mach_mcp", "tools/call",
		`,"params":{"name":"exec_start","arguments":{"machine":"bcross-web","command":"true","timeout":2000000000}}`)
	jobID := structuredOf(t, resp)["job_id"].(string)
	env := readAgentEnvelope(t, peer)
	var cmd protocol.ExecCommand
	if err := json.Unmarshal(env.Payload, &cmd); err != nil {
		t.Fatalf("decode exec payload: %v", err)
	}
	if cmd.Timeout != execJobTimeoutMax {
		t.Fatalf("job timeout = %d, want the job ceiling %d", cmd.Timeout, execJobTimeoutMax)
	}
	replyAgent(t, peer, env.ReqID, protocol.ExecResult{ExitCode: 0})
	waitForJobDone(t, h, "mach_mcp", jobID)

	done := make(chan struct{})
	go func() {
		mcpCall(t, h, "mach_mcp", "tools/call",
			`,"params":{"name":"exec","arguments":{"machine":"bcross-web","command":"true","timeout":2000000000}}`)
		close(done)
	}()
	env = readAgentEnvelope(t, peer)
	var cmd2 protocol.ExecCommand
	if err := json.Unmarshal(env.Payload, &cmd2); err != nil {
		t.Fatalf("decode exec payload: %v", err)
	}
	if cmd2.Timeout != execTimeoutMax {
		t.Fatalf("sync timeout = %d, want the sync ceiling %d", cmd2.Timeout, execTimeoutMax)
	}
	replyAgent(t, peer, env.ReqID, protocol.ExecResult{ExitCode: 0})
	<-done
}

// Close cannot be raced by a job: the wait selects on the shutdown channel,
// records the unknown fate, and only then does Close return. This is what the
// job goroutines being in the server's WaitGroup is for.
func TestMCPExecJobIsAuditedWhenServerStops(t *testing.T) {
	s := newTestServer(t)
	st := testServerStore(t, s)
	seedMCPMachine(t, st, "bcross-web", "bcross")
	_ = st.CreateAPIKey("ops", "mach_mcp", "exec:*", "bcross")
	peer := fakeAgent(t, s, "bcross-web", "bcross")
	h := s.Routes()

	_, resp := mcpCall(t, h, "mach_mcp", "tools/call",
		`,"params":{"name":"exec_start","arguments":{"machine":"bcross-web","command":"long-running"}}`)
	jobID := structuredOf(t, resp)["job_id"].(string)
	_ = readAgentEnvelope(t, peer) // dispatched, never answered

	s.Close()

	_, resp = mcpCall(t, h, "mach_mcp", "tools/call",
		`,"params":{"name":"exec_status","arguments":{"job_id":"`+jobID+`"}}`)
	sc := structuredOf(t, resp)
	if sc["status"] != "refused" {
		t.Fatalf("abandoned job = %#v, want a terminal refusal", sc)
	}
	if !strings.Contains(sc["error"].(string), "shutting down") {
		t.Fatalf("abandoned job error = %q, want it to say the server stopped waiting", sc["error"])
	}

	// The durable record says the fate is unknown, rather than claiming success.
	rows, err := st.AuditList("bcross", "bcross-web", 10)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	found := false
	for _, r := range rows {
		if r.Command == "long-running" {
			found = true
			if !r.ExitCode.Valid || r.ExitCode.Int64 != -1 {
				t.Fatalf("abandoned job audit exit = %v, want -1", r.ExitCode)
			}
		}
	}
	if !found {
		t.Fatalf("abandoned job left no audit row: %#v", rows)
	}
}

// Cancelling a job sends the agent an exec_cancel naming the dispatch's own
// ReqID; the job then records whatever the agent's command actually did. A
// cancelled command reports 130 (Ctrl-C), never "timed out".
func TestMCPExecCancelStopsTheJob(t *testing.T) {
	s := newTestServer(t)
	st := testServerStore(t, s)
	seedMCPMachine(t, st, "bcross-web", "bcross")
	_ = st.CreateAPIKey("ops", "mach_mcp", "exec:*", "bcross")
	peer := fakeAgent(t, s, "bcross-web", "bcross")
	h := s.Routes()

	_, resp := mcpCall(t, h, "mach_mcp", "tools/call",
		`,"params":{"name":"exec_start","arguments":{"machine":"bcross-web","command":"sleep 60"}}`)
	jobID := structuredOf(t, resp)["job_id"].(string)
	env := readAgentEnvelope(t, peer)

	_, resp = mcpCall(t, h, "mach_mcp", "tools/call",
		`,"params":{"name":"exec_cancel","arguments":{"job_id":"`+jobID+`"}}`)
	if structuredOf(t, resp)["status"] != "cancelling" {
		t.Fatalf("exec_cancel = %#v, want cancelling", resp.Result)
	}

	// The agent's side of the socket carries the request: same ReqID as the
	// dispatch, so the agent can find the right process.
	cancelEnv := readAgentEnvelope(t, peer)
	if cancelEnv.Type != "exec_cancel" || cancelEnv.ReqID != env.ReqID {
		t.Fatalf("cancel frame = %+v, want exec_cancel for %q", cancelEnv, env.ReqID)
	}
	var cancel protocol.ExecCancel
	if err := json.Unmarshal(cancelEnv.Payload, &cancel); err != nil {
		t.Fatalf("decode cancel payload: %v", err)
	}
	if cancel.Reason != "cancelled by caller" {
		t.Fatalf("cancel reason = %q, want the caller's cancellation", cancel.Reason)
	}

	// The agent kills the process and answers on the normal path.
	replyAgent(t, peer, env.ReqID, protocol.ExecResult{ExitCode: 130, Error: "cancelled by caller"})
	waitForJobDone(t, h, "mach_mcp", jobID)
	_, resp = mcpCall(t, h, "mach_mcp", "tools/call",
		`,"params":{"name":"exec_status","arguments":{"job_id":"`+jobID+`"}}`)
	sc := structuredOf(t, resp)
	if sc["status"] != "finished" || sc["exit_code"].(float64) != 130 || sc["error"] != "cancelled by caller" {
		t.Fatalf("cancelled job = %#v, want finished/130 with the reason", sc)
	}

	// Cancelling again is not an error and not a second execution: the terminal
	// answer comes back.
	_, resp = mcpCall(t, h, "mach_mcp", "tools/call",
		`,"params":{"name":"exec_cancel","arguments":{"job_id":"`+jobID+`"}}`)
	if structuredOf(t, resp)["status"] != "finished" {
		t.Fatalf("second exec_cancel = %#v, want the terminal result", resp.Result)
	}
	s.Close()
}

// A dropped agent connection fails the job at once: the reply cannot arrive, so
// keeping the caller until the command's timeout would be waiting for an answer
// that is already impossible. The row records the unknown fate, not a timeout.
func TestMCPExecJobFailsImmediatelyOnAgentDisconnect(t *testing.T) {
	s := newTestServer(t)
	st := testServerStore(t, s)
	seedMCPMachine(t, st, "bcross-web", "bcross")
	_ = st.CreateAPIKey("ops", "mach_mcp", "exec:*", "bcross")
	peer := fakeAgent(t, s, "bcross-web", "bcross")
	h := s.Routes()

	_, resp := mcpCall(t, h, "mach_mcp", "tools/call",
		`,"params":{"name":"exec_start","arguments":{"machine":"bcross-web","command":"sleep 60"}}`)
	jobID := structuredOf(t, resp)["job_id"].(string)
	_ = readAgentEnvelope(t, peer) // dispatched; never answered

	start := time.Now()
	s.failPendingFor("bcross-web", "agent disconnected before the command reported a result")
	deadline := time.Now().Add(2 * time.Second)
	var sc map[string]any
	for {
		_, resp = mcpCall(t, h, "mach_mcp", "tools/call",
			`,"params":{"name":"exec_status","arguments":{"job_id":"`+jobID+`"}}`)
		sc = structuredOf(t, resp)
		if sc["status"] != "running" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("job still running %s after the disconnect", time.Since(start))
		}
		time.Sleep(10 * time.Millisecond)
	}
	if sc["status"] != "refused" || !strings.Contains(sc["error"].(string), "disconnected") {
		t.Fatalf("disconnected job = %#v, want a refusal naming the disconnect", sc)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("the caller waited %s for a disconnect", elapsed)
	}

	rows, err := st.AuditList("bcross", "bcross-web", 10)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	found := false
	for _, r := range rows {
		if r.Command == "sleep 60" {
			found = true
			if !r.ExitCode.Valid || r.ExitCode.Int64 != -1 {
				t.Fatalf("disconnected job audit exit = %v, want -1", r.ExitCode)
			}
		}
	}
	if !found {
		t.Fatalf("disconnected job left no audit row: %#v", rows)
	}
	s.Close()
}

// The registry's own bounds: a key cannot start unbounded agent processes, and
// a finished result expires. (Memory bytes are capped the same way; the
// constant is enforced in complete.)
func TestMCPJobRegistryBoundsAndExpiry(t *testing.T) {
	s := newTestServer(t)
	for i := 0; i < maxRunningJobsPerKey; i++ {
		if _, err := s.jobs.start("k", "o", "m"); err != nil {
			t.Fatalf("start %d: %v", i, err)
		}
	}
	if _, err := s.jobs.start("k", "o", "m"); err == nil {
		t.Fatal("started past the per-key running cap")
	}
	if _, err := s.jobs.start("k2", "o", "m"); err != nil {
		t.Fatalf("another key was blocked by the first key's cap: %v", err)
	}

	j, err := s.jobs.start("k3", "o", "m")
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	s.jobs.complete(j, http.StatusOK, []byte(`{"exit_code":0}`))
	if _, ok := s.jobs.snapshot(j.id, "k3", "o"); !ok {
		t.Fatal("completed job is not visible to its owner")
	}
	if _, ok := s.jobs.snapshot(j.id, "other", "o"); ok {
		t.Fatal("job visible to another key")
	}
	if _, ok := s.jobs.snapshot(j.id, "k3", "other-org"); ok {
		t.Fatal("job visible to another org")
	}
	s.jobs.mu.Lock()
	j.finished = time.Now().Add(-jobResultTTL - time.Minute)
	s.jobs.mu.Unlock()
	if _, ok := s.jobs.snapshot(j.id, "k3", "o"); ok {
		t.Fatal("expired job is still visible")
	}
}

// waitForJobDone polls until a job is terminal or fails the test.
func waitForJobDone(t *testing.T, h http.Handler, key, jobID string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, resp := mcpCall(t, h, key, "tools/call",
			`,"params":{"name":"exec_status","arguments":{"job_id":"`+jobID+`"}}`)
		status := structuredOf(t, resp)["status"]
		if status != "running" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("job %s never became terminal", jobID)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// testServerStore attaches a real store and broker to a server built
// without either.
func testServerStore(t *testing.T, s *Server) *store.Store {
	t.Helper()
	st, err := store.Open(t.TempDir() + "/mcp.db")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	s.st = st
	s.br = broker.New()
	return st
}
