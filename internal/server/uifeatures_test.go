package server

// Tests for the admin UI's parity with the console/admin API: the audit log
// page, the full approvals queue (status history and session-scoped grants),
// and org-scoped API-key and member management.

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/TevaServices/mach/internal/protocol"
	"github.com/TevaServices/mach/internal/store"
)

func TestUIAuditPageScopesRowsAndFiltersMachine(t *testing.T) {
	s, st, _ := newUITestServer(t)
	if err := st.CreateOrg("acme", "op-1"); err != nil {
		t.Fatalf("seed org: %v", err)
	}
	if err := st.CreateOrg("other", "op-1"); err != nil {
		t.Fatalf("seed org: %v", err)
	}
	seed := func(org, mach, cmd string) {
		if err := st.AuditInsert("2026-01-01T00:00:00Z", org, mach, cmd, "console:ops", sql.NullInt64{Int64: 0, Valid: true}, "out-"+mach, ""); err != nil {
			t.Fatalf("audit insert: %v", err)
		}
	}
	seed("acme", "acme-web", "uname -a")
	seed("other", "other-web", "secret-other-command")

	session, _ := signInAs(t, s, st, "acme", store.RoleAdmin, "acme-admin")
	h := s.Routes()
	page := uiGetPage(t, h, session, "/ui/audit")
	if !strings.Contains(page, "uname -a") || !strings.Contains(page, "out-acme-web") {
		t.Error("audit page does not show the visible org's row and output")
	}
	if strings.Contains(page, "secret-other-command") || strings.Contains(page, "out-other-web") {
		t.Error("audit page leaked another org's row")
	}
	filtered := uiGetPage(t, h, session, "/ui/audit?machine=acme-web&limit=50")
	if !strings.Contains(filtered, "uname -a") {
		t.Error("machine-filtered audit page lost its row")
	}
	if strings.Contains(filtered, "other-web") {
		t.Error("machine-filtered audit page included an unrelated machine")
	}

	// A superadmin sees the whole fleet's trail.
	s2, st2, p2 := newUITestServer(t)
	if err := st2.CreateOrg("acme", "op-1"); err != nil {
		t.Fatal(err)
	}
	if err := st2.AuditInsert("2026-01-01T00:00:00Z", "acme", "acme-web", "uname-all", "console:ops", sql.NullInt64{Int64: 0, Valid: true}, "", ""); err != nil {
		t.Fatal(err)
	}
	superSess, _ := uiSignIn(t, s2, p2)
	superPage := uiGetPage(t, s2.Routes(), superSess, "/ui/audit")
	if !strings.Contains(superPage, "uname-all") {
		t.Error("superadmin audit page does not show the row")
	}
}

func TestUIApprovalsHistoryShowsResolvedRowsAndApprovesForSession(t *testing.T) {
	s, st, p := newUITestServer(t)
	pendingID, err := st.CreateCommandApproval("bcross", "bcross-m1", "rm -rf /tmp/x", "rm -rf /tmp/x", store.ApprovalScopeOnce, "console")
	if err != nil {
		t.Fatalf("seed pending: %v", err)
	}
	doneID, err := st.CreateCommandApproval("bcross", "bcross-m1", "docker prune", "docker prune", store.ApprovalScopeOnce, "console")
	if err != nil {
		t.Fatalf("seed approved: %v", err)
	}
	if err := st.ApproveCommandApproval(doneID, store.ApprovalScopeOnce); err != nil {
		t.Fatalf("approve seed: %v", err)
	}
	session, csrf := uiSignIn(t, s, p)
	h := s.Routes()

	page := uiGetPage(t, h, session, "/ui/approvals/history")
	if !strings.Contains(page, "rm -rf /tmp/x") || !strings.Contains(page, "docker prune") {
		t.Error("approvals history does not show both the pending and resolved rows")
	}
	pendingPage := uiGetPage(t, h, session, "/ui/approvals/history?status=pending")
	if !strings.Contains(pendingPage, "rm -rf /tmp/x") || strings.Contains(pendingPage, "docker prune") {
		t.Error("pending filter did not narrow the approvals history")
	}
	code, body, _ := uiPOST(t, h, session, csrf, "/ui/approve",
		"id="+itoa(pendingID)+"&view=history&status=pending&limit=50&scope=session", true)
	if code != http.StatusOK {
		t.Fatalf("approve session from history returned %d: %s", code, body)
	}
	if !strings.Contains(body, `id="approvals-history"`) {
		t.Error("history action response does not carry the history swap root")
	}
	ap, err := st.CommandApprovalByID(pendingID)
	if err != nil || ap == nil {
		t.Fatalf("re-read approval: %v", err)
	}
	if ap.Status != "approved" || ap.Scope != store.ApprovalScopeSession {
		t.Errorf("approval = status %q scope %q, want approved/session", ap.Status, ap.Scope)
	}
}

func itoa(n int64) string {
	if n == 0 {
		return "0"
	}
	var b [24]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func TestUIKeyCreateRevokeStaysInOrg(t *testing.T) {
	s, st, _ := newUITestServer(t)
	if err := st.CreateOrg("acme", "op-1"); err != nil {
		t.Fatalf("seed org: %v", err)
	}
	if err := st.CreateOrg("other", "op-1"); err != nil {
		t.Fatalf("seed org: %v", err)
	}
	session, csrf := signInAs(t, s, st, "acme", store.RoleAdmin, "acme-admin")
	h := s.Routes()

	code, body, _ := uiPOST(t, h, session, csrf, "/ui/orgs/keys/add",
		"org=acme&name=DeployKey&scopes=admin", true)
	if code != http.StatusOK {
		t.Fatalf("create key returned %d: %s", code, body)
	}
	if !strings.Contains(body, "New API key") || !strings.Contains(body, "Copy") {
		t.Error("created key response does not show the one-time secret panel")
	}
	secretRe := regexp.MustCompile(`mach_[a-f0-9]{48}`)
	sec := secretRe.FindString(body)
	if sec == "" {
		t.Fatal("created key response carries no secret")
	}
	keys, err := st.ListAPIKeys("acme")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, k := range keys {
		if k.Name == "deploykey" && k.Scopes == "exec:*" && k.Org == "acme" {
			found = true
		}
	}
	if !found {
		t.Fatalf("created key not stored with normalized name/scopes: %+v", keys)
	}
	if ok, name, scopes, org, err := st.APIKeyExists(sec); err != nil || !ok || name != "deploykey" || scopes != "exec:*" || org != "acme" {
		t.Fatalf("created secret does not authenticate: ok=%v name=%q scopes=%q org=%q err=%v", ok, name, scopes, org, err)
	}

	// Same key name in another org: revoking acme's must not touch other's.
	otherSecret := "mach_" + store.RandToken(24)
	if err := st.CreateAPIKey("deploykey", otherSecret, "readonly", "other"); err != nil {
		t.Fatal(err)
	}
	code, body, _ = uiPOST(t, h, session, csrf, "/ui/orgs/keys/revoke", "org=acme&name=deploykey", true)
	if code != http.StatusOK {
		t.Fatalf("revoke key returned %d: %s", code, body)
	}
	if ok, _, _, _, _ := st.APIKeyExists(sec); ok {
		t.Error("revoked key still authenticates")
	}
	if ok, _, _, _, _ := st.APIKeyExists(otherSecret); !ok {
		t.Error("revoking acme's key also revoked other org's same-named key")
	}

	// A viewer cannot mint or revoke keys.
	viewerSess, viewerCSRF := signInAs(t, s, st, "acme", store.RoleViewer, "acme-viewer")
	code, _, _ = uiPOST(t, s.Routes(), viewerSess, viewerCSRF, "/ui/orgs/keys/add",
		"org=acme&name=viewerkey&scopes=readonly", true)
	if code != http.StatusForbidden {
		t.Errorf("viewer key create returned %d, want 403", code)
	}
}

func TestUIMemberAddRemoveAndLastSuperadminGuard(t *testing.T) {
	s, st, _ := newUITestServer(t)
	if err := st.CreateOrg("acme", "op-1"); err != nil {
		t.Fatalf("seed org: %v", err)
	}
	session, csrf := signInAs(t, s, st, "acme", store.RoleAdmin, "acme-admin")
	h := s.Routes()

	code, body, _ := uiPOST(t, h, session, csrf, "/ui/orgs/members/add",
		"org=acme&email=bob@example.com&role=viewer", true)
	if code != http.StatusOK {
		t.Fatalf("add member returned %d: %s", code, body)
	}
	if !strings.Contains(body, "bob@example.com") {
		t.Error("org page after add does not list the new member")
	}
	ms, err := st.MembersByEmail("bob@example.com")
	if err != nil || len(ms) != 1 || ms[0].Org != "acme" || ms[0].Role != store.RoleViewer {
		t.Fatalf("stored memberships = %+v (err %v)", ms, err)
	}
	if code, _, _ := uiPOST(t, h, session, csrf, "/ui/orgs/members/add",
		"org=acme&email=bob@example.com&role=viewer", true); code != http.StatusConflict {
		t.Errorf("duplicate member returned %d, want 409", code)
	}
	if code, _, _ := uiPOST(t, h, session, csrf, "/ui/orgs/members/add",
		"org=acme&email=evil@example.com&role=superadmin", true); code != http.StatusBadRequest {
		t.Errorf("org admin adding superadmin returned %d, want 400", code)
	}
	code, body, _ = uiPOST(t, h, session, csrf, "/ui/orgs/members/remove",
		"org=acme&email=bob@example.com", true)
	if code != http.StatusOK {
		t.Fatalf("remove member returned %d: %s", code, body)
	}
	if ms, _ := st.MembersByEmail("bob@example.com"); len(ms) != 0 {
		t.Errorf("removed member still present: %+v", ms)
	}

	// Superadmin management is global, and the last superadmin cannot be removed.
	s2, st2, p2 := newUITestServer(t)
	superSess, superCSRF := uiSignIn(t, s2, p2)
	h2 := s2.Routes()
	code, _, _ = uiPOST(t, h2, superSess, superCSRF, "/ui/superadmins/add",
		"email=second@example.com", true)
	if code != http.StatusOK {
		t.Fatalf("add superadmin returned %d", code)
	}
	code, _, _ = uiPOST(t, h2, superSess, superCSRF, "/ui/superadmins/remove",
		"email=second@example.com", true)
	if code != http.StatusOK {
		t.Fatalf("remove superadmin returned %d", code)
	}
	code, _, _ = uiPOST(t, h2, superSess, superCSRF, "/ui/superadmins/remove",
		"email=op@example.com", true)
	if code != http.StatusConflict {
		t.Errorf("removing the last superadmin returned %d, want 409", code)
	}
	_ = st2
}

func TestUIMachinePageOffersExecOnlyToOperatorsAndLoadsSealSupport(t *testing.T) {
	s, st := newSecretsTestServer(t)
	seedMachine(t, st, "bcross-web", "bcross")
	m, err := st.MachineByName("bcross-web")
	if err != nil || m == nil {
		t.Fatalf("machine: %v %+v", err, m)
	}
	path := "/ui/machine/" + itoa(m.ID)

	operatorSess, _ := signInAs(t, s, st, "bcross", store.RoleOperator, "bcross-op")
	h := s.Routes()
	req := httptest.NewRequest("GET", path, nil)
	req.AddCookie(operatorSess)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("machine page = %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{`id="exec-form"`, `action="/ui/exec"`, `/static/exec.js?v=`, `/static/wasm_exec.js?v=`, `data-mach-exec=`} {
		if !strings.Contains(body, want) {
			t.Errorf("operator machine page missing %q", want)
		}
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "'wasm-unsafe-eval'") {
		t.Errorf("machine page CSP does not allow the browser seal wasm: %q", csp)
	}

	viewerSess, _ := signInAs(t, s, st, "bcross", store.RoleViewer, "bcross-viewer")
	viewerBody := uiGetPage(t, h, viewerSess, path)
	if strings.Contains(viewerBody, `id="exec-form"`) || !strings.Contains(viewerBody, "cannot run commands") {
		t.Error("viewer machine page offers a command form instead of explaining the role limit")
	}
}

func TestUIExecUsesTheConsolePipelineAndRefusesUnsealedWhenE2EIsOn(t *testing.T) {
	s, st := newSecretsTestServer(t)
	pubHex, priv := seedMachine(t, st, "bcross-web", "bcross")
	h := s.Routes()
	operatorSess, csrf := signInAs(t, s, st, "bcross", store.RoleOperator, "bcross-op")
	h = s.Routes()

	// E2E is on by default and this machine has no E2E key, so plaintext is
	// the honest fallback — and the command runs through the real agent relay.
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	ws := dialAgent(t, srv.URL, "bcross-web", pubHex, priv)
	frames := readAgentFrames(ws)

	req := httptest.NewRequest("POST", "/ui/exec", strings.NewReader("machine=bcross-web&command=echo+hi&timeout=10&csrf="+csrf))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.AddCookie(operatorSess)
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		h.ServeHTTP(rec, req)
		close(done)
	}()

	deadline := time.After(10 * time.Second)
	var reqID string
	for reqID == "" {
		select {
		case env := <-frames:
			if env.Type != "exec" {
				continue
			}
			var cmd protocol.ExecCommand
			if err := json.Unmarshal(env.Payload, &cmd); err != nil {
				t.Fatalf("exec payload: %v", err)
			}
			if cmd.Command != "echo hi" {
				t.Fatalf("command = %q, want echo hi", cmd.Command)
			}
			reqID = env.ReqID
		case <-deadline:
			t.Fatal("no exec frame reached the agent")
		}
	}
	reply, _ := json.Marshal(protocol.ExecResult{ExitCode: 7, Stdout: "hi\n"})
	if err := ws.WriteJSON(protocol.Envelope{Type: "exec_result", ReqID: reqID, Payload: reply}); err != nil {
		t.Fatalf("exec_result: %v", err)
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("UI exec handler did not finish")
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("UI exec returned %d: %s", rec.Code, rec.Body.String())
	}
	var res protocol.ExecResult
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("UI exec body: %v", err)
	}
	if res.ExitCode != 7 || res.Stdout != "hi\n" {
		t.Errorf("UI exec result = %+v, want exit 7 / hi", res)
	}

	// With an E2E key present and E2E on, an unsealed plain form post is
	// refused before dispatch rather than silently downgrading.
	seedE2EMachine(t, st, "bcross-e2e", "bcross")
	req2 := httptest.NewRequest("POST", "/ui/exec", strings.NewReader("machine=bcross-e2e&command=echo+unsealed&csrf="+csrf))
	req2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req2.Header.Set("Accept", "application/json")
	req2.AddCookie(operatorSess)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("unsealed UI exec with E2E available returned %d, want 403 (%s)", rec2.Code, rec2.Body.String())
	}
	if !strings.Contains(rec2.Body.String(), "unsealed") {
		t.Errorf("refusal does not explain the missing seal: %s", rec2.Body.String())
	}
}

func TestUIPurgeAuditRequiresTypedNameAndErasesHistory(t *testing.T) {
	s, st, p := newUITestServer(t)
	seedMachine(t, st, "bcross-a", "bcross")
	if err := st.AuditInsert("2026-01-01T00:00:00Z", "bcross", "bcross-a", "secret history", "console:ops",
		sql.NullInt64{Int64: 0, Valid: true}, "out", ""); err != nil {
		t.Fatal(err)
	}
	session, csrf := uiSignIn(t, s, p)
	h := s.Routes()
	code, _, _ := uiPOST(t, h, session, csrf, "/ui/revoke",
		"machine=bcross-a&purge_audit=1&confirm_name=wrong", true)
	if code != http.StatusBadRequest {
		t.Fatalf("purge with wrong typed name returned %d, want 400", code)
	}
	if rows, _ := st.AuditList("bcross", "bcross-a", 10); len(rows) != 1 {
		t.Fatalf("audit rows after refused purge = %d, want 1", len(rows))
	}
	code, body, _ := uiPOST(t, h, session, csrf, "/ui/revoke",
		"machine=bcross-a&purge_audit=1&confirm_name=bcross-a", true)
	if code != http.StatusOK {
		t.Fatalf("confirmed purge revoke returned %d: %s", code, body)
	}
	if rows, _ := st.AuditList("bcross", "bcross-a", 10); len(rows) != 0 {
		t.Errorf("audit rows after purge = %d, want 0", len(rows))
	}
	m, _ := st.MachineByName("bcross-a")
	if m == nil || !m.Revoked {
		t.Error("machine was not revoked by purge revoke")
	}
}
