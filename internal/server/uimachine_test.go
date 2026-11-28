package server

// The machine details page and the machine column on the secrets page. Both
// surfaces show NAMES only — a value never reaches this control plane — and
// both are gated by the same org membership that scopes the secrets page, so
// the numeric machine id cannot be used to read another tenant's fleet.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/TevaServices/mach/internal/protocol"
	"github.com/TevaServices/mach/internal/store"
)

// uiGetStatus is uiGetPage without the "must be 200" assertion, for the
// refusal cases (an absent or out-of-reach machine id is a 404).
func uiGetStatus(t *testing.T, h http.Handler, session *http.Cookie, path string) (int, string) {
	t.Helper()
	req := httptest.NewRequest("GET", path, nil)
	if session != nil {
		req.AddCookie(session)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func TestUIMachinePageShowsOnlyThatMachinesSecrets(t *testing.T) {
	s, st := newSecretsTestServer(t)
	seedE2EMachine(t, st, "bcross-a", "bcross")
	seedE2EMachine(t, st, "bcross-b", "bcross")
	seedE2EMachine(t, st, "xy-web", "xy")
	a, err := st.MachineByName("bcross-a")
	if err != nil || a == nil {
		t.Fatalf("machine a: %v %+v", err, a)
	}
	b, err := st.MachineByName("bcross-b")
	if err != nil || b == nil {
		t.Fatalf("machine b: %v %+v", err, b)
	}
	xy, err := st.MachineByName("xy-web")
	if err != nil || xy == nil {
		t.Fatalf("machine xy: %v %+v", err, xy)
	}
	for _, n := range []string{"A_KEY", "B_KEY"} {
		if err := st.UpsertSecret("bcross", n, "console:ops"); err != nil {
			t.Fatalf("registry %s: %v", n, err)
		}
	}
	if err := st.UpsertSecret("xy", "XY_KEY", "agent"); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertSecretMachine("bcross", "A_KEY", a.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertSecretMachine("bcross", "B_KEY", b.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertSecretMachine("xy", "XY_KEY", xy.ID); err != nil {
		t.Fatal(err)
	}

	// Sign in once before Routes(): the /ui block is registered only while the
	// server has UI configuration. Each later sign-in replaces that config, so
	// the cookie used for a request must come from the sign-in immediately
	// before it.
	_, _ = signInAs(t, s, st, "bcross", store.RoleViewer, "viewer-1")
	h := s.Routes()

	session, _ := signInAs(t, s, st, "bcross", store.RoleViewer, "viewer-1")
	body := uiGetPage(t, h, session, fmt.Sprintf("/ui/machine/%d", a.ID))
	if !strings.Contains(body, "bcross-a") || !strings.Contains(body, "A_KEY") {
		t.Errorf("machine page is missing the machine or its secret: %s", body)
	}
	for _, unwanted := range []string{"B_KEY", "XY_KEY"} {
		if strings.Contains(body, unwanted) {
			t.Errorf("machine page for bcross-a leaked %q: %s", unwanted, body)
		}
	}

	// The other machine in the same org is a different page.
	body = uiGetPage(t, h, session, fmt.Sprintf("/ui/machine/%d", b.ID))
	if !strings.Contains(body, "B_KEY") || strings.Contains(body, "A_KEY") {
		t.Errorf("machine page for bcross-b shows the wrong secret set: %s", body)
	}

	// A viewer of another org gets the same 404 an absent id gets; the id is
	// not a way to probe the fleet.
	xySession, _ := signInAs(t, s, st, "xy", store.RoleViewer, "xy-viewer")
	if code, _ := uiGetStatus(t, h, xySession, fmt.Sprintf("/ui/machine/%d", a.ID)); code != http.StatusNotFound {
		t.Errorf("another org's viewer read machine %d: status %d, want 404", a.ID, code)
	}
	if code, _ := uiGetStatus(t, h, xySession, "/ui/machine/999999"); code != http.StatusNotFound {
		t.Errorf("unknown machine id = %d, want 404", code)
	}
	if code, _ := uiGetStatus(t, h, xySession, "/ui/machine/not-a-number"); code != http.StatusNotFound {
		t.Errorf("non-numeric machine id = %d, want 404", code)
	}

	// A superadmin reads every org, which is what the role means.
	superSession, _ := signInAs(t, s, st, "", store.RoleSuperadmin, "root")
	body = uiGetPage(t, h, superSession, fmt.Sprintf("/ui/machine/%d", xy.ID))
	if !strings.Contains(body, "XY_KEY") {
		t.Errorf("superadmin machine page is missing the org's secret: %s", body)
	}
}

func TestUISecretsPageShowsTheMachinesForEachSecret(t *testing.T) {
	s, st := newSecretsTestServer(t)
	seedE2EMachine(t, st, "bcross-a", "bcross")
	seedE2EMachine(t, st, "bcross-b", "bcross")
	a, err := st.MachineByName("bcross-a")
	if err != nil || a == nil {
		t.Fatalf("machine a: %v %+v", err, a)
	}
	b, err := st.MachineByName("bcross-b")
	if err != nil || b == nil {
		t.Fatalf("machine b: %v %+v", err, b)
	}
	// One name on two machines, and one registry row with no placement (an
	// older row, or a machine that has not announced since the table existed).
	if err := st.UpsertSecret("bcross", "SHARED_KEY", "console:ops"); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertSecret("bcross", "UNPLACED_KEY", "agent"); err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{a.ID, b.ID} {
		if err := st.UpsertSecretMachine("bcross", "SHARED_KEY", id); err != nil {
			t.Fatal(err)
		}
	}

	_, _ = signInAs(t, s, st, "bcross", store.RoleOperator, "member-1")
	h := s.Routes()
	session, _ := signInAs(t, s, st, "bcross", store.RoleOperator, "member-1")
	body := uiGetPage(t, h, session, "/ui/secrets")

	for _, want := range []string{
		`<th scope="col">Machines</th>`,
		fmt.Sprintf(`/ui/machine/%d`, a.ID),
		fmt.Sprintf(`/ui/machine/%d`, b.ID),
		"bcross-a", "bcross-b",
		"UNPLACED_KEY", "not recorded",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("secrets page missing %q: %s", want, body)
		}
	}
}

// An action taken from the machine page refreshes that page rather than
// bouncing to the fleet: the forms carry view/id, and both the htmx and plain
// post paths answer at the machine.
func TestUIMachinePageActionsRefreshThatPage(t *testing.T) {
	s, st, p := newUITestServer(t)
	if err := st.CreateMachine("bcross-a", "pub-a", "h", "linux", "amd64", "v", "", false, "bcross"); err != nil {
		t.Fatalf("seed: %v", err)
	}
	m, err := st.MachineByName("bcross-a")
	if err != nil || m == nil {
		t.Fatalf("machine: %v %+v", err, m)
	}
	h := s.Routes()
	session, csrf := uiSignIn(t, s, p)
	page := fmt.Sprintf("/ui/machine/%d", m.ID)
	formID := fmt.Sprintf("machine=bcross-a&view=machine&id=%d", m.ID)

	// The page carries the machine-scoped actions, each carrying the page's
	// own view/id so the handler knows where to answer.
	body := uiGetPage(t, h, session, page)
	for _, want := range []string{
		`action="/ui/block"`, `action="/ui/revoke"`, `action="/ui/delete"`,
		`name="view" value="machine"`, fmt.Sprintf(`name="id" value="%d"`, m.ID),
	} {
		if !strings.Contains(body, want) {
			t.Errorf("machine page missing %q: %s", want, body)
		}
	}

	// A plain form post lands back on the machine page with its notice code.
	code, _, rec := uiPOST(t, h, session, csrf, "/ui/block", formID, false)
	if code != http.StatusSeeOther {
		t.Fatalf("plain block returned %d, want 303", code)
	}
	if loc := rec.Header().Get("Location"); loc != page+"?n=blocked" {
		t.Fatalf("plain block redirected to %q, want %q", loc, page+"?n=blocked")
	}
	if got, _ := st.MachineByName("bcross-a"); got == nil || !got.Blocked {
		t.Fatal("block did not take effect")
	}

	// The htmx path returns the refreshed machine content plus the notice.
	code, body, _ = uiPOST(t, h, session, csrf, "/ui/unblock", formID, true)
	if code != http.StatusOK {
		t.Fatalf("htmx unblock returned %d", code)
	}
	if !strings.Contains(body, `id="machine-main"`) {
		t.Errorf("unblock response is not the machine page fragment: %s", body)
	}
	if !strings.Contains(body, uiNoticeText("unblocked")) {
		t.Errorf("unblock response is missing its notice: %s", body)
	}
	if got, _ := st.MachineByName("bcross-a"); got == nil || got.Blocked {
		t.Fatal("unblock did not take effect")
	}

	// Revoke is the same page, now in its terminal state.
	code, body, _ = uiPOST(t, h, session, csrf, "/ui/revoke", formID, true)
	if code != http.StatusOK {
		t.Fatalf("htmx revoke returned %d", code)
	}
	if !strings.Contains(body, "revoked") || !strings.Contains(body, `id="machine-main"`) {
		t.Errorf("revoke response is not the refreshed machine page: %s", body)
	}
}

// Delete keeps its typed-name confirmation, and because it removes the page it
// was invoked from, the confirmed request hands the browser back to the fleet
// with the notice.
func TestUIMachinePageDeleteConfirmsThenReturnsToFleet(t *testing.T) {
	s, st, p := newUITestServer(t)
	if err := st.CreateMachine("bcross-a", "pub-a", "h", "linux", "amd64", "v", "", false, "bcross"); err != nil {
		t.Fatalf("seed: %v", err)
	}
	m, err := st.MachineByName("bcross-a")
	if err != nil || m == nil {
		t.Fatalf("machine: %v %+v", err, m)
	}
	h := s.Routes()
	session, csrf := uiSignIn(t, s, p)
	formID := fmt.Sprintf("machine=bcross-a&view=machine&id=%d", m.ID)

	// First click: a confirmation in the machine page's own panel. Nothing is
	// deleted until the name is typed.
	code, body, _ := uiPOST(t, h, session, csrf, "/ui/delete", formID, true)
	if code != http.StatusOK {
		t.Fatalf("delete confirmation returned %d", code)
	}
	if !strings.Contains(body, "confirm_name") || !strings.Contains(body, `hx-target="#machine-confirm"`) {
		t.Fatalf("no machine-page typed-name confirmation was rendered: %s", body)
	}
	if got, _ := st.MachineByName("bcross-a"); got == nil {
		t.Fatal("the machine was deleted before confirmation")
	}

	// Confirmed: htmx is told to leave for the fleet; the row is gone.
	code, _, rec := uiPOST(t, h, session, csrf, "/ui/delete", formID+"&confirm=1&confirm_name=bcross-a", true)
	if code != http.StatusOK {
		t.Fatalf("confirmed delete returned %d", code)
	}
	if loc := rec.Header().Get("HX-Redirect"); loc != "/ui?n=deleted" {
		t.Fatalf("confirmed delete did not leave for the fleet: HX-Redirect %q", loc)
	}
	if got, _ := st.MachineByName("bcross-a"); got != nil {
		t.Fatal("the machine survived a confirmed delete")
	}
}

// The secrets list on the machine page carries the same org-wide delete the
// secrets page does, with its typed-name confirmation, and returns to the
// machine whose list changed.
func TestUIMachinePageSecretDelete(t *testing.T) {
	s, st, p := newUITestServer(t)
	if err := st.CreateMachine("bcross-a", "pub-a", "h", "linux", "amd64", "v", "", false, "bcross"); err != nil {
		t.Fatalf("seed: %v", err)
	}
	m, err := st.MachineByName("bcross-a")
	if err != nil || m == nil {
		t.Fatalf("machine: %v %+v", err, m)
	}
	if err := st.UpsertSecret("bcross", "DB_PASSWORD", "console:ops"); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertSecretMachine("bcross", "DB_PASSWORD", m.ID); err != nil {
		t.Fatal(err)
	}
	h := s.Routes()
	session, csrf := uiSignIn(t, s, p)
	page := fmt.Sprintf("/ui/machine/%d", m.ID)
	formBase := fmt.Sprintf("org=bcross&name=DB_PASSWORD&view=machine&id=%d", m.ID)

	// The row's Delete targets the machine page's own confirmation panel.
	body := uiGetPage(t, h, session, page)
	if !strings.Contains(body, `hx-target="#machine-secret-confirm"`) {
		t.Errorf("the secret row has no machine-page delete action: %s", body)
	}

	// First click: typed-name confirmation, secret untouched.
	code, body, _ := uiPOST(t, h, session, csrf, "/ui/secrets/delete", formBase, true)
	if code != http.StatusOK {
		t.Fatalf("secret delete confirmation returned %d", code)
	}
	if !strings.Contains(body, "confirm_name") || !strings.Contains(body, `hx-target="#machine-secret-confirm"`) {
		t.Fatalf("no machine-page secret confirmation was rendered: %s", body)
	}
	if known, _ := st.SecretKnown("bcross", "DB_PASSWORD"); !known {
		t.Fatal("the secret was deleted before confirmation")
	}

	// Confirmed on the htmx path: the machine page comes back with the notice,
	// and the name is gone from both the registry and the placement list.
	code, body, _ = uiPOST(t, h, session, csrf, "/ui/secrets/delete",
		formBase+"&confirm=1&confirm_name=DB_PASSWORD", true)
	if code != http.StatusOK {
		t.Fatalf("confirmed secret delete returned %d", code)
	}
	if !strings.Contains(body, `id="machine-main"`) || !strings.Contains(body, "Secret deleted from this org") {
		t.Errorf("secret delete response is not the refreshed machine page: %s", body)
	}
	if known, _ := st.SecretKnown("bcross", "DB_PASSWORD"); known {
		t.Fatal("the secret survived a confirmed delete")
	}
	if got, _ := st.ListSecretsForMachine("bcross", m.ID); len(got) != 0 {
		t.Fatalf("placements after secret delete = %+v, want none", got)
	}

	// The scripting-off path returns to the machine page too, from the view/id
	// carried by its confirmation form.
	if err := st.UpsertSecret("bcross", "DB_PASSWORD", "console:ops"); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertSecretMachine("bcross", "DB_PASSWORD", m.ID); err != nil {
		t.Fatal(err)
	}
	code, _, rec := uiPOST(t, h, session, csrf, "/ui/secrets/delete",
		formBase+"&confirm=1&confirm_name=DB_PASSWORD", false)
	if code != http.StatusSeeOther {
		t.Fatalf("plain secret delete returned %d, want 303", code)
	}
	if loc := rec.Header().Get("Location"); loc != page+"?n=secretdeleted" {
		t.Fatalf("plain secret delete redirected to %q, want %q", loc, page+"?n=secretdeleted")
	}
}

// An announce is the machine's complete list, so the control plane must make
// that machine's placements match it: a name removed on the box disappears
// from the machine page, and a newly announced one appears. The announce's
// self-reported org is ignored — the machine row already says which tenant it
// belongs to.
func TestSecretsAnnounceReconcilesMachinePlacements(t *testing.T) {
	s, st := newSecretsTestServer(t)
	_, pubHex, priv := seedE2EMachine(t, st, "bcross-web", "bcross")
	m, err := st.MachineByName("bcross-web")
	if err != nil || m == nil {
		t.Fatalf("machine: %v %+v", err, m)
	}
	if err := st.UpsertSecret("bcross", "OLD_KEY", "agent"); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertSecretMachine("bcross", "OLD_KEY", m.ID); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(s.Routes())
	t.Cleanup(srv.Close)
	ws := dialAgent(t, srv.URL, "bcross-web", pubHex, priv)
	frames := readAgentFrames(ws)

	payload, _ := json.Marshal(protocol.SecretsAnnounce{Org: "xy", Names: []string{"NEW_KEY"}})
	if err := ws.WriteJSON(protocol.Envelope{Type: "secrets_announce", Payload: payload}); err != nil {
		t.Fatalf("write announce: %v", err)
	}
	deadline := time.After(10 * time.Second)
	acked := false
	for !acked {
		select {
		case env, ok := <-frames:
			if !ok {
				t.Fatal("agent socket closed before the announce ack")
			}
			if env.Type == "secrets_announce_ack" {
				acked = true
			}
		case <-deadline:
			t.Fatal("no secrets_announce_ack within 10s")
		}
	}

	got, err := st.ListSecretsForMachine("bcross", m.ID)
	if err != nil || len(got) != 1 || got[0].Name != "NEW_KEY" {
		t.Fatalf("placements after announce = %+v err=%v, want just NEW_KEY", got, err)
	}
	if known, _ := st.SecretKnown("bcross", "NEW_KEY"); !known {
		t.Fatal("the announced name was not registered for the machine's org")
	}
	if known, _ := st.SecretKnown("xy", "NEW_KEY"); known {
		t.Fatal("the announce's self-reported org was trusted instead of the machine row's")
	}
}
