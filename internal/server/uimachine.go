package server

// The machine details page: one machine's reported facts, its state, and the
// secret NAMES the control plane knows it holds.
//
// It is a read page. Everything that mutates a machine stays on the fleet rows
// (and the CLI), so this page adds no second door to block/revoke/delete. The
// secret list is the recorded placement table — evidence from a successful
// push or the machine's own announce — not a live relay, so the page works
// while the machine is offline and never makes a browser wait on an agent.
//
// Access is membership, not action: a viewer of the machine's org may read it,
// because the page shows names the secrets page already shows that viewer.
// Absent, unowned and another tenant's machines all answer 404, so the numeric
// id cannot be used to enumerate the fleet.

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/TevaServices/mach/internal/store"
	"github.com/TevaServices/mach/internal/version"
)

// machineSecretRow is one secret name the control plane knows this machine
// holds, with the freshest evidence for it. No value field, by construction.
type machineSecretRow struct {
	Name       string
	LastSeenAt string
}

type machinePageData struct {
	ID               int64
	Name             string
	Org              string
	Hostname         string
	OS               string
	Arch             string
	AgentVer         string
	CreatedAt        string
	AgentSkew        bool
	Online           bool
	Blocked          bool
	Revoked          bool
	Temporary        bool
	E2EEnabled       bool
	E2EMode          string
	E2EReason        string
	CanExec          bool
	ExecJSON         string
	ExecAssetVersion string
	Exec             *machineExecView
	Secrets          []machineSecretRow
	// CSRF is the session's token, for the plain-form fallback. The htmx path
	// also carries it in the shell's X-CSRF-Token header; both are required by
	// the action wrapper, and neither is optional.
	CSRF string
	// Notice is only carried on an action's fragment response; the full page
	// renders the same sentence through the shell.
	Notice string
}

// machineExecInfo is what the machine page's exec.js needs to decide whether
// and how to seal a command: the machine's public E2E key, its org and the
// effective E2E posture. Public facts only — no secret and no key material.
type machineExecInfo struct {
	Machine    string `json:"machine"`
	Org        string `json:"org"`
	PubE2E     string `json:"pub_e2e,omitempty"`
	E2EEnabled bool   `json:"e2e_enabled"`
	E2EReason  string `json:"e2e_reason,omitempty"`
}

// machineExecView is the outcome (or refusal) of a one-shot command run from
// the no-JS form fallback, rendered in the machine page.
type machineExecView struct {
	Ran      bool
	ExitCode int
	Stdout   string
	Stderr   string
	Error    string
}

// handleUIMachine renders /ui/machine/{id}.
func (s *Server) handleUIMachine(w http.ResponseWriter, r *http.Request, sess uiSession) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.NotFound(w, r)
		return
	}
	// The machine page loads the browser seal wasm for sealed one-shot exec,
	// the same way the secrets page does for pushes; every other UI page keeps
	// the stricter default policy.
	w.Header().Set("Content-Security-Policy", uiCSPWasm)
	data, err := s.machinePageDataFor(sess, id)
	if err != nil {
		s.uiFail(w, r, http.StatusInternalServerError, "The database could not be read. Nothing was changed.")
		return
	}
	if data == nil {
		// The same answer for an absent row, an unowned one, and one in
		// another tenant: the page's numeric id is not a fleet probe.
		http.NotFound(w, r)
		return
	}
	s.renderPage(w, http.StatusOK, sess, uiNoticeText(r.URL.Query().Get("n")), "Machine "+data.Name, uiTmpl, "machine", *data)
}

// machinePageDataFor loads one machine and its placements for a full page and
// for the fragment an action swaps back in. It returns (nil, nil) when the
// machine is absent or outside the session's reach, which both callers answer
// as a 404.
func (s *Server) machinePageDataFor(sess uiSession, id int64) (*machinePageData, error) {
	m, err := s.st.MachineByID(id)
	if err != nil {
		return nil, err
	}
	if m == nil || !sess.maySeeMachine(m) {
		return nil, nil
	}
	placements, err := s.st.ListSecretsForMachine(m.Org, m.ID)
	if err != nil {
		return nil, err
	}
	e2e := s.e2eStateForMachineRow(m)
	execJSON, _ := json.Marshal(machineExecInfo{
		Machine: m.Name, Org: m.Org, PubE2E: m.PubE2E,
		E2EEnabled: e2e.Enabled, E2EReason: e2e.Reason,
	})
	data := machinePageData{
		ID: m.ID, Name: m.Name, Org: m.Org, Hostname: m.Hostname,
		OS: m.OS, Arch: m.Arch, AgentVer: m.AgentVer, CreatedAt: m.CreatedAt,
		AgentSkew: m.AgentVer != "" && m.AgentVer != version.Version,
		Online:    s.agentOnline(m.Name),
		Blocked:   m.Blocked, Revoked: m.Revoked, Temporary: m.Temporary,
		E2EEnabled: e2e.Enabled, E2EMode: e2e.Mode, E2EReason: e2e.Reason,
		CanExec: sess.uiCanActOnOrg(m.Org), ExecJSON: string(execJSON),
		ExecAssetVersion: assetVersion,
		Secrets:          make([]machineSecretRow, 0, len(placements)),
		CSRF:             sess.CSRF,
	}
	for _, p := range placements {
		data.Secrets = append(data.Secrets, machineSecretRow{Name: p.Name, LastSeenAt: p.LastSeenAt})
	}
	return &data, nil
}

// machineViewID reports the machine a form post came from when it carries the
// machine page's own fields. Other surfaces omit both, so they keep their
// fleet-page responses.
func machineViewID(r *http.Request) (int64, bool) {
	if r.PostFormValue("view") != "machine" {
		return 0, false
	}
	id, err := strconv.ParseInt(r.PostFormValue("id"), 10, 64)
	if err != nil || id <= 0 {
		return 0, false
	}
	return id, true
}

// machineRefreshOrRedirect answers an action taken on the machine page: an
// htmx request gets the refreshed page content plus the out-of-band notice,
// and a plain form post is redirected back to the same page with the notice
// code in the query. Delete does not use this — the row is gone afterwards,
// so it redirects to the fleet.
func (s *Server) machineRefreshOrRedirect(w http.ResponseWriter, r *http.Request, sess uiSession, id int64, noticeCode string) {
	s.machineRespond(w, r, sess, id, uiNoticeText(noticeCode), noticeCode)
}

// machineRespond is machineRefreshOrRedirect with a caller-composed notice,
// for an action whose sentence carries a per-machine summary (the secret
// delete fan-out) as well as the fixed code.
func (s *Server) machineRespond(w http.ResponseWriter, r *http.Request, sess uiSession, id int64, notice, noticeCode string) {
	if r.Header.Get("HX-Request") != "" {
		data, err := s.machinePageDataFor(sess, id)
		if err != nil {
			s.uiFail(w, r, http.StatusInternalServerError, "The database could not be read. Nothing was changed.")
			return
		}
		if data == nil {
			http.NotFound(w, r)
			return
		}
		data.Notice = notice
		s.renderFragment(w, sess, uiTmpl, "machineaction", *data)
		return
	}
	http.Redirect(w, r, "/ui/machine/"+strconv.FormatInt(id, 10)+"?n="+noticeCode, http.StatusSeeOther)
}

// maySeeMachine is the read gate: a member of the machine's org (any role) or
// a superadmin. It is deliberately weaker than uiMayTouchMachineRow, which
// gates actions — viewing a machine's names is what a viewer can already do on
// the secrets page.
func (sess uiSession) maySeeMachine(m *store.Machine) bool {
	if sess.isSuper() {
		return true
	}
	return sess.roleIn(m.Org) != ""
}
