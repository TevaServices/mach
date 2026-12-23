package server

// One-shot command execution from the machine details page.
//
// The browser posts to /ui/exec with the session cookie + CSRF token; the
// handler authorizes the membership (operator-or-better in the machine's org)
// and then calls the same execReply pipeline the console API's POST /v1/exec
// uses. That keeps every policy, approval, block/revoke, E2E and audit guard in
// one place: the UI adds an actor identity, not a second dispatch path.
//
// When the org has E2E on and the machine has a key, the page's exec.js seals
// the command in the browser (the same internal/e2e format via the wasm build)
// and the reply is opened in the browser too; the control plane only relays
// opaque base64 and records the placeholder row. A plain form post (scripting
// off) can run a plaintext command only when sealing is not the effective
// posture; when it is, the server refuses rather than silently downgrading.

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/TevaServices/mach/internal/protocol"
)

type uiCapture struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func newUICapture() *uiCapture { return &uiCapture{header: http.Header{}} }

func (c *uiCapture) Header() http.Header { return c.header }

func (c *uiCapture) WriteHeader(code int) {
	if c.status == 0 {
		c.status = code
	}
}

func (c *uiCapture) Write(b []byte) (int, error) {
	if c.status == 0 {
		c.status = http.StatusOK
	}
	return c.body.Write(b)
}

func writeUIJSON(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func jsonErrorBody(msg string) []byte {
	b, _ := json.Marshal(map[string]string{"error": msg})
	return b
}

func splitInjectNames(s string) []string {
	var out []string
	for _, n := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	}) {
		if n = strings.TrimSpace(n); n != "" {
			out = append(out, n)
		}
	}
	return out
}

func (s *Server) handleUIExec(w http.ResponseWriter, r *http.Request, sess uiSession) {
	wantsJSON := strings.Contains(r.Header.Get("Accept"), "application/json")
	fail := func(status int, msg string) {
		if wantsJSON {
			writeUIJSON(w, status, jsonErrorBody(msg))
			return
		}
		s.uiFail(w, r, status, msg)
	}

	machineName := strings.TrimSpace(r.PostFormValue("machine"))
	m, err := s.st.MachineByName(machineName)
	if err != nil {
		fail(http.StatusInternalServerError, "The database could not be read. Nothing was changed.")
		return
	}
	if m == nil || !sess.maySeeMachine(m) {
		fail(http.StatusNotFound, "No machine by that name.")
		return
	}
	if !sess.uiCanActOnOrg(m.Org) {
		fail(http.StatusForbidden, "Only an operator of this org can run commands on this machine.")
		return
	}

	state := s.e2eStateForMachineRow(m)
	sealed := strings.TrimSpace(r.PostFormValue("sealed"))
	e2ePub := strings.TrimSpace(r.PostFormValue("e2e_pub"))
	command := strings.TrimSpace(r.PostFormValue("command"))
	if (sealed != "") != (e2ePub != "") {
		fail(http.StatusBadRequest, "sealed and e2e_pub must be provided together.")
		return
	}
	if sealed == "" {
		if command == "" {
			fail(http.StatusBadRequest, "A command is required.")
			return
		}
		// The browser page seals when sealing is available; a plain post that
		// arrives unsealed while this machine's org has E2E on would be the
		// silent downgrade the console deliberately refuses to make. Refuse
		// before dispatch and name the CLI fallback.
		if state.Enabled && m.PubE2E != "" {
			fail(http.StatusForbidden,
				"Sealed exec is on for this machine's org. The web UI seals commands in your browser, but this request arrived unsealed — enable scripting and reload the page, or use `mach exec` from a configured console.")
			return
		}
	}

	timeout := 30
	if v := strings.TrimSpace(r.PostFormValue("timeout")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			timeout = n
		}
	}
	if timeout > execTimeoutMax {
		timeout = execTimeoutMax
	}

	reqBody := map[string]any{"machine": m.Name, "timeout": timeout}
	if sealed != "" {
		reqBody["sealed"] = sealed
		reqBody["e2e_pub"] = e2ePub
	} else {
		reqBody["command"] = command
		if inj := splitInjectNames(r.PostFormValue("inject_env")); len(inj) > 0 {
			reqBody["inject_env"] = inj
		}
	}
	payload, _ := json.Marshal(reqBody)

	// Call the real console exec pipeline in-process. The acting identity is
	// a synthetic key name scoped to the machine's own org so tenancy/allowlist
	// checks behave exactly as they do for an API key; the store still records
	// the command, source and exit code.
	fake := r.Clone(r.Context())
	fake.Method = http.MethodPost
	fake.Body = io.NopCloser(bytes.NewReader(payload))
	fake.Header = http.Header{"Content-Type": []string{"application/json"}}
	cap := newUICapture()
	s.execReply(cap, fake, "ui:"+sess.Ident.Subject, "exec:*", m.Org, execTimeoutMax, nil)

	status := cap.status
	if status == 0 {
		status = http.StatusOK
	}
	if wantsJSON {
		writeUIJSON(w, status, cap.body.Bytes())
		return
	}

	// Plain form fallback: render the machine page with the outcome (or
	// error) so a no-JS browser sees it in context, never as raw JSON.
	id := m.ID
	data, derr := s.machinePageDataFor(sess, id)
	if derr != nil || data == nil {
		fail(http.StatusInternalServerError, "The result could not be shown.")
		return
	}
	view := &machineExecView{}
	if status == http.StatusOK {
		var res protocol.ExecResult
		if json.Unmarshal(cap.body.Bytes(), &res) == nil && cap.body.Len() > 0 {
			// A sealed reply cannot exist on the plain form path; if it does
			// (a hand-crafted POST), do not pretend the command's output ran
			// in the clear.
			var wire execReplyWire
			if json.Unmarshal(cap.body.Bytes(), &wire) == nil && wire.SealedB64 != "" {
				view.Error = "The command ran but its sealed reply cannot be opened without scripting; enable scripting or use `mach exec`."
			} else {
				view.Ran = true
				view.ExitCode = res.ExitCode
				view.Stdout = res.Stdout
				view.Stderr = res.Stderr
				if res.Error != "" {
					view.Error = res.Error
				}
			}
		} else {
			view.Error = "The command returned an unreadable result."
		}
	} else {
		var ap approvalPendingResponse
		if status == http.StatusAccepted && json.Unmarshal(cap.body.Bytes(), &ap) == nil && ap.ApprovalID > 0 {
			view.Error = "Held for approval (#" + strconv.FormatInt(ap.ApprovalID, 10) + "): " + ap.Reason +
				". An operator can approve it on the Approvals page; then run the command again."
		} else {
			var e struct {
				Error string `json:"error"`
			}
			if json.Unmarshal(cap.body.Bytes(), &e) == nil && e.Error != "" {
				view.Error = e.Error
			} else {
				view.Error = "The command request failed."
			}
		}
	}
	data.Exec = view
	s.renderPage(w, http.StatusOK, sess, "", "Machine "+data.Name, uiTmpl, "machine", *data)
}
