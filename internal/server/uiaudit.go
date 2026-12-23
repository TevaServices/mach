package server

// The audit log page: GET /ui/audit for the browser, the same trail the
// console API serves from /v1/audit. Rows are already redacted where they are
// written (store.RedactScrubs), and rendering here never trusts a stored
// string: html/template escapes every field.

import (
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/TevaServices/mach/internal/store"
)

type auditRowView struct {
	ID        int64
	TS        string
	Org       string
	Machine   string
	Command   string
	Source    string
	ExitCode  int64
	ExitValid bool
	Stdout    string
	Stderr    string
}

type auditData struct {
	Rows         []auditRowView
	CSRF         string
	Notice       string
	Machine      string
	Limit        int
	LimitOptions []int
	Super        bool
	Machines     []string
}

func parseAuditLimit(v string) int {
	limit := 100
	if v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}
	if limit > 500 {
		limit = 500
	}
	return limit
}

// auditRowsFor lists audit rows visible to a session, newest-first. Store
// calls are org-scoped so a multi-org session cannot see rows beyond its
// memberships; the merge only combines those already-filtered lists.
func (s *Server) auditRowsFor(sess uiSession, machine string, limit int) ([]auditRowView, error) {
	var entries []store.AuditEntry
	if sess.isSuper() {
		rows, err := s.st.AuditList("", machine, limit)
		if err != nil {
			return nil, err
		}
		entries = append(entries, rows...)
	} else {
		for _, org := range sess.memberOrgs() {
			rows, err := s.st.AuditList(org, machine, limit)
			if err != nil {
				return nil, err
			}
			entries = append(entries, rows...)
		}
	}
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].ID > entries[j].ID })
	if len(entries) > limit {
		entries = entries[:limit]
	}
	out := make([]auditRowView, 0, len(entries))
	for _, e := range entries {
		v := auditRowView{
			ID: e.ID, TS: e.TS, Org: e.Org, Machine: e.Machine,
			Command: e.Command, Source: e.Source,
			Stdout: e.StdoutSnip, Stderr: e.StderrSnip,
		}
		if e.ExitCode.Valid {
			v.ExitValid = true
			v.ExitCode = e.ExitCode.Int64
		}
		out = append(out, v)
	}
	return out, nil
}

func (s *Server) auditMachinesFor(sess uiSession) ([]string, error) {
	rows, err := s.fleetRowsFor(sess)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(rows))
	for _, r := range rows {
		names = append(names, r.Name)
	}
	return names, nil
}

func (s *Server) handleUIAudit(w http.ResponseWriter, r *http.Request, sess uiSession) {
	machine := strings.TrimSpace(r.URL.Query().Get("machine"))
	limit := parseAuditLimit(r.URL.Query().Get("limit"))
	rows, err := s.auditRowsFor(sess, machine, limit)
	if err != nil {
		s.uiFail(w, r, http.StatusInternalServerError, "The database could not be read. Nothing was changed.")
		return
	}
	machines, err := s.auditMachinesFor(sess)
	if err != nil {
		s.uiFail(w, r, http.StatusInternalServerError, "The database could not be read. Nothing was changed.")
		return
	}
	data := auditData{
		Rows: rows, CSRF: sess.CSRF, Notice: uiNoticeText(r.URL.Query().Get("n")),
		Machine: machine, Limit: limit, LimitOptions: []int{50, 100, 250, 500},
		Super: sess.isSuper(), Machines: machines,
	}
	s.renderPage(w, http.StatusOK, sess, data.Notice, "Audit", uiTmpl, "audit", data)
}
