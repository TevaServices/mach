// Package serverurl normalizes a control-plane address typed by a person.
//
// Enrollment prompts accept a bare hostname ("mach.example.com") as well as a
// full URL; everything that stores or dials a server uses the normalized form.
package serverurl

import "strings"

// Normalize trims surrounding whitespace and trailing slashes, and prepends
// https:// when no scheme was given. An explicit http:// (a local development
// control plane) is preserved; that is the caller's deliberate choice, and the
// agent's own warning is what flags it.
func Normalize(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	return strings.TrimRight(s, "/")
}
