package server

// API-key minting rules, shared by the host CLI (controlplane.AddAPIKey) and
// the web UI's org page. One home for the scope grammar, the name fold and
// the secret format: two copies of the allowlist check is how the CLI and the
// browser would disagree about what scopes a key may carry.

import (
	"errors"
	"strings"

	"github.com/TevaServices/mach/internal/store"
)

// NormalizeAPIKeyName folds a key name the way the store keeps it (trimmed and
// lowercase) and refuses an empty one. Revocation finds keys by this name, so
// both ends must agree on the spelling.
func NormalizeAPIKeyName(name string) (string, error) {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return "", errors.New("key name is required")
	}
	return n, nil
}

// NormalizeAPIKeyScopes validates and canonicalizes the scope expression.
//
// Accepted forms: enroll, readonly, exec:* (aliases: *, all, admin, exec) and
// the per-machine allowlist exec:<m1>|<m2>. A literal `*` inside an allowlist
// is refused: no machine is named `*`, and the admin check once read
// `exec:web|*` as fleet-wide — `exec:*` alone says every machine.
func NormalizeAPIKeyScopes(scopes string) (string, error) {
	s := strings.TrimSpace(scopes)
	switch s {
	case "enroll":
		return "enroll", nil
	case "readonly":
		return "readonly", nil
	case "*", "all", "admin", "exec":
		return "exec:*", nil
	}
	if !strings.HasPrefix(s, "exec:") {
		return "", errors.New("scopes must be one of: enroll | readonly | exec:* | exec:<m1>|<m2>")
	}
	allow := strings.TrimSpace(strings.TrimPrefix(s, "exec:"))
	if allow == "" {
		return "", errors.New("exec: allowlist is empty — list machines (exec:<m1>|<m2>) or use exec:*")
	}
	if allow != "*" {
		for _, m := range strings.Split(allow, "|") {
			if strings.TrimSpace(m) == "*" {
				return "", errors.New("`*` is not a machine name — use exec:* for every machine, or list real names (exec:<m1>|<m2>)")
			}
		}
	}
	return "exec:" + allow, nil
}

// NewAPIKeySecret generates a key's bearer secret once. The store keeps only
// the salted stretched hash, so this is the caller's only chance to show it.
func NewAPIKeySecret() string { return "mach_" + store.RandToken(24) }
