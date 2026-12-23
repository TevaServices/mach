package server

import (
	"html/template"
	"net/http"
	"strconv"
	"strings"

	"github.com/TevaServices/mach/internal/store"
)

// Minimal phone-facing approve page. Not for human dashboards.
//
// Security properties:
//   - The challenge code is NEVER displayed on this page, and it is not in the
//     QR either. The human must type the code they read on the agent's console,
//     and it gates *every* action here — approving and denying alike — so a
//     photograph of the QR cannot approve and cannot deny. The QR carries the org
//     and a *suggested* machine name so the operator has less to type, but the
//     one secret — the code — travels by a channel the phone does not have: the
//     target machine's own screen, read by a person standing at it.
//
//     What a token holder *can* still do, for the pairing's ~10-minute life, is
//     not nothing and is worth stating rather than glossing: read what the
//     machine reported about itself (this page shows it, because the operator
//     needs it to decide), and burn the pairing by exhausting its five code
//     attempts — a denial of enrollment, not a compromise of it. Both are
//     documented in SECURITY-NOTES.md beside this control.
//   - The suggested name comes from the enrolling agent's hostname, which is
//     agent-reported text. It is a starting point in an editable field, shown
//     under a heading that says where it came from, and the name the operator
//     submits is validated exactly as it was before suggestions existed
//     (store.ValidOrgName + the enrollment policy). What changed is only the
//     default in a box; what did not is that nothing here is trusted.
//   - Wrong code attempts are counted; 5 wrong attempts expire the pairing.
//   - Security headers set on every response. The page stays under
//     `default-src 'none'` with no script at all: it is reached by scanning a
//     code, so it must not need a script engine to be safe on a phone.
//
// The styling is the control plane's own, INLINED rather than fetched, and that
// is a security decision rather than a convenience. This page cannot link a
// stylesheet: it keeps `default-src 'none'` with no script at all, so the only
// style source it allows is 'unsafe-inline'. A <link rel="stylesheet"> would be
// blocked outright, and adding 'self' to permit one would mean a network fetch
// from a page an anonymous visitor reached by scanning a QR code — for a page
// whose whole story is that it needs nothing. Inlining also keeps the response
// self-contained, with no second request on a phone.
//
// The bytes inlined are the same authored file the operator UI links
// (static/ui.css, held once as uiCSSBytes), not a copy of it. A page reached from
// a QR code should not look like a different product from the fleet the operator
// is about to manage, and one source is what stops the two drifting apart again —
// which is how they looked when each carried its own hardcoded colours. That is
// why the page is assembled from three parts around those bytes rather than
// written as one literal with the stylesheet pasted into the middle.

const pairPageHead = `<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>mach — approve machine</title>
<style>`

// pairPageCSS is this page's own layout. It stays here, not in ui.css, because it
// is one page's narrow-column form styling and not part of the product's
// component vocabulary. It is unlayered, and therefore outranks every rule in
// ui.css whatever their specificity — see the layer note at the top of that file.
const pairPageCSS = `
.pair { max-width: 30rem; margin-inline: auto; padding: 1.5rem 1rem 2rem; }
.pair .pair-top { display: flex; align-items: flex-start; justify-content: space-between; gap: 1rem; margin-bottom: .75rem; }
.pair .pair-top h1 { font-size: 1.35rem; margin: 0; }
.pair .pair-help-link { font-size: .85rem; font-weight: 600; white-space: nowrap; padding-top: .15rem; }
.pair .field { display: block; margin: 1.1rem 0; }
/* The agent-facts table uses row headers, which is the right semantics for a
   label/value pair — but the shared sheet styles every th as an uppercase column
   header. Unlayered, so it wins over the layered rule. */
.pair th { text-transform: none; letter-spacing: normal; font-weight: 400; font-size: .85rem; color: var(--muted); }
.pair .field > span { display: block; font-size: .85rem; color: var(--muted); margin-bottom: .25rem; }
.pair input[type=text], .pair select { width: 100%; font-size: 1.05rem; padding: .5rem .55rem; }
.pair .code { letter-spacing: .18em; text-transform: uppercase; font-size: 1.25rem; }
.pair .actions { display: flex; gap: .6rem; margin: 1.5rem 0 0; }
.pair .actions .btn-primary { flex: 1; }
.pair .panel p:last-child { margin-bottom: 0; }
`

const pairPageBody = `</style>
</head><body>
<main class="pair">
<div class="pair-top">
  <h1>mach — approve machine</h1>
  <a class="pair-help-link" href="#pair-help">Help</a>
</div>
{{if .Error}}<p class="error">{{.Error}}</p>{{end}}
{{if .AuthMsg}}
<div class="panel">
<p>{{.AuthMsg}}</p>
</div>
{{else if .Done}}
<div class="panel">
<p>✅ Machine approved as <b>{{.Name}}</b>.</p>
<p class="muted">The agent finishes enrollment in a few seconds.</p>
</div>
{{else if .Terminal}}
<p>Pairing state: <b>{{.State}}</b></p>
{{else}}
<table>
<tr><th scope="row" class="muted">hostname</th><td>{{.Hostname}}</td></tr>
<tr><th scope="row" class="muted">platform</th><td>{{.OS}}/{{.Arch}}{{if .AgentVer}} — agent {{.AgentVer}}{{end}}</td></tr>
</table>
<form method="POST" action="/pair/{{.Token}}">
<label class="field"><span>Challenge code <span class="tip" data-tip="12 characters shown on the agent's console — not in this page or the QR code. Dashes are optional." tabindex="0">?</span></span>
<input class="code" type="text" name="code" autocomplete="off" autocapitalize="characters"
 spellcheck="false" required minlength="12" maxlength="19" autofocus
 placeholder="XXXX-XXXX-XXXX"></label>
<label class="field"><span>Org <span class="tip" data-tip="The prefix this machine's name carries." tabindex="0">?</span></span>
<select name="org" required>
{{range .Orgs}}<option value="{{.}}"{{if eq . $.Org}} selected{{end}}>{{.}}</option>{{end}}
</select></label>
<label class="field"><span>Machine name <span class="tip" data-tip="The full name will be &lt;org&gt;-&lt;machine&gt;." tabindex="0">?</span></span>
<input type="text" name="name" required value="{{.NamePart}}" autocomplete="off"
 spellcheck="false" maxlength="48" placeholder="web-01"></label>
{{if .Suggested}}<p class="muted">Pre-filled, suggested by the machine's hostname — edit if wrong.</p>{{end}}
<p class="actions">
<button class="btn-primary" type="submit" name="approve" value="1">Approve</button>
<button type="submit" name="deny" value="1">Deny</button>
</p>
</form>
{{end}}
<div id="pair-help" class="css-modal" role="dialog" aria-modal="true" aria-labelledby="pair-help-title">
  <a class="css-modal-backdrop" href="#" aria-label="Close help"></a>
  <div class="css-modal-card">
    <h2 id="pair-help-title">Approve a machine</h2>
    <ul>
      <li>Type the 12-character challenge code shown on the agent's own console. It is never in this page or the QR code; dashes are optional.</li>
      <li>5 wrong code attempts expire this pairing.</li>
      <li>Only approve if you personally started enrollment on that machine.</li>
      <li>The hostname and platform above are what the machine reported about itself — verify out-of-band that it is the one you are setting up.</li>
    </ul>
    <div class="actions"><a class="btn" href="#">Close</a></div>
  </div>
</div>
</main>
</body></html>`

// The authored stylesheet is spliced in at init, so the page ships with one
// self-contained <style> block and there is exactly one file to edit when the
// design changes.
var pairTmpl = template.Must(template.New("pair").Parse(
	pairPageHead + string(uiCSSBytes) + pairPageCSS + pairPageBody))

type pairPageData struct {
	Error string
	// AuthMsg, when set, replaces the form with a fixed sentence: enrollment
	// pages are behind a signed-in session now, and a caller without one (or
	// without a membership) is told what to do instead of being shown the
	// machine's self-reported facts. The string is server-authored, never
	// request text.
	AuthMsg  string
	Done     bool
	Name     string
	State    string
	Hostname string
	OS       string
	Arch     string
	AgentVer string
	Token    string
	Orgs     []string
	// Org is the org the form starts on, and NamePart the machine-name part it
	// starts with. They arrive from the QR's query string (the enrolling agent's
	// suggestion) or, on a retry, from what the operator just submitted — so a
	// refused approval does not make them type it all again.
	Org       string
	NamePart  string
	Suggested bool
	// Terminal is set for a pairing that can no longer be approved (approved,
	// denied, expired). It is what decides whether the form is rendered, rather
	// than the State string being non-empty: a retry after a wrong code also
	// carries a State, and reading that as terminal is how a single typo used to
	// leave the operator looking at an error with no form to correct it in.
	Terminal bool
}

func (s *Server) pairPageHandler(w http.ResponseWriter, r *http.Request) {
	// Security headers on every pair-page response. Note what is NOT here:
	// script-src. This page needs no script, so it keeps the strictest policy in
	// the codebase even though it renders in the control plane's own styling.
	h := w.Header()
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'")

	// Bounded per IP (generous: a human with a slow connection is nowhere
	// close). This page is reachable by anyone, so the bound is also what
	// keeps a scanner from probing pairing tokens at speed.
	if s.pairLookups.record(s.clientIP(r)) {
		http.Error(w, "too many requests — try again in a few minutes", http.StatusTooManyRequests)
		return
	}

	token := r.PathValue("token")
	p, err := s.st.PairingByToken(token)
	if err != nil || p == nil {
		http.Error(w, "unknown pairing link", http.StatusNotFound)
		return
	}
	state := s.st.PairingState(p)

	// Enrollment pages are behind a signed-in session WHEN THERE IS ONE TO
	// HAVE: on a control plane with OIDC configured, the machine's org is
	// assigned by the person approving it, from THEIR memberships, so an
	// anonymous visitor is shown a fixed instruction instead of the
	// machine's facts. A control plane with no identity provider configured
	// has no sessions at all — there is no membership model to authorize
	// with — and it keeps the legacy page: the operator picks the org, the
	// challenge code gates every action, and the deployment's own
	// administration (the CLI) is the authority that minted the orgs. What
	// is never different: the code gate comes first on the POST path, and
	// this authentication is a second gate on top of it, not a replacement.
	sess, hasSess := s.uiSessionFrom(r)
	authDenied := func(msg string) {
		renderPair(w, pairPageData{AuthMsg: msg, Token: token})
	}
	var memberOrgs []string
	if s.ui != nil {
		if !hasSess {
			authDenied("Sign in to the control plane UI first, then re-open this pairing link. Enrollment assigns the machine to your organization.")
			return
		}
		memberOrgs = sess.memberOrgs()
		if !sess.isSuper() && len(memberOrgs) == 0 {
			authDenied("Your identity has no organization membership on this control plane, so it cannot approve enrollments. Ask a superadmin to add you.")
			return
		}
	}

	if r.Method == http.MethodPost {
		// Defense in depth, not the authentication: the token in the path is
		// the secret, and whoever holds it can post directly. This stops a
		// page on another site from driving an approve in a browser that
		// happens to have this pairing open. Sec-Fetch-Site is used rather
		// than comparing Origin to Host because it is sent by every browser
		// and cannot be confused by a TLS-terminating proxy rewriting Host.
		if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
			http.Error(w, "cross-site approval is not allowed — open the pairing link directly", http.StatusForbidden)
			return
		}
		s.handlePairPost(w, r, p, state, token, sess, memberOrgs)
		return
	}

	switch state {
	case "approved", "denied", "expired":
		renderPair(w, terminalPair(state, p.Name))
	default:
		org := s.suggestedOrg(r.URL.Query().Get("org"))
		// With the membership model in force, a suggested org the approver
		// does not belong to is dropped: the dropdown offers the approver's
		// own orgs, and a suggestion outside them is not a default this page
		// is willing to start from. Without it (no OIDC), the suggestion
		// stands as it always did.
		if sess.isSuper() {
			// every org is the approver's
		} else if len(memberOrgs) > 0 {
			mine := map[string]bool{}
			for _, o := range memberOrgs {
				mine[o] = true
			}
			if !mine[org] {
				org = ""
			}
		}
		part := suggestedNamePart(r.URL.Query().Get("name"))
		renderPair(w, pairPageData{
			Hostname: p.Hostname, OS: p.OS, Arch: p.Arch, AgentVer: p.AgentVer,
			Token: token, Orgs: s.pairPageOrgs(sess, memberOrgs),
			Org: org, NamePart: part,
			// Only claimed when something actually arrived: a pairing link opened
			// without the query string (a hand-typed URL, an older agent binary)
			// gets the same page it always did, with no line explaining a
			// suggestion that is not there.
			Suggested: org != "" || part != "",
		})
	}
}

// pairPageOrgs is the org list the page's dropdown offers: the approver's own
// orgs. A superadmin may assign any configured org. The org list was public
// before tenancy (SECURITY-NOTES gap 26); it no longer is — an anonymous
// visitor is not shown this page's form at all.
func (s *Server) pairPageOrgs(sess uiSession, memberOrgs []string) []string {
	if s.ui == nil {
		// No membership model exists here; the dropdown is every configured
		// org, as it always was on a deployment of this shape.
		return s.ListOrgs()
	}
	if sess.isSuper() {
		return s.ListOrgs()
	}
	return memberOrgs
}

// suggestedOrg returns the org the QR suggested, but only if this control plane
// actually has it configured. A value that is not configured is dropped rather
// than shown pre-selected: the page's org control only offers real orgs, so
// pre-selecting something absent from it would leave the operator looking at a
// different org than the one they were told, with no indication why.
func (s *Server) suggestedOrg(v string) string {
	org := strings.ToLower(strings.TrimSpace(v))
	if org == "" || !s.orgRegistered(org) {
		return ""
	}
	return org
}

// suggestedNamePart returns the machine-name suggestion to show, or "" when the
// query value is not something a machine name may contain.
//
// It *validates* rather than rewrites, and it asks store.ValidMachinePart — the
// same rule the store applies when the form is submitted. That is deliberate on
// both counts: a second normalizer here would be a second rule, and a
// suggestion this page shows is one the operator is invited to accept, so it
// must be one the store will take. A value that fails is dropped and the field
// starts empty, which is the honest outcome and the one that needs no
// explanation to read.
//
// None of this is trust. The suggestion comes from the enrolling agent
// (a hostname), so it is agent-reported text: it is shown in an editable box
// under a line saying where it came from, and the submitted name goes through
// enrollmentRefusal and the store exactly as it did before suggestions existed.
func suggestedNamePart(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	if !store.ValidMachinePart(v) {
		return ""
	}
	return v
}

// requirePairingCode checks the challenge code and, when it is wrong, renders
// the answer and reports false. One function because every action on this page —
// approving and denying alike — is gated on the same code, the same attempt
// counter and the same lockout, and a second copy of that logic is how one of
// the two buttons ends up without it.
func (s *Server) requirePairingCode(w http.ResponseWriter, p *store.Pairing, retry func(string) pairPageData, code string) bool {
	ok, why, err := s.st.VerifyPairingCode(p.ID, code)
	if err != nil {
		http.Error(w, "store error", http.StatusInternalServerError)
		return false
	}
	if ok {
		return true
	}
	if why == "bad-code" {
		// Count the attempt; expire the pairing after 5 wrong tries.
		alive, aerr := s.st.RecordPairingAttempt(p.ID, 5)
		if aerr != nil || !alive {
			renderPair(w, pairPageData{Error: "Too many wrong code attempts — this pairing is expired. Run enrollment again on the machine.", State: "expired", Terminal: true})
			return false
		}
		renderPair(w, retry("Wrong code. Do not approve or deny unless you can read the agent's console."))
		return false
	}
	if why == "not-pending" {
		// A concurrent deny/expiry won the race; show the real state.
		renderPair(w, terminalPair(s.st.PairingState(p), p.Name))
		return false
	}
	// Anything else is the pairing's own state ("denied", "expired", …), which is
	// what a terminal page renders.
	renderPair(w, terminalPair(why, p.Name))
	return false
}

func (s *Server) handlePairPost(w http.ResponseWriter, r *http.Request, p *store.Pairing, state, token string, sess uiSession, memberOrgs []string) {
	// token is the raw bearer token from the URL path — retry/error renders
	// reuse it so the retry form posts back to the same working link.
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	// Everything the operator typed is handed back on a refusal, so a wrong code
	// does not also cost them the org and the name.
	code := normalizeCode(r.FormValue("code"))
	org := strings.ToLower(strings.TrimSpace(r.FormValue("org")))
	machinePart := strings.TrimSpace(r.FormValue("name"))
	name := org + "-" + machinePart
	retry := func(msg string) pairPageData {
		return pairPageData{
			Error: msg, State: "pending-retry", Token: token, Orgs: s.ListOrgs(),
			Org: org, NamePart: machinePart,
		}
	}

	// The challenge code gates BOTH buttons, and it is checked before the action
	// is even looked at.
	//
	// It used to gate approving only. The deny button sits in the same form as
	// the code field, so a browser asked for one — but a direct POST did not,
	// and "a photograph of the QR alone still grants nothing" is the property
	// this whole flow exists to have. A token holder could terminally deny a
	// legitimate enrollment without ever being near the machine, which is a
	// cheap way to stop a machine being enrolled at all. (The other residual
	// power of a token holder is not closable this way and is documented
	// instead: five wrong codes burn the pairing, and the GET page shows what
	// the machine reported about itself.)
	if !s.requirePairingCode(w, p, retry, code) {
		return
	}
	if r.FormValue("deny") == "1" {
		// Terminal, and rendered the way every other terminal state is. Without
		// the flag the template fell through to its form branch, so a denial
		// answered with the approve form again: the operator could not tell the
		// denial had taken effect, and the form it was shown posts to a path with
		// no token, which does not route. The name is included so the page can say
		// which pairing was denied.
		if changed, err := s.st.DenyPairing(p.ID); err == nil && changed {
			renderPair(w, terminalPair("denied", p.Name))
		} else {
			renderPair(w, terminalPair(s.st.PairingState(p), p.Name))
		}
		return
	}

	// Org must be a registered org, and the composed name must satisfy the
	// org-prefix rule. These are rules about the text the operator typed and the
	// configuration of this control plane — neither says anything about which
	// machines exist, so they may be answered once the code is in.
	if !s.orgRegistered(org) {
		renderPair(w, retry("Unknown org "+strconv.Quote(org)+" — pick one from the list."))
		return
	}
	// Under the membership model, the org the machine joins is the
	// approver's to choose — from their own memberships. A crafted form
	// posting an org the session does not belong to is refused here, after
	// the code gate, with a message about the caller's own powers (it says
	// nothing about the org's existence). Without the model (no OIDC), the
	// orgRegistered check above is the whole rule, as it always was.
	if s.ui != nil && !sess.isSuper() {
		mine := map[string]bool{}
		for _, o := range memberOrgs {
			mine[o] = true
		}
		if !mine[org] {
			renderPair(w, retry("Choose one of your own organizations."))
			return
		}
	}
	if !store.ValidOrgName(org, name) {
		renderPair(w, retry("Machine part must be 1-48 chars (letters/digits/hyphen). Final name: "+org+"-<machine>."))
		return
	}

	// The name-taken check comes after the code, and that ordering is the whole
	// point of the gate above: "machine name already taken" is a fact about the
	// machines this control plane has, and answering it before the code made the
	// page a name-enumeration oracle — one pairing's five-attempt budget bought
	// hundreds of name lookups, with no code read once. See
	// TestPairPageDoesNotLeakNamesToAWrongCode.
	// Whether this name may be taken is the enrollment policy's call, not this
	// page's. A revoked or temporary row may be taken over (see store.reenroll),
	// and a second copy of that rule living here is exactly how the QR path came
	// to disagree with the API-key path — this check refused a name the store
	// would have accepted, so a temporary session could retire itself and then
	// never come back under its own name.
	if status, msg := s.enrollmentRefusal(name, p.PubKey); status != 0 {
		renderPair(w, retry(msg+" Final name: "+name+"."))
		return
	}

	ok, why, err := s.st.ApprovePairing(p.ID, code, name, org)
	if err != nil {
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	if !ok {
		if why == "bad-code" {
			// Count the attempt; expire the pairing after 5 wrong tries.
			alive, aerr := s.st.RecordPairingAttempt(p.ID, 5)
			if aerr != nil || !alive {
				renderPair(w, pairPageData{Error: "Too many wrong code attempts — this pairing is expired. Run enrollment again on the machine.", State: "expired", Terminal: true})
				return
			}
			renderPair(w, retry("Wrong code. Do not approve unless you can read the agent's console."))
			return
		}
		if why == "not-pending" {
			// A concurrent deny/expiry won the race; show the real state.
			renderPair(w, terminalPair(s.st.PairingState(p), p.Name))
			return
		}
		renderPair(w, terminalPair(why, p.Name))
		return
	}
	s.logf("pair approved: id=%q name=%q", p.ID, name)
	renderPair(w, pairPageData{Done: true, Name: name})
}

// terminalPair is the page for a pairing that is no longer pending: it shows the
// state and renders no form, because there is nothing left to submit.
func terminalPair(state, name string) pairPageData {
	return pairPageData{State: state, Name: name, Terminal: true}
}

func renderPair(w http.ResponseWriter, data pairPageData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = pairTmpl.Execute(w, data)
}

// normalizeCode uppercases and strips separators so XXXX-XXXX-XXXX can be
// typed with or without dashes/spaces.
// normalizeCode is the display-form normalization, kept as a local name so the
// page reads the same as before. It delegates to the store, which is where the
// hashing happens: these two agreeing is the whole point, and they have not
// always — see store.NormalizeCode.
func normalizeCode(s string) string { return store.NormalizeCode(s) }
