package server

// Templates for the control-plane web UI, and for the enrollment page that now
// renders through the same shell.
//
// These are inline html/template sources parsed at package init, matching the
// pair and enrollment pages that were already here. There is no template
// directory, no build step and no embedded filesystem for markup: the pages
// travel inside the binary.
//
// Two things every template here depends on:
//
//   - html/template's contextual escaping is the only thing standing between
//     agent-reported text (hostname, os, arch, agent_version) and the page. A
//     compromised agent controls those fields, so they are never used to build
//     URLs or attribute values.
//   - The Content-Security-Policy in uiHeaders permits no inline script and no
//     eval. Everything interactive is an hx-* attribute; hx-on: and JS-valued
//     hx-vals would both require 'unsafe-eval'.
//
// The styling is NOT here. It is an authored stylesheet at static/ui.css, embedded
// and served as a cache-busted asset to the pages that may load one — and inlined
// from those same bytes into the pair page, which may not (see assets.go and
// pairpages.go). It used to be a const in this file, shared by string
// concatenation; one file with two delivery mechanisms is what keeps the three
// pages from drifting apart again.

import (
	"bytes"
	"html/template"
	"net/http"

	"github.com/TevaServices/mach/internal/version"
)

// View models. The row types live next to the code that assembles them
// (fleetRow in machineadmin.go, orgRow in orgadmin.go); these wrap them with the
// per-session values a template needs.

type fleetData struct {
	Rows []fleetRow
	CSRF string
	// Notice is the fixed sentence for the action that just happened. It is
	// rendered out of band from an action's response (see noticeOOBSource) and
	// inline by the shell on the no-JS path, from the same uiNotices map — so the
	// two paths cannot say different things.
	Notice string
}

// Fleet summary counts. Methods on the view model keep the polled fragment and
// the full page in agreement: every caller builds fleetData from rows alone.
func (d fleetData) Total() int { return len(d.Rows) }

func (d fleetData) OnlineCount() int {
	n := 0
	for _, r := range d.Rows {
		if r.Online && !r.Revoked {
			n++
		}
	}
	return n
}

func (d fleetData) BlockedCount() int {
	n := 0
	for _, r := range d.Rows {
		if r.Blocked && !r.Revoked {
			n++
		}
	}
	return n
}

func (d fleetData) RevokedCount() int {
	n := 0
	for _, r := range d.Rows {
		if r.Revoked {
			n++
		}
	}
	return n
}

type deleteConfirmData struct {
	// ID is set only when the confirmation was opened from a machine page; it
	// rides back on the confirming POST so the handler can leave for the fleet
	// instead of refreshing a machine that no longer exists.
	ID     int64
	Name   string
	Online bool
	CSRF   string
}

// uiShellData is the chrome every page is rendered into.
type uiShellData struct {
	Title   string
	CSRF    string
	Email   string
	Subject string
	Notice  string
	// Public drops the operator navigation, for pages served to someone who is
	// not signed in — the enrollment page. Rendering a Fleet/Orgs nav there would
	// both advertise an admin surface and offer links that only bounce to a
	// sign-in that visitor cannot complete.
	Public bool
	// ShowUILink adds the one admin link a public page is allowed to carry: an
	// explicit "open the admin UI" link on the root download page. It is set only
	// when the UI is configured (routes registered), so it never points at a 404,
	// and it carries no operator chrome or build identity.
	ShowUILink bool
	// Version is the control plane's own version, rendered next to the signed-in
	// operator. It is set only for a page rendered for a live session: the
	// enrollment page is anonymous, and so are the sign-in message pages (which
	// render through this same shell with Public false), and neither has any
	// reason to tell a visitor which build to look up advisories for.
	Version string
	// AssetVersion is the ?v= on every /static/ URL below. It is set by
	// renderIntoShell rather than by each caller, because that function is the one
	// place the shell is executed: a caller that forgot it would ship a page whose
	// assets are served under a stale immutable cache, and the symptom would be
	// old behaviour with nothing in any log. Callers leave it empty.
	AssetVersion string
	// Page identifies which page this is, for the nav's aria-current. It is set by
	// renderIntoShell from the template define name, so it cannot drift from what
	// is actually being rendered — the nav used to key the highlight off Title,
	// which meant renaming a page's heading silently stopped highlighting its nav
	// link, and the two are genuinely different strings (an org's page is titled
	// "Org acme" but is the Orgs page).
	Page string
	// Content is pre-rendered markup. See shellTemplate's comment: it is the
	// output of an html/template execution, which is why it may be trusted.
	Content template.HTML
}

// shellSource is the page chrome.
//
// The stylesheet is a linked, cache-busted asset rather than an inline <style>
// block. That is what lets the shared styling be one authored file (static/ui.css)
// instead of a string const three templates concatenate — and the ?v= is not
// optional: handleUIStatic serves these with `max-age=31536000, immutable`, so
// without a digest in the URL a browser keeps a stale ui.css or app.js for a year
// and the pages go on running last deploy's behaviour.
//
// The pair page deliberately does NOT do this. It is reached from a QR code by an
// anonymous visitor and keeps `default-src 'none'`, under which a linked
// stylesheet is blocked outright; it inlines the same bytes instead. See
// pairpages.go.
const shellSource = `<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
{{/* htmx otherwise injects an inline <style> block for its htmx-indicator
     class, which needs style-src 'unsafe-inline'. Nothing here uses
     hx-indicator, so turning it off lets the CSP drop that relaxation — and a
     declarative meta is what makes it independent of script ordering: this is
     read when htmx initialises, whereas a config set in app.js would depend on
     both scripts being deferred in the right order. */}}
<meta name="htmx-config" content='{"includeIndicatorStyles":false}'>
<title>{{.Title}}</title>
<link rel="stylesheet" href="/static/ui.css?v={{.AssetVersion}}">
{{/* htmx and app.js drive every page. wasm_exec.js and the page-specific
     script serve the two pages that compile the browser seal wasm: the
     secrets page (secrets.js, push form) and the machine page (exec.js,
     sealed one-shot commands). Pages that never compile wasm get neither
     script, so the wasm-unsafe-eval CSP relaxation stays scoped to them. */}}
<script src="/static/htmx.min.js?v={{.AssetVersion}}" defer></script>
<script src="/static/app.js?v={{.AssetVersion}}" defer></script>
{{if or (eq .Page "secrets") (eq .Page "machine")}}<script src="/static/wasm_exec.js?v={{.AssetVersion}}" defer></script>{{end}}
{{if eq .Page "secrets"}}<script src="/static/secrets.js?v={{.AssetVersion}}" defer></script>{{end}}
{{if eq .Page "machine"}}<script src="/static/exec.js?v={{.AssetVersion}}" defer></script>{{end}}
</head><body class="ui-body{{if .Public}} is-public{{end}}" hx-headers='{"X-CSRF-Token":"{{.CSRF}}"}'>
{{if .Public}}
<div class="public-bar">
  <a class="brand" href="/"><span class="brand-mark" aria-hidden="true">m</span><span class="brand-name">mach</span></a>
  {{if .ShowUILink}}<a class="btn btn-sm btn-primary" href="/ui">Open admin UI <span aria-hidden="true">&rarr;</span></a>{{end}}
</div>
<main id="main">
<div class="page-heading"><h1>{{.Title}}</h1><button type="button" class="help-btn" data-help-open="help-{{.Page}}" aria-label="Help for this page">?</button></div>
{{.Content}}
</main>
{{else}}
<a class="skip-link" href="#main">Skip to content</a>
<header class="site-header">
  <a class="brand" href="/ui"><span class="brand-mark" aria-hidden="true">m</span><span class="brand-text"><span class="brand-name">mach</span><span class="brand-sub">Control plane</span></span></a>
  <nav aria-label="Main">
    <span class="nav-links">
      <a href="/ui"{{if or (eq .Page "fleet") (eq .Page "machine")}} aria-current="page"{{end}}><svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/></svg>Fleet</a>
      <a href="/ui/approvals/history"{{if eq .Page "approvalshistory"}} aria-current="page"{{end}}><svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 11l3 3 8-8"/><path d="M20 12v6a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h9"/></svg>Approvals</a>
      <a href="/ui/audit"{{if eq .Page "audit"}} aria-current="page"{{end}}><svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6M8 13h8M8 17h6"/></svg>Audit</a>
      <a href="/ui/secrets"{{if eq .Page "secrets"}} aria-current="page"{{end}}><svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="8" cy="15" r="4"/><path d="M11 12l8-8M16 7l3 3M14 9l2 2"/></svg>Secrets</a>
      <a href="/ui/orgs"{{if or (eq .Page "orgs") (eq .Page "orgmember")}} aria-current="page"{{end}}><svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 20V8l8-4 8 4v12"/><path d="M9 20v-5h6v5M9 10h.01M15 10h.01"/></svg>Orgs</a>
    </span>
    {{/* .nav-right is one group pushed to the end of the nav. The reading order
         inside it is build identity then account, so the account actions are
         rightmost — which is what the old markup got wrong: .who carried
         margin-left:auto and the version span was its following sibling, so the
         rightmost thing on the page was "mach-server <version>" and the email and
         Sign out sat to its left. */}}
    <span class="nav-right">
    {{/* Deliberately a sibling of the CSRF block below, not a child of it, so the
         session check in renderPage is the single gate that withholds this.
         Nesting it inside that block would look right and be wrong: a second,
         implicit gate would hide the first from any test, so a later refactor
         could move this span and leak the version with the tests still green.
         The .nav-right wrapper is presentational and does not change that: the
         two {{if}}s stay siblings. */}}
    {{if .Version}}<span class="build" title="the control plane build managing this fleet">mach-server {{.Version}}</span>{{end}}
    {{if .CSRF}}
    <span class="who">
      <span class="avatar" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0 1 16 0"/></svg></span>
      <span class="who-text">{{if .Email}}{{.Email}}{{else}}{{.Subject}}{{end}}</span>
      <form class="inline" method="post" action="/ui/logout">
        <input type="hidden" name="csrf" value="{{.CSRF}}">
        <button type="submit" class="btn-ghost">Sign out</button>
      </form>
    </span>
    {{end}}
    </span>
  </nav>
</header>
<main id="main">
<div class="page-heading"><h1>{{.Title}}</h1><button type="button" class="help-btn" data-help-open="help-{{.Page}}" aria-label="Help for this page">?</button></div>
{{/* Two live regions, split by urgency rather than by looks. A refusal is the
     operator's own action coming back and should interrupt, so it is role="alert"
     (assertive). A confirmation arriving a beat after a click should not, so it is
     role="status" (polite). Both are populated out of band by the fragments an
     action returns; keeping them here rather than in the swapped content is what
     makes them survive the swap.

     The polled fleet table is deliberately NOT a live region. It is replaced every
     five seconds, and a polite region containing it would re-announce the whole
     fleet forever — which is worse than silence for anyone using a screen reader.
     Announcements are for changes the operator caused. */}}
<div id="ui-error" role="alert"></div>
<div id="ui-notice" role="status">{{if .Notice}}<p class="notice">{{.Notice}}</p>{{end}}</div>
{{.Content}}
</main>
{{end}}
<dialog id="help-dialog" class="help-dialog" aria-labelledby="help-dialog-title">
  <div class="help-dialog-head">
    <h2 id="help-dialog-title">Help</h2>
    <button type="button" class="btn btn-sm" data-help-close>Close</button>
  </div>
  <div class="help-dialog-body" data-help-body></div>
</dialog>
</body></html>`

// shellTemplate is the page chrome. Content is inserted as template.HTML, which
// is safe here for one reason: it is always the output of executing another
// html/template in renderPage, never a caller-supplied string. It is the
// composition mechanism, not an escaping bypass.
var shellTemplate = template.Must(template.New("shell").Parse(shellSource))

// fleetInnerSource is the polled region: the table (or the empty-state note),
// and nothing else. It is a separate define from the block that contains it
// because the two live in different swap targets — see fleetSource.
//
// It always renders an element with id="fleet-table", including when there are
// no machines. That is not cosmetic: the poll swaps into #fleet-table by id, and
// a response that omitted the id would leave every later poll with nothing to
// target, so the table would never come back once the fleet emptied.
const fleetInnerSource = `{{define "fleettable"}}
{{/* aria-live="off" is the default value, and it is written out to say the quiet
     part loudly: this element is replaced every five seconds, so it must never
     become a live region — a polite one containing it would re-announce the whole
     fleet forever, which is worse than silence for anyone using a screen reader.
     The regions that do announce are #ui-error and #ui-notice in the shell, and
     they announce changes the operator caused. */}}
<div id="fleet-table" aria-live="off">
{{if not .Rows}}
  <div class="empty-state">
    <p><strong>No machines enrolled.</strong> <a href="/">Enrollment page</a></p>
  </div>
{{else}}
  <div class="stats-grid">
    <div class="stat-card"><span class="stat-label">Machines</span><strong class="stat-value">{{.Total}}</strong></div>
    <div class="stat-card"><span class="stat-label">Online</span><strong class="stat-value stat-ok">{{.OnlineCount}}</strong></div>
    <div class="stat-card"><span class="stat-label">Blocked</span><strong class="stat-value stat-warn">{{.BlockedCount}}</strong></div>
    <div class="stat-card"><span class="stat-label">Revoked</span><strong class="stat-value stat-bad">{{.RevokedCount}}</strong></div>
  </div>
  <div class="table-scroll" role="region" aria-label="Fleet" tabindex="0">
  <table>
  <caption class="sr-only">Enrolled machines, their state, and the actions available for each</caption>
  <thead><tr>
    <th scope="col">Machine</th><th scope="col">State</th><th scope="col">Platform</th><th scope="col">E2E</th><th scope="col">Agent</th><th scope="col">Actions</th>
  </tr></thead>
  <tbody>
  {{range .Rows}}
    <tr id="m-{{.Name}}">
      <td><a href="/ui/machine/{{.ID}}"><code>{{.Name}}</code></a><div class="muted">{{.Hostname}}</div></td>
      <td>
        {{if .Revoked}}<span class="badge revoked">revoked</span>
        {{else if .Blocked}}<span class="badge blocked">blocked</span>{{end}}
        {{if .Temporary}}<span class="badge pinned">temporary</span>{{end}}
        {{if .Online}}<span class="badge online">online</span>
        {{else}}<span class="badge offline">offline</span>{{end}}
      </td>
      <td>{{.OS}}/{{.Arch}}</td>
      <td>{{if .E2EEnabled}}<span class="badge online" title="sealed exec is accepted for this org">on</span>{{else}}<span class="badge blocked" title="{{.E2EReason}}">off</span>{{end}}</td>
      <td>{{.AgentVer}}{{if .AgentSkew}} <span class="badge" title="this agent reports a different version than this control plane">differs</span>{{end}}</td>
      <td>
        <div class="row-actions">
        {{if not .Revoked}}
          {{if .Blocked}}
          <form class="inline" method="post" action="/ui/unblock" hx-post="/ui/unblock" hx-target="#fleet" hx-swap="outerHTML">
            <input type="hidden" name="machine" value="{{.Name}}">
            <input type="hidden" name="csrf" value="{{$.CSRF}}">
            <button type="submit">Unblock</button>
          </form>
          {{else}}
          <form class="inline" method="post" action="/ui/block" hx-post="/ui/block" hx-target="#fleet" hx-swap="outerHTML">
            <input type="hidden" name="machine" value="{{.Name}}">
            <input type="hidden" name="csrf" value="{{$.CSRF}}">
            <button type="submit">Block</button>
          </form>
          {{end}}
          <form class="inline" method="post" action="/ui/revoke" hx-post="/ui/revoke" hx-target="#fleet" hx-swap="outerHTML"
                hx-confirm="Revoke {{.Name}}? Its agent is told to retire and its key stops working. The machine can come back by enrolling again under this same name — or use Delete to remove it and free the name for a different machine.">
            <input type="hidden" name="machine" value="{{.Name}}">
            <input type="hidden" name="csrf" value="{{$.CSRF}}">
            <button type="submit" class="danger">Revoke</button>
          </form>
        {{end}}
        <form class="inline" method="post" action="/ui/delete" hx-post="/ui/delete" hx-target="#confirm" hx-swap="innerHTML">
          <input type="hidden" name="machine" value="{{.Name}}">
          <input type="hidden" name="csrf" value="{{$.CSRF}}">
          <button type="submit" class="danger">Delete</button>
        </form>
        </div>
      </td>
    </tr>
  {{end}}
  </tbody></table>
  </div>
{{end}}
</div>
{{end}}`

// fleetSource is the whole fleet block: the polled table inside a container that
// owns the polling, plus the panel the Delete confirmation is written into.
//
// The split is the fix for a real annoyance rather than a preference. Polling
// used to replace this whole container every five seconds, so a confirmation
// opened from a row — and the machine name half-typed into it — was thrown away
// by the next tick. The panel is now a sibling of the polled element, so a tick
// refreshes the table and leaves an open confirmation alone.
const fleetSource = `{{define "fleet"}}
<div id="fleet" hx-get="/ui/machines" hx-trigger="every 5s" hx-target="#fleet-table" hx-swap="outerHTML">
{{template "fleettable" .}}
<div id="confirm"></div>
</div>
{{/* The approvals panel is not rendered from THIS template: the fleet page's
     dot is fleetData and the panel reads approvalsData, and threading the
     page's data through would 500 the whole page the moment the two structs
     drifted. Instead the slot below bootstraps the panel's own five-second
     poll: htmx fetches /ui/approvals into it, and the fragment that returns
     (the approvals define) re-establishes the poll on itself, so the loop
     sustains across swaps. The page render carries no approval data — the
     first poll arrives within five seconds, before a decision is realistic. */}}
<div id="approvals-panel" class="panel section-panel" hx-get="/ui/approvals" hx-trigger="every 5s" hx-target="#approvals-panel" hx-swap="outerHTML" aria-label="Pending command approvals">
<h2>Pending approvals</h2>
</div>
<div id="help-fleet" class="help-source" data-help-title="Fleet" hidden>
  <p>Every machine enrolled on this control plane. State, platform, agent version and the org's E2E posture are shown per row.</p>
  <ul>
    <li><strong>Online</strong>: the agent is connected and can receive commands.</li>
    <li><strong>Blocked</strong>: the agent stays connected, but no commands are dispatched.</li>
    <li><strong>Revoked</strong>: its key can never re-enroll and its name stays reserved. Delete frees the name.</li>
    <li><strong>Temporary</strong>: an in-memory session from plain <code>mach</code>; the name can be taken over.</li>
  </ul>
  <p><strong>Pending approvals</strong> lists commands the fleet-wide policy refused. Approving allows that exact command once or for the machine's session.</p>
</div>
{{end}}`

// deleteConfirmSource renders the typed-name confirmation into #confirm. It sits
// outside the polled region (see fleetSource), which is why it is a block of its
// own rather than a row replacing itself.
//
// A dialog would be a click through; the name is deliberately typed, because
// delete is the one action that removes the tombstone stopping a stolen key from
// re-enrolling, and it must not be reachable by a misclick on the wrong row.
//
// Submitting targets #fleet, whose response is the whole container again — a
// refreshed table with an empty panel. One target, so the table cannot be
// updated while the dialog stays on screen describing a machine that is gone.
// Cancel is a plain GET because dismissing a dialog changes nothing, and
// hx-params="none" keeps the form's fields (the session's CSRF token among them)
// out of a URL.
const deleteConfirmSource = `{{define "deleteconfirm"}}
<div class="panel">
  <p>This removes <code>{{.Name}}</code> and its key. The name is freed for
  re-enrollment; audit rows are kept.</p>
  {{if .Online}}
  <p class="muted">The agent is connected and will be told to retire.</p>
  {{else}}
  <p class="muted">The agent is offline, so it cannot be told — it will keep
  retrying until stopped on the host.</p>
  {{end}}
  <form method="post" action="/ui/delete" hx-post="/ui/delete" hx-target="#fleet" hx-swap="outerHTML">
    <input type="hidden" name="machine" value="{{.Name}}">
    <input type="hidden" name="confirm" value="1">
    <input type="hidden" name="csrf" value="{{.CSRF}}">
    <label>Type <code>{{.Name}}</code> to confirm
      <input type="text" name="confirm_name" autocomplete="off" autofocus></label>
    <label class="check"><input type="checkbox" name="purge_audit" value="1"> Also purge this machine's audit history</label>
    <p class="row-actions">
      <button class="btn-primary" type="submit">Delete permanently</button>
      <button type="button" hx-get="/ui/confirm/clear" hx-target="#confirm"
              hx-swap="innerHTML" hx-params="none">Cancel</button>
    </p>
  </form>
</div>
{{end}}`

// confirmClearedSource is the empty panel Cancel swaps in.
const confirmClearedSource = `{{define "confirmcleared"}}{{end}}`

// deleteConfirmPageSource is the same confirmation as a page, for a form post
// with scripting off.
//
// It is a near-copy of deleteconfirmSource on purpose rather than a shared
// define: this one must carry no hx-* attribute at all, and Cancel must be a real
// link. Sharing would mean branching on "is this htmx" inside the template, which
// is exactly the kind of conditional that ends up wrong on one of the two paths.
// The typed-name gate, which is the part that must not drift, is asserted for
// both by TestUIDeleteRequiresTypedName.
const deleteConfirmPageSource = `{{define "deleteconfirmpage"}}
<div class="panel">
  <p>This removes <code>{{.Name}}</code> and its key. The name is freed for
  re-enrollment; audit rows are kept.</p>
  {{if .Online}}
  <p class="muted">The agent is connected and will be told to retire.</p>
  {{else}}
  <p class="muted">The agent is offline, so it cannot be told — it will keep
  retrying until stopped on the host.</p>
  {{end}}
  <form method="post" action="/ui/delete">
    <input type="hidden" name="machine" value="{{.Name}}">
    <input type="hidden" name="confirm" value="1">
    <input type="hidden" name="csrf" value="{{.CSRF}}">
    <label>Type <code>{{.Name}}</code> to confirm
      <input type="text" name="confirm_name" autocomplete="off" autofocus></label>
    <label class="check"><input type="checkbox" name="purge_audit" value="1"> Also purge this machine's audit history</label>
    <p class="row-actions">
      <button class="btn-primary" type="submit">Delete permanently</button>
      <a class="btn" href="/ui">Cancel</a>
    </p>
  </form>
</div>
{{end}}`

// ---- refusals ----
//
// A refusal used to be a JSON body with a 4xx status, and htmx does not swap
// non-2xx responses — so every refused action in the browser was a silent no-op.
// Adding a duplicate org, removing an org that still has machines, and posting a
// bad E2E mode all did *nothing visible at all*, on pages whose whole point is
// that an operator can see what happened. The sentences were well written and
// never reached a human.
//
// The fix is two-sided: the server names a destination for the refusal (HX-Retarget
// in uiFail), and app.js opts in to swapping responses that carry one. Neither
// half does anything without the other, which is why they are commented together.

// uiErrorSource is the refusal as a fragment, for htmx to swap into #ui-error.
//
// No role="alert" here: the live region is the persistent #ui-error element in
// the shell, and a live region has to be in the DOM before its content changes
// for the change to be announced. Putting the role on the swapped-in node would
// create the region and fill it in the same breath, which announces nothing.
// approvalsSource is the pending-approvals panel on the fleet page. It sits
// OUTSIDE the polled #fleet container (see fleetSource): the panel polls on its
// own five-second tick into its own slot, so a table tick can never throw away
// an approval decision mid-click, and an approval never fights the table's
// polling for the same element.
//
// Approve posts to /ui/approve with the row's id; Deny the same. Both re-render
// through approvalsaction, whose response replaces the whole panel and carries
// the notice out of band — the same shape every other fleet action uses.
const approvalsSource = `{{define "approvals"}}
<div id="approvals-panel" class="panel section-panel" hx-get="/ui/approvals" hx-trigger="every 5s" hx-target="#approvals-panel" hx-swap="outerHTML">
<h2>Pending approvals</h2>
{{if not .Approvals}}
  <p class="muted">No commands are waiting for approval.</p>
{{else}}
<div class="table-scroll" role="region" aria-label="Pending command approvals" tabindex="0">
  <table>
  <caption class="sr-only">Commands the fleet-wide policy refused, waiting for a decision</caption>
  <thead><tr>
    <th scope="col">Machine</th><th scope="col">Command</th><th scope="col">Requested</th><th scope="col">Actions</th>
  </tr></thead>
  <tbody>
  {{range .Approvals}}
    <tr>
      <td><code>{{.Machine}}</code></td>
      <td><code>{{.Command}}</code></td>
      <td class="muted">{{.CreatedAt}}</td>
      <td>
        <div class="row-actions">
        <form class="inline" method="post" action="/ui/approve" hx-post="/ui/approve" hx-target="#approvals-panel" hx-swap="outerHTML">
          <input type="hidden" name="id" value="{{.ID}}">
          <input type="hidden" name="csrf" value="{{$.CSRF}}">
          <button type="submit" name="scope" value="once">Approve once</button>
          <button type="submit" name="scope" value="session">Allow session</button>
        </form>
        <form class="inline" method="post" action="/ui/deny" hx-post="/ui/deny" hx-target="#approvals-panel" hx-swap="outerHTML">
          <input type="hidden" name="id" value="{{.ID}}">
          <input type="hidden" name="csrf" value="{{$.CSRF}}">
          <button type="submit" class="danger">Deny</button>
        </form>
        </div>
      </td>
    </tr>
  {{end}}
  </tbody></table>
  </div>
{{end}}
</div>
{{end}}`

// approvalsActionSource is the response to an approve/deny: the refreshed
// panel plus the notice, out of band — the same shape as fleetaction.
const approvalsActionSource = `{{define "approvalsaction"}}{{template "noticeoob" .}}{{template "approvals" .}}{{end}}`

// approvalsHistorySource is the full approvals page: the API's status filter
// over the queue, with actions for rows still pending. The fleet panel stays
// the pending-only glance; this page is the complete record.
const approvalsHistorySource = `{{define "approvalshistory"}}
<div id="approvals-history">
<nav class="filter-tabs" aria-label="Approval status">
{{range .StatusTabs}}<a href="/ui/approvals/history?status={{.Key}}&amp;limit={{$.Limit}}"{{if eq .Key $.Status}} aria-current="page"{{end}}>{{.Label}}</a>{{end}}
</nav>
<form class="filter-bar compact" method="get" action="/ui/approvals/history">
  <input type="hidden" name="status" value="{{.Status}}">
  <label>Rows
    <select name="limit">
      <option value="50"{{if eq .Limit 50}} selected{{end}}>50</option>
      <option value="100"{{if eq .Limit 100}} selected{{end}}>100</option>
      <option value="200"{{if eq .Limit 200}} selected{{end}}>200</option>
    </select>
  </label>
  <div class="filter-actions"><button type="submit">Apply</button></div>
</form>
{{if not .Approvals}}
  <div class="empty-state">
    <p><strong>No {{if eq .Status "all"}}approval records{{else}}{{.Status}}{{end}}.</strong></p>
  </div>
{{else}}
  <div class="table-scroll" role="region" aria-label="Command approvals" tabindex="0">
  <table>
  <caption class="sr-only">Command approval requests, their status, scope, timestamps and pending actions</caption>
  <thead><tr>
    <th scope="col">Machine</th>{{if .Super}}<th scope="col">Org</th>{{end}}<th scope="col">Command</th><th scope="col">Scope</th><th scope="col">Status</th><th scope="col">Created</th><th scope="col">Expires</th><th scope="col">Actions</th>
  </tr></thead>
  <tbody>
  {{range .Approvals}}
    <tr>
      <td class="nowrap"><code>{{.Machine}}</code></td>
      {{if $.Super}}<td class="nowrap"><code>{{.Org}}</code></td>{{end}}
      <td><code>{{.Command}}</code></td>
      <td class="muted">{{.Scope}}</td>
      <td><span class="badge {{if eq .Status "pending"}}blocked{{else if eq .Status "approved"}}online{{else if eq .Status "denied"}}revoked{{else}}pinned{{end}}">{{.Status}}</span></td>
      <td class="muted nowrap">{{.CreatedAt}}</td>
      <td class="muted nowrap">{{.ExpiresAt}}</td>
      <td>
      {{if eq .Status "pending"}}
        <div class="row-actions">
        <form class="inline" method="post" action="/ui/approve" hx-post="/ui/approve" hx-target="#approvals-history" hx-swap="outerHTML">
          <input type="hidden" name="id" value="{{.ID}}">
          <input type="hidden" name="view" value="history">
          <input type="hidden" name="status" value="{{$.Status}}">
          <input type="hidden" name="limit" value="{{$.Limit}}">
          <input type="hidden" name="csrf" value="{{$.CSRF}}">
          <button type="submit" name="scope" value="once">Approve once</button>
          <button type="submit" name="scope" value="session">Allow session</button>
        </form>
        <form class="inline" method="post" action="/ui/deny" hx-post="/ui/deny" hx-target="#approvals-history" hx-swap="outerHTML">
          <input type="hidden" name="id" value="{{.ID}}">
          <input type="hidden" name="view" value="history">
          <input type="hidden" name="status" value="{{$.Status}}">
          <input type="hidden" name="limit" value="{{$.Limit}}">
          <input type="hidden" name="csrf" value="{{$.CSRF}}">
          <button type="submit" class="danger">Deny</button>
        </form>
        </div>
      {{else}}<span class="muted">-</span>{{end}}
      </td>
    </tr>
  {{end}}
  </tbody></table>
  </div>
{{end}}
<div id="help-approvalshistory" class="help-source" data-help-title="Approvals" hidden>
  <p>Commands refused by the fleet-wide exec policy wait here instead of being discarded.</p>
  <ul>
    <li><strong>Approve once</strong>: the command may run one time; the grant is spent by that run.</li>
    <li><strong>Allow session</strong>: allowed until the machine's session ends or the machine is blocked, revoked or deleted.</li>
    <li><strong>Deny</strong>: the refusal stands; the row stays as the record.</li>
  </ul>
  <p>Filters show resolved rows for the record. The fleet page's panel shows only pending commands.</p>
</div>
</div>
{{end}}`

const approvalsHistoryActionSource = `{{define "approvalshistoryaction"}}{{template "noticeoob" .}}{{template "approvalshistory" .}}{{end}}`

const uiErrorSource = `{{define "uierror"}}<p class="error">{{.Msg}}</p>{{end}}`

// uiErrorPageSource is the same refusal as a page body, for a caller that cannot
// consume a fragment — a form post with scripting off, which used to be answered
// with a raw JSON object in the browser window.
const uiErrorPageSource = `{{define "uierrorpage"}}
<p class="error">{{.Msg}}</p>
<p class="muted">Nothing on this control plane was changed by that request.</p>
<p><a href="/ui">Back to the fleet</a></p>
{{end}}`

// ---- notices ----
//
// The mirror image of the refusal problem: uiNotices holds eight well-written
// sentences, and they were reachable only through the ?n= redirect, which only a
// scripting-off browser follows. With htmx on — the normal case — a successful
// block, revoke, delete or org-add produced no confirmation whatsoever.

// noticeOOBSource is the out-of-band notice every action response carries.
//
// It is a top-level element rather than something nested inside the swapped
// content, so it does not depend on htmx's allowNestedOobSwaps default. It swaps
// *into* #ui-notice rather than replacing it: a live region must persist across
// the change for the change to be announced.
const noticeOOBSource = `{{define "noticeoob"}}{{if .Notice}}<div hx-swap-oob="innerHTML:#ui-notice"><p class="notice">{{.Notice}}</p></div>{{end}}{{end}}`

// The action wrappers. Each is the notice followed by the region the action
// normally returns, and each exists as its own define because the page render
// must NOT carry the out-of-band div: a normal page load has no htmx swap to
// process it, so it would sit in the document as a stray element duplicating the
// notice the shell already rendered from .Notice.
const fleetActionSource = `{{define "fleetaction"}}{{template "noticeoob" .}}{{template "fleet" .}}{{end}}`

const orgsActionSource = `{{define "orgsaction"}}{{template "noticeoob" .}}{{template "orgs" .}}{{end}}`

const orgE2EActionSource = `{{define "orge2eaction"}}{{template "noticeoob" .}}{{template "orge2e" .}}{{end}}`

// orgsSource lists orgs and their machine counts. E2E is shown here read-only —
// the control for it lives on the org's own page, where the effective value and
// where it comes from are both visible, rather than as three buttons whose
// difference ("on", "off", "inherit") was not obvious from a list row.
//
// There is deliberately no Actions column. The one action an org row ever
// offered was Remove, and removal is an org-level decision, not a row-level
// reflex: it lives on the org's page (memberSource) next to what removal
// actually affects, and behind one navigation click rather than sitting in
// every row of the list.
const orgsSource = `{{define "orgs"}}
<div id="orgs">
<div class="table-scroll" role="region" aria-label="Orgs" tabindex="0">
<table>
<caption class="sr-only">Configured org prefixes, their machine counts, and their sealed-exec setting</caption>
<thead><tr><th scope="col">Org</th><th scope="col">Machines</th><th scope="col">E2E</th></tr></thead>
<tbody>
{{range .Rows}}
  <tr>
    <td><a href="/ui/orgs/{{.Name}}"><code>{{.Name}}</code></a>
      {{if .Pinned}}<span class="badge pinned">pinned</span>{{end}}</td>
    <td>{{.Machines}}</td>
    <td>
      {{if .E2EEnabled}}<span class="badge online">on</span>{{else}}<span class="badge blocked">off</span>{{end}}
      <div class="muted">{{.E2ESource}}</div>
    </td>
  </tr>
{{end}}
</tbody></table>
</div>
<h2>Add an org</h2>
<form class="add-org" method="post" action="/ui/orgs/add" hx-post="/ui/orgs/add" hx-target="#orgs" hx-swap="outerHTML">
  <input type="hidden" name="csrf" value="{{.CSRF}}">
  <input type="text" name="org" placeholder="acme" autocomplete="off" required aria-label="Org name">
  <button type="submit">Add org</button>
</form>
<p class="muted">2-20 characters: letters, digits, hyphen. <span class="tip" data-tip="Machine names use this prefix: &lt;org&gt;-&lt;machine&gt;." tabindex="0">?</span></p>
{{if .Super}}
<h2>Superadmins ({{len .Superadmins}}) <span class="tip" data-tip="Superadmins manage every org and the org list. At least one must remain." tabindex="0">?</span></h2>
{{if .Superadmins}}
<div class="table-scroll" role="region" aria-label="Superadmins" tabindex="0">
<table>
<caption class="sr-only">Global superadmin memberships</caption>
<thead><tr><th scope="col">Email</th><th scope="col">Added</th><th scope="col">Added by</th><th scope="col">Actions</th></tr></thead>
<tbody>
{{range .Superadmins}}
<tr>
  <td>{{.Email}}</td>
  <td class="muted nowrap">{{.CreatedAt}}</td>
  <td class="muted">{{if .CreatedBy}}{{.CreatedBy}}{{else}}-{{end}}</td>
  <td>
    <div class="row-actions">
    <form class="inline" method="post" action="/ui/superadmins/remove" hx-post="/ui/superadmins/remove" hx-target="#orgs" hx-swap="outerHTML"
          hx-confirm="Remove superadmin {{.Email}}? Any existing UI session for that identity is ended.">
      <input type="hidden" name="email" value="{{.Email}}">
      <input type="hidden" name="csrf" value="{{$.CSRF}}">
      <button type="submit" class="danger">Remove</button>
    </form>
    </div>
  </td>
</tr>
{{end}}
</tbody></table>
</div>
{{end}}
<form class="add-org" method="post" action="/ui/superadmins/add" hx-post="/ui/superadmins/add" hx-target="#orgs" hx-swap="outerHTML">
  <input type="hidden" name="csrf" value="{{.CSRF}}">
  <input type="email" name="email" placeholder="admin@example.com" autocomplete="off" required aria-label="Superadmin email">
  <button type="submit">Add superadmin</button>
</form>
{{end}}
<div id="help-orgs" class="help-source" data-help-title="Orgs" hidden>
  <p>Machine names are <code>&lt;org&gt;-&lt;machine&gt;</code>. An org that comes from the environment (<code>MACH_ORG</code>/<code>MACH_ORGS</code>) is pinned and cannot be removed here.</p>
  <p>Settings, machines, API keys and members live on each org's own page. Adding or removing an org is restricted to superadmins.</p>
  <p><strong>Superadmins</strong> may manage every org and the global access list. At least one must remain.</p>
</div>
</div>
{{end}}`

// orgE2ESource is one org's E2E control, rendered on its own page and swapped in
// place by the two buttons.
//
// On/off is what an operator decides; "follow the fleet default" is a different
// thing — clearing an override so the org tracks whatever the fleet does — and
// it is offered only when an override exists to clear. Calling it "Inherit" in a
// list row, next to "E2E on" and "E2E off", made it look like a third value of
// the same setting rather than a statement about where the value comes from.
const orgE2ESource = `{{define "orge2e"}}
<div id="orge2e">
<h2>Sealed exec (E2E) <span class="tip" data-tip="On: one-shot commands are end-to-end encrypted. Off: plaintext, readable by the fleet block list." tabindex="0">?</span></h2>
{{if .E2EPinned}}<p class="notice">MACH_E2E pins every org; a saved setting takes effect when the pin is removed.</p>{{end}}
{{if not .E2EOverridden}}<p class="muted">This org follows the fleet default.</p>{{end}}
{{/* ONE form with three named submit buttons, not three forms with one hidden
     mode field each. The server contract is unchanged — it reads
     PostFormValue("mode"), and a submit button contributes its own name/value —
     but there is now one copy of org/view/csrf instead of three, which is three
     chances for one of them to be edited and the others missed.

     aria-pressed is the accessible state and .active is no longer written by the
     template at all: the stylesheet keys the pressed look off [aria-pressed=true],
     so the visual state cannot disagree with the announced one. A div, not a p:
     a <form> start tag closes an open <p> in the HTML parser, and the markup
     would not survive as written. */}}
<div class="e2e-row">
<form method="post" action="/ui/orgs/e2e" hx-post="/ui/orgs/e2e" hx-target="#orge2e" hx-swap="outerHTML">
  <input type="hidden" name="org" value="{{.Org}}">
  <input type="hidden" name="view" value="member">
  <input type="hidden" name="csrf" value="{{.CSRF}}">
  <span class="seg" role="group" aria-label="Sealed exec for this org">
    <button type="submit" name="mode" value="on" aria-pressed="{{if .E2EOn}}true{{else}}false{{end}}">On</button>
    <button type="submit" name="mode" value="off" aria-pressed="{{if .E2EOn}}false{{else}}true{{end}}">Off</button>
  </span>
  {{if .E2EOverridden}}
  <button type="submit" name="mode" value="inherit">Follow the fleet default</button>
  {{end}}
</form>
</div>
<p class="muted">Effective for <code>{{.Org}}</code>: <b>{{.E2EMode}}</b> — {{.E2ESource}}.</p>
</div>
{{end}}`

// memberSource is one org's membership view. Keys have no org column — scopes is
// a string — so membership is derived and the two groups are labelled to say so
// rather than implying keys belong to an org.
// It carries no page heading: the shell renders one from .Title ("Org acme"),
// which is also a better h1 than the old `<h2>Org <code>acme</code></h2>` — a
// heading whose text is split across an element reads as two fragments to a
// screen reader listing the page's headings.
//
// The Remove action lives here, not in the org list's rows. It is a plain form
// post on purpose: the htmx branch of /ui/orgs/remove answers with the orgs
// LIST fragment (for the #orgs target the list page has), and this page has no
// such target — a successful removal should simply navigate to /ui/orgs, which
// is exactly what the non-htmx redirect does.
const memberSource = `{{define "orgmember"}}
<div id="org-main">
<p><a href="/ui/orgs">&larr; All orgs</a>{{if .Pinned}} <span class="badge pinned" title="This org comes from MACH_ORG/MACH_ORGS">pinned by environment</span>{{end}}</p>

{{template "orge2e" .}}

{{if .NewKey}}
<div class="panel key-reveal" role="status">
  <h2>New API key: {{.NewKey.Name}}</h2>
  <p class="muted">Copy this secret now — shown once; only a hash is stored.</p>
  <p class="key-secret"><code id="new-key-secret">{{.NewKey.Secret}}</code>
  <button type="button" data-copy="#new-key-secret">Copy</button></p>
  <p class="muted">Scopes <code>{{.NewKey.Scopes}}</code> · org <code>{{.NewKey.Org}}</code></p>
</div>
{{end}}

<h2>Machines ({{len .Machines}})</h2>
{{if not .Machines}}<p class="muted">None.</p>{{else}}
<div class="table-scroll" role="region" aria-label="Machines in this org" tabindex="0">
<table>
<caption class="sr-only">Machines enrolled under this org's prefix</caption>
<thead><tr><th scope="col">Machine</th><th scope="col">State</th><th scope="col">Platform</th></tr></thead><tbody>
{{range .Machines}}
<tr><td><a href="/ui/machine/{{.ID}}"><code>{{.Name}}</code></a><div class="muted">{{.Hostname}}</div></td>
<td>{{if .Revoked}}<span class="badge revoked">revoked</span>
{{else if .Blocked}}<span class="badge blocked">blocked</span>{{end}}
{{if .Online}}<span class="badge online">online</span>{{else}}<span class="badge offline">offline</span>{{end}}</td>
<td>{{.OS}}/{{.Arch}}</td></tr>
{{end}}
</tbody></table>
</div>
{{end}}

<h2>API keys of this org ({{len .ScopedKeys}})</h2>
{{if not .ScopedKeys}}<p class="muted">No API keys are bound to this org yet.</p>{{else}}
<div class="table-scroll" role="region" aria-label="Keys bound to this org" tabindex="0">
<table>
<caption class="sr-only">API keys bound to this org</caption>
<thead><tr><th scope="col">Key</th><th scope="col">Scopes</th><th scope="col">Created</th><th scope="col">Status</th><th scope="col">Actions</th></tr></thead><tbody>
{{range .ScopedKeys}}<tr>
<td><code>{{.Name}}</code></td><td><code>{{.Scopes}}</code></td>
<td class="muted nowrap">{{.CreatedAt}}</td>
<td>{{if .Revoked}}<span class="badge revoked">revoked</span>{{else}}<span class="badge online">active</span>{{end}}</td>
<td>
{{if and $.CanAdmin (not .Revoked)}}
<div class="row-actions">
<form class="inline" method="post" action="/ui/orgs/keys/revoke" hx-post="/ui/orgs/keys/revoke" hx-target="#org-main" hx-swap="outerHTML"
      hx-confirm="Revoke API key {{.Name}}? It stops authenticating immediately; the row is kept as a tombstone.">
  <input type="hidden" name="org" value="{{$.Org}}">
  <input type="hidden" name="name" value="{{.Name}}">
  <input type="hidden" name="csrf" value="{{$.CSRF}}">
  <button type="submit" class="danger">Revoke</button>
</form>
</div>
{{else}}<span class="muted">-</span>{{end}}
</td>
</tr>{{end}}
</tbody></table>
</div>
{{end}}
{{if .CanAdmin}}
<form class="add-org" method="post" action="/ui/orgs/keys/add" hx-post="/ui/orgs/keys/add" hx-target="#org-main" hx-swap="outerHTML">
  <input type="hidden" name="org" value="{{.Org}}">
  <input type="hidden" name="csrf" value="{{.CSRF}}">
  <input type="text" name="name" placeholder="key name" autocomplete="off" required aria-label="API key name">
  <input type="text" name="scopes" list="key-scopes" value="exec:*" autocomplete="off" spellcheck="false" required aria-label="API key scopes">
  <datalist id="key-scopes">
    <option value="enroll"><option value="readonly"><option value="exec:*">
  </datalist>
  <button type="submit">Add key</button>
  <span class="tip" data-tip="Scopes: enroll, readonly, exec:* or per-machine exec:m1|m2" tabindex="0">?</span>
</form>
{{end}}

<h2>Members ({{len .Members}}) <span class="tip" data-tip="UI logins with a role in this org. Superadmins are global and live on the Orgs page." tabindex="0">?</span></h2>
{{if not .Members}}<p class="muted">No org members yet.</p>{{else}}
<div class="table-scroll" role="region" aria-label="Members of this org" tabindex="0">
<table>
<caption class="sr-only">UI members of this org and their roles</caption>
<thead><tr><th scope="col">Email</th><th scope="col">Role</th><th scope="col">Added</th><th scope="col">Actions</th></tr></thead><tbody>
{{range .Members}}
<tr>
  <td>{{.Email}}</td>
  <td><span class="badge pinned">{{.Role}}</span></td>
  <td class="muted nowrap">{{.CreatedAt}}</td>
  <td>
  {{if $.CanAdmin}}
  <div class="row-actions">
  <form class="inline" method="post" action="/ui/orgs/members/remove" hx-post="/ui/orgs/members/remove" hx-target="#org-main" hx-swap="outerHTML"
        hx-confirm="Remove {{.Email}} from {{$.Org}}? Any existing UI session for that identity is ended.">
    <input type="hidden" name="org" value="{{$.Org}}">
    <input type="hidden" name="email" value="{{.Email}}">
    <input type="hidden" name="csrf" value="{{$.CSRF}}">
    <button type="submit" class="danger">Remove</button>
  </form>
  </div>
  {{else}}<span class="muted">-</span>{{end}}
  </td>
</tr>
{{end}}
</tbody></table>
</div>
{{end}}
{{if .CanAdmin}}
<form class="add-org" method="post" action="/ui/orgs/members/add" hx-post="/ui/orgs/members/add" hx-target="#org-main" hx-swap="outerHTML">
  <input type="hidden" name="org" value="{{.Org}}">
  <input type="hidden" name="csrf" value="{{.CSRF}}">
  <input type="email" name="email" placeholder="person@example.com" autocomplete="off" required aria-label="Member email">
  <select name="role" aria-label="Member role">
    <option value="viewer">viewer</option>
    <option value="operator">operator</option>
    <option value="admin">admin</option>
  </select>
  <button type="submit">Add member</button>
</form>
{{end}}

{{if and (not .Pinned) .CanRemove}}
<h2>Remove this org</h2>
<p class="muted">Stops new enrollments under <code>{{.Org}}</code>-; existing machines keep working. An org with machines cannot be removed.</p>
<form method="post" action="/ui/orgs/remove">
  <input type="hidden" name="org" value="{{.Org}}">
  <input type="hidden" name="csrf" value="{{.CSRF}}">
  <button type="submit" class="danger">Remove org</button>
</form>
{{end}}
<div id="help-orgmember" class="help-source" data-help-title="Org administration" hidden>
  <p>An org is a tenant boundary. Its machines, API keys, audit rows and approvals carry the org they belong to.</p>
  <ul>
    <li><strong>Sealed exec (E2E)</strong>: when on, one-shot commands are end-to-end encrypted and the control plane only sees metadata. Off means plaintext commands, so the fleet-wide block list can read them.</li>
    <li><strong>API keys</strong> are bound to this org. Their scopes resolve inside it; the secret is shown once when created and only a salted hash is kept. Revoking keeps the row as a tombstone.</li>
    <li><strong>Members</strong> are UI identities with a role: viewer (read), operator (execute + approve), admin (also manage keys, members and org settings). A superadmin is global and is managed on the Orgs page.</li>
  </ul>
  <p>An org from <code>MACH_ORG</code>/<code>MACH_ORGS</code> is pinned by the environment. Removing an org stops new enrollment under its prefix; an org that still has machines cannot be removed.</p>
</div>
</div>
{{end}}`

// memberActionSource is the response to an org-page key/member action: the
// refreshed org content plus the out-of-band notice, swapped into #org-main.
const memberActionSource = `{{define "memberaction"}}{{template "noticeoob" .}}{{template "orgmember" .}}{{end}}`

// auditSource is the operator-facing audit trail. It renders the same rows
// the console API's GET /v1/audit answers with, scoped to the session's orgs,
// with a machine filter and a bounded limit. Output snippets are collapsed
// behind <details> so a long log stays readable without hiding the command.
const auditSource = `{{define "audit"}}
<div id="audit-main">
<form class="filter-bar" method="get" action="/ui/audit">
  <label>Machine
    <input type="text" list="audit-machines" name="machine" value="{{.Machine}}" placeholder="all machines" autocomplete="off" spellcheck="false">
  </label>
  <datalist id="audit-machines">{{range .Machines}}<option value="{{.}}">{{end}}</datalist>
  <label>Rows
    <select name="limit">
      {{range .LimitOptions}}<option value="{{.}}"{{if eq . $.Limit}} selected{{end}}>{{.}}</option>{{end}}
    </select>
  </label>
  <div class="filter-actions">
    <button type="submit">Apply</button>
    {{if .Machine}}<a class="btn" href="/ui/audit">Clear</a>{{end}}
  </div>
</form>
{{if not .Rows}}
  <div class="empty-state">
    <p><strong>No audit entries.</strong></p>
  </div>
{{else}}
  <div class="table-scroll" role="region" aria-label="Audit log" tabindex="0">
  <table>
  <caption class="sr-only">Audit log entries, newest first, with exit code and redacted output snippets</caption>
  <thead><tr>
    <th scope="col">Time</th>
    {{if .Super}}<th scope="col">Org</th>{{end}}
    <th scope="col">Machine</th><th scope="col">Command</th><th scope="col">Source</th><th scope="col">Exit</th><th scope="col">Output</th>
  </tr></thead>
  <tbody>
  {{range .Rows}}
    <tr>
      <td class="muted nowrap">{{.TS}}</td>
      {{if $.Super}}<td><code>{{.Org}}</code></td>{{end}}
      <td class="nowrap"><a href="/ui/audit?machine={{.Machine | urlquery}}"><code>{{.Machine}}</code></a></td>
      <td><code>{{.Command}}</code></td>
      <td class="muted nowrap">{{.Source}}</td>
      <td>{{if .ExitValid}}<span class="badge {{if eq .ExitCode 0}}online{{else}}revoked{{end}}">exit {{.ExitCode}}</span>{{else}}<span class="muted">-</span>{{end}}</td>
      <td>
      {{if or .Stdout .Stderr}}
        <details class="snip-details">
          <summary>show output</summary>
          {{if .Stdout}}<p class="snip-label">stdout</p><pre class="audit-snip">{{.Stdout}}</pre>{{end}}
          {{if .Stderr}}<p class="snip-label">stderr</p><pre class="audit-snip">{{.Stderr}}</pre>{{end}}
        </details>
      {{else}}<span class="muted">-</span>{{end}}
      </td>
    </tr>
  {{end}}
  </tbody></table>
  </div>
{{end}}
<div id="help-audit" class="help-source" data-help-title="Audit log" hidden>
  <p>Every dispatched command, refusal, approval decision, secret operation and UI action is recorded. Secret values are redacted when the row is written.</p>
  <ul>
    <li><strong>Exit</strong>: the command's real exit status; <code>126</code> is a policy/guard refusal and <code>-1</code> means its fate is unknown.</li>
    <li><strong>Source</strong>: which API key or UI identity caused the row. Sealed commands are recorded as <code>[E2E sealed command]</code> with exit status only.</li>
    <li><strong>Output</strong>: the captured stdout/stderr snippets, redacted where needed.</li>
  </ul>
  <p>Filter by machine and choose how many recent rows to show (up to 500). Rows are scoped to the orgs you may read.</p>
</div>
</div>
{{end}}`

// secretsSource is the secrets page: the registry's names for the orgs this
// session may see, the machines it can act on (as the seal-info data
// attribute the browser's sealing script reads), the add/update form, and a
// typed-name delete confirmation per row.
//
// The page renders NAMES only. There is no value field in its row type and no
// name attribute on the value input — the two shapes the control that keeps
// values off this server can take. The value input is deliberately anonymous
// (no name), so HTML form semantics themselves refuse to submit it: neither a
// scripting-on htmx submission nor a scripting-off fallback POST can ever
// carry the plaintext, whatever the form's other fields do. The server-side
// handler refuses a request that arrives with a value field anyway, because
// the page is not the only way a form can be POSTed.
//
// The push form is a PLAIN form even on the htmx path — its submit is
// intercepted by secrets.js, which seals the value and posts with
// htmx.ajax — because htmx's own request building cannot run a seal first,
// and a form the browser can build without the seal must not be htmx-drivable
// either. Without scripting the form still renders and still submits; the
// server answers the missing seal with the CLI fallback, never with a
// plaintext fallback.
//
// The seal info rides on the container as escaped JSON in a data attribute:
// the browser needs each machine's PUBLIC E2E key to seal with, which is the
// same fact /e2epub would hand a console and no more secret than the machine
// names the page already shows.
const secretsSource = `{{define "secrets"}}
<div id="secrets-main" data-mach-seal="{{.SealJSON}}" data-mach-asset="{{.SealAssetVersion}}">
{{if .Super}}<p class="muted">Superadmin view: all orgs are listed.</p>{{end}}
{{if not .Rows}}
  <p class="muted">No secrets registered.</p>
{{else}}
  <div class="table-scroll" role="region" aria-label="Registered secrets" tabindex="0">
  <table>
  <caption class="sr-only">Secret names registered on this control plane, the machines they are known to live on, and their provenance. Values never appear — there are no value fields.</caption>
  <thead><tr>
    {{if .Super}}<th scope="col">Org</th>{{end}}
    <th scope="col">Name</th><th scope="col">Machines</th><th scope="col">Registered</th><th scope="col">By</th><th scope="col">Last seen</th><th scope="col">Actions</th>
  </tr></thead>
  <tbody>
  {{range .Rows}}
    <tr>
      {{if $.Super}}<td><code>{{.Org}}</code></td>{{end}}
      <td><code>{{.Name}}</code></td>
      <td>{{if .Machines}}{{range $i, $m := .Machines}}{{if $i}}, {{end}}<a href="/ui/machine/{{.ID}}"><code>{{.Name}}</code></a>{{end}}{{else}}<span class="muted">not recorded</span>{{end}}</td>
      <td class="muted">{{.CreatedAt}}</td>
      <td class="muted">{{if .CreatedBy}}{{.CreatedBy}}{{else}}-{{end}}</td>
      <td class="muted">{{if .LastSeenAt}}{{.LastSeenAt}}{{else}}-{{end}}</td>
      <td>
        <div class="row-actions">
        <form class="inline" method="post" action="/ui/secrets/delete" hx-post="/ui/secrets/delete" hx-target="#secrets-confirm" hx-swap="innerHTML">
          <input type="hidden" name="org" value="{{.Org}}">
          <input type="hidden" name="name" value="{{.Name}}">
          <input type="hidden" name="csrf" value="{{$.CSRF}}">
          <button type="submit" class="danger">Delete</button>
        </form>
        </div>
      </td>
    </tr>
  {{end}}
  </tbody></table>
  </div>
{{end}}
<div id="secrets-confirm"></div>

<h2>Add or update a secret <span class="tip" data-tip="Same NAME + machine replaces the value. Up to 4096 bytes." tabindex="0">?</span></h2>
<datalist id="machines">{{range .Machines}}<option value="{{.}}">{{end}}</datalist>
<div class="panel">
<form id="secret-push-form" method="post" action="/ui/secrets/push">
  <input type="hidden" name="csrf" value="{{.CSRF}}">
  <input type="hidden" name="sealed" value="">
  <label>Machine
    <input list="machines" name="machine" autocomplete="off" spellcheck="false" required>
  </label>
  <label>Name <span class="tip" data-tip="Uppercase letters, digits and underscore; start with a letter or underscore." tabindex="0">?</span>
    <input name="name" pattern="[A-Z_][A-Z0-9_]*" autocomplete="off" spellcheck="false" required>
  </label>
  <label>Value <span class="tip" data-tip="Masked and sealed in your browser. The control plane never sees it." tabindex="0">?</span>
    <input type="password" id="secret-value" autocomplete="off" required>
  </label>
  <p class="row-actions"><button type="submit">Seal and push</button></p>
  <div id="seal-note" class="muted" role="status">Loading seal support…</div>
</form>
</div>
<div id="help-secrets" class="help-source" data-help-title="Secrets" hidden>
  <p>Secret values live only on the target machines. Every list here shows <strong>names only</strong> — there is no value field for this control plane to read.</p>
  <ul>
    <li><strong>Push</strong>: the value is sealed in your browser to the machine's E2E key and relayed as ciphertext. If E2E is off for the org, pushing is refused rather than sent unencrypted.</li>
    <li><strong>Browser pin</strong>: the first push from this browser pins the machine's key; a changed key refuses until you accept it by typing the machine's name.</li>
    <li><strong>Machines</strong>: where the control plane last recorded the name (a successful push or the machine's own announcement). “Not recorded” means no placement is known yet, not that no machine holds it.</li>
    <li><strong>Delete</strong>: removes the name from this org's registry and asks every reachable machine to drop it. Offline machines re-register it on reconnect until cleaned with <code>mach secrets remove NAME</code>.</li>
  </ul>
  <p>No scripting? Use a configured console: <code>mach secrets push &lt;machine&gt; NAME --value-file -</code>.</p>
</div>
</div>
{{end}}`

// secretsActionSource is the response to a push or delete: the refreshed
// region plus the notice, out of band — the same shape every other fleet
// action's response uses.
const secretsActionSource = `{{define "secretsaction"}}{{template "noticeoob" .}}{{template "secrets" .}}{{end}}`

// secretDeleteConfirmSource renders the typed-name confirmation into
// #secrets-confirm, outside the swapped #secrets-main region — the same
// structure machine delete uses (see deleteConfirmSource). A dialog would be
// a click through; deleting a secret takes the name away from every plaintext
// command that injects it, and it must not be reachable by a misclick on the
// wrong row.
//
// The typed value is the NAME, not the org: a row is identified by both, and
// the org rides as a hidden field it was rendered from — while the typed
// NAME is what makes the operator look at what they are deleting.
const secretDeleteConfirmSource = `{{define "secretdeleteconfirm"}}
<div class="panel">
  <p>Delete <code>{{.Name}}</code> from org <code>{{.Org}}</code>?</p>
  <p class="muted">Every reachable machine is told to drop it; an offline machine keeps it until reconnect.</p>
  <form method="post" action="/ui/secrets/delete" hx-post="/ui/secrets/delete" hx-target="#secrets-main" hx-swap="outerHTML">
    <input type="hidden" name="org" value="{{.Org}}">
    <input type="hidden" name="name" value="{{.Name}}">
    <input type="hidden" name="confirm" value="1">
    <input type="hidden" name="csrf" value="{{.CSRF}}">
    <label>Type <code>{{.Name}}</code> to confirm
      <input type="text" name="confirm_name" autocomplete="off" autofocus></label>
    <p class="row-actions">
      <button class="btn-primary" type="submit">Delete secret</button>
      <button type="button" hx-get="/ui/confirm/clear" hx-target="#secrets-confirm"
              hx-swap="innerHTML" hx-params="none">Cancel</button>
    </p>
  </form>
</div>
{{end}}`

// secretDeleteConfirmPageSource is the same confirmation as a page, for a
// form post with scripting off — a near-copy on purpose rather than a shared
// define, in exactly the way deleteConfirmPageSource is (see its comment).
const secretDeleteConfirmPageSource = `{{define "secretdeleteconfirmpage"}}
<div class="panel">
  <p>Delete <code>{{.Name}}</code> from org <code>{{.Org}}</code>?</p>
  <p class="muted">Every reachable machine is told to drop it; an offline machine keeps it until reconnect.</p>
  <form method="post" action="/ui/secrets/delete">
    <input type="hidden" name="org" value="{{.Org}}">
    <input type="hidden" name="name" value="{{.Name}}">
    <input type="hidden" name="confirm" value="1">
    <input type="hidden" name="csrf" value="{{.CSRF}}">
    <label>Type <code>{{.Name}}</code> to confirm
      <input type="text" name="confirm_name" autocomplete="off" autofocus></label>
    <p class="row-actions">
      <button class="btn-primary" type="submit">Delete secret</button>
      <a class="btn" href="/ui/secrets">Cancel</a>
    </p>
  </form>
</div>
{{end}}`

// machineSource is one machine's details page. It carries the same actions the
// fleet row does — block/unblock, revoke, delete — but targets this page's own
// content, so an action refreshes the details the operator is looking at
// instead of sending them back to the fleet. Delete keeps its typed-name
// confirmation and, because it removes the page it was invoked from, ends on
// the fleet with the notice. The secret table is the recorded placement —
// names and the last evidence for each, with no value field — which is what
// lets the page render a machine that is offline.
const machineSource = `{{define "machine"}}
<div id="machine-main">
<p class="breadcrumbs"><a href="/ui">&larr; Fleet</a> <span class="muted">/</span> <a href="/ui/audit?machine={{.Name | urlquery}}">Audit log</a></p>
<div class="panel">
  <p><code>{{.Name}}</code>
    <span class="muted">in org <code>{{.Org}}</code></span></p>
  <p>
    {{if .Revoked}}<span class="badge revoked">revoked</span>
    {{else if .Blocked}}<span class="badge blocked">blocked</span>{{end}}
    {{if .Temporary}}<span class="badge pinned">temporary</span>{{end}}
    {{if .Online}}<span class="badge online">online</span>
    {{else}}<span class="badge offline">offline</span>{{end}}
  </p>
  <dl>
    <dt>Hostname</dt><dd>{{if .Hostname}}{{.Hostname}}{{else}}-{{end}}</dd>
    <dt>Platform</dt><dd>{{if .OS}}{{.OS}}/{{.Arch}}{{else}}-{{end}}</dd>
    <dt>Agent</dt><dd>{{if .AgentVer}}{{.AgentVer}}{{if .AgentSkew}} <span class="badge" title="this agent reports a different version than this control plane">differs</span>{{end}}{{else}}-{{end}}</dd>
    <dt>Sealed exec</dt><dd>{{if .E2EEnabled}}<span class="badge online" title="Sealed exec is accepted for this org">on</span>{{else}}<span class="badge blocked" title="{{.E2EReason}}">off</span>{{end}}</dd>
    <dt>Enrolled</dt><dd>{{.CreatedAt}}</dd>
  </dl>
</div>

<h2>Actions</h2>
<div class="panel">
<div class="row-actions">
{{if not .Revoked}}
  {{if .Blocked}}
  <form class="inline" method="post" action="/ui/unblock" hx-post="/ui/unblock" hx-target="#machine-main" hx-swap="outerHTML">
    <input type="hidden" name="machine" value="{{.Name}}">
    <input type="hidden" name="view" value="machine">
    <input type="hidden" name="id" value="{{.ID}}">
    <input type="hidden" name="csrf" value="{{.CSRF}}">
    <button type="submit">Unblock</button>
  </form>
  {{else}}
  <form class="inline" method="post" action="/ui/block" hx-post="/ui/block" hx-target="#machine-main" hx-swap="outerHTML">
    <input type="hidden" name="machine" value="{{.Name}}">
    <input type="hidden" name="view" value="machine">
    <input type="hidden" name="id" value="{{.ID}}">
    <input type="hidden" name="csrf" value="{{.CSRF}}">
    <button type="submit">Block</button>
  </form>
  {{end}}
  <form class="inline" method="post" action="/ui/revoke" hx-post="/ui/revoke" hx-target="#machine-main" hx-swap="outerHTML"
        hx-confirm="Revoke {{.Name}}? Its agent is told to retire and its key stops working. The machine can come back by enrolling again under this same name — or use Delete to remove it and free the name for a different machine.">
    <input type="hidden" name="machine" value="{{.Name}}">
    <input type="hidden" name="view" value="machine">
    <input type="hidden" name="id" value="{{.ID}}">
    <input type="hidden" name="csrf" value="{{.CSRF}}">
    <button type="submit" class="danger">Revoke</button>
  </form>
{{end}}
  <form class="inline" method="post" action="/ui/delete" hx-post="/ui/delete" hx-target="#machine-confirm" hx-swap="innerHTML">
    <input type="hidden" name="machine" value="{{.Name}}">
    <input type="hidden" name="view" value="machine">
    <input type="hidden" name="id" value="{{.ID}}">
    <input type="hidden" name="csrf" value="{{.CSRF}}">
    <button type="submit" class="danger">Delete</button>
  </form>
</div>
{{if not .Revoked}}
<details class="danger-zone">
  <summary>Purge audit and revoke this machine</summary>
  <p class="muted">Erases this machine's command history and revokes it in one action. Type the machine name to confirm.</p>
  <form method="post" action="/ui/revoke" hx-post="/ui/revoke" hx-target="#machine-main" hx-swap="outerHTML">
    <input type="hidden" name="machine" value="{{.Name}}">
    <input type="hidden" name="view" value="machine">
    <input type="hidden" name="id" value="{{.ID}}">
    <input type="hidden" name="purge_audit" value="1">
    <input type="hidden" name="csrf" value="{{.CSRF}}">
    <label>Type <code>{{.Name}}</code> to confirm
      <input type="text" name="confirm_name" autocomplete="off"></label>
    <p class="row-actions"><button type="submit" class="danger">Revoke and purge audit</button></p>
  </form>
</details>
{{end}}
<div id="machine-confirm"></div>
</div>

<h2>Run a command <span class="tip" data-tip="Same policy, block, approval, E2E and audit pipeline as POST /v1/exec. Interactive streaming stays in mach console." tabindex="0">?</span></h2>
<div class="panel" id="exec-panel" data-mach-exec="{{.ExecJSON}}" data-mach-asset="{{.ExecAssetVersion}}">
{{if .CanExec}}
<form id="exec-form" method="post" action="/ui/exec">
  <input type="hidden" name="machine" value="{{.Name}}">
  <input type="hidden" name="csrf" value="{{.CSRF}}">
  <label>Command
    <input type="text" name="command" placeholder="uname -a" autocomplete="off" spellcheck="false" required>
  </label>
  <div class="exec-options">
    <label>Timeout (seconds)
      <input type="text" name="timeout" value="30" inputmode="numeric" autocomplete="off">
    </label>
    <label>Inject secrets <span class="tip" data-tip="Names only, comma separated. Values stay on the machine." tabindex="0">?</span>
      <input type="text" name="inject_env" placeholder="optional" autocomplete="off" spellcheck="false">
    </label>
  </div>
  <p class="row-actions"><button type="submit">Run command</button> <span id="exec-status" class="muted" role="status"></span></p>
</form>
<div id="exec-result" aria-live="polite">
{{with .Exec}}
<div class="exec-output">
  {{if .Error}}<p class="error">{{.Error}}</p>{{end}}
  {{if .Ran}}
  <p><span class="badge {{if eq .ExitCode 0}}online{{else}}revoked{{end}}">exit {{.ExitCode}}</span></p>
  {{if .Stdout}}<p class="snip-label">stdout</p><pre class="audit-snip">{{.Stdout}}</pre>{{end}}
  {{if .Stderr}}<p class="snip-label">stderr</p><pre class="audit-snip">{{.Stderr}}</pre>{{end}}
  {{if and (not .Stdout) (not .Stderr)}}<p class="muted">The command produced no output.</p>{{end}}
  {{end}}
</div>
{{end}}
</div>
{{else}}
<p class="muted">Your role on this org can read the machine but cannot run commands.</p>
{{end}}
</div>

<h2>Secrets on this machine <span class="tip" data-tip="Names only. The last recorded placement; values stay on the machine." tabindex="0">?</span></h2>
{{if not .Secrets}}
  <p class="muted">No secret names recorded.</p>
{{else}}
  <div class="table-scroll" role="region" aria-label="Secrets on this machine" tabindex="0">
  <table>
  <caption class="sr-only">Secret names this control plane knows this machine holds, with the org-wide delete action. There are no value fields.</caption>
  <thead><tr><th scope="col">Name</th><th scope="col">Last seen</th><th scope="col">Actions</th></tr></thead>
  <tbody>
  {{range .Secrets}}
    <tr>
      <td><code>{{.Name}}</code></td>
      <td class="muted">{{if .LastSeenAt}}{{.LastSeenAt}}{{else}}-{{end}}</td>
      <td>
        <div class="row-actions">
        <form class="inline" method="post" action="/ui/secrets/delete" hx-post="/ui/secrets/delete" hx-target="#machine-secret-confirm" hx-swap="innerHTML">
          <input type="hidden" name="org" value="{{$.Org}}">
          <input type="hidden" name="name" value="{{.Name}}">
          <input type="hidden" name="view" value="machine">
          <input type="hidden" name="id" value="{{$.ID}}">
          <input type="hidden" name="csrf" value="{{$.CSRF}}">
          <button type="submit" class="danger">Delete</button>
        </form>
        </div>
      </td>
    </tr>
  {{end}}
  </tbody></table>
  </div>
{{end}}
<div id="machine-secret-confirm"></div>
<div id="help-machine" class="help-source" data-help-title="Machine" hidden>
  <p>Details the agent reported about itself, plus the control plane's recorded state and secrets placement.</p>
  <ul>
    <li><strong>Block</strong> stops command dispatch while the agent stays connected. <strong>Revoke</strong> tells the agent to retire and reserves its name and key; only a revoked machine may re-enroll under the same name. <strong>Delete</strong> removes the row and frees the name.</li>
    <li><strong>Run a command</strong> is one-shot exec. With E2E on it seals the command and output in your browser; output appears when the command finishes. Use <code>mach console</code> for an interactive stream.</li>
    <li><strong>Secrets</strong> are listed as names only. A value lives in the machine's own store; the control plane records placement from a push or the machine's announcement. Delete asks every reachable machine of the org to drop it.</li>
    <li><strong>Purge audit</strong> erases this machine's command history and revokes it; it needs the machine name typed.</li>
  </ul>
</div>
</div>
{{end}}`

// machineActionSource is an action's response on the machine page: the
// refreshed page content plus the notice, out of band — the same shape every
// other action response uses.
const machineActionSource = `{{define "machineaction"}}{{template "noticeoob" .}}{{template "machine" .}}{{end}}`

// machineDeleteConfirmSource is the typed-name confirmation, opened into the
// machine page's own panel. It is a near-copy of deleteConfirmSource for the
// same reason deleteConfirmPageSource is: this one must carry the machine page's
// view/id back (so a confirmed delete leaves for the fleet rather than
// refreshing a row that is gone) and must cancel into #machine-confirm.
const machineDeleteConfirmSource = `{{define "machinedeleteconfirm"}}
<div class="panel">
  <p>This removes <code>{{.Name}}</code> and its key. The name is freed for
  re-enrollment; audit rows are kept.</p>
  {{if .Online}}
  <p class="muted">The agent is connected and will be told to retire.</p>
  {{else}}
  <p class="muted">The agent is offline, so it cannot be told — it will keep
  retrying until stopped on the host.</p>
  {{end}}
  <form method="post" action="/ui/delete" hx-post="/ui/delete" hx-target="#machine-main" hx-swap="outerHTML">
    <input type="hidden" name="machine" value="{{.Name}}">
    <input type="hidden" name="view" value="machine">
    <input type="hidden" name="id" value="{{.ID}}">
    <input type="hidden" name="confirm" value="1">
    <input type="hidden" name="csrf" value="{{.CSRF}}">
    <label>Type <code>{{.Name}}</code> to confirm
      <input type="text" name="confirm_name" autocomplete="off" autofocus></label>
    <label class="check"><input type="checkbox" name="purge_audit" value="1"> Also purge this machine's audit history</label>
    <p class="row-actions">
      <button class="btn-primary" type="submit">Delete permanently</button>
      <button type="button" hx-get="/ui/confirm/clear" hx-target="#machine-confirm"
              hx-swap="innerHTML" hx-params="none">Cancel</button>
    </p>
  </form>
</div>
{{end}}`

// machineSecretDeleteConfirmSource is the secrets-list Delete's confirmation on
// a machine page: the same org-wide typed-name delete the secrets page opens,
// but rendered into that page's own panel and carrying view/id so a confirmed
// delete returns to the machine whose list changed.
const machineSecretDeleteConfirmSource = `{{define "machinesecretdeleteconfirm"}}
<div class="panel">
  <p>Delete <code>{{.Name}}</code> from org <code>{{.Org}}</code>?</p>
  <p class="muted">Every reachable machine is told to drop it; an offline machine keeps it until reconnect.</p>
  <form method="post" action="/ui/secrets/delete" hx-post="/ui/secrets/delete" hx-target="#machine-main" hx-swap="outerHTML">
    <input type="hidden" name="org" value="{{.Org}}">
    <input type="hidden" name="name" value="{{.Name}}">
    <input type="hidden" name="view" value="machine">
    <input type="hidden" name="id" value="{{.ID}}">
    <input type="hidden" name="confirm" value="1">
    <input type="hidden" name="csrf" value="{{.CSRF}}">
    <label>Type <code>{{.Name}}</code> to confirm
      <input type="text" name="confirm_name" autocomplete="off" autofocus></label>
    <p class="row-actions">
      <button class="btn-primary" type="submit">Delete secret</button>
      <button type="button" hx-get="/ui/confirm/clear" hx-target="#machine-secret-confirm"
              hx-swap="innerHTML" hx-params="none">Cancel</button>
    </p>
  </form>
</div>
{{end}}`

// machineSecretDeleteConfirmPageSource is the same confirmation as a page, for
// a form post with scripting off. It carries view/id, so the confirming POST
// returns to the machine page instead of the secrets page.
const machineSecretDeleteConfirmPageSource = `{{define "machinesecretdeleteconfirmpage"}}
<div class="panel">
  <p>Delete <code>{{.Name}}</code> from org <code>{{.Org}}</code>?</p>
  <p class="muted">Every reachable machine is told to drop it; an offline machine keeps it until reconnect.</p>
  <form method="post" action="/ui/secrets/delete">
    <input type="hidden" name="org" value="{{.Org}}">
    <input type="hidden" name="name" value="{{.Name}}">
    <input type="hidden" name="view" value="machine">
    <input type="hidden" name="id" value="{{.ID}}">
    <input type="hidden" name="confirm" value="1">
    <input type="hidden" name="csrf" value="{{.CSRF}}">
    <label>Type <code>{{.Name}}</code> to confirm
      <input type="text" name="confirm_name" autocomplete="off" autofocus></label>
    <p class="row-actions">
      <button class="btn-primary" type="submit">Delete secret</button>
      <a class="btn" href="/ui/machine/{{.ID}}">Cancel</a>
    </p>
  </form>
</div>
{{end}}`

// loginFailedSource is shown when sign-in could not complete. The reason is a
// fixed string from the server, never the identity provider's error text.
//
// It carries no heading of its own: the shell renders one from .Title, which is
// the same string the <title> gets. It used to hardcode <h2>Sign-in unavailable</h2>
// while the <title> said something else entirely ("Sign-in refused", "Signed
// out"), so the tab and the page disagreed about what had happened.
const loginFailedSource = `{{define "loginfailed"}}
<p>{{.Reason}}</p>
<p class="muted">Nothing about this fleet was changed. Try again, and if it
persists check the control plane's log for the discovery error.</p>
{{end}}`

// uiTmpl is every UI markup define, in one set. It is one set rather than one
// per page because the pages now nest: the fleet page embeds the polled table,
// and one org's page embeds its E2E control, so a define has to be resolvable
// from the template that includes it.
var uiTmpl = template.Must(template.New("ui").Parse(
	fleetInnerSource + fleetSource + fleetActionSource + deleteConfirmSource + deleteConfirmPageSource + confirmClearedSource +
		approvalsSource + approvalsActionSource +
		orgsSource + orgsActionSource + orgE2ESource + orgE2EActionSource +
		memberSource + memberActionSource + auditSource + approvalsHistorySource + approvalsHistoryActionSource +
		secretsSource + secretsActionSource + secretDeleteConfirmSource + secretDeleteConfirmPageSource +
		machineSource + machineActionSource + machineDeleteConfirmSource +
		machineSecretDeleteConfirmSource + machineSecretDeleteConfirmPageSource +
		loginFailedSource + uiErrorSource + uiErrorPageSource + noticeOOBSource))

// renderPage executes a content template and wraps it in the shared shell.
func (s *Server) renderPage(w http.ResponseWriter, status int, sess uiSession, notice, title string,
	tmpl *template.Template, define string, data any) {
	shell := uiShellData{
		Title: title, CSRF: sess.CSRF, Email: sess.Ident.Email,
		Subject: sess.Ident.Subject, Notice: notice,
	}
	// Only a page rendered for a verified identity carries the version — and the
	// test is the session, not Public: renderSignInMessage renders this same
	// shell with Public false and an empty uiSession (a callback that arrived
	// without its state, an unreachable provider), and that visitor is anonymous.
	// oidcauth refuses an identity with no subject, so a non-empty one is proof
	// of a completed sign-in.
	if sess.Ident.Subject != "" {
		shell.Version = version.Version
	}
	s.renderIntoShell(w, status, shell, tmpl, define, data)
}

// renderPublicPage renders through the same shell with no operator chrome, for
// pages served to someone who cannot sign in (the enrollment page).
func (s *Server) renderPublicPage(w http.ResponseWriter, status int, title string,
	tmpl *template.Template, define string, data any) {
	s.renderIntoShell(w, status, uiShellData{Title: title, Public: true}, tmpl, define, data)
}

// renderIntoShell is the composition step.
//
// It runs the content template into a buffer first, so a template error is caught
// before any of the response has been written — the shell is only started once
// there is something to put in it.
func (s *Server) renderIntoShell(w http.ResponseWriter, status int, shell uiShellData,
	tmpl *template.Template, define string, data any) {
	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, define, data); err != nil {
		s.logf("ui: template %s: %v", define, err)
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	// Safe by construction: this is the output of an html/template execution, so
	// every interpolated value in it is already escaped. It is the composition
	// mechanism, not an escaping bypass.
	shell.Content = template.HTML(buf.String()) //nolint:gosec
	// Set here rather than by callers: this is the only place the shell is
	// executed, so no page can ship without the cache-busting digest.
	shell.AssetVersion = assetVersion
	// The define name IS the page's identity, so deriving it here means the nav
	// highlight cannot disagree with what was rendered.
	shell.Page = define
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = shellTemplate.Execute(w, shell)
}

// renderFragment writes a content template with no shell, for an htmx swap.
//
// These responses carry the same security headers as full pages: a fragment is
// still a response the browser processes, and skipping the headers on it would
// leave a hole in exactly the requests that mutate state.
func (s *Server) renderFragment(w http.ResponseWriter, sess uiSession, tmpl *template.Template, define string, data any) {
	s.renderFragmentStatus(w, sess, http.StatusOK, tmpl, define, data)
}

// renderFragmentStatus is renderFragment with a status code, for a refusal that
// is delivered as markup rather than as JSON.
//
// The status has to be written before the body, which is the whole reason this
// is a separate function: the original wrote its headers after the body and so
// could only ever answer 200.
func (s *Server) renderFragmentStatus(w http.ResponseWriter, sess uiSession, status int,
	tmpl *template.Template, define string, data any) {
	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, define, data); err != nil {
		s.logf("ui: template %s: %v", define, err)
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}
