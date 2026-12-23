package server

// Browser UI administration of the org's API keys and UI members, plus the
// superadmin list on the orgs page. These are the same operations the host
// CLI exposes (add-api-key / revoke-api-key, add-member / remove-member,
// list-members), now reachable by a signed-in org admin or superadmin.
//
// Authorization is the membership role, not an API key scope: an org admin
// (uiCanAdminOrg) may mint/revoke keys bound to their own org and add/remove
// members of their own org, but cannot create a superadmin or touch another
// tenant. Superadmin rows are global and only a superadmin may manage them.

import (
	"net/http"
	"strings"

	"github.com/TevaServices/mach/internal/store"
)

func (s *Server) handleUIKeyAdd(w http.ResponseWriter, r *http.Request, sess uiSession) {
	org := strings.ToLower(strings.TrimSpace(r.PostFormValue("org")))
	if !s.orgRegistered(org) {
		s.uiFail(w, r, http.StatusNotFound, "No org by that name.")
		return
	}
	if !sess.uiCanAdminOrg(org) {
		s.uiFail(w, r, http.StatusForbidden, "Only an admin of this org can create API keys.")
		return
	}
	name, err := NormalizeAPIKeyName(r.PostFormValue("name"))
	if err != nil {
		s.uiFail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	scopes, err := NormalizeAPIKeyScopes(r.PostFormValue("scopes"))
	if err != nil {
		s.uiFail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	keys, err := s.st.ListAPIKeys(org)
	if err != nil {
		s.uiFail(w, r, http.StatusInternalServerError, "The database could not be read. Nothing was changed.")
		return
	}
	for _, k := range keys {
		if k.Name == name {
			s.uiFail(w, r, http.StatusConflict, "An API key by that name already exists in this org.")
			return
		}
	}
	secret := NewAPIKeySecret()
	if err := s.st.CreateAPIKey(name, secret, scopes, org); err != nil {
		s.uiFail(w, r, http.StatusInternalServerError, "The database could not be read. Nothing was changed.")
		return
	}
	s.logf("ui: API key %q created in org %q with scopes %q (by %q)", name, org, scopes, sess.Ident.Subject)

	data, err := s.orgMembership(org, sess)
	if err != nil {
		s.uiFail(w, r, http.StatusInternalServerError, "The database could not be read. Nothing was changed.")
		return
	}
	data.CSRF = sess.CSRF
	data.Notice = uiNoticeText("keycreated")
	data.NewKey = &newAPIKeyView{Name: name, Secret: secret, Scopes: scopes, Org: org}
	if r.Header.Get("HX-Request") != "" {
		s.renderFragment(w, sess, uiTmpl, "memberaction", data)
		return
	}
	// A plain form post renders the page directly rather than redirecting: the
	// secret is shown once and must not be put in a redirect URL or a log.
	s.renderPage(w, http.StatusOK, sess, data.Notice, "Org "+org, uiTmpl, "orgmember", data)
}

func (s *Server) handleUIKeyRevoke(w http.ResponseWriter, r *http.Request, sess uiSession) {
	org := strings.ToLower(strings.TrimSpace(r.PostFormValue("org")))
	name, err := NormalizeAPIKeyName(r.PostFormValue("name"))
	if err != nil {
		s.uiFail(w, r, http.StatusBadRequest, "Key name is required.")
		return
	}
	if !s.orgRegistered(org) {
		s.uiFail(w, r, http.StatusNotFound, "No org by that name.")
		return
	}
	if !sess.uiCanAdminOrg(org) {
		s.uiFail(w, r, http.StatusForbidden, "Only an admin of this org can revoke its API keys.")
		return
	}
	keys, err := s.st.ListAPIKeys(org)
	if err != nil {
		s.uiFail(w, r, http.StatusInternalServerError, "The database could not be read. Nothing was changed.")
		return
	}
	var target *store.APIKeyInfo
	for i := range keys {
		if keys[i].Name == name {
			target = &keys[i]
			break
		}
	}
	if target == nil {
		s.uiFail(w, r, http.StatusNotFound, "No API key by that name in this org.")
		return
	}
	if !target.Revoked {
		if _, err := s.st.RevokeAPIKeyForOrg(org, name); err != nil {
			s.uiFail(w, r, http.StatusInternalServerError, "The database could not be read. Nothing was changed.")
			return
		}
		s.logf("ui: API key %q revoked in org %q (by %q)", name, org, sess.Ident.Subject)
	}
	s.renderOrgAction(w, r, sess, org, "keyrevoked")
}

func (s *Server) handleUIMemberAdd(w http.ResponseWriter, r *http.Request, sess uiSession) {
	org := strings.ToLower(strings.TrimSpace(r.PostFormValue("org")))
	if !s.orgRegistered(org) {
		s.uiFail(w, r, http.StatusNotFound, "No org by that name.")
		return
	}
	if !sess.uiCanAdminOrg(org) {
		s.uiFail(w, r, http.StatusForbidden, "Only an admin of this org can add members.")
		return
	}
	email := strings.ToLower(strings.TrimSpace(r.PostFormValue("email")))
	role := strings.ToLower(strings.TrimSpace(r.PostFormValue("role")))
	if role == store.RoleSuperadmin {
		s.uiFail(w, r, http.StatusBadRequest, "Superadmin membership is managed on the Orgs page by a superadmin.")
		return
	}
	if !store.ValidMemberRole(role) {
		s.uiFail(w, r, http.StatusBadRequest, "Role must be admin, operator or viewer.")
		return
	}
	if email == "" || !strings.Contains(email, "@") {
		s.uiFail(w, r, http.StatusBadRequest, "Member email must be an address.")
		return
	}
	members, err := s.st.ListMembers(org)
	if err != nil {
		s.uiFail(w, r, http.StatusInternalServerError, "The database could not be read. Nothing was changed.")
		return
	}
	for _, m := range members {
		if strings.EqualFold(m.Email, email) {
			s.uiFail(w, r, http.StatusConflict, "That email is already a member of this org.")
			return
		}
	}
	if err := s.st.AddMember(org, email, "", role, "ui:"+sess.Ident.Subject); err != nil {
		s.uiFail(w, r, http.StatusInternalServerError, "The database could not be read. Nothing was changed.")
		return
	}
	s.logf("ui: member %q added to org %q as %q (by %q)", email, org, role, sess.Ident.Subject)
	s.renderOrgAction(w, r, sess, org, "memberadded")
}

func (s *Server) handleUIMemberRemove(w http.ResponseWriter, r *http.Request, sess uiSession) {
	org := strings.ToLower(strings.TrimSpace(r.PostFormValue("org")))
	if !s.orgRegistered(org) {
		s.uiFail(w, r, http.StatusNotFound, "No org by that name.")
		return
	}
	if !sess.uiCanAdminOrg(org) {
		s.uiFail(w, r, http.StatusForbidden, "Only an admin of this org can remove members.")
		return
	}
	email := strings.ToLower(strings.TrimSpace(r.PostFormValue("email")))
	members, err := s.st.ListMembers(org)
	if err != nil {
		s.uiFail(w, r, http.StatusInternalServerError, "The database could not be read. Nothing was changed.")
		return
	}
	found := false
	for _, m := range members {
		if strings.EqualFold(m.Email, email) {
			found = true
			break
		}
	}
	if !found {
		s.uiFail(w, r, http.StatusNotFound, "No member by that email in this org.")
		return
	}
	if err := s.st.RemoveMember(org, email); err != nil {
		s.uiFail(w, r, http.StatusInternalServerError, "The database could not be read. Nothing was changed.")
		return
	}
	if s.ui != nil {
		s.ui.sessions.deleteByEmail(email)
	}
	s.logf("ui: member %q removed from org %q (by %q)", email, org, sess.Ident.Subject)
	s.renderOrgAction(w, r, sess, org, "memberremoved")
}

func (s *Server) handleUISuperadminAdd(w http.ResponseWriter, r *http.Request, sess uiSession) {
	if !sess.isSuper() {
		s.uiFail(w, r, http.StatusForbidden, "Only a superadmin can add superadmins.")
		return
	}
	email := strings.ToLower(strings.TrimSpace(r.PostFormValue("email")))
	if email == "" || !strings.Contains(email, "@") {
		s.uiFail(w, r, http.StatusBadRequest, "Member email must be an address.")
		return
	}
	existing, err := s.st.ListMembers(store.SuperOrg)
	if err != nil {
		s.uiFail(w, r, http.StatusInternalServerError, "The database could not be read. Nothing was changed.")
		return
	}
	for _, m := range existing {
		if strings.EqualFold(m.Email, email) {
			s.uiFail(w, r, http.StatusConflict, "That email is already a superadmin.")
			return
		}
	}
	if err := s.st.AddMember("", email, "", store.RoleSuperadmin, "ui:"+sess.Ident.Subject); err != nil {
		s.uiFail(w, r, http.StatusInternalServerError, "The database could not be read. Nothing was changed.")
		return
	}
	s.logf("ui: superadmin %q added (by %q)", email, sess.Ident.Subject)
	s.refreshOrgs(w, r, sess, "superadminadded")
}

func (s *Server) handleUISuperadminRemove(w http.ResponseWriter, r *http.Request, sess uiSession) {
	if !sess.isSuper() {
		s.uiFail(w, r, http.StatusForbidden, "Only a superadmin can remove superadmins.")
		return
	}
	email := strings.ToLower(strings.TrimSpace(r.PostFormValue("email")))
	existing, err := s.st.ListMembers(store.SuperOrg)
	if err != nil {
		s.uiFail(w, r, http.StatusInternalServerError, "The database could not be read. Nothing was changed.")
		return
	}
	found := false
	for _, m := range existing {
		if strings.EqualFold(m.Email, email) {
			found = true
			break
		}
	}
	if !found {
		s.uiFail(w, r, http.StatusNotFound, "No superadmin by that email.")
		return
	}
	if len(existing) <= 1 {
		s.uiFail(w, r, http.StatusConflict, "Cannot remove the last superadmin — the control plane would have no one able to manage orgs.")
		return
	}
	if err := s.st.RemoveMember(store.SuperOrg, email); err != nil {
		s.uiFail(w, r, http.StatusInternalServerError, "The database could not be read. Nothing was changed.")
		return
	}
	if s.ui != nil {
		s.ui.sessions.deleteByEmail(email)
	}
	s.logf("ui: superadmin %q removed (by %q)", email, sess.Ident.Subject)
	s.refreshOrgs(w, r, sess, "superadminremoved")
}
