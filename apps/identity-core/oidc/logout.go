package oidc

import (
	"encoding/json"
	"html/template"
	"net/http"
	"net/url"
	"time"
)

// LogoutConfirmTTL is how long a sign-out confirmation form is valid.
const LogoutConfirmTTL = 5 * time.Minute

// logoutHint is what the provider reads from an id_token_hint.
type logoutHint struct {
	Iss string `json:"iss"`
	Aud any    `json:"aud"`
	Sid string `json:"sid"`
}

// endSession is the end-session endpoint (OpenID Connect RP-Initiated
// Logout 1.0; sub-task #166).
//
// With an id_token_hint this provider issued for the browser's current
// session, the session ends at once. Without one, the user is asked to
// confirm, so a link on another site cannot sign them out (section 2,
// "the OP SHOULD ask the End-User whether to log out").
func (p *Provider) endSession(w http.ResponseWriter, r *http.Request) {
	q, ok := authParams(w, r)
	if !ok {
		p.errorPage(w, http.StatusBadRequest, "The sign-out request could not be read.")
		return
	}
	for name, vals := range q {
		if len(vals) > 1 {
			p.errorPage(w, http.StatusBadRequest, "The sign-out request repeats "+name+".")
			return
		}
	}
	now := p.now()
	var hint *logoutHint
	if raw := q.Get("id_token_hint"); raw != "" {
		hint = p.parseLogoutHint(raw)
		if hint == nil {
			p.errorPage(w, http.StatusBadRequest, "The application sent a sign-out request this service did not issue.")
			return
		}
	}
	// Which client is asking (section 2): from the hint's audience, or
	// client_id; both must agree.
	clientID := q.Get("client_id")
	if hint != nil {
		aud, _ := hint.Aud.(string)
		if clientID != "" && clientID != aud {
			p.errorPage(w, http.StatusBadRequest, "The sign-out request names two different applications.")
			return
		}
		clientID = aud
	}
	// post_logout_redirect_uri must be registered for that client, exactly
	// (sub-task #167); otherwise there is no redirect at all.
	redirect := q.Get("post_logout_redirect_uri")
	if redirect != "" {
		client, found := p.cfg.Clients.Client(r.Context(), clientID)
		if clientID == "" || !found || !client.PostLogoutRedirectAllowed(redirect) {
			p.errorPage(w, http.StatusBadRequest, "The application asked to send you to an address it has not registered. You have not been signed out.")
			return
		}
	}
	state := q.Get("state")
	if state != "" && !vschar(state) {
		p.errorPage(w, http.StatusBadRequest, "The sign-out request is malformed.")
		return
	}

	sess, signedIn := p.currentSession(r)
	confirmed := false
	if r.Method == http.MethodPost && q.Get("confirm") != "" && signedIn {
		confirmed = p.store.TakeLogoutConfirm(q.Get("confirm"), sess.ID, now)
	}
	switch {
	case hint != nil && signedIn && hint.Sid == sessionSID(sess.ID), confirmed:
		p.signOut(w, sess.ID, now)
	case hint != nil && !signedIn:
		// The browser has no session (already signed out or another
		// browser): end the session the hint names, which only revokes
		// tokens the RP holds anyway.
		p.store.EndSessionBySID(hint.Sid, now)
	case signedIn:
		// No proof the request comes from the RP of this session: ask.
		p.logoutConfirmPage(w, p.store.NewLogoutConfirm(sess.ID, now.Add(LogoutConfirmTTL)), q)
		return
	}
	if redirect != "" {
		v := url.Values{}
		if state != "" {
			v.Set("state", state)
		}
		http.Redirect(w, r, withQuery(redirect, v), http.StatusFound)
		return
	}
	pageHeaders(w)
	_ = messageTmpl.Execute(w, "You are signed out.")
}

// signOut ends the session, which revokes its tokens (sub-task #168), and
// clears the cookie.
func (p *Provider) signOut(w http.ResponseWriter, sessionID string, now time.Time) {
	p.store.EndSession(sessionID, now)
	setCookie(w, p.sessionCookie(), "", http.SameSiteLaxMode, -1)
}

// parseLogoutHint verifies an ID token this provider issued. An expired
// hint is fine (section 2: the RP may send one); a forged or foreign one
// is not.
func (p *Provider) parseLogoutHint(raw string) *logoutHint {
	h, payload, err := p.cfg.Keys.Verify(raw)
	if err != nil || h.Typ != "JWT" {
		return nil
	}
	var c logoutHint
	if json.Unmarshal(payload, &c) != nil || c.Iss != p.cfg.Issuer.String() {
		return nil
	}
	if aud, ok := c.Aud.(string); !ok || aud == "" {
		return nil
	}
	return &c
}

var messageTmpl = template.Must(template.New("msg").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Signed out · IAM Platform</title>
<meta name="viewport" content="width=device-width, initial-scale=1">` + pageStyle + `</head>
<body><main>` + brandLine + `<h1>{{.}}</h1><p class="sub">Your session has ended and its tokens no longer work.</p></main></body></html>
`))

var confirmTmpl = template.Must(template.New("confirm").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Sign out · IAM Platform</title>
<meta name="viewport" content="width=device-width, initial-scale=1">` + pageStyle + `</head>
<body><main>` + brandLine + `<h1>Sign out?</h1><p class="sub">An application asked to end your session.</p>
<form method="post" action="{{.Action}}">
<input type="hidden" name="confirm" value="{{.Confirm}}">
{{range $k, $v := .Keep}}<input type="hidden" name="{{$k}}" value="{{$v}}">{{end}}
<button type="submit">Sign out</button>
</form></main></body></html>
`))

func (p *Provider) logoutConfirmPage(w http.ResponseWriter, confirm string, q url.Values) {
	keep := map[string]string{}
	for _, k := range []string{"client_id", "post_logout_redirect_uri", "state"} {
		if v := q.Get(k); v != "" {
			keep[k] = v
		}
	}
	pageHeaders(w)
	_ = confirmTmpl.Execute(w, map[string]any{"Action": p.cfg.Issuer.Path() + PathEndSessn, "Confirm": confirm, "Keep": keep})
}
