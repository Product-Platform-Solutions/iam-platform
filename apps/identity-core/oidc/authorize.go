package oidc

import (
	"html/template"
	"net/http"
	"net/url"
	"slices"
)

// authParams reads the authorization request from the query (GET) or the
// form body (POST); OIDC Core 3.1.2.1 requires both.
func authParams(w http.ResponseWriter, r *http.Request) (url.Values, bool) {
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		if err := r.ParseForm(); err != nil {
			return nil, false
		}
		return r.PostForm, true
	}
	return r.URL.Query(), true
}

// single returns a parameter that must appear at most once (RFC 6749 3.1).
func single(v url.Values, name string) (string, bool) {
	vals := v[name]
	switch len(vals) {
	case 0:
		return "", true
	case 1:
		return vals[0], true
	default:
		return "", false
	}
}

// authorize is the authorization endpoint (RFC 6749 3.1, OIDC Core 3.1.2).
//
// Until the client and redirect URI are known to be good, errors are shown
// to the user and never redirected (RFC 6749 4.1.2.1): otherwise the
// endpoint would be an open redirector.
func (p *Provider) authorize(w http.ResponseWriter, r *http.Request) {
	q, ok := authParams(w, r)
	if !ok {
		p.errorPage(w, http.StatusBadRequest, "The sign-in request could not be read.")
		return
	}
	client, redirectURI, ok := p.clientAndRedirect(w, r, q)
	if !ok {
		return
	}
	// state is echoed on errors only if it is well formed (and single).
	state, _ := single(q, "state")
	if !vschar(state) {
		state = ""
	}
	req, aerr := parseAuthRequest(client, redirectURI, q)
	if aerr != nil {
		p.redirectError(w, r, redirectURI, state, aerr.code, aerr.desc)
		return
	}
	// No one can be signed in before story #131, so prompt=none always
	// ends with login_required (OIDC Core 3.1.2.6).
	if slices.Contains(req.Prompt, "none") {
		p.redirectError(w, r, redirectURI, req.State, "login_required", "")
		return
	}
	p.redirectError(w, r, redirectURI, req.State, "temporarily_unavailable", "sign-in is not available yet")
}

// clientAndRedirect resolves client_id and redirect_uri. On failure it
// writes an error page and returns false.
func (p *Provider) clientAndRedirect(w http.ResponseWriter, r *http.Request, q url.Values) (Client, string, bool) {
	clientID, ok1 := single(q, "client_id")
	redirectURI, ok2 := single(q, "redirect_uri")
	if !ok1 || !ok2 {
		p.errorPage(w, http.StatusBadRequest, "The sign-in request repeats a parameter.")
		return Client{}, "", false
	}
	if clientID == "" {
		p.errorPage(w, http.StatusBadRequest, "The sign-in request does not name an application.")
		return Client{}, "", false
	}
	client, found := p.cfg.Clients.Client(r.Context(), clientID)
	if !found {
		p.errorPage(w, http.StatusBadRequest, "The application that sent you here is not registered.")
		return Client{}, "", false
	}
	// OIDC Core 3.1.2.1 makes redirect_uri REQUIRED, so it is never
	// defaulted from the registration.
	if redirectURI == "" || !client.RedirectAllowed(redirectURI) {
		p.errorPage(w, http.StatusBadRequest, "The application asked to send you to an address it has not registered.")
		return Client{}, "", false
	}
	return client, redirectURI, true
}

// redirectError sends an RFC 6749 4.1.2.1 error response to a validated
// redirect URI, with state and the RFC 9207 iss parameter.
func (p *Provider) redirectError(w http.ResponseWriter, r *http.Request, redirectURI, state, code, desc string) {
	v := url.Values{"error": {code}, "iss": {p.cfg.Issuer.String()}}
	if desc != "" {
		v.Set("error_description", desc)
	}
	if state != "" {
		v.Set("state", state)
	}
	http.Redirect(w, r, withQuery(redirectURI, v), http.StatusFound)
}

// withQuery adds v to the query of a registered redirect URI, keeping any
// query it already has (RFC 6749 3.1.2).
func withQuery(uri string, v url.Values) string {
	u, err := url.Parse(uri)
	if err != nil {
		return uri // cannot happen: registered URIs are validated
	}
	q := u.Query()
	for k, vals := range v {
		q[k] = vals
	}
	u.RawQuery = q.Encode()
	return u.String()
}

var errorTmpl = template.Must(template.New("error").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Sign-in error</title>
<meta name="viewport" content="width=device-width, initial-scale=1"></head>
<body><main><h1>Sign-in error</h1><p>{{.}}</p></main></body></html>
`))

// errorPage shows an error to the user without redirecting.
func (p *Provider) errorPage(w http.ResponseWriter, status int, msg string) {
	pageHeaders(w)
	w.WriteHeader(status)
	_ = errorTmpl.Execute(w, msg)
}

// pageHeaders are set on every HTML page the provider serves.
func pageHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Pragma", "no-cache")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
}
