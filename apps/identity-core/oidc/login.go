package oidc

import (
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"time"
)

// Lifetimes and limits of the sign-in step.
const (
	CodeTTL          = 60 * time.Second // RFC 6749 4.1.2: short-lived; 10 minutes at most
	PendingLoginTTL  = 10 * time.Minute
	MaxLoginAttempts = 5
)

// cookieName gives the __Host- prefix (RFC 6265bis 4.1.3.2) when the
// issuer is https; plain http on localhost cannot use it in every browser.
func (p *Provider) cookieName(base string) string {
	if p.cfg.Issuer.u.Scheme == "https" {
		return "__Host-" + base
	}
	return base
}

func (p *Provider) sessionCookie() string { return p.cookieName("ic_session") }
func (p *Provider) loginCookie() string   { return p.cookieName("ic_login") }

// setCookie writes a Secure, HttpOnly cookie for the whole host (sub-task
// #133). Browsers treat http://localhost as a secure context, so Secure
// works in local development too.
func setCookie(w http.ResponseWriter, name, value string, sameSite http.SameSite, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: "/", MaxAge: maxAge,
		Secure: true, HttpOnly: true, SameSite: sameSite,
	})
}

// currentSession returns the browser's session, if any.
func (p *Provider) currentSession(r *http.Request) (Session, bool) {
	c, err := r.Cookie(p.sessionCookie())
	if err != nil {
		return Session{}, false
	}
	return p.store.SessionByCookie(c.Value, p.now())
}

// continueAuthorize runs once the request is valid: reuse a session,
// answer prompt=none, or show the login page.
func (p *Provider) continueAuthorize(w http.ResponseWriter, r *http.Request, req AuthRequest) {
	now := p.now()
	sess, signedIn := p.currentSession(r)
	if signedIn && req.MaxAge >= 0 && now.Sub(sess.AuthTime) > time.Duration(req.MaxAge)*time.Second {
		signedIn = false // OIDC Core 3.1.2.1 max_age: authenticate again
	}
	if slices.Contains(req.Prompt, "login") {
		signedIn = false
	}
	if slices.Contains(req.Prompt, "none") && !signedIn {
		p.redirectError(w, r, req.RedirectURI, req.State, "login_required", "")
		return
	}
	if signedIn {
		p.issueCode(w, r, req, sess)
		return
	}
	// Bind the pending login to this browser so a sign-in form cannot be
	// completed from somewhere else (login CSRF).
	binding := ""
	if c, err := r.Cookie(p.loginCookie()); err == nil && len(c.Value) == 43 {
		binding = c.Value
	} else {
		binding = newSecret()
	}
	setCookie(w, p.loginCookie(), binding, http.SameSiteStrictMode, int(PendingLoginTTL.Seconds()))
	handle := p.store.PutPending(PendingLogin{Req: req, Binding: lookupKey(binding), Expires: now.Add(PendingLoginTTL)})
	p.loginPage(w, http.StatusOK, handle, req.ClientID, "", "")
}

// issueCode makes a single-use code bound to the client, redirect URI,
// PKCE challenge and session (sub-task #134) and sends the browser back.
func (p *Provider) issueCode(w http.ResponseWriter, r *http.Request, req AuthRequest, sess Session) {
	code := p.store.PutCode(AuthCode{
		ClientID: req.ClientID, RedirectURI: req.RedirectURI, CodeChallenge: req.CodeChallenge,
		Scopes: req.Scopes, Nonce: req.Nonce, Sub: sess.Sub, SessionID: sess.ID,
		AuthTime: sess.AuthTime, Expires: p.now().Add(CodeTTL), GrantID: newSecret(),
	})
	v := url.Values{"code": {code}, "iss": {p.cfg.Issuer.String()}}
	if req.State != "" {
		v.Set("state", req.State)
	}
	http.Redirect(w, r, withQuery(req.RedirectURI, v), http.StatusFound)
}

// login handles the sign-in form (POST <issuer>/oauth2/login).
func (p *Provider) login(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		p.errorPage(w, http.StatusBadRequest, "The sign-in form could not be read.")
		return
	}
	handle := r.PostForm.Get("login")
	c, err := r.Cookie(p.loginCookie())
	expired := "This sign-in has expired or was started in another browser. Go back to the application and try again."
	if handle == "" || err != nil {
		p.errorPage(w, http.StatusBadRequest, expired)
		return
	}
	now := p.now()
	pl, ok := p.store.Pending(handle, now, func(pl *PendingLogin) {
		if pl.Binding == lookupKey(c.Value) {
			pl.Attempts++
		}
	})
	if !ok || pl.Binding != lookupKey(c.Value) {
		p.errorPage(w, http.StatusBadRequest, expired)
		return
	}
	if pl.Attempts > MaxLoginAttempts {
		p.store.DeletePending(handle)
		p.redirectError(w, r, pl.Req.RedirectURI, pl.Req.State, "access_denied", "too many failed sign-in attempts")
		return
	}
	username := r.PostForm.Get("username")
	user, ok := p.cfg.Users.Authenticate(r.Context(), username, r.PostForm.Get("password"))
	if !ok {
		p.loginPage(w, http.StatusOK, handle, pl.Req.ClientID, username, "The username or password is wrong.")
		return
	}
	p.store.DeletePending(handle)
	setCookie(w, p.loginCookie(), "", http.SameSiteStrictMode, -1)
	// A new session value on every sign-in (no session fixation).
	value, sess := p.store.NewSession(user.Sub, now)
	setCookie(w, p.sessionCookie(), value, http.SameSiteLaxMode, int(p.store.Policy.Max.Seconds()))
	p.issueCode(w, r, pl.Req, sess)
}

var loginTmpl = template.Must(template.New("login").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Sign in · IAM Platform</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
` + pageStyle + `
</head><body><main>
` + brandLine + `
<h1>Sign in</h1><p class="sub">to continue to <strong>{{.Client}}</strong></p>
{{if .Error}}<p class="err" role="alert">{{.Error}}</p>{{end}}
<form method="post" action="{{.Action}}">
<input type="hidden" name="login" value="{{.Handle}}">
<label for="username">Username</label><input id="username" name="username" type="text" autocomplete="username" value="{{.Username}}" required autofocus>
<label for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password" required>
<button type="submit">Sign in</button>
</form>
<footer>OpenID Connect · PKCE S256 · standard library only</footer>
</main></body></html>
`))

func (p *Provider) loginPage(w http.ResponseWriter, status int, handle, client, username, msg string) {
	pageHeaders(w)
	w.WriteHeader(status)
	_ = loginTmpl.Execute(w, map[string]string{
		"Action": p.cfg.Issuer.Path() + PathLogin, "Handle": handle, "Client": client, "Username": username, "Error": msg,
	})
}

// pageStyle and brandLine are shared by every page the provider renders,
// so sign-in, errors, confirmation and sign-out look like one product.
const pageStyle = `<style>
:root{color-scheme:light dark;--bg:light-dark(#f3f6f4,#0f1513);--card:light-dark(#fff,#17201d);--ink:light-dark(#10201c,#e8efe9);--muted:light-dark(#55665f,#9bb0a6);--line:light-dark(#d5dfda,#2c3a35);--brand:#00463c;--err:#b3261e}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;padding:24px}
main{width:100%;max-width:380px;background:var(--card);border:1px solid var(--line);border-radius:14px;padding:32px 28px;box-shadow:0 10px 30px rgba(0,0,0,.06)}
.brand{display:flex;align-items:center;gap:10px;font-weight:600;font-size:14px;color:var(--muted);margin-bottom:22px}
.brand span{display:inline-grid;place-items:center;width:28px;height:28px;border-radius:8px;background:var(--brand);color:#fff;font-size:15px}
h1{font-size:24px;margin:0 0 4px}
p.sub{margin:0 0 22px;color:var(--muted);font-size:15px}
label{display:block;font-size:14px;font-weight:600;margin-bottom:6px}
input{display:block;width:100%;font:inherit;padding:10px 12px;border:1px solid var(--line);border-radius:8px;background:transparent;color:inherit;margin-bottom:16px}
input:focus{outline:3px solid color-mix(in srgb,var(--brand) 35%,transparent);border-color:var(--brand)}
button{width:100%;font:inherit;font-weight:600;padding:12px;border:0;border-radius:8px;background:var(--brand);color:#fff;cursor:pointer;margin-top:4px}
.err{color:var(--err);background:color-mix(in srgb,var(--err) 10%,transparent);border-radius:8px;padding:10px 12px;font-size:14px;margin:0 0 16px}
footer{margin-top:20px;font-size:12.5px;color:var(--muted);text-align:center}
</style>`

const brandLine = `<div class="brand"><span aria-hidden="true">◆</span>IAM Platform · own identity core</div>`
