package identity

import (
	"net/mail"
	"net/url"
	"regexp"
	"strings"
)

var (
	usernameRE  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,62}$`)
	roleRE      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,63}$`)
	challengeRE = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`) // base64url SHA-256, RFC 7636 4.2
)

// Validate checks a NewUser. Usernames are lower case, 2 to 63 characters.
func (u NewUser) Validate() error {
	if !usernameRE.MatchString(u.Username) {
		return InvalidField("username", "must be 2-63 characters: lower-case letters, digits, '.', '_' or '-', starting with a letter or digit")
	}
	if a, err := mail.ParseAddress(u.Email); err != nil || a.Address != u.Email {
		return InvalidField("email", "must be a plain email address")
	}
	if len(u.FirstName) > 100 || len(u.LastName) > 100 {
		return InvalidField("firstName", "names must be at most 100 characters")
	}
	return nil
}

// ValidateRole checks a role name.
func ValidateRole(role string) error {
	if !roleRE.MatchString(role) {
		return InvalidField("role", "must be 1-64 characters: letters, digits, '.', '_', ':' or '-'")
	}
	return nil
}

// Validate checks an AuditQuery and returns it with the default limit applied.
func (q AuditQuery) Validate() (AuditQuery, error) {
	if q.Limit < 0 || q.Limit > MaxAuditLimit {
		return q, InvalidField("limit", "must be between 1 and %d", MaxAuditLimit)
	}
	if q.Limit == 0 {
		q.Limit = DefaultAuditLimit
	}
	if !q.From.IsZero() && !q.To.IsZero() && q.To.Before(q.From) {
		return q, InvalidField("to", "must not be before from")
	}
	return q, nil
}

// Validate checks a LoginRequest and returns it with the default scope.
func (r LoginRequest) Validate() (LoginRequest, error) {
	u, err := url.Parse(r.RedirectURI)
	if err != nil || !u.IsAbs() || u.Fragment != "" || (u.Scheme != "https" && !isLoopbackHTTP(u)) {
		return r, InvalidField("redirectUri", "must be an absolute https URL without a fragment (http only for localhost)")
	}
	if len(r.State) < 16 {
		return r, InvalidField("state", "must be at least 16 characters of unguessable data")
	}
	if r.CodeChallengeMethod != "S256" {
		return r, InvalidField("codeChallengeMethod", "only S256 is allowed")
	}
	if !challengeRE.MatchString(r.CodeChallenge) {
		return r, InvalidField("codeChallenge", "must be the 43-character base64url SHA-256 of the verifier")
	}
	if r.Scope == "" {
		r.Scope = "openid"
	}
	if !hasScope(r.Scope, "openid") {
		return r, InvalidField("scope", "must include openid")
	}
	return r, nil
}

func isLoopbackHTTP(u *url.URL) bool {
	if u.Scheme != "http" {
		return false
	}
	h := u.Hostname()
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

func hasScope(scope, want string) bool {
	for _, s := range strings.Fields(scope) {
		if s == want {
			return true
		}
	}
	return false
}
