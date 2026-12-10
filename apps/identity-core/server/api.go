package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/identity"
)

// Authenticator turns a bearer access token into the ID of the user it was
// issued to. It returns an *identity.Error with CodeUnauthenticated when the
// token is not valid, and CodeUnavailable when it cannot tell.
type Authenticator interface {
	Subject(ctx context.Context, accessToken string) (string, error)
}

// APIConfig is what MountAPI needs.
type APIConfig struct {
	Engine identity.Engine
	// Auth checks bearer tokens on routes that act for a signed-in user.
	Auth Authenticator
	// AllowedOrigins are the browser origins (scheme://host[:port]) that may
	// call the API cross-origin. Empty means no cross-origin access.
	AllowedOrigins []string
}

// maxBody caps request bodies on the API.
const maxBody = 16 << 10

// MountAPI serves the identity interface (api/openapi.yaml) to the browser app.
//
// Only the routes the app needs are exposed, and only these:
//   - POST /v1/login/start: public; it returns a URL and changes nothing.
//   - GET /v1/users/{userId}/roles: the signed-in user's own roles. The bearer
//     token must belong to userId.
//
// The admin routes (create user, assign role, audit events) stay off this
// listener until callers can be authorized for them.
func (s *Server) MountAPI(cfg APIConfig) {
	if cfg.Engine == nil || cfg.Auth == nil {
		panic("server: MountAPI needs an Engine and an Authenticator")
	}
	allowed := map[string]bool{}
	for _, o := range cfg.AllowedOrigins {
		if o = strings.TrimRight(strings.TrimSpace(o), "/"); o != "" {
			allowed[o] = true
		}
	}
	a := &api{cfg: cfg, allowed: allowed}
	s.mux.Handle("POST /v1/login/start", a.cors(http.HandlerFunc(a.startLogin)))
	s.mux.Handle("GET /v1/users/{userId}/roles", a.cors(http.HandlerFunc(a.userRoles)))
	s.mux.Handle("OPTIONS /v1/", a.cors(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})))
}

type api struct {
	cfg     APIConfig
	allowed map[string]bool
}

// cors answers for allowed origins only. Credentials (cookies) are never
// allowed: the API takes bearer tokens.
func (a *api) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Add("Vary", "Origin")
		origin := r.Header.Get("Origin")
		if origin != "" && a.allowed[origin] {
			h.Set("Access-Control-Allow-Origin", origin)
			if r.Method == http.MethodOptions {
				h.Set("Access-Control-Allow-Methods", "GET, POST")
				h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
				h.Set("Access-Control-Max-Age", "600")
			}
		} else if origin != "" && r.Method == http.MethodOptions {
			writeError(w, identity.Errorf(identity.CodePermission, "origin not allowed"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *api) startLogin(w http.ResponseWriter, r *http.Request) {
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(strings.ToLower(ct), "application/json") {
		writeError(w, identity.InvalidField("Content-Type", "must be application/json"))
		return
	}
	var in identity.LoginRequest
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, err)
		return
	}
	out, err := a.cfg.Engine.StartLogin(r.Context(), in)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *api) userRoles(w http.ResponseWriter, r *http.Request) {
	token, err := BearerToken(r.Header.Get("Authorization"))
	if err != nil {
		writeError(w, err)
		return
	}
	sub, err := a.cfg.Auth.Subject(r.Context(), token)
	if err != nil {
		writeError(w, err)
		return
	}
	userID := r.PathValue("userId")
	if sub != userID {
		writeError(w, identity.Errorf(identity.CodePermission, "a user can only read their own roles"))
		return
	}
	roles, err := a.cfg.Engine.UserRoles(r.Context(), userID)
	if err != nil {
		writeError(w, err)
		return
	}
	if roles == nil {
		roles = []string{}
	}
	writeJSON(w, http.StatusOK, map[string][]string{"roles": roles})
}

// BearerToken extracts the token from an Authorization header value
// (RFC 6750 section 2.1). The scheme is case-insensitive (RFC 9110
// section 11.1) and the token must match the b64token syntax.
func BearerToken(header string) (string, error) {
	scheme, token, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", identity.Errorf(identity.CodeUnauthenticated, "a bearer token is required")
	}
	token = strings.TrimLeft(token, " ")
	if !isB64Token(token) {
		return "", identity.Errorf(identity.CodeUnauthenticated, "malformed bearer token")
	}
	return token, nil
}

// isB64Token reports whether s matches
// b64token = 1*( ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" ) *"=".
func isB64Token(s string) bool {
	body := strings.TrimRight(s, "=")
	if body == "" {
		return false
	}
	for i := 0; i < len(body); i++ {
		c := body[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-', c == '.', c == '_', c == '~', c == '+', c == '/':
		default:
			return false
		}
	}
	return true
}

func decodeJSON(w http.ResponseWriter, r *http.Request, v any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return identity.Errorf(identity.CodeInvalidArgument, "request body is larger than %d bytes", maxBody)
		}
		return identity.Errorf(identity.CodeInvalidArgument, "request body is not valid JSON for this operation")
	}
	if dec.More() {
		return identity.Errorf(identity.CodeInvalidArgument, "request body has data after the JSON object")
	}
	return nil
}

// writeError sends the shared error model. Internal causes are never sent.
func writeError(w http.ResponseWriter, err error) {
	var e *identity.Error
	if !errors.As(err, &e) {
		e = identity.Errorf(identity.CodeInternal, "internal error")
	}
	out := &identity.Error{Code: e.Code, Message: e.Message, Field: e.Field}
	if out.Code == identity.CodeInternal {
		out.Message = "internal error"
	}
	status := identity.HTTPStatus(out.Code)
	if status == http.StatusUnauthorized {
		// RFC 6750 section 3.
		if out.Message == "a bearer token is required" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="identity-core"`)
		} else {
			w.Header().Set("WWW-Authenticate", `Bearer realm="identity-core", error="invalid_token"`)
		}
	}
	writeJSON(w, status, out)
}
