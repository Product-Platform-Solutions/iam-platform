package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/identity"
)

// UserInfoAuth is an Authenticator that asks the engine's OpenID provider who
// a token belongs to (OpenID Connect Core 1.0 section 5.3). It needs no
// engine-specific code and no signing keys: the provider validates its own
// token. It works the same for Keycloak and for the own core.
type UserInfoAuth struct {
	// Issuer is the provider's issuer URL as this service reaches it.
	Issuer string
	// HTTP is the client to use; nil means one with a 5 s timeout.
	HTTP *http.Client

	mu       sync.Mutex
	endpoint string
}

// Subject implements Authenticator.
func (u *UserInfoAuth) Subject(ctx context.Context, accessToken string) (string, error) {
	ep, err := u.userInfoEndpoint(ctx)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ep, nil)
	if err != nil {
		return "", &identity.Error{Code: identity.CodeInternal, Message: "userinfo request", Err: err}
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	resp, err := u.client().Do(req)
	if err != nil {
		return "", &identity.Error{Code: identity.CodeUnavailable, Message: "identity provider unreachable", Err: err}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return "", identity.Errorf(identity.CodeUnauthenticated, "the access token is not valid")
	case resp.StatusCode != http.StatusOK:
		return "", &identity.Error{Code: identity.CodeUnavailable, Message: "identity provider error", Err: fmt.Errorf("userinfo: HTTP %d", resp.StatusCode)}
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		// A signed (JWT) UserInfo response is not used by this client.
		return "", &identity.Error{Code: identity.CodeUnavailable, Message: "identity provider error", Err: fmt.Errorf("userinfo: content type %q", ct)}
	}
	var claims struct {
		Sub string `json:"sub"`
	}
	if err := json.Unmarshal(body, &claims); err != nil || claims.Sub == "" {
		return "", &identity.Error{Code: identity.CodeUnavailable, Message: "identity provider error", Err: fmt.Errorf("userinfo: no sub claim")}
	}
	return claims.Sub, nil
}

func (u *UserInfoAuth) client() *http.Client {
	if u.HTTP != nil {
		return u.HTTP
	}
	return &http.Client{Timeout: 5 * time.Second}
}

// userInfoEndpoint reads it from discovery once; a failed lookup is retried
// on the next call.
func (u *UserInfoAuth) userInfoEndpoint(ctx context.Context) (string, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.endpoint != "" {
		return u.endpoint, nil
	}
	unavailable := func(err error) error {
		return &identity.Error{Code: identity.CodeUnavailable, Message: "identity provider discovery failed", Err: err}
	}
	issuer := strings.TrimRight(u.Issuer, "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, issuer+"/.well-known/openid-configuration", nil)
	if err != nil {
		return "", unavailable(err)
	}
	resp, err := u.client().Do(req)
	if err != nil {
		return "", unavailable(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", unavailable(fmt.Errorf("discovery: HTTP %d", resp.StatusCode))
	}
	var doc struct {
		UserInfo string `json:"userinfo_endpoint"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&doc); err != nil {
		return "", unavailable(err)
	}
	if !strings.HasPrefix(doc.UserInfo, "https://") && !strings.HasPrefix(doc.UserInfo, "http://") {
		return "", unavailable(fmt.Errorf("discovery: bad userinfo_endpoint %q", doc.UserInfo))
	}
	u.endpoint = doc.UserInfo
	return u.endpoint, nil
}
