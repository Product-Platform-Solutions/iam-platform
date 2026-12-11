package oidc

import (
	"encoding/json"
	"net/http"
)

// Paths of the provider's endpoints, relative to the issuer.
const (
	PathAuthorize = "/oauth2/authorize"
	PathToken     = "/oauth2/token"
	PathUserInfo  = "/oauth2/userinfo"
	PathJWKS      = "/oauth2/jwks"
	PathEndSessn  = "/oauth2/logout"
	PathLogin     = "/oauth2/login" // the sign-in form posts here
)

// Metadata is the discovery document (OpenID Connect Discovery 1.0 section 3)
// and the authorization server metadata (RFC 8414 section 2). One document
// serves both well-known locations.
//
// It advertises the P1 target. Endpoints that later P1 stories build answer
// 404 until those stories merge.
type Metadata struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	UserInfoEndpoint                  string   `json:"userinfo_endpoint"`
	JWKSURI                           string   `json:"jwks_uri"`
	EndSessionEndpoint                string   `json:"end_session_endpoint"`
	ScopesSupported                   []string `json:"scopes_supported"`
	ResponseTypesSupported            []string `json:"response_types_supported"`
	ResponseModesSupported            []string `json:"response_modes_supported"`
	GrantTypesSupported               []string `json:"grant_types_supported"`
	SubjectTypesSupported             []string `json:"subject_types_supported"`
	IDTokenSigningAlgValuesSupported  []string `json:"id_token_signing_alg_values_supported"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
	CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported"`
	ClaimsSupported                   []string `json:"claims_supported"`
	PromptValuesSupported             []string `json:"prompt_values_supported"`
	// RFC 9207: the authorization response carries iss.
	AuthorizationResponseIssParameterSupported bool `json:"authorization_response_iss_parameter_supported"`
	// OIDC Discovery 3 defaults request_uri_parameter_supported to true, so
	// "not supported" must be said explicitly.
	ClaimsParameterSupported     bool `json:"claims_parameter_supported"`
	RequestParameterSupported    bool `json:"request_parameter_supported"`
	RequestURIParameterSupported bool `json:"request_uri_parameter_supported"`
}

// NewMetadata derives the whole document from the issuer.
func NewMetadata(iss Issuer) Metadata {
	return Metadata{
		Issuer:                            iss.String(),
		AuthorizationEndpoint:             iss.URL(PathAuthorize),
		TokenEndpoint:                     iss.URL(PathToken),
		UserInfoEndpoint:                  iss.URL(PathUserInfo),
		JWKSURI:                           iss.URL(PathJWKS),
		EndSessionEndpoint:                iss.URL(PathEndSessn),
		ScopesSupported:                   []string{"openid", "profile", "email", "offline_access"},
		ResponseTypesSupported:            []string{"code"},
		ResponseModesSupported:            []string{"query"},
		GrantTypesSupported:               []string{"authorization_code", "refresh_token"},
		SubjectTypesSupported:             []string{"public"},
		IDTokenSigningAlgValuesSupported:  []string{"RS256"},
		TokenEndpointAuthMethodsSupported: []string{"none", "client_secret_basic", "client_secret_post"},
		CodeChallengeMethodsSupported:     []string{"S256"},
		ClaimsSupported: []string{
			"iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "azp", "sid",
			"name", "given_name", "family_name", "preferred_username", "email", "email_verified",
		},
		PromptValuesSupported:                      []string{"none", "login"},
		AuthorizationResponseIssParameterSupported: true,
	}
}

// discoveryHandler serves the document as JSON. It may be cached briefly:
// it only changes when the service is redeployed with a new configuration.
func discoveryHandler(m Metadata) http.Handler {
	body, err := json.Marshal(m)
	if err != nil {
		panic("oidc: metadata does not marshal: " + err.Error())
	}
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		h := w.Header()
		h.Set("Content-Type", "application/json")
		h.Set("Cache-Control", "public, max-age=300")
		h.Set("Access-Control-Allow-Origin", "*") // public metadata, read by browser apps
		_, _ = w.Write(body)
	})
}
