// Package identity is the one interface the product uses to talk to an
// identity engine (ADR 0002). Keycloak and the own core are two
// implementations of Engine; the app must not depend on which one runs.
package identity

import (
	"context"
	"time"
)

// Engine is implemented by every identity engine.
//
// Every method returns either a result or an *Error whose Code is one of the
// codes in errors.go. Implementations must be safe for concurrent use.
type Engine interface {
	// CreateUser creates a user. Errors: CodeInvalidArgument (input fails
	// Validate), CodeConflict (username or email already taken).
	CreateUser(ctx context.Context, in NewUser) (User, error)

	// GetUser returns one user by ID. Errors: CodeNotFound.
	GetUser(ctx context.Context, userID string) (User, error)

	// AssignRole grants a role to a user. Assigning a role the user already
	// has succeeds and changes nothing. Errors: CodeInvalidArgument,
	// CodeNotFound (user or role does not exist).
	AssignRole(ctx context.Context, userID, role string) error

	// UserRoles lists the roles granted directly to a user, sorted by name.
	// Errors: CodeNotFound.
	UserRoles(ctx context.Context, userID string) ([]string, error)

	// AuditEvents returns events matching the query, newest first.
	// Errors: CodeInvalidArgument (bad limit or time range).
	AuditEvents(ctx context.Context, q AuditQuery) ([]AuditEvent, error)

	// StartLogin returns the URL to send the browser to for an OpenID
	// Connect authorization code flow with PKCE (S256 only).
	// Errors: CodeInvalidArgument (bad redirect URI, missing state or
	// challenge, method other than S256).
	StartLogin(ctx context.Context, in LoginRequest) (LoginStart, error)
}

// NewUser is the input to CreateUser.
type NewUser struct {
	Username  string `json:"username"`
	Email     string `json:"email"`
	FirstName string `json:"firstName,omitempty"`
	LastName  string `json:"lastName,omitempty"`
	Enabled   bool   `json:"enabled"`
}

// User is a user as every engine reports it.
type User struct {
	ID        string    `json:"id"`
	Username  string    `json:"username"`
	Email     string    `json:"email"`
	FirstName string    `json:"firstName,omitempty"`
	LastName  string    `json:"lastName,omitempty"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"createdAt"`
}

// AuditEventType names what happened.
type AuditEventType string

// Audit event types every engine must report.
const (
	EventLogin        AuditEventType = "LOGIN"
	EventLoginError   AuditEventType = "LOGIN_ERROR"
	EventLogout       AuditEventType = "LOGOUT"
	EventUserCreated  AuditEventType = "USER_CREATED"
	EventRoleAssigned AuditEventType = "ROLE_ASSIGNED"
)

// AuditEvent is one entry in the audit trail.
type AuditEvent struct {
	ID      string            `json:"id"`
	Time    time.Time         `json:"time"`
	Type    AuditEventType    `json:"type"`
	UserID  string            `json:"userId,omitempty"`
	IP      string            `json:"ip,omitempty"`
	Details map[string]string `json:"details,omitempty"`
}

// AuditQuery filters AuditEvents. Zero values mean "no filter".
type AuditQuery struct {
	UserID string           `json:"userId,omitempty"`
	Types  []AuditEventType `json:"types,omitempty"`
	From   time.Time        `json:"from,omitempty"`
	To     time.Time        `json:"to,omitempty"`
	// Limit is 1 to MaxAuditLimit; 0 means DefaultAuditLimit.
	Limit int `json:"limit,omitempty"`
}

// Audit query limits.
const (
	DefaultAuditLimit = 100
	MaxAuditLimit     = 1000
)

// LoginRequest is the input to StartLogin. The caller makes the PKCE
// verifier and state and keeps them; only the challenge is sent.
type LoginRequest struct {
	RedirectURI         string `json:"redirectUri"`
	State               string `json:"state"`
	Nonce               string `json:"nonce,omitempty"`
	CodeChallenge       string `json:"codeChallenge"`
	CodeChallengeMethod string `json:"codeChallengeMethod"`
	// Scope defaults to "openid" and must include it.
	Scope string `json:"scope,omitempty"`
}

// LoginStart is the result of StartLogin.
type LoginStart struct {
	AuthorizationURL string `json:"authorizationUrl"`
}
