// Command identity-core is the own identity core (ADR 0002).
//
// Environment:
//
//	ADDR             listen address (default :8081)
//	ISSUER           this service's own OpenID provider issuer; every endpoint
//	                 URL is derived from it (default http://localhost:8081;
//	                 must be https except on localhost)
//	KEY_ENCRYPTION_KEY  base64 of 32 random bytes; encrypts signing keys at
//	                 rest (AES-256-GCM). If unset, a random one is made at
//	                 start-up and a warning is logged: fine for P1, whose key
//	                 store is in memory anyway.
//	DEV_USERS        user:password[,user:password]; temporary password check
//	                 until P2, refused unless ISSUER is on localhost
//	SESSION_IDLE     sign-in session idle timeout (default 30m)
//	SESSION_MAX      sign-in session absolute timeout (default 10h)
//	KEY_ROTATE_AFTER age at which the signing key is replaced (Go duration,
//	                 default 720h)
//	KEY_OVERLAP      how long a replaced key stays published (default 24h,
//	                 at least 1h)
//	ENGINE           memory (default) or keycloak
//	CORS_ORIGINS     comma-separated browser origins allowed to call /v1
//	                 (default http://localhost:5173)
//	OIDC_ISSUER      issuer URL, as this service reaches it, used to check
//	                 bearer tokens through UserInfo (keycloak: defaults to
//	                 KEYCLOAK_URL/realms/KEYCLOAK_REALM)
//
// With ENGINE=keycloak:
//
//	KEYCLOAK_URL                  how this service reaches Keycloak
//	KEYCLOAK_PUBLIC_URL           how browsers reach it (default KEYCLOAK_URL)
//	KEYCLOAK_REALM                default iam-platform
//	KEYCLOAK_ADMIN_CLIENT_ID      default identity-core-admin
//	KEYCLOAK_ADMIN_CLIENT_SECRET  service-account secret
//	KEYCLOAK_LOGIN_CLIENT_ID      default iam-web-app
//
// With -healthcheck it calls its own /healthz and exits 0 or 1, so a container
// built FROM scratch can still have a health check.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/identity"
	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/identity/keycloak"
	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/identity/memory"
	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/oidc"
	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/oidc/keys"
	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/server"
)

var version = "dev" // set with -ldflags "-X main.version=..."

func main() {
	healthcheck := flag.Bool("healthcheck", false, "probe /healthz on ADDR and exit")
	flag.Parse()
	addr := envOr("ADDR", ":8081")
	if *healthcheck {
		os.Exit(probe(addr))
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log, addr); err != nil {
		log.Error("exit", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger, addr string) error {
	op, err := newProvider(context.Background(), log, os.Getenv)
	if err != nil {
		return err
	}
	engine, auth, checks, err := setup(os.Getenv, op)
	if err != nil {
		return err
	}
	rot, err := rotationPolicy(os.Getenv)
	if err != nil {
		return err
	}
	s := server.New(log, version, checks)
	op.Routes(s.Handle)
	s.MountAPI(server.APIConfig{
		Engine:         engine,
		Auth:           auth,
		AllowedOrigins: strings.Split(envOr("CORS_ORIGINS", "http://localhost:5173"), ","),
	})
	srv := &http.Server{
		Addr:              addr,
		Handler:           s,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go op.Keys().Run(ctx, rot, log)
	go op.Sweep(ctx, time.Minute)
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	s.SetReady(true)
	log.Info("identity-core started", "addr", addr, "version", version, "engine", envOr("ENGINE", "memory"), "issuer", op.Metadata().Issuer)
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	s.SetReady(false)
	log.Info("shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func probe(addr string) int {
	host := addr
	if len(host) > 0 && host[0] == ':' {
		host = "127.0.0.1" + host
	}
	c := http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get("http://" + host + "/healthz")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// RealmRoles are the roles the Keycloak realm export defines; the own engine
// offers the same ones so the web app behaves alike on both.
var RealmRoles = []string{"app-admin", "app-user", "app-readonly"}

// devUserRoles mirrors the realm export's role assignments.
var devUserRoles = map[string][]string{"testuser": {"app-user"}}

// setup picks the engine named by ENGINE and the token checker that goes
// with it. getenv is os.Getenv, passed in for tests.
//
// With ENGINE=memory and no OIDC_ISSUER, everything runs on the own core:
// logins go to the own OpenID provider, the API trusts its tokens directly,
// and the dev users are seeded with the realm's roles (the demo setup).
func setup(getenv func(string) string, op *oidc.Provider) (identity.Engine, server.Authenticator, map[string]server.Check, error) {
	get := func(k, def string) string {
		if v := getenv(k); v != "" {
			return v
		}
		return def
	}
	checks := map[string]server.Check{}
	switch engine := get("ENGINE", "memory"); engine {
	case "memory":
		if iss := getenv("OIDC_ISSUER"); iss != "" {
			return memory.New(memory.Config{Roles: RealmRoles}), &server.UserInfoAuth{Issuer: iss}, checks, nil
		}
		if op == nil {
			return memory.New(memory.Config{Roles: RealmRoles}), noTokens{}, checks, nil
		}
		e := memory.New(memory.Config{
			AuthorizationEndpoint: op.Metadata().AuthorizationEndpoint,
			ClientID:              get("LOGIN_CLIENT_ID", "iam-web-app"),
			Roles:                 RealmRoles,
		})
		if lister, ok := op.Users().(interface{ All() []oidc.User }); ok {
			for _, u := range lister.All() {
				if err := e.Seed(identity.User{ID: u.Sub, Username: u.Username, Email: u.Email,
					FirstName: u.GivenName, LastName: u.FamilyName, Enabled: true}, devUserRoles[u.Username]...); err != nil {
					return nil, nil, nil, err
				}
			}
		}
		return e, ownTokens{op}, checks, nil
	case "keycloak":
		cfg := keycloak.Config{
			BaseURL:           getenv("KEYCLOAK_URL"),
			PublicURL:         getenv("KEYCLOAK_PUBLIC_URL"),
			Realm:             get("KEYCLOAK_REALM", "iam-platform"),
			AdminClientID:     get("KEYCLOAK_ADMIN_CLIENT_ID", "identity-core-admin"),
			AdminClientSecret: getenv("KEYCLOAK_ADMIN_CLIENT_SECRET"),
			LoginClientID:     get("KEYCLOAK_LOGIN_CLIENT_ID", "iam-web-app"),
		}
		e, err := keycloak.New(cfg)
		if err != nil {
			return nil, nil, nil, err
		}
		iss := get("OIDC_ISSUER", strings.TrimRight(cfg.BaseURL, "/")+"/realms/"+cfg.Realm)
		checks["keycloak"] = e.Ping
		return e, &server.UserInfoAuth{Issuer: iss}, checks, nil
	default:
		return nil, nil, nil, fmt.Errorf("ENGINE must be memory or keycloak, not %q", engine)
	}
}

// ownTokens accepts access tokens the own OpenID provider issued, checked
// in-process, and reports every failure as unauthenticated.
type ownTokens struct{ op *oidc.Provider }

func (o ownTokens) Subject(ctx context.Context, token string) (string, error) {
	sub, err := o.op.Subject(ctx, token)
	if err != nil {
		return "", &identity.Error{Code: identity.CodeUnauthenticated, Message: "the access token is invalid, expired or revoked", Err: err}
	}
	return sub, nil
}

// noTokens rejects every token: the memory engine has no OpenID provider
// unless OIDC_ISSUER names one.
type noTokens struct{}

func (noTokens) Subject(context.Context, string) (string, error) {
	return "", identity.Errorf(identity.CodeUnauthenticated, "no identity provider is configured to check tokens")
}

// newProvider builds the own OpenID provider from ISSUER and
// KEY_ENCRYPTION_KEY, generating a signing key on first start.
func newProvider(ctx context.Context, log *slog.Logger, getenv func(string) string) (*oidc.Provider, error) {
	raw := getenv("ISSUER")
	if raw == "" {
		raw = "http://localhost:8081"
	}
	iss, err := oidc.ParseIssuer(raw)
	if err != nil {
		return nil, fmt.Errorf("ISSUER: %w", err)
	}
	var kek []byte
	if raw := getenv("KEY_ENCRYPTION_KEY"); raw != "" {
		if kek, err = keys.ParseKEK(raw); err != nil {
			return nil, fmt.Errorf("KEY_ENCRYPTION_KEY: %w", err)
		}
	} else {
		kek = make([]byte, 32)
		if _, err := rand.Read(kek); err != nil {
			return nil, err
		}
		log.Warn("KEY_ENCRYPTION_KEY is not set: using a random one for this run; signing keys will not survive a restart")
	}
	sealer, err := keys.NewSealer(kek)
	clear(kek)
	if err != nil {
		return nil, err
	}
	km, err := keys.NewManager(keys.Options{Store: keys.NewMemory(), Sealer: sealer})
	if err != nil {
		return nil, err
	}
	if err := km.Ensure(ctx); err != nil {
		return nil, fmt.Errorf("signing keys: %w", err)
	}
	if k, err := km.Signing(); err == nil {
		log.Info("signing key ready", "kid", k.ID, "alg", k.Alg)
	}
	clients, err := oidc.NewClientRegistry(oidc.DevClients()...)
	if err != nil {
		return nil, err
	}
	users, err := devUsers(iss, getenv("DEV_USERS"), log)
	if err != nil {
		return nil, err
	}
	store := oidc.NewStore()
	for name, dst := range map[string]*time.Duration{"SESSION_IDLE": &store.Policy.Idle, "SESSION_MAX": &store.Policy.Max} {
		if v := getenv(name); v != "" {
			d, err := time.ParseDuration(v)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
			*dst = d
		}
	}
	return oidc.New(oidc.Config{Issuer: iss, Keys: km, Clients: clients, Users: users, Store: store,
		CORSOrigins: strings.Split(envOr("CORS_ORIGINS", "http://localhost:5173"), ",")})
}

// rotationPolicy reads KEY_ROTATE_AFTER and KEY_OVERLAP.
func rotationPolicy(getenv func(string) string) (keys.Rotation, error) {
	var r keys.Rotation
	for name, dst := range map[string]*time.Duration{"KEY_ROTATE_AFTER": &r.After, "KEY_OVERLAP": &r.Overlap} {
		if v := getenv(name); v != "" {
			d, err := time.ParseDuration(v)
			if err != nil {
				return r, fmt.Errorf("%s: %w", name, err)
			}
			*dst = d
		}
	}
	return r.WithDefaults()
}

// devUsers reads DEV_USERS. It exists only until the user store of P2, so
// it is refused on any issuer that is not local.
func devUsers(iss oidc.Issuer, spec string, log *slog.Logger) (*oidc.DevUsers, error) {
	if spec != "" {
		u, err := url.Parse(iss.String())
		if err != nil || (u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1" && u.Hostname() != "::1") {
			return nil, errors.New("DEV_USERS is only allowed when ISSUER is on localhost")
		}
	} else {
		log.Warn("DEV_USERS is not set: nobody can sign in to the own OpenID provider")
	}
	users, err := oidc.ParseDevUsers(spec, 0)
	if err != nil {
		return nil, fmt.Errorf("DEV_USERS: %w", err)
	}
	return users, nil
}
