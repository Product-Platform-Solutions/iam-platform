package oidc

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// User is what the provider knows about a signed-in user.
type User struct {
	Sub           string // stable, never reassigned (OIDC Core 2, 5.7)
	Username      string
	Email         string
	EmailVerified bool
	GivenName     string
	FamilyName    string
}

// Users checks credentials. P1 has only a temporary password check
// (sub-task #132); P2 brings the real user store and MFA.
type Users interface {
	// Authenticate returns the user when the password is right. It must
	// take about as long for an unknown user as for a wrong password.
	Authenticate(ctx context.Context, username, password string) (User, bool)
	// User returns a user by subject.
	User(ctx context.Context, sub string) (User, bool)
}

// PBKDF2Iterations follows the current OWASP guidance for
// PBKDF2-HMAC-SHA256 (ADR 0003, ADR 0004).
const PBKDF2Iterations = 600_000

type devUser struct {
	User
	salt, hash []byte
}

// DevUsers is an in-memory Users for local development and the contract
// suite. Passwords are kept only as salted PBKDF2-HMAC-SHA256 hashes.
type DevUsers struct {
	iter   int
	byName map[string]*devUser
	bySub  map[string]*devUser
	dummy  devUser // compared against for unknown usernames
}

// ParseDevUsers reads "user:password[,user:password...]". Profile data is
// filled from devProfiles when the username is known (testuser matches the
// Keycloak realm export). iter 0 means PBKDF2Iterations.
func ParseDevUsers(spec string, iter int) (*DevUsers, error) {
	if iter == 0 {
		iter = PBKDF2Iterations
	}
	d := &DevUsers{iter: iter, byName: map[string]*devUser{}, bySub: map[string]*devUser{}}
	for _, entry := range strings.Split(spec, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		name, pw, ok := strings.Cut(entry, ":")
		if !ok || name == "" || pw == "" || len(name) > 64 || strings.ContainsAny(name, " \t:") {
			return nil, errors.New("DEV_USERS entries must be user:password")
		}
		if !passwordChars(pw) {
			return nil, fmt.Errorf("DEV_USERS: the password for %q has control characters", name)
		}
		if _, dup := d.byName[name]; dup {
			return nil, fmt.Errorf("DEV_USERS lists %q twice", name)
		}
		u := devUser{User: profileFor(name)}
		var err error
		if u.salt, u.hash, err = hashPassword(pw, iter); err != nil {
			return nil, err
		}
		d.byName[name] = &u
		d.bySub[u.Sub] = &u
	}
	var err error
	d.dummy.salt, d.dummy.hash, err = hashPassword("dummy password for timing", iter)
	return d, err
}

// passwordChars refuses control characters. HMAC pads its key with zero
// bytes, so "pw" and "pw\x00" give the same PBKDF2 output; refusing NUL
// (and other controls) keeps one password from having look-alikes.
func passwordChars(pw string) bool {
	for _, r := range pw {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return pw != "" && len(pw) <= 1024
}

func hashPassword(pw string, iter int) (salt, hash []byte, err error) {
	salt = make([]byte, 16)
	if _, err = rand.Read(salt); err != nil {
		return nil, nil, err
	}
	hash, err = pbkdf2.Key(sha256.New, pw, salt, iter, 32)
	return salt, hash, err
}

// profileFor gives a dev user a stable subject derived from the username
// and, for testuser, the realm export's profile.
func profileFor(name string) User {
	mac := hmac.New(sha256.New, []byte("identity-core dev user subject v1"))
	mac.Write([]byte(name))
	h := hex.EncodeToString(mac.Sum(nil)[:16])
	u := User{Sub: h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32], Username: name}
	if name == "testuser" {
		u.Email, u.EmailVerified, u.GivenName, u.FamilyName = "testuser@iamplatform.dev", true, "Test", "User"
	}
	return u
}

// Authenticate implements Users.
func (d *DevUsers) Authenticate(_ context.Context, username, password string) (User, bool) {
	u, known := d.byName[username]
	if !passwordChars(password) {
		known = false
	}
	if !known {
		u = &d.dummy
	}
	got, err := pbkdf2.Key(sha256.New, password, u.salt, d.iter, 32)
	if err != nil {
		return User{}, false
	}
	if subtle.ConstantTimeCompare(got, u.hash) != 1 || !known {
		return User{}, false
	}
	return u.User, true
}

// User implements Users.
func (d *DevUsers) User(_ context.Context, sub string) (User, bool) {
	u, ok := d.bySub[sub]
	if !ok {
		return User{}, false
	}
	return u.User, true
}

// All returns every dev user, sorted by username.
func (d *DevUsers) All() []User {
	out := make([]User, 0, len(d.byName))
	for _, u := range d.byName {
		out = append(out, u.User)
	}
	slices.SortFunc(out, func(a, b User) int { return strings.Compare(a.Username, b.Username) })
	return out
}
