package identity

import (
	"errors"
	"fmt"
	"testing"
)

func TestNewUserValidate(t *testing.T) {
	ok := NewUser{Username: "jane.doe", Email: "jane@example.test"}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []NewUser{
		{Username: "J", Email: "j@example.test"},
		{Username: "Jane", Email: "jane@example.test"},
		{Username: "jane doe", Email: "jane@example.test"},
		{Username: "jane", Email: "not-an-email"},
		{Username: "jane", Email: "Jane <jane@example.test>"},
	} {
		if CodeOf(bad.Validate()) != CodeInvalidArgument {
			t.Errorf("%+v: want invalid_argument", bad)
		}
	}
}

func TestLoginRequestValidate(t *testing.T) {
	base := LoginRequest{RedirectURI: "https://app.example.test/cb", State: "0123456789abcdef",
		CodeChallenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", CodeChallengeMethod: "S256"}
	got, err := base.Validate()
	if err != nil || got.Scope != "openid" {
		t.Fatalf("got %+v, %v", got, err)
	}
	cases := map[string]func(*LoginRequest){
		"http non-loopback": func(r *LoginRequest) { r.RedirectURI = "http://app.example.test/cb" },
		"fragment":          func(r *LoginRequest) { r.RedirectURI = "https://app.example.test/cb#x" },
		"relative":          func(r *LoginRequest) { r.RedirectURI = "/cb" },
		"short state":       func(r *LoginRequest) { r.State = "abc" },
		"plain method":      func(r *LoginRequest) { r.CodeChallengeMethod = "plain" },
		"bad challenge":     func(r *LoginRequest) { r.CodeChallenge = "too-short" },
		"no openid":         func(r *LoginRequest) { r.Scope = "profile email" },
	}
	for name, mut := range cases {
		r := base
		mut(&r)
		if _, err := r.Validate(); CodeOf(err) != CodeInvalidArgument {
			t.Errorf("%s: got %v, want invalid_argument", name, err)
		}
	}
	loop := base
	loop.RedirectURI = "http://127.0.0.1:5173/cb"
	if _, err := loop.Validate(); err != nil {
		t.Errorf("loopback http should be allowed: %v", err)
	}
}

func TestCodeOf(t *testing.T) {
	if CodeOf(nil) != "" || CodeOf(errors.New("x")) != CodeInternal {
		t.Fatal("nil or plain error mapped wrong")
	}
	wrapped := fmt.Errorf("ctx: %w", Errorf(CodeNotFound, "gone"))
	if CodeOf(wrapped) != CodeNotFound || HTTPStatus(CodeOf(wrapped)) != 404 {
		t.Fatal("wrapped error lost its code")
	}
}

func FuzzLoginRequestValidate(f *testing.F) {
	f.Add("https://app.example.test/cb", "0123456789abcdef", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "S256", "openid")
	f.Fuzz(func(t *testing.T, redirect, state, challenge, method, scope string) {
		r, err := LoginRequest{RedirectURI: redirect, State: state, CodeChallenge: challenge, CodeChallengeMethod: method, Scope: scope}.Validate()
		if err == nil && (r.CodeChallengeMethod != "S256" || len(r.CodeChallenge) != 43 || !hasScope(r.Scope, "openid")) {
			t.Fatalf("accepted an invalid request: %+v", r)
		}
	})
}
