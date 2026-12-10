package pkce

import (
	"strings"
	"testing"
)

// RFC 7636 Appendix B.
const (
	rfcVerifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	rfcChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
)

func TestRFC7636AppendixB(t *testing.T) {
	if got := Challenge(rfcVerifier); got != rfcChallenge {
		t.Fatalf("challenge %s, want %s", got, rfcChallenge)
	}
	if !Verify(rfcVerifier, rfcChallenge) {
		t.Fatal("RFC pair does not verify")
	}
}

func TestRejects(t *testing.T) {
	cases := map[string][2]string{
		"wrong verifier":             {strings.Replace(rfcVerifier, "d", "e", 1), rfcChallenge},
		"plain (challenge=verifier)": {rfcVerifier, rfcVerifier},
		"short verifier":             {rfcVerifier[:42], Challenge(rfcVerifier[:42])},
		"long verifier":              {strings.Repeat("a", 129), Challenge(strings.Repeat("a", 129))},
		"bad char in verifier":       {rfcVerifier[:42] + "+", Challenge(rfcVerifier[:42] + "+")},
		"padded challenge":           {rfcVerifier, rfcChallenge + "="},
		"std alphabet":               {rfcVerifier, strings.ReplaceAll(rfcChallenge, "-", "+")},
		"empty":                      {"", ""},
	}
	for name, c := range cases {
		if Verify(c[0], c[1]) {
			t.Errorf("%s verified", name)
		}
	}
	if !ValidVerifier(strings.Repeat("~", 128)) || !ValidVerifier(strings.Repeat("A", 43)) {
		t.Error("boundary verifiers rejected")
	}
}

// Verify accepts exactly the pairs where the challenge is S256 of a valid
// verifier.
func FuzzPKCEVerify(f *testing.F) {
	f.Add(rfcVerifier, rfcChallenge)
	f.Add(rfcVerifier, rfcVerifier)
	f.Fuzz(func(t *testing.T, v, c string) {
		got := Verify(v, c)
		want := ValidVerifier(v) && c == Challenge(v)
		if got != want {
			t.Fatalf("Verify(%q,%q)=%v want %v", v, c, got, want)
		}
		if ValidChallenge(c) && len(c) != ChallengeLen {
			t.Fatal("bad challenge accepted")
		}
	})
}
