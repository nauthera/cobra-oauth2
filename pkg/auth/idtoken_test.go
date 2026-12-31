package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/nauthera/cobra-oauth2/internal/mldsakey"
)

func TestVerifyIDToken(t *testing.T) {
	t.Parallel()
	as := newFakeAS(t)
	env := newTestEnv(t, as)
	now := env.clock.Now()
	ctx := context.Background()

	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	with := func(mut func(c map[string]any)) string {
		c := as.validClaims(now)
		mut(c)
		return as.idToken(c)
	}
	noneToken := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"`+as.URL+`","sub":"u","aud":"`+testClientID+`","exp":9999999999}`)) + "."

	cases := []struct {
		name  string
		raw   string
		nonce string
		ok    bool
	}{
		{"valid", with(func(map[string]any) {}), "", true},
		{"valid with nonce", with(func(c map[string]any) { c["nonce"] = "n-1" }), "n-1", true},
		{"aud array with azp", with(func(c map[string]any) { c["aud"] = []string{testClientID, "api"}; c["azp"] = testClientID }), "", true},
		{"within leeway", with(func(c map[string]any) { c["exp"] = now.Add(-30 * time.Second).Unix() }), "", true},
		{"wrong issuer", with(func(c map[string]any) { c["iss"] = "https://evil.example" }), "", false},
		{"wrong audience", with(func(c map[string]any) { c["aud"] = "someone-else" }), "", false},
		{"several audiences without azp", with(func(c map[string]any) { c["aud"] = []string{testClientID, "api"} }), "", false},
		{"azp is another client", with(func(c map[string]any) { c["azp"] = "other" }), "", false},
		{"expired", with(func(c map[string]any) { c["exp"] = now.Add(-2 * time.Hour).Unix() }), "", false},
		{"no exp", with(func(c map[string]any) { delete(c, "exp") }), "", false},
		{"no iat", with(func(c map[string]any) { delete(c, "iat") }), "", false},
		{"iat within leeway", with(func(c map[string]any) { c["iat"] = now.Add(30 * time.Second).Unix() }), "", true},
		{"issued in the future", with(func(c map[string]any) { c["iat"] = now.Add(time.Hour).Unix() }), "", false},
		{"nonce mismatch", with(func(c map[string]any) { c["nonce"] = "other" }), "n-1", false},
		{"nonce missing", with(func(map[string]any) {}), "n-1", false},
		{"no sub", with(func(c map[string]any) { delete(c, "sub") }), "", false},
		{"alg none", noneToken, "", false},
		{"HS256 with a guessable key", signJWT(t, jose.HS256, []byte("client-secret-used-as-hmac-key!!"), as.validClaims(now)), "", false},
		{"signed by an unknown key", signJWT(t, jose.ES256, jose.JSONWebKey{Key: otherKey, KeyID: "k1"}, as.validClaims(now)), "", false},
		{"unknown kid", signJWT(t, jose.ES256, jose.JSONWebKey{Key: as.key, KeyID: "rotated"}, as.validClaims(now)), "", false},
		{"not a JWT", "abc.def", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims, err := env.client.VerifyIDToken(ctx, tc.raw, tc.nonce)
			if tc.ok {
				if err != nil {
					t.Fatalf("VerifyIDToken: %v", err)
				}
				if claims.Subject != "user-1" || claims.Email != "user@example.com" {
					t.Fatalf("claims: %+v", claims)
				}
				return
			}
			if !errors.Is(err, ErrInvalidIDToken) {
				t.Fatalf("err = %v, want ErrInvalidIDToken", err)
			}
		})
	}
	if n := len(as.requestsTo("/jwks")); n != 1 {
		t.Fatalf("JWKS fetched %d times; it must be cached (and refetches rate-limited)", n)
	}
}

func TestVerifyIDTokenAlgorithmFromMetadata(t *testing.T) {
	t.Parallel()
	as := newFakeAS(t)
	as.setMetadata("id_token_signing_alg_values_supported", []string{"RS256"})
	env := newTestEnv(t, as)
	// The server says RS256 only, so an ES256 token is refused even though
	// the key would verify it.
	if _, err := env.client.VerifyIDToken(context.Background(), as.idToken(as.validClaims(env.clock.Now())), ""); !errors.Is(err, ErrInvalidIDToken) {
		t.Fatalf("err = %v", err)
	}
	as2 := newFakeAS(t)
	as2.setMetadata("id_token_signing_alg_values_supported", []string{"HS256", "none"})
	env2 := newTestEnv(t, as2)
	if _, err := env2.client.VerifyIDToken(context.Background(), as2.idToken(as2.validClaims(env2.clock.Now())), ""); !errors.Is(err, ErrInvalidIDToken) {
		t.Fatalf("err = %v", err)
	}
}

func TestIDTokenIssuerExceptions(t *testing.T) {
	t.Parallel()
	md := &Metadata{Issuer: "https://login.microsoftonline.com/{tenantid}/v2.0"}
	entra := &Client{cfg: config{tenantIssuer: true}}
	if !entra.idTokenIssuerOK(md, &rawClaims{Iss: "https://login.microsoftonline.com/abc/v2.0", Tid: "abc"}) {
		t.Fatal("Entra tid substitution refused")
	}
	if entra.idTokenIssuerOK(md, &rawClaims{Iss: "https://login.microsoftonline.com/abc/v2.0", Tid: "xyz"}) {
		t.Fatal("iss accepted with a different tid")
	}
	if (&Client{}).idTokenIssuerOK(md, &rawClaims{Iss: "https://login.microsoftonline.com/abc/v2.0", Tid: "abc"}) {
		t.Fatal("tid substitution without the Entra preset")
	}
	google := &Client{cfg: config{issuerAliases: []string{"accounts.google.com"}}}
	if !google.idTokenIssuerOK(&Metadata{Issuer: "https://accounts.google.com"}, &rawClaims{Iss: "accounts.google.com"}) {
		t.Fatal("Google's legacy issuer refused")
	}
}

func TestCheckAuthTime(t *testing.T) {
	t.Parallel()
	now := time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)
	const (
		maxAge = 5 * time.Minute
		skew   = time.Minute
	)
	ago := func(d time.Duration) map[string]any { return map[string]any{"auth_time": float64(now.Add(-d).Unix())} }
	fractional := func(d time.Duration) map[string]any {
		return map[string]any{"auth_time": float64(now.Add(-d).UnixNano()) / float64(time.Second)}
	}
	cases := []struct {
		name   string
		claims map[string]any
		maxAge time.Duration
		ok     bool
	}{
		{"just authenticated", ago(0), maxAge, true},
		{"inside max_age", ago(maxAge - time.Second), maxAge, true},
		{"at max_age", ago(maxAge), maxAge, true},
		{"inside max_age plus skew", ago(maxAge + skew - time.Second), maxAge, true},
		{"at max_age plus skew", ago(maxAge + skew), maxAge, true},
		{"past max_age plus skew", ago(maxAge + skew + time.Second), maxAge, false},
		{"fractional second still inside max_age plus skew", fractional(maxAge + skew - 250*time.Millisecond), maxAge, true},
		{"fractional second past max_age plus skew", fractional(maxAge + skew + 250*time.Millisecond), maxAge, false},
		{"long ago", ago(24 * time.Hour), maxAge, false},
		{"inside skew in the future", ago(-skew), maxAge, true},
		{"past skew in the future", ago(-skew - time.Second), maxAge, false},
		{"largest max_age, just authenticated", ago(0), 4294967295 * time.Second, true},
		{"missing", map[string]any{"sub": "u"}, maxAge, false},
		{"null", map[string]any{"auth_time": nil}, maxAge, false},
		{"a string", map[string]any{"auth_time": "1893499200"}, maxAge, false},
		{"negative", map[string]any{"auth_time": float64(-1)}, maxAge, false},
		{"max_age 0, now", ago(0), 0, true},
		{"max_age 0, inside skew", ago(skew), 0, true},
		{"max_age 0, past skew", ago(skew + time.Second), 0, false},
		{"max_age 0, missing", map[string]any{}, 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := checkAuthTime(tc.claims, tc.maxAge, skew, now)
			if tc.ok && err != nil {
				t.Fatalf("checkAuthTime: %v", err)
			}
			if !tc.ok && !errors.Is(err, ErrInvalidIDToken) {
				t.Fatalf("checkAuthTime: err = %v, want ErrInvalidIDToken", err)
			}
		})
	}
	t.Run("a huge skew does not overflow", func(t *testing.T) {
		t.Parallel()
		if err := checkAuthTime(ago(time.Hour), 4294967295*time.Second, math.MaxInt64, now); err != nil {
			t.Fatalf("checkAuthTime: %v", err)
		}
	})
}

func TestParseMaxAge(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		values []string
		want   time.Duration
		set    bool
		ok     bool
	}{
		{"none", nil, 0, false, true},
		{"seconds", []string{"300"}, 5 * time.Minute, true, true},
		{"zero", []string{"0"}, 0, true, true},
		{"the strictest of several", []string{"600", "30", "300"}, 30 * time.Second, true, true},
		{"largest accepted", []string{"4294967295"}, 4294967295 * time.Second, true, true},
		{"too large", []string{"4294967296"}, 0, false, false},
		{"negative", []string{"-1"}, 0, false, false},
		{"fraction", []string{"1.5"}, 0, false, false},
		{"empty", []string{""}, 0, false, false},
		{"text", []string{"soon"}, 0, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, set, err := parseMaxAge(tc.values)
			if (err == nil) != tc.ok {
				t.Fatalf("parseMaxAge(%q): err = %v, want ok = %v", tc.values, err, tc.ok)
			}
			if got != tc.want || set != tc.set {
				t.Fatalf("parseMaxAge(%q) = %v, %v; want %v, %v", tc.values, got, set, tc.want, tc.set)
			}
		})
	}
}

func TestVerifyIDTokenRSAKeySize(t *testing.T) {
	for _, tc := range []struct {
		bits int
		ok   bool
	}{{1024, false}, {2048, true}} {
		t.Run(strconv.Itoa(tc.bits), func(t *testing.T) {
			key, err := rsa.GenerateKey(rand.Reader, tc.bits)
			if err != nil {
				t.Fatal(err)
			}
			as := newFakeAS(t)
			as.setMetadata("id_token_signing_alg_values_supported", []string{"RS256"})
			as.setJWKS(jose.JSONWebKey{Key: &key.PublicKey, KeyID: "r1", Algorithm: "RS256", Use: "sig"})
			env := newTestEnv(t, as)
			raw := signJWT(t, jose.RS256, jose.JSONWebKey{Key: key, KeyID: "r1"}, as.validClaims(env.clock.Now()))
			_, err = env.client.VerifyIDToken(context.Background(), raw, "")
			if tc.ok {
				if err != nil {
					t.Fatalf("VerifyIDToken: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrInvalidIDToken) {
				t.Fatalf("err = %v, want ErrInvalidIDToken", err)
			}
			if !strings.Contains(err.Error(), "1024 bits") || strings.Contains(err.Error(), key.N.String()[:12]) {
				t.Fatalf("err = %v, want the key size and not the key", err)
			}
		})
	}
}

// RFC 9964: the AKP key's alg names the parameter set, and a token must be
// signed with exactly that one.
func TestVerifyIDTokenMLDSA(t *testing.T) {
	t.Parallel()
	algs := mldsakey.Algorithms()
	if len(algs) == 0 {
		t.Skip("ML-DSA needs Go 1.27 or later")
	}
	for i, alg := range algs {
		t.Run(string(alg), func(t *testing.T) {
			t.Parallel()
			key, err := mldsakey.Generate(alg)
			if err != nil {
				t.Fatal(err)
			}
			sameAlg, err := mldsakey.Generate(alg)
			if err != nil {
				t.Fatal(err)
			}
			otherAlg := algs[(i+1)%len(algs)]
			otherKey, err := mldsakey.Generate(otherAlg)
			if err != nil {
				t.Fatal(err)
			}
			as := newFakeAS(t)
			as.setMetadata("id_token_signing_alg_values_supported", []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"})
			as.setJWKS(jose.JSONWebKey{Key: key.Public(), KeyID: "pq", Algorithm: string(alg), Use: "sig"})
			env := newTestEnv(t, as)
			claims := as.validClaims(env.clock.Now())
			valid := signJWT(t, alg, jose.JSONWebKey{Key: key, KeyID: "pq"}, claims)
			dot := strings.LastIndexByte(valid, '.')
			head, sig := valid[:dot], valid[dot+1:]
			flipped := "A"
			if sig[0] == 'A' {
				flipped = "B"
			}
			for _, tc := range []struct {
				name, raw string
				ok        bool
			}{
				{"valid", valid, true},
				{"tampered signature", head + "." + flipped + sig[1:], false},
				{"another key", signJWT(t, alg, jose.JSONWebKey{Key: sameAlg, KeyID: "pq"}, claims), false},
				{"another parameter set", signJWT(t, otherAlg, jose.JSONWebKey{Key: otherKey, KeyID: "pq"}, claims), false},
			} {
				got, err := env.client.VerifyIDToken(t.Context(), tc.raw, "")
				if tc.ok {
					if err != nil || got.Subject != "user-1" {
						t.Errorf("%s: claims %+v, err = %v", tc.name, got, err)
					}
					continue
				}
				if !errors.Is(err, ErrInvalidIDToken) {
					t.Errorf("%s: err = %v, want ErrInvalidIDToken", tc.name, err)
				}
			}
		})
	}
}

// A build without ML-DSA refuses such a token by its algorithm, before it
// looks for a key.
func TestVerifyIDTokenWithoutMLDSASupport(t *testing.T) {
	t.Parallel()
	if len(mldsakey.Algorithms()) > 0 {
		t.Skip("this build supports ML-DSA")
	}
	enc := base64.RawURLEncoding.EncodeToString
	raw := enc([]byte(`{"alg":"ML-DSA-65","kid":"pq"}`)) + "." + enc([]byte(`{"sub":"u"}`)) + "." + enc([]byte("signature"))
	for _, advertised := range [][]string{{"ML-DSA-65"}, {"ML-DSA-65", "ES256"}} {
		as := newFakeAS(t)
		as.setMetadata("id_token_signing_alg_values_supported", advertised)
		env := newTestEnv(t, as)
		_, err := env.client.VerifyIDToken(t.Context(), raw, "")
		if !errors.Is(err, ErrInvalidIDToken) || !strings.Contains(err.Error(), "ML-DSA-65") {
			t.Errorf("advertised %v: err = %v, want ErrInvalidIDToken naming ML-DSA-65", advertised, err)
		}
		if n := len(as.requestsTo("/jwks")); n != 0 {
			t.Errorf("advertised %v: %d JWKS requests, want none", advertised, n)
		}
	}
}

// RFC 7517 § 5: an AKP key the build cannot use does not spoil the set.
func TestVerifyIDTokenIgnoresUnusableAKPKeys(t *testing.T) {
	t.Parallel()
	as := newFakeAS(t)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	as.handle("/mixed-jwks", func(w http.ResponseWriter, _ *http.Request) {
		// The size of an ML-DSA-65 public key (FIPS 204 § 4, table 2).
		pub := base64.RawURLEncoding.EncodeToString(make([]byte, 1952))
		writeJSONResponse(w, http.StatusOK, map[string]any{"keys": []any{
			map[string]any{"kty": "AKP", "alg": "ML-DSA-65", "kid": "pq", "use": "sig", "pub": pub},
			map[string]any{"kty": "AKP", "kid": "no-alg", "pub": pub},
			jose.JSONWebKey{Key: &as.key.PublicKey, KeyID: "k1", Algorithm: "ES256", Use: "sig"},
			jose.JSONWebKey{Key: &rsaKey.PublicKey, KeyID: "r1", Algorithm: "RS256", Use: "sig"},
		}})
	})
	as.setMetadata("jwks_uri", as.URL+"/mixed-jwks")
	as.setMetadata("id_token_signing_alg_values_supported", []string{"ML-DSA-65", "ES256", "RS256"})
	env := newTestEnv(t, as)
	claims := as.validClaims(env.clock.Now())
	for name, raw := range map[string]string{
		"ES256": as.idToken(claims),
		"RS256": signJWT(t, jose.RS256, jose.JSONWebKey{Key: rsaKey, KeyID: "r1"}, claims),
	} {
		if _, err := env.client.VerifyIDToken(t.Context(), raw, ""); err != nil {
			t.Errorf("%s token: %v", name, err)
		}
	}
}
