package handlers

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ahmed-wassim/wassimo-gateway/internal/jwt"
)

func testVerifierConfig() jwt.VerifierConfig {
	return jwt.VerifierConfig{
		Issuer:   "wassimo-identity",
		Audience: []string{"wassimo-api"},
		Kid:      "test-key",
		Leeway:   30 * time.Second,
	}
}

func signToken(t *testing.T, priv ed25519.PrivateKey, claims jwt.Claims) string {
	t.Helper()
	header, err := json.Marshal(map[string]string{"alg": "EdDSA", "kid": "test-key"})
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	// Identity issues `aud` alongside the typed claims, so the test token must
	// carry it or the verifier rejects the token before the headers matter.
	payload, err := json.Marshal(struct {
		jwt.Claims
		Aud string `json:"aud"`
	}{Claims: claims, Aud: "wassimo-api"})
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	sig := ed25519.Sign(priv, []byte(input))
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func validClaims() jwt.Claims {
	now := time.Now()
	return jwt.Claims{
		Sub:         "5",
		Sid:         "session-1",
		Jti:         "token-1",
		Iat:         now.Unix(),
		Nbf:         now.Unix(),
		Exp:         now.Add(time.Minute).Unix(),
		Iss:         "wassimo-identity",
		Roles:       []string{"restaurant"},
		Permissions: []string{"orders.read_all", "orders.accept"},
	}
}

func TestRequireAuthRewritesClientHeaders(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	claims := validClaims()
	claims.RestaurantID = 42
	token := signToken(t, priv, claims)

	var got http.Header
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		w.WriteHeader(http.StatusNoContent)
	})

	req := httptest.NewRequest(http.MethodPost, "/restaurant/orders/9/accept", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	// A client must not be able to choose its own identity or scope.
	req.Header.Set("X-User-Id", "999")
	req.Header.Set("X-Restaurant-Id", "999")

	rec := httptest.NewRecorder()
	RequireAuth(pub, testVerifierConfig())(next).ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusNoContent)
	}
	if got.Get("X-User-Id") != "5" {
		t.Errorf("X-User-Id = %q, want %q", got.Get("X-User-Id"), "5")
	}
	if got.Get("X-Restaurant-Id") != "42" {
		t.Errorf("X-Restaurant-Id = %q, want %q", got.Get("X-Restaurant-Id"), "42")
	}
	if got.Get("X-User-Permissions") != "orders.read_all,orders.accept" {
		t.Errorf("X-User-Permissions = %q", got.Get("X-User-Permissions"))
	}
}

func TestRequireAuthDropsUnverifiedRestaurantScope(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	token := signToken(t, priv, validClaims()) // no restaurant_id claim

	var got http.Header
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
	})

	req := httptest.NewRequest(http.MethodGet, "/restaurant/orders", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-Restaurant-Id", "7") // forged

	rec := httptest.NewRecorder()
	RequireAuth(pub, testVerifierConfig())(next).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if v := got.Get("X-Restaurant-Id"); v != "" {
		t.Errorf("X-Restaurant-Id = %q, want it deleted", v)
	}
}

func TestRequireAuthRejectsBadTokenWithoutCallingNext(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
	})

	req := httptest.NewRequest(http.MethodGet, "/restaurant/orders", nil)
	req.Header.Set("Authorization", "Bearer not-a-token")
	req.Header.Set("X-Restaurant-Id", "7")

	rec := httptest.NewRecorder()
	RequireAuth(pub, testVerifierConfig())(next).ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	if called {
		t.Error("next handler called for an unauthenticated request")
	}
}
