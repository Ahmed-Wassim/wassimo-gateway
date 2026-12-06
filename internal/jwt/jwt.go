package jwt

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

func LoadPublicKey(encoded string) (ed25519.PublicKey, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return nil, fmt.Errorf("decode public key: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid Ed25519 public key length: got %d bytes, want %d", len(raw), ed25519.PublicKeySize)
	}

	return ed25519.PublicKey(raw), nil
}

func Bearer(token string) (string, error) {
	if !strings.HasPrefix(token, "Bearer ") {
		return "", fmt.Errorf("invalid bearer token")
	}
	return strings.TrimPrefix(token, "Bearer "), nil
}

func Split(token string) (headerB64, payloadB64, signingInput string, signature []byte, err error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", "", "", nil, fmt.Errorf("invalid token format")
	}

	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", "", "", nil, fmt.Errorf("decode signature: %w", err)
	}

	return parts[0], parts[1], parts[0] + "." + parts[1], sig, nil
}

func CheckHeader(headerB64, wantKid string) error {
	raw, err := base64.RawURLEncoding.DecodeString(headerB64)
	if err != nil {
		return fmt.Errorf("decode header: %w", err)
	}
	var h struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(raw, &h); err != nil {
		return fmt.Errorf("parse header: %w", err)
	}
	if h.Alg != "EdDSA" {
		return fmt.Errorf("unexpected alg %q", h.Alg)
	}
	if h.Kid == "" || (wantKid != "" && h.Kid != wantKid) {
		return fmt.Errorf("unexpected kid %q", h.Kid)
	}
	return nil
}

func VerifySignature(pub ed25519.PublicKey, signingInput string, signature []byte) error {
	if !ed25519.Verify(pub, []byte(signingInput), signature) {
		return fmt.Errorf("bad signature")
	}
	return nil
}

type Claims struct {
	Sub          string   `json:"sub"`
	Sid          string   `json:"sid"`
	Jti          string   `json:"jti"`
	Iat          int64    `json:"iat"`
	Nbf          int64    `json:"nbf"`
	Device       string   `json:"device"`
	Roles        []string `json:"roles"`
	Permissions  []string `json:"permissions"`
	RestaurantID int64    `json:"restaurant_id"`
	Exp          int64    `json:"exp"`
	Iss          string   `json:"iss"`
}

func DecodeClaims(payloadB64 string, cfg VerifierConfig) (Claims, error) {
	var c Claims
	raw, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return c, fmt.Errorf("decode payload: %w", err)
	}
	var wire struct {
		Sub          string   `json:"sub"`
		Sid          string   `json:"sid"`
		Jti          string   `json:"jti"`
		Iat          float64  `json:"iat"`
		Nbf          float64  `json:"nbf"`
		Exp          float64  `json:"exp"`
		Device       string   `json:"device"`
		Roles        []string `json:"roles"`
		Permissions  []string `json:"permissions"`
		RestaurantID int64    `json:"restaurant_id"`
		Iss          string   `json:"iss"`
		Aud          any      `json:"aud"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return c, fmt.Errorf("parse payload: %w", err)
	}
	if wire.Sub == "" || !isPositiveUserID(wire.Sub) || wire.Sid == "" || wire.Jti == "" || wire.Iat <= 0 || wire.Nbf <= 0 || wire.Exp <= 0 {
		return c, fmt.Errorf("missing or invalid required claims")
	}
	now := time.Now()
	validAt := now.Add(cfg.Leeway).Unix()
	if validAt < int64(wire.Iat) || validAt < int64(wire.Nbf) {
		return c, fmt.Errorf("token is not yet valid")
	}
	if now.Add(-cfg.Leeway).Unix() >= int64(wire.Exp) {
		return c, fmt.Errorf("token expired")
	}
	if wire.Iss != cfg.Issuer {
		return c, fmt.Errorf("wrong issuer")
	}
	audOK := false
	switch a := wire.Aud.(type) {
	case string:
		audOK = slices.Contains(cfg.Audience, a)
	case []any:
		for _, v := range a {
			if s, ok := v.(string); ok && slices.Contains(cfg.Audience, s) {
				audOK = true
				break
			}
		}
	}
	if !audOK {
		return c, fmt.Errorf("wrong audience")
	}
	c.Sub = wire.Sub
	c.Sid = wire.Sid
	c.Jti = wire.Jti
	c.Iat = int64(wire.Iat)
	c.Nbf = int64(wire.Nbf)
	c.Device = wire.Device
	c.Roles = wire.Roles
	c.Permissions = wire.Permissions
	c.RestaurantID = wire.RestaurantID
	c.Exp = int64(wire.Exp)
	c.Iss = wire.Iss
	return c, nil
}

type VerifierConfig struct {
	Issuer   string
	Audience []string
	Kid      string
	Leeway   time.Duration
}

func isPositiveUserID(subject string) bool {
	if subject == "" {
		return false
	}
	for _, character := range subject {
		if character < '0' || character > '9' {
			return false
		}
	}
	userID, err := strconv.ParseInt(subject, 10, 64)
	return err == nil && userID > 0
}

func VerifyToken(pub ed25519.PublicKey, cfg VerifierConfig, token string) (Claims, error) {
	var c Claims
	h64, p64, input, sig, err := Split(token)
	if err != nil {
		return c, err
	}
	if err := CheckHeader(h64, cfg.Kid); err != nil {
		return c, err
	}
	if err := VerifySignature(pub, input, sig); err != nil {
		return c, err
	}
	return DecodeClaims(p64, cfg)
}
