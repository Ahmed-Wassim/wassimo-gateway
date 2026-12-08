package jwt

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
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

type tokenClaims struct {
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

func DecodeClaims(payloadB64 string, cfg VerifierConfig) (Claims, error) {
	wire, err := decodeClaimsPayload(payloadB64)
	if err != nil {
		return Claims{}, err
	}
	if err := wire.validate(cfg); err != nil {
		return Claims{}, err
	}
	return wire.toClaims(), nil
}

func decodeClaimsPayload(payloadB64 string) (tokenClaims, error) {
	var wire tokenClaims
	raw, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return wire, fmt.Errorf("decode payload: %w", err)
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return wire, fmt.Errorf("parse payload: %w", err)
	}
	return wire, nil
}

func (wire tokenClaims) validate(cfg VerifierConfig) error {
	if wire.Sub == "" || !isPositiveUserID(wire.Sub) || wire.Sid == "" || wire.Jti == "" || wire.Iat <= 0 || wire.Nbf <= 0 || wire.Exp <= 0 {
		return fmt.Errorf("missing or invalid required claims")
	}
	if wire.Device == "" || wire.Roles == nil || wire.Permissions == nil {
		return fmt.Errorf("missing or invalid required claims")
	}
	now := time.Now()
	validAt := now.Add(cfg.Leeway).Unix()
	if validAt < int64(wire.Iat) || validAt < int64(wire.Nbf) {
		return fmt.Errorf("token is not yet valid")
	}
	if now.Add(-cfg.Leeway).Unix() >= int64(wire.Exp) {
		return fmt.Errorf("token expired")
	}
	if wire.Iss != cfg.Issuer {
		return fmt.Errorf("wrong issuer")
	}
	if !wire.hasAudience(cfg.Audience) {
		return fmt.Errorf("wrong audience")
	}
	return nil
}

func (wire tokenClaims) hasAudience(expected string) bool {
	switch audience := wire.Aud.(type) {
	case string:
		return audience == expected
	case []any:
		for _, value := range audience {
			if candidate, ok := value.(string); ok && candidate == expected {
				return true
			}
		}
	}
	return false
}

func (wire tokenClaims) toClaims() Claims {
	return Claims{
		Sub:          wire.Sub,
		Sid:          wire.Sid,
		Jti:          wire.Jti,
		Iat:          int64(wire.Iat),
		Nbf:          int64(wire.Nbf),
		Device:       wire.Device,
		Roles:        wire.Roles,
		Permissions:  wire.Permissions,
		RestaurantID: wire.RestaurantID,
		Exp:          int64(wire.Exp),
		Iss:          wire.Iss,
	}
}

type VerifierConfig struct {
	Issuer   string
	Audience string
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
