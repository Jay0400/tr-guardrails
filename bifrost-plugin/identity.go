package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Claims is the signed session identity issued by the AI Gateway (ai-gateway/app/identity.py).
// The agent never chooses who it is: every decision below is taken against these claims.
type Claims struct {
	Issuer    string  `json:"iss"`
	Subject   string  `json:"sub"`
	MemberID  *string `json:"member_id"`
	Role      string  `json:"role"`
	AgentID   string  `json:"agent_id"`
	UseCase   string  `json:"use_case"`
	SessionID string  `json:"sid"`
	IssuedAt  int64   `json:"iat"`
	ExpiresAt int64   `json:"exp"`
}

func (c *Claims) Member() string {
	if c == nil || c.MemberID == nil {
		return ""
	}
	return *c.MemberID
}

func (c *Claims) expiry() time.Time { return time.Unix(c.ExpiresAt, 0) }

const clockSkew = 60 * time.Second

var errNoIdentity = errors.New("no session identity presented")

// verifyToken checks an HS256 JWT exactly as the gateway issues it: header alg, constant-time
// signature, issuer, required claims, and the validity window.
func verifyToken(token string, key []byte, issuer string, now time.Time) (*Claims, error) {
	token = strings.TrimSpace(token)
	if len(token) > 7 && strings.EqualFold(token[:7], "bearer ") {
		token = strings.TrimSpace(token[7:])
	}
	if token == "" {
		return nil, errNoIdentity
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("identity token is malformed")
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("identity token header is not base64url")
	}
	var header struct {
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return nil, errors.New("identity token header is not JSON")
	}
	if header.Alg != "HS256" {
		return nil, fmt.Errorf("identity token algorithm %q is not accepted", header.Alg)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("identity token signature is not base64url")
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(parts[0] + "." + parts[1]))
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return nil, errors.New("identity token signature is invalid")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("identity token payload is not base64url")
	}
	var c Claims
	if err := json.Unmarshal(payload, &c); err != nil {
		return nil, errors.New("identity token payload is not valid claims JSON")
	}
	if c.Issuer != issuer {
		return nil, fmt.Errorf("identity token issuer %q is not trusted", c.Issuer)
	}
	if c.Subject == "" || c.SessionID == "" || c.Role == "" || c.AgentID == "" || c.ExpiresAt == 0 || c.IssuedAt == 0 {
		return nil, errors.New("identity token is missing required claims")
	}
	if now.After(c.expiry()) {
		return nil, errors.New("identity token has expired")
	}
	if time.Unix(c.IssuedAt, 0).After(now.Add(clockSkew)) {
		return nil, errors.New("identity token is not yet valid")
	}
	return &c, nil
}

// headerValue looks a header up case-insensitively.
func headerValue(headers map[string]string, name string) string {
	if v, ok := headers[name]; ok {
		return v
	}
	for k, v := range headers {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return ""
}
