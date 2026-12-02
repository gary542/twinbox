package policy

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

const identityTokenPrefix = "tbx_id_"

// AgentIdentityClaims represents cryptographically authenticated agent & delegation metadata.
type AgentIdentityClaims struct {
	AgentID           string   `json:"agentId"`
	AgentRole         string   `json:"agentRole"`
	DelegatorID       string   `json:"delegatorId,omitempty"`
	DelegatorRole     string   `json:"delegatorRole,omitempty"`
	DelegationDepth   int      `json:"delegationDepth,omitempty"`
	WorkflowID        string   `json:"workflowId,omitempty"`
	AllowedDelegators []string `json:"allowedDelegators,omitempty"`
	Iss               string   `json:"iss,omitempty"`
	Aud               string   `json:"aud,omitempty"`
	Jti               string   `json:"jti,omitempty"`
	Exp               int64    `json:"exp,omitempty"`
	Iat               int64    `json:"iat,omitempty"`
}

// VerifyIdentityOptions configures lifecycle, key rotation, issuer/audience, revocation, and replay controls (TB-14).
type VerifyIdentityOptions struct {
	NowUnix             int64
	RequireExpiry       bool
	MaxTTLSeconds       int64
	MaxClockSkewSeconds int64
	ExpectedIssuer      string
	ExpectedAudience    string
	SecretRing          []string
	IsRevoked           func(jti string) bool
	TryConsumeJti       func(jti string, expiresAtMs int64) bool
}

// VerifyIdentityResult reports signed identity verification status.
type VerifyIdentityResult struct {
	Valid  bool
	Claims *AgentIdentityClaims
	Reason string
}

func hmacSHA256(secret, data string) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(data))
	return mac.Sum(nil)
}

// SignAgentIdentityToken produces an HMAC-SHA256 signed token interoperable with the TS edition.
func SignAgentIdentityToken(claims AgentIdentityClaims, secret string) (string, error) {
	if len(secret) < 16 {
		return "", fmt.Errorf("identity signing secret must be at least 16 characters")
	}
	if claims.Iat == 0 {
		claims.Iat = time.Now().Unix()
	}
	if strings.TrimSpace(claims.Jti) == "" {
		b := make([]byte, 10)
		_, _ = rand.Read(b)
		claims.Jti = "jti_" + hex.EncodeToString(b)
	}
	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadBytes)
	sigB64 := base64.RawURLEncoding.EncodeToString(hmacSHA256(secret, payloadB64))
	return identityTokenPrefix + payloadB64 + "." + sigB64, nil
}

// VerifyAgentIdentityToken validates an HMAC-SHA256 signed X-TwinBox-Identity-Token in constant time.
func VerifyAgentIdentityToken(token, secret string, nowUnix ...int64) VerifyIdentityResult {
	var now int64
	if len(nowUnix) > 0 {
		now = nowUnix[0]
	}
	return VerifyAgentIdentityTokenWithOptions(token, secret, VerifyIdentityOptions{NowUnix: now})
}

// VerifyAgentIdentityTokenWithOptions validates strict typed iat/exp/jti/iss/aud, key-ring rotation, revocation & replay (TB-14).
func VerifyAgentIdentityTokenWithOptions(token, primarySecret string, opts VerifyIdentityOptions) VerifyIdentityResult {
	ring := make([]string, 0, len(opts.SecretRing)+1)
	if s := strings.TrimSpace(primarySecret); len(s) >= 16 {
		ring = append(ring, s)
	}
	for _, s := range opts.SecretRing {
		if t := strings.TrimSpace(s); len(t) >= 16 {
			ring = append(ring, t)
		}
	}
	if len(ring) == 0 {
		return VerifyIdentityResult{Valid: false, Reason: "Identity verification secret is not configured or too short (<16 chars)"}
	}

	raw := strings.TrimSpace(token)
	if len(raw) > 7 && strings.EqualFold(raw[:7], "bearer ") {
		raw = strings.TrimSpace(raw[7:])
	}
	if !strings.HasPrefix(raw, identityTokenPrefix) {
		return VerifyIdentityResult{Valid: false, Reason: "Missing or malformed X-TwinBox-Identity-Token"}
	}
	body := strings.TrimPrefix(raw, identityTokenPrefix)
	dot := strings.IndexByte(body, '.')
	if dot <= 0 || dot == len(body)-1 {
		return VerifyIdentityResult{Valid: false, Reason: "Malformed signed identity token structure"}
	}
	payloadB64 := body[:dot]
	sigB64 := body[dot+1:]

	providedSig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil {
		return VerifyIdentityResult{Valid: false, Reason: "Invalid identity token signature encoding"}
	}

	matchedKey := false
	for _, key := range ring {
		expectedSig := hmacSHA256(key, payloadB64)
		if hmac.Equal(providedSig, expectedSig) {
			matchedKey = true
			break
		}
	}
	if !matchedKey {
		return VerifyIdentityResult{Valid: false, Reason: "Agent identity token HMAC signature verification failed"}
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return VerifyIdentityResult{Valid: false, Reason: "Invalid identity token payload encoding"}
	}
	var claims AgentIdentityClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return VerifyIdentityResult{Valid: false, Reason: "Invalid agent identity token JSON payload"}
	}
	if strings.TrimSpace(claims.AgentID) == "" {
		return VerifyIdentityResult{Valid: false, Reason: "Agent identity token missing required agentId"}
	}
	if strings.TrimSpace(claims.AgentRole) == "" {
		return VerifyIdentityResult{Valid: false, Reason: "Agent identity token missing required agentRole"}
	}

	now := opts.NowUnix
	if now <= 0 {
		now = time.Now().Unix()
	}
	maxTTL := opts.MaxTTLSeconds
	if maxTTL <= 0 {
		maxTTL = 3600
	}
	maxSkew := opts.MaxClockSkewSeconds
	if maxSkew <= 0 {
		maxSkew = 60
	}

	// TB-14: Strict typed iat — NEVER substitute missing iat with current time!
	if opts.RequireExpiry && claims.Iat <= 0 {
		return VerifyIdentityResult{Valid: false, Reason: "Agent identity token missing mandatory typed integer iat claim"}
	}
	if claims.Iat > 0 && claims.Iat > now+maxSkew {
		return VerifyIdentityResult{Valid: false, Reason: fmt.Sprintf("Agent identity token iat (%d) exceeds clock skew (+%ds)", claims.Iat, maxSkew)}
	}
	if opts.RequireExpiry && claims.Exp <= 0 {
		return VerifyIdentityResult{Valid: false, Reason: "Agent identity token missing mandatory typed integer exp claim"}
	}
	if claims.Exp > 0 {
		if claims.Exp <= now {
			return VerifyIdentityResult{Valid: false, Reason: fmt.Sprintf("Agent identity token expired at epoch %d", claims.Exp)}
		}
		if opts.RequireExpiry && claims.Iat > 0 {
			ttl := claims.Exp - claims.Iat
			if ttl <= 0 || ttl > maxTTL {
				return VerifyIdentityResult{Valid: false, Reason: fmt.Sprintf("Agent identity token lifetime (%ds) exceeds maximum allowed TTL (%ds)", ttl, maxTTL)}
			}
		}
	}

	// TB-14: Mandatory iss, aud, jti in strict lifecycle
	if opts.RequireExpiry {
		if strings.TrimSpace(claims.Iss) == "" {
			return VerifyIdentityResult{Valid: false, Reason: "Agent identity token missing mandatory iss claim"}
		}
		if strings.TrimSpace(claims.Aud) == "" {
			return VerifyIdentityResult{Valid: false, Reason: "Agent identity token missing mandatory aud claim"}
		}
		if strings.TrimSpace(claims.Jti) == "" {
			return VerifyIdentityResult{Valid: false, Reason: "Agent identity token missing mandatory jti claim"}
		}
	}
	if opts.ExpectedIssuer != "" && claims.Iss != opts.ExpectedIssuer {
		return VerifyIdentityResult{Valid: false, Reason: fmt.Sprintf("Agent identity token issuer %q does not match expected %q", claims.Iss, opts.ExpectedIssuer)}
	}
	if opts.ExpectedAudience != "" && claims.Aud != opts.ExpectedAudience {
		return VerifyIdentityResult{Valid: false, Reason: fmt.Sprintf("Agent identity token audience %q does not match expected %q", claims.Aud, opts.ExpectedAudience)}
	}

	if opts.IsRevoked != nil && claims.Jti != "" && opts.IsRevoked(claims.Jti) {
		return VerifyIdentityResult{Valid: false, Reason: fmt.Sprintf("Agent identity token %q has been revoked", claims.Jti)}
	}

	if claims.DelegatorRole != "" && len(claims.AllowedDelegators) > 0 {
		allowed := false
		for _, r := range claims.AllowedDelegators {
			if r == claims.DelegatorRole {
				allowed = true
				break
			}
		}
		if !allowed {
			return VerifyIdentityResult{
				Valid:  false,
				Reason: fmt.Sprintf("Unauthorized delegator role %q for agent %q", claims.DelegatorRole, claims.AgentID),
			}
		}
	}

	// TB-14: Single-use JTI replay protection across instances
	if opts.TryConsumeJti != nil {
		if strings.TrimSpace(claims.Jti) == "" {
			return VerifyIdentityResult{Valid: false, Reason: "Agent identity token missing jti required for replay protection"}
		}
		expMs := (now + maxTTL) * 1000
		if claims.Exp > 0 {
			expMs = claims.Exp * 1000
		}
		if !opts.TryConsumeJti(claims.Jti, expMs) {
			return VerifyIdentityResult{Valid: false, Reason: fmt.Sprintf("Agent identity token %q replay detected (already consumed)", claims.Jti)}
		}
	}

	return VerifyIdentityResult{Valid: true, Claims: &claims}
}
