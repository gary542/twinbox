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

// VerifyIdentityOptions configures lifecycle, issuer/audience, and revocation verification.
type VerifyIdentityOptions struct {
	NowUnix          int64
	RequireExpiry    bool
	MaxTTLSeconds    int64
	ExpectedIssuer   string
	ExpectedAudience string
	IsRevoked        func(jti string) bool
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

// VerifyAgentIdentityTokenWithOptions validates expiry, max TTL, issuer/audience, revocation, and delegation.
func VerifyAgentIdentityTokenWithOptions(token, secret string, opts VerifyIdentityOptions) VerifyIdentityResult {
	if len(secret) < 16 {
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
	expectedSig := hmacSHA256(secret, payloadB64)
	if !hmac.Equal(providedSig, expectedSig) {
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

	if claims.Iat > 0 && claims.Iat > now+60 {
		return VerifyIdentityResult{Valid: false, Reason: fmt.Sprintf("Agent identity token iat (%d) is in the future", claims.Iat)}
	}
	if opts.RequireExpiry && claims.Exp <= 0 {
		return VerifyIdentityResult{Valid: false, Reason: "Agent identity token missing mandatory finite exp claim"}
	}
	if claims.Exp > 0 {
		if claims.Exp <= now {
			return VerifyIdentityResult{Valid: false, Reason: fmt.Sprintf("Agent identity token expired at epoch %d", claims.Exp)}
		}
		if opts.RequireExpiry {
			iat := claims.Iat
			if iat <= 0 {
				iat = now
			}
			ttl := claims.Exp - iat
			if ttl <= 0 || ttl > maxTTL {
				return VerifyIdentityResult{Valid: false, Reason: fmt.Sprintf("Agent identity token lifetime (%ds) exceeds maximum allowed TTL (%ds)", ttl, maxTTL)}
			}
		}
	}

	if opts.ExpectedIssuer != "" && claims.Iss != opts.ExpectedIssuer {
		return VerifyIdentityResult{Valid: false, Reason: fmt.Sprintf("Agent identity token issuer %q does not match expected %q", claims.Iss, opts.ExpectedIssuer)}
	}
	if opts.ExpectedAudience != "" && claims.Aud != opts.ExpectedAudience {
		return VerifyIdentityResult{Valid: false, Reason: fmt.Sprintf("Agent identity token audience %q does not match expected %q", claims.Aud, opts.ExpectedAudience)}
	}

	if opts.IsRevoked != nil {
		if opts.RequireExpiry && strings.TrimSpace(claims.Jti) == "" {
			return VerifyIdentityResult{Valid: false, Reason: "Agent identity token missing required jti claim for revocation enforcement"}
		}
		if claims.Jti != "" && opts.IsRevoked(claims.Jti) {
			return VerifyIdentityResult{Valid: false, Reason: fmt.Sprintf("Agent identity token %q has been revoked", claims.Jti)}
		}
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

	return VerifyIdentityResult{Valid: true, Claims: &claims}
}
