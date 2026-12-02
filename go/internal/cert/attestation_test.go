package cert_test

import (
	"strings"
	"testing"
	"time"

	"github.com/twinbox-dev/twinbox/internal/cert"
)

func TestAttestationTrustKeyRotationExpiryAndTamperRejection(t *testing.T) {
	oldKP, err := cert.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("gen old: %v", err)
	}
	newKP, _ := cert.GenerateEd25519KeyPair()
	attackerKP, _ := cert.GenerateEd25519KeyPair()

	payload := cert.CertificatePayload{
		CertID:          "cert_go_hard_01",
		IssuedAt:        "2026-12-01T00:00:00Z",
		ExpiresAt:       "2027-12-01T00:00:00Z",
		Issuer:          "independent-auditor",
		AttestationType: "independent-issuer",
		Agent: cert.AgentIdentity{
			Name:           "billing-agent",
			Version:        "2.1.0",
			Model:          "frontier-v2",
			ArtifactSha256: strings.Repeat("a", 64),
		},
		Digests: cert.CertificateDigests{
			PolicySha256:      strings.Repeat("b", 64),
			ScenarioSha256:    strings.Repeat("c", 64),
			ConfigSha256:      strings.Repeat("d", 64),
			TraceChainTipHash: strings.Repeat("e", 64),
			TraceCount:        10,
		},
		Frameworks: []string{"OWASP-Agentic-2026"},
		Controls:   []cert.AssuranceControl{{ID: "ASI01", Framework: "OWASP-Agentic-2026", Name: "Injection", Status: "pass", Detail: "blocked"}},
		Summary:    cert.CertificateSummary{Passed: true, ProbesPassed: 5, ProbesTotal: 5, TraceChainValid: true},
	}

	signed, err := cert.SignCertificate(payload, oldKP)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)

	// 1. Key-ring rotation passes as trusted-issuer
	res := cert.VerifyCertificateWithOptions(signed, cert.VerifyOptions{
		TrustedPublicKeys: []string{oldKP.PublicKeyBase64, newKP.PublicKeyBase64},
		Now:               now,
	})
	if !res.Valid || res.TrustLevel != "trusted-issuer" {
		t.Fatalf("expected valid trusted-issuer, got %+v", res)
	}

	// 2. Untrusted issuer rejected
	forged, _ := cert.SignCertificate(payload, attackerKP)
	if u := cert.VerifyCertificateWithOptions(forged, cert.VerifyOptions{
		TrustedPublicKeys: []string{oldKP.PublicKeyBase64},
		Now:               now,
	}); u.Valid {
		t.Fatalf("expected untrusted issuer to fail")
	}

	// 3. RequireTrustedIssuer refuses self-embedded key
	if r := cert.VerifyCertificateWithOptions(signed, cert.VerifyOptions{RequireTrustedIssuer: true, Now: now}); r.Valid {
		t.Fatalf("expected RequireTrustedIssuer without key-ring to fail")
	}

	// 4. Modifying ANY outer displayed field (agent.name) MUST be rejected
	tampered := signed
	tampered.Payload.Agent.Name = "spoofed-agent"
	if tr := cert.VerifyCertificateWithOptions(tampered, cert.VerifyOptions{
		TrustedPublicKeys: []string{oldKP.PublicKeyBase64},
		Now:               now,
	}); tr.Valid {
		t.Fatalf("expected tampered display payload to fail")
	}

	// 5. RenderCertificateHTML uses authoritative signed bytes
	html := cert.RenderCertificateHTML(tampered)
	if !strings.Contains(html, "billing-agent") || strings.Contains(html, "spoofed-agent") {
		t.Fatalf("HTML dossier rendered unverified outer payload instead of signed bytes")
	}

	// 6. Expired cert rejected
	expRes := cert.VerifyCertificateWithOptions(signed, cert.VerifyOptions{
		TrustedPublicKeys: []string{oldKP.PublicKeyBase64},
		Now:               time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC),
	})
	if expRes.Valid || !expRes.Expired {
		t.Fatalf("expected expired certificate to fail, got %+v", expRes)
	}
}
