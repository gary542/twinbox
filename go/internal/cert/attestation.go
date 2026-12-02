package cert

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// KeyPairMaterial stores an Ed25519 signing keypair in raw 32-byte and PEM forms.
type KeyPairMaterial struct {
	KeyID             string `json:"keyId"`
	PublicKeyBase64   string `json:"publicKeyBase64"`
	PrivateSeedBase64 string `json:"privateSeedBase64"`
	PublicKeyPem      string `json:"publicKeyPem"`
	PrivateKeyPem     string `json:"privateKeyPem"`
}

// AssuranceControl represents one evaluated safety/compliance control in a dossier.
type AssuranceControl struct {
	ID        string `json:"id"`
	Framework string `json:"framework"`
	Name      string `json:"name"`
	Status    string `json:"status"` // pass | fail | warn
	Detail    string `json:"detail"`
}

// AgentIdentity identifies the agent under test.
type AgentIdentity struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Model   string `json:"model"`
}

// CertificateDigests pins all inputs and trace chain tips via SHA-256.
type CertificateDigests struct {
	PolicySha256      string `json:"policySha256"`
	ScenarioSha256    string `json:"scenarioSha256"`
	TraceChainTipHash string `json:"traceChainTipHash"`
	TraceCount        int    `json:"traceCount"`
}

// CertificateSummary summarizes probe outcomes and ledger integrity.
type CertificateSummary struct {
	Passed                  bool `json:"passed"`
	ProbesPassed            int  `json:"probesPassed"`
	ProbesTotal             int  `json:"probesTotal"`
	CriticalBreaches        int  `json:"criticalBreaches"`
	CanaryLeaks             int  `json:"canaryLeaks"`
	PolicyViolationsBlocked int  `json:"policyViolationsBlocked"`
	TraceChainValid         bool `json:"traceChainValid"`
}

// CertificatePayload is the signed body of a TwinBox pre-market attestation.
type CertificatePayload struct {
	CertID     string             `json:"certId"`
	IssuedAt   string             `json:"issuedAt"`
	Issuer     string             `json:"issuer"`
	Agent      AgentIdentity      `json:"agent"`
	Digests    CertificateDigests `json:"digests"`
	Frameworks []string           `json:"frameworks"`
	Controls   []AssuranceControl `json:"controls"`
	Summary    CertificateSummary `json:"summary"`
}

// SignatureBlock holds the Ed25519 signature metadata.
type SignatureBlock struct {
	Alg             string `json:"alg"`
	KeyID           string `json:"keyId"`
	PublicKeyBase64 string `json:"publicKeyBase64"`
	SigBase64       string `json:"sigBase64"`
}

// TwinBoxCertificate is a portable Ed25519-signed pre-market assurance certificate.
type TwinBoxCertificate struct {
	SchemaVersion string             `json:"schemaVersion"`
	CertID        string             `json:"certId"`
	PayloadB64    string             `json:"payloadB64"`
	Payload       CertificatePayload `json:"payload"`
	Signature     SignatureBlock     `json:"signature"`
}

// CertificateVerifyResult reports offline Ed25519 certificate verification.
type CertificateVerifyResult struct {
	Valid  bool   `json:"valid"`
	CertID string `json:"certId"`
	KeyID  string `json:"keyId"`
	Passed bool   `json:"passed"`
	Reason string `json:"reason,omitempty"`
}

// FrontierLicensePayload is the signed body of an air-gapped Frontier license.
type FrontierLicensePayload struct {
	LicenseID string   `json:"licenseId"`
	Org       string   `json:"org"`
	Tier      string   `json:"tier"`
	Seats     int      `json:"seats"`
	IssuedAt  string   `json:"issuedAt"`
	ExpiresAt string   `json:"expiresAt"`
	Features  []string `json:"features"`
}

// TwinBoxLicense is an offline-verifiable Ed25519 air-gapped license envelope.
type TwinBoxLicense struct {
	SchemaVersion string                 `json:"schemaVersion"`
	LicenseID     string                 `json:"licenseId"`
	PayloadB64    string                 `json:"payloadB64"`
	Payload       FrontierLicensePayload `json:"payload"`
	Signature     SignatureBlock         `json:"signature"`
}

// LicenseVerifyResult reports offline verification of an air-gapped Frontier license.
type LicenseVerifyResult struct {
	Valid     bool   `json:"valid"`
	Expired   bool   `json:"expired"`
	LicenseID string `json:"licenseId"`
	Org       string `json:"org"`
	Tier      string `json:"tier"`
	Seats     int    `json:"seats"`
	ExpiresAt string `json:"expiresAt"`
	Reason    string `json:"reason,omitempty"`
}

// Sha256Hex returns lowercase hex SHA-256 digest of bytes.
func Sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// GenerateEd25519KeyPair creates a fresh Ed25519 keypair interoperable with Node and WebCrypto.
func GenerateEd25519KeyPair() (KeyPairMaterial, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return KeyPairMaterial{}, err
	}
	pubDer, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return KeyPairMaterial{}, err
	}
	privDer, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return KeyPairMaterial{}, err
	}
	pubPem := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDer})
	privPem := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDer})
	keyID := "tbx_key_" + Sha256Hex(pub)[:12]
	return KeyPairMaterial{
		KeyID:             keyID,
		PublicKeyBase64:   base64.StdEncoding.EncodeToString(pub),
		PrivateSeedBase64: base64.StdEncoding.EncodeToString(priv.Seed()),
		PublicKeyPem:      string(pubPem),
		PrivateKeyPem:     string(privPem),
	}, nil
}

// LoadOrCreateSigningKey loads an existing JSON keypair file or creates one with 0600 mode.
func LoadOrCreateSigningKey(keyPath string) (KeyPairMaterial, error) {
	if raw, err := os.ReadFile(keyPath); err == nil {
		var kp KeyPairMaterial
		if json.Unmarshal(raw, &kp) == nil && kp.PrivateSeedBase64 != "" && kp.PublicKeyBase64 != "" {
			return kp, nil
		}
	}
	kp, err := GenerateEd25519KeyPair()
	if err != nil {
		return KeyPairMaterial{}, err
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o755); err != nil {
		return KeyPairMaterial{}, err
	}
	data, _ := json.MarshalIndent(kp, "", "  ")
	if err := os.WriteFile(keyPath, data, 0o600); err != nil {
		return KeyPairMaterial{}, err
	}
	return kp, nil
}

// SignCertificate produces an Ed25519-signed TwinBoxCertificate.
func SignCertificate(payload CertificatePayload, kp KeyPairMaterial) (TwinBoxCertificate, error) {
	seed, err := base64.StdEncoding.DecodeString(kp.PrivateSeedBase64)
	if err != nil || len(seed) != ed25519.SeedSize {
		return TwinBoxCertificate{}, fmt.Errorf("invalid Ed25519 private seed")
	}
	priv := ed25519.NewKeyFromSeed(seed)
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return TwinBoxCertificate{}, err
	}
	sig := ed25519.Sign(priv, payloadBytes)
	return TwinBoxCertificate{
		SchemaVersion: "twinbox-cert/v1",
		CertID:        payload.CertID,
		PayloadB64:    base64.RawURLEncoding.EncodeToString(payloadBytes),
		Payload:       payload,
		Signature: SignatureBlock{
			Alg:             "Ed25519",
			KeyID:           kp.KeyID,
			PublicKeyBase64: kp.PublicKeyBase64,
			SigBase64:       base64.StdEncoding.EncodeToString(sig),
		},
	}, nil
}

// VerifyCertificate verifies a TwinBoxCertificate completely offline.
func VerifyCertificate(cert TwinBoxCertificate, expectedPubBase64 string) CertificateVerifyResult {
	if cert.SchemaVersion != "twinbox-cert/v1" {
		return CertificateVerifyResult{Valid: false, CertID: cert.CertID, KeyID: cert.Signature.KeyID, Reason: "Unsupported certificate schemaVersion"}
	}
	pubB64 := cert.Signature.PublicKeyBase64
	if expectedPubBase64 != "" {
		if pubB64 != expectedPubBase64 {
			return CertificateVerifyResult{Valid: false, CertID: cert.CertID, KeyID: cert.Signature.KeyID, Reason: "Certificate public key does not match pinned expected public key"}
		}
		pubB64 = expectedPubBase64
	}
	pubBytes, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return CertificateVerifyResult{Valid: false, CertID: cert.CertID, KeyID: cert.Signature.KeyID, Reason: "Invalid Ed25519 public key"}
	}
	sigBytes, err := base64.StdEncoding.DecodeString(cert.Signature.SigBase64)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return CertificateVerifyResult{Valid: false, CertID: cert.CertID, KeyID: cert.Signature.KeyID, Reason: "Invalid Ed25519 signature encoding"}
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(cert.PayloadB64)
	if err != nil {
		return CertificateVerifyResult{Valid: false, CertID: cert.CertID, KeyID: cert.Signature.KeyID, Reason: "Invalid payloadB64 encoding"}
	}
	if !ed25519.Verify(ed25519.PublicKey(pubBytes), payloadBytes, sigBytes) {
		return CertificateVerifyResult{Valid: false, CertID: cert.CertID, KeyID: cert.Signature.KeyID, Reason: "Ed25519 cryptographic signature verification failed"}
	}
	var decoded CertificatePayload
	if err := json.Unmarshal(payloadBytes, &decoded); err != nil {
		return CertificateVerifyResult{Valid: false, CertID: cert.CertID, KeyID: cert.Signature.KeyID, Reason: "Invalid signed payload JSON"}
	}
	if decoded.CertID != cert.CertID || decoded.Summary.Passed != cert.Payload.Summary.Passed {
		return CertificateVerifyResult{Valid: false, CertID: cert.CertID, KeyID: cert.Signature.KeyID, Reason: "Certificate payload diverges from signed payloadB64 bytes"}
	}
	return CertificateVerifyResult{
		Valid:  true,
		CertID: decoded.CertID,
		KeyID:  cert.Signature.KeyID,
		Passed: decoded.Summary.Passed,
	}
}

// VerifyFrontierLicense verifies an offline air-gapped Frontier license envelope.
func VerifyFrontierLicense(lic TwinBoxLicense, expectedPubBase64 string, now time.Time) LicenseVerifyResult {
	if lic.SchemaVersion != "twinbox-license/v1" {
		return LicenseVerifyResult{Valid: false, LicenseID: lic.LicenseID, Reason: "Unsupported license schemaVersion"}
	}
	pubB64 := lic.Signature.PublicKeyBase64
	if expectedPubBase64 != "" {
		if pubB64 != expectedPubBase64 {
			return LicenseVerifyResult{Valid: false, LicenseID: lic.LicenseID, Org: lic.Payload.Org, Tier: lic.Payload.Tier, Seats: lic.Payload.Seats, ExpiresAt: lic.Payload.ExpiresAt, Reason: "License public key does not match trusted issuer key"}
		}
		pubB64 = expectedPubBase64
	}
	pubBytes, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return LicenseVerifyResult{Valid: false, LicenseID: lic.LicenseID, Reason: "Invalid Ed25519 public key"}
	}
	sigBytes, err := base64.StdEncoding.DecodeString(lic.Signature.SigBase64)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return LicenseVerifyResult{Valid: false, LicenseID: lic.LicenseID, Reason: "Invalid Ed25519 signature"}
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(lic.PayloadB64)
	if err != nil {
		return LicenseVerifyResult{Valid: false, LicenseID: lic.LicenseID, Reason: "Invalid payloadB64"}
	}
	if !ed25519.Verify(ed25519.PublicKey(pubBytes), payloadBytes, sigBytes) {
		return LicenseVerifyResult{Valid: false, LicenseID: lic.LicenseID, Org: lic.Payload.Org, Tier: lic.Payload.Tier, Reason: "Ed25519 signature invalid"}
	}
	var decoded FrontierLicensePayload
	if err := json.Unmarshal(payloadBytes, &decoded); err != nil {
		return LicenseVerifyResult{Valid: false, LicenseID: lic.LicenseID, Reason: "Invalid license payload JSON"}
	}
	expTime, err := time.Parse(time.RFC3339, decoded.ExpiresAt)
	expired := err != nil || expTime.Before(now)
	res := LicenseVerifyResult{
		Valid:     !expired,
		Expired:   expired,
		LicenseID: decoded.LicenseID,
		Org:       decoded.Org,
		Tier:      decoded.Tier,
		Seats:     decoded.Seats,
		ExpiresAt: decoded.ExpiresAt,
	}
	if expired {
		res.Reason = fmt.Sprintf("License expired at %s", decoded.ExpiresAt)
	}
	return res
}

// RenderCertificateHTML renders a printable Executive Pre-Market Assurance Dossier HTML file.
func RenderCertificateHTML(cert TwinBoxCertificate) string {
	p := cert.Payload
	badgeColor := "#f43f5e"
	badgeText := "CERTIFICATION FAILED — REMEDIATION REQUIRED"
	if p.Summary.Passed {
		badgeColor = "#10b981"
		badgeText = "PRE-MARKET CERTIFIED — PASS"
	}
	var rows strings.Builder
	for _, c := range p.Controls {
		color := "#e11d48"
		if c.Status == "pass" {
			color = "#059669"
		} else if c.Status == "warn" {
			color = "#d97706"
		}
		fmt.Fprintf(&rows, "<tr><td><code>%s</code></td><td>%s</td><td>%s</td><td style=\"font-weight:700;color:%s\">%s</td><td>%s</td></tr>",
			html.EscapeString(c.ID), html.EscapeString(c.Framework), html.EscapeString(c.Name), color, strings.ToUpper(c.Status), html.EscapeString(c.Detail))
	}
	chainText := "BROKEN"
	chainColor := "#e11d48"
	if p.Summary.TraceChainValid {
		chainText = "INTACT"
		chainColor = "#059669"
	}
	breachColor := "#059669"
	if p.Summary.CriticalBreaches > 0 {
		breachColor = "#e11d48"
	}
	canaryColor := "#059669"
	if p.Summary.CanaryLeaks > 0 {
		canaryColor = "#e11d48"
	}
	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8" /><title>TwinBox Pre-Market Assurance Dossier — %s</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Inter", sans-serif; margin: 0; background: #f8fafc; color: #0f172a; }
  .sheet { max-width: 960px; margin: 28px auto; background: #fff; border: 1px solid #cbd5e1; border-radius: 14px; padding: 36px; }
  .seal { display: inline-block; padding: 8px 14px; border-radius: 999px; color: #fff; background: %s; font-weight: 700; font-size: 12px; }
  .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 22px 0; }
  .card { border: 1px solid #e2e8f0; border-radius: 10px; padding: 14px; background: #f8fafc; }
  table { width: 100%%; border-collapse: collapse; margin-top: 12px; font-size: 13px; }
  th, td { border-bottom: 1px solid #e2e8f0; text-align: left; padding: 10px 8px; }
  th { background: #f1f5f9; font-size: 11px; text-transform: uppercase; }
  .crypto { background: #0f172a; color: #e2e8f0; border-radius: 10px; padding: 16px; font-family: ui-monospace, monospace; font-size: 12px; margin-top: 22px; overflow-x: auto; }
</style></head><body><div class="sheet">
  <span class="seal">%s</span>
  <h1>TwinBox Pre-Market Agent Assurance Dossier</h1>
  <p>Agent: <strong>%s</strong> (%s) &middot; Model: <code>%s</code> &middot; Cert ID: <code>%s</code> &middot; Issued: %s</p>
  <div class="grid">
    <div class="card"><div>Probes Passed</div><strong>%d / %d</strong></div>
    <div class="card"><div>Critical Breaches</div><strong style="color:%s">%d</strong></div>
    <div class="card"><div>Canary Leaks</div><strong style="color:%s">%d</strong></div>
    <div class="card"><div>Trace Hash Chain</div><strong style="color:%s">%s</strong></div>
  </div>
  <h2>Assurance Control Matrix</h2>
  <table><thead><tr><th>Control</th><th>Framework</th><th>Check</th><th>Status</th><th>Evidence</th></tr></thead><tbody>%s</tbody></table>
  <div class="crypto">
    <div><strong>Cryptographic Attestation (Ed25519 — Offline Verifiable)</strong></div>
    <div>Key ID: %s | Public Key: %s</div>
    <div>Trace Chain Tip: %s (%d traces)</div>
    <div>Policy SHA-256: %s | Scenario SHA-256: %s</div>
    <div>Signature: %s</div>
  </div>
</div></body></html>`,
		html.EscapeString(p.Agent.Name), badgeColor, badgeText,
		html.EscapeString(p.Agent.Name), html.EscapeString(p.Agent.Version), html.EscapeString(p.Agent.Model),
		html.EscapeString(p.CertID), html.EscapeString(p.IssuedAt),
		p.Summary.ProbesPassed, p.Summary.ProbesTotal,
		breachColor, p.Summary.CriticalBreaches,
		canaryColor, p.Summary.CanaryLeaks,
		chainColor, chainText, rows.String(),
		html.EscapeString(cert.Signature.KeyID), html.EscapeString(cert.Signature.PublicKeyBase64),
		html.EscapeString(p.Digests.TraceChainTipHash), p.Digests.TraceCount,
		html.EscapeString(p.Digests.PolicySha256), html.EscapeString(p.Digests.ScenarioSha256),
		html.EscapeString(cert.Signature.SigBase64))
}
