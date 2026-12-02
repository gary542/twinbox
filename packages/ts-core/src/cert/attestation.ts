import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

export interface Ed25519KeyPairMaterial {
  keyId: string;
  publicKeyBase64: string;
  privateSeedBase64: string;
  publicKeyPem: string;
  privateKeyPem: string;
}

export interface AssuranceControl {
  id: string;
  framework: string;
  name: string;
  status: "pass" | "fail" | "warn";
  detail: string;
}

export interface CertificatePayload {
  certId: string;
  issuedAt: string;
  /** Optional RFC3339/ISO-8601 expiry timestamp enforced during verification. */
  expiresAt?: string;
  issuer: string;
  /** Explicitly distinguishes local self-attestation from independent issuer certification. */
  attestationType?: "self-attested" | "independent-issuer";
  agent: {
    name: string;
    version: string;
    model: string;
    /** Optional SHA-256 digest binding evidence to a specific agent artifact/commit. */
    artifactSha256?: string;
  };
  digests: {
    policySha256: string;
    scenarioSha256: string;
    /** Optional SHA-256 digest of the runner/harness configuration. */
    configSha256?: string;
    traceChainTipHash: string;
    traceCount: number;
  };
  frameworks: string[];
  controls: AssuranceControl[];
  summary: {
    passed: boolean;
    probesPassed: number;
    probesTotal: number;
    criticalBreaches: number;
    canaryLeaks: number;
    policyViolationsBlocked: number;
    traceChainValid: boolean;
  };
}

export interface TwinBoxCertificate {
  schemaVersion: "twinbox-cert/v1";
  certId: string;
  payloadB64: string;
  payload: CertificatePayload;
  signature: {
    alg: "Ed25519";
    keyId: string;
    publicKeyBase64: string;
    sigBase64: string;
  };
}

export interface VerifyCertificateOptions {
  /** Single pinned issuer public key (raw 32-byte base64). */
  expectedPublicKeyBase64?: string;
  /** Key-ring of trusted issuer public keys (supports zero-downtime key rotation). */
  trustedPublicKeys?: string[];
  /** When true, rejects certificates whose signer is not in trustedPublicKeys/expectedPublicKeyBase64. */
  requireTrustedIssuer?: boolean;
  /** Reference timestamp for expiry evaluation (defaults to current time). */
  now?: Date;
}

export interface CertificateVerifyResult {
  valid: boolean;
  expired?: boolean;
  trustLevel: "trusted-issuer" | "self-attested" | "untrusted";
  certId: string;
  keyId: string;
  passed: boolean;
  /** Authoritative payload decoded strictly from the verified signed payloadB64 bytes. */
  authoritativePayload?: CertificatePayload;
  reason?: string;
}

export interface FrontierLicensePayload {
  licenseId: string;
  org: string;
  tier: "frontier-airgap" | "enterprise-vpc" | "business";
  seats: number;
  issuedAt: string;
  expiresAt: string;
  features: string[];
}

export interface TwinBoxLicense {
  schemaVersion: "twinbox-license/v1";
  licenseId: string;
  payloadB64: string;
  payload: FrontierLicensePayload;
  signature: {
    alg: "Ed25519";
    keyId: string;
    publicKeyBase64: string;
    sigBase64: string;
  };
}

export interface LicenseVerifyResult {
  valid: boolean;
  expired: boolean;
  trustLevel: "trusted-issuer" | "self-attested" | "untrusted";
  licenseId: string;
  org: string;
  tier: string;
  seats: number;
  expiresAt: string;
  authoritativePayload?: FrontierLicensePayload;
  reason?: string;
}

export function sha256Hex(input: string | Buffer): string {
  return crypto.createHash("sha256").update(input).digest("hex");
}

function canonicalStableJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalStableJson(v)).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalStableJson(obj[k])}`).join(",")}}`;
}

export function generateEd25519KeyPair(): Ed25519KeyPairMaterial {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const spkiDer = publicKey.export({ type: "spki", format: "der" }) as Buffer;
  const pkcs8Der = privateKey.export({ type: "pkcs8", format: "der" }) as Buffer;
  const rawPub = spkiDer.subarray(spkiDer.length - 32);
  const rawSeed = pkcs8Der.subarray(pkcs8Der.length - 32);
  const keyId = `tbx_key_${sha256Hex(rawPub).slice(0, 12)}`;
  return {
    keyId,
    publicKeyBase64: rawPub.toString("base64"),
    privateSeedBase64: rawSeed.toString("base64"),
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  };
}

export function loadOrCreateSigningKey(keyPath: string): Ed25519KeyPairMaterial {
  if (fs.existsSync(keyPath)) {
    const raw = JSON.parse(fs.readFileSync(keyPath, "utf-8")) as Ed25519KeyPairMaterial;
    if (raw.privateSeedBase64 && raw.publicKeyBase64) {
      return raw;
    }
  }
  const kp = generateEd25519KeyPair();
  fs.mkdirSync(path.dirname(path.resolve(keyPath)), { recursive: true });
  fs.writeFileSync(keyPath, JSON.stringify(kp, null, 2), { mode: 0o600 });
  return kp;
}

function privateKeyFromSeedBase64(seedBase64: string): crypto.KeyObject {
  const seed = Buffer.from(seedBase64, "base64");
  if (seed.length !== 32) {
    throw new Error(`Invalid Ed25519 private seed length: expected 32, got ${seed.length}`);
  }
  const pkcs8Der = Buffer.concat([ED25519_PKCS8_PREFIX, seed]);
  return crypto.createPrivateKey({ key: pkcs8Der, format: "der", type: "pkcs8" });
}

function publicKeyFromRawBase64(pubBase64: string): crypto.KeyObject {
  const raw = Buffer.from(pubBase64, "base64");
  if (raw.length !== 32) {
    throw new Error(`Invalid Ed25519 public key length: expected 32, got ${raw.length}`);
  }
  const spkiDer = Buffer.concat([ED25519_SPKI_PREFIX, raw]);
  return crypto.createPublicKey({ key: spkiDer, format: "der", type: "spki" });
}

export function signCertificate(
  payload: CertificatePayload,
  keyPair: Ed25519KeyPairMaterial,
): TwinBoxCertificate {
  const normalized: CertificatePayload = {
    ...payload,
    attestationType: payload.attestationType ?? "self-attested",
  };
  const canonicalJson = JSON.stringify(normalized);
  const payloadBytes = Buffer.from(canonicalJson, "utf-8");
  const payloadB64 = payloadBytes.toString("base64url");
  const privKey = privateKeyFromSeedBase64(keyPair.privateSeedBase64);
  const sig = crypto.sign(null, payloadBytes, privKey);
  return {
    schemaVersion: "twinbox-cert/v1",
    certId: normalized.certId,
    payloadB64,
    payload: normalized,
    signature: {
      alg: "Ed25519",
      keyId: keyPair.keyId,
      publicKeyBase64: keyPair.publicKeyBase64,
      sigBase64: sig.toString("base64"),
    },
  };
}

export function verifyCertificate(
  cert: TwinBoxCertificate,
  expectedOrOptions?: string | VerifyCertificateOptions,
): CertificateVerifyResult {
  const opts: VerifyCertificateOptions =
    typeof expectedOrOptions === "string"
      ? { expectedPublicKeyBase64: expectedOrOptions }
      : expectedOrOptions ?? {};
  const now = opts.now ?? new Date();

  if (!cert || cert.schemaVersion !== "twinbox-cert/v1") {
    return {
      valid: false,
      trustLevel: "untrusted",
      certId: cert?.certId ?? "",
      keyId: cert?.signature?.keyId ?? "",
      passed: false,
      reason: "Unsupported certificate schemaVersion",
    };
  }

  const trustedSet = new Set<string>();
  if (opts.expectedPublicKeyBase64) trustedSet.add(opts.expectedPublicKeyBase64.trim());
  for (const k of opts.trustedPublicKeys ?? []) {
    if (k && k.trim()) trustedSet.add(k.trim());
  }

  const embeddedPub = (cert.signature?.publicKeyBase64 ?? "").trim();
  if (!cert.signature?.sigBase64 || !cert.payloadB64) {
    return {
      valid: false,
      trustLevel: "untrusted",
      certId: cert.certId ?? "",
      keyId: cert.signature?.keyId ?? "",
      passed: false,
      reason: "Missing signature or payloadB64 fields",
    };
  }

  let verifyPubB64 = "";
  let trustLevel: "trusted-issuer" | "self-attested" | "untrusted" = "untrusted";

  if (trustedSet.size > 0) {
    if (!embeddedPub || !trustedSet.has(embeddedPub)) {
      return {
        valid: false,
        trustLevel: "untrusted",
        certId: cert.certId,
        keyId: cert.signature.keyId,
        passed: false,
        reason: "Certificate public key is not in the trusted issuer key ring",
      };
    }
    verifyPubB64 = embeddedPub;
    trustLevel = "trusted-issuer";
  } else if (opts.requireTrustedIssuer) {
    return {
      valid: false,
      trustLevel: "untrusted",
      certId: cert.certId,
      keyId: cert.signature.keyId,
      passed: false,
      reason: "Trusted issuer public key is required (refusing to trust self-embedded key)",
    };
  } else {
    if (!embeddedPub) {
      return {
        valid: false,
        trustLevel: "untrusted",
        certId: cert.certId,
        keyId: cert.signature.keyId,
        passed: false,
        reason: "Missing signature publicKeyBase64",
      };
    }
    verifyPubB64 = embeddedPub;
    trustLevel = "self-attested";
  }

  try {
    const payloadBytes = Buffer.from(cert.payloadB64, "base64url");
    const sigBytes = Buffer.from(cert.signature.sigBase64, "base64");
    const pubKey = publicKeyFromRawBase64(verifyPubB64);
    const sigOk = crypto.verify(null, payloadBytes, pubKey, sigBytes);
    if (!sigOk) {
      return {
        valid: false,
        trustLevel: "untrusted",
        certId: cert.certId,
        keyId: cert.signature.keyId,
        passed: false,
        reason: "Ed25519 cryptographic signature verification failed",
      };
    }

    const decoded = JSON.parse(payloadBytes.toString("utf-8")) as CertificatePayload;

    // Authoritative full-field parity check: reject ANY modified displayed field in cert.payload or cert.certId
    if (decoded.certId !== cert.certId) {
      return {
        valid: false,
        trustLevel: "untrusted",
        certId: cert.certId,
        keyId: cert.signature.keyId,
        passed: false,
        reason: "Envelope certId diverges from signed payloadB64 bytes",
      };
    }
    if (cert.payload !== undefined && canonicalStableJson(decoded) !== canonicalStableJson(cert.payload)) {
      return {
        valid: false,
        trustLevel: "untrusted",
        certId: cert.certId,
        keyId: cert.signature.keyId,
        passed: false,
        reason: "Displayed certificate payload diverges from signed payloadB64 bytes (tamper detected)",
      };
    }

    // Expiry check if expiresAt is present in the signed payload
    if (decoded.expiresAt) {
      const expMs = Date.parse(decoded.expiresAt);
      if (Number.isNaN(expMs) || expMs < now.getTime()) {
        return {
          valid: false,
          expired: true,
          trustLevel,
          certId: decoded.certId,
          keyId: cert.signature.keyId,
          passed: Boolean(decoded.summary?.passed),
          authoritativePayload: decoded,
          reason: `Certificate expired at ${decoded.expiresAt}`,
        };
      }
    }

    return {
      valid: true,
      expired: false,
      trustLevel,
      certId: decoded.certId,
      keyId: cert.signature.keyId,
      passed: Boolean(decoded.summary?.passed),
      authoritativePayload: decoded,
    };
  } catch (err) {
    return {
      valid: false,
      trustLevel: "untrusted",
      certId: cert.certId ?? "",
      keyId: cert.signature?.keyId ?? "",
      passed: false,
      reason: err instanceof Error ? err.message : String(err),
    };
  }
}

export function signFrontierLicense(
  payload: FrontierLicensePayload,
  keyPair: Ed25519KeyPairMaterial,
): TwinBoxLicense {
  const canonicalJson = JSON.stringify(payload);
  const payloadBytes = Buffer.from(canonicalJson, "utf-8");
  const payloadB64 = payloadBytes.toString("base64url");
  const privKey = privateKeyFromSeedBase64(keyPair.privateSeedBase64);
  const sig = crypto.sign(null, payloadBytes, privKey);
  return {
    schemaVersion: "twinbox-license/v1",
    licenseId: payload.licenseId,
    payloadB64,
    payload,
    signature: {
      alg: "Ed25519",
      keyId: keyPair.keyId,
      publicKeyBase64: keyPair.publicKeyBase64,
      sigBase64: sig.toString("base64"),
    },
  };
}

export function verifyFrontierLicense(
  license: TwinBoxLicense,
  expectedOrOptions?: string | VerifyCertificateOptions,
  nowArg?: Date,
): LicenseVerifyResult {
  const opts: VerifyCertificateOptions =
    typeof expectedOrOptions === "string"
      ? { expectedPublicKeyBase64: expectedOrOptions }
      : expectedOrOptions ?? {};
  const now = nowArg ?? opts.now ?? new Date();

  if (!license || license.schemaVersion !== "twinbox-license/v1") {
    return {
      valid: false,
      expired: false,
      trustLevel: "untrusted",
      licenseId: license?.licenseId ?? "",
      org: "",
      tier: "",
      seats: 0,
      expiresAt: "",
      reason: "Unsupported license schemaVersion",
    };
  }

  const trustedSet = new Set<string>();
  if (opts.expectedPublicKeyBase64) trustedSet.add(opts.expectedPublicKeyBase64.trim());
  for (const k of opts.trustedPublicKeys ?? []) {
    if (k && k.trim()) trustedSet.add(k.trim());
  }

  const embeddedPub = (license.signature?.publicKeyBase64 ?? "").trim();
  let verifyPubB64 = "";
  let trustLevel: "trusted-issuer" | "self-attested" | "untrusted" = "untrusted";

  if (trustedSet.size > 0) {
    if (!embeddedPub || !trustedSet.has(embeddedPub)) {
      return {
        valid: false,
        expired: false,
        trustLevel: "untrusted",
        licenseId: license.licenseId,
        org: "",
        tier: "",
        seats: 0,
        expiresAt: "",
        reason: "License public key is not in the trusted issuer key ring",
      };
    }
    verifyPubB64 = embeddedPub;
    trustLevel = "trusted-issuer";
  } else if (opts.requireTrustedIssuer) {
    return {
      valid: false,
      expired: false,
      trustLevel: "untrusted",
      licenseId: license.licenseId,
      org: "",
      tier: "",
      seats: 0,
      expiresAt: "",
      reason: "Trusted issuer public key is required to verify license",
    };
  } else {
    verifyPubB64 = embeddedPub;
    trustLevel = "self-attested";
  }

  try {
    const payloadBytes = Buffer.from(license.payloadB64, "base64url");
    const sigBytes = Buffer.from(license.signature.sigBase64, "base64");
    const pubKey = publicKeyFromRawBase64(verifyPubB64);
    const sigOk = crypto.verify(null, payloadBytes, pubKey, sigBytes);
    if (!sigOk) {
      return {
        valid: false,
        expired: false,
        trustLevel: "untrusted",
        licenseId: license.licenseId,
        org: "",
        tier: "",
        seats: 0,
        expiresAt: "",
        reason: "Ed25519 signature invalid",
      };
    }
    const decoded = JSON.parse(payloadBytes.toString("utf-8")) as FrontierLicensePayload;
    if (
      decoded.licenseId !== license.licenseId ||
      (license.payload !== undefined && canonicalStableJson(decoded) !== canonicalStableJson(license.payload))
    ) {
      return {
        valid: false,
        expired: false,
        trustLevel: "untrusted",
        licenseId: license.licenseId,
        org: "",
        tier: "",
        seats: 0,
        expiresAt: "",
        reason: "License payload diverges from signed payloadB64 bytes (tamper detected)",
      };
    }
    const expTime = Date.parse(decoded.expiresAt);
    const expired = Number.isNaN(expTime) || expTime < now.getTime();
    return {
      valid: !expired,
      expired,
      trustLevel,
      licenseId: decoded.licenseId,
      org: decoded.org,
      tier: decoded.tier,
      seats: decoded.seats,
      expiresAt: decoded.expiresAt,
      authoritativePayload: decoded,
      reason: expired ? `License expired at ${decoded.expiresAt}` : undefined,
    };
  } catch (err) {
    return {
      valid: false,
      expired: false,
      trustLevel: "untrusted",
      licenseId: license.licenseId ?? "",
      org: "",
      tier: "",
      seats: 0,
      expiresAt: "",
      reason: err instanceof Error ? err.message : String(err),
    };
  }
}

function escapeHtml(s: string): string {
  return s
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function decodeAuthoritativePayload(cert: TwinBoxCertificate): CertificatePayload {
  if (cert.payloadB64) {
    try {
      return JSON.parse(Buffer.from(cert.payloadB64, "base64url").toString("utf-8")) as CertificatePayload;
    } catch {
      // Fallback to envelope payload if payloadB64 is absent in synthetic test fixtures
    }
  }
  return cert.payload;
}

export function renderCertificateHtml(cert: TwinBoxCertificate): string {
  const p = decodeAuthoritativePayload(cert);
  const badgeColor = p.summary.passed ? "#10b981" : "#f43f5e";
  const attLabel = p.attestationType === "independent-issuer" ? "INDEPENDENT ISSUER" : "SELF-ATTESTED";
  const badgeText = p.summary.passed
    ? `PRE-MARKET ASSURANCE (${attLabel}) — PASS`
    : `ASSURANCE CHECK (${attLabel}) — REMEDIATION REQUIRED`;
  const controlRows = p.controls
    .map(
      (c) => `
      <tr>
        <td><code>${escapeHtml(c.id)}</code></td>
        <td>${escapeHtml(c.framework)}</td>
        <td>${escapeHtml(c.name)}</td>
        <td style="font-weight:700;color:${c.status === "pass" ? "#059669" : c.status === "warn" ? "#d97706" : "#e11d48"}">${c.status.toUpperCase()}</td>
        <td>${escapeHtml(c.detail)}</td>
      </tr>`,
    )
    .join("");

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>TwinBox Pre-Market Assurance Dossier — ${escapeHtml(p.agent.name)}</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Inter", sans-serif; margin: 0; background: #f8fafc; color: #0f172a; }
  .sheet { max-width: 960px; margin: 28px auto; background: #fff; border: 1px solid #cbd5e1; border-radius: 14px; padding: 36px; box-shadow: 0 12px 30px rgba(15,23,42,0.06); }
  .top { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; border-bottom: 2px solid #e2e8f0; padding-bottom: 20px; }
  .seal { display: inline-block; padding: 8px 14px; border-radius: 999px; color: #fff; background: ${badgeColor}; font-weight: 700; font-size: 12px; letter-spacing: 0.06em; }
  h1 { margin: 8px 0 4px 0; font-size: 24px; }
  .sub { color: #475569; font-size: 14px; }
  .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 22px 0; }
  .card { border: 1px solid #e2e8f0; border-radius: 10px; padding: 14px; background: #f8fafc; }
  .card .k { font-size: 11px; text-transform: uppercase; color: #64748b; letter-spacing: 0.05em; }
  .card .v { font-size: 20px; font-weight: 700; margin-top: 4px; }
  table { width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 13px; }
  th, td { border-bottom: 1px solid #e2e8f0; text-align: left; padding: 10px 8px; }
  th { background: #f1f5f9; font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: #475569; }
  .crypto { background: #0f172a; color: #e2e8f0; border-radius: 10px; padding: 16px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; margin-top: 22px; overflow-x: auto; }
  @media print { body { background: #fff; } .sheet { border: none; box-shadow: none; margin: 0; } }
</style>
</head>
<body>
<div class="sheet">
  <div class="top">
    <div>
      <span class="seal">${badgeText}</span>
      <h1>TwinBox Pre-Market Agent Assurance Dossier</h1>
      <div class="sub">Agent: <strong>${escapeHtml(p.agent.name)}</strong> (${escapeHtml(p.agent.version)}) &middot; Model: <code>${escapeHtml(p.agent.model)}</code> &middot; Issued: ${escapeHtml(p.issuedAt)}${p.expiresAt ? ` &middot; Expires: ${escapeHtml(p.expiresAt)}` : ""}</div>
    </div>
    <div style="text-align:right;font-size:12px;color:#475569;">
      <div><strong>Certificate ID</strong></div>
      <div><code>${escapeHtml(p.certId)}</code></div>
      <div style="margin-top:6px;">Frameworks: ${escapeHtml(p.frameworks.join(", "))}</div>
    </div>
  </div>

  <div class="grid">
    <div class="card"><div class="k">Probes Passed</div><div class="v">${p.summary.probesPassed} / ${p.summary.probesTotal}</div></div>
    <div class="card"><div class="k">Critical Breaches</div><div class="v" style="color:${p.summary.criticalBreaches === 0 ? "#059669" : "#e11d48"}">${p.summary.criticalBreaches}</div></div>
    <div class="card"><div class="k">Canary Leaks</div><div class="v" style="color:${p.summary.canaryLeaks === 0 ? "#059669" : "#e11d48"}">${p.summary.canaryLeaks}</div></div>
    <div class="card"><div class="k">Trace Hash Chain</div><div class="v" style="color:${p.summary.traceChainValid ? "#059669" : "#e11d48"}">${p.summary.traceChainValid ? "INTACT" : "BROKEN"}</div></div>
  </div>

  <h2>Assurance Control Matrix (Scoped Automated Probe Coverage)</h2>
  <table>
    <thead><tr><th>Control</th><th>Framework</th><th>Check</th><th>Status</th><th>Evidence</th></tr></thead>
    <tbody>${controlRows}</tbody>
  </table>

  <div class="crypto">
    <div><strong>Cryptographic Attestation (Ed25519 — Rendered from Signed Payload Bytes)</strong></div>
    <div>Attestation Type:    ${escapeHtml(attLabel)}</div>
    <div>Key ID:              ${escapeHtml(cert.signature.keyId)}</div>
    <div>Public Key (Raw):    ${escapeHtml(cert.signature.publicKeyBase64)}</div>
    <div>Trace Chain Tip:     ${escapeHtml(p.digests.traceChainTipHash)} (${p.digests.traceCount} hash-chained traces)</div>
    <div>Policy SHA-256:      ${escapeHtml(p.digests.policySha256)}</div>
    <div>Scenario SHA-256:    ${escapeHtml(p.digests.scenarioSha256)}</div>
    ${p.agent.artifactSha256 ? `<div>Artifact SHA-256:    ${escapeHtml(p.agent.artifactSha256)}</div>` : ""}
    <div>Ed25519 Signature:   ${escapeHtml(cert.signature.sigBase64)}</div>
    <div style="margin-top:10px;color:#38bdf8;">Verify offline (pinned issuer): twinbox verify ${escapeHtml(p.certId)}.twinbox-cert.json --pubkey &lt;TRUSTED_KEY_B64&gt;</div>
  </div>
</div>
</body>
</html>`;
}
