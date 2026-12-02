import crypto from "node:crypto";

export interface AgentIdentityClaims {
  agentId: string;
  agentRole: string;
  delegatorId?: string;
  delegatorRole?: string;
  delegationDepth?: number;
  workflowId?: string;
  /** Optional explicit allowlist of delegator roles authorized to invoke this principal. */
  allowedDelegators?: string[];
  /** Unix epoch seconds when this identity token expires. */
  exp?: number;
  /** Unix epoch seconds when this token was issued. */
  iat?: number;
}

export interface VerifyIdentityResult {
  valid: boolean;
  claims?: AgentIdentityClaims;
  reason?: string;
}

const TOKEN_PREFIX = "tbx_id_";

function hmacSign(secret: string, data: string): Buffer {
  return crypto.createHmac("sha256", secret).update(data, "utf-8").digest();
}

/**
 * Signs an AgentIdentityClaims payload with HMAC-SHA256 for authenticated multi-agent
 * guard/server requests (X-TwinBox-Identity-Token).
 */
export function signAgentIdentityToken(
  claims: AgentIdentityClaims,
  secret: string,
): string {
  if (!secret || secret.length < 16) {
    throw new Error("Identity signing secret must be at least 16 characters");
  }
  const normalized: AgentIdentityClaims = {
    ...claims,
    iat: claims.iat ?? Math.floor(Date.now() / 1000),
  };
  const payloadB64 = Buffer.from(JSON.stringify(normalized), "utf-8").toString("base64url");
  const sigB64 = hmacSign(secret, payloadB64).toString("base64url");
  return `${TOKEN_PREFIX}${payloadB64}.${sigB64}`;
}

/**
 * Verifies an HMAC-SHA256 signed X-TwinBox-Identity-Token in constant time, enforcing
 * expiry and principal delegation authorization.
 */
export function verifyAgentIdentityToken(
  token: string | undefined | null,
  secret: string,
  nowSec = Math.floor(Date.now() / 1000),
): VerifyIdentityResult {
  if (!secret) {
    return { valid: false, reason: "Identity verification secret is not configured" };
  }
  const raw = (token ?? "").trim();
  const stripped = raw.toLowerCase().startsWith("bearer ") ? raw.slice(7).trim() : raw;
  if (!stripped || !stripped.startsWith(TOKEN_PREFIX)) {
    return { valid: false, reason: "Missing or malformed X-TwinBox-Identity-Token" };
  }
  const body = stripped.slice(TOKEN_PREFIX.length);
  const dotIdx = body.indexOf(".");
  if (dotIdx <= 0 || dotIdx === body.length - 1) {
    return { valid: false, reason: "Malformed signed identity token structure" };
  }
  const payloadB64 = body.slice(0, dotIdx);
  const sigB64 = body.slice(dotIdx + 1);

  let providedSig: Buffer;
  try {
    providedSig = Buffer.from(sigB64, "base64url");
  } catch {
    return { valid: false, reason: "Invalid identity token signature encoding" };
  }
  const expectedSig = hmacSign(secret, payloadB64);
  if (
    providedSig.length !== expectedSig.length ||
    !crypto.timingSafeEqual(providedSig, expectedSig)
  ) {
    return { valid: false, reason: "Agent identity token HMAC signature verification failed" };
  }

  let claims: AgentIdentityClaims;
  try {
    claims = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf-8")) as AgentIdentityClaims;
  } catch {
    return { valid: false, reason: "Invalid agent identity token JSON payload" };
  }

  if (!claims || typeof claims.agentId !== "string" || !claims.agentId.trim()) {
    return { valid: false, reason: "Agent identity token missing required agentId" };
  }
  if (typeof claims.agentRole !== "string" || !claims.agentRole.trim()) {
    return { valid: false, reason: "Agent identity token missing required agentRole" };
  }
  if (typeof claims.exp === "number" && Number.isFinite(claims.exp) && claims.exp < nowSec) {
    return { valid: false, reason: `Agent identity token expired at epoch ${claims.exp}` };
  }

  // Enforce authorized delegation principals when delegatorRole is present and allowlist is set
  if (
    claims.delegatorRole &&
    Array.isArray(claims.allowedDelegators) &&
    claims.allowedDelegators.length > 0 &&
    !claims.allowedDelegators.includes(claims.delegatorRole)
  ) {
    return {
      valid: false,
      reason: `Unauthorized delegator role "${claims.delegatorRole}" for agent "${claims.agentId}"`,
    };
  }

  return { valid: true, claims };
}
