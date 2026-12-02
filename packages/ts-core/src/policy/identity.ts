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
  /** Token issuer identifier (validated when expectedIssuer is configured). */
  iss?: string;
  /** Token audience identifier (validated when expectedAudience is configured). */
  aud?: string;
  /** Unique token identifier used for revocation & replay tracking. */
  jti?: string;
  /** Unix epoch seconds when this identity token expires. */
  exp?: number;
  /** Unix epoch seconds when this token was issued. */
  iat?: number;
}

export interface VerifyIdentityOptions {
  /** Reference epoch seconds (defaults to current time). */
  nowSec?: number;
  /** When true (mandatory in production), rejects tokens missing finite short-lived exp/iat. */
  requireExpiry?: boolean;
  /** Maximum allowed token lifetime (exp - iat) in seconds (default: 3600). */
  maxTtlSeconds?: number;
  /** Expected issuer claim (iss). */
  expectedIssuer?: string;
  /** Expected audience claim (aud). */
  expectedAudience?: string;
  /** Optional callback checking whether a token jti has been revoked. */
  isRevoked?: (jti: string) => boolean;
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
  const nowSec = Math.floor(Date.now() / 1000);
  const normalized: AgentIdentityClaims = {
    ...claims,
    jti: claims.jti ?? `jti_${crypto.randomBytes(10).toString("hex")}`,
    iat: claims.iat ?? nowSec,
  };
  const payloadB64 = Buffer.from(JSON.stringify(normalized), "utf-8").toString("base64url");
  const sigB64 = hmacSign(secret, payloadB64).toString("base64url");
  return `${TOKEN_PREFIX}${payloadB64}.${sigB64}`;
}

/**
 * Verifies an HMAC-SHA256 signed X-TwinBox-Identity-Token in constant time, enforcing
 * finite short-lived expiry, issuer/audience, revocation, and delegation authorization.
 */
export function verifyAgentIdentityToken(
  token: string | undefined | null,
  secret: string,
  nowOrOptions?: number | VerifyIdentityOptions,
): VerifyIdentityResult {
  if (!secret || secret.length < 16) {
    return { valid: false, reason: "Identity verification secret is not configured or too short (<16 chars)" };
  }
  const opts: VerifyIdentityOptions =
    typeof nowOrOptions === "number" ? { nowSec: nowOrOptions } : nowOrOptions ?? {};
  const nowSec = opts.nowSec ?? Math.floor(Date.now() / 1000);
  const maxTtl = opts.maxTtlSeconds ?? 3600;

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

  // Clock-skew & issued-at validation
  if (typeof claims.iat === "number" && Number.isFinite(claims.iat) && claims.iat > nowSec + 60) {
    return { valid: false, reason: `Agent identity token iat (${claims.iat}) is in the future` };
  }

  // Expiry & short-lived TTL enforcement
  const hasExp = typeof claims.exp === "number" && Number.isFinite(claims.exp) && claims.exp > 0;
  if (opts.requireExpiry && !hasExp) {
    return { valid: false, reason: "Agent identity token missing mandatory finite exp claim" };
  }
  if (hasExp) {
    if ((claims.exp as number) <= nowSec) {
      return { valid: false, reason: `Agent identity token expired at epoch ${claims.exp}` };
    }
    if (opts.requireExpiry) {
      const iat = typeof claims.iat === "number" && Number.isFinite(claims.iat) && claims.iat > 0 ? claims.iat : nowSec;
      const ttl = (claims.exp as number) - iat;
      if (ttl <= 0 || ttl > maxTtl) {
        return {
          valid: false,
          reason: `Agent identity token lifetime (${ttl}s) exceeds maximum allowed TTL (${maxTtl}s)`,
        };
      }
    }
  }

  // Issuer & audience scoping
  if (opts.expectedIssuer) {
    if (!claims.iss || claims.iss !== opts.expectedIssuer) {
      return {
        valid: false,
        reason: `Agent identity token issuer "${claims.iss ?? ""}" does not match expected "${opts.expectedIssuer}"`,
      };
    }
  }
  if (opts.expectedAudience) {
    if (!claims.aud || claims.aud !== opts.expectedAudience) {
      return {
        valid: false,
        reason: `Agent identity token audience "${claims.aud ?? ""}" does not match expected "${opts.expectedAudience}"`,
      };
    }
  }

  // Revocation check via jti
  if (opts.isRevoked) {
    if (opts.requireExpiry && (!claims.jti || !claims.jti.trim())) {
      return { valid: false, reason: "Agent identity token missing required jti claim for revocation enforcement" };
    }
    if (claims.jti && opts.isRevoked(claims.jti)) {
      return { valid: false, reason: `Agent identity token "${claims.jti}" has been revoked` };
    }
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
