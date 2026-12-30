import { SignJWT, jwtVerify } from "jose";

import { ACCESS_TOKEN_TTL_SEC, REFRESH_TOKEN_TTL_SEC } from "@/lib/auth/engine/cookies";
import {
  normalizeAal,
  type AccessTokenClaims,
  type EngineAal,
  type RefreshTokenClaims,
} from "@/lib/auth/engine/types";

const ISSUER = "crm-auth";
const MIN_SECRET_LENGTH = 32;

function resolveSecretBytes(secretOverride?: string): Uint8Array {
  const raw = (secretOverride ?? process.env.AUTH_JWT_SECRET ?? "").trim();
  if (raw.length < MIN_SECRET_LENGTH) {
    throw new Error("AUTH_JWT_SECRET ausente ou menor que 32 caracteres");
  }
  return new TextEncoder().encode(raw);
}

export async function signAccessToken(params: {
  userId: string;
  sessionId: string;
  aal?: EngineAal;
  ttlSec?: number;
  secret?: string;
}): Promise<{ token: string; expiresAt: number }> {
  const key = resolveSecretBytes(params.secret);
  const nowSec = Math.floor(Date.now() / 1000);
  const ttl = params.ttlSec ?? ACCESS_TOKEN_TTL_SEC;
  const expiresAt = nowSec + ttl;

  const token = await new SignJWT({
    session_id: params.sessionId,
    aal: params.aal ?? "aal1",
    role: "authenticated",
    typ: "access",
  })
    .setProtectedHeader({ alg: "HS256", typ: "JWT" })
    .setIssuer(ISSUER)
    .setSubject(params.userId)
    .setIssuedAt(nowSec)
    .setExpirationTime(expiresAt)
    .sign(key);

  return { token, expiresAt };
}

export async function verifyAccessToken(
  token: string,
  secret?: string,
): Promise<AccessTokenClaims | null> {
  if (!token) return null;
  let key: Uint8Array;
  try {
    key = resolveSecretBytes(secret);
  } catch {
    return null;
  }

  try {
    const { payload } = await jwtVerify(token, key, {
      algorithms: ["HS256"],
      issuer: ISSUER,
    });
    if (payload.typ !== "access" || payload.role !== "authenticated") return null;
    if (typeof payload.sub !== "string" || !payload.sub) return null;
    if (typeof payload.session_id !== "string" || !payload.session_id) return null;
    if (typeof payload.exp !== "number" || typeof payload.iat !== "number") return null;

    return {
      sub: payload.sub,
      session_id: payload.session_id,
      aal: normalizeAal(typeof payload.aal === "string" ? payload.aal : undefined),
      role: "authenticated",
      typ: "access",
      exp: payload.exp,
      iat: payload.iat,
    };
  } catch {
    return null;
  }
}

export async function signRefreshToken(params: {
  userId: string;
  sessionId: string;
  ttlSec?: number;
  secret?: string;
}): Promise<{ token: string; expiresAt: number }> {
  const key = resolveSecretBytes(params.secret);
  const nowSec = Math.floor(Date.now() / 1000);
  const ttl = params.ttlSec ?? REFRESH_TOKEN_TTL_SEC;
  const expiresAt = nowSec + ttl;

  const token = await new SignJWT({
    session_id: params.sessionId,
    typ: "refresh",
  })
    .setProtectedHeader({ alg: "HS256", typ: "JWT" })
    .setIssuer(ISSUER)
    .setSubject(params.userId)
    .setIssuedAt(nowSec)
    .setExpirationTime(expiresAt)
    .sign(key);

  return { token, expiresAt };
}

export async function verifyRefreshToken(
  token: string,
  secret?: string,
): Promise<RefreshTokenClaims | null> {
  if (!token) return null;
  let key: Uint8Array;
  try {
    key = resolveSecretBytes(secret);
  } catch {
    return null;
  }

  try {
    const { payload } = await jwtVerify(token, key, {
      algorithms: ["HS256"],
      issuer: ISSUER,
    });
    if (payload.typ !== "refresh") return null;
    if (typeof payload.sub !== "string" || !payload.sub) return null;
    if (typeof payload.session_id !== "string" || !payload.session_id) return null;
    if (typeof payload.exp !== "number" || typeof payload.iat !== "number") return null;

    return {
      sub: payload.sub,
      session_id: payload.session_id,
      typ: "refresh",
      exp: payload.exp,
      iat: payload.iat,
    };
  } catch {
    return null;
  }
}

/**
 * Gera um JWT interno `service_role` para chamadas server-side ao PostgREST (Fase 3).
 */
export async function signServiceRoleJwt(
  opts: { ttlSec?: number; secret?: string } = {},
): Promise<string> {
  const key = resolveSecretBytes(opts.secret);
  const nowSec = Math.floor(Date.now() / 1000);
  const ttl = opts.ttlSec ?? 300;

  return new SignJWT({ role: "service_role" })
    .setProtectedHeader({ alg: "HS256", typ: "JWT" })
    .setIssuer(ISSUER)
    .setIssuedAt(nowSec)
    .setExpirationTime(nowSec + ttl)
    .sign(key);
}
