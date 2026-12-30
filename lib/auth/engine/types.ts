export type EngineAal = "aal1" | "aal2";

export type VerificationTokenType = "signup" | "recovery" | "email_change" | "invite";

export interface EngineUser {
  id: string;
  email: string;
  email_confirmed_at: string | null;
  user_metadata: Record<string, unknown>;
  app_metadata: Record<string, unknown>;
  last_sign_in_at: string | null;
  banned_until: string | null;
  created_at: string;
  updated_at: string;
}

export interface EngineSession {
  id: string;
  user_id: string;
  aal: EngineAal;
  not_after: string | null;
  revoked_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface AuthTokenPair {
  access_token: string;
  refresh_token: string;
  /** Expiração do access token em epoch seconds. */
  expires_at: number;
  session_id: string;
}

export interface AccessTokenClaims {
  sub: string;
  session_id: string;
  aal: EngineAal;
  role: "authenticated";
  typ: "access";
  exp: number;
  iat: number;
}

export interface RefreshTokenClaims {
  sub: string;
  session_id: string;
  typ: "refresh";
  exp: number;
  iat: number;
}

export interface RawUserRow {
  id: string;
  email: string | null;
  email_confirmed_at: Date | string | null;
  raw_user_meta_data: unknown;
  raw_app_meta_data: unknown;
  last_sign_in_at: Date | string | null;
  banned_until: Date | string | null;
  created_at: Date | string;
  updated_at: Date | string;
}

export interface RawSessionRow {
  id: string;
  user_id: string;
  aal: string | null;
  not_after: Date | string | null;
  revoked_at: Date | string | null;
  created_at: Date | string;
  updated_at: Date | string;
}

function toIso(value: Date | string | null | undefined): string | null {
  if (!value) return null;
  if (value instanceof Date) return value.toISOString();
  return String(value);
}

function asRecord(value: unknown): Record<string, unknown> {
  if (value && typeof value === "object" && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return {};
}

export function normalizeAal(value: string | null | undefined): EngineAal {
  return value === "aal2" ? "aal2" : "aal1";
}

export function mapUserRow(row: RawUserRow): EngineUser {
  return {
    id: row.id,
    email: row.email ?? "",
    email_confirmed_at: toIso(row.email_confirmed_at),
    user_metadata: asRecord(row.raw_user_meta_data),
    app_metadata: asRecord(row.raw_app_meta_data),
    last_sign_in_at: toIso(row.last_sign_in_at),
    banned_until: toIso(row.banned_until),
    created_at: toIso(row.created_at) ?? new Date(0).toISOString(),
    updated_at: toIso(row.updated_at) ?? new Date(0).toISOString(),
  };
}

export function mapSessionRow(row: RawSessionRow): EngineSession {
  return {
    id: row.id,
    user_id: row.user_id,
    aal: normalizeAal(row.aal),
    not_after: toIso(row.not_after),
    revoked_at: toIso(row.revoked_at),
    created_at: toIso(row.created_at) ?? new Date(0).toISOString(),
    updated_at: toIso(row.updated_at) ?? new Date(0).toISOString(),
  };
}
