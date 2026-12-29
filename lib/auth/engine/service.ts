import { cookies } from "next/headers";

import { portaDaAplicacao, type Db } from "@/lib/db";
import { createUser, deleteUser } from "@/lib/auth/engine/admin";
import { readAuthTokensFromCookies } from "@/lib/auth/engine/cookies";
import { sendAuthAccessEmail } from "@/lib/auth/engine/email";
import { hashPassword, verifyDummyPassword, verifyPassword } from "@/lib/auth/engine/password";
import {
  createSession,
  issueTokenPair,
  revokeAllUserSessions,
  revokeSession,
  validateAccessTokenSession,
} from "@/lib/auth/engine/sessions";
import { consumeVerificationToken, createVerificationToken } from "@/lib/auth/engine/tokens";
import {
  mapUserRow,
  type AccessTokenClaims,
  type AuthTokenPair,
  type EngineSession,
  type EngineUser,
  type RawUserRow,
} from "@/lib/auth/engine/types";

interface RawUserWithPasswordRow extends RawUserRow {
  encrypted_password: string | null;
}

export interface AuthenticatedContext {
  user: EngineUser;
  session: EngineSession;
  claims: AccessTokenClaims;
}

export type SignInServiceResult =
  | { ok: true; user: EngineUser; session: EngineSession; tokens: AuthTokenPair }
  | { ok: false; error: "invalid_credentials" | "email_not_confirmed" };

export type SignUpServiceResult =
  | {
      ok: true;
      alreadyExists: boolean;
      sessionCreated: boolean;
      user?: EngineUser;
      session?: EngineSession;
      tokens?: AuthTokenPair;
    }
  | {
      ok: false;
      error: "signup_failed" | "email_unavailable";
      reason?: string;
    };

export type VerifyTokenServiceResult =
  | { ok: true; user: EngineUser; session: EngineSession; tokens: AuthTokenPair }
  | { ok: false; error: "invalid_or_expired" };

export type RequestPasswordResetServiceResult =
  | { ok: true }
  | { ok: false; error: "email_unavailable" | "send_failed"; reason?: string };

export type UpdatePasswordServiceResult =
  | { ok: true }
  | { ok: false; error: "same_password" | "user_not_found" | "update_failed"; reason?: string };

function isBanned(bannedUntil: string | null): boolean {
  if (!bannedUntil) return false;
  const ts = Date.parse(bannedUntil);
  return Number.isFinite(ts) && ts > Date.now();
}

export async function getSessionFromCookies(
  cookieList: ReadonlyArray<{ name: string; value: string }>,
  opts: { db?: Db; secret?: string } = {},
): Promise<AuthenticatedContext | null> {
  const { accessToken } = readAuthTokensFromCookies(cookieList);
  if (!accessToken) return null;
  return validateAccessTokenSession(accessToken, opts);
}

export async function getSessionFromServerCookies(
  opts: { db?: Db; secret?: string } = {},
): Promise<AuthenticatedContext | null> {
  try {
    const store = await cookies();
    return await getSessionFromCookies(store.getAll(), opts);
  } catch {
    return null;
  }
}

export async function signInWithPassword(
  params: { email: string; password: string },
  opts: { db?: Db; secret?: string } = {},
): Promise<SignInServiceResult> {
  const db = opts.db ?? portaDaAplicacao();
  const normalizedEmail = params.email.trim().toLowerCase();

  const row = await db.queryOne<RawUserWithPasswordRow>(
    `select id, email, encrypted_password, email_confirmed_at,
            raw_user_meta_data, raw_app_meta_data,
            last_sign_in_at, banned_until, created_at, updated_at
       from auth.users
      where lower(email) = $1
      limit 1`,
    [normalizedEmail],
  );

  if (!row || !row.encrypted_password) {
    await verifyDummyPassword(params.password);
    return { ok: false, error: "invalid_credentials" };
  }

  const valid = await verifyPassword(params.password, row.encrypted_password);
  if (!valid) {
    return { ok: false, error: "invalid_credentials" };
  }

  const user = mapUserRow(row);
  if (isBanned(user.banned_until)) {
    return { ok: false, error: "invalid_credentials" };
  }

  if (!user.email_confirmed_at) {
    return { ok: false, error: "email_not_confirmed" };
  }

  await db.query(
    `update auth.users
        set last_sign_in_at = now(),
            updated_at = now()
      where id = $1`,
    [user.id],
  );

  const session = await createSession(user.id, { aal: "aal1", db });
  const tokens = await issueTokenPair(user.id, session, opts.secret);

  return { ok: true, user, session, tokens };
}

export async function signUp(
  params: {
    email: string;
    password: string;
    userMetadata?: Record<string, unknown>;
    origin: string;
    autoConfirm?: boolean;
  },
  opts: { db?: Db; secret?: string } = {},
): Promise<SignUpServiceResult> {
  const db = opts.db ?? portaDaAplicacao();
  const normalizedEmail = params.email.trim().toLowerCase();

  const existing = await db.queryOne<{ id: string }>(
    `select id from auth.users where lower(email) = $1 limit 1`,
    [normalizedEmail],
  );
  if (existing) {
    return { ok: true, alreadyExists: true, sessionCreated: false };
  }

  const autoConfirm = Boolean(params.autoConfirm);
  const created = await createUser(
    {
      email: normalizedEmail,
      password: params.password,
      emailConfirm: autoConfirm,
      userMetadata: params.userMetadata ?? {},
    },
    db,
  );

  if (created.error === "email_exists") {
    return { ok: true, alreadyExists: true, sessionCreated: false };
  }
  if (created.error || !created.user) {
    return { ok: false, error: "signup_failed", reason: created.message };
  }

  if (autoConfirm) {
    const session = await createSession(created.user.id, { aal: "aal1", db });
    const tokens = await issueTokenPair(created.user.id, session, opts.secret);
    return {
      ok: true,
      alreadyExists: false,
      sessionCreated: true,
      user: created.user,
      session,
      tokens,
    };
  }

  const token = await createVerificationToken({
    userId: created.user.id,
    email: normalizedEmail,
    type: "signup",
    db,
  });

  const sent = await sendAuthAccessEmail({
    to: normalizedEmail,
    type: "signup",
    rawToken: token.rawToken,
    origin: params.origin,
  });

  if (!sent.ok) {
    await deleteUser(created.user.id, db);
    return {
      ok: false,
      error: "email_unavailable",
      reason: sent.error ?? sent.details ?? "email_send_failed",
    };
  }

  return {
    ok: true,
    alreadyExists: false,
    sessionCreated: false,
    user: created.user,
  };
}

export async function verifyToken(
  params: { token: string; type: "signup" | "recovery" },
  opts: { db?: Db; secret?: string } = {},
): Promise<VerifyTokenServiceResult> {
  const db = opts.db ?? portaDaAplicacao();
  const consumed = await consumeVerificationToken(params.token, params.type, db);
  if (!consumed) {
    return { ok: false, error: "invalid_or_expired" };
  }

  const row = await db.queryOne<RawUserRow>(
    `update auth.users
        set email_confirmed_at = coalesce(email_confirmed_at, now()),
            last_sign_in_at = now(),
            updated_at = now()
      where id = $1
        and (banned_until is null or banned_until <= now())
      returning id, email, email_confirmed_at, raw_user_meta_data, raw_app_meta_data,
                last_sign_in_at, banned_until, created_at, updated_at`,
    [consumed.user_id],
  );
  if (!row) {
    return { ok: false, error: "invalid_or_expired" };
  }

  const user = mapUserRow(row);
  const session = await createSession(user.id, { aal: "aal1", db });
  const tokens = await issueTokenPair(user.id, session, opts.secret);

  return { ok: true, user, session, tokens };
}

export async function requestPasswordReset(
  params: { email: string; origin: string },
  opts: { db?: Db } = {},
): Promise<RequestPasswordResetServiceResult> {
  const db = opts.db ?? portaDaAplicacao();
  const normalizedEmail = params.email.trim().toLowerCase();

  const row = await db.queryOne<{ id: string; banned_until: Date | string | null }>(
    `select id, banned_until
       from auth.users
      where lower(email) = $1
      limit 1`,
    [normalizedEmail],
  );

  // Anti-enumeração: resposta idêntica para e-mail inexistente ou conta banida.
  if (!row || isBanned(row.banned_until instanceof Date ? row.banned_until.toISOString() : row.banned_until)) {
    return { ok: true };
  }

  const token = await createVerificationToken({
    userId: row.id,
    email: normalizedEmail,
    type: "recovery",
    db,
  });

  const sent = await sendAuthAccessEmail({
    to: normalizedEmail,
    type: "recovery",
    rawToken: token.rawToken,
    origin: params.origin,
  });

  if (!sent.ok) {
    return {
      ok: false,
      error: sent.error === "not_configured" ? "email_unavailable" : "send_failed",
      reason: sent.error ?? sent.details,
    };
  }

  return { ok: true };
}

export async function updatePassword(
  params: { userId: string; newPassword: string; rejectSamePassword?: boolean },
  opts: { db?: Db } = {},
): Promise<UpdatePasswordServiceResult> {
  const db = opts.db ?? portaDaAplicacao();

  const current = await db.queryOne<{ id: string; encrypted_password: string | null }>(
    `select id, encrypted_password
       from auth.users
      where id = $1
      limit 1`,
    [params.userId],
  );
  if (!current) {
    return { ok: false, error: "user_not_found" };
  }

  const rejectSame = params.rejectSamePassword ?? true;
  if (rejectSame && current.encrypted_password) {
    const isSame = await verifyPassword(params.newPassword, current.encrypted_password);
    if (isSame) {
      return { ok: false, error: "same_password" };
    }
  }

  try {
    const passwordHash = await hashPassword(params.newPassword);
    await db.query(
      `update auth.users
          set encrypted_password = $1,
              updated_at = now()
        where id = $2`,
      [passwordHash, params.userId],
    );
    return { ok: true };
  } catch (err) {
    return {
      ok: false,
      error: "update_failed",
      reason: err instanceof Error ? err.message : String(err),
    };
  }
}

export async function updateUserMetadata(
  params: { userId: string; data: Record<string, unknown> },
  opts: { db?: Db } = {},
): Promise<{ ok: boolean; error?: string }> {
  const db = opts.db ?? portaDaAplicacao();
  try {
    await db.query(
      `update auth.users
          set raw_user_meta_data = coalesce(raw_user_meta_data, '{}'::jsonb) || $1::jsonb,
              updated_at = now()
        where id = $2`,
      [JSON.stringify(params.data), params.userId],
    );
    return { ok: true };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
}

export async function signOut(
  params: { sessionId?: string | null; userId?: string | null; scope?: "local" | "global" },
  opts: { db?: Db } = {},
): Promise<void> {
  const db = opts.db ?? portaDaAplicacao();
  if (params.scope === "global" && params.userId) {
    await revokeAllUserSessions(params.userId, db);
    return;
  }
  if (params.sessionId) {
    await revokeSession(params.sessionId, db);
  }
}

export async function signOutEverywhere(
  userId: string,
  opts: { db?: Db } = {},
): Promise<void> {
  await revokeAllUserSessions(userId, opts.db ?? portaDaAplicacao());
}
