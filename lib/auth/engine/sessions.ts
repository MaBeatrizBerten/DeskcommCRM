import { portaDaAplicacao, type Db } from "@/lib/db";
import { REFRESH_TOKEN_TTL_SEC } from "@/lib/auth/engine/cookies";
import {
  signAccessToken,
  signRefreshToken,
  verifyAccessToken,
  verifyRefreshToken,
} from "@/lib/auth/engine/jwt";
import {
  mapSessionRow,
  mapUserRow,
  normalizeAal,
  type AccessTokenClaims,
  type AuthTokenPair,
  type EngineAal,
  type EngineSession,
  type EngineUser,
  type RawSessionRow,
  type RawUserRow,
} from "@/lib/auth/engine/types";

const SESSION_COLUMNS = "id, user_id, aal, not_after, revoked_at, created_at, updated_at";

interface JoinedSessionUserRow {
  session_id: string;
  session_user_id: string;
  session_aal: string | null;
  session_not_after: Date | string | null;
  session_revoked_at: Date | string | null;
  session_created_at: Date | string;
  session_updated_at: Date | string;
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

export async function createSession(
  userId: string,
  opts: { aal?: EngineAal; ttlSec?: number; db?: Db } = {},
): Promise<EngineSession> {
  const db = opts.db ?? portaDaAplicacao();
  const aal = opts.aal ?? "aal1";
  const ttlSec = opts.ttlSec ?? REFRESH_TOKEN_TTL_SEC;

  const row = await db.queryOne<RawSessionRow>(
    `insert into auth.sessions (user_id, aal, not_after)
     values ($1, $2, now() + ($3 * interval '1 second'))
     returning ${SESSION_COLUMNS}`,
    [userId, aal, ttlSec],
  );
  if (!row) {
    throw new Error("auth_session_create_failed");
  }
  return mapSessionRow(row);
}

export async function issueTokenPair(
  userId: string,
  session: EngineSession,
  secret?: string,
): Promise<AuthTokenPair> {
  const [access, refresh] = await Promise.all([
    signAccessToken({
      userId,
      sessionId: session.id,
      aal: session.aal,
      secret,
    }),
    signRefreshToken({
      userId,
      sessionId: session.id,
      secret,
    }),
  ]);

  return {
    access_token: access.token,
    refresh_token: refresh.token,
    expires_at: access.expiresAt,
    session_id: session.id,
  };
}

export async function getActiveSession(
  sessionId: string,
  userId?: string,
  db?: Db,
): Promise<EngineSession | null> {
  const targetDb = db ?? portaDaAplicacao();
  const row = userId
    ? await targetDb.queryOne<RawSessionRow>(
        `select ${SESSION_COLUMNS}
           from auth.sessions
          where id = $1
            and user_id = $2
            and revoked_at is null
            and (not_after is null or not_after > now())
          limit 1`,
        [sessionId, userId],
      )
    : await targetDb.queryOne<RawSessionRow>(
        `select ${SESSION_COLUMNS}
           from auth.sessions
          where id = $1
            and revoked_at is null
            and (not_after is null or not_after > now())
          limit 1`,
        [sessionId],
      );

  return row ? mapSessionRow(row) : null;
}

export async function validateAccessTokenSession(
  accessToken: string,
  opts: { db?: Db; secret?: string } = {},
): Promise<{ user: EngineUser; session: EngineSession; claims: AccessTokenClaims } | null> {
  const claims = await verifyAccessToken(accessToken, opts.secret);
  if (!claims) return null;

  const db = opts.db ?? portaDaAplicacao();
  const row = await db.queryOne<JoinedSessionUserRow>(
    `select s.id as session_id,
            s.user_id as session_user_id,
            s.aal as session_aal,
            s.not_after as session_not_after,
            s.revoked_at as session_revoked_at,
            s.created_at as session_created_at,
            s.updated_at as session_updated_at,
            u.id,
            u.email,
            u.email_confirmed_at,
            u.raw_user_meta_data,
            u.raw_app_meta_data,
            u.last_sign_in_at,
            u.banned_until,
            u.created_at,
            u.updated_at
       from auth.sessions s
       join auth.users u on u.id = s.user_id
      where s.id = $1
        and s.user_id = $2
        and s.revoked_at is null
        and (s.not_after is null or s.not_after > now())
        and (u.banned_until is null or u.banned_until <= now())
      limit 1`,
    [claims.session_id, claims.sub],
  );

  if (!row) return null;

  const session = mapSessionRow({
    id: row.session_id,
    user_id: row.session_user_id,
    aal: row.session_aal,
    not_after: row.session_not_after,
    revoked_at: row.session_revoked_at,
    created_at: row.session_created_at,
    updated_at: row.session_updated_at,
  });

  const user = mapUserRow(row);
  return { user, session, claims };
}

export async function rotateSession(
  refreshToken: string,
  opts: { db?: Db; secret?: string } = {},
): Promise<{ user: EngineUser; session: EngineSession; tokens: AuthTokenPair } | null> {
  const claims = await verifyRefreshToken(refreshToken, opts.secret);
  if (!claims) return null;

  const db = opts.db ?? portaDaAplicacao();

  const revoked = await db.queryOne<{ id: string; user_id: string; aal: string | null }>(
    `update auth.sessions
        set revoked_at = now(),
            updated_at = now()
      where id = $1
        and user_id = $2
        and revoked_at is null
        and (not_after is null or not_after > now())
      returning id, user_id, aal`,
    [claims.session_id, claims.sub],
  );
  if (!revoked) return null;

  const userRow = await db.queryOne<RawUserRow>(
    `select id, email, email_confirmed_at, raw_user_meta_data, raw_app_meta_data,
            last_sign_in_at, banned_until, created_at, updated_at
       from auth.users
      where id = $1
        and (banned_until is null or banned_until <= now())
      limit 1`,
    [revoked.user_id],
  );
  if (!userRow) return null;

  const user = mapUserRow(userRow);
  const session = await createSession(user.id, { aal: normalizeAal(revoked.aal), db });
  const tokens = await issueTokenPair(user.id, session, opts.secret);

  return { user, session, tokens };
}

export async function revokeSession(sessionId: string, db?: Db): Promise<void> {
  const targetDb = db ?? portaDaAplicacao();
  await targetDb.query(
    `update auth.sessions
        set revoked_at = now(),
            updated_at = now()
      where id = $1
        and revoked_at is null`,
    [sessionId],
  );
}

export async function revokeAllUserSessions(userId: string, db?: Db): Promise<void> {
  const targetDb = db ?? portaDaAplicacao();
  await targetDb.query(
    `update auth.sessions
        set revoked_at = now(),
            updated_at = now()
      where user_id = $1
        and revoked_at is null`,
    [userId],
  );
}
