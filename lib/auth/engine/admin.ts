import { portaDaAplicacao, type Db } from "@/lib/db";
import { hashPassword } from "@/lib/auth/engine/password";
import { revokeAllUserSessions } from "@/lib/auth/engine/sessions";
import { mapUserRow, type EngineUser, type RawUserRow } from "@/lib/auth/engine/types";

const USER_COLUMNS = `id, email, email_confirmed_at, raw_user_meta_data, raw_app_meta_data,
  last_sign_in_at, banned_until, created_at, updated_at`;

export interface AdminUserResult {
  user: EngineUser | null;
  error: "email_exists" | "not_found" | "unknown" | null;
  message?: string;
}

export interface AdminListUsersResult {
  users: EngineUser[];
  total: number;
  page: number;
  perPage: number;
}

function isUniqueViolation(err: unknown): boolean {
  return typeof err === "object" && err !== null && "code" in err && (err as { code?: unknown }).code === "23505";
}

export async function getUserById(userId: string, db?: Db): Promise<EngineUser | null> {
  const targetDb = db ?? portaDaAplicacao();
  const row = await targetDb.queryOne<RawUserRow>(
    `select ${USER_COLUMNS}
       from auth.users
      where id = $1
      limit 1`,
    [userId],
  );
  return row ? mapUserRow(row) : null;
}

export async function getUserByEmail(email: string, db?: Db): Promise<EngineUser | null> {
  const targetDb = db ?? portaDaAplicacao();
  const row = await targetDb.queryOne<RawUserRow>(
    `select ${USER_COLUMNS}
       from auth.users
      where lower(email) = lower($1)
      limit 1`,
    [email.trim()],
  );
  return row ? mapUserRow(row) : null;
}

export async function listUsers(
  params: { page?: number; perPage?: number; q?: string } = {},
  db?: Db,
): Promise<AdminListUsersResult> {
  const targetDb = db ?? portaDaAplicacao();
  const page = Math.max(1, Math.trunc(params.page ?? 1));
  const perPage = Math.min(200, Math.max(1, Math.trunc(params.perPage ?? 50)));
  const offset = (page - 1) * perPage;
  const search = params.q?.trim();

  if (search) {
    const pattern = `%${search}%`;
    const [rows, countRow] = await Promise.all([
      targetDb.query<RawUserRow>(
        `select ${USER_COLUMNS}
           from auth.users
          where email ilike $1
             or coalesce(raw_user_meta_data ->> 'full_name', '') ilike $1
          order by created_at desc, id asc
          limit $2 offset $3`,
        [pattern, perPage, offset],
      ),
      targetDb.queryOne<{ total: string | number }>(
        `select count(*)::int as total
           from auth.users
          where email ilike $1
             or coalesce(raw_user_meta_data ->> 'full_name', '') ilike $1`,
        [pattern],
      ),
    ]);
    return {
      users: rows.map(mapUserRow),
      total: Number(countRow?.total ?? 0),
      page,
      perPage,
    };
  }

  const [rows, countRow] = await Promise.all([
    targetDb.query<RawUserRow>(
      `select ${USER_COLUMNS}
         from auth.users
        order by created_at desc, id asc
        limit $1 offset $2`,
      [perPage, offset],
    ),
    targetDb.queryOne<{ total: string | number }>(
      `select count(*)::int as total
         from auth.users`,
    ),
  ]);

  return {
    users: rows.map(mapUserRow),
    total: Number(countRow?.total ?? 0),
    page,
    perPage,
  };
}

export async function createUser(
  params: {
    email: string;
    password?: string;
    emailConfirm?: boolean;
    userMetadata?: Record<string, unknown>;
    appMetadata?: Record<string, unknown>;
  },
  db?: Db,
): Promise<AdminUserResult> {
  const targetDb = db ?? portaDaAplicacao();
  const normalizedEmail = params.email.trim().toLowerCase();
  const encryptedPassword = params.password ? await hashPassword(params.password) : null;
  const emailConfirmedAt = params.emailConfirm ? new Date().toISOString() : null;

  try {
    const row = await targetDb.queryOne<RawUserRow>(
      `insert into auth.users (
         email,
         encrypted_password,
         email_confirmed_at,
         raw_user_meta_data,
         raw_app_meta_data
       )
       values ($1, $2, $3, $4::jsonb, $5::jsonb)
       returning ${USER_COLUMNS}`,
      [
        normalizedEmail,
        encryptedPassword,
        emailConfirmedAt,
        JSON.stringify(params.userMetadata ?? {}),
        JSON.stringify(params.appMetadata ?? {}),
      ],
    );
    return { user: row ? mapUserRow(row) : null, error: null };
  } catch (err) {
    if (isUniqueViolation(err)) {
      return { user: null, error: "email_exists", message: "E-mail já cadastrado" };
    }
    return {
      user: null,
      error: "unknown",
      message: err instanceof Error ? err.message : String(err),
    };
  }
}

export async function updateUserById(
  userId: string,
  params: {
    email?: string;
    password?: string;
    emailConfirm?: boolean;
    userMetadata?: Record<string, unknown>;
    appMetadata?: Record<string, unknown>;
    bannedUntil?: string | null;
  },
  db?: Db,
): Promise<AdminUserResult> {
  const targetDb = db ?? portaDaAplicacao();
  const sets: string[] = [];
  const values: unknown[] = [];

  if (params.email !== undefined) {
    values.push(params.email.trim().toLowerCase());
    sets.push(`email = $${values.length}`);
  }
  if (params.password !== undefined) {
    values.push(await hashPassword(params.password));
    sets.push(`encrypted_password = $${values.length}`);
  }
  if (params.emailConfirm === true) {
    sets.push(`email_confirmed_at = coalesce(email_confirmed_at, now())`);
  } else if (params.emailConfirm === false) {
    sets.push(`email_confirmed_at = null`);
  }
  if (params.userMetadata !== undefined) {
    values.push(JSON.stringify(params.userMetadata));
    sets.push(`raw_user_meta_data = coalesce(raw_user_meta_data, '{}'::jsonb) || $${values.length}::jsonb`);
  }
  if (params.appMetadata !== undefined) {
    values.push(JSON.stringify(params.appMetadata));
    sets.push(`raw_app_meta_data = coalesce(raw_app_meta_data, '{}'::jsonb) || $${values.length}::jsonb`);
  }
  if (params.bannedUntil !== undefined) {
    values.push(params.bannedUntil);
    sets.push(`banned_until = $${values.length}`);
  }

  sets.push(`updated_at = now()`);
  values.push(userId);

  try {
    const row = await targetDb.queryOne<RawUserRow>(
      `update auth.users
          set ${sets.join(", ")}
        where id = $${values.length}
        returning ${USER_COLUMNS}`,
      values,
    );
    if (!row) return { user: null, error: "not_found" };
    return { user: mapUserRow(row), error: null };
  } catch (err) {
    if (isUniqueViolation(err)) {
      return { user: null, error: "email_exists", message: "E-mail já cadastrado" };
    }
    return {
      user: null,
      error: "unknown",
      message: err instanceof Error ? err.message : String(err),
    };
  }
}

export async function deleteUser(userId: string, db?: Db): Promise<{ ok: boolean; error?: string }> {
  const targetDb = db ?? portaDaAplicacao();
  try {
    await revokeAllUserSessions(userId, targetDb);
    await targetDb.query(`delete from auth.users where id = $1`, [userId]);
    return { ok: true };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export const adminAuth = {
  getUserById,
  getUserByEmail,
  listUsers,
  createUser,
  updateUserById,
  deleteUser,
};
