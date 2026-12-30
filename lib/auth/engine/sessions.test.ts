// @vitest-environment node
import { describe, expect, it, vi } from "vitest";

import type { Db } from "@/lib/db";
import { signAccessToken, signRefreshToken } from "@/lib/auth/engine/jwt";
import {
  createSession,
  revokeAllUserSessions,
  revokeSession,
  rotateSession,
  rotateSessionDetailed,
  validateAccessTokenSession,
} from "@/lib/auth/engine/sessions";

const SECRET = "test-secret-with-more-than-32-characters-123456";
const USER_ID = "11111111-1111-4111-8111-111111111111";
const SESSION_ID = "22222222-2222-4222-8222-222222222222";
const NEW_SESSION_ID = "33333333-3333-4333-8333-333333333333";

function makeJoinedRow(nowIso: string, overrides: Record<string, unknown> = {}) {
  return {
    session_id: SESSION_ID,
    session_user_id: USER_ID,
    session_aal: "aal1",
    session_not_after: null,
    session_revoked_at: null,
    session_created_at: nowIso,
    session_updated_at: nowIso,
    id: USER_ID,
    email: "user@example.com",
    email_confirmed_at: nowIso,
    raw_user_meta_data: { full_name: "Ana" },
    raw_app_meta_data: {},
    last_sign_in_at: nowIso,
    banned_until: null,
    created_at: nowIso,
    updated_at: nowIso,
    ...overrides,
  };
}

describe("auth/engine/sessions", () => {
  it("cria sessão e valida access token contra auth.sessions", async () => {
    const nowIso = new Date().toISOString();
    const sessionRow = {
      id: SESSION_ID,
      user_id: USER_ID,
      aal: "aal1",
      not_after: null,
      revoked_at: null,
      created_at: nowIso,
      updated_at: nowIso,
    };
    const db: Db = {
      query: vi.fn(async () => []),
      queryOne: vi
        .fn()
        .mockResolvedValueOnce(sessionRow)
        .mockResolvedValueOnce(makeJoinedRow(nowIso)),
    };

    const created = await createSession(USER_ID, { db });
    expect(created.id).toBe(SESSION_ID);

    const { token } = await signAccessToken({ userId: USER_ID, sessionId: SESSION_ID, secret: SECRET });
    const validated = await validateAccessTokenSession(token, { db, secret: SECRET });
    expect(validated?.user.email).toBe("user@example.com");
    expect(validated?.session.id).toBe(SESSION_ID);
  });

  it("rotaciona refresh token em transação e recusa reuso fora da corrida", async () => {
    const nowIso = new Date().toISOString();
    const oldRevokedIso = new Date(Date.now() - 60_000).toISOString();
    const refresh = await signRefreshToken({ userId: USER_ID, sessionId: SESSION_ID, secret: SECRET });

    const queryOne = vi
      .fn()
      // 1ª rotação: SELECT ... FOR UPDATE OF s
      .mockResolvedValueOnce(makeJoinedRow(nowIso))
      // UPDATE auth.sessions SET revoked_at
      .mockResolvedValueOnce({ id: SESSION_ID })
      // INSERT nova sessão
      .mockResolvedValueOnce({
        id: NEW_SESSION_ID,
        user_id: USER_ID,
        aal: "aal1",
        not_after: null,
        revoked_at: null,
        created_at: nowIso,
        updated_at: nowIso,
      })
      // 2ª rotação: sessão já revogada há 60 s (fora da janela de corrida)
      .mockResolvedValueOnce(makeJoinedRow(nowIso, { session_revoked_at: oldRevokedIso }));

    const transaction = vi.fn(async <T>(fn: (tx: Db) => Promise<T>) => fn(db));
    const db: Db = { query: vi.fn(async () => []), queryOne, transaction };

    const rotated = await rotateSession(refresh.token, { db, secret: SECRET });
    expect(rotated?.session.id).toBe(NEW_SESSION_ID);
    expect(rotated?.tokens.session_id).toBe(NEW_SESSION_ID);
    expect(transaction).toHaveBeenCalledTimes(1);

    const replay = await rotateSessionDetailed(refresh.token, { db, secret: SECRET });
    expect(replay).toEqual({ ok: false, reason: "invalid" });
  });

  it("checa banned_until antes de revogar a sessão", async () => {
    const nowIso = new Date().toISOString();
    const bannedFuture = new Date(Date.now() + 3600_000).toISOString();
    const refresh = await signRefreshToken({ userId: USER_ID, sessionId: SESSION_ID, secret: SECRET });

    const queryOne = vi.fn().mockResolvedValueOnce(makeJoinedRow(nowIso, { banned_until: bannedFuture }));
    const db: Db = { query: vi.fn(async () => []), queryOne };

    const outcome = await rotateSessionDetailed(refresh.token, { db, secret: SECRET });
    expect(outcome).toEqual({ ok: false, reason: "banned" });
    expect(queryOne).toHaveBeenCalledTimes(1);
  });

  it("detecta perda de corrida em rotação concorrente recente", async () => {
    const nowIso = new Date().toISOString();
    const justRevoked = new Date(Date.now() - 2_000).toISOString();
    const refresh = await signRefreshToken({ userId: USER_ID, sessionId: SESSION_ID, secret: SECRET });

    const queryOne = vi
      .fn()
      .mockResolvedValueOnce(makeJoinedRow(nowIso, { session_revoked_at: justRevoked }))
      .mockResolvedValueOnce({ ok: 1 });
    const db: Db = { query: vi.fn(async () => []), queryOne };

    const outcome = await rotateSessionDetailed(refresh.token, { db, secret: SECRET });
    expect(outcome).toEqual({ ok: false, reason: "concurrent_race" });
  });

  it("propaga erro dentro de transaction para garantir rollback se emissão de token falhar", async () => {
    const nowIso = new Date().toISOString();
    const refresh = await signRefreshToken({ userId: USER_ID, sessionId: SESSION_ID, secret: SECRET });
    const rolledBack = vi.fn();

    const queryOne = vi
      .fn()
      .mockResolvedValueOnce(makeJoinedRow(nowIso))
      .mockResolvedValueOnce({ id: SESSION_ID })
      .mockRejectedValueOnce(new Error("insert_failed"));

    const db: Db = {
      query: vi.fn(async () => []),
      queryOne,
      transaction: async (fn) => {
        try {
          return await fn({ query: vi.fn(async () => []), queryOne });
        } catch (err) {
          rolledBack();
          throw err;
        }
      },
    };

    await expect(rotateSessionDetailed(refresh.token, { db, secret: SECRET })).rejects.toThrow(
      "insert_failed",
    );
    expect(rolledBack).toHaveBeenCalledTimes(1);
  });

  it("revoga sessão individual e todas as sessões do usuário", async () => {
    const query = vi.fn(async () => []);
    const db: Db = { query, queryOne: vi.fn(async () => null) };

    await revokeSession(SESSION_ID, db);
    await revokeAllUserSessions(USER_ID, db);

    expect(query).toHaveBeenCalledTimes(2);
    expect(query.mock.calls[0]?.[1]).toEqual([SESSION_ID]);
    expect(query.mock.calls[1]?.[1]).toEqual([USER_ID]);
  });
});
