// @vitest-environment node
import { describe, expect, it, vi } from "vitest";

import type { Db } from "@/lib/db";
import { signAccessToken, signRefreshToken } from "@/lib/auth/engine/jwt";
import {
  createSession,
  revokeAllUserSessions,
  revokeSession,
  rotateSession,
  validateAccessTokenSession,
} from "@/lib/auth/engine/sessions";

const SECRET = "test-secret-with-more-than-32-characters-123456";
const USER_ID = "11111111-1111-4111-8111-111111111111";
const SESSION_ID = "22222222-2222-4222-8222-222222222222";
const NEW_SESSION_ID = "33333333-3333-4333-8333-333333333333";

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
        .mockResolvedValueOnce({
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
        }),
    };

    const created = await createSession(USER_ID, { db });
    expect(created.id).toBe(SESSION_ID);

    const { token } = await signAccessToken({ userId: USER_ID, sessionId: SESSION_ID, secret: SECRET });
    const validated = await validateAccessTokenSession(token, { db, secret: SECRET });
    expect(validated?.user.email).toBe("user@example.com");
    expect(validated?.session.id).toBe(SESSION_ID);
  });

  it("rotaciona refresh token atomicamente e recusa reuso", async () => {
    const nowIso = new Date().toISOString();
    const refresh = await signRefreshToken({ userId: USER_ID, sessionId: SESSION_ID, secret: SECRET });

    const queryOne = vi
      .fn()
      // 1ª rotação: revoga sessão antiga
      .mockResolvedValueOnce({ id: SESSION_ID, user_id: USER_ID, aal: "aal1" })
      // busca usuário ativo
      .mockResolvedValueOnce({
        id: USER_ID,
        email: "user@example.com",
        email_confirmed_at: nowIso,
        raw_user_meta_data: {},
        raw_app_meta_data: {},
        last_sign_in_at: nowIso,
        banned_until: null,
        created_at: nowIso,
        updated_at: nowIso,
      })
      // cria nova sessão
      .mockResolvedValueOnce({
        id: NEW_SESSION_ID,
        user_id: USER_ID,
        aal: "aal1",
        not_after: null,
        revoked_at: null,
        created_at: nowIso,
        updated_at: nowIso,
      })
      // 2ª rotação com mesmo refresh token: já revogado
      .mockResolvedValueOnce(null);

    const db: Db = { query: vi.fn(async () => []), queryOne };

    const rotated = await rotateSession(refresh.token, { db, secret: SECRET });
    expect(rotated?.session.id).toBe(NEW_SESSION_ID);
    expect(rotated?.tokens.session_id).toBe(NEW_SESSION_ID);

    const replay = await rotateSession(refresh.token, { db, secret: SECRET });
    expect(replay).toBeNull();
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
