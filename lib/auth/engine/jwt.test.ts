// @vitest-environment node
import { jwtVerify } from "jose";
import { describe, expect, it } from "vitest";

import {
  signAccessToken,
  signRefreshToken,
  signServiceRoleJwt,
  verifyAccessToken,
  verifyRefreshToken,
} from "@/lib/auth/engine/jwt";

const SECRET = "test-secret-with-more-than-32-characters-123456";
const USER_ID = "11111111-1111-4111-8111-111111111111";
const SESSION_ID = "22222222-2222-4222-8222-222222222222";

describe("auth/engine/jwt", () => {
  it("assina e valida access token com claims esperadas", async () => {
    const { token, expiresAt } = await signAccessToken({
      userId: USER_ID,
      sessionId: SESSION_ID,
      aal: "aal1",
      secret: SECRET,
    });

    const claims = await verifyAccessToken(token, SECRET);
    expect(claims).not.toBeNull();
    expect(claims?.sub).toBe(USER_ID);
    expect(claims?.session_id).toBe(SESSION_ID);
    expect(claims?.role).toBe("authenticated");
    expect(claims?.aal).toBe("aal1");
    expect(claims?.typ).toBe("access");
    expect(claims?.exp).toBe(expiresAt);
  });

  it("impede uso de refresh token como access token e vice-versa", async () => {
    const access = await signAccessToken({ userId: USER_ID, sessionId: SESSION_ID, secret: SECRET });
    const refresh = await signRefreshToken({ userId: USER_ID, sessionId: SESSION_ID, secret: SECRET });

    await expect(verifyRefreshToken(access.token, SECRET)).resolves.toBeNull();
    await expect(verifyAccessToken(refresh.token, SECRET)).resolves.toBeNull();
    await expect(verifyRefreshToken(refresh.token, SECRET)).resolves.toMatchObject({
      sub: USER_ID,
      session_id: SESSION_ID,
      typ: "refresh",
    });
  });

  it("assina JWT service_role válido para PostgREST", async () => {
    const token = await signServiceRoleJwt({ secret: SECRET, ttlSec: 120 });
    const { payload } = await jwtVerify(token, new TextEncoder().encode(SECRET));
    expect(payload.role).toBe("service_role");
    expect(payload.iss).toBe("crm-auth");
  });

  it("recusa segredo menor que 32 caracteres", async () => {
    await expect(
      signAccessToken({ userId: USER_ID, sessionId: SESSION_ID, secret: "curto" }),
    ).rejects.toThrow(/AUTH_JWT_SECRET/);
    const { token } = await signAccessToken({ userId: USER_ID, sessionId: SESSION_ID, secret: SECRET });
    await expect(verifyAccessToken(token, "curto")).resolves.toBeNull();
  });

  it("aplica trim() em AUTH_JWT_SECRET e rejeita segredo só de espaços", async () => {
    const padded = `  ${SECRET}  `;
    const { token } = await signAccessToken({ userId: USER_ID, sessionId: SESSION_ID, secret: padded });
    await expect(verifyAccessToken(token, SECRET)).resolves.toMatchObject({
      sub: USER_ID,
      session_id: SESSION_ID,
    });
    await expect(
      signAccessToken({ userId: USER_ID, sessionId: SESSION_ID, secret: " ".repeat(40) }),
    ).rejects.toThrow(/AUTH_JWT_SECRET/);
  });
});
