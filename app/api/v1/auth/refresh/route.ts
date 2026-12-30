import { randomUUID } from "node:crypto";
import type { NextRequest } from "next/server";

import { fail, ok } from "@/lib/api/wrappers";
import { invalidarSessao, invalidarUsuario, sessaoDosCookies } from "@/lib/auth/cache-curto";
import {
  clearAuthCookiesOnResponse,
  readAuthTokensFromCookies,
  setAuthCookiesOnResponse,
} from "@/lib/auth/engine/cookies";
import { rotateSessionDetailed } from "@/lib/auth/engine/sessions";

export const dynamic = "force-dynamic";

const NO_STORE = { "cache-control": "no-store, max-age=0" } as const;

export async function POST(req: NextRequest): Promise<Response> {
  const requestId = req.headers.get("x-request-id") ?? randomUUID();
  const cookieList = req.cookies.getAll();
  const { refreshToken } = readAuthTokensFromCookies(cookieList);

  if (!refreshToken) {
    const res = fail("unauthenticated", "Sessão expirada.", 401, { requestId, headers: NO_STORE });
    return clearAuthCookiesOnResponse(res);
  }

  let rotated: Awaited<ReturnType<typeof rotateSessionDetailed>>;
  try {
    rotated = await rotateSessionDetailed(refreshToken);
  } catch {
    return fail("upstream_unavailable", "Não foi possível renovar a sessão agora.", 503, {
      requestId,
      headers: NO_STORE,
    });
  }

  if (!rotated.ok) {
    const res = fail("unauthenticated", "Sessão expirada.", 401, { requestId, headers: NO_STORE });
    if (rotated.reason === "concurrent_race") {
      return res;
    }
    return clearAuthCookiesOnResponse(res);
  }

  const sessaoAntiga = sessaoDosCookies(cookieList);
  if (sessaoAntiga) invalidarSessao(sessaoAntiga.chave);
  invalidarUsuario(rotated.user.id);

  const res = ok({ expires_at: rotated.tokens.expires_at }, { requestId, headers: NO_STORE });
  return setAuthCookiesOnResponse(res, rotated.tokens);
}
