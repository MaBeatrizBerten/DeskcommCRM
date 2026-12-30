/**
 * GET /api/v1/auth/realtime-token — o token que o canal Realtime precisa.
 *
 * Por que existe: o cookie de sessão é httpOnly (CLAUDE.md), então o
 * supabase-js do browser NÃO enxerga a sessão e assina os canais como ANÔNIMO.
 * O Realtime aplica RLS por canal: canal anônimo assina, recebe "ok", e nunca
 * recebe evento nenhum — falha silenciosa que parece saúde. O fetch do board já
 * tinha sido movido para rota de API por essa mesma razão (ver useBoard);
 * o realtime ficou para trás.
 *
 * A sessão continua morando no cookie httpOnly. Isto entrega apenas o
 * access_token, em memória, para o cliente autenticar o WebSocket — nunca
 * gravado em storage, e some no reload.
 *
 * NÃO ESTENDA ESTE ENDPOINT. Ele existe para UM consumidor: o adapter opcional
 * de transição do WebSocket do Supabase Realtime. Em modo standalone (sem
 * `NEXT_PUBLIC_SUPABASE_URL` / `NEXT_PUBLIC_SUPABASE_ANON_KEY`), o browser usa
 * o fallback de polling/SSE em `lib/realtime/` e esta rota responde `200` com
 * `mode: "standalone"` e `access_token: null`, sem quebrar o cliente.
 *
 * `cache-control: no-store` é obrigatório e não é zelo abstrato: o corpo de
 * sucesso É um token de sessão, e o deploy tem Caddy na frente. Um 200 cacheado
 * serviria o token de um usuário para outro. O repo já decidiu isso duas vezes
 * para carga MENOS sensível — as rotas de QR (`channel-sessions/[id]/qr`,
 * `onboarding/whatsapp/qr`) setam no-store porque um QR é segredo.
 */
import { randomUUID } from "node:crypto";
import { cookies } from "next/headers";
import type { NextRequest } from "next/server";

import { ok, fail } from "@/lib/api/wrappers";
import { readAuthTokensFromCookies } from "@/lib/auth/engine/cookies";
import { validateAccessTokenSession } from "@/lib/auth/engine/sessions";
import { env } from "@/lib/env";
import { isSupabaseRealtimeConfigured } from "@/lib/realtime/config";

export const dynamic = "force-dynamic";

const NO_STORE = { "cache-control": "no-store, max-age=0" } as const;

export async function GET(_req: NextRequest): Promise<Response> {
  const requestId = randomUUID();
  const cookieStore = await cookies();
  const { accessToken } = readAuthTokensFromCookies(cookieStore.getAll());

  if (!accessToken) {
    return fail("unauthenticated", "Auth required.", 401, { requestId, headers: NO_STORE });
  }

  const ctx = await validateAccessTokenSession(accessToken);
  if (!ctx) {
    return fail("unauthenticated", "Auth required.", 401, { requestId, headers: NO_STORE });
  }

  if (
    !isSupabaseRealtimeConfigured({
      NEXT_PUBLIC_SUPABASE_URL: env.NEXT_PUBLIC_SUPABASE_URL,
      NEXT_PUBLIC_SUPABASE_ANON_KEY: env.NEXT_PUBLIC_SUPABASE_ANON_KEY,
    })
  ) {
    return ok(
      { mode: "standalone", access_token: null, expires_at: null },
      { requestId, headers: NO_STORE },
    );
  }

  return ok(
    { mode: "supabase", access_token: accessToken, expires_at: ctx.claims.exp ?? null },
    { requestId, headers: NO_STORE },
  );
}
