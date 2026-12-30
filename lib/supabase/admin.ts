/**
 * Supabase admin client (service role). BYPASSA RLS.
 *
 * REGRA CRÍTICA: handlers que usam este client DEVEM filtrar `organization_id`
 * manualmente, resolvido de fonte confiável (cookie, JWT validado, webhook
 * secret, path token) — NUNCA do request body.
 *
 * Uso permitido:
 *  - Webhook handlers (WAHA, Nuvemshop)
 *  - Cron / workers
 *  - Onboarding / admin operations explícitas
 *  - Health check (read-only)
 *
 * Uso PROIBIDO:
 *  - Qualquer rota acionada por usuário final em fluxo normal
 *  - Substituir auth por conveniência
 */

import { createClient as createSupabaseClient, type SupabaseClient } from "@supabase/supabase-js";
import { signServiceRoleJwt } from "@/lib/auth/engine/jwt";
import { env } from "@/lib/env";
import { fetchDoServidor } from "@/lib/supabase/fetch-do-servidor";
import {
  urlDoPostgrestNoServidor,
  urlDoSupabaseNoServidor,
} from "@/lib/supabase/url-do-servidor";

const SERVICE_ROLE_JWT_TTL_SEC = 300;
const SERVICE_ROLE_JWT_REFRESH_MARGIN_MS = 60_000;

let _admin: SupabaseClient | null = null;
let _cachedServiceJwt: { token: string; expiresAtMs: number; secret: string } | null = null;

async function resolveAdminPostgrestJwt(postgrestAtivo: boolean): Promise<string | undefined> {
  if (!postgrestAtivo) return undefined;
  const secret = (env.AUTH_JWT_SECRET || process.env.AUTH_JWT_SECRET || "").trim();
  if (secret.length < 32) {
    // Falha fechada: nunca deixa a requisição sair sem JWT válido ou com a chave do Supabase.
    throw new Error("AUTH_JWT_SECRET ausente ou menor que 32 caracteres com POSTGREST_URL ativo");
  }
  const now = Date.now();
  if (
    _cachedServiceJwt &&
    _cachedServiceJwt.secret === secret &&
    now < _cachedServiceJwt.expiresAtMs - SERVICE_ROLE_JWT_REFRESH_MARGIN_MS
  ) {
    return _cachedServiceJwt.token;
  }
  const token = await signServiceRoleJwt({ ttlSec: SERVICE_ROLE_JWT_TTL_SEC, secret });
  _cachedServiceJwt = {
    token,
    expiresAtMs: now + SERVICE_ROLE_JWT_TTL_SEC * 1000,
    secret,
  };
  return token;
}

const STANDALONE_POSTGREST_BASE = "http://postgrest.internal.invalid";
const STANDALONE_POSTGREST_KEY = "standalone-postgrest";

export function createAdminClient(): SupabaseClient {
  if (_admin) return _admin;

  const postgrestUrl = urlDoPostgrestNoServidor(env.POSTGREST_URL);
  const urlPublica = (env.NEXT_PUBLIC_SUPABASE_URL || "").trim();
  const serviceKey = (env.SUPABASE_SERVICE_ROLE_KEY || "").trim();
  const baseUrl = urlPublica || (postgrestUrl ? STANDALONE_POSTGREST_BASE : "");
  const key = serviceKey || (postgrestUrl ? STANDALONE_POSTGREST_KEY : "");

  if (!baseUrl || !key) {
    throw new Error(
      "Configuração admin REST ausente: defina POSTGREST_URL + AUTH_JWT_SECRET ou NEXT_PUBLIC_SUPABASE_URL + SUPABASE_SERVICE_ROLE_KEY.",
    );
  }

  _admin = createSupabaseClient(
    // #1082: base na URL pública (origem dos links que este client gera) e o
    // endereço interno só no transporte, no `global.fetch` — mesma regra de
    // `lib/supabase/server.ts`.
    baseUrl,
    key,
    {
      auth: {
        autoRefreshToken: false,
        persistSession: false,
        detectSessionInUrl: false,
      },
      global: {
        fetch: fetchDoServidor(
          urlDoSupabaseNoServidor(env.SUPABASE_SERVER_URL, env.NEXT_PUBLIC_SUPABASE_URL),
          baseUrl,
          {
            postgrestUrl,
            resolvePostgrestAuth: () => resolveAdminPostgrestJwt(Boolean(postgrestUrl)),
          },
        ),
        headers: {
          "X-Client-Info": "deskcomm-crm/admin",
        },
      },
    },
  );

  return _admin;
}

export function __resetAdminClientForTests(): void {
  _admin = null;
  _cachedServiceJwt = null;
}
