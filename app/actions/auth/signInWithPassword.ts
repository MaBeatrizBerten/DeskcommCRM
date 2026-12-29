"use server";

import { cookies, headers } from "next/headers";
import { redirect } from "next/navigation";

import { safeNext } from "@/lib/auth/safe-next";

import { ipDoCliente } from "@/lib/http/ip-do-cliente";
import { setAuthCookiesOnStore } from "@/lib/auth/engine/cookies";
import { signInWithPassword as signInWithEngine } from "@/lib/auth/engine/service";
import { loginSchema, type LoginInput } from "@/lib/auth/schemas";
import { audit, hashEmail } from "@/lib/audit";
import { invalidarUsuario } from "@/lib/auth/cache-curto";
import {
  authRateLimited,
  bloqueioProgressivoDeConta,
  contaBloqueadaPorFalhas,
  registrarFalhaDeLogin,
  falhasNaJanelaDiaria,
  AUTH_LIMITS,
} from "@/lib/auth/rate-limit";

export type SignInResult = {
  ok: false;
  error: "invalid_credentials" | "rate_limited" | "validation_error" | "mfa_required";
  details?: Record<string, unknown>;
  challengeId?: string;
};

/**
 * Sign in with password.
 *
 * On success: redirects server-side to `next` (or /app/inbox / /onboarding/mfa).
 * The redirect ensures Set-Cookie headers from supabase.auth propagate before
 * middleware re-evaluates the session — fixes Next 15 Server Action cookie
 * propagation race.
 *
 * On failure: returns an error discriminator. Caller renders inline message.
 */
export async function signInWithPassword(input: LoginInput, next?: string): Promise<SignInResult> {
  const parsed = loginSchema.safeParse(input);
  if (!parsed.success) {
    return {
      ok: false,
      error: "validation_error",
      details: parsed.error.flatten().fieldErrors,
    };
  }

  const hdrs = await headers();
  const requestId = hdrs.get("x-request-id");
  const ip = ipDoCliente(hdrs);
  const userAgent = hdrs.get("user-agent") ?? null;

  const bloqueio = await bloqueioProgressivoDeConta(parsed.data.email);
  if (
    (await authRateLimited("login", null, AUTH_LIMITS.login)) ||
    (await contaBloqueadaPorFalhas(parsed.data.email, AUTH_LIMITS.login)) ||
    bloqueio.bloqueado
  ) {
    await audit({
      action: "auth.login_rate_limited",
      metadata: bloqueio.bloqueado
        ? {
            email_hash: hashEmail(parsed.data.email),
            degrau: bloqueio.degrau,
            restante_seg: bloqueio.restanteSec,
          }
        : { email_hash: hashEmail(parsed.data.email) },
      requestId,
      ip,
      userAgent,
    });
    return { ok: false, error: "rate_limited" };
  }

  const result = await signInWithEngine({
    email: parsed.data.email,
    password: parsed.data.password,
  });

  if (!result.ok) {
    const degrau = await registrarFalhaDeLogin(parsed.data.email, AUTH_LIMITS.login);
    await audit({
      action: "auth.login_failed",
      metadata: {
        email_hash: hashEmail(parsed.data.email),
        reason: result.error,
      },
      requestId,
      ip,
      userAgent,
    });
    if (degrau) {
      await audit({
        action: degrau.acao,
        metadata: {
          email_hash: hashEmail(parsed.data.email),
          falhas_no_dia: await falhasNaJanelaDiaria(parsed.data.email),
          castigo_seg: degrau.segundos,
        },
        requestId,
        ip,
        userAgent,
      });
    }
    return { ok: false, error: "invalid_credentials" };
  }

  setAuthCookiesOnStore(await cookies(), result.tokens);
  invalidarUsuario(result.user.id);

  await audit({
    action: "auth.login_success",
    actorUserId: result.user.id,
    metadata: {},
    requestId,
    ip,
    userAgent,
  });

  // Server-side redirect ensures fresh session cookie is sent to browser.
  redirect(safeNext(next, "/app"));
}
