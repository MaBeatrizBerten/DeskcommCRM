"use server";

import { redirect } from "next/navigation";

import { getSessionFromServerCookies } from "@/lib/auth/engine/service";

export type VerifyMfaResult =
  | { ok: false; error: "mfa_invalid" }
  | { ok: false; error: "mfa_locked"; retry_in_seconds: number }
  | { ok: false; error: "mfa_indisponivel" };

/**
 * MFA TOTP fica fora da v1 do módulo de autenticação próprio.
 * Nunca redireciona como sucesso sem validar o código.
 */
export async function verifyMfa(
  _code: string,
  _next?: string,
  _confiar = false,
): Promise<VerifyMfaResult> {
  const ctx = await getSessionFromServerCookies();
  if (!ctx?.user) redirect("/login");
  return { ok: false, error: "mfa_indisponivel" };
}
