"use server";

import { redirect } from "next/navigation";

import { getSessionFromServerCookies } from "@/lib/auth/engine/service";

export type EnrollMfaResult =
  | { ok: true; factor_id: string; qr_data_url: string; uri: string; secret: string }
  | { ok: false; error: "enroll_failed"; message?: string }
  | { ok: false; error: "mfa_required" };

/**
 * MFA TOTP fica fora da v1 do módulo de autenticação próprio.
 */
export async function enrollMfa(): Promise<EnrollMfaResult> {
  const ctx = await getSessionFromServerCookies();
  if (!ctx?.user) redirect("/login");
  return {
    ok: false,
    error: "enroll_failed",
    message: "MFA TOTP não está habilitado nesta versão.",
  };
}
