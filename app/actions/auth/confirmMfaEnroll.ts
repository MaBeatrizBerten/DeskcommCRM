"use server";

import { redirect } from "next/navigation";

import { getSessionFromServerCookies } from "@/lib/auth/engine/service";

export type ConfirmMfaEnrollResult =
  | { ok: true; recovery_codes: string[] }
  | { ok: false; error: "invalid_code" | "challenge_failed" | "verify_failed"; message?: string }
  | { ok: false; error: "mfa_required" | "service_unavailable" | "recovery_codes_failed" };

/**
 * MFA TOTP fica fora da v1 do módulo de autenticação próprio.
 */
export async function confirmMfaEnroll(
  _code: string,
  _factorId: string,
): Promise<ConfirmMfaEnrollResult> {
  const ctx = await getSessionFromServerCookies();
  if (!ctx?.user) redirect("/login");
  return { ok: false, error: "service_unavailable" };
}
