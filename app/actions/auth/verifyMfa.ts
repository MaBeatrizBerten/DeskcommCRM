"use server";

import { redirect } from "next/navigation";

import { getSessionFromServerCookies } from "@/lib/auth/engine/service";
import { safeNext } from "@/lib/auth/safe-next";

export type VerifyMfaResult =
  | { ok: false; error: "mfa_invalid" }
  | { ok: false; error: "mfa_locked"; retry_in_seconds: number };

/**
 * MFA TOTP fica fora da v1 do módulo de autenticação próprio.
 */
export async function verifyMfa(
  _code: string,
  next?: string,
  _confiar = false,
): Promise<VerifyMfaResult> {
  const ctx = await getSessionFromServerCookies();
  if (!ctx?.user) redirect("/login");
  redirect(safeNext(next, "/app"));
}
