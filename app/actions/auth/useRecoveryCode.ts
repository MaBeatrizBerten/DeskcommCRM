"use server";

export type UseRecoveryCodeResult =
  | { ok: false; error: "invalid_or_used" }
  | { ok: false; error: "rate_limited" }
  | { ok: false; error: "service_unavailable" };

/**
 * Códigos de recuperação de MFA ficam fora da v1 do módulo de autenticação próprio.
 */
export async function useRecoveryCode(
  _rawInput: { email: string; code: string },
  _next?: string,
): Promise<UseRecoveryCodeResult | void> {
  return { ok: false, error: "service_unavailable" };
}
