"use server";

import { headers } from "next/headers";

import { ipDoCliente } from "@/lib/http/ip-do-cliente";
import { createAdminClient } from "@/lib/supabase/admin";
import { audit, isServiceRoleConfigured } from "@/lib/audit";
import { getSessionFromServerCookies } from "@/lib/auth/engine/service";
import { generateRecoveryCodes, hashRecoveryCode } from "@/lib/auth/recovery-codes";
import { isMfaEnrolled, sessionAal } from "@/lib/auth/server";

export type RegenerateRecoveryCodesResult =
  | { ok: true; recovery_codes: string[] }
  | { ok: false; error: string };

/**
 * Deletes existing user_recovery_codes for the current user and issues 10
 * fresh codes. Plaintext returned ONCE — never persisted.
 */
export async function regenerateRecoveryCodes(): Promise<RegenerateRecoveryCodesResult> {
  const hdrs = await headers();
  const requestId = hdrs.get("x-request-id");
  const ip = ipDoCliente(hdrs);
  const userAgent = hdrs.get("user-agent") ?? null;

  const ctx = await getSessionFromServerCookies();
  const user = ctx?.user ?? null;
  if (!user) return { ok: false, error: "unauthenticated" };

  // Confirm user has a verified TOTP factor (regenerate is meaningless otherwise).
  const hasFactor = await isMfaEnrolled();
  if (!hasFactor) return { ok: false, error: "mfa_not_enrolled" };

  // Exige o código provado NESTA sessão (`aal2`), como desligar a verificação:
  // códigos novos desligam o fator pela porta da recuperação, então uma sessão
  // só com a senha — ou de um dispositivo confiável — não pode emiti-los.
  if ((await sessionAal()) !== "aal2") return { ok: false, error: "mfa_required" };

  // A tabela só aceita escrita do client de serviço (migration 0755): sem ele a
  // instalação não tem como gravar os códigos, e a resposta diz isso em vez de
  // tentar pelo client do usuário.
  if (!isServiceRoleConfigured()) return { ok: false, error: "service_unavailable" };

  const codes = generateRecoveryCodes();
  const rows = codes.map((c) => ({ user_id: user.id, code_hash: hashRecoveryCode(c) }));
  const admin = createAdminClient();
  const d = await admin.from("user_recovery_codes").delete().eq("user_id", user.id);
  const delErr: unknown = d.error;
  let insErr: unknown = null;
  if (!delErr) {
    const ins = await admin.from("user_recovery_codes").insert(rows);
    insErr = ins.error;
  }
  if (delErr) {
    const msg = (delErr as { message?: string }).message ?? "delete_failed";
    return { ok: false, error: msg };
  }
  if (insErr) {
    const msg = (insErr as { message?: string }).message ?? "insert_failed";
    return { ok: false, error: msg };
  }

  await audit({
    action: "mfa.recovery_codes_regenerated",
    actorUserId: user.id,
    resourceType: "user",
    resourceId: user.id,
    requestId,
    ip,
    userAgent,
    metadata: { count: codes.length },
  });

  return { ok: true, recovery_codes: codes };
}
