"use server";

import { cookies, headers } from "next/headers";
import { redirect } from "next/navigation";

import { ipDoCliente } from "@/lib/http/ip-do-cliente";
import { clearAuthCookiesOnStore } from "@/lib/auth/engine/cookies";
import {
  getSessionFromServerCookies,
  signOut as signOutWithEngine,
  updatePassword as updatePasswordWithEngine,
} from "@/lib/auth/engine/service";
import { createAdminClient } from "@/lib/supabase/admin";
import { invalidarSessao, invalidarUsuario, sessaoDosCookies } from "@/lib/auth/cache-curto";
import { logger } from "@/lib/logger";
import { resetPasswordSchema, type ResetPasswordInput } from "@/lib/auth/schemas";
import { validarSenhaComContexto } from "@/lib/auth/senha-contextual";
import { parseAcceptLanguage } from "@/lib/i18n/idiomas";
import { audit } from "@/lib/audit";
import {
  bloqueioProgressivoDeConta,
  liberarBloqueioProgressivo,
} from "@/lib/auth/rate-limit";
import { loadAuthUser } from "@/lib/auth/server";
import { zerarTentativasNoServico } from "@/lib/auth/tentativas-no-servico";
import { permanentAccessError } from "@/lib/impersonate/support";

export type UpdatePasswordResult = {
  ok: false;
  error:
    | "validation_error"
    | "session_expired"
    | "same_password"
    | "password_too_long"
    | "update_failed"
    | "mfa_required"
    | "mfa_invalid"
    | "mfa_locked";
  details?: Record<string, unknown>;
};

export async function updatePassword(
  input: ResetPasswordInput,
): Promise<UpdatePasswordResult> {
  const parsed = resetPasswordSchema.safeParse(input);
  if (!parsed.success) {
    return {
      ok: false,
      error: "validation_error",
      details: parsed.error.flatten().fieldErrors,
    };
  }

  const ctx = await getSessionFromServerCookies();
  const user = ctx?.user ?? null;
  if (!user || !ctx) return { ok: false, error: "session_expired" };

  const hdrs = await headers();
  const requestId = hdrs.get("x-request-id");
  const ip = ipDoCliente(hdrs);
  const userAgent = hdrs.get("user-agent") ?? null;

  let authUser: Awaited<ReturnType<typeof loadAuthUser>> = null;
  try {
    authUser = await loadAuthUser();
  } catch {
    // Fallback seguro: sem leitura de perfil, vale a marca da instalação e o e-mail da sessão.
  }
  const erroDeContexto = await validarSenhaComContexto({
    senha: parsed.data.password,
    email: user.email ?? authUser?.email ?? null,
    organizationId: authUser?.organizations?.[0]?.organization_id ?? null,
    idioma: authUser?.idioma ?? parseAcceptLanguage(hdrs.get("accept-language")),
  });
  if (erroDeContexto) {
    return { ok: false, error: "validation_error", details: { password: [erroDeContexto] } };
  }

  const result = await updatePasswordWithEngine({
    userId: user.id,
    newPassword: parsed.data.password,
    rejectSamePassword: true,
  });

  if (!result.ok) {
    if (result.error === "same_password") {
      return { ok: false, error: "same_password" };
    }
    await audit({
      action: "auth.password_reset_failed",
      actorUserId: user.id,
      metadata: { reason: result.reason ?? result.error },
      requestId,
      ip,
      userAgent,
    });
    return { ok: false, error: "update_failed" };
  }

  await limparSenhaProvisoria(user.id, requestId);

  await zerarTentativasNoServico(user.id, "senha");
  const emailDaConta = user.email ?? null;
  if (emailDaConta) {
    const antes = await bloqueioProgressivoDeConta(emailDaConta);
    await liberarBloqueioProgressivo(emailDaConta);
    if (antes.bloqueado) {
      await audit({
        action: "auth.login_bloqueio_removido",
        actorUserId: user.id,
        metadata: { degrau: antes.degrau },
        requestId,
        ip,
        userAgent,
      });
    }
  }

  await audit({
    action: "auth.password_reset_completed",
    actorUserId: user.id,
    metadata: {},
    requestId,
    ip,
    userAgent,
  });

  const store = await cookies();
  const sessao = sessaoDosCookies(store.getAll());
  await signOutWithEngine({ sessionId: ctx.session.id, userId: user.id, scope: "local" });
  clearAuthCookiesOnStore(store);
  invalidarUsuario(user.id);
  if (sessao) invalidarSessao(sessao.chave);
  redirect("/login?reset=success");
}

async function limparSenhaProvisoria(
  userId: string,
  requestId: string | null,
): Promise<void> {
  if (permanentAccessError((await loadAuthUser())?.support)) return;
  const admin = createAdminClient();
  const { data: marcados, error: leErr } = await admin
    .from("user_organizations")
    .select("organization_id")
    .eq("user_id", userId)
    .eq("senha_provisoria", true);
  const orgs = (marcados ?? []).map((v) => v.organization_id as string);
  if (leErr || orgs.length === 0) {
    if (leErr) {
      logger.error("recuperação: marca da senha provisória não pôde ser lida", {
        user_id: userId,
        request_id: requestId,
        code: leErr.code,
      });
    }
    return;
  }
  const { error } = await admin
    .from("user_organizations")
    .update({ senha_provisoria: false })
    .in("organization_id", orgs)
    .eq("user_id", userId)
    .eq("senha_provisoria", true);
  if (error) {
    logger.error("recuperação: senha trocada, mas a marca da senha provisória não caiu", {
      user_id: userId,
      request_id: requestId,
      code: error.code,
    });
    return;
  }
  invalidarUsuario(userId);
}
