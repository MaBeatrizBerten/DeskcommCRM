"use server";

import { cookies, headers } from "next/headers";
import { redirect } from "next/navigation";

import { clearAuthCookiesOnStore } from "@/lib/auth/engine/cookies";
import {
  getSessionFromServerCookies,
  signOutEverywhere as revokeAllSessions,
} from "@/lib/auth/engine/service";
import {
  invalidarSessao,
  invalidarUsuario,
  sessaoDosCookies,
  type SessaoDosCookies,
} from "@/lib/auth/cache-curto";
import { audit } from "@/lib/audit";
import { encerrarPushDeTodosOsAparelhos } from "@/lib/notifications/encerrar-push-de-todos-os-aparelhos";
import { logger } from "@/lib/logger";
import { esquecerDispositivosConfiaveis } from "@/lib/auth/dispositivo-confiavel";

export async function signOutEverywhere(): Promise<void> {
  const ctx = await getSessionFromServerCookies();
  const user = ctx?.user ?? null;
  const hdrs = await headers();
  const requestId = hdrs.get("x-request-id");

  if (user) {
    await encerrarPushDeTodosOsAparelhos(user.id, requestId);
    await esquecerDispositivosConfiaveis(user.id).catch((e: unknown) =>
      logger.warn("dispositivos_confiaveis_signout_global_failed", {
        userId: user.id,
        message: e instanceof Error ? e.message : String(e),
      }),
    );
  }

  let sessao: SessaoDosCookies | null = null;
  const store = await cookies();
  try {
    sessao = sessaoDosCookies(store.getAll());
  } catch {
    // Fora de escopo de requisição não há cookie para esquecer.
  }

  if (user) {
    await revokeAllSessions(user.id);
  }
  clearAuthCookiesOnStore(store);

  if (user) invalidarUsuario(user.id);
  if (sessao) invalidarSessao(sessao.chave);

  if (user) {
    await audit({
      action: "auth.logout",
      actorUserId: user.id,
      requestId,
      metadata: { scope: "global" },
    });
  }
  redirect("/login");
}
