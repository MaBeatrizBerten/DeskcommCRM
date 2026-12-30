"use server";
import { cookies, headers } from "next/headers";
import { redirect } from "next/navigation";
import { ipDoCliente } from "@/lib/http/ip-do-cliente";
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

export async function signOut(): Promise<void> {
  const ctx = await getSessionFromServerCookies();
  const user = ctx?.user ?? null;

  const hdrs = await headers();
  const requestId = hdrs.get("x-request-id");

  if (user) await encerrarPushDeTodosOsAparelhos(user.id, requestId);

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

  store.delete("active_org");

  if (user) {
    await audit({
      action: "auth.logout",
      actorUserId: user.id,
      requestId,
      ip: ipDoCliente(hdrs),
      userAgent: hdrs.get("user-agent") ?? null,
      metadata: { scope: "global" },
    });
  }

  redirect("/login");
}
