import { NextResponse, type NextRequest } from "next/server";

import { setAuthCookiesOnResponse } from "@/lib/auth/engine/cookies";
import { getSessionFromServerCookies, verifyToken } from "@/lib/auth/engine/service";
import type { AuthTokenPair, EngineUser } from "@/lib/auth/engine/types";
import { ensureTenantForUser } from "@/lib/auth/provision";
import { decidirConviteDoSignup } from "@/lib/auth/convite-no-signup";
import { modoDeCadastro } from "@/lib/auth/politica-de-cadastro";
import { aplicarConvite } from "@/lib/auth/aplicar-convite";
import { respostaDePonte } from "@/lib/auth/ponte-de-volta";
import { marcaDaSaida } from "@/lib/branding/saida";
import { invalidarUsuario } from "@/lib/auth/cache-curto";
import { audit } from "@/lib/audit";
import { env } from "@/lib/env";

type ConfirmTokenType = "signup" | "recovery";

function normalizeTokenType(value: string | null): ConfirmTokenType | null {
  if (value === "signup" || value === "recovery") return value;
  return null;
}

/**
 * GET /auth/confirm — encaminha `token_hash` + `type` para `/login/continuar`
 * (evita consumo prematuro por verificadores automáticos de links de e-mail).
 */
export async function GET(request: NextRequest) {
  const url = request.nextUrl;
  const tokenHash = url.searchParams.get("token_hash");
  const type = normalizeTokenType(url.searchParams.get("type"));

  if (tokenHash && type) {
    const continuar = new URL("/login/continuar", env.NEXT_PUBLIC_APP_URL);
    continuar.searchParams.set("type", type);
    continuar.searchParams.set("token_hash", tokenHash);
    return NextResponse.redirect(continuar);
  }

  return NextResponse.redirect(new URL("/login?error=link_invalido", env.NEXT_PUBLIC_APP_URL), 307);
}

/** O botão "Continuar" de `/login/continuar` — o único caminho que consome o `token_hash`. */
export async function POST(request: NextRequest) {
  const form = await request.formData().catch(() => null);
  const campo = (nome: string) => {
    const valor = form?.get(nome);
    return typeof valor === "string" && valor.length > 0 ? valor : null;
  };

  return confirmar({
    tokenHash: campo("token_hash"),
    type: normalizeTokenType(campo("type")),
    request,
    status: 303,
    pelaPonte: false,
  });
}

async function confirmar({
  tokenHash,
  type,
  request,
  status,
  pelaPonte,
}: {
  tokenHash: string | null;
  type: ConfirmTokenType | null;
  request: NextRequest;
  status: 303 | 307;
  pelaPonte: boolean;
}) {
  const requestId = request.headers.get("x-request-id");
  let newTokens: AuthTokenPair | null = null;

  const attachCookies = (res: NextResponse) =>
    newTokens ? setAuthCookiesOnResponse(res, newTokens) : res;

  const redirectTo = (path: string) =>
    attachCookies(NextResponse.redirect(new URL(path, env.NEXT_PUBLIC_APP_URL), status));

  const paraTelaAutenticada = async (path: string) => {
    const marca = await marcaDaSaida(null);
    const ponte = respostaDePonte(path, marca.nome, "Voltando para o sistema…");
    return attachCookies(
      new NextResponse(ponte.body, {
        status: ponte.status,
        headers: ponte.headers,
      }),
    );
  };
  const sair = async (path: string) => (pelaPonte ? paraTelaAutenticada(path) : redirectTo(path));

  if (!tokenHash || !type) {
    return redirectTo("/login?error=link_invalido");
  }

  const verified = await verifyToken({ token: tokenHash, type });
  let usuario: EngineUser | null = null;
  let sessaoPreservada = false;

  if (verified.ok) {
    usuario = verified.user;
    newTokens = verified.tokens;
  } else {
    const existing = await getSessionFromServerCookies();
    if (existing?.user) {
      usuario = existing.user;
      sessaoPreservada = true;
    }
  }

  if (!usuario) {
    await audit({
      action: "auth.email_link_rejected",
      metadata: { type, formato: "token_hash", reason: "invalid_or_expired" },
      requestId,
    });
    return redirectTo("/login?error=link_invalido");
  }

  invalidarUsuario(usuario.id);

  if (sessaoPreservada) {
    await audit({
      action: "auth.email_link_rejected",
      actorUserId: usuario.id,
      metadata: {
        type,
        formato: "token_hash",
        reason: "invalid_or_expired",
        sessao_preservada: true,
      },
      requestId,
    });
  }

  if (type === "recovery") {
    return await sair("/login/reset");
  }

  const decisao = decidirConviteDoSignup(usuario);

  if (decisao.tipo === "recusar") {
    await audit({
      action: "auth.signup_provision_recusado",
      actorUserId: usuario.id,
      metadata: { motivo: decisao.motivo },
      requestId,
    });
    return redirectTo("/login?error=convite_invalido");
  }

  if (decisao.tipo === "convite") {
    const aceite = await aplicarConvite({
      userId: usuario.id,
      payload: decisao.payload,
      requestId,
    });
    if (aceite.ok) return await sair("/app");
    return redirectTo(`/team/accept-invite/${decisao.token}`);
  }

  const modo = await modoDeCadastro();
  if (modo === "so_convite") {
    await audit({
      action: "auth.signup_provision_recusado",
      actorUserId: usuario.id,
      metadata: { motivo: "somente_convite" },
      requestId,
    });
    return redirectTo("/login?error=cadastro_por_convite");
  }

  if (modo === "com_aprovacao") return await sair("/get-started");

  try {
    await ensureTenantForUser(usuario, {
      pistas: { acceptLanguage: request.headers.get("accept-language") },
    });
  } catch (e) {
    await audit({
      action: "auth.signup_provision_failed",
      actorUserId: usuario.id,
      metadata: { reason: e instanceof Error ? e.message : String(e) },
      requestId,
    });
    return await sair("/get-started");
  }

  void audit({
    action: "auth.signup_confirmed",
    actorUserId: usuario.id,
    metadata: {},
    requestId,
  });

  return await sair("/onboarding/welcome");
}
