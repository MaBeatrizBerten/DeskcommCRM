import { NextResponse, type NextRequest } from "next/server";
import { env } from "@/lib/env";
import { queryOne } from "@/lib/db";
import {
  ACCESS_COOKIE_NAME,
  REFRESH_COOKIE_NAME,
  clearAuthCookiesOnResponse,
  readAuthTokensFromCookies,
  setAuthCookiesOnResponse,
} from "@/lib/auth/engine/cookies";
import { rotateSessionDetailed } from "@/lib/auth/engine/sessions";
import { getSessionFromCookies } from "@/lib/auth/engine/service";
import type { AuthTokenPair } from "@/lib/auth/engine/types";
import { isPublicPath } from "@/lib/auth/public-paths";
import { CAMINHO_DO_TUNEL, recusaDoTunelDoSentry } from "@/lib/sentry/tunel";
import { respostaDePonte } from "@/lib/auth/ponte-de-volta";
import { navegacaoDeFora } from "@/lib/auth/navegacao-de-fora";
import { safeNext } from "@/lib/auth/safe-next";
import { marcaDaSaida } from "@/lib/branding/saida";
import { validarIdentidade } from "@/lib/supabase/identidade-validada";
import { CABECALHO_SEM_CSS, PARAMETRO_SEM_CSS } from "@/lib/branding/sem-css-personalizado";
import {
  verifyImpersonateCookieEdge,
  IMPERSONATE_COOKIE_NAME_EDGE,
} from "@/lib/impersonate/cookie-edge";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function buildRequestHeadersWithRotatedCookies(headers: Headers, tokens: AuthTokenPair): Headers {
  const nextHeaders = new Headers(headers);
  const existing = (nextHeaders.get("cookie") ?? "")
    .split(";")
    .map((part) => part.trim())
    .filter((part) => {
      if (!part) return false;
      const eqIdx = part.indexOf("=");
      const name = eqIdx >= 0 ? part.slice(0, eqIdx).trim() : part;
      return name !== ACCESS_COOKIE_NAME && name !== REFRESH_COOKIE_NAME;
    });
  existing.push(`${ACCESS_COOKIE_NAME}=${tokens.access_token}`);
  existing.push(`${REFRESH_COOKIE_NAME}=${tokens.refresh_token}`);
  nextHeaders.set("cookie", existing.join("; "));
  return nextHeaders;
}

export async function proxy(request: NextRequest) {
  // Saída de emergência do CSS personalizado. ANTES do `NextResponse.next`: ele
  // copia os cabeçalhos da requisição no momento em que é criado, e o que for
  // posto depois não chega aos Server Components. Sempre gravado, para um
  // cabeçalho forjado pelo cliente não valer.
  request.headers.set(
    CABECALHO_SEM_CSS,
    request.nextUrl.searchParams.has(PARAMETRO_SEM_CSS) ? "1" : "0",
  );
  // O caminho atual, para os Server Components (o `next` do desafio de MFA em
  // `exigirProvaDeMfa`). Mesma regra: antes do `next`, e sempre gravado.
  request.headers.set("x-pathname", request.nextUrl.pathname);
  // O id da requisição (#3971): o que veio do navegador, se for um UUID, ou um
  // novo. Mesma regra: antes do `next`, para chegar a quem lê `x-request-id`
  // (Server Actions, `requestIdOf(req)`) e daí ao audit log.
  const recebido = request.headers.get("x-request-id");
  const requestId = recebido && UUID.test(recebido) ? recebido : crypto.randomUUID();
  request.headers.set("x-request-id", requestId);
  let response = NextResponse.next({ request: { headers: request.headers } });

  const { pathname, search } = request.nextUrl;
  // Sob `/api/`, o `X-Request-Id` da RESPOSTA é de `ok()`/`fail()`: é o id que a
  // rota grava no log e no audit. Cabeçalho posto aqui VENCE o da rota — o Next
  // só acrescenta o da rota quando o do middleware não existe — e o `ID:` que a
  // tela mostra deixava de existir no log. Fora de `/api/`, ninguém mais o põe.
  if (!pathname.startsWith("/api/")) {
    response.headers.set("x-request-id", requestId);
  }
  // Recupera retornos de OAuth social já emitidos antes da landing pública existir.
  // Apenas a navegação é tratada: o vínculo de conta segue protegido pelos guards canônicos.
  // Passa adiante só o SINAL `connected=1` — nunca o `connect_token` nem o valor recebido.
  if (
    request.method === "GET" &&
    pathname === "/app/connections" &&
    request.nextUrl.searchParams.has("connected") &&
    request.nextUrl.searchParams.has("connect_token")
  ) {
    const landing = NextResponse.redirect(new URL("/auth/social-return?connected=1", request.url));
    landing.headers.set("Cache-Control", "no-store");
    landing.headers.set("Referrer-Policy", "no-referrer");
    return landing;
  }

  // EPIC-11: the admin surface is reached by PATH (`/admin/*`) — the self-host kit
  // points `NEXT_PUBLIC_ADMIN_URL` at the same host as the app and maps no `admin.`
  // sub-domain. The host-based branch below stays a NOOP today and only exists as
  // documentation of the intended deploy topology.
  const host = request.headers.get("host") ?? "";
  const isAdminSurface = host.startsWith("admin.") || pathname.startsWith("/admin");

  // O túnel do Sentry é público (sem sessão), mas só para o projeto do DSN
  // desta instalação, com teto de tamanho e de frequência. Ver `lib/sentry/tunel.ts`.
  if (pathname === CAMINHO_DO_TUNEL) {
    const recusa = await recusaDoTunelDoSentry(request, env.SENTRY_DSN);
    if (recusa) return recusa;
  }

  if (isPublicPath(pathname)) {
    return response;
  }

  const cookieList = request.cookies.getAll();
  let {
    data: { user },
  } = await validarIdentidade(async () => {
    const ctx = await getSessionFromCookies(cookieList);
    return { data: { user: ctx?.user ?? null }, error: null };
  }, cookieList);

  let clearedStaleCookies = false;
  if (!user) {
    const { refreshToken } = readAuthTokensFromCookies(cookieList);
    if (refreshToken) {
      let rotated: Awaited<ReturnType<typeof rotateSessionDetailed>> | null = null;
      try {
        rotated = await rotateSessionDetailed(refreshToken);
      } catch {
        rotated = null;
      }
      if (rotated?.ok) {
        user = rotated.user;
        const forwardedHeaders = buildRequestHeadersWithRotatedCookies(
          request.headers,
          rotated.tokens,
        );
        response = NextResponse.next({ request: { headers: forwardedHeaders } });
        if (!pathname.startsWith("/api/")) {
          response.headers.set("x-request-id", requestId);
        }
        setAuthCookiesOnResponse(response, rotated.tokens);
      } else if (rotated && rotated.reason !== "concurrent_race") {
        clearedStaleCookies = true;
        clearAuthCookiesOnResponse(response);
      }
    }
  }

  if (!user) {
    // API routes must respond with JSON envelope (contract: {error:{code,message}})
    // — never redirect HTML to JSON consumers. UI routes redirect to /login as before.
    if (pathname.startsWith("/api/")) {
      const unauth = new NextResponse(
        JSON.stringify({
          error: {
            code: "unauthenticated",
            message: "Authentication required",
          },
        }),
        {
          status: 401,
          headers: {
            "content-type": "application/json",
            "x-request-id": requestId,
          },
        },
      );
      return clearedStaleCookies ? clearAuthCookiesOnResponse(unauth) : unauth;
    }
    // Abertura "de fora" (ícone do app instalado no Android, link vindo de outro
    // app ou site): sob SameSite=Strict o navegador RETÉM o cookie de sessão
    // nessa navegação, e um 302 não rompe a cadeia — a pessoa caía no /login a
    // cada abertura, com a sessão viva no banco. A ponte devolve um documento
    // nosso que refaz a mesma navegação como same-origin: se há sessão, o cookie
    // viaja; se não há, este ramo roda de novo (agora same-origin) e cai no
    // redirect normal. Mesmo mecanismo de `lib/auth/ponte-de-volta.ts`.
    if (navegacaoDeFora(request)) {
      const marca = await marcaDaSaida(null);
      return respostaDePonte(safeNext(pathname + search, "/app"), marca.nome, "Abrindo…");
    }
    const loginUrl = new URL("/login", request.url);
    loginUrl.searchParams.set("next", pathname + search);
    const redir = NextResponse.redirect(loginUrl);
    return clearedStaleCookies ? clearAuthCookiesOnResponse(redir) : redir;
  }

  // EPIC-11 S-11.07: validate impersonate cookie on /app/* paths. Middleware
  // runs in Edge — no DB access, only HMAC + expiry. On any failure we delete
  // the presentation cookie. The database support session remains authoritative:
  // expired/revoked support still blocks the app until explicit exit.
  if (pathname.startsWith("/app")) {
    const impCookie = request.cookies.get(IMPERSONATE_COOKIE_NAME_EDGE)?.value;
    if (impCookie) {
      const result = await verifyImpersonateCookieEdge(
        impCookie,
        env.IMPERSONATE_COOKIE_SECRET ?? "",
      );
      if (!result.valid) {
        console.warn(
          `[middleware] impersonate cookie invalid (${result.reason ?? "unknown"}) — clearing`,
        );
        response.cookies.delete(IMPERSONATE_COOKIE_NAME_EDGE);
      }
    }
  }

  // /admin/* additionally requires platform_admin (early gate — authoritative
  // check is server-side in `requirePlatformAdmin`). Skip the check for
  // `/admin/forbidden` (rendered to non-admins, would otherwise loop).
  if (isAdminSurface && pathname.startsWith("/admin") && pathname !== "/admin/forbidden") {
    const pa = await queryOne<{ ok: number }>(
      "select 1 as ok from public.platform_admins where user_id = $1 and revoked_at is null limit 1",
      [user.id],
    ).catch(() => null);
    if (!pa) {
      return NextResponse.redirect(new URL("/admin/forbidden", request.url));
    }
  }

  return response;
}

export const config = {
  matcher: [
    // Run on all paths except static assets / Next internals.
    "/((?!_next/static|_next/image|favicon.ico|robots.txt|sitemap.xml|.*\\.(?:svg|png|jpg|jpeg|gif|webp|ico|css|js)$).*)",
  ],
};
