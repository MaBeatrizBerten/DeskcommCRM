// @vitest-environment node
/**
 * #1082 / PR #1786 — a URL-base do client é a origem dos LINKS que o servidor
 * entrega a terceiros, e não só o destino das requisições.
 *
 * Com `SUPABASE_SERVER_URL` preenchida (o caminho interno `http://kong:8000`),
 * o servidor tem de falar com o Supabase pelo endereço interno e AO MESMO TEMPO
 * entregar links na origem pública. É o que este arquivo fecha: "com a variável
 * preenchida, `createSignedUrl` e `signInWithOAuth` devolvem a origem pública".
 *
 * O teste roda nos clients REAIS (`lib/supabase/server.ts`), não numa cópia:
 * foi assim que o defeito chegou — nada quebrava no build, e mesmo assim mídia,
 * avatar, fotos de produto, PDF da LGPD e login com Google saíam apontando para
 * o Kong. Reverter `server.ts` para a base interna deixa o primeiro teste
 * vermelho.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { jwtVerify } from "jose";
import { createClient } from "@supabase/supabase-js";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { ACCESS_COOKIE_NAME } from "@/lib/auth/engine/cookies";
import { __resetAdminClientForTests, createAdminClient } from "./admin";
import { createClient as createClientDeServidor, createClientDeEntradaComGoogle } from "./server";
import { __resetAvisoDaUrlDoServidor, urlDoPostgrestNoServidor } from "./url-do-servidor";

const V = vi.hoisted(() => ({
  PUBLICA: "https://abcxyz.supabase.co",
  INTERNA: "http://kong:8000",
  POSTGREST: "http://postgrest.railway.internal:3000",
  JWT_SECRET: "segredo-super-forte-com-pelo-menos-32-chars",
  APP: "https://crm.exemplo.com",
  cookies: [] as Array<{ name: string; value: string }>,
  envPublica: "https://abcxyz.supabase.co",
  envInterna: "http://kong:8000",
  envAnonKey: "anon-key-de-teste",
  envServiceKey: "service-role-de-teste",
  envPostgrest: "",
  envJwtSecret: "",
}));

vi.mock("@/lib/env", () => ({
  env: {
    get NEXT_PUBLIC_SUPABASE_URL() {
      return V.envPublica;
    },
    get SUPABASE_SERVER_URL() {
      return V.envInterna;
    },
    get POSTGREST_URL() {
      return V.envPostgrest;
    },
    get AUTH_JWT_SECRET() {
      return V.envJwtSecret;
    },
    get NEXT_PUBLIC_SUPABASE_ANON_KEY() {
      return V.envAnonKey;
    },
    get SUPABASE_SERVICE_ROLE_KEY() {
      return V.envServiceKey;
    },
    NEXT_PUBLIC_APP_URL: V.APP,
  },
}));

// O cookieStore real só existe dentro de um request; o estado varia por caso.
vi.mock("next/headers", () => ({
  cookies: async () => ({ getAll: () => V.cookies, set: () => {}, delete: () => {} }),
}));

/** Chamadas que o SDK fez — é por aqui que se vê PRA ONDE a requisição foi. */
const destinos: string[] = [];
const requisicoes: Array<{ url: string; headers: Headers }> = [];

const fetchFalso = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
  const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
  destinos.push(url);
  requisicoes.push({
    url,
    headers: new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined)),
  });
  if (url.includes("/storage/v1/")) {
    return {
      ok: true,
      status: 200,
      statusText: "OK",
      json: async () => ({ signedURL: "/object/sign/b/p.png?token=Tok3n" }),
    } as unknown as Response;
  }
  return new Response("[]", {
    status: 200,
    headers: { "content-type": "application/json" },
  });
});

beforeEach(() => {
  destinos.length = 0;
  requisicoes.length = 0;
  V.cookies = [];
  V.envPublica = V.PUBLICA;
  V.envInterna = V.INTERNA;
  V.envAnonKey = "anon-key-de-teste";
  V.envServiceKey = "service-role-de-teste";
  V.envPostgrest = "";
  V.envJwtSecret = "";
  __resetAdminClientForTests();
  fetchFalso.mockClear();
  vi.stubGlobal("fetch", fetchFalso);
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("com SUPABASE_SERVER_URL preenchida, os LINKS continuam na origem pública", () => {
  it("createSignedUrl devolve a pública, e a requisição vai pelo caminho interno", async () => {
    const cliente = await createClientDeServidor();

    const { data, error } = await cliente.storage.from("b").createSignedUrl("p.png", 60);

    expect(error).toBeNull();
    expect(data?.signedUrl).toContain(V.PUBLICA);
    expect(data?.signedUrl).not.toContain("kong:8000");
    // O contraprova: o transporte é o interno, senão o teste passaria à toa.
    expect(destinos[0]).toContain(`${V.INTERNA}/storage/v1/object/sign/b/p.png`);
  });

  it("signInWithOAuth devolve data.url na pública (login com Google)", async () => {
    const servidor = await createClientDeEntradaComGoogle();

    const { data, error } = await servidor.auth.signInWithOAuth({
      provider: "google",
      options: { redirectTo: `${V.APP}/auth/callback`, skipBrowserRedirect: true },
    });

    expect(error).toBeNull();
    expect(data?.url).toContain(V.PUBLICA);
    expect(data?.url).toContain("/auth/v1/authorize");
    expect(data?.url).not.toContain("kong:8000");
  });

  it("o client admin (service role) segue a mesma regra", async () => {
    const admin = createAdminClient();

    const { data, error } = await admin.storage.from("b").createSignedUrl("p.png", 60);

    expect(error).toBeNull();
    expect(data?.signedUrl).toContain(V.PUBLICA);
    expect(data?.signedUrl).not.toContain("kong:8000");
    expect(destinos.some((d) => d.startsWith(V.INTERNA))).toBe(true);
  });

  /**
   * Controle: é EXATAMENTE o que acontecia antes do conserto — a base no
   * endereço interno, e o link sai interno. Sem ele, os testes de cima
   * provariam pouco: qualquer "não kong" passaria.
   */
  it("controle — com a base na interna, o mesmo SDK entrega o link interno", async () => {
    const defeito = createClient(V.INTERNA, "anon-key-de-teste");

    const { data } = await defeito.storage.from("b").createSignedUrl("p.png", 60);

    expect(data?.signedUrl).toContain("kong:8000");
    expect(data?.signedUrl).not.toContain(V.PUBLICA);
  });

  /**
   * O middleware (`proxy.ts`) não gera link, mas tem de desviar o transporte
   * pelo mesmo resolvedor — um desenho só nos três clients. Não dá para
   * importá-lo aqui (ele roda em Edge e constrói `NextResponse`), então a
   * ligação é conferida na fonte, como o resto do repo faz.
   */
  it("clients de servidor e admin ligam o fetchDoServidor com resolvedor de URL", () => {
    const serverFonte = readFileSync(join(__dirname, "server.ts"), "utf8");
    const adminFonte = readFileSync(join(__dirname, "admin.ts"), "utf8");

    for (const fonte of [serverFonte, adminFonte]) {
      expect(fonte).toContain("fetchDoServidor(");
      expect(fonte).toContain(
        "urlDoSupabaseNoServidor(env.SUPABASE_SERVER_URL, env.NEXT_PUBLIC_SUPABASE_URL)",
      );
      expect(fonte).toContain("urlDoPostgrestNoServidor(env.POSTGREST_URL)");
    }
  });
});

describe("ponte PostgREST interna (POSTGREST_URL)", () => {
  it("client de sessão envia dsk_access_token ao POSTGREST_URL, remove apikey e mantém Storage no Supabase", async () => {
    V.envPostgrest = V.POSTGREST;
    V.cookies = [{ name: ACCESS_COOKIE_NAME, value: "jwt-da-sessao-prop" }];

    const cliente = await createClientDeServidor();
    await cliente.from("organizations").select("id");
    await cliente.storage.from("b").createSignedUrl("p.png", 60);

    expect(requisicoes[0]?.url).toBe(`${V.POSTGREST}/organizations?select=id`);
    expect(requisicoes[0]?.headers.get("authorization")).toBe("Bearer jwt-da-sessao-prop");
    expect(requisicoes[0]?.headers.get("apikey")).toBeNull();
    expect(requisicoes[1]?.url).toBe(`${V.INTERNA}/storage/v1/object/sign/b/p.png`);
  });

  it("client de sessão sem dsk_access_token remove Authorization e apikey ao chamar PostgREST standalone", async () => {
    V.envPostgrest = V.POSTGREST;
    V.cookies = [];

    const cliente = await createClientDeServidor();
    await cliente.from("organizations").select("id");

    expect(requisicoes[0]?.url).toBe(`${V.POSTGREST}/organizations?select=id`);
    expect(requisicoes[0]?.headers.get("authorization")).toBeNull();
    expect(requisicoes[0]?.headers.get("apikey")).toBeNull();
  });

  it("client admin envia JWT service_role assinado ao POSTGREST_URL e remove apikey", async () => {
    V.envPostgrest = V.POSTGREST;
    V.envJwtSecret = V.JWT_SECRET;

    const admin = createAdminClient();
    await admin.from("organizations").select("id");

    expect(requisicoes[0]?.url).toBe(`${V.POSTGREST}/organizations?select=id`);
    expect(requisicoes[0]?.headers.get("apikey")).toBeNull();
    const authHeader = requisicoes[0]?.headers.get("authorization") ?? "";
    expect(authHeader.startsWith("Bearer ")).toBe(true);
    const token = authHeader.slice("Bearer ".length);
    const { payload } = await jwtVerify(token, new TextEncoder().encode(V.JWT_SECRET), {
      algorithms: ["HS256"],
      issuer: "crm-auth",
    });
    expect(payload.role).toBe("service_role");
  });

  it("client admin falha fechado quando POSTGREST_URL está ativo e AUTH_JWT_SECRET é inválido", async () => {
    V.envPostgrest = V.POSTGREST;
    V.envJwtSecret = "curto";
    vi.stubEnv("AUTH_JWT_SECRET", "curto");

    try {
      const admin = createAdminClient();
      const res = await admin.from("organizations").select("id");
      // O supabase-js captura o erro do fetch e o devolve em `{ error }` sem fazer chamada de rede.
      expect(res.error?.message).toMatch(/AUTH_JWT_SECRET/);
      expect(requisicoes).toHaveLength(0);
    } finally {
      vi.unstubAllEnvs();
      vi.stubGlobal("fetch", fetchFalso);
    }
  });

  it("urlDoPostgrestNoServidor rejeita credenciais embutidas e URLs inválidas sem logar o valor", () => {
    __resetAvisoDaUrlDoServidor();
    const spy = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    try {
      expect(urlDoPostgrestNoServidor("http://usuario:senha-secreta@postgrest:3000")).toBe("");
      __resetAvisoDaUrlDoServidor();
      expect(urlDoPostgrestNoServidor("http://postgrest:3000?foo=bar")).toBe("");
      __resetAvisoDaUrlDoServidor();
      expect(urlDoPostgrestNoServidor("nao-eh-url")).toBe("");
      __resetAvisoDaUrlDoServidor();
      expect(urlDoPostgrestNoServidor("http://postgrest.internal:3000/")).toBe(
        "http://postgrest.internal:3000",
      );
      const logged = JSON.stringify(spy.mock.calls);
      expect(logged).not.toContain("senha-secreta");
      expect(logged).not.toContain("usuario");
    } finally {
      spy.mockRestore();
    }
  });

  it("POSTGREST_URL vazia faz fallback seguro para SUPABASE_SERVER_URL em server.ts e admin.ts", async () => {
    V.envPostgrest = "";
    V.envJwtSecret = V.JWT_SECRET;
    V.cookies = [{ name: ACCESS_COOKIE_NAME, value: "jwt-da-sessao-prop" }];

    const cliente = await createClientDeServidor();
    await cliente.from("organizations").select("id");
    expect(requisicoes[0]?.url).toBe(`${V.INTERNA}/rest/v1/organizations?select=id`);

    const admin = createAdminClient();
    await admin.from("organizations").select("id");
    expect(requisicoes[1]?.url).toBe(`${V.INTERNA}/rest/v1/organizations?select=id`);
  });

  it("modo standalone (envs do Supabase vazias + POSTGREST_URL ativo) funciona em server.ts e admin.ts", async () => {
    V.envPostgrest = V.POSTGREST;
    V.envJwtSecret = V.JWT_SECRET;
    V.envPublica = "";
    V.envInterna = "";
    V.envAnonKey = "";
    V.envServiceKey = "";
    V.cookies = [{ name: ACCESS_COOKIE_NAME, value: "jwt-standalone" }];

    const cliente = await createClientDeServidor();
    await cliente.from("organizations").select("id");
    expect(requisicoes[0]?.url).toBe(`${V.POSTGREST}/organizations?select=id`);
    expect(requisicoes[0]?.headers.get("authorization")).toBe("Bearer jwt-standalone");
    expect(requisicoes[0]?.headers.get("apikey")).toBeNull();

    const admin = createAdminClient();
    await admin.from("organizations").select("id");
    expect(requisicoes[1]?.url).toBe(`${V.POSTGREST}/organizations?select=id`);
    expect(requisicoes[1]?.headers.get("apikey")).toBeNull();
    expect(requisicoes[1]?.headers.get("authorization")?.startsWith("Bearer ")).toBe(true);
  });
});
