import { beforeEach, afterEach, describe, expect, it, vi } from "vitest";

import { cookies, headers } from "next/headers";
import { redirect } from "next/navigation";
import { signInWithPassword as signInWithEngine } from "@/lib/auth/engine/service";

vi.mock("next/headers", () => ({ headers: vi.fn(), cookies: vi.fn() }));
vi.mock("@/lib/auth/engine/service", () => ({ signInWithPassword: vi.fn() }));
vi.mock("@/lib/audit", async (orig) => ({
  ...(await orig<Record<string, unknown>>()),
  audit: vi.fn(async () => undefined),
}));
vi.mock("next/navigation", () => ({ redirect: vi.fn() }));
vi.mock("@/lib/auth/cache-curto", () => ({ invalidarUsuario: vi.fn() }));

const cookieSet = vi.fn();

describe("signInWithPassword — teto de tentativas", () => {
  beforeEach(() => {
    vi.resetModules();
    vi.mocked(signInWithEngine).mockReset();
    cookieSet.mockReset();
    vi.mocked(headers).mockResolvedValue({
      get: (k: string) => (k === "x-forwarded-for" ? "203.0.113.77" : null),
    } as never);
    vi.mocked(cookies).mockResolvedValue({
      set: cookieSet,
      delete: vi.fn(),
      getAll: () => [],
    } as never);
    vi.mocked(signInWithEngine).mockResolvedValue({
      ok: false,
      error: "invalid_credentials",
    });
  });

  it("recusa a 6ª tentativa contra a mesma conta sem chamar o serviço", async () => {
    const { signInWithPassword } = await import("./signInWithPassword");
    const input = { email: "alvo@example.com", password: "senha-errada-123" };

    const resultados = [];
    for (let i = 0; i < 6; i++) {
      resultados.push(await signInWithPassword(input));
    }

    expect(resultados.slice(0, 5).map((r) => r.error)).toEqual(
      Array(5).fill("invalid_credentials"),
    );
    expect(resultados[5]?.error).toBe("rate_limited");
    expect(signInWithEngine).toHaveBeenCalledTimes(5);
  });

  it("acertar a senha grava cookies de sessão, redireciona e não gasta o orçamento de bloqueio", async () => {
    const { signInWithPassword } = await import("./signInWithPassword");
    const input = { email: "certo@example.com", password: "senha-certa-123" };

    vi.mocked(signInWithEngine).mockResolvedValue({
      ok: true,
      user: { id: "u1", email: input.email } as never,
      session: { id: "s1", aal: "aal1" } as never,
      tokens: {
        access_token: "acc-1",
        refresh_token: "ref-1",
        expires_at: 1999999999,
        session_id: "s1",
      },
    });

    for (let i = 0; i < 10; i++) {
      await signInWithPassword(input, "/app/inbox");
    }

    expect(signInWithEngine).toHaveBeenCalledTimes(10);
    expect(cookieSet).toHaveBeenCalledWith("dsk_access_token", "acc-1", expect.objectContaining({ httpOnly: true }));
    expect(cookieSet).toHaveBeenCalledWith("dsk_refresh_token", "ref-1", expect.objectContaining({ httpOnly: true }));
    expect(vi.mocked(redirect)).toHaveBeenCalledWith("/app/inbox");
  });
});

describe("signInWithPassword — bloqueio progressivo por conta (issue #4743)", () => {
  const AGORA = Date.parse("2026-03-10T12:00:00.000Z");

  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(AGORA);
    vi.mocked(signInWithEngine).mockReset();
    vi.mocked(signInWithEngine).mockResolvedValue({
      ok: false,
      error: "invalid_credentials",
    });
    vi.mocked(headers).mockResolvedValue({
      get: (k: string) => (k === "x-forwarded-for" ? "203.0.113.88" : null),
    } as never);
    vi.mocked(cookies).mockResolvedValue({
      set: cookieSet,
      delete: vi.fn(),
      getAll: () => [],
    } as never);
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("o atacante que tenta uma vez por minuto o dia UTC inteiro chega a 57, não a 1.440", async () => {
    vi.setSystemTime(Date.parse("2026-03-10T00:00:00.000Z"));
    const { signInWithPassword } = await import("./signInWithPassword");
    const { audit } = await import("@/lib/audit");
    vi.mocked(audit).mockClear();
    const input = { email: "o-dia-todo@empresa.test", password: "senha-errada-123" };

    for (let i = 0; i < 1440; i++) {
      if (i > 0) vi.setSystemTime(Date.now() + 60_000);
      await signInWithPassword(input);
    }

    expect(signInWithEngine).toHaveBeenCalledTimes(57);

    const eventos = vi.mocked(audit).mock.calls.map(([evento]) => evento);
    const acoes = eventos.map((e) => e.action);
    expect(acoes.filter((a) => a === "auth.login_bloqueio_5min").length).toBe(5);
    expect(acoes.filter((a) => a === "auth.login_bloqueio_30min").length).toBe(48);
    expect(acoes.filter((a) => a === "auth.login_rate_limited").length).toBe(1440 - 57);
    expect(
      eventos.find((e) => e.action === "auth.login_rate_limited" && e.metadata?.degrau === 2),
    ).toBeDefined();
  });

  it("a cadência de 5 erros a cada 5 minutos não rende 1.440 tentativas por dia", async () => {
    const { signInWithPassword } = await import("./signInWithPassword");
    const input = { email: "gotejando@empresa.test", password: "senha-errada-123" };

    const resultados = [];
    for (let i = 0; i < 66; i++) {
      if (i > 0) vi.setSystemTime(Date.now() + 60_000);
      resultados.push(await signInWithPassword(input));
    }

    expect(vi.mocked(signInWithEngine).mock.calls.length).toBe(11);
    expect(resultados.filter((r) => r.error === "rate_limited").length).toBe(55);

    const { falhasNaJanelaDiaria } = await import("@/lib/auth/rate-limit");
    expect(await falhasNaJanelaDiaria("gotejando@empresa.test")).toBe(11);
  });

  it("a resposta é a mesma para e-mail que não existe — o bloqueio não enumera contas", async () => {
    const { signInWithPassword } = await import("./signInWithPassword");
    const { falhasNaJanelaDiaria } = await import("@/lib/auth/rate-limit");

    const sequencia = async (email: string) => {
      const respostas: Array<string | undefined> = [];
      for (let i = 0; i < 11; i++) {
        if (i > 0) vi.setSystemTime(Date.now() + 6 * 60_000);
        respostas.push(
          (await signInWithPassword({ email, password: "senha-errada-123" })).error,
        );
      }
      return respostas;
    };

    const existente = await sequencia("conta-real@empresa.test");
    const inexistente = await sequencia("ninguem-aqui@empresa.test");

    expect(existente).toEqual(Array(10).fill("invalid_credentials").concat("rate_limited"));
    expect(inexistente).toEqual(existente);
    expect(await falhasNaJanelaDiaria("ninguem-aqui@empresa.test")).toBe(
      await falhasNaJanelaDiaria("conta-real@empresa.test"),
    );
  });
});
