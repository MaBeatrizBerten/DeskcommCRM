import { beforeEach, describe, expect, it, vi } from "vitest";

import { cookies, headers } from "next/headers";
import { signUp as signUpWithEngine } from "@/lib/auth/engine/service";
import { modoDeCadastro } from "@/lib/auth/politica-de-cadastro";
import { SENHA_LONGA_DEMAIS } from "@/lib/auth/schemas";

const admin = vi.hoisted(() => ({ from: vi.fn() }));
const cookieSet = vi.fn();

vi.mock("@/lib/supabase/admin", () => ({
  createAdminClient: vi.fn(() => ({ from: admin.from })),
}));
vi.mock("@/lib/auth/engine/service", () => ({ signUp: vi.fn() }));
vi.mock("next/headers", () => ({ headers: vi.fn(), cookies: vi.fn() }));
vi.mock("@/lib/auth/politica-de-cadastro", () => ({
  modoDeCadastro: vi.fn(async () => "aberto"),
}));
vi.mock("@/lib/instalacao/modulos", () => ({ moduloLigado: vi.fn(async () => false) }));
vi.mock("@/lib/audit", async (orig) => ({
  ...(await orig<Record<string, unknown>>()),
  audit: vi.fn(async () => undefined),
}));

let n = 0;
const entrada = () => ({
  org_name: "Plata Iphones",
  email: `cadastro-${++n}-${Date.now()}@exemplo.test`,
  password: "SenhaForte!2026",
  password_confirm: "SenhaForte!2026",
});

beforeEach(() => {
  vi.resetModules();
  vi.mocked(signUpWithEngine).mockReset();
  cookieSet.mockReset();
  vi.mocked(headers).mockResolvedValue({
    get: (k: string) => (k === "x-forwarded-for" ? `198.51.100.${(n % 240) + 1}` : null),
  } as never);
  vi.mocked(cookies).mockResolvedValue({
    set: cookieSet,
    delete: vi.fn(),
    getAll: () => [],
  } as never);
  vi.mocked(modoDeCadastro).mockResolvedValue("aberto");
});

describe("signUp — a tela precisa saber se a sessão já veio aberta", () => {
  it("autoConfirm/sessão criada: grava cookies e devolve sessao_ativa: true", async () => {
    vi.mocked(signUpWithEngine).mockResolvedValue({
      ok: true,
      alreadyExists: false,
      sessionCreated: true,
      user: { id: "u-1" } as never,
      tokens: {
        access_token: "tok",
        refresh_token: "ref",
        expires_at: 1999999999,
        session_id: "s-1",
      },
    });

    const { signUp } = await import("./signUp");
    const res = await signUp(entrada());

    expect(res).toEqual({ ok: true, sessao_ativa: true });
    expect(cookieSet).toHaveBeenCalledWith("dsk_access_token", "tok", expect.any(Object));
    expect(cookieSet).toHaveBeenCalledWith("dsk_refresh_token", "ref", expect.any(Object));
  });

  it("CONTROLE — confirmação ligada: sem sessão, devolve sessao_ativa: false", async () => {
    vi.mocked(signUpWithEngine).mockResolvedValue({
      ok: true,
      alreadyExists: false,
      sessionCreated: false,
      user: { id: "u-2" } as never,
    });

    const { signUp } = await import("./signUp");
    const res = await signUp(entrada());

    expect(res).toEqual({ ok: true, sessao_ativa: false });
    expect(cookieSet).not.toHaveBeenCalled();
  });

  it("o código do link de indicação vai normalizado para o userMetadata", async () => {
    vi.mocked(signUpWithEngine).mockResolvedValue({
      ok: true,
      alreadyExists: false,
      sessionCreated: false,
      user: { id: "u-indicado" } as never,
    });

    const { signUp } = await import("./signUp");
    const res = await signUp(entrada(), undefined, undefined, " ind0b7c1f2e11 ");

    expect(res).toEqual({ ok: true, sessao_ativa: false });
    expect(vi.mocked(signUpWithEngine).mock.calls.at(-1)?.[0]?.userMetadata?.indicacao_codigo).toBe(
      "IND0B7C1F2E11",
    );
  });

  it("o código de indicação inválido não é repassado ao userMetadata", async () => {
    vi.mocked(signUpWithEngine).mockResolvedValue({
      ok: true,
      alreadyExists: false,
      sessionCreated: false,
      user: { id: "u-sem-indicacao" } as never,
    });

    const { signUp } = await import("./signUp");
    await signUp(entrada(), undefined, undefined, "isto-nao-e-codigo");

    expect(vi.mocked(signUpWithEngine).mock.calls.at(-1)?.[0]?.userMetadata).not.toHaveProperty(
      "indicacao_codigo",
    );
  });

  it("falha signup_failed do engine devolve signup_failed", async () => {
    vi.mocked(signUpWithEngine).mockResolvedValue({
      ok: false,
      error: "signup_failed",
      reason: "boom",
    });

    const { signUp } = await import("./signUp");
    expect(await signUp(entrada())).toEqual({ ok: false, error: "signup_failed" });
  });

  it("email_unavailable do engine vira email_indisponivel", async () => {
    vi.mocked(signUpWithEngine).mockResolvedValue({
      ok: false,
      error: "email_unavailable",
      reason: "not_configured",
    });

    const { signUp } = await import("./signUp");
    expect(await signUp(entrada())).toEqual({ ok: false, error: "email_indisponivel" });
  });
});

describe("signUp — o plano do cadastro com a cobrança ligada", () => {
  const OFERECIDO = "11111111-1111-4111-8111-111111111111";
  const PADRAO = "22222222-2222-4222-8222-222222222222";

  type LinhaDePlano = {
    id: string;
    oferecido_ao_cliente: boolean;
    padrao_no_cadastro: boolean;
    arquivado_em: string | null;
  };
  function planos(p: {
    oferecidos: string[];
    padrao: string | null;
    arquivados?: string[];
    erro?: boolean;
  }) {
    const linhas: LinhaDePlano[] = [
      ...p.oferecidos.map((id) => ({
        id,
        oferecido_ao_cliente: true,
        padrao_no_cadastro: id === p.padrao,
        arquivado_em: null,
      })),
      ...(p.padrao && !p.oferecidos.includes(p.padrao)
        ? [{ id: p.padrao, oferecido_ao_cliente: false, padrao_no_cadastro: true, arquivado_em: null }]
        : []),
      ...(p.arquivados ?? []).map((id) => ({
        id,
        oferecido_ao_cliente: true,
        padrao_no_cadastro: true,
        arquivado_em: "2026-10-01T00:00:00Z",
      })),
    ];
    admin.from.mockImplementation(() => {
      let filtradas = linhas;
      const q = {
        select: vi.fn(() => q),
        is: vi.fn((col: keyof LinhaDePlano, v: unknown) => {
          filtradas = filtradas.filter((l) => l[col] === v);
          return q;
        }),
        eq: vi.fn((col: keyof LinhaDePlano, v: unknown) => {
          filtradas = filtradas.filter((l) => l[col] === v);
          return q;
        }),
        order: vi.fn(async () =>
          p.erro
            ? { data: null, error: { code: "57014" } }
            : {
                data: filtradas.map(({ id }) => ({
                  id,
                  nome: "Plano",
                  preco_cents: 4990,
                  intervalo: "mes",
                  trial_dias: 0,
                })),
                error: null,
              },
        ),
        maybeSingle: vi.fn(async () => ({
          data: filtradas[0] ? { id: filtradas[0].id } : null,
          error: null,
        })),
      };
      return q;
    });
  }

  beforeEach(async () => {
    vi.mocked(signUpWithEngine).mockResolvedValue({
      ok: true,
      alreadyExists: false,
      sessionCreated: false,
      user: { id: "u-plano" } as never,
    });
    admin.from.mockReset();
    const { moduloLigado } = await import("@/lib/instalacao/modulos");
    vi.mocked(moduloLigado).mockResolvedValue(true);
  });

  const cadastrar = async (plano?: string) => {
    const { signUp } = await import("./signUp");
    return signUp({ ...entrada(), ...(plano ? { cobranca_plan_id: plano } : {}) });
  };
  const recusa = (motivo: string) => ({
    ok: false,
    error: "validation_error",
    details: { cobranca_plan_id: [motivo] },
  });

  it("plano oferecido e sem padrão: cadastro sem escolha é recusado antes do engine", async () => {
    planos({ oferecidos: [OFERECIDO], padrao: null });
    expect(await cadastrar()).toEqual(recusa("plano_obrigatorio"));
    expect(signUpWithEngine).not.toHaveBeenCalled();
  });

  it("sem plano nenhum: cadastro passa", async () => {
    planos({ oferecidos: [], padrao: null });
    expect(await cadastrar()).toEqual({ ok: true, sessao_ativa: false });
    expect(signUpWithEngine).toHaveBeenCalledOnce();
  });

  it("com plano padrão: passa sem gravar cobranca_plan_id na metadata", async () => {
    planos({ oferecidos: [OFERECIDO], padrao: PADRAO });
    expect(await cadastrar()).toEqual({ ok: true, sessao_ativa: false });
    expect(vi.mocked(signUpWithEngine).mock.calls[0]?.[0]?.userMetadata).not.toHaveProperty(
      "cobranca_plan_id",
    );
  });

  it("plano escolhido e oferecido: passa e grava na metadata", async () => {
    planos({ oferecidos: [OFERECIDO], padrao: null });
    expect(await cadastrar(OFERECIDO)).toEqual({ ok: true, sessao_ativa: false });
    expect(vi.mocked(signUpWithEngine).mock.calls[0]?.[0]?.userMetadata).toMatchObject({
      cobranca_plan_id: OFERECIDO,
    });
  });

  it("plano escolhido não oferecido: recusado como plano_indisponivel", async () => {
    planos({ oferecidos: [OFERECIDO], padrao: PADRAO });
    expect(await cadastrar(PADRAO)).toEqual(recusa("plano_indisponivel"));
    expect(signUpWithEngine).not.toHaveBeenCalled();
  });

  it("plano só arquivado não conta", async () => {
    const ARQUIVADO = "33333333-3333-4333-8333-333333333333";
    planos({ oferecidos: [], padrao: null, arquivados: [ARQUIVADO] });
    expect(await cadastrar()).toEqual({ ok: true, sessao_ativa: false });
    expect(await cadastrar(ARQUIVADO)).toEqual(recusa("plano_indisponivel"));
  });

  it("leitura dos planos falhou: recusa antes do engine", async () => {
    planos({ oferecidos: [], padrao: null, erro: true });
    expect(await cadastrar()).toEqual(recusa("plano_obrigatorio"));
    expect(signUpWithEngine).not.toHaveBeenCalled();
  });
});

describe("signUp — instalação que só aceita convidados", () => {
  beforeEach(async () => {
    vi.mocked(modoDeCadastro).mockResolvedValue("so_convite");
    const { moduloLigado } = await import("@/lib/instalacao/modulos");
    vi.mocked(moduloLigado).mockResolvedValue(false);
  });

  it("sem convite: recusa e não chama o engine", async () => {
    const { signUp } = await import("./signUp");
    expect(await signUp(entrada())).toEqual({ ok: false, error: "somente_convite" });
    expect(signUpWithEngine).not.toHaveBeenCalled();
  });

  it("com convite válido: segue para o engine", async () => {
    const { signInviteToken, INVITE_TTL_SECONDS } = await import("@/lib/auth/invite-token");
    const dados = entrada();
    const token = signInviteToken({
      invite_id: "00000000-0000-4000-8000-000000000003",
      email: dados.email,
      organization_id: "00000000-0000-4000-8000-000000000001",
      role: "agent",
      exp: Math.floor(Date.now() / 1000) + INVITE_TTL_SECONDS,
    });
    vi.mocked(signUpWithEngine).mockResolvedValue({
      ok: true,
      alreadyExists: false,
      sessionCreated: false,
      user: { id: "u-3" } as never,
    });

    const { signUp } = await import("./signUp");
    const res = await signUp(
      {
        full_name: "Convidada da Silva",
        email: dados.email,
        password: dados.password,
        password_confirm: dados.password_confirm,
      },
      token,
    );

    expect(res).toEqual({ ok: true, sessao_ativa: false });
    expect(signUpWithEngine).toHaveBeenCalled();
  });

  it("com convite e conta já existente → conta_ja_existe", async () => {
    const { signInviteToken, INVITE_TTL_SECONDS } = await import("@/lib/auth/invite-token");
    const dados = entrada();
    const token = signInviteToken({
      invite_id: "00000000-0000-4000-8000-000000000004",
      email: dados.email,
      organization_id: "00000000-0000-4000-8000-000000000001",
      role: "agent",
      exp: Math.floor(Date.now() / 1000) + INVITE_TTL_SECONDS,
    });
    vi.mocked(signUpWithEngine).mockResolvedValue({
      ok: true,
      alreadyExists: true,
      sessionCreated: false,
    });

    const { signUp } = await import("./signUp");
    const res = await signUp(
      {
        full_name: "Convidada da Silva",
        email: dados.email,
        password: dados.password,
        password_confirm: dados.password_confirm,
      },
      token,
    );

    expect(res).toEqual({ ok: false, error: "conta_ja_existe" });
  });
});

describe("signUp — idioma, fuso e teto de 72 bytes", () => {
  beforeEach(async () => {
    const { moduloLigado } = await import("@/lib/instalacao/modulos");
    vi.mocked(moduloLigado).mockResolvedValue(false);
    vi.mocked(signUpWithEngine).mockResolvedValue({
      ok: true,
      alreadyExists: false,
      sessionCreated: false,
      user: { id: "u-9" } as never,
    });
  });

  it("grava pistas saneadas em chaves próprias", async () => {
    const { signUp } = await import("./signUp");
    await signUp(entrada(), undefined, { idioma: "es", fuso: "America/Mexico_City" });
    const dados = vi.mocked(signUpWithEngine).mock.calls[0]?.[0]?.userMetadata ?? {};
    expect(dados.idioma_do_cadastro).toBe("es");
    expect(dados.fuso_do_cadastro).toBe("America/Mexico_City");
    expect(dados).not.toHaveProperty("locale");
    expect(dados).not.toHaveProperty("timezone");
  });

  it("descarta pistas inválidas", async () => {
    const { signUp } = await import("./signUp");
    await signUp(entrada(), undefined, { idioma: "xx-<script>", fuso: "America/Ciudad de México" });
    const dados = vi.mocked(signUpWithEngine).mock.calls[0]?.[0]?.userMetadata ?? {};
    expect(dados).not.toHaveProperty("idioma_do_cadastro");
    expect(dados).not.toHaveProperty("fuso_do_cadastro");
  });

  it("recusa senha acima de 72 bytes no schema antes do engine", async () => {
    const { signUp } = await import("./signUp");
    const senhaLonga = `Aa1!${"b".repeat(76)}`;
    const res = await signUp({ ...entrada(), password: senhaLonga, password_confirm: senhaLonga });

    expect(res).toMatchObject({ ok: false, error: "validation_error" });
    expect((res as { details?: Record<string, string[]> }).details?.password).toContain(
      SENHA_LONGA_DEMAIS,
    );
    expect(signUpWithEngine).not.toHaveBeenCalled();
  });
});
