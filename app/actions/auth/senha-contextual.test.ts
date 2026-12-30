import { beforeEach, describe, expect, it, vi } from "vitest";

import { signInviteToken } from "@/lib/auth/invite-token";
import { MENSAGEM_DA_SENHA_CONTEXTUAL } from "@/lib/auth/senha-contextual";
import { traduzir } from "@/lib/i18n/dicionario";

const h = vi.hoisted(() => ({
  marcaDaSaida: vi.fn(),
  signUp: vi.fn(),
  getSessionFromServerCookies: vi.fn(),
  updatePassword: vi.fn(),
  signOut: vi.fn(async () => undefined),
  loadAuthUser: vi.fn(),
  audit: vi.fn(async () => undefined),
  invalidar: vi.fn(),
  invalidarSessao: vi.fn(),
  redirect: vi.fn(),
  headers: new Headers({ "x-forwarded-for": "198.51.100.42", "x-request-id": "req-6142" }),
}));

vi.mock("next/headers", () => ({
  headers: vi.fn(async () => h.headers),
  cookies: vi.fn(async () => ({ set: vi.fn(), delete: vi.fn(), getAll: () => [] })),
}));
vi.mock("next/navigation", () => ({ redirect: h.redirect }));
vi.mock("@/lib/branding/saida", () => ({ marcaDaSaida: h.marcaDaSaida }));
vi.mock("@/lib/auth/politica-de-cadastro", () => ({ modoDeCadastro: vi.fn(async () => "aberto") }));
vi.mock("@/lib/auth/rate-limit", () => ({
  AUTH_LIMITS: { signup: { limit: 10, windowSeconds: 60 } },
  authRateLimited: vi.fn(async () => false),
  bloqueioProgressivoDeConta: vi.fn(async () => ({ bloqueado: false, degrau: 0 })),
  liberarBloqueioProgressivo: vi.fn(async () => undefined),
}));
vi.mock("@/lib/instalacao/modulos", () => ({ moduloLigado: vi.fn(async () => false) }));
vi.mock("@/lib/auth/server", () => ({ loadAuthUser: h.loadAuthUser }));
vi.mock("@/lib/auth/cache-curto", () => ({
  invalidarUsuario: h.invalidar,
  invalidarSessao: h.invalidarSessao,
  sessaoDosCookies: () => null,
}));
vi.mock("@/lib/auth/tentativas-no-servico", () => ({ zerarTentativasNoServico: vi.fn(async () => undefined) }));
vi.mock("@/lib/audit", async (orig) => ({
  ...(await orig<Record<string, unknown>>()),
  audit: h.audit,
}));
vi.mock("@/lib/logger", () => ({ logger: { error: vi.fn(), warn: vi.fn(), info: vi.fn() } }));
vi.mock("@/lib/auth/engine/service", () => ({
  signUp: h.signUp,
  getSessionFromServerCookies: h.getSessionFromServerCookies,
  updatePassword: h.updatePassword,
  signOut: h.signOut,
}));
vi.mock("@/lib/supabase/admin", () => ({
  createAdminClient: vi.fn(() => ({
    from: () => {
      const chain: Record<string, unknown> = {
        then: (resolve: (v: unknown) => unknown) =>
          Promise.resolve({ data: [], error: null }).then(resolve),
      };
      for (const m of ["select", "update", "in", "eq"]) chain[m] = () => chain;
      return chain;
    },
  })),
}));

import { signUp } from "./signUp";
import { trocarSenhaProvisoria } from "./trocarSenhaProvisoria";
import { updatePassword } from "./updatePassword";

const USER_ID = "11111111-1111-4111-8111-111111111111";
const ORG_ID = "22222222-2222-4222-8222-222222222222";
const SENHA_BOA = "V7k#pQ2$mZ9x";

beforeEach(() => {
  vi.clearAllMocks();
  h.headers = new Headers({ "x-forwarded-for": "198.51.100.42", "x-request-id": "req-6142" });
  h.marcaDaSaida.mockResolvedValue({ nome: "AcmeCRM" });
  h.signUp.mockResolvedValue({
    ok: true,
    alreadyExists: false,
    sessionCreated: false,
    user: { id: USER_ID },
  });
  h.getSessionFromServerCookies.mockResolvedValue({
    user: { id: USER_ID, email: "teodoro.vasquez@empresa.test" },
    session: { id: "s-1", aal: "aal1" },
  });
  h.updatePassword.mockResolvedValue({ ok: true });
  h.loadAuthUser.mockResolvedValue({
    id: USER_ID,
    email: "teodoro.vasquez@empresa.test",
    full_name: "Teodoro Vasquez",
    avatar_url: null,
    is_platform_admin: false,
    idioma: "pt-BR",
    organizations: [
      {
        organization_id: ORG_ID,
        organization_name: "Empresa",
        role: "agent",
        org_status: "active",
        senha_provisoria: true,
      },
    ],
  });
});

describe("signUp — recusa senha com marca ou parte local do e-mail (#6142)", () => {
  it("recusa senha contendo o nome da marca da instalação com sufixo", async () => {
    const senha = "AcmeCRM#2026!";
    const res = await signUp({
      org_name: "Empresa Nova",
      email: "pessoa@empresa.test",
      password: senha,
      password_confirm: senha,
    });

    expect(res).toEqual({
      ok: false,
      error: "validation_error",
      details: { password: [MENSAGEM_DA_SENHA_CONTEXTUAL] },
    });
    expect(h.marcaDaSaida).toHaveBeenCalledWith(null);
    expect(h.signUp).not.toHaveBeenCalled();
  });

  it("em convite, consulta marcaDaSaida da organização", async () => {
    h.marcaDaSaida.mockResolvedValue({ nome: "ClinicaLuz" });
    const token = signInviteToken({
      invite_id: "33333333-3333-4333-8333-333333333333",
      email: "ana@clinica.test",
      organization_id: ORG_ID,
      role: "agent",
      exp: Math.floor(Date.now() / 1000) + 3600,
    });
    const senha = "ClinicaLuz!2026";
    const res = await signUp(
      { full_name: "Ana", email: "ana@clinica.test", password: senha, password_confirm: senha },
      token,
    );

    expect(res).toEqual({
      ok: false,
      error: "validation_error",
      details: { password: [MENSAGEM_DA_SENHA_CONTEXTUAL] },
    });
    expect(h.marcaDaSaida).toHaveBeenCalledWith(ORG_ID);
    expect(h.signUp).not.toHaveBeenCalled();
  });

  it("recusa senha contendo a parte local do e-mail (>= 4 chars) e traduz para es", async () => {
    const senha = "Teodoro.Vasquez#2026";
    const res = await signUp(
      {
        org_name: "Empresa Nova",
        email: "teodoro.vasquez@empresa.test",
        password: senha,
        password_confirm: senha,
      },
      undefined,
      { idioma: "es" },
    );

    expect(res).toEqual({
      ok: false,
      error: "validation_error",
      details: { password: [traduzir(MENSAGEM_DA_SENHA_CONTEXTUAL, "es")] },
    });
    expect(h.signUp).not.toHaveBeenCalled();
  });

  it("aceita senha boa no cadastro", async () => {
    const senha = "Ana!Seguro#9876";
    const res = await signUp({
      org_name: "Empresa Nova",
      email: "ana@empresa.test",
      password: senha,
      password_confirm: senha,
    });

    expect(res).toEqual({ ok: true, sessao_ativa: false });
    expect(h.signUp).toHaveBeenCalledTimes(1);
  });
});

describe("updatePassword — recusa senha com marca ou parte local do e-mail (#6142)", () => {
  it("recusa senha contendo a marca resolvida", async () => {
    const senha = "AcmeCRM#2026!";
    const res = await updatePassword({ password: senha, password_confirm: senha });

    expect(res).toEqual({
      ok: false,
      error: "validation_error",
      details: { password: [MENSAGEM_DA_SENHA_CONTEXTUAL] },
    });
    expect(h.marcaDaSaida).toHaveBeenCalledWith(ORG_ID);
    expect(h.updatePassword).not.toHaveBeenCalled();
  });

  it("recusa senha contendo a parte local do e-mail e traduz", async () => {
    h.loadAuthUser.mockResolvedValue({
      id: USER_ID,
      email: "teodoro.vasquez@empresa.test",
      idioma: "es",
      organizations: [{ organization_id: ORG_ID }],
    });
    const senha = "X9!teodoro.vasquez#1";
    const res = await updatePassword({ password: senha, password_confirm: senha });

    expect(res).toEqual({
      ok: false,
      error: "validation_error",
      details: { password: [traduzir(MENSAGEM_DA_SENHA_CONTEXTUAL, "es")] },
    });
    expect(h.updatePassword).not.toHaveBeenCalled();
  });

  it("aceita senha boa na recuperação", async () => {
    await updatePassword({ password: SENHA_BOA, password_confirm: SENHA_BOA });
    expect(h.updatePassword).toHaveBeenCalledWith({
      userId: USER_ID,
      newPassword: SENHA_BOA,
      rejectSamePassword: true,
    });
    expect(h.redirect).toHaveBeenCalledWith("/login?reset=success");
  });
});

describe("trocarSenhaProvisoria — recusa senha com marca ou parte local do e-mail (#6142)", () => {
  it("recusa senha contendo a marca resolvida da organização", async () => {
    h.marcaDaSaida.mockResolvedValue({ nome: "ClinicaLuz" });
    const senha = "ClinicaLuz#2026!";
    const res = await trocarSenhaProvisoria({ password: senha, password_confirm: senha });

    expect(res).toEqual({
      ok: false,
      error: "validation_error",
      details: { password: [MENSAGEM_DA_SENHA_CONTEXTUAL] },
    });
    expect(h.marcaDaSaida).toHaveBeenCalledWith(ORG_ID);
    expect(h.updatePassword).not.toHaveBeenCalled();
  });

  it("recusa senha contendo a parte local do e-mail e traduz", async () => {
    h.loadAuthUser.mockResolvedValue({
      id: USER_ID,
      email: "teodoro.vasquez@empresa.test",
      idioma: "es",
      organizations: [{ organization_id: ORG_ID, senha_provisoria: true }],
    });
    const senha = "Teodoro.Vasquez#2026";
    const res = await trocarSenhaProvisoria({ password: senha, password_confirm: senha });

    expect(res).toEqual({
      ok: false,
      error: "validation_error",
      details: { password: [traduzir(MENSAGEM_DA_SENHA_CONTEXTUAL, "es")] },
    });
    expect(h.updatePassword).not.toHaveBeenCalled();
  });

  it("aceita senha boa na troca de senha provisória", async () => {
    await trocarSenhaProvisoria({ password: SENHA_BOA, password_confirm: SENHA_BOA });
    expect(h.updatePassword).toHaveBeenCalledWith({
      userId: USER_ID,
      newPassword: SENHA_BOA,
      rejectSamePassword: true,
    });
    expect(h.redirect).toHaveBeenCalledWith("/app");
  });
});
