import { beforeEach, describe, expect, it, vi } from "vitest";

type EventoDeAudit = {
  action: string;
  actorUserId?: string;
  organizationId?: string;
  metadata?: Record<string, unknown>;
};

const h = vi.hoisted(() => ({
  loadAuthUser: vi.fn(),
  updatePassword: vi.fn(),
  audit: vi.fn(async (_e: EventoDeAudit) => undefined),
  invalidar: vi.fn(),
  adminUpdate: vi.fn(),
  limpaErro: null as null | { message: string; code?: string },
  redirect: vi.fn(),
  log: vi.fn(),
  zerar: vi.fn(async () => undefined),
}));

vi.mock("next/headers", () => ({
  headers: vi.fn(async () => ({ get: () => null })),
}));
vi.mock("next/navigation", () => ({ redirect: h.redirect }));
vi.mock("@/lib/http/ip-do-cliente", () => ({ ipDoCliente: () => null }));
vi.mock("@/lib/auth/server", () => ({ loadAuthUser: h.loadAuthUser }));
vi.mock("@/lib/auth/cache-curto", () => ({ invalidarUsuario: h.invalidar }));
vi.mock("@/lib/auth/tentativas-no-servico", () => ({ zerarTentativasNoServico: h.zerar }));
vi.mock("@/lib/audit", () => ({ audit: h.audit }));
vi.mock("@/lib/logger", () => ({ logger: { error: h.log, warn: vi.fn(), info: vi.fn() } }));
vi.mock("@/lib/auth/engine/service", () => ({
  updatePassword: h.updatePassword,
}));
vi.mock("@/lib/supabase/admin", () => ({
  createAdminClient: () => ({
    from: () => ({
      update: (payload: Record<string, unknown>) => {
        h.adminUpdate(payload);
        const passo = {
          in: () => passo,
          eq: () => passo,
          then: (resolve: (v: { error: unknown }) => unknown) =>
            Promise.resolve({ error: h.limpaErro }).then(resolve),
        };
        return passo;
      },
    }),
  }),
}));

import { trocarSenhaProvisoria } from "./trocarSenhaProvisoria";

const USER_ID = "11111111-1111-4111-8111-111111111111";
const ORG = "22222222-2222-4222-8222-222222222222";
const SENHA_NOVA = "MinhaSenha#2026";

function usuarioCom(senhaProvisoria: boolean | undefined, extra: Record<string, unknown> = {}) {
  return {
    id: USER_ID,
    email: "pessoa@empresa.test",
    full_name: "Pessoa",
    avatar_url: null,
    is_platform_admin: false,
    idioma: "pt-BR",
    organizations: [
      {
        organization_id: ORG,
        organization_name: "Empresa",
        role: "agent",
        org_status: "active",
        senha_provisoria: senhaProvisoria,
      },
    ],
    ...extra,
  };
}

const entrada = { password: SENHA_NOVA, password_confirm: SENHA_NOVA };

beforeEach(() => {
  vi.clearAllMocks();
  h.limpaErro = null;
  h.updatePassword.mockResolvedValue({ ok: true });
  h.loadAuthUser.mockResolvedValue(usuarioCom(true));
});

describe("trocarSenhaProvisoria — o gate do primeiro acesso", () => {
  it("troca a senha, apaga a marca, derruba o snapshot e leva para /app", async () => {
    const res = await trocarSenhaProvisoria(entrada);

    expect(res).toBeUndefined();
    expect(h.updatePassword).toHaveBeenCalledWith({
      userId: USER_ID,
      newPassword: SENHA_NOVA,
      rejectSamePassword: true,
    });
    expect(h.adminUpdate).toHaveBeenCalledWith({ senha_provisoria: false });
    expect(h.invalidar).toHaveBeenCalledWith(USER_ID);
    expect(h.redirect).toHaveBeenCalledWith("/app");

    const evento = h.audit.mock.calls[0]![0];
    expect(evento.action).toBe("auth.password_change_completed");
    expect(evento.actorUserId).toBe(USER_ID);
    expect(evento.metadata).toEqual({ organizacoes: [ORG] });
    expect(JSON.stringify(evento.metadata)).not.toContain(SENHA_NOVA);
    expect(JSON.stringify(h.log.mock.calls)).not.toContain(SENHA_NOVA);
  });

  it("senha trocada zera as falhas de senha; troca recusada, não", async () => {
    await trocarSenhaProvisoria(entrada);
    expect(h.zerar).toHaveBeenCalledExactlyOnceWith(USER_ID, "senha");

    h.zerar.mockClear();
    h.updatePassword.mockResolvedValue({ ok: false, error: "update_failed", reason: "recusada" });
    await trocarSenhaProvisoria(entrada);
    expect(h.zerar).not.toHaveBeenCalled();
  });

  it("convidado (sem a marca) não é afetado", async () => {
    h.loadAuthUser.mockResolvedValue(usuarioCom(undefined));
    const res = await trocarSenhaProvisoria(entrada);
    expect(res).toMatchObject({ ok: false, error: "not_required" });
    expect(h.updatePassword).not.toHaveBeenCalled();
    expect(h.invalidar).not.toHaveBeenCalled();
    expect(h.audit).not.toHaveBeenCalled();
  });

  it("sem sessão devolve session_expired", async () => {
    h.loadAuthUser.mockResolvedValue(null);
    const res = await trocarSenhaProvisoria(entrada);
    expect(res).toMatchObject({ ok: false, error: "session_expired" });
    expect(h.updatePassword).not.toHaveBeenCalled();
  });

  it("senha fraca é recusada antes de chamar o engine", async () => {
    const res = await trocarSenhaProvisoria({ password: "senhafraca", password_confirm: "senhafraca" });
    expect(res).toMatchObject({ ok: false, error: "validation_error" });
    expect(h.updatePassword).not.toHaveBeenCalled();
  });

  it("senhas que não coincidem são recusadas", async () => {
    const res = await trocarSenhaProvisoria({ password: SENHA_NOVA, password_confirm: `${SENHA_NOVA}1` });
    expect(res).toMatchObject({ ok: false, error: "validation_error" });
    expect(h.updatePassword).not.toHaveBeenCalled();
  });

  it("repetir a senha atual é same_password — e a marca não cai", async () => {
    h.updatePassword.mockResolvedValue({ ok: false, error: "same_password" });
    const res = await trocarSenhaProvisoria(entrada);
    expect(res).toMatchObject({ ok: false, error: "same_password" });
    expect(h.adminUpdate).not.toHaveBeenCalled();
    expect(h.invalidar).not.toHaveBeenCalled();
  });

  it("falha do engine audita auth.password_change_failed sem vazar senha", async () => {
    h.updatePassword.mockResolvedValue({
      ok: false,
      error: "update_failed",
      reason: `weird failure for ${SENHA_NOVA}`,
    });
    const res = await trocarSenhaProvisoria(entrada);
    expect(res).toMatchObject({ ok: false, error: "update_failed" });
    const evento = h.audit.mock.calls[0]![0];
    expect(evento.action).toBe("auth.password_change_failed");
    expect(JSON.stringify(evento.metadata)).not.toContain(SENHA_NOVA);
  });

  it("falha ao apagar a marca é declarada", async () => {
    h.limpaErro = { message: "boom", code: "XX000" };
    const res = await trocarSenhaProvisoria(entrada);
    expect(res).toMatchObject({ ok: false, error: "update_failed" });
    expect(h.redirect).not.toHaveBeenCalled();
    expect(h.invalidar).not.toHaveBeenCalled();
    expect(h.log).toHaveBeenCalled();
  });

  it("sessão de acompanhamento nunca é obrigada a trocar", async () => {
    h.loadAuthUser.mockResolvedValue(
      usuarioCom(true, {
        support: { status: "active", organization_id: ORG, name: "Empresa", access_mode: "full" },
      }),
    );
    const res = await trocarSenhaProvisoria(entrada);
    expect(res).toMatchObject({ ok: false, error: "not_required" });
    expect(h.updatePassword).not.toHaveBeenCalled();
  });
});

describe("trocarSenhaProvisoria — régua do bloqueio progressivo (issue #4743)", () => {
  it("conta trancada no degrau mais alto não troca a senha", async () => {
    const { registrarFalhaNaRegua } = await import("@/lib/auth/rate-limit");
    for (let i = 0; i < 10; i++) await registrarFalhaNaRegua("pessoa@empresa.test");

    const res = await trocarSenhaProvisoria(entrada);
    expect(res).toMatchObject({ ok: false, error: "rate_limited" });
    expect(h.updatePassword).not.toHaveBeenCalled();
    expect(h.redirect).not.toHaveBeenCalled();
  });

  it("conta livre continua trocando normalmente", async () => {
    const { liberarBloqueioProgressivo } = await import("@/lib/auth/rate-limit");
    await liberarBloqueioProgressivo("pessoa@empresa.test");

    await trocarSenhaProvisoria(entrada);
    expect(h.updatePassword).toHaveBeenCalledTimes(1);
    expect(h.redirect).toHaveBeenCalledWith("/app");
  });
});
