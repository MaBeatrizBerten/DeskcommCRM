import { beforeEach, describe, expect, it, vi } from "vitest";

const m = vi.hoisted(() => ({
  audit: vi.fn(),
  redirect: vi.fn(),
  getSessionFromServerCookies: vi.fn(),
  updatePassword: vi.fn(),
  signOut: vi.fn(async () => undefined),
  marcados: [] as Array<{ organization_id: string }>,
  adminUpdate: vi.fn(),
  adminIn: vi.fn(),
  adminEq: vi.fn(),
  adminErro: null as null | { code: string },
  invalidar: vi.fn(),
  invalidarSessao: vi.fn(),
  zerar: vi.fn(async () => undefined),
  logErro: vi.fn(),
  deleteCookie: vi.fn(),
}));

function cadeia(resultado: () => unknown, espioes: Record<string, (...a: unknown[]) => void> = {}) {
  const c: Record<string, unknown> = {
    then: (ok: (v: unknown) => void) => ok(resultado()),
  };
  for (const metodo of ["select", "update", "in", "eq"]) {
    c[metodo] = (...args: unknown[]) => {
      espioes[metodo]?.(...args);
      return c;
    };
  }
  return c;
}

vi.mock("next/headers", () => ({
  headers: async () => new Headers({ "x-request-id": "req-4313" }),
  cookies: async () => ({ delete: m.deleteCookie, getAll: () => [] }),
}));
vi.mock("next/navigation", () => ({ redirect: m.redirect }));
vi.mock("@/lib/audit", () => ({ audit: m.audit }));
vi.mock("@/lib/auth/engine/service", () => ({
  getSessionFromServerCookies: m.getSessionFromServerCookies,
  updatePassword: m.updatePassword,
  signOut: m.signOut,
}));
vi.mock("@/lib/supabase/admin", () => ({
  createAdminClient: () => ({
    from: () =>
      cadeia(
        () => ({ data: m.marcados, error: m.adminErro }),
        {
          update: m.adminUpdate,
          in: m.adminIn,
          eq: m.adminEq,
        },
      ),
  }),
}));
vi.mock("@/lib/auth/tentativas-no-servico", () => ({ zerarTentativasNoServico: m.zerar }));
vi.mock("@/lib/auth/cache-curto", () => ({
  invalidarUsuario: m.invalidar,
  invalidarSessao: m.invalidarSessao,
  sessaoDosCookies: () => null,
}));
vi.mock("@/lib/auth/server", () => ({ loadAuthUser: async () => ({ support: null }) }));
vi.mock("@/lib/logger", () => ({ logger: { error: m.logErro, warn: vi.fn(), info: vi.fn() } }));

const { updatePassword } = await import("./updatePassword");

const MENSAGEM =
  "A senha deve ter no máximo 72 caracteres (acentos e emojis contam mais de um)";
const SENHA_72_BYTES = `Aa1!${"b".repeat(68)}`;
const SENHA_73_BYTES = `${SENHA_72_BYTES}b`;
const SENHA_80 = `Aa1!${"b".repeat(76)}`;

beforeEach(() => {
  vi.clearAllMocks();
  m.getSessionFromServerCookies.mockResolvedValue({
    user: { id: "u-ana", email: "ana@example.com" },
    session: { id: "s-1", aal: "aal1" },
  });
  m.updatePassword.mockResolvedValue({ ok: true });
  m.marcados = [];
  m.adminErro = null;
});

describe("updatePassword — recuperação desliga a senha provisória (#3876)", () => {
  const SENHA = "Nova-senha-1";

  it("quem tinha a marca sai dela: escrita pelo servidor, só nos vínculos da própria pessoa", async () => {
    m.marcados = [{ organization_id: "org-a" }];
    await updatePassword({ password: SENHA, password_confirm: SENHA });

    expect(m.adminUpdate).toHaveBeenCalledWith({ senha_provisoria: false });
    expect(m.adminIn).toHaveBeenCalledWith("organization_id", ["org-a"]);
    expect(m.adminEq).toHaveBeenCalledWith("user_id", "u-ana");
    expect(m.invalidar).toHaveBeenCalledWith("u-ana");
    expect(m.signOut).toHaveBeenCalledWith({ sessionId: "s-1", userId: "u-ana", scope: "local" });
    expect(m.redirect).toHaveBeenCalledWith("/login?reset=success");
  });

  it("senha trocada zera as falhas de senha que o serviço de login contou", async () => {
    await updatePassword({ password: SENHA, password_confirm: SENHA });
    expect(m.zerar).toHaveBeenCalledWith("u-ana", "senha");
  });

  it("sem marca, nada é escrito", async () => {
    await updatePassword({ password: SENHA, password_confirm: SENHA });
    expect(m.adminUpdate).not.toHaveBeenCalled();
    expect(m.redirect).toHaveBeenCalledWith("/login?reset=success");
  });

  it("falha ao limpar é registrada e não desfaz a recuperação", async () => {
    m.marcados = [{ organization_id: "org-a" }];
    m.adminErro = { code: "XX000" };
    await updatePassword({ password: SENHA, password_confirm: SENHA });
    expect(m.logErro).toHaveBeenCalled();
    expect(m.redirect).toHaveBeenCalledWith("/login?reset=success");
  });

  it("senha recusada pelo engine não mexe na marca", async () => {
    m.marcados = [{ organization_id: "org-a" }];
    m.updatePassword.mockResolvedValueOnce({ ok: false, error: "update_failed", reason: "boom" });
    await updatePassword({ password: SENHA, password_confirm: SENHA });
    expect(m.adminUpdate).not.toHaveBeenCalled();
  });
});

describe("updatePassword — teto de 72 bytes (issue #4313)", () => {
  it("recusa 73 bytes no schema, sem consultar sessão nem chamar o engine", async () => {
    expect(Buffer.byteLength(SENHA_73_BYTES, "utf8")).toBe(73);
    const res = await updatePassword({ password: SENHA_73_BYTES, password_confirm: SENHA_73_BYTES });

    expect(res).toMatchObject({ ok: false, error: "validation_error" });
    expect(res.details?.password).toContain(MENSAGEM);
    expect(m.getSessionFromServerCookies).not.toHaveBeenCalled();
    expect(m.updatePassword).not.toHaveBeenCalled();
  });

  it("recusa 80 caracteres antes de chegar ao engine", async () => {
    const res = await updatePassword({ password: SENHA_80, password_confirm: SENHA_80 });
    expect(res).toMatchObject({ ok: false, error: "validation_error" });
    expect(res.details?.password).toContain(MENSAGEM);
    expect(m.getSessionFromServerCookies).not.toHaveBeenCalled();
    expect(m.updatePassword).not.toHaveBeenCalled();
  });

  it("same_password continua igual", async () => {
    m.updatePassword.mockResolvedValue({ ok: false, error: "same_password" });
    const res = await updatePassword({ password: SENHA_72_BYTES, password_confirm: SENHA_72_BYTES });
    expect(res).toEqual({ ok: false, error: "same_password" });
  });
});
