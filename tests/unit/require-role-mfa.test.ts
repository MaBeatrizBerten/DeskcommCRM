/**
 * MFA como política de SESSÃO no `requireRole` (relatório de segurança da
 * comunidade).
 *
 * O gate de MFA vivia em `app/app/layout.tsx`, e layout não roda em rota de
 * API: uma sessão `aal1` de admin com TOTP cadastrado alcançava as rotas
 * gateadas por `requireRole("admin")` — token de API, convite de equipe, LGPD.
 *
 * Com a migração de `requireRole` para `@/lib/db` (`queryOne`) e do runtime de
 * auth para `@/lib/auth/engine/`, esta suíte mocka a leitura de papel no banco
 * (`queryOne`) e as decisões de MFA (`mfaEmDivida`/`mfaEmDividaEstrita`) para
 * exercitar o fluxo REAL de `requireRole`.
 */
import { beforeEach, describe, expect, it, vi } from "vitest";

import { requireRole } from "@/lib/auth/require-role";
import {
  loadAuthUser,
  mfaEmDivida,
  mfaEmDividaEstrita,
  orgAtivaSemPortao,
} from "@/lib/auth/server";
import type { AuthUser, Role } from "@/lib/auth/types";
import { queryOne } from "@/lib/db";

vi.mock("@/lib/auth/server", async (importOriginal) => {
  const real = await importOriginal<typeof import("@/lib/auth/server")>();
  return {
    ...real,
    loadAuthUser: vi.fn(),
    resolveActiveOrg: vi.fn(),
    orgAtivaSemPortao: vi.fn(),
    mfaEmDivida: vi.fn(async () => false),
    mfaEmDividaEstrita: vi.fn(async () => false),
  };
});
vi.mock("@/lib/db", () => ({ queryOne: vi.fn() }));
vi.mock("@/lib/auth/poder-de-plataforma", () => ({ agindoPeloPoderDePlataforma: vi.fn(async () => false) }));
vi.mock("@/lib/audit", () => ({
  audit: vi.fn(async () => undefined),
  isServiceRoleConfigured: () => false,
  hashEmail: (e: string) => e,
}));

const USER_ID = "11111111-1111-4111-8111-111111111111";
const ORG_ID = "22222222-2222-4222-8222-222222222222";

interface Cenario {
  role: Role;
  temFator: boolean;
  aal: "aal1" | "aal2";
  isPlatformAdmin?: boolean;
  /** O banco reconhece a sessão por um dispositivo confiável. */
  confiavel?: boolean;
}

function preparar(cenario: Cenario): void {
  const user: AuthUser = {
    id: USER_ID,
    email: "admin@teste.local",
    is_platform_admin: cenario.isPlatformAdmin ?? false,
    platform_admin_scope: cenario.isPlatformAdmin ? "full" : null,
    organizations: [],
  } as unknown as AuthUser;

  vi.mocked(loadAuthUser).mockResolvedValue(user);
  vi.mocked(orgAtivaSemPortao).mockResolvedValue({
    orgId: ORG_ID,
    name: "Org",
    role: cenario.role,
    org_status: "active",
  });
  vi.mocked(queryOne).mockResolvedValue({ role: cenario.role });
  const dividaEstrita = cenario.temFator && cenario.aal !== "aal2";
  const dividaBranda = dividaEstrita && !cenario.confiavel;
  vi.mocked(mfaEmDivida).mockResolvedValue(dividaBranda);
  vi.mocked(mfaEmDividaEstrita).mockResolvedValue(dividaEstrita);
}

beforeEach(() => {
  vi.clearAllMocks();
});

describe("requireRole — MFA é política de sessão, não de cadastro", () => {
  it("admin com fator cadastrado e sessão aal1 é BARRADO (o achado)", async () => {
    preparar({ role: "admin", temFator: true, aal: "aal1" });
    const r = await requireRole("admin", { requestId: "req-1" });
    expect(r.ok).toBe(false);
    if (!r.ok) {
      expect(r.response.status).toBe(403);
      const corpo = (await r.response.json()) as { error: { code: string } };
      expect(corpo.error.code).toBe("mfa_required");
    }
  });

  it("CONTROLE POSITIVO: o MESMO admin com sessão aal2 PASSA", async () => {
    preparar({ role: "admin", temFator: true, aal: "aal2" });
    const r = await requireRole("admin", { requestId: "req-2" });
    expect(r.ok).toBe(true);
  });

  it("sessão aal1 que o BANCO reconhece por dispositivo confiável PASSA", async () => {
    preparar({ role: "admin", temFator: true, aal: "aal1", confiavel: true });
    const r = await requireRole("admin", { requestId: "req-3" });
    expect(r.ok).toBe(true);
  });

  it("dispositivo confiável NÃO abre poder de plataforma: platform admin que é viewer aqui é barrado", async () => {
    preparar({ role: "viewer", temFator: true, aal: "aal1", isPlatformAdmin: true, confiavel: true });
    const r = await requireRole("admin", { allowPlatformAdmin: true });
    expect(r.ok).toBe(false);
    if (!r.ok) expect((await r.response.json()).error.code).toBe("mfa_required");
  });

  it("alvo pelo path numa org onde o platform admin NÃO é membro: confiança não basta", async () => {
    preparar({ role: "admin", temFator: true, aal: "aal1", isPlatformAdmin: true, confiavel: true });
    const r = await requireRole("admin", {
      allowPlatformAdmin: true,
      organizationId: "33333333-3333-4333-8333-333333333333",
      permiteOrgSuspensa: true,
    });
    expect(r.ok).toBe(false);
    if (!r.ok) expect((await r.response.json()).error.code).toBe("mfa_required");
  });

  it("o dono da instalação, ADMIN da própria empresa, usa a confiança nela", async () => {
    preparar({ role: "admin", temFator: true, aal: "aal1", isPlatformAdmin: true, confiavel: true });
    const r = await requireRole("admin", { allowPlatformAdmin: true });
    expect(r.ok).toBe(true);
  });

  it("admin que ainda NÃO cadastrou fator passa — senão não conseguiria cadastrar", async () => {
    preparar({ role: "admin", temFator: false, aal: "aal1" });
    const r = await requireRole("admin", { requestId: "req-3" });
    expect(r.ok).toBe(true);
  });

  it("QUEM TEM FATOR PROVA — mesmo num papel que a política não obriga", async () => {
    preparar({ role: "manager", temFator: true, aal: "aal1" });
    const r = await requireRole("manager", { requestId: "req-4" });
    expect(r.ok).toBe(false);
  });

  it("e quem NÃO tem fator não é cobrado, qualquer que seja o papel", async () => {
    for (const role of ["admin", "manager", "viewer"] as const) {
      preparar({ role, temFator: false, aal: "aal1" });
      const r = await requireRole(role, { requestId: `req-4-${role}` });
      expect(r.ok, role).toBe(true);
    }
  });

  it("platform admin em aal1 com fator é BARRADO — agora por TER fator", async () => {
    preparar({ role: "viewer", temFator: true, aal: "aal1", isPlatformAdmin: true });
    const r = await requireRole("viewer", { requestId: "req-5" });
    expect(r.ok).toBe(false);
  });

  it("falta de PAPEL continua respondendo forbidden_role, não mfa_required", async () => {
    preparar({ role: "viewer", temFator: true, aal: "aal1" });
    const r = await requireRole("admin", { requestId: "req-6" });
    expect(r.ok).toBe(false);
    if (!r.ok) {
      const corpo = (await r.response.json()) as { error: { code: string } };
      expect(corpo.error.code).toBe("forbidden_role");
    }
  });
});

describe("requireRole — leituras independentes em paralelo", () => {
  it("inicia MFA enquanto a consulta de papel ainda aguarda o banco", async () => {
    preparar({ role: "admin", temFator: false, aal: "aal1" });
    let liberar!: (value: { role: Role } | null) => void;
    vi.mocked(queryOne).mockImplementation(
      () =>
        new Promise((resolve) => {
          liberar = resolve;
        }),
    );
    const resultado = requireRole("admin");
    await vi.waitFor(() => expect(mfaEmDivida).toHaveBeenCalled());
    liberar({ role: "admin" });
    expect((await resultado).ok).toBe(true);
  });

  it("preserva forbidden_role mesmo se a leitura de MFA falhar", async () => {
    preparar({ role: "viewer", temFator: false, aal: "aal1" });
    vi.mocked(mfaEmDivida).mockRejectedValue(new Error("MFA indisponível"));
    const resultado = await requireRole("admin");
    expect(resultado.ok).toBe(false);
    if (!resultado.ok) expect((await resultado.response.json()).error.code).toBe("forbidden_role");
  });

  it("não libera acesso quando a leitura de MFA necessária falha", async () => {
    preparar({ role: "admin", temFator: false, aal: "aal1" });
    vi.mocked(mfaEmDivida).mockRejectedValue(new Error("MFA indisponível"));
    await expect(requireRole("admin")).rejects.toThrow("MFA indisponível");
  });
});

describe("requireRole — os caminhos que não passam pela leitura paralela", () => {
  const SUPORTE = {
    id: "33333333-3333-4333-8333-333333333333",
    organization_id: ORG_ID,
    actor_user_id: USER_ID,
    auth_session_id: "44444444-4444-4444-8444-444444444444",
    previous_organization_id: null,
    expires_at: "2099-01-01T00:00:00Z",
    name: "Org em suporte",
    locale: null,
    access_mode: "full" as const,
  };

  function comSuporte(status: "active" | "expired", cenario: Cenario) {
    preparar(cenario);
    vi.mocked(loadAuthUser).mockResolvedValue({
      id: USER_ID,
      email: "admin@teste.local",
      is_platform_admin: cenario.isPlatformAdmin ?? false,
      organizations: [],
      support: { ...SUPORTE, status },
    } as unknown as AuthUser);
  }

  it("acompanhamento encerrado é 403 sem ler papel nem MFA", async () => {
    comSuporte("expired", { role: "admin", temFator: true, aal: "aal1" });
    const r = await requireRole("viewer", { organizationId: ORG_ID });
    expect(r.ok).toBe(false);
    if (!r.ok) expect((await r.response.json()).error.code).toBe("forbidden");
    expect(queryOne).not.toHaveBeenCalled();
    expect(mfaEmDivida).not.toHaveBeenCalled();
  });

  it("platform admin FULL com opt-in e sessão aal2 passa sem ler papel", async () => {
    preparar({ role: "viewer", temFator: true, aal: "aal2", isPlatformAdmin: true });
    const r = await requireRole("admin", { allowPlatformAdmin: true });
    expect(r.ok).toBe(true);
    expect(queryOne).not.toHaveBeenCalled();
  });

  it("platform admin FULL com fator em aal1 é BARRADO: o atalho de escrita cobra MFA", async () => {
    preparar({ role: "viewer", temFator: true, aal: "aal1", isPlatformAdmin: true });
    const r = await requireRole("admin", { allowPlatformAdmin: true });
    expect(r.ok).toBe(false);
    if (!r.ok) expect((await r.response.json()).error.code).toBe("mfa_required");
  });

  it("acompanhamento ativo NÃO usa o atalho de platform admin: verifica MFA", async () => {
    comSuporte("active", {
      role: "admin",
      temFator: true,
      aal: "aal1",
      isPlatformAdmin: true,
    });
    const r = await requireRole("admin", { organizationId: ORG_ID, allowPlatformAdmin: true });
    expect(r.ok).toBe(false);
    if (!r.ok) expect((await r.response.json()).error.code).toBe("mfa_required");
    expect(mfaEmDivida).toHaveBeenCalledTimes(1);
    expect(queryOne).not.toHaveBeenCalled();
  });
});

describe("requireRole — a leitura paralela não vaza nem guarda nada", () => {
  it("MFA que rejeita DEPOIS do 403 de papel não vira unhandled rejection", async () => {
    preparar({ role: "viewer", temFator: false, aal: "aal1" });
    let rejeitar!: (e: Error) => void;
    vi.mocked(mfaEmDivida).mockImplementation(
      () =>
        new Promise((_, reject) => {
          rejeitar = reject;
        }),
    );
    const escapadas: unknown[] = [];
    const ouvinte = (motivo: unknown) => escapadas.push(motivo);
    process.on("unhandledRejection", ouvinte);
    try {
      const r = await requireRole("admin");
      expect(r.ok).toBe(false);
      if (!r.ok) expect((await r.response.json()).error.code).toBe("forbidden_role");
      rejeitar(new Error("MFA indisponível depois do 403"));
      await new Promise((resolve) => setTimeout(resolve, 20));
      expect(escapadas).toEqual([]);
    } finally {
      process.off("unhandledRejection", ouvinte);
    }
  });

  it("cada requisição relê papel e MFA — nada é guardado entre chamadas", async () => {
    preparar({ role: "admin", temFator: true, aal: "aal2" });
    expect((await requireRole("admin")).ok).toBe(true);
    vi.mocked(mfaEmDivida).mockResolvedValue(true);
    const r = await requireRole("admin");
    expect(r.ok).toBe(false);
    expect(queryOne).toHaveBeenCalledTimes(2);
    expect(mfaEmDivida).toHaveBeenCalledTimes(2);
  });
});
