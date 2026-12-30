import { beforeEach, describe, expect, it, vi } from "vitest";

import { headers } from "next/headers";
import { getSessionFromServerCookies, updateUserMetadata } from "@/lib/auth/engine/service";
import { requireAuth, resolveActiveOrg } from "@/lib/auth/server";
import { ensureTenantForUser } from "@/lib/auth/provision";
import { modoDeCadastro } from "@/lib/auth/politica-de-cadastro";
import { createRegistrationRequest, estadoDoPedido } from "@/lib/auth/registration-requests";
import { acessoFoiRevogado } from "@/lib/auth/vinculo-revogado";

vi.mock("next/headers", () => ({ headers: vi.fn() }));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn() }));
vi.mock("next/navigation", () => ({
  redirect: vi.fn((destino: string) => {
    throw new Error(`NEXT_REDIRECT:${destino}`);
  }),
}));
vi.mock("@/lib/auth/engine/service", () => ({
  getSessionFromServerCookies: vi.fn(),
  updateUserMetadata: vi.fn(async () => ({ ok: true })),
}));
vi.mock("@/lib/auth/cache-curto", () => ({ invalidarUsuario: vi.fn() }));
vi.mock("@/lib/auth/server", () => ({ requireAuth: vi.fn(), resolveActiveOrg: vi.fn() }));
vi.mock("@/lib/auth/provision", () => ({ ensureTenantForUser: vi.fn() }));
vi.mock("@/lib/auth/politica-de-cadastro", () => ({
  modoDeCadastro: vi.fn(async () => "aberto"),
}));
vi.mock("@/lib/auth/registration-requests", () => ({
  createRegistrationRequest: vi.fn(async () => ({ created: true, id: "pedido-1" })),
  estadoDoPedido: vi.fn(async () => null),
}));
vi.mock("@/lib/auth/vinculo-revogado", () => ({
  acessoFoiRevogado: vi.fn(async () => false),
}));
vi.mock("@/lib/audit", async (orig) => ({
  ...(await orig<Record<string, unknown>>()),
  audit: vi.fn(async () => undefined),
}));

const USUARIO = { id: "11111111-1111-4111-8111-111111111111", email: "dono@exemplo.com.br" };
const PLANO = "33333333-3333-4333-8333-333333333333";

function comUsuario(user_metadata: Record<string, unknown> = {}) {
  vi.mocked(getSessionFromServerCookies).mockResolvedValue({
    user: { ...USUARIO, user_metadata },
    session: { id: "s-1", aal: "aal1" },
  } as never);
}

describe("recoverOrganization", () => {
  beforeEach(() => {
    vi.resetModules();
    vi.clearAllMocks();
    vi.mocked(headers).mockResolvedValue({
      get: (k: string) => (k === "x-forwarded-for" ? "203.0.113.42" : null),
    } as never);
    vi.mocked(requireAuth).mockResolvedValue({ id: USUARIO.id } as never);
    vi.mocked(resolveActiveOrg).mockResolvedValue(null);
    vi.mocked(modoDeCadastro).mockResolvedValue("aberto");
    vi.mocked(acessoFoiRevogado).mockResolvedValue(false);
    vi.mocked(ensureTenantForUser).mockResolvedValue({
      provisioned: true,
      organizationId: "22222222-2222-4222-8222-222222222222",
    } as never);
    comUsuario();
  });

  it("conta sem organização: provisiona e sai para o onboarding", async () => {
    const { recoverOrganization } = await import("./recoverOrganization");

    await expect(recoverOrganization("Clínica Boa Vista")).rejects.toThrow(
      "NEXT_REDIRECT:/onboarding/welcome",
    );
    expect(ensureTenantForUser).toHaveBeenCalledTimes(1);

    const [usuario, opcoes] = vi.mocked(ensureTenantForUser).mock.calls[0]!;
    expect(usuario.user_metadata?.org_name).toBe("Clínica Boa Vista");
    expect(opcoes?.source).toBe("recovery");
  });

  it("quem já tem organização não ganha uma segunda", async () => {
    vi.mocked(resolveActiveOrg).mockResolvedValue({ orgId: "existente" } as never);
    const { recoverOrganization } = await import("./recoverOrganization");

    await expect(recoverOrganization("Empresa Nova")).rejects.toThrow("NEXT_REDIRECT:/app");
    expect(ensureTenantForUser).not.toHaveBeenCalled();
  });

  it("quem tem convite pendente não vira dono de empresa própria", async () => {
    comUsuario({ invite_token: "token-que-nao-decodifica" });
    const { recoverOrganization } = await import("./recoverOrganization");

    await expect(recoverOrganization("Empresa Nova")).resolves.toEqual({
      ok: false,
      error: "invite_pending",
    });
    expect(ensureTenantForUser).not.toHaveBeenCalled();
  });

  it("o nome passa por Zod antes de qualquer coisa", async () => {
    const { recoverOrganization } = await import("./recoverOrganization");

    await expect(recoverOrganization("x")).resolves.toEqual({
      ok: false,
      error: "validation_error",
    });
    await expect(recoverOrganization("n".repeat(121))).resolves.toEqual({
      ok: false,
      error: "validation_error",
    });
    expect(requireAuth).not.toHaveBeenCalled();
    expect(ensureTenantForUser).not.toHaveBeenCalled();
  });

  it("o teto por identidade entra antes da escrita", async () => {
    const { recoverOrganization } = await import("./recoverOrganization");

    for (let i = 0; i < 4; i++) {
      try {
        await recoverOrganization(`Empresa ${i}`);
      } catch {
        // redirect esperado
      }
    }
    expect(vi.mocked(ensureTenantForUser).mock.calls.length).toBeLessThanOrEqual(3);
  });

  it("#2846 o plano escolhido nesta tela vence o que a conta trazia", async () => {
    comUsuario({ org_name: "Velho", cobranca_plan_id: "44444444-4444-4444-8444-444444444444" });
    const { recoverOrganization } = await import("./recoverOrganization");

    await expect(recoverOrganization("Clínica Boa Vista", PLANO)).rejects.toThrow(
      "NEXT_REDIRECT:/onboarding/welcome",
    );
    expect(vi.mocked(ensureTenantForUser).mock.calls[0]![0].user_metadata).toMatchObject({
      org_name: "Clínica Boa Vista",
      cobranca_plan_id: PLANO,
    });
  });

  it("#2846 gatilho recusa por falta de plano", async () => {
    vi.mocked(ensureTenantForUser).mockRejectedValue(
      new Error("signup provisioning: org insert failed: plano_obrigatorio"),
    );
    const { recoverOrganization } = await import("./recoverOrganization");

    await expect(recoverOrganization("Clínica Boa Vista")).resolves.toEqual({
      ok: false,
      error: "plano_obrigatorio",
    });
  });

  it("plano que não é uuid para antes de qualquer escrita", async () => {
    const { recoverOrganization } = await import("./recoverOrganization");

    await expect(recoverOrganization("Clínica Boa Vista", "1 or 1=1")).resolves.toEqual({
      ok: false,
      error: "validation_error",
    });
    expect(ensureTenantForUser).not.toHaveBeenCalled();
  });

  it("provisionamento que levanta vira erro tratado", async () => {
    vi.mocked(ensureTenantForUser).mockRejectedValue(new Error("banco fora do ar"));
    const { recoverOrganization } = await import("./recoverOrganization");

    await expect(recoverOrganization("Clínica Boa Vista")).resolves.toEqual({
      ok: false,
      error: "provision_failed",
    });
  });
});

describe("o laço está cortado nos três pontos que o formavam", () => {
  const PONTOS: Array<[string, string]> = [
    ["app/onboarding/layout.tsx", 'if (!activeOrg) redirect("/get-started")'],
    ["app/onboarding/page.tsx", 'if (!activeOrg) redirect("/get-started")'],
    ["app/auth/confirm/route.ts", 'return await sair("/get-started")'],
  ];

  it.each(PONTOS)("%s manda para a saída, não de volta para o login", async (arquivo, esperado) => {
    const { readFileSync } = await import("node:fs");
    const { join } = await import("node:path");
    const fonte = readFileSync(join(process.cwd(), arquivo), "utf8");
    expect(fonte).toContain(esperado);
  });

  it("o estado vazio do Inbox oferece a porta", async () => {
    const { readFileSync } = await import("node:fs");
    const { join } = await import("node:path");
    const fonte = readFileSync(join(process.cwd(), "app/app/inbox/page.tsx"), "utf8");
    expect(fonte).toContain("<AvisoSemOrganizacao");
    const aviso = readFileSync(
      join(process.cwd(), "components/shell/AvisoSemOrganizacao.tsx"),
      "utf8",
    );
    expect(aviso).toContain('href="/get-started"');
  });
});

describe("recoverOrganization — instalação que só aceita convidados", () => {
  beforeEach(() => {
    vi.resetModules();
    vi.clearAllMocks();
    vi.mocked(headers).mockResolvedValue({
      get: (k: string) => (k === "x-forwarded-for" ? "203.0.113.43" : null),
    } as never);
    vi.mocked(requireAuth).mockResolvedValue({ id: USUARIO.id } as never);
    vi.mocked(resolveActiveOrg).mockResolvedValue(null);
    vi.mocked(acessoFoiRevogado).mockResolvedValue(false);
    vi.mocked(ensureTenantForUser).mockResolvedValue({
      provisioned: true,
      organizationId: "22222222-2222-4222-8222-222222222222",
    } as never);
    comUsuario();
  });

  it("recusa, e não chega a provisionar", async () => {
    vi.mocked(modoDeCadastro).mockResolvedValue("so_convite");
    const { recoverOrganization } = await import("./recoverOrganization");
    expect(await recoverOrganization("Plata Iphones")).toEqual({
      ok: false,
      error: "somente_convite",
    });
    expect(ensureTenantForUser).not.toHaveBeenCalled();
  });

  it("CONTROLE — aberto, a recuperação continua funcionando", async () => {
    vi.mocked(modoDeCadastro).mockResolvedValue("aberto");
    const { recoverOrganization } = await import("./recoverOrganization");
    await expect(recoverOrganization("Plata Iphones")).rejects.toThrow(
      "NEXT_REDIRECT:/onboarding/welcome",
    );
    expect(ensureTenantForUser).toHaveBeenCalled();
  });
});

describe("recoverOrganization — instalação com aprovação", () => {
  beforeEach(() => {
    vi.resetModules();
    vi.clearAllMocks();
    vi.mocked(headers).mockResolvedValue({
      get: (k: string) => (k === "x-forwarded-for" ? "203.0.113.44" : null),
    } as never);
    vi.mocked(requireAuth).mockResolvedValue({ id: USUARIO.id } as never);
    vi.mocked(resolveActiveOrg).mockResolvedValue(null);
    vi.mocked(acessoFoiRevogado).mockResolvedValue(false);
    vi.mocked(ensureTenantForUser).mockResolvedValue({
      provisioned: true,
      organizationId: "22222222-2222-4222-8222-222222222222",
    } as never);
    vi.mocked(createRegistrationRequest).mockResolvedValue({ created: true, id: "pedido-1" });
    vi.mocked(estadoDoPedido).mockResolvedValue(null);
    vi.mocked(updateUserMetadata).mockResolvedValue({ ok: true });
    comUsuario();
  });

  it("o pedido entra pendente e a empresa não nasce", async () => {
    vi.mocked(modoDeCadastro).mockResolvedValue("com_aprovacao");
    const { recoverOrganization } = await import("./recoverOrganization");

    await expect(recoverOrganization("Clínica Boa Vista")).rejects.toThrow(
      "NEXT_REDIRECT:/get-started",
    );
    expect(createRegistrationRequest).toHaveBeenCalledWith(USUARIO.id, "Clínica Boa Vista");
    expect(ensureTenantForUser).not.toHaveBeenCalled();
  });

  it("#2846 o plano escolhido fica na conta via updateUserMetadata", async () => {
    vi.mocked(modoDeCadastro).mockResolvedValue("com_aprovacao");
    const { recoverOrganization } = await import("./recoverOrganization");

    await expect(recoverOrganization("Clínica Boa Vista", PLANO)).rejects.toThrow(
      "NEXT_REDIRECT:/get-started",
    );
    expect(updateUserMetadata).toHaveBeenCalledWith({
      userId: USUARIO.id,
      data: { cobranca_plan_id: PLANO },
    });
    expect(createRegistrationRequest).toHaveBeenCalled();
  });

  it("recusa é final: pedir de novo não enfileira outro pedido", async () => {
    vi.mocked(modoDeCadastro).mockResolvedValue("com_aprovacao");
    vi.mocked(estadoDoPedido).mockResolvedValue("rejected");
    const { recoverOrganization } = await import("./recoverOrganization");

    await expect(recoverOrganization("Clínica Boa Vista")).resolves.toEqual({
      ok: false,
      error: "pedido_recusado",
    });
    expect(createRegistrationRequest).not.toHaveBeenCalled();
    expect(ensureTenantForUser).not.toHaveBeenCalled();
  });

  it("quem tem convite continua sem poder pedir empresa própria", async () => {
    vi.mocked(modoDeCadastro).mockResolvedValue("com_aprovacao");
    comUsuario({ invite_token: "token-que-nao-decodifica" });
    const { recoverOrganization } = await import("./recoverOrganization");

    await expect(recoverOrganization("Empresa Nova")).resolves.toEqual({
      ok: false,
      error: "invite_pending",
    });
    expect(createRegistrationRequest).not.toHaveBeenCalled();
  });

  it("CONTROLE — chave desligada: provisiona como antes", async () => {
    vi.mocked(modoDeCadastro).mockResolvedValue("aberto");
    const { recoverOrganization } = await import("./recoverOrganization");

    await expect(recoverOrganization("Clínica Boa Vista")).rejects.toThrow(
      "NEXT_REDIRECT:/onboarding/welcome",
    );
    expect(ensureTenantForUser).toHaveBeenCalledTimes(1);
    expect(createRegistrationRequest).not.toHaveBeenCalled();
    expect(estadoDoPedido).not.toHaveBeenCalled();
  });
});
