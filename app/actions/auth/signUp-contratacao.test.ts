import { beforeEach, describe, expect, it, vi } from "vitest";

const h = vi.hoisted(() => ({
  signUp: vi.fn(),
  audit: vi.fn(),
  plano: "11111111-1111-4111-8111-111111111111",
  trial: 0,
  offered: true,
}));

vi.mock("next/headers", () => ({
  headers: async () => new Headers({ origin: "https://crm.example.test" }),
  cookies: async () => ({ set: vi.fn(), delete: vi.fn(), getAll: () => [] }),
}));
vi.mock("@/lib/auth/engine/service", () => ({ signUp: h.signUp }));
vi.mock("@/lib/supabase/admin", () => ({ createAdminClient: () => ({}) }));
vi.mock("@/lib/auth/politica-de-cadastro", () => ({ modoDeCadastro: async () => "aberto" }));
vi.mock("@/lib/auth/rate-limit", () => ({
  authRateLimited: async () => false,
  AUTH_LIMITS: { signup: {} },
}));
vi.mock("@/lib/instalacao/modulos", () => ({ moduloLigado: async () => true }));
vi.mock("@/lib/cobranca/cadastro", () => ({
  cadastroExigeEscolhaDePlano: () => false,
  lerPlanosDoCadastro: async () => ({
    padraoId: h.plano,
    oferecidos: h.offered ? [{ id: h.plano, trial_dias: h.trial }] : [],
  }),
}));
vi.mock("@/lib/audit", () => ({ audit: h.audit, hashEmail: () => "hash-de-teste" }));

import { signUp } from "./signUp";
import { verificarIntencaoDeContratacao } from "@/lib/cobranca/intencao-assinada";

const U = "22222222-2222-4222-8222-222222222222";
const entrada = () => ({
  org_name: "Empresa fictícia",
  email: "teste@example.test",
  password: "V7k#pQ2$mZ9x",
  password_confirm: "V7k#pQ2$mZ9x",
  cobranca_plan_id: h.plano,
  continuar_pagamento: true,
});

beforeEach(() => {
  vi.clearAllMocks();
  vi.stubEnv("INTERNAL_SECRET", "segredo-controlado-so-para-qa");
  h.trial = 0;
  h.offered = true;
  h.signUp.mockResolvedValue({
    ok: true,
    alreadyExists: false,
    sessionCreated: false,
    user: { id: U },
  });
});

const intencao = () =>
  h.audit.mock.calls.find((c) => c[0]?.action === "auth.signup_requested")?.[0]?.metadata
    ?.contratacao;

describe("cadastro registra somente intenção autêntica validada", () => {
  it("assina intenção do plano pago e mantém confirmação obrigatória", async () => {
    expect(await signUp(entrada())).toEqual({ ok: true, sessao_ativa: false });
    expect(verificarIntencaoDeContratacao(intencao(), U, h.plano)).not.toBeNull();
    expect(h.signUp.mock.calls[0]?.[0]?.userMetadata).toEqual({
      org_name: "Empresa fictícia",
      cobranca_plan_id: h.plano,
    });
  });

  it("sessão imediata preserva intenção, sem inventar e-mail a confirmar", async () => {
    h.signUp.mockResolvedValue({
      ok: true,
      alreadyExists: false,
      sessionCreated: true,
      user: { id: U },
      tokens: { access_token: "a", refresh_token: "r", expires_at: 1999999999, session_id: "s" },
    });
    expect(await signUp(entrada())).toEqual({ ok: true, sessao_ativa: true });
    expect(intencao()).toBeTruthy();
  });

  it("resposta ofuscada de conta existente não ganha autorização de contratação", async () => {
    h.signUp.mockResolvedValue({
      ok: true,
      alreadyExists: true,
      sessionCreated: false,
    });
    expect(await signUp(entrada())).toEqual({ ok: true, sessao_ativa: false });
    expect(intencao()).toBeUndefined();
  });

  it("plano privado/retirado é recusado antes do engine", async () => {
    h.offered = false;
    expect((await signUp(entrada())).ok).toBe(false);
    expect(h.signUp).not.toHaveBeenCalled();
    expect(intencao()).toBeUndefined();
  });

  it("sem intenção explícita, não transforma login posterior em nova cobrança", async () => {
    await signUp({ ...entrada(), continuar_pagamento: false });
    expect(intencao()).toBeUndefined();
  });

  it("plano com teste grátis conserva jornada de onboarding", async () => {
    h.trial = 7;
    await signUp(entrada());
    expect(intencao()).toBeUndefined();
  });
});
