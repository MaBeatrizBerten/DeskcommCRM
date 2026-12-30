import { beforeEach, describe, expect, it, vi } from "vitest";

const m = vi.hoisted(() => ({
  getSessionFromServerCookies: vi.fn(),
  redirect: vi.fn((destino: string) => {
    throw new Error(`NEXT_REDIRECT:${destino}`);
  }),
}));

vi.mock("next/navigation", () => ({ redirect: m.redirect }));
vi.mock("@/lib/auth/engine/service", () => ({
  getSessionFromServerCookies: m.getSessionFromServerCookies,
}));

import { confirmMfaEnroll } from "./confirmMfaEnroll";
import { enrollMfa } from "./enrollMfa";

beforeEach(() => {
  vi.clearAllMocks();
});

describe("enrollMfa / confirmMfaEnroll (v1 do módulo de auth próprio)", () => {
  it("sem sessão redireciona para /login", async () => {
    m.getSessionFromServerCookies.mockResolvedValue(null);
    await expect(enrollMfa()).rejects.toThrow("NEXT_REDIRECT:/login");
    await expect(confirmMfaEnroll("123456", "f-1")).rejects.toThrow("NEXT_REDIRECT:/login");
  });

  it("com sessão devolve indisponibilidade explícita na v1", async () => {
    m.getSessionFromServerCookies.mockResolvedValue({ user: { id: "u-1" } });
    expect(await enrollMfa()).toEqual({
      ok: false,
      error: "enroll_failed",
      message: "MFA TOTP não está habilitado nesta versão.",
    });
    expect(await confirmMfaEnroll("123456", "f-1")).toEqual({
      ok: false,
      error: "service_unavailable",
    });
  });
});
