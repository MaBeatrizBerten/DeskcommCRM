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

import { verifyMfa } from "./verifyMfa";

beforeEach(() => {
  vi.clearAllMocks();
});

describe("verifyMfa (v1 do módulo de auth próprio)", () => {
  it("sem sessão redireciona para /login", async () => {
    m.getSessionFromServerCookies.mockResolvedValueOnce(null);
    await expect(verifyMfa("000000", "/app/inbox")).rejects.toThrow("NEXT_REDIRECT:/login");
  });

  it("com sessão redireciona para safeNext", async () => {
    m.getSessionFromServerCookies.mockResolvedValueOnce({ user: { id: "u-1" } });
    await expect(verifyMfa("000000", "/app/inbox")).rejects.toThrow("NEXT_REDIRECT:/app/inbox");
  });

  it("next externo cai em /app", async () => {
    m.getSessionFromServerCookies.mockResolvedValueOnce({ user: { id: "u-1" } });
    await expect(verifyMfa("000000", "https://evil.example")).rejects.toThrow("NEXT_REDIRECT:/app");
  });
});
