import { beforeEach, describe, expect, it, vi } from "vitest";

const ordem: string[] = [];
const m = vi.hoisted(() => ({
  audit: vi.fn(),
  auditForOrganizations: vi.fn(),
  warn: vi.fn(),
  redirect: vi.fn(),
  deleteCookie: vi.fn(),
  getAllCookies: vi.fn(() => []),
  invalidarUsuario: vi.fn(),
  invalidarSessao: vi.fn(),
  encerrarPush: vi.fn(),
  getSessionFromServerCookies: vi.fn(),
  signOutEverywhere: vi.fn(),
}));

vi.mock("next/navigation", () => ({ redirect: m.redirect }));
vi.mock("next/headers", () => ({
  headers: async () => new Headers({ "x-request-id": "req-1" }),
  cookies: async () => ({ delete: m.deleteCookie, getAll: m.getAllCookies }),
}));
vi.mock("@/lib/audit", () => ({ audit: m.audit, auditForOrganizations: m.auditForOrganizations }));
vi.mock("@/lib/logger", () => ({ logger: { warn: m.warn } }));
vi.mock("@/lib/auth/cache-curto", () => ({
  invalidarUsuario: m.invalidarUsuario,
  invalidarSessao: m.invalidarSessao,
  sessaoDosCookies: () => ({ chave: "sess-key-1" }),
}));
vi.mock("@/lib/notifications/encerrar-push-de-todos-os-aparelhos", () => ({
  encerrarPushDeTodosOsAparelhos: async (userId: string, requestId: string | null) => {
    ordem.push("apagou");
    return m.encerrarPush(userId, requestId);
  },
}));
vi.mock("@/lib/auth/engine/service", () => ({
  getSessionFromServerCookies: m.getSessionFromServerCookies,
  signOutEverywhere: async (userId: string) => {
    ordem.push("revokeAll");
    return m.signOutEverywhere(userId);
  },
}));

import { signOut as sair } from "./signOut";

beforeEach(() => {
  ordem.length = 0;
  vi.clearAllMocks();
  m.getSessionFromServerCookies.mockResolvedValue({
    user: { id: "u-ana", email: "ana@example.com" },
    session: { id: "s-1", aal: "aal1" },
  });
  m.encerrarPush.mockResolvedValue(undefined);
  m.signOutEverywhere.mockResolvedValue(undefined);
});

describe("signOut (Sair)", () => {
  it("apaga as inscrições de push antes de revogar todas as sessões e limpar cookies", async () => {
    await sair();

    expect(ordem).toEqual(["apagou", "revokeAll"]);
    expect(m.encerrarPush).toHaveBeenCalledWith("u-ana", "req-1");
    expect(m.signOutEverywhere).toHaveBeenCalledWith("u-ana");
    expect(m.deleteCookie).toHaveBeenCalledWith("dsk_access_token");
    expect(m.deleteCookie).toHaveBeenCalledWith("dsk_refresh_token");
    expect(m.deleteCookie).toHaveBeenCalledWith("active_org");
    expect(m.invalidarUsuario).toHaveBeenCalledWith("u-ana");
    expect(m.invalidarSessao).toHaveBeenCalledWith("sess-key-1");
    expect(m.audit).toHaveBeenCalledWith(
      expect.objectContaining({
        action: "auth.logout",
        actorUserId: "u-ana",
        metadata: { scope: "global" },
      }),
    );
    expect(m.redirect).toHaveBeenCalledWith("/login");
  });

  it("sem sessão → não revoga nem audita, limpa cookies e vai para o login", async () => {
    m.getSessionFromServerCookies.mockResolvedValue(null);
    await sair();

    expect(m.encerrarPush).not.toHaveBeenCalled();
    expect(m.signOutEverywhere).not.toHaveBeenCalled();
    expect(m.audit).not.toHaveBeenCalled();
    expect(m.deleteCookie).toHaveBeenCalledWith("dsk_access_token");
    expect(m.deleteCookie).toHaveBeenCalledWith("dsk_refresh_token");
    expect(m.redirect).toHaveBeenCalledWith("/login");
  });
});
