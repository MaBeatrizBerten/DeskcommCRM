import { beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";

import { aplicarConvite } from "@/lib/auth/aplicar-convite";
import { decidirConviteDoSignup } from "@/lib/auth/convite-no-signup";
import { ensureTenantForUser } from "@/lib/auth/provision";
import { modoDeCadastro } from "@/lib/auth/politica-de-cadastro";
import { getSessionFromServerCookies, verifyToken } from "@/lib/auth/engine/service";

vi.mock("@/lib/auth/engine/service", () => ({
  verifyToken: vi.fn(),
  getSessionFromServerCookies: vi.fn(),
}));
vi.mock("@/lib/auth/aplicar-convite", () => ({ aplicarConvite: vi.fn() }));
vi.mock("@/lib/auth/convite-no-signup", () => ({ decidirConviteDoSignup: vi.fn() }));
vi.mock("@/lib/auth/provision", () => ({ ensureTenantForUser: vi.fn(async () => undefined) }));
vi.mock("@/lib/auth/politica-de-cadastro", () => ({ modoDeCadastro: vi.fn(async () => "aberto") }));
vi.mock("@/lib/audit", () => ({ audit: vi.fn(async () => undefined) }));
vi.mock("@/lib/auth/cache-curto", () => ({ invalidarUsuario: vi.fn() }));
vi.mock("@/lib/branding/saida", () => ({
  marcaDaSaida: vi.fn(async () => ({ nome: "Central de Teste" })),
}));
vi.mock("@/lib/env", () => ({ env: { NEXT_PUBLIC_APP_URL: "http://localhost:3000" } }));

const USUARIO = { id: "11111111-1111-4111-8111-111111111111", email: "convidado@example.com" };
const TOKENS = {
  access_token: "acc-confirm",
  refresh_token: "ref-confirm",
  expires_at: 1999999999,
  session_id: "s-confirm",
};
const PAYLOAD = {
  invite_id: "22222222-2222-4222-8222-222222222222",
  email: "convidado@example.com",
  organization_id: "33333333-3333-4333-8333-333333333333",
  role: "manager",
  exp: Math.floor(Date.now() / 1000) + 3600,
};

function requisicao(qs: string) {
  return new NextRequest(`http://localhost:3000/auth/confirm?${qs}`);
}

function envio(qs: string) {
  return new NextRequest("http://localhost:3000/auth/confirm", {
    method: "POST",
    body: new URLSearchParams(qs),
    headers: { "content-type": "application/x-www-form-urlencoded" },
  });
}

function destino(res: Response): string {
  const url = new URL(res.headers.get("location") ?? "");
  return url.pathname + url.search;
}

describe("GET/POST /auth/confirm", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(aplicarConvite).mockResolvedValue({ ok: true, membershipId: "m1", mudou: true });
    vi.mocked(modoDeCadastro).mockResolvedValue("aberto");
    vi.mocked(decidirConviteDoSignup).mockReturnValue({ tipo: "provisionar" });
    vi.mocked(getSessionFromServerCookies).mockResolvedValue(null);
    vi.mocked(verifyToken).mockResolvedValue({
      ok: true,
      user: USUARIO as never,
      session: { id: "s-confirm", aal: "aal1" } as never,
      tokens: TOKENS,
    });
  });

  it("GET com token_hash NÃO gasta o token e encaminha para /login/continuar", async () => {
    const { GET } = await import("./route");
    const res = await GET(requisicao("type=recovery&token_hash=pkce_abc"));

    expect(verifyToken).not.toHaveBeenCalled();
    const alvo = new URL(res.headers.get("location") ?? "");
    expect(alvo.pathname).toBe("/login/continuar");
    expect(alvo.searchParams.get("type")).toBe("recovery");
    expect(alvo.searchParams.get("token_hash")).toBe("pkce_abc");
  });

  it("GET sem token válido recusa com link_invalido", async () => {
    const { GET } = await import("./route");
    const res = await GET(requisicao(""));
    expect(res.status).toBe(307);
    expect(destino(res)).toBe("/login?error=link_invalido");
  });

  it("POST recovery válido grava cookies dsk_* e redireciona 303 para /login/reset", async () => {
    const { POST } = await import("./route");
    const res = await POST(envio("type=recovery&token_hash=pkce_abc"));

    expect(res.status).toBe(303);
    expect(destino(res)).toBe("/login/reset");
    expect(res.cookies.get("dsk_access_token")?.value).toBe("acc-confirm");
    expect(res.cookies.get("dsk_refresh_token")?.value).toBe("ref-confirm");
  });

  it("POST sem token recusa sem chamar verifyToken", async () => {
    const { POST } = await import("./route");
    const res = await POST(envio(""));

    expect(verifyToken).not.toHaveBeenCalled();
    expect(destino(res)).toBe("/login?error=link_invalido");
  });

  it("POST signup com convite válido grava vínculo e entra em /app", async () => {
    vi.mocked(decidirConviteDoSignup).mockReturnValue({
      tipo: "convite",
      token: "tok",
      payload: PAYLOAD,
    } as ReturnType<typeof decidirConviteDoSignup>);

    const { POST } = await import("./route");
    const res = await POST(envio("type=signup&token_hash=abc"));

    expect(aplicarConvite).toHaveBeenCalledWith(
      expect.objectContaining({ userId: USUARIO.id, payload: PAYLOAD }),
    );
    expect(destino(res)).toBe("/app");
    expect(ensureTenantForUser).not.toHaveBeenCalled();
  });

  it("segundo clique no link mantém quem já está logado", async () => {
    vi.mocked(verifyToken).mockResolvedValue({ ok: false, error: "invalid_or_expired" });
    vi.mocked(getSessionFromServerCookies).mockResolvedValue({
      user: USUARIO as never,
      session: { id: "s-existing", aal: "aal1" } as never,
    } as never);
    vi.mocked(decidirConviteDoSignup).mockReturnValue({
      tipo: "convite",
      token: "tok",
      payload: PAYLOAD,
    } as ReturnType<typeof decidirConviteDoSignup>);

    const { POST } = await import("./route");
    const res = await POST(envio("type=signup&token_hash=ja-usado"));

    expect(destino(res)).toBe("/app");
    expect(destino(res)).not.toContain("/login");
  });

  it("link inválido sem sessão recusa", async () => {
    vi.mocked(verifyToken).mockResolvedValue({ ok: false, error: "invalid_or_expired" });

    const { POST } = await import("./route");
    const res = await POST(envio("type=signup&token_hash=lixo"));

    expect(destino(res)).toBe("/login?error=link_invalido");
    expect(aplicarConvite).not.toHaveBeenCalled();
  });

  it("signup sem convite em modo aberto provisiona e manda para /onboarding/welcome", async () => {
    const { POST } = await import("./route");
    const res = await POST(envio("type=signup&token_hash=abc"));

    expect(ensureTenantForUser).toHaveBeenCalledWith(USUARIO, {
      pistas: { acceptLanguage: null },
    });
    expect(destino(res)).toBe("/onboarding/welcome");
  });

  it("signup sem convite em modo com_aprovacao manda para /get-started sem provisionar", async () => {
    vi.mocked(modoDeCadastro).mockResolvedValue("com_aprovacao");

    const { POST } = await import("./route");
    const res = await POST(envio("type=signup&token_hash=abc"));

    expect(ensureTenantForUser).not.toHaveBeenCalled();
    expect(destino(res)).toBe("/get-started");
  });

  it("signup sem convite em modo so_convite recusa com cadastro_por_convite", async () => {
    vi.mocked(modoDeCadastro).mockResolvedValue("so_convite");

    const { POST } = await import("./route");
    const res = await POST(envio("type=signup&token_hash=abc"));

    expect(ensureTenantForUser).not.toHaveBeenCalled();
    expect(destino(res)).toBe("/login?error=cadastro_por_convite");
  });
});
