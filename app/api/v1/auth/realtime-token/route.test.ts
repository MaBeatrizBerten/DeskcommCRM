import { NextRequest } from "next/server";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { ACCESS_COOKIE_NAME } from "@/lib/auth/engine/cookies";

const m = vi.hoisted(() => ({
  cookies: [] as Array<{ name: string; value: string }>,
  validateAccessTokenSession: vi.fn(),
  env: {
    NEXT_PUBLIC_SUPABASE_URL: "https://projeto.supabase.co",
    NEXT_PUBLIC_SUPABASE_ANON_KEY: "anon-key-de-teste",
  },
}));

vi.mock("next/headers", () => ({
  cookies: async () => ({ getAll: () => m.cookies }),
}));
vi.mock("@/lib/auth/engine/sessions", () => ({
  validateAccessTokenSession: m.validateAccessTokenSession,
}));
vi.mock("@/lib/env", () => ({ env: m.env }));

import { GET } from "./route";

describe("GET /api/v1/auth/realtime-token", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    m.cookies = [];
    m.env.NEXT_PUBLIC_SUPABASE_URL = "https://projeto.supabase.co";
    m.env.NEXT_PUBLIC_SUPABASE_ANON_KEY = "anon-key-de-teste";
  });

  it("sem cookie dsk_access_token devolve 401 com no-store", async () => {
    const res = await GET(new NextRequest("http://localhost:3000/api/v1/auth/realtime-token"));
    expect(res.status).toBe(401);
    expect(res.headers.get("cache-control")).toContain("no-store");
    expect(m.validateAccessTokenSession).not.toHaveBeenCalled();
  });

  it("sessão inválida/revogada devolve 401 com no-store", async () => {
    m.cookies = [{ name: ACCESS_COOKIE_NAME, value: "jwt-revogado" }];
    m.validateAccessTokenSession.mockResolvedValueOnce(null);

    const res = await GET(new NextRequest("http://localhost:3000/api/v1/auth/realtime-token"));
    expect(res.status).toBe(401);
    expect(res.headers.get("cache-control")).toContain("no-store");
    expect(m.validateAccessTokenSession).toHaveBeenCalledWith("jwt-revogado");
  });

  it("sessão válida em modo supabase devolve mode, access_token, expires_at e cache-control: no-store", async () => {
    m.cookies = [{ name: ACCESS_COOKIE_NAME, value: "jwt-valido" }];
    m.validateAccessTokenSession.mockResolvedValueOnce({
      user: { id: "u-1" },
      session: { id: "s-1", aal: "aal1" },
      claims: { sub: "u-1", session_id: "s-1", exp: 1999999999 },
    });

    const res = await GET(new NextRequest("http://localhost:3000/api/v1/auth/realtime-token"));
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toContain("no-store");
    const json = (await res.json()) as {
      data: { mode: string; access_token: string | null; expires_at: number | null };
    };
    expect(json.data).toEqual({
      mode: "supabase",
      access_token: "jwt-valido",
      expires_at: 1999999999,
    });
  });

  it("sessão válida em modo standalone devolve mode: standalone e access_token: null", async () => {
    m.env.NEXT_PUBLIC_SUPABASE_URL = "";
    m.env.NEXT_PUBLIC_SUPABASE_ANON_KEY = "";
    m.cookies = [{ name: ACCESS_COOKIE_NAME, value: "jwt-valido" }];
    m.validateAccessTokenSession.mockResolvedValueOnce({
      user: { id: "u-1" },
      session: { id: "s-1", aal: "aal1" },
      claims: { sub: "u-1", session_id: "s-1", exp: 1999999999 },
    });

    const res = await GET(new NextRequest("http://localhost:3000/api/v1/auth/realtime-token"));
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toContain("no-store");
    const json = (await res.json()) as {
      data: { mode: string; access_token: string | null; expires_at: number | null };
    };
    expect(json.data).toEqual({
      mode: "standalone",
      access_token: null,
      expires_at: null,
    });
  });
});
