import { NextRequest } from "next/server";
import { describe, expect, it, vi } from "vitest";

vi.mock("@/lib/env", () => ({
  env: { NEXT_PUBLIC_APP_URL: "http://localhost:3000" },
}));

import { GET } from "./route";

describe("GET /auth/callback (v1 do módulo de auth próprio)", () => {
  it("redireciona para /login?error=entrada_com_google", async () => {
    const res = await GET(new NextRequest("http://localhost:3000/auth/callback?code=abc"));
    expect(res.status).toBe(307);
    expect(res.headers.get("location")).toBe("http://localhost:3000/login?error=entrada_com_google");
  });
});
