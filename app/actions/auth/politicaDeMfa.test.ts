import { beforeEach, describe, expect, it, vi } from "vitest";

import type * as AuthServer from "@/lib/auth/server";
import { loadAuthUser, mfaEmDivida, resolveActiveOrg } from "@/lib/auth/server";

vi.mock("@/lib/auth/server", async (importOriginal) => {
  const real = await importOriginal<typeof AuthServer>();
  return { ...real, loadAuthUser: vi.fn(), resolveActiveOrg: vi.fn(), mfaEmDivida: vi.fn() };
});
vi.mock("next/cache", () => ({ revalidatePath: () => undefined }));
const deps = vi.hoisted(() => ({ update: vi.fn(), audit: vi.fn() }));
vi.mock("@/lib/audit", () => ({ audit: deps.audit }));
vi.mock("@/lib/supabase/admin", () => ({
  createAdminClient: () => ({
    from: () => ({
      select: () => ({
        eq: () => ({ maybeSingle: async () => ({ data: { settings: {} }, error: null }) }),
      }),
      update: (v: unknown) => {
        deps.update(v);
        return { eq: async () => ({ error: null }) };
      },
    }),
  }),
}));

import { definirExigenciaDeMfa } from "./politicaDeMfa";

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(loadAuthUser).mockResolvedValue({ id: "eu", is_platform_admin: false } as never);
  vi.mocked(resolveActiveOrg).mockResolvedValue({ orgId: "org", role: "admin" } as never);
});

describe("definirExigenciaDeMfa", () => {
  it.each([true, false])(
    "admin com mfaEmDivida=true NÃO muda a política (exigir=%s)",
    async (exigir) => {
      vi.mocked(mfaEmDivida).mockResolvedValue(true);
      expect(await definirExigenciaDeMfa(exigir)).toEqual({
        ok: false,
        erro: "Confirme a verificação em duas etapas nesta sessão.",
      });
      expect(deps.update).not.toHaveBeenCalled();
      expect(deps.audit).not.toHaveBeenCalled();
    },
  );

  it("admin com mfaEmDivida=false muda a política", async () => {
    vi.mocked(mfaEmDivida).mockResolvedValue(false);
    expect(await definirExigenciaDeMfa(true)).toEqual({ ok: true });
    expect(deps.update).toHaveBeenCalledTimes(1);
    expect(deps.audit).toHaveBeenCalledTimes(1);
  });
});
