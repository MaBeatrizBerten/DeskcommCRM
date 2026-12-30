import { describe, expect, it, vi } from "vitest";

import { signInWithGoogle } from "./signInWithGoogle";

describe("signInWithGoogle (v1 do módulo de auth próprio)", () => {
  it("devolve google_indisponivel sem chamar rede", async () => {
    const fetchSpy = vi.fn();
    vi.stubGlobal("fetch", fetchSpy);
    try {
      const res = await signInWithGoogle({ next: "/app/inbox" });
      expect(res).toEqual({ ok: false, error: "google_indisponivel" });
      expect(fetchSpy).not.toHaveBeenCalled();
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
