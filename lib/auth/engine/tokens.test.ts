import { describe, expect, it, vi } from "vitest";

import type { Db } from "@/lib/db";
import {
  consumeVerificationToken,
  createVerificationToken,
  hashVerificationToken,
} from "@/lib/auth/engine/tokens";

describe("auth/engine/tokens", () => {
  it("grava somente hash SHA-256 diferente do token em claro", async () => {
    const query = vi.fn(async () => []);
    const db: Db = { query, queryOne: vi.fn(async () => null) };

    const created = await createVerificationToken({
      userId: "u1",
      email: "User@Example.com",
      type: "signup",
      db,
    });

    expect(created.rawToken.length).toBeGreaterThan(20);
    expect(created.tokenHash).toBe(hashVerificationToken(created.rawToken));
    expect(created.tokenHash).not.toBe(created.rawToken);
    expect(query).toHaveBeenCalledTimes(1);
    const params = query.mock.calls[0]?.[1] ?? [];
    expect(params[1]).toBe("user@example.com");
    expect(params[3]).toBe(created.tokenHash);
  });

  it("consome token em single-use via hash SHA-256", async () => {
    const raw = "token-de-teste";
    const expectedHash = hashVerificationToken(raw);
    const consumedRow = { id: "t1", user_id: "u1", email: "user@example.com", token_type: "recovery" as const };
    const queryOne = vi
      .fn()
      .mockResolvedValueOnce(consumedRow)
      .mockResolvedValueOnce(null);
    const db: Db = { query: vi.fn(async () => []), queryOne };

    const first = await consumeVerificationToken(raw, "recovery", db);
    const second = await consumeVerificationToken(raw, "recovery", db);

    expect(first).toEqual(consumedRow);
    expect(second).toBeNull();
    expect(queryOne.mock.calls[0]?.[1]).toEqual([expectedHash, "recovery"]);
  });
});
