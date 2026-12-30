import { describe, expect, it } from "vitest";

import { hashPassword, verifyPassword } from "@/lib/auth/engine/password";

describe("auth/engine/password", () => {
  it("gera hash scrypt com salt único e verifica senha correta/incorreta", async () => {
    const h1 = await hashPassword("Senha@Forte123");
    const h2 = await hashPassword("Senha@Forte123");

    expect(h1).toMatch(/^scrypt\$16384\$8\$1\$[0-9a-f]{32}\$[0-9a-f]{128}$/);
    expect(h1).not.toBe(h2);

    await expect(verifyPassword("Senha@Forte123", h1)).resolves.toBe(true);
    await expect(verifyPassword("Senha@Forte123", h2)).resolves.toBe(true);
    await expect(verifyPassword("Outra@Senha456", h1)).resolves.toBe(false);
  });

  it("rejeita hashes nulos, malformados ou com parâmetros scrypt fora do limite sem lançar", async () => {
    const salt = "00".repeat(16);
    const hash = "00".repeat(64);
    await expect(verifyPassword("qualquer", null)).resolves.toBe(false);
    await expect(verifyPassword("qualquer", "")).resolves.toBe(false);
    await expect(verifyPassword("qualquer", "bcrypt$invalido")).resolves.toBe(false);
    await expect(verifyPassword("qualquer", "scrypt$16384$8$1$zz$aa")).resolves.toBe(false);
    await expect(verifyPassword("qualquer", `scrypt$16384abc$8$1$${salt}$${hash}`)).resolves.toBe(false);
    await expect(verifyPassword("qualquer", `scrypt$12345$8$1$${salt}$${hash}`)).resolves.toBe(false);
    await expect(verifyPassword("qualquer", `scrypt$1048576$8$1$${salt}$${hash}`)).resolves.toBe(false);
    await expect(verifyPassword("qualquer", `scrypt$16384$64$1$${salt}$${hash}`)).resolves.toBe(false);
    await expect(verifyPassword("qualquer", `scrypt$16384$8$16$${salt}$${hash}`)).resolves.toBe(false);
    await expect(verifyPassword("qualquer", `scrypt$16384$8$1$0011$${hash}`)).resolves.toBe(false);
    await expect(verifyPassword("qualquer", `scrypt$16384$8$1$${salt}$0011`)).resolves.toBe(false);
    await expect(verifyPassword("qualquer", `scrypt$16384$8$1$${"00".repeat(80)}$${hash}`)).resolves.toBe(false);
    await expect(verifyPassword("qualquer", `scrypt$16384$8$1$${salt}$${"00".repeat(160)}`)).resolves.toBe(false);
  });
});
