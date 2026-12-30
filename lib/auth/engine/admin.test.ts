import { describe, expect, it, vi } from "vitest";

import type { Db } from "@/lib/db";
import {
  createUser,
  deleteUser,
  getUserById,
  listUsers,
  updateUserById,
} from "@/lib/auth/engine/admin";

const nowIso = "2026-01-01T00:00:00.000Z";
const sampleRow = {
  id: "11111111-1111-4111-8111-111111111111",
  email: "ana@example.com",
  email_confirmed_at: nowIso,
  raw_user_meta_data: { full_name: "Ana" },
  raw_app_meta_data: {},
  last_sign_in_at: null,
  banned_until: null,
  created_at: nowIso,
  updated_at: nowIso,
};

describe("auth/engine/admin", () => {
  it("busca usuário por id e lista paginado", async () => {
    const db: Db = {
      query: vi.fn(async () => [sampleRow]),
      queryOne: vi.fn().mockResolvedValueOnce(sampleRow).mockResolvedValueOnce({ total: 1 }),
    };

    const user = await getUserById(sampleRow.id, db);
    expect(user?.email).toBe("ana@example.com");

    const listed = await listUsers({ page: 1, perPage: 20 }, db);
    expect(listed.total).toBe(1);
    expect(listed.users).toHaveLength(1);
    expect(listed.users[0]?.user_metadata).toEqual({ full_name: "Ana" });
  });

  it("cria usuário e traduz erro 23505 para email_exists", async () => {
    const conflictErr = Object.assign(new Error("duplicate key"), { code: "23505" });
    const db: Db = {
      query: vi.fn(async () => []),
      queryOne: vi.fn().mockResolvedValueOnce(sampleRow).mockRejectedValueOnce(conflictErr),
    };

    const created = await createUser({ email: "Ana@Example.com", password: "Password@123", emailConfirm: true }, db);
    expect(created.error).toBeNull();
    expect(created.user?.id).toBe(sampleRow.id);

    const dup = await createUser({ email: "ana@example.com", password: "Password@123" }, db);
    expect(dup.error).toBe("email_exists");
    expect(dup.user).toBeNull();
  });

  it("atualiza usuário e exclui revogando sessões antes", async () => {
    const query = vi.fn(async () => []);
    const db: Db = {
      query,
      queryOne: vi.fn().mockResolvedValueOnce({ ...sampleRow, email: "nova@example.com" }),
    };

    const updated = await updateUserById(sampleRow.id, { email: "Nova@Example.com" }, db);
    expect(updated.error).toBeNull();
    expect(updated.user?.email).toBe("nova@example.com");

    const deleted = await deleteUser(sampleRow.id, db);
    expect(deleted.ok).toBe(true);
    expect(query).toHaveBeenCalledTimes(2);
    expect(String(query.mock.calls[0]?.[0])).toContain("update auth.sessions");
    expect(String(query.mock.calls[1]?.[0])).toContain("delete from auth.users");
  });
});
