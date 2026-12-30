// @vitest-environment node
import { mkdtemp, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";

import { NextRequest } from "next/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const state = vi.hoisted(() => ({
  driver: "local" as "local" | "s3" | "supabase" | "unconfigured",
  rootDir: "",
}));

vi.mock("@/lib/storage", async (importOriginal) => {
  const real = await importOriginal<typeof import("@/lib/storage")>();
  return {
    ...real,
    resolveStorageDriver: () => state.driver,
    resolveLocalStorageDir: () => state.rootDir,
  };
});

import { createLocalBucket } from "@/lib/storage/local";
import { GET } from "./route";

const SECRET = "test-placeholder-auth-jwt-secret-0123456789abcdef";

beforeEach(async () => {
  state.driver = "local";
  state.rootDir = await mkdtemp(path.join(os.tmpdir(), "deskcomm-local-route-"));
  vi.stubEnv("AUTH_JWT_SECRET", SECRET);
});

afterEach(async () => {
  vi.unstubAllEnvs();
  if (state.rootDir) await rm(state.rootDir, { recursive: true, force: true });
});

describe("GET /api/v1/storage/local", () => {
  it("serve arquivo assinado via stream com Cache-Control private, no-store", async () => {
    const bucket = createLocalBucket("avatars", {
      rootDir: state.rootDir,
      appOrigin: "http://localhost:3000",
      signingSecret: SECRET,
    });
    await bucket.upload("u1/doc.txt", "conteudo local", { contentType: "text/plain" });
    const signed = await bucket.createSignedUrl("u1/doc.txt", 120, { download: "doc.txt" });

    const req = new NextRequest(signed.data!.signedUrl, {
      headers: { "x-request-id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" },
    });
    const res = await GET(req);

    expect(res.status).toBe(200);
    expect(res.headers.get("Cache-Control")).toBe("private, no-store");
    expect(res.headers.get("Content-Disposition")).toBe('attachment; filename="doc.txt"');
    expect(res.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(res.headers.get("X-Request-Id")).toBe("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa");
    expect(await res.text()).toBe("conteudo local");
  });

  it("recusa assinatura inválida com 403", async () => {
    const req = new NextRequest(
      `http://localhost:3000/api/v1/storage/local?bucket=avatars&path=u1/doc.txt&exp=${Math.floor(Date.now() / 1000) + 60}&sig=invalida`,
    );
    const res = await GET(req);
    expect(res.status).toBe(403);
  });

  it("recusa path traversal com 400", async () => {
    const req = new NextRequest(
      `http://localhost:3000/api/v1/storage/local?bucket=avatars&path=../segredo.txt&exp=${Math.floor(Date.now() / 1000) + 60}&sig=abc`,
    );
    const res = await GET(req);
    expect(res.status).toBe(400);
  });

  it("retorna 404 quando driver não é local", async () => {
    state.driver = "s3";
    const req = new NextRequest(
      `http://localhost:3000/api/v1/storage/local?bucket=avatars&path=u1/doc.txt&exp=${Math.floor(Date.now() / 1000) + 60}&sig=abc`,
    );
    const res = await GET(req);
    expect(res.status).toBe(404);
  });

  it("retorna 404 quando arquivo assinado não existe", async () => {
    const bucket = createLocalBucket("avatars", {
      rootDir: state.rootDir,
      appOrigin: "http://localhost:3000",
      signingSecret: SECRET,
    });
    const signed = await bucket.createSignedUrl("u1/sumiu.txt", 120);
    const res = await GET(new NextRequest(signed.data!.signedUrl));
    expect(res.status).toBe(404);
  });
});
