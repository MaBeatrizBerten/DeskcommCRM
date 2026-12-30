// @vitest-environment node
import { beforeEach, describe, expect, it, vi } from "vitest";

const envMock = vi.hoisted(() => ({
  NODE_ENV: "test",
  NEXT_PUBLIC_SUPABASE_URL: "https://test-placeholder.invalid",
  SUPABASE_SERVICE_ROLE_KEY: "test-placeholder-service-role-key",
  NEXT_PUBLIC_APP_URL: "http://localhost:3000",
  AUTH_JWT_SECRET: "",
  INTERNAL_SECRET: "",
  STORAGE_DRIVER: "",
  STORAGE_S3_ENDPOINT: "",
  STORAGE_S3_PUBLIC_ENDPOINT: "",
  STORAGE_S3_REGION: "",
  STORAGE_S3_BUCKET: "",
  STORAGE_S3_ACCESS_KEY_ID: "",
  STORAGE_S3_SECRET_ACCESS_KEY: "",
  STORAGE_S3_FORCE_PATH_STYLE: "",
  STORAGE_LOCAL_DIR: "",
}));

vi.mock("@/lib/env", () => ({ env: envMock }));
vi.mock("@/lib/supabase/admin", () => ({
  createAdminClient: vi.fn(() => ({
    storage: {
      from: () => ({
        upload: async () => ({ data: { path: "supabase" }, error: null }),
      }),
    },
  })),
}));

import { isS3StorageConfigured, resolveStorageDriver, storageFrom } from "./index";

beforeEach(() => {
  envMock.NODE_ENV = "test";
  envMock.NEXT_PUBLIC_SUPABASE_URL = "https://test-placeholder.invalid";
  envMock.SUPABASE_SERVICE_ROLE_KEY = "test-placeholder-service-role-key";
  envMock.STORAGE_DRIVER = "";
  envMock.STORAGE_S3_ENDPOINT = "";
  envMock.STORAGE_S3_ACCESS_KEY_ID = "";
  envMock.STORAGE_S3_SECRET_ACCESS_KEY = "";
  envMock.STORAGE_LOCAL_DIR = "";
});

describe("lib/storage/index", () => {
  it("prioriza s3 quando endpoint e chaves estão preenchidos", () => {
    envMock.STORAGE_S3_ENDPOINT = "https://minio.exemplo.local";
    envMock.STORAGE_S3_ACCESS_KEY_ID = "key";
    envMock.STORAGE_S3_SECRET_ACCESS_KEY = "secret";
    expect(isS3StorageConfigured()).toBe(true);
    expect(resolveStorageDriver()).toBe("s3");
  });

  it("usa local quando STORAGE_LOCAL_DIR está definido", () => {
    envMock.STORAGE_LOCAL_DIR = "/tmp/deskcomm-storage";
    expect(resolveStorageDriver()).toBe("local");
  });

  it("cai para fallbackClient injetado quando s3/local não estão ativos", async () => {
    const upload = vi.fn(async () => ({ data: { path: "via-fallback" }, error: null }));
    const bucket = storageFrom("avatars", {
      storage: { from: () => ({ upload }) },
    });
    const res = await bucket.upload("u/a.png", "x");
    expect(res).toEqual({ data: { path: "via-fallback" }, error: null });
    expect(upload).toHaveBeenCalledTimes(1);
  });

  it("devolve bucket de erro seguro (503) quando STORAGE_DRIVER=s3 sem credenciais", async () => {
    envMock.STORAGE_DRIVER = "s3";
    const bucket = storageFrom("avatars");
    const res = await bucket.upload("u/a.png", "x");
    expect(res.data).toBeNull();
    expect(res.error?.statusCode).toBe(503);
    expect(res.error?.message).toMatch(/STORAGE_S3_ENDPOINT/);
  });

  it("usa supabase quando envs reais do Supabase estão configuradas", () => {
    envMock.NEXT_PUBLIC_SUPABASE_URL = "https://proj.supabase.co";
    envMock.SUPABASE_SERVICE_ROLE_KEY = "sb_secret_realkey";
    expect(resolveStorageDriver()).toBe("supabase");
  });

  it("em produção sem nenhum backend configurado devolve unconfigured", () => {
    envMock.NODE_ENV = "production";
    expect(resolveStorageDriver()).toBe("unconfigured");
  });
});
