import path from "node:path";

import { env } from "@/lib/env";
import { createAdminClient } from "@/lib/supabase/admin";

import {
  MAX_LOCAL_SIGNED_TTL_SEC,
  createLocalBucket,
  resolveMetaPath,
  resolveSafePath,
  verifyLocalSignedParams,
} from "./local";
import { createS3Bucket } from "./s3";
import type {
  StorageBucket,
  StorageClient,
  StorageError,
  StorageFallbackClient,
  StorageResult,
} from "./types";

export type StorageDriver = "s3" | "local" | "supabase" | "unconfigured";

function readSetting(value: string | undefined): string {
  return (value ?? "").trim();
}

function readEnvValue(key: keyof typeof env): string {
  const raw = env[key];
  if (typeof raw === "string" && raw.trim().length > 0) return raw.trim();
  return readSetting(process.env[key]);
}

export function isS3StorageConfigured(): boolean {
  return Boolean(
    readEnvValue("STORAGE_S3_ENDPOINT") &&
      readEnvValue("STORAGE_S3_ACCESS_KEY_ID") &&
      readEnvValue("STORAGE_S3_SECRET_ACCESS_KEY"),
  );
}

function isSupabaseStorageConfigured(): boolean {
  const url = readEnvValue("NEXT_PUBLIC_SUPABASE_URL");
  const key = readEnvValue("SUPABASE_SERVICE_ROLE_KEY");
  if (!url || !key) return false;
  if (key.startsWith("PLACEHOLDER") || key === "test-placeholder-service-role-key") return false;
  if (url.includes("test-placeholder.invalid") || url.includes("build-placeholder.invalid")) {
    return false;
  }
  return true;
}

export function resolveStorageDriver(): StorageDriver {
  const explicit = readEnvValue("STORAGE_DRIVER").toLowerCase();
  if (explicit === "s3") return "s3";
  if (explicit === "local") return "local";
  if (explicit === "supabase") return "supabase";

  if (isS3StorageConfigured()) return "s3";
  if (readEnvValue("STORAGE_LOCAL_DIR")) return "local";
  if (isSupabaseStorageConfigured()) return "supabase";
  if (readEnvValue("NODE_ENV") !== "production") return "local";
  return "unconfigured";
}

function createErrorBucket(message: string): StorageBucket {
  const err = <T>(): Promise<StorageResult<T>> =>
    Promise.resolve({ data: null, error: { message, statusCode: 503 } satisfies StorageError });

  return {
    upload: () => err(),
    download: () => err(),
    createSignedUrl: () => err(),
    createSignedUrls: () => err(),
    remove: () => err(),
    list: () => err(),
    copy: () => err(),
    info: () => err(),
    getPublicUrl: () => ({ data: { publicUrl: "" } }),
  };
}

function adaptSupabaseBucket(raw: unknown): StorageBucket {
  return raw as StorageBucket;
}

function parseForcePathStyle(raw: string): boolean {
  const normalized = raw.trim().toLowerCase();
  if (normalized === "false" || normalized === "0" || normalized === "no") return false;
  return true;
}

function buildS3Bucket(bucket: string): StorageBucket {
  if (!isS3StorageConfigured()) {
    return createErrorBucket(
      "Storage S3 não configurado (defina STORAGE_S3_ENDPOINT, STORAGE_S3_ACCESS_KEY_ID e STORAGE_S3_SECRET_ACCESS_KEY).",
    );
  }
  return createS3Bucket(bucket, {
    endpoint: readEnvValue("STORAGE_S3_ENDPOINT"),
    publicEndpoint: readEnvValue("STORAGE_S3_PUBLIC_ENDPOINT") || undefined,
    region: readEnvValue("STORAGE_S3_REGION") || "us-east-1",
    bucket: readEnvValue("STORAGE_S3_BUCKET") || undefined,
    accessKeyId: readEnvValue("STORAGE_S3_ACCESS_KEY_ID"),
    secretAccessKey: readEnvValue("STORAGE_S3_SECRET_ACCESS_KEY"),
    forcePathStyle: parseForcePathStyle(readEnvValue("STORAGE_S3_FORCE_PATH_STYLE")),
  });
}

export function resolveLocalStorageDir(): string {
  return readEnvValue("STORAGE_LOCAL_DIR") || path.resolve(process.cwd(), ".data/storage");
}

function buildLocalBucket(bucket: string): StorageBucket {
  const dir = resolveLocalStorageDir();
  return createLocalBucket(bucket, {
    rootDir: dir,
    appOrigin: readEnvValue("NEXT_PUBLIC_APP_URL") || undefined,
    signingSecret: readEnvValue("AUTH_JWT_SECRET") || readEnvValue("INTERNAL_SECRET") || undefined,
  });
}

/**
 * Resolve o bucket lógico no backend ativo:
 *  1. S3 compatível (quando STORAGE_DRIVER=s3 ou credenciais S3 definidas)
 *  2. Filesystem local (quando STORAGE_DRIVER=local ou STORAGE_LOCAL_DIR definido)
 *  3. Cliente fallback injetado (`fallbackClient.storage.from`, útil na transição/testes)
 *  4. Supabase Storage (quando STORAGE_DRIVER=supabase ou envs do Supabase ativas)
 *  5. Filesystem local em dev/test ou bucket de erro seguro (503) em produção
 */
export function storageFrom(bucket: string, fallbackClient?: StorageFallbackClient): StorageBucket {
  const explicit = readEnvValue("STORAGE_DRIVER").toLowerCase();

  if (explicit === "s3" || (explicit === "" && isS3StorageConfigured())) {
    return buildS3Bucket(bucket);
  }
  if (explicit === "local" || (explicit === "" && readEnvValue("STORAGE_LOCAL_DIR"))) {
    return buildLocalBucket(bucket);
  }
  if (fallbackClient?.storage?.from) {
    return adaptSupabaseBucket(fallbackClient.storage.from(bucket));
  }
  if (explicit === "supabase" || isSupabaseStorageConfigured()) {
    return adaptSupabaseBucket(createAdminClient().storage.from(bucket));
  }
  if (readEnvValue("NODE_ENV") !== "production") {
    return buildLocalBucket(bucket);
  }
  return createErrorBucket("Storage não configurado neste ambiente.");
}

export const storage: StorageClient = {
  from: (bucket: string) => storageFrom(bucket),
};

export {
  MAX_LOCAL_SIGNED_TTL_SEC,
  createLocalBucket,
  createS3Bucket,
  resolveMetaPath,
  resolveSafePath,
  verifyLocalSignedParams,
};
export type {
  StorageBucket,
  StorageClient,
  StorageCopyOptions,
  StorageError,
  StorageFallbackClient,
  StorageListItem,
  StorageListOptions,
  StorageObjectInfo,
  StorageResult,
  StorageSignedUrlBatchItem,
  StorageSignedUrlOptions,
  StorageUploadBody,
  StorageUploadOptions,
} from "./types";
