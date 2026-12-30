import { createHmac, timingSafeEqual } from "node:crypto";
import { mkdir, readdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import path from "node:path";

import {
  bodyToUint8Array,
  normalizeBucketName,
  normalizeObjectPath,
  type StorageBucket,
  type StorageCopyOptions,
  type StorageListItem,
  type StorageListOptions,
  type StorageObjectInfo,
  type StorageResult,
  type StorageSignedUrlBatchItem,
  type StorageSignedUrlOptions,
  type StorageUploadBody,
  type StorageUploadOptions,
} from "./types";

export interface LocalStorageConfig {
  rootDir: string;
  appOrigin?: string;
  signingSecret?: string;
}

interface LocalMeta {
  contentType?: string;
  size?: number;
}

const DEFAULT_DEV_SIGNING_SECRET = "local-storage-dev-signing-secret";
export const MAX_LOCAL_SIGNED_TTL_SEC = 7 * 24 * 60 * 60;

function isEnoent(err: unknown): boolean {
  return (
    typeof err === "object" &&
    err !== null &&
    "code" in err &&
    (err as { code?: unknown }).code === "ENOENT"
  );
}

export function resolveSafePath(rootDir: string, bucket: string, rawPath: string): string {
  const resolvedRoot = path.resolve(rootDir);
  const cleanBucket = normalizeBucketName(bucket);
  const cleanPath = normalizeObjectPath(rawPath);
  const bucketDir = path.resolve(resolvedRoot, cleanBucket);
  if (bucketDir === resolvedRoot || !bucketDir.startsWith(`${resolvedRoot}${path.sep}`)) {
    throw new Error("Caminho de storage fora do diretório permitido.");
  }
  const candidate = path.resolve(bucketDir, cleanPath);
  if (candidate === bucketDir || !candidate.startsWith(`${bucketDir}${path.sep}`)) {
    throw new Error("Caminho de storage fora do diretório permitido.");
  }
  return candidate;
}

export function resolveMetaPath(rootDir: string, bucket: string, rawPath: string): string {
  const metaRoot = path.resolve(rootDir, ".meta");
  const cleanBucket = normalizeBucketName(bucket);
  const cleanPath = normalizeObjectPath(rawPath);
  const metaBucketDir = path.resolve(metaRoot, cleanBucket);
  if (metaBucketDir === metaRoot || !metaBucketDir.startsWith(`${metaRoot}${path.sep}`)) {
    throw new Error("Caminho de metadados fora do diretório permitido.");
  }
  const candidate = path.resolve(metaBucketDir, `${cleanPath}.json`);
  if (candidate === metaBucketDir || !candidate.startsWith(`${metaBucketDir}${path.sep}`)) {
    throw new Error("Caminho de metadados fora do diretório permitido.");
  }
  return candidate;
}

function resolveSecret(secretOverride?: string): string {
  const explicit = (secretOverride ?? "").trim();
  if (explicit) return explicit;
  const fromEnv = (
    process.env.AUTH_JWT_SECRET ||
    process.env.INTERNAL_SECRET ||
    ""
  ).trim();
  return fromEnv || DEFAULT_DEV_SIGNING_SECRET;
}

function signPayload(
  bucket: string,
  objectPath: string,
  exp: number,
  download: string | null,
  secret: string,
): string {
  const data = `${bucket}\n${objectPath}\n${exp}\n${download ?? ""}`;
  return createHmac("sha256", secret).update(data, "utf8").digest("base64url");
}

export function verifyLocalSignedParams(
  params: {
    bucket: string;
    path: string;
    exp: string | number;
    sig: string;
    download?: string | null;
  },
  signingSecret?: string,
): boolean {
  const nowSec = Math.floor(Date.now() / 1000);
  const expNum = typeof params.exp === "number" ? params.exp : Number(params.exp);
  if (
    !Number.isFinite(expNum) ||
    !Number.isInteger(expNum) ||
    expNum < nowSec ||
    expNum > nowSec + MAX_LOCAL_SIGNED_TTL_SEC
  ) {
    return false;
  }
  if (!params.bucket || !params.path || !params.sig) {
    return false;
  }
  let cleanBucket: string;
  let cleanPath: string;
  try {
    cleanBucket = normalizeBucketName(params.bucket);
    cleanPath = normalizeObjectPath(params.path);
  } catch {
    return false;
  }
  const secret = resolveSecret(signingSecret);
  const expected = signPayload(
    cleanBucket,
    cleanPath,
    expNum,
    params.download ?? null,
    secret,
  );
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(params.sig, "utf8");
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

export function createLocalBucket(
  logicalBucket: string,
  config: LocalStorageConfig,
): StorageBucket {
  const rootDir = path.resolve(config.rootDir);
  const appOrigin = (
    config.appOrigin ||
    process.env.NEXT_PUBLIC_APP_URL ||
    "http://localhost:3000"
  )
    .trim()
    .replace(/\/+$/, "");

  async function readMeta(bucket: string, objectPath: string): Promise<LocalMeta | null> {
    try {
      const raw = await readFile(resolveMetaPath(rootDir, bucket, objectPath), "utf8");
      const parsed = JSON.parse(raw) as unknown;
      return parsed && typeof parsed === "object" ? (parsed as LocalMeta) : null;
    } catch {
      return null;
    }
  }

  async function writeMeta(bucket: string, objectPath: string, meta: LocalMeta): Promise<void> {
    const metaFile = resolveMetaPath(rootDir, bucket, objectPath);
    await mkdir(path.dirname(metaFile), { recursive: true });
    await writeFile(metaFile, JSON.stringify(meta), "utf8");
  }

  async function upload(
    rawPath: string,
    body: StorageUploadBody,
    options?: StorageUploadOptions,
  ): Promise<StorageResult<{ path: string }>> {
    try {
      const cleanPath = normalizeObjectPath(rawPath);
      const targetFile = resolveSafePath(rootDir, logicalBucket, cleanPath);

      if (options?.upsert === false) {
        try {
          await stat(targetFile);
          return {
            data: null,
            error: { message: "The resource already exists", statusCode: 409 },
          };
        } catch (err) {
          if (!isEnoent(err)) throw err;
        }
      }

      const bytes = await bodyToUint8Array(body);
      await mkdir(path.dirname(targetFile), { recursive: true });
      await writeFile(targetFile, bytes);
      await writeMeta(logicalBucket, cleanPath, {
        contentType: options?.contentType || "application/octet-stream",
        size: bytes.byteLength,
      });

      return { data: { path: cleanPath }, error: null };
    } catch (err) {
      return {
        data: null,
        error: { message: err instanceof Error ? err.message : String(err) },
      };
    }
  }

  async function download(rawPath: string): Promise<StorageResult<Blob>> {
    try {
      const cleanPath = normalizeObjectPath(rawPath);
      const targetFile = resolveSafePath(rootDir, logicalBucket, cleanPath);
      const [bytes, meta] = await Promise.all([
        readFile(targetFile),
        readMeta(logicalBucket, cleanPath),
      ]);
      const contentType = meta?.contentType || "application/octet-stream";
      return { data: new Blob([bytes], { type: contentType }), error: null };
    } catch (err) {
      if (isEnoent(err)) {
        return { data: null, error: { message: "Object not found", statusCode: 404 } };
      }
      return {
        data: null,
        error: { message: err instanceof Error ? err.message : String(err) },
      };
    }
  }

  async function info(rawPath: string): Promise<StorageResult<StorageObjectInfo>> {
    try {
      const cleanPath = normalizeObjectPath(rawPath);
      const targetFile = resolveSafePath(rootDir, logicalBucket, cleanPath);
      const [fileStat, meta] = await Promise.all([
        stat(targetFile),
        readMeta(logicalBucket, cleanPath),
      ]);
      return {
        data: {
          contentType: meta?.contentType ?? null,
          size: meta?.size ?? fileStat.size,
        },
        error: null,
      };
    } catch (err) {
      if (isEnoent(err)) {
        return { data: null, error: { message: "Object not found", statusCode: 404 } };
      }
      return {
        data: null,
        error: { message: err instanceof Error ? err.message : String(err) },
      };
    }
  }

  async function remove(paths: string[]): Promise<StorageResult<Array<{ name: string }>>> {
    const removed: Array<{ name: string }> = [];
    try {
      for (const rawPath of paths) {
        const cleanPath = normalizeObjectPath(rawPath);
        if (!cleanPath) continue;
        const targetFile = resolveSafePath(rootDir, logicalBucket, cleanPath);
        const metaFile = resolveMetaPath(rootDir, logicalBucket, cleanPath);
        await rm(targetFile, { force: true });
        await rm(metaFile, { force: true });
        removed.push({ name: cleanPath });
      }
      return { data: removed, error: null };
    } catch (err) {
      return {
        data: null,
        error: { message: err instanceof Error ? err.message : String(err) },
      };
    }
  }

  async function list(
    prefix?: string,
    options?: StorageListOptions,
  ): Promise<StorageResult<StorageListItem[]>> {
    try {
      const cleanPrefix = prefix ? normalizeObjectPath(prefix).replace(/\/+$/, "") : "";
      const dirPath = cleanPrefix
        ? resolveSafePath(rootDir, logicalBucket, cleanPrefix)
        : path.resolve(rootDir, normalizeObjectPath(logicalBucket));

      if (dirPath !== rootDir && !dirPath.startsWith(`${rootDir}${path.sep}`)) {
        throw new Error("Caminho de storage fora do diretório permitido.");
      }

      const entries = await readdir(dirPath, { withFileTypes: true }).catch((err: unknown) => {
        if (isEnoent(err)) return [];
        throw err;
      });
      const items: StorageListItem[] = (
        await Promise.all(
          entries.map(async (entry) => {
            if (entry.isDirectory()) {
              return { name: entry.name, id: null, created_at: null, updated_at: null, metadata: null };
            }
            const fileStat = await stat(path.join(dirPath, entry.name)).catch(() => null);
            return {
              name: entry.name,
              id: cleanPrefix ? `${cleanPrefix}/${entry.name}` : entry.name,
              created_at: fileStat ? fileStat.birthtime.toISOString() : null,
              updated_at: fileStat ? fileStat.mtime.toISOString() : null,
              metadata: fileStat ? { size: fileStat.size } : null,
            };
          }),
        )
      ).sort((a, b) => a.name.localeCompare(b.name));

      const offset = Math.max(0, Math.trunc(options?.offset ?? 0));
      const limit = options?.limit;
      const sliced =
        limit !== undefined ? items.slice(offset, offset + Math.max(0, Math.trunc(limit))) : items.slice(offset);
      return { data: sliced, error: null };
    } catch (err) {
      return {
        data: null,
        error: { message: err instanceof Error ? err.message : String(err) },
      };
    }
  }

  async function copy(
    fromPath: string,
    toPath: string,
    options?: StorageCopyOptions,
  ): Promise<StorageResult<{ path: string }>> {
    try {
      const cleanFrom = normalizeObjectPath(fromPath);
      const cleanTo = normalizeObjectPath(toPath);
      const dstBucket = options?.destinationBucket ?? logicalBucket;

      const srcFile = resolveSafePath(rootDir, logicalBucket, cleanFrom);
      const dstFile = resolveSafePath(rootDir, dstBucket, cleanTo);
      const bytes = await readFile(srcFile);
      const meta = await readMeta(logicalBucket, cleanFrom);

      await mkdir(path.dirname(dstFile), { recursive: true });
      await writeFile(dstFile, bytes);
      if (meta) {
        await writeMeta(dstBucket, cleanTo, meta);
      }

      return { data: { path: cleanTo }, error: null };
    } catch (err) {
      if (isEnoent(err)) {
        return { data: null, error: { message: "Object not found", statusCode: 404 } };
      }
      return {
        data: null,
        error: { message: err instanceof Error ? err.message : String(err) },
      };
    }
  }

  function buildSignedUrl(
    rawPath: string,
    expiresIn: number,
    options?: StorageSignedUrlOptions,
  ): string {
    const cleanBucket = normalizeBucketName(logicalBucket);
    const cleanPath = normalizeObjectPath(rawPath);
    const clampedTtl = Math.min(MAX_LOCAL_SIGNED_TTL_SEC, Math.max(1, Math.trunc(expiresIn)));
    const exp = Math.floor(Date.now() / 1000) + clampedTtl;
    const download =
      options?.download === true
        ? "1"
        : typeof options?.download === "string" && options.download.trim().length > 0
          ? options.download.trim()
          : null;
    const sig = signPayload(cleanBucket, cleanPath, exp, download, resolveSecret(config.signingSecret));
    const url = new URL(`${appOrigin}/api/v1/storage/local`);
    url.searchParams.set("bucket", cleanBucket);
    url.searchParams.set("path", cleanPath);
    url.searchParams.set("exp", String(exp));
    if (download) url.searchParams.set("download", download);
    url.searchParams.set("sig", sig);
    return url.toString();
  }

  async function createSignedUrl(
    rawPath: string,
    expiresIn: number,
    options?: StorageSignedUrlOptions,
  ): Promise<StorageResult<{ signedUrl: string }>> {
    try {
      return { data: { signedUrl: buildSignedUrl(rawPath, expiresIn, options) }, error: null };
    } catch (err) {
      return {
        data: null,
        error: { message: err instanceof Error ? err.message : String(err) },
      };
    }
  }

  async function createSignedUrls(
    paths: string[],
    expiresIn: number,
    options?: StorageSignedUrlOptions,
  ): Promise<StorageResult<StorageSignedUrlBatchItem[]>> {
    const results: StorageSignedUrlBatchItem[] = [];
    for (const p of paths) {
      const signed = await createSignedUrl(p, expiresIn, options);
      if (signed.error) {
        results.push({ path: p, signedUrl: "", error: signed.error.message });
      } else {
        results.push({ path: p, signedUrl: signed.data.signedUrl, error: null });
      }
    }
    return { data: results, error: null };
  }

  function getPublicUrl(rawPath: string): { data: { publicUrl: string } } {
    // O driver local sempre exige assinatura HMAC para servir objetos.
    return { data: { publicUrl: buildSignedUrl(rawPath, 3600) } };
  }

  return {
    upload,
    download,
    createSignedUrl,
    createSignedUrls,
    remove,
    list,
    copy,
    info,
    getPublicUrl,
  };
}
