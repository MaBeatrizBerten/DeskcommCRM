import type { Readable } from "node:stream";

export interface StorageError {
  message: string;
  statusCode?: string | number;
}

export type StorageResult<T> =
  | { data: T; error: null }
  | { data: null; error: StorageError };

export type StorageUploadBody = ArrayBuffer | ArrayBufferView | Blob | Buffer | Readable | string;

export interface StorageUploadOptions {
  contentType?: string;
  upsert?: boolean;
  cacheControl?: string;
}

export interface StorageSignedUrlOptions {
  download?: string | boolean;
}

export interface StorageListOptions {
  limit?: number;
  offset?: number;
}

export interface StorageListItem {
  name: string;
  id?: string | null;
  created_at?: string | null;
  updated_at?: string | null;
  metadata?: Record<string, unknown> | null;
}

export interface StorageCopyOptions {
  destinationBucket?: string;
}

export interface StorageObjectInfo {
  contentType?: string | null;
  size?: number | null;
}

export interface StorageSignedUrlBatchItem {
  path: string | null;
  signedUrl: string;
  error: string | null;
}

export interface StorageBucket {
  upload(
    path: string,
    body: StorageUploadBody,
    options?: StorageUploadOptions,
  ): Promise<StorageResult<{ path: string }>>;
  download(path: string): Promise<StorageResult<Blob>>;
  createSignedUrl(
    path: string,
    expiresIn: number,
    options?: StorageSignedUrlOptions,
  ): Promise<StorageResult<{ signedUrl: string }>>;
  createSignedUrls(
    paths: string[],
    expiresIn: number,
    options?: StorageSignedUrlOptions,
  ): Promise<StorageResult<StorageSignedUrlBatchItem[]>>;
  remove(paths: string[]): Promise<StorageResult<Array<{ name: string }>>>;
  list(prefix?: string, options?: StorageListOptions): Promise<StorageResult<StorageListItem[]>>;
  copy(
    fromPath: string,
    toPath: string,
    options?: StorageCopyOptions,
  ): Promise<StorageResult<{ path: string }>>;
  info(path: string): Promise<StorageResult<StorageObjectInfo>>;
  getPublicUrl(path: string): { data: { publicUrl: string } };
}

export interface StorageClient {
  from(bucket: string): StorageBucket;
}

export interface StorageFallbackClient {
  storage?: {
    from(bucket: string): unknown;
  };
}

const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;

export function normalizeBucketName(rawBucket: string): string {
  if (typeof rawBucket !== "string") {
    throw new Error("Bucket de storage inválido.");
  }
  const clean = rawBucket.trim();
  if (
    !clean ||
    clean === "." ||
    clean === ".." ||
    clean.includes("/") ||
    clean.includes("\\") ||
    CONTROL_CHARS.test(clean)
  ) {
    throw new Error("Bucket de storage inválido.");
  }
  return clean;
}

export function normalizeObjectPath(rawPath: string): string {
  if (typeof rawPath !== "string" || CONTROL_CHARS.test(rawPath) || rawPath.includes("\\")) {
    throw new Error("Caminho de storage inválido.");
  }
  const stripped = rawPath.replace(/^\/+|\/+$/g, "");
  if (!stripped) {
    throw new Error("Caminho de storage inválido.");
  }
  const segments = stripped.split("/").filter((s) => s.length > 0);
  if (segments.length === 0) {
    throw new Error("Caminho de storage inválido.");
  }
  for (const seg of segments) {
    if (seg === "." || seg === "..") {
      throw new Error("Caminho de storage inválido.");
    }
  }
  return segments.join("/");
}

export async function bodyToUint8Array(body: StorageUploadBody): Promise<Uint8Array> {
  if (typeof body === "string") {
    return new TextEncoder().encode(body);
  }
  if (body instanceof Uint8Array) {
    return body;
  }
  if (ArrayBuffer.isView(body)) {
    return new Uint8Array(body.buffer, body.byteOffset, body.byteLength);
  }
  if (body instanceof ArrayBuffer) {
    return new Uint8Array(body);
  }
  if (typeof (body as { arrayBuffer?: unknown }).arrayBuffer === "function") {
    return new Uint8Array(await (body as Blob).arrayBuffer());
  }
  const chunks: Buffer[] = [];
  for await (const chunk of body as AsyncIterable<Uint8Array | Buffer | string>) {
    chunks.push(typeof chunk === "string" ? Buffer.from(chunk, "utf8") : Buffer.from(chunk));
  }
  return new Uint8Array(Buffer.concat(chunks));
}

export function contentDispositionValue(download: string | boolean): string {
  if (typeof download === "string" && download.trim().length > 0) {
    const safe = download.trim().replace(/[\r\n"\\]/g, "_");
    return `attachment; filename="${safe}"`;
  }
  return "attachment";
}
