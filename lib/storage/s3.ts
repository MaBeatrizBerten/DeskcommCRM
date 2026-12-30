import { createHash, createHmac } from "node:crypto";

import {
  bodyToUint8Array,
  contentDispositionValue,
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

export interface S3StorageConfig {
  endpoint: string;
  publicEndpoint?: string;
  region: string;
  bucket?: string;
  accessKeyId: string;
  secretAccessKey: string;
  forcePathStyle: boolean;
}

const EMPTY_PAYLOAD_HASH = sha256Hex(new Uint8Array(0));
const MAX_SIGNED_URL_TTL_SEC = 604_800;

function sha256Hex(data: Uint8Array | string): string {
  return createHash("sha256").update(data).digest("hex");
}

function hmacSha256(key: Buffer | string, data: string): Buffer {
  return createHmac("sha256", key).update(data, "utf8").digest();
}

function encodeRfc3986(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

function encodeS3Key(key: string): string {
  return normalizeObjectPath(key)
    .split("/")
    .map((segment) => encodeRfc3986(segment))
    .join("/");
}

function amzDateNow(date: Date = new Date()): { amzDate: string; dateStamp: string } {
  const iso = date.toISOString().replace(/[:-]|\.\d{3}/g, "");
  return {
    amzDate: iso,
    dateStamp: iso.slice(0, 8),
  };
}

function signingKey(secretAccessKey: string, dateStamp: string, region: string): Buffer {
  const kDate = hmacSha256(`AWS4${secretAccessKey}`, dateStamp);
  const kRegion = hmacSha256(kDate, region);
  const kService = hmacSha256(kRegion, "s3");
  return hmacSha256(kService, "aws4_request");
}

function compareAscii(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function canonicalQueryString(params: Array<[string, string]>): string {
  return params
    .map(([k, v]) => [encodeRfc3986(k), encodeRfc3986(v)] as const)
    .sort(([ka, va], [kb, vb]) => {
      const keyCmp = compareAscii(ka, kb);
      return keyCmp !== 0 ? keyCmp : compareAscii(va, vb);
    })
    .map(([k, v]) => `${k}=${v}`)
    .join("&");
}

function unescapeXml(value: string): string {
  return value
    .replaceAll("&lt;", "<")
    .replaceAll("&gt;", ">")
    .replaceAll("&quot;", '"')
    .replaceAll("&apos;", "'")
    .replaceAll("&amp;", "&");
}

const MAX_LIST_PAGES = 100;

function extractXmlTag(xml: string, tagName: string): string | null {
  const re = new RegExp(
    `<(?:[A-Za-z0-9_-]+:)?${tagName}(?:\\s[^>]*)?>([\\s\\S]*?)</(?:[A-Za-z0-9_-]+:)?${tagName}>`,
  );
  const match = re.exec(xml);
  return match ? match[1]! : null;
}

function extractAllXmlTags(xml: string, tagName: string): string[] {
  const re = new RegExp(
    `<(?:[A-Za-z0-9_-]+:)?${tagName}(?:\\s[^>]*)?>([\\s\\S]*?)</(?:[A-Za-z0-9_-]+:)?${tagName}>`,
    "g",
  );
  return Array.from(xml.matchAll(re), (m) => m[1]!);
}

interface ParsedListV2Page {
  items: StorageListItem[];
  isTruncated: boolean;
  nextContinuationToken: string | null;
}

function parseListV2Xml(
  xml: string,
  stripPrefix: string,
  seen: Set<string>,
): ParsedListV2Page {
  const items: StorageListItem[] = [];

  const pushFolder = (name: string) => {
    const clean = name.replace(/\/+$/, "");
    if (!clean || seen.has(clean)) return;
    seen.add(clean);
    items.push({ name: clean, id: null, created_at: null, updated_at: null, metadata: null });
  };

  for (const block of extractAllXmlTags(xml, "CommonPrefixes")) {
    const rawPrefix = extractXmlTag(block, "Prefix");
    if (rawPrefix === null) continue;
    const raw = unescapeXml(rawPrefix);
    const rel = stripPrefix && raw.startsWith(stripPrefix) ? raw.slice(stripPrefix.length) : raw;
    pushFolder(rel);
  }

  for (const block of extractAllXmlTags(xml, "Contents")) {
    const rawKey = extractXmlTag(block, "Key");
    if (rawKey === null) continue;
    const raw = unescapeXml(rawKey);
    if (stripPrefix && raw === stripPrefix) continue;
    const rel = (stripPrefix && raw.startsWith(stripPrefix) ? raw.slice(stripPrefix.length) : raw).replace(/\/+$/, "");
    if (!rel || seen.has(rel)) continue;
    seen.add(rel);
    const modifiedRaw = extractXmlTag(block, "LastModified");
    const sizeRaw = extractXmlTag(block, "Size");
    const modified = modifiedRaw ? modifiedRaw.trim() : null;
    const size = sizeRaw && /^\d+$/.test(sizeRaw.trim()) ? Number(sizeRaw.trim()) : null;
    items.push({
      name: rel,
      id: raw,
      created_at: modified,
      updated_at: modified,
      metadata: size !== null ? { size } : null,
    });
  }

  const truncatedRaw = extractXmlTag(xml, "IsTruncated");
  const isTruncated = truncatedRaw?.trim().toLowerCase() === "true";
  const tokenRaw = extractXmlTag(xml, "NextContinuationToken");
  const nextContinuationToken = tokenRaw ? unescapeXml(tokenRaw).trim() || null : null;

  return { items, isTruncated, nextContinuationToken };
}

function stripTrailingSlash(url: string): string {
  return url.trim().replace(/\/+$/, "");
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export function createS3Bucket(logicalBucket: string, config: S3StorageConfig): StorageBucket {
  const configuredBucket = (config.bucket ?? "").trim();
  const region = config.region.trim() || "us-east-1";
  const baseEndpoint = stripTrailingSlash(config.endpoint);
  const publicBaseEndpoint = stripTrailingSlash(config.publicEndpoint || config.endpoint);

  function resolveTarget(bucketName: string, rawPath?: string): { bucket: string; key: string } {
    const cleanLogical = normalizeObjectPath(bucketName);
    const cleanPath = rawPath ? normalizeObjectPath(rawPath) : "";
    if (configuredBucket) {
      const key = cleanPath ? `${cleanLogical}/${cleanPath}` : cleanLogical;
      return { bucket: configuredBucket, key };
    }
    return { bucket: cleanLogical, key: cleanPath };
  }

  function buildUrl(
    endpoint: string,
    s3Bucket: string,
    key: string,
    query: Array<[string, string]> = [],
  ): { url: URL; canonicalUri: string } {
    const parsed = new URL(endpoint);
    const basePath = parsed.pathname.replace(/\/+$/, "");
    const encodedKey = key ? encodeS3Key(key) : "";

    let canonicalUri: string;
    if (config.forcePathStyle) {
      const prefix = `${basePath}/${encodeRfc3986(s3Bucket)}`;
      canonicalUri = encodedKey ? `${prefix}/${encodedKey}` : prefix;
    } else {
      parsed.hostname = `${s3Bucket}.${parsed.hostname}`;
      canonicalUri = encodedKey ? `${basePath}/${encodedKey}` : `${basePath}/`;
    }

    parsed.pathname = canonicalUri;
    parsed.search = query.length > 0 ? `?${canonicalQueryString(query)}` : "";
    return { url: parsed, canonicalUri };
  }

  async function signedFetch(params: {
    method: "GET" | "HEAD" | "PUT" | "DELETE";
    s3Bucket: string;
    key: string;
    query?: Array<[string, string]>;
    headers?: Record<string, string>;
    body?: Uint8Array;
  }): Promise<Response> {
    const query = params.query ?? [];
    const { url, canonicalUri } = buildUrl(baseEndpoint, params.s3Bucket, params.key, query);
    const { amzDate, dateStamp } = amzDateNow();
    const payloadHash = params.body ? sha256Hex(params.body) : EMPTY_PAYLOAD_HASH;

    const headerMap: Record<string, string> = {
      host: url.host,
      "x-amz-content-sha256": payloadHash,
      "x-amz-date": amzDate,
    };

    for (const [k, v] of Object.entries(params.headers ?? {})) {
      headerMap[k.toLowerCase()] = v.trim();
    }

    const sortedKeys = Object.keys(headerMap).sort();
    const canonicalHeaders = sortedKeys.map((k) => `${k}:${headerMap[k]}\n`).join("");
    const signedHeaders = sortedKeys.join(";");
    const canonicalRequest = [
      params.method,
      canonicalUri,
      canonicalQueryString(query),
      canonicalHeaders,
      signedHeaders,
      payloadHash,
    ].join("\n");

    const scope = `${dateStamp}/${region}/s3/aws4_request`;
    const stringToSign = [
      "AWS4-HMAC-SHA256",
      amzDate,
      scope,
      sha256Hex(canonicalRequest),
    ].join("\n");

    const signature = hmacSha256(
      signingKey(config.secretAccessKey, dateStamp, region),
      stringToSign,
    ).toString("hex");

    const requestHeaders = new Headers();
    for (const k of sortedKeys) {
      if (k === "host") continue;
      requestHeaders.set(k, headerMap[k]!);
    }
    requestHeaders.set(
      "authorization",
      `AWS4-HMAC-SHA256 Credential=${config.accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
    );

    return fetch(url.toString(), {
      method: params.method,
      headers: requestHeaders,
      body: params.body ? toArrayBuffer(params.body) : undefined,
    });
  }

  function createPresignedGetUrl(
    path: string,
    expiresIn: number,
    options?: StorageSignedUrlOptions,
  ): string {
    const target = resolveTarget(logicalBucket, path);
    const clampedTtl = Math.min(MAX_SIGNED_URL_TTL_SEC, Math.max(1, Math.trunc(expiresIn)));
    const { amzDate, dateStamp } = amzDateNow();
    const scope = `${dateStamp}/${region}/s3/aws4_request`;

    const query: Array<[string, string]> = [
      ["X-Amz-Algorithm", "AWS4-HMAC-SHA256"],
      ["X-Amz-Credential", `${config.accessKeyId}/${scope}`],
      ["X-Amz-Date", amzDate],
      ["X-Amz-Expires", String(clampedTtl)],
      ["X-Amz-SignedHeaders", "host"],
    ];

    if (options?.download) {
      query.push(["response-content-disposition", contentDispositionValue(options.download)]);
    }

    const { url, canonicalUri } = buildUrl(publicBaseEndpoint, target.bucket, target.key, query);
    const canonicalRequest = [
      "GET",
      canonicalUri,
      canonicalQueryString(query),
      `host:${url.host}\n`,
      "host",
      "UNSIGNED-PAYLOAD",
    ].join("\n");

    const stringToSign = [
      "AWS4-HMAC-SHA256",
      amzDate,
      scope,
      sha256Hex(canonicalRequest),
    ].join("\n");

    const signature = hmacSha256(
      signingKey(config.secretAccessKey, dateStamp, region),
      stringToSign,
    ).toString("hex");

    const signedQuery = [...query, ["X-Amz-Signature", signature] as [string, string]];
    url.search = `?${canonicalQueryString(signedQuery)}`;
    return url.toString();
  }

  async function upload(
    path: string,
    body: StorageUploadBody,
    options?: StorageUploadOptions,
  ): Promise<StorageResult<{ path: string }>> {
    const cleanPath = normalizeObjectPath(path);
    const target = resolveTarget(logicalBucket, cleanPath);

    try {
      if (options?.upsert === false) {
        const exists = await signedFetch({
          method: "HEAD",
          s3Bucket: target.bucket,
          key: target.key,
        });
        if (exists.ok) {
          return {
            data: null,
            error: { message: "The resource already exists", statusCode: 409 },
          };
        }
      }

      const bytes = await bodyToUint8Array(body);
      const headers: Record<string, string> = {
        "content-type": options?.contentType || "application/octet-stream",
      };
      if (options?.cacheControl) {
        headers["cache-control"] = options.cacheControl;
      }

      const res = await signedFetch({
        method: "PUT",
        s3Bucket: target.bucket,
        key: target.key,
        headers,
        body: bytes,
      });

      if (!res.ok) {
        const detail = await res.text().catch(() => "");
        return {
          data: null,
          error: {
            message: detail || `S3 upload failed (${res.status})`,
            statusCode: res.status,
          },
        };
      }

      return { data: { path: cleanPath }, error: null };
    } catch (err) {
      return {
        data: null,
        error: { message: err instanceof Error ? err.message : String(err) },
      };
    }
  }

  async function download(path: string): Promise<StorageResult<Blob>> {
    const target = resolveTarget(logicalBucket, path);
    try {
      const res = await signedFetch({
        method: "GET",
        s3Bucket: target.bucket,
        key: target.key,
      });
      if (res.status === 404) {
        return { data: null, error: { message: "Object not found", statusCode: 404 } };
      }
      if (!res.ok) {
        const detail = await res.text().catch(() => "");
        return {
          data: null,
          error: {
            message: detail || `S3 download failed (${res.status})`,
            statusCode: res.status,
          },
        };
      }
      const bytes = await res.arrayBuffer();
      const contentType = res.headers.get("content-type") ?? "application/octet-stream";
      return { data: new Blob([bytes], { type: contentType }), error: null };
    } catch (err) {
      return {
        data: null,
        error: { message: err instanceof Error ? err.message : String(err) },
      };
    }
  }

  async function info(path: string): Promise<StorageResult<StorageObjectInfo>> {
    const target = resolveTarget(logicalBucket, path);
    try {
      const res = await signedFetch({
        method: "HEAD",
        s3Bucket: target.bucket,
        key: target.key,
      });
      if (res.status === 404) {
        return { data: null, error: { message: "Object not found", statusCode: 404 } };
      }
      if (!res.ok) {
        return {
          data: null,
          error: { message: `S3 head failed (${res.status})`, statusCode: res.status },
        };
      }
      const rawSize = res.headers.get("content-length");
      const size = rawSize && /^\d+$/.test(rawSize) ? Number(rawSize) : null;
      return {
        data: {
          contentType: res.headers.get("content-type"),
          size,
        },
        error: null,
      };
    } catch (err) {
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
        const target = resolveTarget(logicalBucket, cleanPath);
        const res = await signedFetch({
          method: "DELETE",
          s3Bucket: target.bucket,
          key: target.key,
        });
        if (!res.ok && res.status !== 404) {
          const detail = await res.text().catch(() => "");
          return {
            data: null,
            error: {
              message: detail || `S3 delete failed (${res.status})`,
              statusCode: res.status,
            },
          };
        }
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
    const cleanPrefix = prefix ? normalizeObjectPath(prefix).replace(/\/+$/, "") : "";
    const target = resolveTarget(logicalBucket, cleanPrefix);
    const fullPrefix = target.key ? `${target.key}/` : "";
    const limit = options?.limit;
    const offset = Math.max(0, Math.trunc(options?.offset ?? 0));
    const needed = limit !== undefined ? Math.max(0, offset + Math.trunc(limit)) : undefined;

    try {
      const items: StorageListItem[] = [];
      const seen = new Set<string>();
      let continuationToken: string | null = null;

      for (let page = 0; page < MAX_LIST_PAGES; page++) {
        const remaining = needed !== undefined ? Math.max(1, needed - items.length) : 1000;
        const query: Array<[string, string]> = [
          ["delimiter", "/"],
          ["list-type", "2"],
          ["max-keys", String(Math.min(1000, remaining))],
        ];
        if (fullPrefix) {
          query.push(["prefix", fullPrefix]);
        }
        if (continuationToken) {
          query.push(["continuation-token", continuationToken]);
        }

        const res = await signedFetch({
          method: "GET",
          s3Bucket: target.bucket,
          key: "",
          query,
        });
        if (!res.ok) {
          const detail = await res.text().catch(() => "");
          return {
            data: null,
            error: {
              message: detail || `S3 list failed (${res.status})`,
              statusCode: res.status,
            },
          };
        }

        const xml = await res.text();
        const parsed = parseListV2Xml(xml, fullPrefix, seen);
        items.push(...parsed.items);

        if (needed !== undefined && items.length >= needed) break;
        if (!parsed.isTruncated || !parsed.nextContinuationToken) break;
        if (parsed.nextContinuationToken === continuationToken) break;
        continuationToken = parsed.nextContinuationToken;
      }

      const sliced = limit !== undefined ? items.slice(offset, offset + limit) : items.slice(offset);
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
    const src = resolveTarget(logicalBucket, fromPath);
    const dstLogical = options?.destinationBucket ?? logicalBucket;
    const cleanTo = normalizeObjectPath(toPath);
    const dst = resolveTarget(dstLogical, cleanTo);

    try {
      const res = await signedFetch({
        method: "PUT",
        s3Bucket: dst.bucket,
        key: dst.key,
        headers: {
          "x-amz-copy-source": `/${encodeRfc3986(src.bucket)}/${encodeS3Key(src.key)}`,
        },
      });
      if (!res.ok) {
        const detail = await res.text().catch(() => "");
        return {
          data: null,
          error: {
            message: detail || `S3 copy failed (${res.status})`,
            statusCode: res.status,
          },
        };
      }
      return { data: { path: cleanTo }, error: null };
    } catch (err) {
      return {
        data: null,
        error: { message: err instanceof Error ? err.message : String(err) },
      };
    }
  }

  async function createSignedUrl(
    path: string,
    expiresIn: number,
    options?: StorageSignedUrlOptions,
  ): Promise<StorageResult<{ signedUrl: string }>> {
    try {
      return {
        data: { signedUrl: createPresignedGetUrl(path, expiresIn, options) },
        error: null,
      };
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
    for (const path of paths) {
      const signed = await createSignedUrl(path, expiresIn, options);
      if (signed.error) {
        results.push({ path, signedUrl: "", error: signed.error.message });
      } else {
        results.push({ path, signedUrl: signed.data.signedUrl, error: null });
      }
    }
    return { data: results, error: null };
  }

  function getPublicUrl(path: string): { data: { publicUrl: string } } {
    const target = resolveTarget(logicalBucket, path);
    const { url } = buildUrl(publicBaseEndpoint, target.bucket, target.key);
    return { data: { publicUrl: url.toString() } };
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
