import { randomUUID } from "node:crypto";
import { createReadStream } from "node:fs";
import { readFile, stat } from "node:fs/promises";
import { Readable } from "node:stream";
import type { NextRequest } from "next/server";
import { z } from "zod";

import { comIdDaRequisicao, fail } from "@/lib/api/wrappers";
import { cabecalhosDoArquivo } from "@/lib/messaging/media/midia-no-navegador";
import {
  resolveLocalStorageDir,
  resolveMetaPath,
  resolveSafePath,
  resolveStorageDriver,
  verifyLocalSignedParams,
} from "@/lib/storage";
import { contentDispositionValue } from "@/lib/storage/types";

export const dynamic = "force-dynamic";

const querySchema = z.object({
  bucket: z.string().min(1).max(128),
  path: z.string().min(1).max(1024),
  exp: z.string().regex(/^\d+$/),
  sig: z.string().min(1).max(256),
  download: z.string().max(255).optional(),
});

function isEnoent(err: unknown): boolean {
  return (
    typeof err === "object" &&
    err !== null &&
    "code" in err &&
    (err as { code?: unknown }).code === "ENOENT"
  );
}

export async function GET(req: NextRequest): Promise<Response> {
  const requestId = req.headers.get("x-request-id") ?? randomUUID();

  if (resolveStorageDriver() !== "local") {
    return fail("not_found", "Storage local desabilitado.", 404, { requestId });
  }

  const sp = req.nextUrl.searchParams;
  const parsed = querySchema.safeParse({
    bucket: sp.get("bucket") ?? "",
    path: sp.get("path") ?? "",
    exp: sp.get("exp") ?? "",
    sig: sp.get("sig") ?? "",
    download: sp.get("download") ?? undefined,
  });

  if (!parsed.success) {
    return fail("validation_failed", "Parâmetros de storage inválidos.", 400, { requestId });
  }

  const { bucket, path: objectPath, exp, sig, download } = parsed.data;

  let filePath: string;
  let metaPath: string;
  const rootDir = resolveLocalStorageDir();
  try {
    filePath = resolveSafePath(rootDir, bucket, objectPath);
    metaPath = resolveMetaPath(rootDir, bucket, objectPath);
  } catch {
    return fail("validation_failed", "Caminho de storage inválido.", 400, { requestId });
  }

  if (!verifyLocalSignedParams({ bucket, path: objectPath, exp, sig, download: download ?? null })) {
    return fail("forbidden", "Assinatura inválida ou expirada.", 403, { requestId });
  }

  let fileStat;
  try {
    fileStat = await stat(filePath);
    if (!fileStat.isFile()) {
      return fail("not_found", "Arquivo não encontrado.", 404, { requestId });
    }
  } catch (err) {
    if (isEnoent(err)) {
      return fail("not_found", "Arquivo não encontrado.", 404, { requestId });
    }
    return fail("internal_error", "Falha ao ler arquivo local.", 500, { requestId });
  }

  let contentType: string | null = null;
  try {
    const rawMeta = await readFile(metaPath, "utf8");
    const meta = JSON.parse(rawMeta) as { contentType?: unknown };
    if (typeof meta.contentType === "string") contentType = meta.contentType;
  } catch {
    contentType = null;
  }

  const headers: Record<string, string> = {
    ...cabecalhosDoArquivo(contentType),
    "Content-Length": String(fileStat.size),
    "Cache-Control": "private, no-store",
    "X-Content-Type-Options": "nosniff",
  };

  if (download !== undefined && download.trim().length > 0) {
    headers["Content-Disposition"] =
      download === "1" ? "attachment" : contentDispositionValue(download);
  }

  const webStream = Readable.toWeb(createReadStream(filePath)) as ReadableStream<Uint8Array>;
  return comIdDaRequisicao(
    new Response(webStream, {
      status: 200,
      headers,
    }),
    requestId,
  );
}
