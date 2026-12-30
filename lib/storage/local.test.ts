// @vitest-environment node
import { mkdtemp, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";

import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { createLocalBucket, verifyLocalSignedParams } from "./local";

let rootDir = "";

beforeEach(async () => {
  rootDir = await mkdtemp(path.join(os.tmpdir(), "deskcomm-storage-test-"));
});

afterEach(async () => {
  if (rootDir) await rm(rootDir, { recursive: true, force: true });
});

describe("lib/storage/local", () => {
  it("upload, info, download, list, copy e remove funcionam de ponta a ponta", async () => {
    const cfg = {
      rootDir,
      appOrigin: "https://app.exemplo.local",
      signingSecret: "segredo-de-assinatura-local-de-teste",
    };
    const src = createLocalBucket("materiais", cfg);
    const dst = createLocalBucket("whatsapp-media", cfg);

    const up = await src.upload("org1/doc.txt", "ola mundo", {
      contentType: "text/plain",
      upsert: false,
    });
    expect(up).toEqual({ data: { path: "org1/doc.txt" }, error: null });

    const conflict = await src.upload("org1/doc.txt", "duplicado", { upsert: false });
    expect(conflict.data).toBeNull();
    expect(conflict.error?.statusCode).toBe(409);

    const meta = await src.info("org1/doc.txt");
    expect(meta).toEqual({ data: { contentType: "text/plain", size: 9 }, error: null });

    const dl = await src.download("org1/doc.txt");
    expect(dl.error).toBeNull();
    expect(dl.data?.type).toBe("text/plain");
    expect(await dl.data!.text()).toBe("ola mundo");

    const listed = await src.list("org1");
    expect(listed.error).toBeNull();
    expect(listed.data?.map((i) => i.name)).toEqual(["doc.txt"]);

    const copied = await src.copy("org1/doc.txt", "org1/copia.txt", {
      destinationBucket: "whatsapp-media",
    });
    expect(copied).toEqual({ data: { path: "org1/copia.txt" }, error: null });

    const dlCopied = await dst.download("org1/copia.txt");
    expect(await dlCopied.data?.text()).toBe("ola mundo");

    const rmRes = await src.remove(["org1/doc.txt", "org1/nao-existe.txt"]);
    expect(rmRes.error).toBeNull();
    expect(rmRes.data).toHaveLength(2);

    const after = await src.download("org1/doc.txt");
    expect(after.error?.statusCode).toBe(404);
  });

  it("recusa path traversal, segmentos . / .., barra invertida, controle e escape entre buckets", async () => {
    const bucket = createLocalBucket("avatars", { rootDir });
    for (const bad of [
      "../../etc/passwd",
      "a/../b.png",
      "./a.png",
      "a\\b.png",
      "a\0b.png",
      "a\nb.png",
    ]) {
      const res = await bucket.upload(bad, "x");
      expect(res.data, bad).toBeNull();
      expect(res.error?.message, bad).toMatch(/inválido|fora do diretório/i);
    }
    const badBucket = createLocalBucket("avatars/../other", { rootDir });
    const resBucket = await badBucket.upload("x.png", "x");
    expect(resBucket.data).toBeNull();
    expect(resBucket.error?.message).toMatch(/inválido/i);
  });

  it("createSignedUrl e getPublicUrl geram URLs assinadas e rejeitam exp > 7 dias", async () => {
    const signingSecret = "segredo-local-1234567890";
    const bucket = createLocalBucket("avatars", {
      rootDir,
      appOrigin: "https://app.exemplo.local",
      signingSecret,
    });
    const signed = await bucket.createSignedUrl("u1/foto.png", 120, { download: "foto.png" });
    expect(signed.error).toBeNull();
    const url = new URL(signed.data!.signedUrl);
    expect(url.pathname).toBe("/api/v1/storage/local");
    expect(
      verifyLocalSignedParams(
        {
          bucket: url.searchParams.get("bucket") ?? "",
          path: url.searchParams.get("path") ?? "",
          exp: url.searchParams.get("exp") ?? "",
          sig: url.searchParams.get("sig") ?? "",
          download: url.searchParams.get("download"),
        },
        signingSecret,
      ),
    ).toBe(true);
    expect(
      verifyLocalSignedParams(
        {
          bucket: url.searchParams.get("bucket") ?? "",
          path: "u1/outro.png",
          exp: url.searchParams.get("exp") ?? "",
          sig: url.searchParams.get("sig") ?? "",
          download: url.searchParams.get("download"),
        },
        signingSecret,
      ),
    ).toBe(false);

    // Exp > 7 dias é recusado mesmo se assinado
    const overLimitExp = Math.floor(Date.now() / 1000) + 8 * 24 * 60 * 60;
    expect(
      verifyLocalSignedParams(
        {
          bucket: "avatars",
          path: "u1/foto.png",
          exp: overLimitExp,
          sig: url.searchParams.get("sig") ?? "",
        },
        signingSecret,
      ),
    ).toBe(false);

    const publicUrl = new URL(bucket.getPublicUrl("u1/foto.png").data.publicUrl);
    expect(publicUrl.searchParams.get("sig")).toBeTruthy();
    expect(publicUrl.searchParams.get("exp")).toBeTruthy();
  });
});
