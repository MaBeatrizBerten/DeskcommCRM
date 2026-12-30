// @vitest-environment node
import { afterEach, describe, expect, it, vi } from "vitest";

import { createS3Bucket, type S3StorageConfig } from "./s3";

const BASE_CONFIG: S3StorageConfig = {
  endpoint: "https://s3.internal.example",
  publicEndpoint: "https://cdn.public.example",
  region: "us-east-1",
  bucket: "crm-media",
  accessKeyId: "AKIAEXAMPLEKEY",
  secretAccessKey: "secret-example-key-1234567890",
  forcePathStyle: true,
};

afterEach(() => {
  vi.restoreAllMocks();
});

describe("lib/storage/s3", () => {
  it("upload com single-bucket prefixa o bucket lógico e assina SigV4", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(null, { status: 200 }));
    const bucket = createS3Bucket("whatsapp-media", BASE_CONFIG);

    const res = await bucket.upload("org/file.png", new Uint8Array([1, 2, 3]), {
      contentType: "image/png",
      upsert: true,
    });

    expect(res).toEqual({ data: { path: "org/file.png" }, error: null });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0]!;
    expect(url).toBe("https://s3.internal.example/crm-media/whatsapp-media/org/file.png");
    expect(init?.method).toBe("PUT");
    const headers = new Headers(init?.headers);
    expect(headers.get("content-type")).toBe("image/png");
    expect(headers.get("authorization")).toMatch(/^AWS4-HMAC-SHA256 Credential=AKIAEXAMPLEKEY\//);
    expect(headers.get("x-amz-date")).toMatch(/^\d{8}T\d{6}Z$/);
  });

  it("upload com upsert: false devolve 409 quando objeto já existe", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(null, { status: 200 }));
    const bucket = createS3Bucket("avatars", BASE_CONFIG);

    const res = await bucket.upload("u1/a.png", new Uint8Array([1]), { upsert: false });

    expect(res.data).toBeNull();
    expect(res.error?.statusCode).toBe(409);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock.mock.calls[0]?.[1]?.method).toBe("HEAD");
  });

  it("download retorna Blob com content-type e 404 estruturado", async () => {
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response(new Uint8Array([9, 8, 7]), {
          status: 200,
          headers: { "content-type": "application/pdf" },
        }),
      )
      .mockResolvedValueOnce(new Response("nope", { status: 404 }));

    const bucket = createS3Bucket("lgpd-exports", BASE_CONFIG);
    const ok = await bucket.download("org/report.pdf");
    expect(ok.error).toBeNull();
    expect(ok.data?.type).toBe("application/pdf");
    expect(new Uint8Array(await ok.data!.arrayBuffer())).toEqual(new Uint8Array([9, 8, 7]));

    const missing = await bucket.download("org/missing.pdf");
    expect(missing.data).toBeNull();
    expect(missing.error?.statusCode).toBe(404);
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("info faz HEAD e devolve contentType e size", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(null, {
        status: 200,
        headers: { "content-type": "image/jpeg", "content-length": "42" },
      }),
    );
    const bucket = createS3Bucket("fotos", BASE_CONFIG);
    const res = await bucket.info("p1/img.jpg");
    expect(res).toEqual({ data: { contentType: "image/jpeg", size: 42 }, error: null });
  });

  it("remove apaga múltiplos caminhos e aceita 404 como sucesso", async () => {
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(new Response(null, { status: 204 }))
      .mockResolvedValueOnce(new Response(null, { status: 404 }));
    const bucket = createS3Bucket("docs", { ...BASE_CONFIG, bucket: undefined });

    const res = await bucket.remove(["a/1.txt", "a/2.txt"]);
    expect(res).toEqual({ data: [{ name: "a/1.txt" }, { name: "a/2.txt" }], error: null });
    expect(fetchMock.mock.calls[0]?.[0]).toBe("https://s3.internal.example/docs/a/1.txt");
    expect(fetchMock.mock.calls[1]?.[0]).toBe("https://s3.internal.example/docs/a/2.txt");
  });

  it("list faz parse de XML ListObjectsV2 incluindo escape &amp; e paginação", async () => {
    const xml = `<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult>
  <CommonPrefixes><Prefix>avatars/u1/sub/</Prefix></CommonPrefixes>
  <Contents><Key>avatars/u1/foto&amp;1.png</Key></Contents>
  <Contents><Key>avatars/u1/foto2.png</Key></Contents>
</ListBucketResult>`;
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(xml, { status: 200 }));
    const bucket = createS3Bucket("avatars", BASE_CONFIG);

    const res = await bucket.list("u1", { offset: 0, limit: 2 });
    expect(res.error).toBeNull();
    expect(res.data?.map((i) => i.name)).toEqual(["sub", "foto&1.png"]);
  });

  it("list pagina com ContinuationToken e aceita prefixo de namespace XML", async () => {
    const page1 = `<?xml version="1.0" encoding="UTF-8"?>
<s3:ListBucketResult xmlns:s3="http://s3.amazonaws.com/doc/2006-03-01/">
  <s3:IsTruncated>true</s3:IsTruncated>
  <s3:NextContinuationToken>tok-2</s3:NextContinuationToken>
  <s3:CommonPrefixes><s3:Prefix>avatars/u1/dir/</s3:Prefix></s3:CommonPrefixes>
  <s3:Contents><s3:Key>avatars/u1/a.png</s3:Key><s3:Size>10</s3:Size></s3:Contents>
</s3:ListBucketResult>`;
    const page2 = `<?xml version="1.0" encoding="UTF-8"?>
<s3:ListBucketResult xmlns:s3="http://s3.amazonaws.com/doc/2006-03-01/">
  <s3:IsTruncated>false</s3:IsTruncated>
  <s3:Contents><s3:Key>avatars/u1/b.png</s3:Key><s3:Size>20</s3:Size></s3:Contents>
</s3:ListBucketResult>`;
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(new Response(page1, { status: 200 }))
      .mockResolvedValueOnce(new Response(page2, { status: 200 }));

    const bucket = createS3Bucket("avatars", BASE_CONFIG);
    const res = await bucket.list("u1", { offset: 1, limit: 2 });

    expect(res.error).toBeNull();
    expect(res.data?.map((i) => i.name)).toEqual(["a.png", "b.png"]);
    expect(res.data?.[1]?.metadata).toEqual({ size: 20 });
    expect(fetchMock).toHaveBeenCalledTimes(2);
    const secondUrl = new URL(String(fetchMock.mock.calls[1]?.[0]));
    expect(secondUrl.searchParams.get("continuation-token")).toBe("tok-2");
  });

  it("copy suporta destinationBucket diferente", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("", { status: 200 }));
    const bucket = createS3Bucket("materiais", BASE_CONFIG);

    const res = await bucket.copy("org/orig.pdf", "org/dest.pdf", {
      destinationBucket: "whatsapp-media",
    });

    expect(res).toEqual({ data: { path: "org/dest.pdf" }, error: null });
    const [url, init] = fetchMock.mock.calls[0]!;
    expect(url).toBe("https://s3.internal.example/crm-media/whatsapp-media/org/dest.pdf");
    const headers = new Headers(init?.headers);
    expect(headers.get("x-amz-copy-source")).toBe("/crm-media/materiais/org/orig.pdf");
  });

  it("createSignedUrl usa publicEndpoint, ordena query string por ASCII e adiciona response-content-disposition", async () => {
    const bucket = createS3Bucket("lgpd-exports", BASE_CONFIG);
    const res = await bucket.createSignedUrl("org/report.pdf", 300, { download: "relatorio.pdf" });
    expect(res.error).toBeNull();
    const parsed = new URL(res.data!.signedUrl);
    expect(parsed.origin).toBe("https://cdn.public.example");
    expect(parsed.pathname).toBe("/crm-media/lgpd-exports/org/report.pdf");
    expect(parsed.searchParams.get("X-Amz-Algorithm")).toBe("AWS4-HMAC-SHA256");
    expect(parsed.searchParams.get("X-Amz-Expires")).toBe("300");
    expect(parsed.searchParams.get("response-content-disposition")).toBe(
      'attachment; filename="relatorio.pdf"',
    );
    expect(parsed.searchParams.get("X-Amz-Signature")).toMatch(/^[a-f0-9]{64}$/);
    const keys = Array.from(parsed.searchParams.keys());
    expect(keys.indexOf("X-Amz-Algorithm")).toBeLessThan(keys.indexOf("response-content-disposition"));
    expect(keys).toEqual([
      "X-Amz-Algorithm",
      "X-Amz-Credential",
      "X-Amz-Date",
      "X-Amz-Expires",
      "X-Amz-Signature",
      "X-Amz-SignedHeaders",
      "response-content-disposition",
    ]);
  });

  it("createSignedUrls e getPublicUrl usam o endpoint público", async () => {
    const bucket = createS3Bucket("fotos", { ...BASE_CONFIG, forcePathStyle: false });
    const batch = await bucket.createSignedUrls(["a.png", "b.png"], 60);
    expect(batch.error).toBeNull();
    expect(batch.data).toHaveLength(2);
    expect(batch.data?.[0]?.signedUrl).toContain("https://crm-media.cdn.public.example/fotos/a.png");
    expect(bucket.getPublicUrl("a.png").data.publicUrl).toBe(
      "https://crm-media.cdn.public.example/fotos/a.png",
    );
  });
});
