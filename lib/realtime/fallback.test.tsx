import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, renderHook } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const browserMock = vi.hoisted(() => ({
  createClient: vi.fn(),
  prepareRealtimeAuthentication: vi.fn(),
}));

vi.mock("@/lib/supabase/browser", () => browserMock);

import { useRealtimeChannel } from "@/hooks/realtime/useRealtimeChannel";
import { isSupabaseRealtimeConfigured, resolveRealtimeMode } from "./config";
import {
  DEFAULT_POLLING_INTERVAL_MS,
  createPollingSubscription,
  createSseSubscription,
} from "./fallback";

class FakeEventSource {
  static instances: FakeEventSource[] = [];
  url: string;
  options: EventSourceInit | undefined;
  onopen: ((ev: Event) => unknown) | null = null;
  onmessage: ((ev: MessageEvent) => unknown) | null = null;
  onerror: ((ev: Event) => unknown) | null = null;
  closed = false;

  constructor(url: string, options?: EventSourceInit) {
    this.url = url;
    this.options = options;
    FakeEventSource.instances.push(this);
  }

  close() {
    this.closed = true;
  }
}

beforeEach(() => {
  vi.clearAllMocks();
  FakeEventSource.instances = [];
  Object.defineProperty(document, "visibilityState", {
    configurable: true,
    get: () => "visible",
  });
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  delete window.__PUBLIC_ENV__;
});

describe("lib/realtime/config", () => {
  it("detecta modo supabase, sse ou polling conforme configuração", () => {
    expect(
      isSupabaseRealtimeConfigured({
        NEXT_PUBLIC_SUPABASE_URL: "",
        NEXT_PUBLIC_SUPABASE_ANON_KEY: "",
      }),
    ).toBe(false);

    expect(
      isSupabaseRealtimeConfigured({
        NEXT_PUBLIC_SUPABASE_URL: "https://placeholder.supabase.co",
        NEXT_PUBLIC_SUPABASE_ANON_KEY: "anon",
      }),
    ).toBe(false);

    expect(
      isSupabaseRealtimeConfigured({
        NEXT_PUBLIC_SUPABASE_URL: "https://build-placeholder.invalid",
        NEXT_PUBLIC_SUPABASE_ANON_KEY: "anon",
      }),
    ).toBe(false);

    expect(
      isSupabaseRealtimeConfigured({
        NEXT_PUBLIC_SUPABASE_URL: "https://proj.supabase.co",
        NEXT_PUBLIC_SUPABASE_ANON_KEY: "anon-real",
      }),
    ).toBe(true);

    expect(
      resolveRealtimeMode({
        envSource: {
          NEXT_PUBLIC_SUPABASE_URL: "",
          NEXT_PUBLIC_SUPABASE_ANON_KEY: "",
        },
      }),
    ).toBe("polling");

    vi.stubGlobal("EventSource", FakeEventSource);
    expect(
      resolveRealtimeMode({
        sseUrl: "/api/v1/events",
        envSource: {
          NEXT_PUBLIC_SUPABASE_URL: "",
          NEXT_PUBLIC_SUPABASE_ANON_KEY: "",
        },
      }),
    ).toBe("sse");
  });

  it("window.__PUBLIC_ENV__ vazio vence process.env embutido", () => {
    window.__PUBLIC_ENV__ = {
      NEXT_PUBLIC_SUPABASE_URL: "",
      NEXT_PUBLIC_SUPABASE_ANON_KEY: "",
    } as NonNullable<Window["__PUBLIC_ENV__"]>;
    expect(isSupabaseRealtimeConfigured()).toBe(false);
  });
});

describe("lib/realtime/fallback — polling", () => {
  it("emite subscribed, executa onSync + onChange periódico e para no unsubscribe", async () => {
    vi.useFakeTimers();
    const statuses: string[] = [];
    const events: unknown[] = [];
    const onSync = vi.fn(async () => undefined);

    const handle = createPollingSubscription({
      name: "inbox",
      pollingIntervalMs: 5_000,
      onSync,
      onChange: (p) => events.push(p),
      onStatusChange: (s) => statuses.push(s),
    });

    expect(handle.mode).toBe("polling");
    expect(statuses).toEqual(["subscribed"]);

    await vi.advanceTimersByTimeAsync(5_000);
    expect(onSync).toHaveBeenCalledTimes(1);
    expect(events).toEqual([{ tipo: "reassinado", origem: "polling" }]);

    handle.unsubscribe();
    expect(statuses).toEqual(["subscribed", "closed"]);

    await vi.advanceTimersByTimeAsync(15_000);
    expect(onSync).toHaveBeenCalledTimes(1);
  });

  it("respeita aba oculta e shouldSuppress", async () => {
    vi.useFakeTimers();
    let hidden = true;
    Object.defineProperty(document, "visibilityState", {
      configurable: true,
      get: () => (hidden ? "hidden" : "visible"),
    });
    let suppress = false;
    const onSync = vi.fn();

    const handle = createPollingSubscription({
      name: "board",
      pollingIntervalMs: 2_000,
      onSync,
      onChange: () => undefined,
      shouldSuppress: () => suppress,
    });

    await vi.advanceTimersByTimeAsync(4_000);
    expect(onSync).not.toHaveBeenCalled();

    hidden = false;
    suppress = true;
    await vi.advanceTimersByTimeAsync(2_000);
    expect(onSync).not.toHaveBeenCalled();

    suppress = false;
    await vi.advanceTimersByTimeAsync(2_000);
    expect(onSync).toHaveBeenCalledTimes(1);
    handle.unsubscribe();
  });

  it("aplica backoff exponencial em erro e reseta após sucesso", async () => {
    vi.useFakeTimers();
    const onSync = vi
      .fn()
      .mockRejectedValueOnce(new Error("falhou"))
      .mockResolvedValueOnce(undefined)
      .mockResolvedValueOnce(undefined);

    const handle = createPollingSubscription({
      name: "retry",
      pollingIntervalMs: 2_000,
      onSync,
      onChange: () => undefined,
    });

    await vi.advanceTimersByTimeAsync(2_000);
    expect(onSync).toHaveBeenCalledTimes(1);

    await vi.advanceTimersByTimeAsync(2_000);
    expect(onSync).toHaveBeenCalledTimes(1);

    await vi.advanceTimersByTimeAsync(2_000);
    expect(onSync).toHaveBeenCalledTimes(2);

    await vi.advanceTimersByTimeAsync(2_000);
    expect(onSync).toHaveBeenCalledTimes(3);
    handle.unsubscribe();
  });
});

describe("lib/realtime/fallback — SSE", () => {
  it("entrega mensagens, ignora quando suprimido e cai para polling em onerror", async () => {
    vi.useFakeTimers();
    vi.stubGlobal("EventSource", FakeEventSource);
    const statuses: string[] = [];
    const events: unknown[] = [];
    const onSync = vi.fn();
    let suppress = false;

    const handle = createSseSubscription({
      name: "sse-test",
      sseUrl: "/api/v1/stream",
      pollingIntervalMs: 2_000,
      onChange: (p) => events.push(p),
      onStatusChange: (s) => statuses.push(s),
      onSync,
      shouldSuppress: () => suppress,
    });

    const es = FakeEventSource.instances[0]!;
    expect(handle.mode).toBe("sse");
    expect(es.url).toBe("/api/v1/stream");
    expect(statuses).toEqual(["connecting"]);

    es.onopen?.(new Event("open"));
    expect(statuses).toEqual(["connecting", "subscribed"]);

    es.onmessage?.(new MessageEvent("message", { data: '{"id":"m1"}' }));
    expect(events).toEqual([{ id: "m1" }]);
    expect(onSync).toHaveBeenCalledTimes(1);

    suppress = true;
    es.onmessage?.(new MessageEvent("message", { data: '{"id":"m2"}' }));
    expect(events).toEqual([{ id: "m1" }]);

    suppress = false;
    es.onerror?.(new Event("error"));
    expect(es.closed).toBe(true);
    expect(statuses).toContain("channel_error");
    expect(statuses.at(-1)).toBe("subscribed");

    await vi.advanceTimersByTimeAsync(2_000);
    expect(events).toContainEqual({ tipo: "reassinado", origem: "polling" });

    handle.unsubscribe();
    expect(statuses.at(-1)).toBe("closed");
  });
});

describe("useRealtimeChannel em modo standalone", () => {
  it("usa polling controlado, invalida queries e nunca chama createClient", async () => {
    vi.useFakeTimers();
    window.__PUBLIC_ENV__ = {
      NEXT_PUBLIC_SUPABASE_URL: "",
      NEXT_PUBLIC_SUPABASE_ANON_KEY: "",
    } as NonNullable<Window["__PUBLIC_ENV__"]>;

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const invalidateSpy = vi.spyOn(qc, "invalidateQueries");
    const events: unknown[] = [];
    const wrapper = ({ children }: { children: ReactNode }) => (
      <QueryClientProvider client={qc}>{children}</QueryClientProvider>
    );

    const { result, unmount } = renderHook(
      () =>
        useRealtimeChannel({
          name: "inbox-standalone",
          postgresChanges: { event: "*", table: "conversations" },
          onChange: (p) => events.push(p),
          queryKeys: [["conversas"]],
        }),
      { wrapper },
    );

    await act(async () => {});
    expect(result.current.status).toBe("subscribed");
    expect(browserMock.createClient).not.toHaveBeenCalled();
    expect(browserMock.prepareRealtimeAuthentication).not.toHaveBeenCalled();

    await act(async () => {
      await vi.advanceTimersByTimeAsync(DEFAULT_POLLING_INTERVAL_MS);
    });

    expect(invalidateSpy).toHaveBeenCalledWith({ queryKey: ["conversas"] });
    expect(events).toContainEqual({ tipo: "reassinado", origem: "polling" });
    unmount();
  });
});
