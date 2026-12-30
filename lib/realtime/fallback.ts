import type {
  RealtimeSubscriptionHandle,
  RealtimeSubscriptionOptions,
} from "./types";

export const DEFAULT_POLLING_INTERVAL_MS = 15_000;
export const MIN_POLLING_INTERVAL_MS = 2_000;
export const MAX_POLLING_INTERVAL_MS = 60_000;

function clampInterval(raw: number | undefined): number {
  const value = Math.trunc(raw ?? DEFAULT_POLLING_INTERVAL_MS);
  return Math.min(MAX_POLLING_INTERVAL_MS, Math.max(MIN_POLLING_INTERVAL_MS, value));
}

function isTabHidden(): boolean {
  return typeof document !== "undefined" && document.visibilityState === "hidden";
}

function parseSseData(raw: unknown): unknown {
  if (typeof raw !== "string") return raw;
  const trimmed = raw.trim();
  if (!trimmed) return { tipo: "reassinado", origem: "sse" };
  try {
    return JSON.parse(trimmed) as unknown;
  } catch {
    return raw;
  }
}

export function createPollingSubscription(
  opts: RealtimeSubscriptionOptions,
): RealtimeSubscriptionHandle {
  const baseInterval = clampInterval(opts.pollingIntervalMs);
  const pauseWhenHidden = opts.pausarOculta ?? true;
  let stopped = false;
  let timer: ReturnType<typeof setTimeout> | null = null;
  let failures = 0;

  const scheduleNext = () => {
    if (stopped) return;
    if (timer) clearTimeout(timer);
    const delay =
      failures > 0
        ? Math.min(MAX_POLLING_INTERVAL_MS, baseInterval * 2 ** Math.min(failures, 5))
        : baseInterval;
    timer = setTimeout(() => {
      timer = null;
      void runTick();
    }, delay);
  };

  const runTick = async () => {
    if (stopped) return;
    if ((pauseWhenHidden && isTabHidden()) || opts.shouldSuppress?.()) {
      scheduleNext();
      return;
    }
    try {
      await opts.onSync?.();
      if (stopped) return;
      failures = 0;
      opts.onChange({ tipo: "reassinado", origem: "polling" });
    } catch {
      failures += 1;
    } finally {
      scheduleNext();
    }
  };

  opts.onStatusChange?.("subscribed");
  scheduleNext();

  return {
    mode: "polling",
    unsubscribe() {
      if (stopped) return;
      stopped = true;
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      opts.onStatusChange?.("closed");
    },
    triggerNow() {
      if (stopped) return;
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      void runTick();
    },
  };
}

export function createSseSubscription(
  opts: RealtimeSubscriptionOptions & { sseUrl: string },
): RealtimeSubscriptionHandle {
  if (typeof EventSource === "undefined") {
    return createPollingSubscription(opts);
  }

  let stopped = false;
  let source: EventSource | null = null;
  let fallback: RealtimeSubscriptionHandle | null = null;

  const closeSource = () => {
    if (!source) return;
    source.onopen = null;
    source.onmessage = null;
    source.onerror = null;
    source.close();
    source = null;
  };

  opts.onStatusChange?.("connecting");
  source = new EventSource(opts.sseUrl, { withCredentials: true });

  source.onopen = () => {
    if (stopped) return;
    opts.onStatusChange?.("subscribed");
  };

  source.onmessage = (event: MessageEvent) => {
    if (stopped || opts.shouldSuppress?.()) return;
    const payload = parseSseData(event.data);
    opts.onChange(payload);
    void Promise.resolve(opts.onSync?.()).catch(() => undefined);
  };

  source.onerror = () => {
    if (stopped) return;
    closeSource();
    opts.onStatusChange?.("channel_error");
    if (!fallback) {
      fallback = createPollingSubscription(opts);
    }
  };

  return {
    mode: "sse",
    unsubscribe() {
      if (stopped) return;
      stopped = true;
      closeSource();
      if (fallback) {
        fallback.unsubscribe();
        fallback = null;
      } else {
        opts.onStatusChange?.("closed");
      }
    },
    triggerNow() {
      if (stopped) return;
      if (fallback) {
        fallback.triggerNow();
        return;
      }
      if (opts.shouldSuppress?.()) return;
      void Promise.resolve(opts.onSync?.()).catch(() => undefined);
      opts.onChange({ tipo: "reassinado", origem: "sse" });
    },
  };
}

export function createStandaloneRealtimeSubscription(
  opts: RealtimeSubscriptionOptions,
): RealtimeSubscriptionHandle {
  const sseUrl = (opts.sseUrl ?? "").trim();
  if (sseUrl && typeof EventSource !== "undefined") {
    return createSseSubscription({ ...opts, sseUrl });
  }
  return createPollingSubscription(opts);
}
