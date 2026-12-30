import type { RealtimeEnvSource, RealtimeMode } from "./types";

const PLACEHOLDER_SUPABASE_URLS = new Set([
  "https://placeholder.supabase.co",
  "https://build-placeholder.invalid",
]);

function trimOrEmpty(value: string | undefined): string {
  return (value ?? "").trim();
}

export function readBrowserRealtimeEnv(source?: RealtimeEnvSource): RealtimeEnvSource {
  if (source) return source;
  const runtime =
    typeof window !== "undefined" ? window.__PUBLIC_ENV__ : undefined;
  return {
    NEXT_PUBLIC_SUPABASE_URL:
      runtime?.NEXT_PUBLIC_SUPABASE_URL ?? process.env.NEXT_PUBLIC_SUPABASE_URL,
    NEXT_PUBLIC_SUPABASE_ANON_KEY:
      runtime?.NEXT_PUBLIC_SUPABASE_ANON_KEY ?? process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY,
  };
}

export function isSupabaseRealtimeConfigured(source?: RealtimeEnvSource): boolean {
  const env = readBrowserRealtimeEnv(source);
  const url = trimOrEmpty(env.NEXT_PUBLIC_SUPABASE_URL);
  const anonKey = trimOrEmpty(env.NEXT_PUBLIC_SUPABASE_ANON_KEY);
  if (!url || !anonKey) return false;
  if (PLACEHOLDER_SUPABASE_URLS.has(url)) return false;
  return true;
}

export function resolveRealtimeMode(opts?: {
  sseUrl?: string;
  envSource?: RealtimeEnvSource;
}): RealtimeMode {
  if (isSupabaseRealtimeConfigured(opts?.envSource)) return "supabase";
  if (trimOrEmpty(opts?.sseUrl) && typeof EventSource !== "undefined") return "sse";
  return "polling";
}
