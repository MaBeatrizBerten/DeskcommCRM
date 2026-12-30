export type RealtimeMode = "supabase" | "sse" | "polling";

export type RealtimeStatus =
  | "connecting"
  | "subscribed"
  | "channel_error"
  | "timed_out"
  | "closed";

export interface RealtimeEnvSource {
  NEXT_PUBLIC_SUPABASE_URL?: string;
  NEXT_PUBLIC_SUPABASE_ANON_KEY?: string;
}

export interface RealtimeSubscriptionOptions {
  name: string;
  pollingIntervalMs?: number;
  sseUrl?: string;
  pausarOculta?: boolean;
  onChange: (payload: unknown) => void;
  onStatusChange?: (status: RealtimeStatus) => void;
  onSync?: () => void | Promise<void>;
  shouldSuppress?: () => boolean;
}

export interface RealtimeSubscriptionHandle {
  mode: Exclude<RealtimeMode, "supabase">;
  unsubscribe: () => void;
  triggerNow: () => void;
}
