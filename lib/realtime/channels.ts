/**
 * Canonical realtime channel factory helpers.
 * Centralizes channel-name strings so every consumer stays in sync.
 */

import { isSupabaseRealtimeConfigured } from "@/lib/realtime/config";
import { createClient } from "@/lib/supabase/browser";

/**
 * Platform-wide alerts broadcast channel.
 * Subscribed by useAlertsRealtime to receive cross-tenant alert broadcasts.
 * Returns null in standalone mode (when Supabase Realtime is not configured).
 */
export function alertsPlatform() {
  if (!isSupabaseRealtimeConfigured()) return null;
  try {
    return createClient().channel("alerts-platform");
  } catch {
    return null;
  }
}
