import { getSessionFromServerCookies } from "@/lib/auth/engine/service";
import { createClient } from "@/lib/supabase/server";
import { readSupportContext } from "@/lib/impersonate/support";
import { ok, fail } from "@/lib/api/wrappers";
export async function GET() {
  const ctx = await getSessionFromServerCookies();
  if (!ctx?.user) return fail("unauthenticated", "Entre novamente.", 401);
  const db = await createClient();
  const support = await readSupportContext(db);
  return ok({ signature: support ? `${support.id}:${support.access_mode}:${support.status}` : "normal" });
}
