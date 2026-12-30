import { NextResponse, type NextRequest } from "next/server";

import { env } from "@/lib/env";

/**
 * Callback OAuth do Google fica fora da v1 do módulo de autenticação próprio.
 */
export async function GET(_request: NextRequest) {
  return NextResponse.redirect(new URL("/login?error=entrada_com_google", env.NEXT_PUBLIC_APP_URL));
}
