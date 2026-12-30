import type { NextResponse } from "next/server";

import { cookieSecure } from "@/lib/supabase/cookie-secure";
import type { AuthTokenPair } from "@/lib/auth/engine/types";

export const ACCESS_COOKIE_NAME = "dsk_access_token";
export const REFRESH_COOKIE_NAME = "dsk_refresh_token";

export const ACCESS_TOKEN_TTL_SEC = 3600;
export const REFRESH_TOKEN_TTL_SEC = 30 * 24 * 3600;

interface CookieWriter {
  set(name: string, value: string, options: CookieWriteOptions): void;
  delete(name: string): void;
}

interface CookieWriteOptions {
  httpOnly: boolean;
  sameSite: "strict";
  secure: boolean;
  path: string;
  maxAge: number;
}

function baseCookieOptions(maxAge: number): CookieWriteOptions {
  return {
    httpOnly: true,
    sameSite: "strict",
    secure: cookieSecure(),
    path: "/",
    maxAge,
  };
}

export function readAuthTokensFromCookies(
  cookieList: ReadonlyArray<{ name: string; value: string }>,
): { accessToken: string | null; refreshToken: string | null } {
  let accessToken: string | null = null;
  let refreshToken: string | null = null;

  for (const c of cookieList) {
    if (c.name === ACCESS_COOKIE_NAME && c.value) {
      accessToken = c.value;
    } else if (c.name === REFRESH_COOKIE_NAME && c.value) {
      refreshToken = c.value;
    }
  }

  return { accessToken, refreshToken };
}

export function setAuthCookiesOnStore(store: CookieWriter, tokens: AuthTokenPair): void {
  try {
    store.set(ACCESS_COOKIE_NAME, tokens.access_token, baseCookieOptions(ACCESS_TOKEN_TTL_SEC));
    store.set(REFRESH_COOKIE_NAME, tokens.refresh_token, baseCookieOptions(REFRESH_TOKEN_TTL_SEC));
  } catch {
    // Em Server Components `cookies().set()` pode lançar; refresh ocorre no proxy/route handler.
  }
}

export function clearAuthCookiesOnStore(store: CookieWriter): void {
  try {
    store.delete(ACCESS_COOKIE_NAME);
    store.delete(REFRESH_COOKIE_NAME);
  } catch {
    // Ignora em Server Components onde escrita de cookie não é permitida.
  }
}

export function setAuthCookiesOnResponse(response: NextResponse, tokens: AuthTokenPair): NextResponse {
  response.cookies.set(ACCESS_COOKIE_NAME, tokens.access_token, baseCookieOptions(ACCESS_TOKEN_TTL_SEC));
  response.cookies.set(REFRESH_COOKIE_NAME, tokens.refresh_token, baseCookieOptions(REFRESH_TOKEN_TTL_SEC));
  return response;
}

export function clearAuthCookiesOnResponse(response: NextResponse): NextResponse {
  response.cookies.delete(ACCESS_COOKIE_NAME);
  response.cookies.delete(REFRESH_COOKIE_NAME);
  return response;
}
