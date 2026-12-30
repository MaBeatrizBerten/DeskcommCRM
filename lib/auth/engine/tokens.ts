import { createHash, randomBytes } from "node:crypto";

import { portaDaAplicacao, type Db } from "@/lib/db";
import type { VerificationTokenType } from "@/lib/auth/engine/types";

const DEFAULT_TTL_MINUTES: Record<VerificationTokenType, number> = {
  recovery: 60,
  signup: 1440,
  invite: 1440,
  email_change: 1440,
};

export interface ConsumedVerificationToken {
  id: string;
  user_id: string;
  email: string;
  token_type: VerificationTokenType;
}

export function hashVerificationToken(rawToken: string): string {
  return createHash("sha256").update(rawToken).digest("hex");
}

export async function createVerificationToken(params: {
  userId: string;
  email: string;
  type: VerificationTokenType;
  ttlMinutes?: number;
  db?: Db;
}): Promise<{ rawToken: string; tokenHash: string; expiresAt: string }> {
  const db = params.db ?? portaDaAplicacao();
  const rawToken = randomBytes(32).toString("base64url");
  const tokenHash = hashVerificationToken(rawToken);
  const ttlMinutes = params.ttlMinutes ?? DEFAULT_TTL_MINUTES[params.type];
  const expiresAtDate = new Date(Date.now() + ttlMinutes * 60_000);
  const expiresAt = expiresAtDate.toISOString();

  await db.query(
    `insert into auth.verification_tokens (user_id, email, token_type, token_hash, expires_at)
     values ($1, $2, $3, $4, $5)`,
    [params.userId, params.email.trim().toLowerCase(), params.type, tokenHash, expiresAt],
  );

  return { rawToken, tokenHash, expiresAt };
}

export async function consumeVerificationToken(
  rawToken: string,
  expectedType?: VerificationTokenType,
  db?: Db,
): Promise<ConsumedVerificationToken | null> {
  if (!rawToken || typeof rawToken !== "string") return null;
  const targetDb = db ?? portaDaAplicacao();
  const tokenHash = hashVerificationToken(rawToken);

  const row = expectedType
    ? await targetDb.queryOne<ConsumedVerificationToken>(
        `update auth.verification_tokens
            set consumed_at = now()
          where token_hash = $1
            and token_type = $2
            and consumed_at is null
            and expires_at > now()
          returning id, user_id, email, token_type`,
        [tokenHash, expectedType],
      )
    : await targetDb.queryOne<ConsumedVerificationToken>(
        `update auth.verification_tokens
            set consumed_at = now()
          where token_hash = $1
            and consumed_at is null
            and expires_at > now()
          returning id, user_id, email, token_type`,
        [tokenHash],
      );

  return row;
}
