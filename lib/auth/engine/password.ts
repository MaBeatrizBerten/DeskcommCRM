import { randomBytes, scrypt, timingSafeEqual } from "node:crypto";

const SCRYPT_N = 16384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const KEY_LEN = 64;
const SALT_BYTES = 16;
const SCHEME = "scrypt";

const MIN_SCRYPT_N = 1024;
const MAX_SCRYPT_N = 65536;
const MIN_SCRYPT_R = 1;
const MAX_SCRYPT_R = 16;
const MIN_SCRYPT_P = 1;
const MAX_SCRYPT_P = 4;
const MAX_SCRYPT_MEM = 32 * 1024 * 1024;
const SCRYPT_MAXMEM_OPTION = 64 * 1024 * 1024;
const MIN_SALT_BYTES = 8;
const MAX_SALT_BYTES = 64;
const MIN_KEY_LEN = 16;
const MAX_KEY_LEN = 128;
const DIGITS_ONLY = /^\d+$/;
const DUMMY_SALT = Buffer.alloc(SALT_BYTES, 0);

function deriveKey(
  password: string,
  salt: Buffer,
  n: number,
  r: number,
  p: number,
  keyLen: number,
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    scrypt(
      password,
      salt,
      keyLen,
      { N: n, r, p, maxmem: SCRYPT_MAXMEM_OPTION },
      (err, derivedKey) => {
        if (err) reject(err);
        else resolve(derivedKey);
      },
    );
  });
}

async function runDummyWork(password: string): Promise<void> {
  try {
    await deriveKey(password, DUMMY_SALT, SCRYPT_N, SCRYPT_R, SCRYPT_P, KEY_LEN);
  } catch {
    // Silencioso: apenas iguala tempo de falha.
  }
}

function isPowerOfTwo(value: number): boolean {
  return value > 0 && (value & (value - 1)) === 0;
}

export async function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(SALT_BYTES);
  const derived = await deriveKey(password, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P, KEY_LEN);
  return `${SCHEME}$${SCRYPT_N}$${SCRYPT_R}$${SCRYPT_P}$${salt.toString("hex")}$${derived.toString("hex")}`;
}

export async function verifyPassword(
  password: string,
  storedHash: string | null | undefined,
): Promise<boolean> {
  if (!storedHash || typeof storedHash !== "string") {
    await runDummyWork(password);
    return false;
  }

  const parts = storedHash.split("$");
  if (parts.length !== 6 || parts[0] !== SCHEME) {
    await runDummyWork(password);
    return false;
  }

  const nRaw = parts[1] ?? "";
  const rRaw = parts[2] ?? "";
  const pRaw = parts[3] ?? "";
  const saltHex = parts[4] ?? "";
  const hashHex = parts[5] ?? "";

  if (!DIGITS_ONLY.test(nRaw) || !DIGITS_ONLY.test(rRaw) || !DIGITS_ONLY.test(pRaw)) {
    await runDummyWork(password);
    return false;
  }

  const n = Number.parseInt(nRaw, 10);
  const r = Number.parseInt(rRaw, 10);
  const p = Number.parseInt(pRaw, 10);

  if (
    !Number.isInteger(n) ||
    n < MIN_SCRYPT_N ||
    n > MAX_SCRYPT_N ||
    !isPowerOfTwo(n) ||
    !Number.isInteger(r) ||
    r < MIN_SCRYPT_R ||
    r > MAX_SCRYPT_R ||
    !Number.isInteger(p) ||
    p < MIN_SCRYPT_P ||
    p > MAX_SCRYPT_P ||
    128 * n * r > MAX_SCRYPT_MEM
  ) {
    await runDummyWork(password);
    return false;
  }

  if (
    !/^[0-9a-f]+$/i.test(saltHex) ||
    saltHex.length % 2 !== 0 ||
    !/^[0-9a-f]+$/i.test(hashHex) ||
    hashHex.length % 2 !== 0
  ) {
    await runDummyWork(password);
    return false;
  }

  const salt = Buffer.from(saltHex, "hex");
  const expected = Buffer.from(hashHex, "hex");
  if (
    salt.length < MIN_SALT_BYTES ||
    salt.length > MAX_SALT_BYTES ||
    expected.length < MIN_KEY_LEN ||
    expected.length > MAX_KEY_LEN
  ) {
    await runDummyWork(password);
    return false;
  }

  try {
    const derived = await deriveKey(password, salt, n, r, p, expected.length);
    if (derived.length !== expected.length) return false;
    return timingSafeEqual(derived, expected);
  } catch {
    await runDummyWork(password);
    return false;
  }
}

export async function verifyDummyPassword(password: string): Promise<void> {
  await runDummyWork(password);
}
