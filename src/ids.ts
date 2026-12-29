// ===========================================================================
// chat-cf-v2: Cryptographic Hashing, Random IDs & Token Generation (src/ids.ts)
// WebCrypto PBKDF2 (100,000 iterations, 16-byte salt, timingSafeEqual)
// Base64URL encoding/decoding and Matrix ID builders
// ===========================================================================

const B64URL_ABC = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/**
 * Encodes a Uint8Array buffer into a URL-safe Base64 string without padding.
 */
export function u8b64(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const b1 = bytes[i + 1];
    const b2 = bytes[i + 2];
    out += B64URL_ABC[b0 >> 2];
    out += B64URL_ABC[((b0 & 3) << 4) | ((b1 ?? 0) >> 4)];
    if (b1 !== undefined) out += B64URL_ABC[((b1 & 15) << 2) | ((b2 ?? 0) >> 6)];
    if (b2 !== undefined) out += B64URL_ABC[b2 & 63];
  }
  return out;
}

/**
 * Decodes a URL-safe Base64 string into a Uint8Array byte buffer.
 */
export function b64u8(s: string): Uint8Array {
  const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/") + pad;
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

/**
 * Generates cryptographically secure random bytes formatted as Base64URL.
 */
export function randomBase64Url(bytes: number): string {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return u8b64(buf);
}

/**
 * Constant-time byte array comparison to prevent timing attacks.
 */
export function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export const PBKDF2_ITERATIONS = 100_000;

/**
 * Hashes a plaintext password using WebCrypto PBKDF2 (SHA-256, 100k iterations).
 * If no salt is provided, generates a new 16-byte random salt.
 */
export async function hashPassword(
  password: string,
  salt?: string
): Promise<{ hash: string; salt: string }> {
  const effectiveSalt = salt ?? newSalt();
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const saltBytes = b64u8(effectiveSalt);
  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      hash: "SHA-256",
      salt: saltBytes.buffer as ArrayBuffer,
      iterations: PBKDF2_ITERATIONS,
    },
    key,
    256
  );
  const hash = u8b64(new Uint8Array(bits));
  return { hash, salt: effectiveSalt };
}

/**
 * Verifies a plaintext password against expected PBKDF2 hash and salt using timing-safe comparison.
 * Includes defensive guard against swapped hash/salt parameter ordering.
 */
export async function verifyPassword(
  password: string,
  hash: string,
  salt: string
): Promise<boolean> {
  let expectedHash = hash;
  let expectedSalt = salt;
  // Guard: salt is 22 chars (16 bytes), hash is 43 chars (32 bytes)
  if (expectedSalt.length > expectedHash.length) {
    expectedHash = salt;
    expectedSalt = hash;
  }
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const saltBytes = b64u8(expectedSalt);
  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      hash: "SHA-256",
      salt: saltBytes.buffer as ArrayBuffer,
      iterations: PBKDF2_ITERATIONS,
    },
    key,
    256
  );
  const derivedBytes = new Uint8Array(bits);
  const expectedBytes = b64u8(expectedHash);
  return timingSafeEqual(derivedBytes, expectedBytes);
}

/**
 * Generates a 16-byte cryptographically secure random salt encoded as Base64URL.
 */
export function newSalt(): string {
  return randomBase64Url(16);
}

/**
 * Builds a standard Matrix user ID (@localpart:serverName).
 */
export function buildUser(
  username: string,
  serverNameOrEnv: string | { SERVER_NAME: string }
): string {
  const server = typeof serverNameOrEnv === "string" ? serverNameOrEnv : serverNameOrEnv.SERVER_NAME;
  return `@${username.toLowerCase().trim()}:${server}`;
}

/**
 * Builds a standard Matrix room ID (!random:serverName).
 */
export function buildRoomId(
  serverNameOrEnv: string | { SERVER_NAME: string }
): string {
  const server = typeof serverNameOrEnv === "string" ? serverNameOrEnv : serverNameOrEnv.SERVER_NAME;
  return `!${randomBase64Url(18)}:${server}`;
}

/**
 * Builds a Matrix event ID ($random:serverName or $random).
 */
export function buildEventId(
  serverNameOrEnv?: string | { SERVER_NAME: string }
): string {
  const id = randomBase64Url(24);
  if (!serverNameOrEnv) return `$${id}`;
  const server = typeof serverNameOrEnv === "string" ? serverNameOrEnv : serverNameOrEnv.SERVER_NAME;
  return `$${id}:${server}`;
}

/**
 * Builds a standard Matrix access token with "syt_" prefix (32 bytes random entropy).
 */
export function buildToken(prefix = "syt_"): string {
  return `${prefix}${randomBase64Url(32)}`;
}

/**
 * Builds a random media ID for R2 storage (18 bytes random entropy).
 */
export function buildMediaId(): string {
  return randomBase64Url(18);
}

/**
 * Builds a random device ID for client sessions (8 bytes random entropy).
 */
export function buildDeviceId(): string {
  return randomBase64Url(8);
}
