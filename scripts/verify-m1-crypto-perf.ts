/**
 * Empirical Verification Script for Milestone 1 Crypto & Performance
 * Challenger: challenger_m1_2
 *
 * Verifies:
 * 1. WebCrypto PBKDF2 password hashing & timing-safe verification in src/ids.ts
 * 2. Random ID generator entropy, collision resistance, and Matrix format prefixes (1000 samples)
 * 3. Latency of discovery endpoints (.well-known, versions, capabilities) under <20ms
 */

import { spawn, type ChildProcess } from "node:child_process";
import process from "node:process";
import {
  hashPassword,
  verifyPassword,
  timingSafeEqual,
  newSalt,
  buildUser,
  buildRoomId,
  buildEventId,
  buildToken,
  buildMediaId,
  buildDeviceId,
  PBKDF2_ITERATIONS,
  b64u8,
  u8b64,
  randomBase64Url,
} from "../src/ids.ts";

const TEST_URL = process.env.TEST_URL || "http://127.0.0.1:8788";
let serverProcess: ChildProcess | null = null;
let spawnedServer = false;

interface TestResult {
  suite: string;
  name: string;
  passed: boolean;
  error?: string;
  data?: any;
}

const results: TestResult[] = [];

function assert(suite: string, name: string, condition: boolean, details?: any) {
  if (condition) {
    results.push({ suite, name, passed: true, data: details });
    console.log(`  ✅ [PASS] ${suite} - ${name}`);
  } else {
    const errMsg = details ? JSON.stringify(details) : "Assertion failed";
    results.push({ suite, name, passed: false, error: errMsg, data: details });
    console.error(`  ❌ [FAIL] ${suite} - ${name}: ${errMsg}`);
  }
}

// ---------------------------------------------------------------------------
// 1. PBKDF2 Password Hashing & Salt Distinctness
// ---------------------------------------------------------------------------
async function testPbkdf2() {
  console.log("\n=== 1. PBKDF2 Password Hashing & Salt Verification ===");

  assert("Crypto", "PBKDF2_ITERATIONS is 100,000", PBKDF2_ITERATIONS === 100_000, {
    iterations: PBKDF2_ITERATIONS,
  });

  const pwd1 = "SuperSecretPassword123!";
  const hashObj1 = await hashPassword(pwd1);
  const hashObj2 = await hashPassword(pwd1);
  const hashObj3 = await hashPassword(pwd1);

  assert(
    "Crypto",
    "Different calls for same password produce distinct salts",
    hashObj1.salt !== hashObj2.salt && hashObj2.salt !== hashObj3.salt && hashObj1.salt !== hashObj3.salt,
    { salt1: hashObj1.salt, salt2: hashObj2.salt, salt3: hashObj3.salt }
  );

  assert(
    "Crypto",
    "Different salts produce distinct PBKDF2 hashes for identical password",
    hashObj1.hash !== hashObj2.hash && hashObj2.hash !== hashObj3.hash && hashObj1.hash !== hashObj3.hash,
    { hash1: hashObj1.hash, hash2: hashObj2.hash, hash3: hashObj3.hash }
  );

  // Determinism check: with identical salt, PBKDF2 produces identical hash
  const fixedSalt = newSalt();
  const detHash1 = await hashPassword(pwd1, fixedSalt);
  const detHash2 = await hashPassword(pwd1, fixedSalt);
  assert(
    "Crypto",
    "Same password with identical salt produces identical hash (deterministic)",
    detHash1.hash === detHash2.hash && detHash1.salt === detHash2.salt,
    { hash: detHash1.hash }
  );

  // Different passwords with identical salt produce different hashes
  const detHashDifferentPwd = await hashPassword("AnotherPassword456!", fixedSalt);
  assert(
    "Crypto",
    "Different passwords with identical salt produce distinct hashes",
    detHash1.hash !== detHashDifferentPwd.hash,
    { hash1: detHash1.hash, hash2: detHashDifferentPwd.hash }
  );

  // Empty password edge case
  const emptyHashObj1 = await hashPassword("");
  const emptyHashObj2 = await hashPassword("");
  assert(
    "Crypto",
    "Empty password produces distinct hashes with distinct salts",
    emptyHashObj1.hash !== emptyHashObj2.hash && emptyHashObj1.salt !== emptyHashObj2.salt
  );

  // Unicode / Emoji edge case
  const unicodePwd = "🔑🔐SecretPässw0rd!✨🌟";
  const unicodeHash = await hashPassword(unicodePwd);
  const unicodeVerify = await verifyPassword(unicodePwd, unicodeHash.hash, unicodeHash.salt);
  assert("Crypto", "Unicode / Emoji password hashes and verifies correctly", unicodeVerify);

  // Long password edge case (4096 chars)
  const longPwd = "A".repeat(4096);
  const longHash = await hashPassword(longPwd);
  const longVerify = await verifyPassword(longPwd, longHash.hash, longHash.salt);
  assert("Crypto", "Long password (4096 chars) hashes and verifies correctly", longVerify);

  // Hash format assertions
  assert("Crypto", "Salt length is exactly 22 chars (16 bytes Base64URL)", hashObj1.salt.length === 22);
  assert("Crypto", "Hash length is exactly 43 chars (32 bytes Base64URL)", hashObj1.hash.length === 43);
  assert("Crypto", "Hash contains no padding '=' characters", !hashObj1.hash.includes("="));
}

// ---------------------------------------------------------------------------
// 2. Timing-Safe Equal & Password Verification
// ---------------------------------------------------------------------------
async function testTimingSafeAndVerification() {
  console.log("\n=== 2. Timing-Safe Equality & Password Verification ===");

  // timingSafeEqual low-level tests
  const bufA = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
  const bufB = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
  const bufDiffFirst = new Uint8Array([9, 2, 3, 4, 5, 6, 7, 8]);
  const bufDiffLast = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 9]);
  const bufDiffLen = new Uint8Array([1, 2, 3, 4, 5, 6, 7]);
  const bufBitFlip = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8 ^ 0x01]);

  assert("Crypto", "timingSafeEqual returns true for identical byte buffers", timingSafeEqual(bufA, bufB));
  assert("Crypto", "timingSafeEqual returns false for different length buffers", !timingSafeEqual(bufA, bufDiffLen));
  assert("Crypto", "timingSafeEqual returns false when first byte differs", !timingSafeEqual(bufA, bufDiffFirst));
  assert("Crypto", "timingSafeEqual returns false when last byte differs", !timingSafeEqual(bufA, bufDiffLast));
  assert("Crypto", "timingSafeEqual returns false when single bit is flipped", !timingSafeEqual(bufA, bufBitFlip));

  // Empirical timing check on timingSafeEqual:
  // Compare duration of 100,000 runs differing at byte 0 vs differing at byte 31
  const size = 32;
  const target = new Uint8Array(size).fill(0x55);
  const diffStart = new Uint8Array(size).fill(0x55);
  diffStart[0] ^= 0xff;
  const diffEnd = new Uint8Array(size).fill(0x55);
  diffEnd[size - 1] ^= 0xff;

  const N = 100_000;
  const t0Start = performance.now();
  for (let i = 0; i < N; i++) {
    timingSafeEqual(target, diffStart);
  }
  const durStart = performance.now() - t0Start;

  const t0End = performance.now();
  for (let i = 0; i < N; i++) {
    timingSafeEqual(target, diffEnd);
  }
  const durEnd = performance.now() - t0End;

  // The ratio of durStart / durEnd should be very close to 1.0 (constant-time across byte positions)
  const ratio = durStart / durEnd;
  console.log(`  [TimingSafe] 100k iters: diffStart=${durStart.toFixed(2)}ms, diffEnd=${durEnd.toFixed(2)}ms, ratio=${ratio.toFixed(3)}`);
  assert(
    "Crypto",
    "timingSafeEqual shows no early-exit branch timing discrepancy",
    ratio > 0.7 && ratio < 1.4,
    { durStart, durEnd, ratio }
  );

  // verifyPassword functional tests
  const password = "MatrixSuperSecretPassword!2026";
  const { hash, salt } = await hashPassword(password);

  assert("Crypto", "verifyPassword succeeds for correct password", await verifyPassword(password, hash, salt));
  assert("Crypto", "verifyPassword rejects wrong password", !(await verifyPassword("WrongPassword123!", hash, salt)));
  assert("Crypto", "verifyPassword rejects off-by-one character", !(await verifyPassword(password + "x", hash, salt)));
  assert("Crypto", "verifyPassword rejects case mismatch", !(await verifyPassword(password.toLowerCase(), hash, salt)));
  assert("Crypto", "verifyPassword rejects truncated password", !(await verifyPassword(password.slice(0, -1), hash, salt)));
  assert("Crypto", "verifyPassword rejects empty password against valid hash", !(await verifyPassword("", hash, salt)));

  // Tampered hash & salt
  const tamperedHash = hash.slice(0, -1) + (hash.endsWith("A") ? "B" : "A");
  assert("Crypto", "verifyPassword rejects tampered hash", !(await verifyPassword(password, tamperedHash, salt)));

  const tamperedSalt = salt.slice(0, -1) + (salt.endsWith("A") ? "B" : "A");
  assert("Crypto", "verifyPassword rejects tampered salt", !(await verifyPassword(password, hash, tamperedSalt)));

  // Parameter inversion guard test: verifyPassword(pwd, salt, hash)
  const swappedOk = await verifyPassword(password, salt, hash);
  assert("Crypto", "verifyPassword defensively tolerates swapped (hash, salt) argument ordering", swappedOk);
}

// ---------------------------------------------------------------------------
// 3. Random Generator Entropy & Matrix Format Prefixes (1000 samples each)
// ---------------------------------------------------------------------------
function calculateShannonEntropy(data: Uint8Array): number {
  const freqs = new Map<number, number>();
  for (let i = 0; i < data.length; i++) {
    const byte = data[i];
    freqs.set(byte, (freqs.get(byte) || 0) + 1);
  }
  let entropy = 0;
  const total = data.length;
  for (const count of freqs.values()) {
    const p = count / total;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

async function testRandomGeneratorsAndEntropy() {
  console.log("\n=== 3. Random Generator Entropy & Matrix Prefix Verification (1,000 samples) ===");

  const SERVER = "chat-cf.org";
  const SAMPLES = 1000;

  // 3.1 Room IDs (!random:serverName)
  const roomIds = new Set<string>();
  let validRoomPrefixes = 0;
  let validRoomSuffixes = 0;
  let validRoomFormat = 0;
  const roomRegex = /^![A-Za-z0-9_-]{24}:chat-cf\.org$/;

  for (let i = 0; i < SAMPLES; i++) {
    const id = buildRoomId(SERVER);
    roomIds.add(id);
    if (id.startsWith("!")) validRoomPrefixes++;
    if (id.endsWith(`:${SERVER}`)) validRoomSuffixes++;
    if (roomRegex.test(id)) validRoomFormat++;
  }

  assert("Entropy", `1000 Room IDs have 0 collisions (size=${roomIds.size})`, roomIds.size === SAMPLES);
  assert("Entropy", `All 1000 Room IDs start with '!' prefix`, validRoomPrefixes === SAMPLES);
  assert("Entropy", `All 1000 Room IDs end with ':${SERVER}'`, validRoomSuffixes === SAMPLES);
  assert("Entropy", `All 1000 Room IDs match !Base64URL(18):${SERVER}`, validRoomFormat === SAMPLES);

  // 3.2 Event IDs ($random:serverName or $random)
  const eventIdsWithServer = new Set<string>();
  let validEventPrefixes = 0;
  let validEventSuffixes = 0;
  let validEventFormat = 0;
  const eventRegex = /^\$[A-Za-z0-9_-]{32}:chat-cf\.org$/;

  for (let i = 0; i < SAMPLES; i++) {
    const id = buildEventId(SERVER);
    eventIdsWithServer.add(id);
    if (id.startsWith("$")) validEventPrefixes++;
    if (id.endsWith(`:${SERVER}`)) validEventSuffixes++;
    if (eventRegex.test(id)) validEventFormat++;
  }

  assert("Entropy", `1000 Event IDs (with server) have 0 collisions`, eventIdsWithServer.size === SAMPLES);
  assert("Entropy", `All 1000 Event IDs start with '$' prefix`, validEventPrefixes === SAMPLES);
  assert("Entropy", `All 1000 Event IDs end with ':${SERVER}'`, validEventSuffixes === SAMPLES);
  assert("Entropy", `All 1000 Event IDs match $Base64URL(24):${SERVER}`, validEventFormat === SAMPLES);

  // Event IDs without server
  const eventIdsBare = new Set<string>();
  const bareRegex = /^\$[A-Za-z0-9_-]{32}$/;
  let validBareFormat = 0;
  for (let i = 0; i < SAMPLES; i++) {
    const id = buildEventId();
    eventIdsBare.add(id);
    if (bareRegex.test(id)) validBareFormat++;
  }
  assert("Entropy", `1000 Bare Event IDs have 0 collisions and start with '$'`, eventIdsBare.size === SAMPLES && validBareFormat === SAMPLES);

  // 3.3 Access Tokens (syt_...)
  const tokens = new Set<string>();
  let validTokenPrefixes = 0;
  let validTokenFormat = 0;
  const tokenRegex = /^syt_[A-Za-z0-9_-]{43}$/;

  const rawTokenBytesList: Uint8Array[] = [];

  for (let i = 0; i < SAMPLES; i++) {
    const tok = buildToken();
    tokens.add(tok);
    if (tok.startsWith("syt_")) validTokenPrefixes++;
    if (tokenRegex.test(tok)) validTokenFormat++;
    const rawBytes = b64u8(tok.slice(4));
    rawTokenBytesList.push(rawBytes);
  }

  assert("Entropy", `1000 Access Tokens have 0 collisions`, tokens.size === SAMPLES);
  assert("Entropy", `All 1000 Access Tokens have 'syt_' prefix`, validTokenPrefixes === SAMPLES);
  assert("Entropy", `All 1000 Access Tokens match syt_Base64URL(32) (length=47)`, validTokenFormat === SAMPLES);

  // 3.4 User IDs (@username:serverName)
  const sampleUsers = [
    { username: "alice", server: SERVER, expected: `@alice:${SERVER}` },
    { username: "Bob_123", server: SERVER, expected: `@bob_123:${SERVER}` },
    { username: "  carol  ", server: SERVER, expected: `@carol:${SERVER}` },
  ];
  for (const u of sampleUsers) {
    const id = buildUser(u.username, u.server);
    assert("Entropy", `buildUser formats '${u.username}' as '${u.expected}' with '@' prefix`, id === u.expected);
  }

  // 3.5 Media IDs & Device IDs
  const mediaIds = new Set<string>();
  const deviceIds = new Set<string>();
  for (let i = 0; i < SAMPLES; i++) {
    mediaIds.add(buildMediaId());
    deviceIds.add(buildDeviceId());
  }
  assert("Entropy", `1000 Media IDs have 0 collisions (len=24)`, mediaIds.size === SAMPLES);
  assert("Entropy", `1000 Device IDs have 0 collisions (len=11)`, deviceIds.size === SAMPLES);

  // 3.6 Shannon Entropy on generated random token bytes
  const totalBytes = SAMPLES * 32; // 32,000 bytes
  const combinedBuffer = new Uint8Array(totalBytes);
  for (let i = 0; i < SAMPLES; i++) {
    combinedBuffer.set(rawTokenBytesList[i], i * 32);
  }
  const entropy = calculateShannonEntropy(combinedBuffer);
  console.log(`  [Entropy] Calculated Shannon Entropy across ${totalBytes} bytes: ${entropy.toFixed(5)} bits/byte (Max: 8.000)`);
  assert(
    "Entropy",
    "Generated bytes exhibit high Shannon entropy (> 7.95 bits/byte)",
    entropy > 7.95,
    { entropy, theoreticalMax: 8.0 }
  );
}

// ---------------------------------------------------------------------------
// 4. Latency Benchmark of Discovery Endpoints (<20ms)
// ---------------------------------------------------------------------------
async function isServerHealthy(): Promise<boolean> {
  try {
    const res = await fetch(`${TEST_URL}/_matrix/client/versions`, {
      signal: AbortSignal.timeout(1000),
    });
    return res.status === 200;
  } catch {
    return false;
  }
}

async function ensureServerRunning(): Promise<void> {
  if (await isServerHealthy()) {
    console.log(`[Lifecycle] Server is already active at ${TEST_URL}`);
    return;
  }

  console.log(`[Lifecycle] Spawning local wrangler dev server on ${TEST_URL}...`);
  serverProcess = spawn("npx", ["wrangler", "dev", "--port", "8788", "--ip", "127.0.0.1"], {
    stdio: "pipe",
    shell: true,
  });
  spawnedServer = true;

  const deadline = Date.now() + 30000;
  while (Date.now() < deadline) {
    if (await isServerHealthy()) {
      console.log(`[Lifecycle] Local server is healthy and ready!`);
      return;
    }
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error("Server failed to become healthy within 30s");
}

function stopServerIfSpawned(): void {
  if (spawnedServer && serverProcess) {
    console.log("[Lifecycle] Stopping spawned wrangler dev process...");
    serverProcess.kill("SIGTERM");
  }
}

interface LatencyStats {
  endpoint: string;
  samples: number;
  min: number;
  max: number;
  mean: number;
  p50: number;
  p90: number;
  p95: number;
  p99: number;
  passedThreshold: boolean;
}

async function measureEndpointLatency(path: string, iterations: number = 100): Promise<LatencyStats> {
  const durations: number[] = [];
  const url = `${TEST_URL}${path}`;

  // Warm-up 10 requests to establish connection / JIT compile
  for (let i = 0; i < 10; i++) {
    await fetch(url);
  }

  for (let i = 0; i < iterations; i++) {
    const t0 = performance.now();
    const res = await fetch(url);
    const duration = performance.now() - t0;
    if (res.status !== 200) {
      throw new Error(`Endpoint ${path} returned status ${res.status}`);
    }
    // ensure body is fully consumed
    await res.text();
    durations.push(duration);
  }

  durations.sort((a, b) => a - b);
  const min = durations[0];
  const max = durations[durations.length - 1];
  const mean = durations.reduce((acc, d) => acc + d, 0) / durations.length;
  const p50 = durations[Math.floor(durations.length * 0.5)];
  const p90 = durations[Math.floor(durations.length * 0.9)];
  const p95 = durations[Math.floor(durations.length * 0.95)];
  const p99 = durations[Math.floor(durations.length * 0.99)];

  // Requirement: assert discovery endpoints respond in <20ms
  // We check mean < 20ms and p95 < 20ms
  const passedThreshold = p95 < 20.0 && mean < 20.0;

  return {
    endpoint: path,
    samples: iterations,
    min,
    max,
    mean,
    p50,
    p90,
    p95,
    p99,
    passedThreshold,
  };
}

async function testDiscoveryLatency() {
  console.log("\n=== 4. Latency Benchmark of Discovery Endpoints (<20ms) ===");

  await ensureServerRunning();

  const endpoints = [
    "/.well-known/matrix/client",
    "/.well-known/matrix/server",
    "/_matrix/client/versions",
    "/_matrix/client/v3/capabilities",
  ];

  const statsList: LatencyStats[] = [];

  for (const ep of endpoints) {
    console.log(`\nBenchmarking ${ep} (100 requests)...`);
    const stats = await measureEndpointLatency(ep, 100);
    statsList.push(stats);

    console.log(`  Samples: ${stats.samples}`);
    console.log(`  Min:     ${stats.min.toFixed(2)}ms`);
    console.log(`  Mean:    ${stats.mean.toFixed(2)}ms`);
    console.log(`  p50:     ${stats.p50.toFixed(2)}ms`);
    console.log(`  p90:     ${stats.p90.toFixed(2)}ms`);
    console.log(`  p95:     ${stats.p95.toFixed(2)}ms`);
    console.log(`  p99:     ${stats.p99.toFixed(2)}ms`);
    console.log(`  Max:     ${stats.max.toFixed(2)}ms`);

    assert(
      "Performance",
      `Endpoint ${ep} responds in <20ms (mean=${stats.mean.toFixed(2)}ms, p95=${stats.p95.toFixed(2)}ms)`,
      stats.passedThreshold,
      stats
    );
  }

  // Also verify HTTP response headers and CORS
  for (const ep of endpoints) {
    const res = await fetch(`${TEST_URL}${ep}`);
    const cors = res.headers.get("access-control-allow-origin");
    const ctype = res.headers.get("content-type");
    assert("CORS", `Endpoint ${ep} includes Access-Control-Allow-Origin: *`, cors === "*");
    assert("Headers", `Endpoint ${ep} returns application/json`, (ctype || "").includes("application/json"));
  }
}

// ---------------------------------------------------------------------------
// Main Runner
// ---------------------------------------------------------------------------
async function main() {
  console.log("================================================================================");
  console.log(" chat-cf-v2 Milestone 1 Empirical Verification Suite (challenger_m1_2)");
  console.log("================================================================================");

  let errorOccurred = false;
  try {
    await testPbkdf2();
    await testTimingSafeAndVerification();
    await testRandomGeneratorsAndEntropy();
    await testDiscoveryLatency();
  } catch (err: any) {
    errorOccurred = true;
    console.error("FATAL ERROR during test execution:", err);
  } finally {
    stopServerIfSpawned();
  }

  console.log("\n================================================================================");
  console.log(" EXECUTION SUMMARY");
  console.log("================================================================================");

  const passed = results.filter((r) => r.passed).length;
  const failed = results.filter((r) => !r.passed).length;

  console.log(` Total Assertions: ${results.length}`);
  console.log(` Passed:           ${passed}`);
  console.log(` Failed:           ${failed}`);

  if (failed > 0 || errorOccurred) {
    console.error("\n❌ VERDICT: CHALLENGE_FAILED");
    process.exit(1);
  } else {
    console.log("\n✅ VERDICT: APPROVE");
    process.exit(0);
  }
}

main();
