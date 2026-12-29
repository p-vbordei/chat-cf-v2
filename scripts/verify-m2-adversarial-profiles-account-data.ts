/**
 * chat-cf-v2 Milestone 2 Adversarial Challenge Test Harness
 * 
 * Target: Profiles & Account Data (Milestone 2)
 * Mode: Adversarial Boundary, Cross-User Isolation, and Stress Testing
 * 
 * Dimensions Tested:
 *   1. Cross-user profile and account data tampering / modification attacks
 *   2. Long display names, Unicode scripts, Emojis, and Injection payloads
 *   3. Account data key isolation across users, types, and room scopes
 *   4. Unauthenticated access rejection across all protected endpoints & bad auth variants
 *   5. Public vs Protected boundary verification (Matrix spec §6.3)
 *   6. Malformed JSON and bad request boundary handling
 */

import { spawn, type ChildProcess } from "node:child_process";
import process from "node:process";

const args = process.argv.slice(2);
const getArg = (flag: string): string | null => {
  const match = args.find((a) => a.startsWith(`${flag}=`));
  if (match) return match.split("=")[1];
  const idx = args.indexOf(flag);
  if (idx !== -1 && idx + 1 < args.length) return args[idx + 1];
  return null;
};
const hasFlag = (flag: string): boolean => args.includes(flag);

const TEST_URL = process.env.TEST_URL || getArg("--url") || "http://127.0.0.1:8788";
const SKIP_SERVER = hasFlag("--skip-server") || Boolean(process.env.SKIP_SERVER);
const VERBOSE = hasFlag("--verbose") || Boolean(process.env.VERBOSE);

const parsedUrl = new URL(TEST_URL);
const SERVER_HOST = parsedUrl.hostname;
const SERVER_PORT = parseInt(parsedUrl.port || "8788", 10);

let serverProcess: ChildProcess | null = null;
let totalExecuted = 0;
let totalPassed = 0;
let totalFailed = 0;

interface TestResult {
  category: string;
  name: string;
  passed: boolean;
  details?: string;
}

const testResults: TestResult[] = [];

function record(category: string, name: string, condition: boolean, details?: string) {
  totalExecuted++;
  if (condition) {
    totalPassed++;
    testResults.push({ category, name, passed: true });
    if (VERBOSE) {
      console.log(`  ✅ [PASS] [${category}] ${name}`);
    }
  } else {
    totalFailed++;
    testResults.push({ category, name, passed: false, details });
    console.error(`  ❌ [FAIL] [${category}] ${name}${details ? ` -> ${details}` : ""}`);
  }
}

async function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

interface ApiResponse {
  status: number;
  headers: Headers;
  text: string;
  json: any;
  durationMs: number;
}

async function req(path: string, options: RequestInit = {}): Promise<ApiResponse> {
  const url = path.startsWith("http") ? path : `${TEST_URL}${path}`;
  const t0 = performance.now();
  try {
    const res = await fetch(url, options);
    const durationMs = Math.round(performance.now() - t0);
    const text = await res.text();
    let json: any = null;
    try {
      json = JSON.parse(text);
    } catch {}
    return { status: res.status, headers: res.headers, text, json, durationMs };
  } catch (err: any) {
    const durationMs = Math.round(performance.now() - t0);
    return {
      status: 0,
      headers: new Headers(),
      text: err.message || String(err),
      json: null,
      durationMs,
    };
  }
}

async function isServerHealthy(): Promise<boolean> {
  try {
    const res = await fetch(`${TEST_URL}/_matrix/client/versions`, {
      signal: AbortSignal.timeout(1500),
    });
    return res.status === 200;
  } catch {
    return false;
  }
}

async function startServerIfNeeded(): Promise<void> {
  if (SKIP_SERVER) {
    console.log(`[Lifecycle] --skip-server specified. Using server at ${TEST_URL}`);
    return;
  }

  if (await isServerHealthy()) {
    console.log(`[Lifecycle] Server is already active and healthy at ${TEST_URL}`);
    return;
  }

  console.log(`[Lifecycle] Spawning local wrangler dev on ${TEST_URL}...`);

  // Ensure migrations applied
  try {
    const mig = spawn("npx", ["wrangler", "d1", "migrations", "apply", "chat_db", "--local"], {
      stdio: "pipe",
      shell: true,
    });
    await new Promise<void>((resolve) => mig.on("close", () => resolve()));
  } catch {}

  serverProcess = spawn(
    "npx",
    [
      "wrangler",
      "dev",
      "--port",
      String(SERVER_PORT),
      "--ip",
      SERVER_HOST,
      "--var",
      "ALLOW_OPEN_REGISTRATION:true",
      "--var",
      `SERVER_NAME:${SERVER_HOST}:${SERVER_PORT}`,
    ],
    {
      stdio: "pipe",
      shell: true,
      detached: false,
    }
  );

  serverProcess.stdout?.on("data", (chunk) => {
    if (VERBOSE) process.stdout.write(chunk.toString());
  });
  serverProcess.stderr?.on("data", (chunk) => {
    if (VERBOSE) process.stderr.write(chunk.toString());
  });

  for (let i = 0; i < 40; i++) {
    await sleep(500);
    if (await isServerHealthy()) {
      console.log(`[Lifecycle] Server is healthy and responsive at ${TEST_URL}`);
      return;
    }
  }

  throw new Error(`Failed to start server at ${TEST_URL} within timeout`);
}

function stopServer(): void {
  if (serverProcess) {
    console.log("[Lifecycle] Stopping local wrangler dev server...");
    serverProcess.kill();
    serverProcess = null;
  }
}

process.on("SIGINT", () => {
  stopServer();
  process.exit(1);
});
process.on("SIGTERM", () => {
  stopServer();
  process.exit(1);
});

// Helper: Register user and return token + userId
async function registerUser(username: string): Promise<{ token: string; userId: string; deviceId: string }> {
  const res = await req("/_matrix/client/v3/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      username,
      password: "TestPassword!12345",
      initial_device_display_name: "Challenger Device",
    }),
  });
  if (res.status !== 200 || !res.json?.access_token) {
    throw new Error(`Failed to register user ${username}: status=${res.status} body=${res.text}`);
  }
  return {
    token: res.json.access_token,
    userId: res.json.user_id,
    deviceId: res.json.device_id,
  };
}

// Deep object equality helper
function deepEqual(a: any, b: any): boolean {
  if (a === b) return true;
  if (typeof a !== "object" || a === null || typeof b !== "object" || b === null) return false;
  if (Array.isArray(a) !== Array.isArray(b)) return false;
  if (Array.isArray(a)) {
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) {
      if (!deepEqual(a[i], b[i])) return false;
    }
    return true;
  }
  const keysA = Object.keys(a);
  const keysB = Object.keys(b);
  if (keysA.length !== keysB.length) return false;
  for (const k of keysA) {
    if (!Object.prototype.hasOwnProperty.call(b, k)) return false;
    if (!deepEqual(a[k], b[k])) return false;
  }
  return true;
}

// Main execution suite
async function main() {
  console.log("================================================================================");
  console.log(" chat-cf-v2 Milestone 2 Adversarial Challenge Suite (challenger_m2_2)");
  console.log(` Target: ${TEST_URL}`);
  console.log("================================================================================\n");

  await startServerIfNeeded();

  const runId = Math.random().toString(36).substring(2, 9);
  const serverName = `${SERVER_HOST}:${SERVER_PORT}`;

  console.log(`[Setup] Registering isolated test users for run ${runId}...`);
  const alice = await registerUser(`chal_alice_${runId}`);
  const bob = await registerUser(`chal_bob_${runId}`);
  const charlie = await registerUser(`chal_charlie_${runId}`);
  console.log(`[Setup] Users registered:`);
  console.log(`  Alice:   ${alice.userId}`);
  console.log(`  Bob:     ${bob.userId}`);
  console.log(`  Charlie: ${charlie.userId}\n`);

  // Initialize Bob's profile to known baseline
  const bobInitialDn = "Bob The Builder";
  const bobInitialAvatar = `mxc://${serverName}/bob_initial_avatar_${runId}`;
  await req(`/_matrix/client/v3/profile/${encodeURIComponent(bob.userId)}/displayname`, {
    method: "PUT",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${bob.token}` },
    body: JSON.stringify({ displayname: bobInitialDn }),
  });
  await req(`/_matrix/client/v3/profile/${encodeURIComponent(bob.userId)}/avatar_url`, {
    method: "PUT",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${bob.token}` },
    body: JSON.stringify({ avatar_url: bobInitialAvatar }),
  });

  // ==========================================================================
  // DIMENSION 1: Cross-User Profile and Account Data Tampering / Privilege Escalation
  // ==========================================================================
  console.log("--------------------------------------------------------------------------------");
  console.log(" Dimension 1: Cross-User Profile & Account Data Tampering Attacks");
  console.log("--------------------------------------------------------------------------------");

  // 1.1 Alice attempts to overwrite Bob's displayname with Authorization header
  {
    const res = await req(`/_matrix/client/v3/profile/${encodeURIComponent(bob.userId)}/displayname`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify({ displayname: "HACKED_BY_ALICE" }),
    });
    record(
      "D1: Cross-User",
      "Alice PUT Bob displayname with Authorization Bearer header -> 403 M_FORBIDDEN",
      res.status === 403 && res.json?.errcode === "M_FORBIDDEN",
      `status=${res.status} body=${res.text}`
    );
  }

  // 1.2 Alice attempts to overwrite Bob's displayname via version wildcard {ver} = r0
  {
    const res = await req(`/_matrix/client/r0/profile/${encodeURIComponent(bob.userId)}/displayname`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify({ displayname: "HACKED_BY_ALICE_R0" }),
    });
    record(
      "D1: Cross-User",
      "Alice PUT Bob displayname via /r0/ version route -> 403 M_FORBIDDEN",
      res.status === 403 && res.json?.errcode === "M_FORBIDDEN",
      `status=${res.status} body=${res.text}`
    );
  }

  // 1.3 Alice attempts to overwrite Bob's displayname via ?access_token= query parameter
  {
    const res = await req(`/_matrix/client/v3/profile/${encodeURIComponent(bob.userId)}/displayname?access_token=${alice.token}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ displayname: "HACKED_BY_ALICE_QUERY_PARAM" }),
    });
    record(
      "D1: Cross-User",
      "Alice PUT Bob displayname via ?access_token= query param -> 403 M_FORBIDDEN",
      res.status === 403 && res.json?.errcode === "M_FORBIDDEN",
      `status=${res.status} body=${res.text}`
    );
  }

  // 1.4 Alice attempts to overwrite Bob's avatar_url with Authorization header
  {
    const res = await req(`/_matrix/client/v3/profile/${encodeURIComponent(bob.userId)}/avatar_url`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify({ avatar_url: "mxc://malicious.org/hacked_avatar" }),
    });
    record(
      "D1: Cross-User",
      "Alice PUT Bob avatar_url with Authorization Bearer header -> 403 M_FORBIDDEN",
      res.status === 403 && res.json?.errcode === "M_FORBIDDEN",
      `status=${res.status} body=${res.text}`
    );
  }

  // 1.5 Alice attempts to overwrite Bob's avatar_url via /r0/ version route
  {
    const res = await req(`/_matrix/client/r0/profile/${encodeURIComponent(bob.userId)}/avatar_url`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify({ avatar_url: "mxc://malicious.org/hacked_avatar_r0" }),
    });
    record(
      "D1: Cross-User",
      "Alice PUT Bob avatar_url via /r0/ version route -> 403 M_FORBIDDEN",
      res.status === 403 && res.json?.errcode === "M_FORBIDDEN",
      `status=${res.status} body=${res.text}`
    );
  }

  // 1.6 Alice attempts to overwrite Bob's avatar_url via ?access_token= query param
  {
    const res = await req(`/_matrix/client/v3/profile/${encodeURIComponent(bob.userId)}/avatar_url?access_token=${alice.token}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ avatar_url: "mxc://malicious.org/hacked_avatar_query" }),
    });
    record(
      "D1: Cross-User",
      "Alice PUT Bob avatar_url via ?access_token= query param -> 403 M_FORBIDDEN",
      res.status === 403 && res.json?.errcode === "M_FORBIDDEN",
      `status=${res.status} body=${res.text}`
    );
  }

  // 1.7 Verify Bob's profile remains strictly unmodified after all attack attempts
  {
    const getDn = await req(`/_matrix/client/v3/profile/${encodeURIComponent(bob.userId)}/displayname`);
    const getAv = await req(`/_matrix/client/v3/profile/${encodeURIComponent(bob.userId)}/avatar_url`);
    const getFull = await req(`/_matrix/client/v3/profile/${encodeURIComponent(bob.userId)}`);
    const dnUnchanged = getDn.json?.displayname === bobInitialDn;
    const avUnchanged = getAv.json?.avatar_url === bobInitialAvatar;
    const fullCorrect = getFull.json?.displayname === bobInitialDn && getFull.json?.avatar_url === bobInitialAvatar;
    record(
      "D1: Cross-User",
      "Bob's displayname, avatar, and full profile remain intact and unmodified",
      dnUnchanged && avUnchanged && fullCorrect,
      `dn=${getDn.json?.displayname} av=${getAv.json?.avatar_url}`
    );
  }

  // 1.8 Alice attempts to overwrite Bob's private account data (m.direct)
  {
    const res = await req(`/_matrix/client/v3/user/${encodeURIComponent(bob.userId)}/account_data/m.direct`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify({ [alice.userId]: ["!evil_room:server"] }),
    });
    record(
      "D1: Cross-User",
      "Alice PUT Bob user account data (m.direct) -> 403 M_FORBIDDEN",
      res.status === 403 && res.json?.errcode === "M_FORBIDDEN",
      `status=${res.status} body=${res.text}`
    );
  }

  // 1.9 Alice attempts to read Bob's private account data (m.direct)
  {
    // First Bob sets his m.direct
    await req(`/_matrix/client/v3/user/${encodeURIComponent(bob.userId)}/account_data/m.direct`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${bob.token}` },
      body: JSON.stringify({ [charlie.userId]: ["!secret_bobs_room:server"] }),
    });

    const res = await req(`/_matrix/client/v3/user/${encodeURIComponent(bob.userId)}/account_data/m.direct`, {
      headers: { Authorization: `Bearer ${alice.token}` },
    });
    record(
      "D1: Cross-User",
      "Alice GET Bob user account data (m.direct) -> 403 M_FORBIDDEN (confidentiality)",
      res.status === 403 && res.json?.errcode === "M_FORBIDDEN",
      `status=${res.status} body=${res.text}`
    );
  }

  // 1.10 Alice attempts to overwrite Bob's room account data (m.tag)
  {
    const dummyRoomId = `!room_${runId}:${serverName}`;
    const res = await req(`/_matrix/client/v3/user/${encodeURIComponent(bob.userId)}/rooms/${encodeURIComponent(dummyRoomId)}/account_data/m.tag`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify({ tags: { "m.favourite": { order: 0.1 } } }),
    });
    record(
      "D1: Cross-User",
      "Alice PUT Bob room account data (m.tag) -> 403 M_FORBIDDEN",
      res.status === 403 && res.json?.errcode === "M_FORBIDDEN",
      `status=${res.status} body=${res.text}`
    );
  }

  // 1.11 Alice attempts to read Bob's room account data (m.tag)
  {
    const dummyRoomId = `!room_${runId}:${serverName}`;
    await req(`/_matrix/client/v3/user/${encodeURIComponent(bob.userId)}/rooms/${encodeURIComponent(dummyRoomId)}/account_data/m.tag`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${bob.token}` },
      body: JSON.stringify({ tags: { "m.favourite": { order: 0.5 } } }),
    });

    const res = await req(`/_matrix/client/v3/user/${encodeURIComponent(bob.userId)}/rooms/${encodeURIComponent(dummyRoomId)}/account_data/m.tag`, {
      headers: { Authorization: `Bearer ${alice.token}` },
    });
    record(
      "D1: Cross-User",
      "Alice GET Bob room account data (m.tag) -> 403 M_FORBIDDEN (confidentiality)",
      res.status === 403 && res.json?.errcode === "M_FORBIDDEN",
      `status=${res.status} body=${res.text}`
    );
  }

  // 1.12 Alice attempts to modify non-existent user profile
  {
    const ghostUserId = `@nobody_${runId}:${serverName}`;
    const res = await req(`/_matrix/client/v3/profile/${encodeURIComponent(ghostUserId)}/displayname`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify({ displayname: "Ghost Name" }),
    });
    record(
      "D1: Cross-User",
      "Alice PUT non-existent user displayname -> 403 M_FORBIDDEN",
      res.status === 403 && res.json?.errcode === "M_FORBIDDEN",
      `status=${res.status} body=${res.text}`
    );
  }

  // 1.13 Case spoofing attempt: Alice submits @ALICE:... instead of @alice:...
  {
    const upperAlice = alice.userId.toUpperCase();
    const res = await req(`/_matrix/client/v3/profile/${encodeURIComponent(upperAlice)}/displayname`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify({ displayname: "Upper Alice" }),
    });
    record(
      "D1: Cross-User",
      "Alice uppercase user_id spoofing attempt -> 403 M_FORBIDDEN (strict identity binding)",
      res.status === 403 && res.json?.errcode === "M_FORBIDDEN",
      `status=${res.status} body=${res.text}`
    );
  }

  // ==========================================================================
  // DIMENSION 2: Display Names, Unicode Scripts, Emojis, Payload Sizing & Avatars
  // ==========================================================================
  console.log("\n--------------------------------------------------------------------------------");
  console.log(" Dimension 2: Unicode Scripts, Emojis, Boundary Sizing & Payloads");
  console.log("--------------------------------------------------------------------------------");

  const unicodeTestCases = [
    { label: "Cyrillic Script", val: "Владимир Великий 👑 [Matrix-CF]" },
    { label: "Japanese Kanji & Hiragana", val: "山田太郎 🌸 ありがとう ⛩️" },
    { label: "Arabic RTL Script", val: "محمد رسول الله ☪️ السلام عليكم" },
    { label: "Devanagari (Hindi) Script", val: "नमस्ते दुनिया 🕉️ भारत" },
    { label: "European Accented & Diacritics", val: "Ångström, Håkon, François & Søren — façade & naïve" },
    { label: "Complex ZWJ Family Emoji", val: "👨‍👩‍👧‍👦 Family ZWJ Complex" },
    { label: "Rainbow Flag & Modifiers", val: "🏳️‍🌈 Rainbow & Skin Tone 👍🏽" },
    { label: "Mixed Multi-script & Space Emojis", val: "Alice 🚀✨ Matrix.org (CF) 🪐💫 100% Guaranteed!" },
  ];

  for (const tc of unicodeTestCases) {
    const putRes = await req(`/_matrix/client/v3/profile/${encodeURIComponent(alice.userId)}/displayname`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify({ displayname: tc.val }),
    });
    const getRes = await req(`/_matrix/client/v3/profile/${encodeURIComponent(alice.userId)}/displayname`);
    const fullRes = await req(`/_matrix/client/v3/profile/${encodeURIComponent(alice.userId)}`);

    const matches =
      putRes.status === 200 &&
      getRes.status === 200 &&
      getRes.json?.displayname === tc.val &&
      fullRes.json?.displayname === tc.val;

    record(
      "D2: Unicode/Emoji",
      `Displayname: ${tc.label} preserved with zero UTF-8 mojibake`,
      matches,
      `expected="${tc.val}" got_get="${getRes.json?.displayname}" got_full="${fullRes.json?.displayname}"`
    );
  }

  // 2.2 Boundary Lengths for Displayname
  const boundaryLengths = [
    { label: "Empty string", val: "" },
    { label: "Single character", val: "Z" },
    { label: "Single emoji", val: "⚡" },
    { label: "256 characters", val: "A".repeat(256) },
    { label: "1,024 characters", val: "B".repeat(1024) },
    { label: "4,096 characters", val: "C".repeat(4096) },
    { label: "16,384 characters (boundary stress)", val: "D".repeat(16384) },
  ];

  for (const bl of boundaryLengths) {
    const putRes = await req(`/_matrix/client/v3/profile/${encodeURIComponent(alice.userId)}/displayname`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify({ displayname: bl.val }),
    });
    const getRes = await req(`/_matrix/client/v3/profile/${encodeURIComponent(alice.userId)}/displayname`);

    const ok = putRes.status === 200 && getRes.status === 200 && getRes.json?.displayname === bl.val;
    record(
      "D2: Length Boundary",
      `Displayname boundary length: ${bl.label} (len=${bl.val.length}) handled cleanly`,
      ok,
      `put_status=${putRes.status} get_status=${getRes.status} match=${getRes.json?.displayname === bl.val}`
    );
  }

  // 2.3 Whitespace trimming behavior
  {
    const wsVal = "    Trimmed Name Here    \t \n   ";
    await req(`/_matrix/client/v3/profile/${encodeURIComponent(alice.userId)}/displayname`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify({ displayname: wsVal }),
    });
    const getRes = await req(`/_matrix/client/v3/profile/${encodeURIComponent(alice.userId)}/displayname`);
    record(
      "D2: Sanitization",
      "Displayname with surrounding whitespace and newlines is trimmed safely",
      getRes.json?.displayname === "Trimmed Name Here",
      `got="${getRes.json?.displayname}"`
    );
  }

  // 2.4 SQL & Injection payloads in Displayname (Verify literal storage and SQLite safety)
  const injectionPayloads = [
    { label: "SQL Injection: Drop Table", val: "Robert'); DROP TABLE users;--" },
    { label: "SQL Injection: OR 1=1", val: "' OR '1'='1" },
    { label: "XSS Script Tag", val: "<script>alert('xss')</script><img src=x onerror=alert(1)>" },
    { label: "JSON Structure Injection", val: '{"admin":true,"role":"superadmin"}' },
    { label: "Control Characters & Tabs", val: "Line1\nLine2\tTabbed\rCarriage" },
  ];

  for (const inj of injectionPayloads) {
    const putRes = await req(`/_matrix/client/v3/profile/${encodeURIComponent(alice.userId)}/displayname`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify({ displayname: inj.val }),
    });
    const getRes = await req(`/_matrix/client/v3/profile/${encodeURIComponent(alice.userId)}/displayname`);

    const clean = putRes.status === 200 && getRes.json?.displayname === inj.val.trim();
    record(
      "D2: Injection Safety",
      `Injection payload stored literally as data: ${inj.label}`,
      clean,
      `put_status=${putRes.status} got="${getRes.json?.displayname}"`
    );
  }

  // 2.5 Avatar URL variations & clearing
  {
    // Complex MXC URI with query-like chars
    const complexMxc = `mxc://${serverName}/avatar_special_chars_!@$^&*()_123`;
    const put1 = await req(`/_matrix/client/v3/profile/${encodeURIComponent(alice.userId)}/avatar_url`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify({ avatar_url: complexMxc }),
    });
    const get1 = await req(`/_matrix/client/v3/profile/${encodeURIComponent(alice.userId)}/avatar_url`);
    record(
      "D2: Avatar URL",
      "Avatar URL with special characters stored and retrieved in KV",
      put1.status === 200 && get1.json?.avatar_url === complexMxc,
      `got="${get1.json?.avatar_url}"`
    );

    // Unicode in MXC URI
    const unicodeMxc = `mxc://${serverName}/аватар_🚀_🎉`;
    const put2 = await req(`/_matrix/client/v3/profile/${encodeURIComponent(alice.userId)}/avatar_url`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify({ avatar_url: unicodeMxc }),
    });
    const get2 = await req(`/_matrix/client/v3/profile/${encodeURIComponent(alice.userId)}/avatar_url`);
    record(
      "D2: Avatar URL",
      "Avatar URL with Unicode and emojis preserved exactly",
      put2.status === 200 && get2.json?.avatar_url === unicodeMxc,
      `got="${get2.json?.avatar_url}"`
    );

    // Long MXC URI (2048 characters)
    const longMxc = `mxc://${serverName}/` + "x".repeat(2000);
    const put3 = await req(`/_matrix/client/v3/profile/${encodeURIComponent(alice.userId)}/avatar_url`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify({ avatar_url: longMxc }),
    });
    const get3 = await req(`/_matrix/client/v3/profile/${encodeURIComponent(alice.userId)}/avatar_url`);
    record(
      "D2: Avatar URL",
      "Long Avatar URL (2048 chars) persisted without truncation",
      put3.status === 200 && get3.json?.avatar_url === longMxc,
      `len=${get3.json?.avatar_url?.length}`
    );

    // Clearing avatar (empty string / null)
    const clearRes = await req(`/_matrix/client/v3/profile/${encodeURIComponent(alice.userId)}/avatar_url`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify({ avatar_url: "" }),
    });
    const getCleared = await req(`/_matrix/client/v3/profile/${encodeURIComponent(alice.userId)}/avatar_url`);
    const getFullCleared = await req(`/_matrix/client/v3/profile/${encodeURIComponent(alice.userId)}`);
    const avatarCleared =
      clearRes.status === 200 &&
      getCleared.json?.avatar_url === "" &&
      (getFullCleared.json?.avatar_url === undefined || getFullCleared.json?.avatar_url === "");
    record(
      "D2: Avatar URL",
      "Clearing avatar (empty string) deletes KV entry and returns empty/omitted avatar",
      avatarCleared,
      `getAvatar="${getCleared.json?.avatar_url}" fullAvatar="${getFullCleared.json?.avatar_url}"`
    );
  }

  // ==========================================================================
  // DIMENSION 3: Account Data Key Isolation (Users, Types, Room Scopes)
  // ==========================================================================
  console.log("\n--------------------------------------------------------------------------------");
  console.log(" Dimension 3: Account Data Key Isolation Across Users, Types & Room Scopes");
  console.log("--------------------------------------------------------------------------------");

  // 3.1 Cross-User Isolation on m.direct
  {
    const aliceDirect = { [bob.userId]: ["!alice_bob_room1:server", "!alice_bob_room2:server"] };
    const bobDirect = { [charlie.userId]: ["!bob_charlie_room:server"] };

    await req(`/_matrix/client/v3/user/${encodeURIComponent(alice.userId)}/account_data/m.direct`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify(aliceDirect),
    });

    await req(`/_matrix/client/v3/user/${encodeURIComponent(bob.userId)}/account_data/m.direct`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${bob.token}` },
      body: JSON.stringify(bobDirect),
    });

    const aliceRead = await req(`/_matrix/client/v3/user/${encodeURIComponent(alice.userId)}/account_data/m.direct`, {
      headers: { Authorization: `Bearer ${alice.token}` },
    });
    const bobRead = await req(`/_matrix/client/v3/user/${encodeURIComponent(bob.userId)}/account_data/m.direct`, {
      headers: { Authorization: `Bearer ${bob.token}` },
    });
    const charlieRead = await req(`/_matrix/client/v3/user/${encodeURIComponent(charlie.userId)}/account_data/m.direct`, {
      headers: { Authorization: `Bearer ${charlie.token}` },
    });

    const aliceIsolated = deepEqual(aliceRead.json, aliceDirect);
    const bobIsolated = deepEqual(bobRead.json, bobDirect);
    const charlieNotFound = charlieRead.status === 404 && charlieRead.json?.errcode === "M_NOT_FOUND";

    record(
      "D3: Account Data",
      "m.direct data strictly isolated between Alice and Bob; Charlie reads 404 M_NOT_FOUND",
      aliceIsolated && bobIsolated && charlieNotFound,
      `aliceMatch=${aliceIsolated} bobMatch=${bobIsolated} charlieStatus=${charlieRead.status}`
    );
  }

  // 3.2 Per-Type Key Isolation within a Single User
  {
    const typesToTest: Record<string, any> = {
      "m.direct": { [bob.userId]: ["!room1:server"] },
      "m.push_rules": { global: { override: [] } },
      "im.vector.setting.breadcrumbs": { recent_rooms: ["!room1:server", "!room2:server"] },
      "org.matrix.custom.config": { enabled: true, volume: 85, mode: "dark" },
      "org.matrix.nested.settings:v1": { version: 1, key: "sub-key-val" },
    };

    for (const [type, val] of Object.entries(typesToTest)) {
      const put = await req(`/_matrix/client/v3/user/${encodeURIComponent(alice.userId)}/account_data/${encodeURIComponent(type)}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
        body: JSON.stringify(val),
      });
      record("D3: Account Data", `PUT user account_data/${type} returns 200`, put.status === 200, `status=${put.status}`);
    }

    for (const [type, val] of Object.entries(typesToTest)) {
      const get = await req(`/_matrix/client/v3/user/${encodeURIComponent(alice.userId)}/account_data/${encodeURIComponent(type)}`, {
        headers: { Authorization: `Bearer ${alice.token}` },
      });
      const eq = deepEqual(get.json, val);
      record(
        "D3: Account Data",
        `GET user account_data/${type} matches exact persisted payload without cross-type bleed`,
        get.status === 200 && eq,
        `status=${get.status} equal=${eq}`
      );
    }

    // Query an un-set account data type
    const unset = await req(`/_matrix/client/v3/user/${encodeURIComponent(alice.userId)}/account_data/m.ignored_user_list`, {
      headers: { Authorization: `Bearer ${alice.token}` },
    });
    record(
      "D3: Account Data",
      "Querying non-existent account data type returns 404 M_NOT_FOUND",
      unset.status === 404 && unset.json?.errcode === "M_NOT_FOUND",
      `status=${unset.status}`
    );
  }

  // 3.3 User Account Data vs Room Account Data Isolation (same type "m.tag")
  {
    const roomA = `!room_alpha_${runId}:${serverName}`;
    const roomB = `!room_beta_${runId}:${serverName}`;

    const globalTagData = { scope: "global_user", tags: { "u.favorite": { order: 0.1 } } };
    const roomATagData = { scope: "alice_room_a", tags: { "m.favourite": { order: 0.2 } } };
    const roomBTagData = { scope: "alice_room_b", tags: { "m.lowpriority": { order: 0.9 } } };
    const bobRoomATagData = { scope: "bob_room_a", tags: { "custom.bobs_tag": { order: 0.7 } } };

    // Alice sets global m.tag
    await req(`/_matrix/client/v3/user/${encodeURIComponent(alice.userId)}/account_data/m.tag`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify(globalTagData),
    });

    // Alice sets room A m.tag
    await req(`/_matrix/client/v3/user/${encodeURIComponent(alice.userId)}/rooms/${encodeURIComponent(roomA)}/account_data/m.tag`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify(roomATagData),
    });

    // Alice sets room B m.tag
    await req(`/_matrix/client/v3/user/${encodeURIComponent(alice.userId)}/rooms/${encodeURIComponent(roomB)}/account_data/m.tag`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify(roomBTagData),
    });

    // Bob sets room A m.tag
    await req(`/_matrix/client/v3/user/${encodeURIComponent(bob.userId)}/rooms/${encodeURIComponent(roomA)}/account_data/m.tag`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${bob.token}` },
      body: JSON.stringify(bobRoomATagData),
    });

    // Verify Alice global m.tag
    const getGlobal = await req(`/_matrix/client/v3/user/${encodeURIComponent(alice.userId)}/account_data/m.tag`, {
      headers: { Authorization: `Bearer ${alice.token}` },
    });
    // Verify Alice room A m.tag
    const getAliceRoomA = await req(`/_matrix/client/v3/user/${encodeURIComponent(alice.userId)}/rooms/${encodeURIComponent(roomA)}/account_data/m.tag`, {
      headers: { Authorization: `Bearer ${alice.token}` },
    });
    // Verify Alice room B m.tag
    const getAliceRoomB = await req(`/_matrix/client/v3/user/${encodeURIComponent(alice.userId)}/rooms/${encodeURIComponent(roomB)}/account_data/m.tag`, {
      headers: { Authorization: `Bearer ${alice.token}` },
    });
    // Verify Bob room A m.tag
    const getBobRoomA = await req(`/_matrix/client/v3/user/${encodeURIComponent(bob.userId)}/rooms/${encodeURIComponent(roomA)}/account_data/m.tag`, {
      headers: { Authorization: `Bearer ${bob.token}` },
    });

    const gOk = deepEqual(getGlobal.json, globalTagData);
    const raOk = deepEqual(getAliceRoomA.json, roomATagData);
    const rbOk = deepEqual(getAliceRoomB.json, roomBTagData);
    const bobOk = deepEqual(getBobRoomA.json, bobRoomATagData);

    record(
      "D3: Account Data",
      "Scope isolation: Global user m.tag vs Room A m.tag vs Room B m.tag remain strictly distinct",
      gOk && raOk && rbOk && bobOk,
      `global=${gOk} roomA=${raOk} roomB=${rbOk} bob=${bobOk}`
    );

    // Verify querying non-existent room account data returns 404
    const nonExistentRoomTag = await req(`/_matrix/client/v3/user/${encodeURIComponent(alice.userId)}/rooms/!nonexistent_room:server/account_data/m.tag`, {
      headers: { Authorization: `Bearer ${alice.token}` },
    });
    record(
      "D3: Account Data",
      "Querying account data for unconfigured room returns 404 M_NOT_FOUND",
      nonExistentRoomTag.status === 404 && nonExistentRoomTag.json?.errcode === "M_NOT_FOUND",
      `status=${nonExistentRoomTag.status}`
    );
  }

  // 3.4 Deeply Nested & Large (32KB) Account Data Payload
  {
    const deepPayload: any = {
      level1: {
        level2: {
          level3: {
            level4: {
              level5: {
                numbers: [1, 2, 3, 4.56789],
                booleans: [true, false, true],
                "unicode_key_🔥": "Здравствуй, мир! 🚀✨",
                mixed_array: [{ a: 1 }, { b: "string" }, [10, 20]],
              },
            },
          },
        },
      },
    };

    const putDeep = await req(`/_matrix/client/v3/user/${encodeURIComponent(alice.userId)}/account_data/org.deep.nested`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify(deepPayload),
    });
    const getDeep = await req(`/_matrix/client/v3/user/${encodeURIComponent(alice.userId)}/account_data/org.deep.nested`, {
      headers: { Authorization: `Bearer ${alice.token}` },
    });
    record(
      "D3: Account Data",
      "Deeply nested JSON structure in account data preserved with 100% fidelity",
      putDeep.status === 200 && deepEqual(getDeep.json, deepPayload),
      `putStatus=${putDeep.status} equal=${deepEqual(getDeep.json, deepPayload)}`
    );

    // 32 KB Account Data Payload
    const largeObj: Record<string, string> = {};
    for (let i = 0; i < 500; i++) {
      largeObj[`key_${i}`] = "x".repeat(60);
    }
    const putLarge = await req(`/_matrix/client/v3/user/${encodeURIComponent(alice.userId)}/account_data/org.large.payload`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify(largeObj),
    });
    const getLarge = await req(`/_matrix/client/v3/user/${encodeURIComponent(alice.userId)}/account_data/org.large.payload`, {
      headers: { Authorization: `Bearer ${alice.token}` },
    });
    record(
      "D3: Account Data",
      "Large (~32KB) account data payload persisted in KV and retrieved successfully",
      putLarge.status === 200 && deepEqual(getLarge.json, largeObj),
      `putStatus=${putLarge.status} match=${deepEqual(getLarge.json, largeObj)}`
    );
  }

  // ==========================================================================
  // DIMENSION 4: Unauthenticated Access Rejection Across All Protected Endpoints
  // ==========================================================================
  console.log("\n--------------------------------------------------------------------------------");
  console.log(" Dimension 4: Unauthenticated Access Rejection Across All Protected Endpoints");
  console.log("--------------------------------------------------------------------------------");

  // First create a logged-out token to test revoked token rejection
  const dave = await registerUser(`chal_dave_${runId}`);
  const revokedToken = dave.token;
  const logoutRes = await req("/_matrix/client/v3/logout", {
    method: "POST",
    headers: { Authorization: `Bearer ${revokedToken}` },
  });
  record("D4: Auth Setup", "Dave logs out successfully to produce revoked session token", logoutRes.status === 200);

  const authFailureScenarios: Array<{ label: string; headers: Record<string, string>; query?: string }> = [
    { label: "Missing Authorization header entirely", headers: {} },
    { label: "Empty Bearer Authorization header", headers: { Authorization: "Bearer " } },
    { label: "Malformed Basic Auth header", headers: { Authorization: "Basic dXNlcjpwYXNz" } },
    { label: "Arbitrary unrecognized scheme", headers: { Authorization: "TokenScheme 12345" } },
    { label: "Non-existent token (syt_fake)", headers: { Authorization: "Bearer syt_nonexistent_fake_token_00000" } },
    { label: "Revoked/logged-out session token", headers: { Authorization: `Bearer ${revokedToken}` } },
    { label: "Invalid token in ?access_token= query param", headers: {}, query: "?access_token=syt_invalid_param_00000" },
  ];

  const dummyRoom = `!room_${runId}:${serverName}`;
  const protectedEndpoints: Array<{ method: string; path: string; body?: any; desc: string }> = [
    {
      method: "PUT",
      path: `/_matrix/client/v3/profile/${encodeURIComponent(alice.userId)}/displayname`,
      body: { displayname: "Unauth Name" },
      desc: "PUT /profile/{userId}/displayname",
    },
    {
      method: "PUT",
      path: `/_matrix/client/v3/profile/${encodeURIComponent(alice.userId)}/avatar_url`,
      body: { avatar_url: "mxc://example.com/unauth" },
      desc: "PUT /profile/{userId}/avatar_url",
    },
    {
      method: "GET",
      path: `/_matrix/client/v3/user/${encodeURIComponent(alice.userId)}/account_data/m.direct`,
      desc: "GET /user/{userId}/account_data/{type}",
    },
    {
      method: "PUT",
      path: `/_matrix/client/v3/user/${encodeURIComponent(alice.userId)}/account_data/m.direct`,
      body: { test: true },
      desc: "PUT /user/{userId}/account_data/{type}",
    },
    {
      method: "GET",
      path: `/_matrix/client/v3/user/${encodeURIComponent(alice.userId)}/rooms/${encodeURIComponent(dummyRoom)}/account_data/m.tag`,
      desc: "GET /user/{userId}/rooms/{roomId}/account_data/{type}",
    },
    {
      method: "PUT",
      path: `/_matrix/client/v3/user/${encodeURIComponent(alice.userId)}/rooms/${encodeURIComponent(dummyRoom)}/account_data/m.tag`,
      body: { test: true },
      desc: "PUT /user/{userId}/rooms/{roomId}/account_data/{type}",
    },
    {
      method: "POST",
      path: "/_matrix/client/v3/logout",
      desc: "POST /logout",
    },
    {
      method: "POST",
      path: "/_matrix/client/v3/logout/all",
      desc: "POST /logout/all",
    },
    {
      method: "GET",
      path: "/_matrix/client/v3/account/whoami",
      desc: "GET /account/whoami",
    },
  ];

  for (const ep of protectedEndpoints) {
    for (const sc of authFailureScenarios) {
      const fullPath = sc.query ? `${ep.path}${sc.query}` : ep.path;
      const res = await req(fullPath, {
        method: ep.method,
        headers: {
          "Content-Type": "application/json",
          ...sc.headers,
        },
        body: ep.body ? JSON.stringify(ep.body) : undefined,
      });

      const is401 = res.status === 401 && res.json?.errcode === "M_UNKNOWN_TOKEN";
      record(
        "D4: Auth Rejection",
        `${ep.desc} rejects with 401 M_UNKNOWN_TOKEN on [${sc.label}]`,
        is401,
        `status=${res.status} errcode=${res.json?.errcode}`
      );
    }
  }

  // ==========================================================================
  // DIMENSION 5: Public vs Protected Boundary Verification (Matrix Spec §6.3)
  // ==========================================================================
  console.log("\n--------------------------------------------------------------------------------");
  console.log(" Dimension 5: Public vs Protected Profile Boundary Verification");
  console.log("--------------------------------------------------------------------------------");

  // Public profile reads MUST succeed without any Authorization header
  {
    const getDnPub = await req(`/_matrix/client/v3/profile/${encodeURIComponent(bob.userId)}/displayname`);
    record(
      "D5: Public Read",
      "GET /profile/{userId}/displayname is publicly readable without auth (pub: true)",
      getDnPub.status === 200 && getDnPub.json?.displayname === bobInitialDn,
      `status=${getDnPub.status}`
    );

    const getAvPub = await req(`/_matrix/client/v3/profile/${encodeURIComponent(bob.userId)}/avatar_url`);
    record(
      "D5: Public Read",
      "GET /profile/{userId}/avatar_url is publicly readable without auth (pub: true)",
      getAvPub.status === 200 && getAvPub.json?.avatar_url === bobInitialAvatar,
      `status=${getAvPub.status}`
    );

    const getFullPub = await req(`/_matrix/client/v3/profile/${encodeURIComponent(bob.userId)}`);
    record(
      "D5: Public Read",
      "GET /profile/{userId} full profile is publicly readable without auth (pub: true)",
      getFullPub.status === 200 && getFullPub.json?.displayname === bobInitialDn,
      `status=${getFullPub.status}`
    );

    // Non-existent user query on public endpoints returns 404 M_NOT_FOUND (not 401, not 500)
    const ghost = `@nobody_exists_here_${runId}:${serverName}`;
    const ghostDn = await req(`/_matrix/client/v3/profile/${encodeURIComponent(ghost)}/displayname`);
    const ghostAv = await req(`/_matrix/client/v3/profile/${encodeURIComponent(ghost)}/avatar_url`);
    const ghostFull = await req(`/_matrix/client/v3/profile/${encodeURIComponent(ghost)}`);

    record(
      "D5: Public Read",
      "GET /profile/{ghost}/displayname returns 404 M_NOT_FOUND",
      ghostDn.status === 404 && ghostDn.json?.errcode === "M_NOT_FOUND",
      `status=${ghostDn.status}`
    );
    record(
      "D5: Public Read",
      "GET /profile/{ghost}/avatar_url returns 404 M_NOT_FOUND",
      ghostAv.status === 404 && ghostAv.json?.errcode === "M_NOT_FOUND",
      `status=${ghostAv.status}`
    );
    record(
      "D5: Public Read",
      "GET /profile/{ghost} returns 404 M_NOT_FOUND",
      ghostFull.status === 404 && ghostFull.json?.errcode === "M_NOT_FOUND",
      `status=${ghostFull.status}`
    );
  }

  // ==========================================================================
  // DIMENSION 6: Malformed Input and Bad Request Boundary Handling
  // ==========================================================================
  console.log("\n--------------------------------------------------------------------------------");
  console.log(" Dimension 6: Malformed JSON and Request Boundary Handling");
  console.log("--------------------------------------------------------------------------------");

  const malformedEndpoints = [
    {
      method: "PUT",
      path: `/_matrix/client/v3/profile/${encodeURIComponent(alice.userId)}/displayname`,
      desc: "PUT /profile/{userId}/displayname with unclosed JSON",
    },
    {
      method: "PUT",
      path: `/_matrix/client/v3/profile/${encodeURIComponent(alice.userId)}/avatar_url`,
      desc: "PUT /profile/{userId}/avatar_url with unclosed JSON",
    },
    {
      method: "PUT",
      path: `/_matrix/client/v3/user/${encodeURIComponent(alice.userId)}/account_data/m.direct`,
      desc: "PUT /user/{userId}/account_data/{type} with unclosed JSON",
    },
    {
      method: "PUT",
      path: `/_matrix/client/v3/user/${encodeURIComponent(alice.userId)}/rooms/${encodeURIComponent(dummyRoom)}/account_data/m.tag`,
      desc: "PUT /user/{userId}/rooms/{roomId}/account_data/{type} with unclosed JSON",
    },
  ];

  for (const me of malformedEndpoints) {
    const res = await req(me.path, {
      method: me.method,
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: '{"invalid": json not terminated',
    });
    record(
      "D6: Malformed Input",
      `${me.desc} rejected with 400 M_BAD_JSON`,
      res.status === 400 && res.json?.errcode === "M_BAD_JSON",
      `status=${res.status} errcode=${res.json?.errcode}`
    );
  }

  // Final Summary Output
  console.log("\n================================================================================");
  console.log(" chat-cf-v2 Milestone 2 Adversarial Challenge Suite Summary");
  console.log("================================================================================");
  console.log(` Total Assertions: ${totalExecuted}`);
  console.log(` Passed:           ${totalPassed}`);
  console.log(` Failed:           ${totalFailed}`);

  if (totalFailed > 0) {
    console.log("\n❌ VERDICT: CHALLENGE_FAILED");
    console.log("Failed Test Cases:");
    for (const r of testResults.filter((t) => !t.passed)) {
      console.log(`  - [${r.category}] ${r.name}: ${r.details}`);
    }
  } else {
    console.log("\n✅ VERDICT: APPROVE");
  }
  console.log("================================================================================\n");

  stopServer();

  if (totalFailed > 0) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error("[FATAL ERROR] Adversarial challenge suite crashed:", err);
  stopServer();
  process.exit(1);
});
