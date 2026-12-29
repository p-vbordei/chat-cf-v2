/**
 * Empirical Stress Test Harness for Milestone 2 Authentication
 * Authored by: challenger_m2_it2_1
 * 
 * Verifies:
 * 1. High-concurrency registration race (30 & 50 concurrent requests)
 *    Assert: zero 500s; exactly 1 winner (200), all losers receive 400 M_USER_IN_USE
 * 2. Exact length boundaries (254, 255, 256, 512, 1000 chars)
 *    Assert: 255 succeeds, 256+ rejected with 400 M_INVALID_USERNAME without KV 414/500 crash
 * 3. Deep multi-stage UIAA challenge with metadata preservation
 *    Assert: username, password, initial_device_display_name, device_id preserved across multiple turns, session destroyed on completion
 * 4. User enumeration timing resistance
 */

import { spawn, type ChildProcess } from "node:child_process";
import process from "node:process";

const TEST_URL = process.env.TEST_URL || "http://127.0.0.1:8788";
const parsedUrl = new URL(TEST_URL);
const SERVER_HOST = parsedUrl.hostname;
const SERVER_PORT = parseInt(parsedUrl.port || "8788", 10);

let serverProcess: ChildProcess | null = null;
let passed = 0;
let failed = 0;

function sleep(ms: number) {
  return new Promise((resolve) => setTimeout(resolve, ms));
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
  if (await isServerHealthy()) {
    console.log(`[Lifecycle] Server is already active at ${TEST_URL}`);
    return;
  }

  console.log(`[Lifecycle] Starting local wrangler dev on ${TEST_URL}...`);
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

  for (let i = 0; i < 40; i++) {
    await sleep(500);
    if (await isServerHealthy()) {
      console.log(`[Lifecycle] Server is healthy and responsive at ${TEST_URL}`);
      return;
    }
  }

  throw new Error(`Server failed to become healthy at ${TEST_URL} after 20s`);
}

function stopServer(): void {
  if (serverProcess) {
    console.log("[Lifecycle] Stopping spawned wrangler dev process...");
    serverProcess.kill("SIGINT");
    serverProcess = null;
  }
}

function assert(condition: boolean, testName: string, detail?: string) {
  if (condition) {
    passed++;
    console.log(`  [PASS] ${testName}`);
  } else {
    failed++;
    console.error(`  [FAIL] ${testName}: ${detail || "Assertion failed"}`);
  }
}

async function req(path: string, options: RequestInit = {}): Promise<{ status: number; text: string; json: any; durationMs: number }> {
  const t0 = performance.now();
  try {
    const res = await fetch(`${TEST_URL}${path}`, options);
    const durationMs = Math.round(performance.now() - t0);
    const text = await res.text();
    let json: any = null;
    try {
      json = JSON.parse(text);
    } catch {}
    return { status: res.status, text, json, durationMs };
  } catch (err: any) {
    const durationMs = Math.round(performance.now() - t0);
    return { status: 0, text: err.message, json: null, durationMs };
  }
}

async function register(username?: string, password?: string, extra: Record<string, any> = {}) {
  return req("/_matrix/client/v3/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      username,
      password,
      ...extra,
    }),
  });
}

async function runRaceTest(concurrency: number) {
  console.log(`\n--- Stress Race Test with Concurrency = ${concurrency} ---`);
  const raceUser = `race_${concurrency}_${Date.now()}`;
  const promises: Promise<any>[] = [];

  for (let i = 0; i < concurrency; i++) {
    promises.push(
      register(raceUser, "SecretPass123!", { auth: { type: "m.login.dummy" } })
    );
  }

  const results = await Promise.all(promises);
  const statusCounts: Record<number, number> = {};
  const errorCodes: Record<string, number> = {};

  for (const r of results) {
    statusCounts[r.status] = (statusCounts[r.status] || 0) + 1;
    if (r.json?.errcode) {
      errorCodes[r.json.errcode] = (errorCodes[r.json.errcode] || 0) + 1;
    }
  }

  console.log(`  Results for N=${concurrency}: statuses=${JSON.stringify(statusCounts)}, errcodes=${JSON.stringify(errorCodes)}`);

  assert(statusCounts[200] === 1, `Exactly one winner (200 OK) for N=${concurrency}`, `Got ${statusCounts[200]}`);
  assert(!statusCounts[500], `Zero 500 errors during concurrent race for N=${concurrency}`, `Got ${statusCounts[500] || 0} 500s`);
  assert(
    statusCounts[400] === concurrency - 1 && errorCodes["M_USER_IN_USE"] === concurrency - 1,
    `All ${concurrency - 1} losing requests receive 400 M_USER_IN_USE`,
    `Expected ${concurrency - 1} M_USER_IN_USE, got 400s: ${statusCounts[400]}, M_USER_IN_USE: ${errorCodes["M_USER_IN_USE"]}`
  );
}

async function runLengthBoundaryTest() {
  console.log("\n--- Length Boundary Stress Tests ---");
  // 254 characters
  const u254 = "a".repeat(254);
  const avail254 = await req(`/_matrix/client/v3/register/available?username=${u254}`);
  assert(avail254.status === 200 && avail254.json?.available === true, "254 chars available check passes", `status: ${avail254.status}`);

  // Exactly 255 characters
  const u255 = "b".repeat(255);
  const avail255 = await req(`/_matrix/client/v3/register/available?username=${u255}`);
  assert(avail255.status === 200 && avail255.json?.available === true, "Exact 255 chars available check passes", `status: ${avail255.status}`);

  const reg255 = await register(u255, "Pass_255_Length!", { auth: { type: "m.login.dummy" } });
  assert(
    reg255.status === 200 && Boolean(reg255.json?.access_token),
    "Exact 255 chars registers successfully with 200 OK",
    `status: ${reg255.status}, body: ${JSON.stringify(reg255.json)}`
  );

  if (reg255.json?.access_token) {
    const who = await req("/_matrix/client/v3/account/whoami", {
      headers: { Authorization: `Bearer ${reg255.json.access_token}` },
    });
    assert(who.status === 200 && who.json?.user_id === reg255.json.user_id, "255-char user token verifies via whoami", `status: ${who.status}`);
  }

  // 256 characters (exceeds limit by 1 char)
  const u256 = "c".repeat(256);
  const avail256 = await req(`/_matrix/client/v3/register/available?username=${u256}`);
  assert(
    avail256.status === 400 && avail256.json?.errcode === "M_INVALID_USERNAME",
    "256 chars rejected by available check with 400 M_INVALID_USERNAME",
    `status: ${avail256.status}, errcode: ${avail256.json?.errcode}`
  );

  const reg256 = await register(u256, "Pass_256!", { auth: { type: "m.login.dummy" } });
  assert(
    reg256.status === 400 && reg256.json?.errcode === "M_INVALID_USERNAME",
    "256 chars rejected by register with 400 M_INVALID_USERNAME without KV crash",
    `status: ${reg256.status}, errcode: ${reg256.json?.errcode}`
  );

  // 512 characters
  const u512 = "d".repeat(512);
  const reg512 = await register(u512, "Pass_512!", { auth: { type: "m.login.dummy" } });
  assert(
    reg512.status === 400 && reg512.json?.errcode === "M_INVALID_USERNAME",
    "512 chars rejected with 400 M_INVALID_USERNAME without KV crash",
    `status: ${reg512.status}, body: ${JSON.stringify(reg512.json)}`
  );

  // 1000 characters
  const u1000 = "e".repeat(1000);
  const reg1000 = await register(u1000, "Pass_1000!", { auth: { type: "m.login.dummy" } });
  assert(
    reg1000.status === 400 && reg1000.json?.errcode === "M_INVALID_USERNAME",
    "1000 chars rejected with 400 M_INVALID_USERNAME without KV crash",
    `status: ${reg1000.status}, body: ${JSON.stringify(reg1000.json)}`
  );
}

async function runMultiStageUIAATest() {
  console.log("\n--- Deep Multi-Stage UIAA State Preservation ---");
  const testUser = `uiaa_multi_${Date.now()}`;
  const testPass = "Secret_Multi_Stage_99!";
  const testDevice = "DEVICE_DESKTOP_99";
  const testDeviceName = "My Desktop Rig";

  // Step 1: Client sends initial parameters with unsupported auth stage 'm.login.recaptcha'
  const step1 = await register(testUser, testPass, {
    initial_device_display_name: testDeviceName,
    device_id: testDevice,
    auth: { type: "m.login.recaptcha" },
  });

  assert(step1.status === 401, "Step 1 returns 401 UIAA challenge", `status: ${step1.status}`);
  const session1 = step1.json?.session;
  assert(typeof session1 === "string" && session1.length > 0, "Step 1 issues session token", `session: ${session1}`);

  // Step 2: Client sends a second unsupported stage 'm.login.terms' referencing session1 without re-providing user/pass
  const step2 = await register(undefined, undefined, {
    auth: { type: "m.login.terms", session: session1 },
  });

  assert(step2.status === 401, "Step 2 returns 401 UIAA challenge", `status: ${step2.status}`);
  const session2 = step2.json?.session || session1;

  // Step 3: Client falls back to supported dummy stage referencing the session without sending username, password or device details
  const step3 = await register(undefined, undefined, {
    auth: { type: "m.login.dummy", session: session2 },
  });

  assert(
    step3.status === 200 && Boolean(step3.json?.access_token),
    "Step 3 completes registration restoring cached credentials and device metadata",
    `status: ${step3.status}, body: ${JSON.stringify(step3.json)}`
  );
  assert(step3.json?.device_id === testDevice, "Assigned device_id matches preserved device_id", `expected: ${testDevice}, got: ${step3.json?.device_id}`);

  // Verify the registered session can authenticate
  if (step3.json?.access_token) {
    const who = await req("/_matrix/client/v3/account/whoami", {
      headers: { Authorization: `Bearer ${step3.json.access_token}` },
    });
    assert(who.status === 200 && who.json?.device_id === testDevice, "whoami confirms user and preserved device_id", `status: ${who.status}, body: ${JSON.stringify(who.json)}`);
  }

  // Step 4: Verify session was synchronously deleted (cannot be replayed)
  const replay = await register(undefined, undefined, {
    auth: { type: "m.login.dummy", session: session2 },
  });
  assert(
    replay.status === 400 && replay.json?.errcode === "M_MISSING_PARAM",
    "Replaying consumed UIAA session fails with 400 M_MISSING_PARAM (session cleaned up)",
    `status: ${replay.status}, body: ${JSON.stringify(replay.json)}`
  );
}

async function runTimingAnalysisTest() {
  console.log("\n--- User Enumeration Timing Analysis ---");
  const knownUser = `timing_user_${Date.now()}`;
  const knownPass = "KnownPassword123!";
  await register(knownUser, knownPass, { auth: { type: "m.login.dummy" } });

  const nonExistentSamples: number[] = [];
  const wrongPassSamples: number[] = [];

  for (let i = 0; i < 10; i++) {
    const nonExistentRes = await req("/_matrix/client/v3/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        type: "m.login.password",
        identifier: { type: "m.id.user", user: `nonexistent_user_${Date.now()}_${i}` },
        password: "SomePassword123!",
      }),
    });
    nonExistentSamples.push(nonExistentRes.durationMs);

    const wrongPassRes = await req("/_matrix/client/v3/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        type: "m.login.password",
        identifier: { type: "m.id.user", user: knownUser },
        password: `WrongPassword_${i}`,
      }),
    });
    wrongPassSamples.push(wrongPassRes.durationMs);
  }

  const avg = (arr: number[]) => Math.round(arr.reduce((a, b) => a + b, 0) / arr.length);
  const avgNonExistent = avg(nonExistentSamples);
  const avgWrongPass = avg(wrongPassSamples);
  const delta = Math.abs(avgWrongPass - avgNonExistent);

  console.log(`  Timing: Non-existent avg=${avgNonExistent}ms, Wrong-pass avg=${avgWrongPass}ms, Delta=${delta}ms`);
  assert(delta <= 5, "Timing difference between non-existent user and wrong password is <= 5ms", `Delta was ${delta}ms`);
}

async function main() {
  console.log("================================================================");
  console.log(" CHALLENGER STRESS HARNESS: MILESTONE 2 AUTHENTICATION");
  console.log("================================================================");

  try {
    await startServerIfNeeded();

    await runRaceTest(30);
    await runRaceTest(50);
    await runLengthBoundaryTest();
    await runMultiStageUIAATest();
    await runTimingAnalysisTest();
  } catch (err: any) {
    console.error(`[FATAL] Stress test failed: ${err.message}`);
    failed++;
  } finally {
    stopServer();
  }

  console.log("\n================================================================");
  console.log(` STRESS TEST SUMMARY: Passed: ${passed}, Failed: ${failed}`);
  console.log("================================================================");

  if (failed > 0) {
    process.exit(1);
  } else {
    process.exit(0);
  }
}

main();
