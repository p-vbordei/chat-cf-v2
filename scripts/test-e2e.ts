/**
 * chat-cf-v2 Comprehensive Opaque-Box E2E Integration Test Suite
 * 
 * Target Platform: Cloudflare Workers, Durable Objects, D1 SQLite, KV, R2
 * Standard: Requirement-Driven Opaque-Box Testing Architecture
 * Authoritative Sources: ORIGINAL_REQUEST.md (R1-R4), PROJECT.md (Features 1-64)
 * 
 * Progressive Suites:
 *   Suite 1: Discovery & Strict CORS (preflight, headers, well-known, versions, capabilities)
 *   Suite 2: Authentication & Sessions (register, available check, login password/token, logout, whoami)
 *   Suite 3: Profiles & Account Data (displayname, avatar, direct rooms)
 *   Suite 4: Room Management & Directory (create presets, aliases, joins, leaves, invites, public rooms)
 *   Suite 5: Event Sending & State (PUT send with txnId idempotency, PUT state, redact)
 *   Suite 6: Event-Driven Sync & Latency Benchmark (<150ms delivery under long polling)
 *   Suite 7: Media Repository (R2 upload, mxc:// URI, byte-exact download, content disposition)
 *   Suite 8: VoIP & WebRTC (turnServer credentials validation, HMAC-SHA1 signature, m.call.* event signaling)
 * 
 * CLI Usage:
 *   node --experimental-strip-types scripts/test-e2e.ts
 *   node --experimental-strip-types scripts/test-e2e.ts --tier=1
 *   node --experimental-strip-types scripts/test-e2e.ts --suite=6
 *   node --experimental-strip-types scripts/test-e2e.ts --skip-server
 */

import { spawn, type ChildProcess } from "node:child_process";
import { createHmac } from "node:crypto";
import process from "node:process";

// Configuration & CLI Arguments
const args = process.argv.slice(2);
const getArgValue = (flag: string): string | null => {
  const match = args.find((a) => a.startsWith(`${flag}=`));
  if (match) return match.split("=")[1];
  const idx = args.indexOf(flag);
  if (idx !== -1 && idx + 1 < args.length) return args[idx + 1];
  return null;
};

const hasFlag = (flag: string): boolean => args.includes(flag);

const TEST_URL = process.env.TEST_URL || getArgValue("--url") || "http://127.0.0.1:8788";
const FILTER_TIER = process.env.TIER || getArgValue("--tier") || "all"; // 1, 2, 3, 4, all
const FILTER_SUITE = process.env.SUITE || getArgValue("--suite") || "all"; // 1..8, all
const SKIP_SERVER = hasFlag("--skip-server") || Boolean(process.env.SKIP_SERVER);
const VERBOSE = hasFlag("--verbose") || Boolean(process.env.VERBOSE);
const TURN_SHARED_SECRET = process.env.TURN_SHARED_SECRET || "change-me-in-production";

let serverProcess: ChildProcess | null = null;
let totalPassed = 0;
let totalFailed = 0;
const failureLog: string[] = [];

// Latency Benchmark Telemetry
interface LatencyMetric {
  name: string;
  durationMs: number;
  thresholdMs: number;
  passed: boolean;
}
const latencyMetrics: LatencyMetric[] = [];

// Test Harness Helpers
function shouldRun(suiteNum: number, tierNum: number): boolean {
  const suiteMatch = FILTER_SUITE === "all" || FILTER_SUITE === String(suiteNum);
  const tierMatch = FILTER_TIER === "all" || FILTER_TIER === String(tierNum);
  return suiteMatch && tierMatch;
}

function assert(condition: boolean, msg: string, tier: number = 1, details?: any) {
  if (!condition) {
    totalFailed++;
    const errMsg = `[T${tier}] FAIL: ${msg}${details ? " -> " + JSON.stringify(details) : ""}`;
    failureLog.push(errMsg);
    console.error(`  ❌ ${errMsg}`);
  } else {
    totalPassed++;
    if (VERBOSE) {
      console.log(`  ✅ [T${tier}] PASS: ${msg}`);
    }
  }
}

async function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

// HTTP API Client Wrapper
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
    } catch {
      // Non-JSON response
    }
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

// Server Lifecycle Management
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
    console.log(`[Lifecycle] --skip-server specified. Assuming server is active at ${TEST_URL}`);
    return;
  }

  if (await isServerHealthy()) {
    console.log(`[Lifecycle] Server is already active and healthy at ${TEST_URL}`);
    return;
  }

  console.log(`[Lifecycle] Spawning local server on ${TEST_URL}...`);

  // Step A: Attempt local D1 migrations if wrangler is available
  try {
    console.log("[Lifecycle] Applying local migrations if needed...");
    const mig = spawn("npx", ["wrangler", "d1", "migrations", "apply", "chat_db", "--local"], {
      stdio: "pipe",
      shell: true,
    });
    await new Promise<void>((resolve) => {
      mig.on("close", () => resolve());
      mig.on("error", () => resolve());
    });
  } catch {
    // Migrations command might be handled in dev or not yet configured
  }

  // Step B: Spawn wrangler dev
  serverProcess = spawn(
    "npx",
    [
      "wrangler",
      "dev",
      "--port",
      "8788",
      "--ip",
      "127.0.0.1",
      "--var",
      "ALLOW_OPEN_REGISTRATION:true",
      "--var",
      `TURN_SHARED_SECRET:${TURN_SHARED_SECRET}`,
      "--var",
      "SERVER_NAME:localhost:8788",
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

  // Step C: Poll health check
  console.log("[Lifecycle] Waiting for server readiness...");
  for (let i = 0; i < 40; i++) {
    await sleep(500);
    if (await isServerHealthy()) {
      console.log(`[Lifecycle] Server is online and verified at ${TEST_URL}`);
      return;
    }
  }

  throw new Error(`[Lifecycle] Server failed to start at ${TEST_URL} within 20 seconds timeout.`);
}

async function stopServer(): Promise<void> {
  if (serverProcess) {
    console.log("\n[Lifecycle] Stopping spawned wrangler dev process...");
    serverProcess.kill("SIGTERM");
    await sleep(800);
    if (!serverProcess.killed) {
      serverProcess.kill("SIGKILL");
    }
    serverProcess = null;
  }
}

// Cleanup on exit
process.on("exit", () => {
  if (serverProcess) {
    try {
      serverProcess.kill("SIGKILL");
    } catch {}
  }
});
process.on("SIGINT", async () => {
  await stopServer();
  process.exit(1);
});
process.on("SIGTERM", async () => {
  await stopServer();
  process.exit(1);
});

// ==============================================================================
// TEST EXECUTION RUNNER
// ==============================================================================

async function runTestSuite() {
  console.log("================================================================================");
  console.log(" chat-cf-v2 OPAQUE-BOX MATRIX E2E INTEGRATION TEST SUITE");
  console.log(` Target: ${TEST_URL} | Tiers: ${FILTER_TIER} | Suites: ${FILTER_SUITE}`);
  console.log("================================================================================\n");

  const runId = Math.random().toString(36).substring(2, 8);
  const serverName = TEST_URL.replace(/^https?:\/\//, "");

  // Test Entities
  const aliceUsername = `alice_${runId}`;
  const alicePassword = `P@ssw0rdAlice_${runId}!`;
  let aliceUserId = `@${aliceUsername}:${serverName}`;
  let aliceToken = "";
  let aliceDeviceId = "";

  const bobUsername = `bob_${runId}`;
  const bobPassword = `P@ssw0rdBob_${runId}!`;
  let bobUserId = `@${bobUsername}:${serverName}`;
  let bobToken = "";
  let bobDeviceId = "";

  let publicRoomId = "";
  let publicRoomAlias = `#public_${runId}:${serverName}`;
  let privateRoomId = "";
  let directRoomId = "";

  let message1Id = "";
  let message2Id = "";
  let sampleUploadedMxc = "";
  let sampleMediaId = "";

  // ----------------------------------------------------------------------------
  // SUITE 1: DISCOVERY & STRICT CORS
  // ----------------------------------------------------------------------------
  if (FILTER_SUITE === "all" || FILTER_SUITE === "1") {
    console.log("┌─────────────────────────────────────────────────────────────┐");
    console.log("│ Suite 1: Discovery & Strict CORS Preflights                 │");
    console.log("└─────────────────────────────────────────────────────────────┘");

    // Tier 1: Discovery Endpoints & CORS Headers
    if (shouldRun(1, 1)) {
      // 1.1 Preflight OPTIONS on /.well-known/matrix/client
      const opt1 = await req("/.well-known/matrix/client", {
        method: "OPTIONS",
        headers: {
          Origin: "http://localhost:3000",
          "Access-Control-Request-Method": "GET",
          "Access-Control-Request-Headers": "Authorization, Content-Type",
        },
      });
      assert(opt1.status === 204 || opt1.status === 200, "OPTIONS /.well-known/matrix/client returns 204 or 200", 1);
      assert(opt1.headers.get("access-control-allow-origin") === "*", "CORS allow-origin is wildcard *", 1);
      assert(
        opt1.headers.get("access-control-allow-methods")?.includes("GET") === true,
        "CORS allow-methods includes GET",
        1
      );

      // 1.2 GET /.well-known/matrix/client
      const wkClient = await req("/.well-known/matrix/client");
      assert(wkClient.status === 200, "GET /.well-known/matrix/client returns 200", 1);
      assert(wkClient.headers.get("access-control-allow-origin") === "*", "well-known client has CORS header", 1);
      assert(typeof wkClient.json?.["m.homeserver"]?.base_url === "string", "well-known has m.homeserver.base_url", 1);

      // 1.3 GET /.well-known/matrix/server
      const wkServer = await req("/.well-known/matrix/server");
      assert(wkServer.status === 200, "GET /.well-known/matrix/server returns 200", 1);
      assert(typeof wkServer.json?.["m.server"] === "string", "well-known server has m.server host string", 1);

      // 1.4 GET /_matrix/client/versions
      const vers = await req("/_matrix/client/versions");
      assert(vers.status === 200, "GET /_matrix/client/versions returns 200", 1);
      assert(Array.isArray(vers.json?.versions), "versions returns an array", 1);
      assert(
        vers.json?.versions?.some((v: string) => v.startsWith("v1.")),
        "versions advertises Matrix v1.x support",
        1
      );
      assert(
        vers.json?.unstable_features?.["org.matrix.msc3575"] === true ||
          vers.json?.unstable_features?.["org.matrix.msc4186"] === true ||
          vers.json?.versions?.length >= 3,
        "versions includes modern client compatibility flags",
        1
      );

      // 1.5 GET /_matrix/client/v3/capabilities
      const cap = await req("/_matrix/client/v3/capabilities");
      assert(cap.status === 200, "GET /_matrix/client/v3/capabilities returns 200", 1);
      assert(
        cap.json?.capabilities?.["m.room_versions"] !== undefined,
        "capabilities advertises supported room versions",
        1
      );

      // 1.6 GET /_matrix/client/v3/login (Flows probe)
      const flows = await req("/_matrix/client/v3/login");
      assert(flows.status === 200, "GET /_matrix/client/v3/login returns 200", 1);
      assert(
        Array.isArray(flows.json?.flows) && flows.json.flows.some((f: any) => f.type === "m.login.password"),
        "login flows includes m.login.password",
        1
      );
    }

    // Tier 2: Boundary & Edge CORS Verification
    if (shouldRun(1, 2)) {
      // 1.7 CORS on error/404 routes
      const notFoundCors = await req("/_matrix/client/v3/non_existent_endpoint_404", {
        headers: { Origin: "http://localhost:3000" },
      });
      assert(
        notFoundCors.headers.get("access-control-allow-origin") === "*",
        "404 error responses include CORS wildcard header",
        2
      );

      // 1.8 Strict CORS preflight on mutation verbs (PUT, DELETE)
      const preflightMut = await req("/_matrix/client/v3/rooms/!fake:room/send/m.room.message/1", {
        method: "OPTIONS",
        headers: {
          Origin: "http://localhost:3000",
          "Access-Control-Request-Method": "PUT",
          "Access-Control-Request-Headers": "Authorization, Content-Type",
        },
      });
      assert(preflightMut.status === 204 || preflightMut.status === 200, "OPTIONS on PUT route returns 204/200", 2);
      assert(
        preflightMut.headers.get("access-control-allow-methods")?.includes("PUT") === true,
        "CORS allow-methods includes PUT",
        2
      );
    }
  }

  // ----------------------------------------------------------------------------
  // SUITE 2: AUTHENTICATION & SESSIONS
  // ----------------------------------------------------------------------------
  if (FILTER_SUITE === "all" || FILTER_SUITE === "2") {
    console.log("\n┌─────────────────────────────────────────────────────────────┐");
    console.log("│ Suite 2: Authentication & Session Management                │");
    console.log("└─────────────────────────────────────────────────────────────┘");

    // Tier 1: Registration, Login & Whoami
    if (shouldRun(2, 1)) {
      // 2.1 Check username availability
      const availAlice = await req(`/_matrix/client/v3/register/available?username=${encodeURIComponent(aliceUsername)}`);
      assert(
        availAlice.status === 200 && availAlice.json?.available === true,
        "GET /register/available confirms fresh username is free",
        1
      );

      // 2.2 Register Alice
      const regAlice = await req("/_matrix/client/v3/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: aliceUsername,
          password: alicePassword,
          initial_device_display_name: "Cinny Web",
        }),
      });
      assert(regAlice.status === 200, "POST /register creates user Alice", 1, { status: regAlice.status });
      assert(typeof regAlice.json?.access_token === "string", "Alice registration returned access_token", 1);
      assert(typeof regAlice.json?.user_id === "string", "Alice registration returned user_id", 1);
      aliceToken = regAlice.json?.access_token || "";
      aliceUserId = regAlice.json?.user_id || aliceUserId;
      aliceDeviceId = regAlice.json?.device_id || "";

      // 2.3 Register Bob
      const regBob = await req("/_matrix/client/v3/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: bobUsername,
          password: bobPassword,
          initial_device_display_name: "FluffyChat Mobile",
        }),
      });
      assert(regBob.status === 200, "POST /register creates user Bob", 1);
      bobToken = regBob.json?.access_token || "";
      bobUserId = regBob.json?.user_id || bobUserId;
      bobDeviceId = regBob.json?.device_id || "";

      // 2.4 Whoami endpoint
      const whoami = await req("/_matrix/client/v3/account/whoami", {
        headers: { Authorization: `Bearer ${aliceToken}` },
      });
      assert(whoami.status === 200 && whoami.json?.user_id === aliceUserId, "GET /account/whoami matches Alice MXID", 1);

      // 2.5 Password Login using username
      const loginAliceUser = await req("/_matrix/client/v3/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          type: "m.login.password",
          identifier: { type: "m.id.user", user: aliceUsername },
          password: alicePassword,
        }),
      });
      assert(loginAliceUser.status === 200, "POST /login succeeds with username identifier", 1);
      assert(typeof loginAliceUser.json?.access_token === "string", "Login returns new session access token", 1);

      // 2.6 Password Login using full MXID
      const loginAliceMxid = await req("/_matrix/client/v3/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          type: "m.login.password",
          identifier: { type: "m.id.user", user: aliceUserId },
          password: alicePassword,
        }),
      });
      assert(loginAliceMxid.status === 200, "POST /login succeeds with full @alice:server identifier", 1);

      // 2.7 Token Login (m.login.token)
      const loginToken = await req("/_matrix/client/v3/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          type: "m.login.token",
          token: loginAliceUser.json.access_token,
        }),
      });
      assert(loginToken.status === 200, "POST /login succeeds with m.login.token", 1);

      // 2.8 Logout single device
      const tempToken = loginAliceUser.json.access_token;
      const logout = await req("/_matrix/client/v3/logout", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${tempToken}`,
        },
        body: JSON.stringify({}),
      });
      assert(logout.status === 200, "POST /logout invalidates session", 1);

      const checkInvalid = await req("/_matrix/client/v3/account/whoami", {
        headers: { Authorization: `Bearer ${tempToken}` },
      });
      assert(
        checkInvalid.status === 401 && checkInvalid.json?.errcode === "M_UNKNOWN_TOKEN",
        "Logged-out token returns 401 M_UNKNOWN_TOKEN",
        1
      );
    }

    // Tier 2: Boundary & Security Controls
    if (shouldRun(2, 2)) {
      // 2.9 Duplicate registration rejection
      const dupReg = await req("/_matrix/client/v3/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: aliceUsername,
          password: "DifferentPassword123!",
        }),
      });
      assert(
        dupReg.status === 400 && dupReg.json?.errcode === "M_USER_IN_USE",
        "Duplicate username registration rejected with 400 M_USER_IN_USE",
        2
      );

      // 2.10 Invalid username characters
      const invalidName = await req("/_matrix/client/v3/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: "invalid/user#name@!",
          password: "ValidPassword123!",
        }),
      });
      assert(
        invalidName.status === 400 && invalidName.json?.errcode === "M_INVALID_USERNAME",
        "Registration with illegal characters rejected with 400 M_INVALID_USERNAME",
        2
      );

      // 2.11 Wrong password rejection
      const wrongPw = await req("/_matrix/client/v3/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          type: "m.login.password",
          identifier: { type: "m.id.user", user: aliceUsername },
          password: "CompletelyWrongPassword!",
        }),
      });
      assert(
        wrongPw.status === 403 && wrongPw.json?.errcode === "M_FORBIDDEN",
        "Wrong password rejected with 403 M_FORBIDDEN",
        2
      );

      // 2.12 Missing auth header on protected route
      const noAuth = await req("/_matrix/client/v3/account/whoami");
      assert(
        noAuth.status === 401 && noAuth.json?.errcode === "M_UNKNOWN_TOKEN",
        "Unauthenticated request returns 401 M_UNKNOWN_TOKEN",
        2
      );
    }
  }

  // ----------------------------------------------------------------------------
  // SUITE 3: PROFILES & ACCOUNT DATA
  // ----------------------------------------------------------------------------
  if (FILTER_SUITE === "all" || FILTER_SUITE === "3") {
    console.log("\n┌─────────────────────────────────────────────────────────────┐");
    console.log("│ Suite 3: Profiles & Account Data                            │");
    console.log("└─────────────────────────────────────────────────────────────┘");

    // Prerequisite: Ensure test users are registered if running Suite 3 in isolation
    if (!aliceToken || !bobToken) {
      const regAlice = await req("/_matrix/client/v3/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: aliceUsername,
          password: alicePassword,
          initial_device_display_name: "Cinny Web",
        }),
      });
      aliceToken = regAlice.json?.access_token || "";
      aliceUserId = regAlice.json?.user_id || aliceUserId;
      aliceDeviceId = regAlice.json?.device_id || "";

      const regBob = await req("/_matrix/client/v3/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: bobUsername,
          password: bobPassword,
          initial_device_display_name: "FluffyChat Mobile",
        }),
      });
      bobToken = regBob.json?.access_token || "";
      bobUserId = regBob.json?.user_id || bobUserId;
      bobDeviceId = regBob.json?.device_id || "";
    }

    // Tier 1: Display Name, Avatar, Account Data
    if (shouldRun(3, 1)) {
      // 3.1 Update Display Name
      const setDn = await req(`/_matrix/client/v3/profile/${encodeURIComponent(aliceUserId)}/displayname`, {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${aliceToken}`,
        },
        body: JSON.stringify({ displayname: "Alice Wonderland" }),
      });
      assert(setDn.status === 200, "PUT /profile/{userId}/displayname returns 200", 1);

      // 3.2 Fetch Display Name
      const getDn = await req(`/_matrix/client/v3/profile/${encodeURIComponent(aliceUserId)}/displayname`);
      assert(
        getDn.status === 200 && getDn.json?.displayname === "Alice Wonderland",
        "GET /profile/{userId}/displayname returns updated name",
        1
      );

      // 3.3 Update Avatar URL
      const sampleAvatarMxc = `mxc://${serverName}/avatar_alice_${runId}`;
      const setAv = await req(`/_matrix/client/v3/profile/${encodeURIComponent(aliceUserId)}/avatar_url`, {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${aliceToken}`,
        },
        body: JSON.stringify({ avatar_url: sampleAvatarMxc }),
      });
      assert(setAv.status === 200, "PUT /profile/{userId}/avatar_url returns 200", 1);

      // 3.4 Fetch Avatar URL
      const getAv = await req(`/_matrix/client/v3/profile/${encodeURIComponent(aliceUserId)}/avatar_url`);
      assert(
        getAv.status === 200 && getAv.json?.avatar_url === sampleAvatarMxc,
        "GET /profile/{userId}/avatar_url returns updated avatar",
        1
      );

      // 3.5 Fetch Full Profile
      const getFullProf = await req(`/_matrix/client/v3/profile/${encodeURIComponent(aliceUserId)}`);
      assert(
        getFullProf.status === 200 &&
          getFullProf.json?.displayname === "Alice Wonderland" &&
          getFullProf.json?.avatar_url === sampleAvatarMxc,
        "GET /profile/{userId} returns combined profile object",
        1
      );

      // 3.6 User Account Data (m.direct mapping)
      const putDirect = await req(
        `/_matrix/client/v3/user/${encodeURIComponent(aliceUserId)}/account_data/m.direct`,
        {
          method: "PUT",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${aliceToken}`,
          },
          body: JSON.stringify({ [bobUserId]: ["!dummy_room_id:server"] }),
        }
      );
      assert(putDirect.status === 200, "PUT /user/{userId}/account_data/m.direct returns 200", 1);

      const getDirect = await req(
        `/_matrix/client/v3/user/${encodeURIComponent(aliceUserId)}/account_data/m.direct`,
        {
          headers: { Authorization: `Bearer ${aliceToken}` },
        }
      );
      assert(
        getDirect.status === 200 && Array.isArray(getDirect.json?.[bobUserId]),
        "GET /user/{userId}/account_data/m.direct returns persisted data",
        1
      );
    }

    // Tier 2: Profile Security Barrier
    if (shouldRun(3, 2)) {
      // 3.7 Bob attempts to overwrite Alice's display name
      const hijack = await req(`/_matrix/client/v3/profile/${encodeURIComponent(aliceUserId)}/displayname`, {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${bobToken}`,
        },
        body: JSON.stringify({ displayname: "Hacked by Bob" }),
      });
      assert(
        hijack.status === 403 && hijack.json?.errcode === "M_FORBIDDEN",
        "Cross-user profile modification rejected with 403 M_FORBIDDEN",
        2
      );

      // 3.8 Non-existent profile query
      const nonExistent = await req(`/_matrix/client/v3/profile/@nobody_never_${runId}:${serverName}`);
      assert(
        nonExistent.status === 404 && nonExistent.json?.errcode === "M_NOT_FOUND",
        "Query for non-existent profile returns 404 M_NOT_FOUND",
        2
      );
    }
  }

  // ----------------------------------------------------------------------------
  // SUITE 4: ROOM MANAGEMENT & DIRECTORY
  // ----------------------------------------------------------------------------
  if (FILTER_SUITE === "all" || FILTER_SUITE === "4") {
    console.log("\n┌─────────────────────────────────────────────────────────────┐");
    console.log("│ Suite 4: Room Management, Presets & Directory               │");
    console.log("└─────────────────────────────────────────────────────────────┘");

    // Prerequisite: Ensure test users are registered if running Suite 4 in isolation
    if (!aliceToken || !bobToken) {
      const regAlice = await req("/_matrix/client/v3/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: aliceUsername,
          password: alicePassword,
          initial_device_display_name: "Cinny Web",
        }),
      });
      aliceToken = regAlice.json?.access_token || "";
      aliceUserId = regAlice.json?.user_id || aliceUserId;
      aliceDeviceId = regAlice.json?.device_id || "";

      const regBob = await req("/_matrix/client/v3/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: bobUsername,
          password: bobPassword,
          initial_device_display_name: "FluffyChat Mobile",
        }),
      });
      bobToken = regBob.json?.access_token || "";
      bobUserId = regBob.json?.user_id || bobUserId;
      bobDeviceId = regBob.json?.device_id || "";
    }

    // Tier 1: Room Creation, Presets, Invites, Joins
    if (shouldRun(4, 1)) {
      // 4.1 Create Public Room with Alias
      const crPublic = await req("/_matrix/client/v3/createRoom", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${aliceToken}`,
        },
        body: JSON.stringify({
          preset: "public_chat",
          name: "Public Lounge",
          topic: "Open to everyone",
          room_alias_name: `public_${runId}`,
          initial_state: [
            {
              type: "m.room.guest_access",
              state_key: "",
              content: { guest_access: "can_join" },
            },
          ],
        }),
      });
      assert(crPublic.status === 200 && typeof crPublic.json?.room_id === "string", "Alice creates public room", 1);
      publicRoomId = crPublic.json?.room_id || "";
      if (typeof crPublic.json?.room_alias === "string") {
        publicRoomAlias = crPublic.json.room_alias;
      }

      // 4.2 Create Private Room with Invite for Bob
      const crPrivate = await req("/_matrix/client/v3/createRoom", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${aliceToken}`,
        },
        body: JSON.stringify({
          preset: "private_chat",
          name: "Private Strategy Room",
          topic: "Top secret",
          invite: [bobUserId],
        }),
      });
      assert(crPrivate.status === 200 && typeof crPrivate.json?.room_id === "string", "Alice creates private room", 1);
      privateRoomId = crPrivate.json?.room_id || "";

      // 4.3 Directory Alias Lookup
      const lookupAlias = await req(`/_matrix/client/v3/directory/room/${encodeURIComponent(publicRoomAlias)}`);
      assert(
        lookupAlias.status === 200 && lookupAlias.json?.room_id === publicRoomId,
        "GET /directory/room/{alias} resolves to correct room_id",
        1
      );

      // 4.4 List Room Aliases
      const listAliases = await req(`/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/aliases`);
      assert(
        listAliases.status === 200 &&
          Array.isArray(listAliases.json?.aliases) &&
          listAliases.json.aliases.includes(publicRoomAlias),
        "GET /rooms/{roomId}/aliases returns registered alias",
        1
      );

      // 4.5 Bob joins Public Room by Alias
      const bobJoinAlias = await req(`/_matrix/client/v3/join/${encodeURIComponent(publicRoomAlias)}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${bobToken}`,
        },
        body: JSON.stringify({}),
      });
      assert(
        bobJoinAlias.status === 200 && bobJoinAlias.json?.room_id === publicRoomId,
        "Bob joins public room via POST /join/{alias}",
        1
      );

      // 4.6 Bob joins Private Room by Room ID (after invite)
      const bobJoinPrivate = await req(`/_matrix/client/v3/rooms/${encodeURIComponent(privateRoomId)}/join`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${bobToken}`,
        },
        body: JSON.stringify({}),
      });
      assert(bobJoinPrivate.status === 200, "Bob joins private room via POST /rooms/{roomId}/join", 1);

      // 4.7 Joined Members List
      const joinedMemb = await req(
        `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/joined_members`,
        {
          headers: { Authorization: `Bearer ${aliceToken}` },
        }
      );
      assert(
        joinedMemb.status === 200 &&
          joinedMemb.json?.joined?.[aliceUserId] !== undefined &&
          joinedMemb.json?.joined?.[bobUserId] !== undefined,
        "GET /joined_members reflects both Alice and Bob",
        1
      );

      // 4.8 Public Rooms Directory
      const pubRooms = await req("/_matrix/client/v3/publicRooms");
      assert(pubRooms.status === 200 && Array.isArray(pubRooms.json?.chunk), "GET /publicRooms returns chunk array", 1);
      const foundPublic = pubRooms.json?.chunk?.find((r: any) => r.room_id === publicRoomId);
      assert(
        foundPublic !== undefined && foundPublic.name === "Public Lounge",
        "publicRooms lists newly created public room",
        1
      );
    }

    // Tier 2: Moderation & Access Control Boundaries
    if (shouldRun(4, 2)) {
      // 4.9 Non-member joining invite-only room without invite fails
      const eveUsername = `eve_${runId}`;
      const regEve = await req("/_matrix/client/v3/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: eveUsername, password: "PasswordEve123!" }),
      });
      if (regEve.status === 200 && regEve.json?.access_token) {
        const eveToken = regEve.json.access_token;
        const eveUnauthorizedJoin = await req(
          `/_matrix/client/v3/rooms/${encodeURIComponent(privateRoomId)}/join`,
          {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Authorization: `Bearer ${eveToken}`,
            },
            body: JSON.stringify({}),
          }
        );
        assert(
          eveUnauthorizedJoin.status === 403 && eveUnauthorizedJoin.json?.errcode === "M_FORBIDDEN",
          "Uninvited user cannot join invite-only room (403 M_FORBIDDEN)",
          2
        );
      }

      // 4.10 Joining non-existent room ID -> 404 M_NOT_FOUND
      const nonExistentRoom = await req("/_matrix/client/v3/rooms/!nonexistent_room_123:server/join", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${aliceToken}`,
        },
        body: JSON.stringify({}),
      });
      assert(
        nonExistentRoom.status === 404 && nonExistentRoom.json?.errcode === "M_NOT_FOUND",
        "Joining non-existent room returns 404 M_NOT_FOUND",
        2
      );
    }
  }

  // ----------------------------------------------------------------------------
  // SUITE 5: EVENT SENDING & STATE MANAGEMENT
  // ----------------------------------------------------------------------------
  if (FILTER_SUITE === "all" || FILTER_SUITE === "5") {
    console.log("\n┌─────────────────────────────────────────────────────────────┐");
    console.log("│ Suite 5: Event Sending, Idempotency & State                 │");
    console.log("└─────────────────────────────────────────────────────────────┘");

    // Prerequisite: Ensure test users and public room exist if running Suite 5 in isolation
    if (!aliceToken || !bobToken || !publicRoomId) {
      if (!aliceToken || !bobToken) {
        const regAlice = await req("/_matrix/client/v3/register", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            username: aliceUsername,
            password: alicePassword,
            initial_device_display_name: "Cinny Web",
          }),
        });
        aliceToken = regAlice.json?.access_token || "";
        aliceUserId = regAlice.json?.user_id || aliceUserId;
        aliceDeviceId = regAlice.json?.device_id || "";

        const regBob = await req("/_matrix/client/v3/register", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            username: bobUsername,
            password: bobPassword,
            initial_device_display_name: "FluffyChat Mobile",
          }),
        });
        bobToken = regBob.json?.access_token || "";
        bobUserId = regBob.json?.user_id || bobUserId;
        bobDeviceId = regBob.json?.device_id || "";
      }

      if (!publicRoomId) {
        const crPublic = await req("/_matrix/client/v3/createRoom", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${aliceToken}`,
          },
          body: JSON.stringify({
            preset: "public_chat",
            name: "Public Lounge",
            topic: "Open to everyone",
            room_alias_name: `public_${runId}`,
          }),
        });
        publicRoomId = crPublic.json?.room_id || "";

        await req(`/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/join`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${bobToken}`,
          },
          body: JSON.stringify({}),
        });
      }
    }

    // Tier 1: Send, Idempotency, State Snapshots, Redact
    if (shouldRun(5, 1)) {
      const txn1 = `m_send_txn_1_${runId}`;

      // 5.1 Alice sends message 1
      const send1 = await req(
        `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/send/m.room.message/${encodeURIComponent(txn1)}`,
        {
          method: "PUT",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${aliceToken}`,
          },
          body: JSON.stringify({
            msgtype: "m.text",
            body: "Hello Matrix World from Alice!",
          }),
        }
      );
      assert(send1.status === 200 && typeof send1.json?.event_id === "string", "Alice sends m.room.message", 1);
      message1Id = send1.json?.event_id || "";

      // 5.2 Transaction ID Idempotency Check
      // Retrying identical PUT with identical txnId MUST return identical event_id
      const send1Retry = await req(
        `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/send/m.room.message/${encodeURIComponent(txn1)}`,
        {
          method: "PUT",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${aliceToken}`,
          },
          body: JSON.stringify({
            msgtype: "m.text",
            body: "Hello Matrix World from Alice!",
          }),
        }
      );
      assert(
        send1Retry.status === 200 && send1Retry.json?.event_id === message1Id,
        "Idempotent retransmission with identical txnId returns identical event_id",
        1
      );

      // 5.3 Bob sends message 2
      const txn2 = `m_send_txn_2_${runId}`;
      const send2 = await req(
        `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/send/m.room.message/${encodeURIComponent(txn2)}`,
        {
          method: "PUT",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${bobToken}`,
          },
          body: JSON.stringify({
            msgtype: "m.text",
            body: "Hi Alice, FluffyChat is connected!",
          }),
        }
      );
      assert(send2.status === 200 && typeof send2.json?.event_id === "string", "Bob sends m.room.message", 1);
      message2Id = send2.json?.event_id || "";

      // 5.4 Fetch Single Event by ID
      const getEv = await req(
        `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/event/${encodeURIComponent(message1Id)}`,
        {
          headers: { Authorization: `Bearer ${aliceToken}` },
        }
      );
      assert(
        getEv.status === 200 && getEv.json?.content?.body === "Hello Matrix World from Alice!",
        "GET /rooms/{roomId}/event/{eventId} returns exact event",
        1
      );

      // 5.5 Send State Event (Room Topic Update)
      const putTopic = await req(
        `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/state/m.room.topic/`,
        {
          method: "PUT",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${aliceToken}`,
          },
          body: JSON.stringify({ topic: "Updated Public Lounge Topic" }),
        }
      );
      assert(putTopic.status === 200 && typeof putTopic.json?.event_id === "string", "PUT /state/m.room.topic/ updates topic", 1);

      // 5.6 Get Single State Event
      const getTopicState = await req(
        `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/state/m.room.topic/`,
        {
          headers: { Authorization: `Bearer ${aliceToken}` },
        }
      );
      assert(
        getTopicState.status === 200 && getTopicState.json?.topic === "Updated Public Lounge Topic",
        "GET /state/m.room.topic/ returns updated state",
        1
      );

      // 5.7 Get Full Room State Snapshot
      const getState = await req(`/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/state`, {
        headers: { Authorization: `Bearer ${aliceToken}` },
      });
      assert(
        getState.status === 200 && (Array.isArray(getState.json) || Array.isArray(getState.json?.events)),
        "GET /rooms/{roomId}/state returns state events array",
        1
      );

      // 5.8 Timeline Message Pagination (dir=b)
      const msgs = await req(
        `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/messages?dir=b&limit=10`,
        {
          headers: { Authorization: `Bearer ${aliceToken}` },
        }
      );
      assert(msgs.status === 200 && Array.isArray(msgs.json?.chunk), "GET /messages?dir=b returns chunk", 1);
      const bodies = msgs.json.chunk.map((e: any) => e.content?.body).filter(Boolean);
      assert(
        bodies.includes("Hello Matrix World from Alice!") && bodies.includes("Hi Alice, FluffyChat is connected!"),
        "Messages chunk contains both sent messages",
        1
      );

      // 5.9 Redact Message 1
      const redactTxn = `txn_redact_${runId}`;
      const redact = await req(
        `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/redact/${encodeURIComponent(message1Id)}/${encodeURIComponent(redactTxn)}`,
        {
          method: "PUT",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${aliceToken}`,
          },
          body: JSON.stringify({ reason: "Testing redaction cleanup" }),
        }
      );
      assert(redact.status === 200 && typeof redact.json?.event_id === "string", "PUT /redact returns redaction event_id", 1);
    }

    // Tier 2: State vs Message Route Enforcement & Parameter Clamping
    if (shouldRun(5, 2)) {
      // 5.10 Sending State Event to /send/ route rejected
      const invalidSend = await req(
        `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/send/m.room.name/txn_bad`,
        {
          method: "PUT",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${aliceToken}`,
          },
          body: JSON.stringify({ name: "Illegal State Send" }),
        }
      );
      assert(
        invalidSend.status === 400 && invalidSend.json?.errcode === "M_BAD_STATE",
        "State events sent to /send/ endpoint rejected with 400 M_BAD_STATE",
        2
      );

      // 5.11 Clamping negative limit on /messages
      const negLimit = await req(
        `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/messages?dir=b&limit=-10`,
        {
          headers: { Authorization: `Bearer ${aliceToken}` },
        }
      );
      assert(
        negLimit.status === 200 && Array.isArray(negLimit.json?.chunk) && negLimit.json.chunk.length <= 1,
        "Negative messages limit is safely clamped",
        2
      );
    }
  }

  // ----------------------------------------------------------------------------
  // SUITE 6: EVENT-DRIVEN SYNC & LATENCY BENCHMARK (<150ms)
  // ----------------------------------------------------------------------------
  if (FILTER_SUITE === "all" || FILTER_SUITE === "6") {
    console.log("\n┌─────────────────────────────────────────────────────────────┐");
    console.log("│ Suite 6: Event-Driven Sync & Latency Benchmark (<150ms)     │");
    console.log("└─────────────────────────────────────────────────────────────┘");

    let bobSyncNextBatch = "";

    // Prerequisite: Ensure test users and public room exist if running Suite 6 in isolation
    if (!aliceToken || !bobToken || !publicRoomId) {
      if (!aliceToken || !bobToken) {
        const regAlice = await req("/_matrix/client/v3/register", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            username: aliceUsername,
            password: alicePassword,
            initial_device_display_name: "Cinny Web",
          }),
        });
        aliceToken = regAlice.json?.access_token || "";
        aliceUserId = regAlice.json?.user_id || aliceUserId;
        aliceDeviceId = regAlice.json?.device_id || "";

        const regBob = await req("/_matrix/client/v3/register", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            username: bobUsername,
            password: bobPassword,
            initial_device_display_name: "FluffyChat Mobile",
          }),
        });
        bobToken = regBob.json?.access_token || "";
        bobUserId = regBob.json?.user_id || bobUserId;
        bobDeviceId = regBob.json?.device_id || "";
      }

      if (!publicRoomId) {
        const crPublic = await req("/_matrix/client/v3/createRoom", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${aliceToken}`,
          },
          body: JSON.stringify({
            preset: "public_chat",
            name: "Public Lounge",
            topic: "Open to everyone",
            room_alias_name: `public_${runId}`,
          }),
        });
        publicRoomId = crPublic.json?.room_id || "";

        await req(`/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/join`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${bobToken}`,
          },
          body: JSON.stringify({}),
        });
      }
    }

    // Tier 1: Initial Sync & Ephemeral Typing
    if (shouldRun(6, 1)) {
      // 6.1 Bob Initial Sync Snapshot
      const initSync = await req("/_matrix/client/v3/sync", {
        headers: { Authorization: `Bearer ${bobToken}` },
      });
      assert(initSync.status === 200, "Bob GET /sync initial returns 200", 1);
      assert(typeof initSync.json?.next_batch === "string", "Initial /sync returns next_batch token", 1);
      bobSyncNextBatch = initSync.json?.next_batch || "";

      // 6.2 Joined Room Present in Sync
      const joinedRooms = initSync.json?.rooms?.join || {};
      assert(joinedRooms[publicRoomId] !== undefined, "Initial sync contains joined publicRoomId", 1);

      // 6.3 Ephemeral Typing Indicator
      const setTyping = await req(
        `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/typing/${encodeURIComponent(aliceUserId)}`,
        {
          method: "PUT",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${aliceToken}`,
          },
          body: JSON.stringify({ typing: true, timeout: 15000 }),
        }
      );
      assert(setTyping.status === 200, "Alice sets typing: true", 1);

      // 6.4 Incremental Sync receives typing indicator
      const syncTyping = await req(
        `/_matrix/client/v3/sync?since=${encodeURIComponent(bobSyncNextBatch)}`,
        {
          headers: { Authorization: `Bearer ${bobToken}` },
        }
      );
      assert(syncTyping.status === 200, "Bob incremental /sync returns 200", 1);
      const ephemEvents = syncTyping.json?.rooms?.join?.[publicRoomId]?.ephemeral?.events || [];
      assert(
        ephemEvents.some((e: any) => e.type === "m.typing" && e.content?.user_ids?.includes(aliceUserId)),
        "Bob receives Alice's m.typing ephemeral event in incremental sync",
        1
      );
      if (syncTyping.json?.next_batch) {
        bobSyncNextBatch = syncTyping.json.next_batch;
      }
    }

    // Tier 4: CRITICAL LATENCY BENCHMARK (<150ms under long polling)
    if (shouldRun(6, 4)) {
      console.log("\n  ⏱️  EXECUTING REAL-TIME LONG-POLL LATENCY BENCHMARK...");

      if (!bobSyncNextBatch) {
        const initSync = await req("/_matrix/client/v3/sync", {
          headers: { Authorization: `Bearer ${bobToken}` },
        });
        bobSyncNextBatch = initSync.json?.next_batch || "";
      }

      // Step A: Bob initiates long-polling /sync waiting for events (timeout = 30000ms)
      const longPollUrl = `/_matrix/client/v3/sync?since=${encodeURIComponent(bobSyncNextBatch)}&timeout=30000`;
      let bobResolveTime = 0;
      let bobSyncResult: ApiResponse | null = null;

      const bobLongPollPromise = (async () => {
        const res = await req(longPollUrl, {
          headers: { Authorization: `Bearer ${bobToken}` },
        });
        bobResolveTime = performance.now();
        bobSyncResult = res;
        return res;
      })();

      // Step B: Sleep 350ms to ensure Bob's request is held open in the server's Durable Object
      await sleep(350);

      // Step C: Alice transmits new message
      const benchTxn = `bench_txn_${runId}_${Date.now()}`;
      const benchMsg = `REALTIME_BENCHMARK_TOKEN_${runId}`;

      const tSendStart = performance.now();
      const sendRes = await req(
        `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/send/m.room.message/${encodeURIComponent(benchTxn)}`,
        {
          method: "PUT",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${aliceToken}`,
          },
          body: JSON.stringify({ msgtype: "m.text", body: benchMsg }),
        }
      );
      const tSendDone = performance.now();
      assert(sendRes.status === 200, "Alice sends latency benchmark message", 4);

      // Step D: Await Bob's long-polling response resolution
      const longPollRes = await Promise.race([
        bobLongPollPromise,
        sleep(5000).then(() => null),
      ]);

      assert(longPollRes !== null, "Bob's pending long-poll /sync resolved within 5s", 4);
      assert(bobSyncResult?.status === 200, "Bob's long-poll /sync returned 200", 4);

      // Step E: Calculate Latency Delta: from Alice send completion to Bob sync response resolution
      const latencyDeltaMs = Math.round(bobResolveTime - tSendDone);
      console.log(`  ⏱️  Observed Real-Time Long-Polling Wakeup Latency: ${latencyDeltaMs}ms`);

      const latencyPassed = latencyDeltaMs < 150 && latencyDeltaMs >= 0;
      latencyMetrics.push({
        name: "Long-Polling /sync Real-Time Event Wakeup",
        durationMs: latencyDeltaMs,
        thresholdMs: 150,
        passed: latencyPassed,
      });

      assert(
        latencyPassed,
        `Long-polling /sync event delivery latency is strictly < 150ms (Actual: ${latencyDeltaMs}ms, Threshold: 150ms)`,
        4,
        { latencyDeltaMs, threshold: 150 }
      );

      // Step F: Verify Bob received the exact benchmark message in the timeline
      const timelineEvents =
        bobSyncResult?.json?.rooms?.join?.[publicRoomId]?.timeline?.events || [];
      const hasBenchMsg = timelineEvents.some((e: any) => e.content?.body === benchMsg);
      assert(hasBenchMsg, "Bob's resolved /sync contains the newly sent benchmark message", 4);
    }
  }

  // ----------------------------------------------------------------------------
  // SUITE 7: MEDIA REPOSITORY (R2)
  // ----------------------------------------------------------------------------
  if (FILTER_SUITE === "all" || FILTER_SUITE === "7") {
    console.log("\n┌─────────────────────────────────────────────────────────────┐");
    console.log("│ Suite 7: Media Repository (R2 Storage & Streaming)          │");
    console.log("└─────────────────────────────────────────────────────────────┘");

    // Tier 1: Upload, Download, Content-Disposition, Byte-Exact Matching
    if (shouldRun(7, 1)) {
      // 7.1 Media Config (Upload size limits)
      const mCfg = await req("/_matrix/client/v3/media/config");
      assert(
        mCfg.status === 200 && typeof (mCfg.json?.["m.upload.size"] || mCfg.json?.upload_size) === "number",
        "GET /media/config returns upload size limits",
        1
      );

      // 7.2 Binary Media Upload to R2
      // Generate reproducible sample binary payload (256-byte buffer)
      const samplePayload = new Uint8Array(256);
      for (let i = 0; i < 256; i++) {
        samplePayload[i] = (i * 31 + 7) & 0xff;
      }

      const upRes = await req("/_matrix/client/v3/media/upload", {
        method: "POST",
        headers: {
          "Content-Type": "application/octet-stream",
          Authorization: `Bearer ${aliceToken}`,
        },
        body: samplePayload,
      });
      assert(upRes.status === 200, "POST /media/upload uploads binary to R2", 1);
      assert(
        typeof upRes.json?.content_uri === "string" && upRes.json.content_uri.startsWith("mxc://"),
        "Media upload returns standard mxc:// URI",
        1
      );
      sampleUploadedMxc = upRes.json?.content_uri || "";
      sampleMediaId = sampleUploadedMxc.split("/").pop() || "";

      // 7.3 Byte-Exact Media Download
      const downRes = await req(
        `/_matrix/media/v3/download/${encodeURIComponent(serverName)}/${encodeURIComponent(sampleMediaId)}`
      );
      assert(downRes.status === 200, "GET /media/download/{server}/{mediaId} returns 200", 1);

      // Fetch arrayBuffer for byte-exact verification
      const rawRes = await fetch(
        `${TEST_URL}/_matrix/media/v3/download/${encodeURIComponent(serverName)}/${encodeURIComponent(sampleMediaId)}`
      );
      const downloadedBuf = new Uint8Array(await rawRes.arrayBuffer());
      const isByteIdentical =
        downloadedBuf.length === samplePayload.length &&
        samplePayload.every((val, idx) => val === downloadedBuf[idx]);
      assert(isByteIdentical, "Downloaded media stream matches uploaded binary byte-for-byte", 1);

      // 7.4 Media Download with Filename & Content-Disposition
      const downWithFile = await req(
        `/_matrix/media/v3/download/${encodeURIComponent(serverName)}/${encodeURIComponent(sampleMediaId)}/report_${runId}.dat`
      );
      assert(downWithFile.status === 200, "GET /media/download/.../{filename} returns 200", 1);
      const cd = downWithFile.headers.get("content-disposition");
      assert(
        cd !== null && cd.includes(`report_${runId}.dat`),
        "Media download with filename segment provides Content-Disposition header",
        1
      );

      // 7.5 Media Thumbnail Fallback
      const thumbRes = await req(
        `/_matrix/media/v3/thumbnail/${encodeURIComponent(serverName)}/${encodeURIComponent(sampleMediaId)}?width=64&height=64`
      );
      assert(thumbRes.status === 200, "GET /media/thumbnail returns 200", 1);
    }

    // Tier 2: Boundary & 404 Behavior
    if (shouldRun(7, 2)) {
      // 7.6 Non-existent media download -> 404 M_NOT_FOUND
      const nonExistentMedia = await req(
        `/_matrix/media/v3/download/${encodeURIComponent(serverName)}/never_uploaded_media_id_9999`
      );
      assert(
        nonExistentMedia.status === 404 && nonExistentMedia.json?.errcode === "M_NOT_FOUND",
        "Non-existent media download returns 404 M_NOT_FOUND",
        2
      );
    }
  }

  // ----------------------------------------------------------------------------
  // SUITE 8: VOIP & WEBRTC (TURN & CALL SIGNALING)
  // ----------------------------------------------------------------------------
  if (FILTER_SUITE === "all" || FILTER_SUITE === "8") {
    console.log("\n┌─────────────────────────────────────────────────────────────┐");
    console.log("│ Suite 8: VoIP & WebRTC Calling (TURN & Signaling)           │");
    console.log("└─────────────────────────────────────────────────────────────┘");

    // Tier 1: turnServer Credentials & WebRTC Call Signaling
    if (shouldRun(8, 1)) {
      // 8.1 Fetch TURN Server Credentials
      const turnRes = await req("/_matrix/client/v3/voip/turnServer", {
        headers: { Authorization: `Bearer ${aliceToken}` },
      });
      assert(turnRes.status === 200, "GET /voip/turnServer returns 200", 1);
      assert(Array.isArray(turnRes.json?.uris) && turnRes.json.uris.length > 0, "turnServer returns uris array", 1);
      assert(typeof turnRes.json?.username === "string", "turnServer returns username", 1);
      assert(typeof turnRes.json?.password === "string", "turnServer returns password", 1);
      assert(typeof turnRes.json?.ttl === "number" && turnRes.json.ttl > 0, "turnServer returns positive ttl", 1);

      const returnedUsername = turnRes.json?.username || "";
      const [expiryStr, ...userParts] = returnedUsername.split(":");
      const userPart = userParts.join(":");
      const expiry = parseInt(expiryStr, 10);
      const nowSec = Math.floor(Date.now() / 1000);
      assert(
        !isNaN(expiry) && expiry > nowSec,
        "TURN username contains valid future UNIX expiry timestamp",
        1
      );
      assert(userPart === aliceUserId, "TURN username binds authenticated user ID", 1);

      // 8.3 Cryptographic Signature Verification (HMAC-SHA1 per IETF TURN REST spec)
      const expectedPassword = createHmac("sha1", TURN_SHARED_SECRET)
        .update(returnedUsername)
        .digest("base64");
      assert(
        turnRes.json?.password === expectedPassword,
        "TURN password matches cryptographic HMAC-SHA1 signature over username",
        1,
        { returned: turnRes.json?.password, expected: expectedPassword }
      );

      // 8.4 WebRTC 1:1 Call Signaling: Alice sends m.call.invite
      const callId = `call_${runId}_${Date.now()}`;
      const inviteTxn = `txn_invite_${callId}`;
      const callInvite = await req(
        `/_matrix/client/v3/rooms/${encodeURIComponent(privateRoomId)}/send/m.call.invite/${encodeURIComponent(inviteTxn)}`,
        {
          method: "PUT",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${aliceToken}`,
          },
          body: JSON.stringify({
            call_id: callId,
            party_id: "alice_device_cinny",
            version: "1",
            lifetime: 60000,
            offer: {
              type: "offer",
              sdp: "v=0\r\no=alice 123 456 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n",
            },
          }),
        }
      );
      assert(callInvite.status === 200 && typeof callInvite.json?.event_id === "string", "Alice sends m.call.invite", 1);

      // 8.5 Bob receives m.call.invite via room messages / sync
      const callHistory = await req(
        `/_matrix/client/v3/rooms/${encodeURIComponent(privateRoomId)}/messages?dir=b&limit=5`,
        {
          headers: { Authorization: `Bearer ${bobToken}` },
        }
      );
      assert(callHistory.status === 200, "Bob fetches room messages for call invite", 1);
      const hasInvite = callHistory.json?.chunk?.some(
        (e: any) => e.type === "m.call.invite" && e.content?.call_id === callId
      );
      assert(hasInvite, "Bob sees m.call.invite in room timeline", 1);

      // 8.6 Bob sends m.call.answer
      const answerTxn = `txn_answer_${callId}`;
      const callAnswer = await req(
        `/_matrix/client/v3/rooms/${encodeURIComponent(privateRoomId)}/send/m.call.answer/${encodeURIComponent(answerTxn)}`,
        {
          method: "PUT",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${bobToken}`,
          },
          body: JSON.stringify({
            call_id: callId,
            party_id: "bob_device_fluffy",
            version: "1",
            answer: {
              type: "answer",
              sdp: "v=0\r\no=bob 789 101 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n",
            },
          }),
        }
      );
      assert(callAnswer.status === 200 && typeof callAnswer.json?.event_id === "string", "Bob sends m.call.answer", 1);

      // 8.7 Alice sends m.call.hangup
      const hangupTxn = `txn_hangup_${callId}`;
      const callHangup = await req(
        `/_matrix/client/v3/rooms/${encodeURIComponent(privateRoomId)}/send/m.call.hangup/${encodeURIComponent(hangupTxn)}`,
        {
          method: "PUT",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${aliceToken}`,
          },
          body: JSON.stringify({
            call_id: callId,
            party_id: "alice_device_cinny",
            version: "1",
            reason: "user_hangup",
          }),
        }
      );
      assert(callHangup.status === 200, "Alice sends m.call.hangup to conclude WebRTC call", 1);
    }

    // Tier 2: Unauthenticated VoIP Access Control
    if (shouldRun(8, 2)) {
      const unauthVoip = await req("/_matrix/client/v3/voip/turnServer");
      assert(
        unauthVoip.status === 401 && unauthVoip.json?.errcode === "M_UNKNOWN_TOKEN",
        "Unauthenticated GET /voip/turnServer rejected with 401 M_UNKNOWN_TOKEN",
        2
      );
    }
  }

  // ----------------------------------------------------------------------------
  // TEST REPORT & SUMMARY
  // ----------------------------------------------------------------------------
  console.log("\n================================================================================");
  console.log(" E2E INTEGRATION TEST SUITE EXECUTION SUMMARY");
  console.log("================================================================================");
  console.log(` Total Assertions Executed: ${totalPassed + totalFailed}`);
  console.log(`   Passed:  ${totalPassed}`);
  console.log(`   Failed:  ${totalFailed}`);

  if (latencyMetrics.length > 0) {
    console.log("\n Performance & Benchmark Telemetry:");
    for (const metric of latencyMetrics) {
      const statusIcon = metric.passed ? "✅ PASS" : "❌ FAIL";
      console.log(
        `   [${statusIcon}] ${metric.name}: ${metric.durationMs}ms (Threshold: <${metric.thresholdMs}ms)`
      );
    }
  }

  if (totalFailed > 0) {
    console.log("\n ❌ Failures Encountered:");
    failureLog.forEach((f) => console.log(`    • ${f}`));
    console.log("================================================================================\n");
    process.exitCode = 1;
  } else {
    console.log("\n ✅ ALL TESTS PASSED WITH ZERO FAILURES!");
    console.log("================================================================================\n");
    process.exitCode = 0;
  }
}

async function main() {
  try {
    await startServerIfNeeded();
    await runTestSuite();
  } catch (err: any) {
    console.error("[FATAL ERROR] Test suite aborted due to unhandled error:", err.message || err);
    process.exitCode = 1;
  } finally {
    await stopServer();
  }
}

main();
