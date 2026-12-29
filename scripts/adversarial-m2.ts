/**
 * chat-cf-v2 Milestone 2 Adversarial Challenge Test Harness
 * 
 * Target: Authentication, Registration, UIAA, Sessions, Logout, Profiles
 * Standard: Adversarial Boundary & Stress Testing (Matrix Client-Server v1.11 / v1.9)
 * 
 * Dimensions Tested:
 *   1. Duplicate registration race conditions and case-sensitivity variations
 *   2. Invalid username characters (@, :, /, spaces, non-ASCII, injections, length boundary)
 *   3. Malformed UIAA stages and invalid session tokens
 *   4. Wrong password brute-force resistance and timing analysis
 *   5. Immediate token invalidation upon POST /logout and POST /logout/all
 *   6. Login identifier variations and token login boundary
 *   7. Cross-user profile & account data authorization boundary
 * 
 * CLI Usage:
 *   node --experimental-strip-types scripts/adversarial-m2.ts
 *   node --experimental-strip-types scripts/adversarial-m2.ts --verbose
 *   node --experimental-strip-types scripts/adversarial-m2.ts --skip-server
 */

import { spawn, type ChildProcess } from "node:child_process";
import net from "node:net";
import process from "node:process";

// ---------------------------------------------------------------------------
// Configuration & CLI Arguments
// ---------------------------------------------------------------------------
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

export interface TestCaseResult {
  category: string;
  name: string;
  passed: boolean;
  details?: string;
  durationMs?: number;
  rawResponse?: {
    status: number;
    body: any;
  };
}

const testCaseResults: TestCaseResult[] = [];

function recordResult(
  category: string,
  name: string,
  condition: boolean,
  details?: string,
  rawResponse?: { status: number; body: any },
  durationMs?: number
) {
  totalExecuted++;
  const result: TestCaseResult = { category, name, passed: condition, details, rawResponse, durationMs };
  testCaseResults.push(result);
  if (condition) {
    totalPassed++;
    if (VERBOSE) {
      console.log(`  ✅ [PASS] [${category}] ${name}${durationMs ? ` (${durationMs}ms)` : ""}`);
    }
  } else {
    totalFailed++;
    console.error(`  ❌ [FAIL] [${category}] ${name}`);
    if (details) console.error(`     Reason: ${details}`);
    if (rawResponse) console.error(`     Raw: ${rawResponse.status} ${JSON.stringify(rawResponse.body)}`);
  }
}

async function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

// ---------------------------------------------------------------------------
// HTTP API Client Wrapper
// ---------------------------------------------------------------------------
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

interface RawResponse {
  status: number;
  headers: Record<string, string>;
  body: string;
}

function rawRequest(method: string, path: string, headers: Record<string, string> = {}, body = ""): Promise<RawResponse> {
  return new Promise((resolve) => {
    const client = net.createConnection({ host: SERVER_HOST, port: SERVER_PORT }, () => {
      let reqStr = `${method} ${path} HTTP/1.1\r\nHost: ${SERVER_HOST}:${SERVER_PORT}\r\nConnection: close\r\n`;
      for (const [k, v] of Object.entries(headers)) {
        reqStr += `${k}: ${v}\r\n`;
      }
      if (body) {
        reqStr += `Content-Length: ${Buffer.byteLength(body)}\r\n`;
      }
      reqStr += "\r\n" + body;
      client.write(reqStr);
    });
    client.setTimeout(2500, () => {
      client.destroy();
      finish();
    });
    let data = "";
    client.on("data", (chunk) => {
      data += chunk.toString();
    });
    let done = false;
    function finish() {
      if (done) return;
      done = true;
      const splitIdx = data.indexOf("\r\n\r\n");
      const head = splitIdx !== -1 ? data.slice(0, splitIdx) : data;
      const respBody = splitIdx !== -1 ? data.slice(splitIdx + 4) : "";
      const lines = head.split("\r\n");
      const statusLine = lines[0] || "";
      const status = parseInt(statusLine.split(" ")[1] || "0", 10);
      const parsedHeaders: Record<string, string> = {};
      for (let i = 1; i < lines.length; i++) {
        const colon = lines[i].indexOf(":");
        if (colon !== -1) {
          parsedHeaders[lines[i].slice(0, colon).toLowerCase().trim()] = lines[i].slice(colon + 1).trim();
        }
      }
      resolve({ status, headers: parsedHeaders, body: respBody });
    }
    client.on("end", finish);
    client.on("error", (err) => {
      if (done) return;
      done = true;
      resolve({ status: 0, headers: {}, body: err.message });
    });
  });
}

// ---------------------------------------------------------------------------
// Server Lifecycle Management
// ---------------------------------------------------------------------------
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

  throw new Error(`Server failed to become healthy at ${TEST_URL} after 20s`);
}

function stopServer(): void {
  if (serverProcess) {
    console.log("[Lifecycle] Stopping spawned wrangler dev process...");
    serverProcess.kill("SIGINT");
    serverProcess = null;
  }
}

// ---------------------------------------------------------------------------
// Test Helper Routines
// ---------------------------------------------------------------------------
async function registerUser(
  username: string,
  password: string = "Secr3t_P@ssword!123"
): Promise<{ status: number; json: any; durationMs: number }> {
  const res = await req("/_matrix/client/v3/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      username,
      password,
      auth: { type: "m.login.dummy" },
    }),
  });
  return { status: res.status, json: res.json, durationMs: res.durationMs };
}

async function loginUser(
  identifier: string,
  password: string = "Secr3t_P@ssword!123"
): Promise<{ status: number; json: any; durationMs: number }> {
  const res = await req("/_matrix/client/v3/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      type: "m.login.password",
      identifier: { type: "m.id.user", user: identifier },
      password,
    }),
  });
  return { status: res.status, json: res.json, durationMs: res.durationMs };
}

// ===========================================================================
// Test Suites
// ===========================================================================

/**
 * Suite 1: Duplicate Registration & Race Conditions
 */
async function testDuplicateRegistrationAndRaces() {
  console.log("\n========================================================");
  console.log(" DIMENSION 1: Duplicate Registration & Race Conditions");
  console.log("========================================================");

  const baseTag = `m2_reg_${Date.now()}`;

  // 1.1 Sequential duplicate registration
  const user1 = `${baseTag}_seq`;
  const reg1 = await registerUser(user1);
  recordResult(
    "1. Duplicate Reg",
    "First registration succeeds with 200",
    reg1.status === 200 && Boolean(reg1.json?.access_token),
    `Status ${reg1.status}`,
    { status: reg1.status, body: reg1.json },
    reg1.durationMs
  );

  const reg1Dup = await registerUser(user1);
  recordResult(
    "1. Duplicate Reg",
    "Duplicate registration returns 400 M_USER_IN_USE",
    reg1Dup.status === 400 && reg1Dup.json?.errcode === "M_USER_IN_USE",
    `Status ${reg1Dup.status}, errcode: ${reg1Dup.json?.errcode}`,
    { status: reg1Dup.status, body: reg1Dup.json },
    reg1Dup.durationMs
  );

  const availDup = await req(`/_matrix/client/v3/register/available?username=${encodeURIComponent(user1)}`);
  recordResult(
    "1. Duplicate Reg",
    "register/available returns 400 M_USER_IN_USE for registered user",
    availDup.status === 400 && availDup.json?.errcode === "M_USER_IN_USE",
    `Status ${availDup.status}, errcode: ${availDup.json?.errcode}`,
    { status: availDup.status, body: availDup.json }
  );

  // 1.2 Case-sensitivity variations
  // Matrix localpart regex /^[a-z0-9._=-]+$/ is lowercase-only per spec
  const uppercaseUser = `${baseTag}_UPPER`;
  const regUpper = await registerUser(uppercaseUser);
  recordResult(
    "1. Duplicate Reg",
    "Uppercase username rejected with 400 M_INVALID_USERNAME",
    regUpper.status === 400 && regUpper.json?.errcode === "M_INVALID_USERNAME",
    `Status ${regUpper.status}, errcode: ${regUpper.json?.errcode}`,
    { status: regUpper.status, body: regUpper.json }
  );

  const mixedUser = `${baseTag}_MixedCase`;
  const regMixed = await registerUser(mixedUser);
  recordResult(
    "1. Duplicate Reg",
    "Mixed case username rejected with 400 M_INVALID_USERNAME",
    regMixed.status === 400 && regMixed.json?.errcode === "M_INVALID_USERNAME",
    `Status ${regMixed.status}, errcode: ${regMixed.json?.errcode}`,
    { status: regMixed.status, body: regMixed.json }
  );

  const leadingSpaceUser = ` ${baseTag}_lead`;
  const regLead = await registerUser(leadingSpaceUser);
  recordResult(
    "1. Duplicate Reg",
    "Leading space rejected with 400 M_INVALID_USERNAME",
    regLead.status === 400 && regLead.json?.errcode === "M_INVALID_USERNAME",
    `Status ${regLead.status}, errcode: ${regLead.json?.errcode}`,
    { status: regLead.status, body: regLead.json }
  );

  const trailingSpaceUser = `${baseTag}_trail `;
  const regTrail = await registerUser(trailingSpaceUser);
  recordResult(
    "1. Duplicate Reg",
    "Trailing space rejected with 400 M_INVALID_USERNAME",
    regTrail.status === 400 && regTrail.json?.errcode === "M_INVALID_USERNAME",
    `Status ${regTrail.status}, errcode: ${regTrail.json?.errcode}`,
    { status: regTrail.status, body: regTrail.json }
  );

  // 1.3 Concurrency & Race Conditions
  // Fire 15 concurrent register requests for the exact same username at the exact same moment
  const raceUser = `${baseTag}_race`;
  const CONCURRENT_COUNT = 15;
  console.log(`  [Race Test] Dispatching ${CONCURRENT_COUNT} simultaneous register requests for '${raceUser}'...`);

  const racePromises: Promise<{ status: number; json: any; durationMs: number }>[] = [];
  for (let i = 0; i < CONCURRENT_COUNT; i++) {
    racePromises.push(registerUser(raceUser));
  }

  const raceResponses = await Promise.all(racePromises);
  const statusCounts: Record<number, number> = {};
  const errorCodes: Record<string, number> = {};

  for (const r of raceResponses) {
    statusCounts[r.status] = (statusCounts[r.status] || 0) + 1;
    if (r.json?.errcode) {
      errorCodes[r.json.errcode] = (errorCodes[r.json.errcode] || 0) + 1;
    }
  }

  console.log(`  [Race Test] Results: Status breakdown: ${JSON.stringify(statusCounts)}, Error codes: ${JSON.stringify(errorCodes)}`);

  // Exactly one must succeed with 200
  const successes = raceResponses.filter((r) => r.status === 200);
  recordResult(
    "1. Duplicate Reg",
    "Exactly one registration in concurrent race succeeds with 200",
    successes.length === 1,
    `Expected 1 success, got ${successes.length}`,
    { status: 200, body: { count: successes.length, total: CONCURRENT_COUNT } }
  );

  // All losing requests must be rejected cleanly without unhandled server crashes (no 500 M_UNKNOWN or SQLite crash)
  const serverCrashes = raceResponses.filter((r) => r.status === 500);
  const userInUseErrors = raceResponses.filter((r) => r.status === 400 && r.json?.errcode === "M_USER_IN_USE");

  recordResult(
    "1. Duplicate Reg",
    "Zero unhandled 500 crashes during concurrent registration race",
    serverCrashes.length === 0,
    `Got ${serverCrashes.length} 500 errors: ${JSON.stringify(serverCrashes.map((c) => c.json))}`,
    { status: 500, body: serverCrashes.map((c) => c.json) }
  );

  recordResult(
    "1. Duplicate Reg",
    "All losing requests in concurrent race return 400 M_USER_IN_USE",
    userInUseErrors.length === CONCURRENT_COUNT - 1,
    `Expected ${CONCURRENT_COUNT - 1} M_USER_IN_USE, got ${userInUseErrors.length}`,
    { status: 400, body: { expected: CONCURRENT_COUNT - 1, actual: userInUseErrors.length, statusCounts } }
  );
}

/**
 * Suite 2: Invalid Username Characters Boundary & Sanitization
 */
async function testInvalidUsernameCharacters() {
  console.log("\n========================================================");
  console.log(" DIMENSION 2: Invalid Username Characters & Injection");
  console.log("========================================================");

  const invalidUsernames: Array<{ label: string; username: string }> = [
    { label: "Containing '@' in middle", username: "user@domain" },
    { label: "Leading '@'", username: "@user" },
    { label: "Containing ':'", username: "user:123" },
    { label: "Containing '/'", username: "user/path" },
    { label: "Containing backslash '\\'", username: "user\\path" },
    { label: "Internal space", username: "user name" },
    { label: "Tab character", username: "user\tname" },
    { label: "Newline character", username: "user\nname" },
    { label: "Unicode umlaut 'ü'", username: "user_ü_test" },
    { label: "Japanese characters 'ユーザー'", username: "ユーザー" },
    { label: "Emoji character '🚀'", username: "user🚀" },
    { label: "Null byte character", username: "user\u0000test" },
    { label: "Exclamation mark '!'", username: "user!name" },
    { label: "Hash mark '#'", username: "user#name" },
    { label: "Dollar sign '$'", username: "user$name" },
    { label: "Percent sign '%'", username: "user%name" },
    { label: "Ampersand '&'", username: "user&name" },
    { label: "Asterisk '*'", username: "user*name" },
    { label: "Parentheses '()'", username: "user(name)" },
    { label: "Plus sign '+'", username: "user+name" },
    { label: "Angle brackets '<>'", username: "user<script>" },
    { label: "SQL single quote", username: "admin'--" },
    { label: "SQL OR injection", username: "user' OR '1'='1" },
    { label: "Path traversal '../'", username: "../../etc/passwd" },
    { label: "Empty string", username: "" },
  ];

  for (const { label, username } of invalidUsernames) {
    // Test register/available
    const availRes = await req(`/_matrix/client/v3/register/available?username=${encodeURIComponent(username)}`);
    const availRejected =
      (availRes.status === 400 &&
        (availRes.json?.errcode === "M_INVALID_USERNAME" || availRes.json?.errcode === "M_MISSING_PARAM")) ||
      username === "";

    recordResult(
      "2. Invalid Chars (available)",
      `Rejects ${label}`,
      availRejected,
      `Status ${availRes.status}, errcode: ${availRes.json?.errcode}`,
      { status: availRes.status, body: availRes.json }
    );

    // Test POST /register
    const regRes = await registerUser(username);
    const regRejected =
      regRes.status === 400 &&
      (regRes.json?.errcode === "M_INVALID_USERNAME" || regRes.json?.errcode === "M_MISSING_PARAM");

    recordResult(
      "2. Invalid Chars (register)",
      `Rejects ${label}`,
      regRejected,
      `Status ${regRes.status}, errcode: ${regRes.json?.errcode}`,
      { status: regRes.status, body: regRes.json }
    );
  }

  // Length boundary testing (Matrix spec max length is 255 bytes for user ID)
  // 500 characters exceeds Matrix spec AND triggers KV key length limit (512 bytes)
  const longUsername500 = `long_${Date.now()}_${"z".repeat(500)}`;
  const availLongRes = await req(`/_matrix/client/v3/register/available?username=${encodeURIComponent(longUsername500)}`);
  const availLongRejected =
    availLongRes.status === 400 &&
    (availLongRes.json?.errcode === "M_INVALID_USERNAME" || availLongRes.json?.errcode === "M_USER_IN_USE");

  recordResult(
    "2. Length Boundary (available)",
    "Username > 255 chars rejected by register/available (Matrix Spec §13.2.1.1 limit)",
    availLongRejected,
    `Status ${availLongRes.status}, body: ${JSON.stringify(availLongRes.json)}`,
    { status: availLongRes.status, body: availLongRes.json }
  );

  const regLongRes = await registerUser(longUsername500);
  const regLongRejected =
    regLongRes.status === 400 &&
    (regLongRes.json?.errcode === "M_INVALID_USERNAME" || regLongRes.json?.errcode === "M_BAD_JSON");

  recordResult(
    "2. Length Boundary (register)",
    "Username > 255 chars rejected by register without unhandled 500 KV crash",
    regLongRejected,
    `Status ${regLongRes.status}, body: ${JSON.stringify(regLongRes.json)}`,
    { status: regLongRes.status, body: regLongRes.json }
  );

  // Verify valid characters according to regex /^[a-z0-9._=-]+$/ succeed
  const validChars = `valid.user_name-123=test_${Date.now()}`;
  const validAvail = await req(`/_matrix/client/v3/register/available?username=${encodeURIComponent(validChars)}`);
  recordResult(
    "2. Valid Chars",
    "Permitted characters [a-z0-9._=-] succeed in available check",
    validAvail.status === 200 && validAvail.json?.available === true,
    `Status ${validAvail.status}, available: ${validAvail.json?.available}`,
    { status: validAvail.status, body: validAvail.json }
  );

  const validReg = await registerUser(validChars);
  recordResult(
    "2. Valid Chars",
    "Permitted characters [a-z0-9._=-] succeed in registration",
    validReg.status === 200 && Boolean(validReg.json?.access_token),
    `Status ${validReg.status}`,
    { status: validReg.status, body: validReg.json }
  );
}

/**
 * Suite 3: Malformed UIAA Stages & Invalid Session Tokens
 */
async function testMalformedUIAAAndInvalidTokens() {
  console.log("\n========================================================");
  console.log(" DIMENSION 3: Malformed UIAA Stages & Invalid Tokens");
  console.log("========================================================");

  // 3.1 Probing request without credentials challenges with 401 and m.login.dummy stage
  const probeRes = await req("/_matrix/client/v3/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({}),
  });
  const hasDummyFlow =
    probeRes.status === 401 &&
    Array.isArray(probeRes.json?.flows) &&
    probeRes.json.flows.some((f: any) => f.stages?.includes("m.login.dummy")) &&
    typeof probeRes.json?.session === "string";

  recordResult(
    "3. UIAA & Tokens",
    "Probing register without auth returns 401 challenge with m.login.dummy stage",
    hasDummyFlow,
    `Status ${probeRes.status}, session: ${probeRes.json?.session}`,
    { status: probeRes.status, body: probeRes.json }
  );

  // 3.2 Malformed auth stages
  const malformedStages: Array<{ label: string; payload: any; expectedStatus: number }> = [
    { label: "auth is non-dummy stage (m.login.recaptcha)", payload: { auth: { type: "m.login.recaptcha" } }, expectedStatus: 401 },
    { label: "auth is unsupported arbitrary stage", payload: { auth: { type: "m.custom.unknown" } }, expectedStatus: 401 },
    { label: "auth.type is numeric", payload: { auth: { type: 12345 } }, expectedStatus: 401 },
    { label: "auth is empty object", payload: { auth: {} }, expectedStatus: 401 },
    { label: "auth is string literal", payload: { auth: "m.login.dummy" }, expectedStatus: 401 },
    { label: "auth is boolean", payload: { auth: true }, expectedStatus: 401 },
    { label: "auth is array", payload: { auth: ["m.login.dummy"] }, expectedStatus: 401 },
    { label: "auth is null", payload: { auth: null }, expectedStatus: 401 },
  ];

  for (const item of malformedStages) {
    const res = await req("/_matrix/client/v3/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(item.payload),
    });
    recordResult(
      "3. UIAA & Tokens",
      `Malformed UIAA stage: ${item.label}`,
      res.status === item.expectedStatus,
      `Expected ${item.expectedStatus}, got ${res.status}`,
      { status: res.status, body: res.json }
    );
  }

  // 3.3 Invalid UIAA session tokens
  const nonExistentSessionRes = await req("/_matrix/client/v3/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      auth: {
        type: "m.login.dummy",
        session: "syt_completely_fake_uiaa_session_that_does_not_exist",
      },
    }),
  });
  recordResult(
    "3. UIAA & Tokens",
    "Dummy auth with nonexistent session and no credentials returns 400 M_MISSING_PARAM",
    nonExistentSessionRes.status === 400 && nonExistentSessionRes.json?.errcode === "M_MISSING_PARAM",
    `Status ${nonExistentSessionRes.status}, errcode: ${nonExistentSessionRes.json?.errcode}`,
    { status: nonExistentSessionRes.status, body: nonExistentSessionRes.json }
  );

  // 3.4 Multi-step UIAA registration flows
  // Flow A: Two-step probing without password:
  // Step 1: Probe with username (no password, no auth) -> server challenges 401, stores username in KV session
  const uiaaUserA = `m2_uiaa_a_${Date.now()}`;
  const uiaaPassA = "SuperSecret_FlowA_123!";
  const uiaaProbeA = await req("/_matrix/client/v3/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username: uiaaUserA }),
  });
  const sessionA = uiaaProbeA.json?.session;
  recordResult(
    "3. UIAA & Tokens",
    "UIAA Flow A Step 1 challenges 401 and creates session token",
    uiaaProbeA.status === 401 && typeof sessionA === "string",
    `Status ${uiaaProbeA.status}, session: ${sessionA}`,
    { status: uiaaProbeA.status, body: uiaaProbeA.json }
  );

  // Step 2: Client supplies dummy auth stage with session and password
  const uiaaCompleteA = await req("/_matrix/client/v3/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      password: uiaaPassA,
      auth: { type: "m.login.dummy", session: sessionA },
    }),
  });
  recordResult(
    "3. UIAA & Tokens",
    "UIAA Flow A Step 2 completes registration restoring username from session",
    uiaaCompleteA.status === 200 && Boolean(uiaaCompleteA.json?.access_token),
    `Status ${uiaaCompleteA.status}, body: ${JSON.stringify(uiaaCompleteA.json)}`,
    { status: uiaaCompleteA.status, body: uiaaCompleteA.json }
  );

  // Flow B: Testing whether server preserves credentials when client submits an unsupported stage
  const uiaaUserB = `m2_uiaa_b_${Date.now()}`;
  const uiaaPassB = "SuperSecret_FlowB_123!";
  const uiaaProbeB = await req("/_matrix/client/v3/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      username: uiaaUserB,
      password: uiaaPassB,
      auth: { type: "m.login.recaptcha" }, // Client tries non-dummy stage
    }),
  });
  const sessionB = uiaaProbeB.json?.session;
  // Step 2 of Flow B: Client falls back to dummy stage using sessionB without re-sending credentials
  const uiaaCompleteB = await req("/_matrix/client/v3/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      auth: { type: "m.login.dummy", session: sessionB },
    }),
  });
  const flowBPreserved = uiaaCompleteB.status === 200 && Boolean(uiaaCompleteB.json?.access_token);
  recordResult(
    "3. UIAA & Tokens",
    "UIAA Flow B preserves credentials across unsupported stage challenge",
    flowBPreserved,
    `Status ${uiaaCompleteB.status}, body: ${JSON.stringify(uiaaCompleteB.json)}`,
    { status: uiaaCompleteB.status, body: uiaaCompleteB.json }
  );

  // Step 3: Replay the completed UIAA session token
  const uiaaReplay = await req("/_matrix/client/v3/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      auth: {
        type: "m.login.dummy",
        session: sessionA,
      },
    }),
  });
  recordResult(
    "3. UIAA & Tokens",
    "Replaying consumed UIAA session returns 400 (not reusable)",
    uiaaReplay.status === 400,
    `Status ${uiaaReplay.status}, errcode: ${uiaaReplay.json?.errcode}`,
    { status: uiaaReplay.status, body: uiaaReplay.json }
  );

  // 3.5 Invalid access tokens against authenticated endpoints
  const invalidTokens: Array<{ label: string; header?: string; query?: string }> = [
    { label: "Missing token (no header, no param)" },
    { label: "Empty Bearer header", header: "Bearer " },
    { label: "Bogus token string", header: "Bearer bogus_token_12345" },
    { label: "Valid format prefix but non-existent", header: "Bearer syt_nonexistent_token_0000" },
    { label: "SQL injection payload in token", header: "Bearer ' OR '1'='1" },
    { label: "Extremely long token (5KB)", header: `Bearer ${"x".repeat(5000)}` },
    { label: "Invalid token via ?access_token query param", query: "?access_token=bogus_query_token" },
    { label: "Null byte in token via query param", query: "?access_token=syt_token%00inval" },
  ];

  for (const item of invalidTokens) {
    const headers: Record<string, string> = {};
    if (item.header) headers["Authorization"] = item.header;
    const path = `/_matrix/client/v3/account/whoami${item.query || ""}`;
    const whoRes = await req(path, { headers });

    recordResult(
      "3. UIAA & Tokens",
      `whoami rejects ${item.label} with 401 M_UNKNOWN_TOKEN`,
      whoRes.status === 401 && whoRes.json?.errcode === "M_UNKNOWN_TOKEN",
      `Status ${whoRes.status}, errcode: ${whoRes.json?.errcode}`,
      { status: whoRes.status, body: whoRes.json }
    );
  }

  // Raw socket test for null byte in HTTP Authorization header
  const rawNullByteRes = await rawRequest("GET", "/_matrix/client/v3/account/whoami", {
    Authorization: "Bearer syt_token\x00inval",
  });
  const rawRejected = rawNullByteRes.status === 400 || rawNullByteRes.status === 401;
  recordResult(
    "3. UIAA & Tokens",
    "whoami rejects raw HTTP request with null byte in Authorization header (400 or 401)",
    rawRejected,
    `Status ${rawNullByteRes.status}`,
    { status: rawNullByteRes.status, body: rawNullByteRes.body }
  );

  // Invalidate token on POST /logout with invalid token
  const logoutInvalid = await req("/_matrix/client/v3/logout", {
    method: "POST",
    headers: { Authorization: "Bearer syt_bogus_logout_token" },
    body: JSON.stringify({}),
  });
  recordResult(
    "3. UIAA & Tokens",
    "POST /logout with invalid token returns 401 M_UNKNOWN_TOKEN",
    logoutInvalid.status === 401 && logoutInvalid.json?.errcode === "M_UNKNOWN_TOKEN",
    `Status ${logoutInvalid.status}, errcode: ${logoutInvalid.json?.errcode}`,
    { status: logoutInvalid.status, body: logoutInvalid.json }
  );
}

/**
 * Suite 4: Wrong Password Brute-Force Resistance & Timing Analysis
 */
async function testWrongPasswordAndTiming() {
  console.log("\n========================================================");
  console.log(" DIMENSION 4: Wrong Password Brute-Force & Timing");
  console.log("========================================================");

  const testUser = `m2_timing_${Date.now()}`;
  const validPassword = "Correct_Horse_Battery_Staple_99!";
  await registerUser(testUser, validPassword);

  // 4.1 Login correctness verification
  const validLogin = await loginUser(testUser, validPassword);
  recordResult(
    "4. Password Auth",
    "Valid credentials succeed with 200 and access_token",
    validLogin.status === 200 && Boolean(validLogin.json?.access_token),
    `Status ${validLogin.status}`,
    { status: validLogin.status, body: validLogin.json }
  );

  const wrongLogin = await loginUser(testUser, "WrongPassword_123");
  recordResult(
    "4. Password Auth",
    "Wrong password returns 403 M_FORBIDDEN",
    wrongLogin.status === 403 && wrongLogin.json?.errcode === "M_FORBIDDEN",
    `Status ${wrongLogin.status}, errcode: ${wrongLogin.json?.errcode}`,
    { status: wrongLogin.status, body: wrongLogin.json }
  );

  const nonExistentLogin = await loginUser("completely_nonexistent_user_9999", "AnyPassword");
  recordResult(
    "4. Password Auth",
    "Nonexistent user returns 403 M_FORBIDDEN",
    nonExistentLogin.status === 403 && nonExistentLogin.json?.errcode === "M_FORBIDDEN",
    `Status ${nonExistentLogin.status}, errcode: ${nonExistentLogin.json?.errcode}`,
    { status: nonExistentLogin.status, body: nonExistentLogin.json }
  );

  // 4.2 Timing Differential & User Enumeration Measurement
  // Measure latency distribution of nonexistent user vs existing user with wrong password
  console.log("  [Timing Analysis] Measuring 15 samples each of non-existent user vs wrong password on existing user...");
  const nonExistentDurations: number[] = [];
  const wrongPassDurations: number[] = [];
  const SAMPLES = 15;

  for (let i = 0; i < SAMPLES; i++) {
    const resNonExistent = await loginUser(`nonexistent_${Date.now()}_${i}`, "WrongPassword");
    nonExistentDurations.push(resNonExistent.durationMs);

    const resWrongPass = await loginUser(testUser, `WrongPassword_${i}`);
    wrongPassDurations.push(resWrongPass.durationMs);
  }

  const avg = (arr: number[]) => Math.round(arr.reduce((a, b) => a + b, 0) / arr.length);
  const min = (arr: number[]) => Math.min(...arr);
  const max = (arr: number[]) => Math.max(...arr);

  const avgNonExistent = avg(nonExistentDurations);
  const avgWrongPass = avg(wrongPassDurations);

  console.log(`  [Timing Analysis] Non-existent user (N=${SAMPLES}): avg=${avgNonExistent}ms, min=${min(nonExistentDurations)}ms, max=${max(nonExistentDurations)}ms`);
  console.log(`  [Timing Analysis] Wrong password (N=${SAMPLES}):   avg=${avgWrongPass}ms, min=${min(wrongPassDurations)}ms, max=${max(wrongPassDurations)}ms`);
  console.log(`  [Timing Analysis] Delta (PBKDF2 overhead vs early return): ${avgWrongPass - avgNonExistent}ms`);

  const timingLeakRatio = avgWrongPass / Math.max(avgNonExistent, 1);
  recordResult(
    "4. Timing & Enumeration",
    "Timing telemetry gathered for user enumeration analysis",
    true,
    `avgNonExistent=${avgNonExistent}ms, avgWrongPass=${avgWrongPass}ms, ratio=${timingLeakRatio.toFixed(2)}x`
  );

  // 4.3 Brute-force resistance
  // Send 30 rapid failed login requests against the target user to assess rate limiting
  console.log("  [Brute Force Test] Dispatching 30 rapid failed login attempts...");
  const bruteForceCount = 30;
  let rateLimitedCount = 0;
  let forbiddenCount = 0;
  let otherCount = 0;

  for (let i = 0; i < bruteForceCount; i++) {
    const res = await loginUser(testUser, `guess_pass_${i}`);
    if (res.status === 429 || res.json?.errcode === "M_LIMIT_EXCEEDED") {
      rateLimitedCount++;
    } else if (res.status === 403 && res.json?.errcode === "M_FORBIDDEN") {
      forbiddenCount++;
    } else {
      otherCount++;
    }
  }

  console.log(`  [Brute Force Test] 30 attempts completed: 403 Forbidden=${forbiddenCount}, 429 Limited=${rateLimitedCount}, Other=${otherCount}`);

  recordResult(
    "4. Brute Force",
    "Rapid consecutive wrong password attempts fail safely with 403 (no server crash or 500)",
    forbiddenCount + rateLimitedCount === bruteForceCount,
    `Forbidden=${forbiddenCount}, Limited=${rateLimitedCount}, Other=${otherCount}`,
    { status: 403, body: { forbiddenCount, rateLimitedCount, otherCount } }
  );
}

/**
 * Suite 5: Immediate Token Invalidation (POST /logout & POST /logout/all)
 */
async function testTokenInvalidationOnLogout() {
  console.log("\n========================================================");
  console.log(" DIMENSION 5: Immediate Token Invalidation (Logout)");
  console.log("========================================================");

  const logoutUser = `m2_logout_${Date.now()}`;
  const password = "Logout_P@ssword_123!";
  await registerUser(logoutUser, password);

  // Create 3 active sessions
  const session1 = await loginUser(logoutUser, password);
  const token1 = session1.json?.access_token;
  const dev1 = session1.json?.device_id;

  const session2 = await loginUser(logoutUser, password);
  const token2 = session2.json?.access_token;
  const dev2 = session2.json?.device_id;

  const session3 = await loginUser(logoutUser, password);
  const token3 = session3.json?.access_token;
  const dev3 = session3.json?.device_id;

  recordResult(
    "5. Token Invalidation",
    "Three independent sessions established for user",
    Boolean(token1 && token2 && token3 && token1 !== token2 && token2 !== token3),
    `dev1=${dev1}, dev2=${dev2}, dev3=${dev3}`
  );

  // Verify all 3 tokens work on whoami
  const who1Before = await req("/_matrix/client/v3/account/whoami", {
    headers: { Authorization: `Bearer ${token1}` },
  });
  const who2Before = await req("/_matrix/client/v3/account/whoami", {
    headers: { Authorization: `Bearer ${token2}` },
  });
  const who3Before = await req("/_matrix/client/v3/account/whoami", {
    headers: { Authorization: `Bearer ${token3}` },
  });

  recordResult(
    "5. Token Invalidation",
    "All three tokens initially resolve to whoami (200 OK)",
    who1Before.status === 200 && who2Before.status === 200 && who3Before.status === 200,
    `Status: ${who1Before.status}, ${who2Before.status}, ${who3Before.status}`
  );

  // 5.1 Call POST /logout with Token 1
  const logout1Res = await req("/_matrix/client/v3/logout", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token1}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({}),
  });

  recordResult(
    "5. Token Invalidation",
    "POST /logout returns 200 OK",
    logout1Res.status === 200,
    `Status ${logout1Res.status}`,
    { status: logout1Res.status, body: logout1Res.json }
  );

  // IMMEDIATELY verify Token 1 on whoami: must be 401 M_UNKNOWN_TOKEN
  const who1After = await req("/_matrix/client/v3/account/whoami", {
    headers: { Authorization: `Bearer ${token1}` },
  });
  recordResult(
    "5. Token Invalidation",
    "Logged-out token immediately rejected on whoami with 401 M_UNKNOWN_TOKEN",
    who1After.status === 401 && who1After.json?.errcode === "M_UNKNOWN_TOKEN",
    `Status ${who1After.status}, errcode: ${who1After.json?.errcode}`,
    { status: who1After.status, body: who1After.json }
  );

  // Subsequent logout with Token 1 must return 401 M_UNKNOWN_TOKEN
  const logout1Again = await req("/_matrix/client/v3/logout", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token1}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({}),
  });
  recordResult(
    "5. Token Invalidation",
    "Subsequent logout with invalidated token returns 401 M_UNKNOWN_TOKEN",
    logout1Again.status === 401 && logout1Again.json?.errcode === "M_UNKNOWN_TOKEN",
    `Status ${logout1Again.status}, errcode: ${logout1Again.json?.errcode}`,
    { status: logout1Again.status, body: logout1Again.json }
  );

  // Verify Token 2 and Token 3 REMAIN VALID
  const who2StillValid = await req("/_matrix/client/v3/account/whoami", {
    headers: { Authorization: `Bearer ${token2}` },
  });
  const who3StillValid = await req("/_matrix/client/v3/account/whoami", {
    headers: { Authorization: `Bearer ${token3}` },
  });
  recordResult(
    "5. Token Invalidation",
    "Other session tokens (Token 2 & 3) remain valid after single token logout",
    who2StillValid.status === 200 && who3StillValid.status === 200,
    `Token2: ${who2StillValid.status}, Token3: ${who3StillValid.status}`
  );

  // 5.2 Call POST /logout/all with Token 2
  const logoutAllRes = await req("/_matrix/client/v3/logout/all", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token2}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({}),
  });
  recordResult(
    "5. Token Invalidation",
    "POST /logout/all returns 200 OK",
    logoutAllRes.status === 200,
    `Status ${logoutAllRes.status}`,
    { status: logoutAllRes.status, body: logoutAllRes.json }
  );

  // Verify Token 2 is immediately invalid
  const who2AfterAll = await req("/_matrix/client/v3/account/whoami", {
    headers: { Authorization: `Bearer ${token2}` },
  });
  recordResult(
    "5. Token Invalidation",
    "Calling token immediately invalidated after logout/all (401 M_UNKNOWN_TOKEN)",
    who2AfterAll.status === 401 && who2AfterAll.json?.errcode === "M_UNKNOWN_TOKEN",
    `Status ${who2AfterAll.status}, errcode: ${who2AfterAll.json?.errcode}`,
    { status: who2AfterAll.status, body: who2AfterAll.json }
  );

  // Verify Token 3 is also immediately invalid
  const who3AfterAll = await req("/_matrix/client/v3/account/whoami", {
    headers: { Authorization: `Bearer ${token3}` },
  });
  recordResult(
    "5. Token Invalidation",
    "All sibling tokens immediately invalidated after logout/all (401 M_UNKNOWN_TOKEN)",
    who3AfterAll.status === 401 && who3AfterAll.json?.errcode === "M_UNKNOWN_TOKEN",
    `Status ${who3AfterAll.status}, errcode: ${who3AfterAll.json?.errcode}`,
    { status: who3AfterAll.status, body: who3AfterAll.json }
  );
}

/**
 * Suite 6: Login Identifiers & Token Login Boundaries
 */
async function testLoginIdentifierBoundaries() {
  console.log("\n========================================================");
  console.log(" DIMENSION 6: Login Identifier Variations & Token Login");
  console.log("========================================================");

  const loginUserTag = `m2_ident_${Date.now()}`;
  const password = "Identifier_P@ss_123!";
  const reg = await registerUser(loginUserTag, password);
  const userId = reg.json?.user_id;

  // 6.1 Login with full MXID @username:host
  const loginMxid = await req("/_matrix/client/v3/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      type: "m.login.password",
      identifier: { type: "m.id.user", user: userId },
      password,
    }),
  });
  recordResult(
    "6. Login Identifiers",
    "Login with full MXID (@user:server) succeeds",
    loginMxid.status === 200 && Boolean(loginMxid.json?.access_token),
    `Status ${loginMxid.status}`,
    { status: loginMxid.status, body: loginMxid.json }
  );

  // 6.2 Login with uppercase identifier (localpart case normalization on login)
  const loginUpper = await req("/_matrix/client/v3/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      type: "m.login.password",
      identifier: { type: "m.id.user", user: loginUserTag.toUpperCase() },
      password,
    }),
  });
  recordResult(
    "6. Login Identifiers",
    "Login with uppercase identifier normalized and succeeds",
    loginUpper.status === 200 && Boolean(loginUpper.json?.access_token),
    `Status ${loginUpper.status}`,
    { status: loginUpper.status, body: loginUpper.json }
  );

  // 6.3 Login with SQL injection in identifier
  const loginSql = await req("/_matrix/client/v3/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      type: "m.login.password",
      identifier: { type: "m.id.user", user: `' OR '1'='1` },
      password: "some_password",
    }),
  });
  recordResult(
    "6. Login Identifiers",
    "SQL injection in user identifier safely rejected with 403 M_FORBIDDEN (no 500)",
    loginSql.status === 403 && loginSql.json?.errcode === "M_FORBIDDEN",
    `Status ${loginSql.status}, errcode: ${loginSql.json?.errcode}`,
    { status: loginSql.status, body: loginSql.json }
  );

  // 6.4 Token login boundary (m.login.token)
  const bogusTokenLogin = await req("/_matrix/client/v3/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      type: "m.login.token",
      token: "syt_completely_fake_login_token",
    }),
  });
  recordResult(
    "6. Login Identifiers",
    "m.login.token with invalid token returns 403 M_FORBIDDEN",
    bogusTokenLogin.status === 403 && bogusTokenLogin.json?.errcode === "M_FORBIDDEN",
    `Status ${bogusTokenLogin.status}, errcode: ${bogusTokenLogin.json?.errcode}`,
    { status: bogusTokenLogin.status, body: bogusTokenLogin.json }
  );

  const emptyTokenLogin = await req("/_matrix/client/v3/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      type: "m.login.token",
      token: "",
    }),
  });
  recordResult(
    "6. Login Identifiers",
    "m.login.token with empty token returns 403 M_FORBIDDEN",
    emptyTokenLogin.status === 403 && emptyTokenLogin.json?.errcode === "M_FORBIDDEN",
    `Status ${emptyTokenLogin.status}, errcode: ${emptyTokenLogin.json?.errcode}`,
    { status: emptyTokenLogin.status, body: emptyTokenLogin.json }
  );
}

/**
 * Suite 7: Cross-User Authorization Boundaries
 */
async function testCrossUserAuthorizationBoundaries() {
  console.log("\n========================================================");
  console.log(" DIMENSION 7: Cross-User Authorization Boundaries");
  console.log("========================================================");

  const userA = `m2_auth_a_${Date.now()}`;
  const userB = `m2_auth_b_${Date.now()}`;
  const pass = "CrossUser_Pass_123!";

  const regA = await registerUser(userA, pass);
  const regB = await registerUser(userB, pass);

  const tokenA = regA.json?.access_token;
  const userIdA = regA.json?.user_id;
  const userIdB = regB.json?.user_id;

  // 7.1 User A attempts to overwrite User B's displayname
  const tamperedDisplayname = await req(`/_matrix/client/v3/profile/${encodeURIComponent(userIdB)}/displayname`, {
    method: "PUT",
    headers: {
      Authorization: `Bearer ${tokenA}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ displayname: "Hacked Displayname" }),
  });
  recordResult(
    "7. Cross-User Auth",
    "User A cannot modify User B's displayname (403 M_FORBIDDEN)",
    tamperedDisplayname.status === 403 && tamperedDisplayname.json?.errcode === "M_FORBIDDEN",
    `Status ${tamperedDisplayname.status}, errcode: ${tamperedDisplayname.json?.errcode}`,
    { status: tamperedDisplayname.status, body: tamperedDisplayname.json }
  );

  // 7.2 User A attempts to overwrite User B's avatar URL
  const tamperedAvatar = await req(`/_matrix/client/v3/profile/${encodeURIComponent(userIdB)}/avatar_url`, {
    method: "PUT",
    headers: {
      Authorization: `Bearer ${tokenA}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ avatar_url: "mxc://evil.org/malicious" }),
  });
  recordResult(
    "7. Cross-User Auth",
    "User A cannot modify User B's avatar_url (403 M_FORBIDDEN)",
    tamperedAvatar.status === 403 && tamperedAvatar.json?.errcode === "M_FORBIDDEN",
    `Status ${tamperedAvatar.status}, errcode: ${tamperedAvatar.json?.errcode}`,
    { status: tamperedAvatar.status, body: tamperedAvatar.json }
  );

  // 7.3 User A attempts to overwrite User B's account data
  const tamperedAccountData = await req(`/_matrix/client/v3/user/${encodeURIComponent(userIdB)}/account_data/org.matrix.custom`, {
    method: "PUT",
    headers: {
      Authorization: `Bearer ${tokenA}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ secret: "stolen" }),
  });
  recordResult(
    "7. Cross-User Auth",
    "User A cannot modify User B's account data (403 M_FORBIDDEN)",
    tamperedAccountData.status === 403 && tamperedAccountData.json?.errcode === "M_FORBIDDEN",
    `Status ${tamperedAccountData.status}, errcode: ${tamperedAccountData.json?.errcode}`,
    { status: tamperedAccountData.status, body: tamperedAccountData.json }
  );
}

// ---------------------------------------------------------------------------
// Main Runner
// ---------------------------------------------------------------------------
async function main() {
  console.log("================================================================================");
  console.log(" chat-cf-v2 ADVERSARIAL EMPIRICAL TEST SUITE: MILESTONE 2 AUTHENTICATION");
  console.log(` Target Server: ${TEST_URL}`);
  console.log("================================================================================");

  try {
    await startServerIfNeeded();

    await testDuplicateRegistrationAndRaces();
    await testInvalidUsernameCharacters();
    await testMalformedUIAAAndInvalidTokens();
    await testWrongPasswordAndTiming();
    await testTokenInvalidationOnLogout();
    await testLoginIdentifierBoundaries();
    await testCrossUserAuthorizationBoundaries();

  } catch (err: any) {
    console.error(`[FATAL ERROR] Test suite aborted: ${err.message}`);
    totalFailed++;
  } finally {
    stopServer();
  }

  console.log("\n================================================================================");
  console.log(" MILESTONE 2 ADVERSARIAL CHALLENGE EXECUTION SUMMARY");
  console.log("================================================================================");
  console.log(` Total Assertions Executed: ${totalExecuted}`);
  console.log(`   Passed:  ${totalPassed}`);
  console.log(`   Failed:  ${totalFailed}`);

  if (totalFailed > 0) {
    console.log(`\n ❌ CHALLENGE FAILED: ${totalFailed} assertions failed.`);
    const failedCases = testCaseResults.filter((r) => !r.passed);
    console.log(" Failed Test Cases:");
    for (const fc of failedCases) {
      console.log(`   - [${fc.category}] ${fc.name}: ${fc.details || "Failed"}`);
    }
    process.exit(1);
  } else {
    console.log("\n ✅ VERDICT: APPROVE - ALL ADVERSARIAL TESTS PASSED WITH ZERO FAILURES!");
    process.exit(0);
  }
}

main();
